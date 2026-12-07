"""The append-only, hash-chained event log.

Normative sources: ``design/events.md`` §2 (envelope, canonical JSON, the hash formula) and
``design/data-model.md`` §4 (storage): ``prev_hash`` is the previous row's ``hash`` and
``hash = sha256(prev_hash ‖ canonical_json(envelope_without_hash))``; the chain is verified at
worker start; a break is a P0 (quarantine, no resume).

One deliberate, documented reading: ``envelope_without_hash`` keeps ``prev_hash`` inside the
canonical JSON, and the formula prefixes ``prev_hash`` as well. That is the literal text of
``events.md`` §2, and the only implementation, so the two cannot diverge.

A second documented reading (2026-12-06, found by the E0.2 demo): the chain's ``seq`` is taken
from the chain itself — ``tip + 1`` under the append lock — not from ``nextval('event_seq')``.
A PostgreSQL sequence value is not transactional, so a rolled-back append (an artifact write that
fails, a constraint violation, a killed process) would burn a number and leave a permanent numeric
gap; the next start would then read that gap as ``CHAIN_SEQ_GAP`` and refuse, so ordinary failure
would brick the platform. Allocating the position from the committed chain keeps ``seq``
contiguous by construction, which is what "a gap is a P0" is meant to detect: a *deleted* row
(its successor's ``prev_hash`` then also fails to link, and the numeric gap names it). The
sequence remains in the 0001 schema, unused for ordering.

``verify_tail`` re-hashes the last ``limit`` links (default 100, ``data-model.md`` §9) and checks
linkage and sequence continuity. Honest limit, stated in the E0.1 record: a chain with no external
anchor cannot detect deletion of its *oldest* rows; the anchor is E7 (FR-GOV-04). Deleting the
*newest* row leaves the remaining chain valid until the next append or an anchor — also E7. A
truncation inside the verified window, any edited field or payload, and a broken link are all
detected.
"""

from __future__ import annotations

import hashlib
import re
import uuid
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Any

import psycopg
from psycopg.types.json import Jsonb

from .canonical import CanonicalError, canonical_json_bytes, canonical_timestamp
from .refusal import (
    CHAIN_BROKEN,
    CHAIN_HASH_MISMATCH,
    CHAIN_SEQ_GAP,
    EVENT_INVALID,
    Refusal,
)

DEFAULT_CHAIN_WINDOW = 100
MAX_PAYLOAD_BYTES = 8 * 1024
#: Serialises appenders so `prev_hash` is read and written as one step. A transaction-scoped
#: advisory lock, not LOCK TABLE: the runtime role deliberately has no UPDATE/DELETE/TRUNCATE
#: privilege on the log, and PostgreSQL requires one of those for a table lock.
APPEND_LOCK_KEY = 1_091_540_833

EVENT_TYPE_PATTERN = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$")
DATA_CLASSES = frozenset({"public", "internal", "confidential", "restricted"})


@dataclass(frozen=True)
class Event:
    seq: int
    event_id: str
    at: datetime
    type: str
    schema_version: int
    actor: str
    data_class: str
    payload: dict[str, Any]
    prev_hash: str | None
    hash: str
    task_id: str | None = None
    run_id: str | None = None
    step_id: str | None = None
    attempt_id: str | None = None
    effect_id: str | None = None

    def envelope(self) -> dict[str, Any]:
        """The hashed envelope: every field except ``hash``; ``None`` is omitted."""
        fields: dict[str, Any] = {
            "seq": self.seq,
            "event_id": self.event_id,
            "at": canonical_timestamp(self.at),
            "type": self.type,
            "schema_version": self.schema_version,
            "actor": self.actor,
            "data_class": self.data_class,
            "payload": self.payload,
            "prev_hash": self.prev_hash,
            "task_id": self.task_id,
            "run_id": self.run_id,
            "step_id": self.step_id,
            "attempt_id": self.attempt_id,
            "effect_id": self.effect_id,
        }
        return {key: value for key, value in fields.items() if value is not None}


@dataclass(frozen=True)
class ChainStatus:
    tip_seq: int | None
    tip_hash: str | None
    verified: int


def compute_hash(prev_hash: str | None, envelope: dict[str, Any]) -> str:
    prefix = (prev_hash or "").encode("utf-8")
    body = canonical_json_bytes(envelope)
    return hashlib.sha256(prefix + body).hexdigest()


def _truncate_to_milliseconds(value: datetime) -> datetime:
    return value.replace(microsecond=(value.microsecond // 1000) * 1000)


def _validate(
    *, event_type: str, actor: str, data_class: str, schema_version: int, payload: dict[str, Any]
) -> None:
    if not EVENT_TYPE_PATTERN.match(event_type):
        raise Refusal(
            EVENT_INVALID,
            f"event type {event_type!r} is not one of the catalogue's dotted types "
            f"(events.md §3; `agent.session.started` is a valid three-segment type)",
        )
    if not (
        actor in {"system", "policy", "operator"}
        or re.fullmatch(r"(human|agent|external):\S+", actor)
    ):
        raise Refusal(EVENT_INVALID, f"event actor {actor!r} is not one of the envelope's actor forms")
    if data_class not in DATA_CLASSES:
        raise Refusal(EVENT_INVALID, f"event data_class {data_class!r} is not one of {sorted(DATA_CLASSES)}")
    if not isinstance(schema_version, int) or isinstance(schema_version, bool) or schema_version < 1:
        raise Refusal(EVENT_INVALID, "event schema_version must be an integer >= 1")
    if not isinstance(payload, dict):
        raise Refusal(EVENT_INVALID, "event payload must be an object")
    try:
        encoded = canonical_json_bytes(payload)
    except CanonicalError as exc:
        raise Refusal(EVENT_INVALID, f"event payload cannot be canonicalised: {exc}") from exc
    if len(encoded) > MAX_PAYLOAD_BYTES:
        raise Refusal(
            EVENT_INVALID,
            f"event payload is {len(encoded)} bytes; the cap is {MAX_PAYLOAD_BYTES} (events.md §2)",
            detail="put the large value in an artifact and reference it from the payload",
        )


def _row_to_event(row: dict[str, Any]) -> Event:
    return Event(
        seq=row["seq"],
        event_id=str(row["event_id"]),
        at=row["at"],
        type=row["type"],
        schema_version=row["schema_version"],
        actor=row["actor"],
        data_class=row["data_class"],
        payload=row["payload"],
        prev_hash=row["prev_hash"],
        hash=row["hash"],
        task_id=row["task_id"],
        run_id=row["run_id"],
        step_id=row["step_id"],
        attempt_id=row["attempt_id"],
        effect_id=row["effect_id"],
    )


def tip(conn: psycopg.Connection) -> tuple[int, str] | None:
    row = conn.execute("SELECT seq, hash FROM event ORDER BY seq DESC LIMIT 1").fetchone()
    return (row["seq"], row["hash"]) if row else None


def append(
    conn: psycopg.Connection,
    *,
    type: str,
    actor: str,
    payload: dict[str, Any],
    data_class: str = "internal",
    schema_version: int = 1,
    task_id: str | None = None,
    run_id: str | None = None,
    step_id: str | None = None,
    attempt_id: str | None = None,
    effect_id: str | None = None,
    at: datetime | None = None,
) -> Event:
    """Append one event to the chain, inside the caller's transaction.

    The transaction-scoped advisory lock serialises appenders so ``prev_hash`` is read and written
    as one step; E0 runs a single writer (D-042), and the lock costs nothing at that concurrency.
    """
    if conn.autocommit:
        raise Refusal(
            EVENT_INVALID,
            "an event must be appended inside a transaction: the state change and its event "
            "commit together (data-model.md §10 invariant 1)",
        )
    _validate(
        event_type=type,
        actor=actor,
        data_class=data_class,
        schema_version=schema_version,
        payload=payload,
    )
    conn.execute("SELECT pg_advisory_xact_lock(%s)", (APPEND_LOCK_KEY,))
    previous = tip(conn)
    # The position comes from the committed chain, not from a sequence: sequence values survive a
    # rollback and would leave a gap that the next start reads as a P0 (see the module docstring).
    seq = previous[0] + 1 if previous else 1
    event = Event(
        seq=seq,
        event_id=str(uuid.uuid4()),
        at=_truncate_to_milliseconds(at or datetime.now(UTC)),
        type=type,
        schema_version=schema_version,
        actor=actor,
        data_class=data_class,
        payload=payload,
        prev_hash=previous[1] if previous else None,
        hash="",
        task_id=task_id,
        run_id=run_id,
        step_id=step_id,
        attempt_id=attempt_id,
        effect_id=effect_id,
    )
    event = replace(event, hash=compute_hash(event.prev_hash, event.envelope()))
    conn.execute(
        """
        INSERT INTO event (
            seq, event_id, at, type, schema_version,
            task_id, run_id, step_id, attempt_id, effect_id,
            actor, data_class, payload, prev_hash, hash
        ) VALUES (
            %(seq)s, %(event_id)s, %(at)s, %(type)s, %(schema_version)s,
            %(task_id)s, %(run_id)s, %(step_id)s, %(attempt_id)s, %(effect_id)s,
            %(actor)s, %(data_class)s, %(payload)s, %(prev_hash)s, %(hash)s
        )
        """,
        {
            "seq": event.seq,
            "event_id": event.event_id,
            "at": event.at,
            "type": event.type,
            "schema_version": event.schema_version,
            "task_id": event.task_id,
            "run_id": event.run_id,
            "step_id": event.step_id,
            "attempt_id": event.attempt_id,
            "effect_id": event.effect_id,
            "actor": event.actor,
            "data_class": event.data_class,
            "payload": Jsonb(event.payload),
            "prev_hash": event.prev_hash,
            "hash": event.hash,
        },
    )
    return event


def verify_tail(conn: psycopg.Connection, limit: int = DEFAULT_CHAIN_WINDOW) -> ChainStatus:
    """Verify the last ``limit`` links: sequence continuity, linkage and hashes."""
    rows = conn.execute(
        "SELECT * FROM event ORDER BY seq DESC LIMIT %s", (limit + 1,)
    ).fetchall()
    if not rows:
        return ChainStatus(tip_seq=None, tip_hash=None, verified=0)

    rows.reverse()
    context = None
    if len(rows) == limit + 1:
        context = rows[0]
        rows = rows[1:]

    previous = context
    for row in rows:
        event = _row_to_event(row)
        if previous is not None:
            expected_seq = previous["seq"] + 1
            if event.seq != expected_seq:
                raise Refusal(
                    CHAIN_SEQ_GAP,
                    f"event chain gap at seq {event.seq}: expected seq {expected_seq}",
                    detail="rows were deleted or the sequence was rewound; the chain is a P0, refuse and restore",
                )
            if event.prev_hash != previous["hash"]:
                raise Refusal(
                    CHAIN_BROKEN,
                    f"event chain break at seq {event.seq}: prev_hash does not match seq {expected_seq}'s hash",
                    detail="the link was edited or a row was replaced; the chain is a P0",
                )
        elif event.seq == 1:
            if event.prev_hash is not None:
                raise Refusal(
                    CHAIN_BROKEN,
                    "event chain break at seq 1: prev_hash must be NULL",
                )
        else:
            raise Refusal(
                CHAIN_SEQ_GAP,
                f"event chain gap: the oldest row is seq {event.seq}, not seq 1",
                detail="rows were deleted at the head of the chain; restore from backup",
            )

        try:
            recomputed = compute_hash(event.prev_hash, event.envelope())
        except CanonicalError as exc:
            raise Refusal(
                EVENT_INVALID,
                f"event seq {event.seq} holds a value with no canonical form: {exc}",
            ) from exc
        if recomputed != event.hash:
            raise Refusal(
                CHAIN_HASH_MISMATCH,
                f"event chain break at seq {event.seq}: stored hash does not match the envelope",
                detail="the event's content was edited after it was written; the chain is a P0",
            )
        previous = row

    last = rows[-1] if rows else context
    assert last is not None
    return ChainStatus(tip_seq=last["seq"], tip_hash=last["hash"], verified=len(rows))
