"""The audit export: one task's packet, content-addressed, and re-verified on read.

Normative sources: ``design/data-model.md`` §4 ("a task's audit packet is exportable at any time",
FR-HIT-08), §3.7 (an ``audit_export`` artifact is content-addressed and never edited), §10
invariants 5 and 6 (an artifact's sha256 matches its bytes; an event's ``prev_hash`` equals the
previous row's ``hash``); ``design/E0-handoff-brief.md`` AC-E0-14 (the export opens and re-verifies,
with actor/time/hash on every gate record); ``design/threat-model.md`` TH-28.

What "re-verifies on read" means here, mechanically:

1. the artifact's bytes hash to the ``sha256`` stored on its row;
2. every event in the packet re-hashes to the ``hash`` the chain stores, and that row still exists;
3. the packet's events are in strictly increasing sequence order;
4. every artifact the packet references still exists, and its bytes still hash to its row;
5. the packet's chain tip still exists with the recorded hash;
6. the task row the packet names still exists with the same immutable fields (``task_key``,
   ``base_commit``, the request/acceptance refs and ``created_at``).

The task's *state* is allowed to have moved on: the packet is a snapshot of a moment, and re-
verification proves it is the same moment, not that nothing happened since. E0 has no
``gate.completed`` rows yet (gates are E1); every record the packet does hold carries actor, time
and hash, which is what TH-28 will measure on the E0 set.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any

import psycopg

from . import eventlog, paths
from .artifacts import ArtifactRef
from .artifacts import register as register_artifact
from .canonical import canonical_json_bytes, canonical_timestamp
from .refusal import ARTIFACT_INVALID, CHAIN_HASH_MISMATCH, EVENT_INVALID, Refusal

PACKET_VERSION = "e0.2-audit-1"

_TASK_FIELDS: tuple[str, ...] = (
    "id",
    "task_key",
    "kind",
    "parent_task_id",
    "depends_on",
    "project_id",
    "repo_id",
    "base_commit",
    "request_ref",
    "acceptance_ref",
    "task_class",
    "admission_path",
    "readiness_state",
    "size_est",
    "size_actual",
    "risk_tier",
    "risk_reason",
    "risk_escalated_by",
    "data_class",
    "lane_set",
    "delivery_target",
    "cost_cap_usd",
    "wall_cap_s",
    "human_cap_min",
    "stop_rule",
    "state",
    "park_reason",
    "outcome",
    "policy_version",
    "workflow_version",
    "owner_id",
    "created_at",
    "updated_at",
    "closed_at",
)

#: The task fields a packet may not disagree with the live row about (the record is immutable).
_IMMUTABLE_TASK_FIELDS: tuple[str, ...] = (
    "id",
    "task_key",
    "base_commit",
    "request_ref",
    "acceptance_ref",
    "created_at",
)

#: The evidence set an approval is bound to (E0.4). Design decision, recorded in
#: docs/e0.4-policy-approval-and-drill.md: the packet is a *rendering* — it embeds its own
#: generation time, the chain tip, the task's current state and the export artifact itself, all of
#: which move for reasons that are not evidence. The hash an approval stores is therefore the hash
#: of the evidence set: the task's decision-relevant fields, its events **without** the approval
#: records, and its substantive artifacts (renderings excluded).
_APPROVAL_EVIDENCE_TASK_FIELDS: tuple[str, ...] = (
    "id",
    "task_key",
    "kind",
    "parent_task_id",
    "depends_on",
    "project_id",
    "repo_id",
    "base_commit",
    "request_ref",
    "acceptance_ref",
    "task_class",
    "admission_path",
    "readiness_state",
    "size_est",
    "risk_tier",
    "risk_reason",
    "risk_escalated_by",
    "data_class",
    "lane_set",
    "delivery_target",
    "cost_cap_usd",
    "wall_cap_s",
    "human_cap_min",
    "stop_rule",
    "created_at",
)
APPROVAL_EVENT_PREFIX = "approval."
#: Events that are bookkeeping, not evidence: a task transitioning (parking at the gate,
#: resuming, being claimed) must NOT change the evidence an approval is bound to. The
#: review found that a park after a request made the approval stale immediately.
NON_EVIDENCE_EVENTS: tuple[str, ...] = ("task.transitioned",)
#: Artifact kinds that are renderings of the record, never evidence of the change.
RENDERING_ARTIFACT_KINDS: tuple[str, ...] = ("audit_export", "packet")

_EVENT_FIELDS: tuple[str, ...] = (
    "seq",
    "event_id",
    "at",
    "type",
    "schema_version",
    "actor",
    "data_class",
    "task_id",
    "run_id",
    "step_id",
    "attempt_id",
    "effect_id",
    "payload",
    "prev_hash",
    "hash",
)

_ARTIFACT_FIELDS: tuple[str, ...] = (
    "id",
    "scope",
    "kind",
    "data_class",
    "uri",
    "sha256",
    "bytes",
    "media_type",
    "redaction_state",
    "retention_class",
    "created_at",
    "expires_at",
)


@dataclass(frozen=True)
class ExportResult:
    artifact: ArtifactRef
    task_id: str
    events: int
    artifacts: int
    chain_tip: int | None
    chain_tip_hash: str | None
    verified: bool


@dataclass(frozen=True)
class VerifyResult:
    artifact_id: str
    task_id: str | None
    events: int
    artifacts: int
    gate_records: int
    chain_tip: int | None
    notes: tuple[str, ...]


def _jsonable(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, datetime):
        return canonical_timestamp(value)
    if isinstance(value, Decimal):
        return f"{value:.4f}"
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    raise TypeError(f"{type(value).__name__} has no canonical form in an audit packet")


def _project(row: dict[str, Any], fields: tuple[str, ...]) -> dict[str, Any]:
    return {field: _jsonable(row[field]) for field in fields if row.get(field) is not None}


def _envelope_from_event(event: dict[str, Any]) -> dict[str, Any]:
    return {
        key: event[key]
        for key in event
        if key != "hash" and event[key] is not None
    }


def build_packet(conn: psycopg.Connection, task_id: str) -> dict[str, Any]:
    """The packet for one task: row, every event, artifact refs and the chain tail."""
    task = conn.execute("SELECT * FROM task WHERE id = %s", (task_id,)).fetchone()
    if task is None:
        raise Refusal(ARTIFACT_INVALID, f"task {task_id} does not exist, so it has no audit packet")
    events = conn.execute(
        "SELECT * FROM event WHERE task_id = %s ORDER BY seq", (task_id,)
    ).fetchall()
    artifacts = conn.execute(
        "SELECT * FROM artifact WHERE task_id = %s AND redaction_state <> 'quarantined' "
        "ORDER BY created_at, id",
        (task_id,),
    ).fetchall()
    tip = eventlog.tip(conn)
    return {
        "packet_version": PACKET_VERSION,
        "generated_at": canonical_timestamp(datetime.now(UTC)),
        "task": _project(task, _TASK_FIELDS),
        "events": [_project(row, _EVENT_FIELDS) for row in events],
        "artifacts": [_project(row, _ARTIFACT_FIELDS) for row in artifacts],
        "chain": {
            "tip_seq": tip[0] if tip else None,
            "tip_hash": tip[1] if tip else None,
            "events_in_packet": len(events),
        },
    }


def build_evidence(conn: psycopg.Connection, task_id: str) -> dict[str, Any]:
    """The approval evidence set: what a human's decision is bound to (see the module constant)."""
    task = conn.execute("SELECT * FROM task WHERE id = %s", (task_id,)).fetchone()
    if task is None:
        raise Refusal(ARTIFACT_INVALID, f"task {task_id} does not exist, so it has no evidence set")
    events = conn.execute(
        "SELECT seq, type, at, actor, data_class, payload, prev_hash, hash FROM event "
        "WHERE task_id = %s AND type NOT LIKE %s AND type <> ALL(%s) ORDER BY seq",
        (task_id, f"{APPROVAL_EVENT_PREFIX}%", list(NON_EVIDENCE_EVENTS)),
    ).fetchall()
    artifacts = conn.execute(
        "SELECT id, kind, data_class, uri, sha256, bytes FROM artifact "
        "WHERE task_id = %s AND kind <> ALL(%s) AND redaction_state <> 'quarantined' ORDER BY id",
        (task_id, list(RENDERING_ARTIFACT_KINDS)),
    ).fetchall()
    return {
        "task": _project(task, _APPROVAL_EVIDENCE_TASK_FIELDS),
        "events": [
            {
                "seq": event["seq"],
                "type": event["type"],
                "at": canonical_timestamp(event["at"]),
                "actor": event["actor"],
                "data_class": event["data_class"],
                "payload": _jsonable(event["payload"]),
                "prev_hash": event["prev_hash"],
                "hash": event["hash"],
            }
            for event in events
        ],
        "artifacts": [
            {key: _jsonable(artifact[key]) for key in ("id", "kind", "data_class", "uri", "sha256", "bytes")}
            for artifact in artifacts
        ],
    }


def approval_evidence_hash(conn: psycopg.Connection, task_id: str) -> str:
    """The evidence hash an approval row stores and ``approval check`` recomputes."""
    return hashlib.sha256(canonical_json_bytes(build_evidence(conn, task_id))).hexdigest()


def export(conn: psycopg.Connection, task_id: str) -> ExportResult:
    """Write the packet as a content-addressed artifact and re-verify it before returning.

    The caller commits. The bytes are written by `artifacts.register`; the row and the bytes are
    one restore unit (data-model.md §9).
    """
    packet = build_packet(conn, task_id)
    content = canonical_json_bytes(packet)
    artifact = register_artifact(
        conn,
        content,
        kind="audit_export",
        scope="task",
        data_class=packet["task"]["data_class"],
        media_type="application/json",
        task_id=task_id,
        retention_class="task",
    )
    # Fail closed: an export that does not re-verify is not an export.
    verified = verify(conn, artifact.id)
    return ExportResult(
        artifact=artifact,
        task_id=task_id,
        events=verified.events,
        artifacts=verified.artifacts,
        chain_tip=verified.chain_tip,
        chain_tip_hash=packet["chain"]["tip_hash"],
        verified=True,
    )


def _read_artifact_bytes(uri: str) -> bytes:
    path = paths.aut_home() / Path(uri)
    try:
        return path.read_bytes()
    except OSError as exc:
        raise Refusal(
            ARTIFACT_INVALID,
            f"the artifact's bytes are unreadable at {path}: {exc.strerror or exc}",
            detail="content-addressed bytes are the record; restore them from the backup",
        ) from exc


def verify(conn: psycopg.Connection, artifact_id: str) -> VerifyResult:
    """Re-verify one audit artifact on read. Raises a coded refusal on any mismatch."""
    row = conn.execute("SELECT * FROM artifact WHERE id = %s", (artifact_id,)).fetchone()
    if row is None:
        raise Refusal(ARTIFACT_INVALID, f"artifact {artifact_id} does not exist")
    if row["kind"] != "audit_export":
        raise Refusal(
            ARTIFACT_INVALID,
            f"artifact {artifact_id} is a {row['kind']!r} artifact, not an audit_export",
        )
    if row["redaction_state"] == "quarantined":
        raise Refusal(
            ARTIFACT_INVALID,
            f"artifact {artifact_id} is quarantined: a secret-shaped finding makes it unusable as "
            "evidence",
            detail=(
                "the incident is recorded; a quarantined packet is excluded from the evidence set "
                "(data-model.md §6) and is never re-verified as an export"
            ),
        )
    content = _read_artifact_bytes(row["uri"])
    digest = hashlib.sha256(content).hexdigest()
    if digest != row["sha256"]:
        raise Refusal(
            ARTIFACT_INVALID,
            f"artifact {artifact_id}: its bytes hash to {digest[:16]}… but its row says "
            f"{row['sha256'][:16]}… (data-model.md §10 invariant 5)",
        )
    try:
        packet = json.loads(content)
    except json.JSONDecodeError as exc:
        raise Refusal(ARTIFACT_INVALID, f"artifact {artifact_id} does not hold JSON: {exc}") from exc
    return verify_packet(conn, packet, artifact_id=artifact_id)


def verify_packet(
    conn: psycopg.Connection, packet: dict[str, Any], *, artifact_id: str = "(packet)"
) -> VerifyResult:
    """Re-verify a packet's content against the live store and the chain."""
    if not isinstance(packet, dict) or packet.get("packet_version") != PACKET_VERSION:
        raise Refusal(
            EVENT_INVALID,
            f"{artifact_id}: not an audit packet of version {PACKET_VERSION}",
        )
    task = packet.get("task")
    events = packet.get("events")
    artifacts = packet.get("artifacts")
    chain = packet.get("chain")
    if not isinstance(task, dict) or not isinstance(events, list) or not isinstance(
        artifacts, list
    ) or not isinstance(chain, dict):
        raise Refusal(EVENT_INVALID, f"{artifact_id}: the packet is missing one of task/events/artifacts/chain")

    task_id = task.get("id")
    live_task = conn.execute("SELECT * FROM task WHERE id = %s", (task_id,)).fetchone()
    if live_task is None:
        raise Refusal(
            CHAIN_HASH_MISMATCH, f"{artifact_id}: the packet names task {task_id}, which does not exist"
        )
    for field in _IMMUTABLE_TASK_FIELDS:
        live_value = _jsonable(live_task[field])
        packet_value = task.get(field)
        if live_value != packet_value:
            raise Refusal(
                CHAIN_HASH_MISMATCH,
                f"{artifact_id}: task {task_id} field {field} differs from the live row "
                f"({packet_value!r} != {live_value!r})",
            )

    notes: list[str] = []
    if live_task["state"] != task.get("state"):
        notes.append(
            f"the task's state moved on since the export ({task.get('state')} -> {live_task['state']})"
        )

    previous_seq: int | None = None
    gate_records = 0
    for event in events:
        if not isinstance(event, dict):
            raise Refusal(EVENT_INVALID, f"{artifact_id}: an event in the packet is not an object")
        for required in ("seq", "type", "actor", "at", "hash", "prev_hash"):
            if required not in event and not (required == "prev_hash" and event.get("seq") == 1):
                raise Refusal(
                    EVENT_INVALID,
                    f"{artifact_id}: event {event.get('seq')} has no {required} (AC-E0-14)",
                )
        seq = event["seq"]
        if previous_seq is not None and seq <= previous_seq:
            raise Refusal(
                EVENT_INVALID,
                f"{artifact_id}: the packet's events are not in increasing sequence order at {seq}",
            )
        previous_seq = seq
        try:
            recomputed = eventlog.compute_hash(event.get("prev_hash"), _envelope_from_event(event))
        except Exception as exc:  # noqa: BLE001 - any non-canonical value is a broken packet
            raise Refusal(EVENT_INVALID, f"{artifact_id}: event {seq} cannot be re-hashed: {exc}") from exc
        if recomputed != event["hash"]:
            raise Refusal(
                CHAIN_HASH_MISMATCH,
                f"{artifact_id}: event {seq} does not re-hash to its recorded hash "
                "(the packet's content was edited)",
            )
        live = conn.execute(
            "SELECT hash, type, actor, at, payload FROM event WHERE seq = %s", (seq,)
        ).fetchone()
        if live is None:
            raise Refusal(
                CHAIN_HASH_MISMATCH,
                f"{artifact_id}: event {seq} is in the packet but not in the live log",
            )
        if live["hash"] != event["hash"]:
            raise Refusal(
                CHAIN_HASH_MISMATCH,
                f"{artifact_id}: event {seq}'s hash differs between the packet and the live log",
            )
        if event["type"] == "gate.completed":
            gate_records += 1

    for artifact in artifacts:
        if not isinstance(artifact, dict) or "id" not in artifact or "sha256" not in artifact:
            raise Refusal(EVENT_INVALID, f"{artifact_id}: an artifact entry has no id or sha256")
        live = conn.execute(
            "SELECT sha256, bytes, uri FROM artifact WHERE id = %s", (artifact["id"],)
        ).fetchone()
        if live is None:
            raise Refusal(
                ARTIFACT_INVALID,
                f"{artifact_id}: artifact {artifact['id']} is in the packet but not in the store",
            )
        if live["sha256"] != artifact["sha256"]:
            raise Refusal(
                ARTIFACT_INVALID,
                f"{artifact_id}: artifact {artifact['id']}'s hash differs from the store",
            )
        content = _read_artifact_bytes(live["uri"])
        if hashlib.sha256(content).hexdigest() != live["sha256"]:
            raise Refusal(
                ARTIFACT_INVALID,
                f"{artifact_id}: artifact {artifact['id']}'s bytes no longer hash to its row",
            )

    tip_seq = chain.get("tip_seq")
    tip_hash = chain.get("tip_hash")
    if tip_seq is not None:
        live_tip = conn.execute("SELECT hash FROM event WHERE seq = %s", (tip_seq,)).fetchone()
        if live_tip is None or live_tip["hash"] != tip_hash:
            raise Refusal(
                CHAIN_HASH_MISMATCH,
                f"{artifact_id}: the packet's chain tip seq {tip_seq} does not match the live log",
            )

    return VerifyResult(
        artifact_id=artifact_id,
        task_id=str(task_id),
        events=len(events),
        artifacts=len(artifacts),
        gate_records=gate_records,
        chain_tip=tip_seq,
        notes=tuple(notes),
    )
