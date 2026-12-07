"""The approval record — I-7 ``Hitl/v1``: request, decide, invalidate, check.

Normative sources: ``design/interfaces.md`` §8 (the contract and its invariants),
``design/data-model.md`` §3.6 (the ``approval`` table and its rules), §5 (``autonomy.yaml``),
``design/state-machine.md`` §5 ("one approval per open gate", "silence is never consent"),
``design/events.md`` §5.3 (``approval.requested`` / ``approval.decided``) and §4
(``approval.invalidated``), ``design/autonomy-gate-matrix.md`` §6.1–§6.2 (presentation tiers and the
record), D-008/D-017/D-047, and AM-002 §2–§6 (the gate-side ``RQ-11`` and the recorded
``reviewer_unavailable`` act).

What this module guarantees:

- **One row per gate request, terminal once decided** — the partial unique index on
  ``(task_id, gate) WHERE decision IS NULL`` is the enforcement; a second request while one is open is
  a ``conflict``, never a second row.
- **The presentation tier is derived, never chosen**: `batch` at RSK0–RSK1, `packet` at RSK2–RSK3,
  `out_of_band` at RSK4 (``autonomy.yaml`` ``approval_tier``).
- **A decision is bound to what the human saw**: a one-line reason, and a ``shown_evidence_hash`` and
  ``shown_policy_version`` that must equal the row's. A decision without them cannot be recorded, and
  a decision on a row whose policy version has moved on is refused.
- **No expiry, no expiry job** (D-047): nothing in this module reads a clock to invalidate. An
  approval is invalid only when it was invalidated, when the evidence digest moved, or when the
  config's ``policy_version`` moved. **Silence holds**: an undecided request changes nothing and the
  task stays parked.
- **A stale approval is never reused**: the caller re-requests (a new row), and the old row stays as
  the record. ``invalidate()`` records the cause; it never rewrites the decision.
- **A self-change is never approved by the platform**: nothing here writes policy.

Two readings are recorded rather than invented (docs/e0.4-policy-approval-and-drill.md):

1. ``evidence_hash`` is the hash of the **evidence set** (``audit.approval_evidence_hash``), not of
   the rendered packet artifact's bytes: the packet embeds its generation time, the chain tip, the
   task's state and the export artifact, so a literal packet hash would be stale the moment the
   request was recorded. ``packet_ref`` still names the rendered ``audit_export``, whose own sha256
   re-verifies on read.
2. ``invalidate()`` applies to a decided row (the event's meaning: "evidence/policy changed **after a
   decision**"). An open request that is superseded is closed with a recorded decision — ``stop`` or
   ``reject`` — because the partial unique index keeps one open row per gate; deciding it ``stop`` is
   not reusing it. An ``approve`` on an invalidated row is refused.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import psycopg

from . import audit, eventlog, lifecycle
from .artifacts import register as register_artifact
from .canonical import canonical_json_bytes, canonical_timestamp
from .policy import PolicyTable
from .refusal import (
    CONFLICT,
    POLICY_DENIED,
    PROTOCOL,
    Refusal,
)

GATES: tuple[str, ...] = (
    "intake_triage",
    "plan",
    "change",
    "merge",
    "first_run",
    "memory_promote",
    "policy_change",
    "budget_raise",
)
DECISIONS: tuple[str, ...] = ("approve", "reject", "request_change", "stop")
SURFACES: tuple[str, ...] = ("cli", "board", "out_of_band", "notification")
#: Where an approval may be *decided*. FR-HIT-07: a decision needs a surface that can display the
#: diff; `notification` can raise a request and can never carry a decision.
DECISION_SURFACES: tuple[str, ...] = ("cli", "board", "out_of_band")
CAUSES: tuple[str, ...] = ("diff_change", "policy_change", "evidence_change")
REVIEWER_MODES: tuple[str, ...] = ("owner", "agent", "absent")
#: The one refusal code the gate-side path records (AM-002 §3, §6).
RQ_11 = "RQ-11"


@dataclass(frozen=True)
class RequestResult:
    approval_id: str
    task_id: str
    gate: str
    tier: str
    evidence_hash: str
    policy_version: str
    packet_ref: str
    requested_at: datetime
    event_seq: int


@dataclass(frozen=True)
class DecideResult:
    approval_id: str
    task_id: str
    gate: str
    decision: str
    decided_by: str
    decided_at: datetime
    reason: str
    spent_minutes: int | None
    surface: str
    override_of: str | None
    event_seq: int


@dataclass(frozen=True)
class InvalidateResult:
    approval_id: str
    cause: str
    old_value: str
    new_value: str | None
    replayed: bool
    event_seq: int | None = None


@dataclass(frozen=True)
class CheckResult:
    approval_id: str
    task_id: str
    gate: str
    decision: str | None
    invalidated_by: str | None
    evidence_hash: str
    current_evidence_hash: str
    evidence_current: bool
    policy_version: str
    current_policy_version: str
    policy_current: bool
    requested_at: datetime
    age_days: int
    task_state: str
    valid: bool
    reasons: tuple[str, ...]

    def render(self) -> str:
        state = "valid" if self.valid else "NOT valid"
        lines = [
            f"approval      {self.approval_id}  gate {self.gate}  decision {self.decision or '(none)'}",
            f"task          {self.task_id}  state {self.task_state}",
            f"validity      {state}",
            f"age           {self.age_days} day(s) since request (age is never a factor, D-047)",
            f"evidence      {self.evidence_hash[:16]}… "
            f"{'current' if self.evidence_current else 'CHANGED -> ' + self.current_evidence_hash[:16] + '…'}",
            f"policy        {self.policy_version} "
            f"{'current' if self.policy_current else 'CHANGED -> ' + self.current_policy_version}",
        ]
        if self.invalidated_by:
            lines.append(f"invalidated   by {self.invalidated_by}")
        for reason in self.reasons:
            lines.append(f"reason        {reason}")
        return "\n".join(lines)


@dataclass(frozen=True)
class ReviewUnavailableResult:
    task_id: str
    reviewer_mode: str
    evidence_ref: str
    refusal_event_seq: int
    transition_event_seq: int | None
    task_state: str
    outcome: str | None
    tier: str
    task_class: str
    what_would_unblock: str


def _row(conn: psycopg.Connection, approval_id: str) -> dict[str, Any]:
    row = conn.execute("SELECT * FROM approval WHERE id = %s", (approval_id,)).fetchone()
    if row is None:
        raise Refusal(CONFLICT, f"approval {approval_id} does not exist")
    return row


def _next_approval_id(conn: psycopg.Connection, task_id: str) -> str:
    row = conn.execute(
        "SELECT COALESCE(MAX(CAST(substring(id FROM 10 FOR 2) AS integer)), 0) + 1 AS n "
        "FROM approval WHERE task_id = %s",
        (task_id,),
    ).fetchone()
    return f"P-{task_id.removeprefix('T-')}-{row['n']:02d}"


def request(
    conn: psycopg.Connection,
    task_id: str,
    gate: str,
    *,
    table: PolicyTable,
    requested_by: str = "system",
) -> RequestResult:
    """Open one approval for ``(task_id, gate)``: a row, its packet artifact and the event.

    The tier comes from the task's risk tier; ``packet_ref`` is a rendered ``audit_export`` artifact
    and ``evidence_hash`` is the evidence digest the decision will be bound to. The caller commits.
    """
    if conn.autocommit:
        raise Refusal(
            CONFLICT, "an approval request must run inside a transaction (data-model.md §10 invariant 1)"
        )
    if gate not in GATES:
        raise Refusal(PROTOCOL, f"gate {gate!r} is not one of {', '.join(GATES)}")
    if not _valid_actor(requested_by):
        raise Refusal(
            PROTOCOL,
            f"requested_by {requested_by!r} is not system, operator, human:<id>, agent:<role> or "
            "external:<service>",
        )
    task = conn.execute("SELECT * FROM task WHERE id = %s FOR UPDATE", (task_id,)).fetchone()
    if task is None:
        raise Refusal(CONFLICT, f"task {task_id} does not exist")
    if task["state"] == "closed":
        raise Refusal(CONFLICT, f"task {task_id} is closed; a closed task cannot open a gate")

    open_row = conn.execute(
        "SELECT id FROM approval WHERE task_id = %s AND gate = %s AND decision IS NULL",
        (task_id, gate),
    ).fetchone()
    if open_row is not None:
        raise Refusal(
            CONFLICT,
            f"task {task_id} already has an undecided {gate} approval ({open_row['id']})",
            detail=(
                "one approval per open gate (state-machine.md §5); decide it, or record it as stop and "
                "re-request if the evidence moved on"
            ),
        )

    tier = table.approval_tier(task["risk_tier"])
    exported = audit.export(conn, task_id)
    evidence_hash = audit.approval_evidence_hash(conn, task_id)
    approval_id = _next_approval_id(conn, task_id)
    requested_at = datetime.now(UTC)
    conn.execute(
        """
        INSERT INTO approval (
            id, task_id, gate, tier, requested_at, requested_by, evidence_hash, policy_version,
            packet_ref, surface
        ) VALUES (
            %(id)s, %(task_id)s, %(gate)s, %(tier)s, %(at)s, %(by)s, %(evidence)s, %(policy)s,
            %(packet_ref)s, 'cli'
        )
        """,
        {
            "id": approval_id,
            "task_id": task_id,
            "gate": gate,
            "tier": tier,
            "at": requested_at,
            "by": requested_by,
            "evidence": evidence_hash,
            "policy": table.policy_version,
            "packet_ref": exported.artifact.id,
        },
    )
    event = eventlog.append(
        conn,
        type="approval.requested",
        actor=requested_by,
        data_class=task["data_class"],
        task_id=task_id,
        payload={
            "approval_id": approval_id,
            "gate": gate,
            "tier": tier,
            "packet_ref": exported.artifact.id,
            "evidence_hash": evidence_hash,
            "policy_version": table.policy_version,
        },
    )
    return RequestResult(
        approval_id=approval_id,
        task_id=task_id,
        gate=gate,
        tier=tier,
        evidence_hash=evidence_hash,
        policy_version=table.policy_version,
        packet_ref=exported.artifact.id,
        requested_at=requested_at,
        event_seq=event.seq,
    )


def decide(
    conn: psycopg.Connection,
    approval_id: str,
    *,
    actor: str,
    decision: str,
    reason: str,
    shown_evidence_hash: str,
    shown_policy_version: str,
    spent_minutes: int,
    current_policy_version: str,
    surface: str = "cli",
    override_of: str | None = None,
) -> DecideResult:
    """Record the human decision. Terminal: a second decision on the row is a ``conflict``.

    The checks the review found missing run before the UPDATE:
    - the row is locked ``FOR UPDATE`` (two decisions cannot race);
    - the task is not closed;
    - the surface can display the diff (``notification`` cannot decide, FR-HIT-07);
    - ``current_policy_version`` is required, not optional (a caller cannot switch the check off);
    - an ``approve`` recomputes the **current** evidence digest: the shown hash must match the row
      *and* the evidence must not have moved since the request;
    - an ``approve`` on a ``code_review`` (RSK3) change gate is refused until a review can be
      recorded (AM-002 §4/§5): at E0 the only path is the recorded ``reviewer_unavailable`` → RQ-11;
    - ``spent_minutes`` is required: it is the human-minute ledger's only source (TH-01).
    """
    if conn.autocommit:
        raise Refusal(
            CONFLICT, "an approval decision must run inside a transaction (data-model.md §10 invariant 1)"
        )
    if decision not in DECISIONS:
        raise Refusal(PROTOCOL, f"decision {decision!r} is not one of {', '.join(DECISIONS)}")
    if surface not in DECISION_SURFACES:
        raise Refusal(
            PROTOCOL,
            f"surface {surface!r} cannot carry a decision: a decision needs a diff-capable surface "
            f"({', '.join(DECISION_SURFACES)}; FR-HIT-07)",
        )
    if not isinstance(reason, str) or not reason.strip():
        raise Refusal(PROTOCOL, "a decision requires a one-line reason (FR-HIT-01)")
    if "\n" in reason or "\r" in reason:
        raise Refusal(
            PROTOCOL,
            "the reason must be one line; put anything longer in the packet, not in the decision",
        )
    if not _valid_actor(actor) or not actor.startswith("human:"):
        raise Refusal(POLICY_DENIED, "only a recorded human decision is an approval (actor human:<id>)")
    if not isinstance(spent_minutes, int) or isinstance(spent_minutes, bool) or spent_minutes < 0:
        raise Refusal(
            PROTOCOL,
            "spent_minutes is required and cannot be negative: it is the human-minute ledger (TH-01)",
        )

    # Lock order: the task first, then the approval row — the same order `request()` and every
    # task mutator use. Locking the approval first and reading the task unlocked let a concurrent
    # retier/close commit between the read and the decision (the E0 review's finding).
    probe = conn.execute(
        "SELECT task_id FROM approval WHERE id = %s", (approval_id,)
    ).fetchone()
    if probe is None:
        raise Refusal(CONFLICT, f"approval {approval_id} does not exist")
    task = conn.execute(
        "SELECT * FROM task WHERE id = %s FOR UPDATE", (probe["task_id"],)
    ).fetchone()
    if task is None:
        raise Refusal(CONFLICT, f"task {probe['task_id']} does not exist")
    row = conn.execute(
        "SELECT * FROM approval WHERE id = %s FOR UPDATE", (approval_id,)
    ).fetchone()
    if row is None:
        raise Refusal(CONFLICT, f"approval {approval_id} does not exist")
    if row["task_id"] != task["id"]:
        raise Refusal(
            CONFLICT, f"approval {approval_id} does not belong to task {task['id']}"
        )
    if row["decision"] is not None:
        raise Refusal(
            CONFLICT,
            f"approval {approval_id} was already decided ({row['decision']}); an approval row is terminal",
        )
    if task["state"] == "closed":
        raise Refusal(
            CONFLICT,
            f"task {row['task_id']} is closed ({task['outcome']}); a closed task has no gate to decide",
        )
    if shown_evidence_hash != row["evidence_hash"]:
        raise Refusal(
            PROTOCOL,
            f"shown_evidence_hash does not match the request's evidence "
            f"({shown_evidence_hash[:16]}… != {row['evidence_hash'][:16]}…)",
            detail="a decision is bound to the evidence the human saw (FR-POL-03/04)",
        )
    if shown_policy_version != row["policy_version"]:
        raise Refusal(
            PROTOCOL,
            f"shown_policy_version {shown_policy_version} is not the request's {row['policy_version']}",
        )
    if current_policy_version != row["policy_version"]:
        if decision in ("approve", "request_change"):
            raise Refusal(
                CONFLICT,
                f"the policy version moved on ({row['policy_version']} -> {current_policy_version}); "
                "the approval is stale and is never reused",
                detail=(
                    "record it as stop or reject to dispose of it, then re-request a new row (T-19); "
                    "silence holds the task parked"
                ),
            )
    if decision in ("approve", "request_change"):
        if row["invalidated_by"]:
            raise Refusal(
                CONFLICT,
                f"approval {approval_id} was invalidated by {row['invalidated_by']}; it cannot be "
                "approved or moved to request_change",
                detail="a stale approval is never reused: re-request a new row",
            )
        current_evidence = audit.approval_evidence_hash(conn, row["task_id"])
        if current_evidence != row["evidence_hash"]:
            raise Refusal(
                CONFLICT,
                "the evidence moved on since the request: the approval is stale and is never reused",
                detail=(
                    f"shown {shown_evidence_hash[:16]}…, current {current_evidence[:16]}…; "
                    "invalidate it and re-request (T-19)"
                ),
            )
    if decision == "approve":
        if task["risk_tier"] == "RSK4":
            raise Refusal(
                CONFLICT,
                "an RSK4 task is out of scope in v1: no approval can be given (matrix §5.1–§5.2)",
                detail="A6a/A6b at RSK4 are ✖; RSK4 work does not run in the first release",
            )
        if row["gate"] == "change" and (
            task["risk_tier"] == "RSK3" or task["risk_escalated_by"] is not None
        ):
            raise Refusal(
                CONFLICT,
                "a code_review change cannot be approved: the review record is E2.1's",
                detail=(
                    "AM-002 §4/§5: RSK3, RSK4 and every fail-up (risk_escalated_by) change needs a "
                    "recorded review; at E0 the only path is the owner's reviewer_unavailable act, "
                    "which records RQ-11"
                ),
            )

    decided_at = datetime.now(UTC)
    conn.execute(
        """
        UPDATE approval
           SET decided_at = %(at)s, decided_by = %(by)s, decision = %(decision)s, reason = %(reason)s,
               spent_minutes = %(minutes)s, surface = %(surface)s, override_of = %(override)s
         WHERE id = %(id)s
        """,
        {
            "at": decided_at,
            "by": actor,
            "decision": decision,
            "reason": reason.strip(),
            "minutes": spent_minutes,
            "surface": surface,
            "override": override_of,
            "id": approval_id,
        },
    )
    payload: dict[str, Any] = {
        "approval_id": approval_id,
        "decision": decision,
        "decided_by": actor,
        "reason": reason.strip(),
        "spent_minutes": spent_minutes,
        "surface": surface,
    }
    if override_of:
        payload["override_of"] = override_of
    event = eventlog.append(
        conn,
        type="approval.decided",
        actor=actor,
        data_class=task["data_class"],
        task_id=row["task_id"],
        payload=payload,
    )
    return DecideResult(
        approval_id=approval_id,
        task_id=row["task_id"],
        gate=row["gate"],
        decision=decision,
        decided_by=actor,
        decided_at=decided_at,
        reason=reason.strip(),
        spent_minutes=spent_minutes,
        surface=surface,
        override_of=override_of,
        event_seq=event.seq,
    )


def invalidate(
    conn: psycopg.Connection,
    approval_id: str,
    *,
    cause: str,
    actor: str = "system",
    new_value: str | None = None,
) -> InvalidateResult:
    """Record that the evidence or the policy version changed. Never rewrites the decision."""
    if conn.autocommit:
        raise Refusal(CONFLICT, "an invalidation must run inside a transaction")
    if cause not in CAUSES:
        raise Refusal(PROTOCOL, f"cause {cause!r} is not one of {', '.join(CAUSES)}")
    if not _valid_actor(actor):
        raise Refusal(
            PROTOCOL,
            f"actor {actor!r} is not system, operator, human:<id>, agent:<role> or external:<service>",
        )
    row = conn.execute(
        "SELECT * FROM approval WHERE id = %s FOR UPDATE", (approval_id,)
    ).fetchone()
    if row is None:
        raise Refusal(CONFLICT, f"approval {approval_id} does not exist")
    field_name = "policy_version" if cause == "policy_change" else "evidence_hash"
    old_value = row["policy_version"] if field_name == "policy_version" else row["evidence_hash"]
    if row["invalidated_by"] is not None:
        return InvalidateResult(
            approval_id=approval_id,
            cause=row["invalidated_by"],
            old_value=old_value,
            new_value=new_value,
            replayed=True,
        )
    conn.execute(
        "UPDATE approval SET invalidated_by = %s, invalidated_at = now() WHERE id = %s",
        (cause, approval_id),
    )
    task = conn.execute("SELECT data_class FROM task WHERE id = %s", (row["task_id"],)).fetchone()
    event = eventlog.append(
        conn,
        type="approval.invalidated",
        actor=actor,
        data_class=task["data_class"] if task else "internal",
        task_id=row["task_id"],
        payload={
            key: value
            for key, value in {
                "approval_id": approval_id,
                "cause": cause,
                "field": field_name,
                "old": old_value,
                "new": new_value,
            }.items()
            if value is not None
        },
    )
    return InvalidateResult(
        approval_id=approval_id,
        cause=cause,
        old_value=old_value,
        new_value=new_value,
        replayed=False,
        event_seq=event.seq,
    )


def check(
    conn: psycopg.Connection,
    approval_id: str,
    *,
    table: PolicyTable,
) -> CheckResult:
    """Is this approval valid *now*? Read-only. Age is never an input (D-047)."""
    row = _row(conn, approval_id)
    task = conn.execute("SELECT state FROM task WHERE id = %s", (row["task_id"],)).fetchone()
    current_evidence = audit.approval_evidence_hash(conn, row["task_id"])
    evidence_current = row["evidence_hash"] == current_evidence
    policy_current = row["policy_version"] == table.policy_version
    age_days = max(
        0,
        int(
            (
                datetime.now(UTC) - row["requested_at"].astimezone(UTC)
            ).total_seconds()
            // 86400
        ),
    )
    reasons: list[str] = []
    task_open = task is not None and task["state"] != "closed"
    if task is None:
        reasons.append("the task does not exist")
    elif task["state"] == "closed":
        reasons.append("the task is closed (terminal): the approval has no action to authorise")
    if row["decision"] is None:
        reasons.append("undecided: silence holds the task; nothing proceeds (FR-HIT-09)")
    elif row["decision"] != "approve":
        reasons.append(f"the decision was {row['decision']!r}, not an approval")
    if row["invalidated_by"]:
        reasons.append(f"invalidated by {row['invalidated_by']}")
    if not evidence_current:
        reasons.append("the evidence set changed since the request (a new diff, gate record or artifact)")
    if not policy_current:
        reasons.append(
            f"the policy version moved on ({row['policy_version']} -> {table.policy_version})"
        )
    valid = (
        row["decision"] == "approve"
        and row["invalidated_by"] is None
        and evidence_current
        and policy_current
        and task_open
    )
    return CheckResult(
        approval_id=approval_id,
        task_id=row["task_id"],
        gate=row["gate"],
        decision=row["decision"],
        invalidated_by=row["invalidated_by"],
        evidence_hash=row["evidence_hash"],
        current_evidence_hash=current_evidence,
        evidence_current=evidence_current,
        policy_version=row["policy_version"],
        current_policy_version=table.policy_version,
        policy_current=policy_current,
        requested_at=row["requested_at"],
        age_days=age_days,
        task_state=task["state"] if task else "(gone)",
        valid=valid,
        reasons=tuple(reasons),
    )


def list_approvals(
    conn: psycopg.Connection,
    *,
    task_id: str | None = None,
    state: str = "all",
) -> list[dict[str, Any]]:
    """List approvals. ``state``: ``all``, ``open`` (undecided) or ``decided``."""
    where: list[str] = []
    params: list[Any] = []
    if task_id is not None:
        where.append("task_id = %s")
        params.append(task_id)
    if state == "open":
        where.append("decision IS NULL")
    elif state == "decided":
        where.append("decision IS NOT NULL")
    elif state != "all":
        raise Refusal(PROTOCOL, f"state {state!r} is not one of all, open, decided")
    clause = f" WHERE {' AND '.join(where)}" if where else ""
    return conn.execute(
        f"SELECT * FROM approval{clause} ORDER BY task_id, id", tuple(params)
    ).fetchall()


def reviewer_unavailable(
    conn: psycopg.Connection,
    task_id: str,
    *,
    reviewer_mode: str,
    reason: str,
    actor: str = "human:owner",
    what_would_unblock: str | None = None,
) -> ReviewUnavailableResult:
    """The owner's recorded act that turns a held ``code_review`` task into ``RQ-11``.

    AM-002 §3/§6: a ``code_review`` task whose review cannot be served **holds** at the change gate
    while the owner has not asserted he will not review it. This function is that assertion: it is an
    approval-adjacent fact with a timestamp, recorded in the catalogue's existing vocabulary —
    ``intake.refused`` with code ``RQ-11`` plus an evidence artifact — and the parked task then closes
    ``refused`` (T-24). No new table, no new event type.
    """
    if conn.autocommit:
        raise Refusal(CONFLICT, "the reviewer_unavailable act must run inside a transaction")
    if reviewer_mode not in REVIEWER_MODES:
        raise Refusal(PROTOCOL, f"reviewer mode {reviewer_mode!r} is not one of {', '.join(REVIEWER_MODES)}")
    if not _valid_actor(actor) or not actor.startswith("human:"):
        raise Refusal(
            POLICY_DENIED,
            "reviewer_unavailable is the owner's own assertion; an agent cannot record it (AM-002 §3)",
        )
    if not reason.strip():
        raise Refusal(PROTOCOL, "the reviewer_unavailable act needs a one-line reason")
    task = conn.execute("SELECT * FROM task WHERE id = %s FOR UPDATE", (task_id,)).fetchone()
    if task is None:
        raise Refusal(CONFLICT, f"task {task_id} does not exist")
    if task["risk_tier"] != "RSK3":
        raise Refusal(
            CONFLICT,
            f"task {task_id} is {task['risk_tier']}; the gate-side RQ-11 path is the code_review tier (RSK3)",
        )
    if task["state"] != "parked" or task["park_reason"] != "approval":
        raise Refusal(
            CONFLICT,
            f"task {task_id} is {task['state']}"
            + (f" ({task['park_reason']})" if task["park_reason"] else "")
            + "; the gate-side RQ-11 path applies to a task parked at the change gate",
        )
    # The act replaces the open change gate: AM-002 §3 is "at the change gate", so the gate must be
    # open, and a task may not close with an undecided approval left behind (the E0 review's
    # finding). Disposing the row as `stop` is the documented way to end a gate that cannot be
    # served; the task then closes `refused` below.
    open_row = conn.execute(
        "SELECT * FROM approval WHERE task_id = %s AND gate = 'change' AND decision IS NULL "
        "ORDER BY id LIMIT 1 FOR UPDATE",
        (task_id,),
    ).fetchone()
    if open_row is None:
        raise Refusal(
            CONFLICT,
            f"task {task_id} is parked at the approval gate but has no open change approval",
            detail=(
                "open the change gate first (steerme approval request), then record the "
                "reviewer_unavailable act"
            ),
        )
    unblock = what_would_unblock or (
        "an eligible reviewer lane, the owner's own review, or a switch to agent mode (AM-002 §3)"
    )
    # End the open gate as a recorded stop before the task closes: no undecided row survives a
    # terminal task (state-machine §4 T-20; one open row per gate).
    decide(
        conn,
        open_row["id"],
        actor=actor,
        decision="stop",
        reason="reviewer_unavailable: the owner recorded that no review can be served (RQ-11)",
        shown_evidence_hash=open_row["evidence_hash"],
        shown_policy_version=open_row["policy_version"],
        spent_minutes=0,
        current_policy_version=open_row["policy_version"],
        surface="cli",
    )
    record = {
        "code": RQ_11,
        "task_key": task["task_key"],
        "tier": task["risk_tier"],
        "task_class": task["task_class"],
        "reviewer_mode": reviewer_mode,
        "gate": "change",
        "recorded_by": actor,
        "recorded_at": canonical_timestamp(datetime.now(UTC)),
        "reason": reason.strip(),
        "what_would_unblock": unblock,
        "gate_side": True,
    }
    artifact = register_artifact(
        conn,
        canonical_json_bytes(record),
        kind="evidence",
        scope="task",
        data_class=task["data_class"],
        media_type="application/json",
        task_id=task_id,
    )
    refusal_event = eventlog.append(
        conn,
        type="intake.refused",
        actor=actor,
        data_class=task["data_class"],
        task_id=task_id,
        payload={
            "code": RQ_11,
            "decider_role": "owner",
            "decider_kind": "human",
            "field_or_hazard": (
                f"tier {task['risk_tier']} ({task['task_class']}) requires the code_review review "
                f"tier; reviewer mode {reviewer_mode} cannot be served"
            ),
            "what_would_unblock": unblock,
            "evidence_ref": artifact.id,
            "retryable": True,
            "task_key": task["task_key"],
            "task_class": task["task_class"],
            "tier": task["risk_tier"],
            "reviewer_mode": reviewer_mode,
            "reviewer_unavailable": True,
            "gate": "change",
        },
    )
    transition = lifecycle.perform(
        conn,
        task_id,
        "T-24",
        actor=actor,
        reason=f"RQ-11: reviewer mode {reviewer_mode} cannot be served and the owner recorded it",
        code=RQ_11,
        worktree="none",
    )
    after = conn.execute("SELECT state, outcome FROM task WHERE id = %s", (task_id,)).fetchone()
    return ReviewUnavailableResult(
        task_id=task_id,
        reviewer_mode=reviewer_mode,
        evidence_ref=artifact.id,
        refusal_event_seq=refusal_event.seq,
        transition_event_seq=transition.event_seq,
        task_state=after["state"],
        outcome=after["outcome"],
        tier=task["risk_tier"],
        task_class=task["task_class"],
        what_would_unblock=unblock,
    )


def _valid_actor(actor: str) -> bool:
    if actor in ("system", "policy", "operator"):
        return True
    return any(
        actor.startswith(prefix) and len(actor) > len(prefix)
        for prefix in ("human:", "agent:", "external:")
    )
