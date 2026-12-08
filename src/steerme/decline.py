"""Rejecting a change and sending it back — the owner's two other decisions (E1.6).

Normative sources: ``design/state-machine.md`` §4 **T-18** (``parked → closed(cancelled)``, "owner
stop, kill switch, budget cancel at 100 %"; the worktree action is recorded in the event) and **T-13**
(``parked → working``, "change approval ``request_change``, or a blocker finding"; repair rounds < 2),
§5 (a deny is an event **and** a refusal; silence holds), ``design/interfaces.md`` §8 (a decision is
bound to the evidence the human saw), ``design/E1-handoff-brief.md`` §3 E1.6 and §4 **AC-E1-19**
("accept / reject / request-change are recorded …; rollback = delete the worktree"), and §5.1's
recorded follow-on (a rejected change has an existing path: T-18, no new row).

Why a module rather than two CLI bodies: both acts are the *same* shape — an already-recorded human
decision, a coded transition and one more record that names what the decision did to the workspace —
and both must refuse to act on a promise. The decision row is the authority; the transition is its
consequence; the worktree action is recorded before it is performed.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import psycopg

from . import approvals, eventlog, lifecycle, policy, repairs, workspace
from .refusal import CONFLICT, PROTOCOL, Refusal

#: The gate a decline acts on. A reject is the change gate's disposition, never the plan's.
CHANGE_GATE = "change"
#: The decisions that dispose of a change against acceptance.
DECLINING_DECISIONS: tuple[str, ...] = ("reject", "stop")
REOPENING_DECISIONS: tuple[str, ...] = ("request_change",)


@dataclass(frozen=True)
class Decline:
    task_id: str
    approval_id: str
    decision: str
    from_state: str
    to_state: str
    outcome: str | None
    park_reason: str | None
    worktree_action: str
    worktree_released: bool
    worktree_path: str
    event_seq: int | None
    #: The funded rework cycle when the chain was spent (AM-004 §2), else ``None``.
    rework_cycle: int | None = None

    def render(self) -> str:
        lines = [
            f"task          {self.task_id}  {self.from_state} -> {self.to_state}"
            + (f" ({self.outcome})" if self.outcome else ""),
            f"decision      {self.decision}  (approval {self.approval_id})",
            f"worktree      {self.worktree_action}"
            + (f"  released {self.worktree_path}" if self.worktree_released else ""),
            f"event         seq {self.event_seq} (task.transitioned)",
        ]
        if self.outcome == "cancelled":
            lines.append(
                "rollback      the change is gone with its worktree; the owner's repository was never written"
            )
        elif self.rework_cycle:
            lines.append(
                f"next          rework cycle {self.rework_cycle}: one directed attempt (AM-004 §2)"
            )
        else:
            lines.append("next          the change goes back for a repair (1 + 2 substantive repairs)")
        return "\n".join(lines)


def _decision_row(
    conn: psycopg.Connection,
    task_id: str,
    approval_id: str,
    *,
    allowed: tuple[str, ...],
) -> dict[str, Any]:
    """The recorded decision this act implements — the authority, checked before anything moves."""
    if not isinstance(approval_id, str) or not approval_id.strip():
        raise Refusal(PROTOCOL, "the act names the approval decision it implements")
    row = conn.execute("SELECT * FROM approval WHERE id = %s", (approval_id,)).fetchone()
    if row is None:
        raise Refusal(CONFLICT, f"approval {approval_id} does not exist")
    if row["task_id"] != task_id:
        raise Refusal(CONFLICT, f"approval {approval_id} belongs to task {row['task_id']}, not {task_id}")
    if row["gate"] != CHANGE_GATE:
        raise Refusal(
            CONFLICT,
            f"approval {approval_id} is the {row['gate']!r} gate; only the change gate's decision "
            "disposes of a change",
        )
    if row["decision"] is None:
        raise Refusal(
            CONFLICT,
            f"approval {approval_id} is undecided: silence holds the task and nothing proceeds "
            "(FR-HIT-09)",
        )
    if row["decision"] not in allowed:
        raise Refusal(
            CONFLICT,
            f"approval {approval_id}'s decision is {row['decision']!r}, not one of "
            f"{', '.join(allowed)}: the decision is the authority for this act",
        )
    return row


def _human_record(
    conn: psycopg.Connection,
    *,
    task_id: str,
    approval_id: str,
    decision: str,
    reason: str,
    actor: str,
    data_class: str,
    intent: str,
    extra: dict[str, Any] | None = None,
) -> int:
    """The act's own record: a ``human.steering`` event naming the decision it implements."""
    payload: dict[str, Any] = {
        "intent": intent,
        "idempotency_key": f"{intent}-{task_id}-{approval_id}",
        "expected_effect": intent.replace("_", " "),
        "ack_due_at": None,
        "approval_id": approval_id,
        "gate": CHANGE_GATE,
        "decision": decision,
        "reason": reason,
    }
    payload.update(extra or {})
    return eventlog.append(
        conn,
        type="human.steering",
        actor=actor,
        data_class=data_class,
        task_id=task_id,
        payload=payload,
    ).seq


def reject_change(
    conn: psycopg.Connection,
    task_id: str,
    *,
    approval_id: str,
    reason: str,
    actor: str,
    table: policy.PolicyTable,
    config: Any,
    release_worktree: bool = True,
) -> Decline:
    """T-18: close a rejected change as ``cancelled`` and delete its worktree (the rollback)."""
    if conn.autocommit:
        raise Refusal(CONFLICT, "a rejection must run inside a transaction (data-model.md §10 invariant 1)")
    if not isinstance(reason, str) or not reason.strip():
        raise Refusal(PROTOCOL, "a rejection needs a one-line reason (the owner's words)")
    row = conn.execute("SELECT * FROM task WHERE id = %s FOR UPDATE", (task_id,)).fetchone()
    if row is None:
        raise Refusal(CONFLICT, f"task {task_id} does not exist")
    if row["state"] != "parked" or row["park_reason"] != "approval":
        raise Refusal(
            CONFLICT,
            f"task {task_id} is {row['state']}"
            + (f" ({row['park_reason']})" if row["park_reason"] else "")
            + "; a rejection closes a change held at the change gate",
        )
    decision_row = _decision_row(conn, task_id, approval_id, allowed=DECLINING_DECISIONS)
    try:
        recorded = workspace.recorded(conn, task_id)
    except Refusal:
        recorded = None
    worktree_action = "delete" if recorded is not None else "none"
    if recorded is not None and not release_worktree:
        worktree_action = "keep"
    result = lifecycle.perform(
        conn,
        task_id,
        "T-18",
        actor=actor,
        reason=reason.strip(),
        outcome="cancelled",
        worktree=worktree_action,
        stage="review",
    )
    released = False
    path = str(recorded.path) if recorded is not None else ""
    if recorded is not None and release_worktree:
        workspace.release(conn, task_id, config=config)
        released = True
    seq = _human_record(
        conn,
        task_id=task_id,
        approval_id=approval_id,
        decision=decision_row["decision"],
        reason=reason.strip(),
        actor=actor,
        data_class=row["data_class"],
        intent="reject_change",
        extra={"worktree_action": worktree_action, "rollback": "delete the task's worktree"},
    )
    return Decline(
        task_id=task_id,
        approval_id=approval_id,
        decision=decision_row["decision"],
        from_state=result.from_state or "",
        to_state=result.to_state,
        outcome=result.outcome,
        park_reason=result.park_reason,
        worktree_action=worktree_action,
        worktree_released=released,
        worktree_path=path,
        event_seq=seq,
    )


def request_change(
    conn: psycopg.Connection,
    task_id: str,
    *,
    approval_id: str,
    reason: str,
    actor: str,
) -> Decline:
    """T-13: send the change back — a repair while a round is left, else a funded rework cycle.

    AM-004 §2's exit: once the substantive repairs are spent, the owner's ``request_change`` funds
    **one** attempt (a *cycle*), at most two per task; the reason is the mandatory direction and a
    line identical to an earlier cycle's is refused. While a repair round is left the same decision
    is an ordinary repair and funds nothing.
    """
    if conn.autocommit:
        raise Refusal(CONFLICT, "a request-change must run inside a transaction (data-model.md §10 invariant 1)")
    if not isinstance(reason, str) or not reason.strip():
        raise Refusal(PROTOCOL, "a request-change needs a one-line reason (what must change)")
    row = conn.execute("SELECT * FROM task WHERE id = %s FOR UPDATE", (task_id,)).fetchone()
    if row is None:
        raise Refusal(CONFLICT, f"task {task_id} does not exist")
    if row["state"] != "parked" or row["park_reason"] != "approval":
        raise Refusal(
            CONFLICT,
            f"task {task_id} is {row['state']}"
            + (f" ({row['park_reason']})" if row["park_reason"] else "")
            + "; a request-change resumes a change held at the change gate",
        )
    decision_row = _decision_row(conn, task_id, approval_id, allowed=REOPENING_DECISIONS)
    facts = repairs.state(conn, task_id)
    cycle: int | None = None
    if not facts.can_repair:
        if facts.total_exhausted:
            raise Refusal(
                CONFLICT,
                f"task {task_id} has spent {facts.total_attempts} attempt(s); the task total is "
                f"bounded at {repairs.MAX_TASK_ATTEMPTS}, so no cycle can fund another attempt",
                detail="the remaining exits are accept, reject or a new task (AM-003 §3)",
            )
        # The chain is spent: the decision is the grant, and the grant funds one attempt.
        cycle = repairs.fund_cycle(
            conn,
            task_id,
            direction=reason.strip(),
            approval_id=approval_id,
            actor=actor,
        )
    result = lifecycle.perform(
        conn,
        task_id,
        "T-13",
        actor=actor,
        reason=reason.strip(),
        stage="review",
        worktree="keep",
        rework_cycle=cycle,
    )
    seq = _human_record(
        conn,
        task_id=task_id,
        approval_id=approval_id,
        decision=decision_row["decision"],
        reason=reason.strip(),
        actor=actor,
        data_class=row["data_class"],
        intent="request_change",
        extra={
            "next": (
                f"rework cycle {cycle}: one directed attempt (AM-004 §2)"
                if cycle
                else f"a repair attempt, {facts.repairs_left} round(s) left of 2 (E1.4)"
            ),
            "rework_cycle": cycle,
        },
    )
    return Decline(
        task_id=task_id,
        approval_id=approval_id,
        decision=decision_row["decision"],
        from_state=result.from_state or "",
        to_state=result.to_state,
        outcome=result.outcome,
        park_reason=result.park_reason,
        worktree_action="keep",
        worktree_released=False,
        worktree_path="",
        event_seq=seq,
        rework_cycle=cycle,
    )


__all__ = [
    "CHANGE_GATE",
    "DECLINING_DECISIONS",
    "Decline",
    "REOPENING_DECISIONS",
    "reject_change",
    "request_change",
]
