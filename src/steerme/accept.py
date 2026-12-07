"""Accepting a change — T-29, the E1 closing row (owner-enacted: D-076, 2026-12-07).

Normative sources: ``design/state-machine.md`` §4 T-29 (the dated correction recorded with D-076),
§5 (guards: approval validity, no effect in flight), AM-002 §5 (a recorded review with verdict
≠ ``block``), ``design/task-taxonomy.md`` §7.1 (``RQ-xx``), ``design/interfaces.md`` §8.2 (an approval
is valid while its ``evidence_hash`` and ``policy_version`` are current), and ``docs/roadmap.md`` §4
(the slice ends with the owner's acceptance and **no delivery** — E3 owns push/PR/merge).

Why this exists: the design reached ``closed(completed)`` only through T-14 (``delivering``), and E1
delivers nothing (D-071). The owner chose, in answer to the recorded question
(``design/E1-handoff-brief.md`` §5.1), the option that **names the E1 reality in one row** instead of
an empty required-effect list. T-29 is that row; this module is its guard.

What this module guarantees:

- **No acceptance without a valid approval.** The ``change`` approval must be decided ``approve`` and
  ``approvals.check()`` must still find it valid (same evidence hash, same policy version, not
  invalidated) — a stale approval is refused, never reused (D-047, FR-HIT-09).
- **No acceptance of work that still has a delivery in scope.** A ``github_public_ruleset`` target
  is refused: its closing row is E3's delivery path, not this one.
- **No acceptance with an effect in flight**, and no acceptance from a state other than
  ``parked(approval)`` (enforced by the transition itself).
- **The record says why**: the transition event carries the approval id, the gate, the decision, the
  evidence hash and the policy version, so the audit packet can show the owner's act.
"""

from __future__ import annotations

from dataclasses import dataclass

import psycopg

from . import approvals, eventlog, lifecycle, policy, review
from .refusal import APPROVAL_UNAVAILABLE, CONFLICT, PROTOCOL, Refusal

#: The only delivery target E1 can close without delivering anything (D-071: no push, no PR, no merge).
NO_DELIVERY_TARGET = "local_only"

#: The gate whose approval is the owner's acceptance of a change.
CHANGE_GATE = "change"


@dataclass(frozen=True)
class Acceptance:
    task_id: str
    approval_id: str
    evidence_hash: str
    policy_version: str
    from_state: str
    to_state: str
    outcome: str
    event_seq: int


def accept_change(
    conn: psycopg.Connection,
    task_id: str,
    *,
    approval_id: str,
    table: policy.PolicyTable,
    actor: str,
    reason: str,
) -> Acceptance:
    """Close an accepted change as ``completed`` (T-29), in the caller's transaction.

    The caller commits. Nothing is delivered: the row exists because E1 stops at the owner's
    acceptance, and E3 owns everything after it.
    """
    if conn.autocommit:
        raise Refusal(CONFLICT, "an acceptance must run inside a transaction (data-model.md §10 invariant 1)")
    if not isinstance(reason, str) or not reason.strip():
        raise Refusal(PROTOCOL, "an acceptance needs a one-line reason (the owner's words)")
    row = conn.execute("SELECT * FROM task WHERE id = %s FOR UPDATE", (task_id,)).fetchone()
    if row is None:
        raise Refusal(CONFLICT, f"task {task_id} does not exist")
    if not isinstance(approval_id, str) or not approval_id.strip():
        raise Refusal(PROTOCOL, "an acceptance names the approval it acts on")
    approval = conn.execute("SELECT * FROM approval WHERE id = %s", (approval_id,)).fetchone()
    if approval is None:
        raise Refusal(CONFLICT, f"approval {approval_id} does not exist")
    if approval["task_id"] != task_id:
        raise Refusal(
            CONFLICT,
            f"approval {approval_id} belongs to task {approval['task_id']}, not to {task_id}",
        )
    if approval["gate"] != CHANGE_GATE:
        raise Refusal(
            CONFLICT,
            f"approval {approval_id} is the {approval['gate']!r} gate; the change gate is what "
            "accepts a change",
        )
    if row["delivery_target"] != NO_DELIVERY_TARGET:
        raise Refusal(
            CONFLICT,
            f"task {task_id}'s delivery target is {row['delivery_target']!r}: its closing path is the "
            "delivery row (E3), not an acceptance with no delivery",
            detail="T-29 exists for the phase that delivers nothing (D-071); it is not a shortcut",
        )
    if row["state"] != "parked" or row["park_reason"] != "approval":
        raise Refusal(
            CONFLICT,
            f"task {task_id} is {row['state']}"
            + (f" ({row['park_reason']})" if row["park_reason"] else "")
            + "; an acceptance closes a task held at the change gate",
        )
    verdict = approvals.check(conn, approval_id, table=table)
    if not verdict.valid:
        raise Refusal(
            APPROVAL_UNAVAILABLE,
            f"approval {approval_id} is not valid now: {'; '.join(verdict.reasons)}",
            detail="a stale approval is never reused; request a new one or re-run the affected stage (T-19)",
        )
    if verdict.decision != "approve":
        raise Refusal(
            APPROVAL_UNAVAILABLE,
            f"approval {approval_id}'s decision is {verdict.decision!r}, not an approval",
        )
    # AM-002 §5's review-block guard, in code: a `code_review` change is refused while its required
    # review is absent, and a recorded `block` is binding until the owner disposed of it — which the
    # approval row records as `override_review_ref`. The decision did not have to name the review;
    # the platform resolves the task's most recent one, exactly as the gate did.
    required_tier = review.required_tier(row, diff=None).tier
    recorded = review.latest(conn, task_id)
    if required_tier == "code_review" and recorded is None:
        raise Refusal(
            CONFLICT,
            "a code_review change cannot be accepted: no review is recorded",
            detail=(
                "AM-002 §5: the tier's required review is part of the change's evidence; at E1 the "
                "owner's recorded reviewer_unavailable act is the RQ-11 path"
            ),
        )
    if recorded is not None and recorded.verdict == "block":
        if approval["override_review_ref"] != recorded.findings_ref:
            raise Refusal(
                CONFLICT,
                "the recorded review blocks this change: the acceptance needs the owner's disposition",
                detail=(
                    f"review {recorded.findings_ref} has verdict `block`; the acceptance is valid only "
                    "after the decision that approved it set override_review_ref to that review "
                    "(AM-002 §5, FR-REV-06)"
                ),
            )
    result = lifecycle.perform(
        conn,
        task_id,
        "T-29",
        actor=actor,
        reason=reason.strip(),
        stage="deliver",
        review_ref=recorded.findings_ref if recorded is not None else None,
    )
    # The acceptance's own record: the approval, the gate and the versions the owner saw. It is a
    # `human.steering` event (the existing vocabulary for a typed human act); no new event type is
    # invented, and the transition itself is in the chain from `perform`.
    recorded = eventlog.append(
        conn,
        type="human.steering",
        actor=actor,
        data_class=row["data_class"],
        task_id=task_id,
        payload={
            "intent": "accept_change",
            "idempotency_key": f"accept-{task_id}-{approval_id}",
            "expected_effect": f"task {task_id} closes completed (T-29, no delivery in scope)",
            "ack_due_at": None,
            "approval_id": approval_id,
            "gate": CHANGE_GATE,
            "decision": verdict.decision,
            "evidence_hash": verdict.evidence_hash,
            "policy_version": verdict.policy_version,
            "reason": reason.strip(),
        },
    )
    return Acceptance(
        task_id=task_id,
        approval_id=approval_id,
        evidence_hash=verdict.evidence_hash,
        policy_version=verdict.policy_version,
        from_state=result.from_state or "",
        to_state=result.to_state,
        outcome=result.outcome or "",
        event_seq=recorded.seq,
    )


__all__ = ["Acceptance", "CHANGE_GATE", "NO_DELIVERY_TARGET", "accept_change"]
