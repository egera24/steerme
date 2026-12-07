"""One transition function for the task lifecycle (``design/state-machine.md`` §4 and §5).

Normative sources: §2 (the seven states), §4 (the transition table, T-01…T-28), §5 (the guards),
§1 rule 4 ("every transition is idempotent under replay: the task row is locked FOR UPDATE … a
transition that has already happened is a no-op returning the current state") and §1 rule 2 ("the
change and its ``task.transitioned`` event commit in one transaction"); ``design/data-model.md``
§10 invariants 1 and 2; ``design/interfaces.md`` §1.2 (the shared error taxonomy).

E0 implements the rows it uses — T-05, T-06, T-17, T-18, T-23, T-24 — and recognises the three
creation rows (T-01, T-03, T-04) as the intake service's, not this function's. T-06's full guard
(WIP cap, budget remaining, config valid, policy allows A2/A3) lives in ``drill.claim_task``, the
only claim path; this function enforces the "no open approval" half. A second claim caller must
reuse that path rather than call ``perform("T-06")`` directly (recorded in S33 as a design gap).
Every other row of §4 is **absent on purpose**: E1+ add them with the stage they need. A transition
not in the implemented table is rejected with the shared ``conflict`` code — never a silent skip
(AC-E0-14's "a state transition outside the table's guard is rejected").
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import psycopg

from . import eventlog
from .refusal import CONFLICT, PROTOCOL, Refusal
from .taxonomy import code_record

NON_TERMINAL_STATES: tuple[str, ...] = (
    "queued",
    "working",
    "verifying",
    "reviewing",
    "delivering",
    "parked",
)

PARK_REASONS: tuple[str, ...] = (
    "approval",
    "triage",
    "clarification",
    "budget",
    "lane",
    "reconcile",
    "lease",
    "incident",
    "quarantine",
    "upstream",
    "dependency",
)


@dataclass(frozen=True)
class Transition:
    id: str
    sources: tuple[str, ...]
    target: str
    label: str
    guard: str
    #: The park reasons this row accepts when it lands in ``parked``.
    park_reasons: tuple[str, ...] = ()
    #: The outcome this row requires when it lands in ``closed``.
    outcome: str | None = None


#: The §4 rows E0 implements. T-01/T-03/T-04 are creation rows (the intake service writes them).
TRANSITIONS: dict[str, Transition] = {
    "T-05": Transition(
        "T-05",
        ("parked",),
        "queued",
        "human triage or clarification answered",
        "the missing field is now present; policy allows (policy is E0.4)",
    ),
    # T-06 is performed by `drill.claim_task`, which owns the WIP cap, the budget and the A3
    # policy decision before calling this function; the row's remaining guard (no open approval)
    # is enforced below. A second claim caller must reuse that path (S33 design gap).
    "T-06": Transition(
        "T-06",
        ("queued",),
        "working",
        "worker claims the task",
        "WIP cap not exceeded; budget remaining; config valid; policy allows A2/A3; no open approval",
    ),
    "T-17": Transition(
        "T-17",
        tuple(state for state in NON_TERMINAL_STATES if state != "parked"),
        "parked",
        "incident, quarantine, budget cap, lane unavailable, lease lost, ambiguous effect, upstream down",
        "one of the named conditions is true; a park reason from the enum is supplied",
        park_reasons=PARK_REASONS,
    ),
    "T-18": Transition(
        "T-18",
        ("parked",),
        "closed",
        "owner stop, kill switch, budget cancel at 100 %",
        "no effect in flight, or it has been reconciled",
        outcome="cancelled",
    ),
    "T-23": Transition(
        "T-23",
        ("queued", "working", "verifying", "parked"),
        "closed",
        "unrecoverable precondition or environment failure",
        "the failure is classified error, not attributable to the change, and the retry budget is spent",
        outcome="failed",
    ),
    "T-24": Transition(
        "T-24",
        ("parked",),
        "closed",
        "a human refuses, or a triage/terms/path refusal is upheld",
        "a coded refusal (RQ-xx/ESC-xx) exists",
        outcome="refused",
    ),
    # T-29 is E1's dated correction (D-076, owner-enacted 2026-12-07): the design had no row for
    # "the owner accepts the change and nothing is delivered in this phase", because completed was
    # reachable only through T-14 (delivering). The structural half of the guard lives here (a
    # recorded `change` approve for this task must exist); the validity half — approval.check() and
    # an empty required-effect set — lives in `accept.accept_change`, the caller that knows the task,
    # the same split T-06 uses (drill.claim_task).
    "T-29": Transition(
        "T-29",
        ("parked",),
        "closed",
        "the owner accepts the change (E1: no delivery is in scope)",
        "a valid change approval; no delivery in scope; no effect in flight",
        outcome="completed",
    ),
}

#: The creation rows §4 names and this build writes from `tasks` (never through `perform`).
CREATION_TRANSITIONS: dict[str, Transition] = {
    "T-01": Transition("T-01", (), "queued", "intake accepted (auto)", "readiness READY; caps present"),
    "T-03": Transition(
        "T-03", (), "parked", "readiness ASK", "one clarification round not yet used; <=3 questions"
    ),
    "T-04": Transition("T-04", (), "parked", "readiness READY-BY-TRIAGE", "class admission = triage"),
}


@dataclass(frozen=True)
class TransitionResult:
    transition_id: str
    task_id: str
    from_state: str | None
    to_state: str
    park_reason: str | None
    outcome: str | None
    replayed: bool
    event_type: str | None = None
    event_seq: int | None = None


def transition_row(transition_id: str) -> Transition:
    entry = TRANSITIONS.get(transition_id)
    if entry is None:
        if transition_id in CREATION_TRANSITIONS:
            raise Refusal(
                CONFLICT,
                f"{transition_id} creates a task and is written by the intake service, not transition()",
            )
        raise Refusal(
            CONFLICT,
            f"{transition_id} is not a transition of this build's state machine "
            "(state-machine.md §4 names it; this build implements T-05, T-06, T-17, T-18, T-23, T-24, T-29)",
        )
    return entry


def _no_effect_in_flight(conn: psycopg.Connection, task_id: str) -> bool:
    row = conn.execute(
        "SELECT count(*) AS n FROM effect WHERE task_id = %s AND state = 'requested'", (task_id,)
    ).fetchone()
    return row["n"] == 0


def _refusal_exists(conn: psycopg.Connection, task_id: str, code: str) -> bool:
    row = conn.execute(
        "SELECT count(*) AS n FROM event "
        "WHERE task_id = %s AND type = 'intake.refused' AND payload->>'code' = %s",
        (task_id, code),
    ).fetchone()
    return row["n"] > 0


def perform(
    conn: psycopg.Connection,
    task_id: str,
    transition_id: str,
    *,
    actor: str,
    reason: str,
    park_reason: str | None = None,
    outcome: str | None = None,
    code: str | None = None,
    worktree: str | None = None,
    resolved: bool = False,
) -> TransitionResult:
    """Perform one transition on a task, in the caller's transaction.

    - the row is locked ``FOR UPDATE`` before its state is read, so two writers serialise;
    - a replayed transition (already in the target state, same reason/outcome) is a no-op with no
      second event (rule 4);
    - a transition whose source state is not in the row's ``sources`` is a ``conflict``;
    - the state change and exactly one ``task.transitioned`` commit together (invariant 1).
    """
    if conn.autocommit:
        raise Refusal(
            CONFLICT,
            "a transition must run inside a transaction: the state change and its event commit "
            "together (data-model.md §10 invariant 1)",
        )
    entry = transition_row(transition_id)
    if not isinstance(reason, str) or not reason.strip():
        raise Refusal(PROTOCOL, f"{transition_id}: a transition needs a non-empty reason")

    row = conn.execute("SELECT * FROM task WHERE id = %s FOR UPDATE", (task_id,)).fetchone()
    if row is None:
        raise Refusal(CONFLICT, f"task {task_id} does not exist")
    current = row["state"]

    # T-20: closed is terminal; any request is refused, never silently ignored.
    if current == "closed":
        raise Refusal(
            CONFLICT,
            f"task {task_id} is closed ({row['outcome']}); T-20 refuses any transition from a terminal state",
        )

    # A caller-supplied outcome may repeat the row's outcome, never replace it: without this,
    # perform(T-23, outcome="completed") closed a task as completed and skipped every gate (B-3).
    if entry.target == "closed" and outcome is not None and outcome != entry.outcome:
        raise Refusal(
            PROTOCOL,
            f"{transition_id} closes with outcome {entry.outcome!r}, not {outcome!r}",
        )
    target_park = park_reason if entry.target == "parked" else None
    target_outcome = entry.outcome if entry.target == "closed" else None

    # Rule 4: a replayed transition is a no-op returning the current state.
    if current == entry.target:
        if entry.target == "parked" and (park_reason is None or park_reason == row["park_reason"]):
            return TransitionResult(
                transition_id, task_id, current, current, row["park_reason"], row["outcome"], True
            )
        if entry.target == "closed" and (target_outcome == row["outcome"]):
            return TransitionResult(
                transition_id, task_id, current, current, row["park_reason"], row["outcome"], True
            )

    if current not in entry.sources:
        raise Refusal(
            CONFLICT,
            f"{transition_id} does not apply from state {current!r} "
            f"(its source states are {', '.join(entry.sources) or 'none'})",
        )

    if entry.target == "parked":
        if park_reason not in PARK_REASONS:
            raise Refusal(
                PROTOCOL,
                f"{transition_id}: a park reason from {', '.join(PARK_REASONS)} is required",
            )
        target_park = park_reason
    if entry.target == "closed":
        target_outcome = entry.outcome
        if target_outcome not in ("completed", "failed", "cancelled", "refused"):
            raise Refusal(PROTOCOL, f"{transition_id}: a valid outcome is required")

    if transition_id == "T-05":
        if row["park_reason"] not in ("triage", "clarification"):
            raise Refusal(
                CONFLICT,
                f"T-05 resumes a task parked for triage or clarification, not {row['park_reason']!r}",
            )
        if not resolved:
            raise Refusal(
                CONFLICT,
                "T-05's guard is not met: the missing field is not recorded as present",
            )
    if transition_id == "T-06":
        open_approval = conn.execute(
            "SELECT id FROM approval WHERE task_id = %s AND decision IS NULL LIMIT 1",
            (task_id,),
        ).fetchone()
        if open_approval is not None:
            raise Refusal(
                CONFLICT,
                f"T-06's guard is not met: approval {open_approval['id']} is open for task {task_id}",
            )
    if transition_id == "T-18" and not _no_effect_in_flight(conn, task_id):
        raise Refusal(
            CONFLICT,
            f"task {task_id} has an effect in flight; reconcile it before T-18 cancels the task",
        )
    if transition_id == "T-24":
        if not code:
            raise Refusal(PROTOCOL, "T-24 needs a coded refusal (RQ-xx/ESC-xx)")
        try:
            code_record(code)
        except KeyError:
            raise Refusal(
                PROTOCOL, f"{code!r} is not a refusal (RQ-xx) or escalation (ESC-xx) code"
            ) from None
        if not _refusal_exists(conn, task_id, code):
            raise Refusal(
                CONFLICT,
                f"T-24 needs a recorded refusal {code} for task {task_id}; none is in the log",
            )
    if transition_id == "T-29":
        if row["park_reason"] != "approval":
            raise Refusal(
                CONFLICT,
                f"T-29 accepts a change held at the change gate, not a task parked for {row['park_reason']!r}",
            )
        recorded = conn.execute(
            "SELECT id FROM approval WHERE task_id = %s AND gate = 'change' AND decision = 'approve' "
            "ORDER BY decided_at DESC LIMIT 1",
            (task_id,),
        ).fetchone()
        if recorded is None:
            raise Refusal(
                CONFLICT,
                f"T-29 needs a recorded `change` approve for task {task_id}; none is in the store "
                "(the owner's acceptance is what completes the change)",
            )

    conn.execute(
        """
        UPDATE task
           SET state = %(state)s,
               park_reason = %(park_reason)s,
               outcome = %(outcome)s,
               closed_at = CASE WHEN %(state)s = 'closed' THEN now() ELSE NULL END,
               updated_at = now()
         WHERE id = %(id)s
        """,
        {
            "state": entry.target,
            "park_reason": target_park,
            "outcome": target_outcome,
            "id": task_id,
        },
    )
    payload: dict[str, Any] = {
        "from": current,
        "to": entry.target,
        "reason": reason,
        "transition": transition_id,
        "worktree": worktree,
    }
    if target_park:
        payload["park_reason"] = target_park
    if target_outcome:
        payload["outcome"] = target_outcome
    if code:
        payload["code"] = code
    event = eventlog.append(
        conn,
        type="task.transitioned",
        actor=actor,
        data_class=row["data_class"],
        task_id=task_id,
        payload={key: value for key, value in payload.items() if value is not None},
    )
    return TransitionResult(
        transition_id=transition_id,
        task_id=task_id,
        from_state=current,
        to_state=entry.target,
        park_reason=target_park,
        outcome=target_outcome,
        replayed=False,
        event_type=event.type,
        event_seq=event.seq,
    )
