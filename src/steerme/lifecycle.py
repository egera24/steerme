"""One transition function for the task lifecycle (``design/state-machine.md`` §4 and §5).

Normative sources: §2 (the seven states), §4 (the transition table, T-01…T-28), §5 (the guards),
§1 rule 4 ("every transition is idempotent under replay: the task row is locked FOR UPDATE … a
transition that has already happened is a no-op returning the current state") and §1 rule 2 ("the
change and its ``task.transitioned`` event commit in one transaction"); ``design/data-model.md``
§10 invariants 1 and 2; ``design/interfaces.md`` §1.2 (the shared error taxonomy).

E0 implements the rows it uses — T-05, T-06, T-17, T-18, T-23, T-24 — and recognises the three
creation rows (T-01, T-03, T-04) as the intake service's, not this function's. E1 adds the stage rows
it needs (T-09, T-10, T-11, T-13, T-21, T-22, T-29). T-06's full guard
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

#: ``design/data-model.md`` §2: the pipeline stages a ``task.transitioned`` payload may name.
STAGES: tuple[str, ...] = ("plan", "implement", "verify", "review", "deliver")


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
    # The implement stage's exit (E1.6): the attempt ended, the workspace is there and the split
    # diffs are captured. Its evidence is the artifacts, not a claim.
    "T-09": Transition(
        "T-09",
        ("working",),
        "verifying",
        "the agent's turn ended and the worktree holds a captured change",
        "workspace exists; source.diff/test.diff captured; no open approval",
    ),
    # The verify stage's exit: the ladder composed a pass. A `not_run`, `error` or `fail` in the set
    # cannot reach here — that is the whole point of worst-of and of `not_run` being first-class.
    "T-10": Transition(
        "T-10",
        ("verifying",),
        "reviewing",
        "the gate set composed a pass",
        "every required gate ran; composition is pass; the evidence artifact exists; no open approval",
    ),
    # The review stage's exit (E1.6): REV1 ran, nothing binding blocks, and the packet is recorded.
    "T-21": Transition(
        "T-21",
        ("reviewing",),
        "parked",
        "the owner-view packet is ready (gate `change`)",
        "REV1 ran and covers the captured diff; no gating finding; the packet artifact records the "
        "current evidence hash",
        park_reasons=("approval",),
    ),
    # A request-change decision (or a binding finding) sends the change back to the implement stage.
    # The bound is not "attempts < 3": AM-004 §2 replaced it with *substantive repairs* plus the
    # owner's funded rework cycle, and that derived count is `repairs.guard`'s one implementation.
    "T-13": Transition(
        "T-13",
        ("parked",),
        "working",
        "the owner requested a change, or a binding review finding needs a repair",
        "substantive repairs < 2, or a funded rework cycle (AM-004 §2)",
    ),
    # The two automatic repair rows (E1.4). T-11 answers a failed gate, T-22 a binding finding; both
    # carry the same AM-004 guard as T-13, so the agent cannot spend a third repair by any road.
    "T-11": Transition(
        "T-11",
        ("verifying",),
        "working",
        "a gate failed (agent-attributable, never an environment error)",
        "substantive repairs < 2, or a funded rework cycle (AM-004 §2)",
    ),
    "T-22": Transition(
        "T-22",
        ("reviewing",),
        "working",
        "REV1 raised a binding blocker finding",
        "substantive repairs < 2, or a funded rework cycle (AM-004 §2)",
    ),
    # E1.3's plan checkpoint (FR-PLN-02): the RSK3 plan is approved before the first edit, at its
    # own `plan` gate; T-08 is the release once the owner has approved it.
    "T-07": Transition(
        "T-07",
        ("working",),
        "parked",
        "plan checkpoint (RSK3) or the first-run gate",
        "an undecided plan/first_run approval exists; no child process is running",
        park_reasons=("approval",),
    ),
    "T-08": Transition(
        "T-08",
        ("parked",),
        "working",
        "approval decided approve on plan/first_run",
        "a recorded approve on plan/first_run; the approval is not invalidated and the policy "
        "version is current (the validity half is the caller's, like T-06/T-29)",
    ),
    # E1.3's invalidation: evidence or policy moved (a material plan change invalidates the plan
    # approval), so the affected stage re-runs. The caller owns "which stage" and "was it invalid".
    "T-19": Transition(
        "T-19",
        NON_TERMINAL_STATES,
        "working",
        "invalidation (evidence changed, policy version changed, material plan change)",
        "an approval is invalid or the plan changed materially; the affected stage re-runs",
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
    stage: str | None = None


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
            "(state-machine.md §4 names it; this build implements T-05, T-06, T-07, T-08, T-09, "
            "T-10, T-11, T-13, T-17, T-18, T-19, T-21, T-22, T-23, T-24, T-29)",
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


def _open_approval(conn: psycopg.Connection, task_id: str) -> str | None:
    """A gate that is waiting for the owner: undecided **and** not withdrawn (AM-004 §5)."""
    row = conn.execute(
        "SELECT id FROM approval WHERE task_id = %s AND decision IS NULL "
        "AND invalidated_by IS NULL LIMIT 1",
        (task_id,),
    ).fetchone()
    return row["id"] if row else None


def _guard_workspace_change(conn: psycopg.Connection, task_id: str) -> None:
    """T-09: the workspace exists and the change is captured as two split diff artifacts."""
    from . import workspace as workspace_module

    open_id = _open_approval(conn, task_id)
    if open_id is not None:
        raise Refusal(
            CONFLICT, f"T-09's guard is not met: approval {open_id} is open for task {task_id}"
        )
    try:
        workspace_module.recorded(conn, task_id)
    except Refusal as exc:
        raise Refusal(
            CONFLICT,
            f"T-09's guard is not met: {exc.message}",
            detail="a change is verified in its own worktree; nothing was captured",
        ) from exc
    captured = conn.execute(
        "SELECT count(DISTINCT kind) AS n FROM artifact WHERE task_id = %s "
        "AND kind IN ('source_diff', 'test_diff')",
        (task_id,),
    ).fetchone()["n"]
    if int(captured) < 2:
        raise Refusal(
            CONFLICT,
            f"T-09's guard is not met: the split source.diff/test.diff are not captured for {task_id}",
            detail="run `steerme workspace diff <task>` (or the ladder) so the change is on the record",
        )


def _guard_gate_set(conn: psycopg.Connection, task_id: str) -> None:
    """T-10: the ladder ran and composed ``pass`` — a ``not_run`` or ``error`` cannot reach review."""
    from . import verify as verify_module

    open_id = _open_approval(conn, task_id)
    if open_id is not None:
        raise Refusal(
            CONFLICT, f"T-10's guard is not met: approval {open_id} is open for task {task_id}"
        )
    gate_set = verify_module.latest(conn, task_id)
    if gate_set is None:
        raise Refusal(
            CONFLICT,
            f"T-10's guard is not met: no gate set is recorded for {task_id}",
            detail="run `steerme verify run <task>`: a change reaches review on evidence, not on a claim",
        )
    if gate_set.composition != "pass":
        raise Refusal(
            CONFLICT,
            f"T-10's guard is not met: the gate set composed {gate_set.composition!r}, not 'pass'",
            detail=(
                "the worst-of rule keeps a change out of review while a gate failed, errored or did "
                "not run (T-11 repairs, or the owner escalates)"
            ),
        )


def _guard_packet(
    conn: psycopg.Connection,
    task_id: str,
    *,
    packet_ref: str | None,
    review_ref: str | None,
) -> None:
    """T-21: REV1 ran and covers the change, nothing gates, and the packet shows the current evidence."""
    from . import audit, packet as packet_module, review as review_module

    if not packet_ref:
        raise Refusal(
            CONFLICT,
            "T-21's guard is not met: no packet artifact was supplied",
            detail="the gate opens on the packet the owner reads (`steerme task report <task>`)",
        )
    row = conn.execute("SELECT kind FROM artifact WHERE id = %s", (packet_ref,)).fetchone()
    if row is None or row["kind"] != "packet":
        raise Refusal(CONFLICT, f"T-21's guard is not met: {packet_ref} is not a packet artifact")
    recorded = review_module.latest(conn, task_id)
    if recorded is None:
        raise Refusal(
            CONFLICT,
            f"T-21's guard is not met: REV1 has not run for task {task_id}",
            detail="run `steerme review run <task>` before the gate opens (FR-REV-01: every change)",
        )
    if review_ref and recorded.findings_ref != review_ref:
        raise Refusal(
            CONFLICT,
            f"T-21's guard is not met: the named review {review_ref} is not the task's latest "
            f"({recorded.findings_ref})",
            detail="a decision on an older review would be a decision on a different change",
        )
    if recorded.gating_findings:
        raise Refusal(
            CONFLICT,
            f"T-21's guard is not met: the review has {len(recorded.gating_findings)} gating "
            "finding(s); findings blockers must be zero before the gate opens",
            detail=f"the change goes back through T-13 for a repair ({recorded.findings_ref})",
        )
    shown = packet_module.evidence_hash(conn, packet_ref)
    current = audit.approval_evidence_hash(conn, task_id)
    if shown != current:
        raise Refusal(
            CONFLICT,
            "T-21's guard is not met: the packet shows an older evidence hash than the store holds",
            detail=(
                f"packet {shown[:16]}… vs current {current[:16]}…; rebuild the packet so the owner "
                "decides on what is there now"
            ),
        )


def _guard_checkpoint_gate(conn: psycopg.Connection, task_id: str, transition_id: str) -> None:
    """T-07/T-08: the plan or first-run checkpoint is open, or its approval is recorded."""
    if transition_id == "T-07":
        row = conn.execute(
            "SELECT id FROM approval WHERE task_id = %s AND gate IN ('plan', 'first_run') "
            "AND decision IS NULL AND invalidated_by IS NULL LIMIT 1",
            (task_id,),
        ).fetchone()
        if row is None:
            raise Refusal(
                CONFLICT,
                f"T-07's guard is not met: no undecided plan/first_run approval exists for {task_id}",
                detail="the checkpoint parks on a gate; open it first (steerme plan record)",
            )
        return
    row = conn.execute(
        "SELECT id FROM approval WHERE task_id = %s AND gate IN ('plan', 'first_run') "
        "AND decision = 'approve' ORDER BY decided_at DESC LIMIT 1",
        (task_id,),
    ).fetchone()
    if row is None:
        raise Refusal(
            CONFLICT,
            f"T-08's guard is not met: no recorded approve on plan/first_run for {task_id}",
            detail="a checkpoint releases the run only on the owner's approve",
        )


def _guard_failed_gate(conn: psycopg.Connection, task_id: str) -> None:
    """T-11: the change's own ladder composed ``fail`` — never an environment error (ESC-03)."""
    from . import verify as verify_module

    gate_set = verify_module.latest(conn, task_id)
    if gate_set is None:
        raise Refusal(
            CONFLICT,
            f"T-11's guard is not met: no gate set is recorded for {task_id}",
            detail="run `steerme verify run <task>`: T-11 answers a ladder verdict, not a guess",
        )
    if gate_set.composition != "fail":
        raise Refusal(
            CONFLICT,
            f"T-11's guard is not met: the gate set composed {gate_set.composition!r}, not 'fail'",
            detail="an error is ESC-03 (parked incident); a pass goes to review (T-10)",
        )


def _guard_blocked_review(conn: psycopg.Connection, task_id: str) -> None:
    """T-22: REV1 recorded a binding (gating) finding; advisory findings never send work back."""
    from . import review as review_module

    recorded = review_module.latest(conn, task_id)
    if recorded is None:
        raise Refusal(
            CONFLICT,
            f"T-22's guard is not met: no review is recorded for {task_id}",
            detail="run `steerme review run <task>` before a blocker can repair anything",
        )
    if not recorded.gating_findings:
        raise Refusal(
            CONFLICT,
            f"T-22's guard is not met: the review has no binding finding (AM-003 §5)",
            detail="an advisory finding cannot block or repair; the gate opens on T-21",
        )


def _guard_repair_bound(
    conn: psycopg.Connection, task_id: str, transition_id: str = "T-13"
) -> None:
    """T-11/T-13/T-22: a substantive repair left, or a funded rework cycle (AM-004 §2).

    The rule lives in ``repairs.guard``: the count is *derived* from the attempt records (a cap stop
    and a no-op spend no round), and a repair may not launch without the prior attempt's record.
    """
    from . import repairs as repairs_module

    repairs_module.guard(conn, task_id, transition_id)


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
    stage: str | None = None,
    packet_ref: str | None = None,
    review_ref: str | None = None,
    rework_cycle: int | None = None,
) -> TransitionResult:
    """Perform one transition on a task, in the caller's transaction.

    - the row is locked ``FOR UPDATE`` before its state is read, so two writers serialise;
    - a replayed transition (already in the target state, same reason/outcome) is a no-op with no
      second event (rule 4);
    - a transition whose source state is not in the row's ``sources`` is a ``conflict``;
    - the state change and exactly one ``task.transitioned`` commit together (invariant 1).

    ``stage`` (AM-003's carry, ``events.md`` §5.1) is the pipeline stage the transition belongs to —
    ``plan``/``implement``/``verify``/``review``/``deliver``. E0's transitions do not know it; the
    E1 rows that do (T-09, T-10, T-21, T-29) carry it in the event payload, so a reader can place the
    transition without inferring it from the state name.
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
    if stage is not None and stage not in STAGES:
        raise Refusal(PROTOCOL, f"stage {stage!r} is not one of {', '.join(STAGES)}")
    if rework_cycle is not None and (
        not isinstance(rework_cycle, int) or isinstance(rework_cycle, bool) or rework_cycle < 1
    ):
        raise Refusal(PROTOCOL, "rework_cycle is the funded cycle's number (1 or 2), not "
                                f"{rework_cycle!r}")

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
            "SELECT id FROM approval WHERE task_id = %s AND decision IS NULL "
            "AND invalidated_by IS NULL LIMIT 1",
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
    if transition_id == "T-09":
        _guard_workspace_change(conn, task_id)
    if transition_id == "T-10":
        _guard_gate_set(conn, task_id)
    if transition_id == "T-21":
        _guard_packet(conn, task_id, packet_ref=packet_ref, review_ref=review_ref)
    if transition_id in ("T-11", "T-13", "T-22"):
        _guard_repair_bound(conn, task_id, transition_id)
    if transition_id == "T-11":
        _guard_failed_gate(conn, task_id)
    if transition_id == "T-22":
        _guard_blocked_review(conn, task_id)
    if transition_id in ("T-07", "T-08"):
        _guard_checkpoint_gate(conn, task_id, transition_id)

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
    if stage:
        payload["stage"] = stage
    if packet_ref:
        payload["packet_ref"] = packet_ref
    if review_ref:
        payload["review_ref"] = review_ref
    if target_park:
        payload["park_reason"] = target_park
    if target_outcome:
        payload["outcome"] = target_outcome
    if code:
        payload["code"] = code
    if rework_cycle:
        payload["rework_cycle"] = rework_cycle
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
        stage=stage,
    )
