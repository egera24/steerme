"""The bounded repair loop — substantive repairs, the L2 record pack and the owner's rework cycle.

Normative sources: ``design/state-machine.md`` §4 (**T-11** ``verifying → working``, **T-13**
``parked → working``, **T-22** ``reviewing → working``; guard "substantive repairs < 2, **or** a funded
rework cycle (AM-004 §2)"), §6.1 (the 1 + 2 chain and the 8-attempt task total), §6.1.1 (the bounded
rework cycle), §6.2 (``ESC-02``); **AM-003 §3** (the ``AttemptRecord`` is mandatory for a repair, L2
carries the last at most five, a repeated ``error_signature`` parks ``ESC-02``); **AM-004** (D-077:
the owner's directed rework cycle — one attempt, at most two per task, no stacking, a new direction);
``design/task-taxonomy.md`` §7.2 (``ESC-02``); ``design/E1-handoff-brief.md`` §3 E1.4 and §4
**AC-E1-13** and **AC-E1-14**.

Why one module: the bound is one derived fact, not a column. The design forbids a new table or
column (D-041), so **everything here is derived from rows that already exist** — the ``attempt``
rows, their ``AttemptRecord`` artifacts on ``attempt.log_ref``, and the ``human.steering`` grant
events — which is also why a crash cannot reset a counter (AM-004 §1).

What this module guarantees:

- **The count is the count.** A *substantive repair* is an implement attempt after the first that
  follows a failure **and** moves the change (the ``source.diff``/``test.diff`` bytes, or the set of
  failing checks). A cap stop (``stopped_at_cap``/``stopped_no_progress``) and an attempt that moved
  nothing consume **no** round; the live run's "three attempts" were one cap stop, one change and one
  no-op, and the old rule spent the whole chain on them (AM-004 §1).
- **A repair cannot be launched without its record.** The previous attempt's ``AttemptRecord`` is
  mandatory (AM-003 §3); a missing one is a named defect, never an unmeasured guess.
- **A repeated signature stops the agent.** An attempt whose ``error_signature`` equals an earlier
  one parks ``ESC-02`` before another repair is spent (AM-003 §3).
- **The owner's exit is directed and bounded.** After exhaustion the task parks
  ``parked(approval)`` with ``ESC-02``, its packet and what was tried; the owner's
  ``request_change`` funds **one** attempt per **cycle**, at most **two** cycles, the direction must
  be a new line, and a cycle cannot be stacked (AM-004 §2).
- **The page says why.** :func:`why` is the "why you are being asked" block AM-004 §6.1 requires:
  where it stopped and the platform's own first error line, how many attempts (counted so they cannot
  mislead), what was tried, what a cycle would cost, and the options.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

import psycopg

from . import artifacts, eventlog, lifecycle, taxonomy
from .refusal import CONFLICT, PROTOCOL, Refusal

#: ``state-machine.md`` §6.1: the implement/repair chain is 1 + 2 (AM-003 §3 keeps both scopes).
MAX_SUBSTANTIVE_REPAIRS = 2
#: AM-004 §2: at most two directed rework cycles per task, and the count is a candidate.
MAX_REWORK_CYCLES = 2
#: AM-003 §3: the 8-attempt task total across every step; the 1 + 2 chain is the tighter scope.
MAX_TASK_ATTEMPTS = 8
#: AM-003 §3: L2 carries the last at most five records, oldest dropped first.
L2_LIMIT = 5
#: The escalation the exhausted chain raises (taxonomy §7.2).
ESC_02 = "ESC-02"
#: The ``human.steering`` intent that records a funded cycle (AM-004 §2: an event, not a table).
FUND_INTENT = "fund_rework_cycle"
#: The stop reasons that consume no repair round (AM-004 §2: recorded as what they were).
CAP_STOPS: tuple[str, ...] = ("stopped_at_cap", "stopped_no_progress")
FINISHED = "finished"
#: The attempts the "what was tried" block shows on one line each (AM-004 §6.1: at most three).
TRIED_SHOWN = 3


# ---------------------------------------------------------------------------
# The facts (derived — no new table, no new column)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AttemptFacts:
    """One implement attempt, read from its row and its ``AttemptRecord`` (AM-003 §3)."""

    attempt_id: str
    n: int
    record_ref: str | None = None
    approach: str = ""
    files_touched: tuple[str, ...] = ()
    source_diff_sha: str = ""
    test_diff_sha: str = ""
    failing_checks: tuple[str, ...] = ()
    error_signature: str = ""
    reason_stopped: str = ""
    stopped_by: str | None = None
    error_class: str | None = None
    wall_used_s: str = ""
    #: No ``AttemptRecord``, or one this build cannot read: a repair may not be launched on it.
    defect: bool = False

    @property
    def stopped_at_cap(self) -> bool:
        return self.reason_stopped in CAP_STOPS

    @property
    def failed(self) -> bool:
        return self.reason_stopped in ("failed", *CAP_STOPS)

    @property
    def fingerprint(self) -> tuple[str, str, tuple[str, ...]]:
        """What "changed the approach" is measured on: the two diff digests and the failing set."""
        return (
            self.source_diff_sha,
            self.test_diff_sha,
            tuple(sorted(self.failing_checks)),
        )

    def tried_line(self) -> str:
        """One line for the packet's "what was tried" (AM-004 §6.1 item 3)."""
        what = " ".join((self.approach or "(no approach recorded)").split())
        if len(what) > 56:
            what = what[:55] + "…"
        how = self.reason_stopped or "unknown"
        if self.stopped_by:
            how = f"{how} ({self.stopped_by})"
        checks = f" · {', '.join(self.failing_checks)}" if self.failing_checks else ""
        return f"{self.attempt_id} {how} — \"{what}\"{checks}"

    def as_payload(self) -> dict[str, Any]:
        return {
            "attempt": self.attempt_id,
            "n": self.n,
            "record_ref": self.record_ref,
            "approach": self.approach,
            "files_touched": list(self.files_touched),
            "source_diff_sha": self.source_diff_sha,
            "test_diff_sha": self.test_diff_sha,
            "failing_checks": list(self.failing_checks),
            "error_signature": self.error_signature,
            "reason_stopped": self.reason_stopped,
            "stopped_by": self.stopped_by,
            "error_class": self.error_class,
            "defect": self.defect,
        }


@dataclass(frozen=True)
class CycleGrant:
    """One ``human.steering`` grant of a directed rework cycle (AM-004 §2)."""

    cycle: int
    direction: str
    approval_id: str
    seq: int
    #: The implement attempt that spent it, once one started after the grant.
    spent_by: str | None = None

    @property
    def spent(self) -> bool:
        return self.spent_by is not None


@dataclass(frozen=True)
class RepairState:
    """The derived repair facts for one task: the numbers the guard and the page both read."""

    task_id: str
    attempts: tuple[AttemptFacts, ...]
    substantive: int
    cap_stops: int
    no_ops: int
    defects: int
    grants: tuple[CycleGrant, ...]
    total_attempts: int
    repeated_signature: bool
    #: Why the last attempt was classified as it was (recorded, so the page can say it).
    notes: tuple[str, ...] = field(default_factory=tuple)

    # -- the counters the design names -------------------------------------------------

    @property
    def first(self) -> AttemptFacts | None:
        return self.attempts[0] if self.attempts else None

    @property
    def last(self) -> AttemptFacts | None:
        return self.attempts[-1] if self.attempts else None

    @property
    def repairs_left(self) -> int:
        return max(0, MAX_SUBSTANTIVE_REPAIRS - self.substantive)

    @property
    def cycles_funded(self) -> int:
        return len(self.grants)

    @property
    def cycles_used(self) -> int:
        return sum(1 for grant in self.grants if grant.spent)

    @property
    def outstanding(self) -> CycleGrant | None:
        """A funded cycle whose attempt has not started: it blocks a second grant (no stacking)."""
        return next((grant for grant in self.grants if not grant.spent), None)

    @property
    def cycles_left(self) -> int:
        return max(0, MAX_REWORK_CYCLES - self.cycles_funded)

    @property
    def exhausted(self) -> bool:
        """The chain is spent and no cycle is outstanding: the next failure is ``ESC-02``."""
        return self.substantive >= MAX_SUBSTANTIVE_REPAIRS and self.outstanding is None

    @property
    def total_exhausted(self) -> bool:
        return self.total_attempts >= MAX_TASK_ATTEMPTS

    @property
    def can_repair(self) -> bool:
        """T-11/T-13/T-22's guard: a repair round left **or** a funded cycle to spend."""
        return not self.total_exhausted and (
            self.substantive < MAX_SUBSTANTIVE_REPAIRS or self.outstanding is not None
        )

    @property
    def mode(self) -> str:
        """``cycle`` while a funded cycle is unspent, else ``repair`` while a round is left."""
        if self.outstanding is not None:
            return "cycle"
        if self.substantive < MAX_SUBSTANTIVE_REPAIRS:
            return "repair"
        return "exhausted"

    def render(self) -> str:
        """The numbers, in one place, for the console and the packet (AM-004 §6.1 item 2)."""
        return (
            f"attempts      {len(self.attempts)} implement, {self.total_attempts} task-wide "
            f"(cap {MAX_TASK_ATTEMPTS})\n"
            f"repairs       {self.substantive} substantive of {MAX_SUBSTANTIVE_REPAIRS} "
            f"(cap stops {self.cap_stops}, no-ops {self.no_ops}, defects {self.defects})\n"
            f"cycles        {self.cycles_used} used of {MAX_REWORK_CYCLES}, "
            f"{self.cycles_funded} funded"
            + (f", {self.outstanding.cycle} outstanding" if self.outstanding else "")
        )


def _task(conn: psycopg.Connection, task_id: str) -> dict[str, Any]:
    row = conn.execute("SELECT * FROM task WHERE id = %s", (task_id,)).fetchone()
    if row is None:
        raise Refusal(CONFLICT, f"task {task_id} does not exist")
    return row


def _implement_rows(conn: psycopg.Connection, task_id: str) -> list[dict[str, Any]]:
    return list(
        conn.execute(
            """
            SELECT a.id, a.n, a.log_ref, a.started_at, a.ended_at, a.error_class
              FROM attempt AS a
              JOIN step AS s ON s.id = a.step_id
              JOIN run AS r ON r.id = s.run_id
             WHERE r.task_id = %s AND s.stage = 'implement'
             ORDER BY a.started_at, a.id
            """,
            (task_id,),
        ).fetchall()
    )


def _record(conn: psycopg.Connection, log_ref: str | None) -> dict[str, Any] | None:
    """The ``AttemptRecord`` artifact, or ``None`` when it is missing or unreadable."""
    if not log_ref:
        return None
    try:
        payload = json.loads(artifacts.read(conn, log_ref).decode("utf-8"))
    except (Refusal, ValueError, UnicodeDecodeError):
        return None
    return payload if isinstance(payload, dict) else None


def _facts(row: dict[str, Any], record: dict[str, Any] | None, ordinal: int) -> AttemptFacts:
    """``ordinal`` is the attempt's place in the task's implement sequence (``attempt.n`` is per step)."""
    if record is None:
        return AttemptFacts(
            attempt_id=row["id"],
            n=ordinal,
            record_ref=row["log_ref"],
            error_class=row["error_class"],
            defect=True,
        )
    return AttemptFacts(
        attempt_id=str(record.get("attempt") or row["id"]),
        n=ordinal,
        record_ref=row["log_ref"],
        approach=str(record.get("approach") or ""),
        files_touched=tuple(str(item) for item in (record.get("files_touched") or [])),
        source_diff_sha=str(record.get("source_diff_sha") or ""),
        test_diff_sha=str(record.get("test_diff_sha") or ""),
        failing_checks=tuple(str(item) for item in (record.get("failing_checks") or [])),
        error_signature=str(record.get("error_signature") or ""),
        reason_stopped=str(record.get("reason_stopped") or ""),
        stopped_by=record.get("stopped_by"),
        error_class=record.get("error_class") or row["error_class"],
        wall_used_s=str(record.get("wall_used_s") or ""),
        defect=False,
    )


def _first_event_seq(conn: psycopg.Connection, attempt_id: str) -> int | None:
    row = conn.execute(
        "SELECT min(seq) AS seq FROM event WHERE attempt_id = %s", (attempt_id,)
    ).fetchone()
    return int(row["seq"]) if row and row["seq"] is not None else None


def _grants(conn: psycopg.Connection, task_id: str) -> tuple[CycleGrant, ...]:
    """The recorded cycle grants and which attempt spent each one (derived, never stored)."""
    rows = conn.execute(
        "SELECT seq, payload FROM event "
        "WHERE task_id = %s AND type = 'human.steering' AND payload->>'intent' = %s "
        "ORDER BY seq",
        (task_id, FUND_INTENT),
    ).fetchall()
    if not rows:
        return ()
    attempt_seqs: list[tuple[int, str]] = []
    for attempt_row in _implement_rows(conn, task_id):
        first_seq = _first_event_seq(conn, attempt_row["id"])
        if first_seq is not None:
            attempt_seqs.append((first_seq, str(attempt_row["id"])))
    attempt_seqs.sort()
    grants: list[CycleGrant] = []
    for index, row in enumerate(rows, start=1):
        payload = row["payload"] or {}
        spent_by = next(
            (attempt_id for seq, attempt_id in attempt_seqs if seq > int(row["seq"])), None
        )
        grants.append(
            CycleGrant(
                cycle=int(payload.get("cycle") or index),
                direction=str(payload.get("direction") or ""),
                approval_id=str(payload.get("approval_id") or ""),
                seq=int(row["seq"]),
                spent_by=spent_by,
            )
        )
    return tuple(grants)


def state(conn: psycopg.Connection, task_id: str) -> RepairState:
    """Read the derived repair facts: attempts, substantive repairs, stops, grants."""
    _task(conn, task_id)
    facts = [
        _facts(row, _record(conn, row["log_ref"]), index)
        for index, row in enumerate(_implement_rows(conn, task_id), start=1)
    ]
    substantive = cap_stops = no_ops = defects = 0
    notes: list[str] = []
    previous: AttemptFacts | None = None
    for index, current in enumerate(facts):
        if current.defect:
            # A repair without its record cannot be shown to have changed anything: it is both a
            # defect (AM-003 §3) and, conservatively, a spent round.
            defects += 1
            notes.append(f"{current.attempt_id}: no AttemptRecord (defect)")
            if index > 0:
                substantive += 1
            previous = current
            continue
        if current.stopped_at_cap:
            # A cap stop consumes no round, whichever attempt it is (AM-004 §1: the live run's
            # first attempt was cut off at the cumulative-token cap before it wrote a test).
            cap_stops += 1
            notes.append(f"{current.attempt_id}: stopped at a cap, no round spent")
        elif index == 0:
            notes.append(f"{current.attempt_id}: the change itself, no round spent")
        else:
            changed = previous is not None and current.fingerprint != previous.fingerprint
            measured = bool(any(current.fingerprint))
            if changed:
                substantive += 1
                notes.append(f"{current.attempt_id}: substantive repair (the change moved)")
            elif not measured:
                # Nothing the record could compare: a round cannot be shown to have been saved, so
                # it is counted (conservative on the agent, never on the owner).
                substantive += 1
                notes.append(
                    f"{current.attempt_id}: substantive (no diff/failing-check record to compare)"
                )
            else:
                no_ops += 1
                notes.append(f"{current.attempt_id}: changed nothing, no round spent")
        previous = current
    signatures = [
        fact.error_signature
        for fact in facts[:-1]
        if fact.error_signature and not fact.defect
    ]
    last = facts[-1] if facts else None
    repeated = bool(
        last is not None
        and last.error_signature
        and not last.defect
        and last.reason_stopped != FINISHED
        and last.error_signature in signatures
    )
    total = conn.execute(
        "SELECT count(*) AS n FROM attempt AS a JOIN step AS s ON s.id = a.step_id "
        "JOIN run AS r ON r.id = s.run_id WHERE r.task_id = %s",
        (task_id,),
    ).fetchone()["n"]
    return RepairState(
        task_id=task_id,
        attempts=tuple(facts),
        substantive=substantive,
        cap_stops=cap_stops,
        no_ops=no_ops,
        defects=defects,
        grants=_grants(conn, task_id),
        total_attempts=int(total),
        repeated_signature=repeated,
        notes=tuple(notes),
    )


# ---------------------------------------------------------------------------
# L2 — the records a repair attempt carries (AM-003 §3)
# ---------------------------------------------------------------------------


def l2(conn: psycopg.Connection, task_id: str, *, limit: int = L2_LIMIT) -> tuple[AttemptFacts, ...]:
    """The last at most ``limit`` attempt records, oldest first (the oldest are dropped first)."""
    facts = state(conn, task_id).attempts
    return facts[-limit:]


def l2_pack(conn: psycopg.Connection, task_id: str) -> str:
    """The text a repair attempt is handed: what was tried and what must not be repeated."""
    facts = l2(conn, task_id)
    if not facts:
        return ""
    lines = [
        "WHAT WAS TRIED (from the platform's AttemptRecords; do not repeat a failed approach)",
        f"task        {task_id}",
    ]
    current = state(conn, task_id)
    lines.append(
        f"repairs     {current.substantive} substantive of {MAX_SUBSTANTIVE_REPAIRS}; "
        f"cycles {current.cycles_used} of {MAX_REWORK_CYCLES}"
    )
    for fact in facts:
        if fact.defect:
            lines.append(f"  {fact.attempt_id}  NO RECORD (a defect; this attempt is not evidence)")
            continue
        lines.append(f"  {fact.attempt_id}  {fact.reason_stopped or 'unknown'}")
        lines.append(f"    approach   {fact.approach or '(none recorded)'}")
        if fact.files_touched:
            lines.append(f"    files      {', '.join(fact.files_touched)}")
        if fact.failing_checks:
            lines.append(f"    failing    {', '.join(fact.failing_checks)}")
        lines.append(f"    record     {fact.record_ref}")
    repeated = [fact for fact in facts if fact.error_signature and fact.reason_stopped != FINISHED]
    signatures = {fact.error_signature for fact in repeated}
    if signatures:
        lines.append(
            "A failure signature that repeats one above parks ESC-02: change the approach, do not "
            "re-run the same hypothesis."
        )
    return "\n".join(lines) + "\n"


def repair_input(conn: psycopg.Connection, task_id: str) -> tuple[str | None, str]:
    """The artifact a repair attempt carries as its ``input_ref``: the L2 pack (one row, one ref).

    Returns ``(artifact_ref, text)``; ``(None, "")`` for a first attempt, which carries no record
    because there is nothing to carry.
    """
    text = l2_pack(conn, task_id)
    if not text:
        return None, ""
    task = _task(conn, task_id)
    artifact = artifacts.register(
        conn,
        text.encode("utf-8"),
        kind="evidence",
        scope="task",
        data_class=task["data_class"],
        media_type="text/plain",
        task_id=task_id,
    )
    return artifact.id, text


# ---------------------------------------------------------------------------
# The guard — one rule for T-11, T-13 and T-22
# ---------------------------------------------------------------------------


def guard(conn: psycopg.Connection, task_id: str, transition_id: str) -> None:
    """T-11/T-13/T-22's guard: a substantive repair left, or a funded cycle to spend (AM-004 §2).

    The previous attempt's record is part of the guard, not a nicety: a repair launched without it
    would re-explore the repository and retry the same hypothesis (AM-003 §3's ``ESC-02`` rule),
    which is exactly what the record exists to prevent.
    """
    facts = state(conn, task_id)
    if facts.total_exhausted:
        raise Refusal(
            CONFLICT,
            f"{transition_id}'s guard is not met: task {task_id} has spent {facts.total_attempts} "
            f"attempt(s); the task total is bounded at {MAX_TASK_ATTEMPTS} (state-machine.md §6.1)",
            detail="the remaining exits are accept, reject or a new task (AM-003 §3)",
        )
    last = facts.last
    if last is not None and last.defect:
        raise Refusal(
            PROTOCOL,
            f"{transition_id}'s guard is not met: the last implement attempt ({last.attempt_id}) "
            "has no readable AttemptRecord",
            detail=(
                "a repair carries the prior attempt's record in L2 and cannot be launched without "
                "it (AM-003 §3: skipping the record is a defect)"
            ),
        )
    if not facts.can_repair:
        raise Refusal(
            CONFLICT,
            f"{transition_id}'s guard is not met: task {task_id} has spent "
            f"{facts.substantive} substantive repair(s) of {MAX_SUBSTANTIVE_REPAIRS} and no rework "
            "cycle is funded",
            detail=(
                f"the chain is exhausted: the task parks ESC-02 for the owner, whose directed "
                f"request_change funds one cycle (at most {MAX_REWORK_CYCLES}) (AM-004 §2)"
            ),
        )


# ---------------------------------------------------------------------------
# The loop's decision point (T-11 / T-22) and the ESC-02 park
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RepairOutcome:
    task_id: str
    action: str  # "repair" | "cycle" | "escalated"
    transition: str | None
    mode: str
    cycle: int | None
    state: RepairState
    code: str | None = None
    approval_id: str | None = None
    packet_ref: str | None = None

    def render(self) -> str:
        lines = [f"task          {self.task_id}  action {self.action}"]
        if self.transition:
            lines.append(
                f"transition    {self.transition}  (a {self.mode} attempt"
                + (f", rework cycle {self.cycle}" if self.cycle else "")
                + ")"
            )
        if self.code:
            lines.append(f"escalation    {self.code}  parked for the owner")
        if self.packet_ref:
            lines.append(f"packet        {self.packet_ref}")
        if self.approval_id:
            lines.append(f"approval      {self.approval_id}  gate change")
        lines.append(self.state.render())
        return "\n".join(lines)


def _latest_gate_set(conn: psycopg.Connection, task_id: str):
    from . import verify

    return verify.latest(conn, task_id)


def _escalation_cause(conn: psycopg.Connection, task_id: str) -> str:
    """The one fact the escalation is raised for: a repeated signature, or the spent chain."""
    facts = state(conn, task_id)
    if facts.repeated_signature and facts.last is not None:
        return (
            f"the last attempt's failure signature repeats an earlier attempt's "
            f"({facts.last.attempt_id})"
        )
    if facts.total_exhausted:
        return f"the task total is spent ({facts.total_attempts} of {MAX_TASK_ATTEMPTS} attempts)"
    return (
        f"the implement/repair chain is spent ({facts.substantive} substantive repairs of "
        f"{MAX_SUBSTANTIVE_REPAIRS})"
    )


def begin_repair(
    conn: psycopg.Connection,
    task_id: str,
    *,
    reason: str,
    actor: str = "system",
    config: Any = None,
    table: Any = None,
    view: str = "owner",
    requested_by: str = "system",
) -> RepairOutcome:
    """The loop's decision point after a failure: repair, spend a funded cycle, or park ``ESC-02``.

    T-11 is the row from ``verifying`` (a failed gate) and T-22 the row from ``reviewing`` (a binding
    finding); both make the same decision, so both are made here. The escalation is not a refusal
    the caller may ignore: it parks the task with a packet and a change gate the owner can decide,
    which is the design's ``ESC-02`` ("hold; do not 'try once more'").
    """
    if conn.autocommit:
        raise Refusal(CONFLICT, "a repair decision must run inside a transaction")
    task = _task(conn, task_id)
    state_now = task["state"]
    if state_now == "closed":
        raise Refusal(CONFLICT, f"task {task_id} is closed ({task['outcome']}); nothing repairs")
    if state_now == "verifying":
        gate_set = _latest_gate_set(conn, task_id)
        if gate_set is None:
            raise Refusal(
                CONFLICT,
                f"no gate set is recorded for {task_id}; T-11 answers a ladder verdict, not a guess",
                detail="run `steerme verify run <task>` first",
            )
        if gate_set.composition == "error":
            raise Refusal(
                CONFLICT,
                "the gate set errored (the environment, not the change): that is ESC-03, not a repair",
                detail="T-17 parks the task for an incident; a repair would blame the agent",
            )
        if gate_set.composition != "fail":
            raise Refusal(
                CONFLICT,
                f"the gate set composed {gate_set.composition!r}, not 'fail': there is nothing to repair",
                detail="a pass goes to review (T-10); a not_run is a protocol problem, not a repair",
            )
        transition = "T-11"
    elif state_now == "reviewing":
        from . import review

        recorded = review.latest(conn, task_id)
        if recorded is None or not recorded.gating_findings:
            raise Refusal(
                CONFLICT,
                f"task {task_id} is reviewing but no binding finding is recorded: nothing to repair",
                detail="T-22 answers a gating finding; the gate itself is T-21",
            )
        transition = "T-22"
    else:
        raise Refusal(
            CONFLICT,
            f"a repair decision starts from verifying or reviewing, not {state_now!r}",
            detail="the owner's request_change is T-13 (`steerme task request-change`)",
        )

    facts = state(conn, task_id)
    if facts.repeated_signature or not facts.can_repair:
        return escalate(
            conn,
            task_id,
            code=ESC_02,
            reason=f"{_escalation_cause(conn, task_id)}: {reason}",
            actor=actor,
            config=config,
            table=table,
            view=view,
            requested_by=requested_by,
        )
    cycle = facts.outstanding.cycle if facts.mode == "cycle" and facts.outstanding else None
    result = lifecycle.perform(
        conn,
        task_id,
        transition,
        actor=actor,
        reason=reason,
        stage="verify" if transition == "T-11" else "review",
        rework_cycle=cycle,
    )
    return RepairOutcome(
        task_id=task_id,
        action="cycle" if cycle else "repair",
        transition=result.transition_id,
        mode=facts.mode,
        cycle=cycle,
        state=facts,
    )


def escalate(
    conn: psycopg.Connection,
    task_id: str,
    *,
    code: str = ESC_02,
    reason: str,
    actor: str = "system",
    config: Any = None,
    table: Any = None,
    view: str = "owner",
    requested_by: str = "system",
):
    """Park the task with a coded escalation, its packet and the gate that can decide its exit.

    ``ESC-02``'s exit is the owner's directed ``request_change`` (AM-004 §2); the page is the same
    one-screen packet, with the "why you are being asked" block (AM-004 §6.1). A packet is a
    rendering, so opening this gate moves no evidence hash by itself.
    """
    from . import approvals, packet as packet_module

    record = taxonomy.code_record(code)
    if code not in taxonomy.ESCALATIONS:
        raise Refusal(PROTOCOL, f"{code} is not an escalation (ESC-xx); T-17 parks the task")
    if not isinstance(reason, str) or not reason.strip():
        raise Refusal(PROTOCOL, f"{code} needs a one-line reason naming what stopped")
    task = _task(conn, task_id)
    if task["state"] == "closed":
        raise Refusal(CONFLICT, f"task {task_id} is closed; an escalation cannot reopen it")
    if task["state"] == "parked":
        raise Refusal(
            CONFLICT,
            f"task {task_id} is already parked ({task['park_reason']}); an escalation is a park, "
            "not a second one",
        )
    stage = {
        "verifying": "verify",
        "reviewing": "review",
        "working": "implement",
    }.get(task["state"], "implement")
    lifecycle.perform(
        conn,
        task_id,
        "T-17",
        actor=actor,
        reason=reason.strip(),
        park_reason="approval",
        code=code,
        stage=stage,
    )
    if config is None or table is None:
        raise Refusal(
            PROTOCOL,
            f"{code} needs the platform configuration and the policy table to open its packet gate",
            detail="the owner's exit is a decision on a page; a park with no page is a dead letter",
        )
    built = packet_module.build(conn, task_id, view=view, gate="change", config=config)
    recorded = packet_module.record(conn, built, data_class=task["data_class"])
    requested = approvals.request(
        conn,
        task_id,
        "change",
        table=table,
        requested_by=requested_by,
        config=config,
        packet_ref=recorded.artifact_ref,
    )
    return RepairOutcome(
        task_id=task_id,
        action="escalated",
        transition="T-17",
        mode="exhausted",
        cycle=None,
        state=state(conn, task_id),
        code=code,
        approval_id=requested.approval_id,
        packet_ref=recorded.artifact_ref,
    )


# ---------------------------------------------------------------------------
# The owner's directed rework cycle (AM-004 §2)
# ---------------------------------------------------------------------------


def normalize_direction(text: str) -> str:
    """The mechanical comparison AM-004 §2 asks for: whitespace and case, nothing else."""
    return " ".join((text or "").split()).casefold()


def fund_cycle(
    conn: psycopg.Connection,
    task_id: str,
    *,
    direction: str,
    approval_id: str,
    actor: str,
) -> int:
    """Record one funded rework cycle and return its number (the grant is an event — D-041).

    Refused when two cycles are already funded, when the previous cycle has not spent its attempt
    (no stacking), or when the direction line repeats an earlier cycle's. The direction is the
    owner's; comparing lines is mechanical, and a reworded duplicate stays the reviewer's risk
    (recorded as a limit in AM-004 §7, not claimed as a control).
    """
    if not isinstance(direction, str) or not direction.strip():
        raise Refusal(
            PROTOCOL,
            "a rework cycle needs a direction: one line saying what to do differently (AM-004 §2)",
        )
    facts = state(conn, task_id)
    if facts.total_exhausted:
        raise Refusal(
            CONFLICT,
            f"task {task_id} has spent {facts.total_attempts} attempt(s); the task total is bounded at "
            f"{MAX_TASK_ATTEMPTS} (state-machine.md §6.1), so no cycle can be funded",
            detail="the remaining exits are accept, reject or a new task (AM-003 §3)",
        )
    if facts.cycles_funded >= MAX_REWORK_CYCLES:
        raise Refusal(
            CONFLICT,
            f"task {task_id} has already funded {facts.cycles_funded} rework cycle(s); the bound is "
            f"{MAX_REWORK_CYCLES} per task",
            detail="the remaining exits are accept, reject or a new task (AM-004 §2)",
        )
    if facts.outstanding is not None:
        raise Refusal(
            CONFLICT,
            f"rework cycle {facts.outstanding.cycle} is funded and its attempt has not started; a "
            "cycle cannot be stacked on an unspent one (AM-004 §2)",
            detail="one attempt per cycle: the grant funds exactly one, and it is spent by an attempt",
        )
    wanted = normalize_direction(direction)
    for grant in facts.grants:
        if normalize_direction(grant.direction) == wanted:
            raise Refusal(
                CONFLICT,
                f"the direction repeats rework cycle {grant.cycle}'s line; a cycle must say what to "
                "do differently this time (AM-004 §2)",
                detail="the comparison is a mechanical line comparison; reword it to say what changed",
            )
    task = _task(conn, task_id)
    cycle = facts.cycles_funded + 1
    eventlog.append(
        conn,
        type="human.steering",
        actor=actor,
        data_class=task["data_class"],
        task_id=task_id,
        payload={
            "intent": FUND_INTENT,
            "idempotency_key": f"{FUND_INTENT}-{task_id}-{cycle}",
            "expected_effect": "one directed implement attempt",
            "ack_due_at": None,
            "cycle": cycle,
            "direction": direction.strip(),
            "approval_id": approval_id,
            "gate": "change",
            "decision": "request_change",
        },
    )
    return cycle


def last_transition_code(conn: psycopg.Connection, task_id: str) -> str | None:
    """The code on the task's most recent transition, when it carried one (``ESC-02`` on a park)."""
    row = conn.execute(
        "SELECT payload FROM event WHERE task_id = %s AND type = 'task.transitioned' "
        "ORDER BY seq DESC LIMIT 1",
        (task_id,),
    ).fetchone()
    if row is None:
        return None
    code = (row["payload"] or {}).get("code")
    return str(code) if code else None


# ---------------------------------------------------------------------------
# The page: why you are being asked (AM-004 §6.1)
# ---------------------------------------------------------------------------


def _spend(conn: psycopg.Connection, task_id: str) -> tuple[float, int, float]:
    """(list-cost spent, human minutes recorded, wall seconds recorded from the attempt records)."""
    cost_row = conn.execute(
        "SELECT COALESCE(SUM((payload->>'cost_usd')::numeric), 0) AS total FROM event "
        "WHERE task_id = %s AND type = 'lane.turn' AND payload ? 'cost_usd'",
        (task_id,),
    ).fetchone()
    minutes_row = conn.execute(
        "SELECT COALESCE(SUM(spent_minutes), 0) AS total FROM approval WHERE task_id = %s",
        (task_id,),
    ).fetchone()
    facts = state(conn, task_id)
    wall = 0.0
    for fact in facts.attempts:
        try:
            wall += float(fact.wall_used_s or 0)
        except ValueError:
            continue
    return float(cost_row["total"]), int(minutes_row["total"]), wall


def _stopped_at(gates: dict[str, Any]) -> dict[str, Any] | None:
    """Where it stopped: the gate that failed, with the platform's own recorded line."""
    records = gates.get("records") or []
    failing = [record for record in records if record.get("verdict") in ("fail", "error", "not_run")]
    if not failing:
        return None
    rank = {"fail": 3, "error": 2, "not_run": 1}
    worst = max(failing, key=lambda record: rank.get(str(record.get("verdict")), 0))
    return {
        "gate_id": str(worst.get("gate_id")),
        "verdict": str(worst.get("verdict")),
        "exit_code": worst.get("exit_code"),
        "detail": str(worst.get("detail") or ""),
        "log_ref": worst.get("artifact_ref"),
        "evidence_ref": gates.get("evidence_ref"),
        "run_index": worst.get("run_index"),
    }


def first_error_line(conn: psycopg.Connection, artifact_ref: str | None, detail: str) -> tuple[str, str]:
    """The failing command's first error line from the platform's own gate log.

    Returns ``(line, source)`` where source is ``gate_log`` when the line was read from the recorded
    bytes, or ``gate_detail`` when only the gate's summary line exists. Never a paraphrase.
    """
    if artifact_ref:
        try:
            text = artifacts.read(conn, artifact_ref).decode("utf-8", "replace")
        except Refusal:
            text = ""
        markers = ("AssertionError", "FAILED ", "Error:", "error:", "Traceback (most recent call last)")
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            if any(marker in stripped for marker in markers):
                return stripped[:160], "gate_log"
    return (detail or "")[:160], "gate_detail"


def why(
    conn: psycopg.Connection,
    task_id: str,
    *,
    gates: dict[str, Any],
    review_block: dict[str, Any],
) -> dict[str, Any] | None:
    """The "why you are being asked" block, or ``None`` when this page asks nothing unusual.

    AM-004 §6.1: every packet that carries a ``request_change``, an ``ESC-02``, a block or a rework
    cycle says where it stopped, how many attempts were spent (total, substantive, cap stops,
    no-ops, cycles), what was tried, and what a cycle would cost — bounded to the one screen, with
    the refs as the path to the full record.
    """
    task = _task(conn, task_id)
    if task["state"] != "parked" or task["park_reason"] != "approval":
        return None
    facts = state(conn, task_id)
    code = last_transition_code(conn, task_id)
    binding = list(review_block.get("binding") or [])
    if not (code or binding or facts.cycles_funded):
        return None
    cost_spent, human_spent, wall_spent = _spend(conn, task_id)
    cost_cap = float(task["cost_cap_usd"])
    wall_cap = float(task["wall_cap_s"] or 0)
    human_cap = int(task["human_cap_min"] or 0)
    stopped = _stopped_at(gates)
    if stopped is not None:
        line, source = first_error_line(conn, stopped.get("log_ref"), stopped["detail"])
        stopped["first_error"] = line
        stopped["first_error_source"] = source
    tried = [
        fact.tried_line() for fact in list(reversed(facts.attempts))[:TRIED_SHOWN] if not fact.defect
    ]
    hidden = max(0, len([fact for fact in facts.attempts if not fact.defect]) - TRIED_SHOWN)
    block = None
    if binding:
        first = binding[0]
        block = {
            "finding": str(first.get("id")),
            "severity": str(first.get("severity")),
            "where": str(first.get("where")),
            "kind": str(first.get("kind")),
            "claim": str(first.get("claim")),
            "reproduction": str(first.get("reproduction") or ""),
            "ac": first.get("ac"),
        }
    options = [
        {
            "option": "fund a cycle (T-13)",
            "consequence": (
                f"one directed attempt, cycle {facts.cycles_funded + 1} of {MAX_REWORK_CYCLES}"
            ),
        },
        {
            "option": "approve anyway (T-29)",
            "consequence": "accepted with this record; nothing is delivered in E1",
        },
        {
            "option": "reject (T-18)",
            "consequence": "closes cancelled and deletes the worktree (the rollback)",
        },
        {"option": "stop", "consequence": "same rollback as reject; the record keeps why"},
    ]
    return {
        "needed": True,
        "code": code,
        "summary": (
            taxonomy.code_record(code).meaning
            if code in taxonomy.ESCALATIONS
            else (
                "a binding review finding" if binding else "a funded rework cycle"
            )
        ),
        "default_action": (
            taxonomy.code_record(code).default_action if code in taxonomy.ESCALATIONS else ""
        ),
        "stopped_at": stopped,
        "attempts": {
            "count": len(facts.attempts),
            "total": len(facts.attempts),
            "task_total": facts.total_attempts,
            "task_total_cap": MAX_TASK_ATTEMPTS,
            "substantive": facts.substantive,
            "substantive_cap": MAX_SUBSTANTIVE_REPAIRS,
            "cap_stops": facts.cap_stops,
            "no_ops": facts.no_ops,
            "defects": facts.defects,
            "cycles_used": facts.cycles_used,
            "cycles_funded": facts.cycles_funded,
            "cycles_cap": MAX_REWORK_CYCLES,
            "summary": (
                f"{len(facts.attempts)} attempt(s): {facts.cap_stops} cap stop(s), "
                f"{facts.no_ops} no-op(s), {facts.substantive} substantive; repairs "
                f"{facts.substantive} of {MAX_SUBSTANTIVE_REPAIRS}; cycles {facts.cycles_used} of "
                f"{MAX_REWORK_CYCLES}"
            ),
        },
        "tried": tried,
        "tried_hidden": hidden,
        "record_refs": [fact.record_ref for fact in facts.attempts if fact.record_ref],
        "block": block,
        "next_attempt": {
            "repairs_left": facts.repairs_left,
            "cycles_left": facts.cycles_left,
            "cost_left_usd": f"{max(0.0, cost_cap - cost_spent):.4f}",
            "wall_left_s": f"{max(0.0, wall_cap - wall_spent):.0f}",
            "human_left_min": max(0, human_cap - human_spent),
            "direction_required": True,
        },
        "options": options,
        "record": f"steerme task show {task_id}",
    }


__all__ = [
    "AttemptFacts",
    "CAP_STOPS",
    "CycleGrant",
    "ESC_02",
    "FUND_INTENT",
    "L2_LIMIT",
    "MAX_REWORK_CYCLES",
    "MAX_SUBSTANTIVE_REPAIRS",
    "MAX_TASK_ATTEMPTS",
    "RepairOutcome",
    "RepairState",
    "begin_repair",
    "escalate",
    "first_error_line",
    "fund_cycle",
    "guard",
    "l2",
    "l2_pack",
    "last_transition_code",
    "normalize_direction",
    "repair_input",
    "state",
    "why",
]
