"""The bounded repair loop (E1.4, AC-E1-13/14) and the owner's directed rework cycle (AM-004).

A real repository, a real worktree and the real ladder throughout: the counter is derived from the
``AttemptRecord`` bytes an attempt writes, so a stubbed record would prove nothing (D-012). The
attempts are seeded as rows + records because the model call is not what this phase tests; what it
tests is that the *platform* counts, refuses and parks exactly where the design says.
"""

from __future__ import annotations

import pytest

from steerme import (
    approvals,
    artifacts,
    attempt,
    audit,
    decline,
    eventlog,
    lifecycle,
    packet,
    repairs,
    verify,
    workspace,
)
from steerme.canonical import canonical_json_bytes
from steerme.refusal import CONFLICT, PROTOCOL, Refusal

import support

OWNER = "human:owner"
ESC_02 = "ESC-02"


# ---------------------------------------------------------------------------
# Fixtures: a real change that fails its ladder, and seeded attempt records
# ---------------------------------------------------------------------------


@pytest.fixture()
def change(app_conn, owner_conn, aut_home, tmp_path):
    """A real task and a real worktree whose change does **not** pass the ladder (V4/V5 fail)."""
    upstream, base = support.make_upstream(tmp_path)
    loaded = support.make_config(tmp_path, upstream)
    support.seed_change_task(owner_conn, "T-000801", base)
    app_conn.commit()
    workspace.prepare(app_conn, "T-000801", config=loaded)
    app_conn.commit()
    return loaded, policy_table(), "T-000801"


def policy_table():
    from steerme import policy

    return policy.shipped_table()


def write_wrong_change(app_conn, task_id: str, loaded, *, tag: str) -> workspace.DiffSet:
    """A change that adds the acceptance test but not the fix; ``tag`` makes each attempt differ."""
    path = workspace.recorded(app_conn, task_id).path
    (path / "app" / "classifier.py").write_text(
        f"def classify(text):\n    return 'other'  # attempt {tag}\n", encoding="utf-8"
    )
    (path / "tests" / "test_classifier.py").write_text(
        "from app.classifier import classify\n\n\n"
        "def test_classify():\n    assert classify('x') == 'other'\n\n\n"
        "def test_unhappy_is_negative():\n    assert classify('unhappy') == 'negative'\n",
        encoding="utf-8",
    )
    return workspace.capture_diff(app_conn, task_id, config=loaded)


def failed_ladder(app_conn, task_id: str, loaded) -> verify.GateSet:
    gate_set = verify.run_profile(app_conn, task_id, config=loaded)
    assert gate_set.composition == "fail", gate_set.render()
    return gate_set


def seed_attempt(
    app_conn,
    task_id: str,
    *,
    n: int,
    diff: workspace.DiffSet | None = None,
    approach: str = "one adapter attempt",
    failing_checks: tuple[str, ...] = (),
    reason_stopped: str = "finished",
    stopped_by: str | None = None,
    error_class: str | None = None,
    write_record: bool = True,
    event: bool = True,
) -> str:
    """One implement attempt: its run/step/attempt rows and its ``AttemptRecord`` artifact."""
    suffix = task_id.removeprefix("T-")
    run_id = f"R-{suffix}-{n:02d}"
    step_id = f"S-{suffix}-{n:03d}"
    attempt_id = f"A-{suffix}-{n:02d}"
    app_conn.execute(
        """
        INSERT INTO run (
            id, task_id, workflow_version, harness, harness_version, harness_sha256, lane_id,
            model_alias, isolation_tier, isolation_label, workspace_ref, budget_json, egress_mode
        ) VALUES (%s, %s, 'wf-e0.1', 'dsh', '0.1.0', repeat('0', 64), 'lane-test', 'developer',
                  'T0', 'test', 'wt', '{}'::jsonb, 'deny')
        """,
        (run_id, task_id),
    )
    app_conn.execute(
        "INSERT INTO step (id, run_id, seq, stage, kind, label, state) "
        "VALUES (%s, %s, %s, 'implement', 'model', 'implement', 'done')",
        (step_id, run_id, n),
    )
    app_conn.execute(
        """
        INSERT INTO attempt (id, step_id, n, fencing_token, worker_id, ended_at, error_class)
        VALUES (%s, %s, 1, 1, 'test-worker', now(), %s)
        """,
        (attempt_id, step_id, error_class),
    )
    if write_record:
        record = {
            "attempt": attempt_id,
            "run": run_id,
            "step": step_id,
            "approach": approach,
            "files_touched": ["app/classifier.py", "tests/test_classifier.py"],
            "source_diff_sha": diff.source_sha256 if diff else "",
            "test_diff_sha": diff.test_sha256 if diff else "",
            "failing_checks": list(failing_checks),
            "error_signature": attempt.error_signature(
                failing_checks=list(failing_checks),
                error_class=error_class if reason_stopped in ("failed", "stopped_at_cap") else None,
                source_diff_sha=diff.source_sha256 if diff else "",
            ),
            "reason_stopped": reason_stopped,
            "stopped_by": stopped_by,
            "exit_code": 0 if reason_stopped == "finished" else 1,
            "cost_usd": "0.0000",
            "cost_coverage": "list_cost",
            "ledger_rows": 0,
            "wall_cap_s": "1200.000",
            "wall_used_s": "12.000",
            "killed_at_cap": False,
            "error_class": error_class,
        }
        artifact = artifacts.register(
            app_conn,
            canonical_json_bytes(record),
            kind="evidence",
            scope="task",
            data_class="internal",
            media_type="application/json",
            task_id=task_id,
        )
        app_conn.execute(
            "UPDATE attempt SET log_ref = %s WHERE id = %s", (artifact.id, attempt_id)
        )
    if event:
        eventlog.append(
            app_conn,
            type="agent.session.started",
            actor="agent:developer",
            data_class="internal",
            task_id=task_id,
            run_id=run_id,
            step_id=step_id,
            attempt_id=attempt_id,
            payload={"harness": "dsh", "role": "developer"},
        )
    app_conn.commit()
    return attempt_id


def park_esc_02(app_conn, task_id: str, loaded, table) -> repairs.RepairOutcome:
    """Take a working task straight to the ESC-02 park (the ladder half is exercised elsewhere)."""
    outcome = repairs.escalate(
        app_conn,
        task_id,
        code=ESC_02,
        reason="the ladder is spent in this fixture",
        config=loaded,
        table=table,
    )
    app_conn.commit()
    return outcome


def decide_request_change(app_conn, task_id: str, table, *, reason: str) -> str:
    """The owner's request_change on the task's open change gate; returns the approval id."""
    row = app_conn.execute(
        "SELECT * FROM approval WHERE task_id = %s AND decision IS NULL "
        "AND invalidated_by IS NULL ORDER BY requested_at DESC LIMIT 1",
        (task_id,),
    ).fetchone()
    assert row is not None, "no open gate"
    approvals.decide(
        app_conn,
        row["id"],
        actor=OWNER,
        decision="request_change",
        reason=reason,
        shown_evidence_hash=row["evidence_hash"],
        shown_policy_version=row["policy_version"],
        spent_minutes=2,
        current_policy_version=table.policy_version,
        view="owner",
    )
    app_conn.commit()
    return row["id"]


# --- AC-E1-14: the count is substantive repairs, not attempts ---------------


def test_a_cap_stop_and_a_no_op_spend_no_repair_round(app_conn, change):
    loaded, table, task = change
    first = write_wrong_change(app_conn, task, loaded, tag="1")
    seed_attempt(app_conn, task, n=1, diff=first, failing_checks=("V4",), approach="first cut")
    # A cap stop: it never wrote a test, and it changed the worktree.
    second = workspace.capture_diff(app_conn, task, config=loaded)
    seed_attempt(
        app_conn,
        task,
        n=2,
        diff=second,
        failing_checks=("V4",),
        reason_stopped="stopped_at_cap",
        stopped_by="cumulative_tokens",
        error_class="timeout",
        approach="cut off at the token cap",
    )
    # A no-op: the same fingerprint as the attempt before it.
    seed_attempt(app_conn, task, n=3, diff=second, failing_checks=("V4",), approach="re-ran it")

    facts = repairs.state(app_conn, task)
    assert (facts.cap_stops, facts.no_ops, facts.substantive) == (1, 1, 0)
    assert facts.repairs_left == repairs.MAX_SUBSTANTIVE_REPAIRS
    assert facts.can_repair
    assert "cap stops 1" in facts.render()


def test_a_third_attempt_that_changes_nothing_is_a_no_op(app_conn, change):
    loaded, table, task = change
    first = write_wrong_change(app_conn, task, loaded, tag="1")
    seed_attempt(app_conn, task, n=1, diff=first, failing_checks=("V4",))
    seed_attempt(app_conn, task, n=2, diff=first, failing_checks=("V4",), approach="nothing new")
    facts = repairs.state(app_conn, task)
    assert facts.no_ops == 1
    assert facts.substantive == 0
    assert facts.repairs_left == repairs.MAX_SUBSTANTIVE_REPAIRS


def test_a_changed_diff_is_a_substantive_repair(app_conn, change):
    loaded, table, task = change
    first = write_wrong_change(app_conn, task, loaded, tag="1")
    seed_attempt(app_conn, task, n=1, diff=first, failing_checks=("V4",))
    second = write_wrong_change(app_conn, task, loaded, tag="2")
    seed_attempt(app_conn, task, n=2, diff=second, failing_checks=("V4",), approach="narrower")
    facts = repairs.state(app_conn, task)
    assert (facts.substantive, facts.no_ops) == (1, 0)
    assert "substantive repair" in " ".join(facts.notes)


def test_a_repair_without_its_record_is_a_defect_and_cannot_launch(app_conn, change):
    loaded, table, task = change
    first = write_wrong_change(app_conn, task, loaded, tag="1")
    seed_attempt(app_conn, task, n=1, diff=first, failing_checks=("V4",))
    seed_attempt(app_conn, task, n=2, diff=first, write_record=False, approach="forgot the record")
    facts = repairs.state(app_conn, task)
    assert facts.defects == 1
    assert facts.last is not None and facts.last.defect
    with pytest.raises(Refusal) as caught:
        repairs.guard(app_conn, task, "T-11")
    assert caught.value.code == PROTOCOL
    assert "AttemptRecord" in caught.value.message


def test_the_l2_pack_carries_at_most_five_records_oldest_dropped(app_conn, change):
    loaded, table, task = change
    diff = write_wrong_change(app_conn, task, loaded, tag="1")
    for index in range(1, 8):
        seed_attempt(
            app_conn,
            task,
            n=index,
            diff=diff,
            failing_checks=("V4",),
            approach=f"attempt {index}",
            reason_stopped="stopped_at_cap",
        )
    carried = repairs.l2(app_conn, task)
    assert len(carried) == repairs.L2_LIMIT
    assert [fact.n for fact in carried] == [3, 4, 5, 6, 7]
    text = repairs.l2_pack(app_conn, task)
    assert "A-000801-03" in text and "A-000801-07" in text
    assert "A-000801-02" not in text
    ref, packed = repairs.repair_input(app_conn, task)
    assert ref is not None and packed == text


# --- AC-E1-13: three failures park ESC-02, and the page says why -----------


def test_the_third_failure_parks_esc_02_with_the_packet_and_the_why_block(app_conn, change):
    loaded, table, task = change
    # Attempt 1: the change itself.
    write_wrong_change(app_conn, task, loaded, tag="1")
    failed_ladder(app_conn, task, loaded)
    seed_attempt(app_conn, task, n=1, diff=workspace.capture_diff(app_conn, task, config=loaded),
                 failing_checks=("V4", "V5"), approach="first cut")
    lifecycle.perform(app_conn, task, "T-09", actor="system", reason="captured", stage="implement")
    first = repairs.begin_repair(
        app_conn, task, reason="V4 failed", config=loaded, table=table
    )
    app_conn.commit()
    assert (first.action, first.transition) == ("repair", "T-11")

    # Repair 1 and repair 2: each changes the change, so each is substantive.
    for index, tag in ((2, "2"), (3, "3")):
        write_wrong_change(app_conn, task, loaded, tag=tag)
        failed_ladder(app_conn, task, loaded)
        seed_attempt(
            app_conn,
            task,
            n=index,
            diff=workspace.capture_diff(app_conn, task, config=loaded),
            failing_checks=("V4", "V5"),
            approach=f"repair {index - 1}: change the approach ({tag})",
        )
        lifecycle.perform(
            app_conn, task, "T-09", actor="system", reason="captured", stage="implement"
        )
        outcome = repairs.begin_repair(
            app_conn, task, reason=f"V4 failed again ({tag})", config=loaded, table=table
        )
        app_conn.commit()
        if index == 2:
            assert (outcome.action, outcome.transition) == ("repair", "T-11")
        else:
            assert outcome.action == "escalated"
            assert outcome.code == ESC_02

    row = app_conn.execute("SELECT * FROM task WHERE id = %s", (task,)).fetchone()
    assert (row["state"], row["park_reason"]) == ("parked", "approval")
    last = app_conn.execute(
        "SELECT payload FROM event WHERE task_id = %s AND type = 'task.transitioned' "
        "ORDER BY seq DESC LIMIT 1",
        (task,),
    ).fetchone()["payload"]
    assert last["code"] == ESC_02
    assert last["transition"] == "T-17"

    facts = repairs.state(app_conn, task)
    assert facts.substantive == repairs.MAX_SUBSTANTIVE_REPAIRS
    assert facts.exhausted

    # The owner's page carries the "why" block and still fits one screen (AM-004 §6.1).
    shown = packet.read(app_conn, outcome.packet_ref)
    assert "WHY YOU ARE BEING ASKED  ESC-02" in shown
    assert "stopped at  V4 FAIL" in shown
    assert "attempts    3 attempt(s): 0 cap stop(s), 0 no-op(s), 2 substantive" in shown
    assert "tried (newest first)" in shown
    assert "one directed cycle: say what to do differently" in shown
    assert "fund a cycle (T-13)" in shown
    assert packet.evidence_hash(app_conn, outcome.packet_ref) == audit.approval_evidence_hash(
        app_conn, task
    )
    # The budget is measured on the page's prose (a command line is copied, not read): it fits.
    recorded = packet._payload(app_conn, outcome.packet_ref)  # noqa: SLF001 - the recorded measurement
    assert recorded["render"]["fits"] is True, recorded["render"]
    assert recorded["render"]["lines"] <= packet.PACKET_MAX_LINES
    assert recorded["render"]["prose_columns"] <= packet.PACKET_MAX_COLUMNS

    # A fourth repair is refused: the chain is spent and the owner decides (AM-004 §2).
    with pytest.raises(Refusal) as caught:
        lifecycle.perform(app_conn, task, "T-13", actor="system", reason="another look")
    assert caught.value.code == CONFLICT


def test_a_repeated_signature_parks_without_spending_a_repair(app_conn, change):
    loaded, table, task = change
    first = write_wrong_change(app_conn, task, loaded, tag="1")
    failed_ladder(app_conn, task, loaded)
    lifecycle.perform(app_conn, task, "T-09", actor="system", reason="captured", stage="implement")
    seed_attempt(
        app_conn,
        task,
        n=1,
        diff=first,
        failing_checks=("V4", "V5"),
        reason_stopped="failed",
        error_class="tool",
        approach="first hypothesis",
    )
    lifecycle.perform(app_conn, task, "T-11", actor="system", reason="repair 1", stage="verify")
    # The same hypothesis, verbatim: same diff, same failing checks, same error class.
    seed_attempt(
        app_conn,
        task,
        n=2,
        diff=first,
        failing_checks=("V4", "V5"),
        reason_stopped="failed",
        error_class="tool",
        approach="the same hypothesis again",
    )
    lifecycle.perform(app_conn, task, "T-09", actor="system", reason="captured", stage="implement")
    facts = repairs.state(app_conn, task)
    assert facts.repeated_signature
    assert facts.substantive < repairs.MAX_SUBSTANTIVE_REPAIRS
    outcome = repairs.begin_repair(
        app_conn, task, reason="the same failure again", config=loaded, table=table
    )
    app_conn.commit()
    assert outcome.action == "escalated" and outcome.code == ESC_02
    assert repairs.state(app_conn, task).substantive == facts.substantive
    # No third attempt was started: the task is parked, not back in the loop.
    row = app_conn.execute("SELECT state FROM task WHERE id = %s", (task,)).fetchone()
    assert row["state"] == "parked"


# --- AC-E1-13 (AM-004): the owner's directed rework cycle ------------------


def test_a_cycle_is_one_attempt_bounded_and_needs_a_new_direction(app_conn, change):
    loaded, table, task = change
    diff = write_wrong_change(app_conn, task, loaded, tag="1")
    for index in (1, 2, 3):
        seed_attempt(
            app_conn,
            task,
            n=index,
            diff=diff if index == 1 else write_wrong_change(app_conn, task, loaded, tag=str(index)),
            failing_checks=("V4",),
            approach=f"attempt {index}",
        )
    park_esc_02(app_conn, task, loaded, table)

    approval = decide_request_change(app_conn, task, table, reason="narrow the fix to the branch")
    first = decline.request_change(
        app_conn, task, approval_id=approval, reason="narrow the fix to the branch", actor=OWNER
    )
    app_conn.commit()
    assert (first.from_state, first.to_state) == ("parked", "working")
    assert first.rework_cycle == 1
    transition = app_conn.execute(
        "SELECT payload FROM event WHERE task_id = %s AND type = 'task.transitioned' "
        "AND payload->>'transition' = 'T-13' ORDER BY seq DESC LIMIT 1",
        (task,),
    ).fetchone()["payload"]
    assert transition["rework_cycle"] == 1
    grants = app_conn.execute(
        "SELECT payload FROM event WHERE task_id = %s AND type = 'human.steering' "
        "AND payload->>'intent' = 'fund_rework_cycle'",
        (task,),
    ).fetchall()
    assert [row["payload"]["cycle"] for row in grants] == [1]
    assert grants[0]["payload"]["direction"] == "narrow the fix to the branch"

    # An unspent cycle cannot be stacked, and the same direction is refused.
    with pytest.raises(Refusal) as stacked:
        repairs.fund_cycle(app_conn, task, direction="something else", approval_id=approval, actor=OWNER)
    assert "cannot be stacked" in stacked.value.message
    app_conn.rollback()

    # Spend the cycle: a new attempt after the grant.
    seed_attempt(app_conn, task, n=4, diff=write_wrong_change(app_conn, task, loaded, tag="4"),
                 failing_checks=("V4",), approach="the directed fix")
    facts = repairs.state(app_conn, task)
    assert (facts.cycles_funded, facts.cycles_used) == (1, 1)
    assert facts.outstanding is None

    # A second park and the same line: refused. A new line: cycle 2. A third: refused.
    park_esc_02(app_conn, task, loaded, table)
    second_approval = decide_request_change(app_conn, task, table, reason="narrow the fix to the branch")
    with pytest.raises(Refusal) as repeated:
        decline.request_change(
            app_conn,
            task,
            approval_id=second_approval,
            reason="narrow the fix to the branch",
            actor=OWNER,
        )
    assert "repeats rework cycle 1" in repeated.value.message
    app_conn.rollback()

    second = decline.request_change(
        app_conn,
        task,
        approval_id=second_approval,
        reason="bring the failing branch under the existing helper",
        actor=OWNER,
    )
    app_conn.commit()
    assert second.rework_cycle == 2
    seed_attempt(app_conn, task, n=5, diff=write_wrong_change(app_conn, task, loaded, tag="5"),
                 failing_checks=("V4",), approach="the second directed fix")
    park_esc_02(app_conn, task, loaded, table)
    third_approval = decide_request_change(app_conn, task, table, reason="a third idea entirely")
    with pytest.raises(Refusal) as bounded:
        decline.request_change(
            app_conn,
            task,
            approval_id=third_approval,
            reason="a third idea entirely",
            actor=OWNER,
        )
    assert "2 rework cycle" in bounded.value.message
    app_conn.rollback()


def test_a_request_change_with_a_round_left_funds_no_cycle(app_conn, change):
    loaded, table, task = change
    diff = write_wrong_change(app_conn, task, loaded, tag="1")
    seed_attempt(app_conn, task, n=1, diff=diff, failing_checks=("V4",))
    park_esc_02(app_conn, task, loaded, table)
    approval = decide_request_change(app_conn, task, table, reason="fix the branch order")
    result = decline.request_change(
        app_conn, task, approval_id=approval, reason="fix the branch order", actor=OWNER
    )
    app_conn.commit()
    assert result.rework_cycle is None
    count = app_conn.execute(
        "SELECT count(*) AS n FROM event WHERE task_id = %s AND payload->>'intent' = %s",
        (task, "fund_rework_cycle"),
    ).fetchone()["n"]
    assert count == 0


# --- AM-004 §5: paperwork is not a change defect ---------------------------


def test_a_defective_page_is_re_rendered_for_the_same_evidence(app_conn, change):
    loaded, table, task = change
    diff = write_wrong_change(app_conn, task, loaded, tag="1")
    seed_attempt(app_conn, task, n=1, diff=diff, failing_checks=("V4",))
    outcome = park_esc_02(app_conn, task, loaded, table)
    before = audit.approval_evidence_hash(app_conn, task)
    attempts_before = len(repairs.state(app_conn, task).attempts)

    refreshed = packet.refresh(
        app_conn,
        task,
        reason="the page omitted the deferred gates",
        config=loaded,
        table=table,
    )
    app_conn.commit()
    assert refreshed.withdrawn == outcome.approval_id
    old = app_conn.execute(
        "SELECT * FROM approval WHERE id = %s", (outcome.approval_id,)
    ).fetchone()
    assert old["invalidated_by"] == "packet_defect"
    assert old["decision"] is None  # withdrawn, never decided
    new = app_conn.execute(
        "SELECT * FROM approval WHERE id = %s", (refreshed.approval_id,)
    ).fetchone()
    assert new["decision"] is None
    assert new["packet_ref"] == refreshed.packet_ref
    assert new["evidence_hash"] == old["evidence_hash"] == before
    assert audit.approval_evidence_hash(app_conn, task) == before
    assert len(repairs.state(app_conn, task).attempts) == attempts_before
    event = app_conn.execute(
        "SELECT payload FROM event WHERE task_id = %s AND type = 'approval.invalidated' "
        "ORDER BY seq DESC LIMIT 1",
        (task,),
    ).fetchone()["payload"]
    assert event["cause"] == "packet_defect"
    assert event["field"] == "packet_ref"
    # The withdrawn row cannot be decided, and the gate is free for the new request.
    with pytest.raises(Refusal):
        approvals.decide(
            app_conn,
            old["id"],
            actor=OWNER,
            decision="approve",
            reason="stale page",
            shown_evidence_hash=old["evidence_hash"],
            shown_policy_version=old["policy_version"],
            current_policy_version=table.policy_version,
            spent_minutes=2,
        )
    app_conn.rollback()


def test_a_decided_request_stands_and_cannot_be_withdrawn(app_conn, change):
    loaded, table, task = change
    diff = write_wrong_change(app_conn, task, loaded, tag="1")
    seed_attempt(app_conn, task, n=1, diff=diff, failing_checks=("V4",))
    outcome = park_esc_02(app_conn, task, loaded, table)
    row = app_conn.execute(
        "SELECT * FROM approval WHERE id = %s", (outcome.approval_id,)
    ).fetchone()
    approvals.decide(
        app_conn,
        outcome.approval_id,
        actor=OWNER,
        decision="reject",
        reason="not the change I want",
        shown_evidence_hash=row["evidence_hash"],
        shown_policy_version=row["policy_version"],
        current_policy_version=table.policy_version,
        spent_minutes=2,
    )
    app_conn.commit()
    with pytest.raises(Refusal) as caught:
        packet.refresh(
            app_conn, task, reason="page defect", config=loaded, table=table
        )
    assert caught.value.code == CONFLICT
    assert "no undecided change request" in caught.value.message
