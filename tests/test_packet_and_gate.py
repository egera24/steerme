"""The packet and the change gate (E1.6, AC-E1-18/19/20): the script, the screen, the decisions.

A real repository and a real worktree throughout: the change is made on disk, the ladder runs it, a
scripted reviewer reads the same diff bytes, the report walks T-09 → T-10 → T-21, and the three
decisions (approve+accept, request-change, reject+rollback) are exercised on real rows.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from steerme import (
    accept,
    approvals,
    audit,
    decline,
    lifecycle,
    packet,
    policy,
    report,
    review,
    runtime,
    verify,
    workspace,
)
from steerme.refusal import CONFLICT, PROTOCOL, Refusal
from conftest import seed_task

import support

OWNER = "human:owner"


def fake_review_runtime(payload: dict):
    text = "REVIEW:\n" + json.dumps(payload)

    def make_runtime(_prompt: str) -> runtime.CodingRuntime:
        return runtime.FakeRuntime(
            runtime.FakeBehaviour(
                events=(
                    runtime.RuntimeEvent(kind="session_started"),
                    runtime.RuntimeEvent(
                        kind="usage",
                        usage={"input_uncached": 800, "cache_read": 0, "cache_write": 0,
                               "output": 100, "reasoning_out": 0},
                        cost_usd="0.010000",
                        cost_source="fake",
                    ),
                    runtime.RuntimeEvent(kind="turn_ended"),
                    runtime.RuntimeEvent(kind="session_ended", text=text, cost_usd="0.010000",
                                         cost_source="fake"),
                ),
                exit_code=0,
            ),
            marker_dir=Path("."),
        )

    return make_runtime


@pytest.fixture()
def ladder(app_conn, owner_conn, aut_home, tmp_path):
    """The real change and a passed ladder, but no review yet (the T-10 state)."""
    upstream, base = support.make_upstream(tmp_path)
    loaded = support.make_config(tmp_path, upstream)
    support.seed_change_task(owner_conn, "T-000701", base)
    support.make_change(app_conn, "T-000701", loaded)
    gate_set = verify.run_profile(app_conn, "T-000701", config=loaded)
    assert gate_set.composition == "pass", gate_set.render()
    app_conn.commit()
    return loaded, policy.shipped_table(), "T-000701", upstream


def fake_review(app_conn, task: str, loaded, *, severity: str = "minor", kind: str = "advisory",
                line: int = 2, verdict: str = "approve") -> review.ReviewRecord:
    run = review.run_review(
        app_conn,
        task,
        config=loaded,
        make_runtime=fake_review_runtime(
            {
                "verdict": verdict,
                "findings": [
                    {"severity": severity, "category": "maintainability", "file": "app/classifier.py",
                     "line": line, "claim": "the branch order is subtle", "evidence": "see the diff",
                     "evidence_kind": kind,
                     "reproduction": "pytest -q tests/test_classifier.py" if kind == "reproduced" else ""}
                ] if severity else [],
            }
        ),
        model_alias="sonnet",
        lane_id="lane-claude-review",
        worker_id="test-reviewer",
    )
    app_conn.commit()
    return run.record


@pytest.fixture()
def change(app_conn, ladder):
    """The ladder's change plus its review record (the gate's precondition)."""
    loaded, table, task, upstream = ladder
    record = fake_review(app_conn, task, loaded)
    return loaded, table, record, task, upstream


# --- AC-E1-18: the packet, the script and one screen ------------------------


def test_the_packet_fits_one_screen_for_an_m_size_change(app_conn, change):
    loaded, _table, record, task, _upstream = change
    built = packet.build(app_conn, task, config=loaded)
    fits = built.fits
    assert fits["fits"], fits
    assert fits["lines"] <= packet.PACKET_MAX_LINES
    assert fits["columns"] <= packet.PACKET_MAX_COLUMNS
    assert record.findings_ref in built.rendered
    assert "NOT RUN (deferred, never a pass)" in built.rendered
    assert "verdict APPROVE" in built.rendered
    assert "owner view" in built.rendered


def test_the_script_is_generated_from_the_ac_bindings(app_conn, change):
    loaded, _table, _record, task, _upstream = change
    built = packet.build(app_conn, task, config=loaded)
    criteria = built.payload["acceptance"]
    lines = built.payload["acceptance_script"]["lines"]
    assert built.payload["acceptance_script"]["from_criteria"] == len(criteria) == 2
    assert len(lines) == len(criteria)
    by_ac = {line["ac_id"]: line for line in lines}
    # AC-1's assertion binding is the command's target; AC-2's exec binding is the command itself.
    assert "tests/test_classifier.py::test_unhappy_is_negative" in by_ac[1]["command"]
    assert by_ac[2]["command"] == "python -m pytest -q"
    assert by_ac[1]["binding"] == criteria[0]["check"]
    # The page shows the same lines, and the preamble puts the owner in the worktree.
    for line in lines:
        assert line["command"] in built.rendered
    assert "cd '" in built.rendered


def test_a_packet_over_the_budget_is_refused(app_conn, change, monkeypatch):
    loaded, _table, _record, task, _upstream = change
    monkeypatch.setattr(packet, "PACKET_MAX_LINES", 5)
    with pytest.raises(Refusal) as caught:
        packet.build(app_conn, task, config=loaded)
    assert caught.value.code == PROTOCOL
    assert "one-screen budget" in caught.value.message


def test_both_views_carry_the_sections_and_the_same_verdict(app_conn, change):
    loaded, _table, _record, task, _upstream = change
    owner = packet.build(app_conn, task, config=loaded, view="owner")
    reviewer = packet.build(app_conn, task, config=loaded, view="coding_reviewer")
    for page in (owner.rendered, reviewer.rendered):
        for section in ("1 WHAT WAS ASKED", "2 RISK", "3 WHERE", "4 GATES", "5 CHANGES",
                        "6 REVIEW", "7 DECIDE", "8 ACTIONS"):
            assert section in page
        assert "NO HUMAN READ THIS CODE" in page
        assert "NOT RUN" in page
    assert "ACCEPTANCE SCRIPT" in owner.rendered
    assert "AC -> CHECK MAP" in reviewer.rendered
    assert owner.payload["decision"]["evidence_hash"] == reviewer.payload["decision"]["evidence_hash"]


def test_a_code_review_packet_without_a_review_says_so(app_conn, owner_conn, aut_home):
    seed_task(owner_conn, task_id="T-000750", state="working", risk_tier="RSK3")
    owner_conn.commit()
    built = packet.build(app_conn, "T-000750")
    assert "THE REQUIRED REVIEW IS NOT RECORDED" in built.rendered
    assert "code_review" in built.rendered


# --- AC-E1-19: the report, the three decisions and the audit ----------------


def test_the_report_stops_at_the_review_then_opens_the_gate(app_conn, ladder):
    """The design's order: T-09 → T-10 → (REV1) → T-21, one resumable stage, never reordered."""
    loaded, table, task, _upstream = ladder
    first = report.report_change(app_conn, task, config=loaded, table=table)
    app_conn.commit()
    assert first.status == report.STATUS_AWAITING_REVIEW
    assert first.transitions == ("T-09", "T-10")
    assert first.state == "reviewing"
    assert "review run" in first.next_action

    record = fake_review(app_conn, task, loaded)
    second = report.report_change(app_conn, task, config=loaded, table=table)
    app_conn.commit()
    assert second.status == report.STATUS_READY
    assert second.transitions == ("T-21",)
    assert second.state == "parked" and second.park_reason == "approval"
    assert second.review_ref == record.findings_ref
    assert second.packet_fits, (second.packet_lines, second.packet_columns)


def test_a_binding_finding_keeps_the_change_out_of_the_gate(app_conn, ladder):
    loaded, table, task, _upstream = ladder
    report.report_change(app_conn, task, config=loaded, table=table)
    fake_review(
        app_conn, task, loaded, severity="major", kind="reproduced", line=3, verdict="block"
    )
    with pytest.raises(Refusal) as caught:
        report.report_change(app_conn, task, config=loaded, table=table)
    app_conn.rollback()
    assert caught.value.code == CONFLICT
    assert "gating finding" in caught.value.message
    assert app_conn.execute(
        "SELECT state FROM task WHERE id = %s", (task,)
    ).fetchone()["state"] == "reviewing"



def test_the_report_walks_to_the_gate_and_the_owner_accepts(app_conn, change):
    loaded, table, record, task, upstream = change
    result = report.report_change(
        app_conn, task, config=loaded, table=table, requested_by="system"
    )
    app_conn.commit()
    assert result.transitions == ("T-09", "T-10", "T-21")
    assert result.state == "parked" and result.park_reason == "approval"
    assert result.packet_fits, (result.packet_lines, result.packet_columns, result.rendered)
    assert result.review_ref == record.findings_ref

    row = app_conn.execute("SELECT * FROM approval WHERE id = %s", (result.approval_id,)).fetchone()
    assert row["gate"] == "change" and row["decision"] is None
    assert row["evidence_hash"] == packet.evidence_hash(app_conn, row["packet_ref"])
    assert row["evidence_hash"] == audit.approval_evidence_hash(app_conn, task)
    # T-09/T-10/T-21 carry the stage (the third carry).
    stages = {
        row["payload"]["transition"]: row["payload"].get("stage")
        for row in app_conn.execute(
            "SELECT payload FROM event WHERE task_id = %s AND type = 'task.transitioned'", (task,)
        ).fetchall()
    }
    assert stages["T-09"] == "implement"
    assert stages["T-10"] == "verify"
    assert stages["T-21"] == "review"

    decided = approvals.decide(
        app_conn,
        result.approval_id,
        actor=OWNER,
        decision="approve",
        reason="the script passes and the test diff is the change's own",
        shown_evidence_hash=result.evidence_hash,
        shown_policy_version=result.policy_version,
        spent_minutes=6,
        current_policy_version=table.policy_version,
        view="owner",
    )
    app_conn.commit()
    assert decided.view == "owner"
    assert decided.review_ref == record.findings_ref

    accepted = accept.accept_change(
        app_conn, task, approval_id=result.approval_id, table=table, actor=OWNER,
        reason="behaviour matches AC-1 and AC-2",
    )
    app_conn.commit()
    assert (accepted.to_state, accepted.outcome) == ("closed", "completed")
    accepted_event = app_conn.execute(
        "SELECT payload FROM event WHERE task_id = %s AND type = 'task.transitioned' "
        "AND payload->>'transition' = 'T-29'", (task,)
    ).fetchone()
    assert accepted_event["payload"]["stage"] == "deliver"
    exported = audit.export(app_conn, task)
    app_conn.commit()
    assert audit.verify(app_conn, exported.artifact.id).events > 0


def test_a_request_change_reopens_the_work(app_conn, change):
    loaded, table, _record, task, upstream = change
    result = report.report_change(app_conn, task, config=loaded, table=table)
    approvals.decide(
        app_conn,
        result.approval_id,
        actor=OWNER,
        decision="request_change",
        reason="please name the helper's purpose in the test",
        shown_evidence_hash=result.evidence_hash,
        shown_policy_version=result.policy_version,
        spent_minutes=3,
        current_policy_version=table.policy_version,
    )
    app_conn.commit()
    reopened = decline.request_change(
        app_conn, task, approval_id=result.approval_id, reason="the test needs a clearer name",
        actor=OWNER,
    )
    app_conn.commit()
    assert (reopened.from_state, reopened.to_state) == ("parked", "working")
    assert app_conn.execute("SELECT state FROM task WHERE id = %s", (task,)).fetchone()["state"] == "working"


def test_a_reject_closes_the_task_and_deletes_the_worktree(app_conn, change):
    loaded, table, _record, task, upstream = change
    result = report.report_change(app_conn, task, config=loaded, table=table)
    worktree = workspace.recorded(app_conn, task).path
    assert worktree.exists()
    approvals.decide(
        app_conn,
        result.approval_id,
        actor=OWNER,
        decision="reject",
        reason="not what I asked for",
        shown_evidence_hash=result.evidence_hash,
        shown_policy_version=result.policy_version,
        spent_minutes=2,
        current_policy_version=table.policy_version,
    )
    app_conn.commit()
    rejected = decline.reject_change(
        app_conn, task, approval_id=result.approval_id, reason="not what I asked for",
        actor=OWNER, table=table, config=loaded,
    )
    app_conn.commit()
    assert (rejected.to_state, rejected.outcome) == ("closed", "cancelled")
    assert rejected.worktree_action == "delete" and rejected.worktree_released
    assert not worktree.exists()
    # Nothing outside wt/<task> moved: the owner's repository is as it was.
    assert support.git("status", "--porcelain", cwd=upstream) == ""
    assert support.git("rev-parse", "HEAD", cwd=upstream).strip() == app_conn.execute(
        "SELECT base_commit FROM task WHERE id = %s", (task,)
    ).fetchone()["base_commit"]


# --- AC-E1-20: the carries ------------------------------------------------


def test_a_decision_records_its_view_and_the_review_it_rested_on(app_conn, change):
    loaded, table, record, task, upstream = change
    result = report.report_change(app_conn, task, config=loaded, table=table)
    decided = approvals.decide(
        app_conn,
        result.approval_id,
        actor=OWNER,
        decision="approve",
        reason="verified by behaviour",
        shown_evidence_hash=result.evidence_hash,
        shown_policy_version=result.policy_version,
        spent_minutes=4,
        current_policy_version=table.policy_version,
    )
    app_conn.commit()
    row = app_conn.execute("SELECT * FROM approval WHERE id = %s", (result.approval_id,)).fetchone()
    assert row["view"] == "coding_reviewer"  # the documented default (AM-002 §4)
    assert row["review_ref"] == record.findings_ref
    event = app_conn.execute(
        "SELECT payload FROM event WHERE type = 'approval.decided' AND "
        "payload->>'approval_id' = %s", (result.approval_id,)
    ).fetchone()
    assert event["payload"]["view"] == "coding_reviewer"
    assert event["payload"]["review_ref"] == record.findings_ref


def test_an_approve_over_a_block_needs_the_override(app_conn, owner_conn, aut_home, tmp_path):
    """AM-002 §5: a recorded `block` is binding until the owner disposes of it, with a reason."""
    from steerme.canonical import canonical_json_bytes, canonical_timestamp
    from datetime import UTC, datetime

    seed_task(owner_conn, task_id="T-000770", state="parked", park_reason="approval", risk_tier="RSK2")
    owner_conn.commit()
    table = policy.shipped_table()
    from steerme import artifacts

    blocker = review.Finding(
        finding_id="FND-01", severity="major", category="correctness", file="app/x.py", line=3,
        claim="the fix breaks the empty case", evidence="the diff removes the guard",
        evidence_kind="reproduced", binding=True, description_reason="a one-line reason",
        reproduction="pytest -q tests/test_x.py::test_empty fails",
    )
    record = review.record_review(
        app_conn,
        review.ReviewRecord(
            task_id="T-000770", findings_ref="", tier="REV1", review_tier="second_model",
            tier_reason="fixture", pairing=None, reviewer="agent:reviewer", reviewer_mode="agent",
            model_alias="sonnet", model_version="fake", prompt_version=review.PROMPT_VERSION,
            narrative_included=False, findings=(blocker,), suppressed_count=0, verdict="block",
            claimed_verdict="block", attempt_id="A-000770-01", run_id="R-000770-01",
            bundle_ref="F-1", bundle_sha256="0" * 64, source_sha256="a" * 64, test_sha256="b" * 64,
            gate_evidence_ref=None,
            created_at=canonical_timestamp(datetime.now(UTC)),
            implementer_model="opus", implementer_lane="lane-claude",
        ),
    )
    app_conn.commit()
    requested = approvals.request(app_conn, "T-000770", "change", table=table)
    app_conn.commit()
    with pytest.raises(Refusal) as caught:
        approvals.decide(
            app_conn, requested.approval_id, actor=OWNER, decision="approve",
            reason="it is fine", shown_evidence_hash=requested.evidence_hash,
            shown_policy_version=requested.policy_version, spent_minutes=3,
            current_policy_version=table.policy_version,
        )
    app_conn.rollback()
    assert caught.value.code == CONFLICT
    assert "blocks this change" in caught.value.message

    approved = approvals.decide(
        app_conn, requested.approval_id, actor=OWNER, decision="approve",
        reason="the empty case is covered by the new test; overriding the finding",
        shown_evidence_hash=requested.evidence_hash,
        shown_policy_version=requested.policy_version, spent_minutes=3,
        current_policy_version=table.policy_version,
        override_review_ref=record.findings_ref,
    )
    app_conn.commit()
    assert approved.override_review_ref == record.findings_ref
    row = app_conn.execute("SELECT * FROM approval WHERE id = %s", (requested.approval_id,)).fetchone()
    assert row["override_review_ref"] == record.findings_ref


def test_a_code_review_change_is_refused_without_a_review_and_allowed_with_one(
    app_conn, owner_conn, aut_home
):
    from datetime import UTC, datetime
    from steerme.canonical import canonical_timestamp

    seed_task(owner_conn, task_id="T-000780", state="parked", park_reason="approval", risk_tier="RSK3")
    owner_conn.commit()
    table = policy.shipped_table()
    requested = approvals.request(app_conn, "T-000780", "change", table=table)
    app_conn.commit()
    with pytest.raises(Refusal) as caught:
        approvals.decide(
            app_conn, requested.approval_id, actor=OWNER, decision="approve",
            reason="no review", shown_evidence_hash=requested.evidence_hash,
            shown_policy_version=requested.policy_version, spent_minutes=3,
            current_policy_version=table.policy_version,
        )
    app_conn.rollback()
    assert "code_review" in caught.value.message
    assert "RQ-11" in (caught.value.detail or "")
    # Dispose of the undecided row: one approval per open gate, and a new decision is a new row.
    approvals.decide(
        app_conn, requested.approval_id, actor=OWNER, decision="stop",
        reason="no review is recorded; the row is disposed of", shown_evidence_hash=requested.evidence_hash,
        shown_policy_version=requested.policy_version, spent_minutes=1,
        current_policy_version=table.policy_version,
    )
    app_conn.commit()

    review.record_review(
        app_conn,
        review.ReviewRecord(
            task_id="T-000780", findings_ref="", tier="REV1", review_tier="code_review",
            tier_reason="RSK3", pairing=None, reviewer="human:owner", reviewer_mode="owner",
            model_alias="owner", model_version="",
            prompt_version=review.PROMPT_VERSION, narrative_included=False, findings=(),
            suppressed_count=0, verdict="approve", claimed_verdict="approve",
            attempt_id="", run_id="", bundle_ref="F-2", bundle_sha256="0" * 64,
            source_sha256="a" * 64, test_sha256="b" * 64, gate_evidence_ref=None,
            created_at=canonical_timestamp(datetime.now(UTC)),
            implementer_model="opus", implementer_lane="lane-claude",
        ),
    )
    app_conn.commit()
    # The evidence moved (a new artifact), so the request is re-opened before deciding.
    second = approvals.request(app_conn, "T-000780", "change", table=table)
    app_conn.commit()
    second.__class__  # the same shape; the review is now recorded
    decided = approvals.decide(
        app_conn, second.approval_id, actor=OWNER, decision="approve",
        reason="the owner read the code", shown_evidence_hash=second.evidence_hash,
        shown_policy_version=second.policy_version, spent_minutes=9,
        current_policy_version=table.policy_version, view="owner",
    )
    app_conn.commit()
    assert decided.decision == "approve"


def test_approval_present_is_resolved_from_the_store_not_supplied(app_conn, change):
    loaded, table, _record, task, upstream = change
    assert approvals.approval_present(app_conn, task, gate="change", table=table) is False
    result = report.report_change(
        app_conn, task, config=loaded, table=table, requested_by="system"
    )
    assert approvals.approval_present(app_conn, task, gate="change", table=table) is False
    approvals.decide(
        app_conn, result.approval_id, actor=OWNER, decision="approve", reason="ok",
        shown_evidence_hash=result.evidence_hash,
        shown_policy_version=result.policy_version, spent_minutes=2,
        current_policy_version=table.policy_version,
    )
    assert approvals.approval_present(app_conn, task, gate="change", table=table) is True
    approvals.invalidate(app_conn, result.approval_id, cause="evidence_change")
    assert approvals.approval_present(app_conn, task, gate="change", table=table) is False


def test_the_policy_check_has_no_caller_supplied_approval_flag():
    """The carry: a caller-supplied True no longer reaches the engine (there is no flag)."""
    import subprocess
    import sys

    completed = subprocess.run(
        [sys.executable, "-m", "steerme", "policy", "check", "--action", "A6a",
         "--effect-tier", "RSK2", "--approval-present"],
        capture_output=True, text=True, encoding="utf-8", cwd=str(Path(__file__).resolve().parents[1]),
    )
    assert completed.returncode != 0
    assert "unrecognized arguments" in completed.stderr
