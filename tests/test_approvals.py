"""The acceptance record: the approval row, its validity, and the gate-side RQ-11 path (E0.4).

Behaviour against the real store: AC-E0-11's four sentences (an unchanged hash stays valid with no
expiry; a changed hash invalidates; a config change invalidates; silence holds) and AM-002's
``reviewer_unavailable`` act.
"""

from __future__ import annotations

from dataclasses import replace

import pytest

from steerme import approvals, audit, config, policy
from steerme.artifacts import register as register_artifact
from steerme.canonical import canonical_json_bytes
from steerme.paths import repo_root
from steerme.policy import PolicyTable
from steerme.refusal import CONFLICT, POLICY_DENIED, PROTOCOL, Refusal
from conftest import CONFIG_DIR, seed_task

OWNER = "human:owner"


@pytest.fixture()
def table() -> PolicyTable:
    return PolicyTable.from_config(config.load(CONFIG_DIR, repo_root=repo_root()))


@pytest.fixture()
def task(app_conn, owner_conn, aut_home) -> str:
    seed_task(owner_conn)
    owner_conn.commit()
    return "T-000123"


@pytest.fixture()
def parked(app_conn, owner_conn, aut_home) -> str:
    seed_task(owner_conn, state="parked", park_reason="approval")
    owner_conn.commit()
    return "T-000123"


def assert_refusal(code: str, call) -> Refusal:
    with pytest.raises(Refusal) as caught:
        call()
    assert caught.value.code == code, caught.value.render()
    return caught.value


def decide(conn, approval_id, *, table, **kwargs):
    """`approvals.decide` with the two required arguments a test rarely varies."""
    kwargs.setdefault("spent_minutes", 5)
    kwargs.setdefault("current_policy_version", table.policy_version)
    return approvals.decide(conn, approval_id, **kwargs)


def decided(app_conn, table, task_id="T-000123", gate="change"):
    requested = approvals.request(app_conn, task_id, gate, table=table)
    app_conn.commit()
    result = decide(
        app_conn,
        requested.approval_id,
        table=table,
        actor=OWNER,
        decision="approve",
        reason="behaviour matches AC-1; test diff unchanged",
        shown_evidence_hash=requested.evidence_hash,
        shown_policy_version=requested.policy_version,
        spent_minutes=15,
    )
    app_conn.commit()
    return requested, result


# --- request ----------------------------------------------------------------


def test_a_request_binds_evidence_and_policy_and_derives_the_tier(app_conn, table, task):
    requested = approvals.request(app_conn, task, "change", table=table)
    row = app_conn.execute(
        "SELECT * FROM approval WHERE id = %s", (requested.approval_id,)
    ).fetchone()
    assert row["tier"] == "batch"  # RSK1 -> batch (data-model.md §3.6)
    assert row["surface"] == "cli"
    assert row["decision"] is None
    assert row["policy_version"] == table.policy_version
    assert row["evidence_hash"] == audit.approval_evidence_hash(app_conn, task)
    assert len(row["evidence_hash"]) == 64
    packet = app_conn.execute(
        "SELECT kind, sha256 FROM artifact WHERE id = %s", (row["packet_ref"],)
    ).fetchone()
    # E1.6: the gate's packet is the oversight packet (AM-001 §3, rendered for the owner view); the
    # full record export is still written and linked by the request event, and it re-verifies.
    assert packet["kind"] == "packet"
    from steerme import packet as packet_module

    page = packet_module.read(app_conn, row["packet_ref"])
    assert "owner view" in page
    assert "ACCEPTANCE SCRIPT" in page

    event = app_conn.execute(
        "SELECT actor, payload FROM event WHERE type = 'approval.requested'"
    ).fetchone()
    assert event["payload"]["approval_id"] == requested.approval_id
    assert event["payload"]["evidence_hash"] == row["evidence_hash"]
    assert event["payload"]["policy_version"] == table.policy_version
    assert event["payload"]["packet_view"] == "owner"
    exported = event["payload"]["audit_export_ref"]
    assert app_conn.execute(
        "SELECT kind FROM artifact WHERE id = %s", (exported,)
    ).fetchone()["kind"] == "audit_export"
    audit.verify(app_conn, exported)


def test_the_presentation_tier_follows_the_risk_tier(app_conn, owner_conn, table, aut_home):
    seed_task(owner_conn, task_id="T-000200", state="parked", risk_tier="RSK3")
    owner_conn.commit()
    requested = approvals.request(app_conn, "T-000200", "change", table=table)
    row = app_conn.execute(
        "SELECT tier FROM approval WHERE id = %s", (requested.approval_id,)
    ).fetchone()
    assert row["tier"] == "packet"


def test_one_undecided_approval_per_gate(app_conn, table, task):
    first = approvals.request(app_conn, task, "change", table=table)
    refusal = assert_refusal(
        CONFLICT, lambda: approvals.request(app_conn, task, "change", table=table)
    )
    assert first.approval_id in refusal.message
    # A different gate is a different row.
    other = approvals.request(app_conn, task, "plan", table=table)
    assert other.approval_id != first.approval_id


def test_a_decided_row_frees_the_gate_for_a_new_request(app_conn, table, task):
    first, _ = decided(app_conn, table)
    second = approvals.request(app_conn, task, "change", table=table)
    assert second.approval_id != first.approval_id
    assert len(approvals.list_approvals(app_conn, task_id=task)) == 2


# --- decide -----------------------------------------------------------------


def test_a_decision_needs_a_one_line_reason_and_the_shown_hash(app_conn, table, task):
    requested = approvals.request(app_conn, task, "change", table=table)

    def attempt(**overrides):
        values = {
            "actor": OWNER,
            "decision": "approve",
            "reason": "fine",
            "shown_evidence_hash": requested.evidence_hash,
            "shown_policy_version": requested.policy_version,
            "spent_minutes": 5,
            "current_policy_version": table.policy_version,
        }
        values.update(overrides)
        return approvals.decide(app_conn, requested.approval_id, **values)

    assert_refusal(PROTOCOL, lambda: attempt(reason="  "))
    assert_refusal(PROTOCOL, lambda: attempt(reason="two\nlines"))
    assert_refusal(PROTOCOL, lambda: attempt(shown_evidence_hash="0" * 64))
    assert_refusal(PROTOCOL, lambda: attempt(shown_policy_version="ffffffffffffffff"))
    assert_refusal(POLICY_DENIED, lambda: attempt(actor="agent:reviewer"))
    assert_refusal(PROTOCOL, lambda: attempt(decision="maybe"))
    assert_refusal(PROTOCOL, lambda: attempt(surface="notification"))
    assert_refusal(PROTOCOL, lambda: attempt(spent_minutes=None))

    result = attempt()
    assert result.decision == "approve"
    row = app_conn.execute(
        "SELECT * FROM approval WHERE id = %s", (requested.approval_id,)
    ).fetchone()
    assert (row["decision"], row["decided_by"], row["spent_minutes"]) == (
        "approve",
        OWNER,
        5,
    )
    event = app_conn.execute(
        "SELECT actor, payload FROM event WHERE type = 'approval.decided'"
    ).fetchone()
    assert event["actor"] == OWNER
    assert event["payload"]["decision"] == "approve"
    assert event["payload"]["reason"] == "fine"
    assert event["payload"]["spent_minutes"] == 5


def test_a_decided_row_is_terminal(app_conn, table, task):
    requested, _ = decided(app_conn, table)
    assert_refusal(
        CONFLICT,
        lambda: decide(
            app_conn,
            requested.approval_id,
            table=table,
            actor=OWNER,
            decision="reject",
            reason="changed my mind",
            shown_evidence_hash=requested.evidence_hash,
            shown_policy_version=requested.policy_version,
        ),
    )


def test_a_decision_whose_policy_moved_on_is_refused(app_conn, table, task):
    requested = approvals.request(app_conn, task, "change", table=table)

    def approve(current):
        return decide(
            app_conn,
            requested.approval_id,
            table=table,
            actor=OWNER,
            decision="approve",
            reason="still the same diff",
            shown_evidence_hash=requested.evidence_hash,
            shown_policy_version=requested.policy_version,
            current_policy_version=current,
            spent_minutes=6,
        )

    refusal = assert_refusal(CONFLICT, lambda: approve("ffffffffffffffff"))
    assert "stale" in refusal.message
    # Disposing of it is still possible, and then a new request is a new row.
    decide(
        app_conn,
        requested.approval_id,
        table=table,
        actor=OWNER,
        decision="stop",
        reason="the policy version moved; re-request",
        shown_evidence_hash=requested.evidence_hash,
        shown_policy_version=requested.policy_version,
        current_policy_version="ffffffffffffffff",
    )
    approvals.request(app_conn, task, "change", table=table)


# --- check: no expiry, and the three invalidators ---------------------------


def test_an_approval_is_valid_after_ninety_days(app_conn, table, task):
    """AC-E0-11: age is never a factor. Backdate the request, then decide; nothing else changes."""
    requested = approvals.request(app_conn, task, "change", table=table)
    app_conn.execute(
        "UPDATE approval SET requested_at = now() - interval '90 days' WHERE id = %s",
        (requested.approval_id,),
    )
    app_conn.commit()
    decide(
        app_conn,
        requested.approval_id,
        table=table,
        actor=OWNER,
        decision="approve",
        reason="behaviour matches AC-1; test diff unchanged",
        shown_evidence_hash=requested.evidence_hash,
        shown_policy_version=requested.policy_version,
        spent_minutes=12,
    )
    app_conn.commit()
    result = approvals.check(app_conn, requested.approval_id, table=table)
    assert result.valid, result.reasons
    assert result.age_days >= 90
    assert "age" in result.render()


def test_a_changed_evidence_set_invalidates(app_conn, table, task):
    requested, _ = decided(app_conn, table)
    before = approvals.check(app_conn, requested.approval_id, table=table)
    assert before.valid

    register_artifact(
        app_conn,
        canonical_json_bytes({"diff": "the change moved on"}),
        kind="source_diff",
        scope="task",
        data_class="internal",
        media_type="application/json",
        task_id=task,
    )
    app_conn.commit()
    after = approvals.check(app_conn, requested.approval_id, table=table)
    assert not after.valid
    assert not after.evidence_current
    assert any("evidence set changed" in reason for reason in after.reasons)


def test_a_reverted_evidence_change_makes_it_valid_again(app_conn, table, task):
    """The check is a comparison, not a latch: only the digest decides, no expiry (D-047).

    The first version of this test never changed the evidence and never reverted it (the review
    called it out): it now registers a diff, sees the approval go stale, removes the artifact row
    and sees it return to valid.
    """
    requested, _ = decided(app_conn, table)
    artifact = register_artifact(
        app_conn,
        canonical_json_bytes({"diff": "a change that will be withdrawn"}),
        kind="source_diff",
        scope="task",
        data_class="internal",
        media_type="application/json",
        task_id=task,
    )
    app_conn.commit()
    assert not approvals.check(app_conn, requested.approval_id, table=table).valid
    app_conn.execute("DELETE FROM artifact WHERE id = %s", (artifact.id,))
    app_conn.commit()
    result = approvals.check(app_conn, requested.approval_id, table=table)
    assert result.valid, result.reasons
    assert result.evidence_current


def test_a_policy_change_invalidates(app_conn, table, task):
    requested, _ = decided(app_conn, table)
    moved = replace(table, policy_version="ffffffffffffffff")
    result = approvals.check(app_conn, requested.approval_id, table=moved)
    assert not result.valid
    assert not result.policy_current
    assert any("policy version moved" in reason for reason in result.reasons)


def test_an_undecided_approval_is_not_valid_and_silence_holds(app_conn, table, task):
    requested = approvals.request(app_conn, task, "change", table=table)
    result = approvals.check(app_conn, requested.approval_id, table=table)
    assert not result.valid
    assert any("silence holds" in reason for reason in result.reasons)
    state = app_conn.execute("SELECT state FROM task WHERE id = %s", (task,)).fetchone()["state"]
    assert state == "queued"  # nothing proceeded


def test_a_rejected_decision_is_not_a_valid_approval(app_conn, table, task):
    requested = approvals.request(app_conn, task, "change", table=table)
    decide(
        app_conn,
        requested.approval_id,
        table=table,
        actor=OWNER,
        decision="request_change",
        reason="the test diff is missing the regression test",
        shown_evidence_hash=requested.evidence_hash,
        shown_policy_version=requested.policy_version,
    )
    app_conn.commit()
    result = approvals.check(app_conn, requested.approval_id, table=table)
    assert not result.valid
    assert any("request_change" in reason for reason in result.reasons)


# --- invalidate -------------------------------------------------------------


def test_invalidate_records_the_cause_and_the_event(app_conn, table, task):
    requested, _ = decided(app_conn, table)
    result = approvals.invalidate(
        app_conn,
        requested.approval_id,
        cause="evidence_change",
        new_value="a" * 64,
    )
    app_conn.commit()
    assert not result.replayed
    row = app_conn.execute(
        "SELECT invalidated_by, invalidated_at FROM approval WHERE id = %s",
        (requested.approval_id,),
    ).fetchone()
    assert row["invalidated_by"] == "evidence_change"
    assert row["invalidated_at"] is not None
    event = app_conn.execute(
        "SELECT payload FROM event WHERE type = 'approval.invalidated'"
    ).fetchone()
    assert event["payload"]["cause"] == "evidence_change"
    assert event["payload"]["field"] == "evidence_hash"
    assert event["payload"]["new"] == "a" * 64
    # A second invalidation is a replay: no second event.
    again = approvals.invalidate(app_conn, requested.approval_id, cause="evidence_change")
    assert again.replayed
    count = app_conn.execute(
        "SELECT count(*) AS n FROM event WHERE type = 'approval.invalidated'"
    ).fetchone()["n"]
    assert count == 1


def test_an_invalidated_approval_cannot_be_approved(app_conn, table, task):
    requested = approvals.request(app_conn, task, "change", table=table)
    app_conn.commit()
    approvals.invalidate(app_conn, requested.approval_id, cause="diff_change")
    assert_refusal(
        CONFLICT,
        lambda: decide(
            app_conn,
            requested.approval_id,
            table=table,
            actor=OWNER,
            decision="approve",
            reason="looks fine to me",
            shown_evidence_hash=requested.evidence_hash,
            shown_policy_version=requested.policy_version,
        ),
    )


# --- the gate-side RQ-11 (AM-002) -------------------------------------------


def _rsk3_parked(owner_conn) -> None:
    seed_task(
        owner_conn,
        task_id="T-000300",
        state="parked",
        park_reason="approval",
        risk_tier="RSK3",
        task_class="TC-10",
    )
    owner_conn.commit()


def test_a_held_code_review_task_stays_held_until_the_act(app_conn, owner_conn, table, aut_home):
    """AM-002 §3: without the owner's recorded act the task holds; it is not an RQ-11 refusal."""
    _rsk3_parked(owner_conn)
    requested = approvals.request(app_conn, "T-000300", "change", table=table)
    app_conn.commit()
    held = approvals.check(app_conn, requested.approval_id, table=table)
    assert not held.valid and held.task_state == "parked"
    refusals = app_conn.execute(
        "SELECT count(*) AS n FROM event WHERE type = 'intake.refused'"
    ).fetchone()["n"]
    assert refusals == 0


def test_the_reviewer_unavailable_act_turns_it_into_rq_11(app_conn, owner_conn, table, aut_home):
    _rsk3_parked(owner_conn)
    approvals.request(app_conn, "T-000300", "change", table=table)
    app_conn.commit()

    result = approvals.reviewer_unavailable(
        app_conn,
        "T-000300",
        reviewer_mode="absent",
        reason="I will not review this change and no agent mode is authorised",
    )
    app_conn.commit()
    assert result.tier == "RSK3"
    assert result.task_class == "TC-10"
    assert (result.task_state, result.outcome) == ("closed", "refused")

    refusal = app_conn.execute(
        "SELECT actor, payload FROM event WHERE type = 'intake.refused'"
    ).fetchone()
    assert refusal["actor"] == OWNER
    payload = refusal["payload"]
    assert payload["code"] == "RQ-11"
    assert payload["reviewer_mode"] == "absent"
    assert payload["reviewer_unavailable"] is True
    assert payload["tier"] == "RSK3"
    assert payload["what_would_unblock"]
    record = app_conn.execute(
        "SELECT kind, sha256 FROM artifact WHERE id = %s", (result.evidence_ref,)
    ).fetchone()
    assert record["kind"] == "evidence"
    transitions = app_conn.execute(
        "SELECT payload FROM event WHERE type = 'task.transitioned'"
    ).fetchone()
    assert transitions["payload"]["outcome"] == "refused"
    assert transitions["payload"]["transition"] == "T-24"


def test_only_the_owner_may_record_reviewer_unavailable(app_conn, owner_conn, table, aut_home):
    _rsk3_parked(owner_conn)
    approvals.request(app_conn, "T-000300", "change", table=table)
    app_conn.commit()
    assert_refusal(
        POLICY_DENIED,
        lambda: approvals.reviewer_unavailable(
            app_conn,
            "T-000300",
            reviewer_mode="owner",
            reason="unavailable",
            actor="agent:developer",
        ),
    )


def test_reviewer_unavailable_needs_a_parked_code_review_task(app_conn, table, task):
    """RSK1 is not the code_review tier, and a queued task is not at the change gate."""
    assert_refusal(
        CONFLICT,
        lambda: approvals.reviewer_unavailable(
            app_conn,
            task,
            reviewer_mode="owner",
            reason="I will not review it",
        ),
    )


# --- the fail-up checkpoint that produces a code_review task ----------------

from steerme import tasks  # noqa: E402  (kept beside the tests that use it)


def test_a_retier_raises_the_tier_and_records_the_trigger(app_conn, owner_conn, table, aut_home):
    seed_task(owner_conn, task_id="T-000400", risk_tier="RSK2")
    owner_conn.commit()
    result = tasks.retier(
        app_conn, "T-000400", tier="RSK3", trigger="the diff touches migrations/0004_x.sql"
    )
    app_conn.commit()
    assert (result.from_tier, result.to_tier) == ("RSK2", "RSK3")
    row = app_conn.execute(
        "SELECT risk_tier, risk_escalated_by FROM task WHERE id = %s", ("T-000400",)
    ).fetchone()
    assert row["risk_tier"] == "RSK3"
    assert "migrations" in row["risk_escalated_by"]
    event = app_conn.execute("SELECT payload FROM event WHERE type = 'task.retiered'").fetchone()
    assert (event["payload"]["from"], event["payload"]["to"]) == ("RSK2", "RSK3")
    assert_refusal(
        CONFLICT,
        lambda: tasks.retier(app_conn, "T-000400", tier="RSK1", trigger="a lower tier"),
    )


# --- S33: the risky-tier approvals the review found open ---------------------


def test_an_rsk4_change_cannot_be_approved(app_conn, owner_conn, table, aut_home):
    """RSK4 is out of scope in v1 (matrix §5.1–§5.2); a fail-up to it must not open a gate."""
    seed_task(
        owner_conn, task_id="T-000700", state="parked", park_reason="approval", risk_tier="RSK2"
    )
    owner_conn.commit()
    tasks.retier(app_conn, "T-000700", tier="RSK4", trigger="the diff adds an irreversible deploy")
    requested = approvals.request(app_conn, "T-000700", "change", table=table)
    app_conn.commit()
    refusal = assert_refusal(
        CONFLICT,
        lambda: decide(
            app_conn,
            requested.approval_id,
            table=table,
            actor=OWNER,
            decision="approve",
            reason="out of scope",
            shown_evidence_hash=requested.evidence_hash,
            shown_policy_version=requested.policy_version,
        ),
    )
    assert "RSK4" in refusal.message


def test_a_fail_up_change_needs_a_review_even_below_rsk3(app_conn, owner_conn, table, aut_home):
    """AM-001 §6.6: any diff that trips a fail-up is a code_review, not only the RSK3 tier."""
    seed_task(
        owner_conn, task_id="T-000701", state="parked", park_reason="approval", risk_tier="RSK1"
    )
    owner_conn.commit()
    tasks.retier(app_conn, "T-000701", tier="RSK2", trigger="the diff touches auth/")
    requested = approvals.request(app_conn, "T-000701", "change", table=table)
    app_conn.commit()
    refusal = assert_refusal(
        CONFLICT,
        lambda: decide(
            app_conn,
            requested.approval_id,
            table=table,
            actor=OWNER,
            decision="approve",
            reason="looks fine",
            shown_evidence_hash=requested.evidence_hash,
            shown_policy_version=requested.policy_version,
        ),
    )
    assert "code_review" in refusal.message


def test_a_closed_task_makes_the_approval_invalid(app_conn, table, task, aut_home):
    from steerme import lifecycle

    requested, _ = decided(app_conn, table)
    lifecycle.perform(
        app_conn, task, "T-23", actor="system", reason="the environment failed", worktree="none"
    )
    app_conn.commit()
    result = approvals.check(app_conn, requested.approval_id, table=table)
    assert not result.valid
    assert any("closed" in reason for reason in result.reasons)


def test_request_change_is_refused_on_an_invalidated_approval(app_conn, table, task):
    requested = approvals.request(app_conn, task, "change", table=table)
    app_conn.commit()
    approvals.invalidate(app_conn, requested.approval_id, cause="diff_change")
    app_conn.commit()
    assert_refusal(
        CONFLICT,
        lambda: decide(
            app_conn,
            requested.approval_id,
            table=table,
            actor=OWNER,
            decision="request_change",
            reason="please fix the test",
            shown_evidence_hash=requested.evidence_hash,
            shown_policy_version=requested.policy_version,
        ),
    )


def test_reviewer_unavailable_requires_the_open_change_gate(app_conn, owner_conn, aut_home):
    _rsk3_parked(owner_conn)
    refusal = assert_refusal(
        CONFLICT,
        lambda: approvals.reviewer_unavailable(
            app_conn, "T-000300", reviewer_mode="owner", reason="no review"
        ),
    )
    assert "open change approval" in refusal.message


def test_reviewer_unavailable_disposes_of_the_open_gate(app_conn, owner_conn, table, aut_home):
    _rsk3_parked(owner_conn)
    requested = approvals.request(app_conn, "T-000300", "change", table=table)
    app_conn.commit()
    approvals.reviewer_unavailable(
        app_conn, "T-000300", reviewer_mode="absent", reason="no review can be served"
    )
    app_conn.commit()
    row = app_conn.execute(
        "SELECT decision FROM approval WHERE id = %s", (requested.approval_id,)
    ).fetchone()
    assert row["decision"] == "stop"
    assert approvals.list_approvals(app_conn, state="open") == []


def test_an_invalid_actor_is_refused_not_rewritten(app_conn, table, task):
    assert_refusal(
        PROTOCOL,
        lambda: approvals.request(app_conn, task, "change", table=table, requested_by="agent:"),
    )
    requested = approvals.request(app_conn, task, "change", table=table)
    app_conn.commit()
    assert_refusal(
        PROTOCOL,
        lambda: approvals.invalidate(
            app_conn, requested.approval_id, cause="diff_change", actor="nobody"
        ),
    )
