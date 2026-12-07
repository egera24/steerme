"""T-29, the E1 closing row: an accepted change closes ``completed`` with no delivery (D-076).

The owner enacted the row on 2026-12-07 in answer to the question recorded in the E1 brief §5.1. These
tests hold the guard it carries: a **valid** ``change`` approval, no delivery in scope, the task at the
change gate, and nothing accepted without the owner's decision.
"""

from __future__ import annotations

import pytest

from steerme import accept, approvals, lifecycle, policy
from steerme.refusal import APPROVAL_UNAVAILABLE, CONFLICT, PROTOCOL, Refusal
from conftest import seed_task

TABLE = policy.shipped_table()


def park_at_the_change_gate(conn, task_id: str = "T-000101", *, state: str = "parked") -> None:
    seed_task(conn, task_id=task_id, state=state)
    conn.commit()


def approve_the_change(conn, task_id: str = "T-000101") -> str:
    requested = approvals.request(conn, task_id, "change", table=TABLE)
    conn.commit()
    row = conn.execute("SELECT * FROM approval WHERE id = %s", (requested.approval_id,)).fetchone()
    approvals.decide(
        conn,
        requested.approval_id,
        actor="human:owner",
        decision="approve",
        reason="the change is what I asked for",
        shown_evidence_hash=row["evidence_hash"],
        shown_policy_version=row["policy_version"],
        spent_minutes=7,
        current_policy_version=TABLE.policy_version,
    )
    conn.commit()
    return requested.approval_id


def test_an_accepted_change_closes_completed_with_its_record(app_conn):
    park_at_the_change_gate(app_conn)
    approval_id = approve_the_change(app_conn)

    result = accept.accept_change(
        app_conn,
        "T-000101",
        approval_id=approval_id,
        table=TABLE,
        actor="human:owner",
        reason="accepted: the three classifications are correct now",
    )
    app_conn.commit()

    assert result.from_state == "parked" and result.to_state == "closed"
    assert result.outcome == "completed"
    row = app_conn.execute("SELECT * FROM task WHERE id = 'T-000101'").fetchone()
    assert row["state"] == "closed" and row["outcome"] == "completed" and row["closed_at"] is not None
    # T-29 is the transition in the chain, and the owner's act carries the versions they saw.
    transition = app_conn.execute(
        "SELECT payload FROM event WHERE task_id = 'T-000101' AND type = 'task.transitioned' "
        "ORDER BY seq DESC LIMIT 1"
    ).fetchone()["payload"]
    assert transition["transition"] == "T-29"
    assert transition["to"] == "closed" and transition["outcome"] == "completed"
    steering = app_conn.execute(
        "SELECT payload, actor FROM event WHERE task_id = 'T-000101' AND type = 'human.steering'"
    ).fetchone()
    assert steering["actor"] == "human:owner"
    assert steering["payload"]["approval_id"] == approval_id
    assert steering["payload"]["evidence_hash"] == result.evidence_hash
    assert steering["payload"]["policy_version"] == TABLE.policy_version


def test_a_closed_task_cannot_be_accepted_twice(app_conn):
    park_at_the_change_gate(app_conn)
    approval_id = approve_the_change(app_conn)
    accept.accept_change(
        app_conn, "T-000101", approval_id=approval_id, table=TABLE, actor="human:owner", reason="ok"
    )
    app_conn.commit()

    with pytest.raises(Refusal) as caught:
        accept.accept_change(
            app_conn, "T-000101", approval_id=approval_id, table=TABLE, actor="human:owner", reason="again"
        )
    assert caught.value.code == CONFLICT
    assert "closed" in caught.value.message or "parked" in caught.value.message


def test_a_stale_approval_is_refused(app_conn):
    park_at_the_change_gate(app_conn)
    approval_id = approve_the_change(app_conn)
    # A config change moves `policy_version` on: the approval is invalidated by design (D-047), and
    # the acceptance must refuse it rather than reuse it.
    moved = policy.PolicyTable(
        policy_version="0123456789abcdef",
        ceilings=TABLE.ceilings,
        launch=TABLE.launch,
        approval_tiers=TABLE.approval_tiers,
    )

    with pytest.raises(Refusal) as caught:
        accept.accept_change(
            app_conn, "T-000101", approval_id=approval_id, table=moved, actor="human:owner", reason="ok"
        )
    assert caught.value.code == APPROVAL_UNAVAILABLE
    assert "policy version" in caught.value.message


def test_an_approval_for_another_gate_is_refused(app_conn):
    park_at_the_change_gate(app_conn)
    seed_task(app_conn, task_id="T-000102", state="parked")
    app_conn.commit()
    requested = approvals.request(app_conn, "T-000102", "merge", table=TABLE)
    app_conn.commit()

    with pytest.raises(Refusal) as caught:
        accept.accept_change(
            app_conn,
            "T-000102",
            approval_id=requested.approval_id,
            table=TABLE,
            actor="human:owner",
            reason="ok",
        )
    assert caught.value.code == CONFLICT
    assert "merge" in caught.value.message


def test_an_approval_for_another_task_is_refused(app_conn):
    park_at_the_change_gate(app_conn)
    seed_task(app_conn, task_id="T-000103", state="parked")
    app_conn.commit()
    other = approvals.request(app_conn, "T-000103", "change", table=TABLE)
    app_conn.commit()

    with pytest.raises(Refusal) as caught:
        accept.accept_change(
            app_conn, "T-000101", approval_id=other.approval_id, table=TABLE, actor="human:owner", reason="ok"
        )
    assert caught.value.code == CONFLICT
    assert "belongs to task" in caught.value.message


def test_a_delivery_target_with_work_in_scope_is_refused(app_conn):
    park_at_the_change_gate(app_conn)
    app_conn.execute(
        "UPDATE task SET delivery_target = 'github_public_ruleset' WHERE id = 'T-000101'"
    )
    app_conn.commit()
    approval_id = approve_the_change(app_conn)

    with pytest.raises(Refusal) as caught:
        accept.accept_change(
            app_conn, "T-000101", approval_id=approval_id, table=TABLE, actor="human:owner", reason="ok"
        )
    assert caught.value.code == CONFLICT
    assert "delivery target" in caught.value.message


def test_the_transition_itself_needs_a_recorded_approve(app_conn):
    """The structural half of the guard: no approve in the store, no T-29 — even via `perform`."""
    park_at_the_change_gate(app_conn)

    with pytest.raises(Refusal) as caught:
        lifecycle.perform(
            app_conn, "T-000101", "T-29", actor="human:owner", reason="no decision was recorded"
        )
    assert caught.value.code == CONFLICT
    assert "change` approve" in caught.value.message


def test_the_transition_refuses_a_task_parked_for_another_reason(app_conn):
    seed_task(app_conn, task_id="T-000104", state="parked", park_reason="budget")
    app_conn.commit()

    with pytest.raises(Refusal) as caught:
        lifecycle.perform(app_conn, "T-000104", "T-29", actor="human:owner", reason="not at the gate")
    assert caught.value.code == CONFLICT
    assert "budget" in caught.value.message


def test_an_acceptance_needs_a_one_line_reason(app_conn):
    park_at_the_change_gate(app_conn)
    approval_id = approve_the_change(app_conn)

    with pytest.raises(Refusal) as caught:
        accept.accept_change(
            app_conn, "T-000101", approval_id=approval_id, table=TABLE, actor="human:owner", reason="  "
        )
    assert caught.value.code == PROTOCOL
