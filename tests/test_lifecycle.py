"""One transition function (E0.3): the table, the guards, replay and the coded rejection.

AC-E0-14's second half: "a state transition outside the table's guard is rejected" — never a
silent skip. ``state-machine.md`` §4's T-05/T-17/T-18/T-23/T-24 are implemented; everything else
is a ``conflict``.
"""

from __future__ import annotations

import pytest
from conftest import base_request

from autonomus import eventlog, lifecycle, tasks
from autonomus.intake import parse_request
from autonomus.refusal import CONFLICT, PROTOCOL, Refusal

POLICY = "0123456789abcdef"


def create_queued(conn) -> str:
    result = tasks.submit(conn, parse_request(base_request()), policy_version=POLICY)
    conn.commit()
    assert result.task_id
    return result.task_id


def create_triage(conn) -> str:
    request = base_request(task_class="TC-09", current_behaviour={"kind": "n/a-new"})
    result = tasks.submit(conn, parse_request(request), policy_version=POLICY)
    conn.commit()
    assert result.task_id
    return result.task_id


def transitions(conn, task_id: str) -> list[dict]:
    return [row for row in tasks.task_events(conn, task_id) if row["type"] == "task.transitioned"]


def assert_conflict(call) -> Refusal:
    with pytest.raises(Refusal) as caught:
        call()
    assert caught.value.code == CONFLICT, caught.value.render()
    return caught.value


# ---------------------------------------------------------------------------
# T-17 park
# ---------------------------------------------------------------------------


def test_t17_parks_a_queued_task_and_writes_one_transition(app_conn, aut_home):
    task_id = create_queued(app_conn)
    result = tasks.park(app_conn, task_id, reason="approval", note="waiting for the change gate")
    app_conn.commit()

    assert (result.from_state, result.to_state, result.park_reason) == ("queued", "parked", "approval")
    row = tasks.get_task(app_conn, task_id)
    assert row["state"] == "parked"
    assert row["park_reason"] == "approval"
    events = transitions(app_conn, task_id)
    assert len(events) == 1
    payload = events[0]["payload"]
    assert payload["from"] == "queued"
    assert payload["to"] == "parked"
    assert payload["park_reason"] == "approval"
    assert payload["reason"] == "waiting for the change gate"
    assert payload["transition"] == "T-17"
    assert payload["worktree"] == "none"


def test_a_replayed_transition_is_a_no_op_with_no_second_event(app_conn, aut_home):
    task_id = create_queued(app_conn)
    tasks.park(app_conn, task_id, reason="approval", note="first")
    app_conn.commit()
    before = len(tasks.task_events(app_conn, task_id))

    replay = lifecycle.perform(
        app_conn, task_id, "T-17", actor="human:owner", reason="first", park_reason="approval"
    )
    app_conn.commit()
    assert replay.replayed is True
    assert replay.to_state == "parked"
    assert len(tasks.task_events(app_conn, task_id)) == before


def test_parking_a_parked_task_for_a_different_reason_is_a_conflict(app_conn, aut_home):
    task_id = create_queued(app_conn)
    tasks.park(app_conn, task_id, reason="approval", note="first")
    app_conn.commit()
    refusal = assert_conflict(
        lambda: lifecycle.perform(
            app_conn, task_id, "T-17", actor="human:owner", reason="second", park_reason="budget"
        )
    )
    assert "parked" in refusal.message


def test_a_park_reason_must_come_from_the_enum(app_conn, aut_home):
    task_id = create_queued(app_conn)
    with pytest.raises(Refusal) as caught:
        lifecycle.perform(
            app_conn, task_id, "T-17", actor="human:owner", reason="x", park_reason="nonsense"
        )
    assert caught.value.code in (PROTOCOL, CONFLICT)


# ---------------------------------------------------------------------------
# T-18 cancel and T-20 terminal
# ---------------------------------------------------------------------------


def test_t18_cancels_a_parked_task_and_carries_an_outcome(app_conn, aut_home):
    task_id = create_queued(app_conn)
    tasks.park(app_conn, task_id, reason="approval", note="hold")
    app_conn.commit()
    result = tasks.cancel(app_conn, task_id, note="owner cancelled")
    app_conn.commit()

    assert (result.to_state, result.outcome) == ("closed", "cancelled")
    row = tasks.get_task(app_conn, task_id)
    assert row["state"] == "closed"
    assert row["outcome"] == "cancelled"
    assert row["closed_at"] is not None
    events = transitions(app_conn, task_id)
    assert events[-1]["payload"]["outcome"] == "cancelled"
    assert events[-1]["payload"]["worktree"] == "none"


def test_t18_does_not_apply_to_a_queued_task(app_conn, aut_home):
    task_id = create_queued(app_conn)
    refusal = assert_conflict(lambda: tasks.cancel(app_conn, task_id, note="too early"))
    assert "parked" in refusal.message


def test_a_closed_task_is_terminal_t20(app_conn, aut_home):
    task_id = create_queued(app_conn)
    tasks.park(app_conn, task_id, reason="approval", note="hold")
    app_conn.commit()
    tasks.cancel(app_conn, task_id, note="cancel")
    app_conn.commit()

    for transition_id in ("T-17", "T-18", "T-23", "T-24", "T-05"):
        refusal = assert_conflict(
            lambda transition_id=transition_id: lifecycle.perform(
                app_conn,
                task_id,
                transition_id,
                actor="human:owner",
                reason="after close",
                park_reason="approval",
                code="RQ-02",
            )
        )
        assert "terminal" in refusal.message or "closed" in refusal.message


# ---------------------------------------------------------------------------
# Rejections: not in the table, wrong source state
# ---------------------------------------------------------------------------


def test_an_unknown_transition_is_a_conflict_not_a_skip(app_conn, aut_home):
    task_id = create_queued(app_conn)
    refusal = assert_conflict(
        lambda: lifecycle.perform(app_conn, task_id, "T-99", actor="human:owner", reason="x")
    )
    assert "not a transition" in refusal.message


def test_a_creation_transition_is_not_performed_by_transition(app_conn, aut_home):
    task_id = create_queued(app_conn)
    refusal = assert_conflict(
        lambda: lifecycle.perform(app_conn, task_id, "T-01", actor="human:owner", reason="x")
    )
    assert "creates a task" in refusal.message


def test_a_known_but_unimplemented_transition_is_a_conflict(app_conn, aut_home):
    task_id = create_queued(app_conn)
    refusal = assert_conflict(
        lambda: lifecycle.perform(app_conn, task_id, "T-12", actor="human:owner", reason="x")
    )
    assert "T-12" in refusal.message


def test_a_transition_from_the_wrong_state_is_a_conflict(app_conn, aut_home):
    task_id = create_queued(app_conn)
    refusal = assert_conflict(
        lambda: lifecycle.perform(
            app_conn, task_id, "T-24", actor="human:owner", reason="x", code="RQ-02"
        )
    )
    assert "queued" in refusal.message or "does not apply" in refusal.message


# ---------------------------------------------------------------------------
# T-05 resume and T-24 refusal
# ---------------------------------------------------------------------------


def test_t05_resumes_a_triage_parked_task_only_when_the_field_is_recorded(app_conn, aut_home):
    task_id = create_triage(app_conn)
    assert tasks.get_task(app_conn, task_id)["park_reason"] == "triage"

    refusal = assert_conflict(
        lambda: lifecycle.perform(app_conn, task_id, "T-05", actor="human:owner", reason="triaged")
    )
    assert "guard" in refusal.message

    result = lifecycle.perform(
        app_conn, task_id, "T-05", actor="human:owner", reason="triaged by the owner", resolved=True
    )
    app_conn.commit()
    assert (result.from_state, result.to_state) == ("parked", "queued")
    assert tasks.get_task(app_conn, task_id)["state"] == "queued"
    assert tasks.get_task(app_conn, task_id)["park_reason"] is None


def test_t24_needs_a_recorded_coded_refusal(app_conn, aut_home):
    task_id = create_triage(app_conn)
    refusal = assert_conflict(
        lambda: lifecycle.perform(
            app_conn, task_id, "T-24", actor="human:owner", reason="refuse", code="RQ-02"
        )
    )
    assert "recorded refusal" in refusal.message

    eventlog.append(
        app_conn,
        type="intake.refused",
        actor="human:owner",
        data_class="internal",
        task_id=task_id,
        payload={"code": "RQ-02", "field_or_hazard": "F7", "what_would_unblock": "budget"},
    )
    app_conn.commit()
    result = lifecycle.perform(
        app_conn, task_id, "T-24", actor="human:owner", reason="refuse", code="RQ-02"
    )
    app_conn.commit()
    assert (result.to_state, result.outcome) == ("closed", "refused")
    assert tasks.get_task(app_conn, task_id)["outcome"] == "refused"


def test_t23_closes_a_failed_task(app_conn, aut_home):
    task_id = create_queued(app_conn)
    result = lifecycle.perform(
        app_conn, task_id, "T-23", actor="system", reason="toolchain is missing", outcome="failed"
    )
    app_conn.commit()
    assert (result.to_state, result.outcome) == ("closed", "failed")


# ---------------------------------------------------------------------------
# One transaction: no event, no change
# ---------------------------------------------------------------------------


def test_an_event_failure_rolls_the_state_change_back(app_conn, aut_home, monkeypatch):
    task_id = create_queued(app_conn)

    def failing_append(conn, **kwargs):
        raise RuntimeError("injected event failure")

    monkeypatch.setattr(eventlog, "append", failing_append)
    with pytest.raises(RuntimeError, match="injected event failure"):
        tasks.park(app_conn, task_id, reason="approval", note="hold")
    app_conn.rollback()

    row = tasks.get_task(app_conn, task_id)
    assert row["state"] == "queued"
    assert row["park_reason"] is None
    assert transitions(app_conn, task_id) == []


def test_a_transition_outside_a_transaction_is_refused(app_conn, aut_home):
    task_id = create_queued(app_conn)
    app_conn.commit()
    app_conn.autocommit = True
    try:
        with pytest.raises(Refusal) as caught:
            lifecycle.perform(
                app_conn, task_id, "T-17", actor="human:owner", reason="x", park_reason="approval"
            )
        assert caught.value.code == CONFLICT
    finally:
        app_conn.autocommit = False


def test_a_transition_needs_a_reason(app_conn, aut_home):
    task_id = create_queued(app_conn)
    with pytest.raises(Refusal) as caught:
        lifecycle.perform(
            app_conn, task_id, "T-17", actor="human:owner", reason="  ", park_reason="approval"
        )
    assert caught.value.code == PROTOCOL
