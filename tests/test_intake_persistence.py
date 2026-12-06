"""Intake persistence (E0.2): one transaction, one row per task_key, one clarification round.

AC-E0-01 (a task created and persisted as ``queued``), AC-E0-02 (the same task_key twice returns
the first task), AC-E0-03 (one question round, then ``RQ-02``), AC-E0-04/05/06 (a refusal creates
no task row and the record is complete), and the one-transaction invariant.
"""

from __future__ import annotations

import pytest
from conftest import base_request, fixture_requests

from autonomus import eventlog, tasks
from autonomus.intake import evaluate, parse_request

POLICY = "0123456789abcdef"


def submit(conn, request: dict):
    result = tasks.submit(conn, parse_request(request), policy_version=POLICY)
    conn.commit()
    return result


def row_count(conn, table: str) -> int:
    return conn.execute(f"SELECT count(*) AS n FROM {table}").fetchone()["n"]


def events_for(conn, task_id: str, event_type: str | None = None) -> list[dict]:
    rows = tasks.task_events(conn, task_id)
    if event_type is not None:
        rows = [row for row in rows if row["type"] == event_type]
    return rows


# ---------------------------------------------------------------------------
# AC-E0-01: a task created from a plain request and persisted as queued
# ---------------------------------------------------------------------------


def test_a_ready_request_is_persisted_as_one_queued_task(app_conn, aut_home):
    result = submit(app_conn, base_request())
    assert result.action == "accepted"
    assert result.task_id == "T-000001"

    row = tasks.get_task(app_conn, result.task_id)
    assert row["state"] == "queued"
    assert row["park_reason"] is None
    assert row["outcome"] is None
    assert row["task_key"] == "test-ready-bugfix"
    assert row["task_class"] == "TC-01"
    assert row["readiness_state"] == "READY"
    assert row["risk_tier"] == "RSK1"
    assert row["size_est"] == "S"
    assert row["policy_version"] == POLICY
    assert row["workflow_version"] == "wf-e0.2"
    assert float(row["cost_cap_usd"]) == 1.0
    assert row["wall_cap_s"] == 3600
    assert row["human_cap_min"] == 20

    accepted = events_for(app_conn, result.task_id, "intake.accepted")
    assert len(accepted) == 1
    payload = accepted[0]["payload"]
    assert payload["task_key"] == "test-ready-bugfix"
    assert payload["risk_tier"] == "RSK1"
    assert payload["request_ref"] == row["request_ref"]
    assert payload["acceptance_ref"] == row["acceptance_ref"]
    assert payload["caps"]["cost_cap_usd"] == "1.0000"
    assert payload["ac_executable"] == 1
    # every event carries actor, time and hash (TH-28's raw material)
    assert accepted[0]["actor"] == "human:owner"
    assert accepted[0]["at"] is not None
    assert accepted[0]["hash"]


def test_the_request_and_acceptance_artifacts_are_content_addressed(app_conn, aut_home):
    result = submit(app_conn, base_request())
    artifacts = {row["kind"]: row for row in tasks.task_artifacts(app_conn, result.task_id)}
    assert set(artifacts) == {"request", "acceptance"}
    for row in artifacts.values():
        assert len(row["sha256"]) == 64
        assert row["bytes"] > 0
        assert row["redaction_state"] == "clean"

    import json

    from autonomus.paths import aut_home as runtime_home

    request_bytes = (runtime_home() / artifacts["request"]["uri"]).read_bytes()
    payload = json.loads(request_bytes)
    assert payload["untrusted"]["intent"]["trust"] == "untrusted"
    acceptance = json.loads((runtime_home() / artifacts["acceptance"]["uri"]).read_text("utf-8"))
    assert acceptance["criteria"][0]["binding_kind"] == "assertion"
    assert acceptance["executable_count"] == 1


def test_the_row_and_its_event_and_artifacts_are_one_transaction(app_conn, aut_home, monkeypatch):
    calls = {"n": 0}
    original = eventlog.append

    def failing_append(conn, **kwargs):
        calls["n"] += 1
        raise RuntimeError("injected event failure")

    monkeypatch.setattr(eventlog, "append", failing_append)
    with pytest.raises(RuntimeError, match="injected event failure"):
        tasks.submit(app_conn, parse_request(base_request()), policy_version=POLICY)
    assert calls["n"] == 1
    app_conn.rollback()

    assert row_count(app_conn, "task") == 0
    assert row_count(app_conn, "artifact") == 0
    assert row_count(app_conn, "event") == 0
    monkeypatch.setattr(eventlog, "append", original)
    # and the same request still files cleanly afterwards (the id sequence advanced across the
    # rollback: ids are opaque, so a gap is expected and harmless)
    result = submit(app_conn, base_request())
    assert tasks.get_task(app_conn, result.task_id)["state"] == "queued"


# ---------------------------------------------------------------------------
# AC-E0-02: the same task_key twice
# ---------------------------------------------------------------------------


def test_the_same_task_key_twice_returns_the_first_task_and_writes_no_second_row(app_conn, aut_home):
    first = submit(app_conn, base_request())
    second = submit(app_conn, base_request())
    assert second.action == "existing"
    assert second.task_id == first.task_id
    assert row_count(app_conn, "task") == 1
    assert len(events_for(app_conn, first.task_id, "intake.accepted")) == 1
    # the sequence did not advance for a second task
    assert app_conn.execute("SELECT last_value, is_called FROM task_seq").fetchone()["last_value"] == 1


def test_a_taken_key_with_a_different_payload_still_returns_the_first_task(app_conn, aut_home):
    first = submit(app_conn, base_request())
    changed = base_request(intent="`get_amount()` returns 1.5 and `pytest -q` exits 0")
    second = submit(app_conn, changed)
    assert second.action == "existing"
    assert second.task_id == first.task_id
    assert row_count(app_conn, "task") == 1


# ---------------------------------------------------------------------------
# AC-E0-03: one clarification round, then RQ-02
# ---------------------------------------------------------------------------


def test_ask_creates_a_parked_task_with_one_round_of_questions(app_conn, aut_home):
    request = base_request()
    request.pop("current_behaviour")
    result = submit(app_conn, request)
    assert result.action == "clarification"
    assert result.task_id is not None

    row = tasks.get_task(app_conn, result.task_id)
    assert row["state"] == "parked"
    assert row["park_reason"] == "clarification"
    assert row["readiness_state"] == "ASK"
    events = events_for(app_conn, result.task_id, "intake.clarification")
    assert len(events) == 1
    payload = events[0]["payload"]
    assert payload["round"] == 1
    assert payload["max_rounds"] == 1
    assert 1 <= len(payload["questions"]) <= 3
    for question in payload["questions"]:
        assert question["proposed_default"]
        assert question["cost_of_being_wrong"]
    transition = events_for(app_conn, result.task_id, "task.transitioned")
    assert len(transition) == 1
    assert transition[0]["payload"]["to"] == "parked"
    assert transition[0]["payload"]["park_reason"] == "clarification"


def test_a_byte_identical_repeat_of_an_ask_writes_nothing(app_conn, aut_home):
    request = base_request()
    request.pop("current_behaviour")
    first = submit(app_conn, request)
    second = submit(app_conn, request)
    assert second.action == "existing"
    assert second.task_id == first.task_id
    assert row_count(app_conn, "task") == 1
    assert len(events_for(app_conn, first.task_id, "intake.clarification")) == 1


def test_a_second_clarification_round_is_rq_02_and_closes_the_task_refused(app_conn, aut_home):
    request = base_request()
    request.pop("current_behaviour")
    first = submit(app_conn, request)

    changed = base_request(
        intent='`get_amount()` returns 1.5 for "1,5"; it currently returns 0 (resubmitted)'
    )
    changed.pop("current_behaviour")
    second = submit(app_conn, changed)
    assert second.action == "second-round"
    assert second.decision.code == "RQ-02"
    assert second.task_id == first.task_id

    row = tasks.get_task(app_conn, first.task_id)
    assert row["state"] == "closed"
    assert row["outcome"] == "refused"
    assert row["closed_at"] is not None

    refusals = events_for(app_conn, first.task_id, "intake.refused")
    assert len(refusals) == 1
    payload = refusals[0]["payload"]
    assert payload["code"] == "RQ-02"
    assert "second clarification round" in payload["field_or_hazard"]
    assert payload["evidence_ref"]
    assert payload["detail"]["rounds"] == 2
    assert row_count(app_conn, "task") == 1


# ---------------------------------------------------------------------------
# AC-E0-04/05/06: refusals create no task row and carry a complete record
# ---------------------------------------------------------------------------


def test_a_refusal_creates_no_task_row_and_writes_the_record(app_conn, aut_home):
    decision = evaluate(parse_request({**base_request(), "acceptance": ["looks good"]}))
    assert decision.code == "RQ-09"
    result = submit(app_conn, {**base_request(), "acceptance": ["looks good"]})
    assert result.action == "refused"
    assert result.task_id is None
    assert result.evidence_ref
    assert row_count(app_conn, "task") == 0

    events = app_conn.execute(
        "SELECT * FROM event WHERE type = 'intake.refused' ORDER BY seq"
    ).fetchall()
    assert len(events) == 1
    payload = events[0]["payload"]
    assert payload["code"] == "RQ-09"
    assert payload["field_or_hazard"].startswith("F2")
    assert payload["what_would_unblock"]
    assert payload["evidence_ref"] == result.evidence_ref
    assert payload["task_key"] == "test-ready-bugfix"
    assert events[0]["task_id"] is None
    assert events[0]["actor"] == "human:owner"

    artifact = app_conn.execute(
        "SELECT * FROM artifact WHERE id = %s", (result.evidence_ref,)
    ).fetchone()
    assert artifact["scope"] == "platform"
    assert artifact["kind"] == "evidence"

    import json

    from autonomus.paths import aut_home as runtime_home

    record = json.loads((runtime_home() / artifact["uri"]).read_text("utf-8"))
    for field in ("code", "task_key", "at_utc", "decider_role", "decider_kind",
                  "field_or_hazard", "what_would_unblock", "requested_by"):
        assert record[field], field
    assert record["code"] == "RQ-09"


def test_a_refused_key_stays_refused_and_is_answered_from_the_log(app_conn, aut_home):
    refused = {**base_request(), "acceptance": ["looks good"]}
    first = submit(app_conn, refused)
    second = submit(app_conn, refused)
    assert second.action == "existing"
    assert second.task_id is None
    assert second.evidence_ref == first.evidence_ref
    count = app_conn.execute(
        "SELECT count(*) AS n FROM event WHERE type = 'intake.refused'"
    ).fetchone()["n"]
    assert count == 1


def test_rq_11_records_the_tier_class_mode_and_unblock(app_conn, aut_home):
    result = submit(
        app_conn, {**base_request(), "effect": {"paths": [".github/workflows/ci.yml"]}}
    )
    assert result.action == "refused"
    assert result.decision.code == "RQ-11"
    assert row_count(app_conn, "task") == 0

    import json

    from autonomus.paths import aut_home as runtime_home

    artifact = app_conn.execute(
        "SELECT * FROM artifact WHERE id = %s", (result.evidence_ref,)
    ).fetchone()
    record = json.loads((runtime_home() / artifact["uri"]).read_text("utf-8"))
    assert record["code"] == "RQ-11"
    assert record["decider_role"] == "owner"
    assert record["detail"]["tier"] == "RSK3"
    assert record["detail"]["task_class"] == "TC-01"
    assert "absent" in record["detail"]["reviewer_mode"]
    assert "E2.1" in record["detail"]["review_configuration"]
    assert "code_review" in record["field_or_hazard"]


def test_rq_04_writes_the_proposed_decomposition(app_conn, aut_home):
    result = submit(
        app_conn,
        {
            **base_request(),
            "size": {"files": 24, "changed_lines": 300, "contracts": 1},
            "effect": {"paths": ["src/", "tests/", "docs/"]},
        },
    )
    assert result.decision.code == "RQ-04"
    event = app_conn.execute(
        "SELECT * FROM event WHERE type = 'intake.refused'"
    ).fetchone()
    assert event["payload"]["detail"]["proposed_decomposition"]
    assert event["payload"]["detail"]["size_est"] == "XL"


# ---------------------------------------------------------------------------
# READY-BY-TRIAGE (§4.2, T-04)
# ---------------------------------------------------------------------------


def test_ready_by_triage_parks_the_task_for_the_owner(app_conn, aut_home):
    request = base_request(task_class="TC-09", current_behaviour={"kind": "n/a-new"})
    result = submit(app_conn, request)
    assert result.action == "parked-triage"
    row = tasks.get_task(app_conn, result.task_id)
    assert row["state"] == "parked"
    assert row["park_reason"] == "triage"
    assert row["readiness_state"] == "READY-BY-TRIAGE"
    assert row["admission_path"] == "triage"
    assert len(events_for(app_conn, result.task_id, "intake.accepted")) == 1
    transition = events_for(app_conn, result.task_id, "task.transitioned")
    assert transition[0]["payload"]["park_reason"] == "triage"


# ---------------------------------------------------------------------------
# The whole fixture table files cleanly, in one command's worth of transactions
# ---------------------------------------------------------------------------


def test_the_fixture_table_files_without_a_second_row_per_key(app_conn, aut_home):
    actions: list[str] = []
    for raw in fixture_requests():
        result = tasks.submit(app_conn, parse_request(raw), policy_version=POLICY)
        app_conn.commit()
        actions.append(result.action)

    assert "accepted" in actions
    assert "parked-triage" in actions
    assert "clarification" in actions
    assert "second-round" in actions
    assert actions.count("refused") == 12  # RQ-01×2, RQ-02, 03…11

    refusal_codes = {
        row["payload"]["code"]
        for row in app_conn.execute(
            "SELECT payload FROM event WHERE type = 'intake.refused'"
        ).fetchall()
    }
    assert refusal_codes == {f"RQ-{n:02d}" for n in range(1, 12)}


def test_the_event_log_still_verifies_after_the_intake_writes(app_conn, aut_home):
    for raw in fixture_requests():
        tasks.submit(app_conn, parse_request(raw), policy_version=POLICY)
        app_conn.commit()
    status = eventlog.verify_tail(app_conn, limit=10_000)
    assert status.verified == app_conn.execute(
        "SELECT count(*) AS n FROM event"
    ).fetchone()["n"]
