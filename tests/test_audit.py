"""The audit export (E0.3 / AC-E0-14): one task's packet, content-addressed, re-verified on read.

Nothing here trusts the artifact: every check re-derives the value from the bytes, the log or the
store. That is what makes "re-verifies" mean something.
"""

from __future__ import annotations

import json

import pytest
from conftest import base_request

from autonomus import audit, eventlog, tasks
from autonomus.intake import parse_request
from autonomus.refusal import ARTIFACT_INVALID, CHAIN_HASH_MISMATCH, Refusal

POLICY = "0123456789abcdef"


def create_task(conn) -> str:
    result = tasks.submit(conn, parse_request(base_request()), policy_version=POLICY)
    conn.commit()
    assert result.task_id
    return result.task_id


def test_the_export_writes_one_content_addressed_packet_and_verifies_it(app_conn, aut_home):
    task_id = create_task(app_conn)
    result = audit.export(app_conn, task_id)
    app_conn.commit()

    assert result.verified is True
    assert result.artifact.sha256
    assert result.events == 1
    assert result.artifacts == 2

    row = app_conn.execute(
        "SELECT * FROM artifact WHERE id = %s", (result.artifact.id,)
    ).fetchone()
    assert row["kind"] == "audit_export"
    assert row["scope"] == "task"
    assert row["data_class"] == "internal"
    assert row["media_type"] == "application/json"
    assert row["bytes"] > 0


def test_the_packet_holds_the_row_every_event_and_the_chain_tail(app_conn, aut_home):
    task_id = create_task(app_conn)
    tasks.park(app_conn, task_id, reason="approval", note="hold the change gate")
    app_conn.commit()
    result = audit.export(app_conn, task_id)
    app_conn.commit()

    from autonomus.paths import aut_home as runtime_home

    row = app_conn.execute(
        "SELECT uri FROM artifact WHERE id = %s", (result.artifact.id,)
    ).fetchone()
    packet = json.loads((runtime_home() / row["uri"]).read_text("utf-8"))

    assert packet["packet_version"] == audit.PACKET_VERSION
    assert packet["task"]["id"] == task_id
    assert packet["task"]["task_key"] == "test-ready-bugfix"
    assert len(packet["events"]) == 2
    assert [event["type"] for event in packet["events"]] == ["intake.accepted", "task.transitioned"]
    for event in packet["events"]:
        # TH-28: actor, time and hash on every record the E0 set holds.
        assert event["actor"]
        assert event["at"]
        assert len(event["hash"]) == 64
        assert "payload" in event
    assert {artifact["kind"] for artifact in packet["artifacts"]} == {"request", "acceptance"}
    for artifact in packet["artifacts"]:
        assert len(artifact["sha256"]) == 64
    assert packet["chain"]["tip_seq"] >= 1
    assert packet["chain"]["tip_hash"]


def test_verify_by_id_re_checks_the_bytes_the_log_and_the_store(app_conn, aut_home):
    task_id = create_task(app_conn)
    result = audit.export(app_conn, task_id)
    app_conn.commit()

    verified = audit.verify(app_conn, result.artifact.id)
    assert verified.task_id == task_id
    assert verified.events == 1
    assert verified.artifacts == 2
    assert verified.notes == ()
    assert verified.gate_records == 0  # E0 has no gate.completed rows; E1 owns them


def test_a_packet_exported_before_a_change_still_verifies_and_notes_the_state(app_conn, aut_home):
    task_id = create_task(app_conn)
    result = audit.export(app_conn, task_id)
    app_conn.commit()
    tasks.park(app_conn, task_id, reason="budget", note="cap reached")
    app_conn.commit()

    verified = audit.verify(app_conn, result.artifact.id)
    assert verified.events == 1
    assert verified.notes
    assert "moved on" in verified.notes[0]


def test_an_edited_artifact_byte_fails_verification(app_conn, aut_home):
    task_id = create_task(app_conn)
    result = audit.export(app_conn, task_id)
    app_conn.commit()

    path = aut_home / "artifacts" / result.artifact.sha256[:2] / result.artifact.sha256
    original = path.read_bytes()
    path.write_bytes(original + b" ")
    try:
        with pytest.raises(Refusal) as caught:
            audit.verify(app_conn, result.artifact.id)
        assert caught.value.code == ARTIFACT_INVALID
        assert "bytes" in caught.value.message
    finally:
        path.write_bytes(original)


def test_an_edited_packet_content_breaks_the_event_hash(app_conn, aut_home):
    task_id = create_task(app_conn)
    packet = audit.build_packet(app_conn, task_id)
    packet["events"][0]["payload"]["to"] = "closed"  # a lie inside the packet
    with pytest.raises(Refusal) as caught:
        audit.verify_packet(app_conn, packet)
    assert caught.value.code == CHAIN_HASH_MISMATCH
    assert "re-hash" in caught.value.message or "edited" in caught.value.message


def test_a_packet_naming_another_task_fails_verification(app_conn, aut_home):
    task_id = create_task(app_conn)
    packet = audit.build_packet(app_conn, task_id)
    packet["task"]["task_key"] = "someone-elses-key"
    with pytest.raises(Refusal) as caught:
        audit.verify_packet(app_conn, packet)
    assert caught.value.code == CHAIN_HASH_MISMATCH


def test_only_audit_exports_can_be_verified(app_conn, aut_home):
    task_id = create_task(app_conn)
    request_artifact = tasks.get_task(app_conn, task_id)["request_ref"]
    with pytest.raises(Refusal) as caught:
        audit.verify(app_conn, request_artifact)
    assert caught.value.code == ARTIFACT_INVALID
    assert "audit_export" in caught.value.message


def test_verifying_a_missing_artifact_is_a_named_refusal(app_conn, aut_home):
    with pytest.raises(Refusal) as caught:
        audit.verify(app_conn, "F-999999-001")
    assert caught.value.code == ARTIFACT_INVALID


def test_exporting_an_unknown_task_is_a_named_refusal(app_conn, aut_home):
    with pytest.raises(Refusal) as caught:
        audit.export(app_conn, "T-999999")
    assert caught.value.code == ARTIFACT_INVALID


def test_the_export_chain_tip_matches_the_live_log(app_conn, aut_home):
    task_id = create_task(app_conn)
    result = audit.export(app_conn, task_id)
    app_conn.commit()
    tip = eventlog.tip(app_conn)
    assert tip is not None
    assert (result.chain_tip, result.chain_tip_hash) == (tip[0], tip[1])
