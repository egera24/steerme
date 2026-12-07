"""The event log: append-only, hash-chained, and every break is a named refusal (AC-E0-08)."""

from __future__ import annotations

import pytest
import psycopg

from steerme import eventlog
from steerme.refusal import (
    CHAIN_BROKEN,
    CHAIN_HASH_MISMATCH,
    CHAIN_SEQ_GAP,
    EVENT_INVALID,
    Refusal,
)
from conftest import tamper


def assert_refusal(code: str, call) -> Refusal:
    with pytest.raises(Refusal) as caught:
        call()
    assert caught.value.code == code, caught.value.render()
    return caught.value


def append(conn, seq_hint: int | None = None) -> eventlog.Event:
    event = eventlog.append(
        conn,
        type="config.loaded",
        actor="system",
        payload={"policy_version": "0123456789abcdef", "n": seq_hint or 0},
    )
    conn.commit()
    return event


def three_events(app_conn) -> list[eventlog.Event]:
    return [append(app_conn, index) for index in range(3)]


def test_append_links_each_event_to_the_previous(app_conn):
    events = three_events(app_conn)
    assert [event.seq for event in events] == [1, 2, 3]
    assert events[0].prev_hash is None
    assert events[1].prev_hash == events[0].hash
    assert events[2].prev_hash == events[1].hash
    assert all(len(event.hash) == 64 for event in events)


def test_verify_tail_passes_on_a_good_chain(app_conn):
    three_events(app_conn)
    status = eventlog.verify_tail(app_conn)
    assert status.tip_seq == 3
    assert status.verified == 3


def test_verify_tail_passes_with_a_one_link_window(app_conn):
    three_events(app_conn)
    status = eventlog.verify_tail(app_conn, limit=1)
    assert status.tip_seq == 3
    assert status.verified == 1


def test_an_empty_chain_verifies(app_conn):
    status = eventlog.verify_tail(app_conn)
    assert (status.tip_seq, status.tip_hash, status.verified) == (None, None, 0)


def test_an_edited_field_is_detected(app_conn, owner_conn):
    three_events(app_conn)
    tamper(owner_conn, "UPDATE event SET actor = 'operator' WHERE seq = 2")
    refusal = assert_refusal(CHAIN_HASH_MISMATCH, lambda: eventlog.verify_tail(app_conn))
    assert "seq 2" in refusal.message


def test_a_broken_link_is_detected(app_conn, owner_conn):
    three_events(app_conn)
    tamper(owner_conn, "UPDATE event SET prev_hash = repeat('b', 64) WHERE seq = 3")
    refusal = assert_refusal(CHAIN_BROKEN, lambda: eventlog.verify_tail(app_conn))
    assert "seq 3" in refusal.message


def test_a_deleted_row_is_a_gap(app_conn, owner_conn):
    three_events(app_conn)
    tamper(owner_conn, "DELETE FROM event WHERE seq = 2")
    refusal = assert_refusal(CHAIN_SEQ_GAP, lambda: eventlog.verify_tail(app_conn))
    assert "expected seq 2" in refusal.message


def test_a_deleted_head_is_a_gap(app_conn, owner_conn):
    three_events(app_conn)
    tamper(owner_conn, "DELETE FROM event WHERE seq = 1")
    refusal = assert_refusal(CHAIN_SEQ_GAP, lambda: eventlog.verify_tail(app_conn))
    assert "not seq 1" in refusal.message


def test_a_rolled_back_append_leaves_no_gap(app_conn):
    """A burned sequence value must not become a P0: the position comes from the chain itself."""
    first = append(app_conn)
    eventlog.append(app_conn, type="config.loaded", actor="system", payload={"n": 99})
    app_conn.rollback()  # this event never existed
    third = append(app_conn)

    assert [first.seq, third.seq] == [1, 2]
    assert third.prev_hash == first.hash
    status = eventlog.verify_tail(app_conn)
    assert (status.tip_seq, status.verified) == (2, 2)


def test_the_schema_no_longer_supplies_a_position(app_conn):
    """A writer that forgets seq fails loudly instead of allocating a non-contiguous number."""
    import psycopg

    with pytest.raises(psycopg.errors.NotNullViolation):
        app_conn.execute(
            "INSERT INTO event (event_id, type, schema_version, actor, data_class, payload, hash) "
            "VALUES (gen_random_uuid(), 'config.loaded', 1, 'system', 'internal', '{}'::jsonb, "
            "repeat('a', 64))"
        )
    app_conn.rollback()


def test_the_runtime_role_cannot_update_or_delete_the_log(app_conn):
    append(app_conn)
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        app_conn.execute("UPDATE event SET actor = 'operator' WHERE seq = 1")
    app_conn.rollback()
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        app_conn.execute("DELETE FROM event WHERE seq = 1")
    app_conn.rollback()
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        app_conn.execute("TRUNCATE event")
    app_conn.rollback()


def test_the_trigger_refuses_an_owner_update_too(app_conn, owner_conn):
    append(app_conn)
    with pytest.raises(psycopg.errors.IntegrityConstraintViolation):
        owner_conn.execute("UPDATE event SET actor = 'operator' WHERE seq = 1")
    owner_conn.rollback()


def test_a_float_in_the_payload_is_refused(app_conn):
    with pytest.raises(Refusal) as caught:
        eventlog.append(
            conn=app_conn, type="config.loaded", actor="system", payload={"ratio": 0.5}
        )
    assert caught.value.code == EVENT_INVALID
    app_conn.rollback()


def test_an_oversized_payload_is_refused(app_conn):
    with pytest.raises(Refusal) as caught:
        eventlog.append(
            conn=app_conn,
            type="config.loaded",
            actor="system",
            payload={"blob": "x" * 9000},
        )
    assert caught.value.code == EVENT_INVALID
    app_conn.rollback()


def test_a_malformed_event_type_is_refused(app_conn):
    with pytest.raises(Refusal) as caught:
        eventlog.append(conn=app_conn, type="NotAnEvent", actor="system", payload={})
    assert caught.value.code == EVENT_INVALID
    app_conn.rollback()


def test_a_malformed_actor_is_refused(app_conn):
    with pytest.raises(Refusal) as caught:
        eventlog.append(conn=app_conn, type="config.loaded", actor="robot", payload={})
    assert caught.value.code == EVENT_INVALID
    app_conn.rollback()


def test_append_refuses_outside_a_transaction(db_available):
    from steerme import db

    with db.connect(db.app_dsn(), autocommit=True) as autocommit_conn:
        with pytest.raises(Refusal) as caught:
            eventlog.append(
                conn=autocommit_conn, type="config.loaded", actor="system", payload={}
            )
        assert caught.value.code == EVENT_INVALID


def test_a_multi_segment_event_type_is_accepted(app_conn):
    """events.md §4 catalogues agent.session.started; the type grammar is one or more dots (S33/B7)."""
    event = eventlog.append(
        app_conn,
        type="agent.session.started",
        actor="system",
        payload={"harness": "dsh", "version": "0.1.0"},
    )
    app_conn.commit()
    assert event.type == "agent.session.started"
