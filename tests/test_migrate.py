"""Migrations: apply once, idempotent replay, and the two named refusals (AC-E0-10)."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from autonomus import migrate
from autonomus.paths import repo_root
from autonomus.refusal import (
    MIGRATION_FAILED,
    SCHEMA_CHECKSUM_MISMATCH,
    SCHEMA_VERSION_MISMATCH,
    Refusal,
)

EXPECTED_TABLES = {
    "task",
    "run",
    "step",
    "attempt",
    "effect",
    "approval",
    "artifact",
    "event",
    "schema_migration",
}


def assert_refusal(code: str, call) -> Refusal:
    with pytest.raises(Refusal) as caught:
        call()
    assert caught.value.code == code, caught.value.render()
    return caught.value


def test_first_migration_creates_the_seven_tables_and_the_log(migrated, owner_conn):
    tables = {
        row["table_name"]
        for row in owner_conn.execute(
            "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'"
        ).fetchall()
    }
    assert tables == EXPECTED_TABLES
    row = owner_conn.execute(
        "SELECT version, name FROM schema_migration WHERE version = 1"
    ).fetchone()
    assert (row["version"], row["name"]) == (1, "initial_schema")


def test_the_schema_version_is_current(migrated, owner_conn, migrations):
    state = migrate.status(owner_conn, migrations)
    assert state.current_version == 4
    assert state.expected_version == 4
    assert state.pending == ()
    assert state.unexpected == ()
    assert state.checksum_mismatches == ()


def test_replay_is_idempotent(migrated, owner_conn, migrations):
    applied_again = migrate.apply(owner_conn, migrations)
    assert applied_again == ()
    count = owner_conn.execute("SELECT count(*) AS n FROM schema_migration").fetchone()["n"]
    assert count == 4


def test_an_edited_migration_refuses(migrated, owner_conn, tmp_path: Path):
    copy = tmp_path / "migrations"
    shutil.copytree(repo_root() / "migrations", copy)
    target = copy / "0001_initial_schema.sql"
    target.write_text(
        target.read_text(encoding="utf-8") + "\n-- an edit after applying\n", encoding="utf-8"
    )
    edited = migrate.discover(copy)
    refusal = assert_refusal(
        SCHEMA_CHECKSUM_MISMATCH, lambda: migrate.apply(owner_conn, edited)
    )
    assert "0001" in refusal.message


def test_unknown_applied_version_refuses(migrated, owner_conn, migrations):
    owner_conn.execute(
        "INSERT INTO schema_migration (version, name, sha256) "
        "VALUES (5, '0005_from_another_build', repeat('a', 64))"
    )
    owner_conn.commit()
    refusal = assert_refusal(
        SCHEMA_VERSION_MISMATCH, lambda: migrate.ensure_current(owner_conn, migrations)
    )
    assert "version 5" in refusal.message


def test_pending_migration_is_reported_and_then_applied(migrated, owner_conn, tmp_path: Path):
    copy = tmp_path / "migrations"
    shutil.copytree(repo_root() / "migrations", copy)
    (copy / "0005_noop.sql").write_text("SELECT 1;\n", encoding="utf-8")
    with_two = migrate.discover(copy)

    state = migrate.status(owner_conn, with_two)
    assert [item.version for item in state.pending] == [5]
    assert state.expected_version == 5
    refusal = assert_refusal(
        SCHEMA_VERSION_MISMATCH, lambda: migrate.ensure_current(owner_conn, with_two)
    )
    assert "not applied" in refusal.message

    applied = migrate.apply(owner_conn, with_two)
    assert [item.version for item in applied] == [5]
    assert migrate.status(owner_conn, with_two).current_version == 5


def test_an_empty_migrations_directory_refuses(tmp_path: Path):
    assert_refusal(MIGRATION_FAILED, lambda: migrate.discover(tmp_path))


def test_a_misnamed_migration_refuses(tmp_path: Path):
    (tmp_path / "initial.sql").write_text("SELECT 1;\n", encoding="utf-8")
    assert_refusal(MIGRATION_FAILED, lambda: migrate.discover(tmp_path))


def test_the_database_starting_from_nothing_refuses_start(owner_conn):
    """No schema at all is a version mismatch, not a crash."""
    from autonomus import startup

    refusal = assert_refusal(
        SCHEMA_VERSION_MISMATCH,
        lambda: startup.check_schema(owner_conn, repo_root() / "migrations"),
    )
    assert "not applied" in refusal.message
