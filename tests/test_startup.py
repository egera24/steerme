"""The start contract: versions on a good start, a named refusal on any failure (E0.1)."""

from __future__ import annotations

import pytest

from steerme import config, eventlog, startup
from steerme.paths import repo_root
from steerme.refusal import (
    CHAIN_HASH_MISMATCH,
    CONFIG_KEY_UNKNOWN,
    SCHEMA_VERSION_MISMATCH,
    Refusal,
)
from conftest import make_config_repo, seed_running_step, seed_task, tamper


def assert_refusal(code: str, call) -> Refusal:
    with pytest.raises(Refusal) as caught:
        call()
    assert caught.value.code == code, caught.value.render()
    return caught.value


def boot(conn, *, config_dir=None, repo_root_path=None):
    root = repo_root()
    return startup.boot(
        conn,
        config_dir=config_dir if config_dir is not None else root / "config",
        repo_root=repo_root_path if repo_root_path is not None else root,
        migrations_dir=root / "migrations",
    )


def test_a_good_start_reports_the_versions_it_loaded(app_conn):
    report = boot(app_conn)
    loaded = config.load(repo_root() / "config", repo_root=repo_root())

    assert report.platform_version == "0.2.0"
    assert report.python_version.startswith("3.1")
    assert report.postgres.major == 16
    assert report.schema.version == 7
    assert report.chain.tip_seq == 1
    assert report.policy_version == loaded.policy_version
    assert report.config_files == tuple(
        (item.path, item.sha256[:16]) for item in loaded.files
    )
    assert [item.path for item in loaded.files] == ["autonomy.yaml", "policy.yaml", "projects.yaml", "verification-profiles.yaml"]
    assert report.selftest_ok
    assert report.selftest_checks == 5

    rows = app_conn.execute("SELECT type, actor, payload FROM event ORDER BY seq").fetchall()
    assert [row["type"] for row in rows] == ["config.loaded"]
    assert rows[0]["actor"] == "system"
    assert rows[0]["payload"]["policy_version"] == report.policy_version
    assert rows[0]["payload"]["schema_version"] == 7
    eventlog.verify_tail(app_conn)


def test_a_broken_config_refuses_by_name(app_conn, tmp_path):
    repo = make_config_repo(tmp_path, "schema_version: 1\nmax_concurrent_tasks: 1\nbogus: 1\n")
    refusal = assert_refusal(
        CONFIG_KEY_UNKNOWN, lambda: boot(app_conn, config_dir=repo / "config", repo_root_path=repo)
    )
    assert "bogus" in refusal.message
    assert app_conn.execute("SELECT count(*) AS n FROM event").fetchone()["n"] == 0


def test_a_missing_migration_refuses_and_writes_nothing(app_conn_unmigrated):
    refusal = assert_refusal(SCHEMA_VERSION_MISMATCH, lambda: boot(app_conn_unmigrated))
    assert "not applied" in refusal.message
    assert (
        app_conn_unmigrated.execute("SELECT to_regclass('public.event') AS present").fetchone()[
            "present"
        ]
        is None
    )


def test_a_tampered_chain_refuses_and_is_not_extended(app_conn, owner_conn):
    boot(app_conn)
    before = app_conn.execute("SELECT count(*) AS n FROM event").fetchone()["n"]
    tamper(owner_conn, "UPDATE event SET actor = 'operator' WHERE seq = 1")
    assert_refusal(CHAIN_HASH_MISMATCH, lambda: boot(app_conn))
    app_conn.rollback()
    after = app_conn.execute("SELECT count(*) AS n FROM event").fetchone()["n"]
    assert after == before


def test_reconcile_parks_a_task_with_an_orphaned_running_step(app_conn, owner_conn, tmp_path, monkeypatch):
    monkeypatch.setenv("STEERME_HOME", str(tmp_path / "aut"))
    boot(app_conn)
    seed_task(owner_conn)
    seed_running_step(owner_conn)
    owner_conn.commit()

    report = boot(app_conn)
    assert report.reconcile.tasks_checked == 1
    assert report.reconcile.steps_recovered == 1
    assert report.reconcile.detail_ref is not None

    task = app_conn.execute("SELECT state, park_reason FROM task WHERE id = 'T-000123'").fetchone()
    assert (task["state"], task["park_reason"]) == ("parked", "reconcile")
    step = app_conn.execute("SELECT state FROM step WHERE id = 'S-000123-001'").fetchone()
    assert step["state"] == "failed"

    types = [
        row["type"]
        for row in app_conn.execute("SELECT type FROM event ORDER BY seq").fetchall()
    ]
    assert "task.transitioned" in types
    assert "reconcile.completed" in types
    transition = app_conn.execute(
        "SELECT payload FROM event WHERE type = 'task.transitioned'"
    ).fetchone()
    assert transition["payload"]["to"] == "parked"
    assert transition["payload"]["park_reason"] == "reconcile"
    assert transition["payload"]["transition"] == "T-17"

    completed = app_conn.execute(
        "SELECT payload FROM event WHERE type = 'reconcile.completed'"
    ).fetchone()
    artifact = app_conn.execute(
        "SELECT uri, sha256, bytes FROM artifact WHERE id = %s",
        (completed["payload"]["detail_ref"],),
    ).fetchone()
    from pathlib import Path

    stored = (Path(tmp_path / "aut") / artifact["uri"]).read_bytes()
    import hashlib

    assert hashlib.sha256(stored).hexdigest() == artifact["sha256"]
    assert len(stored) == artifact["bytes"]
    eventlog.verify_tail(app_conn)


def test_reconcile_leaves_a_healthy_task_alone(app_conn, owner_conn, tmp_path, monkeypatch):
    monkeypatch.setenv("STEERME_HOME", str(tmp_path / "aut"))
    boot(app_conn)
    seed_task(owner_conn)
    owner_conn.commit()

    report = boot(app_conn)
    assert report.reconcile.tasks_checked == 1
    assert report.reconcile.steps_recovered == 0
    state = app_conn.execute("SELECT state FROM task WHERE id = 'T-000123'").fetchone()["state"]
    assert state == "queued"


def test_two_boots_are_both_recorded(app_conn):
    first = boot(app_conn)
    second = boot(app_conn)
    assert second.chain.tip_seq == 2
    assert second.chain_verified == 1
    assert first.chain_verified == 0
    eventlog.verify_tail(app_conn)


