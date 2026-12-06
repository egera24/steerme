"""The CLI: one command starts and stops; a refusal is a named code and a non-zero exit."""

from __future__ import annotations

import os
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

from autonomus import cli, paths
from autonomus.paths import repo_root
from conftest import TEST_APP_DSN, TEST_OWNER_DSN, make_config_repo

TIMEOUT = 30.0


def cli_env(tmp_path: Path) -> dict[str, str]:
    env = dict(os.environ)
    env["AUTONOMUS_DSN"] = TEST_APP_DSN
    env["AUTONOMUS_OWNER_DSN"] = TEST_OWNER_DSN
    env["AUTONOMUS_HOME"] = str(tmp_path / "aut")
    env.pop("AUTONOMUS_DEBUG", None)
    return env


def run_cli(args: list[str], env: dict[str, str], *, timeout: float = TIMEOUT) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "autonomus", *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=timeout,
        cwd=repo_root(),
    )


def test_boot_only_prints_the_versions(migrated, tmp_path):
    result = run_cli(["start", "--boot-only"], cli_env(tmp_path))
    assert result.returncode == 0, result.stderr
    for token in ("policy_version", "schema", "chain", "postgres"):
        assert token in result.stdout
    assert "boot check passed" in result.stdout


def test_a_broken_config_exits_three_with_a_named_refusal(migrated, tmp_path, monkeypatch, capsys):
    """In-process so the platform root can be the throwaway (tracked) config repository."""
    repo = make_config_repo(tmp_path, "schema_version: 1\nmax_concurrent_tasks: 1\noops: true\n")
    monkeypatch.setenv("AUTONOMUS_DSN", TEST_APP_DSN)
    monkeypatch.setattr(paths, "repo_root", lambda: repo)
    code = cli.main(["start", "--boot-only"])
    captured = capsys.readouterr()
    assert code == 3
    assert "REFUSED [CONFIG_KEY_UNKNOWN]" in captured.err
    assert "oops" in captured.err


def test_a_schema_mismatch_exits_three(owner_conn, tmp_path):
    result = run_cli(["start", "--boot-only"], cli_env(tmp_path))
    assert result.returncode == 3
    assert "REFUSED [SCHEMA_VERSION_MISMATCH]" in result.stderr


def eventlog_conn():
    import psycopg
    from psycopg.rows import dict_row

    return psycopg.connect(TEST_APP_DSN, autocommit=False, row_factory=dict_row)


def test_a_tampered_chain_exits_three(migrated, owner_conn, tmp_path):
    from autonomus import eventlog
    from conftest import tamper

    conn = eventlog_conn()
    try:
        eventlog.append(conn, type="config.loaded", actor="system", payload={})
        conn.commit()
    finally:
        conn.close()
    tamper(owner_conn, "UPDATE event SET actor = 'operator' WHERE seq = 1")
    result = run_cli(["start", "--boot-only"], cli_env(tmp_path))
    assert result.returncode == 3
    assert "REFUSED [CHAIN_HASH_MISMATCH]" in result.stderr


def wait_for_line(process: subprocess.Popen, predicate: Callable[[str], bool], timeout: float) -> str:
    """Read stdout lines until the predicate matches (no blocking readline without a deadline)."""
    import threading

    lines: list[str] = []
    done = threading.Event()

    def reader() -> None:
        assert process.stdout is not None
        for line in process.stdout:
            lines.append(line)
            if predicate(line):
                done.set()
                return
        done.set()

    thread = threading.Thread(target=reader, daemon=True)
    thread.start()
    if not done.wait(timeout):
        process.kill()
        raise AssertionError(f"timed out waiting for output; saw: {lines!r}")
    return "".join(lines)


def test_start_then_stop(migrated, tmp_path):
    env = cli_env(tmp_path)
    process = subprocess.Popen(
        [sys.executable, "-m", "autonomus", "start"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        cwd=repo_root(),
    )
    try:
        output = wait_for_line(process, lambda line: "status       started" in line, TIMEOUT)
        assert "status       started" in output
        assert "policy_version" in output

        stopped = run_cli(["stop"], env)
        assert stopped.returncode == 0, stopped.stderr
        assert "status       stopped" in stopped.stdout

        assert process.wait(timeout=TIMEOUT) == 0
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)


def test_an_unwritable_runtime_directory_refuses_by_name(tmp_path, monkeypatch):
    import pytest

    from autonomus.refusal import RUN_DIR_UNAVAILABLE, Refusal

    blocker = tmp_path / "blocker"
    blocker.write_text("not a directory", encoding="utf-8")
    monkeypatch.setenv("AUTONOMUS_HOME", str(blocker / "aut"))
    with pytest.raises(Refusal) as caught:
        paths.ensure_run_dir()
    assert caught.value.code == RUN_DIR_UNAVAILABLE
    assert "AUTONOMUS_HOME" in (caught.value.detail or "")


def test_stop_when_nothing_is_running(migrated, tmp_path):
    result = run_cli(["stop"], cli_env(tmp_path))
    assert result.returncode == 0
    assert "status       not running" in result.stdout


def test_migrate_status_reports_the_version(migrated, tmp_path):
    result = run_cli(["migrate", "--status"], cli_env(tmp_path))
    assert result.returncode == 0, result.stderr
    assert "applied: 0001" in result.stdout
    assert "schema version    5 (this build ships 5)" in result.stdout
