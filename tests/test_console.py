"""The console (E0.2/E0.3): ``intake submit|file`` and ``task show|list|park|cancel``, ``audit``."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from autonomus.paths import repo_root
from conftest import TEST_APP_DSN, TEST_OWNER_DSN, base_request, fixture_requests

TIMEOUT = 60.0


def cli_env(tmp_path: Path) -> dict[str, str]:
    env = dict(os.environ)
    env["AUTONOMUS_DSN"] = TEST_APP_DSN
    env["AUTONOMUS_OWNER_DSN"] = TEST_OWNER_DSN
    env["AUTONOMUS_HOME"] = str(tmp_path / "aut")
    env.pop("AUTONOMUS_DEBUG", None)
    return env


def run_cli(args: list[str], env: dict[str, str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "autonomus", *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=TIMEOUT,
        cwd=repo_root(),
    )


def write_requests(tmp_path: Path, requests: list[dict], name: str = "requests.json") -> Path:
    path = tmp_path / name
    path.write_text(json.dumps({"requests": requests}), encoding="utf-8")
    return path


def task_rows(conn) -> list[dict]:
    return conn.execute("SELECT * FROM task ORDER BY id").fetchall()


def test_intake_submit_evaluates_without_writing(migrated, app_conn, tmp_path):
    fixture = Path(__file__).parent / "fixtures" / "intake-requests.json"
    result = run_cli(["intake", "submit", "--file", str(fixture)], cli_env(tmp_path))
    assert result.returncode == 0, result.stderr
    for state in ("READY-BY-TRIAGE", "READY", "ASK", "REFUSE"):
        assert state in result.stdout
    for code in [f"RQ-{n:02d}" for n in range(1, 12)]:
        assert code in result.stdout
    assert task_rows(app_conn) == []


def test_intake_submit_json_is_canonical_json(migrated, tmp_path):
    path = write_requests(tmp_path, [base_request()])
    result = run_cli(["intake", "submit", "--file", str(path), "--json"], cli_env(tmp_path))
    assert result.returncode == 0, result.stderr
    decision = json.loads(result.stdout)
    assert decision["readiness"] == "READY"
    assert decision["risk_tier"] == "RSK1"
    assert decision.get("code") is None


def test_intake_file_creates_a_queued_task(migrated, app_conn, tmp_path):
    path = write_requests(tmp_path, [base_request()])
    result = run_cli(["intake", "file", "--file", str(path)], cli_env(tmp_path))
    assert result.returncode == 0, result.stderr
    assert "readiness   READY" in result.stdout
    assert "outcome     accepted task T-000001" in result.stdout
    assert "events      intake.accepted" in result.stdout

    rows = task_rows(app_conn)
    assert len(rows) == 1
    assert rows[0]["id"] == "T-000001"
    assert rows[0]["state"] == "queued"
    assert rows[0]["task_key"] == "test-ready-bugfix"


def test_task_show_and_list(migrated, tmp_path):
    env = cli_env(tmp_path)
    path = write_requests(tmp_path, [base_request()])
    assert run_cli(["intake", "file", "--file", str(path)], env).returncode == 0

    shown = run_cli(["task", "show", "T-000001"], env)
    assert shown.returncode == 0, shown.stderr
    assert "id            T-000001" in shown.stdout
    assert "state         queued" in shown.stdout
    assert "intake.accepted" in shown.stdout
    assert "request" in shown.stdout and "acceptance" in shown.stdout

    listed = run_cli(["task", "list", "--state", "queued"], env)
    assert listed.returncode == 0, listed.stderr
    assert "T-000001" in listed.stdout
    assert "test-ready-bugfix" in listed.stdout

    empty = run_cli(["task", "list", "--state", "parked"], env)
    assert empty.returncode == 0
    assert "no task matches" in empty.stdout


def test_task_park_then_cancel_ac_e0_07(migrated, app_conn, tmp_path):
    env = cli_env(tmp_path)
    path = write_requests(tmp_path, [base_request()])
    assert run_cli(["intake", "file", "--file", str(path)], env).returncode == 0

    parked = run_cli(
        ["task", "park", "T-000001", "--reason", "approval", "--note", "waiting for a decision"],
        env,
    )
    assert parked.returncode == 0, parked.stderr
    assert "queued -> parked (approval)" in parked.stdout
    assert task_rows(app_conn)[0]["park_reason"] == "approval"

    cancelled = run_cli(["task", "cancel", "T-000001", "--note", "owner cancelled"], env)
    assert cancelled.returncode == 0, cancelled.stderr
    assert "parked -> closed (cancelled)" in cancelled.stdout
    row = task_rows(app_conn)[0]
    assert row["state"] == "closed"
    assert row["outcome"] == "cancelled"
    assert row["closed_at"] is not None


def test_task_cancel_a_queued_task_is_a_conflict_and_exits_three(migrated, tmp_path):
    env = cli_env(tmp_path)
    path = write_requests(tmp_path, [base_request()])
    assert run_cli(["intake", "file", "--file", str(path)], env).returncode == 0

    result = run_cli(["task", "cancel", "T-000001", "--note", "too early"], env)
    assert result.returncode == 3
    assert "REFUSED [conflict]" in result.stderr


def test_audit_export_then_verify(migrated, tmp_path):
    env = cli_env(tmp_path)
    path = write_requests(tmp_path, [base_request()])
    assert run_cli(["intake", "file", "--file", str(path)], env).returncode == 0

    exported = run_cli(["audit", "export", "T-000001"], env)
    assert exported.returncode == 0, exported.stderr
    assert "verify        ok" in exported.stdout
    assert "chain         tip seq" in exported.stdout
    artifact_id = [
        line.split()[1] for line in exported.stdout.splitlines() if line.startswith("export ")
    ][0]
    assert artifact_id.startswith("F-")

    verified = run_cli(["audit", "verify", artifact_id], env)
    assert verified.returncode == 0, verified.stderr
    assert "verify        ok" in verified.stdout
    assert "task          T-000001" in verified.stdout


def test_audit_verify_a_bad_artifact_exits_three(migrated, tmp_path):
    result = run_cli(["audit", "verify", "F-999999-001"], cli_env(tmp_path))
    assert result.returncode == 3
    assert "REFUSED [ARTIFACT_INVALID]" in result.stderr


def test_a_malformed_request_file_is_a_named_refusal(migrated, tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    result = run_cli(["intake", "submit", "--file", str(bad)], cli_env(tmp_path))
    assert result.returncode == 3
    assert "REFUSED [protocol]" in result.stderr


def test_the_whole_fixture_table_files_through_the_console(migrated, app_conn, tmp_path):
    fixture = Path(__file__).parent / "fixtures" / "intake-requests.json"
    result = run_cli(["intake", "file", "--file", str(fixture)], cli_env(tmp_path))
    assert result.returncode == 0, result.stderr
    output = result.stdout
    assert output.count("readiness   REFUSE") == 13  # 12 refusals + the second-round RQ-02
    assert "readiness   ASK" in output
    assert "readiness   READY-BY-TRIAGE" in output
    assert "outcome     second-round" in output
    # one task row per accepted key; no row for a refused key
    keys = {row["task_key"] for row in task_rows(app_conn)}
    assert keys == {"E0F-READY-BUGFIX", "E0F-READY-DOCS", "E0F-TRIAGE-RENAME", "E0F-ASK-EVIDENCE"}
    assert len(fixture_requests()) == 17
