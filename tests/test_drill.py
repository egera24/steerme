"""The E0.5 crash drill: claim, lease, a fenced commit, reconcile and resume (AC-E0-13).

Behaviour against the real store. The named test ``test_the_output_is_content_addressed`` is the
assertion the drill's own acceptance criterion binds to.
"""

from __future__ import annotations

import hashlib

import pytest

from autonomus import drill, startup
from autonomus.paths import repo_root
from autonomus.refusal import CONFLICT, Refusal
from conftest import seed_task

LEASE = 60


@pytest.fixture()
def queued(app_conn, owner_conn) -> str:
    seed_task(owner_conn)
    owner_conn.commit()
    return "T-000123"


def boot(conn):
    root = repo_root()
    return startup.boot(
        conn, config_dir=root / "config", repo_root=root, migrations_dir=root / "migrations"
    )


def claimed(app_conn, queued) -> drill.Claim:
    claim = drill.claim_task(app_conn, worker_id="test-worker", lease_seconds=LEASE)
    assert claim is not None
    app_conn.commit()
    return claim


def expire(app_conn, step_id: str) -> None:
    app_conn.execute(
        "UPDATE step SET lease_expires_at = now() - interval '1 second' WHERE id = %s",
        (step_id,),
    )
    app_conn.commit()


# --- claim, lease, output ---------------------------------------------------


def test_the_claim_writes_the_run_the_step_and_attempt_one(app_conn, queued):
    claim = claimed(app_conn, queued)
    task = app_conn.execute("SELECT state FROM task WHERE id = %s", (queued,)).fetchone()
    assert task["state"] == "working"
    run = app_conn.execute("SELECT * FROM run WHERE id = %s", (claim.run_id,)).fetchone()
    assert run["harness"] == "none"  # migration 0004: no harness ran
    assert run["harness_sha256"] == hashlib.sha256(b"").hexdigest()
    assert "no harness ran" in run["isolation_label"]
    step = app_conn.execute("SELECT * FROM step WHERE id = %s", (claim.step_id,)).fetchone()
    assert (step["state"], step["lease_seq"], step["attempt_count"]) == ("running", 1, 1)
    assert step["lease_expires_at"] is not None and step["heartbeat_at"] is not None
    assert step["input_ref"] is not None
    attempt = app_conn.execute("SELECT * FROM attempt WHERE id = %s", (claim.attempt_id,)).fetchone()
    assert (attempt["n"], attempt["fencing_token"], attempt["worker_id"]) == (1, 1, "test-worker")
    types = [row["type"] for row in app_conn.execute("SELECT type FROM event").fetchall()]
    assert types == ["task.transitioned"]


def test_heartbeat_renews_only_the_fence_the_worker_holds(app_conn, queued):
    claim = claimed(app_conn, queued)
    before = app_conn.execute(
        "SELECT lease_expires_at FROM step WHERE id = %s", (claim.step_id,)
    ).fetchone()["lease_expires_at"]
    assert drill.heartbeat(app_conn, claim.step_id, lease_seq=1, lease_seconds=LEASE + 100)
    after = app_conn.execute(
        "SELECT lease_expires_at FROM step WHERE id = %s", (claim.step_id,)
    ).fetchone()["lease_expires_at"]
    assert after > before
    app_conn.commit()
    assert not drill.heartbeat(app_conn, claim.step_id, lease_seq=2, lease_seconds=LEASE)


def test_the_output_is_content_addressed(app_conn, queued):
    """The drill's own AC-1: the output is a summary whose chunk hash is the input's, and a repeat
    writes the same bytes — which is what makes a resumed step harmless."""
    claim = claimed(app_conn, queued)
    first = drill.execute_step(app_conn, claim)
    second = drill.execute_step(app_conn, claim)
    app_conn.commit()
    assert first["artifact"].sha256 == second["artifact"].sha256
    assert first["summary"]["output_sha256"] == hashlib.sha256(b"request fixture\n").hexdigest()
    assert first["summary"]["input_sha256"] == first["summary"]["output_sha256"]


# --- fencing ----------------------------------------------------------------


def test_a_result_commits_only_under_the_holder_s_fence(app_conn, queued):
    claim = claimed(app_conn, queued)
    worked = drill.execute_step(app_conn, claim)
    completion = drill.complete_step(
        app_conn,
        step_id=claim.step_id,
        lease_seq=claim.lease_seq,
        output_ref=worked["artifact"].id,
        worker_id="test-worker",
    )
    app_conn.commit()
    assert completion.committed and completion.rows_affected == 1
    step = app_conn.execute("SELECT * FROM step WHERE id = %s", (claim.step_id,)).fetchone()
    assert (step["state"], step["output_ref"]) == ("done", worked["artifact"].id)
    attempt = app_conn.execute("SELECT * FROM attempt WHERE id = %s", (claim.attempt_id,)).fetchone()
    assert (attempt["exit_code"], attempt["ended_at"] is not None) == (0, True)
    # A second commit on a finished step is a stale-fence rejection, not a second result.
    again = drill.complete_step(
        app_conn,
        step_id=claim.step_id,
        lease_seq=claim.lease_seq,
        output_ref="F-000123-999",
        worker_id="test-worker",
    )
    app_conn.commit()
    assert (again.committed, again.rows_affected) == (False, 0)
    step = app_conn.execute("SELECT state, output_ref FROM step WHERE id = %s", (claim.step_id,)).fetchone()
    assert step["output_ref"] == worked["artifact"].id


def test_a_stale_worker_cannot_commit_and_the_attempt_is_abandoned(app_conn, queued):
    """state-machine.md §7.4: the UPDATE affects zero rows, and an event says so."""
    claim = claimed(app_conn, queued)
    worked = drill.execute_step(app_conn, claim)
    app_conn.commit()
    app_conn.execute(
        "UPDATE step SET state = 'failed', lease_expires_at = now() - interval '1 second' "
        "WHERE id = %s",
        (claim.step_id,),
    )
    app_conn.commit()
    resumed = drill.resume_attempt(
        app_conn, queued, worker_id="test-worker-2", lease_seconds=LEASE
    )
    app_conn.commit()
    assert resumed.lease_seq == claim.lease_seq + 1
    assert resumed.attempt_n == 2

    stale = drill.complete_step(
        app_conn,
        step_id=claim.step_id,
        lease_seq=claim.lease_seq,
        output_ref=worked["artifact"].id,
        worker_id="test-worker",
    )
    app_conn.commit()
    assert (stale.committed, stale.rows_affected, stale.attempt_abandoned) == (False, 0, True)
    assert stale.event_seq is not None
    incident = app_conn.execute(
        "SELECT payload FROM event WHERE type = 'incident.opened'"
    ).fetchone()
    assert incident["payload"]["class"] == "lease"
    assert incident["payload"]["attempted_lease_seq"] == claim.lease_seq
    assert incident["payload"]["current_lease_seq"] == resumed.lease_seq
    assert incident["payload"]["rows_affected"] == 0
    step = app_conn.execute("SELECT state FROM step WHERE id = %s", (claim.step_id,)).fetchone()
    assert step["state"] == "running"  # the live attempt still owns it

    live = drill.complete_step(
        app_conn,
        step_id=claim.step_id,
        lease_seq=resumed.lease_seq,
        output_ref=worked["artifact"].id,
        worker_id="test-worker-2",
    )
    app_conn.commit()
    assert live.committed


# --- reconcile: expired lease recovery, live lease untouched -----------------


def test_reconcile_recovers_an_expired_lease_as_process_died(app_conn, queued):
    claim = claimed(app_conn, queued)
    expire(app_conn, claim.step_id)

    report = boot(app_conn)
    assert report.reconcile.steps_recovered == 1
    assert report.reconcile.tasks_resumed == 1
    attempt = app_conn.execute("SELECT * FROM attempt WHERE id = %s", (claim.attempt_id,)).fetchone()
    assert (attempt["error_class"], attempt["retryable"]) == ("process_died", True)
    assert attempt["ended_at"] is not None
    step = app_conn.execute("SELECT state FROM step WHERE id = %s", (claim.step_id,)).fetchone()
    assert step["state"] == "failed"
    task = app_conn.execute("SELECT state FROM task WHERE id = %s", (queued,)).fetchone()
    assert task["state"] == "working"  # not lost; it resumes at the step boundary
    resumed = drill.resume_attempt(app_conn, queued, worker_id="test-worker-2", lease_seconds=LEASE)
    assert resumed.attempt_n == 2 and resumed.lease_seq == 2


def test_reconcile_leaves_a_live_lease_alone(app_conn, queued):
    claimed(app_conn, queued)
    report = boot(app_conn)
    assert report.reconcile.steps_recovered == 0
    step = app_conn.execute("SELECT state FROM step WHERE id = 'S-000123-001'").fetchone()
    assert step["state"] == "running"


def test_reconcile_parks_when_the_attempt_budget_is_spent(app_conn, queued):
    claim = claimed(app_conn, queued)
    app_conn.execute("UPDATE step SET attempt_count = 3 WHERE id = %s", (claim.step_id,))
    app_conn.commit()
    expire(app_conn, claim.step_id)

    report = boot(app_conn)
    assert report.reconcile.tasks_parked == 1
    task = app_conn.execute("SELECT state, park_reason FROM task WHERE id = %s", (queued,)).fetchone()
    assert (task["state"], task["park_reason"]) == ("parked", "lease")


# --- the recorded drill (AC-E0-13) ------------------------------------------


def test_the_drill_runs_kill_restart_reconcile_resume_and_fences(app_conn, owner_conn):
    """The whole EXP-002 store/chain half, in a real child process killed with TerminateProcess."""
    report = drill.run_drill(
        app_conn,
        config_dir=repo_root() / "config",
        repo_root=repo_root(),
        migrations_dir=repo_root() / "migrations",
        task_key="drill-test-exp-002",
        lease_seconds=3,
        hold_seconds=3.0,
        timeout=90.0,
    )
    assert report.effect_rows == 0
    assert report.fencing["rows_affected"] == 0
    assert report.fencing["outcome"] == "rejected"
    # The killed attempt was already closed as process_died, so the stale statement closes no row.
    assert report.fencing["attempt_abandoned"] is False
    assert report.fencing["attempt_closed_by_stale_statement"] is False
    assert report.fencing["event"] == "incident.opened"
    assert len(report.attempts) == 2
    assert [attempt["error_class"] for attempt in report.attempts] == ["process_died", None]
    assert report.task_state == "parked"
    assert report.output_ref is not None
    assert report.output_sha256 is not None and len(report.output_sha256) == 64
    # The chain verified at each restart, the export re-verifies on read, and the drill artifact's
    # bytes still hash to its row.
    assert all(record.chain_tip_seq for record in report.restarts)
    from autonomus import audit
    from autonomus.paths import aut_home

    audit.verify(app_conn, report.export_ref)
    report_row = app_conn.execute(
        "SELECT uri, sha256 FROM artifact WHERE id = %s", (report.report_ref,)
    ).fetchone()
    assert hashlib.sha256((aut_home() / report_row["uri"]).read_bytes()).hexdigest() == report_row["sha256"]
