"""The startup contract: Postgres healthy → config hash → policy self-test → schema version → chain
tail → reconcile.

Every step either succeeds or raises a `Refusal` with a stable code; there is no "start anyway".
The startup writes are one transaction: a complete start record or nothing. The ``config.loaded``
event is appended only after the chain has been verified, so a broken chain is never extended.

Normative sources: ``design/E0-handoff-brief.md`` §3 E0.1/E0.4; ``design/data-model.md`` §5 (config
hash), §9 (schema check, chain check, reconcile on start), §4 (event log); ``design/events.md`` §4
(``config.loaded``, ``reconcile.completed``); ``design/interfaces.md`` §9.1 (the self-test runs at
startup and a failure blocks work); ``design/state-machine.md`` §7.1–§7.2 (crash recovery and lease
expiry: a running step with an expired lease is a failed attempt, never assumed done).
"""

from __future__ import annotations

import platform
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import psycopg

from . import __version__
from . import config as config_module
from . import eventlog, lifecycle, migrate, policy
from .artifacts import register as register_artifact
from .canonical import canonical_json_bytes
from .refusal import POSTGRES_VERSION_UNSUPPORTED, Refusal

REQUIRED_POSTGRES_MAJOR = 16

#: state-machine.md §6.1: a step attempt budget of 2 for a model step, 3 for tool/network/gate.
STEP_ATTEMPT_BUDGET: dict[str, int] = {"model": 2}
DEFAULT_STEP_ATTEMPT_BUDGET = 3


@dataclass(frozen=True)
class PostgresInfo:
    version: str
    major: int
    database: str
    user: str


@dataclass(frozen=True)
class SchemaInfo:
    version: int
    applied: int
    expected: int


@dataclass(frozen=True)
class ReconcileInfo:
    tasks_checked: int
    steps_recovered: int
    detail_ref: str | None
    tasks_resumed: int = 0
    tasks_parked: int = 0
    effects_checked: int = 0
    verdict: str = "consistent"


@dataclass(frozen=True)
class BootReport:
    platform_version: str
    python_version: str
    postgres: PostgresInfo
    files_hash: str
    policy_version: str
    config_files: tuple[tuple[str, str], ...]
    schema: SchemaInfo
    chain_verified: int  # links verified before the start wrote anything
    chain: eventlog.ChainStatus  # tip after the start's own events
    reconcile: ReconcileInfo
    selftest_ok: bool = True
    selftest_checks: int = 0
    selftest_detail: tuple[str, ...] = ()
    invalidated_approvals: int = 0


def check_postgres(conn: psycopg.Connection) -> PostgresInfo:
    version = conn.execute("SHOW server_version").fetchone()["server_version"]
    server_version_num = int(conn.execute("SHOW server_version_num").fetchone()["server_version_num"])
    major = server_version_num // 10000
    if major != REQUIRED_POSTGRES_MAJOR:
        raise Refusal(
            POSTGRES_VERSION_UNSUPPORTED,
            f"PostgreSQL {version} is not the designed engine version "
            f"{REQUIRED_POSTGRES_MAJOR} (design/data-model.md §2.1)",
            detail="a different major is a design decision, not a configuration change",
        )
    who = conn.execute(
        "SELECT current_database() AS database, current_user AS username"
    ).fetchone()
    return PostgresInfo(
        version=version, major=major, database=who["database"], user=who["username"]
    )


def check_schema(
    conn: psycopg.Connection, migrations_dir: Path
) -> tuple[SchemaInfo, tuple[migrate.Migration, ...]]:
    migrations = migrate.discover(migrations_dir)
    state = migrate.ensure_current(conn, migrations)
    return (
        SchemaInfo(
            version=state.current_version,
            applied=len(state.applied),
            expected=len(migrations),
        ),
        migrations,
    )


def reconcile_open_tasks(conn: psycopg.Connection) -> ReconcileInfo:
    """Account for every non-terminal task, recover expired leases, and reconcile effects.

    ``state-machine.md`` §7.1–§7.3 is the normative rule: a ``running`` step whose lease has expired
    (or that never had one) is **not** assumed done — its open ``attempt`` is closed
    ``failed(process_died)`` (``retryable`` computed from the step budget, data-model §3.4) and the
    step becomes ``failed``. The task keeps its state and resumes at the step boundary, or parks
    ``lease`` when the budget is spent; a task that is already parked is left parked rather than
    re-parked (the review found that ``T-17`` from ``parked`` raised and bricked startup). A
    ``queued`` task holding a running step is inconsistent and parks ``reconcile``.

    Effects: E0 has no effect reader, so any effect left in ``requested`` makes the pass
    **``ambiguous``** and parks its task ``reconcile`` — a verdict of ``consistent`` is *derived*
    from the effect rows, never written as a literal (the review's finding).
    """
    effects = conn.execute("SELECT id, task_id, kind, state FROM effect ORDER BY id").fetchall()
    requested_effects = [row for row in effects if row["state"] == "requested"]
    verdict = "ambiguous" if requested_effects else "consistent"

    tasks = conn.execute(
        "SELECT id, state, park_reason, data_class FROM task WHERE state <> 'closed' ORDER BY id "
        "FOR UPDATE"
    ).fetchall()
    if not tasks:
        return ReconcileInfo(
            tasks_checked=0,
            steps_recovered=0,
            detail_ref=None,
            effects_checked=len(effects),
            verdict=verdict,
        )

    recovered = 0
    recovered_tasks: list[str] = []
    resumed_tasks: list[str] = []
    parked_tasks: dict[str, str] = {}
    detail_steps: list[dict[str, object]] = []

    for task in tasks:
        steps = conn.execute(
            """
            SELECT s.id, s.stage, s.kind, s.attempt_count, s.lease_seq,
                   (s.lease_expires_at IS NOT NULL AND s.lease_expires_at > now()) AS lease_live
              FROM step AS s
              JOIN run AS r ON r.id = s.run_id
             WHERE r.task_id = %s AND s.state = 'running'
             ORDER BY s.seq
             FOR UPDATE OF s
            """,
            (task["id"],),
        ).fetchall()
        expired = [step for step in steps if not step["lease_live"]]
        if not expired:
            continue

        for step in expired:
            budget = STEP_ATTEMPT_BUDGET.get(step["kind"], DEFAULT_STEP_ATTEMPT_BUDGET)
            retryable = step["attempt_count"] < budget
            conn.execute(
                """
                UPDATE attempt
                   SET ended_at = now(), error_class = 'process_died', retryable = %s
                 WHERE step_id = %s AND ended_at IS NULL
                """,
                (retryable, step["id"]),
            )
            conn.execute(
                "UPDATE step SET state = 'failed', ended_at = now(), lease_expires_at = NULL "
                "WHERE id = %s",
                (step["id"],),
            )
            detail_steps.append(
                {
                    "step_id": step["id"],
                    "stage": step["stage"],
                    "attempt_count": step["attempt_count"],
                    "lease_seq": step["lease_seq"],
                    "retryable": retryable,
                }
            )

        budget_left = all(
            step["attempt_count"] < STEP_ATTEMPT_BUDGET.get(step["kind"], DEFAULT_STEP_ATTEMPT_BUDGET)
            for step in expired
        )
        if task["state"] == "parked":
            # Already parked: the lease loss is recorded on the step and the attempt; re-parking
            # would raise (T-17 does not apply from `parked`) and would brick the start.
            parked_tasks[task["id"]] = task["park_reason"] or "parked"
        elif task["state"] == "queued" or not budget_left:
            park_reason = "reconcile" if task["state"] == "queued" else "lease"
            reason = (
                "restart: a queued task held a running step with no live lease"
                if park_reason == "reconcile"
                else "restart: the step attempt budget is spent; the lease is not extended"
            )
            lifecycle.perform(
                conn,
                task["id"],
                "T-17",
                actor="system",
                reason=reason,
                park_reason=park_reason,
            )
            parked_tasks[task["id"]] = park_reason
        else:
            resumed_tasks.append(task["id"])

        recovered += len(expired)
        recovered_tasks.append(task["id"])

    # An effect left in `requested` cannot be read in E0: park its task and say the verdict.
    for row in requested_effects:
        current = conn.execute(
            "SELECT state, park_reason FROM task WHERE id = %s", (row["task_id"],)
        ).fetchone()
        if current is None or current["state"] in ("closed", "parked"):
            continue
        lifecycle.perform(
            conn,
            row["task_id"],
            "T-17",
            actor="system",
            reason=f"reconcile: effect {row['id']} is in 'requested' and E0 has no effect reader",
            park_reason="reconcile",
        )
        parked_tasks[row["task_id"]] = "reconcile"

    detail = {
        "tasks_checked": len(tasks),
        "steps_recovered": recovered,
        "task_ids": [task["id"] for task in tasks],
        "recovered_task_ids": recovered_tasks,
        "resumed_task_ids": resumed_tasks,
        "parked_tasks": parked_tasks,
        "recovered_steps": detail_steps,
        "effects_checked": len(effects),
        "requested_effects": [row["id"] for row in requested_effects],
        "verdict": verdict,
        "at": datetime.now(UTC).isoformat(timespec="seconds"),
    }
    artifact = register_artifact(
        conn,
        canonical_json_bytes(detail),
        kind="evidence",
        scope="platform",
        data_class="internal",
        media_type="application/json",
    )
    eventlog.append(
        conn,
        type="reconcile.completed",
        actor="system",
        payload={
            "verdict": verdict,
            "effects_checked": len(effects),
            "requested_effects": len(requested_effects),
            "tasks_checked": len(tasks),
            "recovered_steps": recovered,
            "resumed_tasks": len(resumed_tasks),
            "parked_tasks": len(parked_tasks),
            "detail_ref": artifact.id,
        },
    )
    return ReconcileInfo(
        tasks_checked=len(tasks),
        steps_recovered=recovered,
        detail_ref=artifact.id,
        tasks_resumed=len(resumed_tasks),
        tasks_parked=len(parked_tasks),
        effects_checked=len(effects),
        verdict=verdict,
    )


def invalidate_stale_approvals(conn: psycopg.Connection, policy_version: str) -> int:
    """Invalidate every approval whose `policy_version` is not the config now in force.

    The E0 brief's observable: "a config change changes `policy_version` and invalidates pending
    approvals". The check is a comparison against the loaded hash, not a clock (D-047); deciding a
    row and the row's own `invalidated_by`/`invalidated_at` are the only columns it touches.
    """
    rows = conn.execute(
        """
        SELECT a.id, a.task_id, a.policy_version, t.data_class
          FROM approval AS a JOIN task AS t ON t.id = a.task_id
         WHERE a.policy_version <> %s AND a.invalidated_by IS NULL
         ORDER BY a.id
         FOR UPDATE OF a
        """,
        (policy_version,),
    ).fetchall()
    for row in rows:
        conn.execute(
            "UPDATE approval SET invalidated_by = 'policy_change', invalidated_at = now() "
            "WHERE id = %s",
            (row["id"],),
        )
        eventlog.append(
            conn,
            type="approval.invalidated",
            actor="system",
            data_class=row["data_class"],
            task_id=row["task_id"],
            payload={
                "approval_id": row["id"],
                "cause": "policy_change",
                "field": "policy_version",
                "old": row["policy_version"],
                "new": policy_version,
            },
        )
    return len(rows)


def boot(
    conn: psycopg.Connection,
    *,
    config_dir: Path,
    repo_root: Path,
    migrations_dir: Path,
) -> BootReport:
    """Run the whole start contract and commit its record. Raises `Refusal` on any failure."""
    postgres = check_postgres(conn)
    loaded = config_module.load(config_dir, repo_root=repo_root)
    # interfaces.md §9.1: the self-test runs at startup and a failure blocks work exactly as a
    # broken config does. It needs nothing but the loaded table, so it runs before any write.
    selftest = policy.run_selftest(loaded)
    schema, _migrations = check_schema(conn, migrations_dir)
    chain_before = eventlog.verify_tail(conn)

    eventlog.append(
        conn,
        type="config.loaded",
        actor="system",
        payload={
            "policy_version": loaded.policy_version,
            "files_hash": loaded.files_hash,
            "schema_version": schema.version,
            "platform_version": __version__,
            "files": {item.path: item.sha256 for item in loaded.files},
            "policy_selftest": "ok",
            "policy_selftest_checks": len(selftest.checks),
        },
    )
    invalidated = invalidate_stale_approvals(conn, loaded.policy_version)
    reconciled = reconcile_open_tasks(conn)
    conn.commit()
    chain_after = eventlog.verify_tail(conn)

    return BootReport(
        platform_version=__version__,
        python_version=platform.python_version(),
        postgres=postgres,
        files_hash=loaded.files_hash,
        policy_version=loaded.policy_version,
        config_files=tuple((item.path, item.sha256[:16]) for item in loaded.files),
        schema=schema,
        chain_verified=chain_before.verified,
        chain=chain_after,
        reconcile=reconciled,
        selftest_ok=selftest.ok,
        selftest_checks=len(selftest.checks),
        selftest_detail=tuple(f"{check.name}: {check.detail}" for check in selftest.checks),
        invalidated_approvals=invalidated,
    )


def announce(report: BootReport) -> str:
    """The versions a good start prints (E0.1's observable, and E0.4's self-test line)."""
    chain_tip = (
        f"tip seq {report.chain.tip_seq}, {report.chain_verified} link(s) verified before start"
        if report.chain.tip_seq is not None
        else "empty"
    )
    config_files = ", ".join(f"{name} {digest}" for name, digest in report.config_files)
    reconcile = f"{report.reconcile.tasks_checked} open task(s)"
    if report.reconcile.steps_recovered:
        reconcile += f", {report.reconcile.steps_recovered} orphaned step(s) recovered"
    if report.reconcile.tasks_resumed:
        reconcile += f", {report.reconcile.tasks_resumed} resumed"
    if report.reconcile.tasks_parked:
        reconcile += f", {report.reconcile.tasks_parked} parked"
    if report.reconcile.effects_checked or report.reconcile.verdict != "consistent":
        reconcile += (
            f"; effect verdict {report.reconcile.verdict} "
            f"({report.reconcile.effects_checked} effect row(s) checked)"
        )
    if report.invalidated_approvals:
        reconcile += f", {report.invalidated_approvals} stale approval(s) invalidated (policy_change)"
    return "\n".join(
        [
            f"platform     autonomus {report.platform_version} (python {report.python_version})",
            f"postgres     {report.postgres.version} "
            f"({report.postgres.user}@{report.postgres.database}, port 5433)",
            f"config       policy_version {report.policy_version} "
            f"(files_hash {report.files_hash[:16]}..., {config_files})",
            f"policy       selftest {'ok' if report.selftest_ok else 'FAILED'} "
            f"({report.selftest_checks} checks; deny is the only fail-closed answer)",
            f"schema       version {report.schema.version} "
            f"({report.schema.applied} of {report.schema.expected} migration(s) applied)",
            f"chain        {chain_tip}",
            f"reconcile    {reconcile}",
        ]
    )
