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
    """Account for every non-terminal task, and recover every running step with no live lease.

    ``state-machine.md`` §7.1–§7.2 is the normative rule: a ``running`` step whose lease has expired
    (or that never had one) is **not** assumed done — its open ``attempt`` is closed
    ``failed(process_died)`` and the step becomes ``failed``. What happens to the task follows
    §7.2: retry inside the step budget (the task keeps its state and the worker resumes at the step
    boundary) or, when the budget is spent, park ``lease``. A ``queued`` task holding a running step
    is an inconsistent record and parks ``reconcile``. A step with a **live** lease is left alone:
    another process may be working it.

    E0 has no external effects (the ``effect`` table stays empty), so the pass records
    ``effects_checked = 0`` and the verdict ``consistent`` — there is nothing that could disagree.
    """
    tasks = conn.execute(
        "SELECT id, state, data_class FROM task WHERE state <> 'closed' ORDER BY id FOR UPDATE"
    ).fetchall()
    if not tasks:
        return ReconcileInfo(tasks_checked=0, steps_recovered=0, detail_ref=None)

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
            conn.execute(
                """
                UPDATE attempt
                   SET ended_at = now(), error_class = 'process_died', retryable = true
                 WHERE step_id = %s AND ended_at IS NULL
                """,
                (step["id"],),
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
                }
            )

        budget_left = all(
            step["attempt_count"] < STEP_ATTEMPT_BUDGET.get(step["kind"], DEFAULT_STEP_ATTEMPT_BUDGET)
            for step in expired
        )
        if task["state"] == "queued" or not budget_left:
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
            # No state change: the task keeps its state and resumes at the step boundary. The
            # attempt row and this pass's event are the record (invariants 1 and 9).
            resumed_tasks.append(task["id"])

        recovered += len(expired)
        recovered_tasks.append(task["id"])

    detail = {
        "tasks_checked": len(tasks),
        "steps_recovered": recovered,
        "task_ids": [task["id"] for task in tasks],
        "recovered_task_ids": recovered_tasks,
        "resumed_task_ids": resumed_tasks,
        "parked_tasks": parked_tasks,
        "recovered_steps": detail_steps,
        "effects_checked": 0,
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
            "verdict": "consistent",
            "effects_checked": 0,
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
    )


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
