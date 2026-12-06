"""The startup contract: Postgres healthy → config hash → schema version → chain tail → reconcile.

Every step either succeeds or raises a `Refusal` with a stable code; there is no "start anyway".
The startup writes are one transaction: a complete start record or nothing. The ``config.loaded``
event is appended only after the chain has been verified, so a broken chain is never extended.

Normative sources: ``design/E0-handoff-brief.md`` §3 E0.1; ``design/data-model.md`` §5 (config
hash), §9 (schema check, chain check, reconcile on start), §4 (event log); ``design/events.md`` §4
(``config.loaded``, ``reconcile.completed``).
"""

from __future__ import annotations

import platform
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import psycopg

from . import __version__
from . import config as config_module
from . import eventlog, migrate
from .artifacts import register as register_artifact
from .canonical import canonical_json_bytes
from .refusal import POSTGRES_VERSION_UNSUPPORTED, Refusal

REQUIRED_POSTGRES_MAJOR = 16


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
    """Account for every non-terminal task.

    E0 grants no leases, so a ``run``/``step`` in ``running`` can only be an orphan of a previous
    process. Such a step is recovered as ``failed`` (never assumed done, D-028 invariant 3) and its
    task parks with reason ``reconcile`` — no worker exists in E0 to resume it. The pass records one
    ``reconcile.completed`` event with a detail artifact when there is anything to report.
    """
    tasks = conn.execute(
        "SELECT id, state, data_class FROM task WHERE state <> 'closed' ORDER BY id FOR UPDATE"
    ).fetchall()
    if not tasks:
        return ReconcileInfo(tasks_checked=0, steps_recovered=0, detail_ref=None)

    recovered = 0
    recovered_tasks: list[str] = []
    for task in tasks:
        steps = conn.execute(
            """
            SELECT s.id, s.stage
              FROM step AS s
              JOIN run AS r ON r.id = s.run_id
             WHERE r.task_id = %s AND s.state = 'running'
             ORDER BY s.seq
             FOR UPDATE OF s
            """,
            (task["id"],),
        ).fetchall()
        if not steps:
            continue
        step_ids = [step["id"] for step in steps]
        stage = steps[-1]["stage"]
        conn.execute(
            "UPDATE step SET state = 'failed', ended_at = now() WHERE id = ANY(%s)",
            (step_ids,),
        )
        conn.execute(
            "UPDATE task SET state = 'parked', park_reason = 'reconcile', updated_at = now() "
            "WHERE id = %s",
            (task["id"],),
        )
        eventlog.append(
            conn,
            type="task.transitioned",
            actor="system",
            data_class=task["data_class"],
            task_id=task["id"],
            payload={
                "from": task["state"],
                "to": "parked",
                "stage": stage,
                "reason": "restart: a step was left running with no live lease",
                "park_reason": "reconcile",
            },
        )
        recovered += len(step_ids)
        recovered_tasks.append(task["id"])

    detail = {
        "tasks_checked": len(tasks),
        "steps_recovered": recovered,
        "task_ids": [task["id"] for task in tasks],
        "recovered_task_ids": recovered_tasks,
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
            "detail_ref": artifact.id,
        },
    )
    return ReconcileInfo(
        tasks_checked=len(tasks), steps_recovered=recovered, detail_ref=artifact.id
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
    )


def announce(report: BootReport) -> str:
    """The versions a good start prints (E0.1's observable)."""
    chain_tip = (
        f"tip seq {report.chain.tip_seq}, {report.chain_verified} link(s) verified before start"
        if report.chain.tip_seq is not None
        else "empty"
    )
    config_files = ", ".join(f"{name} {digest}" for name, digest in report.config_files)
    reconcile = f"{report.reconcile.tasks_checked} open task(s)"
    if report.reconcile.steps_recovered:
        reconcile += f", {report.reconcile.steps_recovered} orphaned step(s) recovered"
    return "\n".join(
        [
            f"platform     autonomus {report.platform_version} (python {report.python_version})",
            f"postgres     {report.postgres.version} "
            f"({report.postgres.user}@{report.postgres.database}, port 5433)",
            f"config       policy_version {report.policy_version} "
            f"(files_hash {report.files_hash[:16]}..., {config_files})",
            f"schema       version {report.schema.version} "
            f"({report.schema.applied} of {report.schema.expected} migration(s) applied)",
            f"chain        {chain_tip}",
            f"reconcile    {reconcile}",
        ]
    )
