"""Shared fixtures.

The behavioural tests run against the real store — ``design/data-model.md`` §2.1's dedicated
``autonomus-postgres`` container and its ``autonomus_test`` database. SQLite is allowed for unit
tests only (D-012), and a schema or chain refusal proven on SQLite would prove nothing; so the
database tests skip with a clear message when the container is down, and the full E0.1 evidence run
has it up.

Fixture order matters: ``owner_conn`` resets the schema (drop + create), ``migrated`` applies the
real migrations, ``app_conn`` connects as the runtime role.
"""

from __future__ import annotations

import os
import subprocess
import time
from collections.abc import Iterator
from pathlib import Path

import psycopg
import pytest
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from autonomus import migrate
from autonomus.paths import repo_root

TEST_OWNER_DSN = os.environ.get(
    "AUTONOMUS_TEST_OWNER_DSN", "postgresql://autonomus@127.0.0.1:5433/autonomus_test"
)
TEST_APP_DSN = os.environ.get(
    "AUTONOMUS_TEST_DSN", "postgresql://autonomus_app@127.0.0.1:5433/autonomus_test"
)


def _connect(dsn: str, *, autocommit: bool = False) -> psycopg.Connection:
    return psycopg.connect(dsn, connect_timeout=10, autocommit=autocommit, row_factory=dict_row)


@pytest.fixture(scope="session", autouse=True)
def _point_the_platform_at_the_test_database() -> None:
    """Nothing in this suite may touch the development database (``autonomus``)."""
    os.environ["AUTONOMUS_DSN"] = TEST_APP_DSN
    os.environ["AUTONOMUS_OWNER_DSN"] = TEST_OWNER_DSN


@pytest.fixture(scope="session")
def db_available() -> bool:
    last_error: Exception | None = None
    for _attempt in range(3):
        try:
            with _connect(TEST_OWNER_DSN) as conn:
                conn.execute("SELECT 1")
            return True
        except Exception as exc:  # noqa: BLE001 - any failure means "the store is not there"
            last_error = exc
            time.sleep(0.5)
    pytest.skip(
        f"autonomus-postgres test database is not reachable at {TEST_OWNER_DSN}: {last_error}; "
        "start it with: docker compose -f infra/postgres/docker-compose.yml up -d"
    )


@pytest.fixture()
def owner_conn(db_available: bool) -> Iterator[psycopg.Connection]:
    """Schema owner connection on an empty public schema. Not autocommit: tests commit."""
    with _connect(TEST_OWNER_DSN) as conn:
        conn.execute("SET TIME ZONE 'UTC'")
        conn.execute("DROP SCHEMA IF EXISTS public CASCADE")
        conn.execute("CREATE SCHEMA public")
        # PostgreSQL 15+ keeps USAGE (but not CREATE) for PUBLIC on the default public schema;
        # a recreated schema has to be given it back, or an unmigrated start fails with a
        # permission error instead of the named schema-version refusal.
        conn.execute("GRANT USAGE ON SCHEMA public TO PUBLIC")
        conn.commit()
        yield conn


@pytest.fixture()
def migrations() -> tuple[migrate.Migration, ...]:
    return migrate.discover(repo_root() / "migrations")


@pytest.fixture()
def migrated(owner_conn: psycopg.Connection, migrations: tuple[migrate.Migration, ...]):
    applied = migrate.apply(owner_conn, migrations)
    assert [item.version for item in applied] == [1]
    owner_conn.commit()
    return owner_conn


@pytest.fixture()
def app_conn(migrated: psycopg.Connection) -> Iterator[psycopg.Connection]:
    """The runtime role, in one transaction (``eventlog.append`` requires it)."""
    with _connect(TEST_APP_DSN) as conn:
        conn.execute("SET TIME ZONE 'UTC'")
        yield conn


@pytest.fixture()
def app_conn_unmigrated(owner_conn: psycopg.Connection) -> Iterator[psycopg.Connection]:
    """The runtime role against a database with no schema at all."""
    with _connect(TEST_APP_DSN) as conn:
        conn.execute("SET TIME ZONE 'UTC'")
        yield conn


def tamper(owner_conn: psycopg.Connection, statement: str, params: tuple = ()) -> None:
    """Edit the log as the table owner would have to: disable the trigger, edit, re-enable."""
    owner_conn.execute("ALTER TABLE event DISABLE TRIGGER event_no_update_delete")
    owner_conn.execute(statement, params)
    owner_conn.execute("ALTER TABLE event ENABLE TRIGGER event_no_update_delete")
    owner_conn.commit()


def seed_task(
    conn: psycopg.Connection,
    *,
    task_id: str = "T-000123",
    state: str = "queued",
    park_reason: str | None = None,
) -> None:
    """A task row and its request/acceptance artifacts, for reconcile and lifecycle tests.

    The task ↔ artifact cycle is written in one transaction with both foreign keys deferred
    (migration 0001); the caller commits.
    """
    if state == "parked":
        park_reason = park_reason or "approval"
    conn.execute(
        """
        INSERT INTO task (
            id, task_key, kind, project_id, repo_id, base_commit, request_ref, acceptance_ref,
            task_class, admission_path, readiness_state, size_est, risk_tier, risk_reason,
            data_class, delivery_target, cost_cap_usd, wall_cap_s, human_cap_min, stop_rule,
            state, park_reason, outcome, closed_at, policy_version, workflow_version, owner_id
        ) VALUES (
            %(id)s, %(key)s, 'single', 'autonomus-system', 'autonomus-system', repeat('a', 40),
            'F-000123-001', 'F-000123-002', 'TC-03', 'auto', 'READY', 'S', 'RSK1',
            'fixture task', 'internal', 'local_only', 1.0000, 600, 10, 'park at 80%%, cancel at 100%%',
            %(state)s, %(park_reason)s, %(outcome)s, %(closed_at)s, '0123456789abcdef',
            'wf-e0.1', 'owner'
        )
        """,
        {
            "id": task_id,
            "key": f"key-{task_id}",
            "state": state,
            "park_reason": park_reason,
            "outcome": "cancelled" if state == "closed" else None,
            "closed_at": None,
        },
    )
    for artifact_id, content_char in (("F-000123-001", "a"), ("F-000123-002", "b")):
        conn.execute(
            """
            INSERT INTO artifact (
                id, task_id, scope, kind, data_class, uri, sha256, bytes, media_type,
                retention_class
            ) VALUES (
                %s, %s, 'task', 'request', 'internal', %s, repeat(%s, 64), 1, 'text/plain', 'task'
            )
            """,
            (artifact_id, task_id, f"artifacts/aa/{artifact_id}", content_char),
        )


def seed_running_step(conn: psycopg.Connection, *, task_id: str = "T-000123") -> None:
    conn.execute(
        """
        INSERT INTO run (
            id, task_id, workflow_version, harness, harness_version, harness_sha256, lane_id,
            model_alias, isolation_tier, isolation_label, workspace_ref, budget_json, egress_mode
        ) VALUES (
            'R-000123-01', %s, 'wf-e0.1', 'dsh', '0.1.0', repeat('0', 64), 'lane-test',
            'developer', 'T1', 'blast-radius reduction', 'wt/T-000123', %s, 'deny'
        )
        """,
        (task_id, Jsonb({"cost_usd": 1, "wall_s": 600})),
    )
    conn.execute(
        """
        INSERT INTO step (id, run_id, seq, stage, kind, state)
        VALUES ('S-000123-001', 'R-000123-01', 1, 'implement', 'model', 'running')
        """
    )


def make_config_repo(
    root: Path,
    policy_text: str,
    *,
    tracked: bool = True,
    extra: dict[str, str] | None = None,
    git: bool = True,
) -> Path:
    """A throwaway git repository holding a config/ directory (the loader checks tracking)."""
    repo = root / "repo"
    config_dir = repo / "config"
    config_dir.mkdir(parents=True)
    (config_dir / "policy.yaml").write_text(policy_text, encoding="utf-8")
    for name, text in (extra or {}).items():
        (config_dir / name).write_text(text, encoding="utf-8")
    if git:
        subprocess.run(["git", "init", "-q", str(repo)], check=True, capture_output=True)
        if tracked:
            subprocess.run(
                ["git", "-C", str(repo), "add", "config"], check=True, capture_output=True
            )
    return repo
