"""Shared fixtures.

The behavioural tests run against the real store — ``design/data-model.md`` §2.1's dedicated
``steerme-postgres`` container and its ``steerme_test`` database. SQLite is allowed for unit
tests only (D-012), and a schema or chain refusal proven on SQLite would prove nothing; so the
database tests skip with a clear message when the container is down, and the full E0.1 evidence run
has it up.

Fixture order matters: ``owner_conn`` resets the schema (drop + create), ``migrated`` applies the
real migrations, ``app_conn`` connects as the runtime role.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import time
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import psycopg
import pytest
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from steerme import migrate, paths
from steerme.canonical import canonical_json_bytes
from steerme.paths import repo_root

TEST_OWNER_DSN = os.environ.get(
    "STEERME_TEST_OWNER_DSN", "postgresql://steerme@127.0.0.1:5433/steerme_test"
)
TEST_APP_DSN = os.environ.get(
    "STEERME_TEST_DSN", "postgresql://steerme_app@127.0.0.1:5433/steerme_test"
)

#: The tracked configuration of this repository: the tests load the matrix that ships.
CONFIG_DIR = Path(__file__).resolve().parents[1] / "config"

#: A 40-hex base commit for the tests that do not create a real repository.
BASE_COMMIT = "0123456789abcdef0123456789abcdef01234567"


def _connect(dsn: str, *, autocommit: bool = False) -> psycopg.Connection:
    return psycopg.connect(dsn, connect_timeout=10, autocommit=autocommit, row_factory=dict_row)


@pytest.fixture(scope="session", autouse=True)
def _point_the_platform_at_the_test_database() -> None:
    """Nothing in this suite may touch the development database (``steerme``)."""
    os.environ["STEERME_DSN"] = TEST_APP_DSN
    os.environ["STEERME_OWNER_DSN"] = TEST_OWNER_DSN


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
        f"steerme-postgres test database is not reachable at {TEST_OWNER_DSN}: {last_error}; "
        "start it with: docker compose -f infra/postgres/docker-compose.yml up -d"
    )


def assert_test_database(conn: psycopg.Connection) -> None:
    """Refuse to reset anything whose name does not end in ``_test`` (the fixture drops a schema).

    The default DSNs already point at ``steerme_test``; this guard is the second line, because an
    environment override (``STEERME_TEST_OWNER_DSN``) copied from ``STEERME_OWNER_DSN`` would
    otherwise wipe the development store's restored E0 record on the next test run.
    """
    row = conn.execute("SELECT current_database() AS db").fetchone()
    name = str(row["db"])
    if not name.endswith("_test"):
        raise RuntimeError(
            f"refusing to reset database {name!r}: the suite only resets *_test databases; "
            "check STEERME_TEST_OWNER_DSN and STEERME_TEST_DSN"
        )


@pytest.fixture()
def owner_conn(db_available: bool) -> Iterator[psycopg.Connection]:
    """Schema owner connection on an empty public schema. Not autocommit: tests commit."""
    with _connect(TEST_OWNER_DSN) as conn:
        conn.execute("SET TIME ZONE 'UTC'")
        assert_test_database(conn)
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
    assert [item.version for item in applied] == [1, 2, 3, 4, 5, 6, 7, 8, 9]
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


@pytest.fixture(autouse=True)
def _isolated_runtime_home(tmp_path: Path, monkeypatch) -> Path:
    """Every test gets its own ``%USERPROFILE%\\aut``: no test writes to the owner's runtime home."""
    home = tmp_path / "aut-home"
    home.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("STEERME_HOME", str(home))
    return home


@pytest.fixture()
def aut_home(tmp_path: Path, monkeypatch) -> Path:
    """Keep content-addressed artifact bytes inside the test's temporary directory."""
    home = tmp_path / "aut"
    home.mkdir()
    monkeypatch.setenv("STEERME_HOME", str(home))
    return home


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
    risk_tier: str = "RSK1",
    task_class: str = "TC-03",
    repo_id: str = "steerme",
    base_commit: str = BASE_COMMIT,
    request_payload: dict | None = None,
    acceptance_payload: dict | None = None,
) -> None:
    """A task row and its request/acceptance artifacts, for reconcile and lifecycle tests.

    ``request_payload`` writes that dict as the request artifact (the shape
    ``intake.as_artifact`` uses: ``{"request": {...}, "untrusted": {...}}``) so a workspace test can
    declare verification commands; without it the fixture bytes stay the drill's stable input.

    The task ↔ artifact cycle is written in one transaction with both foreign keys deferred
    (migration 0001); the caller commits.
    """
    if state == "parked":
        park_reason = park_reason or "approval"
    reference = f"F-{task_id.removeprefix('T-')}"
    request_ref = f"{reference}-{conn.execute('SELECT nextval(%s) AS v', ('artifact_seq',)).fetchone()['v']:03d}"
    acceptance_ref = f"{reference}-{conn.execute('SELECT nextval(%s) AS v', ('artifact_seq',)).fetchone()['v']:03d}"
    conn.execute(
        """
        INSERT INTO task (
            id, task_key, kind, project_id, repo_id, base_commit, request_ref, acceptance_ref,
            task_class, admission_path, readiness_state, size_est, risk_tier, risk_reason,
            data_class, delivery_target, cost_cap_usd, wall_cap_s, human_cap_min, stop_rule,
            state, park_reason, outcome, closed_at, policy_version, workflow_version, owner_id
        ) VALUES (
            %(id)s, %(key)s, 'single', 'steerme', %(repo_id)s, %(base_commit)s,
            %(request_ref)s, %(acceptance_ref)s, %(task_class)s, 'auto', 'READY', 'S',
            %(risk_tier)s,
            'fixture task', 'internal', 'local_only', 1.0000, 600, 10, 'park at 80%%, cancel at 100%%',
            %(state)s, %(park_reason)s, %(outcome)s, %(closed_at)s, '0123456789abcdef',
            'wf-e0.1', 'owner'
        )
        """,
        {
            "id": task_id,
            "key": f"key-{task_id}",
            "repo_id": repo_id,
            "base_commit": base_commit,
            "state": state,
            "park_reason": park_reason,
            "outcome": "cancelled" if state == "closed" else None,
            "closed_at": datetime.now(UTC) if state == "closed" else None,
            "risk_tier": risk_tier,
            "task_class": task_class,
            "request_ref": request_ref,
            "acceptance_ref": acceptance_ref,
        },
    )
    request_content = (
        canonical_json_bytes(request_payload) if request_payload is not None else b"request fixture\n"
    )
    acceptance_content = (
        canonical_json_bytes(acceptance_payload)
        if acceptance_payload is not None
        else b"acceptance fixture\n"
    )
    for artifact_id, content in ((request_ref, request_content), (acceptance_ref, acceptance_content)):
        uri = f"artifacts/aa/{artifact_id}"
        path = paths.aut_home() / uri
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        conn.execute(
            """
            INSERT INTO artifact (
                id, task_id, scope, kind, data_class, uri, sha256, bytes, media_type,
                retention_class
            ) VALUES (
                %s, %s, 'task', 'request', 'internal', %s, %s, %s, 'text/plain', 'task'
            )
            """,
            (
                artifact_id,
                task_id,
                uri,
                hashlib.sha256(content).hexdigest(),
                len(content),
            ),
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
    autonomy_text: str | None = None,
    projects_text: str | None = None,
    profiles_text: str | None = None,
    git: bool = True,
) -> Path:
    """A throwaway git repository holding a config/ directory (the loader checks tracking).

    ``autonomy.yaml`` is required from E0.4 on (the matrix as data) and ``projects.yaml`` from E1.1
    (the repository record). Unless a test supplies its own text, the repository's real files are
    written, so the tests exercise the configuration that ships.
    """
    repo = root / "repo"
    config_dir = repo / "config"
    config_dir.mkdir(parents=True)
    (config_dir / "policy.yaml").write_text(policy_text, encoding="utf-8")
    for name, text in (
        ("autonomy.yaml", autonomy_text),
        ("projects.yaml", projects_text),
        ("verification-profiles.yaml", profiles_text),
    ):
        if text is None:
            source = CONFIG_DIR / name
            text = source.read_text(encoding="utf-8")
        (config_dir / name).write_text(text, encoding="utf-8")
    for name, text in (extra or {}).items():
        (config_dir / name).write_text(text, encoding="utf-8")
    if git:
        subprocess.run(["git", "init", "-q", str(repo)], check=True, capture_output=True)
        if tracked:
            subprocess.run(
                ["git", "-C", str(repo), "add", "config"], check=True, capture_output=True
            )
    return repo


FIXTURE_FILE = Path(__file__).parent / "fixtures" / "intake-requests.json"


def base_request(**overrides) -> dict:
    """A complete, READY request (TC-01, RSK1) that a test can bend one field at a time."""
    request = {
        "task_key": "test-ready-bugfix",
        "task_class": "TC-01",
        "intent": 'parse_amount("1,5") returns 1.5; it currently raises ValueError',
        "project_id": "steerme",
        "repo_id": "steerme",
        "base_commit": BASE_COMMIT,
        "data_class": "internal",
        "delivery_target": "local-only",
        "owner": "owner",
        "requested_by": "owner",
        "size": {"files": 1, "changed_lines": 20, "contracts": 0},
        "acceptance": [
            "AC-1: GIVEN the current commit WHEN `pytest tests/test_amount.py -k comma` runs THEN "
            "the exit code SHALL be 0\n"
            " check: assertion:tests/test_amount.py::test_comma_decimal"
        ],
        "current_behaviour": {"kind": "repro", "ref": "issue-42"},
        "repository": {"access": "local", "baseline": "green"},
        "verification": {
            "commands": [{"command": "uv run pytest -q", "env": "local", "timeout_s": 300}],
            "skipped": "n/a",
        },
        "risk": {
            "proposed_tier": "RSK1",
            "reason": "one parser function, no public API change",
            "constraints": ["no change to the public API"],
            "non_goals": ["locale support"],
            "rollback": "revert the task's single commit",
        },
        "caps": {
            "cost_usd": "1.0000",
            "wall_s": 3600,
            "human_min": 20,
            "stop_rule": "park at 80%, cancel at 100%",
        },
        "effect": {"paths": ["src/steerme/amount.py"]},
    }
    request.update(overrides)
    return request


def fixture_requests() -> list[dict]:
    import json

    return json.loads(FIXTURE_FILE.read_text(encoding="utf-8"))["requests"]
