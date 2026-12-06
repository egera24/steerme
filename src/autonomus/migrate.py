"""Forward-only migration runner.

Normative source: ``design/data-model.md`` §9 — "numbered forward-only SQL under ``migrations/``;
the tool's ``schema_migration`` table is the only exempt table. A migration never drops or rewrites
an event row."

Behaviour:

- ``autonomus migrate`` applies every pending migration once, in one transaction per migration, and
  is idempotent: a second run applies nothing;
- a migration whose file changed after it was applied refuses with ``SCHEMA_CHECKSUM_MISMATCH``
  (an edited migration is a replayed schema, not a new one);
- a database holding an applied version this build does not know refuses with
  ``SCHEMA_VERSION_MISMATCH`` — the schema is ahead of the code;
- a second concurrent migration run serialises on an advisory lock.

The runner runs as the schema owner (``autonomus``) and expects an autocommit connection so each
``with conn.transaction()`` block is a real transaction.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

import psycopg

from .refusal import (
    MIGRATION_FAILED,
    SCHEMA_CHECKSUM_MISMATCH,
    SCHEMA_VERSION_MISMATCH,
    Refusal,
)

MIGRATE_LOCK_KEY = 1_091_540_832
MIGRATION_NAME = re.compile(r"^(\d{4})_([a-z0-9_]+)\.sql$")

_SCHEMA_MIGRATION_DDL = """
CREATE TABLE IF NOT EXISTS schema_migration (
    version    integer PRIMARY KEY,
    name       text NOT NULL,
    sha256     text NOT NULL,
    applied_at timestamptz NOT NULL DEFAULT now()
)
"""


@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    path: Path
    sha256: str
    sql: str


@dataclass(frozen=True)
class AppliedMigration:
    version: int
    name: str
    sha256: str


@dataclass(frozen=True)
class SchemaStatus:
    applied: tuple[AppliedMigration, ...]
    pending: tuple[Migration, ...]
    unexpected: tuple[AppliedMigration, ...]
    checksum_mismatches: tuple[AppliedMigration, ...]

    @property
    def current_version(self) -> int:
        return max((item.version for item in self.applied), default=0)

    @property
    def expected_version(self) -> int:
        versions = [item.version for item in self.applied] + [item.version for item in self.pending]
        return max(versions, default=0)


def _normalise(data: bytes) -> bytes:
    """Line endings must not change a checksum (Windows checkout vs committed LF)."""
    return data.replace(b"\r\n", b"\n")


def _first_line(exc: BaseException) -> str:
    text = str(exc).strip()
    return text.splitlines()[0] if text else exc.__class__.__name__


def discover(migrations_dir: Path) -> tuple[Migration, ...]:
    """Read the numbered forward-only migrations in order."""
    directory = Path(migrations_dir)
    if not directory.is_dir():
        raise Refusal(MIGRATION_FAILED, f"migrations directory {directory} does not exist")
    migrations: list[Migration] = []
    seen: set[int] = set()
    for path in sorted(directory.glob("*.sql")):
        match = MIGRATION_NAME.match(path.name)
        if not match:
            raise Refusal(
                MIGRATION_FAILED,
                f"{path.name}: migration file names must look like 0001_initial_schema.sql",
            )
        version = int(match.group(1))
        if version in seen:
            raise Refusal(MIGRATION_FAILED, f"duplicate migration version {version:04d}")
        seen.add(version)
        raw = path.read_bytes()
        migrations.append(
            Migration(
                version=version,
                name=match.group(2),
                path=path,
                sha256=hashlib.sha256(_normalise(raw)).hexdigest(),
                sql=_normalise(raw).decode("utf-8"),
            )
        )
    if not migrations:
        raise Refusal(MIGRATION_FAILED, f"no migrations found in {directory}")
    migrations.sort(key=lambda item: item.version)
    return tuple(migrations)


def ensure_schema_migration_table(conn: psycopg.Connection) -> None:
    conn.execute(_SCHEMA_MIGRATION_DDL)


def status(conn: psycopg.Connection, migrations: tuple[Migration, ...]) -> SchemaStatus:
    """Compare what the database holds with what this build ships."""
    present = conn.execute(
        "SELECT to_regclass('public.schema_migration') AS present"
    ).fetchone()["present"]
    applied: tuple[AppliedMigration, ...] = ()
    if present is not None:
        rows = conn.execute(
            "SELECT version, name, sha256 FROM schema_migration ORDER BY version"
        ).fetchall()
        applied = tuple(
            AppliedMigration(version=row["version"], name=row["name"], sha256=row["sha256"])
            for row in rows
        )
    known = {item.version: item for item in migrations}
    applied_versions = {item.version for item in applied}
    pending = tuple(item for item in migrations if item.version not in applied_versions)
    unexpected = tuple(item for item in applied if item.version not in known)
    checksum_mismatches = tuple(
        item
        for item in applied
        if item.version in known and known[item.version].sha256 != item.sha256
    )
    return SchemaStatus(
        applied=applied,
        pending=pending,
        unexpected=unexpected,
        checksum_mismatches=checksum_mismatches,
    )


def ensure_current(conn: psycopg.Connection, migrations: tuple[Migration, ...]) -> SchemaStatus:
    """The start-time schema check: the database must match this build exactly."""
    state = status(conn, migrations)
    if state.unexpected:
        item = state.unexpected[0]
        raise Refusal(
            SCHEMA_VERSION_MISMATCH,
            f"schema_migration holds version {item.version} ({item.name}), which this build does not know",
            detail=(
                f"the database schema is ahead of the code (this build's newest migration is "
                f"{migrations[-1].version:04d}); deploy the matching build, or restore the database"
            ),
        )
    if state.checksum_mismatches:
        item = state.checksum_mismatches[0]
        raise Refusal(
            SCHEMA_CHECKSUM_MISMATCH,
            f"migration {item.version:04d} ({item.name}) changed after it was applied",
            detail="an applied migration is immutable; add a new migration instead of editing it",
        )
    if state.pending:
        item = state.pending[0]
        raise Refusal(
            SCHEMA_VERSION_MISMATCH,
            f"schema version {item.version} is not applied ({len(state.pending)} migration(s) pending)",
            detail="run 'autonomus migrate' to apply the pending migrations, then start again",
        )
    return state


def apply(conn: psycopg.Connection, migrations: tuple[Migration, ...]) -> tuple[Migration, ...]:
    """Apply pending migrations, once. Returns the migrations applied by this call."""
    ensure_schema_migration_table(conn)
    conn.execute("SELECT pg_advisory_lock(%s)", (MIGRATE_LOCK_KEY,))
    try:
        state = status(conn, migrations)
        if state.unexpected:
            item = state.unexpected[0]
            raise Refusal(
                SCHEMA_VERSION_MISMATCH,
                f"schema_migration holds version {item.version} ({item.name}), which this build does not know",
                detail="restore the matching build or recreate the database; migrations are forward-only",
            )
        if state.checksum_mismatches:
            item = state.checksum_mismatches[0]
            raise Refusal(
                SCHEMA_CHECKSUM_MISMATCH,
                f"migration {item.version:04d} ({item.name}) changed after it was applied",
                detail="an applied migration is immutable; add a new migration instead of editing it",
            )
        applied: list[Migration] = []
        for migration in state.pending:
            try:
                with conn.transaction():
                    conn.execute(migration.sql)
                    conn.execute(
                        "INSERT INTO schema_migration (version, name, sha256) VALUES (%s, %s, %s)",
                        (migration.version, migration.name, migration.sha256),
                    )
            except psycopg.Error as exc:
                raise Refusal(
                    MIGRATION_FAILED,
                    f"migration {migration.version:04d} ({migration.name}) failed: {_first_line(exc)}",
                ) from exc
            applied.append(migration)
        return tuple(applied)
    finally:
        conn.execute("SELECT pg_advisory_unlock(%s)", (MIGRATE_LOCK_KEY,))
