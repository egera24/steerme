"""Connections to the dedicated store and the process run lock.

The store is the dedicated PostgreSQL 16 container ``autonomus-postgres`` bound to
``127.0.0.1:5433`` (``design/data-model.md`` §2.1; D-041). Two roles:

- ``autonomus`` — schema owner, used only by ``autonomus migrate``;
- ``autonomus_app`` — the platform's runtime role, which has no ``UPDATE``/``DELETE`` on the event
  log.

There is no password anywhere: the listener is loopback-only and the local posture is ``trust``
(``infra/postgres/docker-compose.yml``). A DSN may still be supplied by environment for another
machine or a test database; the environment is the only place a credential would ever live, never
the repository.
"""

from __future__ import annotations

import os
import re

import psycopg
from psycopg.rows import dict_row

from .refusal import POSTGRES_UNREACHABLE, Refusal

DEFAULT_OWNER_DSN = "postgresql://autonomus@127.0.0.1:5433/autonomus"
DEFAULT_APP_DSN = "postgresql://autonomus_app@127.0.0.1:5433/autonomus"

#: The single-instance run lock. PostgreSQL advisory locks are released automatically when the
#: session ends (kill -9 included), so a crash never leaves a stale lock — unlike a pid file.
RUN_LOCK_KEY = 1_091_540_831

_PASSWORD_IN_DSN = re.compile(r"(//[^/@:]+):[^/@]+@")


def owner_dsn() -> str:
    return os.environ.get("AUTONOMUS_OWNER_DSN") or DEFAULT_OWNER_DSN


def app_dsn() -> str:
    return os.environ.get("AUTONOMUS_DSN") or DEFAULT_APP_DSN


def redact_dsn(dsn: str) -> str:
    """Never print a password, even if one is supplied by environment."""
    return _PASSWORD_IN_DSN.sub(r"\1:***@", dsn)


def connect(dsn: str, *, autocommit: bool = False) -> psycopg.Connection:
    """Open a connection, or refuse by name if the store is not reachable."""
    try:
        conn = psycopg.connect(
            dsn,
            connect_timeout=10,
            autocommit=autocommit,
            row_factory=dict_row,
        )
    except psycopg.OperationalError as exc:
        first_line = str(exc).strip().splitlines()[0] if str(exc).strip() else "connection failed"
        raise Refusal(
            POSTGRES_UNREACHABLE,
            f"cannot reach PostgreSQL at {redact_dsn(dsn)}: {first_line}",
            detail="start the store: docker compose -f infra/postgres/docker-compose.yml up -d",
        ) from exc
    conn.execute("SET TIME ZONE 'UTC'")
    return conn


def try_run_lock(conn: psycopg.Connection) -> bool:
    """Try to become the one running platform. False means another instance holds the lock."""
    row = conn.execute("SELECT pg_try_advisory_lock(%s) AS locked", (RUN_LOCK_KEY,)).fetchone()
    return bool(row["locked"])


def release_run_lock(conn: psycopg.Connection) -> None:
    conn.execute("SELECT pg_advisory_unlock(%s)", (RUN_LOCK_KEY,))
