"""Command line: ``autonomus start`` / ``stop`` / ``migrate``.

One command starts, one stops (E0.1). No service, no elevation, no inbound listener: `start` holds
a PostgreSQL session advisory lock for its lifetime (the run lock), runs the start contract, and
then polls a stop-request file; `stop` writes that file and waits for the lock to be released. A
crashed platform releases the lock automatically, so a restart is never blocked by stale state.
"""

from __future__ import annotations

import argparse
import os
import sys
import time
import traceback
from datetime import UTC, datetime
from pathlib import Path

import psycopg

from . import db, paths, startup
from . import migrate as migrations_module
from .refusal import (
    DATABASE_ERROR,
    EXIT_REFUSED,
    PLATFORM_ALREADY_RUNNING,
    STOP_TIMEOUT,
    Refusal,
)

POLL_SECONDS = 0.25
PING_SECONDS = 2.0


def _add_platform_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--config-dir",
        type=Path,
        default=None,
        help="configuration directory (default: <repo>/config)",
    )


def _resolve_paths(args: argparse.Namespace) -> tuple[Path, Path, Path]:
    root = paths.repo_root()
    config_dir = args.config_dir if args.config_dir is not None else root / "config"
    return root, config_dir, root / "migrations"


def _wait_until_stopped(conn: psycopg.Connection) -> int:
    stop = paths.stop_request_file()
    stop.unlink(missing_ok=True)
    print(f"status       started (pid {os.getpid()}); Ctrl+C or 'autonomus stop' stops it", flush=True)
    last_ping = time.monotonic()
    try:
        while True:
            if stop.exists():
                stop.unlink(missing_ok=True)
                print("status       stopped", flush=True)
                return 0
            time.sleep(POLL_SECONDS)
            if time.monotonic() - last_ping >= PING_SECONDS:
                conn.execute("SELECT 1")
                conn.commit()
                last_ping = time.monotonic()
    except KeyboardInterrupt:
        stop.unlink(missing_ok=True)
        print("\nstatus       stopped (interrupted)", flush=True)
        return 0
    except psycopg.Error as exc:
        print(
            f"ERROR [{DATABASE_ERROR}]: lost the database connection "
            f"({str(exc).strip().splitlines()[0]}); the platform is stopping",
            file=sys.stderr,
            flush=True,
        )
        return 1


def cmd_start(args: argparse.Namespace) -> int:
    root, config_dir, migrations_dir = _resolve_paths(args)

    if args.boot_only:
        conn = db.connect(db.app_dsn())
        try:
            report = startup.boot(
                conn, config_dir=config_dir, repo_root=root, migrations_dir=migrations_dir
            )
        finally:
            conn.close()
        print(startup.announce(report))
        print("status       boot check passed (no run lock taken; the platform is not running)")
        return 0

    conn = db.connect(db.app_dsn())
    try:
        if not db.try_run_lock(conn):
            raise Refusal(
                PLATFORM_ALREADY_RUNNING,
                "another Autonomus platform instance holds the run lock",
                detail="run 'autonomus stop' to stop it; a crashed process releases the lock by itself",
            )
        try:
            # The stop channel is a file under the runtime directory: prove it is writable before
            # the start contract runs, so a failure is a named refusal and not a half-started
            # platform that nothing can stop.
            paths.ensure_run_dir()
            report = startup.boot(
                conn, config_dir=config_dir, repo_root=root, migrations_dir=migrations_dir
            )
            print(startup.announce(report), flush=True)
            return _wait_until_stopped(conn)
        finally:
            try:
                db.release_run_lock(conn)
            except psycopg.Error:
                pass  # the connection is closing anyway, which releases the session lock
    finally:
        conn.close()


def cmd_stop(args: argparse.Namespace) -> int:
    stop = paths.stop_request_file()
    paths.ensure_run_dir()
    conn = db.connect(db.app_dsn())
    try:
        if db.try_run_lock(conn):
            db.release_run_lock(conn)
            conn.commit()
            stop.unlink(missing_ok=True)
            print("status       not running")
            return 0

        stop.unlink(missing_ok=True)
        stop.write_text(
            f"requested_at={datetime.now(UTC).isoformat(timespec='seconds')}\n", encoding="utf-8"
        )
        deadline = time.monotonic() + args.timeout
        while time.monotonic() < deadline:
            if db.try_run_lock(conn):
                db.release_run_lock(conn)
                conn.commit()
                stop.unlink(missing_ok=True)
                print("status       stopped")
                return 0
            time.sleep(POLL_SECONDS)
        raise Refusal(
            STOP_TIMEOUT,
            f"the platform did not stop within {args.timeout:.0f}s",
            detail=f"the request is left at {stop}; a running platform polls it every 250 ms",
        )
    finally:
        conn.close()


def cmd_migrate(args: argparse.Namespace) -> int:
    root = paths.repo_root()
    migration_set = migrations_module.discover(root / "migrations")
    conn = db.connect(db.owner_dsn(), autocommit=True)
    try:
        if args.status:
            state = migrations_module.status(conn, migration_set)
            applied = ", ".join(f"{item.version:04d}" for item in state.applied) or "none"
            pending = ", ".join(f"{item.version:04d}" for item in state.pending) or "none"
            print(f"schema_migration  applied: {applied}")
            print(f"schema_migration  pending: {pending}")
            print(f"schema version    {state.current_version} (this build ships {state.expected_version})")
            return 0
        applied = migrations_module.apply(conn, migration_set)
        for migration in applied:
            print(f"applied       {migration.version:04d}_{migration.name} (sha256 {migration.sha256[:16]}...)")
        if not applied:
            print("applied       nothing (schema is already current)")
        state = migrations_module.status(conn, migration_set)
        print(f"schema version {state.current_version} (this build ships {state.expected_version})")
        return 0
    finally:
        conn.close()


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="autonomus",
        description="Autonomus System control plane (E0 Foundations).",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    start = subparsers.add_parser("start", help="run the start contract, then the platform")
    _add_platform_args(start)
    start.add_argument(
        "--boot-only",
        action="store_true",
        help="run the start contract and print the versions, without taking the run lock",
    )
    start.set_defaults(handler=cmd_start)

    stop = subparsers.add_parser("stop", help="ask a running platform to stop")
    stop.add_argument("--timeout", type=float, default=30.0, help="seconds to wait (default 30)")
    stop.set_defaults(handler=cmd_stop)

    migrate = subparsers.add_parser("migrate", help="apply pending schema migrations")
    migrate.add_argument("--status", action="store_true", help="report the schema state, change nothing")
    migrate.set_defaults(handler=cmd_migrate)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        return args.handler(args)
    except Refusal as refusal:
        print(refusal.render(), file=sys.stderr)
        return EXIT_REFUSED
    except KeyboardInterrupt:
        print("status       interrupted", file=sys.stderr)
        return 130
    except Exception as exc:  # noqa: BLE001 - the last line of defence, with a code
        if os.environ.get("AUTONOMUS_DEBUG"):
            traceback.print_exc()
        print(f"ERROR: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 4


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
