"""Command line: ``start`` / ``stop`` / ``migrate`` (E0.1), ``intake`` / ``task`` / ``audit`` (E0.2).

One command starts, one stops (E0.1). No service, no elevation, no inbound listener: `start` holds
a PostgreSQL session advisory lock for its lifetime (the run lock), runs the start contract, and
then polls a stop-request file; `stop` writes that file and waits for the lock to be released. A
crashed platform releases the lock automatically, so a restart is never blocked by stale state.

E0.2 adds the console the brief asks for — ``autonomus intake submit|file`` and
``autonomus task show|list|park|cancel`` — and E0.3 the audit export. Each mutating command opens
one transaction per request and commits it, so "the task row and its events commit together" is a
property of the console too.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import traceback
from datetime import UTC, datetime
from pathlib import Path

import psycopg

from . import audit, config as config_module, db, paths, startup, tasks
from . import migrate as migrations_module
from .intake import evaluate, parse_request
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


def _load_requests(path: Path) -> list[dict]:
    """A request file holds one request object or ``{"requests": [...]}``."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise Refusal("CONFIG_FILE_MISSING", f"request file {path} is unreadable: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise Refusal(
            "protocol",
            f"request file {path} is not JSON: {exc.msg} at line {exc.lineno} column {exc.colno}",
        ) from exc
    if isinstance(data, dict) and "requests" in data:
        requests = data["requests"]
        if not isinstance(requests, list):
            raise Refusal("protocol", f"request file {path}: 'requests' must be a list")
        return requests
    return [data]


def _policy_version(config_dir: Path, root: Path) -> str:
    loaded = config_module.load(config_dir, repo_root=root)
    return loaded.policy_version


def cmd_intake_submit(args: argparse.Namespace) -> int:
    """Evaluate only: the mechanical decision, no store write."""
    requests = _load_requests(args.file)
    failures = 0
    for index, raw in enumerate(requests):
        try:
            decision = evaluate(parse_request(raw))
        except Refusal as refusal:
            print(refusal.render(), file=sys.stderr)
            failures += 1
            continue
        if index:
            print()
        if args.json:
            print(tasks.decision_json(decision))
        else:
            print(decision.render())
    return 1 if failures else 0


def cmd_intake_file(args: argparse.Namespace) -> int:
    """Evaluate and persist one transaction per request."""
    root, config_dir, _migrations = _resolve_paths(args)
    requests = _load_requests(args.file)
    policy_version = _policy_version(config_dir, root)
    conn = db.connect(db.app_dsn())
    failures = 0
    try:
        for index, raw in enumerate(requests):
            try:
                result = tasks.submit(
                    conn,
                    parse_request(raw),
                    policy_version=policy_version,
                )
                conn.commit()
            except Refusal as refusal:
                conn.rollback()
                print(refusal.render(), file=sys.stderr)
                failures += 1
                continue
            except Exception:
                conn.rollback()
                raise
            if index:
                print()
            print(result.decision.render())
            print(f"outcome     {result.action}" + (f" task {result.task_id}" if result.task_id else ""))
            if result.events:
                print(f"events      {', '.join(result.events)}")
    finally:
        conn.close()
    return 1 if failures else 0


def cmd_task_show(args: argparse.Namespace) -> int:
    conn = db.connect(db.app_dsn())
    try:
        row = tasks.get_task(conn, args.task_id)
        print(tasks.describe_task(row))
        events = tasks.task_events(conn, args.task_id)
        print(f"events        {len(events)}")
        for event in events:
            print(
                f"  {event['seq']:>4}  {event['type']:<24} {event['actor']:<20} "
                f"{event['hash'][:16]}…"
            )
        artifacts = tasks.task_artifacts(conn, args.task_id)
        print(f"artifacts     {len(artifacts)}")
        for artifact in artifacts:
            print(f"  {artifact['id']}  {artifact['kind']:<12} {artifact['sha256'][:16]}…")
        return 0
    finally:
        conn.close()


def cmd_task_list(args: argparse.Namespace) -> int:
    conn = db.connect(db.app_dsn())
    try:
        rows = tasks.list_tasks(conn, state=args.state)
        if not rows:
            print("status       no task matches")
            return 0
        for row in rows:
            print(
                f"{row['id']}  {row['state']:<9} {row['park_reason'] or '-':<13} "
                f"{row['task_class']}  {row['risk_tier']}  {row['task_key']}"
            )
        return 0
    finally:
        conn.close()


def cmd_task_park(args: argparse.Namespace) -> int:
    conn = db.connect(db.app_dsn())
    try:
        result = tasks.park(
            conn, args.task_id, reason=args.reason, note=args.note, actor=args.actor
        )
        conn.commit()
        print(
            f"task          {result.task_id}  {result.from_state} -> {result.to_state}"
            f" ({result.park_reason})"
        )
        print(f"event         seq {result.event_seq} (task.transitioned)")
        return 0
    finally:
        conn.close()


def cmd_task_cancel(args: argparse.Namespace) -> int:
    conn = db.connect(db.app_dsn())
    try:
        result = tasks.cancel(conn, args.task_id, note=args.note, actor=args.actor)
        conn.commit()
        print(
            f"task          {result.task_id}  {result.from_state} -> {result.to_state}"
            f" ({result.outcome}); worktree {args.worktree}"
        )
        print(f"event         seq {result.event_seq} (task.transitioned)")
        return 0
    finally:
        conn.close()


def cmd_audit_export(args: argparse.Namespace) -> int:
    conn = db.connect(db.app_dsn())
    try:
        result = audit.export(conn, args.task_id)
        conn.commit()
        print(f"export        {result.artifact.id} ({result.artifact.sha256[:16]}…)")
        print(f"task          {result.task_id}")
        print(f"events        {result.events}  artifacts {result.artifacts}")
        print(f"chain         tip seq {result.chain_tip}")
        print(f"verify        ok (re-read from the artifact and re-verified against the log)")
        return 0
    finally:
        conn.close()


def cmd_audit_verify(args: argparse.Namespace) -> int:
    conn = db.connect(db.app_dsn())
    try:
        result = audit.verify(conn, args.artifact_id)
        print(f"artifact      {result.artifact_id}")
        print(f"task          {result.task_id}")
        print(f"events        {result.events}  artifacts {result.artifacts}  gate records {result.gate_records}")
        print(f"chain         tip seq {result.chain_tip}")
        for note in result.notes:
            print(f"note          {note}")
        print("verify        ok")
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

    intake = subparsers.add_parser("intake", help="evaluate a request against the readiness rules")
    intake_sub = intake.add_subparsers(dest="intake_command", required=True)
    submit = intake_sub.add_parser("submit", help="evaluate only; write nothing")
    _add_platform_args(submit)
    submit.add_argument("--file", type=Path, required=True, help="a JSON request or {'requests': [...]}")
    submit.add_argument("--json", action="store_true", help="print the decision as canonical JSON")
    submit.set_defaults(handler=cmd_intake_submit)
    file_parser = intake_sub.add_parser("file", help="evaluate and persist (one transaction per request)")
    _add_platform_args(file_parser)
    file_parser.add_argument("--file", type=Path, required=True, help="a JSON request or {'requests': [...]}")
    file_parser.set_defaults(handler=cmd_intake_file)

    task = subparsers.add_parser("task", help="query and control a task")
    task_sub = task.add_subparsers(dest="task_command", required=True)
    show = task_sub.add_parser("show", help="print one task, its events and artifacts")
    show.add_argument("task_id")
    show.set_defaults(handler=cmd_task_show)
    listing = task_sub.add_parser("list", help="list tasks")
    listing.add_argument("--state", default=None, help="filter by lifecycle state")
    listing.set_defaults(handler=cmd_task_list)
    park = task_sub.add_parser("park", help="T-17: park a non-terminal task")
    park.add_argument("task_id")
    park.add_argument("--reason", required=True, help="a park reason from the data model enum")
    park.add_argument("--note", required=True, help="why (recorded in the transition event)")
    park.add_argument("--actor", default="human:owner")
    park.set_defaults(handler=cmd_task_park)
    cancel = task_sub.add_parser("cancel", help="T-18: cancel a parked task")
    cancel.add_argument("task_id")
    cancel.add_argument("--note", required=True)
    cancel.add_argument("--actor", default="human:owner")
    cancel.add_argument(
        "--worktree", default="none", help="the worktree action recorded in the event (E0 creates none)"
    )
    cancel.set_defaults(handler=cmd_task_cancel)

    audit_parser = subparsers.add_parser("audit", help="the audit export")
    audit_sub = audit_parser.add_subparsers(dest="audit_command", required=True)
    export = audit_sub.add_parser("export", help="write and re-verify one task's packet")
    export.add_argument("task_id")
    export.set_defaults(handler=cmd_audit_export)
    verify = audit_sub.add_parser("verify", help="re-verify an audit_export artifact on read")
    verify.add_argument("artifact_id")
    verify.set_defaults(handler=cmd_audit_verify)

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
