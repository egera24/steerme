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

from . import approvals, audit, config as config_module, db, drill, paths, policy, startup, tasks
from . import migrate as migrations_module
from .intake import evaluate, parse_request
from .refusal import (
    DATABASE_ERROR,
    EXIT_REFUSED,
    PLATFORM_ALREADY_RUNNING,
    POLICY_DENIED,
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
    table = _policy_table(config_dir, root)
    conn = db.connect(db.app_dsn())
    failures = 0
    try:
        for index, raw in enumerate(requests):
            try:
                result = tasks.submit(
                    conn,
                    parse_request(raw),
                    policy_version=policy_version,
                    table=table,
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
        result = tasks.cancel(
            conn, args.task_id, note=args.note, actor=args.actor, worktree=args.worktree
        )
        conn.commit()
        print(
            f"task          {result.task_id}  {result.from_state} -> {result.to_state}"
            f" ({result.outcome}); worktree {args.worktree}"
        )
        print(f"event         seq {result.event_seq} (task.transitioned)")
        return 0
    finally:
        conn.close()


def cmd_task_retier(args: argparse.Namespace) -> int:
    conn = db.connect(db.app_dsn())
    try:
        result = tasks.retier(
            conn,
            args.task_id,
            tier=args.tier,
            trigger=args.trigger,
            actor=args.actor,
            evidence_ref=args.evidence_ref,
        )
        conn.commit()
    finally:
        conn.close()
    print(f"task          {result.task_id}  {result.from_tier} -> {result.to_tier}")
    print(f"trigger       {result.trigger}")
    print(f"event         seq {result.event_seq} (task.retiered)")
    return 0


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


def _policy_table(config_dir: Path, root: Path) -> policy.PolicyTable:
    return policy.PolicyTable.from_config(config_module.load(config_dir, repo_root=root))


def cmd_policy_check(args: argparse.Namespace) -> int:
    """One decision. A deny is recorded as a ``policy.decided`` event and returned as a refusal."""
    root, config_dir, _migrations = _resolve_paths(args)
    table = _policy_table(config_dir, root)
    request = policy.PolicyRequest(
        action=args.action,
        effect_tier=args.effect_tier,
        actor=args.actor,
        role=args.role,
        task_id=args.task,
        data_class=args.data_class,
        gate=args.gate,
        first_run=args.first_run,
        self_change=args.self_change,
        approval_present=args.approval_present,
    )
    conn = db.connect(db.app_dsn())
    try:
        try:
            decision = policy.decide(conn, request, table)
        except policy.PolicyDenied as denied:
            conn.commit()  # a deny is an event and a refusal: the record must persist
            if args.json:
                print(_json(denied.decision.as_payload()))
            print(denied.render(), file=sys.stderr)
            return EXIT_REFUSED
        except Refusal:
            conn.rollback()
            raise
        else:
            conn.commit()
    finally:
        conn.close()
    if args.json:
        print(_json(decision.as_payload()))
    else:
        print(f"policy        {decision.grant_cell}")
        print(f"outcome       {decision.outcome}" + (f" [{decision.code}]" if decision.code else ""))
        print(f"rule          {decision.rule}")
        print(f"reason        {decision.reason}")
        print(f"version       {decision.policy_version}")
        if decision.outcome != "allow":
            print("log           policy.decided appended")
    # A gate script must not read "the gate is closed" as success: only an allow exits 0.
    return 0 if decision.outcome == "allow" else 1


def cmd_policy_selftest(args: argparse.Namespace) -> int:
    root, config_dir, _migrations = _resolve_paths(args)
    loaded = config_module.load(config_dir, repo_root=root)
    table = policy.PolicyTable.from_config(loaded)
    if args.break_it:
        # Prove the refusal path: an engine that cannot decide must fail closed, and the self-test
        # must catch a broken table. Nothing is written; this is the AC-E0-12 negative case.
        broken = policy.PolicyTable(
            policy_version=table.policy_version, ceilings={}, launch={}, approval_tiers={}
        )
        result = policy.selftest(broken)
    else:
        result = policy.selftest(table)
    print(result.render())
    if not result.ok:
        raise Refusal(
            "POLICY_SELFTEST_FAILED",
            f"the policy self-test failed ({len(result.failures)} of {len(result.checks)} checks)",
        )
    return 0


def cmd_approval_request(args: argparse.Namespace) -> int:
    root, config_dir, _migrations = _resolve_paths(args)
    table = _policy_table(config_dir, root)
    conn = db.connect(db.app_dsn())
    try:
        result = approvals.request(
            conn, args.task_id, args.gate, table=table, requested_by=args.requested_by
        )
        conn.commit()
    finally:
        conn.close()
    print(f"approval      {result.approval_id}  task {result.task_id}  gate {result.gate}  tier {result.tier}")
    print(f"packet        {result.packet_ref}")
    print(f"evidence_hash {result.evidence_hash}")
    print(f"policy        {result.policy_version}")
    print(f"event         seq {result.event_seq} (approval.requested)")
    return 0


def cmd_approval_decide(args: argparse.Namespace) -> int:
    root, config_dir, _migrations = _resolve_paths(args)
    current = _policy_table(config_dir, root).policy_version
    conn = db.connect(db.app_dsn())
    try:
        result = approvals.decide(
            conn,
            args.approval_id,
            actor=args.actor,
            decision=args.decision,
            reason=args.reason,
            shown_evidence_hash=args.shown_evidence_hash,
            shown_policy_version=args.shown_policy_version,
            spent_minutes=args.spent_minutes,
            surface=args.surface,
            current_policy_version=current,
            override_of=args.override_of,
        )
        conn.commit()
    finally:
        conn.close()
    print(f"approval      {result.approval_id}  {result.decision} by {result.decided_by}")
    print(f"reason        {result.reason}")
    print(f"spent         {result.spent_minutes} min  surface {result.surface}")
    print(f"event         seq {result.event_seq} (approval.decided)")
    return 0


def cmd_approval_list(args: argparse.Namespace) -> int:
    conn = db.connect(db.app_dsn())
    try:
        rows = approvals.list_approvals(conn, task_id=args.task_id, state=args.state)
    finally:
        conn.close()
    if not rows:
        print("status       no approval matches")
        return 0
    for row in rows:
        print(
            f"{row['id']}  {row['task_id']}  {row['gate']:<14} {row['tier']:<11} "
            f"{row['decision'] or 'open':<14} {row['evidence_hash'][:12]}…  "
            f"{row['policy_version']}"
            + (f"  invalidated:{row['invalidated_by']}" if row["invalidated_by"] else "")
        )
    return 0


def cmd_approval_check(args: argparse.Namespace) -> int:
    root, config_dir, _migrations = _resolve_paths(args)
    table = _policy_table(config_dir, root)
    conn = db.connect(db.app_dsn())
    try:
        result = approvals.check(conn, args.approval_id, table=table)
        conn.commit()
    finally:
        conn.close()
    if args.json:
        print(
            _json(
                {
                    "approval_id": result.approval_id,
                    "valid": result.valid,
                    "age_days": result.age_days,
                    "decision": result.decision,
                    "invalidated_by": result.invalidated_by,
                    "evidence_current": result.evidence_current,
                    "policy_current": result.policy_current,
                    "reasons": list(result.reasons),
                }
            )
        )
    else:
        print(result.render())
    return 0 if result.valid else 1


def cmd_approval_invalidate(args: argparse.Namespace) -> int:
    conn = db.connect(db.app_dsn())
    try:
        result = approvals.invalidate(
            conn, args.approval_id, cause=args.cause, actor=args.actor, new_value=args.new_value
        )
        conn.commit()
    finally:
        conn.close()
    print(f"approval      {result.approval_id}  invalidated by {result.cause}")
    print(f"{'replayed' if result.replayed else 'event'}      "
          + (f"seq {result.event_seq} (approval.invalidated)" if result.event_seq else "no second event"))
    return 0


def cmd_approval_reviewer_unavailable(args: argparse.Namespace) -> int:
    conn = db.connect(db.app_dsn())
    try:
        result = approvals.reviewer_unavailable(
            conn,
            args.task_id,
            reviewer_mode=args.mode,
            reason=args.reason,
            actor=args.actor,
            what_would_unblock=args.what_would_unblock,
        )
        conn.commit()
    finally:
        conn.close()
    print(f"act           reviewer_unavailable recorded for {result.task_id} "
          f"(mode {result.reviewer_mode})")
    print(f"refusal       RQ-11  tier {result.tier}  class {result.task_class}  "
          f"mode {result.reviewer_mode}")
    print(f"unblock       {result.what_would_unblock}")
    print(f"evidence      {result.evidence_ref}")
    print(f"events        seq {result.refusal_event_seq} (intake.refused), "
          f"seq {result.transition_event_seq} (task.transitioned)")
    print(f"task          {result.task_state}" + (f" ({result.outcome})" if result.outcome else ""))
    return 0


def cmd_drill_worker(args: argparse.Namespace) -> int:
    root, config_dir, migrations_dir = _resolve_paths(args)
    conn = db.connect(db.app_dsn())
    try:
        outcome = drill.worker(
            conn,
            config_dir=config_dir,
            repo_root=root,
            migrations_dir=migrations_dir,
            worker_id=args.worker_id,
            lease_seconds=args.lease_seconds,
            hold_seconds=args.hold_seconds,
            task_id=args.task_id,
        )
    finally:
        conn.close()
    return 0 if outcome in ("done", "idle") else 1


def cmd_drill_resume(args: argparse.Namespace) -> int:
    root, config_dir, migrations_dir = _resolve_paths(args)
    conn = db.connect(db.app_dsn())
    try:
        outcome = drill.worker(
            conn,
            config_dir=config_dir,
            repo_root=root,
            migrations_dir=migrations_dir,
            worker_id=args.worker_id,
            lease_seconds=args.lease_seconds,
            hold_seconds=args.hold_seconds,
            resume=True,
            task_id=args.task_id,
        )
    finally:
        conn.close()
    return 0 if outcome in ("done", "idle") else 1


def cmd_drill_run(args: argparse.Namespace) -> int:
    root, config_dir, migrations_dir = _resolve_paths(args)
    task_key = args.task_key or (
        "drill-exp-002-" + datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    )
    conn = db.connect(db.app_dsn())
    try:
        report = drill.run_drill(
            conn,
            config_dir=config_dir,
            repo_root=root,
            migrations_dir=migrations_dir,
            task_key=task_key,
            lease_seconds=args.lease_seconds,
            hold_seconds=args.hold_seconds,
            timeout=args.timeout,
        )
    finally:
        conn.close()
    print(report.render())
    return 0


def _json(payload: dict) -> str:
    return json.dumps(payload, sort_keys=True, indent=2)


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

    retier = task_sub.add_parser("retier", help="raise a task's risk tier at a fail-up checkpoint")
    retier.add_argument("task_id")
    retier.add_argument("--tier", required=True, help="the raised tier (RSK0 ... RSK4)")
    retier.add_argument("--trigger", required=True, help="the path/content fact that raised it")
    retier.add_argument("--evidence-ref", default=None)
    retier.add_argument("--actor", default="system")
    retier.set_defaults(handler=cmd_task_retier)

    audit_parser = subparsers.add_parser("audit", help="the audit export")
    audit_sub = audit_parser.add_subparsers(dest="audit_command", required=True)
    export = audit_sub.add_parser("export", help="write and re-verify one task's packet")
    export.add_argument("task_id")
    export.set_defaults(handler=cmd_audit_export)
    verify = audit_sub.add_parser("verify", help="re-verify an audit_export artifact on read")
    verify.add_argument("artifact_id")
    verify.set_defaults(handler=cmd_audit_verify)

    policy_parser = subparsers.add_parser("policy", help="one fail-closed decision point (I-8)")
    policy_sub = policy_parser.add_subparsers(dest="policy_command", required=True)
    check = policy_sub.add_parser("check", help="decide one action at one effect tier")
    _add_platform_args(check)
    check.add_argument("--action", required=True, help="A1 ... A9 (A6a/A6b for delivery)")
    check.add_argument("--effect-tier", required=True, help="RSK0 ... RSK4")
    check.add_argument("--actor", default="agent:developer", help="agent:<role>, human:<id>, system, operator")
    check.add_argument("--role", default=None)
    check.add_argument("--task", default=None, help="task id, recorded on the event")
    check.add_argument("--data-class", default=None, help="the event's data class")
    check.add_argument("--gate", default=None, help="a gate name, e.g. change or first_run")
    check.add_argument("--first-run", action="store_true", help="the first_run gate is being asked")
    check.add_argument("--self-change", action="store_true", help="a policy/CI/AGENTS.md/matrix change")
    check.add_argument("--approval-present", action="store_true", help="a valid approval is recorded")
    check.add_argument("--json", action="store_true")
    check.set_defaults(handler=cmd_policy_check)
    selftest = policy_sub.add_parser("selftest", help="run the five startup checks")
    _add_platform_args(selftest)
    selftest.add_argument(
        "--break-it", action="store_true", help="run the checks against a table with no cells (the negative case)"
    )
    selftest.set_defaults(handler=cmd_policy_selftest)

    approval_parser = subparsers.add_parser("approval", help="the acceptance record (I-7)")
    approval_sub = approval_parser.add_subparsers(dest="approval_command", required=True)
    req = approval_sub.add_parser("request", help="open one gate request")
    _add_platform_args(req)
    req.add_argument("task_id")
    req.add_argument("--gate", required=True, help="change, plan, merge, intake_triage, ...")
    req.add_argument("--requested-by", default="system")
    req.set_defaults(handler=cmd_approval_request)
    dec = approval_sub.add_parser("decide", help="record a human decision (terminal)")
    _add_platform_args(dec)
    dec.add_argument("approval_id")
    dec.add_argument("--decision", required=True, help="approve | reject | request_change | stop")
    dec.add_argument("--reason", required=True, help="one line")
    dec.add_argument("--shown-evidence-hash", required=True, help="the evidence the human saw")
    dec.add_argument("--shown-policy-version", required=True)
    dec.add_argument("--actor", default="human:owner")
    dec.add_argument("--spent-minutes", type=int, required=True)
    dec.add_argument("--surface", default="cli")
    dec.add_argument("--override-of", default=None)
    dec.set_defaults(handler=cmd_approval_decide)
    lst = approval_sub.add_parser("list", help="list approvals")
    lst.add_argument("--task", dest="task_id", default=None)
    lst.add_argument("--state", default="all", help="all | open | decided")
    lst.set_defaults(handler=cmd_approval_list)
    chk = approval_sub.add_parser("check", help="is it valid now? (age is never a factor)")
    _add_platform_args(chk)
    chk.add_argument("approval_id")
    chk.add_argument("--json", action="store_true")
    chk.set_defaults(handler=cmd_approval_check)
    inv = approval_sub.add_parser("invalidate", help="record that the evidence or policy moved")
    inv.add_argument("approval_id")
    inv.add_argument("--cause", required=True, help="diff_change | policy_change | evidence_change")
    inv.add_argument("--new-value", default=None, help="the new hash/version, recorded on the event")
    inv.add_argument("--actor", default="human:owner")
    inv.set_defaults(handler=cmd_approval_invalidate)
    rev = approval_sub.add_parser(
        "reviewer-unavailable", help="the owner's act that turns a held code_review task into RQ-11"
    )
    rev.add_argument("task_id")
    rev.add_argument("--mode", required=True, help="owner | agent | absent")
    rev.add_argument("--reason", required=True)
    rev.add_argument("--what-would-unblock", default=None)
    rev.add_argument("--actor", default="human:owner")
    rev.set_defaults(handler=cmd_approval_reviewer_unavailable)

    drill_parser = subparsers.add_parser("drill", help="the E0.5 crash drill (no adapter, no model)")
    drill_sub = drill_parser.add_subparsers(dest="drill_command", required=True)
    worker = drill_sub.add_parser("worker", help="claim one queued task and run the local step")
    _add_platform_args(worker)
    worker.add_argument("--task", dest="task_id", default=None, help="claim this task (the drill names its own)")
    worker.add_argument("--worker-id", default="drill-worker")
    worker.add_argument("--lease-seconds", type=int, default=8)
    worker.add_argument("--hold-seconds", type=float, default=0.0)
    worker.set_defaults(handler=cmd_drill_worker)
    resume = drill_sub.add_parser("resume", help="resume the task's failed step under a new attempt")
    _add_platform_args(resume)
    resume.add_argument("--task", dest="task_id", required=True)
    resume.add_argument("--worker-id", default="drill-worker")
    resume.add_argument("--lease-seconds", type=int, default=8)
    resume.add_argument("--hold-seconds", type=float, default=0.0)
    resume.set_defaults(handler=cmd_drill_resume)
    run = drill_sub.add_parser("run", help="the whole recorded drill: kill -9, restart, reconcile, fence")
    _add_platform_args(run)
    run.add_argument("--task-key", default=None)
    run.add_argument("--lease-seconds", type=int, default=8)
    run.add_argument("--hold-seconds", type=float, default=8.0)
    run.add_argument("--timeout", type=float, default=120.0)
    run.set_defaults(handler=cmd_drill_run)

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
