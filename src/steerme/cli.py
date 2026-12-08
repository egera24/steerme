"""Command line: ``start`` / ``stop`` / ``migrate`` (E0.1), ``intake`` / ``task`` / ``audit`` (E0.2).

One command starts, one stops (E0.1). No service, no elevation, no inbound listener: `start` holds
a PostgreSQL session advisory lock for its lifetime (the run lock), runs the start contract, and
then polls a stop-request file; `stop` writes that file and waits for the lock to be released. A
crashed platform releases the lock automatically, so a restart is never blocked by stale state.

E0.2 adds the console the brief asks for — ``steerme intake submit|file`` and
``steerme task show|list|park|cancel`` — and E0.3 the audit export. Each mutating command opens
one transaction per request and commits it, so "the task row and its events commit together" is a
property of the console too.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
import traceback
from datetime import UTC, datetime
from pathlib import Path
from typing import Callable

import psycopg

from . import approvals, artifacts, attempt, audit, claude_code, config as config_module, db, drill, paths, plan as plan_module, policy, startup, tasks
from . import accept, decline, packet, repairs, report, review
from . import migrate as migrations_module
from . import runtime, verify, workspace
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
    print(f"status       started (pid {os.getpid()}); Ctrl+C or 'steerme stop' stops it", flush=True)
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
                "another SteerMe platform instance holds the run lock",
                detail="run 'steerme stop' to stop it; a crashed process releases the lock by itself",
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


def _read_plan_file(path: Path) -> Any:
    """The supplied typed plan, as JSON. A file that is not JSON is refused, never guessed at."""
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise Refusal(PROTOCOL, f"the plan file {path} does not exist") from exc
    except (ValueError, UnicodeDecodeError) as exc:
        raise Refusal(PROTOCOL, f"the plan file {path} is not readable JSON: {exc}") from exc


def cmd_plan_check(args: argparse.Namespace) -> int:
    """Validate a typed plan against the task's acceptance criteria; record nothing (E1.3)."""
    conn = db.connect(db.app_dsn())
    try:
        document = plan_module.check(conn, args.task_id, _read_plan_file(args.file))
        if args.json:
            print(_json(document.as_payload()))
            return 0
        print(f"task          {document.task_id}")
        print(f"valid         yes  (schema {document.schema_version})")
        print(f"summary       {document.summary[:80]}")
        print(f"steps         {len(document.steps)}  files {len(document.files)}")
        for ac_id, check in document.ac_mapping.items():
            print(f"  AC-{ac_id}: {check}")
        print("status        nothing was recorded (this is a check)")
        return 0
    finally:
        conn.close()


def cmd_plan_record(args: argparse.Namespace) -> int:
    """Record one plan version and, for RSK3+, hold the plan checkpoint (E1.3: AC-E1-11/-12)."""
    _root, config_dir, _migrations = _resolve_paths(args)
    loaded = config_module.load(config_dir, repo_root=paths.repo_root())
    table = policy.PolicyTable.from_config(loaded)
    conn = db.connect(db.app_dsn())
    try:
        result = plan_module.record(
            conn,
            args.task_id,
            _read_plan_file(args.file),
            config=loaded,
            table=table,
            view=args.view,
            actor=args.actor,
            requested_by=args.requested_by,
        )
        conn.commit()
        print(result.render())
        if args.show and result.packet_ref:
            print("")
            print(packet.read(conn, result.packet_ref).rstrip())
        return 0
    except Refusal:
        conn.rollback()
        raise
    finally:
        conn.close()


def cmd_plan_show(args: argparse.Namespace) -> int:
    """The task's latest recorded plan, its AC map and its checkpoint's state."""
    _root, config_dir, _migrations = _resolve_paths(args)
    loaded = config_module.load(config_dir, repo_root=paths.repo_root())
    table = policy.PolicyTable.from_config(loaded)
    conn = db.connect(db.app_dsn())
    try:
        record = plan_module.current(conn, args.task_id, table=table)
        if record is None:
            print(f"status        no typed plan is recorded for {args.task_id}")
            return 0
        if args.json:
            print(
                _json(
                    {
                        "task": record.task_id,
                        "plan_ref": record.plan_ref,
                        "ac_mapping_ref": record.ac_mapping_ref,
                        "schema_version": record.schema_version,
                        "requires_approval": record.requires_approval,
                        "approved": record.approved,
                        "approval_id": record.approval_id,
                        "approval_decision": record.approval_decision,
                        "invalidated_by": record.invalidated_by,
                        "document": record.document.as_payload(),
                    }
                )
            )
            return 0
        print(record.render())
        print(f"approved      {'yes' if record.approved else 'no'}")
        return 0
    finally:
        conn.close()


def cmd_plan_resume(args: argparse.Namespace) -> int:
    """T-08: the owner approved the RSK3 plan checkpoint; the run continues."""
    _root, config_dir, _migrations = _resolve_paths(args)
    loaded = config_module.load(config_dir, repo_root=paths.repo_root())
    table = policy.PolicyTable.from_config(loaded)
    conn = db.connect(db.app_dsn())
    try:
        record = plan_module.resume(conn, args.task_id, table=table, actor=args.actor)
        conn.commit()
        print(record.render())
        print("transition    T-08  the task continues to implementation")
        return 0
    except Refusal:
        conn.rollback()
        raise
    finally:
        conn.close()


def cmd_task_show(args: argparse.Namespace) -> int:
    conn = db.connect(db.app_dsn())
    try:
        row = tasks.get_task(conn, args.task_id)
        print(tasks.describe_task(row))
        # E1.4: the numbers a decision page carries (AM-004 §6.1) are the task's, not the page's.
        facts = repairs.state(conn, args.task_id)
        if facts.attempts or facts.grants:
            print(facts.render())
            for note in facts.notes:
                print(f"  {note}")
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


def cmd_verify_run(args: argparse.Namespace) -> int:
    """Run the slice profile's gates over the task's workspace and print the set."""
    root, config_dir, _migrations = _resolve_paths(args)
    loaded = config_module.load(config_dir, repo_root=root)
    conn = db.connect(db.app_dsn())
    try:
        result = verify.run_profile(conn, args.task_id, config=loaded, actor=args.actor)
        conn.commit()
        print(result.render())
        return 0 if result.composition == "pass" else 1
    finally:
        conn.close()


def cmd_task_accept(args: argparse.Namespace) -> int:
    """T-29 (D-076): the owner accepts the change; the task closes completed with no delivery."""
    root, config_dir, _migrations = _resolve_paths(args)
    loaded = config_module.load(config_dir, repo_root=root)
    table = policy.PolicyTable.from_config(loaded)
    conn = db.connect(db.app_dsn())
    try:
        result = accept.accept_change(
            conn,
            args.task_id,
            approval_id=args.approval,
            table=table,
            actor=args.actor,
            reason=args.reason,
        )
        conn.commit()
        print(f"task          {result.task_id}  {result.from_state} -> {result.to_state} ({result.outcome})")
        print(f"transition    T-29  approval {result.approval_id}")
        print(f"evidence      {result.evidence_hash[:16]}…  policy {result.policy_version}")
        print(f"event         seq {result.event_seq} (human.steering)")
        print("delivery      nothing was delivered: E1 closes at the owner's acceptance (E3 owns delivery)")
        return 0
    finally:
        conn.close()


def cmd_task_report(args: argparse.Namespace) -> int:
    """E1.6: walk the change to the change gate — capture, T-09, T-10, packet, T-21, the approval."""
    _root, config_dir, _migrations = _resolve_paths(args)
    loaded = config_module.load(config_dir, repo_root=paths.repo_root())
    table = policy.PolicyTable.from_config(loaded)
    conn = db.connect(db.app_dsn())
    try:
        result = report.report_change(
            conn,
            args.task_id,
            config=loaded,
            table=table,
            view=args.view,
            actor=args.actor,
            requested_by=args.requested_by,
        )
        conn.commit()
        print(result.render())
        return 0
    except Refusal:
        conn.rollback()
        raise
    finally:
        conn.close()


def cmd_review_run(args: argparse.Namespace) -> int:
    """E1.6: one blind REV1 review of the task's change — a fresh context, no author narrative."""
    _root, config_dir, _migrations = _resolve_paths(args)
    loaded = config_module.load(config_dir, repo_root=paths.repo_root())
    conn = db.connect(db.app_dsn())
    try:
        if args.driver == "fake":
            def make_runtime(_prompt: str) -> runtime.CodingRuntime:
                return _fake_runtime(args.fake, args.task_id)
        else:
            if not args.settings:
                raise Refusal(
                    PROTOCOL,
                    "a claude-code review needs --settings: the reviewer's tool manifest is the control "
                    "that keeps it read-only (EXP-001's Gate A)",
                )
            settings = Path(args.settings)

            def make_runtime(prompt: str) -> runtime.CodingRuntime:
                return claude_code.ClaudeCodeRuntime(settings_path=settings, prompt=prompt)

        budget = None
        if args.wall_s or args.max_tokens:
            budget = runtime.Budget(
                wall_s=args.wall_s or review.REVIEW_BUDGET["wall_s"],
                max_cumulative_tokens=args.max_tokens or review.REVIEW_BUDGET["max_cumulative_tokens"],
                max_turns=review.REVIEW_BUDGET["max_turns"],
                max_resident_tokens=review.REVIEW_BUDGET["max_resident_tokens"],
                no_progress_turns=review.REVIEW_BUDGET["no_progress_turns"],
            )
        run = review.run_review(
            conn,
            args.task_id,
            config=loaded,
            make_runtime=make_runtime,
            model_alias=args.model,
            lane_id=args.lane,
            worker_id=args.worker_id,
            budget=budget,
            lease_seconds=args.lease_seconds,
        )
        conn.commit()
        print(run.record.render())
        print(f"conclusion    {run.conclusion}")
        print(
            f"attempt       {run.attempt.attempt_id}  wall {run.attempt.wall_used_s:.1f}s"
            f"/{run.attempt.wall_cap_s:.0f}s  turns {run.attempt.turns}  "
            f"cost {run.attempt.cost_usd_total} USD ({run.attempt.cost_coverage})"
        )
        return 0
    except Refusal:
        conn.rollback()
        raise
    finally:
        conn.close()


def cmd_packet_show(args: argparse.Namespace) -> int:
    """Render the packet for a view without opening anything (one screen, by contract)."""
    _root, config_dir, _migrations = _resolve_paths(args)
    loaded = config_module.load(config_dir, repo_root=paths.repo_root())
    conn = db.connect(db.app_dsn())
    try:
        built = packet.build(
            conn, args.task_id, view=args.view, gate=args.gate, config=loaded
        )
        print(built.rendered)
        budget = built.fits
        print(
            f"\nrender        {budget['lines']} lines × {budget['columns']} columns  "
            f"{'fits one screen' if budget['fits'] else 'OVER BUDGET'} "
            f"(budget {budget['budget_lines']} × {budget['budget_columns']})"
        )
        return 0
    finally:
        conn.close()


def cmd_packet_read(args: argparse.Namespace) -> int:
    """Print a recorded packet exactly as the owner saw it (the bytes are the record)."""
    conn = db.connect(db.app_dsn())
    try:
        print(packet.read(conn, args.packet_ref), end="")
        return 0
    finally:
        conn.close()


def cmd_task_reject(args: argparse.Namespace) -> int:
    """T-18: the owner rejects the change; the worktree is deleted (the rollback path)."""
    _root, config_dir, _migrations = _resolve_paths(args)
    loaded = config_module.load(config_dir, repo_root=paths.repo_root())
    table = policy.PolicyTable.from_config(loaded)
    conn = db.connect(db.app_dsn())
    try:
        result = decline.reject_change(
            conn,
            args.task_id,
            approval_id=args.approval,
            reason=args.reason,
            actor=args.actor,
            table=table,
            config=loaded,
            release_worktree=not args.keep_worktree,
        )
        conn.commit()
        print(result.render())
        return 0
    except Refusal:
        conn.rollback()
        raise
    finally:
        conn.close()


def cmd_task_request_change(args: argparse.Namespace) -> int:
    """T-13: the owner sends the change back; the repair loop re-opens (bounded at 1 + 2)."""
    conn = db.connect(db.app_dsn())
    try:
        result = decline.request_change(
            conn, args.task_id, approval_id=args.approval, reason=args.reason, actor=args.actor
        )
        conn.commit()
        print(f"task          {result.task_id}  {result.from_state} -> {result.to_state}")
        print(f"transition    T-13  decision {result.decision}  approval {result.approval_id}")
        print(f"event         seq {result.event_seq} (human.steering)")
        return 0
    except Refusal:
        conn.rollback()
        raise
    finally:
        conn.close()


def cmd_task_repair_state(args: argparse.Namespace) -> int:
    """The derived repair numbers (E1.4): attempts, substantive repairs, stops, cycles."""
    conn = db.connect(db.app_dsn())
    try:
        facts = repairs.state(conn, args.task_id)
        if args.json:
            print(
                _json(
                    {
                        "task": facts.task_id,
                        "attempts": [fact.as_payload() for fact in facts.attempts],
                        "substantive": facts.substantive,
                        "substantive_cap": repairs.MAX_SUBSTANTIVE_REPAIRS,
                        "cap_stops": facts.cap_stops,
                        "no_ops": facts.no_ops,
                        "defects": facts.defects,
                        "task_attempts": facts.total_attempts,
                        "task_attempts_cap": repairs.MAX_TASK_ATTEMPTS,
                        "cycles_used": facts.cycles_used,
                        "cycles_funded": facts.cycles_funded,
                        "cycles_cap": repairs.MAX_REWORK_CYCLES,
                        "repeated_signature": facts.repeated_signature,
                        "exhausted": facts.exhausted,
                        "mode": facts.mode,
                        "notes": list(facts.notes),
                    }
                )
            )
            return 0
        print(facts.render())
        for note in facts.notes:
            print(f"  {note}")
        if facts.repeated_signature:
            print("  a failure signature repeats an earlier attempt: ESC-02 parks before a repair")
        return 0
    finally:
        conn.close()


def cmd_task_repair(args: argparse.Namespace) -> int:
    """E1.4: the loop's decision point after a failure — repair, spend a cycle, or park ESC-02."""
    _root, config_dir, _migrations = _resolve_paths(args)
    loaded = config_module.load(config_dir, repo_root=paths.repo_root())
    table = policy.PolicyTable.from_config(loaded)
    conn = db.connect(db.app_dsn())
    try:
        outcome = repairs.begin_repair(
            conn,
            args.task_id,
            reason=args.note,
            actor=args.actor,
            config=loaded,
            table=table,
            view=args.view,
            requested_by=args.requested_by,
        )
        conn.commit()
        print(outcome.render())
        if outcome.packet_ref:
            print(f"packet ref    steerme packet read {outcome.packet_ref}")
        return 0
    except Refusal:
        conn.rollback()
        raise
    finally:
        conn.close()


def cmd_packet_refresh(args: argparse.Namespace) -> int:
    """AM-004 §5: a defective page is paperwork — re-render it on the same evidence, re-open the gate."""
    _root, config_dir, _migrations = _resolve_paths(args)
    loaded = config_module.load(config_dir, repo_root=paths.repo_root())
    table = policy.PolicyTable.from_config(loaded)
    conn = db.connect(db.app_dsn())
    try:
        result = packet.refresh(
            conn,
            args.task_id,
            reason=args.reason,
            view=args.view,
            config=loaded,
            table=table,
            actor=args.actor,
        )
        conn.commit()
        print(result.render())
        if args.show:
            print("")
            print(result.rendered.rstrip())
        return 0
    except Refusal:
        conn.rollback()
        raise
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


# ---------------------------------------------------------------------------
# The workspace (E1.1): prepare / verify / diff / commit / release
# ---------------------------------------------------------------------------


def _platform_config(args: argparse.Namespace) -> config_module.Config:
    root, config_dir, _migrations = _resolve_paths(args)
    return config_module.load(config_dir, repo_root=root)


def _commit_on_refusal(conn: psycopg.Connection, action: Callable[[], object]) -> None:
    """Run one workspace action; keep the records it wrote even when it refuses.

    A V0 refusal writes the coded refusal (``intake.refused`` + its evidence artifact) **inside the
    caller's transaction**. Rolling that back would lose the record the brief's AC-E1-05 requires, so
    the console commits it before exiting 3 — and rolls back only when the transaction itself is
    unusable.
    """
    try:
        action()
        conn.commit()
    except Refusal:
        try:
            conn.commit()
        except psycopg.Error:
            conn.rollback()
        raise
    except Exception:
        conn.rollback()
        raise


def cmd_workspace_prepare(args: argparse.Namespace) -> int:
    loaded = _platform_config(args)
    conn = db.connect(db.app_dsn())
    result: list[workspace.PrepareResult] = []
    try:
        _commit_on_refusal(
            conn,
            lambda: result.append(
                workspace.prepare(conn, args.task_id, config=loaded, actor=args.actor)
            ),
        )
        print(result[0].render())
        print()
        print(result[0].provenance.render())
        return 0
    finally:
        conn.close()


def cmd_workspace_verify(args: argparse.Namespace) -> int:
    conn = db.connect(db.app_dsn())
    result: list[workspace.Provenance] = []
    try:
        _commit_on_refusal(conn, lambda: result.append(workspace.verify(conn, args.task_id)))
        print(result[0].render())
        print("V0            ok (base present, tree clean, toolchain present)")
        return 0
    finally:
        conn.close()


def cmd_workspace_diff(args: argparse.Namespace) -> int:
    loaded = _platform_config(args)
    conn = db.connect(db.app_dsn())
    result: list[workspace.DiffSet] = []
    try:
        _commit_on_refusal(
            conn,
            lambda: result.append(workspace.capture_diff(conn, args.task_id, config=loaded)),
        )
    finally:
        conn.close()
    diff = result[0]
    print(diff.render())
    if args.verify:
        conn = db.connect(db.app_dsn())
        try:
            for label, ref, expected in (
                ("source.diff", diff.source_ref, diff.source_sha256),
                ("test.diff", diff.test_ref, diff.test_sha256),
            ):
                content = artifacts.read(conn, ref)
                actual = hashlib.sha256(content).hexdigest()
                if actual != expected:
                    raise Refusal(
                        "ARTIFACT_INVALID",
                        f"{label} ({ref}) re-read hashes to {actual[:16]}… but {expected[:16]}… was recorded",
                    )
                print(f"verify        {label} {ref} re-read {len(content)} byte(s), sha256 ok")
        finally:
            conn.close()
    return 0


def cmd_workspace_commit(args: argparse.Namespace) -> int:
    conn = db.connect(db.app_dsn())
    result: list[workspace.CommitRef] = []
    try:
        _commit_on_refusal(
            conn,
            lambda: result.append(
                workspace.commit(
                    conn,
                    args.task_id,
                    message=args.message,
                    message_ref=args.message_ref,
                )
            ),
        )
    finally:
        conn.close()
    print(result[0].render())
    print("verify        read back: the author is the machine identity and all three trailers parsed")
    return 0


def cmd_workspace_release(args: argparse.Namespace) -> int:
    loaded = _platform_config(args)
    conn = db.connect(db.app_dsn())
    result: list[workspace.ReleaseReport] = []
    try:
        _commit_on_refusal(
            conn, lambda: result.append(workspace.release(conn, args.task_id, config=loaded))
        )
    finally:
        conn.close()
    print(result[0].render())
    return 0


# ---------------------------------------------------------------------------
# The attempt (E1.2): one adapter attempt under its budget, no retry
# ---------------------------------------------------------------------------


def cmd_attempt_probe(args: argparse.Namespace) -> int:
    """The capability probe: version and hash measured now, the behaviour cells from EXP-001."""
    adapter = claude_code.ClaudeCodeRuntime(
        settings_path=Path(args.settings) if args.settings else None
    )
    capabilities = adapter.probe()
    rsk2, rsk2_why = capabilities.eligible_for("RSK2")
    print(f"harness       {capabilities.harness} {capabilities.version}")
    print(f"sha256        {capabilities.exe_sha256}")
    print(f"probed        {capabilities.probed_at}  (provisional: {capabilities.provisional})")
    print(f"source        {capabilities.probe_source}")
    print(
        f"cells         blocking_gate {capabilities.blocking_gate}, resume {capabilities.resume}, "
        f"stream {capabilities.event_stream}, usage {capabilities.usage_reporting}"
    )
    print(f"stop latency  {capabilities.stop_latency_ms} ms")
    print(f"RSK2          {'eligible' if rsk2 else 'NOT eligible'} — {rsk2_why}")
    return 0


def _fake_runtime(kind: str, task_id: str) -> runtime.FakeRuntime:
    """The conformance harness's scripted behaviours (no model, real processes where it matters)."""
    usage = {"input_uncached": 1200, "cache_read": 400, "cache_write": 100, "output": 300, "reasoning_out": 0}
    behaviours = {
        "finish": runtime.FakeBehaviour(
            events=(
                runtime.RuntimeEvent(kind="session_started"),
                runtime.RuntimeEvent(kind="turn_started"),
                runtime.RuntimeEvent(kind="usage", usage=usage),
                runtime.RuntimeEvent(kind="tool_call", text="Read"),
            )
        ),
        "tokens": runtime.FakeBehaviour(
            events=tuple(
                event
                for _ in range(3)
                for event in (
                    runtime.RuntimeEvent(kind="turn_started"),
                    runtime.RuntimeEvent(kind="usage", usage=usage),
                )
            )
        ),
        "hang": runtime.FakeBehaviour(
            finishes=False, stops_on_interrupt=False, process="hang"
        ),
        "stop": runtime.FakeBehaviour(finishes=False, stops_on_interrupt=True),
    }
    if kind not in behaviours:
        raise Refusal(PROTOCOL, f"unknown fake behaviour {kind!r}; pick one of {sorted(behaviours)}")
    return runtime.FakeRuntime(behaviours[kind], marker_dir=paths.run_dir() / f"fake-{task_id}")


def cmd_attempt_run(args: argparse.Namespace) -> int:
    """Claim one task (T-06), run one attempt under its budget, and print what happened."""
    _root, config_dir, _migrations = _resolve_paths(args)
    loaded = config_module.load(config_dir, repo_root=paths.repo_root())
    conn = db.connect(db.app_dsn())
    try:
        ws = workspace.recorded(conn, args.task_id)
        if not ws.path.exists():
            raise Refusal(CONFLICT, f"the workspace {ws.path} does not exist; prepare it first")
        # E1.4: a repair attempt carries the last at most five AttemptRecords in L2 (AM-003 §3). A
        # prior attempt with no readable record is a defect and refuses the launch.
        facts = repairs.state(conn, args.task_id)
        if facts.attempts and facts.last is not None and facts.last.defect:
            raise Refusal(
                PROTOCOL,
                f"the last implement attempt ({facts.last.attempt_id}) has no readable AttemptRecord",
                detail=(
                    "a repair is rebuilt from L0-L2 and the record (AM-003 §3); launching without it "
                    "would re-explore the repository and retry the same hypothesis"
                ),
            )
        l2_ref, l2_text = repairs.repair_input(conn, args.task_id)
        if args.driver == "fake":
            adapter = _fake_runtime(args.fake, args.task_id)
            instruction_ref = args.instruction_ref or l2_ref or "task request artifact"
            prompt = l2_text
        else:
            if not args.settings:
                raise Refusal(
                    PROTOCOL,
                    "a claude-code attempt needs --settings (EXP-001's Gate A); none was given",
                )
            if not args.instruction_file:
                raise Refusal(
                    PROTOCOL,
                    "a claude-code attempt needs --instruction-file: the text the harness is given",
                    detail="the instruction is recorded as an artifact and referenced by the attempt",
                )
            text = Path(args.instruction_file).read_text(encoding="utf-8")
            combined = f"{l2_text}\n---\n\n{text}" if l2_text else text
            instruction = artifacts.register(
                conn,
                combined.encode("utf-8"),
                kind="evidence",
                scope="task",
                data_class="internal",
                media_type="text/plain",
                task_id=args.task_id,
            )
            instruction_ref = instruction.id
            prompt = combined
            adapter = claude_code.ClaudeCodeRuntime(
                settings_path=Path(args.settings), prompt=prompt
            )
        if l2_text:
            print(
                f"l2            {len(facts.attempts[-repairs.L2_LIMIT:])} attempt record(s) "
                f"carried as {l2_ref}"
            )
        capabilities = adapter.probe()
        task_row = conn.execute(
            "SELECT state FROM task WHERE id = %s", (args.task_id,)
        ).fetchone()
        task_state = task_row["state"] if task_row is not None else None
        if args.resume:
            # A retry is a **new attempt on the failed step**, under a new fence
            # (state-machine.md §7.1 step 4: resume only at a step boundary whose output is
            # content-addressed). The claim path is not re-entered: the task is already working.
            claim = drill.resume_attempt(
                conn, args.task_id, worker_id=args.worker_id, lease_seconds=args.lease_seconds
            )
        elif task_state == "working" and facts.attempts:
            # E1.4: a repair attempt starts a **new implement step** in a task the owner's
            # request_change (T-13) or a failed gate (T-11) has already put back to `working`.
            claim = drill.start_step(
                conn,
                args.task_id,
                stage="implement",
                kind="model",
                label=f"repair: one {capabilities.harness} attempt",
                worker_id=args.worker_id,
                lease_seconds=args.lease_seconds,
                table=policy.PolicyTable.from_config(loaded),
                harness=capabilities.harness,
                harness_version=capabilities.version,
                harness_sha256=capabilities.exe_sha256,
                lane_id=args.lane_id,
                model_alias=args.model_alias,
                isolation_label="T0 worktree prepared by E1.1; isolation tiers are E4/E7",
                workspace_ref=ws.workspace_ref,
                input_ref=l2_ref,
                policy_action="A3",
                effect_tier="RSK1",
            )
        else:
            claim = drill.claim_task(
                conn,
                worker_id=args.worker_id,
                lease_seconds=args.lease_seconds,
                table=policy.PolicyTable.from_config(loaded),
                task_id=args.task_id,
                harness=capabilities.harness,
                harness_version=capabilities.version,
                harness_sha256=capabilities.exe_sha256,
                lane_id=args.lane_id,
                model_alias=args.model_alias,
                isolation_label="T0 worktree prepared by E1.1; isolation tiers are E4/E7",
                workspace_ref=ws.workspace_ref,
                stage="implement",
                step_kind="model",
                step_label=f"implement: one {capabilities.harness} attempt",
                input_ref=l2_ref,
            )
        if claim is None:
            print("status        no task to claim (it is not queued, or the WIP cap is reached)")
            return 1
        conn.commit()
        request = runtime.StartRequest(
            workspace_path_ref=str(ws.path),
            branch=ws.branch,
            base_commit=ws.base_commit,
            instruction_ref=instruction_ref,
            role=args.role,
            model_alias=args.model_alias,
            lane_id=args.lane_id,
            budget=runtime.Budget(
                wall_s=args.wall_s,
                max_cumulative_tokens=args.max_tokens,
                max_turns=args.max_turns,
                max_resident_tokens=(
                    args.max_resident_tokens
                    if args.max_resident_tokens is not None
                    else runtime.ROLE_RESIDENT_TOKENS.get(args.role)
                ),
                no_progress_turns=args.no_progress_turns,
            ),
            permission_mode=args.permission_mode,
        )
        def measure() -> attempt.AttemptMeasure:
            """The attempt's fingerprint, measured on the worktree after the session closed."""
            diff = workspace.capture_diff(conn, args.task_id, config=loaded)
            return attempt.AttemptMeasure(
                source_diff_sha=diff.source_sha256,
                test_diff_sha=diff.test_sha256,
                failing_checks=tuple(verify.failing_checks(conn, args.task_id)),
                files_touched=tuple(diff.files_changed),
            )

        outcome = attempt.run_attempt(
            conn,
            claim,
            runtime=adapter,
            request=request,
            worker_id=args.worker_id,
            approach=args.approach,
            measure=None if args.no_measure else measure,
        )
        conn.commit()
        payload = outcome.as_payload()
        if args.json:
            print(_json(payload))
            return 0
        print(f"attempt       {outcome.attempt_id}  ({outcome.run_id} / {outcome.step_id})")
        print(f"stop          {outcome.stop_reason}" + (f" ({outcome.stopped_by})" if outcome.stopped_by else ""))
        print(f"wall          {outcome.wall_used_s:.2f}s of {outcome.wall_cap_s:.0f}s")
        print(f"killed        {outcome.killed_at_cap}  orphans {list(outcome.orphans)}")
        print(f"turns         {outcome.turns}  tokens {outcome.cumulative_tokens}")
        print(f"cost          {outcome.cost_usd_total} USD ({outcome.cost_coverage})")
        print(f"exit          {outcome.exit_code}  error {outcome.error_class or '-'}")
        print(f"record        {outcome.record_ref}  ledger rows {outcome.ledger_rows}")
        return 0
    except Refusal:
        conn.rollback()
        raise
    finally:
        conn.close()


def cmd_policy_check(args: argparse.Namespace) -> int:
    """One decision. A deny is recorded as a ``policy.decided`` event and returned as a refusal.

    ``approval_present`` is **resolved by this orchestrator** from ``approvals.check()`` when the
    request names a task and a gate; there is no flag to supply it (the E0 review's second carry).
    """
    root, config_dir, _migrations = _resolve_paths(args)
    table = _policy_table(config_dir, root)
    conn = db.connect(db.app_dsn())
    try:
        approval_present = False
        if args.task and args.gate:
            approval_present = approvals.approval_present(
                conn, args.task, gate=args.gate, table=table
            )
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
            approval_present=approval_present,
        )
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
            conn,
            args.task_id,
            args.gate,
            table=table,
            requested_by=args.requested_by,
            config=config_module.load(config_dir, repo_root=root),
            view=args.view,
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
            view=args.view,
            review_ref=args.review_ref,
            override_review_ref=args.override_review_ref,
        )
        conn.commit()
    finally:
        conn.close()
    print(f"approval      {result.approval_id}  {result.decision} by {result.decided_by}")
    print(f"reason        {result.reason}")
    print(f"spent         {result.spent_minutes} min  surface {result.surface}  view {result.view}")
    if result.review_ref:
        print(f"review        {result.review_ref}")
    if result.override_review_ref:
        print(f"override      review {result.override_review_ref} (the owner's disposition of a block)")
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
        prog="steerme",
        description="SteerMe control plane (E0 Foundations).",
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

    accepted = task_sub.add_parser(
        "accept", help="T-29: the owner accepts the change; the task closes completed (no delivery)"
    )
    _add_platform_args(accepted)
    accepted.add_argument("task_id")
    accepted.add_argument("--approval", required=True, help="the decided `change` approval this acts on")
    accepted.add_argument("--reason", required=True, help="the owner's one line")
    accepted.add_argument("--actor", default="human:owner")
    accepted.set_defaults(handler=cmd_task_accept)

    retier = task_sub.add_parser("retier", help="raise a task's risk tier at a fail-up checkpoint")
    retier.add_argument("task_id")
    retier.add_argument("--tier", required=True, help="the raised tier (RSK0 ... RSK4)")
    retier.add_argument("--trigger", required=True, help="the path/content fact that raised it")
    retier.add_argument("--evidence-ref", default=None)
    retier.add_argument("--actor", default="system")
    retier.set_defaults(handler=cmd_task_retier)

    reported = task_sub.add_parser(
        "report", help="E1.6: capture, T-09, T-10, the owner packet, T-21 and the change gate"
    )
    _add_platform_args(reported)
    reported.add_argument("task_id")
    reported.add_argument(
        "--view", default="owner", choices=(packet.VIEWS), help="the packet rendering (default owner)"
    )
    reported.add_argument("--requested-by", default="system")
    reported.add_argument("--actor", default="system")
    reported.set_defaults(handler=cmd_task_report)

    rejected = task_sub.add_parser(
        "reject", help="T-18: the owner rejects the change; the worktree is deleted (the rollback)"
    )
    _add_platform_args(rejected)
    rejected.add_argument("task_id")
    rejected.add_argument("--approval", required=True, help="the decided reject/stop approval")
    rejected.add_argument("--reason", required=True, help="the owner's one line")
    rejected.add_argument("--keep-worktree", action="store_true", help="do not delete the worktree")
    rejected.add_argument("--actor", default="human:owner")
    rejected.set_defaults(handler=cmd_task_reject)

    reopened = task_sub.add_parser(
        "request-change", help="T-13: send the change back for a bounded repair"
    )
    reopened.add_argument("task_id")
    reopened.add_argument("--approval", required=True, help="the decided request_change approval")
    reopened.add_argument("--reason", required=True, help="what must change (one line)")
    reopened.add_argument("--actor", default="human:owner")
    reopened.set_defaults(handler=cmd_task_request_change)

    repair_state = task_sub.add_parser(
        "repair-state", help="E1.4: the derived repair numbers (attempts, repairs, cycles)"
    )
    repair_state.add_argument("task_id")
    repair_state.add_argument("--json", action="store_true")
    repair_state.set_defaults(handler=cmd_task_repair_state)

    repair = task_sub.add_parser(
        "repair",
        help="E1.4 / T-11 / T-22: after a failure — a bounded repair, or park ESC-02 for the owner",
    )
    _add_platform_args(repair)
    repair.add_argument("task_id")
    repair.add_argument("--note", required=True, help="why the loop is deciding now (one line)")
    repair.add_argument("--view", default="owner", choices=packet.VIEWS)
    repair.add_argument("--requested-by", default="system")
    repair.add_argument("--actor", default="system")
    repair.set_defaults(handler=cmd_task_repair)

    review_parser = subparsers.add_parser("review", help="the review record (I-3, REV1)")
    review_sub = review_parser.add_subparsers(dest="review_command", required=True)
    review_run = review_sub.add_parser(
        "run", help="one blind REV1 review of the change (a fresh context, no author narrative)"
    )
    _add_platform_args(review_run)
    review_run.add_argument("task_id")
    review_run.add_argument("--driver", default="claude-code", choices=("claude-code", "fake"))
    review_run.add_argument(
        "--fake", default="finish", help="with --driver fake: the scripted conformance behaviour"
    )
    review_run.add_argument("--settings", default=None, help="the --settings file (a read-only manifest)")
    review_run.add_argument(
        "--model", default="sonnet", help="the reviewer's model alias (never the implementer's)"
    )
    review_run.add_argument("--lane", default="lane-claude-review")
    review_run.add_argument("--worker-id", default="review-worker")
    review_run.add_argument("--lease-seconds", type=int, default=3600)
    review_run.add_argument("--wall-s", type=float, default=None)
    review_run.add_argument("--max-tokens", type=int, default=None)
    review_run.set_defaults(handler=cmd_review_run)

    packet_parser = subparsers.add_parser("packet", help="the owner-view packet (E1.6)")
    packet_sub = packet_parser.add_subparsers(dest="packet_command", required=True)
    packet_show = packet_sub.add_parser(
        "show", help="render the packet for a view (no gate is opened, nothing is recorded)"
    )
    _add_platform_args(packet_show)
    packet_show.add_argument("task_id")
    packet_show.add_argument("--view", default="owner", choices=packet.VIEWS)
    packet_show.add_argument("--gate", default="change")
    packet_show.set_defaults(handler=cmd_packet_show)
    packet_read = packet_sub.add_parser("read", help="print a recorded packet exactly as it was recorded")
    packet_read.add_argument("packet_ref")
    packet_read.set_defaults(handler=cmd_packet_read)
    packet_refresh = packet_sub.add_parser(
        "refresh",
        help="AM-004 §5: re-render a defective page on the same evidence and re-open the gate",
    )
    _add_platform_args(packet_refresh)
    packet_refresh.add_argument("task_id")
    packet_refresh.add_argument("--reason", required=True, help="what was wrong with the page")
    packet_refresh.add_argument("--view", default="owner", choices=packet.VIEWS)
    packet_refresh.add_argument("--actor", default="system")
    packet_refresh.add_argument("--show", action="store_true", help="also print the re-rendered page")
    packet_refresh.set_defaults(handler=cmd_packet_refresh)

    plan_parser = subparsers.add_parser("plan", help="the typed plan and its checkpoint (E1.3)")
    plan_sub = plan_parser.add_subparsers(dest="plan_command", required=True)
    plan_check = plan_sub.add_parser("check", help="validate a typed plan against the ACs; record nothing")
    plan_check.add_argument("task_id")
    plan_check.add_argument("--file", type=Path, required=True, help="the plan document (JSON)")
    plan_check.add_argument("--json", action="store_true")
    plan_check.set_defaults(handler=cmd_plan_check)
    plan_record = plan_sub.add_parser(
        "record", help="record one plan version; an RSK3+ plan holds the `plan` checkpoint"
    )
    _add_platform_args(plan_record)
    plan_record.add_argument("task_id")
    plan_record.add_argument("--file", type=Path, required=True, help="the plan document (JSON)")
    plan_record.add_argument("--view", default="owner", choices=packet.VIEWS)
    plan_record.add_argument("--requested-by", default="system")
    plan_record.add_argument("--actor", default="agent:planner")
    plan_record.add_argument("--show", action="store_true", help="also print the checkpoint page")
    plan_record.set_defaults(handler=cmd_plan_record)
    plan_show = plan_sub.add_parser("show", help="the latest plan, its AC map and the checkpoint state")
    _add_platform_args(plan_show)
    plan_show.add_argument("task_id")
    plan_show.add_argument("--json", action="store_true")
    plan_show.set_defaults(handler=cmd_plan_show)
    plan_resume = plan_sub.add_parser(
        "resume", help="T-08: continue once the plan checkpoint has approved the plan"
    )
    _add_platform_args(plan_resume)
    plan_resume.add_argument("task_id")
    plan_resume.add_argument("--actor", default="system")
    plan_resume.set_defaults(handler=cmd_plan_resume)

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
    # There is deliberately no --approval-present: giving --task and --gate makes the platform resolve
    # it from approvals.check() (the E0 review's second carry). A flag would be a caller-supplied truth.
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
    req.add_argument(
        "--view", default="owner", choices=packet.VIEWS, help="the packet rendering (default owner)"
    )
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
    dec.add_argument("--override-of", default=None, help="the approval this decision reverses")
    dec.add_argument(
        "--view",
        default=None,
        choices=approvals.REVIEW_VIEWS,
        help="the view the decision was taken on (AM-002 §4; default coding_reviewer)",
    )
    dec.add_argument(
        "--review-ref", default=None, help="the review record the decision rests on (AM-002 §4)"
    )
    dec.add_argument(
        "--override-review-ref",
        default=None,
        help="the blocking review this approve disposes of (AM-002 §5; needs a one-line reason)",
    )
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

    workspace_parser = subparsers.add_parser(
        "workspace", help="the pinned worktree: prepare, verify (V0), diff, commit, release (E1.1)"
    )
    workspace_sub = workspace_parser.add_subparsers(dest="workspace_command", required=True)
    ws_prepare = workspace_sub.add_parser(
        "prepare", help="mirror clone + pinned worktree at the task's base commit (idempotent)"
    )
    _add_platform_args(ws_prepare)
    ws_prepare.add_argument("task_id")
    ws_prepare.add_argument("--actor", default="system")
    ws_prepare.set_defaults(handler=cmd_workspace_prepare)
    ws_verify = workspace_sub.add_parser(
        "verify", help="V0: base commit present, tree clean, declared toolchain resolvable"
    )
    ws_verify.add_argument("task_id")
    ws_verify.set_defaults(handler=cmd_workspace_verify)
    ws_diff = workspace_sub.add_parser(
        "diff", help="capture and split source.diff / test.diff as content-addressed artifacts"
    )
    _add_platform_args(ws_diff)
    ws_diff.add_argument("task_id")
    ws_diff.add_argument(
        "--verify", action="store_true", help="re-read both artifacts and compare their recorded sha256"
    )
    ws_diff.set_defaults(handler=cmd_workspace_diff)
    ws_commit = workspace_sub.add_parser(
        "commit", help="the platform's commit: machine identity + Task-Id/Run-Id/Risk-Tier trailers"
    )
    ws_commit.add_argument("task_id")
    ws_commit.add_argument("--message", default=None, help="the commit message (registered as an artifact)")
    ws_commit.add_argument("--message-ref", default=None, help="an existing artifact to use as the message")
    ws_commit.set_defaults(handler=cmd_workspace_commit)
    ws_release = workspace_sub.add_parser(
        "release", help="delete the worktree and its branch, after the task is closed"
    )
    _add_platform_args(ws_release)
    ws_release.add_argument("task_id")
    ws_release.set_defaults(handler=cmd_workspace_release)

    verify_parser = subparsers.add_parser(
        "verify", help="run the slice profile's gates over a task's workspace (E1.5)"
    )
    verify_sub = verify_parser.add_subparsers(dest="verify_command", required=True)
    verify_run = verify_sub.add_parser(
        "run", help="V0, V1, V4, V5, V6, D-064, V8: one evidence set, worst-of composition"
    )
    _add_platform_args(verify_run)
    verify_run.add_argument("task_id")
    verify_run.add_argument("--actor", default="system")
    verify_run.set_defaults(handler=cmd_verify_run)

    attempt_parser = subparsers.add_parser(
        "attempt", help="one harness attempt under its budget: the probe, or a run (E1.2)"
    )
    attempt_sub = attempt_parser.add_subparsers(dest="attempt_command", required=True)
    attempt_probe = attempt_sub.add_parser(
        "probe", help="the capability profile (version and hash measured now; cells from EXP-001)"
    )
    attempt_probe.add_argument("--settings", default=None, help="the --settings file a launch uses")
    attempt_probe.set_defaults(handler=cmd_attempt_probe)
    attempt_run = attempt_sub.add_parser(
        "run", help="claim one task (T-06) and run one attempt under its budget — no retry"
    )
    _add_platform_args(attempt_run)
    attempt_run.add_argument("task_id")
    attempt_run.add_argument("--driver", choices=("fake", "claude-code"), default="fake")
    attempt_run.add_argument(
        "--fake",
        choices=("finish", "tokens", "hang", "stop"),
        default="finish",
        help="the conformance harness's behaviour (the fake driver runs no model)",
    )
    attempt_run.add_argument("--wall-s", type=float, required=True, help="the mandatory wall clock")
    attempt_run.add_argument(
        "--max-tokens", type=int, required=True, help="the cumulative token stop (required, no default)"
    )
    attempt_run.add_argument("--max-turns", type=int, default=runtime.DEFAULT_MAX_TURNS)
    attempt_run.add_argument("--max-resident-tokens", type=int, default=None)
    attempt_run.add_argument("--no-progress-turns", type=int, default=runtime.DEFAULT_NO_PROGRESS_TURNS)
    attempt_run.add_argument("--role", default="implementer")
    attempt_run.add_argument("--model-alias", default="claude-opus-5-5")
    attempt_run.add_argument("--lane-id", default="lane-claude")
    attempt_run.add_argument("--permission-mode", default="deny")
    attempt_run.add_argument("--resume", action="store_true", help="retry the task's failed step as a new attempt")
    attempt_run.add_argument("--instruction-ref", default=None)
    attempt_run.add_argument(
        "--instruction-file",
        default=None,
        help="the instruction text given to the harness (claude-code); registered as an artifact",
    )
    attempt_run.add_argument("--approach", default="")
    attempt_run.add_argument(
        "--no-measure",
        action="store_true",
        help="do not measure the attempt's diff/failing-check fingerprint (records it as unmeasured)",
    )
    attempt_run.add_argument("--settings", default=None, help="the --settings file (claude-code only)")
    attempt_run.add_argument("--worker-id", default="worker-1")
    attempt_run.add_argument("--lease-seconds", type=int, default=600)
    attempt_run.add_argument("--json", action="store_true")
    attempt_run.set_defaults(handler=cmd_attempt_run)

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
        if os.environ.get("STEERME_DEBUG"):
            traceback.print_exc()
        print(f"ERROR: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 4


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
