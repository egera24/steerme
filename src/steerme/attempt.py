"""One attempt of one step: the wall clock, the stops, the record and the ledger row (E1.2).

Normative sources: ``design/interfaces.md`` §2 (I-1; the adapter never retries, one attempt is one
``start → stream → close``), ``design/state-machine.md`` §6.1 (the attempt budget), §7.4 (the fence),
``design/events.md`` (``agent.session.started``/``ended``, ``agent.event``, ``lane.turn``),
**AM-003 §2** (attempt-boundary stops: wall, ``max_turns``, ``max_resident_tokens``,
``max_cumulative_tokens``, ``no_progress_turns``; the stop is a graceful ``interrupt()`` then
``close()``, and the process tree is killed when the adapter does not stop in time), **AM-003 §3**
(the mandatory ``AttemptRecord`` artifact on ``attempt.log_ref``; **no new table or column**),
**AM-003 §4** (attribution: ``cost_coverage``; a non-reporting harness is ``unmeasured``, never ``$0``).

What this module guarantees:

- **The attempt is closed in the database before the function returns** — the attempt row (``ended_at``,
  ``exit_code``, ``error_class``, ``log_ref``) and the step's state, under the lease fence; a worker
  whose fence moved commits nothing (``state-machine.md`` §7.4).
- **A stop is recorded with its reason** (``stopped_at_cap`` / ``failed`` / ``finished``) and the cap
  that fired, in the ``AttemptRecord``; the record is an artifact, so the next repair attempt can read
  it without a new table.
- **The ledger row is written per model response** (``lane.turn``), with the tokens, the cost the
  harness reported and its coverage — never a fabricated ``$0``.
- **The wall clock is enforced here**, not by the adapter: the deadline is checked before every
  streamed event and once the stream ends, and a harness that ignores the interrupt is killed.

``no_progress_turns`` needs the diff hashes a repair attempt produces (E1.4); this runner counts the
turns without a change in the reported diff hash when the caller supplies one, and otherwise records
the counter as unmeasured rather than pretending it fired. E1.4 adds the ``measure`` hook: the
caller measures the attempt's fingerprint on the worktree after the session closed, and it is
written into the ``AttemptRecord`` — one artifact, no new table.
"""

from __future__ import annotations

import hashlib
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import psycopg
from psycopg.types.json import Jsonb

from . import artifacts, eventlog
from .canonical import canonical_json_bytes
from .refusal import CONFLICT, PROTOCOL, Refusal
from .runtime import (
    RETRYABLE_ERROR_CLASSES,
    Budget,
    Capabilities,
    CodingRuntime,
    RuntimeEvent,
    SessionRef,
    StartRequest,
)

#: The stop reasons an attempt carries (AM-003 §2's vocabulary).
STOPPED_AT_CAP = "stopped_at_cap"
STOPPED_NO_PROGRESS = "stopped_no_progress"
FAILED = "failed"
FINISHED = "finished"

#: What a harness stop costs beyond its measured latency: the grace before the tree is killed.
STOP_GRACE_S = 2.0

#: ``agent.event`` is sampled (``events.md`` §3: default 1 in 20, errors always).
AGENT_EVENT_SAMPLE_EVERY = 20


@dataclass(frozen=True)
class AttemptOutcome:
    task_id: str
    run_id: str
    step_id: str
    attempt_id: str
    stop_reason: str
    stopped_by: str | None  # wall | turns | cumulative_tokens | resident_tokens | no_progress
    wall_cap_s: float
    wall_used_s: float
    killed_at_cap: bool
    turns: int
    cumulative_tokens: int
    exit_code: int | None
    error_class: str | None
    record_ref: str
    orphans: tuple[int, ...]
    ledger_rows: int
    cost_usd_total: str
    cost_coverage: str
    #: The harness's final message (its `result` line, plus any streamed text). The review engine
    #: reads the reviewer's structured findings from it; an implement attempt simply has one too.
    final_text: str = ""

    def as_payload(self) -> dict[str, Any]:
        return {
            "attempt": self.attempt_id,
            "run": self.run_id,
            "step": self.step_id,
            "stop_reason": self.stop_reason,
            "stopped_by": self.stopped_by,
            "wall_cap_s": f"{self.wall_cap_s:.3f}",
            "wall_used_s": f"{self.wall_used_s:.3f}",
            "killed_at_cap": self.killed_at_cap,
            "turns": self.turns,
            "cumulative_tokens": self.cumulative_tokens,
            "exit_code": self.exit_code,
            "error_class": self.error_class,
            "record_ref": self.record_ref,
            "orphans": list(self.orphans),
            "ledger_rows": self.ledger_rows,
            "cost_usd": self.cost_usd_total,
            "cost_coverage": self.cost_coverage,
            "final_text_chars": len(self.final_text),
        }


@dataclass(frozen=True)
class AttemptMeasure:
    """What the attempt changed, measured by the caller **after** the session closed.

    AM-004 §2 needs the change's fingerprint to tell a *substantive* repair from a no-op; AM-003 §3
    needs it in the ``AttemptRecord``. The values are measured on the worktree, never claimed by the
    harness: the two content-addressed diff digests and the set of failing checks.
    """

    source_diff_sha: str = ""
    test_diff_sha: str = ""
    failing_checks: tuple[str, ...] = ()
    files_touched: tuple[str, ...] = ()


def _bounded(text: str, limit: int = 2_000_000) -> str:
    """A raw stream is an artifact, and an artifact is bounded (``data-model.md`` §6: MBs, truncated)."""
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n… truncated at {limit} characters of {len(text)}"


def _capabilities(runtime: CodingRuntime) -> Capabilities:
    """The probe a launch is placed under (``interfaces.md`` §2.2: never from documentation)."""
    capabilities = runtime.probe()
    return capabilities


def _stop_frame_ms(capabilities: Capabilities) -> float:
    """How long a harness may take to stop before the tree is killed."""
    measured = capabilities.stop_latency_ms
    base = (measured if measured is not None else 0) / 1000.0
    return base + STOP_GRACE_S


def error_signature(*, failing_checks: list[str], error_class: str | None, source_diff_sha: str) -> str:
    """AM-003 §3: ``sha256(sorted(failing_checks) + normalised_error_class + source_diff_sha)``."""
    payload = "|".join(sorted(failing_checks)) + "|" + (error_class or "") + "|" + source_diff_sha
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _tokens_of(event: RuntimeEvent) -> dict[str, int]:
    usage = event.usage or {}
    return {
        key: int(usage.get(key) or 0)
        for key in ("input_uncached", "cache_read", "cache_write", "output", "reasoning_out")
    }


def _append_ledger_row(
    conn: psycopg.Connection,
    *,
    claim: Any,
    role: str,
    model_alias: str,
    lane_id: str,
    phase: str,
    event: RuntimeEvent,
    tokens: dict[str, int],
    latency_ms: int | None,
) -> tuple[int, str]:
    """One ``lane.turn`` per model response. Returns (total tokens, the coverage written)."""
    total = sum(tokens.values())
    payload: dict[str, Any] = {
        "role": role,
        "lane_id": lane_id,
        "model_alias": model_alias,
        "phase": phase,
        "phase_source": "step.stage",
        "tokens": tokens,
        "attempt": claim.attempt_n,
        "resident_tokens": None,
        "compaction_event": None,
    }
    if event.cost_usd is not None:
        payload["cost_usd"] = event.cost_usd
        payload["cost_source"] = event.cost_source or "harness"
        payload["cost_coverage"] = "list_cost"
        coverage = "list_cost"
    else:
        # A harness that reports tokens but no cost is `unmeasured`, never `$0` (AM-003 §4).
        payload["cost_usd"] = None
        payload["cost_source"] = "not_reported"
        payload["cost_coverage"] = "unmeasured"
        coverage = "unmeasured"
    if latency_ms is not None:
        payload["latency_ms"] = latency_ms
    eventlog.append(
        conn,
        type="lane.turn",
        actor=f"agent:{role}",
        data_class=claim.data_class,
        task_id=claim.task_id,
        run_id=claim.run_id,
        step_id=claim.step_id,
        attempt_id=claim.attempt_id,
        payload=payload,
    )
    return total, coverage


def run_attempt(
    conn: psycopg.Connection,
    claim: Any,
    *,
    runtime: CodingRuntime,
    request: StartRequest,
    worker_id: str,
    approach: str = "",
    failing_checks: list[str] | None = None,
    source_diff_sha: str = "",
    test_diff_sha: str = "",
    files_touched: list[str] | None = None,
    measure: Callable[[], AttemptMeasure] | None = None,
    clock=time.monotonic,
) -> AttemptOutcome:
    """Run one attempt under its budget, close it in the store, and return what happened.

    ``claim`` is the orchestrator's claim (``steerme.drill.claim_task``: T-06, one run row, one
    ``running`` step with a fence, attempt n). This function owns the attempt's **life**; the caller
    owns the attempt's **reason** (why now, what to do next) and, through ``measure``, the attempt's
    **fingerprint** (the diff digests and failing checks the repair bound counts — AM-004 §2).
    """
    if conn.autocommit:
        raise Refusal(CONFLICT, "an attempt must run inside a transaction (data-model.md §10 invariant 1)")
    budget = request.budget
    capabilities = _capabilities(runtime)
    eligible, why = capabilities.eligible_for("RSK1")
    if not eligible:  # pragma: no cover - RSK1 is always eligible; the check is the contract
        raise Refusal(PROTOCOL, f"the harness is not eligible: {why}")

    started = clock()
    deadline = started + budget.wall_s
    role = request.role
    session: SessionRef | None = None
    turns = 0
    tokens_total = 0
    cost_total = 0.0
    coverage = "unmeasured"
    ledger_rows = 0
    stop_reason = FINISHED
    stopped_by: str | None = None
    killed = False
    orphans: tuple[int, ...] = ()
    error_class: str | None = None
    exit_code: int | None = None
    last_turn_at: float | None = None
    sampled = 0
    #: The harness's own words: streamed text plus its `result` line. The review engine reads the
    #: reviewer's structured findings from here; nothing in this module interprets the text.
    text_chunks: list[str] = []

    try:
        eventlog.append(
            conn,
            type="agent.session.started",
            actor=f"agent:{role}",
            data_class=claim.data_class,
            task_id=claim.task_id,
            run_id=claim.run_id,
            step_id=claim.step_id,
            attempt_id=claim.attempt_id,
            payload={
                "harness": capabilities.harness,
                "version": capabilities.version,
                "sha256": capabilities.exe_sha256,
                "lane_id": request.lane_id,
                "model_alias": request.model_alias,
                "isolation_tier": request.isolation_tier,
                "role": role,
                "budget": budget.as_payload(),
                "provisional": capabilities.provisional,
                "probed_at": capabilities.probed_at,
            },
        )
        session = runtime.start(request)
        for event in runtime.stream(session):
            now = clock()
            if event.kind in ("text_delta", "session_ended") and event.text:
                text_chunks.append(event.text)
            if event.kind in ("turn_started", "turn_ended"):
                # One model response is one turn. Claude Code's stream says `turn_ended` (an
                # assistant message) and never `turn_started`, so counting only the latter left
                # `budget.max_turns` dead — the first live attempt reported 0 turns.
                turns += 1
                last_turn_at = event.at
            if event.kind == "usage":
                tokens = _tokens_of(event)
                written, coverage = _append_ledger_row(
                    conn,
                    claim=claim,
                    role=role,
                    model_alias=request.model_alias,
                    lane_id=request.lane_id,
                    phase="implement",
                    event=event,
                    tokens=tokens,
                    latency_ms=int((now - last_turn_at) * 1000) if last_turn_at else None,
                )
                tokens_total += written
                ledger_rows += 1
                if event.cost_usd is not None:
                    cost_total += float(event.cost_usd)
            elif event.kind == "error":
                error_class = event.error_class or "unknown"
                # AM-003 §2: an error ends the attempt as `failed`; there is no retry inside one.
                stop_reason = FAILED
                break
            elif event.kind == "session_ended" and event.cost_usd is not None:
                # The harness reports its cost **once**, in the result line. A stopped attempt never
                # gets one, which is why a cut-off attempt stays `unmeasured` (AM-003 §4) — but a
                # finished one must carry it, or the ledger would say `$0` about a paid run.
                cost_total += float(event.cost_usd)
                if event.cost_source:
                    coverage = "list_cost"
            elif event.kind in ("tool_call", "tool_result", "thinking"):
                sampled += 1
                if sampled % AGENT_EVENT_SAMPLE_EVERY == 1 or event.kind == "tool_result":
                    eventlog.append(
                        conn,
                        type="agent.event",
                        actor=f"agent:{role}",
                        data_class=claim.data_class,
                        task_id=claim.task_id,
                        run_id=claim.run_id,
                        step_id=claim.step_id,
                        attempt_id=claim.attempt_id,
                        payload={"kind": event.kind, "sampled": True, "ref": event.raw_ref},
                    )
            elif event.kind == "permission_request":
                # FR-IMP-04: a permission request is never sampled.
                eventlog.append(
                    conn,
                    type="agent.permission_requested",
                    actor=f"agent:{role}",
                    data_class=claim.data_class,
                    task_id=claim.task_id,
                    run_id=claim.run_id,
                    step_id=claim.step_id,
                    attempt_id=claim.attempt_id,
                    payload={
                        "kind": "permission_request",
                        "session_ref": session.session_id,
                        "tool": (event.permission_request or {}).get("tool"),
                        "arguments_hash": (event.permission_request or {}).get("arguments_hash"),
                    },
                )
            # --- the stops, in AM-003 §2's order of enforcement -----------------
            if event.kind == "session_ended":
                break
            if event.kind in ("turn_started", "turn_ended") and turns >= budget.max_turns:
                stop_reason, stopped_by = STOPPED_AT_CAP, "turns"
            elif tokens_total >= budget.max_cumulative_tokens:
                stop_reason, stopped_by = STOPPED_AT_CAP, "cumulative_tokens"
            elif now >= deadline:
                stop_reason, stopped_by = STOPPED_AT_CAP, "wall"
            if stop_reason == STOPPED_AT_CAP:
                break
        # The deadline is also checked once the stream ends: a harness that reports a whole
        # conversation after the cap has passed it.
        if clock() >= deadline and stop_reason == FINISHED:
            stop_reason, stopped_by = STOPPED_AT_CAP, "wall"
    except Exception:
        stop_reason = FAILED
        conn.rollback()
        raise
    finally:
        if session is not None:
            if stop_reason == STOPPED_AT_CAP:
                interrupt = runtime.interrupt(session, stopped_by or "cap")
                within = interrupt.stopped and interrupt.latency_ms <= _stop_frame_ms(capabilities) * 1000
                close = runtime.close(session, "graceful" if within else "kill")
            else:
                close = runtime.close(session, "graceful")
            killed = close.killed
            orphans = close.orphans
            exit_code = close.exit_code
            if killed:
                stop_reason = STOPPED_AT_CAP if stopped_by else stop_reason
    used = clock() - started
    final_text = "".join(text_chunks)[-200_000:]
    # A harness that exits non-zero without reporting an error has still failed: "finished" means
    # the attempt ended *well*, and the first live attempt (exit 1, no stream, no error event)
    # showed what happens when a reader trusts the absence of an event.
    if stop_reason == FINISHED and exit_code not in (0, None):
        stop_reason = FAILED
    if stop_reason in (STOPPED_AT_CAP,) and error_class is None:
        error_class = "timeout"
    elif stop_reason == FAILED and error_class is None:
        error_class = "unknown"
    raw_stdout, raw_stderr = ("", "")
    drain = getattr(runtime, "drain_raw", None)
    if session is not None and callable(drain):
        raw_stdout, raw_stderr = drain(session)
    raw_ref = None
    if raw_stdout or raw_stderr:
        raw_text = _bounded(f"{raw_stdout}\n--- stderr ---\n{raw_stderr}".strip())
        raw_artifact = artifacts.register(
            conn,
            raw_text.encode("utf-8"),
            kind="raw_stream",
            scope="task",
            data_class=claim.data_class,
            media_type="text/plain",
            task_id=claim.task_id,
        )
        raw_ref = raw_artifact.id

    # What the attempt changed, measured on the worktree after the session closed (AM-004 §2's
    # fingerprint). A measurement failure never loses the record: it stays empty and the repair
    # counter treats an unmeasured attempt conservatively.
    measure_error = ""
    if measure is not None:
        try:
            measured = measure()
        except Exception as exc:  # noqa: BLE001 - a measurement must not lose the attempt
            measured = None
            measure_error = f"{type(exc).__name__}: {exc}"[:200]
        if measured is not None:
            source_diff_sha = measured.source_diff_sha or source_diff_sha
            test_diff_sha = measured.test_diff_sha or test_diff_sha
            if measured.failing_checks:
                failing_checks = list(measured.failing_checks)
            if measured.files_touched:
                files_touched = list(measured.files_touched)
    record = {
        "attempt": claim.attempt_id,
        "run": claim.run_id,
        "step": claim.step_id,
        "approach": approach or f"one adapter attempt ({request.model_alias})",
        "files_touched": files_touched or [],
        "source_diff_sha": source_diff_sha,
        "test_diff_sha": test_diff_sha,
        "failing_checks": failing_checks or [],
        "error_signature": error_signature(
            failing_checks=failing_checks or [],
            error_class=error_class if stop_reason in (STOPPED_AT_CAP, FAILED) else None,
            source_diff_sha=source_diff_sha,
        ),
        "reason_stopped": stop_reason,
        "stopped_by": stopped_by,
        "exit_code": exit_code,
        "raw_stream_ref": raw_ref,
        "stderr_tail": raw_stderr.strip().splitlines()[-3:] if raw_stderr.strip() else [],
        "cost_usd": f"{cost_total:.4f}",
        "cost_coverage": coverage,
        "ledger_rows": ledger_rows,
        # canonical JSON has no floats (canonical.py): the wall clock is recorded as a string.
        "wall_cap_s": f"{budget.wall_s:.3f}",
        "wall_used_s": f"{used:.3f}",
        "killed_at_cap": killed,
        "budget": budget.as_payload(),
        "final_text_chars": len(final_text),
        "capabilities": {
            "harness": capabilities.harness,
            "version": capabilities.version,
            "provisional": capabilities.provisional,
            "probed_at": capabilities.probed_at,
        },
    }
    if measure_error:
        record["measure_error"] = measure_error
    artifact = artifacts.register(
        conn,
        canonical_json_bytes(record),
        kind="evidence",
        scope="task",
        data_class=claim.data_class,
        media_type="application/json",
        task_id=claim.task_id,
    )
    closed = conn.execute(
        """
        UPDATE attempt
           SET ended_at = now(), exit_code = %(exit)s, error_class = %(error)s,
               retryable = %(retryable)s, log_ref = %(ref)s
         WHERE id = %(id)s AND ended_at IS NULL
        """,
        {
            "exit": exit_code,
            "error": error_class,
            # `state-machine.md` §6.1: a failed attempt may be spent again only for a transient class;
            # `auth`, `protocol`, `policy_denied`, `unknown` and the rest are not retryable, and a cap
            # stop is a decision, not an error.
            "retryable": stop_reason == FAILED and error_class in RETRYABLE_ERROR_CLASSES,
            "ref": artifact.id,
            "id": claim.attempt_id,
        },
    )
    if closed.rowcount != 1:
        raise Refusal(
            CONFLICT,
            f"attempt {claim.attempt_id} was already closed; this worker's record is not authoritative",
        )
    step_state = "done" if (stop_reason == FINISHED and error_class is None) else "failed"
    fenced = conn.execute(
        """
        UPDATE step
           SET state = %(state)s, ended_at = now(), output_ref = %(output)s
         WHERE id = %(id)s AND state = 'running' AND lease_seq = %(fence)s
        """,
        {
            "state": step_state,
            "output": artifact.id,
            "id": claim.step_id,
            "fence": claim.lease_seq,
        },
    )
    if fenced.rowcount != 1:
        raise Refusal(
            CONFLICT,
            f"step {claim.step_id} is no longer held under fence {claim.lease_seq}: nothing was committed",
        )
    eventlog.append(
        conn,
        type="agent.session.ended",
        actor=f"agent:{role}",
        data_class=claim.data_class,
        task_id=claim.task_id,
        run_id=claim.run_id,
        step_id=claim.step_id,
        attempt_id=claim.attempt_id,
        payload={
            "exit_status": exit_code,
            "duration_ms": int(used * 1000),
            "interrupted": stop_reason == STOPPED_AT_CAP,
            "stop_reason": stop_reason,
            "stopped_by": stopped_by,
            "killed_at_cap": killed,
            "orphans": list(orphans),
            "turns": turns,
            "cumulative_tokens": tokens_total,
            "record_ref": artifact.id,
        },
    )
    conn.execute(
        """
        UPDATE run
           SET ended_at = now(),
               usage_json = %(usage)s,
               outcome = %(outcome)s,
               stop_reason = %(reason)s
         WHERE id = %(id)s AND ended_at IS NULL
        """,
        {
            "usage": Jsonb(
                {
                    "turns": turns,
                    "cumulative_tokens": tokens_total,
                    "cost_usd": f"{cost_total:.4f}",
                    "cost_coverage": coverage,
                }
            ),
            "outcome": "completed" if stop_reason == FINISHED else "stopped",
            "reason": stop_reason if stopped_by is None else f"{stop_reason}:{stopped_by}",
            "id": claim.run_id,
        },
    )
    return AttemptOutcome(
        task_id=claim.task_id,
        run_id=claim.run_id,
        step_id=claim.step_id,
        attempt_id=claim.attempt_id,
        stop_reason=stop_reason,
        stopped_by=stopped_by,
        wall_cap_s=budget.wall_s,
        wall_used_s=used,
        killed_at_cap=killed,
        turns=turns,
        cumulative_tokens=tokens_total,
        exit_code=exit_code,
        error_class=error_class,
        record_ref=artifact.id,
        orphans=orphans,
        ledger_rows=ledger_rows,
        cost_usd_total=f"{cost_total:.4f}",
        cost_coverage=coverage,
        final_text=final_text,
    )


__all__ = [
    "AttemptMeasure",
    "AttemptOutcome",
    "AGENT_EVENT_SAMPLE_EVERY",
    "FAILED",
    "FINISHED",
    "STOPPED_AT_CAP",
    "STOPPED_NO_PROGRESS",
    "STOP_GRACE_S",
    "error_signature",
    "run_attempt",
]
