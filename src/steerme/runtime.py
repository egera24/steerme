"""The harness contract — I-1 ``CodingRuntime/v1`` as code, plus the ``fake`` conformance adapter.

Normative sources: ``design/interfaces.md`` §2 (the contract, ``StartRequest``, ``Capabilities``,
``RuntimeEvent``, the error taxonomy), §2.2 (invariants: ``blocking_gate`` only from a probe, the
adapter never retries, the platform commits), ``design/state-machine.md`` §6.1 (the attempt budget),
``design/amendments/AM-003-attempt-boundary-token-stops-and-scope.md`` §2 (attempt-boundary context;
``max_turns``, ``max_resident_tokens``, ``max_cumulative_tokens``, ``no_progress_turns``; a missing
``max_cumulative_tokens`` **refuses the launch**), §3 (the attempt record), §4 (attribution:
``cost_coverage ∈ {metered, list_cost, unmeasured}`` — a non-reporting harness is never ``$0``).

What this module guarantees:

- **A launch with no ``max_cumulative_tokens`` cannot be built** (AC-E1-08): the budget validates at
  construction and a missing value is a ``protocol`` refusal, so no process is ever started.
- **The wall clock is mandatory** and measured in the runner (``attempt.py``), not by the adapter.
- **The adapter is not a retry layer** (D-066): one attempt is one ``start → stream → close``.
- **``kill_tree`` is the one process-tree kill**, and an orphan check proves the tree is gone
  (AC-E1-07). ``Capabilities.blocking_gate`` is only ever set from a probe, with ``probed_at``.

The ``fake`` adapter is part of the contract (``interfaces.md`` §2.3: "conformance test: ``fake``
adapter + fixture streams"): it starts real child processes so that interrupt, kill and the orphan
check are exercised against the operating system, not against a mock.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from .refusal import PLATFORM_ROOT_NOT_FOUND, PROTOCOL, Refusal

#: ``RuntimeEvent.kind`` — the closed set of ``interfaces.md`` §2.1.
EVENT_KINDS = frozenset(
    {
        "session_started",
        "turn_started",
        "text_delta",
        "thinking",
        "tool_call",
        "tool_result",
        "usage",
        "permission_request",
        "error",
        "turn_ended",
        "session_ended",
    }
)

#: ``RuntimeEvent.error_class`` — the shared taxonomy's set (``interfaces.md`` §1.2).
ERROR_CLASSES = frozenset(
    {
        "auth",
        "quota",
        "model",
        "tool",
        "sandbox_denied",
        "approval_unavailable",
        "process_died",
        "timeout",
        "cancelled",
        "protocol",
        "policy_denied",
        "conflict",
        "ambiguous_effect",
        "unknown",
    }
)

#: ``cost_coverage`` (AM-003 §4). ``unmeasured`` is a value, never ``$0``.
COST_COVERAGE = frozenset({"metered", "list_cost", "unmeasured"})

#: Which error classes a **new attempt** may be spent on (``state-machine.md`` §6.1).
#:
#: The design states both halves: "step attempt: 2 for model, 3 for tool/network/gate" carries the
#: retryable classes, and "non-retryable by construction: ``policy_denied``, ``protocol``, ``auth``,
#: 4xx validation, ``not_run`` gates, ``approval_unavailable``, ``ambiguous_effect``" names the rest.
#: ``unknown`` is deliberately **not** retryable: retrying an unclassified failure is a guess, and the
#: budget exists to stop guessing. A cap stop is not an error at all, so it is never retried.
RETRYABLE_ERROR_CLASSES = frozenset({"model", "quota", "tool", "process_died", "timeout"})
NON_RETRYABLE_ERROR_CLASSES = ERROR_CLASSES - RETRYABLE_ERROR_CLASSES

#: AM-003 §2's candidate defaults. A default here is a candidate, not a measurement.
DEFAULT_MAX_TURNS = 40
DEFAULT_NO_PROGRESS_TURNS = 10
#: The per-role resident budgets (AM-003 §2). ``None`` is allowed only for a harness that reports
#: no resident size, and then the cumulative cap and the no-progress stop are the controls.
ROLE_RESIDENT_TOKENS: dict[str, int] = {
    "implementer": 120_000,
    "reviewer": 32_000,
    "planner": 24_000,
    "summarizer": 8_000,
    "classifier": 4_000,
}


@dataclass(frozen=True)
class Budget:
    """``StartRequest.budget``, extended by AM-003 §2.

    ``wall_s`` is mandatory (D-066) and ``max_cumulative_tokens`` has **no default**: a missing value
    refuses the launch (fail-closed). ``max_turns`` and ``no_progress_turns`` carry AM-003's candidate
    defaults; ``max_resident_tokens`` may be ``None`` only when the harness reports no resident size.
    """

    wall_s: float
    max_cumulative_tokens: int | None
    max_turns: int = DEFAULT_MAX_TURNS
    max_resident_tokens: int | None = None
    no_progress_turns: int = DEFAULT_NO_PROGRESS_TURNS

    def __post_init__(self) -> None:
        if not isinstance(self.wall_s, (int, float)) or isinstance(self.wall_s, bool) or self.wall_s <= 0:
            raise Refusal(PROTOCOL, f"budget.wall_s must be a positive number, got {self.wall_s!r}")
        if self.max_cumulative_tokens is None:
            raise Refusal(
                PROTOCOL,
                "budget.max_cumulative_tokens is required and has no default; the launch is refused",
                detail=(
                    "AM-003 §2: set it from the lane probe or the E1 brief and record it per attempt; "
                    "a subscription attempt without a token stop can exhaust a week of quota"
                ),
            )
        if not isinstance(self.max_cumulative_tokens, int) or self.max_cumulative_tokens <= 0:
            raise Refusal(
                PROTOCOL,
                f"budget.max_cumulative_tokens must be a positive integer, got {self.max_cumulative_tokens!r}",
            )
        if not isinstance(self.max_turns, int) or self.max_turns <= 0:
            raise Refusal(PROTOCOL, f"budget.max_turns must be a positive integer, got {self.max_turns!r}")
        if self.max_resident_tokens is not None and (
            not isinstance(self.max_resident_tokens, int) or self.max_resident_tokens <= 0
        ):
            raise Refusal(
                PROTOCOL,
                f"budget.max_resident_tokens must be a positive integer or null, got {self.max_resident_tokens!r}",
            )
        if not isinstance(self.no_progress_turns, int) or self.no_progress_turns <= 0:
            raise Refusal(
                PROTOCOL, f"budget.no_progress_turns must be a positive integer, got {self.no_progress_turns!r}"
            )

    def as_payload(self) -> dict[str, Any]:
        return {
            # canonical JSON has no floats (canonical.py): a wall clock is recorded as a string.
            "max_turns": self.max_turns,
            "max_resident_tokens": self.max_resident_tokens,
            "wall_s": f"{float(self.wall_s):.3f}",
            "max_cumulative_tokens": self.max_cumulative_tokens,
            "no_progress_turns": self.no_progress_turns,
        }


@dataclass(frozen=True)
class Capabilities:
    """``Capabilities`` (``interfaces.md`` §2.1) — **provisional** until a probe measures a cell.

    ``provisional`` is not decoration: an unmeasured ``stop_latency_ms`` makes the harness
    ineligible for RSK2+ work (FR-IMP-05), and the E1 brief's AC-E1-10 asserts it.
    """

    harness: str
    version: str
    exe_sha256: str
    probed_at: str
    headless: bool
    event_stream: bool
    resume: bool
    approval_interrupt: bool
    blocking_gate: bool
    mcp: bool
    usage_reporting: bool
    worktree_flag: bool
    max_turn_limit: int | None = None
    stop_latency_ms: int | None = None
    sandbox_tiers: tuple[str, ...] = ()
    provisional: bool = True
    probe_source: str = ""

    def eligible_for(self, risk_tier: str) -> tuple[bool, str]:
        """Can this harness carry a task of this tier? (FR-IMP-05: unmeasured stop ⇒ no RSK2+.)"""
        if risk_tier in ("RSK3", "RSK4"):
            return False, f"{risk_tier} does not run in E1 (RQ-11; the reviewer mode is E2.1)"
        if risk_tier == "RSK2" and self.stop_latency_ms is None:
            return (
                False,
                "stop_latency_ms is unmeasured, so the harness is ineligible for RSK2+ (FR-IMP-05)",
            )
        return True, "eligible"


@dataclass(frozen=True)
class StartRequest:
    """``StartRequest`` (``interfaces.md`` §2.1) with AM-003 §2's budget."""

    workspace_path_ref: str
    branch: str
    base_commit: str
    instruction_ref: str
    role: str
    model_alias: str
    lane_id: str
    budget: Budget
    tools_manifest_hash: str = ""
    permission_mode: str = "deny"
    resume_from_ref: str | None = None
    env_keys: tuple[str, ...] = ()
    isolation_tier: str = "T0"


@dataclass(frozen=True)
class SessionRef:
    session_id: str
    pid: int
    started_at: float


@dataclass(frozen=True)
class RuntimeEvent:
    """One normalised event. ``usage`` is ``{input_uncached, cache_read, cache_write, output,
    reasoning_out}`` plus an optional ``cost_usd`` and ``cost_source`` the harness reported."""

    kind: str
    at: float = field(default_factory=time.time)
    session_ref: str = ""
    usage: dict[str, int] | None = None
    cost_usd: str | None = None
    cost_source: str | None = None
    error_class: str | None = None
    permission_request: dict[str, Any] | None = None
    text: str = ""
    raw_ref: str | None = None

    def __post_init__(self) -> None:
        if self.kind not in EVENT_KINDS:
            raise Refusal(PROTOCOL, f"RuntimeEvent.kind {self.kind!r} is not one of {sorted(EVENT_KINDS)}")
        if self.error_class is not None and self.error_class not in ERROR_CLASSES:
            raise Refusal(
                PROTOCOL, f"RuntimeEvent.error_class {self.error_class!r} is not in the taxonomy"
            )


@dataclass(frozen=True)
class InterruptResult:
    stopped: bool
    latency_ms: int
    method: str = "signal"


@dataclass(frozen=True)
class CloseResult:
    exit_code: int | None
    killed: bool
    orphans: tuple[int, ...] = ()


class CodingRuntime(Protocol):
    """I-1. The platform calls these six methods and nothing else."""

    def probe(self) -> Capabilities: ...

    def start(self, request: StartRequest) -> SessionRef: ...

    def send(self, ref: SessionRef, message: str) -> None: ...

    def stream(self, ref: SessionRef) -> Iterator[RuntimeEvent]: ...

    def interrupt(self, ref: SessionRef, reason: str) -> InterruptResult: ...

    def close(self, ref: SessionRef, mode: str) -> CloseResult: ...


# ---------------------------------------------------------------------------
# Process control: one tree kill, one liveness check
# ---------------------------------------------------------------------------


def kill_tree(pid: int, *, timeout: float = 10.0) -> tuple[int, ...]:
    """Kill a process **and its children**; return the pids still alive afterwards (the orphans).

    Windows has no POSIX process group here (the child is not created with ``CREATE_NEW_PROCESS_GROUP``
    for the fake, and a harness may spawn its own tools), so ``taskkill /F /T`` is the documented way
    to end a tree; elsewhere the process group is killed. The return value is checked, never assumed.
    """
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(pid)],
            capture_output=True,
            check=False,
            stdin=subprocess.DEVNULL,
        )
    else:  # pragma: no cover - the platform runs on Windows today
        import signal

        try:
            os.killpg(os.getpgid(pid), signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not pid_alive(pid):
            return ()
        time.sleep(0.05)
    return (pid,) if pid_alive(pid) else ()


def pid_alive(pid: int) -> bool:
    """Is this pid alive? Windows via ``tasklist`` (no dependency), elsewhere ``kill(0)``."""
    if os.name == "nt":
        completed = subprocess.run(
            ["tasklist", "/FI", f"PID eq {pid}", "/NH"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            stdin=subprocess.DEVNULL,
        )
        return str(pid) in completed.stdout
    try:  # pragma: no cover - the platform runs on Windows today
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


# ---------------------------------------------------------------------------
# The fake adapter: the conformance harness
# ---------------------------------------------------------------------------

#: A child that spawns a grandchild and then sleeps, so a tree kill has a tree to kill. The
#: grandchild's pid goes to a file the test can read, because an orphan that a test cannot see is
#: not an orphan that was checked.
_HANG_SCRIPT = """
import pathlib, subprocess, sys, time
marker = pathlib.Path(sys.argv[1])
grandchild = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
marker.write_text(f"{__import__('os').getpid()} {grandchild.pid}", encoding="utf-8")
time.sleep(120)
"""

_QUICK_SCRIPT = """
import sys, time
time.sleep(float(sys.argv[1]))
"""


@dataclass(frozen=True)
class FakeBehaviour:
    """How the fake harness behaves. Every field is a case the runner must handle."""

    #: Events the stream yields before it idles (the last one may be ``session_ended``).
    events: tuple[RuntimeEvent, ...] = ()
    #: Seconds between streamed events (the fake "thinks").
    interval_s: float = 0.0
    #: Does ``interrupt()`` stop it? ``False`` models a harness that ignores the signal.
    stops_on_interrupt: bool = True
    #: Seconds ``interrupt()`` takes to report (a measured latency, not a promise).
    interrupt_latency_s: float = 0.0
    #: Does the stream end on its own (a finished attempt) or idle until interrupted?
    finishes: bool = True
    #: Exit code the process reports when the stream ends.
    exit_code: int = 0
    #: A real process tree to spawn (``"hang"``), so the kill is exercised on the OS.
    process: str | None = None
    #: An error-class event the stream emits at the end (a failed attempt).
    error: str | None = None


class FakeRuntime:
    """The conformance adapter (``interfaces.md`` §2.3). Real processes, scripted events."""

    def __init__(self, behaviour: FakeBehaviour | None = None, *, marker_dir: Path | None = None) -> None:
        self.behaviour = behaviour or FakeBehaviour()
        self.marker_dir = marker_dir
        self._starts = 0
        self._sessions: dict[str, subprocess.Popen[bytes] | None] = {}
        self._interrupted: dict[str, bool] = {}
        self._closed: dict[str, CloseResult] = {}

    # -- probe -------------------------------------------------------------
    def probe(self) -> Capabilities:
        return Capabilities(
            harness="fake",
            version="1.0.0",
            exe_sha256="0" * 64,
            probed_at="2026-12-07T00:00:00Z",
            headless=True,
            event_stream=True,
            resume=True,
            approval_interrupt=True,
            blocking_gate=False,
            mcp=False,
            usage_reporting=True,
            worktree_flag=False,
            stop_latency_ms=50,
            provisional=True,
            probe_source="the fake adapter's own conformance record",
        )

    # -- lifecycle ---------------------------------------------------------
    def start(self, request: StartRequest) -> SessionRef:
        if self._closed:
            raise RuntimeError("the fake adapter is single-use per instance")
        self._starts += 1
        session_id = f"fake-{self._starts}"
        pid = 0
        if self.behaviour.process is not None:
            pid = self._spawn_process(session_id)
        else:
            self._sessions[session_id] = None
        self._sessions[session_id] = self._sessions.get(session_id)
        return SessionRef(session_id=session_id, pid=pid, started_at=time.time())

    def _spawn_process(self, session_id: str) -> int:
        assert self.marker_dir is not None, "a process behaviour needs a marker directory"
        self.marker_dir.mkdir(parents=True, exist_ok=True)
        marker = self.marker_dir / f"{session_id}.pids"
        script = _HANG_SCRIPT if self.behaviour.process == "hang" else _QUICK_SCRIPT
        argv = [sys.executable, "-c", script, str(marker)]
        if self.behaviour.process == "quick":
            argv = [sys.executable, "-c", _QUICK_SCRIPT, str(self.behaviour.interval_s)]
        process = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self._sessions[session_id] = process
        deadline = time.monotonic() + 5.0
        while not marker.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        return process.pid

    def send(self, ref: SessionRef, message: str) -> None:
        return None

    def stream(self, ref: SessionRef) -> Iterator[RuntimeEvent]:
        for event in self.behaviour.events:
            if self._interrupted.get(ref.session_id):
                return
            if self.behaviour.interval_s:
                time.sleep(self.behaviour.interval_s)
            yield event
        if self.behaviour.error:
            yield RuntimeEvent(kind="error", session_ref=ref.session_id, error_class=self.behaviour.error)
            return
        if not self.behaviour.finishes:
            # Idle: the runner's deadline (or an interrupt) ends this.
            while not self._interrupted.get(ref.session_id):
                time.sleep(0.02)
                yield RuntimeEvent(kind="turn_started", session_ref=ref.session_id)
        yield RuntimeEvent(kind="session_ended", session_ref=ref.session_id)

    def interrupt(self, ref: SessionRef, reason: str) -> InterruptResult:
        started = time.monotonic()
        if self.behaviour.interrupt_latency_s:
            time.sleep(self.behaviour.interrupt_latency_s)
        self._interrupted[ref.session_id] = True
        latency = int((time.monotonic() - started) * 1000)
        return InterruptResult(stopped=self.behaviour.stops_on_interrupt, latency_ms=latency)

    def close(self, ref: SessionRef, mode: str) -> CloseResult:
        process = self._sessions.pop(ref.session_id, None)
        killed = False
        orphans: tuple[int, ...] = ()
        if process is not None:
            if process.poll() is None:
                if mode == "kill":
                    orphans = kill_tree(process.pid)
                    killed = True
                else:
                    process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:  # pragma: no cover - kill_tree already ran
                orphans = kill_tree(process.pid)
                killed = True
        result = CloseResult(
            exit_code=process.returncode if process is not None else self.behaviour.exit_code,
            killed=killed,
            orphans=orphans,
        )
        self._closed[ref.session_id] = result
        return result


__all__ = [
    "Budget",
    "COST_COVERAGE",
    "Capabilities",
    "CodingRuntime",
    "CloseResult",
    "DEFAULT_MAX_TURNS",
    "DEFAULT_NO_PROGRESS_TURNS",
    "ERROR_CLASSES",
    "EVENT_KINDS",
    "FakeBehaviour",
    "FakeRuntime",
    "InterruptResult",
    "ROLE_RESIDENT_TOKENS",
    "RuntimeEvent",
    "SessionRef",
    "StartRequest",
    "kill_tree",
    "pid_alive",
]
