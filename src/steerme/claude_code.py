"""The Claude Code adapter — the one ``CodingRuntime`` of E1 (I-1, ``CodingRuntime/v1``).

Normative sources: ``design/interfaces.md`` §2 (contract, invariants, provisional cells),
``design/state-machine.md`` §6.1 / AM-003 §2 (budget, stops, process-tree kill), EXP-001 (Gate A true
with ``--settings``, ``resume`` true, stop 118 ms) and EXP-016 (Claude Code 2.1.328 retried a 500 eight
times in 90 s: **the platform adds no retry**, D-066).

What this module guarantees:

- **A probe measures, it does not promise.** ``probe()`` reads the installed version and hashes the
  executable, and takes the behaviour cells (``blocking_gate``, ``resume``, ``stop_latency_ms``) from
  **EXP-001**, marked ``provisional`` with the source named. A cell nobody measured stays ``None``, and
  ``Capabilities.eligible_for`` refuses RSK2+ without a measured ``stop_latency_ms`` (FR-IMP-05).
- **No secrets, no ambient environment.** The child gets the current environment minus the variables
  the platform forbids, plus nothing from ``env_keys`` beyond names the caller resolved. The settings
  file is written by the caller and passed with ``--settings``; without one, a launch is refused
  (Gate A depends on it).
- **One attempt, no retry** (D-066): ``start`` spawns once, ``stream`` normalises the
  ``--output-format stream-json`` lines, ``interrupt`` sends a console break, and ``close`` ends the
  **process tree** and reports the pids that survived (an orphan the platform must not claim).
- **The stream cannot hang the platform.** Lines are read on a thread and handed over a queue with an
  idle timeout, so a silent harness becomes an ``error`` event instead of a blocked worker.

The live run against the real harness is gated on a valid Claude Code sign-in (owner: renewed
2026-12-09); everything here is exercised without a model by the conformance adapter and by a scripted
``--output-format stream-json`` fixture in the tests.
"""

from __future__ import annotations

import hashlib
import json
import os
import queue
import shutil
import signal
import subprocess
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

from .refusal import PROTOCOL, Refusal
from .runtime import (
    Capabilities,
    CloseResult,
    InterruptResult,
    RuntimeEvent,
    SessionRef,
    StartRequest,
    kill_tree,
    pid_alive,
)

#: EXP-001's measured cells (`claude-code`, 2026-12-04). **Provisional**: they are the recorded
#: measurement, not a fresh probe; the first real attempt re-measures the stop latency.
EXP_001_CELLS: dict[str, Any] = {
    "harness": "claude-code",
    "blocking_gate": True,
    "resume": True,
    "headless": True,
    "event_stream": True,
    "approval_interrupt": True,
    "mcp": True,
    "usage_reporting": True,
    "worktree_flag": True,
    "stop_latency_ms": 118,
    "probe_source": "EXP-001 (2026-12-04): Gate A true with --settings, resume true, stop 118 ms",
}

#: The permission modes the platform may ask for, mapped to the CLI's own values. ``deny`` is the
#: platform's default: nothing is auto-approved, every tool asks, and the request is surfaced (never
#: sampled, FR-IMP-04). The settings file's allowlist is what grants the tool manifest.
#: Claude Code 2.1.328 has no ``default`` mode: the choices are ``acceptEdits``, ``auto``,
#: ``bypassPermissions``, ``manual``, ``dontAsk`` and ``plan``.
PERMISSION_MODES: dict[str, str] = {
    "deny": "manual",
    "plan": "plan",
    "accept_edits": "acceptEdits",
}

#: Environment variables a harness must never inherit (secrets, gateway keys, agent harness state).
FORBIDDEN_ENV_PREFIXES = ("STEERME_", "ANTHROPIC_API_KEY", "ROUTEME_", "DSH_", "OPENCODE_")

#: How long ``close`` waits for a graceful exit before killing the tree.
GRACEFUL_EXIT_S = 5.0


@dataclass(frozen=True)
class ClaudeSettings:
    """The ``--settings`` file a launch is placed under, as data (EXP-001's Gate A)."""

    allow_tools: tuple[str, ...] = ()
    deny_tools: tuple[str, ...] = ()
    hooks: dict[str, Any] = field(default_factory=dict)

    def as_payload(self) -> dict[str, Any]:
        permissions: dict[str, Any] = {}
        if self.allow_tools:
            permissions["allow"] = list(self.allow_tools)
        if self.deny_tools:
            permissions["deny"] = list(self.deny_tools)
        payload: dict[str, Any] = {"permissions": permissions}
        if self.hooks:
            payload["hooks"] = self.hooks
        return payload

    def write(self, path: Path) -> str:
        """Write the file and return its sha256 (the launch records it)."""
        path.parent.mkdir(parents=True, exist_ok=True)
        text = json.dumps(self.as_payload(), sort_keys=True, indent=2) + "\n"
        path.write_text(text, encoding="utf-8")
        return hashlib.sha256(text.encode("utf-8")).hexdigest()


def build_argv(
    *,
    request: StartRequest,
    settings_path: Path | None,
    session_id: str,
    executable: str = "claude",
    prompt: str = "",
) -> list[str]:
    """The launch line. No shell, no interpolation: an argv list, so a path cannot become a command.

    **The prompt goes before ``--add-dir``.** That flag takes multiple values, so a prompt placed
    after it is read as another directory — the CLI exits 1 with "Input must be provided either
    through stdin or as a prompt argument when using --print", which is exactly how the first live
    attempt failed (10 s, no tokens, no diagnosis until the launch line was READ).
    """
    if settings_path is None:
        raise Refusal(
            PROTOCOL,
            "a Claude Code launch needs a --settings file; the platform will not start it without one",
            detail="EXP-001's Gate A holds only with --settings (interfaces.md §2.3)",
        )
    mode = PERMISSION_MODES.get(request.permission_mode)
    if mode is None:
        raise Refusal(
            PROTOCOL,
            f"permission_mode {request.permission_mode!r} is not one of {sorted(PERMISSION_MODES)}",
        )
    if request.resume_from_ref:
        raise Refusal(
            PROTOCOL,
            "E1.2 does not resume a session (AM-003 §3: a repair is a new attempt, not resume_from_ref)",
            detail="resume_from_ref is only for a process crash inside the same attempt (D-066 §2)",
        )
    argv = [
        executable,
        "--print",
        "--output-format",
        "stream-json",
        "--verbose",
        "--settings",
        str(settings_path),
        "--permission-mode",
        mode,
        "--session-id",
        session_id,
        "--model",
        request.model_alias,
        # No `--max-turns`: Claude Code 2.1.328 has no such flag, so the **platform** stops at
        # `budget.max_turns` by counting the turn events (attempt.py). The budget is still the stop
        # (AM-003 §2: the platform owns the attempt boundary, not the harness's internals).
    ]
    if prompt:
        # Before `--add-dir`, which takes multiple values and would swallow it (see the docstring).
        argv.append(prompt)
    argv += ["--add-dir", request.workspace_path_ref]
    return argv


def build_env(*, base_env: dict[str, str] | None = None, extra: dict[str, str] | None = None) -> dict[str, str]:
    """The child's environment: the caller's, minus the variables a harness must not inherit."""
    env = dict(os.environ if base_env is None else base_env)
    for name in list(env):
        if name.startswith(FORBIDDEN_ENV_PREFIXES):
            env.pop(name, None)
    for name, value in (extra or {}).items():
        env[name] = value
    return env


def _usage_of(message: dict[str, Any]) -> dict[str, int] | None:
    usage = message.get("usage")
    if not isinstance(usage, dict):
        return None
    return {
        "input_uncached": int(usage.get("input_tokens") or 0),
        "cache_read": int(usage.get("cache_read_input_tokens") or 0),
        "cache_write": int(usage.get("cache_creation_input_tokens") or 0),
        "output": int(usage.get("output_tokens") or 0),
        "reasoning_out": 0,
    }


def parse_stream_line(line: str, *, session_id: str = "") -> list[RuntimeEvent]:
    """Normalise one ``--output-format stream-json`` line into zero or more ``RuntimeEvent``s.

    The CLI's shapes this build understands: ``system`` (init), ``assistant`` (a model response, with
    ``message.usage`` and ``tool_use`` blocks), ``user`` (tool results), ``result`` (the session's
    summary, carrying ``total_cost_usd``). An unknown line is **not** dropped silently: it becomes a
    ``text_delta`` so the raw stream still reaches the artifact.
    """
    text = line.strip()
    if not text:
        return []
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return [RuntimeEvent(kind="text_delta", session_ref=session_id, text=text)]
    if not isinstance(payload, dict):
        return [RuntimeEvent(kind="text_delta", session_ref=session_id, text=text)]
    kind = payload.get("type")
    if kind == "system":
        return [RuntimeEvent(kind="session_started", session_ref=session_id)]
    if kind == "assistant":
        message = payload.get("message") or {}
        events: list[RuntimeEvent] = []
        usage = _usage_of(message) if isinstance(message, dict) else None
        if usage is not None:
            events.append(RuntimeEvent(kind="usage", session_ref=session_id, usage=usage))
        for block in (message.get("content") or []) if isinstance(message, dict) else []:
            if isinstance(block, dict) and block.get("type") == "tool_use":
                events.append(
                    RuntimeEvent(
                        kind="tool_call",
                        session_ref=session_id,
                        text=str(block.get("name") or ""),
                    )
                )
        events.append(RuntimeEvent(kind="turn_ended", session_ref=session_id, usage=usage))
        return events
    if kind == "user":
        return [RuntimeEvent(kind="tool_result", session_ref=session_id)]
    if kind == "result":
        cost = payload.get("total_cost_usd")
        event = RuntimeEvent(
            kind="session_ended",
            session_ref=session_id,
            usage=None,
            # The CLI's `result` line carries the session's **final message**; E1.6's review reads
            # the reviewer's structured findings from it, so it travels as the event's text rather
            # than being dropped.
            text=str(payload.get("result") or ""),
            cost_usd=f"{float(cost):.6f}" if isinstance(cost, (int, float)) else None,
            cost_source="claude-code:total_cost_usd" if isinstance(cost, (int, float)) else None,
        )
        if payload.get("is_error"):
            detail = " ".join(
                str(payload.get(key) or "")
                for key in ("subtype", "result", "error", "message")
            )
            error = RuntimeEvent(
                kind="error",
                session_ref=session_id,
                error_class=classify_error(detail),
                text=detail.strip()[:500],
            )
            return [error, event]
        return [event]
    if kind in ("error", "stream_error"):
        detail = " ".join(
            str(payload.get(key) or "") for key in ("error", "message", "subtype", "result")
        )
        return [
            RuntimeEvent(
                kind="error",
                session_ref=session_id,
                error_class=classify_error(detail),
                text=detail.strip()[:500],
            )
        ]
    return [RuntimeEvent(kind="text_delta", session_ref=session_id, text=text)]


def classify_error(text: str) -> str:
    """Map the harness's own error text to the shared taxonomy (``interfaces.md`` §1.2).

    The harness reports HTTP and provider failures as prose, so the **platform** does the mapping and
    records one ``error_class``: a 429 is ``quota``, a 401/403 is ``auth``, a 404 is ``model`` (the
    model or endpoint is not there), a 400/422 is ``protocol``, a 5xx is ``model``, and anything else
    stays ``unknown`` — which is **not** retryable, because retrying an unclassified failure is a
    guess (``state-machine.md`` §6.1). Claude Code retries some of these internally (EXP-016: 8
    retries of a 500 in 90 s); the platform neither relies on that nor adds a second retry on top —
    it classifies what it received and its own retry layer (E1.4) decides.
    """
    lowered = (text or "").lower()
    if not lowered:
        return "unknown"
    if "429" in lowered or "rate limit" in lowered or "too many requests" in lowered or "quota" in lowered:
        return "quota"
    if (
        "401" in lowered
        or "403" in lowered
        or "unauthor" in lowered
        or "invalid api key" in lowered
        or "authentication" in lowered
        or "logged out" in lowered
        or "login" in lowered
    ):
        return "auth"
    if "404" in lowered or "not found" in lowered:
        return "model"
    if any(code in lowered for code in ("500", "502", "503", "504", "529")):
        return "model"
    if any(code in lowered for code in ("400", "422")) or "invalid request" in lowered:
        return "protocol"
    if "timeout" in lowered or "timed out" in lowered:
        return "timeout"
    if "overloaded" in lowered or "capacity" in lowered:
        return "model"
    if "context" in lowered and ("length" in lowered or "window" in lowered or "too long" in lowered):
        return "model"
    return "unknown"


@dataclass
class _Live:
    process: subprocess.Popen[str]
    session_id: str
    lines: "queue.Queue[str | None]"
    reader: threading.Thread | None = None
    idle_timeout_s: float = 900.0
    #: The stream exactly as the harness printed it, and its stderr. The design puts the raw
    #: harness stream in an artifact (``events.md`` §3, ``data-model.md`` §6) and an unread stderr
    #: is why the first live attempt failed with no diagnosis at all.
    raw_lines: list[str] = field(default_factory=list)
    stderr_lines: list[str] = field(default_factory=list)


class ClaudeCodeRuntime:
    """The adapter. ``start → stream → close``, once (no internal retry)."""

    def __init__(
        self,
        *,
        settings_path: Path | None,
        executable: str = "claude",
        prefix_argv: tuple[str, ...] = (),
        extra_argv: tuple[str, ...] = (),
        env: dict[str, str] | None = None,
        idle_timeout_s: float = 900.0,
        prompt: str = "",
    ) -> None:
        self.settings_path = settings_path
        self.executable = executable
        #: Placed directly after the executable — a wrapper (or a scripted conformance binary) that
        #: takes the harness flags as its own arguments.
        self.prefix_argv = prefix_argv
        self.extra_argv = extra_argv
        self._env = env
        self.idle_timeout_s = idle_timeout_s
        self.prompt = prompt
        self._sessions: dict[str, _Live] = {}
        self._finished: dict[str, _Live] = {}

    def drain_raw(self, ref: SessionRef) -> tuple[str, str]:
        """The raw stdout and stderr the harness produced, after the session has closed.

        The design puts a raw harness stream in an artifact (``events.md`` §3, ``data-model.md`` §6),
        and the first live attempt proved the other half: **an unread stderr is an undiagnosable
        failure**. Both are returned as text; the runner bounds and registers them.
        """
        live = self._sessions.get(ref.session_id) or self._finished.get(ref.session_id)
        if live is None:
            return ("", "")
        for thread in (live.reader,):
            if thread is not None:
                thread.join(timeout=5)
        return ("".join(live.raw_lines), "".join(live.stderr_lines))

    # -- probe -------------------------------------------------------------
    def probe(self) -> Capabilities:
        resolved = shutil.which(self.executable)
        if resolved is None:
            raise Refusal(
                PROTOCOL,
                f"the harness executable {self.executable!r} is not on PATH",
                detail="install Claude Code, or point the adapter at its executable",
            )
        version = self._version(resolved)
        digest = hashlib.sha256(Path(resolved).read_bytes()).hexdigest()
        return Capabilities(
            harness=EXP_001_CELLS["harness"],
            version=version,
            exe_sha256=digest,
            probed_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            headless=EXP_001_CELLS["headless"],
            event_stream=EXP_001_CELLS["event_stream"],
            resume=EXP_001_CELLS["resume"],
            approval_interrupt=EXP_001_CELLS["approval_interrupt"],
            blocking_gate=EXP_001_CELLS["blocking_gate"],
            mcp=EXP_001_CELLS["mcp"],
            usage_reporting=EXP_001_CELLS["usage_reporting"],
            worktree_flag=EXP_001_CELLS["worktree_flag"],
            stop_latency_ms=EXP_001_CELLS["stop_latency_ms"],
            provisional=True,
            probe_source=EXP_001_CELLS["probe_source"],
        )

    def _version(self, resolved: str) -> str:
        completed = subprocess.run(
            [resolved, "--version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            stdin=subprocess.DEVNULL,
        )
        if completed.returncode != 0:
            raise Refusal(PROTOCOL, f"the harness did not answer --version: {completed.stderr.strip()[:200]}")
        return completed.stdout.strip().splitlines()[0] if completed.stdout.strip() else "unknown"

    # -- lifecycle ---------------------------------------------------------
    def start(self, request: StartRequest) -> SessionRef:
        # `--session-id` takes a UUID; one per attempt, so two attempts never collide.
        session_id = str(uuid.uuid4())
        argv = build_argv(
            request=request, settings_path=self.settings_path, session_id=session_id,
            executable=self.executable, prompt=self.prompt,
        )
        argv = [argv[0], *self.prefix_argv, *argv[1:], *self.extra_argv]
        process = subprocess.Popen(
            argv,
            cwd=request.workspace_path_ref,
            env=build_env(base_env=self._env),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            # A new process group is what makes CTRL_BREAK_EVENT reach the harness's own tree.
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0,
        )
        lines: "queue.Queue[str | None]" = queue.Queue()
        live = _Live(process=process, session_id=session_id, lines=lines, idle_timeout_s=self.idle_timeout_s)

        def _pump() -> None:
            assert process.stdout is not None
            for line in process.stdout:
                live.raw_lines.append(line)
                lines.put(line)
            lines.put(None)

        def _pump_err() -> None:
            assert process.stderr is not None
            for line in process.stderr:
                live.stderr_lines.append(line)

        live.reader = threading.Thread(target=_pump, name=f"harness-{session_id}", daemon=True)
        live.reader.start()
        threading.Thread(target=_pump_err, name=f"harness-stderr-{session_id}", daemon=True).start()
        self._sessions[session_id] = live
        return SessionRef(session_id=session_id, pid=process.pid, started_at=time.time())

    def send(self, ref: SessionRef, message: str) -> None:
        """A ``--print`` session is one-shot: steering inside an attempt is not offered (FR-IMP-01)."""
        raise Refusal(
            PROTOCOL,
            "this adapter runs one non-interactive session: send() is not available in E1.2",
            detail="steering is a new attempt (AM-003 §3), never a message into a running one",
        )

    def stream(self, ref: SessionRef) -> Iterator[RuntimeEvent]:
        live = self._sessions.get(ref.session_id)
        if live is None:
            raise Refusal(PROTOCOL, f"unknown session {ref.session_id}")
        while True:
            try:
                line = live.lines.get(timeout=live.idle_timeout_s)
            except queue.Empty:
                yield RuntimeEvent(
                    kind="error", session_ref=ref.session_id, error_class="timeout",
                    text=f"no output for {live.idle_timeout_s:.0f}s",
                )
                return
            if line is None:
                return
            for event in parse_stream_line(line, session_id=ref.session_id):
                yield event

    def interrupt(self, ref: SessionRef, reason: str) -> InterruptResult:
        live = self._sessions.get(ref.session_id)
        if live is None:
            return InterruptResult(stopped=True, latency_ms=0, method="none")
        started = time.monotonic()
        method = "signal"
        if os.name == "nt":
            try:
                live.process.send_signal(signal.CTRL_BREAK_EVENT)
            except (ValueError, OSError):  # pragma: no cover - without a new process group
                method = "terminate"
                live.process.terminate()
        else:  # pragma: no cover - the platform runs on Windows today
            live.process.terminate()
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if live.process.poll() is not None:
                break
            time.sleep(0.02)
        latency = int((time.monotonic() - started) * 1000)
        return InterruptResult(stopped=live.process.poll() is not None, latency_ms=latency, method=method)

    def close(self, ref: SessionRef, mode: str) -> CloseResult:
        live = self._sessions.pop(ref.session_id, None)
        if live is None:
            return CloseResult(exit_code=None, killed=False)
        self._finished[ref.session_id] = live
        process = live.process
        killed = False
        if mode == "graceful":
            # **Wait for the harness to finish on its own first.** The stream ends when the process
            # closes its stdout, not when it exits; terminating at that instant turns a successful
            # session into exit 1 (the second live attempt was recorded as failed that way).
            try:
                process.wait(timeout=GRACEFUL_EXIT_S)
            except subprocess.TimeoutExpired:
                pass
        if process.poll() is None:
            if mode == "graceful":
                process.terminate()
                try:
                    process.wait(timeout=GRACEFUL_EXIT_S)
                except subprocess.TimeoutExpired:
                    killed = True
            if process.poll() is None or mode == "kill":
                kill_tree(process.pid)
                killed = True
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:  # pragma: no cover - kill_tree already ran
                    pass
        orphans = (process.pid,) if pid_alive(process.pid) else ()
        return CloseResult(exit_code=process.returncode, killed=killed, orphans=orphans)


__all__ = [
    "ClaudeCodeRuntime",
    "ClaudeSettings",
    "EXP_001_CELLS",
    "FORBIDDEN_ENV_PREFIXES",
    "GRACEFUL_EXIT_S",
    "PERMISSION_MODES",
    "build_argv",
    "build_env",
    "classify_error",
    "parse_stream_line",
]
