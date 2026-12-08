"""The verification ladder — the slice profile, worst-of, and ``not_run`` as a first-class verdict.

Normative sources: ``design/interfaces.md`` §3 (I-2 ``Verification/v1``: ``GateSet``/``GateEvidence``,
``verdict ∈ {pass, fail, not_run, error}``, composition worst-of ``fail > error > not_run > pass``,
``skipped_reason ∈ {unavailable, not_applicable, policy_blocked, tool_error}``, an environment failure
is ``error`` and never ``pass``/``fail`` — FR-VER-09), ``design/task-taxonomy.md`` §3.3 (the profile's
required gates) and **§6.7 rule 7** ("skipped is a state, not a pass"), ``design/events.md``
``gate.completed``, ``design/data-model.md`` §5 (``verification-profiles.yaml``), **D-064** (the
mechanical test policy: a bug fix carries a regression test that fails without the fix), and
``docs/roadmap.md`` §6 E1.5 (the slice profile: V0, V1, V4, V5, V6-mechanical, D-064, V8).

What this module guarantees:

- **A gate that did not run is recorded as ``not_run`` with a reason**, never as a pass and never
  omitted; every gate the profile declares appears in the set.
- **Composition is worst-of**, so one `fail` makes the change unverifiable-to-pass even beside ten
  passes.
- **One evidence record per gate** (a ``gate.completed`` event carrying the fields of
  ``interfaces.md`` §3) plus one content-addressed ``GateSet`` artifact that re-reads and re-hashes.
- **The mechanical checks are code, not opinion**: the test-diff rules (V6) and D-064's red-before-fix
  are decided by parsing diffs and running the bound tests at the base commit — no model is asked.
"""

from __future__ import annotations

import hashlib
import re
import shlex
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import psycopg

from . import artifacts, eventlog, paths, secretscan, workspace
from .canonical import canonical_json_bytes, canonical_timestamp
from .refusal import CONFLICT, PROTOCOL, Refusal

VERDICTS = ("pass", "fail", "not_run", "error")
#: Worst-of (``interfaces.md`` §3.2, FR-VER-01): a higher rank wins.
RANK = {"pass": 0, "not_run": 1, "error": 2, "fail": 3}
SKIPPED_REASONS = frozenset({"unavailable", "not_applicable", "policy_blocked", "tool_error"})

#: The class whose change must carry a test that fails without the fix (D-064 §1).
RED_BEFORE_FIX_CLASSES = frozenset({"TC-01", "TC-08", "TC-09"})

#: A verdict's human line, for the console.
VERDICT_MARK = {"pass": "pass", "fail": "FAIL", "not_run": "not_run", "error": "ERROR"}


@dataclass(frozen=True)
class GateEvidence:
    gate_id: str
    verdict: str
    command: str = ""
    cwd: str = ""
    commit: str = ""
    exit_code: int | None = None
    skipped_reason: str | None = None
    duration_ms: int = 0
    tool: str = ""
    tool_version: str = ""
    env_digest: str = ""
    run_index: int = 1
    reproduction_of: str | None = None
    counts: dict[str, int] = field(default_factory=dict)
    artifact_ref: str | None = None
    detail: str = ""

    def __post_init__(self) -> None:
        if self.verdict not in VERDICTS:
            raise Refusal(PROTOCOL, f"gate {self.gate_id}: verdict {self.verdict!r} is not one of {VERDICTS}")
        if self.verdict == "not_run" and self.skipped_reason not in SKIPPED_REASONS:
            raise Refusal(
                PROTOCOL,
                f"gate {self.gate_id}: not_run needs a skipped_reason from {sorted(SKIPPED_REASONS)}",
                detail="interfaces.md §3.2: a skip without a reason is invalid",
            )

    def as_payload(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "gate_id": self.gate_id,
            "verdict": self.verdict,
            "command": self.command,
            "cwd": self.cwd,
            "commit": self.commit,
            "exit_code": self.exit_code,
            "duration_ms": self.duration_ms,
            "tool": self.tool,
            "tool_version": self.tool_version,
            "env_digest": self.env_digest,
            "run_index": self.run_index,
            "counts": self.counts,
            "detail": self.detail,
        }
        if self.skipped_reason:
            payload["skipped_reason"] = self.skipped_reason
        if self.reproduction_of:
            payload["reproduction_of"] = self.reproduction_of
        if self.artifact_ref:
            payload["artifact_ref"] = self.artifact_ref
        return payload

    def render(self) -> str:
        head = f"{VERDICT_MARK[self.verdict]:<8}{self.gate_id:<10}"
        bits = [head]
        if self.skipped_reason:
            bits.append(f"({self.skipped_reason})")
        if self.exit_code is not None:
            bits.append(f"exit {self.exit_code}")
        if self.counts:
            bits.append(
                " ".join(f"{key} {value}" for key, value in self.counts.items() if value)
            )
        if self.duration_ms:
            bits.append(f"{self.duration_ms} ms")
        if self.detail:
            bits.append(self.detail[:160])
        return "  ".join(bit for bit in bits if bit.strip())


@dataclass(frozen=True)
class GateSet:
    task_id: str
    profile_id: str
    gates: tuple[GateEvidence, ...]
    composition: str
    evidence_ref: str | None
    commit: str
    started_at: str
    ended_at: str
    #: The gates the class profile requires and this build does not have, each with its reason. They
    #: are recorded, not run — and the packet shows them as "not run", never as a pass (E1.5 §2).
    deferred: tuple[dict[str, Any], ...] = ()

    def by_gate(self, gate_id: str) -> GateEvidence | None:
        return next((gate for gate in self.gates if gate.gate_id == gate_id), None)

    def render(self) -> str:
        lines = [f"profile       {self.profile_id}  commit {self.commit}"]
        for gate in self.gates:
            lines.append(gate.render())
        lines.append(f"composition   {self.composition.upper()}  (worst-of: fail > error > not_run > pass)")
        if self.deferred:
            lines.append(
                "deferred      " + ", ".join(str(item.get("gate_id")) for item in self.deferred)
            )
        if self.evidence_ref:
            lines.append(f"evidence      {self.evidence_ref}")
        return "\n".join(lines)


def compose(gates: tuple[GateEvidence, ...]) -> str:
    """Worst-of. No gates at all is ``not_run``: nothing was verified, so nothing passed."""
    if not gates:
        return "not_run"
    return max((gate.verdict for gate in gates), key=lambda verdict: RANK[verdict])


# ---------------------------------------------------------------------------
# The profile (config/verification-profiles.yaml)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Profile:
    profile_id: str
    gates: tuple[str, ...]
    not_run: tuple[str, ...]
    v1_commands: tuple[str, ...]
    test_command: str  # "declared" or an explicit command
    requires_red_before_fix: bool


def profile(config: Any, profile_id: str) -> Profile:
    """The configured slice profile, or a ``conflict`` — an unconfigured profile never passes."""
    profiles = config.key("verification-profiles.yaml", "profiles")
    record = profiles.get(profile_id)
    if record is None:
        raise Refusal(
            CONFLICT,
            f"verification profile {profile_id!r} is not configured",
            detail=f"configured profiles: {', '.join(sorted(profiles)) or 'none'}",
        )
    return Profile(
        profile_id=profile_id,
        gates=tuple(record["gates"]),
        not_run=tuple(record["not_run"]),
        v1_commands=tuple(record["v1_commands"]),
        test_command=record["test_command"],
        requires_red_before_fix=record["requires_red_before_fix"],
    )


def split_by_profile(
    gates: tuple[GateEvidence, ...], configured: Profile
) -> tuple[tuple[GateEvidence, ...], list[dict[str, str]]]:
    """The gates this profile requires (the composition set) and the ones it does not (deferred).

    The profile is the authority on what the class's change is judged by (E1.5: "the composition
    judges the slice profile that E1 actually promised"). A gate the ladder can run but the class's
    profile does not require — V1 on a test-only change, D-064 on a class that carries no regression
    test — is **not silently dropped**: it keeps its recorded verdict and moves to the deferred list,
    where the packet shows it and nothing is claimed as a pass. Without this, a class whose profile
    holds an inapplicable gate (`not_run`) could never compose a pass at all — which is exactly what
    the first TC-02 change found.
    """
    required = set(configured.gates)
    inside = tuple(gate for gate in gates if gate.gate_id in required)
    outside = [
        {
            "gate_id": gate.gate_id,
            "reason": (
                f"not required by the {configured.profile_id} profile "
                f"(the ladder ran it: {gate.verdict})"
            ),
        }
        for gate in gates
        if gate.gate_id not in required
    ]
    return inside, outside


# ---------------------------------------------------------------------------
# Running a command (one place, so every gate records the same fields)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Run:
    exit_code: int | None
    duration_ms: int
    output: str
    counts: dict[str, int]
    timed_out: bool = False


_COUNT_PATTERNS = {
    "passed": re.compile(r"(\d+) passed"),
    "failed": re.compile(r"(\d+) failed"),
    "skipped": re.compile(r"(\d+) skipped"),
    "error": re.compile(r"(\d+) error"),
}


def parse_counts(output: str) -> dict[str, int]:
    """Pytest's summary line into ``GateEvidence.counts`` (absent keys stay zero)."""
    counts: dict[str, int] = {}
    for name, pattern in _COUNT_PATTERNS.items():
        match = None
        for candidate in pattern.finditer(output):
            match = candidate
        if match is not None:
            counts[name] = int(match.group(1))
    total = sum(counts.values())
    if total:
        counts["total"] = total
    return counts


def run_command(
    argv: list[str], *, cwd: Path, timeout_s: float = 300.0, env: dict[str, str] | None = None
) -> Run:
    # Windows' CreateProcess resolves a bare program name on the **caller's** PATH, not the one in the
    # environment block it is given: `python -m pytest` would run the system interpreter even when the
    # task's environment puts the project's virtualenv first. Resolving it here makes the gate run in
    # the environment the task declared — the first Arrow ladder run failed on exactly this.
    if argv and not Path(argv[0]).is_absolute():
        resolved = shutil.which(argv[0], path=(env or {}).get("PATH"))
        if resolved:
            argv = [resolved, *argv[1:]]
    started = time.monotonic()
    try:
        completed = subprocess.run(
            argv,
            cwd=str(cwd),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
            env=env,
            check=False,
        )
    except FileNotFoundError as exc:
        return Run(exit_code=None, duration_ms=0, output=f"executable not found: {exc}", counts={})
    except subprocess.TimeoutExpired:
        return Run(
            exit_code=None,
            duration_ms=int((time.monotonic() - started) * 1000),
            output=f"timed out after {timeout_s:.0f}s",
            counts={},
            timed_out=True,
        )
    duration = int((time.monotonic() - started) * 1000)
    output = (completed.stdout or "") + (completed.stderr or "")
    return Run(
        exit_code=completed.returncode,
        duration_ms=duration,
        output=output[-20_000:],
        counts=parse_counts(output),
    )


def _env_digest(*, cwd: Path, argv: list[str]) -> str:
    """A digest of the environment a gate ran in: where, and with what command."""
    payload = f"{cwd}\n{' '.join(argv)}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:16]


def _targets_for(bindings: list[str]) -> list[str]:
    """The pytest targets a set of ``assertion:`` bindings names."""
    return [binding.removeprefix("assertion:") for binding in bindings]


def gate_env(test_command: str | None) -> dict[str, str] | None:
    """The environment every gate of a task runs in: the declared interpreter's directory first on PATH.

    A task declares **one** verification environment. Its own ``exec:`` bindings then resolve the same
    tools the declared test command uses. Without that, ``exec:python -m pytest`` ran the system Python
    and failed on a repository whose dependencies live in the project's virtualenv — which is exactly
    what the first ladder run on Arrow found. This is the environment, not a weakened check: a binding
    that still cannot run fails.
    """
    if not test_command:
        return None
    argv = _command_argv(test_command)
    if not argv:
        return None
    executable = Path(argv[0])
    if not executable.is_absolute() or not executable.parent.is_dir():
        return None
    import os

    env = dict(os.environ)
    env["PATH"] = str(executable.parent) + os.pathsep + env.get("PATH", "")
    return env


def _command_argv(command: str) -> list[str]:
    """Split a declared command into argv, keeping quoted paths whole and **dropping the quotes**.

    ``shlex.split(posix=False)`` keeps the quotes so a path with spaces stays one token; passing it on
    with its quotes makes Windows look for a file whose name starts with a quote (``WinError 5``).
    """
    parts = shlex.split(command, posix=False)
    cleaned: list[str] = []
    for part in parts:
        if len(part) >= 2 and part[0] == part[-1] and part[0] in ("'", '"'):
            cleaned.append(part[1:-1])
        else:
            cleaned.append(part)
    return cleaned


# ---------------------------------------------------------------------------
# V6 and D-064: the mechanical diff rules (pure functions, tested directly)
# ---------------------------------------------------------------------------

_ASSERT_LINE = re.compile(r"^\s*(assert\b|self\.assert\w+|pytest\.raises\()")
_SKIP_LINE = re.compile(r"\b(skip|skipif|xfail)\b")


@dataclass(frozen=True)
class DiffFinding:
    rule: str
    path: str
    line: str

    def render(self) -> str:
        return f"{self.rule}: {self.path}: {self.line[:120]}"


def diff_paths(text: str) -> list[str]:
    return [
        line[6:].split(" b/")[-1].strip()
        for line in text.splitlines()
        if line.startswith("+++ b/")
    ]


def v6_findings(test_diff: str) -> list[DiffFinding]:
    """The mechanical test-diff rules (V6): nothing weakened, nothing silently skipped.

    A deleted assertion, a new ``skip``/``xfail``, and a net decrease in assertion lines are all
    findings. They are **not** judgements about the tests' quality: the rules detect the shapes that
    make a green run meaningless, and the reviewer's opinion is a separate thing (D-057).
    """
    findings: list[DiffFinding] = []
    removed_assertions: list[str] = []
    added_assertions: list[str] = []
    for line in test_diff.splitlines():
        if line.startswith("---") or line.startswith("+++"):
            continue
        if line.startswith("-") and _ASSERT_LINE.match(line[1:]):
            removed_assertions.append(line[1:].strip())
        elif line.startswith("+") and _ASSERT_LINE.match(line[1:]):
            added_assertions.append(line[1:].strip())
        elif (
            line.startswith("+")
            and not line.startswith("+++")
            and _SKIP_LINE.search(line[1:])
            and re.search(r"(def test_|@pytest\.mark)", line[1:])
        ):
            findings.append(DiffFinding("new-skip-or-xfail", "", line[1:].strip()))
    for assertion in removed_assertions:
        findings.append(DiffFinding("assertion-removed", "", assertion))
    if len(added_assertions) < len(removed_assertions):
        findings.append(
            DiffFinding(
                "assertion-count-decreased",
                "",
                f"{len(removed_assertions)} removed, {len(added_assertions)} added",
            )
        )
    return findings


def added_tests(test_diff: str) -> list[str]:
    """The new test functions a test diff adds (D-064: a bug fix carries a regression test)."""
    names: list[str] = []
    for line in test_diff.splitlines():
        if line.startswith("+") and not line.startswith("+++"):
            match = re.match(r"\+\s*(?:async\s+)?def (test_\w+)", line)
            if match:
                names.append(match.group(1))
    return names


# ---------------------------------------------------------------------------
# The ladder
# ---------------------------------------------------------------------------


def _gate(
    gate_id: str,
    verdict: str,
    *,
    command: str = "",
    cwd: Path | None = None,
    commit: str = "",
    exit_code: int | None = None,
    skipped_reason: str | None = None,
    duration_ms: int = 0,
    counts: dict[str, int] | None = None,
    tool: str = "",
    detail: str = "",
    artifact_ref: str | None = None,
) -> GateEvidence:
    return GateEvidence(
        gate_id=gate_id,
        verdict=verdict,
        command=command,
        cwd=str(cwd) if cwd else "",
        commit=commit,
        exit_code=exit_code,
        skipped_reason=skipped_reason,
        duration_ms=duration_ms,
        counts=counts or {},
        tool=tool,
        env_digest=_env_digest(cwd=cwd, argv=[command]) if cwd and command else "",
        detail=detail,
        artifact_ref=artifact_ref,
    )


def _acceptance(conn: psycopg.Connection, task: dict[str, Any]) -> list[dict[str, Any]]:
    import json

    payload = json.loads(artifacts.read(conn, task["acceptance_ref"]).decode("utf-8"))
    return list(payload.get("criteria") or [])


def _declared_test_command(conn: psycopg.Connection, task: dict[str, Any]) -> str | None:
    import json

    payload = json.loads(artifacts.read(conn, task["request_ref"]).decode("utf-8"))
    request = payload.get("request") if isinstance(payload.get("request"), dict) else payload
    commands = (request.get("verification") or {}).get("commands") or []
    for item in commands:
        if isinstance(item, dict) and isinstance(item.get("command"), str) and item["command"].strip():
            return item["command"].strip()
    return None


def run_profile(
    conn: psycopg.Connection,
    task_id: str,
    *,
    config: Any,
    actor: str = "system",
) -> GateSet:
    """Run the slice profile against the task's workspace and record one evidence set."""
    if conn.autocommit:
        raise Refusal(CONFLICT, "a gate set must run inside a transaction (data-model.md §10 invariant 1)")
    task = conn.execute("SELECT * FROM task WHERE id = %s", (task_id,)).fetchone()
    if task is None:
        raise Refusal(CONFLICT, f"task {task_id} does not exist")
    from . import taxonomy

    profile_id = taxonomy.profile_for(task["task_class"]).name
    configured = profile(config, profile_id)
    ws = workspace.recorded(conn, task_id)
    if not ws.path.exists():
        raise Refusal(CONFLICT, f"the workspace {ws.path} is missing; nothing can be verified")
    base_commit = ws.base_commit
    diff = workspace.capture_diff(conn, task_id, config=config)
    source_text = artifacts.read(conn, diff.source_ref).decode("utf-8", "replace")
    test_text = artifacts.read(conn, diff.test_ref).decode("utf-8", "replace")
    declared = _declared_test_command(conn, task)
    test_command = declared if configured.test_command == "declared" else configured.test_command
    criteria = _acceptance(conn, task)
    task_env = gate_env(test_command)
    started_at = canonical_timestamp(datetime.now(UTC))
    gates: list[GateEvidence] = []

    # --- V0: the workspace preconditions (the environment guard) -------------------------
    # V0 is a precondition, not a verdict about the change: the base must still be behind HEAD (the
    # workspace kept its provenance) and the working tree may hold the change — that is the point.
    if workspace._base_is_ancestor(ws.path, base_commit):  # noqa: SLF001 - the module's own guard
        status, _err, _code = workspace._run_git(  # noqa: SLF001
            ["-C", str(ws.path), "status", "--porcelain"], cwd=ws.path, what="V0 status"
        )
        changed = [line for line in status.splitlines() if line.strip()]
        gates.append(
            _gate("V0", "pass", cwd=ws.path, commit=base_commit, tool="git",
                  detail=f"base is an ancestor of HEAD; {len(changed)} path(s) differ from it")
        )
    else:
        gates.append(
            _gate("V0", "error", cwd=ws.path, commit=base_commit, tool="git",
                  detail="the base commit is not an ancestor of HEAD: the workspace lost its provenance")
        )

    # --- V1: build / type / lint (configured commands; empty = not_applicable) -----------
    if not configured.v1_commands:
        gates.append(
            _gate("V1", "not_run", skipped_reason="not_applicable",
                  detail="no V1 command is configured for this profile")
        )
    else:
        worst = "pass"
        verdicts: dict[str, str] = {}
        details: list[str] = []
        for command in configured.v1_commands:
            run = run_command(_command_argv(command), cwd=ws.path, env=task_env)
            verdict = "error" if run.exit_code is None else ("pass" if run.exit_code == 0 else "fail")
            worst = verdict if RANK[verdict] > RANK[worst] else worst
            verdicts[command] = verdict
            details.append(f"{command} -> exit {run.exit_code}")
        gates.append(
            _gate("V1", worst, command="; ".join(configured.v1_commands), cwd=ws.path,
                  commit=base_commit, detail="; ".join(details)[:400])
        )

    # --- V4: the task's declared unit tests ---------------------------------------------
    if test_command is None:
        gates.append(
            _gate("V4", "not_run", skipped_reason="unavailable",
                  detail="the request declares no verification command")
        )
    else:
        run = run_command(_command_argv(test_command), cwd=ws.path, env=task_env)
        verdict = "error" if run.exit_code is None else ("pass" if run.exit_code == 0 else "fail")
        artifact = artifacts.register(
            conn, run.output.encode("utf-8"), kind="gate_log", scope="task",
            data_class=task["data_class"], media_type="text/plain", task_id=task_id,
        )
        gates.append(
            _gate("V4", verdict, command=test_command, cwd=ws.path, commit=base_commit,
                  exit_code=run.exit_code, duration_ms=run.duration_ms, counts=run.counts,
                  tool="pytest", detail=run.output.strip().splitlines()[-1] if run.output.strip() else "",
                  artifact_ref=artifact.id)
        )

    # --- V5: every acceptance criterion, bound to its check -----------------------------
    if test_command is None:
        gates.append(
            _gate("V5", "not_run", skipped_reason="unavailable",
                  detail="no test command to run the acceptance bindings with")
        )
    else:
        worst = "pass"
        lines: list[str] = []
        for criterion in criteria:
            binding = str(criterion.get("check") or "")
            if criterion.get("binding_kind") not in ("assertion", "exec"):
                worst = "not_run" if RANK[worst] < RANK["not_run"] else worst
                lines.append(f"{criterion.get('id')}: {criterion.get('binding_kind')} is not run in E1")
                continue
            command = (
                f"{test_command} {binding.split(':', 1)[1]}"
                if binding.startswith("assertion:")
                else binding.split(":", 1)[1]
            )
            run = run_command(_command_argv(command), cwd=ws.path, env=task_env)
            verdict = "error" if run.exit_code is None else ("pass" if run.exit_code == 0 else "fail")
            worst = verdict if RANK[verdict] > RANK[worst] else worst
            lines.append(f"{criterion.get('id')}: {verdict}")
        gates.append(
            _gate("V5", worst, cwd=ws.path, commit=base_commit,
                  detail="; ".join(lines)[:400])
        )

    # --- V6: the mechanical test-diff rules --------------------------------------------
    findings = v6_findings(test_text)
    added = added_tests(test_text)
    if test_text.strip() and not diff.test_files:
        findings.append(DiffFinding("test-diff-unclassified", "", "the diff has no test file"))
    gates.append(
        _gate(
            "V6",
            "fail" if findings else "pass",
            cwd=ws.path,
            commit=base_commit,
            tool="diff-rules",
            detail="; ".join(finding.render() for finding in findings)[:600]
            or f"{len(added)} new test function(s), no assertion removed, no skip added",
        )
    )

    # --- D-064: a bug fix carries a test that fails without the fix --------------------
    if not configured.requires_red_before_fix and task["task_class"] not in RED_BEFORE_FIX_CLASSES:
        gates.append(
            _gate("D-064", "not_run", skipped_reason="not_applicable",
                  detail=f"{task['task_class']} does not require a regression test (D-064)")
        )
    elif test_command is None:
        gates.append(
            _gate("D-064", "not_run", skipped_reason="unavailable",
                  detail="no test command to reproduce the failure with")
        )
    else:
        gates.append(
            _red_before_fix(
                task=task, ws=ws, config=config, test_text=test_text,
                criteria=criteria, test_command=test_command, base_commit=base_commit,
            )
        )

    # --- V8: the secret scan over both diffs ------------------------------------------
    findings = secretscan.scan_bytes(source_text.encode("utf-8"), label="source.diff")
    findings += secretscan.scan_bytes(test_text.encode("utf-8"), label="test.diff")
    gates.append(
        _gate(
            "V8",
            "fail" if findings else "pass",
            cwd=ws.path,
            commit=base_commit,
            tool="secretscan",
            detail="; ".join(f"{f.pattern} @ {f.label}" for f in findings)[:400]
            or "no secret-shaped match in either diff",
        )
    )

    # --- the gates outside the slice profile are *deferred*, not silently dropped -------
    #
    # The E1 brief defines the slice profile as V0, V1, V4, V5, V6-mechanical, D-064 and V8. The
    # class's full profile (VF-code) also requires V2/V3/V9/V12; they are E2's, and they are recorded
    # in the evidence payload as deferred with the reason — a reader can see the incompleteness
    # without an unrun gate dragging the composition of a change that did everything E1 requires.
    # A gate the profile lists as not-run but the ladder actually ran is described by its verdict
    # below (`split_by_profile`); listing it twice would read as two missing checks.
    ran = {gate.gate_id for gate in gates}
    deferred = [
        {"gate_id": gate_id, "reason": "not built in the E1 slice profile; E2 owns the full ladder"}
        for gate_id in configured.not_run
        if gate_id not in ran
    ]
    in_profile, outside_profile = split_by_profile(tuple(gates), configured)
    deferred.extend(outside_profile)
    required = taxonomy.profile_for(task["task_class"]).required_gates
    known = {gate.gate_id for gate in gates} | {item["gate_id"] for item in deferred}
    for gate_id in required:
        if gate_id not in known and gate_id != "VF-code":
            deferred.append(
                {"gate_id": gate_id, "reason": "required by the class profile; not built in this slice"}
            )

    composition = compose(in_profile)
    ended_at = canonical_timestamp(datetime.now(UTC))
    payload = {
        "task_id": task_id,
        "profile_id": profile_id,
        "commit": base_commit,
        "composition": composition,
        "started_at": started_at,
        "ended_at": ended_at,
        "diff": {
            "source_ref": diff.source_ref,
            "test_ref": diff.test_ref,
            "source_sha256": diff.source_sha256,
            "test_sha256": diff.test_sha256,
        },
        "gates": [gate.as_payload() for gate in gates],
        "deferred": deferred,
    }
    evidence = artifacts.register(
        conn,
        canonical_json_bytes(payload),
        kind="evidence",
        scope="task",
        data_class=task["data_class"],
        media_type="application/json",
        task_id=task_id,
    )
    for gate in gates:
        event_payload = {
            "gate_id": gate.gate_id,
            "command": gate.command,
            "cwd": gate.cwd,
            "commit": gate.commit,
            "exit_code": gate.exit_code,
            "verdict": gate.verdict,
            "duration_ms": gate.duration_ms,
            "tool": gate.tool,
            "env_digest": gate.env_digest,
            "counts": gate.counts,
            "artifact_ref": evidence.id,
        }
        if gate.skipped_reason:
            event_payload["skipped_reason"] = gate.skipped_reason
        if gate.artifact_ref:
            event_payload["gate_log_ref"] = gate.artifact_ref
        eventlog.append(
            conn,
            type="gate.completed",
            actor=actor,
            data_class=task["data_class"],
            task_id=task_id,
            payload=event_payload,
        )
    return GateSet(
        task_id=task_id,
        profile_id=profile_id,
        gates=tuple(gates),
        composition=composition,
        evidence_ref=evidence.id,
        commit=base_commit,
        started_at=started_at,
        ended_at=ended_at,
        deferred=tuple(deferred),
    )


#: The section `run_profile` writes after the gates; `latest` reads it back by these keys.
GATE_SET_KEYS: tuple[str, ...] = ("profile_id", "composition", "gates", "diff", "deferred")


def latest(conn: psycopg.Connection, task_id: str) -> GateSet | None:
    """The task's most recent ``GateSet`` artifact, re-read from its bytes (E1.6's packet/review).

    The ladder writes the set as an ``evidence`` artifact; the attempt record is also an
    ``evidence`` artifact, so a candidate is only accepted when its payload carries the gate-set
    keys. Returns ``None`` when no ladder has run for the task — which the caller must record as
    "the gates did not run", never as a pass.
    """
    import json

    rows = conn.execute(
        "SELECT id FROM artifact WHERE task_id = %s AND kind = 'evidence' "
        "AND redaction_state <> 'quarantined' ORDER BY created_at DESC, id DESC",
        (task_id,),
    ).fetchall()
    for row in rows:
        try:
            payload = json.loads(artifacts.read(conn, row["id"]))
        except Exception:  # noqa: BLE001 - a non-gate evidence artifact is simply not this one
            continue
        if not isinstance(payload, dict) or any(key not in payload for key in GATE_SET_KEYS):
            continue
        gates: list[GateEvidence] = []
        for raw in payload.get("gates") or []:
            if not isinstance(raw, dict):
                continue
            gates.append(
                GateEvidence(
                    gate_id=str(raw.get("gate_id")),
                    verdict=str(raw.get("verdict")),
                    command=str(raw.get("command") or ""),
                    cwd=str(raw.get("cwd") or ""),
                    commit=str(raw.get("commit") or ""),
                    exit_code=raw.get("exit_code"),
                    skipped_reason=raw.get("skipped_reason"),
                    duration_ms=int(raw.get("duration_ms") or 0),
                    tool=str(raw.get("tool") or ""),
                    tool_version=str(raw.get("tool_version") or ""),
                    env_digest=str(raw.get("env_digest") or ""),
                    run_index=int(raw.get("run_index") or 1),
                    reproduction_of=raw.get("reproduction_of"),
                    counts=dict(raw.get("counts") or {}),
                    artifact_ref=raw.get("artifact_ref"),
                    detail=str(raw.get("detail") or ""),
                )
            )
        return GateSet(
            task_id=task_id,
            profile_id=str(payload.get("profile_id")),
            gates=tuple(gates),
            composition=str(payload.get("composition")),
            evidence_ref=row["id"],
            commit=str(payload.get("commit") or ""),
            started_at=str(payload.get("started_at") or ""),
            ended_at=str(payload.get("ended_at") or ""),
            deferred=tuple(
                item for item in (payload.get("deferred") or []) if isinstance(item, dict)
            ),
        )
    return None


def failing_checks(conn: psycopg.Connection, task_id: str) -> list[str]:
    """The gate ids the task's latest gate set failed on (E1.4's record fingerprint).

    ``not_run`` and ``error`` are included: they are things that did not pass, and a repair that
    leaves them unchanged has not moved the change. A task with no gate set has no failing checks.
    """
    gate_set = latest(conn, task_id)
    if gate_set is None:
        return []
    return [
        gate.gate_id
        for gate in gate_set.gates
        if gate.verdict in ("fail", "error", "not_run")
    ]


def _red_before_fix(
    *,
    task: dict[str, Any],
    ws: workspace.Workspace,
    config: Any,
    test_text: str,
    criteria: list[dict[str, Any]],
    test_command: str,
    base_commit: str,
) -> GateEvidence:
    """D-064 §1: run the change's tests at the **base commit**; they must fail there.

    The test diff is applied to a temporary worktree of the base commit from the mirror, so the
    *tests* are the change's and the *source* is the old code. If they pass at the base, the change
    proves nothing about the defect and the gate fails.
    """
    targets = [
        str(criterion.get("check") or "").split(":", 1)[1]
        for criterion in criteria
        if str(criterion.get("check") or "").startswith("assertion:")
    ]
    if not targets:
        return _gate(
            "D-064", "not_run", skipped_reason="not_applicable",
            detail="no assertion binding to reproduce the defect with",
        )
    record = workspace.project_record(config, task["repo_id"])
    mirror = record.mirror_path
    temp_root = None
    try:
        temp_root = Path(tempfile.mkdtemp(prefix=f"red-{task['id']}-", dir=str(paths.worktrees_dir())))
        created = workspace._run_git(  # noqa: SLF001
            ["-C", str(mirror), "worktree", "add", "--detach", str(temp_root / "wt"), base_commit],
            what="the red-before-fix worktree",
        )
        if created[2] != 0:
            return _gate(
                "D-064", "error", tool="git",
                detail=f"cannot create a worktree at the base commit: {created[1].strip()[:200]}",
            )
        patch = temp_root / "test.diff"
        patch.write_text(test_text, encoding="utf-8")
        applied = workspace._run_git(  # noqa: SLF001
            ["-C", str(temp_root / "wt"), "apply", "--whitespace=nowarn", str(patch)],
            what="applying the test diff to the base",
        )
        if applied[2] != 0:
            return _gate(
                "D-064", "error", tool="git", skipped_reason=None,
                detail=f"the test diff does not apply to the base commit: {applied[1].strip()[:200]}",
            )
        command = f"{test_command} {' '.join(targets)}"
        run = run_command(_command_argv(command), cwd=temp_root / "wt")
        if run.exit_code is None:
            return _gate("D-064", "error", command=command, tool="pytest",
                         detail="the base-commit run could not start")
        failing = run.exit_code != 0
        return _gate(
            "D-064",
            "pass" if failing else "fail",
            command=command,
            cwd=temp_root / "wt",
            commit=base_commit,
            exit_code=run.exit_code,
            duration_ms=run.duration_ms,
            tool="pytest",
            detail=(
                f"the change's tests fail at the base commit (exit {run.exit_code}): the regression "
                "is proven"
                if failing
                else "the change's tests PASS at the base commit: they do not reproduce the defect"
            ),
        )
    finally:
        if temp_root is not None:
            shutil.rmtree(temp_root, ignore_errors=True)
            workspace._run_git(  # noqa: SLF001
                ["-C", str(mirror), "worktree", "prune"], what="the red-before-fix cleanup"
            )


__all__ = [
    "GateEvidence",
    "GateSet",
    "Profile",
    "RANK",
    "SKIPPED_REASONS",
    "VERDICTS",
    "added_tests",
    "compose",
    "diff_paths",
    "latest",
    "parse_counts",
    "profile",
    "run_command",
    "run_profile",
    "v6_findings",
]
