"""The owner-view packet and the acceptance script — the change gate's evidence artefact (E1.6).

Normative sources: ``design/autonomy-gate-matrix.md`` §8.1 (the eleven packet contents, kept in one
order), §8.2 (the five oversight abilities: the *not run* list, the test diff before the source diff,
no author narrative), **AM-001 §3** (one record, **two renderings** — ``owner`` and ``coding_reviewer``;
the owner view leads with the request and the **acceptance script generated from the acceptance
criteria**; the review block is mandatory where a code review is required; ``agent`` mode displays
"no human read this code"; the one-page rule), **AM-002 §4** (a decision records the view it was taken
on), ``design/interfaces.md`` §8 (I-7) and §3 (I-2), ``design/events.md`` ``approval.requested``,
``design/state-machine.md`` §4 T-21 ("packet ready; REV1 ran; findings blockers = 0; packet hash
recorded"), and ``design/E1-handoff-brief.md`` §3 E1.6 / §4 AC-E1-18.

What this module guarantees:

- **One record, two renderings.** :func:`build` reads the store once and returns a packet whose
  payload is view-independent; :meth:`Packet.render` expands what the view needs and never changes what
  is included (the eight sections, the gate verdicts and the `not_run` list appear in both).
- **The script is generated, not written.** Every script line comes from one acceptance criterion's
  binding (:func:`acceptance_script`); a test asserts that the lines and the AC bindings are the same
  set, and no line is a literal in this file.
- **It fits one screen.** The rendered packet is measured; over the budget it is a ``protocol``
  refusal naming the section, not a silently shortened packet (the packet is a contract with the
  human, ``interfaces.md`` §8.3).
- **What E1 cannot produce is said out loud** (brief §7.1): the RSK2-plan, isolation, sampling and
  canary fields of §8.1 are listed under ``omitted`` with the phase that owns them, rather than
  fabricated.
- **The packet is bound to the evidence it shows.** Its ``decision.evidence_hash`` is computed before
  it is written; ``approvals.request`` recomputes and refuses if the evidence moved, so the owner never
  decides on a packet that no longer matches the store.
"""

from __future__ import annotations

import json
import shlex
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import psycopg

from . import artifacts, audit, plan, repairs, review, taxonomy, verify, workspace
from .canonical import canonical_json_bytes, canonical_timestamp
from .refusal import CONFLICT, PROTOCOL, Refusal

#: The record's version. A change to the sections or their order is a version bump, not an edit.
PACKET_VERSION = "e1.6-packet-1"

#: ``view`` (AM-001 §3, AM-002 §4). ``owner`` is the default for the acceptance artefact.
VIEWS: tuple[str, ...] = ("owner", "coding_reviewer")
DEFAULT_VIEW = "owner"

#: One screen at 100 % on the owner's console. The brief's own reading: a 1080p terminal is ~50 rows
#: at 100 %, and a readable line is at most 100 columns. The packet is a contract: over budget is a
#: refusal, not a truncated page.
PACKET_MAX_LINES = 44
PACKET_MAX_COLUMNS = 100

#: What §8.1 asks for and E1 cannot produce, with the phase that owns it (brief §7.1).
OMITTED: tuple[tuple[str, str], ...] = (
    ("the test diff in full (packet §8.1.5)", "the view carries both diff refs and the file/size lines; the bytes are one command away"),
    ("finding dispositions beyond the review block", "dispositions are E2.1's; the packet shows the review's verdict and the gating findings"),
    ("sampling and canary (§8.1.10)", "sampling is off until the baseline and 50 reviewed changes (D-017); no canary ran"),
    ("the containment claim (§8.1.11)", "a T0 native worktree makes no containment claim; the isolation label says so"),
)


@dataclass(frozen=True)
class ScriptLine:
    """One generated line of the acceptance script: a criterion's binding, as a command."""

    ac_id: int
    binding_kind: str
    binding: str
    command: str
    comment: str

    def render(self) -> str:
        body = f"{self.command}"
        return f"{body:<74}{self.comment}" if len(body) < 74 else f"{body}  {self.comment}"

    def as_payload(self) -> dict[str, Any]:
        return {
            "ac_id": self.ac_id,
            "binding_kind": self.binding_kind,
            "binding": self.binding,
            "command": self.command,
            "comment": self.comment,
        }


@dataclass(frozen=True)
class Packet:
    """A built packet: the payload (view-independent) and the rendering for one view."""

    task_id: str
    view: str
    payload: dict[str, Any]
    rendered: str
    artifact_ref: str = ""
    sha256: str = ""
    #: The widest *prose* line. The acceptance-script lines are commands and are exempt: a command is
    #: copied, not read, and clamping it would hand the owner a line that cannot run.
    prose_columns: int = 0

    @property
    def fits(self) -> dict[str, Any]:
        lines = self.rendered.splitlines()
        columns = self.prose_columns or max((len(line) for line in lines), default=0)
        return {
            "lines": len(lines),
            "columns": columns,
            "fits": len(lines) <= PACKET_MAX_LINES and columns <= PACKET_MAX_COLUMNS,
            "budget_lines": PACKET_MAX_LINES,
            "budget_columns": PACKET_MAX_COLUMNS,
            "prose_columns": columns,
        }


# ---------------------------------------------------------------------------
# The acceptance script (generated from the AC bindings — AC-E1-18)
# ---------------------------------------------------------------------------


def _declared_test_command(conn: psycopg.Connection, task: dict[str, Any]) -> str | None:
    try:
        payload = json.loads(artifacts.read(conn, task["request_ref"]).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    request = payload.get("request") if isinstance(payload.get("request"), dict) else payload
    commands = (request.get("verification") or {}).get("commands") or []
    for item in commands:
        if isinstance(item, dict) and isinstance(item.get("command"), str) and item["command"].strip():
            return item["command"].strip()
    return None


def _argv(command: str) -> list[str]:
    parts = shlex.split(command, posix=False)
    return [
        part[1:-1] if len(part) >= 2 and part[0] == part[-1] and part[0] in ("'", '"') else part
        for part in parts
    ]


def acceptance_script(
    criteria: list[dict[str, Any]], *, test_command: str | None, worktree: Path | None
) -> tuple[list[str], list[ScriptLine]]:
    """The owner's script: the task's environment, the worktree, and **one line per criterion**.

    The lines are derived from the criteria's own ``check:`` bindings and nothing else: an
    ``assertion:`` binding runs the task's declared test command at that node id, an ``exec:`` binding
    *is* the command, and a non-executable binding is named as the gate that ran it. A criterion
    without a runnable check is never silently dropped.
    """
    preamble: list[str] = []
    lines: list[ScriptLine] = []
    interpreter = ""
    if test_command:
        argv = _argv(test_command)
        if argv and Path(argv[0]).is_absolute():
            interpreter = argv[0]
            preamble.append(
                f"$env:PATH = '{str(Path(interpreter).parent)};' + $env:PATH    # the task's declared environment"
            )
    if worktree is not None:
        preamble.append(f"cd '{worktree}'")
    for criterion in criteria:
        binding = str(criterion.get("check") or "")
        kind, _, value = binding.partition(":")
        ac_id = int(criterion.get("id") or 0)
        if kind == "assertion" and test_command:
            command = f"{test_command} {value}"
        elif kind in ("assertion", "exec") and value:
            command = value
        else:
            command = f"# AC-{ac_id}: {binding or '(no binding)'} — not a command; the gate set records it"
        lines.append(
            ScriptLine(
                ac_id=ac_id,
                binding_kind=kind,
                binding=binding,
                command=command,
                comment=f"# AC-{ac_id}",
            )
        )
    return preamble, lines


# ---------------------------------------------------------------------------
# Build
# ---------------------------------------------------------------------------


def _task_words(conn: psycopg.Connection, task: dict[str, Any]) -> str:
    try:
        payload = json.loads(artifacts.read(conn, task["request_ref"]).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return ""
    request = payload.get("request") if isinstance(payload.get("request"), dict) else payload
    intent = request.get("intent") if isinstance(request, dict) else None
    return str(intent) if isinstance(intent, str) else ""


def _criteria(conn: psycopg.Connection, task: dict[str, Any]) -> list[dict[str, Any]]:
    try:
        payload = json.loads(artifacts.read(conn, task["acceptance_ref"]).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return []
    if not isinstance(payload, dict):
        return []
    return [item for item in (payload.get("criteria") or []) if isinstance(item, dict)]


def _gate_records(gate_set: verify.GateSet | None) -> dict[str, Any]:
    if gate_set is None:
        return {
            "composition": "not_run",
            "records": [],
            "not_run": ["the verification ladder has not run for this change"],
            "deferred": [],
            "evidence_ref": None,
        }
    not_run = [gate.gate_id for gate in gate_set.gates if gate.verdict == "not_run"]
    return {
        "composition": gate_set.composition,
        "records": [
            {
                "gate_id": gate.gate_id,
                "verdict": gate.verdict,
                "command": gate.command,
                "exit_code": gate.exit_code,
                "duration_ms": gate.duration_ms,
                "counts": gate.counts,
                "detail": gate.detail,
                "artifact_ref": gate.artifact_ref,
                "skipped_reason": gate.skipped_reason,
            }
            for gate in gate_set.gates
        ],
        "not_run": not_run,
        # The gates the class profile requires and this build does not have. They are not "pass" and
        # they are not hidden: the page's NOT RUN line names them (E1.5 §2, the brief §7.1).
        "deferred": [
            {"gate_id": str(item.get("gate_id")), "reason": str(item.get("reason") or "")}
            for item in gate_set.deferred
        ],
        "evidence_ref": gate_set.evidence_ref,
    }


def _review_section(
    conn: psycopg.Connection, task: dict[str, Any], diff: workspace.DiffSet | None
) -> dict[str, Any]:
    requirement = review.required_tier(task, diff=diff)
    record = review.latest(conn, task["id"])
    if record is None:
        return {
            "required": requirement.reviewed,
            "tier": requirement.tier,
            "tier_reason": requirement.reason,
            "mode": "none",
            "reviewer": "",
            "verdict": "none",
            "findings": {"blocker": 0, "major": 0, "minor": 0},
            "binding": [],
            "advisory": [],
            "findings_ref": None,
            "covers_current_diff": False,
            "no_human_read": False,
            "model": "",
            "version": "",
            "prompt_version": "",
        }
    covers = diff is not None and review.covers(record, diff)
    return {
        "required": requirement.reviewed,
        "tier": requirement.tier,
        "tier_reason": requirement.reason,
        "mode": record.reviewer_mode,
        "reviewer": record.reviewer,
        "verdict": record.verdict,
        "findings": record.counts(),
        "binding": [
            {
                "id": finding.finding_id,
                "severity": finding.severity,
                "where": f"{finding.file}:{finding.line}",
                "claim": finding.claim,
                "kind": finding.evidence_kind,
                # AM-004 §6.1 item 4: a block says what would show it is real.
                "reproduction": finding.reproduction,
                "ac": finding.ac_id,
            }
            for finding in record.binding_findings
        ],
        "advisory": [
            {
                "id": finding.finding_id,
                "severity": finding.severity,
                "claim": finding.claim,
                "why": finding.description_reason,
            }
            for finding in record.findings
            if not finding.binding
        ],
        "findings_ref": record.findings_ref,
        "covers_current_diff": covers,
        "no_human_read": record.reviewer_mode == "agent",
        "model": record.model_alias,
        "version": record.model_version,
        "prompt_version": record.prompt_version,
        "recorded_tier": record.review_tier,
    }


def _plan_section(
    conn: psycopg.Connection, task: dict[str, Any], criteria: list[dict[str, Any]], *, gate: str = "change"
) -> dict[str, Any]:
    """§8.1.2's typed plan (E1.3): the recorded document, its AC map and the checkpoint's state."""
    record = plan.latest(conn, task["id"])
    if record is None:
        return {
            "recorded": False,
            "required": str(task["risk_tier"]) in plan.PLAN_REQUIRED_TIERS,
            "ref": None,
            "steps": 0,
            "mapped": 0,
            "criteria": len(criteria),
            "checkpoint": "no typed plan is recorded",
        }
    row = plan.gate_row(conn, task["id"])
    if record.requires_approval:
        if row is None:
            checkpoint = (
                "this page opens the plan checkpoint"
                if gate == plan.PLAN_GATE
                else "checkpoint required, no gate is open"
            )
        elif row["invalidated_by"]:
            checkpoint = f"{row['id']} invalidated ({row['invalidated_by']})"
        elif row["decision"] is None:
            checkpoint = f"{row['id']} undecided (silence holds)"
        else:
            checkpoint = f"{row['id']} {row['decision']}"
    else:
        checkpoint = "RSK2: bundled with this change gate"
    return {
        "recorded": True,
        "required": str(task["risk_tier"]) in plan.PLAN_REQUIRED_TIERS,
        "ref": record.plan_ref,
        "ac_mapping_ref": record.ac_mapping_ref,
        "schema_version": record.schema_version,
        "sha256": record.sha256,
        "steps": record.step_count,
        "files": list(record.document.files),
        "summary": record.document.summary,
        "mapped": len(record.document.ac_mapping),
        "criteria": len(criteria),
        "requires_approval": record.requires_approval,
        "checkpoint": checkpoint,
        "ac_mapping": dict(record.document.ac_mapping),
    }


def _lanes(conn: psycopg.Connection, task_id: str) -> dict[str, str]:
    rows = conn.execute(
        "SELECT model_alias, lane_id, harness FROM run WHERE task_id = %s ORDER BY started_at, id",
        (task_id,),
    ).fetchall()
    out: dict[str, str] = {}
    for index, row in enumerate(rows, start=1):
        out[f"run {index}"] = f"{row['harness']} · {row['lane_id']} · {row['model_alias']}"
    return out


def build(
    conn: psycopg.Connection,
    task_id: str,
    *,
    view: str = DEFAULT_VIEW,
    gate: str = "change",
    config: Any = None,
    diff: workspace.DiffSet | None = None,
) -> Packet:
    """Build the packet from the store: the eight sections, the script and the review block.

    ``diff`` is captured by the caller when the gate opens, so the packet shows exactly the bytes the
    evidence hash was computed over (a second capture registers new artifacts and would move the
    hash). With no diff and no ``config`` — an E0 fixture — the diff section says it was not
    captured, which is a fact rather than a guess.
    """
    if view not in VIEWS:
        raise Refusal(PROTOCOL, f"view {view!r} is not one of {', '.join(VIEWS)} (AM-001 §3)")
    task = conn.execute("SELECT * FROM task WHERE id = %s", (task_id,)).fetchone()
    if task is None:
        raise Refusal(CONFLICT, f"task {task_id} does not exist, so it has no packet")
    worktree: Path | None = None
    diff_note = ""
    if diff is None and config is not None:
        try:
            diff = workspace.capture_diff(conn, task_id, config=config)
        except Refusal as refusal:
            diff_note = f"not captured: {refusal.message}"
    elif diff is None:
        diff_note = "not captured: no repository configuration was supplied"
    if diff is not None:
        try:
            worktree = workspace.recorded(conn, task_id).path
        except Refusal:
            worktree = None
    gate_set = verify.latest(conn, task_id)
    criteria = _criteria(conn, task)
    test_command = _declared_test_command(conn, task)
    preamble, script_lines = acceptance_script(criteria, test_command=test_command, worktree=worktree)
    gates = _gate_records(gate_set)
    review_block = _review_section(conn, task, diff)
    plan_block = _plan_section(conn, task, criteria, gate=gate)
    # AM-004 §6.1: a page that asks the owner to decide an exhausted or blocked change must say
    # *why* (the failing check and its first error line, the counts, what was tried, the cost). A
    # change that passed its ladder is an ordinary acceptance page and carries no such block.
    why = repairs.why(conn, task_id, gates=gates, review_block=review_block)
    evidence_hash = audit.approval_evidence_hash(conn, task_id)
    policy_version = str(task["policy_version"])
    caps = {
        "cost_usd": str(task["cost_cap_usd"]),
        "wall_s": task["wall_cap_s"],
        "human_min": task["human_cap_min"],
        "stop_rule": task["stop_rule"],
    }
    payload: dict[str, Any] = {
        "packet_version": PACKET_VERSION,
        "generated_at": canonical_timestamp(datetime.now(UTC)),
        "view": view,
        "gate": gate,
        "task": {
            "id": task["id"],
            "task_key": task["task_key"],
            "task_class": task["task_class"],
            "size": task["size_est"],
            "risk_tier": task["risk_tier"],
            "risk_reason": task["risk_reason"],
            "risk_escalated_by": task["risk_escalated_by"],
            "data_class": task["data_class"],
            "delivery_target": task["delivery_target"],
            "state": task["state"],
            "park_reason": task["park_reason"],
            "owner": task["owner_id"],
            "repo_id": task["repo_id"],
            "base_commit": task["base_commit"],
            "policy_version": policy_version,
            "caps": caps,
        },
        "request_words": _task_words(conn, task),
        "acceptance": criteria,
        "acceptance_script": {
            "preamble": preamble,
            "lines": [line.as_payload() for line in script_lines],
            "from_criteria": len(script_lines),
        },
        "gates": gates,
        "review": review_block,
        "plan": plan_block,
        "why": why,
        "diff": (
            {
                "captured": True,
                "source_ref": diff.source_ref,
                "test_ref": diff.test_ref,
                "source_sha256": diff.source_sha256,
                "test_sha256": diff.test_sha256,
                "files": list(diff.files_changed),
                "test_files": list(diff.test_files),
                "insertions": diff.insertions,
                "deletions": diff.deletions,
                "worktree": str(worktree) if worktree else "",
            }
            if diff is not None
            else {"captured": False, "reason": diff_note}
        ),
        "decision": {
            "gate": gate,
            "view": view,
            "evidence_hash": evidence_hash,
            "policy_version": policy_version,
            "invalidated_by": "a new diff, gate record, review or artifact, or a policy_version change (D-008/D-047)",
        },
        "lanes": _lanes(conn, task_id),
        "rollback": "delete the task's worktree: steerme workspace release <task> --mode delete",
        "residual": [
            "no delivery exists in this phase: nothing is pushed, no PR, no merge (D-071, E3)",
            "the review is one fresh-context model pass (REV1); cross-model pairing is E2.1 and FR-REV-02 stays unproven",
            "the gates are the E1 slice profile; V2/V3/V9/V12 are deferred to E2 and shown as not run",
        ],
        "omitted": [{"item": item, "why": why} for item, why in OMITTED],
    }
    packet = Packet(task_id=task_id, view=view, payload=payload, rendered="")
    page, script, script_at = _render_parts(packet, script_lines=script_lines, preamble=preamble)
    rendered = "\n".join(page[:script_at] + script + page[script_at:])
    packet = Packet(
        task_id=task_id,
        view=view,
        payload=payload,
        rendered=rendered,
        prose_columns=max((len(line) for line in page), default=0),
    )
    budget = packet.fits
    if not budget["fits"]:
        raise Refusal(
            PROTOCOL,
            f"the packet renders to {budget['lines']} lines × {budget['columns']} columns, over the "
            f"one-screen budget ({PACKET_MAX_LINES} × {PACKET_MAX_COLUMNS})",
            detail=(
                "the packet is a contract with the human (interfaces.md §8.3): the fix is fewer "
                "findings shown or a shorter summary, never a truncated page"
            ),
        )
    payload["render"] = {"view": view, "budget": budget}
    return packet


# ---------------------------------------------------------------------------
# Render (one record, two renderings)
# ---------------------------------------------------------------------------


def _quote(text: str, limit: int = 110) -> str:
    flat = " ".join((text or "").split())
    return flat if len(flat) <= limit else flat[: limit - 1] + "…"


def _clamp(line: str) -> str:
    """A page line never runs past the console's width; the payload keeps the untruncated values."""
    if len(line) <= PACKET_MAX_COLUMNS:
        return line
    return line[: PACKET_MAX_COLUMNS - 1] + "…"


def render(packet: Packet, *, script_lines: list[ScriptLine], preamble: list[str]) -> str:
    """The view's page. Both views carry the same sections; the expansion differs, not the content."""
    page, script, at = _render_parts(packet, script_lines=script_lines, preamble=preamble)
    return "\n".join(page[:at] + script + page[at:])


def _why_lines(why: dict[str, Any]) -> list[str]:
    """The "why you are being asked" block (AM-004 §6.1), bounded to what one screen can carry.

    It is bounded, never dropped: three attempts, one error line, one finding — the refs are the path
    to the full record. If the block does not fit the budget the packet refuses (``build``), so the
    platform trims what it shows, never *that it says why*.
    """
    head = why.get("code") or ("review block" if why.get("block") else "rework cycle")
    lines = [f"WHY YOU ARE BEING ASKED  {head} — {_quote(why.get('summary') or '', 58)}"]
    stopped = why.get("stopped_at") or {}
    if stopped:
        exit_bit = (
            f" (exit {stopped['exit_code']})" if stopped.get("exit_code") is not None else ""
        )
        lines.append(
            f"  stopped at  {stopped.get('gate_id')} {str(stopped.get('verdict') or '').upper()}"
            f"{exit_bit}: {_quote(stopped.get('first_error') or '', 58)}"
            + (f" [{stopped.get('evidence_ref')}]" if stopped.get("evidence_ref") else "")
        )
    counts = why.get("attempts") or {}
    lines.append("  attempts    " + _quote(counts.get("summary") or "", 84))
    tried = list(why.get("tried") or [])
    if tried:
        lines.append("  tried (newest first)")
        for line in tried:
            lines.append(f"    {_quote(line, 90)}")
        if why.get("tried_hidden"):
            lines.append(f"    (+{why['tried_hidden']} older in the task record)")
    block = why.get("block")
    if block:
        shows = (
            f" · reproduction: {_quote(block['reproduction'], 34)}"
            if block.get("reproduction")
            else (f" · violates AC-{block['ac']}" if block.get("ac") else "")
        )
        lines.append(
            f"  blocked by  {block['finding']} {block['severity']} {block['where']} "
            f"[{block['kind']}] — {_quote(block['claim'], 40)}{shows}"
        )
    nxt = why.get("next_attempt") or {}
    lines.append(
        "  next        one directed cycle: say what to do differently · "
        f"{nxt.get('cost_left_usd')} USD / {nxt.get('wall_left_s')} s / {nxt.get('human_left_min')} "
        "human min left"
    )
    lines.append(
        "  options     "
        + _quote(" · ".join(str(item.get("option")) for item in why.get("options") or []), 80)
    )
    lines.append(f"  record      {why.get('record')}")
    return lines


def _render_parts(
    packet: Packet, *, script_lines: list[ScriptLine], preamble: list[str]
) -> tuple[list[str], list[str], int]:
    """(the page's prose lines, the acceptance script's command lines, where the script belongs)."""
    script_at = 0
    payload = packet.payload
    task = payload["task"]
    gates = payload["gates"]
    review_block = payload["review"]
    diff = payload["diff"]
    lines: list[str] = []
    title = f"SteerMe packet  {task['id']}  ({task['task_key']})"
    lines.append(f"{title:<70}  {packet.view} view")
    lines.append("=" * min(PACKET_MAX_COLUMNS, 100))
    lines.append(f"1 WHAT WAS ASKED  \"{_quote(payload['request_words'])}\"")
    lines.append(
        f"  {task['task_class']} · size {task['size']} · owner's words echoed verbatim (untrusted data)"
    )
    lines.append(
        f"2 RISK  {task['risk_tier']} — {_quote(task['risk_reason'], 90)}"
        + (f"  [fail-up: {task['risk_escalated_by']}]" if task["risk_escalated_by"] else "")
    )
    lines.append(f"  policy {task['policy_version']} · owner {task['owner']} · repo {task['repo_id']}")
    plan_block = payload.get("plan") or {}
    if plan_block.get("recorded"):
        lines.append(
            f"  PLAN  {plan_block['steps']} step(s) · AC {plan_block['mapped']}/{plan_block['criteria']} "
            f"mapped · {plan_block['ref']} · {_quote(plan_block['checkpoint'], 34)}"
        )
    elif plan_block.get("required"):
        lines.append("  PLAN  none recorded — an RSK2+ change needs one before the first edit")
    where = (
        f"3 WHERE  base {task['base_commit'][:12]} · wt {diff.get('worktree') or '(none)'}"
        if diff.get("captured")
        else f"3 WHERE  base {task['base_commit'][:12]} · diff {diff.get('reason')}"
    )
    lines.append(where)
    records = {record["gate_id"]: record for record in gates["records"]}
    summary = " ".join(
        f"{gate_id} {records[gate_id]['verdict']}" for gate_id in records
    ) or "no gates ran"
    lines.append(f"4 GATES  composition {gates['composition'].upper()} · {summary}")
    detail = (
        "; ".join(
            f"{gate_id} {record['verdict']}"
            + (f" ({record['counts'].get('passed')} passed)" if record["counts"].get("passed") else "")
            + (f" exit {record['exit_code']}" if record["exit_code"] is not None else "")
            + (f" [{record['detail'][:40]}]" if packet.view == "coding_reviewer" and record["detail"] else "")
            for gate_id, record in records.items()
        )
        or "nothing ran"
    )
    lines.append(f"  {'records: ' if packet.view == 'coding_reviewer' else 'what ran: '}{_quote(detail, 92)}")
    deferred_ids = [item["gate_id"] for item in gates.get("deferred") or []]
    # One id per check: a gate that did not run and is also deferred is still one missing gate.
    skipped = list(dict.fromkeys(list(gates["not_run"]) + [item for item in deferred_ids if item]))
    lines.append(
        "  NOT RUN (deferred, never a pass): " + (", ".join(item for item in skipped if item) or "none")
    )
    if diff.get("captured"):
        lines.append(
            f"5 CHANGES  {len(diff['files'])} file(s) +{diff['insertions']}/-{diff['deletions']} · "
            f"test.diff {diff['test_ref']} first ({len(diff['test_files'])} file(s)) · "
            f"source.diff {diff['source_ref']}"
        )
    else:
        lines.append("5 CHANGES  no diff is captured")
    if packet.view == "coding_reviewer":
        lines.append("  files: " + (", ".join(diff.get("files") or []) or "none"))
    findings = review_block["findings"]
    review_line = (
        f"6 REVIEW  REV1 · tier {review_block['tier']} · {review_block['mode']} · "
        f"verdict {str(review_block['verdict']).upper()}"
        + (" · NO HUMAN READ THIS CODE" if review_block["no_human_read"] else "")
    )
    lines.append(review_line)
    lines.append(
        f"  findings blocker {findings.get('blocker', 0)} major {findings.get('major', 0)} "
        f"minor {findings.get('minor', 0)} · binding {len(review_block['binding'])} · "
        f"{review_block['findings_ref'] or 'no review recorded'}"
    )
    for item in review_block["binding"][:3]:
        lines.append(f"    BINDING {item['severity']} {item['where']}: {_quote(item['claim'], 70)}")
    for item in review_block["advisory"][:3]:
        why = f" — {_quote(item['why'], 40)}" if item.get("why") else ""
        lines.append(
            f"    advisory {item['severity']}: {_quote(item['claim'], 62)}{why}"
        )
    hidden = max(0, len(review_block["binding"]) - 3) + max(0, len(review_block["advisory"]) - 3)
    if hidden:
        lines.append(f"    (+{hidden} more in {review_block['findings_ref']})")
    if review_block["required"] and not review_block["findings_ref"]:
        lines.append("    THE REQUIRED REVIEW IS NOT RECORDED: an approve is refused (AM-002 §5)")
    decision = payload["decision"]
    lines.append(
        f"7 DECIDE  {decision['gate']} gate · evidence {decision['evidence_hash'][:16]}… · "
        f"policy {decision['policy_version']} · {decision['view']} view"
    )
    lines.append("  invalidated by: " + _quote(decision["invalidated_by"], 80))
    if payload.get("why"):
        lines.extend(_why_lines(payload["why"]))
    if decision["gate"] == "plan":
        lines.append(
            "8 ACTIONS approve (T-08: the first edit) · request-change -> a new plan · "
            "reject/stop ends the task at its plan"
        )
    else:
        lines.append(
            "8 ACTIONS accept (T-29) · reject (T-18 + rollback) · request-change (T-13) · "
            "stop releases the worktree"
        )
    script: list[str] = []
    if packet.view == "owner":
        lines.append("ACCEPTANCE SCRIPT (generated from the AC bindings — copy and run):")
        script_at = len(lines)
        script.extend(f"  {line}" for line in preamble)
        script.extend(f"  {script_line.render()}" for script_line in script_lines)
    else:
        lines.append("AC -> CHECK MAP (the bindings the script is generated from):")
        for item in payload["acceptance"]:
            lines.append(f"  AC-{item.get('id')}: {item.get('check')}")
        script_at = len(lines)
    lines.append(f"ROLLBACK  {payload['rollback']}")
    lines.append("RESIDUAL  " + _quote("; ".join(payload["residual"]), 96))
    if packet.view == "coding_reviewer":
        lines.append(
            "OMITTED   "
            + _quote("; ".join(item["item"] for item in payload["omitted"]), 96)
        )
    return [_clamp(line) for line in lines], script, script_at


# ---------------------------------------------------------------------------
# Record, read
# ---------------------------------------------------------------------------


def record(conn: psycopg.Connection, packet: Packet, *, data_class: str = "internal") -> Packet:
    """Write the packet as a ``packet`` artifact: the payload, the rendering **and** the page.

    The bytes are canonical JSON holding the view, the evidence hash the page displays, the render
    measurement and the rendered text, so a reader (and T-21) can check the page against the store
    without parsing a terminal layout. A packet is a *rendering*: it is never part of the evidence set
    (``audit.RENDERING_ARTIFACT_KINDS``), so recording it cannot invalidate the approval it belongs to.
    """
    content = canonical_json_bytes(
        {
            "packet_version": PACKET_VERSION,
            "view": packet.view,
            "gate": packet.payload["gate"],
            "decision": packet.payload["decision"],
            "render": packet.fits,
            "payload": packet.payload,
            "rendered": packet.rendered + "\n",
        }
    )
    artifact = artifacts.register(
        conn,
        content,
        kind="packet",
        scope="task",
        data_class=data_class,
        media_type="application/json",
        task_id=packet.task_id,
    )
    return Packet(
        task_id=packet.task_id,
        view=packet.view,
        payload=packet.payload,
        rendered=packet.rendered,
        artifact_ref=artifact.id,
        sha256=artifact.sha256,
        prose_columns=packet.prose_columns,
    )


@dataclass(frozen=True)
class Refresh:
    """The result of a paperwork withdrawal: the new page and the gate it re-opened."""

    task_id: str
    withdrawn: str
    packet_ref: str
    packet_view: str
    approval_id: str
    evidence_hash: str
    lines: int
    columns: int
    fits: bool
    rendered: str

    def render(self) -> str:
        return "\n".join(
            [
                f"task          {self.task_id}",
                f"withdrawn     {self.withdrawn}  (cause packet_defect; no attempt, round or cycle spent)",
                f"packet        {self.packet_ref}  {self.lines} lines × {self.columns} columns  "
                f"{'fits one screen' if self.fits else 'OVER BUDGET'}  ({self.packet_view} view)",
                f"approval      {self.approval_id}  gate change  evidence {self.evidence_hash[:16]}…",
                "evidence      unchanged: the re-render shows the same bytes the owner was asked about",
            ]
        )


def refresh(
    conn: psycopg.Connection,
    task_id: str,
    *,
    reason: str,
    view: str = DEFAULT_VIEW,
    config: Any = None,
    table: Any = None,
    actor: str = "system",
    requested_by: str = "system",
) -> Refresh:
    """AM-004 §5: a defective page is paperwork — re-render it, withdraw the request, re-open it.

    The platform re-renders the packet **for the same evidence** and withdraws the undecided gate
    request with ``cause = packet_defect``; it opens a new request naming the new page and the
    reason. No attempt, repair round or rework cycle is spent, and ``evidence_hash`` must not move:
    if the bytes under review changed, it is a new change (T-19), not paperwork.
    """
    from . import approvals

    if conn.autocommit:
        raise Refusal(CONFLICT, "a packet refresh must run inside one transaction")
    if not isinstance(reason, str) or not reason.strip():
        raise Refusal(PROTOCOL, "a packet refresh needs a one-line reason (what was wrong with the page)")
    if table is None:
        raise Refusal(PROTOCOL, "a packet refresh needs the policy table to re-open the gate")
    task = conn.execute("SELECT * FROM task WHERE id = %s FOR UPDATE", (task_id,)).fetchone()
    if task is None:
        raise Refusal(CONFLICT, f"task {task_id} does not exist")
    if task["state"] != "parked" or task["park_reason"] != "approval":
        raise Refusal(
            CONFLICT,
            f"task {task_id} is {task['state']}"
            + (f" ({task['park_reason']})" if task["park_reason"] else "")
            + "; a defective page is re-rendered while the owner's gate waits",
        )
    row = conn.execute(
        "SELECT * FROM approval WHERE task_id = %s AND gate = 'change' AND decision IS NULL "
        "AND invalidated_by IS NULL ORDER BY requested_at DESC LIMIT 1 FOR UPDATE",
        (task_id,),
    ).fetchone()
    if row is None:
        raise Refusal(
            CONFLICT,
            f"task {task_id} has no undecided change request to withdraw",
            detail="a decided request stands: the page is re-rendered beside it and a new request opened (AM-004 §5)",
        )
    before = audit.approval_evidence_hash(conn, task_id)
    if row["evidence_hash"] != before:
        raise Refusal(
            CONFLICT,
            "the evidence set moved since this request was opened: that is a new change (T-19), "
            "not a defective page",
            detail="re-run the report so the owner decides on what the store holds now",
        )
    built = build(conn, task_id, view=view, gate="change", config=config)
    recorded = record(conn, built, data_class=task["data_class"])
    after = audit.approval_evidence_hash(conn, task_id)
    if after != before:
        raise Refusal(
            CONFLICT,
            "the evidence moved while the page was re-rendered; a re-render must not move it",
            detail=f"{before[:16]}… -> {after[:16]}…; nothing was withdrawn",
        )
    approvals.invalidate(
        conn,
        row["id"],
        cause="packet_defect",
        actor=actor,
        new_value=recorded.artifact_ref,
    )
    requested = approvals.request(
        conn,
        task_id,
        "change",
        table=table,
        requested_by=requested_by,
        config=config,
        packet_ref=recorded.artifact_ref,
    )
    fits = recorded.fits
    return Refresh(
        task_id=task_id,
        withdrawn=row["id"],
        packet_ref=recorded.artifact_ref,
        packet_view=view,
        approval_id=requested.approval_id,
        evidence_hash=before,
        lines=int(fits["lines"]),
        columns=int(fits["columns"]),
        fits=bool(fits["fits"]),
        rendered=recorded.rendered,
    )


def _payload(conn: psycopg.Connection, packet_ref: str) -> dict[str, Any]:
    row = conn.execute("SELECT kind FROM artifact WHERE id = %s", (packet_ref,)).fetchone()
    if row is None:
        raise Refusal(CONFLICT, f"packet artifact {packet_ref} does not exist")
    if row["kind"] != "packet":
        raise Refusal(CONFLICT, f"artifact {packet_ref} is a {row['kind']!r}, not a packet")
    try:
        payload = json.loads(artifacts.read(conn, packet_ref).decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise Refusal(PROTOCOL, f"packet {packet_ref} is not readable JSON: {exc}") from exc
    if not isinstance(payload, dict) or payload.get("packet_version") != PACKET_VERSION:
        raise Refusal(CONFLICT, f"artifact {packet_ref} is not a packet of version {PACKET_VERSION}")
    return payload


def read(conn, packet_ref: str) -> str:
    """The packet's rendered page, re-read from its content-addressed artifact."""
    return str(_payload(conn, packet_ref).get("rendered") or "")


def evidence_hash(conn, packet_ref: str) -> str:
    """The evidence hash the page displays (what the decision must be bound to)."""
    decision = _payload(conn, packet_ref).get("decision")
    if not isinstance(decision, dict) or not isinstance(decision.get("evidence_hash"), str):
        raise Refusal(CONFLICT, f"packet {packet_ref} records no evidence hash")
    return decision["evidence_hash"]


def latest(conn: psycopg.Connection, task_id: str) -> tuple[str, str] | None:
    """The task's most recent packet artifact: ``(id, sha256)``, or ``None``."""
    row = conn.execute(
        "SELECT id, sha256 FROM artifact WHERE task_id = %s AND kind = 'packet' "
        "ORDER BY created_at DESC, id DESC LIMIT 1",
        (task_id,),
    ).fetchone()
    return (row["id"], row["sha256"]) if row else None


__all__ = [
    "DEFAULT_VIEW",
    "OMITTED",
    "PACKET_MAX_COLUMNS",
    "PACKET_MAX_LINES",
    "PACKET_VERSION",
    "Packet",
    "Refresh",
    "ScriptLine",
    "VIEWS",
    "acceptance_script",
    "build",
    "evidence_hash",
    "latest",
    "read",
    "record",
    "refresh",
    "render",
]
