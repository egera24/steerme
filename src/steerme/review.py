"""The review record — I-3 ``Review/v1`` (REV1), blind, with AM-003 §5's provenance rule (E1.6).

Normative sources: ``design/interfaces.md`` §4 (``ReviewRequest``/``ReviewResult``/``Finding``; the input
builder has **no field** for the author's rationale; the reviewer is read-only; ``disposition`` is null
in the result), §4.2's dated pointer and **AM-003 §5** (a finding is binding only with a ``file:line``
inside the reviewed diff **and** a reproduction or a violated AC id **and** a one-line reason; otherwise
it is ``advisory`` and cannot block), **AM-001 §6.6** (the review tier per risk class: ``mechanical_only``,
``second_model``, ``code_review``; REV1 runs on **every** change because FR-REV-01 is a MUST), **AM-002
§2/§4/§5** (a recorded ``block`` is binding until the owner disposes of it; a decision names the view and
the review; the review block is a section of the packet), ``design/events.md`` §5.5
(``review.completed``), ``design/state-machine.md`` §4 T-21 ("REV1 ran; findings blockers = 0"), and
``design/E1-handoff-brief.md`` §3 E1.6.

What this module guarantees:

- **The input is blind.** :func:`build_bundle` renders the split diffs (test diff first, AM-001 §3), the
  acceptance criteria, the reviewed lines and the gate records — and nothing else. The task's ``intent``
  prose, the implementer's approach, the attempt records and the raw harness streams are **not fields**
  of the request (``interfaces.md`` §4.2); a test asserts their absence.
- **A finding binds only with evidence.** :func:`validate_findings` checks the citation against the
  reviewed diff's hunks, requires a reproduction or an AC id, and demotes everything else to
  ``advisory`` — recording why. A model's claimed ``blocker`` without a reproduction is not a block.
- **The verdict is computed, not accepted.** ``block`` iff at least one *binding* finding is a blocker
  or a major (AM-001 §6.6: "any REV1 finding at severity P1/P2 must be dispositioned"); a model's claim
  of ``block`` with no binding finding is recorded beside the computed verdict, not instead of it.
- **The record is an artifact and one event.** The ``findings`` artifact holds the ``ReviewResult``
  payload; ``review.completed`` carries its summary; ``approval.review_ref`` names it, so a decision can
  be re-read against the review it rested on. No new table (D-041).
- **A stale review is not a review.** The record holds the sha256 of both diffs it reviewed; a later
  capture with different bytes means the review does not cover the change, and the gate refuses it.

The model call itself is one attempt through the I-1 adapter (``attempt.run_attempt``): the reviewer is
read-only by construction (its settings deny writes), a fresh context (a new process, a new session), and
the attempt carries the same budget discipline as an implement attempt (AM-003 §2).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Any, Callable

import psycopg

from . import artifacts, attempt, drill, eventlog, taxonomy, verify, workspace
from .canonical import canonical_json_bytes, canonical_timestamp
from .refusal import CONFLICT, PROTOCOL, Refusal
from .runtime import Budget, CodingRuntime, StartRequest

#: The review tier names (AM-001 §6.6 / ``taxonomy.REVIEW_TIERS``).
REVIEW_TIERS: tuple[str, ...] = ("mechanical_only", "second_model", "code_review", "human_optional")
#: ``Finding.severity`` (I-3 §4.1). P1/P2 of AM-001 §6.6 are ``blocker``/``major``.
SEVERITIES: tuple[str, ...] = ("blocker", "major", "minor")
#: ``Finding.category`` (I-3 §4.1).
CATEGORIES: tuple[str, ...] = (
    "correctness",
    "security",
    "test_integrity",
    "spec_gap",
    "performance",
    "maintainability",
)
#: ``Finding.evidence_kind`` (AM-003 §5).
EVIDENCE_KINDS: tuple[str, ...] = ("reproduced", "ac_violation", "insufficient_evidence", "advisory")
#: The kinds that may bind (AM-003 §5: "only `reproduced` and `ac_violation` may be `blocker`/binding").
BINDING_KINDS: frozenset[str] = frozenset({"reproduced", "ac_violation"})
#: ``ReviewResult.verdict`` (AM-003 §5).
VERDICTS: tuple[str, ...] = ("approve", "block", "insufficient_evidence")
#: AM-001 §6.6: the severities that must be dispositioned before acceptance where the tier screens.
GATING_SEVERITIES: frozenset[str] = frozenset({"blocker", "major"})

#: The REV1 prompt contract's version (``ReviewResult.prompt_version``). Bump when the bundle's
#: instructions change: two reviews are only comparable when their prompt did not move.
PROMPT_VERSION = "rev1-1"

#: The model's output is one JSON object; this is the whole of the output contract.
_OUTPUT_CONTRACT = """\
Answer with ONE JSON object and nothing else, in this shape:

{"verdict": "approve" | "block" | "insufficient_evidence",
 "findings": [{
   "severity": "blocker" | "major" | "minor",
   "category": "correctness" | "security" | "test_integrity" | "spec_gap" | "performance" | "maintainability",
   "file": "<a path shown under REVIEWED LINES>",
   "line": <an integer line number shown for that path>,
   "claim": "<one sentence: what is wrong>",
   "evidence": "<what in the diff or the tests shows it>",
   "evidence_kind": "reproduced" | "ac_violation" | "insufficient_evidence" | "advisory",
   "reproduction": "<a command and the failure it produces, or empty>",
   "ac_id": <the acceptance-criterion id the change violates, or null>,
   "suggested_fix": "<one sentence, or empty>"
 }]}

Rules that decide what your finding is worth:
- A finding is BLOCKING only if it cites a file and line from REVIEWED LINES, gives a reproduction
  (a command and its observed failure) OR the id of an acceptance criterion it violates, AND states
  the defect in one sentence. Anything else is advisory and cannot block.
- If you cannot decide from this material, set "verdict": "insufficient_evidence" and say what is
  missing in a finding with "evidence_kind": "insufficient_evidence".
- Do not cite a line outside REVIEWED LINES, do not repeat the request, and do not describe changes
  that are not in the diffs.
"""

#: The reviewer's budget (AM-003 §2's role table: reviewer resident 32K). The cumulative cap is the
#: stop against a runaway reviewer; the wall clock is mandatory (D-066).
REVIEW_BUDGET: dict[str, Any] = {
    "wall_s": 900.0,
    "max_cumulative_tokens": 120_000,
    "max_turns": 20,
    "max_resident_tokens": 32_000,
    "no_progress_turns": 10,
}

#: The largest bundle this build will launch. A partial diff is worse than no review: a
#: ``file:line`` could fall outside what was sent, so an over-size review is refused, not truncated.
MAX_BUNDLE_BYTES = 24_000


# ---------------------------------------------------------------------------
# The review tier (AM-001 §6.6)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TierRequirement:
    tier: str
    reason: str

    @property
    def reviewed(self) -> bool:
        """Does this tier read the code for authority? (``mechanical_only`` notes cannot block.)"""
        return self.tier in ("second_model", "code_review")


def required_tier(task: dict[str, Any], *, diff: workspace.DiffSet | None = None) -> TierRequirement:
    """The review tier for this change, with the reason (AM-001 §6.6, D-068).

    The tier never changes the risk tier, the autonomy ceiling, the merge decision or the evidence
    standard; it says **who may block** and whether the code is read for authority. It may only be
    raised later, never lowered — so the fail-up facts win over the diff facts.
    """
    risk = str(task["risk_tier"])
    escalated = task.get("risk_escalated_by")
    if risk in ("RSK3", "RSK4") or escalated:
        return TierRequirement(
            "code_review",
            f"{risk}"
            + (f" (fail-up: {escalated})" if escalated else "")
            + ": the code is read by the owner or a code-reviewer agent (AM-001 §6.6, D-068)",
        )
    if risk == "RSK2":
        return TierRequirement("second_model", "RSK2: a second model screens; findings P1/P2 must be dispositioned")
    if risk == "RSK0":
        return TierRequirement("mechanical_only", "RSK0: the gates decide; REV1 findings are advisory notes")
    # RSK1: mechanical_only is narrow by construction — one file, no test, no dependency manifest and
    # no fail-up trigger. Everything else gets the second model.
    if diff is None:
        return TierRequirement(
            "second_model",
            "RSK1 and no diff is captured yet: the narrow mechanical_only test cannot be applied, so "
            "the reviewer screens (the safe direction)",
        )
    paths = list(diff.files_changed)
    fail_up_tier, triggers = taxonomy.fail_up(paths)
    if fail_up_tier is not None:
        return TierRequirement(
            "code_review",
            f"the diff trips a fail-up trigger ({'; '.join(triggers)}), which raises the tier to "
            f"{fail_up_tier}: a recorded code review is required (AM-001 §6.6 rule 2, AM-002 §5)",
        )
    if len(diff.files_changed) <= 1 and not diff.test_files:
        return TierRequirement(
            "mechanical_only",
            "RSK1 with one file, no test file, no dependency manifest and no fail-up trigger "
            "(AM-001 §6.6)",
        )
    return TierRequirement(
        "second_model",
        f"RSK1 but the diff touches {len(diff.files_changed)} file(s)"
        + (f" including a test ({', '.join(diff.test_files)})" if diff.test_files else "")
        + ": the second model screens (AM-001 §6.6 rule 2)",
    )


# ---------------------------------------------------------------------------
# The reviewed lines: what a finding may cite (AM-003 §5 (a))
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ReviewedLine:
    path: str
    number: int
    text: str

    def render(self) -> str:
        return f"{self.path}:{self.number}"


_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def reviewed_lines(*diffs: str) -> list[ReviewedLine]:
    """Every new-file line a diff adds or keeps, with its number — the citable set.

    A finding may cite only a line the reviewer could see: the hunk's ``+c,d`` range, where context
    (`` ``) and added (``+``) lines consume new-file numbering and removed (``-``) lines do not.
    """
    lines: list[ReviewedLine] = []
    path = ""
    number: int | None = None
    remaining = 0
    for raw in "\n".join(diffs).splitlines():
        if raw.startswith("+++ b/"):
            path = raw[6:].strip()
            number = None
            remaining = 0
            continue
        if raw.startswith("+++ ") or raw.startswith("--- "):
            continue
        match = _HUNK.match(raw)
        if match:
            number = int(match.group(1))
            remaining = int(match.group(2)) if match.group(2) is not None else 1
            continue
        if number is None or remaining <= 0:
            continue
        if raw.startswith("+"):
            lines.append(ReviewedLine(path=path, number=number, text=raw[1:]))
            number += 1
            remaining -= 1
        elif raw.startswith(" "):
            lines.append(ReviewedLine(path=path, number=number, text=raw[1:]))
            number += 1
            remaining -= 1
        # a `-` line consumes no new-file number; `\ No newline` and blanks are ignored
    return lines


def reviewed_index(lines: list[ReviewedLine]) -> dict[str, dict[int, str]]:
    index: dict[str, dict[int, str]] = {}
    for line in lines:
        index.setdefault(line.path, {})[line.number] = line.text
    return index


# ---------------------------------------------------------------------------
# The blind bundle (I-3 §4.2: no field for the author's narrative)
# ---------------------------------------------------------------------------


def _acceptance_criteria(conn: psycopg.Connection, task: dict[str, Any]) -> list[dict[str, Any]]:
    try:
        payload = json.loads(artifacts.read(conn, task["acceptance_ref"]).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return []
    if not isinstance(payload, dict):
        return []
    return [item for item in (payload.get("criteria") or []) if isinstance(item, dict)]


def _gate_lines(gate_set: verify.GateSet | None) -> list[str]:
    if gate_set is None:
        return ["(the verification ladder has not run for this change)"]
    out = [gate_set.render()]
    return out


def build_bundle(
    conn: psycopg.Connection,
    task: dict[str, Any],
    *,
    diff: workspace.DiffSet,
    gate_set: verify.GateSet | None,
    tier: TierRequirement,
    max_findings: int = 20,
) -> str:
    """The reviewer's whole world: diffs (test first), acceptance criteria, cited lines, gate records.

    **No author narrative** (``interfaces.md`` §4.2, FR-REV-01): the request prose, the implementer's
    approach, the attempt records, the plan narrative and the raw streams are not read here. What is
    read is what the change *is* and what was *checked*, which is what a reviewer can verify.
    """
    source_text = artifacts.read(conn, diff.source_ref).decode("utf-8", "replace")
    test_text = artifacts.read(conn, diff.test_ref).decode("utf-8", "replace")
    criteria = _acceptance_criteria(conn, task)
    ac_lines = [
        f"AC-{item.get('id')}: GIVEN {item.get('given')} WHEN {item.get('when')} THEN "
        f"{item.get('then')} SHALL {item.get('shall')}  [check: {item.get('check')}]"
        for item in criteria
    ] or ["(no acceptance criteria are bound to this task)"]
    lines = reviewed_lines(test_text, source_text)
    index = reviewed_index(lines)
    numbered: list[str] = []
    for path in sorted(index):
        numbered.append(f"--- {path}")
        for number in sorted(index[path]):
            numbered.append(f"{number:>5}: {index[path][number]}")
    parts = [
        "You are a code reviewer on a change made by another agent. You did not make it and you are",
        "not told why it was made. Judge only what is below.",
        "",
        f"TASK {task['id']}  class {task['task_class']}  risk {task['risk_tier']}  "
        f"size {task['size_est']}  review tier {tier.tier} ({tier.reason})",
        f"BASE COMMIT {task['base_commit']}  FILES {', '.join(diff.files_changed) or 'none'}",
        "",
        "ACCEPTANCE CRITERIA (the behaviour the change must show):",
        *ac_lines,
        "",
        "TEST DIFF (read this first):",
        test_text.strip() or "(the change touches no test file)",
        "",
        "SOURCE DIFF:",
        source_text.strip() or "(the change touches no source file)",
        "",
        "REVIEWED LINES (new-file numbering — the only lines a finding may cite; `N| text`):",
        *(numbered or ["(nothing to cite)"]),
        "",
        "GATE RECORDS (what was mechanically checked):",
        *_gate_lines(gate_set),
        "",
        f"Return at most {max_findings} findings.",
        _OUTPUT_CONTRACT,
    ]
    bundle = "\n".join(parts)
    if len(bundle.encode("utf-8")) > MAX_BUNDLE_BYTES:
        raise Refusal(
            PROTOCOL,
            f"the review bundle is {len(bundle.encode('utf-8'))} bytes, over the "
            f"{MAX_BUNDLE_BYTES}-byte launch limit",
            detail=(
                "a partial diff cannot be reviewed honestly (a file:line could fall outside it); "
                "split the change, or raise the limit in a reviewed change"
            ),
        )
    return bundle


# ---------------------------------------------------------------------------
# The output: parse, validate, compose (pure functions)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Finding:
    finding_id: str
    severity: str
    category: str
    file: str
    line: int | None
    claim: str
    evidence: str
    evidence_kind: str
    binding: bool
    description_reason: str = ""
    reproduction: str = ""
    ac_id: int | None = None
    suggested_fix: str = ""
    disposition: str | None = None

    @property
    def gating(self) -> bool:
        """Is this finding one the gate must dispose of before acceptance?"""
        return self.binding and self.severity in GATING_SEVERITIES

    def as_payload(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "severity": self.severity,
            "category": self.category,
            "file": self.file,
            "line": self.line,
            "claim": self.claim,
            "evidence": self.evidence,
            "evidence_kind": self.evidence_kind,
            "binding": self.binding,
            "gating": self.gating,
            "reason": self.description_reason,
            "reproduction": self.reproduction,
            "ac_id": self.ac_id,
            "suggested_fix": self.suggested_fix,
            "disposition": self.disposition,
        }

    def render(self) -> str:
        where = f"{self.file}:{self.line}" if self.line is not None else self.file or "(no location)"
        mark = "BINDING" if self.binding else "advisory"
        line = f"{self.severity:<8}{mark:<9}{where:<40}{self.claim[:90]}"
        if self.description_reason and not self.binding:
            line += f"  [{self.description_reason}]"
        return line


def _as_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def _text(value: Any, limit: int = 600) -> str:
    if not isinstance(value, str):
        return ""
    return " ".join(value.split())[:limit]


def parse_result(text: str) -> dict[str, Any]:
    """The reviewer's JSON object, from the last balanced object in its output.

    A model may preface or wrap its answer; the contract is one object, so the last complete object
    wins and a non-JSON answer is a ``protocol`` refusal naming what arrived.
    """
    if not isinstance(text, str) or not text.strip():
        raise Refusal(PROTOCOL, "the reviewer returned nothing: no findings JSON to read")
    candidates: list[str] = []
    fenced = re.findall(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
    candidates.extend(fenced)
    depth = 0
    start = -1
    in_string = False
    escaped = False
    for index, char in enumerate(text):
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char == "{":
            if depth == 0:
                start = index
            depth += 1
        elif char == "}":
            if depth > 0:
                depth -= 1
                if depth == 0 and start >= 0:
                    candidates.append(text[start : index + 1])
    for candidate in reversed(candidates):
        try:
            payload = json.loads(candidate)
        except json.JSONDecodeError:
            continue
        if isinstance(payload, dict):
            return payload
    snippet = " ".join(text.split())[:180]
    raise Refusal(
        PROTOCOL,
        "the reviewer's output carries no findings JSON object",
        detail=f"what arrived (first 180 characters): {snippet}",
    )


def validate_findings(
    raw_findings: list[Any],
    *,
    index: dict[str, dict[int, str]],
    ac_ids: set[int],
) -> tuple[Finding, ...]:
    """Apply AM-003 §5 to every finding the model returned.

    (a) a ``file:line`` inside the reviewed diff, (b) a reproduction or a violated AC id, (c) a
    one-line reason. A finding missing (a) or (b) is ``advisory``; its claimed severity is kept in
    ``severity`` only as the model's claim when it was ``minor`` — a claimed ``blocker``/``major``
    without evidence is recorded as ``advisory`` and cannot block (the demotion reason is recorded).
    """
    findings: list[Finding] = []
    for position, item in enumerate(raw_findings, start=1):
        if not isinstance(item, dict):
            continue
        severity = _text(item.get("severity")).lower()
        if severity not in SEVERITIES:
            severity = "minor"
        category = _text(item.get("category")).lower()
        if category not in CATEGORIES:
            category = "correctness"
        path = _text(item.get("file")).strip().lstrip("/")
        line = _as_int(item.get("line"))
        claim = _text(item.get("claim"))
        evidence = _text(item.get("evidence"))
        kind = _text(item.get("evidence_kind")).lower()
        if kind not in EVIDENCE_KINDS:
            kind = "advisory"
        reproduction = _text(item.get("reproduction"))
        ac_id = _as_int(item.get("ac_id"))
        reason = _text(item.get("reason")) or claim
        reasons: list[str] = []
        if path not in index:
            reasons.append(f"{path or 'no file'!r} is not a reviewed path")
        elif line is None or line not in index[path]:
            reasons.append(f"{path}:{line} is not a reviewed line")
        if kind == "reproduced" and not reproduction:
            reasons.append("evidence_kind reproduced without a reproduction")
        if kind == "ac_violation" and (ac_id is None or ac_id not in ac_ids):
            reasons.append(f"ac_id {ac_id!r} is not an acceptance criterion of this task")
        if not reason:
            reasons.append("no one-line reason")
        binding = not reasons and kind in BINDING_KINDS and severity in GATING_SEVERITIES
        if not binding and not reasons and kind not in BINDING_KINDS and severity in GATING_SEVERITIES:
            # The reviewer's own label decides: a finding it calls advisory cannot block, and the
            # record says why (AM-003 §5: only `reproduced` and `ac_violation` may bind).
            reasons.append(
                f"the reviewer labelled it {kind!r}: it cannot block (AM-003 §5)"
            )
        findings.append(
            Finding(
                finding_id=f"FND-{position:02d}",
                # The model's claimed severity is kept (the record shows what it said) while
                # `binding` carries what AM-003 §5 allows it to do.
                severity=severity,
                category=category,
                file=path,
                line=line,
                claim=claim or "(no claim stated)",
                evidence=evidence,
                evidence_kind=kind,
                binding=binding,
                description_reason="; ".join(reasons),
                reproduction=reproduction,
                ac_id=ac_id,
                suggested_fix=_text(item.get("suggested_fix")),
            )
        )
    return tuple(findings)


def compose_verdict(findings: tuple[Finding, ...], claimed: str | None) -> str:
    """``block`` iff a binding blocker/major exists; otherwise the claim, if it is a valid verdict."""
    if any(finding.gating for finding in findings):
        return "block"
    if claimed in ("approve", "insufficient_evidence"):
        return claimed
    if claimed == "block":
        # A block with nothing binding behind it: AM-003 §5 says it cannot block, so the record says
        # so (the claim is kept in the review record) and the computed verdict stands.
        return "approve"
    return "approve"


# ---------------------------------------------------------------------------
# The record
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ReviewRecord:
    """The ``findings`` artifact's payload — one review, its provenance and its computed verdict."""

    task_id: str
    findings_ref: str
    tier: str
    review_tier: str
    tier_reason: str
    pairing: str | None
    reviewer: str
    reviewer_mode: str
    model_alias: str
    model_version: str
    prompt_version: str
    narrative_included: bool
    findings: tuple[Finding, ...]
    suppressed_count: int
    verdict: str
    claimed_verdict: str | None
    attempt_id: str
    run_id: str
    bundle_ref: str
    bundle_sha256: str
    source_sha256: str
    test_sha256: str
    gate_evidence_ref: str | None
    created_at: str
    implementer_model: str
    implementer_lane: str

    @property
    def binding_findings(self) -> tuple[Finding, ...]:
        return tuple(finding for finding in self.findings if finding.binding)

    @property
    def gating_findings(self) -> tuple[Finding, ...]:
        return tuple(finding for finding in self.findings if finding.gating)

    @property
    def blocked(self) -> bool:
        return self.verdict == "block"

    def counts(self) -> dict[str, int]:
        out = {severity: 0 for severity in SEVERITIES}
        for finding in self.findings:
            out[finding.severity] = out.get(finding.severity, 0) + 1
        return out

    def as_payload(self) -> dict[str, Any]:
        return {
            "review": "REV1",
            "task_id": self.task_id,
            "tier": self.tier,
            "review_tier": self.review_tier,
            "tier_reason": self.tier_reason,
            "pairing": self.pairing,
            "reviewer": self.reviewer,
            "reviewer_mode": self.reviewer_mode,
            "model_alias": self.model_alias,
            "model_version": self.model_version,
            "prompt_version": self.prompt_version,
            "narrative_included": self.narrative_included,
            "verdict": self.verdict,
            "claimed_verdict": self.claimed_verdict,
            "findings": [finding.as_payload() for finding in self.findings],
            "finding_counts": self.counts(),
            "binding_count": len(self.binding_findings),
            "gating_count": len(self.gating_findings),
            "suppressed_count": self.suppressed_count,
            "attempt_id": self.attempt_id,
            "run_id": self.run_id,
            "bundle_ref": self.bundle_ref,
            "bundle_sha256": self.bundle_sha256,
            "findings_ref": self.findings_ref,
            "reviewed": {"source_sha256": self.source_sha256, "test_sha256": self.test_sha256},
            "gate_evidence_ref": self.gate_evidence_ref,
            "created_at": self.created_at,
        }

    def render(self) -> str:
        counts = self.counts()
        lines = [
            f"review        {self.tier}  tier {self.review_tier}  verdict {self.verdict.upper()}"
            + (f"  (claimed {self.claimed_verdict})" if self.claimed_verdict else ""),
            f"reviewer      {self.reviewer}  ({self.reviewer_mode})  model {self.model_alias} "
            f"{self.model_version}  prompt {self.prompt_version}",
            f"narrative     {'INCLUDED' if self.narrative_included else 'none (blind, FR-REV-01)'}",
            f"findings      blocker {counts['blocker']}  major {counts['major']}  minor {counts['minor']}"
            f"  binding {len(self.binding_findings)}  gating {len(self.gating_findings)}",
        ]
        for finding in self.findings:
            lines.append(f"  {finding.render()}")
        lines.append(f"artifact      {self.findings_ref}  ({self.bundle_ref} was the input)")
        return "\n".join(lines)


def get(conn: psycopg.Connection, findings_ref: str) -> ReviewRecord:
    """Read a recorded review by its artifact id, re-hashing the bytes on the way."""
    row = conn.execute("SELECT * FROM artifact WHERE id = %s", (findings_ref,)).fetchone()
    if row is None:
        raise Refusal(CONFLICT, f"review artifact {findings_ref} does not exist")
    if row["kind"] != "findings":
        raise Refusal(CONFLICT, f"artifact {findings_ref} is a {row['kind']!r}, not a review record")
    try:
        payload = json.loads(artifacts.read(conn, findings_ref).decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise Refusal(PROTOCOL, f"review artifact {findings_ref} is not readable JSON: {exc}") from exc
    if not isinstance(payload, dict) or payload.get("review") != "REV1":
        raise Refusal(CONFLICT, f"artifact {findings_ref} is not a REV1 review record")
    findings = tuple(
        Finding(
            finding_id=str(item.get("finding_id") or f"FND-{position:02d}"),
            severity=str(item.get("severity") or "minor"),
            category=str(item.get("category") or "correctness"),
            file=str(item.get("file") or ""),
            line=item.get("line"),
            claim=str(item.get("claim") or ""),
            evidence=str(item.get("evidence") or ""),
            evidence_kind=str(item.get("evidence_kind") or "advisory"),
            binding=bool(item.get("binding")),
            description_reason=str(item.get("reason") or ""),
            reproduction=str(item.get("reproduction") or ""),
            ac_id=item.get("ac_id"),
            suggested_fix=str(item.get("suggested_fix") or ""),
            disposition=item.get("disposition"),
        )
        for position, item in enumerate(
            (item for item in payload.get("findings") or [] if isinstance(item, dict)), start=1
        )
    )
    reviewed = payload.get("reviewed") if isinstance(payload.get("reviewed"), dict) else {}
    return ReviewRecord(
        task_id=str(payload.get("task_id")),
        findings_ref=findings_ref,
        tier=str(payload.get("tier") or "REV1"),
        review_tier=str(payload.get("review_tier") or "second_model"),
        tier_reason=str(payload.get("tier_reason") or ""),
        pairing=payload.get("pairing"),
        reviewer=str(payload.get("reviewer") or ""),
        reviewer_mode=str(payload.get("reviewer_mode") or "agent"),
        model_alias=str(payload.get("model_alias") or ""),
        model_version=str(payload.get("model_version") or ""),
        prompt_version=str(payload.get("prompt_version") or ""),
        narrative_included=bool(payload.get("narrative_included")),
        findings=findings,
        suppressed_count=int(payload.get("suppressed_count") or 0),
        verdict=str(payload.get("verdict") or "approve"),
        claimed_verdict=payload.get("claimed_verdict"),
        attempt_id=str(payload.get("attempt_id") or ""),
        run_id=str(payload.get("run_id") or ""),
        bundle_ref=str(payload.get("bundle_ref") or ""),
        bundle_sha256=str(payload.get("bundle_sha256") or ""),
        source_sha256=str(reviewed.get("source_sha256") or ""),
        test_sha256=str(reviewed.get("test_sha256") or ""),
        gate_evidence_ref=payload.get("gate_evidence_ref"),
        created_at=str(payload.get("created_at") or ""),
        implementer_model=str(payload.get("implementer_model") or ""),
        implementer_lane=str(payload.get("implementer_lane") or ""),
    )


def latest(conn: psycopg.Connection, task_id: str) -> ReviewRecord | None:
    """The task's most recent recorded review, or ``None`` (the gate must then say so)."""
    row = conn.execute(
        "SELECT payload FROM event WHERE task_id = %s AND type = 'review.completed' "
        "ORDER BY seq DESC LIMIT 1",
        (task_id,),
    ).fetchone()
    if row is None:
        return None
    ref = (row["payload"] or {}).get("findings_ref")
    if not isinstance(ref, str) or not ref:
        return None
    try:
        return get(conn, ref)
    except Refusal:
        return None


def covers(record: ReviewRecord, diff: workspace.DiffSet) -> bool:
    """Does this review cover *these* diffs? A re-captured change moves the bytes."""
    return record.source_sha256 == diff.source_sha256 and record.test_sha256 == diff.test_sha256


# ---------------------------------------------------------------------------
# The run: one reviewer attempt, then the record
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ReviewRun:
    record: ReviewRecord
    attempt: attempt.AttemptOutcome
    conclusion: str
    evidence_ref: str = ""


def _implementer(conn: psycopg.Connection, task_id: str) -> tuple[str, str]:
    row = conn.execute(
        "SELECT model_alias, lane_id FROM run WHERE task_id = %s AND harness <> 'none' "
        "ORDER BY started_at, id LIMIT 1",
        (task_id,),
    ).fetchone()
    if row is None:
        return "", ""
    return str(row["model_alias"]), str(row["lane_id"])


def run_review(
    conn: psycopg.Connection,
    task_id: str,
    *,
    config: Any,
    make_runtime: Callable[[str], CodingRuntime],
    model_alias: str,
    lane_id: str,
    worker_id: str,
    budget: Budget | None = None,
    max_findings: int = 20,
    lease_seconds: int = 3600,
    actor_role: str = "reviewer",
) -> ReviewRun:
    """One REV1 review of the task's current change: build, launch, parse, validate, record.

    The caller commits. The reviewer gets a **fresh context** (a new process and session), a
    read-only manifest (the caller's settings deny writes and shells), and the same attempt budget as
    every other attempt (AM-003 §2). Nothing about the implementer's run is in its input.
    """
    if conn.autocommit:
        raise Refusal(CONFLICT, "a review must run inside a transaction (data-model.md §10 invariant 1)")
    task = conn.execute("SELECT * FROM task WHERE id = %s", (task_id,)).fetchone()
    if task is None:
        raise Refusal(CONFLICT, f"task {task_id} does not exist")
    if task["state"] == "closed":
        raise Refusal(CONFLICT, f"task {task_id} is closed; nothing left to review")
    diff = workspace.capture_diff(conn, task_id, config=config)
    gate_set = verify.latest(conn, task_id)
    tier = required_tier(task, diff=diff)
    criteria = _acceptance_criteria(conn, task)
    ac_ids = {int(item["id"]) for item in criteria if isinstance(item.get("id"), int)}
    bundle = build_bundle(conn, task, diff=diff, gate_set=gate_set, tier=tier, max_findings=max_findings)
    bundle_artifact = artifacts.register(
        conn,
        bundle.encode("utf-8"),
        kind="evidence",
        scope="task",
        data_class=task["data_class"],
        media_type="text/plain",
        task_id=task_id,
    )
    runtime = make_runtime(bundle)
    capabilities = runtime.probe()
    claim = drill.start_step(
        conn,
        task_id,
        stage="review",
        kind="review",
        label=f"review: one {capabilities.harness} REV1 pass",
        worker_id=worker_id,
        lease_seconds=lease_seconds,
        harness=capabilities.harness,
        harness_version=capabilities.version,
        harness_sha256=capabilities.exe_sha256,
        lane_id=lane_id,
        model_alias=model_alias,
        workspace_ref=workspace.recorded(conn, task_id).workspace_ref,
        input_ref=bundle_artifact.id,
        policy_action="A5",
        policy_actor=f"agent:{actor_role}",
    )
    budget = budget or Budget(**REVIEW_BUDGET)
    request = StartRequest(
        workspace_path_ref=str(workspace.recorded(conn, task_id).path),
        branch=workspace.recorded(conn, task_id).branch,
        base_commit=workspace.recorded(conn, task_id).base_commit,
        instruction_ref=bundle_artifact.id,
        role=actor_role,
        model_alias=model_alias,
        lane_id=lane_id,
        budget=budget,
        permission_mode="deny",
    )
    outcome = attempt.run_attempt(
        conn,
        claim,
        runtime=runtime,
        request=request,
        worker_id=worker_id,
        approach=(
            f"REV1 blind review (prompt {PROMPT_VERSION}): the split diffs, the acceptance criteria and "
            f"the gate records; no author narrative"
        ),
        source_diff_sha=diff.source_sha256,
        test_diff_sha=diff.test_sha256,
        files_touched=list(diff.files_changed),
    )
    if outcome.stop_reason != attempt.FINISHED or outcome.exit_code not in (0, None):
        raise Refusal(
            PROTOCOL,
            f"the review attempt {outcome.attempt_id} ended {outcome.stop_reason}"
            + (f" (exit {outcome.exit_code})" if outcome.exit_code is not None else "")
            + ": no review record was written",
            detail="the attempt's record and raw stream hold what the harness said; re-run the review",
        )
    payload = parse_result(outcome.final_text)
    claimed = payload.get("verdict")
    claimed = claimed if claimed in VERDICTS else None
    findings = validate_findings(
        [item for item in (payload.get("findings") or []) if isinstance(item, dict)],
        index=reviewed_index(reviewed_lines(
            artifacts.read(conn, diff.test_ref).decode("utf-8", "replace"),
            artifacts.read(conn, diff.source_ref).decode("utf-8", "replace"),
        )),
        ac_ids=ac_ids,
    )
    verdict = compose_verdict(findings, claimed)
    implementer_model, implementer_lane = _implementer(conn, task_id)
    record = ReviewRecord(
        task_id=task_id,
        findings_ref="",
        tier="REV1",
        review_tier=tier.tier,
        tier_reason=tier.reason,
        pairing=None,
        reviewer=f"agent:{actor_role}",
        reviewer_mode="agent",
        model_alias=model_alias,
        model_version=capabilities.version,
        prompt_version=PROMPT_VERSION,
        narrative_included=False,
        findings=findings,
        suppressed_count=max(0, len(payload.get("findings") or []) - max_findings),
        verdict=verdict,
        claimed_verdict=claimed,
        attempt_id=outcome.attempt_id,
        run_id=outcome.run_id,
        bundle_ref=bundle_artifact.id,
        bundle_sha256=bundle_artifact.sha256,
        source_sha256=diff.source_sha256,
        test_sha256=diff.test_sha256,
        gate_evidence_ref=gate_set.evidence_ref if gate_set else None,
        created_at=canonical_timestamp(datetime.now(UTC)),
        implementer_model=implementer_model,
        implementer_lane=implementer_lane,
    )
    recorded = record_review(conn, record, data_class=task["data_class"])
    return ReviewRun(record=recorded, attempt=outcome, conclusion=collect_conclusion(recorded))


def collect_conclusion(record: ReviewRecord) -> str:
    """One line an operator can read: what the review decided and why."""
    if record.verdict == "block":
        return (
            f"REV1 blocks: {len(record.gating_findings)} binding finding(s) at blocker/major; "
            "the change needs a repair or the owner's disposition (AM-002 §5)"
        )
    if record.verdict == "insufficient_evidence":
        return "REV1 could not decide from the material; it goes to the owner's packet, not a repair"
    advisory = [finding for finding in record.findings if not finding.binding]
    if advisory:
        return (
            f"REV1 approves with {len(advisory)} advisory finding(s): they cannot block or send the "
            "change back (AM-003 §5)"
        )
    return "REV1 approves: no findings"


def record_review(
    conn: psycopg.Connection, record: ReviewRecord, *, data_class: str = "internal"
) -> ReviewRecord:
    """Write the ``findings`` artifact and its ``review.completed`` event. The caller commits."""
    artifact = artifacts.register(
        conn,
        canonical_json_bytes(record.as_payload()),
        kind="findings",
        scope="task",
        data_class=data_class,
        media_type="application/json",
        task_id=record.task_id,
    )
    counts = record.counts()
    eventlog.append(
        conn,
        type="review.completed",
        actor=record.reviewer,
        data_class=data_class,
        task_id=record.task_id,
        payload={
            "tier": record.tier,
            "pairing": record.pairing,
            "review_tier": record.review_tier,
            "reviewer_mode": record.reviewer_mode,
            "model": record.model_alias,
            "version": record.model_version,
            "prompt_version": record.prompt_version,
            "verdict": record.verdict,
            "claimed_verdict": record.claimed_verdict,
            "findings": counts,
            "binding": len(record.binding_findings),
            "gating": len(record.gating_findings),
            "findings_ref": artifact.id,
            "narrative_present": record.narrative_included,
            "attempt_id": record.attempt_id,
            "reviewed": {
                "source_sha256": record.source_sha256,
                "test_sha256": record.test_sha256,
            },
        },
    )
    return replace(record, findings_ref=artifact.id)


__all__ = [
    "BINDING_KINDS",
    "CATEGORIES",
    "EVIDENCE_KINDS",
    "Finding",
    "GATING_SEVERITIES",
    "MAX_BUNDLE_BYTES",
    "PROMPT_VERSION",
    "REVIEW_BUDGET",
    "REVIEW_TIERS",
    "ReviewRecord",
    "ReviewRun",
    "SEVERITIES",
    "TierRequirement",
    "VERDICTS",
    "build_bundle",
    "collect_conclusion",
    "compose_verdict",
    "covers",
    "get",
    "latest",
    "parse_result",
    "record_review",
    "required_tier",
    "reviewed_index",
    "reviewed_lines",
    "run_review",
    "validate_findings",
]
