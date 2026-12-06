"""The acceptance-criteria grammar validator (``design/task-taxonomy.md`` §6.2–§6.4).

The grammar exists so that V5 has something mechanical to map to: a task whose acceptance criteria
cannot be bound to a check is refused at intake instead of discovered as "done but wrong" at review
(§6.1, D-038). This module parses and validates; it decides nothing about readiness — `intake`
turns a grammar failure into `RQ-09` naming the offending AC.

Grammar (§6.2), required per AC: ``id``, ``given``, ``when``, ``then`` (an observable), ``shall``
(an expected value), one ``check:`` binding. Optional: ``env``, ``timeout``, ``judge`` (required for
``human:``), ``rationale``.

Validation (§6.4) is mechanical: one executable binding per task; bindings from the closed set;
forbidden wording; a ``human:`` binding needs a judge and a rubric of at most three lines with an
explicit "fails if"; every failure names the offending AC.

Rule 6 (``ac_self_referential``) is a *diff-time* rule — it needs the diff, which intake does not
have — so it is deliberately not implemented here; `autonomus.verify` owns it in E1.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

BINDING_KINDS: tuple[str, ...] = ("exec", "assertion", "static", "diff", "probe", "human")
EXECUTABLE_BINDINGS: frozenset[str] = frozenset({"exec", "assertion", "static", "diff"})
NON_EXECUTABLE_BINDINGS: frozenset[str] = frozenset({"probe", "human"})

#: §6.4 rule 5. Each entry is (word, the rewrite the validator suggests).
FORBIDDEN_WORDING: dict[str, str] = {
    "better": "name the value that changes, e.g. 'the p95 latency is at most 200 ms'",
    "cleaner": "name the rule that is satisfied, e.g. 'lint rule no-unused-vars passes'",
    "improved": "state the measured before and after",
    "reasonable": "state the bound or the allowed set",
    "appropriate": "state the exact value or range",
    "robust": "name the failure the code survives and the check that shows it",
    "maintainable": "name the static rule or the metric that is checked",
}

#: A "measurable predicate" in the same sentence makes a forbidden adjective acceptable; without
#: one the adjective is an aspiration the gate cannot check.
_MEASURABLE = re.compile(r"(\d|<=|>=|==|!=|%|\bms\b|\bcount\b|\bexit code\b|\bpasses\b|\bfails\b)", re.IGNORECASE)

#: What makes a THEN an observable rather than prose (§6.2: a value, an exit code, a file state, a
#: log line, a diff shape). The list is deliberately generous: the design's own worked examples
#: ("no previously passing test SHALL fail", "the flag SHALL be described with its default") are
#: observables without a digit, and a `human:` criterion is judged, not counted. The mechanical
#: guarantee that a criterion is checkable comes from its binding (§6.4 rule 1), not from this list.
_OBSERVABLE = re.compile(
    r"(\d|`|exit code|exits?|returns?|prints?|writes?|raises?|contains?|equals?|matches?|"
    r"status|file|log|diff|count|byte|line|pass|fail|unchanged|same|absent|present|delete|"
    r"skip|named|described|listed|documented|removed|added)",
    re.IGNORECASE,
)

_AC_START = re.compile(r"^\s*AC-(\d+)\s*:\s*(.*)$", re.DOTALL)
_ATTRIBUTE = re.compile(
    r"(?:^|\s)(check|env|timeout|judge|rationale)\s*:\s*(.*?)(?=\s+(?:check|env|timeout|judge|rationale)\s*:|$)",
    re.DOTALL,
)
_KEYWORD = re.compile(r"\b(GIVEN|WHEN|THEN|SHALL)\b")


@dataclass(frozen=True)
class Check:
    kind: str
    value: str

    @property
    def executable(self) -> bool:
        return self.kind in EXECUTABLE_BINDINGS


@dataclass(frozen=True)
class AcceptanceCriterion:
    id: int
    given: str
    when: str
    then: str
    shall: str
    check: Check
    env: str | None = None
    timeout_s: int | None = None
    judge: str | None = None
    rationale: str | None = None
    raw: str = ""

    def binding_text(self) -> str:
        return f"{self.check.kind}:{self.check.value}"


@dataclass(frozen=True)
class GrammarError:
    ac_id: int | None
    rule: str
    message: str
    suggestion: str | None = None

    def render(self) -> str:
        where = f"AC-{self.ac_id}" if self.ac_id is not None else "acceptance criteria"
        line = f"{where}: {self.message}"
        if self.suggestion:
            line += f" — suggested: {self.suggestion}"
        return line


@dataclass(frozen=True)
class AcceptanceSet:
    criteria: tuple[AcceptanceCriterion, ...]
    errors: tuple[GrammarError, ...]

    @property
    def ok(self) -> bool:
        return not self.errors

    @property
    def executable_count(self) -> int:
        return sum(1 for item in self.criteria if item.check.executable)

    @property
    def has_executable_binding(self) -> bool:
        return self.executable_count > 0

    @property
    def first_error(self) -> GrammarError | None:
        return self.errors[0] if self.errors else None

    def executable_ids(self) -> tuple[int, ...]:
        return tuple(item.id for item in self.criteria if item.check.executable)


def _split_blocks(text: str) -> list[tuple[int, str]]:
    """Split the input into (id, block) pairs on ``AC-<n>:`` markers."""
    starts = [match.start() for match in re.finditer(r"(?m)^\s*AC-\d+\s*:", text)]
    if not starts:
        return []
    blocks: list[tuple[int, str]] = []
    for index, start in enumerate(starts):
        end = starts[index + 1] if index + 1 < len(starts) else len(text)
        block = text[start:end].strip()
        match = _AC_START.match(block)
        if match is None:  # pragma: no cover - _split_blocks matched the same pattern
            continue
        blocks.append((int(match.group(1)), match.group(2)))
    return blocks


def _attributes(block: str) -> tuple[str, dict[str, str]]:
    """Return (body-without-attributes, attributes)."""
    attributes: dict[str, str] = {}
    for match in _ATTRIBUTE.finditer(block):
        attributes[match.group(1)] = match.group(2).strip().rstrip(",;")
    body = _ATTRIBUTE.sub(" ", block).strip()
    return body, attributes


def _keywords(body: str) -> dict[str, str]:
    """Split the body on GIVEN / WHEN / THEN / SHALL, in order."""
    matches = list(_KEYWORD.finditer(body))
    parts: dict[str, str] = {}
    for index, match in enumerate(matches):
        keyword = match.group(1).upper()
        end = matches[index + 1].start() if index + 1 < len(matches) else len(body)
        parts[keyword] = body[match.end() : end].strip()
    return parts


def _suggestion_for(text: str) -> str | None:
    lowered = text.lower()
    for word, suggestion in FORBIDDEN_WORDING.items():
        if re.search(rf"\b{word}\b", lowered) and not _MEASURABLE.search(text):
            return suggestion
    return None


def parse(texts: list[str] | tuple[str, ...]) -> AcceptanceSet:
    """Parse and validate a task's acceptance criteria.

    ``texts`` is either one criterion per item or a single multi-line block. Grammar problems are
    returned as `GrammarError`s, never raised: the caller decides whether they are a refusal.
    """
    if not isinstance(texts, (list, tuple)) or not all(isinstance(item, str) for item in texts):
        raise TypeError("acceptance criteria must be a list of strings")
    if not texts:
        return AcceptanceSet((), (GrammarError(None, "rule-1", "no acceptance criterion was supplied"),))

    text = "\n".join(texts)
    blocks = _split_blocks(text)
    if not blocks:
        return AcceptanceSet(
            (),
            (
                GrammarError(
                    None,
                    "rule-1",
                    "no criterion matches 'AC-<n>: GIVEN … WHEN … THEN … SHALL … check: …'",
                    "write one AC per line in the §6.2 grammar",
                ),
            ),
        )

    criteria: list[AcceptanceCriterion] = []
    errors: list[GrammarError] = []
    seen: set[int] = set()

    for ac_id, block in blocks:
        raw = f"AC-{ac_id}: {block}".strip()
        if ac_id in seen:
            errors.append(GrammarError(ac_id, "rule-1", "duplicate acceptance-criterion id"))
            continue
        seen.add(ac_id)

        body, attributes = _attributes(block)
        parts = _keywords(body)
        missing = [word for word in ("GIVEN", "WHEN", "THEN", "SHALL") if not parts.get(word)]
        if missing:
            errors.append(
                GrammarError(
                    ac_id,
                    "rule-1",
                    f"missing {', '.join(missing)}",
                    "the required shape is GIVEN … WHEN … THEN … SHALL … check: <binding>",
                )
            )
            continue

        then = parts["THEN"]
        shall = parts["SHALL"]
        combined = f"{then} {shall}"
        if not _OBSERVABLE.search(combined):
            errors.append(
                GrammarError(
                    ac_id,
                    "rule-1",
                    "THEN/SHALL name no observable (a value, an exit code, a file state, a log line "
                    "or a diff shape)",
                    "e.g. 'the process exit code SHALL be 0' or 'the response body SHALL contain "
                    "'ok''",
                )
            )
        suggestion = _suggestion_for(combined)
        if suggestion:
            errors.append(
                GrammarError(
                    ac_id,
                    "rule-5",
                    "forbidden wording in THEN/SHALL without a measurable predicate",
                    suggestion,
                )
            )

        check_text = attributes.get("check")
        if not check_text:
            errors.append(
                GrammarError(
                    ac_id,
                    "rule-1",
                    "no check: binding",
                    "add 'check: exec:<command>', 'assertion:<test-file>::<test-id>', "
                    "'static:<rule-id>' or 'diff:<predicate>'",
                )
            )
            continue
        kind, _, value = check_text.partition(":")
        kind = kind.strip().lower()
        value = value.strip()
        if kind not in BINDING_KINDS:
            errors.append(
                GrammarError(
                    ac_id,
                    "rule-2",
                    f"binding kind {kind!r} is not one of {', '.join(BINDING_KINDS)}",
                )
            )
            continue
        if not value:
            errors.append(GrammarError(ac_id, "rule-2", f"the {kind}: binding has no value"))
            continue

        timeout_s: int | None = None
        if "timeout" in attributes:
            try:
                timeout_s = int(attributes["timeout"])
            except ValueError:
                errors.append(GrammarError(ac_id, "rule-2", "timeout is not an integer number of seconds"))
                timeout_s = None
            else:
                if timeout_s <= 0:
                    errors.append(GrammarError(ac_id, "rule-2", "timeout must be a positive number of seconds"))

        judge = attributes.get("judge")
        if kind == "human":
            if not judge:
                errors.append(
                    GrammarError(ac_id, "rule-4", "a human: binding needs a 'judge:' role")
                )
            rubric_lines = [line for line in value.splitlines() if line.strip()]
            if len(rubric_lines) > 3:
                errors.append(
                    GrammarError(ac_id, "rule-4", "the human rubric is longer than three lines")
                )
            if "fails if" not in value.lower():
                errors.append(
                    GrammarError(
                        ac_id,
                        "rule-4",
                        "the human rubric has no explicit 'fails if' sentence",
                    )
                )

        criteria.append(
            AcceptanceCriterion(
                id=ac_id,
                given=parts["GIVEN"],
                when=parts["WHEN"],
                then=then,
                shall=shall,
                check=Check(kind=kind, value=value),
                env=attributes.get("env"),
                timeout_s=timeout_s,
                judge=judge,
                rationale=attributes.get("rationale"),
                raw=raw,
            )
        )

    if criteria and not any(item.check.executable for item in criteria):
        ids = ", ".join(f"AC-{item.id}" for item in criteria)
        errors.append(
            GrammarError(
                None,
                "rule-1",
                f"no executable binding: every criterion ({ids}) is human: or probe:",
                "bind at least one criterion to exec:, assertion:, static: or diff: (§6.4 rule 1)",
            )
        )

    return AcceptanceSet(tuple(criteria), tuple(errors))


def suggested_observable(criterion_then: str) -> str:
    """A rewrite hint for an unmechanisable THEN (used in the RQ-09 record)."""
    if _OBSERVABLE.search(criterion_then):
        return "bind the observable to exec:, assertion:, static: or diff:"
    return "replace the prose with a value, an exit code, a file state or a diff shape"
