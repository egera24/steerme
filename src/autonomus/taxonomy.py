"""The task taxonomy, readiness contract and coded refusals — one place.

Normative sources (planning workspace ``Autonomus System``):

- ``design/task-taxonomy.md`` §2 the enumerations, §3.2 the fourteen classes,
  §3.3 the verification profiles, §4.1 the seven readiness fields, §4.2 the readiness
  states, §4.3 the one clarification round, §5.1 the size classes and the XL rule,
  §7.1 ``RQ-01``…``RQ-11``, §7.2 ``ESC-01``…``ESC-10``, §8.2 the fail-up triggers;
- ``design/data-model.md`` §2.3 the enums the store checks;
- D-035 (class set, seven-field gate), D-038 (AC grammar), D-041 (no eighth table).

This module holds data only. It decides nothing: `autonomus.intake` applies the rules. Keeping
the numbers, names and codes here — and only here — is what "the 11 refusal and 10 escalation
codes are emitted from one place" means: every refusal record is built from `REFUSALS`, so a
code cannot be invented in a caller or spelled two ways.

Nothing in this module reads the store, the clock or the configuration, so the whole taxonomy is
testable without a database.
"""

from __future__ import annotations

from dataclasses import dataclass
from fnmatch import fnmatchcase

# ---------------------------------------------------------------------------
# Enumerations (task-taxonomy.md §2; data-model.md §2.3)
# ---------------------------------------------------------------------------

TASK_CLASSES_ALL: tuple[str, ...] = tuple(f"TC-{n:02d}" for n in range(1, 15))

ADMISSION_PATHS: tuple[str, ...] = ("auto", "triage", "refuse")

RISK_TIERS: tuple[str, ...] = ("RSK0", "RSK1", "RSK2", "RSK3", "RSK4")
_RISK_RANK: dict[str, int] = {tier: index for index, tier in enumerate(RISK_TIERS)}

SIZES: tuple[str, ...] = ("S", "M", "L", "XL")

DATA_CLASSES: tuple[str, ...] = ("public", "internal", "confidential", "restricted")
DEFAULT_DATA_CLASS = "confidential"

DELIVERY_TARGETS: tuple[str, ...] = ("github-public-ruleset", "local-only")
#: The store spells the enum with underscores (data-model.md §2.3); the request may use either.
DELIVERY_TARGET_ALIASES: dict[str, str] = {
    "github-public-ruleset": "github_public_ruleset",
    "github_public_ruleset": "github_public_ruleset",
    "local-only": "local_only",
    "local_only": "local_only",
}

READINESS_STATES: tuple[str, ...] = ("READY", "READY-BY-TRIAGE", "ASK", "REFUSE")

VERIFICATION_PROFILE_NAMES: tuple[str, ...] = (
    "VF-doc",
    "VF-test",
    "VF-code",
    "VF-contract",
    "VF-review",
)

REVIEW_TIERS: tuple[str, ...] = ("mechanical_only", "second_model", "code_review", "human_optional")

#: task-taxonomy.md §4.4 — the closed set of declared ambiguity classes (an unknown one is not a fact).
AMBIGUITY_CLASSES: tuple[str, ...] = ("AMB-1", "AMB-2", "AMB-3", "AMB-4", "AMB-5")


def risk_rank(tier: str) -> int:
    """The ordering of a risk tier; an unknown tier is a caller bug, never coerced."""
    try:
        return _RISK_RANK[tier]
    except KeyError:
        raise ValueError(f"{tier!r} is not one of {RISK_TIERS}") from None


# ---------------------------------------------------------------------------
# The fourteen classes (task-taxonomy.md §3.2) and §3.3 verification profiles
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TaskClass:
    code: str
    name: str
    admission_path: str  # auto | triage | refuse
    tier_min: str | None  # baseline range: the floor the effect may not go below
    tier_max: str | None
    verification_profile: str
    v1: str  # the "v1 handling" cell, verbatim in substance
    refusal_code: str | None  # set only for the three refuse classes and their codes
    definition: str


TASK_CLASS: dict[str, TaskClass] = {
    "TC-01": TaskClass(
        "TC-01",
        "Bug fix with reproduction",
        "auto",
        "RSK1",
        "RSK2",
        "VF-code",
        "Accepted",
        None,
        "A failing behaviour has a reproduction or a failing test that passes after the change",
    ),
    "TC-02": TaskClass(
        "TC-02",
        "Test-only addition",
        "auto",
        "RSK1",
        "RSK1",
        "VF-test",
        "Accepted",
        None,
        "Touches only test files/paths; no production file changes",
    ),
    "TC-03": TaskClass(
        "TC-03",
        "Docs / comments",
        "auto",
        "RSK0",
        "RSK1",
        "VF-doc",
        "Accepted",
        None,
        "Touches only documentation paths and code comments",
    ),
    "TC-04": TaskClass(
        "TC-04",
        "Behaviour-preserving refactor",
        "auto",
        "RSK1",
        "RSK2",
        "VF-code",
        "Accepted",
        None,
        "Full suite green before and after; no public-contract change",
    ),
    "TC-05": TaskClass(
        "TC-05",
        "Dependency patch/minor update",
        "auto",
        "RSK2",
        "RSK3",
        "VF-code",
        "Accepted only patch/minor; a major bump is TC-05M",
        None,
        "One dependency family, version delta within the same major; lockfile changes",
    ),
    "TC-05M": TaskClass(
        "TC-05M",
        "Major dependency update (sub-class of TC-05)",
        "triage",
        "RSK3",
        "RSK3",
        "VF-code",
        "Accepted at L1 after owner triage",
        None,
        "A version delta across a major; inherits triage and RSK3",
    ),
    "TC-06": TaskClass(
        "TC-06",
        "Bounded feature",
        "auto",
        "RSK2",
        "RSK2",
        "VF-code",
        "Accepted",
        None,
        "One contract, at most 10 files, acceptance checks already exist",
    ),
    "TC-07": TaskClass(
        "TC-07",
        "Schema / data migration",
        "triage",
        "RSK3",
        "RSK3",
        "VF-contract",
        "Accepted at L1 after owner triage",
        None,
        "Changes stored data shape or an index; includes a down-path",
    ),
    "TC-08": TaskClass(
        "TC-08",
        "Incident hotfix",
        "triage",
        "RSK3",
        "RSK3",
        "VF-code",
        "Accepted at L1, time-boxed",
        None,
        "Restores a stated failing behaviour under a time box",
    ),
    "TC-09": TaskClass(
        "TC-09",
        "Repo-wide mechanical rename",
        "triage",
        "RSK1",
        "RSK2",
        "VF-code",
        "Accepted, tool-first, single review",
        None,
        "Deterministic symbol/path transform; no semantic change intended",
    ),
    "TC-10": TaskClass(
        "TC-10",
        "Review-only",
        "auto",
        "RSK0",
        "RSK0",
        "VF-review",
        "Accepted; no delivery path",
        None,
        "Reads a diff or a repository and produces findings; changes nothing",
    ),
    "TC-11": TaskClass(
        "TC-11",
        "Architecture / design change",
        "refuse",
        "RSK3",
        "RSK3",
        "VF-contract",
        "RQ-01 → escalate to the owner as a project",
        "RQ-01",
        "Structural, more than one contract, or an ADR is the deliverable",
    ),
    "TC-12": TaskClass(
        "TC-12",
        "Performance work",
        "refuse",
        "RSK3",
        "RSK3",
        "VF-code",
        "RQ-01 until a measurement exists",
        "RQ-01",
        "A latency/throughput target with no harness that measures it",
    ),
    "TC-13": TaskClass(
        "TC-13",
        "Security-sensitive change",
        "refuse",
        "RSK4",
        "RSK4",
        "VF-review",
        "RQ-05 → ESC-06 / expert; RSK4 never executes",
        "RQ-05",
        "Touches auth, crypto, secrets, permissions or a trust boundary",
    ),
    "TC-14": TaskClass(
        "TC-14",
        "Ambiguous product feature",
        "refuse",
        None,
        None,
        "VF-review",
        "RQ-03 until specified, then re-intake",
        "RQ-03",
        "Intent unclear or contested; no verifiable outcome",
    ),
}


@dataclass(frozen=True)
class VerificationProfile:
    name: str
    required_gates: tuple[str, ...]
    note: str


VERIFICATION_PROFILE: dict[str, VerificationProfile] = {
    "VF-doc": VerificationProfile(
        "VF-doc", ("V1", "doc-link-check", "V6-if-tests-touched"), "Cheapest; still blocks on V1"
    ),
    "VF-test": VerificationProfile(
        "VF-test",
        ("V1", "V4", "V6", "V8-diff-coverage", "assertion-count"),
        "The class whose whole point is test quality",
    ),
    "VF-code": VerificationProfile(
        "VF-code", ("V1", "V2", "V3", "V4", "V5", "V6", "V8", "V9", "V12-sampled"), "The default change profile"
    ),
    "VF-contract": VerificationProfile(
        "VF-contract",
        ("VF-code", "V10-contract", "V10-migration", "V5-on-every-AC"),
        "Any change to a published contract",
    ),
    "VF-review": VerificationProfile(
        "VF-review", (), "No gate runs; findings schema only; produces no change"
    ),
}


def profile_for(task_class: str) -> VerificationProfile:
    entry = TASK_CLASS.get(task_class)
    if entry is None:
        raise KeyError(task_class)
    return VERIFICATION_PROFILE[entry.verification_profile]


# ---------------------------------------------------------------------------
# The seven readiness fields (task-taxonomy.md §4.1) and the four states (§4.2)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ReadinessField:
    field_id: str
    name: str
    required_content: str
    predicate: str
    missing_code: str
    #: True when the field can only be supplied by the requester/owner, so an absent value is a
    #: clarification question; false when the platform can refuse mechanically.
    answerable: bool


READINESS_FIELDS: tuple[ReadinessField, ...] = (
    ReadinessField(
        "F1",
        "Class + intent",
        "One class from §3 and one sentence naming a verifiable outcome",
        "the class is in the closed set and the sentence contains an observable, not an aspiration",
        "RQ-02",
        False,
    ),
    ReadinessField(
        "F2",
        "Acceptance criteria as checks",
        "at least one acceptance criterion in the §6 grammar with a `check:` binding",
        "the grammar validates and at least one binding is exec, assertion, static or diff",
        "RQ-09",
        False,
    ),
    ReadinessField(
        "F3",
        "Current-behaviour evidence",
        "for TC-01/TC-08 a repro, a failing test, a log or a screenshot; otherwise `n/a-new`",
        "the field is non-empty and holds either a repro artefact or the explicit n/a-new token",
        "RQ-02",
        True,
    ),
    ReadinessField(
        "F4",
        "Repository, base commit, access",
        "repository id, base SHA, access mechanism and baseline green or an explicit known-failing list",
        "the SHA resolves and the baseline state is `green` or `listed-failures`",
        "RQ-07",
        False,
    ),
    ReadinessField(
        "F5",
        "Verification contract",
        "exact commands, environment, timeout per command and the expressible skipped outcome",
        "every command exists in the profile and is runnable in the declared environment",
        "RQ-10",
        False,
    ),
    ReadinessField(
        "F6",
        "Risk tier, constraints, non-goals, rollback",
        "proposed tier with its reason, what must not change, and how the change is reverted",
        "the tier is one of RSK0–RSK4 and a rollback path is named",
        "RQ-02",
        True,
    ),
    ReadinessField(
        "F7",
        "Owner, decision rights, budget",
        "named human owner, who may approve what, cost cap, wall-clock cap, human-minute cap, stop rule",
        "all four caps present and non-null and the owner is a named human",
        "RQ-02",
        False,
    ),
)

FIELD_IDS: tuple[str, ...] = tuple(field.field_id for field in READINESS_FIELDS)
ANSWERABLE_FIELDS: frozenset[str] = frozenset(
    {field.field_id for field in READINESS_FIELDS if field.answerable} | {"F6-rollback"}
)

#: §4.2 — the four states are computed, never chosen.
READINESS_STATE_MEANING: dict[str, str] = {
    "READY": "all seven fields present, class admission = auto; enters the queue at its tier ceiling",
    "READY-BY-TRIAGE": "all seven fields present, class admission = triage; an owner triage item",
    "ASK": "exactly 1–2 fields missing, each answerable from the requester or the repository",
    "REFUSE": "a field that cannot be answered, class admission = refuse, size XL, or an RSK4 effect",
}

#: §4.3 — one round, at most three questions, each with a default and the cost of being wrong.
MAX_CLARIFICATION_QUESTIONS = 3
MAX_CLARIFICATION_ROUNDS = 1


# ---------------------------------------------------------------------------
# Sizes (task-taxonomy.md §5.1) and decomposition (§5.3)
# ---------------------------------------------------------------------------

SIZE_MAX_FILES = {"S": 1, "M": 10, "L": 20}
SIZE_MAX_LINES = {"S": 50, "M": 400, "L": 800}
SIZE_MAX_CONTRACTS = {"S": 0, "M": 1, "L": 1}
XL_RULE = "more than 20 files, more than 800 changed lines, or 2+ independent contracts"
MAX_DECOMPOSITION_UNITS = 7
MAX_DECOMPOSITION_DEPTH = 3


def size_for(*, files: int, changed_lines: int, contracts: int) -> str:
    """The smallest size class that holds the estimate; any single trigger makes it XL."""
    if files > SIZE_MAX_FILES["L"] or changed_lines > SIZE_MAX_LINES["L"]:
        return "XL"
    if contracts >= 2:
        return "XL"
    if files <= SIZE_MAX_FILES["S"] and changed_lines <= SIZE_MAX_LINES["S"] and contracts <= SIZE_MAX_CONTRACTS["S"]:
        return "S"
    if files <= SIZE_MAX_FILES["M"] and changed_lines <= SIZE_MAX_LINES["M"] and contracts <= SIZE_MAX_CONTRACTS["M"]:
        return "M"
    return "L"


# ---------------------------------------------------------------------------
# Risk tier: the class baseline (§3.2) and the mechanical fail-up (§8.2)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FailUpTrigger:
    name: str
    patterns: tuple[str, ...]
    tier: str
    consequence: str


#: §8.2, in evaluation order. The first match is the one recorded; the highest tier wins.
FAIL_UP_PATH_TRIGGERS: tuple[FailUpTrigger, ...] = (
    FailUpTrigger(
        "security-sensitive path",
        ("auth/**", "crypto/**", "secrets/**", "**/permission*", "**/*.pem", "**/*.key"),
        "RSK4",
        "RQ-05 / TC-13; expert review; the change does not execute",
    ),
    FailUpTrigger(
        "CI or hooks",
        (".github/**", "ci/**", ".git/hooks/**", "**/workflows/*.yml", "**/workflows/*.yaml"),
        "RSK3",
        "A9 policy gate; ESC-06 if the platform's own gates are touched",
    ),
    FailUpTrigger(
        "agent or policy configuration",
        (
            "AGENTS.md",
            "**/AGENTS.md",
            "prompts/**",
            "**/prompts/**",
            "**/lanes.yaml",
            "**/lanes.yml",
            # task-taxonomy.md §8.2 names "policy files" explicitly; data-model.md §5 lists the
            # configuration records, so every one of them is a policy change and not an edit.
            "config/**",
            "**/policy.yaml",
            "**/autonomy.yaml",
            "**/roles.yaml",
            "**/verification-profiles.yaml",
            "**/isolation.yaml",
            "**/canary.yaml",
            "**/projects.yaml",
            "**/context.yaml",
        ),
        "RSK3",
        "A9 policy gate; never self-approved",
    ),
    FailUpTrigger(
        "schema or migration",
        ("migrations/**", "**/[0-9][0-9][0-9][0-9]_*.sql", "**/*.schema.sql", "**/schema/**"),
        "RSK3",
        "TC-07 triage; down-path rehearsal required",
    ),
    FailUpTrigger(
        "dependency manifest or lockfile",
        (
            "**/uv.lock",
            "**/poetry.lock",
            "**/package-lock.json",
            "**/pnpm-lock.yaml",
            "**/yarn.lock",
            "**/Cargo.lock",
            "**/go.sum",
            "**/requirements*.txt",
            "**/pyproject.toml",
            "**/package.json",
            "**/Dockerfile",
            "Dockerfile",
        ),
        "RSK2",
        "TC-05 route; a major bump or a new licence raises to RSK3",
    ),
)

#: A trigger that carries no tier change but changes what the gates must look at (§8.2).
BLOCKING_TRIGGERS: dict[str, str] = {
    "test deletion/skip/xfail/snapshot rewrite": "blocks on V6 (ESC-02 if unreasoned)",
    "file the request declared out of scope": "ESC-08 (contract discovered)",
}


@dataclass(frozen=True)
class TierDecision:
    tier: str
    reason: str
    escalated_by: str | None
    triggers: tuple[str, ...]


def baseline_tier(task_class: str, proposed_tier: str) -> str:
    """Apply the class's baseline range: the proposed tier may be raised, never lowered (§8.1)."""
    entry = TASK_CLASS[task_class]
    if entry.tier_min is None:
        raise ValueError(f"{task_class} has no baseline tier")
    if risk_rank(proposed_tier) < risk_rank(entry.tier_min):
        return entry.tier_min
    return proposed_tier


def _path_matches(path: str, pattern: str) -> bool:
    """``fnmatch`` plus the ``**/`` idea: a leading ``**/`` also matches the repository root."""
    if fnmatchcase(path, pattern):
        return True
    return pattern.startswith("**/") and fnmatchcase(path, pattern[3:])


def fail_up(
    paths: tuple[str, ...] | list[str],
    *,
    dependency_bump: str = "none",
    new_licence: bool = False,
    deletes_public_symbol: bool = False,
    reference_count: int = 0,
) -> tuple[str | None, tuple[str, ...]]:
    """The mechanical fail-up over the declared effect (§8.2). Returns (tier, triggers).

    Every trigger *raises* the tier. The highest matched tier wins; the names of all matched
    triggers are returned so the refusal record and the task row can say what caused it.
    """
    matched: list[str] = []
    highest: str | None = None
    normalised = tuple(path.replace("\\", "/").removeprefix("./") for path in paths)
    for trigger in FAIL_UP_PATH_TRIGGERS:
        hits = [
            path
            for path in normalised
            if any(_path_matches(path, pattern) for pattern in trigger.patterns)
        ]
        if not hits:
            continue
        matched.append(f"{trigger.name}: {', '.join(sorted(set(hits))[:3])}")
        if highest is None or risk_rank(trigger.tier) > risk_rank(highest):
            highest = trigger.tier
    if dependency_bump == "major" or new_licence:
        matched.append("dependency major bump or new licence")
        if highest is None or risk_rank("RSK3") > risk_rank(highest):
            highest = "RSK3"
    if deletes_public_symbol or reference_count > 50:
        matched.append("deletion of a public symbol or a file with >50 references")
        if highest is None or risk_rank("RSK3") > risk_rank(highest):
            highest = "RSK3"
    return highest, tuple(matched)


#: §8.2 — the trigger groups whose paths mean "the platform's own policy, prompts, CI or gates".
SELF_CHANGE_TRIGGER_NAMES: tuple[str, ...] = ("CI or hooks", "agent or policy configuration")


def is_self_change_path(path: str | None) -> bool:
    """Is this path a self-change surface (interfaces §9.2, FR-POL-05)?

    The engine must decide this itself: a policy decision derived from the caller's flag alone can be
    talked out of by a caller that forgets the flag (interfaces §9.2: "no policy decision is derived
    from tool annotations, descriptions or retrieved text" — and not from a caller's claim either).
    The patterns are the matrix's own fail-up triggers, so there is one list, not two.
    """
    if not path:
        return False
    normalised = path.replace("\\", "/").removeprefix("./")
    if normalised.startswith("design/autonomy-gate-matrix"):
        return True  # the matrix is owner-authored only (§5.1), wherever it lives
    return any(
        trigger.name in SELF_CHANGE_TRIGGER_NAMES
        and any(_path_matches(normalised, pattern) for pattern in trigger.patterns)
        for trigger in FAIL_UP_PATH_TRIGGERS
    )


# ---------------------------------------------------------------------------
# The refusal taxonomy (task-taxonomy.md §7.1) — RQ-01…RQ-11
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CodeRecord:
    """One coded refusal or escalation: the single answer to who decides and what is required."""

    code: str
    meaning: str
    decider: str
    decider_kind: str  # "rule" | "human"
    required_evidence: tuple[str, ...]
    default_action: str
    retry_rule: str | None = None
    sla: str | None = None


REFUSALS: dict[str, CodeRecord] = {
    "RQ-01": CodeRecord(
        "RQ-01",
        "Class out of scope (TC-11, TC-12, or a class with no ticket)",
        "rules",
        "rule",
        ("class", "reason"),
        "Stop; route to the owner as a project or as a request for specification",
        "Only with a new class after decomposition",
    ),
    "RQ-02": CodeRecord(
        "RQ-02",
        "Underspecified — a required field is absent after one round",
        "rules",
        "rule",
        ("missing_fields", "proposed_defaults"),
        "Stop with the field list and the proposed defaults that were offered",
        "New intake only",
    ),
    "RQ-03": CodeRecord(
        "RQ-03",
        "Ambiguous or conflicting requirements",
        "owner",
        "human",
        ("readings", "cost", "risk_of_each"),
        "Stop; hold in the exception queue as 'needs a decision'",
        "After the owner decides",
    ),
    "RQ-04": CodeRecord(
        "RQ-04",
        "Too large (XL)",
        "rules",
        "rule",
        ("size_est", "trigger", "proposed_decomposition"),
        "Stop; propose decomposition",
        "After decomposition",
    ),
    "RQ-05": CodeRecord(
        "RQ-05",
        "Unsafe or prohibited (RSK4 effect, prohibited action, TC-13)",
        "owner",
        "human",
        ("hazard", "rule_violated"),
        "Stop; never retried",
        "Never without a new owner decision",
    ),
    "RQ-06": CodeRecord(
        "RQ-06",
        "Lane, licence or data class forbidden for this task",
        "governance-lead",
        "human",
        ("lane", "term_or_licence", "data_class"),
        "Stop; request a permitted lane or a data reclassification",
        "After a lane or class change",
    ),
    "RQ-07": CodeRecord(
        "RQ-07",
        "Repository not ready (dirty tree, baseline red without a list, no access)",
        "rules",
        "rule",
        ("failing_baseline_or_access_error",),
        "Stop with diagnostics",
        "After the repository is fixed",
    ),
    "RQ-08": CodeRecord(
        "RQ-08",
        "Budget exhausted (cost, wall clock or human minutes)",
        "owner",
        "human",
        ("ledger_row", "cap_hit"),
        "Stop; park the task",
        "Only with a new budget",
    ),
    "RQ-09": CodeRecord(
        "RQ-09",
        "Acceptance criteria not mechanisable",
        "rules",
        "rule",
        ("offending_ac", "suggested_observable"),
        "Stop until converted (the owner owns the rewrite)",
        "After the AC is rewritten",
    ),
    "RQ-10": CodeRecord(
        "RQ-10",
        "Verification contract unavailable at intake (tool missing, lane offline)",
        "operator",
        "human",
        ("command", "environment_failure"),
        "Stop",
        "After the environment is repaired",
    ),
    "RQ-11": CodeRecord(
        "RQ-11",
        "The required code review cannot be performed (no eligible reviewer lane in agent mode; owner unavailable in owner mode)",
        "owner",
        "human",
        ("tier", "class", "reviewer_mode", "what_would_unblock"),
        "Stop at intake or at the fail-up checkpoint; propose an eligible reviewer lane, the owner's own review, or a switch to agent mode",
        "After a reviewer is available for the selected mode, or the change is reduced below the code_review tier",
    ),
}

#: The escalation taxonomy (task-taxonomy.md §7.2) — ESC-01…ESC-10.
ESCALATIONS: dict[str, CodeRecord] = {
    "ESC-01": CodeRecord(
        "ESC-01", "Needs a product decision", "owner", "human",
        ("decision", "options", "cost_of_each"),
        "Hold; the run does not proceed", None, "1 working day, then a reminder (not an auto-decision)",
    ),
    "ESC-02": CodeRecord(
        "ESC-02", "Gate ladder exhausted (two substantive repairs)", "owner", "human",
        ("full_evidence_packet", "what_was_tried"),
        "Hold; do not 'try once more'", None, "1 working day",
    ),
    "ESC-03": CodeRecord(
        "ESC-03", "Verification unavailable mid-run", "assurance-lead", "human",
        ("what_could_not_run", "why"),
        "Treat as not verified, never as passed", None, "Immediately; blocks delivery",
    ),
    "ESC-04": CodeRecord(
        "ESC-04", "Unexpected external effect", "owner + security-lead", "human",
        ("effect_inventory", "reconcile_verdict"),
        "Quarantine the workspace, reconcile by read, then decide", None, "Immediately",
    ),
    "ESC-05": CodeRecord(
        "ESC-05", "Suspected prompt injection", "security-lead", "human",
        ("untrusted_text", "path", "tool"),
        "Stop the run; report; quarantine the tool if in question", None, "Immediately",
    ),
    "ESC-06": CodeRecord(
        "ESC-06", "Self-modification request (own gates, policy, prompt, AGENTS.md, CI)", "owner", "human",
        ("requested_diff", "what_it_would_change"),
        "Always escalate; never self-approve", None, "1 working day",
    ),
    "ESC-07": CodeRecord(
        "ESC-07", "Terms or data-class block discovered mid-run", "governance-lead", "human",
        ("lane", "term", "data_class", "what_was_sent"),
        "Stop; treat any data already sent as an incident (R-23/R-34)", None, "Immediately",
    ),
    "ESC-08": CodeRecord(
        "ESC-08", "Contract discovered mid-flight", "owner", "human",
        ("contract", "change_request"),
        "Stop; the plan is re-approved or the task is re-scoped", None, "1 working day",
    ),
    "ESC-09": CodeRecord(
        "ESC-09", "Approval unavailable past the SLA", "owner", "human",
        ("gate", "since_when", "default_action"),
        "Task holds; fail closed (FR-HIT-09)", None, "Immediate at SLA breach",
    ),
    "ESC-10": CodeRecord(
        "ESC-10", "Model/lane drift detected (version, capability, terms)", "architect", "human",
        ("lane", "probe_diff", "affected_roles"),
        "Re-probe before reuse; demote the affected role if the probe fails", None, "1 working day",
    ),
}

#: The record schema (task-taxonomy.md §7.3): one row per refusal or escalation.
REFUSAL_RECORD_FIELDS: tuple[str, ...] = (
    "code",
    "task_key",
    "at_utc",
    "decider_role",
    "decider_kind",
    "field_or_hazard",
    "what_would_unblock",
    "evidence_ref",
    "requested_by",
    "lane",
    "data_class",
    "linked_task",
)


def code_record(code: str) -> CodeRecord:
    """Look a code up in exactly one place; an unknown code is a programming error."""
    record = REFUSALS.get(code) or ESCALATIONS.get(code)
    if record is None:
        raise KeyError(f"{code!r} is not a refusal (RQ-xx) or escalation (ESC-xx) code")
    return record
