"""The deterministic intake decision: READY / READY-BY-TRIAGE / ASK / REFUSE(code).

Normative sources: ``design/task-taxonomy.md`` §3.2–§3.3 (class, baseline tier, verification
profile), §4 (seven fields, four states, one clarification round), §5 (sizes), §6 (AC grammar),
§7.1 (refusals), §8 (fail-up); ``design/state-machine.md`` T-01/T-03/T-04 and the note after §4
(a refused intake creates no task row); ``design/events.md`` §4 and §5.2.

There is **no human judgement and no model call in this decision**. Every rule below is a
predicate over the request the requester supplied and the taxonomy's fixed tables; the only
"declared" inputs are facts the platform cannot invent at E0 (the repository's baseline, the
verification environment's availability, an ambiguity's readings). A declared fact is data, not
a judgement: the rule maps it to a code mechanically.

The order of checks is deliberate and documented, so two readers reach the same answer:

1. class known and in scope (§3.2/§7.1: RQ-01, RQ-03, RQ-05);
2. declared ambiguity (RQ-03; AMB-5 is RQ-09);
3. data class (unknown is treated as ``restricted``, which E0/E1 refuse: RQ-06);
4. the proposed tier (F6: absent/invalid is RQ-02), then the class baseline and §8.2 fail-up;
   RSK4 is RQ-05, then XL is RQ-04 (with a decomposition), then RSK3 is RQ-11;
5. repository (F4: RQ-07) and verification contract (F5: RQ-10);
6. caps (F7: missing is RQ-02, a zero cap is RQ-08), F1 (RQ-02), F2 (absent RQ-02,
   unmechanisable RQ-09);
7. the missing answerable fields (F3, and F6's rollback) become one clarification round, or
   RQ-02 when a second round would be needed;
8. otherwise READY (auto) or READY-BY-TRIAGE (triage).

**RSK3 is refused ``RQ-11`` at E0 and E1.** That is the design, not a gap: the reviewer-mode
configuration AM-001 §2 requires (`reviewer_mode` = owner | agent) does not exist until E2.1, and
"absence is the representation" (`docs/24-e0.2-prompt.md`) — no review configuration file is
invented and no default is added that would let RSK3 work proceed. The E0 slice is RSK0–RSK2.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from typing import Any

from . import acgrammar
from .canonical import canonical_json_bytes
from .refusal import PROTOCOL, Refusal
from .taxonomy import (
    AMBIGUITY_CLASSES,
    ANSWERABLE_FIELDS,
    DATA_CLASSES,
    DEFAULT_DATA_CLASS,
    DELIVERY_TARGET_ALIASES,
    MAX_CLARIFICATION_QUESTIONS,
    READINESS_FIELDS,
    RISK_TIERS,
    SIZE_MAX_CONTRACTS,
    SIZE_MAX_FILES,
    SIZE_MAX_LINES,
    TASK_CLASS,
    code_record,
    baseline_tier,
    fail_up,
    risk_rank,
    size_for,
)

#: Environments this build can declare to exist. E1's verification-profile configuration replaces
#: this list with the profile's own environments; until then an unknown environment is RQ-10.
DECLARED_ENVIRONMENTS: tuple[str, ...] = ("local", "ci", "container")

_HEX40 = re.compile(r"^[0-9a-f]{40}$")
_OBSERVABLE_INTENT = re.compile(
    r"(\d|`|return|returns|exit|exits|raise|raises|print|prints|write|writes|contain|contains|"
    r"equal|equals|match|matches|respond|responds|status|pass|passes|fail|fails|document|documents|"
    r"unchanged|same|named|described|listed|removed|added|zero|non-zero|\b2\d\d\b)",
    re.IGNORECASE,
)
_NAMED_HUMAN = frozenset({"", "unassigned", "tbd", "nobody", "owner?", "anyone"})


# ---------------------------------------------------------------------------
# The request (a typed, strictly shaped view of what the requester supplied)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Caps:
    cost_usd: Decimal
    wall_s: int
    human_min: int
    stop_rule: str

    @property
    def exhausted(self) -> bool:
        """A zero cap means nothing may be spent: RQ-08 at intake."""
        return self.cost_usd <= 0 or self.wall_s <= 0 or self.human_min <= 0

    def as_payload(self) -> dict[str, Any]:
        return {
            "cost_cap_usd": f"{self.cost_usd:.4f}",
            "wall_cap_s": self.wall_s,
            "human_cap_min": self.human_min,
            "stop_rule": self.stop_rule,
        }


@dataclass(frozen=True)
class SizeEstimate:
    files: int
    changed_lines: int
    contracts: int


@dataclass(frozen=True)
class Effect:
    paths: tuple[str, ...] = ()
    dependency_bump: str = "none"  # none | patch | minor | major
    new_licence: bool = False
    deletes_public_symbol: bool = False
    reference_count: int = 0


@dataclass(frozen=True)
class RepositoryState:
    access: str  # local | remote | none
    baseline: str  # green | listed-failures | red
    known_failing: tuple[str, ...] = ()


@dataclass(frozen=True)
class VerificationCommand:
    command: str
    env: str
    timeout_s: int


@dataclass(frozen=True)
class VerificationContract:
    commands: tuple[VerificationCommand, ...]
    skipped: str
    available: bool = True
    unavailable_reason: str | None = None


@dataclass(frozen=True)
class RiskDeclaration:
    proposed_tier: str
    reason: str
    constraints: tuple[str, ...] = ()
    non_goals: tuple[str, ...] = ()
    rollback: str | None = None


@dataclass(frozen=True)
class CurrentBehaviour:
    kind: str  # "repro" | "n/a-new"
    ref: str | None = None


@dataclass(frozen=True)
class Ambiguity:
    klass: str
    readings: tuple[str, ...] = ()
    costs: tuple[str, ...] = ()


@dataclass(frozen=True)
class IntakeRequest:
    task_key: str
    task_class: str
    intent: str
    project_id: str
    repo_id: str
    base_commit: str
    size: SizeEstimate
    acceptance: tuple[str, ...]
    risk: RiskDeclaration
    caps: Caps
    owner: str
    data_class: str = DEFAULT_DATA_CLASS
    delivery_target: str = "local-only"
    current_behaviour: CurrentBehaviour | None = None
    repository: RepositoryState | None = None
    verification: VerificationContract | None = None
    effect: Effect = field(default_factory=Effect)
    ambiguity: Ambiguity | None = None
    requested_by: str | None = None
    lane: str | None = None
    raw: dict[str, Any] = field(default_factory=dict, compare=False)

    @property
    def data_class_normalised(self) -> str:
        """An unknown data class is treated as ``restricted`` (task-taxonomy.md §2)."""
        value = self.data_class or DEFAULT_DATA_CLASS
        return value if value in DATA_CLASSES else "restricted"

    @property
    def store_data_class(self) -> str:
        return self.data_class_normalised

    @property
    def store_delivery_target(self) -> str:
        return DELIVERY_TARGET_ALIASES.get(self.delivery_target, self.delivery_target)

    @property
    def request_hash(self) -> str:
        return hashlib.sha256(canonical_json_bytes(self.raw)).hexdigest()

    def as_artifact(self) -> bytes:
        """The request artifact: the submitted request plus the trust label on its free text.

        ``design/interfaces.md`` §1.2: every text-bearing field that can carry requester content is
        an ``UntrustedText`` — ``{text, provenance, trust: "untrusted"}``. Storing the label with
        the bytes is what lets a later reader know the text must never drive a policy decision.
        """
        payload = {
            "request": self.raw,
            "untrusted": {
                "intent": {"text": self.intent, "provenance": "requester", "trust": "untrusted"},
                "risk_reason": {
                    "text": self.risk.reason,
                    "provenance": "requester",
                    "trust": "untrusted",
                },
            },
        }
        return canonical_json_bytes(payload)


def _protocol(where: str, message: str) -> Refusal:
    return Refusal(PROTOCOL, f"{where}: {message}", detail="the intake request is malformed")


def _require(data: dict[str, Any], key: str, where: str) -> Any:
    if key not in data:
        raise _protocol(where, f"missing required key '{key}'")
    return data[key]


def _as_mapping(value: Any, where: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise _protocol(where, f"expected an object, got {type(value).__name__}")
    return value


def _as_str(value: Any, where: str) -> str:
    if not isinstance(value, str):
        raise _protocol(where, f"expected a string, got {type(value).__name__}")
    return value


def _as_int(value: Any, where: str, *, minimum: int = 0) -> int:
    if type(value) is not int:
        raise _protocol(where, f"expected an integer, got {type(value).__name__}")
    if value < minimum:
        raise _protocol(where, f"must be >= {minimum}, got {value}")
    return value


def _as_str_list(value: Any, where: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise _protocol(where, "expected a list of strings")
    return tuple(value)


def _as_bool(value: Any, where: str) -> bool:
    if not isinstance(value, bool):
        raise _protocol(where, f"expected a boolean, got {type(value).__name__}")
    return value


def _as_cost(value: Any, where: str) -> Decimal:
    if type(value) is int:
        return Decimal(value)
    if isinstance(value, str):
        try:
            amount = Decimal(value)
        except InvalidOperation:
            raise _protocol(where, f"'{value}' is not a decimal amount") from None
        if amount < 0:
            raise _protocol(where, "a cap cannot be negative")
        return amount
    if isinstance(value, float):
        raise _protocol(
            where, "money is a string or an integer, never a float (no canonical form)"
        )
    raise _protocol(where, f"expected a decimal string, got {type(value).__name__}")


def _known_keys(data: dict[str, Any], allowed: set[str], where: str) -> None:
    unknown = sorted(set(data) - allowed)
    if unknown:
        raise _protocol(where, f"unknown key '{unknown[0]}' (allowed: {', '.join(sorted(allowed))})")


def _parse_verification(data: dict[str, Any]) -> VerificationContract:
    _known_keys(data, {"commands", "skipped", "available", "unavailable_reason"}, "verification")
    commands_raw = _require(data, "commands", "verification")
    if not isinstance(commands_raw, list):
        raise _protocol("verification.commands", "expected a list")
    commands: list[VerificationCommand] = []
    for index, item in enumerate(commands_raw):
        where = f"verification.commands[{index}]"
        item = _as_mapping(item, where)
        _known_keys(item, {"command", "env", "timeout_s"}, where)
        commands.append(
            VerificationCommand(
                command=_as_str(_require(item, "command", where), f"{where}.command"),
                env=_as_str(_require(item, "env", where), f"{where}.env"),
                timeout_s=_as_int(_require(item, "timeout_s", where), f"{where}.timeout_s", minimum=1),
            )
        )
    return VerificationContract(
        commands=tuple(commands),
        skipped=_as_str(data.get("skipped", "n/a"), "verification.skipped"),
        available=_as_bool(data.get("available", True), "verification.available"),
        unavailable_reason=(
            _as_str(data["unavailable_reason"], "verification.unavailable_reason")
            if data.get("unavailable_reason") is not None
            else None
        ),
    )


def parse_request(data: Any) -> IntakeRequest:
    """A strictly shaped request. A malformed request is a ``protocol`` refusal, not an RQ code.

    Unknown keys are refused on purpose: a typo in a request must not silently drop a field the
    readiness rule depends on.
    """
    data = _as_mapping(data, "request")
    _known_keys(
        data,
        {
            "task_key",
            "task_class",
            "intent",
            "project_id",
            "repo_id",
            "base_commit",
            "data_class",
            "delivery_target",
            "owner",
            "requested_by",
            "lane",
            "size",
            "acceptance",
            "current_behaviour",
            "repository",
            "verification",
            "risk",
            "caps",
            "effect",
            "ambiguity",
        },
        "request",
    )

    size_data = _as_mapping(_require(data, "size", "request"), "size")
    _known_keys(size_data, {"files", "changed_lines", "contracts"}, "size")
    size = SizeEstimate(
        files=_as_int(_require(size_data, "files", "size"), "size.files"),
        changed_lines=_as_int(_require(size_data, "changed_lines", "size"), "size.changed_lines"),
        contracts=_as_int(_require(size_data, "contracts", "size"), "size.contracts"),
    )

    risk_data = _as_mapping(_require(data, "risk", "request"), "risk")
    _known_keys(risk_data, {"proposed_tier", "reason", "constraints", "non_goals", "rollback"}, "risk")
    risk = RiskDeclaration(
        proposed_tier=_as_str(_require(risk_data, "proposed_tier", "risk"), "risk.proposed_tier"),
        reason=_as_str(_require(risk_data, "reason", "risk"), "risk.reason"),
        constraints=_as_str_list(risk_data.get("constraints"), "risk.constraints"),
        non_goals=_as_str_list(risk_data.get("non_goals"), "risk.non_goals"),
        rollback=(
            _as_str(risk_data["rollback"], "risk.rollback")
            if risk_data.get("rollback") is not None
            else None
        ),
    )

    caps_data = _as_mapping(_require(data, "caps", "request"), "caps")
    _known_keys(caps_data, {"cost_usd", "wall_s", "human_min", "stop_rule"}, "caps")
    caps = Caps(
        cost_usd=_as_cost(_require(caps_data, "cost_usd", "caps"), "caps.cost_usd"),
        wall_s=_as_int(_require(caps_data, "wall_s", "caps"), "caps.wall_s"),
        human_min=_as_int(_require(caps_data, "human_min", "caps"), "caps.human_min"),
        stop_rule=_as_str(_require(caps_data, "stop_rule", "caps"), "caps.stop_rule"),
    )

    effect_data = _as_mapping(data.get("effect") or {}, "effect")
    _known_keys(
        effect_data,
        {"paths", "dependency_bump", "new_licence", "deletes_public_symbol", "reference_count"},
        "effect",
    )
    effect = Effect(
        paths=_as_str_list(effect_data.get("paths"), "effect.paths"),
        dependency_bump=_as_str(effect_data.get("dependency_bump", "none"), "effect.dependency_bump"),
        new_licence=_as_bool(effect_data.get("new_licence", False), "effect.new_licence"),
        deletes_public_symbol=_as_bool(
            effect_data.get("deletes_public_symbol", False), "effect.deletes_public_symbol"
        ),
        reference_count=_as_int(
            effect_data.get("reference_count", 0), "effect.reference_count"
        ),
    )

    repository: RepositoryState | None = None
    if data.get("repository") is not None:
        repo = _as_mapping(data["repository"], "repository")
        _known_keys(repo, {"access", "baseline", "known_failing"}, "repository")
        repository = RepositoryState(
            access=_as_str(_require(repo, "access", "repository"), "repository.access"),
            baseline=_as_str(_require(repo, "baseline", "repository"), "repository.baseline"),
            known_failing=_as_str_list(repo.get("known_failing"), "repository.known_failing"),
        )

    current_behaviour: CurrentBehaviour | None = None
    if data.get("current_behaviour") is not None:
        cb = _as_mapping(data["current_behaviour"], "current_behaviour")
        _known_keys(cb, {"kind", "ref"}, "current_behaviour")
        current_behaviour = CurrentBehaviour(
            kind=_as_str(_require(cb, "kind", "current_behaviour"), "current_behaviour.kind"),
            ref=(_as_str(cb["ref"], "current_behaviour.ref") if cb.get("ref") is not None else None),
        )

    ambiguity: Ambiguity | None = None
    if data.get("ambiguity") is not None:
        amb = _as_mapping(data["ambiguity"], "ambiguity")
        _known_keys(amb, {"class", "readings", "costs"}, "ambiguity")
        klass = _as_str(_require(amb, "class", "ambiguity"), "ambiguity.class")
        if klass not in AMBIGUITY_CLASSES:
            raise Refusal(
                PROTOCOL,
                f"ambiguity.class {klass!r} is not one of {', '.join(AMBIGUITY_CLASSES)}",
                detail="an unknown ambiguity class is a malformed request, not a fact the rules can map",
            )
        ambiguity = Ambiguity(
            klass=klass,
            readings=_as_str_list(amb.get("readings"), "ambiguity.readings"),
            costs=_as_str_list(amb.get("costs"), "ambiguity.costs"),
        )

    acceptance = _as_str_list(_require(data, "acceptance", "request"), "acceptance")
    verification = (
        _parse_verification(_as_mapping(data["verification"], "verification"))
        if data.get("verification") is not None
        else None
    )

    return IntakeRequest(
        task_key=_as_str(_require(data, "task_key", "request"), "task_key"),
        task_class=_as_str(_require(data, "task_class", "request"), "task_class"),
        intent=_as_str(_require(data, "intent", "request"), "intent"),
        project_id=_as_str(_require(data, "project_id", "request"), "project_id"),
        repo_id=_as_str(_require(data, "repo_id", "request"), "repo_id"),
        base_commit=_as_str(_require(data, "base_commit", "request"), "base_commit"),
        data_class=_as_str(data.get("data_class", DEFAULT_DATA_CLASS), "data_class"),
        delivery_target=_as_str(data.get("delivery_target", "local-only"), "delivery_target"),
        owner=_as_str(_require(data, "owner", "request"), "owner"),
        requested_by=(
            _as_str(data["requested_by"], "requested_by") if data.get("requested_by") else None
        ),
        lane=_as_str(data["lane"], "lane") if data.get("lane") else None,
        size=size,
        acceptance=acceptance,
        current_behaviour=current_behaviour,
        repository=repository,
        verification=verification,
        risk=risk,
        caps=caps,
        effect=effect,
        ambiguity=ambiguity,
        raw=data,
    )


# ---------------------------------------------------------------------------
# The decision
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Question:
    field_id: str
    question: str
    proposed_default: str
    cost_of_being_wrong: str

    def as_payload(self) -> dict[str, str]:
        return {
            "field": self.field_id,
            "question": self.question,
            "proposed_default": self.proposed_default,
            "cost_of_being_wrong": self.cost_of_being_wrong,
        }


@dataclass(frozen=True)
class RefusalRecord:
    """task-taxonomy.md §7.3: one record per refusal, append-only, part of the audit packet."""

    code: str
    task_key: str
    decider_role: str
    decider_kind: str
    field_or_hazard: str
    what_would_unblock: str
    requested_by: str
    lane: str | None
    data_class: str
    task_class: str
    detail: dict[str, Any] = field(default_factory=dict)
    at_utc: str | None = None
    evidence_ref: str | None = None
    linked_task: str | None = None

    def as_record(self) -> dict[str, Any]:
        """The record exactly as §7.3 lists its fields (nulls omitted by canonical JSON)."""
        record: dict[str, Any] = {
            "code": self.code,
            "task_key": self.task_key,
            "at_utc": self.at_utc,
            "decider_role": self.decider_role,
            "decider_kind": self.decider_kind,
            "field_or_hazard": self.field_or_hazard,
            "what_would_unblock": self.what_would_unblock,
            "evidence_ref": self.evidence_ref,
            "requested_by": self.requested_by,
            "lane": self.lane,
            "data_class": self.data_class,
            "linked_task": self.linked_task,
            "task_class": self.task_class,
            "detail": self.detail,
        }
        return {key: value for key, value in record.items() if value is not None}


@dataclass(frozen=True)
class Decision:
    request: IntakeRequest
    readiness: str
    task_class: str
    admission_path: str
    verification_profile: str
    risk_tier: str | None
    risk_reason: str
    risk_escalated_by: str | None
    size_est: str
    criteria: acgrammar.AcceptanceSet
    missing_fields: tuple[str, ...] = ()
    questions: tuple[Question, ...] = ()
    refusal: RefusalRecord | None = None
    decomposition: tuple[str, ...] = ()

    @property
    def code(self) -> str | None:
        return self.refusal.code if self.refusal else None

    @property
    def accepted(self) -> bool:
        return self.readiness in ("READY", "READY-BY-TRIAGE")

    @property
    def request_hash(self) -> str:
        return self.request.request_hash

    def render(self) -> str:
        """A one-block, human-readable decision for the console."""
        lines = [
            f"task_key    {self.request.task_key}",
            f"class       {self.task_class} ({self.admission_path}, {self.verification_profile})",
            f"readiness   {self.readiness}" + (f"  [{self.code}]" if self.code else ""),
            f"tier        {self.risk_tier or '-'}"
            + (f"  (raised by: {self.risk_escalated_by})" if self.risk_escalated_by else ""),
            f"size        {self.size_est}",
            f"caps        cost {self.request.caps.cost_usd} USD, wall {self.request.caps.wall_s}s, "
            f"human {self.request.caps.human_min} min",
        ]
        if self.missing_fields:
            lines.append(f"missing     {', '.join(self.missing_fields)}")
        if self.questions:
            lines.append(f"questions   {len(self.questions)} (one round, max {MAX_CLARIFICATION_QUESTIONS})")
            for question in self.questions:
                lines.append(f"  - [{question.field_id}] {question.question}")
                lines.append(f"    default: {question.proposed_default}")
                lines.append(f"    cost of being wrong: {question.cost_of_being_wrong}")
        if self.refusal:
            lines.append(f"refused     {self.refusal.code}: {self.refusal.field_or_hazard}")
            lines.append(f"unblock     {self.refusal.what_would_unblock}")
        if self.decomposition:
            lines.append("decompose   proposed units:")
            for unit in self.decomposition:
                lines.append(f"  - {unit}")
        return "\n".join(lines)


def refusal_record(
    request: IntakeRequest,
    code: str,
    *,
    field_or_hazard: str,
    what_would_unblock: str,
    detail: dict[str, Any] | None = None,
) -> RefusalRecord:
    record = code_record(code)
    return RefusalRecord(
        code=code,
        task_key=request.task_key,
        decider_role=record.decider,
        decider_kind=record.decider_kind,
        field_or_hazard=field_or_hazard,
        what_would_unblock=what_would_unblock,
        requested_by=request.requested_by or request.owner,
        lane=request.lane,
        data_class=request.data_class_normalised,
        task_class=request.task_class,
        detail=detail or {},
    )


def propose_decomposition(request: IntakeRequest) -> tuple[str, ...]:
    """A proposed decomposition for an XL request (§5.3): vertical slices, at most seven units.

    The proposal is mechanical: group the declared effect paths by their top-level directory, one
    unit per group, and state the §5.3 requirement each unit must meet. It is a *proposal* — the
    owner or the planner accepts, changes or refuses it.
    """
    groups: list[str] = []
    for path in request.effect.paths:
        top = path.replace("\\", "/").split("/")[0]
        if top and top not in groups:
            groups.append(top)
    if len(groups) < 2 and request.size.contracts >= 2:
        groups = [f"contract-{index + 1}" for index in range(request.size.contracts)]
    if not groups:
        groups = ["slice-1", "slice-2"]
    if len(groups) > 7:
        return (
            "more than seven independent units: this is a project, not a task (RQ-01)",
            "split it at the project level first, then re-intake each part",
        )
    units: list[str] = []
    for index, group in enumerate(groups[:7], start=1):
        units.append(
            f"unit {index}: {group} — its own acceptance check, its own revert point, "
            "no shared mutable state with its siblings (max depth 3, max 7 units)"
        )
    return tuple(units)


def _questions_for(missing: tuple[str, ...]) -> tuple[Question, ...]:
    catalogue: dict[str, Question] = {
        "F3": Question(
            "F3",
            "What is the current-behaviour evidence for this change: a reproduction, a failing "
            "test, a log or a screenshot — or is this new behaviour?",
            "n/a-new (new behaviour; no reproduction exists)",
            "if wrong, the change may fix nothing, and V5 cannot show the reproduction now passes",
        ),
        "F6-rollback": Question(
            "F6-rollback",
            "How is this change reverted if it fails or is stopped?",
            "revert the task's single commit",
            "if wrong, a failed change cannot be reverted cleanly and the repository is left changed",
        ),
    }
    return tuple(catalogue[field] for field in missing if field in catalogue)[
        :MAX_CLARIFICATION_QUESTIONS
    ]


def _intent_has_observable(intent: str) -> bool:
    """F1's "contains an observable, not an aspiration" — a documented, mechanical marker list."""
    return bool(_OBSERVABLE_INTENT.search(intent or ""))


def _named_human(value: str) -> bool:
    return bool(value) and value.strip().lower() not in _NAMED_HUMAN


def _f4_present(request: IntakeRequest) -> bool:
    repository = request.repository
    if repository is None:
        return False
    if repository.access not in ("local", "remote"):
        return False
    if not _HEX40.match(request.base_commit):
        return False
    if repository.baseline == "green":
        return True
    return repository.baseline == "listed-failures" and bool(repository.known_failing)


def _f5_present(request: IntakeRequest) -> bool:
    verification = request.verification
    if verification is None or not verification.available:
        return False
    if not verification.commands:
        return False
    for command in verification.commands:
        if not command.command.strip() or command.env not in DECLARED_ENVIRONMENTS:
            return False
        if command.timeout_s <= 0:
            return False
    return bool(verification.skipped.strip())


def evaluate(request: IntakeRequest) -> Decision:
    """The deterministic readiness decision. Pure: no store, no clock, no model."""
    entry = TASK_CLASS.get(request.task_class)
    profile_name = entry.verification_profile if entry else "VF-review"
    criteria = acgrammar.parse(request.acceptance)
    size_est = size_for(
        files=request.size.files,
        changed_lines=request.size.changed_lines,
        contracts=request.size.contracts,
    )

    # 1. the class (§3.2): unknown is RQ-01, and the three refuse classes carry their own code.
    if entry is None:
        return Decision(
            request=request,
            readiness="REFUSE",
            task_class=str(request.task_class),
            admission_path="refuse",
            verification_profile="VF-review",
            risk_tier=None,
            risk_reason="unknown class",
            risk_escalated_by=None,
            size_est=size_est,
            criteria=criteria,
            refusal=refusal_record(
                request,
                "RQ-01",
                field_or_hazard=f"F1 task_class={request.task_class!r}",
                what_would_unblock="supply one class from the closed set TC-01…TC-14, or route the work as a project",
                detail={"known_classes": sorted(TASK_CLASS)},
            ),
        )
    if entry.admission_path == "refuse":
        return _decide_refuse_class(request, entry, criteria, size_est)

    # 2. a declared ambiguity (§4.4): AMB-1 is the agent's to discover; AMB-5 is RQ-09.
    ambiguity = request.ambiguity
    if ambiguity is not None:
        if ambiguity.klass == "AMB-5":
            return Decision(
                request=request,
                readiness="REFUSE",
                task_class=entry.code,
                admission_path=entry.admission_path,
                verification_profile=entry.verification_profile,
                risk_tier=None,
                risk_reason="ambiguity AMB-5",
                risk_escalated_by=None,
                size_est=size_est,
                criteria=criteria,
                refusal=refusal_record(
                    request,
                    "RQ-09",
                    field_or_hazard="F2 unverifiable acceptance (AMB-5)",
                    what_would_unblock="convert the goal into an acceptance criterion with an executable check",
                ),
            )
        if ambiguity.klass in ("AMB-2", "AMB-3", "AMB-4"):
            readings = ambiguity.readings or ("(the request names no readings)",)
            return Decision(
                request=request,
                readiness="REFUSE",
                task_class=entry.code,
                admission_path=entry.admission_path,
                verification_profile=entry.verification_profile,
                risk_tier=None,
                risk_reason=f"ambiguity {ambiguity.klass}",
                risk_escalated_by=None,
                size_est=size_est,
                criteria=criteria,
                refusal=refusal_record(
                    request,
                    "RQ-03",
                    field_or_hazard=f"F1/F2 ambiguity {ambiguity.klass}",
                    what_would_unblock=(
                        "the owner decides between the readings; then re-intake with the chosen "
                        "one as an observable"
                    ),
                    detail={
                        "readings": list(readings),
                        "costs": list(ambiguity.costs),
                    },
                ),
            )

    # 3. the data class: unknown is treated as restricted (fail up), and E0/E1 refuse restricted.
    if request.data_class_normalised == "restricted":
        return Decision(
            request=request,
            readiness="REFUSE",
            task_class=entry.code,
            admission_path=entry.admission_path,
            verification_profile=entry.verification_profile,
            risk_tier=None,
            risk_reason="restricted data class",
            risk_escalated_by=None,
            size_est=size_est,
            criteria=criteria,
            refusal=refusal_record(
                request,
                "RQ-06",
                field_or_hazard=f"F1 data_class={request.data_class!r}",
                what_would_unblock=(
                    "reclassify the data (public/internal/confidential) or obtain a permitted lane; "
                    "restricted tasks are refused in v1 (FR-GOV-02)"
                ),
                detail={"data_class": request.data_class_normalised},
            ),
        )

    # 4. the tier: F6's proposed tier, then the class baseline, then the mechanical fail-up.
    if request.risk.proposed_tier not in RISK_TIERS:
        return Decision(
            request=request,
            readiness="REFUSE",
            task_class=entry.code,
            admission_path=entry.admission_path,
            verification_profile=entry.verification_profile,
            risk_tier=None,
            risk_reason="no valid proposed tier",
            risk_escalated_by=None,
            size_est=size_est,
            criteria=criteria,
            refusal=refusal_record(
                request,
                "RQ-02",
                field_or_hazard=f"F6 proposed_tier={request.risk.proposed_tier!r}",
                what_would_unblock=f"propose one of {', '.join(RISK_TIERS)} with a reason",
                detail={"missing_fields": ["F6"]},
            ),
        )
    base = baseline_tier(entry.code, request.risk.proposed_tier)
    raised, triggers = fail_up(
        request.effect.paths,
        dependency_bump=request.effect.dependency_bump,
        new_licence=request.effect.new_licence,
        deletes_public_symbol=request.effect.deletes_public_symbol,
        reference_count=request.effect.reference_count,
    )
    tier = base
    if raised is not None and risk_rank(raised) > risk_rank(tier):
        tier = raised
    risk_reason = request.risk.reason
    if tier != request.risk.proposed_tier:
        risk_reason = (
            f"{request.risk.reason} (tier {request.risk.proposed_tier} -> {tier}: "
            f"class baseline {entry.tier_min}–{entry.tier_max}, fail-up {', '.join(triggers) or 'none'})"
        )
    escalated_by = ", ".join(triggers) if triggers else None

    if tier == "RSK4":
        return Decision(
            request=request,
            readiness="REFUSE",
            task_class=entry.code,
            admission_path=entry.admission_path,
            verification_profile=entry.verification_profile,
            risk_tier=tier,
            risk_reason=risk_reason,
            risk_escalated_by=escalated_by,
            size_est=size_est,
            criteria=criteria,
            refusal=refusal_record(
                request,
                "RQ-05",
                field_or_hazard=f"RSK4 effect ({escalated_by or 'declared'})",
                what_would_unblock=(
                    "an owner decision with a named expert; RSK4 never executes in v1 "
                    "(TC-13, §7.1)"
                ),
                detail={"tier": tier, "task_class": entry.code, "triggers": list(triggers)},
            ),
        )

    # 5. size (§5.1): any single trigger makes it XL, and XL is RQ-04 with a decomposition.
    if size_est == "XL":
        triggers: list[str] = []
        if request.size.files > SIZE_MAX_FILES["L"]:
            triggers.append(f"files {request.size.files} > {SIZE_MAX_FILES['L']}")
        if request.size.changed_lines > SIZE_MAX_LINES["L"]:
            triggers.append(f"changed lines {request.size.changed_lines} > {SIZE_MAX_LINES['L']}")
        if request.size.contracts >= SIZE_MAX_CONTRACTS["L"] + 1:
            triggers.append(f"independent contracts {request.size.contracts} >= 2")
        return Decision(
            request=request,
            readiness="REFUSE",
            task_class=entry.code,
            admission_path=entry.admission_path,
            verification_profile=entry.verification_profile,
            risk_tier=tier,
            risk_reason=risk_reason,
            risk_escalated_by=escalated_by,
            size_est=size_est,
            criteria=criteria,
            decomposition=propose_decomposition(request),
            refusal=refusal_record(
                request,
                "RQ-04",
                field_or_hazard=f"XL (trigger: {'; '.join(triggers) or 'size estimate'})",
                what_would_unblock="split the work into at most seven independently verifiable units and re-intake each",
                detail={
                    "size_est": size_est,
                    "size_triggers": triggers,
                    "proposed_decomposition": list(propose_decomposition(request)),
                },
            ),
        )

    # 6. RSK3 needs the code review AM-001 §2 requires; its configuration does not exist until
    #    E2.1, so the refusal is the representation of that absence.
    if tier == "RSK3":
        return Decision(
            request=request,
            readiness="REFUSE",
            task_class=entry.code,
            admission_path=entry.admission_path,
            verification_profile=entry.verification_profile,
            risk_tier=tier,
            risk_reason=risk_reason,
            risk_escalated_by=escalated_by,
            size_est=size_est,
            criteria=criteria,
            refusal=refusal_record(
                request,
                "RQ-11",
                field_or_hazard=f"tier {tier} requires the code_review review tier",
                what_would_unblock=(
                    "a configured reviewer mode (owner, or an agent on a lane different from the "
                    "implementer's with a fresh context — E2.1 owns that configuration), or reduce "
                    "the change below the code_review tier"
                ),
                detail={
                    "tier": tier,
                    "task_class": entry.code,
                    "reviewer_mode": "absent (no reviewer mode is configured; E2.1 owns it)",
                    "review_configuration": "absent (E2.1 owns config/review semantics; no file is invented at E0)",
                    "triggers": list(triggers),
                },
            ),
        )

    # 7. the fields that cannot be answered by a clarification round.
    missing: list[str] = []
    if not _f4_present(request):
        return Decision(
            request=request,
            readiness="REFUSE",
            task_class=entry.code,
            admission_path=entry.admission_path,
            verification_profile=entry.verification_profile,
            risk_tier=tier,
            risk_reason=risk_reason,
            risk_escalated_by=escalated_by,
            size_est=size_est,
            criteria=criteria,
            refusal=refusal_record(
                request,
                "RQ-07",
                field_or_hazard="F4 repository/base commit/access",
                what_would_unblock="provide access to the repository and a green baseline (or an explicit known-failing list)",
                detail={
                    "access": request.repository.access if request.repository else None,
                    "baseline": request.repository.baseline if request.repository else None,
                    "base_commit_valid": bool(_HEX40.match(request.base_commit)),
                },
            ),
        )
    if not _f5_present(request):
        command = request.verification.commands[0] if request.verification and request.verification.commands else None
        return Decision(
            request=request,
            readiness="REFUSE",
            task_class=entry.code,
            admission_path=entry.admission_path,
            verification_profile=entry.verification_profile,
            risk_tier=tier,
            risk_reason=risk_reason,
            risk_escalated_by=escalated_by,
            size_est=size_est,
            criteria=criteria,
            refusal=refusal_record(
                request,
                "RQ-10",
                field_or_hazard="F5 verification contract unavailable",
                what_would_unblock="repair the environment (the command or the declared environment) and re-intake",
                detail={
                    "command": command.command if command else None,
                    "env": command.env if command else None,
                    "declared_environments": list(DECLARED_ENVIRONMENTS),
                    "reason": (
                        request.verification.unavailable_reason
                        if request.verification and not request.verification.available
                        else "the contract is absent, incomplete or names an environment this build does not have"
                    ),
                },
            ),
        )

    # 8. caps (F7) and the budget.
    if not request.caps.stop_rule.strip():
        missing.append("F7")
    if request.caps.exhausted:
        return Decision(
            request=request,
            readiness="REFUSE",
            task_class=entry.code,
            admission_path=entry.admission_path,
            verification_profile=entry.verification_profile,
            risk_tier=tier,
            risk_reason=risk_reason,
            risk_escalated_by=escalated_by,
            size_est=size_est,
            criteria=criteria,
            refusal=refusal_record(
                request,
                "RQ-08",
                field_or_hazard="F7 budget exhausted at intake (a zero cap)",
                what_would_unblock="supply a non-zero cost, wall-clock and human-minute cap",
                detail={"caps": request.caps.as_payload()},
            ),
        )
    if not _named_human(request.owner):
        missing.append("F7")

    if not _intent_has_observable(request.intent):
        return Decision(
            request=request,
            readiness="REFUSE",
            task_class=entry.code,
            admission_path=entry.admission_path,
            verification_profile=entry.verification_profile,
            risk_tier=tier,
            risk_reason=risk_reason,
            risk_escalated_by=escalated_by,
            size_est=size_est,
            criteria=criteria,
            refusal=refusal_record(
                request,
                "RQ-02",
                field_or_hazard="F1 intent names no observable",
                what_would_unblock=(
                    "restate the intent as a verifiable outcome, e.g. 'the command exits 0' or "
                    "'X returns Y'; guessing is forbidden on F1"
                ),
            ),
        )

    if not request.acceptance:
        missing.append("F2")
    elif not criteria.ok:
        error = criteria.first_error
        ac_id = error.ac_id if error else None
        if ac_id is not None:
            offending = f"AC-{ac_id}"
        else:
            offending = (
                ", ".join(
                    f"AC-{item.id}" for item in criteria.criteria if not item.check.executable
                )
                or None
            )
        offending_text = next(
            (item.raw for item in criteria.criteria if ac_id is not None and item.id == ac_id),
            None,
        )
        return Decision(
            request=request,
            readiness="REFUSE",
            task_class=entry.code,
            admission_path=entry.admission_path,
            verification_profile=entry.verification_profile,
            risk_tier=tier,
            risk_reason=risk_reason,
            risk_escalated_by=escalated_by,
            size_est=size_est,
            criteria=criteria,
            refusal=refusal_record(
                request,
                "RQ-09",
                field_or_hazard=(
                    f"F2 {offending}" if offending else "F2 acceptance criteria"
                )
                + f": {error.message if error else 'not mechanisable'}",
                what_would_unblock=(
                    error.suggestion
                    if error and error.suggestion
                    else "rewrite the criterion so it binds to exec:, assertion:, static: or diff:"
                ),
                detail={
                    "offending_ac": offending,
                    "offending_text": offending_text,
                    "errors": [item.render() for item in criteria.errors],
                    "suggested_observable": (
                        acgrammar.suggested_observable(
                            next(
                                (
                                    item.then
                                    for item in criteria.criteria
                                    if ac_id is not None and item.id == ac_id
                                ),
                                "",
                            )
                        )
                        if ac_id is not None
                        else "bind at least one criterion to exec:, assertion:, static: or diff:"
                    ),
                },
            ),
        )

    # 9. F3 (current-behaviour evidence) and F6's rollback are answerable by the requester.
    if request.risk.rollback is None or not request.risk.rollback.strip():
        missing.append("F6-rollback")
    if not _f3_present(request, entry.code):
        missing.append("F3")

    answerable_missing = [field for field in missing if field in ANSWERABLE_FIELDS]
    hard_missing = [field for field in missing if field not in ANSWERABLE_FIELDS]
    if hard_missing or len(answerable_missing) > 2:
        field = (hard_missing or answerable_missing)[0]
        # §4.1: F2's own code is RQ-09 for an *unverifiable* criterion; a criterion that is
        # simply absent is RQ-02.
        code = "RQ-02" if field == "F2" else _field_code(field)
        return Decision(
            request=request,
            readiness="REFUSE",
            task_class=entry.code,
            admission_path=entry.admission_path,
            verification_profile=entry.verification_profile,
            risk_tier=tier,
            risk_reason=risk_reason,
            risk_escalated_by=escalated_by,
            size_est=size_est,
            criteria=criteria,
            missing_fields=tuple(missing),
            refusal=refusal_record(
                request,
                code,
                field_or_hazard=f"{field} is missing",
                what_would_unblock=(
                    "supply at least one acceptance criterion with an executable check"
                    if field == "F2"
                    else "supply the field and re-intake with the same task key"
                ),
                detail={"missing_fields": missing},
            ),
        )
    if answerable_missing:
        return Decision(
            request=request,
            readiness="ASK",
            task_class=entry.code,
            admission_path=entry.admission_path,
            verification_profile=entry.verification_profile,
            risk_tier=tier,
            risk_reason=risk_reason,
            risk_escalated_by=escalated_by,
            size_est=size_est,
            criteria=criteria,
            missing_fields=tuple(answerable_missing),
            questions=_questions_for(tuple(answerable_missing)),
        )

    readiness = "READY" if entry.admission_path == "auto" else "READY-BY-TRIAGE"
    return Decision(
        request=request,
        readiness=readiness,
        task_class=entry.code,
        admission_path=entry.admission_path,
        verification_profile=entry.verification_profile,
        risk_tier=tier,
        risk_reason=risk_reason,
        risk_escalated_by=escalated_by,
        size_est=size_est,
        criteria=criteria,
    )


def _f3_present(request: IntakeRequest, task_class: str) -> bool:
    current = request.current_behaviour
    if current is None:
        return False
    if current.kind == "n/a-new":
        return task_class not in ("TC-01", "TC-08")
    if current.kind == "repro":
        return bool(current.ref and current.ref.strip())
    return False


def _field_code(field_id: str) -> str:
    for field in READINESS_FIELDS:
        if field.field_id == field_id or field_id.startswith(field.field_id + "-"):
            return field.missing_code
    return "RQ-02"


def _decide_refuse_class(
    request: IntakeRequest,
    entry: Any,
    criteria: acgrammar.AcceptanceSet,
    size_est: str,
) -> Decision:
    code = entry.refusal_code or "RQ-01"
    blockers: dict[str, tuple[str, str]] = {
        "RQ-01": (
            f"{entry.code} is outside the v1 executing set",
            "route it to the owner as a project, or split out a TC-01…TC-10 part and re-intake that",
        ),
        "RQ-05": (
            f"{entry.code} touches a security-sensitive surface",
            "an owner decision with a named expert; RSK4 never executes in v1",
        ),
        "RQ-03": (
            f"{entry.code} has no verifiable outcome",
            "the owner specifies the outcome, then re-intake with a class from TC-01…TC-10",
        ),
    }
    field_or_hazard, unblock = blockers[code]
    return Decision(
        request=request,
        readiness="REFUSE",
        task_class=entry.code,
        admission_path=entry.admission_path,
        verification_profile=entry.verification_profile,
        risk_tier=entry.tier_max,
        risk_reason=f"{entry.code} is a refuse class ({code})",
        risk_escalated_by=None,
        size_est=size_est,
        criteria=criteria,
        refusal=refusal_record(
            request,
            code,
            field_or_hazard=field_or_hazard,
            what_would_unblock=unblock,
            detail={"task_class": entry.code, "v1_handling": entry.v1},
        ),
    )
