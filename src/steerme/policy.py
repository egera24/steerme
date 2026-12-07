"""One deterministic, fail-closed policy decision point — I-8 ``Policy/v1``.

Normative sources: ``design/interfaces.md`` §9 (the contract, the invariants, the conformance test),
``design/autonomy-gate-matrix.md`` §2–§5 (the ceilings), §5.2 (the launch setting) and §3 (what a
level means), ``design/events.md`` §4 (``policy.decided``), ``design/data-model.md`` §5
(``autonomy.yaml``), D-018/D-048 (fail closed, config hashed), FR-POL-05 and ESC-06 (a self-change is
human-enacted), FR-TOL-02/03 (no model, no tool text).

**What is data and what is code.** The matrix's cells are *data* in ``config/autonomy.yaml`` and
enter ``policy_version`` through the config hash. This module holds no ceiling, no level and no
exemption: it reads a cell, combines it with the launch setting, and applies the rules below. A
missing cell is a fail-closed deny, never a default.

**The reading this module records** (the matrix defines *levels*, not the five outcome strings of
I-8; the mapping below is the encoding, and it changes no gate, ceiling or policy semantic):

| Level | What the matrix says the agent may do | Outcome |
|---|---|---|
| L4, L3 | execute, surface exceptions / report afterwards | ``allow`` |
| L2 | execute reversible steps and stop before the shared effect | ``allow``; ``ask`` when the request **is** the shared effect (A6a/A6b) and no approval is recorded |
| L1 | propose one action at a time; a human approves each instance | ``ask`` for an agent; ``allow`` for a human (the human is the approver) |
| L0 | advise only; the human performs the action | ``deny`` for an agent (it cannot perform it); ``allow`` for a human |
| ``forbidden`` (✖) | prohibited, no level, no exception | ``deny`` (RQ-05) |
| ``none`` (—) | the action cannot produce that effect | ``deny`` (RQ-05: the request is outside the matrix) |
| ``out_of_scope`` | A7 (deploy) in v1 | ``deny`` (RQ-05) |

A ``system`` actor (the platform itself) may perform an L2+ cell but never an L1/L0 one: it has no
authority to take a human decision, so it parks (``ask``).

An ``external:<service>`` actor (a webhook, a CI runner, a provider callback — a valid actor in the
event envelope) has **no human authority** either: it is treated exactly like an agent — ``deny``
at L0, ``ask`` at L1, ``allow`` at L2+ — and it may never enact a self-change. Before this reading
was written, an external actor fell through the agent/system branches into the human allow and
could take A6b@RSK3 (the E0 review's blocker).

**Two rules come before the level:** a **self-change** (action ``A9``, or ``flags.self_change`` for
a policy/CI/``AGENTS.md``/matrix path) is ``deny`` + ESC-06 for an agent and ``ask`` + ESC-06 for a
human-enacted change (FR-POL-05); and a **first-run** flag is ``ask`` until an approval is recorded
(state-machine §3, the ``first_run`` gate).

**Fail-closed** (FR-TOL-02, R-19): any exception, an unknown action/tier, a missing cell or a
malformed request yields ``deny`` — with no business code, because no rule matched. An ``allow`` is
never reached by falling back.

**Proportional log** (interfaces §9.2): a deny/ask/defer/modify appends ``policy.decided``; a routine
allow is not narrated, except an administrative one (A9, A6b, a first-run or memory-promote gate —
events.md §4). ``decide()`` writes the event in the caller's transaction and raises
``PolicyDenied`` for a deny, so a deny is *both* an event and a refusal (AC-E0-12).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from functools import lru_cache
from typing import Any, Mapping

import psycopg

from . import eventlog
from .config import RISK_TIERS
from .taxonomy import DATA_CLASSES, is_self_change_path
from .refusal import POLICY_DENIED, POLICY_SELFTEST_FAILED, Refusal

ACTION_IDS: tuple[str, ...] = ("A1", "A2", "A3", "A4", "A5", "A6a", "A6b", "A7", "A8", "A9")
LEVELS: tuple[str, ...] = ("L0", "L1", "L2", "L3", "L4")
_RANK: dict[str, int] = {level: index for index, level in enumerate(LEVELS)}
CELLS: tuple[str, ...] = LEVELS + ("none", "forbidden", "out_of_scope")
OUTCOMES: tuple[str, ...] = ("allow", "deny", "ask", "defer", "modify")
DATA_CLASSES: tuple[str, ...] = ("public", "internal", "confidential", "restricted")

#: An L2 grant stops *before* the shared effect; these actions **are** that effect.
SHARED_EFFECT_ACTIONS: frozenset[str] = frozenset({"A6a", "A6b"})
#: events.md §4: an administrative allow is narrated beside every deny/ask/defer/modify.
ADMINISTRATIVE_ACTIONS: frozenset[str] = frozenset({"A9", "A6b"})
#: The gates whose opening is itself an administrative allow.
ADMINISTRATIVE_GATES: frozenset[str] = frozenset({"first_run", "memory_promote", "policy_change"})

#: The business codes this engine may emit. Nothing else exists: a code is always one of the
#: taxonomy's ten refusals / ten escalations, or absent (a fail-closed denial with no matching rule).
SELF_CHANGE_CODE = "ESC-06"
PROHIBITED_CODE = "RQ-05"


@dataclass(frozen=True)
class PolicyRequest:
    """The I-8 request, plus the flags the matrix needs. Everything is an input; nothing is read."""

    action: str
    effect_tier: str
    actor: str = "agent:developer"
    role: str | None = None
    task_id: str | None = None
    data_class: str | None = None
    lane_id: str | None = None
    tool: Mapping[str, Any] | None = None
    path: str | None = None
    budget_remaining: str | None = None
    gate: str | None = None
    first_run: bool = False
    self_change: bool = False
    approval_present: bool = False
    egress_mode: str | None = None

    def identify(self) -> str:
        """A one-line, deterministic identity for a log or a test (no time, no random)."""
        flags = ",".join(
            name
            for name, value in (
                ("first_run", self.first_run),
                ("self_change", self.self_change),
                ("approval_present", self.approval_present),
            )
            if value
        )
        return (
            f"{self.actor}|{self.action}|{self.effect_tier}|gate={self.gate or '-'}"
            f"|flags={flags or '-'}"
        )


@dataclass(frozen=True)
class Decision:
    """I-8's Decision. ``level`` is additive: the grant the cell resolved to (None when none did)."""

    outcome: str
    reason: str
    grant_cell: str
    policy_version: str
    code: str | None = None
    level: str | None = None
    rule: str | None = None
    modified_args_ref: str | None = None

    @property
    def allowed(self) -> bool:
        return self.outcome == "allow"

    def as_payload(self) -> dict[str, Any]:
        return {
            key: value
            for key, value in {
                "outcome": self.outcome,
                "code": self.code,
                "reason": self.reason,
                "grant_cell": self.grant_cell,
                "policy_version": self.policy_version,
                "level": self.level,
                "rule": self.rule,
            }.items()
            if value is not None
        }


class PolicyDenied(Refusal):
    """A deny: the shared ``policy_denied`` refusal, carrying the business-coded decision."""

    def __init__(self, decision: Decision) -> None:
        self.decision = decision
        detail = (
            f"business code {decision.code}: {decision.reason}"
            if decision.code
            else decision.reason
        )
        super().__init__(
            POLICY_DENIED,
            f"policy denied {decision.grant_cell}",
            detail=detail,
        )


@dataclass(frozen=True)
class PolicyTable:
    """The loaded matrix: ceilings, the launch setting and the approval-tier mapping."""

    policy_version: str
    ceilings: Mapping[str, Mapping[str, str]]
    launch: Mapping[str, Mapping[str, str]]
    approval_tiers: Mapping[str, str]

    @classmethod
    def from_config(cls, config: Any) -> "PolicyTable":
        """Read the table from a loaded `config.Config`. A shape error is a Refusal (fail closed)."""
        return cls(
            policy_version=config.policy_version,
            ceilings=dict(config.key("autonomy.yaml", "ceilings")),
            launch=dict(config.key("autonomy.yaml", "launch")),
            approval_tiers=dict(config.key("autonomy.yaml", "approval_tier")),
        )

    def cell(self, action: str, effect_tier: str) -> str:
        """The matrix §5 ceiling for one action × tier. A missing cell raises (fail closed)."""
        return self.ceilings[action][effect_tier]

    def launch_cell(self, action: str, effect_tier: str) -> str | None:
        """The §5.2 launch setting, keyed by the task tier.

        The launch table has **one A6 column** — "deliver/merge" — and §5.2's RSK3 cell (L0) is the
        **merge decision**. Applying it to ``A6a`` would lower A6a@RSK3 from its L1 ceiling to L0,
        which §5.1 contradicts ("A6a at RSK3 = L1 … a branch that feeds an RSK3 merge gate") and
        which would be a silent change to a ceiling. So the A6 launch cell binds **A6b only**; A6a
        is governed by its ceiling. This is recorded as a reading (docs/e0.4 §4) because the launch
        table does not split the column.
        """
        if action == "A6a":
            return None
        launch_action = "A6" if action == "A6b" else action
        return self.launch.get(effect_tier, {}).get(launch_action)

    def approval_tier(self, risk_tier: str) -> str:
        """data-model.md §3.6: the presentation tier is derived, never chosen by a caller."""
        return self.approval_tiers[risk_tier]


@lru_cache(maxsize=1)
def shipped_table() -> "PolicyTable":
    """The table of this checkout's configuration.

    Used when a caller does not pass a table: the guard still evaluates (with the shipped policy),
    so an omitted argument cannot switch the check off. A caller that needs a specific table (a test,
    a migration, a second environment) passes it explicitly.
    """
    from . import config as config_module
    from .paths import repo_root

    root = repo_root()
    return PolicyTable.from_config(config_module.load(root / "config", repo_root=root))


def _combine(ceiling: str, launch: str | None) -> tuple[str, str]:
    """The effective cell: the stricter of the ceiling and the launch setting.

    ``forbidden``/``out_of_scope``/``none`` are absorbing (they deny), so a launch cell can never
    widen a ceiling; between two levels the lower wins. The launch table is keyed by the **task**
    tier and this engine's ``effect_tier`` is the **action's** effect tier (matrix rule 3); the two
    coincide for the actions whose effect is the task's effect (A5, A6, A8), and where they do not
    the ceiling alone is the binding value.
    """
    for value in (ceiling, launch):
        if value in ("forbidden", "out_of_scope", "none"):
            return value, f"ceiling {ceiling}, launch {launch or 'n/a'}"
    if launch is None:
        return ceiling, f"ceiling {ceiling}, launch n/a"
    level = ceiling if _RANK[ceiling] <= _RANK[launch] else launch
    return level, f"ceiling {ceiling}, launch {launch}"


def _grant(action: str, effect_tier: str, level: str, note: str) -> str:
    return f"{action}@{effect_tier}={level} ({note})"


def _decision(
    request: PolicyRequest,
    table: PolicyTable,
    *,
    outcome: str,
    reason: str,
    grant_cell: str,
    rule: str,
    code: str | None = None,
    level: str | None = None,
) -> Decision:
    return Decision(
        outcome=outcome,
        reason=reason,
        grant_cell=grant_cell,
        policy_version=table.policy_version,
        code=code,
        level=level,
        rule=rule,
    )


def evaluate(request: PolicyRequest, table: PolicyTable) -> Decision:
    """Decide one request. Never raises for a bad input: a defect is a deny (fail closed)."""
    try:
        return _evaluate(request, table)
    except Exception as exc:  # noqa: BLE001 - fail closed is the contract (FR-TOL-02)
        # Every attribute here is read defensively: the failure path must not fail (the review found
        # that `evaluate(None, table)` raised AttributeError inside this very block).
        action = getattr(request, "action", "?")
        tier = getattr(request, "effect_tier", "?")
        version = getattr(table, "policy_version", "?")
        return Decision(
            outcome="deny",
            reason=f"fail-closed: the engine could not evaluate the request ({type(exc).__name__}: {exc})",
            grant_cell=f"{action}@{tier}=?",
            policy_version=version,
            rule="fail-closed",
        )


def _invalid_actor(actor: str) -> bool:
    """The envelope's actor forms, strict: a bare `human:` or `agent:` is not an actor."""
    if actor in ("system", "operator"):
        return False
    return not any(
        actor.startswith(prefix) and len(actor) > len(prefix)
        for prefix in ("human:", "agent:", "external:")
    )


def _exhausted_budget(value: str | None) -> bool:
    """A budget that is spent is a deny (RQ-08), not an allow with a warning."""
    if value is None:
        return False
    try:
        return Decimal(str(value)) <= 0
    except (InvalidOperation, ValueError):
        return True  # unparseable is not "plenty left"


def _evaluate(request: PolicyRequest, table: PolicyTable) -> Decision:
    action = request.action
    tier = request.effect_tier
    actor = request.actor

    # 1. Shape. A request outside the nine actions and five tiers is denied, never coerced.
    if action not in ACTION_IDS:
        return _decision(
            request,
            table,
            outcome="deny",
            reason=f"action {action!r} is not one of the nine actions {', '.join(ACTION_IDS)}",
            grant_cell=f"{action}@{tier}=?",
            rule="protocol",
        )
    if tier not in RISK_TIERS:
        return _decision(
            request,
            table,
            outcome="deny",
            reason=f"effect tier {tier!r} is not one of {', '.join(RISK_TIERS)}",
            grant_cell=f"{action}@{tier}=?",
            rule="protocol",
        )

    # 2. Actor. `human:` with no id is not a human decision and must not become an allow.
    if _invalid_actor(actor):
        return _decision(
            request,
            table,
            outcome="deny",
            reason=f"actor {actor!r} is not system, operator, human:<id> or agent:<role>",
            grant_cell=f"{action}@{tier}=?",
            rule="protocol",
        )
    agent = actor.startswith("agent:")
    external = actor.startswith("external:")
    human = actor.startswith("human:") or actor == "operator"
    system = actor == "system"
    # An external service is not a human: it carries no human authority, so it takes the agent's
    # path (deny at L0, ask at L1, allow at L2+). This branch exists so the final human return is
    # reached only by a human actor (fail closed; the E0 review's blocker).
    actor_label = "an external service" if external else "the agent"

    # 3. The matrix. `forbidden` (✖), `none` (—) and `out_of_scope` are denials before any other
    #    rule: a prohibited cell cannot be rescued by a flag (matrix §5: "no level, no exception").
    ceiling = table.cell(action, tier)
    launch = table.launch_cell(action, tier)
    level, note = _combine(ceiling, launch)
    grant = _grant(action, tier, level, note)

    if level == "forbidden":
        return _decision(
            request,
            table,
            outcome="deny",
            reason=f"{action} producing a {tier} effect is prohibited (matrix ✖): no level, no exception",
            grant_cell=grant,
            rule="matrix",
            code=PROHIBITED_CODE,
            level=level,
        )
    if level == "none":
        return _decision(
            request,
            table,
            outcome="deny",
            reason=f"{action} cannot produce a {tier} effect (matrix —): the request is outside the matrix",
            grant_cell=grant,
            rule="matrix",
            code=PROHIBITED_CODE,
            level=level,
        )
    if level == "out_of_scope":
        return _decision(
            request,
            table,
            outcome="deny",
            reason="A7 (deploy) is out of scope in v1",
            grant_cell=grant,
            rule="matrix",
            code=PROHIBITED_CODE,
            level=level,
        )

    # 4. The data class and the budget. `restricted` is refused everywhere in v1 (data-model §6);
    #    an unknown class is malformed; a spent budget stops the action (RQ-08).
    if request.data_class is not None and request.data_class not in DATA_CLASSES:
        return _decision(
            request,
            table,
            outcome="deny",
            reason=f"data class {request.data_class!r} is not one of {', '.join(DATA_CLASSES)}",
            grant_cell=grant,
            rule="data-class",
        )
    if request.data_class == "restricted":
        return _decision(
            request,
            table,
            outcome="deny",
            reason="a restricted task is refused in v1 (data-model §6, NFR-PRIV-03)",
            grant_cell=grant,
            rule="data-class",
            code=PROHIBITED_CODE,
            level=level,
        )
    if _exhausted_budget(request.budget_remaining):
        return _decision(
            request,
            table,
            outcome="deny",
            reason=f"the budget is spent (budget_remaining={request.budget_remaining!r}): RQ-08",
            grant_cell=grant,
            rule="budget",
            code="RQ-08",
            level=level,
        )

    # 5. A self-change is derived from the surface, not taken on the caller's word: an A3 edit of
    #    config/**, .github/**, AGENTS.md, prompts/** or the matrix is a self-change even when the
    #    caller forgot to set the flag. FR-POL-05 / ESC-06.
    if action == "A9" or request.self_change or is_self_change_path(request.path):
        if agent or system or external:
            return _decision(
                request,
                table,
                outcome="deny",
                reason=(
                    "a self-change (policy, CI, AGENTS.md or the matrix) is not performed by an "
                    "agent or by the platform: a human enacts it (A9, ESC-06)"
                ),
                grant_cell=grant,
                rule="self-change",
                code=SELF_CHANGE_CODE,
                level=level,
            )
        return _decision(
            request,
            table,
            outcome="ask",
            reason=(
                "a self-change is human-enacted: it is recorded at the policy_change gate and the "
                "owner edits the file (A9, ESC-06) — the platform never writes policy"
            ),
            grant_cell=grant,
            rule="self-change",
            code=SELF_CHANGE_CODE,
            level=level,
        )

    if request.first_run and not request.approval_present:
        return _decision(
            request,
            table,
            outcome="ask",
            reason=(
                "the first_run gate is open: a newly built binary's first run needs a recorded "
                "approval before it executes (state-machine §3)"
            ),
            grant_cell=grant,
            rule="first-run",
            level=level,
        )

    # 6. The level. An L2 grant stops before the shared effect — for the platform's own `system`
    #    actor as well, which was the review's second blocker: a `system` A6a@RSK2 without an
    #    approval was an allow.
    rank = _RANK[level]
    if level == "L2" and action in SHARED_EFFECT_ACTIONS and not request.approval_present:
        return _decision(
            request,
            table,
            outcome="ask",
            reason=(
                "L2: the agent executes up to the shared effect; this request is the shared effect "
                "and no approval is recorded at the gate"
            ),
            grant_cell=grant,
            rule="level",
            level=level,
        )
    if agent or external:
        if rank >= _RANK["L2"]:
            return _decision(
                request,
                table,
                outcome="allow",
                reason=f"{action} at {tier} is within the {level} grant",
                grant_cell=grant,
                rule="level",
                level=level,
            )
        if level == "L1":
            return _decision(
                request,
                table,
                outcome="ask",
                reason=(
                    f"L1: {actor_label} proposes one action at a time and a human approves this "
                    "instance before it executes"
                ),
                grant_cell=grant,
                rule="level",
                level=level,
            )
        return _decision(
            request,
            table,
            outcome="deny",
            reason=(
                f"L0: {actor_label} may advise only; the human performs this action, so a "
                "non-human request to perform it is outside the grant"
            ),
            grant_cell=grant,
            rule="level",
            code=PROHIBITED_CODE,
            level=level,
        )

    if system:
        if rank >= _RANK["L2"]:
            return _decision(
                request,
                table,
                outcome="allow",
                reason=f"{action} at {tier} is within the {level} grant",
                grant_cell=grant,
                rule="level",
                level=level,
            )
        return _decision(
            request,
            table,
            outcome="ask",
            reason=(
                f"{level}: the platform itself cannot take a human decision; the task parks for one"
            ),
            grant_cell=grant,
            rule="level",
            level=level,
        )

    if human:
        return _decision(
            request,
            table,
            outcome="allow",
            reason=f"{action} at {tier}: the human holds the {level} grant and performs the act",
            grant_cell=grant,
            rule="level",
            level=level,
        )

    # Unreachable for the actor grammar above; a new actor kind must not inherit the human grant.
    return _decision(
        request,
        table,
        outcome="deny",
        reason=f"actor {actor!r} is not a human, agent, external service, system or operator",
        grant_cell=grant,
        rule="protocol",
    )

def _administrative(request: PolicyRequest, decision: Decision) -> bool:
    """events.md §4: an allow is narrated when it is an administrative one."""
    return (
        request.action in ADMINISTRATIVE_ACTIONS
        or (request.gate or "") in ADMINISTRATIVE_GATES
        or (request.action == "A8" and request.effect_tier == "RSK2")
    )


def _event_actor(actor: str) -> str:
    if actor in ("system", "policy", "operator"):
        return actor
    for prefix in ("human:", "agent:", "external:"):
        if actor.startswith(prefix) and len(actor) > len(prefix):
            return actor
    return "policy"


def decide(
    conn: psycopg.Connection,
    request: PolicyRequest,
    table: PolicyTable | None = None,
) -> Decision:
    """Evaluate, narrate a deny/ask/defer/modify (or an administrative allow), then act.

    The event is written in the caller's transaction (data-model.md §10 invariant 1). A deny is
    re-raised as ``PolicyDenied`` — the shared ``policy_denied`` refusal naming the business code —
    so the caller cannot continue on a deny by ignoring a return value.
    """
    table = table or shipped_table()
    decision = evaluate(request, table)
    if decision.outcome != "allow" or _administrative(request, decision):
        payload = {
            "action": request.action,
            "effect_tier": request.effect_tier,
            "actor_kind": _event_actor(request.actor),
            **decision.as_payload(),
        }
        if request.gate:
            payload["gate"] = request.gate
        eventlog.append(
            conn,
            type="policy.decided",
            actor=_event_actor(request.actor),
            data_class=request.data_class if request.data_class in DATA_CLASSES else "internal",
            task_id=request.task_id,
            payload=payload,
        )
    if decision.outcome == "deny":
        raise PolicyDenied(decision)
    return decision


# ---------------------------------------------------------------------------
# policy.selftest() — startup, before reconcile (interfaces §9.1, AC-E0-12)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SelfTestCheck:
    name: str
    ok: bool
    detail: str


@dataclass(frozen=True)
class SelfTest:
    policy_version: str
    checks: tuple[SelfTestCheck, ...] = field(default_factory=tuple)

    @property
    def ok(self) -> bool:
        return all(check.ok for check in self.checks)

    @property
    def failures(self) -> tuple[SelfTestCheck, ...]:
        return tuple(check for check in self.checks if not check.ok)

    def render(self) -> str:
        lines = [f"policy selftest  {len(self.checks)} checks, {'ok' if self.ok else 'FAILED'}"]
        for check in self.checks:
            lines.append(f"  {'ok  ' if check.ok else 'FAIL'} {check.name:<16} {check.detail}")
        return "\n".join(lines)


def _check(name: str, ok: bool, detail: str) -> SelfTestCheck:
    return SelfTestCheck(name=name, ok=ok, detail=detail)


def selftest(table: PolicyTable) -> SelfTest:
    """The five checks of AC-E0-12: determinism, fail-closed, self-change, a known allow, version."""
    checks: list[SelfTestCheck] = []

    probe = PolicyRequest(action="A4", effect_tier="RSK1", actor="agent:developer")
    first = evaluate(probe, table)
    second = evaluate(probe, table)
    checks.append(
        _check(
            "determinism",
            first == second,
            f"two identical calls -> {first.outcome} / {second.outcome}",
        )
    )

    empty = PolicyTable(
        policy_version=table.policy_version,
        ceilings={},
        launch={},
        approval_tiers={},
    )
    blind = evaluate(probe, empty)
    checks.append(
        _check(
            "fail-closed",
            blind.outcome == "deny",
            f"a table with no cell -> {blind.outcome} (a deny is the only acceptable answer)",
        )
    )

    agent_change = evaluate(
        PolicyRequest(action="A9", effect_tier="RSK3", actor="agent:developer"), table
    )
    human_change = evaluate(
        PolicyRequest(action="A9", effect_tier="RSK3", actor="human:owner"), table
    )
    checks.append(
        _check(
            "self-change",
            agent_change.outcome == "deny" and human_change.outcome == "ask",
            f"agent A9 -> {agent_change.outcome}, human A9 -> {human_change.outcome}",
        )
    )

    known = evaluate(PolicyRequest(action="A4", effect_tier="RSK1", actor="agent:developer"), table)
    checks.append(
        _check(
            "known-allow",
            known.outcome == "allow",
            f"A4 at RSK1 -> {known.outcome} ({known.grant_cell})",
        )
    )

    checks.append(
        _check(
            "policy-version",
            first.policy_version == table.policy_version,
            f"decision {first.policy_version} == loaded config {table.policy_version}",
        )
    )
    return SelfTest(policy_version=table.policy_version, checks=tuple(checks))


def run_selftest(config: Any) -> SelfTest:
    """Run the self-test against a loaded config; a failure is the named startup refusal."""
    table = PolicyTable.from_config(config)
    result = selftest(table)
    if not result.ok:
        failures = "; ".join(f"{check.name}: {check.detail}" for check in result.failures)
        raise Refusal(
            POLICY_SELFTEST_FAILED,
            f"the policy self-test failed ({len(result.failures)} of {len(result.checks)} checks)",
            detail=f"{failures} — work is blocked exactly as a broken config blocks it",
        )
    return result
