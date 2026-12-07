"""The one fail-closed decision point: the matrix as data, the reading, and AC-E0-12.

Store-free for the decision itself; the two event tests use the real store, because "a deny is an
event and a refusal" is a statement about the log.
"""

from __future__ import annotations

import pytest

from steerme import config, policy
from steerme.paths import repo_root
from steerme.policy import PolicyRequest, PolicyTable, evaluate
from steerme.refusal import POLICY_SELFTEST_FAILED, Refusal
from conftest import CONFIG_DIR


@pytest.fixture(scope="module")
def table() -> PolicyTable:
    return PolicyTable.from_config(config.load(CONFIG_DIR, repo_root=repo_root()))


@pytest.fixture()
def empty(table: PolicyTable) -> PolicyTable:
    return PolicyTable(
        policy_version=table.policy_version, ceilings={}, launch={}, approval_tiers={}
    )


def request(**overrides) -> PolicyRequest:
    values = {"action": "A4", "effect_tier": "RSK1", "actor": "agent:developer"}
    values.update(overrides)
    return PolicyRequest(**values)


# --- the matrix as data ------------------------------------------------------


@pytest.mark.parametrize(
    ("action", "tier", "expected"),
    [
        ("A1", "RSK0", "L4"),
        ("A1", "RSK4", "L0"),
        ("A3", "RSK1", "L3"),
        ("A3", "RSK2", "none"),
        ("A5", "RSK2", "L2"),
        ("A6a", "RSK2", "L2"),
        ("A6a", "RSK4", "forbidden"),
        ("A6b", "RSK3", "L0"),
        ("A7", "RSK3", "out_of_scope"),
        ("A8", "RSK2", "L1"),
        ("A9", "RSK3", "L1"),
    ],
)
def test_the_ceilings_are_the_matrix_as_data(table, action, tier, expected):
    """Spot cells of autonomy-gate-matrix.md §5, read from autonomy.yaml."""
    assert table.cell(action, tier) == expected


def test_the_launch_setting_is_the_second_table(table):
    """§5.2: the launch cell can be stricter than the ceiling (A5 at RSK1 is L2, the ceiling L3)."""
    assert table.cell("A5", "RSK1") == "L3"
    assert table.launch_cell("A5", "RSK1") == "L2"
    assert evaluate(request(action="A5", effect_tier="RSK1"), table).level == "L2"


def test_the_approval_tier_is_derived_from_the_risk_tier(table):
    assert [table.approval_tier(tier) for tier in ("RSK0", "RSK1", "RSK2", "RSK3", "RSK4")] == [
        "batch",
        "batch",
        "packet",
        "packet",
        "out_of_band",
    ]


# --- determinism and fail-closed --------------------------------------------


def test_the_same_input_and_version_give_the_same_decision(table):
    first = evaluate(request(), table)
    second = evaluate(request(), table)
    assert first == second
    assert first.outcome == "allow"


def test_a_table_with_no_cell_denies_never_allows(empty):
    decision = evaluate(request(), empty)
    assert decision.outcome == "deny"
    assert decision.rule == "fail-closed"
    assert decision.code is None
    assert decision.policy_version == empty.policy_version


def test_an_unknown_action_is_a_deny(table):
    decision = evaluate(request(action="A99"), table)
    assert (decision.outcome, decision.rule) == ("deny", "protocol")


def test_an_unknown_effect_tier_is_a_deny(table):
    assert evaluate(request(effect_tier="RSK9"), table).outcome == "deny"


def test_an_unknown_actor_is_a_deny(table):
    assert evaluate(request(actor="nobody"), table).outcome == "deny"


# --- the reading: level -> outcome ------------------------------------------


@pytest.mark.parametrize(
    ("action", "tier", "actor", "outcome"),
    [
        ("A4", "RSK1", "agent:developer", "allow"),  # L3
        ("A4", "RSK0", "agent:developer", "allow"),  # L4
        ("A2", "RSK3", "agent:planner", "ask"),  # L1
        ("A6b", "RSK3", "agent:developer", "deny"),  # L0: the agent cannot perform it
        ("A6b", "RSK3", "human:owner", "allow"),  # L0: the human performs it
        ("A6b", "RSK3", "operator", "allow"),
        ("A1", "RSK3", "system", "ask"),  # the platform cannot take a human decision
        ("A1", "RSK2", "system", "allow"),
    ],
)
def test_the_level_maps_to_the_outcome_as_recorded(table, action, tier, actor, outcome):
    assert evaluate(request(action=action, effect_tier=tier, actor=actor), table).outcome == outcome


def test_l2_stops_before_the_shared_effect(table):
    """A6a is the shared effect: at L2 it needs a recorded approval; without one it asks."""
    without = evaluate(request(action="A6a", effect_tier="RSK2"), table)
    with_approval = evaluate(
        request(action="A6a", effect_tier="RSK2", approval_present=True), table
    )
    assert (without.outcome, with_approval.outcome) == ("ask", "allow")


@pytest.mark.parametrize(
    ("action", "tier", "reason_part"),
    [
        ("A6a", "RSK4", "prohibited"),
        ("A3", "RSK2", "cannot produce"),
        ("A7", "RSK3", "out of scope"),
    ],
)
def test_a_non_grant_cell_denies_with_rq_05(table, action, tier, reason_part):
    decision = evaluate(request(action=action, effect_tier=tier), table)
    assert decision.outcome == "deny"
    assert decision.code == "RQ-05"
    assert reason_part in decision.reason


# --- the rules that come first ----------------------------------------------


def test_a_self_change_is_denied_for_an_agent_and_asked_for_a_human(table):
    agent = evaluate(request(action="A9", effect_tier="RSK3"), table)
    human = evaluate(request(action="A9", effect_tier="RSK3", actor="human:owner"), table)
    assert (agent.outcome, agent.code) == ("deny", "ESC-06")
    assert (human.outcome, human.code) == ("ask", "ESC-06")
    assert agent.rule == human.rule == "self-change"


def test_the_self_change_flag_covers_a_policy_path(table):
    """A CI/AGENTS.md/prompt path is a self-change even when the action is A3."""
    flagged = evaluate(
        request(action="A3", effect_tier="RSK1", self_change=True, actor="agent:developer"), table
    )
    assert (flagged.outcome, flagged.code) == ("deny", "ESC-06")


def test_a_first_run_asks_until_the_gate_is_recorded(table):
    open_gate = evaluate(request(action="A3", effect_tier="RSK1", first_run=True), table)
    recorded = evaluate(
        request(action="A3", effect_tier="RSK1", first_run=True, approval_present=True), table
    )
    assert (open_gate.outcome, open_gate.rule) == ("ask", "first-run")
    assert recorded.outcome == "allow"


# --- the self-test (AC-E0-12) -----------------------------------------------


def test_the_self_test_passes_on_the_shipped_matrix(table):
    result = policy.selftest(table)
    assert result.ok, result.render()
    assert [check.name for check in result.checks] == [
        "determinism",
        "fail-closed",
        "self-change",
        "known-allow",
        "policy-version",
    ]
    assert result.checks[0].detail.endswith("allow / allow")


def test_a_broken_table_fails_the_self_test_and_refuses(empty):
    with pytest.raises(Refusal) as caught:
        policy.run_selftest(_ConfigFor(empty))
    assert caught.value.code == POLICY_SELFTEST_FAILED
    assert "known-allow" in (caught.value.detail or "")


class _ConfigFor:
    """The minimum `Config` surface `run_selftest` uses: the table it reads and its version."""

    def __init__(self, table: PolicyTable) -> None:
        self.policy_version = table.policy_version
        self._table = table

    def key(self, file_name: str, key: str):
        assert file_name == "autonomy.yaml"
        return {
            "ceilings": self._table.ceilings,
            "launch": self._table.launch,
            "approval_tier": self._table.approval_tiers,
        }[key]


# --- decide(): a deny is an event and a refusal (AC-E0-12) ------------------


def test_a_deny_is_an_event_and_the_shared_refusal(app_conn, aut_home, table):
    with pytest.raises(policy.PolicyDenied) as caught:
        policy.decide(app_conn, request(action="A6b", effect_tier="RSK3"), table)
    denied = caught.value
    assert denied.code == "policy_denied"
    assert "RQ-05" in (denied.detail or "")
    events = app_conn.execute("SELECT type, actor, payload FROM event ORDER BY seq").fetchall()
    assert [row["type"] for row in events] == ["policy.decided"]
    payload = events[0]["payload"]
    assert payload["action"] == "A6b"
    assert payload["effect_tier"] == "RSK3"
    assert payload["outcome"] == "deny"
    assert payload["code"] == "RQ-05"
    assert payload["grant_cell"].startswith("A6b@RSK3=L0")
    assert payload["policy_version"] == table.policy_version


def test_a_routine_allow_is_not_narrated(app_conn, aut_home, table):
    decision = policy.decide(app_conn, request(action="A4", effect_tier="RSK1"), table)
    assert decision.outcome == "allow"
    assert app_conn.execute("SELECT count(*) AS n FROM event").fetchone()["n"] == 0


def test_an_administrative_allow_is_narrated(app_conn, aut_home, table):
    """events.md §4: an allow is logged for A9/A6b and an administrative gate."""
    decision = policy.decide(
        app_conn,
        request(action="A6b", effect_tier="RSK3", actor="human:owner"),
        table,
    )
    assert decision.outcome == "allow"
    types = [row["type"] for row in app_conn.execute("SELECT type FROM event").fetchall()]
    assert types == ["policy.decided"]


# --- S33: an external service never inherits the human grant -----------------


@pytest.mark.parametrize(
    ("action", "tier", "expected"),
    [
        # L0: the human performs the action (the matrix's A6b@RSK3 cell)
        ("A6b", "RSK3", "deny"),
        # L0 at A1@RSK4
        ("A1", "RSK4", "deny"),
        # L1: a human approves each instance
        ("A8", "RSK2", "ask"),
        # L3: the agent path allows
        ("A4", "RSK1", "allow"),
    ],
)
def test_an_external_actor_has_no_human_authority(table, action, tier, expected):
    """`external:<service>` is in the event actor grammar but is not a human (S33 finding A1)."""
    decision = evaluate(request(action=action, effect_tier=tier, actor="external:github"), table)
    assert decision.outcome == expected


def test_an_external_actor_cannot_enact_a_self_change(table):
    decision = evaluate(
        request(action="A9", effect_tier="RSK3", actor="external:github"), table
    )
    assert decision.outcome == "deny"
    assert decision.code == "ESC-06"
