"""The deterministic intake decision (E0.2): four states, every code, no judgement.

The fixture table is the brief's demo table: ``tests/fixtures/intake-requests.json`` drives the
four readiness states and each of RQ-01…RQ-11. This file is store-free; the persistence tests
live in ``test_intake_persistence.py``.
"""

from __future__ import annotations

import pytest
from conftest import base_request, fixture_requests

from autonomus.intake import evaluate, parse_request
from autonomus.refusal import PROTOCOL, Refusal


def decide(request: dict):
    return evaluate(parse_request(request))


def test_the_fixture_table_produces_all_four_readiness_states():
    states = {decide(request).readiness for request in fixture_requests()}
    assert states == {"READY", "READY-BY-TRIAGE", "ASK", "REFUSE"}


def test_the_fixture_table_produces_every_refusal_code():
    codes = {decide(request).code for request in fixture_requests() if decide(request).code}
    assert codes == {f"RQ-{n:02d}" for n in range(1, 12)}


def test_the_three_accepted_fixtures_carry_their_tier_and_profile():
    by_key = {request["task_key"]: decide(request) for request in fixture_requests()}
    assert by_key["E0F-READY-BUGFIX"].readiness == "READY"
    assert by_key["E0F-READY-BUGFIX"].risk_tier == "RSK1"
    assert by_key["E0F-READY-BUGFIX"].verification_profile == "VF-code"
    assert by_key["E0F-READY-DOCS"].readiness == "READY"
    assert by_key["E0F-READY-DOCS"].risk_tier == "RSK0"
    assert by_key["E0F-TRIAGE-RENAME"].readiness == "READY-BY-TRIAGE"
    assert by_key["E0F-TRIAGE-RENAME"].admission_path == "triage"


def test_the_decision_is_pure_and_repeatable():
    request = base_request()
    first, second = decide(request), decide(request)
    assert first.readiness == second.readiness == "READY"
    assert first.request_hash == second.request_hash


def test_a_ready_request_has_seven_fields_and_no_missing_field():
    decision = decide(base_request())
    assert decision.missing_fields == ()
    assert decision.refusal is None
    assert decision.criteria.executable_count == 1
    assert decision.size_est == "S"
    assert decision.request.caps.as_payload()["cost_cap_usd"] == "1.0000"


def test_ask_has_at_most_three_questions_each_with_a_default_and_a_cost():
    request = base_request()
    request.pop("current_behaviour")
    decision = decide(request)
    assert decision.readiness == "ASK"
    assert decision.code is None
    assert 1 <= len(decision.questions) <= 3
    for question in decision.questions:
        assert question.proposed_default
        assert question.cost_of_being_wrong
        assert question.field_id


def test_a_missing_rollback_is_a_clarification_not_a_refusal():
    request = base_request()
    request["risk"] = dict(request["risk"])
    request["risk"].pop("rollback")
    decision = decide(request)
    assert decision.readiness == "ASK"
    assert decision.missing_fields == ("F6-rollback",)


def test_a_missing_cap_or_owner_is_rq_02_not_a_question():
    request = base_request(owner="unassigned")
    decision = decide(request)
    assert decision.readiness == "REFUSE"
    assert decision.code == "RQ-02"

    request = base_request()
    request["caps"] = dict(request["caps"], stop_rule="")
    decision = decide(request)
    assert decision.readiness == "REFUSE"
    assert decision.code == "RQ-02"


def test_a_second_answerable_missing_field_is_still_ask_but_more_is_rq_02():
    request = base_request()
    request.pop("current_behaviour")
    request["risk"] = dict(request["risk"])
    request["risk"].pop("rollback")
    decision = decide(request)
    assert decision.readiness == "ASK"
    assert decision.missing_fields == ("F6-rollback", "F3")

    request = base_request()
    request.pop("current_behaviour")
    request["risk"] = dict(request["risk"])
    request["risk"].pop("rollback")
    request["caps"] = dict(request["caps"], stop_rule="")
    decision = decide(request)
    assert decision.readiness == "REFUSE"
    assert decision.code == "RQ-02"


def test_rq_09_names_the_offending_ac_and_suggests_an_observable():
    decision = decide(
        {
            **base_request(),
            "acceptance": [
                "AC-3: GIVEN the dashboard WHEN a reader looks at it THEN the layout SHALL be "
                "cleaner check: human:it is tidy (fails if it overlaps)\n judge: owner"
            ],
        }
    )
    assert decision.readiness == "REFUSE"
    assert decision.code == "RQ-09"
    assert decision.refusal is not None
    assert "AC-3" in decision.refusal.field_or_hazard
    assert decision.refusal.detail["offending_ac"] == "AC-3"
    assert decision.refusal.what_would_unblock


def test_rq_04_carries_a_proposed_decomposition():
    decision = decide(
        {
            **base_request(),
            "size": {"files": 24, "changed_lines": 300, "contracts": 1},
            "effect": {"paths": ["src/", "tests/", "docs/"]},
        }
    )
    assert decision.code == "RQ-04"
    assert decision.decomposition
    assert len(decision.decomposition) <= 7
    assert "unit 1" in decision.decomposition[0]
    assert decision.refusal is not None
    assert decision.refusal.detail["proposed_decomposition"]


def test_rq_11_names_the_tier_the_class_the_mode_and_the_unblock():
    decision = decide({**base_request(), "effect": {"paths": [".github/workflows/ci.yml"]}})
    assert decision.readiness == "REFUSE"
    assert decision.code == "RQ-11"
    assert decision.risk_tier == "RSK3"
    assert decision.risk_escalated_by and ".github" in decision.risk_escalated_by
    assert decision.refusal is not None
    assert decision.refusal.detail["tier"] == "RSK3"
    assert decision.refusal.detail["task_class"] == "TC-01"
    assert "absent" in decision.refusal.detail["reviewer_mode"]
    assert "code_review" in decision.refusal.field_or_hazard
    assert "reviewer mode" in decision.refusal.what_would_unblock
    # Absence is the representation: no review configuration is invented.
    assert "E2.1" in decision.refusal.detail["review_configuration"]


def test_rq_11_fires_on_the_class_baseline_too():
    # TC-07's baseline is RSK3, so a complete schema-migration request is refused at intake.
    decision = decide(
        {**base_request(), "task_class": "TC-07", "effect": {"paths": ["src/a.py"]}}
    )
    assert decision.code == "RQ-11"
    assert decision.risk_tier == "RSK3"


def test_the_baseline_raises_a_low_proposal_and_the_fail_up_raises_further():
    decision = decide({**base_request(), "risk": {**base_request()["risk"], "proposed_tier": "RSK0"}})
    assert decision.risk_tier == "RSK1"
    assert "tier RSK0 -> RSK1" in decision.risk_reason

    decision = decide({**base_request(), "effect": {"paths": ["migrations/0003_x.sql"]}})
    assert decision.code == "RQ-11"
    assert decision.risk_tier == "RSK3"


def test_an_rsk4_effect_is_rq_05_and_never_executes():
    decision = decide({**base_request(), "effect": {"paths": ["auth/session.py"]}})
    assert decision.code == "RQ-05"
    assert decision.risk_tier == "RSK4"
    assert "never executes" in decision.refusal.what_would_unblock


def test_a_restricted_or_unknown_data_class_is_rq_06():
    assert decide({**base_request(), "data_class": "restricted"}).code == "RQ-06"
    assert decide({**base_request(), "data_class": "cosmic"}).code == "RQ-06"


def test_a_repository_without_access_or_with_a_red_baseline_is_rq_07():
    decision = decide(
        {**base_request(), "repository": {"access": "none", "baseline": "red"}}
    )
    assert decision.code == "RQ-07"

    decision = decide(
        {**base_request(), "repository": {"access": "local", "baseline": "red"}}
    )
    assert decision.code == "RQ-07"

    decision = decide(
        {
            **base_request(),
            "repository": {
                "access": "local",
                "baseline": "listed-failures",
                "known_failing": ["tests/test_flaky.py::test_a"],
            },
        }
    )
    assert decision.readiness == "READY"


def test_a_verification_contract_naming_an_unknown_environment_is_rq_10():
    decision = decide(
        {
            **base_request(),
            "verification": {
                "commands": [{"command": "make build", "env": "gpu-runner", "timeout_s": 60}],
                "skipped": "n/a",
            },
        }
    )
    assert decision.code == "RQ-10"
    assert decision.refusal.detail["command"] == "make build"
    assert decision.refusal.detail["env"] == "gpu-runner"


def test_a_zero_cap_is_budget_exhausted_rq_08():
    decision = decide(
        {**base_request(), "caps": {**base_request()["caps"], "cost_usd": "0.0000"}}
    )
    assert decision.code == "RQ-08"


def test_an_intent_without_an_observable_is_rq_02():
    decision = decide({**base_request(), "intent": "improve onboarding for new users"})
    assert decision.code == "RQ-02"
    assert "F1" in decision.refusal.field_or_hazard


def test_an_absent_acceptance_is_rq_02_and_an_unmechanisable_one_is_rq_09():
    assert decide({**base_request(), "acceptance": []}).code == "RQ-02"
    assert decide({**base_request(), "acceptance": ["looks good"]}).code == "RQ-09"


def test_a_declared_ambiguity_is_rq_03_with_its_readings():
    decision = decide(
        {
            **base_request(),
            "ambiguity": {
                "class": "AMB-3",
                "readings": ["faster with a changed API", "same API, no speed-up"],
                "costs": ["a major bump", "the target is not met"],
            },
        }
    )
    assert decision.code == "RQ-03"
    assert decision.refusal.detail["readings"]


def test_unknown_class_and_refuse_classes_map_to_their_codes():
    assert decide({**base_request(), "task_class": "TC-99"}).code == "RQ-01"
    assert decide({**base_request(), "task_class": "TC-11"}).code == "RQ-01"
    assert decide({**base_request(), "task_class": "TC-12"}).code == "RQ-01"
    assert decide({**base_request(), "task_class": "TC-13"}).code == "RQ-05"
    assert decide({**base_request(), "task_class": "TC-14"}).code == "RQ-03"


def test_a_malformed_request_is_a_protocol_refusal_not_an_rq_code():
    with pytest.raises(Refusal) as caught:
        parse_request({**base_request(), "nonsense": True})
    assert caught.value.code == PROTOCOL

    request = base_request()
    request.pop("caps")
    with pytest.raises(Refusal) as caught:
        parse_request(request)
    assert caught.value.code == PROTOCOL

    with pytest.raises(Refusal) as caught:
        parse_request({**base_request(), "caps": {**base_request()["caps"], "cost_usd": 1.5}})
    assert caught.value.code == PROTOCOL
    assert "float" in caught.value.message


def test_the_request_artifact_labels_its_untrusted_text():
    import json

    request = parse_request(base_request())
    payload = json.loads(request.as_artifact())
    assert payload["untrusted"]["intent"]["trust"] == "untrusted"
    assert payload["untrusted"]["intent"]["provenance"] == "requester"
    assert payload["request"]["task_key"] == "test-ready-bugfix"
