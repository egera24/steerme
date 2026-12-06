"""The taxonomy is one place and it is complete: 14 classes, 7 fields, 4 states, 11+10 codes."""

from __future__ import annotations

import pytest

from autonomus import taxonomy
from autonomus.taxonomy import (
    ANSWERABLE_FIELDS,
    ESCALATIONS,
    MAX_CLARIFICATION_QUESTIONS,
    READINESS_FIELDS,
    READINESS_STATES,
    REFUSALS,
    SIZE_MAX_CONTRACTS,
    SIZE_MAX_FILES,
    SIZE_MAX_LINES,
    TASK_CLASS,
    TASK_CLASSES_ALL,
    VERIFICATION_PROFILE,
    baseline_tier,
    code_record,
    fail_up,
    risk_rank,
    size_for,
)


def test_the_class_set_is_the_closed_fourteen_plus_one_subclass():
    assert len(TASK_CLASSES_ALL) == 14
    assert tuple(TASK_CLASSES_ALL) == tuple(f"TC-{n:02d}" for n in range(1, 15))
    # TC-05M is the only sub-class: it exists so a major bump cannot use the auto path.
    assert set(TASK_CLASS) == set(TASK_CLASSES_ALL) | {"TC-05M"}
    assert TASK_CLASS["TC-05M"].admission_path == "triage"
    assert TASK_CLASS["TC-05M"].tier_min == "RSK3"


def test_every_class_has_an_admission_path_a_tier_range_and_a_profile():
    for code, entry in TASK_CLASS.items():
        assert entry.code == code
        assert entry.admission_path in taxonomy.ADMISSION_PATHS
        assert entry.verification_profile in VERIFICATION_PROFILE
        assert entry.name and entry.definition
        if entry.tier_min is None:
            assert entry.tier_max is None
            assert entry.admission_path == "refuse"
        else:
            assert entry.tier_min in taxonomy.RISK_TIERS
            assert entry.tier_max in taxonomy.RISK_TIERS
            assert risk_rank(entry.tier_min) <= risk_rank(entry.tier_max)


def test_the_three_admission_paths_are_all_used():
    paths = {entry.admission_path for entry in TASK_CLASS.values()}
    assert paths == {"auto", "triage", "refuse"}
    auto = {code for code, entry in TASK_CLASS.items() if entry.admission_path == "auto"}
    triage = {code for code, entry in TASK_CLASS.items() if entry.admission_path == "triage"}
    refuse = {code for code, entry in TASK_CLASS.items() if entry.admission_path == "refuse"}
    assert auto == {"TC-01", "TC-02", "TC-03", "TC-04", "TC-05", "TC-06", "TC-10"}
    assert triage == {"TC-05M", "TC-07", "TC-08", "TC-09"}
    assert refuse == {"TC-11", "TC-12", "TC-13", "TC-14"}


def test_the_refuse_classes_carry_the_documented_codes():
    assert TASK_CLASS["TC-11"].refusal_code == "RQ-01"
    assert TASK_CLASS["TC-12"].refusal_code == "RQ-01"
    assert TASK_CLASS["TC-13"].refusal_code == "RQ-05"
    assert TASK_CLASS["TC-14"].refusal_code == "RQ-03"


def test_the_seven_readiness_fields_and_the_answerable_subset():
    assert [field.field_id for field in READINESS_FIELDS] == [f"F{n}" for n in range(1, 8)]
    for field in READINESS_FIELDS:
        assert field.name and field.required_content and field.predicate
        assert field.missing_code in REFUSALS
    # Only F3 and F6's rollback can be answered by the requester at intake.
    assert ANSWERABLE_FIELDS == frozenset({"F3", "F6", "F6-rollback"})
    assert MAX_CLARIFICATION_QUESTIONS == 3


def test_the_four_readiness_states():
    assert READINESS_STATES == ("READY", "READY-BY-TRIAGE", "ASK", "REFUSE")
    assert set(taxonomy.READINESS_STATE_MEANING) == set(READINESS_STATES)


def test_the_eleven_refusals_and_ten_escalations_exist_exactly_once():
    assert sorted(REFUSALS) == [f"RQ-{n:02d}" for n in range(1, 12)]
    assert sorted(ESCALATIONS) == [f"ESC-{n:02d}" for n in range(1, 11)]
    for record in (*REFUSALS.values(), *ESCALATIONS.values()):
        assert record.decider
        assert record.decider_kind in ("rule", "human")
        assert record.required_evidence
        assert record.default_action
    for record in REFUSALS.values():
        assert record.retry_rule
    for record in ESCALATIONS.values():
        assert record.sla


def test_rq_11_names_the_review_tier_and_the_failed_mode():
    record = REFUSALS["RQ-11"]
    assert "code review" in record.meaning
    assert "reviewer_mode" in record.required_evidence
    assert "what_would_unblock" in record.required_evidence
    assert "code_review" in record.retry_rule
    assert record.decider == "owner"


def test_an_unknown_code_is_a_programming_error():
    with pytest.raises(KeyError):
        code_record("RQ-12")
    with pytest.raises(KeyError):
        code_record("ESC-11")
    assert code_record("RQ-09").code == "RQ-09"
    assert code_record("ESC-06").code == "ESC-06"


def test_size_classes_and_the_xl_rule():
    assert size_for(files=1, changed_lines=50, contracts=0) == "S"
    assert size_for(files=2, changed_lines=50, contracts=0) == "M"
    assert size_for(files=10, changed_lines=400, contracts=1) == "M"
    assert size_for(files=11, changed_lines=400, contracts=1) == "L"
    assert size_for(files=20, changed_lines=800, contracts=1) == "L"
    # any single trigger makes it XL
    assert size_for(files=SIZE_MAX_FILES["L"] + 1, changed_lines=10, contracts=0) == "XL"
    assert size_for(files=1, changed_lines=SIZE_MAX_LINES["L"] + 1, contracts=0) == "XL"
    assert size_for(files=1, changed_lines=10, contracts=SIZE_MAX_CONTRACTS["L"] + 1) == "XL"


def test_the_class_baseline_may_raise_but_never_lower():
    assert baseline_tier("TC-01", "RSK0") == "RSK1"  # below the class floor: raised
    assert baseline_tier("TC-01", "RSK2") == "RSK2"
    assert baseline_tier("TC-03", "RSK2") == "RSK2"  # above the range: kept, never lowered


def test_fail_up_triggers_raise_the_tier_mechanically():
    assert fail_up([".github/workflows/ci.yml"])[0] == "RSK3"
    assert fail_up(["ci/build.sh"])[0] == "RSK3"
    assert fail_up(["auth/session.py"])[0] == "RSK4"
    assert fail_up(["crypto/hash.py"])[0] == "RSK4"
    assert fail_up(["migrations/0003_x.sql"])[0] == "RSK3"
    assert fail_up(["AGENTS.md"])[0] == "RSK3"
    assert fail_up(["uv.lock"])[0] == "RSK2"
    assert fail_up(["Dockerfile"])[0] == "RSK2"
    assert fail_up(["src/app.py"]) == (None, ())
    # the major bump and the new licence raise a manifest to RSK3
    assert fail_up(["pyproject.toml"], dependency_bump="major")[0] == "RSK3"
    assert fail_up(["pyproject.toml"], new_licence=True)[0] == "RSK3"
    assert fail_up(["src/app.py"], deletes_public_symbol=True)[0] == "RSK3"
    assert fail_up(["src/app.py"], reference_count=51)[0] == "RSK3"


def test_a_higher_trigger_wins_and_the_names_are_returned():
    tier, triggers = fail_up(["auth/session.py", ".github/workflows/ci.yml", "src/app.py"])
    assert tier == "RSK4"
    assert any("security-sensitive" in item for item in triggers)
    assert any("CI or hooks" in item for item in triggers)
