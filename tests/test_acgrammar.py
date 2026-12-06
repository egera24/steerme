"""The AC grammar: §6.2 syntax, §6.3 bindings, §6.4 mechanical validation (AC-E0-04's input)."""

from __future__ import annotations

from autonomus import acgrammar
from autonomus.acgrammar import BINDING_KINDS, EXECUTABLE_BINDINGS, parse

BUG_FIX_ACS = [
    "AC-1: GIVEN the current commit WHEN `pytest tests/test_amount.py -k comma` runs THEN the exit "
    "code SHALL be 0\n check: assertion:tests/test_amount.py::test_comma_decimal",
    "AC-2: GIVEN the current commit WHEN `pytest tests/` runs THEN no previously passing test SHALL "
    "fail\n check: exec:pytest -q",
    "AC-3: GIVEN the diff WHEN the test files are read THEN no assertion SHALL be deleted or "
    "skipped\n check: diff:assertion-count-non-decreasing",
]

DOCS_ACS = [
    "AC-1: GIVEN the repository WHEN `python -m doclint README.md` runs THEN the exit code SHALL be 0\n"
    " check: exec:python -m doclint README.md",
    "AC-2: GIVEN the diff WHEN the sources are inspected THEN no non-documentation file SHALL "
    "change\n check: diff:paths-only(docs/**,README.md,*.md)",
    "AC-3: GIVEN the README WHEN a reader looks for `--dry-run` THEN the flag SHALL be described "
    "with its default\n check: human:the flag is named with its default (fails if it is named "
    "without a default)\n judge: owner",
]


def test_the_worked_bug_fix_example_parses_and_is_fully_executable():
    result = parse(BUG_FIX_ACS)
    assert result.ok, [error.render() for error in result.errors]
    assert len(result.criteria) == 3
    assert result.executable_count == 3
    assert [item.binding_text() for item in result.criteria] == [
        "assertion:tests/test_amount.py::test_comma_decimal",
        "exec:pytest -q",
        "diff:assertion-count-non-decreasing",
    ]
    assert result.criteria[0].given == "the current commit"
    assert result.criteria[0].shall == "be 0"


def test_the_worked_docs_example_allows_one_human_criterion_beside_executable_ones():
    result = parse(DOCS_ACS)
    assert result.ok, [error.render() for error in result.errors]
    human = result.criteria[2]
    assert human.check.kind == "human"
    assert human.judge == "owner"
    assert result.executable_count == 2


def test_binding_kinds_are_the_closed_set():
    assert BINDING_KINDS == ("exec", "assertion", "static", "diff", "probe", "human")
    assert EXECUTABLE_BINDINGS == frozenset({"exec", "assertion", "static", "diff"})


def test_forbidden_wording_is_rejected_with_a_suggestion_naming_the_ac():
    result = parse(
        [
            "AC-4: GIVEN a module WHEN it is read THEN the file SHALL be cleaner "
            "check: diff:no-lint"
        ]
    )
    assert not result.ok
    error = next(item for item in result.errors if item.rule == "rule-5")
    assert error.ac_id == 4
    assert "cleaner" in error.message or error.suggestion
    assert error.suggestion


def test_forbidden_wording_with_a_measurable_predicate_is_accepted():
    result = parse(
        [
            "AC-1: GIVEN the service WHEN it starts THEN the startup SHALL be no slower than 200 ms "
            "check: exec:pytest -q"
        ]
    )
    assert result.ok, [error.render() for error in result.errors]


def test_a_human_binding_needs_a_judge():
    result = parse(
        [
            "AC-1: GIVEN the README WHEN a reader looks THEN the flag SHALL be described check: "
            "human:the flag is named (fails if it is not)"
        ]
    )
    assert not result.ok
    assert any(error.rule == "rule-4" and "judge" in error.message for error in result.errors)


def test_a_human_rubric_is_at_most_three_lines_and_states_fails_if():
    too_long = parse(
        [
            "AC-1: GIVEN a WHEN b THEN the file SHALL exist check: human:one\n two\n three\n four\n"
            " judge: owner"
        ]
    )
    assert not too_long.ok
    assert any("three lines" in error.message for error in too_long.errors)

    no_fails_if = parse(
        ["AC-1: GIVEN a WHEN b THEN the file SHALL exist check: human:the file looks right\n judge: owner"]
    )
    assert not no_fails_if.ok
    assert any("fails if" in error.message for error in no_fails_if.errors)


def test_a_task_whose_every_criterion_is_human_or_probe_is_refused_by_rule_1():
    human_only = parse(
        [
            "AC-1: GIVEN a WHEN b THEN the page SHALL look tidy check: human:it is tidy (fails if it "
            "overlaps)\n judge: owner"
        ]
    )
    assert not human_only.ok
    assert human_only.executable_count == 0
    assert any("no executable binding" in error.message for error in human_only.errors)

    probe_only = parse(["AC-1: GIVEN a WHEN b THEN the ratio SHALL be 2 check: probe:EXP-999"])
    assert not probe_only.ok
    assert probe_only.executable_count == 0
    assert any("no executable binding" in error.message for error in probe_only.errors)


def test_a_missing_keyword_or_check_names_the_ac():
    result = parse(["AC-7: GIVEN a WHEN b THEN the exit code SHALL be 0"])
    assert not result.ok
    assert result.first_error.ac_id == 7
    assert "check: binding" in result.first_error.message


def test_an_unknown_binding_kind_is_rejected():
    result = parse(["AC-1: GIVEN a WHEN b THEN the exit code SHALL be 0 check: screenshot:looks"])
    assert not result.ok
    assert any(error.rule == "rule-2" for error in result.errors)


def test_a_duplicate_id_is_rejected():
    result = parse(
        [
            "AC-1: GIVEN a WHEN b THEN the exit code SHALL be 0 check: exec:true",
            "AC-1: GIVEN a WHEN b THEN the exit code SHALL be 1 check: exec:false",
        ]
    )
    assert not result.ok
    assert any("duplicate" in error.message for error in result.errors)


def test_a_timeout_must_be_a_positive_integer():
    result = parse(
        ["AC-1: GIVEN a WHEN b THEN the exit code SHALL be 0 check: exec:true timeout: soon"]
    )
    assert not result.ok
    result = parse(
        ["AC-1: GIVEN a WHEN b THEN the exit code SHALL be 0 check: exec:true timeout: 0"]
    )
    assert not result.ok


def test_no_acceptance_at_all_is_an_error_not_a_crash():
    result = parse([])
    assert not result.ok
    assert result.first_error.ac_id is None


def test_a_non_list_input_is_a_programming_error():
    try:
        parse("AC-1: ...")  # type: ignore[arg-type]
    except TypeError as exc:
        assert "list of strings" in str(exc)
    else:  # pragma: no cover
        raise AssertionError("a bare string must be a TypeError")


def test_the_suggested_observable_is_a_rewrite_hint():
    assert "value" in acgrammar.suggested_observable("the page looks nice")
    assert "bind" in acgrammar.suggested_observable("the exit code")
