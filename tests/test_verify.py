"""E1.5 — the verification ladder's mechanical half: verdicts, composition, the diff rules, D-064.

The pure rules are tested here with real diff text; the gate set itself is exercised in the session
demo against the first real change (``docs/e1-first-live-change.md``), because a ladder that needs a
repository, a store and a runner is not a unit test.
"""

from __future__ import annotations

import pytest

from steerme import verify
from steerme.refusal import PROTOCOL, Refusal


def gate(gate_id: str, verdict: str, **kwargs) -> verify.GateEvidence:
    return verify.GateEvidence(gate_id=gate_id, verdict=verdict, **kwargs)


# ---------------------------------------------------------------------------
# Composition: worst-of, and not_run is never a pass
# ---------------------------------------------------------------------------


def test_composition_is_worst_of():
    assert verify.compose((gate("V1", "pass"), gate("V4", "pass"))) == "pass"
    assert verify.compose((gate("V1", "pass"), gate("V4", "not_run", skipped_reason="unavailable"))) == "not_run"
    assert (
        verify.compose(
            (gate("V1", "pass"), gate("V4", "not_run", skipped_reason="unavailable"), gate("V6", "error"))
        )
        == "error"
    )
    assert (
        verify.compose((gate("V1", "pass"), gate("V4", "fail"), gate("V6", "error"), gate("V8", "pass")))
        == "fail"
    )


def test_no_gates_is_not_run_not_pass():
    assert verify.compose(()) == "not_run"


def test_the_composition_is_the_profile_s_gates_only():
    """A gate the class's profile does not require is deferred, not composed (E1.5's own reading).

    The first TC-02 change found the opposite: VF-test listed V1, the test-only class has no build
    command, V1 came back `not_run` and the whole change could never compose a pass.
    """
    configured = verify.Profile(
        profile_id="VF-test",
        gates=("V0", "V4", "V5", "V6", "V8"),
        not_run=("V1",),
        v1_commands=(),
        test_command="declared",
        requires_red_before_fix=False,
    )
    gates = (
        gate("V0", "pass"),
        gate("V1", "not_run", skipped_reason="not_applicable"),
        gate("V4", "pass"),
        gate("V5", "pass"),
    )
    inside, outside = verify.split_by_profile(gates, configured)
    assert [item.gate_id for item in inside] == ["V0", "V4", "V5"]
    assert verify.compose(inside) == "pass"
    assert outside == [
        {
            "gate_id": "V1",
            "reason": "not required by the VF-test profile (the ladder ran it: not_run)",
        }
    ]


def test_no_shipped_profile_requires_a_gate_it_cannot_run(tmp_path):
    """`V1` needs a command; a profile with none must not list it as required (it would never pass)."""
    from conftest import make_config_repo
    from steerme import config

    repo = make_config_repo(tmp_path, "schema_version: 1\nmax_concurrent_tasks: 1\n")
    loaded = config.load(repo / "config", repo_root=repo)
    for profile_id in ("VF-code", "VF-test", "VF-doc", "VF-contract"):
        configured = verify.profile(loaded, profile_id)
        if not configured.v1_commands:
            assert "V1" not in configured.gates, profile_id
            assert "V1" in configured.not_run, profile_id


def test_a_not_run_gate_must_carry_a_reason():
    with pytest.raises(Refusal) as caught:
        verify.GateEvidence(gate_id="V3", verdict="not_run")
    assert caught.value.code == PROTOCOL
    assert "skipped_reason" in caught.value.message
    with pytest.raises(Refusal):
        verify.GateEvidence(gate_id="V3", verdict="not_run", skipped_reason="because")


def test_an_unknown_verdict_is_refused():
    with pytest.raises(Refusal):
        verify.GateEvidence(gate_id="V3", verdict="skipped")


# ---------------------------------------------------------------------------
# V6: the mechanical test-diff rules
# ---------------------------------------------------------------------------

NEW_TEST_DIFF = """\
diff --git a/tests/test_matching.py b/tests/test_matching.py
new file mode 100644
--- /dev/null
+++ b/tests/test_matching.py
@@ -0,0 +1,5 @@
+def test_unhappy_is_negative():
+    result = classify("unhappy")
+    assert result.sentiment == "negative"
+    assert result.priority == "medium"
+    assert result.category == "other"
"""

WEAKENED_DIFF = """\
diff --git a/tests/test_matching.py b/tests/test_matching.py
--- a/tests/test_matching.py
+++ b/tests/test_matching.py
@@ -1,4 +1,4 @@
 def test_unhappy_is_negative():
     result = classify("unhappy")
-    assert result.sentiment == "negative"
+    assert result.sentiment is not None
-    assert result.priority == "medium"
"""


def test_a_new_test_diff_has_no_findings():
    assert verify.v6_findings(NEW_TEST_DIFF) == []
    assert verify.added_tests(NEW_TEST_DIFF) == ["test_unhappy_is_negative"]


def test_a_removed_assertion_is_a_finding():
    findings = verify.v6_findings(WEAKENED_DIFF)
    rules = {finding.rule for finding in findings}
    assert "assertion-removed" in rules
    assert "assertion-count-decreased" in rules


def test_a_new_skip_or_xfail_is_a_finding():
    diff = (
        "--- a/tests/test_x.py\n+++ b/tests/test_x.py\n"
        "+@pytest.mark.skip(reason='flaky')\n+def test_something():\n+    assert True\n"
    )
    rules = {finding.rule for finding in verify.v6_findings(diff)}
    assert "new-skip-or-xfail" in rules


def test_a_test_only_change_adds_no_source_findings():
    assert verify.added_tests("--- a/README.md\n+++ b/README.md\n+hello\n") == []


# ---------------------------------------------------------------------------
# The counters and the command runner
# ---------------------------------------------------------------------------


def test_counts_are_read_from_pytest_s_summary_line():
    counts = verify.parse_counts("================ 20 passed, 1 skipped, 1 warning in 1.42s ================")
    assert counts == {"passed": 20, "skipped": 1, "total": 21}
    assert verify.parse_counts("3 failed, 17 passed in 0.2s") == {
        "failed": 3,
        "passed": 17,
        "total": 20,
    }
    assert verify.parse_counts("no summary here") == {}


def test_a_missing_executable_is_an_error_not_a_pass(tmp_path):
    run = verify.run_command(["definitely-not-a-real-tool-xyz", "--version"], cwd=tmp_path)
    assert run.exit_code is None
    assert "not found" in run.output


def test_a_quoted_command_loses_its_quotes_and_keeps_its_spaces():
    argv = verify._command_argv('"C:\\Python Projects\\Arrow\\.venv\\Scripts\\python.exe" -m pytest -q')
    assert argv[0] == "C:\\Python Projects\\Arrow\\.venv\\Scripts\\python.exe"
    assert argv[1:] == ["-m", "pytest", "-q"]


def test_a_command_timeout_is_recorded(tmp_path):
    import sys

    run = verify.run_command(
        [sys.executable, "-c", "import time; time.sleep(5)"], cwd=tmp_path, timeout_s=0.3
    )
    assert run.timed_out is True
    assert run.exit_code is None


def test_the_profile_lookup_refuses_an_unconfigured_profile(tmp_path):
    from conftest import make_config_repo
    from steerme import config

    repo = make_config_repo(tmp_path, "schema_version: 1\nmax_concurrent_tasks: 1\n")
    loaded = config.load(repo / "config", repo_root=repo)
    configured = verify.profile(loaded, "VF-code")
    assert configured.requires_red_before_fix is True
    assert "V0" in configured.gates
    assert "V2" in configured.not_run
    with pytest.raises(Refusal) as caught:
        verify.profile(loaded, "VF-nonexistent")
    assert caught.value.code == "conflict"
