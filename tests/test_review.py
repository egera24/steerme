"""The review record (E1.6, AC-E1-17): the tier, the blind bundle, the AM-003 provenance rule.

Behaviour against the real store and a real (scripted) adapter process: the tier comes from AM-001
§6.6, the bundle is asserted to carry **no author narrative**, a finding binds only when it cites a
reviewed line **and** carries a reproduction or an AC id **and** a reason, and one review run is one
attempt with its ``review.completed`` record.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from steerme import artifacts, review, runtime
from steerme.canonical import canonical_json_bytes, canonical_timestamp
from steerme.refusal import CONFLICT, PROTOCOL, Refusal
from conftest import seed_task

DIFF_SOURCE = """\
diff --git a/app/classifier.py b/app/classifier.py
index 1111111..2222222 100644
--- a/app/classifier.py
+++ b/app/classifier.py
@@ -1,2 +1,4 @@
 def classify(text):
-    return 'other'
+    if 'unhappy' in text:
+        return 'negative'
+    return 'other'
"""

DIFF_TEST = """\
diff --git a/tests/test_classifier.py b/tests/test_classifier.py
index 3333333..4444444 100644
--- a/tests/test_classifier.py
+++ b/tests/test_classifier.py
@@ -1,2 +1,6 @@
 from app.classifier import classify
 
 
+def test_unhappy_is_negative():
+    assert classify('unhappy') == 'negative'
+
+
 def test_classify():
     assert classify('x') == 'other'
"""


@pytest.fixture()
def task(app_conn, owner_conn, aut_home) -> str:
    seed_task(
        owner_conn,
        task_id="T-000501",
        state="working",
        acceptance_payload={
            "criteria": [
                {
                    "id": 1,
                    "check": "assertion:tests/test_classifier.py::test_unhappy_is_negative",
                    "binding_kind": "assertion",
                    "given": "the classifier",
                    "when": "it sees an unhappy ticket",
                    "then": "the sentiment",
                    "shall": "be negative",
                }
            ]
        },
    )
    owner_conn.commit()
    return "T-000501"


def seed_diffs(conn, task_id: str) -> tuple[str, str]:
    source = artifacts.register(
        conn, DIFF_SOURCE.encode(), kind="source_diff", scope="task", data_class="internal",
        media_type="text/x-diff", task_id=task_id,
    )
    test = artifacts.register(
        conn, DIFF_TEST.encode(), kind="test_diff", scope="task", data_class="internal",
        media_type="text/x-diff", task_id=task_id,
    )
    return source.id, test.id


class _Diff:
    """The two fields `review.covers`/`build_bundle` need from a captured ``DiffSet``."""

    def __init__(self, source_ref: str, test_ref: str) -> None:
        self.source_ref = source_ref
        self.test_ref = test_ref
        self.source_sha256 = "a" * 64
        self.test_sha256 = "b" * 64
        self.files_changed = ("app/classifier.py", "tests/test_classifier.py")
        self.test_files = ("tests/test_classifier.py",)
        self.insertions = 6
        self.deletions = 1


def make_record(conn, task_id: str, *, findings: tuple[review.Finding, ...], verdict: str) -> review.ReviewRecord:
    record = review.ReviewRecord(
        task_id=task_id,
        findings_ref="",
        tier="REV1",
        review_tier="second_model",
        tier_reason="a fixture review",
        pairing=None,
        reviewer="agent:reviewer",
        reviewer_mode="agent",
        model_alias="sonnet",
        model_version="fake 1.0",
        prompt_version=review.PROMPT_VERSION,
        narrative_included=False,
        findings=findings,
        suppressed_count=0,
        verdict=verdict,
        claimed_verdict=verdict,
        attempt_id="A-000501-02",
        run_id="R-000501-02",
        bundle_ref="F-000501-000",
        bundle_sha256="c" * 64,
        source_sha256="a" * 64,
        test_sha256="b" * 64,
        gate_evidence_ref=None,
        created_at=canonical_timestamp(canonical_now()),
        implementer_model="opus",
        implementer_lane="lane-claude",
    )
    return review.record_review(conn, record)


def canonical_now():
    from datetime import UTC, datetime

    return datetime.now(UTC)


def finding(**overrides) -> review.Finding:
    base = dict(
        finding_id="FND-01",
        severity="major",
        category="correctness",
        file="app/classifier.py",
        line=2,
        claim="the branch does not cover the mixed case",
        evidence="the diff adds one branch",
        evidence_kind="reproduced",
        binding=True,
        description_reason="a one-line reason",
        reproduction="pytest tests/test_classifier.py::test_unhappy_is_negative fails on the mixed case",
    )
    base.update(overrides)
    return review.Finding(**base)


# --- AM-001 §6.6: the review tier -------------------------------------------


def test_the_review_tier_follows_am_001():
    from steerme.taxonomy import fail_up

    def task(risk, escalated=None):
        return {"risk_tier": risk, "risk_escalated_by": escalated}

    assert review.required_tier(task("RSK0")).tier == "mechanical_only"
    assert review.required_tier(task("RSK2")).tier == "second_model"
    assert review.required_tier(task("RSK3")).tier == "code_review"
    assert review.required_tier(task("RSK1", "the diff touches auth/")).tier == "code_review"
    rsk1 = {**task("RSK1")}
    narrow = _Diff("s", "t")
    narrow.files_changed = ("app/classifier.py",)
    narrow.test_files = ()
    assert review.required_tier(rsk1, diff=narrow).tier == "mechanical_only"
    wide = _Diff("s", "t")
    assert review.required_tier(rsk1, diff=wide).tier == "second_model"
    manifest = _Diff("s", "t")
    manifest.files_changed = ("pyproject.toml",)
    manifest.test_files = ()
    assert review.required_tier(rsk1, diff=manifest).tier == "code_review"
    assert fail_up(["pyproject.toml"])[0] == "RSK2"


# --- the blind bundle (I-3 §4.2, FR-REV-01) ----------------------------------


def test_the_bundle_carries_no_author_narrative(app_conn, owner_conn, task):
    seed_task(
        owner_conn,
        task_id="T-000502",
        state="working",
        request_payload={
            "request": {
                "intent": "AUTHOR-NARRATIVE-MARKER: I changed the classifier because it was fun",
            },
            "untrusted": {},
        },
        acceptance_payload={"criteria": [{"id": 1, "check": "assertion:tests/t.py::test_x"}]},
    )
    owner_conn.commit()
    source_ref, test_ref = seed_diffs(app_conn, "T-000502")
    row = app_conn.execute("SELECT * FROM task WHERE id = %s", ("T-000502",)).fetchone()
    bundle = review.build_bundle(
        app_conn,
        row,
        diff=_Diff(source_ref, test_ref),
        gate_set=None,
        tier=review.required_tier(row, diff=_Diff(source_ref, test_ref)),
    )
    assert "AUTHOR-NARRATIVE-MARKER" not in bundle
    assert "REQUEST" not in bundle
    assert "app/classifier.py" in bundle
    assert "tests/test_classifier.py" in bundle
    assert "TEST DIFF (read this first)" in bundle
    assert "REVIEWED LINES" in bundle
    assert "AC-1" in bundle
    assert "the verification ladder has not run" in bundle


def test_a_bundle_over_the_launch_limit_is_refused(app_conn, owner_conn, task, monkeypatch):
    source_ref, test_ref = seed_diffs(app_conn, task)
    row = app_conn.execute("SELECT * FROM task WHERE id = %s", (task,)).fetchone()
    monkeypatch.setattr(review, "MAX_BUNDLE_BYTES", 100)
    with pytest.raises(Refusal) as caught:
        review.build_bundle(
            app_conn, row, diff=_Diff(source_ref, test_ref), gate_set=None,
            tier=review.TierRequirement("second_model", "fixture"),
        )
    assert caught.value.code == PROTOCOL
    assert "launch limit" in caught.value.message


# --- AM-003 §5: the provenance rule -----------------------------------------


def test_a_finding_binds_only_with_a_cited_line_a_reproduction_and_a_reason():
    index = review.reviewed_index(review.reviewed_lines(DIFF_TEST, DIFF_SOURCE))
    good = review.validate_findings(
        [{"severity": "blocker", "file": "app/classifier.py", "line": 3,
          "claim": "the mixed case is still wrong", "evidence_kind": "reproduced",
          "reproduction": "pytest -q tests/test_classifier.py::test_unhappy_is_negative"}],
        index=index,
        ac_ids={1},
    )[0]
    assert good.binding and good.severity == "blocker" and good.gating

    no_line = review.validate_findings(
        [{"severity": "blocker", "file": "app/classifier.py", "line": 99,
          "claim": "somewhere in this file", "evidence_kind": "reproduced",
          "reproduction": "pytest -q"}],
        index=index,
        ac_ids={1},
    )[0]
    assert not no_line.binding
    assert "not a reviewed line" in no_line.description_reason

    no_reproduction = review.validate_findings(
        [{"severity": "blocker", "file": "app/classifier.py", "line": 3,
          "claim": "looks wrong", "evidence_kind": "reproduced"}],
        index=index,
        ac_ids={1},
    )[0]
    assert not no_reproduction.binding
    assert "without a reproduction" in no_reproduction.description_reason

    ac = review.validate_findings(
        [{"severity": "major", "file": "tests/test_classifier.py", "line": 5,
          "claim": "AC-1 is violated", "evidence_kind": "ac_violation", "ac_id": 1}],
        index=index,
        ac_ids={1},
    )[0]
    assert ac.binding

    fake_ac = review.validate_findings(
        [{"severity": "major", "file": "tests/test_classifier.py", "line": 5,
          "claim": "AC-9 is violated", "evidence_kind": "ac_violation", "ac_id": 9}],
        index=index,
        ac_ids={1},
    )[0]
    assert not fake_ac.binding


def test_an_advisory_finding_cannot_block_or_send_work_back():
    """AC-E1-17: with one binding and one advisory finding, only the binding one gates."""
    index = review.reviewed_index(review.reviewed_lines(DIFF_TEST, DIFF_SOURCE))
    findings = review.validate_findings(
        [
            {"severity": "major", "file": "app/classifier.py", "line": 3,
             "claim": "the mixed case regresses", "evidence_kind": "reproduced",
             "reproduction": "pytest -q tests/test_classifier.py -k mixed"},
            {"severity": "blocker", "file": "app/classifier.py", "line": 500,
             "claim": "this whole design is bad", "evidence_kind": "advisory"},
        ],
        index=index,
        ac_ids={1},
    )
    verdict = review.compose_verdict(findings, "block")
    assert verdict == "block"
    binding = [item for item in findings if item.binding]
    advisory = [item for item in findings if not item.binding]
    assert len(binding) == 1 and len(advisory) == 1
    assert not advisory[0].gating
    # With only the advisory finding, the same claim cannot block: the verdict is approve.
    only_advisory = (findings[1],)
    assert review.compose_verdict(only_advisory, "block") == "approve"
    assert not any(item.gating for item in only_advisory)


def test_insufficient_evidence_is_kept_as_a_verdict():
    index = review.reviewed_index(review.reviewed_lines(DIFF_TEST, DIFF_SOURCE))
    findings = review.validate_findings(
        [{"severity": "minor", "file": "app/classifier.py", "line": 3,
          "claim": "cannot tell", "evidence_kind": "insufficient_evidence"}],
        index=index,
        ac_ids=set(),
    )
    assert review.compose_verdict(findings, "insufficient_evidence") == "insufficient_evidence"


# --- the output contract ----------------------------------------------------


def test_the_output_is_the_last_balanced_json_object():
    text = 'thinking out loud {"not":"it"}\nfinal:\n```json\n{"verdict": "approve", "findings": []}\n```'
    assert review.parse_result(text)["verdict"] == "approve"
    with pytest.raises(Refusal) as caught:
        review.parse_result("no json here at all")
    assert caught.value.code == PROTOCOL


# --- one review run: one attempt, one record --------------------------------


def _fake_review_runtime(payload: dict, *, finishes: bool = True):
    text = "review:\n" + json.dumps(payload)

    def make_runtime(_prompt: str) -> runtime.CodingRuntime:
        return runtime.FakeRuntime(
            runtime.FakeBehaviour(
                events=(
                    runtime.RuntimeEvent(kind="session_started"),
                    runtime.RuntimeEvent(
                        kind="usage",
                        usage={"input_uncached": 900, "cache_read": 0, "cache_write": 0,
                               "output": 120, "reasoning_out": 0},
                        cost_usd="0.010000",
                        cost_source="fake",
                    ),
                    runtime.RuntimeEvent(kind="turn_ended"),
                    runtime.RuntimeEvent(kind="session_ended", text=text, cost_usd="0.010000",
                                         cost_source="fake"),
                ),
                finishes=finishes,
                exit_code=0 if finishes else 1,
            ),
            marker_dir=Path("."),
        )

    return make_runtime


@pytest.fixture()
def changed(app_conn, owner_conn, aut_home, tmp_path):
    """A real repository, a real task, a prepared worktree and the change in it."""
    import support

    upstream, base = support.make_upstream(tmp_path)
    loaded = support.make_config(tmp_path, upstream)
    support.seed_change_task(owner_conn, "T-000601", base)
    diff = support.make_change(app_conn, "T-000601", loaded)
    app_conn.commit()
    return loaded, diff, "T-000601"


def test_one_review_run_is_one_attempt_with_its_record(app_conn, changed):
    loaded, _diff, task = changed
    payload = {
        "verdict": "approve",
        "findings": [
            {"severity": "minor", "category": "maintainability", "file": "app/classifier.py",
             "line": 3, "claim": "the helper could be named better", "evidence": "see the diff",
             "evidence_kind": "advisory"}
        ],
    }
    run = review.run_review(
        app_conn,
        task,
        config=loaded,
        make_runtime=_fake_review_runtime(payload),
        model_alias="sonnet",
        lane_id="lane-claude-review",
        worker_id="test-reviewer",
    )
    app_conn.commit()
    assert run.record.verdict == "approve"
    assert run.record.findings[0].binding is False
    assert run.record.review_tier == "second_model"
    assert run.attempt.cost_usd_total == "0.0200"

    steps = app_conn.execute(
        "SELECT s.stage, s.kind, s.state FROM step AS s JOIN run AS r ON r.id = s.run_id "
        "WHERE r.task_id = %s", (task,)
    ).fetchall()
    assert [(row["stage"], row["kind"], row["state"]) for row in steps] == [
        ("review", "review", "done")
    ]
    events = app_conn.execute(
        "SELECT payload FROM event WHERE task_id = %s AND type = 'review.completed'", (task,)
    ).fetchall()
    assert len(events) == 1
    assert events[0]["payload"]["findings_ref"] == run.record.findings_ref
    assert events[0]["payload"]["narrative_present"] is False
    assert events[0]["payload"]["verdict"] == "approve"
    again = review.get(app_conn, run.record.findings_ref)
    assert again.findings_ref == run.record.findings_ref
    assert again.model_alias == "sonnet"
    turn = app_conn.execute(
        "SELECT payload FROM event WHERE task_id = %s AND type = 'lane.turn'", (task,)
    ).fetchone()
    assert turn["payload"]["cost_coverage"] == "list_cost"
    # The reviewer's own model is recorded, and it is not the implementer's: this task never had an
    # implement run, so the record says so rather than inventing one.
    assert "opus" not in again.render() or again.implementer_model == ""


def test_a_review_attempt_that_does_not_finish_records_nothing(app_conn, changed):
    loaded, _diff, task = changed
    with pytest.raises(Refusal) as caught:
        review.run_review(
            app_conn,
            task,
            config=loaded,
            make_runtime=_fake_review_runtime(
                {"verdict": "approve", "findings": []}, finishes=False
            ),
            model_alias="sonnet",
            lane_id="lane-claude-review",
            worker_id="test-reviewer",
        )
    app_conn.rollback()
    assert caught.value.code == PROTOCOL
    assert "no review record was written" in caught.value.message
    assert app_conn.execute(
        "SELECT count(*) AS n FROM event WHERE type = 'review.completed'"
    ).fetchone()["n"] == 0


def test_an_unparseable_reviewer_answer_is_refused(app_conn, changed):
    loaded, _diff, task = changed

    def make_runtime(_prompt: str) -> runtime.CodingRuntime:
        return runtime.FakeRuntime(
            runtime.FakeBehaviour(
                events=(
                    runtime.RuntimeEvent(kind="session_started"),
                    runtime.RuntimeEvent(kind="turn_ended"),
                    runtime.RuntimeEvent(kind="session_ended", text="Everything looks fine to me!"),
                ),
                exit_code=0,
            ),
            marker_dir=Path("."),
        )

    with pytest.raises(Refusal) as caught:
        review.run_review(
            app_conn,
            task,
            config=loaded,
            make_runtime=make_runtime,
            model_alias="sonnet",
            lane_id="lane-claude-review",
            worker_id="test-reviewer",
        )
    app_conn.rollback()
    assert caught.value.code == PROTOCOL
    assert "no findings JSON" in caught.value.message


def test_a_record_is_bound_to_the_diff_it_reviewed(app_conn, task):
    source_ref, test_ref = seed_diffs(app_conn, task)
    current = _Diff(source_ref, test_ref)
    record = make_record(app_conn, task, findings=(), verdict="approve")
    assert review.covers(record, current)
    other = _Diff(source_ref, test_ref)
    other.source_sha256 = "d" * 64
    assert not review.covers(record, other)
    assert review.latest(app_conn, task).findings_ref == record.findings_ref


def test_the_record_carries_the_reviewers_model_and_not_the_implementers(app_conn, task):
    source_ref, test_ref = seed_diffs(app_conn, task)
    record = make_record(app_conn, task, findings=(), verdict="approve")
    assert record.model_alias == "sonnet"
    payload = json.loads(artifacts.read(app_conn, record.findings_ref).decode())
    assert payload["narrative_included"] is False
    assert payload["review"] == "REV1"

