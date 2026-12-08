"""The typed plan (E1.3, AC-E1-11/-12): validation, the AC→check map, the checkpoint and re-plans.

The store is the real one and the acceptance criteria are the fixture's real grammar (``AC-1`` an
``assertion:`` binding, ``AC-2`` an ``exec:`` one). What is tested is the mechanical part: a plan that
does not map or does not serve every criterion is refused and nothing is recorded; an RSK3 plan parks
the task at the ``plan`` gate before the first edit; a new plan version invalidates the approval it was
bound to and re-enters the checkpoint.
"""

from __future__ import annotations

import pytest

from steerme import approvals, artifacts, drill, eventlog, lifecycle, packet, plan, policy, tasks
from steerme.refusal import CONFLICT, PROTOCOL, Refusal

import support

OWNER = "human:owner"
TABLE = None  # the shipped table, built per test (it is cheap and stateless)


def table():
    return policy.shipped_table()


def plan_doc(task_id: str, **overrides):
    """A complete plan for the fixture task: two criteria, two steps, one map each."""
    document = {
        "schema_version": plan.PLAN_SCHEMA_VERSION,
        "task_id": task_id,
        "summary": "fix the classifier's unhappy branch and prove it with the new test",
        "steps": [
            {
                "id": 1,
                "action": "make 'unhappy' classify as negative",
                "files": ["app/classifier.py"],
                "contracts": [],
                "serves": [1],
            },
            {
                "id": 2,
                "action": "add the regression test and run the suite",
                "files": ["tests/test_classifier.py"],
                "contracts": [],
                "serves": [1, 2],
            },
        ],
        "ac_mapping": {
            "1": "assertion:tests/test_classifier.py::test_unhappy_is_negative",
            "2": "exec:python -m pytest -q",
        },
        "risks": ["the branch order may regress another class"],
        "rollback": "revert the task's single commit",
        "stop_rule": "park at 80%, cancel at 100%",
    }
    document.update(overrides)
    return document


@pytest.fixture()
def rsk2(owner_conn, app_conn, tmp_path):
    """An RSK2 task (queued) with the fixture's two acceptance criteria; no repository needed."""
    upstream, base = support.make_upstream(tmp_path)
    loaded = support.make_config(tmp_path, upstream)
    support.seed_change_task(owner_conn, "T-000901", base, state="queued", risk_tier="RSK2")
    app_conn.commit()
    return loaded, "T-000901"


@pytest.fixture()
def rsk3(owner_conn, app_conn, tmp_path):
    upstream, base = support.make_upstream(tmp_path)
    loaded = support.make_config(tmp_path, upstream)
    support.seed_change_task(owner_conn, "T-000902", base, state="queued", risk_tier="RSK3")
    app_conn.commit()
    return loaded, "T-000902"


# --- AC-E1-11: validate, record, map ---------------------------------------


def test_a_valid_rsk2_plan_is_recorded_with_its_ac_map(app_conn, rsk2):
    loaded, task = rsk2
    result = plan.record(app_conn, task, plan_doc(task), config=loaded, table=table())
    app_conn.commit()
    assert result.record.plan_ref.startswith("F-")
    assert result.record.ac_mapping_ref != result.record.plan_ref
    assert not result.record.requires_approval
    row = app_conn.execute("SELECT * FROM task WHERE id = %s", (task,)).fetchone()
    assert row["state"] == "queued"  # an RSK2 plan is bundled with the change, not a checkpoint
    event = app_conn.execute(
        "SELECT payload FROM event WHERE task_id = %s AND type = 'plan.recorded'", (task,)
    ).fetchone()["payload"]
    assert event["plan_ref"] == result.record.plan_ref
    assert event["ac_mapping_ref"] == result.record.ac_mapping_ref
    assert event["plan_schema_version"] == plan.PLAN_SCHEMA_VERSION
    assert event["requires_approval"] is False
    # Both artifacts re-read (content-addressed), and the map agrees with the criteria.
    assert artifacts.read(app_conn, result.record.plan_ref)
    assert result.record.document.ac_mapping["1"].startswith("assertion:")
    shown = plan.current(app_conn, task, table=table())
    assert shown is not None and shown.approved


def test_a_plan_missing_a_binding_is_refused_and_nothing_is_recorded(app_conn, rsk2):
    loaded, task = rsk2
    document = plan_doc(task, ac_mapping={"1": "assertion:tests/test_classifier.py::test_unhappy_is_negative"})
    with pytest.raises(Refusal) as caught:
        plan.record(app_conn, task, document, config=loaded, table=table())
    assert caught.value.code == PROTOCOL
    assert "AC-2 has no ac_mapping entry" in caught.value.detail
    app_conn.rollback()
    assert plan.latest(app_conn, task) is None
    assert app_conn.execute(
        "SELECT count(*) AS n FROM event WHERE task_id = %s AND type = 'plan.recorded'", (task,)
    ).fetchone()["n"] == 0


def test_the_map_must_be_the_criterion_s_own_check(app_conn, rsk2):
    loaded, task = rsk2
    document = plan_doc(task)
    document["ac_mapping"]["2"] = "exec:pytest tests/other.py"
    with pytest.raises(Refusal) as caught:
        plan.record(app_conn, task, document, config=loaded, table=table())
    assert "declared check" in caught.value.detail
    app_conn.rollback()


def test_every_criterion_must_be_served_by_a_step(app_conn, rsk2):
    loaded, task = rsk2
    document = plan_doc(task)
    document["steps"] = [document["steps"][0]]  # only AC-1 is served now
    with pytest.raises(Refusal) as caught:
        plan.record(app_conn, task, document, config=loaded, table=table())
    assert "AC-2 is not served by any step" in caught.value.detail
    app_conn.rollback()


def test_a_step_serving_an_unknown_criterion_is_refused(app_conn, rsk2):
    loaded, task = rsk2
    document = plan_doc(task)
    document["steps"][0]["serves"] = [1, 9]
    with pytest.raises(Refusal) as caught:
        plan.record(app_conn, task, document, config=loaded, table=table())
    assert "does not have" in caught.value.detail
    app_conn.rollback()


def test_an_unknown_key_and_a_wrong_task_are_refused(app_conn, rsk2):
    loaded, task = rsk2
    with pytest.raises(Refusal) as caught:
        plan.record(app_conn, task, plan_doc(task, surprise="x"), config=loaded, table=table())
    assert "unknown key" in caught.value.detail
    app_conn.rollback()
    with pytest.raises(Refusal) as caught:
        plan.record(app_conn, task, plan_doc("T-000999"), config=loaded, table=table())
    assert "task_id must be" in caught.value.detail
    app_conn.rollback()


# --- AC-E1-12: the RSK3 checkpoint before the first edit -------------------


def test_a_plan_for_an_rsk2_task_is_required_before_the_first_edit(app_conn, rsk2):
    loaded, task = rsk2
    with pytest.raises(Refusal) as caught:
        drill.claim_task(
            app_conn,
            worker_id="w",
            lease_seconds=600,
            table=table(),
            task_id=task,
            stage="implement",
        )
    assert caught.value.code == CONFLICT
    assert "no typed plan" in caught.value.message
    app_conn.rollback()


def test_an_rsk3_plan_parks_the_task_at_the_plan_gate(app_conn, rsk3):
    loaded, task = rsk3
    result = plan.record(app_conn, task, plan_doc(task), config=loaded, table=table())
    app_conn.commit()
    assert result.record.requires_approval
    assert result.transition == "T-07"
    assert result.approval_id
    row = app_conn.execute("SELECT * FROM task WHERE id = %s", (task,)).fetchone()
    assert (row["state"], row["park_reason"]) == ("parked", "approval")
    gate = app_conn.execute(
        "SELECT * FROM approval WHERE task_id = %s AND gate = 'plan'", (task,)
    ).fetchone()
    assert gate["decision"] is None
    assert gate["packet_ref"] == result.packet_ref
    page = packet.read(app_conn, result.packet_ref)
    assert "PLAN  2 step(s) · AC 2/2 mapped" in page
    assert "this page opens the plan checkpoi" in page  # the prose line is clamped at 100 columns
    recorded = packet._payload(app_conn, result.packet_ref)  # noqa: SLF001 - the full payload
    assert recorded["payload"]["plan"]["checkpoint"] == "this page opens the plan checkpoint"
    assert "approve (T-08: the first edit)" in page
    # The first edit is refused while the checkpoint is undecided.
    with pytest.raises(Refusal) as caught:
        plan.require_approved(app_conn, task, table=table())
    assert "not open" in caught.value.message or "undecided" in caught.value.message
    app_conn.rollback()


def test_the_checkpoint_approval_releases_the_run(app_conn, rsk3):
    loaded, task = rsk3
    result = plan.record(app_conn, task, plan_doc(task), config=loaded, table=table())
    app_conn.commit()
    row = app_conn.execute(
        "SELECT * FROM approval WHERE id = %s", (result.approval_id,)
    ).fetchone()
    approvals.decide(
        app_conn,
        result.approval_id,
        actor=OWNER,
        decision="approve",
        reason="the plan names the check for each criterion",
        shown_evidence_hash=row["evidence_hash"],
        shown_policy_version=row["policy_version"],
        spent_minutes=3,
        current_policy_version=table().policy_version,
        view="owner",
    )
    app_conn.commit()
    approved = plan.resume(app_conn, task, table=table())
    app_conn.commit()
    assert approved.approved
    state = app_conn.execute("SELECT state FROM task WHERE id = %s", (task,)).fetchone()["state"]
    assert state == "working"
    assert plan.require_approved(app_conn, task, table=table()) is not None


def test_a_new_plan_version_invalidates_and_re_enters_the_checkpoint(app_conn, rsk3):
    loaded, task = rsk3
    first = plan.record(app_conn, task, plan_doc(task), config=loaded, table=table())
    app_conn.commit()
    row = app_conn.execute("SELECT * FROM approval WHERE id = %s", (first.approval_id,)).fetchone()
    approvals.decide(
        app_conn,
        first.approval_id,
        actor=OWNER,
        decision="approve",
        reason="approved",
        shown_evidence_hash=row["evidence_hash"],
        shown_policy_version=row["policy_version"],
        spent_minutes=2,
        current_policy_version=table().policy_version,
    )
    app_conn.commit()
    plan.resume(app_conn, task, table=table())
    app_conn.commit()
    assert app_conn.execute(
        "SELECT state FROM task WHERE id = %s", (task,)
    ).fetchone()["state"] == "working"

    # A materially different plan (a different step) — FR-PLN-03.
    changed = plan_doc(task)
    changed["steps"][1]["action"] = "add the regression test, run the suite and re-check the branch"
    second = plan.record(app_conn, task, changed, config=loaded, table=table())
    app_conn.commit()
    assert second.material is True
    old = app_conn.execute(
        "SELECT * FROM approval WHERE id = %s", (first.approval_id,)
    ).fetchone()
    assert old["invalidated_by"] == "evidence_change"
    event = app_conn.execute(
        "SELECT payload FROM event WHERE task_id = %s AND type = 'plan.recorded' ORDER BY seq DESC LIMIT 1",
        (task,),
    ).fetchone()["payload"]
    assert event["material_change"] is True
    assert event["replaces"] == first.record.plan_ref
    row = app_conn.execute("SELECT * FROM task WHERE id = %s", (task,)).fetchone()
    assert (row["state"], row["park_reason"]) == ("parked", "approval")  # re-entered, held
    transitions = [
        item["payload"]["transition"]
        for item in app_conn.execute(
            "SELECT payload FROM event WHERE task_id = %s AND type = 'task.transitioned'", (task,)
        ).fetchall()
    ]
    assert "T-19" in transitions and transitions.count("T-07") == 2


def test_a_wording_only_version_is_recorded_as_not_material(app_conn, rsk3):
    loaded, task = rsk3
    first = plan.record(app_conn, task, plan_doc(task), config=loaded, table=table())
    app_conn.commit()
    second = plan.record(
        app_conn, task, plan_doc(task, summary="clearer words, same work"), config=loaded, table=table()
    )
    app_conn.commit()
    assert second.material is False
    event = app_conn.execute(
        "SELECT payload FROM event WHERE task_id = %s AND type = 'plan.recorded' ORDER BY seq DESC LIMIT 1",
        (task,),
    ).fetchone()["payload"]
    assert event["material_change"] is False
    # The first page's approval was bound to it, so it is withdrawn and the new page is the gate.
    old = app_conn.execute("SELECT * FROM approval WHERE id = %s", (first.approval_id,)).fetchone()
    assert old["invalidated_by"] == "evidence_change"
    current = plan.current(app_conn, task, table=table())
    assert current is not None and current.approval_id != first.approval_id
    assert current.approval_decision is None


def test_an_rsk3_change_cannot_claim_before_its_plan(app_conn, rsk3):
    loaded, task = rsk3
    with pytest.raises(Refusal) as caught:
        drill.claim_task(
            app_conn, worker_id="w", lease_seconds=600, table=table(), task_id=task,
            stage="implement",
        )
    assert caught.value.code == CONFLICT
    assert "typed plan" in caught.value.message
    app_conn.rollback()


def test_an_rsk1_task_needs_no_plan(app_conn, owner_conn, aut_home, tmp_path):
    upstream, base = support.make_upstream(tmp_path)
    loaded = support.make_config(tmp_path, upstream)
    support.seed_change_task(owner_conn, "T-000903", base, state="queued", risk_tier="RSK1")
    app_conn.commit()
    assert plan.require_approved(app_conn, "T-000903", table=table()) is None


# --- The packet shows the plan (E1.3's packet half) ------------------------


def test_the_packet_shows_the_plan_and_its_ac_map(app_conn, rsk2):
    loaded, task = rsk2
    result = plan.record(app_conn, task, plan_doc(task), config=loaded, table=table())
    app_conn.commit()
    built = packet.build(app_conn, task, config=loaded)
    assert built.payload["plan"]["recorded"] is True
    assert built.payload["plan"]["ref"] == result.record.plan_ref
    assert built.payload["plan"]["mapped"] == 2
    assert "PLAN  2 step(s) · AC 2/2 mapped" in built.rendered
    assert "the typed plan for RSK2+" not in [item for item, _why in packet.OMITTED]


def test_the_page_says_an_rsk2_task_has_no_plan(app_conn, rsk2):
    loaded, task = rsk2
    built = packet.build(app_conn, task, config=loaded)
    assert built.payload["plan"]["recorded"] is False
    assert built.payload["plan"]["required"] is True
    assert "PLAN  none recorded" in built.rendered
