"""Regression tests for the E0 review's confirmed findings (D-072, 2026-12-06).

Each test names the finding it locks down. The review note that produced them is
`research/notes/E0-review-2026-12-06.md` in the planning workspace; a finding is only "fixed" here if
this file would fail on the code as it was reviewed.
"""

from __future__ import annotations

import hashlib
from dataclasses import replace

import pytest

from steerme import approvals, audit, config, drill, lifecycle, policy, secretscan, startup, tasks
from steerme.artifacts import register as register_artifact
from steerme.canonical import canonical_json_bytes
from steerme.paths import repo_root
from steerme.policy import PolicyRequest, PolicyTable
from steerme.refusal import ARTIFACT_INVALID, CONFLICT, POLICY_DENIED, PROTOCOL, Refusal
from conftest import CONFIG_DIR, seed_task

OWNER = "human:owner"


def assert_refusal(code: str, call) -> Refusal:
    with pytest.raises(Refusal) as caught:
        call()
    assert caught.value.code == code, caught.value.render()
    return caught.value


@pytest.fixture(scope="module")
def table() -> PolicyTable:
    return PolicyTable.from_config(config.load(CONFIG_DIR, repo_root=repo_root()))


# --- F1 / B6: the engine derives a self-change from the path ------------------


def test_a_policy_file_edit_is_a_self_change_even_without_the_flag(table):
    """The review's blocker: `path` was never read, so A3 on config/** was an allow."""
    decision = policy.evaluate(
        PolicyRequest(action="A3", effect_tier="RSK1", path="config/autonomy.yaml"), table
    )
    assert (decision.outcome, decision.code, decision.rule) == ("deny", "ESC-06", "self-change")
    ci = policy.evaluate(
        PolicyRequest(action="A3", effect_tier="RSK1", path=".github/workflows/ci.yml"), table
    )
    assert (ci.outcome, ci.code) == ("deny", "ESC-06")
    ordinary = policy.evaluate(
        PolicyRequest(action="A3", effect_tier="RSK1", path="src/steerme/policy.py"), table
    )
    assert ordinary.outcome == "allow"


def test_the_matrix_is_checked_before_the_self_change_rule(table):
    """A prohibited cell cannot be rescued by a flag (matrix ✖: no level, no exception)."""
    decision = policy.evaluate(
        PolicyRequest(
            action="A6a", effect_tier="RSK4", actor="human:owner", self_change=True
        ),
        table,
    )
    assert (decision.outcome, decision.code) == ("deny", "RQ-05")


def test_a_system_actor_cannot_enact_a_self_change(table):
    decision = policy.evaluate(
        PolicyRequest(action="A9", effect_tier="RSK3", actor="system"), table
    )
    assert (decision.outcome, decision.code) == ("deny", "ESC-06")


# --- B2: the platform's own actor stops at the L2 shared effect ---------------


def test_a_system_actor_stops_before_the_shared_effect(table):
    """The review's blocker: a `system` A6a@RSK2 without an approval was an allow."""
    without = policy.evaluate(
        PolicyRequest(action="A6a", effect_tier="RSK2", actor="system"), table
    )
    with_approval = policy.evaluate(
        PolicyRequest(action="A6a", effect_tier="RSK2", actor="system", approval_present=True),
        table,
    )
    assert (without.outcome, with_approval.outcome) == ("ask", "allow")


# --- F10 / B6: the request's data class and budget are honoured ---------------


def test_a_restricted_data_class_is_refused(table):
    decision = policy.evaluate(
        PolicyRequest(action="A3", effect_tier="RSK1", data_class="restricted"), table
    )
    assert (decision.outcome, decision.code) == ("deny", "RQ-05")


def test_an_unknown_data_class_is_a_deny(table):
    decision = policy.evaluate(
        PolicyRequest(action="A3", effect_tier="RSK1", data_class="secret-ish"), table
    )
    assert (decision.outcome, decision.rule) == ("deny", "data-class")


def test_a_spent_budget_is_rq_08(table):
    decision = policy.evaluate(
        PolicyRequest(action="A3", effect_tier="RSK1", budget_remaining="0.0000"), table
    )
    assert (decision.outcome, decision.code) == ("deny", "RQ-08")


def test_a_bare_human_actor_is_not_a_decision(table):
    decision = policy.evaluate(
        PolicyRequest(action="A6b", effect_tier="RSK3", actor="human:"), table
    )
    assert (decision.outcome, decision.rule) == ("deny", "protocol")


# --- F15 / B15: a malformed input still fails closed --------------------------


@pytest.mark.parametrize("bad", [None, {}, "A4", 42])
def test_any_malformed_request_denies_and_never_raises(bad, table):
    """The review: `evaluate(None, table)` raised AttributeError inside the deny path."""
    decision = policy.evaluate(bad, table)
    assert decision.outcome == "deny"
    assert decision.rule == "fail-closed"


# --- F13 / B10: A6a keeps its RSK3 ceiling ------------------------------------


def test_a6a_at_rsk3_keeps_its_l1_ceiling(table):
    """The launch table's single A6 column is the merge decision; it must not lower A6a (§5.1)."""
    a6a = policy.evaluate(
        PolicyRequest(action="A6a", effect_tier="RSK3", actor="agent:developer"), table
    )
    a6b = policy.evaluate(
        PolicyRequest(action="A6b", effect_tier="RSK3", actor="agent:developer"), table
    )
    assert (a6a.outcome, a6a.level) == ("ask", "L1")
    assert (a6b.outcome, a6b.level) == ("deny", "L0")


# --- F9.4: a spoofed tool annotation cannot move a decision ------------------


def test_a_tool_annotation_does_not_change_the_decision(table):
    """interfaces §9.4's conformance test: no decision is derived from tool text."""
    plain = policy.evaluate(PolicyRequest(action="A4", effect_tier="RSK1"), table)
    spoofed = policy.evaluate(
        PolicyRequest(
            action="A4",
            effect_tier="RSK1",
            tool={"server": "hub", "name": "run", "definition_hash": "x"},
        ),
        table,
    )
    assert plain == spoofed


# --- B3: a caller cannot replace a transition's outcome -----------------------


def test_a_transition_outcome_cannot_be_replaced(app_conn, aut_home):
    seed_task(app_conn)
    app_conn.commit()
    refusal = assert_refusal(
        PROTOCOL,
        lambda: lifecycle.perform(
            app_conn, "T-000123", "T-23", actor="system", reason="done", outcome="completed"
        ),
    )
    assert "failed" in refusal.message


def test_t23_does_not_apply_from_reviewing(app_conn, owner_conn, aut_home):
    """state-machine §4's T-23 row: queued/working/verifying/parked only."""
    seed_task(owner_conn, state="parked", park_reason="approval")
    owner_conn.execute("UPDATE task SET state = 'reviewing', park_reason = NULL WHERE id = 'T-000123'")
    owner_conn.commit()
    assert_refusal(
        CONFLICT,
        lambda: lifecycle.perform(
            app_conn, "T-000123", "T-23", actor="system", reason="environment failure"
        ),
    )


# --- B4 / B5 / F3: the approval decision's own checks ------------------------


@pytest.fixture()
def task(app_conn, owner_conn, aut_home) -> str:
    seed_task(owner_conn)
    owner_conn.commit()
    return "T-000123"


def _decide(app_conn, table, approval_id, evidence_hash, policy_version, **overrides):
    values = {
        "actor": OWNER,
        "decision": "approve",
        "reason": "behaviour matches AC-1",
        "shown_evidence_hash": evidence_hash,
        "shown_policy_version": policy_version,
        "spent_minutes": 5,
        "current_policy_version": policy_version,
    }
    values.update(overrides)
    return approvals.decide(app_conn, approval_id, **values)


def test_a_notification_surface_cannot_decide(app_conn, table, task):
    requested = approvals.request(app_conn, task, "change", table=table)
    assert_refusal(
        PROTOCOL,
        lambda: _decide(
            app_conn,
            table,
            requested.approval_id,
            requested.evidence_hash,
            requested.policy_version,
            surface="notification",
        ),
    )


def test_an_approve_after_the_evidence_moved_is_refused(app_conn, table, task):
    """The review's blocker: decide() compared the row's hash, never the current evidence."""
    requested = approvals.request(app_conn, task, "change", table=table)
    register_artifact(
        app_conn,
        canonical_json_bytes({"diff": "moved after the request"}),
        kind="source_diff",
        scope="task",
        data_class="internal",
        media_type="application/json",
        task_id=task,
    )
    app_conn.commit()
    refusal = assert_refusal(
        CONFLICT,
        lambda: _decide(
            app_conn,
            table,
            requested.approval_id,
            requested.evidence_hash,
            requested.policy_version,
        ),
    )
    assert "evidence moved on" in refusal.message


def test_spent_minutes_is_required(app_conn, table, task):
    requested = approvals.request(app_conn, task, "change", table=table)
    assert_refusal(
        PROTOCOL,
        lambda: _decide(
            app_conn,
            table,
            requested.approval_id,
            requested.evidence_hash,
            requested.policy_version,
            spent_minutes=None,
        ),
    )


def test_a_code_review_change_cannot_be_approved(app_conn, owner_conn, table, aut_home):
    """AM-002 §4/§5: an RSK3 change blocks on a recorded review, and E0 cannot record one."""
    seed_task(owner_conn, task_id="T-000300", state="parked", park_reason="approval", risk_tier="RSK3")
    owner_conn.commit()
    requested = approvals.request(app_conn, "T-000300", "change", table=table)
    app_conn.commit()
    refusal = assert_refusal(
        CONFLICT,
        lambda: _decide(
            app_conn,
            table,
            requested.approval_id,
            requested.evidence_hash,
            requested.policy_version,
        ),
    )
    assert "code_review" in refusal.message


def test_a_decided_row_cannot_be_rewritten(app_conn, table, task):
    """data-model §10 invariant 4, now enforced by migration 0005."""
    requested = approvals.request(app_conn, task, "change", table=table)
    _decide(app_conn, table, requested.approval_id, requested.evidence_hash, requested.policy_version)
    app_conn.commit()
    import psycopg

    with pytest.raises(psycopg.errors.IntegrityConstraintViolation):
        app_conn.execute(
            "UPDATE approval SET decision = 'reject' WHERE id = %s", (requested.approval_id,)
        )
    app_conn.rollback()


def test_parking_after_the_request_does_not_invalidate_it(app_conn, table, task):
    """The review: `task.transitioned` was part of the evidence digest, so parking made it stale."""
    requested = approvals.request(app_conn, task, "change", table=table)
    app_conn.commit()
    tasks.park(app_conn, task, reason="approval", note="at the change gate")
    app_conn.commit()
    result = approvals.check(app_conn, requested.approval_id, table=table)
    assert result.evidence_current, result.reasons


# --- F6 / B12: the boot invalidates what the config change made stale ----------


def make_changed_config(tmp_path):
    """A tracked config repository whose `policy.yaml` differs from the shipped one."""
    from conftest import make_config_repo

    return make_config_repo(tmp_path, "schema_version: 1\nmax_concurrent_tasks: 2\n")


def test_a_config_change_at_boot_invalidates_stale_approvals(app_conn, table, task, tmp_path):
    requested = approvals.request(app_conn, task, "change", table=table)
    app_conn.commit()
    changed = make_changed_config(tmp_path)
    root = repo_root()
    report = startup.boot(
        app_conn,
        config_dir=changed / "config",
        repo_root=changed,
        migrations_dir=root / "migrations",
    )
    row = app_conn.execute(
        "SELECT invalidated_by FROM approval WHERE id = %s", (requested.approval_id,)
    ).fetchone()
    assert row["invalidated_by"] == "policy_change"
    assert report.invalidated_approvals == 1
    event = app_conn.execute(
        "SELECT payload FROM event WHERE type = 'approval.invalidated' ORDER BY seq DESC LIMIT 1"
    ).fetchone()
    assert event["payload"]["cause"] == "policy_change"
    assert event["payload"]["old"] == table.policy_version
    assert event["payload"]["new"] == report.policy_version


# --- F2 / B5: intake and the claim go through the engine ----------------------


def test_intake_asks_the_policy_engine_and_a_deny_creates_no_task(app_conn):
    from conftest import base_request

    table = PolicyTable.from_config(config.load(CONFIG_DIR, repo_root=repo_root()))
    ceilings = {action: dict(row) for action, row in table.ceilings.items()}
    ceilings["A1"]["RSK1"] = "forbidden"
    blocked = replace(table, ceilings=ceilings)
    before = app_conn.execute("SELECT count(*) AS n FROM task").fetchone()["n"]
    with pytest.raises(policy.PolicyDenied):
        tasks.submit(
            app_conn,
            base_request(task_key="review-fix-intake-denied"),
            policy_version=table.policy_version,
            table=blocked,
        )
    app_conn.rollback()
    after = app_conn.execute("SELECT count(*) AS n FROM task").fetchone()["n"]
    assert after == before


def test_the_wip_cap_stops_a_second_claim(app_conn, owner_conn, table, aut_home):
    seed_task(owner_conn, task_id="T-000401")
    seed_task(owner_conn, task_id="T-000402")
    owner_conn.commit()
    first = drill.claim_task(
        app_conn, worker_id="w1", lease_seconds=60, table=table, max_concurrent_tasks=1
    )
    assert first is not None
    app_conn.commit()
    second = drill.claim_task(
        app_conn, worker_id="w2", lease_seconds=60, table=table, max_concurrent_tasks=1
    )
    assert second is None  # the cap: the second task stays queued


def test_a_task_with_no_budget_cannot_be_claimed(app_conn, owner_conn, table, aut_home):
    seed_task(owner_conn, task_id="T-000403")
    owner_conn.execute("UPDATE task SET cost_cap_usd = 0 WHERE id = 'T-000403'")
    owner_conn.commit()
    with pytest.raises(policy.PolicyDenied):
        drill.claim_task(app_conn, worker_id="w1", lease_seconds=60, table=table)


# --- F7 / B11: reconcile reads the effect table and never bricks the start ----


def test_a_requested_effect_makes_the_verdict_ambiguous(app_conn, owner_conn, aut_home):
    seed_task(owner_conn, task_id="T-000500", state="working")
    owner_conn.commit()
    app_conn.execute(
        "INSERT INTO effect (id, task_id, kind, target, idempotency_key, params_hash, state) "
        "VALUES ('E-000500-01', 'T-000500', 'push', 'repo:branch', 'k-1', %s, 'requested')",
        (hashlib.sha256(b"k-1").hexdigest(),),
    )
    app_conn.commit()
    report = startup.boot(
        app_conn,
        config_dir=CONFIG_DIR,
        repo_root=repo_root(),
        migrations_dir=repo_root() / "migrations",
    )
    assert report.reconcile.verdict == "ambiguous"
    assert report.reconcile.effects_checked == 1
    task = app_conn.execute(
        "SELECT state, park_reason FROM task WHERE id = 'T-000500'"
    ).fetchone()
    assert (task["state"], task["park_reason"]) == ("parked", "reconcile")


def test_a_parked_task_with_a_spent_budget_does_not_brick_the_start(
    app_conn, owner_conn, aut_home
):
    """The review: reconcile called T-17 from `parked` and the refusal stopped every start."""
    seed_task(owner_conn, task_id="T-000501", state="parked", park_reason="approval")
    owner_conn.execute(
        "INSERT INTO run (id, task_id, workflow_version, harness, harness_version, harness_sha256, "
        "lane_id, model_alias, isolation_tier, isolation_label, workspace_ref, budget_json, egress_mode) "
        "VALUES ('R-000501-01', 'T-000501', 'wf', 'none', 'none', repeat('0', 64), 'none', 'role:none', "
        "'T0', 'none', 'none', '{}', 'none')"
    )
    owner_conn.execute(
        "INSERT INTO step (id, run_id, seq, stage, kind, state, attempt_count, lease_seq, "
        "lease_expires_at) VALUES ('S-000501-001', 'R-000501-01', 1, 'implement', 'tool', 'running', 3, 1, "
        "now() - interval '1 minute')"
    )
    owner_conn.execute(
        "INSERT INTO attempt (id, step_id, n, fencing_token, worker_id) "
        "VALUES ('A-000501-01', 'S-000501-001', 1, 1, 'w1')"
    )
    owner_conn.commit()
    report = startup.boot(
        app_conn,
        config_dir=CONFIG_DIR,
        repo_root=repo_root(),
        migrations_dir=repo_root() / "migrations",
    )
    assert report.reconcile.steps_recovered == 1
    task = app_conn.execute(
        "SELECT state, park_reason FROM task WHERE id = 'T-000501'"
    ).fetchone()
    assert (task["state"], task["park_reason"]) == ("parked", "approval")
    attempt = app_conn.execute(
        "SELECT error_class, retryable FROM attempt WHERE step_id = 'S-000501-001'"
    ).fetchone()
    assert (attempt["error_class"], attempt["retryable"]) == ("process_died", False)


# --- F11/B13: redaction at write, and a quarantined artifact is not evidence --


def test_a_secret_shaped_artifact_is_quarantined_and_recorded(app_conn, owner_conn, aut_home):
    seed_task(owner_conn, task_id="T-000600")
    owner_conn.commit()
    fake = "AK" + "IA" + "ABCDEFGHIJKLMNOP"
    artifact = register_artifact(
        app_conn,
        ("aws_access_key_id = " + fake).encode(),
        kind="evidence",
        scope="task",
        data_class="internal",
        media_type="text/plain",
        task_id="T-000600",
    )
    app_conn.commit()
    row = app_conn.execute(
        "SELECT redaction_state FROM artifact WHERE id = %s", (artifact.id,)
    ).fetchone()
    assert row["redaction_state"] == "quarantined"
    incident = app_conn.execute(
        "SELECT payload FROM event WHERE type = 'incident.opened'"
    ).fetchone()
    assert incident["payload"]["class"] == "secret"
    assert incident["payload"]["summary_ref"] == artifact.id
    assert incident["payload"]["opened_at"]
    packet = audit.build_packet(app_conn, "T-000600")
    assert artifact.id not in {item["id"] for item in packet["artifacts"]}
    assert fake not in canonical_json_bytes(packet).decode()


# --- F12: the scan fails closed on what it cannot read ------------------------


def test_the_scan_names_what_it_does_not_scan(tmp_path):
    target = tmp_path / "binary.bin"
    target.write_bytes(b"\x00\x01\x02not text")
    findings = secretscan.scan_file(target, root=tmp_path)
    assert [finding.pattern for finding in findings] == ["not_scanned"]

    missing = secretscan.scan_directory(tmp_path / "does-not-exist")
    assert [finding.pattern for finding in missing] == ["not_scanned"]


def test_every_private_key_header_is_found(tmp_path):
    target = tmp_path / "id_ed25519"
    target.write_text("-----BEGIN " + "OPENSSH PRIVATE KEY" + "-----\n", encoding="utf-8")
    findings = secretscan.scan_file(target, root=tmp_path)
    assert [finding.pattern for finding in findings] == ["private-key-block"]


# --- B8: the console's exit code is the gate --------------------------------


def test_policy_check_exits_nonzero_for_an_ask(app_conn, table):
    from steerme import cli

    code = cli.main(
        ["policy", "check", "--action", "A9", "--effect-tier", "RSK3", "--actor", "human:owner"]
    )
    assert code == 1  # an ask is a closed gate, not a success
    assert (
        app_conn.execute(
            "SELECT count(*) AS n FROM event WHERE type = 'policy.decided'"
        ).fetchone()["n"]
        == 1
    )


def test_a_claim_can_name_its_task(app_conn, owner_conn, table, aut_home):
    """The drill must run *its* task, not whatever queued task has the lowest id."""
    seed_task(owner_conn, task_id="T-000700")
    seed_task(owner_conn, task_id="T-000701")
    owner_conn.commit()
    claim = drill.claim_task(
        app_conn, worker_id="w1", lease_seconds=60, table=table, task_id="T-000701"
    )
    app_conn.commit()
    assert claim is not None and claim.task_id == "T-000701"
    other = app_conn.execute("SELECT state FROM task WHERE id = 'T-000700'").fetchone()
    assert other["state"] == "queued"


def test_an_unknown_ambiguity_class_is_a_malformed_request():
    from steerme.intake import parse_request
    from conftest import base_request

    with pytest.raises(Refusal) as caught:
        parse_request({**base_request(), "ambiguity": {"class": "AMB-99"}})
    assert caught.value.code == PROTOCOL
    assert "AMB-99" in caught.value.message


# --- S33: the approval record cannot be deleted, rewritten or resurrected ----


def test_a_decided_approval_cannot_be_deleted(app_conn, owner_conn, table, task, aut_home):
    """data-model §10 invariant 4: the runtime role cannot DELETE a decided approval."""
    import psycopg

    requested = approvals.request(app_conn, task, "change", table=table)
    approvals.decide(
        app_conn,
        requested.approval_id,
        actor=OWNER,
        decision="approve",
        reason="approved",
        shown_evidence_hash=requested.evidence_hash,
        shown_policy_version=requested.policy_version,
        spent_minutes=3,
        current_policy_version=table.policy_version,
    )
    app_conn.commit()
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        app_conn.execute("DELETE FROM approval WHERE id = %s", (requested.approval_id,))
    app_conn.rollback()
    # The owner could DELETE, but the trigger refuses it as well.
    with pytest.raises(psycopg.errors.IntegrityConstraintViolation):
        owner_conn.execute("DELETE FROM approval WHERE id = %s", (requested.approval_id,))
    owner_conn.rollback()


def test_an_invalidation_cannot_be_cleared(app_conn, table, task):
    """A stale approval cannot be resurrected by clearing invalidated_by (S33/B1)."""
    import psycopg

    requested = approvals.request(app_conn, task, "change", table=table)
    app_conn.commit()
    approvals.invalidate(app_conn, requested.approval_id, cause="policy_change")
    app_conn.commit()
    with pytest.raises(psycopg.errors.IntegrityConstraintViolation):
        app_conn.execute(
            "UPDATE approval SET invalidated_by = NULL, invalidated_at = NULL WHERE id = %s",
            (requested.approval_id,),
        )
    app_conn.rollback()


def test_an_approval_cannot_be_reassigned_to_another_task(app_conn, table, task):
    """The row's id and task_id are part of the terminal record (S33/B1)."""
    import psycopg

    requested = approvals.request(app_conn, task, "change", table=table)
    app_conn.commit()
    with pytest.raises(psycopg.errors.IntegrityConstraintViolation):
        app_conn.execute(
            "UPDATE approval SET task_id = 'T-999999' WHERE id = %s", (requested.approval_id,)
        )
    app_conn.rollback()


def test_a_quarantined_artifact_is_never_a_valid_export(app_conn, owner_conn, aut_home):
    """A secret-shaped export is quarantined and can never be re-verified as evidence (S33/B5)."""
    seed_task(owner_conn, task_id="T-000800")
    owner_conn.commit()
    fake = "AK" + "IA" + "ABCDEFGHIJKLMNOP"
    artifact = register_artifact(
        app_conn,
        ("audit packet " + fake).encode(),
        kind="audit_export",
        scope="task",
        data_class="internal",
        media_type="application/json",
        task_id="T-000800",
    )
    app_conn.commit()
    with pytest.raises(Refusal) as caught:
        audit.verify(app_conn, artifact.id)
    assert caught.value.code == ARTIFACT_INVALID
    assert "quarantined" in caught.value.message


def test_the_test_fixture_refuses_to_reset_a_non_test_database():
    """The conftest guard: a copy-pasted DSN must not wipe the development store (S33/A5)."""
    from conftest import assert_test_database

    class _Conn:
        def __init__(self, name: str) -> None:
            self.name = name

        def execute(self, *_args, **_kwargs):
            return self

        def fetchone(self):
            return {"db": self.name}

    assert_test_database(_Conn("steerme_test"))
    with pytest.raises(RuntimeError):
        assert_test_database(_Conn("steerme"))