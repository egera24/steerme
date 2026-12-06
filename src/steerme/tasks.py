"""Persistence for intake: one transaction per decision (``data-model.md`` §10 invariant 1).

Normative sources: ``design/state-machine.md`` T-01/T-03/T-04 and the note after §4 ("a refused
intake creates no ``task`` row: it emits ``intake.refused`` with the ``task_key`` and an artifact,
and a repeat with the same key returns the refusal from the log"); ``design/events.md`` §4/§5.2;
``design/data-model.md`` §3.1 (the task row) and §3.7 (artifacts).

What this module guarantees:

- **One transaction.** The task row, its request and acceptance artifacts and the intake events are
  written by the caller's transaction; a failure anywhere leaves nothing.
- **``task_key`` is unique.** A repeat returns the first task and writes no second row (AC-E0-02).
  The first event carries the request hash, so a byte-identical repeat is answered from the log.
- **A refusal creates no task row** (AC-E0-04/05/06): the evidence artifact and ``intake.refused``
  are the record, and a repeat with the same key returns the same refusal.
- **One clarification round** (§4.3): a second round is ``RQ-02`` and closes the parked task
  ``refused`` (T-24) in the same transaction.
- **No invented values.** Every task column comes from the validated request or the decision; the
  id is the only value the platform generates.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Any

import psycopg

from . import eventlog, lifecycle, policy
from .artifacts import ArtifactRef
from .artifacts import register as register_artifact
from .canonical import canonical_json_bytes, canonical_timestamp
from .intake import Decision, IntakeRequest, evaluate, parse_request, refusal_record
from .refusal import CONFLICT, PROTOCOL, Refusal
from .taxonomy import code_record

WORKFLOW_VERSION = "wf-e0.2"


@dataclass(frozen=True)
class SubmitResult:
    decision: Decision
    action: str  # accepted | parked-triage | clarification | refused | existing | second-round
    task_id: str | None = None
    request_ref: str | None = None
    acceptance_ref: str | None = None
    evidence_ref: str | None = None
    events: tuple[str, ...] = ()

    @property
    def created(self) -> bool:
        return self.action in ("accepted", "parked-triage", "clarification")


# ---------------------------------------------------------------------------
# Reading the log back: the idempotency and clarification state
# ---------------------------------------------------------------------------


def _intake_events(conn: psycopg.Connection, task_key: str) -> list[dict[str, Any]]:
    return conn.execute(
        """
        SELECT seq, type, at, actor, data_class, payload
          FROM event
         WHERE type LIKE 'intake.%%' AND payload->>'task_key' = %s
         ORDER BY seq
        """,
        (task_key,),
    ).fetchall()


def find_task(conn: psycopg.Connection, task_key: str) -> dict[str, Any] | None:
    return conn.execute("SELECT * FROM task WHERE task_key = %s", (task_key,)).fetchone()


def get_task(conn: psycopg.Connection, task_id: str) -> dict[str, Any]:
    row = conn.execute("SELECT * FROM task WHERE id = %s", (task_id,)).fetchone()
    if row is None:
        raise Refusal(CONFLICT, f"task {task_id} does not exist")
    return row


def list_tasks(conn: psycopg.Connection, *, state: str | None = None) -> list[dict[str, Any]]:
    if state is None:
        return conn.execute("SELECT * FROM task ORDER BY id").fetchall()
    return conn.execute("SELECT * FROM task WHERE state = %s ORDER BY id", (state,)).fetchall()


def task_events(conn: psycopg.Connection, task_id: str) -> list[dict[str, Any]]:
    return conn.execute(
        "SELECT * FROM event WHERE task_id = %s ORDER BY seq", (task_id,)
    ).fetchall()


def task_artifacts(conn: psycopg.Connection, task_id: str) -> list[dict[str, Any]]:
    return conn.execute(
        "SELECT * FROM artifact WHERE task_id = %s ORDER BY created_at, id", (task_id,)
    ).fetchall()


# ---------------------------------------------------------------------------
# Building the row and the artifacts
# ---------------------------------------------------------------------------


def _next_task_id(conn: psycopg.Connection) -> str:
    value = conn.execute("SELECT nextval('task_seq') AS value").fetchone()["value"]
    return f"T-{value:06d}"


def _acceptance_payload(decision: Decision) -> bytes:
    return canonical_json_bytes(
        {
            "criteria": [
                {
                    "id": item.id,
                    "given": item.given,
                    "when": item.when,
                    "then": item.then,
                    "shall": item.shall,
                    "check": item.binding_text(),
                    "binding_kind": item.check.kind,
                    "executable": item.check.executable,
                    "env": item.env,
                    "timeout_s": item.timeout_s,
                    "judge": item.judge,
                    "rationale": item.rationale,
                    "raw": item.raw,
                }
                for item in decision.criteria.criteria
            ],
            "executable_count": decision.criteria.executable_count,
            "verification_profile": decision.verification_profile,
        }
    )


def _insert_task(
    conn: psycopg.Connection,
    *,
    task_id: str,
    request: IntakeRequest,
    decision: Decision,
    request_ref: str,
    acceptance_ref: str,
    state: str,
    park_reason: str | None,
    policy_version: str,
) -> None:
    conn.execute(
        """
        INSERT INTO task (
            id, task_key, kind, project_id, repo_id, base_commit, request_ref, acceptance_ref,
            task_class, admission_path, readiness_state, size_est, risk_tier, risk_reason,
            risk_escalated_by, data_class, lane_set, delivery_target, cost_cap_usd, wall_cap_s,
            human_cap_min, stop_rule, state, park_reason, outcome, policy_version,
            workflow_version, owner_id
        ) VALUES (
            %(id)s, %(task_key)s, 'single', %(project_id)s, %(repo_id)s, %(base_commit)s,
            %(request_ref)s, %(acceptance_ref)s, %(task_class)s, %(admission_path)s,
            %(readiness_state)s, %(size_est)s, %(risk_tier)s, %(risk_reason)s,
            %(risk_escalated_by)s, %(data_class)s, %(lane_set)s, %(delivery_target)s,
            %(cost_cap_usd)s, %(wall_cap_s)s, %(human_cap_min)s, %(stop_rule)s, %(state)s,
            %(park_reason)s, NULL, %(policy_version)s, %(workflow_version)s, %(owner_id)s
        )
        """,
        {
            "id": task_id,
            "task_key": request.task_key,
            "project_id": request.project_id,
            "repo_id": request.repo_id,
            "base_commit": request.base_commit,
            "request_ref": request_ref,
            "acceptance_ref": acceptance_ref,
            "task_class": decision.task_class,
            "admission_path": decision.admission_path,
            "readiness_state": decision.readiness,
            "size_est": decision.size_est,
            "risk_tier": decision.risk_tier,
            "risk_reason": decision.risk_reason,
            "risk_escalated_by": decision.risk_escalated_by,
            "data_class": request.store_data_class,
            "lane_set": [request.lane] if request.lane else None,
            "delivery_target": request.store_delivery_target,
            "cost_cap_usd": request.caps.cost_usd,
            "wall_cap_s": request.caps.wall_s,
            "human_cap_min": request.caps.human_min,
            "stop_rule": request.caps.stop_rule,
            "state": state,
            "park_reason": park_reason,
            "policy_version": policy_version,
            "workflow_version": WORKFLOW_VERSION,
            "owner_id": request.owner,
        },
    )


def _intake_accepted_payload(
    decision: Decision, request: IntakeRequest, *, request_ref: str, acceptance_ref: str
) -> dict[str, Any]:
    return {
        "task_key": request.task_key,
        "task_class": decision.task_class,
        "admission_path": decision.admission_path,
        "readiness_state": decision.readiness,
        "risk_tier": decision.risk_tier,
        "risk_reason": decision.risk_reason,
        "risk_escalated_by": decision.risk_escalated_by,
        "data_class": request.store_data_class,
        "delivery_target": request.store_delivery_target,
        "size_est": decision.size_est,
        "verification_profile": decision.verification_profile,
        "caps": request.caps.as_payload(),
        "request_ref": request_ref,
        "acceptance_ref": acceptance_ref,
        "request_hash": decision.request_hash,
        "ac_executable": decision.criteria.executable_count,
        "ac_total": len(decision.criteria.criteria),
    }


def _refusal_evidence(conn: psycopg.Connection, decision: Decision, *, task_id: str | None) -> ArtifactRef:
    assert decision.refusal is not None
    record = decision.refusal
    # The refusal record is written once, with the time it was recorded; the event references it.
    record = type(record)(
        **{
            **record.__dict__,
            "at_utc": canonical_timestamp(datetime.now(UTC)),
            "linked_task": task_id,
        }
    )
    return register_artifact(
        conn,
        canonical_json_bytes(record.as_record()),
        kind="evidence",
        scope="task" if task_id else "platform",
        data_class=decision.request.store_data_class,
        media_type="application/json",
        task_id=task_id,
    )


def _refusal_event_payload(
    decision: Decision, *, evidence_ref: str, extra: dict[str, Any] | None = None
) -> dict[str, Any]:
    assert decision.refusal is not None
    record = decision.refusal
    code = code_record(record.code)
    payload: dict[str, Any] = {
        "code": record.code,
        "decider_role": record.decider_role,
        "decider_kind": record.decider_kind,
        "field_or_hazard": record.field_or_hazard,
        "what_would_unblock": record.what_would_unblock,
        "evidence_ref": evidence_ref,
        "retryable": not (code.retry_rule or "").lower().startswith("never"),
        "task_key": decision.request.task_key,
        "task_class": decision.task_class,
        "request_hash": decision.request_hash,
        "missing_fields": list(decision.missing_fields) or None,
        "detail": record.detail or None,
    }
    if extra:
        payload.update(extra)
    return {key: value for key, value in payload.items() if value is not None}


# ---------------------------------------------------------------------------
# submit: the one entry point
# ---------------------------------------------------------------------------


def submit(
    conn: psycopg.Connection,
    request: IntakeRequest | dict[str, Any],
    *,
    policy_version: str,
    table: policy.PolicyTable | None = None,
    actor: str | None = None,
) -> SubmitResult:
    """Evaluate and persist one intake request in the caller's transaction.

    The caller commits (or rolls back). Nothing here writes outside the transaction except the
    content-addressed artifact bytes, which are deduplicated by their hash.
    """
    if conn.autocommit:
        raise Refusal(
            CONFLICT,
            "intake must run inside a transaction: the task row and its events commit together "
            "(data-model.md §10 invariant 1)",
        )
    table = table or policy.shipped_table()
    typed = request if isinstance(request, IntakeRequest) else parse_request(request)
    decision = evaluate(typed)
    requester = actor or f"human:{typed.requested_by or typed.owner}"

    # T-01/T-03/T-04's policy guard, at the one point that creates work: A1 at the task's tier,
    # through the engine, before any row is written. A deny raises (its policy.decided event is in
    # the caller's transaction) and no task exists — the review found this guard was never called.
    if decision.accepted or decision.readiness == "ASK":
        policy.decide(
            conn,
            policy.PolicyRequest(
                action="A1",
                effect_tier=decision.risk_tier,
                actor=requester,
                data_class=typed.store_data_class,
                budget_remaining=str(typed.caps.cost_usd),
                gate="intake_triage",
            ),
            table,
        )

    existing_task = find_task(conn, typed.task_key)
    prior_events = _intake_events(conn, typed.task_key)

    if existing_task is not None:
        prior_clarification = next(
            (row for row in reversed(prior_events) if row["type"] == "intake.clarification"), None
        )
        if existing_task["state"] == "parked" and existing_task["park_reason"] == "clarification":
            if prior_clarification is not None and prior_clarification["payload"].get(
                "request_hash"
            ) == decision.request_hash:
                # A byte-identical repeat: answer from the log, write nothing.
                return SubmitResult(
                    decision=decision,
                    action="existing",
                    task_id=existing_task["id"],
                    events=("intake.clarification (replayed)",),
                )
            return _second_clarification_round(
                conn,
                request=typed,
                decision=decision,
                task_id=existing_task["id"],
                requester=requester,
            )
        # A key is taken: FR-TSK-08 says a repeat returns this task and writes no second row.
        return SubmitResult(
            decision=decision,
            action="existing",
            task_id=existing_task["id"],
            request_ref=existing_task["request_ref"],
            acceptance_ref=existing_task["acceptance_ref"],
            events=(),
        )

    prior_refusal = next((row for row in prior_events if row["type"] == "intake.refused"), None)
    if prior_refusal is not None:
        # A refused key stays refused in this build: a repeat returns the first refusal.
        return SubmitResult(
            decision=decision,
            action="existing",
            evidence_ref=prior_refusal["payload"].get("evidence_ref"),
            events=(),
        )

    if decision.accepted:
        return _create_task(
            conn,
            request=typed,
            decision=decision,
            state="queued" if decision.readiness == "READY" else "parked",
            park_reason=None if decision.readiness == "READY" else "triage",
            policy_version=policy_version,
            requester=requester,
        )
    if decision.readiness == "ASK":
        return _create_task(
            conn,
            request=typed,
            decision=decision,
            state="parked",
            park_reason="clarification",
            policy_version=policy_version,
            requester=requester,
        )
    return _refuse(conn, request=typed, decision=decision, requester=requester)


def _create_task(
    conn: psycopg.Connection,
    *,
    request: IntakeRequest,
    decision: Decision,
    state: str,
    park_reason: str | None,
    policy_version: str,
    requester: str,
) -> SubmitResult:
    task_id = _next_task_id(conn)
    request_artifact = register_artifact(
        conn,
        request.as_artifact(),
        kind="request",
        scope="task",
        data_class=request.store_data_class,
        media_type="application/json",
        task_id=task_id,
    )
    acceptance_artifact = register_artifact(
        conn,
        _acceptance_payload(decision),
        kind="acceptance",
        scope="task",
        data_class=request.store_data_class,
        media_type="application/json",
        task_id=task_id,
    )
    _insert_task(
        conn,
        task_id=task_id,
        request=request,
        decision=decision,
        request_ref=request_artifact.id,
        acceptance_ref=acceptance_artifact.id,
        state=state,
        park_reason=park_reason,
        policy_version=policy_version,
    )

    event_types: list[str] = []
    if decision.readiness == "ASK":
        assert decision.questions
        eventlog.append(
            conn,
            type="intake.clarification",
            actor=requester,
            data_class=request.store_data_class,
            task_id=task_id,
            payload={
                "task_key": request.task_key,
                "request_hash": decision.request_hash,
                "missing_fields": list(decision.missing_fields),
                "questions": [question.as_payload() for question in decision.questions],
                "round": 1,
                "max_rounds": 1,
            },
        )
        event_types.append("intake.clarification")
        transition_id = "T-03"
    else:
        eventlog.append(
            conn,
            type="intake.accepted",
            actor=requester,
            data_class=request.store_data_class,
            task_id=task_id,
            payload=_intake_accepted_payload(
                decision,
                request,
                request_ref=request_artifact.id,
                acceptance_ref=acceptance_artifact.id,
            ),
        )
        event_types.append("intake.accepted")
        transition_id = "T-01" if decision.readiness == "READY" else "T-04"

    if park_reason is not None:
        eventlog.append(
            conn,
            type="task.transitioned",
            actor=requester,
            data_class=request.store_data_class,
            task_id=task_id,
            payload={
                "to": "parked",
                "park_reason": park_reason,
                "reason": (
                    "intake: class admission is triage"
                    if park_reason == "triage"
                    else "intake: one clarification round is open"
                ),
                "transition": transition_id,
            },
        )
        event_types.append("task.transitioned")

    action = {
        "READY": "accepted",
        "READY-BY-TRIAGE": "parked-triage",
        "ASK": "clarification",
    }[decision.readiness]
    return SubmitResult(
        decision=decision,
        action=action,
        task_id=task_id,
        request_ref=request_artifact.id,
        acceptance_ref=acceptance_artifact.id,
        events=tuple(event_types),
    )


def _refuse(
    conn: psycopg.Connection,
    *,
    request: IntakeRequest,
    decision: Decision,
    requester: str,
    task_id: str | None = None,
) -> SubmitResult:
    """A refused intake writes the record and no task row (AC-E0-04/05/06)."""
    assert decision.refusal is not None
    evidence = _refusal_evidence(conn, decision, task_id=task_id)
    eventlog.append(
        conn,
        type="intake.refused",
        actor=requester,
        data_class=request.store_data_class,
        task_id=task_id,
        payload=_refusal_event_payload(decision, evidence_ref=evidence.id),
    )
    return SubmitResult(
        decision=decision,
        action="refused",
        task_id=task_id,
        evidence_ref=evidence.id,
        events=("intake.refused",),
    )


def _second_clarification_round(
    conn: psycopg.Connection,
    *,
    request: IntakeRequest,
    decision: Decision,
    task_id: str,
    requester: str,
) -> SubmitResult:
    """§4.3/§7.1: a second round is ``RQ-02`` and the parked task closes ``refused`` (T-24)."""
    missing = list(decision.missing_fields) or ["F3"]
    # Build the record through the same single place every other refusal uses.
    record = refusal_record(
        request,
        "RQ-02",
        field_or_hazard=f"second clarification round (still missing {', '.join(missing)})",
        what_would_unblock=(
            "there is one round only: supply a complete request with a new task key "
            "(the parked task is closed refused)"
        ),
        detail={"missing_fields": missing, "rounds": 2},
    )
    refusal_decision = replace(
        decision, readiness="REFUSE", refusal=record, missing_fields=tuple(missing)
    )
    evidence = _refusal_evidence(conn, refusal_decision, task_id=task_id)
    eventlog.append(
        conn,
        type="intake.refused",
        actor=requester,
        data_class=request.store_data_class,
        task_id=task_id,
        payload=_refusal_event_payload(
            refusal_decision,
            evidence_ref=evidence.id,
            extra={"clarification_rounds": 2, "linked_task": task_id},
        ),
    )
    lifecycle.perform(
        conn,
        task_id,
        "T-24",
        actor=requester,
        reason="intake: a second clarification round is RQ-02 (one round only)",
        code="RQ-02",
        worktree="none",
    )
    return SubmitResult(
        decision=refusal_decision,
        action="second-round",
        task_id=task_id,
        evidence_ref=evidence.id,
        events=("intake.refused", "task.transitioned"),
    )


# ---------------------------------------------------------------------------
# Console helpers: park and cancel (AC-E0-07)
# ---------------------------------------------------------------------------


def park(
    conn: psycopg.Connection, task_id: str, *, reason: str, note: str, actor: str = "human:owner"
) -> lifecycle.TransitionResult:
    """T-17: any non-terminal task to ``parked`` with a named park reason."""
    return lifecycle.perform(
        conn,
        task_id,
        "T-17",
        actor=actor,
        reason=note,
        park_reason=reason,
        worktree="none",
    )


def cancel(
    conn: psycopg.Connection,
    task_id: str,
    *,
    note: str,
    actor: str = "human:owner",
    worktree: str = "none",
) -> lifecycle.TransitionResult:
    """T-18: a parked task to ``closed(cancelled)``; the worktree action is recorded, not assumed."""
    return lifecycle.perform(
        conn,
        task_id,
        "T-18",
        actor=actor,
        reason=note,
        outcome="cancelled",
        worktree=worktree,
    )


@dataclass(frozen=True)
class RetierResult:
    task_id: str
    from_tier: str
    to_tier: str
    trigger: str
    event_seq: int


def retier(
    conn: psycopg.Connection,
    task_id: str,
    *,
    tier: str,
    trigger: str,
    actor: str = "system",
    evidence_ref: str | None = None,
) -> RetierResult:
    """Raise a task's risk tier at a fail-up checkpoint (``events.md`` ``task.retiered``).

    AM-001 §2 rule 1 / ``task-taxonomy.md`` §8.2: the tier **may only be raised**, the trigger is a
    path or content fact, and the record says both. ``review.py``/the diff do not exist in E0, so the
    trigger is supplied by the caller; the mechanical fail-up itself is ``taxonomy.fail_up``.
    """
    from .taxonomy import RISK_TIERS, risk_rank

    if conn.autocommit:
        raise Refusal(CONFLICT, "a retier must run inside a transaction (data-model.md §10 invariant 1)")
    if tier not in RISK_TIERS:
        raise Refusal(PROTOCOL, f"tier {tier!r} is not one of {', '.join(RISK_TIERS)}")
    if not trigger.strip():
        raise Refusal(PROTOCOL, "a retier needs the trigger that raised the tier")
    row = conn.execute("SELECT * FROM task WHERE id = %s FOR UPDATE", (task_id,)).fetchone()
    if row is None:
        raise Refusal(CONFLICT, f"task {task_id} does not exist")
    if row["state"] == "closed":
        raise Refusal(CONFLICT, f"task {task_id} is closed; a closed task cannot be re-tiered")
    if risk_rank(tier) <= risk_rank(row["risk_tier"]):
        raise Refusal(
            CONFLICT,
            f"task {task_id} is {row['risk_tier']}; the tier may only be raised, not lowered",
        )
    conn.execute(
        "UPDATE task SET risk_tier = %s, risk_escalated_by = %s, updated_at = now() WHERE id = %s",
        (tier, trigger.strip(), task_id),
    )
    payload = {
        "from": row["risk_tier"],
        "to": tier,
        "trigger": trigger.strip(),
    }
    if evidence_ref:
        payload["evidence_ref"] = evidence_ref
    event = eventlog.append(
        conn,
        type="task.retiered",
        actor=actor if _valid_actor(actor) else "system",
        data_class=row["data_class"],
        task_id=task_id,
        payload=payload,
    )
    return RetierResult(
        task_id=task_id,
        from_tier=row["risk_tier"],
        to_tier=tier,
        trigger=trigger.strip(),
        event_seq=event.seq,
    )


def _valid_actor(actor: str) -> bool:
    if actor in ("system", "policy", "operator"):
        return True
    return any(
        actor.startswith(prefix) and len(actor) > len(prefix)
        for prefix in ("human:", "agent:", "external:")
    )


def describe_task(row: dict[str, Any]) -> str:
    """The console's task view: the row a human needs, in a stable order."""
    return "\n".join(
        [
            f"id            {row['id']}",
            f"task_key      {row['task_key']}",
            f"class         {row['task_class']} ({row['admission_path']}, {row['readiness_state']})",
            f"state         {row['state']}"
            + (f" ({row['park_reason']})" if row["park_reason"] else "")
            + (f" -> {row['outcome']}" if row["outcome"] else ""),
            f"tier          {row['risk_tier']} — {row['risk_reason']}",
            f"size          {row['size_est']}" + (f" (actual {row['size_actual']})" if row["size_actual"] else ""),
            f"data_class    {row['data_class']}",
            f"delivery      {row['delivery_target']}",
            f"caps          cost {row['cost_cap_usd']} USD, wall {row['wall_cap_s']}s, "
            f"human {row['human_cap_min']} min — {row['stop_rule']}",
            f"owner         {row['owner_id']}",
            f"policy        {row['policy_version']} (workflow {row['workflow_version']})",
            f"artifacts     request {row['request_ref']}, acceptance {row['acceptance_ref']}",
            f"created       {canonical_timestamp(row['created_at'])}",
            f"updated       {canonical_timestamp(row['updated_at'])}",
        ]
    )


def decision_json(decision: Decision) -> str:
    """The decision as canonical JSON (used by `intake submit --json` and the demo)."""
    payload: dict[str, Any] = {
        "task_key": decision.request.task_key,
        "readiness": decision.readiness,
        "code": decision.code,
        "task_class": decision.task_class,
        "admission_path": decision.admission_path,
        "verification_profile": decision.verification_profile,
        "risk_tier": decision.risk_tier,
        "risk_escalated_by": decision.risk_escalated_by,
        "size_est": decision.size_est,
        "missing_fields": list(decision.missing_fields),
        "questions": [question.as_payload() for question in decision.questions],
        "decomposition": list(decision.decomposition),
        "refusal": decision.refusal.as_record() if decision.refusal else None,
        "request_hash": decision.request_hash,
    }
    return canonical_json_bytes(payload).decode("utf-8")


__all__ = [
    "RetierResult",
    "SubmitResult",
    "WORKFLOW_VERSION",
    "cancel",
    "decision_json",
    "describe_task",
    "find_task",
    "get_task",
    "list_tasks",
    "park",
    "retier",
    "submit",
    "task_artifacts",
    "task_events",
]
