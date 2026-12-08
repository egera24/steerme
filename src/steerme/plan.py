"""The typed plan — the AC→check map, the RSK3 checkpoint and plan invalidation (E1.3).

Normative sources: ``design/requirements.md`` **FR-PLN-01…04** (a typed plan before the first edit for
every RSK2+ task: steps, files/contracts, the acceptance-check each step serves, risks, rollback and a
stop rule; an RSK3 plan approved at its own ``A2`` checkpoint before the first edit and an RSK2 plan
bundled with the change; a material change of an approved plan stops the run and re-enters the
checkpoint; the plan defect ratio is reported, never a person-level measure), ``design/events.md``
``plan.recorded`` (``plan_ref``, ``plan_schema_version``, ``requires_approval``, ``ac_mapping_ref``),
``design/state-machine.md`` §3 (stage ``plan``, gate ``plan``) and §4 **T-07**/``T-08``/``T-19``,
``design/task-taxonomy.md`` §3.3 (V5 is the AC→check map) and §6.4 (the AC grammar),
``design/autonomy-gate-matrix.md`` §2 (**A2** — plan: RSK0 draft, RSK1 present, RSK2 present,
RSK3 approval), and ``design/E1-handoff-brief.md`` §3 E1.3, §4 **AC-E1-11**/**AC-E1-12**.

Why a supplied document and not a model call: the E1 brief (§4) says E1.3's scaffolding "calls no
model"; the plan is written by the planner stage's operator/agent and the platform's job is to
**validate** it, bind it to the acceptance criteria, record it, hold the RSK3 checkpoint and refuse a
silent re-plan. A planner model call is a later stage's, and nothing here claims to have made one.

What this module guarantees:

- **Every criterion is mapped and served.** The plan must map every criterion to the check the
  criterion itself declares (a plan cannot quietly change the acceptance binding), and every
  criterion must be served by at least one step — the defect ratio FR-PLN-04 reports is only
  meaningful if the map is complete.
- **The record is the authority.** One ``plan.recorded`` per version, a ``plan`` artifact holding the
  document and an ``ac_mapping`` artifact holding the map; both re-read and re-verify.
- **The RSK3 checkpoint holds.** A plan that requires approval parks the task at the ``plan`` gate
  (T-07) before any edit; the first implement attempt is refused unless the plan gate approved it
  (:func:`require_approved`), which is what "before the first edit" means as a control.
- **A silent re-plan is a defect.** A new plan *version* is new evidence — the checkpoint's approval
  was bound to the page that showed the earlier plan — so recording one invalidates that approval
  with ``evidence_change``, returns a run held at the checkpoint to ``working`` through **T-19**, and
  re-opens the checkpoint. The ``plan.recorded`` event says whether the plan's *substance* moved
  (``material_change``: steps, files/contracts, the AC map, rollback or stop rule), which is what
  FR-PLN-04's defect ratio counts; an identical re-record is content-addressed to the same artifact
  and changes nothing.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

import psycopg

from . import artifacts, eventlog, lifecycle
from .canonical import canonical_json_bytes
from .refusal import CONFLICT, PROTOCOL, Refusal

#: The plan document's schema. A change to its keys or their meaning is a version bump.
PLAN_SCHEMA_VERSION = 1
#: The artifact kind a plan is recorded as (``data-model.md`` §3.9 lists ``plan``).
PLAN_ARTIFACT_KIND = "plan"
#: The gate the RSK3 checkpoint opens (``autonomy-gate-matrix.md`` §2, state machine §3).
PLAN_GATE = "plan"
#: The risk tiers that need a plan at all, and the ones that need it approved (FR-PLN-01/02).
PLAN_REQUIRED_TIERS: tuple[str, ...] = ("RSK2", "RSK3", "RSK4")
PLAN_APPROVAL_TIERS: tuple[str, ...] = ("RSK3", "RSK4")
#: The fields a change to which is *material* (FR-PLN-03). Wording changes are not.
MATERIAL_FIELDS: tuple[str, ...] = ("steps", "ac_mapping", "rollback", "stop_rule")

REQUIRED_KEYS: tuple[str, ...] = (
    "schema_version",
    "task_id",
    "summary",
    "steps",
    "ac_mapping",
    "risks",
    "rollback",
    "stop_rule",
)
OPTIONAL_KEYS: tuple[str, ...] = ("assumptions", "not_doing", "notes")


@dataclass(frozen=True)
class PlanDocument:
    """A validated typed plan: what will be done, and which check proves each criterion."""

    task_id: str
    schema_version: int
    summary: str
    steps: tuple[dict[str, Any], ...]
    ac_mapping: dict[str, str]
    risks: tuple[str, ...]
    rollback: str
    stop_rule: str
    assumptions: tuple[str, ...] = ()
    not_doing: tuple[str, ...] = ()
    notes: str = ""

    def as_payload(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "schema_version": self.schema_version,
            "task_id": self.task_id,
            "summary": self.summary,
            "steps": [dict(step) for step in self.steps],
            "ac_mapping": dict(self.ac_mapping),
            "risks": list(self.risks),
            "rollback": self.rollback,
            "stop_rule": self.stop_rule,
        }
        if self.assumptions:
            payload["assumptions"] = list(self.assumptions)
        if self.not_doing:
            payload["not_doing"] = list(self.not_doing)
        if self.notes:
            payload["notes"] = self.notes
        return payload

    @property
    def files(self) -> tuple[str, ...]:
        seen: list[str] = []
        for step in self.steps:
            for path in step.get("files") or []:
                if path not in seen:
                    seen.append(str(path))
        return tuple(seen)

    @property
    def material_view(self) -> tuple[Any, ...]:
        """The part of the plan FR-PLN-03 calls material."""
        return (
            self.steps,
            self.ac_mapping,
            self.rollback,
            self.stop_rule,
        )


@dataclass(frozen=True)
class PlanRecord:
    """A recorded plan: its artifacts, its event and whether the checkpoint is satisfied."""

    task_id: str
    plan_ref: str
    ac_mapping_ref: str
    sha256: str
    schema_version: int
    requires_approval: bool
    document: PlanDocument
    created_at: str = ""
    #: The checkpoint's approval row and its state, when the plan needs one.
    approval_id: str | None = None
    approval_decision: str | None = None
    approval_valid: bool = False
    invalidated_by: str | None = None

    @property
    def approved(self) -> bool:
        """A plan is satisfied when it needs no approval, or its gate approved it validly."""
        return (not self.requires_approval) or (
            self.approval_decision == "approve" and self.approval_valid
        )

    @property
    def step_count(self) -> int:
        return len(self.document.steps)

    def render(self) -> str:
        doc = self.document
        lines = [
            f"task          {self.task_id}",
            f"plan          {self.plan_ref}  schema {self.schema_version}  sha256 {self.sha256[:16]}…",
            f"summary       {doc.summary[:80]}",
            f"steps         {len(doc.steps)}  files {len(doc.files)}",
        ]
        for step in doc.steps:
            files = ", ".join(step.get("files") or []) or "(no file)"
            lines.append(
                f"  {step.get('id')}: {str(step.get('action'))[:60]}  -> {files}  "
                f"serves {', '.join('AC-' + str(item) for item in step.get('serves') or [])}"
            )
        lines.append(f"ac_mapping    {self.ac_mapping_ref}  {len(doc.ac_mapping)} criterion(s)")
        for ac_id, check in doc.ac_mapping.items():
            lines.append(f"  AC-{ac_id}: {check}")
        lines.append(f"rollback      {doc.rollback[:80]}")
        lines.append(f"stop rule     {doc.stop_rule[:80]}")
        checkpoint = "not required (RSK2: bundled with the change gate)"
        if self.requires_approval:
            if self.approval_id:
                checkpoint = f"{self.approval_id}  {self.approval_decision}" + (
                    "" if self.approval_valid else "  (NOT valid)"
                )
            else:
                checkpoint = "required, no gate is open"
        lines.append(f"checkpoint    {checkpoint}")
        if self.invalidated_by:
            lines.append(f"invalidated   by {self.invalidated_by}")
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Validation (mechanical — the AC grammar already fixed each criterion's check)
# ---------------------------------------------------------------------------


def _criteria(conn: psycopg.Connection, task: dict[str, Any]) -> list[dict[str, Any]]:
    try:
        payload = json.loads(artifacts.read(conn, task["acceptance_ref"]).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return []
    return [item for item in (payload.get("criteria") or []) if isinstance(item, dict)]


def _binding_value(check: str) -> str:
    kind, _, value = str(check).partition(":")
    return value if kind and value else str(check)


def validate(
    task: dict[str, Any], criteria: list[dict[str, Any]], payload: Any
) -> PlanDocument:
    """Validate a typed plan against FR-PLN-01 and the task's acceptance criteria.

    Mechanical rules only: the shape, the map's completeness, the map agreeing with each criterion's
    declared binding, and every step serving an existing criterion. A plan that breaks one is refused
    with the numbered problems — never recorded "with warnings".
    """
    problems: list[str] = []
    if not isinstance(payload, dict):
        raise Refusal(PROTOCOL, "the typed plan must be a JSON object (FR-PLN-01)")
    unknown = sorted(set(payload) - set(REQUIRED_KEYS) - set(OPTIONAL_KEYS))
    if unknown:
        problems.append(f"unknown key(s): {', '.join(unknown)}")
    missing = [key for key in REQUIRED_KEYS if key not in payload]
    if missing:
        problems.append(f"missing key(s): {', '.join(missing)}")

    if payload.get("schema_version") != PLAN_SCHEMA_VERSION:
        problems.append(
            f"schema_version must be {PLAN_SCHEMA_VERSION}, not {payload.get('schema_version')!r}"
        )
    if payload.get("task_id") != task["id"]:
        problems.append(
            f"task_id must be {task['id']!r}, not {payload.get('task_id')!r} (a plan is one task's)"
        )

    summary = payload.get("summary")
    if not isinstance(summary, str) or not summary.strip():
        problems.append("summary must be a non-empty string")
    rollback = payload.get("rollback")
    if not isinstance(rollback, str) or not rollback.strip():
        problems.append("rollback must be a non-empty string (FR-PLN-01)")
    stop_rule = payload.get("stop_rule")
    if not isinstance(stop_rule, str) or not stop_rule.strip():
        problems.append("stop_rule must be a non-empty string (FR-PLN-01)")

    risks = payload.get("risks")
    if not isinstance(risks, list) or any(not isinstance(item, str) or not item.strip() for item in risks):
        problems.append("risks must be a list of non-empty strings")

    criteria_ids = {int(item.get("id")) for item in criteria if item.get("id") is not None}
    declared = {
        str(int(item.get("id"))): str(item.get("check") or "")
        for item in criteria
        if item.get("id") is not None
    }

    steps = payload.get("steps")
    valid_steps: list[dict[str, Any]] = []
    if not isinstance(steps, list) or not steps:
        problems.append("steps must be a non-empty list (FR-PLN-01)")
    else:
        seen_ids: set[int] = set()
        served: set[int] = set()
        for index, step in enumerate(steps, start=1):
            if not isinstance(step, dict):
                problems.append(f"step {index}: must be an object")
                continue
            identifier = step.get("id")
            if not isinstance(identifier, int) or isinstance(identifier, bool) or identifier < 1:
                problems.append(f"step {index}: id must be a positive integer")
                identifier = index
            if identifier in seen_ids:
                problems.append(f"step {index}: id {identifier} is used twice")
            seen_ids.add(identifier)
            action = step.get("action")
            if not isinstance(action, str) or not action.strip():
                problems.append(f"step {index}: action must be a non-empty string")
            files = step.get("files", [])
            contracts = step.get("contracts", [])
            for name, value in (("files", files), ("contracts", contracts)):
                if not isinstance(value, list) or any(
                    not isinstance(item, str) or not item.strip() for item in value
                ):
                    problems.append(f"step {index}: {name} must be a list of non-empty strings")
            if not files and not contracts:
                problems.append(f"step {index}: name at least one file or contract it touches")
            serves = step.get("serves")
            if not isinstance(serves, list) or not serves:
                problems.append(f"step {index}: serves must name at least one acceptance criterion")
                serves = []
            for item in serves:
                if not isinstance(item, int) or isinstance(item, bool):
                    problems.append(f"step {index}: serves entries must be criterion ids")
                    continue
                if item not in criteria_ids:
                    problems.append(
                        f"step {index}: serves AC-{item}, which this task does not have"
                    )
                else:
                    served.add(item)
            valid_steps.append(
                {
                    "id": identifier,
                    "action": str(action or "").strip(),
                    "files": [str(item) for item in (files or [])],
                    "contracts": [str(item) for item in (contracts or [])],
                    "serves": [int(item) for item in serves if isinstance(item, int)],
                }
            )
        for criterion in sorted(criteria_ids - served):
            problems.append(f"AC-{criterion} is not served by any step")

    mapping = payload.get("ac_mapping")
    clean_mapping: dict[str, str] = {}
    if not isinstance(mapping, dict) or not mapping:
        problems.append("ac_mapping must be a non-empty object of criterion id -> check")
    else:
        for key, value in mapping.items():
            ac_key = str(key)
            if ac_key not in declared:
                problems.append(f"ac_mapping names AC-{ac_key}, which this task does not have")
                continue
            if not isinstance(value, str) or not value.strip():
                problems.append(f"ac_mapping[{ac_key}] must be a non-empty check")
                continue
            here = _binding_value(declared[ac_key])
            wanted = value.strip()
            if wanted != declared[ac_key] and wanted != here:
                problems.append(
                    f"ac_mapping[{ac_key}] must be the criterion's declared check "
                    f"{declared[ac_key]!r} (or its value {here!r}), not {wanted!r}"
                )
                continue
            clean_mapping[ac_key] = wanted
        for criterion in sorted(criteria_ids - {int(key) for key in clean_mapping if key.isdigit()}):
            problems.append(f"AC-{criterion} has no ac_mapping entry")

    if problems:
        raise Refusal(
            PROTOCOL,
            f"the typed plan is not valid: {len(problems)} problem(s)",
            detail="; ".join(problems[:12]),
        )

    assumptions = payload.get("assumptions") or []
    not_doing = payload.get("not_doing") or []
    for name, value in (("assumptions", assumptions), ("not_doing", not_doing)):
        if not isinstance(value, list) or any(
            not isinstance(item, str) or not item.strip() for item in value
        ):
            raise Refusal(PROTOCOL, f"the typed plan is not valid: {name} must be a list of strings")
    notes = payload.get("notes") or ""
    if not isinstance(notes, str):
        raise Refusal(PROTOCOL, "the typed plan is not valid: notes must be a string")

    return PlanDocument(
        task_id=task["id"],
        schema_version=PLAN_SCHEMA_VERSION,
        summary=str(summary).strip(),
        steps=tuple(valid_steps),
        ac_mapping=clean_mapping,
        risks=tuple(str(item).strip() for item in risks),
        rollback=str(rollback).strip(),
        stop_rule=str(stop_rule).strip(),
        assumptions=tuple(str(item).strip() for item in assumptions),
        not_doing=tuple(str(item).strip() for item in not_doing),
        notes=str(notes).strip(),
    )


# ---------------------------------------------------------------------------
# Reading back
# ---------------------------------------------------------------------------


def _task(conn: psycopg.Connection, task_id: str) -> dict[str, Any]:
    row = conn.execute("SELECT * FROM task WHERE id = %s", (task_id,)).fetchone()
    if row is None:
        raise Refusal(CONFLICT, f"task {task_id} does not exist")
    return row


def _record_from(conn: psycopg.Connection, row: dict[str, Any]) -> PlanRecord | None:
    try:
        payload = json.loads(artifacts.read(conn, row["id"]).decode("utf-8"))
    except (Refusal, ValueError, UnicodeDecodeError):
        return None
    if not isinstance(payload, dict) or "steps" not in payload or "ac_mapping" not in payload:
        return None
    try:
        document = PlanDocument(
            task_id=str(payload.get("task_id")),
            schema_version=int(payload.get("schema_version") or 0),
            summary=str(payload.get("summary") or ""),
            steps=tuple(dict(step) for step in payload.get("steps") or []),
            ac_mapping={str(key): str(value) for key, value in (payload.get("ac_mapping") or {}).items()},
            risks=tuple(str(item) for item in (payload.get("risks") or [])),
            rollback=str(payload.get("rollback") or ""),
            stop_rule=str(payload.get("stop_rule") or ""),
            assumptions=tuple(str(item) for item in (payload.get("assumptions") or [])),
            not_doing=tuple(str(item) for item in (payload.get("not_doing") or [])),
            notes=str(payload.get("notes") or ""),
        )
    except (TypeError, ValueError):
        return None
    event = conn.execute(
        "SELECT payload, at FROM event WHERE task_id = %s AND type = 'plan.recorded' "
        "AND payload->>'plan_ref' = %s ORDER BY seq DESC LIMIT 1",
        (document.task_id, row["id"]),
    ).fetchone()
    requires = bool((event["payload"] if event else {}).get("requires_approval"))
    mapping_ref = str((event["payload"] if event else {}).get("ac_mapping_ref") or row["id"])
    return PlanRecord(
        task_id=document.task_id,
        plan_ref=row["id"],
        ac_mapping_ref=mapping_ref,
        sha256=row["sha256"],
        schema_version=document.schema_version,
        requires_approval=requires,
        document=document,
        created_at=str(event["at"]) if event else "",
    )


def latest(conn: psycopg.Connection, task_id: str) -> PlanRecord | None:
    """The task's most recent recorded plan, re-read from its bytes (and so re-verified)."""
    rows = conn.execute(
        "SELECT id, sha256 FROM artifact WHERE task_id = %s AND kind = %s "
        "ORDER BY created_at DESC, id DESC",
        (task_id, PLAN_ARTIFACT_KIND),
    ).fetchall()
    for row in rows:
        record = _record_from(conn, row)
        if record is not None:
            return record
    return None


def history(conn: psycopg.Connection, task_id: str) -> tuple[PlanRecord, ...]:
    """Every plan version, newest first (FR-PLN-03's record of re-plans)."""
    rows = conn.execute(
        "SELECT id, sha256 FROM artifact WHERE task_id = %s AND kind = %s "
        "ORDER BY created_at DESC, id DESC",
        (task_id, PLAN_ARTIFACT_KIND),
    ).fetchall()
    out: list[PlanRecord] = []
    for row in rows:
        record = _record_from(conn, row)
        if record is not None:
            out.append(record)
    return tuple(out)


def material_change(previous: PlanDocument, current: PlanDocument) -> bool:
    """FR-PLN-03: is this the same plan? Steps, files/contracts, the AC map, rollback, stop rule."""
    return previous.material_view != current.material_view


# ---------------------------------------------------------------------------
# Recording, the checkpoint and the first-edit guard
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RecordedPlan:
    record: PlanRecord
    event_seq: int
    transition: str | None = None
    approval_id: str | None = None
    packet_ref: str | None = None
    material: bool = False

    def render(self) -> str:
        lines = [self.record.render()]
        if self.transition:
            lines.append(f"transition    {self.transition}  (the plan checkpoint holds the task)")
        if self.approval_id:
            lines.append(f"approval      {self.approval_id}  gate plan")
        if self.packet_ref:
            lines.append(f"packet        {self.packet_ref}")
        if self.material:
            lines.append("material      the plan changed materially: the checkpoint is re-entered (FR-PLN-03)")
        lines.append(f"event         seq {self.event_seq} (plan.recorded)")
        return "\n".join(lines)


def _plan_approvals(conn: psycopg.Connection, task_id: str) -> list[dict[str, Any]]:
    return list(
        conn.execute(
            "SELECT * FROM approval WHERE task_id = %s AND gate = %s ORDER BY requested_at, id",
            (task_id, PLAN_GATE),
        ).fetchall()
    )


def record(
    conn: psycopg.Connection,
    task_id: str,
    payload: Any,
    *,
    config: Any = None,
    table: Any = None,
    view: str = "owner",
    actor: str = "agent:planner",
    requested_by: str = "system",
) -> RecordedPlan:
    """Validate and record one plan version, and hold the RSK3 checkpoint.

    Order matters and is the design's: the plan artifact and its ``plan.recorded`` first (the record
    exists before anything is gated), then — for a tier that needs approval — the packet, the ``plan``
    approval row and **T-07**. A material re-plan invalidates the earlier approval with
    ``evidence_change`` and, when the task was parked at the checkpoint, returns it to ``working``
    through **T-19** before the new checkpoint opens (FR-PLN-03: no silent re-plan).
    """
    if conn.autocommit:
        raise Refusal(CONFLICT, "a plan must be recorded inside a transaction (data-model.md §10)")
    task = conn.execute("SELECT * FROM task WHERE id = %s FOR UPDATE", (task_id,)).fetchone()
    if task is None:
        raise Refusal(CONFLICT, f"task {task_id} does not exist")
    if task["state"] == "closed":
        raise Refusal(CONFLICT, f"task {task_id} is closed ({task['outcome']}); no plan is recorded")
    if table is None:
        raise Refusal(PROTOCOL, "recording a plan needs the policy table (the approval's tier)")
    criteria = _criteria(conn, task)
    if not criteria:
        raise Refusal(
            CONFLICT,
            f"task {task_id} has no acceptance criteria to map; a plan is checked against them",
        )
    document = validate(task, criteria, payload)
    previous = latest(conn, task_id)
    material = previous is not None and material_change(previous.document, document)
    requires_approval = task["risk_tier"] in PLAN_APPROVAL_TIERS

    transitions: list[str] = []
    # 1. An RSK3+ checkpoint starts its own plan stage: the task is claimed with a stage entry
    #    that runs no model (E1.3's scaffolding), and T-07 parks it once the record and the gate
    #    exist. An RSK2 plan is bundled with the change and needs no claim (FR-PLN-02).
    if requires_approval and task["state"] == "queued":
        from . import drill as drill_module

        drill_module.claim_task(
            conn,
            worker_id="plan-worker",
            lease_seconds=600,
            table=table,
            task_id=task_id,
            stage="plan",
            step_kind="tool",
            step_label="plan: record the typed plan (no model call)",
            with_attempt=False,
        )
        transitions.append("T-06")
        task = _task(conn, task_id)

    # 2. The record: the document and the AC→check map as content-addressed artifacts.
    plan_artifact = artifacts.register(
        conn,
        canonical_json_bytes(document.as_payload()),
        kind=PLAN_ARTIFACT_KIND,
        scope="task",
        data_class=task["data_class"],
        media_type="application/json",
        task_id=task_id,
    )
    mapping_artifact = artifacts.register(
        conn,
        canonical_json_bytes(
            {
                "schema_version": PLAN_SCHEMA_VERSION,
                "task_id": task_id,
                "criteria": {
                    str(item.get("id")): str(item.get("check") or "")
                    for item in criteria
                    if item.get("id") is not None
                },
                "ac_mapping": dict(document.ac_mapping),
            }
        ),
        kind=PLAN_ARTIFACT_KIND,
        scope="task",
        data_class=task["data_class"],
        media_type="application/json",
        task_id=task_id,
    )
    event = eventlog.append(
        conn,
        type="plan.recorded",
        actor=actor,
        data_class=task["data_class"],
        task_id=task_id,
        payload={
            "plan_ref": plan_artifact.id,
            "plan_schema_version": PLAN_SCHEMA_VERSION,
            "requires_approval": requires_approval,
            "ac_mapping_ref": mapping_artifact.id,
            "material_change": material,
            "replaces": previous.plan_ref if previous else None,
        },
    )

    # 3. A new plan version is new evidence: the checkpoint's approval was bound to the page that
    #    showed the earlier plan (interfaces §8), so it is invalidated and — when the run is held at
    #    the checkpoint — returned to `working` through T-19 before the new gate opens (FR-PLN-03:
    #    a silent re-plan is the defect this prevents). The event's `material_change` records whether
    #    the plan's *substance* moved, which is what FR-PLN-04's defect ratio counts.
    from . import approvals as approvals_module

    old_approvals = _plan_approvals(conn, task_id)
    held_at_plan_gate = any(row["decision"] is None for row in old_approvals)
    if old_approvals:
        if task["state"] == "working" or (
            task["state"] == "parked" and held_at_plan_gate and task["park_reason"] == "approval"
        ):
            # FR-PLN-03: the run stops and re-enters the plan stage. From `working` the transition
            # records the stop (T-19's target is the same state); from the plan checkpoint it returns
            # the task to `working` before the new checkpoint opens.
            lifecycle.perform(
                conn,
                task_id,
                "T-19",
                actor=actor,
                reason="a new plan version invalidates the checkpoint's page: the run re-enters it",
                stage="plan",
            )
            transitions.append("T-19")
            task = _task(conn, task_id)
        elif task["state"] == "parked":
            raise Refusal(
                CONFLICT,
                f"task {task_id} is parked at the {task['park_reason']} gate; a re-plan re-enters the "
                "plan checkpoint, not the change gate",
                detail="decide the open gate first, then record the new plan",
            )
    for row in old_approvals:
        if row["invalidated_by"] is not None:
            continue
        approvals_module.invalidate(
            conn,
            row["id"],
            cause="evidence_change",
            actor=actor,
            new_value=plan_artifact.sha256,
        )

    if not requires_approval:
        return RecordedPlan(
            record=_with_gate_state(conn, task_id, plan_artifact.id, table),
            event_seq=event.seq,
            transition=transitions[-1] if transitions else None,
            material=material,
        )

    # 4. The checkpoint: a packet for the plan view, the gate row, then T-07.
    from . import packet as packet_module

    built = packet_module.build(conn, task_id, view=view, gate=PLAN_GATE, config=config)
    recorded_packet = packet_module.record(conn, built, data_class=task["data_class"])
    requested = approvals_module.request(
        conn,
        task_id,
        PLAN_GATE,
        table=table,
        requested_by=requested_by,
        config=config,
        view=view,
        packet_ref=recorded_packet.artifact_ref,
    )
    if task["state"] == "working":
        lifecycle.perform(
            conn,
            task_id,
            "T-07",
            actor=actor,
            reason=f"the {task['risk_tier']} plan checkpoint is open ({requested.approval_id})",
            park_reason="approval",
            stage="plan",
            packet_ref=recorded_packet.artifact_ref,
        )
        transitions.append("T-07")
    elif task["state"] != "parked":
        raise Refusal(
            CONFLICT,
            f"the plan checkpoint parks a working task, not a {task['state']} one",
            detail="record the plan while the plan stage runs (working) or while its gate waits",
        )
    return RecordedPlan(
        record=_with_gate_state(conn, task_id, plan_artifact.id, table),
        event_seq=event.seq,
        transition=transitions[-1] if transitions else None,
        approval_id=requested.approval_id,
        packet_ref=recorded_packet.artifact_ref,
        material=material,
    )


def _with_gate_state(
    conn: psycopg.Connection, task_id: str, plan_ref: str, table: Any
) -> PlanRecord:
    """Attach the plan gate's state to a record (validity is ``approvals.check()``'s)."""
    from . import approvals as approvals_module

    record = next((item for item in history(conn, task_id) if item.plan_ref == plan_ref), None)
    if record is None:
        raise Refusal(CONFLICT, f"plan {plan_ref} is not recorded for task {task_id}")
    rows = _plan_approvals(conn, task_id)
    if not rows:
        return record
    row = rows[-1]
    valid = False
    if row["decision"] == "approve":
        try:
            valid = approvals_module.check(conn, row["id"], table=table).valid
        except Refusal:
            valid = False
    return PlanRecord(
        task_id=record.task_id,
        plan_ref=record.plan_ref,
        ac_mapping_ref=record.ac_mapping_ref,
        sha256=record.sha256,
        schema_version=record.schema_version,
        requires_approval=record.requires_approval,
        document=record.document,
        created_at=record.created_at,
        approval_id=row["id"],
        approval_decision=row["decision"],
        approval_valid=valid,
        invalidated_by=row["invalidated_by"],
    )


def resume(conn: psycopg.Connection, task_id: str, *, table: Any, actor: str = "system") -> PlanRecord:
    """T-08: the owner approved the RSK3 plan checkpoint; the run continues to implementation."""
    from . import approvals as approvals_module

    if conn.autocommit:
        raise Refusal(CONFLICT, "a plan resume must run inside a transaction")
    task = _task(conn, task_id)
    if task["state"] != "parked" or task["park_reason"] != "approval":
        raise Refusal(
            CONFLICT,
            f"task {task_id} is {task['state']}"
            + (f" ({task['park_reason']})" if task["park_reason"] else "")
            + "; T-08 resumes a task held at a checkpoint",
        )
    rows = _plan_approvals(conn, task_id)
    if not rows:
        raise Refusal(CONFLICT, f"task {task_id} has no plan checkpoint; nothing to resume")
    row = rows[-1]
    if row["decision"] is None:
        raise Refusal(
            CONFLICT,
            f"the plan checkpoint {row['id']} is undecided: silence holds the task (D-047)",
            detail=f"decide it with `steerme approval decide {row['id']} --decision approve`",
        )
    if row["decision"] != "approve":
        raise Refusal(
            CONFLICT,
            f"the plan checkpoint was {row['decision']!r}, not 'approve': the run does not continue",
            detail="a request_change re-plans (record a new plan); a reject ends the task's plan",
        )
    validity = approvals_module.check(conn, row["id"], table=table)
    if not validity.valid:
        raise Refusal(
            CONFLICT,
            f"the plan approval {row['id']} is not valid: {'; '.join(validity.reasons)}",
            detail="a stale checkpoint cannot release the first edit (T-19 re-enters it)",
        )
    record = latest(conn, task_id)
    if record is None:
        raise Refusal(CONFLICT, f"task {task_id} has no recorded plan to resume")
    lifecycle.perform(
        conn,
        task_id,
        "T-08",
        actor=actor,
        reason=f"the plan checkpoint {row['id']} approved the plan {record.plan_ref}",
        stage="plan",
        packet_ref=row["packet_ref"],
    )
    return _with_gate_state(conn, task_id, record.plan_ref, table)


def require_approved(conn: psycopg.Connection, task_id: str, *, table: Any) -> PlanRecord | None:
    """The first-edit guard (FR-PLN-01/02): an RSK2+ task needs a plan, an RSK3 one an approval.

    Called by the implement stage's entry points: a claim or a repair step that would edit the
    workspace. A task below RSK2 returns ``None`` — no plan is required.
    """
    task = _task(conn, task_id)
    tier = str(task["risk_tier"])
    if tier not in PLAN_REQUIRED_TIERS:
        return None
    record = latest(conn, task_id)
    if record is None:
        raise Refusal(
            CONFLICT,
            f"task {task_id} is {tier} and has no typed plan: FR-PLN-01 requires one before the "
            "first edit",
            detail=f"record it with `steerme plan record {task_id} --file plan.json`",
        )
    if tier in PLAN_APPROVAL_TIERS:
        rows = _plan_approvals(conn, task_id)
        if not rows:
            raise Refusal(
                CONFLICT,
                f"task {task_id} is {tier} and its plan checkpoint is not open: the first edit is "
                "refused (FR-PLN-02)",
                detail=f"the plan {record.plan_ref} must be approved at the `plan` gate first",
            )
        row = rows[-1]
        if row["decision"] != "approve":
            raise Refusal(
                CONFLICT,
                f"task {task_id} is {tier} and its plan checkpoint is {row['decision'] or 'undecided'}: "
                "the first edit is refused (FR-PLN-02)",
                detail=f"`steerme approval decide {row['id']} --decision approve`",
            )
        validity = approvals_module_check(conn, row["id"], table)
        if not validity:
            raise Refusal(
                CONFLICT,
                f"task {task_id} is {tier} and its plan approval is stale: the first edit is refused",
                detail="a material plan change, an evidence change or a policy change invalidates it (T-19)",
            )
    return record


def gate_row(conn: psycopg.Connection, task_id: str) -> dict[str, Any] | None:
    """The task's latest ``plan`` approval row (id, decision, invalidated_by), or ``None``.

    The packet shows the checkpoint's state from this row; validity is ``approvals.check()``'s and
    needs the policy table, which the packet does not carry.
    """
    rows = _plan_approvals(conn, task_id)
    return dict(rows[-1]) if rows else None


def check(conn: psycopg.Connection, task_id: str, payload: Any) -> PlanDocument:
    """Validate a plan against the task without recording it (``steerme plan check``)."""
    task = _task(conn, task_id)
    criteria = _criteria(conn, task)
    if not criteria:
        raise Refusal(
            CONFLICT,
            f"task {task_id} has no acceptance criteria to map; a plan is checked against them",
        )
    return validate(task, criteria, payload)


def current(conn: psycopg.Connection, task_id: str, *, table: Any) -> PlanRecord | None:
    """The latest recorded plan **with its checkpoint state attached** (``steerme plan show``)."""
    record = latest(conn, task_id)
    if record is None:
        return None
    return _with_gate_state(conn, task_id, record.plan_ref, table)


def approvals_module_check(conn: psycopg.Connection, approval_id: str, table: Any) -> bool:
    """A tiny indirection so the guard does not import the approval module twice."""
    from . import approvals as approvals_module

    try:
        return approvals_module.check(conn, approval_id, table=table).valid
    except Refusal:
        return False


__all__ = [
    "MATERIAL_FIELDS",
    "PLAN_APPROVAL_TIERS",
    "PLAN_ARTIFACT_KIND",
    "PLAN_GATE",
    "PLAN_REQUIRED_TIERS",
    "PLAN_SCHEMA_VERSION",
    "PlanDocument",
    "PlanRecord",
    "RecordedPlan",
    "check",
    "current",
    "gate_row",
    "history",
    "latest",
    "material_change",
    "record",
    "require_approved",
    "resume",
    "validate",
]
