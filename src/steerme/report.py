"""The report stage — the ladder's end, the packet and the change gate (E1.6).

Normative sources: ``docs/roadmap.md`` §4 step 8 ("owner-view packet + acceptance script; owner
decision"), ``design/state-machine.md`` §4 T-09/T-10/T-21 and §5 ("no gate opens without its
evidence"), ``design/interfaces.md`` §8 (the decision is bound to the packet the human saw),
``design/autonomy-gate-matrix.md`` §8.1 (the packet) and §8.2 (the five oversight abilities),
AM-001 §3 (the owner view is the acceptance artefact), AM-002 §5 (T-21's review block) and
``design/E1-handoff-brief.md`` §3 E1.6.

**Two calls, on purpose.** The design's order is ``working → verifying`` (the change is captured),
``→ reviewing`` (the ladder composed a pass), *then* REV1, *then* the packet and the gate. One command
that did all five would have to review a change before the store says the change is in review. So the
stage is resumable and each call is honest about where it stopped:

1. the first call records T-09 and T-10 and stops with ``awaiting_review`` — the operator runs
   ``steerme review run``;
2. the second call (from ``reviewing``) builds the packet, records T-21 and opens the change gate.

What it guarantees:

- **The order cannot be reordered by a caller.** Capture → T-09 → T-10 → review check → evidence hash
  → packet → T-21 → the approval row. Each step's guard is the store's state, not a promise.
- **The review must cover this change.** A review whose recorded diff hashes differ from the captured
  diffs is not this change's review; the stage refuses and names ``steerme review run``.
- **A gating finding stops the gate.** T-21's "findings blockers = 0" is checked here, before a packet
  is recorded, so a blocked change never appears as a ready one.
- **The packet is what the approval points at.** ``approval.packet_ref`` names the recorded owner-view
  packet, and the evidence hash on its page is the hash the row stores.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import psycopg

from . import approvals, audit, lifecycle, packet as packet_module, review, verify, workspace
from .refusal import CONFLICT, Refusal

#: The states the report stage may start from: the change is being worked, verified or reviewed.
REPORTABLE_STATES: tuple[str, ...] = ("working", "verifying", "reviewing")

#: ``Report.status``: the gate is open, or the stage stopped where the evidence stopped.
STATUS_READY = "ready_for_decision"
STATUS_AWAITING_REVIEW = "awaiting_review"


@dataclass(frozen=True)
class Report:
    task_id: str
    status: str
    transitions: tuple[str, ...]
    state: str
    park_reason: str | None
    next_action: str
    review_ref: str = ""
    review_verdict: str = ""
    packet_ref: str = ""
    packet_view: str = ""
    packet_lines: int = 0
    packet_columns: int = 0
    packet_fits: bool = False
    approval_id: str = ""
    approval_tier: str = ""
    evidence_hash: str = ""
    policy_version: str = ""
    rendered: str = ""

    def render(self) -> str:
        lines = [
            f"task          {self.task_id}  {self.state}"
            + (f" ({self.park_reason})" if self.park_reason else "")
            + f"  transitions {', '.join(self.transitions) or '(none)'}"
            + f"  status {self.status}",
        ]
        if self.review_ref:
            lines.append(f"review        {self.review_ref}  verdict {self.review_verdict.upper()}")
        if self.packet_ref:
            lines.append(
                f"packet        {self.packet_ref}  {self.packet_lines} lines × "
                f"{self.packet_columns} columns  "
                f"{'fits one screen' if self.packet_fits else 'OVER BUDGET'}"
            )
        if self.approval_id:
            lines.append(f"approval      {self.approval_id}  gate change  tier {self.approval_tier}")
            lines.append(f"evidence      {self.evidence_hash}  (policy {self.policy_version})")
        lines.append(f"next          {self.next_action}")
        if self.rendered:
            lines.extend(["", self.rendered.rstrip()])
        return "\n".join(lines)


def _require_state(conn: psycopg.Connection, task_id: str) -> dict[str, Any]:
    task = conn.execute("SELECT * FROM task WHERE id = %s", (task_id,)).fetchone()
    if task is None:
        raise Refusal(CONFLICT, f"task {task_id} does not exist")
    if task["state"] == "closed":
        raise Refusal(CONFLICT, f"task {task_id} is closed ({task['outcome']}); nothing to report")
    if task["state"] == "parked":
        raise Refusal(
            CONFLICT,
            f"task {task_id} is already parked ({task['park_reason']}); the gate is open",
            detail="decide the open approval, or release it, before reporting again",
        )
    if task["state"] not in REPORTABLE_STATES:
        raise Refusal(
            CONFLICT,
            f"task {task_id} is {task['state']}; the report stage runs on a working, verifying or "
            "reviewing task",
        )
    return task


def report_change(
    conn: psycopg.Connection,
    task_id: str,
    *,
    config: Any,
    table: Any,
    view: str = packet_module.DEFAULT_VIEW,
    actor: str = "system",
    requested_by: str = "system",
) -> Report:
    """Walk the change as far as the evidence allows: T-09/T-10, then (after REV1) the gate."""
    if conn.autocommit:
        raise Refusal(CONFLICT, "a report must run inside one transaction (data-model.md §10 invariant 1)")
    task = _require_state(conn, task_id)
    transitions: list[str] = []

    # The change's bytes are captured once and every later step reads them: the review's coverage,
    # the packet and the evidence hash all name the same two artifacts.
    diff = workspace.capture_diff(conn, task_id, config=config)
    if task["state"] == "working":
        lifecycle.perform(
            conn,
            task_id,
            "T-09",
            actor=actor,
            reason="the change is captured: source.diff and test.diff are recorded",
            stage="implement",
        )
        transitions.append("T-09")
    gate_set = verify.latest(conn, task_id)
    if gate_set is None:
        raise Refusal(
            CONFLICT,
            f"no gate set is recorded for {task_id}; the ladder must run before the gate opens",
            detail="run `steerme verify run <task>`",
        )
    if gate_set.composition != "pass":
        raise Refusal(
            CONFLICT,
            f"the gate set composed {gate_set.composition!r}, not 'pass': the change cannot reach review",
        )
    if task["state"] in ("working", "verifying"):
        lifecycle.perform(
            conn,
            task_id,
            "T-10",
            actor=actor,
            reason=f"the slice profile composed pass on {gate_set.evidence_ref}",
            stage="verify",
        )
        transitions.append("T-10")

    recorded = review.latest(conn, task_id)
    if recorded is None:
        return Report(
            task_id=task_id,
            status=STATUS_AWAITING_REVIEW,
            transitions=tuple(transitions),
            state="reviewing",
            park_reason=None,
            next_action=f"steerme review run {task_id} (REV1: every change is reviewed, FR-REV-01)",
        )
    if not review.covers(recorded, diff):
        return Report(
            task_id=task_id,
            status=STATUS_AWAITING_REVIEW,
            transitions=tuple(transitions),
            state="reviewing",
            park_reason=None,
            next_action=(
                f"the recorded review {recorded.findings_ref} does not cover the current diff; "
                f"re-run `steerme review run {task_id}`"
            ),
            review_ref=recorded.findings_ref,
            review_verdict=recorded.verdict,
        )
    if recorded.gating_findings:
        raise Refusal(
            CONFLICT,
            f"the review has {len(recorded.gating_findings)} gating finding(s): findings blockers must "
            "be zero before the gate opens",
            detail=(
                f"the change goes back through T-22 (`steerme task repair {task_id}`), which is "
                f"bounded at 2 substantive repairs with the owner's funded cycle as its exit (AM-004); "
                f"{recorded.findings_ref}"
            ),
        )

    evidence_hash = audit.approval_evidence_hash(conn, task_id)
    built = packet_module.build(conn, task_id, view=view, gate="change", diff=diff)
    recorded_packet = packet_module.record(conn, built, data_class=task["data_class"])
    if audit.approval_evidence_hash(conn, task_id) != evidence_hash:
        raise Refusal(
            CONFLICT,
            "the evidence moved while the packet was built; the gate is not opened on a stale page",
        )
    lifecycle.perform(
        conn,
        task_id,
        "T-21",
        actor=actor,
        reason=f"the {view} packet is ready ({recorded_packet.artifact_ref})",
        park_reason="approval",
        stage="review",
        packet_ref=recorded_packet.artifact_ref,
        review_ref=recorded.findings_ref,
    )
    transitions.append("T-21")
    requested = approvals.request(
        conn,
        task_id,
        "change",
        table=table,
        requested_by=requested_by,
        packet_ref=recorded_packet.artifact_ref,
    )
    fits = recorded_packet.fits
    return Report(
        task_id=task_id,
        status=STATUS_READY,
        transitions=tuple(transitions),
        state="parked",
        park_reason="approval",
        next_action=(
            f"steerme approval decide {requested.approval_id} --decision approve|reject|request_change "
            "--view owner ..."
        ),
        review_ref=recorded.findings_ref,
        review_verdict=recorded.verdict,
        packet_ref=recorded_packet.artifact_ref,
        packet_view=recorded_packet.view,
        packet_lines=int(fits["lines"]),
        packet_columns=int(fits["columns"]),
        packet_fits=bool(fits["fits"]),
        approval_id=requested.approval_id,
        approval_tier=requested.tier,
        evidence_hash=requested.evidence_hash,
        policy_version=requested.policy_version,
        rendered=recorded_packet.rendered,
    )


__all__ = ["REPORTABLE_STATES", "Report", "STATUS_AWAITING_REVIEW", "STATUS_READY", "report_change"]
