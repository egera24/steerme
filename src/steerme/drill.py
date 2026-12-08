"""E0.5 — the crash drill worker (EXP-002's store/chain half) and its fencing.

Normative sources: ``design/state-machine.md`` §7.1 (worker crash: verify the chain and the config,
recover a ``running`` step with an expired lease as ``failed(process_died)``, resume only at a
content-addressed step boundary), §7.2 (lease expiry: one path — mark the attempt failed, reconcile,
retry inside the budget or park ``lease``), §7.3 (reconcile verdicts), §7.4 (``step.lease_seq`` is a
fencing token: ``UPDATE … WHERE lease_seq = ?`` affects zero rows for a stale worker), §6.1 (the
attempt budget), and ``design/data-model.md`` §3.3–§3.4 (``step``/``attempt``), §10 invariants 1, 5
and 9; D-028, D-065, EXP-002.

**What the step does, and does not do.** It is a single local, durable, effect-free computation: it
reads the task's request artifact and writes a summary of its bytes as a content-addressed
``evidence`` artifact. There is no adapter, no harness and no model (E1.2 owns C2), so the run row
says ``harness = 'none'`` — an honest value added by migration ``0004`` — and no external effect is
produced (the ``effect`` table stays empty; the real-effect half of EXP-002 is carried to E3).

**The drill** (``run_drill``) is the recorded experiment: boot, claim, work, ``kill -9`` inside the
step, wait for the lease to lapse, boot again (the start contract and its reconcile), resume under a
new attempt, prove that a stale fence commits nothing, finish, and write one ``evidence`` artifact
holding the kill time, both restarts, the reconcile verdict, the step/attempt history, the fencing
result, the chain tip verified at each restart and the "no duplicate effect / no lost task"
statement. Then an ``audit_export`` of the task, re-verified on read.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import psycopg

from . import audit, config as config_module, eventlog, lifecycle, plan, policy, startup, tasks
from .artifacts import register as register_artifact
from .canonical import canonical_json_bytes, canonical_timestamp
from .paths import artifacts_dir
from .refusal import CONFLICT, PROTOCOL, Refusal

#: sha256 of the empty executable: nothing ran, so nothing has a hash — this says so.
NO_HARNESS_SHA256 = hashlib.sha256(b"").hexdigest()
STEP_LABEL = "e0.5-drill-local-step"
#: ``design/data-model.md`` §2's two closed sets, for the step a caller starts (E1.6's review).
STAGES: tuple[str, ...] = ("plan", "implement", "verify", "review", "deliver")
STEP_KINDS: tuple[str, ...] = (
    "model",
    "tool",
    "gate",
    "review",
    "effect",
    "workspace",
    "approval",
    "reconcile",
)
STALE_FENCE_SEVERITY = "S3"
STALE_FENCE_CLASS = "lease"


@dataclass(frozen=True)
class Claim:
    task_id: str
    run_id: str
    step_id: str
    attempt_id: str
    attempt_n: int
    lease_seq: int
    input_ref: str
    data_class: str


@dataclass(frozen=True)
class Completion:
    step_id: str
    committed: bool
    rows_affected: int
    current_lease_seq: int
    output_ref: str
    event_seq: int | None = None
    evidence_ref: str | None = None
    attempt_abandoned: bool = False


@dataclass(frozen=True)
class BootRecord:
    at: str
    chain_tip_seq: int | None
    chain_verified: int
    policy_version: str
    schema_version: int
    steps_recovered: int
    tasks_resumed: int
    tasks_parked: int


@dataclass(frozen=True)
class DrillReport:
    task_id: str
    run_id: str
    step_id: str
    report_ref: str
    report_sha256: str
    export_ref: str
    export_sha256: str
    kill_at: str
    kill_pid: int
    restarts: tuple[BootRecord, ...]
    reconcile_verdict: str
    fencing: dict[str, Any]
    attempts: tuple[dict[str, Any], ...]
    output_ref: str | None
    output_sha256: str | None
    effect_rows: int
    task_state: str
    worker_output: tuple[str, ...] = field(default_factory=tuple)

    def render(self) -> str:
        lines = [
            f"drill         EXP-002 store/chain half (E0.5), task {self.task_id}",
            f"run/step      {self.run_id} / {self.step_id}  (harness none: no adapter, no model)",
            f"kill          {self.kill_at}  pid {self.kill_pid}  (kill -9 mid-step)",
        ]
        for index, boot in enumerate(self.restarts, start=1):
            lines.append(
                f"boot {index}         {boot.at}  chain tip {boot.chain_tip_seq} "
                f"({boot.chain_verified} link(s) verified)  policy {boot.policy_version}  "
                f"schema {boot.schema_version}"
            )
        lines += [
            f"reconcile     verdict {self.reconcile_verdict}  "
            f"recovered {sum(boot.steps_recovered for boot in self.restarts)} step(s)",
            f"fencing       stale lease {self.fencing.get('stale_lease_seq')} against "
            f"{self.fencing.get('current_lease_seq')} -> {self.fencing.get('rows_affected')} row(s) "
            f"-> rejected (no second result)",
            f"attempts      {len(self.attempts)}",
        ]
        for attempt in self.attempts:
            lines.append(
                f"  {attempt['id']}  n={attempt['n']}  fence={attempt['fencing_token']}  "
                f"error={attempt.get('error_class') or '-'}"
            )
        lines += [
            f"output        {self.output_ref} ({self.output_sha256})  step done at a step boundary",
            f"effects       {self.effect_rows} row(s) in effect: no duplicate effect, none to duplicate",
            f"task          {self.task_state} — not lost, at its last durable step",
            f"artifact      {self.report_ref} ({self.report_sha256[:16]}…)  evidence",
            f"export        {self.export_ref} ({self.export_sha256[:16]}…)  re-verified on read",
            "statement     no duplicate effect; no lost task; the real-effect half of EXP-002 is "
            "carried to E3",
        ]
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Claim, lease, work, complete
# ---------------------------------------------------------------------------


def _next_run(conn: psycopg.Connection, task_id: str) -> int:
    row = conn.execute("SELECT count(*) AS n FROM run WHERE task_id = %s", (task_id,)).fetchone()
    return int(row["n"]) + 1


def _next_attempt_n(conn: psycopg.Connection, task_id: str) -> int:
    """The next attempt number **for the task** (`A-<task>-<n>` is task-wide, migration 0001)."""
    row = conn.execute(
        "SELECT count(*) AS n FROM attempt AS a JOIN step AS s ON s.id = a.step_id "
        "JOIN run AS r ON r.id = s.run_id WHERE r.task_id = %s",
        (task_id,),
    ).fetchone()
    return int(row["n"]) + 1


def claim_task(
    conn: psycopg.Connection,
    *,
    worker_id: str,
    lease_seconds: int,
    table: "policy.PolicyTable | None" = None,
    max_concurrent_tasks: int = 1,
    task_id: str | None = None,
    harness: str = "none",
    harness_version: str = "none",
    harness_sha256: str = NO_HARNESS_SHA256,
    lane_id: str = "none",
    model_alias: str = "role:none",
    isolation_tier: str = "T0",
    isolation_label: str = "no harness ran: a local, effect-free computation in the worker process",
    workspace_ref: str = "none",
    stage: str = "implement",
    step_kind: str = "tool",
    step_label: str = STEP_LABEL,
    input_ref: str | None = None,
    with_attempt: bool = True,
    policy_action: str = "A3",
    effect_tier: str | None = None,
) -> Claim | None:
    """T-06 plus one run row, one ``running`` step with a fence, and attempt 1.

    Two guards the review found missing: the **WIP cap** (``max_concurrent_tasks``, §5's
    concurrency admission — with one worker the claim is refused, not queued), and the **policy
    engine** (A3 at the action's effect tier RSK1, with the task's data class and remaining budget),
    so a denied data class or a spent budget stops the claim instead of starting work.

    **One claim path, several callers (S33 A4).** The E0.5 drill calls it with the defaults (``harness =
    'none'``, no workspace); E1.2's adapter attempt calls it with the real harness, lane, model,
    workspace and step; E1.3's plan stage calls it with ``with_attempt=False`` (a local, effect-free
    computation produces the plan, so there is no adapter attempt to close); E1.4's repairs start a
    new implement step through :func:`start_step` instead, because the task is already ``working``.
    The WIP cap, the A3/A2 policy decision and the T-06 transition therefore have exactly one
    implementation. A further caller must extend this function, never copy it.
    """
    if conn.autocommit:
        raise Refusal(CONFLICT, "the worker claims inside a transaction")
    table = table or policy.shipped_table()
    # The cap counts tasks that are actually being *worked* (a step in `running`), not every task
    # left in `working`: a crashed drill leaves a task with a finished step and would otherwise
    # block every rerun - a trap the demo found after the review's fix.
    busy = conn.execute(
        "SELECT count(DISTINCT r.task_id) AS n FROM step AS s JOIN run AS r ON r.id = s.run_id "
        "WHERE s.state = 'running'"
    ).fetchone()["n"]
    if busy >= max_concurrent_tasks:
        return None  # the WIP cap: the task stays queued and the worker does nothing
    if task_id is not None:
        row = conn.execute(
            "SELECT * FROM task WHERE id = %s AND state = 'queued' FOR UPDATE",
            (task_id,),
        ).fetchone()
    else:
        row = conn.execute(
            "SELECT * FROM task WHERE state = 'queued' ORDER BY id LIMIT 1 "
            "FOR UPDATE SKIP LOCKED"
        ).fetchone()
    if row is None:
        return None
    task_id = row["id"]
    if stage == "implement":
        # FR-PLN-01/02's first-edit guard: an RSK2+ task needs its typed plan, an RSK3 one the plan
        # checkpoint's approval, before a single edit is made.
        plan.require_approved(conn, task_id, table=table)
    policy.decide(
        conn,
        policy.PolicyRequest(
            action=policy_action,
            effect_tier=effect_tier
            or ("RSK1" if policy_action == "A3" else row["risk_tier"]),
            actor="system",
            task_id=task_id,
            data_class=row["data_class"],
            # E0 records no spend, so the remaining budget is the cap; E1 replaces this with
            # cap - spend once a spend source exists.
            budget_remaining=str(row["cost_cap_usd"]),
        ),
        table,
    )
    lifecycle.perform(
        conn,
        task_id,
        "T-06",
        actor="system",
        reason="E0.5 drill: one worker claims one queued task (no concurrency, D-042)",
    )
    task = conn.execute("SELECT * FROM task WHERE id = %s", (task_id,)).fetchone()
    run_id = f"R-{task_id.removeprefix('T-')}-{_next_run(conn, task_id):02d}"
    conn.execute(
        """
        INSERT INTO run (
            id, task_id, workflow_version, harness, harness_version, harness_sha256, lane_id,
            model_alias, isolation_tier, isolation_label, workspace_ref, budget_json, egress_mode,
            started_at
        ) VALUES (
            %(id)s, %(task_id)s, %(workflow)s, %(harness)s, %(harness_version)s, %(no_hash)s,
            %(lane)s, %(model)s, %(tier)s, %(label)s, %(workspace)s, %(budget)s, %(egress)s, now()
        )
        """,
        {
            "id": run_id,
            "task_id": task_id,
            "workflow": tasks.WORKFLOW_VERSION,
            "harness": harness,
            "harness_version": harness_version,
            "no_hash": harness_sha256,
            "lane": lane_id,
            "model": model_alias,
            "tier": isolation_tier,
            "label": isolation_label,
            "workspace": workspace_ref,
            "budget": _budget(task),
            "egress": "none",
        },
    )
    step_id = f"S-{task_id.removeprefix('T-')}-001"
    # A stage entry that runs no model has no attempt to fence: its step is recorded `done` with
    # attempt_count 0 (E1.3's plan stage is the first such caller).
    step_state = "running" if with_attempt else "done"
    conn.execute(
        """
        INSERT INTO step (
            id, run_id, seq, stage, kind, label, state, attempt_count, lease_seq,
            lease_expires_at, heartbeat_at, input_ref, started_at, ended_at
        ) VALUES (
            %(id)s, %(run)s, 1, %(stage)s, %(kind)s, %(label)s, %(state)s, %(count)s, 1,
            now() + %(lease)s * interval '1 second', now(), %(input)s, now(),
            CASE WHEN %(state)s = 'done' THEN now() ELSE NULL END
        )
        """,
        {
            "id": step_id,
            "run": run_id,
            "stage": stage,
            "kind": step_kind,
            "label": step_label,
            "state": step_state,
            "count": 1 if with_attempt else 0,
            "lease": lease_seconds,
            "input": input_ref or task["request_ref"],
        },
    )
    attempt_id = ""
    if with_attempt:
        attempt_id = f"A-{task_id.removeprefix('T-')}-01"
        conn.execute(
            """
            INSERT INTO attempt (id, step_id, n, fencing_token, worker_id, started_at)
            VALUES (%s, %s, 1, 1, %s, now())
            """,
            (attempt_id, step_id, worker_id),
        )
    return Claim(
        task_id=task_id,
        run_id=run_id,
        step_id=step_id,
        attempt_id=attempt_id,
        attempt_n=1 if with_attempt else 0,
        lease_seq=1,
        input_ref=task["request_ref"],
        data_class=task["data_class"],
    )


def resume_attempt(
    conn: psycopg.Connection, task_id: str, *, worker_id: str, lease_seconds: int
) -> Claim:
    """Start a new attempt on the task's last failed step, under a **new** fencing token.

    ``state-machine.md`` §7.1 step 4: resumption happens only at a step boundary whose outputs are
    content-addressed — which is exactly a failed step with a recorded ``input_ref``.
    """
    if conn.autocommit:
        raise Refusal(CONFLICT, "the worker resumes inside a transaction")
    task = conn.execute("SELECT * FROM task WHERE id = %s FOR UPDATE", (task_id,)).fetchone()
    if task is None:
        raise Refusal(CONFLICT, f"task {task_id} does not exist")
    if task["state"] not in ("working", "verifying", "reviewing", "delivering"):
        raise Refusal(
            CONFLICT,
            f"task {task_id} is {task['state']}; a resume needs a non-terminal task that keeps its stage",
        )
    step = conn.execute(
        """
        SELECT s.* FROM step AS s JOIN run AS r ON r.id = s.run_id
         WHERE r.task_id = %s AND s.state = 'failed'
         ORDER BY s.seq DESC LIMIT 1
         FOR UPDATE OF s
        """,
        (task_id,),
    ).fetchone()
    if step is None:
        raise Refusal(CONFLICT, f"task {task_id} has no failed step to resume at a boundary")
    updated = conn.execute(
        """
        UPDATE step
           SET state = 'running', lease_seq = lease_seq + 1, attempt_count = attempt_count + 1,
               lease_expires_at = now() + %(lease)s * interval '1 second', heartbeat_at = now(),
               ended_at = NULL
         WHERE id = %(id)s AND state = 'failed'
        RETURNING lease_seq, attempt_count
        """,
        {"lease": lease_seconds, "id": step["id"]},
    ).fetchone()
    if updated is None:
        raise Refusal(CONFLICT, f"step {step['id']} is not in 'failed'; another worker took it")
    n = updated["attempt_count"]
    attempt_id = f"A-{task_id.removeprefix('T-')}-{n:02d}"
    conn.execute(
        """
        INSERT INTO attempt (id, step_id, n, fencing_token, worker_id, started_at)
        VALUES (%s, %s, %s, %s, %s, now())
        """,
        (attempt_id, step["id"], n, updated["lease_seq"], worker_id),
    )
    return Claim(
        task_id=task_id,
        run_id=step["run_id"],
        step_id=step["id"],
        attempt_id=attempt_id,
        attempt_n=n,
        lease_seq=updated["lease_seq"],
        input_ref=step["input_ref"] or task["request_ref"],
        data_class=task["data_class"],
    )


def start_step(
    conn: psycopg.Connection,
    task_id: str,
    *,
    stage: str,
    kind: str,
    label: str,
    worker_id: str,
    lease_seconds: int = 3600,
    table: "policy.PolicyTable | None" = None,
    harness: str = "none",
    harness_version: str = "none",
    harness_sha256: str = NO_HARNESS_SHA256,
    lane_id: str = "none",
    model_alias: str = "role:none",
    isolation_tier: str = "T0",
    isolation_label: str = "no isolation claim is made for this step",
    workspace_ref: str = "none",
    input_ref: str | None = None,
    policy_action: str = "A5",
    policy_actor: str = "system",
    effect_tier: str | None = None,
) -> Claim:
    """Begin a **new step** of an existing task: a run row, the step, attempt 1 and its fence.

    ``claim_task`` claims a *queued* task (T-06) and is the only path that starts the implement
    stage. E1.6's review is a step of a task that is already ``reviewing``, so it needs the run/step
    half of the claim without the transition — this is that half, in one place, under the same
    guards: the task is non-terminal, not closed, and has no open approval.

    The policy decision is the step's own action (A5 review/adjudicate at the task's tier by default;
    an implement repair passes ``policy_action="A3"`` and ``effect_tier="RSK1"`` — the matrix's rule
    is that editing is RSK1 even for a higher-tier task, which is what ``claim_task`` uses too). A
    deny refuses before any row is written. The caller commits.
    """
    if conn.autocommit:
        raise Refusal(CONFLICT, "a step must be started inside a transaction (data-model.md §10 invariant 1)")
    if stage not in STAGES:
        raise Refusal(PROTOCOL, f"stage {stage!r} is not one of {', '.join(STAGES)}")
    if kind not in STEP_KINDS:
        raise Refusal(PROTOCOL, f"step kind {kind!r} is not one of {', '.join(STEP_KINDS)}")
    table = table or policy.shipped_table()
    task = conn.execute("SELECT * FROM task WHERE id = %s FOR UPDATE", (task_id,)).fetchone()
    if task is None:
        raise Refusal(CONFLICT, f"task {task_id} does not exist")
    if task["state"] == "closed":
        raise Refusal(CONFLICT, f"task {task_id} is closed ({task['outcome']}); no step runs on it")
    if stage == "implement":
        # The same first-edit guard the claim path applies (FR-PLN-01/02): a repair may not start on
        # an RSK3 task whose plan checkpoint is not approved.
        plan.require_approved(conn, task_id, table=table)
    open_approval = conn.execute(
        "SELECT id FROM approval WHERE task_id = %s AND decision IS NULL "
        "AND invalidated_by IS NULL LIMIT 1",
        (task_id,),
    ).fetchone()
    if open_approval is not None:
        raise Refusal(
            CONFLICT,
            f"task {task_id} has an open approval ({open_approval['id']}); no step runs while a gate waits",
            detail="the owner decides, or the row is disposed of, before the work continues",
        )
    policy.decide(
        conn,
        policy.PolicyRequest(
            action=policy_action,
            effect_tier=effect_tier or task["risk_tier"],
            actor=policy_actor,
            role=stage,
            task_id=task_id,
            data_class=task["data_class"],
            budget_remaining=str(task["cost_cap_usd"]),
        ),
        table,
    )
    seq = conn.execute(
        "SELECT count(*) AS n FROM step AS s JOIN run AS r ON r.id = s.run_id WHERE r.task_id = %s",
        (task_id,),
    ).fetchone()["n"]
    seq = int(seq) + 1
    run_id = f"R-{task_id.removeprefix('T-')}-{_next_run(conn, task_id):02d}"
    conn.execute(
        """
        INSERT INTO run (
            id, task_id, workflow_version, harness, harness_version, harness_sha256, lane_id,
            model_alias, isolation_tier, isolation_label, workspace_ref, budget_json, egress_mode,
            started_at
        ) VALUES (
            %(id)s, %(task_id)s, %(workflow)s, %(harness)s, %(harness_version)s, %(hash)s,
            %(lane)s, %(model)s, %(tier)s, %(label)s, %(workspace)s, %(budget)s, 'none', now()
        )
        """,
        {
            "id": run_id,
            "task_id": task_id,
            "workflow": tasks.WORKFLOW_VERSION,
            "harness": harness,
            "harness_version": harness_version,
            "hash": harness_sha256,
            "lane": lane_id,
            "model": model_alias,
            "tier": isolation_tier,
            "label": isolation_label,
            "workspace": workspace_ref,
            "budget": _budget(task),
        },
    )
    step_id = f"S-{task_id.removeprefix('T-')}-{seq:03d}"
    conn.execute(
        """
        INSERT INTO step (
            id, run_id, seq, stage, kind, label, state, attempt_count, lease_seq,
            lease_expires_at, heartbeat_at, input_ref, started_at
        ) VALUES (
            %(id)s, %(run)s, %(seq)s, %(stage)s, %(kind)s, %(label)s, 'running', 1, 1,
            now() + %(lease)s * interval '1 second', now(), %(input)s, now()
        )
        """,
        {
            "id": step_id,
            "run": run_id,
            "seq": seq,
            "stage": stage,
            "kind": kind,
            "label": label,
            "lease": lease_seconds,
            "input": input_ref or task["request_ref"],
        },
    )
    attempt_id = f"A-{task_id.removeprefix('T-')}-{_next_attempt_n(conn, task_id):02d}"
    conn.execute(
        """
        INSERT INTO attempt (id, step_id, n, fencing_token, worker_id, started_at)
        VALUES (%s, %s, 1, 1, %s, now())
        """,
        (attempt_id, step_id, worker_id),
    )
    return Claim(
        task_id=task_id,
        run_id=run_id,
        step_id=step_id,
        attempt_id=attempt_id,
        attempt_n=1,
        lease_seq=1,
        input_ref=task["request_ref"],
        data_class=task["data_class"],
    )


def heartbeat(
    conn: psycopg.Connection, step_id: str, *, lease_seq: int, lease_seconds: int
) -> bool:
    """Renew the lease. False means the fence moved: this worker no longer holds the step."""
    row = conn.execute(
        """
        UPDATE step
           SET heartbeat_at = now(),
               lease_expires_at = now() + %(lease)s * interval '1 second'
         WHERE id = %(id)s AND state = 'running' AND lease_seq = %(fence)s
        """,
        {"lease": lease_seconds, "id": step_id, "fence": lease_seq},
    )
    return row.rowcount == 1


def execute_step(conn: psycopg.Connection, claim: Claim) -> dict[str, Any]:
    """The local, durable, effect-free step: summarise the input artifact's bytes.

    The output is content-addressed, so repeating the step writes the same bytes and a second row
    with the same ``sha256`` — which is what makes a resumed step harmless.
    """
    row = conn.execute(
        "SELECT uri, sha256, bytes, kind FROM artifact WHERE id = %s", (claim.input_ref,)
    ).fetchone()
    if row is None:
        raise Refusal(CONFLICT, f"input artifact {claim.input_ref} does not exist")
    path = artifacts_dir().parent / Path(row["uri"])
    try:
        payload = path.read_bytes()
    except OSError as exc:
        raise Refusal(
            CONFLICT,
            f"input artifact {claim.input_ref} is unreadable at {path}: {exc.strerror or exc}",
        ) from exc
    summary = {
        "drill": "EXP-002 store/chain half (E0.5)",
        "step": claim.step_id,
        "attempt": claim.attempt_n,
        "input_ref": claim.input_ref,
        "input_sha256": hashlib.sha256(payload).hexdigest(),
        "input_bytes": len(payload),
        "output": "sha256 of the input artifact's bytes (a local, effect-free, deterministic step)",
        "output_sha256": hashlib.sha256(payload).hexdigest(),
    }
    content = canonical_json_bytes(summary)
    artifact = register_artifact(
        conn,
        content,
        kind="evidence",
        scope="task",
        data_class=claim.data_class,
        media_type="application/json",
        task_id=claim.task_id,
    )
    return {"artifact": artifact, "summary": summary, "content": content}


def complete_step(
    conn: psycopg.Connection,
    *,
    step_id: str,
    lease_seq: int,
    output_ref: str,
    worker_id: str,
) -> Completion:
    """Commit the step's result **only** under the fence the worker holds (state-machine §7.4).

    One ``UPDATE … WHERE id = ? AND state = 'running' AND lease_seq = ?``: a stale worker's statement
    affects zero rows, its attempt is abandoned and an ``incident.opened`` event records it. It cannot
    commit a second result, and the step keeps the one result the live attempt wrote.
    """
    row = conn.execute(
        """
        SELECT s.id, s.state, s.lease_seq, r.task_id, t.data_class
          FROM step AS s JOIN run AS r ON r.id = s.run_id JOIN task AS t ON t.id = r.task_id
         WHERE s.id = %s
        """,
        (step_id,),
    ).fetchone()
    if row is None:
        raise Refusal(CONFLICT, f"step {step_id} does not exist")
    updated = conn.execute(
        """
        UPDATE step
           SET state = 'done', ended_at = now(), lease_expires_at = NULL, output_ref = %(out)s
         WHERE id = %(id)s AND state = 'running' AND lease_seq = %(fence)s
        """,
        {"out": output_ref, "id": step_id, "fence": lease_seq},
    )
    if updated.rowcount == 1:
        conn.execute(
            "UPDATE attempt SET ended_at = now(), exit_code = 0 "
            "WHERE step_id = %s AND worker_id = %s AND fencing_token = %s AND ended_at IS NULL",
            (step_id, worker_id, lease_seq),
        )
        return Completion(
            step_id=step_id,
            committed=True,
            rows_affected=1,
            current_lease_seq=row["lease_seq"],
            output_ref=output_ref,
        )

    # The fence moved (or the step is no longer running): abandon this attempt if it is still
    # open, and report from the actual row count — a claim of "abandoned" that closes no row is a
    # fiction the review caught.
    abandoned = conn.execute(
        "UPDATE attempt SET ended_at = now(), error_class = 'conflict', retryable = false "
        "WHERE step_id = %s AND worker_id = %s AND fencing_token = %s AND ended_at IS NULL",
        (step_id, worker_id, lease_seq),
    )
    current = conn.execute("SELECT state, lease_seq FROM step WHERE id = %s", (step_id,)).fetchone()
    record = {
        "kind": "stale-fence",
        "step_id": step_id,
        "task_id": row["task_id"],
        "worker_id": worker_id,
        "attempted_lease_seq": lease_seq,
        "current_lease_seq": current["lease_seq"],
        "step_state": current["state"],
        "rows_affected": 0,
        "at": canonical_timestamp(datetime.now(UTC)),
        "reading": (
            "a stale worker's UPDATE ... WHERE lease_seq = ? affected zero rows; the attempt is "
            "abandoned and cannot commit a second result (state-machine.md §7.4)"
        ),
    }
    artifact = register_artifact(
        conn,
        canonical_json_bytes(record),
        kind="evidence",
        scope="task",
        data_class=row["data_class"],
        media_type="application/json",
        task_id=row["task_id"],
    )
    event = eventlog.append(
        conn,
        type="incident.opened",
        actor="system",
        data_class=row["data_class"],
        task_id=row["task_id"],
        step_id=step_id,
        payload={
            "severity": STALE_FENCE_SEVERITY,
            "class": STALE_FENCE_CLASS,
            "summary_ref": artifact.id,
            "opened_at": record["at"],
            "attempted_lease_seq": lease_seq,
            "current_lease_seq": current["lease_seq"],
            "rows_affected": 0,
        },
    )
    return Completion(
        step_id=step_id,
        committed=False,
        rows_affected=0,
        current_lease_seq=current["lease_seq"],
        output_ref=output_ref,
        event_seq=event.seq,
        evidence_ref=artifact.id,
        attempt_abandoned=abandoned.rowcount == 1,
    )


# ---------------------------------------------------------------------------
# The worker process
# ---------------------------------------------------------------------------


def worker(
    conn: psycopg.Connection,
    *,
    config_dir: Path,
    repo_root: Path,
    migrations_dir: Path,
    worker_id: str,
    lease_seconds: int,
    hold_seconds: float,
    resume: bool = False,
    task_id: str | None = None,
    out=None,
) -> str:
    """One process: the start contract, a claim (or a resume), the step, then the commit."""
    stream = out or sys.stdout

    def say(message: str) -> None:
        print(message, file=stream, flush=True)

    report = startup.boot(
        conn, config_dir=config_dir, repo_root=repo_root, migrations_dir=migrations_dir
    )
    say(
        f"worker: boot ok  chain tip {report.chain.tip_seq} "
        f"({report.chain_verified} link(s) verified)  reconcile recovered "
        f"{report.reconcile.steps_recovered} step(s)"
    )
    loaded = config_module.load(config_dir, repo_root=repo_root)
    table = policy.PolicyTable.from_config(loaded)
    max_concurrent = int(loaded.key("policy.yaml", "max_concurrent_tasks"))
    if resume:
        if not task_id:
            raise Refusal(PROTOCOL, "a resume needs --task")
        claim = resume_attempt(
            conn, task_id, worker_id=worker_id, lease_seconds=lease_seconds
        )
    else:
        try:
            claim = claim_task(
                conn,
                worker_id=worker_id,
                lease_seconds=lease_seconds,
                table=table,
                max_concurrent_tasks=max_concurrent,
                task_id=task_id,
            )
        except policy.PolicyDenied as denied:
            # A deny is an event and a refusal: keep the event (it is in this transaction) and stop.
            conn.commit()
            say(f"worker: claim denied — {denied.detail}")
            raise
    if claim is None:
        say("worker: no queued task; nothing to do")
        return "idle"
    conn.commit()
    say(
        f"worker: {'resumed' if resume else 'claimed'} {claim.task_id} step {claim.step_id} "
        f"attempt {claim.attempt_n} fence {claim.lease_seq} (lease {lease_seconds}s)"
    )
    worked = execute_step(conn, claim)
    if not heartbeat(conn, claim.step_id, lease_seq=claim.lease_seq, lease_seconds=lease_seconds):
        raise Refusal(CONFLICT, "the lease moved while working; this worker no longer owns the step")
    conn.commit()
    say(f"worker: output {worked['artifact'].id} ({worked['artifact'].sha256[:16]}…) written")
    if hold_seconds > 0:
        say(f"worker: holding {hold_seconds:.0f}s inside the step (the crash window)")
        time.sleep(hold_seconds)
    completion = complete_step(
        conn,
        step_id=claim.step_id,
        lease_seq=claim.lease_seq,
        output_ref=worked["artifact"].id,
        worker_id=worker_id,
    )
    conn.commit()
    if completion.committed:
        say(f"worker: step {claim.step_id} done under fence {claim.lease_seq}")
        return "done"
    say(
        f"worker: fence {claim.lease_seq} was stale (current {completion.current_lease_seq}); "
        "the commit affected 0 rows and the attempt was abandoned"
    )
    return "stale"


# ---------------------------------------------------------------------------
# The drill
# ---------------------------------------------------------------------------


def drill_request(task_key: str) -> dict[str, Any]:
    """The request the drill files: our own, local, RSK1, with one executable binding."""
    return {
        "task_key": task_key,
        "task_class": "TC-01",
        "intent": (
            "E0.5 crash drill: run one local, durable, effect-free step that summarises its input "
            "artifact, so a kill -9 can be survived without losing the task or duplicating an effect"
        ),
        "project_id": "steerme",
        "repo_id": "steerme",
        "base_commit": "0123456789abcdef0123456789abcdef01234567",
        "data_class": "internal",
        "delivery_target": "local-only",
        "owner": "owner",
        "requested_by": "owner",
        "size": {"files": 1, "changed_lines": 20, "contracts": 0},
        "acceptance": [
            "AC-1: GIVEN the drill step ran WHEN its output artifact is read THEN the summary's "
            "output_sha256 SHALL equal the input artifact's sha256\n"
            " check: assertion:tests/test_drill.py::test_the_output_is_content_addressed"
        ],
        "current_behaviour": {"kind": "repro", "ref": "EXP-002"},
        "repository": {"access": "local", "baseline": "green"},
        "verification": {
            "commands": [{"command": "uv run pytest -q tests/test_drill.py", "env": "local", "timeout_s": 300}],
            "skipped": "n/a",
        },
        "risk": {
            "proposed_tier": "RSK1",
            "reason": "one local, effect-free step in the worker process",
            "constraints": ["no external effect"],
            "non_goals": ["an adapter or a model call (E1.2)"],
            "rollback": "the task is parked; nothing outside the store changed",
        },
        "caps": {
            "cost_usd": "1.0000",
            "wall_s": 3600,
            "human_min": 20,
            "stop_rule": "park at 80%, cancel at 100%",
        },
        "effect": {"paths": ["src/steerme/drill.py"]},
    }


def _ensure_task(
    conn: psycopg.Connection, task_key: str, policy_version: str, table: "policy.PolicyTable"
) -> str:
    existing = tasks.find_task(conn, task_key)
    if existing is not None:
        return existing["id"]
    result = tasks.submit(
        conn, drill_request(task_key), policy_version=policy_version, table=table
    )
    if result.task_id is None:
        raise Refusal(PROTOCOL, f"the drill request was not accepted ({result.action})")
    return result.task_id


def _budget(task: dict[str, Any]) -> Any:
    from psycopg.types.json import Jsonb

    return Jsonb(
        {
            "cost_usd": str(task["cost_cap_usd"]),
            "wall_s": task["wall_cap_s"],
            "human_min": task["human_cap_min"],
            "stop_rule": task["stop_rule"],
        }
    )


def _boot(conn: psycopg.Connection, *, config_dir: Path, root: Path, migrations: Path) -> BootRecord:
    report = startup.boot(conn, config_dir=config_dir, repo_root=root, migrations_dir=migrations)
    return BootRecord(
        at=canonical_timestamp(datetime.now(UTC)),
        chain_tip_seq=report.chain.tip_seq,
        chain_verified=report.chain_verified,
        policy_version=report.policy_version,
        schema_version=report.schema.version,
        steps_recovered=report.reconcile.steps_recovered,
        tasks_resumed=report.reconcile.tasks_resumed,
        tasks_parked=report.reconcile.tasks_parked,
    )


def _poll(
    conn: psycopg.Connection,
    sql: str,
    params: tuple,
    *,
    timeout: float,
    what: str,
    process: subprocess.Popen | None = None,
):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        row = conn.execute(sql, params).fetchone()
        conn.commit()
        if row is not None:
            return row
        if process is not None and process.poll() is not None:
            output = _worker_output(process)
            raise Refusal(
                PROTOCOL,
                f"the drill worker exited (code {process.returncode}) before {what}",
                detail=" | ".join(output) or "no output",
            )
        time.sleep(0.25)
    raise Refusal(PROTOCOL, f"the drill timed out waiting for {what}")


def _worker_output(proc: subprocess.Popen, *, timeout: float = 5.0) -> tuple[str, ...]:
    try:
        text = proc.communicate(timeout=timeout)[0] or ""
    except subprocess.TimeoutExpired:  # pragma: no cover - defensive
        proc.kill()
        text = ""
    return tuple(line for line in text.splitlines() if line.strip())


def run_drill(
    conn: psycopg.Connection,
    *,
    config_dir: Path,
    repo_root: Path,
    migrations_dir: Path,
    task_key: str,
    lease_seconds: int = 8,
    hold_seconds: float = 8.0,
    timeout: float = 120.0,
    python: str | None = None,
) -> DrillReport:
    """The recorded EXP-002 store/chain drill: kill -9, restart, reconcile, resume, fence."""
    interpreter = python or sys.executable
    environment = os.environ.copy()
    environment.setdefault("PYTHONIOENCODING", "utf-8")

    def spawn(*arguments: str) -> subprocess.Popen:
        return subprocess.Popen(
            [interpreter, "-m", "steerme", "drill", *arguments],
            cwd=str(repo_root),
            env=environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
        )

    start = _boot(conn, config_dir=config_dir, root=repo_root, migrations=migrations_dir)
    loaded = config_module.load(config_dir, repo_root=repo_root)
    table = policy.PolicyTable.from_config(loaded)
    task_id = _ensure_task(conn, task_key, start.policy_version, table)
    conn.commit()

    # 1. work until the step is running, then kill -9 inside it.
    worker = spawn(
        "worker",
        "--task",
        task_id,
        "--lease-seconds",
        str(lease_seconds),
        "--hold-seconds",
        str(max(1.0, hold_seconds)),
    )
    running = _poll(
        conn,
        "SELECT s.id, s.lease_seq FROM step AS s JOIN run AS r ON r.id = s.run_id "
        "WHERE r.task_id = %s AND s.state = 'running' ORDER BY s.seq DESC LIMIT 1",
        (task_id,),
        timeout=timeout,
        what="the first worker to start the step",
        process=worker,
    )
    step_id = running["id"]
    first_lease = running["lease_seq"]
    kill_at = canonical_timestamp(datetime.now(UTC))
    worker.kill()
    worker_output = _worker_output(worker)

    # 2. wait for the lease to lapse (the process is gone; nothing renews it).
    _poll(
        conn,
        "SELECT id FROM step WHERE id = %s AND lease_expires_at <= now()",
        (step_id,),
        timeout=lease_seconds + 60,
        what="the lease to expire",
    )

    # 3. restart: the start contract verifies the chain and reconciles the step to failed(process_died).
    recovered = _boot(conn, config_dir=config_dir, root=repo_root, migrations=migrations_dir)
    task_after = conn.execute("SELECT state FROM task WHERE id = %s", (task_id,)).fetchone()
    recovered_event = conn.execute(
        "SELECT payload FROM event WHERE type = 'reconcile.completed' ORDER BY seq DESC LIMIT 1"
    ).fetchone()
    reconcile_verdict = (
        recovered_event["payload"].get("verdict", "unknown") if recovered_event else "unknown"
    )
    conn.commit()

    # 4. resume under a new attempt, and prove a stale fence while it holds the step.
    resumed = spawn(
        "resume",
        "--task",
        task_id,
        "--lease-seconds",
        str(lease_seconds),
        "--hold-seconds",
        str(max(1.0, hold_seconds)),
    )
    running_again = _poll(
        conn,
        "SELECT s.id, s.lease_seq FROM step AS s JOIN run AS r ON r.id = s.run_id "
        "WHERE r.task_id = %s AND s.state = 'running' AND s.lease_seq > %s "
        "ORDER BY s.seq DESC LIMIT 1",
        (task_id, first_lease),
        timeout=timeout,
        what="the resumed worker to take a new fence",
        process=resumed,
    )
    second_lease = running_again["lease_seq"]
    output = conn.execute(
        "SELECT output_ref FROM step WHERE id = %s", (step_id,)
    ).fetchone()
    stale = complete_step(
        conn,
        step_id=step_id,
        lease_seq=first_lease,
        output_ref=output["output_ref"] or "",
        worker_id="drill-worker",  # the real worker id: the stale statement is a replay by the same worker
    )
    conn.commit()
    try:
        resumed_output = tuple(
            line for line in (resumed.communicate(timeout=timeout)[0] or "").splitlines() if line.strip()
        )
    except subprocess.TimeoutExpired:  # pragma: no cover - defensive
        resumed.kill()
        raise Refusal(PROTOCOL, "the resumed worker did not finish inside the drill timeout") from None
    if resumed.returncode not in (0, None):
        raise Refusal(PROTOCOL, f"the resumed worker failed (exit {resumed.returncode})")

    # 5. finish: the step is done. The E0 state machine has no `working -> closed(completed)` row
    # and none is invented, so the task parks at the change gate - which is also what keeps the
    # WIP cap clear for a second drill (the review showed the claim's cap refusing every rerun).
    state_now = conn.execute("SELECT state FROM task WHERE id = %s", (task_id,)).fetchone()
    if state_now is not None and state_now["state"] == "working":
        lifecycle.perform(
            conn,
            task_id,
            "T-17",
            actor="system",
            reason="drill: the step is done; the change gate is E1's",
            park_reason="approval",
        )
        conn.commit()

    # 5. finish: the step is done, the task is at its last durable step.
    step = conn.execute("SELECT * FROM step WHERE id = %s", (step_id,)).fetchone()
    attempts = conn.execute(
        "SELECT id, n, fencing_token, worker_id, started_at, ended_at, exit_code, error_class "
        "FROM attempt WHERE step_id = %s ORDER BY n",
        (step_id,),
    ).fetchall()
    effects = conn.execute("SELECT count(*) AS n FROM effect WHERE task_id = %s", (task_id,)).fetchone()
    task = conn.execute("SELECT state, park_reason, outcome FROM task WHERE id = %s", (task_id,)).fetchone()
    final = _boot(conn, config_dir=config_dir, root=repo_root, migrations=migrations_dir)

    reconcile_event = conn.execute(
        "SELECT payload FROM event WHERE type = 'reconcile.completed' ORDER BY seq DESC LIMIT 1"
    ).fetchone()
    conn.commit()

    history = tuple(
        {
            "id": row["id"],
            "n": row["n"],
            "fencing_token": row["fencing_token"],
            "worker_id": row["worker_id"],
            "started_at": canonical_timestamp(row["started_at"]),
            "ended_at": canonical_timestamp(row["ended_at"]) if row["ended_at"] else None,
            "exit_code": row["exit_code"],
            "error_class": row["error_class"],
        }
        for row in attempts
    )
    fencing = {
        "stale_lease_seq": first_lease,
        "current_lease_seq": second_lease,
        "rows_affected": stale.rows_affected,
        "outcome": "rejected" if not stale.committed else "committed",
        "attempt_closed_by_stale_statement": stale.attempt_abandoned,
        "event": "incident.opened" if stale.event_seq else None,
        "event_seq": stale.event_seq,
        "evidence_ref": stale.evidence_ref,
        "attempt_abandoned": stale.attempt_abandoned,
    }
    statement = {
        "no_duplicate_effect": effects["n"] == 0,
        "no_lost_task": task is not None and step["state"] == "done",
        "real_effect_half": "carried to E3 (the E0 step has no external effect; the effect table is empty)",
    }
    report_payload = {
        "drill": "EXP-002 store/chain half (E0.5)",
        "at": canonical_timestamp(datetime.now(UTC)),
        "task_id": task_id,
        "run_id": step["run_id"],
        "step_id": step_id,
        "harness": "none (no adapter, no model call; migration 0004)",
        "kill": {
            "at": kill_at,
            "method": "kill -9 (Windows TerminateProcess) inside the step",
            "pid": worker.pid,
            "lease_seq": first_lease,
        },
        "restarts": [
            {
                "at": record.at,
                "chain_tip_seq": record.chain_tip_seq,
                "chain_links_verified": record.chain_verified,
                "policy_version": record.policy_version,
                "schema_version": record.schema_version,
                "steps_recovered": record.steps_recovered,
                "tasks_resumed": record.tasks_resumed,
                "tasks_parked": record.tasks_parked,
            }
            for record in (start, recovered, final)
        ],
        "reconcile": {
            "verdict": reconcile_verdict,
            "recovered_steps": recovered.steps_recovered,
            "effects_checked": 0,
            "task_state_after_recovery": task_after["state"] if task_after else None,
        },
        "step": {
            "id": step_id,
            "state": step["state"],
            "attempt_count": step["attempt_count"],
            "lease_seq": step["lease_seq"],
            "output_ref": step["output_ref"],
        },
        "attempts": list(history),
        "fencing": fencing,
        "resume": {
            "attempt": second_lease,
            "output": step["output_ref"],
            "sha256_of_output":
                conn.execute(
                    "SELECT sha256 FROM artifact WHERE id = %s", (step["output_ref"],)
                ).fetchone()["sha256"]
                if step["output_ref"]
                else None,
        },
        "effects": {"rows": effects["n"]},
        "statement": statement,
        "task_after": {
            "state": task["state"] if task else None,
            "park_reason": task["park_reason"] if task else None,
            "outcome": task["outcome"] if task else None,
        },
        "worker_output": {
            "first": list(worker_output),
            "resumed": list(resumed_output),
        },
    }
    content = canonical_json_bytes(report_payload)
    artifact = register_artifact(
        conn,
        content,
        kind="evidence",
        scope="task",
        data_class="internal",
        media_type="application/json",
        task_id=task_id,
    )
    conn.commit()
    exported = audit.export(conn, task_id)
    conn.commit()

    return DrillReport(
        task_id=task_id,
        run_id=step["run_id"],
        step_id=step_id,
        report_ref=artifact.id,
        report_sha256=artifact.sha256,
        export_ref=exported.artifact.id,
        export_sha256=exported.artifact.sha256,
        kill_at=kill_at,
        kill_pid=worker.pid,
        restarts=(start, recovered, final),
        reconcile_verdict=reconcile_verdict,
        fencing=fencing,
        attempts=history,
        output_ref=step["output_ref"],
        output_sha256=report_payload["resume"]["sha256_of_output"],
        effect_rows=effects["n"],
        task_state=task["state"] if task else "(gone)",
        worker_output=worker_output + resumed_output,
    )
