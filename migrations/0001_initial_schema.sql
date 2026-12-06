-- 0001 — the seven tables and the append-only, hash-chained event log.
--
-- Normative sources (planning workspace):
--   design/data-model.md §2.3  the enumerations, defined once
--   design/data-model.md §3.1–§3.7  the seven tables
--   design/data-model.md §4     the event log
--   design/data-model.md §10    the invariants a schema can carry
--   design/events.md §2         the envelope and the hash formula
--   D-041                       seven tables plus the log; no eighth domain table
--
-- Conventions (data-model.md §2.2): timestamps are timestamptz, printed in UTC; ids are opaque,
-- short and fixed-width; enumerations are text + CHECK (not PostgreSQL enums) so a new value is a
-- migration with a readable diff; JSONB only for event.payload, run.usage, effect.params and
-- artifact.manifest.
--
-- The migration contains schema and its permissions only. Behaviour (guards, transitions, the task
-- service) is E0.2/E0.3 work.
--
-- Recorded reading (2026-12-05, E0.1): data-model.md §3.1's `kind` note says "single or group",
-- but the group rules in the same section define a `unit` with a parent. The CHECK therefore
-- allows single | unit | group; the doc note is a record defect, logged in STATUS (not edited here).

-- ---------------------------------------------------------------------------
-- sequences whose values appear in ids or in the hash chain
-- ---------------------------------------------------------------------------
CREATE SEQUENCE event_seq AS bigint START WITH 1;
CREATE SEQUENCE artifact_seq AS bigint START WITH 1;

-- ---------------------------------------------------------------------------
-- task — the unit of work and its current state (writer: C1)
-- ---------------------------------------------------------------------------
CREATE TABLE task (
    id                text PRIMARY KEY
                      CHECK (id ~ '^T-[0-9]{6}$'),
    task_key          text NOT NULL UNIQUE
                      CHECK (length(task_key) BETWEEN 1 AND 200),
    kind              text NOT NULL
                      CHECK (kind IN ('single', 'unit', 'group')),
    parent_task_id    text REFERENCES task (id)
                      DEFERRABLE INITIALLY DEFERRED,
    depends_on        text[],
    project_id        text NOT NULL,
    repo_id           text NOT NULL,
    base_commit       text NOT NULL
                      CHECK (base_commit ~ '^[0-9a-f]{40}$'),
    -- request_ref/acceptance_ref are added as deferred foreign keys after `artifact` exists:
    -- task -> artifact -> task is a cycle that only a DEFERRABLE constraint can carry, and the task
    -- service writes both rows in one transaction (data-model.md §3.1, §10 invariant 1).
    request_ref       text NOT NULL,
    acceptance_ref    text NOT NULL,
    task_class        text NOT NULL
                      CHECK (task_class ~ '^TC-(0[1-9]|1[0-4])$'),
    admission_path    text NOT NULL
                      CHECK (admission_path IN ('auto', 'triage', 'refuse')),
    readiness_state   text NOT NULL
                      CHECK (readiness_state IN ('READY', 'READY-BY-TRIAGE', 'ASK', 'REFUSE')),
    size_est          text NOT NULL
                      CHECK (size_est IN ('S', 'M', 'L', 'XL')),
    size_actual       text
                      CHECK (size_actual IS NULL OR size_actual IN ('S', 'M', 'L', 'XL')),
    risk_tier         text NOT NULL
                      CHECK (risk_tier IN ('RSK0', 'RSK1', 'RSK2', 'RSK3', 'RSK4')),
    risk_reason       text NOT NULL,
    risk_escalated_by text,
    data_class        text NOT NULL DEFAULT 'confidential'
                      CHECK (data_class IN ('public', 'internal', 'confidential', 'restricted')),
    lane_set          text[],
    delivery_target   text NOT NULL
                      CHECK (delivery_target IN ('github_public_ruleset', 'local_only')),
    cost_cap_usd      numeric(10, 4) NOT NULL
                      CHECK (cost_cap_usd >= 0),
    wall_cap_s        integer NOT NULL
                      CHECK (wall_cap_s > 0),
    human_cap_min     integer NOT NULL
                      CHECK (human_cap_min >= 0),
    stop_rule         text NOT NULL,
    state             text NOT NULL
                      CHECK (state IN ('queued', 'working', 'verifying', 'reviewing',
                                       'delivering', 'parked', 'closed')),
    park_reason       text
                      CHECK (park_reason IS NULL OR park_reason IN (
                             'approval', 'triage', 'clarification', 'budget', 'lane',
                             'reconcile', 'lease', 'incident', 'quarantine', 'upstream',
                             'dependency')),
    outcome           text
                      CHECK (outcome IS NULL OR outcome IN (
                             'completed', 'failed', 'cancelled', 'refused')),
    policy_version    text NOT NULL
                      CHECK (policy_version ~ '^[0-9a-f]{16}$'),
    workflow_version  text NOT NULL,
    owner_id          text NOT NULL,
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now(),
    closed_at         timestamptz,

    -- data-model.md §3.1 constraints
    CONSTRAINT task_closed_iff_outcome
        CHECK ((state = 'closed') = (outcome IS NOT NULL)),
    CONSTRAINT task_parked_iff_reason
        CHECK ((state = 'parked') = (park_reason IS NOT NULL)),
    CONSTRAINT task_closed_has_time
        CHECK ((state = 'closed') = (closed_at IS NOT NULL)),
    CONSTRAINT task_parent_shape
        CHECK ((kind = 'unit' AND parent_task_id IS NOT NULL)
            OR (kind <> 'unit' AND parent_task_id IS NULL))
);

CREATE INDEX idx_task_state ON task (state);
CREATE INDEX idx_task_project ON task (project_id);

-- ---------------------------------------------------------------------------
-- artifact — content-addressed bytes the state refers to (writers: C1, C9)
-- ---------------------------------------------------------------------------
CREATE TABLE artifact (
    id               text PRIMARY KEY
                     CHECK (id ~ '^F-[A-Za-z0-9-]{3,40}$'),
    task_id          text REFERENCES task (id)
                     DEFERRABLE INITIALLY DEFERRED,
    scope            text NOT NULL
                     CHECK (scope IN ('task', 'platform', 'incident')),
    kind             text NOT NULL
                     CHECK (kind IN ('request', 'acceptance', 'plan', 'source_diff',
                                     'test_diff', 'gate_log', 'evidence', 'findings',
                                     'packet', 'raw_stream', 'workspace_bundle',
                                     'incident', 'audit_export', 'docs_cache')),
    data_class       text NOT NULL
                     CHECK (data_class IN ('public', 'internal', 'confidential', 'restricted')),
    uri              text NOT NULL,
    sha256           text NOT NULL
                     CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    bytes            bigint NOT NULL
                     CHECK (bytes >= 0),
    media_type       text NOT NULL,
    redaction_state  text NOT NULL DEFAULT 'clean'
                     CHECK (redaction_state IN ('clean', 'redacted', 'quarantined')),
    retention_class  text NOT NULL
                     CHECK (retention_class IN ('task', 'incident', 'workspace', 'platform')),
    created_at       timestamptz NOT NULL DEFAULT now(),
    expires_at       timestamptz,
    CONSTRAINT artifact_scope_shape
        CHECK ((scope = 'task') = (task_id IS NOT NULL))
);

CREATE INDEX idx_artifact_task ON artifact (task_id);
CREATE INDEX idx_artifact_sha ON artifact (sha256);

-- task -> artifact -> task: complete the cycle now that both tables exist. Deferred, so the task
-- service can insert the task row and its request/acceptance artifacts in one transaction in
-- either order.
ALTER TABLE task
    ADD CONSTRAINT task_request_ref_fk
    FOREIGN KEY (request_ref) REFERENCES artifact (id)
    DEFERRABLE INITIALLY DEFERRED;
ALTER TABLE task
    ADD CONSTRAINT task_acceptance_ref_fk
    FOREIGN KEY (acceptance_ref) REFERENCES artifact (id)
    DEFERRABLE INITIALLY DEFERRED;

-- ---------------------------------------------------------------------------
-- run — one execution under one runtime/lane/isolation choice (writer: C1)
-- ---------------------------------------------------------------------------
CREATE TABLE run (
    id                text PRIMARY KEY
                      CHECK (id ~ '^R-[0-9]{6}-[0-9]{2}$'),
    task_id           text NOT NULL REFERENCES task (id),
    workflow_version  text NOT NULL,
    harness           text NOT NULL
                      CHECK (harness IN ('claude-code', 'opencode', 'dsh', 'gemini', 'agy')),
    harness_version   text NOT NULL,
    harness_sha256    text NOT NULL,
    lane_id           text NOT NULL,
    model_alias       text NOT NULL,
    isolation_tier    text NOT NULL
                      CHECK (isolation_tier IN ('T0', 'T1', 'T2', 'T3', 'T4')),
    isolation_label   text NOT NULL,
    image_digest      text,
    workspace_ref     text NOT NULL,
    budget_json       jsonb NOT NULL,
    usage_json        jsonb,
    egress_mode       text NOT NULL
                      CHECK (egress_mode IN ('open', 'deny', 'none', 'fetch-then-cut')),
    canary_result     text,
    started_at        timestamptz NOT NULL DEFAULT now(),
    ended_at          timestamptz,
    outcome           text,
    stop_reason       text
);

CREATE INDEX idx_run_task ON run (task_id);

-- ---------------------------------------------------------------------------
-- step — the unit of durable progress and the gate-evidence link (writer: C1)
-- ---------------------------------------------------------------------------
CREATE TABLE step (
    id                text PRIMARY KEY
                      CHECK (id ~ '^S-[0-9]{6}-[0-9]{3}$'),
    run_id            text NOT NULL REFERENCES run (id),
    seq               integer NOT NULL
                      CHECK (seq > 0),
    stage             text NOT NULL
                      CHECK (stage IN ('plan', 'implement', 'verify', 'review', 'deliver')),
    kind              text NOT NULL
                      CHECK (kind IN ('model', 'tool', 'gate', 'review', 'effect',
                                      'workspace', 'approval', 'reconcile')),
    label             text,
    state             text NOT NULL DEFAULT 'pending'
                      CHECK (state IN ('pending', 'running', 'done', 'failed', 'skipped',
                                       'not_run', 'cancelled')),
    verdict           text
                      CHECK (verdict IS NULL OR verdict IN ('pass', 'fail', 'not_run', 'error')),
    attempt_count     integer NOT NULL DEFAULT 0
                      CHECK (attempt_count >= 0),
    lease_seq         bigint NOT NULL DEFAULT 0
                      CHECK (lease_seq >= 0),
    lease_expires_at  timestamptz,
    heartbeat_at      timestamptz,
    input_ref         text REFERENCES artifact (id),
    output_ref        text REFERENCES artifact (id),
    started_at        timestamptz,
    ended_at          timestamptz,
    CONSTRAINT step_seq_unique UNIQUE (run_id, seq)
);

CREATE INDEX idx_step_run ON step (run_id);
CREATE INDEX idx_step_state ON step (state);

-- ---------------------------------------------------------------------------
-- attempt — one try at a step (writer: C1)
-- ---------------------------------------------------------------------------
CREATE TABLE attempt (
    id             text PRIMARY KEY
                   CHECK (id ~ '^A-[0-9]{6}-[0-9]{2}$'),
    step_id        text NOT NULL REFERENCES step (id),
    n              integer NOT NULL
                   CHECK (n >= 1),
    fencing_token  bigint NOT NULL,
    worker_id      text NOT NULL,
    started_at     timestamptz NOT NULL DEFAULT now(),
    ended_at       timestamptz,
    exit_code      integer,
    error_class    text
                   CHECK (error_class IS NULL OR error_class IN (
                          'auth', 'quota', 'model', 'tool', 'sandbox_denied',
                          'approval_unavailable', 'process_died', 'timeout', 'cancelled',
                          'protocol', 'policy_denied', 'conflict', 'ambiguous_effect', 'unknown')),
    retryable      boolean NOT NULL DEFAULT false,
    log_ref        text REFERENCES artifact (id),
    CONSTRAINT attempt_n_unique UNIQUE (step_id, n)
);

CREATE INDEX idx_attempt_step ON attempt (step_id);

-- ---------------------------------------------------------------------------
-- effect — every external write, with its caller key (writer: C1)
-- ---------------------------------------------------------------------------
CREATE TABLE effect (
    id                 text PRIMARY KEY
                       CHECK (id ~ '^E-[0-9]{6}-[0-9]{2}$'),
    task_id            text NOT NULL REFERENCES task (id),
    run_id             text REFERENCES run (id),
    step_id            text REFERENCES step (id),
    kind               text NOT NULL
                       CHECK (kind IN ('commit', 'push', 'pr_upsert', 'check_report',
                                       'comment_upsert', 'merge', 'revert', 'quarantine',
                                       'archive')),
    target             text NOT NULL,
    idempotency_key    text NOT NULL UNIQUE,
    params_hash        text NOT NULL,
    params             jsonb,
    requested_at       timestamptz NOT NULL DEFAULT now(),
    confirmed_at       timestamptz,
    external_id        text,
    result_ref         text REFERENCES artifact (id),
    state              text NOT NULL DEFAULT 'requested'
                       CHECK (state IN ('requested', 'confirmed', 'failed', 'abandoned',
                                        'reverted')),
    reconcile_verdict  text
                       CHECK (reconcile_verdict IS NULL OR reconcile_verdict IN (
                              'consistent', 'local_ahead', 'remote_ahead', 'missing_workspace',
                              'pr_orphan', 'ambiguous')),
    reconciled_at      timestamptz
);

CREATE INDEX idx_effect_task ON effect (task_id);
CREATE INDEX idx_effect_state ON effect (state);

-- ---------------------------------------------------------------------------
-- approval — one row per gate request, terminal once decided (writers: C1, C7)
-- ---------------------------------------------------------------------------
CREATE TABLE approval (
    id              text PRIMARY KEY
                    CHECK (id ~ '^P-[0-9]{6}-[0-9]{2}$'),
    task_id         text NOT NULL REFERENCES task (id),
    gate            text NOT NULL
                    CHECK (gate IN ('intake_triage', 'plan', 'change', 'merge', 'first_run',
                                    'memory_promote', 'policy_change', 'budget_raise')),
    tier            text NOT NULL
                    CHECK (tier IN ('batch', 'packet', 'out_of_band')),
    requested_at    timestamptz NOT NULL DEFAULT now(),
    requested_by    text NOT NULL,
    decided_at      timestamptz,
    decided_by      text,
    decision        text
                    CHECK (decision IS NULL OR decision IN (
                           'approve', 'reject', 'request_change', 'stop')),
    reason          text,
    spent_minutes   integer
                    CHECK (spent_minutes IS NULL OR spent_minutes >= 0),
    evidence_hash   text NOT NULL
                    CHECK (evidence_hash ~ '^[0-9a-f]{64}$'),
    policy_version  text NOT NULL
                    CHECK (policy_version ~ '^[0-9a-f]{16}$'),
    packet_ref      text NOT NULL REFERENCES artifact (id),
    surface         text NOT NULL
                    CHECK (surface IN ('cli', 'board', 'out_of_band', 'notification')),
    invalidated_by  text,
    invalidated_at  timestamptz,
    override_of     text REFERENCES approval (id),
    CONSTRAINT approval_decided_shape
        CHECK ((decided_at IS NULL) = (decision IS NULL)),
    CONSTRAINT approval_decision_has_reason
        CHECK (decision IS NULL OR (reason IS NOT NULL AND decided_by IS NOT NULL)),
    CONSTRAINT approval_invalidation_shape
        CHECK ((invalidated_by IS NULL) = (invalidated_at IS NULL)),
    -- no expiry column and no expiry job: nothing expires with time (D-047)
    CONSTRAINT approval_override_is_different
        CHECK (override_of IS NULL OR override_of <> id)
);

CREATE INDEX idx_approval_task ON approval (task_id);
CREATE UNIQUE INDEX uq_approval_one_open_per_gate
    ON approval (task_id, gate)
    WHERE decision IS NULL;

-- ---------------------------------------------------------------------------
-- event — append-only, hash-chained (writer: C1 only; D-041)
-- ---------------------------------------------------------------------------
CREATE TABLE event (
    seq             bigint PRIMARY KEY DEFAULT nextval('event_seq'),
    event_id        uuid NOT NULL UNIQUE,
    at              timestamptz NOT NULL DEFAULT now(),
    type            text NOT NULL
                    CHECK (type ~ '^[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$'),
    schema_version  integer NOT NULL
                    CHECK (schema_version >= 1),
    task_id         text,
    run_id          text,
    step_id         text,
    attempt_id      text,
    effect_id       text,
    actor           text NOT NULL
                    CHECK (actor = 'system' OR actor = 'policy' OR actor = 'operator'
                        OR actor ~ '^(human|agent|external):\S+$'),
    data_class      text NOT NULL
                    CHECK (data_class IN ('public', 'internal', 'confidential', 'restricted')),
    payload         jsonb NOT NULL,
    prev_hash       text
                    CHECK (prev_hash IS NULL OR prev_hash ~ '^[0-9a-f]{64}$'),
    hash            text NOT NULL
                    CHECK (hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT event_prev_hash_shape
        CHECK ((seq = 1 AND prev_hash IS NULL) OR (seq > 1 AND prev_hash IS NOT NULL))
);

CREATE INDEX idx_event_task ON event (task_id);
CREATE INDEX idx_event_type ON event (type);
CREATE INDEX idx_event_at ON event (at);

-- Append-only: the application role has no UPDATE/DELETE/TRUNCATE grant, and a trigger refuses
-- them for defence in depth (data-model.md §4, §10 invariant 6). The owner can disable the trigger
-- — that is exactly the tamper the start-time chain verification detects.
CREATE FUNCTION event_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'event log is append-only (attempted %)', TG_OP
        USING ERRCODE = 'integrity_constraint_violation';
END;
$$;

CREATE TRIGGER event_no_update_delete
    BEFORE UPDATE OR DELETE ON event
    FOR EACH ROW EXECUTE FUNCTION event_append_only();

CREATE TRIGGER event_no_truncate
    BEFORE TRUNCATE ON event
    FOR EACH STATEMENT EXECUTE FUNCTION event_append_only();

-- ---------------------------------------------------------------------------
-- permissions: the runtime role writes state and appends events, and nothing else
-- ---------------------------------------------------------------------------
GRANT USAGE ON SCHEMA public TO autonomus_app;

GRANT SELECT, INSERT, UPDATE, DELETE
    ON task, run, step, attempt, effect, approval, artifact TO autonomus_app;

GRANT SELECT, INSERT ON event TO autonomus_app;
GRANT USAGE, SELECT ON SEQUENCE event_seq TO autonomus_app;
GRANT USAGE, SELECT ON SEQUENCE artifact_seq TO autonomus_app;
GRANT SELECT ON schema_migration TO autonomus_app;

-- future migrations create tables/sequences as the owner; keep the runtime grants explicit
ALTER DEFAULT PRIVILEGES FOR ROLE autonomus IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO autonomus_app;
ALTER DEFAULT PRIVILEGES FOR ROLE autonomus IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO autonomus_app;
