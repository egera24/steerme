-- 0006 — the E0 review's three store findings: approval immutability, the event-type grammar and
-- the running-step lease.
--
-- Normative sources: data-model.md §10 invariants 4 and 5, §3.3 (`lease_expires_at` is Null: N) and
-- events.md §4 (the `agent.session.started` / `agent.session.ended` catalogue entries). The review
-- found:
--   (a) the runtime role held DELETE on `approval` and 0005's trigger covered UPDATE only, so a
--       decided row could be deleted, its `task_id` reassigned, or its `invalidated_by` cleared;
--   (b) `event.type` allowed one dot, so the catalogue's `agent.session.*` types were refused.
--
-- (The review also found a `running` step may have no lease expiry; a CHECK would change the
-- crash-recovery semantics E0 relies on ("an absent lease is expired"), so it is recorded as a
-- design gap in S33 rather than fixed here.)
--
-- No table is added or removed (D-041): permissions and constraints only.

-- ---------------------------------------------------------------------------
-- (a) an approval row is terminal: never deleted, and invalidation is set at most once
-- ---------------------------------------------------------------------------
REVOKE DELETE, TRUNCATE ON approval FROM steerme_app;

CREATE OR REPLACE FUNCTION approval_decided_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    -- Identity is never rewritten, decided or not: the row is bound to one task and one gate.
    IF NEW.id IS DISTINCT FROM OLD.id OR NEW.task_id IS DISTINCT FROM OLD.task_id THEN
        RAISE EXCEPTION 'an approval row keeps its id and task_id (attempted %)', TG_OP
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    -- An invalidation, once recorded, is itself final: no second cause and no clearing, even while
    -- the row is still open.
    IF OLD.invalidated_by IS NOT NULL AND (
        NEW.invalidated_by IS DISTINCT FROM OLD.invalidated_by
        OR NEW.invalidated_at IS DISTINCT FROM OLD.invalidated_at
    ) THEN
        RAISE EXCEPTION 'an invalidation is final (attempted %)', TG_OP
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF OLD.decision IS NOT NULL THEN
        IF NEW.decision       IS DISTINCT FROM OLD.decision
        OR NEW.decided_at     IS DISTINCT FROM OLD.decided_at
        OR NEW.decided_by     IS DISTINCT FROM OLD.decided_by
        OR NEW.reason         IS DISTINCT FROM OLD.reason
        OR NEW.spent_minutes  IS DISTINCT FROM OLD.spent_minutes
        OR NEW.surface        IS DISTINCT FROM OLD.surface
        OR NEW.evidence_hash  IS DISTINCT FROM OLD.evidence_hash
        OR NEW.policy_version IS DISTINCT FROM OLD.policy_version
        OR NEW.packet_ref     IS DISTINCT FROM OLD.packet_ref
        OR NEW.gate           IS DISTINCT FROM OLD.gate
        OR NEW.tier           IS DISTINCT FROM OLD.tier
        OR NEW.requested_at   IS DISTINCT FROM OLD.requested_at
        OR NEW.requested_by   IS DISTINCT FROM OLD.requested_by
        OR NEW.override_of    IS DISTINCT FROM OLD.override_of
        THEN
            RAISE EXCEPTION 'approval is terminal once decided (attempted %)', TG_OP
                USING ERRCODE = 'integrity_constraint_violation';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE FUNCTION approval_never_deleted() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'approval rows are never deleted (attempted %)', TG_OP
        USING ERRCODE = 'integrity_constraint_violation';
END;
$$;

CREATE TRIGGER approval_no_delete
    BEFORE DELETE ON approval
    FOR EACH ROW EXECUTE FUNCTION approval_never_deleted();

CREATE TRIGGER approval_no_truncate
    BEFORE TRUNCATE ON approval
    FOR EACH STATEMENT EXECUTE FUNCTION approval_never_deleted();

-- ---------------------------------------------------------------------------
-- (b) the event type is one or more dotted segments: agent.session.started is in the catalogue
-- ---------------------------------------------------------------------------
ALTER TABLE event DROP CONSTRAINT event_type_check;
ALTER TABLE event ADD CONSTRAINT event_type_check
    CHECK (type ~ '^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$');
