-- 0005 — a decided approval row is immutable except for its invalidation.
--
-- Normative source: design/data-model.md §10 invariant 4 — "approval is terminal once decided; a
-- decided row is never updated except invalidated_by". Until now that was a convention: the runtime
-- role has UPDATE on `approval` (it must, to decide), so a stray UPDATE could rewrite a decision and
-- `approval check` would believe it (the E0 review's finding). The trigger makes the invariant a
-- property of the store, the same way the event log's trigger does.
--
-- Allowed on a decided row: setting `invalidated_by`/`invalidated_at` (the one documented change).
-- Refused: every other column, including a second `decision`, the actor, the reason and the time.
CREATE FUNCTION approval_decided_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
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

CREATE TRIGGER approval_no_update_after_decision
    BEFORE UPDATE ON approval
    FOR EACH ROW EXECUTE FUNCTION approval_decided_immutable();
