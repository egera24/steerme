-- 0008 — AM-002's `view` and `review_ref` on the approval record (E1.6: the review record).
--
-- Normative sources (planning workspace):
--   design/amendments/AM-002-review-record-and-refusal-points.md §4  the two optional members and
--                                   the three invariants ("a decision records the view it was taken
--                                   on"; "a `code_review` decision names its review"; the review
--                                   block appears in both views)
--   design/interfaces.md §8.1        ApprovalDecision gains `view` and `review_ref` (additive)
--   design/data-model.md §3.6        the `approval` table
--   design/E1-handoff-brief.md §6    carry 1: the fields and the `block`-override guard are E1.6's
--
-- Why columns and not a table: AM-002 §8 records that the fields are optional and nullable, and D-041
-- keeps the table count at seven; a review record is an artifact (kind `findings`) referenced by
-- `review_ref`, not a new store. The artifact's payload carries the review's own verdict, tier,
-- reviewer and findings, so the decision can name and re-read what it rested on.
--
-- `view` is null on every pre-AM-002 row and reads as `coding_reviewer` (AM-002 §4). A new decision
-- stores the resolved value, so the record is complete without a second reading rule.
--
-- The immutability trigger from 0006 is replaced so the two new columns are terminal with the rest of
-- a decided row: a decided decision's view and review reference are never rewritten.
--
-- No table is added or removed (D-041).
ALTER TABLE approval ADD COLUMN view text
    CONSTRAINT approval_view_shape CHECK (view IS NULL OR view IN ('owner', 'coding_reviewer'));

ALTER TABLE approval ADD COLUMN review_ref text REFERENCES artifact (id);

-- AM-002 §2/§4's disposition of a `block`: "accepting with `override_of = review_ref`". The data
-- model's `override_of` is a foreign key to `approval` (data-model.md §3.6: "set when the human
-- reverses an AI proposal"), so a review reference cannot be stored in it. The disposition therefore
-- has its own additive, nullable column — the decision names the review it overrode, with its
-- one-line reason, and the disagreement metric can join either column.
ALTER TABLE approval ADD COLUMN override_review_ref text REFERENCES artifact (id);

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
        OR NEW.view           IS DISTINCT FROM OLD.view
        OR NEW.review_ref     IS DISTINCT FROM OLD.review_ref
        OR NEW.override_review_ref IS DISTINCT FROM OLD.override_review_ref
        THEN
            RAISE EXCEPTION 'approval is terminal once decided (attempted %)', TG_OP
                USING ERRCODE = 'integrity_constraint_violation';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
