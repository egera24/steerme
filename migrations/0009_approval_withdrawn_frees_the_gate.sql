-- 0009 — AM-004 §5: a withdrawn (undecided) page request frees its gate.
--
-- Normative sources (planning workspace):
--   design/amendments/AM-004-the-bounded-rework-cycle.md §5
--                                   "A defect in the platform's own artifact … is **paperwork** …
--                                    the platform **re-renders the packet for the same evidence** and
--                                    **withdraws the undecided gate request**, recording
--                                    `approval.invalidated` with `cause = packet_defect`, then opens
--                                    a new request naming the new packet and the reason."
--   design/interfaces.md §8.2       the dated pointer: `invalidate` gains the fourth cause
--   design/state-machine.md §5      "one approval per open gate"
--
-- Why this is an index and not a column: the withdrawal is stored in the existing `invalidated_by`
-- field (D-041 keeps the table count and column set). But §5's flow needs the gate to be free again
-- while the withdrawn row keeps `decision IS NULL` — it was never decided, and a decision is the
-- owner's, not the platform's. The original partial index (`decision IS NULL`) would keep the gate
-- occupied forever, so the open-gate predicate becomes "undecided **and** not withdrawn".
--
-- Nothing reads "invalidated" as "decided": `approvals.check()` already reports such a row invalid,
-- `approvals.decide()` refuses it, and the one-open-per-gate rule keeps applying to real requests.
-- No table is added or removed (D-041).
DROP INDEX IF EXISTS uq_approval_one_open_per_gate;

CREATE UNIQUE INDEX uq_approval_one_open_per_gate
    ON approval (task_id, gate)
    WHERE decision IS NULL AND invalidated_by IS NULL;
