-- 0007 — `run.harness` gains the conformance adapter's value: `fake`.
--
-- Normative sources (planning workspace):
--   design/data-model.md §2.2      "a new enum value is a migration with a readable diff"
--   design/interfaces.md §2.3      "conformance test: `fake` adapter + fixture streams; then each
--                                   adapter must pass the same suite"
--   design/E1-handoff-brief.md §3  E1.2 — one adapter, its capability profile and its attempt rows
--
-- Why: the `fake` adapter is part of the I-1 contract, not a test mock — the conformance suite and the
-- E1.2 attempt runner exercise it against real child processes (interrupt, process-tree kill, orphan
-- check, the ledger row). Its attempt therefore writes a `run` row, and every existing value of this
-- CHECK would be a lie about what executed: `none` says "no harness ran", which is false (a harness
-- process did run), and any real harness name would attribute the conformance run to a vendor. The
-- honest value is `fake`, the same reading migration 0004 applied for `none`.
--
-- No other column, table, index or constraint changes; the table count stays seven + `event` +
-- `schema_migration`.
ALTER TABLE run DROP CONSTRAINT run_harness_check;

ALTER TABLE run ADD CONSTRAINT run_harness_check
    CHECK (harness IN ('claude-code', 'opencode', 'dsh', 'gemini', 'agy', 'none', 'fake'));
