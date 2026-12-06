-- 0004 — `run.harness` gains the honest value for "no harness ran".
--
-- Normative sources (planning workspace):
--   design/data-model.md §2.2      "a new enum value is a migration with a readable diff"
--   design/data-model.md §3.2      `run` — one execution under one runtime/lane/isolation choice
--   design/E0-handoff-brief.md §3  E0.5 — the crash drill has no adapter and no harness
--
-- Why: E0.5's drill executes one local, durable, effect-free step in the worker process. There is no
-- adapter and no harness invocation (E1.2 owns C2), so every value of the existing CHECK
-- (claude-code, opencode, dsh, gemini, agy) would be a lie about what executed. The design's rule is
-- that the record must be honest; the handoff brief names the two acceptable responses: add a
-- documented value here, or stop and ask whether it is a design change. Adding the value is the
-- smaller act and it changes no gate, ceiling or policy semantic: it widens one vocabulary so a
-- row can say "none" instead of inventing a harness name.
--
-- Reading recorded with this migration (and in docs/e0.4-policy-approval-and-drill.md): a run with
-- `harness = 'none'` carries `harness_version = 'none'` and `harness_sha256 = sha256(b'')` — the
-- hash of the empty executable — precisely so no one can mistake it for a measured binary.
ALTER TABLE run DROP CONSTRAINT run_harness_check;

ALTER TABLE run ADD CONSTRAINT run_harness_check
    CHECK (harness IN ('claude-code', 'opencode', 'dsh', 'gemini', 'agy', 'none'));
