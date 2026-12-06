-- 0002 — the task id sequence and the intake lookup index.
--
-- Normative sources (planning workspace):
--   design/data-model.md §2.2  ids are short, fixed-width and opaque (T-000123)
--   design/data-model.md §3.1  the task table and its unique task_key
--   design/data-model.md §9    numbered forward-only migrations; 0001 is immutable
--   design/events.md §4        intake.accepted / intake.refused / intake.clarification carry
--                              the task_key, so a repeat can be answered from the log
--
-- No table is created, dropped or altered: the table count stays seven plus the event log and
-- schema_migration (D-041). A sequence and an index are not tables.

-- The id generator the task service uses: `SELECT nextval('task_seq')` -> T-000123.
CREATE SEQUENCE task_seq AS bigint START WITH 1;
GRANT USAGE, SELECT ON SEQUENCE task_seq TO autonomus_app;

-- `task_key` is the caller's idempotency key. A repeated submission is answered by reading the
-- first intake event for that key, so the lookup is indexed (partial: intake events only).
CREATE INDEX idx_event_intake_task_key
    ON event ((payload->>'task_key'))
    WHERE type LIKE 'intake.%';
