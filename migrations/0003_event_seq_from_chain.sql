-- 0003 — the event chain's position is taken from the chain, not from a sequence.
--
-- Why (found by the E0.2 demo, 2026-12-06): `event.seq` was `DEFAULT nextval('event_seq')`.
-- A sequence value is not transactional, so a rolled-back append — a failing artifact write, a
-- constraint violation, a killed process — burned a number and left a permanent numeric gap. The
-- next `autonomus start` then read that gap as CHAIN_SEQ_GAP and refused: ordinary failure could
-- brick the platform.
--
-- `eventlog.append` now takes the position from the committed tip (`tip + 1`) under its existing
-- transaction-scoped append lock, so the committed chain is contiguous by construction. Dropping
-- the default (and the now-unused sequence) makes a row without an explicit position a hard error
-- instead of a silent, non-contiguous allocation. No event row is touched; the table count is
-- unchanged (D-041).

ALTER TABLE event ALTER COLUMN seq DROP DEFAULT;
DROP SEQUENCE event_seq;
