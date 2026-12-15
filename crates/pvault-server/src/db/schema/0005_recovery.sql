-- Migration 5 (recovery feature, api.md §4.12, data-model §5.2 `recoveries`).
--
-- The `recoveries` table itself is in migration 1. This adds what the feature needs on top:
--   * `reminder_sent_at`: the normal-priority Pushover sent 1 h before `not_before` (api.md §4.12
--     "Pending") is sent once; this records it so the job doesn't repeat it.
--   * an index for the expiry/reminder job over open rows (pending/claimed) by `claim_until`.
-- SPEC-DEVIATION (data-model §5.2): `reminder_sent_at` is not listed in the spec's table; it is
-- bookkeeping for the reminder the spec asks for, not a new fact about the recovery.

ALTER TABLE recoveries ADD COLUMN reminder_sent_at INTEGER;
CREATE INDEX recoveries_open_claim_until ON recoveries (claim_until)
    WHERE state IN ('pending', 'claimed');
