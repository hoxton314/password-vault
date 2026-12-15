-- Migration 6 (feature `misc`: attachments, HIBP proxy, audit, Pushover sender; api.md §6, §7).
--
-- SPEC-DEVIATION (data-model §5.2): two columns the spec doesn't list, both needed to implement it:
--   * `attachments.updated_at`: time of the last create/part of an upload. An `uploading` row with no
--     activity for 24 h is garbage-collected (api.md §6 GC); `created_at` alone would also delete a
--     slow upload that is still being resumed.
--   * `push_outbox.next_attempt_at`: the sender's retry back-off (OPEN-API-6: the server calls Pushover
--     itself, with retries). 0 = due now.

ALTER TABLE attachments ADD COLUMN updated_at INTEGER;
ALTER TABLE push_outbox ADD COLUMN next_attempt_at INTEGER NOT NULL DEFAULT 0;

CREATE INDEX attachments_state_updated ON attachments (state, updated_at);
CREATE INDEX push_outbox_due ON push_outbox (sent_at, next_attempt_at);
CREATE INDEX hibp_cache_fetched ON hibp_cache (fetched_at);
