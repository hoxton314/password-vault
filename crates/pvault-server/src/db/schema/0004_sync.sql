-- Migration 4 (sync feature, api.md §5, data-model §5.2): additions the sync routes need.
--
-- SPEC-DEVIATION (data-model §5.2 `vaults`): `tombstones_purged_seq` is new. api.md §5.2 answers a delta
-- `since` older than tombstone retention with 410 `cursor_expired`; the server can only tell that if it
-- remembers the newest `changed_seq` among the tombstones it has purged. A delta from `since` is complete
-- exactly when `since >= tombstones_purged_seq`.
ALTER TABLE vaults ADD COLUMN tombstones_purged_seq INTEGER NOT NULL DEFAULT 0;

-- Lookups the sync routes make on every commit and read.
CREATE INDEX vault_grants_account ON vault_grants (account_id);
CREATE INDEX account_manifests_kind ON account_manifests (account_id, kind, seq);
CREATE INDEX items_tombstones ON items (deleted_at) WHERE deleted_at IS NOT NULL;
