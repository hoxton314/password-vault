-- Migration 7 (feature `pastes`, D72: data-model §18.2, api.md §18).
--
-- The account's paste-root grant (crypto §23.2) and paste sequence, and the per-account paste store.
-- A paste is `uploading` until its blob is complete (never listed), then `complete`; a taken one-time
-- file stays as `taken` (record emptied, blob kept for the taking session) until the GC deletes it
-- 10 min later. Rows are deleted before their files.

ALTER TABLE accounts ADD COLUMN paste_root_grant BLOB
    CHECK (paste_root_grant IS NULL OR length(paste_root_grant) = 1168);
ALTER TABLE accounts ADD COLUMN paste_root_sig BLOB
    CHECK (paste_root_sig IS NULL OR length(paste_root_sig) = 64);
ALTER TABLE accounts ADD COLUMN paste_root_epoch INTEGER
    CHECK (paste_root_epoch IS NULL OR paste_root_epoch >= 1);
ALTER TABLE accounts ADD COLUMN paste_root_user_epoch INTEGER
    CHECK (paste_root_user_epoch IS NULL OR paste_root_user_epoch >= 1);
ALTER TABLE accounts ADD COLUMN paste_seq INTEGER NOT NULL DEFAULT 0;

CREATE TABLE pastes (
    paste_id          BLOB PRIMARY KEY CHECK (length(paste_id) = 16),
    account_id        BLOB NOT NULL REFERENCES accounts (account_id) ON DELETE CASCADE,
    sender_device_id  BLOB NOT NULL CHECK (length(sender_device_id) = 16),
    -- The creating session: only it uploads parts and completes (api.md §18.4). Not in data-model
    -- §18.2's table; needed to enforce "only the sender's session may upload".
    sender_session_id BLOB NOT NULL CHECK (length(sender_session_id) = 16),
    target_device_id  BLOB CHECK (target_device_id IS NULL OR length(target_device_id) = 16),
    paste_root_epoch  INTEGER NOT NULL CHECK (paste_root_epoch >= 1),
    client_created_at INTEGER NOT NULL,
    created_at        INTEGER,
    expires_at        INTEGER,
    burn              INTEGER NOT NULL CHECK (burn IN (0, 1)),
    pinned            INTEGER NOT NULL CHECK (pinned IN (0, 1)),
    record            BLOB NOT NULL,
    blob_size         INTEGER CHECK (blob_size IS NULL OR blob_size >= 0),
    blob_hash         BLOB CHECK (blob_hash IS NULL OR length(blob_hash) = 32),
    received          INTEGER NOT NULL DEFAULT 0,
    state             TEXT NOT NULL CHECK (state IN ('uploading', 'complete', 'taken')),
    taken_session_id  BLOB CHECK (taken_session_id IS NULL OR length(taken_session_id) = 16),
    taken_at          INTEGER,
    updated_at        INTEGER NOT NULL
) STRICT;
CREATE INDEX pastes_account_list ON pastes (account_id, state, pinned, created_at);
CREATE INDEX pastes_expires ON pastes (expires_at);
CREATE INDEX pastes_state_updated ON pastes (state, updated_at);
