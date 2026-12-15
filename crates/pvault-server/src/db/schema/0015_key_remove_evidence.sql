-- IP-9 weakness 3 (D97): a key removal records its `key_remove` step-up as an evidence event bound
-- to the removed credential id (crypto §8.2, data-model §20.1, api.md §4.11). SQLite can't change a
-- CHECK, so the table is rebuilt with the new kind allowed (as in 0013).
CREATE TABLE evidence_events_new (
    event_id   BLOB PRIMARY KEY CHECK (length(event_id) = 16),
    account_id BLOB NOT NULL REFERENCES accounts (account_id),
    kind       TEXT NOT NULL CHECK (kind IN ('keyless_downgrade', 'policy_step_up', 'key_add', 'key_remove')),
    target     BLOB,
    at         INTEGER NOT NULL,
    device_id  BLOB CHECK (device_id IS NULL OR length(device_id) = 16),
    purpose    TEXT NOT NULL,
    nonce      BLOB CHECK (nonce IS NULL OR length(nonce) = 32),
    assertion  TEXT NOT NULL
) STRICT;
INSERT INTO evidence_events_new SELECT event_id, account_id, kind, target, at, device_id, purpose, nonce, assertion FROM evidence_events;
DROP TABLE evidence_events;
ALTER TABLE evidence_events_new RENAME TO evidence_events;
CREATE INDEX evidence_events_account_at ON evidence_events (account_id, at);
