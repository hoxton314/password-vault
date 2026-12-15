-- IP-4 (D88, orchestrator decision 2026-11-26, owner to confirm): a bound key add records its
-- `key_add` step-up with the new key's registration as an evidence event (crypto §8.2, api.md
-- §19.4). SQLite can't change a CHECK, so the table is rebuilt with the new kind allowed.
CREATE TABLE evidence_events_new (
    event_id   BLOB PRIMARY KEY CHECK (length(event_id) = 16),
    account_id BLOB NOT NULL REFERENCES accounts (account_id),
    kind       TEXT NOT NULL CHECK (kind IN ('keyless_downgrade', 'policy_step_up', 'key_add')),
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
