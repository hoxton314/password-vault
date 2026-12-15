-- IP-2c (orchestrator decisions 2026-11-25, owner to confirm): derived step-up challenges (crypto
-- §8.2) and the evidence events of api.md §19.4 (`GET /v1/account/events/{event_id}`).

-- The nonce the step-up challenge was derived from (crypto §8.2), kept on the ceremony until it is
-- satisfied, then on the session's step-up record with the verified assertion.
ALTER TABLE ceremonies ADD COLUMN stepup_nonce BLOB CHECK (stepup_nonce IS NULL OR length(stepup_nonce) = 32);
ALTER TABLE sessions ADD COLUMN stepup_nonce BLOB CHECK (stepup_nonce IS NULL OR length(stepup_nonce) = 32);
-- JSON {credential_id, authenticator_data, client_data_json, signature} (base64url), verbatim from
-- the assertion that satisfied the step-up.
ALTER TABLE sessions ADD COLUMN stepup_assertion TEXT;

-- A keyless downgrade (last key removed) or a keyed `policy` step-up write, with the step-up
-- assertion that authorised it, so other devices can verify it (data-model §20.1
-- `loosened_by_action`). Kept 180 days (the re-anchor window).
CREATE TABLE evidence_events (
    event_id   BLOB PRIMARY KEY CHECK (length(event_id) = 16),
    account_id BLOB NOT NULL REFERENCES accounts (account_id),
    kind       TEXT NOT NULL CHECK (kind IN ('keyless_downgrade', 'policy_step_up')),
    target     BLOB,
    at         INTEGER NOT NULL,
    device_id  BLOB CHECK (device_id IS NULL OR length(device_id) = 16),
    purpose    TEXT NOT NULL,
    nonce      BLOB CHECK (nonce IS NULL OR length(nonce) = 32),
    assertion  TEXT NOT NULL
) STRICT;
CREATE INDEX evidence_events_account_at ON evidence_events (account_id, at);
