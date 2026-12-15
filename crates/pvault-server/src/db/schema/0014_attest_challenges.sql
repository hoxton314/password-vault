-- IP-6 round 2 (D92 Q-A): an attestation challenge issued before the client makes its keys (api.md
-- §19.3 row 71). `signup/begin`, `enrol/begin` and `recover/start` take it (single use) and the
-- flow's challenge becomes it, so an Android chain made with it carries the challenge of the
-- request that registers the key (crypto §26.11 check 5). A recovery keeps it on its row: its device
-- key is fixed at `recover/start`, its `recover` challenge only comes with the claim.
CREATE TABLE attest_challenges (
    challenge  BLOB PRIMARY KEY CHECK (length(challenge) = 32),
    account_id BLOB NOT NULL CHECK (length(account_id) = 16),
    device_id  BLOB NOT NULL CHECK (length(device_id) = 16),
    purpose    INTEGER NOT NULL CHECK (purpose IN (4, 5, 6)),
    expires_at INTEGER NOT NULL,
    used_at    INTEGER
) STRICT, WITHOUT ROWID;
CREATE INDEX attest_challenges_expires ON attest_challenges (expires_at);
ALTER TABLE recoveries ADD COLUMN attest_challenge BLOB
    CHECK (attest_challenge IS NULL OR length(attest_challenge) = 32);
