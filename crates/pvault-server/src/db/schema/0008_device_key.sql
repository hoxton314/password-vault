-- Migration 8 (D74, device key upgrade; api.md §4.10a, crypto.md §25; orchestrator 2026-11-24).
--
-- The step-up purpose `device_key` is added to `ceremonies.purpose`'s CHECK list. SQLite can't
-- change a CHECK in place, so the table is rebuilt with the same columns (incl. migration 2's
-- `options`) and indexes, and every row is copied. Ceremonies are short-lived (TTL 5 min, deleted a
-- day after expiry) and nothing references them. Nothing else changes: the key swap itself updates
-- `devices.sign_alg`/`sign_pk`/`quick_unlock`, whose CHECKs already allow both algorithms.

CREATE TABLE ceremonies_new (
    ceremony_id          BLOB PRIMARY KEY CHECK (length(ceremony_id) = 16),
    account_id           BLOB REFERENCES accounts (account_id),
    kind                 TEXT NOT NULL CHECK (kind IN ('signup_register', 'enrol', 'login', 'stepup', 'key_add')),
    purpose              TEXT CHECK (purpose IS NULL OR purpose IN ('key_add', 'key_remove', 'kit_regen',
                             'rotate_keys', 'revoke', 'recover_cancel', 'policy', 'mp_change', 'restore',
                             'reanchor', 'export', 'device_key')),
    window_id            BLOB CHECK (window_id IS NULL OR length(window_id) = 16),
    authenticated        INTEGER NOT NULL CHECK (authenticated IN (0, 1)),
    device_id            BLOB CHECK (device_id IS NULL OR length(device_id) = 16),
    device_name          TEXT,
    platform             TEXT,
    sign_alg             INTEGER,
    sign_pk              BLOB,
    session_id           BLOB CHECK (session_id IS NULL OR length(session_id) = 16),
    exclude_credential   BLOB,
    stepup_target        BLOB,
    bound_challenge      BLOB CHECK (bound_challenge IS NULL OR length(bound_challenge) = 32),
    webauthn_state       BLOB NOT NULL,
    satisfied_at         INTEGER,
    satisfied_credential BLOB,
    satisfied_origin     TEXT,
    attestation_result   BLOB,
    created_at           INTEGER NOT NULL,
    expires_at           INTEGER NOT NULL,
    consumed_at          INTEGER,
    created_node         TEXT NOT NULL,
    options              TEXT
) STRICT;

INSERT INTO ceremonies_new (
    ceremony_id, account_id, kind, purpose, window_id, authenticated, device_id, device_name,
    platform, sign_alg, sign_pk, session_id, exclude_credential, stepup_target, bound_challenge,
    webauthn_state, satisfied_at, satisfied_credential, satisfied_origin, attestation_result,
    created_at, expires_at, consumed_at, created_node, options
)
SELECT
    ceremony_id, account_id, kind, purpose, window_id, authenticated, device_id, device_name,
    platform, sign_alg, sign_pk, session_id, exclude_credential, stepup_target, bound_challenge,
    webauthn_state, satisfied_at, satisfied_credential, satisfied_origin, attestation_result,
    created_at, expires_at, consumed_at, created_node, options
FROM ceremonies;

DROP TABLE ceremonies;
ALTER TABLE ceremonies_new RENAME TO ceremonies;

CREATE INDEX ceremonies_expires ON ceremonies (expires_at);
CREATE INDEX ceremonies_window ON ceremonies (window_id);
CREATE INDEX ceremonies_device ON ceremonies (device_id);
