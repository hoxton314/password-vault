-- IP-2c: keyless mode and platform attestation (crypto §26, api.md §19, data-model §20.1–§20.4).

-- data-model §20.1: approval key, peer, platform attestation per device. `enrolled_at` (existing)
-- is the seniority key of crypto §26.3.2.
ALTER TABLE devices ADD COLUMN approval_alg INTEGER CHECK (approval_alg IS NULL OR approval_alg = 2);
ALTER TABLE devices ADD COLUMN approval_pk BLOB CHECK (approval_pk IS NULL OR length(approval_pk) = 65);
ALTER TABLE devices ADD COLUMN peer_last TEXT;
ALTER TABLE devices ADD COLUMN attested INTEGER NOT NULL DEFAULT 0 CHECK (attested IN (0, 1));
ALTER TABLE devices ADD COLUMN attestation_format TEXT CHECK (attestation_format IS NULL OR
    attestation_format IN ('tpm', 'android-key', 'apple-appattest'));
ALTER TABLE devices ADD COLUMN attested_at INTEGER;
ALTER TABLE devices ADD COLUMN attestation_digest BLOB CHECK (attestation_digest IS NULL OR length(attestation_digest) = 32);
ALTER TABLE devices ADD COLUMN attestation_revocation TEXT CHECK (attestation_revocation IS NULL OR
    attestation_revocation IN ('checked', 'unchecked'));
ALTER TABLE devices ADD COLUMN ek_allowlisted INTEGER NOT NULL DEFAULT 0 CHECK (ek_allowlisted IN (0, 1));
ALTER TABLE devices ADD COLUMN app_attest_key_id BLOB;
ALTER TABLE devices ADD COLUMN app_attest_pk BLOB;
ALTER TABLE devices ADD COLUMN app_attest_counter INTEGER;

-- data-model §20.2: delayed actions.
CREATE TABLE delayed_actions (
    action_id          BLOB PRIMARY KEY CHECK (length(action_id) = 16),
    account_id         BLOB NOT NULL REFERENCES accounts (account_id),
    kind               TEXT NOT NULL CHECK (kind IN ('mp_change', 'kit_regen', 'rotate_keys', 'restore',
                           'reanchor', 'revoke', 'key_add', 'device_key', 'approval_key', 'delay_lower',
                           'policy')),
    target             BLOB,
    params             BLOB,
    state              TEXT NOT NULL CHECK (state IN ('pending', 'ready', 'applied', 'finished',
                           'cancelled', 'superseded', 'expired')),
    started_at         INTEGER NOT NULL,
    not_before         INTEGER NOT NULL,
    claim_until        INTEGER,
    started_by_device  BLOB NOT NULL CHECK (length(started_by_device) = 16),
    started_by_session BLOB NOT NULL CHECK (length(started_by_session) = 16),
    started_peer       TEXT NOT NULL,
    reminder_sent_at   INTEGER,
    ended_at           INTEGER,
    ended_by_device    BLOB,
    end_reason         TEXT
) STRICT;
CREATE INDEX delayed_actions_account ON delayed_actions (account_id, state);
CREATE INDEX delayed_actions_due ON delayed_actions (state, not_before);
-- One open action per (account, kind, target); NULL targets compare equal through COALESCE.
CREATE UNIQUE INDEX delayed_actions_one_open ON delayed_actions (account_id, kind, COALESCE(target, x''))
    WHERE state IN ('pending', 'ready');

-- data-model §20.3: device approvals.
CREATE TABLE approvals (
    approval_id       BLOB PRIMARY KEY CHECK (length(approval_id) = 16),
    account_id        BLOB NOT NULL REFERENCES accounts (account_id),
    kind              TEXT NOT NULL CHECK (kind IN ('enrol', 'web_login')),
    device_id         BLOB NOT NULL CHECK (length(device_id) = 16),
    sign_alg          INTEGER NOT NULL CHECK (sign_alg IN (1, 2)),
    sign_pk           BLOB NOT NULL,
    device_name       TEXT NOT NULL,
    platform          TEXT NOT NULL,
    challenge         BLOB NOT NULL CHECK (length(challenge) = 32),
    code_hash         BLOB NOT NULL CHECK (length(code_hash) = 32),
    wrong_codes       INTEGER NOT NULL DEFAULT 0,
    state             TEXT NOT NULL CHECK (state IN ('waiting', 'approved', 'denied', 'expired', 'used')),
    created_at        INTEGER NOT NULL,
    expires_at        INTEGER NOT NULL,
    created_peer      TEXT NOT NULL,
    created_peer_name TEXT NOT NULL,
    decided_by_device BLOB,
    decided_at        INTEGER
) STRICT;
CREATE INDEX approvals_account ON approvals (account_id, state);

-- data-model §20.3: a challenge reserved for an approval (until the approval's expiry).
ALTER TABLE challenges ADD COLUMN approval_id BLOB CHECK (approval_id IS NULL OR length(approval_id) = 16);

-- data-model §20.4: whether a recovery can be cancelled, fixed at `recover/start` (D83 Q1).
ALTER TABLE recoveries ADD COLUMN cancellable INTEGER NOT NULL DEFAULT 1 CHECK (cancellable IN (0, 1));

-- data-model §20.4: TPM credential activation sessions (api row 68).
CREATE TABLE attestation_sessions (
    attestation_id     BLOB PRIMARY KEY CHECK (length(attestation_id) = 16),
    account_id         BLOB NOT NULL CHECK (length(account_id) = 16),
    device_id          BLOB NOT NULL CHECK (length(device_id) = 16),
    context_challenge  BLOB NOT NULL CHECK (length(context_challenge) = 32),
    ak_public          BLOB NOT NULL,
    ek_public          BLOB NOT NULL,
    ek_cert            BLOB NOT NULL,
    secret_hash        BLOB NOT NULL CHECK (length(secret_hash) = 32),
    attestation_challenge BLOB NOT NULL CHECK (length(attestation_challenge) = 32),
    expires_at         INTEGER NOT NULL,
    used_at            INTEGER
) STRICT;
CREATE INDEX attestation_sessions_expires ON attestation_sessions (expires_at);

-- crypto §26.11: the last Android attestation status list (singleton).
CREATE TABLE android_status_cache (
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    body        BLOB NOT NULL,
    fetched_at  INTEGER NOT NULL,
    max_age_s   INTEGER NOT NULL,
    warned_at   INTEGER
) STRICT;

-- data-model §20.4: the step-up purpose `approval_key` (row 66), a table rebuild as migration 8.
CREATE TABLE ceremonies_new (
    ceremony_id          BLOB PRIMARY KEY CHECK (length(ceremony_id) = 16),
    account_id           BLOB REFERENCES accounts (account_id),
    kind                 TEXT NOT NULL CHECK (kind IN ('signup_register', 'enrol', 'login', 'stepup', 'key_add')),
    purpose              TEXT CHECK (purpose IS NULL OR purpose IN ('key_add', 'key_remove', 'kit_regen',
                             'rotate_keys', 'revoke', 'recover_cancel', 'policy', 'mp_change', 'restore',
                             'reanchor', 'export', 'device_key', 'approval_key')),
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
