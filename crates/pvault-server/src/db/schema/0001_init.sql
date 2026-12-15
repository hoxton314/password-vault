-- Migration 1: every table of data-model.md §5.2, indexes of §5.5. STRICT tables (§5.1).
-- Ids are BLOB(16), times INTEGER ms since epoch (server clock). Lengths are CHECKed because STRICT
-- tables have no sized BLOB type.
--
-- SPEC-DEVIATION (data-model §5.2): additions the spec doesn't list, all needed to implement the API
-- as specified:
--   * `signups`: state between `signup/begin` and `signup/finish` (api.md §3: finish carries only
--     `signup_id`, so begin's account_id/username/device must be kept somewhere).
--   * `ceremonies.bound_challenge`: a web `login` ceremony must be "satisfied for this device and
--     challenge" (api.md §4.3), so the challenge is stored on the ceremony.
--   * `sessions.device_id` has no foreign key: a `recovery` session's device only becomes a `devices`
--     row at `recover/finish` (api.md §4.12).
--   * `challenges.account_id/device_id` have no foreign keys: unknown accounts get a well-formed
--     challenge that can never verify (api.md §4.2).

CREATE TABLE server_meta (
    key   TEXT PRIMARY KEY,
    value BLOB NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE accounts (
    account_id         BLOB PRIMARY KEY CHECK (length(account_id) = 16),
    username           TEXT NOT NULL UNIQUE,
    created_at         INTEGER NOT NULL,
    kdf_params         BLOB NOT NULL CHECK (length(kdf_params) = 29),
    auth_hash          TEXT NOT NULL,
    recovery_auth_hash TEXT NOT NULL,
    recovery_gen       INTEGER NOT NULL CHECK (recovery_gen >= 1),
    user_key_epoch     INTEGER NOT NULL CHECK (user_key_epoch >= 1),
    user_kem_pk        BLOB NOT NULL CHECK (length(user_kem_pk) = 1216),
    user_ed25519_pk    BLOB NOT NULL CHECK (length(user_ed25519_pk) = 32),
    bundle_kek         BLOB NOT NULL CHECK (length(bundle_kek) = 105),
    bundle_recovery    BLOB NOT NULL CHECK (length(bundle_recovery) = 105),
    state              TEXT NOT NULL CHECK (state IN ('active', 'needs_security_keys')),
    mp_max_age_s       INTEGER NOT NULL DEFAULT 1209600 CHECK (mp_max_age_s BETWEEN 3600 AND 2592000),
    mp_changed_at      INTEGER NOT NULL,
    kit_generated_at   INTEGER NOT NULL
) STRICT;

CREATE TABLE webauthn_credentials (
    credential_id      BLOB PRIMARY KEY CHECK (length(credential_id) BETWEEN 1 AND 1023),
    account_id         BLOB NOT NULL REFERENCES accounts (account_id),
    credential         BLOB NOT NULL,
    aaguid             BLOB NOT NULL CHECK (length(aaguid) = 16),
    model              TEXT NOT NULL,
    attestation_serial BLOB,
    nickname           TEXT NOT NULL,
    created_at         INTEGER NOT NULL,
    last_used_at       INTEGER,
    created_origin     TEXT NOT NULL
) STRICT;
CREATE INDEX webauthn_credentials_account ON webauthn_credentials (account_id);
CREATE INDEX webauthn_credentials_serial ON webauthn_credentials (attestation_serial);

CREATE TABLE devices (
    device_id                BLOB PRIMARY KEY CHECK (length(device_id) = 16),
    account_id               BLOB NOT NULL REFERENCES accounts (account_id),
    name                     TEXT NOT NULL,
    platform                 TEXT NOT NULL CHECK (platform IN
                                 ('linux', 'cli', 'ios', 'android', 'macos', 'windows', 'extension', 'web')),
    sign_alg                 INTEGER NOT NULL CHECK (sign_alg IN (1, 2)),
    sign_pk                  BLOB NOT NULL CHECK (length(sign_pk) IN (32, 65)),
    quick_unlock             INTEGER NOT NULL DEFAULT 0 CHECK (quick_unlock IN (0, 1)),
    enrolled_at              INTEGER NOT NULL,
    enrolled_with_credential BLOB,
    enrolled_node            TEXT NOT NULL,
    last_seen_at             INTEGER,
    last_seen_node           TEXT,
    last_mp_login_at         INTEGER,
    boot_marker              BLOB CHECK (boot_marker IS NULL OR length(boot_marker) = 16),
    revoked_at               INTEGER,
    revoked_by               BLOB,
    revoke_reason            TEXT CHECK (revoke_reason IS NULL OR revoke_reason IN ('user', 'recovery', 'self')),
    enrolled_origin          TEXT NOT NULL
) STRICT;
CREATE INDEX devices_account ON devices (account_id);

CREATE TABLE ceremonies (
    ceremony_id          BLOB PRIMARY KEY CHECK (length(ceremony_id) = 16),
    account_id           BLOB REFERENCES accounts (account_id),
    kind                 TEXT NOT NULL CHECK (kind IN ('signup_register', 'enrol', 'login', 'stepup', 'key_add')),
    purpose              TEXT CHECK (purpose IS NULL OR purpose IN ('key_add', 'key_remove', 'kit_regen',
                             'rotate_keys', 'revoke', 'recover_cancel', 'policy', 'mp_change', 'restore',
                             'reanchor', 'export')),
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
    created_node         TEXT NOT NULL
) STRICT;
CREATE INDEX ceremonies_expires ON ceremonies (expires_at);
CREATE INDEX ceremonies_window ON ceremonies (window_id);

CREATE TABLE signups (
    signup_id    BLOB PRIMARY KEY CHECK (length(signup_id) = 16),
    account_id   BLOB NOT NULL CHECK (length(account_id) = 16),
    username     TEXT NOT NULL,
    device_id    BLOB NOT NULL CHECK (length(device_id) = 16),
    device_name  TEXT NOT NULL,
    platform     TEXT NOT NULL,
    sign_alg     INTEGER NOT NULL CHECK (sign_alg IN (1, 2)),
    sign_pk      BLOB NOT NULL,
    created_at   INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL,
    consumed_at  INTEGER,
    created_node TEXT NOT NULL
) STRICT;

CREATE TABLE challenges (
    challenge  BLOB PRIMARY KEY CHECK (length(challenge) = 32),
    account_id BLOB NOT NULL CHECK (length(account_id) = 16),
    device_id  BLOB NOT NULL CHECK (length(device_id) = 16),
    purpose    INTEGER NOT NULL CHECK (purpose BETWEEN 1 AND 7),
    expires_at INTEGER NOT NULL,
    used_at    INTEGER
) STRICT, WITHOUT ROWID;
CREATE INDEX challenges_expires ON challenges (expires_at);

CREATE TABLE sessions (
    session_id          BLOB PRIMARY KEY CHECK (length(session_id) = 16),
    token_hash          BLOB NOT NULL UNIQUE CHECK (length(token_hash) = 32),
    account_id          BLOB NOT NULL REFERENCES accounts (account_id),
    device_id           BLOB NOT NULL CHECK (length(device_id) = 16),
    kind                TEXT NOT NULL CHECK (kind IN ('mp', 'unlock', 'recovery', 'web')),
    node_stable_id      TEXT NOT NULL,
    created_at          INTEGER NOT NULL,
    last_used_at        INTEGER NOT NULL,
    token_expires_at    INTEGER NOT NULL,
    absolute_expires_at INTEGER NOT NULL,
    stepup_at           INTEGER,
    stepup_purpose      TEXT,
    stepup_credential   BLOB,
    stepup_target       BLOB,
    ended_at            INTEGER,
    end_reason          TEXT CHECK (end_reason IS NULL OR end_reason IN
                            ('lock', 'logout', 'revoked', 'mp_changed', 'recovery', 'expired'))
) STRICT;
CREATE INDEX sessions_account_device ON sessions (account_id, device_id);

CREATE TABLE vaults (
    vault_id        BLOB PRIMARY KEY CHECK (length(vault_id) = 16),
    created_by      BLOB NOT NULL REFERENCES accounts (account_id),
    created_at      INTEGER NOT NULL,
    deleted_at      INTEGER,
    vault_key_epoch INTEGER NOT NULL CHECK (vault_key_epoch >= 1),
    head_seq        INTEGER NOT NULL
) STRICT;

CREATE TABLE vault_grants (
    vault_id        BLOB NOT NULL REFERENCES vaults (vault_id),
    account_id      BLOB NOT NULL REFERENCES accounts (account_id),
    role            TEXT NOT NULL CHECK (role IN ('owner', 'write', 'read')),
    vault_key_epoch INTEGER NOT NULL,
    grant           BLOB NOT NULL CHECK (length(grant) = 1168),
    created_at      INTEGER NOT NULL,
    PRIMARY KEY (vault_id, account_id)
) STRICT, WITHOUT ROWID;

CREATE TABLE items (
    vault_id          BLOB NOT NULL REFERENCES vaults (vault_id),
    item_id           BLOB NOT NULL CHECK (length(item_id) = 16),
    item_type         INTEGER NOT NULL,
    revision          INTEGER NOT NULL CHECK (revision >= 1),
    vault_key_epoch   INTEGER NOT NULL,
    wrapped_item_key  BLOB CHECK (wrapped_item_key IS NULL OR length(wrapped_item_key) = 72),
    overview          BLOB,
    details           BLOB,
    record_hash       BLOB CHECK (record_hash IS NULL OR length(record_hash) = 32),
    changed_seq       INTEGER NOT NULL,
    created_at        INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL,
    updated_by_device BLOB NOT NULL,
    deleted_at        INTEGER,
    PRIMARY KEY (vault_id, item_id)
) STRICT;
CREATE INDEX items_vault_changed ON items (vault_id, changed_seq);

CREATE TABLE account_manifests (
    account_id       BLOB NOT NULL REFERENCES accounts (account_id),
    seq              INTEGER NOT NULL CHECK (seq >= 1),
    kind             INTEGER NOT NULL CHECK (kind IN (0, 1, 2)),
    user_key_epoch   INTEGER NOT NULL,
    manifest         BLOB NOT NULL,
    hash             BLOB NOT NULL CHECK (length(hash) = 32),
    writer_device_id BLOB NOT NULL,
    created_at       INTEGER NOT NULL,
    PRIMARY KEY (account_id, seq)
) STRICT;

CREATE TABLE vault_manifests (
    vault_id         BLOB NOT NULL REFERENCES vaults (vault_id),
    seq              INTEGER NOT NULL CHECK (seq >= 1),
    signer_epoch     INTEGER NOT NULL,
    manifest         BLOB NOT NULL,
    hash             BLOB NOT NULL CHECK (length(hash) = 32),
    writer_device_id BLOB NOT NULL,
    created_at       INTEGER NOT NULL,
    PRIMARY KEY (vault_id, seq)
) STRICT;

CREATE TABLE account_epoch_keys (
    account_id      BLOB NOT NULL REFERENCES accounts (account_id),
    user_key_epoch  INTEGER NOT NULL CHECK (user_key_epoch >= 1),
    user_ed25519_pk BLOB NOT NULL CHECK (length(user_ed25519_pk) = 32),
    created_seq     INTEGER NOT NULL,
    PRIMARY KEY (account_id, user_key_epoch)
) STRICT, WITHOUT ROWID;

CREATE TABLE attachments (
    attachment_id BLOB PRIMARY KEY CHECK (length(attachment_id) = 16),
    vault_id      BLOB NOT NULL REFERENCES vaults (vault_id),
    item_id       BLOB NOT NULL CHECK (length(item_id) = 16),
    size          INTEGER NOT NULL CHECK (size >= 0),
    blob_hash     BLOB CHECK (blob_hash IS NULL OR length(blob_hash) = 32),
    state         TEXT NOT NULL CHECK (state IN ('uploading', 'complete', 'linked', 'orphan')),
    received      INTEGER NOT NULL DEFAULT 0,
    created_at    INTEGER NOT NULL,
    completed_at  INTEGER,
    linked_at     INTEGER,
    orphaned_at   INTEGER
) STRICT;
CREATE INDEX attachments_vault_item ON attachments (vault_id, item_id);
CREATE INDEX attachments_state_completed ON attachments (state, completed_at);

CREATE TABLE audit_log (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    ts              INTEGER NOT NULL,
    account_id      BLOB,
    device_id       BLOB,
    session_id      BLOB,
    event           TEXT NOT NULL,
    outcome         TEXT NOT NULL CHECK (outcome IN ('ok', 'fail', 'denied')),
    node_stable_id  TEXT,
    node_name       TEXT,
    webauthn_origin TEXT,
    credential_id   BLOB,
    detail          TEXT NOT NULL DEFAULT '{}',
    prev_hash       BLOB NOT NULL CHECK (length(prev_hash) = 32)
) STRICT;
CREATE INDEX audit_log_account_ts ON audit_log (account_id, ts);

CREATE TABLE account_events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id BLOB NOT NULL REFERENCES accounts (account_id),
    ts         INTEGER NOT NULL,
    kind       TEXT NOT NULL,
    detail     TEXT NOT NULL DEFAULT '{}'
) STRICT;
CREATE INDEX account_events_account_id ON account_events (account_id, id);

CREATE TABLE recoveries (
    recovery_id       BLOB PRIMARY KEY CHECK (length(recovery_id) = 16),
    account_id        BLOB NOT NULL REFERENCES accounts (account_id),
    state             TEXT NOT NULL CHECK (state IN
                          ('pending', 'claimed', 'finished', 'cancelled', 'superseded', 'expired')),
    started_at        INTEGER NOT NULL,
    not_before        INTEGER NOT NULL,
    claim_until       INTEGER NOT NULL,
    recovery_gen      INTEGER NOT NULL,
    device_id         BLOB NOT NULL CHECK (length(device_id) = 16),
    device_name       TEXT NOT NULL,
    platform          TEXT NOT NULL,
    sign_alg          INTEGER NOT NULL CHECK (sign_alg IN (1, 2)),
    sign_pk           BLOB NOT NULL,
    started_node      TEXT NOT NULL,
    started_node_name TEXT NOT NULL,
    claimed_at        INTEGER,
    finished_at       INTEGER,
    ended_at          INTEGER,
    ended_by_device   BLOB,
    end_reason        TEXT CHECK (end_reason IS NULL OR end_reason IN ('cancelled', 'superseded', 'expired'))
) STRICT;
CREATE INDEX recoveries_account_state ON recoveries (account_id, state);
CREATE UNIQUE INDEX recoveries_one_open ON recoveries (account_id) WHERE state IN ('pending', 'claimed');

CREATE TABLE hibp_cache (
    prefix     TEXT PRIMARY KEY CHECK (length(prefix) = 5),
    body       BLOB NOT NULL,
    fetched_at INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE rate_limits (
    key           TEXT PRIMARY KEY,
    failures      INTEGER NOT NULL,
    window_start  INTEGER NOT NULL,
    blocked_until INTEGER NOT NULL DEFAULT 0
) STRICT, WITHOUT ROWID;

CREATE TABLE idempotency (
    key          TEXT NOT NULL,
    account_id   BLOB NOT NULL CHECK (length(account_id) = 16),
    request_hash BLOB NOT NULL CHECK (length(request_hash) = 32),
    status       INTEGER NOT NULL,
    response     BLOB NOT NULL,
    created_at   INTEGER NOT NULL,
    PRIMARY KEY (key, account_id)
) STRICT, WITHOUT ROWID;

CREATE TABLE push_outbox (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at INTEGER NOT NULL,
    priority   INTEGER NOT NULL CHECK (priority BETWEEN -2 AND 2),
    title      TEXT NOT NULL,
    message    TEXT NOT NULL,
    sent_at    INTEGER,
    attempts   INTEGER NOT NULL DEFAULT 0
) STRICT;

CREATE TABLE device_vault_hwm (
    device_id BLOB NOT NULL CHECK (length(device_id) = 16),
    vault_id  BLOB NOT NULL CHECK (length(vault_id) = 16),
    after_seq INTEGER NOT NULL,
    seen_at   INTEGER NOT NULL,
    PRIMARY KEY (device_id, vault_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX device_vault_hwm_vault ON device_vault_hwm (vault_id, after_seq);
