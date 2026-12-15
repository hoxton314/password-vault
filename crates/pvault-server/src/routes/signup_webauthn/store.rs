//! This feature's queries: `webauthn_credentials`, `signups`, `ceremonies.options` (migration 0002)
//! (the first vault's rows are written by `routes::sync::vault_write`). Shared tables with typed access in
//! [`crate::db`] (accounts, devices, sessions, ceremonies, manifests, …) go through that module.

use pvault_core::encoding::{AccountId, DeviceId};
use rusqlite::{Connection, OptionalExtension, Row, params};

use crate::db::{get_array, get_id};
use crate::error::ApiResult;

// --- webauthn_credentials -------------------------------------------------------------------------

/// One `webauthn_credentials` row (data-model §5.2 + `sign_count`, migration 0002).
#[derive(Debug, Clone)]
pub struct CredentialRow {
    /// Credential id.
    pub credential_id: Vec<u8>,
    /// Owning account.
    pub account_id: AccountId,
    /// `webauthn-rs` `AttestedPasskey` as JSON (opaque, crate-versioned).
    pub credential: Vec<u8>,
    /// Attested AAGUID.
    pub aaguid: [u8; 16],
    /// Model name from the allowlist.
    pub model: String,
    /// User label.
    pub nickname: String,
    /// Created, ms.
    pub created_at: i64,
    /// Last successful assertion, ms.
    pub last_used_at: Option<i64>,
    /// `clientDataJSON.origin` of the registration.
    pub created_origin: String,
    /// The server's copy of the sign counter.
    pub sign_count: i64,
}

const CRED_COLS: &str = "credential_id, account_id, credential, aaguid, model, nickname, created_at, \
     last_used_at, created_origin, sign_count";

fn cred_from_row(r: &Row<'_>) -> rusqlite::Result<CredentialRow> {
    Ok(CredentialRow {
        credential_id: r.get("credential_id")?,
        account_id: get_id(r, "account_id")?,
        credential: r.get("credential")?,
        aaguid: get_array(r, "aaguid")?,
        model: r.get("model")?,
        nickname: r.get("nickname")?,
        created_at: r.get("created_at")?,
        last_used_at: r.get("last_used_at")?,
        created_origin: r.get("created_origin")?,
        sign_count: r.get("sign_count")?,
    })
}

/// Inserts a credential (`attestation_serial` stays NULL: batch serials identify nothing, spike §5.1).
pub fn insert_credential(conn: &Connection, c: &CredentialRow) -> ApiResult<()> {
    conn.execute(
        &format!(
            "INSERT INTO webauthn_credentials ({CRED_COLS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)"
        ),
        params![
            c.credential_id,
            &c.account_id.as_bytes()[..],
            c.credential,
            &c.aaguid[..],
            c.model,
            c.nickname,
            c.created_at,
            c.last_used_at,
            c.created_origin,
            c.sign_count,
        ],
    )?;
    Ok(())
}

/// `mds_flag` of a credential (api.md §20.3).
pub fn credential_mds_flag(conn: &Connection, credential_id: &[u8]) -> ApiResult<Option<String>> {
    Ok(conn
        .query_row(
            "SELECT mds_flag FROM webauthn_credentials WHERE credential_id = ?1",
            [credential_id],
            |r| r.get::<_, Option<String>>(0),
        )
        .optional()?
        .flatten())
}

/// Records the MDS facts of a credential registered with metadata (data-model §20.4).
pub fn set_mds_fields(
    conn: &Connection,
    credential_id: &[u8],
    cert_level: Option<&str>,
    mds_no: Option<u64>,
) -> ApiResult<()> {
    conn.execute(
        "UPDATE webauthn_credentials SET cert_level = ?2, mds_no = ?3 WHERE credential_id = ?1",
        params![
            credential_id,
            cert_level,
            mds_no.and_then(|n| i64::try_from(n).ok())
        ],
    )?;
    Ok(())
}

/// The MDS columns of a credential: `(cert_level, mds_no, mds_flag)` (api.md §20.4).
pub fn mds_fields(
    conn: &Connection,
    credential_id: &[u8],
) -> ApiResult<(Option<String>, Option<i64>, Option<String>)> {
    Ok(conn
        .query_row(
            "SELECT cert_level, mds_no, mds_flag FROM webauthn_credentials WHERE credential_id = ?1",
            [credential_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?
        .unwrap_or((None, None, None)))
}

/// The account's credentials, oldest first.
pub fn list_credentials(conn: &Connection, account: &AccountId) -> ApiResult<Vec<CredentialRow>> {
    let mut st = conn.prepare(&format!(
        "SELECT {CRED_COLS} FROM webauthn_credentials WHERE account_id = ?1 AND active = 1
         ORDER BY created_at, credential_id"
    ))?;
    let rows = st
        .query_map([&account.as_bytes()[..]], cred_from_row)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// One credential of the account (`None` if unknown or another account's).
pub fn get_credential(
    conn: &Connection,
    account: &AccountId,
    credential_id: &[u8],
) -> ApiResult<Option<CredentialRow>> {
    Ok(conn
        .query_row(
            &format!(
                "SELECT {CRED_COLS} FROM webauthn_credentials WHERE credential_id = ?1 AND account_id = ?2 AND active = 1"
            ),
            params![credential_id, &account.as_bytes()[..]],
            cred_from_row,
        )
        .optional()?)
}

/// Whether any account has this credential id.
pub fn credential_exists(conn: &Connection, credential_id: &[u8]) -> ApiResult<bool> {
    Ok(conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM webauthn_credentials WHERE credential_id = ?1)",
        [credential_id],
        |r| r.get(0),
    )?)
}

/// How many keys the account has.
pub fn count_credentials(conn: &Connection, account: &AccountId) -> ApiResult<i64> {
    Ok(conn.query_row(
        "SELECT COUNT(*) FROM webauthn_credentials WHERE account_id = ?1 AND active = 1",
        [&account.as_bytes()[..]],
        |r| r.get(0),
    )?)
}

/// Deletes one of the account's keys; returns whether it existed.
pub fn delete_credential(
    conn: &Connection,
    account: &AccountId,
    credential_id: &[u8],
) -> ApiResult<bool> {
    Ok(conn.execute(
        "DELETE FROM webauthn_credentials WHERE credential_id = ?1 AND account_id = ?2",
        params![credential_id, &account.as_bytes()[..]],
    )? == 1)
}

/// Renames one of the account's keys; returns whether it existed.
pub fn set_nickname(
    conn: &Connection,
    account: &AccountId,
    credential_id: &[u8],
    nickname: &str,
) -> ApiResult<bool> {
    Ok(conn.execute(
        "UPDATE webauthn_credentials SET nickname = ?3 WHERE credential_id = ?1 AND account_id = ?2",
        params![credential_id, &account.as_bytes()[..], nickname],
    )? == 1)
}

/// The sign-counter compare-and-set (research/webauthn-spike.md §7): store the updated credential,
/// `sign_count = new` and `last_used_at = now` only if the counter went up (or the authenticator
/// reports 0, which allows no check). Returns whether the row changed; `false` with `new > 0` on an
/// existing row = possible clone.
pub fn cas_sign_count(
    conn: &Connection,
    account: &AccountId,
    credential_id: &[u8],
    new_credential: &[u8],
    new_count: u32,
    now: i64,
) -> ApiResult<bool> {
    Ok(conn.execute(
        "UPDATE webauthn_credentials SET credential = ?3, sign_count = ?4, last_used_at = ?5
         WHERE credential_id = ?1 AND account_id = ?2 AND (?4 = 0 OR sign_count < ?4)",
        params![
            credential_id,
            &account.as_bytes()[..],
            new_credential,
            i64::from(new_count),
            now
        ],
    )? == 1)
}

// --- signups --------------------------------------------------------------------------------------

/// One `signups` row (schema 0001: state between `signup/begin` and `signup/finish`).
#[derive(Debug, Clone)]
pub struct SignupRow {
    /// `signup_id` (also the `window_id` of its registration ceremonies).
    pub signup_id: [u8; 16],
    /// The account to create.
    pub account_id: AccountId,
    /// Normalised username.
    pub username: String,
    /// First device.
    pub device_id: DeviceId,
    /// Its name.
    pub device_name: String,
    /// Its platform string.
    pub platform: String,
    /// Its `sign_alg` code.
    pub sign_alg: u8,
    /// Its `DeviceSignKP` public key.
    pub sign_pk: Vec<u8>,
    /// Created, ms.
    pub created_at: i64,
    /// Expires (= the `signup` challenge's TTL, 15 min).
    pub expires_at: i64,
    /// Consumed by `signup/finish`.
    pub consumed_at: Option<i64>,
    /// Node of `signup/begin`.
    pub created_node: String,
    /// A keyless sign-up (`keyless: true` at `signup/begin`, D100 F2): no ceremony, and `finish`
    /// accepts only the keyless form.
    pub keyless: bool,
}

const SIGNUP_COLS: &str = "signup_id, account_id, username, device_id, device_name, platform, \
     sign_alg, sign_pk, created_at, expires_at, consumed_at, created_node, keyless";

fn signup_from_row(r: &Row<'_>) -> rusqlite::Result<SignupRow> {
    Ok(SignupRow {
        signup_id: get_array(r, "signup_id")?,
        account_id: get_id(r, "account_id")?,
        username: r.get("username")?,
        device_id: get_id(r, "device_id")?,
        device_name: r.get("device_name")?,
        platform: r.get("platform")?,
        sign_alg: r.get("sign_alg")?,
        sign_pk: r.get("sign_pk")?,
        created_at: r.get("created_at")?,
        expires_at: r.get("expires_at")?,
        consumed_at: r.get("consumed_at")?,
        created_node: r.get("created_node")?,
        keyless: r.get("keyless")?,
    })
}

/// Inserts a sign-up.
pub fn insert_signup(conn: &Connection, s: &SignupRow) -> ApiResult<()> {
    conn.execute(
        &format!(
            "INSERT INTO signups ({SIGNUP_COLS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)"
        ),
        params![
            &s.signup_id[..],
            &s.account_id.as_bytes()[..],
            s.username,
            &s.device_id.as_bytes()[..],
            s.device_name,
            s.platform,
            s.sign_alg,
            s.sign_pk,
            s.created_at,
            s.expires_at,
            s.consumed_at,
            s.created_node,
            s.keyless,
        ],
    )?;
    Ok(())
}

/// Reads a sign-up.
pub fn get_signup(conn: &Connection, signup_id: &[u8; 16]) -> ApiResult<Option<SignupRow>> {
    Ok(conn
        .query_row(
            &format!("SELECT {SIGNUP_COLS} FROM signups WHERE signup_id = ?1"),
            [&signup_id[..]],
            signup_from_row,
        )
        .optional()?)
}

/// Marks a sign-up consumed; returns whether this call did.
pub fn consume_signup(conn: &Connection, signup_id: &[u8; 16], now: i64) -> ApiResult<bool> {
    Ok(conn.execute(
        "UPDATE signups SET consumed_at = ?2 WHERE signup_id = ?1 AND consumed_at IS NULL",
        params![&signup_id[..], now],
    )? == 1)
}

// --- ceremonies (this feature's column) -----------------------------------------------------------

/// Stores the options JSON sent at begin (`ceremonies.options`, migration 0002).
pub fn set_options(conn: &Connection, ceremony_id: &[u8; 16], options: &str) -> ApiResult<()> {
    conn.execute(
        "UPDATE ceremonies SET options = ?2 WHERE ceremony_id = ?1",
        params![&ceremony_id[..], options],
    )?;
    Ok(())
}

/// Sets state and options of a ceremony inserted without them (empty `webauthn_state`); returns
/// whether this call did.
pub fn init_state(
    conn: &Connection,
    ceremony_id: &[u8; 16],
    state: &[u8],
    options: &str,
) -> ApiResult<bool> {
    Ok(conn.execute(
        "UPDATE ceremonies SET webauthn_state = ?2, options = ?3
         WHERE ceremony_id = ?1 AND length(webauthn_state) = 0 AND satisfied_at IS NULL",
        params![&ceremony_id[..], state, options],
    )? == 1)
}

/// The options JSON of a ceremony.
pub fn get_options(conn: &Connection, ceremony_id: &[u8; 16]) -> ApiResult<Option<String>> {
    Ok(conn
        .query_row(
            "SELECT options FROM ceremonies WHERE ceremony_id = ?1",
            [&ceremony_id[..]],
            |r| r.get::<_, Option<String>>(0),
        )
        .optional()?
        .flatten())
}

/// Credential ids of satisfied, unconsumed `key_add` ceremonies of the account that haven't expired:
/// keys registered in this window but not committed yet (api.md §2 rule 1).
pub fn pending_key_add_credentials(
    conn: &Connection,
    account: &AccountId,
    now: i64,
) -> ApiResult<Vec<Vec<u8>>> {
    let mut st = conn.prepare(
        "SELECT satisfied_credential FROM ceremonies
         WHERE account_id = ?1 AND kind = 'key_add' AND satisfied_at IS NOT NULL
           AND consumed_at IS NULL AND expires_at > ?2 AND satisfied_credential IS NOT NULL",
    )?;
    let rows = st
        .query_map(params![&account.as_bytes()[..], now], |r| r.get(0))?
        .collect::<Result<Vec<Vec<u8>>, _>>()?;
    Ok(rows)
}

/// The verified registrations (`attestation_result`) of a sign-up window, in the order they were
/// made (the default nicknames "YubiKey 1", "YubiKey 2", … follow it).
pub fn window_registrations(conn: &Connection, window_id: &[u8; 16]) -> ApiResult<Vec<Vec<u8>>> {
    let mut st = conn.prepare(
        "SELECT attestation_result FROM ceremonies
         WHERE window_id = ?1 AND satisfied_at IS NOT NULL AND attestation_result IS NOT NULL
         ORDER BY satisfied_at, rowid",
    )?;
    let rows = st
        .query_map([&window_id[..]], |r| r.get(0))?
        .collect::<Result<Vec<Vec<u8>>, _>>()?;
    Ok(rows)
}

/// Marks every ceremony of a window consumed (sign-up finish).
pub fn consume_window(conn: &Connection, window_id: &[u8; 16], now: i64) -> ApiResult<()> {
    conn.execute(
        "UPDATE ceremonies SET consumed_at = ?2 WHERE window_id = ?1 AND consumed_at IS NULL",
        params![&window_id[..], now],
    )?;
    Ok(())
}

/// Marks a just-inserted credential inactive: a keyless `key_add` until the action applies (data-model
/// §20.4, crypto §26.6). Inactive credentials are invisible to every other query.
pub fn set_inactive(conn: &Connection, credential_id: &[u8]) -> ApiResult<()> {
    conn.execute(
        "UPDATE webauthn_credentials SET active = 0 WHERE credential_id = ?1",
        [credential_id],
    )?;
    Ok(())
}
