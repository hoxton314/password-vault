//! `accounts` and `account_epoch_keys` (data-model §5.2).

use pvault_core::encoding::AccountId;
use rusqlite::{Connection, OptionalExtension, Row, params};

use super::{get_array, get_id};
use crate::error::{ApiError, ApiResult};

/// `accounts.state`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountState {
    /// Normal.
    Active,
    /// After a finished recovery until ≥ 2 security keys are registered (api.md §4.7).
    NeedsSecurityKeys,
}

impl AccountState {
    /// The stored / API string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::NeedsSecurityKeys => "needs_security_keys",
        }
    }

    /// Parses the stored string.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "active" => Some(Self::Active),
            "needs_security_keys" => Some(Self::NeedsSecurityKeys),
            _ => None,
        }
    }
}

/// Default `mp_max_age_s` (D22: 14 days).
pub const DEFAULT_MP_MAX_AGE_S: i64 = 14 * 24 * 3600;
/// Range of `mp_max_age_s` (api.md §4.15: 1 h – 30 d).
pub const MP_MAX_AGE_RANGE_S: std::ops::RangeInclusive<i64> = 3600..=30 * 24 * 3600;

/// One `accounts` row. `Debug` leaves out the hashes and bundles.
#[derive(Clone)]
pub struct AccountRow {
    /// `account_id`.
    pub account_id: AccountId,
    /// Lower-case NFC username.
    pub username: String,
    /// Created, ms.
    pub created_at: i64,
    /// Canonical `KdfParams` (29 B).
    pub kdf_params: [u8; 29],
    /// PHC `AuthHash`.
    pub auth_hash: String,
    /// PHC `RecoveryAuthHash`.
    pub recovery_auth_hash: String,
    /// `recovery_gen`.
    pub recovery_gen: i64,
    /// `user_key_epoch`.
    pub user_key_epoch: i64,
    /// X-Wing public key (1216 B).
    pub user_kem_pk: Vec<u8>,
    /// Ed25519 public key of the current epoch.
    pub user_ed25519_pk: [u8; 32],
    /// `bundle_kek` (105 B), as uploaded.
    pub bundle_kek: Vec<u8>,
    /// `bundle_recovery` (105 B).
    pub bundle_recovery: Vec<u8>,
    /// State.
    pub state: AccountState,
    /// D22 "MP again after N days", seconds.
    pub mp_max_age_s: i64,
    /// Last MP change, ms.
    pub mp_changed_at: i64,
    /// Last kit generation, ms.
    pub kit_generated_at: i64,
}

impl std::fmt::Debug for AccountRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountRow")
            .field("account_id", &self.account_id)
            .field("username", &self.username)
            .field("state", &self.state)
            .field("user_key_epoch", &self.user_key_epoch)
            .field("recovery_gen", &self.recovery_gen)
            .finish_non_exhaustive()
    }
}

const COLS: &str = "account_id, username, created_at, kdf_params, auth_hash, recovery_auth_hash, \
     recovery_gen, user_key_epoch, user_kem_pk, user_ed25519_pk, bundle_kek, bundle_recovery, state, \
     mp_max_age_s, mp_changed_at, kit_generated_at";

fn from_row(r: &Row<'_>) -> rusqlite::Result<AccountRow> {
    let state: String = r.get("state")?;
    Ok(AccountRow {
        account_id: get_id(r, "account_id")?,
        username: r.get("username")?,
        created_at: r.get("created_at")?,
        kdf_params: get_array(r, "kdf_params")?,
        auth_hash: r.get("auth_hash")?,
        recovery_auth_hash: r.get("recovery_auth_hash")?,
        recovery_gen: r.get("recovery_gen")?,
        user_key_epoch: r.get("user_key_epoch")?,
        user_kem_pk: r.get("user_kem_pk")?,
        user_ed25519_pk: get_array(r, "user_ed25519_pk")?,
        bundle_kek: r.get("bundle_kek")?,
        bundle_recovery: r.get("bundle_recovery")?,
        state: AccountState::parse(&state).ok_or_else(|| {
            rusqlite::Error::FromSqlConversionFailure(
                0,
                rusqlite::types::Type::Text,
                "accounts.state".into(),
            )
        })?,
        mp_max_age_s: r.get("mp_max_age_s")?,
        mp_changed_at: r.get("mp_changed_at")?,
        kit_generated_at: r.get("kit_generated_at")?,
    })
}

/// The account with this id.
pub fn get(conn: &Connection, account_id: &AccountId) -> ApiResult<Option<AccountRow>> {
    Ok(conn
        .query_row(
            &format!("SELECT {COLS} FROM accounts WHERE account_id = ?1"),
            [&account_id.as_bytes()[..]],
            from_row,
        )
        .optional()?)
}

/// The account with this (already normalised) username.
pub fn get_by_username(conn: &Connection, username: &str) -> ApiResult<Option<AccountRow>> {
    Ok(conn
        .query_row(
            &format!("SELECT {COLS} FROM accounts WHERE username = ?1"),
            [username],
            from_row,
        )
        .optional()?)
}

/// Just the `AuthHash` (for the `AuthKey` check), if the account exists.
pub fn auth_hash(conn: &Connection, account_id: &AccountId) -> ApiResult<Option<String>> {
    Ok(conn
        .query_row(
            "SELECT auth_hash FROM accounts WHERE account_id = ?1",
            [&account_id.as_bytes()[..]],
            |r| r.get(0),
        )
        .optional()?)
}

/// Just the `RecoveryAuthHash`, if the account exists.
pub fn recovery_auth_hash(conn: &Connection, account_id: &AccountId) -> ApiResult<Option<String>> {
    Ok(conn
        .query_row(
            "SELECT recovery_auth_hash FROM accounts WHERE account_id = ?1",
            [&account_id.as_bytes()[..]],
            |r| r.get(0),
        )
        .optional()?)
}

/// Inserts a new account row.
pub fn insert(conn: &Connection, a: &AccountRow) -> ApiResult<()> {
    if !MP_MAX_AGE_RANGE_S.contains(&a.mp_max_age_s) {
        return Err(ApiError::bad_request());
    }
    conn.execute(
        &format!("INSERT INTO accounts ({COLS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)"),
        params![
            &a.account_id.as_bytes()[..],
            a.username,
            a.created_at,
            &a.kdf_params[..],
            a.auth_hash,
            a.recovery_auth_hash,
            a.recovery_gen,
            a.user_key_epoch,
            a.user_kem_pk,
            &a.user_ed25519_pk[..],
            a.bundle_kek,
            a.bundle_recovery,
            a.state.as_str(),
            a.mp_max_age_s,
            a.mp_changed_at,
            a.kit_generated_at,
        ],
    )?;
    Ok(())
}

/// Sets `state`.
pub fn set_state(conn: &Connection, account_id: &AccountId, state: AccountState) -> ApiResult<()> {
    conn.execute(
        "UPDATE accounts SET state = ?2 WHERE account_id = ?1",
        params![&account_id.as_bytes()[..], state.as_str()],
    )?;
    Ok(())
}

/// The account's state, if it exists.
pub fn state(conn: &Connection, account_id: &AccountId) -> ApiResult<Option<AccountState>> {
    let s: Option<String> = conn
        .query_row(
            "SELECT state FROM accounts WHERE account_id = ?1",
            [&account_id.as_bytes()[..]],
            |r| r.get(0),
        )
        .optional()?;
    Ok(s.as_deref().and_then(AccountState::parse))
}

/// Records `user_ed25519_pk` for `user_key_epoch`, introduced by account manifest `created_seq`
/// (`account_epoch_keys`).
pub fn insert_epoch_key(
    conn: &Connection,
    account_id: &AccountId,
    user_key_epoch: i64,
    user_ed25519_pk: &[u8; 32],
    created_seq: i64,
) -> ApiResult<()> {
    conn.execute(
        "INSERT INTO account_epoch_keys (account_id, user_key_epoch, user_ed25519_pk, created_seq)
         VALUES (?1, ?2, ?3, ?4)",
        params![
            &account_id.as_bytes()[..],
            user_key_epoch,
            &user_ed25519_pk[..],
            created_seq
        ],
    )?;
    Ok(())
}

/// The Ed25519 public key of `user_key_epoch`.
pub fn epoch_key(
    conn: &Connection,
    account_id: &AccountId,
    user_key_epoch: i64,
) -> ApiResult<Option<[u8; 32]>> {
    Ok(conn
        .query_row(
            "SELECT user_ed25519_pk FROM account_epoch_keys WHERE account_id = ?1 AND user_key_epoch = ?2",
            params![&account_id.as_bytes()[..], user_key_epoch],
            |r| get_array(r, "user_ed25519_pk"),
        )
        .optional()?)
}

/// The account's install-policy view (`GET /v1/session`, install-policy §3.1, data-model §20.1).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct PolicyView {
    /// `keyed` / `keyless` (`accounts.mode`).
    pub mode: String,
    /// The MP re-entry interval in force: the account's own, capped by the server ceiling.
    pub mp_max_age_s: i64,
    /// The keyless delay (`null` while the account has keys).
    pub action_delay_s: Option<i64>,
    /// Fewer registered keys than `min_security_keys`.
    pub below_key_count: bool,
    /// A key doesn't meet a later-tightened `authenticators` (api.md §20.3).
    pub keys_below_authenticator_policy: bool,
}

/// [`PolicyView`] of an account under `min_keys` (`policy.accounts.min_security_keys`) and the MP-age
/// ceiling. `below_key_count` is computed from the live key count, so a changed `min_security_keys`
/// shows at once; [`refresh_below_key_count`] keeps the stored column in step for queries.
pub fn policy_view(
    conn: &Connection,
    account_id: &AccountId,
    min_keys: i64,
    mp_ceiling_s: i64,
) -> ApiResult<PolicyView> {
    let (mode, mp_max_age_s, action_delay_s, below_auth): (String, i64, Option<i64>, i64) = conn
        .query_row(
            "SELECT mode, mp_max_age_s, action_delay_s, keys_below_authenticator_policy
             FROM accounts WHERE account_id = ?1",
            [&account_id.as_bytes()[..]],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;
    let keys: i64 = conn.query_row(
        "SELECT COUNT(*) FROM webauthn_credentials WHERE account_id = ?1 AND active = 1",
        [&account_id.as_bytes()[..]],
        |r| r.get(0),
    )?;
    Ok(PolicyView {
        action_delay_s: if mode == "keyless" {
            action_delay_s
        } else {
            None
        },
        mode,
        mp_max_age_s: mp_max_age_s.min(mp_ceiling_s),
        below_key_count: keys < min_keys,
        keys_below_authenticator_policy: below_auth != 0,
    })
}

/// Sets `accounts.below_key_count` for every account under `min_keys` (at start, install-policy
/// §3.1: a raised `min_security_keys` marks existing accounts, never removes anything).
pub fn refresh_below_key_count(conn: &Connection, min_keys: i64) -> ApiResult<usize> {
    Ok(conn.execute(
        "UPDATE accounts SET below_key_count =
             ((SELECT COUNT(*) FROM webauthn_credentials w WHERE w.account_id = accounts.account_id AND w.active = 1) < ?1)
         WHERE below_key_count IS NOT
             ((SELECT COUNT(*) FROM webauthn_credentials w WHERE w.account_id = accounts.account_id AND w.active = 1) < ?1)",
        [min_keys],
    )?)
}
