//! `AuthKey` and `RecoveryAuthKey` checks (crypto §2.4, §7.1; api.md §1.8) with
//! `pvault_core::kdf::server`, the rate limits around them and the unknown-account timing equaliser
//! (CR-20: an unknown or decoy account runs a dummy Argon2id at the server parameters).
//!
//! Argon2id runs on the blocking pool, outside any DB transaction, at most
//! [`crate::state::KDF_CONCURRENCY`] at once and at most **one per node** ([`NodeKdfLocks`]), so one
//! node can't hold every permit while the owner's sign-in from another node waits. Keys are moved into
//! the blocking task as zeroizing copies and dropped there.
//!
//! **Atomic limit** (review 2026-11-13, finding 2): the block check and the attempt's count happen in
//! one write transaction **before** the Argon2id ([`ratelimit::check_and_reserve`]); a success then
//! resets (`AuthKey`) or takes back (`RecoveryAuthKey`) that reservation. Concurrent wrong keys from
//! one node therefore get at most the free allowance of Argon2id runs; the rest are `429` before any
//! work. The timing equaliser is unchanged: an unknown account reserves and runs the dummy Argon2id
//! exactly like a known one.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, Weak};

use pvault_core::encoding::{AccountId, DeviceId};
use pvault_core::kdf::server::{
    AuthHashError, dummy_verify, verify_auth_hash, verify_recovery_auth_hash,
};
use pvault_core::kdf::{AuthKey, RecoveryAuthKey};

use crate::db::accounts;
use crate::error::{ApiError, ApiResult};
use crate::gate::NodeIdentity;
use crate::http::ratelimit::{self, FailureKind, alert_due, keys};
use crate::routes::misc::push::{Alert, enqueue_alert, enqueue_alert_note};
use crate::state::AppState;

/// Account-wide `AuthKey` failures that trigger a Pushover alert (api.md §1.8: 10 / 24 h, then again
/// at 50, 100, 200, …; [`alert_due`]).
pub const ALERT_AUTH_KEY_FAILURES: i64 = 10;
/// Device-signed `AuthKey` failures that trigger a Pushover alert (the 5th, then 25th, 50th, …).
pub const ALERT_AUTH_KEY_DEVICE_FAILURES: i64 = 5;
const DAY_MS: i64 = 24 * 3600 * 1000;

/// Per-node async locks around Argon2id: one node has at most one hash in flight (review 2026-11-13,
/// finding 2). Entries are dropped when nobody holds or waits for them.
// One per process (like the server's single `AppState`); tests that share node ids only serialise.
#[derive(Debug, Default)]
pub struct NodeKdfLocks {
    locks: Mutex<HashMap<String, Weak<tokio::sync::Mutex<()>>>>,
}

impl NodeKdfLocks {
    /// Waits for `node`'s lock.
    pub async fn lock(&self, node: &str) -> tokio::sync::OwnedMutexGuard<()> {
        let m = {
            let mut map = self.locks.lock().unwrap_or_else(|e| e.into_inner());
            map.retain(|_, w| w.strong_count() > 0);
            match map.get(node).and_then(Weak::upgrade) {
                Some(m) => m,
                None => {
                    let m = Arc::new(tokio::sync::Mutex::new(()));
                    map.insert(node.to_owned(), Arc::downgrade(&m));
                    m
                }
            }
        };
        m.lock_owned().await
    }
}

static NODE_KDF_LOCKS: LazyLock<NodeKdfLocks> = LazyLock::new(NodeKdfLocks::default);

/// What an `AuthKey` check is about.
#[derive(Debug)]
pub struct AuthKeyCheck<'a> {
    /// The account the key claims (unknown accounts are equalised).
    pub account_id: AccountId,
    /// The caller's node (blocks are per `(account, node)`).
    pub node: &'a NodeIdentity,
    /// The key from the body.
    pub auth_key: &'a AuthKey,
    /// The enrolled device whose valid device-op/device-login signature accompanies this request,
    /// if any (MP change, key/kit/policy ops): those failures also count toward the per-device cap.
    pub signed_by_device: Option<DeviceId>,
}

enum Outcome {
    Match,
    Mismatch,
}

async fn run_kdf<F>(state: &AppState, node: &str, f: F) -> ApiResult<Outcome>
where
    F: FnOnce() -> Result<(), AuthHashError> + Send + 'static,
{
    let _node = NODE_KDF_LOCKS.lock(node).await;
    let _permit = state
        .kdf_permits
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| ApiError::unavailable())?;
    let r = tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| ApiError::internal())?;
    match r {
        Ok(()) => Ok(Outcome::Match),
        Err(AuthHashError::Mismatch) => Ok(Outcome::Mismatch),
        Err(AuthHashError::Malformed) => {
            tracing::error!("stored auth hash is malformed");
            Err(ApiError::internal())
        }
        Err(AuthHashError::OutOfMemory) => Err(ApiError::unavailable()),
        Err(AuthHashError::Rng(_)) => Err(ApiError::internal()),
    }
}

/// Verifies an `AuthKey` against the account's `AuthHash`.
///
/// Order: one write transaction checks the blocks (`429`, per `(account, node)` and, if
/// device-signed, per device) and **reserves** the attempt on the `(account, node)` counter → Argon2id
/// (dummy for an unknown account; one in flight per node) → on success reset the `(account, node)`
/// counter (which also drops the reservation); on failure the reservation stays counted, the
/// account-wide alert count goes up (Pushover at 10, 50, 100, … in 24 h), the device cap counts if
/// device-signed (block the device 24 h at the 20th, Pushover at 5, 25, 50, …), and the answer is
/// `401 invalid_credentials` (the same for an unknown account). Callers write their own audit row
/// (`login_failed`, …).
pub async fn verify_auth_key(state: &AppState, check: AuthKeyCheck<'_>) -> ApiResult<()> {
    let account = check.account_id;
    let node_key = keys::auth_key(&account, &check.node.node_stable_id);
    let device = check.signed_by_device;
    let now = state.now();
    let nk = node_key.clone();
    let stored = state
        .db
        .write(move |c| {
            if let Some(d) = device {
                ratelimit::check_blocked(c, &keys::auth_key_device(&d), now)?;
            }
            ratelimit::check_and_reserve(c, FailureKind::AuthKey, &nk, now)?;
            accounts::auth_hash(c, &account)
        })
        .await?;
    let key = check.auth_key.clone_secret();
    let outcome = run_kdf(state, &check.node.node_stable_id, move || match stored {
        Some(h) => verify_auth_hash(&key, &h),
        None => {
            dummy_verify(key.expose_secret())?;
            Err(AuthHashError::Mismatch)
        }
    })
    .await?;
    let now = state.now();
    match outcome {
        Outcome::Match => {
            state
                .db
                .write(move |c| ratelimit::reset(c, &node_key))
                .await
        }
        Outcome::Mismatch => {
            let node_name = check.node.node_name.clone();
            state
                .db
                .write(move |c| {
                    let n = ratelimit::bump_alert(c, &keys::alert_auth_key(&account), DAY_MS, now)?;
                    if alert_due(n, ALERT_AUTH_KEY_FAILURES) {
                        enqueue_alert_note(
                            c,
                            now,
                            Alert::LoginFailures,
                            None,
                            Some(&node_name),
                            Some(&format!("Count: {n} in 24 hours.")),
                        )?;
                    }
                    if let Some(d) = device {
                        ratelimit::record_failure(
                            c,
                            FailureKind::AuthKeyDevice,
                            &keys::auth_key_device(&d),
                            now,
                        )?;
                        let n = ratelimit::bump_alert(
                            c,
                            &keys::alert_auth_key_device(&account),
                            DAY_MS,
                            now,
                        )?;
                        if alert_due(n, ALERT_AUTH_KEY_DEVICE_FAILURES) {
                            let name = crate::db::devices::get(c, &d)?.map(|r| r.name);
                            enqueue_alert_note(
                                c,
                                now,
                                Alert::DeviceAuthKeyFailures,
                                name.as_deref(),
                                Some(&node_name),
                                Some(&format!("Count: {n} in 24 hours.")),
                            )?;
                        }
                    }
                    Ok(())
                })
                .await?;
            Err(ApiError::invalid_credentials())
        }
    }
}

/// Verifies a `RecoveryAuthKey` (api.md §4.12): one write transaction checks the node's block (`429`)
/// and reserves the attempt → Argon2id (dummy for an unknown account; one in flight per node) →
/// failure: the reservation stays counted (3 / 24 h, then the node is blocked 24 h; never
/// account-wide), high-priority Pushover at **every** failure, `401 invalid_credentials`; success: the
/// reservation is taken back and nothing else is reset (a correct kit is not rate-limited, and it
/// doesn't forgive the node's earlier wrong kits).
pub async fn verify_recovery_auth_key(
    state: &AppState,
    account_id: AccountId,
    node: &NodeIdentity,
    recovery_auth_key: &RecoveryAuthKey,
) -> ApiResult<()> {
    let node_key = keys::recovery(&node.node_stable_id);
    let now = state.now();
    let nk = node_key.clone();
    let stored = state
        .db
        .write(move |c| {
            ratelimit::check_and_reserve(c, FailureKind::Recovery, &nk, now)?;
            accounts::recovery_auth_hash(c, &account_id)
        })
        .await?;
    let key = recovery_auth_key.clone_secret();
    let outcome = run_kdf(state, &node.node_stable_id, move || match stored {
        Some(h) => verify_recovery_auth_hash(&key, &h),
        None => {
            dummy_verify(key.expose_secret())?;
            Err(AuthHashError::Mismatch)
        }
    })
    .await?;
    match outcome {
        Outcome::Match => {
            state
                .db
                .write(move |c| ratelimit::unreserve(c, FailureKind::Recovery, &node_key))
                .await
        }
        Outcome::Mismatch => {
            let now = state.now();
            let node_name = node.node_name.clone();
            state
                .db
                .write(move |c| {
                    enqueue_alert(c, now, Alert::RecoveryFailed, None, Some(&node_name))?;
                    Ok(())
                })
                .await?;
            Err(ApiError::invalid_credentials())
        }
    }
}
