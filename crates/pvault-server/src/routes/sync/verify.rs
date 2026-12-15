//! Manifest checks on writes (api.md §5.3, §4.13–§4.15, §5.2a; crypto §5.1, §5.4, §5.5), done with
//! `pvault_core::manifest` only.
//!
//! The server verifies a write the way a device that has seen exactly the server's state would: it
//! builds a [`VerifierState`] from its own head (HWM = stored head, current epoch, `recovery_gen`, every
//! `account_epoch_keys` row) and runs the core's `verify_account_chain` / `verify_vault_chain` on the
//! one new manifest. That gives the server every rule a device enforces on that link: decoding,
//! `seq + 1` / `prev_hash` linkage, kind rules (0x00 current-epoch key; 0x01 `user_key_epoch + 1`,
//! `sig_prev` by the current key, `sig` by the new one, `recovery_gen + 1`, a checkpoint per vault;
//! 0x02 current-epoch key, a checkpoint per vault), `recovery_gen` never decreasing, `signer_epoch` =
//! the current epoch (no transition checkpoints are passed, so an older epoch is `stale_epoch`), the
//! signature under `verify_strict`, and a vault chain passing through any checkpoint the new account
//! manifest names. The server's own extra rules (CAS on the stored head, unchanged fields, stored
//! blobs, vault set, checkpoints naming stored manifests) are plain comparisons here.
//!
//! The server never relies on any of this for confidentiality or integrity (api.md §5.1: devices
//! re-verify everything); it stops buggy clients from corrupting the chain.

use std::collections::BTreeMap;

use pvault_core::encoding::{AccountId, VaultId};
use pvault_core::manifest::{
    AccountChainOutcome, AccountManifest, AccountManifestBody, ChainPoint, ManifestError,
    VaultManifest, VerifierState, verify_account_chain, verify_vault_chain,
};
use rusqlite::Connection;
use serde_json::json;
use sha2::{Digest, Sha256};

use super::store::{self, VaultAccess, VaultManifestRow};
use crate::clock::as_core_ms;
use crate::db::accounts::{self, AccountRow};
use crate::db::manifests::{self, AccountManifestRow};
use crate::error::{ApiError, ApiResult};

/// `422 manifest_invalid` with `details.reason` = the core's stable error code.
pub fn invalid(e: ManifestError) -> ApiError {
    ApiError::manifest_invalid().with_details(json!({ "reason": e.code() }))
}

/// `422 manifest_invalid` with a server-side `details.reason`.
pub fn invalid_reason(reason: &'static str) -> ApiError {
    ApiError::manifest_invalid().with_details(json!({ "reason": reason }))
}

/// `Ok` if `cond`, else `422 manifest_invalid` with `reason`.
pub fn require(cond: bool, reason: &'static str) -> ApiResult<()> {
    if cond {
        Ok(())
    } else {
        Err(invalid_reason(reason))
    }
}

/// `SHA-256(bytes)`.
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// The account as the server holds it, plus the [`VerifierState`] a device at the server's head would
/// have.
pub struct ServerView {
    /// The account row.
    pub account: AccountRow,
    /// The stored head row.
    pub head_row: AccountManifestRow,
    /// The stored head, decoded.
    pub head: AccountManifest,
    /// HWM = stored head; current epoch, `recovery_gen` and every epoch key from the DB.
    pub state: VerifierState,
}

impl ServerView {
    /// The stored head seq.
    pub fn head_seq(&self) -> i64 {
        self.head_row.seq
    }
}

fn corrupt(what: &'static str) -> ApiError {
    tracing::error!(what, "stored account state inconsistent");
    ApiError::internal()
}

/// Loads the account, its head and its epoch keys.
pub fn load_view(conn: &Connection, account_id: &AccountId) -> ApiResult<ServerView> {
    let account = accounts::get(conn, account_id)?.ok_or_else(ApiError::unauthenticated)?;
    let head_row = manifests::account_head(conn, account_id)?
        .ok_or_else(|| corrupt("account has no manifest"))?;
    let head =
        AccountManifest::decode(&head_row.manifest).map_err(|_| corrupt("stored head decode"))?;
    let epoch = u32::try_from(account.user_key_epoch).map_err(|_| corrupt("epoch"))?;
    let mut state = VerifierState::new(*account_id);
    state.account = Some(head.point());
    state.current_epoch = Some(epoch);
    state.recovery_gen = Some(head.body().recovery_gen);
    state.epoch_keys = store::epoch_keys(conn, account_id)?;
    if state.epoch_keys.get(&epoch) != Some(&account.user_ed25519_pk)
        || head.body().user_key_epoch != epoch
    {
        return Err(corrupt("current epoch key"));
    }
    Ok(ServerView {
        account,
        head_row,
        head,
        state,
    })
}

/// Verifies `bytes` as the account manifest right after the stored head (CAS on `base_seq` is the
/// caller's, answered with `409` before this). A manifest that doesn't link (`seq ≠ head + 1` or
/// another `prev_hash`) is `422` here and never reaches the core, so the core's restore-regression
/// path (a kind 0x02 manifest that doesn't link to the HWM) can't be taken on the server: every
/// accepted manifest extends the stored head, so the chain never forks.
pub fn verify_account_next(view: &ServerView, bytes: &[u8]) -> ApiResult<AccountChainOutcome> {
    let m = AccountManifest::decode(bytes).map_err(invalid)?;
    if m.body().account_id != view.account.account_id {
        return Err(invalid(ManifestError::WrongChain));
    }
    let head = view.head.point();
    if m.body().seq <= head.seq {
        // Built on an older head (routes without `base_seq`: password, kit).
        return Err(ApiError::manifest_conflict(view.head_seq()));
    }
    require(
        head.seq.checked_add(1) == Some(m.body().seq) && m.body().prev_hash == head.hash,
        "not_next",
    )?;
    verify_account_chain(&view.state, &[bytes], bytes).map_err(invalid)
}

/// Verifies `bytes` as the vault manifest right after `stored` (`None` = a new vault, seq 1) against
/// `state` (the server view, or the outcome of the account manifest written in the same request, so a
/// rotation's vault manifests are checked under the new epoch and its checkpoints).
pub fn verify_vault_next(
    state: &VerifierState,
    vault_id: &VaultId,
    stored: Option<&VaultManifestRow>,
    bytes: &[u8],
    now: i64,
) -> ApiResult<VaultManifest> {
    let mut st = state.clone();
    let mut vs = st.vaults.get(vault_id).cloned().unwrap_or_default();
    vs.hwm = stored.map(|r| ChainPoint {
        seq: u64::try_from(r.seq).unwrap_or(0),
        hash: r.hash,
    });
    vs.signer_epoch = stored.and_then(|r| u32::try_from(r.signer_epoch).ok());
    vs.last_verified_ms = Some(as_core_ms(now));
    st.vaults.insert(*vault_id, vs);
    let m = VaultManifest::decode(bytes).map_err(invalid)?;
    if m.body().vault_id != *vault_id {
        return Err(invalid(ManifestError::WrongChain));
    }
    let expected_seq = stored.map_or(1, |r| r.seq.saturating_add(1));
    require(
        i64::try_from(m.body().seq) == Ok(expected_seq)
            && stored.is_none_or(|r| m.body().prev_hash == r.hash),
        "not_next",
    )?;
    verify_vault_chain(&st, vault_id, &[bytes], bytes, as_core_ms(now))
        .map(|o| o.head)
        .map_err(invalid)
}

/// The fields a manifest must carry unchanged (or with the given new values).
pub struct ExpectedFields<'a> {
    /// `kdf_params`.
    pub kdf_params: &'a [u8; 29],
    /// `recovery_gen`.
    pub recovery_gen: u32,
    /// `SHA-256(bundle_kek)` of the blob stored after this write.
    pub bundle_kek_hash: [u8; 32],
    /// `SHA-256(bundle_recovery)` of the blob stored after this write.
    pub bundle_recovery_hash: [u8; 32],
    /// `user_kem_pk`, `None` when the write changes it (a key transition).
    pub user_kem_pk: Option<&'a [u8]>,
}

/// The new body carries exactly the expected fields (api.md §4.13, §4.14, §5.3: "`bundle_*_hash` equal
/// the stored blobs").
pub fn check_fields(body: &AccountManifestBody, e: &ExpectedFields<'_>) -> ApiResult<()> {
    require(body.kdf_params == *e.kdf_params, "kdf_params")?;
    require(body.recovery_gen == e.recovery_gen, "recovery_gen")?;
    require(body.bundle_kek_hash == e.bundle_kek_hash, "bundle_kek_hash")?;
    require(
        body.bundle_recovery_hash == e.bundle_recovery_hash,
        "bundle_recovery_hash",
    )?;
    if let Some(pk) = e.user_kem_pk {
        require(body.user_kem_pk[..] == *pk, "user_kem_pk")?;
    }
    Ok(())
}

/// How a vault entry's checkpoint is checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckpointRule {
    /// Kind 0x00: absent, unchanged from the current head, or naming a vault manifest that is stored
    /// (or written in this request).
    StoredOrUnchanged,
    /// Kinds 0x01 and 0x02: the vault's head after this request (crypto §5.4 step 2, §5.5 step 2).
    Head,
}

/// What one vault entry of the new account manifest must say.
#[derive(Debug, Clone, Copy)]
pub struct ExpectedVault {
    /// `vault_key_epoch` after this request.
    pub vault_key_epoch: u32,
    /// `SHA-256(grant)` after this request.
    pub grant_hash: [u8; 32],
    /// The vault head after this request.
    pub head: ChainPoint,
}

/// The vault list of `body` is exactly `expected` (same ids, epochs and grant hashes), and every
/// checkpoint follows `rule`. `written` = vault manifests written in this request (they count as
/// stored).
pub fn check_vault_entries(
    conn: &Connection,
    body: &AccountManifestBody,
    current: &AccountManifestBody,
    expected: &BTreeMap<VaultId, ExpectedVault>,
    written: &BTreeMap<VaultId, ChainPoint>,
    rule: CheckpointRule,
) -> ApiResult<()> {
    require(body.vaults.len() == expected.len(), "vault_list")?;
    for v in &body.vaults {
        let e = expected
            .get(&v.vault_id)
            .ok_or_else(|| invalid_reason("vault_list"))?;
        require(v.vault_key_epoch == e.vault_key_epoch, "vault_key_epoch")?;
        require(v.grant_hash == e.grant_hash, "grant_hash")?;
        match (rule, v.checkpoint) {
            (CheckpointRule::Head, cp) => require(cp == Some(e.head), "checkpoint")?,
            (CheckpointRule::StoredOrUnchanged, None) => {}
            (CheckpointRule::StoredOrUnchanged, Some(cp)) => {
                let unchanged = current
                    .vault(&v.vault_id)
                    .is_some_and(|c| c.checkpoint == Some(cp));
                let new = written.get(&v.vault_id) == Some(&cp);
                let stored = match i64::try_from(cp.seq) {
                    Ok(seq) if !unchanged && !new => {
                        store::vault_manifest_hash(conn, &v.vault_id, seq)? == Some(cp.hash)
                    }
                    _ => false,
                };
                require(unchanged || new || stored, "checkpoint")?;
            }
        }
    }
    Ok(())
}

/// The stored head of a live vault (`internal` if the row is missing: the DB is inconsistent).
pub fn stored_vault_head(conn: &Connection, v: &VaultAccess) -> ApiResult<VaultManifestRow> {
    store::vault_manifest_at(conn, &v.vault_id, v.head_seq)?
        .ok_or_else(|| corrupt("vault head manifest missing"))
}

/// A stored head as a chain point.
pub fn point(row: &VaultManifestRow) -> ChainPoint {
    ChainPoint {
        seq: u64::try_from(row.seq).unwrap_or(0),
        hash: row.hash,
    }
}
