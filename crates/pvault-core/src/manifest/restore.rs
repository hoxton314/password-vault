//! Restore from backup on the owner's device (crypto.md §5.5 steps 1–2) and the manual vault
//! re-anchor (§5.6). The other devices' side of a restore is in `verify`.

use std::collections::BTreeMap;

use super::account::{AccountManifest, AccountManifestBody, AccountManifestKind};
use super::state::{ChainPoint, VerifierState};
use super::vault::VaultManifest;
use super::verify::{SyncInput, check_vault_manifest, pins, verify_sync};
use super::{ManifestError, RESTORE_CONFIRMATION_WORD};
use crate::encoding::{DeviceId, VaultId};
use crate::kdf::Kek;

/// A vault chain re-anchor, for the UI and (manual ones) the `reanchor {vault_id, from_seq, to_seq}`
/// client event (api.md §5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReanchorEvent {
    /// The vault.
    pub vault_id: VaultId,
    /// The vault HWM seq before (0 if none).
    pub from_seq: u64,
    /// The seq re-anchored to.
    pub to_seq: u64,
    /// `true` for the owner-confirmed manual path, `false` for the automatic checkpoint path.
    pub manual: bool,
}

/// What the owner's device learned from verifying the restored server state as a fresh device, and
/// what it needs to sign the kind 0x02 manifest (§5.5 steps 1–2).
#[derive(Debug, Clone)]
pub struct RestorePlan {
    restored_head: AccountManifest,
    restored_vault_heads: BTreeMap<VaultId, ChainPoint>,
    abandoned: ChainPoint,
    lost_vault_changes: u64,
}

impl RestorePlan {
    /// The restored server head: show its seq ("change N") and `created_at_ms`.
    pub fn restored_head(&self) -> &AccountManifest {
        &self.restored_head
    }

    /// This device's account HWM, which the restore abandons ("change M").
    pub fn abandoned(&self) -> ChainPoint {
        self.abandoned
    }

    /// `M − N`: how many account changes the restore loses (vault-only commits come on top, see
    /// [`lost_vault_changes`](Self::lost_vault_changes)).
    pub fn lost_changes(&self) -> u64 {
        self.abandoned
            .seq
            .saturating_sub(self.restored_head.body().seq)
    }

    /// How many vault manifests this device has seen beyond the restored vault heads, summed over
    /// the vaults (`vault HWM seq − restored head seq` where positive). Item edits are vault-only
    /// commits, so a restore can lose changes even when [`lost_changes`](Self::lost_changes) is 0;
    /// show both. A vault whose HWM is on another branch at or below the restored head counts 0 here
    /// but still made the restore necessary.
    pub fn lost_vault_changes(&self) -> u64 {
        self.lost_vault_changes
    }

    /// The kind 0x02 body to sign with [`sign_account_manifest`](super::sign_account_manifest) and the
    /// current epoch's seed: the restored head's keys, params and bundles, `seq + 1`, `prev_hash`
    /// chained, `abandoned_*` = this device's HWM, `checkpoint_*` = the restored vault heads.
    /// `confirmation` must be exactly `RESTORE`, as typed by the owner.
    pub fn manifest_body(
        &self,
        writer_device_id: DeviceId,
        created_at_ms: u64,
        confirmation: &str,
    ) -> Result<AccountManifestBody, ManifestError> {
        if confirmation != RESTORE_CONFIRMATION_WORD {
            return Err(ManifestError::RestoreNotConfirmed);
        }
        let mut body =
            AccountManifestBody::successor(&self.restored_head, writer_device_id, created_at_ms);
        body.kind = AccountManifestKind::Restore;
        body.abandoned = Some(self.abandoned);
        for v in &mut body.vaults {
            v.checkpoint = Some(
                *self
                    .restored_vault_heads
                    .get(&v.vault_id)
                    .ok_or(ManifestError::MissingCheckpoint)?,
            );
        }
        Ok(body)
    }
}

/// §5.5 steps 1–2 on the owner's device: verifies the restored server state as a fresh device would
/// (account chain from seq 1, every vault, every item), then checks that it really is older than this
/// device's history and still in the epoch this device knows as current.
///
/// A restore is needed when this device's account HWM isn't in the restored account chain, **or** any
/// of its vault HWMs is ahead of or off the restored vault chain: the restored head's seq is lower, or
/// the restored chain has another hash at the HWM's seq, or the restored head no longer lists the
/// vault. (Item edits are vault-only commits, so after a backup the account chain may not have moved
/// while the vaults did; every device would then refuse the restored vaults as `rollback` with no way
/// forward.) A vault HWM below the part of the restored chain that was served (pruned, re-anchored)
/// can't be compared and doesn't count.
///
/// Refuses: `restore_not_needed` if this device has no HWM or neither condition holds;
/// `restore_unknown_epoch` if the restored head isn't in this device's current epoch with the same key
/// (a backup older than the last key rotation can't be restored past other devices, §5.5 residual);
/// `epoch_key_conflict` if any epoch key differs from the remembered one.
pub fn prepare_restore(
    state: &VerifierState,
    restored: &SyncInput<'_>,
) -> Result<RestorePlan, ManifestError> {
    let own = state.account.ok_or(ManifestError::RestoreNotNeeded)?;
    let fresh = verify_sync(&VerifierState::new(state.account_id), restored)?;
    let account_behind = !fresh.verified_account.iter().any(|m| m.point() == own);
    let mut vault_behind = false;
    let mut lost_vault_changes = 0u64;
    for (vault_id, vs) in &state.vaults {
        let Some(hwm) = vs.hwm else { continue };
        let Some(rh) = fresh.vault_heads.get(vault_id) else {
            vault_behind = true;
            continue;
        };
        if rh.body().seq < hwm.seq {
            vault_behind = true;
            lost_vault_changes = lost_vault_changes.saturating_add(hwm.seq - rh.body().seq);
        } else if restored_vault_point(restored, vault_id, hwm.seq).is_some_and(|h| h != hwm.hash) {
            vault_behind = true;
        }
    }
    if !account_behind && !vault_behind {
        return Err(ManifestError::RestoreNotNeeded);
    }
    let head = fresh.account_head;
    let cur = state
        .current_epoch
        .ok_or(ManifestError::RestoreUnknownEpoch)?;
    if head.body().user_key_epoch != cur
        || state.epoch_keys.get(&cur) != Some(&head.body().user_ed25519_pk)
    {
        return Err(ManifestError::RestoreUnknownEpoch);
    }
    for (epoch, key) in &fresh.state.epoch_keys {
        if state.epoch_keys.get(epoch).is_some_and(|k| k != key) {
            return Err(ManifestError::EpochKeyConflict);
        }
    }
    Ok(RestorePlan {
        restored_vault_heads: fresh
            .vault_heads
            .iter()
            .map(|(id, h)| (*id, h.point()))
            .collect(),
        restored_head: head,
        abandoned: own,
        lost_vault_changes,
    })
}

/// The hash of the restored vault chain's manifest at `seq`, if it was served (in the chain or as the
/// head). Only called after `verify_sync` accepted `restored`, so every manifest decodes.
fn restored_vault_point(
    restored: &SyncInput<'_>,
    vault_id: &VaultId,
    seq: u64,
) -> Option<[u8; 32]> {
    let v = restored.vaults.iter().find(|v| v.vault_id == *vault_id)?;
    v.chain
        .iter()
        .chain(core::iter::once(&v.head))
        .filter_map(|b| VaultManifest::decode(b).ok())
        .find(|m| m.body().seq == seq)
        .map(|m| *m.hash())
}

/// Proof that the user re-entered `MP` for a manual re-anchor (§5.6): the re-derived `KEK` equals the
/// session's, compared in constant time. The YubiKey step-up (purpose `reanchor`) and the full-screen
/// warning are the caller's part (api.md §5.2); this type only carries the local check.
#[derive(Debug)]
pub struct ManualReanchorConfirmation(());

impl ManualReanchorConfirmation {
    /// Compares the session `KEK` with the one re-derived from the re-entered `MP`.
    pub fn from_kek_check(session_kek: &Kek, rederived_kek: &Kek) -> Result<Self, ManifestError> {
        if session_kek == rederived_kek {
            Ok(Self(()))
        } else {
            Err(ManifestError::ReanchorRefused)
        }
    }
}

/// §5.6 manual re-anchor of a **vault** chain (never the account chain): sets the vault HWM to the
/// served head. Requires `head.seq ≥ HWM.seq`, a valid signature under the epoch rules, agreement with
/// every signed checkpoint at the head's seq, and no signed checkpoint above it. `now_ms` (device
/// clock) becomes the vault's `last_verified_ms`. Returns the new state and the event to post
/// (`reanchor`) and alert on.
pub fn manual_vault_reanchor(
    state: &VerifierState,
    vault_id: &VaultId,
    head: &[u8],
    _confirmation: &ManualReanchorConfirmation,
    now_ms: u64,
) -> Result<(VerifierState, ReanchorEvent), ManifestError> {
    let vs = state
        .vaults
        .get(vault_id)
        .ok_or(ManifestError::VaultUnlisted)?;
    let head = VaultManifest::decode(head)?;
    if head.body().vault_id != *vault_id {
        return Err(ManifestError::WrongChain);
    }
    let from_seq = vs.hwm.map_or(0, |h| h.seq);
    if head.body().seq < from_seq {
        return Err(ManifestError::ReanchorRefused);
    }
    check_vault_manifest(state, vault_id, &head, None)?;
    for p in pins(state, vs, vault_id) {
        if p.seq > head.body().seq {
            return Err(ManifestError::Rollback);
        }
        if p.seq == head.body().seq && p.hash != *head.hash() {
            return Err(ManifestError::CheckpointMismatch);
        }
    }
    let mut st = state.clone();
    if let Some(v) = st.vaults.get_mut(vault_id) {
        v.hwm = Some(head.point());
        v.signer_epoch = Some(head.body().signer_epoch);
        v.last_verified_ms = Some(now_ms);
    }
    Ok((
        st,
        ReanchorEvent {
            vault_id: *vault_id,
            from_seq,
            to_seq: head.body().seq,
            manual: true,
        },
    ))
}
