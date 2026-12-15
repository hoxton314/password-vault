//! Account operations on a [`VaultClient`] (native apps manage, D38): devices, security keys,
//! step-ups, master-password change, recovery-kit regeneration, policy, restore acknowledgement,
//! recovery cancel and the fork-detection head fingerprints.
//!
//! Operations that need a YubiKey step-up (api.md §4.9) expect it first:
//! [`VaultClient::begin_stepup`] → the WebAuthn assertion (iOS native prompt, or Android handoff)
//! → [`VaultClient::answer_ceremony`] (iOS) → the operation, within 5 minutes. Most also need the
//! master password of this unlock (`mp_entry_required` after a quick unlock).

use std::sync::Arc;

use pvault_core::encoding::DeviceId;
use pvault_core::kdf::derive_auth_key_and_kek;

use crate::client::{VaultClient, now_ms};
use crate::error::{PvaultError, Result};
use crate::runtime;
use crate::signer::LocalKeyWrapper;
use crate::tools::require_strong;
use crate::types::{
    Ceremony, CeremonyResult, CeremonyStatusInfo, DeviceInfo, SecurityKeyInfo, StepUpPurpose,
    credential, parse_id, secret_string,
};

/// The result of a master-password change.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct MpChangeOutcome {
    /// The change is on the server but the follow-up sync failed: persist the device state anyway
    /// (it holds the new record) and sync again later.
    pub sync_pending: bool,
}

/// A restore prepared by [`VaultClient::prepare_restore`] (api.md §5.2a).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RestoreInfo {
    /// Account changes this device saw that the restore drops.
    pub lost_changes: u64,
    /// Vault changes it drops.
    pub lost_vault_changes: u64,
    /// The restored account head's seq.
    pub restored_seq: u64,
    /// Its time (ms).
    pub restored_at_ms: u64,
}

/// One head fingerprint (crypto OPEN-6): compare across devices to detect a forked server.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct HeadFingerprintInfo {
    /// Seq.
    pub seq: u64,
    /// Fingerprint text.
    pub fingerprint: String,
}

/// A vault's head fingerprint.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct VaultFingerprint {
    /// Vault id.
    pub vault_id: String,
    /// Head.
    pub head: HeadFingerprintInfo,
}

/// The account head and every vault head of the last verified sync.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct HeadFingerprints {
    /// Account head.
    pub account: HeadFingerprintInfo,
    /// Vault heads.
    pub vaults: Vec<VaultFingerprint>,
}

fn fp(h: &pvault_core::client::HeadFingerprint) -> HeadFingerprintInfo {
    HeadFingerprintInfo {
        seq: h.seq,
        fingerprint: h.fingerprint.clone(),
    }
}

/// The 16 id bytes of a device id string (`DeviceInfo::device_id`, base64url): the `target` of a
/// [`StepUpPurpose::Revoke`] step-up ([`VaultClient::begin_stepup`]).
#[uniffi::export]
pub fn device_id_bytes(device_id: String) -> Result<Vec<u8>> {
    Ok(self::device_id(&device_id)?.as_bytes().to_vec())
}

fn device_id(s: &str) -> Result<DeviceId> {
    parse_id(s, "device_id", DeviceId::from_b64url)
}

fn recovery_id(b: &[u8]) -> Result<[u8; 16]> {
    <[u8; 16]>::try_from(b).map_err(|_| PvaultError::bad("a recovery id is 16 bytes"))
}

#[uniffi::export]
impl VaultClient {
    // --- ceremonies ---------------------------------------------------------------------------

    /// `POST /v1/stepup/begin` (api.md §4.9). `target`: the device id bytes (`Revoke`), the
    /// credential id (`KeyRemove`, which another key must answer) or the recovery id
    /// (`RecoverCancel`); `None` otherwise. Run the assertion on the result (iOS: native prompt,
    /// then [`answer_ceremony`](Self::answer_ceremony); Android: open `handoff_url`, the page
    /// answers itself).
    pub async fn begin_stepup(
        &self,
        purpose: StepUpPurpose,
        target: Option<Vec<u8>>,
    ) -> Result<Ceremony> {
        self.op(move |mut g| async move {
            let c = g
                .client
                .begin_stepup(purpose.core(), target.as_deref())
                .await?;
            Ok(Ceremony::from(&c))
        })
        .await
    }

    /// Posts an assertion the app's own WebAuthn prompt produced (`credential_json`: the
    /// `PublicKeyCredential` in its `toJSON()` form) on a step-up or login ceremony.
    pub async fn answer_ceremony(
        &self,
        ceremony: Ceremony,
        credential_json: String,
    ) -> Result<CeremonyResult> {
        let c = ceremony.core()?;
        let cred = credential(&credential_json)?;
        self.op(move |g| async move { Ok(g.client.answer_ceremony(&c, &cred).await?.into()) })
            .await
    }

    /// `GET /v1/ceremonies/{id}`: after an Android handoff, show `registered.model` and
    /// `registered.credential_fingerprint` and let the user confirm them.
    pub async fn ceremony_status(&self, ceremony: Ceremony) -> Result<CeremonyStatusInfo> {
        let c = ceremony.core()?;
        self.op(move |g| async move { Ok(g.client.ceremony_status(&c).await?.into()) })
            .await
    }

    // --- devices ------------------------------------------------------------------------------

    /// The account's devices.
    pub async fn devices(&self) -> Result<Vec<DeviceInfo>> {
        self.op(|g| async move {
            Ok(g.client
                .devices()
                .await?
                .into_iter()
                .map(Into::into)
                .collect())
        })
        .await
    }

    /// Renames a device.
    pub async fn rename_device(&self, device_id: String, name: String) -> Result<DeviceInfo> {
        let id = self::device_id(&device_id)?;
        self.op(move |mut g| async move { Ok(g.client.rename_device(id, &name).await?.into()) })
            .await
    }

    /// Revokes another device (api.md §4.10); needs the `Revoke` step-up with that device's id
    /// bytes as the target.
    pub async fn revoke_device(&self, device_id: String) -> Result<()> {
        let id = self::device_id(&device_id)?;
        self.op(move |mut g| async move {
            g.client.revoke_device(id, Some("revoked")).await?;
            Ok(())
        })
        .await
    }

    /// "Forget this device" (api.md §4.10): revokes this device and drops every key. Then delete
    /// the device state, the quick-unlock record, the platform keys and the credential index.
    pub async fn sign_out(&self) -> Result<()> {
        self.op(|mut g| async move {
            g.client.logout().await?;
            g.forget();
            Ok(())
        })
        .await
    }

    // --- security keys ------------------------------------------------------------------------

    /// The account's security keys.
    pub async fn security_keys(&self) -> Result<Vec<SecurityKeyInfo>> {
        self.op(|g| async move {
            Ok(g.client
                .security_keys()
                .await?
                .into_iter()
                .map(Into::into)
                .collect())
        })
        .await
    }

    /// Starts adding a security key (api.md §4.11): needs the `KeyAdd` step-up (not while the
    /// account is `needs_security_keys`) and the master password of this unlock. Run the
    /// registration on the result (UV/PIN, credProtect 3), then
    /// [`finish_key_add`](Self::finish_key_add) (iOS) or the handoff and
    /// [`finish_key_add_handoff`](Self::finish_key_add_handoff) (Android).
    pub async fn begin_key_add(&self) -> Result<Ceremony> {
        self.op(|mut g| async move { Ok(Ceremony::from(&g.client.begin_key_add().await?)) })
            .await
    }

    /// Posts the registration the app's own prompt made and finishes, after checking that **this**
    /// key answered (api.md §4.5; `registration_mismatch` = stop).
    pub async fn finish_key_add(
        &self,
        ceremony: Ceremony,
        credential_json: String,
        nickname: String,
    ) -> Result<SecurityKeyInfo> {
        let c = ceremony.core()?;
        let cred = credential(&credential_json)?;
        self.op(move |mut g| async move {
            Ok(g.client.finish_key_add(&c, &cred, &nickname).await?.into())
        })
        .await
    }

    /// Finishes a key registration the handoff page answered (Android): the user confirmed that
    /// `confirmed_fingerprint` (from [`ceremony_status`](Self::ceremony_status)) is what the page
    /// showed; anything else is `registration_mismatch`.
    pub async fn finish_key_add_handoff(
        &self,
        ceremony: Ceremony,
        confirmed_fingerprint: String,
        nickname: String,
    ) -> Result<SecurityKeyInfo> {
        let c = ceremony.core()?;
        self.op(move |mut g| async move {
            Ok(g.client
                .finish_key_add_handoff(&c, &confirmed_fingerprint, &nickname)
                .await?
                .into())
        })
        .await
    }

    /// Removes a security key; needs the `KeyRemove` step-up for exactly this credential id,
    /// answered by another key, and the master password of this unlock. Returns the removal's
    /// `key_remove` evidence event id (16 bytes) when the server names one (api.md §4.11; D97
    /// review F2), the proof the signed key list's entry cites as `removed_evidence`. The native
    /// desktop's backfill finds and verifies it too, so a caller that doesn't write the key list
    /// may ignore it.
    pub async fn remove_security_key(&self, credential_id: Vec<u8>) -> Result<Option<Vec<u8>>> {
        self.op(move |mut g| async move {
            Ok(g.client
                .remove_key_event(&credential_id)
                .await?
                .map(|id| id.to_vec()))
        })
        .await
    }

    /// Renames a security key.
    pub async fn rename_security_key(
        &self,
        credential_id: Vec<u8>,
        nickname: String,
    ) -> Result<()> {
        self.op(move |mut g| async move {
            g.client
                .rename_security_key(&credential_id, &nickname)
                .await?;
            Ok(())
        })
        .await
    }

    // --- master password, kit, policy -----------------------------------------------------------

    /// Changes the master password (api.md §4.14): the D56 strength check, Argon2id, then the
    /// change; needs the `MpChange` step-up and the current master password entered in this unlock.
    /// Every other session ends. Persist the device state afterwards in every case. A master-password
    /// entry (crypto §8.3): with `wrapper` (quick unlock on) a new record under the new `KEK` is
    /// sealed and handed to `sink` once the server accepted the change (the old record no longer
    /// opens anything); a change that failed doesn't call `sink`.
    pub async fn change_master_password(
        &self,
        new_master_password: String,
        boot_id: Vec<u8>,
        wrapper: Option<Arc<dyn LocalKeyWrapper>>,
        sink: Arc<dyn crate::client::QuickUnlockSink>,
    ) -> Result<MpChangeOutcome> {
        let mp = secret_string(new_master_password);
        let boot = crate::local_unlock::boot_id(&boot_id)?;
        let trusted = self.trusted_set_store();
        self.op(move |mut g| async move {
            let old_tag = crate::keyless::trusted_set_key(&g);
            let record = g.client.new_kdf_record(None, None)?;
            require_strong(&mp, &record)?;
            let r2 = record.clone();
            let (auth_key, kek) =
                runtime::blocking(move || derive_auth_key_and_kek(&mp, &r2)).await??;
            let session_kek = kek.clone_secret();
            let out = g
                .client
                .change_master_password(&record, auth_key, kek)
                .await?;
            // The new `KEK` seals the new quick-unlock record (the old record no longer opens).
            // The server sets this device's `last_mp_login_at = now` (api.md §4.14), so the entry
            // time is now; its boot marker stays the one of this unlock's MP login.
            g.kek = Some(session_kek);
            g.mp_entered_ms = Some(now_ms());
            // D95: the trusted set follows the new `KEK` (one that doesn't verify stays refused
            // and is seeded again). A failed write leaves it under the old one: refused, seeded
            // again.
            if let (Some(hook), Some(old), Some(new)) =
                (trusted, old_tag, crate::keyless::trusted_set_key(&g))
            {
                let _ = pvault_core::client::retag_trusted(
                    &crate::keyless::ForeignTrustedBytes(hook),
                    &old,
                    &new,
                );
            }
            sink.apply_seal(VaultClient::reseal_after_mp_entry(
                &g,
                &boot,
                wrapper.as_deref(),
            ));
            Ok(MpChangeOutcome {
                sync_pending: out.sync_pending(),
            })
        })
        .await
    }

    /// Makes a new recovery kit (nothing sent yet). Returns the printed kit: a **secret**. Show it
    /// for printing or writing down only (never a screenshot, never the clipboard), then have the
    /// user type it back into [`commit_kit_regen`](Self::commit_kit_regen).
    pub async fn prepare_kit_regen(&self) -> Result<String> {
        self.op(|mut g| async move {
            let kit = g.client.prepare_kit_regen()?;
            let printed = kit.printed().expose_secret().to_owned();
            g.pending_kit = Some(kit);
            Ok(printed)
        })
        .await
    }

    /// Self-tests the typed kit and commits it (api.md §4.13): needs the `KitRegen` step-up and
    /// the master password of this unlock. An open recovery becomes `superseded`.
    pub async fn commit_kit_regen(&self, typed_kit: String) -> Result<()> {
        let typed = secret_string(typed_kit);
        self.op(move |mut g| async move {
            let kit = g
                .pending_kit
                .take()
                .ok_or_else(|| PvaultError::bad("prepare_kit_regen first"))?;
            g.client
                .commit_kit_regen(kit, typed.expose_secret())
                .await?;
            Ok(())
        })
        .await
    }

    /// Sets the account's master-password age limit (api.md §4.15, 1 h – 30 d); needs the
    /// `Policy` step-up. Returns the value the server stored.
    pub async fn set_mp_max_age(&self, seconds: i64) -> Result<i64> {
        self.op(move |mut g| async move { Ok(g.client.set_policy(seconds).await?) })
            .await
    }

    // --- restore, recovery cancel, fingerprints ----------------------------------------------

    /// After a sync refused a restored server (`rollback` with `meta().restore_pending`): reads
    /// everything afresh and shows what the restore drops. Then the user types `RESTORE`, does the
    /// `Restore` step-up, and [`acknowledge_restore`](Self::acknowledge_restore).
    pub async fn prepare_restore(&self) -> Result<RestoreInfo> {
        self.op(|mut g| async move {
            let p = g.client.prepare_restore().await?;
            let (seq, at) = p.restored_head();
            let info = RestoreInfo {
                lost_changes: p.lost_changes(),
                lost_vault_changes: p.lost_vault_changes(),
                restored_seq: seq,
                restored_at_ms: at,
            };
            g.pending_restore = Some(p);
            Ok(info)
        })
        .await
    }

    /// Acknowledges the prepared restore; `confirmation` must be exactly `RESTORE`.
    pub async fn acknowledge_restore(&self, confirmation: String) -> Result<()> {
        self.op(move |mut g| async move {
            let p = g
                .pending_restore
                .take()
                .ok_or_else(|| PvaultError::bad("prepare_restore first"))?;
            g.client.acknowledge_restore(p, &confirmation).await?;
            Ok(())
        })
        .await
    }

    /// Cancels a pending recovery of this account (api.md §4.12); needs the `RecoverCancel`
    /// step-up with `recovery_id` as the target. Afterwards regenerate the kit.
    pub async fn cancel_recovery(&self, recovery_id: Vec<u8>) -> Result<()> {
        let id = self::recovery_id(&recovery_id)?;
        self.op(move |mut g| async move {
            g.client.cancel_recovery(id).await?;
            Ok(())
        })
        .await
    }

    /// The head fingerprints of the last verified sync (crypto OPEN-6).
    pub async fn head_fingerprints(&self) -> Result<HeadFingerprints> {
        self.op(|g| async move {
            let f = g.client.head_fingerprints()?;
            Ok(HeadFingerprints {
                account: fp(&f.account),
                vaults: f
                    .vaults
                    .iter()
                    .map(|(id, h)| VaultFingerprint {
                        vault_id: id.to_b64url(),
                        head: fp(h),
                    })
                    .collect(),
            })
        })
        .await
    }
}
