//! Account requests on the unlocked vault: devices (api.md §4.10), security keys (§4.11), kit
//! regeneration (§4.13), `MP` change (§4.14), restore acknowledgement (§5.2a), recovery cancel, the
//! fork fingerprint (crypto OPEN-6). Every operation that changes who can reach the account takes a
//! YubiKey step-up first (crypto §8.2).

use pvault_core::client::{AccountState, RotationProgress, SkippedAttachments, VaultKeyRotation};
use pvault_core::device::{SignAlg, StepUpPurpose};
use pvault_core::encoding::{DeviceId, decode_b64url, encode_b64url};
use pvault_core::theme::Theme;
use pvault_native::ipc::{
    DeviceView, ErrorCode, Event, IpcError, PromptAnswer, PromptAudience, PromptKind, Reply,
    Request, RestoreView, RotationSkipped, RotationVaultKeys, SecretField, SecurityKeyView,
};

use super::errors::{bad, ce, internal};
use super::keyless::StepUp;
use super::vault::Vault;
use super::{
    DaemonBackend, DaemonSigner, DaemonTransport, Dropped, approvals, ceremony, check_new_mp,
    check_new_mp_for, derive, flows, kit_matches,
};
use crate::daemon::Prompter;

/// The core's rotation mode for the IPC one.
fn core_rotation(v: RotationVaultKeys) -> Option<VaultKeyRotation> {
    Some(match v {
        RotationVaultKeys::Keep => VaultKeyRotation::Keep,
        RotationVaultKeys::Light => VaultKeyRotation::Light,
        RotationVaultKeys::Full => VaultKeyRotation::Full { attachments: false },
        RotationVaultKeys::FullWithAttachments => VaultKeyRotation::Full { attachments: true },
    })
}

/// `rotate-keys` carries the `AuthKey` (api.md §4.15): only an unlock by master password has it.
fn require_mp_unlock<T: pvault_core::client::Transport>(vault: &Vault<T>) -> Result<(), IpcError> {
    if vault.mp_kek().is_none() {
        return Err(IpcError::new(
            ErrorCode::MasterPasswordRequired,
            "unlock with the master password first",
        ));
    }
    Ok(())
}

/// Every writable vault's `vault_key_epoch` now.
fn vault_epochs<T: pvault_core::client::Transport>(
    c: &super::vault::DaemonClient<T>,
) -> Vec<(pvault_core::encoding::VaultId, u32)> {
    c.vault_ids()
        .into_iter()
        .filter_map(|id| {
            c.vault(&id)
                .ok()
                .filter(|v| v.role == "owner" || v.role == "write")
                .map(|v| (id, v.key_epoch))
        })
        .collect()
}

/// Whether every vault of `before` moved to a newer `vault_key_epoch`.
fn rotated_since<T: pvault_core::client::Transport>(
    before: &[(pvault_core::encoding::VaultId, u32)],
    c: &super::vault::DaemonClient<T>,
) -> bool {
    !before.is_empty()
        && before
            .iter()
            .all(|(id, e)| c.vault(id).is_ok_and(|v| v.key_epoch > *e))
}

/// Who gets [`Event::KeyRotationProgress`]: the requesting connection.
/// Names the items a rotation left under their old attachment keys (crypto §24 G11): the vault's
/// name and the item's title from the overviews, the file names from the core. Names only.
fn name_skipped<T: pvault_core::client::Transport>(
    c: &super::vault::DaemonClient<T>,
    skipped: &[SkippedAttachments],
) -> Vec<RotationSkipped> {
    let clean = pvault_native::ipc::text::clean;
    skipped
        .iter()
        .map(|s| {
            let ovs = c.overviews(&s.vault_id).unwrap_or_default();
            let vault_name = ovs
                .iter()
                .find(|(_, o)| matches!(o.body, pvault_core::model::OverviewBody::VaultSettings(_)))
                .map(|(_, o)| clean(&o.common.title))
                .unwrap_or_default();
            let title = ovs
                .iter()
                .find(|(i, _)| *i == s.item_id)
                .map(|(_, o)| clean(&o.common.title))
                .unwrap_or_default();
            RotationSkipped {
                vault: s.vault_id.to_b64url(),
                vault_name,
                item: s.item_id.to_b64url(),
                title,
                attachments: s.attachment_names.iter().map(|n| clean(n)).collect(),
            }
        })
        .collect()
}

fn progress_audience() -> PromptAudience {
    crate::daemon::request_connection().map_or(PromptAudience::Desktop, PromptAudience::Connection)
}

/// Sends one rotation step to the requesting connection.
fn rotation_progress(prompts: &Prompter, audience: &PromptAudience, p: RotationProgress) {
    let (stage, done, total) = match p {
        RotationProgress::Attachments { done, total } => ("attachments", done, total),
        RotationProgress::Items { done, total } => ("items", done, total),
        RotationProgress::Committing { attempt } => ("committing", attempt as usize, 0),
        RotationProgress::Syncing => ("syncing", 0, 0),
        _ => return,
    };
    prompts.emit(Event::KeyRotationProgress {
        stage: stage.into(),
        done: done as u64,
        total: total as u64,
        audience: *audience,
    });
}

/// What the owner types to confirm a restore ([`PromptKind::ConfirmRestore`], P3A-9).
const RESTORE_CONFIRMATION: &str = "RESTORE";

fn keys_view(keys: Vec<pvault_core::client::SecurityKey>) -> Reply {
    Reply::SecurityKeys(
        keys.into_iter()
            .map(|k| SecurityKeyView {
                id: encode_b64url(&k.credential_id),
                label: k.nickname,
                fingerprint: k.credential_fingerprint,
                created_ms: k.created_at,
                model: Some(k.model).filter(|m| !m.is_empty()),
                last_used_ms: k.last_used_at,
                cert_level: k.cert_level,
                mds_no: k.mds_no,
                mds_flag: k.flag,
            })
            .collect(),
    )
}

/// The PIN and touch prompts of a key add's registration: the key being added.
pub(crate) const KEY_ADD_REGISTER: &str = "register the NEW key (the one you're adding)";
/// The PIN and touch prompts of a bound key add's step-up (D88): a key already on the account.
pub(crate) const KEY_ADD_APPROVE: &str =
    "approve with a key ALREADY on your account (not the new one)";

/// The keyed key add on `c` (api.md §4.11): `begin` (bound when `bound`, D88), the registration
/// and its fingerprint, the bound `key_add` step-up by a key already on the account, then
/// `finish`. Gives back the registration and the `key_add` evidence event id. `c` has the
/// `AuthKey` and an `mp` session: the vault's own after an MP unlock, else a login's
/// ([`DaemonBackend::mp_session_for`]).
async fn add_key_on<T: DaemonTransport>(
    keys: &std::sync::Arc<dyn super::seams::SecurityKeys>,
    prompts: &Prompter,
    c: &mut super::vault::DaemonClient<T>,
    bound: bool,
    label: &str,
) -> Result<(serde_json::Value, Option<[u8; 16]>), IpcError> {
    let cer = if bound {
        c.begin_key_add_bound().await.map_err(ce)?
    } else {
        c.begin_key_add().await.map_err(ce)?
    };
    let cred = ceremony::register(keys, prompts, &cer.options, KEY_ADD_REGISTER).await?;
    ceremony::confirm_fingerprint(prompts, ceremony::credential_fingerprint(&cred)?, None).await?;
    if bound {
        let target = pvault_core::client::key_add_stepup_target(&cer, &cred).map_err(ce)?;
        ceremony::stepup(
            keys,
            prompts,
            c,
            StepUpPurpose::KeyAdd,
            Some(&target),
            KEY_ADD_APPROVE,
        )
        .await?;
    }
    let added = c.finish_key_add(&cer, &cred, label).await.map_err(ce)?;
    let evidence = added
        .event_id
        .as_deref()
        .and_then(|s| pvault_core::encoding::decode_b64url_array::<16>(s).ok());
    Ok((cred, evidence))
}

fn device_view(d: pvault_core::client::DeviceInfo, me: DeviceId) -> DeviceView {
    DeviceView {
        id: d.device_id.to_b64url(),
        name: d.name,
        platform: d.platform,
        created_ms: d.enrolled_at,
        last_seen_ms: d.last_seen_at,
        current: d.device_id == me,
        revoked_ms: d.revoked_at,
        hardware_key: d.sign_alg.map(|a| a == SignAlg::P256.code()),
        key_fingerprint: d.key_fingerprint,
    }
}

/// 1–64 characters, no control characters (api.md §4.10, §4.11; the server checks again).
fn name_ok(name: &str) -> Result<String, IpcError> {
    let n = name.trim();
    if n.is_empty() || n.chars().count() > 64 || n.chars().any(char::is_control) {
        return Err(bad(
            "a name needs 1–64 characters and no control characters",
        ));
    }
    Ok(n.to_owned())
}

impl<T: DaemonTransport> DaemonBackend<T> {
    /// `AddSecurityKey` (api.md §4.11; keyless: crypto §26.6).
    async fn add_security_key(
        &self,
        vault: &Vault<T>,
        prompts: &Prompter,
        label: String,
    ) -> Result<Reply, IpcError> {
        let keys = &self.parts.keys;
        // Keyless (crypto §26.6): the ceremony now, the key active after the delay.
        if self.keyless_now(vault).await {
            // D105 (d): the owner connection's only, decided on the mode read just above.
            crate::daemon::refuse_keyless_start(true, prompts)?;
            return Box::pin(self.add_key_keyless(vault, prompts, label)).await;
        }
        // D88 chain of trust (crypto §8.2): with a key already on the account, the add is
        // bound: register first, then a `key_add` step-up by an existing key for SHA-256
        // of this registration's challenge; finish records it as the new key's evidence.
        let bound = {
            let c = vault.client().await;
            match c.account_state() {
                Some(AccountState::Active) => true,
                Some(AccountState::NeedsSecurityKeys) => {
                    !c.security_keys().await.map_err(ce)?.is_empty()
                }
                _ => false,
            }
        };
        // `security-keys/begin` carries the `AuthKey` and needs an `mp` session (api.md
        // §4.8a, §4.11). After a PIN unlock: the master password here, and the add runs on
        // that login's session (ended right after), not a dead end.
        let mp = self
            .mp_session_for(vault, prompts, "add a security key")
            .await?;
        let label = if label.trim().is_empty() {
            "Security key".to_owned()
        } else {
            label
        };
        let (cred, evidence) = match mp {
            Some(mut m) => {
                let r = Box::pin(add_key_on(keys, prompts, &mut m, bound, &label)).await;
                m.lock().await;
                drop(m);
                let r = r?;
                // The vault's own client catches up with the new key.
                if let Err(e) = vault.sync().await {
                    tracing::info!(code = ?e.code, "sync after key add failed");
                }
                r
            }
            None => {
                let mut c = vault.client().await;
                let r = Box::pin(add_key_on(keys, prompts, &mut c, bound, &label)).await?;
                if let Err(e) = c.sync().await {
                    tracing::info!(code = e.code(), "sync after key add failed");
                }
                vault.save(&c)?;
                r
            }
        };
        vault.forget_key_list();
        // D88: the new key's public key into the signed list.
        Box::pin(self.record_registered_key(vault, &cred, evidence)).await;
        let k = vault.client().await.security_keys().await.map_err(ce)?;
        Ok(keys_view(k))
    }

    /// For an operation whose call carries the `AuthKey` and needs an `mp` session (api.md §4.8a):
    /// `None` when this unlock has them (an MP unlock), else the master password asked here
    /// (three tries, checked against this unlock's `KEK`) and a login with it
    /// ([`Self::mp_login_client`]), whose client is given back for the operation. The caller ends
    /// that session ([`pvault_core::client::Client::lock`]) when done. `purpose` is a phrase after
    /// "to".
    pub(crate) async fn mp_session_for(
        &self,
        vault: &Vault<T>,
        prompts: &Prompter,
        purpose: &str,
    ) -> Result<Option<super::vault::DaemonClient<T>>, IpcError> {
        use crate::daemon::Backend as _;
        if vault.client().await.has_auth_key() {
            return Ok(None);
        }
        // The login moves the server's `boot_marker` (api.md §4.6): a PIN record that a login
        // ends (D64's from an earlier boot) goes, so the prompt offers the PIN to seal a new one
        // from this MP entry (crypto §8.3), as an MP unlock does.
        let offer = self.quick_unlock_flag() && !self.quick_record_outlives_mp_login();
        let kind = PromptKind::ConfirmMasterPassword {
            purpose: crate::daemon::purpose_for(purpose),
            changes: Vec::new(),
            offer_quick_pin: offer,
            quick_pin_survives_restart: offer && self.quick_survives_restart() == Some(true),
        };
        let (mp, pin) = vault.confirm_mp_with_pin(prompts, kind).await?;
        let pin = if offer { pin } else { None };
        if let Some(p) = &pin {
            let min = self.min_quick_pin_chars().await;
            if p.expose_secret().chars().count() < min {
                return Err(bad(format!(
                    "the quick-unlock PIN needs at least {min} characters"
                )));
            }
        }
        let client = self.mp_login_client(vault, mp).await?;
        if let Some(p) = pin {
            // From this login's MP entry ([`Vault::seal_kek`]). A failure leaves quick unlock off
            // until the next MP unlock; the key add goes on.
            match self.seal_quick_unlock(vault, p).await {
                Ok(()) => tracing::info!("quick unlock sealed again after the MP login"),
                Err(e) => tracing::warn!(error = %e.message, "quick unlock: no new record"),
            }
        }
        Ok(Some(client))
    }

    /// The account theme in the unlocked `vault` (`None` if it can't be read now, or isn't known
    /// yet: no settings item before the first sync; the daemon then keeps its cached theme).
    pub(crate) async fn theme_of(vault: &Vault<T>) -> Option<Theme> {
        let c = vault.client().await;
        match c.theme_known() {
            Ok(t) => t,
            Err(e) => {
                tracing::debug!(code = e.code(), "theme not readable");
                None
            }
        }
    }

    /// "Sign out this device" (api.md §4.10): self-revoke (device-op `0x01`, no step-up, crypto
    /// §8.2), then the local wipe (data-model §7): device state, quick-unlock blob, Keyring index.
    /// The daemon then reports `NoAccount`. A server that can't be reached doesn't stop the wipe:
    /// the device is gone locally either way, and the owner can revoke it from another device.
    pub(crate) async fn sign_out(&self, vault: &Vault<T>) -> Result<(), IpcError> {
        let mut c = vault.client().await;
        if let Err(e) = c.logout().await {
            let err = vault.note_error(&c, &e).await;
            // Already revoked or the session is gone: the local wipe is still right.
            if !matches!(
                err.code,
                ErrorCode::Network | ErrorCode::Server | ErrorCode::Locked
            ) {
                return Err(err);
            }
            tracing::warn!(code = ?err.code, "sign-out: server not reached; wiping locally anyway");
        }
        c.forget_secrets();
        drop(c);
        self.store
            .delete_device()
            .map_err(|e| internal(e.to_string()))?;
        self.drop_quick(Dropped::SignedOut);
        vault.rescue.stop();
        self.store.delete_local_extras();
        self.parts.signers.signed_out();
        self.approval_keys().signed_out();
        self.set_device(None);
        vault.mark_ended();
        Ok(())
    }

    /// D74 (crypto.md §25, api.md §4.10a): moves this device's software key to a TPM key in place.
    ///
    /// Order: a software key now and a usable TPM (else refused, nothing made) → the approval keys
    /// verified under the old key → a new TPM key, **staged** on disk (`device-key.upgrade`) before
    /// anything is sent → the `device_key` step-up (PIN + touch) → the request (old key signs the
    /// op, new key the proof) → on success the state with the new key is saved, the blob committed
    /// and the approval keys re-signed with the new key. A refusal by the server discards the staged
    /// key; a lost answer keeps it, and the next master-password unlock settles it
    /// ([`Self::unlock_mp`]).
    async fn upgrade_device_key(
        &self,
        vault: &Vault<T>,
        prompts: &Prompter,
    ) -> Result<Reply, IpcError> {
        // An earlier attempt whose answer was lost: the server may hold that key. Overwriting or
        // discarding it now could leave the device with no key the server accepts.
        if matches!(self.parts.signers.staged_upgrade(), Ok(Some(_)) | Err(_)) {
            return Err(IpcError::new(
                ErrorCode::Conflict,
                "an earlier key upgrade isn't settled yet: lock, then unlock with the master \
                 password (that finishes or discards it), and try again",
            ));
        }
        let st = vault.client().await.device_state().clone();
        if SignAlg::from_code(st.sign_alg) != Ok(SignAlg::Ed25519) {
            return Err(bad("this device already has a hardware (TPM) key"));
        }
        if let Some(path) = self.parts.signers.tpm_blocked() {
            return Err(IpcError::new(
                ErrorCode::TpmNoAccess,
                flows::tpm_no_access_text(&path),
            ));
        }
        if !self.parts.signers.supports_upgrade() {
            return Err(IpcError::new(
                ErrorCode::NotImplemented,
                "no usable TPM on this computer: the device key can't move to one",
            ));
        }
        let new = flows::generate_device_key(&self.parts.signers, st.device_id).await?;
        if new.sign_alg() != SignAlg::P256 {
            return Err(IpcError::new(
                ErrorCode::NotImplemented,
                "no usable TPM on this computer: the device key can't move to one",
            ));
        }
        self.parts
            .signers
            .stage_upgrade(&st.device_id)
            .map_err(|e| internal(e.to_string()))?;
        let mut c = vault.client().await;
        if let Err(e) = ceremony::stepup(
            &self.parts.keys,
            prompts,
            &mut c,
            StepUpPurpose::DeviceKey,
            Some(st.device_id.as_bytes()),
            "move this device's key to the TPM",
        )
        .await
        {
            self.parts.signers.discard_upgrade();
            return Err(e);
        }
        let old_pk = st.sign_pk.clone();
        let result = match c.change_device_key(DaemonSigner::new(new.clone())).await {
            Ok(info) => match self
                .upgrade_hook
                .swap(0, std::sync::atomic::Ordering::SeqCst)
            {
                // Test hooks: stop as if killed here / as if the answer were a gateway error.
                1 => return Err(internal("test: stopped after the server's answer")),
                2 => Err(pvault_core::client::Error::Protocol("test: gateway error")),
                _ => Ok(info),
            },
            Err(e) => Err(e),
        };
        let info = match result {
            Ok(info) => info,
            Err(e) => {
                // Any error, an API one too (a gateway's 502, a retry after the server committed),
                // may come after the server took the key: discard the staged key only when the
                // server's device list still shows the old one. Otherwise the next
                // master-password unlock settles it (review 2026-11-24, finding 1).
                let kept_old = c.devices().await.ok().and_then(|d| {
                    d.into_iter()
                        .find(|d| d.current)
                        .and_then(|d| d.key_fingerprint)
                        .map(|f| f == pvault_core::client::key_fingerprint_text(&old_pk))
                });
                if kept_old == Some(true) {
                    self.parts.signers.discard_upgrade();
                } else {
                    tracing::warn!(
                        "device key upgrade: the server may hold the new key; the next \
                         master-password unlock finishes or discards it"
                    );
                }
                return Err(vault.note_error(&c, &e).await);
            }
        };
        // Approval keys first (signed by the new key), then the state, then the blob: a crash at
        // any point leaves something the next unlock can finish (crypto §25 step 4).
        if let Ok(old) = pvault_core::device::DevicePublicKey::from_bytes(SignAlg::Ed25519, &old_pk)
        {
            approvals::resign_approval_file(
                vault.store(),
                &st.account_id,
                &st.device_id,
                &old,
                new.as_ref(),
            );
        }
        self.finish_upgrade_locally(c.device_state())?;
        let new_fingerprint = pvault_core::client::key_fingerprint_text(&c.device_state().sign_pk);
        drop(c);
        tracing::info!("device key moved to the TPM");
        Ok(Reply::DeviceKeyUpgraded {
            fingerprint: info.key_fingerprint.unwrap_or(new_fingerprint),
            quick_unlock_allowed: info.quick_unlock,
        })
    }

    /// What the restore screen shows (api.md §5.2a, crypto §5.5 step 1).
    async fn restore_info(&self, vault: &Vault<T>) -> Result<RestoreView, IpcError> {
        let mut c = vault.client().await;
        let device_seq = c.device_state().verifier.account.map_or(0, |p| p.seq);
        let meta = c.meta().await.map_err(ce)?;
        let restore = meta
            .restore_pending
            .ok_or_else(|| IpcError::new(ErrorCode::NotFound, "no restore to acknowledge"))?;
        let plan = c.prepare_restore().await.map_err(ce)?;
        let (server_seq, created) = plan.restored_head();
        let ms = |k: &str| restore.get(k).and_then(serde_json::Value::as_i64);
        Ok(RestoreView {
            restored_at_ms: ms("restored_at"),
            backup_ts_ms: ms("backup_ts"),
            server_seq,
            server_created_at_ms: i64::try_from(created).ok(),
            device_seq,
        })
    }

    pub(crate) async fn account_request(
        &self,
        vault: &Vault<T>,
        request: Request,
        prompts: &Prompter,
    ) -> Result<Reply, IpcError> {
        let keys = &self.parts.keys;
        match request {
            Request::ListDevices => {
                let c = vault.client().await;
                let me = c.device_state().device_id;
                let devices = c.devices().await.map_err(ce)?;
                // Revoked devices too (api.md §4.10); the UI shows them apart.
                Ok(Reply::Devices(
                    devices.into_iter().map(|d| device_view(d, me)).collect(),
                ))
            }
            Request::RenameDevice { device_id, name } => {
                let id = DeviceId::from_b64url(&device_id).map_err(|_| bad("bad device id"))?;
                let name = name_ok(&name)?;
                let mut c = vault.client().await;
                if let Err(e) = c.rename_device(id, &name).await {
                    return Err(vault.note_error(&c, &e).await);
                }
                let me = c.device_state().device_id;
                let devices = c.devices().await.map_err(ce)?;
                Ok(Reply::Devices(
                    devices.into_iter().map(|d| device_view(d, me)).collect(),
                ))
            }
            Request::SignOutThisDevice => {
                self.sign_out(vault).await?;
                Ok(Reply::Ok)
            }
            Request::RevokeDevice { device_id } => {
                let id = DeviceId::from_b64url(&device_id).map_err(|_| bad("bad device id"))?;
                let keyless = self.keyless_now(vault).await;
                let mut c = vault.client().await;
                if id == c.device_state().device_id {
                    // Revoking this device is the sign-out (api.md §4.10), whatever the client calls.
                    drop(c);
                    self.sign_out(vault).await?;
                    return Ok(Reply::Ok);
                }
                // D105 (d): starting the delayed revoke of another device is the owner
                // connection's only; `keyless` is the value the start below acts on.
                crate::daemon::refuse_keyless_start(keyless, prompts)?;
                if let StepUp::Started(r) = self
                    .stepup_or_action(
                        keyless,
                        vault,
                        prompts,
                        &mut c,
                        StepUpPurpose::Revoke,
                        Some(id.as_bytes()),
                        "remove a device",
                    )
                    .await?
                {
                    return Ok(*r);
                }
                if let Err(e) = c.revoke_device(id, None).await {
                    return Err(vault.note_error(&c, &e).await);
                }
                Ok(Reply::Ok)
            }
            Request::UpgradeDeviceKey => self.upgrade_device_key(vault, prompts).await,
            Request::ListSecurityKeys => {
                let c = vault.client().await;
                let k = c.security_keys().await.map_err(ce)?;
                Ok(keys_view(k))
            }
            Request::RenameSecurityKey { key_id, label } => {
                let cred = decode_b64url(&key_id).map_err(|_| bad("bad key id"))?;
                let label = name_ok(&label)?;
                let mut c = vault.client().await;
                if let Err(e) = c.rename_security_key(&cred, &label).await {
                    return Err(vault.note_error(&c, &e).await);
                }
                vault.forget_key_list();
                let k = c.security_keys().await.map_err(ce)?;
                Ok(keys_view(k))
            }
            Request::AddSecurityKey { label } => {
                // Boxed and apart: it may hold a second client (after a PIN unlock), and this
                // match runs inside every request's future.
                Box::pin(self.add_security_key(vault, prompts, label)).await
            }
            Request::RemoveSecurityKey { key_id } => {
                let cred = decode_b64url(&key_id).map_err(|_| bad("bad key id"))?;
                let mut c = vault.client().await;
                ceremony::stepup(
                    keys,
                    prompts,
                    &mut c,
                    StepUpPurpose::KeyRemove,
                    Some(&cred),
                    "approve removing a key",
                )
                .await?;
                // IP-9 weakness 3 (D97): the server's `key_remove` evidence event proves the
                // removal to the other devices.
                let event = c.remove_key_event(&cred).await.map_err(ce)?;
                vault.forget_key_list();
                drop(c);
                // D88: kept in the signed list, marked removed.
                Box::pin(self.mark_keys_removed(vault, Some(&cred), event)).await;
                let k = vault.client().await.security_keys().await.map_err(ce)?;
                Ok(keys_view(k))
            }
            Request::RegenerateRecoveryKit => {
                // Keyless (crypto §26.3): the delayed `kit_regen` starts before any kit is shown,
                // so no kit is printed that isn't valid yet (review IP-4 #16); once the action is
                // ready this request claims it and shows the new kit.
                if self.keyless_now(vault).await {
                    let mut c = vault.client().await;
                    if let StepUp::Started(r) = self
                        .stepup_or_action(
                            true,
                            vault,
                            prompts,
                            &mut c,
                            StepUpPurpose::KitRegen,
                            None,
                            "approve the new recovery kit",
                        )
                        .await?
                    {
                        return Ok(*r);
                    }
                }
                let c = vault.client().await;
                let pk = c.prepare_kit_regen().map_err(ce)?;
                let kit = SecretField::from_secret_string(&pk.printed());
                let recovery_gen = Some(pk.recovery_gen());
                let user_key_epoch = c.device_state().verifier.current_epoch;
                *vault.pending_kit.lock().unwrap_or_else(|e| e.into_inner()) = Some(pk);
                Ok(Reply::RecoveryKit {
                    kit,
                    recovery_gen,
                    user_key_epoch,
                })
            }
            Request::ConfirmRegeneratedKit { check } => {
                let typed = check.into_secret_string().ok_or_else(|| bad("not UTF-8"))?;
                let pk = vault
                    .pending_kit
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take()
                    .ok_or_else(|| bad("regenerate the kit first"))?;
                if let Err(e) = kit_matches(&pk.printed(), typed.expose_secret()) {
                    *vault.pending_kit.lock().unwrap_or_else(|e| e.into_inner()) = Some(pk);
                    return Err(e);
                }
                let keyless = self.keyless_now(vault).await;
                let mut c = vault.client().await;
                if let StepUp::Started(r) = self
                    .stepup_or_action(
                        keyless,
                        vault,
                        prompts,
                        &mut c,
                        StepUpPurpose::KitRegen,
                        None,
                        "approve the new recovery kit",
                    )
                    .await?
                {
                    return Ok(*r);
                }
                if let Err(e) = c.commit_kit_regen(pk, typed.expose_secret()).await {
                    return Err(vault.note_error(&c, &e).await);
                }
                vault.save(&c)?;
                Ok(Reply::Ok)
            }
            r @ (Request::RotateVaultKeys { .. }
            | Request::PrepareKeyRotation
            | Request::ConfirmKeyRotation { .. }
            | Request::RetryRotationAttachments { .. }) => {
                // Boxed and apart: the rotation flows are large, and this match runs inside every
                // request's future.
                Box::pin(self.key_rotation_request(vault, r, prompts)).await
            }
            Request::ChangeMasterPassword { current, new } => {
                let current = current
                    .into_secret_string()
                    .ok_or_else(|| bad("not UTF-8"))?;
                let new = new.into_secret_string().ok_or_else(|| bad("not UTF-8"))?;
                let entered = vault.mp_kek().ok_or_else(|| {
                    IpcError::new(
                        ErrorCode::MasterPasswordRequired,
                        "unlock with the master password first",
                    )
                })?;
                let keyless = self.keyless_now(vault).await;
                let mut c = vault.client().await;
                check_new_mp(&new, &c.device_state().username.clone())?;
                let pre = c.prelogin().await.map_err(ce)?;
                let (_, kek_now) = derive(current, pre.params).await?;
                if kek_now != entered {
                    return Err(IpcError::new(
                        ErrorCode::WrongCredentials,
                        "wrong current master password",
                    ));
                }
                if let StepUp::Started(r) = self
                    .stepup_or_action(
                        keyless,
                        vault,
                        prompts,
                        &mut c,
                        StepUpPurpose::MpChange,
                        None,
                        "approve the master password change",
                    )
                    .await?
                {
                    return Ok(*r);
                }
                let record = c.new_kdf_record(None, None).map_err(ce)?;
                check_new_mp_for(&new, &record)?;
                let (auth_key, kek) = derive(new, record.clone()).await?;
                let kept = kek.clone_secret();
                let done = match c.change_master_password(&record, auth_key, kek).await {
                    Ok(done) => done,
                    // `Err` = the change did not take effect (core contract, P3A-6).
                    Err(e) => return Err(vault.note_error(&c, &e).await),
                };
                // Committed: save the re-wrapped device key even when the sync after it failed.
                if let Some(e) = &done.sync_error {
                    tracing::info!(code = e.code(), "MP changed; the sync after it failed");
                }
                vault.save(&c)?;
                vault.set_mp_kek(kept);
                // The quick-unlock blob holds the old KEK.
                self.drop_quick(Dropped::MpChanged);
                Ok(Reply::Ok)
            }
            Request::RestoreAcknowledge => {
                // P3A-9: the owner sees what is lost and types the word itself.
                let view = self.restore_info(vault).await?;
                let typed = prompts
                    .ask(
                        PromptKind::ConfirmRestore {
                            server_seq: view.server_seq,
                            device_seq: view.device_seq,
                            restored_at_ms: view.restored_at_ms,
                            backup_ts_ms: view.backup_ts_ms,
                        },
                        std::time::Duration::from_secs(300),
                    )
                    .await?;
                let PromptAnswer::Secret(typed) = typed else {
                    return Err(IpcError::new(ErrorCode::Cancelled, "cancelled"));
                };
                if typed.expose_str().map(str::trim) != Some(RESTORE_CONFIRMATION) {
                    return Err(IpcError::new(
                        ErrorCode::Cancelled,
                        format!("not confirmed: type {RESTORE_CONFIRMATION} to acknowledge"),
                    ));
                }
                let lost = view.device_seq.saturating_sub(view.server_seq);
                let keyless = self.keyless_now(vault).await;
                let mut c = vault.client().await;
                let plan = c.prepare_restore().await.map_err(ce)?;
                self.stepup_or_action(
                    keyless,
                    vault,
                    prompts,
                    &mut c,
                    StepUpPurpose::Restore,
                    None,
                    &format!(
                        "acknowledge the server restore: server at change {}, this device saw {}, {lost} account changes lost",
                        view.server_seq, view.device_seq
                    ),
                )
                .await?;
                c.acknowledge_restore(plan, RESTORE_CONFIRMATION)
                    .await
                    .map_err(ce)?;
                self.restore
                    .store(false, std::sync::atomic::Ordering::SeqCst);
                if let Err(e) = c.sync().await {
                    return Err(vault.note_error(&c, &e).await);
                }
                vault.save(&c)?;
                vault.changed(&c);
                Ok(Reply::Ok)
            }
            Request::ForkFingerprint => {
                let c = vault.client().await;
                let f = c.head_fingerprints().map_err(ce)?;
                Ok(Reply::ForkFingerprint {
                    fingerprint: f.account.fingerprint,
                    seq: f.account.seq,
                })
            }
            Request::CancelAccountRecovery => {
                let keyless = self.keyless_now(vault).await;
                let mut c = vault.client().await;
                if let Err(e) = c.sync().await {
                    return Err(vault.note_error(&c, &e).await);
                }
                let id = c
                    .recovery_banner()
                    .map(|b| b.recovery_id)
                    .ok_or_else(|| IpcError::new(ErrorCode::NotFound, "no recovery is running"))?;
                self.stepup_or_action(
                    keyless,
                    vault,
                    prompts,
                    &mut c,
                    StepUpPurpose::RecoverCancel,
                    Some(&id),
                    "cancel the recovery",
                )
                .await?;
                c.cancel_recovery(id).await.map_err(ce)?;
                if let Err(e) = c.sync().await {
                    tracing::info!(code = e.code(), "sync after recovery cancel failed");
                }
                prompts.emit(pvault_native::ipc::Event::RecoveryChanged);
                Ok(Reply::Ok)
            }
            Request::RestoreInfo => Ok(Reply::Restore(self.restore_info(vault).await?)),
            // The account theme (data-model §2.9): committed to the personal vault's
            // `vault_settings` (online, D3). The daemon checked the owner connection.
            Request::SetTheme { theme } => {
                let theme = Theme::from_known(&theme)
                    .ok_or_else(|| bad("unknown theme (graphite, signal or kreatura)"))?;
                let mut c = vault.client().await;
                match c.set_theme(theme).await {
                    Ok(Some(_)) => {
                        // The commit is on the server; a failed save is the device state only.
                        vault.save(&c).inspect_err(|e| {
                            tracing::info!(code = ?e.code, "set theme: saving the device state failed");
                        })?;
                        vault.changed(&c);
                    }
                    Ok(None) => {}
                    Err(e) => {
                        tracing::info!(code = e.code(), "set theme failed");
                        return Err(vault.note_error(&c, &e).await);
                    }
                }
                Ok(Reply::Ok)
            }
            other => Err(IpcError::new(
                ErrorCode::Unsupported,
                format!("{} is not handled by the daemon", other.name()),
            )),
        }
    }
}

impl<T: DaemonTransport> DaemonBackend<T> {
    /// Key rotation (crypto §9, §24): `RotateVaultKeys`, `PrepareKeyRotation`, `ConfirmKeyRotation`.
    /// The daemon lets only the owner connection get here.
    async fn key_rotation_request(
        &self,
        vault: &Vault<T>,
        request: Request,
        prompts: &Prompter,
    ) -> Result<Reply, IpcError> {
        match request {
            Request::RotateVaultKeys { vault_keys } => {
                let mode = core_rotation(vault_keys)
                    .filter(|m| *m != VaultKeyRotation::Keep)
                    .ok_or_else(|| bad("choose a light or a full rotation"))?;
                require_mp_unlock(vault)?;
                Box::pin(vault.confirm_mp_showing(prompts, "rotate the vault keys", Vec::new()))
                    .await?;
                let keyless = self.keyless_now(vault).await;
                let mut c = vault.client().await;
                let audience = progress_audience();
                // The slow part (every file) before the step-up, which lasts 5 minutes.
                let prepared = match mode {
                    VaultKeyRotation::Full { attachments: true } => Some(
                        Box::pin(c.prepare_rotation_attachments(&mut |p| {
                            rotation_progress(prompts, &audience, p)
                        }))
                        .await
                        .map_err(ce)?,
                    ),
                    _ => None,
                };
                if let StepUp::Started(r) = Box::pin(self.stepup_or_action(
                    keyless,
                    vault,
                    prompts,
                    &mut c,
                    StepUpPurpose::RotateKeys,
                    None,
                    "approve rotating the vault keys",
                ))
                .await?
                {
                    return Ok(*r);
                }
                let before = vault_epochs(&c);
                // Boxed: the rotation futures are large, and this one runs inside every request's.
                let r = match Box::pin(c.rotate_vault_keys(mode, prepared, &mut |p| {
                    rotation_progress(prompts, &audience, p)
                }))
                .await
                {
                    Ok(r) => r,
                    Err(e) => {
                        // The answer may have been lost after the server committed: a sync tells.
                        if Box::pin(c.sync()).await.is_ok() && rotated_since(&before, &c) {
                            tracing::info!(
                                code = e.code(),
                                "vault keys rotated; the answer was lost"
                            );
                            vault.save(&c)?;
                            vault.changed(&c);
                            return Ok(Reply::KeysRotated {
                                user_key_epoch: None,
                                vaults: u32::try_from(before.len()).unwrap_or(u32::MAX),
                                items: 0,
                                attachments: 0,
                                attachments_skipped: 0,
                                pastes_need_reset: false,
                                skipped_items: Vec::new(),
                            });
                        }
                        return Err(Box::pin(vault.note_error(&c, &e)).await);
                    }
                };
                tracing::info!(
                    vaults = r.vaults.len(),
                    items = r.items,
                    attachments = r.attachments,
                    retries = r.retries,
                    "vault keys rotated"
                );
                vault.save(&c)?;
                vault.changed(&c);
                Ok(Reply::KeysRotated {
                    user_key_epoch: None,
                    vaults: u32::try_from(r.vaults.len()).unwrap_or(u32::MAX),
                    items: r.items as u64,
                    attachments: r.attachments as u64,
                    attachments_skipped: r.attachments_skipped as u64,
                    pastes_need_reset: false,
                    skipped_items: name_skipped(&c, &r.skipped_items),
                })
            }
            Request::PrepareKeyRotation => {
                require_mp_unlock(vault)?;
                let c = vault.client().await;
                let pr = c.prepare_rotation().map_err(ce)?;
                let kit = SecretField::from_secret_string(&pr.printed());
                let recovery_gen = Some(pr.recovery_gen());
                let user_key_epoch = c.device_state().verifier.current_epoch.map(|e| e + 1);
                *vault
                    .pending_rotation
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = Some(pr);
                Ok(Reply::RecoveryKit {
                    kit,
                    recovery_gen,
                    user_key_epoch,
                })
            }
            Request::ConfirmKeyRotation { check, vault_keys } => {
                let mode = core_rotation(vault_keys).ok_or_else(|| bad("unknown vault keys"))?;
                require_mp_unlock(vault)?;
                let typed = check.into_secret_string().ok_or_else(|| bad("not UTF-8"))?;
                let pr = vault
                    .pending_rotation
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take()
                    .ok_or_else(|| bad("prepare the key rotation first"))?;
                if let Err(e) = kit_matches(&pr.printed(), typed.expose_secret()) {
                    *vault
                        .pending_rotation
                        .lock()
                        .unwrap_or_else(|e| e.into_inner()) = Some(pr);
                    return Err(e);
                }
                Box::pin(vault.confirm_mp_showing(prompts, "rotate the account keys", Vec::new()))
                    .await?;
                let keyless = self.keyless_now(vault).await;
                let mut c = vault.client().await;
                let audience = progress_audience();
                // The slow part (every file) before the step-up, which lasts 5 minutes.
                let prepared = match mode {
                    VaultKeyRotation::Full { attachments: true } => Some(
                        Box::pin(c.prepare_rotation_attachments(&mut |p| {
                            rotation_progress(prompts, &audience, p)
                        }))
                        .await
                        .map_err(ce)?,
                    ),
                    _ => None,
                };
                if let StepUp::Started(r) = Box::pin(self.stepup_or_action(
                    keyless,
                    vault,
                    prompts,
                    &mut c,
                    StepUpPurpose::RotateKeys,
                    None,
                    "approve rotating the account keys",
                ))
                .await?
                {
                    return Ok(*r);
                }
                let epoch_before = c.device_state().verifier.current_epoch;
                let r = match Box::pin(c.commit_rotation_with(
                    pr,
                    typed.expose_secret(),
                    mode,
                    prepared,
                    &mut |p| rotation_progress(prompts, &audience, p),
                ))
                .await
                {
                    Ok(r) => r,
                    Err(e) => {
                        // The answer may have been lost after the server committed: the kit just
                        // typed back would then be the only working one. A sync tells.
                        if Box::pin(c.sync()).await.is_ok()
                            && c.device_state().verifier.current_epoch
                                == epoch_before.map(|e| e + 1)
                        {
                            tracing::info!(
                                code = e.code(),
                                "account keys rotated; the answer was lost"
                            );
                            vault.save(&c)?;
                            vault.changed(&c);
                            return Ok(Reply::KeysRotated {
                                user_key_epoch: c.device_state().verifier.current_epoch,
                                vaults: 0,
                                items: 0,
                                attachments: 0,
                                attachments_skipped: 0,
                                pastes_need_reset: false,
                                skipped_items: Vec::new(),
                            });
                        }
                        let mut err = Box::pin(vault.note_error(&c, &e)).await;
                        err.message = format!(
                            "{} (if the rotation did go through, only the new kit works: keep it \
                             until a sync shows the account keys)",
                            err.message
                        );
                        return Err(err);
                    }
                };
                tracing::info!(
                    items = r.items,
                    attachments = r.attachments,
                    retries = r.retries,
                    "account keys rotated"
                );
                vault.save(&c)?;
                vault.changed(&c);
                let vaults = if mode == VaultKeyRotation::Keep {
                    0
                } else {
                    u32::try_from(c.vault_ids().len()).unwrap_or(u32::MAX)
                };
                Ok(Reply::KeysRotated {
                    user_key_epoch: c.device_state().verifier.current_epoch,
                    vaults,
                    items: r.items as u64,
                    attachments: r.attachments as u64,
                    attachments_skipped: r.attachments_skipped as u64,
                    pastes_need_reset: r.pastes_need_reset(),
                    skipped_items: name_skipped(&c, &r.skipped_items),
                })
            }
            Request::RetryRotationAttachments { items } => {
                // An ordinary item write after the rotation (crypto §24 G11): no step-up.
                let items = items
                    .iter()
                    .map(|i| {
                        Ok((
                            pvault_core::encoding::VaultId::from_b64url(&i.vault)
                                .map_err(|_| bad("bad vault id"))?,
                            super::vault::parse_item(&i.item)?,
                        ))
                    })
                    .collect::<Result<Vec<_>, IpcError>>()?;
                if items.is_empty() {
                    return Err(bad("no items to retry"));
                }
                let mut c = vault.client().await;
                let audience = progress_audience();
                let r = match Box::pin(c.retry_rotation_attachments(&items, &mut |p| {
                    rotation_progress(prompts, &audience, p)
                }))
                .await
                {
                    Ok(r) => r,
                    Err(e) => return Err(Box::pin(vault.note_error(&c, &e)).await),
                };
                tracing::info!(
                    items = r.items,
                    attachments = r.attachments,
                    still_skipped = r.skipped_items.len(),
                    retries = r.retries,
                    "rotation attachments retried"
                );
                vault.save(&c)?;
                vault.changed(&c);
                Ok(Reply::AttachmentsRetried {
                    items: r.items as u64,
                    attachments: r.attachments as u64,
                    skipped_items: name_skipped(&c, &r.skipped_items),
                })
            }
            _ => Err(bad("not a key rotation request")),
        }
    }
}
