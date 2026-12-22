//! Account operations of a signed-in native client: step-ups (api.md §4.9), devices (§4.10),
//! security keys (§4.11), kit regeneration (§4.13), `MP` change (§4.14), policy and user-key
//! rotation (§4.15), restore acknowledgement (§5.2a) and recovery cancel (§4.12).
//!
//! Every operation that needs a YubiKey step-up expects the caller to have done it first:
//! [`Client::begin_stepup`] → CTAP assertion → [`Client::answer_ceremony`], within 5 minutes.

use serde::Serialize;

use super::Client;
use super::ceremony;
use super::device::DeviceSigner;
use super::error::{Error, Result};
use super::http::Call;
use super::state::UnlockKeys;
use super::sync::Mode;
use super::transport::{Method, Transport};
use super::vault_rotation::{
    ProgressFn, ROTATION_RETRIES, RotationAttachments, RotationProgress, Target, VaultKeyRotation,
    check_body, is_conflict, vaults_wire,
};
use super::wire::{
    self, AccountCommitWire, Ceremony, DeviceInfo, HeadWire, SecretB64, SecurityKey, b64, b64_arr,
    to_body,
};
use crate::device::{OpCode, OpTarget, StepUpPurpose};
use crate::encoding::{DeviceId, RecoveryId, encode_b64url};
use crate::kdf::{
    AuthKey, CheckedKdfParams, DEFAULT_M_KIB, DEFAULT_T, Kek, RecoveryKey, kit_self_test,
    new_record_for_signup_or_change,
};
use crate::keys::{BundleKekAd, BundleRecoveryAd, UserKeyBundle};
use crate::manifest::{
    AccountManifestBody, AccountManifestKind, AccountVaultEntry, BundleBlobs, HeadKeys,
    RestorePlan, prepare_restore, sign_account_manifest, sign_key_transition,
};
use crate::rng::OsRng;
use crate::secret::SecretString;

/// SHA-256 of a blob (the manifest's `bundle_*_hash`).
fn sha256(b: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(b).into()
}

/// The result of a committed `MP` change ([`Client::change_master_password`]). The server has the
/// new `KdfParams`, `bundle_kek` and manifest; this device holds the new keys in RAM and the device
/// key re-wrapped in [`Client::device_state`]. Persist that state in every case.
#[derive(Debug)]
#[must_use = "persist the device state even when the sync is pending"]
pub struct MpChanged {
    /// The account head the server reported for the change (`None` if its answer didn't parse;
    /// the change still went through, the next sync shows the head).
    pub head: Option<HeadWire>,
    /// Why the follow-up sync (or the local re-wrap) failed, if it did. `None` = in sync.
    pub sync_error: Option<Error>,
}

impl MpChanged {
    /// `true` when the change is committed but this device hasn't synced since: save the device
    /// state anyway and sync again later.
    pub fn sync_pending(&self) -> bool {
        self.sync_error.is_some()
    }
}

/// A new recovery kit, made but not committed: show [`printed`](Self::printed) to the user, have
/// them type it back, then commit (the kit self-test of crypto §7.4 runs first, CR-8).
pub struct PendingKit {
    kit: RecoveryKey,
    recovery_gen: u32,
    bundle_recovery: Vec<u8>,
}

impl PendingKit {
    /// The printed kit (crypto §7.2).
    pub fn printed(&self) -> SecretString {
        self.kit.to_printed()
    }

    /// Its generation.
    pub fn recovery_gen(&self) -> u32 {
        self.recovery_gen
    }
}

/// A user-key rotation (crypto §9, §5.4) prepared but not committed: a new `UserKeyBundle` and a new
/// kit. Show [`printed`](Self::printed), self-test, commit.
pub struct PendingRotation {
    next: UserKeyBundle,
    kit: PendingKit,
    bundle_kek: Vec<u8>,
    /// The `user_key_epoch` the new bundle is sealed for (its AD binds it).
    epoch: u32,
}

impl PendingRotation {
    /// The new kit, printed.
    pub fn printed(&self) -> SecretString {
        self.kit.printed()
    }

    /// The new kit's `recovery_gen`.
    pub fn recovery_gen(&self) -> u32 {
        self.kit.recovery_gen
    }
}

/// A committed user-key rotation ([`Client::commit_rotation`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotationCommitted {
    /// The new account head.
    pub head: HeadWire,
    /// Whether the server stored the re-sealed paste root (api.md §18.3): `None` when none was sent
    /// (no root, or it couldn't be fetched, verified or re-sealed), `Some(false)` when the server
    /// refused it (another device reset the root meanwhile).
    pub paste_root_stored: Option<bool>,
    /// Items re-sealed by a vault key rotation in the same commit (0 with
    /// [`VaultKeyRotation::Keep`]).
    pub items: usize,
    /// Attachments re-encrypted.
    pub attachments: usize,
    /// Items whose attachments were left as they were (details this reader can't re-encode).
    pub attachments_skipped: usize,
    /// Those items, named (crypto §24 G11, OC-15).
    pub skipped_items: Vec<super::SkippedAttachments>,
    /// How many times the rotation was rebuilt after a concurrent commit.
    pub retries: u32,
}

impl RotationCommitted {
    /// Tell the user "pastes need a reset" (api.md §18.3): the server kept a root sealed to the old
    /// user key, which no device can open any more.
    pub fn pastes_need_reset(&self) -> bool {
        self.paste_root_stored == Some(false)
    }
}

/// A restore prepared from a full fresh read (crypto §5.5 step 1): show
/// [`lost_changes`](Self::lost_changes) and [`lost_vault_changes`](Self::lost_vault_changes), let the
/// owner type `RESTORE`, do the `restore` step-up, then [`Client::acknowledge_restore`].
pub struct PendingRestore {
    plan: RestorePlan,
    bundle: UserKeyBundle,
    bundle_kek: Vec<u8>,
    bundle_recovery: Vec<u8>,
}

impl PendingRestore {
    /// Account changes this device saw that the restore drops.
    pub fn lost_changes(&self) -> u64 {
        self.plan.lost_changes()
    }

    /// Vault changes this device saw that the restore drops.
    pub fn lost_vault_changes(&self) -> u64 {
        self.plan.lost_vault_changes()
    }

    /// The restored head's seq and time ("the server is at change N from &lt;date&gt;").
    pub fn restored_head(&self) -> (u64, u64) {
        let b = self.plan.restored_head().body();
        (b.seq, b.created_at_ms)
    }
}

impl<T: Transport, S: DeviceSigner> Client<T, S> {
    // --- step-up ----------------------------------------------------------------------------------

    /// `POST /v1/stepup/begin` (api.md §4.9). `target` is required for `revoke` (device id),
    /// `key_remove` (credential id; also excluded from the assertion) and `recover_cancel`
    /// (recovery id), absent otherwise. Run the assertion on the returned ceremony and post it with
    /// [`answer_ceremony`](Self::answer_ceremony).
    ///
    /// The ceremony is checked before it is returned (crypto §8.2, IP-9 weakness 1, D97): its
    /// `challenge` must be the one derived from the server's `stepup_nonce`, this `purpose` and
    /// `target`, and this device's account and device ids
    /// ([`check_stepup_options`](crate::device::check_stepup_options)); otherwise
    /// [`Error::StepUpMismatch`] and nothing is asserted.
    ///
    /// For `key_remove` the ceremony's `allowCredentials` must also be non-empty and must not name
    /// the key being removed (D97 review F3,
    /// [`check_key_remove_credentials`](crate::device::check_key_remove_credentials)); the
    /// downgrade, where the last key removes itself, uses
    /// [`begin_downgrade_stepup`](Self::begin_downgrade_stepup) instead.
    pub async fn begin_stepup(
        &mut self,
        purpose: StepUpPurpose,
        target: Option<&[u8]>,
    ) -> Result<Ceremony> {
        self.begin_stepup_with(purpose, target, false).await
    }

    /// The `key_remove` step-up of the keyed → keyless downgrade (crypto §26.6): the last key
    /// `credential_id` removes itself, so the ceremony's `allowCredentials` must be exactly that
    /// key. Checked like [`begin_stepup`](Self::begin_stepup) otherwise. Only the explicit
    /// downgrade flow calls this (D97 review F3).
    pub async fn begin_downgrade_stepup(&mut self, credential_id: &[u8]) -> Result<Ceremony> {
        self.begin_stepup_with(StepUpPurpose::KeyRemove, Some(credential_id), true)
            .await
    }

    async fn begin_stepup_with(
        &mut self,
        purpose: StepUpPurpose,
        target: Option<&[u8]>,
        downgrade: bool,
    ) -> Result<Ceremony> {
        #[derive(Serialize)]
        struct B {
            purpose: &'static str,
            #[serde(skip_serializing_if = "Option::is_none")]
            target: Option<String>,
            #[serde(skip_serializing_if = "Option::is_none")]
            exclude_credential_id: Option<String>,
        }
        #[derive(serde::Deserialize)]
        struct R {
            ceremony: Ceremony,
        }
        #[derive(serde::Deserialize)]
        struct N {
            #[serde(default)]
            stepup_nonce: Option<String>,
        }
        #[derive(serde::Deserialize)]
        struct RN {
            ceremony: N,
        }
        self.ensure_fresh().await?;
        let t = target.map(encode_b64url);
        let exclude = (matches!(purpose, StepUpPurpose::KeyRemove) && !downgrade)
            .then(|| t.clone())
            .flatten();
        let v: serde_json::Value = self
            .call_json(
                Call::post("/v1/stepup/begin").json(&B {
                    purpose: purpose.name(),
                    target: t,
                    exclude_credential_id: exclude,
                })?,
                "stepup",
            )
            .await?;
        let r: R = serde_json::from_value(v.clone()).map_err(|_| Error::Protocol("stepup"))?;
        let n: RN = serde_json::from_value(v).map_err(|_| Error::Protocol("stepup"))?;
        // crypto §8.2 (IP-9 weakness 1, D97): recompute the challenge from what this client asked
        // for, so the touch can't be collected for another operation.
        let nonce = match n.ceremony.stepup_nonce.as_deref() {
            Some(s) => Some(
                crate::encoding::decode_b64url_array::<32>(s.trim_end_matches('='))
                    .map_err(|_| Error::Protocol("stepup nonce"))?,
            ),
            None => None,
        };
        if r.ceremony.kind != "stepup" || r.ceremony.purpose.as_deref() != Some(purpose.name()) {
            return Err(Error::StepUpMismatch);
        }
        crate::device::check_stepup_options(
            &r.ceremony.options,
            nonce.as_ref(),
            purpose,
            target.unwrap_or(&[]),
            &self.device_state().account_id,
            &self.device_state().device_id,
        )
        .map_err(|_| Error::StepUpMismatch)?;
        // D97 review F3: a key removal's touch comes from another key, except the downgrade's.
        if purpose == StepUpPurpose::KeyRemove {
            crate::device::check_key_remove_credentials(
                &r.ceremony.options,
                target.unwrap_or(&[]),
                downgrade,
            )
            .map_err(|_| Error::StepUpMismatch)?;
        } else if downgrade {
            return Err(Error::StepUpMismatch);
        }
        Ok(r.ceremony)
    }

    // --- devices ----------------------------------------------------------------------------------

    /// `GET /v1/devices` (native apps only).
    pub async fn devices(&self) -> Result<Vec<DeviceInfo>> {
        self.call_json(Call::get("/v1/devices"), "devices").await
    }

    /// Revokes a device (api.md §4.10, device-op `0x01`). Another device needs the `revoke`
    /// step-up for its id first; this device's own id is a sign-out and needs none (see
    /// [`logout`](Self::logout)).
    pub async fn revoke_device(&mut self, device_id: DeviceId, reason: Option<&str>) -> Result<()> {
        #[derive(Serialize)]
        struct B<'a> {
            #[serde(skip_serializing_if = "Option::is_none")]
            reason: Option<&'a str>,
        }
        self.ensure_fresh().await?;
        self.op_call(
            Method::Post,
            &format!("/v1/devices/{device_id}/revoke"),
            to_body(&B { reason })?,
            OpCode::RevokeDevice,
            OpTarget::Device(device_id),
        )
        .await?;
        Ok(())
    }

    /// `PATCH /v1/devices/{id} {name}` (api.md §4.10): renames a device of the account (native
    /// apps). Returns the updated device.
    pub async fn rename_device(&mut self, device_id: DeviceId, name: &str) -> Result<DeviceInfo> {
        #[derive(Serialize)]
        struct B<'a> {
            name: &'a str,
        }
        self.ensure_fresh().await?;
        self.call_json(
            Call::new(Method::Patch, format!("/v1/devices/{device_id}")).json(&B { name })?,
            "device",
        )
        .await
    }

    // --- security keys ----------------------------------------------------------------------------

    /// `GET /v1/security-keys`.
    pub async fn security_keys(&self) -> Result<Vec<SecurityKey>> {
        self.call_json(Call::get("/v1/security-keys"), "security keys")
            .await
    }

    /// `POST /v1/security-keys/begin {auth_key}` + device-op `0x02` (api.md §4.11): needs the
    /// `key_add` step-up (skipped while the account is `needs_security_keys`) and an `mp` session.
    /// Run `makeCredential` on the returned ceremony (UV/PIN, credProtect 3, the platform's origin),
    /// then [`finish_key_add`](Self::finish_key_add).
    pub async fn begin_key_add(&mut self) -> Result<Ceremony> {
        self.begin_key_add_with(false).await
    }

    /// The bound key add (D88 chain of trust, crypto §8.2): `security-keys/begin` **without** a
    /// step-up first; then the registration, a `key_add` step-up made for SHA-256 of the returned
    /// ceremony's challenge and the registration's `authData` ([`key_add_stepup_target`]), and
    /// `finish`, which consumes the
    /// step-up and answers the key with its evidence `event_id`.
    pub async fn begin_key_add_bound(&mut self) -> Result<Ceremony> {
        self.begin_key_add_with(true).await
    }

    async fn begin_key_add_with(&mut self, bound: bool) -> Result<Ceremony> {
        #[derive(Serialize)]
        struct B<'a> {
            auth_key: SecretB64<'a>,
            #[serde(skip_serializing_if = "core::ops::Not::not")]
            bound: bool,
        }
        #[derive(serde::Deserialize)]
        struct R {
            ceremony: Ceremony,
        }
        self.ensure_fresh().await?;
        let body = to_body(&B {
            auth_key: SecretB64(self.auth_key()?.expose_secret()),
            bound,
        })?;
        let r = self
            .op_call(
                Method::Post,
                "/v1/security-keys/begin",
                body,
                OpCode::SecurityKeyBegin,
                OpTarget::None,
            )
            .await?;
        Ok(wire::parse::<R>(&r.body, "key begin")?.ceremony)
    }

    /// Posts the new key's registration, checks that **this** key answered (api.md §4.5, TM-R53;
    /// [`Error::RegistrationMismatch`] otherwise, and nothing is finished), then
    /// `security-keys/finish` (device-op `0x03`).
    pub async fn finish_key_add(
        &mut self,
        ceremony: &Ceremony,
        credential: &serde_json::Value,
        nickname: &str,
    ) -> Result<SecurityKey> {
        #[derive(Serialize)]
        struct B<'a> {
            ceremony_id: &'a str,
            nickname: &'a str,
        }
        let (registered, _) =
            ceremony::register(&self.transport, &self.config, ceremony, credential).await?;
        self.ensure_fresh().await?;
        let r = self
            .op_call(
                Method::Post,
                "/v1/security-keys/finish",
                to_body(&B {
                    ceremony_id: &ceremony.ceremony_id,
                    nickname,
                })?,
                OpCode::SecurityKeyFinish,
                OpTarget::None,
            )
            .await?;
        let key: SecurityKey = wire::parse(&r.body, "key finish")?;
        if key.credential_id != registered.credential_id {
            return Err(Error::RegistrationMismatch);
        }
        Ok(key)
    }

    /// The handoff variant of [`finish_key_add`](Self::finish_key_add) (api.md §4.5, Android Auth
    /// Tab / Custom Tab): the `/ceremony` page posted the registration, so the app `GET`s the
    /// ceremony ([`ceremony_status`](Self::ceremony_status)) and shows `registered.model` and
    /// `registered.credential_fingerprint`; the user confirms they match what the page showed. This
    /// re-reads the ceremony, refuses unless it is satisfied by the key with exactly
    /// `confirmed_fingerprint` ([`Error::RegistrationMismatch`]), then `security-keys/finish`
    /// (device-op `0x03`) and checks the server added that same key.
    pub async fn finish_key_add_handoff(
        &mut self,
        ceremony: &Ceremony,
        confirmed_fingerprint: &str,
        nickname: &str,
    ) -> Result<SecurityKey> {
        #[derive(Serialize)]
        struct B<'a> {
            ceremony_id: &'a str,
            nickname: &'a str,
        }
        let st = ceremony::status(&self.transport, &self.config, ceremony).await?;
        let registered = match st.registered {
            Some(r) if st.satisfied && r.credential_fingerprint == confirmed_fingerprint => r,
            _ => return Err(Error::RegistrationMismatch),
        };
        self.ensure_fresh().await?;
        let r = self
            .op_call(
                Method::Post,
                "/v1/security-keys/finish",
                to_body(&B {
                    ceremony_id: &ceremony.ceremony_id,
                    nickname,
                })?,
                OpCode::SecurityKeyFinish,
                OpTarget::None,
            )
            .await?;
        let key: SecurityKey = wire::parse(&r.body, "key finish")?;
        if key.credential_id != registered.credential_id {
            return Err(Error::RegistrationMismatch);
        }
        Ok(key)
    }

    /// `GET /v1/ceremonies/{id}` (api.md §4.5): `satisfied`, and for a satisfied registration the
    /// key that answered (`registered`). Used by the handoff flows (Android) to show the user what
    /// the `/ceremony` page registered.
    pub async fn ceremony_status(&self, ceremony: &Ceremony) -> Result<super::CeremonyStatus> {
        ceremony::status(&self.transport, &self.config, ceremony).await
    }

    /// `DELETE /v1/security-keys/{id} {auth_key}` + device-op `0x04` (api.md §4.11): needs the
    /// `key_remove` step-up for exactly this key, answered by **another** key.
    pub async fn remove_key(&mut self, credential_id: &[u8]) -> Result<()> {
        self.remove_key_event(credential_id).await.map(|_| ())
    }

    /// [`remove_key`](Self::remove_key), returning the account event's id when the server names
    /// one (`{event_id}`): the `key_remove` evidence event bound to this key (IP-9 weakness 3,
    /// D97), which the remover writes into the key entry's `removed_evidence`; or, when the last key
    /// removed itself, the downgrade to keyless (crypto §26.6; IP-4, orchestrator decision
    /// 2026-11-25), which also goes into the signed record's `loosened_by_action`.
    pub async fn remove_key_event(&mut self, credential_id: &[u8]) -> Result<Option<[u8; 16]>> {
        #[derive(Serialize)]
        struct B<'a> {
            auth_key: SecretB64<'a>,
        }
        self.ensure_fresh().await?;
        let body = to_body(&B {
            auth_key: SecretB64(self.auth_key()?.expose_secret()),
        })?;
        self.op_call(
            Method::Delete,
            &format!("/v1/security-keys/{}", encode_b64url(credential_id)),
            body,
            OpCode::SecurityKeyDelete,
            OpTarget::Credential(credential_id.to_vec()),
        )
        .await
        .map(|r| event_id_of(&r.body))
    }

    /// `PATCH /v1/security-keys/{id} {nickname}` (api.md §4.11, an `mp` session).
    pub async fn rename_security_key(
        &mut self,
        credential_id: &[u8],
        nickname: &str,
    ) -> Result<()> {
        #[derive(Serialize)]
        struct B<'a> {
            nickname: &'a str,
        }
        self.ensure_fresh().await?;
        self.call(
            Call::new(
                Method::Patch,
                format!("/v1/security-keys/{}", encode_b64url(credential_id)),
            )
            .json(&B { nickname })?,
        )
        .await?;
        Ok(())
    }

    // --- MP change (§4.14) ------------------------------------------------------------------------

    /// A new `KdfParams` record for an `MP` change or KDF upgrade (fresh salt, never below the
    /// current record, crypto §9), carrying the new password's strength rule: the effective floor
    /// ([`new_mp_min_bits`](Self::new_mp_min_bits)) and the account name. Run
    /// `derive_auth_key_and_kek(new_mp, &record)` on a blocking thread (it refuses a weak `MP`,
    /// [`crate::kdf::KdfError::WeakMasterPassword`]; [`CheckedKdfParams::new_mp_strength`] gives
    /// the message first), then [`change_master_password`](Self::change_master_password).
    pub fn new_kdf_record(&self, m_kib: Option<u32>, t: Option<u32>) -> Result<CheckedKdfParams> {
        let current = self.keys()?.kdf;
        Ok(new_record_for_signup_or_change(
            &self.device.account_id,
            m_kib.unwrap_or(DEFAULT_M_KIB),
            t.unwrap_or(DEFAULT_T),
            Some(&current),
            &mut OsRng,
        )?
        .with_new_mp_rule(self.new_mp_min_bits(), &self.device.username))
    }

    /// The strength floor of a new master password for this account (install-policy §3.2 option
    /// 7): this build's floor raised by the signed account policy's `mp_min_bits`, of the record
    /// this device accepted and of the stored one (a raise needs no evidence, so the stored record
    /// counts as soon as it is synced; a value outside the option's range is ignored, as in
    /// [`crate::policy::effective`]).
    pub fn new_mp_min_bits(&self) -> u32 {
        let remembered = self.effective_policy(None, None).mp_min_bits;
        let stored = match self.account_policy_raw() {
            Ok(Some(Ok(p))) => {
                crate::policy::effective(&crate::policy::COMPILED, Some(&p), None, None).mp_min_bits
            }
            _ => 0,
        };
        remembered
            .max(stored)
            .max(crate::strength::compiled_min_bits_u32())
    }

    /// `POST /v1/account/password` + device-op `0x05` (api.md §4.14): needs an `mp` session, the
    /// `AuthKey` of this unlock and the `mp_change` step-up. `bundle_kek` is re-sealed under the new
    /// `KEK`; the manifest commits to the new record and blob. Every other session ends; this one
    /// continues with the new keys (and the software device key is re-wrapped under the new `KEK`).
    ///
    /// `Err` means the change did **not** take effect. Once the server accepted it, this returns
    /// `Ok` even when the follow-up sync fails ([`MpChanged::sync_pending`]): the caller must then
    /// still persist [`device_state`](Self::device_state) (it holds the re-wrapped device key),
    /// or the next `MP` unlock fails with both passwords (review P3A-6), and sync again later.
    pub async fn change_master_password(
        &mut self,
        record: &CheckedKdfParams,
        new_auth_key: AuthKey,
        new_kek: Kek,
    ) -> Result<MpChanged> {
        #[derive(Serialize)]
        struct B<'a> {
            current_auth_key: SecretB64<'a>,
            #[serde(with = "b64_arr")]
            kdf_params: [u8; 29],
            auth_key: SecretB64<'a>,
            #[serde(with = "b64")]
            bundle_kek: Vec<u8>,
            #[serde(with = "b64")]
            account_manifest: Vec<u8>,
        }
        if record.account_id() != &self.device.account_id {
            return Err(crate::kdf::KdfError::AccountIdChanged.into());
        }
        super::setup::require_new_mp_rule(record, self.new_mp_min_bits())?;
        self.ensure_fresh().await?;
        let kdf2 = *record.params();
        let a = self.account()?;
        let bundle_kek = a.bundle.seal_kek(
            &new_kek,
            &BundleKekAd {
                account_id: self.device.account_id,
                user_key_epoch: a.user_key_epoch,
                kdf_params: kdf2,
            },
            &mut OsRng,
        )?;
        let mut body = self.next_account_body()?;
        body.kdf_params = kdf2.to_bytes();
        body.bundle_kek_hash = sha256(&bundle_kek);
        let m = sign_account_manifest(
            &body,
            a.bundle.user_sign_kp(),
            &BundleBlobs {
                bundle_kek: &bundle_kek,
                bundle_recovery: &a.bundle_recovery,
            },
        )?;
        let bytes = to_body(&B {
            current_auth_key: SecretB64(self.auth_key()?.expose_secret()),
            kdf_params: kdf2.to_bytes(),
            auth_key: SecretB64(new_auth_key.expose_secret()),
            bundle_kek: bundle_kek.to_vec(),
            account_manifest: m.bytes().to_vec(),
        })?;
        let r = self
            .op_call(
                Method::Post,
                "/v1/account/password",
                bytes,
                OpCode::AccountPassword,
                OpTarget::None,
            )
            .await?;
        // The server accepted the change: from here on nothing returns `Err` (P3A-6).
        self.keys = Some(UnlockKeys {
            kdf: kdf2,
            kek: new_kek,
            auth_key: Some(new_auth_key),
        });
        // The signer re-wraps under a key it was just handed; it doesn't fail for a key that
        // unlocked it. If it ever did, the old blob would stay, so say so instead of hiding it.
        let wrap = self.store_key_blob();
        let head = wire::parse::<HeadWire>(&r.body, "password");
        let sync = self.sync().await;
        let sync_error = wrap
            .err()
            .or_else(|| head.as_ref().err().cloned())
            .or(sync.err());
        Ok(MpChanged {
            head: head.ok(),
            sync_error,
        })
    }

    // --- recovery kit (§4.13) ---------------------------------------------------------------------

    /// Makes a new kit at `recovery_gen + 1` and seals the bundle under it. Nothing is sent.
    pub fn prepare_kit_regen(&self) -> Result<PendingKit> {
        let a = self.account()?;
        let gen_next = a.head.body().recovery_gen + 1;
        new_kit(
            &a.bundle,
            self.device.account_id,
            a.user_key_epoch,
            gen_next,
        )
    }

    /// Self-tests `typed_kit` against `pending` (crypto §7.4) and commits it:
    /// `POST /v1/account/recovery-kit` + device-op `0x06`, after the `kit_regen` step-up. An open
    /// recovery becomes `superseded`.
    pub async fn commit_kit_regen(
        &mut self,
        pending: PendingKit,
        typed_kit: &str,
    ) -> Result<HeadWire> {
        #[derive(Serialize)]
        struct B<'a> {
            auth_key: SecretB64<'a>,
            recovery_auth_key: SecretB64<'a>,
            #[serde(with = "b64")]
            bundle_recovery: Vec<u8>,
            #[serde(with = "b64")]
            account_manifest: Vec<u8>,
        }
        self.ensure_fresh().await?;
        let a = self.account()?;
        let acct = self.device.account_id;
        self_test(&pending, typed_kit, acct, a.user_key_epoch, &a.bundle)?;
        let mut body = self.next_account_body()?;
        body.recovery_gen = pending.recovery_gen;
        body.bundle_recovery_hash = sha256(&pending.bundle_recovery);
        let m = sign_account_manifest(
            &body,
            a.bundle.user_sign_kp(),
            &BundleBlobs {
                bundle_kek: &a.bundle_kek,
                bundle_recovery: &pending.bundle_recovery,
            },
        )?;
        let rak = pending.kit.auth_key(&acct, pending.recovery_gen);
        let bytes = to_body(&B {
            auth_key: SecretB64(self.auth_key()?.expose_secret()),
            recovery_auth_key: SecretB64(rak.expose_secret()),
            bundle_recovery: pending.bundle_recovery.clone(),
            account_manifest: m.bytes().to_vec(),
        })?;
        let r = self
            .op_call(
                Method::Post,
                "/v1/account/recovery-kit",
                bytes,
                OpCode::RecoveryKit,
                OpTarget::None,
            )
            .await?;
        let h = wire::parse(&r.body, "recovery kit")?;
        self.sync().await?;
        Ok(h)
    }

    // --- policy, rotation (§4.15) -----------------------------------------------------------------

    /// `POST /v1/account/policy {auth_key, mp_max_age_s}` + device-op `0x07` + step-up `policy`
    /// (`mp` session; range 1 h – 30 d).
    pub async fn set_policy(&mut self, mp_max_age_s: i64) -> Result<i64> {
        self.set_policy_event(mp_max_age_s).await.map(|(v, _)| v)
    }

    /// The keyed loosening's evidence (IP-4, orchestrator decision 2026-11-25): row 26 after a
    /// `policy` step-up made **for `params_hash`** (the intended record's, [`Client::begin_stepup`]
    /// with that target), re-posting the account's `mp_max_age_s`. The device-op target is the same
    /// hash; the server stores it in the evidence event, whose id it answers.
    pub async fn set_policy_bound(
        &mut self,
        mp_max_age_s: i64,
        params_hash: [u8; 32],
    ) -> Result<Option<[u8; 16]>> {
        #[derive(Serialize)]
        struct B<'a> {
            auth_key: SecretB64<'a>,
            mp_max_age_s: i64,
            params_hash: String,
        }
        self.ensure_fresh().await?;
        let bytes = to_body(&B {
            auth_key: SecretB64(self.auth_key()?.expose_secret()),
            mp_max_age_s,
            params_hash: encode_b64url(&params_hash),
        })?;
        let r = self
            .op_call(
                Method::Post,
                "/v1/account/policy",
                bytes,
                OpCode::AccountPolicy,
                OpTarget::ParamsHash(params_hash),
            )
            .await?;
        Ok(event_id_of(&r.body))
    }

    /// [`set_policy`](Self::set_policy), with the `event_id` the server answers after a `policy`
    /// step-up (keyed accounts, D88 / api.md §19.4): the evidence a loosened signed record names in
    /// `loosened_by_action`.
    pub async fn set_policy_event(&mut self, mp_max_age_s: i64) -> Result<(i64, Option<[u8; 16]>)> {
        #[derive(Serialize)]
        struct B<'a> {
            auth_key: SecretB64<'a>,
            mp_max_age_s: i64,
        }
        #[derive(serde::Deserialize)]
        struct R {
            mp_max_age_s: i64,
        }
        self.ensure_fresh().await?;
        let bytes = to_body(&B {
            auth_key: SecretB64(self.auth_key()?.expose_secret()),
            mp_max_age_s,
        })?;
        let r = self
            .op_call(
                Method::Post,
                "/v1/account/policy",
                bytes,
                OpCode::AccountPolicy,
                OpTarget::None,
            )
            .await?;
        Ok((
            wire::parse::<R>(&r.body, "policy")?.mp_max_age_s,
            event_id_of(&r.body),
        ))
    }

    /// Prepares a user-key rotation (crypto §9, §5.4): a new `UserKeyBundle` at epoch + 1 sealed
    /// under this unlock's `KEK`, and a new kit at `recovery_gen + 1` (every rotation makes one).
    pub fn prepare_rotation(&self) -> Result<PendingRotation> {
        let a = self.account()?;
        let k = self.keys()?;
        let acct = self.device.account_id;
        let next = UserKeyBundle::generate(&mut OsRng)?;
        let epoch = a.user_key_epoch + 1;
        let bundle_kek = next.seal_kek(
            &k.kek,
            &BundleKekAd {
                account_id: acct,
                user_key_epoch: epoch,
                kdf_params: k.kdf,
            },
            &mut OsRng,
        )?;
        let kit = new_kit(&next, acct, epoch, a.head.body().recovery_gen + 1)?;
        Ok(PendingRotation {
            next,
            kit,
            bundle_kek: bundle_kek.to_vec(),
            epoch,
        })
    }

    /// Self-tests the new kit and commits the rotation: every grant re-sealed to the new KEM key,
    /// one vault manifest per vault signed by the new key at `signer_epoch = e + 1`, and the kind
    /// 0x01 account manifest signed by both keys with every checkpoint at the new vault heads.
    /// `POST /v1/account/rotate-keys` + device-op `0x09` after the `rotate_keys` step-up. The vault
    /// keys stay as they are ([`VaultKeyRotation::Keep`]); see
    /// [`commit_rotation_with`](Self::commit_rotation_with).
    pub async fn commit_rotation(
        &mut self,
        pending: PendingRotation,
        typed_kit: &str,
    ) -> Result<RotationCommitted> {
        self.commit_rotation_with(
            pending,
            typed_kit,
            VaultKeyRotation::Keep,
            None,
            &mut |_| {},
        )
        .await
    }

    /// A user-key rotation (as [`commit_rotation`](Self::commit_rotation)) combined with a vault key
    /// rotation of every vault in the same `rotate-keys` transaction (crypto §9: the full compromise
    /// response combines a user-key rotation with a full vault key rotation; api.md §4.15). With
    /// `Light`/`Full` every vault gets a new `VaultKey` at `vault_key_epoch + 1` sealed to the new
    /// user key, and every record is re-sealed at `revision + 1`. On a concurrent commit it syncs and
    /// rebuilds (same new user keys and kit), at most [`ROTATION_RETRIES`] times.
    pub async fn commit_rotation_with(
        &mut self,
        pending: PendingRotation,
        typed_kit: &str,
        vault_keys: VaultKeyRotation,
        prepared: Option<RotationAttachments>,
        progress: &mut ProgressFn<'_>,
    ) -> Result<RotationCommitted> {
        #[derive(Serialize)]
        struct B<'a, V: Serialize> {
            auth_key: SecretB64<'a>,
            base_seq: u64,
            #[serde(with = "b64")]
            account_manifest: Vec<u8>,
            #[serde(with = "b64")]
            bundle_kek: Vec<u8>,
            #[serde(with = "b64")]
            bundle_recovery: Vec<u8>,
            recovery_auth_key: SecretB64<'a>,
            vaults: Vec<V>,
            /// The paste root re-sealed to the new keys in the same transaction (api.md §18.3).
            #[serde(skip_serializing_if = "Option::is_none")]
            paste_root: Option<super::PasteRootWire>,
        }
        #[derive(serde::Deserialize)]
        struct R {
            head_seq: u64,
            #[serde(with = "b64_arr")]
            head_hash: [u8; 32],
            #[serde(default)]
            paste_root_stored: Option<bool>,
        }
        self.ensure_fresh().await?;
        let acct = self.device.account_id;
        {
            let new_epoch = self.account()?.user_key_epoch + 1;
            self_test(&pending.kit, typed_kit, acct, new_epoch, &pending.next)?;
        }
        if vault_keys != VaultKeyRotation::Keep {
            // A vault key rotation starts from the newest verified state.
            self.sync().await?;
        }
        let mut replaced = prepared.map(|p| p.0).unwrap_or_default();
        let mut retries = 0;
        loop {
            // Carry the paste root over (crypto §23.2, api §18.3 rule): re-fetch and verify it right
            // before the rotation is built. A root this device can't fetch, verify, open or re-seal
            // isn't carried (pastes then need a reset); it never blocks the rotation.
            self.refresh_paste_root_for_rotation().await;
            // crypto §5.4: a kind 0x01 lists every vault.
            let vaults: Vec<crate::encoding::VaultId> =
                self.account()?.vaults.keys().copied().collect();
            if matches!(vault_keys, VaultKeyRotation::Full { attachments: true }) {
                let writable = self.rotatable_vaults()?;
                replaced = self
                    .reencrypt_attachments(&writable, replaced, progress)
                    .await?;
            }
            self.ensure_fresh().await?;
            let a = self.account()?;
            let new_epoch = a.user_key_epoch + 1;
            // The bundle and kit are bound to the epoch they were made for: if another device
            // rotated the user keys meanwhile, committing them would leave a bundle no one can
            // open. Prepare again.
            if new_epoch != pending.epoch
                || a.head.body().recovery_gen + 1 != pending.kit.recovery_gen
            {
                return Err(Error::ConflictRetriesExhausted);
            }
            let npk = pending.next.public_keys();
            let now = self.config.now();
            let target = Target {
                account_id: acct,
                kem_pk: &npk.kem,
                sign: pending.next.user_sign_kp(),
                signer_epoch: new_epoch,
                device_id: self.device.device_id,
                now,
            };
            let plans = self.plan_vaults(&vaults, vault_keys, &replaced, &target, progress)?;
            let mut body = AccountManifestBody::successor(&a.head, self.device.device_id, now);
            body.kind = AccountManifestKind::KeyTransition;
            body.user_key_epoch = new_epoch;
            body.recovery_gen = pending.kit.recovery_gen;
            *body.user_kem_pk = *npk.kem.as_bytes();
            body.user_ed25519_pk = npk.sign.to_bytes();
            body.bundle_kek_hash = sha256(&pending.bundle_kek);
            body.bundle_recovery_hash = sha256(&pending.kit.bundle_recovery);
            body.vaults = plans
                .iter()
                .map(|p| AccountVaultEntry {
                    vault_id: p.vault_id,
                    vault_key_epoch: p.key_epoch,
                    grant_hash: p.grant.hash(),
                    checkpoint: Some(p.manifest.point()),
                })
                .collect();
            body.vaults.sort_by_key(|v| v.vault_id);
            let tm = sign_key_transition(
                &body,
                pending.next.user_sign_kp(),
                a.bundle.user_sign_kp(),
                &BundleBlobs {
                    bundle_kek: &pending.bundle_kek,
                    bundle_recovery: &pending.kit.bundle_recovery,
                },
            )?;
            let paste_root = self.paste_root_for_rotation(&pending.next, new_epoch);
            let rak = pending.kit.kit.auth_key(&acct, pending.kit.recovery_gen);
            let bytes = to_body(&B {
                auth_key: SecretB64(self.auth_key()?.expose_secret()),
                base_seq: a.head.body().seq,
                account_manifest: tm.bytes().to_vec(),
                bundle_kek: pending.bundle_kek.clone(),
                bundle_recovery: pending.kit.bundle_recovery.clone(),
                recovery_auth_key: SecretB64(rak.expose_secret()),
                vaults: vaults_wire(&plans),
                paste_root,
            })?;
            check_body(&bytes)?;
            let items = plans.iter().map(|p| p.puts.len()).sum();
            drop(plans);
            progress(RotationProgress::Committing {
                attempt: retries + 1,
            });
            let res = self
                .op_call(
                    Method::Post,
                    "/v1/account/rotate-keys",
                    bytes,
                    OpCode::RotateKeys,
                    OpTarget::None,
                )
                .await;
            match res {
                Ok(r) => {
                    self.paste_after_rotation();
                    let h: R = wire::parse(&r.body, "rotate keys")?;
                    if h.head_seq != tm.body().seq || h.head_hash != *tm.hash() {
                        return Err(Error::Protocol("rotation head differs from the manifest"));
                    }
                    progress(RotationProgress::Syncing);
                    self.sync().await?;
                    return Ok(RotationCommitted {
                        head: HeadWire {
                            head_seq: h.head_seq,
                            head_hash: h.head_hash,
                        },
                        paste_root_stored: h.paste_root_stored,
                        items,
                        attachments: replaced.attachments,
                        attachments_skipped: replaced.skipped.len(),
                        skipped_items: replaced.skipped,
                        retries,
                    });
                }
                Err(e) if is_conflict(&e) && retries < ROTATION_RETRIES => {
                    retries += 1;
                    self.sync().await?;
                }
                Err(e) if is_conflict(&e) => return Err(Error::ConflictRetriesExhausted),
                Err(e) => return Err(e),
            }
        }
    }

    // --- restore (§5.2a) --------------------------------------------------------------------------

    /// After a sync refused a restored server (`rollback`) while `GET /v1/meta` shows
    /// `restore_pending`: reads everything afresh and prepares the kind 0x02 manifest (crypto §5.5
    /// step 1). Refuses `restore_not_needed` when this device isn't ahead of the restored state.
    pub async fn prepare_restore(&mut self) -> Result<PendingRestore> {
        self.require_session()?;
        self.ensure_fresh().await?;
        let j = self.sync_root(true).await?;
        let f = self.fetch(j, &Mode::Full, &self.device.verifier).await?;
        let bundle = self.open_bundle(&f)?;
        let pks = bundle.public_keys();
        let kdf = self.keys()?.kdf;
        let now = self.config.now();
        let plan = f.with_input(HeadKeys::from(&pks), Some(&kdf), now, |i| {
            prepare_restore(self.verifier(), i)
        })?;
        Ok(PendingRestore {
            plan,
            bundle,
            bundle_kek: f.bundle_kek,
            bundle_recovery: f.bundle_recovery,
        })
    }

    /// Commits the restore acknowledgement: the kind 0x02 manifest (`abandoned_*` = this device's
    /// HWM, checkpoints = the restored vault heads), `confirmation` exactly `RESTORE`,
    /// `POST /v1/account/commit` with the `AuthKey` + device-op `0x08`, after the `restore` step-up
    /// (`mp` session). Then syncs through the restore.
    pub async fn acknowledge_restore(
        &mut self,
        pending: PendingRestore,
        confirmation: &str,
    ) -> Result<HeadWire> {
        self.ensure_fresh().await?;
        let body =
            pending
                .plan
                .manifest_body(self.device.device_id, self.config.now(), confirmation)?;
        let m = sign_account_manifest(
            &body,
            pending.bundle.user_sign_kp(),
            &BundleBlobs {
                bundle_kek: &pending.bundle_kek,
                bundle_recovery: &pending.bundle_recovery,
            },
        )?;
        let bytes = to_body(&AccountCommitWire {
            base_seq: m.body().seq - 1,
            account_manifest: m.bytes(),
            vault_creates: Vec::new(),
            vault_deletes: &[],
            auth_key: Some(SecretB64(self.auth_key()?.expose_secret())),
        })?;
        let r = self
            .op_call(
                Method::Post,
                "/v1/account/commit",
                bytes,
                OpCode::AccountCommit,
                OpTarget::None,
            )
            .await?;
        let h = wire::parse(&r.body, "restore commit")?;
        self.account = None;
        self.drop_paste_state();
        self.sync().await?;
        Ok(h)
    }

    // --- recovery cancel (§4.12) ------------------------------------------------------------------

    /// `POST /v1/recover/{id}/cancel` + device-op `0x0A` after the `recover_cancel` step-up for this
    /// recovery id. Afterwards tell the owner to regenerate the kit (§4.13).
    pub async fn cancel_recovery(&mut self, recovery_id: [u8; 16]) -> Result<()> {
        self.ensure_fresh().await?;
        let rid = RecoveryId::from_bytes(recovery_id);
        self.op_call(
            Method::Post,
            &format!("/v1/recover/{}/cancel", encode_b64url(&recovery_id)),
            b"{}".to_vec(),
            OpCode::RecoveryCancel,
            OpTarget::Recovery(rid),
        )
        .await?;
        Ok(())
    }
}

/// A new kit for `bundle` at `(epoch, recovery_gen)`: `bundle_recovery` sealed under its wrap key.
pub(crate) fn new_kit(
    bundle: &UserKeyBundle,
    account_id: crate::encoding::AccountId,
    user_key_epoch: u32,
    recovery_gen: u32,
) -> Result<PendingKit> {
    let kit = RecoveryKey::generate(&mut OsRng)?;
    let bundle_recovery = bundle.seal_recovery(
        &kit.wrap_key(&account_id, recovery_gen),
        &BundleRecoveryAd {
            account_id,
            user_key_epoch,
            recovery_gen,
        },
        &mut OsRng,
    )?;
    Ok(PendingKit {
        kit,
        recovery_gen,
        bundle_recovery: bundle_recovery.to_vec(),
    })
}

/// The kit self-test (crypto §7.4): the typed kit opens the new `bundle_recovery` and yields
/// `expected`'s public keys.
pub(crate) fn self_test(
    pending: &PendingKit,
    typed: &str,
    account_id: crate::encoding::AccountId,
    user_key_epoch: u32,
    expected: &UserKeyBundle,
) -> Result<()> {
    kit_self_test(
        typed,
        &BundleRecoveryAd {
            account_id,
            user_key_epoch,
            recovery_gen: pending.recovery_gen,
        },
        &pending.bundle_recovery,
        &expected.public_keys(),
        None,
    )
    .map_err(|_| Error::KitSelfTest)
}

impl PendingKit {
    pub(crate) fn bundle_recovery(&self) -> &[u8] {
        &self.bundle_recovery
    }

    pub(crate) fn kit(&self) -> &RecoveryKey {
        &self.kit
    }
}

/// `{event_id}` in an answer body, if present (base64url, 16 B).
pub(crate) fn event_id_of(body: &[u8]) -> Option<[u8; 16]> {
    #[derive(serde::Deserialize)]
    struct E {
        event_id: String,
    }
    let e: E = serde_json::from_slice(body).ok()?;
    crate::encoding::decode_b64url_array::<16>(&e.event_id).ok()
}

/// The target of a bound `key_add` step-up (crypto §8.2, D88; orchestrator decision 2026-11-26):
/// `SHA-256(C ‖ authData)`, `C` the registration ceremony's challenge (`options.challenge`,
/// base64url, from `security-keys/begin`) and `authData` that of `credential`, the registration
/// response the step-up vouches for.
pub fn key_add_stepup_target(
    ceremony: &Ceremony,
    credential: &serde_json::Value,
) -> Result<[u8; 32]> {
    let o = ceremony
        .options
        .get("publicKey")
        .unwrap_or(&ceremony.options);
    let ch = o
        .get("challenge")
        .and_then(serde_json::Value::as_str)
        .ok_or(Error::Protocol("registration options without a challenge"))?;
    let raw = crate::encoding::decode_b64url(ch.trim_end_matches('='))
        .map_err(|_| Error::Protocol("registration challenge is not base64url"))?;
    let auth = crate::policy::keys::registration_auth_data(credential)
        .ok_or(Error::Protocol("registration without authenticator data"))?;
    Ok(crate::policy::keys::key_add_target(&raw, &auth))
}
