//! Flows that run before this device has an account state: sign-up (api.md §3), enrolment (§4.4)
//! and recovery start / claim / finish (§4.12). Each ends in a [`Client`].
//!
//! The device's key exists before any of them (a TPM key, or a [`SoftwareSigner`](super::SoftwareSigner)
//! whose seed the platform keeps until it can be wrapped by `KEK`).

use serde::{Deserialize, Serialize};

use super::account::{PendingKit, new_kit, self_test};
use super::auth::{meta, prelogin, session_from};
use super::ceremony;
use super::device::{DeviceSigner, Platform, key_fingerprint_text, sign_login};
use super::error::{Error, Result};
use super::http::{Call, send_json};
use super::items::{entries, personal_settings_item, seal_plain};
use super::keyless::{
    ApprovalSigner, ApprovalState, ApprovalWire, Attestation, PendingApproval, TpmActivation,
    TpmAttestationBegin, approval_key_fields, check_keyless_allowed,
};
use super::state::{DeviceState, SessionToken, UnlockKeys};
use super::transport::Transport;
use super::wire::{
    Ceremony, ClaimWire, DeviceWire, Meta, PutWire, RecoveryStarted, RegisteredKey, SecretB64,
    WithSession, b64, b64_arr,
};
use super::{Client, ClientConfig};
use crate::device::Purpose;
use crate::encoding::{AccountId, DeviceId, ItemId, VaultId, encode_b64url};
use crate::kdf::{
    AuthKey, CheckedKdfParams, DEFAULT_M_KIB, DEFAULT_T, KdfParams, Kek, PreloginCheck,
    RecoveryKey, new_record_for_signup_or_change,
};
use crate::keys::{
    BundleKekAd, BundleRecoveryAd, GrantContext, UserKeyBundle, VaultKey, seal_vault_key_grant,
};
use crate::manifest::{
    AccountManifest, AccountManifestBody, AccountManifestKind, AccountVaultEntry, BundleBlobs,
    HeadBinding, HeadKeys, VaultManifestBody, VerifierState, check_account_head,
    sign_account_manifest, sign_vault_manifest, verify_account_chain,
};
use crate::rng::OsRng;
use crate::secret::SecretString;

/// The flows that set a new master password take only a record made for one
/// ([`CheckedKdfParams::new_mp_min_bits`]) with at least `floor`: its derivation enforced the
/// strength rule (install-policy §3.2 option 7, IP-9 review M1).
pub(crate) fn require_new_mp_rule(record: &CheckedKdfParams, floor: u32) -> Result<()> {
    match record.new_mp_min_bits() {
        Some(b) if b >= floor => Ok(()),
        _ => Err(Error::Protocol(
            "the key-derivation record wasn't made for this new master password",
        )),
    }
}

fn sha256(b: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(b).into()
}

/// A device that isn't enrolled yet: its id, platform, name and key.
pub struct Setup<T, S> {
    transport: T,
    signer: S,
    config: ClientConfig,
    device_id: DeviceId,
    platform: Platform,
    name: String,
    attest: Option<AttestChallenge>,
}

/// What a row-71 attestation challenge is for (api.md §19.3 row 71).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttestPurpose {
    /// `enrol/begin`.
    Enrol,
    /// `signup/begin`.
    Signup,
    /// `recover/start`.
    Recover,
}

impl AttestPurpose {
    /// The wire word.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Enrol => "enrol",
            Self::Signup => "signup",
            Self::Recover => "recover",
        }
    }
}

/// A row-71 attestation challenge (D92 Q-A): the client makes its keys with it (Android:
/// `setAttestationChallenge`) **before** `signup/begin`, `enrol/begin` or `recover/start`, which
/// take it, so every chain carries the challenge of the request that registers its key (crypto
/// §26.11 check 5). Bound to `(account, device, purpose)`; single use; 10 minutes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestChallenge {
    /// The flow it is for.
    pub purpose: AttestPurpose,
    /// The account (a sign-up's is drawn here).
    pub account_id: AccountId,
    /// The device about to be created.
    pub device_id: DeviceId,
    /// The 32 bytes.
    pub challenge: [u8; 32],
    /// Expiry (ms).
    pub expires_at: i64,
}

/// `POST /v1/attestation/challenge {account_id, device_id, purpose}` (row 71, gate only). A
/// sign-up passes `None` for the account: its id is drawn here and the sign-up uses it.
pub async fn attestation_challenge<T: Transport>(
    transport: &T,
    config: &ClientConfig,
    purpose: AttestPurpose,
    account_id: Option<AccountId>,
    device_id: DeviceId,
) -> Result<AttestChallenge> {
    #[derive(Serialize)]
    struct B {
        account_id: AccountId,
        device_id: DeviceId,
        purpose: &'static str,
    }
    #[derive(Deserialize)]
    struct R {
        #[serde(with = "b64_arr")]
        challenge: [u8; 32],
        expires_at: i64,
    }
    let account_id = match account_id {
        Some(a) => a,
        None => AccountId::random(&mut OsRng)?,
    };
    let r: R = send_json(
        transport,
        config,
        Call::post("/v1/attestation/challenge").json(&B {
            account_id,
            device_id,
            purpose: purpose.as_str(),
        })?,
        None,
        "attestation challenge",
    )
    .await?;
    Ok(AttestChallenge {
        purpose,
        account_id,
        device_id,
        challenge: r.challenge,
        expires_at: r.expires_at,
    })
}

/// [`attestation_challenge`] for `username`'s account (enrolment, recovery; its pre-login names
/// the account, checked as crypto §2.3) or a new one (`None`, sign-up), before any key exists.
pub async fn attestation_challenge_for<T: Transport>(
    transport: &T,
    config: &ClientConfig,
    purpose: AttestPurpose,
    username: Option<&str>,
    device_id: DeviceId,
) -> Result<AttestChallenge> {
    let account_id = match username {
        Some(u) => Some(
            *super::auth::prelogin(transport, config, u, None, None)
                .await?
                .params
                .account_id(),
        ),
        None => None,
    };
    attestation_challenge(transport, config, purpose, account_id, device_id).await
}

/// A sign-up in progress (api.md §3): register at least two security keys on
/// [`ceremony`](Self::ceremony), then build the key material and finish.
pub struct SignupFlow {
    signup_id: String,
    setup_token: SecretString,
    account_id: AccountId,
    username: String,
    challenge: [u8; 32],
    /// The current registration ceremony (`None` once the sign-up expired).
    pub ceremony: Option<Ceremony>,
    registered: Vec<RegisteredKey>,
}

impl SignupFlow {
    /// The new account's id.
    pub fn account_id(&self) -> AccountId {
        self.account_id
    }

    /// Keys registered so far (show `model` and `credential_fingerprint` next to each).
    pub fn registered(&self) -> &[RegisteredKey] {
        &self.registered
    }

    /// The sign-up's challenge: the context of a platform attestation (api.md §19 row 68) before
    /// the device has a session.
    pub fn challenge(&self) -> [u8; 32] {
        self.challenge
    }

    /// A fresh `KdfParams` record for the new account (defaults, fresh salt), carrying the new
    /// password's strength rule: this build's floor (a new account has no signed policy yet) and
    /// the account name. Run `derive_auth_key_and_kek(mp, &record)` on a blocking thread: it
    /// refuses a weak `MP` ([`crate::kdf::KdfError::WeakMasterPassword`]; check first with
    /// [`CheckedKdfParams::new_mp_strength`] for the message).
    pub fn new_kdf_record(&self) -> Result<CheckedKdfParams> {
        Ok(new_record_for_signup_or_change(
            &self.account_id,
            DEFAULT_M_KIB,
            DEFAULT_T,
            None,
            &mut OsRng,
        )?
        .with_new_mp_rule(crate::strength::compiled_min_bits_u32(), &self.username))
    }
}

/// The account's key material made at sign-up: the `UserKeyBundle`, `bundle_kek` and the recovery
/// kit. Show [`printed_kit`](Self::printed_kit), have the user type it back, then finish (the
/// self-test runs first, CR-8).
pub struct SignupMaterial {
    bundle: UserKeyBundle,
    kit: PendingKit,
    bundle_kek: Vec<u8>,
    params: KdfParams,
}

impl SignupMaterial {
    /// The printed recovery kit.
    pub fn printed_kit(&self) -> SecretString {
        self.kit.printed()
    }
}

/// An enrolment in progress (api.md §4.4): show [`fingerprint`](Self::fingerprint), run the
/// YubiKey assertion on [`ceremony`](Self::ceremony), then [`Setup::enrol_finish`].
pub struct Enrolment {
    /// The assertion ceremony.
    pub ceremony: Ceremony,
    /// This device's key fingerprint as the server bound it (`"1a2b 3c4d 5e6f 7a8b"`): the ceremony
    /// page shows the same; a mismatch means stop.
    pub fingerprint: String,
    challenge: [u8; 32],
    account_id: AccountId,
    username: String,
    params: KdfParams,
    auth_key: AuthKey,
    kek: Kek,
}

/// A claimed recovery (api.md §4.12): the bundle opened with the kit and the served account chain
/// verified from a fresh state with its head bound to that bundle (crypto §7.3). Show
/// [`head_summary`](Self::head_summary) before the user confirms.
pub struct RecoveryClaim {
    recovery_id: [u8; 16],
    session: SessionToken,
    bundle: UserKeyBundle,
    head: AccountManifest,
    state: VerifierState,
    challenge: [u8; 32],
    account_id: AccountId,
    username: String,
    /// When the claim window ends (ms).
    pub claim_until: i64,
}

impl RecoveryClaim {
    /// The served head: `(seq, created_at_ms, writer_device_id, user_key_epoch)`.
    pub fn head_summary(&self) -> (u64, u64, DeviceId, u32) {
        let b = self.head.body();
        (b.seq, b.created_at_ms, b.writer_device_id, b.user_key_epoch)
    }

    /// A new `KdfParams` record (never below the head's, crypto §9), carrying the new password's
    /// strength rule as at sign-up. The floor is this build's: the signed account policy lives in
    /// the personal vault, which the recovering device can't read before the recovery finished
    /// (IP-9 fix, choice to confirm); later `MP` changes apply the raised floor.
    pub fn new_kdf_record(&self) -> Result<CheckedKdfParams> {
        let current = KdfParams::from_bytes(&self.head.body().kdf_params)?;
        Ok(new_record_for_signup_or_change(
            &self.account_id,
            DEFAULT_M_KIB,
            DEFAULT_T,
            Some(&current),
            &mut OsRng,
        )?
        .with_new_mp_rule(crate::strength::compiled_min_bits_u32(), &self.username))
    }

    /// The recovery's challenge: the context of a platform attestation (api.md §19 row 68) before
    /// the device has a session.
    pub fn challenge(&self) -> [u8; 32] {
        self.challenge
    }

    /// The new kit (`recovery_gen + 1`, always made at recovery, crypto §7.3).
    pub fn prepare_kit(&self) -> Result<PendingKit> {
        let b = self.head.body();
        new_kit(
            &self.bundle,
            self.account_id,
            b.user_key_epoch,
            b.recovery_gen + 1,
        )
    }
}

impl<T: Transport, S: DeviceSigner> Setup<T, S> {
    /// A new device: `device_id` is drawn by the caller (it must stay the same for a recovery's
    /// start and claim), `name` 1–64 characters.
    pub fn new(
        transport: T,
        signer: S,
        config: ClientConfig,
        device_id: DeviceId,
        platform: Platform,
        name: &str,
    ) -> Self {
        Self {
            transport,
            signer,
            config,
            device_id,
            platform,
            name: name.to_owned(),
            attest: None,
        }
    }

    /// Uses a row-71 challenge ([`attestation_challenge`]) the device made its keys with: the
    /// matching `begin` / `start` sends it as `attest_challenge`, and the flow's challenge is then
    /// that value (checked). It must be for this device.
    pub fn with_attest_challenge(mut self, attest: AttestChallenge) -> Result<Self> {
        self.set_attest_challenge(attest)?;
        Ok(self)
    }

    /// [`with_attest_challenge`](Self::with_attest_challenge) in place.
    pub fn set_attest_challenge(&mut self, attest: AttestChallenge) -> Result<()> {
        if attest.device_id != self.device_id {
            return Err(Error::Protocol("attestation challenge of another device"));
        }
        self.attest = Some(attest);
        Ok(())
    }

    /// The row-71 challenge for `purpose` and `account_id`, base64url, when this setup has one
    /// (another account's or purpose's is a caller error).
    fn attest_for(&self, purpose: AttestPurpose, account_id: &AccountId) -> Result<Option<String>> {
        match &self.attest {
            None => Ok(None),
            Some(a) if a.purpose == purpose && a.account_id == *account_id => {
                Ok(Some(encode_b64url(&a.challenge)))
            }
            Some(_) => Err(Error::Protocol(
                "attestation challenge of another account or flow",
            )),
        }
    }

    /// The flow's challenge must be the row-71 one when it was sent.
    fn check_flow_challenge(&self, sent: bool, got: &[u8; 32]) -> Result<()> {
        match &self.attest {
            Some(a) if sent && a.challenge != *got => Err(Error::Protocol(
                "the flow's challenge isn't the attestation challenge",
            )),
            _ => Ok(()),
        }
    }

    /// The device id.
    pub fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// This device's key fingerprint (api.md §4.4).
    pub fn fingerprint(&self) -> String {
        key_fingerprint_text(&self.signer.public_key())
    }

    /// `GET /v1/meta` (`signup_open`, `restore_pending`).
    pub async fn meta(&self) -> Result<Meta> {
        meta(&self.transport, &self.config).await
    }

    /// Pre-login for `username` (api.md §4.1) with the crypto §2.3 checks (a fresh device has no
    /// remembered record).
    pub async fn prelogin(&self, username: &str) -> Result<PreloginCheck> {
        prelogin(&self.transport, &self.config, username, None, None).await
    }

    fn device_wire(&self) -> DeviceWire {
        DeviceWire {
            device_id: self.device_id,
            name: self.name.clone(),
            platform: self.platform.as_str().to_owned(),
            sign_alg: self.signer.sign_alg().code(),
            sign_pk: self.signer.public_key(),
        }
    }

    fn device_state(&self, username: &str, account_id: AccountId) -> DeviceState {
        DeviceState::new(
            username,
            account_id,
            self.device_id,
            self.platform,
            &self.name,
            self.signer.sign_alg(),
            self.signer.public_key(),
        )
    }

    fn into_client(
        self,
        mut device: DeviceState,
        session: SessionToken,
        keys: UnlockKeys,
    ) -> Result<Client<T, S>> {
        if let Some(blob) =
            self.signer
                .wrapped_for_storage(&keys.kek, &device.account_id, &device.device_id)?
        {
            device.device_key_blob = Some(blob);
        }
        let mut c = Client::new(self.transport, self.signer, self.config, device);
        c.session = Some(session);
        c.keys = Some(keys);
        Ok(c)
    }

    // --- sign-up (§3) -----------------------------------------------------------------------------

    /// `POST /v1/signup/begin {setup_token, account_id, username, device}` (native apps only). The
    /// account id is drawn here.
    pub async fn signup_begin(
        &self,
        setup_token: &SecretString,
        username: &str,
    ) -> Result<SignupFlow> {
        self.signup_begin_as(setup_token, username, false).await
    }

    /// `signup/begin` with `keyless: true` (D100 F2, api.md §19.1): the server starts no
    /// security-key ceremony (so it needs no FIDO metadata), and the flow finishes only as a keyless
    /// sign-up. A build without keyless mode refuses it here (`KeylessNotAllowed`), and an answer
    /// that carries a ceremony anyway is refused (`Protocol`).
    pub async fn signup_begin_keyless(
        &self,
        setup_token: &SecretString,
        username: &str,
    ) -> Result<SignupFlow> {
        if !crate::policy::COMPILED.allow_keyless {
            return Err(Error::KeylessNotAllowed);
        }
        self.signup_begin_as(setup_token, username, true).await
    }

    async fn signup_begin_as(
        &self,
        setup_token: &SecretString,
        username: &str,
        keyless: bool,
    ) -> Result<SignupFlow> {
        #[derive(Serialize)]
        struct B<'a> {
            setup_token: SecretB64Str<'a>,
            account_id: AccountId,
            username: &'a str,
            device: DeviceWire,
            #[serde(skip_serializing_if = "Option::is_none")]
            attest_challenge: Option<String>,
            #[serde(skip_serializing_if = "std::ops::Not::not")]
            keyless: bool,
        }
        #[derive(Deserialize)]
        struct R {
            signup_id: String,
            #[serde(with = "b64_arr")]
            challenge: [u8; 32],
            /// Absent for a keyless sign-up (`keyless: true`, D100 F2).
            #[serde(default)]
            ceremony: Option<Ceremony>,
        }
        let account_id = match &self.attest {
            Some(a) if a.purpose == AttestPurpose::Signup => a.account_id,
            _ => AccountId::random(&mut OsRng)?,
        };
        let attest_challenge = self.attest_for(AttestPurpose::Signup, &account_id)?;
        let sent = attest_challenge.is_some();
        let r: R = send_json(
            &self.transport,
            &self.config,
            Call::post("/v1/signup/begin").json(&B {
                setup_token: SecretB64Str(setup_token.expose_secret()),
                account_id,
                username,
                device: self.device_wire(),
                attest_challenge,
                keyless,
            })?,
            None,
            "signup begin",
        )
        .await?;
        self.check_flow_challenge(sent, &r.challenge)?;
        if keyless && r.ceremony.is_some() {
            return Err(Error::Protocol(
                "a keyless sign-up got a security-key ceremony",
            ));
        }
        // A sign-up without a ceremony can only make a keyless account (api §19.1 row 3): a build
        // without keyless mode refuses it itself (install-policy §1), not only by the header.
        if r.ceremony.is_none() && !crate::policy::COMPILED.allow_keyless {
            return Err(Error::KeylessNotAllowed);
        }
        Ok(SignupFlow {
            signup_id: r.signup_id,
            setup_token: setup_token.clone_secret(),
            account_id,
            username: username.to_owned(),
            challenge: r.challenge,
            ceremony: r.ceremony,
            registered: Vec::new(),
        })
    }

    /// Posts one key's registration on the flow's ceremony (`makeCredential` with UV/PIN,
    /// credProtect 3 and [`Platform::ceremony_origin`]), checks that **this** key answered
    /// (TM-R53), and moves the flow to the next ceremony. Ask the user to unplug the first key
    /// before the second.
    pub async fn signup_register(
        &self,
        flow: &mut SignupFlow,
        credential: &serde_json::Value,
    ) -> Result<RegisteredKey> {
        let c = flow
            .ceremony
            .as_ref()
            .ok_or(Error::Protocol("sign-up expired"))?;
        let (key, answer) =
            ceremony::register(&self.transport, &self.config, c, credential).await?;
        flow.registered.push(key.clone());
        flow.ceremony = answer.next;
        Ok(key)
    }

    /// The key material (crypto §2, §3, §7): a new `UserKeyBundle` sealed under `kek` and a new kit.
    pub fn signup_material(
        &self,
        flow: &SignupFlow,
        record: &CheckedKdfParams,
        kek: &Kek,
    ) -> Result<SignupMaterial> {
        if record.account_id() != &flow.account_id {
            return Err(crate::kdf::KdfError::AccountIdChanged.into());
        }
        require_new_mp_rule(record, crate::strength::compiled_min_bits_u32())?;
        let params = *record.params();
        let bundle = UserKeyBundle::generate(&mut OsRng)?;
        let bundle_kek = bundle.seal_kek(
            kek,
            &BundleKekAd {
                account_id: flow.account_id,
                user_key_epoch: 1,
                kdf_params: params,
            },
            &mut OsRng,
        )?;
        let kit = new_kit(&bundle, flow.account_id, 1, 1)?;
        Ok(SignupMaterial {
            bundle,
            kit,
            bundle_kek: bundle_kek.to_vec(),
            params,
        })
    }

    /// Self-tests `typed_kit` and finishes the sign-up (`POST /v1/signup/finish`): the first vault
    /// (`vault_name`, its `vault_settings` item, a real grant), both manifests, the device
    /// signature. Checks the server's `security_keys` against the keys this flow registered.
    /// `nicknames` follow registration order.
    #[allow(clippy::too_many_arguments)]
    pub async fn signup_finish(
        self,
        flow: SignupFlow,
        material: SignupMaterial,
        typed_kit: &str,
        auth_key: AuthKey,
        kek: Kek,
        vault_name: &str,
        nicknames: &[&str],
    ) -> Result<(Client<T, S>, VaultId)> {
        if flow.registered.is_empty() {
            return Err(Error::Protocol("sign-up without a registered security key"));
        }
        self.signup_finish_inner(
            flow, material, typed_kit, auth_key, kek, vault_name, nicknames, None,
        )
        .await
    }

    /// Keyless sign-up (crypto §26.8, api.md §19.1 row 3): `signup/finish` with **no** security key,
    /// from a native device with a hardware key, registering its approval key (and the platform
    /// `attestation`, crypto §26.11). The new personal vault's `vault_settings` carries the signed
    /// `account_policy` with `security_mode = keyless`. Refused before sending when this build
    /// doesn't allow keyless mode or the device key isn't P-256, or when keys were registered on
    /// the flow (use [`signup_finish`](Self::signup_finish) then).
    #[allow(clippy::too_many_arguments)]
    pub async fn signup_finish_keyless(
        self,
        flow: SignupFlow,
        material: SignupMaterial,
        typed_kit: &str,
        auth_key: AuthKey,
        kek: Kek,
        vault_name: &str,
        approval_key: &dyn ApprovalSigner,
        attestation: Option<Attestation>,
    ) -> Result<(Client<T, S>, VaultId)> {
        check_keyless_allowed(self.signer.sign_alg())?;
        if !flow.registered.is_empty() {
            return Err(Error::Protocol("keyless sign-up with registered keys"));
        }
        self.signup_finish_inner(
            flow,
            material,
            typed_kit,
            auth_key,
            kek,
            vault_name,
            &[],
            Some((approval_key, attestation)),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn signup_finish_inner(
        self,
        flow: SignupFlow,
        material: SignupMaterial,
        typed_kit: &str,
        auth_key: AuthKey,
        kek: Kek,
        vault_name: &str,
        nicknames: &[&str],
        keyless: Option<(&dyn ApprovalSigner, Option<Attestation>)>,
    ) -> Result<(Client<T, S>, VaultId)> {
        #[derive(Serialize)]
        struct Nick<'a> {
            #[serde(with = "b64")]
            credential_id: Vec<u8>,
            nickname: &'a str,
        }
        #[derive(Serialize)]
        struct Vault<'a> {
            vault_id: VaultId,
            #[serde(with = "b64")]
            grant: Vec<u8>,
            #[serde(with = "b64")]
            vault_manifest: Vec<u8>,
            puts: Vec<PutWire<'a>>,
        }
        #[derive(Serialize)]
        struct B<'a> {
            signup_id: &'a str,
            setup_token: SecretB64Str<'a>,
            #[serde(with = "b64_arr")]
            kdf_params: [u8; 29],
            auth_key: SecretB64<'a>,
            recovery_auth_key: SecretB64<'a>,
            #[serde(with = "b64")]
            bundle_kek: Vec<u8>,
            #[serde(with = "b64")]
            bundle_recovery: Vec<u8>,
            #[serde(with = "b64")]
            user_kem_pk: Vec<u8>,
            #[serde(with = "b64_arr")]
            user_ed25519_pk: [u8; 32],
            #[serde(with = "b64")]
            account_manifest: Vec<u8>,
            vault: Vault<'a>,
            key_nicknames: Vec<Nick<'a>>,
            #[serde(with = "b64_arr")]
            challenge: [u8; 32],
            #[serde(with = "b64_arr")]
            device_sig: [u8; 64],
            #[serde(flatten, skip_serializing_if = "Option::is_none")]
            keyless: Option<super::keyless::ApprovalKeyFields>,
        }
        #[derive(Deserialize)]
        struct R {
            session: super::wire::SessionWire,
            #[serde(default)]
            security_keys: Vec<RegisteredKey>,
        }
        let acct = flow.account_id;
        self_test(&material.kit, typed_kit, acct, 1, &material.bundle)?;
        let now = self.config.now();
        let pks = material.bundle.public_keys();
        let vault_id = VaultId::random(&mut OsRng)?;
        let vk = VaultKey::random(&mut OsRng)?;
        let grant = seal_vault_key_grant(
            &vk,
            &pks.kem,
            &GrantContext {
                vault_id,
                recipient_account_id: acct,
                vault_key_epoch: 1,
            },
            &mut OsRng,
        )?;
        // crypto §26.8: a keyless account starts with the signed record saying so (revision 1).
        let first_policy = keyless.as_ref().map(|_| {
            crate::policy::AccountPolicy::with_mode(crate::policy::SecurityMode::Keyless, now)
        });
        let settings = match &first_policy {
            None => personal_settings_item(vault_name, now)?,
            Some(p) => super::items::personal_settings_item_with_policy(vault_name, now, p)?,
        };
        let rec = seal_plain(&vk, 1, vault_id, ItemId::random(&mut OsRng)?, 1, &settings)?;
        let vm = sign_vault_manifest(
            &VaultManifestBody {
                vault_id,
                seq: 1,
                prev_hash: [0; 32],
                vault_key_epoch: 1,
                signer_epoch: 1,
                writer_device_id: self.device_id,
                created_at_ms: now,
                items: entries(core::iter::once(&rec))?,
            },
            material.bundle.user_sign_kp(),
        )?;
        let bundle_recovery = material.kit.bundle_recovery().to_vec();
        let am = sign_account_manifest(
            &AccountManifestBody {
                kind: AccountManifestKind::Normal,
                account_id: acct,
                seq: 1,
                prev_hash: [0; 32],
                user_key_epoch: 1,
                recovery_gen: 1,
                kdf_params: material.params.to_bytes(),
                user_kem_pk: Box::new(*pks.kem.as_bytes()),
                user_ed25519_pk: pks.sign.to_bytes(),
                bundle_kek_hash: sha256(&material.bundle_kek),
                bundle_recovery_hash: sha256(&bundle_recovery),
                writer_device_id: self.device_id,
                created_at_ms: now,
                abandoned: None,
                vaults: vec![AccountVaultEntry {
                    vault_id,
                    vault_key_epoch: 1,
                    grant_hash: grant.hash(),
                    checkpoint: None,
                }],
            },
            material.bundle.user_sign_kp(),
            &BundleBlobs {
                bundle_kek: &material.bundle_kek,
                bundle_recovery: &bundle_recovery,
            },
        )?;
        let sig = sign_login(
            &self.signer,
            Purpose::Signup,
            flow.challenge,
            acct,
            self.device_id,
            Some(&auth_key),
        )
        .await?;
        let rak = material.kit.kit().auth_key(&acct, 1);
        let keyless = match keyless {
            None => None,
            Some((approval, attestation)) => Some(
                approval_key_fields(
                    approval,
                    flow.challenge,
                    acct,
                    self.device_id,
                    &self.signer,
                    attestation,
                )
                .await?,
            ),
        };
        let body = B {
            signup_id: &flow.signup_id,
            setup_token: SecretB64Str(flow.setup_token.expose_secret()),
            kdf_params: material.params.to_bytes(),
            auth_key: SecretB64(auth_key.expose_secret()),
            recovery_auth_key: SecretB64(rak.expose_secret()),
            bundle_kek: material.bundle_kek.clone(),
            bundle_recovery: bundle_recovery.clone(),
            user_kem_pk: pks.kem.as_bytes().to_vec(),
            user_ed25519_pk: pks.sign.to_bytes(),
            account_manifest: am.bytes().to_vec(),
            vault: Vault {
                vault_id,
                grant: grant.as_bytes().to_vec(),
                vault_manifest: vm.bytes().to_vec(),
                puts: vec![PutWire {
                    record: &rec,
                    attachment_ids: None,
                }],
            },
            key_nicknames: flow
                .registered
                .iter()
                .zip(nicknames)
                .map(|(k, n)| Nick {
                    credential_id: k.credential_id.clone(),
                    nickname: n,
                })
                .collect(),
            challenge: flow.challenge,
            device_sig: sig,
            keyless,
        };
        let r: R = send_json(
            &self.transport,
            &self.config,
            Call::post("/v1/signup/finish").json(&body)?,
            None,
            "signup finish",
        )
        .await?;
        drop(body);
        // Who answered (api.md §4.5): exactly the keys this flow registered.
        let mut ours: Vec<&[u8]> = flow
            .registered
            .iter()
            .map(|k| k.credential_id.as_slice())
            .collect();
        let mut theirs: Vec<&[u8]> = r
            .security_keys
            .iter()
            .map(|k| k.credential_id.as_slice())
            .collect();
        ours.sort();
        theirs.sort();
        if ours != theirs {
            return Err(Error::RegistrationMismatch);
        }
        let mut device = self.device_state(&flow.username, acct);
        if let Some(p) = &first_policy {
            device.remembered_policy = Some(
                crate::policy::RememberedPolicy {
                    revision: 1,
                    hash: p.record_hash(),
                    values: p.clone(),
                }
                .to_bytes(),
            );
        }
        let session = session_from(r.session)?;
        let keys = UnlockKeys {
            kdf: material.params,
            kek,
            auth_key: Some(auth_key),
        };
        Ok((self.into_client(device, session, keys)?, vault_id))
    }

    // --- enrolment (§4.4) -------------------------------------------------------------------------

    /// `POST /v1/enrol/begin {account_id, auth_key, device}` with the keys derived from
    /// [`prelogin`](Self::prelogin)'s record. Checks the server bound this device's key (its
    /// fingerprint).
    pub async fn enrol_begin(
        &self,
        username: &str,
        record: &CheckedKdfParams,
        auth_key: AuthKey,
        kek: Kek,
    ) -> Result<Enrolment> {
        #[derive(Serialize)]
        struct B<'a> {
            account_id: AccountId,
            auth_key: SecretB64<'a>,
            device: DeviceWire,
            #[serde(skip_serializing_if = "Option::is_none")]
            attest_challenge: Option<String>,
        }
        #[derive(Deserialize)]
        struct R {
            ceremony: Ceremony,
            #[serde(with = "b64_arr")]
            challenge: [u8; 32],
            fingerprint: String,
        }
        let account_id = *record.account_id();
        let attest_challenge = self.attest_for(AttestPurpose::Enrol, &account_id)?;
        let sent = attest_challenge.is_some();
        let r: R = send_json(
            &self.transport,
            &self.config,
            Call::post("/v1/enrol/begin").json(&B {
                account_id,
                auth_key: SecretB64(auth_key.expose_secret()),
                device: self.device_wire(),
                attest_challenge,
            })?,
            None,
            "enrol begin",
        )
        .await?;
        self.check_flow_challenge(sent, &r.challenge)?;
        if r.fingerprint != self.fingerprint() {
            return Err(Error::Protocol("enrolment bound another device key"));
        }
        Ok(Enrolment {
            ceremony: r.ceremony,
            fingerprint: r.fingerprint,
            challenge: r.challenge,
            account_id,
            username: username.to_owned(),
            params: *record.params(),
            auth_key,
            kek,
        })
    }

    /// `POST /v1/enrol/begin` for either account mode (api.md §19.1 row 10): a keyed account
    /// answers with a ceremony ([`EnrolStart::Ceremony`], continue as after
    /// [`enrol_begin`](Self::enrol_begin)); a keyless one with an approval
    /// ([`EnrolStart::Approval`]): show its code on this device only, poll
    /// [`approval_state`](Self::approval_state) every 2 s, then
    /// [`enrol_finish_approved`](Self::enrol_finish_approved). A build without keyless mode refuses
    /// an approval answer ([`Error::KeylessNotAllowed`], install-policy.md §3.1).
    pub async fn enrol_start(
        &self,
        username: &str,
        record: &CheckedKdfParams,
        auth_key: AuthKey,
        kek: Kek,
    ) -> Result<EnrolStart> {
        #[derive(Serialize)]
        struct B<'a> {
            account_id: AccountId,
            auth_key: SecretB64<'a>,
            device: DeviceWire,
            #[serde(skip_serializing_if = "Option::is_none")]
            attest_challenge: Option<String>,
        }
        #[derive(Deserialize)]
        struct R {
            #[serde(default)]
            ceremony: Option<Ceremony>,
            #[serde(default)]
            approval: Option<ApprovalWire>,
            #[serde(with = "b64_arr")]
            challenge: [u8; 32],
            fingerprint: String,
        }
        let account_id = *record.account_id();
        let attest_challenge = self.attest_for(AttestPurpose::Enrol, &account_id)?;
        let sent = attest_challenge.is_some();
        let r: R = send_json(
            &self.transport,
            &self.config,
            Call::post("/v1/enrol/begin").json(&B {
                account_id,
                auth_key: SecretB64(auth_key.expose_secret()),
                device: self.device_wire(),
                attest_challenge,
            })?,
            None,
            "enrol begin",
        )
        .await?;
        self.check_flow_challenge(sent, &r.challenge)?;
        if r.fingerprint != self.fingerprint() {
            return Err(Error::Protocol("enrolment bound another device key"));
        }
        match (r.ceremony, r.approval) {
            (Some(ceremony), None) => Ok(EnrolStart::Ceremony(Enrolment {
                ceremony,
                fingerprint: r.fingerprint,
                challenge: r.challenge,
                account_id,
                username: username.to_owned(),
                params: *record.params(),
                auth_key,
                kek,
            })),
            (None, Some(a)) => {
                if !crate::policy::COMPILED.allow_keyless {
                    return Err(Error::KeylessNotAllowed);
                }
                let approval = a.into_pending(r.challenge, &self.fingerprint())?;
                Ok(EnrolStart::Approval(KeylessEnrolment {
                    approval,
                    account_id,
                    username: username.to_owned(),
                    params: *record.params(),
                    auth_key,
                    kek,
                }))
            }
            _ => Err(Error::Protocol(
                "enrol begin: neither a ceremony nor an approval",
            )),
        }
    }

    /// `GET /v1/approvals/{id}/state` (row 65), polled every 2 s while the owner types the code.
    pub async fn approval_state(&self, approval: &PendingApproval) -> Result<ApprovalState> {
        super::keyless::approval_state(&self.transport, &self.config, approval).await
    }

    /// Row 68 before the device has a session: the context is an unused or reserved challenge of
    /// this device (the enrolment's, the sign-up's or the recovery's). Then run
    /// `TPM2_ActivateCredential` and `TPM2_Certify` and pass the [`Attestation::Tpm`] evidence to the
    /// finishing call.
    pub async fn tpm_attestation_begin(&self, req: &TpmAttestationBegin) -> Result<TpmActivation> {
        super::keyless::tpm_attestation_begin(&self.transport, &self.config, req, None).await
    }

    /// Finishes a keyless enrolment once the approval is `approved` (crypto §26.4 step 4):
    /// `enrol/finish` with `approval_id`, a fresh device signature over the reserved challenge, and
    /// for a native device its approval key (made and registered here, covered by the same
    /// approval, §26.5) with the platform `attestation` (§26.11). Extension and web devices pass
    /// `None` for both: they never approve.
    pub async fn enrol_finish_approved(
        self,
        enrolment: KeylessEnrolment,
        approval_key: Option<&dyn ApprovalSigner>,
        attestation: Option<Attestation>,
    ) -> Result<Client<T, S>> {
        #[derive(Serialize)]
        struct B {
            approval_id: crate::encoding::ApprovalId,
            #[serde(with = "b64_arr")]
            challenge: [u8; 32],
            #[serde(with = "b64_arr")]
            device_sig: [u8; 64],
            #[serde(flatten, skip_serializing_if = "Option::is_none")]
            keyless: Option<super::keyless::ApprovalKeyFields>,
        }
        let native = !matches!(self.platform, Platform::Extension | Platform::Web);
        if native {
            check_keyless_allowed(self.signer.sign_alg())?;
            // api §19.1 row 11: a native device registers its approval key with the enrolment.
            if approval_key.is_none() {
                return Err(Error::Protocol(
                    "a native device enrols with its approval key",
                ));
            }
        } else {
            super::keyless::require_keyless_build()?;
        }
        let challenge = enrolment.approval.challenge;
        let keyless = match approval_key {
            None => None,
            Some(a) => Some(
                approval_key_fields(
                    a,
                    challenge,
                    enrolment.account_id,
                    self.device_id,
                    &self.signer,
                    attestation,
                )
                .await?,
            ),
        };
        let sig = sign_login(
            &self.signer,
            Purpose::Enrol,
            challenge,
            enrolment.account_id,
            self.device_id,
            None,
        )
        .await?;
        let r: WithSession = send_json(
            &self.transport,
            &self.config,
            Call::post("/v1/enrol/finish").json(&B {
                approval_id: enrolment.approval.approval_id,
                challenge,
                device_sig: sig,
                keyless,
            })?,
            None,
            "enrol finish",
        )
        .await?;
        let device = self.device_state(&enrolment.username, enrolment.account_id);
        let keys = UnlockKeys {
            kdf: enrolment.params,
            kek: enrolment.kek,
            auth_key: Some(enrolment.auth_key),
        };
        self.into_client(device, session_from(r.session)?, keys)
    }

    /// Posts the YubiKey assertion and `POST /v1/enrol/finish` (device signature, purpose `enrol`).
    /// The new client holds an `mp` session (`web` for a web device) and the keys; sync next.
    pub async fn enrol_finish(
        self,
        enrolment: Enrolment,
        credential: &serde_json::Value,
    ) -> Result<Client<T, S>> {
        ceremony::post(
            &self.transport,
            &self.config,
            &enrolment.ceremony,
            credential,
        )
        .await?;
        self.enrol_complete(enrolment).await
    }

    /// `GET /v1/ceremonies/{id}` (api.md §4.5): the ceremony as the server sees it (`satisfied`,
    /// `fingerprint` of the device being enrolled, `registered` of a satisfied registration).
    pub async fn ceremony_status(&self, ceremony: &Ceremony) -> Result<super::CeremonyStatus> {
        ceremony::status(&self.transport, &self.config, ceremony).await
    }

    /// The handoff variant of [`enrol_finish`](Self::enrol_finish) (api.md §4.5, Android Auth Tab /
    /// Custom Tab): the `/ceremony` page has already posted the assertion, so this checks that the
    /// server shows the ceremony satisfied for **this** device's key fingerprint and then sends
    /// `POST /v1/enrol/finish` (device signature, purpose `enrol`).
    pub async fn enrol_finish_handoff(self, enrolment: Enrolment) -> Result<Client<T, S>> {
        self.enrol_finish_handoff_with(enrolment, None, None).await
    }

    /// [`enrol_finish_handoff`](Self::enrol_finish_handoff) with this device's platform
    /// `attestation` (crypto §26.11: optional on a keyed account, recorded) and optionally its
    /// approval key, both made with the enrolment's challenge (a row-71 one,
    /// [`with_attest_challenge`](Self::with_attest_challenge)).
    pub async fn enrol_finish_handoff_with(
        self,
        enrolment: Enrolment,
        approval_key: Option<&dyn ApprovalSigner>,
        attestation: Option<Attestation>,
    ) -> Result<Client<T, S>> {
        let st = self.ceremony_status(&enrolment.ceremony).await?;
        if !st.satisfied {
            return Err(Error::Protocol("enrolment ceremony not satisfied"));
        }
        // The ceremony must name this device's key: a status without a fingerprint fails closed
        // (IP-9 review L8).
        if st.fingerprint.as_deref() != Some(enrolment.fingerprint.as_str()) {
            return Err(Error::Protocol("enrolment bound another device key"));
        }
        self.enrol_complete_with(enrolment, approval_key, attestation)
            .await
    }

    /// `POST /v1/enrol/finish` once the enrolment ceremony is satisfied.
    async fn enrol_complete(self, enrolment: Enrolment) -> Result<Client<T, S>> {
        self.enrol_complete_with(enrolment, None, None).await
    }

    async fn enrol_complete_with(
        self,
        enrolment: Enrolment,
        approval_key: Option<&dyn ApprovalSigner>,
        attestation: Option<Attestation>,
    ) -> Result<Client<T, S>> {
        #[derive(Serialize)]
        struct B<'a> {
            ceremony_id: &'a str,
            #[serde(with = "b64_arr")]
            challenge: [u8; 32],
            #[serde(with = "b64_arr")]
            device_sig: [u8; 64],
            #[serde(flatten, skip_serializing_if = "Option::is_none")]
            keyless: Option<super::keyless::ApprovalKeyFields>,
            #[serde(skip_serializing_if = "Option::is_none")]
            attestation: Option<Attestation>,
        }
        let (keyless, attestation) = match approval_key {
            Some(a) => (
                Some(
                    approval_key_fields(
                        a,
                        enrolment.challenge,
                        enrolment.account_id,
                        self.device_id,
                        &self.signer,
                        attestation,
                    )
                    .await?,
                ),
                None,
            ),
            None => (None, attestation),
        };
        let sig = sign_login(
            &self.signer,
            Purpose::Enrol,
            enrolment.challenge,
            enrolment.account_id,
            self.device_id,
            None,
        )
        .await?;
        let r: WithSession = send_json(
            &self.transport,
            &self.config,
            Call::post("/v1/enrol/finish").json(&B {
                ceremony_id: &enrolment.ceremony.ceremony_id,
                challenge: enrolment.challenge,
                device_sig: sig,
                keyless,
                attestation,
            })?,
            None,
            "enrol finish",
        )
        .await?;
        let device = self.device_state(&enrolment.username, enrolment.account_id);
        let keys = UnlockKeys {
            kdf: enrolment.params,
            kek: enrolment.kek,
            auth_key: Some(enrolment.auth_key),
        };
        self.into_client(device, session_from(r.session)?, keys)
    }

    // --- recovery (§4.12) -------------------------------------------------------------------------

    async fn recover_start_raw(
        &self,
        account_id: AccountId,
        kit: &RecoveryKey,
        recovery_gen: u32,
        recovery_id: Option<[u8; 16]>,
        hwm: Option<u64>,
    ) -> Result<super::transport::Response> {
        #[derive(Serialize)]
        struct B<'a> {
            account_id: AccountId,
            recovery_auth_key: SecretB64<'a>,
            device: DeviceWire,
            #[serde(skip_serializing_if = "Option::is_none")]
            recovery_id: Option<String>,
            #[serde(skip_serializing_if = "Option::is_none")]
            attest_challenge: Option<String>,
        }
        let rak = kit.auth_key(&account_id, recovery_gen);
        // The row-71 challenge goes with the start only: the claim's device is the start's.
        let attest_challenge = match recovery_id {
            None => self.attest_for(AttestPurpose::Recover, &account_id)?,
            Some(_) => None,
        };
        let call = Call::post("/v1/recover/start").json(&B {
            account_id,
            recovery_auth_key: SecretB64(rak.expose_secret()),
            device: self.device_wire(),
            recovery_id: recovery_id.map(|r| encode_b64url(&r)),
            attest_challenge,
        })?;
        super::http::send(&self.transport, &self.config, call, None, hwm).await
    }

    /// Starts a recovery (api.md §4.12): `account_id` from [`prelogin`](Self::prelogin) of the
    /// account name on the kit, the kit as typed, and the `recovery_gen` printed on it. The server
    /// pushes an alert and starts the 24 h cool-down. Keep the answer, this device's id and key; forget
    /// the kit.
    pub async fn recover_start(
        &self,
        account_id: AccountId,
        typed_kit: &str,
        recovery_gen: u32,
    ) -> Result<RecoveryStarted> {
        let kit = RecoveryKey::parse_printed(typed_kit)?;
        let r = self
            .recover_start_raw(account_id, &kit, recovery_gen, None, None)
            .await?;
        super::wire::parse(&r.body, "recovery start")
    }

    /// Claims a recovery after `not_before` with the kit typed again: opens `bundle_recovery` with
    /// it, verifies the served account chain from a fresh state and binds its head to that bundle
    /// (crypto §7.3). `username` is the account name; `recovery_gen` the one printed on the kit.
    pub async fn recover_claim(
        &self,
        username: &str,
        account_id: AccountId,
        started: &RecoveryStarted,
        typed_kit: &str,
        recovery_gen: u32,
    ) -> Result<RecoveryClaim> {
        let kit = RecoveryKey::parse_printed(typed_kit)?;
        let r = self
            .recover_start_raw(
                account_id,
                &kit,
                recovery_gen,
                Some(started.recovery_id),
                None,
            )
            .await?;
        let c: ClaimWire = super::wire::parse(&r.body, "recovery claim")?;
        let bundle = UserKeyBundle::open_recovery(
            &c.bundle_recovery,
            &kit.wrap_key(&account_id, c.recovery_gen),
            &BundleRecoveryAd {
                account_id,
                user_key_epoch: c.user_key_epoch,
                recovery_gen: c.recovery_gen,
            },
        )?;
        let refs: Vec<&[u8]> = c.chain.iter().map(Vec::as_slice).collect();
        let last_m = *refs.last().ok_or(Error::ClaimInvalid)?;
        let out = verify_account_chain(&VerifierState::new(account_id), &refs, last_m)?;
        let pks = bundle.public_keys();
        check_account_head(
            &out.head,
            &HeadBinding {
                bundle_kek: None,
                bundle_recovery: Some(&c.bundle_recovery),
                public_keys: HeadKeys::from(&pks),
                kdf_params: None,
            },
        )?;
        let hb = out.head.body();
        if hb.seq != c.head_seq
            || hb.user_key_epoch != c.user_key_epoch
            || hb.recovery_gen != c.recovery_gen
        {
            return Err(Error::ClaimInvalid);
        }
        Ok(RecoveryClaim {
            recovery_id: started.recovery_id,
            session: session_from(c.session)?,
            bundle,
            head: out.head,
            state: out.state,
            challenge: c.challenge,
            account_id,
            username: username.to_owned(),
            claim_until: c.claim_until,
        })
    }

    /// Finishes the recovery (`POST /v1/recover/finish`, recovery session): self-tests the new kit,
    /// re-seals the bundle under the new `KEK`, signs the successor manifest (new `KdfParams`,
    /// `recovery_gen + 1`) and the device signature (purpose `recover`). Every other device and
    /// every security key is removed; the account is `needs_security_keys` until two keys are added
    /// ([`Client::begin_key_add`], no step-up in that state).
    pub async fn recover_finish(
        self,
        claim: RecoveryClaim,
        record: &CheckedKdfParams,
        auth_key: AuthKey,
        kek: Kek,
        kit: PendingKit,
        typed_kit: &str,
    ) -> Result<Client<T, S>> {
        self.recover_finish_inner(claim, record, auth_key, kek, kit, typed_kit, None)
            .await
    }

    /// Keyless recovery (crypto §26.8, api.md §19.1 row 30): as
    /// [`recover_finish`](Self::recover_finish) with `keyless: true`, the device's approval key and
    /// its platform `attestation`, so the account stays `active` and keyless instead of
    /// `needs_security_keys`. Refused before sending when this build doesn't allow keyless mode or
    /// the device key isn't P-256. Write the signed `account_policy` (`security_mode = keyless`)
    /// after the first sync ([`Client::write_account_policy`]).
    #[allow(clippy::too_many_arguments)]
    pub async fn recover_finish_keyless(
        self,
        claim: RecoveryClaim,
        record: &CheckedKdfParams,
        auth_key: AuthKey,
        kek: Kek,
        kit: PendingKit,
        typed_kit: &str,
        approval_key: &dyn ApprovalSigner,
        attestation: Option<Attestation>,
    ) -> Result<Client<T, S>> {
        check_keyless_allowed(self.signer.sign_alg())?;
        self.recover_finish_inner(
            claim,
            record,
            auth_key,
            kek,
            kit,
            typed_kit,
            Some((approval_key, attestation)),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn recover_finish_inner(
        self,
        claim: RecoveryClaim,
        record: &CheckedKdfParams,
        auth_key: AuthKey,
        kek: Kek,
        kit: PendingKit,
        typed_kit: &str,
        keyless: Option<(&dyn ApprovalSigner, Option<Attestation>)>,
    ) -> Result<Client<T, S>> {
        #[derive(Serialize)]
        struct B<'a> {
            #[serde(with = "b64_arr")]
            recovery_id: [u8; 16],
            #[serde(with = "b64_arr")]
            kdf_params: [u8; 29],
            auth_key: SecretB64<'a>,
            #[serde(with = "b64")]
            bundle_kek: Vec<u8>,
            recovery_auth_key: SecretB64<'a>,
            #[serde(with = "b64")]
            bundle_recovery: Vec<u8>,
            #[serde(with = "b64")]
            account_manifest: Vec<u8>,
            #[serde(with = "b64_arr")]
            challenge: [u8; 32],
            #[serde(with = "b64_arr")]
            device_sig: [u8; 64],
            #[serde(skip_serializing_if = "core::ops::Not::not")]
            keyless: bool,
            #[serde(flatten, skip_serializing_if = "Option::is_none")]
            approval: Option<super::keyless::ApprovalKeyFields>,
        }
        let acct = claim.account_id;
        if record.account_id() != &acct {
            return Err(crate::kdf::KdfError::AccountIdChanged.into());
        }
        require_new_mp_rule(record, crate::strength::compiled_min_bits_u32())?;
        let hb = claim.head.body();
        if kit.recovery_gen() != hb.recovery_gen + 1 {
            return Err(Error::KitSelfTest);
        }
        self_test(&kit, typed_kit, acct, hb.user_key_epoch, &claim.bundle)?;
        let params = *record.params();
        let bundle_kek = claim.bundle.seal_kek(
            &kek,
            &BundleKekAd {
                account_id: acct,
                user_key_epoch: hb.user_key_epoch,
                kdf_params: params,
            },
            &mut OsRng,
        )?;
        let mut body =
            AccountManifestBody::successor(&claim.head, self.device_id, self.config.now());
        body.recovery_gen = kit.recovery_gen();
        body.kdf_params = params.to_bytes();
        body.bundle_kek_hash = sha256(&bundle_kek);
        body.bundle_recovery_hash = sha256(kit.bundle_recovery());
        let m = sign_account_manifest(
            &body,
            claim.bundle.user_sign_kp(),
            &BundleBlobs {
                bundle_kek: &bundle_kek,
                bundle_recovery: kit.bundle_recovery(),
            },
        )?;
        let sig = sign_login(
            &self.signer,
            Purpose::Recover,
            claim.challenge,
            acct,
            self.device_id,
            Some(&auth_key),
        )
        .await?;
        let rak = kit.kit().auth_key(&acct, kit.recovery_gen());
        let is_keyless = keyless.is_some();
        let approval = match keyless {
            None => None,
            Some((a, attestation)) => Some(
                approval_key_fields(
                    a,
                    claim.challenge,
                    acct,
                    self.device_id,
                    &self.signer,
                    attestation,
                )
                .await?,
            ),
        };
        let token = claim.session.token.as_ref().map(SecretString::clone_secret);
        let r: WithSession = send_json(
            &self.transport,
            &self.config,
            Call::post("/v1/recover/finish").json(&B {
                recovery_id: claim.recovery_id,
                kdf_params: params.to_bytes(),
                auth_key: SecretB64(auth_key.expose_secret()),
                bundle_kek: bundle_kek.to_vec(),
                recovery_auth_key: SecretB64(rak.expose_secret()),
                bundle_recovery: kit.bundle_recovery().to_vec(),
                account_manifest: m.bytes().to_vec(),
                challenge: claim.challenge,
                device_sig: sig,
                keyless: is_keyless,
                approval,
            })?,
            token.as_ref(),
            "recovery finish",
        )
        .await?;
        let mut device = self.device_state(&claim.username, acct);
        device.verifier = claim.state;
        let keys = UnlockKeys {
            kdf: params,
            kek,
            auth_key: Some(auth_key),
        };
        self.into_client(device, session_from(r.session)?, keys)
    }
}

/// What `enrol/begin` answered (api.md §19.1 row 10).
pub enum EnrolStart {
    /// A keyed account: the YubiKey ceremony.
    Ceremony(Enrolment),
    /// A keyless account: an approval by an enrolled device (crypto §26.4).
    Approval(KeylessEnrolment),
}

/// A keyless enrolment waiting for its approval.
pub struct KeylessEnrolment {
    /// The approval: show [`PendingApproval::code`] on this device only.
    pub approval: PendingApproval,
    account_id: AccountId,
    username: String,
    params: KdfParams,
    auth_key: AuthKey,
    kek: Kek,
}

/// A secret text field (the setup token) written through a zeroizing buffer.
struct SecretB64Str<'a>(&'a str);

impl Serialize for SecretB64Str<'_> {
    fn serialize<Ser: serde::Serializer>(
        &self,
        s: Ser,
    ) -> core::result::Result<Ser::Ok, Ser::Error> {
        s.serialize_str(self.0)
    }
}
