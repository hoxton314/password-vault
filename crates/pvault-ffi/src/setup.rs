//! [`SetupSession`]: a device that has no account state yet. Sign-up (api.md §3), enrolment
//! (§4.4) and recovery (§4.12); each ends in a [`VaultClient`].
//!
//! The device key (Secure Enclave / Keystore) exists first; the session keeps one flow at a time.
//! A finishing call that fails leaves the flow consumed: start it again.

use std::sync::Arc;

use pvault_core::client::{
    AttestChallenge, AttestPurpose, ClientConfig, Enrolment, PendingKit, RecoveryClaim,
    RecoveryStarted, Setup, SignupFlow, SignupMaterial,
};
use pvault_core::encoding::{AccountId, DeviceId};
use pvault_core::kdf::{AuthKey, CheckedKdfParams, Kek, derive_auth_key_and_kek};
use pvault_core::rng::OsRng;
use pvault_core::secret::SecretString;
use tokio::sync::Mutex;

use crate::client::{CoreClient, VaultClient};
use crate::error::{PvaultError, Result};
use crate::runtime;
use crate::signer::{DeviceKey, ForeignSigner};
use crate::tools::require_strong;
use crate::transport::{AnyTransport, AppPlatform, ClientInfo, Endpoint};
use crate::types::{
    Ceremony, CeremonyStatusInfo, RegisteredKeyInfo, ServerMeta, credential, parse_id,
    secret_string,
};

/// Keys registered so far are fewer than this: no finish (api.md §3, two-key rule).
const MIN_SIGNUP_KEYS: usize = 2;

enum Flow {
    None,
    Signup {
        flow: Box<SignupFlow>,
        prepared: Option<Box<(SignupMaterial, AuthKey, Kek)>>,
    },
    Enrol {
        enrolment: Box<Enrolment>,
        kek: Kek,
    },
    /// A keyless enrolment waiting for its approval (crypto §26.4).
    KeylessEnrol {
        enrolment: Box<pvault_core::client::KeylessEnrolment>,
        kek: Kek,
    },
    Recovery {
        claim: Box<RecoveryClaim>,
        prepared: Option<Box<(CheckedKdfParams, AuthKey, Kek, PendingKit)>>,
    },
}

struct State {
    flow: Flow,
}

/// A device without an account state: sign-up, enrolment or recovery.
#[derive(uniffi::Object)]
pub struct SetupSession {
    transport: AnyTransport,
    signer: ForeignSigner,
    config: ClientConfig,
    platform: AppPlatform,
    device_id: DeviceId,
    name: String,
    state: Arc<Mutex<State>>,
    /// The row-71 challenge the device made its keys with (D92 Q-A), if any.
    attest: std::sync::Mutex<Option<AttestChallenge>>,
}

impl std::fmt::Debug for SetupSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SetupSession")
            .field("device_id", &self.device_id)
            .finish_non_exhaustive()
    }
}

/// Where a sign-up stands.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SignupStatus {
    /// The new account's id (base64url).
    pub account_id: String,
    /// The next registration to run (`None` once the sign-up expired: start again).
    pub ceremony: Option<Ceremony>,
    /// Keys registered so far, in order (show `model` + `credential_fingerprint`; ask the user to
    /// unplug the first key before the second).
    pub registered: Vec<RegisteredKeyInfo>,
    /// At least two keys: [`SetupSession::signup_prepare`] may follow.
    pub can_finish: bool,
}

fn signup_status(f: &SignupFlow) -> SignupStatus {
    SignupStatus {
        account_id: f.account_id().to_b64url(),
        ceremony: f.ceremony.as_ref().map(Ceremony::from),
        registered: f.registered().iter().cloned().map(Into::into).collect(),
        can_finish: f.registered().len() >= MIN_SIGNUP_KEYS,
    }
}

/// An enrolment's first answer (api.md §19.1 row 10): a ceremony (keyed account) or an approval
/// (keyless account).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct EnrolStartInfo {
    /// Keyed account: the YubiKey ceremony (then [`SetupSession::enrol_finish`] as before).
    pub ceremony: Option<Ceremony>,
    /// Keyless account: the code to show **on this device only**, `ABCD-EFGH`. The owner types it
    /// on an enrolled device; poll [`SetupSession::enrol_approval_state`] every 2 s, then
    /// [`SetupSession::enrol_finish_approved`].
    pub approval_code: Option<String>,
    /// The approval's expiry (ms).
    pub approval_expires_at_ms: Option<i64>,
    /// This device's key fingerprint as the server bound it.
    pub fingerprint: String,
    /// The pre-login saw a record this device didn't know (always true on a new device).
    pub kdf_changed: bool,
}

/// An enrolment waiting for its YubiKey assertion.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct EnrolStatus {
    /// The assertion to run (iOS: native prompt; Android: open `handoff_url`).
    pub ceremony: Ceremony,
    /// This device's key fingerprint as the server bound it. The ceremony page shows the same;
    /// a mismatch means stop.
    pub fingerprint: String,
    /// The pre-login saw a record this device didn't know (always true on a new device).
    pub kdf_changed: bool,
}

/// A started recovery (api.md §4.12). **Persist it** with the device id and the device key until
/// the claim: the claim must come from the same device.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RecoveryStartedInfo {
    /// The account (base64url).
    pub account_id: String,
    /// Recovery id.
    pub recovery_id: Vec<u8>,
    /// Earliest claim (ms): 24 h after the start.
    pub not_before_ms: i64,
    /// Latest claim (ms).
    pub claim_until_ms: i64,
}

/// A claimed recovery: the served account head, to show before the user confirms.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RecoveryClaimInfo {
    /// Head seq.
    pub head_seq: u64,
    /// When it was written (ms).
    pub head_created_at_ms: u64,
    /// The device that wrote it (base64url).
    pub writer_device_id: String,
    /// User-key epoch.
    pub user_key_epoch: u32,
    /// When the claim window ends (ms).
    pub claim_until_ms: i64,
}

/// A row-71 attestation challenge (D92 Q-A; api.md §19.3 row 71), fetched **before** the device
/// key exists: make the device key (and a keyless enrolment's approval key) with
/// `setAttestationChallenge(challenge)`, then a [`SetupSession`] with `device_id` and
/// [`SetupSession::use_attest_challenge`]. Single use, 10 minutes.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AttestChallengeInfo {
    /// `enrol`, `signup` or `recover`.
    pub purpose: String,
    /// The account (base64url; a sign-up's is drawn here).
    pub account_id: String,
    /// The device id to create the session with (16 bytes).
    pub device_id: Vec<u8>,
    /// The challenge (32 bytes).
    pub challenge: Vec<u8>,
    /// Expiry (ms).
    pub expires_at_ms: i64,
}

fn attest_purpose(p: &str) -> Result<AttestPurpose> {
    match p {
        "enrol" => Ok(AttestPurpose::Enrol),
        "signup" => Ok(AttestPurpose::Signup),
        "recover" => Ok(AttestPurpose::Recover),
        _ => Err(PvaultError::bad("purpose is enrol, signup or recover")),
    }
}

impl AttestChallengeInfo {
    fn core(&self) -> Result<AttestChallenge> {
        Ok(AttestChallenge {
            purpose: attest_purpose(&self.purpose)?,
            account_id: parse_id(&self.account_id, "account_id", AccountId::from_b64url)?,
            device_id: DeviceId::from_bytes(
                <[u8; 16]>::try_from(self.device_id.as_slice())
                    .map_err(|_| PvaultError::bad("a device id is 16 bytes"))?,
            ),
            challenge: <[u8; 32]>::try_from(self.challenge.as_slice())
                .map_err(|_| PvaultError::bad("a challenge is 32 bytes"))?,
            expires_at: self.expires_at_ms,
        })
    }
}

/// `POST /v1/attestation/challenge` (row 71) for a new device: `purpose` `enrol` or `recover`
/// with the account's `username` (its pre-login names the account), `signup` without. Draws the
/// device id.
#[uniffi::export]
pub async fn attestation_challenge(
    endpoint: Arc<Endpoint>,
    info: ClientInfo,
    purpose: String,
    username: Option<String>,
) -> Result<AttestChallengeInfo> {
    let config = info.config()?;
    let purpose = attest_purpose(&purpose)?;
    let username = username.map(|u| u.trim().to_owned());
    if (purpose == AttestPurpose::Signup) != username.is_none() {
        return Err(PvaultError::bad(
            "a username goes with enrol and recover, not with signup",
        ));
    }
    let t = endpoint.transport();
    runtime::run(async move {
        let device_id =
            DeviceId::random(&mut OsRng).map_err(|_| PvaultError::internal("no randomness"))?;
        let a = pvault_core::client::attestation_challenge_for(
            &t,
            &config,
            purpose,
            username.as_deref(),
            device_id,
        )
        .await?;
        Ok(AttestChallengeInfo {
            purpose: a.purpose.as_str().to_owned(),
            account_id: a.account_id.to_b64url(),
            device_id: a.device_id.as_bytes().to_vec(),
            challenge: a.challenge.to_vec(),
            expires_at_ms: a.expires_at,
        })
    })
    .await
}

type CoreSetup = Setup<AnyTransport, ForeignSigner>;

impl SetupSession {
    fn setup(&self) -> CoreSetup {
        let mut s = Setup::new(
            self.transport.clone(),
            self.signer.clone(),
            self.config.clone(),
            self.device_id,
            self.platform.core(),
            &self.name,
        );
        let attest = self.attest.lock().ok().and_then(|g| g.clone());
        if let Some(a) = attest {
            // Checked for this device by `use_attest_challenge`.
            let _ = s.set_attest_challenge(a);
        }
        s
    }

    /// Wraps a freshly signed-in core client: sync, then hand it out.
    async fn finish(client: CoreClient, kek: Kek) -> Result<Arc<VaultClient>> {
        let vc = VaultClient::from_core(client);
        {
            let mut g = vc.inner.lock().await;
            // A setup flow sends no boot marker (api.md §4.6): quick unlock waits for the next
            // master-password unlock, so this entry does not count for sealing.
            VaultClient::after_sign_in(&mut g, kek, false).await?;
        }
        Ok(vc)
    }
}

fn wrong_mp(e: pvault_core::client::Error) -> PvaultError {
    if e.is_api("invalid_credentials") {
        PvaultError::wrong("wrong_master_password", "wrong username or master password")
    } else {
        e.into()
    }
}

async fn derive(mp: SecretString, record: CheckedKdfParams) -> Result<(AuthKey, Kek)> {
    Ok(runtime::blocking(move || derive_auth_key_and_kek(&mp, &record)).await??)
}

#[uniffi::export]
impl SetupSession {
    /// A device about to sign up, enrol or recover. `key`: the new device key (made by the app
    /// before, kept after). `device_id`: `None` draws a new one; a recovery claim passes the id
    /// its start used. `device_name`: 1–64 characters (shown in the device list).
    #[uniffi::constructor]
    pub fn new(
        endpoint: Arc<Endpoint>,
        info: ClientInfo,
        device_name: String,
        key: Arc<dyn DeviceKey>,
        device_id: Option<Vec<u8>>,
    ) -> Result<Arc<Self>> {
        let config = info.config()?;
        let signer = ForeignSigner::new(key)?;
        let device_id = match device_id {
            Some(b) => DeviceId::from_bytes(
                <[u8; 16]>::try_from(b.as_slice())
                    .map_err(|_| PvaultError::bad("a device id is 16 bytes"))?,
            ),
            None => {
                DeviceId::random(&mut OsRng).map_err(|_| PvaultError::internal("no randomness"))?
            }
        };
        let n = device_name.trim().chars().count();
        if !(1..=64).contains(&n) {
            return Err(PvaultError::bad("the device name has 1 to 64 characters"));
        }
        Ok(Arc::new(Self {
            transport: endpoint.transport(),
            signer,
            config,
            platform: info.platform,
            device_id,
            name: device_name.trim().to_owned(),
            state: Arc::new(Mutex::new(State { flow: Flow::None })),
            attest: std::sync::Mutex::new(None),
        }))
    }

    /// Uses a row-71 challenge ([`attestation_challenge`]) the device made its keys with: the
    /// matching `signup_begin`, `enrol_begin` / `enrol_start` or `recovery_start` sends it, and the
    /// flow's challenge is then that value (so evidence made with it verifies at the finish).
    /// The session must have been made with its `device_id`.
    pub fn use_attest_challenge(&self, challenge: AttestChallengeInfo) -> Result<()> {
        let a = challenge.core()?;
        if a.device_id != self.device_id {
            return Err(PvaultError::bad(
                "the attestation challenge is for another device id",
            ));
        }
        *self
            .attest
            .lock()
            .map_err(|_| PvaultError::internal("attestation challenge lock"))? = Some(a);
        Ok(())
    }

    /// This device's id (16 bytes): persist it with a started recovery.
    pub fn device_id(&self) -> Vec<u8> {
        self.device_id.as_bytes().to_vec()
    }

    /// This device's key fingerprint (api.md §4.4), shown before the ceremony.
    pub fn fingerprint(&self) -> String {
        self.setup().fingerprint()
    }

    /// `GET /v1/meta` (`signup_open`).
    pub async fn meta(&self) -> Result<ServerMeta> {
        let s = self.setup();
        runtime::run(async move { Ok(s.meta().await?.into()) }).await
    }

    /// `GET /v1/ceremonies/{id}` (the handoff check on Android).
    pub async fn ceremony_status(&self, ceremony: Ceremony) -> Result<CeremonyStatusInfo> {
        let c = ceremony.core()?;
        let s = self.setup();
        runtime::run(async move { Ok(s.ceremony_status(&c).await?.into()) }).await
    }

    /// Drops the flow in progress (and its keys).
    pub async fn cancel(&self) {
        self.state.lock().await.flow = Flow::None;
    }

    // --- sign-up (api.md §3) ------------------------------------------------------------------

    /// Starts a sign-up with the one-time setup token (the owner reads it with `sudo cat` on the
    /// server; it is a secret) and the username. Then register at least two security keys.
    pub async fn signup_begin(
        &self,
        setup_token: String,
        username: String,
    ) -> Result<SignupStatus> {
        let token = secret_string(setup_token);
        let s = self.setup();
        let state = self.state.clone();
        runtime::run(async move {
            let username = username.trim().to_owned();
            let flow = s.signup_begin(&token, &username).await?;
            let st = signup_status(&flow);
            state.lock().await.flow = Flow::Signup {
                flow: Box::new(flow),
                prepared: None,
            };
            Ok(st)
        })
        .await
    }

    /// Posts one key's registration (`credential_json`: the `toJSON()` form of what the native
    /// prompt returned for the current ceremony) and checks that **this** key answered (api.md
    /// §4.5; `registration_mismatch` = start over). Returns the next state.
    pub async fn signup_register_key(&self, credential_json: String) -> Result<SignupStatus> {
        let cred = credential(&credential_json)?;
        let s = self.setup();
        let state = self.state.clone();
        runtime::run(async move {
            let mut st = state.lock().await;
            let Flow::Signup { flow, .. } = &mut st.flow else {
                return Err(PvaultError::bad("no sign-up in progress"));
            };
            s.signup_register(flow, &cred).await?;
            Ok(signup_status(flow))
        })
        .await
    }

    /// Checks the master password (D56 against this build's floor, the username a known word; the
    /// derivation enforces it), derives its keys and makes the
    /// account's key material and recovery kit. Returns the printed kit: a **secret** (show it for
    /// printing / writing down only), which the user types back into
    /// [`signup_finish`](Self::signup_finish).
    pub async fn signup_prepare(&self, master_password: String) -> Result<String> {
        let mp = secret_string(master_password);
        let s = self.setup();
        let state = self.state.clone();
        runtime::run(async move {
            let mut st = state.lock().await;
            let Flow::Signup { flow, prepared } = &mut st.flow else {
                return Err(PvaultError::bad("no sign-up in progress"));
            };
            if flow.registered().len() < MIN_SIGNUP_KEYS {
                return Err(PvaultError::ceremony(
                    "not_enough_keys",
                    "register at least two security keys first",
                ));
            }
            let record = flow.new_kdf_record()?;
            require_strong(&mp, &record)?;
            let (auth_key, kek) = derive(mp, record.clone()).await?;
            let material = s.signup_material(flow, &record, &kek)?;
            let printed = material.printed_kit().expose_secret().to_owned();
            *prepared = Some(Box::new((material, auth_key, kek)));
            Ok(printed)
        })
        .await
    }

    /// Self-tests the typed kit and finishes the sign-up: the first vault `vault_name`, the keys'
    /// nicknames in registration order. Checks the server's key list against the keys this flow
    /// registered. Returns the unlocked client (persist its device state).
    pub async fn signup_finish(
        &self,
        typed_kit: String,
        vault_name: String,
        key_nicknames: Vec<String>,
    ) -> Result<Arc<VaultClient>> {
        let typed = secret_string(typed_kit);
        let s = self.setup();
        let state = self.state.clone();
        runtime::run(async move {
            let flow = std::mem::replace(&mut state.lock().await.flow, Flow::None);
            let Flow::Signup {
                flow,
                prepared: Some(prepared),
                ..
            } = flow
            else {
                return Err(PvaultError::bad("signup_prepare first"));
            };
            let (material, auth_key, kek) = *prepared;
            let session_kek = kek.clone_secret();
            let nicks: Vec<&str> = key_nicknames.iter().map(String::as_str).collect();
            let (client, _) = s
                .signup_finish(
                    *flow,
                    material,
                    typed.expose_secret(),
                    auth_key,
                    kek,
                    vault_name.trim(),
                    &nicks,
                )
                .await?;
            Self::finish(client, session_kek).await
        })
        .await
    }

    // --- enrolment (api.md §4.4) --------------------------------------------------------------

    /// Starts enrolling this device into an existing account: pre-login, Argon2id, then
    /// `enrol/begin` with the master password's `AuthKey`. Run the returned assertion (any of the
    /// account's keys), then [`enrol_finish`](Self::enrol_finish) (iOS) or the handoff and
    /// [`enrol_finish_handoff`](Self::enrol_finish_handoff) (Android).
    pub async fn enrol_begin(
        &self,
        username: String,
        master_password: String,
    ) -> Result<EnrolStatus> {
        let mp = secret_string(master_password);
        let s = self.setup();
        let state = self.state.clone();
        runtime::run(async move {
            let username = username.trim().to_owned();
            let pre = s.prelogin(&username).await?;
            let (auth_key, kek) = derive(mp, pre.params.clone()).await?;
            let keep = kek.clone_secret();
            let e = s
                .enrol_begin(&username, &pre.params, auth_key, kek)
                .await
                .map_err(wrong_mp)?;
            let out = EnrolStatus {
                ceremony: Ceremony::from(&e.ceremony),
                fingerprint: e.fingerprint.clone(),
                kdf_changed: pre.notice != pvault_core::kdf::KdfNotice::Unchanged,
            };
            state.lock().await.flow = Flow::Enrol {
                enrolment: Box::new(e),
                kek: keep,
            };
            Ok(out)
        })
        .await
    }

    /// [`enrol_begin`](Self::enrol_begin) for either account mode: a keyed account answers with a
    /// ceremony, a keyless one with an approval code (crypto §26.4). A build without keyless mode
    /// refuses the approval (`keyless_not_allowed`).
    pub async fn enrol_start(
        &self,
        username: String,
        master_password: String,
    ) -> Result<EnrolStartInfo> {
        let mp = secret_string(master_password);
        let s = self.setup();
        let state = self.state.clone();
        runtime::run(async move {
            let username = username.trim().to_owned();
            let pre = s.prelogin(&username).await?;
            let (auth_key, kek) = derive(mp, pre.params.clone()).await?;
            let keep = kek.clone_secret();
            let kdf_changed = pre.notice != pvault_core::kdf::KdfNotice::Unchanged;
            match s
                .enrol_start(&username, &pre.params, auth_key, kek)
                .await
                .map_err(wrong_mp)?
            {
                pvault_core::client::EnrolStart::Ceremony(e) => {
                    let out = EnrolStartInfo {
                        ceremony: Some(Ceremony::from(&e.ceremony)),
                        approval_code: None,
                        approval_expires_at_ms: None,
                        fingerprint: e.fingerprint.clone(),
                        kdf_changed,
                    };
                    state.lock().await.flow = Flow::Enrol {
                        enrolment: Box::new(e),
                        kek: keep,
                    };
                    Ok(out)
                }
                pvault_core::client::EnrolStart::Approval(e) => {
                    let out = EnrolStartInfo {
                        ceremony: None,
                        approval_code: Some(e.approval.code.display()),
                        approval_expires_at_ms: Some(e.approval.expires_at),
                        fingerprint: e.approval.fingerprint.clone(),
                        kdf_changed,
                    };
                    state.lock().await.flow = Flow::KeylessEnrol {
                        enrolment: Box::new(e),
                        kek: keep,
                    };
                    Ok(out)
                }
            }
        })
        .await
    }

    /// The keyless enrolment's approval state: `waiting`, `approved`, `denied`, `expired`, `used`.
    pub async fn enrol_approval_state(&self) -> Result<String> {
        let s = self.setup();
        let state = self.state.clone();
        runtime::run(async move {
            let g = state.lock().await;
            let Flow::KeylessEnrol { enrolment, .. } = &g.flow else {
                return Err(PvaultError::bad("no keyless enrolment in progress"));
            };
            let st = s.approval_state(&enrolment.approval).await?;
            Ok(crate::keyless::approval_state_name(st))
        })
        .await
    }

    /// Finishes an approved keyless enrolment: `enrol/finish` with the approval, this device's new
    /// approval key (made by the app now; crypto §26.5) and the platform evidence
    /// (`attestation_json`, crypto §26.11; `None` makes the device sign-in only where D84 allows
    /// it). Returns the unlocked client.
    pub async fn enrol_finish_approved(
        &self,
        approval_key: Arc<dyn crate::keyless::ApprovalKey>,
        attestation_json: Option<String>,
    ) -> Result<Arc<VaultClient>> {
        let signer = crate::keyless::ForeignApprovalSigner::new(approval_key)?;
        let att = crate::keyless::attestation(attestation_json)?;
        let s = self.setup();
        let state = self.state.clone();
        runtime::run(async move {
            let flow = std::mem::replace(&mut state.lock().await.flow, Flow::None);
            let Flow::KeylessEnrol { enrolment, kek } = flow else {
                return Err(PvaultError::bad("no keyless enrolment in progress"));
            };
            let client = s
                .enrol_finish_approved(*enrolment, Some(&signer), att)
                .await?;
            Self::finish(client, kek).await
        })
        .await
    }

    /// Posts the assertion the app's native prompt produced and finishes the enrolment. Returns
    /// the unlocked client (persist its device state).
    pub async fn enrol_finish(&self, credential_json: String) -> Result<Arc<VaultClient>> {
        let cred = credential(&credential_json)?;
        let s = self.setup();
        let state = self.state.clone();
        runtime::run(async move {
            let flow = std::mem::replace(&mut state.lock().await.flow, Flow::None);
            let Flow::Enrol { enrolment, kek } = flow else {
                return Err(PvaultError::bad("no enrolment in progress"));
            };
            let client = s.enrol_finish(*enrolment, &cred).await?;
            Self::finish(client, kek).await
        })
        .await
    }

    /// Finishes an enrolment whose assertion the handoff page posted (Android): checks the server
    /// shows it satisfied for this device's key, then `enrol/finish`.
    pub async fn enrol_finish_handoff(&self) -> Result<Arc<VaultClient>> {
        let s = self.setup();
        let state = self.state.clone();
        runtime::run(async move {
            let flow = std::mem::replace(&mut state.lock().await.flow, Flow::None);
            let Flow::Enrol { enrolment, kek } = flow else {
                return Err(PvaultError::bad("no enrolment in progress"));
            };
            let client = s.enrol_finish_handoff(*enrolment).await?;
            Self::finish(client, kek).await
        })
        .await
    }

    /// [`enrol_finish_handoff`](Self::enrol_finish_handoff) with this device's platform evidence
    /// (`attestation_json`, crypto §26.11; recorded on a keyed account) and optionally its approval
    /// key, both made with the enrolment's challenge (the row-71 one from
    /// [`use_attest_challenge`](Self::use_attest_challenge); D92 Q-A).
    pub async fn enrol_finish_handoff_attested(
        &self,
        approval_key: Option<Arc<dyn crate::keyless::ApprovalKey>>,
        attestation_json: Option<String>,
    ) -> Result<Arc<VaultClient>> {
        let signer = approval_key
            .map(crate::keyless::ForeignApprovalSigner::new)
            .transpose()?;
        let att = crate::keyless::attestation(attestation_json)?;
        let s = self.setup();
        let state = self.state.clone();
        runtime::run(async move {
            let flow = std::mem::replace(&mut state.lock().await.flow, Flow::None);
            let Flow::Enrol { enrolment, kek } = flow else {
                return Err(PvaultError::bad("no enrolment in progress"));
            };
            let client = s
                .enrol_finish_handoff_with(
                    *enrolment,
                    signer
                        .as_ref()
                        .map(|k| k as &dyn pvault_core::client::ApprovalSigner),
                    att,
                )
                .await?;
            Self::finish(client, kek).await
        })
        .await
    }

    // --- recovery (api.md §4.12) --------------------------------------------------------------

    /// Starts a recovery with the printed kit (`typed_kit` as typed, `recovery_gen` as printed on
    /// it). The server alerts the owner and a 24 h cool-down starts. Persist the result, this
    /// session's [`device_id`](Self::device_id) and the device key, then claim after
    /// `not_before_ms` from a [`SetupSession`] made with that device id.
    pub async fn recovery_start(
        &self,
        username: String,
        typed_kit: String,
        recovery_gen: u32,
    ) -> Result<RecoveryStartedInfo> {
        let typed = secret_string(typed_kit);
        let s = self.setup();
        runtime::run(async move {
            let pre = s.prelogin(username.trim()).await?;
            let account = *pre.params.account_id();
            let r = s
                .recover_start(account, typed.expose_secret(), recovery_gen)
                .await?;
            Ok(RecoveryStartedInfo {
                account_id: account.to_b64url(),
                recovery_id: r.recovery_id.to_vec(),
                not_before_ms: r.not_before,
                claim_until_ms: r.claim_until,
            })
        })
        .await
    }

    /// Claims a started recovery with the kit typed again: opens the account's recovery bundle and
    /// verifies the served account chain from scratch (crypto §7.3). Show the head before the user
    /// goes on.
    pub async fn recovery_claim(
        &self,
        username: String,
        started: RecoveryStartedInfo,
        typed_kit: String,
        recovery_gen: u32,
    ) -> Result<RecoveryClaimInfo> {
        let typed = secret_string(typed_kit);
        let account = parse_id(&started.account_id, "account_id", AccountId::from_b64url)?;
        let rid = <[u8; 16]>::try_from(started.recovery_id.as_slice())
            .map_err(|_| PvaultError::bad("a recovery id is 16 bytes"))?;
        let s = self.setup();
        let state = self.state.clone();
        runtime::run(async move {
            let st = RecoveryStarted {
                recovery_id: rid,
                not_before: started.not_before_ms,
                claim_until: started.claim_until_ms,
            };
            let claim = s
                .recover_claim(
                    username.trim(),
                    account,
                    &st,
                    typed.expose_secret(),
                    recovery_gen,
                )
                .await?;
            let (seq, at, writer, epoch) = claim.head_summary();
            let info = RecoveryClaimInfo {
                head_seq: seq,
                head_created_at_ms: at,
                writer_device_id: writer.to_b64url(),
                user_key_epoch: epoch,
                claim_until_ms: claim.claim_until,
            };
            state.lock().await.flow = Flow::Recovery {
                claim: Box::new(claim),
                prepared: None,
            };
            Ok(info)
        })
        .await
    }

    /// Sets the new master password (D56 check, Argon2id) and makes the new recovery kit. Returns
    /// the printed new kit (a **secret**, as at sign-up) to type back into
    /// [`recovery_finish`](Self::recovery_finish). The strength check uses the account name given
    /// to [`recovery_claim`](Self::recovery_claim); `username` is kept for the API and not used.
    pub async fn recovery_prepare(
        &self,
        username: String,
        new_master_password: String,
    ) -> Result<String> {
        drop(username);
        let mp = secret_string(new_master_password);
        let state = self.state.clone();
        runtime::run(async move {
            let mut st = state.lock().await;
            let Flow::Recovery { claim, prepared } = &mut st.flow else {
                return Err(PvaultError::bad("recovery_claim first"));
            };
            let record = claim.new_kdf_record()?;
            require_strong(&mp, &record)?;
            let (auth_key, kek) = derive(mp, record.clone()).await?;
            let kit = claim.prepare_kit()?;
            let printed = kit.printed().expose_secret().to_owned();
            *prepared = Some(Box::new((record, auth_key, kek, kit)));
            Ok(printed)
        })
        .await
    }

    /// Self-tests the typed new kit and finishes the recovery: every other device and every
    /// security key is removed and the account is `needs_security_keys` until two keys are added
    /// ([`VaultClient::begin_key_add`], no step-up in that state).
    pub async fn recovery_finish(&self, typed_new_kit: String) -> Result<Arc<VaultClient>> {
        let typed = secret_string(typed_new_kit);
        let s = self.setup();
        let state = self.state.clone();
        runtime::run(async move {
            let flow = std::mem::replace(&mut state.lock().await.flow, Flow::None);
            let Flow::Recovery {
                claim,
                prepared: Some(prepared),
            } = flow
            else {
                return Err(PvaultError::bad("recovery_prepare first"));
            };
            let (record, auth_key, kek, kit) = *prepared;
            let keep = kek.clone_secret();
            let client = s
                .recover_finish(*claim, &record, auth_key, kek, kit, typed.expose_secret())
                .await?;
            Self::finish(client, keep).await
        })
        .await
    }
}
