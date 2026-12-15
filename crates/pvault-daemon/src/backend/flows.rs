//! Flows that run before this device has an account: sign-up (api.md §3), enrolment (§4.4) and
//! recovery (§4.12). Their state lives here between requests; one flow at a time, all in RAM (a
//! daemon restart drops it, and the user starts again).
//!
//! Sign-up: `SignupStart` (D33 check, setup token, Argon2) → `SignupAddSecurityKey` ×2 (PIN, touch,
//! fingerprint confirmation; the user can abort there, TM-R53) → `SignupRecoveryKit` (shown) →
//! `SignupConfirmRecoveryKit` (typed back, checked here first so a typo doesn't consume the flow) →
//! `SignupFinish`.
//!
//! **Binding (P3A-4).** A sign-up or enrolment belongs to the IPC connection that started it, and a
//! claimed recovery to the connection that claimed it: other connections are refused, and the state
//! is dropped when that connection closes or the session locks. One part outlives both: a recovery
//! that was begun but not claimed (api.md §4.12 makes the device wait 24 hours before the claim,
//! with the same device key). It holds the new device's `DeviceSignKP` and the recovery id, no
//! account key; the claim needs the kit typed again, and may be repeated, so dropping a claim costs
//! only a retype.

use pvault_core::client::{
    EnrolStart, PendingKit, RecoveryClaim, RecoveryStarted, Setup, SignupFlow, SignupMaterial,
    Transport,
};
use pvault_core::encoding::{AccountId, DeviceId};
use pvault_core::kdf::{AuthKey, CheckedKdfParams, Kek};
use pvault_core::rng::OsRng;
use pvault_core::secret::SecretString;
use pvault_native::ipc::{
    EnrolProgress, ErrorCode, Event, IpcError, PendingRecoveryView, RecoveryHeadView, RecoveryView,
    Reply, Request, SecretField, SecurityKeyView, SignupProgress, SignupStep,
};

use super::boxed;
use super::errors::{bad, ce, internal};
use super::seams::DaemonSigner;
use super::{
    DaemonBackend, DaemonTransport, ceremony, check_new_mp, derive, hostname, kit_matches,
};
use crate::daemon::{Outcome, Prompter};

/// The vault a new account starts with.
const FIRST_VAULT: &str = "Personal";

type DSetup<T> = Setup<T, DaemonSigner>;

/// The flow in progress and the connection it belongs to.
pub(crate) struct Flow<T: Transport> {
    pub(crate) flow: Pending<T>,
    /// The connection that started the sign-up or enrolment, or claimed the recovery.
    pub(crate) conn: Option<u64>,
}

impl<T: Transport> Default for Flow<T> {
    fn default() -> Self {
        Self {
            flow: Pending::None,
            conn: None,
        }
    }
}

impl<T: Transport> Flow<T> {
    /// Drops what is bound to a connection: everything but an unclaimed recovery.
    fn unbind(&mut self) {
        match &mut self.flow {
            Pending::Recovery(st) => st.claimed = None,
            _ => self.flow = Pending::None,
        }
        self.conn = None;
    }

    /// Applies a lock (`lock`) or the end of connection `conn`.
    pub(crate) fn drop_for(&mut self, lock: bool, conn: Option<u64>) {
        if lock || (conn.is_some() && conn == self.conn) {
            self.unbind();
        }
    }
}

/// Drops that waited for `pending` (see `DaemonBackend::drop_flows`).
#[derive(Debug, Default)]
pub(crate) struct FlowDrops {
    lock: bool,
    conns: Vec<u64>,
}

impl<T: Transport> Pending<T> {
    /// Whether this flow made a staged approval key (keyless sign-up or enrolment).
    fn holds_staged_key(&self) -> bool {
        match self {
            Self::Signup(st) => st.keyless.is_some(),
            Self::EnrolKeyless(st) => st.approval_pk.is_some(),
            _ => false,
        }
    }
}

/// The flow in progress.
pub(crate) enum Pending<T: Transport> {
    None,
    Signup(Box<SignupState<T>>),
    Enrol(Box<EnrolState<T>>),
    /// A keyless enrolment waiting for its approval (crypto §26.4).
    EnrolKeyless(Box<KeylessEnrolState<T>>),
    Recovery(Box<RecoveryState<T>>),
}

pub(crate) struct KeylessEnrolState<T: Transport> {
    setup: DSetup<T>,
    enrolment: pvault_core::client::KeylessEnrolment,
    account_id: AccountId,
    kek: Kek,
    /// The device's PIN, once given: the staged approval key is made with it, and it signs the
    /// registration and its certify (crypto §26.5, §26.11).
    pin: Option<SecretString>,
    /// The staged approval key's public key.
    approval_pk: Option<[u8; 65]>,
}

pub(crate) struct SignupState<T: Transport> {
    setup: DSetup<T>,
    flow: SignupFlow,
    record: CheckedKdfParams,
    auth_key: AuthKey,
    kek: Kek,
    labels: Vec<String>,
    material: Option<SignupMaterial>,
    printed: Option<SecretString>,
    typed: Option<SecretString>,
    strength: u8,
    /// A keyless sign-up (crypto §26.8): the device's PIN and the staged approval key's public key.
    keyless: Option<(SecretString, [u8; 65])>,
    /// The registrations of the keys added (D88: their public keys go into the signed list).
    creds: Vec<serde_json::Value>,
}

pub(crate) struct EnrolState<T: Transport> {
    setup: DSetup<T>,
    enrolment: pvault_core::client::Enrolment,
    kek: Kek,
}

/// A claimed recovery; `prepared` once the new master password is in.
struct Claimed {
    claim: RecoveryClaim,
    prepared: Option<Prepared>,
}

/// The new `MP`'s record and keys, and the new kit (shown, not yet typed back).
struct Prepared {
    record: CheckedKdfParams,
    auth_key: AuthKey,
    kek: Kek,
    kit: PendingKit,
    printed: SecretString,
}

// Kept in RAM only: the new device's `DeviceSignKP` is made at `RecoveryBegin` and has no `KEK`
// to wrap it with yet, so a daemon restart loses the recovery. The server row then stays `pending`
// until `claim_until` (another start answers `409 recovery_pending`); an enrolled device can cancel
// it. Recorded in api.md §15 (Phase 3 feedback).
pub(crate) struct RecoveryState<T: Transport> {
    setup: DSetup<T>,
    username: String,
    account_id: AccountId,
    started: RecoveryStarted,
    recovery_gen: u32,
    device_name: String,
    claimed: Option<Claimed>,
}

fn secret(f: SecretField) -> Result<SecretString, IpcError> {
    f.into_secret_string().ok_or_else(|| bad("not UTF-8"))
}

/// This device's open recovery, for [`RecoveryView::own`].
pub(crate) fn own_view<T: Transport>(st: &RecoveryState<T>) -> PendingRecoveryView {
    PendingRecoveryView {
        recovery_id: pvault_core::encoding::encode_b64url(&st.started.recovery_id),
        state: if st.claimed.is_some() {
            "claimed".into()
        } else {
            "pending".into()
        },
        node: None,
        device_name: Some(st.device_name.clone()),
        not_before_ms: st.started.not_before,
        claim_until_ms: st.started.claim_until,
    }
}

/// The new device's view of its keyless enrolment (the code is shown here only, crypto §26.4).
fn keyless_progress<T: Transport>(st: &KeylessEnrolState<T>, state: &str) -> EnrolProgress {
    let a = &st.enrolment.approval;
    EnrolProgress {
        needs_security_key: false,
        fingerprint: Some(a.fingerprint.clone()),
        approval: Some(pvault_native::ipc::EnrolApprovalView {
            code: a.code.display(),
            expires_ms: a.expires_at,
            fingerprint: a.fingerprint.clone(),
            state: state.into(),
        }),
    }
}

/// The PIN's length rules before any account policy is known: the compiled minimum and the
/// Linux floor (install-policy option 17), at most the TPM's 32 bytes. The TPM's own floor (N3)
/// follows in [`DaemonBackend::check_new_device_pin`].
fn check_approval_pin(pin: &SecretString) -> Result<(), IpcError> {
    let min = pvault_core::policy::effective(&pvault_core::policy::COMPILED, None, None, None)
        .pin_min_for(super::PLATFORM) as usize;
    let p = pin.expose_secret();
    if p.chars().count() < min || p.len() > 32 {
        return Err(bad(format!("the PIN must be {min} to 32 characters")));
    }
    Ok(())
}

fn no_flow(what: &str) -> IpcError {
    bad(format!("no {what} is running"))
}

/// What [`ErrorCode::TpmNoAccess`] says (no secrets; the device path only).
pub(crate) fn tpm_no_access_text(path: &str) -> String {
    format!(
        "This computer has a TPM ({path}), but your user can't use it (not in group `tss`). \
         Without it this device gets a software key and no quick unlock. Fix: add your user to \
         group `tss` (sudo bash scripts/linux-tpm-access.sh), reboot, then try again. To go on without the TPM on purpose: --software-key (pvault-desktop: \
         \"Continue with a software key\"); `pvault device upgrade-key` can move it to the TPM \
         later."
    )
}

impl<T: DaemonTransport> DaemonBackend<T> {
    /// A keyless sign-up or recovery needs this build to allow it and a TPM here (crypto §26.2:
    /// hardware device and approval keys only).
    fn keyless_setup_allowed(&self) -> Result<(), IpcError> {
        if !pvault_core::policy::COMPILED.allow_keyless {
            return Err(IpcError::new(
                ErrorCode::NotImplemented,
                "this build doesn't allow accounts without security keys",
            ));
        }
        if !self.approval_keys().available() {
            return Err(IpcError::new(
                ErrorCode::NotImplemented,
                "an account without security keys needs a TPM on this device (crypto §26.2)",
            ));
        }
        Ok(())
    }

    /// [`Request::SignupStartKeyless`]: as `SignupStart`, plus the staged approval key.
    async fn keyless_signup_start(
        &self,
        setup_token: SecretField,
        username: String,
        master_password: SecretField,
        approval_pin: SecretField,
        device_name: &str,
    ) -> Result<Box<SignupState<T>>, IpcError> {
        self.refuse_if_account()?;
        self.keyless_setup_allowed()?;
        let pin = secret(approval_pin)?;
        check_approval_pin(&pin)?;
        self.check_new_device_pin(&pin).await?;
        let mp = secret(master_password)?;
        let strength = check_new_mp(&mp, &username)?;
        let token = secret(setup_token)?;
        let setup = boxed(|| self.new_setup(device_name, false)).await?;
        let flow = setup
            .signup_begin_keyless(&token, &username)
            .await
            .map_err(ce)?;
        let record = flow.new_kdf_record().map_err(ce)?;
        let (auth_key, kek) = derive(mp, record.clone()).await?;
        let pk = self.stage_approval_key(&pin).await?;
        Ok(Box::new(SignupState {
            setup,
            flow,
            record,
            auth_key,
            kek,
            labels: Vec::new(),
            material: None,
            printed: None,
            typed: None,
            strength,
            keyless: Some((pin, pk)),
            creds: Vec::new(),
        }))
    }

    /// The keyless `SignupFinish` (crypto §26.8): attestation with the sign-up's challenge,
    /// `signup/finish` without keys, the approval key committed once the server took it.
    async fn keyless_signup_finish(
        &self,
        st: Box<SignupState<T>>,
        att: pvault_core::client::Attestation,
    ) -> Result<(super::vault::DaemonClient<T>, Kek), IpcError> {
        let st = *st;
        let (Some(material), Some(typed), Some((pin, pk))) = (st.material, st.typed, st.keyless)
        else {
            return Err(bad("check the recovery kit first"));
        };
        let mp_kek = st.kek.clone_secret();
        let signer = super::keyless::PinSigner::new(self.approval_keys(), pin, pk, true);
        let r = st
            .setup
            .signup_finish_keyless(
                st.flow,
                material,
                typed.expose_secret(),
                st.auth_key,
                st.kek,
                FIRST_VAULT,
                &signer,
                Some(att),
            )
            .await;
        let (client, _vault) = match r {
            Ok(v) => v,
            Err(e) => {
                self.approval_keys().discard();
                return Err(ce(e));
            }
        };
        self.approval_keys()
            .commit()
            .map_err(super::keyless::approval_ipc)?;
        Ok((client, mp_kek))
    }

    /// The approved keyless enrolment's finish (crypto §26.4 step 4, §26.5, §26.11).
    async fn keyless_enrol_finish(
        &self,
        st: Box<KeylessEnrolState<T>>,
        attestation: pvault_core::client::Attestation,
    ) -> Result<(super::vault::DaemonClient<T>, Kek), IpcError> {
        let st = *st;
        let (Some(pin), Some(pk)) = (st.pin, st.approval_pk) else {
            return Err(bad("set the PIN first"));
        };
        let signer = super::keyless::PinSigner::new(self.approval_keys(), pin, pk, true);
        let client = match st
            .setup
            .enrol_finish_approved(st.enrolment, Some(&signer), Some(attestation))
            .await
        {
            Ok(c) => c,
            Err(e) => {
                self.approval_keys().discard();
                return Err(ce(e));
            }
        };
        self.approval_keys()
            .commit()
            .map_err(super::keyless::approval_ipc)?;
        Ok((client, st.kek))
    }

    /// The keyless `recover/finish` (crypto §26.8): a new approval key, attested with the
    /// recovery's challenge, registered with the finish.
    async fn keyless_recovery_finish(
        &self,
        st: Box<RecoveryState<T>>,
        typed: SecretString,
        pin: SecretString,
        pk: [u8; 65],
        att: pvault_core::client::Attestation,
    ) -> Result<(super::vault::DaemonClient<T>, Kek), IpcError> {
        let st = *st;
        let c = st.claimed.ok_or_else(|| internal("recovery state"))?;
        let p = c.prepared.ok_or_else(|| internal("recovery state"))?;
        let mp_kek = p.kek.clone_secret();
        let signer = super::keyless::PinSigner::new(self.approval_keys(), pin, pk, true);
        let client = match st
            .setup
            .recover_finish_keyless(
                c.claim,
                &p.record,
                p.auth_key,
                p.kek,
                p.kit,
                typed.expose_secret(),
                &signer,
                Some(att),
            )
            .await
        {
            Ok(c) => c,
            Err(e) => {
                self.approval_keys().discard();
                return Err(ce(e));
            }
        };
        self.approval_keys()
            .commit()
            .map_err(super::keyless::approval_ipc)?;
        Ok((client, mp_kek))
    }

    /// The keyless setup requests of [`Self::flow_request`] (already checked for the connection).
    async fn keyless_flow_request(
        &self,
        request: Request,
        prompts: &Prompter,
        mut guard: tokio::sync::MutexGuard<'_, Flow<T>>,
        me: Option<u64>,
    ) -> Result<Outcome<super::Vault<T>>, IpcError> {
        let reply = |r| Ok(Outcome::Reply(r));
        let Flow {
            flow: pending,
            conn,
        } = &mut *guard;
        match request {
            Request::SignupStartKeyless {
                setup_token,
                username,
                master_password,
                approval_pin,
                device_name,
            } => {
                let st = boxed(|| {
                    self.keyless_signup_start(
                        setup_token,
                        username,
                        master_password,
                        approval_pin,
                        &device_name,
                    )
                })
                .await?;
                let p = Self::progress(&st);
                *pending = Pending::Signup(st);
                *conn = me;
                reply(Reply::Signup(p))
            }
            Request::SignupFinish => {
                // Attested before the state is taken: a failed fetch or TPM round keeps the
                // sign-up for a retry (review IP-4 #5).
                let att = {
                    let Pending::Signup(st) = &*pending else {
                        return Err(no_flow("sign-up"));
                    };
                    if st.material.is_none() || st.typed.is_none() {
                        return Err(bad("check the recovery kit first"));
                    }
                    let Some((pin, pk)) = &st.keyless else {
                        return Err(internal("sign-up state"));
                    };
                    let att = boxed(|| {
                        self.setup_attestation(
                            &st.setup,
                            st.flow.account_id(),
                            st.flow.challenge(),
                            Some(pin),
                        )
                    })
                    .await?;
                    (att, SecretString::from_str_copy(pin.expose_secret()), *pk)
                };
                let (att, pin, pk) = att;
                let Pending::Signup(st) = std::mem::replace(&mut *pending, Pending::None) else {
                    return Err(no_flow("sign-up"));
                };
                let (client, mp_kek) = boxed(|| self.keyless_signup_finish(st, att)).await?;
                *conn = None;
                drop(guard);
                let vault = boxed(|| self.open_vault(client, prompts, mp_kek, true)).await?;
                // One PIN (crypto §26.5.1): quick unlock is turned on with it.
                boxed(|| self.after_new_approval_key(&vault, &pin, &pk, true)).await;
                Ok(Outcome::AccountReady(vault, Reply::Ok))
            }
            Request::EnrolSetApprovalPin { approval_pin } => {
                let Pending::EnrolKeyless(st) = &mut *pending else {
                    return Err(no_flow("keyless enrolment"));
                };
                if st.approval_pk.is_some() {
                    return Err(bad("the PIN is already set for this enrolment"));
                }
                let pin = secret(approval_pin)?;
                check_approval_pin(&pin)?;
                boxed(|| self.check_new_device_pin(&pin)).await?;
                if !self.approval_keys().available() {
                    return Err(IpcError::new(
                        ErrorCode::NotImplemented,
                        "a keyless account needs a TPM on this device (crypto §26.2)",
                    ));
                }
                let pk = boxed(|| self.stage_approval_key(&pin)).await?;
                st.pin = Some(pin);
                st.approval_pk = Some(pk);
                reply(Reply::Enrol(keyless_progress(st, "waiting")))
            }
            Request::EnrolFinish if matches!(*pending, Pending::EnrolKeyless(_)) => {
                let Pending::EnrolKeyless(st) = &*pending else {
                    return Err(internal("enrolment state"));
                };
                let state = boxed(|| st.setup.approval_state(&st.enrolment.approval))
                    .await
                    .map_err(ce)?;
                use pvault_core::client::ApprovalState as S;
                match state {
                    S::Waiting => return reply(Reply::Enrol(keyless_progress(st, "waiting"))),
                    S::Approved => {}
                    other => {
                        self.approval_keys().discard();
                        *pending = Pending::None;
                        *conn = None;
                        return Err(IpcError::new(
                            ErrorCode::Cancelled,
                            match other {
                                S::Denied => "the sign-in was denied on another device",
                                S::Expired => "the code expired; start again",
                                _ => "the approval ended; start again",
                            },
                        ));
                    }
                }
                let (Some(pin), Some(pk)) = (&st.pin, st.approval_pk) else {
                    return Err(bad("set the PIN first"));
                };
                let pin_copy = SecretString::from_str_copy(pin.expose_secret());
                // Attested before the state is taken (review IP-4 #5).
                let att = boxed(|| {
                    self.setup_attestation(
                        &st.setup,
                        st.account_id,
                        st.enrolment.approval.challenge,
                        Some(pin),
                    )
                })
                .await?;
                let Pending::EnrolKeyless(st) = std::mem::replace(&mut *pending, Pending::None)
                else {
                    return Err(internal("enrolment state"));
                };
                let (client, kek) = boxed(|| self.keyless_enrol_finish(st, att)).await?;
                *conn = None;
                drop(guard);
                let vault = boxed(|| self.open_vault(client, prompts, kek, true)).await?;
                // One PIN (crypto §26.5.1): quick unlock is turned on with it.
                boxed(|| self.after_new_approval_key(&vault, &pin_copy, &pk, true)).await;
                let done = boxed(|| Self::enrolled_reply(&vault)).await;
                Ok(Outcome::AccountReady(vault, done))
            }
            Request::RecoveryConfirmKitKeyless {
                check,
                approval_pin,
            } => {
                self.keyless_setup_allowed()?;
                let pin = secret(approval_pin)?;
                check_approval_pin(&pin)?;
                boxed(|| self.check_new_device_pin(&pin)).await?;
                let typed = secret(check)?;
                let (account_id, challenge) = {
                    let Pending::Recovery(st) = &*pending else {
                        return Err(no_flow("recovery"));
                    };
                    let c = st
                        .claimed
                        .as_ref()
                        .ok_or_else(|| bad("claim the recovery first"))?;
                    let p = c
                        .prepared
                        .as_ref()
                        .ok_or_else(|| bad("set the new master password first"))?;
                    kit_matches(&p.printed, typed.expose_secret())?;
                    (st.account_id, c.claim.challenge())
                };
                // The approval key and its attestation before the state is taken (review IP-4 #5).
                self.approval_keys().discard();
                let pk = boxed(|| self.stage_approval_key(&pin)).await?;
                let att = {
                    let Pending::Recovery(st) = &*pending else {
                        return Err(internal("recovery state"));
                    };
                    match boxed(|| {
                        self.setup_attestation(&st.setup, account_id, challenge, Some(&pin))
                    })
                    .await
                    {
                        Ok(a) => a,
                        Err(e) => {
                            self.approval_keys().discard();
                            return Err(e);
                        }
                    }
                };
                let Pending::Recovery(st) = std::mem::replace(&mut *pending, Pending::None) else {
                    return Err(internal("recovery state"));
                };
                let pin_copy = SecretString::from_str_copy(pin.expose_secret());
                let (client, mp_kek) =
                    boxed(|| self.keyless_recovery_finish(st, typed, pin, pk, att)).await?;
                *conn = None;
                drop(guard);
                let vault = boxed(|| self.open_vault(client, prompts, mp_kek, true)).await?;
                // One PIN (crypto §26.5.1): quick unlock is turned on with it.
                boxed(|| self.after_new_approval_key(&vault, &pin_copy, &pk, true)).await;
                // The signed mode (crypto §26.8): written by this device after the first sync.
                if let Err(e) = boxed(|| self.write_keyless_mode(&vault, None, None)).await {
                    tracing::warn!(code = ?e.code, "keyless recovery: the signed account mode wasn't written");
                }
                prompts.emit(Event::RecoveryChanged);
                Ok(Outcome::AccountReady(vault, Reply::Ok))
            }
            other => Err(IpcError::new(
                ErrorCode::Unsupported,
                format!("{}: not a keyless setup request", other.name()),
            )),
        }
    }

    /// What ends an enrolment (crypto §5.3, D105 (h)): the head this fresh device verified in its
    /// first sync, for the done screen (`SessionStatus::first_head`; the daemon fills in the rest
    /// of the status). The writer is named from the account's device list when that can be read.
    async fn enrolled_reply(vault: &super::Vault<T>) -> Reply {
        let c = vault.client().await;
        let Some(h) = c.first_verified_head() else {
            return Reply::Ok;
        };
        let name = c.devices().await.ok().and_then(|d| {
            d.into_iter()
                .find(|d| d.device_id == h.writer_device_id)
                .map(|d| d.name)
        });
        Reply::Status(pvault_native::ipc::SessionStatus {
            first_head: Some(Box::new(pvault_native::ipc::AccountHeadView {
                seq: h.seq,
                created_at_ms: h.created_at_ms,
                writer_device: name.unwrap_or_else(|| h.writer_device_id.to_b64url()),
                user_key_epoch: h.user_key_epoch,
            })),
            ..Default::default()
        })
    }

    /// `EnrolStart`: a keyed account gets the ceremony, a keyless one an approval whose code is shown
    /// here only (crypto §26.4); a build without keyless mode refuses the latter.
    async fn enrol_start_flow(
        &self,
        username: String,
        master_password: SecretField,
        device_name: String,
        software_key: bool,
    ) -> Result<(Pending<T>, EnrolProgress), IpcError> {
        self.refuse_if_account()?;
        let mp = secret(master_password)?;
        let setup = boxed(|| self.new_setup(&device_name, software_key)).await?;
        let pre = setup.prelogin(&username).await.map_err(ce)?;
        let (auth_key, kek) = derive(mp, pre.params.clone()).await?;
        let started = setup
            .enrol_start(&username, &pre.params, auth_key, kek.clone_secret())
            .await
            .map_err(ce)?;
        Ok(match started {
            EnrolStart::Ceremony(enrolment) => {
                let fingerprint = enrolment.fingerprint.clone();
                (
                    Pending::Enrol(Box::new(EnrolState {
                        setup,
                        enrolment,
                        kek,
                    })),
                    EnrolProgress {
                        needs_security_key: true,
                        fingerprint: Some(fingerprint),
                        approval: None,
                    },
                )
            }
            EnrolStart::Approval(enrolment) => {
                let st = Box::new(KeylessEnrolState {
                    setup,
                    enrolment,
                    account_id: *pre.params.account_id(),
                    kek,
                    pin: None,
                    approval_pk: None,
                });
                let p = keyless_progress(&st, "waiting");
                (Pending::EnrolKeyless(st), p)
            }
        })
    }

    /// Makes the staged approval key with `pin`.
    async fn stage_approval_key(&self, pin: &SecretString) -> Result<[u8; 65], IpcError> {
        let k = self.approval_keys();
        let p = SecretString::from_str_copy(pin.expose_secret());
        tokio::task::spawn_blocking(move || k.create(&p))
            .await
            .map_err(|_| internal("approval key task failed"))?
            .map_err(super::keyless::approval_ipc)
    }

    /// Drops flow state on lock (`conn` = `None`) or when connection `conn` closed. If a flow
    /// request runs right now, the drop is done by the next flow request.
    pub(crate) fn drop_flows(&self, conn: Option<u64>) {
        match self.pending.try_lock() {
            Ok(mut f) => {
                let keyless_before = f.flow.holds_staged_key();
                f.drop_for(conn.is_none(), conn);
                // A dropped keyless flow's staged approval key goes too (review IP-4 #4).
                if keyless_before && !f.flow.holds_staged_key() {
                    self.approval_keys().discard();
                }
            }
            Err(_) => {
                let mut d = self.flow_drops.lock().unwrap_or_else(|e| e.into_inner());
                match conn {
                    None => d.lock = true,
                    Some(c) => d.conns.push(c),
                }
            }
        }
    }

    /// A new device key and setup flow. `software_key`: the user chose a software key although
    /// a TPM is there that this user can't open (owner decision 2026-11-24, D74); otherwise that
    /// case is refused with [`ErrorCode::TpmNoAccess`] and how to fix it, so a device never ends
    /// up with a software key (and no quick unlock) by accident.
    ///
    /// The key is made on a blocking thread (see [`generate_device_key`], D100 F1).
    async fn new_setup(&self, name: &str, software_key: bool) -> Result<DSetup<T>, IpcError> {
        if let Some(path) = self.parts.signers.tpm_blocked() {
            if !software_key {
                return Err(IpcError::new(
                    ErrorCode::TpmNoAccess,
                    tpm_no_access_text(&path),
                ));
            }
            tracing::warn!(
                tpm = %path,
                "a TPM is present but not usable by this user: software device key on request"
            );
        }
        let device_id = DeviceId::random(&mut OsRng).map_err(|_| internal("rng"))?;
        let key = generate_device_key(&self.parts.signers, device_id).await?;
        let name = if name.trim().is_empty() {
            hostname()
        } else {
            name.trim().to_owned()
        };
        Ok(Setup::new(
            self.transport.clone(),
            DaemonSigner::new(key),
            self.config.clone(),
            device_id,
            super::PLATFORM,
            &name,
        ))
    }

    fn refuse_if_account(&self) -> Result<(), IpcError> {
        if super::Backend::has_account(self) {
            Err(bad("this device already has an account"))
        } else {
            Ok(())
        }
    }

    fn progress(st: &SignupState<T>) -> SignupProgress {
        let keys = st
            .flow
            .registered()
            .iter()
            .enumerate()
            .map(|(i, k)| SecurityKeyView {
                id: pvault_core::encoding::encode_b64url(&k.credential_id),
                label: st.labels.get(i).cloned().unwrap_or_default(),
                fingerprint: k.credential_fingerprint.clone(),
                created_ms: 0,
                model: Some(k.model.clone()),
                last_used_ms: None,
                cert_level: None,
                mds_no: None,
                mds_flag: None,
            })
            .collect::<Vec<_>>();
        let step = if keys.len() < 2 && st.keyless.is_none() {
            SignupStep::AddSecurityKeys
        } else if st.typed.is_none() {
            SignupStep::RecoveryKit
        } else {
            SignupStep::ReadyToFinish
        };
        SignupProgress {
            step,
            keys,
            mp_strength: Some(st.strength),
        }
    }

    pub(crate) async fn flow_request(
        &self,
        request: Request,
        prompts: &Prompter,
    ) -> Result<Outcome<super::Vault<T>>, IpcError> {
        let reply = |r| Ok(Outcome::Reply(r));
        let mut guard = boxed(|| self.pending.lock()).await;
        {
            let d = std::mem::take(&mut *self.flow_drops.lock().unwrap_or_else(|e| e.into_inner()));
            let keyless_before = guard.flow.holds_staged_key();
            if d.lock {
                guard.drop_for(true, None);
            }
            for c in d.conns {
                guard.drop_for(false, Some(c));
            }
            if keyless_before && !guard.flow.holds_staged_key() {
                self.approval_keys().discard();
            }
        }
        let me = crate::daemon::request_connection();
        let other = || {
            IpcError::new(
                ErrorCode::Unauthorized,
                "this flow was started in another window or command; continue it there",
            )
        };
        // Whether a flow bound to a connection is running, and whether that connection is us.
        let bound = !matches!(guard.flow, Pending::None | Pending::Recovery(_))
            || matches!(&guard.flow, Pending::Recovery(st) if st.claimed.is_some());
        let ours = me.is_some() && guard.conn == me;
        let refused = match &request {
            Request::SignupStart { .. }
            | Request::SignupStartKeyless { .. }
            | Request::EnrolStart { .. } => {
                if guard.conn.is_some()
                    && guard.conn != me
                    && matches!(
                        guard.flow,
                        Pending::Signup(_) | Pending::Enrol(_) | Pending::EnrolKeyless(_)
                    )
                {
                    return Err(IpcError::new(
                        ErrorCode::Busy,
                        "another window or command is setting up this device",
                    ));
                }
                false
            }
            Request::SignupAddSecurityKey { .. }
            | Request::SignupRecoveryKit
            | Request::SignupConfirmRecoveryKit { .. }
            | Request::SignupFinish
            | Request::SignupCancel
            | Request::RecoveryConfirmKitKeyless { .. }
            | Request::EnrolFinish
            | Request::EnrolCancel
            | Request::EnrolSetApprovalPin { .. }
            | Request::RecoverySetPassword { .. }
            | Request::RecoveryConfirmKit { .. }
            | Request::RecoveryAbandon => bound && !ours,
            _ => false,
        };
        if refused {
            return Err(other());
        }
        // Keyless setup (crypto §26.4, §26.8) runs apart: this future stays the size it was.
        let keyless = matches!(
            request,
            Request::SignupStartKeyless { .. }
                | Request::EnrolSetApprovalPin { .. }
                | Request::RecoveryConfirmKitKeyless { .. }
        ) || (matches!(request, Request::EnrolFinish)
            && matches!(guard.flow, Pending::EnrolKeyless(_)))
            || (matches!(request, Request::SignupFinish)
                && matches!(&guard.flow, Pending::Signup(st) if st.keyless.is_some()));
        if keyless {
            return boxed(|| self.keyless_flow_request(request, prompts, guard, me)).await;
        }
        let Flow {
            flow: pending,
            conn,
        } = &mut *guard;
        match request {
            // --- sign-up ---------------------------------------------------------------------
            Request::SignupStart {
                setup_token,
                username,
                master_password,
                software_key,
                device_name,
            } => {
                self.refuse_if_account()?;
                let mp = secret(master_password)?;
                let strength = check_new_mp(&mp, &username)?;
                let token = secret(setup_token)?;
                let setup = boxed(|| self.new_setup(&device_name, software_key)).await?;
                let flow = boxed(|| setup.signup_begin(&token, &username))
                    .await
                    .map_err(ce)?;
                let record = flow.new_kdf_record().map_err(ce)?;
                let (auth_key, kek) = boxed(|| derive(mp, record.clone())).await?;
                let st = SignupState {
                    setup,
                    flow,
                    record,
                    auth_key,
                    kek,
                    labels: Vec::new(),
                    material: None,
                    printed: None,
                    typed: None,
                    strength,
                    keyless: None,
                    creds: Vec::new(),
                };
                let p = Self::progress(&st);
                *pending = Pending::Signup(Box::new(st));
                *conn = me;
                reply(Reply::Signup(p))
            }
            Request::SignupAddSecurityKey { label } => {
                let Pending::Signup(st) = &mut *pending else {
                    return Err(no_flow("sign-up"));
                };
                let options = st
                    .flow
                    .ceremony
                    .as_ref()
                    .ok_or_else(|| bad("the sign-up expired; start again"))?
                    .options
                    .clone();
                let cred = boxed(|| {
                    ceremony::register(&self.parts.keys, prompts, &options, "add security key")
                })
                .await?;
                let reg = boxed(|| st.setup.signup_register(&mut st.flow, &cred))
                    .await
                    .map_err(ce)?;
                if let Err(e) = boxed(|| {
                    ceremony::confirm_fingerprint(
                        prompts,
                        reg.credential_fingerprint.clone(),
                        Some(reg.model.clone()),
                    )
                })
                .await
                {
                    // The user didn't recognise the key: stop the whole sign-up (TM-R53).
                    *pending = Pending::None;
                    return Err(e);
                }
                st.creds.push(cred);
                st.labels.push(if label.trim().is_empty() {
                    format!("Key {}", st.labels.len() + 1)
                } else {
                    label
                });
                reply(Reply::Signup(Self::progress(st)))
            }
            Request::SignupRecoveryKit => {
                let Pending::Signup(st) = &mut *pending else {
                    return Err(no_flow("sign-up"));
                };
                if st.keyless.is_none() && st.flow.registered().len() < 2 {
                    return Err(bad("register two security keys first (D18)"));
                }
                if st.material.is_none() {
                    let m = st
                        .setup
                        .signup_material(&st.flow, &st.record, &st.kek)
                        .map_err(ce)?;
                    st.printed = Some(m.printed_kit());
                    st.material = Some(m);
                    st.typed = None;
                }
                let kit = st.printed.as_ref().ok_or_else(|| internal("kit"))?;
                // A new account's first kit: generation 1, user-key epoch 1 (crypto §7.2).
                reply(Reply::RecoveryKit {
                    kit: SecretField::from_secret_string(kit),
                    recovery_gen: Some(1),
                    user_key_epoch: Some(1),
                })
            }
            Request::SignupConfirmRecoveryKit { check } => {
                let Pending::Signup(st) = &mut *pending else {
                    return Err(no_flow("sign-up"));
                };
                let printed = st
                    .printed
                    .as_ref()
                    .ok_or_else(|| bad("show the recovery kit first"))?;
                let typed = secret(check)?;
                kit_matches(printed, typed.expose_secret())?;
                st.typed = Some(typed);
                reply(Reply::Signup(Self::progress(st)))
            }
            Request::SignupFinish => {
                let Pending::Signup(st) = std::mem::replace(&mut *pending, Pending::None) else {
                    return Err(no_flow("sign-up"));
                };
                let st = *st;
                let (Some(material), Some(typed)) = (st.material, st.typed) else {
                    return Err(bad("check the recovery kit first"));
                };
                let mp_kek = st.kek.clone_secret();
                let creds = st.creds.clone();
                let nicks: Vec<&str> = st.labels.iter().map(String::as_str).collect();
                let (client, _vault) = boxed(|| {
                    st.setup.signup_finish(
                        st.flow,
                        material,
                        typed.expose_secret(),
                        st.auth_key,
                        st.kek,
                        FIRST_VAULT,
                        &nicks,
                    )
                })
                .await
                .map_err(ce)?;
                *conn = None;
                drop(guard);
                let vault = boxed(|| self.open_vault(client, prompts, mp_kek, true)).await?;
                // D88: the account's keys into the signed list.
                boxed(|| self.record_registered_keys(&vault, &creds)).await;
                Ok(Outcome::AccountReady(vault, Reply::Ok))
            }
            Request::SignupCancel => {
                if let Pending::Signup(st) = &*pending
                    && st.keyless.is_some()
                {
                    self.approval_keys().discard();
                }
                if matches!(*pending, Pending::Signup(_)) {
                    *pending = Pending::None;
                }
                reply(Reply::Ok)
            }

            // --- enrolment -------------------------------------------------------------------
            Request::EnrolStart {
                username,
                master_password,
                device_name,
                software_key,
            } => {
                let (next, p) = boxed(|| {
                    self.enrol_start_flow(username, master_password, device_name, software_key)
                })
                .await?;
                *pending = next;
                *conn = me;
                reply(Reply::Enrol(p))
            }
            Request::EnrolFinish => {
                let Pending::Enrol(st) = &*pending else {
                    return Err(no_flow("enrolment"));
                };
                let cred = boxed(|| {
                    ceremony::assert(
                        &self.parts.keys,
                        prompts,
                        &st.enrolment.ceremony.options,
                        "sign this device in",
                    )
                })
                .await?;
                let Pending::Enrol(st) = std::mem::replace(&mut *pending, Pending::None) else {
                    return Err(internal("enrolment state"));
                };
                let st = *st;
                let client = boxed(|| st.setup.enrol_finish(st.enrolment, &cred))
                    .await
                    .map_err(ce)?;
                *conn = None;
                drop(guard);
                let vault = boxed(|| self.open_vault(client, prompts, st.kek, true)).await?;
                let done = boxed(|| Self::enrolled_reply(&vault)).await;
                Ok(Outcome::AccountReady(vault, done))
            }
            Request::EnrolCancel => {
                if matches!(*pending, Pending::EnrolKeyless(_)) {
                    self.approval_keys().discard();
                }
                if matches!(*pending, Pending::Enrol(_) | Pending::EnrolKeyless(_)) {
                    *pending = Pending::None;
                }
                reply(Reply::Ok)
            }

            // --- recovery of this device (api.md §4.12) --------------------------------------
            Request::RecoveryBegin {
                username,
                kit,
                recovery_gen,
                device_name,
                software_key,
            } => {
                if matches!(*pending, Pending::Recovery(_)) {
                    return Err(bad(
                        "a recovery from this device is already running; abandon it first",
                    ));
                }
                let kit = secret(kit)?;
                let st = boxed(|| {
                    self.recovery_start(username, kit, recovery_gen, &device_name, software_key)
                })
                .await?;
                let view = RecoveryView {
                    account_pending: None,
                    own: Some(own_view(&st)),
                };
                *pending = Pending::Recovery(Box::new(st));
                prompts.emit(Event::RecoveryChanged);
                reply(Reply::Recovery(view))
            }
            Request::RecoveryClaim { kit } => {
                let Pending::Recovery(st) = &mut *pending else {
                    return Err(no_flow("recovery"));
                };
                let kit = secret(kit)?;
                let claim = boxed(|| {
                    st.setup.recover_claim(
                        &st.username,
                        st.account_id,
                        &st.started,
                        kit.expose_secret(),
                        st.recovery_gen,
                    )
                })
                .await
                .map_err(ce)?;
                let (seq, created_at_ms, writer, user_key_epoch) = claim.head_summary();
                let view = RecoveryHeadView {
                    seq,
                    created_at_ms,
                    writer_device: writer.to_b64url(),
                    user_key_epoch,
                    claim_until_ms: Some(claim.claim_until),
                };
                st.claimed = Some(Claimed {
                    claim,
                    prepared: None,
                });
                *conn = me;
                prompts.emit(Event::RecoveryChanged);
                reply(Reply::RecoveryClaimed(view))
            }
            Request::RecoverySetPassword {
                new_master_password,
            } => {
                let Pending::Recovery(st) = &mut *pending else {
                    return Err(no_flow("recovery"));
                };
                let mp = secret(new_master_password)?;
                check_new_mp(&mp, &st.username)?;
                let c = st
                    .claimed
                    .as_mut()
                    .ok_or_else(|| bad("claim the recovery first"))?;
                let record = c.claim.new_kdf_record().map_err(ce)?;
                let (auth_key, kek) = boxed(|| derive(mp, record.clone())).await?;
                let kit = c.claim.prepare_kit().map_err(ce)?;
                let printed = kit.printed();
                let out = Reply::RecoveryKit {
                    kit: SecretField::from_secret_string(&printed),
                    recovery_gen: Some(kit.recovery_gen()),
                    user_key_epoch: Some(c.claim.head_summary().3),
                };
                c.prepared = Some(Prepared {
                    record,
                    auth_key,
                    kek,
                    kit,
                    printed,
                });
                reply(out)
            }
            Request::RecoveryConfirmKit { check } => {
                let typed = secret(check)?;
                {
                    let Pending::Recovery(st) = &*pending else {
                        return Err(no_flow("recovery"));
                    };
                    let p = st
                        .claimed
                        .as_ref()
                        .and_then(|c| c.prepared.as_ref())
                        .ok_or_else(|| bad("set the new master password first"))?;
                    kit_matches(&p.printed, typed.expose_secret())?;
                }
                let Pending::Recovery(st) = std::mem::replace(&mut *pending, Pending::None) else {
                    return Err(internal("recovery state"));
                };
                let st = *st;
                let c = st.claimed.ok_or_else(|| internal("recovery state"))?;
                let p = c.prepared.ok_or_else(|| internal("recovery state"))?;
                let mp_kek = p.kek.clone_secret();
                let client = boxed(|| {
                    st.setup.recover_finish(
                        c.claim,
                        &p.record,
                        p.auth_key,
                        p.kek,
                        p.kit,
                        typed.expose_secret(),
                    )
                })
                .await
                .map_err(ce)?;
                *conn = None;
                drop(guard);
                let vault = boxed(|| self.open_vault(client, prompts, mp_kek, true)).await?;
                // D88: a recovery deletes every key; they stay in the signed list, marked.
                boxed(|| self.mark_keys_removed(&vault, None, None)).await;
                prompts.emit(Event::RecoveryChanged);
                Ok(Outcome::AccountReady(vault, Reply::Ok))
            }
            Request::RecoveryAbandon => {
                if matches!(*pending, Pending::Recovery(_)) {
                    *pending = Pending::None;
                    prompts.emit(Event::RecoveryChanged);
                }
                reply(Reply::Ok)
            }
            other => Err(IpcError::new(
                ErrorCode::Locked,
                format!("{}: unlock first", other.name()),
            )),
        }
    }

    async fn recovery_start(
        &self,
        username: String,
        kit: SecretString,
        recovery_gen: u32,
        device_name: &str,
        software_key: bool,
    ) -> Result<RecoveryState<T>, IpcError> {
        self.refuse_if_account()?;
        let setup = boxed(|| self.new_setup(device_name, software_key)).await?;
        let account_id = *setup
            .prelogin(&username)
            .await
            .map_err(ce)?
            .params
            .account_id();
        let started = setup
            .recover_start(account_id, kit.expose_secret(), recovery_gen)
            .await
            .map_err(ce)?;
        Ok(RecoveryState {
            setup,
            username,
            account_id,
            started,
            recovery_gen,
            device_name: if device_name.trim().is_empty() {
                hostname()
            } else {
                device_name.trim().to_owned()
            },
            claimed: None,
        })
    }
}

/// Makes a new device key on a blocking thread. A TPM key generation runs deep in the TSS
/// library (it overflows a 128 KiB stack) and blocks, so it must not run inline on an async
/// worker under the request dispatchers (D100 F1).
pub(crate) async fn generate_device_key(
    signers: &std::sync::Arc<dyn super::seams::SignerFactory>,
    device_id: DeviceId,
) -> Result<std::sync::Arc<dyn pvault_core::client::DeviceSigner>, IpcError> {
    let signers = signers.clone();
    tokio::task::spawn_blocking(move || signers.generate(&device_id))
        .await
        .map_err(|_| internal("device key task failed"))?
        .map_err(|e| internal(e.to_string()))
}
