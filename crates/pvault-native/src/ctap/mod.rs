//! CTAP2 to security keys (api.md §2, §4.5; D46, D52), through Yubico's libfido2
//! (client-platforms OPEN B-3, closed 2026-11-15: `fido2-rs` over the system `libfido2.so.1`).
//!
//! What the Linux client does with a YubiKey:
//!
//! - **Ceremonies for the server** ([`Ctap::register`], [`Ctap::assert`]): the server's options in,
//!   the `toJSON()` credential out. We write `clientDataJSON` ourselves with the platform origin
//!   (`https://linux.pvault.invalid`, core's `Platform::ceremony_origin`) and send only its hash.
//!   Registrations ask for credProtect 3 and refuse a key that doesn't apply it (D52 "enforce"),
//!   `rk = false` (nothing stays on the key), UV through the PIN (libfido2 picks PIN protocol 2 when
//!   the key offers it, else 1).
//! - **Approval touches** (D46, crypto.md §8.4): [`Ctap::approval_touch`] = a user-presence-only
//!   assertion for a local approval key (credProtect 2); [`Ctap::approval_with_pin`] = the fallback
//!   (PIN + touch on a server credential), which can also make the approval key for that key.
//! - **Several keys plugged in**: libfido2 talks to one device at a time, and a PIN must never go to
//!   the wrong key (it would count as a wrong PIN there). fido2-rs has no
//!   `fido_dev_get_touch_begin`, so [`Ctap`] emulates it without unsafe code: every key gets a
//!   user-presence request for a throwaway RP id (`pvault-select.invalid`) and a random credential
//!   id; the key the user touches answers "no credentials" first, and that key is used. A key
//!   that answers before a person could have touched it is never picked; if every key does that,
//!   the user is asked to leave only one plugged in ([`CtapError::SeveralDevices`]). Keys not
//!   touched are told to stop ([`Ctap::cancel`]'s way).
//!
//! **Blocking.** Every call blocks until the key answers or its own user-action timeout (~30 s on
//! a YubiKey; fido2-rs has no timeout setter). Callers run them on `spawn_blocking`.
//! [`Ctap::cancel`], from any thread, ends them early: the key stops blinking, and a later call
//! waits (briefly) until the key is free. How: `ctap/cancel.rs`.
//!
//! **PIN hygiene.** The PIN comes in as a [`SecretString`] and is only borrowed. fido2-rs copies it
//! into a `CString` for the C call and drops it without wiping (one short-lived heap copy we can't
//! reach); libfido2 wipes its own copies (`freezero`). Nothing here logs or returns the PIN.

mod cancel;
mod fido2;
mod webauthn;

use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use pvault_core::device::approval::{
    APPROVAL_RP_ID, APPROVAL_USER_NAME, approval_client_data_hash, approval_rp_id_hash,
};
use pvault_core::rng::{OsRng, SecureRng};
use pvault_core::secret::SecretString;
use serde_json::Value;

pub use fido2::{Fido2Device, Fido2Devices, map_libfido2_code};
pub use webauthn::{
    AssertOut, AssertReq, AuthData, MakeCredOut, MakeCredReq, assertion_json, client_data_json,
    get_assertion_request, make_credential_request, registration_json,
};

use cancel::{Calls, Op, Scope};
use webauthn::{FLAG_UP, FLAG_UV, sha256};

/// The throwaway RP id of the touch-to-select request. Reserved TLD (RFC 6761), so it is never a
/// real RP and no credential can exist for it.
pub const SELECT_RP_ID: &str = "pvault-select.invalid";

/// Why a CTAP operation failed. Never carries the PIN or key material.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CtapError {
    /// No security key plugged in (or it was unplugged during the call).
    #[error("no security key found")]
    NoDevice,
    /// Several keys plugged in and none could be picked by a touch.
    #[error("several security keys are plugged in; leave only the one to use")]
    SeveralDevices,
    /// The key needs its PIN for this (and none was given).
    #[error("the security key needs its PIN")]
    PinRequired,
    /// The key has no PIN set (D52 needs user verification by PIN).
    #[error("the security key has no PIN set; set one first (e.g. `ykman fido access change-pin`)")]
    PinNotSet,
    /// Wrong PIN.
    #[error("wrong security key PIN")]
    WrongPin {
        /// Retries the key has left, if it said.
        retries: Option<u8>,
    },
    /// Three wrong PINs in a row: the key needs to be unplugged and plugged in again.
    #[error("too many wrong PINs in a row; unplug the security key and plug it in again")]
    PinAuthBlocked,
    /// The PIN is blocked (8 wrong PINs): only a reset helps, and it wipes the key.
    #[error("the security key PIN is blocked")]
    PinBlocked,
    /// No touch in time.
    #[error("security key: no touch in time")]
    Timeout,
    /// The key holds none of the credentials asked for (another key, or a credential it hides
    /// without the PIN).
    #[error("this security key holds none of the account's credentials")]
    NoCredentials,
    /// A registration went to a key that already holds one of the excluded credentials (CTAP2
    /// `CREDENTIAL_EXCLUDED`, libfido2 `0x19`): the key is already registered.
    #[error("this security key is already registered")]
    CredentialExcluded,
    /// Cancelled on the key or by the user.
    #[error("security key: cancelled")]
    Cancelled,
    /// The key lacks something we need (credProtect, ES256, …).
    #[error("security key not supported: {0}")]
    Unsupported(String),
    /// The server's options can't be used.
    #[error("bad ceremony options: {0}")]
    BadOptions(&'static str),
    /// The key's answer doesn't check out, or libfido2 failed otherwise (text from libfido2).
    #[error("security key: {0}")]
    Device(String),
}

/// One security key, opened. Implemented over libfido2 by [`Fido2Device`]; tests use fakes.
pub trait Authenticator {
    /// Whether a PIN is set (`clientPin` = true).
    fn has_pin(&self) -> bool;
    /// `getPinRetries`.
    fn pin_retries(&self) -> Result<u8, CtapError>;
    /// `authenticatorMakeCredential`. Blocks for the touch.
    fn make_credential(
        &self,
        req: &MakeCredReq,
        pin: Option<&str>,
    ) -> Result<MakeCredOut, CtapError>;
    /// `authenticatorGetAssertion` (the first assertion). Blocks for the touch unless `req.up` is
    /// false.
    fn get_assertion(&self, req: &AssertReq, pin: Option<&str>) -> Result<AssertOut, CtapError>;
}

/// The plugged-in keys.
pub trait DeviceSource: Send + Sync + 'static {
    /// An opened key.
    type Device: Authenticator;
    /// The keys' device paths (`/dev/hidrawN`).
    fn list(&self) -> Result<Vec<String>, CtapError>;
    /// Opens one.
    fn open(&self, path: &str) -> Result<Self::Device, CtapError>;
    /// Makes the call that waits for a touch on `path` return, while `waiting` (which says whether
    /// it still runs). Runs on a thread of its own. The default can't: the call then ends with the
    /// key's own timeout.
    fn cancel(&self, path: &str, waiting: &dyn Fn() -> bool) {
        let _ = (path, waiting);
    }
}

/// A local approval key just made on a security key (crypto.md §8.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewApprovalKey {
    /// Its credential id.
    pub credential_id: Vec<u8>,
    /// Its ES256 public key, 65 B uncompressed SEC1.
    pub public_key: Vec<u8>,
    /// The counter in its registration.
    pub sign_count: u32,
}

/// The result of [`Ctap::approval_with_pin`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinApproval {
    /// The account's server credential that answered (with UV).
    pub server_credential_id: Vec<u8>,
    /// The approval key made on the same key, if asked for and the second touch came.
    pub created: Option<NewApprovalKey>,
    /// When the approving assertion (the first touch) completed, before the approval key was made.
    pub approved_at: std::time::Instant,
}

/// How long touch-to-select waits, and how fast an answer must be to count as "no touch".
#[derive(Debug, Clone, Copy)]
pub struct SelectTiming {
    /// An answer sooner than this can't be a person's touch.
    pub min_touch: Duration,
    /// Give up after this long.
    pub timeout: Duration,
}

impl Default for SelectTiming {
    fn default() -> Self {
        Self {
            min_touch: Duration::from_millis(250),
            timeout: Duration::from_secs(30),
        }
    }
}

/// CTAP2 operations over a [`DeviceSource`]. See the [module docs](self).
pub struct Ctap<S: DeviceSource> {
    source: Arc<S>,
    timing: SelectTiming,
    calls: Arc<Calls>,
    /// `Some`: one caller's part ([`Ctap::for_one`]).
    scope: Option<Scope>,
}

impl Ctap<Fido2Devices> {
    /// The system's keys through libfido2.
    pub fn system() -> Self {
        Self::new(Fido2Devices)
    }
}

fn random<const N: usize>() -> Result<[u8; N], CtapError> {
    OsRng
        .array::<N>()
        .map_err(|_| CtapError::Device("no randomness".into()))
}

/// Checks a UV answer for the server: the RP is the one asked, the key saw a touch and the PIN.
fn check_uv(auth_data: &AuthData, rp_id: &str) -> Result<(), CtapError> {
    if auth_data.rp_id_hash != sha256(rp_id.as_bytes()) {
        return Err(CtapError::Device("answer for another RP id".into()));
    }
    if auth_data.flags & (FLAG_UP | FLAG_UV) != FLAG_UP | FLAG_UV {
        return Err(CtapError::Device("answer without user verification".into()));
    }
    Ok(())
}

impl<S: DeviceSource> Ctap<S> {
    /// CTAP over `source`.
    pub fn new(source: S) -> Self {
        Self {
            source: Arc::new(source),
            timing: SelectTiming::default(),
            calls: Arc::default(),
            scope: None,
        }
    }

    /// The same keys for one caller: its [`cancel`](Self::cancel) ends only what was started
    /// through it, now or later, and nothing of other callers.
    pub fn for_one(&self) -> Self {
        Self {
            source: self.source.clone(),
            timing: self.timing,
            calls: self.calls.clone(),
            scope: Some(Scope::default()),
        }
    }

    fn begin(&self) -> cancel::Running {
        self.calls.begin(self.scope.as_ref())
    }

    /// Changes the touch-to-select timing (tests).
    pub fn with_timing(mut self, timing: SelectTiming) -> Self {
        self.timing = timing;
        self
    }

    /// The plugged-in keys' device paths.
    pub fn devices(&self) -> Result<Vec<String>, CtapError> {
        self.source.list()
    }

    /// Ends every operation that runs now ([`for_one`](Self::for_one): the ones started through
    /// this object), whatever thread it is on: the key stops waiting for a
    /// touch, and nothing else of the operation starts (no approval key after a cancelled touch).
    /// Returns at once; the operations end with [`CtapError::Cancelled`] shortly after.
    pub fn cancel(&self) {
        match &self.scope {
            Some(scope) => self.calls.cancel_scope(&self.source, scope),
            None => self.calls.cancel_all(&self.source),
        }
    }

    /// `getPinRetries`. With several keys plugged in, the lowest (the PIN may go to any of them).
    /// [`CtapError::NoDevice`] when none is plugged in.
    pub fn pin_retries(&self) -> Result<u8, CtapError> {
        let paths = self.source.list()?;
        let mut lowest: Option<u8> = None;
        for p in &paths {
            let n = self.source.open(p)?.pin_retries()?;
            lowest = Some(lowest.map_or(n, |l| l.min(n)));
        }
        lowest.ok_or(CtapError::NoDevice)
    }

    /// The key to use: the only one, or the one the user touches.
    pub fn choose(&self) -> Result<S::Device, CtapError> {
        self.choose_for(&self.begin()).map(|(_, d)| d)
    }

    /// [`choose`](Self::choose) within `op`; also its path.
    fn choose_for(&self, op: &Op) -> Result<(String, S::Device), CtapError> {
        let mut paths = self.source.list()?;
        let path = match paths.len() {
            0 => return Err(CtapError::NoDevice),
            1 => paths.remove(0),
            _ => self.touch_select(op, paths)?,
        };
        let dev = self.source.open(&path)?;
        Ok((path, dev))
    }

    /// Touch-to-select (see the [module docs](self)).
    fn touch_select(&self, op: &Op, paths: Vec<String>) -> Result<String, CtapError> {
        let part = self.calls.begin_part(op)?;
        let r = self.touch_first(&part, paths);
        // The keys not touched stop blinking.
        self.calls.cancel_op(&self.source, &part);
        if op.cancelled() {
            return Err(CtapError::Cancelled);
        }
        r
    }

    /// The path of the key touched first.
    fn touch_first(&self, op: &Op, paths: Vec<String>) -> Result<String, CtapError> {
        let (tx, rx) = mpsc::channel();
        let n = paths.len();
        for path in paths {
            let (source, calls, op) = (self.source.clone(), self.calls.clone(), op.clone());
            let tx = tx.clone();
            let req = AssertReq {
                client_data_hash: random()?,
                rp_id: SELECT_RP_ID.into(),
                allow: vec![random::<32>()?.to_vec()],
                up: true,
            };
            std::thread::Builder::new()
                .name("pvault-ctap-select".into())
                .spawn(move || {
                    let t0 = Instant::now();
                    let r = source.open(&path).and_then(|d| {
                        calls.run(&op, &path, || d.get_assertion(&req, None).map(|_| ()))
                    });
                    let _ = tx.send((path, t0.elapsed(), r));
                })
                .map_err(|_| CtapError::Device("thread".into()))?;
        }
        drop(tx);
        let deadline = Instant::now() + self.timing.timeout;
        let mut done = 0;
        while done < n {
            let left = deadline.saturating_duration_since(Instant::now());
            match rx.recv_timeout(left) {
                Ok((path, took, r)) => {
                    done += 1;
                    let touched = matches!(r, Ok(()) | Err(CtapError::NoCredentials))
                        && took >= self.timing.min_touch;
                    if touched {
                        return Ok(path);
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => return Err(CtapError::Timeout),
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        Err(CtapError::SeveralDevices)
    }

    /// `makeCredential` for the server (api.md §4.5). Returns the `toJSON()` registration.
    pub fn register(
        &self,
        options: &Value,
        origin: &str,
        pin: &SecretString,
    ) -> Result<Value, CtapError> {
        let (req, cdj) = make_credential_request(options, origin)?;
        let op = self.begin();
        let (path, dev) = self.choose_for(&op)?;
        if !dev.has_pin() {
            return Err(CtapError::PinNotSet);
        }
        let out = self.calls.run(&op, &path, || {
            dev.make_credential(&req, Some(pin.expose_secret()))
        })?;
        let ad = AuthData::parse(&out.auth_data)?;
        check_uv(&ad, &req.rp_id)?;
        // D52: credProtect 3 enforced; a key that ignored it must not be registered.
        if ad.cred_protect != Some(3) {
            return Err(CtapError::Unsupported(
                "the key did not apply credProtect 3".into(),
            ));
        }
        registration_json(&cdj, &out)
    }

    /// `getAssertion` for the server (login, enrolment, step-up). Returns the `toJSON()` assertion.
    pub fn assert(
        &self,
        options: &Value,
        origin: &str,
        pin: &SecretString,
    ) -> Result<Value, CtapError> {
        let (req, cdj) = get_assertion_request(options, origin)?;
        let op = self.begin();
        let (path, dev) = self.choose_for(&op)?;
        if !dev.has_pin() {
            return Err(CtapError::PinNotSet);
        }
        let out = self.calls.run(&op, &path, || {
            dev.get_assertion(&req, Some(pin.expose_secret()))
        })?;
        if !req.allow.contains(&out.credential_id) {
            return Err(CtapError::Device("answered with another credential".into()));
        }
        check_uv(&AuthData::parse(&out.auth_data)?, &req.rp_id)?;
        Ok(assertion_json(&cdj, &out))
    }

    /// The D46 touch: a user-presence-only assertion for one of `approval_ids` (local approval
    /// keys) over `challenge`. The caller verifies the signature (core
    /// `verify_approval_assertion`). With several keys plugged in, a silent probe (`up = false`,
    /// no touch) finds the key that holds one, so only that key blinks.
    /// [`CtapError::NoCredentials`] = no plugged-in key holds one: fall back to
    /// [`approval_with_pin`](Self::approval_with_pin).
    pub fn approval_touch(
        &self,
        approval_ids: &[Vec<u8>],
        challenge: &[u8; 32],
    ) -> Result<AssertOut, CtapError> {
        let op = self.begin();
        // No key plugged in comes first: the daemon then waits for one (owner report 2026-11-24),
        // instead of asking for a PIN no key can take.
        let paths = self.source.list()?;
        if paths.is_empty() {
            return Err(CtapError::NoDevice);
        }
        if approval_ids.is_empty() {
            return Err(CtapError::NoCredentials);
        }
        let target = match paths.as_slice() {
            [] => return Err(CtapError::NoDevice),
            [one] => one.clone(),
            many => {
                let probe = AssertReq {
                    client_data_hash: random()?,
                    rp_id: APPROVAL_RP_ID.into(),
                    allow: approval_ids.to_vec(),
                    up: false,
                };
                many.iter()
                    .find(|p| {
                        self.source
                            .open(p)
                            .and_then(|d| d.get_assertion(&probe, None))
                            .is_ok()
                    })
                    .cloned()
                    .ok_or(CtapError::NoCredentials)?
            }
        };
        let req = AssertReq {
            client_data_hash: approval_client_data_hash(challenge),
            rp_id: APPROVAL_RP_ID.into(),
            allow: approval_ids.to_vec(),
            up: true,
        };
        let dev = self.source.open(&target)?;
        let out = self
            .calls
            .run(&op, &target, || dev.get_assertion(&req, None))?;
        if !approval_ids.contains(&out.credential_id) {
            return Err(CtapError::Device("answered with another credential".into()));
        }
        Ok(out)
    }

    /// The approval fallback: PIN + touch on one of the account's server credentials
    /// (`server_ids`, RP `rp_id`) over the approval hash of `challenge` (no server is involved, so
    /// no clientDataJSON). With `create_approval_key`, the same key then makes a local approval key
    /// with the same PIN (one more touch); if that second step fails the approval still stands.
    pub fn approval_with_pin(
        &self,
        rp_id: &str,
        server_ids: &[Vec<u8>],
        challenge: &[u8; 32],
        pin: &SecretString,
        create_approval_key: bool,
    ) -> Result<PinApproval, CtapError> {
        if server_ids.is_empty() {
            return Err(CtapError::NoCredentials);
        }
        let op = self.begin();
        let (path, dev) = self.choose_for(&op)?;
        if !dev.has_pin() {
            return Err(CtapError::PinNotSet);
        }
        let req = AssertReq {
            client_data_hash: approval_client_data_hash(challenge),
            rp_id: rp_id.into(),
            allow: server_ids.to_vec(),
            up: true,
        };
        let out = self.calls.run(&op, &path, || {
            dev.get_assertion(&req, Some(pin.expose_secret()))
        })?;
        if !server_ids.contains(&out.credential_id) {
            return Err(CtapError::Device("answered with another credential".into()));
        }
        check_uv(&AuthData::parse(&out.auth_data)?, rp_id)?;
        let approved_at = std::time::Instant::now();
        let created = if create_approval_key {
            match self
                .calls
                .run(&op, &path, || Self::make_approval_key(&dev, pin))
            {
                Ok(k) => Some(k),
                Err(e) => {
                    tracing::info!(error = %e, "approval key not made; the next approval asks the PIN again");
                    None
                }
            }
        } else {
            None
        };
        Ok(PinApproval {
            server_credential_id: out.credential_id,
            created,
            approved_at,
        })
    }

    /// Makes a local approval key (credProtect 2, rk = false, ES256) on `dev`.
    fn make_approval_key(dev: &S::Device, pin: &SecretString) -> Result<NewApprovalKey, CtapError> {
        let req = MakeCredReq {
            client_data_hash: approval_client_data_hash(&random()?),
            rp_id: APPROVAL_RP_ID.into(),
            rp_name: "Password Vault local approvals".into(),
            user_id: random::<16>()?.to_vec(),
            user_name: APPROVAL_USER_NAME.into(),
            user_display: APPROVAL_USER_NAME.into(),
            alg: -7,
            exclude: Vec::new(),
            cred_protect: 2,
        };
        let out = dev.make_credential(&req, Some(pin.expose_secret()))?;
        let ad = AuthData::parse(&out.auth_data)?;
        if ad.rp_id_hash != approval_rp_id_hash() || ad.flags & FLAG_UP == 0 {
            return Err(CtapError::Device(
                "approval key answer does not check out".into(),
            ));
        }
        // A credProtect-3 key would refuse touch-only approvals; 1 or 2 both allow them with the id.
        if ad.cred_protect == Some(3) {
            return Err(CtapError::Unsupported(
                "approval key came back credProtect 3".into(),
            ));
        }
        Ok(NewApprovalKey {
            credential_id: ad
                .credential_id
                .ok_or(CtapError::Device("no credential id".into()))?,
            public_key: ad
                .es256_public_key
                .ok_or(CtapError::Unsupported("no ES256 key".into()))?,
            sign_count: ad.sign_count,
        })
    }
}

#[cfg(test)]
mod tests;
