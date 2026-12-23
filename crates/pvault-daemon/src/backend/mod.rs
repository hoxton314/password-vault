//! The real [`Backend`]: core's client flows behind the daemon's IPC.
//!
//! - **Device state** ([`Store`]): core's `DeviceState` in `~/.local/share/pvault/device-state.bin`,
//!   saved after every sign-in, sync and commit.
//! - **Unlock by master password**: pre-login → Argon2id on a blocking thread → open the device key
//!   ([`SignerFactory`]) → login with the boot marker → sync. Sign-up, `MP` change and recovery
//!   check the new `MP` against D33/D56 first.
//! - **Quick unlock** ([`QuickUnlock`], crypto §8.3): enabled per unlock with
//!   [`Request::EnableQuickUnlock`]; `KEK` sealed by core, the `LocalWrapKey` wrapped by the platform.
//! - **Multi-step flows** (sign-up api.md §3, enrolment §4.4, recovery §4.12) keep their state here
//!   between requests; only one runs at a time.
//! - **YubiKeys** ([`SecurityKeys`]): PIN prompt, touch prompt, fingerprint confirmation
//!   (`ceremony`).
//! - **The vault** ([`Vault`]): the unlocked client, its item API, events.

mod account;
mod approvals;
mod attachments;
mod authenticator;
pub(crate) mod ceremony;
#[cfg(feature = "ctap")]
pub mod ctap;
mod errors;
mod fill;
pub(crate) mod fingerprint;
mod flows;
pub(crate) mod health;
pub mod icons;
mod items;
mod keyless;
pub(crate) mod keyring_vaults;
mod local_tags;
mod one_pin;
mod passkeys;
pub(crate) mod quick_anchor;
// D73: the records test's view of this device's recorded generation (Linux, like the paste service).
#[cfg(unix)]
#[doc(hidden)]
pub use quick_anchor::paste_record_generation_for_tests;
mod renames;
pub(crate) mod rescue_copy;
pub(crate) mod rotation;
mod seams;
mod store;
mod sync;
mod tools;
#[cfg(feature = "tpm")]
pub mod tpm;
mod transport;
mod trash;
mod trusted_keys;
mod vault;
// D66: wired on Linux only for now (passkeys); compiled everywhere.
#[cfg_attr(not(unix), allow(dead_code))]
mod verify_user;

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pvault_core::client::{Client, ClientConfig as CoreConfig, DeviceState, Transport};
use pvault_core::device::{
    BOOT_ID_LEN, DevicePublicKey, LocalUnlockContext, LocalWrapKey, SignAlg, StoredLocalUnlock,
    boot_marker,
};
use pvault_core::kdf::{AuthKey, CheckedKdfParams, KdfNotice, Kek, derive_auth_key_and_kek};
use pvault_core::secret::SecretString;
use pvault_native::ipc::{
    ErrorCode, IpcError, PendingRecoveryView, QuickUnlockUnsupported, RecoveryView, Reply, Request,
};

#[cfg(unix)]
pub use fill::SessionFill;
pub use fill::{FillPort, TypeText};
pub use items::Exposure;
pub(crate) use passkeys::passkey_code;
pub use rescue_copy::RescueNotice;
pub use seams::{
    ApprovalKeyError, ApprovalKeys, ApprovalUndo, AttestRound, AttestStart, DaemonSigner,
    FingerprintEvent, FingerprintReader, KeyError, NewApprovalKey, NoApprovalKeys, NoQuickUnlock,
    NoSecurityKeys, QuickUnlock, QuickUnlockError, SecurityKeys, SignerError, SignerFactory,
    SoftwareSigners, TouchApproval, TouchOutcome, WhichApprovalKey,
};
pub use store::{KEYRING_INDEX, QuickKind, Store, StoreError};
#[cfg(unix)]
pub(crate) use verify_user::VerifyFor;

/// The data-dir files sign-out deletes besides the device state (tests).
#[doc(hidden)]
pub fn store_local_extras() -> &'static [&'static str] {
    store::LOCAL_EXTRAS
}
pub use transport::AnyTransport;
#[cfg(unix)]
pub(crate) use vault::AnchoredFile;
pub use vault::{DaemonClient, Loosen, Updated, Vault};
pub(crate) use vault::{IconFail, IconSet};

use crate::daemon::{Backend, ItemUpdate, Outcome, Prompter, Release, UntrustedUpdate};
/// A core client error as an IPC error (the paste service's fallback mapping).
pub(crate) use errors::ipc as ipc_error;
use errors::{bad, ce, internal};

/// The local copy of the D22 limit for the quick-unlock blob (`not_after_ms`, crypto §8.3); the
/// server's check is the real one.
const QUICK_UNLOCK_MAX_AGE_MS: u64 = 14 * 24 * 3600 * 1000;
/// Shortest quick-unlock PIN (D60, owner 2026-11-16; was 6). The TPM layer takes 4 too.
pub const MIN_QUICK_PIN: usize = {
    // Install-policy option 17: the compiled minimum, never below Linux's floor of 4 (D60).
    let m = pvault_core::policy::COMPILED.pin_min as usize;
    if m > 4 { m } else { 4 }
};
/// Wrong PINs in a row after which the quick-unlock record is deleted (the TPM's own DA lockout
/// allows more; this keeps a short PIN from being the only barrier for the whole DA budget).
const MAX_WRONG_PINS: u32 = pvault_core::policy::COMPILED.pin_tries;

/// Why a quick-unlock record was deleted: the reason code in the log line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Dropped {
    /// Past `not_after`, bound to another boot, or doesn't parse (crypto §8.3).
    NotValid,
    /// The wrong-PIN count next to the record is missing (P3A-10: tampered, or from before it).
    PinCountMissing,
    /// The wrong-PIN count couldn't be written before a PIN check.
    PinCountUnwritable,
    /// Five wrong PINs in a row (D60/D64).
    TooManyWrongPins,
    /// The TPM can't use the sealed object any more.
    TpmUnusable,
    /// The record didn't open under the KEK context (tampered or another account/device).
    DoesNotOpen,
    /// The record opened with the PIN but released a `KEK` other than this unlocked session's:
    /// another same-uid process wrote it (audit run 1, C1).
    NotThisSession,
    /// A D64 record without its login's `boot_marker`.
    MarkerMissing,
    /// The server answered `mp_required` to the quick unlock.
    ServerMpRequired,
    /// A D64 record whose setting tag doesn't verify under the KEK it released.
    SettingInvalid,
    /// A D64 record whose setting generation is below the vault's record or the RAM floor.
    SettingRolledBack,
    /// A D64 record whose setting isn't current once the vault is open.
    SettingNotCurrent,
    /// A D64 record with no setting file.
    NoRestartSetting,
    /// "Require the master password after a restart" was turned back on.
    RestartSettingOn,
    /// Quick unlock was turned off.
    QuickUnlockOff,
    /// A new seal replaced the record of the other kind.
    Replaced,
    /// The master password changed (the record seals the old KEK).
    MpChanged,
    /// This device signed out.
    SignedOut,
    /// D64: a master-password login stored this boot's `boot_marker` at the server, so a record of
    /// an earlier boot can't pass its `restart` check any more.
    MpLoginMovedMarker,
    /// Quick unlock can't be used with this device key (a software key, or the server said
    /// `not_supported`): a record sealed anyway is useless (owner report 2026-11-24).
    NotSupported,
    /// The device's PIN changed (crypto §26.5.1) and the record couldn't follow it, or a new
    /// approval key was made with no `MP` entry to seal again from.
    PinChanged,
}

/// A quick-unlock record opened with its PIN ([`DaemonBackend::open_quick_record`]).
pub(crate) struct OpenedQuick {
    pub(crate) state: DeviceState,
    pub(crate) kek: Kek,
    pub(crate) kind: QuickKind,
    pub(crate) lwk: LocalWrapKey,
    pub(crate) stored: Vec<u8>,
}

impl Dropped {
    /// The stable code logged.
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::NotValid => "not_valid",
            Self::PinCountMissing => "pin_count_missing",
            Self::PinCountUnwritable => "pin_count_unwritable",
            Self::TooManyWrongPins => "too_many_wrong_pins",
            Self::TpmUnusable => "tpm_unusable",
            Self::DoesNotOpen => "does_not_open",
            Self::NotThisSession => "not_this_session",
            Self::MarkerMissing => "marker_missing",
            Self::ServerMpRequired => "server_mp_required",
            Self::SettingInvalid => "setting_invalid",
            Self::SettingRolledBack => "setting_rolled_back",
            Self::SettingNotCurrent => "setting_not_current",
            Self::NoRestartSetting => "no_restart_setting",
            Self::RestartSettingOn => "restart_setting_on",
            Self::QuickUnlockOff => "quick_unlock_off",
            Self::Replaced => "replaced",
            Self::MpChanged => "mp_changed",
            Self::SignedOut => "signed_out",
            Self::MpLoginMovedMarker => "mp_login_moved_marker",
            Self::NotSupported => "not_supported",
            Self::PinChanged => "pin_changed",
        }
    }

    /// An outcome the owner asked for, or the normal end of a record (INFO); the rest is WARN.
    fn expected(self) -> bool {
        matches!(
            self,
            Self::NotValid
                | Self::RestartSettingOn
                | Self::QuickUnlockOff
                | Self::Replaced
                | Self::MpChanged
                | Self::SignedOut
                | Self::MpLoginMovedMarker
                | Self::NotSupported
                | Self::PinChanged
        )
    }
}

/// What the backend needs of a transport (both of [`AnyTransport`]'s are).
pub trait DaemonTransport: Transport + Clone + Send + Sync + 'static {}
impl<T: Transport + Clone + Send + Sync + 'static> DaemonTransport for T {}

/// The platform parts the backend uses (see `seams`).
pub struct BackendParts {
    /// `DeviceSignKP` (software today, TPM later).
    pub signers: Arc<dyn SignerFactory>,
    /// TPM + PIN quick unlock (none today).
    pub quick: Arc<dyn QuickUnlock>,
    /// CTAP2 to YubiKeys (none until the `ctap` work lands).
    pub keys: Arc<dyn SecurityKeys>,
}

impl Default for BackendParts {
    fn default() -> Self {
        Self {
            signers: Arc::new(SoftwareSigners),
            quick: Arc::new(NoQuickUnlock),
            keys: Arc::new(NoSecurityKeys),
        }
    }
}

/// See the [module docs](self).
pub struct DaemonBackend<T: Transport> {
    transport: T,
    config: CoreConfig,
    /// See [`Self::set_clock_ahead_for_tests`].
    clock_ahead: Arc<AtomicU64>,
    store: Store,
    parts: BackendParts,
    /// The device state as last loaded or saved (for `has_account` / `username`).
    device: Mutex<Option<DeviceState>>,
    pending: tokio::sync::Mutex<flows::Flow<T>>,
    /// What [`Backend::on_lock`] / [`Backend::on_disconnect`] couldn't drop at once because a flow
    /// request held `pending` (P3A-4); the next flow request drops it.
    flow_drops: Mutex<flows::FlowDrops>,
    /// One PIN check at a time (unlock or D61 owner confirmation), so the wrong-PIN count can't be
    /// raced by parallel guesses.
    quick_turn: tokio::sync::Mutex<()>,
    /// D64: the highest setting generation seen (RAM floor against a rollback while running).
    persist_floor: AtomicU64,
    /// D64: a generation whose vault record couldn't be written yet (retried at each unlock).
    persist_due: Mutex<Option<u64>>,
    /// The saved lock policy: the highest generation seen (RAM floor).
    lock_floor: AtomicU64,
    boot_id: [u8; BOOT_ID_LEN],
    restore: Arc<AtomicBool>,
    /// Hotkey fill (`None` off Hyprland: fill requests answer `Unsupported`).
    fill: std::sync::OnceLock<Arc<dyn FillPort<T>>>,
    /// D65: passkey creates prepared and not yet committed, per connection (`passkeys`).
    passkeys: passkeys::Pending,
    /// IP-4: the server's last policy values (`/v1/meta`, `/v1/session`) for the live policy.
    server_policy: Mutex<(
        Option<pvault_core::policy::ServerPolicy>,
        Option<pvault_core::policy::ServerAccount>,
    )>,
    /// IP-4: the live policy as last computed (used while the vault's client is busy).
    live: Mutex<crate::live_policy::LivePolicy>,
    /// IP-4: this device's TPM approval key (crypto §26.5); unset = none.
    approval: std::sync::OnceLock<Arc<dyn ApprovalKeys>>,
    /// D114: the fingerprint reader (unset: none).
    fingerprint: std::sync::OnceLock<Arc<dyn FingerprintReader>>,
    /// D119: what the owner should know about this computer's copy ([`Self::rescue_notices`]).
    rescue_notices: tokio::sync::broadcast::Sender<RescueNotice>,
    /// D74 test hooks (`*_for_tests`): 1 = stop after the server's answer, 2 = report a gateway
    /// error after the server's answer. 0 in a running daemon.
    upgrade_hook: std::sync::atomic::AtomicU8,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Makes the future `f` returns inside this small frame and moves it to the heap.
///
/// The request dispatchers (`Daemon::handle_request`, `handle_locked`, `flow_request`,
/// `keyless_flow_request`) have dozens of await sites. In a debug build each site's child
/// future is a separate temporary in the dispatcher's poll frame, so `Box::pin(self.call())`
/// still costs the dispatcher a frame slot as big as the child future, and the nested
/// dispatchers used about 1.9 MB of a worker's 2 MiB stack before a keyless sign-up reached
/// its own work (D100 F1). Built here, a child future costs the dispatcher only a pointer.
#[inline(never)]
pub(crate) fn boxed<'a, F, Fut>(f: F) -> std::pin::Pin<Box<Fut>>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future + 'a,
{
    Box::pin(f())
}

/// Wall-clock ms since the Unix epoch (the core's clock; the lock timers use `CLOCK_BOOTTIME`).
pub fn wall_clock_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// The platform this daemon enrols as (`devices.platform`, the ceremony origin, the
/// `Pvault-Client` prefix): `linux`, or `windows` in the Windows build (`pvault-winsvc`, Phase 9).
#[cfg(not(windows))]
pub const PLATFORM: pvault_core::client::Platform = pvault_core::client::Platform::Linux;
/// The platform this daemon enrols as (`devices.platform`, the ceremony origin, the
/// `Pvault-Client` prefix): `windows` in this build (`pvault-winsvc`, Phase 9).
#[cfg(windows)]
pub const PLATFORM: pvault_core::client::Platform = pvault_core::client::Platform::Windows;

/// `/proc/sys/kernel/random/boot_id` as 16 bytes (crypto §8.3).
#[cfg(not(windows))]
pub fn read_boot_id() -> std::io::Result<[u8; BOOT_ID_LEN]> {
    let text = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    parse_uuid(text.trim()).ok_or_else(|| std::io::Error::other("boot_id is not a UUID"))
}

/// Windows: `pvault_win::boot` (boot counter + logon session, hashed).
#[cfg(windows)]
pub fn read_boot_id() -> std::io::Result<[u8; BOOT_ID_LEN]> {
    pvault_win::boot::read_boot_id()
}

#[cfg_attr(windows, allow(dead_code))]
fn parse_uuid(s: &str) -> Option<[u8; BOOT_ID_LEN]> {
    let hex: Vec<u8> = s.bytes().filter(|b| *b != b'-').collect();
    if hex.len() != 32 {
        return None;
    }
    let mut out = [0u8; BOOT_ID_LEN];
    for (i, o) in out.iter_mut().enumerate() {
        let pair = std::str::from_utf8(&hex[2 * i..2 * i + 2]).ok()?;
        *o = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(out)
}

/// This machine's name, the default device name. Windows: the computer's DNS host name.
#[cfg(windows)]
pub(crate) fn hostname() -> String {
    pvault_win::console::computer_name()
        .map(|s| {
            s.chars()
                .filter(|c| !c.is_control())
                .take(64)
                .collect::<String>()
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Windows".into())
}

/// This machine's name, the default device name.
#[cfg(not(windows))]
pub(crate) fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|s| {
            s.trim()
                .chars()
                .filter(|c| !c.is_control())
                .take(64)
                .collect::<String>()
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Linux".into())
}

/// Argon2id on a blocking thread.
pub(crate) async fn derive(
    mp: SecretString,
    record: CheckedKdfParams,
) -> Result<(AuthKey, Kek), IpcError> {
    tokio::task::spawn_blocking(move || derive_auth_key_and_kek(&mp, &record))
        .await
        .map_err(|_| internal("key derivation failed"))?
        .map_err(|e| ce(e.into()))
}

/// The D33/D56 check of a new master password. Returns a 0–4 score for the UI.
pub(crate) fn check_new_mp(mp: &SecretString, username: &str) -> Result<u8, IpcError> {
    mp_verdict(&pvault_core::strength::estimate_master_password(
        mp,
        &[username],
    ))
}

/// [`check_new_mp`] against the floor `record` carries (IP-9 review M1: the signed policy may raise
/// it above the compiled one), so the message names the floor the derivation will enforce. A record
/// without the rule adds nothing here (the derivation decides).
pub(crate) fn check_new_mp_for(
    mp: &SecretString,
    record: &pvault_core::kdf::CheckedKdfParams,
) -> Result<(), IpcError> {
    match record.new_mp_strength(mp) {
        Some(s) => mp_verdict(&s).map(|_| ()),
        None => Ok(()),
    }
}

fn mp_verdict(s: &pvault_core::strength::MpStrength) -> Result<u8, IpcError> {
    if s.is_accepted() {
        Ok(if s.bits >= 100.0 { 4 } else { 3 })
    } else {
        let min = s.min_bits;
        // A refused MP can still estimate at 80+ bits (a guessable pattern, D33).
        Err(bad(if s.bits >= min {
            "master password too weak: it follows a guessable pattern; use random words".to_owned()
        } else {
            format!(
                "master password too weak: about {:.0} bits, at least {min:.0} needed",
                s.bits
            )
        }))
    }
}

fn secret(f: pvault_native::ipc::SecretField) -> Result<SecretString, IpcError> {
    f.into_secret_string().ok_or_else(|| bad("not UTF-8"))
}

/// Compares a typed kit with the printed one (both parsed, so spacing and case don't matter).
pub(crate) fn kit_matches(printed: &SecretString, typed: &str) -> Result<(), IpcError> {
    use pvault_core::kdf::RecoveryKey;
    let wrong = || IpcError::new(ErrorCode::WrongCredentials, "the typed kit does not match");
    let a = RecoveryKey::parse_printed(printed.expose_secret()).map_err(|_| internal("kit"))?;
    let b = RecoveryKey::parse_printed(typed).map_err(|e| {
        IpcError::new(
            ErrorCode::WrongCredentials,
            format!("the typed kit does not parse ({})", e.code()),
        )
    })?;
    if a.to_printed().expose_secret() == b.to_printed().expose_secret() {
        Ok(())
    } else {
        Err(wrong())
    }
}

/// The "quick unlock is on" flag's tag: `HMAC-SHA-256(key = KEK, "pvault/v1/linux-quick-unlock-on"
/// ‖ account_id ‖ device_id)`. Only this account's `KEK` makes it, so a same-uid process can't
/// write a flag a seal accepts; it changes with the `KEK` (an MP change re-tags it on this device).
/// The lock policy file's tag: `HMAC-SHA-256(key = KEK, "pvault/v2/lock-policy" ‖ account_id ‖
/// device_id ‖ "<g> <values>")`, as written in the file. Only this account's `KEK` makes it, so a
/// same-uid process can't write a looser policy; the generation `g` is anchored in the vault
/// (`quick_anchor::Record::LockPolicy`), so it can't write back an older one either.
pub(crate) fn lock_policy_mac(
    kek: &[u8; 32],
    account_id: &[u8],
    device_id: &[u8],
    body: &str,
) -> hmac::Hmac<sha2::Sha256> {
    use hmac::{Hmac, KeyInit, Mac};
    let mut m = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(kek)
        .unwrap_or_else(|_| unreachable!("HMAC takes any key length"));
    m.update(b"pvault/v2/lock-policy");
    m.update(account_id);
    m.update(device_id);
    m.update(body.as_bytes());
    m
}

/// D72: the tag of a device-local settings file (the paste settings), HMAC-SHA-256 under the
/// `KEK` like the lock policy's, with its own `label` so the two never verify each other.
// D72: used by the paste service (Linux only for now).
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn settings_mac(
    kek: &[u8; 32],
    label: &[u8],
    account_id: &[u8],
    device_id: &[u8],
    body: &str,
) -> hmac::Hmac<sha2::Sha256> {
    use hmac::{Hmac, KeyInit, Mac};
    let mut m = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(kek)
        .unwrap_or_else(|_| unreachable!("HMAC takes any key length"));
    m.update(label);
    m.update(&[0]);
    m.update(account_id);
    m.update(device_id);
    m.update(body.as_bytes());
    m
}

/// The policy's values as the file holds them (and the tag covers).
fn lock_policy_body(p: &pvault_native::config::LockPolicy) -> String {
    format!(
        "{} {} {} {} {}",
        p.idle_minutes,
        p.mp_max_age_days,
        u8::from(p.on_screen_lock),
        u8::from(p.on_suspend),
        p.clipboard_clear_seconds
    )
}

/// Parses `v2 <g> <body> <hex tag>` into the generation, the tagged text (`<g> <body>`), the
/// policy and the tag.
#[allow(clippy::type_complexity)]
fn parse_lock_policy(
    line: &str,
) -> Option<(u64, String, pvault_native::config::LockPolicy, [u8; 32])> {
    let rest = line.trim().strip_prefix("v2 ")?;
    let (tagged, hex) = rest.rsplit_once(' ')?;
    let (g, body) = tagged.split_once(' ')?;
    let g: u64 = g.parse().ok()?;
    if format!("{g} {body}") != tagged {
        return None;
    }
    let mut tag = [0u8; 32];
    hex::decode_to_slice(hex, &mut tag).ok()?;
    let v: Vec<&str> = body.split(' ').collect();
    let [idle, mp, screen, suspend, clip] = v.as_slice() else {
        return None;
    };
    let flag = |s: &str| match s {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    };
    let p = pvault_native::config::LockPolicy {
        idle_minutes: idle.parse().ok()?,
        mp_max_age_days: mp.parse().ok()?,
        on_screen_lock: flag(screen)?,
        on_suspend: flag(suspend)?,
        clipboard_clear_seconds: clip.parse().ok()?,
    };
    // Canonical only: the body must be exactly what we would write.
    (lock_policy_body(&p) == body).then(|| (g, tagged.to_owned(), p, tag))
}

/// D64's "survives restarts" setting tag: `HMAC-SHA-256(key = KEK,
/// "pvault/v2/linux-quick-unlock-persistent" ‖ account_id ‖ device_id ‖ generation u64 BE)`; the
/// generation is anchored in the vault (`quick_anchor`, review 5).
pub(crate) fn quick_setting_mac(
    kek: &[u8; 32],
    account_id: &[u8],
    device_id: &[u8],
    generation: u64,
) -> hmac::Hmac<sha2::Sha256> {
    use hmac::{Hmac, KeyInit, Mac};
    let mut m = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(kek)
        .unwrap_or_else(|_| unreachable!("HMAC takes any key length"));
    m.update(b"pvault/v2/linux-quick-unlock-persistent");
    m.update(account_id);
    m.update(device_id);
    m.update(&generation.to_be_bytes());
    m
}

pub(crate) fn quick_flag_mac(
    kek: &[u8; 32],
    account_id: &[u8],
    device_id: &[u8],
) -> hmac::Hmac<sha2::Sha256> {
    use hmac::{Hmac, KeyInit, Mac};
    let mut m = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(kek)
        .unwrap_or_else(|_| unreachable!("HMAC takes any key length"));
    m.update(b"pvault/v1/linux-quick-unlock-on");
    m.update(account_id);
    m.update(device_id);
    m
}

impl<T: DaemonTransport> DaemonBackend<T> {
    /// A backend over `transport`, with its files in `store`. `boot_id` = [`read_boot_id`].
    pub fn new(
        transport: T,
        store: Store,
        parts: BackendParts,
        boot_id: [u8; BOOT_ID_LEN],
    ) -> Result<Self, StoreError> {
        let device = store.load_device()?;
        let clock_ahead = Arc::new(AtomicU64::new(0));
        let ahead = clock_ahead.clone();
        Ok(Self {
            transport,
            config: CoreConfig::new(
                format!("{}/{}", PLATFORM.as_str(), pvault_native::VERSION),
                Arc::new(move || wall_clock_ms().saturating_add(ahead.load(Ordering::Relaxed))),
            ),
            clock_ahead,
            store,
            parts,
            device: Mutex::new(device),
            pending: tokio::sync::Mutex::new(flows::Flow::default()),
            flow_drops: Mutex::new(flows::FlowDrops::default()),
            quick_turn: tokio::sync::Mutex::new(()),
            persist_floor: AtomicU64::new(0),
            persist_due: Mutex::new(None),
            lock_floor: AtomicU64::new(0),
            boot_id,
            restore: Arc::new(AtomicBool::new(false)),
            fill: std::sync::OnceLock::new(),
            passkeys: passkeys::Pending::default(),
            approval: std::sync::OnceLock::new(),
            fingerprint: std::sync::OnceLock::new(),
            rescue_notices: tokio::sync::broadcast::channel(4).0,
            server_policy: Mutex::new((None, None)),
            live: Mutex::new(crate::live_policy::LivePolicy::compiled()),
            upgrade_hook: std::sync::atomic::AtomicU8::new(0),
        })
    }

    /// D119: notices about this computer's own copy, for a desktop notification.
    pub fn rescue_notices(&self) -> tokio::sync::broadcast::Receiver<RescueNotice> {
        self.rescue_notices.subscribe()
    }

    /// Test hook: the core client's clock goes `ms` ahead of the computer's (what is over in the
    /// trash). Never set in a running daemon.
    #[doc(hidden)]
    pub fn set_clock_ahead_for_tests(&self, ms: u64) {
        self.clock_ahead.store(ms, Ordering::Relaxed);
    }

    /// Test hook (D74 crash test): the next device key upgrade stops right after the server's
    /// answer, before the local swap, as if the process had been killed there. Never set in a
    /// running daemon.
    #[doc(hidden)]
    pub fn stop_upgrade_after_server_for_tests(&self) {
        self.upgrade_hook.store(1, Ordering::SeqCst);
    }

    /// Test hook (D74 review finding 1): the next upgrade gets an API error although the server
    /// took the key (a gateway's 502 after the commit).
    #[doc(hidden)]
    pub fn fail_upgrade_after_server_for_tests(&self) {
        self.upgrade_hook.store(2, Ordering::SeqCst);
    }

    /// The hotkey-fill service, once installed (D72: the picker's "Type the latest paste").
    pub fn fill(&self) -> Option<Arc<dyn FillPort<T>>> {
        self.fill.get().cloned()
    }

    /// Installs the hotkey-fill service (once, at start; see `fill`).
    pub fn set_fill(&self, fill: Arc<dyn FillPort<T>>) {
        let _ = self.fill.set(fill);
    }

    /// IP-4: plugs in this device's TPM approval key (crypto §26.5;
    /// `tpm::platform_parts_with_approval`). Without it the device has none.
    pub fn set_approval_keys(&self, keys: Arc<dyn ApprovalKeys>) {
        let _ = self.approval.set(keys);
    }

    /// D114: plugs in the fingerprint reader (Linux: `fprintd::Fprintd::system`). Without it, or
    /// where the policy doesn't take a fingerprint, no prompt offers one.
    pub fn set_fingerprint_reader(&self, reader: Arc<dyn FingerprintReader>) {
        let _ = self.fingerprint.set(reader);
    }

    fn set_device(&self, state: Option<DeviceState>) {
        *lock(&self.device) = state;
    }

    fn load_state(&self) -> Result<DeviceState, IpcError> {
        let s = self
            .store
            .load_device()
            .map_err(|e| internal(e.to_string()))?
            .ok_or_else(|| bad("no account on this device"))?;
        self.set_device(Some(s.clone()));
        Ok(s)
    }

    fn marker(&self, state: &DeviceState) -> [u8; 16] {
        boot_marker(&self.boot_id, &state.device_id)
    }

    /// Builds the vault of a freshly signed-in client: save, sync, cache the state. A sync that
    /// fails because the server was restored still gives a vault (to acknowledge the restore).
    async fn open_vault(
        &self,
        client: DaemonClient<T>,
        events: &Prompter,
        kek: Kek,
        mp_entered: bool,
    ) -> Result<Vault<T>, IpcError> {
        self.parts
            .signers
            .enrolled(&client.device_state().device_id)
            .map_err(|e| internal(e.to_string()))?;
        self.store
            .save_device(client.device_state())
            .map_err(|e| internal(e.to_string()))?;
        // The device may sign in again by itself (D123) only where a quick unlock would do.
        let sign_in_marker = self.quick_ok().then(|| self.marker(client.device_state()));
        let vault = Vault::new(
            client,
            self.store.clone(),
            events.events(),
            self.restore.clone(),
            kek,
            mp_entered,
        );
        vault.sync_ram.set_marker(sign_in_marker);
        if let Err(e) = vault.sync().await
            && !self.restore.load(Ordering::SeqCst)
        {
            return Err(e);
        }
        let c = vault.client().await;
        self.set_device(Some(c.device_state().clone()));
        drop(c);
        Ok(vault)
    }

    fn local_ctx(state: &DeviceState) -> Result<LocalUnlockContext, IpcError> {
        let remembered = state.remembered().map_err(ce)?.ok_or_else(|| {
            IpcError::new(
                ErrorCode::MasterPasswordRequired,
                "no remembered KDF record",
            )
        })?;
        Ok(LocalUnlockContext {
            account_id: state.account_id,
            device_id: state.device_id,
            user_key_epoch: state.verifier.current_epoch.ok_or_else(|| {
                IpcError::new(ErrorCode::MasterPasswordRequired, "not synced yet")
            })?,
            kdf_params: remembered.params,
        })
    }

    /// D74: the server took the new key: the device state with it is saved first, then the staged
    /// TPM blob becomes the device key (a crash in between leaves a P-256 state with a staged
    /// blob, which [`Self::unlock_mp`] commits).
    pub(crate) fn finish_upgrade_locally(&self, state: &DeviceState) -> Result<(), IpcError> {
        self.store
            .save_device(state)
            .map_err(|e| internal(e.to_string()))?;
        self.set_device(Some(state.clone()));
        self.parts
            .signers
            .commit_upgrade()
            .map_err(|e| internal(e.to_string()))
    }

    async fn unlock_mp(&self, mp: SecretString, prompts: &Prompter) -> Result<Vault<T>, IpcError> {
        let state = self.load_state()?;
        // A crash after the state was saved with the new key but before the blob was committed.
        if SignAlg::from_code(state.sign_alg) == Ok(SignAlg::P256)
            && let Ok(Some(staged)) = self.parts.signers.staged_upgrade()
            && staged.public_key() == state.sign_pk
        {
            self.parts
                .signers
                .commit_upgrade()
                .map_err(|e| internal(e.to_string()))?;
        }
        let probe = Client::new(
            self.transport.clone(),
            DaemonSigner::placeholder(&state),
            self.config.clone(),
            state,
        );
        let pre = probe.prelogin().await.map_err(ce)?;
        let (auth_key, kek) = derive(mp, pre.params.clone()).await?;
        let (transport, _, state) = probe.into_parts();
        let key = self.parts.signers.open(&state, &kek).map_err(|e| match e {
            SignerError::WrongKek if pre.notice == KdfNotice::Changed => IpcError::new(
                ErrorCode::WrongCredentials,
                "wrong master password, or it was changed on another device (then sign this device in again)",
            ),
            SignerError::WrongKek => {
                IpcError::new(ErrorCode::WrongCredentials, "wrong master password")
            }
            SignerError::Unusable => IpcError::new(ErrorCode::Server, SignerError::Unusable.to_string()),
            other => internal(other.to_string()),
        })?;
        let marker = self.marker(&state);
        // D74 (crypto §25): a key upgrade whose answer never arrived is finished here.
        let staged = match self.parts.signers.staged_upgrade() {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(error = %e, "pending device key upgrade unreadable");
                None
            }
        };
        let mut client = Client::new(
            transport.clone(),
            DaemonSigner::new(key),
            self.config.clone(),
            state.clone(),
        );
        let mp_kek = kek.clone_secret();
        let retry = staged
            .as_ref()
            .map(|_| (auth_key.clone_secret(), kek.clone_secret()));
        match client
            .login_native(&pre.params, auth_key, kek, Some(marker))
            .await
        {
            Ok(()) => {
                // The old key still signs in: the server never took a new one, so a staged key
                // (readable or not, finding 2) is discarded.
                if staged.is_some() {
                    tracing::info!("device key upgrade was not applied by the server; discarded");
                }
                self.parts.signers.discard_upgrade();
            }
            Err(e) if e.is_api("signature_invalid") && staged.is_some() => {
                let (Some(new), Some((auth_key, kek))) = (staged, retry) else {
                    unreachable!("set together")
                };
                if let Ok(old) = DevicePublicKey::from_bytes(SignAlg::Ed25519, &state.sign_pk) {
                    // The tagged file (IP-9 review follow-up) needs this unlock's `KEK`.
                    let tagged = self.store.with_tag_key(local_tags::TagKey::derive_raw(
                        kek.expose_secret(),
                        state.account_id.as_bytes(),
                        state.device_id.as_bytes(),
                    ));
                    approvals::resign_approval_file(
                        &tagged,
                        &state.account_id,
                        &state.device_id,
                        &old,
                        new.as_ref(),
                    );
                }
                let mut st = state;
                st.sign_alg = SignAlg::P256.code();
                st.sign_pk = new.public_key();
                st.device_key_blob = None;
                let mut upgraded =
                    Client::new(transport, DaemonSigner::new(new), self.config.clone(), st);
                upgraded
                    .login_native(&pre.params, auth_key, kek, Some(marker))
                    .await
                    .map_err(|_| ce(e))?;
                self.finish_upgrade_locally(upgraded.device_state())?;
                tracing::info!("finished a device key upgrade the server had already applied");
                client = upgraded;
            }
            Err(e) => return Err(ce(e)),
        }
        // The server now holds this login's marker: a D64 record of an earlier boot is dead.
        self.retire_stale_persistent(&marker);
        let vault = self.open_vault(client, prompts, mp_kek, true).await?;
        self.flush_persist_anchor(&vault).await;
        Ok(vault)
    }

    /// Why quick unlock can't be used now, if it can't (owner report 2026-11-24, the laptop: a
    /// software-key device offered and sealed it, and every PIN unlock then failed with
    /// `mp_required` / `not_supported`). The server allows it on Linux only for a P-256 (TPM)
    /// device key (`quick_unlock_for`, crypto §8.3); a device keeps the kind of key it enrolled
    /// with until `pvault device upgrade-key` (D74).
    pub(crate) fn quick_unsupported(&self) -> Option<QuickUnlockUnsupported> {
        // Install-policy option 16: `mobile_only` / `none` keep quick unlock off desktops.
        if lock(&self.live).quick_unlock != pvault_core::policy::QuickUnlock::All {
            return Some(QuickUnlockUnsupported::ByPolicy);
        }
        if !self.parts.quick.available() {
            return Some(QuickUnlockUnsupported::NoTpm);
        }
        let device = lock(&self.device).clone()?;
        if SignAlg::from_code(device.sign_alg).ok() != Some(SignAlg::P256) {
            return Some(QuickUnlockUnsupported::SoftwareDeviceKey);
        }
        if self.server_refused_quick(&device) {
            return Some(QuickUnlockUnsupported::ServerRefused);
        }
        None
    }

    /// Whether quick unlock may be offered, sealed and used ([`Self::quick_unsupported`]).
    /// Wrong quick-unlock PINs before the record goes (install-policy option 18, live).
    pub(crate) fn max_wrong_pins(&self) -> u32 {
        lock(&self.live).pin_tries.min(MAX_WRONG_PINS)
    }

    pub(crate) fn quick_ok(&self) -> bool {
        self.quick_unsupported().is_none()
    }

    /// Whether the server answered `not_supported` to a quick unlock with **this** device key
    /// (the file holds `SHA-256(sign_pk)`, so a new key, D74, clears it by itself).
    fn server_refused_quick(&self, device: &DeviceState) -> bool {
        use sha2::Digest;
        let want: [u8; 32] = sha2::Sha256::digest(&device.sign_pk).into();
        self.store
            .load_data_file(store::QUICK_UNLOCK_SERVER_REFUSED)
            .ok()
            .flatten()
            .is_some_and(|v| v.as_slice() == want.as_slice())
    }

    /// Records the server's `not_supported` for this device key (see [`Self::server_refused_quick`]).
    fn note_server_refused_quick(&self, device: &DeviceState) {
        use sha2::Digest;
        let h: [u8; 32] = sha2::Sha256::digest(&device.sign_pk).into();
        if let Err(e) = self
            .store
            .save_data_file(store::QUICK_UNLOCK_SERVER_REFUSED, &h)
        {
            tracing::warn!(error = %e, "could not note the server's not_supported");
        }
    }

    /// The record a PIN unlock uses now: this boot's, else (D64) the persistent one while its
    /// setting file is there (its tag is checked under the `KEK` the record releases).
    fn quick_kind(&self) -> Option<QuickKind> {
        let has = |k| self.store.load_quick(k).ok().flatten().is_some();
        if has(QuickKind::Boot) {
            Some(QuickKind::Boot)
        } else if self.store.quick_persistent().is_some() && has(QuickKind::Persistent) {
            Some(QuickKind::Persistent)
        } else {
            None
        }
    }

    /// What a record of `kind` is bound to in its AD: this boot, or the persistent marker.
    fn bound_to(&self, kind: QuickKind) -> [u8; 16] {
        match kind {
            QuickKind::Boot => self.boot_id,
            QuickKind::Persistent => pvault_core::device::PERSISTENT_BOOT_ID,
        }
    }

    /// D64: a persistent record is used only if the setting's tag verifies under the `KEK` it
    /// released (a forged or restored-after-turning-on setting can't make it usable). Otherwise
    /// the record and the setting are deleted and the master password is needed.
    fn check_persistent_setting(
        &self,
        kind: QuickKind,
        state: &DeviceState,
        kek: &Kek,
    ) -> Result<(), IpcError> {
        if kind != QuickKind::Persistent {
            return Ok(());
        }
        use hmac::Mac;
        let ok = self.store.quick_persistent().is_some_and(|(g, tag)| {
            quick_setting_mac(
                kek.expose_secret(),
                state.account_id.as_bytes(),
                state.device_id.as_bytes(),
                g,
            )
            .verify_slice(&tag)
            .is_ok()
                && g >= self.persist_floor.load(Ordering::SeqCst)
        });
        if ok {
            return Ok(());
        }
        tracing::warn!("persistent quick-unlock record without a valid setting (D64)");
        self.delete_record(QuickKind::Persistent, Dropped::SettingInvalid);
        if let Err(e) = self.store.set_quick_persistent(None) {
            tracing::warn!(error = %e, "could not delete the D64 setting");
        }
        Err(IpcError::new(
            ErrorCode::MasterPasswordRequired,
            "quick unlock after a restart isn't turned on; use the master password",
        ))
    }

    /// Deletes both quick-unlock records (and the TPM-side state), logged with `why`.
    fn drop_quick(&self, why: Dropped) {
        self.delete_record(QuickKind::Boot, why);
        self.delete_record(QuickKind::Persistent, why);
        self.parts.quick.discard();
    }

    /// Deletes the record of `kind` and its wrong-PIN count. Every deletion goes through here so it
    /// is logged with a reason code (owner bug 2026-11-18: a D64 record vanished without a trace);
    /// nothing is logged when there was nothing to delete. No secrets in the log.
    fn delete_record(&self, kind: QuickKind, why: Dropped) {
        let existed = self.store.load_quick(kind).ok().flatten().is_some()
            || self.store.load_wrong_pins(kind).is_some();
        match self.store.delete_quick_kind(kind) {
            Ok(()) if !existed => {}
            Ok(()) if why.expected() => {
                tracing::info!(?kind, reason = why.code(), "quick-unlock record deleted");
            }
            Ok(()) => tracing::warn!(?kind, reason = why.code(), "quick-unlock record deleted"),
            Err(e) => tracing::warn!(
                ?kind,
                reason = why.code(),
                error = %e,
                "could not delete the quick-unlock record"
            ),
        }
    }

    /// D64: a master-password login just stored `marker` as the server's `boot_marker` (api.md
    /// §4.6). A persistent record sealed in an earlier boot carries that earlier login's marker,
    /// so the server would now refuse it (`restart`): it can't unlock any more and is deleted here,
    /// logged, so the status asks for the PIN with the master password (`quick_unlock_pin_wanted`)
    /// and the seal after this login replaces it with one bound to this login (crypto §8.3, a new
    /// record at every MP entry). A record sealed after a login in this boot carries this marker
    /// and stays.
    fn retire_stale_persistent(&self, marker: &[u8; 16]) {
        if self
            .store
            .load_quick(QuickKind::Persistent)
            .ok()
            .flatten()
            .is_none()
            || self.store.load_quick_marker().as_ref() == Some(marker)
        {
            return;
        }
        self.delete_record(QuickKind::Persistent, Dropped::MpLoginMovedMarker);
    }

    /// Whether an MP login now leaves a usable record: this boot's record, or a D64 persistent one
    /// sealed after a login in this boot (same `boot_marker`). See [`Self::retire_stale_persistent`].
    fn record_outlives_mp_login(&self) -> bool {
        if !self.quick_ok() {
            return false;
        }
        match self.quick_kind() {
            Some(QuickKind::Boot) => true,
            Some(QuickKind::Persistent) => {
                let device = lock(&self.device).clone();
                device.is_some_and(|state| {
                    self.store.load_quick_marker() == Some(self.marker(&state))
                })
            }
            None => false,
        }
    }

    /// Opens the quick-unlock record with `pin` (TPM unwrap, wrong-PIN count, the blob's own
    /// checks): the device state and the KEK it seals. Shared by the unlock and the D61 owner
    /// confirmation, so both count wrong PINs the same way.
    ///
    /// One check at a time (`quick_turn`), and the attempt is **charged before** the TPM call: the
    /// count is saved as one more wrong PIN first and reset only when the PIN was right, so a
    /// cancelled request (a lock, a dropped connection) or parallel guesses can't skip it.
    async fn open_quick(
        &self,
        pin: SecretString,
    ) -> Result<(DeviceState, Kek, QuickKind), IpcError> {
        let o = self.open_quick_record(pin).await?;
        Ok((o.state, o.kek, o.kind))
    }

    /// [`Self::open_quick`], also returning the record's bytes and its `LocalWrapKey` (crypto
    /// §26.5.1: "Change PIN" wraps the same key again under the new PIN).
    pub(crate) async fn open_quick_record(
        &self,
        pin: SecretString,
    ) -> Result<OpenedQuick, IpcError> {
        let turn = self.quick_turn.lock().await;
        self.open_quick_record_in_turn(pin, &turn).await
    }

    /// [`Self::open_quick_record`] for a caller already holding `quick_turn` ("Change PIN" holds it
    /// across its three steps, crypto §26.5.1).
    pub(crate) async fn open_quick_record_in_turn(
        &self,
        pin: SecretString,
        _turn: &tokio::sync::MutexGuard<'_, ()>,
    ) -> Result<OpenedQuick, IpcError> {
        let mp_needed = |m: &str| IpcError::new(ErrorCode::MasterPasswordRequired, m.to_owned());
        if let Some(why) = self.quick_unsupported() {
            return Err(mp_needed(why.text()));
        }
        let state = self.load_state()?;
        let kind = self
            .quick_kind()
            .ok_or_else(|| mp_needed("quick unlock is not set up"))?;
        let stored = self
            .store
            .load_quick(kind)
            .map_err(|e| internal(e.to_string()))?
            .ok_or_else(|| mp_needed("quick unlock is not set up"))?;
        let parsed = match StoredLocalUnlock::parse(&stored, &self.bound_to(kind), wall_clock_ms())
        {
            Ok(p) => p,
            Err(e) => {
                tracing::info!(reason = e.code(), ?kind, "quick-unlock record not valid");
                self.drop_quick(Dropped::NotValid);
                return Err(mp_needed("quick unlock expired"));
            }
        };
        // The wrong-PIN count lives next to the record (P3A-10): a daemon restart doesn't reset it.
        // A record without its counter was tampered with (or predates the counter): MP instead.
        let Some(wrong_before) = self.store.load_wrong_pins(kind) else {
            self.drop_quick(Dropped::PinCountMissing);
            return Err(mp_needed("quick unlock was reset; use the master password"));
        };
        if wrong_before >= self.max_wrong_pins() {
            self.drop_quick(Dropped::TooManyWrongPins);
            return Err(mp_needed("too many wrong PINs; use the master password"));
        }
        // Charge the attempt first.
        let n = wrong_before + 1;
        if let Err(e) = self.store.save_wrong_pins(kind, n) {
            tracing::warn!(error = %e, "could not save the wrong-PIN count");
            self.drop_quick(Dropped::PinCountUnwritable);
            return Err(mp_needed("quick unlock is off; use the master password"));
        }
        let refund = || {
            if let Err(e) = self.store.save_wrong_pins(kind, wrong_before) {
                tracing::warn!(error = %e, "could not restore the wrong-PIN count");
            }
        };
        let wrapped = parsed.platform_wrap().to_vec();
        let quick = self.parts.quick.clone();
        let lwk = tokio::task::spawn_blocking(move || quick.unwrap(&wrapped, &pin))
            .await
            .map_err(|_| internal("quick unlock failed"))?
            .map_err(|e| match e {
                QuickUnlockError::WrongPin => {
                    if n >= self.max_wrong_pins() {
                        self.drop_quick(Dropped::TooManyWrongPins);
                        mp_needed("too many wrong PINs; use the master password")
                    } else {
                        IpcError::new(ErrorCode::WrongCredentials, "wrong PIN")
                    }
                }
                // The record stays: it works again once the TPM's lockout recovers.
                // Not a wrong PIN: the attempt isn't counted.
                QuickUnlockError::LockedOut => {
                    refund();
                    mp_needed("the TPM is locked out; use the master password")
                }
                QuickUnlockError::Unusable => {
                    self.drop_quick(Dropped::TpmUnusable);
                    mp_needed("quick unlock is no longer usable")
                }
                QuickUnlockError::Platform(m) => {
                    refund();
                    internal(m)
                }
            })?;
        // Only a right PIN resets the count.
        if let Err(e) = self.store.save_wrong_pins(kind, 0) {
            tracing::warn!(error = %e, "could not reset the wrong-PIN count");
        }
        let ctx = Self::local_ctx(&state)?;
        let kek = parsed.open(&lwk, &ctx).map_err(|_| {
            self.drop_quick(Dropped::DoesNotOpen);
            mp_needed("quick unlock blob does not open")
        })?;
        Ok(OpenedQuick {
            state,
            kek,
            kind,
            lwk,
            stored,
        })
    }

    async fn unlock_quick(
        &self,
        pin: SecretString,
        prompts: &Prompter,
    ) -> Result<Vault<T>, IpcError> {
        let (state, kek, kind) = self.open_quick(pin).await?;
        self.check_persistent_setting(kind, &state, &kek)?;
        let key = self
            .parts
            .signers
            .open(&state, &kek)
            .map_err(|e| internal(e.to_string()))?;
        // D64: a persistent record sends the marker of the master-password login it was sealed
        // after (the one the server stored), not this boot's.
        let marker = match kind {
            QuickKind::Boot => self.marker(&state),
            QuickKind::Persistent => self.store.load_quick_marker().ok_or_else(|| {
                self.drop_quick(Dropped::MarkerMissing);
                IpcError::new(
                    ErrorCode::MasterPasswordRequired,
                    "quick unlock was reset; use the master password",
                )
            })?,
        };
        let mut client = Client::new(
            self.transport.clone(),
            DaemonSigner::new(key),
            self.config.clone(),
            state,
        );
        let session_kek = kek.clone_secret();
        if let Err(e) = client.quick_unlock(kek, marker).await {
            if e.is_api("mp_required") {
                // The server's reason (`restart`, `mp_age`, `mp_changed`, `not_supported`).
                let server_reason = e.api().and_then(|a| a.reason()).unwrap_or("none");
                tracing::warn!(
                    ?kind,
                    server_reason,
                    "the server refused the quick unlock (mp_required)"
                );
                self.drop_quick(Dropped::ServerMpRequired);
                if server_reason == "not_supported" {
                    // Never offered again with this key (D74's upgrade makes a new one).
                    if let Some(d) = lock(&self.device).clone() {
                        self.note_server_refused_quick(&d);
                    }
                }
            }
            return Err(ce(e));
        }
        let vault = self.open_vault(client, prompts, session_kek, false).await?;
        // D64: the marker this unlock used, not this boot's.
        vault.sync_ram.set_marker(Some(marker));
        self.flush_persist_anchor(&vault).await;
        // D64 (review 5): a persistent record only with a current setting (the generation is
        // checked against the vault's record now that the vault is open). Otherwise the unlock
        // is refused (the vault is dropped and wiped) and the master password is needed.
        if kind == QuickKind::Persistent && !self.quick_persistent_verifies(&vault).await {
            drop(vault);
            self.delete_record(QuickKind::Persistent, Dropped::SettingNotCurrent);
            if let Err(e) = self.store.set_quick_persistent(None) {
                tracing::warn!(error = %e, "could not delete the D64 setting");
            }
            return Err(IpcError::new(
                ErrorCode::MasterPasswordRequired,
                "quick unlock after a restart isn't turned on; use the master password",
            ));
        }
        // A PIN unlock through a record proves quick unlock was turned on (with the MP): a flag
        // that is missing (from before it existed) or stale (an MP change elsewhere) is rewritten.
        if !self.quick_flag_verifies(&vault).await {
            self.write_quick_flag(&vault).await;
        }
        Ok(vault)
    }

    /// D64: whether the "survives restarts" setting is genuine and current: its tag verifies under
    /// this unlock's `KEK`, and its generation isn't below the vault's record or the RAM floor
    /// (review 5: a copy saved while it was off can't be written back after it was turned on). A
    /// tag that verifies but is rolled back fails closed: the setting is deleted.
    async fn quick_persistent_verifies(&self, vault: &Vault<T>) -> bool {
        use hmac::Mac;
        let Some((g, tag)) = self.store.quick_persistent() else {
            return false;
        };
        let Some(mac) = vault.quick_setting_mac(g).await else {
            return false;
        };
        if mac.verify_slice(&tag).is_err() {
            return false;
        }
        let floor = self.persist_floor.load(Ordering::SeqCst);
        let anchored = match quick_anchor::read(vault, quick_anchor::Record::QuickUnlock).await {
            Some(Ok(Some(a))) => a,
            // The record is written before the file (review 7), so a file with no record was
            // never ours to keep.
            Some(Ok(None)) => u64::MAX,
            // A record that doesn't parse, or a vault that can't be read: fail closed.
            Some(Err(())) | None => u64::MAX,
        };
        if g < floor || g < anchored {
            tracing::warn!(
                "D64: the restart setting is older than the recorded one (rolled back); deleted"
            );
            if let Err(e) = self.store.set_quick_persistent(None) {
                tracing::warn!(error = %e, "could not delete the D64 setting");
            }
            self.delete_record(QuickKind::Persistent, Dropped::SettingRolledBack);
            return false;
        }
        self.persist_floor.fetch_max(g, Ordering::SeqCst);
        true
    }

    /// D64: the next setting generation (above the file's, the vault's record and the RAM floor).
    async fn next_persist_generation(&self, vault: &Vault<T>) -> Result<u64, IpcError> {
        use hmac::Mac;
        // The file's generation counts only if its tag verifies (an unverified one could push g to
        // the top and freeze it there; review 7).
        let file = match self.store.quick_persistent() {
            Some((g, tag)) => {
                let ok = vault
                    .quick_setting_mac(g)
                    .await
                    .is_some_and(|mac| mac.verify_slice(&tag).is_ok());
                if ok { g } else { 0 }
            }
            None => 0,
        };
        let anchored = match quick_anchor::read(vault, quick_anchor::Record::QuickUnlock).await {
            Some(Ok(a)) => a.unwrap_or(0),
            // A record that doesn't parse (or a vault that can't be read) can't give a generation
            // above every earlier one: refuse the change (review 6).
            Some(Err(())) | None => {
                return Err(IpcError::new(
                    ErrorCode::Internal,
                    "the quick-unlock setting's record in the vault can't be read; try again \
                     after a sync",
                ));
            }
        };
        file.max(anchored)
            .max(self.persist_floor.load(Ordering::SeqCst))
            .checked_add(1)
            .ok_or_else(|| internal("the quick-unlock setting's generation is exhausted"))
    }

    /// D64: records generation `g` in the vault (the floor moves at once; a failed write stays due
    /// and is retried at the next unlock).
    async fn anchor_persist_generation(&self, vault: &Vault<T>, g: u64) {
        self.persist_floor.fetch_max(g, Ordering::SeqCst);
        match quick_anchor::write(vault, quick_anchor::Record::QuickUnlock, g).await {
            Ok(()) => {
                let mut due = lock(&self.persist_due);
                if due.is_some_and(|d| d <= g) {
                    *due = None;
                }
            }
            Err(e) => {
                tracing::warn!(error = %e.message, "D64: the restart setting's record wasn't written to the vault; retried at the next unlock");
                let mut due = lock(&self.persist_due);
                *due = Some(due.map_or(g, |d| d.max(g)));
            }
        }
    }

    /// Retries a due D64 vault record, after an unlock.
    async fn flush_persist_anchor(&self, vault: &Vault<T>) {
        let due = *lock(&self.persist_due);
        if let Some(g) = due {
            self.anchor_persist_generation(vault, g).await;
        }
    }

    /// D64: turns the setting off (back to "require the master password after a restart") with a
    /// new generation: the persistent record and the setting file go at once.
    async fn persist_off(&self, vault: &Vault<T>) -> Result<(), IpcError> {
        // The record moves first (review 7: a crash after deleting the file but before the record
        // moved would leave a saved copy current), then the files go, whatever the record did
        // (tightening never waits; a failed record write stays due).
        let g = self.next_persist_generation(vault).await;
        if let Ok(g) = g {
            self.anchor_persist_generation(vault, g).await;
        }
        let existed = self
            .store
            .load_quick(QuickKind::Persistent)
            .ok()
            .flatten()
            .is_some();
        self.store
            .delete_quick_kind(QuickKind::Persistent)
            .map_err(|e| internal(e.to_string()))?;
        if existed {
            tracing::info!(
                kind = ?QuickKind::Persistent,
                reason = Dropped::RestartSettingOn.code(),
                "quick-unlock record deleted"
            );
        }
        self.store
            .set_quick_persistent(None)
            .map_err(|e| internal(e.to_string()))?;
        g.map(|_| ())
    }

    /// Whether the "quick unlock is on" flag verifies under this unlock's `KEK`.
    async fn quick_flag_verifies(&self, vault: &Vault<T>) -> bool {
        use hmac::Mac;
        match (
            self.store.quick_unlock_flag_tag(),
            vault.quick_flag_mac().await,
        ) {
            // Constant time.
            (Some(stored), Some(mac)) => mac.verify_slice(&stored).is_ok(),
            _ => false,
        }
    }

    /// Writes the flag with this unlock's tag (quick unlock turned on, proven by the `MP` or a PIN
    /// unlock through a record).
    async fn write_quick_flag(&self, vault: &Vault<T>) {
        use hmac::Mac;
        let Some(mac) = vault.quick_flag_mac().await else {
            return;
        };
        let tag: [u8; 32] = mac.finalize().into_bytes().into();
        if let Err(e) = self.store.set_quick_unlock_flag(Some(&tag)) {
            tracing::warn!(error = %e, "could not record that quick unlock is on");
        }
    }

    /// A genuine master-password entry while unlocked through a PIN record (crypto §8.3;
    /// orchestrator 2026-11-18): `mp` (already checked against this unlock's `KEK` by the caller)
    /// is derived again with the server's KDF record, must give this unlock's `KEK`, and then a real
    /// server login (prelogin + `login_native` with this boot's marker) refreshes the server's MP
    /// clock and `boot_marker`, like an MP unlock. Only then may a seal count from it
    /// ([`Vault::seal_kek`], `mp_entered_wall_ms` = now), so its `not_after` matches the server.
    /// The login's own session is ended at once: the vault keeps its client and session (so the
    /// MP change still needs an MP unlock). A server that can't be reached: an error, and nothing
    /// changes.
    async fn mp_login_now(&self, vault: &Vault<T>, mp: SecretString) -> Result<(), IpcError> {
        let mut client = self.mp_login_client(vault, mp).await?;
        // Its server session isn't needed (the vault keeps its own): ended at once (review).
        client.lock().await;
        drop(client);
        vault.ensure_live()
    }

    /// The login of [`Self::mp_login_now`] (the same checks, the server's MP clock and
    /// `boot_marker` refreshed, [`Vault::mp_login_entry`] recorded), giving back its client: a
    /// session of kind `mp` with the `AuthKey`, for one operation that needs them after a PIN
    /// unlock (api.md §4.8a). The caller ends it ([`Client::lock`]) when done.
    pub(crate) async fn mp_login_client(
        &self,
        vault: &Vault<T>,
        mp: SecretString,
    ) -> Result<vault::DaemonClient<T>, IpcError> {
        let state = vault.client().await.device_state().clone();
        let probe = Client::new(
            self.transport.clone(),
            DaemonSigner::placeholder(&state),
            self.config.clone(),
            state,
        );
        let pre = probe.prelogin().await.map_err(ce)?;
        let (auth_key, kek) = derive(mp, pre.params.clone()).await?;
        // The same account and KEK as this unlock (an MP changed elsewhere gives another KEK).
        let current = vault
            .current_kek()
            .ok_or_else(|| IpcError::new(ErrorCode::Locked, "the vault locked"))?;
        if kek != current {
            return Err(IpcError::new(
                ErrorCode::WrongCredentials,
                "the master password doesn't match this unlock (changed on another device?)",
            ));
        }
        let (transport, _, state) = probe.into_parts();
        let key = self
            .parts
            .signers
            .open(&state, &kek)
            .map_err(|e| internal(e.to_string()))?;
        let marker = self.marker(&state);
        let mut client = Client::new(
            transport,
            DaemonSigner::new(key),
            self.config.clone(),
            state,
        );
        client
            .login_native(&pre.params, auth_key, kek, Some(marker))
            .await
            .map_err(ce)?;
        self.retire_stale_persistent(&marker);
        if let Err(e) = vault.ensure_live() {
            client.lock().await;
            return Err(e);
        }
        vault.mp_login_entry();
        vault.sync_ram.set_marker(self.quick_ok().then_some(marker));
        Ok(client)
    }

    // SPEC-DEVIATION: crypto §8.3 reseals at every MP entry; that needs the PIN, so the daemon
    // reseals when the UI sends it with the MP (`UnlockWithPasswordAndPin`, offered whenever quick
    // unlock is on and has no record for this boot) or right after (`SetQuickUnlockPin`); row in
    // crypto.md §20.
    /// Seals this unlock's `KEK` for quick unlock under `pin` (crypto §8.3), after checking that
    /// `pin` is this device's PIN when it has an approval key (crypto §26.5.1, `check`).
    async fn enable_quick(
        &self,
        vault: &Vault<T>,
        pin: SecretString,
        check: one_pin::PinCheck,
    ) -> Result<(), IpcError> {
        let min = MIN_QUICK_PIN.max(lock(&self.live).pin_min as usize);
        if pin.expose_secret().chars().count() < min {
            return Err(bad(format!("the PIN needs at least {min} characters")));
        }
        if let Some(why) = self.quick_unsupported() {
            return Err(IpcError::new(ErrorCode::NotImplemented, why.text()));
        }
        // Nothing to seal from: said before the PIN is checked (and counted).
        if vault.seal_kek().is_none() {
            return Err(IpcError::new(
                ErrorCode::MasterPasswordRequired,
                "this unlock wasn't with the master password: lock, then unlock with the master \
                 password (and the PIN)",
            ));
        }
        let checked = self.pin_is_the_devices(&pin, check).await?;
        self.seal_quick_under(vault, pin).await?;
        if checked {
            // Both under the approval key's PIN now: an interrupted "Change PIN" is repaired.
            self.end_pin_change();
        }
        Ok(())
    }

    /// The seal itself, without the one-PIN check ([`Self::enable_quick`]).
    pub(crate) async fn seal_quick_under(
        &self,
        vault: &Vault<T>,
        pin: SecretString,
    ) -> Result<(), IpcError> {
        let min = MIN_QUICK_PIN.max(lock(&self.live).pin_min as usize);
        if pin.expose_secret().chars().count() < min {
            return Err(bad(format!("the PIN needs at least {min} characters")));
        }
        if let Some(why) = self.quick_unsupported() {
            return Err(IpcError::new(ErrorCode::NotImplemented, why.text()));
        }
        let mp_needed = || {
            IpcError::new(
                ErrorCode::MasterPasswordRequired,
                "this unlock wasn't with the master password: lock, then unlock with the master \
                 password (and the PIN)",
            )
        };
        let kek = vault.seal_kek().ok_or_else(mp_needed)?;
        // D22: 14 days from the MP entry, so a daemon restart can recover the real MP age from the
        // record ([`Backend::quick_unlock_mp_age_ms`]).
        let not_after = vault
            .mp_entered_wall_ms()
            .ok_or_else(mp_needed)?
            .saturating_add(QUICK_UNLOCK_MAX_AGE_MS);
        if not_after <= wall_clock_ms() {
            return Err(mp_needed());
        }
        let state = vault.client().await.device_state().clone();
        let ctx = Self::local_ctx(&state)?;
        // D64: persistent only while the setting verifies under this KEK (a forged one seals a
        // boot-bound record as usual).
        let kind = if self.quick_persistent_verifies(vault).await {
            QuickKind::Persistent
        } else {
            QuickKind::Boot
        };
        let bound = self.bound_to(kind);
        let (lwk, blob) = pvault_core::device::seal_local_unlock(
            &mut pvault_core::rng::OsRng,
            &kek,
            &ctx,
            &bound,
            not_after,
        )
        .map_err(|e| internal(e.code()))?;
        let quick = self.parts.quick.clone();
        let wrap = tokio::task::spawn_blocking(move || {
            // N3 (audit run 1): a TPM whose lockout can be reset without a password needs a
            // longer PIN; checked against the TPM at every seal.
            let min = quick.min_pin_chars();
            if pin.expose_secret().chars().count() < min {
                return Err(bad(format!(
                    "this computer's TPM has no lockout password, so its dictionary-attack \
                     limit can be reset: the quick-unlock PIN needs at least {min} characters"
                )));
            }
            quick.wrap(&lwk, &pin).map_err(|e| internal(e.to_string()))
        })
        .await
        .map_err(|_| internal("quick unlock failed"))??;
        let stored =
            pvault_core::device::encode_stored_local_unlock(&blob, &wrap, &bound, not_after)
                .map_err(|e| internal(e.code()))?;
        // Sealed after this unlock's MP entry, in this boot: the server stored this boot's marker.
        let marker = self.marker(&state);
        self.store
            .save_wrong_pins(kind, 0)
            .map_err(|e| internal(e.to_string()))?;
        self.store
            .save_quick(kind, &stored, &marker)
            .map_err(|e| internal(e.to_string()))?;
        // One record at a time.
        let other = match kind {
            QuickKind::Boot => QuickKind::Persistent,
            QuickKind::Persistent => QuickKind::Boot,
        };
        self.delete_record(other, Dropped::Replaced);
        // Remembered past this boot: the next MP unlock asks for the PIN again.
        self.write_quick_flag(vault).await;
        Ok(())
    }
}

impl<T: DaemonTransport> DaemonBackend<T> {
    /// The D46 approval for a daemon module (Secret Service, ssh-agent): `request` is shown in the
    /// prompt overlay (or the owner's desktop window) and a YubiKey touch on one of the account's
    /// keys approves (`ceremony::approve_with_touch`). `Ok` = approved.
    pub async fn approve(
        &self,
        vault: &Vault<T>,
        prompts: &Prompter,
        request: pvault_native::ipc::PromptKind,
    ) -> Result<(), IpcError> {
        self.approve_live(vault, prompts, request, None).await
    }

    /// [`approve`](Self::approve) for a prompt whose content can grow while it is open (D62, a
    /// Secret Service batch): see [`LivePrompt`](crate::daemon::LivePrompt).
    pub async fn approve_live(
        &self,
        vault: &Vault<T>,
        prompts: &Prompter,
        request: pvault_native::ipc::PromptKind,
        live: Option<crate::daemon::LivePrompt>,
    ) -> Result<(), IpcError> {
        // Keyless account (crypto §26.7): the approval key's PIN instead of a touch. Never on a
        // build without keyless mode (`keyless_now` is false there without asking the server).
        if self.keyless_now(vault).await {
            let what = match &live {
                Some(l) => {
                    let (rev, kind) = (l.render)();
                    (l.shown)(rev);
                    keyless::describe(&kind)
                }
                None => keyless::describe(&request),
            };
            boxed(|| self.approve_keyless(vault, prompts, &what)).await?;
            if let Some(l) = &live {
                (l.touched)(tokio::time::Instant::now());
            }
            return Ok(());
        }
        let ids = vault.credential_ids().await?;
        let local = vault.approval_keys(&ids).await;
        let approval_ids = local.keys.iter().map(|k| k.credential_id.clone()).collect();
        // D114: or a fingerprint, where it counts. Pairing a browser isn't in the spec's list (§2):
        // it stays a touch.
        let mut finger = match &request {
            pvault_native::ipc::PromptKind::PairBrowser { .. } => fingerprint::Finger::none(),
            _ => self.finger(vault),
        };
        let approved = ceremony::approve_with_touch(
            &self.parts.keys,
            prompts,
            &mut finger,
            request,
            live,
            ids,
            approval_ids,
        )
        .await?;
        drop(finger);
        vault.ensure_live()?;
        match approved {
            ceremony::Approved::Touch(outcome, challenge) => {
                vault.finish_approval(local, outcome, &challenge).await?;
            }
            // Nothing signed, so nothing to check, count or store (§2).
            ceremony::Approved::Fingerprint => tracing::info!("approved with a fingerprint"),
        }
        vault.ensure_live()
    }
}

impl<T: DaemonTransport> Backend for DaemonBackend<T> {
    type Vault = Vault<T>;

    fn has_account(&self) -> bool {
        lock(&self.device).is_some()
    }

    fn live_policy(&self, vault: Option<&Vault<T>>) -> crate::live_policy::LivePolicy {
        // The remembered (vetted) record: the unlocked client's when it is free, else the device
        // state's as last loaded.
        let record = match vault.and_then(Vault::try_client) {
            Some(c) => c.remembered_account_policy().ok().flatten(),
            None if vault.is_some() => return lock(&self.live).clone(),
            None => lock(&self.device)
                .as_ref()
                .and_then(|d| d.remembered_policy().ok().flatten())
                .map(|r| r.values),
        };
        let (server, account) = lock(&self.server_policy).clone();
        let l = crate::live_policy::LivePolicy::from_sources(
            &pvault_core::policy::COMPILED,
            record.as_ref(),
            server.as_ref(),
            account.as_ref(),
        );
        *lock(&self.live) = l.clone();
        l
    }

    fn quick_unlock_enrolled(&self) -> bool {
        self.quick_ok() && self.quick_kind().is_some()
    }

    fn quick_unlock_unsupported(&self) -> Option<QuickUnlockUnsupported> {
        // Nothing to say before there is an account (the key kind isn't known yet).
        lock(&self.device).as_ref()?;
        self.quick_unsupported()
    }

    fn quick_survives_restart(&self) -> Option<bool> {
        // D64 is Linux only for now (owner/orchestrator 2026-11-17): Windows ends quick unlock at
        // logoff, and a persistent record there isn't specified. `None` hides the toggle.
        if cfg!(windows) {
            return None;
        }
        // Install-policy option 9 = `forbid`: the setting isn't offered.
        if lock(&self.live).persistent_quick_unlock == pvault_core::policy::Permit::Forbid {
            return None;
        }
        self.quick_ok()
            .then(|| self.store.quick_persistent().is_some())
    }

    fn quick_restart_record(&self) -> bool {
        !cfg!(windows) && self.quick_ok() && self.quick_kind() == Some(QuickKind::Persistent)
    }

    fn quick_record_outlives_mp_login(&self) -> bool {
        self.record_outlives_mp_login()
    }

    async fn set_quick_survives_restart(&self, vault: &Vault<T>, on: bool) -> Result<(), IpcError> {
        if on && lock(&self.live).persistent_quick_unlock == pvault_core::policy::Permit::Forbid {
            return Err(IpcError::new(
                ErrorCode::NotImplemented,
                "this installation's policy requires the master password after a restart",
            ));
        }
        if cfg!(windows) {
            return Err(IpcError::new(
                ErrorCode::NotImplemented,
                "not available on Windows yet",
            ));
        }
        if let Some(why) = self.quick_unsupported() {
            return Err(IpcError::new(ErrorCode::NotImplemented, why.text()));
        }
        if on {
            // The record of this boot becomes persistent at its next seal: right after this, when
            // the PIN came with the request, else at the next master-password entry (it
            // can't be re-sealed without the PIN). A new generation: file first, then the record.
            let g = self.next_persist_generation(vault).await?;
            let mac = vault
                .quick_setting_mac(g)
                .await
                .ok_or_else(|| IpcError::new(ErrorCode::Locked, "the vault is locked"))?;
            use hmac::Mac;
            let tag: [u8; 32] = mac.finalize().into_bytes().into();
            // The record first, and it must land (review 7): a file ahead of its record would
            // be the only state a restore could exploit.
            quick_anchor::write(vault, quick_anchor::Record::QuickUnlock, g)
                .await
                .map_err(|e| {
                    IpcError::new(
                        e.code,
                        format!(
                            "the setting couldn't be recorded in the vault: {}",
                            e.message
                        ),
                    )
                })?;
            self.persist_floor.fetch_max(g, Ordering::SeqCst);
            self.store
                .set_quick_persistent(Some((g, &tag)))
                .map_err(|e| internal(e.to_string()))?;
            Ok(())
        } else {
            // Back to boot-bound at once: the persistent record goes now.
            self.persist_off(vault).await
        }
    }

    fn quick_unlock_flag(&self) -> bool {
        self.quick_ok() && self.store.quick_unlock_flag()
    }

    async fn seal_quick_unlock(&self, vault: &Vault<T>, pin: SecretString) -> Result<(), IpcError> {
        // Only when this device turned it on: the flag's tag must verify under this KEK. A forged
        // flag, or one from before an MP change on another device, is deleted (fail closed). A
        // vault that locked meanwhile proves nothing either way: the flag stays (review).
        let Some(mac) = vault.quick_flag_mac().await else {
            return Err(IpcError::new(ErrorCode::Locked, "the vault locked"));
        };
        let genuine = {
            use hmac::Mac;
            self.store
                .quick_unlock_flag_tag()
                .is_some_and(|stored| mac.verify_slice(&stored).is_ok())
        };
        if !genuine {
            if let Err(e) = self.store.set_quick_unlock_flag(None) {
                tracing::warn!(error = %e, "could not delete the quick-unlock flag");
            }
            return Err(IpcError::new(
                ErrorCode::BadRequest,
                "quick unlock isn't turned on on this device: turn it on in Settings",
            ));
        }
        self.enable_quick(vault, pin, one_pin::PinCheck::IfMarked)
            .await
    }

    async fn saved_lock_policy(
        &self,
        vault: &Vault<T>,
    ) -> Result<Option<pvault_native::config::LockPolicy>, ()> {
        use hmac::Mac;
        // A vault that can't be read now: nothing is decided or deleted, the next unlock retries.
        let anchored = quick_anchor::read(vault, quick_anchor::Record::LockPolicy)
            .await
            .ok_or(())?;
        let Some(line) = self.store.load_lock_policy() else {
            if matches!(anchored, Ok(Some(g)) if g > 0) {
                tracing::warn!(
                    "the lock settings file is missing but the vault records one: using the \
                     start-up settings"
                );
            }
            return Ok(None);
        };
        let parsed = match parse_lock_policy(&line) {
            Some((g, tagged, p, tag)) if p.validate().is_ok() => {
                // No KEK now (the vault went): can't tell, so nothing is deleted.
                let mac = vault.lock_policy_mac(&tagged).await.ok_or(())?;
                mac.verify_slice(&tag).is_ok().then_some((g, p))
            }
            _ => None,
        };
        // The generation: not below the vault's record or the RAM floor. The record is written
        // before the file, so a file with no record, or with a record that doesn't parse, fails
        // closed.
        let current = parsed.filter(|&(g, _)| {
            let floor = self.lock_floor.load(Ordering::SeqCst);
            let ok_anchor = matches!(anchored, Ok(Some(a)) if g >= a);
            g >= floor && ok_anchor
        });
        let Some((g, p)) = current else {
            tracing::warn!(
                "the saved lock settings don't verify (edited, an older copy, damaged, or from \
                 before a master password change on another device): using the start-up settings"
            );
            if let Err(e) = self.store.save_lock_policy(None) {
                tracing::warn!(error = %e, "could not delete the lock settings file");
            }
            return Ok(None);
        };
        self.lock_floor.fetch_max(g, Ordering::SeqCst);
        Ok(Some(p))
    }

    async fn save_lock_policy(&self, vault: &Vault<T>, p: &pvault_native::config::LockPolicy) {
        use hmac::Mac;
        // A new generation above the file's, the vault's record and the RAM floor. A record that
        // doesn't parse can't give one: the policy then stays in memory only (after a restart the
        // start-up policy, never looser than D22, applies).
        let anchored = match quick_anchor::read(vault, quick_anchor::Record::LockPolicy).await {
            Some(Ok(a)) => a.unwrap_or(0),
            Some(Err(())) | None => {
                tracing::warn!("the lock settings' record in the vault can't be read: not saved");
                return;
            }
        };
        // The file's generation counts only if its tag verifies (review 7).
        let mut file = 0;
        if let Some((g, tagged, _, tag)) = self
            .store
            .load_lock_policy()
            .and_then(|l| parse_lock_policy(&l))
            && let Some(mac) = vault.lock_policy_mac(&tagged).await
            && mac.verify_slice(&tag).is_ok()
        {
            file = g;
        }
        let Some(g) = file
            .max(anchored)
            .max(self.lock_floor.load(Ordering::SeqCst))
            .checked_add(1)
        else {
            tracing::warn!("the lock settings' generation is exhausted: not saved");
            return;
        };
        let tagged = format!("{g} {}", lock_policy_body(p));
        let Some(mac) = vault.lock_policy_mac(&tagged).await else {
            return;
        };
        let line = format!("v2 {tagged} {}\n", hex::encode(mac.finalize().into_bytes()));
        // The record first (review 7). If it can't be written, the old file goes too: the policy
        // stays in memory for this run, and after a restart the start-up one (never looser than
        // D22) applies; an older, looser file can't stay current.
        if let Err(e) = quick_anchor::write(vault, quick_anchor::Record::LockPolicy, g).await {
            tracing::warn!(error = %e.message, "the lock settings couldn't be recorded in the vault: not saved (the start-up settings apply after a restart)");
            if let Err(e) = self.store.save_lock_policy(None) {
                tracing::warn!(error = %e, "could not delete the lock settings file");
            }
            return;
        }
        self.lock_floor.fetch_max(g, Ordering::SeqCst);
        if let Err(e) = self.store.save_lock_policy(Some(&line)) {
            tracing::warn!(error = %e, "could not save the lock settings");
        }
    }

    async fn quick_flags_valid(&self, vault: &Vault<T>) -> (bool, bool) {
        (
            self.quick_flag_verifies(vault).await,
            self.quick_persistent_verifies(vault).await,
        )
    }

    async fn after_mp_change(&self, vault: &Vault<T>, valid: (bool, bool)) {
        // Records seal the old KEK: gone (crypto §8.3; D64's persistent one too). The settings
        // that verified before the change follow the new KEK; others are dropped.
        self.drop_quick(Dropped::MpChanged);
        if valid.0 {
            self.write_quick_flag(vault).await;
        } else if let Err(e) = self.store.set_quick_unlock_flag(None) {
            tracing::warn!(error = %e, "could not delete the quick-unlock flag");
        }
        // Same generation, new KEK.
        let g = self.store.quick_persistent().map(|(g, _)| g);
        let tag = match (valid.1, g) {
            (true, Some(g)) => {
                use hmac::Mac;
                vault
                    .quick_setting_mac(g)
                    .await
                    .map(|m| -> (u64, [u8; 32]) { (g, m.finalize().into_bytes().into()) })
            }
            _ => None,
        };
        if let Err(e) = self
            .store
            .set_quick_persistent(tag.as_ref().map(|(g, t)| (*g, t)))
        {
            tracing::warn!(error = %e, "could not update the D64 setting");
        }
    }

    fn quick_unlock_mp_age_ms(&self) -> Option<u64> {
        if lock(&self.device).is_none() {
            return None;
        }
        match self.quick_unsupported() {
            None => {}
            Some(QuickUnlockUnsupported::NoTpm) => return None,
            // A record sealed before this check existed can't be used: delete it (logged).
            Some(_) => {
                self.drop_quick(Dropped::NotSupported);
                return None;
            }
        }
        // D64: without the setting file there is no persistent record.
        if self.store.quick_persistent().is_none() {
            self.delete_record(QuickKind::Persistent, Dropped::NoRestartSetting);
        }
        let now = wall_clock_ms();
        for kind in [QuickKind::Boot, QuickKind::Persistent] {
            let Some(stored) = self.store.load_quick(kind).ok().flatten() else {
                continue;
            };
            // The same checks as `unlock_quick`, short of the PIN: bound to this boot (or the
            // persistent marker), not past `not_after` (crypto §8.3), the wrong-PIN counter present
            // and under the limit (P3A-10). A record that fails them is deleted unread.
            let parsed = match StoredLocalUnlock::parse(&stored, &self.bound_to(kind), now) {
                Ok(p) => p,
                Err(e) => {
                    tracing::info!(reason = e.code(), ?kind, "quick-unlock record not valid");
                    self.delete_record(kind, Dropped::NotValid);
                    continue;
                }
            };
            match self.store.load_wrong_pins(kind) {
                Some(n) if n < self.max_wrong_pins() => {}
                Some(_) => {
                    self.delete_record(kind, Dropped::TooManyWrongPins);
                    continue;
                }
                None => {
                    self.delete_record(kind, Dropped::PinCountMissing);
                    continue;
                }
            }
            // `not_after` = MP entry + 14 days (`enable_quick`): the MP age is what's used of those.
            let left = parsed.not_after_ms().saturating_sub(now);
            return Some(QUICK_UNLOCK_MAX_AGE_MS.saturating_sub(left));
        }
        None
    }

    fn username(&self) -> Option<String> {
        lock(&self.device).as_ref().map(|d| d.username.clone())
    }

    async fn unlock_with_password(
        &self,
        master_password: SecretString,
        prompts: &Prompter,
    ) -> Result<Vault<T>, IpcError> {
        self.unlock_mp(master_password, prompts).await
    }

    async fn quick_unlock(
        &self,
        pin: SecretString,
        prompts: &Prompter,
    ) -> Result<Vault<T>, IpcError> {
        self.unlock_quick(pin, prompts).await
    }

    async fn handle_unlocked(
        &self,
        vault: &Vault<T>,
        request: Request,
        prompts: &Prompter,
    ) -> Result<Reply, IpcError> {
        match request {
            Request::ListVaults => Ok(Reply::Vaults(vault.list_vaults().await?)),
            Request::RescueCopyStatus => Ok(Reply::RescueCopy(rescue_copy::status(vault))),
            Request::RescueCopyOn {
                recipients,
                identity,
            } => Ok(Reply::RescueCopy(
                Box::pin(rescue_copy::turn_on(
                    vault,
                    prompts,
                    &recipients,
                    identity.as_deref(),
                ))
                .await?,
            )),
            Request::RescueCopyOff => {
                rescue_copy::turn_off(vault)?;
                Ok(Reply::Ok)
            }
            Request::RescueCopyNow => Ok(Reply::RescueCopy(
                Box::pin(rescue_copy::write_now(vault)).await?,
            )),
            Request::ListItems { filter } => Ok(Reply::Items(vault.list_items(&filter).await?)),
            Request::ItemIcons { items } => {
                Ok(Reply::ItemIcons(vault.item_icons(&items, true).await?))
            }
            Request::RemoveItemIcon { item } => {
                vault.remove_item_icon(&item).await?;
                Ok(Reply::Ok)
            }
            Request::RenameNotice { item } => Ok(Reply::RenameNotice(vault.rename_notice(&item)?)),
            Request::AcknowledgeRename { item } => {
                vault.acknowledge_rename(&item)?;
                Ok(Reply::Ok)
            }
            Request::RemoveFieldCorrection { item, correction } => {
                vault.remove_field_correction(&item, &correction).await?;
                Ok(Reply::Ok)
            }
            Request::GetItem { item } => Ok(Reply::Item(vault.get_item(&item).await?)),
            Request::RevealField { item, field } => Ok(Reply::Secret {
                value: pvault_native::ipc::SecretField::from_secret_string(
                    &vault.reveal(&item, &field, prompts).await?,
                ),
                clear_after_seconds: 0, // set from the lock policy by the daemon
            }),
            Request::CopyField { item, field } => Ok(Reply::Copy {
                value: pvault_native::ipc::SecretField::from_secret_string(
                    &vault.reveal(&item, &field, prompts).await?,
                ),
                clear_after_seconds: 30, // set from the lock policy by the daemon
            }),
            // Secret-releasing: the same `Vault::reveal` as `RevealField` (one gate, D24).
            Request::RevealHistoryPassword { item, index } => Ok(Reply::Secret {
                value: pvault_native::ipc::SecretField::from_secret_string(
                    &vault
                        .reveal(&item, &format!("history:{index}"), prompts)
                        .await?,
                ),
                clear_after_seconds: 0,
            }),
            Request::SaveAttachment {
                item,
                attachment,
                path,
                transfer_id,
            } => {
                // Gated inside through `Vault::reveal` (field `attachment:<id>`).
                vault
                    .save_attachment(&item, &attachment, &path, transfer_id, prompts)
                    .await?;
                Ok(Reply::Ok)
            }
            Request::AddAttachment {
                item,
                path,
                transfer_id,
            } => {
                let (item, revision) = vault
                    .add_attachment(&item, &path, transfer_id, prompts)
                    .await?;
                Ok(Reply::ItemSaved { item, revision })
            }
            Request::RemoveAttachment { item, attachment } => {
                let (item, revision) = vault.remove_attachment(&item, &attachment).await?;
                Ok(Reply::ItemSaved { item, revision })
            }
            Request::PasswordHistory { item } => {
                Ok(Reply::PasswordHistory(vault.password_history(&item).await?))
            }
            Request::DeleteItem { item } => {
                vault.delete_item(&item).await?;
                Ok(Reply::Ok)
            }
            Request::HeadFingerprints => {
                Ok(Reply::HeadFingerprints(vault.head_fingerprints().await?))
            }
            Request::ImportResolve { plan_id, choices } => Ok(Reply::ImportPlan(
                tools::import_resolve(vault, plan_id, &choices).await?,
            )),
            Request::Otp { item } => {
                let (code, period_seconds, remaining_seconds) = vault.otp(&item, prompts).await?;
                Ok(Reply::Otp {
                    code: pvault_native::ipc::SecretField::from_secret_string(&code),
                    period_seconds,
                    remaining_seconds,
                    clear_after_seconds: 0, // set from the lock policy by the daemon
                })
            }
            Request::CreateItem { vault: v, draft } => {
                let (item, revision) = vault.create_item(&v, draft).await?;
                Ok(Reply::ItemSaved { item, revision })
            }
            Request::UpdateItem {
                item,
                base_revision,
                draft,
            } => {
                vault.gate_update(&item, &draft, prompts).await?;
                // The owner connection / trusted panel (non-owner edits come through
                // `update_item_untrusted`).
                match vault
                    .update_item(&item, base_revision, draft, Loosen::Allow)
                    .await?
                {
                    Updated::Saved { item, revision } => Ok(Reply::ItemSaved { item, revision }),
                    Updated::NeedsApproval(_) => Err(internal("update")),
                }
            }
            Request::TrashItem { item } => {
                vault.trash_item(&item, true).await?;
                Ok(Reply::Ok)
            }
            Request::RestoreItem { item } => {
                vault.trash_item(&item, false).await?;
                Ok(Reply::Ok)
            }
            Request::UnarchiveItem { item } => {
                vault.unarchive_item(&item).await?;
                Ok(Reply::Ok)
            }
            Request::Sync => {
                vault.sync_ram.reset_pause();
                vault.sync().await?;
                Ok(Reply::Ok)
            }
            Request::ImportPlan {
                format,
                path,
                vault: v,
            } => Ok(Reply::ImportPlan(
                tools::import_plan(vault, format, &path, &v).await?,
            )),
            Request::ImportApply { plan_id, skip } => {
                tools::import_apply(vault, plan_id, &skip).await
            }
            r @ (Request::FillBegin | Request::FillCommit { .. } | Request::FillCancel { .. }) => {
                let fill = self.fill.get().ok_or_else(|| {
                    IpcError::new(
                        ErrorCode::Unsupported,
                        "hotkey fill needs Hyprland; the daemon did not find it",
                    )
                })?;
                fill.handle(self, vault, prompts, r).await
            }
            // Both change how the vault can be opened: the master password again (P3B-2).
            Request::EnableQuickUnlock { pin } => {
                let pin = secret(pin)?;
                vault
                    .confirm_mp(prompts, "turn on quick unlock with a new PIN")
                    .await?;
                self.enable_quick(vault, pin, one_pin::PinCheck::Always)
                    .await?;
                Ok(Reply::Ok)
            }
            Request::DisableQuickUnlock => {
                vault.confirm_mp(prompts, "turn off quick unlock").await?;
                // Not in the middle of a "Change PIN" (it holds the turn across its steps, so its
                // rewrap can't bring a record back after this).
                let _turn = self.quick_turn.lock().await;
                let existed: Vec<QuickKind> = [QuickKind::Boot, QuickKind::Persistent]
                    .into_iter()
                    .filter(|&k| self.store.load_quick(k).ok().flatten().is_some())
                    .collect();
                self.store
                    .delete_quick()
                    .map_err(|e| internal(e.to_string()))?;
                for kind in existed {
                    tracing::info!(
                        ?kind,
                        reason = Dropped::QuickUnlockOff.code(),
                        "quick-unlock record deleted"
                    );
                }
                self.parts.quick.discard();
                self.store
                    .set_quick_unlock_flag(None)
                    .map_err(|e| internal(e.to_string()))?;
                // D64 goes too (review 5): turning quick unlock on again starts with the master
                // password required after a restart, and a saved copy of the setting is stale.
                // Always, also when the file is already gone: a saved copy must become stale
                // (review 6).
                if self.parts.quick.available() {
                    self.persist_off(vault).await?;
                }
                Ok(Reply::Ok)
            }
            // Phase AP: the authenticator and in-app passkeys (`authenticator`).
            r if r.is_authenticator() => self.authenticator_request(vault, r, prompts).await,
            // D65: passkeys for a browser caller (`passkeys`).
            r if r.is_passkey() => self.passkey_request(vault, r, prompts).await,
            // Phase 6: the rotation queue and vault health (`rotation`, `health`).
            r if r.is_rotation() => rotation::handle(vault, &vault.rot.started, r, prompts).await,
            r @ (Request::AccountSecurity
            | Request::ListApprovals
            | Request::ApproveSignIn { .. }
            | Request::DenySignIn { .. }
            | Request::ListActions { .. }
            | Request::CancelAction { .. }
            | Request::ClaimAction { .. }
            | Request::GetAccountPolicy
            | Request::SetAccountPolicy { .. }
            | Request::SetApprovalPin { .. }
            | Request::MakeAccountKeyless { .. }
            | Request::ConfirmApprovalPin
            | Request::ConfirmSecurityKeys) => {
                boxed(|| self.keyless_request(vault, r, prompts)).await
            }
            r => self.account_request(vault, r, prompts).await,
        }
    }

    async fn handle_locked(
        &self,
        request: Request,
        prompts: &Prompter,
    ) -> Result<Outcome<Vault<T>>, IpcError> {
        match request {
            Request::Generate { options } => Ok(Outcome::Reply(tools::generate(&options)?)),
            Request::EkFingerprint => Ok(Outcome::Reply(self.ek_fingerprint().await?)),
            r => boxed(|| self.flow_request(r, prompts)).await,
        }
    }

    fn restore_pending(&self) -> bool {
        self.restore.load(Ordering::SeqCst)
    }

    async fn recovery_status(&self, vault: Option<&Vault<T>>) -> Result<RecoveryView, IpcError> {
        let account_pending = match vault {
            Some(v) => v
                .client()
                .await
                .recovery_banner()
                .map(|b| PendingRecoveryView {
                    recovery_id: pvault_core::encoding::encode_b64url(&b.recovery_id),
                    state: b.state.clone(),
                    node: b.node_name.clone(),
                    device_name: b.device_name.clone(),
                    not_before_ms: b.not_before,
                    claim_until_ms: b.claim_until,
                }),
            None => None,
        };
        let own = match &self.pending.lock().await.flow {
            flows::Pending::Recovery(st) => Some(flows::own_view(st)),
            _ => None,
        };
        Ok(RecoveryView {
            account_pending,
            own,
        })
    }

    fn on_lock(&self) {
        if let Some(f) = self.fill.get() {
            f.on_lock();
        }
        self.drop_flows(None);
        self.passkeys.clear();
    }

    fn on_disconnect(&self, conn_id: u64) {
        self.drop_flows(Some(conn_id));
        self.passkeys.drop_connection(conn_id);
    }

    fn on_disconnect_unlocked(&self, vault: &Vault<T>, conn_id: u64) {
        vault.rot.started.drop_connection(conn_id);
    }

    fn wipe_vault(&self, vault: &Vault<T>) {
        vault.wipe();
    }

    async fn keyring_keep_key(&self, vault: &Vault<T>) -> Option<crate::keyring_keep::KeepKey> {
        vault.keyring_keep_key().await
    }

    fn load_keyring_apps(&self) -> Option<Vec<u8>> {
        match self
            .store
            .load_data_file(crate::keyring_keep::KEYRING_APPS_FILE)
        {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!(error = %e, "keyring-apps file unreadable");
                None
            }
        }
    }

    fn save_keyring_apps(&self, bytes: &[u8]) {
        if let Err(e) = self
            .store
            .save_data_file(crate::keyring_keep::KEYRING_APPS_FILE, bytes)
        {
            tracing::warn!(error = %e, "keyring-apps file not saved");
        }
    }

    async fn min_quick_pin_chars(&self) -> usize {
        if !self.parts.quick.available() {
            return MIN_QUICK_PIN;
        }
        let quick = self.parts.quick.clone();
        tokio::task::spawn_blocking(move || quick.min_pin_chars())
            .await
            .unwrap_or(MIN_QUICK_PIN)
    }

    async fn update_item_untrusted(
        &self,
        vault: &Vault<T>,
        update: ItemUpdate,
        approved: Option<Exposure>,
        prompts: &Prompter,
    ) -> Result<UntrustedUpdate, IpcError> {
        let ItemUpdate {
            item,
            base_revision,
            draft,
        } = update;
        vault.gate_update(&item, &draft, prompts).await?;
        let loosen = approved.map_or(Loosen::Refuse, Loosen::Approved);
        Ok(
            match vault
                .update_item(&item, base_revision, draft, loosen)
                .await?
            {
                Updated::Saved { item, revision } => {
                    UntrustedUpdate::Saved(Box::new(Reply::ItemSaved { item, revision }))
                }
                Updated::NeedsApproval(what) => UntrustedUpdate::NeedsApproval(what),
            },
        )
    }

    async fn approve_release(
        &self,
        vault: &Vault<T>,
        prompts: &Prompter,
        release: Release,
    ) -> Result<(), IpcError> {
        let item_title = match &release.item {
            // C3: the title before another connection's rename this lock period, if any.
            Some(item) => vault
                .item_title(item)
                .await
                .ok_or_else(|| IpcError::new(ErrorCode::NotFound, "no such item"))?,
            None => String::new(),
        };
        self.approve(
            vault,
            prompts,
            pvault_native::ipc::PromptKind::ApproveRelease {
                what: release.what,
                item_title,
                requester: release.requester,
            },
        )
        .await
    }

    async fn confirm_master_password(
        &self,
        vault: &Vault<T>,
        prompts: &Prompter,
        purpose: &str,
        changes: Vec<pvault_native::ipc::SettingChange>,
    ) -> Result<(), IpcError> {
        vault.confirm_mp_showing(prompts, purpose, changes).await
    }

    async fn confirm_master_password_typed(
        &self,
        vault: &Vault<T>,
        prompts: &Prompter,
        purpose: &str,
        changes: Vec<pvault_native::ipc::SettingChange>,
    ) -> Result<SecretString, IpcError> {
        vault.confirm_mp_typed(prompts, purpose, changes).await
    }

    fn unlock_was_mp(&self, vault: &Vault<T>) -> bool {
        vault.mp_entered()
    }

    async fn mp_login_while_unlocked(
        &self,
        vault: &Vault<T>,
        master_password: SecretString,
    ) -> Result<(), IpcError> {
        self.mp_login_now(vault, master_password).await
    }

    async fn verify_master_password(
        &self,
        vault: &Vault<T>,
        master_password: SecretString,
    ) -> Result<(), IpcError> {
        vault.verify_mp(master_password).await
    }

    /// D61's owner confirmation with the PIN: the quick-unlock record must open with it (the TPM
    /// checks the PIN; a wrong one counts towards the same 5 as an unlock, P3A-10, D60). The
    /// sealed KEK is dropped (wiped) at once; the unlocked session is unchanged.
    async fn verify_quick_unlock(
        &self,
        vault: &Vault<T>,
        pin: SecretString,
    ) -> Result<(), IpcError> {
        let (state, kek, kind) = self.open_quick(pin).await?;
        // The record must seal THIS session's KEK (audit run 1, C1). Every input of a record
        // (device-state values, boot_id, the TPM's PolicyAuthValue object) is within reach of the
        // daemon's own uid, so another same-uid process can seal a KEK of its own under a PIN it
        // chose; such a record opens, but releases another KEK. Kek's `PartialEq` is constant-time.
        // Checked before the D64 setting check, so a planted record can't make that delete the
        // owner's setting either.
        let same = vault.current_kek().is_some_and(|k| k == kek);
        if !same {
            drop(kek);
            tracing::warn!(
                ?kind,
                "quick-unlock record releases another KEK than this session's; refused"
            );
            // Only the planted record goes: the owner's record of the other kind (if any) stays.
            self.delete_record(kind, Dropped::NotThisSession);
            return Err(IpcError::new(
                ErrorCode::MasterPasswordRequired,
                "the quick-unlock record doesn't belong to this session; use the master password",
            ));
        }
        // D64: the same setting check as an unlock through a persistent record.
        self.check_persistent_setting(kind, &state, &kek)?;
        drop(kek);
        Ok(())
    }

    fn vault_alive(&self, vault: &Vault<T>) -> bool {
        vault.is_alive()
    }

    async fn background_sync(&self, vault: &Vault<T>, _prompts: &Prompter) {
        let done = sync::background(vault, &self.transport, &self.config).await;
        if let sync::Background::Done { server_time_ms } = done {
            trash::empty_due(vault, (self.config.clock)(), server_time_ms).await;
        }
        rotation::after_sync(vault).await;
    }

    fn sync_status(&self, vault: &Vault<T>) -> Option<pvault_native::ipc::SyncStatus> {
        Some(vault.sync_ram.status())
    }

    fn sync_soon(&self, vault: &Vault<T>) {
        vault.sync_ram.reset_pause();
    }

    fn hibp_tick(&self, vault: &Arc<Vault<T>>) -> Option<crate::daemon::BoxedStep> {
        health::hibp_tick(vault, wall_clock_ms())
    }

    // AP-D3: the passkey `last_used_at` writes an assertion queued (`passkeys`, final review M1);
    // D119: this computer's own copy.
    fn deferred_step(&self, vault: &Arc<Vault<T>>) -> Option<crate::daemon::BoxedStep> {
        passkeys::record_uses(vault).or_else(|| rescue_copy::step(vault, &self.rescue_notices))
    }

    // The account theme (`account`).
    async fn vault_theme(&self, vault: &Vault<T>) -> Option<pvault_core::theme::Theme> {
        Self::theme_of(vault).await
    }
}

/// How often the unlocked vault syncs in the background (also keeps the 5-minute token fresh,
/// api.md §4.8).
pub const BACKGROUND_SYNC: Duration = Duration::from_secs(120);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boot_id_parses() {
        assert_eq!(
            parse_uuid("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0").unwrap()[..2],
            [0x0f, 0x1e]
        );
        assert!(parse_uuid("nope").is_none());
        assert!(read_boot_id().is_ok());
    }

    #[test]
    fn mp_strength_gate() {
        assert!(check_new_mp(&SecretString::from_str_copy("password1"), "u").is_err());
        assert!(
            check_new_mp(
                &SecretString::from_str_copy("abacus zoom abdomen fiddle gravy nutmeg uptown"),
                "u"
            )
            .is_ok()
        );
    }
}
