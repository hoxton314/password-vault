//! The protocol's message types. Payload shapes for items, imports and devices are deliberately
//! small: they grow (additively, see the [module docs](super)) as the feature agents wire core's
//! flows in. Ids are the core's base64url strings.

use serde::{Deserialize, Serialize};

use super::SecretField;
pub use super::authenticator::*;
use super::keyless::{
    AccountPolicyFields, AccountPolicyView, AccountSecurityView, ActionView, ApprovalView,
    EnrolApprovalView,
};
pub use super::paste::*;
pub use super::rotation::*;
pub use super::sync_status::{SyncProblem, SyncStatus, backup_overdue};
use crate::config::LockPolicy;

// --- envelope -----------------------------------------------------------------------------------

/// Client → daemon.
#[derive(Debug, Serialize, Deserialize)]
pub enum ClientMsg {
    /// First frame of a connection.
    Hello(Hello),
    /// A request; answered by a [`ServerMsg::Response`] with the same id.
    Request(RequestFrame),
}

/// Daemon → client.
// One message at a time on a connection: the size of the response variant (an `ItemView` inline)
// doesn't matter, and boxing it would change the type every caller matches on.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Serialize, Deserialize)]
pub enum ServerMsg {
    /// Answer to [`ClientMsg::Hello`].
    Welcome(Welcome),
    /// Answer to one request.
    Response(ResponseFrame),
    /// Pushed to every connection.
    Event(Event),
    /// The daemon closes the connection after this (version mismatch, garbage, shutdown).
    Goodbye(IpcError),
}

/// The handshake from the client.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hello {
    /// [`PROTOCOL_VERSION`](super::PROTOCOL_VERSION) of the client.
    pub protocol: u16,
    /// What the client is (for logs and prompts; not a security boundary).
    pub client: ClientKind,
    /// The client's version string.
    pub client_version: String,
}

/// Kinds of client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClientKind {
    /// `pvault`.
    Cli,
    /// `pvault-desktop`.
    Desktop,
    /// The browser extension's native-messaging host (Phase 4).
    NativeMessaging,
    // added in wave B (additive; serde `other` stays last)
    /// `pvault-picker`, the hotkey fill.
    Picker,
    // Added by the prompt overlay (additive).
    /// `pvault-picker --prompt-overlay`: the approval overlay the daemon starts itself, on a socket
    /// pair it serves (never on the public socket). It may only answer the prompts routed to it
    /// and send `Status` (keepalive); everything else is refused. A client that *says* it is this
    /// kind on the public socket gets the same limits and no prompts.
    PromptOverlay,
    // Added by the tray panel (additive).
    /// `pvault-picker --tray-panel`: the tray's quick-use panel, which the daemon starts itself on
    /// a left click, on a socket pair it serves (never on the public socket). It may send only a
    /// short list of requests (status, item summaries, copy-to-clipboard done by the daemon, TOTP
    /// codes, the generator, lock, open the app, show the prompt window, unlock / confirm with the
    /// PIN or master password, prompt answers). A client that *says* it is this kind on the public
    /// socket is refused.
    TrayPanel,
    /// Anything else.
    #[serde(other)]
    Other,
}

/// The daemon's handshake answer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Welcome {
    /// Same as the client's.
    pub protocol: u16,
    /// The daemon's version string.
    pub daemon_version: String,
    /// The session as of now.
    pub status: SessionStatus,
}

/// A request with its id (chosen by the client, unique per connection).
#[derive(Debug, Serialize, Deserialize)]
pub struct RequestFrame {
    /// Request id.
    pub id: u64,
    /// The request.
    pub request: Request,
}

/// A response with its request's id.
#[derive(Debug, Serialize, Deserialize)]
pub struct ResponseFrame {
    /// The request's id.
    pub id: u64,
    /// The outcome.
    pub result: Result<Reply, IpcError>,
}

// --- errors -------------------------------------------------------------------------------------

/// Why a request failed. `message` is for people and never holds a secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[error("{code:?}: {message}")]
pub struct IpcError {
    /// Machine-readable reason.
    pub code: ErrorCode,
    /// Human-readable detail.
    pub message: String,
    /// The server's API error code (api.md §1.7), when the server refused.
    #[serde(default)]
    pub server_code: Option<String>,
}

impl IpcError {
    /// An error with a message.
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            server_code: None,
        }
    }
}

/// Error codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ErrorCode {
    /// Malformed request or frame.
    BadRequest,
    /// The daemon doesn't know this request (newer client).
    Unsupported,
    /// Handshake: different protocol versions.
    VersionMismatch,
    /// Peer uid differs.
    Unauthorized,
    /// The vault is locked; unlock first.
    Locked,
    /// Only the master password will do (restart, 14 days, D22).
    MasterPasswordRequired,
    /// Wrong master password, PIN or recovery kit.
    WrongCredentials,
    /// Another operation is running (an unlock, too many requests).
    Busy,
    /// No such item, device, key or prompt.
    NotFound,
    /// The item changed underneath (api.md §5.5).
    Conflict,
    /// The user cancelled (a prompt, a key touch).
    Cancelled,
    /// Timed out (a prompt, the server).
    Timeout,
    /// The server can't be reached.
    Network,
    /// The server refused; see [`IpcError::server_code`].
    Server,
    /// Not built yet.
    NotImplemented,
    /// A bug or an unexpected local failure.
    Internal,
    // added in wave B (additive)
    /// Hotkey fill: the target window is gone or no longer active (TM-R46); nothing was typed.
    FillTargetChanged,
    // Added for Phase 6 (additive).
    /// A rotation transition was refused (rotation-agent §2.3): the message is the core's code
    /// (`wrong_rotation_state`, `unresolved_candidate`, `candidate_not_saved`, …). Nothing changed.
    Rotation,
    /// [`Request::RotationOpen`]: no paired browser extension is connected to take it.
    ExtensionNotConnected,
    // Added for D74 (additive).
    /// The computer has a TPM this user can't open (`/dev/tpmrm0` exists, but the user isn't in
    /// group `tss`): the message says how to fix it; `software_key` continues without it.
    TpmNoAccess,
    /// A code from a newer daemon (serde: `other` must stay the last variant).
    #[serde(other)]
    Unknown,
}

// --- session ------------------------------------------------------------------------------------

/// The daemon's session state (D22, TM-R19).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum SessionState {
    /// No account on this device yet (sign up or enrol).
    #[default]
    NoAccount,
    /// Locked, and only the master password unlocks (after a restart or 14 days).
    LockedPendingMp,
    /// Locked; quick unlock may be offered (see [`SessionStatus::quick_unlock_available`]).
    Locked,
    /// An unlock is running.
    Unlocking,
    /// Unlocked.
    Unlocked,
    /// A state from a newer daemon.
    #[serde(other)]
    Unknown,
}

/// What the UI shows about the session.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionStatus {
    /// The state.
    pub state: SessionState,
    /// The account's username, once known.
    #[serde(default)]
    pub username: Option<String>,
    /// Whether a PIN unlock would be accepted now.
    #[serde(default)]
    pub quick_unlock_available: bool,
    // Added later (additive).
    /// Quick unlock is turned on on this device (Settings), whether or not it has a record for
    /// this boot.
    #[serde(default)]
    pub quick_unlock_enabled: bool,
    /// Quick unlock is on but has no record for this boot (after a reboot, or when the PIN was
    /// skipped): a master-password unlock may carry the PIN
    /// ([`Request::UnlockWithPasswordAndPin`]), and while unlocked after one,
    /// [`Request::SetQuickUnlockPin`] makes the record.
    #[serde(default)]
    pub quick_unlock_pin_wanted: bool,
    /// Whether **this** connection typed the master password since the vault last locked (an
    /// unlock or "Confirm it's you" with it): only then does [`Request::SetQuickUnlockPin`] work.
    /// Set only in a [`Reply::Status`] to the connection that asked and in its welcome (the daemon's
    /// welcome is per connection); `None` in events.
    #[serde(default)]
    pub master_password_typed: Option<bool>,
    /// D64: quick unlock survives restarts on this device ([`Settings::quick_unlock_survives_restart`]).
    #[serde(default)]
    pub quick_unlock_survives_restart: bool,
    // Added later (additive).
    /// D64: the PIN record that survives restarts exists now (sealed). `false` with
    /// `quick_unlock_survives_restart` on: it is sealed at the next master-password unlock with
    /// the PIN, and until then a restart needs the master password.
    #[serde(default)]
    pub quick_unlock_restart_record: bool,
    /// Seconds until the idle lock (unlocked only).
    #[serde(default)]
    pub idle_lock_in_seconds: Option<u64>,
    /// Seconds until the master password is required again.
    #[serde(default)]
    pub mp_required_in_seconds: Option<u64>,
    /// The server was restored from a backup; the user must acknowledge (api.md §4.16).
    #[serde(default)]
    pub restore_pending: bool,
    /// The Secret Service (`org.freedesktop.secrets`, D8).
    #[serde(default)]
    pub secret_service: ModuleStatus,
    /// The ssh-agent socket (D11).
    #[serde(default)]
    pub ssh_agent: ModuleStatus,
    // Added by the Phase 3 review fixes (additive).
    /// logind on the system bus (TM-R47): `Unavailable` means screen-lock and suspend locking are
    /// off until it comes back; the UI shows a warning.
    #[serde(default)]
    pub logind: ModuleStatus,
    // Added for D61 (additive).
    /// Whether **this** connection is the owner connection (the one that unlocked with the master
    /// password or the PIN, or confirmed it with them, or D67's daemon-started vault window). Set
    /// only in a [`Reply::Status`] to the connection that asked and in its welcome; `None` in
    /// events (and in an older daemon's welcome, read as "not the owner"). A desktop UI on an unlocked session that isn't the owner (the vault was unlocked
    /// from the approval prompt, D61) asks for the PIN or master password before it shows the
    /// vault ("Confirm it's you").
    #[serde(default)]
    pub connection_is_owner: Option<bool>,
    /// Unlocked: whether the quick-unlock PIN would confirm the owner now (quick unlock is set up
    /// and the master password isn't due); otherwise only the master password does.
    #[serde(default)]
    pub pin_confirms_owner: bool,
    // Added by the tray panel (additive).
    /// Why the vault locked last (`None`: not locked since the daemon started, or unlocked).
    #[serde(default)]
    pub lock_reason: Option<LockReason>,
    /// Whether the last server request got an answer (`None`: no request yet since the daemon
    /// started). The tray's "server unreachable" state.
    #[serde(default)]
    pub server_reachable: Option<bool>,
    /// Set only in a [`Reply::Status`] to the tray panel's own connection and in its welcome.
    #[serde(default)]
    pub panel: Option<PanelStatus>,
    // Added for D63 (additive).
    /// The vault is locked but the Keyring vault stays open for the Secret Service until reboot
    /// (D63, [`Settings::keyring_until_reboot`]). Always `false` while unlocked. The tray and the
    /// window show "Vault locked · keyring open".
    #[serde(default)]
    pub keyring_open: bool,
    // Added for the account theme (additive).
    /// The UI theme every window draws with now (`"graphite"`, `"signal"`, `"kreatura"`; data-model §2.9
    /// `vault_settings.theme`): the vault's value while unlocked, else this device's cache of the
    /// last synced one. Clients read it with `pvault_core::theme::Theme::parse` (missing or
    /// unknown = graphite) and use it for the colour tokens only. `None` from older daemons.
    #[serde(default)]
    pub theme: Option<String>,
    // Added for Paste (D72, additive).
    /// The paste service ([`PasteServiceState`]): `Ready` while pastes work,
    /// [`PasteServiceState::NeedsReset`] when the account's paste root needs a reset (the tray and
    /// the window offer [`Request::PasteReset`]), [`PasteServiceState::RollbackDetected`] after the
    /// paste-root rollback alert. `None` from older daemons and on Windows.
    #[serde(default)]
    pub paste_state: Option<PasteServiceState>,
    /// D72 (paste.md §8.1 "PastesChanged"): a counter the daemon bumps whenever the paste list or
    /// the paste service's state changes, sent in [`Event::StateChanged`]. A UI showing pastes asks
    /// [`Request::PasteList`] again when it changes. It counts changes in this daemon run only (no
    /// ids, no content). `None` from older daemons and on Windows.
    #[serde(default)]
    pub paste_seq: Option<u64>,
    /// D72 (paste.md §7.1): clipboard sync on this device while unlocked ([`PasteSyncStatus`]),
    /// for the tray menu's "Pause clipboard sync (1 h)" / "Resume clipboard sync". `None` while
    /// locked, from older daemons and on Windows.
    #[serde(default)]
    pub paste_sync: Option<PasteSyncStatus>,
    // Added for D105 (h) (additive).
    /// The account head this device verified first, as a fresh device (crypto §5.3): set **only**
    /// in the [`Reply::Status`] that ends an enrolment ([`Request::EnrolFinish`]). The enrolment's
    /// done screen shows it; the user is the only check that the server didn't serve an old state.
    /// `None` everywhere else, when that first sync didn't verify a head, and from older daemons.
    /// (Boxed: the status travels in every state event.)
    #[serde(default)]
    pub first_head: Option<Box<AccountHeadView>>,
    // Added for D73 (additive).
    /// D73 (data-model §19.4): the old account-wide "Keyring" vault isn't claimed yet and this
    /// device has no own Keyring vault, so its Secret Service serves no own items. The CLI's
    /// `pvault status` and the window show "run `pvault keyring claim` on the device it belongs
    /// to". Last seen while unlocked; `false` from older daemons.
    #[serde(default)]
    pub keyring_claim_pending: bool,
    // Added for D74 (additive, 2026-11-24).
    /// Why quick unlock can't be used on this device, when it can't (`None`: it can, or no account
    /// yet, or an older daemon). The UIs hide or disable the PIN settings and say why; for a
    /// software device key they point to `pvault device upgrade-key` (D74).
    #[serde(default)]
    pub quick_unlock_unsupported: Option<QuickUnlockUnsupported>,
    // Added for D123 (additive, 2026-12-23).
    /// How the vault's sync is doing ([`SyncStatus`]); every change comes as an
    /// [`Event::StateChanged`]. [`SyncStatus::problem_line`] is the line to show. `None` while
    /// locked and from older daemons.
    #[serde(default)]
    pub sync: Option<SyncStatus>,
}

/// Why quick unlock isn't available on this device ([`SessionStatus::quick_unlock_unsupported`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuickUnlockUnsupported {
    /// No usable TPM here (none, no access, or a build without TPM support).
    NoTpm,
    /// This device's key is a software (Ed25519) key: the server allows quick unlock only for a
    /// TPM device key (crypto §8.3, `quick_unlock_for`). `pvault device upgrade-key` moves it to
    /// the TPM (D74).
    SoftwareDeviceKey,
    /// The server refused quick unlock for this device key (`mp_required` / `not_supported`).
    ServerRefused,
    // Added for the install policy (IP-4, additive).
    /// This build's policy doesn't offer quick unlock on desktops (install-policy option 16).
    ByPolicy,
    /// A reason from a newer daemon.
    #[serde(other)]
    Unknown,
}

impl QuickUnlockUnsupported {
    /// One line for the UIs.
    pub fn text(self) -> &'static str {
        match self {
            Self::NoTpm => "Quick unlock needs a TPM, and none is usable on this computer.",
            Self::SoftwareDeviceKey => {
                "This device signed in with a software key, and quick unlock needs a TPM key. \
                 Upgrade it with `pvault device upgrade-key` (security key: PIN and touch)."
            }
            Self::ServerRefused => {
                "The server doesn't allow quick unlock for this device's key. If it is a software \
                 key, upgrade it with `pvault device upgrade-key`."
            }
            Self::ByPolicy => "This installation's policy doesn't offer quick unlock on desktops.",
            Self::Unknown => "Quick unlock isn't available on this device.",
        }
    }
}

/// What only the tray panel is told about the session.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PanelStatus {
    /// Someone typed the PIN or master password since the vault last locked (an unlock or
    /// "Confirm it's you" in the vault window, the CLI, or this panel): copies and codes from the
    /// panel need no key touch until the next lock.
    #[serde(default)]
    pub factor_typed: bool,
    /// Another app waits for an approval in the prompt window (its short name, a hint only).
    #[serde(default)]
    pub waiting_app: Option<String>,
}

/// What the tray panel asks the daemon to copy ([`Request::CopyToClipboard`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CopyWhat {
    /// The login's username.
    Username,
    /// The login's password.
    Password,
    /// The current TOTP code.
    Otp,
    /// A value from a newer client.
    #[serde(other)]
    Unknown,
}

/// Whether a daemon module serves.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ModuleStatus {
    /// Not started (tests, an older daemon).
    #[default]
    Off,
    /// Serving.
    Running,
    /// Could not start; the text says why (for example: gnome-keyring still owns
    /// `org.freedesktop.secrets`). The daemon runs on without it.
    Unavailable(String),
}

/// Why the vault locked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LockReason {
    /// The user asked.
    User,
    /// No activity for the idle timeout.
    Idle,
    /// The screen locked (logind `Lock` / `LockedHint`).
    ScreenLocked,
    /// The machine is about to sleep (logind `PrepareForSleep`).
    Suspend,
    /// The master password is too old (14 days).
    MpExpired,
    /// The daemon is stopping.
    Shutdown,
    /// The server ended the session (revoked device, restore).
    SessionEnded,
    /// The user's last graphical session ended (a desktop sign-out; logind). Closes everything,
    /// like [`LockReason::User`], also the Keyring kept open by D63: with linger on, the daemon
    /// outlives the desktop.
    LoggedOut,
    /// A reason from a newer daemon.
    #[serde(other)]
    Other,
}

// --- prompts ------------------------------------------------------------------------------------

/// Something the daemon needs from the user; any connected UI may answer with
/// [`Request::AnswerPrompt`]. The first answer wins; the rest get [`ErrorCode::NotFound`].
///
/// The daemon may send an open prompt again with the **same** `prompt_id` and new content (D62: a
/// Secret Service approval that more requests of the same app joined). A UI replaces it in place
/// and then confirms what it shows with [`Request::PromptShown`]; a UI that ignores the repeat
/// keeps showing the first content, and the daemon then lets the touch cover only that.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Prompt {
    /// Prompt id.
    pub prompt_id: u64,
    /// What is asked.
    pub kind: PromptKind,
    /// The daemon gives up after this many seconds.
    pub timeout_seconds: u32,
    /// Who sees and may answer it (the daemon filters events by this).
    #[serde(default)]
    pub audience: PromptAudience,
    // Added by the prompt overlay (additive).
    /// The process that asks (Secret Service caller, ssh client, IPC peer), if known. The prompt
    /// overlay **shows** it (a hint); it proves nothing about who asks.
    #[serde(default)]
    pub requester_pid: Option<i32>,
    /// Set when an approval that belongs in the prompt overlay is shown in this window instead:
    /// why the overlay couldn't be used (no Wayland session, it failed to start, …). A UI shows it
    /// with the prompt.
    #[serde(default)]
    pub fallback_reason: Option<String>,
    // Added for the no-key wait (additive, 2026-11-24).
    /// A touch prompt found no security key plugged in: the UI asks the user to insert one. The
    /// prompt stays open and the daemon keeps looking until the round's time runs out (then it
    /// asks again, as for a touch nobody gave). The daemon re-sends the prompt with the **same id**
    /// and the same kind when this changes; a UI updates the note only (no new content).
    #[serde(default)]
    pub key_missing: bool,
    // Added for D114 (additive, 2026-12-22).
    /// The fingerprint reader works for this prompt beside the touch or the PIN: what it says now.
    /// `None`: no fingerprint here, and the UI says nothing about one. The daemon re-sends the
    /// prompt with the **same id** and kind when this changes, as for `key_missing`.
    #[serde(default)]
    pub fingerprint: Option<FingerprintState>,
}

/// What the fingerprint reader says on a prompt ([`Prompt::fingerprint`], D114).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FingerprintState {
    /// It waits for a finger.
    Ready,
    /// It couldn't read the finger; it waits for it again.
    ScanAgain,
    /// The finger didn't match; it waits for another try.
    NoMatch,
    /// Too many fingers didn't match: it is off for this prompt.
    Failed,
    /// A state from a newer daemon: show nothing.
    #[serde(other)]
    Unknown,
}

/// Who a prompt is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum PromptAudience {
    /// Every connection (an older daemon's prompts).
    #[default]
    All,
    /// Only the connection whose request raised it (PIN, touch, fingerprint, re-auth).
    Connection(u64),
    /// Only desktop UIs (approvals raised by Secret Service / ssh-agent; the CLI never answers
    /// them). Since the Phase 3 review fixes the daemon resolves this to the owner connection (the
    /// one that unlocked) when that is a desktop, and refuses the prompt otherwise.
    Desktop,
    // Added by the Phase 3 review fixes (additive).
    /// Two connections: the one whose request raised the prompt and the owner connection (the one
    /// that unlocked the vault). Either may answer.
    Pair(u64, u64),
}

/// Kinds of prompt.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum PromptKind {
    /// The security key's FIDO2 PIN (D52). Answer: [`PromptAnswer::Secret`].
    SecurityKeyPin {
        /// PIN retries left, if the key said.
        #[serde(default)]
        attempts_left: Option<u8>,
        /// What the PIN and the touch after it are for, as the following
        /// [`PromptKind::TouchSecurityKey`]'s `purpose` ("register the new key"). Added later
        /// (additive; `None` from older daemons).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        purpose: Option<String>,
    },
    /// Touch the security key (no answer needed; the daemon closes the prompt). Answer
    /// [`PromptAnswer::Cancel`] to abort.
    TouchSecurityKey {
        /// What the touch is for, e.g. "sign-in", "add key", "approve ssh".
        purpose: String,
        /// More than one security key is plugged in: the first touch only picks the key, which
        /// then blinks again for the touch that counts. Added later (additive).
        #[serde(default, skip_serializing_if = "core::ops::Not::not")]
        several_keys: bool,
    },
    /// Approve one use of an ssh key (D46, per key "every use" or "once per unlock").
    ApproveSshUse {
        /// The key's name in the vault.
        key_name: String,
        /// Who asks (process name, if known).
        client: String,
        /// The key's `SHA256:` fingerprint (TM-R22). Added in Phase 3 by the ssh-agent.
        #[serde(default)]
        fingerprint: String,
        /// What the signature is for: the destination of a login (user, host names from
        /// known_hosts, host key fingerprint) or the SSHSIG namespace (TM-R22). Text from the
        /// requester is cleaned of control characters but is still the requester's text.
        #[serde(default)]
        purpose: String,
        /// The request came over a forwarded agent connection (the key allows it).
        #[serde(default)]
        forwarded: bool,
        /// Approving also covers later uses of this key until the vault locks ("once per unlock").
        #[serde(default)]
        once_per_unlock: bool,
    },
    /// Approve an app's Secret Service access (D46).
    ApproveSecretAccess {
        /// Who asks.
        app: String,
        /// The item's title.
        item_title: String,
    },
    /// Check a fingerprint before going on (key add, sign-up, TM-R53).
    ConfirmFingerprint {
        /// The fingerprint as shown to the user.
        fingerprint: String,
        /// The key's model from the server's AAGUID allowlist (api.md §4.5), shown next to the
        /// fingerprint so the user can compare it with the key in their hand.
        #[serde(default)]
        model: Option<String>,
    },
    /// Type the master password again to use a sensitive item (D24, crypto §10, TM-R40).
    /// Answer: [`PromptAnswer::Secret`].
    Reauthenticate {
        /// The item's title.
        item_title: String,
    },
    // Added by the Phase 3 review fixes (additive).
    /// A connection that did not unlock the vault asks for a secret (TM-R40, P3B-1). A touch on one
    /// of the account's YubiKeys approves; a click can only deny ([`PromptAnswer::Deny`] /
    /// [`PromptAnswer::Cancel`]). Shown to the requesting connection and to the owner connection.
    ApproveRelease {
        /// What is released: "the password", "the TOTP code", "an attachment", "the recovery kit"…
        what: String,
        /// The item's title (empty when the release is not about one item).
        item_title: String,
        /// Who asks: client kind, pid and program (advisory, from `SO_PEERCRED` and `/proc`; cleaned
        /// of control, bidi and format characters).
        requester: String,
    },
    /// Type the master password again to confirm a change (a setting that weakens locking, quick
    /// unlock on or off; P3B-2). Answer: [`PromptAnswer::Secret`].
    ConfirmMasterPassword {
        /// What the password confirms, for the user.
        purpose: String,
        // Added for design v3 `L-Prompts2` 14 (additive; empty from older daemons).
        /// For a `SetSettings` that loosens: one row per setting it loosens, from → to (only the
        /// loosened ones, never a tightening in the same request). Empty for every other use. A
        /// UI shows them under the title; one that doesn't know the field ignores it.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        changes: Vec<SettingChange>,
        /// The master password here makes a server login that ends this device's quick-unlock PIN
        /// record (a key add after a PIN unlock): also offer the PIN to seal a new one, answered
        /// as [`PromptAnswer::Unlock`] with `quick_unlock_pin` (as the unlock prompt's
        /// `offer_quick_pin`). Added later (additive).
        #[serde(default, skip_serializing_if = "core::ops::Not::not")]
        offer_quick_pin: bool,
        /// D64: on this device the PIN survives restarts (the PIN field's label says so).
        #[serde(default, skip_serializing_if = "core::ops::Not::not")]
        quick_pin_survives_restart: bool,
    },
    /// The security key has only `attempts_left` PIN retries left: one more wrong PIN brings it
    /// closer to a PIN block, and a blocked FIDO2 PIN means a reset that wipes the key. Answer
    /// [`PromptAnswer::Approve`] ("I understand") to be asked for the PIN; anything else cancels.
    PinRetriesLow {
        /// PIN retries left on the key.
        attempts_left: u8,
    },
    // Added for D61 (additive).
    /// The vault is locked and an app waits for it (a Secret Service prompt, an ssh-agent
    /// request): unlock here with the quick-unlock PIN or the master password (D61). Shown only
    /// in the daemon's own prompt window (the socket-pair connection), never to a vault window or
    /// another client. The unlock approves nothing by itself: the request's approval (a key
    /// touch) comes next. Answer [`PromptAnswer::Unlock`]; [`PromptAnswer::Cancel`] /
    /// [`PromptAnswer::Deny`] closes it (the apps keep waiting). The daemon re-sends it with the
    /// **same id** when something changes (a wrong PIN, more apps waiting); a UI replaces it in
    /// place.
    UnlockVault {
        /// Who asks: the first waiting app's short name (exe, script or Flatpak id; a hint only).
        requester: String,
        /// What it wants, as a phrase after "It wants" ("to read a keyring secret").
        wants: String,
        /// Why the daemon couldn't verify the requester (an interpreter, a process it couldn't
        /// identify), if it says so: the UI shows "Unverified program".
        #[serde(default)]
        unverified: Option<String>,
        /// The way the daemon accepts now: the PIN when quick unlock is allowed, else the master
        /// password (then the UI offers no PIN).
        method: PromptUnlockMethod,
        /// Apps waiting for the unlock (this one included).
        waiting: u32,
        /// The last attempt was a wrong PIN or master password.
        #[serde(default)]
        wrong: bool,
        /// What went wrong with the last attempt, in the daemon's words.
        #[serde(default)]
        error: Option<String>,
        /// Failed attempts in this prompt: a UI ends its busy state when this changes.
        #[serde(default)]
        failed: u32,
        /// Bumped by every update, so a UI can tell an update from a repeat.
        #[serde(default)]
        revision: u32,
        /// With the master password, also offer the quick-unlock PIN for this boot (quick unlock
        /// is on, no record since the reboot; [`PromptAnswer::Unlock::quick_unlock_pin`]).
        /// Added later (additive).
        #[serde(default)]
        offer_quick_pin: bool,
        /// D64: on this device the PIN survives restarts (the prompt's label says so).
        #[serde(default)]
        quick_pin_survives_restart: bool,
    },
    /// Acknowledge a server restore (api.md §5.2a, crypto §5.5): the owner types `RESTORE`.
    /// Shown to the owner connection only. Answer: [`PromptAnswer::Secret`] with the typed text.
    ConfirmRestore {
        /// The server's (restored) account head seq.
        server_seq: u64,
        /// The newest account seq this device saw; `device_seq - server_seq` changes are lost.
        device_seq: u64,
        /// When the server was restored, ms since the epoch.
        #[serde(default)]
        restored_at_ms: Option<i64>,
        /// When the backup was taken, ms since the epoch.
        #[serde(default)]
        backup_ts_ms: Option<i64>,
    },
    // Added for D65 (additive).
    /// D65: a browser extension asks to pair with this daemon (TM-R42). Shown in the prompt
    /// overlay (else the owner's vault window), never to the asking connection. Two stages, same
    /// `pairing_short`:
    ///
    /// 1. [`PairStage::EnterCode`]: the extension shows a 6-character code; the owner **types** it
    ///    here (the daemon never shows it). Answer [`PromptAnswer::Secret`] with the typed text;
    ///    [`PromptAnswer::Deny`] / [`PromptAnswer::Cancel`] refuse the pairing. A wrong code
    ///    asks again (a new prompt) with `error` set and one attempt fewer; the third wrong code
    ///    refuses.
    /// 2. [`PairStage::Touch`]: touch a YubiKey to approve (D46). A click can only cancel.
    /// 3. [`PairStage::ShowCode`] (pairing v2.2, review D65C-3): the daemon shows **code 2**
    ///    (`code`), which the owner types into the browser; the pairing is stored only once the
    ///    browser confirms it. A click can only cancel (that abandons the pairing). The daemon
    ///    closes the prompt when the browser confirms or cancels, or after 2 minutes.
    ///
    /// Fail-safe: a UI that doesn't know this kind skips the event (unknown events are skipped);
    /// the pairing then times out (2 minutes) and is refused. A UI that knows the kind but not the
    /// stage ([`PairStage::Unknown`]) should say "open the desktop app" and cancel.
    PairBrowser {
        /// The extension's label, exactly `<browser> on <system>` from a fixed set ("Edge on
        /// Linux", [`crate::ipc::text::pair_label`]; review D65D-1): the daemon refuses any other.
        /// Chosen by the extension: a hint only. A UI shows it only if it is in that set.
        label: String,
        /// The first 8 hex characters of the pairing id, to tell two attempts apart.
        pairing_short: String,
        /// What the prompt asks for now.
        stage: PairStage,
        /// Why the last code was refused, if it was.
        #[serde(default)]
        error: Option<String>,
        /// Codes the owner may still type before the pairing is refused.
        #[serde(default)]
        attempts_left: u8,
        /// [`PairStage::ShowCode`] only: the code to type into the browser (6 Crockford base32
        /// characters). Added for pairing v2.2 (additive).
        #[serde(default)]
        code: Option<String>,
    },
    // Added for D66 (additive).
    /// D66: confirm it's you for **one use** while unlocked (a passkey create or sign-in, concern
    /// C2): the quick-unlock PIN, checked by unsealing this device's quick-unlock record through
    /// the TPM (crypto §8.3; the same wrong-PIN count and limit as an unlock, D60/D64), or the
    /// master password. Nothing else changes: no relock, no reseal, the asking connection doesn't
    /// become the owner. Answer [`PromptAnswer::Unlock`] with the credential typed (the master
    /// password is always accepted; the PIN only while `method` is
    /// [`PromptUnlockMethod::QuickUnlockPin`]), or [`PromptAnswer::Secret`] = the credential
    /// `method` names. [`PromptAnswer::Cancel`] / [`PromptAnswer::Deny`] refuse. A wrong answer
    /// asks again (a new prompt) with `error` set; once the PIN is no longer accepted (the last
    /// try deleted the record) the next prompt asks for the master password.
    VerifyUser {
        /// What it confirms, as a phrase after "to" ("sign in to example.com with a passkey").
        purpose: String,
        /// What the daemon asks for now: the PIN when this device has a usable quick-unlock
        /// record, else the master password (then the UI offers no PIN).
        method: PromptUnlockMethod,
        /// With the PIN: wrong PINs left before quick unlock turns off (D60).
        #[serde(default)]
        attempts_left: Option<u32>,
        /// Why the last answer was refused, in the daemon's words.
        #[serde(default)]
        error: Option<String>,
    },
}

/// The stage of a [`PromptKind::PairBrowser`] prompt (D65).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PairStage {
    /// Type the code the extension shows.
    EnterCode,
    /// Touch a security key to approve.
    Touch,
    /// Pairing v2.2: show `code` for the owner to type into the browser (Cancel only).
    ShowCode,
    /// A stage from a newer daemon: show "open the desktop app".
    #[serde(other)]
    Unknown,
}

/// How [`PromptKind::UnlockVault`] unlocks (D61).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PromptUnlockMethod {
    /// The quick-unlock PIN (TPM, crypto §8.3).
    QuickUnlockPin,
    /// The master password.
    MasterPassword,
}

/// An answer to a prompt.
#[derive(Debug, Serialize, Deserialize)]
pub enum PromptAnswer {
    /// A typed secret (PIN).
    Secret(SecretField),
    /// Yes.
    Approve,
    /// No.
    Deny,
    /// Abort the operation that asked.
    Cancel,
    // Added for D61 (additive).
    /// The answer to [`PromptKind::UnlockVault`]: unlock with `secret` (the PIN or the master
    /// password, as `method` says). The prompt stays open until the unlock is done; a wrong
    /// credential updates it (same id) with the error.
    Unlock {
        /// Which credential `secret` is.
        method: PromptUnlockMethod,
        /// The PIN or master password.
        secret: SecretField,
        /// With the master password: the quick-unlock PIN to seal a record for this boot with
        /// (crypto §8.3, see [`Request::UnlockWithPasswordAndPin`]). Added later (additive).
        #[serde(default)]
        quick_unlock_pin: Option<SecretField>,
    },
}

// --- requests -----------------------------------------------------------------------------------

/// Everything a client can ask. Grouped as: session, account creation and joining, items, tools,
/// devices and keys, recovery, settings.
#[derive(Debug, Serialize, Deserialize)]
pub enum Request {
    // session
    /// → [`Reply::Status`].
    Status,
    /// The user did something in a client (resets the idle timer). → [`Reply::Ok`].
    ReportActivity,
    /// → [`Reply::Ok`].
    Lock,
    /// → [`Reply::Status`].
    UnlockWithPassword {
        /// The master password.
        master_password: SecretField,
    },
    /// [`Request::UnlockWithPassword`] (also "Confirm it's you" while unlocked) on a device where
    /// quick unlock is on but has no record for this boot
    /// ([`SessionStatus::quick_unlock_pin_wanted`]): after the master password, the daemon seals a
    /// new record under `quick_unlock_pin` (crypto §8.3, "at every MP entry"), with no second
    /// master-password prompt. A PIN under 4 characters is refused before anything is checked. A
    /// failed seal leaves the unlock done and the PIN still wanted. → [`Reply::Status`].
    UnlockWithPasswordAndPin {
        /// The master password.
        master_password: SecretField,
        /// The quick-unlock PIN for this boot.
        quick_unlock_pin: SecretField,
    },
    /// "Set PIN for this boot": seals a quick-unlock record under `pin` from the master password
    /// entered for this unlock (only if quick unlock is on and has no record for this boot; only the
    /// owner connection or the tray panel after its own factor). No master-password prompt: it was
    /// typed for this unlock; after a PIN unlock there is none to seal from (`MasterPasswordRequired`).
    /// → [`Reply::Status`].
    SetQuickUnlockPin {
        /// The quick-unlock PIN (at least 4 characters).
        pin: SecretField,
    },
    /// TPM + PIN quick unlock (crypto §8.3). → [`Reply::Status`].
    QuickUnlock {
        /// The PIN.
        pin: SecretField,
    },
    /// Answers an [`Event::Prompt`]. → [`Reply::Ok`].
    AnswerPrompt {
        /// The prompt.
        prompt_id: u64,
        /// The answer.
        answer: PromptAnswer,
    },

    // sign-up (api.md §3) and enrolment of this device (api.md §4)
    /// Starts sign-up. → [`Reply::Signup`].
    SignupStart {
        /// The one-time setup token (D41).
        setup_token: SecretField,
        /// Username.
        username: String,
        /// The new master password.
        master_password: SecretField,
        // Added for D74 (additive).
        /// Make a software (Ed25519) device key although the computer has a TPM this user can't
        /// open (not in group `tss`): without it the request is refused with
        /// [`ErrorCode::TpmNoAccess`] (owner decision 2026-11-24). Such a device gets no quick
        /// unlock until `pvault device upgrade-key`.
        #[serde(default)]
        software_key: bool,
        /// This device's name (D100 Q4; empty = the host name, as before).
        #[serde(default)]
        device_name: String,
    },
    /// Registers one more security key (prompts PIN and touch). → [`Reply::Signup`].
    SignupAddSecurityKey {
        /// The key's label.
        label: String,
    },
    /// → [`Reply::RecoveryKit`].
    SignupRecoveryKit,
    /// The kit self-test (the user types back what the UI asks). → [`Reply::Signup`].
    SignupConfirmRecoveryKit {
        /// What the user typed.
        check: SecretField,
    },
    /// → [`Reply::Status`].
    SignupFinish,
    /// → [`Reply::Ok`].
    SignupCancel,
    /// Starts enrolling this device into an existing account. → [`Reply::Enrol`].
    EnrolStart {
        /// Username.
        username: String,
        /// The master password.
        master_password: SecretField,
        /// This device's name.
        device_name: String,
        // Added for D74 (additive).
        /// Make a software (Ed25519) device key although the computer has a TPM this user can't
        /// open (not in group `tss`): without it the request is refused with
        /// [`ErrorCode::TpmNoAccess`] (owner decision 2026-11-24). Such a device gets no quick
        /// unlock until `pvault device upgrade-key`.
        #[serde(default)]
        software_key: bool,
    },
    /// Finishes enrolment (prompts for a security-key touch). → [`Reply::Status`]. On a keyless
    /// account: → [`Reply::Enrol`] while the approval waits, [`Reply::Status`] once enrolled.
    /// That status carries [`SessionStatus::first_head`] (crypto §5.3).
    EnrolFinish,
    /// → [`Reply::Ok`].
    EnrolCancel,

    // items
    /// → [`Reply::Vaults`].
    ListVaults,
    /// → [`Reply::Items`].
    ListItems {
        /// Filter.
        #[serde(default)]
        filter: ItemFilter,
    },
    /// → [`Reply::Item`] (concealed fields without values).
    GetItem {
        /// Item id.
        item: String,
    },
    /// → [`Reply::Secret`]. The built-in `otp` is refused (`bad_request`; codes only, D112).
    RevealField {
        /// Item id.
        item: String,
        /// Field id.
        field: String,
    },
    /// The client puts the value on the clipboard and clears it after the given time.
    /// → [`Reply::Copy`].
    CopyField {
        /// Item id.
        item: String,
        /// Field id.
        field: String,
    },
    /// → [`Reply::ItemSaved`].
    CreateItem {
        /// Vault id.
        vault: String,
        /// The item.
        draft: ItemDraft,
    },
    /// → [`Reply::ItemSaved`], or [`ErrorCode::Conflict`].
    UpdateItem {
        /// Item id.
        item: String,
        /// The revision the edit started from.
        base_revision: u64,
        /// The new content.
        draft: ItemDraft,
    },
    /// → [`Reply::Ok`].
    TrashItem {
        /// Item id.
        item: String,
    },
    /// → [`Reply::Ok`].
    RestoreItem {
        /// Item id.
        item: String,
    },
    /// Takes an item out of the archive (e.g. one an import archived). Nothing to do is fine too.
    /// → [`Reply::Ok`], then [`Event::ItemsChanged`]. An item archived because its account was
    /// closed is refused with [`ErrorCode::Rotation`] (`wrong_rotation_state`): it comes back with
    /// [`RotationAction::Flag`], which also puts it in the rotation queue (rotation-agent §2.3).
    UnarchiveItem {
        /// Item id.
        item: String,
    },
    /// Sync now. → [`Reply::Ok`].
    Sync,

    // tools
    /// → [`Reply::Generated`].
    Generate {
        /// Options.
        options: GeneratorOptions,
    },
    /// Reads an export file and plans the import (rotation-agent §1). → [`Reply::ImportPlan`].
    ImportPlan {
        /// The format the file must have, or [`ImportFormat::Auto`].
        format: ImportFormat,
        /// Absolute path of the file (the daemon reads it; same user).
        path: String,
        /// Target vault id.
        vault: String,
    },
    /// Applies a plan. → [`Reply::ImportApplied`].
    ImportApply {
        /// From [`Reply::ImportPlan`].
        plan_id: u64,
        /// Entry indexes to leave out.
        #[serde(default)]
        skip: Vec<u32>,
    },

    // devices and security keys
    /// → [`Reply::Devices`].
    ListDevices,
    /// Revokes a device (this device's own id: the sign-out, D54, any connection). On a keyless
    /// account, revoking **another** device starts the delayed `revoke` action: **owner connection
    /// only** (D105 (d)). → [`Reply::Ok`].
    RevokeDevice {
        /// Device id.
        device_id: String,
    },
    // Added for D74 (additive).
    /// Moves this device's software (Ed25519) key to a TPM key in place (crypto.md §25): the
    /// owner connection only, a master-password unlock, and the `device_key` step-up (PIN + touch).
    /// → [`Reply::DeviceKeyUpgraded`].
    UpgradeDeviceKey,
    /// → [`Reply::SecurityKeys`].
    ListSecurityKeys,
    /// Prompts for PIN, touch and fingerprint confirmation. On a keyless account it starts the
    /// delayed `key_add` action: **owner connection only** there (D105 (d)).
    /// → [`Reply::SecurityKeys`].
    AddSecurityKey {
        /// Label.
        label: String,
    },
    /// → [`Reply::SecurityKeys`].
    RemoveSecurityKey {
        /// Key id.
        key_id: String,
    },

    // recovery kit, master password, restore, fork detection
    /// A new kit for this account (api.md §4.13): shown, not yet committed; confirm it with
    /// [`Request::ConfirmRegeneratedKit`]. → [`Reply::RecoveryKit`].
    RegenerateRecoveryKit,
    /// → [`Reply::Ok`].
    ChangeMasterPassword {
        /// Current.
        current: SecretField,
        /// New.
        new: SecretField,
    },
    /// Acknowledges a server restore (api.md §4.16). → [`Reply::Ok`].
    RestoreAcknowledge,
    /// The account head fingerprint (crypto OPEN-6). → [`Reply::ForkFingerprint`].
    ForkFingerprint,

    // settings
    /// → [`Reply::Settings`].
    GetSettings,
    /// → [`Reply::Settings`].
    SetSettings {
        /// New settings.
        settings: Settings,
        /// D64, with [`Settings::quick_unlock_survives_restart`] turning on, or `Some(true)` while
        /// it is on with no restart record yet ("Seal now"): the quick-unlock PIN, so the record
        /// that survives restarts is sealed now rather than at the next master-password unlock.
        /// Owner connection only; needs this boot's record, which the PIN is checked against first
        /// (a wrong PIN counts like an unlock's); then the master password is asked. After a PIN
        /// unlock, that master password logs in to the server for real (a genuine MP entry,
        /// crypto §8.3); if the server can't be reached, the record follows at the next MP unlock
        /// ([`SessionStatus::quick_unlock_restart_record`] / the reply's
        /// [`Settings::quick_unlock_restart_record`] say which). Added later (additive).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        quick_unlock_pin: Option<SecretField>,
    },

    // added in wave B (additive)
    /// Sets up TPM + PIN quick unlock (crypto §8.3) with this PIN. Needs an unlock by master password
    /// in this session (the `KEK` of that entry is sealed). → [`Reply::Ok`].
    EnableQuickUnlock {
        /// The local unlock PIN.
        pin: SecretField,
    },
    /// Removes the quick-unlock blob. → [`Reply::Ok`].
    DisableQuickUnlock,
    /// The self-test of a kit from [`Request::RegenerateRecoveryKit`], then the commit (step-up
    /// `kit_regen`, prompts for a key touch). → [`Reply::Ok`].
    ConfirmRegeneratedKit {
        /// What the user typed.
        check: SecretField,
    },
    /// An enrolled device cancels the recovery running against the account (api.md §4.12 Cancel,
    /// D34; step-up `recover_cancel`, prompts for a key touch). → [`Reply::Ok`].
    CancelAccountRecovery,
    /// The current one-time code of an item's TOTP. → [`Reply::Otp`].
    Otp {
        /// Item id.
        item: String,
    },
    // keyring (Secret Service, D8)
    /// Copy every item of every collection of the running gnome-keyring (over the Secret Service
    /// API, before the switch) into the Keyring vault. `dry_run` only lists collections, counts and
    /// labels, never secrets. Re-running is safe: identical items are skipped.
    /// → [`Reply::KeyringImport`].
    KeyringImport {
        /// List only.
        #[serde(default)]
        dry_run: bool,
    },
    /// D73 (data-model §19.4): the one-time claim of the pre-D73 "Keyring" vault for this device.
    /// `dry_run` lists the vault's items by label (never secrets) and changes nothing; a real
    /// claim needs the owner connection and a YubiKey touch. → [`Reply::KeyringClaim`].
    KeyringClaim {
        /// List only.
        #[serde(default)]
        dry_run: bool,
    },
    /// D73 (data-model §19.5): move a keyring item (copy + trash) to `to`: `"shared"`, `"own"`, or
    /// another device's name or id (its Keyring vault). Owner connection + a YubiKey touch.
    /// → [`Reply::KeyringMoved`].
    KeyringMove {
        /// Item id.
        item: String,
        /// The target.
        to: String,
    },
    // Recovery of this device (api.md §4.12): begin → (24 h) → claim → the user confirms the served
    // head → new master password → new kit's self-test → finish. One flow at a time, in RAM.
    /// Renames a device (api.md §4.10 `PATCH /v1/devices/{id}`). → [`Reply::Devices`].
    RenameDevice {
        /// Device id.
        device_id: String,
        /// New name (1–64 characters).
        name: String,
    },
    /// This device signs itself out: self-revoke, no step-up (D54), then the local wipe
    /// (data-model §7). → [`Reply::Status`] (`NoAccount`).
    SignOutThisDevice,
    /// Renames a security key (api.md §4.11 `PATCH`). → [`Reply::SecurityKeys`].
    RenameSecurityKey {
        /// Key id.
        key_id: String,
        /// New label (1–64 characters).
        label: String,
    },
    /// The account's open recovery (unlocked: from sync) and the one this device started, if any.
    /// → [`Reply::Recovery`].
    RecoveryStatus,
    /// Starts a recovery from this device with the kit (api.md §4.12 Start). → [`Reply::Recovery`].
    RecoveryBegin {
        /// The account name on the kit.
        username: String,
        /// The kit as typed.
        kit: SecretField,
        /// `recovery_gen` printed on the kit.
        recovery_gen: u32,
        /// This device's name.
        device_name: String,
        // Added for D74 (additive).
        /// Make a software (Ed25519) device key although the computer has a TPM this user can't
        /// open (not in group `tss`): without it the request is refused with
        /// [`ErrorCode::TpmNoAccess`] (owner decision 2026-11-24). Such a device gets no quick
        /// unlock until `pvault device upgrade-key`.
        #[serde(default)]
        software_key: bool,
    },
    /// Claims this device's recovery after `not_before` with the kit typed again (api.md §4.12
    /// Claim). → [`Reply::RecoveryClaimed`] (the head to confirm, CR-3).
    RecoveryClaim {
        /// The kit as typed.
        kit: SecretField,
    },
    /// After the user confirmed the head: the new master password (D56 checked again by the
    /// daemon). Makes the new kit. → [`Reply::RecoveryKit`].
    RecoverySetPassword {
        /// The new master password.
        new_master_password: SecretField,
    },
    /// Self-tests the new kit (crypto §7.4), then `recover/finish`. → [`Reply::Status`].
    RecoveryConfirmKit {
        /// What the user typed back.
        check: SecretField,
    },
    /// Forgets the recovery this device started (local only; the server row expires or is
    /// cancelled from an enrolled device). → [`Reply::Ok`].
    RecoveryAbandon,
    /// What the restore acknowledgement shows (crypto §5.5 step 1). → [`Reply::Restore`].
    RestoreInfo,

    // added in wave B by the hotkey fill (additive; docs/linux-fill.md)
    /// Hotkey fill, step 1: the daemon records the compositor's active window (address + pid, TM-R46)
    /// as the target. → [`Reply::FillTarget`]. The picker calls it first thing, before its own
    /// surface maps.
    FillBegin,
    /// Hotkey fill, step 2: type a field of `item` into the recorded target. The value never crosses
    /// IPC: the daemon re-checks that the target is still the active window, then types it itself
    /// through a virtual keyboard (no Enter, ever). → [`Reply::Ok`], or
    /// [`ErrorCode::FillTargetChanged`].
    FillCommit {
        /// From [`Reply::FillTarget`].
        fill_id: u64,
        /// Item id.
        item: String,
        /// What to type.
        what: FillWhat,
    },
    /// Drops a recorded target. → [`Reply::Ok`].
    FillCancel {
        /// From [`Reply::FillTarget`].
        fill_id: u64,
    },
    // Added for the desktop item screens (Phase 3, wave B, additive).
    /// Deletes a trashed item for good (a normal commit that removes it, data-model §3.1 "purge";
    /// its attachments go too). Refused with [`ErrorCode::BadRequest`] for an item not in the
    /// trash. → [`Reply::Ok`].
    DeleteItem {
        /// Item id.
        item: String,
    },
    /// A login's password history (data-model §2.4 `history`), newest first, without the
    /// passwords. → [`Reply::PasswordHistory`].
    PasswordHistory {
        /// Item id.
        item: String,
    },
    /// One old password from the history (counts as a reveal: same approval as
    /// [`Request::RevealField`], D24). → [`Reply::Secret`].
    RevealHistoryPassword {
        /// Item id.
        item: String,
        /// [`HistoryEntryView::index`].
        index: u32,
    },
    /// Encrypts and uploads a file as a new attachment (crypto §6). The daemon reads `path` (same
    /// user, like [`Request::ImportPlan`]) and reports progress as [`Event::AttachmentProgress`]
    /// with `transfer_id`. → [`Reply::ItemSaved`].
    AddAttachment {
        /// Item id.
        item: String,
        /// Absolute path of the file to attach.
        path: String,
        /// Chosen by the client (unique per connection) to match progress events.
        transfer_id: u64,
    },
    /// Downloads and decrypts an attachment to `path`: created new (never overwrites), mode 0600.
    /// Counts as a reveal (D24). Progress as [`Event::AttachmentProgress`]. → [`Reply::Ok`].
    SaveAttachment {
        /// Item id.
        item: String,
        /// [`AttachmentView::id`].
        attachment: String,
        /// Absolute path of the new file.
        path: String,
        /// Chosen by the client to match progress events.
        transfer_id: u64,
    },
    /// Removes an attachment from an item. → [`Reply::ItemSaved`].
    RemoveAttachment {
        /// Item id.
        item: String,
        /// [`AttachmentView::id`].
        attachment: String,
    },
    /// Sets the per-row choices of a planned import (rotation-agent §1.5: conflict resolution and
    /// "add this row's URLs") before [`Request::ImportApply`]. Entries not listed keep their
    /// choice. → [`Reply::ImportPlan`] (the updated plan).
    ImportResolve {
        /// From [`Reply::ImportPlan`].
        plan_id: u64,
        /// The choices.
        choices: Vec<ImportChoice>,
    },
    /// The account head and every vault head fingerprint of the last verified sync (crypto
    /// OPEN-6, core `Client::head_fingerprints`). → [`Reply::HeadFingerprints`].
    HeadFingerprints,
    // Added by the tray panel (additive; the tray panel's own connection only).
    /// The daemon puts a field of `item` on the clipboard itself (`wl-copy --sensitive`, cleared
    /// after the lock policy's `clipboard_clear_seconds` if it still holds the value): the value
    /// never crosses IPC. Gated like [`Request::CopyField`]. → [`Reply::Copied`].
    CopyToClipboard {
        /// Item id.
        item: String,
        /// What to copy.
        what: CopyWhat,
    },
    /// Clears the clipboard now if it still holds the daemon's last copy. → [`Reply::Ok`].
    ClearClipboard,
    /// Opens Password Vault (or brings the open window to the front), like the tray's menu.
    /// → [`Reply::Ok`].
    OpenApp,
    /// Brings the prompt window (an approval waiting for a touch) to the front. → [`Reply::Ok`].
    ShowPrompt,
    // Added for D62 (additive).
    /// A UI tells the daemon what it now **shows** for an open prompt: the `kind` exactly as it
    /// renders it, after the prompt appeared or after an update in place (the daemon re-sends
    /// [`Event::Prompt`] with the same `prompt_id` when a Secret Service approval grows, D62).
    /// Only the prompt's audience may send it, like [`Request::AnswerPrompt`]. A batched
    /// approval covers what joined it only once a UI confirmed showing it (for at least a second
    /// before the touch); a UI that never sends this keeps the old behaviour (the touch covers
    /// what the prompt first showed), and gets no fingerprint reader (D114: it starts only once the
    /// prompt is on screen, [`confirms_shown`](super::prompt_ui::confirms_shown)). → [`Reply::Ok`] ([`ErrorCode::NotFound`] when the prompt
    /// is gone or not this connection's).
    PromptShown {
        /// The prompt.
        prompt_id: u64,
        /// What the UI shows now.
        kind: PromptKind,
    },
    // Added for D63 (additive).
    /// The apps the Secret Service remembers for the Keyring (D63): approved once, they get the
    /// items they were approved for with no touch while [`Settings::keyring_until_reboot`] is on.
    /// Owner connection only (needs the vault unlocked). → [`Reply::RememberedApps`].
    ListRememberedApps,
    /// Forgets one remembered app: its next access asks for an approval again. Owner connection
    /// only. → [`Reply::Ok`] ([`ErrorCode::NotFound`] for an unknown id).
    ForgetRememberedApp {
        /// [`RememberedAppView::id`].
        id: String,
    },
    // Added for D65 (additive).
    /// One native-messaging protocol v2 message from the browser extension, relayed by
    /// `pvault-nm-host` as it came (UTF-8 JSON, at most 64 KiB; the protocol is documented in
    /// `pvault-nm-host`). The daemon parses it and authenticates the extension end to end (the
    /// host holds no keys); refusals come back as a protocol `error` object inside the reply.
    /// Only a `NativeMessaging` connection may send it; the paired state belongs to that
    /// connection and ends when it closes. → [`Reply::NmMessage`].
    NmMessage {
        /// The extension's JSON message (may hold a password for a save).
        message: SecretField,
    },
    /// The paired browsers (D65). Owner connection only. → [`Reply::PairedBrowsers`].
    ListPairedBrowsers,
    /// Removes a paired browser (D65): its live connections lose their rights at once, get
    /// [`Event::PairingRemoved`] and are closed. Owner connection only. → [`Reply::Ok`]
    /// ([`ErrorCode::NotFound`] for an unknown id).
    RemovePairedBrowser {
        /// [`PairedBrowserView::id`].
        id: String,
    },
    /// The daemon-wide pairing cool-down (D65, TM-R42): after more than 3 pairing attempts a
    /// minute that were abandoned or refused, `pair_begin` is refused for 5 minutes. Owner
    /// connection only. → [`Reply::PairingCooldown`]; [`Event::PairedBrowsersChanged`] when it
    /// starts or ends.
    PairingCooldown,
    // Added for D65 (additive): passkeys from the vault (PLAN §4 "Passkeys (D5b)", TM-R26) for a
    // browser caller. The owner connection may send them; the paired extension gets them through
    // the daemon (`NmMessage`). Every check, the authenticator and the storing rules are
    // `pvault_core`'s; replies are the WASM `VaultSession` JSON (`Reply::Passkey`). User
    // verification is the daemon's: UV = 1 only after the master password was typed in its prompt
    // for this use.
    /// What the confirm window shows before a create (no secret). → [`Reply::Passkey`]:
    /// `{rp_id, rp_name, user_name, user_display_name, uv_required, excluded, target}`.
    PasskeyCreatePreflight {
        /// The calling frame.
        caller: PasskeyCaller,
        /// `PublicKeyCredentialCreationOptions` as JSON (WebAuthn L3 `toJSON` form).
        options_json: String,
    },
    /// The passkeys that may answer a get (no secret). → [`Reply::Passkey`]: `{rp_id, uv_required,
    /// candidates: [{vault_id, item_id, credential_id, user_name, user_display_name, title,
    /// sensitive}]}`.
    PasskeyCandidates {
        /// The calling frame.
        caller: PasskeyCaller,
        /// `PublicKeyCredentialRequestOptions` as JSON.
        options_json: String,
    },
    /// `navigator.credentials.get` with the passkey `credential_id` of `(vault, item)`, one of
    /// [`Request::PasskeyCandidates`]. → [`Reply::Passkey`]: `AuthenticationResponseJSON`.
    PasskeyAssert {
        /// The calling frame.
        caller: PasskeyCaller,
        /// `PublicKeyCredentialRequestOptions` as JSON.
        options_json: String,
        /// Vault id.
        vault: String,
        /// Item id.
        item: String,
        /// The credential id, base64url.
        credential_id: String,
        /// Verify the user for this use (master password in the daemon's prompt) and set UV. Also
        /// asked when the RP requires UV or the login is sensitive (D24).
        verify_user: bool,
    },
    /// `navigator.credentials.create`, first half: checks, verifies the user (as
    /// [`Request::PasskeyAssert`]) and prepares the passkey under `request_id`; nothing is written.
    /// → [`Reply::Ok`].
    PasskeyCreatePrepare {
        /// The calling frame.
        caller: PasskeyCaller,
        /// `PublicKeyCredentialCreationOptions` as JSON.
        options_json: String,
        /// The vault for a new login (the owner's pick), when there is more than one writable vault.
        #[serde(default)]
        vault: Option<String>,
        /// The client's id for this create (one per page request; repeating it changes nothing).
        request_id: String,
        /// As [`Request::PasskeyAssert`]'s.
        verify_user: bool,
    },
    /// Second half: commits what was prepared under `request_id` on this connection. →
    /// [`Reply::Passkey`]: `{credential: RegistrationResponseJSON, vault_id, item_id}` (a repeated
    /// commit answers the same).
    PasskeyCreateCommit {
        /// As prepared.
        request_id: String,
    },
    /// Drops what is kept under `request_id` (the page's request ended). → [`Reply::Ok`].
    PasskeyCreateDiscard {
        /// As prepared.
        request_id: String,
    },
    // Added for Phase 6 (additive): the rotation queue and vault health (`docs/PHASE6-IPC.md`
    // §1). Owner connection only, vault unlocked. `vault` absent = the personal vault. No reply
    // here carries a password.
    /// The queue. → [`Reply::RotationQueue`].
    RotationQueue {
        /// Vault id (absent: the personal vault).
        #[serde(default)]
        vault_id: Option<String>,
        /// The UI's local midnight, ms since the epoch (for "rotated today").
        day_start_ms: u64,
    },
    /// The change-page discovery plan of one item (rotation-agent §2.4). → [`Reply::RotationPlan`].
    RotationDiscoveryPlan {
        /// Vault id (absent: the personal vault).
        #[serde(default)]
        vault_id: Option<String>,
        /// Item id.
        item_id: String,
    },
    /// "Open" (§2.0 step 3): the daemon remembers the item as the open target and tells the paired
    /// extension, which asks for it. → [`Reply::Ok`], or [`ErrorCode::ExtensionNotConnected`].
    RotationOpen {
        /// Vault id (absent: the personal vault).
        #[serde(default)]
        vault_id: Option<String>,
        /// Item id.
        item_id: String,
        /// The plan step to open first (index into [`Reply::RotationPlan`]'s steps).
        #[serde(default)]
        step: Option<u32>,
    },
    /// "Generate": starts the attempt if needed, generates under the item's policy, checks the
    /// candidate against HIBP and saves it on the server (M14). → [`Reply::RotationCandidate`],
    /// only after the server acknowledged it. Never returns the password.
    RotationGenerate {
        /// Vault id (absent: the personal vault).
        #[serde(default)]
        vault_id: Option<String>,
        /// Item id.
        item_id: String,
        /// The revision the UI showed.
        base_revision: u64,
        /// The change form's `https://` origin (absent: the learned change URL's, else the
        /// item's first https URL's).
        #[serde(default)]
        origin: Option<String>,
    },
    /// One queue action. → [`Reply::ItemSaved`] ([`Reply::RotationChangeUrlSaved`] for
    /// [`RotationAction::SetChangeUrl`]); a refused transition is
    /// [`ErrorCode::Rotation`].
    RotationAction {
        /// Vault id (absent: the personal vault).
        #[serde(default)]
        vault_id: Option<String>,
        /// Item id.
        item_id: String,
        /// The revision the UI showed.
        base_revision: u64,
        /// What to do.
        action: RotationAction,
    },
    /// Triage on many items (§2.0 step 2): only skip, account closed, flag, pin, category; at most
    /// 500 items. → [`Reply::RotationBulkResult`].
    RotationBulk {
        /// Vault id (absent: the personal vault).
        #[serde(default)]
        vault_id: Option<String>,
        /// The items.
        items: Vec<RotationTarget>,
        /// What to do.
        action: RotationAction,
    },
    /// The health report. → [`Reply::Health`].
    HealthReport {
        /// Vault id (absent: the personal vault).
        #[serde(default)]
        vault_id: Option<String>,
    },
    /// Starts a full HIBP check now (paced like the automatic one). → [`Reply::Ok`].
    HealthCheckNow {
        /// Vault id (absent: the personal vault).
        #[serde(default)]
        vault_id: Option<String>,
    },
    /// "Add to rotation queue" from a health list (§3.2). → [`Reply::RotationBulkResult`].
    HealthAddToQueue {
        /// Vault id (absent: the personal vault).
        #[serde(default)]
        vault_id: Option<String>,
        /// The items.
        items: Vec<RotationTarget>,
        /// `reused`, `weak`, `breached` or `manual`.
        reason: String,
    },
    /// `vault_settings.rotation.daily_goal` (1–500). → [`Reply::Ok`].
    SetRotationDailyGoal {
        /// Vault id (absent: the personal vault).
        #[serde(default)]
        vault_id: Option<String>,
        /// Items per day.
        goal: u64,
    },
    // Added for Phase 6 Q8 (additive).
    /// A candidate the owner **typed by hand** in the desktop window (rotation-agent §2.5, §10
    /// Q8): starts the attempt if needed, checks it against HIBP in its own padded batch (a hit is
    /// [`ErrorCode::Rotation`] `candidate_breached`, no override; an HIBP failure fails closed),
    /// saves it on the server. No generator floor (the reply's `weak` warns). A D24 sensitive item
    /// asks for the re-auth first, as [`Request::UpdateItem`]. → [`Reply::RotationCandidate`]
    /// (`policy_source: "typed"`), only after the server acknowledged it; never the password.
    RotationSaveTypedCandidate {
        /// Vault id (absent: the personal vault).
        #[serde(default)]
        vault_id: Option<String>,
        /// Item id.
        item_id: String,
        /// The revision the UI showed.
        base_revision: u64,
        /// The typed password.
        password: SecretField,
    },

    // Added for D119 phase 2 (additive).
    /// This PC's own encrypted copy of the vault (docs/spec/rescue.md §7). → [`Reply::RescueCopy`].
    RescueCopyStatus,
    /// Turns the copy on, or changes what opens it, and writes it. Asks for the master password again
    /// from any connection ([`PromptKind::ConfirmMasterPassword`]): who can add a recipient of their
    /// own gets every item's ciphertext. Nothing changes if the first copy fails.
    /// → [`Reply::RescueCopy`].
    RescueCopyOn {
        /// `age` recipients (public keys), besides the YubiKeys'.
        recipients: Vec<String>,
        /// A YubiKey identity file's text (`age-plugin-yubikey --identity`; holds no secret).
        #[serde(default)]
        identity: Option<String>,
    },
    /// Turns it off and deletes the copy. → [`Reply::Ok`].
    RescueCopyOff,
    /// Writes a new copy now. → [`Reply::RescueCopy`].
    RescueCopyNow,

    // Added for design board 18 "Start with Windows" (additive).
    /// Whether the daemon starts at logon (Windows: the HKCU `Run` value of `pvault-winsvc
    /// --install`). Any connection (it reveals nothing). → [`Reply::Autostart`]; `supported:
    /// false` where the daemon can't manage it (Linux: systemd's own unit). An older daemon
    /// answers [`ErrorCode::Unsupported`].
    GetAutostart,
    /// Turns start-at-logon on or off. **Owner connection only** (else
    /// [`ErrorCode::Unauthorized`]). → [`Reply::Autostart`] (the state after the change);
    /// [`ErrorCode::Unsupported`] where it can't be managed (Linux, an older daemon).
    SetAutostart {
        /// Start at logon.
        on: bool,
    },

    // Added for D67 (additive).
    /// D67: "open the vault window", from a `pvault-desktop` that was started by hand (a launcher
    /// entry, a terminal) rather than by the daemon. Any connection; it grants nothing: the daemon
    /// starts its own `pvault-desktop` (from its own fixed path, never one from the request) on a
    /// socket pair it serves as the **owner** connection, or brings the open window to the front
    /// (and switches it to `screen`). Rate-limited (else [`ErrorCode::Busy`]); where the
    /// daemon can't start the window ([`ErrorCode::Unsupported`], an older daemon too) the caller
    /// opens itself as before. → [`Reply::Ok`].
    OpenWindow {
        /// The screen to show (`items`, `settings`, `devices`, `keys`); anything else is ignored.
        #[serde(default)]
        screen: Option<String>,
    },
    // Added for the account theme (additive).
    /// Sets the account's UI theme (data-model §2.9 `vault_settings.theme`) and commits it
    /// (online, D3): the owner connection only, unlocked. An id other than `graphite` / `signal` /
    /// `kreatura` is [`ErrorCode::BadRequest`]. On success every connection gets
    /// [`Event::StateChanged`] with the new [`SessionStatus::theme`] (also when it was already
    /// set). → [`Reply::Ok`].
    SetTheme {
        /// `"graphite"`, `"signal"` or `"kreatura"`.
        theme: String,
    },
    // Added for item icons (data-model §2.4 `icon`, §17; additive).
    /// The pixels of the icons of up to [`MAX_ICON_BATCH`] items, for lists and the item view
    /// header only (never a prompt or any other security surface): a login's stored website icon,
    /// else (Linux) a keyring item's local app icon, else nothing. Metadata like
    /// [`Request::ListItems`]: no approval. The daemon decodes them through `pvault_core::icon`
    /// and keeps the pixels in RAM only (dropped on lock). Items that have no icon, are unknown or
    /// aren't in the named vault are left out of the answer. More than [`MAX_ICON_BATCH`] items:
    /// [`ErrorCode::BadRequest`]. → [`Reply::ItemIcons`].
    ItemIcons {
        /// The items, in any order.
        items: Vec<ItemRef>,
    },
    /// Removes a login's stored website icon (the desktop editor's "Remove icon"; an ordinary item
    /// edit, committed at once like [`Request::UpdateItem`]). → [`Reply::Ok`] (also when the item
    /// had none); [`ErrorCode::BadRequest`] for a read-only vault or an item that isn't a login.
    RemoveItemIcon {
        /// Item id.
        item: String,
    },
    /// Removes one "teach this field" correction of a login (form-fill §10.5; the desktop item
    /// view's Remove; an ordinary item edit). → [`Reply::Ok`] (also when the item had none with that
    /// id); [`ErrorCode::BadRequest`] for a read-only vault.
    RemoveFieldCorrection {
        /// Item id.
        item: String,
        /// [`FieldCorrectionView::id`].
        correction: String,
    },

    // Added for audit run 1, C3 (additive; orchestrator 2026-11-23).
    /// Whether another app (a connection that isn't the owner) or the paired browser extension
    /// renamed the item, and its title before that (approval prompts name it so). →
    /// [`Reply::RenameNotice`]. Kept across locks until the owner edits the title or acknowledges.
    RenameNotice {
        /// Item id.
        item: String,
    },
    /// The owner keeps the item's current title: forgets its [`Request::RenameNotice`]. Owner
    /// connection only. → [`Reply::Ok`].
    AcknowledgeRename {
        /// Item id.
        item: String,
    },

    // Added for Paste (D72, paste.md §8.1; additive). Every paste request needs the unlocked vault
    // ([`ErrorCode::Locked`]); a daemon without the paste service (Windows for now) answers
    // [`ErrorCode::Unsupported`]. While the service isn't [`PasteServiceState::Ready`] they answer
    // [`ErrorCode::Unsupported`] with the state in the message (`NeedsReset`: only
    // [`Request::PasteReset`] and the list work).
    /// The live pastes, pinned first, then newest first (summaries only, no content beyond a short
    /// preview of a text that isn't Secret). → [`Reply::Pastes`].
    PasteList,
    /// The whole text of one opened paste (the window's view, `pvault paste show`). A Secret paste
    /// only with `reveal: true` (else [`ErrorCode::BadRequest`]), and from a connection other than
    /// the owner after the TM-R40 touch, like a password. A one-time paste must be taken first.
    /// → [`Reply::PasteText`].
    PasteGet {
        /// [`PasteSummary::id`].
        paste_id: String,
        /// Allow a Secret paste.
        #[serde(default)]
        reveal: bool,
    },
    /// Sends a new paste (text, a file the daemon reads, or the clipboard). → [`Reply::PasteSent`].
    PasteSend {
        /// The paste.
        draft: PasteDraftView,
    },
    /// The daemon puts the paste on the clipboard itself (`wl-copy --sensitive`; a Secret one is
    /// cleared after the lock policy's `clipboard_clear_seconds` if still there): the value never
    /// crosses IPC. Text and images only. A one-time paste is taken by the copy. From the tray
    /// panel: its touch gate, like item copies; from another connection that isn't the owner, a
    /// Secret paste needs the touch. → [`Reply::Copied`] (`clear_after_seconds` 0: not cleared).
    PasteCopy {
        /// [`PasteSummary::id`].
        paste_id: String,
    },
    /// Takes a one-time paste: the server deletes it; its content stays in this device's RAM (and
    /// list) until lock or delete. → [`Reply::Paste`].
    PasteTake {
        /// [`PasteSummary::id`].
        paste_id: String,
    },
    /// Downloads and decrypts a file paste and writes it to `path` (the window's save dialog
    /// chose it): created new (never overwrites), mode 0600. A Secret file from a connection other
    /// than the owner needs the touch. → [`Reply::Ok`].
    PasteSaveFile {
        /// [`PasteSummary::id`].
        paste_id: String,
        /// Absolute path of the new file.
        path: String,
    },
    /// Pins or unpins. → [`Reply::Paste`].
    PastePin {
        /// [`PasteSummary::id`].
        paste_id: String,
        /// Pinned.
        pinned: bool,
    },
    /// Changes the lifetime, from now ("Expire in 1 h", "Keep forever"). → [`Reply::Paste`].
    PasteSetExpiry {
        /// [`PasteSummary::id`].
        paste_id: String,
        /// The new lifetime.
        lifetime: PasteLifetime,
    },
    /// Deletes a paste everywhere (a taken one-time paste only here). → [`Reply::Ok`].
    PasteDelete {
        /// [`PasteSummary::id`].
        paste_id: String,
    },
    /// "Save to vault": a new `secure_note` with the paste's title and text; a Secret paste keeps
    /// the `sensitive` flag (D24). Text pastes only. → [`Reply::ItemSaved`].
    PasteSaveToVault {
        /// [`PasteSummary::id`].
        paste_id: String,
        /// The vault ([`VaultSummary::id`]); `None` = the personal vault.
        #[serde(default)]
        vault: Option<String>,
    },
    /// This device's paste settings. → [`Reply::PasteSettings`].
    GetPasteSettings,
    /// Changes paste settings. Turning clipboard sync or auto-copy **on** needs the owner
    /// connection, or the master password again from any other ([`PromptKind::ConfirmMasterPassword`]);
    /// everything else (turning things off included) any connection. → [`Reply::PasteSettings`].
    SetPasteSettings {
        /// What changes.
        change: PasteSettingsChange,
    },
    /// Pauses clipboard sync for `seconds` (at most a day); 0 resumes it. Any connection.
    /// → [`Reply::PasteSettings`].
    PasteSyncPause {
        /// How long.
        seconds: u64,
    },
    /// Resets the account's paste root (crypto §23.2): every paste on the server is deleted and a
    /// new root is made. The way out of [`PasteServiceState::NeedsReset`] and
    /// [`PasteServiceState::RollbackDetected`]. **Owner connection only.** → [`Reply::Pastes`].
    PasteReset,
    /// D72 (paste.md §8.4, §10): a preview of an image paste, decoded **by the daemon** from the
    /// verified file in RAM (PNG, JPEG, GIF first frame, WebP, sniffed from the bytes; at most
    /// 8192 × 8192 px), scaled down to at most [`PASTE_PREVIEW_PX`] each way. A Secret image only
    /// with `reveal: true`, and from a connection other than the owner after the TM-R40 touch,
    /// like [`Request::PasteGet`]. Not for the tray panel. → [`Reply::PastePreview`].
    PastePreview {
        /// [`PasteSummary::id`].
        paste_id: String,
        /// Allow a Secret image.
        #[serde(default)]
        reveal: bool,
    },
    /// D72 (paste.md §8.3, P12): the picker's "Type the latest paste": the **daemon** types a text
    /// paste into the target recorded by [`Request::FillBegin`], through the hotkey-fill path (the
    /// value never crosses IPC). A Secret paste needs the same approval as typing a password
    /// (the fill policy's touch); a one-time paste is taken by it. → [`Reply::Ok`], or
    /// [`ErrorCode::FillTargetChanged`].
    PasteType {
        /// From [`Reply::FillTarget`].
        fill_id: u64,
        /// [`PasteSummary::id`] (the picker decides which one is "the latest").
        paste_id: String,
    },
    // Added for vault key rotation (crypto §9, api.md §4.15; additive).
    /// Rotates the key of every vault this account can write (`rotate-keys` kind 0x00), light or
    /// full; user keys and the kit stay. **Owner connection only**, after a master-password unlock;
    /// the master password is asked again, then the `rotate_keys` step-up (key touch). Progress as
    /// [`Event::KeyRotationProgress`]. → [`Reply::KeysRotated`].
    RotateVaultKeys {
        /// Light, full or full with attachments ([`RotationVaultKeys::Keep`] is refused).
        vault_keys: RotationVaultKeys,
    },
    /// A user-key rotation (crypto §9): a new kit (`recovery_gen + 1`, `user_key_epoch + 1`),
    /// shown, not yet committed; confirm it with [`Request::ConfirmKeyRotation`]. **Owner connection
    /// only.** → [`Reply::RecoveryKit`].
    PrepareKeyRotation,
    /// The self-test of the kit from [`Request::PrepareKeyRotation`], the master password again,
    /// the `rotate_keys` step-up, then one `rotate-keys` commit (kind 0x01) that also rotates the
    /// vault keys as `vault_keys` says (the full compromise response combines it with
    /// [`RotationVaultKeys::FullWithAttachments`]). **Owner connection only.** Progress as
    /// [`Event::KeyRotationProgress`]. → [`Reply::KeysRotated`].
    ConfirmKeyRotation {
        /// What the user typed.
        check: SecretField,
        /// What happens to the vault keys in the same commit.
        vault_keys: RotationVaultKeys,
    },
    /// "Retry these" (crypto §24 G11, OC-15; additive): re-encrypts the attachments of items a full
    /// rotation skipped ([`Reply::KeysRotated::skipped_items`]) and writes each item as an ordinary
    /// edit (no step-up: the rotation is done). **Owner connection only.** Progress as
    /// [`Event::KeyRotationProgress`]. → [`Reply::AttachmentsRetried`].
    RetryRotationAttachments {
        /// The items.
        items: Vec<RotationItem>,
    },
    // Added for the install policy and keyless mode (IP-4; install-policy.md, crypto §26,
    // api.md §19; additive).
    /// The account's mode, banners and this device's approval key in one call.
    /// → [`Reply::AccountSecurity`].
    AccountSecurity,
    /// Sign-ins waiting for an approval (api.md §19.3 row 62). → [`Reply::Approvals`].
    ListApprovals,
    /// Approves a new device or web sign-in with the code shown **on that device** (crypto §26.4):
    /// the daemon checks it is typed, then asks for the device's PIN (the TPM approval key) or, on
    /// a device without one (or after the TPM locked out), the master password, in its own prompt
    /// overlay only (never the requesting connection), which names the network address and what
    /// the new device reports about itself. A click never approves.
    /// **Owner connection only.** → [`Reply::Ok`].
    ApproveSignIn {
        /// Approval id.
        approval_id: String,
        /// The code as typed (spaces, dashes and case don't matter).
        code: SecretField,
    },
    /// Denies a waiting sign-in (op `0x0E`; a click may always deny, D46). **Owner connection
    /// only** (IP-9 review M1). → [`Reply::Ok`].
    DenySignIn {
        /// Approval id.
        approval_id: String,
    },
    /// Delayed actions (api.md §19.2 row 60). → [`Reply::Actions`].
    ListActions {
        /// Only those not yet ended.
        #[serde(default)]
        open_only: bool,
    },
    /// Cancels a delayed action (row 61, crypto §26.3.2): the device's PIN (or, without an approval
    /// key or after the TPM locked out, the master password) in the daemon's prompt overlay only,
    /// which names the change. **Owner connection only.** → [`Reply::Ok`].
    CancelAction {
        /// Action id.
        action_id: String,
    },
    /// The signed account policy for the editor (install-policy §5). → [`Reply::AccountPolicy`].
    GetAccountPolicy,
    /// Writes the signed account policy (Settings → Security → Account policy). Every field may only
    /// be stricter than the compiled anchors; a field looser than the current record is refused
    /// while loosening isn't available ([`AccountPolicyView::loosening_available`]). **Owner
    /// connection only**, master password asked again. → [`Reply::AccountPolicy`].
    SetAccountPolicy {
        /// The new fields.
        fields: AccountPolicyFields,
    },
    /// Makes this device's TPM approval key (crypto §26.5) with the device's PIN `new`, or changes
    /// the device's PIN (`current` = the old one): on Linux one PIN serves quick unlock and the
    /// approval key, and a change moves both or neither (crypto §26.5.1, D90). Registering a new key
    /// with the server is row 66 (keyed: step-up `approval_key`; keyless: the delayed
    /// `approval_key` action); in a keyless setup it also turns quick unlock on.
    /// **Owner connection only.** → [`Reply::AccountSecurity`] or [`Reply::ActionStarted`].
    SetApprovalPin {
        /// The current PIN, to change it; `None` to make a new key.
        #[serde(default)]
        current: Option<SecretField>,
        /// A device from before D90 with two PINs ([`AccountSecurityView::pins_separate`]): the
        /// old quick-unlock PIN when it differs from `current` (`None` or empty = the same).
        #[serde(default)]
        current_quick: Option<SecretField>,
        /// The new PIN (the platform's length rules, install-policy option 17).
        new: SecretField,
    },
    /// Downgrade to keyless mode (crypto §26.6): only when this build and the server allow it and
    /// the account has exactly one key left; this device attests itself and registers its approval
    /// key first if needed, then the last key is removed with a step-up made by that key.
    /// **Owner connection only**, master password asked again. → [`Reply::AccountSecurity`].
    MakeAccountKeyless {
        /// The last key's id.
        key_id: String,
    },
    /// Finishes a claim kind this device started once it is `ready` (crypto §26.3: `mp_change`,
    /// `kit_regen`, `rotate_keys`): the operation's own request follows, which the daemon then sends
    /// with the action id. **Owner connection only** (IP-9 review M1). → [`Reply::Ok`].
    ClaimAction {
        /// Action id.
        action_id: String,
    },
    /// The one-time backfill of the signed key list (D88): for each security key the server lists
    /// and the signed record doesn't hold, one assertion (a touch) proves the key holds the public
    /// key the server names; then the record is written. **Owner connection only.**
    /// → [`Reply::AccountSecurity`].
    ConfirmSecurityKeys,
    /// Keyless sign-up (crypto §26.8): as [`Request::SignupStart`], but the account gets **no**
    /// security keys. Only when this build and the server allow it, with a TPM device key; the
    /// device's TPM approval key is made with `approval_pin` and registered at
    /// [`Request::SignupFinish`] with the platform attestation (§26.11). Then
    /// [`Request::SignupRecoveryKit`] → … as usual (no `SignupAddSecurityKey`).
    /// → [`Reply::Signup`].
    SignupStartKeyless {
        /// The one-time setup token (D41).
        setup_token: SecretField,
        /// Username.
        username: String,
        /// The new master password.
        master_password: SecretField,
        /// The approval PIN (the platform's length rules, install-policy option 17).
        approval_pin: SecretField,
        /// This device's name (D100 Q4; empty = the host name, as before).
        #[serde(default)]
        device_name: String,
    },
    /// A keyless enrolment ([`EnrolProgress::approval`] set) needs this device's approval key, made
    /// with this PIN before the approval finishes (crypto §26.5). Send once, then
    /// [`Request::EnrolFinish`]. → [`Reply::Enrol`].
    EnrolSetApprovalPin {
        /// The device's PIN (also quick unlock's, crypto §26.5.1).
        approval_pin: SecretField,
    },
    /// As [`Request::RecoveryConfirmKit`], but `recover/finish` with `keyless: true` (crypto §26.8):
    /// the account stays active and keyless instead of `needs_security_keys`. Only when this build
    /// and the server allow it, with a TPM device key; the approval key is made with
    /// `approval_pin` and registered with the attestation. → [`Reply::Status`].
    RecoveryConfirmKitKeyless {
        /// What the user typed back.
        check: SecretField,
        /// The device's PIN (also quick unlock's, crypto §26.5.1).
        approval_pin: SecretField,
    },
    /// This TPM's endorsement key as the server's EK allowlist names it (crypto §26.11
    /// GAP-ATT-3 (a), D84; D100 F3), for `pvault device ek-fingerprint`: the admin compares it
    /// before allowlisting a TPM without an EK certificate. Public data: any connection, locked or
    /// not. → [`Reply::EkFingerprint`].
    EkFingerprint,
    /// Row 69 "confirm this PIN" (D101, crypto §26.7): an existing device whose stored approval
    /// key isn't pinned yet ([`AccountSecurityView::approval_key_unconfirmed`]) attests its keys
    /// (row 69) with its PIN, asked in the daemon's overlay; the stored key is pinned when the
    /// server's reply names it by its hash (D99), so the PIN then confirms approvals locally
    /// instead of the master password. **Owner connection only.** → [`Reply::AccountSecurity`].
    ConfirmApprovalPin,

    // Phase AP (api.md §22, D111; additive). Owner connection only (`OtpList` also the trusted
    // tray panel, TM-R54 / audit C9: it carries no HOTP code), vault unlocked. Codes, never seeds
    // (AP-D1, TM-R61).
    /// The all-codes list (audit C7): every login with an `otp` in every vault, not archived, not
    /// trashed, sorted by title. TOTP codes now; HOTP rows and sensitive (D24) logins without a
    /// code. → [`Reply::OtpList`].
    OtpList,
    /// The HOTP step (audit C6): increments the login's `counter` in an item write and returns the
    /// code for the committed counter only (never one for a counter that wasn't written). A
    /// sensitive login asks for the re-auth first. → [`Reply::Otp`] (`period_seconds` and
    /// `remaining_seconds` 0).
    OtpHotpNext {
        /// Item id.
        item: String,
    },
    /// Adds or replaces a login's `otp` from an `otpauth://` URI (typed, or decoded from a QR by the
    /// desktop app: TM-R63, audit C1; the UI confirms a replace). Without `item`, a new login in
    /// `vault` titled by the URI's issuer, else its label. → [`Reply::ItemSaved`].
    OtpAdd {
        /// The login (absent: a new login).
        #[serde(default)]
        item: Option<String>,
        /// The vault of a new login (needed without `item`, ignored with it).
        #[serde(default)]
        vault: Option<String>,
        /// The `otpauth://` URI (holds the seed).
        uri: SecretField,
    },
    /// Plans an `otpauth-migration://` import (data-model §21.4) of the scanned payloads into
    /// `vault` (the desktop decoded the QRs, TM-R63). Nothing is written. → [`Reply::MigrationPlan`].
    MigrationPreview {
        /// Target vault id.
        vault: String,
        /// The `otpauth-migration://offline?data=…` URIs (hold seeds).
        payloads: Vec<SecretField>,
    },
    /// Writes a plan from [`Request::MigrationPreview`] with the conflict rows' choices (default:
    /// skip). Never overwrites an existing `otp`. → [`Reply::ImportApplied`] (conflict copies
    /// counted in `created`). When a later commit chunk fails, an error instead (the cause's code;
    /// message `migration_partial: created=… updated=… conflict_copies=… skipped=…; …`): what it
    /// lists was written, the rest wasn't.
    MigrationApply {
        /// From [`Reply::MigrationPlan`].
        plan_id: u64,
        /// The conflict rows' choices.
        #[serde(default)]
        choices: Vec<MigrationRowChoice>,
    },
    /// A login's passkeys, metadata only (no key material). → [`Reply::Passkeys`].
    PasskeyList {
        /// Item id.
        item: String,
    },
    /// Sets a passkey's own name (`label`, data-model §21.1; empty removes it); never the relying
    /// party's user name. A sensitive login asks for the re-auth. → [`Reply::ItemSaved`].
    PasskeyRename {
        /// Item id.
        item: String,
        /// [`PasskeyView::credential_id_b64`].
        credential_id: String,
        /// The new label (≤ 128 characters).
        label: String,
    },
    /// Deletes a passkey (data-model §21.3; not undoable). The UI has asked for confirmation naming
    /// the site and user; the daemon then asks for the D66 user verification (the master password
    /// for a sensitive login) before the write. → [`Reply::ItemSaved`].
    PasskeyDelete {
        /// Item id.
        item: String,
        /// [`PasskeyView::credential_id_b64`].
        credential_id: String,
    },
}

/// What a rotation does to the vault keys (crypto §9).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RotationVaultKeys {
    /// Vault keys stay (a user-key rotation alone).
    #[default]
    Keep,
    /// A new vault key; item keys re-wrapped (hygiene).
    Light,
    /// New vault and item keys; attachments stay.
    Full,
    /// New vault, item and attachment keys (the compromise response; slow).
    FullWithAttachments,
}

/// Largest [`Request::ItemIcons`] batch: 40, so that a reply of [`MAX_ICON_PX`]² icons
/// (40 × 64 KiB ≈ 2.5 MiB) stays well inside the 4 MiB IPC frame. (100 while icons were 32×32.)
pub const MAX_ICON_BATCH: usize = 40;

/// An item, by vault and id.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ItemRef {
    /// Vault id.
    pub vault: String,
    /// Item id.
    pub id: String,
}

/// An item's icon as [`Reply::ItemIcons`] carries it. Reading one checks the shape: `width` and
/// `height` are 1 to [`MAX_ICON_PX`] and `rgba` is exactly `width × height × 4` bytes, else the
/// reply doesn't decode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ItemIconWire")]
pub struct ItemIconView {
    /// Vault id.
    pub vault: String,
    /// Item id.
    pub id: String,
    /// The icon's key: [`ItemSummary::icon`] for a stored website icon, `app:…` for a local app
    /// icon. A client cache keeps the pixels under (id, key).
    pub key: String,
    /// Width of [`rgba`](Self::rgba) in pixels: a stored website icon at its stored size (64, or 32
    /// for a legacy one), a Linux app icon at up to [`MAX_ICON_PX`] (its source size, downscaled
    /// past that). Clients scale it to the tile's size in physical pixels
    /// (`pvault_core::icon::resample`).
    pub width: u32,
    /// Height in pixels (the icons are square today; don't rely on it).
    pub height: u32,
    /// The pixels: `width`×`height` 8-bit RGBA, rows top to bottom, straight alpha.
    pub rgba: IconRgba,
}

impl ItemIconView {
    /// An icon, if `width`/`height` are 1 to [`MAX_ICON_PX`] and `rgba` is exactly
    /// `width × height × 4` bytes.
    pub fn new(
        vault: String,
        id: String,
        key: String,
        width: u32,
        height: u32,
        rgba: Vec<u8>,
    ) -> Option<Self> {
        let rgba = IconRgba::new(rgba)?;
        ItemIconWire {
            vault,
            id,
            key,
            width,
            height,
            rgba,
        }
        .try_into()
        .ok()
    }
}

#[derive(Deserialize)]
struct ItemIconWire {
    vault: String,
    id: String,
    key: String,
    width: u32,
    height: u32,
    rgba: IconRgba,
}

impl TryFrom<ItemIconWire> for ItemIconView {
    type Error = &'static str;

    fn try_from(w: ItemIconWire) -> Result<Self, Self::Error> {
        let dims = 1..=MAX_ICON_PX;
        if !dims.contains(&w.width)
            || !dims.contains(&w.height)
            || w.rgba.0.len() != (w.width as usize) * (w.height as usize) * 4
        {
            return Err("icon pixels don't match their size");
        }
        Ok(Self {
            vault: w.vault,
            id: w.id,
            key: w.key,
            width: w.width,
            height: w.height,
            rgba: w.rgba,
        })
    }
}

/// Largest width or height of an [`ItemIconView`]: 128 (a Linux app icon read at 256 px is
/// downscaled to this; a stored website icon is 64).
pub const MAX_ICON_PX: u32 = 128;
/// Largest [`IconRgba`]: [`MAX_ICON_PX`]² × 4 bytes (64 KiB).
pub const MAX_ICON_RGBA: usize = (MAX_ICON_PX * MAX_ICON_PX * 4) as usize;

/// Icon pixels, sent as one CBOR byte string. Anything empty, over [`MAX_ICON_RGBA`] or not a
/// whole number of pixels is refused when read; [`ItemIconView`] checks it against its size.
#[derive(Clone, PartialEq, Eq)]
pub struct IconRgba(Vec<u8>);

impl IconRgba {
    /// The pixels, if `rgba` is 4 to [`MAX_ICON_RGBA`] bytes, a multiple of 4.
    pub fn new(rgba: Vec<u8>) -> Option<Self> {
        (!rgba.is_empty() && rgba.len() <= MAX_ICON_RGBA && rgba.len().is_multiple_of(4))
            .then_some(Self(rgba))
    }

    /// The bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The bytes, owned.
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

impl std::fmt::Debug for IconRgba {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "IconRgba({} B)", self.0.len())
    }
}

impl Serialize for IconRgba {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for IconRgba {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = IconRgba;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(
                    f,
                    "a byte string of 4 to {MAX_ICON_RGBA} bytes (whole RGBA pixels)"
                )
            }
            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<IconRgba, E> {
                if v.len() > MAX_ICON_RGBA {
                    return Err(E::invalid_length(v.len(), &self));
                }
                IconRgba::new(v.to_vec()).ok_or_else(|| E::invalid_length(v.len(), &self))
            }
            fn visit_byte_buf<E: serde::de::Error>(self, v: Vec<u8>) -> Result<IconRgba, E> {
                let n = v.len();
                IconRgba::new(v).ok_or_else(|| E::invalid_length(n, &self))
            }
        }
        d.deserialize_bytes(V)
    }
}

#[cfg(test)]
mod icon_wire_tests {
    use super::*;
    use crate::ipc::{MAX_FRAME_BYTES, decode, encode};

    fn view(w: u32, h: u32) -> ItemIconView {
        ItemIconView::new(
            "v".repeat(22),
            "i".repeat(22),
            "k".repeat(64),
            w,
            h,
            vec![7; (w * h * 4) as usize],
        )
        .unwrap()
    }

    fn frame(icons: Vec<ItemIconView>) -> ResponseFrame {
        ResponseFrame {
            id: 1,
            result: Ok(Reply::ItemIcons(icons)),
        }
    }

    fn round_trip(f: &ResponseFrame) -> Result<ResponseFrame, crate::ipc::FrameError> {
        let bytes = encode(f)?;
        decode(&bytes[4..])
    }

    #[test]
    fn icons_carry_their_size() {
        for (w, h) in [(64, 64), (32, 32), (128, 128), (1, 1), (48, 20)] {
            let back = round_trip(&frame(vec![view(w, h)])).unwrap();
            let Ok(Reply::ItemIcons(v)) = back.result else {
                panic!("reply")
            };
            assert_eq!((v[0].width, v[0].height), (w, h));
            assert_eq!(v[0].rgba.as_bytes().len(), (w * h * 4) as usize);
        }
    }

    #[test]
    fn sizes_are_bounded_and_checked() {
        let mk = |w, h, n| {
            ItemIconView::new(
                String::new(),
                String::new(),
                String::new(),
                w,
                h,
                vec![0; n],
            )
        };
        assert!(mk(129, 129, 129 * 129 * 4).is_none());
        assert!(mk(0, 0, 0).is_none());
        assert!(mk(64, 64, 64 * 64 * 4 - 4).is_none());
        assert!(mk(64, 32, 64 * 64 * 4).is_none());
        assert!(mk(128, 128, MAX_ICON_RGBA).is_some());
        assert!(IconRgba::new(vec![0; MAX_ICON_RGBA + 4]).is_none());
        assert!(IconRgba::new(vec![0; 6]).is_none());
        // A peer that sends pixels that don't match the stated size: the reply doesn't decode.
        let mut bad = view(64, 64);
        bad.width = 32;
        assert!(round_trip(&frame(vec![bad])).is_err());
        let mut big = view(128, 128);
        big.width = 129;
        big.height = 127;
        assert!(round_trip(&frame(vec![big])).is_err());
        let mut odd = view(2, 2);
        odd.rgba = IconRgba(vec![1; 15]);
        assert!(round_trip(&frame(vec![odd])).is_err());
    }

    /// A full batch of the largest icons fits one IPC frame.
    #[test]
    fn a_full_batch_fits_a_frame() {
        let f = frame(
            (0..MAX_ICON_BATCH)
                .map(|_| view(MAX_ICON_PX, MAX_ICON_PX))
                .collect(),
        );
        let bytes = encode(&f).unwrap();
        assert!(bytes.len() < MAX_FRAME_BYTES * 3 / 4, "{}", bytes.len());
        assert!(round_trip(&f).is_ok());
    }
}

/// Whether the PC keeps its own copy (D119 phase 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum RescueCopyState {
    /// Off.
    #[default]
    Off,
    /// On.
    On,
    /// It was on, but the settings don't verify under this unlock's keys (the master password was
    /// changed on another device, or the file was changed): the copy isn't updated until it is turned
    /// on again.
    NeedsTurningOn,
    /// Not available on this system.
    Unsupported,
    /// A state from a newer daemon.
    #[serde(other)]
    Unknown,
}

/// The PC's own encrypted copy ([`Request::RescueCopyStatus`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RescueCopyView {
    /// Whether it is kept.
    pub state: RescueCopyState,
    /// The copy's path.
    pub path: String,
    /// Its `age` recipients.
    pub recipients: Vec<String>,
    /// When the last copy was made (ms).
    #[serde(default)]
    pub made_ms: Option<u64>,
    /// The vault changed since then; a new copy is written shortly.
    #[serde(default)]
    pub outdated: bool,
    /// Why the last try failed, if it did.
    #[serde(default)]
    pub error: Option<String>,
}

/// The frame calling WebAuthn, as the browser reported it (never page data).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyCaller {
    /// The calling frame's URL.
    pub frame_url: String,
    /// The tab's top page URL; `None` when the caller is the top page.
    #[serde(default)]
    pub top_url: Option<String>,
    /// The origins of the frame's ancestors, nearest first (Chromium `location.ancestorOrigins`).
    #[serde(default)]
    pub ancestor_origins: Vec<String>,
}

impl Request {
    /// Short name for logs (never the payload).
    pub fn name(&self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::ReportActivity => "report_activity",
            Self::Lock => "lock",
            Self::UnlockWithPassword { .. } => "unlock_with_password",
            Self::UnlockWithPasswordAndPin { .. } => "unlock_with_password_and_pin",
            Self::SetQuickUnlockPin { .. } => "set_quick_unlock_pin",
            Self::QuickUnlock { .. } => "quick_unlock",
            Self::AnswerPrompt { .. } => "answer_prompt",
            Self::SignupStart { .. } => "signup_start",
            Self::SignupAddSecurityKey { .. } => "signup_add_security_key",
            Self::SignupRecoveryKit => "signup_recovery_kit",
            Self::SignupConfirmRecoveryKit { .. } => "signup_confirm_recovery_kit",
            Self::SignupFinish => "signup_finish",
            Self::SignupCancel => "signup_cancel",
            Self::EnrolStart { .. } => "enrol_start",
            Self::EnrolFinish => "enrol_finish",
            Self::EnrolCancel => "enrol_cancel",
            Self::ListVaults => "list_vaults",
            Self::ListItems { .. } => "list_items",
            Self::GetItem { .. } => "get_item",
            Self::RevealField { .. } => "reveal_field",
            Self::CopyField { .. } => "copy_field",
            Self::CreateItem { .. } => "create_item",
            Self::UpdateItem { .. } => "update_item",
            Self::TrashItem { .. } => "trash_item",
            Self::RestoreItem { .. } => "restore_item",
            Self::UnarchiveItem { .. } => "unarchive_item",
            Self::Sync => "sync",
            Self::Generate { .. } => "generate",
            Self::ImportPlan { .. } => "import_plan",
            Self::ImportApply { .. } => "import_apply",
            Self::ListDevices => "list_devices",
            Self::RevokeDevice { .. } => "revoke_device",
            Self::UpgradeDeviceKey => "upgrade_device_key",
            Self::ListSecurityKeys => "list_security_keys",
            Self::AddSecurityKey { .. } => "add_security_key",
            Self::RemoveSecurityKey { .. } => "remove_security_key",
            Self::RegenerateRecoveryKit => "regenerate_recovery_kit",
            Self::ChangeMasterPassword { .. } => "change_master_password",
            Self::RestoreAcknowledge => "restore_acknowledge",
            Self::ForkFingerprint => "fork_fingerprint",
            Self::GetSettings => "get_settings",
            Self::SetSettings { .. } => "set_settings",
            Self::EnableQuickUnlock { .. } => "enable_quick_unlock",
            Self::DisableQuickUnlock => "disable_quick_unlock",
            Self::ConfirmRegeneratedKit { .. } => "confirm_regenerated_kit",
            Self::CancelAccountRecovery => "cancel_account_recovery",
            Self::Otp { .. } => "otp",
            Self::KeyringImport { .. } => "keyring_import",
            Self::KeyringClaim { .. } => "keyring_claim",
            Self::KeyringMove { .. } => "keyring_move",
            Self::RenameDevice { .. } => "rename_device",
            Self::SignOutThisDevice => "sign_out_this_device",
            Self::RenameSecurityKey { .. } => "rename_security_key",
            Self::RecoveryStatus => "recovery_status",
            Self::RecoveryBegin { .. } => "recovery_begin",
            Self::RecoveryClaim { .. } => "recovery_claim",
            Self::RecoverySetPassword { .. } => "recovery_set_password",
            Self::RecoveryConfirmKit { .. } => "recovery_confirm_kit",
            Self::RecoveryAbandon => "recovery_abandon",
            Self::RestoreInfo => "restore_info",
            Self::FillBegin => "fill_begin",
            Self::FillCommit { .. } => "fill_commit",
            Self::FillCancel { .. } => "fill_cancel",
            Self::DeleteItem { .. } => "delete_item",
            Self::PasswordHistory { .. } => "password_history",
            Self::RevealHistoryPassword { .. } => "reveal_history_password",
            Self::AddAttachment { .. } => "add_attachment",
            Self::SaveAttachment { .. } => "save_attachment",
            Self::RemoveAttachment { .. } => "remove_attachment",
            Self::ImportResolve { .. } => "import_resolve",
            Self::HeadFingerprints => "head_fingerprints",
            Self::CopyToClipboard { .. } => "copy_to_clipboard",
            Self::ClearClipboard => "clear_clipboard",
            Self::OpenApp => "open_app",
            Self::ShowPrompt => "show_prompt",
            Self::PromptShown { .. } => "prompt_shown",
            Self::ListRememberedApps => "list_remembered_apps",
            Self::ForgetRememberedApp { .. } => "forget_remembered_app",
            Self::NmMessage { .. } => "nm_message",
            Self::ListPairedBrowsers => "list_paired_browsers",
            Self::RemovePairedBrowser { .. } => "remove_paired_browser",
            Self::PairingCooldown => "pairing_cooldown",
            Self::PasskeyCreatePreflight { .. } => "passkey_create_preflight",
            Self::PasskeyCandidates { .. } => "passkey_candidates",
            Self::PasskeyAssert { .. } => "passkey_assert",
            Self::PasskeyCreatePrepare { .. } => "passkey_create_prepare",
            Self::PasskeyCreateCommit { .. } => "passkey_create_commit",
            Self::PasskeyCreateDiscard { .. } => "passkey_create_discard",
            Self::RotationQueue { .. } => "rotation_queue",
            Self::RotationDiscoveryPlan { .. } => "rotation_discovery_plan",
            Self::RotationOpen { .. } => "rotation_open",
            Self::RotationGenerate { .. } => "rotation_generate",
            Self::RotationAction { .. } => "rotation_action",
            Self::RotationBulk { .. } => "rotation_bulk",
            Self::HealthReport { .. } => "health_report",
            Self::HealthCheckNow { .. } => "health_check_now",
            Self::HealthAddToQueue { .. } => "health_add_to_queue",
            Self::SetRotationDailyGoal { .. } => "set_rotation_daily_goal",
            Self::RotationSaveTypedCandidate { .. } => "rotation_save_typed_candidate",
            Self::RescueCopyStatus => "rescue_copy_status",
            Self::RescueCopyOn { .. } => "rescue_copy_on",
            Self::RescueCopyOff => "rescue_copy_off",
            Self::RescueCopyNow => "rescue_copy_now",
            Self::GetAutostart => "get_autostart",
            Self::SetAutostart { .. } => "set_autostart",
            Self::OpenWindow { .. } => "open_window",
            Self::SetTheme { .. } => "set_theme",
            Self::ItemIcons { .. } => "item_icons",
            Self::RemoveItemIcon { .. } => "remove_item_icon",
            Self::RemoveFieldCorrection { .. } => "remove_field_correction",
            Self::RenameNotice { .. } => "rename_notice",
            Self::AcknowledgeRename { .. } => "acknowledge_rename",
            Self::PasteList => "paste_list",
            Self::PasteGet { .. } => "paste_get",
            Self::PasteSend { .. } => "paste_send",
            Self::PasteCopy { .. } => "paste_copy",
            Self::PasteTake { .. } => "paste_take",
            Self::PasteSaveFile { .. } => "paste_save_file",
            Self::PastePin { .. } => "paste_pin",
            Self::PasteSetExpiry { .. } => "paste_set_expiry",
            Self::PasteDelete { .. } => "paste_delete",
            Self::PasteSaveToVault { .. } => "paste_save_to_vault",
            Self::GetPasteSettings => "get_paste_settings",
            Self::SetPasteSettings { .. } => "set_paste_settings",
            Self::PasteSyncPause { .. } => "paste_sync_pause",
            Self::PasteReset => "paste_reset",
            Self::PastePreview { .. } => "paste_preview",
            Self::PasteType { .. } => "paste_type",
            Self::RotateVaultKeys { .. } => "rotate_vault_keys",
            Self::PrepareKeyRotation => "prepare_key_rotation",
            Self::ConfirmKeyRotation { .. } => "confirm_key_rotation",
            Self::RetryRotationAttachments { .. } => "retry_rotation_attachments",
            Self::AccountSecurity => "account_security",
            Self::ListApprovals => "list_approvals",
            Self::ApproveSignIn { .. } => "approve_sign_in",
            Self::DenySignIn { .. } => "deny_sign_in",
            Self::ListActions { .. } => "list_actions",
            Self::CancelAction { .. } => "cancel_action",
            Self::GetAccountPolicy => "get_account_policy",
            Self::SetAccountPolicy { .. } => "set_account_policy",
            Self::SetApprovalPin { .. } => "set_approval_pin",
            Self::MakeAccountKeyless { .. } => "make_account_keyless",
            Self::ClaimAction { .. } => "claim_action",
            Self::ConfirmSecurityKeys => "confirm_security_keys",
            Self::SignupStartKeyless { .. } => "signup_start_keyless",
            Self::EnrolSetApprovalPin { .. } => "enrol_set_approval_pin",
            Self::RecoveryConfirmKitKeyless { .. } => "recovery_confirm_kit_keyless",
            Self::EkFingerprint => "ek_fingerprint",
            Self::ConfirmApprovalPin => "confirm_approval_pin",
            Self::OtpList => "otp_list",
            Self::OtpHotpNext { .. } => "otp_hotp_next",
            Self::OtpAdd { .. } => "otp_add",
            Self::MigrationPreview { .. } => "migration_preview",
            Self::MigrationApply { .. } => "migration_apply",
            Self::PasskeyList { .. } => "passkey_list",
            Self::PasskeyRename { .. } => "passkey_rename",
            Self::PasskeyDelete { .. } => "passkey_delete",
        }
    }

    /// Whether the request needs an unlocked vault.
    pub fn needs_unlock(&self) -> bool {
        matches!(
            self,
            Self::ListVaults
                | Self::ListItems { .. }
                | Self::GetItem { .. }
                | Self::RevealField { .. }
                | Self::CopyField { .. }
                | Self::CreateItem { .. }
                | Self::UpdateItem { .. }
                | Self::TrashItem { .. }
                | Self::RestoreItem { .. }
                | Self::UnarchiveItem { .. }
                | Self::Sync
                | Self::ImportPlan { .. }
                | Self::ImportApply { .. }
                | Self::ListDevices
                | Self::RevokeDevice { .. }
                | Self::UpgradeDeviceKey
                | Self::ListSecurityKeys
                | Self::AddSecurityKey { .. }
                | Self::RemoveSecurityKey { .. }
                | Self::RegenerateRecoveryKit
                | Self::RotateVaultKeys { .. }
                | Self::PrepareKeyRotation
                | Self::ConfirmKeyRotation { .. }
                | Self::RetryRotationAttachments { .. }
                | Self::ChangeMasterPassword { .. }
                | Self::RestoreAcknowledge
                | Self::ForkFingerprint
                | Self::EnableQuickUnlock { .. }
                | Self::DisableQuickUnlock
                | Self::SetQuickUnlockPin { .. }
                | Self::ConfirmRegeneratedKit { .. }
                | Self::CancelAccountRecovery
                | Self::Otp { .. }
                | Self::KeyringImport { .. }
                | Self::KeyringClaim { .. }
                | Self::KeyringMove { .. }
                | Self::RenameDevice { .. }
                | Self::SignOutThisDevice
                | Self::RenameSecurityKey { .. }
                | Self::RestoreInfo
                | Self::FillBegin
                | Self::FillCommit { .. }
                | Self::FillCancel { .. }
                | Self::DeleteItem { .. }
                | Self::PasswordHistory { .. }
                | Self::RevealHistoryPassword { .. }
                | Self::AddAttachment { .. }
                | Self::SaveAttachment { .. }
                | Self::RemoveAttachment { .. }
                | Self::ImportResolve { .. }
                | Self::HeadFingerprints
                | Self::CopyToClipboard { .. }
                | Self::PasskeyCreatePreflight { .. }
                | Self::PasskeyCandidates { .. }
                | Self::PasskeyAssert { .. }
                | Self::PasskeyCreatePrepare { .. }
                | Self::PasskeyCreateCommit { .. }
                | Self::PasskeyCreateDiscard { .. }
                | Self::SetTheme { .. }
                | Self::ItemIcons { .. }
                | Self::RemoveItemIcon { .. }
                | Self::RemoveFieldCorrection { .. }
                | Self::RenameNotice { .. }
                | Self::AcknowledgeRename { .. }
                | Self::AccountSecurity
                | Self::ListApprovals
                | Self::ApproveSignIn { .. }
                | Self::DenySignIn { .. }
                | Self::ListActions { .. }
                | Self::CancelAction { .. }
                | Self::GetAccountPolicy
                | Self::SetAccountPolicy { .. }
                | Self::SetApprovalPin { .. }
                | Self::MakeAccountKeyless { .. }
                | Self::ClaimAction { .. }
                | Self::ConfirmSecurityKeys
                | Self::ConfirmApprovalPin
                | Self::RescueCopyStatus
                | Self::RescueCopyOn { .. }
                | Self::RescueCopyOff
                | Self::RescueCopyNow
        ) || self.is_rotation()
            || self.is_paste()
            || self.is_authenticator()
    }

    /// The Phase AP requests (api.md §22): the owner connection's (and `OtpList` the trusted tray
    /// panel's).
    pub fn is_authenticator(&self) -> bool {
        matches!(
            self,
            Self::OtpList
                | Self::OtpHotpNext { .. }
                | Self::OtpAdd { .. }
                | Self::MigrationPreview { .. }
                | Self::MigrationApply { .. }
                | Self::PasskeyList { .. }
                | Self::PasskeyRename { .. }
                | Self::PasskeyDelete { .. }
        )
    }

    /// The Paste requests (D72, paste.md §8.1).
    pub fn is_paste(&self) -> bool {
        matches!(
            self,
            Self::PasteList
                | Self::PasteGet { .. }
                | Self::PasteSend { .. }
                | Self::PasteCopy { .. }
                | Self::PasteTake { .. }
                | Self::PasteSaveFile { .. }
                | Self::PastePin { .. }
                | Self::PasteSetExpiry { .. }
                | Self::PasteDelete { .. }
                | Self::PasteSaveToVault { .. }
                | Self::GetPasteSettings
                | Self::SetPasteSettings { .. }
                | Self::PasteSyncPause { .. }
                | Self::PasteReset
                | Self::PastePreview { .. }
                | Self::PasteType { .. }
        )
    }

    /// The Phase 6 rotation-queue and health requests (owner connection only).
    pub fn is_rotation(&self) -> bool {
        matches!(
            self,
            Self::RotationQueue { .. }
                | Self::RotationDiscoveryPlan { .. }
                | Self::RotationOpen { .. }
                | Self::RotationGenerate { .. }
                | Self::RotationAction { .. }
                | Self::RotationBulk { .. }
                | Self::HealthReport { .. }
                | Self::HealthCheckNow { .. }
                | Self::HealthAddToQueue { .. }
                | Self::SetRotationDailyGoal { .. }
                | Self::RotationSaveTypedCandidate { .. }
        )
    }

    /// The D65 passkey requests (owner connection only; the paired extension through the daemon).
    pub fn is_passkey(&self) -> bool {
        matches!(
            self,
            Self::PasskeyCreatePreflight { .. }
                | Self::PasskeyCandidates { .. }
                | Self::PasskeyAssert { .. }
                | Self::PasskeyCreatePrepare { .. }
                | Self::PasskeyCreateCommit { .. }
                | Self::PasskeyCreateDiscard { .. }
        )
    }

    /// Whether the request counts as user activity for the idle lock. Status polls and prompt
    /// answers don't (a UI polling must not keep the vault open), nor do the one-time code reads
    /// (`OtpList`, `Otp`): the all-codes screen, an item's code and the tray panel fetch them again
    /// by themselves every period, so an open Codes screen would hold off the idle lock (final
    /// review L3). What the user does there is reported by `ReportActivity`.
    pub fn is_activity(&self) -> bool {
        !matches!(
            self,
            Self::Status
                | Self::AnswerPrompt { .. }
                | Self::PromptShown { .. }
                | Self::OtpList
                | Self::Otp { .. }
        )
    }
}

// --- replies ------------------------------------------------------------------------------------

/// Successful answers.
#[derive(Debug, Serialize, Deserialize)]
pub enum Reply {
    /// Done, nothing to return.
    Ok,
    // Added for audit run 1, C3 (additive).
    /// [`Request::RenameNotice`]: `None` = not renamed by anyone but the owner.
    RenameNotice(Option<RenameNoticeView>),
    /// Session status.
    Status(SessionStatus),
    /// Sign-up progress.
    Signup(SignupProgress),
    /// Enrolment progress.
    Enrol(EnrolProgress),
    /// The recovery kit, to print / save (the most powerful secret, D18).
    RecoveryKit {
        /// The kit text.
        kit: SecretField,
        /// `recovery_gen` of this kit, printed on it (crypto §7.2).
        #[serde(default)]
        recovery_gen: Option<u32>,
        /// `user_key_epoch`, printed on it (crypto §7.2).
        #[serde(default)]
        user_key_epoch: Option<u32>,
    },
    /// Vaults.
    Vaults(Vec<VaultSummary>),
    /// Items.
    Items(Vec<ItemSummary>),
    /// One item.
    Item(ItemView),
    /// A revealed value.
    Secret {
        /// The value.
        value: SecretField,
        // Added for the desktop item screens (Phase 3, wave B, additive).
        /// If the client copies it: clear the clipboard after this many seconds (the daemon's
        /// `clipboard_clear_seconds`; 0 from an older daemon = the client's default).
        #[serde(default)]
        clear_after_seconds: u32,
    },
    /// A value to copy, and when to clear it (D22: 30 s).
    Copy {
        /// The value.
        value: SecretField,
        /// Clear the clipboard after this many seconds.
        clear_after_seconds: u32,
    },
    /// An item was saved.
    ItemSaved {
        /// Item id.
        item: String,
        /// New revision.
        revision: u64,
    },
    /// A generated password or passphrase.
    Generated {
        /// The value.
        value: SecretField,
        // Added for the desktop item screens (Phase 3, wave B, additive).
        /// If the client copies it: clear the clipboard after this many seconds (0 from an older
        /// daemon = the client's default).
        #[serde(default)]
        clear_after_seconds: u32,
    },
    /// An import plan to preview.
    ImportPlan(ImportPlanView),
    /// Import result.
    ImportApplied {
        /// Created items.
        created: u32,
        /// Updated items.
        updated: u32,
        /// Skipped entries.
        skipped: u32,
    },
    /// Devices.
    Devices(Vec<DeviceView>),
    // Added for D74 (additive).
    /// [`Request::UpgradeDeviceKey`] went through.
    DeviceKeyUpgraded {
        /// The new key's fingerprint, `"1a2b 3c4d 5e6f 7a8b"` (as the other devices list it).
        fingerprint: String,
        /// Whether the server now allows quick unlock for this device (`quick_unlock_for`).
        quick_unlock_allowed: bool,
    },
    /// Security keys.
    SecurityKeys(Vec<SecurityKeyView>),
    /// This TPM's endorsement key ([`Request::EkFingerprint`]).
    EkFingerprint {
        /// `SHA-256` of the EK's `TPMT_PUBLIC`, 64 lower-case hex digits (a `tpm-ek-allow.conf`
        /// line's first field).
        hash_hex: String,
        /// Its first 16 hex digits in 4 groups, as the admin's tool shows it.
        fingerprint: String,
    },
    /// Head fingerprint (crypto OPEN-6).
    ForkFingerprint {
        /// As shown to the user.
        fingerprint: String,
        /// Manifest sequence number it covers.
        seq: u64,
    },
    /// Settings.
    Settings(Settings),

    // added in wave B (additive)
    /// A one-time code (counts as a revealed value: the same approval as [`Request::RevealField`]).
    Otp {
        /// The code.
        code: SecretField,
        /// The TOTP period in seconds.
        period_seconds: u32,
        /// Seconds until this code expires.
        remaining_seconds: u32,
        // Added for the desktop item screens (Phase 3, wave B, additive).
        /// If the client copies it: clear the clipboard after this many seconds (0 from an older
        /// daemon = the client's default).
        #[serde(default)]
        clear_after_seconds: u32,
    },
    /// Keyring import result.
    KeyringImport(KeyringImportReport),
    /// D73: the claim's listing or result ([`Request::KeyringClaim`]).
    KeyringClaim(KeyringClaimReport),
    /// D73: where a moved keyring item is now ([`Request::KeyringMove`]).
    KeyringMoved {
        /// The copy's item id.
        item: String,
        /// The target vault's id.
        vault: String,
        /// The target vault's name.
        vault_name: String,
        /// The old copy couldn't be trashed (offline, a conflict): both copies exist now; trash
        /// the old one by hand.
        #[serde(default)]
        source_kept: bool,
    },
    /// Recovery state ([`Request::RecoveryStatus`], [`Request::RecoveryBegin`]).
    Recovery(RecoveryView),
    /// A claimed recovery: the served account head, shown before the user goes on (api.md §4.12,
    /// CR-3).
    RecoveryClaimed(RecoveryHeadView),
    /// Restore details ([`Request::RestoreInfo`]).
    Restore(RestoreView),

    // added in wave B by the hotkey fill (additive)
    /// The window a hotkey fill will type into.
    FillTarget(FillTargetView),
    // Added for the desktop item screens (Phase 3, wave B, additive).
    /// A password history, newest first ([`Request::PasswordHistory`]).
    PasswordHistory(Vec<HistoryEntryView>),
    /// The head fingerprints ([`Request::HeadFingerprints`]).
    HeadFingerprints(HeadFingerprintsView),
    // Added by the tray panel (additive).
    /// The daemon copied the value ([`Request::CopyToClipboard`]); the clipboard clears after this
    /// many seconds if it still holds it.
    Copied {
        /// Seconds until the clear.
        clear_after_seconds: u32,
    },
    // Added for D63 (additive).
    /// The remembered apps ([`Request::ListRememberedApps`]), most recently used first.
    RememberedApps(Vec<RememberedAppView>),
    // Added for D65 (additive).
    /// The answer to [`Request::NmMessage`]: one protocol v2 JSON message for the extension (a
    /// fill value in it is a secret).
    NmMessage {
        /// The JSON answer.
        message: SecretField,
    },
    /// The paired browsers ([`Request::ListPairedBrowsers`]), most recently used first.
    PairedBrowsers(Vec<PairedBrowserView>),
    /// The answer to [`Request::PairingCooldown`].
    PairingCooldown {
        /// Seconds left of the cool-down (rounded up), `None` when pairing is allowed.
        remaining_s: Option<u64>,
    },
    /// A passkey request's answer: JSON in the WASM `VaultSession` shape the request names (no
    /// secret: metadata, a public-key credential or a signed assertion).
    Passkey {
        /// The JSON.
        json: String,
    },
    // Added for Phase 6 (additive). None of these carries a password.
    /// The answer to [`Request::RotationQueue`].
    RotationQueue(RotationQueueView),
    /// The answer to [`Request::RotationDiscoveryPlan`].
    RotationPlan {
        /// The steps, in order; the first that finds the page wins.
        steps: Vec<RotationPlanStep>,
    },
    /// The answer to [`Request::RotationGenerate`]: the candidate is saved (no password).
    RotationCandidate(RotationCandidateView),
    /// The answer to [`Request::RotationBulk`] / [`Request::HealthAddToQueue`].
    RotationBulkResult {
        /// Saved items.
        saved: Vec<RotationSaved>,
        /// Refused items, with why.
        failed: Vec<RotationFailed>,
    },
    /// The answer to [`Request::HealthReport`].
    Health(HealthView),
    /// The answer to [`Request::RotationAction`] with [`RotationAction::SetChangeUrl`]: like
    /// [`Reply::ItemSaved`], plus whether the URL's host is none of the item's hosts (the UI
    /// warns; such a URL is only ever navigated to, it never allows a fill there, M2).
    RotationChangeUrlSaved {
        /// Item id.
        item_id: String,
        /// New revision.
        revision: u64,
        /// The learned URL is on a host the item doesn't list.
        other_host: bool,
    },
    // Added for D119 phase 2 (additive).
    /// The PC's own encrypted copy.
    RescueCopy(RescueCopyView),
    // Added for design board 18 "Start with Windows" (additive).
    /// Start at logon ([`Request::GetAutostart`], [`Request::SetAutostart`]).
    Autostart {
        /// Whether this daemon can turn it on and off (false on Linux).
        supported: bool,
        /// Whether it is on (false when not supported).
        on: bool,
    },
    // Added for item icons (additive).
    /// The answer to [`Request::ItemIcons`]: only the items that have an icon.
    ItemIcons(Vec<ItemIconView>),
    // Added for Paste (D72, additive).
    /// [`Request::PasteList`], [`Request::PasteReset`].
    Pastes(PasteListView),
    /// [`Request::PasteGet`]: the whole text, wiped on drop.
    PasteText {
        /// Paste id.
        paste_id: String,
        /// The text.
        text: SecretField,
        /// Secret (mask it again when the view changes or after 30 s, paste.md §6).
        secret: bool,
    },
    /// [`Request::PasteSend`].
    PasteSent(PasteSentView),
    /// [`Request::PasteTake`], [`Request::PastePin`], [`Request::PasteSetExpiry`]: the paste now.
    Paste(PasteSummary),
    /// [`Request::GetPasteSettings`], [`Request::SetPasteSettings`], [`Request::PasteSyncPause`].
    PasteSettings(PasteSettingsView),
    /// [`Request::PastePreview`]: 8-bit RGBA, row-major, `width * height * 4` bytes, wiped on drop.
    PastePreview {
        /// Paste id.
        paste_id: String,
        /// Width in px (1..=[`PASTE_PREVIEW_PX`]).
        width: u32,
        /// Height in px (1..=[`PASTE_PREVIEW_PX`]).
        height: u32,
        /// The pixels.
        rgba: SecretField,
        /// Secret (mask it again when the view changes or after 30 s, paste.md §6).
        secret: bool,
    },
    // Added for vault key rotation (additive).
    /// A committed key rotation ([`Request::RotateVaultKeys`], [`Request::ConfirmKeyRotation`]).
    KeysRotated {
        /// The new `user_key_epoch` when the user keys rotated.
        #[serde(default)]
        user_key_epoch: Option<u32>,
        /// Vaults whose key changed.
        vaults: u32,
        /// Items re-sealed.
        items: u64,
        /// Attachments re-encrypted.
        attachments: u64,
        /// Items whose attachments couldn't be re-encrypted by this version (left as they were).
        attachments_skipped: u64,
        /// The server kept a paste root sealed to the old user key: pastes need a reset
        /// ([`Request::PasteReset`]).
        #[serde(default)]
        pastes_need_reset: bool,
        /// Those items, named (crypto §24 G11, OC-15; additive). Retry them with
        /// [`Request::RetryRotationAttachments`].
        #[serde(default)]
        skipped_items: Vec<RotationSkipped>,
    },
    /// [`Request::RetryRotationAttachments`] done (crypto §24 G11; additive).
    AttachmentsRetried {
        /// Items written with their attachments re-encrypted.
        items: u64,
        /// Attachments re-encrypted.
        attachments: u64,
        /// Items still under their old attachment keys.
        skipped_items: Vec<RotationSkipped>,
    },
    // Added for the install policy and keyless mode (IP-4, additive).
    /// [`Request::AccountSecurity`].
    AccountSecurity(AccountSecurityView),
    /// [`Request::ListApprovals`].
    Approvals(Vec<ApprovalView>),
    /// [`Request::ListActions`].
    Actions(Vec<ActionView>),
    /// [`Request::GetAccountPolicy`], [`Request::SetAccountPolicy`].
    AccountPolicy(AccountPolicyView),
    /// A request that on a keyless account started a delayed action instead of applying at once
    /// (crypto §26.3): it takes effect at `not_before_ms` unless cancelled.
    ActionStarted(ActionView),
    // Phase AP (api.md §22, additive).
    /// [`Request::OtpList`]: codes, never seeds.
    OtpList {
        /// The rows.
        entries: Vec<OtpListEntryView>,
        /// If the client copies a code: clear the clipboard after this many seconds (the lock
        /// policy's; the client clears at the code's period end if that comes first, TM-R62).
        #[serde(default)]
        clear_after_seconds: u32,
    },
    /// [`Request::MigrationPreview`].
    MigrationPlan(MigrationPlanView),
    /// [`Request::PasskeyList`].
    Passkeys(Vec<PasskeyView>),
}

/// An item a full rotation left under its old attachment keys (crypto §24 G11): names only, never
/// contents. Display text, cleaned by the daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotationSkipped {
    /// Vault id.
    pub vault: String,
    /// The vault's name.
    pub vault_name: String,
    /// Item id.
    pub item: String,
    /// The item's title.
    pub title: String,
    /// The attachments' file names (empty when this version can't read the item's details).
    #[serde(default)]
    pub attachments: Vec<String>,
}

/// An item to retry ([`Request::RetryRotationAttachments`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotationItem {
    /// Vault id.
    pub vault: String,
    /// Item id.
    pub item: String,
}

/// One setting a [`PromptKind::ConfirmMasterPassword`] loosens (design v3 `L-Prompts2` 14):
/// "Lock after idle", "15 min" → "1 h". Display text, written by the daemon.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingChange {
    /// The setting, as Settings names it ("Lock after idle").
    pub label: String,
    /// Its value now ("15 min", "on").
    pub from: String,
    /// Its value after the change ("1 h", "off").
    pub to: String,
}

/// One paired browser extension (D65, TM-R42). The label is what the extension said at pairing:
/// a hint only.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairedBrowserView {
    /// The pairing id (16 bytes, base64url), for [`Request::RemovePairedBrowser`].
    pub id: String,
    /// The extension's label ("Edge on the desktop"), cleaned.
    pub label: String,
    /// The extension key's fingerprint: SHA-256 of its 65-byte SEC1 public key, first 8 bytes
    /// as hex in groups of 4 ("1a2b 3c4d 5e6f 7a8b").
    pub key_fingerprint: String,
    /// Paired at, ms since the epoch.
    pub created_ms: i64,
    /// Last authenticated session, ms since the epoch (`None`: never since pairing).
    #[serde(default)]
    pub last_used_ms: Option<i64>,
}

/// One app the Secret Service remembers for the Keyring (D63). The identity is a hint only:
/// same-uid code can pose as any app (DC-19).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RememberedAppView {
    /// Stable id for [`Request::ForgetRememberedApp`].
    pub id: String,
    /// Short name (the exe's file name, or the Flatpak app id), cleaned for display.
    pub name: String,
    /// The program: the resolved exe path (`/proc/<pid>/exe`), or `flatpak:<app id>`.
    pub program: String,
    /// Labels of the items it may use (cleaned; items not in the vault any more are left out).
    #[serde(default)]
    pub items: Vec<String>,
    /// How many items it may use (including ones whose label isn't known now).
    #[serde(default)]
    pub item_count: u32,
    /// When it was first approved (ms since the Unix epoch).
    #[serde(default)]
    pub first_approved_ms: u64,
    /// When it last got an item without a touch, or was approved (ms since the Unix epoch; saved
    /// at the next lock, so it can lag).
    #[serde(default)]
    pub last_used_ms: u64,
}

/// What a keyring import did (or would do, for a dry run). Never holds secrets.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KeyringImportReport {
    /// Nothing was written.
    pub dry_run: bool,
    /// Per source collection.
    #[serde(default)]
    pub collections: Vec<KeyringImportCollection>,
    /// Items added to the Keyring vault.
    pub created: u32,
    /// Items whose secret changed since an earlier import (same label and attributes).
    pub updated: u32,
    /// Items already there with the same secret.
    pub unchanged: u32,
    /// Items with the same label and attributes as one already imported in this run (kept first).
    pub duplicates: u32,
    /// Items that could not be read or written.
    pub failed: u32,
    // Added by the Phase 3 review fixes (additive).
    /// Items the vault already has (same label and attributes) with another secret: left
    /// unchanged, never overwritten (P3B-18). The owner decides.
    #[serde(default)]
    pub conflicts: u32,
    /// Their labels (cleaned of control, bidi and format characters).
    #[serde(default)]
    pub conflict_labels: Vec<String>,
}

/// D73: the legacy Keyring vault a claim would bind to this device, and its items. Never holds
/// secrets.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KeyringClaimReport {
    /// Nothing was changed.
    pub dry_run: bool,
    /// The vault was claimed (its new name is [`vault_name`](Self::vault_name)).
    pub claimed: bool,
    /// The legacy vault's id.
    pub vault_id: String,
    /// Its name (after a claim: the new one).
    pub vault_name: String,
    /// This device's name.
    pub device_name: String,
    /// Its keyring items, by label.
    #[serde(default)]
    pub items: Vec<KeyringClaimItem>,
}

/// One item of a [`KeyringClaimReport`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KeyringClaimItem {
    /// Item id.
    pub id: String,
    /// Label (cleaned of control, bidi and format characters).
    pub label: String,
    /// Created (ms; an import keeps the source item's time).
    pub created_ms: u64,
    /// Last modified (ms).
    pub modified_ms: u64,
    /// The device that last wrote it, when the item records one (`updated_by`; items written
    /// before D73 have none): its name, or its id in hex when the device isn't listed.
    #[serde(default)]
    pub written_by: Option<String>,
}

/// One source collection in a [`KeyringImportReport`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KeyringImportCollection {
    /// The collection's label.
    pub label: String,
    /// Its D-Bus object path.
    pub path: String,
    /// Whether it was locked before the import (it was then unlocked through gnome-keyring's own
    /// prompt).
    pub was_locked: bool,
    /// Items in it.
    pub items: u32,
    /// Item labels (no secrets).
    #[serde(default)]
    pub item_labels: Vec<String>,
    /// Why it was skipped, if it was.
    #[serde(default)]
    pub skipped: Option<String>,
}

/// What a hotkey fill types (url-matching §7.5: picked by the user, never by window title).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FillWhat {
    /// The login's username.
    Username,
    /// The login's password.
    Password,
    /// The current TOTP code.
    Otp,
    /// Username, Tab, password (no Enter).
    UsernameTabPassword,
    /// A choice from a newer client.
    #[serde(other)]
    Unknown,
}

/// The target window recorded by [`Request::FillBegin`]. No secrets; the picker shows `app` so the
/// user sees where the value will go (TM-R46).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FillTargetView {
    /// Id for [`Request::FillCommit`].
    pub fill_id: u64,
    /// The window's app (Hyprland `class`, e.g. "org.gnome.Nautilus").
    pub app: String,
    /// The window's title, shortened.
    #[serde(default)]
    pub title: String,
    /// The window's process id.
    #[serde(default)]
    pub pid: Option<i32>,
    /// The daemon forgets the target after this many seconds.
    pub expires_in_seconds: u32,
}

/// Sign-up steps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignupStep {
    /// Add security keys (at least two, D18).
    AddSecurityKeys,
    /// Show and check the recovery kit.
    RecoveryKit,
    /// Ready to finish.
    ReadyToFinish,
    /// A step from a newer daemon.
    #[serde(other)]
    Unknown,
}

/// Where sign-up stands.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignupProgress {
    /// Next step.
    pub step: SignupStep,
    /// Keys registered so far.
    #[serde(default)]
    pub keys: Vec<SecurityKeyView>,
    /// zxcvbn-style score 0–4 of the new MP (D56), if computed.
    #[serde(default)]
    pub mp_strength: Option<u8>,
}

/// Where enrolment stands.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrolProgress {
    /// Whether a security-key touch is needed to finish.
    pub needs_security_key: bool,
    /// This device's key fingerprint as the server bound it (api.md §4.4), to show next to the
    /// touch prompt.
    #[serde(default)]
    pub fingerprint: Option<String>,
    // Added for keyless mode (crypto §26.4; additive).
    /// A keyless account: no touch, an approval by an enrolled device. Show the code; send
    /// [`Request::EnrolFinish`] every 2 s until it finishes (or the state ends the enrolment).
    #[serde(default)]
    pub approval: Option<EnrolApprovalView>,
}

/// Item filter.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ItemFilter {
    /// Only this vault.
    #[serde(default)]
    pub vault: Option<String>,
    /// Search text.
    #[serde(default)]
    pub query: Option<String>,
    /// Include trashed items.
    #[serde(default)]
    pub include_trashed: bool,
}

/// A vault in a list.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultSummary {
    /// Vault id.
    pub id: String,
    /// Name.
    pub name: String,
    /// Number of items.
    #[serde(default)]
    pub items: u32,
    /// A Keyring vault (D63/D64/D73, core's `is_keyring_vault`): never a new item's default
    /// vault; selectable when named.
    #[serde(default)]
    pub keyring: bool,
    /// D73: its Keyring role as this device sees it: `"own"`, `"shared"`, `"legacy"` (not claimed
    /// yet), `"device:<id hex>"` (another device's), `"other"`; `None` for an ordinary vault.
    #[serde(default)]
    pub keyring_role: Option<String>,
    /// Days after which an item in this vault's trash is deleted for good; `None` when this device
    /// deletes nothing there (a vault it may only read).
    #[serde(default)]
    pub trash_retention_days: Option<u32>,
}

/// An item in a list (no secrets).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ItemSummary {
    /// Item id.
    pub id: String,
    /// Vault id.
    pub vault: String,
    /// Item type (data-model §3 name, e.g. "login").
    pub kind: String,
    /// Title.
    pub title: String,
    /// Subtitle (usually the username).
    #[serde(default)]
    pub subtitle: Option<String>,
    /// URLs.
    #[serde(default)]
    pub urls: Vec<String>,
    /// Favourite.
    #[serde(default)]
    pub favorite: bool,
    /// In the trash.
    #[serde(default)]
    pub trashed: bool,
    /// Revision.
    #[serde(default)]
    pub revision: u64,
    // Added for the desktop item screens (Phase 3, wave B, additive).
    /// D24: reveal, copy and fill need a fresh re-authentication (the daemon prompts).
    #[serde(default)]
    pub sensitive: bool,
    /// Tags (data-model §4.3).
    #[serde(default)]
    pub tags: Vec<String>,
    /// In the rotation queue (data-model §3.1 `needs_rotation`).
    #[serde(default)]
    pub needs_rotation: bool,
    /// Set on a sync conflict copy: the id of the item it is a copy of (api.md §5.5).
    #[serde(default)]
    pub conflict_of: Option<String>,
    /// The login has a one-time code (`otp_kind`: `"totp"` or `"hotp"`).
    #[serde(default)]
    pub otp_kind: Option<String>,
    /// Archived (data-model §3.1 `archived_at`).
    #[serde(default)]
    pub archived: bool,
    /// Last change, ms since the epoch (`updated_at`, the writer's clock).
    #[serde(default)]
    pub updated_ms: i64,
    /// Attachments.
    #[serde(default)]
    pub attachment_count: u32,
    /// The URL entries with their match rules (url-matching §3). [`ItemSummary::urls`] holds the
    /// same values without rules, for older clients.
    #[serde(default)]
    pub url_entries: Vec<UrlEntryView>,
    // Added for item icons (additive).
    /// The icon's key, `None` when the item has none to show: for a login, the hex SHA-256 of its
    /// stored website icon (`pvault_core::icon::icon_hash`); for a keyring item on Linux, `app:…`
    /// when it names an app whose icon the daemon may find locally (it may still find none).
    /// Fetch the pixels with [`Request::ItemIcons`]. Never used for matching or any decision.
    #[serde(default)]
    pub icon: Option<String>,
}

impl ItemSummary {
    /// The item, by vault and id.
    pub fn item_ref(&self) -> ItemRef {
        ItemRef {
            vault: self.vault.clone(),
            id: self.id.clone(),
        }
    }
}

/// A login URL entry with its match rule (url-matching §3, data-model §2.4 `UrlEntry`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UrlEntryView {
    /// As typed or imported (`regex`: the pattern; Android: the package name).
    pub value: String,
    /// `"host"` (default, D7), `"host+port"`, `"domain"`, `"prefix"`, `"regex"`, `"never"`, or
    /// `"android_app"` for an Android app entry; an unknown mode is kept as it is (inert).
    #[serde(default)]
    pub mode: String,
    /// Android only: pinned signing-certificate SHA-256 digests, hex.
    #[serde(default)]
    pub cert_sha256: Vec<String>,
}

/// One password history entry, without the password (data-model §2.4 `HistoryEntry`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HistoryEntryView {
    /// Position in the history (0 = newest), for [`Request::RevealHistoryPassword`].
    pub index: u32,
    /// When it was replaced, ms since the epoch.
    pub retired_ms: i64,
    /// `"edited"`, `"rotated"`, `"imported_conflict"`, `"sync_conflict"`, …
    pub reason: String,
    /// `"manual"`, `"agent"`, `"import"`, if recorded.
    #[serde(default)]
    pub via: Option<String>,
}

/// One chain head as shown to the user (crypto OPEN-6).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeadFingerprintView {
    /// The head's seq.
    pub seq: u64,
    /// `"1a2b 3c4d 5e6f 7a8b"`.
    pub fingerprint: String,
}

/// The account head and each vault head ([`Request::HeadFingerprints`]).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HeadFingerprintsView {
    /// The account chain.
    pub account: HeadFingerprintView,
    /// Each vault chain: `(vault id, vault name, head)`.
    #[serde(default)]
    pub vaults: Vec<VaultFingerprintView>,
    /// When the last verified sync finished, ms since the epoch, if known.
    #[serde(default)]
    pub synced_ms: Option<i64>,
}

/// One vault's head ([`HeadFingerprintsView::vaults`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultFingerprintView {
    /// Vault id.
    pub vault: String,
    /// Vault name.
    #[serde(default)]
    pub name: String,
    /// Its head.
    pub head: HeadFingerprintView,
}

/// An item renamed by a connection that isn't the owner, or by the paired browser extension
/// ([`Request::RenameNotice`]; audit run 1, C3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenameNoticeView {
    /// The title before the first such rename.
    pub before: String,
    /// Who renamed it: "another app" or "the browser extension".
    pub by: String,
}

/// One item, without concealed values.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ItemView {
    /// The summary.
    pub summary: ItemSummary,
    /// Fields.
    #[serde(default)]
    pub fields: Vec<FieldView>,
    /// Attachments.
    #[serde(default)]
    pub attachments: Vec<AttachmentView>,
    // Added for F2 (additive).
    /// A login's "teach this field" corrections (form-fill §10), every host.
    #[serde(default)]
    pub field_corrections: Vec<FieldCorrectionView>,
}

/// One field correction of a login (form-fill §10, data-model §2.4 `FieldCorrection`), for the item
/// views' list and Remove.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldCorrectionView {
    /// `CorrectionId`, base64url (what [`Request::RemoveFieldCorrection`] takes).
    pub id: String,
    /// `username` / `current_password` / `new_password` / `otp` / `ignore`, or an unknown kind.
    pub kind: String,
    /// The host it applies on.
    pub host: String,
    /// The field's normalised label, `""` if it had none.
    #[serde(default)]
    pub label: String,
    /// The field's position among its group's visible fields (0-based).
    #[serde(default)]
    pub ordinal: u32,
    /// When taught, ms since the epoch.
    #[serde(default)]
    pub created_ms: u64,
}

/// A field of an item.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FieldView {
    /// Field id (for reveal / copy).
    pub id: String,
    /// Label.
    pub label: String,
    /// Field type (data-model §3 name).
    pub kind: String,
    /// Concealed fields (passwords, TOTP seeds, notes marked secret) have no value here.
    #[serde(default)]
    pub concealed: bool,
    /// The value of a field that isn't concealed.
    #[serde(default)]
    pub value: Option<String>,
}

/// An attachment.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AttachmentView {
    /// Attachment id.
    pub id: String,
    /// File name.
    pub name: String,
    /// Size in bytes.
    pub size: u64,
    // Added for the desktop item screens (Phase 3, wave B, additive).
    /// MIME type.
    #[serde(default)]
    pub mime: Option<String>,
    /// Added, ms since the epoch.
    #[serde(default)]
    pub added_ms: i64,
}

/// A new or edited item. Every value is a secret here (the client can't tell which are).
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct ItemDraft {
    /// Item type.
    pub kind: String,
    /// Title.
    pub title: String,
    /// Fields.
    #[serde(default)]
    pub fields: Vec<FieldDraft>,
    /// URLs.
    #[serde(default)]
    pub urls: Vec<String>,
    /// Notes.
    #[serde(default)]
    pub notes: Option<SecretField>,
    /// Favourite.
    #[serde(default)]
    pub favorite: bool,
    /// Edit only: keep the stored notes; [`ItemDraft::notes`] is ignored. Lets a client edit an item
    /// without revealing (and resending) a secret it didn't change.
    #[serde(default)]
    pub keep_notes: bool,
    // Added for the desktop item screens (Phase 3, wave B, additive). `None` = keep what is stored
    // (edit) or the default (create), so a client that doesn't know a field never clears it.
    /// URL entries with match rules; when `Some`, it replaces [`ItemDraft::urls`]. With `None`, the
    /// daemon takes `urls` and keeps the stored rule of each value it already has (new values get
    /// `host`, D7).
    #[serde(default)]
    pub url_entries: Option<Vec<UrlEntryView>>,
    /// Tags (data-model §4.3; the core normalises and deduplicates them).
    #[serde(default)]
    pub tags: Option<Vec<String>>,
    /// D24 sensitive flag.
    #[serde(default)]
    pub sensitive: Option<bool>,
    // Added for D65 (additive).
    /// D49 frame allowances of a login (url-matching §3 `allowed_frame_origins`): when `Some`, the
    /// valid entries are replaced by these (malformed stored entries are kept, inert); `None` keeps
    /// what is stored (edit) or none (create). Same rules as [`ItemDraft::url_entries`].
    #[serde(default)]
    pub allowed_frame_origins: Option<Vec<FrameOriginView>>,
}

/// One D49 frame allowance (url-matching §3 `AllowedFrameOrigin`): filling is allowed into the
/// exact frame origin `origin` when the top page is under `top`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameOriginView {
    /// The frame's serialized origin `scheme://host[:port]`.
    pub origin: String,
    /// The registrable domain of the top-level page (its exact host when it has none).
    pub top: String,
}

/// A field of an [`ItemDraft`].
#[derive(Debug, Serialize, Deserialize)]
pub struct FieldDraft {
    /// Existing field id (edit) or `None` (new).
    #[serde(default)]
    pub id: Option<String>,
    /// Label.
    pub label: String,
    /// Field type.
    pub kind: String,
    /// Value.
    pub value: SecretField,
    /// Edit only: keep the stored value of field [`FieldDraft::id`]; [`FieldDraft::value`] is
    /// ignored (send it empty). Lets a client edit an item without revealing its secrets first.
    #[serde(default)]
    pub keep: bool,
}

/// Item and field kind names clients and the daemon agree on (data-model §2). Only the names the
/// CLI writes today; the daemon maps them onto the core model.
pub mod kinds {
    /// Item type `login` (data-model §2.4).
    pub const LOGIN: &str = "login";
    /// Item type `secure_note` (data-model §2.5).
    pub const SECURE_NOTE: &str = "secure_note";
    /// Login username (overview `username`).
    pub const USERNAME: &str = "username";
    /// Login password (details `password`, concealed).
    pub const PASSWORD: &str = "password";
    /// Login one-time password (details `otp`, concealed). A draft sets it from an `otpauth://`
    /// URI or keeps it; `RevealField` / `CopyField` refuse it (`bad_request`): codes only, through
    /// [`Request::Otp`](super::Request::Otp) (D112, TM-R61).
    pub const OTP: &str = "otp";
    /// Secure note body (details `body`, concealed).
    pub const NOTE_BODY: &str = "body";

    // Added for the desktop item screens (Phase 3, wave B, additive). A field's `kind` is one of
    // these; several fields may share a kind where the model has a list (identity emails and
    // phones, keyring attributes). The daemon reports every field of the item, sets `concealed`
    // for values in the details part, and maps drafts back onto the core model.
    /// Item type `card` (data-model §2.6).
    pub const CARD: &str = "card";
    /// Item type `identity` (data-model §2.7).
    pub const IDENTITY: &str = "identity";
    /// Item type `ssh_key` (data-model §2.8).
    pub const SSH_KEY: &str = "ssh_key";
    /// Item type `keyring_secret` (data-model §2.10).
    pub const KEYRING_SECRET: &str = "keyring_secret";
    /// Item type `form_recipe` (data-model §22.2). Made in the browser only (form-fill §14.5): a draft
    /// may rename it, change a literal and leave rows out (not all of them).
    pub const FORM_RECIPE: &str = "form_recipe";
    /// The host a form fill template works on (D122). Form recipe: absent for a profile, ignored in
    /// drafts. Identity: absent = every site; a draft may give an address, and one without the field
    /// clears it.
    pub const RECIPE_SITE: &str = "site";
    /// Form recipe row holding a literal (concealed). Field ids are `row:<id>`.
    pub const RECIPE_TEXT: &str = "recipe_text";
    /// Form recipe row taken from another item; the value says which part, in words. Kept or left out,
    /// never changed.
    pub const RECIPE_LINK: &str = "recipe_link";
    /// The common notes (details `notes`). Reported as a field (concealed) when the item has notes;
    /// written through [`super::ItemDraft::notes`] / `keep_notes`, never as a draft field.
    pub const NOTES: &str = "notes";
    /// Card: `cardholder` (overview).
    pub const CARD_HOLDER: &str = "cardholder";
    /// Card: `brand` (overview).
    pub const CARD_BRAND: &str = "brand";
    /// Card: `number` (details, concealed; the daemon derives `last4`).
    pub const CARD_NUMBER: &str = "number";
    /// Card: `exp_month` 1–12 (overview).
    pub const CARD_EXP_MONTH: &str = "exp_month";
    /// Card: `exp_year` (overview).
    pub const CARD_EXP_YEAR: &str = "exp_year";
    /// Card: `cvv` (details, concealed).
    pub const CARD_CVV: &str = "cvv";
    /// Card: `pin` (details, concealed).
    pub const CARD_PIN: &str = "pin";
    /// Card: `valid_from` (details).
    pub const CARD_VALID_FROM: &str = "valid_from";
    /// Identity: `honorific`.
    pub const ID_HONORIFIC: &str = "honorific";
    /// Identity: `given_name`.
    pub const ID_GIVEN_NAME: &str = "given_name";
    /// Identity: `middle_name`.
    pub const ID_MIDDLE_NAME: &str = "middle_name";
    /// Identity: `family_name`.
    pub const ID_FAMILY_NAME: &str = "family_name";
    /// Identity: `display_name` (overview).
    pub const ID_DISPLAY_NAME: &str = "display_name";
    /// Identity: `birth_date` (ISO 8601).
    pub const ID_BIRTH_DATE: &str = "birth_date";
    /// Identity: one of `emails` (the first is the overview `email`).
    pub const ID_EMAIL: &str = "email";
    /// Identity: one of `phones`.
    pub const ID_PHONE: &str = "phone";
    /// Identity: `company`.
    pub const ID_COMPANY: &str = "company";
    /// Identity: `address.line1`.
    pub const ID_ADDRESS_LINE1: &str = "address_line1";
    /// Identity: `address.line2`.
    pub const ID_ADDRESS_LINE2: &str = "address_line2";
    /// Identity: `address.city`.
    pub const ID_CITY: &str = "city";
    /// Identity: `address.region`.
    pub const ID_REGION: &str = "region";
    /// Identity: `address.postal_code`.
    pub const ID_POSTAL_CODE: &str = "postal_code";
    /// Identity: `address.country` (ISO 3166-1 alpha-2).
    pub const ID_COUNTRY: &str = "country";
    /// Identity: `national_id` (concealed in the UI).
    pub const ID_NATIONAL_ID: &str = "national_id";
    /// Identity: `passport_no` (concealed in the UI).
    pub const ID_PASSPORT_NO: &str = "passport_no";
    /// Identity: `licence_no` (concealed in the UI).
    pub const ID_LICENCE_NO: &str = "licence_no";
    /// SSH key: `private_key`, the OpenSSH private-key file text (details, concealed). On write the
    /// daemon derives `key_type`, `public_key` and `fingerprint` from it.
    pub const SSH_PRIVATE_KEY: &str = "private_key";
    /// SSH key: `passphrase` of an encrypted stored key (details, concealed).
    pub const SSH_PASSPHRASE: &str = "passphrase";
    /// SSH key: `public_key`, OpenSSH one line (overview; derived, read-only).
    pub const SSH_PUBLIC_KEY: &str = "public_key";
    /// SSH key: `fingerprint` `SHA256:…` (overview; derived, read-only).
    pub const SSH_FINGERPRINT: &str = "fingerprint";
    /// SSH key: `key_type` (overview; derived, read-only).
    pub const SSH_KEY_TYPE: &str = "key_type";
    /// SSH key: `comment` (overview).
    pub const SSH_COMMENT: &str = "comment";
    /// SSH key: `agent.expose`, `"true"` / `"false"` (default true).
    pub const SSH_AGENT_EXPOSE: &str = "agent_expose";
    /// SSH key: `agent.confirm`, `"each_use"` (default) / `"per_session"` (D46).
    pub const SSH_AGENT_CONFIRM: &str = "agent_confirm";
    /// SSH key: `agent.allow_forwarded`, `"true"` / `"false"` (default false).
    pub const SSH_AGENT_ALLOW_FORWARDED: &str = "agent_allow_forwarded";
    /// Keyring secret: the `secret` (details, concealed; shown as text when it is UTF-8).
    pub const KEYRING_SECRET_VALUE: &str = "secret";
    /// Keyring secret: one attribute (overview); the field's label is the attribute name.
    pub const KEYRING_ATTRIBUTE: &str = "attribute";
    /// Keyring secret: `content_type`.
    pub const KEYRING_CONTENT_TYPE: &str = "content_type";
    /// Custom field (data-model §2.3 `CustomField`) kind `text`. The daemon reports a custom field
    /// with an id starting `cf:` and the bare data-model kind (`text`); clients write either.
    /// Built-in fields are reported with their name above as the **id** and a display type
    /// (`text`, `hidden`, `otp`) as the kind.
    pub const CUSTOM_TEXT: &str = "custom_text";
    /// Custom field kind `hidden` (masked by default).
    pub const CUSTOM_HIDDEN: &str = "custom_hidden";
    /// Custom field kind `url`.
    pub const CUSTOM_URL: &str = "custom_url";
    /// Custom field kind `email`.
    pub const CUSTOM_EMAIL: &str = "custom_email";
    /// Custom field kind `phone`.
    pub const CUSTOM_PHONE: &str = "custom_phone";
    /// Custom field kind `date`.
    pub const CUSTOM_DATE: &str = "custom_date";
    /// Custom field kind `number`.
    pub const CUSTOM_NUMBER: &str = "custom_number";
}

/// Password generator options (core `generator`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GeneratorOptions {
    /// Passphrase instead of a random password.
    #[serde(default)]
    pub passphrase: bool,
    /// Length in characters (password) or words (passphrase); `None` = core's default.
    #[serde(default)]
    pub length: Option<u32>,
    /// Include digits.
    #[serde(default)]
    pub digits: Option<bool>,
    /// Include symbols.
    #[serde(default)]
    pub symbols: Option<bool>,
}

/// Export formats the importer reads (rotation-agent §1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ImportFormat {
    /// Microsoft Edge CSV.
    EdgeCsv,
    /// Apple Passwords CSV.
    AppleCsv,
    // Added for D117 (additive: an older peer reads these as `Unknown`).
    /// In a request: any format, told from the file's header. Never in a plan.
    Auto,
    /// Bitwarden CSV.
    BitwardenCsv,
    /// 1Password 8 CSV.
    OnePasswordCsv,
    /// KeePassXC CSV.
    KeePassXcCsv,
    /// KeePass 2 "KeePass CSV (1.x)".
    KeePass2Csv,
    /// Firefox CSV.
    FirefoxCsv,
    /// A format from a newer peer, or none given (a plan from an older daemon).
    #[default]
    #[serde(other)]
    Unknown,
}

impl ImportFormat {
    /// The program's name, for people. `None` for [`Auto`](Self::Auto) and
    /// [`Unknown`](Self::Unknown).
    pub fn name(self) -> Option<&'static str> {
        Some(match self {
            Self::EdgeCsv => "Microsoft Edge",
            Self::AppleCsv => "Apple Passwords",
            Self::BitwardenCsv => "Bitwarden",
            Self::OnePasswordCsv => "1Password",
            Self::KeePassXcCsv => "KeePassXC",
            Self::KeePass2Csv => "KeePass 2",
            Self::FirefoxCsv => "Firefox",
            Self::Auto | Self::Unknown => return None,
        })
    }
}

/// An import plan (no secrets: titles, usernames, URLs and what will happen).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ImportPlanView {
    /// Plan id for [`Request::ImportApply`].
    pub plan_id: u64,
    /// Entries.
    pub entries: Vec<ImportEntryView>,
    // Added for the desktop item screens (Phase 3, wave B, additive).
    /// Data rows in the file.
    #[serde(default)]
    pub rows: u32,
    /// Rows not imported (core `NotImported`).
    #[serde(default)]
    pub not_imported: Vec<ImportSkippedRowView>,
    /// Columns that aren't imported, reported and ignored (rotation-agent §1.4).
    #[serde(default)]
    pub extra_columns: Vec<String>,
    /// The format found in the file's header (D117, additive; `Unknown` from an older daemon).
    #[serde(default)]
    pub format: ImportFormat,
}

/// A row the import leaves out (core `NotImported`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ImportSkippedRowView {
    /// Row number, header = 1.
    pub row: u32,
    /// Why, for people (e.g. "no password (passkey or federated sign-in)").
    pub reason: String,
    /// The row had a one-time-code seed, which is not imported either.
    #[serde(default)]
    pub had_otp: bool,
    /// The row had a note, which is not imported either.
    #[serde(default)]
    pub had_notes: bool,
    /// The row had custom fields, which are not imported either (D117, additive).
    #[serde(default)]
    pub had_fields: bool,
}

/// What to do with an entry whose key is in the vault with a different password (rotation-agent
/// §1.5, core `ConflictResolution`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ImportResolution {
    /// Keep the vault's password; the imported one goes to history (the default).
    #[default]
    KeepVault,
    /// Use the imported password; the vault's goes to history.
    Replace,
    /// Import as a separate item.
    KeepBoth,
    /// A resolution from a newer peer.
    #[serde(other)]
    Unknown,
}

/// One per-entry choice for [`Request::ImportResolve`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportChoice {
    /// [`ImportEntryView::index`].
    pub index: u32,
    /// The resolution (conflicts only).
    pub resolution: ImportResolution,
    /// With [`ImportResolution::KeepVault`]: also add the row's URLs to the vault item.
    #[serde(default)]
    pub add_urls: bool,
}

/// One planned entry.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ImportEntryView {
    /// Index in the file.
    pub index: u32,
    /// Title.
    pub title: String,
    /// Username.
    #[serde(default)]
    pub username: Option<String>,
    /// URL.
    #[serde(default)]
    pub url: Option<String>,
    /// "create", "update", "skip-duplicate", …
    pub action: String,
    /// Warnings for the user.
    #[serde(default)]
    pub warnings: Vec<String>,
    // Added for the desktop item screens (Phase 3, wave B, additive). `action` is `"create"`,
    // `"duplicate"` (same key and password in the vault: skipped, the vault item is queued) or
    // `"conflict"` (same key, different password: see `resolution`).
    /// Source rows merged into this entry (header = 1).
    #[serde(default)]
    pub rows: Vec<u32>,
    /// Duplicate / conflict: the vault item.
    #[serde(default)]
    pub vault_item: Option<String>,
    /// Duplicate / conflict: the vault item's title.
    #[serde(default)]
    pub vault_item_title: Option<String>,
    /// The row has a password ("password present"; never the password itself).
    #[serde(default)]
    pub password_present: bool,
    /// The row has a one-time-code seed.
    #[serde(default)]
    pub has_otp: bool,
    /// The row has a note.
    #[serde(default)]
    pub has_notes: bool,
    /// Conflict: the current resolution.
    #[serde(default)]
    pub resolution: Option<ImportResolution>,
    /// Conflict with [`ImportResolution::KeepVault`]: the row's URLs are added too.
    #[serde(default)]
    pub add_urls: bool,
    /// "Conflict in export" group (same key, different password, in the file).
    #[serde(default)]
    pub export_conflict_group: Option<u32>,
    /// Reuse group (same username and password on another registrable domain).
    #[serde(default)]
    pub reuse_group: Option<u32>,
    // Added for D117 (additive).
    /// The row has custom fields (stored as hidden ones).
    #[serde(default)]
    pub has_fields: bool,
    /// Archived in the source: a new item is created archived.
    #[serde(default)]
    pub archived: bool,
}

/// A device of the account.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceView {
    /// Device id.
    pub id: String,
    /// Name.
    pub name: String,
    /// Platform ("linux", "ios", …).
    pub platform: String,
    /// Created, ms since the epoch.
    #[serde(default)]
    pub created_ms: i64,
    /// Last seen, ms since the epoch.
    #[serde(default)]
    pub last_seen_ms: Option<i64>,
    /// This device.
    #[serde(default)]
    pub current: bool,
    /// Revoked, ms since the epoch (the list includes revoked devices, api.md §4.10).
    #[serde(default)]
    pub revoked_ms: Option<i64>,
    // Added for D74 (additive; `None` from an older server or daemon).
    /// Whether the device's key is a hardware (P-256: TPM, Secure Enclave, Keystore) key rather
    /// than a software (Ed25519) one.
    #[serde(default)]
    pub hardware_key: Option<bool>,
    /// The device key's fingerprint, `"1a2b 3c4d 5e6f 7a8b"`.
    #[serde(default)]
    pub key_fingerprint: Option<String>,
}

/// A registered security key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityKeyView {
    /// Key id.
    pub id: String,
    /// Label.
    pub label: String,
    /// Fingerprint as shown to the user (api.md §4.5, TM-R53).
    pub fingerprint: String,
    /// Registered, ms since the epoch.
    #[serde(default)]
    pub created_ms: i64,
    /// Model from the server's AAGUID allowlist (api.md §4.5).
    #[serde(default)]
    pub model: Option<String>,
    /// Last used, ms since the epoch.
    #[serde(default)]
    pub last_used_ms: Option<i64>,
    // Added for D77 (api.md §20.4; additive, `None` from an older server or daemon).
    /// The model's highest FIDO certification level (`L1` … `L3plus`).
    #[serde(default)]
    pub cert_level: Option<String>,
    /// The FIDO MDS BLOB number the key was checked against.
    #[serde(default)]
    pub mds_no: Option<u64>,
    /// A later compromise or `REVOKED` report for the model (api.md §20.3): "replace this key".
    #[serde(default)]
    pub mds_flag: Option<String>,
}

/// Daemon settings a client may read and change.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Settings {
    /// Lock policy; `None` in [`Request::SetSettings`] leaves it as it is.
    #[serde(default)]
    pub lock: Option<LockPolicy>,
    // Added for D63 (additive).
    /// D63: the Keyring vault (Secret Service) stays open from the first unlock until reboot;
    /// screen lock, suspend and the idle lock don't close it, an explicit Lock does. Off by default.
    /// Turning it on needs the master password again (it loosens D22 / TM-R47); turning it off
    /// takes effect at once. In [`Reply::Settings`]: `None` until the vault was unlocked once
    /// since the daemon started (the switch is stored encrypted under a key of the unlock), or from
    /// an older daemon. In [`Request::SetSettings`]: `None` leaves it as it is.
    #[serde(default)]
    pub keyring_until_reboot: Option<bool>,
    // Added for D64 (additive).
    /// D64: quick unlock survives restarts on this device (the setting "Require the master
    /// password after a restart" turned **off**): the PIN record lives in the data dir until the
    /// master password is due. Off by default. Turning it on needs the master password again and
    /// the owner connection; the record becomes persistent at once when the PIN comes with the
    /// request ([`Request::SetSettings`]'s `quick_unlock_pin`, after a master-password unlock),
    /// otherwise at the next master-password entry with the PIN.
    /// Turning it off deletes the persistent record at once. In [`Reply::Settings`]: `None` where
    /// quick unlock isn't available (no TPM) or from an older daemon. In
    /// [`Request::SetSettings`]: `None` leaves it as it is.
    #[serde(default)]
    pub quick_unlock_survives_restart: Option<bool>,
    // Added later (additive).
    /// D64, only in [`Reply::Settings`] (ignored in [`Request::SetSettings`]): whether the PIN
    /// record that survives restarts is sealed now (see
    /// [`SessionStatus::quick_unlock_restart_record`]). `None` where D64 isn't available.
    #[serde(default)]
    pub quick_unlock_restart_record: Option<bool>,
}

/// Recovery state (api.md §4.12).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RecoveryView {
    /// An open recovery of the account, as enrolled devices see it (`account.recovery` in sync).
    /// Only known while unlocked.
    #[serde(default)]
    pub account_pending: Option<PendingRecoveryView>,
    /// The recovery this device started, if any.
    #[serde(default)]
    pub own: Option<PendingRecoveryView>,
}

/// One open recovery.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingRecoveryView {
    /// Recovery id.
    pub recovery_id: String,
    /// `"pending"` or `"claimed"`.
    pub state: String,
    /// The node it was started from (`node_stable_id` or name), if known.
    #[serde(default)]
    pub node: Option<String>,
    /// The recovering device's name, if known.
    #[serde(default)]
    pub device_name: Option<String>,
    /// Earliest claim, ms since the epoch.
    pub not_before_ms: i64,
    /// Latest claim, ms since the epoch.
    pub claim_until_ms: i64,
}

/// The account head a fresh device verified first (crypto §5.3, D105 (h)); see
/// [`SessionStatus::first_head`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountHeadView {
    /// Head `seq`.
    pub seq: u64,
    /// Head `created_at_ms` (its writer's clock).
    pub created_at_ms: u64,
    /// The head's writer device: its name when the daemon knows it, else its id. Server-supplied
    /// when a name: clean it for display.
    pub writer_device: String,
    /// `user_key_epoch`.
    pub user_key_epoch: u32,
}

/// The account head served with a recovery claim (api.md §4.12, CR-3).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryHeadView {
    /// Head `seq`.
    pub seq: u64,
    /// Head `created_at_ms`.
    pub created_at_ms: u64,
    /// The head's writer device (id, or name when the daemon knows it).
    pub writer_device: String,
    /// `user_key_epoch`.
    pub user_key_epoch: u32,
    /// Finish before this, ms since the epoch.
    #[serde(default)]
    pub claim_until_ms: Option<i64>,
}

/// What a restore acknowledgement shows (api.md §5.2a, crypto §5.5 step 1).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreView {
    /// When the server was restored, ms since the epoch.
    #[serde(default)]
    pub restored_at_ms: Option<i64>,
    /// When the backup was taken, ms since the epoch.
    #[serde(default)]
    pub backup_ts_ms: Option<i64>,
    /// The server's (restored) account head seq.
    pub server_seq: u64,
    /// The server head's `created_at_ms`.
    #[serde(default)]
    pub server_created_at_ms: Option<i64>,
    /// The newest account seq this device saw (its HWM).
    pub device_seq: u64,
}

// --- events -------------------------------------------------------------------------------------

/// Pushed by the daemon. Never carries a secret.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Event {
    /// The session changed (any field of the status).
    StateChanged(SessionStatus),
    /// The vault locked; keys were wiped.
    Locked {
        /// Why.
        reason: LockReason,
    },
    /// The vault unlocked.
    Unlocked,
    /// The daemon needs an answer.
    Prompt(Prompt),
    /// A prompt was answered elsewhere, cancelled or timed out.
    PromptClosed {
        /// The prompt.
        prompt_id: u64,
    },
    /// Items changed (sync, another client).
    ItemsChanged,
    /// The server was restored from a backup (api.md §4.16).
    RestorePending,
    /// Fork detection fired (crypto OPEN-6): show the fingerprint screen.
    ForkSuspected,
    /// A recovery of the account started, changed or ended; ask [`Request::RecoveryStatus`].
    RecoveryChanged,
    /// A daemon module (Secret Service, ssh-agent) waits for the vault: show the unlock screen.
    UnlockRequested {
        /// Who waits, for the user ("Secret Service: firefox").
        reason: String,
    },
    /// Progress of [`Request::AddAttachment`] / [`Request::SaveAttachment`] (sent to the
    /// requesting connection only, see `audience`; a client matches its own `transfer_id`). At
    /// most a few per second.
    AttachmentProgress {
        /// The request's transfer id.
        transfer_id: u64,
        /// Plaintext bytes done.
        done: u64,
        /// Plaintext bytes in all.
        total: u64,
        // Added by the daemon item work (Phase 3, wave B, additive).
        /// Who gets the event: [`PromptAudience::Connection`] of the requesting connection
        /// (an older daemon: `All`).
        #[serde(default)]
        audience: PromptAudience,
    },
    // Added for D65 (additive).
    /// D65: the paired browser this connection authenticated as was removed; the daemon closes
    /// the connection right after. Sent to that connection only (`audience`).
    PairingRemoved {
        /// [`PromptAudience::Connection`] of the paired connection.
        audience: PromptAudience,
    },
    /// D65: the list of paired browsers changed (paired, removed, used), or the pairing
    /// cool-down started or ended: a Settings screen showing it asks
    /// [`Request::ListPairedBrowsers`] (and [`Request::PairingCooldown`]) again. Owner-agnostic,
    /// carries nothing.
    PairedBrowsersChanged,
    // Added for Phase 6 (additive).
    /// A rotation commit, or a sync that changed a queued item: ask [`Request::RotationQueue`]
    /// again.
    RotationChanged {
        /// Vault id.
        vault_id: String,
    },
    /// The health data changed (a HIBP check progressed, finished or failed): ask
    /// [`Request::HealthReport`] again.
    HealthUpdated {
        /// Vault id.
        vault_id: String,
        /// When the last full check finished.
        checked_at: Option<u64>,
        /// The check now.
        check: HealthCheckState,
    },
    /// [`Request::RotationOpen`]: the paired extension's connection (`audience`) asks for the
    /// open target (`rotation_current`). Carries nothing else.
    RotationOpen {
        /// [`PromptAudience::Connection`] of an authenticated paired connection.
        audience: PromptAudience,
    },
    // Added for Paste (D72, paste.md §8.1, additive).
    /// The paste list or the paste service's state changed: a UI showing pastes asks
    /// [`Request::PasteList`] again. `seq` is [`SessionStatus::paste_seq`] after the change (no ids,
    /// no content), so a UI that also follows the status refreshes once.
    PastesChanged {
        /// The change counter.
        seq: u64,
    },
    // Added for vault key rotation (additive).
    /// Progress of [`Request::RotateVaultKeys`] / [`Request::ConfirmKeyRotation`], to the
    /// requesting connection only.
    KeyRotationProgress {
        /// `attachments`, `items`, `committing` or `syncing`.
        stage: String,
        /// Done so far (for `committing`: the try number).
        done: u64,
        /// In all (0 when not counted).
        total: u64,
        /// [`PromptAudience::Connection`] of the requesting connection.
        #[serde(default)]
        audience: PromptAudience,
    },
}
