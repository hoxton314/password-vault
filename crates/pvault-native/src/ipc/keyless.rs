//! IPC views for the install policy and keyless mode (install-policy.md, crypto §26, api.md §19;
//! IP-4). All additive: an older daemon answers the new requests with
//! [`ErrorCode::Unsupported`](super::ErrorCode::Unsupported), an older UI never asks.
//!
//! Nothing here is secret except the typed approval code, which travels in a
//! [`SecretField`](super::SecretField) in the request. The code a **new** device shows comes back in
//! [`EnrolApprovalView::code`] to the connection that started the enrolment only (crypto §26.4: it
//! is shown on the new side only).

use serde::{Deserialize, Serialize};

/// The end of a [`PromptKind::VerifyUser`](super::PromptKind::VerifyUser) `purpose` that asks for
/// the device's PIN for the TPM approval key (crypto §26.5, §26.7; on Linux the same PIN as quick
/// unlock, §26.5.1). A UI that answers `VerifyUser` with the master password by default (the CLI)
/// answers these with the PIN.
pub const APPROVAL_PIN_HINT: &str = " (type your PIN)";

/// The account's security mode as this device acts on it (install-policy §1: keyless only when the
/// build, the signed record and the server all say so).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountModeView {
    /// Security keys (or the account isn't confirmed keyless).
    Keyed,
    /// No security keys: delayed actions, typed-code approvals, the approval key (crypto §26).
    Keyless,
    /// A value from a newer daemon.
    #[serde(other)]
    Unknown,
}

/// Why the mode shown may differ from what the server says (install-policy §1, crypto §26.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModeNoticeView {
    /// Nothing to say.
    None,
    /// The server and the signed record disagree: keyed behaviour, "account mode not confirmed".
    NotConfirmed,
    /// The server says keyless but this build doesn't allow it: keyed behaviour, a notice.
    RefusedByBuild,
    /// A value from a newer daemon.
    #[serde(other)]
    Unknown,
}

/// [`super::Request::AccountSecurity`]: what the banners and Settings → Security need in one call.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountSecurityView {
    /// The mode acted on.
    pub mode: AccountModeView,
    /// What to say about it.
    pub notice: ModeNoticeView,
    /// This build allows keyless mode (`PVAULT_POLICY_ALLOW_KEYLESS`; Strict: `false`). When
    /// `false`, no keyless flow is offered anywhere.
    pub build_allows_keyless: bool,
    /// The server allows keyless accounts (`min_security_keys = 0`), if it said.
    #[serde(default)]
    pub server_allows_keyless: Option<bool>,
    /// The account has fewer keys than the server's `min_security_keys` (banner, api §19).
    #[serde(default)]
    pub below_key_count: bool,
    /// Keys that don't meet the server's accepted-authenticator policy any more (banner, api §20.3).
    #[serde(default)]
    pub keys_below_authenticator_policy: bool,
    /// The account's delay for delayed actions (seconds), on a keyless account.
    #[serde(default)]
    pub action_delay_s: Option<u64>,
    /// This device has a TPM approval key (`ApprovalSignKP`, crypto §26.5).
    #[serde(default)]
    pub approval_key: bool,
    /// That key isn't pinned yet (an install from before IP-9, crypto §26.7): approvals ask for
    /// the master password until [`super::Request::ConfirmApprovalPin`] (or a first server-side
    /// approval or cancel with the PIN) confirms it (D101).
    #[serde(default)]
    pub approval_key_unconfirmed: bool,
    /// Delayed actions not yet ended (the banners).
    #[serde(default)]
    pub open_actions: Vec<ActionView>,
    /// Actions that ended in the last 7 days for a reason worth a notice (D89): cancelled because a
    /// security key was added (`end_reason = key_added`), or this device's claim that expired
    /// because this device was being removed (`frozen`). Each carries its [`ActionView::note`].
    #[serde(default)]
    pub ended_notices: Vec<ActionView>,
    /// Sign-ins waiting for an approval (keyless accounts; native hardware devices only).
    #[serde(default)]
    pub waiting_approvals: Vec<ApprovalView>,
    /// The client anchors were built with another policy than the server's installation
    /// (install-policy §4: an informational one-time notice).
    #[serde(default)]
    pub anchor_mismatch: bool,
    /// A device from before D90 that may still have two PINs (an approval key, a quick-unlock
    /// record, not yet unified): "Change PIN" also asks for the old quick-unlock PIN ("if it was
    /// different"), sent as [`super::Request::SetApprovalPin`]'s `current_quick` (crypto §26.5.1).
    #[serde(default)]
    pub pins_separate: bool,
    /// The account has security keys the signed key list doesn't hold yet (D88): show once
    /// "N security keys still need confirming on this device" with
    /// [`super::Request::ConfirmSecurityKeys`] (also true when only removed keys are stale).
    #[serde(default)]
    pub keys_unconfirmed: bool,
    /// How many of the account's keys this device still has to confirm by touch (D88 chain of
    /// trust: keys it neither registered, confirmed nor holds evidence for). One
    /// [`super::Request::ConfirmSecurityKeys`] confirms them all, one touch per key.
    #[serde(default)]
    pub keys_to_confirm: u32,
}

/// A sign-in waiting for an approval (api.md §19.3). Never the code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalView {
    /// Approval id.
    pub id: String,
    /// `enrol` (a new device) or `web_login` (the web viewer).
    pub kind: String,
    /// The new device's name.
    pub device_name: String,
    /// Its platform.
    pub platform: String,
    /// Its key fingerprint (`"1a2b 3c4d 5e6f 7a8b"`), to compare with the new device's screen.
    pub fingerprint: String,
    /// Where it asks from: the network address and, with the Tailscale gate, the node name
    /// (crypto §26.4, D86).
    pub peer: String,
    /// Created, ms since the epoch.
    pub created_ms: i64,
    /// Expires, ms since the epoch.
    pub expires_ms: i64,
    /// `waiting`, `approved`, `denied`, `expired`, `used`.
    pub state: String,
    /// This device's own network address as the server saw it, shown next to [`Self::peer`]
    /// (IP-9 weakness 4, D97); empty when the server did not say.
    #[serde(default)]
    pub viewer_peer: String,
    /// The peer warning to show, when the request comes from a network none of the account's
    /// devices has used (`pvault_core::client::APPROVAL_PEER_WARNING`).
    #[serde(default)]
    pub peer_warning: Option<String>,
}

/// A delayed action (api.md §19.2), with what this device may do about it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionView {
    /// Action id.
    pub id: String,
    /// Its kind (`revoke`, `mp_change`, `key_add`, …).
    pub kind: String,
    /// `pending`, `ready`, `applied`, `finished`, `cancelled`, `superseded`, `expired`.
    pub state: String,
    /// Started, ms since the epoch.
    pub started_ms: i64,
    /// Takes effect at, ms since the epoch.
    pub not_before_ms: i64,
    /// Claim kinds: the initiator must finish it by then.
    #[serde(default)]
    pub claim_until_ms: Option<i64>,
    /// The device that started it.
    pub started_by_name: String,
    /// Its platform.
    pub started_by_platform: String,
    /// This device started it.
    pub started_here: bool,
    /// What it does, in words ("remove device Laptop", "add security key YubiKey 5C (1a2b …)").
    pub summary: String,
    /// Whether this device may cancel it (crypto §26.3.2: the initiator or a device enrolled
    /// before it, also when it targets this device, D89; never while this device is frozen). The
    /// server decides; this only hides a button that would fail.
    pub can_cancel: bool,
    /// A claim kind this device started and may finish now (`ready`, and this device not frozen).
    #[serde(default)]
    pub can_finish: bool,
    /// Why it ended, as the server says (api.md §19.2, D89): `cancelled`, `key_added`,
    /// `superseded`, `target_gone`, `expired`, `frozen`, `applied`, `finished`. `None` while open.
    #[serde(default)]
    pub end_reason: Option<String>,
    /// One sentence to show with it, when its state needs explaining (D89): an open claim this
    /// device can't finish because a senior device is removing it; an action cancelled because a
    /// security key was added; a claim that expired because its device was being removed.
    #[serde(default)]
    pub note: Option<String>,
}

/// The signed account policy (install-policy §5) as the editor shows it: for each option the
/// compiled anchor, the record's value and the effective value. Times in seconds.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountPolicyView {
    /// The record's revision (0 = no record yet).
    pub revision: u64,
    /// The fields as the record holds them.
    pub record: AccountPolicyFields,
    /// The compiled anchors (the loosest each field may be).
    pub compiled: AccountPolicyFields,
    /// What applies now.
    pub effective: AccountPolicyFields,
    /// Loosening a field the record already tightened is possible from this build. `false` while
    /// loosening isn't available (only tightening is offered then).
    #[serde(default)]
    pub loosening_available: bool,
}

/// The editable fields of the signed account policy (install-policy §5). `None` = not set (the
/// compiled anchor applies).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountPolicyFields {
    /// Option 7: minimum master-password strength, bits (≥ 80).
    #[serde(default)]
    pub mp_min_bits: Option<u32>,
    /// Option 8a: master password again after, seconds.
    #[serde(default)]
    pub mp_max_age_s: Option<u64>,
    /// Option 19: idle lock, seconds.
    #[serde(default)]
    pub idle_lock_s: Option<u32>,
    /// Option 20: clipboard clear, seconds.
    #[serde(default)]
    pub clipboard_clear_s: Option<u32>,
    /// Option 21: mobile background lock, seconds.
    #[serde(default)]
    pub mobile_bg_lock_s: Option<u32>,
    /// Option 17: minimum quick-unlock PIN length.
    #[serde(default)]
    pub pin_min: Option<u32>,
    /// Option 18: wrong PINs before the quick-unlock record is wiped.
    #[serde(default)]
    pub pin_tries: Option<u32>,
    /// Option 11: `touch` or `touch_or_biometric`.
    #[serde(default)]
    pub approval: Option<String>,
    /// Option 16: `all`, `mobile_only` or `none`.
    #[serde(default)]
    pub quick_unlock: Option<String>,
    /// Option 12 forbidden.
    #[serde(default)]
    pub keyring_until_reboot_forbid: bool,
    /// Option 9 forbidden.
    #[serde(default)]
    pub persistent_quick_unlock_forbid: bool,
    /// Option 13 forbidden.
    #[serde(default)]
    pub ssh_session_confirm_forbid: bool,
    /// Options 36–39 switched off: `paste`, `ssh_agent`, `passkeys`, `fill_cards_ids`.
    #[serde(default)]
    pub features_off: Vec<String>,
}

/// A keyless enrolment's approval, shown on **this** (the new) device only (crypto §26.4).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrolApprovalView {
    /// The code to type on an enrolled device, `ABCD-EFGH`. Shown here only, never logged.
    pub code: String,
    /// Expires, ms since the epoch.
    pub expires_ms: i64,
    /// This device's key fingerprint as the server bound it.
    pub fingerprint: String,
    /// `waiting`, `approved`, `denied`, `expired`, `used`.
    pub state: String,
}
