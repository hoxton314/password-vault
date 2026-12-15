//! Install policy and keyless mode in the daemon (IP-4; install-policy.md, crypto §26, api.md §19).
//!
//! - **Mode.** [`DaemonBackend::effective_policy`]: core's `effective(compiled, remembered record,
//!   server meta, session)`. The account counts as keyless only when the build, the signed record and
//!   the server all say so; a Strict build never is (install-policy §1, §3.1).
//! - **Approvals** (crypto §26.4): the typed code, then the approval key's per-use check (the TPM
//!   PIN, typed in the daemon's own prompt) or, on a device without one, the master password.
//! - **Delayed actions** (crypto §26.3): listed for the banners; cancel with the same confirmation;
//!   `can_cancel` follows §26.3.2's seniority rule (the server decides; this only hides a button).
//! - **The approval key** ([`ApprovalKeys`], §26.5): made with a PIN, registered with row 66 (keyed:
//!   the `approval_key` step-up; keyless: the delayed `approval_key` action), PIN changes by
//!   `TPM2_ObjectChangeAuth`.
//! - **Platform attestation** (§26.11): [`DaemonBackend::tpm_attestation`] runs row 68, the
//!   activation and the certifies, fetching a firmware TPM's EK certificate from its vendor.
//! - **The signed account policy** (install-policy §5): read, vetted after every sync, written by the
//!   editor (tightening only while loosening has no way to carry its evidence).
//!
//! Nothing here runs on a Strict build's keyed account except [`Request::AccountSecurity`] (which
//! then reads only `/v1/meta` and `/v1/session`) and the account-policy editor (tightening).

use std::sync::Arc;

use pvault_core::client::{
    Action, ActionState, Approval as ServerApproval, ApprovalSigner, Attestation, Confirm,
    DeviceInfo, Error as ClientError, SignFuture, TpmActivation, TpmEvidence, frozen_here,
    may_cancel,
};
use pvault_core::device::ApprovalCode;
use pvault_core::encoding::{ActionId, ApprovalId, DeviceId, decode_b64url};
use pvault_core::policy::{
    AccountMode, AccountPolicy, Approval as ApprovalFactor, EffectivePolicy, ModeNotice,
    QuickUnlock, ServerAccount, ServerPolicy,
};
use pvault_core::secret::SecretString;
use pvault_native::ipc::{
    AccountModeView, AccountPolicyFields, AccountPolicyView, AccountSecurityView, ActionView,
    ApprovalView, ErrorCode, IpcError, ModeNoticeView, PromptAnswer, PromptKind,
    PromptUnlockMethod, Reply, SecretField,
};

use super::errors::{bad, ce, internal};
use super::local_tags::Tagged;
use super::seams::{ApprovalKeyError, ApprovalKeys};
use super::vault::Vault;
use super::{DaemonBackend, DaemonTransport};
use crate::daemon::Prompter;

/// D88: a keyless `key_add`'s registration (public data), kept until its action ends.
pub(crate) const KEY_ADD_PENDING: &str = "key-add.pending";

/// How long one PIN / master-password prompt stays up.
const PROMPT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);
/// Prompts per confirmation at most (wrong PINs, then a few master-password tries).
const MAX_ROUNDS: u32 = 6;

// --- views ---------------------------------------------------------------------------------------

fn mode_view(m: AccountMode) -> AccountModeView {
    match m {
        AccountMode::Keyed => AccountModeView::Keyed,
        AccountMode::Keyless => AccountModeView::Keyless,
    }
}

fn notice_view(n: ModeNotice) -> ModeNoticeView {
    match n {
        ModeNotice::None => ModeNoticeView::None,
        ModeNotice::NotConfirmed => ModeNoticeView::NotConfirmed,
        ModeNotice::RefusedByBuild => ModeNoticeView::RefusedByBuild,
    }
}

fn state_name(s: ActionState) -> &'static str {
    match s {
        ActionState::Pending => "pending",
        ActionState::Ready => "ready",
        ActionState::Applied => "applied",
        ActionState::Finished => "finished",
        ActionState::Cancelled => "cancelled",
        ActionState::Superseded => "superseded",
        ActionState::Expired => "expired",
        ActionState::Unknown => "unknown",
    }
}

/// Display text from the server's per-kind summary (names only; never secrets). The keys are
/// api §19.2's: `target_name` for the device or key an action is about, `model` and
/// `credential_fingerprint` for `key_add` (D100 F5).
fn summary_text(a: &Action) -> String {
    let s = |k: &str| {
        a.summary
            .get(k)
            .and_then(serde_json::Value::as_str)
            .map(pvault_native::ipc::text::clean)
    };
    let n = |k: &str| a.summary.get(k).and_then(serde_json::Value::as_u64);
    let hours = |secs: u64| {
        if secs.is_multiple_of(3600) {
            format!("{} h", secs / 3600)
        } else {
            format!("{} min", secs / 60)
        }
    };
    match a.kind_name.as_str() {
        "revoke" => format!(
            "remove device {}",
            s("target_name").unwrap_or_else(|| "?".into())
        ),
        "key_add" => format!(
            "add security key {}{}",
            s("model").unwrap_or_else(|| "?".into()),
            s("credential_fingerprint")
                .map(|f| format!(" ({f})"))
                .unwrap_or_default()
        ),
        "device_key" => format!(
            "change the device key of {}",
            s("target_name").unwrap_or_else(|| "?".into())
        ),
        "approval_key" => format!(
            "register an approval key for {}",
            s("target_name").unwrap_or_else(|| "?".into())
        ),
        "delay_lower" => format!(
            "lower the delay to {}",
            n("action_delay_s").map_or_else(|| "?".into(), hours)
        ),
        "policy" => match n("mp_max_age_s") {
            Some(v) => format!("master password every {}", hours(v)),
            None => "loosen the account policy".into(),
        },
        "mp_change" => "change the master password".into(),
        "kit_regen" => "make a new recovery kit".into(),
        "rotate_keys" => "rotate the account keys".into(),
        "restore" => "restore the vault from a backup".into(),
        "reanchor" => "re-anchor a vault".into(),
        other => pvault_native::ipc::text::clean(other),
    }
}

/// Whether a claim kind this device just started is to be finished in the same operation: with
/// delay 0 the start answers `ready` at once (crypto §26.3 "Delay 0"), and the daemon arms the claim
/// and carries on instead of asking the user to come back (orchestrator, D89 round 2).
pub(crate) fn finish_at_once(a: &Action, me: &DeviceId) -> bool {
    a.state == ActionState::Ready && a.is_claim() && a.started_by.device_id == *me
}

/// The sentence that explains an action's state when it needs one (D89).
fn state_note(a: &Action, started_here: bool, frozen: bool) -> Option<String> {
    if a.is_open() {
        return (started_here && frozen && a.is_claim()).then(|| {
            "An older device is removing this device, so this device can't finish this change; it \
             expires unless the removal is cancelled first."
                .to_owned()
        });
    }
    match a.end_reason.as_deref() {
        Some("key_added") => Some(
            "Cancelled because a security key was added to the account. Start it again if you \
             still want it (it now needs the key)."
                .to_owned(),
        ),
        Some("frozen") if started_here => Some(
            "Expired: an older device was removing this device, so it couldn't finish this change."
                .to_owned(),
        ),
        Some("frozen") => Some(
            "Expired: an older device was removing the device that started it, so that device \
             couldn't finish it."
                .to_owned(),
        ),
        _ => None,
    }
}

/// [`action_view_in`] for an action this device just started (no list: not frozen, as the server
/// refuses a frozen device's start).
pub(crate) fn action_view(a: &Action, me: &DeviceId) -> ActionView {
    action_view_in(a, me, std::slice::from_ref(a), &[])
}

/// An action as the banners show it, with the account's `list` of actions and `devices` for the
/// freezing and cancel rules (`pvault_core::client::{frozen_here, may_cancel}`, as the server).
pub(crate) fn action_view_in(
    a: &Action,
    me: &DeviceId,
    list: &[Action],
    devices: &[DeviceInfo],
) -> ActionView {
    let started_here = a.started_by.device_id == *me;
    let frozen = frozen_here(list, devices, me);
    ActionView {
        id: a.action_id.to_b64url(),
        kind: a.kind_name.clone(),
        state: state_name(a.state).into(),
        started_ms: a.started_at,
        not_before_ms: a.not_before,
        claim_until_ms: a.claim_until,
        started_by_name: pvault_native::ipc::text::clean(&a.started_by.name),
        started_by_platform: pvault_native::ipc::text::clean(&a.started_by.platform),
        started_here,
        summary: summary_text(a),
        can_cancel: may_cancel(a, list, devices, me),
        can_finish: started_here && a.is_claim() && a.state == ActionState::Ready && !frozen,
        end_reason: a.end_reason.as_deref().map(pvault_native::ipc::text::clean),
        note: state_note(a, started_here, frozen),
    }
}

fn now_ms_i64() -> i64 {
    i64::try_from(super::vault::now_ms()).unwrap_or(i64::MAX)
}

/// The ended actions worth a notice (D89, `pvault_core::client::ended_notices`): cancelled because
/// a security key was added, and this device's own claims that expired because it was frozen,
/// ended within the last 7 days.
pub(crate) fn ended_notices_of(
    list: &[Action],
    me: &DeviceId,
    devices: &[DeviceInfo],
    now_ms: i64,
) -> Vec<ActionView> {
    pvault_core::client::ended_notices(list, me, now_ms)
        .into_iter()
        .map(|a| action_view_in(a, me, list, devices))
        .collect()
}

fn approval_view(a: &ServerApproval) -> ApprovalView {
    let clean = pvault_native::ipc::text::clean;
    ApprovalView {
        id: a.approval_id.to_b64url(),
        kind: clean(&a.kind),
        device_name: clean(&a.device.name),
        platform: clean(&a.device.platform),
        fingerprint: clean(&a.device.fingerprint),
        peer: clean(&a.peer),
        created_ms: a.created_at,
        expires_ms: a.expires_at,
        state: serde_json::to_value(a.state)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_else(|| "unknown".into()),
        viewer_peer: a.viewer_peer.as_deref().map(clean).unwrap_or_default(),
        peer_warning: a.peer_warning().map(str::to_owned),
    }
}

/// What the PIN (or master password) approves in [`Request::ApproveSignIn`]'s prompt (IP-9
/// review L2/M1, D94): the network address the server saw first, then what the new device says
/// about itself (its own claim, so labelled as such), and its fingerprint.
///
/// [`Request::ApproveSignIn`]: pvault_native::ipc::Request::ApproveSignIn
pub(crate) fn approve_purpose(a: &ServerApproval) -> String {
    let clean = pvault_native::ipc::text::clean;
    let or_unknown = |s: String| if s.is_empty() { "unknown".into() } else { s };
    let mut s = format!(
        "approve a new sign-in to your account from network address {} — device \"{}\" ({}), \
         as reported by the new device, fingerprint {}. Approve only a device you are setting up \
         yourself right now",
        or_unknown(clean(&a.peer)),
        clean(&a.device.name),
        or_unknown(clean(&a.device.platform)),
        or_unknown(clean(&a.device.fingerprint)),
    );
    // IP-9 weakness 4 (D97): a request from a network none of the account's devices has used.
    if let Some(w) = a.peer_warning() {
        s += ". ";
        s += w.trim_end_matches('.');
    }
    s
}

/// What the PIN (or master password) cancels in [`Request::CancelAction`]'s prompt (IP-9 review
/// L2/M1): the change, who started it, and its target.
///
/// [`Request::CancelAction`]: pvault_native::ipc::Request::CancelAction
pub(crate) fn cancel_purpose(a: &Action) -> String {
    let clean = pvault_native::ipc::text::clean;
    format!(
        "cancel the pending account change \"{}\", started by {} ({})",
        summary_text(a),
        clean(&a.started_by.name),
        clean(&a.started_by.platform),
    )
}

/// The prompt's purpose phrase, asking for the device's PIN when that is what it asks for (the
/// hint tells a UI that answers with the master password by default to answer with the PIN).
fn with_pin_hint(purpose: &str, pin: bool) -> String {
    if pin {
        format!("{purpose}{}", pvault_native::ipc::APPROVAL_PIN_HINT)
    } else {
        purpose.to_owned()
    }
}

/// What a D46 approval is for, as a phrase after "to" in the PIN prompt (crypto §26.7): the same
/// facts the touch prompt shows (requester text is the requester's, cleaned).
pub(crate) fn describe(kind: &PromptKind) -> String {
    let c = pvault_native::ipc::text::clean;
    match kind {
        PromptKind::ApproveSshUse {
            key_name,
            client,
            fingerprint,
            purpose,
            forwarded,
            ..
        } => {
            let mut s = format!("let {} use ssh key \"{}\"", c(client), c(key_name));
            if !fingerprint.is_empty() {
                s.push_str(&format!(" ({})", c(fingerprint)));
            }
            if !purpose.is_empty() {
                s.push_str(&format!(" for {}", c(purpose)));
            }
            if *forwarded {
                s.push_str(" over a forwarded agent");
            }
            s
        }
        PromptKind::ApproveSecretAccess { app, item_title } => {
            format!(
                "let {} read the keyring secret \"{}\"",
                c(app),
                c(item_title)
            )
        }
        PromptKind::ApproveRelease {
            what,
            item_title,
            requester,
        } => {
            if item_title.is_empty() {
                format!("give {} to {}", c(what), c(requester))
            } else {
                format!(
                    "give {} of \"{}\" to {}",
                    c(what),
                    c(item_title),
                    c(requester)
                )
            }
        }
        PromptKind::TouchSecurityKey { purpose, .. } => c(purpose),
        PromptKind::PairBrowser { label, .. } => format!("pair the browser extension {}", c(label)),
        _ => "approve this request".into(),
    }
}

/// The record's fields as the editor sees them.
pub(crate) fn fields_of(p: &AccountPolicy) -> AccountPolicyFields {
    AccountPolicyFields {
        mp_min_bits: p.mp_min_bits,
        mp_max_age_s: p.mp_max_age_s,
        idle_lock_s: p.idle_lock_s,
        clipboard_clear_s: p.clipboard_clear_s,
        mobile_bg_lock_s: p.mobile_bg_lock_s,
        pin_min: p.pin_min,
        pin_tries: p.pin_tries,
        approval: p.approval.map(|a| a.as_str().to_owned()),
        quick_unlock: p.quick_unlock.map(|q| q.as_str().to_owned()),
        keyring_until_reboot_forbid: p.keyring_until_reboot_forbid,
        persistent_quick_unlock_forbid: p.persistent_quick_unlock_forbid,
        ssh_session_confirm_forbid: p.ssh_session_confirm_forbid,
        features_off: p
            .features_off
            .iter()
            .map(|f| f.as_str().to_owned())
            .collect(),
    }
}

/// The compiled anchors / an effective policy as editor fields (`Some` everywhere).
fn fields_of_effective(e: &EffectivePolicy) -> AccountPolicyFields {
    let mut off = Vec::new();
    for (on, name) in [
        (e.ssh_agent, "ssh_agent"),
        (e.passkeys, "passkeys"),
        (e.fill_cards_ids, "fill_cards_ids"),
        (e.paste, "paste"),
    ] {
        if !on {
            off.push(name.to_owned());
        }
    }
    use pvault_core::policy::Permit;
    AccountPolicyFields {
        mp_min_bits: Some(e.mp_min_bits),
        mp_max_age_s: Some(e.mp_max_age_s),
        idle_lock_s: Some(e.idle_lock_s),
        clipboard_clear_s: Some(e.clipboard_clear_s),
        mobile_bg_lock_s: Some(e.mobile_bg_lock_s),
        pin_min: Some(e.pin_min),
        pin_tries: Some(e.pin_tries),
        approval: Some(e.approval.as_str().to_owned()),
        quick_unlock: Some(e.quick_unlock.as_str().to_owned()),
        keyring_until_reboot_forbid: e.keyring_until_reboot == Permit::Forbid,
        persistent_quick_unlock_forbid: e.persistent_quick_unlock == Permit::Forbid,
        ssh_session_confirm_forbid: e.ssh_session_confirm == Permit::Forbid,
        features_off: off,
    }
}

/// Editor fields → a record's fields (validated; unknown words refused). `security_mode` and the
/// chain fields are not the editor's: they are copied from `base`.
pub(crate) fn record_from(
    f: &AccountPolicyFields,
    base: Option<&AccountPolicy>,
) -> Result<AccountPolicy, IpcError> {
    use pvault_core::policy::Feature;
    let mut p = base.cloned().unwrap_or_default();
    p.mp_min_bits = f.mp_min_bits;
    p.mp_max_age_s = f.mp_max_age_s;
    p.idle_lock_s = f.idle_lock_s;
    p.clipboard_clear_s = f.clipboard_clear_s;
    p.mobile_bg_lock_s = f.mobile_bg_lock_s;
    p.pin_min = f.pin_min;
    p.pin_tries = f.pin_tries;
    p.approval = match f.approval.as_deref() {
        None => None,
        Some(s) => Some(ApprovalFactor::parse(s).ok_or_else(|| bad("approval: unknown value"))?),
    };
    p.quick_unlock = match f.quick_unlock.as_deref() {
        None => None,
        Some(s) => Some(QuickUnlock::parse(s).ok_or_else(|| bad("quick_unlock: unknown value"))?),
    };
    p.keyring_until_reboot_forbid = f.keyring_until_reboot_forbid;
    p.persistent_quick_unlock_forbid = f.persistent_quick_unlock_forbid;
    p.ssh_session_confirm_forbid = f.ssh_session_confirm_forbid;
    p.features_off.clear();
    for name in &f.features_off {
        let feat = match name.as_str() {
            "ssh_agent" => Feature::SshAgent,
            "passkeys" => Feature::Passkeys,
            "fill_cards_ids" => Feature::FillCardsIds,
            "paste" => Feature::Paste,
            _ => return Err(bad("features_off: unknown feature")),
        };
        p.features_off.insert(feat);
    }
    if p.mp_min_bits.is_some_and(|b| b < 80) {
        return Err(bad("mp_min_bits: at least 80 (D79)"));
    }
    // `loosened_by_action` stays as the base has it: a tightening keeps the evidence of the
    // loosening it builds on (review IP-4 2nd #1); a new loosening sets its own.
    Ok(p)
}

// --- the approval key as core's `ApprovalSigner` --------------------------------------------------

/// The stored (or staged) TPM approval key with the PIN the user just typed: each signature is the
/// TPM's PIN check (crypto §26.5).
pub(crate) struct PinSigner {
    keys: Arc<dyn ApprovalKeys>,
    pin: SecretString,
    public: [u8; 65],
    staged: bool,
}

impl PinSigner {
    pub(crate) fn new(
        keys: Arc<dyn ApprovalKeys>,
        pin: SecretString,
        public: [u8; 65],
        staged: bool,
    ) -> Self {
        Self {
            keys,
            pin,
            public,
            staged,
        }
    }
}

impl ApprovalSigner for PinSigner {
    fn public_key(&self) -> [u8; 65] {
        self.public
    }

    fn sign_async<'a>(&'a self, message: &'a [u8]) -> SignFuture<'a> {
        Box::pin(async move {
            let r = if self.staged {
                self.keys.sign_staged(message, &self.pin)
            } else {
                self.keys.sign(message, &self.pin)
            };
            let sig = r.map_err(|e| match e {
                ApprovalKeyError::WrongPin {
                    tries_left: Some(n),
                } => ClientError::Signer(format!("approval_pin_wrong:{n}")),
                e => ClientError::Signer(approval_code(&e).into()),
            })?;
            // IP-9 review H1: only a signature under `public` leaves, so a call the server
            // accepted proves `public` is the key it registered (the pin after a confirmation).
            let ok = pvault_core::device::P256PublicKey::from_sec1_uncompressed(&self.public)
                .is_ok_and(|pk| pk.verify(message, &sig).is_ok());
            if !ok {
                return Err(ClientError::Signer("approval_key_mismatch".into()));
            }
            Ok(sig)
        })
    }
}

/// How far this device trusts its stored approval key (IP-9 review H1, crypto §26.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyTrust {
    /// No approval key (or none the TPM still loads).
    NoKey,
    /// The stored key is the one pinned when the server registered it (`KEK`-tagged
    /// [`super::local_tags::APPROVAL_PIN`]).
    Pinned([u8; 65]),
    /// A stored key not pinned (an install from before IP-9, or a file that isn't the pinned
    /// key): good for calls the server checks, never for a local check (D46).
    Unconfirmed([u8; 65]),
}

/// A short machine code for an approval-key error (carried through core's `Signer` error).
fn approval_code(e: &ApprovalKeyError) -> &'static str {
    match e {
        ApprovalKeyError::Unavailable => "approval_key_unavailable",
        ApprovalKeyError::Missing => "approval_key_missing",
        ApprovalKeyError::WrongPin { .. } => "approval_pin_wrong",
        ApprovalKeyError::LockedOut => "approval_pin_locked_out",
        ApprovalKeyError::PinFormat => "approval_pin_format",
        ApprovalKeyError::Unusable => "approval_key_unusable",
        ApprovalKeyError::Platform(_) => "approval_key_platform",
    }
}

pub(crate) fn approval_ipc(e: ApprovalKeyError) -> IpcError {
    if let ApprovalKeyError::WrongPin { tries_left } = e {
        return IpcError::new(ErrorCode::WrongCredentials, wrong_pin_text(tries_left));
    }
    let code = match &e {
        ApprovalKeyError::WrongPin { .. } => ErrorCode::WrongCredentials,
        ApprovalKeyError::PinFormat => ErrorCode::BadRequest,
        ApprovalKeyError::Unavailable | ApprovalKeyError::Missing => ErrorCode::NotFound,
        ApprovalKeyError::LockedOut => ErrorCode::MasterPasswordRequired,
        _ => ErrorCode::Internal,
    };
    IpcError::new(code, e.to_string())
}

/// What the user confirmed with.
pub(crate) enum Confirmed {
    /// The device's PIN (a signer that signs with the approval key).
    Pin(PinSigner),
    /// The master password, checked locally; core sends `AuthKey`.
    MasterPassword,
}

impl Confirmed {
    pub(crate) fn as_confirm(&self) -> Confirm<'_> {
        match self {
            Self::Pin(s) => Confirm::ApprovalKey(s),
            Self::MasterPassword => Confirm::MasterPassword,
        }
    }
}

/// The state of one confirmation across wrong answers ([`DaemonBackend::ask_confirmation`]).
#[derive(Default)]
pub(crate) struct ConfirmLoop {
    error: Option<String>,
    tries_left: Option<u32>,
    use_mp: bool,
    mp_wrong: u32,
    rounds: u32,
}

impl ConfirmLoop {
    /// Whether the call's error was a wrong or locked-out PIN: then ask again.
    pub(crate) fn retry(&mut self, e: &ClientError) -> bool {
        match pin_retry(e) {
            Some((msg, left)) => {
                if matches!(e, ClientError::Signer(m) if m == "approval_pin_locked_out") {
                    self.use_mp = true;
                }
                self.error = Some(msg);
                self.tries_left = left;
                true
            }
            None => false,
        }
    }
}

/// The text for a wrong PIN at the approval key, with how many tries the TPM allows before its
/// lockout (one PIN, crypto §26.5.1: never "approval PIN").
pub(crate) fn wrong_pin_text(tries_left: Option<u32>) -> String {
    match tries_left {
        Some(n) => format!("Wrong PIN. {n} more wrong PINs before the TPM locks out for a while."),
        None => "Wrong PIN.".into(),
    }
}

/// The keyless D46 approval's rounds ([`DaemonBackend::approve_keyless`]): the PIN until the TPM
/// locks out, then the master password with at most 3 wrong tries (crypto §26.5.1, §26.7).
#[derive(Debug, Default)]
pub(crate) struct KeylessApproval {
    /// The TPM locked out: the master password is asked instead.
    pub(crate) use_mp: bool,
    mp_wrong: u32,
}

/// What [`KeylessApproval`] does after an answer.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ApprovalNext {
    /// Approved.
    Done,
    /// Ask again, with this error (and the TPM's tries left, if it says).
    Ask(String, Option<u32>),
}

impl KeylessApproval {
    /// After the approval key signed (or refused) with the typed PIN.
    pub(crate) fn signed(
        &mut self,
        r: Result<(), ApprovalKeyError>,
    ) -> Result<ApprovalNext, IpcError> {
        match r {
            Ok(()) => Ok(ApprovalNext::Done),
            Err(ApprovalKeyError::WrongPin { tries_left }) => {
                Ok(ApprovalNext::Ask(wrong_pin_text(tries_left), tries_left))
            }
            Err(ApprovalKeyError::LockedOut) => {
                self.use_mp = true;
                Ok(ApprovalNext::Ask(LOCKED_OUT_TEXT.into(), None))
            }
            Err(e) => Err(approval_ipc(e)),
        }
    }

    /// After the master password was checked (only once the TPM locked out).
    pub(crate) fn mp_checked(&mut self, r: Result<(), IpcError>) -> Result<ApprovalNext, IpcError> {
        match r {
            Ok(()) => Ok(ApprovalNext::Done),
            Err(e) if e.code == ErrorCode::WrongCredentials => {
                self.mp_wrong += 1;
                if self.mp_wrong >= 3 {
                    return Err(e);
                }
                Ok(ApprovalNext::Ask("Wrong master password.".into(), None))
            }
            Err(e) => Err(e),
        }
    }
}

/// The text of a local approval while the device's approval key isn't confirmed yet (IP-9
/// review H1, crypto §26.7).
pub(crate) const UNCONFIRMED_TEXT: &str = "This device's PIN isn't confirmed with the server yet: \
     type the master password. The PIN is confirmed the next time you approve a sign-in or cancel \
     an account change with it.";

/// The text once the TPM's lockout is on: both quick unlock and approvals fall back to the master
/// password (crypto §26.5.1).
pub(crate) const LOCKED_OUT_TEXT: &str =
    "Too many wrong PINs: the TPM is locked out for now. Use the master password.";

/// Whether a core error is a wrong or locked-out PIN (re-ask): its text and the tries
/// left; `None` for any other error.
fn pin_retry(e: &ClientError) -> Option<(String, Option<u32>)> {
    match e {
        ClientError::Signer(m) if m == "approval_pin_wrong" => Some((wrong_pin_text(None), None)),
        ClientError::Signer(m) if m.starts_with("approval_pin_wrong:") => {
            let n = m["approval_pin_wrong:".len()..].parse().ok();
            Some((wrong_pin_text(n), n))
        }
        ClientError::Signer(m) if m == "approval_pin_locked_out" => {
            Some((LOCKED_OUT_TEXT.into(), None))
        }
        _ => None,
    }
}

impl<T: DaemonTransport> DaemonBackend<T> {
    /// This device's approval keys (the TPM's, or none).
    pub(crate) fn approval_keys(&self) -> Arc<dyn ApprovalKeys> {
        self.approval
            .get()
            .cloned()
            .unwrap_or_else(|| Arc::new(super::NoApprovalKeys))
    }

    /// The policy to apply now (module docs). Reads `/v1/meta` and `/v1/session`; a failure of
    /// either counts as "the server didn't say".
    pub(crate) async fn effective_policy(
        &self,
        vault: &Vault<T>,
    ) -> (EffectivePolicy, Option<ServerPolicy>, Option<ServerAccount>) {
        let c = vault.client().await;
        let server = c.meta().await.ok().and_then(|m| m.policy);
        let account = c.session_info().await.ok().map(|s| s.policy);
        let e = c.effective_policy(server.as_ref(), account.as_ref());
        *self.server_policy.lock().unwrap_or_else(|p| p.into_inner()) = (server.clone(), account);
        let account = self
            .server_policy
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .1;
        if !e.ignored.is_empty() {
            tracing::warn!(fields = ?e.ignored, "account policy fields not applied (looser than this build, or malformed)");
        }
        (e, server, account)
    }

    /// [`Request::AccountSecurity`](pvault_native::ipc::Request::AccountSecurity).
    pub(crate) async fn account_security(
        &self,
        vault: &Vault<T>,
    ) -> Result<AccountSecurityView, IpcError> {
        let (e, server, account) = self.effective_policy(vault).await;
        let account = account.unwrap_or_default();
        let mut open_actions = Vec::new();
        let mut ended_notices = Vec::new();
        let mut waiting = Vec::new();
        let mut pending_key: Option<(serde_json::Value, [u8; 16])> = None;
        // Keyless, or a keyless mode not confirmed yet (review IP-4 #11): show what is open, so a
        // device whose record lags still sees and can cancel the actions.
        let look = pvault_core::policy::COMPILED.allow_keyless
            && (e.is_keyless()
                || e.mode_notice == ModeNotice::NotConfirmed
                || self.approval_keys().pending_public_key().is_some());
        if look {
            let mut c = vault.client().await;
            let me = c.device_state().device_id;
            let devices = c.devices().await.unwrap_or_default();
            match c.actions(false).await {
                Ok(list) => {
                    drop(c);
                    Box::pin(self.settle_pending_approval_key(vault, &list, &me, e.is_keyless()))
                        .await;
                    c = vault.client().await;
                    pending_key = Self::settle_pending_key_add(vault.store(), &list);
                    open_actions = list
                        .iter()
                        .filter(|a| a.is_open())
                        .map(|a| action_view_in(a, &me, &list, &devices))
                        .collect();
                    ended_notices = ended_notices_of(&list, &me, &devices, now_ms_i64());
                }
                Err(err) => tracing::info!(code = err.code(), "actions not read"),
            }
            match c.approvals().await {
                Ok(list) => waiting = list.iter().map(approval_view).collect(),
                Err(err) => tracing::info!(code = err.code(), "approvals not read"),
            }
        }
        if let Some((cred, action)) = pending_key {
            // The applied action is the entry's evidence (D88 chain of trust).
            Box::pin(self.record_registered_key(vault, &cred, Some(action))).await;
        }
        // D88: keys the server lists that the signed list doesn't hold yet, or entries the list
        // holds as active that the server no longer lists (the backfill banner). A listed key this
        // device doesn't trust (D88 chain of trust) counts as unconfirmed too.
        let (keys_unconfirmed, keys_to_confirm) = {
            let mut c = vault.client().await;
            let known = c
                .remembered_account_policy()
                .ok()
                .flatten()
                .map(|p| p.security_keys)
                .unwrap_or_default();
            let trusted = Box::pin(super::trusted_keys::trusted_entries(
                vault.store(),
                &mut c,
                &known,
            ))
            .await;
            match c.security_keys().await {
                Ok(list) => {
                    let to_confirm = list
                        .iter()
                        .filter(|k| !trusted.contains_key(&k.credential_id))
                        .count();
                    let gone = known.iter().any(|(id, e)| {
                        e.removed_at_ms.is_none() && !list.iter().any(|k| &k.credential_id == id)
                    });
                    (
                        to_confirm > 0 || gone,
                        u32::try_from(to_confirm).unwrap_or(u32::MAX),
                    )
                }
                Err(e) => {
                    tracing::info!(code = e.code(), "security keys not read");
                    (false, 0)
                }
            }
        };
        // Crypto §26.6: the initiator of an applied `key_add` writes `security_mode = keyed`.
        if pvault_core::policy::COMPILED.allow_keyless {
            Box::pin(self.confirm_keyed_mode(vault, &account)).await;
        }
        let anchor_mismatch = server.as_ref().is_some_and(|s| {
            pvault_core::policy::COMPILED.anchor_differs(s.client_anchor_sha256.as_deref())
        });
        // A device from before D90 with two PINs: "Change PIN" asks for both (crypto §26.5.1).
        let pins_separate = self.pins_separate();
        Ok(AccountSecurityView {
            mode: mode_view(e.mode),
            notice: notice_view(e.mode_notice),
            build_allows_keyless: pvault_core::policy::COMPILED.allow_keyless,
            server_allows_keyless: server.as_ref().and_then(|s| s.keyless_allowed),
            below_key_count: account.below_key_count,
            keys_below_authenticator_policy: account.keys_below_authenticator_policy,
            action_delay_s: account.action_delay_s,
            approval_key: self.approval_keys().public_key().is_some(),
            approval_key_unconfirmed: matches!(
                self.approval_key_trust(vault),
                KeyTrust::Unconfirmed(_)
            ),
            open_actions,
            ended_notices,
            waiting_approvals: waiting,
            anchor_mismatch,
            pins_separate,
            keys_unconfirmed,
            keys_to_confirm,
        })
    }

    /// D88: a keyless `key_add` this device started: its registration once the action is applied
    /// (to record), nothing (and the file goes) when it ended otherwise.
    ///
    /// IP-9 review M3: the file is `KEK`-tagged ([`super::local_tags`]); one that fails the check is
    /// deleted unread. The registration is recorded only if the applied action vouches for it (its
    /// target is the credential and its `public_key_sha256` the key's, core `action_vouches`).
    fn settle_pending_key_add(
        store: &super::Store,
        all: &[Action],
    ) -> Option<(serde_json::Value, [u8; 16])> {
        let done = || {
            if let Err(e) = store.remove_data_file(KEY_ADD_PENDING) {
                tracing::warn!(error = %e, "the pending key-add file wasn't deleted");
            }
        };
        let raw = match store.load_tagged(KEY_ADD_PENDING).ok()? {
            Tagged::Valid(raw) => raw,
            Tagged::Refused(why) => {
                tracing::warn!(reason = why, "the pending key-add file is refused");
                done();
                return None;
            }
            Tagged::Absent | Tagged::Locked => return None,
        };
        let v: serde_json::Value = serde_json::from_slice(&raw).ok()?;
        let id = v.get("action_id")?.as_str()?.to_owned();
        let a = all.iter().find(|a| a.action_id.to_b64url() == id)?;
        match a.state {
            ActionState::Applied | ActionState::Finished => {
                done();
                let credential = v.get("credential").cloned()?;
                let ev = *a.action_id.as_bytes();
                let found = pvault_core::client::registered_keys(std::slice::from_ref(&credential));
                let vouched = !found.is_empty()
                    && found.iter().all(|(cred_id, aaguid, cose)| {
                        let entry = pvault_core::policy::KeyEntry {
                            public_key: cose.clone(),
                            aaguid: *aaguid,
                            added_at_ms: 0,
                            added_by: [0; 16],
                            removed_at_ms: None,
                            evidence: None,
                            removed_evidence: None,
                        };
                        pvault_core::client::action_vouches(a, &ev, cred_id, &entry)
                    });
                if !vouched {
                    tracing::warn!(
                        "the pending key-add doesn't match its applied action; not recorded"
                    );
                    return None;
                }
                Some((credential, ev))
            }
            ActionState::Cancelled | ActionState::Superseded | ActionState::Expired => {
                done();
                None
            }
            _ => None,
        }
    }

    /// A pending approval key (keyless row 66): promoted when its `approval_key` action is
    /// applied, dropped when it ended otherwise (crypto §26.3).
    ///
    /// IP-9 review H1: promoted only if the pending key is the one the action registered (its
    /// `approval_pk`); it is then pinned, and the one-PIN state follows it (review L4).
    async fn settle_pending_approval_key(
        &self,
        vault: &Vault<T>,
        all: &[Action],
        me: &DeviceId,
        keyless: bool,
    ) {
        let keys = self.approval_keys();
        if keys.pending_public_key().is_none() {
            return;
        }
        let latest = all
            .iter()
            .filter(|a| a.kind_name == "approval_key" && a.started_by.device_id == *me)
            .max_by_key(|a| a.started_at);
        match latest.map(|a| a.state) {
            Some(ActionState::Applied | ActionState::Finished) => {
                let registered = latest
                    .and_then(|a| a.summary.get("approval_pk"))
                    .and_then(serde_json::Value::as_str)
                    .and_then(|s| pvault_core::encoding::decode_b64url_array::<65>(s).ok());
                let Some(pk) = registered else {
                    tracing::warn!("the applied approval key action names no key; not stored");
                    return;
                };
                match keys.promote(&pk) {
                    Ok(()) => {
                        self.pin_approval_key(vault, &pk);
                        self.after_promoted_approval_key(vault, keyless).await;
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "the applied approval key wasn't stored");
                    }
                }
            }
            Some(ActionState::Cancelled | ActionState::Superseded | ActionState::Expired) => {
                keys.drop_pending();
            }
            _ => {}
        }
    }

    /// Crypto §26.6: after a keyless `key_add` this device started is applied (the server says
    /// keyed and the account has keys), the signed record still saying keyless gets
    /// `security_mode = keyed` (a tightening: no evidence needed).
    async fn confirm_keyed_mode(&self, vault: &Vault<T>, account: &ServerAccount) {
        use pvault_core::policy::{SecurityMode, ServerMode};
        if account.account_mode != Some(ServerMode::Keyed) {
            return;
        }
        let mut c = vault.client().await;
        let Ok(record) = vetted_base(&c) else {
            return;
        };
        if record.security_mode != Some(SecurityMode::Keyless) {
            return;
        }
        let me = c.device_state().device_id;
        let started_here = match c.actions(false).await {
            Ok(all) => all.iter().any(|a| {
                a.kind_name == "key_add"
                    && a.started_by.device_id == me
                    && a.state == ActionState::Applied
            }),
            Err(_) => false,
        };
        let has_keys = c.security_keys().await.is_ok_and(|k| !k.is_empty());
        if !(started_here && has_keys) {
            return;
        }
        let mut next = record;
        next.security_mode = Some(SecurityMode::Keyed);
        next.mode_since_ms = Some(super::wall_clock_ms());
        next.loosened_by_action = None;
        match c.write_account_policy(&next).await {
            Ok(_) => {
                if let Err(e) = vault.save(&c) {
                    tracing::warn!(code = ?e.code, "keyed mode written but not saved");
                }
            }
            Err(e) => tracing::warn!(code = e.code(), "the signed keyed mode wasn't written"),
        }
    }

    /// The stored approval key against its pin (IP-9 review H1).
    pub(crate) fn approval_key_trust(&self, vault: &Vault<T>) -> KeyTrust {
        let Some(pk) = self.approval_keys().public_key() else {
            return KeyTrust::NoKey;
        };
        match vault.store().pinned_approval_key() {
            Some(p) if p == pk => KeyTrust::Pinned(pk),
            Some(_) => {
                tracing::warn!("the stored approval key isn't the pinned one; not trusted locally");
                KeyTrust::Unconfirmed(pk)
            }
            None => KeyTrust::Unconfirmed(pk),
        }
    }

    /// Pins `pk` as this device's approval key (the server registered it: crypto §26.7).
    pub(crate) fn pin_approval_key(&self, vault: &Vault<T>, pk: &[u8; 65]) {
        if vault.store().pinned_approval_key().as_ref() != Some(pk)
            && vault.store().pin_approval_key(pk)
        {
            tracing::info!("approval key pinned");
        }
    }

    /// A row 66/69 reply (`info`, this device) that names the stored approval key as the registered
    /// one by its SHA-256 pins it (D99, crypto §26.5.1). Another hash, or none (an older server),
    /// pins nothing: no trust on first use.
    pub(crate) fn pin_if_registered(&self, vault: &Vault<T>, info: &DeviceInfo) {
        if let Some(pk) = key_to_pin(self.approval_keys().public_key(), info) {
            self.pin_approval_key(vault, &pk);
        } else if info.approval_pk_sha256.is_some() {
            tracing::warn!("the server's approval key isn't the stored one; not pinned");
        }
    }

    /// A call the server accepted with `conf`: a PIN signature there proves the stored key is the
    /// registered one ([`PinSigner`] only sends signatures under its key), so it is pinned (how an
    /// install from before IP-9 gets its pin, crypto §26.7).
    pub(crate) fn confirmed_by_server(&self, vault: &Vault<T>, conf: &Confirmed) {
        if let Confirmed::Pin(s) = conf
            && self.approval_keys().public_key() == Some(s.public)
        {
            self.pin_approval_key(vault, &s.public);
        }
    }

    /// Asks the user to confirm with the PIN (when this device has an approval key) or the
    /// master password, in the daemon's prompt (crypto §26.5). The caller performs its call with
    /// the answer and hands a failure to [`ConfirmLoop::retry`]: a wrong PIN (the TPM said so,
    /// before anything was sent) asks again.
    pub(crate) async fn ask_confirmation(
        &self,
        vault: &Vault<T>,
        prompts: &Prompter,
        purpose: &str,
        st: &mut ConfirmLoop,
    ) -> Result<Confirmed, IpcError> {
        let keys = self.approval_keys();
        // The server checks the signature, so an unconfirmed key may sign (and is pinned once
        // the server took it, [`Self::confirmed_by_server`]).
        let public = match self.approval_key_trust(vault) {
            KeyTrust::Pinned(pk) | KeyTrust::Unconfirmed(pk) => Some(pk),
            KeyTrust::NoKey => None,
        };
        if public.is_none() {
            st.use_mp = true;
        }
        while st.rounds < MAX_ROUNDS {
            st.rounds += 1;
            vault.ensure_live()?;
            let method = if st.use_mp {
                PromptUnlockMethod::MasterPassword
            } else {
                PromptUnlockMethod::QuickUnlockPin
            };
            // IP-9 review H1/M1: in the daemon's own overlay only, never the requester's window.
            let kind = PromptKind::VerifyUser {
                purpose: crate::daemon::purpose_for(&with_pin_hint(purpose, !st.use_mp)),
                method,
                attempts_left: st.tries_left.take(),
                error: st.error.take(),
            };
            let (used, secret) = match prompts.ask_overlay(kind, PROMPT_TIMEOUT).await? {
                PromptAnswer::Unlock { method, secret, .. } => (method, secret),
                PromptAnswer::Secret(secret) => (method, secret),
                _ => return Err(IpcError::new(ErrorCode::Cancelled, "cancelled")),
            };
            let secret = secret
                .into_secret_string()
                .ok_or_else(|| bad("not UTF-8"))?;
            match (used, public) {
                (PromptUnlockMethod::QuickUnlockPin, Some(pk)) => {
                    return Ok(Confirmed::Pin(PinSigner::new(keys, secret, pk, false)));
                }
                (PromptUnlockMethod::QuickUnlockPin, None) => {
                    st.error = Some(
                        "This device has no approval key yet; use the master password.".into(),
                    );
                    st.use_mp = true;
                }
                // IP-9 review M2: with an approval key the master password counts only after the
                // TPM locked out (crypto §26.5.1, one lockout).
                (PromptUnlockMethod::MasterPassword, Some(_)) if !st.use_mp => {
                    st.error = Some(
                        "Type this device's PIN. The master password is asked only after the TPM \
                         locks out."
                            .into(),
                    );
                }
                (PromptUnlockMethod::MasterPassword, _) => match vault.verify_mp(secret).await {
                    Ok(()) => return Ok(Confirmed::MasterPassword),
                    Err(e) if e.code == ErrorCode::WrongCredentials => {
                        st.mp_wrong += 1;
                        if st.mp_wrong >= 3 {
                            return Err(e);
                        }
                        st.error = Some("Wrong master password.".into());
                    }
                    Err(e) => return Err(e),
                },
            }
        }
        Err(IpcError::new(
            ErrorCode::WrongCredentials,
            "not confirmed: too many attempts",
        ))
    }

    /// The keyless D46 approval (crypto §26.7): instead of a key touch, the approval key signs a
    /// fresh challenge with the PIN typed in the daemon's prompt, and the daemon checks the
    /// signature under the stored key. A click can only deny. Without an approval key there is no
    /// D46 approval on a keyless account: refused (the user sets the device's PIN first). While
    /// the TPM is locked out, the master password instead (crypto §26.5.1, one lockout).
    pub(crate) async fn approve_keyless(
        &self,
        vault: &Vault<T>,
        prompts: &Prompter,
        purpose: &str,
    ) -> Result<(), IpcError> {
        use pvault_core::rng::SecureRng;
        let keys = self.approval_keys();
        let mut round = KeylessApproval::default();
        let mut error: Option<String> = None;
        let mut left: Option<u32> = None;
        // IP-9 review H1: the signature is checked under the **pinned** key only. A key not
        // pinned (an install from before IP-9 until its PIN confirms an approval or a cancel on
        // the server, or a key file that isn't the pinned one) can't approve locally: the master
        // password, as after a lockout (crypto §26.7).
        let public = match self.approval_key_trust(vault) {
            KeyTrust::NoKey => {
                return Err(IpcError::new(
                    ErrorCode::NotFound,
                    "this device has no PIN for approvals yet: set one in Settings → Security → PIN",
                ));
            }
            KeyTrust::Pinned(pk) => pk,
            KeyTrust::Unconfirmed(pk) => {
                round.use_mp = true;
                error = Some(UNCONFIRMED_TEXT.into());
                pk
            }
        };
        let pk = pvault_core::device::P256PublicKey::from_sec1_uncompressed(&public)
            .map_err(|_| internal("approval key"))?;
        for _ in 0..MAX_ROUNDS {
            vault.ensure_live()?;
            let use_mp = round.use_mp;
            let method = if use_mp {
                PromptUnlockMethod::MasterPassword
            } else {
                PromptUnlockMethod::QuickUnlockPin
            };
            let kind = PromptKind::VerifyUser {
                purpose: crate::daemon::purpose_for(&with_pin_hint(purpose, !use_mp)),
                method,
                attempts_left: left.take(),
                error: error.take(),
            };
            // IP-9 review H1: in the daemon's own overlay only, never the requester's window.
            let (used, secret) = match prompts.ask_overlay(kind, PROMPT_TIMEOUT).await? {
                PromptAnswer::Unlock { method, secret, .. } => (method, secret),
                PromptAnswer::Secret(secret) => (method, secret),
                _ => return Err(IpcError::new(ErrorCode::Cancelled, "cancelled")),
            };
            let secret = secret
                .into_secret_string()
                .ok_or_else(|| bad("not UTF-8"))?;
            let next = match (used, use_mp) {
                (PromptUnlockMethod::QuickUnlockPin, false) => {
                    let pin = secret;
                    let challenge = pvault_core::rng::OsRng
                        .array::<32>()
                        .map_err(|_| internal("rng"))?;
                    // `pvault/v1/approval-touch` over the challenge (crypto §26.7, §8.4's prefix).
                    let msg = pvault_core::device::approval::approval_client_data_hash(&challenge)
                        .to_vec();
                    let k = keys.clone();
                    let m = msg.clone();
                    let signed = tokio::task::spawn_blocking(move || k.sign(&m, &pin))
                        .await
                        .map_err(|_| internal("approval key task failed"))?;
                    let checked = match signed {
                        Ok(sig) => {
                            pk.verify(&msg, &sig)
                                .map_err(|_| internal("the approval signature does not verify"))?;
                            Ok(())
                        }
                        Err(e) => Err(e),
                    };
                    round.signed(checked)?
                }
                // One lockout covers quick unlock and approvals: then the master password,
                // checked locally against this unlock's KEK (crypto §26.5.1, §26.7).
                (PromptUnlockMethod::MasterPassword, true) => {
                    round.mp_checked(vault.verify_mp(secret).await)?
                }
                (_, false) => ApprovalNext::Ask("Type your PIN.".into(), None),
                (_, true) => ApprovalNext::Ask(LOCKED_OUT_TEXT.into(), None),
            };
            match next {
                ApprovalNext::Done => return vault.ensure_live(),
                ApprovalNext::Ask(e, l) => {
                    error = Some(e);
                    left = l;
                }
            }
        }
        Err(IpcError::new(
            ErrorCode::WrongCredentials,
            "not approved: too many attempts",
        ))
    }

    /// Whether D46 approvals use the approval key now (a keyless account, crypto §26.7).
    pub(crate) async fn keyless_now(&self, vault: &Vault<T>) -> bool {
        pvault_core::policy::COMPILED.allow_keyless
            && self.effective_policy(vault).await.0.is_keyless()
    }

    /// The IP-4 requests (see [`pvault_native::ipc::Request`]'s docs for each).
    pub(crate) async fn keyless_request(
        &self,
        vault: &Vault<T>,
        request: pvault_native::ipc::Request,
        prompts: &Prompter,
    ) -> Result<Reply, IpcError> {
        use pvault_native::ipc::Request as R;
        match request {
            R::AccountSecurity => Ok(Reply::AccountSecurity(self.account_security(vault).await?)),
            R::ListApprovals => {
                let mut c = vault.client().await;
                let list = c.approvals().await.map_err(ce)?;
                Ok(Reply::Approvals(list.iter().map(approval_view).collect()))
            }
            R::ApproveSignIn { approval_id, code } => {
                let id =
                    ApprovalId::from_b64url(&approval_id).map_err(|_| bad("bad approval id"))?;
                let code = code.into_secret_string().ok_or_else(|| bad("not UTF-8"))?;
                let code = ApprovalCode::parse(code.expose_secret()).map_err(|_| {
                    bad("the code is 8 letters and digits, as the new device shows it")
                })?;
                // L2/M1: the prompt says what the PIN approves (the server's facts, D94 labels).
                let purpose = {
                    let mut c = vault.client().await;
                    let list = c.approvals().await.map_err(ce)?;
                    let a = list
                        .iter()
                        .find(|a| a.approval_id == id)
                        .ok_or_else(|| IpcError::new(ErrorCode::NotFound, "no such sign-in"))?;
                    approve_purpose(a)
                };
                let mut st = ConfirmLoop::default();
                loop {
                    let conf = self
                        .ask_confirmation(vault, prompts, &purpose, &mut st)
                        .await?;
                    let mut c = vault.client().await;
                    match c.approve(id, &code, conf.as_confirm()).await {
                        Ok(()) => {
                            drop(c);
                            self.confirmed_by_server(vault, &conf);
                            return Ok(Reply::Ok);
                        }
                        Err(e) if st.retry(&e) => {}
                        Err(e) => return Err(vault.note_error(&c, &e).await),
                    }
                }
            }
            R::DenySignIn { approval_id } => {
                let id =
                    ApprovalId::from_b64url(&approval_id).map_err(|_| bad("bad approval id"))?;
                vault.client().await.deny(id).await.map_err(ce)?;
                Ok(Reply::Ok)
            }
            R::ListActions { open_only } => {
                let mut c = vault.client().await;
                let me = c.device_state().device_id;
                let devices = c.devices().await.map_err(ce)?;
                let list = c.actions(open_only).await.map_err(ce)?;
                Ok(Reply::Actions(
                    list.iter()
                        .map(|a| action_view_in(a, &me, &list, &devices))
                        .collect(),
                ))
            }
            R::CancelAction { action_id } => {
                let id = ActionId::from_b64url(&action_id).map_err(|_| bad("bad action id"))?;
                // L2/M1: the prompt says which change the PIN cancels.
                let purpose = {
                    let mut c = vault.client().await;
                    let list = c.actions(true).await.map_err(ce)?;
                    let a = list
                        .iter()
                        .find(|a| a.action_id == id)
                        .ok_or_else(|| IpcError::new(ErrorCode::NotFound, "no such open action"))?;
                    cancel_purpose(a)
                };
                let mut st = ConfirmLoop::default();
                loop {
                    let conf = self
                        .ask_confirmation(vault, prompts, &purpose, &mut st)
                        .await?;
                    let mut c = vault.client().await;
                    match c.cancel_action(id, conf.as_confirm()).await {
                        Ok(()) => {
                            drop(c);
                            self.confirmed_by_server(vault, &conf);
                            return Ok(Reply::Ok);
                        }
                        Err(e) if st.retry(&e) => {}
                        Err(e) => return Err(vault.note_error(&c, &e).await),
                    }
                }
            }
            R::ClaimAction { action_id } => {
                let id = ActionId::from_b64url(&action_id).map_err(|_| bad("bad action id"))?;
                let mut c = vault.client().await;
                let list = c.actions(true).await.map_err(ce)?;
                let a = list
                    .into_iter()
                    .find(|a| a.action_id == id)
                    .ok_or_else(|| IpcError::new(ErrorCode::NotFound, "no such open action"))?;
                c.claim_action(&a).map_err(ce)?;
                Ok(Reply::Ok)
            }
            R::GetAccountPolicy => Ok(Reply::AccountPolicy(self.policy_view(vault).await?)),
            R::SetAccountPolicy { fields } => {
                if let Some(r) = Box::pin(self.set_account_policy(vault, prompts, &fields)).await? {
                    return Ok(r);
                }
                Ok(Reply::AccountPolicy(self.policy_view(vault).await?))
            }
            R::SetApprovalPin {
                current,
                current_quick,
                new,
            } => {
                self.set_approval_pin(vault, prompts, current, current_quick, new)
                    .await
            }
            R::ConfirmSecurityKeys => {
                Box::pin(self.confirm_security_keys(vault, prompts)).await?;
                Ok(Reply::AccountSecurity(self.account_security(vault).await?))
            }
            R::MakeAccountKeyless { key_id } => {
                self.make_keyless(vault, prompts, &key_id).await?;
                Ok(Reply::AccountSecurity(self.account_security(vault).await?))
            }
            R::ConfirmApprovalPin => {
                Box::pin(self.confirm_approval_pin(vault, prompts)).await?;
                Ok(Reply::AccountSecurity(self.account_security(vault).await?))
            }
            other => Err(IpcError::new(
                ErrorCode::Unsupported,
                format!("{}: not a keyless request", other.name()),
            )),
        }
    }

    async fn policy_view(&self, vault: &Vault<T>) -> Result<AccountPolicyView, IpcError> {
        let (e, _, _) = self.effective_policy(vault).await;
        let c = vault.client().await;
        let record = match c.account_policy_raw().map_err(ce)? {
            Some(Ok(p)) => Some(p),
            _ => None,
        };
        let compiled =
            pvault_core::policy::effective(&pvault_core::policy::COMPILED, None, None, None);
        Ok(AccountPolicyView {
            revision: record.as_ref().and_then(|r| r.revision).unwrap_or(0),
            record: record.as_ref().map(fields_of).unwrap_or_default(),
            compiled: fields_of_effective(&compiled),
            effective: fields_of_effective(&e),
            // A loosening names its evidence (install-policy §5): the keyless `policy` action
            // fixing the record hash (IP-4 Q3), or the keyed `policy` step-up's event (D88).
            loosening_available: true,
        })
    }

    /// Writes the editor's fields (install-policy §5): each field stricter than the compiled
    /// anchor (looser ones are refused here; core would ignore them anyway), and none looser than
    /// the current record (loosening isn't available, [`Self::policy_view`]). The master password
    /// is asked again first (a policy change is an account setting, P3B-2).
    async fn set_account_policy(
        &self,
        vault: &Vault<T>,
        prompts: &Prompter,
        fields: &AccountPolicyFields,
    ) -> Result<Option<Reply>, IpcError> {
        let current = {
            let c = vault.client().await;
            match c.account_policy_raw().map_err(ce)? {
                Some(Ok(p)) => Some(p),
                Some(Err(_)) => return Err(internal("the stored account policy is unreadable")),
                None => None,
            }
        };
        // The editor's fields over the vetted record (keys, mode and evidence kept from it).
        let base = vetted_base(&*vault.client().await)?;
        let next = record_from(fields, Some(&base))?;
        let _ = &current;
        // Not looser than the compiled anchors.
        let applied =
            pvault_core::policy::effective(&pvault_core::policy::COMPILED, Some(&next), None, None);
        if !applied.ignored.is_empty() {
            return Err(bad(format!(
                "looser than this build allows: {}",
                applied.ignored.join(", ")
            )));
        }
        // "Looser" means looser than the last record this device accepted (install-policy §5).
        let remembered = vault
            .client()
            .await
            .remembered_account_policy()
            .ok()
            .flatten()
            .or(current.clone());
        let loosens = remembered
            .as_ref()
            .is_some_and(|cur| !next.loosened_from(cur).is_empty());
        if loosens && self.keyless_now(vault).await {
            // Keyless (install-policy §5, IP-4 Q3): a delayed `policy` action fixing this record's
            // hash; once it is ready, the same request writes exactly that record.
            return Box::pin(self.keyless_loosening(vault, prompts, &next)).await;
        }
        vault
            .confirm_mp(prompts, "change the account policy")
            .await?;
        let mut c = vault.client().await;
        let mut next = next;
        let mut stepped_up_for = None;
        if loosens {
            // Keyed (install-policy §5, D88): a `policy` step-up; the server records the touch as
            // an evidence event, which the record names.
            // Made for exactly this record (its `params_hash`, crypto §8.2): the evidence can't be
            // cited by another record.
            let hash = c.intended_account_policy(&next).map_err(ce)?.params_hash();
            crate::backend::ceremony::stepup(
                &self.parts.keys,
                prompts,
                &mut c,
                pvault_core::device::StepUpPurpose::Policy,
                Some(&hash),
                "approve loosening the account policy",
            )
            .await?;
            // The account's own MP age, re-posted unchanged (the step-up's write); never a guess
            // (review IP-4 2nd #4).
            let age = match c.session_info().await {
                Ok(s) => s.policy.mp_max_age_s.ok_or_else(|| {
                    IpcError::new(
                        ErrorCode::Server,
                        "the server didn't say the account's master-password age",
                    )
                })?,
                Err(e) => return Err(vault.note_error(&c, &e).await),
            };
            let event = match c
                .set_policy_bound(i64::try_from(age).unwrap_or(i64::MAX), hash)
                .await
            {
                Ok(e) => e,
                Err(e) => return Err(vault.note_error(&c, &e).await),
            };
            next.loosened_by_action = Some(event.ok_or_else(|| {
                IpcError::new(
                    ErrorCode::Server,
                    "the server named no evidence event for the step-up",
                )
            })?);
            stepped_up_for = Some(hash);
        }
        // A loosening writes exactly the record its step-up was made for (its evidence names that
        // `params_hash`); if the stored record moved meanwhile, nothing is written.
        let written = match stepped_up_for {
            Some(h) => c.write_account_policy_for(&next, h).await,
            None => c.write_account_policy(&next).await,
        };
        if let Err(e) = written {
            return Err(vault.note_error(&c, &e).await);
        }
        vault.save(&c)?;
        Ok(None)
    }

    /// The keyless loosening (IP-4 Q3): starts the `policy` action for exactly `next`, or, when
    /// this device's action for it is ready, writes it (`action_id` and the hash on the commit).
    async fn keyless_loosening(
        &self,
        vault: &Vault<T>,
        prompts: &Prompter,
        next: &pvault_core::policy::AccountPolicy,
    ) -> Result<Option<Reply>, IpcError> {
        vault
            .confirm_mp(prompts, "loosen the account policy")
            .await?;
        let mut c = vault.client().await;
        let me = c.device_state().device_id;
        let intended = c.intended_account_policy(next).map_err(ce)?;
        let want = pvault_core::encoding::encode_b64url(&intended.params_hash());
        let open = c.actions(true).await.map_err(ce)?;
        let mine = open.iter().find(|a| {
            a.kind_name == "policy"
                && a.started_by.device_id == me
                && a.summary
                    .get("params_hash")
                    .and_then(serde_json::Value::as_str)
                    == Some(want.as_str())
        });
        match mine {
            Some(a) if a.state == ActionState::Ready => {
                if let Err(e) = c.write_account_policy_claimed(next, a).await {
                    return Err(vault.note_error(&c, &e).await);
                }
                vault.save(&c)?;
                Ok(None)
            }
            Some(a) => Err(IpcError::new(
                ErrorCode::Conflict,
                format!(
                    "this change was requested already; it can be written from this device after the delay (at {} ms since the epoch)",
                    a.not_before
                ),
            )),
            None if open
                .iter()
                .any(|a| a.kind_name == "policy" && a.started_by.device_id == me) =>
            {
                Err(IpcError::new(
                    ErrorCode::Conflict,
                    "another policy change from this device is still open (it was requested for \
                     other values, or the policy changed since): cancel it first",
                ))
            }
            None => match c.start_policy_loosening(&intended).await {
                // Delay 0: `ready` at once, written in the same operation.
                Ok(a) if finish_at_once(&a, &me) => {
                    if let Err(e) = c.write_account_policy_claimed(next, &a).await {
                        return Err(vault.note_error(&c, &e).await);
                    }
                    vault.save(&c)?;
                    Ok(None)
                }
                Ok(a) => Ok(Some(Reply::ActionStarted(action_view(&a, &me)))),
                Err(e) => Err(vault.note_error(&c, &e).await),
            },
        }
    }

    /// Makes this device's approval key with its PIN, registering it with the server (row 66), or
    /// changes the device's PIN: the quick-unlock record and the approval key together (crypto
    /// §26.5.1, one PIN).
    async fn set_approval_pin(
        &self,
        vault: &Vault<T>,
        prompts: &Prompter,
        current: Option<SecretField>,
        current_quick: Option<SecretField>,
        new: SecretField,
    ) -> Result<Reply, IpcError> {
        let keys = self.approval_keys();
        if !keys.available() {
            return Err(IpcError::new(
                ErrorCode::NotImplemented,
                "no TPM here: approvals use the master password",
            ));
        }
        let new = new.into_secret_string().ok_or_else(|| bad("not UTF-8"))?;
        let (e, _, _) = self.effective_policy(vault).await;
        let min = e.pin_min_for(super::PLATFORM) as usize;
        if new.expose_secret().chars().count() < min {
            return Err(bad(format!("the PIN needs at least {min} characters")));
        }
        self.check_new_device_pin(&new).await?;
        // A replacement key waiting for its delay (row 66 `Started`) would take the PIN it was
        // made with: no change in between.
        if current.is_some() && keys.pending_public_key().is_some() {
            return Err(IpcError::new(
                ErrorCode::Conflict,
                "a new approval key is waiting for its delay to end: change the PIN once it has \
                 taken effect, or cancel it",
            ));
        }
        if let Some(cur) = current {
            let cur = cur.into_secret_string().ok_or_else(|| bad("not UTF-8"))?;
            let cur_quick = match current_quick {
                Some(q) => Some(q.into_secret_string().ok_or_else(|| bad("not UTF-8"))?),
                None => None,
            }
            .filter(|q| !q.expose_secret().is_empty());
            self.change_device_pin(vault, cur, cur_quick, new).await?;
            return Ok(Reply::AccountSecurity(self.account_security(vault).await?));
        }
        if keys.pending_public_key().is_some() {
            return Err(IpcError::new(
                ErrorCode::Conflict,
                "a new approval key is already waiting for its delay to end",
            ));
        }
        // A key that still works is changed, not replaced; one the TPM can't load any more (a
        // TPM clear) is replaced (crypto §26.4: replacing is the `approval_key` action).
        let usable = {
            let k = keys.clone();
            tokio::task::spawn_blocking(move || k.stored_usable())
                .await
                .unwrap_or(true)
        };
        if keys.public_key().is_some() && usable {
            return Err(IpcError::new(
                ErrorCode::Conflict,
                "this device already has a PIN: change it instead",
            ));
        }
        // Registering an approval key changes who can approve: the master password again (on a
        // keyed account the step-up follows as well).
        vault
            .confirm_mp(prompts, "set this device's PIN for approvals")
            .await?;
        // A new key: made, attested on a keyless account, registered (row 66).
        let k = keys.clone();
        let pin = SecretString::from_str_copy(new.expose_secret());
        let public = tokio::task::spawn_blocking(move || k.create(&pin))
            .await
            .map_err(|_| internal("approval key task failed"))?
            .map_err(approval_ipc)?;
        let (reply, applied) = match self.register_staged(vault, prompts, &e, public, &new).await {
            Ok(r) => r,
            Err(err) => {
                keys.discard();
                return Err(err);
            }
        };
        // One PIN (crypto §26.5.1): quick unlock follows it (turned on in a keyless setup), and
        // the key is pinned. Only once the key is this device's (review L4): a key waiting for
        // its `approval_key` action changes nothing yet; `account_security` does this when the
        // action is applied, and a cancel just drops the pending key.
        if applied {
            Box::pin(self.after_new_approval_key(vault, &new, &public, e.is_keyless())).await;
            return Ok(Reply::AccountSecurity(self.account_security(vault).await?));
        }
        Ok(reply)
    }

    async fn register_staged(
        &self,
        vault: &Vault<T>,
        prompts: &Prompter,
        e: &EffectivePolicy,
        public: [u8; 65],
        pin: &SecretString,
    ) -> Result<(Reply, bool), IpcError> {
        let keys = self.approval_keys();
        let signer = PinSigner::new(
            keys.clone(),
            SecretString::from_str_copy(pin.expose_secret()),
            public,
            true,
        );
        let attestation = if e.is_keyless() {
            let me = vault.client().await.device_state().device_id;
            Some(
                self.tpm_attestation_session(
                    vault,
                    &me,
                    super::WhichApprovalKey::Staged,
                    Some(pin),
                )
                .await?,
            )
        } else {
            None
        };
        let mut c = vault.client().await;
        if !e.is_keyless() {
            let me = c.device_state().device_id;
            crate::backend::ceremony::stepup(
                &self.parts.keys,
                prompts,
                &mut c,
                pvault_core::device::StepUpPurpose::ApprovalKey,
                Some(me.as_bytes()),
                "register this device's approval key",
            )
            .await?;
        }
        let out = match c.register_approval_key(&signer, attestation).await {
            Ok(o) => o,
            Err(err) => return Err(vault.note_error(&c, &err).await),
        };
        drop(c);
        match out {
            pvault_core::client::Outcome::Applied(_) => {
                keys.commit().map_err(approval_ipc)?;
                // The caller answers with the account's state once the key is pinned.
                Ok((Reply::Ok, true))
            }
            pvault_core::client::Outcome::Started(a) => {
                // Keyless (crypto §26.3): the key counts only once the action is applied. It waits
                // on disk as pending, unused for D46 and approvals; `account_security` promotes it
                // when the action is applied and drops it when the action ends otherwise.
                keys.stage_pending().map_err(approval_ipc)?;
                let me = vault.client().await.device_state().device_id;
                Ok((Reply::ActionStarted(action_view(&a, &me)), false))
            }
        }
    }

    /// Platform attestation from an unlocked session (row 68 with the `op` context): for row 66
    /// and row 69.
    pub(crate) async fn tpm_attestation_session(
        &self,
        vault: &Vault<T>,
        device_id: &DeviceId,
        which: super::WhichApprovalKey,
        approval_pin: Option<&SecretString>,
    ) -> Result<Attestation, IpcError> {
        let keys = self.approval_keys();
        let k = keys.clone();
        let id = *device_id;
        let round = tokio::task::spawn_blocking(move || k.attest(&id, which))
            .await
            .map_err(|_| internal("attestation task failed"))?
            .map_err(approval_ipc)?;
        let (ek_cert, intermediates) = ek_certificate(round.start()).await?;
        let start = round.start().clone();
        let activation = {
            let mut c = vault.client().await;
            match c
                .tpm_attestation_begin(
                    ek_cert.clone(),
                    start.ek_pub.clone(),
                    start.ak_public.clone(),
                )
                .await
            {
                Ok(a) => a,
                Err(e) => return Err(vault.note_error(&c, &e).await),
            }
        };
        finish_attestation(round, activation, ek_cert, intermediates, approval_pin).await
    }

    /// The step-up of an account-changing request, or on a keyless account its delayed action
    /// (crypto §26.3): claim kinds start or claim, `revoke` starts; the kinds whose keyless start
    /// isn't built here are refused with the reason. `keyless` comes from
    /// [`Self::keyless_now`], asked before the client is locked.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn stepup_or_action(
        &self,
        keyless: bool,
        vault: &Vault<T>,
        prompts: &Prompter,
        c: &mut super::vault::DaemonClient<T>,
        purpose: pvault_core::device::StepUpPurpose,
        target: Option<&[u8]>,
        label: &str,
    ) -> Result<StepUp, IpcError> {
        // Boxed: it runs inside large request futures (debug-build stack).
        Box::pin(self.stepup_or_action_inner(keyless, vault, prompts, c, purpose, target, label))
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn stepup_or_action_inner(
        &self,
        keyless: bool,
        vault: &Vault<T>,
        prompts: &Prompter,
        c: &mut super::vault::DaemonClient<T>,
        purpose: pvault_core::device::StepUpPurpose,
        target: Option<&[u8]>,
        label: &str,
    ) -> Result<StepUp, IpcError> {
        use pvault_core::client::ActionKind as K;
        use pvault_core::device::StepUpPurpose as P;
        if !keyless {
            crate::backend::ceremony::stepup(&self.parts.keys, prompts, c, purpose, target, label)
                .await?;
            return Ok(StepUp::Done);
        }
        let me = c.device_state().device_id;
        let kind = match purpose {
            P::MpChange => K::MpChange,
            P::KitRegen => K::KitRegen,
            P::RotateKeys => K::RotateKeys,
            P::Revoke => {
                let id = target
                    .and_then(|t| <[u8; 16]>::try_from(t).ok())
                    .map(DeviceId::from_bytes)
                    .ok_or_else(|| bad("bad device id"))?;
                return match c.start_revoke(id, None).await {
                    Ok(a) => Ok(StepUp::Started(Box::new(Reply::ActionStarted(
                        action_view(&a, &me),
                    )))),
                    Err(e) => Err(vault.note_error(c, &e).await),
                };
            }
            P::RecoverCancel => {
                return Err(IpcError::new(
                    ErrorCode::Conflict,
                    "on an account without security keys a recovery with the kit can't be \
                     cancelled (crypto §26.3.2: the kit wins)",
                ));
            }
            _ => {
                return Err(IpcError::new(
                    ErrorCode::NotImplemented,
                    "this change isn't available on an account without security keys yet",
                ));
            }
        };
        let open = c.actions(true).await.map_err(ce)?;
        if let Some(a) = open
            .iter()
            .find(|a| a.kind() == Some(kind) && a.started_by.device_id == me && a.is_open())
        {
            if a.state == ActionState::Ready {
                c.claim_action(a).map_err(ce)?;
                return Ok(StepUp::Claimed);
            }
            return Err(IpcError::new(
                ErrorCode::Conflict,
                format!(
                    "already requested: it can be finished from this device after {} (ms since the epoch {})",
                    "the delay", a.not_before
                ),
            ));
        }
        match c.start_claim_action(kind).await {
            // Delay 0: `ready` at once; armed now, so the caller's operation finishes it.
            Ok(a) if finish_at_once(&a, &me) => {
                c.claim_action(&a).map_err(ce)?;
                Ok(StepUp::Claimed)
            }
            Ok(a) => Ok(StepUp::Started(Box::new(Reply::ActionStarted(
                action_view(&a, &me),
            )))),
            Err(e) => Err(vault.note_error(c, &e).await),
        }
    }

    /// Adding a security key on a keyless account (crypto §26.6): the ceremony now, the delayed
    /// `key_add` action, the key active at `not_before`.
    pub(crate) async fn add_key_keyless(
        &self,
        vault: &Vault<T>,
        prompts: &Prompter,
        label: String,
    ) -> Result<Reply, IpcError> {
        use crate::backend::ceremony;
        let keys = &self.parts.keys;
        let mut c = vault.client().await;
        let cer = c.begin_key_add().await.map_err(ce)?;
        let cred = ceremony::register(
            keys,
            prompts,
            &cer.options,
            super::account::KEY_ADD_REGISTER,
        )
        .await?;
        ceremony::confirm_fingerprint(prompts, ceremony::credential_fingerprint(&cred)?, None)
            .await?;
        let label = if label.trim().is_empty() {
            "Security key".to_owned()
        } else {
            label
        };
        let me = c.device_state().device_id;
        let a = match c.finish_key_add_keyless(&cer, &cred, &label).await {
            Ok(a) => a,
            Err(e) => return Err(vault.note_error(&c, &e).await),
        };
        drop(c);
        // D88: the key's public key goes into the signed list once the action is applied (a
        // cancelled one must not leave a trusted key, review IP-4 2nd #5). Kept until then.
        let pending = serde_json::json!({
            "action_id": a.action_id.to_b64url(),
            "credential": cred,
        });
        // IP-9 review M3: `KEK`-tagged, so same-uid code can't plant a registration.
        match vault
            .store()
            .save_tagged(KEY_ADD_PENDING, pending.to_string().as_bytes())
        {
            Ok(true) => {}
            Ok(false) => {
                tracing::warn!(
                    "the pending key's registration wasn't kept (locked); confirm it later"
                );
            }
            Err(e) => {
                tracing::warn!(error = %e, "the pending key's registration wasn't kept; confirm it later");
            }
        }
        Ok(Reply::ActionStarted(action_view(&a, &me)))
    }

    /// Changes the signed key list (D88) with `f` and writes the record (the account policy's next
    /// revision). Best effort where the caller says so; the record stays vetted the usual way.
    pub(crate) async fn update_key_list(
        &self,
        vault: &Vault<T>,
        f: impl FnOnce(
            &mut std::collections::BTreeMap<Vec<u8>, pvault_core::policy::KeyEntry>,
            [u8; 16],
        ),
    ) -> Result<(), IpcError> {
        // Current first (a stale copy would conflict, review IP-4 2nd #3), vetted on the way.
        if let Err(e) = vault.sync().await {
            tracing::info!(code = ?e.code, "sync before a key-list write failed");
        }
        let mut c = vault.client().await;
        // The vetted values, with the evidence they carry (review IP-4 2nd #1).
        let mut next = vetted_base(&c)?;
        let me = *c.device_state().device_id.as_bytes();
        let before = next.security_keys.clone();
        f(&mut next.security_keys, me);
        if next.security_keys == before {
            return Ok(());
        }
        if let Err(e) = c.write_account_policy(&next).await {
            return Err(vault.note_error(&c, &e).await);
        }
        vault.save(&c)
    }

    /// D88: records a key this device just registered (its registration's COSE public key).
    /// `evidence`: the bound key add's `key_add` event, or the keyless `key_add` action (D88
    /// chain of trust), which other devices check before they trust the key.
    pub(crate) async fn record_registered_key(
        &self,
        vault: &Vault<T>,
        credential: &serde_json::Value,
        evidence: Option<[u8; 16]>,
    ) {
        Box::pin(self.record_registered_keys_with(
            vault,
            std::slice::from_ref(credential),
            evidence,
        ))
        .await;
    }

    /// [`Self::record_registered_key`] for several keys in one write (sign-up).
    pub(crate) async fn record_registered_keys(
        &self,
        vault: &Vault<T>,
        credentials: &[serde_json::Value],
    ) {
        Box::pin(self.record_registered_keys_with(vault, credentials, None)).await;
    }

    async fn record_registered_keys_with(
        &self,
        vault: &Vault<T>,
        credentials: &[serde_json::Value],
        evidence: Option<[u8; 16]>,
    ) {
        let found = pvault_core::client::registered_keys(credentials);
        if found.len() < credentials.len() {
            tracing::warn!("a new key's public key couldn't be read; it is confirmed later");
        }
        if found.is_empty() {
            return;
        }
        // This device registered them: it trusts them (D88 chain of trust).
        super::trusted_keys::add_seeded(
            vault.store(),
            &*vault.client().await,
            found.iter().map(|(id, _, cose)| (id.clone(), cose.clone())),
        );
        let now = super::wall_clock_ms();
        let r = Box::pin(self.update_key_list(vault, |keys, me| {
            pvault_core::client::insert_registered(keys, found, me, now, evidence);
        }))
        .await;
        if let Err(e) = r {
            tracing::warn!(code = ?e.code, "the signed key list wasn't updated after a key add");
        }
    }

    /// D88: marks keys removed (kept, so old events stay verifiable). `None` = every key (a
    /// recovery deletes them all). `evidence`: the removal's `key_remove` evidence event (IP-9
    /// weakness 3, D97), written as the entry's `removed_evidence`; without it the other devices
    /// keep the removal but alert.
    pub(crate) async fn mark_keys_removed(
        &self,
        vault: &Vault<T>,
        only: Option<&[u8]>,
        evidence: Option<[u8; 16]>,
    ) {
        let now = super::wall_clock_ms();
        let r = Box::pin(self.update_key_list(vault, |keys, _| {
            for (id, e) in keys.iter_mut() {
                if only.is_none_or(|o| o == id.as_slice()) && e.removed_at_ms.is_none() {
                    e.removed_at_ms = Some(now);
                    if only.is_some() {
                        e.removed_evidence = evidence;
                    }
                }
            }
        }))
        .await;
        if let Err(e) = r {
            tracing::warn!(code = ?e.code, "the signed key list wasn't updated after a removal");
        }
    }

    /// D88 backfill ([`Request::ConfirmSecurityKeys`]): every key the server lists that this device
    /// doesn't trust yet (chain of trust: missing from the signed list, or there without evidence
    /// that chains back to a trusted key) proves the public key the server names with one
    /// assertion (a touch). Proven keys join this device's trusted set; one write adds those the
    /// signed list lacks.
    async fn confirm_security_keys(
        &self,
        vault: &Vault<T>,
        prompts: &Prompter,
    ) -> Result<(), IpcError> {
        use pvault_core::rng::SecureRng;
        let (listed, known, trusted) = {
            let mut c = vault.client().await;
            let listed = c.security_keys().await.map_err(ce)?;
            let known = c
                .remembered_account_policy()
                .ok()
                .flatten()
                .map(|p| p.security_keys)
                .unwrap_or_default();
            let trusted = Box::pin(super::trusted_keys::trusted_entries(
                vault.store(),
                &mut c,
                &known,
            ))
            .await;
            (listed, known, trusted)
        };
        let mut proven = Vec::new();
        for k in listed
            .iter()
            .filter(|k| !trusted.contains_key(&k.credential_id))
        {
            let Some(cose) = k.public_key.clone() else {
                return Err(IpcError::new(
                    ErrorCode::NotImplemented,
                    "the server doesn't name the keys' public keys yet",
                ));
            };
            let challenge = pvault_core::rng::OsRng
                .array::<32>()
                .map_err(|_| internal("rng"))?;
            let options = serde_json::json!({
                "challenge": pvault_core::encoding::encode_b64url(&challenge),
                "rpId": pvault_core::client::RP_ID,
                "allowCredentials": [{"type": "public-key",
                    "id": pvault_core::encoding::encode_b64url(&k.credential_id)}],
                "userVerification": "required",
                "timeout": 60000,
            });
            let label = format!(
                "confirm security key {} ({})",
                pvault_native::ipc::text::clean(&k.nickname),
                k.credential_fingerprint
            );
            let cred =
                crate::backend::ceremony::assert(&self.parts.keys, prompts, &options, &label)
                    .await?;
            if pvault_core::policy::keys::cose_es256_sec1(&cose).is_none() {
                return Err(IpcError::new(
                    ErrorCode::NotImplemented,
                    format!(
                        "security key {} uses an algorithm the signed key list doesn't take yet",
                        pvault_native::ipc::text::clean(&k.nickname)
                    ),
                ));
            }
            // Core checks the answering credential's id too (IP-9 review L12).
            if !pvault_core::policy::keys::verify_plain_assertion_for(
                &cred,
                &k.credential_id,
                &cose,
                pvault_core::client::RP_ID,
                &challenge,
            ) {
                return Err(IpcError::new(
                    ErrorCode::WrongCredentials,
                    format!(
                        "security key {} doesn't hold the public key the server names: not added",
                        pvault_native::ipc::text::clean(&k.nickname)
                    ),
                ));
            }
            // The signed list naming another public key for this id: not this key.
            if known
                .get(&k.credential_id)
                .is_some_and(|e| !super::trusted_keys::same_key(&e.public_key, &cose))
            {
                return Err(IpcError::new(
                    ErrorCode::Conflict,
                    format!(
                        "the signed key list names another public key for security key {}",
                        pvault_native::ipc::text::clean(&k.nickname)
                    ),
                ));
            }
            let aaguid = parse_aaguid(&k.aaguid).unwrap_or([0; 16]);
            proven.push((k.credential_id.clone(), aaguid, cose));
        }
        super::trusted_keys::add_seeded(
            vault.store(),
            &*vault.client().await,
            proven
                .iter()
                .map(|(id, _, cose)| (id.clone(), cose.clone())),
        );
        proven.retain(|(id, ..)| !known.contains_key(id));
        let gone: Vec<Vec<u8>> = known
            .iter()
            .filter(|(id, e)| {
                e.removed_at_ms.is_none() && !listed.iter().any(|k| &k.credential_id == *id)
            })
            .map(|(id, _)| id.clone())
            .collect();
        if proven.is_empty() && gone.is_empty() {
            return Ok(());
        }
        // D97 review F2: a key removed elsewhere (e.g. by an app that doesn't write the list)
        // carries its verified `key_remove` event, so the other devices don't alert.
        let removed_by = {
            let mut c = vault.client().await;
            Box::pin(c.find_removal_evidence(vault.store(), &gone)).await
        };
        let now = super::wall_clock_ms();
        Box::pin(self.update_key_list(vault, |keys, me| {
            mark_gone(keys, &gone, now, &removed_by);
            for (id, aaguid, cose) in proven {
                keys.entry(id).or_insert(pvault_core::policy::KeyEntry {
                    public_key: cose,
                    aaguid,
                    added_at_ms: now,
                    added_by: me,
                    removed_at_ms: None,
                    evidence: None,
                    removed_evidence: None,
                });
            }
        }))
        .await
    }

    /// Writes `security_mode = keyless` into the signed account policy (crypto §26.6, §26.8): by
    /// the device that completed the transition. Best effort after a recovery (logged).
    ///
    /// `last_key`: the downgrade's last key; with `evidence` (the downgrade event) it becomes that
    /// key's `removed_evidence` too (data-model §20.1, D97 review F4), so a device that skips this
    /// record still proves the downgrade from the key list. Any other key still active in the list
    /// (removed elsewhere) gets its verified `key_remove` event where one is found (D97 review F2),
    /// which the downgrade's binding needs (F1).
    pub(crate) async fn write_keyless_mode(
        &self,
        vault: &Vault<T>,
        evidence: Option<[u8; 16]>,
        last_key: Option<&[u8]>,
    ) -> Result<(), IpcError> {
        let mut c = vault.client().await;
        let mut next = vetted_base(&c)?;
        next.security_mode = Some(pvault_core::policy::SecurityMode::Keyless);
        next.mode_since_ms = Some(super::wall_clock_ms());
        next.loosened_by_action = evidence;
        let others: Vec<Vec<u8>> = next
            .security_keys
            .iter()
            .filter(|(id, e)| e.removed_at_ms.is_none() && Some(id.as_slice()) != last_key)
            .map(|(id, _)| id.clone())
            .collect();
        let found = Box::pin(c.find_removal_evidence(vault.store(), &others)).await;
        // D88: every key is gone now (the downgrade removed the last one, a keyless recovery all).
        let now = super::wall_clock_ms();
        for (id, e) in next.security_keys.iter_mut() {
            if e.removed_at_ms.is_none() {
                e.removed_at_ms = Some(now);
                e.removed_evidence = if Some(id.as_slice()) == last_key {
                    evidence
                } else {
                    found.get(id).copied()
                };
            }
        }
        let proven = found.keys().cloned().collect();
        if let Err(e) = Box::pin(c.write_account_policy_proven(&next, &proven)).await {
            return Err(vault.note_error(&c, &e).await);
        }
        vault.save(&c)
    }

    /// Platform attestation before the device has a session (row 68 with the sign-up's,
    /// enrolment's or recovery's own challenge as the context, crypto §26.11), with the staged
    /// approval key's certify when `approval_pin` is given.
    pub(crate) async fn setup_attestation<S: pvault_core::client::DeviceSigner>(
        &self,
        setup: &pvault_core::client::Setup<T, S>,
        account_id: pvault_core::encoding::AccountId,
        context_challenge: [u8; 32],
        approval_pin: Option<&SecretString>,
    ) -> Result<Attestation, IpcError> {
        Box::pin(self.setup_attestation_inner(setup, account_id, context_challenge, approval_pin))
            .await
    }

    async fn setup_attestation_inner<S: pvault_core::client::DeviceSigner>(
        &self,
        setup: &pvault_core::client::Setup<T, S>,
        account_id: pvault_core::encoding::AccountId,
        context_challenge: [u8; 32],
        approval_pin: Option<&SecretString>,
    ) -> Result<Attestation, IpcError> {
        let keys = self.approval_keys();
        let device_id = setup.device_id();
        let which = if approval_pin.is_some() {
            super::WhichApprovalKey::Staged
        } else {
            super::WhichApprovalKey::None
        };
        let k = keys.clone();
        let round = tokio::task::spawn_blocking(move || k.attest(&device_id, which))
            .await
            .map_err(|_| internal("attestation task failed"))?
            .map_err(approval_ipc)?;
        let (ek_cert, intermediates) = ek_certificate(round.start()).await?;
        let start = round.start().clone();
        let activation = setup
            .tpm_attestation_begin(&pvault_core::client::TpmAttestationBegin {
                account_id,
                device_id,
                context_challenge,
                ek_cert: ek_cert.clone(),
                ek_pub: start.ek_pub,
                ak_public: start.ak_public,
            })
            .await
            .map_err(ce)?;
        finish_attestation(round, activation, ek_cert, intermediates, approval_pin).await
    }

    /// Downgrade to keyless mode (crypto §26.6), see [`Request::MakeAccountKeyless`].
    async fn make_keyless(
        &self,
        vault: &Vault<T>,
        prompts: &Prompter,
        key_id: &str,
    ) -> Result<(), IpcError> {
        if !pvault_core::policy::COMPILED.allow_keyless {
            return Err(IpcError::new(
                ErrorCode::NotImplemented,
                "this build doesn't allow keyless mode",
            ));
        }
        let cred = decode_b64url(key_id).map_err(|_| bad("bad key id"))?;
        let (_, server, _) = self.effective_policy(vault).await;
        if server.as_ref().and_then(|s| s.keyless_allowed) != Some(true) {
            return Err(IpcError::new(
                ErrorCode::Conflict,
                "the server doesn't allow accounts without security keys",
            ));
        }
        {
            let c = vault.client().await;
            let keys = c.security_keys().await.map_err(ce)?;
            if keys.len() != 1 || keys[0].credential_id != cred {
                return Err(bad(
                    "remove the other keys first: this must be the last key",
                ));
            }
        }
        if !matches!(
            vault.client().await.device_state().sign_alg,
            2 /* P-256 */
        ) {
            return Err(IpcError::new(
                ErrorCode::Conflict,
                "this device has a software key: upgrade it to a TPM key first",
            ));
        }
        vault
            .confirm_mp(
                prompts,
                "remove the last security key and make the account keyless",
            )
            .await?;
        let me = vault.client().await.device_state().device_id;
        let approval = self.approval_keys();
        // 1. The downgrade needs this device's approval key (409 approval_key_required).
        if approval.public_key().is_none() {
            return Err(IpcError::new(
                ErrorCode::Conflict,
                "set this device's PIN first (Settings → Security → PIN), then try again",
            ));
        }
        // 2. This device attests its keys (row 69), the approval key with its PIN.
        let pin = ask_pin(prompts, "attest this device's approval key").await?;
        let att = self
            .tpm_attestation_session(vault, &me, super::WhichApprovalKey::Stored, Some(&pin))
            .await?;
        {
            let mut c = vault.client().await;
            match c.attest_device(att).await {
                // D99: the reply names the registered approval key; the stored one is pinned only
                // if it is that key.
                Ok(info) => {
                    drop(c);
                    self.pin_if_registered(vault, &info);
                }
                Err(e) => return Err(vault.note_error(&c, &e).await),
            }
        }
        // 3. The last key removes itself (its own step-up, §26.6).
        let mut c = vault.client().await;
        crate::backend::ceremony::downgrade_stepup(
            &self.parts.keys,
            prompts,
            &mut c,
            &cred,
            "remove the last security key",
        )
        .await?;
        let event = match c.remove_key_event(&cred).await {
            Ok(ev) => ev,
            Err(e) => return Err(vault.note_error(&c, &e).await),
        };
        vault.forget_key_list();
        drop(c);
        // 4. The signed mode (§26.6), naming the downgrade event as its evidence (install-policy
        // §5; orchestrator decision 2026-11-25): this device completed the change.
        Box::pin(self.write_keyless_mode(vault, event, Some(&cred))).await
    }
}

impl<T: DaemonTransport> DaemonBackend<T> {
    /// [`Request::EkFingerprint`] (D100 F3): this TPM's EK as the server's allowlist names it.
    pub(crate) async fn ek_fingerprint(&self) -> Result<Reply, IpcError> {
        let keys = self.approval_keys();
        let ek_pub = tokio::task::spawn_blocking(move || keys.ek_public())
            .await
            .map_err(|_| internal("TPM task failed"))?
            .map_err(|e| match e {
                ApprovalKeyError::Unavailable => IpcError::new(
                    ErrorCode::NotImplemented,
                    "no TPM here (or this daemon was built without TPM support)",
                ),
                e => approval_ipc(e),
            })?;
        let f = pvault_core::client::EkFingerprint::of(&ek_pub);
        Ok(Reply::EkFingerprint {
            hash_hex: f.hash_hex,
            fingerprint: f.fingerprint,
        })
    }

    /// Row 69 "confirm this PIN" (D101), see [`Request::ConfirmApprovalPin`]: the stored key is
    /// attested with the PIN and pinned only when the reply names it (D99, no trust on first use).
    async fn confirm_approval_pin(
        &self,
        vault: &Vault<T>,
        prompts: &Prompter,
    ) -> Result<(), IpcError> {
        match self.approval_key_trust(vault) {
            KeyTrust::Pinned(_) => return Ok(()),
            KeyTrust::NoKey => {
                return Err(IpcError::new(
                    ErrorCode::Conflict,
                    "this device has no approval key: set its PIN first (Settings → Security → PIN)",
                ));
            }
            KeyTrust::Unconfirmed(_) => {}
        }
        let me = vault.client().await.device_state().device_id;
        let pin = ask_pin(prompts, "confirm this device's PIN with the server").await?;
        let att = self
            .tpm_attestation_session(vault, &me, super::WhichApprovalKey::Stored, Some(&pin))
            .await?;
        let info = {
            let mut c = vault.client().await;
            match c.attest_device(att).await {
                Ok(info) => info,
                Err(e) => {
                    let noted = vault.note_error(&c, &e).await;
                    return Err(another_key_registered(&e).unwrap_or(noted));
                }
            }
        };
        self.pin_if_registered(vault, &info);
        if matches!(self.approval_key_trust(vault), KeyTrust::Pinned(_)) {
            Ok(())
        } else {
            Err(IpcError::new(ErrorCode::Conflict, ANOTHER_KEY_REGISTERED))
        }
    }
}

/// What "confirm this PIN" answers when the server's approval key for this device isn't the stored
/// one (D101).
const ANOTHER_KEY_REGISTERED: &str = "the server's approval key for this device isn't the one \
     stored here: set a new PIN (Settings → Security → PIN) to register a new key";

/// The row 69 refusal of a "confirm this PIN" whose stored key isn't the registered one: the
/// server compares the certified approval key with the registered one before it answers, so this
/// case arrives as `422 attestation_invalid` with the reason `tpm_key_attributes`, not as a reply
/// naming another key. It gets the same text as that reply (crypto §26.7 "Confirm step").
fn another_key_registered(e: &ClientError) -> Option<IpcError> {
    let api = e.api()?;
    (api.is("attestation_invalid") && api.reason() == Some("tpm_key_attributes"))
        .then(|| IpcError::new(ErrorCode::Conflict, ANOTHER_KEY_REGISTERED))
}

/// The stored approval key `stored`, if the row 66/69 reply `info` names it as the registered one
/// (D99): its SHA-256 equals `approval_pk_sha256`. No stored key, another hash or no hash: nothing.
fn key_to_pin(stored: Option<[u8; 65]>, info: &DeviceInfo) -> Option<[u8; 65]> {
    stored.filter(|pk| info.registered_approval_key_is(pk))
}

/// The base every record write starts from (review IP-4 2nd #1): the values this device vetted
/// and remembers, never the raw stored record (whose unproven loosenings it refused). A fresh device
/// (nothing remembered) starts from the stored record, as its first vetting does. The successor's
/// revision still follows the stored record (core `write_account_policy`).
pub(crate) fn vetted_base<T: pvault_core::client::Transport>(
    c: &super::vault::DaemonClient<T>,
) -> Result<pvault_core::policy::AccountPolicy, IpcError> {
    c.vetted_account_policy().map_err(|e| match e {
        pvault_core::client::Error::Protocol(_) => {
            internal("the stored account policy is unreadable")
        }
        e => ce(e),
    })
}

/// An AAGUID as the server writes it (hex, with or without dashes).
fn parse_aaguid(s: &str) -> Option<[u8; 16]> {
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(hex.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

/// What an account-changing request does on this account (crypto §26.3).
pub(crate) enum StepUp {
    /// Keyed (or a Strict build): the step-up ran; go on as before.
    Done,
    /// Keyless, a claim kind this device started is `ready` and now armed: go on, core sends the
    /// action id with the operation.
    Claimed,
    /// Keyless: a delayed action was started; answer this.
    Started(Box<Reply>),
}

/// Asks for the device's PIN alone (a TPM operation that needs it, e.g. certifying the key).
pub(crate) async fn ask_pin(prompts: &Prompter, purpose: &str) -> Result<SecretString, IpcError> {
    let kind = PromptKind::VerifyUser {
        purpose: crate::daemon::purpose_for(&with_pin_hint(purpose, true)),
        method: PromptUnlockMethod::QuickUnlockPin,
        attempts_left: None,
        error: None,
    };
    // IP-9 review H1: the device's PIN goes into the daemon's own overlay only.
    match prompts.ask_overlay(kind, PROMPT_TIMEOUT).await? {
        PromptAnswer::Unlock {
            method: PromptUnlockMethod::QuickUnlockPin,
            secret,
            ..
        }
        | PromptAnswer::Secret(secret) => {
            secret.into_secret_string().ok_or_else(|| bad("not UTF-8"))
        }
        _ => Err(IpcError::new(ErrorCode::Cancelled, "cancelled")),
    }
}

/// The EK certificate and intermediates: from NV, else from the vendor (crypto §26.11.1). A TPM
/// with neither (no vendor service, or a fetch from it that fails) sends no certificate (empty `ek_cert`, no intermediates): the server accepts it only
/// when the admin allowlisted its EK public key (crypto §26.11 GAP-ATT-3 (a), D84; D100 F3), which
/// `pvault device ek-fingerprint` shows for comparison.
pub(crate) async fn ek_certificate(
    start: &super::AttestStart,
) -> Result<(Vec<u8>, Vec<Vec<u8>>), IpcError> {
    if let Some(c) = &start.ek_cert {
        // The NV certificate's issuers through AIA too (crypto §26.11 Linux row): a chain the
        // server's pinned set doesn't cover otherwise. A fetch failure sends the certificate alone
        // (the server then decides).
        #[cfg(feature = "tpm")]
        {
            match pvault_native::tpm::ekcert::fetch_issuers(c).await {
                Ok(i) => return Ok((c.clone(), i)),
                Err(e) => tracing::info!(error = %e, "EK certificate issuers not fetched"),
            }
        }
        return Ok((c.clone(), Vec::new()));
    }
    #[cfg(feature = "tpm")]
    {
        match pvault_native::tpm::ekcert::fetch_chain(&start.ek_info).await {
            Ok(Some(v)) => return Ok(v),
            Ok(None) => {}
            // A vendor service that can't be used now is no vendor service (D100 F3): the
            // allowlist decides, and an EK that isn't on it is refused by the server.
            Err(e) => tracing::warn!(
                error = %e,
                "the TPM's EK certificate couldn't be fetched from its vendor"
            ),
        }
    }
    tracing::info!(
        "this TPM has no EK certificate the daemon can send: \
         the EK public key goes to the server's allowlist check (D84 (a))"
    );
    Ok((Vec::new(), Vec::new()))
}

/// Activation and certifies on the attestation thread, then the evidence.
pub(crate) async fn finish_attestation(
    round: Box<dyn super::AttestRound>,
    activation: TpmActivation,
    ek_cert: Vec<u8>,
    intermediates: Vec<Vec<u8>>,
    approval_pin: Option<&SecretString>,
) -> Result<Attestation, IpcError> {
    let pin = approval_pin.map(|p| SecretString::from_str_copy(p.expose_secret()));
    let act = activation.clone();
    let (secret, sign_key, approval_key) =
        tokio::task::spawn_blocking(move || round.finish(&act, pin.as_ref()))
            .await
            .map_err(|_| internal("attestation task failed"))?
            .map_err(approval_ipc)?;
    Ok(Attestation::Tpm(TpmEvidence {
        attestation_id: activation.attestation_id,
        activation_secret: secret,
        ek_cert,
        intermediates,
        sign_key,
        approval_key,
    }))
}

/// The backfill's removals (D88, D97 review F2): each `gone` key **still active** in `keys` is
/// marked removed at `now` with the evidence found for it. An entry already marked removed (by the
/// sync before the write, e.g. another device's removal) is left as it is: rewriting its
/// `removed_at` or `removed_evidence` would be a rewritten list, which the own write refuses (D101,
/// review L1).
fn mark_gone(
    keys: &mut std::collections::BTreeMap<Vec<u8>, pvault_core::policy::KeyEntry>,
    gone: &[Vec<u8>],
    now: u64,
    removed_by: &std::collections::BTreeMap<Vec<u8>, [u8; 16]>,
) {
    for id in gone {
        if let Some(e) = keys.get_mut(id)
            && e.removed_at_ms.is_none()
        {
            e.removed_at_ms = Some(now);
            e.removed_evidence = removed_by.get(id).copied();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pvault_core::client::ActionDevice;

    /// D101 (review L1): the backfill marks only entries that are still active; one already
    /// removed keeps its time and evidence.
    #[test]
    fn the_backfill_touches_only_active_entries() {
        let entry = |removed: Option<u64>, ev: Option<[u8; 16]>| pvault_core::policy::KeyEntry {
            public_key: vec![1],
            aaguid: [0; 16],
            added_at_ms: 1,
            added_by: [2; 16],
            removed_at_ms: removed,
            evidence: None,
            removed_evidence: ev,
        };
        let mut keys = std::collections::BTreeMap::new();
        keys.insert(vec![1], entry(None, None));
        keys.insert(vec![2], entry(Some(7), Some([0xaa; 16])));
        let found = [(vec![1], [0xbb; 16]), (vec![2], [0xcc; 16])].into();
        mark_gone(&mut keys, &[vec![1], vec![2], vec![3]], 50, &found);
        assert_eq!(keys[&vec![1]].removed_at_ms, Some(50));
        assert_eq!(keys[&vec![1]].removed_evidence, Some([0xbb; 16]));
        assert_eq!(keys[&vec![2]].removed_at_ms, Some(7));
        assert_eq!(keys[&vec![2]].removed_evidence, Some([0xaa; 16]));
        assert_eq!(keys.len(), 2);
    }

    /// D100 F3: a TPM without an EK certificate and without a vendor service goes on to row 68
    /// with no certificate (the server's EK allowlist decides) instead of failing here.
    #[tokio::test]
    async fn no_ek_certificate_goes_to_the_allowlist_path() {
        let start = crate::backend::AttestStart {
            ek_pub: vec![1, 2, 3],
            ek_cert: None,
            ak_public: vec![4, 5, 6],
            #[cfg(feature = "tpm")]
            ek_info: pvault_native::tpm::EkInfo {
                alg: pvault_native::tpm::EkAlg::Rsa2048,
                ek_pub: vec![1, 2, 3],
                ek_cert: None,
                manufacturer: "IBM".into(),
            },
        };
        let (cert, intermediates) = ek_certificate(&start).await.unwrap();
        assert!(cert.is_empty() && intermediates.is_empty());
    }

    /// D100 F3 (review low): a vendor fetch that fails takes the same path as "no vendor
    /// service". The EK here is one AMD's URL can't be built from, so nothing goes on the network.
    #[cfg(feature = "tpm")]
    #[tokio::test]
    async fn vendor_fetch_error_goes_to_the_allowlist_path() {
        let ek_info = pvault_native::tpm::EkInfo {
            alg: pvault_native::tpm::EkAlg::Rsa2048,
            ek_pub: vec![1, 2, 3],
            ek_cert: None,
            manufacturer: "AMD".into(),
        };
        assert!(
            pvault_native::tpm::ekcert::fetch_chain(&ek_info)
                .await
                .is_err()
        );
        let start = crate::backend::AttestStart {
            ek_pub: vec![1, 2, 3],
            ek_cert: None,
            ak_public: vec![4, 5, 6],
            ek_info,
        };
        let (cert, intermediates) = ek_certificate(&start).await.unwrap();
        assert!(cert.is_empty() && intermediates.is_empty());
    }

    fn action(by: DeviceId, target: Option<Vec<u8>>, state: ActionState) -> Action {
        Action {
            action_id: ActionId::from_bytes([1; 16]),
            kind_name: "revoke".into(),
            target,
            state,
            started_at: 1,
            not_before: 2,
            claim_until: None,
            started_by: ActionDevice {
                device_id: by,
                name: "Laptop".into(),
                platform: "linux".into(),
            },
            summary: serde_json::json!({"target_name": "Phone"}),
            ended_at: None,
            ended_by_device: None,
            end_reason: None,
        }
    }

    #[test]
    fn summaries_read_the_servers_keys() {
        // D100 F5: the server's summary keys (api §19.2), not "remove device ?".
        let me = DeviceId::from_bytes([1; 16]);
        let a = action(me, None, ActionState::Pending);
        assert_eq!(summary_text(&a), "remove device Phone");
        let mut k = action(me, None, ActionState::Pending);
        k.kind_name = "key_add".into();
        k.summary = serde_json::json!({
            "model": "YubiKey 5", "credential_fingerprint": "AB12 CD34", "target_name": "Main",
        });
        assert_eq!(summary_text(&k), "add security key YubiKey 5 (AB12 CD34)");
        let mut p = action(me, None, ActionState::Pending);
        p.kind_name = "approval_key".into();
        p.summary = serde_json::json!({"approval_pk": "x", "target_name": "Laptop"});
        assert_eq!(summary_text(&p), "register an approval key for Laptop");
    }

    #[test]
    fn delay_zero_claims_finish_at_once() {
        let me = DeviceId::from_bytes([1; 16]);
        let mut a = action(me, None, ActionState::Ready);
        a.kind_name = "mp_change".into();
        a.claim_until = Some(100);
        assert!(finish_at_once(&a, &me));
        // Pending (a delay), an auto kind, another device's: not finished here.
        a.state = ActionState::Pending;
        assert!(!finish_at_once(&a, &me));
        a.state = ActionState::Ready;
        assert!(!finish_at_once(&a, &DeviceId::from_bytes([2; 16])));
        let r = action(me, None, ActionState::Ready);
        assert!(!finish_at_once(&r, &me));
        // A loosening policy action carries a claim window: finished at once too.
        let mut p = action(me, None, ActionState::Ready);
        p.kind_name = "policy".into();
        p.claim_until = Some(100);
        assert!(finish_at_once(&p, &me));
    }

    fn device(id: DeviceId, enrolled_at: i64) -> DeviceInfo {
        DeviceInfo {
            device_id: id,
            name: String::new(),
            platform: "linux".into(),
            enrolled_at,
            last_seen_at: None,
            last_seen_node: None,
            last_mp_login_at: None,
            quick_unlock: false,
            revoked_at: None,
            revoke_reason: None,
            current: false,
            sign_alg: Some(2),
            key_fingerprint: None,
            attested: None,
            approval_key: None,
            approval_pk_sha256: None,
        }
    }

    /// D99: the stored approval key is pinned only when the reply's hash names it; another key's
    /// hash or no hash (an older server) pins nothing.
    #[test]
    fn a_row_69_reply_pins_only_the_key_it_names() {
        use sha2::{Digest, Sha256};
        let stored = [0x04; 65];
        let mut info = device(DeviceId::from_bytes([1; 16]), 1);
        assert_eq!(super::key_to_pin(Some(stored), &info), None, "absent");
        info.approval_pk_sha256 = Some(Sha256::digest([0x05; 65]).to_vec());
        assert_eq!(super::key_to_pin(Some(stored), &info), None, "mismatch");
        info.approval_pk_sha256 = Some(Sha256::digest(stored).to_vec());
        assert_eq!(
            super::key_to_pin(Some(stored), &info),
            Some(stored),
            "match"
        );
        assert_eq!(super::key_to_pin(None, &info), None, "no stored key");
    }

    /// D101 (review low): row 69 refuses a confirm whose stored key isn't the registered one with
    /// `422 attestation_invalid`; the user still reads "set a new PIN", and other refusals keep
    /// their own text.
    #[test]
    fn a_refused_confirm_for_another_key_says_set_a_new_pin() {
        let refusal = |code: &str, reason: &str| {
            ClientError::from(pvault_core::client::ApiError {
                status: 422,
                code: code.into(),
                message: String::new(),
                retry_after_s: None,
                details: serde_json::json!({ "reason": reason }),
            })
        };
        let e =
            super::another_key_registered(&refusal("attestation_invalid", "tpm_key_attributes"))
                .expect("mapped");
        assert_eq!(e.code, ErrorCode::Conflict);
        assert!(e.message.contains("set a new PIN"), "{}", e.message);
        assert!(
            super::another_key_registered(&refusal("attestation_invalid", "tpm_activation"))
                .is_none()
        );
        assert!(
            super::another_key_registered(&refusal("validation_failed", "tpm_key_attributes"))
                .is_none()
        );
    }

    #[test]
    fn views_use_the_core_rules() {
        let me = DeviceId::from_bytes([1; 16]);
        let other = DeviceId::from_bytes([2; 16]);
        let devices = [device(me, 10), device(other, 20)];
        // Senior to the initiator, also as its target (D89 item 1).
        let rv = action(other, Some(me.as_bytes().to_vec()), ActionState::Pending);
        let list = [rv.clone()];
        assert!(action_view_in(&rv, &me, &list, &devices).can_cancel);
        // Junior target: frozen, nothing to cancel.
        let devices = [device(me, 30), device(other, 20)];
        assert!(!action_view_in(&rv, &me, &list, &devices).can_cancel);
    }

    #[test]
    fn frozen_claims_cannot_finish_and_say_why() {
        let me = DeviceId::from_bytes([1; 16]);
        let mut a = action(me, None, ActionState::Ready);
        a.kind_name = "mp_change".into();
        a.claim_until = Some(100);
        let v = action_view_in(&a, &me, std::slice::from_ref(&a), &[]);
        assert!(v.can_finish && v.can_cancel && v.note.is_none());
        // Frozen: a senior device's open revoke of this one.
        let other = DeviceId::from_bytes([2; 16]);
        let devices = [device(me, 30), device(other, 20)];
        let frozen_by = [
            a.clone(),
            action(other, Some(me.as_bytes().to_vec()), ActionState::Pending),
        ];
        let v = action_view_in(&a, &me, &frozen_by, &devices);
        assert!(!v.can_finish && !v.can_cancel);
        assert!(v.note.as_deref().unwrap().contains("can't finish"));
        // Expired because frozen, and cancelled because a key was added: notices for a week.
        a.state = ActionState::Expired;
        a.end_reason = Some("frozen".into());
        a.ended_at = Some(1_000);
        let mut b = action(DeviceId::from_bytes([2; 16]), None, ActionState::Cancelled);
        b.end_reason = Some("key_added".into());
        b.ended_at = Some(1_000);
        let mut c = action(DeviceId::from_bytes([2; 16]), None, ActionState::Cancelled);
        c.end_reason = Some("cancelled".into());
        c.ended_at = Some(1_000);
        let list = [a, b, c];
        let n = ended_notices_of(&list, &me, &[], 2_000);
        assert_eq!(n.len(), 2);
        assert_eq!(n[0].end_reason.as_deref(), Some("frozen"));
        assert!(n[0].note.as_deref().unwrap().starts_with("Expired"));
        assert!(
            n[1].note
                .as_deref()
                .unwrap()
                .contains("security key was added")
        );
        assert!(ended_notices_of(&list, &me, &[], 1_000 + 8 * 24 * 3_600_000).is_empty());
    }

    #[test]
    fn views_say_what_happens() {
        let me = DeviceId::from_bytes([1; 16]);
        let v = action_view(&action(me, None, ActionState::Pending), &me);
        assert_eq!(v.summary, "remove device Phone");
        assert!(v.started_here && v.can_cancel && !v.can_finish);
        assert_eq!(v.state, "pending");
    }

    #[test]
    fn editor_fields_round_trip_and_refuse_junk() {
        let f = AccountPolicyFields {
            mp_min_bits: Some(90),
            idle_lock_s: Some(300),
            approval: Some("touch".into()),
            quick_unlock: Some("mobile_only".into()),
            features_off: vec!["paste".into()],
            keyring_until_reboot_forbid: true,
            ..Default::default()
        };
        let p = record_from(&f, None).unwrap();
        assert_eq!(fields_of(&p), f);
        let bad_feature = AccountPolicyFields {
            features_off: vec!["teleport".into()],
            ..Default::default()
        };
        assert!(record_from(&bad_feature, None).is_err());
        let low = AccountPolicyFields {
            mp_min_bits: Some(70),
            ..Default::default()
        };
        assert!(record_from(&low, None).is_err());
        // Stricter than Strict passes core's check; looser is ignored there.
        let e =
            pvault_core::policy::effective(&pvault_core::policy::COMPILED, Some(&p), None, None);
        assert!(e.ignored.is_empty());
        let loose = record_from(
            &AccountPolicyFields {
                idle_lock_s: Some(7200),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let e = pvault_core::policy::effective(
            &pvault_core::policy::COMPILED,
            Some(&loose),
            None,
            None,
        );
        assert!(!e.ignored.is_empty());
    }

    /// D90 (1): the TPM locks out → the master password, 3 wrong tries at most; a wrong PIN
    /// before that asks again with the TPM's count.
    #[test]
    fn keyless_approval_falls_back_to_the_master_password() {
        let wrong_mp = || Err(IpcError::new(ErrorCode::WrongCredentials, "wrong"));
        let mut r = KeylessApproval::default();
        assert_eq!(
            r.signed(Err(ApprovalKeyError::WrongPin {
                tries_left: Some(2)
            }))
            .unwrap(),
            ApprovalNext::Ask(wrong_pin_text(Some(2)), Some(2))
        );
        assert!(!r.use_mp);
        assert_eq!(
            r.signed(Err(ApprovalKeyError::LockedOut)).unwrap(),
            ApprovalNext::Ask(LOCKED_OUT_TEXT.into(), None)
        );
        assert!(r.use_mp);
        assert!(matches!(
            r.mp_checked(wrong_mp()),
            Ok(ApprovalNext::Ask(..))
        ));
        assert!(matches!(
            r.mp_checked(wrong_mp()),
            Ok(ApprovalNext::Ask(..))
        ));
        assert_eq!(
            r.mp_checked(wrong_mp()).unwrap_err().code,
            ErrorCode::WrongCredentials
        );
        let mut r = KeylessApproval::default();
        r.signed(Err(ApprovalKeyError::LockedOut)).unwrap();
        assert!(matches!(
            r.mp_checked(wrong_mp()),
            Ok(ApprovalNext::Ask(..))
        ));
        assert_eq!(r.mp_checked(Ok(())).unwrap(), ApprovalNext::Done);
        assert_eq!(
            KeylessApproval::default().signed(Ok(())).unwrap(),
            ApprovalNext::Done
        );
        assert!(
            KeylessApproval::default()
                .signed(Err(ApprovalKeyError::Platform("x".into())))
                .is_err()
        );
    }
}
