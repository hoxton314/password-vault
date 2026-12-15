//! The install policy and keyless mode on the command line (install-policy.md §1, §3.1, §5;
//! crypto §26; api.md §19): `account security`, `approvals`, `actions`, `account policy`,
//! `pin`, `keys make-keyless`, and how a request that started a delayed action is shown.
//!
//! The approval code a new device shows is typed at a no-echo prompt, never taken as an argument
//! (crypto §26.4: the owner must be looking at the new device). Approving, denying, cancelling and
//! finishing make this run the owner connection first (the master password, as `rotate` and
//! `device upgrade-key` do; the daemon refuses them from any other connection, IP-9 review M1).
//! The daemon then asks for this device's PIN (or the master password on a device without an
//! approval key, or after the TPM locked out) in **its own prompt window** only, never here (IP-9
//! review H1): that window names what the PIN approves.
//!
//! Keyless sign-up, recovery and the downgrade exist only in a build with
//! `PVAULT_POLICY_ALLOW_KEYLESS = yes` ([`KEYLESS_BUILD`]); elsewhere they are hidden and refused
//! ([`keyless_gate`]).

use pvault_core::policy::{AccountPolicy, Approval, Feature, QuickUnlock};
use pvault_core::secret::SecretString;
use pvault_native::ipc::{
    AccountModeView, AccountPolicyFields, AccountPolicyView, AccountSecurityView, ActionView,
    ApprovalView, ModeNoticeView, Reply, Request, SecretField,
};
use zeroize::Zeroizing;

use crate::cli::{
    AccountCommand, ActionsCommand, ApprovalPinCommand, ApprovalsCommand, KEYLESS_BUILD,
    PolicyCommand,
};
use crate::commands::{App, reply_as};
use crate::error::CliError;
use crate::format::{clean, duration, table};
use crate::localtime::local_date_ms;
use crate::prompts::{self, VerifyMode};

/// The fixed warning next to every approval (crypto §26.4).
pub const APPROVAL_WARNING: &str = "Only approve a device you are holding right now. Nobody from \
                                    Password Vault will ever ask you for this code.";

/// Where the daemon asks for the PIN that approves or cancels (IP-9 review H1).
pub const PIN_WINDOW_NOTICE: &str = "Confirm in the Password Vault prompt window that opens now: \
     it shows what you are confirming and asks for this device's PIN.";

/// The one-time notice of install-policy §4.
pub const ANCHOR_MISMATCH_NOTICE: &str = "This app was built with a different policy than the \
     server's installation; rebuild it to pick up the server's choices.";

/// Characters in an approval code (crypto §26.4: 8 Crockford base32 characters).
const CODE_LEN: usize = 8;
/// Attempts at typing a well-formed code or a new PIN.
const ATTEMPTS: u32 = 3;
/// How often a keyless enrolment asks whether it was approved (api.md §19.3 row 65).
pub(crate) const ENROL_POLL: std::time::Duration = std::time::Duration::from_secs(2);

/// Refuses a keyless flow in a build that doesn't allow keyless accounts (install-policy §3.1:
/// "the client refuses to sign up, recover or downgrade into keyless mode").
pub(crate) fn keyless_gate(build_allows: bool, what: &str) -> Result<(), CliError> {
    if build_allows {
        Ok(())
    } else {
        Err(CliError::Usage(format!(
            "{what}: this build doesn't allow keyless accounts (PVAULT_POLICY_ALLOW_KEYLESS = no). \
             Keyless mode needs a client built with a profile that allows it."
        )))
    }
}

/// The shortest approval PIN this build accepts: the profile's quick-unlock PIN minimum, never
/// below the platform floor (install-policy §3.5 option 17: 4 on Linux, 6 on Windows).
pub(crate) fn approval_pin_min() -> usize {
    let platform = if cfg!(windows) {
        pvault_core::client::Platform::Windows
    } else {
        pvault_core::client::Platform::Linux
    };
    let min = pvault_core::policy::COMPILED
        .pin_min
        .max(pvault_core::policy::pin_floor(platform));
    usize::try_from(min).unwrap_or(usize::MAX)
}

/// A typed approval code without spaces and dashes, upper-cased (the daemon ignores both too).
pub(crate) fn normalise_code(typed: &str) -> Zeroizing<String> {
    Zeroizing::new(
        typed
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .flat_map(char::to_uppercase)
            .collect(),
    )
}

/// The code a new device shows, as `ABCD-EFGH`.
pub(crate) fn display_code(code: &str) -> Zeroizing<String> {
    let n = normalise_code(code);
    if n.chars().count() == CODE_LEN && n.is_ascii() {
        Zeroizing::new(format!("{}-{}", &n[..4], &n[4..]))
    } else {
        Zeroizing::new(clean(code))
    }
}

/// "in 3h 2m" or "now".
fn countdown(at_ms: i64, now_ms: i64) -> String {
    let left = at_ms.saturating_sub(now_ms) / 1000;
    match u64::try_from(left) {
        Ok(s) if s > 0 => format!("in {}", duration(s)),
        _ => "now".to_owned(),
    }
}

pub(crate) fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// "Started: …. Takes effect at … unless cancelled from another device."
pub(crate) fn action_started_text(a: &ActionView) -> String {
    format!(
        "Started: {}. Takes effect at {} unless cancelled from another device.",
        clean(&a.summary),
        local_date_ms(a.not_before_ms)
    )
}

/// The banners and the state of `account security`.
pub(crate) fn security_text(v: &AccountSecurityView, now: i64) -> String {
    let mut s = String::new();
    let mode = match v.mode {
        AccountModeView::Keyed => "keyed (security keys)",
        AccountModeView::Keyless => {
            "keyless (account changes are delayed; new devices are approved by a typed code)"
        }
        AccountModeView::Unknown => "unknown (update pvault)",
    };
    s += &format!("Mode: {mode}\n");
    match v.notice {
        ModeNoticeView::None | ModeNoticeView::Unknown => {}
        ModeNoticeView::NotConfirmed => {
            s += "Account mode not confirmed: the server and the signed account record disagree, \
                  so this device acts as on a keyed account.\n";
        }
        ModeNoticeView::RefusedByBuild => {
            s += "The server says this account is keyless, but this build doesn't allow keyless \
                  mode: this device acts as on a keyed account.\n";
        }
    }
    if let Some(d) = v.action_delay_s {
        s += &format!("Delay for account changes: {}\n", duration(d));
    }
    let yes_no = |b: bool| if b { "yes" } else { "no" };
    s += &format!(
        "Keyless mode allowed: this build {}, the server {}\n",
        yes_no(v.build_allows_keyless),
        v.server_allows_keyless.map_or("unknown", yes_no)
    );
    if v.approval_key {
        s += "Approval key on this device: yes\n";
    } else {
        s += "Approval key on this device: no";
        if v.mode == AccountModeView::Keyless {
            s += " (make one: pvault pin set)";
        }
        s += "\n";
    }
    let mut banners = Vec::new();
    for a in &v.open_actions {
        let mut b = format!(
            "Account change pending: {} (started by \"{}\", {}{}), takes effect at {} ({}).",
            clean(&a.summary),
            clean(&a.started_by_name),
            clean(&a.started_by_platform),
            if a.started_here { ", this device" } else { "" },
            local_date_ms(a.not_before_ms),
            countdown(a.not_before_ms, now)
        );
        if a.can_cancel {
            b += &format!(
                " If you didn't start it: pvault actions cancel {}",
                clean(&a.id)
            );
        }
        if a.can_finish {
            b += &format!(" Ready: pvault actions finish {}", clean(&a.id));
        }
        if let Some(n) = &a.note {
            b += &format!(" {}", clean(n));
        }
        banners.push(b);
    }
    // D89: changes that ended for a reason worth knowing (a key was added; this device was frozen).
    for a in v.ended_notices.iter().filter(|a| a.note.is_some()) {
        banners.push(format!(
            "Account change {}: {}. {}",
            if a.state == "cancelled" {
                "cancelled"
            } else {
                "expired"
            },
            clean(&a.summary),
            clean(a.note.as_deref().unwrap_or_default())
        ));
    }
    for w in &v.waiting_approvals {
        banners.push(format!(
            "Sign-in waiting for approval: \"{}\" ({}) from {}, expires {}. See pvault approvals",
            clean(&w.device_name),
            clean(&w.platform),
            clean(&w.peer),
            countdown(w.expires_ms, now)
        ));
    }
    if v.below_key_count {
        banners.push(
            "This account has fewer security keys than the server requires: add one with \
             pvault keys add."
                .into(),
        );
    }
    if v.keys_below_authenticator_policy {
        banners.push(
            "Some security keys no longer meet the server's accepted-authenticator policy: see \
             pvault keys."
                .into(),
        );
    }
    if v.keys_unconfirmed {
        banners.push(keys_banner(v.keys_to_confirm));
    }
    if v.anchor_mismatch {
        banners.push(ANCHOR_MISMATCH_NOTICE.into());
    }
    if banners.is_empty() {
        s += "Nothing needs your attention.\n";
    } else {
        for b in banners {
            s += &format!("! {b}\n");
        }
    }
    s
}

fn approval_text(a: &ApprovalView, now: i64) -> String {
    let kind = match a.kind.as_str() {
        "enrol" => "new device".to_owned(),
        "web_login" => "web viewer sign-in".to_owned(),
        other => clean(other),
    };
    // D94: the network address is what the server saw; name and platform are only what the new
    // device says about itself.
    let peer = clean(&a.peer);
    // IP-9 weakness 4 (D97): this device's own address next to it, and the warning for a network
    // none of the account's devices has used.
    let mut extra = String::new();
    if !a.viewer_peer.is_empty() {
        extra += &format!("  This device: {}\n", clean(&a.viewer_peer));
    }
    if let Some(w) = &a.peer_warning {
        extra += &format!("  !! {} !!\n", clean(w));
    }
    format!(
        "{}  ({kind}, {})\n  >> NETWORK ADDRESS: {} <<\n{extra}  Device:      {} ({}), as \
         reported by the new device\n  Fingerprint: {}\n  Expires:     {} ({})\n",
        clean(&a.id),
        clean(&a.state),
        if peer.is_empty() {
            "unknown".to_owned()
        } else {
            peer
        },
        clean(&a.device_name),
        clean(&a.platform),
        clean(&a.fingerprint),
        local_date_ms(a.expires_ms),
        countdown(a.expires_ms, now)
    )
}

/// What to run again after `actions finish`, per claim kind (crypto §26.3).
fn finish_hint(kind: &str) -> &'static str {
    match kind {
        "rotate_keys" => "pvault rotate account (or pvault rotate vaults)",
        "mp_change" => "the master-password change, in pvault-desktop",
        "kit_regen" => "the recovery-kit regeneration, in pvault-desktop",
        "policy" => "pvault account policy set",
        _ => "the same operation, in pvault-desktop",
    }
}

// --- the signed account policy ------------------------------------------------------------------

/// A field of `account policy set`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Field {
    MpMinBits,
    MpMaxAge,
    IdleLock,
    ClipboardClear,
    MobileBgLock,
    PinMin,
    PinTries,
    Approval,
    QuickUnlock,
    KeyringUntilReboot,
    PersistentQuickUnlock,
    SshSessionConfirm,
    Off(Feature),
}

const FEATURES: [Feature; 4] = [
    Feature::SshAgent,
    Feature::Passkeys,
    Feature::FillCardsIds,
    Feature::Paste,
];

const FIELD_NAMES: &str = "mp_min_bits, mp_max_age, idle_lock, clipboard_clear, mobile_bg_lock, \
     pin_min, pin_tries, approval, quick_unlock, keyring_until_reboot, persistent_quick_unlock, \
     ssh_session_confirm, ssh_agent, passkeys, fill_cards_ids, paste";

impl Field {
    fn parse(name: &str) -> Option<Self> {
        let name = name.trim();
        let name = name.strip_suffix("_s").unwrap_or(name);
        Some(match name {
            "mp_min_bits" => Self::MpMinBits,
            "mp_max_age" => Self::MpMaxAge,
            "idle_lock" => Self::IdleLock,
            "clipboard_clear" => Self::ClipboardClear,
            "mobile_bg_lock" => Self::MobileBgLock,
            "pin_min" => Self::PinMin,
            "pin_tries" => Self::PinTries,
            "approval" => Self::Approval,
            "quick_unlock" => Self::QuickUnlock,
            "keyring_until_reboot" => Self::KeyringUntilReboot,
            "persistent_quick_unlock" => Self::PersistentQuickUnlock,
            "ssh_session_confirm" => Self::SshSessionConfirm,
            other => Self::Off(FEATURES.into_iter().find(|f| f.as_str() == other)?),
        })
    }

    fn name(self) -> &'static str {
        match self {
            Self::MpMinBits => "mp_min_bits",
            Self::MpMaxAge => "mp_max_age",
            Self::IdleLock => "idle_lock",
            Self::ClipboardClear => "clipboard_clear",
            Self::MobileBgLock => "mobile_bg_lock",
            Self::PinMin => "pin_min",
            Self::PinTries => "pin_tries",
            Self::Approval => "approval",
            Self::QuickUnlock => "quick_unlock",
            Self::KeyringUntilReboot => "keyring_until_reboot",
            Self::PersistentQuickUnlock => "persistent_quick_unlock",
            Self::SshSessionConfirm => "ssh_session_confirm",
            Self::Off(f) => f.as_str(),
        }
    }

    /// Writes `value` into `f`; refuses a value of the wrong shape.
    fn apply(self, value: &str, f: &mut AccountPolicyFields) -> Result<(), CliError> {
        let bad = |why: &str| CliError::Usage(format!("{}: {why}", self.name()));
        let value = value.trim();
        let number = || value.parse::<u32>().map_err(|_| bad("expected a number"));
        let secs =
            || pvault_core::policy::profile::parse_duration(value).map_err(|e| bad(&e.to_string()));
        let word = |w: &str| {
            if value == w {
                Ok(true)
            } else {
                Err(bad(&format!("only `{w}` is stricter")))
            }
        };
        match self {
            Self::MpMinBits => f.mp_min_bits = Some(number()?),
            Self::PinMin => f.pin_min = Some(number()?),
            Self::PinTries => f.pin_tries = Some(number()?),
            Self::MpMaxAge => f.mp_max_age_s = Some(u64::from(secs()?)),
            Self::IdleLock => f.idle_lock_s = Some(secs()?),
            Self::ClipboardClear => f.clipboard_clear_s = Some(secs()?),
            Self::MobileBgLock => f.mobile_bg_lock_s = Some(secs()?),
            Self::Approval => {
                let a = Approval::parse(value)
                    .ok_or_else(|| bad("expected touch or touch_or_biometric"))?;
                f.approval = Some(a.as_str().to_owned());
            }
            Self::QuickUnlock => {
                let q = QuickUnlock::parse(value)
                    .ok_or_else(|| bad("expected all, mobile_only or none"))?;
                f.quick_unlock = Some(q.as_str().to_owned());
            }
            Self::KeyringUntilReboot => f.keyring_until_reboot_forbid = word("forbid")?,
            Self::PersistentQuickUnlock => f.persistent_quick_unlock_forbid = word("forbid")?,
            Self::SshSessionConfirm => f.ssh_session_confirm_forbid = word("forbid")?,
            Self::Off(feature) => {
                word("off")?;
                if !f.features_off.iter().any(|x| x == feature.as_str()) {
                    f.features_off.push(feature.as_str().to_owned());
                }
            }
        }
        Ok(())
    }
}

/// The IPC fields as `pvault-core`'s record, so the core decides what "looser" means.
fn to_core(f: &AccountPolicyFields) -> AccountPolicy {
    let mut p = AccountPolicy::default();
    p.mp_min_bits = f.mp_min_bits;
    p.mp_max_age_s = f.mp_max_age_s;
    p.idle_lock_s = f.idle_lock_s;
    p.clipboard_clear_s = f.clipboard_clear_s;
    p.mobile_bg_lock_s = f.mobile_bg_lock_s;
    p.pin_min = f.pin_min;
    p.pin_tries = f.pin_tries;
    p.approval = f.approval.as_deref().and_then(Approval::parse);
    p.quick_unlock = f.quick_unlock.as_deref().and_then(QuickUnlock::parse);
    p.keyring_until_reboot_forbid = f.keyring_until_reboot_forbid;
    p.persistent_quick_unlock_forbid = f.persistent_quick_unlock_forbid;
    p.ssh_session_confirm_forbid = f.ssh_session_confirm_forbid;
    p.features_off = f
        .features_off
        .iter()
        .filter_map(|s| FEATURES.into_iter().find(|x| x.as_str() == s))
        .collect();
    p
}

/// The record's fields, with the compiled anchor where the record says nothing (what a new value
/// must be stricter than).
fn fill(record: &AccountPolicyFields, compiled: &AccountPolicyFields) -> AccountPolicyFields {
    let mut f = record.clone();
    f.mp_min_bits = f.mp_min_bits.or(compiled.mp_min_bits);
    f.mp_max_age_s = f.mp_max_age_s.or(compiled.mp_max_age_s);
    f.idle_lock_s = f.idle_lock_s.or(compiled.idle_lock_s);
    f.clipboard_clear_s = f.clipboard_clear_s.or(compiled.clipboard_clear_s);
    f.mobile_bg_lock_s = f.mobile_bg_lock_s.or(compiled.mobile_bg_lock_s);
    f.pin_min = f.pin_min.or(compiled.pin_min);
    f.pin_tries = f.pin_tries.or(compiled.pin_tries);
    f.approval = f.approval.or_else(|| compiled.approval.clone());
    f.quick_unlock = f.quick_unlock.or_else(|| compiled.quick_unlock.clone());
    f.keyring_until_reboot_forbid |= compiled.keyring_until_reboot_forbid;
    f.persistent_quick_unlock_forbid |= compiled.persistent_quick_unlock_forbid;
    f.ssh_session_confirm_forbid |= compiled.ssh_session_confirm_forbid;
    for x in &compiled.features_off {
        if !f.features_off.contains(x) {
            f.features_off.push(x.clone());
        }
    }
    f
}

/// The new record for `account policy set`: every assignment must be stricter than the record (or,
/// where the record has no value, the compiled anchor), or, when the daemon offers loosening, no
/// looser than the compiled anchor; anything else is refused here, before the daemon is asked
/// (install-policy §5).
pub(crate) fn policy_update(
    view: &AccountPolicyView,
    assignments: &[String],
) -> Result<AccountPolicyFields, CliError> {
    let base = fill(&view.record, &view.compiled);
    let base_core = to_core(&base);
    let mut next = view.record.clone();
    for a in assignments {
        let (name, value) = a
            .split_once('=')
            .ok_or_else(|| CliError::Usage(format!("{}: expected FIELD=VALUE", clean(a))))?;
        let field = Field::parse(name).ok_or_else(|| {
            CliError::Usage(format!(
                "unknown field {}; one of: {FIELD_NAMES}",
                clean(name)
            ))
        })?;
        let mut candidate = base.clone();
        field.apply(value, &mut candidate)?;
        if candidate == base {
            return Err(CliError::Usage(format!(
                "{}: {} is not stricter than the current value",
                field.name(),
                clean(value.trim())
            )));
        }
        if !to_core(&candidate).loosened_from(&base_core).is_empty() {
            if !view.loosening_available {
                return Err(CliError::Usage(format!(
                    "{}: {} is looser than the current value; only stricter values can be set",
                    field.name(),
                    clean(value.trim())
                )));
            }
            // A loosening (install-policy §5): never past this build's anchor. The daemon then
            // asks for a `policy` step-up (keyed) or starts the delayed `policy` action (keyless).
            let anchor = to_core(&fill(&AccountPolicyFields::default(), &view.compiled));
            if !to_core(&candidate).loosened_from(&anchor).is_empty() {
                return Err(CliError::Usage(format!(
                    "{}: {} is looser than this build allows",
                    field.name(),
                    clean(value.trim())
                )));
            }
        }
        field.apply(value, &mut next)?;
    }
    Ok(next)
}

/// `14d`, `15m`, `30s`: the largest unit that divides.
fn dur(secs: u64) -> String {
    if secs == 0 {
        "0s".into()
    } else if secs.is_multiple_of(86_400) {
        format!("{}d", secs / 86_400)
    } else if secs.is_multiple_of(3600) {
        format!("{}h", secs / 3600)
    } else if secs.is_multiple_of(60) {
        format!("{}m", secs / 60)
    } else {
        format!("{secs}s")
    }
}

fn policy_rows(f: &AccountPolicyFields) -> Vec<(&'static str, String)> {
    let n = |v: Option<u32>| v.map(|v| v.to_string()).unwrap_or_default();
    let d = |v: Option<u64>| v.map(dur).unwrap_or_default();
    let d32 = |v: Option<u32>| d(v.map(u64::from));
    let forbid = |b: bool| if b { "forbid" } else { "" }.to_owned();
    let mut rows = vec![
        ("mp_min_bits", n(f.mp_min_bits)),
        ("mp_max_age", d(f.mp_max_age_s)),
        ("idle_lock", d32(f.idle_lock_s)),
        ("clipboard_clear", d32(f.clipboard_clear_s)),
        ("mobile_bg_lock", d32(f.mobile_bg_lock_s)),
        ("pin_min", n(f.pin_min)),
        ("pin_tries", n(f.pin_tries)),
        (
            "approval",
            f.approval.as_deref().map(clean).unwrap_or_default(),
        ),
        (
            "quick_unlock",
            f.quick_unlock.as_deref().map(clean).unwrap_or_default(),
        ),
        (
            "keyring_until_reboot",
            forbid(f.keyring_until_reboot_forbid),
        ),
        (
            "persistent_quick_unlock",
            forbid(f.persistent_quick_unlock_forbid),
        ),
        ("ssh_session_confirm", forbid(f.ssh_session_confirm_forbid)),
    ];
    for feat in FEATURES {
        let off = f.features_off.iter().any(|x| x == feat.as_str());
        rows.push((feat.as_str(), if off { "off" } else { "" }.to_owned()));
    }
    rows
}

fn policy_text(v: &AccountPolicyView) -> String {
    let (b, r, e) = (
        policy_rows(&v.compiled),
        policy_rows(&v.record),
        policy_rows(&v.effective),
    );
    let rows: Vec<Vec<String>> = b
        .iter()
        .zip(&r)
        .zip(&e)
        .map(|(((name, b), (_, r)), (_, e))| {
            vec![
                (*name).to_owned(),
                b.clone(),
                if r.is_empty() { "-".into() } else { r.clone() },
                e.clone(),
            ]
        })
        .collect();
    let mut s = format!(
        "Signed account policy, revision {}{}\n",
        v.revision,
        if v.revision == 0 {
            " (no record yet)"
        } else {
            ""
        }
    );
    s += &table(&["FIELD", "BUILD", "ACCOUNT", "APPLIES NOW"], &rows);
    s += "Change: pvault account policy set FIELD=VALUE … (only stricter values)\n";
    s
}

impl App {
    /// Sends `request`, answering a verify prompt with the approval PIN when the daemon asks for
    /// it (approve, cancel).
    async fn call_as_asked(&self, request: Request) -> Result<Reply, CliError> {
        prompts::call_with(&self.client, &self.ui, request, VerifyMode::AsAsked).await
    }

    /// Prints a delayed action a request started (crypto §26.3) instead of its usual result.
    pub(crate) fn print_action_started(&mut self, a: &ActionView) -> Result<(), CliError> {
        if self.json {
            return self.emit_json(&serde_json::json!({ "action_started": a }));
        }
        self.print(&format!("{}\n", action_started_text(a)))
    }

    /// A new PIN for this device (on Linux one PIN for quick unlock and approvals, crypto
    /// §26.5.1), typed twice without echo, at least [`approval_pin_min`] characters.
    pub(crate) fn new_approval_pin(&self) -> Result<SecretString, CliError> {
        let min = approval_pin_min();
        for _ in 0..ATTEMPTS {
            let a = self.ui.secret("New PIN (no echo): ")?;
            if a.expose_secret().chars().count() < min {
                self.ui.notice(&format!(
                    "The PIN needs at least {min} characters; try again."
                ));
                continue;
            }
            let b = self.ui.secret("New PIN again: ")?;
            if a.expose_secret() == b.expose_secret() {
                return Ok(a);
            }
            self.ui.notice("They don't match; try again.");
        }
        Err(CliError::Cancelled)
    }

    pub(crate) async fn security_view(&self) -> Result<AccountSecurityView, CliError> {
        Ok(reply_as!(
            self.call(Request::AccountSecurity).await?,
            Reply::AccountSecurity(v) => v,
            "account_security"
        ))
    }

    fn print_security(&mut self, v: &AccountSecurityView) -> Result<(), CliError> {
        if self.json {
            return self.emit_json(v);
        }
        self.print(&security_text(v, now_ms()))
    }

    pub(crate) async fn account(&mut self, action: AccountCommand) -> Result<(), CliError> {
        match action {
            AccountCommand::Security => {
                let v = self.security_view().await?;
                self.print_security(&v)
            }
            AccountCommand::Policy {
                action: PolicyCommand::Show,
            } => {
                let v = reply_as!(
                    self.call(Request::GetAccountPolicy).await?,
                    Reply::AccountPolicy(v) => v,
                    "get_account_policy"
                );
                self.print_policy(&v)
            }
            AccountCommand::Policy {
                action: PolicyCommand::Set { assignments },
            } => {
                let v = reply_as!(
                    self.call(Request::GetAccountPolicy).await?,
                    Reply::AccountPolicy(v) => v,
                    "get_account_policy"
                );
                let fields = policy_update(&v, &assignments)?;
                self.owner_unlock().await?;
                match self.call(Request::SetAccountPolicy { fields }).await? {
                    Reply::AccountPolicy(v) => self.print_policy(&v),
                    Reply::ActionStarted(a) => self.print_action_started(&a),
                    _ => Err(CliError::UnexpectedReply("set_account_policy")),
                }
            }
        }
    }

    fn print_policy(&mut self, v: &AccountPolicyView) -> Result<(), CliError> {
        if self.json {
            return self.emit_json(v);
        }
        self.print(&policy_text(v))
    }

    // --- approvals (crypto §26.4, api.md §19.3) -------------------------------------------------

    async fn approvals_list(&self) -> Result<Vec<ApprovalView>, CliError> {
        Ok(reply_as!(
            self.call(Request::ListApprovals).await?,
            Reply::Approvals(a) => a,
            "list_approvals"
        ))
    }

    pub(crate) async fn approvals(
        &mut self,
        action: Option<ApprovalsCommand>,
    ) -> Result<(), CliError> {
        match action {
            None => {
                let list = self.approvals_list().await?;
                if self.json {
                    return self.emit_json(&list);
                }
                if list.is_empty() {
                    return self.print("No sign-ins are waiting for an approval.\n");
                }
                let now = now_ms();
                let mut s = format!("{APPROVAL_WARNING}\n\n");
                for a in &list {
                    s += &approval_text(a, now);
                }
                s += "Approve: pvault approvals approve ID (type the code shown on that device). \
                      Deny: pvault approvals deny ID\n";
                self.print(&s)
            }
            Some(ApprovalsCommand::Approve { id }) => self.approve(id).await,
            Some(ApprovalsCommand::Deny { id }) => {
                // IP-9 review M1: the owner connection's.
                self.owner_unlock().await?;
                reply_as!(
                    self.call(Request::DenySignIn { approval_id: id.clone() }).await?,
                    Reply::Ok => (),
                    "deny_sign_in"
                );
                if self.json {
                    self.emit_json(&serde_json::json!({ "denied": id }))
                } else {
                    self.print(&format!("Denied {}.\n", clean(&id)))
                }
            }
        }
    }

    async fn approve(&mut self, id: String) -> Result<(), CliError> {
        if self.json {
            return Err(CliError::Usage(
                "approving is interactive (the code is typed); drop --json".into(),
            ));
        }
        let list = self.approvals_list().await?;
        let a = list
            .into_iter()
            .find(|a| a.id == id)
            .ok_or_else(|| CliError::NotFound(format!("no waiting sign-in {}", clean(&id))))?;
        let ui = self.ui.clone();
        ui.notice(&approval_text(&a, now_ms()));
        ui.notice(APPROVAL_WARNING);
        let mut code = None;
        for _ in 0..ATTEMPTS {
            let typed = ui.secret("Code shown on the new device (no echo): ")?;
            let n = normalise_code(typed.expose_secret());
            drop(typed);
            if n.chars().count() == CODE_LEN && n.chars().all(|c| c.is_ascii_alphanumeric()) {
                code = Some(n);
                break;
            }
            ui.notice(&format!(
                "The code has {CODE_LEN} letters and digits (spaces and dashes don't matter); \
                 try again."
            ));
        }
        let code = code.ok_or(CliError::Cancelled)?;
        if !ui.confirm(&format!(
            "Does the new device show the fingerprint {}?",
            clean(&a.fingerprint)
        ))? {
            ui.notice("Not approved. If you didn't start this sign-in: pvault approvals deny ID");
            return Err(CliError::Cancelled);
        }
        self.owner_unlock().await?;
        ui.notice(PIN_WINDOW_NOTICE);
        reply_as!(
            self.call_as_asked(Request::ApproveSignIn {
                approval_id: a.id.clone(),
                code: SecretField::from_str_copy(&code),
            })
            .await?,
            Reply::Ok => (),
            "approve_sign_in"
        );
        drop(code);
        self.print(&format!(
            "Approved: \"{}\" can finish signing in.\n",
            clean(&a.device_name)
        ))
    }

    // --- delayed actions (crypto §26.3, api.md §19.2) -------------------------------------------

    async fn actions_list(&self, open_only: bool) -> Result<Vec<ActionView>, CliError> {
        Ok(reply_as!(
            self.call(Request::ListActions { open_only }).await?,
            Reply::Actions(a) => a,
            "list_actions"
        ))
    }

    async fn open_action(&self, id: &str) -> Result<ActionView, CliError> {
        self.actions_list(true)
            .await?
            .into_iter()
            .find(|a| a.id == id)
            .ok_or_else(|| CliError::NotFound(format!("no open account change {}", clean(id))))
    }

    pub(crate) async fn actions(
        &mut self,
        all: bool,
        action: Option<ActionsCommand>,
    ) -> Result<(), CliError> {
        match action {
            None => {
                let list = self.actions_list(!all).await?;
                if self.json {
                    return self.emit_json(&list);
                }
                if list.is_empty() {
                    return self.print(if all {
                        "No account changes.\n"
                    } else {
                        "No account changes pending.\n"
                    });
                }
                let now = now_ms();
                let rows: Vec<_> = list
                    .iter()
                    .map(|a| {
                        let mut by = clean(&a.started_by_name);
                        if a.started_here {
                            by.push_str(" (this device)");
                        }
                        let when = match a.state.as_str() {
                            "pending" => format!(
                                "{} ({})",
                                local_date_ms(a.not_before_ms),
                                countdown(a.not_before_ms, now)
                            ),
                            _ => local_date_ms(a.not_before_ms),
                        };
                        vec![
                            clean(&a.id),
                            clean(&a.kind),
                            state_word(a),
                            when,
                            by,
                            clean(&a.summary),
                        ]
                    })
                    .collect();
                let mut s = table(
                    &["ID", "KIND", "STATE", "TAKES EFFECT", "STARTED BY", "WHAT"],
                    &rows,
                );
                for a in list.iter().filter(|a| a.note.is_some()) {
                    s += &format!(
                        "{}: {}\n",
                        clean(&a.id),
                        clean(a.note.as_deref().unwrap_or_default())
                    );
                }
                if list.iter().any(|a| a.can_cancel) {
                    s += "Cancel one you didn't start: pvault actions cancel ID\n";
                }
                if list.iter().any(|a| a.can_finish) {
                    s += "Finish one that is ready: pvault actions finish ID\n";
                }
                self.print(&s)
            }
            Some(ActionsCommand::Cancel { id, yes }) => self.cancel_action(id, yes).await,
            Some(ActionsCommand::Finish { id }) => self.finish_action(id).await,
        }
    }

    async fn cancel_action(&mut self, id: String, yes: bool) -> Result<(), CliError> {
        let a = self.open_action(&id).await?;
        if !a.can_cancel {
            return Err(CliError::Usage(format!(
                "this device can't cancel {}: only the device that started it or one enrolled \
                 before that device can (also when it targets this device), and not while an \
                 older device is removing this one",
                clean(&id)
            )));
        }
        if !yes
            && !self.ask(&format!(
                "Cancel \"{}\" (started by \"{}\")?",
                clean(&a.summary),
                clean(&a.started_by_name)
            ))?
        {
            return Err(CliError::Cancelled);
        }
        self.owner_unlock().await?;
        self.ui.notice(PIN_WINDOW_NOTICE);
        reply_as!(
            self.call_as_asked(Request::CancelAction { action_id: a.id.clone() }).await?,
            Reply::Ok => (),
            "cancel_action"
        );
        if self.json {
            return self.emit_json(&serde_json::json!({ "cancelled": a.id }));
        }
        let mut s = format!("Cancelled: {}.\n", clean(&a.summary));
        if !a.started_here {
            s += &format!(
                "If you didn't start it, someone has your master password and the device \"{}\": \
                 revoke that device (pvault devices revoke ID), change the master password, or \
                 add a security key (pvault keys add).\n",
                clean(&a.started_by_name)
            );
        }
        self.print(&s)
    }

    async fn finish_action(&mut self, id: String) -> Result<(), CliError> {
        let a = self.open_action(&id).await?;
        if !a.can_finish {
            let why = if !a.started_here {
                "only the device that started it can finish it".to_owned()
            } else if let Some(n) = &a.note {
                clean(n)
            } else {
                format!(
                    "it isn't ready yet; it takes effect at {}",
                    local_date_ms(a.not_before_ms)
                )
            };
            return Err(CliError::Usage(format!(
                "can't finish {}: {why}",
                clean(&id)
            )));
        }
        // IP-9 review M1: the owner connection's.
        self.owner_unlock().await?;
        reply_as!(
            self.call(Request::ClaimAction { action_id: a.id.clone() }).await?,
            Reply::Ok => (),
            "claim_action"
        );
        if self.json {
            return self.emit_json(&serde_json::json!({ "claimed": a.id, "kind": a.kind }));
        }
        self.print(&format!(
            "Ready to finish: {}. Now run {} again on this device to finish it.\n",
            clean(&a.summary),
            finish_hint(&a.kind)
        ))
    }

    // --- this device's PIN (crypto §26.5, §26.5.1: one PIN for quick unlock and approvals) -----

    pub(crate) async fn approval_pin(
        &mut self,
        action: ApprovalPinCommand,
    ) -> Result<(), CliError> {
        if self.json {
            return Err(CliError::Usage("pin is interactive; drop --json".into()));
        }
        self.owner_unlock().await?;
        if matches!(action, ApprovalPinCommand::Confirm) {
            return self.confirm_approval_pin().await;
        }
        let (current, current_quick) = match action {
            ApprovalPinCommand::Set | ApprovalPinCommand::Confirm => (None, None),
            ApprovalPinCommand::Change => {
                let current = self.ui.secret("Current PIN (no echo): ")?;
                // A device set up before D90 may still have a separate quick-unlock PIN: ask it
                // once, so that both become the new one (crypto §26.5.1).
                let quick = if self.security_view().await?.pins_separate {
                    let q = self.ui.secret(
                        "Old quick-unlock PIN, if it was different (Enter = the same; no echo): ",
                    )?;
                    (!q.expose_secret().is_empty()).then_some(q)
                } else {
                    None
                };
                (Some(current), quick)
            }
        };
        let new = self.new_approval_pin()?;
        let reply = self
            .call(Request::SetApprovalPin {
                current: current.as_ref().map(SecretField::from_secret_string),
                current_quick: current_quick.as_ref().map(SecretField::from_secret_string),
                new: SecretField::from_secret_string(&new),
            })
            .await?;
        drop((current, current_quick, new));
        match reply {
            Reply::AccountSecurity(_) => self.print(match action {
                ApprovalPinCommand::Set | ApprovalPinCommand::Confirm => {
                    "This device's PIN is set.\n"
                }
                // IP-9 review L3 (crypto §26.5.1).
                ApprovalPinCommand::Change => {
                    "The PIN is changed: quick unlock and approvals use the new one.\n\
                     A copy of this device's key files still opens with the old PIN: if you think \
                     the PIN and this computer's files leaked, remove this device and sign it in \
                     again (a new key) instead.\n"
                }
            }),
            Reply::ActionStarted(a) => self.print_action_started(&a),
            _ => Err(CliError::UnexpectedReply("set_approval_pin")),
        }
    }

    /// `pvault pin confirm` (D101): row 69 with the PIN, typed in the daemon's prompt.
    async fn confirm_approval_pin(&mut self) -> Result<(), CliError> {
        let v = self.security_view().await?;
        if !v.approval_key {
            return Err(CliError::Usage(
                "this device has no PIN yet: run `pvault pin set`".into(),
            ));
        }
        if !v.approval_key_unconfirmed {
            return self.print("This device's PIN is already confirmed.\n");
        }
        self.ui
            .notice("Type this device's PIN in the prompt that opens (the TPM attests the key).");
        let r = self.call(Request::ConfirmApprovalPin).await?;
        reply_as!(r, Reply::AccountSecurity(_) => (), "confirm_approval_pin");
        self.print("This device's PIN is confirmed: approvals and cancels now use it.\n")
    }

    // --- the signed key list (D88) --------------------------------------------------------------

    pub(crate) async fn confirm_keys(&mut self) -> Result<(), CliError> {
        if self.json {
            return Err(CliError::Usage(
                "keys confirm is interactive; drop --json".into(),
            ));
        }
        self.owner_unlock().await?;
        self.ui.notice(
            "Each security key the signed key list doesn't hold yet needs one touch (and its PIN).",
        );
        let v = reply_as!(
            self.call(Request::ConfirmSecurityKeys).await?,
            Reply::AccountSecurity(v) => v,
            "confirm_security_keys"
        );
        self.ui.notice("Security keys confirmed.");
        self.print_security(&v)
    }

    // --- downgrade (crypto §26.6) ---------------------------------------------------------------

    pub(crate) async fn make_keyless(&mut self, key_id: String) -> Result<(), CliError> {
        keyless_gate(KEYLESS_BUILD, "keys make-keyless")?;
        if self.json {
            return Err(CliError::Usage(
                "make-keyless is interactive; drop --json".into(),
            ));
        }
        let ui = self.ui.clone();
        ui.notice(
            "This removes the account's last security key and makes it keyless. Then anyone with \
             your master password and one of your enrolled devices controls the account after \
             the delay unless you cancel, and new devices are approved by a typed code. The \
             server, this build and every enrolled device must allow it.",
        );
        let typed = ui.line("Type keyless to continue: ")?;
        if typed.trim() != "keyless" {
            return Err(CliError::Cancelled);
        }
        self.owner_unlock().await?;
        ui.notice("Insert that security key. You'll be asked for its PIN and a touch.");
        let v = reply_as!(
            self.call(Request::MakeAccountKeyless { key_id }).await?,
            Reply::AccountSecurity(v) => v,
            "make_account_keyless"
        );
        if !self.json {
            ui.notice("The account is keyless now.");
        }
        self.print_security(&v)
    }
}

/// The D88 banner: how many keys this device still has to confirm (one `pvault keys confirm`
/// confirms them all, one touch each), or the list update when only removed keys are stale.
fn keys_banner(n: u32) -> String {
    match n {
        0 => "Update your signed key list: pvault keys confirm.".into(),
        1 => "1 security key still needs confirming on this device (one touch): pvault keys \
              confirm."
            .into(),
        n => format!(
            "{n} security keys still need confirming on this device (one touch each): pvault keys \
             confirm."
        ),
    }
}

/// The STATE column: the state, with why it ended when that matters (D89).
fn state_word(a: &ActionView) -> String {
    match (a.state.as_str(), a.end_reason.as_deref()) {
        ("cancelled", Some("key_added")) => "cancelled (key added)".into(),
        ("expired", Some("frozen")) => "expired (device being removed)".into(),
        ("superseded", Some("target_gone")) => "superseded (target gone)".into(),
        _ => clean(&a.state),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_keys_banner_counts_what_is_left() {
        assert!(super::keys_banner(0).starts_with("Update your signed key list"));
        assert!(super::keys_banner(1).starts_with("1 security key still needs"));
        assert!(super::keys_banner(3).starts_with("3 security keys still need"));
    }

    fn action(id: &str, summary: &str) -> ActionView {
        ActionView {
            id: id.into(),
            kind: "revoke".into(),
            state: "pending".into(),
            started_ms: 0,
            not_before_ms: 7_200_000,
            claim_until_ms: None,
            started_by_name: "laptop".into(),
            started_by_platform: "linux".into(),
            started_here: false,
            summary: summary.into(),
            can_cancel: true,
            can_finish: false,
            end_reason: None,
            note: None,
        }
    }

    #[test]
    fn ended_states_say_why() {
        let mut a = action("a1", "remove device Laptop");
        assert_eq!(state_word(&a), "pending");
        a.state = "cancelled".into();
        a.end_reason = Some("key_added".into());
        assert_eq!(state_word(&a), "cancelled (key added)");
        a.state = "expired".into();
        a.end_reason = Some("frozen".into());
        assert_eq!(state_word(&a), "expired (device being removed)");
        a.end_reason = Some("expired".into());
        assert_eq!(state_word(&a), "expired");
    }

    #[test]
    fn the_strict_build_refuses_keyless_flows() {
        let e = keyless_gate(false, "signup --keyless").unwrap_err();
        assert_eq!(e.exit_code(), crate::error::code::USAGE);
        assert!(e.to_string().contains("doesn't allow keyless accounts"));
        assert!(keyless_gate(true, "signup --keyless").is_ok());
        // This build's own answer follows its profile.
        assert_eq!(
            keyless_gate(KEYLESS_BUILD, "x").is_ok(),
            pvault_core::policy::COMPILED.allow_keyless
        );
    }

    #[test]
    fn codes_are_normalised() {
        assert_eq!(normalise_code(" abcd-efgh\n").as_str(), "ABCDEFGH");
        assert_eq!(normalise_code("AB CD EF GH").as_str(), "ABCDEFGH");
        assert_eq!(display_code("abcdefgh").as_str(), "ABCD-EFGH");
        assert_eq!(display_code("ABCD-EFGH").as_str(), "ABCD-EFGH");
        assert_eq!(display_code("x\x1b").as_str(), "x");
    }

    #[test]
    fn security_banners() {
        let v = AccountSecurityView {
            mode: AccountModeView::Keyless,
            notice: ModeNoticeView::None,
            build_allows_keyless: true,
            server_allows_keyless: Some(true),
            below_key_count: true,
            keys_below_authenticator_policy: true,
            action_delay_s: Some(86_400),
            approval_key: false,
            approval_key_unconfirmed: false,
            open_actions: vec![action("a1", "remove device Laptop")],
            ended_notices: vec![{
                let mut e = action("e1", "change the master password");
                e.state = "cancelled".into();
                e.end_reason = Some("key_added".into());
                e.note = Some("Cancelled because a security key was added.".into());
                e
            }],
            waiting_approvals: vec![],
            anchor_mismatch: true,
            pins_separate: false,
            keys_unconfirmed: false,
            keys_to_confirm: 0,
        };
        let t = security_text(&v, 0);
        assert!(t.contains("Mode: keyless"));
        assert!(t.contains("Delay for account changes: 1d 0h"));
        assert!(t.contains("pvault pin set"));
        assert!(t.contains("remove device Laptop"));
        assert!(t.contains("(in 2h 0m)"));
        assert!(t.contains("pvault actions cancel a1"));
        assert!(t.contains(
            "Account change cancelled: change the master password. Cancelled because a security key"
        ));
        assert!(t.contains("fewer security keys"));
        assert!(t.contains("accepted-authenticator policy"));
        assert!(t.contains(ANCHOR_MISMATCH_NOTICE));
        let v = AccountSecurityView {
            mode: AccountModeView::Keyed,
            notice: ModeNoticeView::NotConfirmed,
            build_allows_keyless: false,
            server_allows_keyless: None,
            below_key_count: false,
            keys_below_authenticator_policy: false,
            action_delay_s: None,
            approval_key: false,
            approval_key_unconfirmed: false,
            open_actions: vec![],
            ended_notices: vec![],
            waiting_approvals: vec![],
            anchor_mismatch: false,
            pins_separate: false,
            keys_unconfirmed: false,
            keys_to_confirm: 0,
        };
        let t = security_text(&v, 0);
        assert!(t.contains("Account mode not confirmed"));
        assert!(t.contains("Nothing needs your attention."));
        assert!(!t.contains("pin set"));
    }

    #[test]
    fn started_action_text() {
        let t = action_started_text(&action("a1", "remove device \x1b[2JLaptop"));
        assert!(t.starts_with("Started: remove device [2JLaptop. Takes effect at 1970-01-01 0"));
        assert!(t.ends_with(" unless cancelled from another device."));
    }

    fn policy_view() -> AccountPolicyView {
        AccountPolicyView {
            revision: 3,
            record: AccountPolicyFields {
                idle_lock_s: Some(600),
                approval: Some("touch".into()),
                ..Default::default()
            },
            compiled: AccountPolicyFields {
                mp_min_bits: Some(80),
                mp_max_age_s: Some(14 * 86_400),
                idle_lock_s: Some(900),
                clipboard_clear_s: Some(30),
                mobile_bg_lock_s: Some(60),
                pin_min: Some(4),
                pin_tries: Some(5),
                approval: Some("touch".into()),
                quick_unlock: Some("all".into()),
                ..Default::default()
            },
            effective: AccountPolicyFields::default(),
            loosening_available: false,
        }
    }

    #[test]
    fn policy_set_loosens_down_to_the_anchor_when_offered() {
        let mut v = policy_view();
        v.loosening_available = true;
        let set =
            |a: &[&str]| policy_update(&v, &a.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>());
        // The record says 10 m; the anchor (Strict) 15 m: back to 15 m is a loosening it allows.
        assert_eq!(set(&["idle_lock=15m"]).unwrap().idle_lock_s, Some(900));
        assert!(set(&["idle_lock=16m"]).is_err(), "past the anchor");
        assert!(set(&["pin_tries=6"]).is_err(), "past the anchor");
    }

    #[test]
    fn policy_set_accepts_only_stricter_values() {
        let v = policy_view();
        let set =
            |a: &[&str]| policy_update(&v, &a.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>());
        let f = set(&[
            "idle_lock=5m",
            "mp_min_bits=90",
            "paste=off",
            "quick_unlock=none",
        ])
        .unwrap();
        assert_eq!(f.idle_lock_s, Some(300));
        assert_eq!(f.mp_min_bits, Some(90));
        assert_eq!(f.features_off, vec!["paste".to_owned()]);
        assert_eq!(f.quick_unlock.as_deref(), Some("none"));
        assert_eq!(f.approval.as_deref(), Some("touch"), "kept from the record");
        assert!(f.mp_max_age_s.is_none(), "untouched fields stay unset");
        assert_eq!(
            set(&["mp_max_age=7d"]).unwrap().mp_max_age_s,
            Some(7 * 86_400)
        );
        assert_eq!(
            set(&["clipboard_clear_s=10s"]).unwrap().clipboard_clear_s,
            Some(10)
        );
        assert!(
            set(&["keyring_until_reboot=forbid"])
                .unwrap()
                .keyring_until_reboot_forbid
        );
        for bad in [
            "idle_lock=15m",               // looser than the record's 10 m
            "idle_lock=10m",               // equal: not stricter
            "mp_min_bits=80",              // equal to the anchor
            "mp_min_bits=79",              // looser
            "pin_tries=6",                 // looser than the anchor
            "approval=touch_or_biometric", // looser
            "keyring_until_reboot=allow",  // never stricter
            "paste=on",                    // only off
            "idle_lock=soon",              // malformed
            "colour=red",                  // unknown
            "idle_lock",                   // no value
        ] {
            let e = set(&[bad]).unwrap_err();
            assert_eq!(e.exit_code(), crate::error::code::USAGE, "{bad}");
        }
        let t = policy_text(&v);
        assert!(t.contains("revision 3"));
        assert!(t.contains("idle_lock"));
        assert!(t.contains("10m"));
    }
}
