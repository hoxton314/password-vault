//! Settings → Security, IP-4: the signed account policy (install-policy §5) and the device's PIN
//! for approvals (crypto §26.5, §26.5.1).
//!
//! **Account policy.** "Show…" loads [`Request::GetAccountPolicy`]; each option then shows the
//! value this app was built with (the compiled anchor, the loosest it may be), the signed record's
//! value and the value that applies now, with an input for the new value. A new value may only be
//! stricter than the record and the anchor ([`bound`]); while the daemon says loosening isn't
//! available, the editor says so and offers tightening only. Features can only be switched off, and
//! the "forbid" switches only turned on. Save sends [`Request::SetAccountPolicy`] (the daemon asks for
//! the master password again). An empty number field keeps the record's value.
//!
//! **One PIN (D90, crypto §26.5.1).** On Linux the approval key's PIN is the quick-unlock PIN.
//! This section offers "PIN for approvals · Set PIN…" ([`Request::SetApprovalPin`] without
//! `current`) only while this device has no approval key and keyless mode is allowed by this build
//! and the daemon's. Once it has one, the PIN is changed from the Quick unlock section's "Change
//! PIN…", which opens this module's [`dialog`] (the current PIN, the old quick-unlock PIN when
//! [`AccountSecurityView::pins_separate`], the new one twice). At least
//! [`keyless::MIN_APPROVAL_PIN`] characters. On a keyless account registering a new key is the
//! delayed `approval_key` action: [`Reply::ActionStarted`].
//!
//! **Confirm PIN (D101, crypto §26.7).** A device whose approval key isn't pinned yet
//! ([`AccountSecurityView::approval_key_unconfirmed`], an install from before IP-9) approves with the
//! master password until its PIN is confirmed. "Confirm PIN…" sends [`Request::ConfirmApprovalPin`]:
//! the daemon asks for the PIN in its own prompt and attests the key with the server (row 69).

use iced::widget::{column, container, row};
use iced::{Alignment, Element};
use pvault_native::ipc::{
    AccountPolicyFields, AccountPolicyView, AccountSecurityView, ErrorCode, Reply, Request,
};
use pvault_ui::widget::{self as ui, ButtonSize};
use pvault_ui::{ButtonKind, Tone, space};

use super::keyless::{self, MIN_APPROVAL_PIN};
use super::parts::{self, button};
use crate::ipc::{Effect, Outcome};
use crate::secret_input::SecretInput;
use crate::widgets::Toast;

/// Field id: the current PIN.
pub const PIN_CURRENT_INPUT: &str = "approval-pin-current";
/// IP-9 review L3 (crypto §26.5.1): what a PIN change doesn't do.
pub const CHANGE_PIN_NOTE: &str = "Changing the PIN doesn't make a copy of this device's key \
     files useless: a copy still opens with the old PIN. If you think the PIN or this computer's \
     files leaked, set up a new PIN on a new key instead (remove this device and sign it in \
     again).";
/// Field id: the old quick-unlock PIN of a device from before D90 (if it was different).
pub const PIN_CURRENT_QUICK_INPUT: &str = "approval-pin-current-quick";
/// Field id: the new PIN.
pub const PIN_NEW_INPUT: &str = "approval-pin-new";
/// Field id: the new PIN again.
pub const PIN_AGAIN_INPUT: &str = "approval-pin-again";

/// A numeric option of the record (install-policy §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Num {
    /// Option 7: minimum master-password strength, bits.
    MpMinBits,
    /// Option 8a: master password again after.
    MpMaxAge,
    /// Option 19: idle lock.
    IdleLock,
    /// Option 20: clipboard clear.
    Clipboard,
    /// Option 21: mobile background lock.
    MobileBg,
    /// Option 17: minimum quick-unlock PIN length.
    PinMin,
    /// Option 18: wrong PINs before the quick-unlock record is wiped.
    PinTries,
}

impl Num {
    /// Every numeric option, in the editor's order.
    pub const ALL: [Num; 7] = [
        Num::MpMinBits,
        Num::MpMaxAge,
        Num::IdleLock,
        Num::Clipboard,
        Num::MobileBg,
        Num::PinMin,
        Num::PinTries,
    ];

    /// Label.
    pub fn label(self) -> &'static str {
        match self {
            Self::MpMinBits => "Minimum master-password strength",
            Self::MpMaxAge => "Master password again after",
            Self::IdleLock => "Lock after idle",
            Self::Clipboard => "Clear copied secrets after",
            Self::MobileBg => "Phones: lock in the background after",
            Self::PinMin => "Shortest quick-unlock PIN",
            Self::PinTries => "Wrong PINs before quick unlock is wiped",
        }
    }

    /// The unit the field is typed in.
    pub fn unit(self) -> &'static str {
        match self {
            Self::MpMinBits => "bits",
            Self::MpMaxAge => "days",
            Self::IdleLock => "min",
            Self::Clipboard | Self::MobileBg => "s",
            Self::PinMin => "characters",
            Self::PinTries => "tries",
        }
    }

    /// The wire value (seconds for times) of one typed unit.
    pub fn scale(self) -> u64 {
        match self {
            Self::MpMaxAge => 86_400,
            Self::IdleLock => 60,
            _ => 1,
        }
    }

    /// Whether a higher value is stricter (minimums); else lower is (time limits, tries).
    pub fn higher_is_stricter(self) -> bool {
        matches!(self, Self::MpMinBits | Self::PinMin)
    }

    /// The field's value in `f`.
    pub fn get(self, f: &AccountPolicyFields) -> Option<u64> {
        match self {
            Self::MpMinBits => f.mp_min_bits.map(u64::from),
            Self::MpMaxAge => f.mp_max_age_s,
            Self::IdleLock => f.idle_lock_s.map(u64::from),
            Self::Clipboard => f.clipboard_clear_s.map(u64::from),
            Self::MobileBg => f.mobile_bg_lock_s.map(u64::from),
            Self::PinMin => f.pin_min.map(u64::from),
            Self::PinTries => f.pin_tries.map(u64::from),
        }
    }

    fn set(self, f: &mut AccountPolicyFields, v: Option<u64>) {
        let small = v.and_then(|v| u32::try_from(v).ok());
        match self {
            Self::MpMinBits => f.mp_min_bits = small,
            Self::MpMaxAge => f.mp_max_age_s = v,
            Self::IdleLock => f.idle_lock_s = small,
            Self::Clipboard => f.clipboard_clear_s = small,
            Self::MobileBg => f.mobile_bg_lock_s = small,
            Self::PinMin => f.pin_min = small,
            Self::PinTries => f.pin_tries = small,
        }
    }

    /// `a` is at least as strict as `b`.
    pub fn at_least_as_strict(self, a: u64, b: u64) -> bool {
        if self.higher_is_stricter() {
            a >= b
        } else {
            a <= b
        }
    }

    /// The stricter of two values.
    pub fn strictest(self, a: Option<u64>, b: Option<u64>) -> Option<u64> {
        match (a, b) {
            (Some(a), Some(b)) => Some(if self.at_least_as_strict(a, b) { a } else { b }),
            (a, b) => a.or(b),
        }
    }

    /// A wire value as the editor shows it (`14 days`, `90 s`).
    pub fn show(self, v: Option<u64>) -> String {
        match v {
            None => "not set".into(),
            Some(v) if v % self.scale() == 0 => format!("{} {}", v / self.scale(), self.unit()),
            Some(v) => format!("{v} s"),
        }
    }

    /// A wire value as the field holds it (in [`Num::unit`]s; whole units only).
    fn typed(self, v: Option<u64>) -> String {
        match v {
            Some(v) if v % self.scale() == 0 => (v / self.scale()).to_string(),
            _ => String::new(),
        }
    }
}

/// Option 11's values, loosest first.
pub const APPROVALS: [&str; 2] = ["touch_or_biometric", "touch"];
/// Option 16's values, loosest first.
pub const QUICK_UNLOCK: [&str; 3] = ["all", "mobile_only", "none"];
/// Options 36–39, which can only be switched off.
pub const FEATURES: [(&str, &str); 4] = [
    ("paste", "Paste"),
    ("ssh_agent", "ssh-agent"),
    ("passkeys", "Passkeys"),
    ("fill_cards_ids", "Fill cards and identities"),
];

fn rank(order: &[&str], v: Option<&str>) -> Option<usize> {
    v.and_then(|v| order.iter().position(|o| *o == v))
}

/// The bound a new value must be at least as strict as: the record's and the anchor's strictest,
/// or only the anchor's while loosening is available.
pub fn bound(p: &AccountPolicyView, n: Num) -> Option<u64> {
    if p.loosening_available {
        n.get(&p.compiled)
    } else {
        n.strictest(n.get(&p.compiled), n.get(&p.record))
    }
}

/// The loosest allowed index of an ordered choice (`order` loosest first).
fn choice_floor(
    p: &AccountPolicyView,
    order: &[&str],
    get: fn(&AccountPolicyFields) -> Option<&str>,
) -> usize {
    let compiled = rank(order, get(&p.compiled)).unwrap_or(0);
    if p.loosening_available {
        compiled
    } else {
        compiled.max(rank(order, get(&p.record)).unwrap_or(0))
    }
}

fn approval_of(f: &AccountPolicyFields) -> Option<&str> {
    f.approval.as_deref()
}

fn quick_of(f: &AccountPolicyFields) -> Option<&str> {
    f.quick_unlock.as_deref()
}

/// The editor's form.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Form {
    /// The numbers, as typed (in [`Num::unit`]s), in [`Num::ALL`]'s order.
    pub nums: [String; 7],
    /// Option 11.
    pub approval: Option<String>,
    /// Option 16.
    pub quick_unlock: Option<String>,
    /// Option 12 forbidden.
    pub keyring_forbid: bool,
    /// Option 9 forbidden.
    pub persistent_forbid: bool,
    /// Option 13 forbidden.
    pub ssh_confirm_forbid: bool,
    /// Options 36–39 switched off.
    pub features_off: Vec<String>,
}

impl Form {
    /// The form for the record `p.record`.
    pub fn from_view(p: &AccountPolicyView) -> Self {
        let r = &p.record;
        Self {
            nums: Num::ALL.map(|n| n.typed(n.get(r))),
            approval: r.approval.clone(),
            quick_unlock: r.quick_unlock.clone(),
            keyring_forbid: r.keyring_until_reboot_forbid,
            persistent_forbid: r.persistent_quick_unlock_forbid,
            ssh_confirm_forbid: r.ssh_session_confirm_forbid,
            features_off: r.features_off.clone(),
        }
    }

    fn num(&self, n: Num) -> &str {
        let i = Num::ALL.iter().position(|x| *x == n).unwrap_or(0);
        &self.nums[i]
    }
}

/// The fields to send for `form`, or why not: every value at least as strict as its [`bound`].
pub fn build(p: &AccountPolicyView, form: &Form) -> Result<AccountPolicyFields, String> {
    let mut f = AccountPolicyFields::default();
    for n in Num::ALL {
        let typed = form.num(n).trim();
        let v = if typed.is_empty() {
            n.get(&p.record)
        } else {
            let units: u64 = typed
                .parse()
                .map_err(|_| format!("{}: whole {} only.", n.label(), n.unit()))?;
            let v = units
                .checked_mul(n.scale())
                .ok_or_else(|| format!("{}: too large.", n.label()))?;
            if v == 0 && !n.higher_is_stricter() {
                return Err(format!("{}: more than 0.", n.label()));
            }
            Some(v)
        };
        if let (Some(v), Some(b)) = (v, bound(p, n))
            && !n.at_least_as_strict(v, b)
        {
            let word = if n.higher_is_stricter() {
                "at least"
            } else {
                "at most"
            };
            return Err(format!("{}: {word} {}.", n.label(), n.show(Some(b))));
        }
        n.set(&mut f, v);
    }
    let check = |order: &[&str],
                 get: fn(&AccountPolicyFields) -> Option<&str>,
                 v: &Option<String>,
                 label: &str|
     -> Result<Option<String>, String> {
        match rank(order, v.as_deref()) {
            None if v.is_some() => Err(format!("{label}: unknown value.")),
            None => Ok(get(&p.record).map(str::to_owned)),
            Some(i) if i < choice_floor(p, order, get) => {
                Err(format!("{label}: only stricter choices."))
            }
            Some(_) => Ok(v.clone()),
        }
    };
    f.approval = check(&APPROVALS, approval_of, &form.approval, "Approvals")?;
    f.quick_unlock = check(&QUICK_UNLOCK, quick_of, &form.quick_unlock, "Quick unlock")?;
    let keep = |new: bool, rec: bool, compiled: bool, label: &str| -> Result<bool, String> {
        if (compiled || (rec && !p.loosening_available)) && !new {
            return Err(format!("{label}: can't be allowed again here."));
        }
        Ok(new)
    };
    f.keyring_until_reboot_forbid = keep(
        form.keyring_forbid,
        p.record.keyring_until_reboot_forbid,
        p.compiled.keyring_until_reboot_forbid,
        "Keyring until reboot",
    )?;
    f.persistent_quick_unlock_forbid = keep(
        form.persistent_forbid,
        p.record.persistent_quick_unlock_forbid,
        p.compiled.persistent_quick_unlock_forbid,
        "Quick unlock after restarts",
    )?;
    f.ssh_session_confirm_forbid = keep(
        form.ssh_confirm_forbid,
        p.record.ssh_session_confirm_forbid,
        p.compiled.ssh_session_confirm_forbid,
        "ssh-agent per-session confirm",
    )?;
    let must_stay_off = p
        .compiled
        .features_off
        .iter()
        .chain(if p.loosening_available {
            [].iter()
        } else {
            p.record.features_off.iter()
        });
    for feature in must_stay_off {
        if !form.features_off.contains(feature) {
            return Err(format!("{feature}: can't be switched on again here."));
        }
    }
    let mut off: Vec<String> = form
        .features_off
        .iter()
        .filter(|f| FEATURES.iter().any(|(k, _)| k == f))
        .cloned()
        .collect();
    off.sort();
    off.dedup();
    f.features_off = off;
    Ok(f)
}

/// Calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// `GetAccountPolicy`.
    Load,
    /// `SetAccountPolicy`.
    Save,
    /// `SetApprovalPin`.
    Pin,
    /// `ConfirmApprovalPin`.
    ConfirmPin,
}

/// State.
#[derive(Default)]
pub struct State {
    /// The shell's account security view.
    pub security: Option<AccountSecurityView>,
    /// The record as last loaded (the editor is open while `Some`).
    pub policy: Option<AccountPolicyView>,
    /// The form.
    pub form: Form,
    /// The running call.
    pub busy: Option<Op>,
    /// Last error (the editor's, or the PIN dialog's while it is open).
    pub error: Option<String>,
    /// The daemon doesn't know the request (an older daemon).
    pub unsupported: bool,
    /// The PIN dialog is open.
    pub pin_open: bool,
    /// The current PIN (to change it).
    pub pin_current: SecretInput,
    /// The old quick-unlock PIN, if it was different (a device from before D90).
    pub pin_current_quick: SecretInput,
    /// The new PIN.
    pub pin_new: SecretInput,
    /// The new PIN again.
    pub pin_again: SecretInput,
}

/// Messages.
#[derive(Debug, Clone)]
pub enum Msg {
    /// Load and show the editor.
    Open,
    /// Close it (the form is dropped).
    Close,
    /// A number typed.
    Num(Num, String),
    /// Option 11 chosen.
    Approval(String),
    /// Option 16 chosen.
    QuickUnlock(String),
    /// Option 12 forbidden.
    KeyringForbid(bool),
    /// Option 9 forbidden.
    PersistentForbid(bool),
    /// Option 13 forbidden.
    SshConfirmForbid(bool),
    /// A feature switched off (`true`) or back on (`false`, only where allowed).
    FeatureOff(String, bool),
    /// Save.
    Save,
    /// Open the PIN dialog.
    OpenPin,
    /// Close it.
    ClosePin,
    /// The current PIN typed.
    PinCurrent(SecretInput),
    /// The old quick-unlock PIN typed (if it was different).
    PinCurrentQuick(SecretInput),
    /// The new PIN typed.
    PinNew(SecretInput),
    /// The new PIN again.
    PinAgain(SecretInput),
    /// Set or change it.
    SubmitPin,
    /// Confirm the stored key's PIN with the server (row 69).
    ConfirmPin,
    /// A daemon answer.
    Reply(Op, Outcome),
}

/// The shell's latest account security view.
pub fn set_security(s: &mut State, v: Option<&AccountSecurityView>) {
    s.security = v.cloned();
    if !pin_offered(s) && s.busy != Some(Op::Pin) {
        close_pin(s);
    }
}

/// Whether the PIN dialog may open (see the module docs): to set it, or to change it.
pub fn pin_offered(s: &State) -> bool {
    s.security
        .as_ref()
        .is_some_and(|v| v.approval_key || (keyless::keyless_build() && v.build_allows_keyless))
}

/// Whether "Confirm PIN…" is offered: an approval key not pinned yet (D101).
pub fn confirm_pin_offered(s: &State) -> bool {
    s.security
        .as_ref()
        .is_some_and(|v| v.approval_key && v.approval_key_unconfirmed)
}

/// Whether this device has an approval key (then the dialog changes its PIN).
pub fn has_approval_key(s: &State) -> bool {
    s.security.as_ref().is_some_and(|v| v.approval_key)
}

/// A device from before D90 that may still have two PINs: the dialog also asks for the old
/// quick-unlock PIN.
pub fn pins_separate(s: &State) -> bool {
    s.security.as_ref().is_some_and(|v| v.pins_separate)
}

fn close_pin(s: &mut State) {
    s.pin_open = false;
    s.pin_current = SecretInput::default();
    s.pin_current_quick = SecretInput::default();
    s.pin_new = SecretInput::default();
    s.pin_again = SecretInput::default();
}

/// What is wrong with the PIN dialog's fields (`None`: ready).
pub fn pin_problem(s: &State) -> Option<String> {
    if has_approval_key(s) && s.pin_current.is_empty() {
        return Some("Type your current PIN.".into());
    }
    if s.pin_new.expose().chars().count() < MIN_APPROVAL_PIN {
        return Some(format!(
            "The PIN needs at least {MIN_APPROVAL_PIN} characters."
        ));
    }
    if !s.pin_new.same_as(&s.pin_again) {
        return Some("The two new PINs don't match.".into());
    }
    None
}

/// Update.
pub fn update(s: &mut State, msg: Msg) -> Effect<Msg> {
    let typing = matches!(
        msg,
        Msg::Reply(..)
            | Msg::PinCurrent(_)
            | Msg::PinCurrentQuick(_)
            | Msg::PinNew(_)
            | Msg::PinAgain(_)
    );
    if s.busy.is_some() && !typing {
        return Effect::None;
    }
    let edit = |s: &mut State, f: &dyn Fn(&mut Form)| {
        if s.policy.is_some() {
            f(&mut s.form);
            s.error = None;
        }
    };
    match msg {
        Msg::Open => {
            if !s.unsupported {
                s.busy = Some(Op::Load);
                s.error = None;
                return Effect::call(Request::GetAccountPolicy, |o| Msg::Reply(Op::Load, o));
            }
        }
        Msg::Close => {
            s.policy = None;
            s.form = Form::default();
            s.error = None;
        }
        Msg::Num(n, v) => {
            let v: String = v.chars().filter(char::is_ascii_digit).take(10).collect();
            edit(s, &|f| {
                let i = Num::ALL.iter().position(|x| *x == n).unwrap_or(0);
                f.nums[i] = v.clone();
            });
        }
        Msg::Approval(v) => {
            if let Some(p) = &s.policy
                && rank(&APPROVALS, Some(&v))
                    .is_some_and(|i| i >= choice_floor(p, &APPROVALS, approval_of))
            {
                edit(s, &|f| f.approval = Some(v.clone()));
            }
        }
        Msg::QuickUnlock(v) => {
            if let Some(p) = &s.policy
                && rank(&QUICK_UNLOCK, Some(&v))
                    .is_some_and(|i| i >= choice_floor(p, &QUICK_UNLOCK, quick_of))
            {
                edit(s, &|f| f.quick_unlock = Some(v.clone()));
            }
        }
        Msg::KeyringForbid(on) => {
            if on || forbid_can_lift(s, |f| f.keyring_until_reboot_forbid) {
                edit(s, &|f| f.keyring_forbid = on);
            }
        }
        Msg::PersistentForbid(on) => {
            if on || forbid_can_lift(s, |f| f.persistent_quick_unlock_forbid) {
                edit(s, &|f| f.persistent_forbid = on);
            }
        }
        Msg::SshConfirmForbid(on) => {
            if on || forbid_can_lift(s, |f| f.ssh_session_confirm_forbid) {
                edit(s, &|f| f.ssh_confirm_forbid = on);
            }
        }
        Msg::FeatureOff(feature, off) => {
            if !FEATURES.iter().any(|(k, _)| *k == feature) {
                return Effect::None;
            }
            if off {
                edit(s, &|f| {
                    if !f.features_off.contains(&feature) {
                        f.features_off.push(feature.clone());
                    }
                });
            } else if feature_can_return(s, &feature) {
                edit(s, &|f| f.features_off.retain(|x| *x != feature));
            }
        }
        Msg::Save => {
            let Some(p) = &s.policy else {
                return Effect::None;
            };
            match build(p, &s.form) {
                Ok(fields) => {
                    s.busy = Some(Op::Save);
                    s.error = None;
                    return Effect::call(Request::SetAccountPolicy { fields }, |o| {
                        Msg::Reply(Op::Save, o)
                    });
                }
                Err(e) => s.error = Some(e),
            }
        }
        Msg::OpenPin => {
            if pin_offered(s) {
                close_pin(s);
                s.pin_open = true;
                s.error = None;
                return Effect::Focus(if has_approval_key(s) {
                    PIN_CURRENT_INPUT
                } else {
                    PIN_NEW_INPUT
                });
            }
        }
        Msg::ConfirmPin => {
            if !confirm_pin_offered(s) {
                return Effect::None;
            }
            s.error = None;
            s.busy = Some(Op::ConfirmPin);
            return Effect::call(Request::ConfirmApprovalPin, |o| {
                Msg::Reply(Op::ConfirmPin, o)
            });
        }
        Msg::ClosePin => {
            close_pin(s);
            s.error = None;
        }
        Msg::PinCurrent(v) => s.pin_current = v,
        Msg::PinCurrentQuick(v) => s.pin_current_quick = v,
        Msg::PinNew(v) => s.pin_new = v,
        Msg::PinAgain(v) => s.pin_again = v,
        Msg::SubmitPin => {
            if !s.pin_open {
                return Effect::None;
            }
            if let Some(p) = pin_problem(s) {
                s.error = Some(p);
                return Effect::None;
            }
            let current = has_approval_key(s).then(|| s.pin_current.to_field());
            let current_quick =
                (has_approval_key(s) && pins_separate(s) && !s.pin_current_quick.is_empty())
                    .then(|| s.pin_current_quick.to_field());
            let new = s.pin_new.to_field();
            s.busy = Some(Op::Pin);
            s.error = None;
            return Effect::call(
                Request::SetApprovalPin {
                    current,
                    current_quick,
                    new,
                },
                |o| Msg::Reply(Op::Pin, o),
            );
        }
        Msg::Reply(op, o) => {
            s.busy = None;
            return on_reply(s, op, o);
        }
    }
    Effect::None
}

/// A forbid switch may go back off only while loosening is available and the build doesn't
/// forbid it.
fn forbid_can_lift(s: &State, get: fn(&AccountPolicyFields) -> bool) -> bool {
    s.policy
        .as_ref()
        .is_some_and(|p| !get(&p.compiled) && (p.loosening_available || !get(&p.record)))
}

fn feature_can_return(s: &State, feature: &str) -> bool {
    let f = feature.to_owned();
    s.policy.as_ref().is_some_and(|p| {
        !p.compiled.features_off.contains(&f)
            && (p.loosening_available || !p.record.features_off.contains(&f))
    })
}

fn on_reply(s: &mut State, op: Op, o: Outcome) -> Effect<Msg> {
    match o {
        Ok(r) => match (op, &*r) {
            (Op::Load | Op::Save, Reply::AccountPolicy(p)) => {
                s.form = Form::from_view(p);
                s.policy = Some(p.clone());
                if op == Op::Save {
                    return Effect::Notify(Toast::safe("Account policy saved."));
                }
                Effect::None
            }
            (_, Reply::ActionStarted(a)) => {
                if op == Op::Pin {
                    close_pin(s);
                }
                Effect::Notify(keyless::started_toast(a))
            }
            (Op::Pin, Reply::AccountSecurity(v)) => {
                close_pin(s);
                let changed = has_approval_key(s);
                s.security = Some(v.clone());
                Effect::Notify(Toast::safe(if changed {
                    "PIN changed."
                } else {
                    "PIN set."
                }))
            }
            (Op::ConfirmPin, Reply::AccountSecurity(v)) => {
                s.security = Some(v.clone());
                Effect::Notify(Toast::safe(
                    "PIN confirmed: approvals on this computer use it now.",
                ))
            }
            (Op::Pin, Reply::Ok) => {
                close_pin(s);
                Effect::Notify(Toast::safe("PIN saved."))
            }
            _ => {
                s.error = Some("Unexpected answer from the daemon.".into());
                Effect::None
            }
        },
        Err(e) if e.is_cancel() => Effect::None,
        Err(e)
            if op == Op::Load
                && matches!(
                    e.code,
                    Some(ErrorCode::Unsupported | ErrorCode::NotImplemented)
                ) =>
        {
            s.unsupported = true;
            Effect::None
        }
        Err(e) => {
            s.error = Some(match (op, e.code) {
                (Op::Pin, Some(ErrorCode::WrongCredentials)) => {
                    "That isn't your current PIN.".into()
                }
                _ => e.text(),
            });
            Effect::None
        }
    }
}

/// The section in Settings → Security.
pub fn section(s: &State) -> Element<'_, Msg> {
    let idle = s.busy.is_none();
    let mut rows: Vec<Element<'_, Msg>> = Vec::new();
    // Setting it only: once the device has an approval key, the PIN is changed from Quick
    // unlock's "Change PIN…" (one PIN, crypto §26.5.1).
    if pin_offered(s) && !has_approval_key(s) {
        rows.push(parts::setting_row(
            "PIN for approvals",
            Some(
                "Approves new devices and cancels account changes on this computer with this \
                 device's PIN, the same one as quick unlock; the TPM checks it"
                    .into(),
            ),
            button(
                "Set PIN…",
                ButtonKind::Secondary,
                None,
                idle.then_some(Msg::OpenPin),
            ),
        ));
    }
    if confirm_pin_offered(s) {
        let action: Element<'_, Msg> = if s.busy == Some(Op::ConfirmPin) {
            parts::busy("Confirming…", ButtonKind::Secondary)
        } else {
            button(
                "Confirm PIN…",
                ButtonKind::Secondary,
                None,
                idle.then_some(Msg::ConfirmPin),
            )
        };
        rows.push(parts::setting_row(
            "Confirm this device's PIN",
            Some(
                "This computer's PIN isn't confirmed with the server yet, so approvals ask for the \
                 master password. Confirming attests the key with the TPM; the PIN is asked in \
                 pvault's own prompt"
                    .into(),
            ),
            action,
        ));
    }
    let policy_action: Element<'_, Msg> = if s.unsupported {
        ui::caption("Not available from this pvault-daemon").into()
    } else if s.busy == Some(Op::Load) {
        parts::busy("Loading…", ButtonKind::Secondary)
    } else if s.policy.is_some() {
        button("Close", ButtonKind::Ghost, None, idle.then_some(Msg::Close))
    } else {
        button(
            "Show…",
            ButtonKind::Secondary,
            None,
            idle.then_some(Msg::Open),
        )
    };
    rows.push(parts::setting_row(
        "Account policy",
        Some("Signed limits every device of the account applies; they can only be stricter than this app's".into()),
        policy_action,
    ));
    let mut c = column![parts::rows_card(rows)].spacing(space::M);
    if let Some(p) = &s.policy {
        c = c.push(editor(s, p));
    }
    if let Some(e) = s.error.as_deref().filter(|_| !s.pin_open) {
        c = c.push(parts::error_banner(e));
    }
    parts::section("Account", None, c)
}

/// The editor: per option the anchor, the record, what applies now, and the new value.
fn editor<'a>(s: &'a State, p: &'a AccountPolicyView) -> Element<'a, Msg> {
    let idle = s.busy.is_none();
    let mut rows: Vec<Element<'a, Msg>> = Vec::new();
    for n in Num::ALL {
        let i = Num::ALL.iter().position(|x| *x == n).unwrap_or(0);
        let words = format!(
            "This app: {} · record: {} · now: {} · {} {}",
            n.show(n.get(&p.compiled)),
            n.show(n.get(&p.record)),
            n.show(n.get(&p.effective)),
            if n.higher_is_stricter() {
                "at least"
            } else {
                "at most"
            },
            n.show(bound(p, n)),
        );
        let on_input: Option<Box<dyn Fn(String) -> Msg + 'a>> =
            idle.then(|| Box::new(move |v| Msg::Num(n, v)) as Box<dyn Fn(String) -> Msg + 'a>);
        let field = row![
            ui::input("", &s.form.nums[i], pvault_ui::Field::Normal)
                .font(pvault_ui::fonts::mono())
                .width(88)
                .on_input_maybe(on_input)
                .on_submit_maybe(idle.then_some(Msg::Save)),
            container(ui::caption(n.unit())).width(72),
        ]
        .spacing(space::S)
        .align_y(Alignment::Center);
        rows.push(parts::setting_row(n.label(), Some(words), field.into()));
    }
    rows.push(choice_row(
        "Approvals on keyed accounts",
        &APPROVALS,
        &["Touch (biometrics later)", "Key touch only"],
        s.form.approval.as_deref(),
        choice_floor(p, &APPROVALS, approval_of),
        idle,
        Msg::Approval,
        &p.compiled.approval,
        &p.record.approval,
        &p.effective.approval,
    ));
    rows.push(choice_row(
        "Quick unlock",
        &QUICK_UNLOCK,
        &["All devices", "Phones only", "Off"],
        s.form.quick_unlock.as_deref(),
        choice_floor(p, &QUICK_UNLOCK, quick_of),
        idle,
        Msg::QuickUnlock,
        &p.compiled.quick_unlock,
        &p.record.quick_unlock,
        &p.effective.quick_unlock,
    ));
    let forbid =
        |label: &'static str, on: bool, can_lift: bool, msg: fn(bool) -> Msg| -> Element<'a, Msg> {
            let enabled = idle && (!on || can_lift);
            parts::setting_row(
                label,
                Some(if on && !can_lift {
                    "Forbidden; can't be allowed again here".into()
                } else {
                    "Turn on to forbid it on every device".into()
                }),
                ui::toggle("", on, enabled.then_some(msg(!on))).into(),
            )
        };
    rows.push(forbid(
        "Forbid keeping the keyring open until reboot",
        s.form.keyring_forbid,
        forbid_can_lift(s, |f| f.keyring_until_reboot_forbid),
        Msg::KeyringForbid,
    ));
    rows.push(forbid(
        "Forbid quick unlock after restarts",
        s.form.persistent_forbid,
        forbid_can_lift(s, |f| f.persistent_quick_unlock_forbid),
        Msg::PersistentForbid,
    ));
    rows.push(forbid(
        "Forbid ssh-agent per-session confirm",
        s.form.ssh_confirm_forbid,
        forbid_can_lift(s, |f| f.ssh_session_confirm_forbid),
        Msg::SshConfirmForbid,
    ));
    for (key, label) in FEATURES {
        let off = s.form.features_off.iter().any(|f| f == key);
        let can_return = feature_can_return(s, key);
        let enabled = idle && (!off || can_return);
        rows.push(parts::setting_row(
            label,
            Some(if off && !can_return {
                "Switched off; can't be switched on again here".into()
            } else {
                "Switch off for every device of the account".into()
            }),
            ui::toggle(
                "",
                !off,
                enabled.then(|| Msg::FeatureOff(key.to_owned(), !off)),
            )
            .into(),
        ));
    }
    let mut c = column![].spacing(space::M);
    if !p.loosening_available {
        c = c.push(ui::banner(
            Tone::Info,
            "",
            "Loosening isn't available yet; you can only tighten.",
            None,
        ));
    }
    c = c.push(parts::rows_card(rows));
    c = c.push(parts::actions(
        vec![ui::caption(format!("Record revision {}", p.revision)).into()],
        vec![
            button(
                "Cancel",
                ButtonKind::Ghost,
                None,
                idle.then_some(Msg::Close),
            ),
            if s.busy == Some(Op::Save) {
                parts::busy("Saving…", ButtonKind::Primary)
            } else {
                button(
                    "Save policy",
                    ButtonKind::Primary,
                    None,
                    (idle && s.form != Form::from_view(p)).then_some(Msg::Save),
                )
            },
        ],
    ));
    c.into()
}

/// An ordered choice: only values at least as strict as `floor` are offered.
#[allow(clippy::too_many_arguments)]
fn choice_row<'a>(
    label: &'static str,
    order: &'static [&'static str],
    words: &'static [&'static str],
    current: Option<&str>,
    floor: usize,
    idle: bool,
    msg: fn(String) -> Msg,
    compiled: &Option<String>,
    record: &Option<String>,
    effective: &Option<String>,
) -> Element<'a, Msg> {
    let name = |v: &Option<String>| -> &'static str {
        rank(order, v.as_deref()).map_or("not set", |i| words[i])
    };
    let selected = rank(order, current);
    let control = pvault_ui::blocks::segmented_compact(order.iter().enumerate().map(|(i, v)| {
        (
            words[i],
            selected == Some(i),
            (idle && i >= floor).then(|| msg((*v).to_owned())),
        )
    }));
    parts::setting_row(
        label,
        Some(format!(
            "This app: {} · record: {} · now: {}",
            name(compiled),
            name(record),
            name(effective)
        )),
        control,
    )
}

/// The PIN dialog over `page`, while open.
pub fn dialog<'a, M: Clone + 'a>(
    page: Element<'a, M>,
    s: &'a State,
    map: impl Fn(Msg) -> M + Copy + 'a,
) -> Element<'a, M> {
    if !s.pin_open {
        return page;
    }
    let idle = s.busy.is_none();
    let change = has_approval_key(s);
    let mut body = column![].spacing(space::M);
    if change {
        body = body.push(parts::secret_field(
            PIN_CURRENT_INPUT,
            "Current PIN",
            &s.pin_current,
            idle.then_some(Msg::PinCurrent as fn(SecretInput) -> Msg),
            None,
            None,
        ));
        if pins_separate(s) {
            body = body.push(parts::secret_field(
                PIN_CURRENT_QUICK_INPUT,
                "Old quick-unlock PIN, if it was different",
                &s.pin_current_quick,
                idle.then_some(Msg::PinCurrentQuick as fn(SecretInput) -> Msg),
                None,
                None,
            ));
            body = body.push(ui::caption(
                "Quick unlock and approvals now share one PIN. Leave this empty if your \
                 quick-unlock PIN was the same.",
            ));
        }
    }
    body = body.push(parts::secret_field(
        PIN_NEW_INPUT,
        if change { "New PIN" } else { "PIN" },
        &s.pin_new,
        idle.then_some(Msg::PinNew as fn(SecretInput) -> Msg),
        None,
        None,
    ));
    body = body.push(parts::secret_field(
        PIN_AGAIN_INPUT,
        "Again",
        &s.pin_again,
        idle.then_some(Msg::PinAgain as fn(SecretInput) -> Msg),
        idle.then_some(Msg::SubmitPin),
        None,
    ));
    body = body.push(ui::caption(format!(
        "At least {MIN_APPROVAL_PIN} characters. One PIN on this computer: it unlocks quickly and \
         approves new devices and account changes. The TPM checks it and locks out after too \
         many wrong ones; then the master password is needed."
    )));
    if change {
        body = body.push(ui::caption(CHANGE_PIN_NOTE));
    }
    if let Some(e) = &s.error {
        body = body.push(ui::error_line(e.as_str()));
    }
    let act: Element<'a, Msg> = if s.busy == Some(Op::Pin) {
        ui::button_busy("Saving…", ButtonKind::Primary, ButtonSize::Dialog, 0.0).into()
    } else {
        ui::button(
            if change { "Change PIN" } else { "Set PIN" },
            ButtonKind::Primary,
            ButtonSize::Dialog,
            Some("Enter"),
            (idle && pin_problem(s).is_none()).then_some(Msg::SubmitPin),
        )
        .into()
    };
    body = body.push(ui::dialog_actions(
        None,
        vec![
            ui::button(
                "Cancel",
                ButtonKind::Secondary,
                ButtonSize::Dialog,
                Some("Esc"),
                idle.then_some(Msg::ClosePin),
            )
            .into(),
            act,
        ],
    ));
    let d: Element<'a, Msg> = ui::dialog(
        "settings · security",
        if change {
            "Change your PIN"
        } else {
            "Set this device's PIN"
        },
        body,
        None,
    );
    let d = parts::with_keys(d, vec![(parts::Chord::Escape, Msg::ClosePin)]);
    ui::modal(page, d.map(map))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::{UiError, ok};
    use crate::screens::keyless::test_support::{action, security};
    use pvault_core::theme::Theme;
    use pvault_native::ipc::AccountModeView;

    fn view_with(record: AccountPolicyFields, loosening: bool) -> AccountPolicyView {
        AccountPolicyView {
            revision: 3,
            record,
            compiled: AccountPolicyFields {
                mp_min_bits: Some(80),
                mp_max_age_s: Some(14 * 86_400),
                idle_lock_s: Some(3600),
                clipboard_clear_s: Some(90),
                mobile_bg_lock_s: Some(300),
                pin_min: Some(4),
                pin_tries: Some(5),
                approval: Some("touch_or_biometric".into()),
                quick_unlock: Some("all".into()),
                ..AccountPolicyFields::default()
            },
            effective: AccountPolicyFields::default(),
            loosening_available: loosening,
        }
    }

    fn opened(p: AccountPolicyView) -> State {
        let mut s = State::default();
        let e = update(&mut s, Msg::Open);
        assert_eq!(e.requests(), ["get_account_policy"]);
        update(&mut s, e.answer(ok(Reply::AccountPolicy(p))).unwrap());
        s
    }

    #[test]
    fn only_stricter_values_are_accepted() {
        let record = AccountPolicyFields {
            idle_lock_s: Some(1800),
            mp_min_bits: Some(90),
            ..AccountPolicyFields::default()
        };
        let p = view_with(record, false);
        assert_eq!(bound(&p, Num::IdleLock), Some(1800), "the record's tighter");
        assert_eq!(bound(&p, Num::Clipboard), Some(90), "the anchor");
        assert_eq!(bound(&p, Num::MpMinBits), Some(90));
        let mut s = opened(p.clone());
        assert_eq!(s.form.nums[2], "30", "minutes");
        // Looser than the record: refused.
        update(&mut s, Msg::Num(Num::IdleLock, "45".into()));
        assert!(update(&mut s, Msg::Save).requests().is_empty());
        assert!(s.error.as_deref().unwrap().contains("at most 30 min"));
        // Looser than the anchor (no record): refused.
        update(&mut s, Msg::Num(Num::IdleLock, "10".into()));
        update(&mut s, Msg::Num(Num::Clipboard, "120".into()));
        assert!(update(&mut s, Msg::Save).requests().is_empty());
        // Minimums go the other way.
        update(&mut s, Msg::Num(Num::Clipboard, "30".into()));
        update(&mut s, Msg::Num(Num::MpMinBits, "85".into()));
        assert!(update(&mut s, Msg::Save).requests().is_empty());
        assert!(s.error.as_deref().unwrap().contains("at least 90 bits"));
        update(&mut s, Msg::Num(Num::MpMinBits, "100".into()));
        // Zero time limits aren't a value.
        update(&mut s, Msg::Num(Num::PinTries, "0".into()));
        assert!(update(&mut s, Msg::Save).requests().is_empty());
        update(&mut s, Msg::Num(Num::PinTries, "".into()));
        let e = update(&mut s, Msg::Save);
        match e.request_list().as_slice() {
            [Request::SetAccountPolicy { fields }] => {
                assert_eq!(fields.idle_lock_s, Some(600));
                assert_eq!(fields.clipboard_clear_s, Some(30));
                assert_eq!(fields.mp_min_bits, Some(100));
                assert_eq!(fields.pin_tries, None, "empty keeps the record (none)");
            }
            other => panic!("{other:?}"),
        }
        let back = view_with(AccountPolicyFields::default(), false);
        let e = update(&mut s, e.answer(ok(Reply::AccountPolicy(back))).unwrap());
        assert!(matches!(e, Effect::Notify(_)));
        // Letters are dropped as typed.
        update(&mut s, Msg::Num(Num::PinMin, "6a".into()));
        assert_eq!(s.form.nums[5], "6");
    }

    #[test]
    fn choices_switches_and_features_only_tighten() {
        let record = AccountPolicyFields {
            quick_unlock: Some("mobile_only".into()),
            keyring_until_reboot_forbid: true,
            features_off: vec!["paste".into()],
            ..AccountPolicyFields::default()
        };
        let mut s = opened(view_with(record.clone(), false));
        update(&mut s, Msg::QuickUnlock("all".into()));
        assert_eq!(
            s.form.quick_unlock.as_deref(),
            Some("mobile_only"),
            "looser: ignored"
        );
        update(&mut s, Msg::QuickUnlock("none".into()));
        assert_eq!(s.form.quick_unlock.as_deref(), Some("none"));
        update(&mut s, Msg::Approval("touch".into()));
        assert_eq!(s.form.approval.as_deref(), Some("touch"));
        update(&mut s, Msg::KeyringForbid(false));
        assert!(s.form.keyring_forbid, "can't be lifted");
        update(&mut s, Msg::SshConfirmForbid(true));
        assert!(s.form.ssh_confirm_forbid);
        update(&mut s, Msg::FeatureOff("paste".into(), false));
        assert!(
            s.form.features_off.contains(&"paste".to_owned()),
            "stays off"
        );
        update(&mut s, Msg::FeatureOff("passkeys".into(), true));
        update(&mut s, Msg::FeatureOff("made_up".into(), true));
        let e = update(&mut s, Msg::Save);
        match e.request_list().as_slice() {
            [Request::SetAccountPolicy { fields }] => {
                assert_eq!(fields.quick_unlock.as_deref(), Some("none"));
                assert!(fields.keyring_until_reboot_forbid && fields.ssh_session_confirm_forbid);
                assert_eq!(fields.features_off, ["passkeys", "paste"]);
            }
            other => panic!("{other:?}"),
        }
        // A form forced looser is still refused by `build`.
        let p = view_with(record.clone(), false);
        let mut f = Form::from_view(&p);
        f.keyring_forbid = false;
        assert!(build(&p, &f).is_err());
        let mut f = Form::from_view(&p);
        f.features_off.clear();
        assert!(build(&p, &f).is_err());
        let mut f = Form::from_view(&p);
        f.quick_unlock = Some("all".into());
        assert!(build(&p, &f).is_err());
        // With loosening available, back to the anchor (not past it) is allowed.
        let p = view_with(record, true);
        let mut f = Form::from_view(&p);
        f.keyring_forbid = false;
        f.features_off.clear();
        f.quick_unlock = Some("all".into());
        f.nums[2] = "60".into();
        assert!(build(&p, &f).is_ok());
        f.nums[2] = "61".into();
        assert!(build(&p, &f).is_err());
    }

    #[test]
    fn unsupported_hides_the_editor() {
        let mut s = State::default();
        let e = update(&mut s, Msg::Open);
        update(
            &mut s,
            e.answer(Err(UiError::with_code(ErrorCode::Unsupported, "old")))
                .unwrap(),
        );
        assert!(s.unsupported && s.policy.is_none() && s.error.is_none());
        assert!(update(&mut s, Msg::Open).requests().is_empty());
    }

    /// D101: "Confirm PIN…" only for an approval key not pinned yet; it sends
    /// `ConfirmApprovalPin` and takes the new view.
    #[test]
    fn an_unconfirmed_pin_is_confirmed_with_the_server() {
        let mut s = State::default();
        let mut v = security(AccountModeView::Keyless);
        v.approval_key = true;
        set_security(&mut s, Some(&v));
        assert!(!confirm_pin_offered(&s));
        assert!(update(&mut s, Msg::ConfirmPin).requests().is_empty());
        v.approval_key_unconfirmed = true;
        set_security(&mut s, Some(&v));
        assert!(confirm_pin_offered(&s));
        let e = update(&mut s, Msg::ConfirmPin);
        assert!(matches!(
            e.request_list().as_slice(),
            [Request::ConfirmApprovalPin]
        ));
        assert_eq!(s.busy, Some(Op::ConfirmPin));
        v.approval_key_unconfirmed = false;
        update(&mut s, e.answer(ok(Reply::AccountSecurity(v))).unwrap());
        assert!(s.busy.is_none() && !confirm_pin_offered(&s));
    }

    #[test]
    fn approval_pin_set_and_change() {
        let mut s = State::default();
        let mut v = security(AccountModeView::Keyless);
        set_security(&mut s, Some(&v));
        assert_eq!(pin_offered(&s), keyless::keyless_build());
        if !keyless::keyless_build() {
            // The Strict build: no approval PIN row unless the device already has a key.
            assert!(matches!(update(&mut s, Msg::OpenPin), Effect::None));
            assert!(!s.pin_open);
            v.approval_key = true;
            set_security(&mut s, Some(&v));
            assert!(pin_offered(&s), "an existing key's PIN can be changed");
            v.approval_key = false;
            s.security = Some(v.clone());
        }
        // Tests open the dialog directly (the Strict build hides its row).
        let forced = |s: &mut State| {
            close_pin(s);
            s.pin_open = true;
        };
        forced(&mut s);
        update(&mut s, Msg::PinNew(SecretInput::new("123".into())));
        update(&mut s, Msg::PinAgain(SecretInput::new("123".into())));
        assert!(update(&mut s, Msg::SubmitPin).requests().is_empty());
        assert!(s.error.as_deref().unwrap().contains("at least"));
        update(&mut s, Msg::PinNew(SecretInput::new("123456".into())));
        update(&mut s, Msg::PinAgain(SecretInput::new("123457".into())));
        assert!(update(&mut s, Msg::SubmitPin).requests().is_empty());
        update(&mut s, Msg::PinAgain(SecretInput::new("123456".into())));
        let e = update(&mut s, Msg::SubmitPin);
        match e.request_list().as_slice() {
            [
                Request::SetApprovalPin {
                    current: None, new, ..
                },
            ] => {
                assert_eq!(new.expose(), b"123456")
            }
            other => panic!("{other:?}"),
        }
        // Keyless: registering the key is a delayed action.
        update(
            &mut s,
            e.answer(ok(Reply::ActionStarted(action("a1", "approval_key"))))
                .unwrap(),
        );
        assert!(!s.pin_open && s.pin_new.is_empty());
        // Change: the current PIN too.
        s.security.as_mut().unwrap().approval_key = true;
        forced(&mut s);
        update(&mut s, Msg::PinNew(SecretInput::new("654321".into())));
        update(&mut s, Msg::PinAgain(SecretInput::new("654321".into())));
        assert!(
            update(&mut s, Msg::SubmitPin).requests().is_empty(),
            "current missing"
        );
        update(&mut s, Msg::PinCurrent(SecretInput::new("123456".into())));
        let e = update(&mut s, Msg::SubmitPin);
        assert!(matches!(
            e.request_list().as_slice(),
            [Request::SetApprovalPin {
                current: Some(_),
                ..
            }]
        ));
        update(
            &mut s,
            e.answer(Err(UiError::with_code(ErrorCode::WrongCredentials, "no")))
                .unwrap(),
        );
        assert!(s.pin_open && s.error.as_deref().unwrap().contains("current PIN"));
        // A device from before D90 (two PINs): the old quick-unlock PIN goes along when typed.
        s.security.as_mut().unwrap().pins_separate = true;
        update(
            &mut s,
            Msg::PinCurrentQuick(SecretInput::new("1357".into())),
        );
        let e = update(&mut s, Msg::SubmitPin);
        match e.request_list().as_slice() {
            [
                Request::SetApprovalPin {
                    current: Some(c),
                    current_quick: Some(q),
                    new,
                },
            ] => {
                assert_eq!(c.expose(), b"123456");
                assert_eq!(q.expose(), b"1357");
                assert_eq!(new.expose(), b"654321");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn the_section_offers_only_setting_the_pin() {
        // Changing it lives in Quick unlock's "Change PIN…" (one PIN, crypto §26.5.1).
        let mut s = State::default();
        let mut v = security(AccountModeView::Keyless);
        v.approval_key = true;
        set_security(&mut s, Some(&v));
        assert!(pin_offered(&s) && has_approval_key(&s));
    }

    #[test]
    fn views_build_in_every_theme() {
        let record = AccountPolicyFields {
            idle_lock_s: Some(1800),
            keyring_until_reboot_forbid: true,
            features_off: vec!["paste".into()],
            ..AccountPolicyFields::default()
        };
        let mut s = opened(view_with(record, false));
        let mut v = security(AccountModeView::Keyless);
        v.approval_key = true;
        s.security = Some(v);
        for th in Theme::ALL {
            pvault_ui::color::with_theme(th, || {
                let _ = section(&s);
                s.pin_open = true;
                let _ = dialog(section(&s), &s, |m| m);
                s.pin_open = false;
                let empty = State::default();
                let _ = section(&empty);
            });
        }
    }
}
