//! Settings: the D22 lock policy within the bounds the daemon enforces (`LockPolicy::validate`):
//! idle lock 1–1440 min, master password again after 1–14 days, lock on screen lock / suspend,
//! clipboard clearing 5–600 s. The server is shown, not editable (it comes from the config file).
//! D63: "Keep the keyring open until reboot" (the daemon asks for the master password to turn it
//! on) and the remembered apps, each removable. D65: the paired browsers ([`super::paired`]).
//!
//! Drawn as design v3 board 12 (`L-Settings`): one Lock card with the note on what asks for the
//! master password, Quick unlock with its state tag, the TPM switch, the PIN row and the D64
//! switch, the PIN chosen in a dialog ([`PinDialog`], board 18's "Quick unlock · 6+ PIN": the
//! live count while it is too short), the Keyring with its remembered apps, the paired browsers,
//! The server with the daemon's reachability, and the background services. On Windows (board 18,
//! "Settings · differences") the keyring row is greyed (no Secret Service there), the PIN needs
//! at least 6 characters (Phase 9, deviation 3) and the D64 switch is unavailable.
//!
//! Appearance: the account's theme (data-model §2.9), Graphite, Signal or Kreatura, in its own section
//! after the board's (the board has no slot for it). Choosing one re-themes the window at once
//! and sends [`Request::SetTheme`] (online); if it isn't saved the window goes back and says
//! [`THEME_NOT_SAVED`].
//!
//! Security → Account (IP-4, [`super::account_policy`]): the signed account policy editor and,
//! while this device has no approval key, "PIN for approvals". **One PIN (D90, crypto §26.5.1):**
//! once it has one, Quick unlock's "Change PIN…" changes the device's one PIN (quick unlock and the
//! approval key together, [`account_policy::dialog`]), and turning quick unlock on asks for that
//! PIN once instead of a new one.

use iced::widget::{column, container, row};
use iced::{Alignment, Element, Length, Padding};
use pvault_core::theme::Theme;
use pvault_native::config::LockPolicy;
use pvault_native::ipc::{
    ErrorCode, ModuleStatus, RememberedAppView, Reply, Request, SecretField, Settings,
};
use pvault_ui::fonts::ui_medium;
use pvault_ui::text;
use pvault_ui::v3_settings as v3;
use pvault_ui::widget as ui;
use pvault_ui::{ButtonKind, Glyph, Tone, color, size, space};

use super::Ctx;
use super::account_policy;
use super::key_rotation;
use super::paired;
use super::parts::{self, Chord, busy, button};
use crate::ipc::{Effect, Outcome};
use crate::secret_input::SecretInput;
use crate::widgets::Toast;

/// Field ids.
pub const IDLE_INPUT: &str = "settings-idle";
/// MP age.
pub const MP_AGE_INPUT: &str = "settings-mp-age";
/// Clipboard.
pub const CLIP_INPUT: &str = "settings-clip";
/// Quick-unlock PIN.
pub const PIN_INPUT: &str = "settings-pin";
/// Quick-unlock PIN again.
pub const PIN2_INPUT: &str = "settings-pin2";
/// Shortest quick-unlock PIN (the daemon checks it again): D60's 4, 6 on Windows (Phase 9,
/// deviation 3).
pub const MIN_PIN: usize = if cfg!(windows) { 6 } else { 4 };

/// Where [`MIN_PIN`] comes from, for the hints ("on Windows"; empty on Linux).
const PIN_RULE_WHERE: &str = if cfg!(windows) { "on Windows" } else { "" };

/// What the PIN dialog is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinDialog {
    /// Turn quick unlock on (PIN twice, [`Request::EnableQuickUnlock`]).
    TurnOn,
    /// A new PIN while it is on (PIN twice, the same request).
    Change,
    /// "Set PIN for this boot" (the PIN once, [`Request::SetQuickUnlockPin`]).
    Boot,
    /// D64: turning "Require the master password after a restart" off: the current PIN, once and
    /// optional, so the restart record is sealed now (`SetSettings.quick_unlock_pin`).
    Survives,
}

/// Calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// Load.
    Load,
    /// Save.
    Save,
    /// Turn quick unlock on.
    QuickOn,
    /// Turn quick unlock off.
    QuickOff,
    /// Seal the PIN for this boot (quick unlock on, no record since the reboot).
    QuickBoot,
    /// D64: "Require the master password after a restart" (`true` = the PIN survives restarts).
    Survives(bool),
    /// Board 18: "Start with Windows" read or changed.
    Autostart,
    /// D63: turn "keyring until reboot" on or off.
    Keep(bool),
    /// D63: load the remembered apps.
    Apps,
    /// D63: remove a remembered app.
    Forget,
}

/// The form, as typed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Form {
    /// Idle minutes.
    pub idle: String,
    /// MP age days.
    pub mp_age: String,
    /// Clipboard seconds.
    pub clipboard: String,
    /// Lock on screen lock.
    pub on_screen_lock: bool,
    /// Lock on suspend.
    pub on_suspend: bool,
}

impl Form {
    fn from_policy(p: &LockPolicy) -> Self {
        Self {
            idle: p.idle_minutes.to_string(),
            mp_age: p.mp_max_age_days.to_string(),
            clipboard: p.clipboard_clear_seconds.to_string(),
            on_screen_lock: p.on_screen_lock,
            on_suspend: p.on_suspend,
        }
    }

    /// The policy, if every value parses and is within bounds.
    pub fn policy(&self) -> Result<LockPolicy, String> {
        let num = |s: &str, what: &str| {
            s.trim()
                .parse::<u32>()
                .map_err(|_| format!("{what}: a whole number"))
        };
        let p = LockPolicy {
            idle_minutes: num(&self.idle, "Idle lock")?,
            mp_max_age_days: num(&self.mp_age, "Master password")?,
            on_screen_lock: self.on_screen_lock,
            on_suspend: self.on_suspend,
            clipboard_clear_seconds: num(&self.clipboard, "Clipboard")?,
        };
        p.validate().map_err(|e| e.to_string())?;
        Ok(p)
    }
}

/// State.
#[derive(Default)]
pub struct State {
    /// The policy as loaded.
    pub loaded: Option<LockPolicy>,
    /// The form.
    pub form: Form,
    /// The running call.
    pub busy: Option<Op>,
    /// Last error.
    pub error: Option<String>,
    /// The new quick-unlock PIN.
    pub pin: SecretInput,
    /// The PIN again.
    pub pin2: SecretInput,
    /// D63: "keep the keyring open until reboot" as the daemon reports it (`None`: unknown).
    pub keep: Option<bool>,
    /// D64: quick unlock survives restarts (`None`: unknown / no TPM).
    pub survives: Option<bool>,
    /// Board 18: "Start with Windows", when the daemon can manage it (`None`: not offered, the
    /// row is hidden: Linux, an older daemon).
    pub autostart: Option<bool>,
    /// D63: the remembered apps, once loaded.
    pub apps: Option<Vec<RememberedAppView>>,
    /// D63: why the list couldn't load.
    pub apps_error: Option<String>,
    /// D65: the paired browsers.
    pub paired: paired::State,
    /// Security: key rotation (crypto §9).
    pub rotation: Box<key_rotation::State>,
    /// Security (IP-4): the signed account policy and the PIN for approvals.
    pub policy: Box<account_policy::State>,
    /// The PIN dialog, while open.
    pub pin_dialog: Option<PinDialog>,
    /// The theme chosen here while it is saved (`.1`: the daemon took it). The window shows it
    /// at once ([`pending_theme`]); kept until the next status after the daemon took it
    /// ([`status_seen`]), so it never flicks back.
    pub theme_pending: Option<(Theme, bool)>,
}

/// What the window says when the theme wasn't saved (it went back to the previous one).
pub const THEME_NOT_SAVED: &str = "Couldn't save the theme";

/// The theme chosen in Settings and not yet in the status (the window draws with it).
pub fn pending_theme(s: &State) -> Option<Theme> {
    s.theme_pending.map(|(t, _)| t)
}

/// Messages.
#[derive(Debug, Clone)]
pub enum Msg {
    /// Board 18: turn "Start with Windows" on or off.
    SetAutostart(bool),
    /// Idle typed.
    Idle(String),
    /// MP age typed.
    MpAge(String),
    /// Clipboard typed.
    Clipboard(String),
    /// Toggle.
    OnScreenLock(bool),
    /// Toggle.
    OnSuspend(bool),
    /// Save.
    Save,
    /// Back to the defaults (D22).
    Defaults,
    /// PIN typed.
    Pin(SecretInput),
    /// PIN typed again.
    Pin2(SecretInput),
    /// Turn quick unlock on with the PIN.
    EnableQuick,
    /// Turn quick unlock off.
    DisableQuick,
    /// "Set PIN for this boot": the PIN only (the master password was typed for this unlock).
    SetBootPin,
    /// D64: "Require the master password after a restart" toggled (`true` = require it).
    RequireMpAfterRestart(bool),
    /// D63: turn "keyring until reboot" on or off.
    Keep(bool),
    /// D63: remove a remembered app (its id).
    Forget(String),
    /// A daemon answer.
    Reply(Op, Outcome),
    /// D65: the paired browsers.
    Paired(paired::Msg),
    /// Security: key rotation.
    Rotation(key_rotation::Msg),
    /// Security (IP-4): account policy and the PIN for approvals.
    Policy(account_policy::Msg),
    /// Open the PIN dialog.
    OpenPin(PinDialog),
    /// Close it (Esc, Cancel).
    ClosePin,
    /// The dialog's action (Enter in its last field, or its button).
    PinSubmit,
    /// Appearance: a theme chosen.
    Theme(Theme),
    /// The daemon's answer to [`Request::SetTheme`].
    ThemeSaved(Outcome),
}

/// Enter: loads the settings, and the paired browsers alongside.
pub fn enter(_: &Ctx<'_>) -> (State, Effect<Msg>) {
    let mut s = State {
        busy: Some(Op::Load),
        ..State::default()
    };
    let paired = paired::load(&mut s.paired).map(Msg::Paired);
    (
        s,
        Effect::call(Request::GetSettings, |o| Msg::Reply(Op::Load, o)).and(paired),
    )
}

/// A daemon event: D65's paired-browsers list changed; the status now shows a saved theme.
pub fn on_event(s: &mut State, ev: &pvault_native::ipc::Event) -> Effect<Msg> {
    if matches!(ev, pvault_native::ipc::Event::StateChanged(_)) {
        status_seen(s);
    }
    key_rotation::on_event(&mut s.rotation, ev);
    paired::on_event(&mut s.paired, ev).map(Msg::Paired)
}

/// The shell's latest account security view (IP-4).
pub fn set_security(s: &mut State, v: Option<&pvault_native::ipc::AccountSecurityView>) {
    account_policy::set_security(&mut s.policy, v);
}

/// A status came (an event or a reply) after the daemon took the theme: from now on the status
/// is the truth, whatever it says (a change from another device, a lost race), so the control
/// never stays stuck.
pub fn status_seen(s: &mut State) {
    if let Some((_, true)) = s.theme_pending {
        s.theme_pending = None;
    }
}

/// The account theme as the status says it (missing or unknown: graphite).
fn status_theme(ctx: &Ctx<'_>) -> Theme {
    Theme::parse(ctx.status.theme.as_deref())
}

/// Update.
pub fn update(s: &mut State, msg: Msg, ctx: &Ctx<'_>) -> Effect<Msg> {
    let digits = |v: String| v.chars().filter(char::is_ascii_digit).take(5).collect();
    let short = || {
        if cfg!(windows) {
            format!("On Windows the PIN needs at least {MIN_PIN} characters.")
        } else {
            format!("The PIN needs at least {MIN_PIN} characters.")
        }
    };
    match msg {
        Msg::Rotation(m) => {
            return key_rotation::update(&mut s.rotation, m, ctx).map(Msg::Rotation);
        }
        Msg::Policy(m) => {
            return account_policy::update(&mut s.policy, m).map(Msg::Policy);
        }
        // One PIN (crypto §26.5.1): with an approval key, "Change PIN…" changes both together.
        Msg::OpenPin(PinDialog::Change)
            if s.busy.is_none() && account_policy::has_approval_key(&s.policy) =>
        {
            return account_policy::update(&mut s.policy, account_policy::Msg::OpenPin)
                .map(Msg::Policy);
        }
        Msg::OpenPin(d) if s.busy.is_none() => {
            let on = ctx.status.quick_unlock_enabled || ctx.status.quick_unlock_available;
            let allowed = match d {
                PinDialog::TurnOn => !on,
                PinDialog::Change => on && !ctx.status.quick_unlock_pin_wanted,
                PinDialog::Boot => {
                    ctx.status.quick_unlock_pin_wanted
                        && ctx.status.master_password_typed == Some(true)
                }
                // Turning "require" off, or "Seal now" while it is off and not sealed; only with
                // a record for this boot to check the PIN against (the daemon refuses otherwise).
                PinDialog::Survives => {
                    ctx.status.quick_unlock_enabled
                        && !ctx.status.quick_unlock_pin_wanted
                        && (s.survives == Some(false)
                            || (s.survives == Some(true)
                                && !ctx.status.quick_unlock_restart_record))
                }
            };
            if allowed {
                s.pin_dialog = Some(d);
                s.pin = SecretInput::default();
                s.pin2 = SecretInput::default();
                s.error = None;
                return Effect::Focus(PIN_INPUT);
            }
        }
        Msg::OpenPin(_) => {}
        Msg::ClosePin => {
            if !matches!(s.busy, Some(Op::QuickOn | Op::QuickBoot | Op::Survives(_))) {
                s.pin_dialog = None;
                s.pin = SecretInput::default();
                s.pin2 = SecretInput::default();
                s.error = None;
            }
        }
        Msg::PinSubmit => {
            return match s.pin_dialog {
                Some(PinDialog::Boot) => update(s, Msg::SetBootPin, ctx),
                Some(PinDialog::Survives) if s.busy.is_none() => {
                    let len = s.pin.expose().chars().count();
                    // "Seal now" (already on) needs the PIN; turning it off may skip it.
                    let needs_pin = s.survives == Some(true);
                    if (len > 0 || needs_pin) && len < MIN_PIN {
                        s.error = Some(short());
                        return Effect::None;
                    }
                    let pin = (len > 0).then(|| s.pin.to_field());
                    s.pin = SecretInput::default();
                    s.pin2 = SecretInput::default();
                    set_survives(s, true, pin)
                }
                Some(PinDialog::Survives) => Effect::None,
                Some(_) => update(s, Msg::EnableQuick, ctx),
                None => Effect::None,
            };
        }
        Msg::Paired(m) => return paired::update(&mut s.paired, m).map(Msg::Paired),
        Msg::Idle(v) => s.form.idle = digits(v),
        Msg::MpAge(v) => s.form.mp_age = digits(v),
        Msg::Clipboard(v) => s.form.clipboard = digits(v),
        Msg::OnScreenLock(b) => s.form.on_screen_lock = b,
        Msg::OnSuspend(b) => s.form.on_suspend = b,
        Msg::Defaults => s.form = Form::from_policy(&LockPolicy::default()),
        Msg::Pin(v) => s.pin = v,
        Msg::Pin2(v) => s.pin2 = v,
        Msg::EnableQuick if s.busy.is_none() => {
            if s.pin.expose().chars().count() < MIN_PIN {
                s.error = Some(short());
                return Effect::None;
            }
            // With an approval key the PIN exists already: typed once (crypto §26.5.1).
            if !one_pin(s) && !s.pin.same_as(&s.pin2) {
                s.error = Some("The two PINs differ.".into());
                return Effect::None;
            }
            let pin = s.pin.to_field();
            s.pin = SecretInput::default();
            s.pin2 = SecretInput::default();
            s.busy = Some(Op::QuickOn);
            s.error = None;
            return Effect::call(Request::EnableQuickUnlock { pin }, |o| {
                Msg::Reply(Op::QuickOn, o)
            });
        }
        Msg::DisableQuick if s.busy.is_none() => {
            s.busy = Some(Op::QuickOff);
            s.error = None;
            return Effect::call(Request::DisableQuickUnlock, |o| Msg::Reply(Op::QuickOff, o));
        }
        Msg::SetBootPin if s.busy.is_none() => {
            if s.pin.expose().chars().count() < MIN_PIN {
                s.error = Some(short());
                return Effect::None;
            }
            let pin = s.pin.to_field();
            s.pin = SecretInput::default();
            s.pin2 = SecretInput::default();
            s.busy = Some(Op::QuickBoot);
            s.error = None;
            return Effect::call(Request::SetQuickUnlockPin { pin }, |o| {
                Msg::Reply(Op::QuickBoot, o)
            });
        }
        Msg::RequireMpAfterRestart(require) if s.busy.is_none() && s.survives.is_some() => {
            // Turning "require" off with quick unlock on: the PIN first (optional), so the
            // restart record is sealed now; the daemon then asks for the master password.
            if !require
                && s.survives == Some(false)
                && ctx.status.quick_unlock_enabled
                && !ctx.status.quick_unlock_pin_wanted
            {
                return update(s, Msg::OpenPin(PinDialog::Survives), ctx);
            }
            return set_survives(s, !require, None);
        }
        Msg::EnableQuick | Msg::DisableQuick | Msg::SetBootPin | Msg::RequireMpAfterRestart(_) => {}
        Msg::Keep(on) if s.busy.is_none() && s.keep.is_some() => {
            s.busy = Some(Op::Keep(on));
            s.error = None;
            // Turning it on: the daemon asks for the master password in its own prompt.
            return Effect::call(
                Request::SetSettings {
                    quick_unlock_pin: None,
                    settings: Settings {
                        keyring_until_reboot: Some(on),
                        ..Settings::default()
                    },
                },
                move |o| Msg::Reply(Op::Keep(on), o),
            );
        }
        Msg::Forget(id) if s.busy.is_none() => {
            s.busy = Some(Op::Forget);
            s.error = None;
            return Effect::call(Request::ForgetRememberedApp { id }, |o| {
                Msg::Reply(Op::Forget, o)
            });
        }
        Msg::Keep(_) | Msg::Forget(_) => {}
        Msg::SetAutostart(on) if s.busy.is_none() && s.autostart.is_some() => {
            s.busy = Some(Op::Autostart);
            s.error = None;
            return Effect::call(Request::SetAutostart { on }, |o| {
                Msg::Reply(Op::Autostart, o)
            });
        }
        Msg::SetAutostart(_) => {}
        // One change at a time; choosing the theme shown does nothing.
        Msg::Theme(t) => {
            let shown = pending_theme(s).unwrap_or_else(|| status_theme(ctx));
            if s.theme_pending.is_none() && t != shown {
                s.theme_pending = Some((t, false));
                return Effect::call(
                    Request::SetTheme {
                        theme: t.as_str().to_owned(),
                    },
                    Msg::ThemeSaved,
                );
            }
        }
        Msg::ThemeSaved(o) => match (o, s.theme_pending) {
            (Ok(_), Some((t, _))) => {
                s.theme_pending = (status_theme(ctx) != t).then_some((t, true));
                return Effect::RefreshStatus;
            }
            (Ok(_), None) => {}
            // Back to the theme the status has (the window follows at once).
            (Err(_), _) => {
                s.theme_pending = None;
                return Effect::Notify(Toast::danger(THEME_NOT_SAVED));
            }
        },
        Msg::Reply(Op::Autostart, o) => {
            let was = s.busy == Some(Op::Autostart);
            s.busy = None;
            match o {
                Ok(r) => {
                    if let Reply::Autostart { supported, on } = &*r {
                        s.autostart = supported.then_some(*on);
                        if was && *supported {
                            return Effect::Notify(Toast::safe(if *on {
                                "Password Vault starts with Windows."
                            } else {
                                "Password Vault no longer starts with Windows."
                            }));
                        }
                    }
                }
                // An older daemon (Unsupported) or no owner: the row stays hidden / unchanged.
                Err(e) if was => s.error = Some(e.text()),
                Err(_) => s.autostart = None,
            }
        }
        Msg::Save => {
            if s.busy.is_some() {
                return Effect::None;
            }
            match s.form.policy() {
                Ok(p) => {
                    s.busy = Some(Op::Save);
                    s.error = None;
                    return Effect::call(
                        Request::SetSettings {
                            quick_unlock_pin: None,
                            settings: Settings {
                                lock: Some(p),
                                ..Settings::default()
                            },
                        },
                        |o| Msg::Reply(Op::Save, o),
                    );
                }
                Err(e) => s.error = Some(e),
            }
        }
        Msg::Reply(Op::Apps, o) => {
            s.busy = None;
            match o {
                Ok(r) => {
                    if let Reply::RememberedApps(a) = &*r {
                        s.apps = Some(a.clone());
                        s.apps_error = None;
                    }
                }
                Err(e) => s.apps_error = Some(e.text()),
            }
        }
        Msg::Reply(op, o) => {
            s.busy = None;
            match o {
                Ok(r) => {
                    if let Reply::Settings(st) = &*r {
                        s.keep = st.keyring_until_reboot;
                        s.survives = st.quick_unlock_survives_restart;
                        // A keyring change leaves unsaved lock edits alone.
                        if let (Some(p), Op::Load | Op::Save) = (st.lock, op) {
                            s.loaded = Some(p);
                            s.form = Form::from_policy(&p);
                        }
                    }
                    if matches!(op, Op::QuickOn | Op::QuickBoot | Op::Survives(_)) {
                        s.pin_dialog = None;
                    }
                    let sealed = match &*r {
                        Reply::Settings(st) => st.quick_unlock_restart_record == Some(true),
                        _ => false,
                    };
                    let done = match op {
                        Op::Save => "Settings saved.",
                        Op::QuickOn => "Quick unlock is on: TPM + PIN.",
                        Op::QuickOff => "Quick unlock is off.",
                        Op::QuickBoot => "Quick unlock is on for this boot.",
                        Op::Survives(true) if sealed => "The PIN now works after restarts.",
                        Op::Survives(true) => {
                            "The PIN will work after restarts, from your next master-password \
                             unlock with the PIN."
                        }
                        Op::Survives(false) => "A restart needs the master password again.",
                        Op::Keep(true) => "The keyring stays open until reboot.",
                        Op::Keep(false) => "The keyring locks with the vault again.",
                        Op::Forget => {
                            return Effect::Notify(Toast::safe(
                                "Removed: that app asks for a touch again.",
                            ))
                            .and(load_apps(s));
                        }
                        // Windows has no Secret Service, so no remembered apps (board 18); it
                        // asks whether the daemon can start with Windows instead.
                        Op::Load if cfg!(windows) => return load_autostart(),
                        Op::Load | Op::Apps | Op::Autostart => return load_apps(s),
                    };
                    return Effect::Notify(Toast::safe(done)).and(Effect::RefreshStatus);
                }
                // No master password given for the switch: nothing changed.
                Err(e) if e.is_cancel() => {
                    if matches!(op, Op::QuickOn | Op::QuickBoot | Op::Survives(_)) {
                        s.pin_dialog = None;
                    }
                }
                Err(e) if op == Op::Forget && e.code == Some(ErrorCode::NotFound) => {
                    return load_apps(s);
                }
                // The D64 switch may have changed even when the seal failed ("the setting is
                // saved, but…"): the error shows, and the settings and status are read again.
                Err(e) if matches!(op, Op::Survives(_)) => {
                    s.error = Some(e.text());
                    return Effect::call(Request::GetSettings, |o| Msg::Reply(Op::Load, o))
                        .and(Effect::RefreshStatus);
                }
                Err(e) => s.error = Some(e.text()),
            }
        }
    }
    Effect::None
}

/// D64: sends "survives restarts" `survives`, with the PIN to seal the restart record now.
fn set_survives(s: &mut State, survives: bool, pin: Option<SecretField>) -> Effect<Msg> {
    s.busy = Some(Op::Survives(survives));
    s.error = None;
    // Turning "require" off: the daemon asks for the master password.
    Effect::call(
        Request::SetSettings {
            quick_unlock_pin: pin,
            settings: Settings {
                quick_unlock_survives_restart: Some(survives),
                ..Settings::default()
            },
        },
        move |o| Msg::Reply(Op::Survives(survives), o),
    )
}

/// Board 18: whether "Start with Windows" can be shown (and its state).
fn load_autostart() -> Effect<Msg> {
    Effect::call(Request::GetAutostart, |o| Msg::Reply(Op::Autostart, o))
}

/// D63: (re)loads the remembered apps.
fn load_apps(s: &mut State) -> Effect<Msg> {
    s.busy = Some(Op::Apps);
    Effect::call(Request::ListRememberedApps, |o| Msg::Reply(Op::Apps, o))
}

/// View (board 12, "Settings"): the page header, then Lock, Quick unlock, Keyring, Paired
/// browsers, Server and Background services, each a caps label over a card.
pub fn view<'a>(s: &'a State, ctx: &Ctx<'a>) -> Element<'a, Msg> {
    let mut c = column![].spacing(22);
    c = c.push(lock_section(s));
    if let Some(e) = s.error.as_deref().filter(|_| s.pin_dialog.is_none()) {
        c = c.push(parts::error_banner(e));
    }
    c = c.push(quick_section(s, ctx));
    c = c.push(keyring_section(s));
    c = c.push(paired::section(&s.paired).map(Msg::Paired));
    c = c.push(key_rotation::section(&s.rotation).map(Msg::Rotation));
    c = c.push(account_policy::section(&s.policy).map(Msg::Policy));
    c = c.push(server_section(ctx));
    c = c.push(services_section(ctx));
    if let Some(on) = s.autostart {
        c = c.push(autostart_section(s, on));
    }
    c = c.push(appearance_section(s, ctx));

    let page = parts::pane(
        v3::page_header(
            "Settings",
            "Lock, quick unlock, keyring, paired browsers, security, server, background services",
            Vec::new(),
        ),
        vec![c.into()],
    );
    let page = paired::confirm(page, &s.paired, Msg::Paired);
    let page = key_rotation::dialog(page, &s.rotation, Msg::Rotation);
    let page = account_policy::dialog(page, &s.policy, Msg::Policy);
    match s.pin_dialog {
        Some(d) => pin_dialog(page, s, d),
        None => page,
    }
}

/// Lock (D22): idle, the master-password age, screen lock, suspend and the clipboard in one card,
/// the note on what asks for the master password, Defaults and Save.
fn lock_section(s: &State) -> Element<'_, Msg> {
    let en = s.busy.is_none() && s.loaded.is_some();
    let dirty = s.loaded.map(|p| Form::from_policy(&p)) != Some(s.form.clone());
    if s.loaded.is_none() && s.busy == Some(Op::Load) {
        return parts::section("Lock", None, parts::skeleton_card());
    }
    let switch = |on: bool, msg: fn(bool) -> Msg| -> Element<'_, Msg> {
        ui::toggle("", on, en.then_some(msg(!on))).into()
    };
    let card = parts::rows_card(vec![
        parts::setting_row(
            "Lock after idle",
            Some("1–1440 minutes, default 15".into()),
            parts::number_input(
                IDLE_INPUT,
                &s.form.idle,
                "min",
                en.then_some(Msg::Idle as fn(String) -> Msg),
                Some(Msg::Save),
            ),
        ),
        parts::setting_row(
            "Ask for the master password again after",
            Some("1–14 days (D22); also after every restart".into()),
            parts::number_input(
                MP_AGE_INPUT,
                &s.form.mp_age,
                "days",
                en.then_some(Msg::MpAge as fn(String) -> Msg),
                Some(Msg::Save),
            ),
        ),
        parts::setting_row(
            "Lock when the screen locks",
            None,
            switch(s.form.on_screen_lock, Msg::OnScreenLock),
        ),
        parts::setting_row(
            "Lock before suspend",
            None,
            switch(s.form.on_suspend, Msg::OnSuspend),
        ),
        parts::setting_row(
            "Clear copied secrets after",
            Some("5–600 seconds, default 30; only if the clipboard still holds the value".into()),
            parts::number_input(
                CLIP_INPUT,
                &s.form.clipboard,
                "s",
                en.then_some(Msg::Clipboard as fn(String) -> Msg),
                Some(Msg::Save),
            ),
        ),
    ]);
    let save: Element<'_, Msg> = if s.busy == Some(Op::Save) {
        busy("Saving…", ButtonKind::Primary)
    } else {
        button(
            "Save",
            ButtonKind::Primary,
            Some("Enter"),
            (en && dirty).then_some(Msg::Save),
        )
    };
    parts::section(
        "Lock",
        None,
        column![
            card,
            v3::lock_note(
                "Making any of these longer, or turning one off, asks for your master password. \
                 Shorter needs none."
            ),
            parts::actions(
                vec![ui::hint(if dirty { "Unsaved changes." } else { "" }).into()],
                vec![
                    button(
                        "Defaults",
                        ButtonKind::Secondary,
                        None,
                        en.then_some(Msg::Defaults),
                    ),
                    save,
                ],
            ),
        ]
        .spacing(10),
    )
}

/// Where quick unlock stands, from the status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuickState {
    /// Off.
    Off,
    /// On, with a record for this boot (or one that survives restarts).
    On,
    /// On, but no record since the reboot: "No PIN this boot".
    NoPinThisBoot,
}

/// Quick unlock's state from the session status.
pub fn quick_state(st: &pvault_native::ipc::SessionStatus) -> QuickState {
    if st.quick_unlock_pin_wanted {
        QuickState::NoPinThisBoot
    } else if st.quick_unlock_enabled || st.quick_unlock_available {
        QuickState::On
    } else {
        QuickState::Off
    }
}

/// Quick unlock (board 12): the state tag on the label, the "no PIN this boot" strip, then the
/// TPM switch, the PIN row and D64's "Require the master password after a restart".
fn quick_section<'a>(s: &'a State, ctx: &Ctx<'a>) -> Element<'a, Msg> {
    let q = quick_state(ctx.status);
    // Not usable with this device's key (owner report 2026-11-24): say why, offer nothing to
    // turn on. A software key points to `pvault device upgrade-key` (D74).
    if let Some(why) = ctx.status.quick_unlock_unsupported
        && q == QuickState::Off
    {
        let body = column![ui::banner(Tone::Info, "", why.text(), None)].spacing(10);
        return v3::section_tagged("Quick unlock", ui::tag(Tone::Info, "Not available"), body);
    }
    let on = q != QuickState::Off;
    let can_set = q == QuickState::NoPinThisBoot && ctx.status.master_password_typed == Some(true);
    let idle = s.busy.is_none();
    let tag = match q {
        QuickState::NoPinThisBoot => ui::tag(Tone::Attention, "No PIN this boot"),
        QuickState::On => ui::tag(Tone::Safe, "On"),
        QuickState::Off => ui::tag(Tone::Info, "Off"),
    };
    let mut body = column![].spacing(10);
    if q == QuickState::NoPinThisBoot {
        body = body.push(ui::banner(
            Tone::Attention,
            "",
            "Quick unlock is off until you enter your PIN once after this restart.",
            Some(
                ui::button(
                    "Set PIN for this boot",
                    ButtonKind::Secondary,
                    ui::ButtonSize::Small,
                    None,
                    (idle && can_set).then_some(Msg::OpenPin(PinDialog::Boot)),
                )
                .into(),
            ),
        ));
        if !can_set {
            body = body.push(ui::caption(
                "Unlock (or Confirm it\u{2019}s you) with the master password in this window to \
                 set it.",
            ));
        }
    }
    let tpm: Element<'a, Msg> = if s.busy == Some(Op::QuickOff) {
        busy("Waiting…", ButtonKind::Secondary)
    } else {
        ui::toggle(
            "",
            on,
            idle.then_some(if on {
                Msg::DisableQuick
            } else {
                Msg::OpenPin(PinDialog::TurnOn)
            }),
        )
        .into()
    };
    // One PIN (crypto §26.5.1): with an approval key it can be changed while quick unlock is off.
    let change = button(
        "Change PIN…",
        ButtonKind::Secondary,
        None,
        (idle && (q == QuickState::On || one_pin(s))).then_some(Msg::OpenPin(PinDialog::Change)),
    );
    let rule = if cfg!(windows) {
        format!("At least {MIN_PIN} characters on Windows")
    } else {
        format!("At least {MIN_PIN} characters")
    };
    let card = parts::rows_card(vec![
        parts::setting_row(
            "PIN sealed in this computer\u{2019}s TPM",
            Some(
                "Unlocking with it needs the PIN and this exact computer. Turning it on or off \
                 asks for your master password."
                    .into(),
            ),
            tpm,
        ),
        parts::setting_row("PIN", Some(rule), change),
        survives_row(s, q, ctx),
    ]);
    body = body.push(card);
    v3::section_tagged("Quick unlock", tag, body)
}

/// D64: "Require the master password after a restart" (on by default), its warning and a status
/// line saying what the PIN does now.
fn survives_row<'a>(s: &'a State, q: QuickState, ctx: &Ctx<'a>) -> Element<'a, Msg> {
    let require = s.survives != Some(true);
    let control: Element<'a, Msg> = if matches!(s.busy, Some(Op::Survives(_))) {
        busy("Waiting…", ButtonKind::Secondary)
    } else {
        ui::toggle(
            "",
            require,
            (s.busy.is_none() && s.survives.is_some())
                .then_some(Msg::RequireMpAfterRestart(!require)),
        )
        .into()
    };
    let days = s.loaded.map_or(14, |p| p.mp_max_age_days);
    let warning = format!(
        "Turn off only on a computer that can\u{2019}t be stolen, such as a desktop at home: with \
         it off, anyone holding this computer can try PINs after a reboot, limited only by the \
         TPM\u{2019}s lockout. The master password is still due every {days} day{}. Turning it \
         off asks for your PIN and master password; the PIN then works after restarts at once \
         (after a PIN unlock, or without the PIN: from your next master-password unlock with the \
         PIN).",
        if days == 1 { "" } else { "s" }
    );
    let unavailable = s.survives.is_none() && s.loaded.is_some();
    let (shape, fg, status) = if unavailable && cfg!(windows) {
        (
            Glyph::Dot,
            color::text_muted(),
            "Not available on Windows yet",
        )
    } else if unavailable {
        (
            Glyph::Dot,
            color::text_muted(),
            "Not available: no TPM quick unlock on this device",
        )
    } else if q == QuickState::Off {
        (
            Glyph::Dot,
            color::text_muted(),
            "Quick unlock is off: the master password unlocks",
        )
    } else if ctx.status.quick_unlock_survives_restart && ctx.status.quick_unlock_restart_record {
        (Glyph::Dot, color::text_muted(), "PIN works after restarts")
    } else if ctx.status.quick_unlock_survives_restart {
        (
            Glyph::Triangle,
            color::attention(),
            "PIN works after restarts from the next master-password unlock",
        )
    } else {
        (Glyph::Dot, color::text_muted(), "PIN works until restart")
    };
    // On but not sealed yet, with a record for this boot: "Seal now" (the PIN, then the MP).
    let sealable = s.survives == Some(true)
        && ctx.status.quick_unlock_survives_restart
        && !ctx.status.quick_unlock_restart_record
        && ctx.status.quick_unlock_enabled
        && !ctx.status.quick_unlock_pin_wanted;
    let status_line: Element<'a, Msg> = if sealable {
        row![
            container(v3::status_dot(shape, fg, status)).width(Length::Fill),
            ui::button(
                "Seal now\u{2026}",
                ButtonKind::Secondary,
                ui::ButtonSize::Small,
                None,
                s.busy
                    .is_none()
                    .then_some(Msg::OpenPin(PinDialog::Survives)),
            ),
        ]
        .spacing(space::M)
        .align_y(Alignment::Center)
        .into()
    } else {
        v3::status_dot(shape, fg, status)
    };
    let label = ui::body("Require the master password after a restart").color(if unavailable {
        color::text_disabled()
    } else {
        color::text()
    });
    container(
        column![
            row![container(label).width(Length::Fill), control]
                .spacing(space::L)
                .align_y(Alignment::Center),
            ui::caption(warning),
            status_line,
        ]
        .spacing(6),
    )
    .width(Length::Fill)
    .padding(Padding::from([12.0, space::L]))
    .into()
}

/// Whether this device's PIN is also its approval key's (crypto §26.5.1): then turning quick
/// unlock on asks for that PIN once, and "Change PIN…" changes both.
fn one_pin(s: &State) -> bool {
    account_policy::has_approval_key(&s.policy)
}

/// The PIN dialog over the page: the PIN (twice, except for this boot), the live count while it
/// is too short (board 18, "Quick unlock · 6+ PIN"), the attempts rule, Cancel (Esc) and the
/// action. A typed PIN only seals; turning quick unlock on still asks for the master password.
fn pin_dialog<'a>(page: Element<'a, Msg>, s: &'a State, d: PinDialog) -> Element<'a, Msg> {
    let sealing = matches!(s.busy, Some(Op::QuickOn | Op::QuickBoot | Op::Survives(_)));
    let idle = s.busy.is_none();
    let twice = !matches!(d, PinDialog::Boot | PinDialog::Survives)
        && !(d == PinDialog::TurnOn && one_pin(s));
    let mut body = column![].spacing(space::M);
    let mut first = column![parts::secret_field(
        PIN_INPUT,
        "PIN",
        &s.pin,
        idle.then_some(Msg::Pin as fn(SecretInput) -> Msg),
        (idle && !twice).then_some(Msg::PinSubmit),
        None,
    )]
    .spacing(6);
    let len = s.pin.expose().chars().count();
    if let Some(h) = v3::pin_length_hint(len, MIN_PIN, PIN_RULE_WHERE) {
        first = first.push(v3::status_dot(Glyph::Triangle, color::attention(), h));
    }
    body = body.push(first);
    if twice {
        body = body.push(parts::secret_field(
            PIN2_INPUT,
            "PIN again",
            &s.pin2,
            idle.then_some(Msg::Pin2 as fn(SecretInput) -> Msg),
            idle.then_some(Msg::PinSubmit),
            None,
        ));
    }
    if d == PinDialog::Survives && s.survives == Some(true) {
        body = body.push(ui::caption(
            "Your current PIN, so it works after restarts right away (a wrong one counts like a \
             wrong PIN at unlock). Next, Password Vault asks for your master password.",
        ));
    } else if d == PinDialog::Survives {
        body = body.push(ui::caption(
            "Your current PIN, so it works after restarts right away (a wrong one counts like a \
             wrong PIN at unlock). Next, Password Vault asks for your master password. Leave it \
             empty and the PIN works after restarts from your next master-password unlock with \
             the PIN.",
        ));
    }
    if d == PinDialog::TurnOn && one_pin(s) {
        body = body.push(ui::caption(
            "Your PIN: the one this computer approves new devices and account changes with.",
        ));
    }
    body = body.push(ui::caption(if cfg!(windows) {
        "Linux allows 4. Same rule everywhere: 5 wrong PINs in a row, then the master password."
    } else {
        "5 wrong PINs in a row turn quick unlock off until the next master-password unlock."
    }));
    if let Some(e) = &s.error {
        body = body.push(ui::error_line(e.as_str()));
    }
    let ready = idle
        && (len >= MIN_PIN || (d == PinDialog::Survives && len == 0 && s.survives != Some(true)))
        && (!twice || !s.pin2.is_empty());
    let (heading, action) = match d {
        PinDialog::TurnOn if one_pin(s) => ("Turn on quick unlock with your PIN", "Turn on"),
        PinDialog::TurnOn => ("Choose a quick-unlock PIN", "Turn on"),
        PinDialog::Change => ("Choose a new quick-unlock PIN", "Set PIN"),
        PinDialog::Boot => ("Enter your PIN for this boot", "Set PIN"),
        PinDialog::Survives if s.survives == Some(true) => {
            ("Enter your quick-unlock PIN", "Seal now")
        }
        PinDialog::Survives => ("Enter your quick-unlock PIN", "Continue"),
    };
    let act: Element<'a, Msg> = if sealing {
        let text = if d == PinDialog::Survives {
            "Waiting…"
        } else {
            "Sealing…"
        };
        ui::button_busy(text, ButtonKind::Primary, ui::ButtonSize::Dialog, 0.0).into()
    } else {
        ui::button(
            action,
            ButtonKind::Primary,
            ui::ButtonSize::Dialog,
            Some("Enter"),
            ready.then_some(Msg::PinSubmit),
        )
        .into()
    };
    body = body.push(ui::dialog_actions(
        None,
        vec![
            ui::button(
                "Cancel",
                ButtonKind::Secondary,
                ui::ButtonSize::Dialog,
                Some("Esc"),
                (!sealing).then_some(Msg::ClosePin),
            )
            .into(),
            act,
        ],
    ));
    let context = if cfg!(windows) {
        "quick unlock \u{b7} Windows"
    } else {
        "quick unlock"
    };
    parts::with_keys(
        ui::modal(page, ui::dialog(context, heading, body, None)),
        vec![(Chord::Escape, Msg::ClosePin)],
    )
}

/// D63: the switch and the remembered apps (board 12, "Keyring"). On Windows a greyed row: apps
/// there use Credential Manager, and the daemon has no Secret Service (board 18).
/// Board 18: "Start with Windows" (only when the daemon can manage it).
/// Appearance: the account theme as a segmented control (a plain row; the board has no slot).
fn appearance_section<'a>(s: &State, ctx: &Ctx<'a>) -> Element<'a, Msg> {
    let shown = pending_theme(s).unwrap_or_else(|| status_theme(ctx));
    let idle = s.theme_pending.is_none();
    let control = ui::segmented(
        Theme::ALL
            .into_iter()
            .map(|t| (t.label(), t == shown, idle.then_some(Msg::Theme(t)))),
    );
    parts::section(
        "Appearance",
        None,
        parts::rows_card(vec![parts::setting_row(
            "Theme",
            Some("Saved on your account: your other devices follow".into()),
            control,
        )]),
    )
}

fn autostart_section(s: &State, on: bool) -> Element<'_, Msg> {
    let control: Element<'_, Msg> = if s.busy == Some(Op::Autostart) {
        busy("Saving…", ButtonKind::Secondary)
    } else {
        ui::toggle("", on, s.busy.is_none().then_some(Msg::SetAutostart(!on))).into()
    };
    parts::section(
        "Startup",
        None,
        parts::rows_card(vec![parts::setting_row(
            "Start with Windows",
            Some("Runs in the notification area".into()),
            control,
        )]),
    )
}

fn keyring_section(s: &State) -> Element<'_, Msg> {
    if cfg!(windows) {
        return parts::section(
            "Keyring",
            None,
            parts::rows_card(vec![v3::disabled_row(
                "Keep the keyring open until reboot",
                "Windows apps use Credential Manager, not a keyring \u{b7} not offered",
            )]),
        );
    }
    let idle = s.busy.is_none();
    let on = s.keep == Some(true);
    let mut detail = String::from(
        "Only the Keyring vault stays open, read-only, for apps. The screen lock, suspend and the \
         idle lock don't close it; Lock now, signing out of the desktop and a reboot do. Remembered \
         apps get their items with no touch. Any program running as you can pretend to be a \
         remembered app. Turning it on asks for your master password.",
    );
    if s.keep.is_none() && s.loaded.is_some() {
        detail.push_str(" Not available: this daemon doesn't report it.");
    }
    let control: Element<'_, Msg> = if matches!(s.busy, Some(Op::Keep(_))) {
        busy("Waiting…", ButtonKind::Secondary)
    } else {
        ui::toggle("", on, (idle && s.keep.is_some()).then_some(Msg::Keep(!on))).into()
    };
    let mut body = column![parts::rows_card(vec![parts::setting_row(
        "Keep the keyring open until reboot",
        Some(detail),
        control,
    )])]
    .spacing(10);
    if !on && s.apps.as_ref().is_some_and(|a| !a.is_empty()) {
        body = body.push(ui::caption(
            "Switch is off: these apps aren\u{2019}t used, they ask for a touch as usual.",
        ));
    }
    let mut rows = vec![v3::sub_header("Remembered apps")];
    match (&s.apps, &s.apps_error) {
        (_, Some(e)) => rows.push(
            container(ui::caption(format!(
                "Couldn't load the remembered apps: {e}"
            )))
            .padding(Padding::from([10.0, space::L]))
            .into(),
        ),
        (Some(apps), None) if apps.is_empty() => rows.push(
            container(ui::muted(
                "No apps remembered yet. While the switch is on, an app you approve with a touch \
                 is remembered.",
            ))
            .padding(Padding::from([20.0, space::L]))
            .into(),
        ),
        (Some(apps), None) => {
            for a in apps {
                rows.push(app_row(a, idle));
            }
        }
        (None, None) => rows.push(parts::row_44(ui::caption("Loading…"))),
    }
    body = body.push(parts::rows_card(rows));
    let aside = s
        .apps
        .as_ref()
        .filter(|a| !a.is_empty())
        .map(|a| format!("{} remembered", a.len()));
    parts::section("Keyring", aside, body)
}

/// "3 items: GitHub, Edge Safe Storage +1 more".
pub fn items_line(a: &RememberedAppView) -> String {
    let n = a.item_count.max(a.items.len() as u32);
    let mut out = format!("{n} item{}", if n == 1 { "" } else { "s" });
    if !a.items.is_empty() {
        out.push_str(": ");
        out.push_str(&a.items.join(", "));
        let more = n.saturating_sub(a.items.len() as u32);
        if more > 0 {
            out.push_str(&format!(" +{more} more"));
        }
    }
    out
}

/// "First 2026-11-12" over "Last used 2026-11-17" (or "Not used yet").
pub fn app_when(a: &RememberedAppView) -> (String, String) {
    let when = |ms: u64| parts::date(i64::try_from(ms).unwrap_or(i64::MAX));
    let last = if a.last_used_ms > 0 {
        format!("Last used {}", when(a.last_used_ms))
    } else {
        "Not used yet".to_owned()
    };
    (format!("First {}", when(a.first_approved_ms)), last)
}

/// One remembered app (board 12): name, program in mono, its items; first approved and last
/// used; Remove.
fn app_row(a: &RememberedAppView, idle: bool) -> Element<'_, Msg> {
    let words = column![
        text(a.name.as_str())
            .size(size::BODY)
            .font(ui_medium())
            .wrapping(iced::widget::text::Wrapping::WordOrGlyph),
        ui::mono_caption(a.program.as_str()).wrapping(iced::widget::text::Wrapping::Glyph),
        ui::caption(items_line(a)),
    ]
    .spacing(2);
    let (first, last) = app_when(a);
    v3::table_row(vec![
        (words.into(), Length::Fill),
        (
            column![ui::caption(first), ui::caption(last)]
                .spacing(2)
                .into(),
            Length::Fixed(150.0),
        ),
        (
            container(button(
                "Remove",
                ButtonKind::Secondary,
                None,
                idle.then_some(Msg::Forget(a.id.clone())),
            ))
            .align_right(Length::Fill)
            .into(),
            Length::Fixed(90.0),
        ),
    ])
}

/// Server (board 12): the address from the config and whether the daemon's last server request
/// got an answer ([`pvault_native::ipc::SessionStatus::server_reachable`]).
fn server_section<'a>(ctx: &Ctx<'a>) -> Element<'a, Msg> {
    let status = match ctx.status.server_reachable {
        Some(true) => v3::status_dot(Glyph::Dot, color::safe(), "Connected"),
        Some(false) => v3::status_dot(
            Glyph::DotSquare,
            color::danger(),
            "Unreachable: the last request got no answer",
        ),
        None => v3::status_dot(
            Glyph::Dot,
            color::text_muted(),
            "No request since the daemon started",
        ),
    };
    parts::section(
        "Server",
        None,
        parts::rows_card(vec![
            parts::setting_row(
                "Address",
                Some(
                    "Set in ~/.config/pvault/config.toml; restart the daemon after a change."
                        .into(),
                ),
                ui::host(parts::host(ctx.server)).into(),
            ),
            parts::setting_row("Status", None, status),
        ]),
    )
}

/// Background services (board 12): each module with its bus name in mono and its state. Windows
/// has only the ssh-agent (no Secret Service, no logind).
fn services_section<'a>(ctx: &Ctx<'a>) -> Element<'a, Msg> {
    let mut rows = Vec::new();
    if !cfg!(windows) {
        rows.push(module_row(
            "Keyring (Secret Service)",
            Some("org.freedesktop.secrets"),
            &ctx.status.secret_service,
        ));
        if ctx.status.keyring_claim_pending {
            // D73: the pending claim, under the keyring's row.
            rows.push(
                row![
                    pvault_ui::icons::glyph(Glyph::Triangle, 10.0, color::attention()),
                    ui::caption(pvault_ui::daemon_text::KEYRING_CLAIM_PENDING)
                        .color(color::attention())
                ]
                .spacing(6)
                .align_y(Alignment::Center)
                .into(),
            );
        }
    }
    rows.push(module_row("ssh-agent", None, &ctx.status.ssh_agent));
    if !cfg!(windows) {
        rows.push(module_row(
            "Lock with the screen (logind)",
            Some("org.freedesktop.login1"),
            &ctx.status.logind,
        ));
    }
    parts::section("Background services", None, parts::rows_card(rows))
}

fn module_row<'a>(label: &'a str, id: Option<&'a str>, m: &'a ModuleStatus) -> Element<'a, Msg> {
    let (shape, fg, word) = match m {
        ModuleStatus::Running => (Glyph::Dot, color::safe(), "Running"),
        ModuleStatus::Off => (Glyph::Dot, color::text_muted(), "Off"),
        ModuleStatus::Unavailable(_) => (Glyph::Triangle, color::attention(), "Unavailable"),
    };
    let mut words = column![ui::body(label)].spacing(2);
    if let Some(id) = id {
        words = words.push(ui::mono_caption(id));
    }
    if let ModuleStatus::Unavailable(why) = m {
        words = words.push(ui::caption(why.as_str()));
    }
    container(
        row![
            container(words).width(Length::Fill),
            v3::status_dot(shape, fg, word)
        ]
        .spacing(space::L)
        .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .padding(Padding::from([10.0, space::L]))
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::ok;
    use crate::screens::test_support::status;
    use pvault_native::ipc::SessionState;

    /// Appearance: a choice re-themes at once and is saved with `SetTheme`; a failure goes back
    /// with "Couldn't save the theme"; a success stays until the status says the same.
    #[test]
    fn theme_choice_is_saved_or_reverted() {
        let mut st = status(SessionState::Unlocked);
        st.theme = Some("graphite".into());
        let c = Ctx {
            status: &st,
            server: "x",
            now_ms: 0,
            daemon_version: None,
            lock_reason: None,
        };
        let (mut s, _) = enter(&c);
        // The theme shown: nothing to do.
        assert!(
            update(&mut s, Msg::Theme(Theme::Graphite), &c)
                .requests()
                .is_empty()
        );
        let e = update(&mut s, Msg::Theme(Theme::Signal), &c);
        assert!(matches!(
            e.request_list().as_slice(),
            [Request::SetTheme { theme }] if theme == "signal"
        ));
        assert_eq!(pending_theme(&s), Some(Theme::Signal));
        // One at a time.
        assert!(
            update(&mut s, Msg::Theme(Theme::Graphite), &c)
                .requests()
                .is_empty()
        );
        // Not saved (offline, D3): back to the status's theme, and said.
        let e = update(
            &mut s,
            Msg::ThemeSaved(Err(crate::ipc::UiError {
                code: Some(pvault_native::ipc::ErrorCode::Network),
                message: "offline".into(),
                server_code: None,
            })),
            &c,
        );
        assert!(matches!(e, Effect::Notify(ref t) if format!("{t:?}").contains(THEME_NOT_SAVED)));
        assert_eq!(pending_theme(&s), None);
        // Kreatura, the third choice, is sent by its stored value.
        let e = update(&mut s, Msg::Theme(Theme::Kreatura), &c);
        assert!(matches!(
            e.request_list().as_slice(),
            [Request::SetTheme { theme }] if theme == "kreatura"
        ));
        assert_eq!(pending_theme(&s), Some(Theme::Kreatura));
        update(
            &mut s,
            Msg::ThemeSaved(Err(crate::ipc::UiError {
                code: Some(pvault_native::ipc::ErrorCode::Network),
                message: "offline".into(),
                server_code: None,
            })),
            &c,
        );
        assert_eq!(pending_theme(&s), None);
        // Saved: kept until the status shows it.
        update(&mut s, Msg::Theme(Theme::Signal), &c);
        update(&mut s, Msg::ThemeSaved(ok(Reply::Ok)), &c);
        assert_eq!(pending_theme(&s), Some(Theme::Signal));
        let mut later = st.clone();
        later.theme = Some("signal".into());
        on_event(
            &mut s,
            &pvault_native::ipc::Event::StateChanged(later.clone()),
        );
        assert_eq!(pending_theme(&s), None);
        // Any status after the daemon took it ends the wait, also one that says otherwise (another
        // device changed it meanwhile): the control is never stuck.
        update(&mut s, Msg::Theme(Theme::Signal), &c);
        update(&mut s, Msg::ThemeSaved(ok(Reply::Ok)), &c);
        assert_eq!(pending_theme(&s), Some(Theme::Signal));
        on_event(&mut s, &pvault_native::ipc::Event::StateChanged(st.clone()));
        assert_eq!(pending_theme(&s), None);
        update(&mut s, Msg::Theme(Theme::Signal), &c);
        update(&mut s, Msg::ThemeSaved(ok(Reply::Ok)), &c);
        status_seen(&mut s);
        assert_eq!(pending_theme(&s), None);
        // While still in flight a status doesn't end it (the reply decides).
        update(&mut s, Msg::Theme(Theme::Signal), &c);
        status_seen(&mut s);
        assert_eq!(pending_theme(&s), Some(Theme::Signal));
        update(&mut s, Msg::ThemeSaved(ok(Reply::Ok)), &c);
        status_seen(&mut s);
        // The status already had it when the reply came: nothing kept.
        let c2 = Ctx {
            status: &later,
            server: "x",
            now_ms: 0,
            daemon_version: None,
            lock_reason: None,
        };
        update(&mut s, Msg::Theme(Theme::Graphite), &c2);
        let mut back = later.clone();
        back.theme = Some("graphite".into());
        let c3 = Ctx {
            status: &back,
            ..c2
        };
        update(&mut s, Msg::ThemeSaved(ok(Reply::Ok)), &c3);
        assert_eq!(pending_theme(&s), None);
    }

    #[test]
    fn start_with_windows_only_when_supported() {
        let st = status(SessionState::Unlocked);
        let c = Ctx {
            status: &st,
            server: "x",
            now_ms: 0,
            daemon_version: None,
            lock_reason: None,
        };
        let (mut s, _) = enter(&c);
        s.busy = None;
        // Not supported (Linux, an older daemon): hidden, and the toggle sends nothing.
        update(
            &mut s,
            Msg::Reply(
                Op::Autostart,
                ok(Reply::Autostart {
                    supported: false,
                    on: false,
                }),
            ),
            &c,
        );
        assert_eq!(s.autostart, None);
        assert!(
            update(&mut s, Msg::SetAutostart(true), &c)
                .requests()
                .is_empty()
        );
        // Supported: shown with its state; the toggle asks the daemon.
        update(
            &mut s,
            Msg::Reply(
                Op::Autostart,
                ok(Reply::Autostart {
                    supported: true,
                    on: false,
                }),
            ),
            &c,
        );
        assert_eq!(s.autostart, Some(false));
        let e = update(&mut s, Msg::SetAutostart(true), &c);
        assert_eq!(e.requests(), ["set_autostart"]);
        let m = e
            .answer(ok(Reply::Autostart {
                supported: true,
                on: true,
            }))
            .unwrap();
        update(&mut s, m, &c);
        assert_eq!(s.autostart, Some(true));
    }

    #[test]
    fn bounds_are_checked_before_sending() {
        let st = status(SessionState::Unlocked);
        let c = Ctx {
            status: &st,
            server: "x",
            now_ms: 0,
            daemon_version: None,
            lock_reason: None,
        };
        let (mut s, e) = enter(&c);
        let e = update(
            &mut s,
            e.answer(ok(Reply::Settings(Settings {
                lock: Some(LockPolicy::default()),
                ..Settings::default()
            })))
            .unwrap(),
            &c,
        );
        update(
            &mut s,
            e.answer(ok(Reply::RememberedApps(vec![]))).unwrap(),
            &c,
        );
        assert_eq!(s.form.idle, "15");
        update(&mut s, Msg::MpAge("30".into()), &c);
        assert!(
            update(&mut s, Msg::Save, &c).requests().is_empty(),
            "over D22's 14 days"
        );
        assert!(s.error.is_some());
        update(&mut s, Msg::MpAge("7".into()), &c);
        update(&mut s, Msg::Idle("5x".into()), &c);
        assert_eq!(s.form.idle, "5");
        let e = update(&mut s, Msg::Save, &c);
        match e.request_list().as_slice() {
            [
                Request::SetSettings {
                    quick_unlock_pin: None,
                    settings: Settings { lock: Some(p), .. },
                },
            ] => {
                assert_eq!((p.idle_minutes, p.mp_max_age_days), (5, 7))
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn keyring_switch_and_remembered_apps() {
        let st = status(SessionState::Unlocked);
        let c = Ctx {
            status: &st,
            server: "x",
            now_ms: 0,
            daemon_version: None,
            lock_reason: None,
        };
        let (mut s, e) = enter(&c);
        // Settings, then the list.
        let e = update(
            &mut s,
            e.answer(ok(Reply::Settings(Settings {
                lock: Some(LockPolicy::default()),
                keyring_until_reboot: Some(false),
                quick_unlock_survives_restart: None,
                quick_unlock_restart_record: None,
            })))
            .unwrap(),
            &c,
        );
        assert_eq!(e.requests(), ["list_remembered_apps"]);
        let app = RememberedAppView {
            id: "app1".into(),
            name: "firefox".into(),
            program: "/usr/lib/firefox/firefox".into(),
            items: vec!["a".into(), "b".into()],
            item_count: 3,
            first_approved_ms: 1,
            last_used_ms: 2,
        };
        update(
            &mut s,
            e.answer(ok(Reply::RememberedApps(vec![app.clone()])))
                .unwrap(),
            &c,
        );
        assert_eq!(s.keep, Some(false));
        assert_eq!(items_line(&app), "3 items: a, b +1 more");
        // An unsaved lock edit survives the switch.
        update(&mut s, Msg::Idle("7".into()), &c);
        let e = update(&mut s, Msg::Keep(true), &c);
        match e.request_list().as_slice() {
            [
                Request::SetSettings {
                    settings,
                    quick_unlock_pin: None,
                },
            ] => {
                assert_eq!(settings.keyring_until_reboot, Some(true));
                assert!(settings.lock.is_none());
            }
            other => panic!("{other:?}"),
        }
        update(
            &mut s,
            e.answer(ok(Reply::Settings(Settings {
                lock: Some(LockPolicy::default()),
                keyring_until_reboot: Some(true),
                quick_unlock_survives_restart: None,
                quick_unlock_restart_record: None,
            })))
            .unwrap(),
            &c,
        );
        assert_eq!((s.keep, s.form.idle.as_str()), (Some(true), "7"));
        let e = update(&mut s, Msg::Forget("app1".into()), &c);
        assert_eq!(e.requests(), ["forget_remembered_app"]);
        // Unknown switch (older daemon): the toggle sends nothing.
        s.busy = None;
        s.keep = None;
        assert!(update(&mut s, Msg::Keep(true), &c).requests().is_empty());
    }

    /// D65: entering loads the paired browsers too; the change event reloads them; Remove asks
    /// first and the screen's Escape closes the question.
    #[test]
    fn paired_browsers_load_refresh_and_remove() {
        use pvault_native::ipc::{Event, PairedBrowserView};
        let st = status(SessionState::Unlocked);
        let c = Ctx {
            status: &st,
            server: "x",
            now_ms: 0,
            daemon_version: None,
            lock_reason: None,
        };
        let (mut s, e) = enter(&c);
        assert_eq!(
            e.requests(),
            ["get_settings", "list_paired_browsers", "pairing_cooldown"]
        );
        let m = paired::load(&mut s.paired)
            .map(Msg::Paired)
            .answer(ok(Reply::PairedBrowsers(vec![PairedBrowserView {
                id: "p1".into(),
                label: "Edge on the desktop".into(),
                key_fingerprint: "1a2b 3c4d 5e6f 7a8b".into(),
                created_ms: 0,
                last_used_ms: None,
            }])))
            .unwrap();
        update(&mut s, m, &c);
        assert_eq!(s.paired.list.as_ref().map(Vec::len), Some(1));
        let _ = view(&s, &c);
        // The pairing cool-down (TM-R42) renders in the section.
        let m = Msg::Paired(paired::Msg::Reply(
            paired::Op::Cooldown,
            ok(Reply::PairingCooldown {
                remaining_s: Some(300),
            }),
        ));
        update(&mut s, m, &c);
        assert!(s.paired.cooldown_until.is_some());
        let _ = view(&s, &c);
        assert_eq!(
            on_event(&mut s, &Event::PairedBrowsersChanged).requests(),
            ["list_paired_browsers", "pairing_cooldown"]
        );
        s.paired.busy = None;
        update(&mut s, Msg::Paired(paired::Msg::AskRemove("p1".into())), &c);
        let _ = view(&s, &c);
        let mut screen = super::super::Screen::Settings(s);
        let _ = screen.escape(&c);
        let super::super::Screen::Settings(s) = screen else {
            unreachable!()
        };
        assert!(s.paired.confirm.is_none(), "Esc closes the question");
    }

    #[test]
    fn require_mp_after_restart_toggle() {
        let st = status(SessionState::Unlocked);
        let c = Ctx {
            status: &st,
            server: "x",
            now_ms: 0,
            daemon_version: None,
            lock_reason: None,
        };
        let (mut s, _) = enter(&c);
        s.busy = None;
        // Unknown (no TPM / older daemon): the toggle sends nothing.
        assert!(
            update(&mut s, Msg::RequireMpAfterRestart(false), &c)
                .requests()
                .is_empty()
        );
        s.survives = Some(false);
        let e = update(&mut s, Msg::RequireMpAfterRestart(false), &c);
        match e.request_list().as_slice() {
            [
                Request::SetSettings {
                    settings,
                    quick_unlock_pin: None,
                },
            ] => {
                assert_eq!(settings.quick_unlock_survives_restart, Some(true));
                assert!(settings.lock.is_none() && settings.keyring_until_reboot.is_none());
            }
            other => panic!("{other:?}"),
        }
        update(
            &mut s,
            e.answer(ok(Reply::Settings(Settings {
                lock: Some(LockPolicy::default()),
                keyring_until_reboot: None,
                quick_unlock_survives_restart: Some(true),
                quick_unlock_restart_record: None,
            })))
            .unwrap(),
            &c,
        );
        assert_eq!(s.survives, Some(true));
    }

    #[test]
    fn turning_require_off_asks_for_the_pin_to_seal_now() {
        let mut st = status(SessionState::Unlocked);
        st.quick_unlock_enabled = true;
        let c = Ctx {
            status: &st,
            server: "x",
            now_ms: 0,
            daemon_version: None,
            lock_reason: None,
        };
        let (mut s, _) = enter(&c);
        s.busy = None;
        s.survives = Some(false);
        let pin_of = |e: &Effect<Msg>| match e.request_list().as_slice() {
            [
                Request::SetSettings {
                    settings,
                    quick_unlock_pin,
                },
            ] => {
                assert_eq!(settings.quick_unlock_survives_restart, Some(true));
                quick_unlock_pin
                    .as_ref()
                    .map(|p| p.expose_str().unwrap().to_owned())
            }
            other => panic!("{other:?}"),
        };
        // Quick unlock on: the PIN dialog first, nothing sent yet.
        let e = update(&mut s, Msg::RequireMpAfterRestart(false), &c);
        assert!(e.requests().is_empty());
        assert_eq!(s.pin_dialog, Some(PinDialog::Survives));
        // Too short: refused locally.
        update(&mut s, Msg::Pin(SecretInput::new("12".into())), &c);
        assert!(update(&mut s, Msg::PinSubmit, &c).requests().is_empty());
        assert!(s.error.is_some());
        // The PIN goes with the switch; the dialog stays (busy) until the answer.
        update(&mut s, Msg::Pin(SecretInput::new("471101".into())), &c);
        let e = update(&mut s, Msg::PinSubmit, &c);
        assert_eq!(pin_of(&e).as_deref(), Some("471101"));
        assert!(s.pin.is_empty() && s.pin_dialog.is_some());
        update(&mut s, Msg::ClosePin, &c);
        assert!(s.pin_dialog.is_some(), "not closed while waiting");
        // A wrong PIN: the error shows in the dialog.
        update(
            &mut s,
            e.answer(Err(crate::ipc::UiError::with_code(
                ErrorCode::WrongCredentials,
                "wrong PIN",
            )))
            .unwrap(),
            &c,
        );
        assert!(s.pin_dialog.is_some() && s.error.is_some());
        // Empty: the switch alone (the record follows at the next MP unlock).
        let e = update(&mut s, Msg::PinSubmit, &c);
        assert_eq!(pin_of(&e), None);
        update(
            &mut s,
            e.answer(ok(Reply::Settings(Settings {
                lock: None,
                keyring_until_reboot: None,
                quick_unlock_survives_restart: Some(true),
                quick_unlock_restart_record: Some(true),
            })))
            .unwrap(),
            &c,
        );
        assert!(s.pin_dialog.is_none() && s.survives == Some(true));
        // Quick unlock off: no dialog, the switch is sent at once.
        let mut off = st.clone();
        off.quick_unlock_enabled = false;
        let c = Ctx { status: &off, ..c };
        s.survives = Some(false);
        let e = update(&mut s, Msg::RequireMpAfterRestart(false), &c);
        assert_eq!(pin_of(&e), None);
        assert!(s.pin_dialog.is_none());
        s.busy = None;

        // "Seal now": on, not sealed yet: the dialog, and here the PIN is required.
        let mut on = st.clone();
        on.quick_unlock_survives_restart = true;
        let c = Ctx { status: &on, ..c };
        s.survives = Some(true);
        update(&mut s, Msg::OpenPin(PinDialog::Survives), &c);
        assert_eq!(s.pin_dialog, Some(PinDialog::Survives));
        assert!(update(&mut s, Msg::PinSubmit, &c).requests().is_empty());
        assert!(s.error.is_some());
        update(&mut s, Msg::Pin(SecretInput::new("471101".into())), &c);
        let e = update(&mut s, Msg::PinSubmit, &c);
        assert_eq!(pin_of(&e).as_deref(), Some("471101"));
        // A failed seal after the switch: the error shows, and the settings are read again.
        let e = update(
            &mut s,
            e.answer(Err(crate::ipc::UiError::with_code(
                ErrorCode::Internal,
                "the setting is saved, but the PIN wasn't sealed: tpm",
            )))
            .unwrap(),
            &c,
        );
        assert!(s.error.is_some());
        assert!(matches!(
            e.request_list().as_slice(),
            [Request::GetSettings]
        ));
        // With no record for this boot there is no PIN step (nothing to check it against).
        let mut wanted = on.clone();
        wanted.quick_unlock_pin_wanted = true;
        let c = Ctx {
            status: &wanted,
            ..c
        };
        s.busy = None;
        s.pin_dialog = None;
        update(&mut s, Msg::OpenPin(PinDialog::Survives), &c);
        assert!(s.pin_dialog.is_none());
    }

    #[test]
    fn set_pin_for_this_boot_sends_the_pin_only() {
        let mut st = status(SessionState::Unlocked);
        st.quick_unlock_enabled = true;
        st.quick_unlock_pin_wanted = true;
        st.master_password_typed = Some(true);
        let c = Ctx {
            status: &st,
            server: "x",
            now_ms: 0,
            daemon_version: None,
            lock_reason: None,
        };
        let (mut s, _) = enter(&c);
        s.busy = None;
        update(&mut s, Msg::Pin(SecretInput::new("12".into())), &c);
        assert!(update(&mut s, Msg::SetBootPin, &c).requests().is_empty());
        assert!(s.error.is_some());
        update(&mut s, Msg::Pin(SecretInput::new("8642".into())), &c);
        let e = update(&mut s, Msg::SetBootPin, &c);
        match e.request_list().as_slice() {
            [Request::SetQuickUnlockPin { pin }] => assert_eq!(pin.expose(), b"8642"),
            other => panic!("{other:?}"),
        }
        assert!(s.pin.is_empty(), "wiped once sent");
    }

    fn ctx(st: &pvault_native::ipc::SessionStatus) -> Ctx<'_> {
        Ctx {
            status: st,
            server: "x",
            now_ms: 0,
            daemon_version: None,
            lock_reason: None,
        }
    }

    /// Board 12/18: the TPM switch opens the PIN dialog (turning on needs a PIN), Enter in it
    /// sends `EnableQuickUnlock`, the reply closes it; Esc (ClosePin) closes it untouched.
    #[test]
    fn pin_dialog_turns_quick_unlock_on() {
        let st = status(SessionState::Unlocked);
        let c = ctx(&st);
        let (mut s, _) = enter(&c);
        s.busy = None;
        assert_eq!(quick_state(&st), QuickState::Off);
        // Change and Boot aren't offered while it's off.
        update(&mut s, Msg::OpenPin(PinDialog::Change), &c);
        update(&mut s, Msg::OpenPin(PinDialog::Boot), &c);
        assert!(s.pin_dialog.is_none());
        let e = update(&mut s, Msg::OpenPin(PinDialog::TurnOn), &c);
        assert!(matches!(e, Effect::Focus(PIN_INPUT)));
        assert_eq!(s.pin_dialog, Some(PinDialog::TurnOn));
        let _ = view(&s, &c);
        update(&mut s, Msg::Pin(SecretInput::new("12".into())), &c);
        let _ = view(&s, &c);
        assert!(update(&mut s, Msg::PinSubmit, &c).requests().is_empty());
        assert!(s.error.is_some() && s.pin_dialog.is_some());
        update(&mut s, Msg::Pin(SecretInput::new("864213".into())), &c);
        update(&mut s, Msg::Pin2(SecretInput::new("864213".into())), &c);
        let e = update(&mut s, Msg::PinSubmit, &c);
        assert_eq!(e.requests(), ["enable_quick_unlock"]);
        // Esc while sealing doesn't close it.
        update(&mut s, Msg::ClosePin, &c);
        assert!(s.pin_dialog.is_some());
        update(&mut s, e.answer(ok(Reply::Ok)).unwrap(), &c);
        assert!(s.pin_dialog.is_none());
        // Opened again and closed: nothing sent, PINs wiped.
        update(&mut s, Msg::OpenPin(PinDialog::TurnOn), &c);
        update(&mut s, Msg::Pin(SecretInput::new("1".into())), &c);
        assert!(matches!(update(&mut s, Msg::ClosePin, &c), Effect::None));
        assert!(s.pin_dialog.is_none() && s.pin.is_empty());
    }

    /// One PIN (crypto §26.5.1): with an approval key, turning quick unlock on takes the PIN once,
    /// and "Change PIN…" opens the dialog that changes both, also while quick unlock is off.
    #[test]
    fn one_pin_turn_on_and_change() {
        let st = status(SessionState::Unlocked);
        let c = ctx(&st);
        let (mut s, _) = enter(&c);
        s.busy = None;
        let mut v = crate::screens::keyless::test_support::security(
            pvault_native::ipc::AccountModeView::Keyless,
        );
        v.approval_key = true;
        account_policy::set_security(&mut s.policy, Some(&v));
        update(&mut s, Msg::OpenPin(PinDialog::TurnOn), &c);
        let _ = view(&s, &c);
        update(&mut s, Msg::Pin(SecretInput::new("864213".into())), &c);
        let e = update(&mut s, Msg::PinSubmit, &c);
        assert_eq!(e.requests(), ["enable_quick_unlock"], "typed once");
        update(&mut s, e.answer(ok(Reply::Ok)).unwrap(), &c);
        assert_eq!(quick_state(&st), QuickState::Off);
        update(&mut s, Msg::OpenPin(PinDialog::Change), &c);
        assert!(s.pin_dialog.is_none() && s.policy.pin_open);
        let _ = view(&s, &c);
    }

    #[test]
    fn pin_dialog_for_this_boot_and_change() {
        let mut st = status(SessionState::Unlocked);
        st.quick_unlock_enabled = true;
        st.quick_unlock_pin_wanted = true;
        st.master_password_typed = Some(false);
        let (mut s, _) = enter(&ctx(&st));
        s.busy = None;
        assert_eq!(quick_state(&st), QuickState::NoPinThisBoot);
        let _ = view(&s, &ctx(&st));
        // Not typed in this window: the boot dialog doesn't open.
        update(&mut s, Msg::OpenPin(PinDialog::Boot), &ctx(&st));
        assert!(s.pin_dialog.is_none());
        st.master_password_typed = Some(true);
        update(&mut s, Msg::OpenPin(PinDialog::Boot), &ctx(&st));
        assert_eq!(s.pin_dialog, Some(PinDialog::Boot));
        update(
            &mut s,
            Msg::Pin(SecretInput::new("864213".into())),
            &ctx(&st),
        );
        let e = update(&mut s, Msg::PinSubmit, &ctx(&st));
        assert_eq!(e.requests(), ["set_quick_unlock_pin"]);
        // A cancelled master-password prompt closes it too.
        update(
            &mut s,
            e.answer(Err(crate::ipc::UiError::with_code(
                ErrorCode::Cancelled,
                "",
            )))
            .unwrap(),
            &ctx(&st),
        );
        assert!(s.pin_dialog.is_none());
        // On with a record: Change opens, TurnOn doesn't.
        st.quick_unlock_pin_wanted = false;
        update(&mut s, Msg::OpenPin(PinDialog::TurnOn), &ctx(&st));
        assert!(s.pin_dialog.is_none());
        update(&mut s, Msg::OpenPin(PinDialog::Change), &ctx(&st));
        assert_eq!(s.pin_dialog, Some(PinDialog::Change));
        let _ = view(&s, &ctx(&st));
    }

    #[test]
    fn server_and_services_render_every_state() {
        let mut st = status(SessionState::Unlocked);
        st.secret_service = ModuleStatus::Unavailable("gnome-keyring owns the name".into());
        for r in [None, Some(true), Some(false)] {
            st.server_reachable = r;
            let (s, _) = enter(&ctx(&st));
            let _ = view(&s, &ctx(&st));
        }
        assert_eq!(MIN_PIN, if cfg!(windows) { 6 } else { 4 });
    }

    #[test]
    fn quick_unlock_needs_a_long_matching_pin() {
        let st = status(SessionState::Unlocked);
        let c = Ctx {
            status: &st,
            server: "x",
            now_ms: 0,
            daemon_version: None,
            lock_reason: None,
        };
        let (mut s, _) = enter(&c);
        s.busy = None;
        // D60: at least 4 characters.
        update(&mut s, Msg::Pin(SecretInput::new("123".into())), &c);
        update(&mut s, Msg::Pin2(SecretInput::new("123".into())), &c);
        assert!(update(&mut s, Msg::EnableQuick, &c).requests().is_empty());
        update(&mut s, Msg::Pin(SecretInput::new("1234".into())), &c);
        assert!(update(&mut s, Msg::EnableQuick, &c).requests().is_empty());
        update(&mut s, Msg::Pin2(SecretInput::new("1234".into())), &c);
        let e = update(&mut s, Msg::EnableQuick, &c);
        match e.request_list().as_slice() {
            [Request::EnableQuickUnlock { pin }] => assert_eq!(pin.expose(), b"1234"),
            other => panic!("{other:?}"),
        }
        assert!(s.pin.is_empty(), "wiped once sent");
        let m = e.answer(ok(Reply::Ok)).unwrap();
        update(&mut s, m, &c);
        assert_eq!(
            update(&mut s, Msg::DisableQuick, &c).requests(),
            ["disable_quick_unlock"]
        );
    }
}
