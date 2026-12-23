//! Unlock (`L-Unlock`): the master password, or TPM + PIN quick unlock when this device has it and
//! the daemon accepts it now (crypto §8.3, D22). A security-key touch, when the daemon needs one,
//! comes as a prompt.
//!
//! States drawn as the design: quick-unlock PIN, unsealing (TPM, about 1 s), server unreachable
//! (from the last attempt's network error), master password due; plus wrong PIN / master password
//! and the status footer (the window shows this screen full-window while locked).
//!
//! **Confirm it's you (D61).** When the vault was unlocked from the approval prompt, the session is
//! unlocked with no owner connection, and this window isn't the owner. Before it shows the vault it
//! asks for the PIN (when the daemon takes it now) or the master password here, through the same
//! unlock requests (the daemon checks them with the same rate limits); that makes this connection
//! the owner. A click never does.
//!
//! **Design v3, board 12 ("Lock · …").** The title says where the vault stands ("Locked", "Vault
//! locked" while D63 keeps the Keyring open, "Enter your master password") and the line under it
//! why, from the status's lock reason ([`heading`]). The keyring strip has "Lock keyring". The
//! optional quick-unlock PIN under the master password is labelled "· optional" and says how long
//! the PIN works (D64). On Windows the quick-unlock PIN needs 6 characters (board 18).

use iced::widget::{Space, column, container, row, text_input};
use iced::{Alignment, Element, Length, Padding, Pixels};
use pvault_native::ipc::{ErrorCode, LockReason, QuickUnlockUnsupported, Request, SessionState};
use pvault_ui::fonts::{mono_medium, ui_medium};
use pvault_ui::text;
use pvault_ui::v3_settings as v3;
use pvault_ui::widget::{self as ui, ButtonSize};
use pvault_ui::{ButtonKind, Field, Glyph, Icon, Tone, color, icons, size, space};

use super::Ctx;
use super::parts::{self, Chord};
use crate::ipc::{Effect, Outcome};
use crate::secret_input::SecretInput;

/// The master-password field.
pub const MP_INPUT: &str = "unlock-mp";
/// The PIN field.
pub const PIN_INPUT: &str = "unlock-pin";
/// The quick-unlock PIN field under the master password (crypto §8.3 reseal).
pub const QUICK_PIN_INPUT: &str = "unlock-quick-pin";
/// The shortest quick-unlock PIN (D60; the daemon checks it again): 6 on Windows (Phase 9,
/// deviation 3).
pub const MIN_QUICK_PIN: usize = super::settings::MIN_PIN;

/// Wrong PINs in a row after which the daemon drops quick unlock (its `MAX_WRONG_PINS`); shown in
/// the hint, never enforced here.
pub const MAX_WRONG_PINS: u32 = 5;

/// How to unlock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Master password.
    Password,
    /// TPM + PIN.
    Pin,
}

/// State.
pub struct State {
    /// Current mode.
    pub mode: Mode,
    mp: SecretInput,
    pin: SecretInput,
    /// The quick-unlock PIN to seal for this boot with the master password (optional).
    quick_pin: SecretInput,
    /// Waiting for the daemon.
    pub busy: bool,
    /// The unlock (or confirmation) went through; waiting for the status to move the window on.
    pub done: bool,
    /// Last error.
    pub error: Option<String>,
    /// The last error was a wrong PIN or master password (shown under the field).
    pub wrong: bool,
    /// The last attempt couldn't reach the server.
    pub unreachable: bool,
    /// The rescue copy on this computer, by its date (looked for when the server is away).
    pub rescue: Option<i64>,
    /// Why the daemon asked for the master password instead of the PIN (its own words).
    pub mp_reason: Option<String>,
}

/// Messages.
#[derive(Debug, Clone)]
pub enum Msg {
    /// MP typed.
    Mp(SecretInput),
    /// PIN typed.
    Pin(SecretInput),
    /// The quick-unlock PIN for this boot typed.
    QuickPin(SecretInput),
    /// Unlock.
    Submit,
    /// Switch mode.
    Use(Mode),
    /// Ctrl+M: the other mode, if there is one.
    Toggle,
    /// Ctrl+R: try again after "server unreachable".
    Retry,
    /// The daemon answered.
    Done(Outcome),
    /// The rescue copy's date, if there is one on this computer.
    Rescue(Option<i64>),
    /// D63: Lock, closing the Keyring the daemon keeps open.
    CloseKeyring,
    /// The lock went through (the status follows).
    Closed,
}

fn pin_possible(ctx: &Ctx<'_>) -> bool {
    match ctx.status.state {
        SessionState::Locked => ctx.status.quick_unlock_available,
        // D61: confirming the owner of an unlocked session.
        SessionState::Unlocked => ctx.status.pin_confirms_owner,
        _ => false,
    }
}

/// The label of the quick-unlock PIN under the master password (D64: whether it survives
/// restarts on this device).
pub fn quick_pin_label(survives_restart: bool) -> &'static str {
    if survives_restart {
        "Quick-unlock PIN (no master password until it\u{2019}s due)"
    } else {
        "Quick-unlock PIN (no master password until reboot)"
    }
}

/// The hint under the optional quick-unlock PIN (board 12: "Leave empty to keep quick unlock
/// off. 4+ characters.").
pub fn quick_pin_hint(survives_restart: bool) -> String {
    let rule = if cfg!(windows) {
        format!("At least {MIN_QUICK_PIN} characters on Windows.")
    } else {
        format!("At least {MIN_QUICK_PIN} characters.")
    };
    if survives_restart {
        format!(
            "Leave it empty to keep quick unlock off for now. {rule} The PIN then works after \
             restarts too, until the master password is due."
        )
    } else {
        format!(
            "Leave it empty to keep quick unlock off until the next restart. {rule} After a \
             restart the master password and a new PIN are asked again."
        )
    }
}

/// Whether the master-password unlock also offers the quick-unlock PIN for this boot: quick unlock
/// is on but has no record since the last reboot (crypto §8.3, a new record at every MP entry).
fn offers_quick_pin(mode: Mode, ctx: &Ctx<'_>) -> bool {
    mode == Mode::Password && ctx.status.quick_unlock_pin_wanted
}

/// Why the vault locked, as the line under the title says it (board 12, "Lock · reasons").
pub fn reason_line(r: LockReason) -> Option<&'static str> {
    Some(match r {
        LockReason::User => "Locked by you",
        LockReason::Idle => "Locked after inactivity",
        LockReason::ScreenLocked => "Locked on screen lock",
        LockReason::Suspend => "Locked before sleep",
        LockReason::MpExpired => "Locked: the master password is due",
        LockReason::Shutdown => "Locked when Password Vault stopped",
        LockReason::SessionEnded => "Locked: the server ended the session",
        LockReason::LoggedOut => "Locked when you signed out of the desktop",
        LockReason::Other => return None,
    })
}

/// The title and the line under it (board 12): confirming the owner (D61); the master password
/// required (after a restart, when due, or the daemon's own reason); the vault locked with the
/// Keyring kept open (D63); or locked, with the reason when the status has one.
pub fn heading(ctx: &Ctx<'_>, mp_reason: Option<&str>) -> (&'static str, Option<String>) {
    let st = ctx.status;
    if confirming(ctx) {
        return ("Confirm it\u{2019}s you", None);
    }
    let pending = st.state == SessionState::LockedPendingMp;
    if pending || mp_reason.is_some() {
        let why = match (mp_reason, st.lock_reason) {
            (Some(r), _) => format!("Needed now: {r}"),
            (None, Some(LockReason::MpExpired)) => {
                "Due: it\u{2019}s time for the regular master-password check".to_owned()
            }
            // Not locked since the daemon started: a restart (or a reboot).
            (None, None) => "Required after a restart".to_owned(),
            (None, Some(_)) => {
                "Required now: after a restart, when it\u{2019}s due, or after too many wrong PINs"
                    .to_owned()
            }
        };
        return ("Enter your master password", Some(why));
    }
    let title = if st.keyring_open {
        "Vault locked"
    } else {
        "Locked"
    };
    (
        title,
        st.lock_reason.and_then(reason_line).map(str::to_owned),
    )
}

/// Whether the session is unlocked and this window only confirms it is the owner (D61).
pub fn confirming(ctx: &Ctx<'_>) -> bool {
    ctx.status.state == SessionState::Unlocked
}

/// The status changed while this screen stays: an unlock that went through but didn't make this
/// window the owner (it locked meanwhile, or another window confirmed) is ready again.
pub fn settle(s: &mut State) {
    s.done = false;
}

/// Enter.
pub fn enter(ctx: &Ctx<'_>) -> (State, Effect<Msg>) {
    let mode = if pin_possible(ctx) {
        Mode::Pin
    } else {
        Mode::Password
    };
    let s = State {
        mode,
        mp: SecretInput::default(),
        pin: SecretInput::default(),
        quick_pin: SecretInput::default(),
        busy: false,
        done: false,
        error: None,
        wrong: false,
        unreachable: false,
        rescue: None,
        mp_reason: None,
    };
    (s, Effect::Focus(focus_id(mode)))
}

fn focus_id(m: Mode) -> &'static str {
    match m {
        Mode::Password => MP_INPUT,
        Mode::Pin => PIN_INPUT,
    }
}

/// Update.
pub fn update(s: &mut State, msg: Msg, ctx: &Ctx<'_>) -> Effect<Msg> {
    match msg {
        Msg::Mp(v) => s.mp = v,
        Msg::Pin(v) => s.pin = v,
        Msg::QuickPin(v) => s.quick_pin = v,
        Msg::Use(m) => {
            if s.busy || s.done {
                return Effect::None;
            }
            s.mode = if m == Mode::Pin && !pin_possible(ctx) {
                Mode::Password
            } else {
                m
            };
            s.error = None;
            s.wrong = false;
            return Effect::Focus(focus_id(s.mode));
        }
        Msg::Toggle => {
            if s.busy || s.done || s.unreachable {
                return Effect::None;
            }
            let other = match s.mode {
                Mode::Pin => Mode::Password,
                Mode::Password if pin_possible(ctx) => Mode::Pin,
                Mode::Password => return Effect::None,
            };
            return update(s, Msg::Use(other), ctx);
        }
        Msg::Retry => {
            if s.unreachable && !s.busy {
                s.unreachable = false;
                s.error = None;
                return Effect::Focus(focus_id(s.mode));
            }
        }
        Msg::Submit => {
            if s.busy || s.done || s.unreachable {
                return Effect::None;
            }
            let with_pin = offers_quick_pin(s.mode, ctx) && !s.quick_pin.is_empty();
            if with_pin && s.quick_pin.expose().chars().count() < MIN_QUICK_PIN {
                s.error = Some(format!(
                    "The quick-unlock PIN needs at least {MIN_QUICK_PIN} characters{}, or leave \
                     it empty.",
                    if cfg!(windows) { " on Windows" } else { "" }
                ));
                return Effect::Focus(QUICK_PIN_INPUT);
            }
            let request = match s.mode {
                Mode::Password if !s.mp.is_empty() && with_pin => {
                    Request::UnlockWithPasswordAndPin {
                        master_password: s.mp.to_field(),
                        quick_unlock_pin: s.quick_pin.to_field(),
                    }
                }
                Mode::Password if !s.mp.is_empty() => Request::UnlockWithPassword {
                    master_password: s.mp.to_field(),
                },
                Mode::Pin if !s.pin.is_empty() => Request::QuickUnlock {
                    pin: s.pin.to_field(),
                },
                _ => return Effect::None,
            };
            // Wipe what we hold as soon as it is on its way.
            s.mp = SecretInput::default();
            s.pin = SecretInput::default();
            s.quick_pin = SecretInput::default();
            s.busy = true;
            s.error = None;
            s.wrong = false;
            return Effect::call(request, Msg::Done);
        }
        Msg::CloseKeyring => {
            if ctx.status.keyring_open {
                return Effect::call(Request::Lock, |_| Msg::Closed);
            }
        }
        Msg::Closed => return Effect::RefreshStatus,
        Msg::Rescue(t) => s.rescue = t,
        Msg::Done(o) => {
            s.busy = false;
            match o {
                Ok(_) => {
                    // Stay busy until the status moves the window on (it says whether this window
                    // is the owner now).
                    s.done = true;
                    return Effect::RefreshStatus;
                }
                Err(e) if e.code == Some(ErrorCode::MasterPasswordRequired) => {
                    s.mode = Mode::Password;
                    s.mp_reason = Some(e.message.clone()).filter(|m| !m.is_empty());
                    s.error = Some(
                        "The master password is needed this time (after a restart, every 14 days, \
                         or after too many PIN attempts)."
                            .into(),
                    );
                    return Effect::Focus(MP_INPUT);
                }
                Err(e) if e.code == Some(ErrorCode::WrongCredentials) => {
                    s.wrong = true;
                    s.error = Some(match s.mode {
                        Mode::Password => "Wrong master password.".into(),
                        Mode::Pin => "Wrong PIN.".into(),
                    });
                    return Effect::Focus(focus_id(s.mode));
                }
                Err(e) if matches!(e.code, Some(ErrorCode::Network | ErrorCode::Timeout)) => {
                    s.unreachable = true;
                    s.error = Some(e.message.clone());
                    return Effect::Task(iced::Task::perform(
                        async { rescue_copy_date() },
                        Msg::Rescue,
                    ));
                }
                Err(e) if e.is_cancel() => {}
                Err(e) => s.error = Some(e.text()),
            }
        }
    }
    Effect::None
}

/// When the rescue copy on this computer was written (ms), if there is one. Only the file's
/// date: nothing in it is read.
fn rescue_copy_date() -> Option<i64> {
    let paths = pvault_native::paths::Paths::from_env().ok()?;
    copy_date(&pvault_native::rescue_copy::copy_path(&paths.data_dir))
}

fn copy_date(file: &std::path::Path) -> Option<i64> {
    let m = std::fs::metadata(file).ok().filter(|m| m.is_file())?;
    let t = m
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    i64::try_from(t.as_millis()).ok()
}

/// What still works while the server is away.
pub fn offline_text(rescue: Option<i64>) -> String {
    match rescue {
        Some(t) => format!(
            "You can still read your passwords from the rescue copy of {}: run `pvault rescue` in \
             a terminal.",
            parts::date(t)
        ),
        None => "There is no copy of your passwords on this computer to open meanwhile.".into(),
    }
}

/// The 44 px sunken secret input of `L-Unlock` (Fira Code 18/500); no handlers = disabled.
fn unlock_input<'a>(
    id: &'static str,
    value: &'a SecretInput,
    on_input: Option<fn(SecretInput) -> Msg>,
    error: bool,
) -> Element<'a, Msg> {
    let mut i = text_input("", value.expose())
        .id(id)
        .secure(true)
        .size(18)
        .line_height(Pixels(20.0))
        .font(mono_medium())
        .padding(Padding::from([11.0, 14.0]))
        .style(pvault_ui::style::text_input(if error {
            Field::SunkenError
        } else {
            Field::Sunken
        }));
    if let Some(f) = on_input {
        i = i
            .on_input(move |v| f(SecretInput::new(v)))
            .on_submit(Msg::Submit);
    }
    pvault_ui::kreatura::focus_frame(i)
}

/// The 2 px unsealing bar and its line (`L-Unlock`, "Unsealing (TPM)").
fn unsealing<'a>() -> Element<'a, Msg> {
    let bar = row![
        // Cut paper in Kreatura (an accent progress bar).
        pvault_ui::kreatura::cut_solid(
            container(Space::new())
                .width(Length::FillPortion(62))
                .height(2)
                .style(pvault_ui::style::cut_fill(color::accent(), 0.0)),
            color::accent(),
            0.0,
        ),
        container(Space::new())
            .width(Length::FillPortion(38))
            .height(2)
            .style(pvault_ui::style::fill(color::border(), 0.0)),
    ];
    column![
        bar,
        row![
            ui::caption("Checking your PIN").width(Length::Fill),
            ui::mono_caption("about 1 s"),
        ]
    ]
    .spacing(6)
    .into()
}

/// View.
pub fn view<'a>(s: &'a State, ctx: &Ctx<'a>) -> Element<'a, Msg> {
    let pending_mp = ctx.status.state == SessionState::LockedPendingMp;
    let confirm = confirming(ctx);
    let busy = s.busy || s.done;
    let field_on = !busy && !s.unreachable;
    let host = parts::host(ctx.server);

    let mut blocks: Vec<Element<'a, Msg>> = vec![parts::brand(s.unreachable)];

    // Title, why, and whose vault.
    let (title, why) = heading(ctx, s.mp_reason.as_deref());
    let mut who = column![ui::title(title)].spacing(space::XS);
    if let Some(w) = why {
        who = who.push(ui::muted(w));
    }
    if let Some(u) = ctx.status.username.as_deref() {
        who = who.push(ui::mono_caption(u).wrapping(iced::widget::text::Wrapping::None));
    }
    blocks.push(who.into());

    if ctx.status.keyring_open && !confirm {
        blocks.push(ui::banner(
            Tone::Info,
            "Keyring open \u{b7}",
            "remembered apps can still read their secrets until reboot.",
            Some(
                ui::button(
                    "Lock keyring",
                    ButtonKind::Secondary,
                    ButtonSize::Small,
                    None,
                    Some(Msg::CloseKeyring),
                )
                .into(),
            ),
        ));
    }
    if confirm && !s.unreachable {
        blocks.push(parts::notice(
            Tone::Info,
            "",
            vec![
                parts::note(
                    "The vault was unlocked from the approval prompt. Type your PIN or master \
                     password to open it in this window.",
                )
                .into(),
            ],
        ));
    }
    if s.unreachable {
        let mut lines: Vec<Element<'a, Msg>> = vec![
            parts::spans(vec![
                parts::plain("Unlocking needs "),
                parts::mono_span(host),
                parts::plain("."),
            ]),
            parts::note(offline_text(s.rescue)).into(),
            parts::spans(vec![
                parts::plain("•  Is Tailscale up? "),
                parts::command_span("tailscale status"),
            ]),
            parts::spans(vec![parts::plain("•  Is the server running?")]),
        ];
        if let Some(e) = s.error.as_deref().filter(|e| !e.is_empty()) {
            lines.push(parts::note(e).color(color::text_muted()).into());
        }
        blocks.push(parts::notice(Tone::Danger, "Can't reach the server", lines));
    }

    // The field.
    let (label, value, on_input) = match s.mode {
        Mode::Password => ("Master password", &s.mp, Msg::Mp as fn(SecretInput) -> Msg),
        Mode::Pin => (
            "Quick-unlock PIN",
            &s.pin,
            Msg::Pin as fn(SecretInput) -> Msg,
        ),
    };
    let mut field = column![
        ui::caption(label),
        unlock_input(
            focus_id(s.mode),
            value,
            field_on.then_some(on_input),
            s.wrong
        ),
    ]
    .spacing(6);
    if busy && s.mode == Mode::Pin {
        field = field.push(unsealing());
    } else if s.wrong {
        field = field.push(ui::error_line(s.error.as_deref().unwrap_or("")));
    }
    let hint = if s.unreachable {
        "Disabled until you try again.".to_string()
    } else if busy {
        match s.mode {
            Mode::Pin => String::new(),
            Mode::Password => "Signing in. If your security key blinks, touch it.".into(),
        }
    } else {
        match s.mode {
            Mode::Pin => format!(
                "Sealed in this computer’s TPM. {MAX_WRONG_PINS} wrong PINs in a row fall back to \
                 the master password."
            ),
            // A software device key (or a key the server refuses) never gets quick unlock
            // (owner report 2026-11-24): say so instead of promising it.
            Mode::Password
                if matches!(
                    ctx.status.quick_unlock_unsupported,
                    Some(
                        QuickUnlockUnsupported::SoftwareDeviceKey
                            | QuickUnlockUnsupported::ServerRefused
                    )
                ) =>
            {
                ctx.status
                    .quick_unlock_unsupported
                    .map(QuickUnlockUnsupported::text)
                    .unwrap_or_default()
                    .into()
            }
            Mode::Password if pending_mp => {
                "Quick unlock, if you use it, comes back after this.".into()
            }
            Mode::Password => "If your security key blinks, touch it.".into(),
        }
    };
    if !hint.is_empty() {
        field = field.push(ui::caption(hint));
    }
    blocks.push(field.into());
    if offers_quick_pin(s.mode, ctx) {
        blocks.push(
            column![
                v3::optional_label(quick_pin_label(ctx.status.quick_unlock_survives_restart)),
                unlock_input(
                    QUICK_PIN_INPUT,
                    &s.quick_pin,
                    field_on.then_some(Msg::QuickPin as fn(SecretInput) -> Msg),
                    false
                ),
                ui::caption(quick_pin_hint(ctx.status.quick_unlock_survives_restart)),
            ]
            .spacing(6)
            .into(),
        );
    }

    // The other way in, and the button.
    let alt: Element<'a, Msg> = match s.mode {
        Mode::Pin => alt_link(
            "Use master password instead",
            "Ctrl+M",
            field_on.then_some(Msg::Use(Mode::Password)),
        ),
        Mode::Password if pin_possible(ctx) => alt_link(
            "Use quick-unlock PIN instead",
            "Ctrl+M",
            field_on.then_some(Msg::Use(Mode::Pin)),
        ),
        Mode::Password => Space::new().into(),
    };
    let can = field_on
        && match s.mode {
            Mode::Password => !s.mp.is_empty(),
            Mode::Pin => !s.pin.is_empty(),
        };
    let action: Element<'a, Msg> = if busy {
        ui::button_busy(
            if confirm {
                "Checking…"
            } else {
                "Unlocking…"
            },
            ButtonKind::Primary,
            ButtonSize::Dialog,
            0.0,
        )
        .into()
    } else if s.unreachable {
        ui::button(
            "Try again",
            ButtonKind::Secondary,
            ButtonSize::Dialog,
            Some("Ctrl+R"),
            Some(Msg::Retry),
        )
        .into()
    } else {
        ui::button(
            if confirm { "Continue" } else { "Unlock" },
            ButtonKind::Primary,
            ButtonSize::Dialog,
            Some("Enter"),
            can.then_some(Msg::Submit),
        )
        .into()
    };
    blocks.push(
        row![container(alt).width(Length::Fill), action]
            .align_y(Alignment::Center)
            .into(),
    );

    // What went wrong beyond the field.
    if s.wrong && s.mode == Mode::Pin {
        blocks.push(ui::banner(
            Tone::Attention,
            "PIN attempts are counted.",
            format!(
                "After {MAX_WRONG_PINS} wrong PINs in a row, quick unlock turns off and only the \
                 master password unlocks."
            ),
            None,
        ));
    } else if !s.wrong
        && !s.unreachable
        && s.mp_reason.is_none()
        && let Some(e) = s.error.as_deref()
    {
        blocks.push(parts::error_banner(e));
    }

    let footer = parts::status_footer(
        footer_left(s.unreachable, host),
        footer_right(pending_mp, ctx),
    );
    let mut keys = vec![(Chord::Ctrl('m'), Msg::Toggle)];
    if s.unreachable {
        keys.push((Chord::Ctrl('r'), Msg::Retry));
    }
    parts::with_keys(parts::centred(blocks, footer), keys)
}

/// A text link with its key-hint chip ("Use master password instead  Ctrl+M").
fn alt_link<'a>(label: &'a str, keys: &'a str, on_press: Option<Msg>) -> Element<'a, Msg> {
    let fg = if on_press.is_some() {
        color::text_muted()
    } else {
        color::text_disabled()
    };
    row![
        ui::link(label, on_press),
        ui::kbd_styled(keys, color::raised(), fg)
    ]
    .spacing(space::XS)
    .align_y(Alignment::Center)
    .into()
}

fn footer_left(unreachable: bool, host: &str) -> Element<'_, Msg> {
    let mut r = row![].spacing(space::S).align_y(Alignment::Center);
    if unreachable {
        r = r
            .push(icons::glyph(Glyph::DotSquare, 9.0, color::danger()))
            .push(
                text("Server unreachable")
                    .size(size::CAPTION)
                    .font(ui_medium())
                    .color(color::danger()),
            );
    } else {
        r = r.push(icons::icon(Icon::Online, 12.0, color::text_muted()));
    }
    r.push(ui::mono_caption(host).wrapping(iced::widget::text::Wrapping::None))
        .into()
}

/// "Locked · on screen lock" (or "· master password needed"), then the daemon's version in mono
/// (`L-Unlock`). Either part is left out when the window doesn't know it.
fn footer_right<'a>(pending_mp: bool, ctx: &Ctx<'a>) -> Element<'a, Msg> {
    let words = match (pending_mp, ctx.lock_reason) {
        _ if ctx.status.keyring_open => "Vault locked · keyring open".to_owned(),
        (true, _) => "Locked · master password needed".to_owned(),
        (false, Some(r)) => format!("Locked · {r}"),
        (false, None) => "Locked".to_owned(),
    };
    let mut r = row![
        icons::icon(Icon::Lock, 12.0, color::text_muted()),
        ui::caption(words).wrapping(iced::widget::text::Wrapping::None)
    ]
    .spacing(space::S)
    .align_y(Alignment::Center);
    if let Some(v) = ctx.daemon_version {
        r = r
            .push(Space::new().width(space::S))
            .push(ui::mono_caption(v).wrapping(iced::widget::text::Wrapping::None));
    }
    r.into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::{UiError, ok};
    use crate::screens::test_support::status;
    use pvault_native::ipc::Reply;

    fn ctx(st: &pvault_native::ipc::SessionStatus) -> Ctx<'_> {
        Ctx {
            status: st,
            server: "https://x.invalid",
            now_ms: 0,
            daemon_version: None,
            lock_reason: None,
        }
    }

    #[test]
    fn footer_shows_the_lock_reason_and_the_daemon_version() {
        let st = status(SessionState::Locked);
        let mut c = ctx(&st);
        c.lock_reason = Some("on screen lock");
        c.daemon_version = Some("0.4.0");
        let (s, _) = enter(&c);
        let _: Element<'_, Msg> = view(&s, &c);
        let _: Element<'_, Msg> = footer_right(false, &c);
        let _: Element<'_, Msg> = footer_right(true, &ctx(&st));
    }

    #[test]
    fn a_rescue_copy_is_offered_only_when_there_is_one() {
        let dir = std::env::temp_dir().join(format!("pvault-rescue-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("copy");
        assert_eq!(copy_date(&file), None);
        assert_eq!(copy_date(&dir), None, "a directory isn't a copy");
        std::fs::write(&file, b"synthetic").unwrap();
        let at = copy_date(&file);
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(at.is_some_and(|t| t > 1_700_000_000_000));
        let t = offline_text(Some(1_794_746_096_000));
        assert!(
            t.contains("2026-11-15") && t.contains("pvault rescue"),
            "{t}"
        );
        assert!(!offline_text(None).contains("pvault rescue"));
        let st = status(SessionState::Locked);
        let c = ctx(&st);
        let (mut s, _) = enter(&c);
        update(&mut s, Msg::Rescue(at), &c);
        assert_eq!(s.rescue, at);
        let _: Element<'_, Msg> = view(&s, &c);
    }

    /// Board 12's lock screens: the title and the reason line from the status.
    #[test]
    fn heading_follows_the_status() {
        let mut st = status(SessionState::Locked);
        st.lock_reason = Some(LockReason::ScreenLocked);
        assert_eq!(
            heading(&ctx(&st), None),
            ("Locked", Some("Locked on screen lock".to_owned()))
        );
        st.keyring_open = true;
        assert_eq!(heading(&ctx(&st), None).0, "Vault locked");
        st.lock_reason = Some(LockReason::Other);
        assert_eq!(heading(&ctx(&st), None), ("Vault locked", None));
        let mut st = status(SessionState::LockedPendingMp);
        let (t, why) = heading(&ctx(&st), None);
        assert_eq!(t, "Enter your master password");
        assert_eq!(why.as_deref(), Some("Required after a restart"));
        st.lock_reason = Some(LockReason::MpExpired);
        assert!(heading(&ctx(&st), None).1.unwrap().starts_with("Due:"));
        st.lock_reason = Some(LockReason::Idle);
        assert!(
            heading(&ctx(&st), None)
                .1
                .unwrap()
                .contains("too many wrong PINs")
        );
        assert_eq!(
            heading(&ctx(&st), Some("too many PIN attempts"))
                .1
                .as_deref(),
            Some("Needed now: too many PIN attempts")
        );
        let st = status(SessionState::Unlocked);
        assert_eq!(heading(&ctx(&st), None), ("Confirm it\u{2019}s you", None));
        assert!(quick_pin_hint(true).contains("after restarts"));
        assert!(quick_pin_hint(false).contains("until the next restart"));
        assert_eq!(MIN_QUICK_PIN, if cfg!(windows) { 6 } else { 4 });
    }

    /// Every board-12 lock state renders: keyring open (PIN), reasons, MP + optional PIN.
    #[test]
    fn lock_states_render() {
        let mut st = status(SessionState::Locked);
        st.quick_unlock_available = true;
        st.keyring_open = true;
        st.lock_reason = Some(LockReason::ScreenLocked);
        let (s, _) = enter(&ctx(&st));
        let _: Element<'_, Msg> = view(&s, &ctx(&st));
        let mut st = status(SessionState::LockedPendingMp);
        st.quick_unlock_pin_wanted = true;
        for survives in [false, true] {
            st.quick_unlock_survives_restart = survives;
            let (s, _) = enter(&ctx(&st));
            let _: Element<'_, Msg> = view(&s, &ctx(&st));
        }
    }

    #[test]
    fn password_unlock_sends_and_wipes() {
        let st = status(SessionState::LockedPendingMp);
        let (mut s, e) = enter(&ctx(&st));
        assert!(matches!(e, Effect::Focus(MP_INPUT)));
        assert!(update(&mut s, Msg::Submit, &ctx(&st)).requests().is_empty());
        update(
            &mut s,
            Msg::Mp(SecretInput::new("synthetic mp".into())),
            &ctx(&st),
        );
        let e = update(&mut s, Msg::Submit, &ctx(&st));
        assert_eq!(e.requests(), ["unlock_with_password"]);
        assert!(s.mp.is_empty() && s.busy);
        assert!(
            update(&mut s, Msg::Submit, &ctx(&st)).requests().is_empty(),
            "no double submit"
        );
        let e = update(
            &mut s,
            Msg::Done(Err(UiError::with_code(ErrorCode::WrongCredentials, "x"))),
            &ctx(&st),
        );
        assert!(matches!(e, Effect::Focus(MP_INPUT)));
        assert_eq!(s.error.as_deref(), Some("Wrong master password."));
        let e = update(&mut s, Msg::Done(ok(Reply::Ok)), &ctx(&st));
        assert!(matches!(e, Effect::RefreshStatus));
    }

    /// Owner bug 2026-11-18: locked with the PIN available, but an MP unlock would end the record
    /// (D64, sealed in an earlier boot): the master-password mode offers the PIN too, and sends it.
    #[test]
    fn locked_with_the_pin_the_mp_mode_still_offers_the_pin_when_wanted() {
        let mut st = status(SessionState::Locked);
        st.quick_unlock_available = true;
        st.quick_unlock_pin_wanted = true;
        st.quick_unlock_survives_restart = true;
        let (mut s, _) = enter(&ctx(&st));
        assert_eq!(s.mode, Mode::Pin);
        assert!(!offers_quick_pin(s.mode, &ctx(&st)));
        update(&mut s, Msg::Use(Mode::Password), &ctx(&st));
        assert!(offers_quick_pin(s.mode, &ctx(&st)));
        let _: Element<'_, Msg> = view(&s, &ctx(&st));
        update(
            &mut s,
            Msg::Mp(SecretInput::new("synthetic mp".into())),
            &ctx(&st),
        );
        update(
            &mut s,
            Msg::QuickPin(SecretInput::new("2468".into())),
            &ctx(&st),
        );
        let e = update(&mut s, Msg::Submit, &ctx(&st));
        assert_eq!(e.requests(), ["unlock_with_password_and_pin"]);
    }

    #[test]
    fn mp_unlock_carries_the_quick_unlock_pin_when_wanted() {
        let mut st = status(SessionState::LockedPendingMp);
        st.quick_unlock_pin_wanted = true;
        let (mut s, _) = enter(&ctx(&st));
        update(
            &mut s,
            Msg::Mp(SecretInput::new("synthetic mp".into())),
            &ctx(&st),
        );
        // Too short: not sent, said why.
        update(
            &mut s,
            Msg::QuickPin(SecretInput::new("12".into())),
            &ctx(&st),
        );
        let e = update(&mut s, Msg::Submit, &ctx(&st));
        assert!(e.requests().is_empty());
        assert!(matches!(e, Effect::Focus(QUICK_PIN_INPUT)));
        assert!(s.error.is_some());
        update(
            &mut s,
            Msg::QuickPin(SecretInput::new("2468".into())),
            &ctx(&st),
        );
        let e = update(&mut s, Msg::Submit, &ctx(&st));
        match e.request_list().as_slice() {
            [
                Request::UnlockWithPasswordAndPin {
                    master_password,
                    quick_unlock_pin,
                },
            ] => {
                assert_eq!(master_password.expose(), b"synthetic mp");
                assert_eq!(quick_unlock_pin.expose(), b"2468");
            }
            other => panic!("{other:?}"),
        }
        assert!(s.quick_pin.is_empty(), "wiped once sent");
        // Skipped: a plain master-password unlock.
        let (mut s, _) = enter(&ctx(&st));
        update(
            &mut s,
            Msg::Mp(SecretInput::new("synthetic mp".into())),
            &ctx(&st),
        );
        assert_eq!(
            update(&mut s, Msg::Submit, &ctx(&st)).requests(),
            ["unlock_with_password"]
        );
        // Not wanted: a typed PIN is ignored.
        st.quick_unlock_pin_wanted = false;
        let (mut s, _) = enter(&ctx(&st));
        update(
            &mut s,
            Msg::Mp(SecretInput::new("synthetic mp".into())),
            &ctx(&st),
        );
        update(
            &mut s,
            Msg::QuickPin(SecretInput::new("2468".into())),
            &ctx(&st),
        );
        assert_eq!(
            update(&mut s, Msg::Submit, &ctx(&st)).requests(),
            ["unlock_with_password"]
        );
    }

    #[test]
    fn pin_mode_only_when_offered_and_falls_back_on_mp_required() {
        let mut st = status(SessionState::Locked);
        st.quick_unlock_available = true;
        let (mut s, _) = enter(&ctx(&st));
        assert_eq!(s.mode, Mode::Pin);
        update(&mut s, Msg::Pin(SecretInput::new("2468".into())), &ctx(&st));
        assert_eq!(
            update(&mut s, Msg::Submit, &ctx(&st)).requests(),
            ["quick_unlock"]
        );
        update(
            &mut s,
            Msg::Done(Err(UiError::with_code(
                ErrorCode::MasterPasswordRequired,
                "x",
            ))),
            &ctx(&st),
        );
        assert_eq!(s.mode, Mode::Password);
        let st2 = status(SessionState::LockedPendingMp);
        update(&mut s, Msg::Use(Mode::Pin), &ctx(&st2));
        assert_eq!(
            s.mode,
            Mode::Password,
            "PIN not offered while the MP is required"
        );
    }

    #[test]
    fn unreachable_disables_until_try_again() {
        let st = status(SessionState::LockedPendingMp);
        let (mut s, _) = enter(&ctx(&st));
        update(
            &mut s,
            Msg::Mp(SecretInput::new("synthetic".into())),
            &ctx(&st),
        );
        update(&mut s, Msg::Submit, &ctx(&st));
        update(
            &mut s,
            Msg::Done(Err(UiError::with_code(
                ErrorCode::Network,
                "connect failed",
            ))),
            &ctx(&st),
        );
        assert!(s.unreachable && !s.busy);
        update(&mut s, Msg::Mp(SecretInput::new("x".into())), &ctx(&st));
        assert!(
            update(&mut s, Msg::Submit, &ctx(&st)).requests().is_empty(),
            "nothing is sent while unreachable"
        );
        let e = update(&mut s, Msg::Retry, &ctx(&st));
        assert!(matches!(e, Effect::Focus(MP_INPUT)));
        assert!(!s.unreachable && s.error.is_none());
    }

    #[test]
    fn ctrl_m_toggles_only_when_both_ways_exist() {
        let mut st = status(SessionState::Locked);
        st.quick_unlock_available = true;
        let (mut s, _) = enter(&ctx(&st));
        assert_eq!(s.mode, Mode::Pin);
        update(&mut s, Msg::Toggle, &ctx(&st));
        assert_eq!(s.mode, Mode::Password);
        update(&mut s, Msg::Toggle, &ctx(&st));
        assert_eq!(s.mode, Mode::Pin);
        let st2 = status(SessionState::LockedPendingMp);
        let (mut s2, _) = enter(&ctx(&st2));
        assert!(matches!(
            update(&mut s2, Msg::Toggle, &ctx(&st2)),
            Effect::None
        ));
        assert_eq!(s2.mode, Mode::Password);
    }

    /// D61 "Confirm it's you": on an unlocked session the same screen asks for the PIN (when the
    /// daemon takes it) or the MP, sends the same requests, and stays busy until the status
    /// moves the window on.
    #[test]
    fn confirm_its_you_uses_the_unlock_requests() {
        let mut st = status(SessionState::Unlocked);
        st.connection_is_owner = Some(false);
        st.pin_confirms_owner = true;
        let (mut s, e) = enter(&ctx(&st));
        assert!(matches!(e, Effect::Focus(PIN_INPUT)));
        assert_eq!(s.mode, Mode::Pin);
        let _: Element<'_, Msg> = view(&s, &ctx(&st));
        update(&mut s, Msg::Pin(SecretInput::new("2468".into())), &ctx(&st));
        assert_eq!(
            update(&mut s, Msg::Submit, &ctx(&st)).requests(),
            ["quick_unlock"]
        );
        let e = update(&mut s, Msg::Done(ok(Reply::Ok)), &ctx(&st));
        assert!(matches!(e, Effect::RefreshStatus));
        assert!(s.done, "busy until the status says");
        let _: Element<'_, Msg> = view(&s, &ctx(&st));
        update(&mut s, Msg::Pin(SecretInput::new("1".into())), &ctx(&st));
        assert!(update(&mut s, Msg::Submit, &ctx(&st)).requests().is_empty());
        settle(&mut s);
        assert!(!s.done);
        // MP only when the PIN doesn't confirm now.
        st.pin_confirms_owner = false;
        let (mut s, _) = enter(&ctx(&st));
        assert_eq!(s.mode, Mode::Password);
        update(
            &mut s,
            Msg::Mp(SecretInput::new("synthetic mp".into())),
            &ctx(&st),
        );
        assert_eq!(
            update(&mut s, Msg::Submit, &ctx(&st)).requests(),
            ["unlock_with_password"]
        );
    }

    #[test]
    fn wrong_pin_is_shown_under_the_field() {
        let mut st = status(SessionState::Locked);
        st.quick_unlock_available = true;
        let (mut s, _) = enter(&ctx(&st));
        update(&mut s, Msg::Pin(SecretInput::new("1111".into())), &ctx(&st));
        update(&mut s, Msg::Submit, &ctx(&st));
        update(
            &mut s,
            Msg::Done(Err(UiError::with_code(
                ErrorCode::WrongCredentials,
                "wrong PIN",
            ))),
            &ctx(&st),
        );
        assert!(s.wrong);
        assert_eq!(s.error.as_deref(), Some("Wrong PIN."));
        // Typing again keeps the error until the next try; switching mode clears it.
        update(&mut s, Msg::Use(Mode::Password), &ctx(&st));
        assert!(!s.wrong && s.error.is_none());
    }
}
