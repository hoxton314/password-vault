//! Enrol this device into an existing account (api.md §4.4): username, device name and master
//! password, then a security-key touch (PIN + touch come as prompts). Two steps on the wire
//! (`EnrolStart`, `EnrolFinish`); the second starts by itself.
//!
//! Drawn as board 10 ("Enrol · form", "Enrol · done"): the setup page with the head; once
//! enrolled, the done line with this device's key fingerprint and "Set up quick unlock" next.
//!
//! **Keyless accounts** (IP-4, crypto §26.4): `EnrolStart` answers with an approval instead of a
//! touch ([`EnrolProgress::approval`](pvault_native::ipc::EnrolProgress)). The window shows the code
//! large (`ABCD-EFGH`), this device's fingerprint and the time left, with "Type this code on a device
//! that is already signed in"; asks once for this device's approval PIN
//! ([`Request::EnrolSetApprovalPin`]); then sends `EnrolFinish` every 2 s until the enrolment is done
//! or ends (denied, expired, an error). Cancel sends `EnrolCancel`. Only in a build that allows
//! keyless mode: a Strict build cancels such an enrolment and says why.

use std::time::Duration;

use iced::Element;
use pvault_native::ipc::{
    AccountHeadView, EnrolApprovalView, ErrorCode, Reply, Request, SessionState,
};
use pvault_ui::ButtonKind;
use pvault_ui::v3_setup as v3;
use pvault_ui::widget::{self as ui, ButtonSize, StepState};

use super::keyless::{self, MIN_APPROVAL_PIN, NOBODY_ASKS, TYPE_CODE_HERE};
use super::parts::{self, Chord};
use super::{Ctx, Route};
use crate::ipc::{Effect, Outcome};
use crate::secret_input::SecretInput;
use crate::widgets::{Toast, fmt_time};

/// Field ids.
pub const USER_INPUT: &str = "enrol-user";
/// Device name.
pub const NAME_INPUT: &str = "enrol-name";
/// MP.
pub const MP_INPUT: &str = "enrol-mp";
/// Approval PIN (keyless accounts).
pub const PIN_INPUT: &str = "enrol-approval-pin";
/// Approval PIN again.
pub const PIN2_INPUT: &str = "enrol-approval-pin2";

/// How often a keyless enrolment asks whether it was approved.
pub const POLL: Duration = Duration::from_secs(2);

/// State.
pub struct State {
    username: String,
    device_name: String,
    mp: SecretInput,
    /// Which call is running.
    pub busy: Option<Op>,
    /// Last error.
    pub error: Option<String>,
    /// This device's key fingerprint as the server bound it (api.md §4.4), shown during the touch.
    pub fingerprint: Option<String>,
    /// Enrolled: the done state ("Set up quick unlock" next).
    pub done: bool,
    /// The account head this device verified first (crypto §5.3), shown on the done screen.
    pub first_head: Option<AccountHeadView>,
    /// The daemon refused because the TPM is there but closed to this user (D74,
    /// [`ErrorCode::TpmNoAccess`]): "Continue with a software key" is offered.
    pub tpm_refused: bool,
    /// The user chose a software key anyway (sent as `software_key`).
    pub software_key: bool,
    /// IP-4: keyless mode is allowed by this build (always [`keyless::keyless_build`]; a field so
    /// tests can run the keyless path in the Strict build).
    allow_keyless: bool,
    /// IP-4: a keyless account's approval, shown on this device only.
    pub approval: Option<EnrolApprovalView>,
    /// IP-4: the approval PIN.
    pin: SecretInput,
    /// IP-4: the approval PIN again.
    pin2: SecretInput,
    /// IP-4: the PIN was sent; waiting for the approval.
    pub pin_set: bool,
    /// IP-4: `EnrolFinish` is being repeated every [`POLL`].
    pub polling: bool,
}

/// Calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// `EnrolStart`.
    Start,
    /// `EnrolFinish`.
    Finish,
    /// `EnrolCancel`.
    Cancel,
    /// `EnrolSetApprovalPin`.
    SetPin,
    /// `EnrolCancel` that keeps this screen (its answer changes nothing).
    Drop,
}

/// Messages.
#[derive(Debug, Clone)]
pub enum Msg {
    /// Username typed.
    Username(String),
    /// Device name typed.
    Name(String),
    /// MP typed.
    Mp(SecretInput),
    /// Go.
    Submit,
    /// Back to the welcome screen.
    Cancel,
    /// Done: open the vault.
    OpenVault,
    /// Done: Settings, for quick unlock.
    QuickUnlock,
    /// After [`ErrorCode::TpmNoAccess`]: go on with a software key (type the MP again).
    SoftwareKey,
    /// IP-4: the approval PIN typed.
    Pin(SecretInput),
    /// IP-4: the approval PIN again.
    Pin2(SecretInput),
    /// IP-4: send the approval PIN.
    SetPin,
    /// IP-4: time to ask again whether the enrolment was approved.
    Poll,
    /// IP-4: the approval ended (denied, expired, an error): back to the form.
    StartOver,
    /// A daemon answer.
    Reply(Op, Outcome),
}

/// This machine's host name, as the default device name (Windows: the computer's DNS host name).
#[cfg(windows)]
pub fn default_device_name() -> String {
    pvault_win::console::computer_name()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty() && s.chars().count() <= 64)
        .unwrap_or_else(|| "Windows desktop".into())
}

/// This machine's host name, as the default device name.
#[cfg(not(windows))]
pub fn default_device_name() -> String {
    std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty() && s.chars().count() <= 64)
        .unwrap_or_else(|| "Linux desktop".into())
}

/// Enter.
pub fn enter(_: &Ctx<'_>) -> (State, Effect<Msg>) {
    (
        State {
            username: String::new(),
            device_name: default_device_name(),
            mp: SecretInput::default(),
            busy: None,
            error: None,
            fingerprint: None,
            done: false,
            first_head: None,
            tpm_refused: false,
            software_key: false,
            allow_keyless: keyless::keyless_build(),
            approval: None,
            pin: SecretInput::default(),
            pin2: SecretInput::default(),
            pin_set: false,
            polling: false,
        },
        Effect::Focus(USER_INPUT),
    )
}

/// What is wrong with the approval PIN fields (`None`: ready to send).
pub fn pin_problem(s: &State) -> Option<String> {
    if s.pin.expose().chars().count() < MIN_APPROVAL_PIN {
        return Some(format!("At least {MIN_APPROVAL_PIN} characters."));
    }
    if !s.pin.same_as(&s.pin2) {
        return Some("The two PINs don't match.".into());
    }
    None
}

/// `EnrolFinish`, now.
fn finish(s: &mut State) -> Effect<Msg> {
    s.busy = Some(Op::Finish);
    Effect::call(Request::EnrolFinish, |o| Msg::Reply(Op::Finish, o))
}

/// The next `EnrolFinish` in [`POLL`].
fn poll_later() -> Effect<Msg> {
    Effect::Task(iced::Task::perform(
        async { tokio::time::sleep(POLL).await },
        |()| Msg::Poll,
    ))
}

/// Whether an approval state ends the enrolment.
fn approval_ended(state: &str) -> Option<&'static str> {
    match state {
        "denied" => Some("The sign-in was denied on another device. Start again if it was you."),
        "expired" => Some("The code expired before it was approved. Start again for a new code."),
        "used" => Some("This approval was already used. Start again."),
        _ => None,
    }
}

fn ready(s: &State) -> bool {
    super::signup::username_ok(&s.username)
        && (1..=64).contains(&s.device_name.trim().chars().count())
        && !s.mp.is_empty()
}

/// Update.
pub fn update(s: &mut State, msg: Msg, _: &Ctx<'_>) -> Effect<Msg> {
    match msg {
        Msg::Username(v) => s.username = v.to_lowercase(),
        Msg::Name(v) => s.device_name = v,
        Msg::Mp(v) => s.mp = v,
        Msg::Submit => {
            if s.busy.is_some() || !ready(s) || s.approval.is_some() {
                return Effect::None;
            }
            let req = Request::EnrolStart {
                software_key: s.software_key,
                username: s.username.trim().to_owned(),
                master_password: s.mp.to_field(),
                device_name: s.device_name.trim().to_owned(),
            };
            s.mp = SecretInput::default();
            s.busy = Some(Op::Start);
            s.error = None;
            return Effect::call(req, |o| Msg::Reply(Op::Start, o));
        }
        Msg::SoftwareKey => {
            if s.busy.is_none() && s.tpm_refused {
                s.tpm_refused = false;
                s.software_key = true;
                s.error = None;
                return Effect::Focus(MP_INPUT);
            }
        }
        Msg::OpenVault => {
            if s.done {
                return Effect::Navigate(Route::Items);
            }
        }
        Msg::QuickUnlock => {
            if s.done {
                return Effect::Navigate(Route::Settings);
            }
        }
        Msg::Cancel => {
            // While an approval waits, Cancel works between and during the polls.
            if (s.busy.is_none() || s.polling) && !s.done && s.busy != Some(Op::Cancel) {
                s.polling = false;
                s.busy = Some(Op::Cancel);
                return Effect::call(Request::EnrolCancel, |o| Msg::Reply(Op::Cancel, o));
            }
        }
        Msg::Pin(v) => s.pin = v,
        Msg::Pin2(v) => s.pin2 = v,
        Msg::SetPin => {
            if s.approval.is_some() && !s.pin_set && s.busy.is_none() && s.allow_keyless {
                if let Some(p) = pin_problem(s) {
                    s.error = Some(p);
                    return Effect::None;
                }
                let approval_pin = s.pin.to_field();
                s.busy = Some(Op::SetPin);
                s.error = None;
                return Effect::call(Request::EnrolSetApprovalPin { approval_pin }, |o| {
                    Msg::Reply(Op::SetPin, o)
                });
            }
        }
        Msg::StartOver => {
            if s.approval.is_some() && !s.polling && s.busy.is_none() {
                s.approval = None;
                s.pin_set = false;
                s.fingerprint = None;
                s.pin = SecretInput::default();
                s.pin2 = SecretInput::default();
                s.error = None;
                s.busy = Some(Op::Drop);
                return Effect::call(Request::EnrolCancel, |o| Msg::Reply(Op::Drop, o))
                    .and(Effect::Focus(MP_INPUT));
            }
        }
        Msg::Poll => {
            if s.polling && s.busy.is_none() && !s.done {
                return finish(s);
            }
        }
        Msg::Reply(op, o) => {
            // A poll answered after Cancel: the enrolment is over.
            if op == Op::Finish && s.approval.is_some() && !s.polling {
                return Effect::None;
            }
            if s.busy == Some(Op::Cancel) && op != Op::Cancel {
                return Effect::None;
            }
            s.busy = None;
            match (op, o) {
                (Op::Cancel, _) => return Effect::Navigate(Route::Welcome),
                (Op::Drop, _) => {}
                (Op::Start, Ok(r)) => {
                    if let Reply::Enrol(p) = &*r
                        && let Some(a) = &p.approval
                    {
                        // A keyless account. Never in a build without keyless mode.
                        if !s.allow_keyless {
                            s.error = Some(
                                "This account has no security keys, and this app was built \
                                 without keyless mode. Add a security key to the account from \
                                 a device that is signed in, or use an app built with keyless \
                                 mode."
                                    .into(),
                            );
                            s.busy = Some(Op::Drop);
                            return Effect::call(Request::EnrolCancel, |o| Msg::Reply(Op::Drop, o));
                        }
                        s.fingerprint = Some(a.fingerprint.clone());
                        s.approval = Some(a.clone());
                        return Effect::Focus(PIN_INPUT);
                    }
                    if let Reply::Enrol(p) = &*r {
                        s.fingerprint = p.fingerprint.clone();
                        s.busy = Some(Op::Finish);
                        return Effect::call(Request::EnrolFinish, |o| Msg::Reply(Op::Finish, o));
                    }
                    s.error = Some("Something went wrong: an unexpected answer. Try again.".into());
                }
                (Op::SetPin, Ok(r)) => {
                    s.pin = SecretInput::default();
                    s.pin2 = SecretInput::default();
                    s.pin_set = true;
                    s.polling = true;
                    if let Reply::Enrol(p) = &*r
                        && let Some(a) = &p.approval
                    {
                        s.approval = Some(a.clone());
                    }
                    return finish(s);
                }
                (Op::Finish, Ok(r)) if s.approval.is_some() && !matches!(&*r, Reply::Status(_)) => {
                    if let Reply::Enrol(p) = &*r
                        && let Some(a) = &p.approval
                    {
                        s.approval = Some(a.clone());
                        if let Some(why) = approval_ended(&a.state) {
                            s.polling = false;
                            s.error = Some(why.into());
                            return Effect::None;
                        }
                    }
                    return poll_later();
                }
                (Op::Finish, Ok(r)) => {
                    s.polling = false;
                    s.done = true;
                    if let Reply::Status(st) = &*r {
                        s.first_head = st.first_head.as_deref().cloned();
                    }
                    return Effect::Notify(Toast::safe("This device is enrolled and unlocked."))
                        .and(Effect::RefreshStatus);
                }
                (_, Err(e)) => {
                    s.polling = false;
                    if op == Op::SetPin {
                        // The PIN wasn't taken: type it again (the approval keeps waiting).
                        s.pin = SecretInput::default();
                        s.pin2 = SecretInput::default();
                        if !e.is_cancel() {
                            s.error = Some(e.text());
                        }
                        return Effect::None;
                    }
                    s.tpm_refused = e.code == Some(ErrorCode::TpmNoAccess);
                    if !e.is_cancel() {
                        s.error = Some(e.text());
                    } else {
                        s.error = Some("Cancelled. Start again when your key is ready.".into());
                    }
                }
            }
        }
    }
    Effect::None
}

/// View: the setup page (without the top bar once the session is unlocked: the window's shell
/// has its own sidebar then).
pub fn view<'a>(s: &'a State, ctx: &Ctx<'a>) -> Element<'a, Msg> {
    let ctx = *ctx;
    let bar = (ctx.status.state != SessionState::Unlocked).then(|| {
        let step = if s.approval.is_some() {
            (2, "Approval")
        } else if s.busy == Some(Op::Finish) || s.done {
            (2, "Security key")
        } else {
            (1, "Sign in")
        };
        (
            Some(v3::Steps {
                current: step.0,
                total: 2,
                name: step.1,
            }),
            parts::host(ctx.server),
        )
    });
    let now_ms = ctx.now_ms;
    let page = v3::page(bar, false, move |compact| {
        if s.done {
            done_blocks(s, compact)
        } else if s.approval.is_some() {
            approval_blocks(s, now_ms, compact)
        } else {
            form_blocks(s, compact)
        }
    });
    let keys = match (s.done, s.busy) {
        (true, _) => vec![
            (Chord::Enter, Msg::QuickUnlock),
            (Chord::Escape, Msg::OpenVault),
        ],
        (false, None) if s.approval.is_some() && !s.pin_set => {
            vec![(Chord::Escape, Msg::Cancel), (Chord::Enter, Msg::SetPin)]
        }
        (false, None) => vec![(Chord::Escape, Msg::Cancel)],
        (false, Some(Op::Finish)) if s.polling => vec![(Chord::Escape, Msg::Cancel)],
        _ => Vec::new(),
    };
    parts::with_keys(page, keys)
}

fn device_name(s: &State) -> &str {
    let n = s.device_name.trim();
    if n.is_empty() { "this device" } else { n }
}

fn form_blocks(s: &State, compact: bool) -> Vec<Element<'_, Msg>> {
    let en = s.busy.is_none();
    let user_err = (!s.username.is_empty() && !super::signup::username_ok(&s.username))
        .then_some("3–64 characters: a–z, 0–9, dot, dash, underscore.");
    let name_err = (s.device_name.chars().count() > 64).then_some("At most 64 characters.");
    let mut v: Vec<Element<'_, Msg>> = vec![
        v3::head(
            "enrol this device",
            format!("Enrol {}", device_name(s)),
            Some("Sign in with your master password and one of your security keys.".into()),
            false,
            compact,
        ),
        parts::text_field(
            USER_INPUT,
            "Username",
            &s.username,
            en.then_some(Msg::Username as fn(String) -> Msg),
            None,
            user_err,
        ),
        parts::secret_field(
            MP_INPUT,
            "Master password",
            &s.mp,
            en.then_some(Msg::Mp as fn(SecretInput) -> Msg),
            en.then_some(Msg::Submit),
            None,
        ),
        iced::widget::column![
            parts::text_field(
                NAME_INPUT,
                "Name for this device",
                &s.device_name,
                en.then_some(Msg::Name as fn(String) -> Msg),
                None,
                name_err,
            ),
            ui::hint("Shown in the device list on your other devices."),
        ]
        .spacing(6)
        .into(),
    ];
    match s.busy {
        Some(Op::Start) => v.push(ui::step_list(vec![
            ui::step_row(
                StepState::Waiting,
                "Checking the master password with the server",
            ),
            ui::step_row(
                StepState::Pending,
                "Your key's PIN and a touch, in the prompt",
            ),
        ])),
        Some(Op::Finish) => {
            v.push(ui::step_list(vec![
                ui::step_row(StepState::Done, "Master password checked"),
                ui::step_row(
                    StepState::Waiting,
                    "Your key's PIN and a touch, in the prompt",
                ),
            ]));
        }
        _ => v.push(ui::muted("Next: your key's PIN and a touch, in the usual prompt.").into()),
    }
    if let Some(fp) = &s.fingerprint {
        v.push(v3::fingerprint_card(
            "This device's key, as the server bound it".into(),
            fp,
            "Your other devices list this device with this fingerprint. If one shows a \
             different one, revoke this device there."
                .into(),
            false,
        ));
    }
    if let Some(e) = &s.error {
        v.push(parts::error_banner(e));
    }
    if s.software_key {
        v.push(
            ui::muted(
                "This device gets a software key: no quick unlock until you run `pvault device \
                 upgrade-key` with the TPM usable. Type the master password again to go on.",
            )
            .into(),
        );
    }
    let mut left = vec![v3::action(
        "Back",
        ButtonKind::Ghost,
        Some("Esc"),
        en.then_some(Msg::Cancel),
    )];
    if s.tpm_refused {
        left.push(v3::action(
            "Continue with a software key",
            ButtonKind::Secondary,
            None,
            en.then_some(Msg::SoftwareKey),
        ));
    }
    let go: Element<'_, Msg> = match s.busy {
        Some(Op::Start) => {
            ui::button_busy("Signing in…", ButtonKind::Primary, ButtonSize::Dialog, 0.0).into()
        }
        Some(Op::Finish) => ui::button_busy(
            "Waiting for the key…",
            ButtonKind::Primary,
            ButtonSize::Dialog,
            0.0,
        )
        .into(),
        _ => v3::action(
            "Continue",
            ButtonKind::Primary,
            Some("Enter"),
            (en && ready(s)).then_some(Msg::Submit),
        ),
    };
    v.push(v3::actions(left, vec![go]));
    v
}

/// A keyless account (crypto §26.4): the code to type on a signed-in device, this device's
/// fingerprint, the time left, the approval PIN (once), then waiting.
fn approval_blocks(s: &State, now_ms: i64, compact: bool) -> Vec<Element<'_, Msg>> {
    let Some(a) = &s.approval else {
        return Vec::new();
    };
    let ended = approval_ended(&a.state).is_some() || (s.pin_set && !s.polling && !s.done);
    let left = match keyless::left(a.expires_ms, now_ms) {
        Some(l) if !ended => format!("Expires in {l}"),
        _ => "No longer valid".into(),
    };
    let mut v: Vec<Element<'_, Msg>> = vec![
        v3::head(
            "enrol this device",
            format!("Approve {} from another device", device_name(s)),
            Some(
                "This account has no security keys: a device that is already signed in approves \
                 this one."
                    .into(),
            ),
            false,
            compact,
        ),
        v3::countdown(TYPE_CODE_HERE, keyless::group_code(&a.code), left),
        ui::hint(NOBODY_ASKS).into(),
        v3::fingerprint_card(
            "This device's key, as the server bound it".into(),
            &a.fingerprint,
            "The other device shows this fingerprint next to the request: check that they match."
                .into(),
            false,
        ),
    ];
    let idle = s.busy.is_none();
    if !s.pin_set {
        let en = idle && s.allow_keyless;
        v.push(ui::hint(format!(
            "Choose this device's PIN (at least {MIN_APPROVAL_PIN} characters). It turns on quick \
             unlock, and the TPM checks it whenever this device approves another one or cancels \
             an account change."
        ))
        .into());
        v.push(parts::secret_field(
            PIN_INPUT,
            "PIN",
            &s.pin,
            en.then_some(Msg::Pin as fn(SecretInput) -> Msg),
            None,
            None,
        ));
        v.push(parts::secret_field(
            PIN2_INPUT,
            "PIN again",
            &s.pin2,
            en.then_some(Msg::Pin2 as fn(SecretInput) -> Msg),
            en.then_some(Msg::SetPin),
            None,
        ));
    } else if s.polling {
        v.push(ui::step_list(vec![
            ui::step_row(StepState::Done, "Master password checked"),
            ui::step_row(StepState::Done, "PIN set"),
            ui::step_row(
                StepState::Waiting,
                "Waiting for the approval on another device",
            ),
        ]));
    }
    if let Some(e) = &s.error {
        v.push(parts::error_banner(e));
    }
    let mut right: Vec<Element<'_, Msg>> = Vec::new();
    if !s.pin_set {
        right.push(match s.busy {
            Some(Op::SetPin) => {
                ui::button_busy("Saving…", ButtonKind::Primary, ButtonSize::Dialog, 0.0).into()
            }
            _ => v3::action(
                "Set PIN and wait",
                ButtonKind::Primary,
                Some("Enter"),
                (idle && s.allow_keyless && pin_problem(s).is_none()).then_some(Msg::SetPin),
            ),
        });
    } else if !s.polling {
        right.push(v3::action(
            "Start again",
            ButtonKind::Primary,
            None,
            idle.then_some(Msg::StartOver),
        ));
    }
    let can_cancel = (idle || s.polling) && s.busy != Some(Op::Cancel);
    v.push(v3::actions(
        vec![v3::action(
            "Cancel",
            ButtonKind::Ghost,
            Some("Esc"),
            can_cancel.then_some(Msg::Cancel),
        )],
        right,
    ));
    v
}

fn done_blocks(s: &State, compact: bool) -> Vec<Element<'_, Msg>> {
    let mut line = vec![
        parts::bold(format!("{} enrolled.", device_name(s))),
        parts::plain(" Your other devices list it now"),
    ];
    match &s.fingerprint {
        Some(fp) => {
            line.push(parts::plain(", with this device's key "));
            line.push(parts::mono_span(fp.as_str()));
            line.push(parts::plain("."));
        }
        None => line.push(parts::plain(".")),
    }
    let mut v = vec![
        v3::head(
            "enrol this device",
            "This device is enrolled",
            Some(
                "Set up quick unlock next so you don't type the master password every time.".into(),
            ),
            false,
            compact,
        ),
        v3::done_line(parts::spans(line)),
    ];
    // Crypto §5.3: a fresh device can't tell an old signed state from the current one; the user
    // is the only check (the same facts as the recovery's head view).
    if let Some(h) = &s.first_head {
        v.push(ui::muted(FRESH_DEVICE_CHECK).into());
        v.push(v3::facts(vec![
            ("Change", ui::mono(v3::fmt_rev(h.seq)).into()),
            (
                "Made at",
                ui::mono(fmt_time(i64::try_from(h.created_at_ms).unwrap_or(i64::MAX))).into(),
            ),
            ("By device", ui::mono(h.writer_device.as_str()).into()),
            ("Key epoch", ui::mono(h.user_key_epoch.to_string()).into()),
        ]));
    }
    v.push(v3::actions(
        vec![v3::action(
            "Open my vault",
            ButtonKind::Ghost,
            Some("Esc"),
            Some(Msg::OpenVault),
        )],
        vec![v3::action(
            "Set up quick unlock",
            ButtonKind::Primary,
            Some("Enter"),
            Some(Msg::QuickUnlock),
        )],
    ));
    v
}

/// Above the served head on the done screen (crypto §5.3).
const FRESH_DEVICE_CHECK: &str = "The server sent the account's latest signed state. Check it \
     matches what you expect (the last change you remember making). If it looks older, the server \
     may be serving an old copy: sign this device out (Devices) and find out why before you use it.";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::ok;
    use crate::screens::test_support::status;
    use pvault_native::ipc::EnrolProgress;

    #[test]
    fn start_then_finish_chain() {
        let st = status(SessionState::NoAccount);
        let c = Ctx {
            status: &st,
            server: "https://x.invalid",
            now_ms: 0,
            daemon_version: None,
            lock_reason: None,
        };
        let (mut s, _) = enter(&c);
        update(&mut s, Msg::Username("owner".into()), &c);
        update(&mut s, Msg::Mp(SecretInput::new("synthetic".into())), &c);
        let e = update(&mut s, Msg::Submit, &c);
        assert_eq!(e.requests(), ["enrol_start"]);
        assert!(s.mp.is_empty());
        let m = e
            .answer(ok(Reply::Enrol(EnrolProgress {
                fingerprint: Some("1a2b 3c4d 5e6f 7a8b".into()),
                needs_security_key: true,
                approval: None,
            })))
            .unwrap();
        let e = update(&mut s, m, &c);
        assert_eq!(e.requests(), ["enrol_finish"]);
        assert_eq!(s.fingerprint.as_deref(), Some("1a2b 3c4d 5e6f 7a8b"));
        // D105 (h): the enrolment's status carries the first verified head for the done screen.
        let mut enrolled = status(SessionState::Unlocked);
        enrolled.first_head = Some(Box::new(AccountHeadView {
            seq: 7,
            created_at_ms: 1_800_000_000_000,
            writer_device: "the laptop".into(),
            user_key_epoch: 2,
        }));
        let m = e.answer(ok(Reply::Status(enrolled.clone()))).unwrap();
        let e = update(&mut s, m, &c);
        assert!(s.done && e.navigation().is_none(), "the done state first");
        assert_eq!(s.first_head.as_ref(), enrolled.first_head.as_deref());
        let _ = view(&s, &c);
        assert!(
            update(&mut s, Msg::Cancel, &c).requests().is_empty(),
            "no cancel once enrolled"
        );
        assert_eq!(
            update(&mut s, Msg::QuickUnlock, &c).navigation(),
            Some(Route::Settings)
        );
        assert_eq!(
            update(&mut s, Msg::OpenVault, &c).navigation(),
            Some(Route::Items)
        );
    }
}

#[cfg(test)]
mod d74_tests {
    use super::*;
    use crate::ipc::UiError;
    use crate::screens::test_support::status;

    fn ctx(st: &pvault_native::ipc::SessionStatus) -> Ctx<'_> {
        Ctx {
            status: st,
            server: "https://passwords.example.invalid",
            now_ms: 0,
            daemon_version: None,
            lock_reason: None,
        }
    }

    fn submitted(e: Effect<Msg>) -> bool {
        match e {
            Effect::Call {
                request: Request::EnrolStart { software_key, .. },
                ..
            } => software_key,
            other => panic!("expected EnrolStart, got {other:?}"),
        }
    }

    /// D74 enrol guard (owner decision 2026-11-24): a TPM this user can't open refuses the
    /// enrolment; "Continue with a software key" goes on on purpose, after the MP again.
    #[test]
    fn a_closed_tpm_offers_a_software_key_on_purpose() {
        let st = status(SessionState::NoAccount);
        let c = ctx(&st);
        let (mut s, _) = enter(&c);
        let _ = update(&mut s, Msg::Username("owner".into()), &c);
        let _ = update(&mut s, Msg::Mp(SecretInput::new("synthetic mp".into())), &c);
        assert!(!submitted(update(&mut s, Msg::Submit, &c)));
        // Not offered for other errors.
        let _ = update(&mut s, Msg::SoftwareKey, &c);
        assert!(!s.software_key);
        let refused = UiError {
            code: Some(ErrorCode::TpmNoAccess),
            message: "synthetic: group tss".into(),
            server_code: None,
        };
        let _ = update(&mut s, Msg::Reply(Op::Start, Err(refused)), &c);
        assert!(s.tpm_refused && s.error.is_some());
        let _ = update(&mut s, Msg::SoftwareKey, &c);
        assert!(s.software_key && !s.tpm_refused);
        let _ = update(&mut s, Msg::Mp(SecretInput::new("synthetic mp".into())), &c);
        assert!(submitted(update(&mut s, Msg::Submit, &c)));
    }
}

#[cfg(test)]
mod keyless_tests {
    use super::*;
    use crate::ipc::{UiError, ok};
    use crate::screens::test_support::status;
    use pvault_core::theme::Theme;
    use pvault_native::ipc::EnrolProgress;

    fn ctx(st: &pvault_native::ipc::SessionStatus) -> Ctx<'_> {
        Ctx {
            status: st,
            server: "https://passwords.example.invalid",
            now_ms: 1_000,
            daemon_version: None,
            lock_reason: None,
        }
    }

    fn progress(state: &str) -> Outcome {
        ok(Reply::Enrol(EnrolProgress {
            needs_security_key: false,
            fingerprint: None,
            approval: Some(EnrolApprovalView {
                code: "WXYZ2345".into(),
                expires_ms: 601_000,
                fingerprint: "1a2b 3c4d 5e6f 7a8b".into(),
                state: state.into(),
            }),
        }))
    }

    /// Started, with the keyless build forced or not.
    fn started(c: &Ctx<'_>, allow: bool) -> (State, Effect<Msg>) {
        let (mut s, _) = enter(c);
        assert_eq!(s.allow_keyless, keyless::keyless_build(), "from the build");
        s.allow_keyless = allow;
        update(&mut s, Msg::Username("owner".into()), c);
        update(&mut s, Msg::Mp(SecretInput::new("synthetic".into())), c);
        let e = update(&mut s, Msg::Submit, c);
        let m = e.answer(progress("waiting")).unwrap();
        let e = update(&mut s, m, c);
        (s, e)
    }

    /// The approval: the code is shown, the PIN is asked once, then `EnrolFinish` repeats every
    /// 2 s until the enrolment is done.
    #[test]
    fn approval_pin_then_polling_until_done() {
        let st = status(SessionState::NoAccount);
        let c = ctx(&st);
        let (mut s, e) = started(&c, true);
        assert!(matches!(e, Effect::Focus(PIN_INPUT)), "{e:?}");
        assert!(
            e.requests().is_empty(),
            "no touch, no finish before the PIN"
        );
        assert_eq!(s.fingerprint.as_deref(), Some("1a2b 3c4d 5e6f 7a8b"));
        for th in Theme::ALL {
            pvault_ui::color::with_theme(th, || {
                let _ = view(&s, &c);
            });
        }
        update(&mut s, Msg::Pin(SecretInput::new("12".into())), &c);
        update(&mut s, Msg::Pin2(SecretInput::new("12".into())), &c);
        assert!(update(&mut s, Msg::SetPin, &c).requests().is_empty());
        assert!(s.error.is_some());
        update(&mut s, Msg::Pin(SecretInput::new("246810".into())), &c);
        update(&mut s, Msg::Pin2(SecretInput::new("246810".into())), &c);
        let e = update(&mut s, Msg::SetPin, &c);
        match e.request_list().as_slice() {
            [Request::EnrolSetApprovalPin { approval_pin }] => {
                assert_eq!(approval_pin.expose(), b"246810")
            }
            other => panic!("{other:?}"),
        }
        let e = update(&mut s, e.answer(progress("waiting")).unwrap(), &c);
        assert_eq!(e.requests(), ["enrol_finish"]);
        assert!(s.pin_set && s.polling && s.pin.is_empty());
        // Still waiting: the next one in 2 s (a timer task), not at once.
        let e = update(&mut s, e.answer(progress("waiting")).unwrap(), &c);
        assert!(matches!(e, Effect::Task(_)), "{e:?}");
        assert!(e.requests().is_empty());
        for th in Theme::ALL {
            pvault_ui::color::with_theme(th, || {
                let _ = view(&s, &c);
            });
        }
        let e = update(&mut s, Msg::Poll, &c);
        assert_eq!(e.requests(), ["enrol_finish"]);
        assert!(
            update(&mut s, Msg::Poll, &c).requests().is_empty(),
            "one at a time"
        );
        let e = update(
            &mut s,
            e.answer(ok(Reply::Status(status(SessionState::Unlocked))))
                .unwrap(),
            &c,
        );
        assert!(s.done && !s.polling);
        assert!(format!("{e:?}").contains("RefreshStatus"));
        assert!(update(&mut s, Msg::Poll, &c).requests().is_empty());
    }

    /// Denied, or an error: polling stops and the screen says why; Cancel works while waiting.
    #[test]
    fn denied_error_and_cancel() {
        let st = status(SessionState::NoAccount);
        let c = ctx(&st);
        let (mut s, _) = started(&c, true);
        update(&mut s, Msg::Pin(SecretInput::new("246810".into())), &c);
        update(&mut s, Msg::Pin2(SecretInput::new("246810".into())), &c);
        let e = update(&mut s, Msg::SetPin, &c);
        let e = update(&mut s, e.answer(progress("waiting")).unwrap(), &c);
        let e = update(&mut s, e.answer(progress("denied")).unwrap(), &c);
        assert!(matches!(e, Effect::None));
        assert!(!s.polling && s.error.as_deref().unwrap().contains("denied"));
        assert!(update(&mut s, Msg::Poll, &c).requests().is_empty());
        let _ = view(&s, &c);
        // Start again: back to the form.
        let e = update(&mut s, Msg::StartOver, &c);
        assert_eq!(e.requests(), ["enrol_cancel"]);
        assert!(s.approval.is_none());

        // An error while polling stops it too.
        let (mut s, _) = started(&c, true);
        update(&mut s, Msg::Pin(SecretInput::new("246810".into())), &c);
        update(&mut s, Msg::Pin2(SecretInput::new("246810".into())), &c);
        let e = update(&mut s, Msg::SetPin, &c);
        let e = update(&mut s, e.answer(progress("waiting")).unwrap(), &c);
        update(
            &mut s,
            e.answer(Err(UiError::with_code(ErrorCode::Network, "x")))
                .unwrap(),
            &c,
        );
        assert!(!s.polling && s.error.is_some());

        // Cancel while a poll is out: EnrolCancel, the late poll answer is ignored.
        let (mut s, _) = started(&c, true);
        update(&mut s, Msg::Pin(SecretInput::new("246810".into())), &c);
        update(&mut s, Msg::Pin2(SecretInput::new("246810".into())), &c);
        let e = update(&mut s, Msg::SetPin, &c);
        let poll = update(&mut s, e.answer(progress("waiting")).unwrap(), &c);
        let e = update(&mut s, Msg::Cancel, &c);
        assert_eq!(e.requests(), ["enrol_cancel"]);
        let late = update(&mut s, poll.answer(progress("approved")).unwrap(), &c);
        assert!(late.requests().is_empty() && !s.done);
        let back = update(&mut s, e.answer(ok(Reply::Ok)).unwrap(), &c);
        assert_eq!(back.navigation(), Some(Route::Welcome));
    }

    /// The Strict build never shows an approval: it cancels the enrolment and says why.
    #[test]
    fn a_build_without_keyless_refuses_the_approval() {
        let st = status(SessionState::NoAccount);
        let c = ctx(&st);
        let (mut s, e) = started(&c, false);
        assert_eq!(e.requests(), ["enrol_cancel"]);
        assert!(s.approval.is_none(), "no code shown");
        assert!(s.error.as_deref().unwrap().contains("without keyless mode"));
        assert!(update(&mut s, Msg::SetPin, &c).requests().is_empty());
        let after = update(&mut s, e.answer(ok(Reply::Ok)).unwrap(), &c);
        assert!(after.navigation().is_none(), "the reason stays on screen");
        assert!(s.error.is_some());
        if !keyless::keyless_build() {
            // As built: exactly this path.
            let (s2, _) = enter(&c);
            assert!(!s2.allow_keyless);
        }
    }
}
