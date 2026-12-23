//! Sign-up wizard (api.md §3, D18, D41, D56, TM-R53, crypto §7.4):
//!
//! 1. **Account** — the server (fixed, from the config), the one-time setup token, username, master
//!    password with the D56 meter (a weak one can't continue).
//! 2. **Security keys** — at least two. Each add asks the daemon, which prompts for the key's PIN,
//!    a touch, then shows the registered key's model and fingerprint for the user to confirm or
//!    abort (the `ConfirmFingerprint` prompt). The list here shows the same values.
//! 3. **Recovery kit** — shown once with the D18 warning; write it down, optionally print a file.
//! 4. **Self-test** — typed back from paper (crypto §7.4); the daemon checks it opens the bundle.
//! 5. **Finish** — `signup/finish`; the session is unlocked.
//!
//! Drawn as board 10 (`L-Setup`, `L-Setup-Compact`): the setup top bar with the step indicator,
//! the eyebrow/title/lead head, the step's content, and Back/Abort (Esc) · primary (Enter).
//!
//! **Without security keys** (IP-4, crypto §26.8): only in a build that allows keyless mode, step 1
//! offers "Sign up without security keys" with an approval PIN typed twice
//! ([`Request::SignupStartKeyless`]); step 2 is skipped and the kit steps follow as usual. In the
//! Strict build none of this is shown or reachable.

use iced::widget::text::Wrapping;
use iced::widget::{column, container, row};
use iced::{Alignment, Element, Length};
use pvault_native::ipc::{ErrorCode, Reply, Request, SecurityKeyView, SignupStep};
use pvault_ui::fonts::ui_medium;
use pvault_ui::text;
use pvault_ui::v3_setup::{self as v3, Stage, Steps};
use pvault_ui::widget::{self as ui, ButtonSize};
use pvault_ui::{ButtonKind, Glyph, Tone, color, icons, size, space};

use super::Ctx;
use super::Route;
use super::keyless::{self, MIN_APPROVAL_PIN};
use super::parts::{self, CheckMsg, Chord, KitCheck, KitMsg, KitPage, MpForm, MpMsg};
use crate::ipc::{Effect, Outcome};
use crate::kit_print::KitMeta;
use crate::secret_input::SecretInput;
use crate::widgets::Toast;

/// Field ids.
pub const TOKEN_INPUT: &str = "signup-token";
/// Username field.
pub const USER_INPUT: &str = "signup-user";
/// Key label field.
pub const LABEL_INPUT: &str = "signup-key-label";
/// Approval PIN (keyless sign-up).
pub const PIN_INPUT: &str = "signup-approval-pin";
/// Approval PIN again.
pub const PIN2_INPUT: &str = "signup-approval-pin2";

/// Wizard steps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Token, username, MP.
    Account,
    /// Two or more keys.
    Keys,
    /// The kit.
    Kit,
    /// The self-test.
    Check,
    /// Ready.
    Finish,
}

impl Step {
    fn number(self) -> usize {
        match self {
            Self::Account => 1,
            Self::Keys => 2,
            Self::Kit => 3,
            Self::Check => 4,
            Self::Finish => 5,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Account => "Account",
            Self::Keys => "Security keys",
            Self::Kit => "Recovery kit",
            Self::Check => "Self-test",
            Self::Finish => "Done",
        }
    }

    /// The head: title and lead.
    fn head(self) -> (&'static str, &'static str) {
        match self {
            Self::Account => (
                "Account",
                "One-time token from your server admin, your username, and a master password \
                 nobody can guess.",
            ),
            Self::Keys => (
                "Security keys",
                "Register two keys. Each needs its PIN, a touch, and a fingerprint check.",
            ),
            Self::Kit => (
                "Your recovery kit",
                "This key alone can reset the account if you lose the master password or both \
                 keys.",
            ),
            Self::Check => (
                "Type the recovery key back",
                "Proves what you wrote down is readable. Type it from the paper, not from memory.",
            ),
            Self::Finish => (
                "Ready to create your vault",
                "The kit checked out. Opening the vault creates the account on the server and \
                 signs you in here.",
            ),
        }
    }
}

/// How the last attempt to add a key ended (the key card's state).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddFail {
    /// The key refused the PIN.
    WrongPin,
    /// A prompt was answered with cancel: the PIN, the touch, or "it isn't my key" at the
    /// fingerprint check (the daemon reports all three as cancelled).
    Cancelled,
}

/// State.
pub struct State {
    /// Current step.
    pub step: Step,
    token: SecretInput,
    username: String,
    mp: MpForm,
    label: String,
    /// Keys registered so far.
    pub keys: Vec<SecurityKeyView>,
    kit: Option<KitPage>,
    check: KitCheck,
    /// Waiting for the daemon.
    pub busy: bool,
    /// Last error.
    pub error: Option<String>,
    /// The server refused the setup token (shown under its field).
    pub token_error: Option<String>,
    /// "Abort sign-up?" is open.
    pub confirm_abort: bool,
    /// How the last add-key attempt failed, until the next one.
    pub add_fail: Option<AddFail>,
    /// Two keys are in and the user asked to add another (shows the add card again).
    pub adding_more: bool,
    /// IP-4: keyless mode is allowed by this build ([`keyless::keyless_build`]; a field so tests
    /// can run the keyless path in the Strict build).
    allow_keyless: bool,
    /// IP-4: "Sign up without security keys" chosen.
    pub keyless: bool,
    approval_pin: SecretInput,
    approval_pin2: SecretInput,
}

/// Messages.
#[derive(Debug, Clone)]
pub enum Msg {
    /// Token typed.
    Token(SecretInput),
    /// Username typed.
    Username(String),
    /// MP form.
    Mp(MpMsg),
    /// Step 1 → begin sign-up.
    Begin,
    /// Key label typed.
    Label(String),
    /// Add a key.
    AddKey,
    /// Step 2 → fetch the kit.
    ToKit,
    /// Kit page.
    Kit(KitMsg),
    /// Step 3 → self-test ("I wrote it down": acknowledges and drops the kit text).
    ToCheck,
    /// Show the add-key card again after two keys.
    AddMore,
    /// Back to the kit (fetches it again).
    ShowKitAgain,
    /// Self-test.
    Check(CheckMsg),
    /// Send the self-test.
    SubmitCheck,
    /// Create the account.
    Finish,
    /// Back to the welcome screen (step 1, nothing sent yet).
    Back,
    /// Ask before aborting.
    AskAbort,
    /// Close the question.
    KeepGoing,
    /// Abort the sign-up (confirmed).
    Abort,
    /// IP-4: "Sign up without security keys" on or off.
    Keyless(bool),
    /// IP-4: the approval PIN typed.
    ApprovalPin(SecretInput),
    /// IP-4: the approval PIN again.
    ApprovalPin2(SecretInput),
    /// A daemon answer.
    Reply(Op, Outcome),
}

/// What a reply answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// `SignupStart`.
    Start,
    /// `SignupAddSecurityKey`.
    AddKey,
    /// `SignupRecoveryKit`.
    Kit,
    /// `SignupConfirmRecoveryKit`.
    Check,
    /// `SignupFinish`.
    Finish,
    /// `SignupCancel`.
    Cancel,
}

/// Enter.
pub fn enter(_: &Ctx<'_>) -> (State, Effect<Msg>) {
    (
        State {
            step: Step::Account,
            token: SecretInput::default(),
            username: String::new(),
            mp: MpForm::default(),
            label: "YubiKey 1".into(),
            keys: Vec::new(),
            kit: None,
            check: KitCheck::default(),
            busy: false,
            error: None,
            token_error: None,
            confirm_abort: false,
            add_fail: None,
            adding_more: false,
            allow_keyless: keyless::keyless_build(),
            keyless: false,
            approval_pin: SecretInput::default(),
            approval_pin2: SecretInput::default(),
        },
        Effect::Focus(TOKEN_INPUT),
    )
}

/// api.md §3: lower-case `[a-z0-9._-]{3,64}`.
pub fn username_ok(u: &str) -> bool {
    let u = u.trim();
    (3..=64).contains(&u.len())
        && u.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
}

fn call(s: &mut State, request: Request, op: Op) -> Effect<Msg> {
    s.busy = true;
    s.error = None;
    Effect::call(request, move |o| Msg::Reply(op, o))
}

fn account_ready(s: &State) -> bool {
    !s.token.is_empty()
        && username_ok(&s.username)
        && s.mp.ready()
        && (!keyless_chosen(s) || pin_problem(s).is_none())
}

/// Whether the keyless sign-up is offered (this build allows keyless mode).
pub fn keyless_offered(s: &State) -> bool {
    s.allow_keyless
}

/// Whether this sign-up goes without security keys.
fn keyless_chosen(s: &State) -> bool {
    s.allow_keyless && s.keyless
}

/// What is wrong with the approval PIN fields (`None`: fine).
pub fn pin_problem(s: &State) -> Option<String> {
    if s.approval_pin.expose().chars().count() < MIN_APPROVAL_PIN {
        return Some(format!(
            "Choose a PIN of at least {MIN_APPROVAL_PIN} characters."
        ));
    }
    if !s.approval_pin.same_as(&s.approval_pin2) {
        return Some("The two PINs don't match.".into());
    }
    None
}

/// The step indicator: the step's place and the total (a keyless sign-up has no key step).
fn step_pos(s: &State) -> (usize, usize) {
    if keyless_chosen(s) {
        let n = match s.step {
            Step::Account => 1,
            Step::Keys | Step::Kit => 2,
            Step::Check => 3,
            Step::Finish => 4,
        };
        (n, 4)
    } else {
        (s.step.number(), 5)
    }
}

/// Update.
pub fn update(s: &mut State, msg: Msg, ctx: &Ctx<'_>) -> Effect<Msg> {
    match msg {
        Msg::Token(v) => {
            s.token = v;
            s.token_error = None;
        }
        Msg::Username(v) => s.username = v.to_lowercase(),
        Msg::Keyless(on) => {
            if s.allow_keyless && !s.busy && s.step == Step::Account {
                s.keyless = on;
                s.approval_pin = SecretInput::default();
                s.approval_pin2 = SecretInput::default();
                if on {
                    return Effect::Focus(PIN_INPUT);
                }
            }
        }
        Msg::ApprovalPin(v) => s.approval_pin = v,
        Msg::ApprovalPin2(v) => s.approval_pin2 = v,
        Msg::Mp(m) => {
            let user = s.username.clone();
            return s.mp.update(m, &user).map(Msg::Mp);
        }
        Msg::Begin => {
            if s.busy || s.step != Step::Account || !account_ready(s) {
                return Effect::None;
            }
            if keyless_chosen(s) {
                let req = Request::SignupStartKeyless {
                    setup_token: s.token.to_field(),
                    username: s.username.trim().to_owned(),
                    master_password: s.mp.field(),
                    approval_pin: s.approval_pin.to_field(),
                    device_name: String::new(),
                };
                return call(s, req, Op::Start);
            }
            let req = Request::SignupStart {
                software_key: false,
                setup_token: s.token.to_field(),
                username: s.username.trim().to_owned(),
                master_password: s.mp.field(),
                device_name: String::new(),
            };
            return call(s, req, Op::Start);
        }
        Msg::Label(v) => s.label = v,
        Msg::AddKey => {
            if s.busy || s.step != Step::Keys || s.label.trim().is_empty() {
                return Effect::None;
            }
            let req = Request::SignupAddSecurityKey {
                label: s.label.trim().to_owned(),
            };
            s.add_fail = None;
            return call(s, req, Op::AddKey);
        }
        Msg::ToKit => {
            if s.busy || s.keys.len() < 2 {
                return Effect::None;
            }
            return call(s, Request::SignupRecoveryKit, Op::Kit);
        }
        Msg::Kit(m) => {
            if let Some(k) = s.kit.as_mut() {
                return k.update(m).map(Msg::Kit);
            }
        }
        Msg::AddMore => {
            if !s.busy {
                s.adding_more = true;
                return Effect::Focus(LABEL_INPUT);
            }
        }
        Msg::ToCheck => {
            if s.busy || s.step != Step::Kit {
                return Effect::None;
            }
            if let Some(k) = s.kit.as_mut()
                && k.has_kit()
            {
                k.acknowledged = true;
                k.forget_kit();
                s.step = Step::Check;
                return Effect::Focus(super::parts::CHECK_INPUT);
            }
        }
        Msg::ShowKitAgain => {
            if !s.busy {
                return call(s, Request::SignupRecoveryKit, Op::Kit);
            }
        }
        Msg::Check(CheckMsg::Submit) | Msg::SubmitCheck => {
            if s.busy || s.step != Step::Check {
                return Effect::None;
            }
            if let Some(field) = s.check.take_if_valid() {
                return call(
                    s,
                    Request::SignupConfirmRecoveryKit { check: field },
                    Op::Check,
                );
            }
        }
        Msg::Check(m) => s.check.update(m),
        Msg::Finish => {
            if !s.busy && s.step == Step::Finish {
                return call(s, Request::SignupFinish, Op::Finish);
            }
        }
        Msg::AskAbort => {
            if !s.busy {
                s.confirm_abort = true;
            }
        }
        Msg::KeepGoing => s.confirm_abort = false,
        Msg::Back => {
            if !s.busy && s.step == Step::Account {
                return Effect::Navigate(Route::Welcome);
            }
        }
        Msg::Abort => {
            if !s.busy {
                s.confirm_abort = false;
                return call(s, Request::SignupCancel, Op::Cancel);
            }
        }
        Msg::Reply(op, o) => {
            s.busy = false;
            return on_reply(s, op, o, ctx);
        }
    }
    Effect::None
}

fn on_reply(s: &mut State, op: Op, o: Outcome, ctx: &Ctx<'_>) -> Effect<Msg> {
    let reply = match o {
        Ok(r) => r,
        Err(e) => {
            if op == Op::Cancel {
                // Cancelling locally always works: the server sign-up expires in 15 min.
                return Effect::Navigate(Route::Welcome);
            }
            if op == Op::Start && e.server_code.as_deref() == Some("setup_token_invalid") {
                s.token_error = Some(
                    "Token not accepted: wrong, or already used. Ask the server admin for a new \
                     one."
                        .into(),
                );
                return Effect::Focus(TOKEN_INPUT);
            }
            if op == Op::AddKey {
                if e.is_cancel() {
                    s.add_fail = Some(AddFail::Cancelled);
                    return Effect::None;
                }
                if e.code == Some(ErrorCode::WrongCredentials) {
                    s.add_fail = Some(AddFail::WrongPin);
                    return Effect::None;
                }
            }
            if !e.is_cancel() {
                s.error = Some(e.text());
            }
            if op == Op::Check {
                s.check.hint =
                    Some("The kit didn't open the new account's keys. Check each group.".into());
            }
            return Effect::None;
        }
    };
    match (op, &*reply) {
        (Op::Start, Reply::Signup(_)) if keyless_chosen(s) => {
            // Token, MP and PIN have left for the daemon; wipe our copies. No keys: the kit next.
            s.token = SecretInput::default();
            s.mp.clear();
            s.approval_pin = SecretInput::default();
            s.approval_pin2 = SecretInput::default();
            call(s, Request::SignupRecoveryKit, Op::Kit)
        }
        (Op::Start, Reply::Signup(p)) => {
            // Token and MP have left for the daemon; wipe our copies.
            s.token = SecretInput::default();
            s.mp.clear();
            s.keys = p.keys.clone();
            s.step = Step::Keys;
            s.label = format!("YubiKey {}", s.keys.len() + 1);
            Effect::Focus(LABEL_INPUT)
        }
        (Op::AddKey, Reply::Signup(p)) => {
            s.keys = p.keys.clone();
            s.adding_more = false;
            s.label = format!("YubiKey {}", s.keys.len() + 1);
            Effect::Notify(Toast::safe(format!(
                "Key {} registered. {}",
                s.keys.len(),
                if s.keys.len() < 2 {
                    "Add one more."
                } else {
                    "You can add more or continue."
                }
            )))
        }
        (Op::Kit, Reply::RecoveryKit { kit, .. }) => {
            match s.kit.as_mut() {
                Some(page) => page.set_kit(kit),
                None => {
                    s.kit = Some(KitPage::new(
                        kit,
                        KitMeta {
                            account: ctx.status.username.clone(),
                            server: ctx.server.to_owned(),
                            created_ms: ctx.now_ms,
                            // Sign-up always makes generation 1 at epoch 1 (api.md §3).
                            recovery_gen: Some(1),
                            user_key_epoch: Some(1),
                            // The daemon names the device; the window doesn't know the name here.
                            device: None,
                        },
                    ))
                }
            }
            s.check.clear();
            s.step = Step::Kit;
            Effect::None
        }
        (Op::Check, Reply::Signup(p)) if p.step == SignupStep::ReadyToFinish => {
            s.check.clear();
            s.step = Step::Finish;
            Effect::None
        }
        (Op::Check, Reply::Signup(_)) => {
            s.error = Some("The kit check didn't match. Try again.".into());
            Effect::None
        }
        (Op::Finish, _) => {
            let mut e = Effect::Notify(Toast::safe("Account created. The vault is unlocked."))
                .and(Effect::RefreshStatus)
                .and(Effect::Navigate(Route::Items));
            if s.kit.as_ref().is_some_and(KitPage::needs_manual_delete) {
                e = e.and(Effect::Notify(Toast {
                    tone: Tone::Attention,
                    text: "The printable kit file is still on disk: delete it.".into(),
                }));
            }
            e
        }
        (Op::Cancel, _) => Effect::Navigate(Route::Welcome),
        _ => {
            s.error = Some("Something went wrong: an unexpected answer. Try again.".into());
            Effect::None
        }
    }
}

/// View: the setup page of board 10 (the kit step uses the wide column).
pub fn view<'a>(s: &'a State, ctx: &Ctx<'a>) -> Element<'a, Msg> {
    let ctx = *ctx;
    let (current, total) = step_pos(s);
    let steps = Steps {
        current,
        total,
        name: s.step.label(),
    };
    let page = v3::page(
        Some((Some(steps), parts::host(ctx.server))),
        s.step == Step::Kit,
        move |compact| blocks(s, compact),
    );
    let mut keys = Vec::new();
    if !s.busy && !s.confirm_abort {
        match s.step {
            Step::Account => keys.push((Chord::Escape, Msg::Back)),
            _ => keys.push((Chord::Escape, Msg::AskAbort)),
        }
        match s.step {
            Step::Account => keys.push((Chord::Enter, Msg::Begin)),
            Step::Keys if !add_card_open(s) && s.keys.len() >= 2 => {
                keys.push((Chord::Enter, Msg::ToKit));
            }
            Step::Kit if s.kit.as_ref().is_some_and(KitPage::can_print) => {
                keys.push((Chord::Ctrl('p'), Msg::Kit(KitMsg::Write)));
            }
            Step::Finish => keys.push((Chord::Enter, Msg::Finish)),
            _ => {}
        }
    }
    let page = parts::with_keys(page, keys);
    if s.confirm_abort {
        parts::confirm(
            page,
            "sign-up",
            "Abort sign-up?",
            vec![
                parts::note(
                    "The account is not created. You start again from the welcome screen, with \
                     a setup token.",
                )
                .into(),
            ],
            ("Keep going", Msg::KeepGoing),
            (
                "Abort sign-up",
                ButtonKind::Danger,
                (!s.busy).then_some(Msg::Abort),
            ),
        )
    } else {
        page
    }
}

/// The page's blocks: head, the step, the error, the action row.
fn blocks(s: &State, compact: bool) -> Vec<Element<'_, Msg>> {
    let (title, mut lead) = s.step.head();
    if s.step == Step::Kit && keyless_chosen(s) {
        lead = "This key alone can reset the account if you lose the master password or every \
                device.";
    }
    let mut v = vec![v3::head(
        "create the account",
        title,
        Some(lead.to_owned()),
        false,
        compact,
    )];
    match s.step {
        Step::Account => account_view(s, &mut v),
        Step::Keys => keys_view(s, &mut v),
        Step::Kit => kit_view(s, compact, &mut v),
        Step::Check => check_view(s, &mut v),
        Step::Finish => finish_view(s, &mut v),
    }
    v
}

/// "Abort sign-up" (ghost, Esc): asks first.
fn abort(s: &State) -> Element<'_, Msg> {
    v3::action(
        "Abort sign-up",
        ButtonKind::Ghost,
        Some("Esc"),
        (!s.busy).then_some(Msg::AskAbort),
    )
}

/// A primary action, or its busy state.
fn primary<'a>(
    busy: Option<&'a str>,
    label: &'a str,
    hint: Option<&'a str>,
    on: Option<Msg>,
) -> Element<'a, Msg> {
    match busy {
        Some(b) => ui::button_busy(b, ButtonKind::Primary, ButtonSize::Dialog, 0.0).into(),
        None => v3::action(label, ButtonKind::Primary, hint, on),
    }
}

fn error_into<'a>(s: &'a State, v: &mut Vec<Element<'a, Msg>>) {
    if let Some(e) = &s.error {
        v.push(parts::error_banner(e));
    }
}

fn account_view<'a>(s: &'a State, v: &mut Vec<Element<'a, Msg>>) {
    let en = !s.busy;
    let user_err = (!s.username.is_empty() && !username_ok(&s.username))
        .then_some("3–64 characters: a–z, 0–9, dot, dash, underscore.");
    let pin = keyless_chosen(s).then(|| pin_problem(s)).flatten();
    let problem: Option<String> = if s.token.is_empty() {
        Some("Paste the setup token.".into())
    } else if !username_ok(&s.username) {
        Some("Choose a username.".into())
    } else {
        s.mp.problem().map(str::to_owned).or(pin)
    };
    let mut user = column![parts::text_field(
        USER_INPUT,
        "Username",
        &s.username,
        en.then_some(Msg::Username as fn(String) -> Msg),
        None,
        user_err,
    )]
    .spacing(6);
    if user_err.is_none() {
        user = user.push(ui::hint("Lower case. Printed on the recovery kit."));
    }
    v.push(
        row![
            container(
                column![
                    parts::secret_field(
                        TOKEN_INPUT,
                        "Setup token from the server admin",
                        &s.token,
                        en.then_some(Msg::Token as fn(SecretInput) -> Msg),
                        None,
                        s.token_error.as_deref(),
                    ),
                    ui::hint("On the server: sudo cat /etc/password-vault/setup-token"),
                ]
                .spacing(6)
            )
            .width(Length::FillPortion(1)),
            container(user).width(Length::FillPortion(1)),
        ]
        .spacing(14)
        .into(),
    );
    v.push(s.mp.view(en).map(Msg::Mp));
    if keyless_offered(s) {
        keyless_choice(s, v);
    }
    error_into(s, v);
    v.push(v3::actions(
        vec![v3::action(
            "Back",
            ButtonKind::Ghost,
            Some("Esc"),
            en.then_some(Msg::Back),
        )],
        vec![
            ui::hint(problem.unwrap_or_default()).into(),
            primary(
                s.busy.then_some("Starting…"),
                "Continue",
                Some("Enter"),
                account_ready(s).then_some(Msg::Begin),
            ),
        ],
    ));
}

/// IP-4: "Sign up without security keys", and the approval PIN when chosen (crypto §26.8).
fn keyless_choice<'a>(s: &'a State, v: &mut Vec<Element<'a, Msg>>) {
    let en = !s.busy;
    v.push(pvault_ui::blocks::check(
        "Sign up without security keys",
        s.keyless,
        en.then_some(Msg::Keyless as fn(bool) -> Msg),
    ));
    if !s.keyless {
        return;
    }
    v.push(v3::callout(
        Tone::Attention,
        "Without security keys,",
        "your master password and this computer are the whole credential. Account changes then \
         wait a delay and alert your devices, and new devices are approved with a typed code. \
         The server must allow it, and this computer needs a TPM. You can add a security key \
         later.",
    ));
    v.push(
        row![
            container(parts::secret_field(
                PIN_INPUT,
                "PIN",
                &s.approval_pin,
                en.then_some(Msg::ApprovalPin as fn(SecretInput) -> Msg),
                None,
                None,
            ))
            .width(Length::FillPortion(1)),
            container(parts::secret_field(
                PIN2_INPUT,
                "PIN again",
                &s.approval_pin2,
                en.then_some(Msg::ApprovalPin2 as fn(SecretInput) -> Msg),
                en.then_some(Msg::Begin),
                None,
            ))
            .width(Length::FillPortion(1)),
        ]
        .spacing(14)
        .into(),
    );
    v.push(
        ui::hint(format!(
            "At least {MIN_APPROVAL_PIN} characters. This device's one PIN: it turns on quick \
             unlock, and the TPM checks it when this computer approves a new device or cancels an \
             account change."
        ))
        .into(),
    );
}

/// Whether the "add a key" card shows: fewer than two keys, or the user asked for another.
fn add_card_open(s: &State) -> bool {
    s.keys.len() < 2 || s.adding_more
}

/// A registered key: the safe glyph, its name · model, the fingerprint in mono.
fn key_line(k: &SecurityKeyView) -> Element<'_, Msg> {
    container(
        row![
            icons::glyph(Glyph::Safe, 14.0, color::safe()),
            container(parts::spans(vec![
                parts::plain(k.label.as_str())
                    .font(ui_medium())
                    .color(color::text()),
                parts::plain(format!(
                    " · {}",
                    k.model.as_deref().unwrap_or("Unknown model")
                ))
                .color(color::text_muted()),
            ]))
            .width(Length::Fill)
            .clip(true),
            ui::host(k.fingerprint.as_str()).wrapping(Wrapping::None),
        ]
        .spacing(space::M)
        .align_y(Alignment::Center),
    )
    .height(48)
    .padding(iced::Padding::from([0.0, 14.0]))
    .align_y(Alignment::Center)
    .into()
}

/// The three stages of adding a key, as far as this window knows them: the prompts themselves
/// show which one is open and the PIN retries left.
fn stages(s: &State) -> Vec<Element<'_, Msg>> {
    let pin = match (s.busy, s.add_fail) {
        (false, Some(AddFail::WrongPin)) => {
            v3::stage_row(Stage::Bad, "Key PIN · wrong, try again", None)
        }
        (true, _) => v3::stage_row(Stage::Now, "Key PIN", Some("in the prompt".into())),
        _ => v3::stage_row(Stage::Todo, "Key PIN", None),
    };
    vec![
        pin,
        v3::stage_row(Stage::Todo, "Touch", None),
        v3::stage_row(Stage::Todo, "Check fingerprint", None),
    ]
}

fn keys_view<'a>(s: &'a State, v: &mut Vec<Element<'a, Msg>>) {
    let n = s.keys.len();
    if s.add_fail == Some(AddFail::Cancelled) && !s.busy {
        v.push(v3::callout(
            Tone::Danger,
            "Key not added.",
            "Nothing was registered: the PIN or the touch was cancelled, or you said the \
             fingerprint didn't match the key in your hand. Check which key you touched and start \
             this key again.",
        ));
    }
    let rows: Vec<Element<'a, Msg>> = if n == 0 {
        vec![
            container(
                ui::small("None yet. Two are required, so losing one never locks you out.")
                    .color(color::text_muted()),
            )
            .padding(14)
            .into(),
        ]
    } else {
        s.keys.iter().map(key_line).collect()
    };
    v.push(v3::list_card(
        Some((
            "Registered keys",
            format!("{} of 2", n.min(99)),
            if n >= 2 {
                color::safe()
            } else {
                color::text_muted()
            },
        )),
        rows,
        Some(color::surface()),
    ));
    let open = add_card_open(s);
    if open {
        let label = ui::input("YubiKey", &s.label, pvault_ui::Field::Normal)
            .id(LABEL_INPUT)
            .on_input_maybe((!s.busy).then_some(Msg::Label as fn(String) -> Msg))
            .on_submit_maybe((!s.busy).then_some(Msg::AddKey));
        let mut rows = vec![v3::labelled_row("Name", label.into())];
        rows.extend(stages(s));
        v.push(v3::list_card(None, rows, None));
        v.push(
            ui::hint(
                "After the touch, the prompt shows the model and fingerprint of the key the server \
                 registered. If it isn't the key in your hand, say so there: nothing is added.",
            )
            .into(),
        );
    }
    error_into(s, v);
    let mut right: Vec<Element<'a, Msg>> = Vec::new();
    if open {
        let label = match (s.add_fail, n) {
            (Some(AddFail::WrongPin), _) => "Try again",
            (Some(AddFail::Cancelled), _) => "Start this key again",
            (None, 0) => "Add the first key",
            (None, 1) => "Add the second key",
            (None, _) => "Add this key",
        };
        if n >= 2 {
            right.push(v3::action(
                "Continue",
                ButtonKind::Secondary,
                None,
                (!s.busy).then_some(Msg::ToKit),
            ));
        }
        right.push(primary(
            s.busy.then_some("Waiting for the key…"),
            label,
            Some("Enter"),
            (!s.label.trim().is_empty()).then_some(Msg::AddKey),
        ));
    } else {
        right.push(v3::action(
            "Add another key",
            ButtonKind::Ghost,
            None,
            (!s.busy).then_some(Msg::AddMore),
        ));
        right.push(primary(
            None,
            "Continue",
            Some("Enter"),
            (!s.busy).then_some(Msg::ToKit),
        ));
    }
    v.push(v3::actions(vec![abort(s)], right));
}

fn kit_view<'a>(s: &'a State, compact: bool, v: &mut Vec<Element<'a, Msg>>) {
    let Some(k) = &s.kit else {
        v.push(parts::skeleton_bar(480.0, 120.0, color::raised()));
        v.push(ui::hint("Loading the kit…").into());
        return;
    };
    v.push(k.view(compact).map(Msg::Kit));
    error_into(s, v);
    v.push(v3::actions(
        vec![abort(s)],
        vec![primary(
            None,
            "I wrote it down",
            None,
            (!s.busy && k.has_kit()).then_some(Msg::ToCheck),
        )],
    ));
}

fn check_view<'a>(s: &'a State, v: &mut Vec<Element<'a, Msg>>) {
    v.push(
        s.check
            .view(!s.busy, "Recovery key, typed from what you wrote")
            .map(Msg::Check),
    );
    error_into(s, v);
    v.push(v3::actions(
        vec![abort(s)],
        vec![
            v3::action(
                "Show the kit again",
                ButtonKind::Secondary,
                None,
                (!s.busy).then_some(Msg::ShowKitAgain),
            ),
            primary(
                s.busy.then_some("Checking…"),
                "Check",
                Some("Enter"),
                (!s.check.is_empty()).then_some(Msg::SubmitCheck),
            ),
        ],
    ));
}

/// One "after this" row: what, and where to find it.
fn next_row<'a>(what: &'a str, line: &'a str) -> Element<'a, Msg> {
    container(
        column![
            text(what)
                .size(size::BODY)
                .font(ui_medium())
                .color(color::text()),
            ui::caption(line),
        ]
        .spacing(2),
    )
    .padding(iced::Padding::from([10.0, 16.0]))
    .width(Length::Fill)
    .into()
}

fn finish_view<'a>(s: &'a State, v: &mut Vec<Element<'a, Msg>>) {
    v.push(ui::section_label("After this").into());
    v.push(v3::list_card(
        None,
        vec![
            next_row(
                "Switch the system keyring to Password Vault",
                "Apps like Edge store their secrets here instead of gnome-keyring: \
                 docs/linux-keyring-switch.md (dry run, import, then switch).",
            ),
            next_row(
                "Turn on quick unlock",
                "Settings → Quick unlock: a PIN that works only on this computer.",
            ),
            next_row(
                "Add the browser extension",
                "Install it, then approve the pairing in this app's prompt. Settings lists the \
                 paired browsers.",
            ),
            next_row(
                "Add your phones",
                "iPhone and Android: install the app, then enrol it with your master password \
                 and a key.",
            ),
        ],
        Some(color::surface()),
    ));
    error_into(s, v);
    v.push(v3::actions(
        vec![abort(s)],
        vec![primary(
            s.busy.then_some("Creating…"),
            "Open my vault",
            Some("Enter"),
            Some(Msg::Finish),
        )],
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::{UiError, ok};
    use crate::screens::parts::MpMsg;
    use crate::screens::test_support::status;
    use crate::strength;
    use pvault_native::ipc::{ErrorCode, SecretField, SessionState, SessionStatus, SignupProgress};

    fn ctx(st: &SessionStatus) -> Ctx<'_> {
        Ctx {
            status: st,
            server: "https://passwords.example.invalid",
            now_ms: 0,
            daemon_version: None,
            lock_reason: None,
        }
    }

    fn key(i: u8) -> SecurityKeyView {
        SecurityKeyView {
            id: format!("k{i}"),
            label: format!("YubiKey {i}"),
            fingerprint: "1a2b 3c4d 5e6f 7a8b".into(),
            created_ms: 0,
            model: Some("YubiKey 5 NFC".into()),
            last_used_ms: None,
            cert_level: None,
            mds_no: None,
            mds_flag: None,
        }
    }

    fn progress(step: SignupStep, keys: Vec<SecurityKeyView>) -> Outcome {
        ok(Reply::Signup(SignupProgress {
            step,
            keys,
            mp_strength: None,
        }))
    }

    #[test]
    fn full_wizard_happy_path() {
        let st = status(SessionState::NoAccount);
        let c = ctx(&st);
        let (mut s, _) = enter(&c);
        // Weak MP: can't begin.
        update(
            &mut s,
            Msg::Token(SecretInput::new("synthetic-token".into())),
            &c,
        );
        update(&mut s, Msg::Username("Owner".into()), &c);
        assert_eq!(s.username, "owner");
        let weak = SecretInput::new("password1".into());
        update(&mut s, Msg::Mp(MpMsg::Mp(weak.clone())), &c);
        update(
            &mut s,
            Msg::Mp(MpMsg::Strength(1, strength::estimate(&weak, &[]))),
            &c,
        );
        update(&mut s, Msg::Mp(MpMsg::Confirm(weak)), &c);
        assert!(
            update(&mut s, Msg::Begin, &c).requests().is_empty(),
            "weak MP refused"
        );
        // Strong MP.
        let mp = SecretInput::new("abacus zoom abdomen fiddle gravy nutmeg uptown".into());
        update(&mut s, Msg::Mp(MpMsg::Mp(mp.clone())), &c);
        update(
            &mut s,
            Msg::Mp(MpMsg::Strength(2, strength::estimate(&mp, &[]))),
            &c,
        );
        update(&mut s, Msg::Mp(MpMsg::Confirm(mp)), &c);
        let e = update(&mut s, Msg::Begin, &c);
        assert_eq!(e.requests(), ["signup_start"]);
        let m = e
            .answer(progress(SignupStep::AddSecurityKeys, vec![]))
            .unwrap();
        update(&mut s, m, &c);
        assert_eq!(s.step, Step::Keys);
        assert!(s.token.is_empty(), "token wiped after start");
        // Can't continue with one key.
        let e = update(&mut s, Msg::AddKey, &c);
        assert_eq!(e.requests(), ["signup_add_security_key"]);
        update(
            &mut s,
            e.answer(progress(SignupStep::AddSecurityKeys, vec![key(1)]))
                .unwrap(),
            &c,
        );
        assert!(update(&mut s, Msg::ToKit, &c).requests().is_empty());
        let e = update(&mut s, Msg::AddKey, &c);
        update(
            &mut s,
            e.answer(progress(SignupStep::RecoveryKit, vec![key(1), key(2)]))
                .unwrap(),
            &c,
        );
        assert_eq!(s.label, "YubiKey 3");
        let e = update(&mut s, Msg::ToKit, &c);
        assert_eq!(e.requests(), ["signup_recovery_kit"]);
        let kit = SecretField::from_str_copy("PV1-0000");
        update(
            &mut s,
            e.answer(ok(Reply::RecoveryKit {
                kit,
                recovery_gen: None,
                user_key_epoch: None,
            }))
            .unwrap(),
            &c,
        );
        assert_eq!(s.step, Step::Kit);
        let _ = view(&s, &c);
        update(&mut s, Msg::ToCheck, &c);
        assert_eq!(
            s.step,
            Step::Check,
            "\"I wrote it down\" acknowledges and moves on"
        );
        assert!(s.kit.as_ref().unwrap().acknowledged);
        assert!(
            !s.kit.as_ref().unwrap().has_kit(),
            "kit text dropped before the self-test"
        );
        // A malformed kit is refused locally (nothing sent).
        update(
            &mut s,
            Msg::Check(CheckMsg::Typed(SecretInput::new("PV1".into()))),
            &c,
        );
        assert!(update(&mut s, Msg::SubmitCheck, &c).requests().is_empty());
        // The daemon refusing a well-formed kit shows an error.
        s.step = Step::Check;
        let e = call(
            &mut s,
            Request::SignupConfirmRecoveryKit {
                check: SecretField::from_str_copy("x"),
            },
            Op::Check,
        );
        update(
            &mut s,
            e.answer(Err(UiError::with_code(ErrorCode::WrongCredentials, "x")))
                .unwrap(),
            &c,
        );
        assert!(s.error.is_some());
        let e = call(
            &mut s,
            Request::SignupConfirmRecoveryKit {
                check: SecretField::from_str_copy("x"),
            },
            Op::Check,
        );
        update(
            &mut s,
            e.answer(progress(SignupStep::ReadyToFinish, vec![key(1), key(2)]))
                .unwrap(),
            &c,
        );
        assert_eq!(s.step, Step::Finish);
        let e = update(&mut s, Msg::Finish, &c);
        assert_eq!(e.requests(), ["signup_finish"]);
        let done = update(
            &mut s,
            e.answer(ok(Reply::Status(status(SessionState::Unlocked))))
                .unwrap(),
            &c,
        );
        assert_eq!(done.navigation(), Some(Route::Items));
    }

    /// Token, username and a strong master password typed.
    fn account_typed(s: &mut State, c: &Ctx<'_>) {
        update(s, Msg::Token(SecretInput::new("synthetic-token".into())), c);
        update(s, Msg::Username("owner".into()), c);
        let mp = SecretInput::new("abacus zoom abdomen fiddle gravy nutmeg uptown".into());
        update(s, Msg::Mp(MpMsg::Mp(mp.clone())), c);
        update(
            s,
            Msg::Mp(MpMsg::Strength(1, strength::estimate(&mp, &[]))),
            c,
        );
        update(s, Msg::Mp(MpMsg::Confirm(mp)), c);
    }

    /// IP-4, the hard rule: in a build without keyless mode (the Strict build) nothing keyless is
    /// offered or reachable; as built, the switch follows `COMPILED.allow_keyless`.
    #[test]
    fn keyless_signup_is_absent_without_the_build_switch() {
        let st = status(SessionState::NoAccount);
        let c = ctx(&st);
        let (mut s, _) = enter(&c);
        assert_eq!(keyless_offered(&s), keyless::keyless_build());
        assert_eq!(
            keyless_offered(&s),
            pvault_core::policy::COMPILED.allow_keyless
        );
        s.allow_keyless = false;
        account_typed(&mut s, &c);
        update(&mut s, Msg::Keyless(true), &c);
        assert!(!s.keyless, "the switch does nothing");
        update(
            &mut s,
            Msg::ApprovalPin(SecretInput::new("246810".into())),
            &c,
        );
        update(
            &mut s,
            Msg::ApprovalPin2(SecretInput::new("246810".into())),
            &c,
        );
        // Even with the flag forced on, the keyed request goes out.
        s.keyless = true;
        let e = update(&mut s, Msg::Begin, &c);
        assert_eq!(e.requests(), ["signup_start"]);
        assert_eq!(step_pos(&s), (1, 5));
        let _ = view(&s, &c);
    }

    /// IP-4: with keyless mode allowed, "Sign up without security keys" with an approval PIN typed
    /// twice; the key step is skipped and the kit comes next.
    #[test]
    fn keyless_signup_skips_the_keys() {
        let st = status(SessionState::NoAccount);
        let c = ctx(&st);
        let (mut s, _) = enter(&c);
        s.allow_keyless = true;
        account_typed(&mut s, &c);
        let e = update(&mut s, Msg::Keyless(true), &c);
        assert!(matches!(e, Effect::Focus(PIN_INPUT)));
        assert_eq!(step_pos(&s), (1, 4));
        assert!(
            update(&mut s, Msg::Begin, &c).requests().is_empty(),
            "no PIN"
        );
        update(
            &mut s,
            Msg::ApprovalPin(SecretInput::new("246810".into())),
            &c,
        );
        update(
            &mut s,
            Msg::ApprovalPin2(SecretInput::new("246811".into())),
            &c,
        );
        assert!(
            update(&mut s, Msg::Begin, &c).requests().is_empty(),
            "mismatch"
        );
        update(
            &mut s,
            Msg::ApprovalPin2(SecretInput::new("246810".into())),
            &c,
        );
        for th in pvault_core::theme::Theme::ALL {
            pvault_ui::color::with_theme(th, || {
                let _ = view(&s, &c);
            });
        }
        let e = update(&mut s, Msg::Begin, &c);
        match e.request_list().as_slice() {
            [
                Request::SignupStartKeyless {
                    username,
                    approval_pin,
                    ..
                },
            ] => {
                assert_eq!(username, "owner");
                assert_eq!(approval_pin.expose(), b"246810");
            }
            other => panic!("{other:?}"),
        }
        let m = e.answer(progress(SignupStep::RecoveryKit, vec![])).unwrap();
        let e = update(&mut s, m, &c);
        assert_eq!(e.requests(), ["signup_recovery_kit"], "no key step");
        assert!(s.approval_pin.is_empty() && s.token.is_empty());
        let m = e
            .answer(ok(Reply::RecoveryKit {
                kit: SecretField::from_str_copy("PV1-SYNTHETIC-KIT"),
                recovery_gen: Some(1),
                user_key_epoch: Some(1),
            }))
            .unwrap();
        update(&mut s, m, &c);
        assert_eq!(s.step, Step::Kit);
        assert_eq!(step_pos(&s), (2, 4));
        let _ = view(&s, &c);
        // The keyless switch can't change after step 1.
        update(&mut s, Msg::Keyless(false), &c);
        assert!(s.keyless);
    }

    #[test]
    fn abort_goes_back_to_welcome_even_if_the_daemon_fails() {
        let st = status(SessionState::NoAccount);
        let c = ctx(&st);
        let (mut s, _) = enter(&c);
        s.step = Step::Keys;
        update(&mut s, Msg::AskAbort, &c);
        assert!(s.confirm_abort, "asks first");
        update(&mut s, Msg::KeepGoing, &c);
        assert!(!s.confirm_abort);
        update(&mut s, Msg::AskAbort, &c);
        let e = update(&mut s, Msg::Abort, &c);
        assert_eq!(e.requests(), ["signup_cancel"]);
        let m = e.answer(Err(UiError::not_connected())).unwrap();
        assert_eq!(update(&mut s, m, &c).navigation(), Some(Route::Welcome));
    }

    #[test]
    fn usernames() {
        assert!(username_ok("owner"));
        assert!(username_ok("a.b-c_d"));
        assert!(!username_ok("ab"));
        assert!(!username_ok("Owner"));
        assert!(!username_ok("own er"));
    }

    #[test]
    fn a_refused_token_is_shown_on_its_field() {
        let st = status(SessionState::NoAccount);
        let c = ctx(&st);
        let (mut s, _) = enter(&c);
        let mut err = UiError::with_code(ErrorCode::Server, "refused");
        err.server_code = Some("setup_token_invalid".into());
        s.busy = true;
        let e = update(&mut s, Msg::Reply(Op::Start, Err(err)), &c);
        assert!(matches!(e, Effect::Focus(TOKEN_INPUT)));
        assert!(s.token_error.is_some() && s.error.is_none());
        update(&mut s, Msg::Token(SecretInput::new("x".into())), &c);
        assert!(s.token_error.is_none(), "cleared when typing");
    }

    #[test]
    fn add_key_failures_set_the_card_state() {
        let st = status(SessionState::NoAccount);
        let c = ctx(&st);
        let (mut s, _) = enter(&c);
        s.step = Step::Keys;
        let e = update(&mut s, Msg::AddKey, &c);
        let m = e
            .answer(Err(UiError::with_code(ErrorCode::WrongCredentials, "pin")))
            .unwrap();
        update(&mut s, m, &c);
        assert_eq!(s.add_fail, Some(AddFail::WrongPin));
        assert!(s.error.is_none(), "shown on the PIN stage, not as a banner");
        let _ = view(&s, &c);
        let e = update(&mut s, Msg::AddKey, &c);
        assert!(s.add_fail.is_none(), "cleared by the next attempt");
        let m = e
            .answer(Err(UiError::with_code(ErrorCode::Cancelled, "no")))
            .unwrap();
        update(&mut s, m, &c);
        assert_eq!(s.add_fail, Some(AddFail::Cancelled));
        // Two keys: the card closes; "Add another key" opens it again.
        let e = update(&mut s, Msg::AddKey, &c);
        update(
            &mut s,
            e.answer(progress(SignupStep::RecoveryKit, vec![key(1), key(2)]))
                .unwrap(),
            &c,
        );
        assert!(!add_card_open(&s));
        update(&mut s, Msg::AddMore, &c);
        assert!(add_card_open(&s));
        let _ = view(&s, &c);
    }

    #[test]
    fn every_step_builds_at_both_sizes() {
        let st = status(SessionState::NoAccount);
        let c = ctx(&st);
        let (mut s, _) = enter(&c);
        s.kit = Some(KitPage::new(
            &pvault_native::ipc::SecretField::from_str_copy(
                "PV1-0000-1111-2222-3333-4444-5555-6666-7777-8888-9999-AAAA-BBBB-CCCC-DDDD",
            ),
            KitMeta::default(),
        ));
        for step in [
            Step::Account,
            Step::Keys,
            Step::Kit,
            Step::Check,
            Step::Finish,
        ] {
            s.step = step;
            for compact in [false, true] {
                assert!(blocks(&s, compact).len() >= 3, "head, content, actions");
            }
        }
    }
}
