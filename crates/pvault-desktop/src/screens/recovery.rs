//! Recovery with the kit (api.md §4.12, D18, D34, crypto §7.3–7.5, CR-3).
//!
//! On a device **without an account** (from the welcome screen): start with the kit → wait out the
//! 24 h cool-down (any enrolled device can cancel meanwhile) → claim with the kit typed again → check
//! the account head the server served → new master password (D56) → new kit, shown and self-tested
//! → finish. The account then has no security keys: the window goes to the keys screen.
//!
//! On an **enrolled, unlocked** device: shows an open recovery of the account and lets the owner
//! cancel it (step-up touch, through prompts), then advises regenerating the kit, since whoever
//! started the recovery holds it.
//!
//! Drawn as board 10 ("Recovery · start / cool-down / finish / banner on other devices"): the
//! setup page on a new device; on an enrolled one the pane with the 2 px danger warning
//! ([`alert`], which the window's shell also shows above every other screen).
//!
//! **Keyless** (IP-4, crypto §26.8): only in a build that allows keyless mode, the kit self-test step
//! offers "Keep the account without security keys" with an approval PIN typed twice: the finish is
//! then [`Request::RecoveryConfirmKitKeyless`] and the account stays active and keyless.

use iced::widget::{column, container, row};
use iced::{Element, Length};
use pvault_native::ipc::{
    Event, PendingRecoveryView, RecoveryHeadView, RecoveryView, Reply, Request, SessionState,
};
use pvault_ui::v3_setup::{self as v3, Stage};
use pvault_ui::widget::{self as ui, ButtonSize};
use pvault_ui::{ButtonKind, Icon, Tone, color, space};

use super::keyless::{self, MIN_APPROVAL_PIN};
use super::parts::{self, CheckMsg, Chord, KitCheck, KitMsg, KitPage, MpForm, MpMsg, button};
use super::{Ctx, Route};
use crate::ipc::{Effect, Outcome};
use crate::kit_print::KitMeta;
use crate::secret_input::SecretInput;
use crate::widgets::{Toast, fmt_duration, fmt_time};

/// Field ids.
pub const USER_INPUT: &str = "recovery-user";
/// Kit generation.
pub const GEN_INPUT: &str = "recovery-gen";
/// Device name.
pub const NAME_INPUT: &str = "recovery-name";
/// Approval PIN (keyless finish).
pub const PIN_INPUT: &str = "recovery-approval-pin";
/// Approval PIN again.
pub const PIN2_INPUT: &str = "recovery-approval-pin2";

/// Where the flow is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// Asking the daemon.
    Loading,
    /// Enrolled device: show the account's open recovery, if any.
    Enrolled,
    /// New device: the start form.
    Start,
    /// Started; cool-down or claim window.
    Waiting,
    /// Claimed; the user checks the head.
    ConfirmHead,
    /// New master password.
    NewPassword,
    /// The new kit.
    Kit,
    /// The new kit's self-test.
    Check,
}

/// Calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// `RecoveryStatus`.
    Status,
    /// `RecoveryBegin`.
    Begin,
    /// `RecoveryClaim`.
    Claim,
    /// `RecoverySetPassword`.
    SetPassword,
    /// `RecoveryConfirmKit`.
    ConfirmKit,
    /// `RecoveryAbandon`.
    Abandon,
    /// `CancelAccountRecovery` (enrolled device).
    CancelPending,
}

/// State.
pub struct State {
    /// Phase.
    pub phase: Phase,
    /// What the daemon said last.
    pub view: RecoveryView,
    username: String,
    kit: KitCheck,
    recovery_gen: String,
    device_name: String,
    /// The served head after a claim.
    pub head: Option<RecoveryHeadView>,
    mp: MpForm,
    new_kit: Option<KitPage>,
    check: KitCheck,
    /// The running call.
    pub busy: Option<Op>,
    /// Last error.
    pub error: Option<String>,
    /// Waiting for "cancel the recovery?" confirmation.
    pub confirm_cancel: bool,
    /// Cancelled from this device: advise a kit regeneration.
    pub cancelled: bool,
    /// IP-4: keyless mode is allowed by this build ([`keyless::keyless_build`]; a field so tests
    /// can run the keyless path in the Strict build).
    allow_keyless: bool,
    /// IP-4: "Keep the account without security keys" chosen.
    pub keyless: bool,
    approval_pin: SecretInput,
    approval_pin2: SecretInput,
}

/// Messages.
#[derive(Debug, Clone)]
pub enum Msg {
    /// Username typed.
    Username(String),
    /// Kit typed (start or claim).
    Kit(CheckMsg),
    /// Kit generation typed.
    Gen(String),
    /// Device name typed.
    Name(String),
    /// Start the recovery.
    Begin,
    /// Claim after the cool-down.
    Claim,
    /// The head looks right.
    ConfirmHead,
    /// MP form.
    Mp(MpMsg),
    /// Set the new MP.
    SetPassword,
    /// New-kit page.
    NewKit(KitMsg),
    /// On to the self-test.
    ToCheck,
    /// Self-test typing.
    Check(CheckMsg),
    /// Send the self-test (finishes).
    SubmitCheck,
    /// Forget this device's recovery.
    Abandon,
    /// Ask before cancelling the account's recovery.
    AskCancel,
    /// Cancel it (confirmed).
    CancelPending,
    /// Close the question.
    Escape,
    /// Reload the status.
    Reload,
    /// Back to the welcome screen (new device, nothing started).
    Back,
    /// IP-4: "Keep the account without security keys" on or off.
    Keyless(bool),
    /// IP-4: the approval PIN typed.
    ApprovalPin(SecretInput),
    /// IP-4: the approval PIN again.
    ApprovalPin2(SecretInput),
    /// A daemon answer.
    Reply(Op, Outcome),
}

/// Enter: asks the daemon.
pub fn enter(_: &Ctx<'_>) -> (State, Effect<Msg>) {
    let mut s = State {
        phase: Phase::Loading,
        view: RecoveryView::default(),
        username: String::new(),
        kit: KitCheck::default(),
        recovery_gen: "1".into(),
        device_name: super::enrol::default_device_name(),
        head: None,
        mp: MpForm::default(),
        new_kit: None,
        check: KitCheck::default(),
        busy: None,
        error: None,
        confirm_cancel: false,
        cancelled: false,
        allow_keyless: keyless::keyless_build(),
        keyless: false,
        approval_pin: SecretInput::default(),
        approval_pin2: SecretInput::default(),
    };
    let e = status(&mut s);
    (s, e)
}

/// Whether the keyless finish is offered (this build allows keyless mode).
pub fn keyless_offered(s: &State) -> bool {
    s.allow_keyless
}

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

fn status(s: &mut State) -> Effect<Msg> {
    s.busy = Some(Op::Status);
    Effect::call(Request::RecoveryStatus, |o| Msg::Reply(Op::Status, o))
}

fn call(s: &mut State, request: Request, op: Op) -> Effect<Msg> {
    s.busy = Some(op);
    s.error = None;
    Effect::call(request, move |o| Msg::Reply(op, o))
}

/// A daemon event: a recovery changed somewhere.
pub fn on_event(s: &mut State, ev: &Event, _: &Ctx<'_>) -> Effect<Msg> {
    match ev {
        Event::RecoveryChanged
            if s.busy.is_none() && matches!(s.phase, Phase::Enrolled | Phase::Waiting) =>
        {
            status(s)
        }
        _ => Effect::None,
    }
}

/// Whether the claim window is open now.
pub fn claimable(p: &PendingRecoveryView, now_ms: i64) -> bool {
    p.not_before_ms <= now_ms && now_ms <= p.claim_until_ms
}

/// Update.
pub fn update(s: &mut State, msg: Msg, ctx: &Ctx<'_>) -> Effect<Msg> {
    if s.busy.is_some()
        && !matches!(
            msg,
            Msg::Reply(..)
                | Msg::Mp(MpMsg::Strength(..))
                | Msg::NewKit(KitMsg::Written(_) | KitMsg::Deleted(_))
        )
    {
        return Effect::None;
    }
    match msg {
        Msg::Username(v) => s.username = v.to_lowercase(),
        Msg::Kit(CheckMsg::Submit) => {
            return match s.phase {
                Phase::Start => update(s, Msg::Begin, ctx),
                Phase::Waiting => update(s, Msg::Claim, ctx),
                _ => Effect::None,
            };
        }
        Msg::Kit(m) => s.kit.update(m),
        Msg::Gen(v) => s.recovery_gen = v.chars().filter(char::is_ascii_digit).take(6).collect(),
        Msg::Name(v) => s.device_name = v,
        Msg::Reload => return status(s),
        Msg::Back => {
            if s.phase == Phase::Start {
                return Effect::Navigate(Route::Welcome);
            }
        }
        Msg::Begin => {
            if s.phase != Phase::Start || !super::signup::username_ok(&s.username) {
                return Effect::None;
            }
            let Ok(recovery_gen) = s.recovery_gen.parse::<u32>() else {
                s.error =
                    Some("Type the kit generation printed on the kit (1 for a first kit).".into());
                return Effect::None;
            };
            let name = s.device_name.trim().to_owned();
            if name.is_empty() || name.chars().count() > 64 {
                return Effect::None;
            }
            let Some(kit) = s.kit.take_if_valid() else {
                return Effect::None;
            };
            s.kit.clear();
            return call(
                s,
                Request::RecoveryBegin {
                    software_key: false,
                    username: s.username.trim().to_owned(),
                    kit,
                    recovery_gen,
                    device_name: name,
                },
                Op::Begin,
            );
        }
        Msg::Claim => {
            let open = s
                .view
                .own
                .as_ref()
                .is_some_and(|p| claimable(p, ctx.now_ms));
            if s.phase != Phase::Waiting || !open {
                return Effect::None;
            }
            let Some(kit) = s.kit.take_if_valid() else {
                return Effect::None;
            };
            s.kit.clear();
            return call(s, Request::RecoveryClaim { kit }, Op::Claim);
        }
        Msg::ConfirmHead => {
            if s.phase == Phase::ConfirmHead {
                s.phase = Phase::NewPassword;
                return Effect::Focus(super::parts::NEW_MP_INPUT);
            }
        }
        Msg::Mp(m) => {
            let user = s.username.clone();
            return s.mp.update(m, &user).map(Msg::Mp);
        }
        Msg::SetPassword => {
            if s.phase == Phase::NewPassword && s.mp.ready() {
                let req = Request::RecoverySetPassword {
                    new_master_password: s.mp.field(),
                };
                return call(s, req, Op::SetPassword);
            }
        }
        Msg::NewKit(m) => {
            if let Some(k) = s.new_kit.as_mut() {
                return k.update(m).map(Msg::NewKit);
            }
        }
        Msg::ToCheck => {
            if s.phase != Phase::Kit {
                return Effect::None;
            }
            if let Some(k) = s.new_kit.as_mut()
                && k.has_kit()
            {
                k.acknowledged = true;
                k.forget_kit();
                s.phase = Phase::Check;
                return Effect::Focus(super::parts::CHECK_INPUT);
            }
        }
        Msg::Check(CheckMsg::Submit) | Msg::SubmitCheck => {
            if s.phase == Phase::Check && keyless_chosen(s) {
                if let Some(p) = pin_problem(s) {
                    s.error = Some(p);
                    return Effect::None;
                }
                if let Some(check) = s.check.take_if_valid() {
                    let approval_pin = s.approval_pin.to_field();
                    return call(
                        s,
                        Request::RecoveryConfirmKitKeyless {
                            check,
                            approval_pin,
                        },
                        Op::ConfirmKit,
                    );
                }
            } else if s.phase == Phase::Check
                && let Some(check) = s.check.take_if_valid()
            {
                return call(s, Request::RecoveryConfirmKit { check }, Op::ConfirmKit);
            }
        }
        Msg::Keyless(on) => {
            if s.allow_keyless && s.phase == Phase::Check && s.busy.is_none() {
                s.keyless = on;
                s.approval_pin = SecretInput::default();
                s.approval_pin2 = SecretInput::default();
                s.error = None;
            }
        }
        Msg::ApprovalPin(v) => s.approval_pin = v,
        Msg::ApprovalPin2(v) => s.approval_pin2 = v,
        Msg::Check(m) => s.check.update(m),
        Msg::Abandon => {
            if matches!(s.phase, Phase::Waiting | Phase::ConfirmHead) {
                return call(s, Request::RecoveryAbandon, Op::Abandon);
            }
        }
        Msg::AskCancel => {
            if s.view.account_pending.is_some() {
                s.confirm_cancel = true;
            }
        }
        Msg::CancelPending => {
            if s.confirm_cancel {
                return call(s, Request::CancelAccountRecovery, Op::CancelPending);
            }
        }
        Msg::Escape => s.confirm_cancel = false,
        Msg::Reply(op, o) => {
            s.busy = None;
            return on_reply(s, op, o, ctx);
        }
    }
    Effect::None
}

fn on_reply(s: &mut State, op: Op, o: Outcome, ctx: &Ctx<'_>) -> Effect<Msg> {
    let r = match o {
        Ok(r) => r,
        Err(e) => {
            if op == Op::Status {
                // Without a status we can still offer the start form on a fresh device.
                s.phase = if ctx.status.state == SessionState::Unlocked {
                    Phase::Enrolled
                } else {
                    Phase::Start
                };
            }
            if !e.is_cancel() {
                s.error = Some(e.text());
            }
            return Effect::None;
        }
    };
    match (op, &*r) {
        (Op::Status | Op::Begin, Reply::Recovery(v)) => {
            s.view = v.clone();
            if op == Op::Begin
                || matches!(
                    s.phase,
                    Phase::Loading | Phase::Enrolled | Phase::Waiting | Phase::Start
                )
            {
                s.phase = if ctx.status.state == SessionState::Unlocked {
                    Phase::Enrolled
                } else if v.own.is_some() {
                    Phase::Waiting
                } else {
                    Phase::Start
                };
            }
            if op == Op::Begin {
                return Effect::Notify(Toast {
                    tone: Tone::Attention,
                    text: "Recovery started. Your devices and phone were alerted.".into(),
                });
            }
            Effect::None
        }
        (Op::Claim, Reply::RecoveryClaimed(head)) => {
            s.head = Some(head.clone());
            s.phase = Phase::ConfirmHead;
            Effect::None
        }
        (
            Op::SetPassword,
            Reply::RecoveryKit {
                kit,
                recovery_gen,
                user_key_epoch,
            },
        ) => {
            s.mp.clear();
            s.new_kit = Some(KitPage::new(
                kit,
                KitMeta {
                    account: Some(s.username.clone()).filter(|u| !u.is_empty()),
                    server: ctx.server.to_owned(),
                    created_ms: ctx.now_ms,
                    recovery_gen: *recovery_gen,
                    user_key_epoch: user_key_epoch.or(s.head.as_ref().map(|h| h.user_key_epoch)),
                    device: Some(s.device_name.trim().to_owned()).filter(|d| !d.is_empty()),
                },
            ));
            s.phase = Phase::Kit;
            Effect::None
        }
        (Op::ConfirmKit, _) => {
            let keyless = keyless_chosen(s);
            s.approval_pin = SecretInput::default();
            s.approval_pin2 = SecretInput::default();
            let mut e = if keyless {
                Effect::Notify(Toast::safe(
                    "Recovery complete. The account stays without security keys.",
                ))
                .and(Effect::RefreshStatus)
                .and(Effect::Navigate(Route::Items))
            } else {
                Effect::Notify(Toast::safe(
                    "Recovery complete. Register two security keys now.",
                ))
                .and(Effect::RefreshStatus)
                .and(Effect::Navigate(Route::SecurityKeys))
            };
            if s.new_kit.as_ref().is_some_and(KitPage::needs_manual_delete) {
                e = e.and(Effect::Notify(Toast {
                    tone: Tone::Attention,
                    text: "The printable kit file is still on disk: delete it.".into(),
                }));
            }
            e
        }
        (Op::Abandon, _) => {
            s.view.own = None;
            s.head = None;
            s.phase = Phase::Start;
            Effect::None
        }
        (Op::CancelPending, _) => {
            s.confirm_cancel = false;
            s.cancelled = true;
            Effect::Notify(Toast::safe("Recovery cancelled.")).and(status(s))
        }
        _ => {
            s.error = Some("Something went wrong: an unexpected answer. Try again.".into());
            Effect::None
        }
    }
}

/// The warning about an open recovery of the account (board 10, "Recovery · banner on other
/// devices"): a 2 px danger frame, "Recovery in progress — cancel?", who started it and how long
/// until it can finish, and the cancel button (`on_cancel`; cancelling asks for a key touch).
/// The window's shell shows it above every screen; the recovery screen shows it in its pane.
pub fn alert<'a, M: Clone + 'a>(
    p: &'a PendingRecoveryView,
    now_ms: i64,
    on_cancel: Option<M>,
) -> Element<'a, M> {
    let from = match (&p.device_name, &p.node) {
        (Some(d), Some(n)) => format!("{d} on {n}"),
        (Some(d), None) => d.clone(),
        (None, Some(n)) => n.clone(),
        (None, None) => "an unknown device".into(),
    };
    let left = (p.not_before_ms - now_ms).max(0) as u64 / 1000;
    let mut body = vec![
        parts::plain("Someone started resetting your account from "),
        parts::bold(from),
        parts::plain(". "),
    ];
    if p.state == "claimed" {
        body.push(parts::plain(
            "They have claimed it and can set a new master password and keys now; this device \
             will be signed out when they finish. It can still be cancelled until then.",
        ));
    } else if left > 0 {
        body.push(parts::plain("In "));
        body.push(parts::mono_span(v3::fmt_hm(left)));
        body.push(parts::plain(format!(
            " (at {}) they'll be able to set a new master password and keys, and this device \
             will be signed out.",
            fmt_time(p.not_before_ms)
        )));
    } else {
        body.push(parts::plain(
            "The wait is over: they can set a new master password and keys now, and this device \
             will be signed out.",
        ));
    }
    v3::recovery_alert(
        "Recovery in progress — cancel?",
        container(parts::spans(body)).width(Length::Fill).into(),
        vec![
            ui::button(
                "Cancel recovery…",
                ButtonKind::Danger,
                ButtonSize::Dialog,
                None,
                on_cancel,
            )
            .into(),
        ],
    )
}

/// View.
pub fn view<'a>(s: &'a State, ctx: &Ctx<'a>) -> Element<'a, Msg> {
    if s.phase == Phase::Enrolled
        || (s.phase == Phase::Loading && ctx.status.state == SessionState::Unlocked)
    {
        return enrolled_view(s, ctx);
    }
    let ctx = *ctx;
    let wide = s.phase == Phase::Kit;
    let page = v3::page(
        Some((None, parts::host(ctx.server))),
        wide,
        move |compact| blocks(s, &ctx, compact),
    );
    let idle = s.busy.is_none();
    let mut keys = Vec::new();
    if idle {
        match s.phase {
            Phase::Start => keys.push((Chord::Escape, Msg::Back)),
            Phase::Kit if s.new_kit.as_ref().is_some_and(KitPage::can_print) => {
                keys.push((Chord::Ctrl('p'), Msg::NewKit(KitMsg::Write)));
            }
            _ => {}
        }
    }
    parts::with_keys(page, keys)
}

/// Where a finishing recovery stands: the numbered steps after the claim (board 10, "Recovery ·
/// finish"), in the daemon's order: the keys come last, on the security-keys screen.
fn finish_steps<'a>(s: &State) -> Element<'a, Msg> {
    let at = match s.phase {
        Phase::ConfirmHead => 0,
        Phase::NewPassword => 1,
        Phase::Kit | Phase::Check => 2,
        _ => 0,
    };
    let st = |i: usize| match i.cmp(&at) {
        std::cmp::Ordering::Less => Stage::Done,
        std::cmp::Ordering::Equal => Stage::Now,
        std::cmp::Ordering::Greater => Stage::Todo,
    };
    v3::numbered(vec![
        ("Check the account the server sent".into(), st(0)),
        ("New master password".into(), st(1)),
        ("New recovery kit, then self-test".into(), st(2)),
        ("Register 2 security keys".into(), st(3)),
    ])
}

fn error_into<'a>(s: &'a State, v: &mut Vec<Element<'a, Msg>>) {
    if let Some(e) = &s.error {
        v.push(parts::error_banner(e));
    }
}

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

fn blocks<'a>(s: &'a State, ctx: &Ctx<'a>, compact: bool) -> Vec<Element<'a, Msg>> {
    let idle = s.busy.is_none();
    let head = |eyebrow: &'static str, title: String, lead: &str| {
        v3::head(eyebrow, title, Some(lead.to_owned()), false, compact)
    };
    let mut v: Vec<Element<'a, Msg>> = Vec::new();
    match s.phase {
        Phase::Loading | Phase::Enrolled => {
            v.push(head(
                "recover the account",
                "Recover the account".into(),
                "",
            ));
            v.push(parts::skeleton_bar(480.0, 64.0, color::raised()));
            v.push(ui::hint("Checking…").into());
        }
        Phase::Start => {
            v.push(head(
                "recover the account",
                "Start recovery".into(),
                "For when you've lost the master password or both keys. Your items survive; every \
                 other device and every security key is removed.",
            ));
            start_view(s, &mut v);
        }
        Phase::Waiting => waiting_view(s, ctx, compact, &mut v),
        Phase::ConfirmHead => {
            v.push(head(
                "recover the account",
                "Finish recovery".into(),
                "First check the account the server sent, then set a new master password and \
                 make a new kit.",
            ));
            v.push(finish_steps(s));
            head_view(s, &mut v);
        }
        Phase::NewPassword => {
            v.push(head(
                "recover the account",
                "Finish recovery".into(),
                "Set a new master password. The old one stops working.",
            ));
            v.push(finish_steps(s));
            v.push(s.mp.view(idle).map(Msg::Mp));
            v.push(
                ui::muted("All other devices are signed out when this finishes. Your items stay.")
                    .into(),
            );
            error_into(s, &mut v);
            v.push(v3::actions(
                Vec::new(),
                vec![
                    ui::hint(s.mp.problem().unwrap_or("")).into(),
                    primary(
                        (s.busy == Some(Op::SetPassword)).then_some("Setting…"),
                        "Set master password",
                        None,
                        (idle && s.mp.ready()).then_some(Msg::SetPassword),
                    ),
                ],
            ));
        }
        Phase::Kit => {
            v.push(head(
                "recover the account",
                "Your new recovery kit".into(),
                "The old kit stops working when the recovery finishes. This one alone can reset \
                 the account.",
            ));
            match &s.new_kit {
                Some(k) => {
                    v.push(k.view(compact).map(Msg::NewKit));
                    error_into(s, &mut v);
                    v.push(v3::actions(
                        Vec::new(),
                        vec![primary(
                            None,
                            "I wrote it down",
                            None,
                            (idle && k.has_kit()).then_some(Msg::ToCheck),
                        )],
                    ));
                }
                None => v.push(parts::skeleton_bar(480.0, 120.0, color::raised())),
            }
        }
        Phase::Check => {
            v.push(head(
                "recover the account",
                "Type the new recovery key back".into(),
                "Proves what you wrote down is readable. Type it from the paper, not from memory.",
            ));
            v.push(
                s.check
                    .view(idle, "Recovery key, typed from what you wrote")
                    .map(Msg::Check),
            );
            if keyless_offered(s) {
                keyless_choice(s, idle, &mut v);
            }
            error_into(s, &mut v);
            v.push(v3::actions(
                Vec::new(),
                vec![primary(
                    s.busy.is_some().then_some("Finishing…"),
                    "Check and finish",
                    Some("Enter"),
                    (!s.check.is_empty()).then_some(Msg::SubmitCheck),
                )],
            ));
        }
    }
    v
}

/// IP-4: "Keep the account without security keys" and the approval PIN (crypto §26.8).
fn keyless_choice<'a>(s: &'a State, idle: bool, v: &mut Vec<Element<'a, Msg>>) {
    v.push(pvault_ui::blocks::check(
        "Keep the account without security keys",
        s.keyless,
        idle.then_some(Msg::Keyless as fn(bool) -> Msg),
    ));
    if !s.keyless {
        return;
    }
    v.push(v3::callout(
        Tone::Attention,
        "Without security keys,",
        "your master password and this computer are the whole credential: account changes wait \
         a delay and alert your devices, and new devices are approved with a typed code. The \
         server must allow it, and this computer needs a TPM.",
    ));
    v.push(
        row![
            container(parts::secret_field(
                PIN_INPUT,
                "PIN",
                &s.approval_pin,
                idle.then_some(Msg::ApprovalPin as fn(SecretInput) -> Msg),
                None,
                None,
            ))
            .width(Length::FillPortion(1)),
            container(parts::secret_field(
                PIN2_INPUT,
                "PIN again",
                &s.approval_pin2,
                idle.then_some(Msg::ApprovalPin2 as fn(SecretInput) -> Msg),
                None,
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

fn start_view<'a>(s: &'a State, v: &mut Vec<Element<'a, Msg>>) {
    let idle = s.busy.is_none();
    let user_err = (!s.username.is_empty() && !super::signup::username_ok(&s.username))
        .then_some("3–64 characters: a–z, 0–9, dot, dash, underscore.");
    v.push(parts::text_field(
        USER_INPUT,
        "Username",
        &s.username,
        idle.then_some(Msg::Username as fn(String) -> Msg),
        None,
        user_err,
    ));
    v.push(s.kit.view(idle, "Recovery key").map(Msg::Kit));
    v.push(
        row![
            container(ui::field(
                "Kit generation",
                ui::mono_input("1", &s.recovery_gen, pvault_ui::Field::Normal)
                    .id(GEN_INPUT)
                    .on_input_maybe(idle.then_some(Msg::Gen as fn(String) -> Msg)),
                None
            ))
            .width(140),
            container(parts::text_field(
                NAME_INPUT,
                "Name for this device",
                &s.device_name,
                idle.then_some(Msg::Name as fn(String) -> Msg),
                None,
                None,
            ))
            .width(Length::Fill),
        ]
        .spacing(space::M)
        .into(),
    );
    v.push(v3::callout(
        Tone::Attention,
        "",
        "Starting tells every enrolled device and your phone at once. If you still have one of \
         them, cancelling there stops this. It completes 24 hours after the start unless one of \
         them cancels it.",
    ));
    error_into(s, v);
    v.push(v3::actions(
        vec![v3::action(
            "Back",
            ButtonKind::Ghost,
            Some("Esc"),
            idle.then_some(Msg::Back),
        )],
        vec![primary(
            (s.busy == Some(Op::Begin)).then_some("Starting…"),
            "Start the 24 h wait",
            Some("Enter"),
            (idle && !s.kit.is_empty() && super::signup::username_ok(&s.username))
                .then_some(Msg::Begin),
        )],
    ));
}

fn enrolled_view<'a>(s: &'a State, ctx: &Ctx<'a>) -> Element<'a, Msg> {
    let idle = s.busy.is_none();
    let mut c = column![].spacing(space::L);
    let mut meta = "No recovery in progress".to_string();
    match &s.view.account_pending {
        _ if s.phase == Phase::Loading => {
            meta = "Loading…".into();
            c = c.push(parts::skeleton_bar(560.0, 44.0, color::raised()));
        }
        Some(p) => {
            let left = (p.not_before_ms - ctx.now_ms).max(0) as u64 / 1000;
            meta = if p.state == "claimed" {
                "Claimed · can still be cancelled".into()
            } else {
                format!("Can be claimed in {}", fmt_duration(left))
            };
            c = c.push(alert(p, ctx.now_ms, idle.then_some(Msg::AskCancel)));
            c = c.push(ui::muted(
                "Every enrolled device shows this warning above everything, and your phone gets \
                 an alert. If you didn't start it, cancel it now and then regenerate the recovery \
                 kit: whoever started it has your kit.",
            ));
        }
        None => {
            c = c.push(ui::banner(
                Tone::Safe,
                "No recovery of this account is in progress.",
                "",
                None,
            ));
            c = c.push(ui::muted(
                "A recovery is started with the recovery kit on a new device. Every device then \
                 shows it here, and your phone gets an alert; any device can cancel it within 24 \
                 hours.",
            ));
        }
    }
    if s.cancelled {
        c = c.push(ui::banner(
            Tone::Attention,
            "Regenerate the recovery kit soon.",
            "Whoever started the recovery holds the current one.",
            None,
        ));
    }
    if let Some(e) = &s.error {
        c = c.push(parts::error_banner(e));
    }
    let page = parts::pane(
        parts::pane_header(
            parts::icon_tile(Icon::Recovery, None, 40.0),
            "Recovery",
            meta,
            vec![button(
                "Reload",
                ButtonKind::Ghost,
                None,
                idle.then_some(Msg::Reload),
            )],
        ),
        vec![c.into()],
    );
    if s.confirm_cancel {
        parts::confirm(
            page,
            "recovery",
            "Cancel this recovery?",
            vec![
                parts::note(
                    "It stops at once. You'll touch one of your security keys to confirm \
                     (step-up); a click alone can't cancel it.",
                )
                .into(),
            ],
            ("Back", Msg::Escape),
            (
                "Cancel recovery",
                ButtonKind::Danger,
                idle.then_some(Msg::CancelPending),
            ),
        )
    } else {
        page
    }
}

fn waiting_view<'a>(s: &'a State, ctx: &Ctx<'a>, compact: bool, v: &mut Vec<Element<'a, Msg>>) {
    let idle = s.busy.is_none();
    let Some(p) = &s.view.own else {
        v.push(v3::head(
            "recover the account",
            "Recover the account",
            None,
            false,
            compact,
        ));
        v.push(ui::muted("No recovery on this device.").into());
        return;
    };
    let now = ctx.now_ms;
    let abandon = v3::action(
        "Abandon this recovery",
        ButtonKind::DangerOutline,
        None,
        idle.then_some(Msg::Abandon),
    );
    let mut right: Vec<Element<'a, Msg>> = Vec::new();
    if now < p.not_before_ms {
        v.push(v3::head(
            "recover the account · waiting",
            "Recovery is in its 24-hour wait",
            Some("Every enrolled device has been warned and can cancel with a key touch.".into()),
            false,
            compact,
        ));
        v.push(v3::countdown(
            "Recovery can finish in",
            v3::fmt_hms(((p.not_before_ms - now) / 1000) as u64),
            format!(
                "Can finish at {} · claim before {}",
                fmt_time(p.not_before_ms),
                fmt_time(p.claim_until_ms)
            ),
        ));
        v.push(
            ui::muted(
                "You can close this. Come back after the countdown on this computer: the recovery \
                 is bound to it. You'll type the recovery key again to claim.",
            )
            .into(),
        );
        right.push(v3::action(
            "Finish recovery",
            ButtonKind::Primary,
            None,
            None::<Msg>,
        ));
    } else if now <= p.claim_until_ms {
        v.push(v3::head(
            "recover the account",
            "Finish recovery",
            Some(format!(
                "The wait is over. Type the recovery key again to claim the account before {}.",
                fmt_time(p.claim_until_ms)
            )),
            false,
            compact,
        ));
        v.push(s.kit.view(idle, "Recovery key").map(Msg::Kit));
        right.push(primary(
            (s.busy == Some(Op::Claim)).then_some("Claiming…"),
            "Claim",
            Some("Enter"),
            (idle && !s.kit.is_empty()).then_some(Msg::Claim),
        ));
    } else {
        v.push(v3::head(
            "recover the account",
            "The claim window has passed",
            Some("Abandon this recovery and start again.".into()),
            false,
            compact,
        ));
    }
    v.push(
        ui::mono_caption(format!("Recovery id {}", p.recovery_id))
            .wrapping(iced::widget::text::Wrapping::None)
            .into(),
    );
    error_into(s, v);
    v.push(v3::actions(vec![abandon], right));
}

fn head_view<'a>(s: &'a State, v: &mut Vec<Element<'a, Msg>>) {
    let idle = s.busy.is_none();
    let Some(h) = &s.head else {
        v.push(parts::skeleton_bar(480.0, 120.0, color::raised()));
        return;
    };
    v.push(
        ui::muted(
            "The server sent the account's latest signed state. Check it matches what you expect \
             (the last change you remember making). If it looks older, stop: the server may be \
             serving an old copy.",
        )
        .into(),
    );
    v.push(v3::facts(vec![
        ("Change", ui::mono(v3::fmt_rev(h.seq)).into()),
        ("Made at", ui::mono(fmt_time(h.created_at_ms as i64)).into()),
        ("By device", ui::mono(h.writer_device.as_str()).into()),
        ("Key epoch", ui::mono(h.user_key_epoch.to_string()).into()),
    ]));
    error_into(s, v);
    v.push(v3::actions(
        vec![v3::action(
            "Stop",
            ButtonKind::Ghost,
            None,
            idle.then_some(Msg::Abandon),
        )],
        vec![v3::action(
            "It looks right",
            ButtonKind::Primary,
            None,
            idle.then_some(Msg::ConfirmHead),
        )],
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::ok;
    use crate::screens::test_support::status;
    use pvault_native::ipc::{SecretField, SessionStatus};

    fn ctx(st: &SessionStatus, now_ms: i64) -> Ctx<'_> {
        Ctx {
            status: st,
            server: "https://x.invalid",
            now_ms,
            daemon_version: None,
            lock_reason: None,
        }
    }

    fn pending() -> PendingRecoveryView {
        PendingRecoveryView {
            recovery_id: "r1".into(),
            state: "pending".into(),
            node: Some("the desktop".into()),
            device_name: Some("new".into()),
            not_before_ms: 1_000,
            claim_until_ms: 5_000,
        }
    }

    #[test]
    fn new_device_waits_then_claims_and_finishes() {
        let st = status(SessionState::NoAccount);
        let (mut s, e) = enter(&ctx(&st, 0));
        let m = e
            .answer(ok(Reply::Recovery(RecoveryView::default())))
            .unwrap();
        update(&mut s, m, &ctx(&st, 0));
        assert_eq!(s.phase, Phase::Start);
        let m = Msg::Reply(
            Op::Begin,
            ok(Reply::Recovery(RecoveryView {
                account_pending: None,
                own: Some(pending()),
            })),
        );
        update(&mut s, m, &ctx(&st, 0));
        assert_eq!(s.phase, Phase::Waiting);
        let _ = view(&s, &ctx(&st, 0));
        let _ = view(&s, &ctx(&st, 2_000));
        let _ = view(&s, &ctx(&st, 9_000));
        // Before not_before: claim refused locally.
        assert!(
            update(&mut s, Msg::Claim, &ctx(&st, 500))
                .requests()
                .is_empty()
        );
        let head = RecoveryHeadView {
            seq: 9,
            created_at_ms: 0,
            writer_device: "the desktop".into(),
            user_key_epoch: 1,
            claim_until_ms: Some(5_000),
        };
        update(
            &mut s,
            Msg::Reply(Op::Claim, ok(Reply::RecoveryClaimed(head))),
            &ctx(&st, 2_000),
        );
        assert_eq!(s.phase, Phase::ConfirmHead);
        update(&mut s, Msg::ConfirmHead, &ctx(&st, 2_000));
        assert_eq!(s.phase, Phase::NewPassword);
        assert!(
            update(&mut s, Msg::SetPassword, &ctx(&st, 2_000))
                .requests()
                .is_empty(),
            "no MP yet"
        );
        let kit = SecretField::from_str_copy("PV1-AAAA");
        update(
            &mut s,
            Msg::Reply(
                Op::SetPassword,
                ok(Reply::RecoveryKit {
                    kit,
                    recovery_gen: Some(2),
                    user_key_epoch: Some(1),
                }),
            ),
            &ctx(&st, 2_000),
        );
        assert_eq!(s.phase, Phase::Kit);
        let _ = view(&s, &ctx(&st, 2_000));
        update(&mut s, Msg::ToCheck, &ctx(&st, 2_000));
        assert_eq!(s.phase, Phase::Check);
        let done = update(
            &mut s,
            Msg::Reply(
                Op::ConfirmKit,
                ok(Reply::Status(status(SessionState::Unlocked))),
            ),
            &ctx(&st, 2_000),
        );
        assert_eq!(done.navigation(), Some(Route::SecurityKeys));
    }

    #[test]
    fn enrolled_device_cancels_with_confirmation() {
        let st = status(SessionState::Unlocked);
        let c = ctx(&st, 0);
        let (mut s, e) = enter(&c);
        let m = e
            .answer(ok(Reply::Recovery(RecoveryView {
                account_pending: Some(pending()),
                own: None,
            })))
            .unwrap();
        update(&mut s, m, &c);
        assert_eq!(s.phase, Phase::Enrolled);
        let _ = view(&s, &c);
        assert!(
            update(&mut s, Msg::CancelPending, &c).requests().is_empty(),
            "needs confirmation"
        );
        update(&mut s, Msg::AskCancel, &c);
        let e = update(&mut s, Msg::CancelPending, &c);
        assert_eq!(e.requests(), ["cancel_account_recovery"]);
        let after = update(&mut s, e.answer(ok(Reply::Ok)).unwrap(), &c);
        assert_eq!(after.requests(), ["recovery_status"]);
        assert!(s.cancelled);
        assert!(claimable(&pending(), 1_000) && claimable(&pending(), 5_000));
        assert!(!claimable(&pending(), 999) && !claimable(&pending(), 5_001));
    }

    #[test]
    fn every_phase_builds() {
        let st = status(SessionState::NoAccount);
        let (mut s, _) = enter(&ctx(&st, 0));
        s.view.own = Some(pending());
        s.head = Some(RecoveryHeadView {
            seq: 2058,
            created_at_ms: 0,
            writer_device: "d".into(),
            user_key_epoch: 1,
            claim_until_ms: None,
        });
        s.new_kit = Some(KitPage::new(
            &SecretField::from_str_copy("PV1-AAAA-0000"),
            KitMeta::default(),
        ));
        for phase in [
            Phase::Loading,
            Phase::Start,
            Phase::Waiting,
            Phase::ConfirmHead,
            Phase::NewPassword,
            Phase::Kit,
            Phase::Check,
        ] {
            s.phase = phase;
            for now in [0, 2_000, 9_000] {
                assert!(!blocks(&s, &ctx(&st, now), true).is_empty());
            }
        }
        let _ = alert::<()>(&pending(), 0, None);
        let mut claimed = pending();
        claimed.state = "claimed".into();
        let _ = alert::<()>(&claimed, 0, Some(()));
    }
}

#[cfg(test)]
mod keyless_tests {
    use super::*;
    use crate::ipc::ok;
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

    /// A state at the kit self-test with a well-formed (synthetic) kit typed back.
    fn at_check(c: &Ctx<'_>, allow: bool) -> State {
        let (mut s, _) = enter(c);
        assert_eq!(s.allow_keyless, keyless::keyless_build(), "from the build");
        s.allow_keyless = allow;
        s.busy = None;
        s.phase = Phase::Check;
        let kit = pvault_core::kdf::RecoveryKey::generate(&mut pvault_core::rng::OsRng)
            .unwrap()
            .to_printed();
        update(
            &mut s,
            Msg::Check(CheckMsg::Typed(SecretInput::new(
                kit.expose_secret().to_owned(),
            ))),
            c,
        );
        s
    }

    /// The Strict build (or any build without keyless mode): the switch does nothing and the
    /// usual request goes out.
    #[test]
    fn no_keyless_finish_without_the_build_switch() {
        let st = status(SessionState::NoAccount);
        let c = ctx(&st);
        let mut s = at_check(&c, false);
        assert!(!keyless_offered(&s));
        update(&mut s, Msg::Keyless(true), &c);
        assert!(!s.keyless);
        s.keyless = true;
        let e = update(&mut s, Msg::SubmitCheck, &c);
        assert_eq!(e.requests(), ["recovery_confirm_kit"]);
        let _ = view(&s, &c);
    }

    /// With keyless mode allowed: the approval PIN twice, then `RecoveryConfirmKitKeyless`, and
    /// the vault opens instead of the keys screen.
    #[test]
    fn keyless_finish_with_an_approval_pin() {
        let st = status(SessionState::NoAccount);
        let c = ctx(&st);
        let mut s = at_check(&c, true);
        update(&mut s, Msg::Keyless(true), &c);
        assert!(s.keyless);
        assert!(update(&mut s, Msg::SubmitCheck, &c).requests().is_empty());
        assert!(s.error.as_deref().unwrap().contains("PIN of at least"));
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
        for th in pvault_core::theme::Theme::ALL {
            pvault_ui::color::with_theme(th, || {
                let _ = view(&s, &c);
            });
        }
        let e = update(&mut s, Msg::SubmitCheck, &c);
        match e.request_list().as_slice() {
            [Request::RecoveryConfirmKitKeyless { approval_pin, .. }] => {
                assert_eq!(approval_pin.expose(), b"246810")
            }
            other => panic!("{other:?}"),
        }
        let done = update(
            &mut s,
            e.answer(ok(Reply::Status(status(SessionState::Unlocked))))
                .unwrap(),
            &c,
        );
        assert_eq!(done.navigation(), Some(Route::Items));
        assert!(s.approval_pin.is_empty());
    }
}
