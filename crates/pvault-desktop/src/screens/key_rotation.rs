//! Settings → Security: key rotation (crypto §9, api.md §4.15), owner-only in the daemon.
//!
//! - **Rotate vault keys**: light (a new vault key, item keys re-wrapped, attachments untouched:
//!   hygiene only) or full (new vault and item keys, optionally every attachment re-encrypted:
//!   after a suspected exposure). [`Request::RotateVaultKeys`].
//! - **Rotate account keys**: new user keys and a new recovery kit, with the vault keys as chosen
//!   in the same commit. [`Request::PrepareKeyRotation`] → [`Request::ConfirmKeyRotation`].
//! - **Full compromise response** (crypto §9, "one guided action"; orchestrator 2026-11-22, audit
//!   run 1): (1) the master password change, mandatory, since the response assumes everything
//!   leaked; (2) new account keys and kit plus new vault, item and attachment keys in one commit;
//!   (3) the paste-root reset, naming how many live pastes it deletes: the default answer, which
//!   only an explicit "Keep pastes" tick skips (crypto §24 G12, OC-16); (4) the passwords at the sites
//!   (vault health).
//!
//! A new kit is committed only after it was shown, typed back (the self-test) and the owner ticked
//! "I've stored the new kit". The daemon asks for the master password again and the `rotate_keys`
//! security-key touch through the ordinary prompts; progress comes as
//! [`Event::KeyRotationProgress`].
//!
//! On a keyless account (IP-4, crypto §26.3) the master password change and the rotations are
//! delayed actions: the daemon answers [`Reply::ActionStarted`] instead, and the dialog says when it
//! takes effect. Once it is ready, the banner's Finish claims it and the user runs the same flow
//! again to finish it.

use iced::Element;
use iced::widget::column;
use pvault_native::ipc::{
    ActionView, ErrorCode, Event, Reply, Request, RotationItem, RotationSkipped, RotationVaultKeys,
    SecretField,
};
use pvault_ui::widget as ui;
use pvault_ui::{ButtonKind, space};

use super::Ctx;
use super::keyless;
use super::parts::{self, CheckMsg, Chord, KitCheck, KitMsg, KitPage, MpForm, MpMsg};
use crate::ipc::{Effect, Outcome};
use crate::kit_print::KitMeta;
use crate::secret_input::SecretInput;
use crate::widgets::Toast;

/// The current master password field (step 1 of the compromise response).
pub const CURRENT_MP_INPUT: &str = "rotation-current-mp";

/// What a light rotation does not do (orchestrator 2026-11-22: shown in the UI).
pub const LIGHT_NOTE: &str =
    "Hygiene only: anyone who already had a key still has the items it opened.";

/// Which flow the dialog runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flow {
    /// Vault keys only.
    Vaults,
    /// Account keys (+ vault keys as chosen).
    Account,
    /// The full compromise response.
    Compromise,
}

/// Where the dialog is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// The choice and the warning.
    Intro,
    /// Compromise step 1: the master password change.
    Password,
    /// The new kit (account flows).
    Kit,
    /// The kit typed back and "I've stored the new kit".
    Check,
    /// Waiting for the daemon (the prompts, then the rotation).
    Running,
    /// Compromise step 3: the paste reset.
    Pastes,
    /// Done: what changed, and what is left for the user.
    Done,
}

/// What the running call is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// `ChangeMasterPassword`.
    Password,
    /// `PrepareKeyRotation`.
    Prepare,
    /// `RotateVaultKeys` / `ConfirmKeyRotation`.
    Rotate,
    /// `PasteList` (how many would be deleted).
    CountPastes,
    /// `PasteReset`.
    ResetPastes,
    /// `RetryRotationAttachments` ("Retry these", G11).
    RetryAttachments,
}

/// State.
#[derive(Default)]
pub struct State {
    /// The open dialog.
    pub dialog: Option<(Flow, Step)>,
    /// The vault-key choice.
    pub vault_keys: RotationVaultKeys,
    /// Compromise step 1: the current master password.
    pub current: SecretInput,
    /// Compromise step 1: the new one.
    pub mp: MpForm,
    /// The new kit (account flows).
    pub kit: Option<KitPage>,
    /// Its self-test.
    pub check: KitCheck,
    /// "I've stored the new kit".
    pub stored: bool,
    /// The last progress line.
    pub progress: Option<String>,
    /// What the rotation did.
    pub result: Option<String>,
    /// Pastes need a reset after it (the server kept the old root).
    pub pastes_need_reset: bool,
    /// Compromise step 3: the live pastes a reset deletes (`None`: not known yet / no Paste).
    pub live_pastes: Option<usize>,
    /// Items left under their old attachment keys (crypto §24 G11), named; RAM only, until the
    /// dialog closes.
    pub skipped: Vec<RotationSkipped>,
    /// Compromise step 3: the owner ticked "Keep pastes" (opt-in; the reset is the default, G12).
    pub keep_pastes: bool,
    /// The running call.
    pub busy: Option<Op>,
    /// Last error.
    pub error: Option<String>,
    /// IP-4: the delayed action the daemon started instead (keyless accounts).
    pub started: Option<ActionView>,
}

/// Messages.
#[derive(Debug, Clone)]
pub enum Msg {
    /// Open a flow.
    Open(Flow),
    /// The vault-key choice.
    Choose(RotationVaultKeys),
    /// Go on from the intro.
    Start,
    /// The current master password typed.
    Current(SecretInput),
    /// The new master password form.
    Mp(MpMsg),
    /// Change it.
    ChangePassword,
    /// The kit page.
    Kit(KitMsg),
    /// "I wrote it down".
    ToCheck,
    /// The self-test field.
    Check(CheckMsg),
    /// "I've stored the new kit".
    Stored(bool),
    /// Send the self-test (and the rotation).
    Submit,
    /// Compromise step 3: the "Keep pastes" opt-in tick.
    KeepPastes(bool),
    /// Compromise step 3: go on: reset the pastes, or skip the reset only if "Keep pastes" is
    /// ticked (G12).
    ContinuePastes,
    /// Close (Esc, Cancel, Done).
    Close,
    /// Open the pastes (after a rotation that left the paste root behind).
    OpenPastes,
    /// Open vault health (the closing step of the compromise response).
    OpenHealth,
    /// "Retry these": re-encrypt the skipped items' attachments (G11).
    RetrySkipped,
    /// Copy the list of skipped items (names only).
    CopySkipped,
    /// A daemon answer.
    Reply(Op, Outcome),
}

/// The progress event, as a line.
pub fn on_event(s: &mut State, ev: &Event) {
    if let Event::KeyRotationProgress {
        stage, done, total, ..
    } = ev
        && s.busy == Some(Op::Rotate)
    {
        s.progress = Some(match stage.as_str() {
            "attachments" => format!("Re-encrypting attachments: {done} of {total}"),
            "items" => format!("Re-encrypting items: {done} of {total}"),
            "committing" if *done > 1 => {
                format!("Sending (try {done}: another device changed the vault meanwhile)")
            }
            "committing" => "Sending the change".into(),
            "syncing" => "Syncing".into(),
            _ => return,
        });
    }
}

fn call(s: &mut State, op: Op, request: Request) -> Effect<Msg> {
    s.busy = Some(op);
    s.error = None;
    Effect::call(request, move |o| Msg::Reply(op, o))
}

fn rotate(s: &mut State, flow: Flow, request: Request) -> Effect<Msg> {
    s.progress = Some("Waiting for your approval".into());
    s.dialog = Some((flow, Step::Running));
    call(s, Op::Rotate, request)
}

fn prepare(s: &mut State, flow: Flow) -> Effect<Msg> {
    s.dialog = Some((flow, Step::Kit));
    s.kit = None;
    s.stored = false;
    s.check.clear();
    call(s, Op::Prepare, Request::PrepareKeyRotation)
}

fn finish(s: &mut State, flow: Flow) -> Effect<Msg> {
    s.dialog = Some((flow, Step::Done));
    Effect::RefreshStatus
}

/// Update.
pub fn update(s: &mut State, msg: Msg, ctx: &Ctx<'_>) -> Effect<Msg> {
    if s.busy.is_some()
        && !matches!(
            msg,
            Msg::Reply(..)
                | Msg::Mp(MpMsg::Strength(..))
                | Msg::Kit(KitMsg::Written(_) | KitMsg::Deleted(_))
        )
    {
        return Effect::None;
    }
    match msg {
        Msg::Open(flow) => {
            *s = State {
                dialog: Some((flow, Step::Intro)),
                vault_keys: match flow {
                    Flow::Vaults => RotationVaultKeys::Light,
                    Flow::Account => RotationVaultKeys::Keep,
                    Flow::Compromise => RotationVaultKeys::FullWithAttachments,
                },
                ..State::default()
            };
        }
        Msg::Choose(v) => {
            if matches!(s.dialog, Some((Flow::Vaults | Flow::Account, Step::Intro))) {
                s.vault_keys = v;
            }
        }
        Msg::Start => match s.dialog {
            Some((Flow::Vaults, Step::Intro)) => {
                let request = Request::RotateVaultKeys {
                    vault_keys: s.vault_keys,
                };
                return rotate(s, Flow::Vaults, request);
            }
            Some((Flow::Account, Step::Intro)) => return prepare(s, Flow::Account),
            Some((Flow::Compromise, Step::Intro)) => {
                s.dialog = Some((Flow::Compromise, Step::Password));
                return Effect::Focus(CURRENT_MP_INPUT);
            }
            _ => {}
        },
        Msg::Current(v) => s.current = v,
        Msg::Mp(m) => {
            let user = ctx.status.username.clone().unwrap_or_default();
            return s.mp.update(m, &user).map(Msg::Mp);
        }
        Msg::ChangePassword => {
            if s.dialog == Some((Flow::Compromise, Step::Password))
                && !s.current.is_empty()
                && s.mp.ready()
            {
                let request = Request::ChangeMasterPassword {
                    current: s.current.to_field(),
                    new: s.mp.field(),
                };
                return call(s, Op::Password, request);
            }
        }
        Msg::Kit(m) => {
            if let Some(k) = s.kit.as_mut() {
                return k.update(m).map(Msg::Kit);
            }
        }
        Msg::ToCheck => {
            if let (Some((flow, Step::Kit)), Some(k)) = (s.dialog, s.kit.as_mut())
                && k.has_kit()
            {
                k.acknowledged = true;
                k.forget_kit();
                s.dialog = Some((flow, Step::Check));
                return Effect::Focus(parts::CHECK_INPUT);
            }
        }
        Msg::Stored(on) => s.stored = on,
        Msg::Check(CheckMsg::Submit) | Msg::Submit => {
            if let Some((flow, Step::Check)) = s.dialog
                && s.stored
                && let Some(check) = s.check.take_if_valid()
            {
                let request = Request::ConfirmKeyRotation {
                    check,
                    vault_keys: s.vault_keys,
                };
                return rotate(s, flow, request);
            }
        }
        Msg::Check(m) => s.check.update(m),
        Msg::KeepPastes(keep) => {
            if s.dialog == Some((Flow::Compromise, Step::Pastes)) && s.busy.is_none() {
                s.keep_pastes = keep;
            }
        }
        Msg::ContinuePastes => {
            if s.dialog == Some((Flow::Compromise, Step::Pastes)) && s.busy.is_none() {
                if s.keep_pastes {
                    return finish(s, Flow::Compromise);
                }
                return call(s, Op::ResetPastes, Request::PasteReset);
            }
        }
        Msg::Close => {
            let file_left = s.kit.as_ref().is_some_and(KitPage::needs_manual_delete);
            *s = State::default();
            if file_left {
                return Effect::Notify(Toast {
                    tone: pvault_ui::Tone::Attention,
                    text: "The printable kit file is still on disk: delete it.".into(),
                });
            }
        }
        Msg::RetrySkipped => {
            if let Some((_, Step::Done)) = s.dialog
                && !s.skipped.is_empty()
            {
                let items = s
                    .skipped
                    .iter()
                    .map(|i| RotationItem {
                        vault: i.vault.clone(),
                        item: i.item.clone(),
                    })
                    .collect();
                s.progress = Some("Re-encrypting the attachments…".into());
                return call(
                    s,
                    Op::RetryAttachments,
                    Request::RetryRotationAttachments { items },
                );
            }
        }
        Msg::CopySkipped => {
            if !s.skipped.is_empty() {
                let list = skipped_lines(&s.skipped);
                return Effect::Copy {
                    value: SecretField::from_str_copy(&list),
                    clear_after_seconds: 30,
                }
                .and(Effect::Notify(Toast::safe("List copied. Clears in 30 s.")));
            }
        }
        Msg::OpenPastes => {
            *s = State::default();
            return Effect::Navigate(super::Route::Pastes);
        }
        Msg::OpenHealth => {
            *s = State::default();
            return Effect::Navigate(super::Route::Health);
        }
        Msg::Reply(op, o) => return on_reply(s, op, o, ctx),
    }
    Effect::None
}

fn error_text(e: &crate::ipc::UiError, op: Op) -> String {
    match e.code {
        Some(ErrorCode::MasterPasswordRequired) => {
            "Lock, then unlock with the master password (not the PIN) first.".into()
        }
        Some(ErrorCode::Unauthorized) => "Only the window you unlocked can rotate keys.".into(),
        Some(ErrorCode::WrongCredentials) if op == Op::Password => {
            "That isn't your current master password.".into()
        }
        _ => e.text(),
    }
}

fn on_reply(s: &mut State, op: Op, o: Outcome, ctx: &Ctx<'_>) -> Effect<Msg> {
    s.busy = None;
    let Some((flow, step)) = s.dialog else {
        return Effect::None;
    };
    let r = match o {
        Ok(r) => r,
        Err(e) => {
            // The paste count is optional: without it the step still asks (no number).
            if op == Op::CountPastes {
                s.live_pastes = None;
                return Effect::None;
            }
            s.progress = None;
            s.error = Some(error_text(&e, op));
            s.dialog = Some((
                flow,
                match op {
                    Op::Password => Step::Password,
                    Op::Prepare if flow == Flow::Compromise => Step::Password,
                    Op::Prepare => Step::Intro,
                    // A wrong kit (or a refused approval) goes back to the self-test.
                    Op::Rotate if flow == Flow::Vaults => Step::Intro,
                    Op::Rotate => Step::Check,
                    Op::CountPastes | Op::ResetPastes => Step::Pastes,
                    Op::RetryAttachments => Step::Done,
                },
            ));
            if op == Op::Rotate {
                s.check.clear();
            }
            return Effect::None;
        }
    };
    // A keyless account: the change waits the account's delay (crypto §26.3).
    if let Reply::ActionStarted(a) = &*r {
        s.current = SecretInput::default();
        s.mp.clear();
        s.check.clear();
        s.kit = None;
        s.progress = None;
        s.result = Some(format!(
            "{} requested. {} When it is ready, choose Finish on its banner, then run this again.",
            keyless::kind_label(&a.kind),
            keyless::takes_effect(a)
        ));
        s.started = Some(a.clone());
        s.dialog = Some((flow, Step::Done));
        return Effect::Notify(keyless::started_toast(a));
    }
    match (op, &*r, step) {
        (Op::Password, Reply::Ok, Step::Password) => {
            s.current = SecretInput::default();
            s.mp.clear();
            prepare(s, flow).and(Effect::Notify(Toast::safe(
                "Master password changed. Next: new keys and a new recovery kit.",
            )))
        }
        (
            Op::Prepare,
            Reply::RecoveryKit {
                kit,
                recovery_gen,
                user_key_epoch,
            },
            Step::Kit,
        ) => {
            s.kit = Some(KitPage::new(
                kit,
                KitMeta {
                    account: ctx.status.username.clone().filter(|u| !u.is_empty()),
                    server: ctx.server.to_owned(),
                    created_ms: ctx.now_ms,
                    recovery_gen: *recovery_gen,
                    user_key_epoch: *user_key_epoch,
                    device: None,
                },
            ));
            Effect::None
        }
        (
            Op::Rotate,
            Reply::KeysRotated {
                user_key_epoch,
                vaults,
                items,
                attachments,
                attachments_skipped,
                pastes_need_reset,
                skipped_items,
            },
            Step::Running,
        ) => {
            s.skipped = skipped_items.clone();
            s.progress = None;
            s.result = Some(summary(
                *user_key_epoch,
                *vaults,
                *items,
                *attachments,
                *attachments_skipped,
            ));
            s.pastes_need_reset = *pastes_need_reset;
            s.check.clear();
            if flow == Flow::Compromise {
                s.dialog = Some((flow, Step::Pastes));
                s.keep_pastes = false;
                return call(s, Op::CountPastes, Request::PasteList).and(Effect::RefreshStatus);
            }
            finish(s, flow)
        }
        (Op::CountPastes, Reply::Pastes(list), _) => {
            s.live_pastes = Some(list.entries.len());
            Effect::None
        }
        (
            Op::RetryAttachments,
            Reply::AttachmentsRetried {
                items,
                attachments,
                skipped_items,
            },
            Step::Done,
        ) => {
            s.progress = None;
            s.skipped = skipped_items.clone();
            let text = format!(
                "{items} item(s) written, {attachments} attachment(s) re-encrypted under new keys."
            );
            s.result = s.result.take().map(|r| format!("{r} Retry: {text}"));
            Effect::Notify(if s.skipped.is_empty() {
                Toast::safe(text)
            } else {
                Toast {
                    tone: pvault_ui::Tone::Attention,
                    text: format!("{text} {} item(s) still skipped.", s.skipped.len()),
                }
            })
        }
        (Op::ResetPastes, _, Step::Pastes) => {
            s.pastes_need_reset = false;
            s.result = s.result.take().map(|r| format!("{r} Pastes were reset."));
            finish(s, flow)
        }
        _ => {
            s.error = Some("Something went wrong: an unexpected answer. Try again.".into());
            Effect::None
        }
    }
}

fn summary(
    user_key_epoch: Option<u32>,
    vaults: u32,
    items: u64,
    attachments: u64,
    skipped: u64,
) -> String {
    let mut s = String::new();
    if let Some(e) = user_key_epoch {
        s += &format!(
            "Account keys rotated (key generation {e}). Your old recovery kit is now useless: \
             only the new one works. "
        );
    }
    if vaults > 0 {
        s += &format!("{vaults} vault key(s) rotated, {items} item(s) re-encrypted");
        if attachments > 0 {
            s += &format!(", {attachments} attachment(s) re-encrypted");
        }
        s += ". ";
    }
    if skipped > 0 {
        s += &format!(
            "{skipped} item(s) kept their attachments with the old keys (a file that couldn't be \
             read, or an item written by a newer version of the app). "
        );
    }
    s += "Your other devices pick the new keys up at their next sync.";
    s
}

/// After a compromise response, under the skipped list (crypto §24 G11).
pub const SKIPPED_COMPROMISE_NOTE: &str =
    "These files stay under a possibly known key: replace or delete them.";

/// The skipped items as lines (G11): "vault / title: files". Names only, never contents.
pub fn skipped_lines(items: &[RotationSkipped]) -> String {
    items
        .iter()
        .map(|i| {
            let title = if i.title.is_empty() {
                "(untitled)"
            } else {
                &i.title
            };
            let mut l = format!("{} / {title}", i.vault_name);
            if !i.attachments.is_empty() {
                l += &format!(": {}", i.attachments.join(", "));
            }
            l
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Shown when "Keep pastes" is ticked (crypto §24 G12).
pub const KEEP_PASTES_WARNING: &str = "Live pastes stay under the old paste key.";

/// The paste-reset warning, naming how many live pastes go (orchestrator 2026-11-22, G3).
pub fn pastes_warning(live: Option<usize>) -> String {
    let what = match live {
        Some(0) => "There are no live pastes, so nothing is deleted.".to_owned(),
        Some(1) => "This deletes your 1 live paste on every device.".to_owned(),
        Some(n) => format!("This deletes your {n} live pastes on every device."),
        None => "This deletes every live paste on every device.".to_owned(),
    };
    format!(
        "The paste key may be known too, and only a reset replaces it. {what} Pastes sent after \
         it use the new key."
    )
}

/// The section on the Settings page.
pub fn section(s: &State) -> Element<'_, Msg> {
    let idle = s.busy.is_none() && s.dialog.is_none();
    let open = |label: &'static str, flow: Flow, kind: ButtonKind| -> Element<'_, Msg> {
        parts::button(label, kind, None, idle.then_some(Msg::Open(flow)))
    };
    parts::section(
        "Security",
        None,
        parts::rows_card(vec![
            parts::setting_row(
                "Rotate vault keys",
                Some(
                    "New keys for every vault. Asks for the master password and a key touch".into(),
                ),
                open("Rotate…", Flow::Vaults, ButtonKind::Secondary),
            ),
            parts::setting_row(
                "Rotate account keys",
                Some("New account keys and a new recovery kit".into()),
                open("Rotate…", Flow::Account, ButtonKind::Secondary),
            ),
            parts::setting_row(
                "Full compromise response",
                Some(
                    "If your master password or recovery kit may be known, or a copy of the \
                     server was taken"
                        .into(),
                ),
                open("Start…", Flow::Compromise, ButtonKind::Danger),
            ),
        ]),
    )
}

fn choice(s: &State, options: &[(RotationVaultKeys, &'static str)]) -> Element<'static, Msg> {
    ui::segmented(
        options
            .iter()
            .map(|(v, label)| (*label, *v == s.vault_keys, Some(Msg::Choose(*v))))
            .collect::<Vec<_>>(),
    )
}

fn vault_keys_note(v: RotationVaultKeys) -> &'static str {
    match v {
        RotationVaultKeys::Keep => "Vault keys stay as they are.",
        RotationVaultKeys::Light => {
            "A new key for every vault; each item keeps its own key, re-wrapped, and attachments \
             are not touched."
        }
        RotationVaultKeys::Full => {
            "New vault keys and a new key for every item. Use it when a vault key may have been \
             exposed. Attachments keep their keys."
        }
        RotationVaultKeys::FullWithAttachments => {
            "New vault keys, item keys and attachment keys: every file is downloaded, \
             re-encrypted and uploaded again. Slow with many files."
        }
    }
}

/// The dialog over `page`, while open.
pub fn dialog<'a, M: Clone + 'a>(
    page: Element<'a, M>,
    s: &'a State,
    map: impl Fn(Msg) -> M + Copy + 'a,
) -> Element<'a, M> {
    let Some((flow, step)) = s.dialog else {
        return page;
    };
    let idle = s.busy.is_none();
    let mut body = column![].spacing(space::M);
    let mut actions: Vec<Element<'a, Msg>> = Vec::new();
    let cancel = |enabled: bool| -> Element<'a, Msg> {
        ui::button(
            "Cancel",
            ButtonKind::Secondary,
            ui::ButtonSize::Dialog,
            Some("Esc"),
            enabled.then_some(Msg::Close),
        )
        .into()
    };
    let primary = |label: &'a str, msg: Option<Msg>| -> Element<'a, Msg> {
        ui::button(
            label,
            ButtonKind::Primary,
            ui::ButtonSize::Dialog,
            Some("Enter"),
            msg,
        )
        .into()
    };
    let secondary = |label: &'a str, msg: Msg| -> Element<'a, Msg> {
        ui::button(
            label,
            ButtonKind::Secondary,
            ui::ButtonSize::Dialog,
            None,
            Some(msg),
        )
        .into()
    };
    let busy_button = |label: &'a str| -> Element<'a, Msg> {
        ui::button_busy(label, ButtonKind::Primary, ui::ButtonSize::Dialog, 0.0).into()
    };
    let heading = match (flow, step) {
        (_, Step::Done) if s.started.is_some() => "Account change requested",
        (Flow::Vaults, _) => "Rotate vault keys",
        (Flow::Account, _) => "Rotate account keys",
        (Flow::Compromise, Step::Password) => "Step 1 of 4: change your master password",
        (Flow::Compromise, Step::Kit | Step::Check | Step::Running) => {
            "Step 2 of 4: new keys and a new recovery kit"
        }
        (Flow::Compromise, Step::Pastes) => "Step 3 of 4: reset pastes",
        (Flow::Compromise, Step::Done) => "Step 4 of 4: change the passwords themselves",
        (Flow::Compromise, Step::Intro) => "Full compromise response",
    };
    match step {
        Step::Intro => {
            match flow {
                Flow::Vaults => {
                    body = body.push(choice(
                        s,
                        &[
                            (RotationVaultKeys::Light, "Light"),
                            (RotationVaultKeys::Full, "Full"),
                            (RotationVaultKeys::FullWithAttachments, "Full + files"),
                        ],
                    ));
                    body = body.push(ui::caption(vault_keys_note(s.vault_keys)));
                    if s.vault_keys == RotationVaultKeys::Light {
                        body = body.push(ui::caption(LIGHT_NOTE));
                    }
                }
                Flow::Account => {
                    body = body.push(ui::caption(
                        "New account keys and a new recovery kit: once it is done, the old kit is \
                         useless. You write the new one down and type it back before anything \
                         changes.",
                    ));
                    body = body.push(ui::caption("Vault keys in the same change:"));
                    body = body.push(choice(
                        s,
                        &[
                            (RotationVaultKeys::Keep, "Keep"),
                            (RotationVaultKeys::Light, "Light"),
                            (RotationVaultKeys::Full, "Full"),
                            (RotationVaultKeys::FullWithAttachments, "Full + files"),
                        ],
                    ));
                    body = body.push(ui::caption(vault_keys_note(s.vault_keys)));
                    if s.vault_keys == RotationVaultKeys::Light {
                        body = body.push(ui::caption(LIGHT_NOTE));
                    }
                }
                Flow::Compromise => {
                    body = body.push(ui::caption(
                        "For when your master password or recovery kit may be known, or a copy of \
                         the server's data was taken. It assumes everything leaked. What was in \
                         that copy can't be taken back; this protects everything from now on.",
                    ));
                    body = body.push(ui::caption(
                        "1. Change your master password: it may be known, and every step after \
                         this one is sealed under it.\n\
                         2. New account keys and a new recovery kit, new keys for every vault, \
                         item and attachment, in one change (slow with many files). After it, \
                         the old kit is useless.\n\
                         3. Reset pastes: their key may be known too.\n\
                         4. Change the passwords at the sites themselves (vault health lists \
                         them).",
                    ));
                }
            }
            body = body.push(ui::caption(
                "Every item is re-encrypted on this device and sent in one change. Keep the \
                 window open until it finishes. Password Vault asks for your master password and \
                 a security-key touch.",
            ));
            actions.push(cancel(idle));
            actions.push(primary("Continue", idle.then_some(Msg::Start)));
        }
        Step::Password => {
            body = body.push(ui::caption(
                "Your master password may be known. Choose a new one first, so the new keys are \
                 never sealed under the old one.",
            ));
            body = body.push(parts::secret_field(
                CURRENT_MP_INPUT,
                "Current master password",
                &s.current,
                idle.then_some(Msg::Current as fn(SecretInput) -> Msg),
                None,
                None,
            ));
            body = body.push(s.mp.view(idle).map(Msg::Mp));
            actions.push(cancel(idle));
            actions.push(if s.busy == Some(Op::Password) {
                busy_button("Changing…")
            } else {
                primary(
                    "Change and continue",
                    (idle && !s.current.is_empty() && s.mp.ready()).then_some(Msg::ChangePassword),
                )
            });
        }
        Step::Kit => match &s.kit {
            Some(k) => {
                body = body.push(ui::caption(
                    "Your new recovery kit. Once the rotation is done, the old kit is useless and \
                     only this one can reset the account.",
                ));
                body = body.push(k.view(true).map(Msg::Kit));
                actions.push(cancel(idle));
                actions.push(primary(
                    "I wrote it down",
                    (idle && k.has_kit()).then_some(Msg::ToCheck),
                ));
            }
            None => {
                body = body.push(ui::caption("Making the new kit…"));
                actions.push(cancel(false));
            }
        },
        Step::Check => {
            body = body.push(ui::caption(
                "Type the new recovery key back from the paper. Then Password Vault asks for your \
                 master password and a key touch, and rotates.",
            ));
            body = body.push(
                s.check
                    .view(idle, "Recovery key, typed from what you wrote")
                    .map(Msg::Check),
            );
            body = body.push(ui::toggle(
                "I've stored the new kit somewhere safe",
                s.stored,
                idle.then_some(Msg::Stored(!s.stored)),
            ));
            actions.push(cancel(idle));
            actions.push(primary(
                "Check and rotate",
                (idle && s.stored && !s.check.is_empty()).then_some(Msg::Submit),
            ));
        }
        Step::Running => {
            body = body.push(ui::caption(
                s.progress.as_deref().unwrap_or("Rotating…").to_owned(),
            ));
            body = body.push(ui::caption("Keep this window open."));
            actions.push(busy_button("Rotating…"));
        }
        Step::Pastes => {
            if let Some(r) = &s.result {
                body = body.push(ui::caption(r.clone()));
            }
            body = body.push(ui::caption(pastes_warning(s.live_pastes)));
            // G12: the reset is preselected; keeping the pastes is an explicit opt-in.
            body = body.push(ui::toggle(
                "Keep pastes",
                s.keep_pastes,
                idle.then_some(Msg::KeepPastes(!s.keep_pastes)),
            ));
            if s.keep_pastes {
                body = body.push(ui::caption(KEEP_PASTES_WARNING));
            }
            actions.push(if s.busy == Some(Op::ResetPastes) {
                busy_button("Resetting…")
            } else if s.keep_pastes {
                ui::button(
                    "Continue without the reset",
                    ButtonKind::Secondary,
                    ui::ButtonSize::Dialog,
                    Some("Enter"),
                    idle.then_some(Msg::ContinuePastes),
                )
                .into()
            } else {
                ui::button(
                    "Reset pastes",
                    ButtonKind::Danger,
                    ui::ButtonSize::Dialog,
                    Some("Enter"),
                    idle.then_some(Msg::ContinuePastes),
                )
                .into()
            });
        }
        Step::Done if s.started.is_some() => {
            body = body.push(ui::caption(s.result.clone().unwrap_or_default()));
            actions.push(primary("Done", Some(Msg::Close)));
        }
        Step::Done => {
            body = body.push(ui::caption(s.result.clone().unwrap_or_default()));
            if !s.skipped.is_empty() {
                // G11: every item named, with a retry, kept until the dialog closes.
                body = body.push(ui::caption(format!(
                    "Left under their old attachment keys ({}):",
                    s.skipped.len()
                )));
                body = body.push(ui::caption(skipped_lines(&s.skipped)));
                if flow == Flow::Compromise {
                    body = body.push(ui::caption(SKIPPED_COMPROMISE_NOTE));
                }
                if let Some(p) = &s.progress {
                    body = body.push(ui::caption(p.clone()));
                }
                actions.push(secondary("Copy list", Msg::CopySkipped));
                actions.push(if s.busy == Some(Op::RetryAttachments) {
                    busy_button("Retrying…")
                } else {
                    secondary("Retry these", Msg::RetrySkipped)
                });
            }
            if s.pastes_need_reset {
                body = body.push(ui::caption(
                    "Pastes need a reset: another device changed the paste key meanwhile.",
                ));
                actions.push(secondary("Open Pastes", Msg::OpenPastes));
            }
            if flow == Flow::Compromise {
                body = body.push(ui::caption(
                    "Last step: change the passwords at the sites themselves. Whoever had your \
                     data may know them. Vault health lists every login.",
                ));
                actions.push(secondary("Open vault health", Msg::OpenHealth));
            }
            actions.push(primary("Done", Some(Msg::Close)));
        }
    }
    if let Some(e) = &s.error {
        body = body.push(ui::error_line(e.as_str()));
    }
    body = body.push(ui::dialog_actions(None, actions));
    let locked_in = s.busy.is_some() || matches!(step, Step::Running | Step::Pastes);
    let keys = if locked_in {
        Vec::new()
    } else {
        vec![(Chord::Escape, map(Msg::Close))]
    };
    let d: Element<'a, Msg> = ui::dialog("security", heading, body, None);
    parts::with_keys(ui::modal(page, d.map(map)), keys)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn ctx(st: &pvault_native::ipc::SessionStatus) -> Ctx<'_> {
        Ctx {
            status: st,
            server: "https://passwords.example.test",
            now_ms: 1,
            daemon_version: None,
            lock_reason: None,
        }
    }

    #[test]
    fn summary_names_what_changed() {
        let s = summary(Some(3), 2, 40, 1, 0);
        assert!(s.contains("generation 3") && s.contains("2 vault key(s)"));
        assert!(s.contains("old recovery kit is now useless"));
        assert!(s.contains("1 attachment(s)"));
        let s = summary(None, 1, 5, 0, 2);
        assert!(!s.contains("Account keys"));
        assert!(s.contains("2 item(s) kept their attachments"));
    }

    fn skipped_item(title: &str) -> RotationSkipped {
        RotationSkipped {
            vault: "VVV".into(),
            vault_name: "Personal".into(),
            item: format!("I-{title}"),
            title: title.into(),
            attachments: vec!["scan.pdf".into()],
        }
    }

    /// OC-15 / G11: the result names every skipped item and "Retry these" sends exactly those;
    /// what is still skipped afterwards stays listed, and nothing is left when the retry worked.
    #[test]
    fn skipped_items_are_named_and_retried() {
        let st = pvault_native::ipc::SessionStatus::default();
        let c = ctx(&st);
        let mut s = State {
            dialog: Some((Flow::Vaults, Step::Running)),
            busy: Some(Op::Rotate),
            ..State::default()
        };
        let _ = update(
            &mut s,
            Msg::Reply(
                Op::Rotate,
                Ok(Arc::new(Reply::KeysRotated {
                    user_key_epoch: None,
                    vaults: 1,
                    items: 3,
                    attachments: 1,
                    attachments_skipped: 2,
                    pastes_need_reset: false,
                    skipped_items: vec![skipped_item("Passport"), skipped_item("")],
                })),
            ),
            &c,
        );
        assert_eq!(s.dialog, Some((Flow::Vaults, Step::Done)));
        assert_eq!(
            skipped_lines(&s.skipped),
            "Personal / Passport: scan.pdf\nPersonal / (untitled): scan.pdf"
        );
        let e = update(&mut s, Msg::RetrySkipped, &c);
        assert_eq!(e.requests(), ["retry_rotation_attachments"]);
        assert_eq!(s.busy, Some(Op::RetryAttachments));
        // One still unreadable.
        let _ = update(
            &mut s,
            Msg::Reply(
                Op::RetryAttachments,
                Ok(Arc::new(Reply::AttachmentsRetried {
                    items: 1,
                    attachments: 1,
                    skipped_items: vec![skipped_item("")],
                })),
            ),
            &c,
        );
        assert_eq!(s.skipped.len(), 1);
        assert_eq!(s.dialog, Some((Flow::Vaults, Step::Done)));
        // Then it goes too.
        let _ = update(&mut s, Msg::RetrySkipped, &c);
        let _ = update(
            &mut s,
            Msg::Reply(
                Op::RetryAttachments,
                Ok(Arc::new(Reply::AttachmentsRetried {
                    items: 1,
                    attachments: 1,
                    skipped_items: Vec::new(),
                })),
            ),
            &c,
        );
        assert!(s.skipped.is_empty());
        assert!(
            s.result
                .as_deref()
                .unwrap_or("")
                .contains("Retry: 1 item(s) written")
        );
        // Nothing to retry: nothing sent. Closing drops the list.
        assert!(update(&mut s, Msg::RetrySkipped, &c).requests().is_empty());
        s.skipped = vec![skipped_item("x")];
        let _ = update(&mut s, Msg::Close, &c);
        assert!(s.skipped.is_empty());
    }

    #[test]
    fn paste_warning_names_the_count() {
        assert!(pastes_warning(Some(3)).contains("your 3 live pastes"));
        assert!(pastes_warning(Some(1)).contains("your 1 live paste "));
        assert!(pastes_warning(Some(0)).contains("nothing is deleted"));
        assert!(pastes_warning(None).contains("every live paste"));
    }

    #[test]
    fn progress_events_become_a_line_only_while_rotating() {
        let mut s = State::default();
        let ev = Event::KeyRotationProgress {
            stage: "items".into(),
            done: 3,
            total: 9,
            audience: Default::default(),
        };
        on_event(&mut s, &ev);
        assert!(s.progress.is_none());
        s.busy = Some(Op::Rotate);
        on_event(&mut s, &ev);
        assert_eq!(s.progress.as_deref(), Some("Re-encrypting items: 3 of 9"));
    }

    /// IP-4: on a keyless account the daemon starts a delayed action instead: every flow ends on
    /// "requested, takes effect at …", no error, secrets dropped.
    #[test]
    fn a_started_action_ends_the_flow_with_its_time() {
        use crate::screens::keyless::test_support::action;
        let st = pvault_native::ipc::SessionStatus::default();
        let c = ctx(&st);
        for (flow, op, step, kind) in [
            (Flow::Vaults, Op::Rotate, Step::Running, "rotate_keys"),
            (Flow::Account, Op::Prepare, Step::Kit, "rotate_keys"),
            (Flow::Compromise, Op::Password, Step::Password, "mp_change"),
            (Flow::Account, Op::Rotate, Step::Running, "rotate_keys"),
        ] {
            let mut s = State {
                dialog: Some((flow, step)),
                busy: Some(op),
                ..State::default()
            };
            let e = update(
                &mut s,
                Msg::Reply(op, Ok(Arc::new(Reply::ActionStarted(action("a1", kind))))),
                &c,
            );
            assert!(matches!(e, Effect::Notify(_)), "{e:?}");
            assert_eq!(s.dialog, Some((flow, Step::Done)));
            assert!(s.error.is_none() && s.kit.is_none());
            assert!(s.result.as_deref().unwrap().contains("unless cancelled"));
            for th in pvault_core::theme::Theme::ALL {
                pvault_ui::color::with_theme(th, || {
                    let _ = dialog(iced::widget::Space::new().into(), &s, |m| m);
                });
            }
        }
    }

    #[test]
    fn compromise_starts_with_the_password_and_needs_the_stored_tick() {
        let st = pvault_native::ipc::SessionStatus::default();
        let c = ctx(&st);
        let mut s = State::default();
        let _ = update(&mut s, Msg::Open(Flow::Compromise), &c);
        assert_eq!(s.vault_keys, RotationVaultKeys::FullWithAttachments);
        let _ = update(&mut s, Msg::Start, &c);
        assert_eq!(s.dialog, Some((Flow::Compromise, Step::Password)));
        // No password typed: nothing sent.
        let _ = update(&mut s, Msg::ChangePassword, &c);
        assert!(s.busy.is_none());
        // At the self-test without the tick, nothing is sent either.
        s.dialog = Some((Flow::Compromise, Step::Check));
        let _ = update(&mut s, Msg::Submit, &c);
        assert!(s.busy.is_none());
        // A committed rotation goes on to the paste step and counts the pastes.
        s.dialog = Some((Flow::Compromise, Step::Running));
        s.busy = Some(Op::Rotate);
        let _ = update(
            &mut s,
            Msg::Reply(
                Op::Rotate,
                Ok(Arc::new(Reply::KeysRotated {
                    user_key_epoch: Some(2),
                    vaults: 1,
                    items: 3,
                    attachments: 0,
                    attachments_skipped: 0,
                    pastes_need_reset: false,
                    skipped_items: Vec::new(),
                })),
            ),
            &c,
        );
        assert_eq!(s.dialog, Some((Flow::Compromise, Step::Pastes)));
        assert_eq!(s.busy, Some(Op::CountPastes));
        let e = update(&mut s, Msg::ContinuePastes, &c);
        assert!(e.requests().is_empty(), "busy counting");
        assert_eq!(s.dialog, Some((Flow::Compromise, Step::Pastes)));
        s.busy = None;
        // G12 / OC-16: with nothing ticked, going on resets the pastes.
        assert!(!s.keep_pastes, "the reset is preselected");
        let e = update(&mut s, Msg::ContinuePastes, &c);
        assert_eq!(e.requests(), ["paste_reset"]);
        assert_eq!(s.busy, Some(Op::ResetPastes));
    }

    /// G12 / OC-16: "Keep pastes" is an explicit opt-in that skips the reset, and it doesn't
    /// survive into another run of the flow.
    #[test]
    fn keeping_pastes_is_an_explicit_opt_in() {
        let st = pvault_native::ipc::SessionStatus::default();
        let c = ctx(&st);
        let mut s = State {
            dialog: Some((Flow::Compromise, Step::Pastes)),
            ..State::default()
        };
        let _ = update(&mut s, Msg::KeepPastes(true), &c);
        assert!(s.keep_pastes);
        let e = update(&mut s, Msg::ContinuePastes, &c);
        assert!(e.requests().is_empty(), "no reset sent");
        assert_eq!(s.dialog, Some((Flow::Compromise, Step::Done)));
        // A new rotation reaching step 3 starts with the reset preselected again.
        s.dialog = Some((Flow::Compromise, Step::Running));
        s.busy = Some(Op::Rotate);
        s.keep_pastes = true;
        let _ = update(
            &mut s,
            Msg::Reply(
                Op::Rotate,
                Ok(Arc::new(Reply::KeysRotated {
                    user_key_epoch: Some(3),
                    vaults: 1,
                    items: 1,
                    attachments: 0,
                    attachments_skipped: 0,
                    pastes_need_reset: false,
                    skipped_items: Vec::new(),
                })),
            ),
            &c,
        );
        assert_eq!(s.dialog, Some((Flow::Compromise, Step::Pastes)));
        assert!(!s.keep_pastes);
        // The tick does nothing outside step 3.
        let mut other = State::default();
        let _ = update(&mut other, Msg::KeepPastes(true), &c);
        assert!(!other.keep_pastes);
    }
}
