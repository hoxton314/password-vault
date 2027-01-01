//! Prompts from the daemon (security-key PIN, "touch your key", fingerprint confirmation,
//! master-password confirmations): a queue shown one at a time as a modal over whatever screen is
//! open. The daemon sends a prompt only to the connection whose request raised it and to the owner
//! connection (the window that unlocked); the first answer wins and the daemon closes the prompt
//! everywhere (`Event::PromptClosed`).
//!
//! Approvals of other programs (ssh and keyring access, secret releases to another program) go to
//! the daemon's **prompt overlay** over the app that asks, not here. This modal shows them only as
//! a fallback when the overlay can't open, with the reason (`Prompt::fallback_reason`). The
//! answer rules are shared with the overlay (`pvault_native::ipc::prompt_ui`).
//! Text from the daemon (titles, program names, the requester's own text) is cleaned of control,
//! bidi and format characters before it is shown.
//!
//! # Look (design C v2, `L-Prompts`)
//!
//! Every prompt is the same 440 px dialog ([`pvault_ui::widget::dialog_shell`]): a mono context
//! line ("ssh-agent", "sensitive · Example Bank"), a 16/700 title, the body, the actions, and the
//! queue footer ("Times out in N s" / "N more waiting"). A prompt the user has answered turns into
//! the **working** dialog (darker fill, muted title, a spinner, no controls, no footer) until the
//! daemon closes it, so "waiting for you" and "answered, working" never look alike. Prompts a
//! click can't approve ([`prompt_ui::touch_only`]) have no approving control at all: see
//! [`controls`].
//!
//! **Verify it's you (D66).** [`PromptKind::VerifyUser`] (a passkey create or sign-in from the
//! paired browser): the quick-unlock PIN or the master password, with a link to the other way in
//! (the PIN only while the daemon offers it), the PIN attempts left and the daemon's error. Enter
//! sends [`PromptAnswer::Unlock`] with the way in used; a wrong answer comes back as a new prompt.
//!
//! **Design v3 (`L-Prompts2`, `W-Windows`).** The new members follow the same anatomy: the
//! batched keyring approval lists every item on its own row and marks what joined (3–5), the
//! pairing prompt has its three steps with a grouped code field and code 2 in large mono (6–8),
//! the verify prompt its hint line and the PIN-gone banner (10–13), and the master-password
//! confirmation says what it confirms in its title (14). On Windows every approval is the key's
//! PIN and a touch in Windows' own dialog, so the touch panel becomes the "Key PIN, then touch ·
//! Windows asks" step with Deny as the only control.

use std::collections::VecDeque;

use iced::widget::{column, container, row, span};
use iced::{Alignment, Element, Length};
use pvault_native::ipc::prompt_ui::{self, UiAction, UiAnswer};
use pvault_native::ipc::{
    FingerprintState, PairStage, Prompt, PromptAnswer, PromptKind, PromptUnlockMethod, Request,
    SettingChange,
};
use pvault_ui::blocks::{
    attempts_hint, attention_panel, kv_mono, kv_text, plain_title, rich_title, scope_line,
};
use pvault_ui::daemon_text::{
    batch_count, batch_joined, batch_rows, capitalise, keyring_access, keyring_parts,
    keyring_verb_counted, program_name, requester_kind, split_unverified,
};
use pvault_ui::v3_prompts as v3;
use pvault_ui::widget::{self as ui, ButtonSize};
use pvault_ui::{ButtonKind, Icon, Tone, color, fonts, icons, layout, size, space};

use crate::ipc::{Effect, Outcome};
use crate::secret_input::SecretInput;

/// Untrusted text for display (P3B-14).
fn c(s: &str) -> String {
    pvault_native::ipc::text::clean(s)
}

/// The PIN field's id (focused when a PIN prompt opens).
pub const PIN_INPUT: &str = "prompt-pin";
/// The optional quick-unlock PIN under a master-password confirmation (`offer_quick_pin`).
pub const QUICK_PIN_INPUT: &str = "prompt-quick-pin";
/// The daemon's floor for a quick-unlock PIN (D60); it may ask for more and says why.
const MIN_QUICK_PIN: usize = 4;

/// Label width of the who/what grid in prompts (the design's 72 px).
const KV_LABEL: f32 = 72.0;

/// D65: the pairing code's length (the extension shows 6 Crockford base32 characters).
pub const PAIR_CODE_LEN: usize = 6;

/// D65: the pairing code as typed, tidied for the field: ASCII letters and digits only (a pasted
/// `ABC-123` works), upper case, at most [`PAIR_CODE_LEN`]. The daemon normalises it again
/// (case, Crockford look-alikes) and compares.
pub fn pair_code(typed: &str) -> String {
    typed
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_uppercase())
        .take(PAIR_CODE_LEN)
        .collect()
}

/// D65: the pairing prompt that takes the code ([`PairStage::EnterCode`]).
fn takes_pair_code(kind: &PromptKind) -> bool {
    matches!(
        kind,
        PromptKind::PairBrowser {
            stage: PairStage::EnterCode,
            ..
        }
    )
}

struct Open {
    prompt: Prompt,
    /// ms since the epoch when it arrived (for the countdown).
    received_ms: i64,
    pin: SecretInput,
    /// The optional quick-unlock PIN of a master-password confirmation that offers one.
    quick_pin: SecretInput,
    /// "I understand, ask for the PIN" is ticked (low PIN retries).
    understood: bool,
    /// The answer that was sent; waiting for the daemon to close the prompt (the working state).
    sent: Option<UiAnswer>,
    error: Option<String>,
    /// The daemon was told this content is on screen ([`Request::PromptShown`], D62).
    confirmed: bool,
    /// The daemon changed it in place (D62: more requests joined).
    updated: bool,
    /// A keyring approval's access text before the last change in place (display only: marks
    /// the rows that joined).
    before: Option<String>,
    /// D66's verify prompt: the way the user types in now.
    method: PromptUnlockMethod,
}

/// The way a D66 verify prompt starts in: what the daemon offers.
fn offered_method(kind: &PromptKind) -> PromptUnlockMethod {
    match kind {
        PromptKind::VerifyUser { method, .. } => *method,
        _ => PromptUnlockMethod::MasterPassword,
    }
}

impl Open {
    fn answered(&self) -> bool {
        self.sent.is_some()
    }
}

/// Prompts answered with a typed secret (PIN, master password): the shared rule.
fn takes_secret(kind: &PromptKind) -> bool {
    prompt_ui::takes_secret(kind)
}

/// The clickable controls a prompt offers, by the action they send. A prompt a click can't
/// approve (a key touch approves it, D46 / TM-R40) only offers a way out: it never has a
/// [`UiAction::Primary`] control. The view draws exactly these.
fn controls(kind: &PromptKind) -> &'static [UiAction] {
    match kind {
        // D65: the pairing's touch, its code-2 stage (v2.2), or a stage this window doesn't
        // know: Cancel only.
        PromptKind::TouchSecurityKey { .. }
        | PromptKind::PairBrowser {
            stage: PairStage::Touch | PairStage::ShowCode | PairStage::Unknown,
            ..
        } => &[UiAction::Cancel],
        k if prompt_ui::touch_only(k) => &[UiAction::Deny],
        PromptKind::ConfirmFingerprint { .. } => &[UiAction::Deny, UiAction::Primary],
        _ => &[UiAction::Cancel, UiAction::Primary],
    }
}

/// Whether `kind` offers a control for `action`.
fn offers(kind: &PromptKind, action: UiAction) -> bool {
    controls(kind).contains(&action)
}

/// How long Enter is ignored after a prompt replaces a stopped pairing's note.
pub const ENTER_GUARD: std::time::Duration = std::time::Duration::from_millis(600);

/// How a browser pairing prompt ended without success, as far as this window knows
/// (`L-Prompts2` 9). Never "refused" or "no match": the daemon doesn't tell a UI why a pairing
/// stopped, so this says only what the window saw itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairEnd {
    /// The prompt's own countdown ran out unanswered.
    TimedOut,
    /// The user cancelled or denied it here, or the daemon closed the code step before it was
    /// answered (the browser gave up, the vault locked).
    Cancelled,
}

/// A pairing that stopped, shown in place of the prompt until dismissed or until the next prompt.
#[derive(Debug, Clone)]
struct Ended {
    label: String,
    pairing_short: String,
    end: PairEnd,
}

/// The queue.
#[derive(Default)]
pub struct Prompts {
    queue: VecDeque<Open>,
    /// L-Prompts2 9: the pairing that just stopped (shown only while nothing else waits).
    ended: Option<Ended>,
    /// When a prompt last replaced a stopped pairing's note: the note invites Enter, so an Enter
    /// meant for it must not land on the new prompt (review: a stray "It matches").
    note_replaced_at: Option<std::time::Instant>,
    /// The last time seen (push / expire), for "its time ran out" on a close.
    now_ms: i64,
}

/// L-Prompts2 9: how a pairing prompt that is going away ended, as far as this window knows.
/// `by_timer`: this window's own countdown removed it. Only these count; a close this window
/// can't explain (after a touch, at code 2: usually the next step or success) says nothing.
fn pair_end(o: &Open, now_ms: i64, by_timer: bool) -> Option<PairEnd> {
    let PromptKind::PairBrowser { stage, .. } = &o.prompt.kind else {
        return None;
    };
    match o.sent {
        Some(UiAnswer::Cancel | UiAnswer::Deny) => Some(PairEnd::Cancelled),
        Some(_) => None,
        None if by_timer => Some(PairEnd::TimedOut),
        // The daemon closed it as its countdown reached 0 (its own deadline).
        None if now_ms - o.received_ms >= i64::from(o.prompt.timeout_seconds) * 1000 - 1000 => {
            Some(PairEnd::TimedOut)
        }
        // The code step closed unanswered: nothing goes on from there without a code typed here.
        None if *stage == PairStage::EnterCode => Some(PairEnd::Cancelled),
        None => None,
    }
}

impl Ended {
    fn of(o: &Open, end: PairEnd) -> Option<Self> {
        let PromptKind::PairBrowser {
            label,
            pairing_short,
            ..
        } = &o.prompt.kind
        else {
            return None;
        };
        Some(Self {
            label: c(pvault_native::ipc::text::pair_label(label)
                .unwrap_or(pvault_native::ipc::text::PAIR_LABEL_UNKNOWN)),
            pairing_short: c(pairing_short),
            end,
        })
    }
}

/// Prompt messages.
#[derive(Debug, Clone)]
pub enum Msg {
    /// PIN typed.
    Pin(SecretInput),
    /// The optional quick-unlock PIN typed (a master-password confirmation that offers it).
    QuickPin(SecretInput),
    /// "I understand, ask for the PIN" ticked or unticked.
    Understood(bool),
    /// Enter / Continue / Approve.
    Primary,
    /// No / Deny / Abort.
    Deny,
    /// Esc / Cancel the operation.
    Cancel,
    /// The daemon answered our answer.
    Answered(u64, Outcome),
    /// The daemon answered a [`Request::PromptShown`] (nothing to do).
    Shown,
    /// D66: the verify prompt's other way in (PIN ⇄ master password).
    ToggleMethod,
}

impl Prompts {
    /// Drops a stopped pairing's note (the vault locked: it would otherwise sit over the unlock
    /// screen).
    /// Whether Enter is ignored now: for [`ENTER_GUARD`] after a prompt replaced a stopped
    /// pairing's note (the same idea as the overlay's input guard).
    pub fn enter_guarded(&self) -> bool {
        self.note_replaced_at
            .is_some_and(|t| t.elapsed() < ENTER_GUARD)
    }

    pub fn forget_ended(&mut self) {
        self.ended = None;
    }

    /// Whether a prompt (or a stopped pairing's note) is showing.
    pub fn is_open(&self) -> bool {
        !self.queue.is_empty() || self.ended.is_some()
    }

    /// L-Prompts2 9: how the pairing that just stopped ended, while its note shows.
    #[cfg(test)]
    pub fn pair_ended(&self) -> Option<PairEnd> {
        self.ended.as_ref().map(|e| e.end)
    }

    /// The current prompt's id.
    pub fn current_id(&self) -> Option<u64> {
        self.queue.front().map(|o| o.prompt.prompt_id)
    }

    /// Number queued.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.queue.len()
    }

    /// A new prompt from the daemon. Focuses the PIN field if it is the visible one. A prompt
    /// already queued (same id) is updated in place (D62: a Secret Service approval that grows).
    pub fn push(&mut self, prompt: Prompt, now_ms: i64) -> Effect<Msg> {
        // D61: the unlock prompt belongs in the daemon's prompt window only (the daemon never
        // routes it here); the window unlocks on its own unlock screen.
        if matches!(prompt.kind, PromptKind::UnlockVault { .. }) {
            return Effect::None;
        }
        self.now_ms = now_ms;
        // A new prompt replaces a stopped pairing's note (a new attempt, or something else).
        if self.ended.take().is_some() {
            self.note_replaced_at = Some(std::time::Instant::now());
        }
        if let Some(o) = self
            .queue
            .iter_mut()
            .find(|o| o.prompt.prompt_id == prompt.prompt_id)
        {
            // Only the key or fingerprint note changed: nothing new to show or confirm.
            if prompt_ui::only_notes_changed(&o.prompt, &prompt) {
                o.prompt = prompt;
                return Effect::None;
            }
            if let (
                PromptKind::ApproveSecretAccess { item_title, .. },
                PromptKind::ApproveSecretAccess { .. },
            ) = (&o.prompt.kind, &prompt.kind)
            {
                o.before = Some(c(item_title));
            }
            o.prompt = prompt;
            o.confirmed = false;
            o.updated = true;
            return self.confirm_front();
        }
        let pin = takes_secret(&prompt.kind);
        let method = offered_method(&prompt.kind);
        self.queue.push_back(Open {
            method,
            prompt,
            received_ms: now_ms,
            pin: SecretInput::default(),
            quick_pin: SecretInput::default(),
            understood: false,
            sent: None,
            error: None,
            confirmed: false,
            updated: false,
            before: None,
        });
        let focus = if pin && self.queue.len() == 1 {
            Effect::Focus(PIN_INPUT)
        } else {
            Effect::None
        };
        focus.and(self.confirm_front())
    }

    /// Tells the daemon what the visible prompt shows, once per content: only the kinds of
    /// [`prompt_ui::confirms_shown`], the exact `kind` rendered, and only the front one (prompts
    /// queued behind it aren't on screen). A batch covers what joined it only once a UI confirmed
    /// showing it (D62), and the fingerprint reader starts only then (D114).
    fn confirm_front(&mut self) -> Effect<Msg> {
        let Some(o) = self.queue.front_mut() else {
            return Effect::None;
        };
        if o.confirmed || !prompt_ui::confirms_shown(&o.prompt.kind) {
            return Effect::None;
        }
        o.confirmed = true;
        Effect::call(
            Request::PromptShown {
                prompt_id: o.prompt.prompt_id,
                kind: o.prompt.kind.clone(),
            },
            |_| Msg::Shown,
        )
    }

    /// The daemon closed a prompt (answered anywhere, cancelled, timed out).
    pub fn close(&mut self, prompt_id: u64) -> Effect<Msg> {
        let was_front = self.current_id() == Some(prompt_id);
        let now = self.now_ms;
        let ended = self
            .queue
            .iter()
            .find(|o| o.prompt.prompt_id == prompt_id)
            .and_then(|o| pair_end(o, now, false).and_then(|e| Ended::of(o, e)));
        self.queue.retain(|o| o.prompt.prompt_id != prompt_id);
        self.note_ended(ended);
        self.focus_front(was_front).and(self.confirm_front())
    }

    /// Drops prompts past their timeout (the daemon gives up too).
    pub fn expire(&mut self, now_ms: i64) -> Effect<Msg> {
        self.now_ms = now_ms;
        let mut ended = None;
        self.queue.retain(|o| {
            let gone = prompt_ui::expired(o.prompt.timeout_seconds, now_ms - o.received_ms);
            if gone && let Some(e) = pair_end(o, now_ms, true).and_then(|e| Ended::of(o, e)) {
                ended = Some(e);
            }
            !gone
        });
        self.note_ended(ended);
        self.confirm_front()
    }

    /// L-Prompts2 9: keeps a stopped pairing's note, only when nothing else waits (a note behind
    /// other prompts would show up late, out of context).
    fn note_ended(&mut self, ended: Option<Ended>) {
        if ended.is_some() && self.queue.is_empty() {
            self.ended = ended;
        }
    }

    /// Drops everything (connection lost).
    pub fn clear(&mut self) {
        self.queue.clear();
        self.ended = None;
    }

    fn focus_front(&self, was_front: bool) -> Effect<Msg> {
        match self.queue.front() {
            Some(o) if was_front && takes_secret(&o.prompt.kind) => Effect::Focus(PIN_INPUT),
            _ => Effect::None,
        }
    }

    /// Handles a message for the visible prompt.
    pub fn update(&mut self, msg: Msg) -> Effect<Msg> {
        if matches!(msg, Msg::Shown) {
            return Effect::None;
        }
        if let Msg::Answered(id, outcome) = msg {
            if let Err(e) = outcome {
                // The prompt is gone (answered elsewhere / timed out) or the daemon refused.
                if let Some(o) = self.queue.iter_mut().find(|o| o.prompt.prompt_id == id) {
                    o.sent = None;
                    o.error = Some(e.text());
                }
                if e.code == Some(pvault_native::ipc::ErrorCode::NotFound) {
                    return self.close(id);
                }
            }
            return Effect::None;
        }
        let Some(open) = self.queue.front_mut() else {
            // A stopped pairing's note: any way out (Esc, Enter, Close) only dismisses it.
            if matches!(msg, Msg::Primary | Msg::Deny | Msg::Cancel) {
                self.ended = None;
            }
            return Effect::None;
        };
        let id = open.prompt.prompt_id;
        let action = match msg {
            Msg::Pin(p) => {
                // D65: the pairing code field keeps letters and digits only, 6 at most.
                open.pin = if takes_pair_code(&open.prompt.kind) {
                    SecretInput::new(pair_code(p.expose()))
                } else {
                    p
                };
                return Effect::None;
            }
            Msg::QuickPin(p) => {
                if !open.answered() {
                    open.quick_pin = p;
                }
                return Effect::None;
            }
            Msg::Understood(yes) => {
                if !open.answered() {
                    open.understood = yes;
                }
                return Effect::None;
            }
            Msg::ToggleMethod => {
                // D66: the PIN only while the daemon offers it; the other field starts empty.
                if open.answered() {
                    return Effect::None;
                }
                let PromptKind::VerifyUser { method, .. } = open.prompt.kind else {
                    return Effect::None;
                };
                open.method = match open.method {
                    PromptUnlockMethod::QuickUnlockPin => PromptUnlockMethod::MasterPassword,
                    PromptUnlockMethod::MasterPassword
                        if method == PromptUnlockMethod::QuickUnlockPin =>
                    {
                        PromptUnlockMethod::QuickUnlockPin
                    }
                    PromptUnlockMethod::MasterPassword => return Effect::None,
                };
                open.pin = SecretInput::default();
                return Effect::Focus(PIN_INPUT);
            }
            Msg::Primary => UiAction::Primary,
            Msg::Deny => UiAction::Deny,
            Msg::Cancel => UiAction::Cancel,
            Msg::Answered(..) | Msg::Shown => return Effect::None,
        };
        if open.answered() {
            return Effect::None;
        }
        // Low PIN retries: "Continue" needs the box ticked first. Enter on the unticked box ticks
        // it (so the keyboard can get there); it never continues in the same press.
        if action == UiAction::Primary
            && matches!(open.prompt.kind, PromptKind::PinRetriesLow { .. })
            && !open.understood
        {
            open.understood = true;
            return Effect::None;
        }
        // D65: an incomplete code isn't sent (it would cost one of the three attempts).
        if action == UiAction::Primary
            && takes_pair_code(&open.prompt.kind)
            && open.pin.expose().chars().count() != PAIR_CODE_LEN
        {
            return Effect::None;
        }
        // The same rules as the prompt overlay (pvault-native `prompt_ui`): a click never
        // approves a touch prompt (D46, TM-R40).
        let ui_answer = prompt_ui::answer_for(&open.prompt.kind, action);
        let answer = match ui_answer {
            UiAnswer::Secret => {
                if open.pin.is_empty() {
                    return Effect::None;
                }
                // A quick-unlock PIN under the master password: optional, checked for length here
                // (the daemon checks again and may want more).
                let quick = offers_quick_pin(&open.prompt.kind) && !open.quick_pin.is_empty();
                if quick && open.quick_pin.expose().chars().count() < MIN_QUICK_PIN {
                    open.error = Some(format!(
                        "The quick-unlock PIN needs at least {MIN_QUICK_PIN} characters, or leave \
                         it empty."
                    ));
                    return Effect::None;
                }
                let secret = open.pin.to_field();
                open.pin = SecretInput::default();
                let quick_unlock_pin = quick.then(|| open.quick_pin.to_field());
                open.quick_pin = SecretInput::default();
                if offers_quick_pin(&open.prompt.kind) {
                    PromptAnswer::Unlock {
                        method: PromptUnlockMethod::MasterPassword,
                        secret,
                        quick_unlock_pin,
                    }
                } else if matches!(open.prompt.kind, PromptKind::VerifyUser { .. }) {
                    // D66: the verify prompt says which credential it is.
                    PromptAnswer::Unlock {
                        method: open.method,
                        secret,
                        quick_unlock_pin: None,
                    }
                } else {
                    PromptAnswer::Secret(secret)
                }
            }
            UiAnswer::Nothing => return Effect::None,
            UiAnswer::Approve => PromptAnswer::Approve,
            UiAnswer::Deny => PromptAnswer::Deny,
            UiAnswer::Cancel => PromptAnswer::Cancel,
        };
        open.sent = Some(ui_answer);
        open.error = None;
        Effect::call(
            Request::AnswerPrompt {
                prompt_id: id,
                answer,
            },
            move |o| Msg::Answered(id, o),
        )
    }

    /// The prompt dialog, complete (440 px, its own frame and footer): the app puts it over the
    /// window on the scrim ([`pvault_ui::widget::modal`]).
    pub fn view(&self, now_ms: i64) -> Option<Element<'_, Msg>> {
        let Some(open) = self.queue.front() else {
            return self.ended.as_ref().map(ended_view);
        };
        let kind = &open.prompt.kind;
        if let Some(sent) = open.sent {
            return Some(working(kind, sent, now_ms));
        }
        let left = prompt_ui::seconds_left(open.prompt.timeout_seconds, now_ms - open.received_ms);
        let mut footer = ui::queue_footer(
            Some(u64::try_from(left).unwrap_or(0)),
            self.queue.len().saturating_sub(1),
        );
        // L-Prompts2 6–8: a pairing is refused when its time runs out.
        if matches!(kind, PromptKind::PairBrowser { .. }) {
            footer.left = v3::expires_line(left);
        }
        let (head, mut body) = waiting(open);
        // An approval that belongs in the prompt overlay, here only because the overlay couldn't
        // open: say why.
        if let Some(why) = &open.prompt.fallback_reason {
            body = body.push(ui::banner(
                Tone::Info,
                "",
                prompt_ui::fallback_note(why),
                None,
            ));
        }
        if open.prompt.key_missing {
            body = body.push(ui::banner(
                Tone::Attention,
                "",
                prompt_ui::KEY_MISSING_NOTE,
                None,
            ));
        }
        if let Some(note) = prompt_ui::fingerprint_note(open.prompt.fingerprint) {
            let tone = match open.prompt.fingerprint {
                Some(FingerprintState::Ready) => Tone::Info,
                _ => Tone::Attention,
            };
            body = body.push(ui::banner(tone, "", note, None));
        }
        if let Some(e) = &open.error {
            body = body.push(ui::banner(Tone::Danger, "", e.as_str(), None));
        }
        body = body.push(actions(open, platform_asks_pin()));
        Some(ui::dialog_shell(
            head,
            body.spacing(space::L).into(),
            Some(footer),
            false,
        ))
    }
}

// --- the waiting state ---------------------------------------------------------------------------

/// The header and body (without the actions) of the prompt waiting for the user.
fn waiting(open: &Open) -> (Element<'_, Msg>, iced::widget::Column<'_, Msg>) {
    let enabled = !open.answered();
    match &open.prompt.kind {
        PromptKind::SecurityKeyPin {
            attempts_left,
            purpose,
        } => {
            let mut body = column![];
            if let Some(p) = purpose {
                // Which key: the touch that follows is for this (a key add asks twice, for the
                // new key and then for one already on the account).
                body = body.push(ui::small(format!("For: {}", c(p))).color(color::text()));
            }
            (
                header(
                    context_line("security key · PIN"),
                    plain_title("Enter your security key's PIN", false),
                ),
                body.push(secret_field(
                    "Key PIN",
                    &open.pin,
                    enabled,
                    attempts_left.map(attempts_hint),
                )),
            )
        }
        PromptKind::PinRetriesLow { attempts_left } => {
            let n = *attempts_left;
            (
                header(
                    context_line("security key · PIN"),
                    plain_title(
                        format!(
                            "Only {n} PIN attempt{} left on this key",
                            if n == 1 { "" } else { "s" }
                        ),
                        false,
                    ),
                ),
                column![
                    attention_panel(vec![
                        span("If the PIN blocks, the key must be reset, which "),
                        span("wipes every credential on it")
                            .font(fonts::ui_bold())
                            .color(color::attention()),
                        span(
                            ", including this vault's. If you're not sure of the PIN, cancel and \
                             check it first."
                        ),
                    ]),
                    pvault_ui::blocks::check(
                        "I understand, ask for the PIN",
                        open.understood,
                        enabled.then_some(Msg::Understood),
                    ),
                ],
            )
        }
        PromptKind::TouchSecurityKey {
            purpose,
            several_keys,
        } => {
            let purpose = c(purpose);
            let short = is_short(&purpose);
            let ctx = if short {
                format!("{purpose} · security key")
            } else {
                "security key".to_owned()
            };
            let mut body = column![];
            if !short {
                body = body.push(ui::small(format!("For: {purpose}")).color(color::text_muted()));
            }
            body = body.push(
                row![
                    ui::touch_ring(layout::TOUCH_RING, true),
                    column![
                        ui::small("The key's light is blinking. Tap its contact.")
                            .color(color::text()),
                        ui::waiting_status("Waiting for touch"),
                    ]
                    .spacing(space::XS),
                ]
                .spacing(18)
                .align_y(Alignment::Center),
            );
            if *several_keys {
                body = body.push(
                    ui::caption(
                        "More than one key is plugged in: all of them blink. Touch the key this \
                         is for; it then blinks again, touch it a second time.",
                    )
                    .color(color::text_muted()),
                );
            }
            (
                header(
                    context_line(ctx),
                    plain_title("Touch your security key", false),
                ),
                body,
            )
        }
        PromptKind::ConfirmFingerprint { fingerprint, model } => {
            let model_line: Element<'_, Msg> = match model {
                Some(m) => pvault_ui::text(c(m))
                    .size(size::SUBTITLE)
                    .font(fonts::ui_medium())
                    .into(),
                None => ui::muted("Model not reported by the server").into(),
            };
            (
                header(
                    context_line("new security key · check"),
                    plain_title("Is this the key in your hand?", false),
                ),
                column![
                    container(
                        column![
                            ui::caption("Registered key"),
                            model_line,
                            ui::secret_text(&c(fingerprint), 22.0),
                        ]
                        .spacing(10),
                    )
                    .padding(space::L)
                    .width(Length::Fill)
                    .style(pvault_ui::style::sunken),
                    ui::small(
                        "The model must match the key you just touched. If you touched a \
                         different key, or none at all, abort: someone else may have answered."
                    )
                    .color(color::text_muted()),
                ],
            )
        }
        PromptKind::ApproveSshUse {
            key_name,
            client,
            fingerprint,
            purpose,
            forwarded,
            once_per_unlock,
        } => {
            let client = c(client);
            let ctx = if *forwarded {
                "ssh-agent · forwarded"
            } else {
                "ssh-agent"
            };
            let title = rich_title(
                vec![
                    (program_name(&client), true),
                    (" wants to sign with ".into(), false),
                    (c(key_name), true),
                ],
                false,
            );
            let mut rows = vec![
                ("Program", kv_mono(client)),
                ("Key", kv_mono(c(fingerprint))),
            ];
            if !purpose.is_empty() {
                rows.push(("For", kv_mono(c(purpose))));
            }
            rows.push((
                "Scope",
                scope_line(if *once_per_unlock {
                    ("Until the vault locks", " · set on this key")
                } else {
                    ("Once", " · every signature asks again")
                }),
            ));
            let mut body = column![ui::kv_grid(KV_LABEL, rows)];
            if *forwarded {
                body = body.push(ui::banner(
                    Tone::Attention,
                    "Forwarded agent.",
                    "This request came through a forwarded connection, from another machine.",
                    None,
                ));
            }
            (header(context_line(ctx), title), body)
        }
        PromptKind::ApproveSecretAccess { app, item_title } => {
            let app = c(app);
            let access = c(item_title);
            let (name, why) = split_unverified(&app);
            let title = rich_title(
                vec![
                    (program_name(name), true),
                    (keyring_verb_counted(&access), false),
                ],
                false,
            );
            // L-Prompts2 3–5 (D62): every item on its own row, what joined marked. What changes
            // the meaning of the one touch (unverified program, more requests joined, the scope:
            // D63 remembered or why not) comes before the rows (security review: a long list
            // must not push it out of sight in a small window).
            let items = batch_rows(&access);
            let joined = batch_joined(open.before.as_deref(), &items);
            let mut body = column![];
            if let Some(why) = why {
                body = body.push(ui::banner(
                    Tone::Attention,
                    "Unverified program.",
                    format!("{why}. Touch only if you started it yourself."),
                    None,
                ));
            }
            if open.updated {
                body = body.push(ui::banner(Tone::Attention, "", v3::JOINED_NOTE, None));
            }
            if let (_, Some(scope)) = keyring_parts(&access) {
                body = body.push(ui::caption(capitalise(scope)));
            }
            body = body
                .push(ui::kv_grid(
                    KV_LABEL,
                    vec![("Program", kv_mono(name.to_owned()))],
                ))
                .push(v3::batch_block(
                    &items,
                    &joined,
                    keyring_access(&access) == "several",
                ));
            (
                header(
                    context_line(format!(
                        "keyring · {}",
                        v3::access_count(keyring_access(&access), batch_count(&access))
                    )),
                    title,
                ),
                body,
            )
        }
        PromptKind::ApproveRelease {
            what,
            item_title,
            requester,
        } => {
            let requester = c(requester);
            let kind_word = requester_kind(&requester);
            let mut parts = vec![(
                capitalise(&match &kind_word {
                    Some(k) => format!("a {k}"),
                    None => "a program".to_owned(),
                }),
                false,
            )];
            parts.push((format!(" wants {}", c(what)), false));
            if !item_title.is_empty() {
                parts.push((format!(" of {}", c(item_title)), false));
            }
            let mut rows = vec![("Asked by", kv_mono(requester))];
            if !item_title.is_empty() {
                rows.push(("Item", kv_text(c(item_title))));
            }
            rows.push(("Scope", scope_line(("Once", " · every request asks again"))));
            (
                header(
                    context_line(kind_word.unwrap_or_else(|| "secret release".into())),
                    rich_title(parts, false),
                ),
                column![
                    ui::small(
                        "It didn't unlock the vault. Touch the key only if you asked for this \
                         yourself."
                    )
                    .color(color::text_muted()),
                    ui::kv_grid(KV_LABEL, rows),
                ],
            )
        }
        PromptKind::Reauthenticate { item_title } => (
            header(
                row![
                    icons::icon(Icon::Lock, 12.0, color::text_muted()),
                    ui::mono_caption(format!("sensitive · {}", c(item_title)))
                ]
                .spacing(6)
                .align_y(Alignment::Center)
                .into(),
                plain_title("Enter your master password", false),
            ),
            column![secret_field(
                "Master password",
                &open.pin,
                enabled,
                Some(ui::caption("Asked every time for items marked sensitive.").into()),
            )],
        ),
        // L-Prompts2 14: the daemon sends only what it confirms, as a phrase after "to", and, for
        // a loosening, each loosened setting from → to (nothing drawn when there are none).
        PromptKind::ConfirmMasterPassword {
            purpose,
            changes,
            offer_quick_pin,
            quick_pin_survives_restart,
        } => {
            let mut body = column![];
            if let Some(block) = v3::changes_block(&change_rows(changes)) {
                body = body.push(block);
            }
            body = body.push(secret_field("Master password", &open.pin, enabled, None));
            if *offer_quick_pin {
                body = body.push(quick_pin_field(
                    &open.quick_pin,
                    enabled,
                    *quick_pin_survives_restart,
                ));
            }
            (
                header(
                    context_line("master password"),
                    plain_title(format!("Confirm to {}", c(purpose)), false),
                ),
                body,
            )
        }
        PromptKind::ConfirmRestore {
            server_seq,
            device_seq,
            restored_at_ms,
            backup_ts_ms,
        } => {
            let lost = device_seq.saturating_sub(*server_seq);
            let mut rows = Vec::new();
            if let Some(t) = backup_ts_ms {
                rows.push(("Backup", kv_text(crate::widgets::fmt_time(*t))));
            }
            if let Some(t) = restored_at_ms {
                rows.push(("Restored", kv_text(crate::widgets::fmt_time(*t))));
            }
            let mut body = column![ui::banner(
                Tone::Attention,
                format!("{lost} account changes are lost."),
                format!(
                    "The server is at account change {server_seq}; this device saw {device_seq}. \
                     Changes made after the backup are gone."
                ),
                None,
            )];
            if !rows.is_empty() {
                body = body.push(ui::kv_grid(KV_LABEL, rows));
            }
            body = body.push(secret_field(
                "Type RESTORE to go on",
                &open.pin,
                enabled,
                None,
            ));
            (
                header(
                    context_line("server restore"),
                    plain_title("Acknowledge the server restore", false),
                ),
                body,
            )
        }
        // Never queued here ([`Prompts::push`]).
        PromptKind::UnlockVault { .. } => (
            header(
                context_line("locked"),
                plain_title("Unlock in the prompt window", false),
            ),
            column![],
        ),
        PromptKind::PairBrowser { .. } => pair_browser(open, enabled),
        PromptKind::VerifyUser { .. } => verify_user(open, enabled),
    }
}

/// D66, `L-Prompts2` 10–13: the verify prompt. What it confirms, the PIN or master-password field
/// with its hint line ("Wrong PIN · 3 tries left, then the master password"), and, once the PIN
/// isn't accepted any more, the daemon's reason as an attention banner under "Enter your master
/// password". The other way in is on the field's label line ([`v3::field_head`]).
fn verify_user(open: &Open, enabled: bool) -> (Element<'_, Msg>, iced::widget::Column<'_, Msg>) {
    let PromptKind::VerifyUser {
        purpose,
        attempts_left,
        error,
        ..
    } = &open.prompt.kind
    else {
        return (context_line(""), column![]);
    };
    let pin_mode = open.method == PromptUnlockMethod::QuickUnlockPin;
    let pin_gone = v3::verify_pin_gone(!pin_mode, error.as_deref());
    let hint = v3::verify_hint(pin_mode, error.as_deref(), *attempts_left);
    let danger = hint.as_ref().is_some_and(|h| h.1);
    let mut field = column![
        v3::field_head(
            if pin_mode {
                "Quick-unlock PIN"
            } else {
                "Master password"
            },
            verify_alt(open),
        ),
        masked_input(&open.pin, enabled, danger),
    ]
    .spacing(6);
    if let Some((h, d)) = hint {
        field = field.push(v3::hint_line(h, d));
    }
    let mut body = column![ui::small(format!("To {}.", c(purpose))).color(color::text_muted())];
    if pin_gone && let Some(e) = error {
        body = body.push(ui::banner(Tone::Attention, "", c(e), None));
    }
    body = body.push(field);
    (
        header(
            context_line(verify_context(open.method)),
            plain_title(
                if pin_gone {
                    "Enter your master password"
                } else {
                    "Confirm it's you"
                },
                false,
            ),
        ),
        body,
    )
}

/// D66: the verify prompt's other way in (the PIN only while the daemon offers it).
fn verify_alt(open: &Open) -> Option<Element<'_, Msg>> {
    let PromptKind::VerifyUser {
        method: offered, ..
    } = &open.prompt.kind
    else {
        return None;
    };
    let label = match (open.method, offered) {
        (PromptUnlockMethod::QuickUnlockPin, _) => "Use master password instead",
        (PromptUnlockMethod::MasterPassword, PromptUnlockMethod::QuickUnlockPin) => {
            "Use quick-unlock PIN instead"
        }
        (PromptUnlockMethod::MasterPassword, PromptUnlockMethod::MasterPassword) => return None,
    };
    Some(
        ui::link(label, (!open.answered()).then_some(Msg::ToggleMethod))
            .height(v3::FIELD_HEAD)
            .into(),
    )
}

/// D66: the verify prompt's context line.
fn verify_context(method: PromptUnlockMethod) -> &'static str {
    match method {
        PromptUnlockMethod::QuickUnlockPin => "verify · PIN",
        PromptUnlockMethod::MasterPassword => "verify · master password",
    }
}

/// L-Prompts2 14: a loosening's rows as (setting, "from → to"), cleaned (daemon text).
pub fn change_rows(changes: &[SettingChange]) -> Vec<(String, String)> {
    changes
        .iter()
        .map(|ch| (c(&ch.label), v3::change_text(&c(&ch.from), &c(&ch.to))))
        .collect()
}

/// The pairing stage's number (1 code, 2 touch, 3 code 2; 0 unknown).
fn pair_stage_no(stage: PairStage) -> u8 {
    match stage {
        PairStage::EnterCode => 1,
        PairStage::Touch => 2,
        PairStage::ShowCode => 3,
        PairStage::Unknown => 0,
    }
}

/// D65, `L-Prompts2` 6–8: the browser pairing prompt (TM-R42). The browser's label is its own
/// claim (one of the fixed `<browser> on <system>` strings, review D65D-1); the context line
/// carries the step and the pairing's short id. `EnterCode`: the code field (typed, as
/// the browser shows it), the attempts left and the daemon's error; `Touch`: what the touch approves (the
/// touch panel is in [`actions`]); `ShowCode` (v2.2): code 2 in large mono for the owner to type
/// into the browser, with the warning that only a code this app showed is real; an unknown
/// stage: a way out only.
fn pair_browser(open: &Open, enabled: bool) -> (Element<'_, Msg>, iced::widget::Column<'_, Msg>) {
    let PromptKind::PairBrowser {
        label,
        pairing_short,
        stage,
        error,
        attempts_left,
        code,
    } = &open.prompt.kind
    else {
        return (context_line(""), column![]);
    };
    // Review D65D-1: only a label from the extension's fixed set is shown.
    let label = c(pvault_native::ipc::text::pair_label(label)
        .unwrap_or(pvault_native::ipc::text::PAIR_LABEL_UNKNOWN));
    let ctx = context_line(pair_context(pairing_short, *stage));
    match stage {
        PairStage::EnterCode => {
            let mut field = column![
                ui::caption("Code from the browser"),
                code_input(&open.pin, enabled, error.is_some()),
            ]
            .spacing(6);
            if let Some(e) = error {
                field = field.push(ui::error_line(c(e)));
            }
            if *attempts_left > 0 {
                field = field.push(ui::caption(attempts_line(*attempts_left)));
            }
            field = field.push(ui::caption(v3::PAIR_CODE_HINT));
            (
                header(ctx, plain_title(format!("{label} wants to pair"), false)),
                column![
                    ui::small(
                        "Type the code shown in the browser tab, then touch your security key. \
                         Paired, it fills without a touch while the vault is unlocked. Deny if \
                         you didn't start this."
                    )
                    .color(color::text_muted()),
                    field,
                ],
            )
        }
        PairStage::Touch => (
            header(ctx, plain_title(format!("Approve pairing {label}"), false)),
            column![
                ui::small(
                    "Code matched. Paired, it fills without a touch while the vault is unlocked."
                )
                .color(color::text_muted()),
            ],
        ),
        PairStage::ShowCode => (
            header(ctx, plain_title("Type this code in your browser", false)),
            column![
                v3::big_code(&c(code.as_deref().unwrap_or(""))),
                ui::small(format!(
                    "The pairing with {label} is finished once the browser has the code."
                ))
                .color(color::text_muted()),
                ui::banner(Tone::Attention, "", v3::SHOW_CODE_NOTE, None),
            ],
        ),
        PairStage::Unknown => (
            header(
                ctx,
                plain_title("This pairing step needs a newer desktop app", false),
            ),
            column![
                ui::small("Cancel, then update Password Vault and pair again from the browser.")
                    .color(color::text_muted()),
            ],
        ),
    }
}

/// L-Prompts2 9: a pairing that stopped, with Close only (local: it answers nothing). Says what
/// this window saw, never why the daemon stopped it.
fn ended_view(e: &Ended) -> Element<'_, Msg> {
    let (title, line) = match e.end {
        PairEnd::TimedOut => (
            "Pairing timed out",
            format!("The pairing with {} ran out of time.", e.label),
        ),
        PairEnd::Cancelled => (
            "Pairing cancelled",
            format!("The pairing with {} was cancelled.", e.label),
        ),
    };
    ui::dialog_shell(
        header(
            ui::mono_caption(format!("browser pairing \u{b7} stopped \u{b7} {}", e.pairing_short))
                .color(color::danger())
                .into(),
            plain_title(title, false),
        ),
        column![
            ui::small(line).color(color::text_muted()),
            ui::small("To pair, start again from the browser. Settings \u{2192} Paired browsers lists what is paired.")
                .color(color::text_muted()),
            ui::dialog_actions(
                None,
                vec![
                    ui::button(
                        "Close",
                        ButtonKind::Secondary,
                        ButtonSize::Dialog,
                        Some("Esc"),
                        Some(Msg::Cancel),
                    )
                    .into(),
                ],
            ),
        ]
        .spacing(space::L)
        .into(),
        None,
        false,
    )
}

/// "browser pairing · 1 of 3 · 1a2b3c4d".
fn pair_context(pairing_short: &str, stage: PairStage) -> String {
    match v3::pair_step(pair_stage_no(stage)) {
        "" => format!("browser pairing · {}", c(pairing_short)),
        step => format!("browser pairing · {step} · {}", c(pairing_short)),
    }
}

/// "3 attempts left" / "1 attempt left".
pub fn attempts_line(n: u8) -> String {
    format!("{n} attempt{} left", if n == 1 { "" } else { "s" })
}

/// The pairing code field: shown in clear (the browser shows the same code; it isn't a secret
/// the owner keeps), mono, Enter submits. Not grouped as the board's `K7P2 Q7`: a space added
/// while typing moves iced's cursor before the last character.
fn code_input<'a>(value: &'a SecretInput, enabled: bool, error: bool) -> Element<'a, Msg> {
    let mut input = ui::secret_input("", value.expose(), error)
        .secure(false)
        .id(PIN_INPUT);
    if enabled {
        input = input
            .on_input(|s| Msg::Pin(SecretInput::new(s)))
            .on_submit(Msg::Primary);
    }
    input.into()
}

/// Whether this build runs on Windows, where every approval is the key's PIN and a touch in
/// Windows' own dialog (`W-Windows`, "Approval · PIN + touch"; pvault-winsvc makes no approval
/// keys).
fn platform_asks_pin() -> bool {
    cfg!(windows)
}

/// The approvals Windows' dialog answers with the key's PIN and a touch.
fn windows_pin_and_touch(kind: &PromptKind) -> bool {
    matches!(
        kind,
        PromptKind::ApproveSshUse { .. }
            | PromptKind::ApproveSecretAccess { .. }
            | PromptKind::ApproveRelease { .. }
            | PromptKind::PairBrowser {
                stage: PairStage::Touch,
                ..
            }
    )
}

/// The action row of the waiting prompt. Draws only what [`controls`] offers.
fn actions(open: &Open, windows: bool) -> Element<'_, Msg> {
    let kind = &open.prompt.kind;
    let enabled = !open.answered();
    let on = |m: Msg| enabled.then_some(m);
    if prompt_ui::touch_only(kind) {
        // The way out a click may take ([`controls`]): Deny on approvals, Cancel otherwise.
        let way_out = if offers(kind, UiAction::Deny) {
            Msg::Deny
        } else {
            Msg::Cancel
        };
        // Windows: its own dialog asks the PIN and the touch; here only a way out.
        if windows && windows_pin_and_touch(kind) {
            return v3::windows_pin_touch("Deny", on(way_out));
        }
        // A key touch approves; on screen there is only a way out.
        return match kind {
            PromptKind::PairBrowser {
                stage: PairStage::Touch,
                ..
            } => ui::touch_panel("Touch your key to approve", None, on(way_out)),
            PromptKind::TouchSecurityKey { .. } | PromptKind::PairBrowser { .. } => {
                let code2 = matches!(
                    kind,
                    PromptKind::PairBrowser {
                        stage: PairStage::ShowCode,
                        ..
                    }
                );
                ui::dialog_actions(
                    // v2.2's code-2 stage has nothing to approve here at all.
                    (!code2).then(|| ui::caption("A click can't approve this.").into()),
                    vec![
                        ui::button(
                            if code2 { "Cancel pairing" } else { "Cancel" },
                            ButtonKind::Secondary,
                            ButtonSize::Dialog,
                            Some("Esc"),
                            on(way_out),
                        )
                        .into(),
                    ],
                )
            }
            PromptKind::ApproveRelease { .. } => {
                ui::touch_panel("Touch your key to release it", None, on(way_out))
            }
            PromptKind::ApproveSecretAccess { item_title, .. } => ui::touch_panel(
                v3::touch_to_allow(batch_count(&c(item_title))),
                None,
                on(way_out),
            ),
            _ => ui::touch_panel("Touch your key to approve", None, on(way_out)),
        };
    }
    let primary_enabled = enabled
        && match kind {
            k if takes_pair_code(k) => open.pin.expose().chars().count() == PAIR_CODE_LEN,
            k if takes_secret(k) => !open.pin.is_empty(),
            PromptKind::PinRetriesLow { .. } => open.understood,
            _ => true,
        };
    let (label, pkind) = match kind {
        PromptKind::ConfirmFingerprint { .. } => ("Approve", ButtonKind::Primary),
        PromptKind::PairBrowser { .. } => ("Next", ButtonKind::Primary),
        PromptKind::ConfirmRestore { .. } => ("Acknowledge", ButtonKind::Danger),
        PromptKind::VerifyUser { .. } => ("Verify", ButtonKind::Primary),
        PromptKind::ConfirmMasterPassword { .. } => ("Confirm", ButtonKind::Primary),
        _ => ("Continue", ButtonKind::Primary),
    };
    let mut right: Vec<Element<'_, Msg>> = Vec::new();
    let mut left: Option<Element<'_, Msg>> = None;
    if offers(kind, UiAction::Deny) {
        // The fingerprint check: abort on the left, in danger outline.
        left = Some(
            ui::button(
                "This isn't my key, abort",
                ButtonKind::DangerOutline,
                ButtonSize::Dialog,
                Some("Esc"),
                on(Msg::Deny),
            )
            .into(),
        );
    }
    if offers(kind, UiAction::Cancel) {
        // D65 / D66: on the pairing and verify prompts the way out refuses.
        right.push(
            ui::button(
                if takes_pair_code(kind) || matches!(kind, PromptKind::VerifyUser { .. }) {
                    "Deny"
                } else {
                    "Cancel"
                },
                ButtonKind::Ghost,
                ButtonSize::Dialog,
                Some("Esc"),
                on(Msg::Cancel),
            )
            .into(),
        );
    }
    if offers(kind, UiAction::Primary) {
        right.push(
            ui::button(
                label,
                pkind,
                ButtonSize::Dialog,
                Some("Enter"),
                primary_enabled.then_some(Msg::Primary),
            )
            .into(),
        );
    }
    ui::dialog_actions(left, right)
}

// --- the working state ---------------------------------------------------------------------------

/// The "answered, working" dialog: shown from the moment an answer is sent until the daemon closes
/// the prompt. No controls, no footer.
fn working<'a>(kind: &PromptKind, sent: UiAnswer, now_ms: i64) -> Element<'a, Msg> {
    let (title, line) = working_text(kind, sent);
    let turn = (now_ms.rem_euclid(1000)) as f32 / 1000.0;
    ui::dialog_shell(
        header(context_line(context_word(kind)), plain_title(title, true)),
        column![
            ui::working_status(line, turn),
            container(ui::caption("No controls: nothing left for you to do."))
                .height(layout::BUTTON_DIALOG)
                .align_y(Alignment::Center),
        ]
        .spacing(space::L)
        .into(),
        None,
        true,
    )
}

/// Title and status line of the working dialog for the answer that was sent.
fn working_text(kind: &PromptKind, sent: UiAnswer) -> (&'static str, &'static str) {
    match (kind, sent) {
        (_, UiAnswer::Deny) => ("Denied", "Closing…"),
        (_, UiAnswer::Cancel | UiAnswer::Nothing) => ("Cancelled", "Closing…"),
        (PromptKind::SecurityKeyPin { .. }, _) => ("PIN sent", "Checking the PIN with the key…"),
        (PromptKind::ConfirmRestore { .. }, _) => ("Acknowledged", "Telling the server…"),
        (PromptKind::PairBrowser { .. }, _) => ("Code sent", "Checking the code…"),
        (PromptKind::VerifyUser { .. }, _) => ("Sent", "Checking…"),
        (_, UiAnswer::Secret) => ("Password sent", "Checking…"),
        (PromptKind::ConfirmFingerprint { .. }, _) => {
            ("Key confirmed", "Checking with the server…")
        }
        (PromptKind::PinRetriesLow { .. }, _) => ("Understood", "Asking for the PIN…"),
        _ => ("Sent", "Working…"),
    }
}

/// The mono context line of a prompt's working dialog.
fn context_word(kind: &PromptKind) -> String {
    match kind {
        PromptKind::SecurityKeyPin { .. } | PromptKind::PinRetriesLow { .. } => {
            "security key · PIN".into()
        }
        PromptKind::TouchSecurityKey { .. } => "security key".into(),
        PromptKind::ConfirmFingerprint { .. } => "new security key · check".into(),
        PromptKind::ApproveSshUse { .. } => "ssh-agent".into(),
        PromptKind::ApproveSecretAccess { .. } => "keyring".into(),
        PromptKind::ApproveRelease { requester, .. } => {
            requester_kind(&c(requester)).unwrap_or_else(|| "secret release".into())
        }
        PromptKind::Reauthenticate { item_title } => format!("sensitive · {}", c(item_title)),
        PromptKind::ConfirmMasterPassword { .. } => "master password".into(),
        PromptKind::ConfirmRestore { .. } => "server restore".into(),
        PromptKind::UnlockVault { .. } => "locked".into(),
        PromptKind::PairBrowser {
            pairing_short,
            stage,
            ..
        } => pair_context(pairing_short, *stage),
        PromptKind::VerifyUser { method, .. } => verify_context(*method).into(),
    }
}

// --- pieces --------------------------------------------------------------------------------------

fn context_line<'a>(s: impl Into<String>) -> Element<'a, Msg> {
    ui::mono_caption(s.into()).into()
}

/// Context line over the title, 4 px apart.
fn header<'a>(context: Element<'a, Msg>, title: Element<'a, Msg>) -> Element<'a, Msg> {
    column![context, title].spacing(space::XS).into()
}

/// A labelled 40 px masked field (PIN, master password, `RESTORE`) with an optional hint line.
fn secret_field<'a>(
    label: &'static str,
    value: &'a SecretInput,
    enabled: bool,
    hint: Option<Element<'a, Msg>>,
) -> Element<'a, Msg> {
    let mut c = column![ui::caption(label), masked_input(value, enabled, false)].spacing(6);
    if let Some(h) = hint {
        c = c.push(h);
    }
    c.into()
}

/// The optional quick-unlock PIN under a master-password confirmation (`offer_quick_pin`): the
/// master password signs in again, which ends this device's PIN, so a new one can be set here.
fn quick_pin_field(value: &SecretInput, enabled: bool, survives: bool) -> Element<'_, Msg> {
    let mut input = ui::secret_input("", value.expose(), false).id(QUICK_PIN_INPUT);
    if enabled {
        input = input
            .on_input(|s| Msg::QuickPin(SecretInput::new(s)))
            .on_submit(Msg::Primary);
    }
    column![
        v3::optional_label(if survives {
            "Quick-unlock PIN (no master password until it\u{2019}s due)"
        } else {
            "Quick-unlock PIN (no master password until reboot)"
        }),
        input,
        ui::caption(format!(
            "Your current PIN stops working after this. Type it (or a new one) to keep unlocking \
             with a PIN; at least {MIN_QUICK_PIN} characters, or leave it empty."
        )),
    ]
    .spacing(6)
    .into()
}

/// Whether `kind` is a master-password confirmation that also offers the quick-unlock PIN.
fn offers_quick_pin(kind: &PromptKind) -> bool {
    matches!(
        kind,
        PromptKind::ConfirmMasterPassword {
            offer_quick_pin: true,
            ..
        }
    )
}

/// The 40 px masked input of a prompt (focused by [`PIN_INPUT`]), danger edge on `error`.
fn masked_input(value: &SecretInput, enabled: bool, error: bool) -> Element<'_, Msg> {
    let mut input = ui::secret_input("", value.expose(), error).id(PIN_INPUT);
    if enabled {
        input = input
            .on_input(|s| Msg::Pin(SecretInput::new(s)))
            .on_submit(Msg::Primary);
    }
    input.into()
}

// --- reading the daemon's text (display only) ----------------------------------------------------

/// Whether a touch purpose fits on the context line ("sign-in", "add security key").
fn is_short(purpose: &str) -> bool {
    purpose.chars().count() <= 32
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::{UiError, ok};
    use pvault_native::ipc::{ErrorCode, Reply};

    fn prompt(id: u64, kind: PromptKind) -> Prompt {
        Prompt {
            prompt_id: id,
            kind,
            timeout_seconds: 60,
            audience: Default::default(),
            requester_pid: None,
            fallback_reason: None,
            key_missing: false,
            fingerprint: None,
        }
    }

    fn every_kind() -> Vec<PromptKind> {
        vec![
            PromptKind::SecurityKeyPin {
                attempts_left: Some(2),
                purpose: None,
            },
            PromptKind::TouchSecurityKey {
                purpose: "sign-in".into(),
                several_keys: false,
            },
            PromptKind::ApproveSshUse {
                key_name: "deploy".into(),
                client: "/usr/bin/ssh (pid 4)".into(),
                fingerprint: "SHA256:fake".into(),
                purpose: "git@example.com".into(),
                forwarded: true,
                once_per_unlock: false,
            },
            PromptKind::ApproveSecretAccess {
                app: "python3 /tmp/x.py (unverified: an interpreter)".into(),
                item_title: "read \u{201c}Example\u{201d}".into(),
            },
            PromptKind::ConfirmFingerprint {
                fingerprint: "1a2b".into(),
                model: None,
            },
            PromptKind::Reauthenticate {
                item_title: "Example Bank".into(),
            },
            PromptKind::ApproveRelease {
                what: "the password".into(),
                item_title: "Example Bank".into(),
                requester: "a command line (pid 9, /usr/bin/pv)".into(),
            },
            PromptKind::ConfirmMasterPassword {
                purpose: "turn quick unlock off".into(),
                changes: vec![],
                offer_quick_pin: false,
                quick_pin_survives_restart: false,
            },
            PromptKind::PinRetriesLow { attempts_left: 1 },
            PromptKind::ConfirmRestore {
                server_seq: 3,
                device_seq: 5,
                restored_at_ms: Some(0),
                backup_ts_ms: None,
            },
            pair(PairStage::EnterCode, None, 3),
            pair(
                PairStage::EnterCode,
                Some("That code doesn't match the one the browser shows."),
                1,
            ),
            pair(PairStage::Touch, None, 3),
            pair(PairStage::ShowCode, None, 0),
            pair(PairStage::Unknown, None, 3),
            verify(
                PromptUnlockMethod::QuickUnlockPin,
                Some(4),
                Some("Wrong PIN."),
            ),
            verify(PromptUnlockMethod::MasterPassword, None, None),
        ]
    }

    fn verify(
        method: PromptUnlockMethod,
        attempts_left: Option<u32>,
        error: Option<&str>,
    ) -> PromptKind {
        PromptKind::VerifyUser {
            purpose: "sign in to pk.test with a passkey".into(),
            method,
            attempts_left,
            error: error.map(str::to_owned),
        }
    }

    fn unlock_answer(e: &Effect<Msg>) -> (u64, PromptUnlockMethod, Vec<u8>) {
        match e.request_list().as_slice() {
            [
                Request::AnswerPrompt {
                    prompt_id,
                    answer:
                        PromptAnswer::Unlock {
                            method,
                            secret,
                            quick_unlock_pin: None,
                        },
                },
            ] => (*prompt_id, *method, secret.expose().to_vec()),
            other => panic!("unexpected {other:?}"),
        }
    }

    /// D66: the verify prompt sends the PIN (or, switched, the master password) as an `Unlock`
    /// answer naming it, once, and wipes the field; the PIN only while the daemon offers it; Esc
    /// cancels; a wrong answer comes back as a new prompt that starts in the offered way.
    #[test]
    fn verify_prompt_pin_or_master_password() {
        let mut p = Prompts::default();
        let e = p.push(
            prompt(4, verify(PromptUnlockMethod::QuickUnlockPin, Some(5), None)),
            0,
        );
        // Focused, and confirmed as on screen: the fingerprint reader starts on that (D114).
        let Effect::Batch(parts) = &e else {
            panic!("focus and confirm")
        };
        assert!(matches!(parts[0], Effect::Focus(PIN_INPUT)));
        assert!(matches!(
            e.request_list()[..],
            [Request::PromptShown { prompt_id: 4, .. }]
        ));
        assert!(p.update(Msg::Primary).requests().is_empty(), "empty");
        p.update(Msg::Pin(SecretInput::new("4711".into())));
        let (id, method, secret) = unlock_answer(&p.update(Msg::Primary));
        assert_eq!((id, method), (4, PromptUnlockMethod::QuickUnlockPin));
        assert_eq!(secret, b"4711");
        assert!(p.queue[0].pin.is_empty(), "wiped once sent");
        assert!(
            p.update(Msg::Primary).requests().is_empty(),
            "no double answer"
        );
        assert!(
            p.update(Msg::ToggleMethod).requests().is_empty()
                && p.queue[0].method == PromptUnlockMethod::QuickUnlockPin,
            "no switch while working"
        );
        p.close(4);

        // Wrong PIN: a new prompt; switch to the master password and back.
        p.push(
            prompt(
                5,
                verify(
                    PromptUnlockMethod::QuickUnlockPin,
                    Some(4),
                    Some("Wrong PIN."),
                ),
            ),
            0,
        );
        assert!(p.view(1_000).is_some());
        p.update(Msg::Pin(SecretInput::new("47".into())));
        assert!(matches!(
            p.update(Msg::ToggleMethod),
            Effect::Focus(PIN_INPUT)
        ));
        assert_eq!(p.queue[0].method, PromptUnlockMethod::MasterPassword);
        assert!(p.queue[0].pin.is_empty(), "the other field starts empty");
        p.update(Msg::ToggleMethod);
        assert_eq!(p.queue[0].method, PromptUnlockMethod::QuickUnlockPin);
        p.update(Msg::ToggleMethod);
        p.update(Msg::Pin(SecretInput::new("synthetic mp".into())));
        let (_, method, secret) = unlock_answer(&p.update(Msg::Primary));
        assert_eq!(method, PromptUnlockMethod::MasterPassword);
        assert_eq!(secret, b"synthetic mp");
        p.close(5);

        // Only the master password: no way to the PIN; Esc cancels.
        p.push(
            prompt(6, verify(PromptUnlockMethod::MasterPassword, None, None)),
            0,
        );
        assert_eq!(p.queue[0].method, PromptUnlockMethod::MasterPassword);
        p.update(Msg::ToggleMethod);
        assert_eq!(p.queue[0].method, PromptUnlockMethod::MasterPassword);
        assert_eq!(answers(&p.update(Msg::Cancel)), vec!["6:Cancel".to_owned()]);
        assert_eq!(
            v3::verify_hint(true, Some("Wrong PIN."), Some(1)),
            Some((
                "Wrong PIN · 1 try left, then the master password".into(),
                true
            ))
        );
    }

    /// A key add after a PIN unlock: the master-password confirmation may offer the quick-unlock
    /// PIN. Empty = just the master password (as `Unlock`, no PIN); too short = not sent, with a
    /// note; long enough = both, wiped once sent. Without the offer it stays a plain `Secret`.
    #[test]
    fn master_password_confirmation_with_the_quick_pin() {
        let confirm = |offer| PromptKind::ConfirmMasterPassword {
            purpose: "add a security key".into(),
            changes: Vec::new(),
            offer_quick_pin: offer,
            quick_pin_survives_restart: true,
        };
        let unlock = |e: &Effect<Msg>| match e.request_list().as_slice() {
            [
                Request::AnswerPrompt {
                    answer:
                        PromptAnswer::Unlock {
                            method,
                            secret,
                            quick_unlock_pin,
                        },
                    ..
                },
            ] => (
                *method,
                secret.expose().to_vec(),
                quick_unlock_pin.as_ref().map(|p| p.expose().to_vec()),
            ),
            other => panic!("{other:?}"),
        };
        let mut p = Prompts::default();
        p.push(prompt(7, confirm(true)), 0);
        assert!(p.view(1_000).is_some());
        p.update(Msg::Pin(SecretInput::new("synthetic mp".into())));
        p.update(Msg::QuickPin(SecretInput::new("12".into())));
        assert!(p.update(Msg::Primary).requests().is_empty(), "too short");
        assert!(p.queue[0].error.is_some());
        p.update(Msg::QuickPin(SecretInput::new("4711".into())));
        let (method, mp, pin) = unlock(&p.update(Msg::Primary));
        assert_eq!(method, PromptUnlockMethod::MasterPassword);
        assert_eq!(mp, b"synthetic mp");
        assert_eq!(pin.as_deref(), Some(&b"4711"[..]));
        assert!(p.queue[0].pin.is_empty() && p.queue[0].quick_pin.is_empty());
        p.close(7);

        p.push(prompt(8, confirm(true)), 0);
        p.update(Msg::Pin(SecretInput::new("synthetic mp".into())));
        let (_, _, pin) = unlock(&p.update(Msg::Primary));
        assert_eq!(pin, None, "the PIN is optional");
        p.close(8);

        p.push(prompt(9, confirm(false)), 0);
        p.update(Msg::Pin(SecretInput::new("synthetic mp".into())));
        p.update(Msg::QuickPin(SecretInput::new("4711".into())));
        assert_eq!(
            answers(&p.update(Msg::Primary)),
            vec!["9:secret:synthetic mp".to_owned()]
        );
    }

    fn pair(stage: PairStage, error: Option<&str>, attempts_left: u8) -> PromptKind {
        PromptKind::PairBrowser {
            label: "Edge on Linux".into(),
            pairing_short: "1a2b3c4d".into(),
            stage,
            error: error.map(str::to_owned),
            attempts_left,
            code: (stage == PairStage::ShowCode).then(|| "VGQH3F".to_owned()),
        }
    }

    fn answers(e: &Effect<Msg>) -> Vec<String> {
        e.request_list()
            .into_iter()
            .map(|r| match r {
                Request::AnswerPrompt { prompt_id, answer } => match answer {
                    PromptAnswer::Secret(s) => {
                        format!("{prompt_id}:secret:{}", String::from_utf8_lossy(s.expose()))
                    }
                    other => format!("{prompt_id}:{other:?}"),
                },
                other => format!("{other:?}"),
            })
            .collect()
    }

    /// D65: the pairing code is tidied as typed, an incomplete code isn't sent, Enter sends the
    /// code once (`Secret`), and a wrong code comes back as a new prompt with the error and the
    /// attempts left.
    #[test]
    fn pairing_code_entry() {
        assert_eq!(pair_code(" ab-c1 23x"), "ABC123");
        assert_eq!(pair_code("żółw9"), "W9");
        assert_eq!(attempts_line(1), "1 attempt left");
        assert_eq!(attempts_line(3), "3 attempts left");
        let mut p = Prompts::default();
        let e = p.push(prompt(1, pair(PairStage::EnterCode, None, 3)), 0);
        assert!(
            matches!(e, Effect::Focus(PIN_INPUT)),
            "the code field is focused"
        );
        p.update(Msg::Pin(SecretInput::new("abc-12".into())));
        assert_eq!(p.queue.front().unwrap().pin.expose(), "ABC12");
        assert!(
            answers(&p.update(Msg::Primary)).is_empty(),
            "five characters: nothing sent"
        );
        p.update(Msg::Pin(SecretInput::new("abc-12zz".into())));
        assert_eq!(p.queue.front().unwrap().pin.expose(), "ABC12Z");
        assert_eq!(answers(&p.update(Msg::Primary)), ["1:secret:ABC12Z"]);
        assert!(p.queue.front().unwrap().pin.is_empty(), "wiped once sent");
        assert!(
            answers(&p.update(Msg::Primary)).is_empty(),
            "no double answer"
        );
        assert!(p.view(1_000).is_some(), "the working state");
        // Wrong: the daemon closes it and asks again with the error and one attempt fewer.
        p.close(1);
        let e = p.push(
            prompt(
                2,
                pair(PairStage::EnterCode, Some("That code doesn't match."), 2),
            ),
            0,
        );
        assert!(matches!(e, Effect::Focus(PIN_INPUT)));
        assert!(p.view(1_000).is_some());
        // Esc (and the Deny button, which sends the same) refuses the pairing.
        assert_eq!(answers(&p.update(Msg::Cancel)), ["2:Cancel"]);
    }

    /// `W-Windows` "Approval · PIN + touch": the approvals Windows' dialog answers are all touch
    /// prompts (a click can't approve them), and their Windows bottom (step row, note, Deny)
    /// renders for every one of them; the way out stays Deny on approvals, Cancel on pairing.
    #[test]
    fn windows_approvals_only_deny() {
        for k in every_kind() {
            if !windows_pin_and_touch(&k) {
                continue;
            }
            assert!(prompt_ui::touch_only(&k), "{k:?}");
            assert!(!offers(&k, UiAction::Primary), "{k:?}");
            let o = Open {
                prompt: prompt(1, k),
                received_ms: 0,
                pin: SecretInput::default(),
                quick_pin: SecretInput::default(),
                understood: false,
                sent: None,
                error: None,
                confirmed: false,
                updated: false,
                before: None,
                method: PromptUnlockMethod::MasterPassword,
            };
            let _ = actions(&o, true);
            let _ = actions(&o, false);
        }
        assert!(windows_pin_and_touch(&pair(PairStage::Touch, None, 3)));
        assert!(!windows_pin_and_touch(&pair(PairStage::ShowCode, None, 3)));
        assert!(!windows_pin_and_touch(&PromptKind::TouchSecurityKey {
            purpose: "sign-in".into(),
            several_keys: false,
        }));
    }

    /// D65: the touch stage, the code-2 stage (v2.2) and an unknown stage offer only Cancel;
    /// Enter sends nothing.
    #[test]
    fn pairing_touch_and_unknown_stages_only_cancel() {
        for (id, stage) in [
            (1, PairStage::Touch),
            (2, PairStage::Unknown),
            (3, PairStage::ShowCode),
        ] {
            let k = pair(stage, None, 3);
            assert_eq!(controls(&k), &[UiAction::Cancel]);
            let mut p = Prompts::default();
            assert!(matches!(p.push(prompt(id, k), 0), Effect::None));
            assert!(answers(&p.update(Msg::Primary)).is_empty());
            // A typed code (none should be possible) isn't sent either.
            p.update(Msg::Pin(SecretInput::new("ABC123".into())));
            assert!(answers(&p.update(Msg::Primary)).is_empty());
            assert_eq!(answers(&p.update(Msg::Cancel)), [format!("{id}:Cancel")]);
        }
        assert_eq!(
            context_word(&pair(PairStage::Touch, None, 3)),
            "browser pairing · 2 of 3 · 1a2b3c4d"
        );
        assert_eq!(
            context_word(&pair(PairStage::Unknown, None, 3)),
            "browser pairing · 1a2b3c4d"
        );
        assert_eq!(
            working_text(&pair(PairStage::EnterCode, None, 3), UiAnswer::Secret).0,
            "Code sent"
        );
    }

    #[test]
    fn a_touch_prompt_has_no_approving_control() {
        for k in every_kind() {
            let offered = controls(&k);
            assert!(!offered.is_empty(), "{k:?} has a way out");
            if prompt_ui::touch_only(&k) {
                assert!(
                    !offered.contains(&UiAction::Primary),
                    "{k:?} offers a click that approves"
                );
                for a in offered {
                    assert_ne!(prompt_ui::answer_for(&k, *a), UiAnswer::Approve);
                }
            }
        }
    }

    #[test]
    fn every_prompt_renders_waiting_and_working() {
        let mut p = Prompts::default();
        for (i, k) in every_kind().into_iter().enumerate() {
            p.push(prompt(i as u64, k), 0);
        }
        while let Some(id) = p.current_id() {
            assert!(p.view(1_000).is_some());
            p.queue.front_mut().unwrap().sent = Some(UiAnswer::Deny);
            assert!(p.view(1_000).is_some());
            p.close(id);
        }
        assert!(p.view(0).is_none());
    }

    /// Every prompt kind (approvals, the keyring's, D24, D61/D66 verification, pairing, restore)
    /// builds with both token sets, waiting and working; the styles they use are checked against
    /// each palette in `pvault_ui::style`'s tests.
    #[test]
    fn every_prompt_renders_with_both_token_sets() {
        for theme in pvault_core::theme::Theme::ALL {
            pvault_ui::color::with_theme(theme, || {
                let mut p = Prompts::default();
                for (i, k) in every_kind().into_iter().enumerate() {
                    p.push(prompt(i as u64, k), 0);
                }
                while let Some(id) = p.current_id() {
                    assert!(p.view(1_000).is_some(), "{theme}");
                    p.queue.front_mut().unwrap().sent = Some(UiAnswer::Deny);
                    assert!(p.view(1_000).is_some(), "{theme}");
                    p.close(id);
                }
            });
        }
    }

    #[test]
    fn daemon_text_is_read_for_display_only() {
        assert_eq!(
            program_name("/usr/bin/ssh (pid 1: ssh x) from /bin/bash (pid 2)"),
            "ssh"
        );
        assert_eq!(
            program_name("firefox (/usr/lib/firefox/firefox)"),
            "firefox"
        );
        assert_eq!(
            program_name("unknown process (:1.42)"),
            "An unknown program"
        );
        assert_eq!(
            split_unverified("python3 /tmp/a.py (unverified: an interpreter)"),
            ("python3 /tmp/a.py", Some("an interpreter"))
        );
        assert_eq!(
            split_unverified("firefox (/usr/bin/firefox)"),
            ("firefox (/usr/bin/firefox)", None)
        );
        assert_eq!(
            requester_kind("a command line (pid 9, /usr/bin/pv)").as_deref(),
            Some("command line")
        );
        assert_eq!(requester_kind("someone").as_deref(), None);
        assert_eq!(
            pvault_ui::daemon_text::keyring_verb(
                "read \u{201c}x\u{201d}; for this connection only"
            ),
            " wants to read a secret"
        );
    }

    /// D62: a prompt already queued (same id) is updated in place, and the visible keyring
    /// approval is confirmed to the daemon once per content; the one behind it only when it
    /// reaches the front.
    #[test]
    fn keyring_approval_updates_in_place_and_confirms_what_shows() {
        fn access(id: u64, item_title: &str) -> Prompt {
            Prompt {
                prompt_id: id,
                kind: PromptKind::ApproveSecretAccess {
                    app: "secret-tool".into(),
                    item_title: item_title.into(),
                },
                timeout_seconds: 60,
                audience: Default::default(),
                requester_pid: None,
                fallback_reason: None,
                key_missing: false,
                fingerprint: None,
            }
        }
        fn shown(e: &Effect<Msg>) -> Vec<String> {
            e.request_list()
                .into_iter()
                .filter(|r| matches!(r, Request::PromptShown { .. }))
                .map(|r| match r {
                    Request::PromptShown {
                        prompt_id,
                        kind: PromptKind::ApproveSecretAccess { item_title, .. },
                    } => format!("{prompt_id}:{item_title}"),
                    _ => String::new(),
                })
                .collect()
        }
        let mut p = Prompts::default();
        let e = p.push(access(1, "read “a”"), 0);
        assert_eq!(shown(&e), vec!["1:read “a”"]);
        let e = p.push(access(2, "read “z”"), 0);
        assert!(shown(&e).is_empty(), "queued behind: not on screen");
        let e = p.push(access(1, "read 2 items: “a”, “b”"), 0);
        assert_eq!(p.len(), 2, "updated in place, not queued again");
        assert_eq!(shown(&e), vec!["1:read 2 items: “a”, “b”"]);
        // L-Prompts2 4: what joined is marked against what was shown before.
        assert_eq!(p.queue[0].before.as_deref(), Some("read “a”"));
        let rows = batch_rows("read 2 items: “a”, “b”");
        assert_eq!(
            batch_joined(p.queue[0].before.as_deref(), &rows),
            vec![false, true]
        );
        assert!(p.view(1_000).is_some());
        let e = p.close(1);
        assert_eq!(shown(&e), vec!["2:read “z”"]);
        // A click still never approves.
        let e = p.update(Msg::Primary);
        assert!(
            !e.request_list().iter().any(|r| matches!(
                r,
                Request::AnswerPrompt {
                    answer: PromptAnswer::Approve,
                    ..
                }
            )),
            "a click never approves"
        );
    }

    #[test]
    fn pin_prompt_sends_the_pin_once_and_wipes_the_field() {
        let mut p = Prompts::default();
        let e = p.push(
            prompt(
                7,
                PromptKind::SecurityKeyPin {
                    attempts_left: Some(8),
                    purpose: None,
                },
            ),
            0,
        );
        assert!(matches!(e, Effect::Focus(PIN_INPUT)));
        assert!(
            p.update(Msg::Primary).requests().is_empty(),
            "empty PIN is not sent"
        );
        p.update(Msg::Pin(SecretInput::new("123456".into())));
        let e = p.update(Msg::Primary);
        match e.request_list().as_slice() {
            [
                Request::AnswerPrompt {
                    prompt_id: 7,
                    answer: PromptAnswer::Secret(s),
                },
            ] => {
                assert_eq!(s.expose(), b"123456")
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(
            p.update(Msg::Primary).requests().is_empty(),
            "no double answer"
        );
        p.close(7);
        assert!(!p.is_open());
    }

    #[test]
    fn low_retries_needs_the_box_ticked_first() {
        let mut p = Prompts::default();
        p.push(prompt(3, PromptKind::PinRetriesLow { attempts_left: 2 }), 0);
        // Enter on the unticked box ticks it and sends nothing.
        assert!(p.update(Msg::Primary).requests().is_empty());
        assert!(p.queue.front().unwrap().understood);
        p.update(Msg::Understood(false));
        assert!(p.update(Msg::Primary).requests().is_empty());
        p.update(Msg::Understood(true));
        let e = p.update(Msg::Primary);
        assert!(matches!(
            e.request_list().as_slice(),
            [Request::AnswerPrompt {
                prompt_id: 3,
                answer: PromptAnswer::Approve
            }]
        ));
        // Cancel never needs the box.
        let mut q = Prompts::default();
        q.push(prompt(4, PromptKind::PinRetriesLow { attempts_left: 2 }), 0);
        assert!(matches!(
            q.update(Msg::Cancel).request_list().as_slice(),
            [Request::AnswerPrompt {
                answer: PromptAnswer::Cancel,
                ..
            }]
        ));
    }

    #[test]
    fn fingerprint_abort_denies() {
        let mut p = Prompts::default();
        p.push(
            prompt(
                1,
                PromptKind::ConfirmFingerprint {
                    fingerprint: "1a2b 3c4d 5e6f 7a8b".into(),
                    model: Some("YubiKey 5 NFC".into()),
                },
            ),
            0,
        );
        let e = p.update(Msg::Cancel);
        assert!(matches!(
            e.request_list().as_slice(),
            [Request::AnswerPrompt {
                answer: PromptAnswer::Deny,
                ..
            }]
        ));
    }

    #[test]
    fn touch_prompt_cancel_and_queue_order() {
        let mut p = Prompts::default();
        p.push(
            prompt(
                1,
                PromptKind::TouchSecurityKey {
                    purpose: "sign-in".into(),
                    several_keys: false,
                },
            ),
            0,
        );
        p.push(
            prompt(
                2,
                PromptKind::SecurityKeyPin {
                    attempts_left: None,
                    purpose: None,
                },
            ),
            0,
        );
        assert_eq!(p.len(), 2);
        assert!(p.update(Msg::Primary).requests().is_empty());
        let e = p.update(Msg::Cancel);
        assert!(matches!(
            e.request_list().as_slice(),
            [Request::AnswerPrompt {
                prompt_id: 1,
                answer: PromptAnswer::Cancel
            }]
        ));
        let e = p.close(1);
        assert!(
            matches!(e, Effect::Focus(PIN_INPUT)),
            "PIN prompt comes up focused"
        );
        assert_eq!(p.current_id(), Some(2));
        // An answer refused with NotFound (answered elsewhere) closes it.
        p.update(Msg::Pin(SecretInput::new("1".into())));
        let _ = p.update(Msg::Primary);
        p.update(Msg::Answered(
            2,
            Err(UiError::with_code(ErrorCode::NotFound, "gone")),
        ));
        assert!(!p.is_open());
        let _ = ok(Reply::Ok);
    }

    #[test]
    fn a_refused_answer_leaves_the_working_state() {
        let mut p = Prompts::default();
        p.push(
            prompt(
                5,
                PromptKind::ConfirmMasterPassword {
                    purpose: "x".into(),
                    changes: vec![],
                    offer_quick_pin: false,
                    quick_pin_survives_restart: false,
                },
            ),
            0,
        );
        p.update(Msg::Pin(SecretInput::new("pw".into())));
        let _ = p.update(Msg::Primary);
        assert!(
            p.queue.front().unwrap().answered(),
            "working while the daemon checks"
        );
        p.update(Msg::Answered(
            5,
            Err(UiError::with_code(ErrorCode::Unauthorized, "wrong")),
        ));
        let o = p.queue.front().unwrap();
        assert!(
            !o.answered() && o.error.is_some(),
            "back to waiting, with the error"
        );
    }

    #[test]
    fn prompts_expire() {
        let mut p = Prompts::default();
        p.push(
            prompt(
                1,
                PromptKind::TouchSecurityKey {
                    purpose: "x".into(),
                    several_keys: false,
                },
            ),
            0,
        );
        p.expire(30_000);
        assert!(p.is_open());
        p.expire(63_000);
        assert!(!p.is_open());
    }

    /// L-Prompts2 14: the loosened settings show as rows (cleaned), nothing when there are none.
    #[test]
    fn master_password_confirmation_shows_the_changes() {
        let rows = change_rows(&[
            SettingChange {
                label: "Lock after idle".into(),
                from: "15 min".into(),
                to: "1 h".into(),
            },
            SettingChange {
                // Daemon text is cleaned: the bidi override is removed (D96, D100 Q2).
                label: "Lock before suspend\u{202e}".into(),
                from: "on".into(),
                to: "off".into(),
            },
        ]);
        assert_eq!(
            rows,
            [
                (
                    "Lock after idle".to_owned(),
                    "15 min \u{2192} 1 h".to_owned()
                ),
                (
                    "Lock before suspend".to_owned(),
                    "on \u{2192} off".to_owned()
                ),
            ]
        );
        assert!(change_rows(&[]).is_empty());
        let mut p = Prompts::default();
        let _ = p.push(
            prompt(
                3,
                PromptKind::ConfirmMasterPassword {
                    purpose: "change the lock settings (they get weaker)".into(),
                    changes: vec![SettingChange {
                        label: "Lock after idle".into(),
                        from: "15 min".into(),
                        to: "1 h".into(),
                    }],
                    offer_quick_pin: false,
                    quick_pin_survives_restart: false,
                },
            ),
            0,
        );
        assert!(p.view(0).is_some());
        // The rows change nothing about the answer: the typed password, Confirm.
        p.update(Msg::Pin(SecretInput::new("pw".into())));
        assert_eq!(answers(&p.update(Msg::Primary)), ["3:secret:pw"]);
    }

    /// L-Prompts2 9: a pairing that stops says "timed out" or "cancelled" only from what this
    /// window saw; a close it can't explain says nothing.
    #[test]
    fn a_stopped_pairing_says_only_what_the_window_knows() {
        // Its own countdown ran out.
        let mut p = Prompts::default();
        let _ = p.push(prompt(1, pair(PairStage::EnterCode, None, 3)), 0);
        let _ = p.expire(30_000);
        assert_eq!(p.pair_ended(), None);
        let _ = p.expire(62_001);
        assert_eq!(p.pair_ended(), Some(PairEnd::TimedOut));
        assert!(p.is_open());
        assert!(p.view(62_001).is_some());
        // Esc dismisses it, locally.
        assert!(p.update(Msg::Cancel).request_list().is_empty());
        assert!(!p.is_open());

        // The daemon closed it as its time ran out.
        let _ = p.push(prompt(2, pair(PairStage::Touch, None, 3)), 0);
        let _ = p.expire(59_500);
        let _ = p.close(2);
        assert_eq!(p.pair_ended(), Some(PairEnd::TimedOut));
        // A new prompt replaces the note: Enter (which the note invited) is ignored for a moment.
        assert!(!p.enter_guarded());
        let _ = p.push(prompt(3, pair(PairStage::EnterCode, None, 3)), 60_000);
        assert_eq!(p.pair_ended(), None);
        assert!(p.enter_guarded());

        // The user denied the code step, then the daemon closed it.
        let _ = p.update(Msg::Deny);
        let _ = p.close(3);
        assert_eq!(p.pair_ended(), Some(PairEnd::Cancelled));
        assert!(p.update(Msg::Primary).request_list().is_empty());
        assert!(!p.is_open());

        // The code step closed unanswered, mid-countdown: cancelled.
        let _ = p.push(prompt(4, pair(PairStage::EnterCode, None, 3)), 0);
        let _ = p.expire(10_000);
        let _ = p.close(4);
        assert_eq!(p.pair_ended(), Some(PairEnd::Cancelled));
        p.clear();

        // A code was sent: the window doesn't know how it went (a wrong code, the next step).
        let _ = p.push(prompt(5, pair(PairStage::EnterCode, None, 3)), 0);
        p.update(Msg::Pin(SecretInput::new("ABCDEF".into())));
        let _ = p.update(Msg::Primary);
        let _ = p.close(5);
        assert_eq!(p.pair_ended(), None);
        assert!(!p.is_open());

        // The touch or code-2 step closed mid-countdown: usually the next step or success.
        for (id, stage) in [(6, PairStage::Touch), (7, PairStage::ShowCode)] {
            let _ = p.push(prompt(id, pair(stage, None, 3)), 0);
            let _ = p.expire(5_000);
            let _ = p.close(id);
            assert_eq!(p.pair_ended(), None, "{stage:?}");
        }

        // Other prompts still waiting: no late note behind them.
        let _ = p.push(prompt(8, pair(PairStage::EnterCode, None, 3)), 0);
        let _ = p.push(
            prompt(
                9,
                PromptKind::TouchSecurityKey {
                    purpose: "x".into(),
                    several_keys: false,
                },
            ),
            0,
        );
        let _ = p.update(Msg::Cancel);
        let _ = p.close(8);
        assert_eq!(p.pair_ended(), None);
        assert_eq!(p.current_id(), Some(9));

        // Not a pairing: nothing.
        p.clear();
        let _ = p.push(
            prompt(
                10,
                PromptKind::Reauthenticate {
                    item_title: "x".into(),
                },
            ),
            0,
        );
        let _ = p.expire(70_000);
        assert_eq!(p.pair_ended(), None);
        assert!(!p.is_open());
    }
}
