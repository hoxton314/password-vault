//! `pvault-picker --prompt-overlay`: the **approval prompt**. The daemon starts it when an approval
//! opens (Secret Service access, an ssh-agent signature, a secret released to a program that didn't
//! unlock, and the security key's PIN for those), with its IPC connection on **stdin** (one end of
//! a socket pair the daemon serves; `pvault-daemon/src/overlay.rs`).
//!
//! It is a **normal xdg toplevel** (app id [`APP_ID`], fixed size, no resize), by owner request
//! (2026-11-16) instead of the design's layer overlay: it can be dragged (its header strip, or the
//! compositor's own move binding) and the compositor places it. Hyprland 0.57 needs no rules for
//! it: a toplevel whose min size equals its max size floats (`WaylandBackend.cpp`, `FIXED_SIZE` →
//! `suggestsFloat`), a new floating window opens centred on the work area of the **focused
//! monitor**, is raised and allowed over a fullscreen window, and takes the keyboard (unless a
//! pointer-locking app such as a game holds a pointer constraint, or a layer surface with keyboard
//! interactivity has the focus; then it shows without focus and a click focuses it).
//!
//! It shows the same prompts by the same rules as the vault window's modal
//! ([`pvault_native::ipc::prompt_ui`]): a click never approves a touch prompt (D46 / TM-R40, only
//! the key does, and the daemon ignores an `Approve` anyway), the PIN prompt shows the retries
//! left, a low-retries warning comes first, a footer counts down and says how many more wait, and
//! all text from the daemon is cleaned of control, bidi and format characters. Closing the window
//! from the compositor (its close request) **denies** the front prompt, like Esc. Between prompts
//! there is no window (it opens again for the next one); the process exits when the daemon closes
//! the connection, which the daemon does shortly after the last prompt, on lock, or when it stops.
//!
//! **Unlock from the prompt (D61).** When an app waits for the locked vault, the daemon sends a
//! [`PromptKind::UnlockVault`]: the quick-unlock PIN (or the master password when only it will do,
//! Ctrl+M switches as in the vault window) is typed here and sent as [`PromptAnswer::Unlock`] over
//! this connection only. Here Enter does work: it unlocks the vault, which approves nothing on its
//! own; the request's approval (a touch) follows in the same window. The prompt stays while the
//! daemon unlocks (the busy state) and comes back with the same id on a wrong PIN or master
//! password, which is shown in place. This connection never becomes the owner.
//!
//! **Verify it's you (D66).** [`PromptKind::VerifyUser`] (a passkey create or sign-in from the
//! paired browser): the quick-unlock PIN, or the master password (Ctrl+M switches, as on the
//! unlock prompt; the PIN only while the daemon offers it), with the PIN attempts left and the
//! daemon's error. Enter sends it as [`PromptAnswer::Unlock`]; it unlocks nothing. A wrong answer
//! comes back as a new prompt. Drawn after `L-Prompts2` 10–13 (`view`).
//!
//! # Look (design C v2, `L-Keyring`)
//!
//! A 480 px dialog that is the whole window: a header strip ("Password Vault · keyring" and the
//! kind of access in mono; "Unverified program" in attention when the daemon says it couldn't
//! verify the caller), the requester (40 px avatar, "*program* wants …"), a sunken who/what
//! block, and the touch panel with **Deny (Esc) as the only control**. Enter approves nothing
//! here. After an answer the dialog turns grey (working) until the daemon closes the prompt.
//!
//! **Browser pairing (D65, TM-R42).** [`PromptKind::PairBrowser`]: at `EnterCode` the owner types
//! the 6-character code the browser shows (Enter sends it as [`PromptAnswer::Secret`]; an
//! incomplete code is not sent), Deny (Esc) refuses; a wrong code comes back as a new prompt
//! with the error and the attempts left. At `Touch` the key approves and Cancel (Esc) is the only
//! control. At `ShowCode` (pairing v2.2) it shows code 2, "Type this code in your browser:
//! XXXXXX", with Cancel only (which abandons the pairing); an unknown stage offers Cancel only.

mod view;
pub(crate) use view::fingerprint_tone;

use std::collections::VecDeque;
use std::os::fd::AsFd;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use iced::{Element, Size, Subscription, Task, window};
use pvault_native::ipc::prompt_ui::{self, UiAction, UiAnswer};
use pvault_native::ipc::{
    ClientError, ClientKind, ErrorCode, Event, IpcClient, PairStage, Prompt, PromptAnswer,
    PromptKind, PromptUnlockMethod, Request, SecretField,
};
use pvault_ui::color;
use tokio::sync::{Mutex, broadcast};
use zeroize::Zeroizing;

/// The window's app id (Wayland) / class (Hyprland `windowrule`s can match it).
pub const APP_ID: &str = pvault_native::desktop::PROMPT_APP_ID;
/// The window's title.
pub const TITLE: &str = "Password Vault \u{2014} approval";
/// The window's fixed size (logical px): the design's 480 px dialog, which is the whole window.
/// Min = max, so Hyprland floats it.
pub const SIZE: (f32, f32) = (480.0, 440.0);
/// What the compositor's close request does: deny the front prompt (a PIN or touch prompt is
/// cancelled), never approve.
const CLOSE_ACTION: UiAction = UiAction::Deny;
const PIN_ID: &str = "pvault-prompt-pin";
/// The unlock prompt's quick-unlock PIN for this boot (under the master password).
const QUICK_PIN_ID: &str = "pvault-prompt-quick-pin";
/// The shortest quick-unlock PIN (D60; the daemon checks it again).
const MIN_QUICK_PIN: usize = 4;
/// Exit if nothing was shown for this long (the daemon normally closes the connection first).
const IDLE_EXIT_MS: i64 = 30_000;
/// Typing and Enter are ignored for this long after a prompt comes to the front or changes
/// (review M2): the window takes the focus when it opens, and keys meant for another window
/// (a terminal) must not become a counted PIN attempt. The dropped keys are not kept. Esc still
/// works.
pub const INPUT_GUARD_MS: i64 = 600;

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

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Untrusted text from the daemon, for display (P3B-14).
fn c(s: &str) -> String {
    pvault_native::ipc::text::clean(s)
}

/// A typed PIN in a message: never printed.
#[derive(Clone)]
pub struct Typed(Zeroizing<String>);

impl std::fmt::Debug for Typed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Typed([REDACTED])")
    }
}

/// The connection to the daemon.
#[derive(Clone)]
pub struct Conn {
    client: Arc<IpcClient>,
    events: Arc<Mutex<broadcast::Receiver<Event>>>,
}

impl std::fmt::Debug for Conn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Conn")
    }
}

/// Messages.
// A few per prompt, never stored: no box.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone)]
pub enum Message {
    /// The daemon answered a [`Request::PromptShown`].
    Shown,
    /// The handshake finished.
    Connected(Result<Conn, String>),
    /// A daemon event (`None`: the connection is gone).
    Daemon(Option<Event>),
    /// The PIN field changed.
    Pin(Typed),
    /// The unlock prompt's quick-unlock PIN for this boot changed.
    QuickPin(Typed),
    /// A button or key.
    Act(UiAction),
    /// "I understand, ask for the PIN" ticked or unticked.
    Understood(bool),
    /// Ctrl+M / the link: the unlock prompt's other way in (PIN ⇄ master password).
    ToggleMethod,
    /// The daemon took (or refused) an answer.
    Answered(u64, Result<(), (Option<ErrorCode>, String)>),
    /// The window opened.
    Opened(window::Id),
    /// The compositor asked to close the window (Super+Q, a close button): deny.
    CloseRequested(window::Id),
    /// A press on the header strip: move the window.
    Drag,
    /// Once a second.
    Tick,
    /// Tab / Shift+Tab: the next or previous field (the unlock prompt's PIN under the master
    /// password).
    FocusNext(bool),
}

struct Open {
    prompt: Prompt,
    received_ms: i64,
    pin: Zeroizing<String>,
    /// The unlock prompt's optional quick-unlock PIN for this boot (with the master password).
    quick_pin: Zeroizing<String>,
    /// "I understand, ask for the PIN" is ticked (low PIN retries).
    understood: bool,
    /// The answer that was sent; waiting for the daemon to close the prompt (the working state).
    sent: Option<UiAnswer>,
    error: Option<String>,
    /// The unlock prompt (D61): the way the user types in now.
    method: PromptUnlockMethod,
    /// How often the daemon changed it in place (D62: more requests joined a keyring approval).
    revisions: u32,
    /// A keyring approval's access text before the last change in place (display only: marks
    /// the rows that joined).
    before: Option<String>,
    /// The daemon was told the current content is on screen ([`Request::PromptShown`], D62).
    confirmed: bool,
}

/// The way an unlock prompt (or D66's verify prompt) starts in: what the daemon offers.
fn offered_method(kind: &PromptKind) -> PromptUnlockMethod {
    match kind {
        PromptKind::UnlockVault { method, .. } | PromptKind::VerifyUser { method, .. } => *method,
        _ => PromptUnlockMethod::MasterPassword,
    }
}

/// The prompts with a PIN / master-password switch (D61's unlock, D66's verify).
fn switches_method(kind: &PromptKind) -> bool {
    matches!(
        kind,
        PromptKind::UnlockVault { .. } | PromptKind::VerifyUser { .. }
    )
}

impl Open {
    /// The unlock prompt, unlocking with the master password, also takes the quick-unlock PIN for
    /// this boot (the daemon asks: quick unlock is on, no record since the reboot).
    fn offers_quick_pin(&self) -> bool {
        self.method == PromptUnlockMethod::MasterPassword
            && matches!(
                self.prompt.kind,
                PromptKind::UnlockVault {
                    offer_quick_pin: true,
                    ..
                }
            )
    }

    fn new(prompt: Prompt, now_ms: i64) -> Self {
        let method = offered_method(&prompt.kind);
        Self {
            prompt,
            received_ms: now_ms,
            pin: Zeroizing::new(String::new()),
            quick_pin: Zeroizing::new(String::new()),
            understood: false,
            sent: None,
            error: None,
            method,
            revisions: 0,
            before: None,
            confirmed: false,
        }
    }

    /// The daemon re-sent this prompt (same id) with a change: the unlock prompt's wrong PIN, MP
    /// required, or more apps waiting. The typed text and the chosen way in stay unless the
    /// daemon now takes only the master password.
    fn replace(&mut self, prompt: Prompt) {
        // Only the key or fingerprint note changed: nothing new to show or confirm.
        if prompt_ui::only_notes_changed(&self.prompt, &prompt) {
            self.prompt = prompt;
            return;
        }
        let attempt_failed = matches!(
            (&self.prompt.kind, &prompt.kind),
            (
                PromptKind::UnlockVault { failed: a, .. },
                PromptKind::UnlockVault { failed: b, .. },
            ) if a != b
        );
        if offered_method(&prompt.kind) == PromptUnlockMethod::MasterPassword {
            self.method = PromptUnlockMethod::MasterPassword;
        }
        if attempt_failed {
            // The attempt is over: the field is ready again (it was wiped when sent). A count
            // change alone keeps the busy state.
            self.sent = None;
        }
        if let (
            PromptKind::ApproveSecretAccess { item_title, .. },
            PromptKind::ApproveSecretAccess { .. },
        ) = (&self.prompt.kind, &prompt.kind)
        {
            self.before = Some(c(item_title));
        }
        if matches!(prompt.kind, PromptKind::ApproveSecretAccess { .. }) {
            self.revisions += 1;
        }
        self.confirmed = false;
        self.prompt = prompt;
    }
}

impl Open {
    fn answered(&self) -> bool {
        self.sent.is_some()
    }
}

/// The overlay's state.
pub struct Overlay {
    conn: Option<Conn>,
    queue: VecDeque<Open>,
    now_ms: i64,
    /// The window, while there is a prompt to show.
    window: Option<window::Id>,
    /// The window exists and has been opened ([`Message::Opened`]): the front prompt is on screen.
    mapped: bool,
    last_activity_ms: i64,
    /// When the front prompt was shown or last changed (real ms; [`INPUT_GUARD_MS`]).
    armed_at_ms: i64,
    /// The vault was just unlocked here: the approvals that follow say they are a second step.
    after_unlock: bool,
}

/// The window's settings: a fixed-size, undecorated toplevel (the dialog draws its own header).
fn window_settings() -> window::Settings {
    let size = Size::new(SIZE.0, SIZE.1);
    window::Settings {
        size,
        min_size: Some(size),
        max_size: Some(size),
        resizable: false,
        decorations: false,
        minimizable: false,
        // A close request denies first ([`Message::CloseRequested`]); the window closes when the
        // queue empties.
        exit_on_close_request: false,
        platform_specific: window::settings::PlatformSpecific {
            application_id: APP_ID.to_owned(),
            override_redirect: false,
        },
        ..window::Settings::default()
    }
}

async fn connect(
    stream: Arc<StdMutex<Option<std::os::unix::net::UnixStream>>>,
) -> Result<Conn, String> {
    let s = stream
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .ok_or("no daemon connection on stdin")?;
    s.set_nonblocking(true).map_err(|e| e.to_string())?;
    let s = tokio::net::UnixStream::from_std(s).map_err(|e| e.to_string())?;
    let client = IpcClient::connect_stream(s, ClientKind::PromptOverlay)
        .await
        .map_err(|e| e.to_string())?;
    let events = client.events();
    Ok(Conn {
        client: Arc::new(client),
        events: Arc::new(Mutex::new(events)),
    })
}

/// The next daemon event, or `None` once the connection is gone (the daemon closes it when the
/// overlay's queue is empty, on lock, or when it stops).
fn next_event(conn: &Conn) -> Task<Message> {
    let rx = conn.events.clone();
    let closed = conn.client.closed();
    Task::perform(
        async move {
            let next = async {
                let mut rx = rx.lock().await;
                loop {
                    match rx.recv().await {
                        Ok(ev) => return Some(ev),
                        Err(broadcast::error::RecvError::Lagged(_)) => {}
                        Err(broadcast::error::RecvError::Closed) => return None,
                    }
                }
            };
            tokio::select! {
                ev = next => ev,
                () = closed => None,
            }
        },
        Message::Daemon,
    )
}

fn answer_task(conn: &Conn, prompt_id: u64, answer: PromptAnswer) -> Task<Message> {
    let client = conn.client.clone();
    Task::perform(
        async move {
            client
                .call(Request::AnswerPrompt { prompt_id, answer })
                .await
                .map(|_| ())
                .map_err(|e| match e {
                    ClientError::Daemon(e) => (Some(e.code), e.message),
                    other => (None, other.to_string()),
                })
        },
        move |r| Message::Answered(prompt_id, r),
    )
}

impl Overlay {
    fn new(stream: Arc<StdMutex<Option<std::os::unix::net::UnixStream>>>) -> (Self, Task<Message>) {
        let now = now_ms();
        let s = Self::empty(now);
        (s, Task::perform(connect(stream), Message::Connected))
    }

    fn empty(now: i64) -> Self {
        Self {
            conn: None,
            queue: VecDeque::new(),
            now_ms: now,
            window: None,
            mapped: false,
            last_activity_ms: now,
            armed_at_ms: now,
            after_unlock: false,
        }
    }

    /// Opens the window for the first prompt, closes it when the queue is empty, and focuses the
    /// PIN field when a PIN prompt comes to the front.
    fn refresh(&mut self, front_changed: bool) -> Task<Message> {
        if front_changed || self.window.is_none() {
            self.armed_at_ms = now_ms();
        }
        if self.queue.is_empty() {
            self.after_unlock = false;
        }
        let Some(front) = self.queue.front() else {
            self.mapped = false;
            return match self.window.take() {
                Some(id) => window::close(id),
                None => Task::none(),
            };
        };
        self.last_activity_ms = self.now_ms;
        let takes_secret = prompt_ui::takes_secret(&front.prompt.kind);
        match self.window {
            None => {
                let (id, opened) = window::open(window_settings());
                self.window = Some(id);
                self.mapped = false;
                // The PIN field is focused once the window exists ([`Message::Opened`]).
                opened.map(Message::Opened)
            }
            Some(_) if front_changed && takes_secret => iced::widget::operation::focus(PIN_ID),
            Some(_) => Task::none(),
        }
    }

    /// The answer `action` sends for the front prompt, if any, marking it sent. Pure (no I/O): the
    /// caller sends it.
    fn decide(&mut self, action: UiAction) -> Option<(u64, PromptAnswer)> {
        let open = self.queue.front_mut()?;
        if open.answered() {
            return None;
        }
        // Low PIN retries: "Continue" needs the box ticked first. Enter on the unticked box ticks
        // it (so the keyboard can get there); it never continues in the same press.
        if action == UiAction::Primary
            && matches!(open.prompt.kind, PromptKind::PinRetriesLow { .. })
            && !open.understood
        {
            open.understood = true;
            return None;
        }
        // D65: an incomplete code isn't sent (it would cost one of the three attempts).
        if action == UiAction::Primary
            && takes_pair_code(&open.prompt.kind)
            && open.pin.chars().count() != PAIR_CODE_LEN
        {
            return None;
        }
        let ui_answer = prompt_ui::answer_for(&open.prompt.kind, action);
        let answer = match ui_answer {
            UiAnswer::Nothing => return None,
            UiAnswer::Secret => {
                if open.pin.is_empty() {
                    return None;
                }
                let quick = open.offers_quick_pin() && !open.quick_pin.is_empty();
                if quick && open.quick_pin.chars().count() < MIN_QUICK_PIN {
                    open.error = Some(format!(
                        "The quick-unlock PIN needs at least {MIN_QUICK_PIN} characters, or leave \
                         it empty."
                    ));
                    return None;
                }
                let secret = SecretField::from_str_copy(&open.pin);
                open.pin = Zeroizing::new(String::new());
                let quick_unlock_pin = quick.then(|| SecretField::from_str_copy(&open.quick_pin));
                open.quick_pin = Zeroizing::new(String::new());
                match open.prompt.kind {
                    // D66: the verify prompt answers the same way (never a quick-unlock PIN to
                    // seal: `offers_quick_pin` is the unlock prompt's only).
                    PromptKind::UnlockVault { .. } | PromptKind::VerifyUser { .. } => {
                        PromptAnswer::Unlock {
                            method: open.method,
                            secret,
                            quick_unlock_pin,
                        }
                    }
                    _ => PromptAnswer::Secret(secret),
                }
            }
            UiAnswer::Approve => PromptAnswer::Approve,
            UiAnswer::Deny => PromptAnswer::Deny,
            UiAnswer::Cancel => PromptAnswer::Cancel,
        };
        open.sent = Some(ui_answer);
        open.error = None;
        Some((open.prompt.prompt_id, answer))
    }

    fn front_id(&self) -> Option<u64> {
        self.queue.front().map(|o| o.prompt.prompt_id)
    }

    /// Whether typing and Enter count now ([`INPUT_GUARD_MS`]).
    fn input_ready(&self, now: i64) -> bool {
        now - self.armed_at_ms >= INPUT_GUARD_MS
    }

    fn remove(&mut self, prompt_id: u64) -> Task<Message> {
        if self.queue.iter().any(|o| {
            o.prompt.prompt_id == prompt_id
                && matches!(o.prompt.kind, PromptKind::UnlockVault { .. })
                && o.sent == Some(UiAnswer::Secret)
        }) {
            self.after_unlock = true;
        }
        let before = self.front_id();
        self.queue.retain(|o| o.prompt.prompt_id != prompt_id);
        let changed = before != self.front_id();
        self.refresh(changed)
    }

    fn act(&mut self, action: UiAction) -> Task<Message> {
        let Some(conn) = self.conn.clone() else {
            return Task::none();
        };
        match self.decide(action) {
            Some((prompt_id, answer)) => answer_task(&conn, prompt_id, answer),
            None => Task::none(),
        }
    }

    /// Ctrl+M: the unlock (or D66 verify) prompt's other way in. The PIN only while the daemon offers it.
    fn toggle_method(&mut self) -> Task<Message> {
        let Some(o) = self.queue.front_mut() else {
            return Task::none();
        };
        if o.answered() || !switches_method(&o.prompt.kind) {
            return Task::none();
        }
        o.method = match o.method {
            PromptUnlockMethod::QuickUnlockPin => PromptUnlockMethod::MasterPassword,
            PromptUnlockMethod::MasterPassword
                if offered_method(&o.prompt.kind) == PromptUnlockMethod::QuickUnlockPin =>
            {
                PromptUnlockMethod::QuickUnlockPin
            }
            PromptUnlockMethod::MasterPassword => return Task::none(),
        };
        // The other field starts empty.
        o.pin = Zeroizing::new(String::new());
        iced::widget::operation::focus(PIN_ID)
    }

    /// Tells the daemon what the window shows, once per content: only the kinds of
    /// [`prompt_ui::confirms_shown`], the exact `kind` rendered, only the front prompt (the ones
    /// queued behind it aren't on screen) and only once the window is open. A touch covers what
    /// joined a batch only once a UI confirmed showing it (D62), and the fingerprint reader starts
    /// only then (D114).
    fn confirm_front(&mut self) -> Task<Message> {
        let Some(conn) = self.conn.clone() else {
            return Task::none();
        };
        let Some(request) = self.shown_request() else {
            return Task::none();
        };
        let client = conn.client.clone();
        Task::perform(
            async move {
                // "Not found": the prompt closed meanwhile; nothing to do either way.
                let _ = client.call(request).await;
            },
            |()| Message::Shown,
        )
    }

    /// The [`Request::PromptShown`] the front prompt needs now, if any, marking it confirmed.
    /// Pure (no I/O): [`Self::confirm_front`] sends it.
    fn shown_request(&mut self) -> Option<Request> {
        if !self.mapped {
            return None;
        }
        let o = self.queue.front_mut()?;
        if o.confirmed || o.answered() || !prompt_ui::confirms_shown(&o.prompt.kind) {
            return None;
        }
        o.confirmed = true;
        Some(Request::PromptShown {
            prompt_id: o.prompt.prompt_id,
            kind: o.prompt.kind.clone(),
        })
    }

    fn update(&mut self, m: Message) -> Task<Message> {
        let t = self.handle(m);
        let shown = self.confirm_front();
        Task::batch([t, shown])
    }

    fn handle(&mut self, m: Message) -> Task<Message> {
        match m {
            Message::Shown => Task::none(),
            Message::Connected(Ok(conn)) => {
                // The account theme (the daemon's: the vault's, or its cache); prompts follow it.
                color::set_theme_id(conn.client.welcome().status.theme.as_deref());
                let ev = next_event(&conn);
                self.conn = Some(conn);
                ev
            }
            Message::Connected(Err(e)) => {
                eprintln!("pvault-picker --prompt-overlay: {e}");
                iced::exit()
            }
            Message::Daemon(None) => iced::exit(),
            Message::Daemon(Some(ev)) => {
                let again = self.conn.as_ref().map_or_else(Task::none, next_event);
                let t = match ev {
                    Event::Prompt(p) => {
                        let mut front = self.front_id() == Some(p.prompt_id);
                        if let Some(o) = self
                            .queue
                            .iter_mut()
                            .find(|o| o.prompt.prompt_id == p.prompt_id)
                        {
                            // An update in place (the unlock prompt).
                            let unlock = matches!(p.kind, PromptKind::UnlockVault { .. });
                            // Only a note changed: keys typed meanwhile count.
                            front &= !prompt_ui::only_notes_changed(&o.prompt, &p);
                            o.replace(p);
                            if front {
                                self.armed_at_ms = now_ms();
                            }
                            if unlock && front {
                                iced::widget::operation::focus(PIN_ID)
                            } else {
                                Task::none()
                            }
                        } else {
                            let first = self.queue.is_empty();
                            self.queue.push_back(Open::new(p, self.now_ms));
                            self.refresh(first)
                        }
                    }
                    Event::PromptClosed { prompt_id } => self.remove(prompt_id),
                    Event::StateChanged(st) => {
                        color::set_theme_id(st.theme.as_deref());
                        Task::none()
                    }
                    Event::Locked { .. } => {
                        self.queue.clear();
                        self.after_unlock = false;
                        self.refresh(true)
                    }
                    _ => Task::none(),
                };
                Task::batch([again, t])
            }
            Message::Pin(Typed(s)) => {
                // Too soon after the prompt appeared or changed: the keys are dropped (the field
                // keeps its old value).
                if !self.input_ready(now_ms()) {
                    return Task::none();
                }
                if let Some(o) = self.queue.front_mut()
                    && !o.answered()
                {
                    // D65: the pairing code field keeps letters and digits only, 6 at most.
                    o.pin = if takes_pair_code(&o.prompt.kind) {
                        Zeroizing::new(pair_code(&s))
                    } else {
                        s
                    };
                }
                Task::none()
            }
            Message::FocusNext(true) => iced::widget::operation::focus_next(),
            Message::FocusNext(false) => iced::widget::operation::focus_previous(),
            Message::QuickPin(Typed(s)) => {
                if !self.input_ready(now_ms()) {
                    return Task::none();
                }
                if let Some(o) = self.queue.front_mut()
                    && !o.answered()
                {
                    o.quick_pin = s;
                }
                Task::none()
            }
            Message::Act(UiAction::Primary) if !self.input_ready(now_ms()) => Task::none(),
            Message::Act(a) => self.act(a),
            Message::ToggleMethod if !self.input_ready(now_ms()) => Task::none(),
            Message::ToggleMethod => self.toggle_method(),
            Message::Understood(yes) => {
                if let Some(o) = self.queue.front_mut()
                    && !o.answered()
                {
                    o.understood = yes;
                }
                Task::none()
            }
            Message::Answered(id, Ok(())) => {
                // The daemon closes it (`PromptClosed`); a touch prompt it keeps open stays.
                let _ = id;
                Task::none()
            }
            Message::Answered(id, Err((code, msg))) => {
                if code == Some(ErrorCode::NotFound) {
                    return self.remove(id);
                }
                if let Some(o) = self.queue.iter_mut().find(|o| o.prompt.prompt_id == id) {
                    o.sent = None;
                    o.error = Some(c(&msg));
                }
                Task::none()
            }
            Message::Opened(id) => {
                if self.window == Some(id) {
                    self.mapped = true;
                }
                let pin = self
                    .queue
                    .front()
                    .is_some_and(|o| prompt_ui::takes_secret(&o.prompt.kind));
                if self.window == Some(id) && pin {
                    iced::widget::operation::focus(PIN_ID)
                } else {
                    Task::none()
                }
            }
            // The window stays until the daemon closes the prompt (the working state shows
            // meanwhile); a prompt that was already answered keeps its answer.
            Message::CloseRequested(id) if self.window == Some(id) => self.act(CLOSE_ACTION),
            Message::CloseRequested(id) => window::close(id),
            Message::Drag => match self.window {
                Some(id) => window::drag(id),
                None => Task::none(),
            },
            Message::Tick => {
                self.now_ms = now_ms();
                let now = self.now_ms;
                let before = self.front_id();
                self.queue
                    .retain(|o| !prompt_ui::expired(o.prompt.timeout_seconds, now - o.received_ms));
                if self.queue.is_empty() && now - self.last_activity_ms > IDLE_EXIT_MS {
                    return iced::exit();
                }
                let changed = before != self.front_id();
                if changed {
                    self.refresh(true)
                } else {
                    Task::none()
                }
            }
        }
    }

    fn view(&self, _window: window::Id) -> Element<'_, Message> {
        view::view(
            self.queue.front(),
            self.queue.len(),
            self.now_ms,
            self.after_unlock,
        )
    }

    fn subscription(&self) -> Subscription<Message> {
        let keys = iced::event::listen_with(|event, _status, _window| match event {
            iced::Event::Keyboard(iced::keyboard::Event::KeyPressed { key, modifiers, .. }) => {
                match key {
                    iced::keyboard::Key::Named(iced::keyboard::key::Named::Escape) => {
                        Some(Message::Act(UiAction::Cancel))
                    }
                    iced::keyboard::Key::Named(iced::keyboard::key::Named::Enter) => {
                        Some(Message::Act(UiAction::Primary))
                    }
                    iced::keyboard::Key::Named(iced::keyboard::key::Named::Tab) => {
                        Some(Message::FocusNext(!modifiers.shift()))
                    }
                    iced::keyboard::Key::Character(c)
                        if modifiers.control() && c.as_str().eq_ignore_ascii_case("m") =>
                    {
                        Some(Message::ToggleMethod)
                    }
                    _ => None,
                }
            }
            _ => None,
        });
        Subscription::batch([
            keys,
            window::close_requests().map(Message::CloseRequested),
            iced::time::every(Duration::from_secs(1)).map(|_| Message::Tick),
        ])
    }
}

/// The daemon's end of the connection: stdin, which must be a unix socket.
fn stdin_socket() -> Result<std::os::unix::net::UnixStream, String> {
    let fd = std::io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .map_err(|e| format!("stdin: {e}"))?;
    let s = std::os::unix::net::UnixStream::from(fd);
    // A terminal or a file on stdin: not started by the daemon.
    s.local_addr()
        .map_err(|_| "stdin is not the daemon's socket (the daemon starts this mode)".to_owned())?;
    Ok(s)
}

/// Runs the approval prompt until the daemon closes the connection.
pub fn run() -> Result<(), String> {
    let stream = Arc::new(StdMutex::new(Some(stdin_socket()?)));
    let boot = move || Overlay::new(stream.clone());
    iced::daemon(boot, Overlay::update, Overlay::view)
        .title(|_: &Overlay, _| TITLE.to_owned())
        .theme(|_: &Overlay, _| pvault_ui::theme())
        // The window is the dialog: its fill shows wherever the view leaves a gap.
        .style(|_: &Overlay, _: &iced::Theme| iced::theme::Style {
            background_color: color::raised(),
            text_color: color::text(),
        })
        .subscription(Overlay::subscription)
        .settings(iced::Settings {
            // `settings()` replaces every setting, so the bundled fonts (pvault-ui) and the default
            // font go here. Antialiasing: the icons are canvas paths.
            fonts: pvault_ui::fonts::ALL
                .iter()
                .map(|f| std::borrow::Cow::Borrowed(*f))
                .collect(),
            default_font: pvault_ui::fonts::UI,
            antialiasing: true,
            ..iced::Settings::default()
        })
        .run()
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    use pvault_native::ipc::Prompt;

    fn queued(kind: PromptKind) -> Overlay {
        let mut o = Overlay::empty(0);
        o.queue.push_back(Open::new(
            Prompt {
                prompt_id: 7,
                kind,
                timeout_seconds: 60,
                audience: Default::default(),
                requester_pid: None,
                fallback_reason: None,
                key_missing: false,
                fingerprint: None,
            },
            0,
        ));
        o
    }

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

    fn shown_title(r: Option<Request>) -> Option<(u64, String)> {
        match r? {
            Request::PromptShown {
                prompt_id,
                kind: PromptKind::ApproveSecretAccess { item_title, .. },
            } => Some((prompt_id, item_title)),
            other => panic!("unexpected {other:?}"),
        }
    }

    /// Owner bug 2026-11-18: the PIN prompt with `offer_quick_pin` (an MP unlock would end the
    /// D64 record of an earlier boot): switched to the master password, it shows the PIN field and
    /// sends the PIN with it; so does the update after a refused PIN that switches it to the MP.
    #[test]
    fn mp_from_a_pin_prompt_carries_the_quick_unlock_pin_when_offered() {
        let offering = |method| {
            let mut kind = unlock_kind(method, 1, 0);
            if let PromptKind::UnlockVault {
                offer_quick_pin, ..
            } = &mut kind
            {
                *offer_quick_pin = true;
            }
            kind
        };
        let mut o = queued(offering(PromptUnlockMethod::QuickUnlockPin));
        assert!(
            !o.queue[0].offers_quick_pin(),
            "the PIN unlock itself takes no second PIN"
        );
        let _ = o.toggle_method();
        assert_eq!(o.queue[0].method, PromptUnlockMethod::MasterPassword);
        assert!(o.queue[0].offers_quick_pin());
        o.queue[0].pin = Zeroizing::new("synthetic mp".into());
        o.queue[0].quick_pin = Zeroizing::new("1357".into());
        let (_, answer) = o.decide(UiAction::Primary).expect("Enter unlocks");
        assert!(matches!(
            answer,
            PromptAnswer::Unlock {
                method: PromptUnlockMethod::MasterPassword,
                quick_unlock_pin: Some(_),
                ..
            }
        ));
        // The daemon's update after a refused PIN: the MP, with the PIN field.
        let mut o = queued(unlock_kind(PromptUnlockMethod::QuickUnlockPin, 1, 0));
        let mut p = o.queue[0].prompt.clone();
        p.kind = offering(PromptUnlockMethod::MasterPassword);
        if let PromptKind::UnlockVault { failed, .. } = &mut p.kind {
            *failed = 1;
        }
        o.queue[0].replace(p);
        assert_eq!(o.queue[0].method, PromptUnlockMethod::MasterPassword);
        assert!(o.queue[0].offers_quick_pin());
    }

    /// D62: the window confirms exactly what it shows, once per content: only once it is open,
    /// again after each update in place, and for a queued prompt only when it reaches the front.
    #[test]
    fn unlock_answer_carries_the_quick_unlock_pin_when_offered() {
        let mut kind = unlock_kind(PromptUnlockMethod::MasterPassword, 1, 0);
        if let PromptKind::UnlockVault {
            offer_quick_pin, ..
        } = &mut kind
        {
            *offer_quick_pin = true;
        }
        let mut o = queued(kind);
        o.queue[0].pin = Zeroizing::new("synthetic mp".into());
        o.queue[0].quick_pin = Zeroizing::new("12".into());
        assert!(o.decide(UiAction::Primary).is_none(), "too short: not sent");
        assert!(o.queue[0].error.is_some());
        o.queue[0].quick_pin = Zeroizing::new("1357".into());
        let (_, answer) = o.decide(UiAction::Primary).expect("Enter unlocks");
        let PromptAnswer::Unlock {
            quick_unlock_pin: Some(pin),
            ..
        } = answer
        else {
            panic!("an unlock answer with the PIN")
        };
        assert_eq!(pin.expose(), b"1357");
        assert!(o.queue[0].quick_pin.is_empty(), "wiped once sent");
        // Not offered: no PIN goes with it.
        let mut o = queued(unlock_kind(PromptUnlockMethod::MasterPassword, 1, 0));
        o.queue[0].pin = Zeroizing::new("synthetic mp".into());
        o.queue[0].quick_pin = Zeroizing::new("1357".into());
        let (_, answer) = o.decide(UiAction::Primary).unwrap();
        assert!(matches!(
            answer,
            PromptAnswer::Unlock {
                quick_unlock_pin: None,
                ..
            }
        ));
    }

    /// The "insert your key" note (2026-11-24) changes only the note: no new revision, no "joined"
    /// marks, nothing to confirm again.
    #[test]
    fn the_key_missing_note_is_not_new_content() {
        let mut o = Overlay::empty(0);
        let _ = o.handle(Message::Daemon(Some(Event::Prompt(access(1, "read “a”")))));
        o.mapped = true;
        assert_eq!(shown_title(o.shown_request()), Some((1, "read “a”".into())));
        let mut flagged = access(1, "read “a”");
        flagged.key_missing = true;
        let _ = o.handle(Message::Daemon(Some(Event::Prompt(flagged))));
        assert!(o.queue[0].prompt.key_missing);
        assert_eq!(o.queue[0].revisions, 0);
        assert_eq!(o.queue[0].before, None);
        assert!(o.shown_request().is_none(), "nothing new to confirm");
        let _ = o.handle(Message::Daemon(Some(Event::Prompt(access(1, "read “a”")))));
        assert!(!o.queue[0].prompt.key_missing);
        assert_eq!(o.queue[0].revisions, 0);
    }

    /// D114: the reader's note changes while the owner types the PIN. The field keeps its text and
    /// still takes keys, and there is nothing new to confirm.
    #[test]
    fn the_fingerprint_note_keeps_the_typed_pin() {
        let verify = |fingerprint| Prompt {
            prompt_id: 5,
            kind: PromptKind::VerifyUser {
                purpose: "sign in to example.com with a passkey".into(),
                method: PromptUnlockMethod::QuickUnlockPin,
                attempts_left: Some(5),
                error: None,
            },
            timeout_seconds: 60,
            audience: Default::default(),
            requester_pid: None,
            fallback_reason: None,
            key_missing: false,
            fingerprint,
        };
        let mut o = Overlay::empty(0);
        let _ = o.handle(Message::Daemon(Some(Event::Prompt(verify(None)))));
        o.mapped = true;
        o.armed_at_ms = 0;
        let _ = o.handle(Message::Pin(Typed(Zeroizing::new("47".into()))));
        for state in [
            pvault_native::ipc::FingerprintState::Ready,
            pvault_native::ipc::FingerprintState::NoMatch,
        ] {
            let _ = o.handle(Message::Daemon(Some(Event::Prompt(verify(Some(state))))));
            assert_eq!(o.queue[0].prompt.fingerprint, Some(state));
            assert_eq!(o.queue.len(), 1);
            assert_eq!(o.queue[0].pin.as_str(), "47");
            assert_eq!(o.armed_at_ms, 0, "the input guard doesn't start again");
            let _ = view::view(o.queue.front(), 1, 0, false);
        }
    }

    #[test]
    fn confirms_what_it_shows() {
        let mut o = Overlay::empty(0);
        let _ = o.handle(Message::Daemon(Some(Event::Prompt(access(1, "read “a”")))));
        let _ = o.handle(Message::Daemon(Some(Event::Prompt(access(2, "read “z”")))));
        assert_eq!(o.shown_request().map(|_| ()), None, "window not open yet");
        o.mapped = true;
        assert_eq!(shown_title(o.shown_request()), Some((1, "read “a”".into())));
        assert!(o.shown_request().is_none(), "once per content");
        // More requests joined: the same id, new content, shown again.
        let _ = o.handle(Message::Daemon(Some(Event::Prompt(access(
            1,
            "read 2 items: “a”, “b”",
        )))));
        assert_eq!(o.queue.len(), 2, "updated in place");
        assert_eq!(o.queue[0].revisions, 1);
        // L-Prompts2 4: the rows that joined are marked against the content shown before.
        assert_eq!(o.queue[0].before.as_deref(), Some("read “a”"));
        let PromptKind::ApproveSecretAccess { item_title, .. } = &o.queue[0].prompt.kind else {
            panic!("keyring approval")
        };
        let rows = pvault_ui::daemon_text::batch_rows(item_title);
        assert_eq!(
            pvault_ui::daemon_text::batch_joined(o.queue[0].before.as_deref(), &rows),
            vec![false, true]
        );
        let _ = view::view(o.queue.front(), 2, 1_000, false);
        assert_eq!(
            shown_title(o.shown_request()),
            Some((1, "read 2 items: “a”, “b”".into()))
        );
        // The prompt queued behind it was never confirmed: only once it is the front one.
        o.queue[1].confirmed = false;
        let _ = o.handle(Message::Daemon(Some(Event::PromptClosed { prompt_id: 1 })));
        o.mapped = true;
        assert_eq!(shown_title(o.shown_request()), Some((2, "read “z”".into())));
        // What a fingerprint may answer is confirmed too (D114), also only at the front.
        let ssh = |id| Prompt {
            kind: PromptKind::ApproveSshUse {
                key_name: "Synthetic key".into(),
                client: "ssh".into(),
                fingerprint: String::new(),
                purpose: String::new(),
                forwarded: false,
                once_per_unlock: false,
            },
            ..access(id, "")
        };
        let mut s = Overlay::empty(0);
        s.mapped = true;
        let _ = s.handle(Message::Daemon(Some(Event::Prompt(ssh(7)))));
        let _ = s.handle(Message::Daemon(Some(Event::Prompt(ssh(8)))));
        s.mapped = true;
        let id = |r: Option<Request>| match r {
            Some(Request::PromptShown { prompt_id, .. }) => Some(prompt_id),
            _ => None,
        };
        assert_eq!(id(s.shown_request()), Some(7));
        assert_eq!(id(s.shown_request()), None);
        let _ = s.handle(Message::Daemon(Some(Event::PromptClosed { prompt_id: 7 })));
        s.mapped = true;
        assert_eq!(id(s.shown_request()), Some(8));
        // Other kinds are never confirmed.
        let mut p = queued(PromptKind::SecurityKeyPin {
            attempts_left: None,
            purpose: None,
        });
        p.mapped = true;
        assert!(p.shown_request().is_none());
    }

    /// The compositor's close request (Super+Q) denies the front prompt: an approval gets `Deny`,
    /// a PIN / touch / low-retries prompt `Cancel`; never `Approve` or a secret, and never nothing
    /// (the request would hang until it times out).
    #[test]
    fn close_request_denies() {
        let cases = [
            (
                PromptKind::ApproveSecretAccess {
                    app: "firefox".into(),
                    item_title: "read".into(),
                },
                true,
            ),
            (
                PromptKind::ApproveSshUse {
                    key_name: "k".into(),
                    client: "ssh".into(),
                    fingerprint: "SHA256:fake".into(),
                    purpose: "git".into(),
                    forwarded: false,
                    once_per_unlock: false,
                },
                true,
            ),
            (
                PromptKind::ApproveRelease {
                    what: "the password".into(),
                    item_title: "Example".into(),
                    requester: "pv".into(),
                },
                true,
            ),
            (
                PromptKind::TouchSecurityKey {
                    purpose: "approve".into(),
                    several_keys: false,
                },
                false,
            ),
            (
                PromptKind::SecurityKeyPin {
                    attempts_left: Some(3),
                    purpose: None,
                },
                false,
            ),
            (PromptKind::PinRetriesLow { attempts_left: 1 }, false),
        ];
        for (kind, approval) in cases {
            let mut o = queued(kind.clone());
            // A typed PIN is not sent by a close.
            o.queue[0].pin = Zeroizing::new("123456".into());
            o.queue[0].understood = true;
            let (id, answer) = o.decide(CLOSE_ACTION).expect("a close answers");
            assert_eq!(id, 7);
            if approval {
                assert!(matches!(answer, PromptAnswer::Deny), "{kind:?}");
            } else {
                assert!(matches!(answer, PromptAnswer::Cancel), "{kind:?}");
            }
            assert!(o.queue[0].answered(), "{kind:?}: shows the working state");
            // A second close (or Esc) sends nothing more.
            assert!(o.decide(CLOSE_ACTION).is_none());
            assert!(o.decide(UiAction::Cancel).is_none());
        }
        // Nothing queued: nothing to answer.
        assert!(Overlay::empty(0).decide(CLOSE_ACTION).is_none());
    }

    /// Enter / a click on a touch approval sends nothing (only the key approves).
    #[test]
    fn primary_never_approves_a_touch_prompt() {
        let mut o = queued(PromptKind::ApproveSecretAccess {
            app: "firefox".into(),
            item_title: "read".into(),
        });
        assert!(o.decide(UiAction::Primary).is_none());
        assert!(!o.queue[0].answered());
    }

    fn pair_kind(stage: PairStage) -> PromptKind {
        PromptKind::PairBrowser {
            label: "Edge on Linux".into(),
            pairing_short: "1a2b3c4d".into(),
            stage,
            error: None,
            attempts_left: 3,
            code: (stage == PairStage::ShowCode).then(|| "VGQH3F".to_owned()),
        }
    }

    /// D65: the code is tidied as typed (after the input guard), an incomplete code isn't sent,
    /// Enter sends the code once as a `Secret`, Esc (Deny) and a close request cancel.
    #[test]
    fn pairing_code_entry() {
        assert_eq!(pair_code(" ab-c1 23x"), "ABC123");
        assert_eq!(pair_code("żółw9"), "W9");
        let mut o = queued(pair_kind(PairStage::EnterCode));
        o.armed_at_ms = 0;
        let _ = o.handle(Message::Pin(Typed(Zeroizing::new("abc-1".into()))));
        assert_eq!(o.queue[0].pin.as_str(), "ABC1");
        assert!(
            o.decide(UiAction::Primary).is_none(),
            "incomplete: not sent"
        );
        assert!(!o.queue[0].answered());
        let _ = o.handle(Message::Pin(Typed(Zeroizing::new("abc-12zz".into()))));
        assert_eq!(o.queue[0].pin.as_str(), "ABC12Z");
        let (id, answer) = o.decide(UiAction::Primary).expect("Enter sends the code");
        assert_eq!(id, 7);
        match answer {
            PromptAnswer::Secret(s) => assert_eq!(s.expose(), b"ABC12Z"),
            other => panic!("{other:?}"),
        }
        assert!(o.queue[0].pin.is_empty(), "wiped once sent");
        assert!(o.decide(UiAction::Primary).is_none(), "no double answer");
        for action in [UiAction::Cancel, UiAction::Deny, CLOSE_ACTION] {
            let mut o = queued(pair_kind(PairStage::EnterCode));
            o.queue[0].pin = Zeroizing::new("ABC123".into());
            let (_, answer) = o.decide(action).unwrap();
            assert!(matches!(answer, PromptAnswer::Cancel), "{action:?}");
        }
    }

    /// D65: the touch, the code-2 stage (v2.2) and an unknown stage: Enter sends nothing, Esc
    /// cancels.
    #[test]
    fn pairing_touch_only_cancels() {
        for stage in [PairStage::Touch, PairStage::ShowCode, PairStage::Unknown] {
            let mut o = queued(pair_kind(stage));
            o.queue[0].pin = Zeroizing::new("ABC123".into());
            assert!(o.decide(UiAction::Primary).is_none());
            let (_, answer) = o.decide(UiAction::Cancel).unwrap();
            assert!(matches!(answer, PromptAnswer::Cancel), "{stage:?}");
        }
    }

    /// D65: a wrong code closes the prompt and the daemon asks again (a new id) with the error.
    #[test]
    fn pairing_wrong_code_asks_again() {
        let mut o = Overlay::empty(0);
        let p = |id, error: Option<&str>, left| Prompt {
            prompt_id: id,
            kind: PromptKind::PairBrowser {
                label: "Edge on Linux".into(),
                pairing_short: "1a2b3c4d".into(),
                stage: PairStage::EnterCode,
                error: error.map(str::to_owned),
                attempts_left: left,
                code: None,
            },
            timeout_seconds: 120,
            audience: Default::default(),
            requester_pid: None,
            fallback_reason: None,
            key_missing: false,
            fingerprint: None,
        };
        let _ = o.handle(Message::Daemon(Some(Event::Prompt(p(1, None, 3)))));
        let _ = o.handle(Message::Daemon(Some(Event::PromptClosed { prompt_id: 1 })));
        let _ = o.handle(Message::Daemon(Some(Event::Prompt(p(
            2,
            Some("That code doesn't match."),
            2,
        )))));
        assert_eq!(o.front_id(), Some(2));
        assert!(matches!(
            &o.queue[0].prompt.kind,
            PromptKind::PairBrowser {
                error: Some(_),
                attempts_left: 2,
                ..
            }
        ));
        assert!(o.queue[0].pin.is_empty(), "a fresh field");
    }

    /// The prompt overlay (the unlock prompt, the keyring approval, pairing, a touch, the master
    /// password, D66 verification) builds with both token sets, and the theme comes from the
    /// daemon's status, parsed (an unknown id is graphite).
    #[test]
    fn prompts_render_with_both_token_sets() {
        let kinds = [
            unlock_kind(PromptUnlockMethod::QuickUnlockPin, 1, 0),
            unlock_kind(PromptUnlockMethod::MasterPassword, 2, 1),
            access(1, "read “a”").kind,
            pair_kind(PairStage::EnterCode),
            pair_kind(PairStage::ShowCode),
            PromptKind::TouchSecurityKey {
                purpose: "sign-in".into(),
                several_keys: false,
            },
            PromptKind::ConfirmMasterPassword {
                purpose: "turn off quick unlock".into(),
                changes: Vec::new(),
                offer_quick_pin: false,
                quick_pin_survives_restart: false,
            },
            PromptKind::VerifyUser {
                purpose: "create a passkey".into(),
                method: PromptUnlockMethod::QuickUnlockPin,
                attempts_left: Some(2),
                error: None,
            },
        ];
        for theme in pvault_core::theme::Theme::ALL {
            color::with_theme(theme, || {
                for k in kinds.clone() {
                    let o = queued(k);
                    let _ = o.view(window::Id::unique());
                }
                assert_eq!(color::current_theme(), theme);
            });
        }
    }

    #[test]
    fn the_window_is_a_fixed_size_dialog() {
        let w = window_settings();
        assert_eq!(w.min_size, Some(w.size));
        assert_eq!(w.max_size, Some(w.size));
        assert!(!w.resizable);
        assert!(!w.exit_on_close_request, "a close request must deny first");
        assert_eq!(w.platform_specific.application_id, APP_ID);
    }

    fn verify_kind(method: PromptUnlockMethod) -> PromptKind {
        PromptKind::VerifyUser {
            purpose: "sign in to pk.test with a passkey".into(),
            method,
            attempts_left: (method == PromptUnlockMethod::QuickUnlockPin).then_some(5),
            error: None,
        }
    }

    /// D66: Enter on the verify prompt sends the PIN (or, after Ctrl+M, the master password) as
    /// an `Unlock` answer naming it, once, wiping the field; never a quick-unlock PIN to seal.
    /// The PIN only while the daemon offers it; Esc and a close request cancel.
    #[test]
    fn verify_prompt_pin_or_master_password() {
        let mut o = queued(verify_kind(PromptUnlockMethod::QuickUnlockPin));
        assert_eq!(o.queue[0].method, PromptUnlockMethod::QuickUnlockPin);
        assert!(!o.queue[0].offers_quick_pin());
        assert!(o.decide(UiAction::Primary).is_none(), "empty field");
        o.queue[0].pin = Zeroizing::new("4711".into());
        let (id, answer) = o.decide(UiAction::Primary).expect("Enter sends");
        assert_eq!(id, 7);
        let PromptAnswer::Unlock {
            method,
            secret,
            quick_unlock_pin,
        } = answer
        else {
            panic!("an unlock answer")
        };
        assert_eq!(method, PromptUnlockMethod::QuickUnlockPin);
        assert_eq!(secret.expose(), b"4711");
        assert!(quick_unlock_pin.is_none());
        assert!(o.queue[0].pin.is_empty(), "wiped once sent");
        assert!(o.decide(UiAction::Primary).is_none(), "once");

        let mut o = queued(verify_kind(PromptUnlockMethod::QuickUnlockPin));
        o.queue[0].pin = Zeroizing::new("47".into());
        let _ = o.toggle_method();
        assert_eq!(o.queue[0].method, PromptUnlockMethod::MasterPassword);
        assert!(o.queue[0].pin.is_empty(), "the other field starts empty");
        o.queue[0].pin = Zeroizing::new("synthetic master password".into());
        let (_, answer) = o.decide(UiAction::Primary).unwrap();
        assert!(matches!(
            answer,
            PromptAnswer::Unlock {
                method: PromptUnlockMethod::MasterPassword,
                ..
            }
        ));

        let mut o = queued(verify_kind(PromptUnlockMethod::MasterPassword));
        let _ = o.toggle_method();
        assert_eq!(
            o.queue[0].method,
            PromptUnlockMethod::MasterPassword,
            "no PIN"
        );
        for a in [UiAction::Cancel, CLOSE_ACTION] {
            let mut o = queued(verify_kind(PromptUnlockMethod::QuickUnlockPin));
            o.queue[0].pin = Zeroizing::new("4711".into());
            let (_, answer) = o.decide(a).unwrap();
            assert!(matches!(answer, PromptAnswer::Cancel), "{a:?}");
        }
    }

    fn unlock_kind(method: PromptUnlockMethod, waiting: u32, failed: u32) -> PromptKind {
        PromptKind::UnlockVault {
            requester: "msedge".into(),
            wants: "to read keyring secrets".into(),
            unverified: None,
            method,
            waiting,
            wrong: failed > 0,
            error: (failed > 0).then(|| "Wrong PIN.".to_owned()),
            failed,
            revision: waiting + failed,
            offer_quick_pin: false,
            quick_pin_survives_restart: false,
        }
    }

    fn update(o: &mut Overlay, kind: PromptKind) {
        let p = Prompt {
            prompt_id: 7,
            kind,
            timeout_seconds: 60,
            audience: Default::default(),
            requester_pid: None,
            fallback_reason: None,
            key_missing: false,
            fingerprint: None,
        };
        o.queue[0].replace(p);
    }

    /// D61: Enter on the unlock prompt sends the typed PIN as an unlock (never an approval), and
    /// nothing while the field is empty; Esc and a close request cancel.
    #[test]
    fn unlock_prompt_enter_unlocks_only() {
        let mut o = queued(unlock_kind(PromptUnlockMethod::QuickUnlockPin, 1, 0));
        assert!(o.decide(UiAction::Primary).is_none(), "empty field");
        o.queue[0].pin = Zeroizing::new("2718".into());
        let (id, answer) = o.decide(UiAction::Primary).expect("Enter unlocks");
        assert_eq!(id, 7);
        let PromptAnswer::Unlock { method, secret, .. } = answer else {
            panic!("an unlock answer")
        };
        assert_eq!(method, PromptUnlockMethod::QuickUnlockPin);
        assert_eq!(secret.expose(), b"2718");
        assert!(o.queue[0].pin.is_empty(), "wiped once sent");
        assert!(o.queue[0].answered(), "busy");
        assert!(o.decide(UiAction::Primary).is_none());

        for a in [UiAction::Cancel, CLOSE_ACTION] {
            let mut o = queued(unlock_kind(PromptUnlockMethod::QuickUnlockPin, 1, 0));
            o.queue[0].pin = Zeroizing::new("2718".into());
            let (_, answer) = o.decide(a).unwrap();
            assert!(matches!(answer, PromptAnswer::Cancel), "{a:?}");
        }
    }

    /// Ctrl+M switches to the master password and back; the PIN only while the daemon offers it.
    #[test]
    fn unlock_prompt_switches_to_the_master_password() {
        let mut o = queued(unlock_kind(PromptUnlockMethod::QuickUnlockPin, 1, 0));
        o.queue[0].pin = Zeroizing::new("27".into());
        let _ = o.toggle_method();
        assert_eq!(o.queue[0].method, PromptUnlockMethod::MasterPassword);
        assert!(o.queue[0].pin.is_empty(), "the other field starts empty");
        o.queue[0].pin = Zeroizing::new("synthetic master password".into());
        let (_, answer) = o.decide(UiAction::Primary).unwrap();
        assert!(matches!(
            answer,
            PromptAnswer::Unlock {
                method: PromptUnlockMethod::MasterPassword,
                ..
            }
        ));
        let mut o = queued(unlock_kind(PromptUnlockMethod::QuickUnlockPin, 1, 0));
        let _ = o.toggle_method();
        let _ = o.toggle_method();
        assert_eq!(o.queue[0].method, PromptUnlockMethod::QuickUnlockPin);
        // The daemon takes only the master password: no way back to the PIN.
        let mut o = queued(unlock_kind(PromptUnlockMethod::MasterPassword, 1, 0));
        assert_eq!(o.queue[0].method, PromptUnlockMethod::MasterPassword);
        let _ = o.toggle_method();
        assert_eq!(o.queue[0].method, PromptUnlockMethod::MasterPassword);
    }

    /// The daemon's updates: a failed attempt ends the busy state (wrong PIN shown), MP required
    /// forces the master password, more apps waiting changes only the count.
    #[test]
    fn unlock_prompt_updates_in_place() {
        let mut o = queued(unlock_kind(PromptUnlockMethod::QuickUnlockPin, 1, 0));
        o.queue[0].pin = Zeroizing::new("0000".into());
        let _ = o.decide(UiAction::Primary).unwrap();
        update(
            &mut o,
            unlock_kind(PromptUnlockMethod::QuickUnlockPin, 2, 0),
        );
        assert!(o.queue[0].answered(), "a count change keeps the busy state");
        update(
            &mut o,
            unlock_kind(PromptUnlockMethod::QuickUnlockPin, 2, 1),
        );
        assert!(!o.queue[0].answered(), "a wrong PIN ends it");
        assert_eq!(o.queue[0].method, PromptUnlockMethod::QuickUnlockPin);
        update(
            &mut o,
            unlock_kind(PromptUnlockMethod::MasterPassword, 2, 2),
        );
        assert_eq!(o.queue[0].method, PromptUnlockMethod::MasterPassword);
        assert_eq!(o.queue.len(), 1, "replaced, not queued again");
    }

    /// After the unlock the approval comes next in the same window, and Enter still approves
    /// nothing there.
    #[test]
    fn the_approval_after_an_unlock_has_no_approving_click() {
        let mut o = queued(unlock_kind(PromptUnlockMethod::QuickUnlockPin, 1, 0));
        o.queue.push_back(Open::new(
            Prompt {
                prompt_id: 8,
                kind: PromptKind::ApproveSecretAccess {
                    app: "msedge".into(),
                    item_title: "read \u{201c}Edge Safe Storage\u{201d}".into(),
                },
                timeout_seconds: 60,
                audience: Default::default(),
                requester_pid: None,
                fallback_reason: None,
                key_missing: false,
                fingerprint: None,
            },
            0,
        ));
        o.queue[0].pin = Zeroizing::new("2718".into());
        assert!(o.decide(UiAction::Primary).is_some());
        let _ = o.remove(7);
        assert_eq!(o.front_id(), Some(8));
        assert!(o.decide(UiAction::Primary).is_none());
        assert!(!o.queue[0].answered());
        let (_, a) = o.decide(UiAction::Cancel).unwrap();
        assert!(matches!(a, PromptAnswer::Cancel | PromptAnswer::Deny));
    }

    /// Review M2: keys and Enter right after the prompt appears (or changes) are dropped; Esc
    /// still works.
    #[test]
    fn early_keys_are_dropped() {
        let mut o = queued(unlock_kind(PromptUnlockMethod::QuickUnlockPin, 1, 0));
        o.armed_at_ms = now_ms();
        let _ = o.update(Message::Pin(Typed(Zeroizing::new("ls -la".into()))));
        assert!(o.queue[0].pin.is_empty(), "dropped, not buffered");
        let _ = o.update(Message::Act(UiAction::Primary));
        assert!(!o.queue[0].answered());
        assert!(!o.input_ready(o.armed_at_ms + INPUT_GUARD_MS - 1));
        assert!(o.input_ready(o.armed_at_ms + INPUT_GUARD_MS));
        o.armed_at_ms = now_ms() - INPUT_GUARD_MS;
        let _ = o.update(Message::Pin(Typed(Zeroizing::new("2718".into()))));
        assert_eq!(o.queue[0].pin.as_str(), "2718");
    }

    /// Review I1: after an unlock here, the approvals that follow are marked as the second step.
    #[test]
    fn approvals_after_an_unlock_are_a_second_step() {
        let mut o = queued(unlock_kind(PromptUnlockMethod::QuickUnlockPin, 1, 0));
        o.queue[0].pin = Zeroizing::new("2718".into());
        assert!(o.decide(UiAction::Primary).is_some());
        o.queue.push_back(Open::new(
            Prompt {
                prompt_id: 9,
                kind: PromptKind::ApproveSecretAccess {
                    app: "msedge".into(),
                    item_title: "read".into(),
                },
                timeout_seconds: 60,
                audience: Default::default(),
                requester_pid: None,
                fallback_reason: None,
                key_missing: false,
                fingerprint: None,
            },
            0,
        ));
        let _ = o.remove(7);
        assert!(o.after_unlock);
        let _ = o.remove(9);
        assert!(!o.after_unlock, "reset when the queue empties");
        // A cancelled unlock prompt is no first step.
        let mut o = queued(unlock_kind(PromptUnlockMethod::QuickUnlockPin, 1, 0));
        let _ = o.decide(UiAction::Cancel);
        let _ = o.remove(7);
        assert!(!o.after_unlock);
    }

    #[test]
    fn typed_pins_are_not_printed() {
        let t = Typed(Zeroizing::new("123456".into()));
        assert!(!format!("{:?}", Message::Pin(t)).contains("123456"));
    }
}
