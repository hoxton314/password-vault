//! `pvault-picker --tray-panel`: the tray's **quick-use panel** (design C v2, board 07b
//! `L-TrayPeek`; docs/linux-tray.md). A left click on the tray icon makes the daemon start it with
//! its IPC connection on **stdin** (one end of a socket pair the daemon serves,
//! `pvault-daemon/src/panel.rs`); a second click closes it.
//!
//! A 360 px wlr-layer-shell surface on the `top` layer, anchored top-right on the output the
//! daemon names (`--output`), flush under the bar, its right edge `--margin-right` px from the
//! output's edge (in line with the icon). Keyboard interactivity **on demand**: Hyprland gives it
//! the keyboard when it maps (the cursor is in search). A click on another window moves the focus
//! away, which iced_layershell reports as `Unfocused` (`wl_keyboard.leave`), and so does the
//! pointer merely crossing a window under Hyprland's `follow_mouse = 1` (the default): the client
//! gets the same `leave` for both. So focus loss closes the panel only once the pointer has been
//! outside the panel for [`RETURN_GRACE`], and never in the first [`OPEN_GRACE`]. The pointer on
//! the panel cancels it: under follow-mouse Hyprland hands an on-demand layer surface the keyboard
//! back on any motion over it (`mouseMoveUnified` → `rawSurfaceFocus`), but iced_layershell 0.19.1
//! reports no `Focused` for that second `wl_keyboard.enter` on the same surface (layershellev's
//! `update_current_surface` returns early on an unchanged surface), so the pointer is what the
//! panel watches. Esc closes it too.
//!
//! **What it gets** (TM-R54): item summaries (what the hotkey picker gets), TOTP codes to show,
//! its own generator output. **Never a password**: Enter / Ctrl+B / Ctrl+T ask the daemon to copy
//! (`CopyToClipboard`), and only "copied" comes back. Copies and codes need no touch while
//! someone typed the PIN or master password since the last lock (`PanelStatus::factor_typed`);
//! otherwise each one is approved with a key touch in the prompt window, or the user confirms the
//! PIN / master password here once ("Confirm it's you"), which counts as typing it. Sensitive
//! items ask for the master password again (D24, the daemon's re-auth prompt, shown inline here).
//!
//! Views: two tabs while unlocked, like the extension popup's Logins | Paste: Home ("Logins":
//! codes, recent items, search) and Pastes (the newest pastes, Copy, "Send clipboard"); Ctrl+1 /
//! Ctrl+2 or Ctrl+Tab switch. Then Peek (one item, no reveal), Generate, Locked (PIN or master
//! password; "server unreachable" disables the field), Confirm.
//!
//! **One size.** The surface is [`WIDTH`] × [`HEIGHT`] in every view and state and never asks
//! the compositor for another: the parts that come and go (codes, rows, pastes, the clipboard
//! countdown, notes, prompts, the strips) live in a scrolling middle or take its room. It used to
//! follow its content, which changed with no input from the user (internal development note).

mod pastes;
mod view;

pub use pastes::{PASTE_ROWS, panel_may_send, send_clipboard_request};

use std::collections::{HashMap, HashSet};
use std::os::fd::AsFd;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use iced::keyboard::key::Named;
use iced::keyboard::{Key, Modifiers};
use iced::{Subscription, Task};
use iced_layershell::reexport::{Anchor, KeyboardInteractivity, Layer};
use iced_layershell::settings::{LayerShellSettings, Settings, StartMode};
use iced_layershell::to_layer_message;
use pvault_core::generator::{
    DEFAULT_LENGTH, DEFAULT_SYMBOLS, MAX_PASSPHRASE_WORDS, MP_DICEWARE_WORDS, diceware_bits,
};
use pvault_native::clipboard::{
    ClearScheduler, ClipboardBackend, DetachedClearer, Fingerprint, WlClipboard, clear_if_unchanged,
};
use pvault_native::ipc::{
    ClientError, ClientKind, CopyWhat, ErrorCode, Event, GeneratorOptions, IpcClient, ItemFilter,
    ItemSummary, LockReason, Prompt, PromptAnswer, PromptKind, Reply, Request, SecretField,
    SessionState, SessionStatus,
};
use tokio::sync::{Mutex, broadcast};
use zeroize::Zeroizing;

use crate::search::{Candidate, SearchState};

/// The panel's width (board 07b).
pub const WIDTH: u32 = 360;
/// The panel's height, the same in every view and state (the content scrolls inside it). It fits
/// the Logins tab's usual content (three codes, five recent items) without scrolling, and the
/// locked view's longest form (quick-unlock PIN, error, "server unreachable").
pub const HEIGHT: u32 = 600;
/// The gap under the bar. None (the design draws 6 px): any gap lies over the windows below
/// (`gaps_out` is 2 px on the desktop), and under `follow_mouse = 1` the pointer crossing it on the way
/// from the icon to the panel gives that window the keyboard, which closed the panel.
pub const TOP_GAP: i32 = 0;
/// The search field's id (focused on open).
pub const SEARCH_ID: &str = "pvault-tray-search";
/// The unlock / confirm field's id.
pub const UNLOCK_ID: &str = "pvault-tray-unlock";
/// The quick-unlock PIN field under the master password.
pub const QUICK_PIN_ID: &str = "pvault-tray-quick-pin";
/// The re-auth field's id.
pub const REAUTH_ID: &str = "pvault-tray-reauth";
/// The layer-shell namespace.
pub const NAMESPACE: &str = "pvault-tray-panel";
/// How many one-time codes Home shows.
pub const CODES: usize = 3;
/// How many recent items (or search results) Home shows.
pub const ROWS: usize = 5;
/// Focus lost this soon after opening never closes the panel (the compositor settling, the
/// pointer finding its way off the bar). Separate from [`INPUT_GUARD`], which is about keys.
pub const OPEN_GRACE: Duration = Duration::from_millis(500);
/// After a focus loss, the pointer outside the panel this long closes it. Hovering a window takes
/// the focus under follow-mouse, and moving back onto the panel returns it, so an overshoot past
/// the panel's edge doesn't close it; a click elsewhere closes it this much later.
pub const RETURN_GRACE: Duration = Duration::from_millis(400);
/// Typing and keyboard actions (Enter included) are ignored this long after the panel maps or
/// changes view, like the D61 prompt: keys meant for the window that had the focus must not copy
/// or become an unlock attempt. Esc still closes.
pub const INPUT_GUARD: Duration = Duration::from_millis(600);
/// Longest password the length slider offers.
pub const MAX_UI_LENGTH: u32 = 64;
/// Fewest passphrase words the slider offers (≈ 64.6 bits, the generator floor).
pub const MIN_WORDS: u32 = 5;
/// Shortest password the slider offers (the generator's own floor).
pub const MIN_UI_LENGTH: u32 = pvault_core::generator::MIN_LENGTH as u32;

/// Untrusted text for display.
fn c(s: &str) -> String {
    pvault_native::ipc::text::clean(s)
}

/// Where the daemon put the panel (`--output`, `--margin-right`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Args {
    /// The output, if the daemon knew it.
    pub output: Option<String>,
    /// Gap between the panel's right edge and the output's.
    pub margin_right: i32,
}

/// Parses the arguments after `--tray-panel`.
pub fn parse_args(args: &[String]) -> Option<Args> {
    let mut a = Args {
        output: None,
        margin_right: 6,
    };
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--output" => a.output = Some(it.next()?.clone()),
            "--margin-right" => a.margin_right = it.next()?.parse().ok()?,
            _ => return None,
        }
    }
    Some(a)
}

/// The unlocked panel's two tabs (the extension popup's Logins | Paste split).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Tab {
    /// Codes, recent items, search ([`View::Home`]).
    #[default]
    Logins,
    /// The newest pastes and "Send clipboard" ([`View::Pastes`]).
    Pastes,
}

/// Which view is up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum View {
    /// The Logins tab: codes, recent items, search.
    Home,
    /// The Pastes tab.
    Pastes,
    /// One item (by id).
    Peek(String),
    /// The quick generator.
    Generate,
    /// Locked: unlock here.
    Locked,
    /// Unlocked, but nobody typed the factor this lock period: confirm it to copy without touches.
    Confirm,
    /// Unlocked after a master password, quick unlock on but no PIN for this boot: set it.
    SetPin,
}

/// What a key press does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Act {
    /// Close the panel.
    Close,
    /// Selection up.
    Up,
    /// Selection down.
    Down,
    /// Copy (by the daemon) a field of the selected / peeked item.
    Copy(CopyWhat),
    /// Open the peek of the selected item.
    Peek,
    /// Back to Home.
    Back,
    /// The generator (Home) or a new value (Generate).
    Generate,
    /// Open the app (Home) / the website (Peek).
    Open,
    /// Copy the generated value.
    CopyGenerated,
    /// Unlock / confirm with what was typed.
    Submit,
    /// PIN ↔ master password.
    ToggleMethod,
    /// Send the master password typed for a sensitive item.
    SubmitReauth,
    /// Cancel the re-auth.
    CancelReauth,
    /// Tab / Shift+Tab between the master password and the quick-unlock PIN.
    NextField(bool),
    /// Ctrl+1 / Ctrl+2: that tab.
    ShowTab(Tab),
    /// Ctrl+Tab (or Ctrl+Shift+Tab): the other tab.
    SwitchTab,
    /// Enter on the Pastes tab: copy the selected paste (the daemon copies).
    CopyPaste,
}

/// The context a key is read in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyCtx {
    /// Home (the Logins tab).
    Home,
    /// The Pastes tab.
    Pastes,
    /// Peek.
    Peek,
    /// Generate.
    Generate,
    /// Locked or Confirm (a secret field has focus).
    Unlock,
    /// A re-auth field is up.
    Reauth,
}

/// The shortcut for a key press in `ctx`, if any. Plain letters go to the fields.
pub fn action_for(ctx: KeyCtx, key: &Key, mods: Modifiers) -> Option<Act> {
    let ctrl = |c: &str| {
        mods.control()
            && !mods.alt()
            && matches!(key, Key::Character(k) if k.eq_ignore_ascii_case(c))
    };
    let named = |n: Named| key == &Key::Named(n) && !mods.control() && !mods.alt();
    if ctx == KeyCtx::Reauth {
        return if named(Named::Enter) {
            Some(Act::SubmitReauth)
        } else if named(Named::Escape) {
            Some(Act::CancelReauth)
        } else {
            None
        };
    }
    if named(Named::Escape) {
        return Some(Act::Close);
    }
    // The tab keys, on either tab.
    if matches!(ctx, KeyCtx::Home | KeyCtx::Pastes) {
        if ctrl("1") {
            return Some(Act::ShowTab(Tab::Logins));
        }
        if ctrl("2") {
            return Some(Act::ShowTab(Tab::Pastes));
        }
        if key == &Key::Named(Named::Tab) && mods.control() && !mods.alt() {
            return Some(Act::SwitchTab);
        }
    }
    match ctx {
        KeyCtx::Pastes => {
            if named(Named::ArrowUp) {
                Some(Act::Up)
            } else if named(Named::ArrowDown) {
                Some(Act::Down)
            } else if named(Named::Enter) {
                Some(Act::CopyPaste)
            } else if ctrl("g") {
                Some(Act::Generate)
            } else if ctrl("o") {
                Some(Act::Open)
            } else {
                None
            }
        }
        KeyCtx::Home => {
            if named(Named::ArrowUp) {
                Some(Act::Up)
            } else if named(Named::ArrowDown) {
                Some(Act::Down)
            } else if named(Named::ArrowRight) {
                Some(Act::Peek)
            } else if named(Named::Enter) {
                Some(Act::Copy(CopyWhat::Password))
            } else if ctrl("b") {
                Some(Act::Copy(CopyWhat::Username))
            } else if ctrl("t") {
                Some(Act::Copy(CopyWhat::Otp))
            } else if ctrl("g") {
                Some(Act::Generate)
            } else if ctrl("o") {
                Some(Act::Open)
            } else {
                None
            }
        }
        KeyCtx::Peek => {
            if named(Named::ArrowLeft) || named(Named::Backspace) {
                Some(Act::Back)
            } else if named(Named::Enter) {
                Some(Act::Copy(CopyWhat::Password))
            } else if ctrl("b") {
                Some(Act::Copy(CopyWhat::Username))
            } else if ctrl("t") {
                Some(Act::Copy(CopyWhat::Otp))
            } else if ctrl("o") {
                Some(Act::Open)
            } else {
                None
            }
        }
        KeyCtx::Generate => {
            if named(Named::ArrowLeft) || named(Named::Backspace) {
                Some(Act::Back)
            } else if named(Named::Enter) {
                Some(Act::CopyGenerated)
            } else if ctrl("g") {
                Some(Act::Generate)
            } else {
                None
            }
        }
        KeyCtx::Unlock => {
            if named(Named::Enter) {
                Some(Act::Submit)
            } else if key == &Key::Named(Named::Tab) && !mods.control() && !mods.alt() {
                Some(Act::NextField(!mods.shift()))
            } else if ctrl("m") {
                Some(Act::ToggleMethod)
            } else {
                None
            }
        }
        KeyCtx::Reauth => None,
    }
}

/// A one-time code on display (wiped on drop).
#[derive(Debug, Clone)]
pub struct Code {
    code: Zeroizing<String>,
    period: u32,
    expires: Instant,
}

impl Code {
    fn left(&self) -> u32 {
        u32::try_from(
            self.expires
                .saturating_duration_since(Instant::now())
                .as_secs(),
        )
        .unwrap_or(0)
    }
}

/// What is on the clipboard (for the countdown and "Clear now").
#[derive(Debug, Clone)]
pub struct Clip {
    /// "Password copied".
    pub label: String,
    /// The item and field it came from (the peek shows "copied" on that row).
    pub from: Option<(String, CopyWhat)>,
    total: u32,
    until: Instant,
    /// Set when this panel copied it itself (a generated value, a website): it clears it itself.
    own: Option<Fingerprint>,
}

impl Clip {
    fn left(&self) -> u32 {
        u32::try_from(
            self.until
                .saturating_duration_since(Instant::now())
                .as_secs(),
        )
        .unwrap_or(0)
    }
}

/// Random password or passphrase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenMode {
    /// Random characters.
    Random,
    /// Words from the EFF list.
    Passphrase,
}

/// The quick generator's state.
#[derive(Debug, Clone)]
pub struct Gen {
    mode: GenMode,
    length: u32,
    words: u32,
    digits: bool,
    symbols: bool,
    value: Option<Zeroizing<String>>,
    busy: bool,
    generation: u64,
}

impl Default for Gen {
    fn default() -> Self {
        Self {
            mode: GenMode::Random,
            length: DEFAULT_LENGTH as u32,
            words: MP_DICEWARE_WORDS as u32,
            digits: true,
            symbols: true,
            value: None,
            busy: false,
            generation: 0,
        }
    }
}

impl Gen {
    fn options(&self) -> GeneratorOptions {
        match self.mode {
            GenMode::Passphrase => GeneratorOptions {
                passphrase: true,
                length: Some(self.words),
                digits: None,
                symbols: None,
            },
            GenMode::Random => GeneratorOptions {
                passphrase: false,
                length: Some(self.length),
                digits: Some(self.digits),
                symbols: Some(self.symbols),
            },
        }
    }

    /// Estimated bits (the desktop generator's formula).
    pub fn bits(&self) -> f64 {
        match self.mode {
            GenMode::Passphrase => diceware_bits(self.words as usize),
            GenMode::Random => {
                let pool = 52
                    + if self.digits { 10 } else { 0 }
                    + if self.symbols {
                        DEFAULT_SYMBOLS.len()
                    } else {
                        0
                    };
                f64::from(self.length) * (pool as f64).log2()
            }
        }
    }
}

/// A prompt the daemon routed to this panel for one of its requests.
#[derive(Debug, Clone)]
pub enum OwnPrompt {
    /// A key touch approves the copy (in the prompt window).
    Touch(u64),
    /// The master password again for a sensitive item (D24): typed here.
    Reauth {
        /// Prompt id.
        id: u64,
        /// The item's title.
        title: String,
    },
    /// Something the prompt window answers (the key's PIN): only pointed at.
    Elsewhere(u64),
}

impl OwnPrompt {
    fn id(&self) -> u64 {
        match self {
            Self::Touch(id) | Self::Reauth { id, .. } | Self::Elsewhere(id) => *id,
        }
    }
}

#[derive(Clone)]
struct Conn {
    client: Arc<IpcClient>,
    events: Arc<Mutex<broadcast::Receiver<Event>>>,
}

impl std::fmt::Debug for Conn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Conn")
    }
}

/// The panel's state.
pub struct Panel {
    conn: Option<Conn>,
    /// The handshake is done (the views show from then on).
    ready: bool,
    /// Couldn't connect, or the daemon went away.
    failed: Option<String>,
    status: SessionStatus,
    view: View,
    /// The tab Home / Pastes is on (Back from Generate, Confirm and Set PIN returns to it).
    tab: Tab,
    items: Vec<ItemSummary>,
    items_loaded: bool,
    search: SearchState,
    /// Selected row in Home (recent items, or search results while searching).
    sel: usize,
    codes: HashMap<String, Code>,
    fetching: HashSet<String>,
    clip: Option<Clip>,
    /// One line under the content ("Copying…", an error).
    note: Option<(pvault_ui::Tone, String)>,
    busy: bool,
    prompt: Option<OwnPrompt>,
    reauth: Zeroizing<String>,
    unlock: Zeroizing<String>,
    /// The quick-unlock PIN for this boot under the master password (or the SetPin view's PIN).
    quick_pin: Zeroizing<String>,
    use_mp: bool,
    unlock_error: Option<String>,
    unlocking: bool,
    /// "Try again" after "server unreachable": the field is enabled for one attempt.
    retry: bool,
    pwgen: Gen,
    opened: Instant,
    /// When the keyboard focus left, while it hasn't come back ([`RETURN_GRACE`]).
    focus_lost: Option<Instant>,
    /// Since when the pointer is outside the panel; `None` while it's on it.
    pointer_out: Option<Instant>,
    /// Keys and typing are ignored until then ([`INPUT_GUARD`]).
    guard_until: Instant,
    /// Codes that failed to load (refused, cancelled, wrong re-auth): not fetched again on their
    /// own until the next lock.
    code_failed: HashSet<String>,
    /// Item icons for the lists and the peek header (never a prompt; dropped at lock).
    icons: crate::item_icons::Icons,
    /// D72: the paste summaries (no content; dropped at lock).
    pastes: Vec<pvault_native::ipc::PasteSummary>,
    /// The paste service's state at the last list.
    paste_state: Option<pvault_native::ipc::PasteServiceState>,
    /// The last list failed (a daemon without Paste): the tab says so.
    paste_failed: bool,
    /// Selected row on the Pastes tab.
    paste_sel: usize,
    /// The `paste_seq` the list follows.
    paste_seq: Option<u64>,
    /// "Send clipboard"'s lifetime (`None` = the device's default).
    send_lifetime: Option<pvault_native::ipc::PasteLifetime>,
    /// The server's paste lifetime cap at the last list (D90): "∞" only without one.
    paste_cap: Option<u64>,
    /// The paste requests built (tests: TM-R54's allow-list).
    #[cfg(test)]
    paste_sent: Vec<&'static str>,
}

/// Messages. (`to_layer_message` adds the layer-shell variants.)
#[allow(missing_docs)]
#[to_layer_message]
#[derive(Debug, Clone)]
pub enum Message {
    /// The window opened or resized (a scale change resizes a layer surface): ask for its scale
    /// factor, so item icon tiles are drawn at their size in physical pixels.
    QueryScale(iced::window::Id),
    /// The window's scale factor.
    ScaleFactor(f32),
    Connected(Result<ConnMsg, String>),
    Daemon(Option<Event>),
    Status(Result<SessionStatus, String>),
    Items(Result<Vec<ItemSummary>, String>),
    Icons(crate::item_icons::Answer),
    Query(String),
    Key(Key, Modifiers),
    Act(Act),
    /// A keyboard action from a field (its Enter): guarded like keys.
    Typed(Act),
    Select(usize),
    PeekItem(String),
    CopyItem(String, CopyWhat),
    Copied(String, CopyWhat, Result<u32, String>),
    OwnCopied(String, Result<(u32, FpMsg), String>),
    Code(String, Result<(CodeMsg, u32, u32), String>),
    ClearNow,
    Lock,
    OpenApp,
    ShowPrompt,
    Done(Result<(), String>),
    UnlockInput(String),
    QuickPinInput(String),
    SetPinView,
    Unlocked(Result<SessionStatus, (ErrorCode, String)>),
    TryAgain,
    ConfirmView,
    ReauthInput(String),
    GenMode(GenMode),
    GenLength(u32),
    GenWords(u32),
    GenDigits(bool),
    GenSymbols(bool),
    Generated(u64, Result<CodeMsg, String>),
    Tick,
    Unfocused,
    Focused,
    /// The pointer entered or moved on the panel (`true`) or left it (`false`).
    Pointer(bool),
    /// Checks a pending focus loss (`Panel::focus_lost`).
    FocusCheck,
    Exit,
    /// D72: the paste list.
    Pastes(Result<pastes::PasteListMsg, String>),
    /// Select a row on the Pastes tab.
    PasteSelect(usize),
    /// Copy a paste (the daemon copies).
    PasteCopy(String),
    PasteCopied(String, Result<u32, String>),
    /// "Send clipboard".
    SendClipboard,
    /// Its lifetime (`None` = the device's default).
    SendLifetime(Option<pvault_native::ipc::PasteLifetime>),
    PasteSent(Result<(), String>),
}

/// The connection, in a message.
#[derive(Debug, Clone)]
pub struct ConnMsg(Conn);

/// A code or generated value in a message (wiped on drop).
#[derive(Debug, Clone)]
pub struct CodeMsg(Zeroizing<String>);

/// A fingerprint in a message.
#[derive(Debug, Clone)]
pub struct FpMsg(Fingerprint);

fn err_text(e: ClientError) -> String {
    match e {
        ClientError::Daemon(e) => c(&e.message),
        other => other.to_string(),
    }
}

async fn connect(
    stream: Arc<StdMutex<Option<std::os::unix::net::UnixStream>>>,
) -> Result<ConnMsg, String> {
    let s = stream
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .ok_or("no daemon connection on stdin")?;
    s.set_nonblocking(true).map_err(|e| e.to_string())?;
    let s = tokio::net::UnixStream::from_std(s).map_err(|e| e.to_string())?;
    let client = IpcClient::connect_stream(s, ClientKind::TrayPanel)
        .await
        .map_err(|e| e.to_string())?;
    let events = client.events();
    Ok(ConnMsg(Conn {
        client: Arc::new(client),
        events: Arc::new(Mutex::new(events)),
    }))
}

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
                e = next => e,
                () = closed => None,
            }
        },
        Message::Daemon,
    )
}

fn call<T: Send + 'static>(
    conn: &Conn,
    request: Request,
    f: impl FnOnce(Result<Reply, ClientError>) -> T + Send + 'static,
    msg: impl Fn(T) -> Message + Send + 'static,
) -> Task<Message> {
    let client = conn.client.clone();
    Task::perform(async move { f(client.call(request).await) }, msg)
}

fn status_of(r: Result<Reply, ClientError>) -> Result<SessionStatus, String> {
    match r {
        Ok(Reply::Status(s)) => Ok(s),
        Ok(_) => Err("unexpected reply".into()),
        Err(e) => Err(err_text(e)),
    }
}

/// Copies a value this panel holds itself (a generated value, a URL), with the 30 s clear in a
/// detached `pvault-picker __clear-clipboard` (only if the clipboard still holds it).
fn own_copy(value: Zeroizing<String>, secs: u32) -> Result<(u32, FpMsg), String> {
    let secs = match secs {
        0 => pvault_native::clipboard::DEFAULT_CLEAR_SECONDS,
        s => s.min(600),
    };
    let fp = Fingerprint::of(value.as_bytes()).map_err(|e| e.to_string())?;
    WlClipboard
        .copy(value.as_bytes())
        .map_err(|e| e.to_string())?;
    if let Err(e) = DetachedClearer.schedule(&fp, Duration::from_secs(secs.into())) {
        let _ = WlClipboard.clear();
        return Err(e.to_string());
    }
    Ok((secs, FpMsg(fp)))
}

fn what_label(w: CopyWhat) -> &'static str {
    match w {
        CopyWhat::Username => "Username",
        CopyWhat::Password => "Password",
        CopyWhat::Otp | CopyWhat::Unknown => "Code",
    }
}

/// The shortest quick-unlock PIN (D60; the daemon checks it again).
const MIN_QUICK_PIN: usize = 4;

/// "on screen lock" for the locked header.
pub fn reason_text(r: Option<LockReason>) -> &'static str {
    match r {
        Some(LockReason::User) => "locked by you",
        Some(LockReason::Idle) => "after 15 min idle",
        Some(LockReason::ScreenLocked) => "on screen lock",
        Some(LockReason::Suspend) => "on suspend",
        Some(LockReason::MpExpired) => "master password due",
        Some(LockReason::SessionEnded) => "session ended",
        Some(LockReason::LoggedOut) => "you signed out of the desktop",
        Some(LockReason::Shutdown | LockReason::Other) | None => "since the restart",
    }
}

impl Panel {
    fn empty() -> Self {
        Self {
            conn: None,
            ready: false,
            failed: None,
            status: SessionStatus::default(),
            view: View::Locked,
            tab: Tab::Logins,
            items: Vec::new(),
            items_loaded: false,
            icons: crate::item_icons::Icons::default(),
            search: SearchState::default(),
            sel: 0,
            codes: HashMap::new(),
            fetching: HashSet::new(),
            clip: None,
            note: None,
            busy: false,
            prompt: None,
            reauth: Zeroizing::new(String::new()),
            unlock: Zeroizing::new(String::new()),
            quick_pin: Zeroizing::new(String::new()),
            use_mp: false,
            unlock_error: None,
            unlocking: false,
            retry: false,
            pwgen: Gen::default(),
            opened: Instant::now(),
            focus_lost: None,
            pointer_out: Some(Instant::now()),
            guard_until: Instant::now() + INPUT_GUARD,
            code_failed: HashSet::new(),
            pastes: Vec::new(),
            paste_state: None,
            paste_failed: false,
            paste_sel: 0,
            paste_seq: None,
            send_lifetime: None,
            paste_cap: None,
            #[cfg(test)]
            paste_sent: Vec::new(),
        }
    }

    fn boot(
        stream: Arc<StdMutex<Option<std::os::unix::net::UnixStream>>>,
    ) -> (Self, Task<Message>) {
        (
            Self::empty(),
            Task::batch([
                Task::perform(connect(stream), Message::Connected),
                crate::item_icons::query_scale(None).map(Message::ScaleFactor),
            ]),
        )
    }

    fn typed(&self) -> bool {
        self.status.panel.as_ref().is_some_and(|p| p.factor_typed)
    }

    fn unlocked(&self) -> bool {
        self.status.state == SessionState::Unlocked
    }

    fn key_ctx(&self) -> KeyCtx {
        if matches!(self.prompt, Some(OwnPrompt::Reauth { .. })) {
            return KeyCtx::Reauth;
        }
        match self.view {
            View::Home => KeyCtx::Home,
            View::Pastes => KeyCtx::Pastes,
            View::Peek(_) => KeyCtx::Peek,
            View::Generate => KeyCtx::Generate,
            View::Locked | View::Confirm | View::SetPin => KeyCtx::Unlock,
        }
    }

    /// The rows Home lists: search results while searching, else the most recently changed.
    fn rows(&self) -> Vec<&ItemSummary> {
        if self.search.query().trim().is_empty() {
            let mut v: Vec<&ItemSummary> = self.items.iter().collect();
            v.sort_by(|a, b| {
                b.updated_ms
                    .cmp(&a.updated_ms)
                    .then_with(|| a.title.cmp(&b.title))
            });
            v.truncate(ROWS);
            v
        } else {
            self.search
                .results()
                .take(ROWS)
                .filter_map(|c| self.items.iter().find(|i| i.id == c.id))
                .collect()
        }
    }

    /// The items Home shows codes for (TOTP, most recently changed first; not while searching).
    fn code_items(&self) -> Vec<&ItemSummary> {
        if !self.search.query().trim().is_empty() {
            return Vec::new();
        }
        let mut v: Vec<&ItemSummary> = self
            .items
            .iter()
            .filter(|i| i.otp_kind.as_deref() == Some("totp"))
            .collect();
        v.sort_by_key(|a| std::cmp::Reverse(a.updated_ms));
        v.truncate(CODES);
        v
    }

    fn selected(&self) -> Option<&ItemSummary> {
        self.rows().get(self.sel).copied()
    }

    fn item(&self, id: &str) -> Option<&ItemSummary> {
        self.items.iter().find(|i| i.id == id)
    }

    /// The item an action is about: the peeked one, else the selected row.
    fn target(&self) -> Option<String> {
        match &self.view {
            View::Peek(id) => Some(id.clone()),
            View::Home => self.selected().map(|i| i.id.clone()),
            _ => None,
        }
    }

    /// The Pastes tab lists pastes (the service is up).
    pub(crate) fn shows_pastes(&self) -> bool {
        self.paste_state == Some(pvault_native::ipc::PasteServiceState::Ready)
    }

    /// The view of the tab the panel is on.
    fn tab_view(&self) -> View {
        match self.tab {
            Tab::Logins => View::Home,
            Tab::Pastes => View::Pastes,
        }
    }

    /// Shows a tab (from either tab only; a view change, so keys wait [`INPUT_GUARD`] again).
    fn show_tab(&mut self, t: Tab) -> Task<Message> {
        if !matches!(self.view, View::Home | View::Pastes) || !self.unlocked() {
            return Task::none();
        }
        self.tab = t;
        let v = self.tab_view();
        if self.view == v {
            return Task::none();
        }
        self.view = v;
        self.note = None;
        Task::batch([self.focus(), self.fetch_codes()])
    }

    fn waiting(&self) -> Option<String> {
        self.status
            .panel
            .as_ref()
            .and_then(|p| p.waiting_app.clone())
    }

    /// Locked and the server didn't answer the last request (4b): no unlock until it does.
    fn unreachable(&self) -> bool {
        !self.unlocked() && self.status.server_reachable == Some(false) && !self.retry
    }

    /// Whether keys and typing are ignored now.
    fn guarded(&self) -> bool {
        Instant::now() < self.guard_until
    }

    /// The key touch or the PIN prompt window is up for this panel's own request (or an unlock
    /// is on its way): that window may take the focus, and the panel stays.
    fn own_request_up(&self) -> bool {
        self.busy
            || self.unlocking
            || matches!(
                self.prompt,
                Some(OwnPrompt::Touch(_) | OwnPrompt::Elsewhere(_))
            )
    }

    /// Whether a focus loss should close the panel now: the focus hasn't come back and the pointer
    /// has been outside the panel for [`RETURN_GRACE`], counted from the later of the loss, the
    /// pointer leaving and the end of [`OPEN_GRACE`].
    fn should_close_unfocused(&self, now: Instant) -> bool {
        let (Some(lost), Some(out)) = (self.focus_lost, self.pointer_out) else {
            return false;
        };
        let from = lost.max(out).max(self.opened + OPEN_GRACE);
        now >= from + RETURN_GRACE
    }

    fn update(&mut self, m: Message) -> Task<Message> {
        let view = self.view.clone();
        let t = self.step(m);
        if self.view != view {
            self.guard_until = Instant::now() + INPUT_GUARD;
        }
        // No size change: the surface keeps WIDTH × HEIGHT whatever it shows.
        t
    }

    fn set_status(&mut self, mut s: SessionStatus) -> Task<Message> {
        // Events carry no panel part; keep the last one.
        if s.panel.is_none() {
            s.panel = self.status.panel.take();
        }
        // Nor whether this panel typed the master password (only while it stays unlocked).
        if s.master_password_typed.is_none()
            && s.state == SessionState::Unlocked
            && self.status.state == SessionState::Unlocked
        {
            s.master_password_typed = self.status.master_password_typed;
        }
        // The account theme follows the status (a change elsewhere shows after the sync).
        pvault_ui::color::set_theme_id(s.theme.as_deref());
        let was = self.status.state;
        self.status = s;
        let now = self.status.state;
        if now != SessionState::Unlocked {
            if matches!(
                self.view,
                View::Home | View::Pastes | View::Peek(_) | View::Confirm | View::SetPin
            ) {
                self.show_locked();
            }
            return Task::none();
        }
        if was != SessionState::Unlocked || !self.items_loaded {
            if self.view == View::Locked {
                self.view = View::Home;
            }
            self.paste_seq = self.status.paste_seq;
            return Task::batch([self.load_items(), self.load_pastes(), self.focus()]);
        }
        self.paste_seq_seen(self.status.paste_seq)
    }

    fn show_locked(&mut self) {
        self.view = View::Locked;
        self.tab = Tab::Logins;
        // Item names aren't shown while locked.
        self.items.clear();
        self.icons.clear();
        self.items_loaded = false;
        self.search = SearchState::default();
        self.codes.clear();
        self.code_failed.clear();
        self.pastes.clear();
        self.paste_state = None;
        self.paste_sel = 0;
        self.prompt = None;
        self.busy = false;
        self.use_mp = !self.status.quick_unlock_available;
    }

    fn focus(&self) -> Task<Message> {
        match self.view {
            View::Home => iced::widget::operation::focus(SEARCH_ID),
            View::Locked | View::Confirm | View::SetPin => {
                iced::widget::operation::focus(UNLOCK_ID)
            }
            _ => Task::none(),
        }
    }

    fn load_items(&self) -> Task<Message> {
        let Some(conn) = &self.conn else {
            return Task::none();
        };
        call(
            conn,
            Request::ListItems {
                filter: ItemFilter::default(),
            },
            |r| match r {
                // The panel may not list vaults (TM-R54), so it can't tell which is the Keyring:
                // the daemon's D63 record note shows here like any note.
                Ok(Reply::Items(v)) => Ok(v.into_iter().filter(|i| !i.trashed).collect()),
                Ok(_) => Err("unexpected reply".to_owned()),
                Err(e) => Err(err_text(e)),
            },
            Message::Items,
        )
    }

    fn poll(&self) -> Task<Message> {
        match &self.conn {
            Some(conn) => call(conn, Request::Status, status_of, Message::Status),
            None => Task::none(),
        }
    }

    /// Fetches the codes Home or the peek shows (only while copies need no touch: otherwise
    /// every code would ask for one).
    fn fetch_codes(&mut self) -> Task<Message> {
        let Some(conn) = self.conn.clone() else {
            return Task::none();
        };
        if !self.typed() || !self.unlocked() {
            return Task::none();
        }
        let ids: Vec<String> = match &self.view {
            View::Home => self.code_items().iter().map(|i| i.id.clone()).collect(),
            View::Peek(id) => self
                .item(id)
                .filter(|i| i.otp_kind.as_deref() == Some("totp"))
                .map(|i| vec![i.id.clone()])
                .unwrap_or_default(),
            _ => Vec::new(),
        };
        let mut tasks = Vec::new();
        for id in ids {
            // A sensitive item's code asks for the master password (D24): never on its own,
            // only through an explicit copy (Ctrl+T). One that failed isn't asked again.
            if self.item(&id).is_none_or(|i| i.sensitive) || self.code_failed.contains(&id) {
                continue;
            }
            if self.codes.get(&id).is_some_and(|c| c.left() > 0)
                || !self.fetching.insert(id.clone())
            {
                continue;
            }
            let item = id.clone();
            tasks.push(call(
                &conn,
                Request::Otp { item: id },
                |r| match r {
                    Ok(Reply::Otp {
                        code,
                        period_seconds,
                        remaining_seconds,
                        ..
                    }) => Ok((
                        CodeMsg(Zeroizing::new(
                            code.expose_str().unwrap_or_default().to_owned(),
                        )),
                        period_seconds,
                        remaining_seconds,
                    )),
                    Ok(_) => Err("unexpected reply".to_owned()),
                    Err(e) => Err(err_text(e)),
                },
                move |r| Message::Code(item.clone(), r),
            ));
        }
        Task::batch(tasks)
    }

    fn copy_item(&mut self, id: String, what: CopyWhat) -> Task<Message> {
        if self.busy || !self.unlocked() {
            return Task::none();
        }
        let Some(item) = self.item(&id) else {
            return Task::none();
        };
        if what == CopyWhat::Otp && item.otp_kind.is_none() {
            self.note = Some((
                pvault_ui::Tone::Attention,
                "This item has no one-time code.".into(),
            ));
            return Task::none();
        }
        if what == CopyWhat::Username && item.subtitle.as_deref().is_none_or(str::is_empty) {
            self.note = Some((
                pvault_ui::Tone::Attention,
                "This item has no username.".into(),
            ));
            return Task::none();
        }
        let Some(conn) = self.conn.clone() else {
            return Task::none();
        };
        self.busy = true;
        self.note = Some((pvault_ui::Tone::Info, "Copying…".into()));
        call(
            &conn,
            Request::CopyToClipboard {
                item: id.clone(),
                what,
            },
            |r| match r {
                Ok(Reply::Copied {
                    clear_after_seconds,
                }) => Ok(clear_after_seconds),
                Ok(_) => Err("unexpected reply".to_owned()),
                Err(e) => Err(err_text(e)),
            },
            move |r| Message::Copied(id.clone(), what, r),
        )
    }

    fn simple(&self, request: Request) -> Task<Message> {
        match &self.conn {
            Some(conn) => call(
                conn,
                request,
                |r| r.map(|_| ()).map_err(err_text),
                Message::Done,
            ),
            None => Task::none(),
        }
    }

    fn generate(&mut self) -> Task<Message> {
        let Some(conn) = self.conn.clone() else {
            return Task::none();
        };
        self.pwgen.busy = true;
        self.pwgen.generation += 1;
        let g = self.pwgen.generation;
        call(
            &conn,
            Request::Generate {
                options: self.pwgen.options(),
            },
            |r| match r {
                Ok(Reply::Generated { value, .. }) => Ok(CodeMsg(Zeroizing::new(
                    value.expose_str().unwrap_or_default().to_owned(),
                ))),
                Ok(_) => Err("unexpected reply".to_owned()),
                Err(e) => Err(err_text(e)),
            },
            move |r| Message::Generated(g, r),
        )
    }

    /// The master-password unlock (or confirm) also takes the quick-unlock PIN for this boot:
    /// quick unlock is on but has no record since the reboot.
    pub(crate) fn offers_quick_pin(&self) -> bool {
        matches!(self.view, View::Locked | View::Confirm)
            && self.use_mp
            && self.status.quick_unlock_pin_wanted
    }

    /// The unlock / confirm / set-PIN request for what was typed (`None`: nothing to send, or a
    /// PIN too short, said in `unlock_error`). Wipes the typed values once they are in it.
    pub(crate) fn unlock_request(&mut self) -> Option<Request> {
        let set_pin = self.view == View::SetPin;
        if self.unlocking || self.unreachable() {
            return None;
        }
        if (set_pin && self.quick_pin.is_empty()) || (!set_pin && self.unlock.is_empty()) {
            return None;
        }
        let with_pin = set_pin || (self.offers_quick_pin() && !self.quick_pin.is_empty());
        if with_pin && self.quick_pin.chars().count() < MIN_QUICK_PIN {
            self.unlock_error = Some(format!(
                "The quick-unlock PIN needs at least {MIN_QUICK_PIN} characters{}.",
                if set_pin { "" } else { ", or leave it empty" }
            ));
            return None;
        }
        self.unlock_error = None;
        let secret = SecretField::from_str_copy(&self.unlock);
        self.unlock = Zeroizing::new(String::new());
        let quick = with_pin.then(|| SecretField::from_str_copy(&self.quick_pin));
        self.quick_pin = Zeroizing::new(String::new());
        Some(match (set_pin, quick) {
            (true, Some(pin)) => Request::SetQuickUnlockPin { pin },
            (false, Some(pin)) if self.use_mp => Request::UnlockWithPasswordAndPin {
                master_password: secret,
                quick_unlock_pin: pin,
            },
            _ if self.use_mp => Request::UnlockWithPassword {
                master_password: secret,
            },
            _ => Request::QuickUnlock { pin: secret },
        })
    }

    fn submit_unlock(&mut self) -> Task<Message> {
        let Some(conn) = self.conn.clone() else {
            return Task::none();
        };
        let Some(request) = self.unlock_request() else {
            return Task::none();
        };
        self.unlocking = true;
        call(
            &conn,
            request,
            |r| match r {
                Ok(Reply::Status(s)) => Ok(s),
                Ok(_) => Err((ErrorCode::Internal, "unexpected reply".to_owned())),
                Err(ClientError::Daemon(e)) => Err((e.code, c(&e.message))),
                Err(e) => Err((ErrorCode::Internal, e.to_string())),
            },
            Message::Unlocked,
        )
    }

    fn answer(&self, id: u64, answer: PromptAnswer) -> Task<Message> {
        self.simple(Request::AnswerPrompt {
            prompt_id: id,
            answer,
        })
    }

    fn on_prompt(&mut self, p: Prompt) -> Task<Message> {
        // Only prompts for this panel's own requests reach it (the daemon routes by connection).
        self.prompt = Some(match p.kind {
            PromptKind::ApproveRelease { .. } | PromptKind::TouchSecurityKey { .. } => {
                OwnPrompt::Touch(p.prompt_id)
            }
            // Only for a copy the user started (`busy`); anything else is cancelled at once, so
            // typing in search can't become a master-password attempt.
            PromptKind::Reauthenticate { .. } if !self.busy => {
                return self.answer(p.prompt_id, PromptAnswer::Cancel);
            }
            PromptKind::Reauthenticate { item_title } => {
                self.reauth = Zeroizing::new(String::new());
                OwnPrompt::Reauth {
                    id: p.prompt_id,
                    title: c(&item_title),
                }
            }
            _ => OwnPrompt::Elsewhere(p.prompt_id),
        });
        if matches!(self.prompt, Some(OwnPrompt::Reauth { .. })) {
            return iced::widget::operation::focus(REAUTH_ID);
        }
        Task::none()
    }

    fn act(&mut self, a: Act) -> Task<Message> {
        match a {
            Act::Close => iced::exit(),
            Act::Up | Act::Down => {
                let pastes = self.view == View::Pastes;
                let n = if pastes {
                    self.paste_rows().len()
                } else {
                    self.rows().len()
                };
                let sel = if pastes {
                    &mut self.paste_sel
                } else {
                    &mut self.sel
                };
                if n > 0 {
                    *sel = if a == Act::Up {
                        (*sel + n - 1) % n
                    } else {
                        (*sel + 1) % n
                    };
                }
                Task::none()
            }
            Act::ShowTab(t) => self.show_tab(t),
            Act::SwitchTab => self.show_tab(match self.tab {
                Tab::Logins => Tab::Pastes,
                Tab::Pastes => Tab::Logins,
            }),
            Act::CopyPaste => match self.paste_rows().get(self.paste_sel) {
                Some(e) if self.view == View::Pastes => {
                    let id = e.id.clone();
                    self.copy_paste(id)
                }
                _ => Task::none(),
            },
            Act::Copy(w) => match self.target() {
                Some(id) => self.copy_item(id, w),
                None => Task::none(),
            },
            Act::Peek => match self.selected().map(|i| i.id.clone()) {
                Some(id) => self.step(Message::PeekItem(id)),
                None => Task::none(),
            },
            Act::Back => {
                if matches!(
                    self.view,
                    View::Peek(_) | View::Generate | View::Confirm | View::SetPin
                ) && self.unlocked()
                {
                    // Peek comes from Logins; the others return to the tab they came from.
                    self.view = if matches!(self.view, View::Peek(_)) {
                        View::Home
                    } else {
                        self.tab_view()
                    };
                    self.note = None;
                    return Task::batch([self.focus(), self.fetch_codes()]);
                }
                Task::none()
            }
            Act::Generate => {
                if self.view == View::Generate {
                    return self.generate();
                }
                if matches!(self.view, View::Home | View::Pastes) {
                    self.view = View::Generate;
                    self.note = None;
                    return self.generate();
                }
                Task::none()
            }
            Act::Open => match &self.view {
                View::Home | View::Pastes => self.step(Message::OpenApp),
                View::Peek(id) => {
                    // The app has no "open website" path yet: copy it.
                    let Some(url) = self.item(id).and_then(|i| i.urls.first().cloned()) else {
                        self.note = Some((
                            pvault_ui::Tone::Attention,
                            "This item has no website.".into(),
                        ));
                        return Task::none();
                    };
                    let secs = 0;
                    let v = Zeroizing::new(url);
                    Task::perform(
                        async move {
                            tokio::task::spawn_blocking(move || own_copy(v, secs))
                                .await
                                .map_err(|e| e.to_string())?
                        },
                        |r| Message::OwnCopied("Website copied".into(), r),
                    )
                }
                _ => Task::none(),
            },
            Act::CopyGenerated => {
                let Some(v) = self.pwgen.value.clone() else {
                    return Task::none();
                };
                let secs = 0;
                Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || own_copy(v, secs))
                            .await
                            .map_err(|e| e.to_string())?
                    },
                    |r| Message::OwnCopied("Password copied".into(), r),
                )
            }
            Act::Submit => self.submit_unlock(),
            Act::NextField(true) => iced::widget::operation::focus_next(),
            Act::NextField(false) => iced::widget::operation::focus_previous(),
            Act::ToggleMethod => {
                // The PIN only when the daemon takes it now.
                self.use_mp = !(self.use_mp && self.pin_allowed());
                self.unlock = Zeroizing::new(String::new());
                self.unlock_error = None;
                iced::widget::operation::focus(UNLOCK_ID)
            }
            Act::SubmitReauth => match &self.prompt {
                Some(OwnPrompt::Reauth { id, .. }) if !self.reauth.is_empty() => {
                    let id = *id;
                    let s = SecretField::from_str_copy(&self.reauth);
                    self.reauth = Zeroizing::new(String::new());
                    self.prompt = None;
                    self.answer(id, PromptAnswer::Secret(s))
                }
                _ => Task::none(),
            },
            Act::CancelReauth => match self.prompt.take() {
                Some(p) => self.answer(p.id(), PromptAnswer::Cancel),
                None => Task::none(),
            },
        }
    }

    fn pin_allowed(&self) -> bool {
        if self.unlocked() {
            self.status.pin_confirms_owner
        } else {
            self.status.quick_unlock_available
        }
    }

    fn step(&mut self, m: Message) -> Task<Message> {
        match m {
            Message::QueryScale(id) => {
                crate::item_icons::query_scale(Some(id)).map(Message::ScaleFactor)
            }
            Message::ScaleFactor(f) => {
                pvault_ui::item_icon::set_scale_factor(f);
                Task::none()
            }
            Message::Connected(Ok(ConnMsg(conn))) => {
                self.status = conn.client.welcome().status.clone();
                pvault_ui::color::set_theme_id(self.status.theme.as_deref());
                let ev = next_event(&conn);
                self.conn = Some(conn);
                self.ready = true;
                self.view = if self.unlocked() {
                    View::Home
                } else {
                    View::Locked
                };
                self.use_mp = !self.pin_allowed();
                // The surface maps about now and takes the keyboard.
                self.guard_until = Instant::now() + INPUT_GUARD;
                Task::batch([ev, self.poll(), self.focus()])
            }
            Message::Connected(Err(e)) => {
                self.failed = Some(e);
                Task::none()
            }
            Message::Daemon(None) => {
                // The daemon closed the connection: a second click, a lock of the session, or
                // it stopped.
                iced::exit()
            }
            Message::Daemon(Some(ev)) => {
                let next = self.conn.as_ref().map_or(Task::none(), next_event);
                let t = match ev {
                    Event::StateChanged(s) => self.set_status(s),
                    Event::Locked { reason } => {
                        self.status.state = SessionState::Locked;
                        self.status.lock_reason = Some(reason);
                        self.show_locked();
                        self.poll()
                    }
                    Event::Unlocked | Event::ItemsChanged => {
                        Task::batch([self.poll(), self.load_items()])
                    }
                    Event::Prompt(p) => self.on_prompt(p),
                    Event::PromptClosed { prompt_id } => {
                        if self.prompt.as_ref().is_some_and(|p| p.id() == prompt_id) {
                            self.prompt = None;
                        }
                        Task::none()
                    }
                    Event::PastesChanged { seq } if self.unlocked() => {
                        self.paste_seq_seen(Some(seq))
                    }
                    _ => Task::none(),
                };
                Task::batch([next, t])
            }
            Message::Status(Ok(s)) => {
                let t = self.set_status(s);
                Task::batch([t, self.fetch_codes()])
            }
            Message::Status(Err(_)) => Task::none(),
            Message::Items(Ok(items)) => {
                self.search = SearchState::new(items.iter().map(Candidate::from_summary).collect());
                let mut tasks = Vec::new();
                if let Some(conn) = &self.conn {
                    for b in self.icons.plan(&items) {
                        tasks.push(Task::perform(
                            crate::item_icons::fetch(conn.client.clone(), b),
                            Message::Icons,
                        ));
                    }
                }
                self.items = items;
                self.items_loaded = true;
                self.sel = 0;
                if self.unlocked() && self.view == View::Locked {
                    self.view = View::Home;
                }
                tasks.push(self.fetch_codes());
                tasks.push(self.focus());
                Task::batch(tasks)
            }
            Message::Icons(a) => {
                // An answer that arrives after a lock is dropped.
                if self.items_loaded {
                    self.icons.answer(a);
                }
                Task::none()
            }
            Message::Items(Err(e)) => {
                self.note = Some((pvault_ui::Tone::Danger, e));
                Task::none()
            }
            Message::Query(_)
            | Message::UnlockInput(_)
            | Message::QuickPinInput(_)
            | Message::ReauthInput(_)
                if self.guarded() =>
            {
                Task::none()
            }
            Message::Query(q) => {
                self.search.set_query(&q);
                self.sel = 0;
                self.note = None;
                Task::none()
            }
            Message::Key(k, mods) => match action_for(self.key_ctx(), &k, mods) {
                Some(a) if self.guarded() && !matches!(a, Act::Close | Act::CancelReauth) => {
                    Task::none()
                }
                Some(a) => self.act(a),
                None => Task::none(),
            },
            Message::Typed(_) if self.guarded() => Task::none(),
            Message::Act(a) | Message::Typed(a) => self.act(a),
            Message::Select(i) => {
                self.sel = i;
                Task::none()
            }
            Message::PeekItem(id) => {
                self.view = View::Peek(id);
                self.note = None;
                self.fetch_codes()
            }
            Message::CopyItem(id, w) => self.copy_item(id, w),
            Message::Copied(id, what, r) => {
                self.busy = false;
                self.prompt = None;
                match r {
                    Ok(secs) => {
                        self.note = None;
                        self.clip = Some(Clip {
                            label: format!("{} copied", what_label(what)),
                            from: Some((id, what)),
                            total: secs,
                            until: Instant::now() + Duration::from_secs(secs.into()),
                            own: None,
                        });
                    }
                    Err(e) => self.note = Some((pvault_ui::Tone::Danger, e)),
                }
                self.poll()
            }
            Message::OwnCopied(label, r) => {
                match r {
                    Ok((secs, FpMsg(fp))) => {
                        self.note = None;
                        self.clip = Some(Clip {
                            label,
                            from: None,
                            total: secs,
                            until: Instant::now() + Duration::from_secs(secs.into()),
                            own: Some(fp),
                        });
                    }
                    Err(e) => self.note = Some((pvault_ui::Tone::Danger, c(&e))),
                }
                Task::none()
            }
            Message::Code(id, r) => {
                self.fetching.remove(&id);
                match r {
                    Ok((CodeMsg(code), period, left)) => {
                        self.codes.insert(
                            id,
                            Code {
                                code,
                                period: period.max(1),
                                expires: Instant::now() + Duration::from_secs(left.max(1).into()),
                            },
                        );
                    }
                    Err(e) => {
                        self.code_failed.insert(id);
                        self.note = Some((pvault_ui::Tone::Danger, e));
                    }
                }
                Task::none()
            }
            Message::ClearNow => match self.clip.take() {
                Some(Clip { own: Some(fp), .. }) => Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            clear_if_unchanged(&WlClipboard, &fp)
                                .map(|_| ())
                                .map_err(|e| e.to_string())
                        })
                        .await
                        .map_err(|e| e.to_string())?
                    },
                    Message::Done,
                ),
                Some(_) => self.simple(Request::ClearClipboard),
                None => Task::none(),
            },
            Message::Lock => self.simple(Request::Lock),
            Message::OpenApp => {
                let t = self.simple(Request::OpenApp);
                t.chain(iced::exit())
            }
            Message::ShowPrompt => self.simple(Request::ShowPrompt),
            Message::Done(r) => {
                if let Err(e) = r {
                    self.note = Some((pvault_ui::Tone::Danger, e));
                }
                Task::none()
            }
            Message::UnlockInput(s) => {
                self.unlock = Zeroizing::new(s);
                Task::none()
            }
            Message::QuickPinInput(s) => {
                self.quick_pin = Zeroizing::new(s);
                Task::none()
            }
            Message::SetPinView => {
                self.view = View::SetPin;
                self.quick_pin = Zeroizing::new(String::new());
                self.unlock_error = None;
                self.focus()
            }
            Message::Unlocked(r) => {
                self.unlocking = false;
                match r {
                    Ok(s) => {
                        self.unlock_error = None;
                        self.retry = false;
                        // An unlock opens on Logins (a lock reset the tab); a confirm or a set
                        // PIN returns to the tab it came from.
                        self.view = self.tab_view();
                        let t = self.set_status(s);
                        Task::batch([t, self.load_items(), self.poll(), self.focus()])
                    }
                    Err((code, msg)) => {
                        self.unlock_error = Some(match code {
                            ErrorCode::WrongCredentials if self.use_mp => {
                                "Wrong master password.".to_owned()
                            }
                            ErrorCode::WrongCredentials => "Wrong PIN.".to_owned(),
                            ErrorCode::MasterPasswordRequired => {
                                self.use_mp = true;
                                "The master password is needed now.".to_owned()
                            }
                            ErrorCode::Network | ErrorCode::Timeout => {
                                self.retry = false;
                                "Can't reach the server.".to_owned()
                            }
                            _ => msg,
                        });
                        Task::batch([self.poll(), iced::widget::operation::focus(UNLOCK_ID)])
                    }
                }
            }
            Message::TryAgain => {
                self.retry = true;
                self.unlock_error = None;
                iced::widget::operation::focus(UNLOCK_ID)
            }
            Message::ConfirmView => {
                self.view = View::Confirm;
                self.use_mp = !self.pin_allowed();
                self.unlock = Zeroizing::new(String::new());
                self.unlock_error = None;
                self.focus()
            }
            Message::ReauthInput(s) => {
                self.reauth = Zeroizing::new(s);
                Task::none()
            }
            Message::GenMode(m) => {
                self.pwgen.mode = m;
                self.generate()
            }
            Message::GenLength(n) => {
                self.pwgen.length = n;
                self.generate()
            }
            Message::GenWords(n) => {
                self.pwgen.words = n;
                self.generate()
            }
            Message::GenDigits(b) => {
                self.pwgen.digits = b;
                self.generate()
            }
            Message::GenSymbols(b) => {
                self.pwgen.symbols = b;
                self.generate()
            }
            Message::Generated(g, r) => {
                if g != self.pwgen.generation {
                    return Task::none();
                }
                self.pwgen.busy = false;
                match r {
                    Ok(CodeMsg(v)) => self.pwgen.value = Some(v),
                    Err(e) => self.note = Some((pvault_ui::Tone::Danger, e)),
                }
                Task::none()
            }
            Message::Tick => {
                if self.clip.as_ref().is_some_and(|c| c.left() == 0) {
                    self.clip = None;
                }
                self.codes.retain(|_, c| c.left() > 0);
                Task::batch([self.poll(), self.fetch_codes()])
            }
            Message::Unfocused => {
                // A click outside, or the pointer crossing a window (follow-mouse). Not while
                // the key touch or the PIN prompt window (which takes the focus) is up for this
                // panel's own request.
                if !self.own_request_up() {
                    self.focus_lost = Some(Instant::now());
                }
                Task::none()
            }
            Message::Focused => {
                self.focus_lost = None;
                Task::none()
            }
            Message::Pointer(true) => {
                // On the panel: Hyprland gives it the keyboard back (follow-mouse), unreported.
                self.pointer_out = None;
                self.focus_lost = None;
                Task::none()
            }
            Message::Pointer(false) => {
                self.pointer_out = Some(Instant::now());
                Task::none()
            }
            Message::FocusCheck => {
                if self.own_request_up() {
                    self.focus_lost = None;
                    return Task::none();
                }
                if self.should_close_unfocused(Instant::now()) {
                    return iced::exit();
                }
                Task::none()
            }
            Message::Exit => iced::exit(),
            m @ (Message::Pastes(_)
            | Message::PasteSelect(_)
            | Message::PasteCopy(_)
            | Message::PasteCopied(..)
            | Message::SendClipboard
            | Message::SendLifetime(_)
            | Message::PasteSent(_)) => self.paste_step(m),
            // The layer-shell actions are handled by iced_layershell.
            _ => Task::none(),
        }
    }

    fn subscription(&self) -> Subscription<Message> {
        let keys = iced::event::listen_with(|event, _status, window| match event {
            iced::Event::Keyboard(iced::keyboard::Event::KeyPressed { key, modifiers, .. }) => {
                Some(Message::Key(key, modifiers))
            }
            iced::Event::Window(
                iced::window::Event::Opened { .. } | iced::window::Event::Resized(_),
            ) => Some(Message::QueryScale(window)),
            iced::Event::Window(iced::window::Event::Rescaled(f)) => Some(Message::ScaleFactor(f)),
            iced::Event::Window(iced::window::Event::Unfocused) => Some(Message::Unfocused),
            iced::Event::Window(iced::window::Event::Focused) => Some(Message::Focused),
            iced::Event::Mouse(
                iced::mouse::Event::CursorEntered | iced::mouse::Event::CursorMoved { .. },
            ) => Some(Message::Pointer(true)),
            iced::Event::Mouse(iced::mouse::Event::CursorLeft) => Some(Message::Pointer(false)),
            _ => None,
        });
        let focus_check = if self.focus_lost.is_some() {
            iced::time::every(Duration::from_millis(100)).map(|_| Message::FocusCheck)
        } else {
            Subscription::none()
        };
        Subscription::batch([
            keys,
            iced::time::every(Duration::from_secs(1)).map(|_| Message::Tick),
            focus_check,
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
    s.local_addr()
        .map_err(|_| "stdin is not the daemon's socket (the daemon starts this mode)".to_owned())?;
    Ok(s)
}

/// Runs the panel until it closes.
pub fn run(args: &Args) -> Result<(), String> {
    let stream = Arc::new(StdMutex::new(Some(stdin_socket()?)));
    let boot = move || Panel::boot(stream.clone());
    let start_mode = match &args.output {
        Some(o) => StartMode::TargetScreen(o.clone()),
        None => StartMode::Active,
    };
    iced_layershell::application(boot, || NAMESPACE.to_owned(), Panel::update, Panel::view)
        .theme(|_: &Panel| pvault_ui::theme())
        .style(|_: &Panel, _: &iced::Theme| iced::theme::Style {
            background_color: pvault_ui::color::stage(),
            text_color: pvault_ui::color::text(),
        })
        .subscription(Panel::subscription)
        .settings(Settings {
            layer_settings: LayerShellSettings {
                anchor: Anchor::Top | Anchor::Right,
                layer: Layer::Top,
                size: Some((WIDTH, HEIGHT)),
                // top, right, bottom, left
                margin: (TOP_GAP, args.margin_right.max(0), 0, 0),
                exclusive_zone: 0,
                keyboard_interactivity: KeyboardInteractivity::OnDemand,
                start_mode,
                events_transparent: false,
            },
            fonts: pvault_ui::fonts::ALL
                .iter()
                .map(|f| std::borrow::Cow::Borrowed(*f))
                .collect(),
            default_font: pvault_ui::fonts::UI,
            antialiasing: true,
            ..Settings::default()
        })
        .run()
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests;
