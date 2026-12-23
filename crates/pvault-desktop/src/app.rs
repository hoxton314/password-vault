//! The application: state, messages, the pure `update`, effects → iced tasks, the shell view
//! and the subscriptions (daemon connection, keyboard, a 1 s tick for countdowns).
//!
//! The unlocked shell follows `L-Items`: one 220 px sidebar (brand, the items filters, tools, then
//! the other routes and Lock now; a 56 px icon rail below [`RAIL_BELOW`] px), the main area with
//! its banners, a 28 px status footer, toasts bottom-right (the clipboard toast with its
//! countdown last), and the prompt modal on top. No daemon: the centred "connect" view.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use iced::alignment::Vertical;
use iced::keyboard::{self, Key, Modifiers, key::Named};
use iced::widget::text::Wrapping;
use iced::widget::{button, column, container, responsive, row, scrollable, stack, tooltip};
use iced::{Alignment, Element, Length, Padding, Subscription, Task};
use pvault_core::theme::Theme;
use pvault_native::ipc::{
    AccountSecurityView, ErrorCode, Event, LockReason, ModuleStatus, PendingRecoveryView, Reply,
    Request, SessionState, SessionStatus, SyncProblem,
};
use pvault_ui::ButtonKind as UiKind;
use pvault_ui::text;
use pvault_ui::widget::{ButtonSize, Connection};

use crate::clipboard::{self, Clipboard};
use crate::ipc::{self, Conn, Effect, Handle, Outcome, UiError};
use crate::prompt::{self, Prompts};
use crate::screens::items::{self, Sidebar, list::View};
use crate::screens::keyless::{self, BannerMsg};
use crate::screens::{self, Ctx, Route, Screen};
use crate::widgets::{self, Toast, fmt_duration};
use pvault_ui::widget as ui;
use pvault_ui::{Glyph, Icon, icons};
use pvault_ui::{Tone, color, layout, size, space};

/// How often the window tells the daemon the user is active (idle lock, D22).
const ACTIVITY_EVERY_MS: i64 = 30_000;
/// How long a toast stays.
const TOAST_MS: u64 = 5_000;
/// Window width below which the sidebar collapses to the icon rail.
pub const RAIL_BELOW: f32 = 1100.0;
/// The icon rail's width.
const RAIL_WIDTH: f32 = 56.0;
/// The status footer's height (without its hairline).
const FOOTER: f32 = 27.0;
/// How often the account security view is asked for while unlocked (IP-4 banners).
const SECURITY_EVERY_MS: i64 = 15_000;

/// Whether a window `width` px wide shows the icon rail instead of the sidebar (owner decision:
/// the design only draws 1280 px).
pub fn rail(width: f32) -> bool {
    width < RAIL_BELOW
}

/// A value on the clipboard, as the shell shows it (the clipboard module owns the value).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClipShown {
    /// The clipboard module's copy id (copies are numbered from 1 in the order they run).
    pub id: u64,
    /// "Password copied".
    pub label: String,
    /// When it clears, ms since the epoch.
    pub until_ms: i64,
    /// The clear time in seconds.
    pub total: u32,
}

/// The OC-5 warning text (the paths follow it).
pub const KIT_FILES_LEFT: &str = "The printable recovery-kit page couldn't be deleted. It holds \
your recovery kit, which on its own can take over your account. Delete it yourself now, then empty \
the Recycle Bin. This warning comes back at every start while the file is there.";

/// "Password copied. Clears in 30 s." → "Password copied" (the chip shows the countdown).
fn copy_label(toast: &str) -> String {
    let t = toast.split(". Clears").next().unwrap_or(toast);
    t.trim_end_matches('.').to_owned()
}

/// Messages.
#[derive(Debug, Clone)]
pub enum Message {
    /// The daemon connection.
    Conn(Conn),
    /// The window opened, resized or got focus: ask for its scale factor (item icon tiles are
    /// drawn at their size in physical pixels).
    QueryScale(iced::window::Id),
    /// The window's scale factor (physical pixels per logical pixel).
    ScaleFactor(f32),
    /// One second passed.
    Tick,
    /// A key went down (`captured` = a widget used it already).
    Key(Key, Modifiers, bool),
    /// The user did something in the window.
    Activity,
    /// The keyboard modifiers held now (a click doesn't carry them).
    Modifiers(Modifiers),
    /// The window's close button (or the desktop's close shortcut).
    CloseRequested,
    /// The rotation queue, for the sidebar's count.
    RotationCount(Outcome),
    /// Go to a route.
    Nav(Route),
    /// Lock now.
    Lock,
    /// Reconnect now.
    Retry,
    /// A screen's message.
    Screen(screens::Msg),
    /// An items-screen message from the sidebar (opens Items first if another route is open).
    ToItems(items::Msg),
    /// Clear the clipboard now ("Clear now").
    ClearClipboard,
    /// Security keys answer (the sidebar's count).
    Keys(Outcome),
    /// The prompt modal.
    Prompt(prompt::Msg),
    /// The clipboard.
    Clipboard(clipboard::Msg),
    /// A toast's time is up.
    ToastExpired(u64),
    /// Status answer.
    Status(Outcome),
    /// Recovery banner answer.
    RecoveryBanner(Outcome),
    /// A fire-and-forget answer (lock, activity).
    Ignored,
    /// D72: a file was dropped on the window (the Paste composer takes it).
    FileDropped(std::path::PathBuf),
    /// OC-5 warning: try deleting the kit files again.
    KitFilesRetry,
    /// OC-5 warning: close it (it comes back at the next start while a file is there).
    KitFilesDismiss,
    /// IP-4: the account security view (banners, Settings → Security, the keys screen).
    Security(Outcome),
    /// IP-4: a banner's button.
    Banner(BannerMsg),
    /// IP-4: the answer to a banner's Cancel or Finish (the action id and its kind).
    BannerReply(BannerOp, String, Outcome),
    /// A reply to a request that may change the account's security: handled as usual, then the
    /// security view is asked for again.
    Refetch(Box<Message>),
}

/// What a banner asked the daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BannerOp {
    /// `CancelAction`.
    Cancel,
    /// `ClaimAction`.
    Finish,
}

/// The application state.
pub struct App {
    conn: Option<Handle>,
    /// The daemon's version, once connected.
    pub daemon_version: Option<String>,
    /// Why the vault locked last (the unlock footer's words).
    pub lock_reason: Option<&'static str>,
    /// Why there is no connection.
    pub conn_error: Option<String>,
    generation: u64,
    /// Windows (OC-5): kit page files the app couldn't delete; a blocking warning while not empty.
    pub kit_files_left: Vec<std::path::PathBuf>,
    /// The session, as last reported.
    pub status: Option<SessionStatus>,
    status_at_ms: i64,
    fallback: SessionStatus,
    /// The account theme last known from the daemon (its cache while locked, the vault's once
    /// read). A status or event without one, or no status at all (reconnecting), keeps it.
    known_theme: Theme,
    /// Where the user wants to be (kept across a lock).
    pub wanted: Route,
    /// The item the rotation queue opens at, while going there waits for the items screen.
    rotation_item: Option<String>,
    /// The open screen.
    pub screen: Screen,
    /// Daemon prompts.
    pub prompts: Prompts,
    /// Visible toasts.
    pub toasts: Vec<(u64, Toast)>,
    next_toast: u64,
    clipboard: Clipboard,
    /// The server origin (config file; read-only here).
    pub server: String,
    /// ms since the epoch.
    pub now_ms: i64,
    last_activity_ms: i64,
    /// The account's open recovery (shown as a banner while unlocked).
    pub recovery_banner: Option<PendingRecoveryView>,
    /// The items filters and counts, kept while another route is open.
    pub items_sidebar: Option<Sidebar>,
    /// Registered security keys (sidebar count).
    pub key_count: Option<usize>,
    /// Phase 6: the rotation queue's count (ready + waiting + needs you): the open queue screen's,
    /// else asked for on unlock and whenever items or the queue changed. Until the first answer
    /// the sidebar shows the items' "needs rotation" count.
    pub rotation_count: Option<usize>,
    rotation_inflight: bool,
    rotation_again: bool,
    /// The keyboard modifiers held now.
    mods: Modifiers,
    /// What the clipboard holds, for the footer and the clipboard toast.
    pub clip: Option<ClipShown>,
    copies: u64,
    copy_toast_pending: bool,
    /// IP-4: the account's mode, delayed actions and waiting approvals, while unlocked.
    pub security: Option<AccountSecurityView>,
    /// When the security view was last asked for (ms since the epoch).
    security_asked_ms: i64,
    /// A security request is out.
    security_inflight: bool,
    /// The daemon doesn't know the request (an older daemon): don't ask again this connection.
    security_unsupported: bool,
    /// The anchor notice was closed (install-policy §4: once per window).
    pub anchor_dismissed: bool,
    /// The ended-action notices closed in this window (D89), by action id.
    pub ended_dismissed: Vec<String>,
    /// The action whose banner Cancel / Finish is running.
    pub banner_busy: Option<String>,
    /// Tests: behave as if connected.
    #[cfg(test)]
    test_connected: bool,
}

/// The unlock footer's words for a lock reason ("Locked · on screen lock").
fn lock_words(r: &LockReason) -> Option<&'static str> {
    Some(match r {
        LockReason::User => "by you",
        LockReason::Idle => "after inactivity",
        LockReason::ScreenLocked => "on screen lock",
        LockReason::Suspend => "before sleep",
        LockReason::MpExpired => "master password due",
        LockReason::Shutdown => "Password Vault stopped",
        LockReason::SessionEnded => "session ended",
        LockReason::LoggedOut => "you signed out of the desktop",
        LockReason::Other => return None,
    })
}

/// The status bar's master-password countdown. Quick unlock is bound to this boot (D22), so a
/// restart asks for the master password too: the date isn't a promise across reboots.
fn mp_due_text(left_secs: u64, survives_restart: bool) -> String {
    if survives_restart {
        // D64: the PIN works after restarts on this device.
        return format!("Master password due in {}", fmt_duration(left_secs));
    }
    format!(
        "Master password due in {}, or at the next restart",
        fmt_duration(left_secs)
    )
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

impl App {
    /// A fresh app (not connected yet).
    pub fn new(server: String, clipboard: Clipboard) -> Self {
        Self {
            conn: None,
            daemon_version: None,
            lock_reason: None,
            conn_error: None,
            generation: 0,
            kit_files_left: Vec::new(),
            status: None,
            status_at_ms: 0,
            known_theme: Theme::default(),
            fallback: SessionStatus {
                state: SessionState::Unknown,
                username: None,
                quick_unlock_available: false,
                idle_lock_in_seconds: None,
                mp_required_in_seconds: None,
                restore_pending: false,
                ..Default::default()
            },
            wanted: Route::Items,
            rotation_item: None,
            screen: Screen::Connect,
            prompts: Prompts::default(),
            toasts: Vec::new(),
            next_toast: 0,
            clipboard,
            server,
            now_ms: now_ms(),
            last_activity_ms: 0,
            recovery_banner: None,
            items_sidebar: None,
            rotation_count: None,
            rotation_inflight: false,
            rotation_again: false,
            mods: Modifiers::empty(),
            key_count: None,
            clip: None,
            copies: 0,
            copy_toast_pending: false,
            security: None,
            security_asked_ms: 0,
            security_inflight: false,
            security_unsupported: false,
            anchor_dismissed: false,
            ended_dismissed: Vec::new(),
            banner_busy: None,
            #[cfg(test)]
            test_connected: false,
        }
    }

    /// iced's boot.
    pub fn boot() -> (Self, Task<Message>) {
        let server = match pvault_native::paths::Paths::from_env()
            .ok()
            .map(|p| pvault_native::config::ClientConfig::load(&p.config_file))
        {
            Some(Ok(c)) => match c.server {
                pvault_native::config::ServerEndpoint::Https { origin } => origin,
                pvault_native::config::ServerEndpoint::Unix { socket, .. } => {
                    format!("unix:{} (development server)", socket.display())
                }
            },
            Some(Err(e)) => format!("(config error: {e})"),
            None => pvault_native::config::DEFAULT_SERVER.to_owned(),
        };
        // Windows (OC-5): kit pages left by an earlier run are deleted first.
        crate::kit_print::janitor::sweep_leftovers();
        let mut app = Self::new(server, Clipboard::from_env());
        // `--open <screen>`: the screen to show once connected and unlocked (open.rs).
        if let Some(route) = crate::open::initial() {
            app.wanted = route;
        }
        // The window's scale factor, for item icons drawn at their physical size (later changes
        // come through the window events, `on_window_event`).
        let scale = iced::window::latest()
            .and_then(iced::window::scale_factor)
            .map(Message::ScaleFactor);
        (app, scale)
    }

    /// Whether the daemon is connected.
    pub fn connected(&self) -> bool {
        #[cfg(test)]
        if self.test_connected {
            return true;
        }
        self.conn.is_some()
    }

    fn status_ref(&self) -> &SessionStatus {
        self.status.as_ref().unwrap_or(&self.fallback)
    }

    fn ctx(&self) -> Ctx<'_> {
        Ctx {
            status: self.status_ref(),
            server: &self.server,
            now_ms: self.now_ms,
            daemon_version: self.daemon_version.as_deref(),
            lock_reason: self.lock_reason,
        }
    }

    fn unlocked(&self) -> bool {
        self.status
            .as_ref()
            .is_some_and(|s| s.state == SessionState::Unlocked)
    }

    // --- routing --------------------------------------------------------------------------------

    /// Goes to `route` if the session allows it (else where it must be).
    /// `--open <screen>` from a second start: switch, unless a flow is under way (unlock, sign-up,
    /// enrol, recovery, restore). Leaving one of those would drop what was typed, and a printable
    /// kit file's "delete it" reminder (review); the screen is only remembered and shown after.
    fn open_request(&mut self, route: Route) -> Effect<Message> {
        match self.screen.route() {
            Route::Unlock | Route::Signup | Route::Enrol | Route::Recovery | Route::Restore => {
                self.wanted = route;
                Effect::None
            }
            // Already there, with something typed: only bring the window to the front.
            Route::Items
                if route == Route::Items
                    && self.screen.items().is_some_and(items::State::unsaved) =>
            {
                Effect::None
            }
            _ => self.navigate(route),
        }
    }

    /// Goes to `route`, as the user asked. Unsaved changes in the item editor are asked about
    /// first (D123); a lock or a lost connection doesn't come through here.
    pub fn navigate(&mut self, route: Route) -> Effect<Message> {
        let item = self
            .rotation_item
            .take()
            .filter(|_| route == Route::Rotation);
        if let Some(s) = self.screen.items_mut()
            && items::ask_first(s, items::Leave::Go(route))
        {
            self.rotation_item = item;
            return Effect::None;
        }
        self.wanted = route;
        let e = self.reroute(route, true);
        match item {
            Some(item) if self.screen.route() == Route::Rotation => e.and(self.update(
                Message::Screen(screens::Msg::Rotation(screens::rotation::Msg::GoTo(item))),
            )),
            _ => e,
        }
    }

    /// The window should close: asks about unsaved changes first.
    fn close_requested(&mut self) -> Effect<Message> {
        if let Some(s) = self.screen.items_mut()
            && items::ask_first(s, items::Leave::Quit)
        {
            return Effect::None;
        }
        Effect::CloseWindow
    }

    /// Opens the rotation queue at `item`.
    fn open_rotation(&mut self, item: String) -> Effect<Message> {
        self.rotation_item = Some(item);
        self.navigate(Route::Rotation)
    }

    /// Asks for the rotation queue's count (one at a time; the open queue screen has its own).
    fn rotation_call(&mut self) -> Effect<Message> {
        if !self.unlocked() || matches!(self.screen, Screen::Rotation(_)) {
            return Effect::None;
        }
        if self.rotation_inflight {
            self.rotation_again = true;
            return Effect::None;
        }
        self.rotation_inflight = true;
        screens::rotation::queue_call(self.now_ms, Message::RotationCount)
    }

    fn forget_rotation_count(&mut self) {
        self.rotation_count = None;
        self.rotation_inflight = false;
        self.rotation_again = false;
    }

    fn reroute(&mut self, want: Route, force_new: bool) -> Effect<Message> {
        let mut target = screens::resolve(self.connected(), self.status.as_ref(), want);
        let from = self.screen.route();
        // D61: an unlock seen in an event doesn't say whether this window is the owner; stay on
        // the unlock screen until the status (asked at once) says.
        if from == Route::Unlock
            && self.status.as_ref().is_some_and(|s| {
                s.state == SessionState::Unlocked && s.connection_is_owner.is_none()
            })
        {
            target = Route::Unlock;
        }
        if target == from && !force_new {
            return Effect::None;
        }
        let (screen, e) = Screen::enter(target, &self.ctx());
        // The old screen (and every secret typed into it) is dropped here.
        self.screen = screen;
        self.screen.set_security(self.security.as_ref());
        let mods = self.mods;
        if let Some(s) = self.screen.items_mut() {
            s.mods = mods;
        }
        let e = e.map(Message::Screen);
        // Keys may have changed there: refresh the sidebar's count.
        if from == Route::SecurityKeys && target != from && self.unlocked() {
            return e.and(keys_call());
        }
        e
    }

    fn follow_session(&mut self) -> Effect<Message> {
        let want = match self.screen.route() {
            Route::Connect | Route::Unlock | Route::Welcome => self.wanted,
            r => r,
        };
        self.reroute(want, false)
    }

    fn set_status(&mut self, mut s: SessionStatus) -> Effect<Message> {
        // A theme saved from Settings now follows the status (whatever it says).
        if let Screen::Settings(st) = &mut self.screen {
            screens::settings::status_seen(st);
        }
        let was_unlocked = self.unlocked();
        // Whether this window is the owner connection (D61): only a status reply to this
        // connection says; events keep what was known while the session stays unlocked, and a
        // change into "unlocked" is unknown until the status reply comes.
        let mut ask = false;
        if s.connection_is_owner.is_none() {
            let prev = self.status.as_ref().and_then(|p| p.connection_is_owner);
            s.connection_is_owner = if s.state != SessionState::Unlocked {
                Some(false)
            } else if was_unlocked {
                prev
            } else {
                None
            };
            ask = s.state == SessionState::Unlocked && s.connection_is_owner.is_none();
        }
        // Whether this window typed the master password ("Set PIN for this boot"): the same rule.
        if s.master_password_typed.is_none() && s.state == SessionState::Unlocked && was_unlocked {
            s.master_password_typed = self.status.as_ref().and_then(|p| p.master_password_typed);
        }
        // The theme only changes with a real value; a status without one keeps the known theme
        // (owner report 2026-11-19: Signal flashed graphite while unlocking).
        self.known_theme = self.known_theme.follow(s.theme.as_deref());
        s.theme = Some(self.known_theme.as_str().to_owned());
        let settle = s.state != SessionState::Unlocked || s.connection_is_owner == Some(false);
        self.status = Some(s);
        self.status_at_ms = self.now_ms;
        let mut e = self.follow_session();
        if settle && let Screen::Unlock(u) = &mut self.screen {
            screens::unlock::settle(u);
        }
        if ask {
            e = e.and(Effect::RefreshStatus);
        }
        let now_unlocked = self.unlocked();
        if now_unlocked && !was_unlocked {
            e = e
                .and(recovery_banner_call())
                .and(keys_call())
                .and(self.security_call())
                .and(self.rotation_call());
        }
        if !now_unlocked {
            self.forget_security();
            self.recovery_banner = None;
            self.items_sidebar = None;
            self.forget_rotation_count();
            self.key_count = None;
        }
        if was_unlocked && !now_unlocked {
            e = e.and(Effect::Task(
                self.clipboard.clear_now().map(Message::Clipboard),
            ));
        }
        e
    }

    // --- update ---------------------------------------------------------------------------------

    /// The pure update: state + message → state + effects.
    pub fn update(&mut self, msg: Message) -> Effect<Message> {
        match msg {
            Message::Conn(c) => self.on_conn(c),
            Message::QueryScale(id) => {
                Effect::Task(iced::window::scale_factor(id).map(Message::ScaleFactor))
            }
            Message::ScaleFactor(f) => {
                pvault_ui::item_icon::set_scale_factor(f);
                Effect::None
            }
            Message::Tick => {
                self.now_ms = now_ms();
                if crate::kit_print::AUTO_DELETE {
                    self.note_kit_files_left(crate::kit_print::janitor::tick(self.now_ms));
                }
                let ticked = self.screen.tick(self.now_ms).map(Message::Screen);
                let shown = ticked.and(self.prompts.expire(self.now_ms).map(Message::Prompt));
                // The module clears and reports back; this only stops a stale countdown.
                if self
                    .clip
                    .as_ref()
                    .is_some_and(|c| self.now_ms > c.until_ms + 5_000)
                {
                    self.clip = None;
                }
                // A second `pvault-desktop --open <screen>` asked this window to switch (open.rs).
                // The 15 s poll only where keyless mode can exist: a Strict build asks on unlock
                // and after security-changing replies only (review IP-4 #15).
                let shown = if crate::screens::keyless::keyless_build()
                    && self.now_ms - self.security_asked_ms >= SECURITY_EVERY_MS
                {
                    shown.and(self.security_call())
                } else {
                    shown
                };
                if let Some(route) = pvault_native::paths::Paths::from_env()
                    .ok()
                    .and_then(|p| crate::open::take_request(&p.runtime_dir))
                {
                    return shown.and(self.open_request(route));
                }
                shown
            }
            Message::Activity => self.activity(),
            // Typing is activity as much as a click.
            Message::Key(key, mods, captured) => {
                let e = self.activity();
                e.and(self.on_key(key, mods, captured))
            }
            Message::Modifiers(m) => {
                self.mods = m;
                if let Some(s) = self.screen.items_mut() {
                    s.mods = m;
                }
                Effect::None
            }
            Message::CloseRequested => self.close_requested(),
            Message::RotationCount(o) => {
                self.rotation_inflight = false;
                if let Ok(Reply::RotationQueue(q)) = o.as_deref()
                    && self.unlocked()
                    && !matches!(self.screen, Screen::Rotation(_))
                {
                    self.rotation_count = Some(screens::rotation::queue_count(q));
                }
                if std::mem::take(&mut self.rotation_again) {
                    return self.rotation_call();
                }
                Effect::None
            }
            Message::Nav(r) => self.navigate(r),
            Message::Lock => {
                if self.unlocked() {
                    Effect::call(Request::Lock, |_| Message::Ignored)
                } else {
                    Effect::None
                }
            }
            Message::Retry => {
                self.generation += 1;
                Effect::None
            }
            Message::Screen(m) => {
                let ctx = Ctx {
                    status: self.status.as_ref().unwrap_or(&self.fallback),
                    server: &self.server,
                    now_ms: self.now_ms,
                    daemon_version: self.daemon_version.as_deref(),
                    lock_reason: self.lock_reason,
                };
                self.screen.update(m, &ctx).map(Message::Screen)
            }
            Message::ToItems(m) => {
                let mut e = Effect::None;
                if self.screen.route() != Route::Items {
                    e = self.navigate(Route::Items);
                }
                if self.screen.route() != Route::Items {
                    return e;
                }
                let ctx = Ctx {
                    status: self.status.as_ref().unwrap_or(&self.fallback),
                    server: &self.server,
                    now_ms: self.now_ms,
                    daemon_version: self.daemon_version.as_deref(),
                    lock_reason: self.lock_reason,
                };
                let e2 = self
                    .screen
                    .update(screens::Msg::Items(m), &ctx)
                    .map(Message::Screen);
                e.and(e2)
            }
            Message::ClearClipboard => {
                Effect::Task(self.clipboard.clear_now().map(Message::Clipboard))
            }
            Message::Keys(o) => {
                if let Ok(Reply::SecurityKeys(k)) = o.as_deref() {
                    self.key_count = Some(k.len());
                }
                Effect::None
            }
            Message::Prompt(m) => self.prompts.update(m).map(Message::Prompt),
            Message::Clipboard(m) => {
                let shown = self.clip.as_ref().map(|c| c.id);
                // The clipboard toast already says it was copied.
                let quiet = matches!(&m, clipboard::Msg::Copied(id, Ok(())) if Some(*id) == shown);
                // Cleared, or nothing was copied at all (OC-6): the footer goes.
                if let clipboard::Msg::Cleared(id, _) | clipboard::Msg::Copied(id, Err(_)) = &m
                    && Some(*id) == shown
                {
                    self.clip = None;
                }
                let (task, toast) = self.clipboard.update(m);
                let mut e = Effect::Task(task.map(Message::Clipboard));
                if let Some(t) = toast.filter(|_| !quiet) {
                    e = e.and(Effect::Notify(t));
                }
                e
            }
            Message::ToastExpired(id) => {
                self.toasts.retain(|(i, _)| *i != id);
                Effect::None
            }
            Message::Status(Ok(r)) => match &*r {
                Reply::Status(s) => self.set_status(s.clone()),
                _ => Effect::None,
            },
            Message::Status(Err(_)) | Message::Ignored => Effect::None,
            Message::KitFilesRetry => {
                for p in std::mem::take(&mut self.kit_files_left) {
                    crate::kit_print::janitor::delete_soon(p);
                }
                Effect::None
            }
            Message::KitFilesDismiss => {
                self.kit_files_left.clear();
                Effect::None
            }
            Message::FileDropped(p) => {
                if !self.unlocked() || self.prompts.is_open() {
                    return Effect::None;
                }
                let ctx = Ctx {
                    status: self.status.as_ref().unwrap_or(&self.fallback),
                    server: &self.server,
                    now_ms: self.now_ms,
                    daemon_version: self.daemon_version.as_deref(),
                    lock_reason: self.lock_reason,
                };
                self.screen
                    .file_dropped(p.to_string_lossy().into_owned(), &ctx)
                    .map(Message::Screen)
            }
            Message::RecoveryBanner(o) => {
                self.recovery_banner = match o.as_deref() {
                    Ok(Reply::Recovery(v)) => v.account_pending.clone(),
                    _ => None,
                };
                Effect::None
            }
            Message::Security(o) => {
                self.security_inflight = false;
                match o.as_deref() {
                    Ok(Reply::AccountSecurity(v)) if self.unlocked() => {
                        self.security = Some(v.clone());
                        self.screen.set_security(self.security.as_ref());
                    }
                    Err(e)
                        if matches!(
                            e.code,
                            Some(ErrorCode::Unsupported | ErrorCode::NotImplemented)
                        ) =>
                    {
                        self.security_unsupported = true;
                    }
                    _ => {}
                }
                Effect::None
            }
            Message::Banner(m) => self.on_banner(m),
            Message::BannerReply(op, kind, o) => {
                self.banner_busy = None;
                let e = match o {
                    Ok(_) => Effect::Notify(match op {
                        BannerOp::Cancel => Toast::safe(format!(
                            "{} cancelled. Your devices were alerted.",
                            keyless::kind_label(&kind)
                        )),
                        BannerOp::Finish => Toast::info(keyless::redo_text(&kind)),
                    }),
                    Err(e) if e.is_cancel() => Effect::None,
                    Err(e) => Effect::Notify(Toast::danger(e.text())),
                };
                e.and(self.security_call())
            }
            Message::Refetch(inner) => {
                let e = self.update(*inner);
                e.and(self.security_call())
            }
        }
    }

    /// Tells the daemon the user is here (at most every 30 s; it keeps the vault from locking).
    fn activity(&mut self) -> Effect<Message> {
        if self.unlocked() && self.now_ms - self.last_activity_ms >= ACTIVITY_EVERY_MS {
            self.last_activity_ms = self.now_ms;
            return Effect::call(Request::ReportActivity, |_| Message::Ignored);
        }
        Effect::None
    }

    // --- account security (IP-4) ----------------------------------------------------------------

    /// Asks for the account security view (while unlocked, one at a time, unless the daemon
    /// doesn't know the request).
    fn security_call(&mut self) -> Effect<Message> {
        if !self.unlocked() || self.security_unsupported || self.security_inflight {
            return Effect::None;
        }
        self.security_inflight = true;
        self.security_asked_ms = self.now_ms;
        Effect::call(Request::AccountSecurity, Message::Security)
    }

    /// Locked or gone: the view and its busy state go (the anchor notice stays closed).
    fn forget_security(&mut self) {
        self.security = None;
        self.security_inflight = false;
        self.banner_busy = None;
        self.screen.set_security(None);
    }

    fn on_banner(&mut self, m: BannerMsg) -> Effect<Message> {
        match m {
            BannerMsg::DismissAnchor => {
                self.anchor_dismissed = true;
                Effect::None
            }
            BannerMsg::DismissEnded(id) => {
                if !self.ended_dismissed.contains(&id) {
                    self.ended_dismissed.push(id);
                }
                Effect::None
            }
            BannerMsg::OpenApprovals => self.navigate(Route::Approvals),
            BannerMsg::OpenKeys => self.navigate(Route::SecurityKeys),
            BannerMsg::ConfirmKeys => {
                if !self.unlocked() || self.security_inflight {
                    return Effect::None;
                }
                // The daemon asks for a touch per key; the answer is the new security view.
                self.security_inflight = true;
                Effect::call(Request::ConfirmSecurityKeys, Message::Security)
            }
            BannerMsg::Cancel(id) | BannerMsg::Finish(id)
                if self.banner_busy.is_some() || !self.unlocked() =>
            {
                let _ = id;
                Effect::None
            }
            BannerMsg::Cancel(id) => {
                let Some(a) = self.banner_action(&id).filter(|a| a.can_cancel) else {
                    return Effect::None;
                };
                let kind = a.kind.clone();
                self.banner_busy = Some(id.clone());
                Effect::call(Request::CancelAction { action_id: id }, move |o| {
                    Message::BannerReply(BannerOp::Cancel, kind, o)
                })
            }
            BannerMsg::Finish(id) => {
                let Some(a) = self.banner_action(&id).filter(|a| a.can_finish) else {
                    return Effect::None;
                };
                let kind = a.kind.clone();
                self.banner_busy = Some(id.clone());
                Effect::call(Request::ClaimAction { action_id: id }, move |o| {
                    Message::BannerReply(BannerOp::Finish, kind, o)
                })
            }
        }
    }

    fn banner_action(&self, id: &str) -> Option<&pvault_native::ipc::ActionView> {
        self.security
            .as_ref()?
            .open_actions
            .iter()
            .find(|a| a.id == id && keyless::is_open(a))
    }

    fn on_conn(&mut self, c: Conn) -> Effect<Message> {
        match c {
            Conn::Connected(h, mut status, version) => {
                self.conn = Some(h);
                self.daemon_version = Some(version);
                self.conn_error = None;
                // The daemon's welcome says whether this connection is the owner (D67: the
                // window it started while the vault was open is). A welcome without it (an older
                // daemon) is "not the owner" (D61).
                status.connection_is_owner.get_or_insert(false);
                self.status = None;
                self.set_status(status)
            }
            Conn::Status(s) => {
                if self.status.as_ref() == Some(&s) {
                    self.status_at_ms = self.now_ms;
                    return Effect::None;
                }
                self.set_status(s)
            }
            Conn::Lost(why) => {
                self.conn = None;
                self.conn_error = Some(why);
                self.status = None;
                self.forget_security();
                self.security_unsupported = false;
                self.prompts.clear();
                self.recovery_banner = None;
                self.items_sidebar = None;
                self.forget_rotation_count();
                self.key_count = None;
                let e = self.follow_session();
                e.and(Effect::Task(
                    self.clipboard.clear_now().map(Message::Clipboard),
                ))
            }
            Conn::Event(ev) => self.on_event(ev),
        }
    }

    fn on_event(&mut self, ev: Event) -> Effect<Message> {
        let screen_e = {
            let ctx = Ctx {
                status: self.status.as_ref().unwrap_or(&self.fallback),
                server: &self.server,
                now_ms: self.now_ms,
                daemon_version: self.daemon_version.as_deref(),
                lock_reason: self.lock_reason,
            };
            self.screen.on_event(&ev, &ctx).map(Message::Screen)
        };
        let e = match ev {
            Event::StateChanged(s) => self.set_status(s),
            Event::Locked { reason } => {
                self.lock_reason = lock_words(&reason);
                self.prompts.forget_ended();
                let why = match reason {
                    LockReason::User => "Locked.",
                    LockReason::Idle => "Locked after inactivity.",
                    LockReason::ScreenLocked => "Locked with the screen.",
                    LockReason::Suspend => "Locked before sleep.",
                    LockReason::MpExpired => "Locked: the master password is due again.",
                    LockReason::Shutdown => "Locked: Password Vault is stopping.",
                    LockReason::SessionEnded => "Locked: the server ended the session.",
                    LockReason::LoggedOut => "Locked: you signed out of the desktop.",
                    LockReason::Other => "Locked.",
                };
                Effect::Notify(Toast::info(why))
                    .and(Effect::Task(
                        self.clipboard.clear_now().map(Message::Clipboard),
                    ))
                    .and(Effect::RefreshStatus)
            }
            Event::Unlocked | Event::RestorePending => Effect::RefreshStatus,
            Event::Prompt(p) => self.prompts.push(p, self.now_ms).map(Message::Prompt),
            Event::PromptClosed { prompt_id } => self.prompts.close(prompt_id).map(Message::Prompt),
            Event::RecoveryChanged if self.unlocked() => {
                recovery_banner_call().and(self.security_call())
            }
            // A sync brought changes: the account's actions and approvals may have moved too.
            Event::ItemsChanged if self.now_ms - self.security_asked_ms >= 2_000 => {
                self.security_call().and(self.rotation_call())
            }
            Event::ItemsChanged | Event::RotationChanged { .. } => self.rotation_call(),
            // TM-R21: a passive note only, never an unlock pop-up of its own.
            Event::UnlockRequested { reason } => {
                Effect::Notify(Toast::info(format!("{reason} is waiting for the vault.")))
            }
            Event::ForkSuspected
            | Event::RecoveryChanged
            | Event::AttachmentProgress { .. }
            | Event::PairingRemoved { .. }
            | Event::PairedBrowsersChanged
            | Event::HealthUpdated { .. }
            | Event::RotationOpen { .. }
            | Event::PastesChanged { .. }
            | Event::KeyRotationProgress { .. } => Effect::None,
        };
        screen_e.and(e)
    }

    fn on_key(&mut self, key: Key, mods: Modifiers, captured: bool) -> Effect<Message> {
        // The open screen's own shortcuts (the items screens: copy, search, list navigation;
        // Welcome's 1/2/3, shown before there is an account to unlock). Never under a prompt.
        if (self.unlocked() || self.screen.route() == Route::Welcome) && !self.prompts.is_open() {
            let ctx = Ctx {
                status: self.status.as_ref().unwrap_or(&self.fallback),
                server: &self.server,
                now_ms: self.now_ms,
                daemon_version: self.daemon_version.as_deref(),
                lock_reason: self.lock_reason,
            };
            if let Some(e) = self.screen.key(&key, mods, captured, &ctx) {
                return e.map(Message::Screen);
            }
        }
        // Ctrl shortcuts work even inside a text field.
        if mods.control() {
            if let Key::Character(c) = &key {
                match c.as_str() {
                    "r" if self.screen.route() == Route::Connect => {
                        return self.update(Message::Retry);
                    }
                    "l" if self.unlocked() => return self.update(Message::Lock),
                    d @ ("1" | "2" | "3" | "4" | "5")
                        if self.unlocked() && !self.prompts.is_open() =>
                    {
                        let i: usize = d.parse().unwrap_or(1);
                        return self.navigate(Route::NAV[i - 1]);
                    }
                    _ => {}
                }
            }
            return Effect::None;
        }
        // Esc always reaches an open prompt (a focused PIN field may capture it).
        if key == Key::Named(Named::Escape) && self.prompts.is_open() {
            return self
                .prompts
                .update(prompt::Msg::Cancel)
                .map(Message::Prompt);
        }
        if captured {
            return Effect::None;
        }
        match key {
            Key::Named(Named::Escape) => {
                if self.prompts.is_open() {
                    self.prompts
                        .update(prompt::Msg::Cancel)
                        .map(Message::Prompt)
                } else {
                    let ctx = Ctx {
                        status: self.status.as_ref().unwrap_or(&self.fallback),
                        server: &self.server,
                        now_ms: self.now_ms,
                        daemon_version: self.daemon_version.as_deref(),
                        lock_reason: self.lock_reason,
                    };
                    self.screen.escape(&ctx).map(Message::Screen)
                }
            }
            // Not right after a prompt replaced the pairing note that invited Enter.
            Key::Named(Named::Enter) if self.prompts.is_open() && self.prompts.enter_guarded() => {
                Effect::None
            }
            Key::Named(Named::Enter) if self.prompts.is_open() => self
                .prompts
                .update(prompt::Msg::Primary)
                .map(Message::Prompt),
            Key::Named(Named::Tab) => Effect::Task(if mods.shift() {
                iced::widget::operation::focus_previous()
            } else {
                iced::widget::operation::focus_next()
            }),
            _ => Effect::None,
        }
    }

    // --- effects → tasks -------------------------------------------------------------------------

    /// Runs an effect.
    pub fn run(&mut self, e: Effect<Message>) -> Task<Message> {
        match e {
            Effect::None => Task::none(),
            Effect::Call { request, on_reply } => match &self.conn {
                Some(h) => h.call(request, on_reply),
                None => Task::done(on_reply(Err(UiError::not_connected()))),
            },
            Effect::Navigate(r) => {
                let e = self.navigate(r);
                self.run(e)
            }
            Effect::OpenItem(id) => {
                let e = self.update(Message::ToItems(items::Msg::OpenItem(id)));
                self.run(e)
            }
            Effect::OpenRotation(id) => {
                let e = self.open_rotation(id);
                self.run(e)
            }
            Effect::CloseWindow => iced::exit(),
            Effect::Notify(t) if self.copy_toast_pending && t.tone == Tone::Safe => {
                // The copy's own toast becomes the clipboard toast's label.
                self.copy_toast_pending = false;
                if let Some(c) = self.clip.as_mut() {
                    c.label = copy_label(&t.text);
                }
                Task::none()
            }
            Effect::Notify(t) => {
                self.next_toast += 1;
                let id = self.next_toast;
                self.toasts.push((id, t));
                if self.toasts.len() > 3 {
                    self.toasts.remove(0);
                }
                Task::perform(
                    async { tokio::time::sleep(Duration::from_millis(TOAST_MS)).await },
                    move |()| Message::ToastExpired(id),
                )
            }
            Effect::Copy {
                value,
                clear_after_seconds,
            } => {
                self.copies += 1;
                self.clip = Some(ClipShown {
                    id: self.copies,
                    label: "Copied".into(),
                    until_ms: self.now_ms + i64::from(clear_after_seconds) * 1000,
                    total: clear_after_seconds,
                });
                self.copy_toast_pending = true;
                self.clipboard
                    .copy(value, clear_after_seconds)
                    .map(Message::Clipboard)
            }
            Effect::Focus(id) => iced::widget::operation::focus(id),
            Effect::RefreshStatus => match &self.conn {
                Some(h) => h.call(Request::Status, Box::new(Message::Status)),
                None => Task::none(),
            },
            Effect::Task(t) => t,
            Effect::Batch(v) => {
                let tasks: Vec<_> = v.into_iter().map(|e| self.run(e)).collect();
                Task::batch(tasks)
            }
        }
    }

    /// iced's update.
    pub fn iced_update(&mut self, msg: Message) -> Task<Message> {
        let e = watch(self.update(msg));
        let t = self.run(e);
        self.copy_toast_pending = false;
        self.refresh_sidebar();
        t
    }

    /// Keeps the sidebar's copy of the items filters and counts current.
    fn refresh_sidebar(&mut self) {
        if let Screen::Rotation(s) = &self.screen
            && let Some(n) = screens::rotation::sidebar_count(s)
        {
            self.rotation_count = Some(n);
        }
        if let Some(s) = self.screen.items() {
            let sb = items::sidebar(s);
            if self.items_sidebar.as_ref() != Some(&sb) {
                self.items_sidebar = Some(sb);
            }
        }
    }

    // --- subscriptions --------------------------------------------------------------------------

    /// iced's subscriptions.
    pub fn subscription(&self) -> Subscription<Message> {
        Subscription::batch([
            ipc::connection(self.generation).map(Message::Conn),
            iced::time::every(Duration::from_secs(1)).map(|_| Message::Tick),
            iced::event::listen_with(on_window_event),
        ])
    }

    // --- view -----------------------------------------------------------------------------------

    /// iced's view.
    pub fn view(&self) -> Element<'_, Message> {
        // The account theme: the one Settings is saving, else the status's (the vault's while
        // unlocked, the daemon's cache before). Token choice only; every view below reads it.
        color::set_theme(self.theme());
        // Busy screens (lists with a primary button) draw the selection in `selection_busy`
        // (`T-L-Items`, `T-R-Rotation`); set for this frame, layout included.
        color::set_busy(matches!(
            self.screen.route(),
            Route::Items | Route::Rotation | Route::Health
        ));
        let ctx = self.ctx();
        let shell = self.unlocked() && self.screen.route() != Route::Connect;
        let base: Element<'_, Message> = match self.screen.route() {
            Route::Connect => self.connect_view(),
            _ if shell => responsive(move |size| self.shell(&ctx, rail(size.width))).into(),
            _ => self.screen.view(&ctx).map(Message::Screen),
        };
        let mut layers = stack![
            container(base)
                .width(Length::Fill)
                .height(Length::Fill)
                .style(|_: &iced::Theme| container::Style {
                    background: Some(iced::Background::Color(color::bg())),
                    text_color: Some(color::text()),
                    ..container::Style::default()
                })
        ];
        let clip = self.clip_left().filter(|_| shell);
        if !self.toasts.is_empty() || clip.is_some() {
            let mut col = column![].spacing(space::S).align_x(Alignment::End);
            // One stack, one width: the e1 toasts, then the clipboard toast for copies.
            for (_, t) in &self.toasts {
                col = col.push(container(widgets::toast_view(t)).width(layout::TOAST_WIDTH));
            }
            if let (Some(left), Some(c)) = (clip, &self.clip) {
                col = col.push(
                    container(ui::clipboard_toast(
                        c.label.as_str(),
                        left,
                        c.total,
                        Some(Message::ClearClipboard),
                    ))
                    .width(layout::TOAST_WIDTH),
                );
            }
            // Bottom-right, above the status footer.
            let bottom = if shell {
                space::L + FOOTER + 1.0
            } else {
                space::L
            };
            layers = layers.push(
                container(col)
                    .padding(Padding {
                        top: space::L,
                        right: space::L,
                        bottom,
                        left: space::L,
                    })
                    .width(Length::Fill)
                    .height(Length::Fill)
                    .align_x(Alignment::End)
                    .align_y(Alignment::End),
            );
        }
        let all: Element<'_, Message> = layers.into();
        // A dialog over a busy screen is not busy (`T-L-Prompts`: the orange selection).
        let all = match color::with_busy(false, || self.prompts.view(self.now_ms)) {
            Some(d) => ui::modal(all, d.map(Message::Prompt)),
            None => all,
        };
        // OC-5: a kit page file that couldn't be deleted blocks the window until acknowledged.
        if self.kit_files_left.is_empty() {
            all
        } else {
            ui::modal(all, self.kit_files_view())
        }
    }

    /// Adds kit files whose delete gave up (OC-5) to the warning.
    fn note_kit_files_left(&mut self, failed: Vec<std::path::PathBuf>) {
        for p in failed {
            if !self.kit_files_left.contains(&p) {
                self.kit_files_left.push(p);
            }
        }
    }

    /// The blocking warning for kit files that couldn't be deleted (crypto §7.2, OC-5).
    fn kit_files_view(&self) -> Element<'_, Message> {
        let mut body = column![ui::caption(KIT_FILES_LEFT)].spacing(space::S);
        for p in &self.kit_files_left {
            body = body.push(
                text(p.display().to_string())
                    .size(size::CAPTION)
                    .font(pvault_ui::fonts::mono())
                    .wrapping(Wrapping::Glyph),
            );
        }
        body = body.push(ui::dialog_actions(
            None,
            vec![
                ui::button(
                    "Close",
                    UiKind::Secondary,
                    ButtonSize::Dialog,
                    None,
                    Some(Message::KitFilesDismiss),
                )
                .into(),
                ui::button(
                    "Try again",
                    UiKind::Primary,
                    ButtonSize::Dialog,
                    None,
                    Some(Message::KitFilesRetry),
                )
                .into(),
            ],
        ));
        ui::dialog("security", "Delete the recovery-kit page", body, None)
    }

    /// The theme the window draws with now.
    pub fn theme(&self) -> Theme {
        let pending = match &self.screen {
            Screen::Settings(s) => crate::screens::settings::pending_theme(s),
            _ => None,
        };
        pending.unwrap_or(self.known_theme)
    }

    /// Seconds until the clipboard clears, while it holds a value of ours.
    fn clip_left(&self) -> Option<u32> {
        let c = self.clip.as_ref()?;
        let ms = c.until_ms - self.now_ms;
        (ms > 0).then(|| (ms as u64).div_ceil(1000) as u32)
    }

    /// No daemon: a centred 400 px column like the unlock screen, with what to check.
    fn connect_view(&self) -> Element<'_, Message> {
        use crate::screens::parts;
        let mut blocks: Vec<Element<'_, Message>> = vec![parts::brand(self.conn_error.is_some())];
        let retry = ui::button(
            "Try again",
            UiKind::Secondary,
            ButtonSize::Dialog,
            Some("Ctrl+R"),
            Some(Message::Retry),
        );
        let (heading, line) = match &self.conn_error {
            None => (
                "Connecting…",
                "Looking for Password Vault's background service.",
            ),
            Some(_) => (
                "Can't reach Password Vault",
                "The window works through the background service on this computer.",
            ),
        };
        blocks.push(
            column![ui::title(heading), ui::muted(line)]
                .spacing(space::XS)
                .into(),
        );
        if let Some(why) = &self.conn_error {
            let check = |lead: &'static str, cmd: &'static str| -> Element<'_, Message> {
                column![ui::small(lead), ui::mono(cmd).wrapping(Wrapping::None)]
                    .spacing(2)
                    .into()
            };
            blocks.push(parts::notice(
                Tone::Danger,
                "Not running, or not answering",
                vec![
                    check("Start it:", "systemctl --user start pvault-daemon"),
                    check("See why it stopped:", "journalctl --user -u pvault-daemon"),
                    ui::caption(ui::ellipsize(why, 160).into_owned()).into(),
                ],
            ));
        }
        blocks.push(
            row![
                container(ui::caption("Retrying every 2 s.")).width(Length::Fill),
                retry
            ]
            .align_y(Alignment::Center)
            .into(),
        );
        let left: Element<'_, Message> = if self.conn_error.is_some() {
            row![
                icons::glyph(Glyph::DotSquare, 9.0, color::danger()),
                text("Not running")
                    .size(size::CAPTION)
                    .font(pvault_ui::fonts::ui_medium())
                    .color(color::danger()),
            ]
            .spacing(space::S)
            .align_y(Alignment::Center)
            .into()
        } else {
            ui::caption("Connecting…").into()
        };
        let right = ui::mono_caption(concat!("window ", env!("CARGO_PKG_VERSION"))).into();
        parts::centred(blocks, parts::status_footer(left, right))
    }

    // --- the unlocked shell ---------------------------------------------------------------------

    fn shell<'a>(&'a self, ctx: &Ctx<'a>, rail: bool) -> Element<'a, Message> {
        let side = if rail {
            self.rail_view()
        } else {
            self.sidebar_view()
        };
        let mut main = column![].spacing(0);
        for b in self.banners() {
            main = main.push(container(b).padding(Padding::from([space::S, space::M])));
        }
        main = main.push(self.screen.view(ctx).map(Message::Screen));
        column![
            row![side, main.width(Length::Fill)].height(Length::Fill),
            self.footer(rail),
        ]
        .into()
    }

    /// The main area's own banners (the items screen adds its fork and error banners below).
    fn banners(&self) -> Vec<Element<'_, Message>> {
        let mut v = Vec::new();
        if let Some(p) = &self.recovery_banner
            && self.screen.route() != Route::Recovery
        {
            // Board 10, "Recovery · banner on other devices"; Cancel opens the recovery screen,
            // which asks, then the daemon asks for a key touch.
            v.push(screens::recovery::alert(
                p,
                self.now_ms,
                Some(Message::Nav(Route::Recovery)),
            ));
        }
        // D123: a sync that stopped, and server backups that stopped. A fork and a restored server have
        // their own banner and screen.
        if let Some(s) = self.status_ref().sync.filter(|_| self.unlocked()) {
            let now = u64::try_from(self.now_ms).unwrap_or(0);
            let own = matches!(
                s.reason,
                Some(SyncProblem::Fork | SyncProblem::RestorePending)
            );
            if let Some(line) = s.problem_line(now).filter(|_| !own) {
                let more = "Your saved passwords still work; changes can't be saved.";
                v.push(ui::banner(
                    Tone::Attention,
                    format!("{line}."),
                    if s.reason == Some(SyncProblem::Unreachable) {
                        more
                    } else {
                        ""
                    },
                    None,
                ));
            }
            if let Some(line) = s.backup_line(now) {
                v.push(ui::banner(Tone::Attention, "", line, None));
            }
        }
        if let Some(sec) = &self.security {
            let route = self.screen.route();
            for b in keyless::banners(
                sec,
                self.now_ms,
                self.banner_busy.as_deref(),
                route == Route::Approvals,
                route == Route::SecurityKeys,
                self.anchor_dismissed,
                &self.ended_dismissed,
            ) {
                v.push(b.map(Message::Banner));
            }
        }
        v
    }

    /// The selected-ness and click of each sidebar entry.
    fn entries(&self) -> Vec<Entry<'_>> {
        let current = self.screen.route();
        let on_items = current == Route::Items;
        let sb = self.items_sidebar.as_ref();
        let f = sb.map(|s| &s.filter);
        let view_is = |v: View| on_items && f.is_some_and(|f| f.view == v && f.kind.is_none());
        let count = |n: usize| sb.filter(|s| s.loaded).map(|_| n.to_string());
        let pick =
            |v: View, k: Option<&str>| Message::ToItems(items::Msg::Pick(v, k.map(str::to_owned)));
        let mut e = vec![Entry::Row {
            icon: Some(Icon::Menu),
            label: "All items".into(),
            trail: count(sb.map_or(0, |s| s.all)),
            selected: view_is(View::All),
            attention: false,
            tip: Some("Ctrl+1"),
            msg: pick(View::All, None),
        }];
        e.push(Entry::Head("Types"));
        for k in items::list::TYPES {
            let n = sb
                .and_then(|s| s.types.iter().find(|(t, _)| *t == k))
                .map_or(0, |(_, n)| *n);
            e.push(Entry::Row {
                icon: Some(items::list::type_icon(k)),
                label: items::list::type_plural(k).into(),
                trail: count(n),
                selected: on_items
                    && f.is_some_and(|f| f.view == View::All && f.kind.as_deref() == Some(k)),
                attention: false,
                tip: None,
                msg: pick(View::All, Some(k)),
            });
        }
        let vn = |v: View| {
            sb.and_then(|s| s.views.iter().find(|(x, _)| *x == v))
                .map_or(0, |(_, n)| *n)
        };
        // Board 19: the HEALTH group (Phase 6). The queue's count comes with the queue screen.
        e.push(Entry::Head("Health"));
        let rot = self
            .rotation_count
            .unwrap_or_else(|| vn(View::NeedsRotation));
        e.push(Entry::Row {
            icon: Some(Icon::Rotate),
            label: "Rotation queue".into(),
            trail: self
                .rotation_count
                .map(|n| n.to_string())
                .or_else(|| count(rot)),
            selected: current == Route::Rotation,
            attention: rot > 0,
            tip: None,
            msg: Message::Nav(Route::Rotation),
        });
        e.push(Entry::Row {
            icon: Some(Icon::Rotate),
            label: "Vault health".into(),
            trail: Some("5 lists".into()),
            selected: current == Route::Health,
            attention: false,
            tip: None,
            msg: Message::Nav(Route::Health),
        });
        e.push(Entry::Head("Show"));
        for v in [
            View::Favorites,
            View::Conflicts,
            View::Archived,
            View::Trash,
        ] {
            let n = vn(v);
            if n == 0 && matches!(v, View::Conflicts | View::Archived) {
                continue;
            }
            e.push(Entry::Row {
                icon: Some(items::list::view_icon(v)),
                label: v.label().into(),
                trail: count(n),
                selected: view_is(v),
                attention: false,
                tip: None,
                msg: pick(v, None),
            });
        }
        if let Some(s) = sb.filter(|s| s.vaults.len() > 1) {
            e.push(Entry::Head("Vaults"));
            e.push(Entry::Vault {
                label: "All vaults",
                selected: on_items && s.filter.vault.is_none(),
                msg: Message::ToItems(items::Msg::Vault(None)),
            });
            for (id, name) in &s.vaults {
                e.push(Entry::Vault {
                    label: name.as_str(),
                    selected: on_items && s.filter.vault.as_deref() == Some(id.as_str()),
                    msg: Message::ToItems(items::Msg::Vault(Some(id.clone()))),
                });
            }
        }
        // Phase AP: the all-codes list (audit C7).
        e.push(Entry::Head("Authenticator"));
        e.push(Entry::Row {
            icon: Some(Route::Codes.icon()),
            label: Route::Codes.label().into(),
            trail: None,
            selected: current == Route::Codes,
            attention: false,
            tip: None,
            msg: Message::Nav(Route::Codes),
        });
        // D72: Paste (paste.md §8.4).
        e.push(Entry::Head("Paste"));
        e.push(Entry::Row {
            icon: Some(Route::Pastes.icon()),
            label: "Pastes".into(),
            trail: None,
            selected: current == Route::Pastes,
            attention: false,
            tip: None,
            msg: Message::Nav(Route::Pastes),
        });
        e.push(Entry::Head("Tools"));
        for (icon, label, hint, m) in [
            (
                Icon::Generate,
                "Generator",
                Some("Ctrl+G"),
                items::Msg::OpenGenerator,
            ),
            (Icon::Import, "Import CSV…", None, items::Msg::OpenImport),
            (Icon::Fork, "Compare devices", None, items::Msg::OpenFork),
        ] {
            e.push(Entry::Row {
                icon: Some(icon),
                label: label.into(),
                trail: hint.map(str::to_owned),
                selected: false,
                attention: false,
                tip: hint,
                msg: Message::ToItems(m),
            });
        }
        e
    }

    /// The bottom group: the other routes and Lock now.
    fn bottom_entries(&self) -> Vec<Entry<'_>> {
        let current = self.screen.route();
        let mut e = Vec::new();
        let waiting = self.security.as_ref().map_or(0, keyless::waiting_count);
        let mut routes = vec![
            Route::Devices,
            Route::SecurityKeys,
            Route::Recovery,
            Route::Settings,
        ];
        // IP-4: sign-ins waiting for an approval (keyless accounts only have any).
        if waiting > 0 || current == Route::Approvals {
            routes.insert(1, Route::Approvals);
        }
        for r in routes {
            let trail = match r {
                Route::SecurityKeys => self.key_count.map(|n| n.to_string()),
                Route::Settings => r.shortcut().map(str::to_owned),
                Route::Approvals if waiting > 0 => Some(waiting.to_string()),
                _ => None,
            };
            e.push(Entry::Row {
                icon: Some(r.icon()),
                label: r.label().into(),
                trail,
                selected: current == r,
                attention: r == Route::Approvals && waiting > 0,
                tip: r.shortcut(),
                msg: Message::Nav(r),
            });
        }
        e.push(Entry::Row {
            icon: Some(Icon::Lock),
            label: "Lock now".into(),
            trail: Some("Ctrl+L".into()),
            selected: false,
            attention: false,
            tip: Some("Ctrl+L"),
            msg: Message::Lock,
        });
        e
    }

    fn sidebar_view(&self) -> Element<'_, Message> {
        let brand = container(
            row![
                icons::mark(20.0, color::text()),
                text("password vault")
                    .size(15)
                    .font(pvault_ui::fonts::ui_medium())
                    .wrapping(Wrapping::None),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
        )
        .height(28)
        .padding(Padding::from([0.0, 8.0]))
        .align_y(Vertical::Center);
        let top = column(self.entries().into_iter().map(Entry::full)).spacing(1);
        let bottom = column(self.bottom_entries().into_iter().map(Entry::full)).spacing(1);
        container(
            column![
                brand,
                scrollable(top).spacing(space::XS).height(Length::Fill),
                column![ui::divider(), bottom].spacing(space::S),
            ]
            .spacing(18),
        )
        .padding(Padding {
            top: 14.0,
            right: 8.0,
            bottom: 10.0,
            left: 8.0,
        })
        .width(pvault_ui::layout::SIDEBAR)
        .height(Length::Fill)
        .style(pvault_ui::style::sidebar)
        .into()
    }

    fn rail_view(&self) -> Element<'_, Message> {
        let brand = container(icons::mark(20.0, color::text()))
            .height(28)
            .center_x(Length::Fill)
            .align_y(Vertical::Center);
        let top = column(self.entries().into_iter().filter_map(Entry::rail)).spacing(1);
        let bottom = column(self.bottom_entries().into_iter().filter_map(Entry::rail)).spacing(1);
        container(
            column![
                brand,
                scrollable(top).spacing(space::XS).height(Length::Fill),
                column![ui::divider(), bottom].spacing(space::S),
            ]
            .spacing(18),
        )
        .padding(Padding {
            top: 14.0,
            right: 8.0,
            bottom: 10.0,
            left: 8.0,
        })
        .width(RAIL_WIDTH)
        .height(Length::Fill)
        .style(pvault_ui::style::sidebar)
        .into()
    }

    /// The status footer: connection, clipboard, lock timers, background modules, version.
    fn footer(&self, rail: bool) -> Element<'_, Message> {
        let st = self.status_ref();
        let elapsed = ((self.now_ms - self.status_at_ms).max(0) / 1000) as u64;
        let away = st.sync.and_then(|s| s.reason) == Some(SyncProblem::Unreachable);
        let mut left = row![ui::connection_status(if away {
            Connection::Reconnecting
        } else {
            Connection::Connected {
                server: server_label(&self.server),
            }
        })]
        .spacing(20)
        .align_y(Alignment::Center);
        if let (Some(u), false) = (&st.username, rail) {
            left = left.push(ui::caption(u.as_str()).wrapping(Wrapping::None));
        }
        left = left.push(match self.clip_left() {
            Some(s) => Element::from(
                row![
                    icons::ring(
                        s as f32 / self.clip.as_ref().map_or(1, |c| c.total.max(1)) as f32,
                        12.0,
                        3.0,
                        color::text_muted(),
                        color::border()
                    ),
                    ui::caption(format!("Clipboard clears in {s} s")).wrapping(Wrapping::None),
                ]
                .spacing(6)
                .align_y(Alignment::Center),
            ),
            None => ui::caption("Clipboard empty")
                .wrapping(Wrapping::None)
                .into(),
        });
        let mut right = row![].spacing(20).align_y(Alignment::Center);
        if let Some(s) = st.idle_lock_in_seconds {
            let left = s.saturating_sub(elapsed);
            right = right.push(timer(
                format!("Locks in {}", fmt_duration(left)),
                left <= 60,
            ));
        }
        if let Some(s) = st.mp_required_in_seconds {
            let left = s.saturating_sub(elapsed);
            right = right.push(timer(
                mp_due_text(left, st.quick_unlock_survives_restart),
                left <= 86_400,
            ));
        }
        if let Some(m) = modules(st, rail) {
            right = right.push(m);
        }
        right = right.push(ui::mono_caption(
            self.daemon_version.clone().unwrap_or_else(|| "?".into()),
        ));
        column![
            ui::divider(),
            container(
                row![container(left).width(Length::Fill).clip(true), right]
                    .spacing(20)
                    .align_y(Alignment::Center),
            )
            .height(FOOTER)
            .width(Length::Fill)
            .padding(Padding::from([0.0, space::L]))
            .align_y(Vertical::Center)
            .clip(true)
            .style(pvault_ui::style::surface),
        ]
        .into()
    }
}

/// One sidebar entry, drawn either as a full row or as a rail icon.
enum Entry<'a> {
    /// A section label (TYPES, HEALTH, …).
    Head(&'static str),
    /// A row with an icon.
    Row {
        icon: Option<Icon>,
        label: std::borrow::Cow<'a, str>,
        /// The count or key hint on the right.
        trail: Option<String>,
        selected: bool,
        attention: bool,
        /// The shortcut shown in the tooltip.
        tip: Option<&'static str>,
        msg: Message,
    },
    /// A vault filter row (no icon; left out of the rail).
    Vault {
        label: &'a str,
        selected: bool,
        msg: Message,
    },
}

impl<'a> Entry<'a> {
    fn full(self) -> Element<'a, Message> {
        match self {
            Entry::Head(t) => container(ui::section_label(t))
                .padding(Padding {
                    top: 10.0,
                    right: 10.0,
                    bottom: 4.0,
                    left: 10.0,
                })
                .into(),
            Entry::Row {
                icon,
                label,
                trail,
                selected,
                attention,
                tip,
                msg,
            } => {
                let r = ui::sidebar_item(icon, label, trail, selected, attention, Some(msg));
                match tip {
                    Some(k) => tooltip(r, tip_box(ui::kbd(k)), tooltip::Position::Right).into(),
                    None => r.into(),
                }
            }
            Entry::Vault {
                label,
                selected,
                msg,
            } => ui::sidebar_item(None, label, None, selected, false, Some(msg)).into(),
        }
    }

    fn rail(self) -> Option<Element<'a, Message>> {
        match self {
            Entry::Head(_) => Some(
                container(ui::divider())
                    .padding(Padding::from([6.0, 6.0]))
                    .into(),
            ),
            Entry::Row {
                icon: Some(ic),
                label,
                selected,
                attention,
                tip,
                msg,
                ..
            } => {
                let fg = if attention && selected {
                    color::on_selection_or(color::attention())
                } else if attention {
                    color::attention()
                } else if selected {
                    color::selection_icon()
                } else {
                    color::text_muted()
                };
                let b = button(
                    container(icons::icon(ic, 16.0, fg))
                        .center_x(Length::Fill)
                        .center_y(Length::Fill),
                )
                .width(Length::Fill)
                .height(pvault_ui::layout::ROW)
                .padding(0)
                .style(pvault_ui::style::sidebar_item(selected))
                .on_press(msg);
                let mut t = row![ui::small(label).wrapping(Wrapping::None)]
                    .spacing(space::S)
                    .align_y(Alignment::Center);
                if let Some(k) = tip {
                    t = t.push(ui::kbd(k));
                }
                Some(tooltip(b, tip_box(t), tooltip::Position::Right).into())
            }
            Entry::Row { icon: None, .. } | Entry::Vault { .. } => None,
        }
    }
}

fn tip_box<'a>(content: impl Into<Element<'a, Message>>) -> Element<'a, Message> {
    container(content)
        .padding(Padding::from([4.0, 8.0]))
        .style(pvault_ui::style::menu)
        .into()
}

/// A footer timer: muted, or attention (triangle + colour) when close.
fn timer<'a>(label: String, close: bool) -> Element<'a, Message> {
    if close {
        row![
            icons::glyph(Glyph::Triangle, 10.0, color::attention()),
            ui::caption(label)
                .color(color::attention())
                .wrapping(Wrapping::None)
        ]
        .spacing(6)
        .align_y(Alignment::Center)
        .into()
    } else {
        ui::caption(label).wrapping(Wrapping::None).into()
    }
}

/// The background modules' health dots (keyring, ssh-agent, screen-lock watch), when the daemon
/// reports them.
fn modules<'a>(st: &'a SessionStatus, rail: bool) -> Option<Element<'a, Message>> {
    let all = [
        ("keyring", &st.secret_service),
        ("ssh-agent", &st.ssh_agent),
        ("screen lock", &st.logind),
    ];
    if all.iter().all(|(_, m)| **m == ModuleStatus::Off) {
        return None;
    }
    let mut r = row![].spacing(6).align_y(Alignment::Center);
    for (name, m) in all {
        let (g, c, why) = match m {
            // D73: running, but nothing of its own to serve until the old vault is claimed.
            ModuleStatus::Running if name == "keyring" && st.keyring_claim_pending => (
                Glyph::DotSquare,
                color::attention(),
                format!("keyring: {}", pvault_ui::daemon_text::KEYRING_CLAIM_PENDING),
            ),
            ModuleStatus::Running => (Glyph::Dot, color::safe(), format!("{name}: running")),
            ModuleStatus::Off => (Glyph::DotRing, color::text_subtle(), format!("{name}: off")),
            ModuleStatus::Unavailable(w) => (
                Glyph::DotSquare,
                color::attention(),
                format!("{name}: unavailable · {}", ui::ellipsize(w, 80)),
            ),
        };
        let mut piece = row![].spacing(4).align_y(Alignment::Center);
        if !rail {
            piece = piece.push(ui::caption(name).wrapping(Wrapping::None));
        }
        piece = piece.push(icons::glyph(g, 8.0, c));
        r = r.push(tooltip(
            piece,
            tip_box(ui::small(why)),
            tooltip::Position::Top,
        ));
    }
    Some(r.into())
}

/// The server as the footer shows it: the host of the origin, or the configured text.
fn server_label(server: &str) -> &str {
    if server.contains("://") {
        items::list::host_of(server)
    } else {
        server
    }
}

/// Whether a reply to `r` may change what [`Request::AccountSecurity`] says (a delayed action
/// started, cancelled or claimed; an approval answered; keys, policy or mode changed).
fn affects_security(r: &Request) -> bool {
    matches!(
        r,
        Request::RevokeDevice { .. }
            | Request::ChangeMasterPassword { .. }
            | Request::RegenerateRecoveryKit
            | Request::ConfirmRegeneratedKit { .. }
            | Request::AddSecurityKey { .. }
            | Request::RemoveSecurityKey { .. }
            | Request::RotateVaultKeys { .. }
            | Request::PrepareKeyRotation
            | Request::ConfirmKeyRotation { .. }
            | Request::UpgradeDeviceKey
            | Request::ApproveSignIn { .. }
            | Request::DenySignIn { .. }
            | Request::CancelAction { .. }
            | Request::ClaimAction { .. }
            | Request::SetAccountPolicy { .. }
            | Request::SetApprovalPin { .. }
            | Request::MakeAccountKeyless { .. }
            | Request::ConfirmApprovalPin
            | Request::CancelAccountRecovery
            | Request::Sync
    )
}

/// Wraps the answers to [`affects_security`] requests in [`Message::Refetch`], so the banners
/// follow every change at once instead of at the next 15 s poll.
fn watch(e: Effect<Message>) -> Effect<Message> {
    match e {
        Effect::Call { request, on_reply } if affects_security(&request) => Effect::Call {
            request,
            on_reply: Box::new(move |o| Message::Refetch(Box::new(on_reply(o)))),
        },
        Effect::Batch(v) => Effect::Batch(v.into_iter().map(watch).collect()),
        other => other,
    }
}

fn keys_call() -> Effect<Message> {
    Effect::call(Request::ListSecurityKeys, Message::Keys)
}

fn recovery_banner_call() -> Effect<Message> {
    Effect::call(Request::RecoveryStatus, Message::RecoveryBanner)
}

fn on_window_event(
    ev: iced::Event,
    status: iced::event::Status,
    window: iced::window::Id,
) -> Option<Message> {
    match ev {
        iced::Event::Keyboard(keyboard::Event::KeyPressed { key, modifiers, .. }) => Some(
            Message::Key(key, modifiers, status == iced::event::Status::Captured),
        ),
        iced::Event::Keyboard(keyboard::Event::ModifiersChanged(m)) => Some(Message::Modifiers(m)),
        // Released while another window had the keyboard: nothing is held here.
        iced::Event::Window(iced::window::Event::Unfocused) => {
            Some(Message::Modifiers(Modifiers::empty()))
        }
        iced::Event::Window(iced::window::Event::CloseRequested) => Some(Message::CloseRequested),
        iced::Event::Mouse(
            iced::mouse::Event::ButtonPressed(_) | iced::mouse::Event::WheelScrolled { .. },
        ) => Some(Message::Activity),
        iced::Event::Window(iced::window::Event::Rescaled(f)) => Some(Message::ScaleFactor(f)),
        iced::Event::Window(iced::window::Event::FileDropped(p)) => Some(Message::FileDropped(p)),
        iced::Event::Window(
            iced::window::Event::Opened { .. }
            | iced::window::Event::Resized(_)
            | iced::window::Event::Focused,
        ) => Some(Message::QueryScale(window)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mp_due_says_a_restart_asks_too() {
        assert_eq!(
            mp_due_text(12 * 86_400 + 3 * 3600, false),
            "Master password due in 12 d 3 h, or at the next restart"
        );
        assert_eq!(
            mp_due_text(12 * 86_400 + 3 * 3600, true),
            "Master password due in 12 d 3 h"
        );
    }
    use crate::screens::test_support::status;
    use pvault_native::ipc::{Prompt, PromptKind};

    fn app() -> App {
        App::new(
            "https://passwords.example.invalid".into(),
            Clipboard::default(),
        )
    }

    fn connect(a: &mut App, st: SessionStatus) -> Effect<Message> {
        // A connection needs a real client; tests use the status path that `Connected` takes.
        a.conn = None;
        a.set_status_for_test(st)
    }

    impl App {
        fn set_status_for_test(&mut self, st: SessionStatus) -> Effect<Message> {
            // Pretend we're connected: routing only looks at `connected()` through `conn`.
            self.test_connected = true;
            self.set_status(st)
        }
    }

    /// The window draws with the status's theme (the cache while locked, the vault's once
    /// unlocked), parsed: an unknown id is graphite.
    #[test]
    fn the_window_follows_the_status_theme() {
        let mut a = app();
        assert_eq!(a.theme(), Theme::Graphite);
        let mut st = status(SessionState::Locked);
        st.theme = Some("signal".into());
        connect(&mut a, st.clone());
        assert_eq!(a.theme(), Theme::Signal);
        st.theme = Some("neon".into());
        let _ = a.set_status_for_test(st);
        assert_eq!(a.theme(), Theme::Graphite);
    }

    /// The unlock sequence with Signal cached: the welcome (locked, cache), `StateChanged` events
    /// without a theme (unlocking, unlocked), the status reply, a lost connection and a reconnect.
    /// No frame is graphite (owner report 2026-11-19).
    #[test]
    fn no_graphite_frame_while_unlocking() {
        let mut a = app();
        let mut st = status(SessionState::Locked);
        st.theme = Some("signal".into());
        connect(&mut a, st);
        assert_eq!(a.theme(), Theme::Signal);
        for state in [
            SessionState::Unlocking,
            SessionState::Unlocked,
            SessionState::Unlocked,
        ] {
            let mut ev = status(state);
            ev.theme = None;
            let _ = a.update(Message::Conn(Conn::Status(ev)));
            assert_eq!(a.theme(), Theme::Signal, "{state:?}");
            assert_eq!(
                a.status.as_ref().and_then(|s| s.theme.as_deref()),
                Some("signal")
            );
        }
        a.update(Message::Conn(Conn::Lost("gone".into())));
        assert_eq!(a.theme(), Theme::Signal, "reconnecting");
        let mut back = status(SessionState::Unlocked);
        back.theme = Some("graphite".into());
        let _ = a.set_status_for_test(back);
        assert_eq!(a.theme(), Theme::Graphite, "a real value still switches");
    }

    #[test]
    fn lock_unlock_cycle_routes_and_keeps_the_wanted_screen() {
        let mut a = app();
        assert_eq!(a.screen.route(), Route::Connect);
        connect(&mut a, status(SessionState::Unlocked));
        assert_eq!(a.screen.route(), Route::Items);
        let _ = a.navigate(Route::Devices);
        assert_eq!(a.screen.route(), Route::Devices);
        a.set_status(status(SessionState::Locked));
        assert_eq!(a.screen.route(), Route::Unlock);
        let e = a.set_status(status(SessionState::Unlocked));
        assert_eq!(a.screen.route(), Route::Devices, "back where the user was");
        assert!(
            e.requests().contains(&"recovery_status"),
            "banner check on unlock"
        );
        assert!(e.requests().contains(&"list_devices"));
        assert!(
            e.requests().contains(&"rotation_queue"),
            "the sidebar's count"
        );
    }

    /// D123: leaving the item editor (another screen, closing the window) asks when something
    /// isn't saved; a lock still drops the text at once.
    #[test]
    fn leaving_unsaved_changes_asks_but_a_lock_does_not() {
        let changed = || {
            let mut a = app();
            connect(&mut a, status(SessionState::Unlocked));
            let vault = pvault_native::ipc::VaultSummary {
                id: "v1".into(),
                name: "Personal".into(),
                items: 0,
                keyring: false,
                keyring_role: None,
                trash_retention_days: None,
            };
            for m in [
                items::Msg::Vaults(crate::ipc::ok(Reply::Vaults(vec![vault]))),
                items::Msg::New(items::NewChoice(pvault_native::ipc::kinds::LOGIN)),
                items::Msg::Edit(items::edit::Msg::Title("Synthetic".into())),
            ] {
                a.update(Message::ToItems(m));
            }
            assert!(a.screen.items().unwrap().unsaved());
            a
        };
        let ctrl = |c: &str| Message::Key(Key::Character(c.into()), Modifiers::CTRL, true);
        for m in [
            Message::Nav(Route::Health),
            ctrl("3"),
            Message::CloseRequested,
        ] {
            let mut a = changed();
            let e = a.update(m.clone());
            assert!(!e.has("CloseWindow"), "{m:?}");
            assert_eq!(a.screen.route(), Route::Items, "{m:?}");
            assert!(a.screen.items().unwrap().leaving.is_some(), "{m:?}");
        }
        // Discard goes on to where the owner wanted.
        let mut a = changed();
        a.update(Message::Nav(Route::Health));
        let e = a.update(Message::ToItems(items::Msg::LeaveDiscard));
        assert_eq!(e.navigation(), Some(Route::Health));
        let mut a = changed();
        a.set_status(status(SessionState::Locked));
        assert_eq!(a.screen.route(), Route::Unlock);
        // Nothing changed: the window closes at once.
        let mut a = app();
        assert!(a.update(Message::CloseRequested).has("CloseWindow"));
        connect(&mut a, status(SessionState::Unlocked));
        assert!(a.update(Message::CloseRequested).has("CloseWindow"));
    }

    /// Clicks don't carry the keyboard modifiers: the items screen gets them from the app, also
    /// one that opens later.
    #[test]
    fn the_items_screen_knows_the_held_modifiers() {
        let mut a = app();
        connect(&mut a, status(SessionState::Unlocked));
        a.update(Message::Modifiers(Modifiers::CTRL));
        assert_eq!(a.screen.items().unwrap().mods, Modifiers::CTRL);
        let _ = a.navigate(Route::Devices);
        let _ = a.navigate(Route::Items);
        assert_eq!(a.screen.items().unwrap().mods, Modifiers::CTRL);
    }

    /// `--open <screen>` (review): switches an unlocked window, but during a flow (here: the
    /// unlock screen) it only becomes the screen shown afterwards.
    #[test]
    fn open_request_waits_for_a_flow_to_finish() {
        let mut a = app();
        connect(&mut a, status(SessionState::Unlocked));
        let _ = a.open_request(Route::Devices);
        assert_eq!(a.screen.route(), Route::Devices);
        a.set_status(status(SessionState::Locked));
        assert_eq!(a.screen.route(), Route::Unlock);
        let _ = a.open_request(Route::Settings);
        assert_eq!(
            a.screen.route(),
            Route::Unlock,
            "the unlock screen isn't dropped"
        );
        a.set_status(status(SessionState::Unlocked));
        assert_eq!(a.screen.route(), Route::Settings, "shown after the unlock");
    }

    /// D61: the vault unlocked from the approval prompt (an event, ownership unknown) keeps the
    /// window on the unlock screen and asks for the status; a "not the owner" status shows
    /// "Confirm it's you" there; only the owner's status opens the vault.
    #[test]
    fn a_prompt_unlock_asks_the_window_to_confirm() {
        let mut a = app();
        let mut locked = status(SessionState::Locked);
        locked.quick_unlock_available = true;
        connect(&mut a, locked);
        assert_eq!(a.screen.route(), Route::Unlock);
        let mut ev = status(SessionState::Unlocked);
        ev.connection_is_owner = None;
        let e = a.set_status(ev.clone());
        assert_eq!(a.screen.route(), Route::Unlock, "unknown: stay");
        assert!(e.requests().is_empty() || !e.requests().contains(&"list_items"));
        assert!(format!("{e:?}").contains("RefreshStatus"), "asks who it is");
        let mut reply = status(SessionState::Unlocked);
        reply.connection_is_owner = Some(false);
        reply.pin_confirms_owner = true;
        a.set_status(reply.clone());
        assert_eq!(a.screen.route(), Route::Unlock, "confirm it's you");
        let Screen::Unlock(u) = &a.screen else {
            panic!()
        };
        assert_eq!(u.mode, screens::unlock::Mode::Pin, "the PIN confirms");
        // A module event while unlocked keeps "not the owner".
        a.set_status(ev);
        assert_eq!(a.screen.route(), Route::Unlock);
        // The confirmation went through: the owner's status opens the vault.
        a.set_status(status(SessionState::Unlocked));
        assert_eq!(a.screen.route(), Route::Items);

        // A window that opens on an owner-less unlocked session: confirm first.
        let mut b = app();
        let mut welcome = status(SessionState::Unlocked);
        welcome.connection_is_owner = None;
        welcome.connection_is_owner.get_or_insert(false);
        connect(&mut b, welcome);
        assert_eq!(b.screen.route(), Route::Unlock);
    }

    /// D67 (owner report 2026-11-18): the daemon's window started after a tray-panel unlock gets
    /// a welcome that says it is the owner: the vault shows at once, no unlock screen first.
    #[test]
    fn a_daemon_window_welcomed_as_the_owner_opens_the_vault_at_once() {
        let mut a = app();
        let mut welcome = status(SessionState::Unlocked);
        welcome.connection_is_owner = Some(true);
        connect(&mut a, welcome);
        assert_eq!(a.screen.route(), Route::Items);
    }

    #[test]
    fn no_account_goes_to_welcome_and_wizards_stay_open() {
        let mut a = app();
        connect(&mut a, status(SessionState::NoAccount));
        assert_eq!(a.screen.route(), Route::Welcome);
        let _ = a.navigate(Route::Signup);
        assert_eq!(a.screen.route(), Route::Signup);
        // The status poll repeats the same state: the wizard isn't reset.
        a.set_status(status(SessionState::NoAccount));
        assert_eq!(a.screen.route(), Route::Signup);
        // Finishing unlocks; the wizard stays until it navigates.
        a.set_status(status(SessionState::Unlocked));
        assert_eq!(a.screen.route(), Route::Signup);
    }

    #[test]
    fn connection_loss_drops_prompts_and_screen() {
        let mut a = app();
        connect(&mut a, status(SessionState::Unlocked));
        a.prompts.push(
            Prompt {
                prompt_id: 1,
                kind: PromptKind::TouchSecurityKey {
                    purpose: "x".into(),
                    several_keys: false,
                },
                timeout_seconds: 30,
                audience: Default::default(),
                requester_pid: None,
                fallback_reason: None,
                key_missing: false,
                fingerprint: None,
            },
            0,
        );
        a.test_connected = false;
        a.update(Message::Conn(Conn::Lost("gone".into())));
        assert_eq!(a.screen.route(), Route::Connect);
        assert!(!a.prompts.is_open());
        assert_eq!(a.conn_error.as_deref(), Some("gone"));
    }

    #[test]
    fn welcome_digits_pick_a_choice_but_never_under_a_prompt_or_in_a_field() {
        let mut a = app();
        connect(&mut a, status(SessionState::NoAccount));
        assert_eq!(a.screen.route(), Route::Welcome);
        let k = |d: &str| Key::Character(d.into());
        let e = a.update(Message::Key(k("2"), Modifiers::empty(), false));
        assert_eq!(e.navigation(), Some(Route::Enrol));
        let e = a.update(Message::Key(k("3"), Modifiers::empty(), false));
        assert_eq!(e.navigation(), Some(Route::Recovery));
        // A text field took it, or Ctrl+digit (the sidebar's, off without a vault): nothing.
        let e = a.update(Message::Key(k("1"), Modifiers::empty(), true));
        assert_eq!(e.navigation(), None);
        let e = a.update(Message::Key(k("1"), Modifiers::CTRL, false));
        assert_eq!(e.navigation(), None);
        assert_eq!(a.screen.route(), Route::Welcome);
        // Under a prompt: the digit doesn't reach the screen.
        a.prompts.push(
            Prompt {
                prompt_id: 9,
                kind: PromptKind::TouchSecurityKey {
                    purpose: "x".into(),
                    several_keys: false,
                },
                timeout_seconds: 30,
                audience: Default::default(),
                requester_pid: None,
                fallback_reason: None,
                key_missing: false,
                fingerprint: None,
            },
            0,
        );
        let e = a.update(Message::Key(k("1"), Modifiers::empty(), false));
        assert_eq!(e.navigation(), None);
        assert!(e.requests().is_empty());
        assert!(a.prompts.is_open(), "a digit neither answers nor closes it");
        assert_eq!(a.screen.route(), Route::Welcome);
    }

    #[test]
    fn shortcuts() {
        let mut a = app();
        connect(&mut a, status(SessionState::Unlocked));
        // The keys are activity too; that report is tested on its own.
        a.last_activity_ms = a.now_ms;
        let e = a.update(Message::Key(
            Key::Character("3".into()),
            Modifiers::CTRL,
            true,
        ));
        assert_eq!(a.screen.route(), Route::Devices);
        assert_eq!(e.requests(), ["list_devices"]);
        let e = a.update(Message::Key(
            Key::Character("l".into()),
            Modifiers::CTRL,
            false,
        ));
        assert_eq!(e.requests(), ["lock"]);
        // Escape goes to the prompt first.
        a.prompts.push(
            Prompt {
                prompt_id: 4,
                kind: PromptKind::TouchSecurityKey {
                    purpose: "x".into(),
                    several_keys: false,
                },
                timeout_seconds: 30,
                audience: Default::default(),
                requester_pid: None,
                fallback_reason: None,
                key_missing: false,
                fingerprint: None,
            },
            0,
        );
        let e = a.update(Message::Key(
            Key::Named(Named::Escape),
            Modifiers::empty(),
            false,
        ));
        assert_eq!(e.requests(), ["answer_prompt"]);
        // Locked: no navigation shortcuts.
        a.set_status(status(SessionState::Locked));
        a.update(Message::Key(
            Key::Character("2".into()),
            Modifiers::CTRL,
            false,
        ));
        assert_eq!(a.screen.route(), Route::Unlock);
    }

    #[test]
    fn activity_is_reported_at_most_every_30_s() {
        let mut a = app();
        connect(&mut a, status(SessionState::Unlocked));
        a.now_ms = 100_000;
        assert_eq!(a.update(Message::Activity).requests(), ["report_activity"]);
        a.now_ms = 110_000;
        assert!(a.update(Message::Activity).requests().is_empty());
        a.now_ms = 131_000;
        assert_eq!(a.update(Message::Activity).requests(), ["report_activity"]);
        // Typing counts, in a text field too, with the same limit.
        let typed = || Message::Key(Key::Character("x".into()), Modifiers::empty(), true);
        a.now_ms = 140_000;
        assert!(a.update(typed()).requests().is_empty());
        a.now_ms = 162_000;
        assert_eq!(a.update(typed()).requests(), ["report_activity"]);
        a.set_status(status(SessionState::Locked));
        a.now_ms = 200_000;
        assert!(a.update(typed()).requests().is_empty(), "locked");
    }

    #[test]
    fn scrolling_and_the_close_button_reach_the_app() {
        use iced::event::Status::Captured;
        let id = iced::window::Id::unique();
        let at = |e| on_window_event(e, Captured, id);
        assert!(matches!(
            at(iced::Event::Mouse(iced::mouse::Event::WheelScrolled {
                delta: iced::mouse::ScrollDelta::Lines { x: 0.0, y: 1.0 }
            })),
            Some(Message::Activity)
        ));
        assert!(matches!(
            at(iced::Event::Window(iced::window::Event::CloseRequested)),
            Some(Message::CloseRequested)
        ));
        assert!(matches!(
            at(iced::Event::Keyboard(keyboard::Event::ModifiersChanged(
                Modifiers::SHIFT
            ))),
            Some(Message::Modifiers(Modifiers::SHIFT))
        ));
        assert!(matches!(
            at(iced::Event::Window(iced::window::Event::Unfocused)),
            Some(Message::Modifiers(m)) if m.is_empty()
        ));
    }

    /// The sidebar's rotation count without opening the queue: asked for on unlock and after
    /// every change, one request at a time.
    #[test]
    fn the_rotation_count_is_kept_fresh_from_any_screen() {
        use pvault_native::ipc::{AvailabilityView, RotationEntryView, RotationQueueView};
        let mut a = app();
        let e = connect(&mut a, status(SessionState::Unlocked));
        assert!(e.requests().contains(&"rotation_queue"));
        let never = RotationEntryView {
            availability: AvailabilityView::Snoozed { until: None },
            ..Default::default()
        };
        let q = |ready: usize| {
            crate::ipc::ok(Reply::RotationQueue(RotationQueueView {
                ready: vec![RotationEntryView::default(); ready],
                waiting: vec![never.clone()],
                ..Default::default()
            }))
        };
        let changed = || {
            Message::Conn(Conn::Event(Event::RotationChanged {
                vault_id: "v".into(),
            }))
        };
        // A change while the first request runs: asked once more after it.
        assert!(a.update(changed()).requests().is_empty());
        let e = a.update(Message::RotationCount(q(3)));
        assert_eq!(a.rotation_count, Some(3), "without “Never ask again”");
        assert_eq!(e.requests(), ["rotation_queue"]);
        a.update(Message::RotationCount(q(2)));
        a.refresh_sidebar();
        assert_eq!(a.rotation_count, Some(2));
        assert!(a.update(changed()).requests().contains(&"rotation_queue"));
        // An answer after the lock says nothing.
        a.set_status(status(SessionState::Locked));
        a.update(Message::RotationCount(q(9)));
        assert_eq!(a.rotation_count, None);
    }

    #[test]
    fn other_screens_open_an_item_and_the_queue_at_it() {
        let mut a = app();
        connect(&mut a, status(SessionState::Unlocked));
        let e = a.open_rotation("b".into());
        assert_eq!(a.screen.route(), Route::Rotation);
        assert!(e.requests().contains(&"rotation_queue"));
        assert!(matches!(&a.screen, Screen::Rotation(s) if s.goto.as_deref() == Some("b")));
        a.update(Message::ToItems(items::Msg::OpenItem("b".into())));
        assert_eq!(a.screen.route(), Route::Items);
        assert_eq!(a.screen.items().unwrap().selected.as_deref(), Some("b"));
    }

    #[test]
    fn rotation_count_comes_from_the_queue_once_loaded() {
        use pvault_native::ipc::{RotationEntryView, RotationQueueView};
        let mut a = app();
        let _ = connect(&mut a, status(SessionState::Unlocked));
        let e = a.navigate(Route::Rotation);
        assert!(e.requests().contains(&"rotation_queue"));
        a.refresh_sidebar();
        assert_eq!(a.rotation_count, None, "not loaded yet");
        if let Screen::Rotation(s) = &mut a.screen {
            s.queue = Some(RotationQueueView {
                ready: vec![RotationEntryView::default(); 2],
                waiting: vec![RotationEntryView::default()],
                needs_you: vec![RotationEntryView::default()],
                ..Default::default()
            });
        }
        a.refresh_sidebar();
        assert_eq!(a.rotation_count, Some(4));
        let _ = a.navigate(Route::Devices);
        a.refresh_sidebar();
        assert_eq!(a.rotation_count, Some(4), "kept for the other routes");
        a.set_status(status(SessionState::Locked));
        assert_eq!(a.rotation_count, None, "a lock forgets it");
    }

    #[test]
    fn sidebar_filters_work_from_other_routes() {
        let mut a = app();
        let e = connect(&mut a, status(SessionState::Unlocked));
        assert!(
            e.requests().contains(&"list_security_keys"),
            "{:?}",
            e.requests()
        );
        a.refresh_sidebar();
        assert!(a.items_sidebar.is_some(), "kept for the other routes");
        let _ = a.navigate(Route::Devices);
        a.refresh_sidebar();
        assert!(a.items_sidebar.is_some());
        let e = a.update(Message::ToItems(items::Msg::Pick(View::Trash, None)));
        assert_eq!(a.screen.route(), Route::Items);
        assert_eq!(a.screen.items().unwrap().filter.view, View::Trash);
        assert!(e.requests().contains(&"list_items"));
        // Tools open on the items screen too.
        let _ = a.navigate(Route::Settings);
        a.update(Message::ToItems(items::Msg::OpenGenerator));
        assert!(matches!(
            a.screen.items().unwrap().panel,
            items::Panel::Generator(_)
        ));
        // Leaving the keys screen refreshes the count; locking forgets it.
        let _ = a.navigate(Route::SecurityKeys);
        a.key_count = Some(2);
        let e = a.navigate(Route::Devices);
        assert!(e.requests().contains(&"list_security_keys"));
        a.set_status(status(SessionState::Locked));
        assert!(a.items_sidebar.is_none() && a.key_count.is_none());
        // Locked: the sidebar can't open items.
        a.update(Message::ToItems(items::Msg::Pick(View::All, None)));
        assert_eq!(a.screen.route(), Route::Unlock);
    }

    /// OC-5: kit files whose delete gave up show one blocking warning per path; Retry hands them
    /// back to the janitor, Close dismisses until the next start.
    #[test]
    fn kit_files_left_warn_until_retried_or_closed() {
        let mut a = app();
        let p = std::path::PathBuf::from("/nonexistent-pvault/page-0000000000c1.html");
        a.note_kit_files_left(vec![p.clone()]);
        a.note_kit_files_left(vec![p.clone()]);
        assert_eq!(a.kit_files_left, vec![p.clone()]);
        let _ = a.view();
        a.update(Message::KitFilesRetry);
        assert!(a.kit_files_left.is_empty());
        a.note_kit_files_left(vec![p]);
        a.update(Message::KitFilesDismiss);
        assert!(a.kit_files_left.is_empty());
    }

    #[test]
    fn copies_show_one_clipboard_toast_until_cleared() {
        let mut a = app();
        connect(&mut a, status(SessionState::Unlocked));
        a.now_ms = 1_000_000;
        let e = Effect::Copy {
            value: pvault_native::ipc::SecretField::from_str_copy("synthetic"),
            clear_after_seconds: 30,
        }
        .and(Effect::Notify(Toast::safe(
            "Password copied. Clears in 30 s.",
        )));
        let _ = a.run(e);
        let c = a.clip.clone().unwrap();
        assert_eq!(
            (c.id, c.label.as_str(), c.total),
            (1, "Password copied", 30)
        );
        assert!(
            a.toasts.is_empty(),
            "the copy toast became the clipboard toast"
        );
        a.now_ms += 12_400;
        assert_eq!(a.clip_left(), Some(18));
        // The module's own "Copied" toast is quiet; other toasts still show.
        a.update(Message::Clipboard(clipboard::Msg::Copied(1, Ok(()))));
        let _ = a.run(Effect::Notify(Toast::safe("Saved.")));
        assert_eq!(a.toasts.len(), 1);
        // Cleared: gone from the footer and the toast stack.
        a.update(Message::Clipboard(clipboard::Msg::Cleared(1, true)));
        assert!(a.clip.is_none() && a.clip_left().is_none());
        // OC-6: a copy that failed shows no "Copied" footer, only the danger toast.
        let _ = a.run(Effect::Copy {
            value: pvault_native::ipc::SecretField::from_str_copy("synthetic"),
            clear_after_seconds: 30,
        });
        assert_eq!(a.clip.as_ref().map(|c| c.id), Some(2));
        let toasts = a.toasts.len();
        let e = a.update(Message::Clipboard(clipboard::Msg::Copied(
            2,
            Err("no data-control".into()),
        )));
        let _ = a.run(e);
        assert!(a.clip.is_none(), "the footer must not claim a copy");
        assert_eq!(a.toasts.len(), toasts + 1);
        assert_eq!(
            a.toasts.last().map(|(_, t)| t.tone),
            Some(pvault_ui::Tone::Danger)
        );
        assert_eq!(
            copy_label("Code copied (12 s left). Clears in 45 s."),
            "Code copied (12 s left)"
        );
        assert_eq!(copy_label("Copied."), "Copied");
    }

    #[test]
    fn connect_view_retries_with_ctrl_r_and_the_rail_threshold() {
        let mut a = app();
        assert_eq!(a.screen.route(), Route::Connect);
        let g = a.generation;
        a.update(Message::Key(
            Key::Character("r".into()),
            Modifiers::CTRL,
            false,
        ));
        assert_eq!(a.generation, g + 1);
        a.conn_error = Some("connection refused".into());
        let _: Element<'_, Message> = a.view();
        assert!(rail(1024.0) && !rail(1280.0) && !rail(RAIL_BELOW));
        assert_eq!(
            server_label("https://vault.example.com"),
            "vault.example.com"
        );
        assert_eq!(
            server_label("unix:/run/x.sock (development server)"),
            "unix:/run/x.sock (development server)"
        );
        // The unlocked shell builds in both widths.
        connect(&mut a, status(SessionState::Unlocked));
        let _: Element<'_, Message> = a.shell(&a.ctx(), false);
        let _: Element<'_, Message> = a.shell(&a.ctx(), true);
    }

    /// The window's main views build in every theme (Kreatura wraps inputs, buttons and bars in
    /// its own widgets and sets every font from the theme).
    #[test]
    fn views_build_in_every_theme() {
        for th in Theme::ALL {
            pvault_ui::color::with_theme(th, || {
                let mut a = app();
                let _: Element<'_, Message> = a.view();
                connect(&mut a, status(SessionState::Locked));
                let _: Element<'_, Message> = a.view();
                connect(&mut a, status(SessionState::Unlocked));
                let _: Element<'_, Message> = a.view();
                let _: Element<'_, Message> = a.shell(&a.ctx(), false);
                let _: Element<'_, Message> = a.shell(&a.ctx(), true);
                assert_eq!(pvault_ui::color::current_theme(), th);
            });
        }
    }

    /// IP-4: the security view is asked for on unlock and every 15 s while unlocked (one at a
    /// time), never while locked, and not again once the daemon says it doesn't know it.
    #[test]
    fn account_security_is_polled_while_unlocked() {
        let mut a = app();
        let e = connect(&mut a, status(SessionState::Locked));
        assert!(!e.requests().contains(&"account_security"));
        a.now_ms = 1_000_000;
        let e = a.set_status(status(SessionState::Unlocked));
        assert!(e.requests().contains(&"account_security"), "on unlock");
        // In flight: no second one.
        assert!(a.security_call().requests().is_empty());
        let v = crate::screens::keyless::test_support::security(
            pvault_native::ipc::AccountModeView::Keyless,
        );
        let m = e
            .request_list()
            .iter()
            .position(|r| matches!(r, Request::AccountSecurity))
            .map(|_| Message::Security(ipc::ok(Reply::AccountSecurity(v.clone()))))
            .unwrap();
        a.update(m);
        assert!(a.security.is_some());
        // The 15 s poll (the tick reads the clock, so drive the call directly).
        a.security_asked_ms = 0;
        assert_eq!(a.security_call().requests(), ["account_security"]);
        a.update(Message::Security(Err(crate::ipc::UiError::with_code(
            ErrorCode::Unsupported,
            "old daemon",
        ))));
        assert!(a.security_call().requests().is_empty(), "an older daemon");
        // A lock forgets the view.
        a.set_status(status(SessionState::Locked));
        assert!(a.security.is_none());
        assert!(a.security_call().requests().is_empty());
    }

    /// IP-4: replies to requests that may change the account's security ask for the view again.
    #[test]
    fn security_changing_replies_refetch_the_view() {
        let mut a = app();
        connect(&mut a, status(SessionState::Unlocked));
        a.security_inflight = false;
        let e = watch(Effect::call(
            Request::RevokeDevice {
                device_id: "d".into(),
            },
            |_| Message::Ignored,
        ));
        let m = e.answer(ipc::ok(Reply::Ok)).unwrap();
        assert!(matches!(m, Message::Refetch(_)), "{m:?}");
        assert_eq!(a.update(m).requests(), ["account_security"]);
        // Other requests are left alone.
        let e = watch(Effect::call(
            Request::ListItems {
                filter: Default::default(),
            },
            |_| Message::Ignored,
        ));
        assert!(matches!(
            e.answer(ipc::ok(Reply::Ok)).unwrap(),
            Message::Ignored
        ));
    }

    /// IP-4: the banners' Cancel and Finish go to the daemon only for an action that allows it,
    /// one at a time; the answer shows a toast and refreshes the view.
    #[test]
    fn banner_cancel_and_finish() {
        use crate::screens::keyless::test_support::{action, approval, security};
        let mut a = app();
        connect(&mut a, status(SessionState::Unlocked));
        let mut v = security(pvault_native::ipc::AccountModeView::Keyless);
        let mut target = action("a2", "revoke");
        target.can_cancel = false;
        let mut ready = action("a3", "mp_change");
        ready.state = "ready".into();
        ready.can_finish = true;
        ready.started_here = true;
        v.open_actions = vec![action("a1", "revoke"), target, ready];
        v.waiting_approvals = vec![approval("p1")];
        v.anchor_mismatch = true;
        a.update(Message::Security(ipc::ok(Reply::AccountSecurity(v))));
        assert!(
            a.update(Message::Banner(BannerMsg::Cancel("a2".into())))
                .requests()
                .is_empty(),
            "the target can't cancel"
        );
        assert!(
            a.update(Message::Banner(BannerMsg::Finish("a1".into())))
                .requests()
                .is_empty(),
            "not a claim kind this device may finish"
        );
        let e = a.update(Message::Banner(BannerMsg::Cancel("a1".into())));
        assert_eq!(e.requests(), ["cancel_action"]);
        assert!(
            a.update(Message::Banner(BannerMsg::Finish("a3".into())))
                .requests()
                .is_empty(),
            "one at a time"
        );
        a.security_inflight = false;
        let e = a.update(e.answer(ipc::ok(Reply::Ok)).unwrap());
        assert!(e.requests().contains(&"account_security"));
        assert!(format!("{e:?}").contains("Notify"));
        assert!(a.banner_busy.is_none());
        let e = a.update(Message::Banner(BannerMsg::Finish("a3".into())));
        assert_eq!(e.requests(), ["claim_action"]);
        let e = a.update(
            e.answer(Err(crate::ipc::UiError::with_code(
                ErrorCode::Cancelled,
                "x",
            )))
            .unwrap(),
        );
        assert!(
            !format!("{e:?}").contains("Notify"),
            "a cancelled prompt is quiet"
        );
        // The anchor notice closes for this window; the approvals banner opens the screen.
        assert_eq!(a.banners().len(), 3 + 1 + 1);
        a.update(Message::Banner(BannerMsg::DismissAnchor));
        assert_eq!(a.banners().len(), 3 + 1);
        let e = a.update(Message::Banner(BannerMsg::OpenApprovals));
        assert_eq!(a.screen.route(), Route::Approvals);
        assert_eq!(e.requests(), ["list_approvals"]);
        assert_eq!(
            a.banners().len(),
            3,
            "no approvals banner on its own screen"
        );
        let _ = a.update(Message::Banner(BannerMsg::OpenKeys));
        assert_eq!(a.screen.route(), Route::SecurityKeys);
    }

    /// D88: the "confirm your security keys" banner asks the daemon to confirm them (one touch each,
    /// in its prompt) and shows in every theme.
    #[test]
    fn confirm_keys_banner_sends_the_backfill() {
        use crate::screens::keyless::test_support::security;
        for th in Theme::ALL {
            pvault_ui::color::with_theme(th, || {
                let mut a = app();
                connect(&mut a, status(SessionState::Unlocked));
                let mut v = security(pvault_native::ipc::AccountModeView::Keyed);
                v.keys_unconfirmed = true;
                a.update(Message::Security(ipc::ok(Reply::AccountSecurity(
                    v.clone(),
                ))));
                assert_eq!(a.banners().len(), 1);
                let _ = a.view();
                let e = a.update(Message::Banner(BannerMsg::ConfirmKeys));
                assert_eq!(e.requests(), ["confirm_security_keys"]);
                v.keys_unconfirmed = false;
                a.update(e.answer(ipc::ok(Reply::AccountSecurity(v))).unwrap());
                assert!(a.banners().is_empty());
            });
        }
    }

    /// D123: a sync that stopped shows in the window, and so do server backups that stopped.
    #[test]
    fn a_stopped_sync_and_stopped_backups_show() {
        let mut a = app();
        let with = |sync| {
            let mut st = status(SessionState::Unlocked);
            st.sync = Some(sync);
            st
        };
        let ok = pvault_native::ipc::SyncStatus {
            last_ok_ms: Some(1),
            ..Default::default()
        };
        connect(&mut a, with(ok));
        assert!(a.banners().is_empty());
        for (reason, backup, n) in [
            (Some(SyncProblem::Unreachable), None, 1),
            (Some(SyncProblem::Session), Some(1), 2),
            (Some(SyncProblem::Fork), None, 0),
            (None, Some(1), 1),
        ] {
            connect(
                &mut a,
                with(pvault_native::ipc::SyncStatus {
                    failing_since_ms: reason.map(|_| 1),
                    reason,
                    backup_overdue_since_ms: backup,
                    ..ok
                }),
            );
            assert_eq!(a.banners().len(), n, "{reason:?}");
            let _ = a.view();
        }
    }

    /// IP-4: the shell with every banner and the approvals screen builds in every theme.
    #[test]
    fn keyless_shell_builds_in_every_theme() {
        use crate::screens::keyless::test_support::{action, approval, security};
        for th in Theme::ALL {
            pvault_ui::color::with_theme(th, || {
                let mut a = app();
                connect(&mut a, status(SessionState::Unlocked));
                let mut v = security(pvault_native::ipc::AccountModeView::Keyless);
                v.open_actions = vec![action("a1", "revoke")];
                v.waiting_approvals = vec![approval("p1")];
                v.below_key_count = true;
                v.notice = pvault_native::ipc::ModeNoticeView::NotConfirmed;
                v.anchor_mismatch = true;
                a.update(Message::Security(ipc::ok(Reply::AccountSecurity(v))));
                for r in [
                    Route::Items,
                    Route::Approvals,
                    Route::SecurityKeys,
                    Route::Settings,
                ] {
                    let _ = a.navigate(r);
                    let _: Element<'_, Message> = a.shell(&a.ctx(), false);
                    let _: Element<'_, Message> = a.shell(&a.ctx(), true);
                    let _: Element<'_, Message> = a.view();
                }
            });
        }
    }

    #[test]
    fn restore_pending_forces_the_restore_screen() {
        let mut a = app();
        let mut st = status(SessionState::Unlocked);
        st.restore_pending = true;
        connect(&mut a, st);
        assert_eq!(a.screen.route(), Route::Restore);
        let _ = a.navigate(Route::Devices);
        assert_eq!(a.screen.route(), Route::Restore);
    }
}
