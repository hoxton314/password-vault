//! The unlock nudge: when an app starts waiting for the locked vault (a Secret Service `Prompt()`
//! or an ssh-agent request), tell the owner instead of letting it wait in silence
//! (docs/linux-keyring-switch.md, "How it behaves"). Since D61 this is the **fallback**: the
//! daemon first asks for the PIN or master password in its prompt window
//! ([`crate::unlock_prompt`]); the nudge runs only when that window can't open or goes away.
//!
//! - **The window**: the vault window is opened (or focused) on its unlock screen, through the
//!   tray's [`Launcher`] (Hyprland focus or `pvault-desktop` spawn). **At most once per lock
//!   period**, so it never keeps stealing focus.
//! - **A notification** (`org.freedesktop.Notifications`): "Password Vault is locked" / "`<app>` is
//!   waiting for the keyring. Unlock to continue.", one notification per lock period, updated in
//!   place (`replaces_id`) when another app starts waiting ("`<app>` and N more apps …"), closed
//!   when the vault unlocks. Its "Unlock" action (and a click, the `default` action) opens the
//!   window again.
//! - A lock period ends when the vault unlocks or the lock epoch moves
//!   ([`StoreState::epoch`]); the next wait nudges again.
//!
//! This is a nudge only. Nothing here asks for the master password or the PIN: the unlock happens
//! in the vault window the owner already uses (TM-R21, TM-R40; threat-model §13). The app name in
//! the notification is the caller's exe / script / Flatpak id, cleaned of control, bidi and markup
//! characters; never an item label or attribute.
//!
//! Off with `PVAULT_UNLOCK_NUDGE=off`. Without a Wayland session the window part is off; without a
//! notification server the notification part fails quietly (logged once). With neither, callers
//! wait silently as before.

use std::collections::HashMap;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;

use futures_core::Stream;
use tokio::sync::{mpsc, watch};
use zbus::match_rule::MatchRule;
use zbus::message::Type as MsgType;
use zbus::{Connection, MessageStream, Variant};

use crate::secret_service::{CallerInfo, StoreState};
use crate::ssh_agent::ClientInfo;
use crate::ssh_agent::text::clean;
use crate::tray::launch::Launcher;

/// The environment switch (`off` / `0` / `false` / `no` turn it off).
pub const ENV: &str = "PVAULT_UNLOCK_NUDGE";
/// The notification's summary.
pub const SUMMARY: &str = "Password Vault is locked";
/// `org.freedesktop.Notifications`.
pub const NOTIFICATIONS: &str = "org.freedesktop.Notifications";
/// Its object path.
pub const NOTIFICATIONS_PATH: &str = "/org/freedesktop/Notifications";
/// The action key the notification offers ("default" = also a click on it).
pub const ACTION_UNLOCK: &str = "default";

/// Distinct app names remembered per lock period (a flood of fake callers can't grow it).
const MAX_APPS: usize = 32;
/// Longest app name shown.
const APP_MAX: usize = 48;
/// Waits queued for the driver; more are dropped (each one only repeats a nudge).
const QUEUE: usize = 64;

/// Whether the nudge is on (`PVAULT_UNLOCK_NUDGE` unset, or anything but off/0/false/no).
pub fn enabled(var: Option<&str>) -> bool {
    crate::tray::enabled(var)
}

// --- app names --------------------------------------------------------------------------------

/// `s` cleaned for a notification body: control/bidi/format characters replaced
/// (`clean`), markup characters dropped (servers may parse the body as markup), shortened.
pub fn plain(s: &str) -> String {
    let s: String = s
        .chars()
        .filter(|c| !matches!(c, '<' | '>' | '&'))
        .collect();
    clean(s.trim(), APP_MAX)
}

fn base(p: &str) -> String {
    Path::new(p)
        .file_name()
        .map_or_else(|| p.to_owned(), |n| n.to_string_lossy().into_owned())
}

/// The short app name for a Secret Service caller: the Flatpak id, else the exe's file name (plus
/// the script's file name for an interpreter). A hint only (DC-19).
pub fn secret_service_app(c: &CallerInfo) -> String {
    if let Some(app) = &c.flatpak_app {
        return plain(app);
    }
    let Some(exe) = &c.exe else {
        return String::new();
    };
    let exe = base(&exe.to_string_lossy());
    match &c.script {
        Some(script) => plain(&format!("{exe} {}", base(script))),
        None => plain(&exe),
    }
}

/// The short app name for an ssh-agent client: `ssh`, or `ssh (git)` with its parent.
pub fn ssh_app(c: &ClientInfo) -> String {
    let Some(exe) = &c.exe else {
        return String::new();
    };
    let exe = base(exe);
    match c.parent.as_ref().and_then(|(_, p)| p.as_deref()).map(base) {
        Some(parent) if parent != exe => plain(&format!("{exe} ({parent})")),
        _ => plain(&exe),
    }
}

// --- rate limiting (pure) ---------------------------------------------------------------------

/// What one wait should do.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Plan {
    /// Open (or focus) the vault window.
    pub open_window: bool,
    /// Show (or update) the notification with this body.
    pub notify: Option<String>,
}

/// The rate limits of one daemon: per lock period (the lock epoch), the window opens once and the
/// notification changes only when a new app starts waiting.
#[derive(Debug, Default)]
pub struct Limiter {
    period: Option<u64>,
    window_opened: bool,
    apps: Vec<String>,
}

impl Limiter {
    /// An app (its short name; empty = unknown) started waiting in lock period `epoch`.
    pub fn waiting(&mut self, epoch: u64, app: &str) -> Plan {
        if self.period != Some(epoch) {
            self.reset();
            self.period = Some(epoch);
        }
        let open_window = !std::mem::replace(&mut self.window_opened, true);
        let notify = if self.apps.iter().any(|a| a == app) || self.apps.len() >= MAX_APPS {
            None
        } else {
            self.apps.push(app.to_owned());
            Some(self.body())
        };
        Plan {
            open_window,
            notify,
        }
    }

    /// The vault unlocked (or the period moved): start over. Returns whether a period was open.
    pub fn reset(&mut self) -> bool {
        let was = self.period.is_some();
        *self = Self::default();
        was
    }

    /// The lock period this limiter is in, if any.
    pub fn period(&self) -> Option<u64> {
        self.period
    }

    /// The notification body for the apps so far.
    pub fn body(&self) -> String {
        let first = match self.apps.first().map(String::as_str) {
            None | Some("") => "An app",
            Some(a) => a,
        };
        match self.apps.len() {
            0 | 1 => format!("{first} is waiting for the keyring. Unlock to continue."),
            n => {
                let more = n - 1;
                let s = if more == 1 { "app" } else { "apps" };
                format!(
                    "{first} and {more} more {s} are waiting for the keyring. Unlock to continue."
                )
            }
        }
    }
}

// --- the driver -------------------------------------------------------------------------------

/// A running nudge. Cheap to clone; [`waiting`](Self::waiting) never blocks.
#[derive(Clone)]
pub struct Nudge {
    tx: mpsc::Sender<String>,
}

impl Nudge {
    /// Starts the driver (a tokio task) following `state` (the Secret Service's lock state). Either
    /// part may be off: `window` without a Wayland session, `notifications` without a session bus.
    pub fn start(
        state: watch::Receiver<StoreState>,
        window: Option<Arc<dyn Launcher>>,
        notifications: Option<Connection>,
    ) -> Self {
        let (tx, rx) = mpsc::channel(QUEUE);
        tokio::spawn(drive(state, window, notifications, rx));
        Self { tx }
    }

    /// An app (short name, see [`secret_service_app`] / [`ssh_app`]) started waiting for the
    /// unlock.
    pub fn waiting(&self, app: String) {
        let _ = self.tx.try_send(app);
    }
}

struct Notifier {
    conn: Connection,
    /// The notification shown now (0 = none).
    id: u32,
    /// The server's unique name (signals from anyone else are ignored).
    server: Option<String>,
    actions: Option<bool>,
    failed_once: bool,
}

impl Notifier {
    async fn supports_actions(&mut self) -> bool {
        if let Some(a) = self.actions {
            return a;
        }
        let caps = self
            .conn
            .call_method(
                Some(NOTIFICATIONS),
                NOTIFICATIONS_PATH,
                Some(NOTIFICATIONS),
                "GetCapabilities",
                &(),
            )
            .await
            .and_then(|m| m.body().deserialize::<Vec<String>>());
        match caps {
            Ok(c) => {
                let a = c.iter().any(|c| c == "actions");
                self.actions = Some(a);
                a
            }
            Err(_) => false,
        }
    }

    async fn show(&mut self, body: &str) {
        let actions: Vec<&str> = if self.supports_actions().await {
            vec![ACTION_UNLOCK, "Unlock"]
        } else {
            Vec::new()
        };
        let mut hints: HashMap<&str, Variant<'_>> = HashMap::new();
        hints.insert("urgency", Variant::U8(1));
        hints.insert(
            "desktop-entry",
            Variant::from(pvault_native::desktop::APP_ID),
        );
        let reply = self
            .conn
            .call_method(
                Some(NOTIFICATIONS),
                NOTIFICATIONS_PATH,
                Some(NOTIFICATIONS),
                "Notify",
                &(
                    "Password Vault",
                    self.id,
                    crate::tray::model::TrayIcon::Locked.icon_name(),
                    SUMMARY,
                    body,
                    actions,
                    hints,
                    // Never expires on its own: it is closed when the vault unlocks.
                    0i32,
                ),
            )
            .await;
        match reply.and_then(|m| {
            let server = m.header().sender().map(|s| s.to_string());
            m.body().deserialize::<u32>().map(|id| (id, server))
        }) {
            Ok((id, server)) => {
                self.id = id;
                self.server = server;
            }
            Err(e) => {
                if !std::mem::replace(&mut self.failed_once, true) {
                    tracing::info!(error = %e, "unlock nudge: no notification server; notifications off until one answers");
                }
            }
        }
    }

    async fn close(&mut self) {
        let id = std::mem::take(&mut self.id);
        if id == 0 {
            return;
        }
        let _ = self
            .conn
            .call_method(
                Some(NOTIFICATIONS),
                NOTIFICATIONS_PATH,
                Some(NOTIFICATIONS),
                "CloseNotification",
                &(id,),
            )
            .await;
    }
}

async fn signals(conn: &Connection) -> Option<MessageStream> {
    let rule = MatchRule::builder()
        .msg_type(MsgType::Signal)
        .interface(NOTIFICATIONS)
        .path(NOTIFICATIONS_PATH)
        .build()
        .ok()?;
    MessageStream::for_match_rule(rule, conn, None).await.ok()
}

async fn next_signal(s: &mut Option<MessageStream>) -> zbus::Message {
    loop {
        let Some(stream) = s.as_mut() else {
            return std::future::pending().await;
        };
        match std::future::poll_fn(|cx| Pin::new(&mut *stream).poll_next(cx)).await {
            Some(Ok(m)) => return m,
            Some(Err(e)) => tracing::debug!(error = %e, "unlock nudge: bad signal"),
            None => {
                tracing::debug!("unlock nudge: the notification signals ended");
                *s = None;
            }
        }
    }
}

fn open_window(window: Option<&Arc<dyn Launcher>>) {
    if let Some(l) = window {
        let l = l.clone();
        tokio::task::spawn_blocking(move || l.open_window());
    }
}

async fn drive(
    mut state: watch::Receiver<StoreState>,
    window: Option<Arc<dyn Launcher>>,
    notifications: Option<Connection>,
    mut rx: mpsc::Receiver<String>,
) {
    let mut limiter = Limiter::default();
    let mut sigs = match &notifications {
        Some(c) => signals(c).await,
        None => None,
    };
    let mut notifier = notifications.map(|conn| Notifier {
        conn,
        id: 0,
        server: None,
        actions: None,
        failed_once: false,
    });
    loop {
        tokio::select! {
            app = rx.recv() => {
                let Some(app) = app else { return };
                let s = *state.borrow_and_update();
                // D63: a Keyring kept open while the vault is locked still waits for the vault
                // (a new approval needs it), so that nudges too.
                if s.writable() {
                    continue;
                }
                if limiter.period().is_some_and(|p| p != s.epoch)
                    && let Some(n) = notifier.as_mut()
                {
                    n.close().await;
                }
                let plan = limiter.waiting(s.epoch, &app);
                if plan.open_window {
                    tracing::info!("unlock nudge: an app waits for the locked vault; opening the window");
                    open_window(window.as_ref());
                }
                if let (Some(body), Some(n)) = (plan.notify, notifier.as_mut()) {
                    n.show(&body).await;
                }
            }
            r = state.changed() => {
                if r.is_err() {
                    return;
                }
                let s = *state.borrow_and_update();
                if (s.writable() || limiter.period().is_some_and(|p| p != s.epoch))
                    && limiter.reset()
                    && let Some(n) = notifier.as_mut()
                {
                    n.close().await;
                }
            }
            msg = next_signal(&mut sigs) => {
                let Some(n) = notifier.as_mut() else { continue };
                let hdr = msg.header();
                let from = hdr.sender().map(|s| s.to_string());
                if n.id == 0 || from.is_none() || from != n.server {
                    continue;
                }
                match hdr.member().map(|m| m.as_str()) {
                    Some("ActionInvoked") => {
                        if let Ok((id, key)) = msg.body().deserialize::<(u32, String)>()
                            && id == n.id
                            && key == ACTION_UNLOCK
                        {
                            open_window(window.as_ref());
                        }
                    }
                    Some("NotificationClosed") => {
                        if let Ok((id, _)) = msg.body().deserialize::<(u32, u32)>()
                            && id == n.id
                        {
                            n.id = 0;
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_once_per_lock_period() {
        let mut l = Limiter::default();
        assert!(l.waiting(1, "edge").open_window);
        assert!(!l.waiting(1, "nemo").open_window);
        assert!(!l.waiting(1, "edge").open_window);
        // The vault unlocked and locked again.
        assert!(l.reset());
        assert!(l.waiting(3, "edge").open_window);
        // A new epoch without a seen reset is a new period too.
        assert!(l.waiting(5, "edge").open_window);
    }

    #[test]
    fn notification_once_per_app_then_updated() {
        let mut l = Limiter::default();
        assert_eq!(
            l.waiting(1, "msedge").notify.as_deref(),
            Some("msedge is waiting for the keyring. Unlock to continue.")
        );
        assert_eq!(l.waiting(1, "msedge").notify, None);
        assert_eq!(
            l.waiting(1, "gvfsd-smb").notify.as_deref(),
            Some("msedge and 1 more app are waiting for the keyring. Unlock to continue.")
        );
        assert_eq!(
            l.waiting(1, "ssh (git)").notify.as_deref(),
            Some("msedge and 2 more apps are waiting for the keyring. Unlock to continue.")
        );
        assert!(l.reset());
        assert!(!l.reset());
        assert_eq!(
            l.waiting(2, "").notify.as_deref(),
            Some("An app is waiting for the keyring. Unlock to continue.")
        );
    }

    #[test]
    fn app_names_are_capped() {
        let mut l = Limiter::default();
        for i in 0..MAX_APPS {
            assert!(l.waiting(1, &format!("a{i}")).notify.is_some());
        }
        assert_eq!(l.waiting(1, "one-too-many").notify, None);
    }

    #[test]
    fn names_are_cleaned() {
        let mut c = CallerInfo::unknown(":1.9", Some(1000), Some(7));
        assert_eq!(secret_service_app(&c), "");
        c.exe = Some("/usr/bin/python3".into());
        c.script = Some("/home/u/bin/to<b>ol\u{202e}.py".into());
        assert_eq!(secret_service_app(&c), "python3 tobol?.py");
        c.flatpak_app = Some("org.example.App".into());
        assert_eq!(secret_service_app(&c), "org.example.App");

        let mut s = ClientInfo::default();
        assert_eq!(ssh_app(&s), "");
        s.exe = Some("/usr/bin/ssh".into());
        assert_eq!(ssh_app(&s), "ssh");
        s.parent = Some((1, Some("/usr/lib/git-core/git".into())));
        assert_eq!(ssh_app(&s), "ssh (git)");
        let long = "x".repeat(200);
        s.exe = Some(long);
        assert!(ssh_app(&s).chars().count() <= APP_MAX + 1);
    }

    #[test]
    fn env_switch() {
        assert!(enabled(None));
        assert!(!enabled(Some("off")));
    }
}
