//! Paste notifications (paste.md §5.2, D72 P4): freedesktop notifications from the daemon, opt-in,
//! **never content** (no text, file name, title, URL or preview): "Paste from &lt;device&gt; · text,
//! 1.2 KB", "Secret paste from &lt;device&gt;", "One-time paste from &lt;device&gt;". Actions: **Copy** (text
//! and images; a one-time paste is taken by it) and **Open** (the vault window's Paste view). Also
//! the hotkey's confirmation toast ("Sent to all devices") and "Pastes need a reset".
//!
//! Behind [`PasteNotifier`] (a double in tests); the real one is [`FdoNotifier`].

use std::collections::HashMap;
use std::pin::Pin;

use futures_core::Stream;
use pvault_core::paste::PasteId;
use tokio::sync::mpsc;
use zbus::match_rule::MatchRule;
use zbus::message::Type as MsgType;
use zbus::{Connection, MessageStream, Variant};

use crate::nudge::{NOTIFICATIONS, NOTIFICATIONS_PATH};

/// The Copy action's key.
pub const ACTION_COPY: &str = "copy";
/// The Open action's key ("default" = also a click on the notification).
pub const ACTION_OPEN: &str = "default";
/// How long a toast stays (ms).
const TOAST_MS: i32 = 3000;

/// One notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    /// The summary line (already cleaned of markup and control characters).
    pub summary: String,
    /// The body (may be empty).
    pub body: String,
    /// Offer Copy for this paste.
    pub copy: Option<PasteId>,
    /// Offer Open.
    pub open: bool,
    /// A short-lived toast (no actions, closes by itself).
    pub toast: bool,
}

/// What the user clicked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoticeAction {
    /// Copy this paste.
    Copy(PasteId),
    /// Open the Paste view.
    Open,
}

/// Where notifications go.
pub trait PasteNotifier: Send + Sync + 'static {
    /// Shows `n` (never blocks).
    fn show(&self, n: Notice);
    /// Closes every notification this daemon showed for pastes (the vault locked).
    fn close_all(&self);
}

/// No notification server: nothing is shown.
#[derive(Debug, Default)]
pub struct NoNotifier;

impl PasteNotifier for NoNotifier {
    fn show(&self, _n: Notice) {}
    fn close_all(&self) {}
}

/// `s` for a notification line: markup characters dropped (servers may parse markup), control,
/// bidi and format characters replaced, shortened.
pub fn plain(s: &str, max: usize) -> String {
    let s: String = s
        .chars()
        .filter(|c| !matches!(c, '<' | '>' | '&'))
        .collect();
    crate::ssh_agent::text::clean(s.trim(), max)
}

enum Cmd {
    Show(Notice),
    CloseAll,
}

/// freedesktop notifications on the session bus.
pub struct FdoNotifier {
    tx: mpsc::UnboundedSender<Cmd>,
}

impl FdoNotifier {
    /// Starts the driver on `conn`; clicked actions go to `actions`.
    pub fn start(conn: Connection, actions: mpsc::UnboundedSender<NoticeAction>) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(drive(conn, rx, actions));
        Self { tx }
    }
}

impl PasteNotifier for FdoNotifier {
    fn show(&self, n: Notice) {
        let _ = self.tx.send(Cmd::Show(n));
    }
    fn close_all(&self) {
        let _ = self.tx.send(Cmd::CloseAll);
    }
}

struct Driver {
    conn: Connection,
    /// Shown notifications (server id → the paste its Copy is for).
    shown: HashMap<u32, Option<PasteId>>,
    server: Option<String>,
    actions: Option<bool>,
    failed_once: bool,
}

impl Driver {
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
        let a = caps.is_ok_and(|c| c.iter().any(|c| c == "actions"));
        self.actions = Some(a);
        a
    }

    async fn show(&mut self, n: Notice) {
        let mut actions: Vec<&str> = Vec::new();
        if !n.toast && self.supports_actions().await {
            if n.copy.is_some() {
                actions.extend([ACTION_COPY, "Copy"]);
            }
            if n.open {
                actions.extend([ACTION_OPEN, "Open"]);
            }
        }
        let mut hints: HashMap<&str, Variant<'_>> = HashMap::new();
        hints.insert("urgency", Variant::U8(if n.toast { 0 } else { 1 }));
        hints.insert(
            "desktop-entry",
            Variant::from(pvault_native::desktop::APP_ID),
        );
        if n.toast {
            hints.insert("transient", Variant::Bool(true));
        }
        let reply = self
            .conn
            .call_method(
                Some(NOTIFICATIONS),
                NOTIFICATIONS_PATH,
                Some(NOTIFICATIONS),
                "Notify",
                &(
                    "Password Vault",
                    0u32,
                    concat!(pvault_core::app_id!(), "-paste"),
                    n.summary.as_str(),
                    n.body.as_str(),
                    actions,
                    hints,
                    if n.toast { TOAST_MS } else { -1i32 },
                ),
            )
            .await;
        match reply.and_then(|m| {
            let server = m.header().sender().map(|s| s.to_string());
            m.body().deserialize::<u32>().map(|id| (id, server))
        }) {
            Ok((id, server)) => {
                if !n.toast {
                    self.shown.insert(id, n.copy);
                }
                self.server = server;
            }
            Err(e) => {
                if !std::mem::replace(&mut self.failed_once, true) {
                    tracing::info!(error = %e, "paste notifications: no notification server");
                }
            }
        }
    }

    async fn close_all(&mut self) {
        for (id, _) in std::mem::take(&mut self.shown) {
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
            Some(Err(_)) => {}
            None => *s = None,
        }
    }
}

async fn drive(
    conn: Connection,
    mut rx: mpsc::UnboundedReceiver<Cmd>,
    actions: mpsc::UnboundedSender<NoticeAction>,
) {
    let mut sigs = signals(&conn).await;
    let mut d = Driver {
        conn,
        shown: HashMap::new(),
        server: None,
        actions: None,
        failed_once: false,
    };
    loop {
        tokio::select! {
            cmd = rx.recv() => match cmd {
                None => return,
                Some(Cmd::Show(n)) => d.show(n).await,
                Some(Cmd::CloseAll) => d.close_all().await,
            },
            msg = next_signal(&mut sigs) => {
                let hdr = msg.header();
                let from = hdr.sender().map(|s| s.to_string());
                if from.is_none() || from != d.server {
                    continue;
                }
                match hdr.member().map(|m| m.as_str()) {
                    Some("ActionInvoked") => {
                        if let Ok((id, key)) = msg.body().deserialize::<(u32, String)>()
                            && let Some(paste) = d.shown.get(&id).copied()
                        {
                            let a = match (key.as_str(), paste) {
                                (ACTION_COPY, Some(p)) => Some(NoticeAction::Copy(p)),
                                (ACTION_OPEN, _) => Some(NoticeAction::Open),
                                _ => None,
                            };
                            if let Some(a) = a {
                                let _ = actions.send(a);
                            }
                        }
                    }
                    Some("NotificationClosed") => {
                        if let Ok((id, _)) = msg.body().deserialize::<(u32, u32)>() {
                            d.shown.remove(&id);
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

/// Records what would be shown (tests, and a daemon without a notification server in tools).
#[derive(Default)]
pub struct RecordingNotifier {
    /// Every notification shown.
    pub shown: std::sync::Mutex<Vec<Notice>>,
    /// How many times everything was closed.
    pub closed: std::sync::Mutex<u32>,
}

impl PasteNotifier for RecordingNotifier {
    fn show(&self, n: Notice) {
        self.shown.lock().unwrap_or_else(|e| e.into_inner()).push(n);
    }
    fn close_all(&self) {
        *self.closed.lock().unwrap_or_else(|e| e.into_inner()) += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_names_are_cleaned() {
        assert_eq!(plain("desk<b>PC</b>", 48), "deskbPC/b");
        assert_eq!(plain("  phone  ", 48), "phone");
        assert!(plain("a\u{202e}b", 48).chars().all(|c| c != '\u{202e}'));
    }
}
