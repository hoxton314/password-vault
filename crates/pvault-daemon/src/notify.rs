//! Desktop notifications for things that failed where nobody would see it (D123): a [`Popup`] that
//! stays the same notification while it changes, and [`Notices`], one-off lines with a rate limit.
//!
//! Text from other programs goes through [`crate::nudge::plain`] first; never a secret.

use std::collections::{HashMap, VecDeque};
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::time::Instant;
use zbus::{Connection, Variant};

use crate::nudge::{NOTIFICATIONS, NOTIFICATIONS_PATH};

/// The same line isn't shown again this soon (a program that retries).
const QUIET: Duration = Duration::from_secs(120);
/// At most this many lines within [`QUIET`].
const MAX_LINES: usize = 4;
const QUEUE: usize = 16;

/// One notification on the session bus: shown, changed in place, closed.
pub struct Popup {
    conn: Connection,
    /// The notification shown now (0 = none).
    id: u32,
    failed_once: bool,
}

impl Popup {
    /// Nothing is shown yet.
    pub fn new(conn: Connection) -> Self {
        Self {
            conn,
            id: 0,
            failed_once: false,
        }
    }

    /// Shows it, or changes the one that is shown. `stays`: until it is closed, else as long as the
    /// desktop shows notifications.
    pub async fn show(&mut self, summary: &str, body: &str, stays: bool) {
        let hints: HashMap<&str, Variant<'_>> = HashMap::from([
            ("urgency", Variant::U8(1)),
            (
                "desktop-entry",
                Variant::from(pvault_native::desktop::APP_ID),
            ),
        ]);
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
                    pvault_native::desktop::APP_ID,
                    summary,
                    body,
                    Vec::<&str>::new(),
                    hints,
                    if stays { 0i32 } else { -1i32 },
                ),
            )
            .await;
        match reply.and_then(|m| m.body().deserialize::<u32>()) {
            Ok(id) => self.id = id,
            Err(e) => {
                if !std::mem::replace(&mut self.failed_once, true) {
                    tracing::info!(error = %e, "no notification server");
                }
            }
        }
    }

    /// Closes it, if it is shown.
    pub async fn close(&mut self) {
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

/// Which lines are shown ([`QUIET`], [`MAX_LINES`]).
#[derive(Debug, Default)]
struct Limiter(VecDeque<(Instant, String)>);

impl Limiter {
    fn allows(&mut self, line: &str) -> bool {
        while (self.0.front()).is_some_and(|(at, _)| at.elapsed() >= QUIET) {
            self.0.pop_front();
        }
        if self.0.len() >= MAX_LINES || self.0.iter().any(|(_, l)| l == line) {
            return false;
        }
        self.0.push_back((Instant::now(), line.to_owned()));
        true
    }
}

/// Shows one-off lines. Cheap to clone; [`say`](Self::say) never blocks.
#[derive(Clone)]
pub struct Notices(mpsc::Sender<(&'static str, String)>);

impl Notices {
    /// Starts the task that shows them on the session bus `conn`.
    pub fn start(conn: Connection) -> Self {
        let (tx, mut rx) = mpsc::channel::<(&'static str, String)>(QUEUE);
        tokio::spawn(async move {
            let mut limiter = Limiter::default();
            while let Some((summary, body)) = rx.recv().await {
                if limiter.allows(&body) {
                    Popup::new(conn.clone()).show(summary, &body, false).await;
                }
            }
        });
        Self(tx)
    }

    /// Shows `body` under `summary`, unless the rate limit says no (the log has it anyway).
    pub fn say(&self, summary: &'static str, body: String) {
        let _ = self.0.try_send((summary, body));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn the_same_line_and_floods_are_held_back() {
        let mut l = Limiter::default();
        assert!(l.allows("a"));
        assert!(!l.allows("a"));
        assert!(l.allows("b") && l.allows("c") && l.allows("d"));
        assert!(!l.allows("e"), "no more than {MAX_LINES}");
        tokio::time::advance(QUIET).await;
        assert!(l.allows("a") && l.allows("e"));
    }
}
