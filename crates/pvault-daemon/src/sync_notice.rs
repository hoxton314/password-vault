//! The notification that this computer's sync doesn't work (D123), one per outage: at once when the
//! owner has to do something (`urgent`), after [`PATIENCE_MS`] when the server is only away. It is
//! closed when syncs work again. A second one says that the server's nightly backups stopped.
//! The tray says the same all the time ([`crate::tray::model`]).

use std::sync::Arc;
use std::time::Duration;

use pvault_native::ipc::{Event, SyncProblem, SyncStatus};
use pvault_native::localtime::short_time;
use tokio::sync::broadcast::error::RecvError;

use crate::backend::wall_clock_ms;
use crate::notify::Popup;
use crate::tray::TraySource;

/// The notification's summary.
pub const SUMMARY: &str = "Passwords aren't syncing";
/// The summary of the one about the server's backups.
pub const BACKUP_SUMMARY: &str = "Password backups have stopped";
/// How long an outage may last before it is worth a notification.
pub const PATIENCE_MS: u64 = 15 * 60 * 1000;
/// How often the time is looked at (a status that doesn't change sends no event).
const LOOK: Duration = Duration::from_secs(60);

/// Whether only the owner can get the sync going again.
fn urgent(why: SyncProblem) -> bool {
    matches!(
        why,
        SyncProblem::Session | SyncProblem::Fork | SyncProblem::RestorePending
    )
}

fn body(why: SyncProblem, since_ms: u64, now_ms: u64) -> String {
    let ms = |v: u64| i64::try_from(v).unwrap_or(i64::MAX);
    let since = short_time(ms(since_ms), ms(now_ms));
    match why {
        SyncProblem::Unreachable => format!(
            "The server can't be reached since {since}. Your saved passwords still work; new ones \
             can't be saved until it is back."
        ),
        SyncProblem::Session => {
            "The server doesn't recognise this computer's sign-in any more. Lock and unlock to sign \
             in again."
                .into()
        }
        SyncProblem::Fork => {
            "The server's data doesn't match what this computer saw before, so nothing is taken \
             from it. Open Password Vault to see more."
                .into()
        }
        SyncProblem::RestorePending => {
            "The server was restored from a backup. Open Password Vault to confirm it.".into()
        }
        SyncProblem::Refused | SyncProblem::Unknown => {
            format!("The server answers with an error since {since}. Your saved passwords still work.")
        }
    }
}

/// What to do with the notification.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Step {
    Nothing,
    Show { body: String, stays: bool },
    Close,
}

/// The outage so far: the reason the notification names, if one was shown.
#[derive(Debug, Default)]
struct Outage(Option<SyncProblem>);

impl Outage {
    /// `sync`: the status now (`None` while the vault is locked, which changes nothing).
    fn step(&mut self, sync: Option<SyncStatus>, now_ms: u64) -> Step {
        let Some(sync) = sync else {
            return Step::Nothing;
        };
        let Some(why) = sync.reason else {
            return match self.0.take() {
                Some(_) => Step::Close,
                None => Step::Nothing,
            };
        };
        let since = sync.failing_since_ms.unwrap_or(now_ms);
        let due = match self.0 {
            Some(said) => urgent(why) && said != why,
            None => urgent(why) || now_ms.saturating_sub(since) >= PATIENCE_MS,
        };
        if !due {
            return Step::Nothing;
        }
        self.0 = Some(why);
        Step::Show {
            body: body(why, since, now_ms),
            stays: urgent(why),
        }
    }
}

/// The notification that the server's backups stopped: once, until a backup works again. The server
/// alerts by itself too, but only where Pushover is set up.
#[derive(Debug, Default)]
struct Backups(bool);

impl Backups {
    fn step(&mut self, sync: Option<SyncStatus>, now_ms: u64) -> Step {
        // Only a finished sync says something about the backups.
        let Some(sync) = sync.filter(|s| s.last_ok_ms.is_some()) else {
            return Step::Nothing;
        };
        match (sync.backup_line(now_ms), self.0) {
            (Some(body), false) => {
                self.0 = true;
                Step::Show { body, stays: true }
            }
            (None, true) => {
                self.0 = false;
                Step::Close
            }
            _ => Step::Nothing,
        }
    }
}

async fn apply(popup: &mut Popup, summary: &str, step: Step) {
    match step {
        Step::Nothing => {}
        Step::Show { body, stays } => popup.show(summary, &body, stays).await,
        Step::Close => popup.close().await,
    }
}

/// Follows `source` until the daemon ends, on the session bus `conn`.
pub fn start<S: TraySource>(source: Arc<S>, conn: zbus::Connection) {
    let mut events = source.subscribe();
    tokio::spawn(async move {
        let mut popup = Popup::new(conn.clone());
        let mut outage = Outage::default();
        let mut backup_popup = Popup::new(conn);
        let mut backups = Backups::default();
        let mut look = tokio::time::interval(LOOK);
        look.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = look.tick() => {}
                e = events.recv() => match e {
                    Ok(Event::StateChanged(_) | Event::Unlocked) | Err(RecvError::Lagged(_)) => {}
                    Ok(_) => continue,
                    Err(RecvError::Closed) => return,
                },
            }
            let (sync, now) = (source.status().sync, wall_clock_ms());
            apply(&mut popup, SUMMARY, outage.step(sync, now)).await;
            apply(&mut backup_popup, BACKUP_SUMMARY, backups.step(sync, now)).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 1_763_200_800_000;

    fn failing(why: SyncProblem) -> Option<SyncStatus> {
        Some(SyncStatus {
            last_ok_ms: Some(T0 - 1),
            failing_since_ms: Some(T0),
            reason: Some(why),
            ..Default::default()
        })
    }

    fn ok() -> Option<SyncStatus> {
        Some(SyncStatus {
            last_ok_ms: Some(T0),
            ..Default::default()
        })
    }

    fn shown(s: Step) -> (String, bool) {
        match s {
            Step::Show { body, stays } => (body, stays),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_server_that_is_away_is_said_once_after_a_while() {
        let mut o = Outage::default();
        let away = failing(SyncProblem::Unreachable);
        assert_eq!(o.step(away, T0), Step::Nothing);
        assert_eq!(o.step(away, T0 + PATIENCE_MS - 1), Step::Nothing);
        let (body, stays) = shown(o.step(away, T0 + PATIENCE_MS));
        assert!(
            body.starts_with("The server can't be reached since "),
            "{body}"
        );
        assert!(!stays);
        assert_eq!(o.step(away, T0 + 2 * PATIENCE_MS), Step::Nothing);
        // A lock says nothing about the server; another reason of the same kind isn't news.
        assert_eq!(o.step(None, T0 + 2 * PATIENCE_MS), Step::Nothing);
        let refused = failing(SyncProblem::Refused);
        assert_eq!(o.step(refused, T0 + 2 * PATIENCE_MS), Step::Nothing);
        assert_eq!(o.step(ok(), T0 + 2 * PATIENCE_MS), Step::Close);
        assert_eq!(o.step(ok(), T0 + 2 * PATIENCE_MS), Step::Nothing);
        // The next outage counts anew.
        assert_eq!(o.step(away, T0 + 1), Step::Nothing);
    }

    #[test]
    fn stopped_backups_are_said_once_until_one_works() {
        let mut b = Backups::default();
        let late = Some(SyncStatus {
            last_ok_ms: Some(T0),
            backup_overdue_since_ms: Some(T0 - 40 * 3_600_000),
            ..Default::default()
        });
        assert_eq!(b.step(None, T0), Step::Nothing);
        assert_eq!(b.step(ok(), T0), Step::Nothing);
        let (body, stays) = shown(b.step(late, T0));
        assert!(body.contains("last good backup"), "{body}");
        assert!(stays);
        assert_eq!(b.step(late, T0), Step::Nothing);
        // A lock, or an unlock that hasn't synced yet, is no backup.
        assert_eq!(b.step(None, T0), Step::Nothing);
        assert_eq!(b.step(Some(SyncStatus::default()), T0), Step::Nothing);
        assert_eq!(b.step(ok(), T0), Step::Close);
    }

    #[test]
    fn what_needs_the_owner_is_said_at_once() {
        for why in [
            SyncProblem::Session,
            SyncProblem::Fork,
            SyncProblem::RestorePending,
        ] {
            let mut o = Outage::default();
            let (_, stays) = shown(o.step(failing(why), T0));
            assert!(stays, "{why:?}");
            assert_eq!(o.step(failing(why), T0 + 1), Step::Nothing);
        }
        // Also in an outage that was announced for another reason.
        let mut o = Outage::default();
        shown(o.step(failing(SyncProblem::Unreachable), T0 + PATIENCE_MS));
        let (body, _) = shown(o.step(failing(SyncProblem::Session), T0 + PATIENCE_MS));
        assert!(body.contains("Lock and unlock"), "{body}");
    }
}
