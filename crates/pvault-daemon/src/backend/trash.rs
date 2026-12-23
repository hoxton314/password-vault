//! The trash empties itself (data-model §3.1): items whose time in it is over are deleted for good.
//!
//! The server can't do it (it can't read when an item was trashed), so this runs after a background
//! sync, at most once an hour ([`EVERY`]), with at most [`MAX_PER_VAULT`] items per vault in one
//! commit. The core says what is due ([`Client::trash_due`]) and looks again if the vault moved
//! meanwhile, so an item taken out of the trash on another device stays. It is a deletion, so a doubt
//! means no: nothing while a restore from a backup waits for the owner, nor when this computer's
//! clock and the server's don't agree ([`clock_agrees`]).
//!
//! [`Client::trash_due`]: pvault_core::client::Client::trash_due

use std::sync::Mutex;
use std::time::Duration;

use pvault_core::encoding::ItemId;
use tokio::time::{Instant, timeout};

use super::vault::{DaemonClient, Vault};
use super::{DaemonTransport, lock, quick_anchor};

const EVERY: Duration = Duration::from_secs(3600);
const MAX_PER_VAULT: usize = 100;
/// How far this computer's clock may be from the server's.
const MAX_CLOCK_DIFFERENCE_MS: u64 = 3600 * 1000;
/// How long one vault's commit may hold the client. One that is cut short is as if its answer had
/// been lost: the next sync shows whether it landed.
const COMMIT_LIMIT: Duration = Duration::from_secs(15);

/// When the trash was looked at last in this unlock.
#[derive(Default)]
pub(crate) struct TrashRam(Mutex<Option<Instant>>);

impl TrashRam {
    /// Whether it is time again; the caller looks now.
    fn turn(&self) -> bool {
        let mut last = lock(&self.0);
        let due = last.is_none_or(|t| t.elapsed() >= EVERY);
        if due {
            *last = Some(Instant::now());
        }
        due
    }
}

fn clock_agrees(local_ms: u64, server_ms: Option<i64>) -> bool {
    server_ms
        .and_then(|s| u64::try_from(s).ok())
        .is_some_and(|s| s.abs_diff(local_ms) <= MAX_CLOCK_DIFFERENCE_MS)
}

/// Deletes what is due in every vault this device may write. `now_ms`: this computer's clock (the core
/// client's); `server_time_ms`: the server's as it answered just now.
pub(crate) async fn empty_due<T: DaemonTransport>(
    vault: &Vault<T>,
    now_ms: u64,
    server_time_ms: Option<i64>,
) {
    if vault.restore_pending() || !vault.trash_ram.turn() {
        return;
    }
    if !clock_agrees(now_ms, server_time_ms) {
        tracing::warn!("the trash isn't emptied: this computer's clock differs from the server's");
        return;
    }
    let mut c = vault.client().await;
    for v in c.vault_ids() {
        let mut due = c.trash_due(&v).unwrap_or_else(|e| {
            tracing::warn!(code = e.code(), "the trash of a vault can't be read");
            Vec::new()
        });
        if !due.is_empty() {
            let records = records(&c, &v);
            due.retain(|id| !records.contains(id));
        }
        due.truncate(MAX_PER_VAULT);
        if due.is_empty() {
            continue;
        }
        match timeout(COMMIT_LIMIT, c.purge_due(v, &due)).await {
            Ok(Ok(gone)) => {
                tracing::info!(
                    items = gone.len(),
                    "deleted from the trash: their time was over"
                );
                if let Err(e) = vault.save(&c) {
                    tracing::warn!(code = ?e.code, "saving after emptying the trash failed");
                }
            }
            Ok(Err(e)) => {
                let e = vault.note_error(&c, &e).await;
                tracing::info!(code = ?e.code, "emptying the trash failed");
                break;
            }
            Err(_) => {
                tracing::info!("emptying the trash took too long");
                break;
            }
        }
    }
    vault.changed(&c);
    vault.prune_renames(&c);
}

/// The daemon's own records in `v` ([`quick_anchor::is_daemon_record`]): never deleted here.
fn records<T: DaemonTransport>(
    c: &DaemonClient<T>,
    v: &pvault_core::encoding::VaultId,
) -> Vec<ItemId> {
    c.overviews(v)
        .unwrap_or_default()
        .iter()
        .filter(|(_, ov)| quick_anchor::is_daemon_record(c, v, ov))
        .map(|(id, _)| *id)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_clock_that_is_clearly_wrong_stops_it() {
        let now = 1_763_200_800_000;
        let server = |diff: i64| Some(1_763_200_800_000 + diff);
        assert!(clock_agrees(now, server(0)));
        assert!(clock_agrees(now, server(-3_600_000)));
        assert!(clock_agrees(now, server(3_600_000)));
        assert!(!clock_agrees(now, server(-3_600_001)));
        assert!(!clock_agrees(now, server(31 * 86_400_000)));
        assert!(!clock_agrees(now, None), "nobody to compare with");
        assert!(!clock_agrees(now, Some(-1)));
    }

    #[tokio::test(start_paused = true)]
    async fn once_an_hour() {
        let r = TrashRam::default();
        assert!(r.turn());
        assert!(!r.turn());
        tokio::time::advance(EVERY - Duration::from_secs(1)).await;
        assert!(!r.turn());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(r.turn());
        assert!(!r.turn());
    }
}
