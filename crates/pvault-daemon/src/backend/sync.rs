//! The state of the vault's sync and the background sync (D123, api.md §5.2, §4.8).
//!
//! Every request on the vault waits for the one core client, so a background sync must never keep it
//! while a server that is away lets it wait:
//!
//! - **First a question without the client:** `GET /v1/meta` over the transport itself, a few seconds
//!   at most ([`PROBE_LIMIT`]). No answer: nothing else is tried.
//! - **A limit on the rest** ([`HOLD_LIMIT`]): reading is dropped when it takes longer. Reading changes
//!   nothing ([`sync_read`](pvault_core::client::Client::sync_read)); verifying and taking what was
//!   read has no network in it and is never cut short, so a half-read state is never applied.
//! - **Longer pauses while it keeps failing** ([`pause_ms`]), back to normal with the first success, an
//!   unlock (a new vault), or a sync or save the owner starts.
//!
//! What came of it is kept in [`SyncRam`] and shown as [`SyncStatus`]: a sync that quietly stopped is
//! how changes get lost.

use std::sync::Mutex;
use std::time::Duration;

use pvault_core::client::{
    ClientConfig, Error as ClientError, RemovalProofs, Transport, TransportError, server_meta,
};
use pvault_native::ipc::{IpcError, SyncProblem, SyncStatus, backup_overdue};
use tokio::time::{Instant, timeout, timeout_at};

use super::DaemonTransport;
use super::errors::{SESSION_GONE, is_chain_error};
use super::lock;
use super::vault::{DaemonClient, Vault, now_ms};

/// How long the question before a background sync may take.
const PROBE_LIMIT: Duration = Duration::from_secs(4);
/// How long a background sync may hold the client for its network calls. Doubled after each one that
/// ran into it, up to [`HOLD_DOUBLINGS`] times: a slow line must not keep a big sync out for ever.
const HOLD_LIMIT: Duration = Duration::from_secs(8);
const HOLD_DOUBLINGS: u32 = 2;
/// How long the lookups that prove an account policy change may take in a background sync. One that
/// is cut short proves nothing, as a failed one does; the next sync looks again.
const EVIDENCE_LIMIT: Duration = Duration::from_secs(8);

/// The regular time between two background syncs, and the longest pause after failures.
const REGULAR_MS: u64 = super::BACKGROUND_SYNC.as_secs() * 1000;
const LONGEST_PAUSE_MS: u64 = 15 * 60 * 1000;
/// The timer ticks every [`REGULAR_MS`] and an attempt ends a moment after its tick: a pause is this
/// much shorter, or it would always miss the tick it is meant for.
const TICK_SLACK_MS: u64 = 30 * 1000;

/// The pause after the `failures`-th failure in a row: 2, 4, 8, then 15 minutes.
fn pause_ms(failures: u32) -> u64 {
    let doubled = REGULAR_MS.saturating_mul(1 << failures.saturating_sub(1).min(8));
    doubled.min(LONGEST_PAUSE_MS) - TICK_SLACK_MS
}

/// The sync state of one unlock (RAM only).
#[derive(Default)]
pub(crate) struct SyncRam(Mutex<State>);

#[derive(Debug, Default)]
struct State {
    shown: SyncStatus,
    /// Failures in a row since the last success or reset, for the pause.
    failures: u32,
    /// No background sync before this (wall clock, so time asleep counts).
    not_before_ms: Option<u64>,
    /// Background syncs in a row that ran into [`HOLD_LIMIT`].
    slow: u32,
    /// The boot marker of the server's last `MP` login, with which this device may sign in again
    /// without its owner; `None` where quick unlock isn't possible.
    marker: Option<[u8; 16]>,
    /// The server refused that: only the owner can sign in, so it isn't asked again in this unlock.
    sign_in_refused: bool,
}

impl SyncRam {
    pub(crate) fn status(&self) -> SyncStatus {
        lock(&self.0).shown
    }

    /// Sets the marker for [`Vault::sign_in_again`] (an unlock or an `MP` login just used it).
    pub(crate) fn set_marker(&self, marker: Option<[u8; 16]>) {
        let mut s = lock(&self.0);
        s.marker = marker;
        s.sign_in_refused = false;
    }

    fn marker(&self) -> Option<[u8; 16]> {
        let s = lock(&self.0);
        s.marker.filter(|_| !s.sign_in_refused)
    }

    /// The owner started something that talks to the server: the next background sync is on time.
    pub(crate) fn reset_pause(&self) {
        let mut s = lock(&self.0);
        s.failures = 0;
        s.not_before_ms = None;
    }

    /// A sync finished; `last_backup_ms`: when the server's last good backup was, if it said so.
    pub(crate) fn ok(&self, now: u64, last_backup_ms: Option<i64>) {
        let mut s = lock(&self.0);
        s.shown = SyncStatus {
            last_ok_ms: Some(now),
            failing_since_ms: None,
            reason: None,
            backup_overdue_since_ms: backup_overdue(last_backup_ms, now),
        };
        s.failures = 0;
        s.not_before_ms = None;
        s.slow = 0;
    }

    pub(crate) fn failed(&self, why: SyncProblem, now: u64) {
        let mut s = lock(&self.0);
        s.shown.failing_since_ms.get_or_insert(now);
        s.shown.reason = Some(why);
        s.failures = s.failures.saturating_add(1);
        s.not_before_ms = Some(now.saturating_add(pause_ms(s.failures)));
    }

    /// A save by the owner reached the server, with this device's session: what stood in the way is
    /// over. Other problems (a server that refuses to be read) end only with a sync.
    pub(crate) fn wrote(&self) {
        let mut s = lock(&self.0);
        if matches!(
            s.shown.reason,
            Some(SyncProblem::Unreachable | SyncProblem::Session)
        ) {
            s.shown.failing_since_ms = None;
            s.shown.reason = None;
        }
        s.failures = 0;
        s.not_before_ms = None;
    }

    /// Whether a background sync is due at `now`.
    fn due(&self, now: u64) -> bool {
        lock(&self.0).not_before_ms.is_none_or(|t| {
            // A clock that was set back must not stop the syncs.
            now >= t || t - now > LONGEST_PAUSE_MS
        })
    }

    fn hold_limit(&self) -> Duration {
        HOLD_LIMIT * (1 << lock(&self.0).slow.min(HOLD_DOUBLINGS))
    }
}

/// What `e` says about the sync; `None` when it says nothing (the vault locked, or the session is gone
/// for good, which locks it). `restored`: the server says it was restored from a backup.
pub(crate) fn problem(e: &ClientError, restored: bool) -> Option<SyncProblem> {
    if matches!(e, ClientError::Locked) || SESSION_GONE.iter().any(|c| e.is_api(c)) {
        return None;
    }
    Some(match e {
        _ if is_chain_error(e) && restored => SyncProblem::RestorePending,
        _ if is_chain_error(e) => SyncProblem::Fork,
        ClientError::Transport(TransportError::TooLarge) => SyncProblem::Refused,
        ClientError::Transport(_) => SyncProblem::Unreachable,
        ClientError::NotSignedIn | ClientError::MasterPasswordRequired => SyncProblem::Session,
        _ if ["unauthenticated", "session_expired", "mp_required"]
            .iter()
            .any(|c| e.is_api(c)) =>
        {
            SyncProblem::Session
        }
        _ => SyncProblem::Refused,
    })
}

/// Whether the server's answer to a sign-in is a no. A `429` or an answer of a server in trouble isn't:
/// the next sync tries again.
fn refused_for_good(e: &ClientError) -> bool {
    e.api()
        .is_some_and(|e| (400..500).contains(&e.status) && ![408, 429].contains(&e.status))
}

impl<T: Transport> Vault<T> {
    /// Signs this device in again when `e` is the server not knowing its session any more
    /// (`401 unauthenticated`; api.md §4.8): with the device signature of a quick unlock and nothing
    /// from the owner. `false` when `e` is something else, or when the server wants the master
    /// password; that isn't asked for again before the next unlock.
    pub(crate) async fn sign_in_again(&self, c: &mut DaemonClient<T>, e: &ClientError) -> bool {
        if !e.is_api("unauthenticated") {
            return false;
        }
        let Some(marker) = self.sync_ram.marker() else {
            return false;
        };
        match c.sign_in_again(marker).await {
            Ok(()) => {
                tracing::info!("the server had lost this device's session: signed in again");
                true
            }
            Err(e) => {
                tracing::info!(code = e.code(), "signing this device in again failed");
                if SESSION_GONE.iter().any(|gone| e.is_api(gone)) {
                    self.mark_ended();
                }
                if refused_for_good(&e) {
                    lock(&self.sync_ram.0).sign_in_refused = true;
                }
                false
            }
        }
    }

    /// A session the server accepts, before something is read or written: a token refresh when one is
    /// due, and [`sign_in_again`](Self::sign_in_again) when the server has lost the session.
    pub(crate) async fn fresh(&self, c: &mut DaemonClient<T>) -> Result<(), ClientError> {
        match c.ensure_fresh().await {
            Err(e) if self.sign_in_again(c, &e).await => Ok(()),
            r => r,
        }
    }

    /// The client for a write the owner started, with a session the server accepts
    /// ([`fresh`](Self::fresh)). Hand the write's result to [`wrote`](Self::wrote).
    pub(crate) async fn writer(
        &self,
    ) -> Result<tokio::sync::MutexGuard<'_, DaemonClient<T>>, IpcError> {
        let mut c = self.client().await;
        match self.fresh(&mut c).await {
            Ok(()) => Ok(c),
            Err(e) => Err(self.write_failed(&c, &e).await),
        }
    }

    /// Records a write that failed: a server that is away or a lost session concerns the sync too.
    pub(crate) async fn write_failed(&self, c: &DaemonClient<T>, e: &ClientError) -> IpcError {
        if let Some(why @ (SyncProblem::Unreachable | SyncProblem::Session)) = problem(e, false) {
            self.sync_ram.reset_pause();
            self.sync_ram.failed(why, now_ms());
        }
        self.note_error(c, e).await
    }

    /// Records a sync that failed, whoever started it.
    pub(crate) async fn sync_failed(&self, c: &DaemonClient<T>, e: &ClientError) -> IpcError {
        let r = self.note_error(c, e).await;
        if let Some(why) = problem(e, self.restore_pending()) {
            self.sync_ram.failed(why, now_ms());
        }
        r
    }

    /// What a finished sync leads to: the account policy vetted, the device state saved, changes
    /// announced. `limit`: how long the lookups for the policy may take.
    pub(crate) async fn synced(
        &self,
        c: &mut DaemonClient<T>,
        limit: Option<Duration>,
    ) -> Result<(), IpcError> {
        self.sync_ram
            .ok(now_ms(), c.backup_times().and_then(|b| b.last_ok_ms));
        // The signed account policy (install-policy §5): accepted tightenings become the
        // remembered record; an unproven loosening or a broken chain keeps the remembered
        // values. Evidence: the `policy` action the record names (keyless, IP-4 Q3) or its
        // evidence event, checked against the signed key list (D88).
        let proofs = async {
            let evidence = Box::pin(c.policy_evidence(self.store())).await;
            // IP-9 weakness 3 (D97): key removals are proven per key.
            let removals = Box::pin(c.key_removal_proofs(self.store())).await;
            (evidence, removals)
        };
        let (evidence, removals) = match limit {
            None => proofs.await,
            Some(limit) => timeout(limit, proofs)
                .await
                .unwrap_or_else(|_| (None, RemovalProofs::default())),
        };
        match c.vet_account_policy_proofs(evidence.as_ref(), &removals) {
            Ok(Some(u)) if u.alert => tracing::warn!(
                fields = ?u.rejected,
                chain = ?u.chain_error.as_ref().map(|e| e.code()),
                "account policy: a change was not applied (unproven loosening or chain error)"
            ),
            Ok(_) => {}
            Err(e) => tracing::info!(code = e.code(), "account policy not vetted"),
        }
        self.save(c)?;
        self.changed(c);
        self.prune_renames(c);
        Ok(())
    }
}

/// How one background sync went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Background {
    /// Nothing was tried: a pause after failures.
    Paused,
    /// It failed ([`Vault::sync_status`] says why).
    Failed,
    /// Done; the server's clock as it answered, if it did (ms).
    Done {
        /// See above.
        server_time_ms: Option<i64>,
    },
}

/// One background sync, as the module docs say. `transport` is the client's own (a clone).
pub(crate) async fn background<T: DaemonTransport>(
    vault: &Vault<T>,
    transport: &T,
    config: &ClientConfig,
) -> Background {
    if !vault.sync_ram.due(now_ms()) {
        return Background::Paused;
    }
    let away = |why: &str| {
        tracing::info!(why, "background sync: the server can't be reached");
        vault.sync_ram.failed(SyncProblem::Unreachable, now_ms());
        Background::Failed
    };
    let server_time_ms = match timeout(PROBE_LIMIT, server_meta(transport, config)).await {
        Ok(Ok(meta)) => Some(meta.server_time),
        Ok(Err(ClientError::Transport(_))) => return away("no connection"),
        // It answers something: the sync itself finds out what is wrong.
        Ok(Err(_)) => None,
        Err(_) => return away("no answer"),
    };
    let mut c = vault.client().await;
    let deadline = Instant::now() + vault.sync_ram.hold_limit();
    let read = async {
        // A refresh changes the session on the server. One whose answer is lost is repaired by
        // signing in again, so it may be cut short only where that is possible.
        if vault.sync_ram.marker().is_some() {
            timeout_at(deadline, vault.fresh(&mut c)).await??;
        } else {
            vault.fresh(&mut c).await?;
        }
        match timeout_at(deadline, c.sync_read()).await? {
            Err(e) if e.is_api("unauthenticated") => {
                if !timeout_at(deadline, vault.sign_in_again(&mut c, &e)).await? {
                    return Err(Cut::Client(e));
                }
                Ok(timeout_at(deadline, c.sync_read()).await??)
            }
            r => Ok(r?),
        }
    }
    .await;
    let report = match read {
        Ok(read) => c.sync_apply(read),
        Err(Cut::Client(e)) => Err(e),
        Err(Cut::Time) => {
            drop(c);
            lock(&vault.sync_ram.0).slow += 1;
            return away("too slow");
        }
    };
    let done = match report {
        Ok(r) => {
            if r.torn_retries > 0 {
                torn(r.torn_retries);
            }
            vault.synced(&mut c, Some(EVIDENCE_LIMIT)).await
        }
        Err(e) => Err(vault.sync_failed(&c, &e).await),
    };
    match done {
        Ok(()) => Background::Done { server_time_ms },
        Err(e) => {
            tracing::info!(code = ?e.code, server = ?e.server_code, "background sync failed");
            Background::Failed
        }
    }
}

/// A vault key rotation landed between the reads (crypto §9); counts only.
pub(crate) fn torn(retries: u32) {
    tracing::info!(retries, "sync read again after a key rotation");
}

/// Why reading ended early.
enum Cut {
    Time,
    Client(ClientError),
}

impl From<tokio::time::error::Elapsed> for Cut {
    fn from(_: tokio::time::error::Elapsed) -> Self {
        Self::Time
    }
}

impl From<ClientError> for Cut {
    fn from(e: ClientError) -> Self {
        Self::Client(e)
    }
}
