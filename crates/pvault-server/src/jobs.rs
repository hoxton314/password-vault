//! Background jobs. The server runs every job's `run` every `every` until shutdown. Shared housekeeping
//! is [`shared_jobs`]; each feature module adds its own through its `jobs()` function
//! (`routes::<feature>::jobs`), e.g. attachment GC, recovery expiry, manifest pruning, the Pushover
//! sender, without touching shared files.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use crate::gate::BoxFuture;
use crate::state::AppState;

/// A job body.
pub type JobFn = Arc<dyn Fn(AppState) -> BoxFuture<'static, ()> + Send + Sync>;

/// A periodic job.
#[derive(Clone)]
pub struct Job {
    /// Name (logs).
    pub name: &'static str,
    /// Interval.
    pub every: Duration,
    /// Body.
    pub run: JobFn,
}

impl std::fmt::Debug for Job {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Job")
            .field("name", &self.name)
            .field("every", &self.every)
            .finish()
    }
}

impl Job {
    /// A job from an async closure.
    pub fn new<F, Fut>(name: &'static str, every: Duration, f: F) -> Self
    where
        F: Fn(AppState) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        Self {
            name,
            every,
            run: Arc::new(move |s| Box::pin(f(s))),
        }
    }
}

/// Housekeeping of the shared tables: expired challenges (1 h after expiry), ceremonies (24 h after
/// expiry), idempotency rows (24 h), stale rate-limit counters (2 days, unblocked), expired sign-ups.
pub fn shared_jobs() -> Vec<Job> {
    vec![Job::new(
        "housekeeping",
        Duration::from_secs(300),
        |state: AppState| async move {
            let now = state.now();
            let r = state
                .db
                .write(move |c| {
                    crate::db::challenges::delete_expired(c, now, 3_600_000)?;
                    crate::db::ceremonies::delete_old(c, now)?;
                    crate::db::idempotency::delete_old(c, now)?;
                    crate::db::rate_limits::delete_stale(c, now, now - 2 * 86_400_000)?;
                    c.execute(
                        "DELETE FROM signups WHERE expires_at < ?1",
                        [now - 86_400_000],
                    )?;
                    Ok(())
                })
                .await;
            if let Err(e) = r {
                tracing::warn!(code = e.code, "housekeeping failed");
            }
        },
    )]
}

/// Spawns every job; each stops when `shutdown` flips to `true`.
pub fn spawn_all(
    state: &AppState,
    jobs: Vec<Job>,
    shutdown: tokio::sync::watch::Receiver<bool>,
) -> Vec<tokio::task::JoinHandle<()>> {
    jobs.into_iter()
        .map(|job| {
            let state = state.clone();
            let mut shutdown = shutdown.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(job.every);
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    tokio::select! {
                        _ = shutdown.changed() => {
                            if *shutdown.borrow() { return; }
                        }
                        _ = tick.tick() => {
                            (job.run)(state.clone()).await;
                        }
                    }
                }
            })
        })
        .collect()
}
