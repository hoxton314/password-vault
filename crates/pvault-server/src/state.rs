//! [`AppState`]: everything a handler needs, cheap to clone. Every request also carries a clone in
//! its extensions (installed by [`crate::app`]), so middleware written with `axum::middleware::from_fn`
//! can reach it without a state parameter.

use std::sync::Arc;

use tokio::sync::Semaphore;

use crate::blobs::BlobStore;
use crate::clock::Clock;
use crate::config::Config;
use crate::db::Db;
use crate::gate::Gate;
use crate::http::idempotency::KeyLocks;
use crate::http::ratelimit::Throttle;
use crate::rng::ServerRng;
use crate::routes::pastes::hub::PasteHub;

/// How many Argon2id hashes (19 MiB each, crypto §2.4) may run at once.
pub const KDF_CONCURRENCY: usize = 4;
/// MiB of request bodies over the default limit that may be buffered at once (audit run 1, C4): the
/// container has 1 GiB, and one 256 MiB `rotate-keys` body takes about 0.45 GiB held and decoded.
pub const BODY_BUDGET_MIB: usize = 384;

/// Shared server state.
#[derive(Clone)]
pub struct AppState {
    /// Configuration.
    pub config: Arc<Config>,
    /// The database.
    pub db: Db,
    /// The blob directory.
    pub blobs: Arc<BlobStore>,
    /// Gate 2.
    pub gate: Arc<Gate>,
    /// "Now".
    pub clock: Arc<dyn Clock>,
    /// Server randomness.
    pub rng: Arc<dyn ServerRng>,
    /// In-memory request throttles (api.md §1.8, per-minute limits).
    pub throttle: Arc<Throttle>,
    /// Bounds concurrent Argon2id runs (memory).
    pub kdf_permits: Arc<Semaphore>,
    /// Serialises requests that share an `Idempotency-Key`.
    pub idempotency_locks: Arc<KeyLocks>,
    /// Bounds the large request bodies buffered at once, in MiB ([`BODY_BUDGET_MIB`]).
    pub body_budget: Arc<Semaphore>,
    /// The paste blob directory (`paste-blobs/`, data-model §18.2).
    pub paste_blobs: Arc<BlobStore>,
    /// Open paste WebSockets per account and their nudges (api.md §18.5).
    pub paste_hub: Arc<PasteHub>,
    /// `tpm-ek-allow.conf` (crypto §26.11 GAP-ATT-3 (a)), reloaded on SIGHUP.
    pub ek_allow: Arc<crate::attest::ek_allow::EkAllowList>,
}

impl AppState {
    /// Assembles a state. The paste blob directory is `config.paths.paste_blobs_dir()`, created
    /// (0700) if missing; [`crate::listen::run`] creates it before this and refuses to start if it
    /// can't, so a failure here (logged) only happens in embedders, whose paste uploads then answer 503.
    pub fn new(
        config: Config,
        db: Db,
        blobs: BlobStore,
        gate: Gate,
        clock: Arc<dyn Clock>,
        rng: Arc<dyn ServerRng>,
    ) -> Self {
        crate::policy::runtime::install(&config.policy);
        let paste_dir = config.paths.paste_blobs_dir();
        let paste_blobs = BlobStore::open(&paste_dir).unwrap_or_else(|e| {
            tracing::error!(kind = ?e.kind(), "paste blob directory unusable");
            BlobStore::unopened(&paste_dir)
        });
        Self {
            ek_allow: Arc::new(crate::attest::ek_allow::EkAllowList::new(
                config.paths.tpm_ek_allow.clone(),
            )),
            paste_blobs: Arc::new(paste_blobs),
            paste_hub: Arc::new(PasteHub::default()),
            config: Arc::new(config),
            db,
            blobs: Arc::new(blobs),
            gate: Arc::new(gate),
            throttle: Arc::new(Throttle::default()),
            kdf_permits: Arc::new(Semaphore::new(KDF_CONCURRENCY)),
            idempotency_locks: Arc::new(KeyLocks::default()),
            body_budget: Arc::new(Semaphore::new(BODY_BUDGET_MIB)),
            clock,
            rng,
        }
    }

    /// Now, ms.
    pub fn now(&self) -> i64 {
        self.clock.now_ms()
    }
}
