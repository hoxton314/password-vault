//! Test doubles (feature `test-support`; never in a release build): a fake whois source with
//! configurable identities, a manual clock and a seeded RNG. The integration harness in
//! `tests/common/mod.rs` builds on these.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

use pvault_whois::WhoisReply;
use sha2::{Digest, Sha256};

use crate::clock::Clock;
use crate::error::ApiResult;
use crate::gate::{BoxFuture, WhoisError, WhoisSource};
use crate::rng::ServerRng;

/// A whois source answering from a table: IP → reply or error. Unknown IPs → `NotFound`.
#[derive(Debug, Default)]
pub struct FakeWhois {
    table: Mutex<HashMap<IpAddr, Result<WhoisReply, WhoisError>>>,
    calls: AtomicU64,
}

impl FakeWhois {
    /// Sets the answer for `ip`.
    pub fn set(&self, ip: IpAddr, reply: WhoisReply) {
        self.table
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(ip, Ok(reply));
    }

    /// Makes `ip` fail with `err`.
    pub fn set_error(&self, ip: IpAddr, err: WhoisError) {
        self.table
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(ip, Err(err));
    }

    /// Forgets `ip` (→ `NotFound`).
    pub fn remove(&self, ip: IpAddr) {
        self.table
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&ip);
    }

    /// Number of lookups so far (cache tests).
    pub fn calls(&self) -> u64 {
        self.calls.load(Ordering::SeqCst)
    }
}

impl WhoisSource for FakeWhois {
    fn whois(&self, ip: IpAddr) -> BoxFuture<'_, Result<WhoisReply, WhoisError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let r = self
            .table
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&ip)
            .cloned()
            .unwrap_or(Err(WhoisError::NotFound));
        Box::pin(async move { r })
    }
}

/// A clock the test sets and advances.
#[derive(Debug)]
pub struct ManualClock(AtomicI64);

impl ManualClock {
    /// Starts at `now_ms`.
    pub fn new(now_ms: i64) -> Self {
        Self(AtomicI64::new(now_ms))
    }

    /// Sets the time.
    pub fn set(&self, now_ms: i64) {
        self.0.store(now_ms, Ordering::SeqCst);
    }

    /// Moves the time forward.
    pub fn advance(&self, ms: i64) {
        self.0.fetch_add(ms, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// A deterministic RNG for tests: SHA-256(seed ‖ counter) blocks. **Not** for production.
#[derive(Debug)]
pub struct SeededRng {
    seed: [u8; 32],
    counter: Mutex<u64>,
}

impl SeededRng {
    /// From a seed.
    pub fn new(seed: [u8; 32]) -> Self {
        Self {
            seed,
            counter: Mutex::new(0),
        }
    }
}

impl ServerRng for SeededRng {
    fn fill(&self, buf: &mut [u8]) -> ApiResult<()> {
        let mut c = self.counter.lock().unwrap_or_else(|e| e.into_inner());
        for chunk in buf.chunks_mut(32) {
            let mut h = Sha256::new();
            h.update(self.seed);
            h.update(c.to_be_bytes());
            *c += 1;
            let block: [u8; 32] = h.finalize().into();
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
        Ok(())
    }
}
