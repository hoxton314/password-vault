//! The injectable clock. All server time comes from here (tests control it); times are integer ms
//! since the Unix epoch (data-model §1.3, §5.1).

use std::time::{SystemTime, UNIX_EPOCH};

/// A source of "now", Unix milliseconds.
pub trait Clock: Send + Sync + 'static {
    /// Now, ms since the Unix epoch.
    fn now_ms(&self) -> i64;
}

/// The system clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
            .unwrap_or(0)
    }
}

/// `now_ms` as the `u64` the core's functions take (0 for a pre-1970 clock).
pub fn as_core_ms(now_ms: i64) -> u64 {
    u64::try_from(now_ms).unwrap_or(0)
}
