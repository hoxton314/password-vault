//! The daemon-wide limit on failed pairings (D65, TM-R42 implementation note, crypto §8.5).
//!
//! Pairing v2.1 shows no prompt before the extension's reveal, so a relay could abandon a
//! daemon-side pairing the moment it sees the code won't fit and start another, unseen. Every
//! pairing that ends without `paired` (abandoned before or after the reveal, a bad reveal, three
//! wrong codes, denied, no touch, a timeout, a lock) counts as a failure, from every connection
//! together. At most [`MAX_FAILS`] in [`WINDOW`]: a `pair_begin` that finds them there starts a
//! [`COOLDOWN`], during which every `pair_begin` is refused at once (`pair_refused`, reason
//! `cooldown`). A successful pairing clears the count and any cool-down.

use std::collections::VecDeque;
use std::time::Duration;

/// Failed pairings allowed in [`WINDOW`].
pub const MAX_FAILS: usize = 3;
/// The window the failures are counted in.
pub const WINDOW: Duration = Duration::from_secs(60);
/// How long `pair_begin` is refused once the limit is hit.
pub const COOLDOWN: Duration = Duration::from_secs(5 * 60);

fn ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// What a `pair_begin` may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    /// Go on.
    Allowed,
    /// Refused: this attempt started the cool-down (milliseconds left).
    Started(u64),
    /// Refused: in the cool-down (milliseconds left).
    Cooling(u64),
}

/// The count, on the daemon's boot clock (milliseconds).
#[derive(Debug, Default)]
pub struct PairLimit {
    fails: VecDeque<u64>,
    until: Option<u64>,
}

impl PairLimit {
    fn prune(&mut self, now: u64) {
        if self.until.is_some_and(|u| now >= u) {
            self.until = None;
            self.fails.clear();
        }
        let from = now.saturating_sub(ms(WINDOW));
        while self.fails.front().is_some_and(|&t| t <= from) {
            self.fails.pop_front();
        }
    }

    /// A `pair_begin` at `now`.
    pub fn check(&mut self, now: u64) -> Check {
        self.prune(now);
        if let Some(u) = self.until {
            return Check::Cooling(u - now);
        }
        if self.fails.len() >= MAX_FAILS {
            self.until = Some(now + ms(COOLDOWN));
            return Check::Started(ms(COOLDOWN));
        }
        Check::Allowed
    }

    /// A pairing ended without `paired`. Returns the failures now in the window.
    pub fn failed(&mut self, now: u64) -> usize {
        self.prune(now);
        self.fails.push_back(now);
        self.fails.len()
    }

    /// A pairing succeeded: the count and any cool-down are cleared. Returns whether a cool-down
    /// ended.
    pub fn succeeded(&mut self) -> bool {
        self.fails.clear();
        self.until.take().is_some()
    }

    /// Milliseconds left of the cool-down, if one runs.
    pub fn remaining(&mut self, now: u64) -> Option<u64> {
        self.prune(now);
        self.until.map(|u| u - now)
    }
}

/// Milliseconds as whole seconds, rounded up.
pub fn secs_up(ms: u64) -> u64 {
    ms.div_ceil(1000)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: u64 = 60_000;

    #[test]
    fn three_a_minute_then_cooldown() {
        let mut l = PairLimit::default();
        let t = 1_000_000;
        for i in 0..3 {
            assert_eq!(l.check(t + i), Check::Allowed);
            l.failed(t + i);
        }
        assert_eq!(l.check(t + 10), Check::Started(5 * MIN));
        assert_eq!(l.check(t + 10 + MIN), Check::Cooling(4 * MIN));
        assert_eq!(l.remaining(t + 10 + MIN), Some(4 * MIN));
        // Ends after 5 minutes, with the count cleared.
        assert_eq!(l.check(t + 10 + 5 * MIN - 1), Check::Cooling(1));
        assert_eq!(l.remaining(t + 10 + 5 * MIN), None);
        assert_eq!(l.check(t + 10 + 5 * MIN), Check::Allowed);
    }

    #[test]
    fn the_window_slides() {
        let mut l = PairLimit::default();
        let t = 1_000_000;
        l.failed(t);
        l.failed(t + 1);
        l.failed(t + MIN / 2);
        // A minute after the first two, only one is left in the window.
        assert_eq!(l.check(t + MIN + 1), Check::Allowed);
        assert_eq!(l.failed(t + MIN + 1), 2);
        assert_eq!(l.remaining(t + MIN + 1), None);
    }

    #[test]
    fn success_resets() {
        let mut l = PairLimit::default();
        let t = 1_000_000;
        l.failed(t);
        l.failed(t + 1);
        assert!(!l.succeeded());
        l.failed(t + 2);
        l.failed(t + 3);
        assert_eq!(l.check(t + 4), Check::Allowed, "two since the success");
        l.failed(t + 4);
        assert!(matches!(l.check(t + 5), Check::Started(_)));
        assert!(l.succeeded(), "a success ends the cool-down");
        assert_eq!(l.check(t + 6), Check::Allowed);
    }

    #[test]
    fn rounding() {
        assert_eq!(secs_up(0), 0);
        assert_eq!(secs_up(1), 1);
        assert_eq!(secs_up(300_000), 300);
        assert_eq!(secs_up(299_001), 300);
    }
}
