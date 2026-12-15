//! Clipboard sync's rules (paste.md §7.2–§7.4), pure: what a clipboard change becomes. The watcher
//! and the clipboard itself are in `clip.rs`; the service feeds each debounced change through
//! [`SyncGate::decide`].
//!
//! - **Loop guard** (§7.4): a ring of the last [`RING`] values the daemon put on the clipboard (Copy
//!   actions, auto-copy) or sent, as SHA-256 under a salt drawn per unlock (so the ring can't be
//!   matched against a list of candidate values outside this process run). A change in the ring is
//!   not sent. Auto-copy writes also start a [`QUIET`] period in which no change is sent. The ring
//!   and the salt go with the unlock (the gate is dropped on lock).
//! - **Rate** (§7.2): at most [`MAX_PER_MINUTE`] sends in any 60 s; more are dropped (logged, no
//!   content).
//! - **Secret** (§7.3): the daemon's own last copy, a password-manager hint or `CLIPBOARD_STATE=
//!   sensitive`, or a text that matches a vault secret.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

/// Values remembered by the loop guard.
pub(crate) const RING: usize = 16;
/// Quiet period after an auto-copy write.
pub(crate) const QUIET: Duration = Duration::from_secs(2);
/// Sends per minute.
pub(crate) const MAX_PER_MINUTE: usize = 30;
/// The largest image clipboard sync sends (§7.1).
pub(crate) const MAX_IMAGE: usize = 25 * 1024 * 1024;
/// Changes within this long are one change (§7.2).
pub(crate) const DEBOUNCE: Duration = Duration::from_millis(150);

/// The loop guard's ring.
pub(crate) struct LoopGuard {
    salt: [u8; 32],
    ring: VecDeque<[u8; 32]>,
}

impl LoopGuard {
    pub(crate) fn new(salt: [u8; 32]) -> Self {
        Self {
            salt,
            ring: VecDeque::with_capacity(RING),
        }
    }

    fn hash(&self, value: &[u8]) -> [u8; 32] {
        Sha256::new()
            .chain_update(b"pvault/v1/paste-loop-guard")
            .chain_update(self.salt)
            .chain_update(value)
            .finalize()
            .into()
    }

    /// Remembers a value the daemon put on the clipboard or sent.
    pub(crate) fn remember(&mut self, value: &[u8]) {
        let h = self.hash(value);
        self.ring.retain(|x| *x != h);
        if self.ring.len() == RING {
            self.ring.pop_front();
        }
        self.ring.push_back(h);
    }

    pub(crate) fn contains(&self, value: &[u8]) -> bool {
        let h = self.hash(value);
        self.ring.contains(&h)
    }
}

/// One debounced clipboard change, with what the service found out about it.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ChangeFacts {
    /// The change is text (else a PNG image).
    pub(crate) text: bool,
    /// Empty, or only whitespace (text).
    pub(crate) blank: bool,
    /// It is the daemon's own last copy (the clipboard module's fingerprint).
    pub(crate) own_copy: bool,
    /// The offer carries `x-kde-passwordManagerHint: secret`.
    pub(crate) hint_secret: bool,
    /// `wl-paste --watch` reported `CLIPBOARD_STATE=sensitive`.
    pub(crate) sensitive: bool,
    /// The text matches a vault secret (crypto §23.7).
    pub(crate) vault_match: bool,
}

/// What to do with a change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SyncDecision {
    /// Not sent (the reason is a fixed word for the log; never content).
    Skip(&'static str),
    /// Send it; Secret ones go out not one-time with 2 minutes (§7.3).
    Send {
        /// Secret.
        secret: bool,
    },
}

/// The per-unlock state of clipboard sync.
pub(crate) struct SyncGate {
    guard: LoopGuard,
    sent: VecDeque<Instant>,
    quiet_until: Option<Instant>,
}

impl SyncGate {
    pub(crate) fn new(salt: [u8; 32]) -> Self {
        Self {
            guard: LoopGuard::new(salt),
            sent: VecDeque::new(),
            quiet_until: None,
        }
    }

    /// The daemon put `value` on the clipboard (a Copy action): don't send it back.
    pub(crate) fn copied(&mut self, value: &[u8]) {
        self.guard.remember(value);
    }

    /// Auto-copy put `value` on the clipboard: remembered, and nothing is sent for [`QUIET`].
    pub(crate) fn auto_copied(&mut self, value: &[u8], now: Instant) {
        self.guard.remember(value);
        self.quiet_until = Some(now + QUIET);
    }

    /// The daemon sent `value` as a paste (by any path).
    pub(crate) fn sent(&mut self, value: &[u8]) {
        self.guard.remember(value);
    }

    /// Whether `value` is in the loop guard.
    #[cfg(test)]
    pub(crate) fn seen(&self, value: &[u8]) -> bool {
        self.guard.contains(value)
    }

    /// Decides about a change of `value` (§7.2–§7.4). A `Send` is counted against the rate and
    /// remembered in the loop guard at once.
    pub(crate) fn decide(&mut self, value: &[u8], f: ChangeFacts, now: Instant) -> SyncDecision {
        if self.quiet_until.is_some_and(|q| now < q) {
            return SyncDecision::Skip("quiet period after auto-copy");
        }
        if value.is_empty() || (f.text && f.blank) {
            return SyncDecision::Skip("empty");
        }
        if self.guard.contains(value) {
            return SyncDecision::Skip("loop guard");
        }
        while self
            .sent
            .front()
            .is_some_and(|t| now.duration_since(*t) >= Duration::from_secs(60))
        {
            self.sent.pop_front();
        }
        if self.sent.len() >= MAX_PER_MINUTE {
            return SyncDecision::Skip("rate limit (30 per minute)");
        }
        self.sent.push_back(now);
        self.guard.remember(value);
        SyncDecision::Send {
            secret: f.own_copy || f.hint_secret || f.sensitive || (f.text && f.vault_match),
        }
    }
}

/// Whether text is blank (empty or whitespace only, §7.2).
pub(crate) fn is_blank(text: &[u8]) -> bool {
    std::str::from_utf8(text).map_or(true, |s| s.trim().is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text() -> ChangeFacts {
        ChangeFacts {
            text: true,
            ..ChangeFacts::default()
        }
    }

    #[test]
    fn secret_rules() {
        let now = Instant::now();
        let mut g = SyncGate::new([7; 32]);
        assert_eq!(
            g.decide(b"plain", text(), now),
            SyncDecision::Send { secret: false }
        );
        for (i, f) in [
            ChangeFacts {
                own_copy: true,
                ..text()
            },
            ChangeFacts {
                hint_secret: true,
                ..text()
            },
            ChangeFacts {
                sensitive: true,
                ..text()
            },
            ChangeFacts {
                vault_match: true,
                ..text()
            },
        ]
        .into_iter()
        .enumerate()
        {
            let v = format!("value-{i}");
            assert_eq!(
                g.decide(v.as_bytes(), f, now),
                SyncDecision::Send { secret: true },
                "{i}"
            );
        }
        // An image: the vault match doesn't apply, the hints do.
        let img = ChangeFacts::default();
        assert_eq!(
            g.decide(b"\x89PNG-a", img, now),
            SyncDecision::Send { secret: false }
        );
        assert_eq!(
            g.decide(
                b"\x89PNG-b",
                ChangeFacts {
                    hint_secret: true,
                    ..img
                },
                now
            ),
            SyncDecision::Send { secret: true }
        );
    }

    #[test]
    fn blank_and_loop_guard() {
        let now = Instant::now();
        let mut g = SyncGate::new([1; 32]);
        let blank = ChangeFacts {
            blank: is_blank(b"  \n\t"),
            ..text()
        };
        assert_eq!(g.decide(b"  \n\t", blank, now), SyncDecision::Skip("empty"));
        assert_eq!(g.decide(b"", text(), now), SyncDecision::Skip("empty"));
        // Something the daemon copied (a Copy action) isn't sent back.
        g.copied(b"from another device");
        assert_eq!(
            g.decide(b"from another device", text(), now),
            SyncDecision::Skip("loop guard")
        );
        // Something sent isn't sent twice.
        assert!(matches!(
            g.decide(b"once", text(), now),
            SyncDecision::Send { .. }
        ));
        assert_eq!(
            g.decide(b"once", text(), now),
            SyncDecision::Skip("loop guard")
        );
        // The ring keeps 16.
        for i in 0..RING {
            g.copied(format!("filler-{i}").as_bytes());
        }
        assert!(!g.seen(b"from another device"));
        // Another salt: another hash.
        let a = LoopGuard::new([1; 32]);
        let b = LoopGuard::new([2; 32]);
        assert_ne!(a.hash(b"x"), b.hash(b"x"));
    }

    #[test]
    fn quiet_period_after_auto_copy() {
        let t0 = Instant::now();
        let mut g = SyncGate::new([3; 32]);
        g.auto_copied(b"received", t0);
        assert_eq!(
            g.decide(b"something else", text(), t0 + Duration::from_millis(500)),
            SyncDecision::Skip("quiet period after auto-copy")
        );
        assert!(matches!(
            g.decide(b"something else", text(), t0 + QUIET),
            SyncDecision::Send { .. }
        ));
        assert_eq!(
            g.decide(b"received", text(), t0 + QUIET * 2),
            SyncDecision::Skip("loop guard")
        );
    }

    #[test]
    fn thirty_per_minute() {
        let t0 = Instant::now();
        let mut g = SyncGate::new([4; 32]);
        for i in 0..MAX_PER_MINUTE {
            let v = format!("v{i}");
            assert!(matches!(
                g.decide(v.as_bytes(), text(), t0),
                SyncDecision::Send { .. }
            ));
        }
        assert_eq!(
            g.decide(b"one more", text(), t0 + Duration::from_secs(59)),
            SyncDecision::Skip("rate limit (30 per minute)")
        );
        assert!(matches!(
            g.decide(b"one more", text(), t0 + Duration::from_secs(60)),
            SyncDecision::Send { .. }
        ));
    }
}
