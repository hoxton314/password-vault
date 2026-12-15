//! List rules (api.md §18.4, paste.md §5.1) and the expiry check of crypto.md §23.5.

use core::cmp::Ordering;

use super::EXPIRY_GRACE_MS;
use super::record::PasteHeader;

/// List order: pinned first, then newest `created_at` first (a paste still uploading counts as
/// oldest); ties by `paste_id`, so the order is stable.
pub fn compare_headers(a: &PasteHeader, b: &PasteHeader) -> Ordering {
    b.pinned
        .cmp(&a.pinned)
        .then_with(|| b.created_at.unwrap_or(0).cmp(&a.created_at.unwrap_or(0)))
        .then_with(|| a.paste_id.cmp(&b.paste_id))
}

/// Sorts headers in list order ([`compare_headers`]).
pub fn sort_headers(headers: &mut [PasteHeader]) {
    headers.sort_by(compare_headers);
}

/// §23.5 check 4: a paste whose `expires_at` has passed by the device clock plus 2 min is ignored.
/// `None` never expires.
pub fn is_expired(header: &PasteHeader, now_ms: u64) -> bool {
    header
        .expires_at
        .is_some_and(|e| e.saturating_add(EXPIRY_GRACE_MS) < now_ms)
}

/// Liveness (paste.md §5.3, crypto.md §23.5 check 4, TM-R55; D105 (b)): how far before the start of
/// this unlock a paste's sender-bound `client_created_at` may lie and still count as live (clock
/// difference between the owner's devices), and how far in the future it may lie.
pub const LIVE_UNLOCK_TOLERANCE_MS: u64 = 30 * 1000;
/// Liveness: the oldest a live paste may be by this device's clock.
pub const LIVE_WINDOW_MS: u64 = 120 * 1000;

/// What a client knows about a paste when it decides whether to notify or auto-copy it
/// ([`is_live_arrival`]). Times are Unix ms by the device clock, except `client_created_at`, the
/// sender's clock as bound in the record's AD (§23.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveArrival {
    /// The list that showed the paste was started for a server `paste` nudge (not the list after
    /// an unlock, a reconnect, a poll or an own change).
    pub via_nudge: bool,
    /// The paste was in an earlier list of this unlock (or was sent, taken or deleted here).
    pub seen_before: bool,
    /// The header's `client_created_at`. It is authenticated when the record opens; for a paste
    /// not opened yet (one-time) the later open fails if the server changed it.
    pub client_created_at: u64,
    /// When this unlock started.
    pub unlock_started_at: u64,
    /// Now.
    pub now: u64,
}

/// Whether a paste may be **notified or auto-copied** (D105 (b), audit run 2); otherwise it is only
/// listed. All of: it arrived through a nudge; it was not seen before in this unlock; its
/// `client_created_at` is not before the start of this unlock (minus
/// [`LIVE_UNLOCK_TOLERANCE_MS`]), not older than [`LIVE_WINDOW_MS`] and not more than
/// [`LIVE_UNLOCK_TOLERANCE_MS`] in the future, by the device clock.
///
/// The nudge and the list are the server's word; the creation time is the sender's, sealed. So a
/// server that withholds a paste across a lock, or serves a deleted, taken or expired one again,
/// can no longer choose when it lands on the clipboard. Devices whose clocks differ by more than
/// the tolerances lose auto-copy and notifications, never safety.
pub fn is_live_arrival(a: &LiveArrival) -> bool {
    a.via_nudge
        && !a.seen_before
        && a.client_created_at >= a.unlock_started_at.saturating_sub(LIVE_UNLOCK_TOLERANCE_MS)
        && a.client_created_at >= a.now.saturating_sub(LIVE_WINDOW_MS)
        && a.client_created_at <= a.now.saturating_add(LIVE_UNLOCK_TOLERANCE_MS)
}
