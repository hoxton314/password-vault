//! Rate limits (api.md §1.8, TM-R14; CR-18 / DC-3: unauthenticated failures block per
//! `(account, node)`, never account-wide).
//!
//! Two mechanisms:
//!
//! - **[`Throttle`]** (in memory): fixed-window request counts that answer 429 above the limit —
//!   `prelogin` / ceremony / `auth/challenge` / sign-up begin / enrol begin per node, HIBP and every authenticated
//!   request per session, attachment bytes per session. Losing these at a restart is harmless.
//! - **Failure counters** (persisted in `rate_limits`, data-model §5.2, so a restart doesn't reset
//!   them): [`check_blocked`] before the attempt, [`record_failure`] after a failed one, [`reset`] after
//!   a successful one, with the block policy of [`FailureKind`]. [`bump_alert`] counts account-wide
//!   failures for alerts only (never blocks); [`alert_due`] says when a count crosses an alert band.
//! - **Reservations** (expensive checks, i.e. Argon2id): [`check_and_reserve`] checks the block and
//!   counts the attempt as a failure **in the same write transaction**, before the work, so concurrent
//!   requests can't all pass the check before any of them is counted (review 2026-11-13, finding 2).
//!   A success then calls [`reset`] or [`unreserve`].
//!
//! Keys use the whois `node_stable_id` (never the IP) and the account; see [`keys`].
//!
//! Block rule: a counter allows `free` failures per window; when the `free`-th failure is recorded,
//! the key is blocked — exponentially (`2^(n − free)` s, capped) or for a fixed time, per the table.

use std::collections::HashMap;
use std::sync::Mutex;

use rusqlite::Connection;

use crate::db::rate_limits::{self, RateRow};
use crate::error::{ApiError, ApiResult};

// --- in-memory throttles ----------------------------------------------------------------------------

/// What an in-memory throttle limits, with its (limit, window).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ThrottleKind {
    /// `POST /v1/prelogin` per node: 30 / min.
    Prelogin,
    /// Ceremony `GET`/`POST` per node: 30 / min.
    Ceremony,
    /// `POST /v1/auth/challenge` per node: 60 / min.
    Challenge,
    /// `POST /v1/signup/begin` per node: 10 / h.
    SignupBegin,
    /// `POST /v1/enrol/begin` per node: 10 / min, checked before the `AuthKey` reservation, the
    /// dummy Argon2id and any write, so a caller rotating `account_id` (which keys the `AuthKey`
    /// counter) can't escape the bound (audit run 1, C5).
    EnrolBegin,
    /// HIBP per session: 30 requests / min.
    Hibp,
    /// Any authenticated request per session: 600 / min (applied by the session extractor).
    SessionRequests,
    /// Attachment bytes per session: 2 GiB / h (use [`Throttle::consume`] with the byte count). Paste
    /// blob bytes count here too (api.md §18.7).
    AttachmentBytes,
    /// `POST /v1/pastes` per session: 60 / min (api.md §18.7).
    PasteCreate,
    /// `GET /v1/ws` handshakes per session: 10 / min (api.md §18.7).
    WsHandshake,
    /// `GET /v1/ws` upgrade attempts per node, plus failed bearer `auth` messages: 30 / min (bounds
    /// sockets that never authenticate; review 2026-11-22).
    WsNode,
}

impl ThrottleKind {
    /// `(limit, window_ms)`.
    pub const fn policy(self) -> (u64, i64) {
        const MIN: i64 = 60_000;
        const HOUR: i64 = 3_600_000;
        match self {
            Self::Prelogin => (30, MIN),
            Self::Ceremony => (30, MIN),
            Self::Challenge => (60, MIN),
            Self::SignupBegin => (10, HOUR),
            Self::EnrolBegin => (10, MIN),
            Self::Hibp => (30, MIN),
            Self::SessionRequests => (600, MIN),
            Self::AttachmentBytes => (2 << 30, HOUR),
            Self::PasteCreate => (60, MIN),
            Self::WsHandshake => (10, MIN),
            Self::WsNode => (30, MIN),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Window {
    start: i64,
    used: u64,
}

/// In-memory fixed-window throttles.
#[derive(Debug, Default)]
pub struct Throttle {
    windows: Mutex<HashMap<(ThrottleKind, String), Window>>,
}

/// Entries kept before stale windows are pruned.
const THROTTLE_PRUNE_AT: usize = 4096;

impl Throttle {
    /// Counts one request for `(kind, key)`; 429 `rate_limited` if over the limit.
    pub fn check(&self, kind: ThrottleKind, key: &str, now: i64) -> ApiResult<()> {
        self.consume(kind, key, 1, now)
    }

    /// 429 if one more request for `(kind, key)` would be over the limit now; counts nothing (a
    /// check before work whose own extractor counts the request later).
    pub fn peek(&self, kind: ThrottleKind, key: &str, now: i64) -> ApiResult<()> {
        let (limit, window) = kind.policy();
        let m = self.windows.lock().unwrap_or_else(|e| e.into_inner());
        match m.get(&(kind, key.to_owned())) {
            Some(w) if now >= w.start && now - w.start < window && w.used >= limit => {
                let retry_ms = (w.start + window - now).max(1000);
                Err(ApiError::rate_limited(ms_to_s(retry_ms)))
            }
            _ => Ok(()),
        }
    }

    /// Counts `amount` units (bytes for [`ThrottleKind::AttachmentBytes`]); 429 if that would exceed the
    /// limit (nothing is counted then).
    pub fn consume(&self, kind: ThrottleKind, key: &str, amount: u64, now: i64) -> ApiResult<()> {
        let (limit, window) = kind.policy();
        let mut m = self.windows.lock().unwrap_or_else(|e| e.into_inner());
        if m.len() >= THROTTLE_PRUNE_AT {
            m.retain(|(k, _), w| now - w.start < k.policy().1);
        }
        let w = m.entry((kind, key.to_owned())).or_insert(Window {
            start: now,
            used: 0,
        });
        if now < w.start || now - w.start >= window {
            *w = Window {
                start: now,
                used: 0,
            };
        }
        if w.used.saturating_add(amount) > limit {
            let retry_ms = (w.start + window - now).max(1000);
            return Err(ApiError::rate_limited(ms_to_s(retry_ms)));
        }
        w.used += amount;
        Ok(())
    }
}

fn ms_to_s(ms: i64) -> u64 {
    u64::try_from(ms.max(0)).unwrap_or(0).div_ceil(1000).max(1)
}

// --- persisted failure counters ---------------------------------------------------------------------

/// A failure counter's policy (api.md §1.8 table).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureKind {
    /// `AuthKey` failures per `(account, node)`: 5 / 15 min, then `2^(n−5)` s, cap 1 h.
    AuthKey,
    /// `AuthKey` failures with a valid device signature, per **device**: 20 / 24 h, then block that
    /// device 24 h.
    AuthKeyDevice,
    /// WebAuthn failures per `(account, node)` on authenticated ceremonies: 5 / 15 min, then
    /// `2^(n−5)` s, cap 15 min.
    WebAuthn,
    /// `RecoveryAuthKey` failures per node: 3 / 24 h, then block the node 24 h.
    Recovery,
    /// Setup-token failures per node: 5 / h, then block the node 24 h.
    SetupToken,
    /// Session-less device-signature failures (`auth/login`, `auth/unlock`, `enrol/finish`,
    /// `signup/finish`) per `(device, node)`: 10 / 15 min, then block that pair 15 min. Never blocks
    /// another node or a session-bound path (review 2026-11-13, finding 1; CR-18).
    DeviceSig,
    /// Device-signature failures inside a valid session (`session/refresh`, device-ops,
    /// `recover/finish`) per **session**: 10 / 15 min, then block that session's signed requests
    /// 15 min. Only a holder of the session's token can count here.
    DeviceSigSession,
}

#[derive(Debug, Clone, Copy)]
enum Block {
    Exponential { base_ms: i64, cap_ms: i64 },
    Fixed(i64),
}

impl FailureKind {
    /// The table row under the installed install policy (options 26 and 27).
    fn policy(self) -> (i64, i64, Block) {
        self.policy_for(
            crate::policy::runtime::rate_strict(),
            crate::policy::runtime::recovery_free(),
        )
    }

    /// The table row for rate profile `strict` (option 27: half the free attempts, at least 1, and
    /// double the block) and `recovery_free` wrong recovery keys per 24 h (option 26).
    fn policy_for(self, strict: bool, recovery_free: i64) -> (i64, i64, Block) {
        let (window, free, block) = self.base_policy(recovery_free);
        if !strict {
            return (window, free, block);
        }
        let block = match block {
            Block::Exponential { base_ms, cap_ms } => Block::Exponential {
                base_ms: base_ms * 2,
                cap_ms: cap_ms * 2,
            },
            Block::Fixed(ms) => Block::Fixed(ms * 2),
        };
        (window, (free / 2).max(1), block)
    }

    const fn base_policy(self, recovery_free: i64) -> (i64, i64, Block) {
        const MIN: i64 = 60_000;
        const HOUR: i64 = 60 * MIN;
        const DAY: i64 = 24 * HOUR;
        // (window_ms, free failures, block)
        match self {
            Self::AuthKey => (
                15 * MIN,
                5,
                Block::Exponential {
                    base_ms: 1000,
                    cap_ms: HOUR,
                },
            ),
            Self::AuthKeyDevice => (DAY, 20, Block::Fixed(DAY)),
            Self::WebAuthn => (
                15 * MIN,
                5,
                Block::Exponential {
                    base_ms: 1000,
                    cap_ms: 15 * MIN,
                },
            ),
            Self::Recovery => (DAY, recovery_free, Block::Fixed(DAY)),
            Self::SetupToken => (HOUR, 5, Block::Fixed(DAY)),
            Self::DeviceSig | Self::DeviceSigSession => (15 * MIN, 10, Block::Fixed(15 * MIN)),
        }
    }
}

/// 429 `rate_limited` if `key` is blocked now.
pub fn check_blocked(conn: &Connection, key: &str, now: i64) -> ApiResult<()> {
    if let Some(row) = rate_limits::get(conn, key)?
        && row.blocked_until > now
    {
        return Err(ApiError::rate_limited(ms_to_s(row.blocked_until - now)));
    }
    Ok(())
}

/// Records one failure for `key` under `kind`'s policy; returns the failure count in the current
/// window. Blocks the key when the count reaches the free allowance.
pub fn record_failure(conn: &Connection, kind: FailureKind, key: &str, now: i64) -> ApiResult<i64> {
    let (window, free, block) = kind.policy();
    let mut row = rate_limits::get(conn, key)?.unwrap_or(RateRow {
        failures: 0,
        window_start: now,
        blocked_until: 0,
    });
    if now < row.window_start || (now - row.window_start >= window && row.blocked_until <= now) {
        row = RateRow {
            failures: 0,
            window_start: now,
            blocked_until: 0,
        };
    }
    row.failures += 1;
    if row.failures >= free {
        let dur = match block {
            Block::Fixed(ms) => ms,
            Block::Exponential { base_ms, cap_ms } => {
                let exp = u32::try_from(row.failures - free)
                    .unwrap_or(u32::MAX)
                    .min(40);
                (base_ms << exp).min(cap_ms)
            }
        };
        row.blocked_until = row.blocked_until.max(now + dur);
    }
    rate_limits::put(conn, key, &row)?;
    Ok(row.failures)
}

/// Forgets `key`'s failures (after a success).
pub fn reset(conn: &Connection, key: &str) -> ApiResult<()> {
    rate_limits::delete(conn, key)
}

/// Checks that `key` is not blocked, then counts one attempt as a failure under `kind`'s policy (it
/// may block the key for the next attempt). Call inside a **write** transaction, before the expensive
/// check; afterwards a success calls [`reset`] (the counter's normal success rule) or [`unreserve`]
/// (when a success must not forgive earlier failures), and a failure leaves the reservation counted.
pub fn check_and_reserve(
    conn: &Connection,
    kind: FailureKind,
    key: &str,
    now: i64,
) -> ApiResult<i64> {
    check_blocked(conn, key, now)?;
    record_failure(conn, kind, key, now)
}

/// Takes back one [`check_and_reserve`]d attempt that succeeded: one failure less, and the block is
/// lifted if the count is back under the free allowance (so the block came from this reservation).
pub fn unreserve(conn: &Connection, kind: FailureKind, key: &str) -> ApiResult<()> {
    let (_, free, _) = kind.policy();
    let Some(mut row) = rate_limits::get(conn, key)? else {
        return Ok(());
    };
    row.failures = (row.failures - 1).max(0);
    if row.failures < free {
        row.blocked_until = 0;
    }
    if row.failures == 0 && row.blocked_until == 0 {
        return rate_limits::delete(conn, key);
    }
    rate_limits::put(conn, key, &row)
}

/// Whether an alert counter that has just reached `n` crossed an alert band for `threshold`: the
/// threshold itself, then 5×, 10× and every further 10× (10, 50, 100, 200, … for 10). One push per
/// band, so a flood is reported again as it grows, never once per failure.
pub const fn alert_due(n: i64, threshold: i64) -> bool {
    if threshold <= 0 {
        return false;
    }
    n == threshold || n == 5 * threshold || (n >= 10 * threshold && n % (10 * threshold) == 0)
}

/// Counts one event for an account-wide alert key within `window_ms`; returns the count. Never blocks.
pub fn bump_alert(conn: &Connection, key: &str, window_ms: i64, now: i64) -> ApiResult<i64> {
    let mut row = rate_limits::get(conn, key)?.unwrap_or(RateRow {
        failures: 0,
        window_start: now,
        blocked_until: 0,
    });
    if now < row.window_start || now - row.window_start >= window_ms {
        row = RateRow {
            failures: 0,
            window_start: now,
            blocked_until: 0,
        };
    }
    row.failures += 1;
    row.blocked_until = 0;
    rate_limits::put(conn, key, &row)?;
    Ok(row.failures)
}

/// Rate-limit keys (data-model §5.2 `rate_limits.key`). Ids are base64url; nodes are StableIDs.
pub mod keys {
    use pvault_core::device::SessionId;
    use pvault_core::encoding::{AccountId, DeviceId};

    /// `AuthKey` failures per `(account, node)`.
    pub fn auth_key(account: &AccountId, node: &str) -> String {
        format!("login:{account}:{node}")
    }
    /// `AuthKey` failures of an enrolled device (device-signed requests).
    pub fn auth_key_device(device: &DeviceId) -> String {
        format!("authkey_dev:{device}")
    }
    /// WebAuthn failures per `(account, node)`.
    pub fn webauthn(account: &AccountId, node: &str) -> String {
        format!("webauthn:{account}:{node}")
    }
    /// `RecoveryAuthKey` failures per node.
    pub fn recovery(node: &str) -> String {
        format!("recover:node:{node}")
    }
    /// Setup-token failures per node.
    pub fn setup_token(node: &str) -> String {
        format!("setup:node:{node}")
    }
    /// Session-less device-signature failures per `(device, node)`.
    pub fn device_sig(device: &DeviceId, node: &str) -> String {
        format!("devsig:{device}:{node}")
    }
    /// Device-signature failures inside one session.
    pub fn device_sig_session(session: &SessionId) -> String {
        format!("devsig:sess:{}", session.to_b64url())
    }
    /// Per-device alert counter for session-less device-signature failures, all nodes (never
    /// blocks).
    pub fn alert_device_sig(device: &DeviceId) -> String {
        format!("alert:devsig:{device}")
    }
    /// Account-wide alert counter for `AuthKey` failures (10 / 24 h → Pushover).
    pub fn alert_auth_key(account: &AccountId) -> String {
        format!("alert:login:{account}")
    }
    /// Account-wide alert counter for device-signed `AuthKey` failures (5th → Pushover).
    pub fn alert_auth_key_device(account: &AccountId) -> String {
        format!("alert:authkey_dev:{account}")
    }
    /// Account-wide alert counter for WebAuthn failures (10 / 24 h → Pushover).
    pub fn alert_webauthn(account: &AccountId) -> String {
        format!("alert:webauthn:{account}")
    }
    /// Account-wide alert counter for device approvals created (10 / 24 h → Pushover, api.md §19.3).
    pub fn alert_approvals(account: &AccountId) -> String {
        format!("alert:approvals:{account}")
    }

    /// Refused second recovery starts of one open recovery (alert band only; api.md §4.12,
    /// D105 (f)).
    pub fn alert_recovery_refused(recovery_id: &[u8; 16]) -> String {
        format!(
            "alert:recovery_refused:{}",
            pvault_core::encoding::encode_b64url(recovery_id)
        )
    }

    /// Account-wide count of delayed-action starts (alert band only; api.md §19.2, D97 follow-up).
    pub fn alert_actions(account: &AccountId) -> String {
        format!("alert:actions:{account}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn throttle_window() {
        let t = Throttle::default();
        for _ in 0..30 {
            t.check(ThrottleKind::Prelogin, "n1", 1000).unwrap();
        }
        let e = t.check(ThrottleKind::Prelogin, "n1", 1000).unwrap_err();
        assert_eq!(e.code, "rate_limited");
        assert_eq!(e.retry_after_s, Some(60));
        t.check(ThrottleKind::Prelogin, "n2", 1000).unwrap();
        t.check(ThrottleKind::Prelogin, "n1", 61_000).unwrap();
        t.consume(ThrottleKind::AttachmentBytes, "s", 2 << 30, 0)
            .unwrap();
        assert!(t.consume(ThrottleKind::AttachmentBytes, "s", 1, 0).is_err());
    }

    #[test]
    fn strict_profile_halves_and_doubles() {
        let (w, free, block) = FailureKind::AuthKey.policy_for(true, 3);
        assert_eq!((w, free), (15 * 60_000, 2));
        assert!(matches!(
            block,
            Block::Exponential {
                base_ms: 2000,
                cap_ms: 7_200_000
            }
        ));
        let (_, free, block) = FailureKind::Recovery.policy_for(true, 3);
        assert_eq!(free, 1);
        assert!(matches!(block, Block::Fixed(172_800_000)));
        let (_, free, _) = FailureKind::Recovery.policy_for(false, 10);
        assert_eq!(free, 10);
        let (_, free, block) = FailureKind::AuthKey.policy_for(false, 3);
        assert_eq!(free, 5);
        assert!(matches!(
            block,
            Block::Exponential {
                base_ms: 1000,
                cap_ms: 3_600_000
            }
        ));
    }

    #[test]
    fn failure_blocks() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(
            "CREATE TABLE rate_limits (key TEXT PRIMARY KEY, failures INTEGER NOT NULL,
             window_start INTEGER NOT NULL, blocked_until INTEGER NOT NULL DEFAULT 0) STRICT;",
        )
        .unwrap();
        let k = "login:a:n";
        for i in 1..=4 {
            assert_eq!(record_failure(&c, FailureKind::AuthKey, k, 0).unwrap(), i);
            check_blocked(&c, k, 0).unwrap();
        }
        assert_eq!(record_failure(&c, FailureKind::AuthKey, k, 0).unwrap(), 5);
        assert!(check_blocked(&c, k, 999).is_err());
        check_blocked(&c, k, 1000).unwrap();
        record_failure(&c, FailureKind::AuthKey, k, 1000).unwrap(); // 6 → 2 s
        assert!(check_blocked(&c, k, 2999).is_err());
        check_blocked(&c, k, 3000).unwrap();
        for _ in 0..20 {
            record_failure(&c, FailureKind::AuthKey, k, 3000).unwrap();
        }
        // capped at 1 h
        assert!(check_blocked(&c, k, 3000 + 3_599_999).is_err());
        check_blocked(&c, k, 3000 + 3_600_000).unwrap();
        reset(&c, k).unwrap();
        check_blocked(&c, k, 3000).unwrap();

        // fixed: recovery, 3 per day
        let r = "recover:node:n";
        record_failure(&c, FailureKind::Recovery, r, 0).unwrap();
        record_failure(&c, FailureKind::Recovery, r, 0).unwrap();
        check_blocked(&c, r, 0).unwrap();
        record_failure(&c, FailureKind::Recovery, r, 0).unwrap();
        assert_eq!(
            check_blocked(&c, r, 1).unwrap_err().retry_after_s,
            Some(86_400)
        );

        // reservations: the 3rd reserved recovery attempt blocks the next one; taking it back after
        // a success lifts that block and keeps the earlier failures.
        let q = "recover:node:q";
        for i in 1..=3 {
            assert_eq!(
                check_and_reserve(&c, FailureKind::Recovery, q, 0).unwrap(),
                i
            );
        }
        assert!(check_and_reserve(&c, FailureKind::Recovery, q, 0).is_err());
        unreserve(&c, FailureKind::Recovery, q).unwrap();
        check_blocked(&c, q, 0).unwrap();
        assert_eq!(rate_limits::get(&c, q).unwrap().unwrap().failures, 2);
        unreserve(&c, FailureKind::Recovery, q).unwrap();
        unreserve(&c, FailureKind::Recovery, q).unwrap();
        assert!(rate_limits::get(&c, q).unwrap().is_none());

        assert_eq!(bump_alert(&c, "alert:x", 1000, 0).unwrap(), 1);
        assert_eq!(bump_alert(&c, "alert:x", 1000, 999).unwrap(), 2);
        assert_eq!(bump_alert(&c, "alert:x", 1000, 1000).unwrap(), 1);
    }

    #[test]
    fn alert_bands() {
        let due: Vec<i64> = (1..=400).filter(|&n| alert_due(n, 10)).collect();
        assert_eq!(due, vec![10, 50, 100, 200, 300, 400]);
        assert!(alert_due(5, 5) && alert_due(25, 5) && alert_due(100, 5));
        assert!(!alert_due(0, 0));
    }
}
