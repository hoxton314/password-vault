//! The per-account nudge hub of the paste WebSocket (api.md §18.5).
//!
//! Every authenticated socket holds a [`Slot`] registered under its account. A change publishes a
//! nudge to every slot of the account: [`PasteHub::paste`] (the account's paste list changed, with the
//! new `seq`) or [`PasteHub::vault`] (a commit landed on one of the account's vaults). Nudges coalesce
//! per slot (the newest `seq` wins, `vault` is a flag), so a slow socket never queues more than one
//! of each. Nothing else travels through the hub: no ids, sizes or devices.
//!
//! Limits: at most [`PER_SESSION`] sockets per session (a third closes the oldest with `4409`) and
//! [`PER_ACCOUNT`] per account (one more closes the account's oldest with `4409`); at most
//! [`MAX_UNAUTHENTICATED`] upgraded sockets still waiting for their `auth` message, server-wide
//! ([`PasteHub::try_pending`]; above it the upgrade is refused with `503`).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pvault_core::device::SessionId;
use pvault_core::encoding::AccountId;
use tokio::sync::{Notify, watch};

/// Sockets per session (api.md §18.5).
pub const PER_SESSION: usize = 2;
/// Sockets per account (api.md §18.5).
pub const PER_ACCOUNT: usize = 16;
/// Close code: replaced by a newer socket.
pub const CLOSE_REPLACED: u16 = 4409;
/// Upgraded sockets that haven't authenticated yet, server-wide.
pub const MAX_UNAUTHENTICATED: usize = 64;

/// The socket's timers (api.md §18.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WsTimings {
    /// A bearer client's `auth` must arrive within this (10 s, else `4408`).
    pub auth_timeout: Duration,
    /// Session binding re-check interval (30 s).
    pub check_every: Duration,
    /// Ping interval (30 s); each ping is followed by an `{"t":"alive"}` frame.
    pub ping_every: Duration,
    /// Close after this long without a pong (75 s).
    pub pong_timeout: Duration,
    /// At most one re-auth per this interval (5 s; more closes with `4429`).
    pub reauth_every: Duration,
}

impl Default for WsTimings {
    fn default() -> Self {
        Self {
            auth_timeout: Duration::from_secs(10),
            check_every: Duration::from_secs(30),
            ping_every: Duration::from_secs(30),
            pong_timeout: Duration::from_secs(75),
            reauth_every: Duration::from_secs(5),
        }
    }
}

/// What a slot has pending.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Pending {
    /// The newest paste `seq` not yet sent.
    pub paste: Option<u64>,
    /// A vault commit happened.
    pub vault: bool,
    /// The hub closes this socket with this code.
    pub close: Option<u16>,
}

/// One registered socket.
#[derive(Debug)]
pub struct Slot {
    id: u64,
    session_id: SessionId,
    pending: Mutex<Pending>,
    notify: Notify,
}

impl Slot {
    /// Waits until something is pending (returns at once if something already is).
    pub async fn notified(&self) {
        self.notify.notified().await;
    }

    /// Takes everything pending.
    pub fn take(&self) -> Pending {
        std::mem::take(&mut *self.pending.lock().unwrap_or_else(|e| e.into_inner()))
    }

    fn update(&self, f: impl FnOnce(&mut Pending)) {
        f(&mut self.pending.lock().unwrap_or_else(|e| e.into_inner()));
        self.notify.notify_one();
    }
}

/// The hub (in [`crate::state::AppState`]).
#[derive(Debug)]
pub struct PasteHub {
    sockets: Mutex<HashMap<AccountId, Vec<Arc<Slot>>>>,
    next_id: AtomicU64,
    pending: AtomicUsize,
    shutdown: watch::Sender<bool>,
    timings: Mutex<WsTimings>,
}

impl Default for PasteHub {
    fn default() -> Self {
        Self {
            sockets: Mutex::default(),
            next_id: AtomicU64::new(1),
            pending: AtomicUsize::new(0),
            shutdown: watch::channel(false).0,
            timings: Mutex::new(WsTimings::default()),
        }
    }
}

impl PasteHub {
    fn map(&self) -> std::sync::MutexGuard<'_, HashMap<AccountId, Vec<Arc<Slot>>>> {
        self.sockets.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Registers an authenticated socket of `session` under `account`, closing the oldest socket of
    /// the session (more than [`PER_SESSION`]) or of the account (more than [`PER_ACCOUNT`]) with
    /// `4409`.
    pub fn register(&self, account: AccountId, session: SessionId) -> Arc<Slot> {
        let slot = Arc::new(Slot {
            id: self.next_id.fetch_add(1, Ordering::Relaxed),
            session_id: session,
            pending: Mutex::default(),
            notify: Notify::new(),
        });
        let mut map = self.map();
        let list = map.entry(account).or_default();
        // Oldest first: ids grow.
        while list.iter().filter(|s| s.session_id == session).count() >= PER_SESSION {
            let Some(pos) = list.iter().position(|s| s.session_id == session) else {
                break;
            };
            let old = list.remove(pos);
            old.update(|p| p.close = Some(CLOSE_REPLACED));
        }
        while list.len() >= PER_ACCOUNT {
            let old = list.remove(0);
            old.update(|p| p.close = Some(CLOSE_REPLACED));
        }
        list.push(slot.clone());
        slot
    }

    /// Removes a socket (when it ends, whatever the reason).
    pub fn unregister(&self, account: &AccountId, slot: &Slot) {
        let mut map = self.map();
        if let Some(list) = map.get_mut(account) {
            list.retain(|s| s.id != slot.id);
            if list.is_empty() {
                map.remove(account);
            }
        }
    }

    /// The account's paste list changed; its sequence is now `seq`.
    pub fn paste(&self, account: &AccountId, seq: u64) {
        for s in self.map().get(account).into_iter().flatten() {
            s.update(|p| p.paste = Some(p.paste.map_or(seq, |old| old.max(seq))));
        }
    }

    /// A commit landed on one of the account's vaults. `except`: the committing session, whose own
    /// sockets get no nudge (it already holds the state it wrote; a nudge would only make it sync
    /// again). Every other session of the account, and every grantee, is nudged.
    pub fn vault(&self, account: &AccountId, except: Option<SessionId>) {
        for s in self.map().get(account).into_iter().flatten() {
            if except.is_some_and(|e| e == s.session_id) {
                continue;
            }
            s.update(|p| p.vault = true);
        }
    }

    /// Counts one socket waiting for its `auth` message, unless [`MAX_UNAUTHENTICATED`] already
    /// are; the guard gives the place back when dropped.
    pub fn try_pending(self: &Arc<Self>) -> Option<PendingGuard> {
        self.pending
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < MAX_UNAUTHENTICATED).then_some(n + 1)
            })
            .ok()
            .map(|_| PendingGuard(self.clone()))
    }

    /// Sockets waiting for their `auth` message.
    pub fn pending_count(&self) -> usize {
        self.pending.load(Ordering::Acquire)
    }

    /// [`register`](Self::register) with a guard that unregisters on drop.
    pub fn register_guarded(
        self: &Arc<Self>,
        account: AccountId,
        session: SessionId,
    ) -> Registration {
        Registration {
            slot: self.register(account, session),
            account,
            hub: self.clone(),
        }
    }

    /// Open (authenticated) sockets of `account`.
    pub fn socket_count(&self, account: &AccountId) -> usize {
        self.map().get(account).map_or(0, Vec::len)
    }

    /// Tells every socket the server is stopping (they close with `1001`).
    pub fn shutdown(&self) {
        self.shutdown.send_replace(true);
    }

    /// The shutdown signal.
    pub fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.shutdown.subscribe()
    }

    /// The timers new sockets use.
    pub fn timings(&self) -> WsTimings {
        *self.timings.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Replaces the timers for sockets opened from now on (tests only).
    #[cfg(feature = "test-support")]
    pub fn set_timings(&self, t: WsTimings) {
        *self.timings.lock().unwrap_or_else(|e| e.into_inner()) = t;
    }
}

/// A place among the [`MAX_UNAUTHENTICATED`] sockets waiting for `auth`.
#[derive(Debug)]
pub struct PendingGuard(Arc<PasteHub>);

impl Drop for PendingGuard {
    fn drop(&mut self) {
        self.0.pending.fetch_sub(1, Ordering::AcqRel);
    }
}

/// A registered socket; unregistered when dropped, whatever ends the socket.
#[derive(Debug)]
pub struct Registration {
    /// The slot.
    pub slot: Arc<Slot>,
    account: AccountId,
    hub: Arc<PasteHub>,
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.hub.unregister(&self.account, &self.slot);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caps_and_coalescing() {
        let hub = PasteHub::default();
        let a = AccountId::from([1; 16]);
        let s1 = SessionId::from_bytes([2; 16]);
        let x = hub.register(a, s1);
        let y = hub.register(a, s1);
        let z = hub.register(a, s1);
        assert_eq!(x.take().close, Some(CLOSE_REPLACED));
        assert_eq!(y.take(), Pending::default());
        assert_eq!(hub.socket_count(&a), 2);
        hub.paste(&a, 3);
        hub.paste(&a, 5);
        hub.paste(&a, 4);
        hub.vault(&a, None);
        let p = z.take();
        assert_eq!((p.paste, p.vault, p.close), (Some(5), true, None));
        // The committing session's own sockets get no vault nudge (review fix H1).
        hub.vault(&a, Some(s1));
        assert!(!z.take().vault);
        for i in 0..20u8 {
            hub.register(a, SessionId::from_bytes([10 + i; 16]));
        }
        assert_eq!(hub.socket_count(&a), PER_ACCOUNT);
        assert_eq!(y.take().close, Some(CLOSE_REPLACED));
        hub.unregister(&a, &z);
        assert_eq!(hub.socket_count(&a), PER_ACCOUNT);
    }

    #[test]
    fn pending_cap_and_guards() {
        let hub = Arc::new(PasteHub::default());
        let held: Vec<_> = (0..MAX_UNAUTHENTICATED)
            .map(|_| hub.try_pending().unwrap())
            .collect();
        assert!(hub.try_pending().is_none());
        drop(held);
        assert_eq!(hub.pending_count(), 0);
        let a = AccountId::from([3; 16]);
        let r = hub.register_guarded(a, SessionId::from_bytes([4; 16]));
        assert_eq!(hub.socket_count(&a), 1);
        drop(r);
        assert_eq!(hub.socket_count(&a), 0);
    }
}
