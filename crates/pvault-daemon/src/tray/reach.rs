//! Whether the server answers, for the tray's "server unreachable" state.
//!
//! [`Tracked`] wraps the daemon's transport: every request records its outcome. A response of any
//! kind (including an HTTP error) means the server is reachable; a connect error, a timeout or a
//! broken connection means it isn't. No extra traffic: while the vault is locked nothing is sent,
//! so the last outcome stands until the next unlock attempt or sync.

use pvault_core::client::{Request, Response, Transport, TransportError};
use tokio::sync::watch;

/// The server's reachability as last seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Reach {
    /// No request yet since the daemon started.
    #[default]
    Unknown,
    /// The last request got a response.
    Reachable,
    /// The last request couldn't reach the server.
    Unreachable,
}

impl Reach {
    /// The reachability a request outcome shows.
    pub fn of<T>(result: &Result<T, TransportError>) -> Self {
        match result {
            Ok(_) | Err(TransportError::TooLarge) => Self::Reachable,
            Err(TransportError::Connect(_) | TransportError::Timeout | TransportError::Io(_)) => {
                Self::Unreachable
            }
        }
    }
}

/// The shared reachability (cheap to clone).
#[derive(Debug, Clone)]
pub struct Reachability(watch::Sender<Reach>);

impl Default for Reachability {
    fn default() -> Self {
        Self(watch::channel(Reach::Unknown).0)
    }
}

impl Reachability {
    /// Records an outcome (subscribers wake only on a change).
    pub fn record(&self, reach: Reach) {
        self.0.send_if_modified(|r| {
            let changed = *r != reach;
            *r = reach;
            changed
        });
    }

    /// The current value.
    pub fn get(&self) -> Reach {
        *self.0.borrow()
    }

    /// A receiver that wakes on changes.
    pub fn subscribe(&self) -> watch::Receiver<Reach> {
        self.0.subscribe()
    }
}

/// A transport that records each request's outcome in a [`Reachability`].
#[derive(Debug, Clone)]
pub struct Tracked<T> {
    inner: T,
    reach: Reachability,
}

impl<T> Tracked<T> {
    /// Wraps `inner`.
    pub fn new(inner: T, reach: Reachability) -> Self {
        Self { inner, reach }
    }
}

impl<T: Transport + Send + Sync> Transport for Tracked<T> {
    async fn send(&self, req: Request) -> Result<Response, TransportError> {
        let r = self.inner.send(req).await;
        self.reach.record(Reach::of(&r));
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outcomes() {
        let ok: Result<(), TransportError> = Ok(());
        assert_eq!(Reach::of(&ok), Reach::Reachable);
        let big: Result<(), _> = Err(TransportError::TooLarge);
        assert_eq!(Reach::of(&big), Reach::Reachable);
        for e in [
            TransportError::Connect("refused".into()),
            TransportError::Timeout,
            TransportError::Io("reset".into()),
        ] {
            assert_eq!(Reach::of(&Err::<(), _>(e)), Reach::Unreachable);
        }
    }

    #[test]
    fn record_wakes_only_on_change() {
        let r = Reachability::default();
        let mut rx = r.subscribe();
        assert_eq!(r.get(), Reach::Unknown);
        r.record(Reach::Unreachable);
        assert!(rx.has_changed().unwrap());
        rx.borrow_and_update();
        r.record(Reach::Unreachable);
        assert!(!rx.has_changed().unwrap());
        r.record(Reach::Reachable);
        assert!(rx.has_changed().unwrap());
        assert_eq!(*rx.borrow_and_update(), Reach::Reachable);
    }
}
