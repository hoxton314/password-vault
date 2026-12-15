//! The paste socket's loop (paste.md §3, api.md §18.5): connect, `auth` with the session token,
//! `ready`, nudges; again `auth` after every token refresh; reconnect with back-off.
//!
//! - **Back-off:** 1 s, doubling to 30 s, ±20 % jitter; reset after a `ready`.
//! - **Close codes:** `1013` (the server couldn't re-check) and anything unknown are a network
//!   drop (back-off); `4401` = refresh the token, then reconnect at once; `4403` = the session may
//!   be gone: the host checks (a sync, which locks the daemon if the server ended the session) and
//!   the loop backs off; `4408` / `4409` / `4429` back off.
//! - **Fallback:** while the socket is down the host lists every [`POLL`] (paste.md §3: a proxy
//!   that refuses the upgrade).
//! - **Token refresh:** every [`AUTH_CHECK`] the host refreshes the token if it is near its end
//!   and the loop sends `auth` again when the token changed (bearer clients re-auth on the open
//!   socket, api §18.5).
//!
//! The loop runs while the vault is unlocked; the service drops it at lock.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use pvault_core::paste::{WsEvent, parse_ws_message, ws};
use pvault_native::transport::ws::SocketEvent;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// A boxed future.
pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// First back-off.
pub const BACKOFF_MIN: Duration = Duration::from_secs(1);
/// Longest back-off.
pub const BACKOFF_MAX: Duration = Duration::from_secs(30);
/// The poll while the socket is down (paste.md §3).
pub const POLL: Duration = Duration::from_secs(15);
/// How often the token is checked for a refresh.
pub const AUTH_CHECK: Duration = Duration::from_secs(10);
/// `ready` must come this soon after `auth`.
pub const READY_TIMEOUT: Duration = Duration::from_secs(15);
/// Review M5: a socket with no frame of any kind for this long is dropped (the server pings every
/// 30 s), then reconnected, polling meanwhile.
pub const READ_DEADLINE: Duration = Duration::from_secs(90);
/// Review L7: the back-off goes back to [`BACKOFF_MIN`] only after a socket lived this long, so a
/// server that accepts and drops at once is still backed off.
pub const STABLE_AFTER: Duration = Duration::from_secs(60);

/// An open socket (the real one wraps `pvault_native::transport::ws::PasteSocket`).
pub trait Conn: Send {
    /// Sends a text message; `Err` = gone.
    fn send<'a>(&'a mut self, text: &'a str) -> BoxFut<'a, Result<(), ()>>;
    /// The next message, or the end.
    fn recv(&mut self) -> BoxFut<'_, SocketEvent>;
    /// Closes it.
    fn close(&mut self) -> BoxFut<'_, ()>;
}

/// Opens sockets.
pub trait Dialer: Send + Sync + 'static {
    /// Connects and upgrades.
    fn dial(&self) -> BoxFut<'_, Result<Box<dyn Conn>, String>>;
}

/// What the loop asks of the service.
pub trait SocketHost: Send + Sync {
    /// The `auth` message for the current token, after refreshing it if it is near its end; `None`
    /// when there is no session token.
    fn auth(&self) -> BoxFut<'_, Option<Zeroizing<String>>>;
    /// `ready` (also after a re-auth): list when `seq` differs from the last list.
    fn on_ready(&self, seq: u64) -> BoxFut<'_, ()>;
    /// A `paste` nudge: list (a **live** list) when `seq` is above the last list.
    fn on_paste(&self, seq: u64) -> BoxFut<'_, ()>;
    /// A `vault` nudge (the host debounces its sync).
    fn on_vault(&self);
    /// Close `4401`: refresh the token now. `false`: no session any more.
    fn refresh_token(&self) -> BoxFut<'_, bool>;
    /// Close `4403`: check whether the session is gone (the host's normal path).
    fn not_allowed(&self) -> BoxFut<'_, ()>;
    /// The socket's state for the list view (`live`).
    fn connected(&self, up: bool);
    /// The poll while the socket is down.
    fn poll(&self) -> BoxFut<'_, ()>;
}

/// The back-off schedule.
#[derive(Debug)]
pub struct Backoff {
    next: Duration,
}

impl Default for Backoff {
    fn default() -> Self {
        Self { next: BACKOFF_MIN }
    }
}

impl Backoff {
    /// The next wait (with jitter from `r`, a value in `0..1000`), and doubles the base.
    pub fn next(&mut self, r: u32) -> Duration {
        let base = self.next;
        self.next = (self.next * 2).min(BACKOFF_MAX);
        // ±20 %: 0.8 + 0.4 × r/1000.
        let permille = 800 + (r % 1000) * 400 / 1000;
        base * permille / 1000
    }

    /// After a socket that lived [`STABLE_AFTER`].
    pub fn reset(&mut self) {
        self.next = BACKOFF_MIN;
    }
}

fn jitter() -> u32 {
    use pvault_core::rng::SecureRng as _;
    pvault_core::rng::OsRng
        .array::<4>()
        .map_or(500, |b| u32::from_le_bytes(b) % 1000)
}

fn digest(s: &str) -> [u8; 32] {
    Sha256::digest(s.as_bytes()).into()
}

/// How a connection ended.
enum End {
    /// Back off, then reconnect.
    Backoff,
    /// Reconnect now (after a token refresh).
    Now,
}

/// Waits `d`, polling every [`POLL`] meanwhile.
async fn wait_polling(host: &dyn SocketHost, d: Duration) {
    let deadline = tokio::time::Instant::now() + d;
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return;
        }
        let step = (deadline - now).min(POLL);
        tokio::time::sleep(step).await;
        if step == POLL {
            host.poll().await;
        }
    }
}

/// Runs the socket until the future is dropped (the vault locked).
pub async fn run(dialer: Arc<dyn Dialer>, host: Arc<dyn SocketHost>) {
    let mut backoff = Backoff::default();
    loop {
        let end = match dialer.dial().await {
            Ok(conn) => connection(conn, &*host, &mut backoff).await,
            Err(e) => {
                tracing::debug!(error = %e, "paste socket: connect failed");
                End::Backoff
            }
        };
        host.connected(false);
        match end {
            End::Backoff => {
                let wait = backoff.next(jitter());
                // While down: a list now (nudges may have been missed), then the poll.
                host.poll().await;
                wait_polling(&*host, wait).await;
            }
            // Review L7: even "at once" waits the minimum (a refresh loop can't spin).
            End::Now => tokio::time::sleep(BACKOFF_MIN).await,
        }
    }
}

async fn connection(mut conn: Box<dyn Conn>, host: &dyn SocketHost, backoff: &mut Backoff) -> End {
    let Some(auth) = host.auth().await else {
        conn.close().await;
        return End::Backoff;
    };
    if conn.send(&auth).await.is_err() {
        return End::Backoff;
    }
    let mut sent = digest(&auth);
    drop(auth);
    let mut ready = false;
    let ready_by = tokio::time::Instant::now() + READY_TIMEOUT;
    let opened = tokio::time::Instant::now();
    let mut last_frame = opened;
    let end = run_open(
        &mut *conn,
        host,
        &mut sent,
        &mut ready,
        ready_by,
        &mut last_frame,
    )
    .await;
    if ready && opened.elapsed() >= STABLE_AFTER {
        backoff.reset();
    }
    end
}

/// The open socket's loop (see [`connection`]).
async fn run_open(
    conn: &mut dyn Conn,
    host: &dyn SocketHost,
    sent: &mut [u8; 32],
    ready: &mut bool,
    ready_by: tokio::time::Instant,
    last_frame: &mut tokio::time::Instant,
) -> End {
    let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + AUTH_CHECK, AUTH_CHECK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            ev = conn.recv() => match ev {
                SocketEvent::Alive => *last_frame = tokio::time::Instant::now(),
                SocketEvent::Text(t) => match parse_ws_message(&t) {
                    WsEvent::Ready { seq, .. } => {
                        *last_frame = tokio::time::Instant::now();
                        if !*ready {
                            *ready = true;
                            host.connected(true);
                        }
                        host.on_ready(seq).await;
                    }
                    WsEvent::Paste { seq } => {
                        *last_frame = tokio::time::Instant::now();
                        host.on_paste(seq).await;
                    }
                    WsEvent::Vault => {
                        *last_frame = tokio::time::Instant::now();
                        host.on_vault();
                    }
                    // `alive` (api.md §18.5) and anything unknown: the socket is alive.
                    WsEvent::Alive | WsEvent::Ignored => *last_frame = tokio::time::Instant::now(),
                },
                SocketEvent::Closed(code) => {
                    tracing::debug!(?code, "paste socket closed");
                    return match code {
                        Some(ws::CLOSE_TOKEN_EXPIRED) => {
                            if host.refresh_token().await { End::Now } else { End::Backoff }
                        }
                        Some(ws::CLOSE_NOT_ALLOWED) => {
                            host.not_allowed().await;
                            End::Backoff
                        }
                        // 1013 (try again later), 4408, 4409, 4429, a drop.
                        _ => End::Backoff,
                    };
                }
            },
            _ = tokio::time::sleep_until(ready_by), if !*ready => {
                tracing::debug!("paste socket: no ready in time");
                conn.close().await;
                return End::Backoff;
            }
            _ = tokio::time::sleep_until(*last_frame + READ_DEADLINE), if *ready => {
                tracing::info!("paste socket: silent for 90 s; reconnecting");
                conn.close().await;
                return End::Backoff;
            }
            _ = tick.tick() => {
                // A refreshed token goes to the open socket (api §18.5).
                let Some(auth) = host.auth().await else {
                    conn.close().await;
                    return End::Backoff;
                };
                let d = digest(&auth);
                if d != *sent {
                    if conn.send(&auth).await.is_err() {
                        return End::Backoff;
                    }
                    *sent = d;
                }
            }
        }
    }
}

/// The real socket.
pub struct RealConn(pub pvault_native::transport::ws::PasteSocket);

impl Conn for RealConn {
    fn send<'a>(&'a mut self, text: &'a str) -> BoxFut<'a, Result<(), ()>> {
        Box::pin(async move { self.0.send_text(text).await.map_err(|_| ()) })
    }
    fn recv(&mut self) -> BoxFut<'_, SocketEvent> {
        Box::pin(self.0.recv())
    }
    fn close(&mut self) -> BoxFut<'_, ()> {
        Box::pin(self.0.close())
    }
}

/// Dials over the HTTPS transport (production) or the dev transport.
pub enum TransportDialer {
    /// `https://vault.example.com` at its pinned tailnet addresses.
    Https(pvault_native::transport::HttpsTransport),
    /// A local dev server.
    Unix(pvault_native::transport::UnixTransport),
}

impl Dialer for TransportDialer {
    fn dial(&self) -> BoxFut<'_, Result<Box<dyn Conn>, String>> {
        Box::pin(async move {
            let s = match self {
                Self::Https(t) => t.connect_paste_socket().await,
                Self::Unix(t) => t.connect_paste_socket().await,
            }
            .map_err(|e| e.to_string())?;
            Ok(Box::new(RealConn(s)) as Box<dyn Conn>)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::Mutex;

    use tokio::sync::mpsc;

    use super::*;

    #[test]
    fn backoff_doubles_with_jitter() {
        let mut b = Backoff::default();
        assert_eq!(b.next(500), Duration::from_secs(1));
        assert_eq!(b.next(0), Duration::from_millis(1600));
        assert_eq!(b.next(999), Duration::from_millis(4796));
        for _ in 0..10 {
            b.next(500);
        }
        assert_eq!(b.next(500), BACKOFF_MAX);
        assert!(b.next(0) >= BACKOFF_MAX * 8 / 10);
        b.reset();
        assert_eq!(b.next(500), BACKOFF_MIN);
    }

    /// A scripted server: each dial pops a script of events (server → client); what the client
    /// sends is recorded.
    struct FakeDialer {
        scripts: Mutex<VecDeque<Vec<SocketEvent>>>,
        sent: Arc<Mutex<Vec<String>>>,
        dials: Mutex<Vec<tokio::time::Instant>>,
    }

    struct FakeConn {
        script: VecDeque<SocketEvent>,
        sent: Arc<Mutex<Vec<String>>>,
    }

    impl Conn for FakeConn {
        fn send<'a>(&'a mut self, text: &'a str) -> BoxFut<'a, Result<(), ()>> {
            self.sent.lock().unwrap().push(text.to_owned());
            Box::pin(async { Ok(()) })
        }
        fn recv(&mut self) -> BoxFut<'_, SocketEvent> {
            let next = self.script.pop_front();
            Box::pin(async move {
                match next {
                    Some(e) => {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        e
                    }
                    None => std::future::pending().await,
                }
            })
        }
        fn close(&mut self) -> BoxFut<'_, ()> {
            Box::pin(async {})
        }
    }

    impl Dialer for FakeDialer {
        fn dial(&self) -> BoxFut<'_, Result<Box<dyn Conn>, String>> {
            self.dials.lock().unwrap().push(tokio::time::Instant::now());
            let s = self.scripts.lock().unwrap().pop_front();
            let sent = self.sent.clone();
            Box::pin(async move {
                match s {
                    Some(script) => Ok(Box::new(FakeConn {
                        script: script.into(),
                        sent,
                    }) as Box<dyn Conn>),
                    None => Err("refused".into()),
                }
            })
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Seen {
        Ready(u64),
        Paste(u64),
        Vault,
        Refresh,
        NotAllowed,
        Up(bool),
        Poll,
    }

    struct FakeHost {
        token: Mutex<String>,
        seen: mpsc::UnboundedSender<Seen>,
    }

    impl SocketHost for FakeHost {
        fn auth(&self) -> BoxFut<'_, Option<Zeroizing<String>>> {
            let t = self.token.lock().unwrap().clone();
            Box::pin(async move { Some(pvault_core::paste::ws_auth_message(&t)) })
        }
        fn on_ready(&self, seq: u64) -> BoxFut<'_, ()> {
            let _ = self.seen.send(Seen::Ready(seq));
            Box::pin(async {})
        }
        fn on_paste(&self, seq: u64) -> BoxFut<'_, ()> {
            let _ = self.seen.send(Seen::Paste(seq));
            Box::pin(async {})
        }
        fn on_vault(&self) {
            let _ = self.seen.send(Seen::Vault);
        }
        fn refresh_token(&self) -> BoxFut<'_, bool> {
            let _ = self.seen.send(Seen::Refresh);
            *self.token.lock().unwrap() = "pvs1.refreshed".into();
            Box::pin(async { true })
        }
        fn not_allowed(&self) -> BoxFut<'_, ()> {
            let _ = self.seen.send(Seen::NotAllowed);
            Box::pin(async {})
        }
        fn connected(&self, up: bool) {
            let _ = self.seen.send(Seen::Up(up));
        }
        fn poll(&self) -> BoxFut<'_, ()> {
            let _ = self.seen.send(Seen::Poll);
            Box::pin(async {})
        }
    }

    fn text(s: &str) -> SocketEvent {
        SocketEvent::Text(s.into())
    }

    async fn next(rx: &mut mpsc::UnboundedReceiver<Seen>) -> Seen {
        tokio::time::timeout(Duration::from_secs(120), rx.recv())
            .await
            .unwrap()
            .unwrap()
    }

    /// auth first, ready, nudges; 1013 backs off; 4401 refreshes and reconnects at once with the
    /// new token; 4403 asks the host; a refused dial backs off and polls.
    #[tokio::test(start_paused = true)]
    async fn close_codes_and_reconnects() {
        let ready = |s: u64| {
            text(&format!(
                r#"{{"t":"ready","seq":{s},"token_expires_at":1}}"#
            ))
        };
        let dialer = Arc::new(FakeDialer {
            scripts: Mutex::new(
                vec![
                    vec![
                        ready(1),
                        text(r#"{"t":"paste","seq":2}"#),
                        text(r#"{"t":"vault"}"#),
                        text(r#"{"t":"other"}"#),
                        SocketEvent::Closed(Some(1013)),
                    ],
                    vec![ready(2), SocketEvent::Closed(Some(4401))],
                    vec![ready(2), SocketEvent::Closed(Some(4403))],
                ]
                .into(),
            ),
            sent: Arc::default(),
            dials: Mutex::default(),
        });
        let (tx, mut rx) = mpsc::unbounded_channel();
        let host = Arc::new(FakeHost {
            token: Mutex::new("pvs1.first".into()),
            seen: tx,
        });
        let task = tokio::spawn(run(dialer.clone(), host));
        assert_eq!(next(&mut rx).await, Seen::Up(true));
        assert_eq!(next(&mut rx).await, Seen::Ready(1));
        assert_eq!(next(&mut rx).await, Seen::Paste(2));
        assert_eq!(next(&mut rx).await, Seen::Vault);
        // 1013: a drop, then a list, then the reconnect after the back-off.
        assert_eq!(next(&mut rx).await, Seen::Up(false));
        assert_eq!(next(&mut rx).await, Seen::Poll);
        assert_eq!(next(&mut rx).await, Seen::Up(true));
        assert_eq!(next(&mut rx).await, Seen::Ready(2));
        // 4401: refresh, then at once (no back-off) with the new token.
        assert_eq!(next(&mut rx).await, Seen::Refresh);
        assert_eq!(next(&mut rx).await, Seen::Up(false));
        assert_eq!(next(&mut rx).await, Seen::Up(true));
        assert_eq!(next(&mut rx).await, Seen::Ready(2));
        assert_eq!(next(&mut rx).await, Seen::NotAllowed);
        assert_eq!(next(&mut rx).await, Seen::Up(false));
        // Then dials are refused: back-off and polls.
        assert_eq!(next(&mut rx).await, Seen::Poll);
        let sent = dialer.sent.lock().unwrap().clone();
        assert_eq!(sent.len(), 3);
        assert!(sent[0].contains("pvs1.first") && sent[1].contains("pvs1.first"));
        assert!(
            sent[2].contains("pvs1.refreshed"),
            "the new token after 4401"
        );
        let dials = dialer.dials.lock().unwrap().clone();
        // After 1013 the second dial waited about a second; after 4401 the third waited only the
        // minimum (review L7: never a spin).
        let gap1 = dials[1] - dials[0];
        assert!(gap1 >= Duration::from_millis(800), "{gap1:?}");
        let gap2 = dials[2] - dials[1];
        assert!(
            gap2 >= BACKOFF_MIN && gap2 < BACKOFF_MIN + Duration::from_millis(100),
            "{gap2:?}"
        );
        task.abort();
    }

    /// A token refreshed meanwhile goes out on the open socket; an unchanged one doesn't.
    #[tokio::test(start_paused = true)]
    async fn re_auth_after_a_refresh() {
        let dialer = Arc::new(FakeDialer {
            scripts: Mutex::new(
                vec![vec![text(r#"{"t":"ready","seq":0,"token_expires_at":1}"#)]].into(),
            ),
            sent: Arc::default(),
            dials: Mutex::default(),
        });
        let (tx, mut rx) = mpsc::unbounded_channel();
        let host = Arc::new(FakeHost {
            token: Mutex::new("pvs1.a".into()),
            seen: tx,
        });
        let task = tokio::spawn(run(dialer.clone(), host.clone()));
        assert_eq!(next(&mut rx).await, Seen::Up(true));
        assert_eq!(next(&mut rx).await, Seen::Ready(0));
        tokio::time::sleep(AUTH_CHECK * 2).await;
        assert_eq!(
            dialer.sent.lock().unwrap().len(),
            1,
            "same token: no re-auth"
        );
        *host.token.lock().unwrap() = "pvs1.b".into();
        tokio::time::sleep(AUTH_CHECK + Duration::from_secs(1)).await;
        let sent = dialer.sent.lock().unwrap().clone();
        assert_eq!(sent.len(), 2);
        assert!(sent[1].contains("pvs1.b"));
        task.abort();
    }

    /// No `ready` in time: closed and retried with back-off.
    #[tokio::test(start_paused = true)]
    async fn no_ready_backs_off() {
        let dialer = Arc::new(FakeDialer {
            scripts: Mutex::new(vec![vec![]].into()),
            sent: Arc::default(),
            dials: Mutex::default(),
        });
        let (tx, mut rx) = mpsc::unbounded_channel();
        let host = Arc::new(FakeHost {
            token: Mutex::new("pvs1.a".into()),
            seen: tx,
        });
        let task = tokio::spawn(run(dialer.clone(), host));
        assert_eq!(next(&mut rx).await, Seen::Up(false));
        assert_eq!(next(&mut rx).await, Seen::Poll);
        task.abort();
    }

    /// Review M5: a socket that goes silent (no frame, not even a ping) for 90 s is dropped and
    /// reconnected, with a list meanwhile. (Pings reach the loop as `SocketEvent::Alive` and move
    /// the deadline like any frame.)
    #[tokio::test(start_paused = true)]
    async fn a_silent_socket_is_dropped_after_the_read_deadline() {
        let ready = text(r#"{"t":"ready","seq":1,"token_expires_at":1}"#);
        let mut pings = vec![ready.clone()];
        pings.extend(std::iter::repeat_n(SocketEvent::Alive, 3));
        let dialer = Arc::new(FakeDialer {
            scripts: Mutex::new(vec![vec![ready], pings].into()),
            sent: Arc::default(),
            dials: Mutex::default(),
        });
        let (tx, mut rx) = mpsc::unbounded_channel();
        let host = Arc::new(FakeHost {
            token: Mutex::new("pvs1.a".into()),
            seen: tx,
        });
        let start = tokio::time::Instant::now();
        let task = tokio::spawn(run(dialer.clone(), host));
        assert_eq!(next(&mut rx).await, Seen::Up(true));
        assert_eq!(next(&mut rx).await, Seen::Ready(1));
        // Silent from here: dropped after the deadline, then a list and the reconnect.
        assert_eq!(next(&mut rx).await, Seen::Up(false));
        let gone = start.elapsed();
        assert!(
            gone >= READ_DEADLINE && gone < READ_DEADLINE + Duration::from_secs(1),
            "{gone:?}"
        );
        assert_eq!(next(&mut rx).await, Seen::Poll);
        assert_eq!(next(&mut rx).await, Seen::Up(true));
        assert_eq!(next(&mut rx).await, Seen::Ready(1));
        task.abort();
    }

    /// Review L7: sockets that close soon after `ready` keep backing off (1 s, 2 s, 4 s): the
    /// back-off resets only after a socket lived 60 s.
    #[tokio::test(start_paused = true)]
    async fn short_lived_sockets_keep_backing_off() {
        let ready = text(r#"{"t":"ready","seq":1,"token_expires_at":1}"#);
        let flap = || vec![ready.clone(), SocketEvent::Closed(Some(1013))];
        let dialer = Arc::new(FakeDialer {
            scripts: Mutex::new(vec![flap(), flap(), flap(), flap()].into()),
            sent: Arc::default(),
            dials: Mutex::default(),
        });
        let (tx, mut rx) = mpsc::unbounded_channel();
        let host = Arc::new(FakeHost {
            token: Mutex::new("pvs1.a".into()),
            seen: tx,
        });
        let task = tokio::spawn(run(dialer.clone(), host));
        let mut ups = 0;
        while ups < 4 {
            if next(&mut rx).await == Seen::Up(true) {
                ups += 1;
            }
        }
        let d = dialer.dials.lock().unwrap().clone();
        let gaps: Vec<Duration> = d.windows(2).map(|w| w[1] - w[0]).collect();
        assert!(gaps[1] > gaps[0] && gaps[2] > gaps[1], "{gaps:?}");
        assert!(gaps[2] >= Duration::from_millis(3200), "{gaps:?}");
        task.abort();
    }
}
