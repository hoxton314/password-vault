//! The daemon side of a connection: peer-uid check, handshake, concurrent request dispatch to a
//! [`Handler`], event push. The daemon owns the listener and the session; this module owns the
//! protocol so client and server can't drift.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio::sync::{Semaphore, broadcast, mpsc, watch};
use zeroize::Zeroizing;

use super::frame::{FrameError, decode, encode, peek_request_id, read_frame, write_frame};
use super::{
    ClientKind, ClientMsg, ErrorCode, Event, IpcError, PROTOCOL_VERSION, Reply, Request,
    RequestFrame, ResponseFrame, ServerMsg, SessionStatus, Welcome,
};

/// Who is on the other end.
#[derive(Debug, Clone)]
pub struct PeerInfo {
    /// Peer uid (always ours, checked).
    pub uid: u32,
    /// Peer pid (for prompts and logs).
    pub pid: Option<i32>,
    /// What the client said it is.
    pub client: ClientKind,
    /// This connection's id, unique in the daemon process (prompt routing: a prompt raised by a
    /// request goes to, and may be answered by, only the connection that sent the request).
    pub conn_id: u64,
}

/// Connection ids.
static NEXT_CONN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// A fresh connection id (unique in the process), for a connection the daemon serves itself with
/// [`ServeOptions::conn_id`] (it can route prompts to it before the handshake is done).
pub fn new_conn_id() -> u64 {
    NEXT_CONN.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// Extras for [`serve_connection_with`] (the default is what [`serve_connection`] does).
#[derive(Debug, Default)]
pub struct ServeOptions {
    /// Use this connection id (from [`new_conn_id`]) instead of a new one.
    pub conn_id: Option<u64>,
    /// Refuse the handshake unless the client says it is this kind.
    pub require_kind: Option<ClientKind>,
    /// Close the connection once this turns `true` (or its sender is dropped).
    pub stop: Option<watch::Receiver<bool>>,
}

/// Whether `event` goes to the connection `conn_id` of kind `client`: a [`Prompt`](super::Prompt)
/// and attachment progress only to their audience; everything else to everyone.
pub fn delivers_to(event: &Event, conn_id: u64, client: ClientKind) -> bool {
    let audience = match event {
        Event::Prompt(p) => p.audience,
        Event::AttachmentProgress { audience, .. }
        | Event::PairingRemoved { audience }
        | Event::RotationOpen { audience } => *audience,
        _ => return true,
    };
    match audience {
        super::PromptAudience::All => true,
        super::PromptAudience::Connection(id) => id == conn_id,
        super::PromptAudience::Desktop => client == ClientKind::Desktop,
        super::PromptAudience::Pair(a, b) => a == conn_id || b == conn_id,
    }
}

/// What the daemon plugs in.
pub trait Handler: Send + Sync + 'static {
    /// The session status (what [`Handler::welcome_status`] sends unless it is overridden).
    fn status(&self) -> SessionStatus;

    /// The status sent in `peer`'s [`Welcome`]. The default is [`Handler::status`]; the daemon
    /// sends the status as this connection sees it (D67: whether it is the owner), so a window
    /// the daemon started while the vault was open shows it at once rather than after its first
    /// status poll (owner report 2026-11-18). Additive: older clients read the same fields.
    fn welcome_status(&self, _peer: &PeerInfo) -> SessionStatus {
        self.status()
    }

    /// Handles one request. Called concurrently.
    fn handle(
        &self,
        peer: &PeerInfo,
        request: Request,
    ) -> impl Future<Output = Result<Reply, IpcError>> + Send;

    /// The connection `peer` ended (closed, broke the protocol, or idled out). Called once, after
    /// its last request was dispatched (requests still running may finish later). The daemon drops
    /// what was bound to the connection: owner status, a sign-up or enrolment it started.
    fn disconnected(&self, _peer: &PeerInfo) {}

    /// Called once after the handshake (added for D65, additive): a signal that closes this
    /// connection once it turns `true` (the daemon ends a native-messaging connection whose
    /// authentication failed or whose pairing was removed). `None` (the default): none.
    fn connection_stop(&self, _peer: &PeerInfo) -> Option<watch::Receiver<bool>> {
        None
    }
}

/// Per-connection limits.
#[derive(Debug, Clone, Copy)]
pub struct ConnConfig {
    /// The only uid served.
    pub expected_uid: u32,
    /// Time allowed for the client's `Hello`.
    pub hello_timeout: Duration,
    /// Requests in flight per connection; more are answered with [`ErrorCode::Busy`].
    pub max_in_flight: usize,
    /// A connection that sends nothing for this long while none of its requests runs is closed
    /// (P3B-16: a same-uid process can't park on a connection slot forever). [`super::IpcClient`]
    /// sends a `Status` keepalive well inside it, so a long-lived UI stays connected.
    pub idle_timeout: Option<Duration>,
}

/// The default [`ConnConfig::idle_timeout`].
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(300);

impl ConnConfig {
    /// Defaults for this process's uid.
    pub fn for_current_user() -> Self {
        Self {
            #[cfg(unix)]
            expected_uid: rustix::process::geteuid().as_raw(),
            // Windows has no uid: the named pipe's accept loop checks the client's token SID
            // (`pvault-win`) before the stream reaches [`serve_verified`]; 0 is a placeholder.
            #[cfg(not(unix))]
            expected_uid: 0,
            hello_timeout: Duration::from_secs(5),
            max_in_flight: 16,
            idle_timeout: Some(IDLE_TIMEOUT),
        }
    }
}

/// Why a connection ended early.
#[derive(Debug, thiserror::Error)]
pub enum ConnError {
    /// The peer is another user.
    #[error("refused peer uid {0}")]
    PeerUid(u32),
    /// No or bad `Hello`.
    #[error("handshake: {0}")]
    Handshake(&'static str),
    /// Framing.
    #[error("{0}")]
    Frame(#[from] FrameError),
}

/// Checks the peer's uid (`SO_PEERCRED`).
#[cfg(unix)]
pub fn check_peer(stream: &UnixStream, expected_uid: u32) -> Result<(u32, Option<i32>), ConnError> {
    let cred = stream
        .peer_cred()
        .map_err(|e| ConnError::Frame(FrameError::Io(e)))?;
    if cred.uid() != expected_uid {
        return Err(ConnError::PeerUid(cred.uid()));
    }
    Ok((cred.uid(), cred.pid()))
}

/// Serves one connection until the client leaves or breaks the protocol.
#[cfg(unix)]
pub async fn serve_connection<H: Handler>(
    stream: UnixStream,
    handler: Arc<H>,
    events: broadcast::Receiver<Event>,
    cfg: ConnConfig,
) -> Result<(), ConnError> {
    serve_connection_with(stream, handler, events, cfg, ServeOptions::default()).await
}

/// [`serve_connection`] with [`ServeOptions`]: a connection id chosen in advance, a required
/// client kind, a stop signal. `events` should be subscribed before anything it must see is sent
/// (events wait in it during the handshake).
#[cfg(unix)]
pub async fn serve_connection_with<H: Handler>(
    stream: UnixStream,
    handler: Arc<H>,
    events: broadcast::Receiver<Event>,
    cfg: ConnConfig,
    opts: ServeOptions,
) -> Result<(), ConnError> {
    let (uid, pid) = check_peer(&stream, cfg.expected_uid)?;
    let (rd, wr) = stream.into_split();
    serve_split(rd, wr, (uid, pid), handler, events, cfg, opts).await
}

/// [`serve_connection_with`] over any byte stream whose peer the caller has **already verified**
/// (on Windows: a named-pipe client whose process token user SID is ours, checked by `pvault-win`
/// before the stream gets here). `peer` is `(uid, pid)` as [`PeerInfo`] reports them; Windows
/// passes uid 0. [`ConnConfig::expected_uid`] isn't consulted: there is no check left to do here.
pub async fn serve_verified<S, H>(
    stream: S,
    peer: (u32, Option<i32>),
    handler: Arc<H>,
    events: broadcast::Receiver<Event>,
    cfg: ConnConfig,
    opts: ServeOptions,
) -> Result<(), ConnError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    H: Handler,
{
    let (rd, wr) = tokio::io::split(stream);
    serve_split(rd, wr, peer, handler, events, cfg, opts).await
}

/// The protocol on a verified connection's two halves.
async fn serve_split<R, W, H>(
    mut rd: R,
    mut wr: W,
    (uid, pid): (u32, Option<i32>),
    handler: Arc<H>,
    mut events: broadcast::Receiver<Event>,
    cfg: ConnConfig,
    opts: ServeOptions,
) -> Result<(), ConnError>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
    H: Handler,
{
    // Handshake.
    let hello = match tokio::time::timeout(cfg.hello_timeout, read_frame(&mut rd)).await {
        Err(_) => return Err(ConnError::Handshake("no hello in time")),
        Ok(r) => r?.ok_or(ConnError::Handshake("closed before hello"))?,
    };
    let hello = match decode::<ClientMsg>(&hello) {
        Ok(ClientMsg::Hello(h)) => h,
        _ => {
            let bye = goodbye(ErrorCode::BadRequest, "expected hello")?;
            let _ = write_frame(&mut wr, &bye).await;
            return Err(ConnError::Handshake("first frame is not a hello"));
        }
    };
    if hello.protocol != PROTOCOL_VERSION {
        let bye = goodbye(
            ErrorCode::VersionMismatch,
            &format!(
                "daemon speaks protocol {PROTOCOL_VERSION}, client {}",
                hello.protocol
            ),
        )?;
        let _ = write_frame(&mut wr, &bye).await;
        return Err(ConnError::Handshake("protocol version mismatch"));
    }
    if opts.require_kind.is_some_and(|k| k != hello.client) {
        let bye = goodbye(ErrorCode::Unauthorized, "unexpected client kind")?;
        let _ = write_frame(&mut wr, &bye).await;
        return Err(ConnError::Handshake("unexpected client kind"));
    }
    let peer = PeerInfo {
        uid,
        pid,
        client: hello.client,
        conn_id: opts.conn_id.unwrap_or_else(new_conn_id),
    };
    let welcome = encode(&ServerMsg::Welcome(Welcome {
        protocol: PROTOCOL_VERSION,
        daemon_version: crate::VERSION.into(),
        status: handler.welcome_status(&peer),
    }))?;
    write_frame(&mut wr, &welcome).await?;
    let mut stop = opts.stop;
    let mut handler_stop = handler.connection_stop(&peer);

    // Writer task: the only writer from here on.
    let (tx, mut rx) = mpsc::channel::<Zeroizing<Vec<u8>>>(64);
    let writer = tokio::spawn(async move {
        while let Some(frame) = rx.recv().await {
            if write_frame(&mut wr, &frame).await.is_err() {
                break;
            }
        }
    });

    // Event forwarder.
    let ev_tx = tx.clone();
    let (conn_id, kind) = (peer.conn_id, peer.client);
    let forwarder = tokio::spawn(async move {
        loop {
            match events.recv().await {
                Ok(ev) if !delivers_to(&ev, conn_id, kind) => {}
                Ok(ev) => {
                    let Ok(frame) = encode(&ServerMsg::Event(ev)) else {
                        continue;
                    };
                    if ev_tx.send(frame).await.is_err() {
                        break;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(n)) => {
                    tracing::debug!(missed = n, "ipc client lagged behind events");
                }
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    });

    let permits = Arc::new(Semaphore::new(cfg.max_in_flight));
    let result = loop {
        // The idle timeout applies only while nothing of this connection runs (a request may wait
        // minutes on a prompt). A timed-out read is not resumed: the connection ends.
        let idle = permits.available_permits() == cfg.max_in_flight;
        let read = async {
            match cfg.idle_timeout.filter(|_| idle) {
                Some(t) => tokio::time::timeout(t, read_frame(&mut rd)).await.ok(),
                None => Some(read_frame(&mut rd).await),
            }
        };
        let stopped = async {
            match stop.as_mut() {
                Some(s) => {
                    let _ = s.wait_for(|stop| *stop).await;
                }
                None => std::future::pending().await,
            }
        };
        let handler_stopped = async {
            match handler_stop.as_mut() {
                Some(s) => {
                    let _ = s.wait_for(|stop| *stop).await;
                }
                None => std::future::pending().await,
            }
        };
        let read = tokio::select! {
            r = read => r,
            () = stopped => break Ok(()),
            () = handler_stopped => break Ok(()),
        };
        let read = match read {
            Some(r) => r,
            None => {
                if let Ok(bye) = goodbye(ErrorCode::Timeout, "idle connection closed") {
                    let _ = tx.send(bye).await;
                }
                break Ok(());
            }
        };
        let payload = match read {
            Ok(Some(p)) => p,
            Ok(None) => break Ok(()),
            Err(e) => {
                if let Ok(bye) = goodbye(ErrorCode::BadRequest, "bad frame") {
                    let _ = tx.send(bye).await;
                }
                break Err(e.into());
            }
        };
        let (id, request) = match decode::<ClientMsg>(&payload) {
            Ok(ClientMsg::Request(RequestFrame { id, request })) => (id, request),
            Ok(ClientMsg::Hello(_)) => {
                if let Ok(bye) = goodbye(ErrorCode::BadRequest, "second hello") {
                    let _ = tx.send(bye).await;
                }
                break Err(ConnError::Handshake("second hello"));
            }
            Err(_) => match peek_request_id(&payload) {
                Some(id) => {
                    let err = IpcError::new(ErrorCode::Unsupported, "unknown request");
                    if send_response(&tx, id, Err(err)).await.is_err() {
                        break Ok(());
                    }
                    continue;
                }
                None => {
                    if let Ok(bye) = goodbye(ErrorCode::BadRequest, "undecodable frame") {
                        let _ = tx.send(bye).await;
                    }
                    break Err(FrameError::Decode.into());
                }
            },
        };
        drop(payload);
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            let err = IpcError::new(ErrorCode::Busy, "too many requests in flight");
            if send_response(&tx, id, Err(err)).await.is_err() {
                break Ok(());
            }
            continue;
        };
        let handler = handler.clone();
        let peer = peer.clone();
        let tx = tx.clone();
        tokio::spawn(async move {
            let result = handler.handle(&peer, request).await;
            let _ = send_response(&tx, id, result).await;
            drop(permit);
        });
    };
    forwarder.abort();
    handler.disconnected(&peer);
    drop(tx);
    // In-flight handlers hold their own senders; the writer ends when the last one is done.
    let _ = writer.await;
    result
}

fn goodbye(code: ErrorCode, message: &str) -> Result<Zeroizing<Vec<u8>>, FrameError> {
    encode(&ServerMsg::Goodbye(IpcError::new(code, message)))
}

async fn send_response(
    tx: &mpsc::Sender<Zeroizing<Vec<u8>>>,
    id: u64,
    result: Result<Reply, IpcError>,
) -> Result<(), ()> {
    let frame = match encode(&ServerMsg::Response(ResponseFrame { id, result })) {
        Ok(f) => f,
        Err(e) => {
            tracing::error!(error = %e, "could not encode an ipc reply");
            encode(&ServerMsg::Response(ResponseFrame {
                id,
                result: Err(IpcError::new(
                    ErrorCode::Internal,
                    "reply too large to send",
                )),
            }))
            .map_err(|_| ())?
        }
    };
    tx.send(frame).await.map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use super::super::*;
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct Echo {
        locked: AtomicBool,
    }

    impl Handler for Echo {
        fn status(&self) -> SessionStatus {
            SessionStatus {
                state: if self.locked.load(Ordering::SeqCst) {
                    SessionState::Locked
                } else {
                    SessionState::Unlocked
                },
                username: None,
                quick_unlock_available: false,
                idle_lock_in_seconds: None,
                mp_required_in_seconds: None,
                restore_pending: false,
                ..Default::default()
            }
        }

        async fn handle(&self, _peer: &PeerInfo, request: Request) -> Result<Reply, IpcError> {
            match request {
                Request::Status => Ok(Reply::Status(self.status())),
                Request::Lock => {
                    self.locked.store(true, Ordering::SeqCst);
                    Ok(Reply::Ok)
                }
                Request::RevealField { .. } => Ok(Reply::Secret {
                    value: SecretField::from_str_copy("synthetic-secret"),
                    clear_after_seconds: 0,
                }),
                Request::Sync => {
                    // Slow request: proves responses can come out of order.
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    Ok(Reply::Ok)
                }
                // As an older daemon answers a request it can't decode.
                Request::GetAutostart => {
                    Err(IpcError::new(ErrorCode::Unsupported, "unknown request"))
                }
                Request::SetAutostart { on } => Ok(Reply::Autostart {
                    supported: true,
                    on,
                }),
                _ => Err(IpcError::new(ErrorCode::NotImplemented, "test")),
            }
        }
    }

    struct Rig {
        _dir: tempfile::TempDir,
        socket: std::path::PathBuf,
        events: broadcast::Sender<Event>,
        server: tokio::task::JoinHandle<Vec<Result<(), ConnError>>>,
    }

    /// A listener serving up to `conns` connections with `cfg`.
    fn rig(cfg: ConnConfig, conns: usize) -> Rig {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("d.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let (events, _) = broadcast::channel(16);
        let ev = events.clone();
        let handler = Arc::new(Echo {
            locked: AtomicBool::new(false),
        });
        let server = tokio::spawn(async move {
            let mut out = Vec::new();
            for _ in 0..conns {
                let (s, _) = listener.accept().await.unwrap();
                out.push(serve_connection(s, handler.clone(), ev.subscribe(), cfg).await);
            }
            out
        });
        Rig {
            _dir: dir,
            socket,
            events,
            server,
        }
    }

    #[tokio::test]
    async fn handshake_requests_and_events() {
        let r = rig(ConnConfig::for_current_user(), 1);
        let c = IpcClient::connect(&r.socket, ClientKind::Cli)
            .await
            .unwrap();
        assert_eq!(c.welcome().protocol, PROTOCOL_VERSION);
        assert_eq!(c.welcome().status.state, SessionState::Unlocked);

        let c = Arc::new(c);
        let slow = tokio::spawn({
            let c = c.clone();
            async move { c.call(Request::Sync).await }
        });
        match c
            .call(Request::RevealField {
                item: "i".into(),
                field: "f".into(),
            })
            .await
            .unwrap()
        {
            Reply::Secret { value, .. } => assert_eq!(value.expose_str(), Some("synthetic-secret")),
            other => panic!("{other:?}"),
        }
        assert!(!slow.is_finished(), "fast reply overtook the slow one");
        assert!(matches!(slow.await.unwrap().unwrap(), Reply::Ok));

        let mut ev = c.events();
        // Give the forwarder time to subscribe-side deliver (it subscribed at connect).
        r.events
            .send(Event::Locked {
                reason: LockReason::Idle,
            })
            .unwrap();
        let got = tokio::time::timeout(Duration::from_secs(2), ev.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            got,
            Event::Locked {
                reason: LockReason::Idle
            }
        ));

        let e = c.call(Request::GetSettings).await.unwrap_err();
        assert!(matches!(
            e,
            ClientError::Daemon(IpcError {
                code: ErrorCode::NotImplemented,
                ..
            })
        ));
        drop(c);
        let results = r.server.await.unwrap();
        assert!(results[0].is_ok(), "{:?}", results[0]);
    }

    /// The autostart helpers: an older daemon's `Unsupported` reads as "not supported"; a set
    /// returns the state after it.
    #[tokio::test]
    async fn autostart_helpers() {
        let (client_end, server_end) = tokio::io::duplex(64 * 1024);
        let (events, _) = broadcast::channel(16);
        let handler = Arc::new(Echo {
            locked: AtomicBool::new(false),
        });
        let server = tokio::spawn(serve_verified(
            server_end,
            (0, Some(42)),
            handler,
            events.subscribe(),
            ConnConfig::for_current_user(),
            ServeOptions::default(),
        ));
        let c = IpcClient::connect_verified(client_end, ClientKind::Desktop)
            .await
            .unwrap();
        assert_eq!(
            c.get_autostart().await.unwrap(),
            AutostartState {
                supported: false,
                on: false
            }
        );
        assert_eq!(
            c.set_autostart(true).await.unwrap(),
            AutostartState {
                supported: true,
                on: true
            }
        );
        // Any other reply is an error, not a guess.
        assert!(super::super::client::tests_autostart_reply(Reply::Ok).is_err());
        drop(c);
        let _ = tokio::time::timeout(Duration::from_secs(5), server).await;
    }

    /// A request this daemon doesn't know (a newer client's) gets `Unsupported` with its id, and
    /// the connection stays usable: what an older daemon does with `GetAutostart` /
    /// `SetAutostart`.
    #[tokio::test]
    async fn unknown_request_is_unsupported_and_the_connection_lives() {
        use serde::Serialize;
        #[derive(Serialize)]
        enum FutureMsg {
            Request(FutureFrame),
        }
        #[derive(Serialize)]
        struct FutureFrame {
            id: u64,
            request: FutureRequest,
        }
        #[derive(Serialize)]
        enum FutureRequest {
            TeleportItem { item: String },
        }
        let (mut cl, server_end) = tokio::io::duplex(64 * 1024);
        let (events, _) = broadcast::channel(16);
        let handler = Arc::new(Echo {
            locked: AtomicBool::new(false),
        });
        let server = tokio::spawn(serve_verified(
            server_end,
            (0, Some(42)),
            handler,
            events.subscribe(),
            ConnConfig::for_current_user(),
            ServeOptions::default(),
        ));
        let hello = encode(&ClientMsg::Hello(Hello {
            protocol: PROTOCOL_VERSION,
            client: ClientKind::Desktop,
            client_version: "test".into(),
        }))
        .unwrap();
        write_frame(&mut cl, &hello).await.unwrap();
        let w = read_frame(&mut cl).await.unwrap().unwrap();
        assert!(matches!(
            decode::<ServerMsg>(&w).unwrap(),
            ServerMsg::Welcome(_)
        ));
        let future = encode(&FutureMsg::Request(FutureFrame {
            id: 7,
            request: FutureRequest::TeleportItem { item: "i".into() },
        }))
        .unwrap();
        write_frame(&mut cl, &future).await.unwrap();
        let status = encode(&ClientMsg::Request(RequestFrame {
            id: 8,
            request: Request::Status,
        }))
        .unwrap();
        write_frame(&mut cl, &status).await.unwrap();
        let mut seen = std::collections::HashMap::new();
        while seen.len() < 2 {
            let f = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut cl))
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            if let ServerMsg::Response(r) = decode::<ServerMsg>(&f).unwrap() {
                seen.insert(r.id, r.result);
            }
        }
        match &seen[&7] {
            Err(e) => assert_eq!(e.code, ErrorCode::Unsupported),
            Ok(r) => panic!("{r:?}"),
        }
        assert!(matches!(seen[&8], Ok(Reply::Status(_))));
        drop(cl);
        let _ = tokio::time::timeout(Duration::from_secs(5), server).await;
    }

    /// The transport-generic entry points (Windows' named pipe) over an in-memory stream.
    #[tokio::test]
    async fn verified_stream_round_trip() {
        let (client_end, server_end) = tokio::io::duplex(64 * 1024);
        let (events, _) = broadcast::channel(16);
        let handler = Arc::new(Echo {
            locked: AtomicBool::new(true),
        });
        let server = tokio::spawn(serve_verified(
            server_end,
            (0, Some(42)),
            handler,
            events.subscribe(),
            ConnConfig::for_current_user(),
            ServeOptions::default(),
        ));
        let c = IpcClient::connect_verified(client_end, ClientKind::Cli)
            .await
            .unwrap();
        assert_eq!(c.welcome().status.state, SessionState::Locked);
        assert!(matches!(c.call(Request::Lock).await.unwrap(), Reply::Ok));
        drop(c);
        let ended = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap();
        assert!(ended.is_ok(), "{ended:?}");
    }

    #[tokio::test]
    async fn foreign_uid_refused() {
        let me = rustix::process::geteuid().as_raw();
        let cfg = ConnConfig {
            expected_uid: me.wrapping_add(1),
            ..ConnConfig::for_current_user()
        };
        let r = rig(cfg, 1);
        let e = IpcClient::connect(&r.socket, ClientKind::Desktop)
            .await
            .unwrap_err();
        assert!(
            matches!(e, ClientError::Disconnected | ClientError::Frame(_)),
            "{e:?}"
        );
        let results = r.server.await.unwrap();
        assert!(matches!(results[0], Err(ConnError::PeerUid(u)) if u == me));
    }

    async fn raw(socket: &std::path::Path) -> UnixStream {
        UnixStream::connect(socket).await.unwrap()
    }

    #[tokio::test]
    async fn version_mismatch_and_garbage() {
        use tokio::io::AsyncWriteExt;
        let r = rig(ConnConfig::for_current_user(), 3);

        // 1. Wrong protocol version → Goodbye(VersionMismatch).
        let mut s = raw(&r.socket).await;
        let hello = encode(&ClientMsg::Hello(Hello {
            protocol: PROTOCOL_VERSION + 1,
            client: ClientKind::Cli,
            client_version: "9".into(),
        }))
        .unwrap();
        s.write_all(&hello).await.unwrap();
        let p = read_frame(&mut s).await.unwrap().unwrap();
        assert!(matches!(
            decode::<ServerMsg>(&p).unwrap(),
            ServerMsg::Goodbye(IpcError {
                code: ErrorCode::VersionMismatch,
                ..
            })
        ));

        // 2. Garbage as the first frame → Goodbye(BadRequest).
        let mut s = raw(&r.socket).await;
        s.write_all(&[0, 0, 0, 3, 0xff, 0xfe, 0xfd]).await.unwrap();
        let p = read_frame(&mut s).await.unwrap().unwrap();
        assert!(matches!(
            decode::<ServerMsg>(&p).unwrap(),
            ServerMsg::Goodbye(IpcError {
                code: ErrorCode::BadRequest,
                ..
            })
        ));

        // 3. A valid session, then an oversized length prefix → connection ends.
        let mut s = raw(&r.socket).await;
        let hello = encode(&ClientMsg::Hello(Hello {
            protocol: PROTOCOL_VERSION,
            client: ClientKind::Cli,
            client_version: "0".into(),
        }))
        .unwrap();
        s.write_all(&hello).await.unwrap();
        let _welcome = read_frame(&mut s).await.unwrap().unwrap();
        s.write_all(&((MAX_FRAME_BYTES as u32) + 1).to_be_bytes())
            .await
            .unwrap();
        let p = read_frame(&mut s).await.unwrap().unwrap();
        assert!(matches!(
            decode::<ServerMsg>(&p).unwrap(),
            ServerMsg::Goodbye(_)
        ));
        assert!(read_frame(&mut s).await.unwrap().is_none());

        let results = r.server.await.unwrap();
        assert!(matches!(results[0], Err(ConnError::Handshake(_))));
        assert!(matches!(results[1], Err(ConnError::Handshake(_))));
        assert!(matches!(
            results[2],
            Err(ConnError::Frame(FrameError::TooLarge(_)))
        ));
    }
}
