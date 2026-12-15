//! [`IpcClient`]: the async client the CLI and the desktop use.

use std::collections::HashMap;
#[cfg(unix)]
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio::sync::{broadcast, oneshot, watch};
use tokio::task::JoinHandle;

use super::frame::{FrameError, decode, encode, peek_response_id, read_frame, write_frame};
use super::{
    ClientKind, ClientMsg, ErrorCode, Event, Hello, IpcError, PROTOCOL_VERSION, Reply, Request,
    RequestFrame, ResponseFrame, ServerMsg, Welcome,
};
use crate::paths::PathError;
#[cfg(unix)]
use crate::paths::Paths;

/// How long the daemon has to answer the handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
/// Events buffered per subscriber before it lags.
const EVENT_BUFFER: usize = 64;
/// How often an idle connection sends a `Status` keepalive (the daemon closes connections that
/// stay silent for [`super::server::IDLE_TIMEOUT`]).
const KEEPALIVE: Duration = Duration::from_secs(120);
/// The request id of keepalives (real calls start at 1); their answers are dropped.
const KEEPALIVE_ID: u64 = 0;

/// Why a call failed.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// The runtime dir is missing or unsafe.
    #[error("{0}")]
    Paths(#[from] PathError),
    /// No daemon (socket missing or refused).
    #[error("cannot connect to pvault-daemon: {0}")]
    Connect(std::io::Error),
    /// The socket's owner isn't us.
    #[error("pvault-daemon socket is served by uid {0}, not by us; refusing")]
    PeerUid(u32),
    /// The handshake failed.
    #[error("pvault-daemon handshake failed: {0}")]
    Handshake(String),
    /// Different protocol versions.
    #[error("pvault-daemon speaks a different protocol version: {0}")]
    VersionMismatch(String),
    /// Framing failure.
    #[error("{0}")]
    Frame(#[from] FrameError),
    /// The connection is gone.
    #[error("pvault-daemon disconnected")]
    Disconnected,
    /// The daemon answered with an error.
    #[error("{0}")]
    Daemon(IpcError),
}

/// The write half of the connection: a unix socket's on Linux, a named pipe's on Windows.
type Writer = Box<dyn AsyncWrite + Send + Unpin>;

/// Waiting calls; `None` once the connection is gone (so a late call can't wait forever).
type Pending = Arc<Mutex<Option<HashMap<u64, oneshot::Sender<Result<Reply, IpcError>>>>>>;

/// A connection to the daemon. Requests may be sent concurrently from clones of an `Arc` of it.
pub struct IpcClient {
    writer: Arc<tokio::sync::Mutex<Writer>>,
    pending: Pending,
    next_id: AtomicU64,
    events: broadcast::Sender<Event>,
    /// Subscribed before the reader starts: the first [`IpcClient::events`] gets every event since
    /// the handshake (a daemon can push one at once, e.g. the overlay's first prompt).
    first_events: Mutex<Option<broadcast::Receiver<Event>>>,
    welcome: Welcome,
    /// `true` once the connection is gone.
    closed: watch::Receiver<bool>,
    reader: JoinHandle<()>,
    keepalive: JoinHandle<()>,
}

impl std::fmt::Debug for IpcClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IpcClient")
            .field("welcome", &self.welcome)
            .finish_non_exhaustive()
    }
}

impl Drop for IpcClient {
    fn drop(&mut self) {
        self.reader.abort();
        self.keepalive.abort();
    }
}

impl IpcClient {
    /// Connects to the daemon at the default path (`$XDG_RUNTIME_DIR/pvault/daemon.sock`).
    #[cfg(unix)]
    pub async fn connect_default(kind: ClientKind) -> Result<Self, ClientError> {
        let paths = Paths::from_env()?;
        paths.check_runtime_dir()?;
        Self::connect(&paths.socket(), kind).await
    }

    /// Connects to the daemon's named pipe `pipe` (a `\\.\pipe\…` name; `--socket` overrides
    /// and tests): `pvault-win` checks the server process runs as our user SID.
    #[cfg(windows)]
    pub async fn connect(pipe: &std::path::Path, kind: ClientKind) -> Result<Self, ClientError> {
        let name = pipe
            .to_str()
            .ok_or_else(|| ClientError::Connect(std::io::Error::other("pipe name is not UTF-8")))?;
        let pipe = pvault_win::pipe::connect_to(name)
            .await
            .map_err(ClientError::Connect)?;
        Self::connect_verified(pipe, kind).await
    }

    /// Connects to `pvault-winsvc` over this user's named pipe: `pvault-win` checks that the
    /// pipe's server process runs as our own user SID (the Windows analog of the uid check).
    #[cfg(windows)]
    pub async fn connect_default(kind: ClientKind) -> Result<Self, ClientError> {
        let pipe = pvault_win::pipe::connect()
            .await
            .map_err(ClientError::Connect)?;
        Self::connect_verified(pipe, kind).await
    }

    /// Connects to the daemon at `socket`: checks the daemon's uid, then the handshake.
    #[cfg(unix)]
    pub async fn connect(socket: &Path, kind: ClientKind) -> Result<Self, ClientError> {
        let stream = UnixStream::connect(socket)
            .await
            .map_err(ClientError::Connect)?;
        Self::connect_stream(stream, kind).await
    }

    /// The handshake on an already connected stream: the end of a socket pair the daemon handed
    /// this process (the prompt overlay gets one on its stdin). The peer's uid is checked the same.
    #[cfg(unix)]
    pub async fn connect_stream(stream: UnixStream, kind: ClientKind) -> Result<Self, ClientError> {
        let uid = stream.peer_cred().map_err(ClientError::Connect)?.uid();
        if uid != rustix::process::geteuid().as_raw() {
            return Err(ClientError::PeerUid(uid));
        }
        let (rd, wr) = stream.into_split();
        Self::handshake(rd, Box::new(wr), kind).await
    }

    /// The handshake on a stream whose server end the caller has **already verified** (on
    /// Windows: a named pipe whose server process runs as our user SID, checked by `pvault-win`).
    /// Transport-generic: no peer check of its own.
    pub async fn connect_verified<S>(stream: S, kind: ClientKind) -> Result<Self, ClientError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (rd, wr) = tokio::io::split(stream);
        Self::handshake(rd, Box::new(wr), kind).await
    }

    /// Hello / Welcome, then the reader and keepalive tasks.
    async fn handshake<R>(mut rd: R, mut wr: Writer, kind: ClientKind) -> Result<Self, ClientError>
    where
        R: AsyncRead + Unpin + Send + 'static,
    {
        let hello = encode(&ClientMsg::Hello(Hello {
            protocol: PROTOCOL_VERSION,
            client: kind,
            client_version: crate::VERSION.into(),
        }))?;
        write_frame(&mut wr, &hello).await?;
        let first = tokio::time::timeout(HANDSHAKE_TIMEOUT, read_frame(&mut rd))
            .await
            .map_err(|_| ClientError::Handshake("timed out".into()))??
            .ok_or(ClientError::Disconnected)?;
        let welcome = match decode::<ServerMsg>(&first)? {
            ServerMsg::Welcome(w) if w.protocol == PROTOCOL_VERSION => w,
            ServerMsg::Welcome(w) => {
                return Err(ClientError::VersionMismatch(format!(
                    "daemon {}, client {PROTOCOL_VERSION}",
                    w.protocol
                )));
            }
            ServerMsg::Goodbye(e) if e.code == ErrorCode::VersionMismatch => {
                return Err(ClientError::VersionMismatch(e.message));
            }
            ServerMsg::Goodbye(e) => return Err(ClientError::Handshake(e.to_string())),
            _ => return Err(ClientError::Handshake("unexpected first message".into())),
        };
        let pending: Pending = Arc::new(Mutex::new(Some(HashMap::new())));
        let (events, first_events) = broadcast::channel(EVENT_BUFFER);
        let (closed_tx, closed) = watch::channel(false);
        let (p, ev) = (pending.clone(), events.clone());
        let reader = tokio::spawn(async move {
            read_loop(rd, p, ev).await;
            let _ = closed_tx.send(true);
        });
        let writer = Arc::new(tokio::sync::Mutex::new(wr));
        let keepalive = tokio::spawn(keepalive(writer.clone()));
        Ok(Self {
            writer,
            keepalive,
            pending,
            next_id: AtomicU64::new(1),
            events,
            first_events: Mutex::new(Some(first_events)),
            welcome,
            closed,
            reader,
        })
    }

    /// The daemon's handshake answer (version, session status at connect time).
    pub fn welcome(&self) -> &Welcome {
        &self.welcome
    }

    /// Resolves once the connection is gone (the daemon closed it or went away). The event
    /// subscriptions don't end on their own (this client keeps their sender).
    pub fn closed(&self) -> impl std::future::Future<Output = ()> + Send + 'static {
        let mut rx = self.closed.clone();
        async move {
            let _ = rx.wait_for(|c| *c).await;
        }
    }

    /// A subscription to the daemon's events. The first call gets every event since the handshake
    /// (none is lost between [`connect`](Self::connect) returning and this call: the reader runs
    /// on its own task and an event can come at once); later calls get events from now on.
    pub fn events(&self) -> broadcast::Receiver<Event> {
        self.first_events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .unwrap_or_else(|| self.events.subscribe())
    }

    /// Sends `request` and waits for its answer. No timeout of its own: some requests wait for the
    /// user (a key touch); wrap the call if you need one.
    pub async fn call(&self, request: Request) -> Result<Reply, ClientError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let frame = encode(&ClientMsg::Request(RequestFrame { id, request }))?;
        let (tx, rx) = oneshot::channel();
        match lock(&self.pending).as_mut() {
            Some(p) => p.insert(id, tx),
            None => return Err(ClientError::Disconnected),
        };
        let sent = {
            let mut w = self.writer.lock().await;
            write_frame(&mut *w, &frame).await
        };
        drop(frame);
        if let Err(e) = sent {
            if let Some(p) = lock(&self.pending).as_mut() {
                p.remove(&id);
            }
            return Err(e.into());
        }
        match rx.await {
            Ok(Ok(reply)) => Ok(reply),
            Ok(Err(e)) => Err(ClientError::Daemon(e)),
            Err(_) => Err(ClientError::Disconnected),
        }
    }
}

/// Start at logon, as [`Reply::Autostart`] reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AutostartState {
    /// Whether the daemon can turn it on and off (false on Linux and from an older daemon).
    pub supported: bool,
    /// Whether it is on.
    pub on: bool,
}

impl IpcClient {
    /// [`Request::GetAutostart`]. An older daemon (which answers [`ErrorCode::Unsupported`])
    /// reads as `supported: false`.
    pub async fn get_autostart(&self) -> Result<AutostartState, ClientError> {
        match self.call(Request::GetAutostart).await {
            Ok(r) => autostart_reply(r),
            Err(ClientError::Daemon(e)) if e.code == ErrorCode::Unsupported => Ok(AutostartState {
                supported: false,
                on: false,
            }),
            Err(e) => Err(e),
        }
    }

    /// [`Request::SetAutostart`] (owner connection only); the state after the change.
    pub async fn set_autostart(&self, on: bool) -> Result<AutostartState, ClientError> {
        autostart_reply(self.call(Request::SetAutostart { on }).await?)
    }
}

#[cfg(test)]
pub(super) fn tests_autostart_reply(reply: Reply) -> Result<AutostartState, ClientError> {
    autostart_reply(reply)
}

fn autostart_reply(reply: Reply) -> Result<AutostartState, ClientError> {
    match reply {
        Reply::Autostart { supported, on } => Ok(AutostartState { supported, on }),
        _ => Err(ClientError::Daemon(IpcError::new(
            ErrorCode::Internal,
            "unexpected reply to an autostart request",
        ))),
    }
}

/// Sends a `Status` now and then, so the daemon's idle timeout doesn't close a quiet UI.
async fn keepalive(writer: Arc<tokio::sync::Mutex<Writer>>) {
    let mut t = tokio::time::interval(KEEPALIVE);
    t.tick().await;
    loop {
        t.tick().await;
        let Ok(frame) = encode(&ClientMsg::Request(RequestFrame {
            id: KEEPALIVE_ID,
            request: Request::Status,
        })) else {
            return;
        };
        if write_frame(&mut *writer.lock().await, &frame)
            .await
            .is_err()
        {
            return;
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

async fn read_loop<R: AsyncRead + Unpin>(
    mut rd: R,
    pending: Pending,
    events: broadcast::Sender<Event>,
) {
    loop {
        let payload = match read_frame(&mut rd).await {
            Ok(Some(p)) => p,
            Ok(None) => break,
            Err(e) => {
                tracing::debug!(error = %e, "ipc read failed");
                break;
            }
        };
        match decode::<ServerMsg>(&payload) {
            Ok(ServerMsg::Response(ResponseFrame { id, result })) => {
                if let Some(tx) = take(&pending, id) {
                    let _ = tx.send(result);
                }
            }
            Ok(ServerMsg::Event(ev)) => {
                let _ = events.send(ev);
            }
            Ok(ServerMsg::Goodbye(e)) => {
                tracing::debug!(code = ?e.code, "daemon closed the connection");
                break;
            }
            Ok(ServerMsg::Welcome(_)) => {
                tracing::debug!("unexpected second welcome; closing");
                break;
            }
            Err(_) => {
                // A reply or event from a newer daemon: fail that one request, skip an event.
                if let Some(id) = peek_response_id(&payload)
                    && let Some(tx) = take(&pending, id)
                {
                    let _ = tx.send(Err(IpcError::new(
                        ErrorCode::Unsupported,
                        "the daemon answered with a reply this client doesn't know",
                    )));
                }
            }
        }
    }
    // Wake every waiter (their senders drop, so `call` sees `Disconnected`) and refuse new ones.
    lock(&pending).take();
}

fn take(pending: &Pending, id: u64) -> Option<oneshot::Sender<Result<Reply, IpcError>>> {
    lock(pending).as_mut().and_then(|p| p.remove(&id))
}
