//! The daemon connection: an iced [`Subscription`] that connects, forwards the daemon's events and
//! notices when the daemon goes away; plus [`Effect`], the pure description of what an `update`
//! wants done (call the daemon, navigate, copy …), which the app turns into iced `Task`s.
//!
//! Keeping `update` pure (state + message → state + effects) is what lets the screens be unit-tested
//! on the server, which has no display.

use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use iced::futures::SinkExt;
use iced::futures::channel::mpsc::Sender;
use iced::{Subscription, Task};
use pvault_native::ipc::{
    ClientError, ClientKind, ErrorCode, Event, IpcClient, Reply, Request, SecretField,
    SessionStatus,
};
use tokio::sync::broadcast::error::RecvError;

use crate::screens::Route;
use crate::widgets::Toast;

/// How often the connection asks for the status (idle-lock countdown, and the only way to notice
/// a dead daemon: [`IpcClient`] has no "closed" signal of its own).
const STATUS_POLL: Duration = Duration::from_secs(10);
/// Wait between reconnect attempts.
const RETRY: Duration = Duration::from_secs(2);

/// A shared handle to the live connection.
#[derive(Clone)]
pub struct Handle(Arc<IpcClient>);

impl fmt::Debug for Handle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Handle")
    }
}

impl Handle {
    /// Sends `request`; the answer becomes `on_reply(outcome)`.
    pub fn call<M: Send + 'static>(&self, request: Request, on_reply: OnReply<M>) -> Task<M> {
        let client = self.0.clone();
        Task::perform(
            async move {
                client
                    .call(request)
                    .await
                    .map(Arc::new)
                    .map_err(UiError::from)
            },
            on_reply,
        )
    }
}

/// What the connection reports.
#[derive(Debug, Clone)]
pub enum Conn {
    /// Connected; the session status from the handshake and the daemon's version.
    Connected(Handle, SessionStatus, String),
    /// A pushed event.
    Event(Event),
    /// A polled status.
    Status(SessionStatus),
    /// No daemon (with why). Sent once per outage; the subscription keeps retrying.
    Lost(String),
}

/// D67: the connection the daemon handed this window on its stdin (the owner connection), until
/// the connection stream takes it.
#[cfg(unix)]
static DAEMON_STREAM: std::sync::Mutex<Option<std::os::unix::net::UnixStream>> =
    std::sync::Mutex::new(None);

/// D67: this window was started by the daemon on `stream` (see `launch.rs`): the first connection
/// uses it. Once it is lost (a daemon restart) the window reconnects through the public socket as
/// an ordinary connection ("Confirm it's you" as before).
#[cfg(unix)]
pub fn set_daemon_stream(stream: std::os::unix::net::UnixStream) {
    *DAEMON_STREAM
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(stream);
}

/// D67: the daemon's stream, once.
#[cfg(unix)]
fn take_daemon_stream() -> Option<std::os::unix::net::UnixStream> {
    DAEMON_STREAM
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take()
}

/// The connection subscription. `generation` restarts it (the "Retry now" button).
pub fn connection(generation: u64) -> Subscription<Conn> {
    Subscription::run_with((generation, None, STATUS_POLL), connection_stream)
}

/// The stream behind [`connection`]: `(generation, socket override, status poll)`; the override
/// and a short poll are for tests.
fn connection_stream(
    target: &(u64, Option<PathBuf>, Duration),
) -> impl iced::futures::Stream<Item = Conn> + use<> {
    let socket = target.1.clone();
    let poll = target.2;
    iced::stream::channel(32, async move |mut out: Sender<Conn>| {
        let mut reported_lost = false;
        loop {
            #[cfg(unix)]
            let handed = take_daemon_stream().and_then(|s| {
                s.set_nonblocking(true).ok()?;
                tokio::net::UnixStream::from_std(s).ok()
            });
            #[cfg(not(unix))]
            let handed: Option<()> = None;
            let connected = match (handed, &socket) {
                #[cfg(unix)]
                (Some(s), _) => IpcClient::connect_stream(s, ClientKind::Desktop).await,
                #[cfg(not(unix))]
                (Some(()), _) => unreachable!(),
                (None, Some(p)) => IpcClient::connect(p, ClientKind::Desktop).await,
                (None, None) => IpcClient::connect_default(ClientKind::Desktop).await,
            };
            match connected {
                Ok(client) => {
                    let client = Arc::new(client);
                    let w = client.welcome().clone();
                    let mut events = client.events();
                    if out
                        .send(Conn::Connected(
                            Handle(client.clone()),
                            w.status,
                            w.daemon_version,
                        ))
                        .await
                        .is_err()
                    {
                        return;
                    }
                    let why = serve(&client, &mut events, &mut out, poll).await;
                    drop(client);
                    if out.send(Conn::Lost(why)).await.is_err() {
                        return;
                    }
                    reported_lost = true;
                }
                Err(e) => {
                    if !reported_lost {
                        if out.send(Conn::Lost(e.to_string())).await.is_err() {
                            return;
                        }
                        reported_lost = true;
                    }
                }
            }
            tokio::time::sleep(RETRY).await;
        }
    })
}

/// Forwards events and polls the status until the connection dies; returns why.
async fn serve(
    client: &IpcClient,
    events: &mut tokio::sync::broadcast::Receiver<Event>,
    out: &mut Sender<Conn>,
    poll: Duration,
) -> String {
    loop {
        let msg = match tokio::time::timeout(poll, events.recv()).await {
            Ok(Ok(ev)) => Conn::Event(ev),
            Ok(Err(RecvError::Closed)) => {
                return "the background service closed the connection".into();
            }
            // Missed events: the status poll below resynchronises.
            Ok(Err(RecvError::Lagged(_))) | Err(_) => match client.call(Request::Status).await {
                Ok(Reply::Status(s)) => Conn::Status(s),
                Ok(_) => continue,
                Err(e) => return e.to_string(),
            },
        };
        if out.send(msg).await.is_err() {
            return "the window closed".into();
        }
    }
}

// --- outcomes -----------------------------------------------------------------------------------

/// The result of a call, shareable (iced messages must be `Clone`). The reply is wiped when the
/// last clone drops (its secrets are [`SecretField`]s).
pub type Outcome = Result<Arc<Reply>, UiError>;

/// Turns an outcome into a message.
pub type OnReply<M> = Box<dyn FnOnce(Outcome) -> M + Send>;

/// An error to show. Never holds a secret (the daemon's messages don't).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiError {
    /// The daemon's code; `None` for connection failures.
    pub code: Option<ErrorCode>,
    /// For people.
    pub message: String,
    /// The server's API code, when the server refused.
    pub server_code: Option<String>,
}

impl UiError {
    /// No daemon connection.
    pub fn not_connected() -> Self {
        Self {
            code: None,
            message: "Password Vault's background service isn't running.".into(),
            server_code: None,
        }
    }

    /// An error with a code (tests, local checks).
    #[cfg(test)]
    pub fn with_code(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code: Some(code),
            message: message.into(),
            server_code: None,
        }
    }

    /// Whether the user cancelled (a prompt, a touch): usually not worth an error banner.
    pub fn is_cancel(&self) -> bool {
        self.code == Some(ErrorCode::Cancelled)
    }

    /// The sentence to show.
    pub fn text(&self) -> String {
        match self.code {
            Some(ErrorCode::WrongCredentials) => {
                "That didn't match. Check it and try again.".into()
            }
            Some(ErrorCode::MasterPasswordRequired) => {
                "The master password is required this time.".into()
            }
            Some(ErrorCode::Locked) => "The vault is locked.".into(),
            Some(ErrorCode::Network) => {
                "The server can't be reached. Is Tailscale up on this computer?".into()
            }
            Some(ErrorCode::Timeout) => "Timed out. Try again.".into(),
            Some(ErrorCode::Cancelled) => "Cancelled.".into(),
            Some(ErrorCode::Busy) => "Busy with another operation. Try again in a moment.".into(),
            Some(ErrorCode::NotImplemented) => format!("Not available yet: {}", self.message),
            // The server's code stays out of the sentence (the log has it).
            _ => self.message.clone(),
        }
    }
}

impl From<ClientError> for UiError {
    fn from(e: ClientError) -> Self {
        match e {
            ClientError::Daemon(e) => Self {
                code: Some(e.code),
                message: e.message,
                server_code: e.server_code,
            },
            other => Self {
                code: None,
                message: other.to_string(),
                server_code: None,
            },
        }
    }
}

// --- effects ------------------------------------------------------------------------------------

/// What an `update` wants done. Pure data, so tests can look at it.
// Short-lived, one at a time: `Request` (an item draft inline) is the big variant, and boxing it
// would change every match on `Effect::Call` (as `ServerMsg` in pvault-native).
#[allow(clippy::large_enum_variant)]
pub enum Effect<M> {
    /// Nothing.
    None,
    /// Call the daemon.
    Call {
        /// The request.
        request: Request,
        /// Its answer becomes this message.
        on_reply: OnReply<M>,
    },
    /// Go to another route (the app checks it against the session state).
    Navigate(Route),
    /// Open the items screen at this item.
    OpenItem(String),
    /// Open the rotation queue at this item.
    OpenRotation(String),
    /// Close the window.
    CloseWindow,
    /// Show a toast.
    Notify(Toast),
    /// Put a secret on the clipboard and clear it later (D22).
    Copy {
        /// The value.
        value: SecretField,
        /// Clear after this many seconds.
        clear_after_seconds: u32,
    },
    /// Focus a text input by its id.
    Focus(&'static str),
    /// Ask the daemon for the status now.
    RefreshStatus,
    /// Anything else (strength estimates, file writes): an iced task.
    Task(Task<M>),
    /// Several.
    Batch(Vec<Effect<M>>),
}

impl<M> fmt::Debug for Effect<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("None"),
            Self::Call { request, .. } => write!(f, "Call({})", request.name()),
            Self::Navigate(r) => write!(f, "Navigate({r:?})"),
            Self::OpenItem(id) => write!(f, "OpenItem({id})"),
            Self::OpenRotation(id) => write!(f, "OpenRotation({id})"),
            Self::CloseWindow => f.write_str("CloseWindow"),
            Self::Notify(t) => write!(f, "Notify({t:?})"),
            Self::Copy { .. } => f.write_str("Copy(..)"),
            Self::Focus(id) => write!(f, "Focus({id})"),
            Self::RefreshStatus => f.write_str("RefreshStatus"),
            Self::Task(_) => f.write_str("Task"),
            Self::Batch(v) => f.debug_list().entries(v).finish(),
        }
    }
}

impl<M: Send + 'static> Effect<M> {
    /// A daemon call.
    pub fn call(request: Request, on_reply: impl FnOnce(Outcome) -> M + Send + 'static) -> Self {
        Self::Call {
            request,
            on_reply: Box::new(on_reply),
        }
    }

    /// This effect, then `other`.
    pub fn and(self, other: Effect<M>) -> Self {
        match (self, other) {
            (Self::None, o) => o,
            (s, Self::None) => s,
            (Self::Batch(mut v), o) => {
                v.push(o);
                Self::Batch(v)
            }
            (s, o) => Self::Batch(vec![s, o]),
        }
    }

    /// Maps the message type (a screen's message into the app's).
    pub fn map<N: Send + 'static>(
        self,
        f: impl Fn(M) -> N + Clone + Send + Sync + 'static,
    ) -> Effect<N> {
        match self {
            Self::None => Effect::None,
            Self::Call { request, on_reply } => Effect::Call {
                request,
                on_reply: Box::new(move |o| f(on_reply(o))),
            },
            Self::Navigate(r) => Effect::Navigate(r),
            Self::OpenItem(id) => Effect::OpenItem(id),
            Self::OpenRotation(id) => Effect::OpenRotation(id),
            Self::CloseWindow => Effect::CloseWindow,
            Self::Notify(t) => Effect::Notify(t),
            Self::Copy {
                value,
                clear_after_seconds,
            } => Effect::Copy {
                value,
                clear_after_seconds,
            },
            Self::Focus(id) => Effect::Focus(id),
            Self::RefreshStatus => Effect::RefreshStatus,
            Self::Task(t) => Effect::Task(t.map(f)),
            Self::Batch(v) => Effect::Batch(v.into_iter().map(|e| e.map(f.clone())).collect()),
        }
    }

    /// The names of the requests this effect sends (tests).
    #[cfg(test)]
    pub fn requests(&self) -> Vec<&'static str> {
        match self {
            Self::Call { request, .. } => vec![request.name()],
            Self::Batch(v) => v.iter().flat_map(Self::requests).collect(),
            _ => Vec::new(),
        }
    }

    /// The requests themselves (tests that check payloads).
    #[cfg(test)]
    pub fn request_list(&self) -> Vec<&Request> {
        match self {
            Self::Call { request, .. } => vec![request],
            Self::Batch(v) => v.iter().flat_map(Self::request_list).collect(),
            _ => Vec::new(),
        }
    }

    /// Answers the first call with `outcome` and returns its message (tests).
    #[cfg(test)]
    pub fn answer(self, outcome: Outcome) -> Option<M> {
        match self {
            Self::Call { on_reply, .. } => Some(on_reply(outcome)),
            Self::Batch(v) => {
                let mut outcome = Some(outcome);
                for e in v {
                    if e.requests().is_empty() {
                        continue;
                    }
                    return e.answer(outcome.take()?);
                }
                None
            }
            _ => None,
        }
    }

    /// The route this effect navigates to, if any (tests).
    #[cfg(test)]
    pub fn navigation(&self) -> Option<Route> {
        match self {
            Self::Navigate(r) => Some(*r),
            Self::Batch(v) => v.iter().find_map(Self::navigation),
            _ => None,
        }
    }

    /// The effect in words, for tests that look for one that isn't a request.
    #[cfg(test)]
    pub fn has(&self, what: &str) -> bool {
        format!("{self:?}").contains(what)
    }
}

/// A successful outcome with `reply` (tests and local shortcuts).
#[cfg(test)]
pub fn ok(reply: Reply) -> Outcome {
    Ok(Arc::new(reply))
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced::futures::StreamExt;
    use pvault_native::ipc::server::{ConnConfig, Handler, PeerInfo, serve_connection};
    use pvault_native::ipc::{IpcError, SessionState};
    use tokio::sync::broadcast;

    struct Fake;

    impl Handler for Fake {
        fn status(&self) -> SessionStatus {
            SessionStatus {
                state: SessionState::Locked,
                username: Some("owner".into()),
                quick_unlock_available: false,
                idle_lock_in_seconds: None,
                mp_required_in_seconds: None,
                restore_pending: false,
                ..Default::default()
            }
        }

        async fn handle(&self, _: &PeerInfo, request: Request) -> Result<Reply, IpcError> {
            match request {
                Request::Status => Ok(Reply::Status(self.status())),
                _ => Err(IpcError::new(ErrorCode::NotImplemented, "fake")),
            }
        }
    }

    /// Against a real IPC server on a temp socket: connect, an event, a call, then the daemon
    /// going away is reported once.
    #[test]
    fn connection_stream_against_a_real_ipc_server() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let socket = dir.path().join("d.sock");
            let (events, _) = broadcast::channel(8);
            let ev = events.clone();
            let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
            let sock = socket.clone();
            // The "daemon" on its own runtime: dropping that runtime closes everything, like a
            // daemon process exiting.
            let daemon = std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                let bind_at = sock.clone();
                rt.spawn(async move {
                    let listener = tokio::net::UnixListener::bind(&bind_at).unwrap();
                    let (s, _) = listener.accept().await.unwrap();
                    let _ = serve_connection(
                        s,
                        std::sync::Arc::new(Fake),
                        ev.subscribe(),
                        ConnConfig::for_current_user(),
                    )
                    .await;
                });
                rt.block_on(async {
                    while stop_rx.try_recv().is_err() {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                });
                std::fs::remove_file(&sock).ok();
            });
            while !socket.exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let target = (0, Some(socket.clone()), Duration::from_millis(200));
            let mut stream = Box::pin(connection_stream(&target));
            let handle = match stream.next().await {
                Some(Conn::Connected(h, st, _)) => {
                    assert_eq!(st.state, SessionState::Locked);
                    h
                }
                other => panic!("{other:?}"),
            };
            events.send(Event::ItemsChanged).unwrap();
            loop {
                match stream.next().await {
                    Some(Conn::Event(Event::ItemsChanged)) => break,
                    Some(Conn::Status(_)) => continue,
                    other => panic!("{other:?}"),
                }
            }
            let err = handle.0.call(Request::Sync).await.map_err(UiError::from);
            assert_eq!(err.unwrap_err().code, Some(ErrorCode::NotImplemented));
            stop_tx.send(()).unwrap();
            daemon.join().unwrap();
            loop {
                match tokio::time::timeout(Duration::from_secs(5), stream.next()).await {
                    Ok(Some(Conn::Status(_))) => continue,
                    Ok(Some(Conn::Lost(_))) => break,
                    other => panic!("{other:?}"),
                }
            }
        });
    }

    /// The proto additions this shell relies on survive the CBOR round trip. (`encode` returns
    /// the whole frame: skip the 4-byte length.)
    #[test]
    fn proto_additions_round_trip() {
        use pvault_native::ipc::{
            ClientMsg, RequestFrame, SecretField, SecurityKeyView, ServerMsg, decode, encode,
        };
        let req = ClientMsg::Request(RequestFrame {
            id: 3,
            request: Request::RecoveryBegin {
                software_key: false,
                username: "owner".into(),
                kit: SecretField::from_str_copy("PV1-SYNTHETIC"),
                recovery_gen: 2,
                device_name: "the desktop".into(),
            },
        });
        let back: ClientMsg = decode(&encode(&req).unwrap()[4..]).unwrap();
        match back {
            ClientMsg::Request(RequestFrame {
                request:
                    Request::RecoveryBegin {
                        software_key: false,
                        recovery_gen,
                        kit,
                        ..
                    },
                ..
            }) => {
                assert_eq!(recovery_gen, 2);
                assert_eq!(kit.expose(), b"PV1-SYNTHETIC");
            }
            other => panic!("{other:?}"),
        }
        for r in [
            Request::SignOutThisDevice,
            Request::RestoreInfo,
            Request::RecoveryAbandon,
            Request::RenameDevice {
                device_id: "d".into(),
                name: "n".into(),
            },
        ] {
            let f = ClientMsg::Request(RequestFrame { id: 1, request: r });
            assert!(decode::<ClientMsg>(&encode(&f).unwrap()[4..]).is_ok());
        }
        let ev = ServerMsg::Event(Event::RecoveryChanged);
        assert!(matches!(
            decode::<ServerMsg>(&encode(&ev).unwrap()[4..]).unwrap(),
            ServerMsg::Event(Event::RecoveryChanged)
        ));
        let k = SecurityKeyView {
            id: "k".into(),
            label: "l".into(),
            fingerprint: "f".into(),
            created_ms: 1,
            model: Some("YubiKey 5".into()),
            last_used_ms: None,
            cert_level: None,
            mds_no: None,
            mds_flag: None,
        };
        let back: SecurityKeyView = decode(&encode(&k).unwrap()[4..]).unwrap();
        assert_eq!(back.model.as_deref(), Some("YubiKey 5"));
    }
}
