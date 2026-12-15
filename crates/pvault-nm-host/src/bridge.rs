//! The bridge: browser messages in, daemon IPC out, daemon events pushed back.
//!
//! Protocol 1 is answered here (status, lock, events). Protocol 2 (D65) is relayed: every message
//! after the hello goes to the daemon as [`Request::NmMessage`] exactly as the browser sent it, and
//! the daemon's JSON answer comes back unchanged. The host holds no keys and reads only `type`,
//! `id` (and a `pair_pending`'s `pairing_id`); it logs no bodies. Relayed requests run
//! concurrently (a fill may wait for a master-password prompt), at most [`MAX_RELAYED`] at once.

use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use pvault_native::ipc::{
    ClientError, ClientKind, ErrorCode, Event, IpcClient, IpcError, LockReason, Reply, Request,
    SecretField, SessionState,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Semaphore, broadcast, mpsc};
use zeroize::Zeroizing;

use crate::config::HostConfig;
use crate::frame::{FrameError, MAX_OUT, read_message, write_message};

/// The first protocol version (status, lock, lock-follow events).
pub const NM_PROTOCOL: u64 = 1;
/// The paired protocol (D65), relayed to the daemon.
pub const NM_PROTOCOL_V2: u64 = 2;

/// Request names of the old Phase 4 plan that protocol 1 answers `not_implemented` (protocol 2
/// replaces them).
pub const PHASE4_REQUESTS: &[&str] = &[
    "pair",
    "pair_confirm",
    "authenticate",
    "unlock",
    "match",
    "fill",
    "save",
    "generate",
    "otp",
    "passkey_get",
    "passkey_create",
];

/// Relayed requests in flight at once; more are answered `busy`.
pub const MAX_RELAYED: usize = 8;
/// Garbage messages in a row before the host gives up.
const MAX_BAD_IN_A_ROW: u32 = 8;
/// Minimum time between two connection attempts to the daemon.
const RECONNECT_EVERY: Duration = Duration::from_secs(1);
/// How often a connected host checks that the daemon is still there. The IPC client's event
/// stream doesn't end when the daemon goes away, so a cheap `Status` call (not user activity, so
/// it never holds off the idle lock) is the liveness signal.
pub const LIVENESS_EVERY: Duration = Duration::from_secs(5);
/// A daemon that doesn't answer `Status` within this counts as gone.
const LIVENESS_TIMEOUT: Duration = Duration::from_secs(2);

/// How the host reaches the daemon.
pub trait Connector: Send + Sync {
    /// Connects and handshakes.
    fn connect(&self) -> impl Future<Output = Result<IpcClient, ClientError>> + Send;
}

/// The daemon at its default socket.
#[derive(Debug, Default)]
pub struct DefaultConnector;

impl Connector for DefaultConnector {
    async fn connect(&self) -> Result<IpcClient, ClientError> {
        IpcClient::connect_default(ClientKind::NativeMessaging).await
    }
}

/// The daemon at a given socket (tests, dev).
#[derive(Debug)]
pub struct SocketConnector(pub PathBuf);

impl Connector for SocketConnector {
    async fn connect(&self) -> Result<IpcClient, ClientError> {
        IpcClient::connect(&self.0, ClientKind::NativeMessaging).await
    }
}

/// Why the bridge stopped (the browser sees the host exit).
#[derive(Debug, thiserror::Error)]
pub enum BridgeError {
    /// The origin isn't allowed.
    #[error("origin not allowed")]
    OriginNotAllowed,
    /// No or bad hello.
    #[error("handshake: {0}")]
    Handshake(&'static str),
    /// Too much garbage.
    #[error("too many malformed messages")]
    Garbage,
    /// Framing / I/O.
    #[error("{0}")]
    Frame(#[from] FrameError),
}

struct Daemon {
    client: Arc<IpcClient>,
    events: broadcast::Receiver<Event>,
}

/// What a relay task hands back to the writer.
enum Relayed {
    /// A JSON message for the browser.
    Message(Zeroizing<Vec<u8>>),
    /// The daemon went away while relaying: the bridge drops its connection.
    Lost(Zeroizing<Vec<u8>>),
}

struct Bridge<'a, C: Connector> {
    connector: &'a C,
    daemon: Option<Daemon>,
    last_attempt: Option<Instant>,
    /// The hello's protocol.
    protocol: u64,
    /// D72: the daemon's last `paste_seq`, and a `pastes_changed` still to send.
    paste_seq: Option<u64>,
    pending: Option<Value>,
    relayed: mpsc::Sender<Relayed>,
    slots: Arc<Semaphore>,
}

/// `Locked` → `locked`, `LockedPendingMp` → `locked_pending_mp`.
fn snake(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 4);
    for (i, c) in name.chars().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

fn state_name(s: SessionState) -> String {
    snake(&format!("{s:?}"))
}

fn reason_name(r: LockReason) -> String {
    snake(&format!("{r:?}"))
}

fn error_msg(id: &Value, code: &str, message: &str) -> Value {
    json!({ "type": "error", "id": id, "code": code, "message": message })
}

fn daemon_error(id: &Value, e: &IpcError) -> Value {
    error_msg(id, &snake(&format!("{:?}", e.code)), &e.message)
}

fn to_bytes(v: &Value) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(serde_json::to_vec(v).unwrap_or_default())
}

/// The daemon doesn't know [`Request::NmMessage`]: it speaks protocol 1 only.
fn is_v1_daemon(e: &ClientError) -> bool {
    matches!(e, ClientError::Daemon(e) if matches!(e.code, ErrorCode::Unsupported | ErrorCode::NotImplemented))
}

/// Sends one message to the daemon and returns its JSON answer.
async fn relay_once(client: &IpcClient, raw: &[u8]) -> Result<Zeroizing<Vec<u8>>, ClientError> {
    match client
        .call(Request::NmMessage {
            message: SecretField::from_slice(raw),
        })
        .await?
    {
        Reply::NmMessage { message } => Ok(Zeroizing::new(message.expose().to_vec())),
        _ => Err(ClientError::Daemon(IpcError::new(
            ErrorCode::Internal,
            "unexpected reply",
        ))),
    }
}

/// `type`, `id`, a hello's `protocol` and a `pair_pending`'s `pairing_id`; every other field is
/// skipped unread.
#[derive(Deserialize)]
struct Head {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    id: Value,
    #[serde(default)]
    protocol: Option<Value>,
    #[serde(default)]
    pairing_id: Option<String>,
}

impl<C: Connector> Bridge<'_, C> {
    /// Connects if not connected (at most once a second).
    async fn ensure(&mut self) -> Option<Arc<IpcClient>> {
        if let Some(d) = &self.daemon {
            return Some(d.client.clone());
        }
        if self
            .last_attempt
            .is_some_and(|t| t.elapsed() < RECONNECT_EVERY)
        {
            return None;
        }
        self.last_attempt = Some(Instant::now());
        match self.connector.connect().await {
            Ok(c) => {
                let events = c.events();
                let client = Arc::new(c);
                self.daemon = Some(Daemon {
                    client: client.clone(),
                    events,
                });
                Some(client)
            }
            Err(e) => {
                eprintln!("pvault-nm-host: daemon unavailable: {e}");
                None
            }
        }
    }

    async fn state(&mut self) -> String {
        let Some(c) = self.ensure().await else {
            return "daemon_unavailable".into();
        };
        match c.call(Request::Status).await {
            Ok(Reply::Status(s)) => state_name(s.state),
            Ok(_) => "unknown".into(),
            Err(_) => {
                self.daemon = None;
                "daemon_unavailable".into()
            }
        }
    }

    /// Protocol 1.
    async fn handle(&mut self, id: &Value, kind: &str) -> Value {
        match kind {
            "status" => {
                let state = self.state().await;
                json!({ "type": "status", "id": id, "state": state })
            }
            "lock" => {
                let Some(c) = self.ensure().await else {
                    // Nothing to lock: no daemon means no unlocked session.
                    return json!({ "type": "ok", "id": id });
                };
                match c.call(Request::Lock).await {
                    Ok(_) => json!({ "type": "ok", "id": id }),
                    Err(ClientError::Daemon(e)) => daemon_error(id, &e),
                    Err(e) => {
                        self.daemon = None;
                        error_msg(id, "daemon_unavailable", &e.to_string())
                    }
                }
            }
            "hello" => error_msg(id, "bad_request", "hello was already sent"),
            k if PHASE4_REQUESTS.contains(&k) => error_msg(
                id,
                "not_implemented",
                "protocol 1 has no paired requests: say hello with protocol 2 (D65)",
            ),
            _ => error_msg(id, "unsupported", "unknown request type"),
        }
    }

    /// Protocol 2: relays `raw` in its own task. `Some`: answered here at once (busy, no
    /// daemon, a second hello).
    async fn relay(&mut self, id: &Value, kind: &str, raw: Zeroizing<Vec<u8>>) -> Option<Value> {
        if kind == "hello" {
            return Some(error_msg(id, "bad_request", "hello was already sent"));
        }
        if kind == "pair_wait" {
            // The host's own follow-up to `pair_pending`; never from the extension.
            return Some(error_msg(id, "unsupported", "unknown request type"));
        }
        let Some(client) = self.ensure().await else {
            return Some(error_msg(
                id,
                "daemon_unavailable",
                "the daemon is not running",
            ));
        };
        let Ok(permit) = self.slots.clone().try_acquire_owned() else {
            return Some(error_msg(id, "busy", "too many requests in flight"));
        };
        let tx = self.relayed.clone();
        let id = id.clone();
        tokio::spawn(async move {
            let lost = |e: ClientError| {
                Relayed::Lost(to_bytes(&error_msg(
                    &id,
                    "daemon_unavailable",
                    &e.to_string(),
                )))
            };
            let answer = match relay_once(&client, &raw).await {
                Ok(a) => a,
                Err(ClientError::Daemon(e)) => {
                    let _ = tx
                        .send(Relayed::Message(to_bytes(&daemon_error(&id, &e))))
                        .await;
                    return;
                }
                Err(e) => {
                    let _ = tx.send(lost(e)).await;
                    return;
                }
            };
            drop(raw);
            // A pending pairing: its decision follows under the same id (the host asks for it).
            let pending = serde_json::from_slice::<Head>(&answer)
                .ok()
                .filter(|h| h.kind == "pair_pending")
                .and_then(|h| h.pairing_id);
            if tx.send(Relayed::Message(answer)).await.is_err() {
                return;
            }
            if let Some(pairing_id) = pending {
                let wait =
                    to_bytes(&json!({ "type": "pair_wait", "id": id, "pairing_id": pairing_id }));
                let r = match relay_once(&client, &wait).await {
                    Ok(a) => Relayed::Message(a),
                    Err(ClientError::Daemon(e)) => {
                        Relayed::Message(to_bytes(&daemon_error(&id, &e)))
                    }
                    Err(e) => lost(e),
                };
                let _ = tx.send(r).await;
            }
            drop(permit);
        });
        None
    }

    /// The next daemon event worth forwarding; pending forever without a daemon.
    async fn next_event(&mut self) -> Option<Value> {
        let v2 = self.protocol == NM_PROTOCOL_V2;
        if let Some(p) = self.pending.take() {
            return Some(p);
        }
        let Some(d) = self.daemon.as_mut() else {
            return std::future::pending().await;
        };
        let mut tick = tokio::time::interval(LIVENESS_EVERY);
        tick.tick().await; // the first tick is immediate
        loop {
            let ev = tokio::select! {
                ev = d.events.recv() => ev,
                _ = tick.tick() => {
                    match tokio::time::timeout(LIVENESS_TIMEOUT, d.client.call(Request::Status)).await {
                        // Gone, or not answering: either way the session can't be trusted.
                        Err(_) | Ok(Err(ClientError::Disconnected | ClientError::Frame(_))) => {
                            Err(broadcast::error::RecvError::Closed)
                        }
                        Ok(_) => continue,
                    }
                }
            };
            match ev {
                Ok(Event::Locked { reason }) => {
                    return Some(
                        json!({ "type": "event", "event": "locked", "reason": reason_name(reason) }),
                    );
                }
                Ok(Event::Unlocked) => {
                    return Some(json!({ "type": "event", "event": "unlocked" }));
                }
                Ok(Event::StateChanged(s)) => {
                    // D72: the paste list changed (`paste_seq` moved): `pastes_changed`, no
                    // payload, after the state.
                    if v2 && s.paste_seq.is_some() && s.paste_seq != self.paste_seq {
                        let first = self.paste_seq.is_none();
                        self.paste_seq = s.paste_seq;
                        if !first {
                            self.pending =
                                Some(json!({ "type": "event", "event": "pastes_changed" }));
                        }
                    }
                    return Some(
                        json!({ "type": "event", "event": "state", "state": state_name(s.state) }),
                    );
                }
                // Sent to this connection only; the daemon closes it right after.
                Ok(Event::PairingRemoved { .. }) if v2 => {
                    return Some(json!({ "type": "event", "event": "pairing_removed" }));
                }
                // Phase 6: the desktop's "Open" (sent to this connection only); no payload.
                Ok(Event::RotationOpen { .. }) if v2 => {
                    return Some(json!({ "type": "event", "event": "rotation_open" }));
                }
                // Prompts, item changes, …: nothing the extension acts on.
                Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(broadcast::error::RecvError::Closed) => {
                    self.daemon = None;
                    // The extension treats this like "locked" (TM-R47: its session must not
                    // outlive the daemon's). In protocol 2 the next daemon connection is
                    // unauthenticated: the extension authenticates again.
                    return Some(json!({ "type": "event", "event": "daemon_unavailable" }));
                }
            }
        }
    }
}

/// Parses a message's head: an object with a string `type` and an optional `id` (echoed back).
fn parse(raw: &[u8]) -> Option<Head> {
    let h: Head = serde_json::from_slice(raw).ok()?;
    if !(h.id.is_null() || h.id.is_u64() || h.id.is_string()) {
        return None;
    }
    Some(h)
}

async fn send<W: AsyncWrite + Unpin>(w: &mut W, v: &Value) -> Result<(), FrameError> {
    send_raw(w, &to_bytes(v)).await
}

/// Sends a JSON message; one over the browser's 1 MiB limit becomes a `too_large` error instead,
/// so a huge answer doesn't end the connection.
async fn send_raw<W: AsyncWrite + Unpin>(w: &mut W, bytes: &[u8]) -> Result<(), FrameError> {
    if bytes.len() > MAX_OUT {
        let id = serde_json::from_slice::<Head>(bytes)
            .map(|h| h.id)
            .unwrap_or(Value::Null);
        let e = to_bytes(&error_msg(&id, "too_large", "the answer is over 1 MiB"));
        return write_message(w, &e).await;
    }
    write_message(w, bytes).await
}

fn unavailable_welcome(id: &Value) -> Value {
    json!({
        "type": "welcome",
        "id": id,
        "protocol": NM_PROTOCOL_V2,
        "host_version": pvault_native::VERSION,
        "state": "daemon_unavailable",
        "daemon_key": null,
    })
}

/// Serves one browser connection until the browser closes it (`Ok`) or something is wrong.
pub async fn serve<R, W, C>(
    mut input: R,
    mut output: W,
    origin: &str,
    config: &HostConfig,
    connector: &C,
) -> Result<(), BridgeError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    C: Connector,
{
    if !config.allows_origin(origin) {
        send(
            &mut output,
            &error_msg(
                &Value::Null,
                "origin_not_allowed",
                "this extension is not allowed",
            ),
        )
        .await?;
        return Err(BridgeError::OriginNotAllowed);
    }

    // Handshake: the first message must be a hello with a protocol version we speak.
    let Some(first) = read_message(&mut input).await? else {
        return Ok(());
    };
    let first = Zeroizing::new(first);
    let Some(head) = parse(&first) else {
        send(
            &mut output,
            &error_msg(&Value::Null, "bad_request", "expected hello"),
        )
        .await?;
        return Err(BridgeError::Handshake("malformed first message"));
    };
    let id = head.id.clone();
    if head.kind != "hello" {
        send(
            &mut output,
            &error_msg(&id, "hello_required", "send hello first"),
        )
        .await?;
        return Err(BridgeError::Handshake("first message is not hello"));
    }
    let protocol = head.protocol.as_ref().and_then(Value::as_u64);
    let mismatch = error_msg(
        &id,
        "version_mismatch",
        &format!("host speaks protocols {NM_PROTOCOL} and {NM_PROTOCOL_V2}"),
    );
    let (tx, mut rx) = mpsc::channel::<Relayed>(MAX_RELAYED * 2);
    let mut b = Bridge {
        connector,
        daemon: None,
        last_attempt: None,
        protocol: protocol.unwrap_or(0),
        paste_seq: None,
        pending: None,
        relayed: tx,
        slots: Arc::new(Semaphore::new(MAX_RELAYED)),
    };
    match protocol {
        Some(NM_PROTOCOL) => {
            let state = b.state().await;
            send(
                &mut output,
                &json!({
                    "type": "welcome",
                    "id": id,
                    "protocol": NM_PROTOCOL,
                    "host_version": pvault_native::VERSION,
                    "state": state,
                }),
            )
            .await?;
        }
        Some(NM_PROTOCOL_V2) => {
            // The daemon answers the hello itself (its key, its state).
            let welcome = match b.ensure().await {
                // No daemon: nothing to pair or authenticate with; the extension reconnects.
                None => unavailable_welcome(&id),
                Some(client) => match relay_once(&client, &first).await {
                    Ok(answer) => {
                        let mut v: Value = serde_json::from_slice(&answer).unwrap_or(Value::Null);
                        if v["type"] != "welcome" {
                            send(&mut output, &v).await?;
                            return Err(BridgeError::Handshake("the daemon refused the hello"));
                        }
                        v["host_version"] = json!(pvault_native::VERSION);
                        v
                    }
                    Err(e) if is_v1_daemon(&e) => {
                        send(&mut output, &mismatch).await?;
                        return Err(BridgeError::Handshake("the daemon speaks protocol 1 only"));
                    }
                    Err(_) => {
                        b.daemon = None;
                        unavailable_welcome(&id)
                    }
                },
            };
            send(&mut output, &welcome).await?;
        }
        _ => {
            send(&mut output, &mismatch).await?;
            return Err(BridgeError::Handshake("protocol version mismatch"));
        }
    }
    drop(first);

    let mut bad = 0u32;
    loop {
        tokio::select! {
            m = read_message(&mut input) => {
                let Some(raw) = m? else { return Ok(()) };
                let raw = Zeroizing::new(raw);
                let reply = match parse(&raw) {
                    Some(h) => {
                        bad = 0;
                        if b.protocol == NM_PROTOCOL_V2 {
                            b.relay(&h.id, &h.kind, raw).await
                        } else {
                            Some(b.handle(&h.id, &h.kind).await)
                        }
                    }
                    None => {
                        bad += 1;
                        if bad >= MAX_BAD_IN_A_ROW {
                            return Err(BridgeError::Garbage);
                        }
                        Some(error_msg(&Value::Null, "bad_request", "expected a JSON object with a string \"type\""))
                    }
                };
                if let Some(reply) = reply {
                    send(&mut output, &reply).await?;
                }
            }
            Some(r) = rx.recv() => {
                let bytes = match r {
                    Relayed::Message(m) => m,
                    Relayed::Lost(m) => {
                        b.daemon = None;
                        m
                    }
                };
                send_raw(&mut output, &bytes).await?;
            }
            ev = b.next_event() => {
                if let Some(ev) = ev {
                    send(&mut output, &ev).await?;
                }
            }
        }
    }
}

/// Error code names as the extension sees them.
pub fn error_code_name(code: ErrorCode) -> String {
    snake(&format!("{code:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(
            state_name(SessionState::LockedPendingMp),
            "locked_pending_mp"
        );
        assert_eq!(state_name(SessionState::NoAccount), "no_account");
        assert_eq!(reason_name(LockReason::ScreenLocked), "screen_locked");
        assert_eq!(
            error_code_name(ErrorCode::MasterPasswordRequired),
            "master_password_required"
        );
    }

    #[test]
    fn parse_rules() {
        assert!(parse(br#"{"type":"status","id":3}"#).is_some());
        assert!(parse(br#"{"type":"status","id":"a"}"#).is_some());
        assert!(parse(br#"{"type":"status"}"#).is_some());
        assert!(parse(br#"{"type":"status","id":-1}"#).is_none());
        assert!(parse(br#"{"type":7}"#).is_none());
        assert!(parse(br#"[1,2]"#).is_none());
        assert!(parse(b"\xff\xfe").is_none());
    }
}
