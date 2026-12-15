//! The paste socket (`GET /v1/ws`, api.md §18.5–§18.6, D72 P3): a WebSocket over the same pinned
//! connection as every HTTPS request. Feature `ws`.
//!
//! - **Production** ([`HttpsTransport::connect_paste_socket`]): the transport's own connector, so
//!   the socket goes to the compiled-in tailnet addresses, bound to `tailscale0` (Windows: the
//!   Tailscale source address), with TLS SNI, certificate and `Host` all `vault.example.com`
//!   (CR-7, TM-R34). DNS is never consulted.
//! - **Development** ([`UnixTransport::connect_paste_socket`]): a local server's `server.sock`,
//!   with the dev transport's `X-Pvault-Peer`.
//!
//! No `Origin` header (native clients send none, api §18.5 step 3), no token in the URL or headers:
//! the caller sends `{"t":"auth",…}` as the first message ([`PasteSocket::send_text`]). The socket
//! carries nudges only. Frames above [`MAX_SERVER_MESSAGE`] end it. What tungstenite and rustls copy
//! internally (the auth message in a frame buffer) is outside our reach, as for hyper (P3A-8).

use std::future::poll_fn;
use std::pin::Pin;
use std::time::Duration;

use futures_core::Stream;
use futures_sink::Sink;
use pvault_core::client::TransportError;
use pvault_core::paste::ws::WS_PATH;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};

use super::{HttpsTransport, UnixTransport};

/// Largest server message accepted (they are a few dozen bytes: `{"t":"paste","seq":N}`).
pub const MAX_SERVER_MESSAGE: usize = 4 * 1024;
/// The whole connect (TCP, TLS, upgrade) must finish in this long.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// A send must finish in this long.
const SEND_TIMEOUT: Duration = Duration::from_secs(10);

/// What the socket runs over.
pub trait SocketIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> SocketIo for T {}

/// What [`PasteSocket::recv`] got.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SocketEvent {
    /// A text message (parse it with [`pvault_core::paste::parse_ws_message`]).
    Text(String),
    /// The socket ended: the server's close code, if it sent one (`1013`, `4401`, `4403`, …).
    Closed(Option<u16>),
    /// Any other frame (a ping, already answered): the socket is alive (review M5: the daemon's
    /// read deadline counts from the last frame of any kind).
    Alive,
}

/// An open paste socket. Pings are answered while [`recv`](Self::recv) runs.
pub struct PasteSocket {
    ws: WebSocketStream<Box<dyn SocketIo>>,
}

impl std::fmt::Debug for PasteSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PasteSocket")
    }
}

fn config() -> WebSocketConfig {
    WebSocketConfig::default()
        .read_buffer_size(MAX_SERVER_MESSAGE)
        .write_buffer_size(MAX_SERVER_MESSAGE)
        .max_write_buffer_size(4 * MAX_SERVER_MESSAGE)
        .max_message_size(Some(MAX_SERVER_MESSAGE))
        .max_frame_size(Some(MAX_SERVER_MESSAGE))
}

fn ws_err(e: &WsError) -> TransportError {
    match e {
        WsError::Http(r) => TransportError::Io(format!("upgrade refused: HTTP {}", r.status())),
        WsError::Io(e) => TransportError::Io(e.to_string()),
        e => TransportError::Io(e.to_string()),
    }
}

/// The upgrade on `io` for `url`, with `extra` headers.
async fn handshake(
    io: Box<dyn SocketIo>,
    url: &str,
    extra: &[(&'static str, &str)],
) -> Result<PasteSocket, TransportError> {
    let mut req = url
        .into_client_request()
        .map_err(|_| TransportError::Io("invalid socket URL".into()))?;
    for (name, value) in extra {
        let v = http::HeaderValue::from_str(value)
            .map_err(|_| TransportError::Io(format!("invalid value for header {name}")))?;
        req.headers_mut().insert(*name, v);
    }
    let (ws, resp) = tokio_tungstenite::client_async_with_config(req, io, Some(config()))
        .await
        .map_err(|e| ws_err(&e))?;
    if resp.status() != http::StatusCode::SWITCHING_PROTOCOLS {
        return Err(TransportError::Io(format!(
            "upgrade refused: HTTP {}",
            resp.status()
        )));
    }
    Ok(PasteSocket { ws })
}

impl PasteSocket {
    /// Wraps an already upgraded stream (tests: an in-memory server).
    pub async fn from_upgraded(io: Box<dyn SocketIo>) -> Self {
        let ws = WebSocketStream::from_raw_socket(
            io,
            tokio_tungstenite::tungstenite::protocol::Role::Client,
            Some(config()),
        )
        .await;
        Self { ws }
    }

    /// Sends one text message (the `auth` message). `Err` = the socket is gone or stuck.
    pub async fn send_text(&mut self, text: &str) -> Result<(), TransportError> {
        let msg = Message::text(text);
        let ws = &mut self.ws;
        let send = async {
            poll_fn(|cx| Pin::new(&mut *ws).poll_ready(cx)).await?;
            Pin::new(&mut *ws).start_send(msg)?;
            poll_fn(|cx| Pin::new(&mut *ws).poll_flush(cx)).await
        };
        match tokio::time::timeout(SEND_TIMEOUT, send).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(ws_err(&e)),
            Err(_) => Err(TransportError::Timeout),
        }
    }

    /// The next text message, the end of the socket, or [`SocketEvent::Alive`] for any other
    /// frame (pings, pongs, binary). The pong to a ping is flushed before it returns.
    pub async fn recv(&mut self) -> SocketEvent {
        match poll_fn(|cx| Pin::new(&mut self.ws).poll_next(cx)).await {
            Some(Ok(Message::Text(t))) => SocketEvent::Text(t.as_str().to_owned()),
            Some(Ok(Message::Close(frame))) => {
                SocketEvent::Closed(frame.map(|f| u16::from(f.code)))
            }
            Some(Ok(_)) => {
                // The queued pong goes out now, not only with the next read.
                let flushed =
                    poll_fn(|cx| <_ as Sink<Message>>::poll_flush(Pin::new(&mut self.ws), cx))
                        .await;
                if flushed.is_err() {
                    return SocketEvent::Closed(None);
                }
                SocketEvent::Alive
            }
            Some(Err(_)) | None => SocketEvent::Closed(None),
        }
    }

    /// Closes the socket (normal closure), best effort.
    pub async fn close(&mut self) {
        let frame = tokio_tungstenite::tungstenite::protocol::CloseFrame {
            code: CloseCode::Normal,
            reason: "".into(),
        };
        let _ = tokio::time::timeout(Duration::from_secs(2), self.ws.close(Some(frame))).await;
    }
}

impl HttpsTransport {
    /// Opens the paste socket to the pinned server (see the [module docs](self)).
    pub async fn connect_paste_socket(&self) -> Result<PasteSocket, TransportError> {
        tokio::time::timeout(CONNECT_TIMEOUT, self.connect_paste_socket_inner())
            .await
            .unwrap_or(Err(TransportError::Timeout))
    }

    async fn connect_paste_socket_inner(&self) -> Result<PasteSocket, TransportError> {
        use tower_service::Service as _;
        let uri: http::Uri = format!("{}{WS_PATH}", self.origin)
            .parse()
            .map_err(|_| TransportError::Io("invalid socket URL".into()))?;
        let mut connector = (*self.connector).clone();
        poll_fn(|cx| connector.poll_ready(cx))
            .await
            .map_err(|e| TransportError::Connect(super::https::error_chain(&*e)))?;
        let stream = connector
            .call(uri)
            .await
            .map_err(|e| TransportError::Connect(super::https::error_chain(&*e)))?;
        let io: Box<dyn SocketIo> = Box::new(hyper_util::rt::TokioIo::new(stream));
        let url = format!("wss://{}{WS_PATH}", self.authority);
        handshake(io, &url, &[]).await
    }
}

impl UnixTransport {
    /// Opens the paste socket to the local dev server (dev and tests only, like the transport).
    pub async fn connect_paste_socket(&self) -> Result<PasteSocket, TransportError> {
        tokio::time::timeout(CONNECT_TIMEOUT, async {
            let stream = super::unix::connect_socket(&self.socket)
                .await
                .map_err(|e| TransportError::Connect(e.to_string()))?;
            let io: Box<dyn SocketIo> = Box::new(stream);
            handshake(
                io,
                &format!("ws://{}{WS_PATH}", super::unix::DEV_HOST),
                &[("x-pvault-peer", &self.peer)],
            )
            .await
        })
        .await
        .unwrap_or(Err(TransportError::Timeout))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn send(ws: &mut WebSocketStream<tokio::io::DuplexStream>, m: Message) {
        poll_fn(|cx| Pin::new(&mut *ws).poll_ready(cx))
            .await
            .unwrap();
        Pin::new(&mut *ws).start_send(m).unwrap();
        poll_fn(|cx| Pin::new(&mut *ws).poll_flush(cx))
            .await
            .unwrap();
    }

    /// A server over an in-memory pipe: text, a ping, then a close with a code.
    #[tokio::test]
    async fn recv_reports_pings_as_alive_and_the_close_code() {
        let (a, b) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            let mut ws = tokio_tungstenite::accept_async(b).await.unwrap();
            // The client's first message.
            let first = poll_fn(|cx| Pin::new(&mut ws).poll_next(cx))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                first,
                Message::text("{\"t\":\"auth\",\"token\":\"pvs1.synthetic\"}")
            );
            send(&mut ws, Message::Ping(vec![1, 2].into())).await;
            send(
                &mut ws,
                Message::text("{\"t\":\"ready\",\"seq\":3,\"token_expires_at\":1}"),
            )
            .await;
            // The pong to the ping comes back.
            let pong = poll_fn(|cx| Pin::new(&mut ws).poll_next(cx))
                .await
                .unwrap()
                .unwrap();
            assert!(matches!(pong, Message::Pong(_)), "{pong:?}");
            let _ = ws
                .close(Some(tokio_tungstenite::tungstenite::protocol::CloseFrame {
                    code: CloseCode::from(4401),
                    reason: "".into(),
                }))
                .await;
        });
        let io: Box<dyn SocketIo> = Box::new(a);
        let mut s = handshake(io, "ws://vault.example.com/v1/ws", &[])
            .await
            .unwrap();
        s.send_text("{\"t\":\"auth\",\"token\":\"pvs1.synthetic\"}")
            .await
            .unwrap();
        // The ping shows as `Alive` (its pong already out), then the text.
        assert_eq!(s.recv().await, SocketEvent::Alive);
        assert_eq!(
            s.recv().await,
            SocketEvent::Text("{\"t\":\"ready\",\"seq\":3,\"token_expires_at\":1}".into())
        );
        assert_eq!(s.recv().await, SocketEvent::Closed(Some(4401)));
        server.await.unwrap();
    }

    /// A refused upgrade is an error, never a socket.
    #[tokio::test]
    async fn refused_upgrade() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let (a, mut b) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let _ = b.read(&mut buf).await;
            let _ = b
                .write_all(b"HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\n\r\n")
                .await;
        });
        let io: Box<dyn SocketIo> = Box::new(a);
        let e = handshake(io, "ws://vault.example.com/v1/ws", &[])
            .await
            .unwrap_err();
        assert!(e.to_string().contains("403"), "{e}");
    }
}
