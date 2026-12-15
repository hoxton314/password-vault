//! The development transport: HTTP/1.1 over a local `pvault-server`'s `server.sock`.
//!
//! **Dev and tests only.** There is no Caddy in front, so this transport plays Caddy's part: it sends
//! `Host: vault.example.com` and `X-Pvault-Peer: <dev peer IP>` (which the dev server's fake gate
//! looks up). Against a production server that header would be meaningless: Caddy overwrites it.

use std::path::PathBuf;

use hyper_util::rt::TokioIo;
use pvault_core::client::{Request, Response, Transport, TransportError};

use super::https::error_chain;
use super::{TransportOptions, build_request, check_path, read_response};

/// See the module docs. One connection per request (no pool; it's a dev tool).
#[derive(Debug, Clone)]
pub struct UnixTransport {
    pub(super) socket: PathBuf,
    pub(super) peer: String,
    opts: TransportOptions,
}

/// The `Host` the dev server sees (the production RP ID; the server doesn't route on it).
pub(super) const DEV_HOST: &str = crate::config::SERVER_HOST;

impl UnixTransport {
    /// A transport to the server listening on `socket`; `peer` is the tailnet IP to claim.
    pub fn new(
        socket: impl Into<PathBuf>,
        peer: impl Into<String>,
        opts: TransportOptions,
    ) -> Self {
        Self {
            socket: socket.into(),
            peer: peer.into(),
            opts,
        }
    }

    async fn send_inner(&self, mut req: Request) -> Result<Response, TransportError> {
        check_path(&req.path)?;
        let uri: http::Uri = req
            .path
            .parse()
            .map_err(|_| TransportError::Io("invalid request path".into()))?;
        let http_req = build_request(
            &mut req,
            uri,
            &[("host", DEV_HOST), ("x-pvault-peer", &self.peer)],
        )?;
        let stream = tokio::time::timeout(self.opts.connect_timeout, connect_socket(&self.socket))
            .await
            .map_err(|_| TransportError::Timeout)?
            .map_err(|e| TransportError::Connect(e.to_string()))?;
        let (mut tx, conn) = hyper::client::conn::http1::Builder::new()
            .writev(true)
            .handshake(TokioIo::new(stream))
            .await
            .map_err(|e| TransportError::Connect(error_chain(&e)))?;
        let conn = tokio::spawn(conn);
        let resp = tx
            .send_request(http_req)
            .await
            .map_err(|e| TransportError::Io(error_chain(&e)))?;
        let out = read_response(resp, self.opts.max_response_bytes).await;
        drop(tx);
        conn.abort();
        out
    }
}

#[cfg(unix)]
pub(super) async fn connect_socket(
    socket: &std::path::Path,
) -> std::io::Result<tokio::net::UnixStream> {
    tokio::net::UnixStream::connect(socket).await
}

/// No unix sockets in tokio on Windows: the development transport is Linux only there.
#[cfg(not(unix))]
pub(super) async fn connect_socket(
    _socket: &std::path::Path,
) -> std::io::Result<tokio::net::TcpStream> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "the unix: development server is Linux only",
    ))
}

impl Transport for UnixTransport {
    async fn send(&self, req: Request) -> Result<Response, TransportError> {
        tokio::time::timeout(self.opts.request_timeout, self.send_inner(req))
            .await
            .unwrap_or(Err(TransportError::Timeout))
    }
}
