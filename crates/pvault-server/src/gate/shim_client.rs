//! The production [`WhoisSource`]: `GET /whois?addr=<ip>` on the `pvault-whois` shim's unix socket
//! (api.md §1.1, §1.2). Before reading an answer it checks the socket peer's uid (`SO_PEERCRED`) is
//! the shim's configured uid; a mismatch is treated as "shim down" (`Unavailable` → 503, every request
//! denied, DC-28).

use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Limited};
use hyper::{Request, StatusCode};
use hyper_util::rt::TokioIo;
use pvault_whois::WhoisReply;

use super::{BoxFuture, WhoisError, WhoisSource};

/// Largest whois answer read from the shim.
const MAX_REPLY: usize = 16 * 1024;

/// Client of the shim socket.
#[derive(Debug, Clone)]
pub struct ShimClient {
    socket: PathBuf,
    shim_uid: u32,
    timeout: Duration,
}

impl ShimClient {
    /// A client for `socket`, trusting only peer uid `shim_uid`, with a per-call `timeout`.
    pub fn new(socket: PathBuf, shim_uid: u32, timeout: Duration) -> Self {
        Self {
            socket,
            shim_uid,
            timeout,
        }
    }

    async fn call(&self, ip: IpAddr) -> Result<WhoisReply, WhoisError> {
        let stream = tokio::net::UnixStream::connect(&self.socket)
            .await
            .map_err(|_| WhoisError::Unavailable)?;
        match pvault_whois::unix::peer_uid(&stream) {
            Ok(uid) if uid == self.shim_uid => {}
            _ => {
                tracing::error!("whois socket peer is not the shim uid; denying every request");
                return Err(WhoisError::Unavailable);
            }
        }
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|_| WhoisError::Unavailable)?;
        let conn_task = tokio::spawn(conn);
        let req = Request::get(format!("/whois?addr={ip}"))
            .header(hyper::header::HOST, "pvault-whois")
            .body(Empty::<Bytes>::new())
            .map_err(|_| WhoisError::Protocol)?;
        let resp = sender
            .send_request(req)
            .await
            .map_err(|_| WhoisError::Protocol)?;
        let status = resp.status();
        let body = Limited::new(resp.into_body(), MAX_REPLY)
            .collect()
            .await
            .map_err(|_| WhoisError::Protocol)?
            .to_bytes();
        conn_task.abort();
        match status {
            StatusCode::OK => serde_json::from_slice(&body).map_err(|_| WhoisError::Protocol),
            StatusCode::NOT_FOUND => Err(WhoisError::NotFound),
            StatusCode::SERVICE_UNAVAILABLE => Err(WhoisError::Unavailable),
            _ => Err(WhoisError::Protocol),
        }
    }
}

impl WhoisSource for ShimClient {
    fn whois(&self, ip: IpAddr) -> BoxFuture<'_, Result<WhoisReply, WhoisError>> {
        Box::pin(async move {
            tokio::time::timeout(self.timeout, self.call(ip))
                .await
                .map_err(|_| WhoisError::Timeout)?
        })
    }
}
