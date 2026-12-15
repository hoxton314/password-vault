//! The shim service: one route, `GET /whois?addr=<tailnet ip>` (tailscale-gate §2(b), §5 step 3).
//!
//! - Every accepted connection is checked with `SO_PEERCRED`: unless the peer uid is the vault server's
//!   (`allowed_uid`), the connection is closed without a byte (TM-R11, the mutual half of DC-28).
//! - `addr` must be a bare tailnet IP ([`crate::addr`]); anything else → 400. Any other path or
//!   method → 404.
//! - The answer is the reduced [`WhoisReply`](crate::WhoisReply) (200), 404 when tailscaled has no match, 502 when
//!   tailscaled answered something unexpected, 503 when it can't be reached or the server's own StableID
//!   can't be read. The server denies on everything but 200.
//! - the server's own StableID (`Self.ID` of `status?peers=false`) is read **on every lookup**, alongside
//!   the whois call, never cached: after a `tailscale logout` / `up` the server is a new node with a new
//!   StableID, and a cached old one would let the new node pass as "not self" (review 2026-11-13,
//!   finding 4). The server caches whois answers for 10 s, so this costs one extra LocalAPI call per
//!   server-side cache miss.

use std::future::Future;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::net::UnixListener;
use tokio::sync::Semaphore;

use crate::addr::parse_tailnet_ip;
use crate::localapi::{self, LocalApiError};
use crate::unix::peer_uid;

/// Shim configuration.
#[derive(Debug, Clone)]
pub struct ShimConfig {
    /// tailscaled's LocalAPI socket (`/run/tailscale/tailscaled.sock`).
    pub tailscaled_socket: PathBuf,
    /// The only peer uid allowed to connect: the vault server's `pvault` uid.
    pub allowed_uid: u32,
    /// LocalAPI timeout (the server's own timeout is 1 s, so this is a bit less).
    pub timeout: Duration,
}

/// Concurrent connections served at once; more wait in the accept queue.
pub const MAX_CONNECTIONS: usize = 64;

/// The shim state: its config. The server's own StableID is fetched with every lookup (no cache).
pub struct Shim {
    config: ShimConfig,
}

impl Shim {
    /// A shim with this config.
    pub fn new(config: ShimConfig) -> Arc<Self> {
        Arc::new(Self { config })
    }

    /// the server's current StableID from `status?peers=false`; any failure → 503 (fail closed: never
    /// an answer with `self = false` because the id wasn't known).
    async fn self_id(&self) -> Result<String, StatusCode> {
        let (status, body) = localapi::get(
            &self.config.tailscaled_socket,
            "/localapi/v0/status?peers=false",
            self.config.timeout,
        )
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if status != StatusCode::OK {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        localapi::parse_self_id(&body).map_err(|_| StatusCode::BAD_GATEWAY)
    }

    /// Answers one request (the whole routing table).
    pub async fn handle(
        &self,
        method: &Method,
        path: &str,
        query: Option<&str>,
    ) -> Response<Full<Bytes>> {
        if method != Method::GET || path != "/whois" {
            return plain(StatusCode::NOT_FOUND);
        }
        let Some(ip) = query.and_then(parse_query) else {
            return plain(StatusCode::BAD_REQUEST);
        };
        match self.whois(ip).await {
            Ok(body) => Response::builder()
                .status(StatusCode::OK)
                .header(hyper::header::CONTENT_TYPE, "application/json")
                .body(Full::new(body))
                .unwrap_or_else(|_| plain(StatusCode::INTERNAL_SERVER_ERROR)),
            Err(status) => plain(status),
        }
    }

    async fn whois(&self, ip: IpAddr) -> Result<Bytes, StatusCode> {
        let path = format!("/localapi/v0/whois?addr={ip}");
        let (self_id, whois) = tokio::join!(
            self.self_id(),
            localapi::get(&self.config.tailscaled_socket, &path, self.config.timeout),
        );
        let (status, body) = whois.map_err(|e| match e {
            LocalApiError::Malformed(_) => StatusCode::BAD_GATEWAY,
            _ => StatusCode::SERVICE_UNAVAILABLE,
        })?;
        match status {
            StatusCode::OK => {}
            StatusCode::NOT_FOUND => return Err(StatusCode::NOT_FOUND),
            _ => return Err(StatusCode::BAD_GATEWAY),
        }
        // Only a 200 needs the self flag; without a current self id there is no answer.
        let self_id = self_id?;
        let reply = localapi::reduce_whois(&body, &self_id).map_err(|_| StatusCode::BAD_GATEWAY)?;
        serde_json::to_vec(&reply)
            .map(Bytes::from)
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
    }
}

/// The query must be exactly `addr=<bare tailnet ip>` (no other parameters, no percent-encoding).
fn parse_query(q: &str) -> Option<IpAddr> {
    parse_tailnet_ip(q.strip_prefix("addr=")?)
}

fn plain(status: StatusCode) -> Response<Full<Bytes>> {
    let mut r = Response::new(Full::new(Bytes::new()));
    *r.status_mut() = status;
    r
}

/// Accepts connections until `shutdown` resolves. Peers whose uid isn't `allowed_uid` are dropped
/// before any byte is read. In-flight connections finish on their own (they are one short request).
pub async fn serve(listener: UnixListener, shim: Arc<Shim>, shutdown: impl Future<Output = ()>) {
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    tokio::pin!(shutdown);
    loop {
        let accepted = tokio::select! {
            () = &mut shutdown => return,
            a = listener.accept() => a,
        };
        let Ok((stream, _)) = accepted else {
            // EMFILE and friends: back off briefly instead of spinning.
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        match peer_uid(&stream) {
            Ok(uid) if uid == shim.config.allowed_uid => {}
            _ => {
                drop(stream);
                continue;
            }
        }
        let Ok(permit) = permits.clone().acquire_owned().await else {
            return;
        };
        let shim = shim.clone();
        tokio::spawn(async move {
            let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
                let shim = shim.clone();
                async move {
                    let resp = shim
                        .handle(req.method(), req.uri().path(), req.uri().query())
                        .await;
                    Ok::<_, std::convert::Infallible>(resp)
                }
            });
            let conn = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), svc);
            // A connection that stalls is cut after 10 s.
            let _ = tokio::time::timeout(Duration::from_secs(10), conn).await;
            drop(permit);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query() {
        assert!(parse_query("addr=100.100.1.1").is_some());
        assert!(parse_query("addr=fd7a:115c:a1e0::5").is_some());
        assert!(parse_query("addr=100.100.1.1&x=1").is_none());
        assert!(parse_query("addr=100.100.1.1:80").is_none());
        assert!(parse_query("addr=fd7a%3A115c%3Aa1e0%3A%3A5").is_none());
        assert!(parse_query("ip=100.100.1.1").is_none());
        assert!(parse_query("addr=8.8.8.8").is_none());
    }
}
