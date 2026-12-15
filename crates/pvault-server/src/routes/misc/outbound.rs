//! Outbound HTTPS for the HIBP range proxy (api.md §7.1) and the Pushover sender (§7.2, OPEN-API-6).
//!
//! `hyper` client over `rustls` (aws-lc-rs provider, the Mozilla root set compiled in from
//! `webpki-roots`, since the container image carries no CA bundle). Release builds refuse plain
//! `http://` URLs; only the `test-support` build (the integration tests' fake upstreams on
//! `127.0.0.1`) allows them.
//!
//! **Logging:** callers must never log a URL (the HIBP URL contains the prefix, api.md §1.9) or an
//! upstream error's `Display` (it may quote the URL). [`OutboundError`] carries only a kind.

use std::time::Duration;

use bytes::Bytes;
use http::{Request, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;

/// The client type.
pub type HttpClient = Client<HttpsConnector<HttpConnector>, Full<Bytes>>;

/// Why an outbound request failed (no URL, no upstream text).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboundError {
    /// Connect, TLS or protocol failure.
    Transport,
    /// No complete answer within the timeout.
    Timeout,
    /// The body was larger than allowed.
    TooLarge,
}

impl OutboundError {
    /// Short name for logs.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Transport => "transport",
            Self::Timeout => "timeout",
            Self::TooLarge => "too_large",
        }
    }
}

/// A fresh client. Built per batch (HIBP request, Pushover run) rather than kept: idle pooled
/// connections are dropped right away, so nothing outlives the work that needed it.
pub fn client() -> HttpClient {
    let builder = hyper_rustls::HttpsConnectorBuilder::new().with_webpki_roots();
    #[cfg(feature = "test-support")]
    let builder = builder.https_or_http();
    #[cfg(not(feature = "test-support"))]
    let builder = builder.https_only();
    let connector = builder.enable_http1().build();
    Client::builder(TokioExecutor::new())
        .pool_max_idle_per_host(0)
        .build(connector)
}

/// Sends `req` and reads at most `max_body` bytes of the answer, all within `timeout`.
pub async fn fetch(
    client: &HttpClient,
    req: Request<Full<Bytes>>,
    timeout: Duration,
    max_body: usize,
) -> Result<(StatusCode, Bytes), OutboundError> {
    let work = async {
        let resp = client
            .request(req)
            .await
            .map_err(|_| OutboundError::Transport)?;
        let status = resp.status();
        let body = Limited::new(resp.into_body(), max_body)
            .collect()
            .await
            .map_err(|e| {
                if e.downcast_ref::<http_body_util::LengthLimitError>()
                    .is_some()
                {
                    OutboundError::TooLarge
                } else {
                    OutboundError::Transport
                }
            })?
            .to_bytes();
        Ok((status, body))
    };
    tokio::time::timeout(timeout, work)
        .await
        .map_err(|_| OutboundError::Timeout)?
}

/// `application/x-www-form-urlencoded` value encoding (RFC 3986 unreserved bytes kept, the rest
/// percent-encoded; space as `%20`).
pub fn form_encode(out: &mut String, s: &str) {
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 0xf)]));
        }
    }
}

const HEX: &[u8; 16] = b"0123456789ABCDEF";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn form_encoding() {
        let mut s = String::new();
        form_encode(&mut s, "a b&c=ż~");
        assert_eq!(s, "a%20b%26c%3D%C5%BC~");
    }
}
