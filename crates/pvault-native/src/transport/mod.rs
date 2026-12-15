//! [`Transport`](pvault_core::client::Transport) implementations for Linux.
//!
//! - [`HttpsTransport`]: the real one. hyper 1 + rustls (aws-lc-rs, compiled-in webpki roots, never
//!   OpenSSL), HTTP/1.1, one fixed origin, https only, pooled connections, no redirects followed, no
//!   cookies kept, timeouts and a response size cap.
//! - [`UnixTransport`]: a local development `pvault-server` on its unix socket (dev and tests only;
//!   `scripts/dev-server.sh`).
//!
//! Neither logs a body or a header value; errors carry no body text. Request bodies travel in a
//! zeroizing buffer ([`SecretBody`]), the `Authorization` value in a zeroizing [`Bytes`] owner, and
//! response bodies are read into a zeroizing buffer that grows by copy-and-wipe and is then moved
//! (not copied) into core's [`Response`], which wipes its body and headers on drop. What hyper and
//! rustls copy internally is outside our reach (P3A-8): hyper's connection read/write buffers (the
//! encoded request head with the bearer token, the raw response bytes), the `Bytes` frames it hands
//! out, and rustls's plaintext and record buffers. Those are reused per connection and freed without
//! wiping; the pool's idle timeout bounds how long they live.
//!
//! [`Bytes`]: hyper::body::Bytes

use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use hyper::body::{Body, Buf, Frame, SizeHint};
use pvault_core::client::{Method, Request, Response, TransportError};
use zeroize::Zeroizing;

mod https;
mod unix;
#[cfg(feature = "ws")]
pub mod ws;

pub use https::{HttpsTransport, fetch_public};
pub use unix::UnixTransport;

/// Limits of a transport.
#[derive(Debug, Clone, Copy)]
pub struct TransportOptions {
    /// TCP connect (HTTPS) or socket connect (unix) timeout.
    pub connect_timeout: Duration,
    /// Whole-request timeout: connect, send, and read the full response.
    pub request_timeout: Duration,
    /// Largest response body accepted. The default fits the largest API answer (a 256 MiB
    /// attachment blob plus overhead, api.md §4.12); flows that need less can lower it.
    pub max_response_bytes: usize,
    /// How long an idle pooled connection is kept (HTTPS only).
    pub pool_idle_timeout: Duration,
}

impl Default for TransportOptions {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(120),
            max_response_bytes: 300 * 1024 * 1024,
            pool_idle_timeout: Duration::from_secs(90),
        }
    }
}

/// Headers a caller may not set: the transport owns them (`host`, framing) or refuses them on
/// principle (`cookie`: no cookies, ever).
const FORBIDDEN_HEADERS: &[&str] = &[
    "host",
    "cookie",
    "connection",
    "content-length",
    "transfer-encoding",
    "upgrade",
    "te",
    "x-pvault-peer",
];

fn method(m: Method) -> http::Method {
    match m {
        Method::Get => http::Method::GET,
        Method::Post => http::Method::POST,
        Method::Put => http::Method::PUT,
        Method::Delete => http::Method::DELETE,
        Method::Patch => http::Method::PATCH,
    }
}

/// Checks the request path: an absolute API path, no fragment, nothing that could change the origin.
fn check_path(path: &str) -> Result<(), TransportError> {
    let ok = path.starts_with('/')
        && !path.starts_with("//")
        && !path.contains('#')
        && path.bytes().all(|b| b.is_ascii_graphic() && b != b'\\');
    if ok {
        Ok(())
    } else {
        Err(TransportError::Io("invalid request path".into()))
    }
}

/// Builds the `http::Request`: method, `uri`, the caller's headers (minus the forbidden ones, which
/// are an error), `extra` headers set by the transport, and the body in a [`SecretBody`].
fn build_request(
    req: &mut Request,
    uri: http::Uri,
    extra: &[(&'static str, &str)],
) -> Result<http::Request<SecretBody>, TransportError> {
    let mut b = http::Request::builder()
        .method(method(req.method))
        .uri(uri)
        .version(http::Version::HTTP_11);
    for (name, value) in &req.headers {
        let lower = name.to_ascii_lowercase();
        if FORBIDDEN_HEADERS.contains(&lower.as_str()) {
            return Err(TransportError::Io(format!(
                "request header not allowed: {lower}"
            )));
        }
        let name = http::HeaderName::from_bytes(lower.as_bytes())
            .map_err(|_| TransportError::Io("invalid request header name".into()))?;
        let bad = || TransportError::Io(format!("invalid value for header {name}"));
        let mut value = if name == http::header::AUTHORIZATION {
            // The bearer token: hand hyper a buffer that is wiped when hyper drops it, instead of
            // an unwiped copy. (hyper still writes the header into its own connection buffer,
            // and rustls copies it into a TLS record; neither is ours to wipe.)
            if !value
                .bytes()
                .all(|b| b == b'\t' || (b' '..=b'~').contains(&b))
            {
                return Err(bad());
            }
            let owned = Zeroizing::new(value.as_bytes().to_vec());
            http::HeaderValue::from_maybe_shared(hyper::body::Bytes::from_owner(owned))
                .map_err(|_| bad())?
        } else {
            http::HeaderValue::from_str(value).map_err(|_| bad())?
        };
        // Authorization and similar: keep them out of HPACK-style tables and debug output.
        value.set_sensitive(true);
        b = b.header(name, value);
    }
    for (name, value) in extra {
        b = b.header(*name, *value);
    }
    let body = SecretBody::new(req.body.take().map(Zeroizing::new));
    b.body(body)
        .map_err(|_| TransportError::Io("could not build the request".into()))
}

/// Reads the response: status, headers (names lower-case, values as UTF-8, invalid ones skipped), and
/// at most `max` body bytes into a zeroizing buffer.
async fn read_response<B>(resp: http::Response<B>, max: usize) -> Result<Response, TransportError>
where
    B: Body<Data = hyper::body::Bytes> + Unpin,
    B::Error: std::fmt::Display,
{
    let status = resp.status().as_u16();
    let mut headers = Vec::with_capacity(resp.headers().len());
    for (name, value) in resp.headers() {
        if let Ok(v) = value.to_str() {
            headers.push((name.as_str().to_owned(), v.to_owned()));
        }
    }
    let declared = resp
        .headers()
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok());
    if declared.is_some_and(|n| n > max) {
        return Err(TransportError::TooLarge);
    }
    // Reserving the declared size up front means the buffer never reallocates (which would leave an
    // unwiped copy behind) for a well-formed response.
    let mut body = Zeroizing::new(Vec::with_capacity(declared.unwrap_or(0)));
    let mut incoming = resp.into_body();
    while let Some(frame) = std::future::poll_fn(|cx| Pin::new(&mut incoming).poll_frame(cx)).await
    {
        let frame = frame.map_err(|e| TransportError::Io(e.to_string()))?;
        if let Ok(data) = frame.into_data() {
            if body.len() + data.len() > max {
                return Err(TransportError::TooLarge);
            }
            if body.capacity() < body.len() + data.len() {
                // Grow by hand so the old buffer is wiped (Vec's own growth would not wipe it).
                let mut bigger = Zeroizing::new(Vec::with_capacity(
                    (body.len() + data.len()).max(body.capacity() * 2).min(max),
                ));
                bigger.extend_from_slice(&body);
                body = bigger;
            }
            body.extend_from_slice(&data);
        }
    }
    Ok(Response {
        status,
        headers,
        body: std::mem::take(&mut *body),
    })
}

/// A request body held in a zeroizing buffer, sent as one frame.
#[derive(Debug)]
pub struct SecretBody(Option<SecretBuf>);

impl SecretBody {
    fn new(bytes: Option<Zeroizing<Vec<u8>>>) -> Self {
        Self(
            bytes
                .filter(|b| !b.is_empty())
                .map(|data| SecretBuf { data, pos: 0 }),
        )
    }
}

impl Body for SecretBody {
    type Data = SecretBuf;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Poll::Ready(self.0.take().map(|b| Ok(Frame::data(b))))
    }

    fn is_end_stream(&self) -> bool {
        self.0.is_none()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.0.as_ref().map_or(0, |b| b.data.len() as u64))
    }
}

/// The bytes of a [`SecretBody`]; wiped on drop.
pub struct SecretBuf {
    data: Zeroizing<Vec<u8>>,
    pos: usize,
}

impl std::fmt::Debug for SecretBuf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecretBuf({} bytes)", self.data.len())
    }
}

impl Buf for SecretBuf {
    fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    fn chunk(&self) -> &[u8] {
        &self.data[self.pos..]
    }

    fn advance(&mut self, cnt: usize) {
        assert!(cnt <= self.remaining(), "advance past the end");
        self.pos += cnt;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(path: &str, headers: &[(&str, &str)]) -> Request {
        Request {
            method: Method::Post,
            path: path.into(),
            headers: headers
                .iter()
                .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
                .collect(),
            body: Some(b"{}".to_vec()),
        }
    }

    #[test]
    fn paths() {
        for ok in ["/v1/meta", "/v1/sync?since=3"] {
            check_path(ok).unwrap();
        }
        for bad in [
            "v1/meta",
            "//evil.example/v1",
            "/v1/a b",
            "/v1/x#f",
            "/v1\\x",
            "",
        ] {
            assert!(check_path(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn forbidden_headers_refused() {
        let uri: http::Uri = "https://vault.example.com/v1/meta".parse().unwrap();
        for h in ["Host", "cookie", "X-Pvault-Peer", "Content-Length"] {
            let e = build_request(&mut req("/v1/meta", &[(h, "x")]), uri.clone(), &[]).unwrap_err();
            assert!(e.to_string().contains("not allowed"), "{h}");
        }
        let r = build_request(
            &mut req("/v1/meta", &[("Authorization", "Bearer t")]),
            uri,
            &[],
        )
        .unwrap();
        assert!(r.headers()["authorization"].is_sensitive());
        assert_eq!(r.headers()["authorization"], "Bearer t");
        let uri: http::Uri = "https://vault.example.com/v1/meta".parse().unwrap();
        for bad in ["Bearer t\r\nx: y", "Bearer \u{e9}"] {
            assert!(
                build_request(
                    &mut req("/v1/meta", &[("authorization", bad)]),
                    uri.clone(),
                    &[]
                )
                .is_err()
            );
        }
        assert_eq!(r.body().size_hint().exact(), Some(2));
    }

    #[test]
    fn secret_buf_advances() {
        let mut b = SecretBuf {
            data: Zeroizing::new(b"abcdef".to_vec()),
            pos: 0,
        };
        b.advance(2);
        assert_eq!(b.chunk(), b"cdef");
        assert_eq!(b.remaining(), 4);
        assert!(!format!("{b:?}").contains("cdef"));
    }
}
