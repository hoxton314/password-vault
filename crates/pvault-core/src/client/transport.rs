//! The one seam between the client flows and the network.
//!
//! Bodies carry auth keys, session tokens and ciphertext, so [`Request`] and [`Response`] zeroize
//! their bodies and headers on drop and print neither in `Debug`. [`TransportError`] never carries a
//! body.

use core::fmt;
use core::future::Future;

use zeroize::{Zeroize, ZeroizeOnDrop};

/// `Send` on native targets, nothing on `wasm32` (browser futures are not `Send`).
#[cfg(not(target_arch = "wasm32"))]
pub trait MaybeSend: Send {}
#[cfg(not(target_arch = "wasm32"))]
impl<T: Send + ?Sized> MaybeSend for T {}
/// `Send` on native targets, nothing on `wasm32` (browser futures are not `Send`).
#[cfg(target_arch = "wasm32")]
pub trait MaybeSend {}
#[cfg(target_arch = "wasm32")]
impl<T: ?Sized> MaybeSend for T {}

/// `Sync` on native targets, nothing on `wasm32`.
#[cfg(not(target_arch = "wasm32"))]
pub trait MaybeSync: Sync {}
#[cfg(not(target_arch = "wasm32"))]
impl<T: Sync + ?Sized> MaybeSync for T {}
/// `Sync` on native targets, nothing on `wasm32`.
#[cfg(target_arch = "wasm32")]
pub trait MaybeSync {}
#[cfg(target_arch = "wasm32")]
impl<T: ?Sized> MaybeSync for T {}

/// HTTP method of a [`Request`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    /// `GET`
    Get,
    /// `POST`
    Post,
    /// `PUT`
    Put,
    /// `DELETE`
    Delete,
    /// `PATCH`
    Patch,
}

impl Method {
    /// The method as written on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Delete => "DELETE",
            Self::Patch => "PATCH",
        }
    }
}

/// One API request. `path` starts with `/v1/` and includes any query string; the transport adds the
/// origin. `body` is JSON (api.md §1.3) or raw bytes for attachment parts.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Request {
    /// HTTP method.
    #[zeroize(skip)]
    pub method: Method,
    /// Path and query, e.g. `/v1/sync?since=3`.
    pub path: String,
    /// Header name/value pairs (names lower-case).
    pub headers: Vec<(String, String)>,
    /// Body bytes, if any.
    pub body: Option<Vec<u8>>,
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("method", &self.method)
            .field("path", &self.path)
            .field("headers", &self.headers.len())
            .field("body_len", &self.body.as_ref().map(Vec::len))
            .finish()
    }
}

/// One API response.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Response {
    /// HTTP status code.
    pub status: u16,
    /// Header name/value pairs (names lower-case).
    pub headers: Vec<(String, String)>,
    /// Body bytes.
    pub body: Vec<u8>,
}

impl fmt::Debug for Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Response")
            .field("status", &self.status)
            .field("headers", &self.headers.len())
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// Why a request got no HTTP response. Never carries a body or a header value.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TransportError {
    /// No connection (DNS, TCP, TLS handshake, unix socket missing).
    #[error("cannot reach the server: {0}")]
    Connect(String),
    /// The request or response timed out.
    #[error("request timed out")]
    Timeout,
    /// The connection broke mid-request, or the response was not valid HTTP.
    #[error("broken connection: {0}")]
    Io(String),
    /// The response body exceeded the transport's size limit.
    #[error("response too large")]
    TooLarge,
}

/// Sends one [`Request`] to the server and returns its [`Response`]. On native targets the future is
/// `Send`, so the daemon can drive flows on a multi-threaded runtime.
pub trait Transport: MaybeSync {
    /// Send `req` and wait for the full response.
    fn send(
        &self,
        req: Request,
    ) -> impl Future<Output = Result<Response, TransportError>> + MaybeSend;
}
