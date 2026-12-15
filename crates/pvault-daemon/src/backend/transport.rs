//! The transport the daemon binary uses: HTTPS to the real server, or the unix-socket dev transport
//! for a local test server (`server = "unix:…"` in `config.toml`).

use pvault_core::client::{Request, Response, Transport, TransportError};
use pvault_native::transport::{HttpsTransport, UnixTransport};

/// Either transport.
#[derive(Debug, Clone)]
pub enum AnyTransport {
    /// `https://vault.example.com` (pinned host).
    Https(HttpsTransport),
    /// A local dev server's `server.sock`.
    Unix(UnixTransport),
}

impl Transport for AnyTransport {
    async fn send(&self, req: Request) -> Result<Response, TransportError> {
        match self {
            Self::Https(t) => t.send(req).await,
            Self::Unix(t) => t.send(req).await,
        }
    }
}
