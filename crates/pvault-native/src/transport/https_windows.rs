//! Windows: the closest thing to `SO_BINDTODEVICE` (Phase 9; `vpn:<interface>` since IP-1).
//!
//! Each new connection looks up the route adapter's addresses and binds the socket's **source
//! address** to them before connecting:
//! - `PVAULT_ROUTE_CHECK = tailscale`: `pvault_win::net::tailscale_addresses` (adapter "Tailscale",
//!   operational status up, addresses in 100.64.0.0/10 and fd7a:115c:a1e0::/48);
//! - `vpn:<interface>`: the adapter with that friendly name (operational status up), its first
//!   non-link-local unicast address of each family (api.md §21.3);
//! - `none`: no bind.
//!
//! Then Windows' default strong host send model then keeps the packets on the interface
//! that owns that address. A family the adapter has no address for is dropped from the pinned
//! addresses for that connection (an unbound socket could leave by another route), and with no
//! address at all the connection is refused: Tailscale down or missing fails closed, as `ENODEV`
//! does on Linux. The lookup runs per connection, not once, so the daemon follows Tailscale coming
//! up after it started; pooled connections make that rare.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioIo;

use super::PinnedResolver;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Which adapter the source address comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Bind {
    /// No bind (`PVAULT_ROUTE_CHECK = none`, tests against a loopback server).
    None,
    /// The Tailscale adapter.
    Tailscale,
    /// The adapter with this friendly name (`vpn:<interface>`).
    Adapter(String),
}

impl Bind {
    /// From the route check's interface name (`tailscale0` = the Tailscale adapter).
    pub(crate) fn from_interface(i: Option<&str>) -> Self {
        match i {
            None => Self::None,
            Some(crate::config::TAILSCALE_INTERFACE) => Self::Tailscale,
            Some(other) => Self::Adapter(other.to_owned()),
        }
    }
}

/// The first non-link-local unicast address of each family.
fn pick_any(addrs: Vec<IpAddr>) -> pvault_win::net::TailnetAddrs {
    let mut out = pvault_win::net::TailnetAddrs::default();
    for a in addrs {
        match a {
            IpAddr::V4(v4) if out.v4.is_none() && !v4.is_link_local() && !v4.is_loopback() => {
                out.v4 = Some(v4)
            }
            IpAddr::V6(v6)
                if out.v6.is_none()
                    && (v6.segments()[0] & 0xffc0) != 0xfe80
                    && !v6.is_loopback() =>
            {
                out.v6 = Some(v6)
            }
            _ => {}
        }
    }
    out
}

/// [`HttpConnector`] with the source bind (see the module docs). Behind an `Arc`: the client keeps
/// one copy per pooled connection attempt, and `AnyTransport`'s variants stay close in size.
#[derive(Clone)]
pub(crate) struct TailscaleBound(std::sync::Arc<Inner>);

struct Inner {
    /// Used as is when `bind` is [`Bind::None`].
    unbound: HttpConnector<PinnedResolver>,
    resolver: PinnedResolver,
    connect_timeout: Duration,
    bind: Bind,
}

impl TailscaleBound {
    pub(crate) fn new(
        unbound: HttpConnector<PinnedResolver>,
        resolver: PinnedResolver,
        connect_timeout: Duration,
        bind: Bind,
    ) -> Self {
        Self(std::sync::Arc::new(Inner {
            unbound,
            resolver,
            connect_timeout,
            bind,
        }))
    }
}

impl tower_service::Service<http::Uri> for TailscaleBound {
    type Response = TokioIo<tokio::net::TcpStream>;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, BoxError>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), BoxError>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: http::Uri) -> Self::Future {
        let inner = &self.0;
        if inner.bind == Bind::None {
            let mut c = inner.unbound.clone();
            return Box::pin(async move {
                tower_service::Service::call(&mut c, uri)
                    .await
                    .map_err(Into::into)
            });
        }
        let resolver = inner.resolver.clone();
        let timeout = inner.connect_timeout;
        let bind = inner.bind.clone();
        Box::pin(async move {
            let local = tokio::task::spawn_blocking(move || match bind {
                Bind::Adapter(name) => pvault_win::net::adapter_addresses(&name).map(pick_any),
                _ => pvault_win::net::tailscale_addresses(),
            })
            .await
            .map_err(|e| -> BoxError { Box::new(std::io::Error::other(e.to_string())) })??;
            let addrs: Vec<_> = resolver
                .addrs
                .iter()
                .filter(|a| match a.ip() {
                    IpAddr::V4(_) => local.v4.is_some(),
                    IpAddr::V6(_) => local.v6.is_some(),
                })
                .copied()
                .collect();
            if addrs.is_empty() {
                return Err(std::io::Error::other(
                    "the VPN adapter is not up (no address to bind); refusing to connect outside the VPN",
                )
                .into());
            }
            let mut http = HttpConnector::new_with_resolver(PinnedResolver {
                host: resolver.host.clone(),
                addrs: addrs.into(),
            });
            // The same settings as `HttpsTransport::build` gives the unbound connector.
            http.enforce_http(false);
            http.set_connect_timeout(Some(timeout));
            http.set_nodelay(true);
            http.set_local_addresses(
                local.v4.unwrap_or(Ipv4Addr::UNSPECIFIED),
                local.v6.unwrap_or(Ipv6Addr::UNSPECIFIED),
            );
            tower_service::Service::call(&mut http, uri)
                .await
                .map_err(Into::into)
        })
    }
}
