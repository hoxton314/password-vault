//! Where the app's requests go (api.md §2, TM-R34) and who it says it is.
//!
//! - [`Endpoint::production`]: `https://vault.example.com` at its compiled-in tailnet addresses,
//!   DNS never consulted, SNI / certificate / `Host` = `vault.example.com` (pvault-native's
//!   `HttpsTransport::production_unbound`; on mobile the VPN routes the tailnet, nothing binds an
//!   interface). There is no way to name another server. It needs the app's [`RouteCheck`]
//!   (api.md §2, check (3)): **before every request** the app is asked whether the Tailscale VPN is
//!   up, and a "no" refuses the request before any byte leaves (`Network` /
//!   `tailscale_not_connected`). Without the VPN, `100.64.0.10` is plain CGNAT space a mobile
//!   carrier may route.
//! - `Endpoint::dev_unix_socket` (feature `dev-server` only): a local `pvault-server`'s socket,
//!   as `scripts/dev-server.sh` starts it. Release builds don't have it. No route check (tests only).

use std::sync::Arc;

use pvault_core::client::{ClientConfig, Platform, Request, Response, Transport, TransportError};
use pvault_native::transport::{HttpsTransport, TransportOptions};

use crate::error::{PvaultError, Result};

/// The stable code of a request refused by the [`RouteCheck`] (`PvaultError::Network`).
pub const TAILSCALE_NOT_CONNECTED: &str = "tailscale_not_connected";
/// Marks a [`TransportError::Connect`] made by the route check, so the error mapping can give it
/// its own code (the core's `TransportError` has no variant for it).
pub(crate) const ROUTE_CHECK_PREFIX: &str = "pvault-ffi:tailscale_not_connected ";

/// The platform half of api.md §2 check (3), implemented by the app: does this app's traffic to
/// **both** pinned addresses (`100.64.0.10`, `fd7a:115c:a1e0::a`) go over the Tailscale
/// VPN? Called synchronously on a worker thread of this crate's tokio runtime before every request
/// of a production [`Endpoint`]; it blocks that worker while it runs, so it sends nothing and
/// answers in bounded time.
///
/// - iOS (`TailnetRouteCheck`): a **fresh** per-destination path evaluation on every call, no
///   cached state: a new UDP `NWConnection` to each address (nothing is sent), both evaluated
///   concurrently; yes only if both paths are satisfied and use the tunnel
///   (`usesInterfaceType(.other)`). A few milliseconds, bounded at 0.5 s.
/// - Android (`VpnRouteCheck`): reads the current `ConnectivityManager` state: the active network
///   has `TRANSPORT_VPN` and its `LinkProperties` route both addresses into it.
#[uniffi::export(with_foreign)]
pub trait RouteCheck: Send + Sync {
    /// `true` only when the VPN is up and carries this app's traffic. Unsure = `false`.
    fn vpn_active(&self) -> bool;
}

/// A transport that asks the [`RouteCheck`] before every request and refuses it, with nothing
/// sent, on a "no".
#[derive(Clone)]
pub(crate) struct RouteChecked<T> {
    check: Arc<dyn RouteCheck>,
    inner: T,
}

impl<T> RouteChecked<T> {
    pub(crate) fn new(check: Arc<dyn RouteCheck>, inner: T) -> Self {
        Self { check, inner }
    }
}

impl<T: std::fmt::Debug> std::fmt::Debug for RouteChecked<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RouteChecked")
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

/// Whether the profile asks for a route check (api.md §21.3 `PVAULT_ROUTE_CHECK`): `tailscale` and
/// `vpn:<interface>` use the app's [`RouteCheck`] (mobile VPN checks are interface-agnostic); `none`
/// (always the case without pinned addresses) skips it.
pub const ROUTE_CHECK_ENABLED: bool = !matches!(
    pvault_core::deployment::ROUTE_CHECK,
    pvault_core::deployment::RouteCheck::None
);

impl<T: Transport + Send> Transport for RouteChecked<T> {
    async fn send(&self, req: Request) -> core::result::Result<Response, TransportError> {
        if ROUTE_CHECK_ENABLED && !self.check.vpn_active() {
            drop(req);
            return Err(TransportError::Connect(format!(
                "{ROUTE_CHECK_PREFIX}the Tailscale VPN is not active"
            )));
        }
        self.inner.send(req).await
    }
}

/// The transports behind one type (the core's flows are generic over it).
#[derive(Debug, Clone)]
pub(crate) enum AnyTransport {
    Https(RouteChecked<HttpsTransport>),
    #[cfg(feature = "dev-server")]
    Unix(pvault_native::transport::UnixTransport),
    #[cfg(feature = "dev-server")]
    UnixChecked(RouteChecked<pvault_native::transport::UnixTransport>),
}

impl Transport for AnyTransport {
    async fn send(&self, req: Request) -> core::result::Result<Response, TransportError> {
        match self {
            Self::Https(t) => t.send(req).await,
            #[cfg(feature = "dev-server")]
            Self::Unix(t) => t.send(req).await,
            #[cfg(feature = "dev-server")]
            Self::UnixChecked(t) => t.send(req).await,
        }
    }
}

/// The server an app talks to. Cheap to share; the HTTPS connection pool lives in it.
#[derive(Debug, uniffi::Object)]
pub struct Endpoint {
    transport: AnyTransport,
}

#[uniffi::export]
impl Endpoint {
    /// The real server: `https://vault.example.com` over the tailnet (TM-R34). `route_check`
    /// is asked before every request (api.md §2 check (3)); a "no" fails the call with
    /// `Network` / `tailscale_not_connected` before anything is sent.
    #[uniffi::constructor]
    pub fn production(route_check: Arc<dyn RouteCheck>) -> Result<Arc<Self>> {
        let t = HttpsTransport::production_unbound(TransportOptions::default())
            .map_err(|e| PvaultError::internal(e.to_string()))?;
        Ok(Arc::new(Self {
            transport: AnyTransport::Https(RouteChecked::new(route_check, t)),
        }))
    }

    /// Whether this is the production server (a dev build shows a banner when it is not).
    pub fn is_production(&self) -> bool {
        matches!(self.transport, AnyTransport::Https(_))
    }
}

#[cfg(feature = "dev-server")]
#[uniffi::export]
impl Endpoint {
    /// **Development only** (feature `dev-server`): a local `pvault-server` listening on
    /// `socket_path`, claiming the tailnet IP `peer` (the dev server's fake gate believes it). Never
    /// in a release build.
    #[uniffi::constructor]
    pub fn dev_unix_socket(socket_path: String, peer: String) -> Arc<Self> {
        Arc::new(Self {
            transport: AnyTransport::Unix(pvault_native::transport::UnixTransport::new(
                socket_path,
                peer,
                TransportOptions::default(),
            )),
        })
    }

    /// **Development only** (feature `dev-server`): [`dev_unix_socket`](Self::dev_unix_socket)
    /// behind a [`RouteCheck`], exactly as [`production`](Self::production) uses it, for tests of
    /// the check against a real server.
    #[uniffi::constructor]
    pub fn dev_unix_socket_route_checked(
        socket_path: String,
        peer: String,
        route_check: Arc<dyn RouteCheck>,
    ) -> Arc<Self> {
        Arc::new(Self {
            transport: AnyTransport::UnixChecked(RouteChecked::new(
                route_check,
                pvault_native::transport::UnixTransport::new(
                    socket_path,
                    peer,
                    TransportOptions::default(),
                ),
            )),
        })
    }
}

impl Endpoint {
    pub(crate) fn transport(&self) -> AnyTransport {
        self.transport.clone()
    }
}

/// The app's platform (`devices.platform`, data-model §5.2). Decides the client role (native) and
/// the WebAuthn origin of its ceremonies (`https://vault.example.com` for both, api.md §2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum AppPlatform {
    /// iOS / iPadOS.
    Ios,
    /// Android.
    Android,
}

impl AppPlatform {
    pub(crate) fn core(self) -> Platform {
        match self {
            Self::Ios => Platform::Ios,
            Self::Android => Platform::Android,
        }
    }
}

/// Who the app is: sent as `Pvault-Client: <platform>/<app_version>` (api.md §1.4).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ClientInfo {
    /// The platform.
    pub platform: AppPlatform,
    /// The app's semver (`0.7.0`).
    pub app_version: String,
}

impl ClientInfo {
    pub(crate) fn config(&self) -> Result<ClientConfig> {
        let v = self.app_version.trim();
        if v.is_empty()
            || v.len() > 32
            || !v
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-+".contains(&b))
        {
            return Err(PvaultError::bad("app_version: a semver like 0.7.0"));
        }
        Ok(ClientConfig::new(
            format!("{}/{v}", self.platform.core().as_str()),
            Arc::new(wall_clock_ms),
        ))
    }
}

/// Wall-clock ms since the Unix epoch (the core's clock).
pub(crate) fn wall_clock_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_header_and_production() {
        let info = ClientInfo {
            platform: AppPlatform::Android,
            app_version: "0.8.0".into(),
        };
        assert_eq!(info.config().unwrap().client_header, "android/0.8.0");
        for bad in ["", "0.8 0", "x\ny"] {
            let i = ClientInfo {
                app_version: bad.into(),
                ..info.clone()
            };
            assert!(i.config().is_err(), "{bad:?}");
        }
        assert!(
            Endpoint::production(Arc::new(Vpn(true)))
                .unwrap()
                .is_production()
        );
    }

    struct Vpn(bool);
    impl RouteCheck for Vpn {
        fn vpn_active(&self) -> bool {
            self.0
        }
    }

    /// Counts the requests that reach it.
    #[derive(Clone, Default)]
    struct Counting(Arc<std::sync::atomic::AtomicUsize>);
    impl Transport for Counting {
        async fn send(&self, _req: Request) -> core::result::Result<Response, TransportError> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err(TransportError::Timeout)
        }
    }

    fn req() -> Request {
        Request {
            method: pvault_core::client::Method::Get,
            path: "/v1/meta".into(),
            headers: vec![],
            body: None,
        }
    }

    #[tokio::test]
    async fn route_check_no_refuses_before_sending() {
        let inner = Counting::default();
        let t = RouteChecked::new(Arc::new(Vpn(false)), inner.clone());
        let e = t.send(req()).await.unwrap_err();
        assert_eq!(inner.0.load(std::sync::atomic::Ordering::SeqCst), 0);
        let pe = PvaultError::from(pvault_core::client::Error::Transport(e));
        assert!(
            matches!(&pe, PvaultError::Network { code, detail } if code == TAILSCALE_NOT_CONNECTED
                && !detail.contains("pvault-ffi:")),
            "{pe:?}"
        );
    }

    #[tokio::test]
    async fn route_check_yes_proceeds_and_is_asked_every_request() {
        struct Flaky(std::sync::atomic::AtomicUsize);
        impl RouteCheck for Flaky {
            fn vpn_active(&self) -> bool {
                // yes, no, yes, ...
                self.0
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                    .is_multiple_of(2)
            }
        }
        let inner = Counting::default();
        let t = RouteChecked::new(Arc::new(Flaky(0.into())), inner.clone());
        assert_eq!(t.send(req()).await.unwrap_err(), TransportError::Timeout);
        assert!(matches!(
            t.send(req()).await,
            Err(TransportError::Connect(_))
        ));
        assert_eq!(t.send(req()).await.unwrap_err(), TransportError::Timeout);
        assert_eq!(inner.0.load(std::sync::atomic::Ordering::SeqCst), 2);
    }
}
