//! The HTTPS transport to the real server.
//!
//! **Server identity (api.md §2, §21.3, CR-7, TM-R34 revised).** The transport talks to one server,
//! compiled in: `https://vault.example.com`.
//!
//! With a **pin** (the profile sets `PVAULT_SERVER_IPV4` and/or `PVAULT_SERVER_IPV6`, the default):
//!
//! 1. DNS is never consulted: hyper's resolver is replaced by [`PinnedResolver`], which answers
//!    the one host name with the compiled-in addresses ([`server_addrs`]) and refuses every other
//!    name.
//! 2. TLS SNI, the certificate check (Web PKI, compiled-in roots) and `Host` all use
//!    [`SERVER_HOST`], so a certificate for another name fails the handshake.
//! 3. Every socket is bound to the route-check interface ([`route_interface`]: `tailscale0`, or the
//!    profile's `vpn:<interface>`; `SO_BINDTODEVICE`, unprivileged since Linux 5.7) before it
//!    connects. This is stronger than checking `ip route get` first: the kernel can't send the SYN
//!    out of any other interface, so there is no check-then-connect gap, and a missing interface
//!    (the VPN down, or Tailscale in userspace mode) fails the connect with `ENODEV`. The VPN then
//!    delivers the packets only to the peer holding the address, and WireGuard authenticates it.
//!
//! A DNS or certificate attacker (Cloudflare token, the LAN DNS resolver on the server, public DNS) can mint a valid
//! certificate for the name but can't receive this traffic. The happy-eyeballs order is IPv4 first
//! and IPv6 300 ms later: shared-in devices only reach the server over IPv6 (deployment note).
//!
//! **Without a pin** (both addresses empty, ⚠, `PVAULT_ROUTE_CHECK = none`): the resolver asks the
//! OS for [`SERVER_HOST`] only (every other name is still refused) and nothing is bound; Web PKI for
//! the host name is the whole identity check. A DNS or certificate attacker can then receive the
//! clients' sign-ins (api.md §21.3); the installer warns about this.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use hyper_rustls::HttpsConnector;
use hyper_rustls::builderstates::WantsSchemes;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::connect::dns::Name;
use hyper_util::rt::TokioExecutor;
use pvault_core::client::{Request, Response, Transport, TransportError};

use super::{SecretBody, TransportOptions, build_request, check_path, read_response};
#[cfg(test)]
use crate::config::TAILSCALE_INTERFACE;
use crate::config::{
    DEFAULT_SERVER, SERVER_HOST, parse_https_origin, route_interface, server_addrs,
};

/// Where the transport connects: a host name for TLS and `Host`, the addresses it stands for
/// (empty: the OS resolves the host, api.md §21.3), and the interface the sockets are bound to.
#[derive(Debug, Clone)]
struct ServerPin {
    host: String,
    addrs: Vec<SocketAddr>,
    /// The route check's interface; `None` with `PVAULT_ROUTE_CHECK = none`, on mobile and in tests
    /// (a loopback test server isn't behind `tailscale0`).
    interface: Option<String>,
}

impl ServerPin {
    fn production() -> Self {
        Self {
            host: SERVER_HOST.to_owned(),
            addrs: server_addrs(),
            interface: route_interface().map(str::to_owned),
        }
    }

    /// iOS / Android ([`HttpsTransport::production_unbound`]): the same host and addresses, no
    /// interface bind.
    fn unbound() -> Self {
        Self {
            interface: None,
            ..Self::production()
        }
    }
}

/// hyper's resolver, replaced: the server's host gets the pinned addresses (no DNS query at all) or,
/// when the profile pins none, the OS resolver's answer for that one name (port 443); any other
/// name is an error.
#[derive(Debug, Clone)]
pub(crate) struct PinnedResolver {
    host: Arc<str>,
    /// Empty: resolve [`Self::host`] through the OS (api.md §21.3, no pin).
    addrs: Arc<[SocketAddr]>,
}

type ResolveFuture =
    Pin<Box<dyn Future<Output = Result<std::vec::IntoIter<SocketAddr>, std::io::Error>> + Send>>;

impl tower_service::Service<Name> for PinnedResolver {
    type Response = std::vec::IntoIter<SocketAddr>;
    type Error = std::io::Error;
    type Future = ResolveFuture;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, name: Name) -> Self::Future {
        if !name.as_str().eq_ignore_ascii_case(&self.host) {
            return Box::pin(std::future::ready(Err(std::io::Error::other(
                "refusing to resolve a host other than the server",
            ))));
        }
        if !self.addrs.is_empty() {
            return Box::pin(std::future::ready(Ok(
                Vec::from(&self.addrs[..]).into_iter()
            )));
        }
        let host = self.host.clone();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((&*host, 443)).await?.collect();
            if addrs.is_empty() {
                return Err(std::io::Error::other("the server's name did not resolve"));
            }
            Ok(addrs.into_iter())
        })
    }
}

/// The Windows source-address bind (see `https_windows.rs`).
#[cfg(windows)]
#[path = "https_windows.rs"]
mod win;

#[cfg(not(windows))]
type Connector = HttpsConnector<HttpConnector<PinnedResolver>>;
#[cfg(windows)]
type Connector = HttpsConnector<win::TailscaleBound>;

/// HTTPS to the one compiled-in server (see the module docs). Cheap to clone; clones share
/// the connection pool.
#[derive(Clone)]
pub struct HttpsTransport {
    client: Client<Connector, SecretBody>,
    /// The pinned connector itself, for the paste socket (`ws.rs`): the same addresses,
    /// interface bind and TLS as every request.
    #[cfg_attr(not(feature = "ws"), allow(dead_code))]
    pub(super) connector: Arc<Connector>,
    pub(super) origin: String,
    pub(super) authority: http::uri::Authority,
    opts: TransportOptions,
}

impl std::fmt::Debug for HttpsTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpsTransport")
            .field("origin", &self.origin)
            .finish_non_exhaustive()
    }
}

impl HttpsTransport {
    /// A transport for `origin`, which must be [`DEFAULT_SERVER`] (`config.toml` can't name another
    /// server either, see [`crate::config`]). Same as [`production`](Self::production).
    pub fn new(origin: &str, opts: TransportOptions) -> Result<Self, TransportError> {
        let origin =
            parse_https_origin(origin).map_err(|e| TransportError::Connect(e.to_string()))?;
        if origin != DEFAULT_SERVER {
            return Err(TransportError::Connect(
                "only the built-in server is allowed (api.md §2)".into(),
            ));
        }
        Self::production(opts)
    }

    /// The transport to `https://vault.example.com` at its pinned addresses, bound to the route-check
    /// interface (or, without a pin, through DNS; module docs).
    pub fn production(opts: TransportOptions) -> Result<Self, TransportError> {
        Self::build(
            ServerPin::production(),
            hyper_rustls::HttpsConnectorBuilder::new().with_webpki_roots(),
            opts,
        )
    }

    /// The production transport for **iOS and Android** (`pvault-ffi`, TM-R34): the same pinned
    /// host, addresses, TLS and limits as [`production`](Self::production), but the sockets are not
    /// bound to an interface. Mobile apps can't bind one (no `SO_BINDTODEVICE` on iOS, and the
    /// Tailscale VPN interface has no fixed name on either), so the pin there is the address alone:
    /// the OS routes `100.64.0.0/10` and the tailnet IPv6 range into the VPN while it is up, and
    /// with the VPN down the connect fails. DNS is still never consulted and SNI/certificate/`Host`
    /// are still `vault.example.com`. Never use this on Linux, where the interface bind of
    /// [`production`](Self::production) is the rule (P3A-1).
    pub fn production_unbound(opts: TransportOptions) -> Result<Self, TransportError> {
        Self::build(
            ServerPin::unbound(),
            hyper_rustls::HttpsConnectorBuilder::new().with_webpki_roots(),
            opts,
        )
    }

    /// A transport with another pin and TLS trust: tests only (a local server with a test CA).
    #[cfg(test)]
    fn with_pin(
        pin: ServerPin,
        tls: rustls::ClientConfig,
        opts: TransportOptions,
    ) -> Result<Self, TransportError> {
        Self::build(
            pin,
            hyper_rustls::HttpsConnectorBuilder::new().with_tls_config(tls),
            opts,
        )
    }

    fn build(
        pin: ServerPin,
        tls: hyper_rustls::HttpsConnectorBuilder<WantsSchemes>,
        opts: TransportOptions,
    ) -> Result<Self, TransportError> {
        let origin = format!("https://{}", pin.host);
        let authority: http::uri::Authority = pin
            .host
            .parse()
            .map_err(|_| TransportError::Connect("invalid origin".into()))?;
        let resolver = PinnedResolver {
            host: pin.host.as_str().into(),
            addrs: pin.addrs.into(),
        };
        #[cfg(windows)]
        let pinned = resolver.clone();
        let mut http = HttpConnector::new_with_resolver(resolver);
        // The TLS wrapper below insists on https; this only lets the inner connector see the URI.
        http.enforce_http(false);
        http.set_connect_timeout(Some(opts.connect_timeout));
        http.set_nodelay(true);
        #[cfg(not(windows))]
        if let Some(interface) = pin.interface {
            http.set_interface(interface);
        }
        // Windows has no SO_BINDTODEVICE: bind the source address to the route adapter's.
        #[cfg(windows)]
        let http = win::TailscaleBound::new(
            http,
            pinned,
            opts.connect_timeout,
            win::Bind::from_interface(pin.interface.as_deref()),
        );
        let connector = tls.https_only().enable_http1().wrap_connector(http);
        let client = Client::builder(TokioExecutor::new())
            .pool_idle_timeout(opts.pool_idle_timeout)
            .pool_max_idle_per_host(2)
            // Body buffers go to the socket as they are (no copy into hyper's own buffer).
            .http1_writev(true)
            .build(connector.clone());
        Ok(Self {
            client,
            connector: Arc::new(connector),
            origin,
            authority,
            opts,
        })
    }

    /// The origin requests go to.
    pub fn origin(&self) -> &str {
        &self.origin
    }

    async fn send_inner(&self, mut req: Request) -> Result<Response, TransportError> {
        check_path(&req.path)?;
        let uri: http::Uri = format!("{}{}", self.origin, req.path)
            .parse()
            .map_err(|_| TransportError::Io("invalid request path".into()))?;
        // Belt and braces: the path can't move the request to another origin.
        if uri.scheme_str() != Some("https") || uri.authority() != Some(&self.authority) {
            return Err(TransportError::Io("invalid request path".into()));
        }
        let http_req = build_request(&mut req, uri, &[])?;
        let resp = self.client.request(http_req).await.map_err(|e| {
            if e.is_connect() {
                TransportError::Connect(error_chain(&e))
            } else {
                TransportError::Io(error_chain(&e))
            }
        })?;
        read_response(resp, self.opts.max_response_bytes).await
    }
}

/// Fetches a small public file over the ordinary internet (DNS, Web PKI, `http` or `https`): the
/// vendor EK certificates of crypto §26.11.1 and the issuers their AIA links name. Never the
/// vault server, never with account data. At most `max` bytes, 15 s, no redirects followed.
pub async fn fetch_public(url: &str, max: usize) -> Result<Vec<u8>, TransportError> {
    let uri: http::Uri = url
        .parse()
        .map_err(|_| TransportError::Io("invalid URL".into()))?;
    if !matches!(uri.scheme_str(), Some("https" | "http")) || uri.authority().is_none() {
        return Err(TransportError::Io("invalid URL".into()));
    }
    let mut http = HttpConnector::new();
    http.enforce_http(false);
    http.set_connect_timeout(Some(std::time::Duration::from_secs(10)));
    let connector = hyper_rustls::HttpsConnectorBuilder::new()
        .with_webpki_roots()
        .https_or_http()
        .enable_http1()
        .wrap_connector(http);
    let client: Client<_, http_body_util_empty::Empty> =
        Client::builder(TokioExecutor::new()).build(connector);
    let req = http::Request::builder()
        .method(http::Method::GET)
        .uri(uri)
        .body(http_body_util_empty::Empty)
        .map_err(|_| TransportError::Io("invalid request".into()))?;
    let fut = async {
        let resp = client.request(req).await.map_err(|e| {
            if e.is_connect() {
                TransportError::Connect(error_chain(&e))
            } else {
                TransportError::Io(error_chain(&e))
            }
        })?;
        read_response(resp, max).await
    };
    let r = tokio::time::timeout(std::time::Duration::from_secs(15), fut)
        .await
        .map_err(|_| TransportError::Io("timed out".into()))??;
    if r.status != 200 {
        return Err(TransportError::Io(format!("HTTP {}", r.status)));
    }
    Ok(r.body.clone())
}

/// An empty request body (no `http-body-util` dependency for one GET).
mod http_body_util_empty {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use hyper::body::{Body, Bytes, Frame, SizeHint};

    #[derive(Debug, Clone, Copy, Default)]
    pub struct Empty;

    impl Body for Empty {
        type Data = Bytes;
        type Error = std::convert::Infallible;

        fn poll_frame(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
            Poll::Ready(None)
        }

        fn is_end_stream(&self) -> bool {
            true
        }

        fn size_hint(&self) -> SizeHint {
            SizeHint::with_exact(0)
        }
    }
}

/// An error and its sources, joined (hyper's top-level message alone is often just "client error").
/// These come from hyper, rustls and the OS; none of them quotes a body.
pub(super) fn error_chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut src = e.source();
    while let Some(inner) = src {
        s.push_str(": ");
        s.push_str(&inner.to_string());
        src = inner.source();
    }
    s
}

impl Transport for HttpsTransport {
    async fn send(&self, req: Request) -> Result<Response, TransportError> {
        tokio::time::timeout(self.opts.request_timeout, self.send_inner(req))
            .await
            .unwrap_or(Err(TransportError::Timeout))
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::time::Duration;

    use p256::ecdsa::{DerSignature, SigningKey};
    use p256::pkcs8::EncodePrivateKey as _;
    use pvault_core::client::Method;
    use pvault_core::rng::{OsRng, SecureRng as _};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use x509_cert::builder::profile::BuilderProfile;
    use x509_cert::builder::{Builder, CertificateBuilder};
    use x509_cert::certificate::TbsCertificate;
    use x509_cert::der::Encode as _;
    use x509_cert::der::asn1::Ia5String;
    use x509_cert::der::oid::ObjectIdentifier;
    use x509_cert::ext::pkix::name::GeneralName;
    use x509_cert::ext::pkix::{
        BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages, SubjectAltName,
    };
    use x509_cert::ext::{Extension, ToExtension as _};
    use x509_cert::name::Name as X509Name;
    use x509_cert::serial_number::SerialNumber;
    use x509_cert::spki::{SubjectPublicKeyInfoOwned, SubjectPublicKeyInfoRef};
    use x509_cert::time::Validity;

    use super::*;

    /// A name that can't resolve (RFC 6761 `.invalid`): a connect that works proves no DNS.
    const HOST: &str = "vault.invalid";

    fn provider() -> Arc<rustls::crypto::CryptoProvider> {
        Arc::new(rustls::crypto::aws_lc_rs::default_provider())
    }

    struct Profile {
        issuer: X509Name,
        subject: X509Name,
        /// `None` = CA; `Some(name)` = a server leaf for `name`.
        dns: Option<String>,
    }

    impl BuilderProfile for Profile {
        fn get_issuer(&self, _subject: &X509Name) -> X509Name {
            self.issuer.clone()
        }
        fn get_subject(&self) -> X509Name {
            self.subject.clone()
        }
        fn build_extensions(
            &self,
            _spk: SubjectPublicKeyInfoRef<'_>,
            _issuer_spk: SubjectPublicKeyInfoRef<'_>,
            tbs: &TbsCertificate,
        ) -> x509_cert::builder::Result<Vec<Extension>> {
            let mut v: Vec<Extension> = Vec::new();
            let bc = BasicConstraints {
                ca: self.dns.is_none(),
                path_len_constraint: None,
            };
            v.push((&bc).to_extension(tbs.subject(), &v)?);
            let ku = match self.dns {
                None => KeyUsage(KeyUsages::KeyCertSign | KeyUsages::CRLSign),
                Some(_) => KeyUsage(KeyUsages::DigitalSignature.into()),
            };
            v.push((&ku).to_extension(tbs.subject(), &v)?);
            if let Some(dns) = &self.dns {
                let san = SubjectAltName(vec![GeneralName::DnsName(
                    Ia5String::new(dns.as_str()).unwrap(),
                )]);
                v.push((&san).to_extension(tbs.subject(), &v)?);
                let eku = ExtendedKeyUsage(vec![ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.1")]);
                v.push((&eku).to_extension(tbs.subject(), &v)?);
            }
            Ok(v)
        }
    }

    fn key() -> SigningKey {
        SigningKey::from_slice(&OsRng.array::<32>().unwrap()).unwrap()
    }

    fn cert(
        profile: Profile,
        subject: &SigningKey,
        signer: &SigningKey,
    ) -> CertificateDer<'static> {
        let spki = SubjectPublicKeyInfoOwned::from_key(subject.verifying_key()).unwrap();
        let serial = SerialNumber::new(&OsRng.array::<8>().unwrap()[..]).unwrap();
        let validity = Validity::from_now(Duration::from_secs(86_400)).unwrap();
        let b = CertificateBuilder::new(profile, serial, validity, spki).unwrap();
        CertificateDer::from(
            b.build::<_, DerSignature>(signer)
                .unwrap()
                .to_der()
                .unwrap(),
        )
    }

    /// A test CA and a server leaf for `leaf_name` it signed.
    struct TestPki {
        root: CertificateDer<'static>,
        leaf: CertificateDer<'static>,
        leaf_key: PrivateKeyDer<'static>,
    }

    fn pki(leaf_name: &str) -> TestPki {
        let root_key = key();
        let leaf_key = key();
        let root_name: X509Name = "CN=pvault transport test root".parse().unwrap();
        let root = cert(
            Profile {
                issuer: root_name.clone(),
                subject: root_name.clone(),
                dns: None,
            },
            &root_key,
            &root_key,
        );
        let leaf = cert(
            Profile {
                issuer: root_name,
                subject: format!("CN={leaf_name}").parse().unwrap(),
                dns: Some(leaf_name.to_owned()),
            },
            &leaf_key,
            &root_key,
        );
        let der = leaf_key.to_pkcs8_der().unwrap();
        TestPki {
            root,
            leaf,
            leaf_key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der.as_bytes().to_vec())),
        }
    }

    /// What the test server saw on its one connection.
    #[derive(Debug)]
    struct Seen {
        sni: Option<String>,
        host: Option<String>,
    }

    /// A one-connection TLS server on 127.0.0.1 presenting `pki`'s leaf. Answers `204`.
    fn serve(pki: &TestPki) -> (SocketAddr, mpsc::Receiver<Seen>) {
        let config = rustls::ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![pki.leaf.clone()], pki.leaf_key.clone_key())
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let Ok((tcp, _)) = listener.accept() else {
                return;
            };
            tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let conn = rustls::ServerConnection::new(Arc::new(config)).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, tcp);
            let mut req = Vec::new();
            let mut buf = [0u8; 1024];
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                match tls.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => req.extend_from_slice(&buf[..n]),
                }
            }
            let text = String::from_utf8_lossy(&req).into_owned();
            let host = text
                .lines()
                .find_map(|l| l.strip_prefix("host: ").map(str::to_owned));
            let sni = tls.conn.server_name().map(str::to_owned);
            if !req.is_empty() {
                let _ = tls.write_all(b"HTTP/1.1 204 No Content\r\nconnection: close\r\n\r\n");
                let _ = tls.flush();
            }
            let _ = tx.send(Seen { sni, host });
        });
        (addr, rx)
    }

    fn client_tls(root: &CertificateDer<'static>) -> rustls::ClientConfig {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(root.clone()).unwrap();
        rustls::ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth()
    }

    fn opts() -> TransportOptions {
        TransportOptions {
            connect_timeout: Duration::from_secs(3),
            request_timeout: Duration::from_secs(10),
            ..TransportOptions::default()
        }
    }

    fn get(path: &str) -> Request {
        Request {
            method: Method::Get,
            path: path.into(),
            headers: vec![],
            body: None,
        }
    }

    fn pin(addr: SocketAddr, interface: Option<&str>) -> ServerPin {
        ServerPin {
            host: HOST.into(),
            addrs: vec![addr],
            interface: interface.map(str::to_owned),
        }
    }

    /// P3A-1: the name `vault.invalid` can't resolve, yet the request reaches the pinned address,
    /// with SNI and `Host` set to the name.
    #[tokio::test]
    async fn pinned_address_no_dns() {
        let pki = pki(HOST);
        let (addr, seen) = serve(&pki);
        let t = HttpsTransport::with_pin(pin(addr, None), client_tls(&pki.root), opts()).unwrap();
        let r = t.send(get("/v1/meta")).await.unwrap();
        assert_eq!(r.status, 204);
        let seen = seen.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(seen.sni.as_deref(), Some(HOST));
        assert_eq!(seen.host.as_deref(), Some(HOST));
    }

    /// api.md §21.3: without a pin the host name goes through the OS resolver, and SNI / `Host` /
    /// the certificate still name it.
    #[tokio::test]
    async fn unpinned_resolves_the_host_through_dns() {
        let pki = pki("localhost");
        let p = ServerPin {
            host: "localhost".into(),
            addrs: Vec::new(),
            interface: None,
        };
        let t = HttpsTransport::with_pin(p, client_tls(&pki.root), opts()).unwrap();
        // Nothing listens on 443 here, so the connect fails, but only after resolving: a connect
        // error, never "refusing to resolve".
        let e = t.send(get("/v1/meta")).await.unwrap_err();
        assert!(matches!(e, TransportError::Connect(_)), "{e:?}");
        assert!(!e.to_string().contains("refusing to resolve"), "{e}");
    }

    /// P3A-1: the pinned address answering with a valid certificate for another name fails.
    #[tokio::test]
    async fn pinned_address_with_another_name_fails() {
        let pki = pki("other.invalid");
        let (addr, _seen) = serve(&pki);
        let t = HttpsTransport::with_pin(pin(addr, None), client_tls(&pki.root), opts()).unwrap();
        let e = t.send(get("/v1/meta")).await.unwrap_err();
        assert!(matches!(e, TransportError::Connect(_)), "{e:?}");
        assert!(e.to_string().contains("certificate"), "{e}");
    }

    /// P3A-1: the resolver never answers another name, so no other host can be reached.
    #[test]
    fn resolver_answers_only_the_pinned_name() {
        use tower_service::Service as _;
        let pinned: Vec<SocketAddr> = vec!["100.64.0.10:443".parse().unwrap()];
        let mut r = PinnedResolver {
            host: SERVER_HOST.into(),
            addrs: pinned.clone().into(),
        };
        let name = |s: &str| -> Name { s.parse().unwrap() };
        let now = |f: ResolveFuture| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(f)
        };
        let got: Vec<SocketAddr> = now(r.call(name(SERVER_HOST))).unwrap().collect();
        assert_eq!(got, pinned);
        assert!(now(r.call(name("evil.example"))).is_err());
        assert!(now(r.call(name("localhost"))).is_err());
        // Without a pin (api.md §21.3) the OS resolves the server's name only: another name is
        // still refused before any lookup.
        let mut dns = PinnedResolver {
            host: "localhost".into(),
            addrs: Vec::new().into(),
        };
        assert!(now(dns.call(name("evil.example"))).is_err());
        let local: Vec<SocketAddr> = now(dns.call(name("localhost"))).unwrap().collect();
        assert!(
            local
                .iter()
                .all(|a| a.ip().is_loopback() && a.port() == 443)
        );
    }

    /// P3A-1 route check: a socket bound to a missing interface can't connect, even to a live
    /// server on loopback. (The production pin binds `tailscale0`.)
    #[tokio::test]
    async fn missing_interface_refuses() {
        let pki = pki(HOST);
        let (addr, _seen) = serve(&pki);
        let t =
            HttpsTransport::with_pin(pin(addr, Some("pvnoexist0")), client_tls(&pki.root), opts())
                .unwrap();
        let e = t.send(get("/v1/meta")).await.unwrap_err();
        assert!(matches!(e, TransportError::Connect(_)), "{e:?}");
        // Another real interface isn't the server's route either: loopback traffic can't leave
        // through a socket bound elsewhere, so this must fail too unless the box has no `lo`.
        let t = HttpsTransport::with_pin(
            pin(addr, Some(TAILSCALE_INTERFACE)),
            client_tls(&pki.root),
            opts(),
        )
        .unwrap();
        assert!(t.send(get("/v1/meta")).await.is_err());
    }

    #[test]
    fn only_the_builtin_origin() {
        let t = HttpsTransport::new(&format!("{DEFAULT_SERVER}/"), TransportOptions::default())
            .unwrap();
        assert_eq!(t.origin(), DEFAULT_SERVER);
        for bad in [
            format!("http://{SERVER_HOST}"),
            format!("{DEFAULT_SERVER}/x"),
            "https://localhost:9".to_owned(),
            "https://evil.example".to_owned(),
            format!("{DEFAULT_SERVER}:8443"),
        ] {
            assert!(
                HttpsTransport::new(&bad, TransportOptions::default()).is_err(),
                "{bad}"
            );
        }
        let p = ServerPin::production();
        assert_eq!(p.addrs, server_addrs());
        assert_eq!(p.interface.as_deref(), route_interface());
        assert_eq!(p.host, SERVER_HOST);
        // The mobile pin (pvault-ffi): same host and addresses, no interface.
        let m = ServerPin::unbound();
        assert_eq!((m.host, m.addrs, m.interface), (p.host, p.addrs, None));
        let t = HttpsTransport::production_unbound(TransportOptions::default()).unwrap();
        assert_eq!(t.origin(), DEFAULT_SERVER);
    }

    #[tokio::test]
    async fn bad_path_never_leaves() {
        let t = HttpsTransport::production(TransportOptions::default()).unwrap();
        let e = t.send(get("//evil.example/v1/meta")).await.unwrap_err();
        assert_eq!(e, TransportError::Io("invalid request path".into()));
    }

    /// Nothing listens on port 9: a connect error, not a hang.
    #[tokio::test]
    async fn connect_error_is_connect() {
        let pki = pki(HOST);
        let addr: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let t = HttpsTransport::with_pin(pin(addr, None), client_tls(&pki.root), opts()).unwrap();
        let e = t.send(get("/v1/meta")).await.unwrap_err();
        assert!(matches!(e, TransportError::Connect(_)), "{e:?}");
    }

    /// The production path end to end: `tailscale0`, the pinned IPs, Web PKI for the real name.
    /// `/v1/meta` needs no credentials (and from the server itself Caddy's device gate answers 403,
    /// which is still an HTTP answer over the pinned TLS). Needs the tailnet, so not in CI.
    #[tokio::test]
    #[ignore = "needs the tailnet (tailscale0) and vault.example.com"]
    async fn real_server_over_the_pin() {
        let t = HttpsTransport::production(TransportOptions::default()).unwrap();
        for _ in 0..2 {
            let r = t.send(get("/v1/meta")).await.unwrap();
            assert!((200..500).contains(&r.status), "{r:?}");
        }
    }
}
