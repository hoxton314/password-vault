//! Gate 2 (api.md §1.2, §1.2a; tailscale-gate §2.1, §4.5). Runs on every request on `server.sock`
//! before routing, including static files and unknown paths.
//!
//! 1. Exactly one `X-Pvault-Peer` header (Caddy overwrites it with the immediate peer), a bare IP in
//!    `100.64.0.0/10` or `fd7a:115c:a1e0::/48`. `X-Forwarded-*` are never read.
//! 2. Ask the whois source ([`WhoisSource`]; in production the `pvault-whois` shim, [`ShimClient`],
//!    1 s timeout). Positive answers are cached ≤ 10 s per IP; no negative cache.
//! 3. Allow only if `login` equals the owner's login exactly, `tagged == false`, `self == false` and
//!    `node_stable_id` is in `clients.conf` ([`ClientsList`], reloaded on SIGHUP; missing or
//!    unparsable → deny all).
//! 4. Anything else → **403 `gate_denied`** with no detail; the shim being down or not the shim
//!    (peer uid) → **503 `unavailable`**. Denials are audited, aggregated to one row per node per
//!    10 min; the node name is recorded only for the owner's own (unlisted) nodes.
//! 5. The request carries a [`NodeIdentity`] (extractor) for sessions, audit and rate limits.
//!
//! The policy is here; the source is a trait, so tests use a fake with configurable identities and
//! still exercise the real policy.

mod clients;
mod shim_client;

use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};

use axum::extract::{FromRequestParts, Request};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use http::HeaderMap;
use http::request::Parts;
use pvault_whois::{WhoisReply, parse_tailnet_ip};
use serde_json::json;

pub use clients::{ClientsError, ClientsList};
pub use shim_client::ShimClient;

use crate::clock::Clock;
use crate::db::audit::{AuditEntry, Outcome};
use crate::error::ApiError;
use crate::policy::{Cidr, PeerBinding};
use crate::state::AppState;

/// A boxed `Send` future (the trait is object-safe without `async_trait`).
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The header Caddy sets (`header_up X-Pvault-Peer {http.request.remote.host}`).
pub const PEER_HEADER: &str = "x-pvault-peer";

/// Positive whois cache lifetime (api.md §1.2: ≤ 10 s).
pub const WHOIS_CACHE_MS: i64 = 10_000;
/// Cache entries kept at most (cleared when exceeded).
const WHOIS_CACHE_MAX: usize = 256;
/// Gate denials are audited at most once per node per this window (data-model §5.2: 10 min).
pub const DENIAL_AUDIT_WINDOW_MS: i64 = 10 * 60 * 1000;

/// A whois lookup failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WhoisError {
    /// tailscaled has no node for this IP.
    NotFound,
    /// The shim can't be reached, or the socket peer isn't the shim (→ 503).
    Unavailable,
    /// No answer within the timeout.
    Timeout,
    /// An unexpected status or body.
    Protocol,
}

/// "Who is tailnet IP X?" The production implementation is [`ShimClient`].
pub trait WhoisSource: Send + Sync + 'static {
    /// Looks `ip` up.
    fn whois(&self, ip: IpAddr) -> BoxFuture<'_, Result<WhoisReply, WhoisError>>;
}

/// The caller's peer, as established by the gate (api.md §21.1 "Peer identity").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeIdentity {
    /// The per-peer key for rate limits and audit (`peer_key`, data-model §20.5): the Tailscale
    /// StableID with gate `tailscale`; with gate `none` the peer address, IPv4 exact and IPv6 its /64.
    pub node_stable_id: String,
    /// Short node name (audit, alerts); with gate `none` the peer address.
    pub node_name: String,
    /// The peer IP from `X-Pvault-Peer`.
    pub peer_ip: IpAddr,
}

impl NodeIdentity {
    /// A tailscale-gate identity (session key = node).
    pub fn tailscale(node_stable_id: String, node_name: String, peer_ip: IpAddr) -> Self {
        Self {
            node_stable_id,
            node_name,
            peer_ip,
        }
    }

    /// A `none`-gate identity for `ip` (api.md §21.1).
    pub fn from_address(ip: IpAddr) -> Self {
        let ip = crate::policy::canonical_ip(ip);
        Self {
            node_stable_id: crate::policy::peer_prefix(ip),
            node_name: ip.to_string(),
            peer_ip: ip,
        }
    }

    /// What a session of this peer is bound to (`sessions.peer_key`, data-model §20.5) under
    /// `policy.sessions.peer_binding`: the StableID (`node`), the address (`exact`), its prefix
    /// (`prefix`: IPv4 /32, IPv6 /64) or the empty string (`off`).
    pub fn session_key(&self, binding: PeerBinding) -> String {
        let ip = crate::policy::canonical_ip(self.peer_ip);
        match binding {
            PeerBinding::Node => self.node_stable_id.clone(),
            PeerBinding::Exact => ip.to_string(),
            PeerBinding::Prefix => crate::policy::peer_prefix(ip),
            PeerBinding::Off => String::new(),
        }
    }
}

/// Gate `none` (api.md §21.1): the request came through the trusted proxy socket and, if
/// `gate.sources` is non-empty, the peer address is inside one of its CIDRs.
#[derive(Debug, Clone)]
pub struct NoneGate {
    /// `policy.gate.sources` (empty = any address the proxy forwards).
    pub sources: Vec<Cidr>,
    /// `policy.sessions.peer_binding`.
    pub binding: PeerBinding,
}

impl<S: Send + Sync> FromRequestParts<S> for NodeIdentity {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<NodeIdentity>()
            .cloned()
            .ok_or_else(|| {
                tracing::error!("NodeIdentity missing: route not behind the gate");
                ApiError::internal()
            })
    }
}

/// Why the gate refused (for the audit row; never sent to the client).
#[derive(Debug, Clone)]
pub struct GateDenial {
    /// Short reason: `header`, `whois_not_found`, `whois_unavailable`, `whois_timeout`,
    /// `whois_protocol`, `login`, `tagged`, `self`, `not_listed`, `no_clients_list`, `source` (gate
    /// `none`: outside `gate.sources`).
    pub reason: &'static str,
    /// The whois answer, when there was one.
    pub reply: Option<WhoisReply>,
    /// 503 instead of 403.
    pub unavailable: bool,
}

impl GateDenial {
    fn new(reason: &'static str) -> Self {
        Self {
            reason,
            reply: None,
            unavailable: false,
        }
    }

    /// The API error to send.
    pub fn to_api_error(&self) -> ApiError {
        if self.unavailable {
            ApiError::unavailable()
        } else {
            ApiError::gate_denied()
        }
    }
}

/// Gate state: whois source, owner login, client list, cache.
pub struct Gate {
    source: Arc<dyn WhoisSource>,
    logins: Vec<String>,
    none: Option<NoneGate>,
    clients_path: Option<PathBuf>,
    clients: RwLock<Option<Arc<ClientsList>>>,
    cache: Mutex<HashMap<IpAddr, (WhoisReply, i64)>>,
    denial_audit: Mutex<HashMap<String, i64>>,
    clock: Arc<dyn Clock>,
}

impl Gate {
    /// A gate reading `clients_path` now (and on [`reload_clients`](Self::reload_clients)).
    pub fn new(
        source: Arc<dyn WhoisSource>,
        owner_login: String,
        clients_path: PathBuf,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let g = Self {
            source,
            logins: vec![owner_login],
            none: None,
            clients_path: Some(clients_path),
            clients: RwLock::new(None),
            cache: Mutex::new(HashMap::new()),
            denial_audit: Mutex::new(HashMap::new()),
            clock,
        };
        if let Err(e) = g.reload_clients() {
            tracing::error!(error = %e, "clients.conf rejected; gate denies every request");
        }
        g
    }

    /// A gate with a fixed client list (tests); `None` = deny all.
    pub fn with_clients(
        source: Arc<dyn WhoisSource>,
        owner_login: String,
        clients: Option<ClientsList>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            source,
            logins: vec![owner_login],
            none: None,
            clients_path: None,
            clients: RwLock::new(clients.map(Arc::new)),
            cache: Mutex::new(HashMap::new()),
            denial_audit: Mutex::new(HashMap::new()),
            clock,
        }
    }

    /// Lets in every login of `logins` (`policy.gate.tailscale.logins`, api.md §21.1) instead of the
    /// one owner login. An empty list keeps the current one.
    pub fn with_logins(mut self, logins: Vec<String>) -> Self {
        if !logins.is_empty() {
            self.logins = logins;
        }
        self
    }

    /// A gate in mode `none` (api.md §21.1): no whois, no client list.
    pub fn new_none(none: NoneGate, clock: Arc<dyn Clock>) -> Self {
        Self {
            source: Arc::new(NoWhois),
            logins: Vec::new(),
            none: Some(none),
            clients_path: None,
            clients: RwLock::new(None),
            cache: Mutex::new(HashMap::new()),
            denial_audit: Mutex::new(HashMap::new()),
            clock,
        }
    }

    /// The mode: `true` for gate `tailscale`.
    pub fn is_tailscale(&self) -> bool {
        self.none.is_none()
    }

    /// Whether `ip` is an allowed network source for keyless enrolments and web sign-ins (crypto
    /// §26.4, D86): with gate `tailscale` every request already came from a `clients.conf` node; with
    /// `none` the address must be inside a non-empty `gate.sources`.
    pub fn source_allowed_for_keyless(&self, ip: IpAddr) -> bool {
        match &self.none {
            None => true,
            Some(n) => !n.sources.is_empty() && n.sources.iter().any(|c| c.contains(ip)),
        }
    }

    /// Re-reads `clients.conf` (SIGHUP). On any error the list becomes "deny all" and the error is
    /// returned. Returns the number of listed nodes. The whois cache is cleared either way.
    pub fn reload_clients(&self) -> Result<usize, ClientsError> {
        let loaded = match &self.clients_path {
            Some(p) => ClientsList::load(p),
            None => return Ok(self.clients_snapshot().map_or(0, |c| c.len())),
        };
        self.clear_cache();
        let mut slot = self.clients.write().unwrap_or_else(|e| e.into_inner());
        match loaded {
            Ok(list) => {
                let n = list.len();
                *slot = Some(Arc::new(list));
                Ok(n)
            }
            Err(e) => {
                *slot = None;
                Err(e)
            }
        }
    }

    /// Replaces the client list (tests); `None` = deny all.
    pub fn set_clients(&self, clients: Option<ClientsList>) {
        *self.clients.write().unwrap_or_else(|e| e.into_inner()) = clients.map(Arc::new);
        self.clear_cache();
    }

    fn clients_snapshot(&self) -> Option<Arc<ClientsList>> {
        self.clients
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn clear_cache(&self) {
        self.cache.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    /// The whois source itself (uncached), for `/readyz`.
    pub fn source(&self) -> &dyn WhoisSource {
        self.source.as_ref()
    }

    async fn whois_cached(&self, ip: IpAddr) -> Result<WhoisReply, WhoisError> {
        let now = self.clock.now_ms();
        if let Some((reply, at)) = self
            .cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&ip)
            .cloned()
            && now >= at
            && now - at < WHOIS_CACHE_MS
        {
            return Ok(reply);
        }
        let reply = self.source.whois(ip).await?;
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if cache.len() >= WHOIS_CACHE_MAX {
            cache.clear();
        }
        cache.insert(ip, (reply.clone(), now));
        Ok(reply)
    }

    /// The whole check of api.md §1.2 on a request's headers.
    pub async fn check(&self, headers: &HeaderMap) -> Result<NodeIdentity, GateDenial> {
        let mut values = headers.get_all(PEER_HEADER).iter();
        let (Some(v), None) = (values.next(), values.next()) else {
            return Err(GateDenial::new("header"));
        };
        let ip = if self.none.is_some() {
            // api.md §21.2: with `none` any bare address is accepted (the admin's proxy decides).
            v.to_str()
                .ok()
                .filter(|s| !s.is_empty() && s.len() <= 45 && s.trim() == *s)
                .and_then(|s| s.parse::<IpAddr>().ok())
        } else {
            v.to_str().ok().and_then(parse_tailnet_ip)
        }
        .ok_or_else(|| GateDenial::new("header"))?;
        self.check_ip(ip).await
    }

    /// Steps 2–3 of api.md §1.2 for a peer IP already taken from `X-Pvault-Peer` (the WebSocket's
    /// periodic re-check, api.md §18.5; the 10 s positive cache applies).
    pub async fn check_ip(&self, ip: IpAddr) -> Result<NodeIdentity, GateDenial> {
        if let Some(n) = &self.none {
            if !n.sources.is_empty() && !n.sources.iter().any(|c| c.contains(ip)) {
                return Err(GateDenial::new("source"));
            }
            return Ok(NodeIdentity::from_address(ip));
        }
        let reply = self.whois_cached(ip).await.map_err(|e| GateDenial {
            reason: match e {
                WhoisError::NotFound => "whois_not_found",
                WhoisError::Unavailable => "whois_unavailable",
                WhoisError::Timeout => "whois_timeout",
                WhoisError::Protocol => "whois_protocol",
            },
            reply: None,
            unavailable: e == WhoisError::Unavailable,
        })?;
        let deny = |reason| GateDenial {
            reason,
            reply: Some(reply.clone()),
            unavailable: false,
        };
        if !self.logins.contains(&reply.login) {
            return Err(deny("login"));
        }
        if reply.tagged {
            return Err(deny("tagged"));
        }
        if reply.is_self {
            return Err(deny("self"));
        }
        let Some(clients) = self.clients_snapshot() else {
            return Err(deny("no_clients_list"));
        };
        if !clients.contains(&reply.node_stable_id) {
            return Err(deny("not_listed"));
        }
        Ok(NodeIdentity::tailscale(
            reply.node_stable_id,
            reply.node_name,
            ip,
        ))
    }

    /// Whether this denial should be written to the audit log now (one row per node per 10 min), and
    /// the aggregation key. Owner-login nodes aggregate per StableID; everything else shares one key.
    fn denial_audit_due(&self, denial: &GateDenial) -> bool {
        let key = match &denial.reply {
            Some(r) if self.is_owner(r) => r.node_stable_id.clone(),
            _ => String::from("*"),
        };
        let now = self.clock.now_ms();
        let mut m = self.denial_audit.lock().unwrap_or_else(|e| e.into_inner());
        if m.len() > 1024 {
            m.clear();
        }
        match m.get(&key) {
            Some(&at) if now >= at && now - at < DENIAL_AUDIT_WINDOW_MS => false,
            _ => {
                m.insert(key, now);
                true
            }
        }
    }

    fn is_owner(&self, r: &WhoisReply) -> bool {
        self.logins.contains(&r.login)
    }
}

/// The whois source of a `none` gate: never asked.
struct NoWhois;

impl WhoisSource for NoWhois {
    fn whois(&self, _: IpAddr) -> BoxFuture<'_, Result<WhoisReply, WhoisError>> {
        Box::pin(async { Err(WhoisError::Unavailable) })
    }
}

/// The gate middleware for the `server.sock` router (installed by [`crate::app`]).
pub async fn middleware(mut req: Request, next: Next) -> Response {
    let Some(state) = req.extensions().get::<AppState>().cloned() else {
        tracing::error!("AppState missing in gate middleware");
        return ApiError::internal().into_response();
    };
    match state.gate.check(req.headers()).await {
        Ok(node) => {
            crate::http::log::set_node(&req, &node.node_name);
            req.extensions_mut().insert(node);
            next.run(req).await
        }
        Err(denial) => {
            crate::http::log::set_node(&req, "-");
            if state.gate.denial_audit_due(&denial) {
                audit_denial(&state, &denial).await;
            }
            denial.to_api_error().into_response()
        }
    }
}

async fn audit_denial(state: &AppState, denial: &GateDenial) {
    let mut e = AuditEntry::new("gate_denied", Outcome::Denied).detail(
        json!({ "reason": denial.reason, "aggregated_min": DENIAL_AUDIT_WINDOW_MS / 60_000 }),
    );
    if let Some(r) = &denial.reply
        && state.gate.is_owner(r)
    {
        // A listed login on an unlisted node is audited with its name (api.md §1.2 step 4).
        e.node_stable_id = Some(r.node_stable_id.clone());
        e.node_name = Some(r.node_name.clone());
    }
    let now = state.clock.now_ms();
    if state
        .db
        .write(move |c| crate::db::audit::record(c, now, &e).map(drop))
        .await
        .is_err()
    {
        tracing::warn!("could not write the gate_denied audit row");
    }
}
