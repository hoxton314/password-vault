//! The network part of the deployment profile (install-policy.md §3.11, api.md §21.3, TM-R34
//! revised): the optional server pin and the client route check.
//!
//! Plain `std` Rust with no crate imports: `build.rs` compiles this file too (`#[path]`).
//!
//! - `PVAULT_SERVER_HOST` is required (with no host at all the build uses the placeholder profile).
//! - `PVAULT_SERVER_IPV4` / `PVAULT_SERVER_IPV6` are each optional. With at least one, native
//!   clients connect only to the pinned addresses and never ask DNS (unchanged). With neither, they
//!   resolve the host name and rely on Web PKI alone (⚠).
//! - `PVAULT_ROUTE_CHECK`: `tailscale` (default), `vpn:<interface>` or `none` (⚠).
//!   - `tailscale`: every pinned address must be a Tailscale address (100.64.0.0/10,
//!     fd7a:115c:a1e0::/48), as before; sockets are bound to `tailscale0`.
//!   - `vpn:<iface>`: any unicast address (a WireGuard address, for example); sockets are bound to
//!     that interface.
//!   - `none`: no route check.
//!   - Without pinned addresses only `none` is possible, and it must be written out: a build never
//!     drops the route check silently.

#![allow(dead_code)]

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

/// The key of the route-check mode.
pub const ROUTE_CHECK_KEY: &str = "PVAULT_ROUTE_CHECK";

/// The interface Tailscale creates on Linux.
pub const TAILSCALE_INTERFACE: &str = "tailscale0";

/// How a native client makes sure its packets to the server take the expected route (api.md §21.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RouteCheck<S = &'static str> {
    /// Bind to `tailscale0` (Linux), the Tailscale adapter's address (Windows), or the mobile VPN
    /// checks (api.md §16). The default.
    Tailscale,
    /// Bind to the named VPN interface (`SO_BINDTODEVICE`; Windows: that adapter's address; mobile:
    /// the same, interface-agnostic, VPN checks).
    Vpn(S),
    /// No route check (⚠).
    None,
}

impl<S: AsRef<str>> RouteCheck<S> {
    /// The interface sockets must be bound to, if any (`tailscale0` for [`RouteCheck::Tailscale`]).
    pub fn interface(&self) -> Option<&str> {
        match self {
            Self::Tailscale => Some(TAILSCALE_INTERFACE),
            Self::Vpn(i) => Some(i.as_ref()),
            Self::None => None,
        }
    }

    /// The profile word: `tailscale`, `vpn:<iface>` or `none`.
    pub fn to_profile_value(&self) -> String {
        match self {
            Self::Tailscale => "tailscale".into(),
            Self::Vpn(i) => format!("vpn:{}", i.as_ref()),
            Self::None => "none".into(),
        }
    }
}

/// Parses the route-check value.
pub fn parse_route_check(v: &str) -> Result<RouteCheck<String>, String> {
    match v {
        "tailscale" => Ok(RouteCheck::Tailscale),
        "none" => Ok(RouteCheck::None),
        _ => match v.strip_prefix("vpn:") {
            Some(iface) if valid_interface(iface) => Ok(RouteCheck::Vpn(iface.to_owned())),
            Some(_) => {
                Err("vpn:<interface>: 1-15 characters of letters, digits, '_', '-', '.'".into())
            }
            None => Err("expected tailscale, vpn:<interface> or none".into()),
        },
    }
}

/// A Linux interface name (`IFNAMSIZ` − 1 = 15 bytes, no `/`, whitespace or `:`), restricted to the
/// characters interface names use in practice.
pub fn valid_interface(name: &str) -> bool {
    (1..=15).contains(&name.len())
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// `100.64.0.0/10`.
pub fn is_tailscale_v4(a: Ipv4Addr) -> bool {
    let o = a.octets();
    o[0] == 100 && (64..128).contains(&o[1])
}

/// `fd7a:115c:a1e0::/48`.
pub fn is_tailscale_v6(a: Ipv6Addr) -> bool {
    a.segments()[0..3] == [0xfd7a, 0x115c, 0xa1e0]
}

/// The resolved network profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkProfile {
    /// The pinned IPv4 address, if any.
    pub ipv4: Option<Ipv4Addr>,
    /// The pinned IPv6 address, if any.
    pub ipv6: Option<Ipv6Addr>,
    /// The route check.
    pub route: RouteCheck<String>,
}

/// Why the network part of the profile is unusable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkError(pub String);

impl fmt::Display for NetworkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for NetworkError {}

impl NetworkProfile {
    /// Checks the addresses (each optional) against the route-check value (default `tailscale`).
    pub fn parse(
        ipv4: Option<&str>,
        ipv6: Option<&str>,
        route: Option<&str>,
    ) -> Result<Self, NetworkError> {
        let err = |s: String| NetworkError(s);
        let route = match route {
            Some(v) => {
                parse_route_check(v.trim()).map_err(|e| err(format!("{ROUTE_CHECK_KEY}: {e}")))?
            }
            None => RouteCheck::Tailscale,
        };
        let ipv4 = ipv4
            .map(|v| {
                v.trim()
                    .parse::<Ipv4Addr>()
                    .map_err(|_| err(format!("PVAULT_SERVER_IPV4: not an IPv4 address: {v:?}")))
            })
            .transpose()?;
        let ipv6 = ipv6
            .map(|v| {
                v.trim()
                    .parse::<Ipv6Addr>()
                    .map_err(|_| err(format!("PVAULT_SERVER_IPV6: not an IPv6 address: {v:?}")))
            })
            .transpose()?;
        if ipv4.is_none() && ipv6.is_none() && route != RouteCheck::None {
            return Err(err(format!(
                "no pinned server address (PVAULT_SERVER_IPV4/IPV6 empty): clients would use DNS + \
                 Web PKI only, where no route can be checked; set {ROUTE_CHECK_KEY}=none to confirm \
                 (api.md §21.3)"
            )));
        }
        if let Some(a) = ipv4 {
            if a.is_unspecified() || a.is_loopback() || a.is_multicast() || a.is_broadcast() {
                return Err(err(format!(
                    "PVAULT_SERVER_IPV4: not a unicast address: {a}"
                )));
            }
            if route == RouteCheck::Tailscale && !is_tailscale_v4(a) {
                return Err(err(format!(
                    "PVAULT_SERVER_IPV4: not a Tailscale address (100.64.0.0/10): {a} \
                     (use {ROUTE_CHECK_KEY}=vpn:<interface> for another VPN)"
                )));
            }
        }
        if let Some(a) = ipv6 {
            if a.is_unspecified() || a.is_loopback() || a.is_multicast() {
                return Err(err(format!(
                    "PVAULT_SERVER_IPV6: not a unicast address: {a}"
                )));
            }
            if route == RouteCheck::Tailscale && !is_tailscale_v6(a) {
                return Err(err(format!(
                    "PVAULT_SERVER_IPV6: not a Tailscale address (fd7a:115c:a1e0::/48): {a} \
                     (use {ROUTE_CHECK_KEY}=vpn:<interface> for another VPN)"
                )));
            }
        }
        Ok(Self { ipv4, ipv6, route })
    }

    /// Whether any address is pinned.
    pub fn pinned(&self) -> bool {
        self.ipv4.is_some() || self.ipv6.is_some()
    }
}
