//! The deployment profile, compiled in by `build.rs` (api.md §2, TM-R34): where the one server is.
//!
//! Every client pins these values: native clients connect only to [`SERVER_IPV4`] / [`SERVER_IPV6`]
//! (when the profile pins them, [`PINNED`]; else the host name through DNS, api.md §21.3) on port 443 with SNI, certificate name and `Host` = [`SERVER_HOST`], and WebAuthn uses
//! [`SERVER_HOST`] as the RP ID. They come from `deploy/profile.env` (or `PVAULT_PROFILE`, or the
//! `PVAULT_SERVER_*` environment variables) at build time; without one they are placeholders
//! ([`IS_PLACEHOLDER`]) and the build can reach no server. See docs/SELF-HOSTING.md.

pub use crate::policy::network::RouteCheck;

include!(concat!(env!("OUT_DIR"), "/deployment.rs"));

/// Whether the profile pins at least one server address (api.md §21.3). Without a pin, native
/// clients resolve [`SERVER_HOST`] through the OS and rely on Web PKI alone.
pub const PINNED: bool = SERVER_IPV4.is_some() || SERVER_IPV6.is_some();

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_is_https_host() {
        assert_eq!(SERVER_ORIGIN, format!("https://{SERVER_HOST}"));
        // Every profile in use (the placeholder, the owner's) pins Tailscale addresses.
        if ROUTE_CHECK == RouteCheck::Tailscale {
            assert_eq!(SERVER_IPV4.is_some() || SERVER_IPV6.is_some(), PINNED);
            assert!(SERVER_IPV4.is_some() || SERVER_IPV6.is_some());
            if let Some(v4) = SERVER_IPV4 {
                assert_eq!(v4[0], 100);
            }
            if let Some(v6) = SERVER_IPV6 {
                assert_eq!(&v6[..3], &[0xfd7a, 0x115c, 0xa1e0]);
            }
        }
    }
}
