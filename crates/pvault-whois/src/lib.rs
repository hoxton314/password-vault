//! `pvault-whois`: the host-side whois shim of the Tailscale gate (D26; api.md §1.1, §1.2;
//! research/tailscale-gate.md §2(b), §3.2).
//!
//! A static non-root user (`pvault-whois`, member of `tailscale-api`) runs this on the host. It serves
//! **one route** on its own unix socket, `GET /whois?addr=<tailnet ip>`, asks tailscaled's LocalAPI
//! (`GET /localapi/v0/whois?addr=…`) and returns only the fields the vault server needs
//! ([`WhoisReply`]). The vault container never sees tailscaled's socket, so neither `dial`, `ping`
//! nor any write endpoint of the LocalAPI is reachable from it (tailscale-gate §1.4).
//!
//! - [`addr`]: what counts as a tailnet address (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`). The server
//!   uses the same check on `X-Pvault-Peer`.
//! - [`reply`]: the reduced JSON both sides speak.
//! - [`localapi`]: the LocalAPI client (HTTP/1.1 over tailscaled's unix socket).
//! - [`shim`]: the service: peer-uid check (`SO_PEERCRED`), the one route, the `self` flag.
//! - [`unix`]: socket-directory checks and socket binding, shared with the server (DC-28).
//!
//! The D26 text says "stdlib Python"; this is the Rust implementation the Phase 2 brief asked for,
//! with the same contract (one route, reduced JSON, static user, mutual peer-uid checks).

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod addr;
#[cfg(feature = "test-support")]
pub mod fake_localapi;
pub mod localapi;
pub mod reply;
pub mod shim;
pub mod unix;

pub use addr::{is_tailnet_ip, parse_tailnet_ip};
pub use reply::WhoisReply;
