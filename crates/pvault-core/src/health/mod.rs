//! Vault health (PLAN §4 "Vault health", D11, D21; rotation-agent.md §3.2): reused, weak, leaked,
//! breached (HIBP k-anonymity), old and missing-2FA reports, computed locally. Phase 6.
//!
//! - [`cards`]: cards that expire soon (form-fill.md §15, D118).
//! - [`hibp`]: the client side of the HIBP range proxy (api.md §7.1, CR-9): SHA-1 prefixes,
//!   deterministic decoys and the padding pool from the vault's `hibp_decoy_key`, batch planning,
//!   range parsing, and [`BreachResults`] (RAM only, D3).
//! - [`report`]: the health report over a vault's logins ([`health_report`]).
//! - [`two_factor`]: the vendored 2fa.directory site list (`data/SOURCE.md`) behind "missing 2FA".
//!
//! Nothing here talks to the network or reads a clock: the HIBP request is
//! [`Client::hibp_ranges`](crate::client::Client::hibp_ranges), and pacing (≤ 20 requests a minute,
//! a full check once per unlock and then every 24 h) belongs to the daemon / WASM drivers.

pub mod cards;
pub mod hibp;
pub mod report;
pub mod two_factor;
pub mod view;

pub use cards::{CARD_SOON_MS, ExpiringCard, expiring_cards};
pub use hibp::{
    BreachResults, CandidateCheck, HibpCheck, HibpError, HibpPrefix, HibpRanges, PasswordHash,
};
pub use report::{
    Finding, HealthCounts, HealthItem, HealthReport, ItemHealth, OLD_AFTER_MS, ReuseGroup,
    health_report,
};
