//! The server-enforced install policy (install-policy.md §1 kind S, §3; D75).
//!
//! It lives in `server.toml` as the `[policy]` table, rendered by `deploy/setup.sh` from
//! `/etc/password-vault/policy.toml`. That file has the same shape as the table (top-level `preset`,
//! `client_anchor_sha256` and the sub-tables below) and is checked by the same code through
//! `pvault-admin policy check FILE` (install-policy.md §8). Unknown keys are refused, and every value is
//! range-checked at load: an out-of-range value fails the start, never clamps silently.
//!
//! Every key is optional; a missing key takes the **Strict** value (install-policy.md §2), so a
//! `server.toml` without `[policy]` behaves as before. `preset` is informational: `policy.toml` records
//! every value resolved, so a later change of a preset's definition never changes an installed server.
//!
//! Durations are written as the deployment profile writes them (`30s`, `15m`, `24h`, `14d`).
//!
//! ```toml
//! [policy]
//! preset = "strict"
//! client_anchor_sha256 = "<hex>"           # written by the installer (install-policy.md §4)
//!
//! [policy.accounts]
//! min_security_keys = 2                    # 0–5 (option 1)
//! signup = "token"                         # option 3
//! mp_max_age = "14d"                       # 1h–30d (option 8)
//!
//! [policy.webauthn]
//! authenticators = "mds_l1"                # mds_l1 / mds_l2 / yubikey (option 2)
//! without_mds = "yubikey"                  # yubikey / refuse (option 2b')
//! mds_refresh = "24h"                      # 1h–7d (option 2a)
//! mds_block_compromised_existing = false   # option 2b
//! mds_terms_accepted = false               # api.md §20.2
//! mds_url = "https://mds.fidoalliance.org/"
//!
//! [policy.devices]
//! software_keys = "allow"                  # allow / refuse (option 4)
//! max = 0                                  # 0 = unlimited, or 1–100 (option 5)
//!
//! [policy.kdf]
//! new_account = "64,3"                     # <MiB>,<t> (option 10)
//!
//! [policy.stepup]
//! validity = "5m"                          # 1m–15m (option 15)
//!
//! [policy.keyless]
//! delay_default = "24h"                    # 0–14d (option 15a)
//! delay_min = "1h"                         # 0–24h (option 15b)
//!
//! [policy.sessions]
//! peer_binding = "node"                    # node (gate tailscale) / exact / prefix / off (option 40c)
//! web_max = "12h"                          # 15m–24h (option 22)
//!
//! [policy.recovery]
//! cooldown = "24h"                         # 1h–14d (option 24)
//! claim_window = "72h"                     # 24h–14d (option 25)
//! max_failures = 3                         # 1–10 (option 26)
//!
//! [policy.rate_limits]
//! profile = "normal"                       # normal / strict (option 27)
//!
//! [policy.alerts]
//! channel = "pushover"                     # option 28
//! [policy.alerts.events]                   # option 28a: <event> = "off" / "normal" / "high"
//!
//! [policy.quotas]                          # option 29
//! attachment_max = 268435456
//! account_bytes = 10737418240
//! items_per_vault = 20000
//!
//! [policy.paste]
//! max_lifetime = "366d"                    # 1d–3650d or "never" (option 30)
//!
//! [policy.vaults]
//! trash_days_default = 30                  # 1–365 (option 31)
//!
//! [policy.audit]
//! retention = "730d"                       # 90d–3650d (option 32)
//!
//! [policy.features]                        # options 34–36
//! web_viewer = true
//! hibp = true
//! paste = true
//!
//! [policy.gate]                            # option 40, api.md §21
//! mode = "tailscale"                       # tailscale / none
//! sources = []                             # CIDRs, gate none only (option 40b)
//! [policy.gate.tailscale]
//! logins = ["alice@example.com"]           # default: [server.owner_login] (option 40a)
//!
//! [policy.attestation]                     # crypto §26.11
//! apple_development = false
//! ```

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;

use pvault_core::policy::profile::parse_duration;
use pvault_core::policy::{MdsStatus, ServerFeatures, ServerPolicy};
use serde::Deserialize;

const MIN: i64 = 60;
const HOUR: i64 = 3600;
const DAY: i64 = 86_400;
const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;

/// A policy problem: the key and what is wrong with it (never a secret; values are policy values).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{key}: {msg}")]
pub struct PolicyError {
    /// The dotted key, e.g. `recovery.cooldown`.
    pub key: String,
    /// What is wrong.
    pub msg: String,
}

fn err(key: &str, msg: impl Into<String>) -> PolicyError {
    PolicyError {
        key: key.to_owned(),
        msg: msg.into(),
    }
}

// ---------------------------------------------------------------------------------------------------
// The file as written (strings for durations and choices)

/// The `[policy]` table / `policy.toml`, as written.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyFile {
    /// Informational preset name: `strict`, `balanced`, `relaxed` or `custom`.
    pub preset: Option<String>,
    /// install-policy.md §4: hex SHA-256 of the client-anchor section.
    pub client_anchor_sha256: Option<String>,
    #[serde(default)]
    accounts: AccountsFile,
    #[serde(default)]
    webauthn: WebAuthnFile,
    #[serde(default)]
    devices: DevicesFile,
    #[serde(default)]
    kdf: KdfFile,
    #[serde(default)]
    stepup: StepUpFile,
    #[serde(default)]
    keyless: KeylessFile,
    #[serde(default)]
    sessions: SessionsFile,
    #[serde(default)]
    recovery: RecoveryFile,
    #[serde(default)]
    rate_limits: RateLimitsFile,
    #[serde(default)]
    alerts: AlertsFile,
    #[serde(default)]
    quotas: QuotasFile,
    #[serde(default)]
    paste: PasteFile,
    #[serde(default)]
    vaults: VaultsFile,
    #[serde(default)]
    audit: AuditFile,
    #[serde(default)]
    features: FeaturesFile,
    #[serde(default)]
    gate: GateFile,
    #[serde(default)]
    attestation: AttestationFile,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct AccountsFile {
    min_security_keys: Option<u32>,
    signup: Option<String>,
    mp_max_age: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct WebAuthnFile {
    authenticators: Option<String>,
    without_mds: Option<String>,
    mds_refresh: Option<String>,
    mds_block_compromised_existing: Option<bool>,
    mds_terms_accepted: Option<bool>,
    mds_url: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct DevicesFile {
    software_keys: Option<String>,
    max: Option<u32>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct KdfFile {
    new_account: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct StepUpFile {
    validity: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeylessFile {
    delay_default: Option<String>,
    delay_min: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionsFile {
    peer_binding: Option<String>,
    web_max: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryFile {
    cooldown: Option<String>,
    claim_window: Option<String>,
    max_failures: Option<u32>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RateLimitsFile {
    profile: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct AlertsFile {
    channel: Option<String>,
    #[serde(default)]
    events: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct QuotasFile {
    attachment_max: Option<u64>,
    account_bytes: Option<u64>,
    items_per_vault: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PasteFile {
    max_lifetime: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct VaultsFile {
    trash_days_default: Option<u32>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditFile {
    retention: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FeaturesFile {
    web_viewer: Option<bool>,
    hibp: Option<bool>,
    paste: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct GateFile {
    mode: Option<String>,
    sources: Option<Vec<String>>,
    #[serde(default)]
    tailscale: GateTailscaleFile,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct GateTailscaleFile {
    logins: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct AttestationFile {
    apple_development: Option<bool>,
    android_package: Option<String>,
    android_cert_sha256: Option<Vec<String>>,
}

// ---------------------------------------------------------------------------------------------------
// Resolved values

/// Option 2: the accepted authenticators (api.md §20.1). Ordered loosest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Authenticators {
    /// MDS checks, FIDO certified L1 or higher (the default).
    MdsL1,
    /// MDS checks, L2 or higher.
    MdsL2,
    /// MDS checks plus D58's YubiKey AAGUID allowlist.
    Yubikey,
}

impl Authenticators {
    /// The wire / config word.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MdsL1 => "mds_l1",
            Self::MdsL2 => "mds_l2",
            Self::Yubikey => "yubikey",
        }
    }
}

/// Option 2b': what a server without verified MDS data does (api.md §20.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WithoutMds {
    /// D58's pinned Yubico roots and AAGUID list.
    Yubikey,
    /// Every security-key registration answers `503 mds_unavailable`.
    Refuse,
}

/// Option 40: the gate mode (api.md §21.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateMode {
    /// Tailscale whois (the default, today's behaviour).
    Tailscale,
    /// Network admission is the admin's job; optional source allowlist.
    None,
}

impl GateMode {
    /// The wire / config word.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tailscale => "tailscale",
            Self::None => "none",
        }
    }
}

/// Option 40c: what a session is bound to (api.md §21.1 "Rebinding").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerBinding {
    /// The Tailscale node StableID (gate `tailscale` only).
    Node,
    /// The exact peer address.
    Exact,
    /// IPv4 /32, IPv6 /64 (the default for gate `none`).
    Prefix,
    /// No peer binding.
    Off,
}

/// Option 27.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateProfile {
    /// Today's table (api.md §1.8).
    Normal,
    /// Half the free attempts, double the block.
    Strict,
}

/// Option 28: the alert channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertChannel {
    /// Pushover (today).
    Pushover,
    /// No alerts at all (⚠⚠).
    None,
}

/// Option 28a: one event's setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventSetting {
    /// Not sent.
    Off,
    /// Sent at normal priority.
    Normal,
    /// Sent at high priority.
    High,
}

/// Events that are always on at high priority (install-policy.md §3.8): recovery started, claimed or
/// finished; delayed action started; a clone detected; an audit-chain break; an MDS compromise status
/// on a registered key; a keyless downgrade.
pub const ALWAYS_ON_EVENTS: &[&str] = &[
    "recovery_started",
    "recovery_claimed",
    "recovery_finished",
    "action_started",
    "action_flood",
    "possible_clone",
    "audit_chain_broken",
    "mds_compromise",
    "keyless_downgrade",
];

/// A CIDR block (`gate.sources`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    addr: IpAddr,
    len: u8,
}

impl Cidr {
    /// Parses `a.b.c.d/n` or `x::/n` (a bare address is a /32 or /128). Host bits must be zero.
    pub fn parse(s: &str) -> Option<Self> {
        let (a, l) = match s.split_once('/') {
            Some((a, l)) => (a, Some(l)),
            None => (s, None),
        };
        let addr: IpAddr = a.parse().ok()?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let len = match l {
            Some(l) if !l.is_empty() && l.bytes().all(|b| b.is_ascii_digit()) && l.len() <= 3 => {
                l.parse::<u8>().ok()?
            }
            Some(_) => return None,
            None => max,
        };
        if len > max {
            return None;
        }
        let c = Self { addr, len };
        (mask(addr, len) == bits(addr)).then_some(c)
    }

    /// Whether `ip` is inside the block (IPv4-mapped IPv6 addresses count as IPv4).
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = canonical_ip(ip);
        if ip.is_ipv4() != self.addr.is_ipv4() {
            return false;
        }
        mask(ip, self.len) == bits(self.addr)
    }
}

/// Whether `gate.sources` admits every source address: empty, or the blocks together cover all of
/// IPv4 or all of IPv6 (`0.0.0.0/0`, `::/0`, `0.0.0.0/1` + `128.0.0.0/1`, …). Such a list counts as
/// empty for the `min_security_keys = 0` refusal (install-policy §3.8, D86; D90: as the installer's
/// `pol_sources_open`).
pub fn sources_open(sources: &[Cidr]) -> bool {
    /// Whether the blocks of one family cover the prefix `p/len` (`p` left-aligned in `width` bits).
    fn covers(blocks: &[(u128, u8)], p: u128, len: u8, width: u8) -> bool {
        let inside = |b: u128, l: u8| l <= len && prefix(p, l, width) == b;
        if blocks.iter().any(|&(b, l)| inside(b, l)) {
            return true;
        }
        // Only a block strictly inside this prefix can help cover it.
        if len == width
            || !blocks
                .iter()
                .any(|&(b, l)| l > len && prefix(b, len, width) == p)
        {
            return false;
        }
        let half = 1u128 << (width - len - 1);
        covers(blocks, p, len + 1, width) && covers(blocks, p | half, len + 1, width)
    }
    fn prefix(v: u128, len: u8, width: u8) -> u128 {
        if len == 0 {
            0
        } else {
            let keep = (!0u128) << (128 - u32::from(len));
            let keep = keep >> (128 - u32::from(width));
            v & keep
        }
    }
    if sources.is_empty() {
        return true;
    }
    [(true, 32u8), (false, 128u8)]
        .into_iter()
        .any(|(v4, width)| {
            let blocks: Vec<(u128, u8)> = sources
                .iter()
                .filter(|c| c.addr.is_ipv4() == v4)
                .map(|c| (bits(c.addr), c.len))
                .collect();
            !blocks.is_empty() && covers(&blocks, 0, 0, width)
        })
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

fn bits(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v) => u128::from(u32::from(v)),
        IpAddr::V6(v) => u128::from(v),
    }
}

fn mask(ip: IpAddr, len: u8) -> u128 {
    let width: u32 = if ip.is_ipv4() { 32 } else { 128 };
    let len = u32::from(len);
    if len == 0 {
        return 0;
    }
    let keep = (!0u128) << (width - len);
    let keep = if width == 32 {
        keep & 0xFFFF_FFFF
    } else {
        keep
    };
    bits(ip) & keep
}

/// An IPv4-mapped IPv6 address as IPv4; every other address unchanged.
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v) => v.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// The per-peer key of api.md §21.1 for gate `none` (rate limits, audit, `prefix` binding): an IPv4
/// address exactly, an IPv6 address as its /64 (`2001:db8:1:2::/64`).
pub fn peer_prefix(ip: IpAddr) -> String {
    match canonical_ip(ip) {
        IpAddr::V4(v) => v.to_string(),
        IpAddr::V6(v) => {
            let s = v.segments();
            let net = std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0);
            format!("{net}/64")
        }
    }
}

/// Argon2id parameters for new accounts (option 10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfNewAccount {
    /// Memory, MiB: 64, 128 or 256.
    pub m_mib: u32,
    /// Iterations: 3–10.
    pub t: u32,
}

/// The resolved server policy: every S option of install-policy.md §3 with its value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerPolicyConfig {
    /// Whether `server.toml` had a `[policy]` table at all (api.md §20.2: a legacy config without one
    /// keeps today's YubiKey list while no MDS data is present).
    pub present: bool,
    /// Informational preset name.
    pub preset: String,
    /// install-policy.md §4 (lower-case hex), if the installer wrote it.
    pub client_anchor_sha256: Option<String>,
    /// Option 1.
    pub min_security_keys: u32,
    /// Option 8: the MP re-entry ceiling and the new-account default, seconds.
    pub mp_max_age_s: i64,
    /// Option 2.
    pub authenticators: Authenticators,
    /// Option 2b' (`None` = not chosen).
    pub without_mds: Option<WithoutMds>,
    /// Option 2a, seconds.
    pub mds_refresh_s: i64,
    /// Option 2b.
    pub mds_block_compromised_existing: bool,
    /// api.md §20.2: the admin accepted FIDO's metadata terms.
    pub mds_terms_accepted: bool,
    /// api.md §20.2: the MDS BLOB URL.
    pub mds_url: String,
    /// Option 4: software device keys allowed (keyed accounts only, crypto §26.2).
    pub software_keys_allowed: bool,
    /// Option 5: 0 = unlimited.
    pub max_devices: u32,
    /// Option 10.
    pub kdf_new_account: KdfNewAccount,
    /// Option 15, seconds.
    pub stepup_validity_s: i64,
    /// Option 15a, seconds.
    pub keyless_delay_default_s: i64,
    /// Option 15b, seconds.
    pub keyless_delay_min_s: i64,
    /// Option 40c.
    pub peer_binding: PeerBinding,
    /// Option 22, seconds.
    pub web_session_s: i64,
    /// Option 24, seconds.
    pub recovery_cooldown_s: i64,
    /// Option 25, seconds.
    pub recovery_claim_window_s: i64,
    /// Option 26.
    pub recovery_max_failures: u32,
    /// Option 27.
    pub rate_profile: RateProfile,
    /// Option 28.
    pub alert_channel: AlertChannel,
    /// Option 28a: events set explicitly (others keep their built-in priority).
    pub alert_events: BTreeMap<String, EventSetting>,
    /// Option 29: attachment bytes.
    pub quota_attachment_max: u64,
    /// Option 29: account bytes.
    pub quota_account_bytes: u64,
    /// Option 29: items per vault.
    pub quota_items_per_vault: u64,
    /// Option 30: maximum paste lifetime, seconds (`None` = never expires).
    pub paste_max_lifetime_s: Option<i64>,
    /// Option 31.
    pub trash_days_default: u32,
    /// Option 32, seconds.
    pub audit_retention_s: i64,
    /// Option 34.
    pub feature_web_viewer: bool,
    /// Option 35.
    pub feature_hibp: bool,
    /// Option 36.
    pub feature_paste: bool,
    /// Option 40.
    pub gate_mode: GateMode,
    /// Option 40a (empty = `[server.owner_login]`).
    pub gate_logins: Vec<String>,
    /// Option 40b.
    pub gate_sources: Vec<Cidr>,
    /// crypto §26.11: accept App Attest development environments.
    pub apple_development: bool,
    /// crypto §26.11 Android check 8: the app's package name (from the deployment profile).
    pub android_package: Option<String>,
    /// … and the SHA-256 digests of its release signing certificates.
    pub android_cert_sha256: Vec<[u8; 32]>,
}

impl Default for ServerPolicyConfig {
    fn default() -> Self {
        Self::STRICT
    }
}

impl ServerPolicyConfig {
    /// Strict (install-policy.md §2) = today's behaviour, value for value, with no `[policy]` table.
    pub const STRICT: Self = Self {
        present: false,
        preset: String::new(),
        client_anchor_sha256: None,
        min_security_keys: 2,
        mp_max_age_s: 14 * DAY,
        authenticators: Authenticators::MdsL1,
        without_mds: None,
        mds_refresh_s: DAY,
        mds_block_compromised_existing: false,
        mds_terms_accepted: false,
        mds_url: String::new(),
        software_keys_allowed: true,
        max_devices: 0,
        kdf_new_account: KdfNewAccount { m_mib: 64, t: 3 },
        stepup_validity_s: 5 * MIN,
        keyless_delay_default_s: DAY,
        keyless_delay_min_s: HOUR,
        peer_binding: PeerBinding::Node,
        web_session_s: 12 * HOUR,
        recovery_cooldown_s: DAY,
        recovery_claim_window_s: 3 * DAY,
        recovery_max_failures: 3,
        rate_profile: RateProfile::Normal,
        alert_channel: AlertChannel::Pushover,
        alert_events: BTreeMap::new(),
        quota_attachment_max: 256 * MIB,
        quota_account_bytes: 10 * GIB,
        quota_items_per_vault: 20_000,
        paste_max_lifetime_s: Some(366 * DAY),
        trash_days_default: 30,
        audit_retention_s: 730 * DAY,
        feature_web_viewer: true,
        feature_hibp: true,
        feature_paste: true,
        gate_mode: GateMode::Tailscale,
        gate_logins: Vec::new(),
        gate_sources: Vec::new(),
        apple_development: false,
        android_package: None,
        android_cert_sha256: Vec::new(),
    };

    /// The default MDS URL (api.md §20.2).
    pub const DEFAULT_MDS_URL: &'static str = "https://mds.fidoalliance.org/";

    /// The MDS URL in use.
    pub fn mds_url(&self) -> &str {
        if self.mds_url.is_empty() {
            Self::DEFAULT_MDS_URL
        } else {
            &self.mds_url
        }
    }

    /// Parses `policy.toml` text (the same shape as `server.toml`'s `[policy]`).
    pub fn from_policy_toml(text: &str) -> Result<Self, PolicyError> {
        let f: PolicyFile = toml::from_str(text).map_err(|e| err("policy", e.message()))?;
        Self::resolve(&f)
    }

    /// Whether keyless accounts are allowed (`min_security_keys == 0`, install-policy.md §3.1).
    pub fn keyless_allowed(&self) -> bool {
        self.min_security_keys == 0
    }

    /// The effective minimum number of keys for registrations that keep an account keyed (sign-up
    /// with keys, removing a key): `min_security_keys`, but at least 1 while the account has keys.
    pub fn keyed_min_keys(&self) -> i64 {
        i64::from(self.min_security_keys.max(1))
    }

    /// The MP re-entry interval in force for an account whose own value is `account_s` (install-policy
    /// §3.2 option 8: the per-account value must be ≤ the server ceiling).
    pub fn mp_age(&self, account_s: i64) -> i64 {
        account_s.min(self.mp_max_age_s)
    }

    /// Option 22 in ms.
    pub fn web_session_ms(&self) -> i64 {
        self.web_session_s * 1000
    }

    /// Option 15 in ms.
    pub fn stepup_validity_ms(&self) -> i64 {
        self.stepup_validity_s * 1000
    }

    /// The `[alerts.events]` setting of `event`, `None` = the built-in priority.
    pub fn event_setting(&self, event: &str) -> Option<EventSetting> {
        if self.alert_channel == AlertChannel::None {
            return Some(EventSetting::Off);
        }
        self.alert_events.get(event).copied()
    }

    /// Resolves and validates a parsed file.
    pub fn resolve(f: &PolicyFile) -> Result<Self, PolicyError> {
        let s = Self::STRICT;
        let preset = match f.preset.as_deref() {
            None => "strict".to_owned(),
            Some(p @ ("strict" | "balanced" | "relaxed" | "custom")) => p.to_owned(),
            Some(_) => return Err(err("preset", "strict, balanced, relaxed or custom")),
        };
        let client_anchor_sha256 = match &f.client_anchor_sha256 {
            None => None,
            Some(h) if h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()) => {
                Some(h.to_ascii_lowercase())
            }
            Some(_) => return Err(err("client_anchor_sha256", "64 hex digits")),
        };

        let min_security_keys = num(
            "accounts.min_security_keys",
            f.accounts.min_security_keys,
            0,
            5,
            s.min_security_keys,
        )?;
        match f.accounts.signup.as_deref() {
            None | Some("token") => {}
            Some(_) => {
                return Err(err(
                    "accounts.signup",
                    "only \"token\" (invite tokens and open sign-up come with D15)",
                ));
            }
        }
        let mp_max_age_s = dur(
            "accounts.mp_max_age",
            &f.accounts.mp_max_age,
            HOUR,
            30 * DAY,
            s.mp_max_age_s,
        )?;

        let w = &f.webauthn;
        let authenticators = match w.authenticators.as_deref() {
            None | Some("mds_l1") => Authenticators::MdsL1,
            Some("mds_l2") => Authenticators::MdsL2,
            Some("yubikey") => Authenticators::Yubikey,
            Some(_) => {
                return Err(err("webauthn.authenticators", "mds_l1, mds_l2 or yubikey"));
            }
        };
        let without_mds = match w.without_mds.as_deref() {
            None => None,
            Some("yubikey") => Some(WithoutMds::Yubikey),
            Some("refuse") => Some(WithoutMds::Refuse),
            Some(_) => return Err(err("webauthn.without_mds", "yubikey or refuse")),
        };
        let mds_refresh_s = dur(
            "webauthn.mds_refresh",
            &w.mds_refresh,
            HOUR,
            7 * DAY,
            s.mds_refresh_s,
        )?;
        let mds_url = match &w.mds_url {
            None => String::new(),
            Some(u)
                if u.starts_with("https://")
                    && u.len() <= 512
                    && !u.contains(char::is_whitespace) =>
            {
                u.clone()
            }
            Some(_) => return Err(err("webauthn.mds_url", "an https:// URL")),
        };

        let software_keys_allowed = match f.devices.software_keys.as_deref() {
            None | Some("allow") => true,
            Some("refuse") => false,
            Some(_) => return Err(err("devices.software_keys", "allow or refuse")),
        };
        let max_devices = match f.devices.max {
            None => 0,
            Some(n @ 0..=100) => n,
            Some(_) => return Err(err("devices.max", "0 (unlimited) or 1..=100")),
        };

        let kdf_new_account = match f.kdf.new_account.as_deref() {
            None => s.kdf_new_account,
            Some(v) => {
                let (m, t) = v
                    .split_once(',')
                    .ok_or_else(|| err("kdf.new_account", "<MiB>,<t> such as 64,3"))?;
                let m_mib: u32 = m
                    .trim()
                    .parse()
                    .map_err(|_| err("kdf.new_account", "<MiB>,<t> such as 64,3"))?;
                let t: u32 = t
                    .trim()
                    .parse()
                    .map_err(|_| err("kdf.new_account", "<MiB>,<t> such as 64,3"))?;
                if ![64, 128, 256].contains(&m_mib) || !(3..=10).contains(&t) {
                    return Err(err(
                        "kdf.new_account",
                        "memory 64, 128 or 256 MiB; t 3..=10",
                    ));
                }
                // No wire field announces a raised floor yet (asked of the orchestrator): only the
                // Strict value until then, so a configured value is never silently ignored.
                if (m_mib, t) != (s.kdf_new_account.m_mib, s.kdf_new_account.t) {
                    return Err(err(
                        "kdf.new_account",
                        "only the default 64,3 is supported in this version",
                    ));
                }
                KdfNewAccount { m_mib, t }
            }
        };

        let stepup_validity_s = dur(
            "stepup.validity",
            &f.stepup.validity,
            MIN,
            15 * MIN,
            s.stepup_validity_s,
        )?;
        let keyless_delay_default_s = dur(
            "keyless.delay_default",
            &f.keyless.delay_default,
            0,
            14 * DAY,
            s.keyless_delay_default_s,
        )?;
        let keyless_delay_min_s = dur(
            "keyless.delay_min",
            &f.keyless.delay_min,
            0,
            DAY,
            s.keyless_delay_min_s,
        )?;
        if keyless_delay_default_s < keyless_delay_min_s {
            return Err(err(
                "keyless.delay_default",
                "must not be below keyless.delay_min",
            ));
        }

        let gate_mode = match f.gate.mode.as_deref() {
            None | Some("tailscale") => GateMode::Tailscale,
            Some("none") => GateMode::None,
            Some(_) => return Err(err("gate.mode", "tailscale or none")),
        };
        let peer_binding = match (gate_mode, f.sessions.peer_binding.as_deref()) {
            (GateMode::Tailscale, None | Some("node")) => PeerBinding::Node,
            (GateMode::Tailscale, Some(_)) => {
                return Err(err(
                    "sessions.peer_binding",
                    "gate tailscale binds sessions to the node (\"node\")",
                ));
            }
            (GateMode::None, None | Some("prefix")) => PeerBinding::Prefix,
            (GateMode::None, Some("exact")) => PeerBinding::Exact,
            (GateMode::None, Some("off")) => PeerBinding::Off,
            (GateMode::None, Some(_)) => {
                return Err(err("sessions.peer_binding", "exact, prefix or off"));
            }
        };
        let web_session_s = dur(
            "sessions.web_max",
            &f.sessions.web_max,
            15 * MIN,
            DAY,
            s.web_session_s,
        )?;
        let gate_logins = match (&f.gate.tailscale.logins, gate_mode) {
            (None, _) => Vec::new(),
            (Some(_), GateMode::None) => {
                return Err(err(
                    "gate.tailscale.logins",
                    "only with gate.mode = tailscale",
                ));
            }
            (Some(l), GateMode::Tailscale) => {
                if l.is_empty() || l.len() > 16 || l.iter().any(|x| x.is_empty() || x.len() > 256) {
                    return Err(err("gate.tailscale.logins", "1..=16 non-empty logins"));
                }
                l.clone()
            }
        };
        let gate_sources = match (&f.gate.sources, gate_mode) {
            (None, _) => Vec::new(),
            (Some(v), GateMode::Tailscale) if !v.is_empty() => {
                return Err(err("gate.sources", "only with gate.mode = none"));
            }
            (Some(v), _) => {
                if v.len() > 256 {
                    return Err(err("gate.sources", "at most 256 entries"));
                }
                v.iter()
                    .map(|c| {
                        Cidr::parse(c).ok_or_else(|| {
                            err("gate.sources", "CIDRs such as 10.0.0.0/24 (host bits zero)")
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?
            }
        };

        let recovery_cooldown_s = dur(
            "recovery.cooldown",
            &f.recovery.cooldown,
            HOUR,
            14 * DAY,
            s.recovery_cooldown_s,
        )?;
        let recovery_claim_window_s = dur(
            "recovery.claim_window",
            &f.recovery.claim_window,
            DAY,
            14 * DAY,
            s.recovery_claim_window_s,
        )?;
        let recovery_max_failures = num(
            "recovery.max_failures",
            f.recovery.max_failures,
            1,
            10,
            s.recovery_max_failures,
        )?;
        let rate_profile = match f.rate_limits.profile.as_deref() {
            None | Some("normal") => RateProfile::Normal,
            Some("strict") => RateProfile::Strict,
            Some(_) => return Err(err("rate_limits.profile", "normal or strict")),
        };

        let alert_channel = match f.alerts.channel.as_deref() {
            None | Some("pushover") => AlertChannel::Pushover,
            Some("none") => AlertChannel::None,
            Some("ntfy" | "webhook") => {
                return Err(err(
                    "alerts.channel",
                    "ntfy and webhook are not available yet (pushover or none)",
                ));
            }
            Some(_) => return Err(err("alerts.channel", "pushover or none")),
        };
        let mut alert_events = BTreeMap::new();
        for (k, v) in &f.alerts.events {
            if !crate::routes::misc::push::Alert::is_event_name(k) {
                return Err(err("alerts.events", format!("unknown event {k:?}")));
            }
            let setting = match v.as_str() {
                "off" => EventSetting::Off,
                "normal" => EventSetting::Normal,
                "high" => EventSetting::High,
                _ => return Err(err("alerts.events", "off, normal or high")),
            };
            if ALWAYS_ON_EVENTS.contains(&k.as_str()) && setting != EventSetting::High {
                return Err(err(
                    "alerts.events",
                    format!("{k} is always on at high priority (install-policy §3.8)"),
                ));
            }
            alert_events.insert(k.clone(), setting);
        }

        let quota_attachment_max = num_u64(
            "quotas.attachment_max",
            f.quotas.attachment_max,
            s.quota_attachment_max,
        )?;
        let quota_account_bytes = num_u64(
            "quotas.account_bytes",
            f.quotas.account_bytes,
            s.quota_account_bytes,
        )?;
        let quota_items_per_vault = num_u64(
            "quotas.items_per_vault",
            f.quotas.items_per_vault,
            s.quota_items_per_vault,
        )?;
        let paste_max_lifetime_s = match f.paste.max_lifetime.as_deref() {
            None => s.paste_max_lifetime_s,
            Some("never") => None,
            Some(_) => Some(dur(
                "paste.max_lifetime",
                &f.paste.max_lifetime,
                DAY,
                3650 * DAY,
                366 * DAY,
            )?),
        };
        let trash_days_default = num(
            "vaults.trash_days_default",
            f.vaults.trash_days_default,
            1,
            365,
            s.trash_days_default,
        )?;
        // Announced to clients (install-policy §3.9 option 31), but no wire field carries it yet
        // (asked of the orchestrator): only the default until then.
        if trash_days_default != s.trash_days_default {
            return Err(err(
                "vaults.trash_days_default",
                "only the default 30 is supported in this version",
            ));
        }
        let audit_retention_s = dur(
            "audit.retention",
            &f.audit.retention,
            90 * DAY,
            3650 * DAY,
            s.audit_retention_s,
        )?;

        let android_package = match &f.attestation.android_package {
            None => None,
            Some(p)
                if (3..=255).contains(&p.len())
                    && p.contains('.')
                    && p.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_') =>
            {
                Some(p.clone())
            }
            Some(_) => {
                return Err(err(
                    "attestation.android_package",
                    "a package name such as dev.example.pvault",
                ));
            }
        };
        let mut android_cert_sha256 = Vec::new();
        for h in f.attestation.android_cert_sha256.iter().flatten() {
            let h = h.replace(':', "");
            if h.len() != 64 {
                return Err(err(
                    "attestation.android_cert_sha256",
                    "SHA-256 digests, 64 hex digits",
                ));
            }
            let mut d = [0u8; 32];
            for (i, b) in d.iter_mut().enumerate() {
                *b = u8::from_str_radix(&h[2 * i..2 * i + 2], 16)
                    .map_err(|_| err("attestation.android_cert_sha256", "hex"))?;
            }
            android_cert_sha256.push(d);
        }
        let p = Self {
            present: true,
            preset,
            client_anchor_sha256,
            min_security_keys,
            mp_max_age_s,
            authenticators,
            without_mds,
            mds_refresh_s,
            mds_block_compromised_existing: w.mds_block_compromised_existing.unwrap_or(false),
            mds_terms_accepted: w.mds_terms_accepted.unwrap_or(false),
            mds_url,
            software_keys_allowed,
            max_devices,
            kdf_new_account,
            stepup_validity_s,
            keyless_delay_default_s,
            keyless_delay_min_s,
            peer_binding,
            web_session_s,
            recovery_cooldown_s,
            recovery_claim_window_s,
            recovery_max_failures,
            rate_profile,
            alert_channel,
            alert_events,
            quota_attachment_max,
            quota_account_bytes,
            quota_items_per_vault,
            paste_max_lifetime_s,
            trash_days_default,
            audit_retention_s,
            feature_web_viewer: f.features.web_viewer.unwrap_or(true),
            feature_hibp: f.features.hibp.unwrap_or(true),
            feature_paste: f.features.paste.unwrap_or(true),
            gate_mode,
            gate_logins,
            gate_sources,
            apple_development: f.attestation.apple_development.unwrap_or(false),
            android_package,
            android_cert_sha256,
        };
        p.cross_checks()?;
        Ok(p)
    }

    fn cross_checks(&self) -> Result<(), PolicyError> {
        if self.keyless_allowed() {
            // install-policy.md §3.8, D86, crypto §26.4.
            if self.gate_mode == GateMode::None && sources_open(&self.gate_sources) {
                return Err(err(
                    "accounts.min_security_keys",
                    "0 is refused with gate.mode = none and a gate.sources that admits every \
                     address (empty, 0.0.0.0/0, ::/0, …)",
                ));
            }
            if self.alert_channel == AlertChannel::None {
                return Err(err(
                    "accounts.min_security_keys",
                    "0 is refused with alerts.channel = none",
                ));
            }
        }
        Ok(())
    }

    /// Every resolved value as `key = value` lines in file order (TOML syntax), for
    /// `pvault-admin policy check` and `setup.sh --policy-show`. An optional key that isn't set is a
    /// `# key: not set` comment line (D90, from IP-3), never an empty value.
    pub fn resolved_lines(&self) -> Vec<String> {
        fn d(s: i64) -> String {
            if s != 0 && s % DAY == 0 {
                format!("\"{}d\"", s / DAY)
            } else if s != 0 && s % HOUR == 0 {
                format!("\"{}h\"", s / HOUR)
            } else if s != 0 && s % MIN == 0 {
                format!("\"{}m\"", s / MIN)
            } else {
                format!("\"{s}s\"")
            }
        }
        let q = |s: &str| format!("{s:?}");
        let mut v = vec![
            format!(
                "preset = {}",
                q(if self.preset.is_empty() {
                    "strict"
                } else {
                    &self.preset
                })
            ),
            format!("accounts.min_security_keys = {}", self.min_security_keys),
            "accounts.signup = \"token\"".to_owned(),
            format!("accounts.mp_max_age = {}", d(self.mp_max_age_s)),
            format!(
                "webauthn.authenticators = {}",
                q(self.authenticators.as_str())
            ),
            match self.without_mds {
                None => "# webauthn.without_mds: not set (needed while there is no verified FIDO \
                         metadata)"
                    .to_owned(),
                Some(WithoutMds::Yubikey) => format!("webauthn.without_mds = {}", q("yubikey")),
                Some(WithoutMds::Refuse) => format!("webauthn.without_mds = {}", q("refuse")),
            },
            format!("webauthn.mds_refresh = {}", d(self.mds_refresh_s)),
            format!(
                "webauthn.mds_block_compromised_existing = {}",
                self.mds_block_compromised_existing
            ),
            format!("webauthn.mds_terms_accepted = {}", self.mds_terms_accepted),
            format!("webauthn.mds_url = {}", q(self.mds_url())),
            format!(
                "devices.software_keys = {}",
                q(if self.software_keys_allowed {
                    "allow"
                } else {
                    "refuse"
                })
            ),
            format!("devices.max = {}", self.max_devices),
            format!(
                "kdf.new_account = \"{},{}\"",
                self.kdf_new_account.m_mib, self.kdf_new_account.t
            ),
            format!("stepup.validity = {}", d(self.stepup_validity_s)),
            format!(
                "keyless.delay_default = {}",
                d(self.keyless_delay_default_s)
            ),
            format!("keyless.delay_min = {}", d(self.keyless_delay_min_s)),
            format!(
                "sessions.peer_binding = {}",
                q(match self.peer_binding {
                    PeerBinding::Node => "node",
                    PeerBinding::Exact => "exact",
                    PeerBinding::Prefix => "prefix",
                    PeerBinding::Off => "off",
                })
            ),
            format!("sessions.web_max = {}", d(self.web_session_s)),
            format!("recovery.cooldown = {}", d(self.recovery_cooldown_s)),
            format!(
                "recovery.claim_window = {}",
                d(self.recovery_claim_window_s)
            ),
            format!("recovery.max_failures = {}", self.recovery_max_failures),
            format!(
                "rate_limits.profile = {}",
                q(match self.rate_profile {
                    RateProfile::Normal => "normal",
                    RateProfile::Strict => "strict",
                })
            ),
            format!(
                "alerts.channel = {}",
                q(match self.alert_channel {
                    AlertChannel::Pushover => "pushover",
                    AlertChannel::None => "none",
                })
            ),
        ];
        for (k, e) in &self.alert_events {
            let w = match e {
                EventSetting::Off => "off",
                EventSetting::Normal => "normal",
                EventSetting::High => "high",
            };
            v.push(format!("alerts.events.{k} = {}", q(w)));
        }
        v.extend([
            format!("quotas.attachment_max = {}", self.quota_attachment_max),
            format!("quotas.account_bytes = {}", self.quota_account_bytes),
            format!("quotas.items_per_vault = {}", self.quota_items_per_vault),
            format!(
                "paste.max_lifetime = {}",
                self.paste_max_lifetime_s.map_or_else(|| q("never"), d)
            ),
            format!("vaults.trash_days_default = {}", self.trash_days_default),
            format!("audit.retention = {}", d(self.audit_retention_s)),
            format!("features.web_viewer = {}", self.feature_web_viewer),
            format!("features.hibp = {}", self.feature_hibp),
            format!("features.paste = {}", self.feature_paste),
            format!("gate.mode = {}", q(self.gate_mode.as_str())),
            format!(
                "gate.sources = [{}]",
                self.gate_sources
                    .iter()
                    .map(|c| q(&c.to_string()))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            format!(
                "gate.tailscale.logins = [{}]",
                self.gate_logins
                    .iter()
                    .map(|l| q(l))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            format!("attestation.apple_development = {}", self.apple_development),
            match &self.android_package {
                Some(p) => format!("attestation.android_package = {}", q(p)),
                None => "# attestation.android_package: not set (Android Key Attestation: \
                         not_configured)"
                    .to_owned(),
            },
            format!(
                "attestation.android_cert_sha256 = [{}]",
                self.android_cert_sha256
                    .iter()
                    .map(|d| q(&d.iter().map(|b| format!("{b:02x}")).collect::<String>()))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        ]);
        if let Some(h) = &self.client_anchor_sha256 {
            v.push(format!("client_anchor_sha256 = {}", q(h)));
        }
        v
    }

    /// The `/v1/meta` `policy` object (install-policy.md §4).
    pub fn meta(&self) -> ServerPolicy {
        ServerPolicy {
            preset: Some(if self.preset.is_empty() {
                "strict".to_owned()
            } else {
                self.preset.clone()
            }),
            min_security_keys: Some(self.min_security_keys),
            authenticators: Some(self.authenticators.as_str().to_owned()),
            keyless_allowed: Some(self.keyless_allowed()),
            keyless_delay_min_s: Some(self.keyless_delay_min_s as u64),
            keyless_delay_default_s: Some(self.keyless_delay_default_s as u64),
            mp_max_age_s_max: Some(self.mp_max_age_s as u64),
            stepup_validity_s: Some(self.stepup_validity_s as u64),
            recovery_cooldown_s: Some(self.recovery_cooldown_s as u64),
            recovery_claim_window_s: Some(self.recovery_claim_window_s as u64),
            web_session_s: Some(self.web_session_s as u64),
            features: ServerFeatures {
                web_viewer: Some(self.feature_web_viewer),
                hibp: Some(self.feature_hibp),
                paste: Some(self.feature_paste),
            },
            gate: Some(self.gate_mode.as_str().to_owned()),
            client_anchor_sha256: self.client_anchor_sha256.clone(),
        }
    }

    /// A placeholder `mds` object until the server has metadata (api.md §20.4).
    pub fn meta_mds_none() -> MdsStatus {
        MdsStatus::default()
    }
}

impl ServerPolicyConfig {
    /// Option 4 for a keyed account: `403 hardware_key_required` for a native device with a software
    /// key (`sign_alg` Ed25519, D74a) when `devices.software_keys = refuse`.
    pub fn check_software_key(
        &self,
        platform: crate::http::role::Platform,
        alg: pvault_core::device::SignAlg,
    ) -> Result<(), crate::error::ApiError> {
        if !self.software_keys_allowed
            && platform.role() == crate::http::role::Role::Native
            && alg == pvault_core::device::SignAlg::Ed25519
        {
            return Err(crate::error::ApiError::hardware_key_required());
        }
        Ok(())
    }

    /// Option 5: refuses one more device when the account already has `devices.max` live ones
    /// (`403 forbidden`, `details.reason = "devices_max"`; the spec names no code, choice to
    /// confirm).
    pub fn check_device_count(
        &self,
        conn: &rusqlite::Connection,
        account_id: &pvault_core::encoding::AccountId,
    ) -> Result<(), crate::error::ApiError> {
        if self.max_devices == 0 {
            return Ok(());
        }
        let live = crate::db::devices::list(conn, account_id)?
            .iter()
            .filter(|d| !d.is_revoked())
            .count();
        if live >= self.max_devices as usize {
            return Err(crate::error::ApiError::forbidden().with_details(
                serde_json::json!({ "reason": "devices_max", "max": self.max_devices }),
            ));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------------
// Feature switches (install-policy.md §3.10): `403 feature_disabled`

fn feature_on(req: &axum::extract::Request, f: fn(&ServerPolicyConfig) -> bool) -> bool {
    req.extensions()
        .get::<crate::state::AppState>()
        .is_none_or(|s| f(&s.config.policy))
}

async fn feature_gate(
    req: axum::extract::Request,
    next: axum::middleware::Next,
    f: fn(&ServerPolicyConfig) -> bool,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    if feature_on(&req, f) {
        next.run(req).await
    } else {
        crate::error::ApiError::feature_disabled().into_response()
    }
}

/// Route layer for the paste routes (option 36).
pub async fn require_paste(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    feature_gate(req, next, |p| p.feature_paste).await
}

/// Route layer for the HIBP proxy (option 35).
pub async fn require_hibp(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    feature_gate(req, next, |p| p.feature_hibp).await
}

fn num(key: &str, v: Option<u32>, lo: u32, hi: u32, default: u32) -> Result<u32, PolicyError> {
    match v {
        None => Ok(default),
        Some(n) if (lo..=hi).contains(&n) => Ok(n),
        Some(_) => Err(err(key, format!("out of range {lo}..={hi}"))),
    }
}

/// Quotas (option 29): only the Strict values until the clients can learn larger limits (no wire
/// field exists yet for them; asked of the orchestrator).
fn num_u64(key: &str, v: Option<u64>, strict: u64) -> Result<u64, PolicyError> {
    match v {
        None => Ok(strict),
        Some(n) if n == strict => Ok(n),
        Some(_) => Err(err(
            key,
            format!("only the default {strict} is supported in this version"),
        )),
    }
}

fn dur(key: &str, v: &Option<String>, lo: i64, hi: i64, default: i64) -> Result<i64, PolicyError> {
    let Some(v) = v else { return Ok(default) };
    let s = i64::from(parse_duration(v).map_err(|e| err(key, e))?);
    if (lo..=hi).contains(&s) {
        Ok(s)
    } else {
        Err(err(key, format!("out of range {lo}s..={hi}s")))
    }
}

/// Process-wide values of the policy that checks deep inside database transactions need (the step-up
/// window, the failure-counter table). One server runs per process; [`runtime::install`] sets them
/// from the configuration when the [`crate::state::AppState`] is built, and they default to Strict.
pub mod runtime {
    use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};

    use super::{RateProfile, ServerPolicyConfig};

    static STEPUP_VALIDITY_MS: AtomicI64 = AtomicI64::new(5 * 60 * 1000);
    static RATE_STRICT: AtomicBool = AtomicBool::new(false);
    static RECOVERY_FREE: AtomicI64 = AtomicI64::new(3);
    static POLICY_PRESENT: AtomicBool = AtomicBool::new(false);
    // 0 = not chosen, 1 = yubikey, 2 = refuse.
    static WITHOUT_MDS: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
    static MDS_BLOCK: AtomicBool = AtomicBool::new(false);
    static ALERTS: std::sync::RwLock<Option<AlertSettings>> = std::sync::RwLock::new(None);

    #[derive(Debug, Clone)]
    struct AlertSettings {
        none: bool,
        events: std::collections::BTreeMap<String, super::EventSetting>,
    }

    /// Options 28/28a for `event`: `None` = send with the built-in priority.
    pub fn alert_setting(event: &str) -> Option<super::EventSetting> {
        let g = ALERTS.read().unwrap_or_else(|e| e.into_inner());
        let a = g.as_ref()?;
        if a.none {
            return Some(super::EventSetting::Off);
        }
        a.events.get(event).copied()
    }

    /// Installs `p`'s values.
    pub fn install(p: &ServerPolicyConfig) {
        *ALERTS.write().unwrap_or_else(|e| e.into_inner()) = Some(AlertSettings {
            none: p.alert_channel == super::AlertChannel::None,
            events: p.alert_events.clone(),
        });
        STEPUP_VALIDITY_MS.store(p.stepup_validity_ms(), Ordering::Relaxed);
        POLICY_PRESENT.store(p.present, Ordering::Relaxed);
        WITHOUT_MDS.store(
            match p.without_mds {
                None => 0,
                Some(super::WithoutMds::Yubikey) => 1,
                Some(super::WithoutMds::Refuse) => 2,
            },
            Ordering::Relaxed,
        );
        MDS_BLOCK.store(p.mds_block_compromised_existing, Ordering::Relaxed);
        RATE_STRICT.store(p.rate_profile == RateProfile::Strict, Ordering::Relaxed);
        RECOVERY_FREE.store(i64::from(p.recovery_max_failures), Ordering::Relaxed);
    }

    /// Whether `server.toml` had a `[policy]` table (api.md §20.2: a legacy config keeps D58's list
    /// while no MDS data is present).
    pub fn policy_present() -> bool {
        POLICY_PRESENT.load(Ordering::Relaxed)
    }

    /// Option 2b' (`None` = not chosen).
    pub fn without_mds() -> Option<super::WithoutMds> {
        match WITHOUT_MDS.load(Ordering::Relaxed) {
            1 => Some(super::WithoutMds::Yubikey),
            2 => Some(super::WithoutMds::Refuse),
            _ => None,
        }
    }

    /// Option 2b: block assertions by a flagged key (except `key_add`/`key_remove` step-ups).
    pub fn mds_block_compromised_existing() -> bool {
        MDS_BLOCK.load(Ordering::Relaxed)
    }

    /// Option 15: the step-up validity, ms.
    pub fn stepup_validity_ms() -> i64 {
        STEPUP_VALIDITY_MS.load(Ordering::Relaxed)
    }

    /// Option 27: the `strict` failure table.
    pub fn rate_strict() -> bool {
        RATE_STRICT.load(Ordering::Relaxed)
    }

    /// Option 26: wrong recovery-key attempts per peer per 24 h.
    pub fn recovery_free() -> i64 {
        RECOVERY_FREE.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests;
