//! Server configuration: a TOML file (default `/etc/password-vault/server.toml`, or `--config <path>`,
//! or `PVAULT_CONFIG`), plus `PVAULT_SETUP_TOKEN_SHA256` from the environment (the deploy script passes
//! only the token's hash, api.md §3, D41). Unknown keys are refused.
//!
//! ```toml
//! [paths]
//! db = "/data/pvault.db"                 # <array>/password-vault/pvault.db, bind-mounted
//! blobs = "/data/blobs"
//! clients_conf = "/etc/password-vault/clients.conf"
//!
//! [listen]                               # api.md §1.1
//! server_socket = "/run/password-vault/server.sock"
//! health_socket = "/run/password-vault-health/health.sock"
//! caddy_gid = 990                        # group of /run/password-vault (setgid dir)
//!
//! [whois]
//! socket = "/run/pvault-whois/whois.sock"
//! shim_uid = 991                         # SO_PEERCRED of the shim must be this uid
//! self_ip = "100.64.0.10"                # the server's own tailnet IP, for /readyz (required)
//!
//! [server]                               # required
//! rp_id = "vault.example.com"            # required
//! owner_login = "alice@example.com"      # required: the Tailscale login gate 2 lets in
//!
//! [webauthn]                             # required
//! web_origin = "https://vault.example.com"   # required: https://<rp_id>
//! extension_origin = "chrome-extension://<extension id>"
//!
//! [min_client]                           # api.md §1.4
//! linux = "0.1.0"
//!
//! [apple]                                # api.md §4.5a: apple-app-site-association
//! team_id = "ABCDE12345"
//! bundle_id = "dev.example.pvault"
//!
//! [paste]                                # data-model §18.3 (defaults shown)
//! max_file_bytes = 104857600             # plaintext per file, 1 MiB – 256 MiB
//! account_bytes = 10737418240            # records + blobs per account, 1 – 100 GiB
//! max_live = 5000                        # pastes per account (any state), 100 – 50 000
//! ```
//!
//! `paths.paste_blobs` is optional: the paste blob directory (data-model §18.2) defaults to
//! `paste-blobs` next to `paths.blobs` (`/data/paste-blobs` in the deployment).

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::http::role::Platform;
use crate::http::version::Semver;

/// The whole configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Data paths.
    pub paths: Paths,
    /// Listening sockets.
    pub listen: Listen,
    /// The whois shim (gate 2). Required with `policy.gate.mode = "tailscale"` (the default), unused
    /// with `none` (api.md §21.1).
    #[serde(default, rename = "whois")]
    whois_file: Option<Whois>,
    /// The whois shim settings (`[whois]`); placeholder values with gate `none`, where it is unused.
    #[serde(skip, default = "Whois::unused")]
    pub whois: Whois,
    /// Everything else. Required: `rp_id` and `owner_login` have no built-in default.
    pub server: Server,
    /// `min_client` per platform (api.md §1.4); a platform without an entry has no minimum.
    #[serde(default)]
    pub min_client: BTreeMap<String, String>,
    /// WebAuthn origins (api.md §2). Required: `web_origin` has no built-in default.
    pub webauthn: WebAuthn,
    /// Outbound services (HIBP, Pushover).
    #[serde(default)]
    pub outbound: Outbound,
    /// `apple-app-site-association` (api.md §4.5a, D29, TM-R49); `None` → the path answers 404.
    #[serde(default)]
    pub apple: Option<AppleAssociation>,
    /// Paste limits (data-model §18.3).
    #[serde(default)]
    pub paste: PasteLimits,
    /// The install policy's server part as written (install-policy.md §1 kind S; `None` = no
    /// `[policy]` table, i.e. Strict). Resolved into [`policy`](Self::policy) at load.
    #[serde(default, rename = "policy")]
    pub policy_file: Option<crate::policy::PolicyFile>,
    /// The resolved install policy (Strict when the table is absent).
    #[serde(skip)]
    pub policy: crate::policy::ServerPolicyConfig,
}

/// `[paste]` (data-model §18.3, D72): the configurable paste limits.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasteLimits {
    /// Plaintext bytes per file (default 100 MiB, 1 MiB – 256 MiB).
    #[serde(default = "default_paste_max_file_bytes")]
    pub max_file_bytes: u64,
    /// Sum of record and blob sizes per account, any state (default 10 GiB, 1 – 100 GiB).
    #[serde(default = "default_paste_account_bytes")]
    pub account_bytes: u64,
    /// Pastes per account, any state (default 5 000, 100 – 50 000).
    #[serde(default = "default_paste_max_live")]
    pub max_live: u64,
}

impl Default for PasteLimits {
    fn default() -> Self {
        Self {
            max_file_bytes: default_paste_max_file_bytes(),
            account_bytes: default_paste_account_bytes(),
            max_live: default_paste_max_live(),
        }
    }
}

const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;

fn default_paste_max_file_bytes() -> u64 {
    100 * MIB
}
fn default_paste_account_bytes() -> u64 {
    10 * GIB
}
fn default_paste_max_live() -> u64 {
    5000
}

impl PasteLimits {
    fn validate(&self) -> Result<(), ConfigError> {
        if !(MIB..=256 * MIB).contains(&self.max_file_bytes) {
            return Err(ConfigError::Invalid(
                "paste.max_file_bytes: 1 MiB ..= 256 MiB",
            ));
        }
        if !(GIB..=100 * GIB).contains(&self.account_bytes) {
            return Err(ConfigError::Invalid(
                "paste.account_bytes: 1 GiB ..= 100 GiB",
            ));
        }
        if !(100..=50_000).contains(&self.max_live) {
            return Err(ConfigError::Invalid("paste.max_live: 100 ..= 50000"));
        }
        Ok(())
    }
}

/// The one app allowed to run WebAuthn ceremonies for the RP ID from iOS (api.md §4.5a): the file
/// lists exactly `"<team_id>.<bundle_id>"` under `webcredentials`, nothing else (TM-R49: no wildcards,
/// no `applinks`, no `appclips`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppleAssociation {
    /// Apple Team ID: 10 upper-case letters or digits.
    pub team_id: String,
    /// Bundle id of the Password Vault app (reverse DNS: letters, digits, `-`, `.`).
    pub bundle_id: String,
}

impl AppleAssociation {
    /// `"<team_id>.<bundle_id>"`.
    pub fn app_id(&self) -> String {
        format!("{}.{}", self.team_id, self.bundle_id)
    }

    fn validate(&self) -> Result<(), ConfigError> {
        let t = self.team_id.as_bytes();
        if t.len() != 10
            || !t
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            return Err(ConfigError::Invalid("apple.team_id: 10 of A-Z, 0-9"));
        }
        let b = &self.bundle_id;
        let ok = (3..=155).contains(&b.len())
            && b.contains('.')
            && !b.starts_with('.')
            && !b.ends_with('.')
            && !b.contains("..")
            && b.bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'.');
        if !ok {
            return Err(ConfigError::Invalid(
                "apple.bundle_id: reverse DNS of A-Z, a-z, 0-9, '-', '.'",
            ));
        }
        Ok(())
    }
}

/// WebAuthn settings (api.md §2 origin table). Exact strings, no wildcards.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebAuthn {
    /// Browser / iOS origin, `https://<rp_id>` (deploy/setup.sh writes it from the deployment
    /// profile).
    pub web_origin: String,
    /// Raw-CTAP label origin of the Linux desktop app, daemon and CLI (client-asserted, CR-21).
    #[serde(default = "default_linux_origin")]
    pub linux_origin: String,
    /// Label origin of the Windows desktop app (`webauthn.dll`, client-asserted like Linux; Phase 9).
    #[serde(default = "default_windows_origin")]
    pub windows_origin: String,
    /// `chrome-extension://<pinned id>` once the extension exists (Phase 4); `None` = refused.
    #[serde(default)]
    pub extension_origin: Option<String>,
}

fn default_linux_origin() -> String {
    "https://linux.pvault.invalid".into()
}
fn default_windows_origin() -> String {
    "https://windows.pvault.invalid".into()
}

/// Outbound HTTPS (api.md §7.1, §7.2, OPEN-API-6) and the static web app (api.md §1.10).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Outbound {
    /// HIBP range API base (`<base><prefix>`); overridable for tests.
    #[serde(default = "default_hibp_base")]
    pub hibp_range_base: String,
    /// Pushover API endpoint.
    #[serde(default = "default_pushover_url")]
    pub pushover_url: String,
    /// File with the Pushover credentials (a systemd credential, e.g.
    /// `$CREDENTIALS_DIRECTORY/pushover`); `None` = alerts stay queued in `push_outbox`.
    #[serde(default)]
    pub pushover_credentials: Option<PathBuf>,
    /// Directory of the static web app baked into the image (`/`, `/assets/*`, `/ceremony`,
    /// `/bundle-manifest.json`, `/.well-known/apple-app-site-association`).
    #[serde(default = "default_static_dir")]
    pub static_dir: PathBuf,
}

impl Default for Outbound {
    fn default() -> Self {
        Self {
            hibp_range_base: default_hibp_base(),
            pushover_url: default_pushover_url(),
            pushover_credentials: None,
            static_dir: default_static_dir(),
        }
    }
}

fn default_hibp_base() -> String {
    "https://api.pwnedpasswords.com/range/".into()
}
fn default_pushover_url() -> String {
    "https://api.pushover.net/1/messages.json".into()
}
fn default_static_dir() -> PathBuf {
    PathBuf::from("/usr/share/pvault/web")
}

/// Data paths (data-model §5.1, §5.3).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Paths {
    /// The SQLite file.
    pub db: PathBuf,
    /// The blob directory (`blobs/`, with `tmp/` inside).
    pub blobs: PathBuf,
    /// `/etc/password-vault/clients.conf` (api.md §1.2a), read at start and on SIGHUP.
    pub clients_conf: PathBuf,
    /// The paste blob directory (data-model §18.2); default `paste-blobs` next to [`blobs`](Self::blobs).
    #[serde(default)]
    pub paste_blobs: Option<PathBuf>,
    /// `/etc/password-vault/tpm-ek-allow.conf` (crypto §26.11 GAP-ATT-3 (a)); `None` = no allowlist.
    #[serde(default)]
    pub tpm_ek_allow: Option<PathBuf>,
}

impl Paths {
    /// The paste blob directory: `paste_blobs`, else `<parent of blobs>/paste-blobs`.
    pub fn paste_blobs_dir(&self) -> PathBuf {
        match &self.paste_blobs {
            Some(p) => p.clone(),
            None => self
                .blobs
                .parent()
                .unwrap_or_else(|| Path::new("/"))
                .join("paste-blobs"),
        }
    }
}

/// Listening sockets (api.md §1.1).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Listen {
    /// API + static, via Caddy.
    #[serde(default = "default_server_socket")]
    pub server_socket: PathBuf,
    /// `/healthz`, `/readyz` only.
    #[serde(default = "default_health_socket")]
    pub health_socket: PathBuf,
    /// gid of group `caddy`: the server-socket directory must be `<own uid>:<caddy_gid>` 2750.
    pub caddy_gid: u32,
}

/// The whois shim (api.md §1.1, §1.2).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Whois {
    /// The shim's socket.
    #[serde(default = "default_whois_socket")]
    pub socket: PathBuf,
    /// The shim's uid (`pvault-whois`): checked with `SO_PEERCRED` on every connection, and the owner
    /// of the shim's socket directory.
    pub shim_uid: u32,
    /// The server's own tailnet IP: `/readyz` asks the shim about it and expects `self: true`.
    /// Required (deploy/setup.sh writes the deployment profile's IPv4 address).
    pub self_ip: IpAddr,
    /// Timeout of one whois call (api.md §1.2: 1 s).
    #[serde(default = "default_whois_timeout_ms")]
    pub timeout_ms: u64,
}

impl Whois {
    /// Placeholder for gate `none` (never contacted).
    fn unused() -> Self {
        Self {
            socket: default_whois_socket(),
            shim_uid: u32::MAX,
            self_ip: IpAddr::V4(std::net::Ipv4Addr::new(100, 64, 0, 1)),
            timeout_ms: default_whois_timeout_ms(),
        }
    }
}

/// Everything else.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Server {
    /// WebAuthn RP ID (api.md §2): the deployment profile's host name. Required.
    pub rp_id: String,
    /// The Tailscale login allowed through gate 2 (api.md §1.2 step 3, exact, case-sensitive), unless
    /// `policy.gate.tailscale.logins` lists them. Required with gate `tailscale`; may be empty with
    /// gate `none`.
    #[serde(default)]
    pub owner_login: String,
    /// SHA-256 of the one-time setup token, base64url (D41); usually from `PVAULT_SETUP_TOKEN_SHA256`.
    #[serde(default)]
    pub setup_token_sha256: Option<String>,
    /// `/readyz` fails below this many free bytes on the data filesystem (api.md §7.4: 1 GiB).
    #[serde(default = "default_min_free_bytes")]
    pub min_free_bytes: u64,
    /// `tracing` filter (e.g. `info`).
    #[serde(default = "default_log_filter")]
    pub log_filter: String,
}

fn default_server_socket() -> PathBuf {
    PathBuf::from("/run/password-vault/server.sock")
}
fn default_health_socket() -> PathBuf {
    PathBuf::from("/run/password-vault-health/health.sock")
}
fn default_whois_socket() -> PathBuf {
    PathBuf::from("/run/pvault-whois/whois.sock")
}
fn default_whois_timeout_ms() -> u64 {
    1000
}
fn default_min_free_bytes() -> u64 {
    1 << 30
}
fn default_log_filter() -> String {
    "info".into()
}

/// Default config path.
pub const DEFAULT_PATH: &str = "/etc/password-vault/server.toml";

/// A config problem (names the key, never a value).
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The file couldn't be read.
    #[error("cannot read {0}: {1}")]
    Read(PathBuf, std::io::Error),
    /// TOML syntax or schema error.
    #[error("invalid config: {0}")]
    Parse(String),
    /// A value is out of range.
    #[error("invalid config value: {0}")]
    Invalid(&'static str),
    /// A `[policy]` value is unknown or out of range (install-policy.md §8).
    #[error("invalid config value: policy.{0}")]
    Policy(crate::policy::PolicyError),
}

impl Config {
    /// Parses and validates TOML text, then applies the environment override.
    pub fn from_toml(text: &str) -> Result<Self, ConfigError> {
        let mut c: Config =
            toml::from_str(text).map_err(|e| ConfigError::Parse(e.message().to_owned()))?;
        if let Ok(v) = std::env::var("PVAULT_SETUP_TOKEN_SHA256")
            && !v.is_empty()
        {
            c.server.setup_token_sha256 = Some(v);
        }
        c.policy = match &c.policy_file {
            None => crate::policy::ServerPolicyConfig::STRICT,
            Some(f) => {
                crate::policy::ServerPolicyConfig::resolve(f).map_err(ConfigError::Policy)?
            }
        };
        if let Some(w) = &c.whois_file {
            c.whois = w.clone();
        }
        c.validate()?;
        Ok(c)
    }

    /// Reads [`from_toml`](Self::from_toml) from a file.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text =
            std::fs::read_to_string(path).map_err(|e| ConfigError::Read(path.to_owned(), e))?;
        Self::from_toml(&text)
    }

    fn validate(&self) -> Result<(), ConfigError> {
        for (platform, version) in &self.min_client {
            if Platform::parse(platform).is_none() {
                return Err(ConfigError::Invalid("min_client: unknown platform"));
            }
            if Semver::parse(version).is_none() {
                return Err(ConfigError::Invalid("min_client: version is not x.y.z"));
            }
        }
        if let Some(h) = &self.server.setup_token_sha256
            && pvault_core::encoding::decode_b64url_array::<32>(h).is_err()
        {
            return Err(ConfigError::Invalid(
                "setup_token_sha256: not base64url of 32 bytes",
            ));
        }
        match (&self.whois_file, self.policy.gate_mode) {
            (Some(w), _) => {
                if !pvault_whois::is_tailnet_ip(&w.self_ip) {
                    return Err(ConfigError::Invalid("whois.self_ip: not a tailnet address"));
                }
                if w.timeout_ms == 0 || w.timeout_ms > 5000 {
                    return Err(ConfigError::Invalid("whois.timeout_ms: 1..=5000"));
                }
            }
            (None, crate::policy::GateMode::Tailscale) => {
                return Err(ConfigError::Invalid(
                    "whois: required with policy.gate.mode = tailscale",
                ));
            }
            (None, crate::policy::GateMode::None) => {}
        }
        if self.policy.gate_mode == crate::policy::GateMode::Tailscale
            && self.server.owner_login.is_empty()
            && self.policy.gate_logins.is_empty()
        {
            return Err(ConfigError::Invalid("server.owner_login: empty"));
        }
        if let Some(a) = &self.apple {
            a.validate()?;
        }
        self.paste.validate()?;
        let (p, b) = (self.paths.paste_blobs_dir(), &self.paths.blobs);
        if p.starts_with(b) || b.starts_with(&p) {
            return Err(ConfigError::Invalid(
                "paths.paste_blobs: must not be, contain or be inside paths.blobs",
            ));
        }
        Ok(())
    }

    /// Whether `[whois]` was configured.
    pub fn has_whois(&self) -> bool {
        self.whois_file.is_some()
    }

    /// The Android app this server accepts attestations from (crypto §26.11 check 8), if configured.
    pub fn android_identity(&self) -> Option<crate::attest::android::AppIdentity> {
        let package = self.policy.android_package.clone()?;
        if self.policy.android_cert_sha256.is_empty() {
            return None;
        }
        Some(crate::attest::android::AppIdentity {
            package,
            cert_sha256: self.policy.android_cert_sha256.clone(),
        })
    }

    /// `"<TeamID>.<bundle id>"` strings App Attest accepts: the paid build's, and the free build's
    /// (`<bundle id>.free`, D85), each judged by its own attestation.
    pub fn apple_app_ids(&self) -> Vec<String> {
        match &self.apple {
            None => Vec::new(),
            Some(a) => vec![a.app_id(), format!("{}.free", a.app_id())],
        }
    }

    /// The Tailscale logins gate 2 lets in (api.md §21.1): `policy.gate.tailscale.logins`, else
    /// `[server.owner_login]`.
    pub fn gate_logins(&self) -> Vec<String> {
        if self.policy.gate_logins.is_empty() {
            vec![self.server.owner_login.clone()]
        } else {
            self.policy.gate_logins.clone()
        }
    }

    /// `min_client` as parsed versions (validated at load).
    pub fn min_client_versions(&self) -> BTreeMap<Platform, Semver> {
        self.min_client
            .iter()
            .filter_map(|(p, v)| Some((Platform::parse(p)?, Semver::parse(v)?)))
            .collect()
    }
}
