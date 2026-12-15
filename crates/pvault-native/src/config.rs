//! The client config file, `~/.config/pvault/config.toml`. Every key is optional; a missing file means
//! all defaults. Unknown keys are refused, so a typo can't silently keep a default.
//!
//! ```toml
//! # The server. Release builds accept only the built-in server (the deployment profile's, pinned
//! # to its tailnet IP, api.md §2, TM-R34), so this key is normally left out. Debug builds, and
//! # builds with the `dev-server` feature, also take a local development server's socket:
//! # server = "unix:/tmp/pvault-dev/srv/server.sock"
//! server = "https://vault.example.com"
//!
//! [lock]                      # D22 defaults
//! idle_minutes = 15
//! mp_max_age_days = 14
//! on_screen_lock = true
//! on_suspend = true
//! clipboard_clear_seconds = 30
//!
//! [dev]                       # only with a `unix:` server
//! peer = "100.100.1.1"        # sent as X-Pvault-Peer (the dev server's fake gate)
//! ```

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// The production server: the deployment profile's origin (`pvault_core::deployment`, compiled in
/// from `deploy/profile.env`; docs/SELF-HOSTING.md).
pub const DEFAULT_SERVER: &str = pvault_core::deployment::SERVER_ORIGIN;

/// The server's host name: TLS SNI, the certificate name and the `Host` header (api.md §2).
pub const SERVER_HOST: &str = pvault_core::deployment::SERVER_HOST;

/// Where the server is, compiled in from the deployment profile (api.md §2, §21.3, CR-7, TM-R34):
/// its pinned addresses, IPv4 first (the IPv6 address is the one that Tailscale node sharing never
/// renumbers). Empty when the profile pins none: the transport then resolves [`SERVER_HOST`] through
/// the OS and relies on Web PKI alone (⚠, api.md §21.3). With a pin, the transport connects only to
/// these and never asks DNS; the VPN (WireGuard under Tailscale or another one) authenticates them.
pub fn server_addrs() -> Vec<SocketAddr> {
    let v4 = pvault_core::deployment::SERVER_IPV4
        .map(|o| SocketAddr::new(IpAddr::V4(Ipv4Addr::new(o[0], o[1], o[2], o[3])), 443));
    let v6 = pvault_core::deployment::SERVER_IPV6.map(|s| {
        SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(
                s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
            )),
            443,
        )
    });
    v4.into_iter().chain(v6).collect()
}

/// The network interface Tailscale creates on Linux.
pub const TAILSCALE_INTERFACE: &str = "tailscale0";

/// The interface the server's addresses must be reached through (api.md §2 check 3, §21.3
/// `PVAULT_ROUTE_CHECK`): `tailscale0`, the profile's `vpn:<interface>`, or none. The transport binds
/// its sockets to it (`SO_BINDTODEVICE`), so a packet can't leave by another route.
pub fn route_interface() -> Option<&'static str> {
    match pvault_core::deployment::ROUTE_CHECK {
        pvault_core::deployment::RouteCheck::Tailscale => Some(TAILSCALE_INTERFACE),
        pvault_core::deployment::RouteCheck::Vpn(i) => Some(i),
        pvault_core::deployment::RouteCheck::None => None,
    }
}

/// Whether this build accepts the development `unix:` endpoint in `config.toml`: debug builds, or
/// the `dev-server` feature. `scripts/install-desktop-remote.sh` builds release without it.
pub const DEV_ENDPOINTS: bool = cfg!(any(debug_assertions, feature = "dev-server"));

/// Why the config is unusable. Never quotes values (the file holds no secrets, but stay safe).
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The file exists but couldn't be read.
    #[error("{path}: {source}")]
    Read {
        /// The file.
        path: PathBuf,
        /// The error.
        source: std::io::Error,
    },
    /// Not valid TOML for this schema.
    #[error("{path}: {message}")]
    Parse {
        /// The file.
        path: PathBuf,
        /// The parser's message.
        message: String,
    },
    /// A value is out of range or malformed.
    #[error("config: {0}")]
    Invalid(&'static str),
}

/// The whole file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    #[serde(default = "default_server")]
    server: String,
    #[serde(default)]
    lock: LockPolicy,
    #[serde(default)]
    dev: Option<DevConfig>,
}

fn default_server() -> String {
    DEFAULT_SERVER.into()
}

/// Lock policy (D22: "defaults, adjustable"). The daemon enforces it (TM-R19).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LockPolicy {
    /// Lock after this many minutes without activity (1..=1440).
    pub idle_minutes: u32,
    /// Ask for the master password again after this many days (1..=14; D22 caps it at 14).
    pub mp_max_age_days: u32,
    /// Lock at once when the screen locks (logind `Lock` / `LockedHint`, TM-R47).
    pub on_screen_lock: bool,
    /// Lock at once before suspend (logind `PrepareForSleep`, TM-R47).
    pub on_suspend: bool,
    /// Clear a copied secret from the clipboard after this many seconds (5..=600).
    pub clipboard_clear_seconds: u32,
}

/// The compiled anchors (install-policy option 19, 8a, 23, 20; Strict = D22's 15 min, 14 d, on,
/// 30 s): the defaults. Ceilings: [`idle_ceiling_minutes`], [`clipboard_ceiling_seconds`] and
/// option 8a's days (install-policy §3.6).
const ANCHOR: pvault_core::policy::CompiledPolicy = pvault_core::policy::COMPILED;

/// Option 19 in whole minutes (at least 1).
const fn anchor_idle_minutes() -> u32 {
    let m = ANCHOR.idle_lock_s / 60;
    if m == 0 { 1 } else { m }
}

/// Option 8a in whole days (at least 1; this setting counts days).
const fn anchor_mp_days() -> u32 {
    let d = ANCHOR.mp_max_age_s / 86_400;
    if d == 0 { 1 } else { d }
}

/// Option 19's ceiling in minutes: today's 1440 under Strict's value, else the compiled value.
const fn idle_ceiling_minutes() -> u32 {
    if ANCHOR.idle_lock_s == pvault_core::policy::CompiledPolicy::STRICT.idle_lock_s {
        1440
    } else {
        anchor_idle_minutes()
    }
}

/// Option 20's ceiling in seconds: today's 600 under Strict's value, else the compiled value.
const fn clipboard_ceiling_seconds() -> u32 {
    if ANCHOR.clipboard_clear_s == pvault_core::policy::CompiledPolicy::STRICT.clipboard_clear_s {
        600
    } else {
        ANCHOR.clipboard_clear_s
    }
}

impl Default for LockPolicy {
    fn default() -> Self {
        Self {
            idle_minutes: anchor_idle_minutes(),
            mp_max_age_days: anchor_mp_days(),
            on_screen_lock: ANCHOR.lock_on_screen_lock,
            on_suspend: ANCHOR.lock_on_screen_lock,
            clipboard_clear_seconds: ANCHOR.clipboard_clear_s,
        }
    }
}

impl LockPolicy {
    /// Idle timeout in ms.
    pub fn idle_ms(&self) -> u64 {
        u64::from(self.idle_minutes) * 60_000
    }

    /// MP maximum age in ms.
    pub fn mp_max_age_ms(&self) -> u64 {
        u64::from(self.mp_max_age_days) * 86_400_000
    }

    /// This policy with every value that is **looser** than D22's defaults replaced by the
    /// default, and the keys that were (TM-R47: `config.toml` may only tighten; loosening goes
    /// through Settings, which asks for the master password). Longer idle, a longer master-password
    /// age, no lock on screen lock or suspend, and a longer clipboard time are looser.
    pub fn tightened_only(self) -> (Self, Vec<&'static str>) {
        let d = Self::default();
        let mut p = self;
        let mut ignored = Vec::new();
        if p.idle_minutes > d.idle_minutes {
            p.idle_minutes = d.idle_minutes;
            ignored.push("lock.idle_minutes");
        }
        if p.mp_max_age_days > d.mp_max_age_days {
            p.mp_max_age_days = d.mp_max_age_days;
            ignored.push("lock.mp_max_age_days");
        }
        if !p.on_screen_lock && d.on_screen_lock {
            p.on_screen_lock = true;
            ignored.push("lock.on_screen_lock");
        }
        if !p.on_suspend && d.on_suspend {
            p.on_suspend = true;
            ignored.push("lock.on_suspend");
        }
        if p.clipboard_clear_seconds > d.clipboard_clear_seconds {
            p.clipboard_clear_seconds = d.clipboard_clear_seconds;
            ignored.push("lock.clipboard_clear_seconds");
        }
        (p, ignored)
    }

    /// Checks the bounds (also for values set over IPC).
    pub fn validate(&self) -> Result<(), ConfigError> {
        // Install-policy §3.6 (orchestrator decision 2026-11-25): with option 19 / 20 at Strict's
        // value, the ceilings are today's maxima (1440 min, 600 s); another compiled value is the
        // ceiling too. The live account policy lowers them further (the daemon's `LivePolicy`).
        if !(1..=idle_ceiling_minutes()).contains(&self.idle_minutes) {
            return Err(ConfigError::Invalid(
                "lock.idle_minutes: 1..=the build's ceiling (1440 under Strict)",
            ));
        }
        // D22: "master password again after 14 days" is the ceiling (option 8a); shorter is
        // allowed.
        if !(1..=anchor_mp_days()).contains(&self.mp_max_age_days) {
            return Err(ConfigError::Invalid(
                "lock.mp_max_age_days: 1..=the build's ceiling (14 under Strict)",
            ));
        }
        if !(5..=clipboard_ceiling_seconds()).contains(&self.clipboard_clear_seconds) {
            return Err(ConfigError::Invalid(
                "lock.clipboard_clear_seconds: 5..=the build's ceiling (600 under Strict)",
            ));
        }
        Ok(())
    }
}

/// Settings for the development transport.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct DevConfig {
    peer: String,
}

/// Where the server is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerEndpoint {
    /// The real thing. The origin is always [`DEFAULT_SERVER`]; the transport connects to
    /// [`server_addrs`] (api.md §2), or resolves the host when the profile pins none (§21.3).
    Https {
        /// [`DEFAULT_SERVER`].
        origin: String,
    },
    /// A local development server on its unix socket. Never for real data. Only accepted when
    /// [`DEV_ENDPOINTS`] is on.
    Unix {
        /// The server's `server.sock`.
        socket: PathBuf,
        /// The tailnet IP the dev server's fake gate should see (`X-Pvault-Peer`).
        peer: String,
    },
}

/// The parsed, validated config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientConfig {
    /// The server.
    pub server: ServerEndpoint,
    /// Lock policy.
    pub lock: LockPolicy,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            server: ServerEndpoint::Https {
                origin: DEFAULT_SERVER.into(),
            },
            lock: LockPolicy::default(),
        }
    }
}

/// Checks an `https://host[:port]` origin and returns it without a trailing slash. Host names only
/// (letters, digits, `-`, `.`); no path, query, user info or IP literals.
pub fn parse_https_origin(s: &str) -> Result<String, ConfigError> {
    const BAD: ConfigError = ConfigError::Invalid("server: expected https://host[:port]");
    let rest = s.strip_prefix("https://").ok_or(BAD)?;
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let (host, port) = match rest.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (rest, None),
    };
    let host_ok = !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        && !host.starts_with(['.', '-'])
        && !host.ends_with(['.', '-'])
        && host.bytes().any(|b| b.is_ascii_alphabetic());
    let port_ok = port.is_none_or(|p| p.parse::<u16>().is_ok_and(|n| n > 0));
    if !host_ok || !port_ok {
        return Err(BAD);
    }
    Ok(format!("https://{}", rest.to_ascii_lowercase()))
}

impl ClientConfig {
    /// Parses config text.
    pub fn from_toml(text: &str, path: &Path) -> Result<Self, ConfigError> {
        Self::from_toml_with(text, path, DEV_ENDPOINTS)
    }

    /// [`from_toml`](Self::from_toml) with the dev-endpoint switch explicit (tests cover both).
    fn from_toml_with(text: &str, path: &Path, dev_endpoints: bool) -> Result<Self, ConfigError> {
        let raw: RawConfig = toml::from_str(text).map_err(|e| ConfigError::Parse {
            path: path.to_path_buf(),
            message: e.message().to_owned(),
        })?;
        raw.lock.validate()?;
        let server = if let Some(sock) = raw.server.strip_prefix("unix:") {
            if !dev_endpoints {
                return Err(ConfigError::Invalid(
                    "server: unix: is only accepted by debug or dev-server builds",
                ));
            }
            let socket = PathBuf::from(sock);
            if !socket.is_absolute() {
                return Err(ConfigError::Invalid("server: unix: needs an absolute path"));
            }
            let peer = raw
                .dev
                .ok_or(ConfigError::Invalid("server: unix: needs [dev] peer"))?
                .peer;
            if peer.parse::<std::net::IpAddr>().is_err() {
                return Err(ConfigError::Invalid("dev.peer: expected an IP address"));
            }
            ServerEndpoint::Unix { socket, peer }
        } else {
            if raw.dev.is_some() {
                return Err(ConfigError::Invalid(
                    "[dev] is only allowed with a unix: server",
                ));
            }
            // SPEC (api.md §2, TM-R34): the server is compiled in. Any other origin would mean
            // trusting DNS and a Web PKI certificate alone, so it is refused, debug builds included.
            let origin = parse_https_origin(&raw.server)?;
            if origin != DEFAULT_SERVER {
                return Err(ConfigError::Invalid(
                    "server: only the built-in server (the deployment profile's)",
                ));
            }
            ServerEndpoint::Https { origin }
        };
        Ok(Self {
            server,
            lock: raw.lock,
        })
    }

    /// Loads `path`; a missing file means defaults.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        match std::fs::read_to_string(path) {
            Ok(text) => Self::from_toml(&text, path),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(source) => Err(ConfigError::Read {
                path: path.to_path_buf(),
                source,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(t: &str) -> Result<ClientConfig, ConfigError> {
        ClientConfig::from_toml(t, Path::new("config.toml"))
    }

    #[test]
    fn empty_is_default() {
        assert_eq!(parse("").unwrap(), ClientConfig::default());
        assert_eq!(
            ClientConfig::load(Path::new("/nonexistent/pvault/config.toml")).unwrap(),
            ClientConfig::default()
        );
    }

    #[test]
    fn origins() {
        assert_eq!(
            parse_https_origin("https://vault.example.com/").unwrap(),
            "https://vault.example.com"
        );
        assert_eq!(
            parse_https_origin("https://localhost:8443").unwrap(),
            "https://localhost:8443"
        );
        for bad in [
            "http://vault.example.com",
            "https://vault.example.com/v1",
            "https://user@vault.example.com",
            "https://vault.example.com?x",
            "https://1.2.3.4",
            "https://[::1]",
            "https://host:0",
            "https://host:99999",
            "https://",
        ] {
            assert!(parse_https_origin(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_the_builtin_server() {
        let upper = format!("https://{}/", SERVER_HOST.to_ascii_uppercase());
        assert_eq!(
            parse(&format!("server = \"{upper}\"")).unwrap(),
            ClientConfig::default()
        );
        let port = format!("{DEFAULT_SERVER}:8443");
        for other in ["https://evil.example", port.as_str()] {
            assert!(parse(&format!("server = \"{other}\"")).is_err(), "{other}");
        }
        // The profile's addresses, IPv4 first (api.md §2).
        let addrs = server_addrs();
        if let Some(v4) = pvault_core::deployment::SERVER_IPV4 {
            assert_eq!(
                addrs[0].to_string(),
                format!("{}.{}.{}.{}:443", v4[0], v4[1], v4[2], v4[3])
            );
        }
        if pvault_core::deployment::SERVER_IPV6.is_some() {
            assert!(addrs.last().unwrap().is_ipv6());
        }
        assert!(addrs.iter().all(|a| a.port() == 443));
        assert_eq!(addrs.is_empty(), !pvault_core::deployment::PINNED);
    }

    #[test]
    fn unix_only_in_dev_builds() {
        let text = "server = \"unix:/tmp/s.sock\"\n[dev]\npeer = \"100.100.1.1\"";
        let p = Path::new("config.toml");
        assert!(ClientConfig::from_toml_with(text, p, true).is_ok());
        let e = ClientConfig::from_toml_with(text, p, false).unwrap_err();
        assert!(e.to_string().contains("debug"), "{e}");
    }

    #[test]
    fn unix_needs_dev_peer() {
        assert!(parse("server = \"unix:/tmp/s.sock\"").is_err());
        let c = parse("server = \"unix:/tmp/s.sock\"\n[dev]\npeer = \"100.100.1.1\"").unwrap();
        assert!(matches!(c.server, ServerEndpoint::Unix { .. }));
        assert!(parse("[dev]\npeer = \"100.100.1.1\"").is_err());
        assert!(parse("server = \"unix:rel.sock\"\n[dev]\npeer = \"100.100.1.1\"").is_err());
    }

    #[test]
    fn lock_bounds_and_unknown_keys() {
        // Only tighter than D22 counts from the file (TM-R47).
        let c =
            parse("[lock]\nidle_minutes = 60\non_suspend = false\nclipboard_clear_seconds = 10")
                .unwrap();
        let (p, ignored) = c.lock.tightened_only();
        assert_eq!(p.idle_minutes, 15);
        assert!(p.on_suspend);
        assert_eq!(p.clipboard_clear_seconds, 10, "tighter is kept");
        assert_eq!(ignored, ["lock.idle_minutes", "lock.on_suspend"]);
        assert!(LockPolicy::default().tightened_only().1.is_empty());
        assert!(parse("[lock]\nmp_max_age_days = 15").is_err());
        assert!(parse("[lock]\nidle_minutes = 0").is_err());
        assert!(parse("[lock]\nidle_mins = 5").is_err());
        assert!(parse("srever = \"x\"").is_err());
        let c = parse("[lock]\nidle_minutes = 5").unwrap();
        assert_eq!(c.lock.idle_ms(), 300_000);
        assert_eq!(c.lock.mp_max_age_days, 14);
    }
}
