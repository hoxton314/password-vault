//! Compiles the deployment profile in (api.md §2, TM-R34): the server's host name and its two
//! Tailscale addresses become constants of `pvault_core::deployment`, which every client's server
//! pin is built from.
//!
//! It also compiles the client trust anchors (`PVAULT_POLICY_*`, install-policy.md §8) into
//! `pvault_core::policy::COMPILED`, and the optional pin / route check (`PVAULT_ROUTE_CHECK`, api.md
//! §21.3). Both parsers are `src/policy/{profile,network}.rs`, compiled here and in the crate.
//!
//! Source, in order: the environment variables `PVAULT_SERVER_HOST`, `PVAULT_SERVER_IPV4`,
//! `PVAULT_SERVER_IPV6`, `PVAULT_APP_ID`, `PVAULT_ROUTE_CHECK`, `PVAULT_POLICY_*` (each one wins on
//! its own); else the file named by
//! `PVAULT_PROFILE`; else `deploy/profile.env` at the workspace root (gitignored; template
//! `deploy/profile.env.example`). With no `PVAULT_SERVER_HOST`, the build uses the
//! placeholder profile (`vault.example.com`, `100.64.0.10`, `fd7a:115c:a1e0::a`): it compiles and its
//! tests run, but the clients can reach no server. Cargo prints a warning then. `PVAULT_APP_ID` (the
//! app / bundle id, the native-messaging host name and the desktop / Windows app id) defaults to
//! `org.example.pvault`. Malformed values fail the build.

use std::fs;
use std::path::{Path, PathBuf};

#[path = "src/policy/network.rs"]
mod network;
#[path = "src/policy/profile.rs"]
mod profile;

use network::{NetworkProfile, ROUTE_CHECK_KEY, RouteCheck};
use profile::{CompiledPolicy, POLICY_KEYS, POLICY_PREFIX};

const PLACEHOLDER: (&str, &str, &str) = ("vault.example.com", "100.64.0.10", "fd7a:115c:a1e0::a");
const KEYS: [&str; 3] = [
    "PVAULT_SERVER_HOST",
    "PVAULT_SERVER_IPV4",
    "PVAULT_SERVER_IPV6",
];
const APP_ID_KEY: &str = "PVAULT_APP_ID";
const PLACEHOLDER_APP_ID: &str = "org.example.pvault";

fn main() {
    let manifest =
        PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let workspace = manifest.join("../..");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src/policy/network.rs");
    println!("cargo:rerun-if-changed=src/policy/profile.rs");
    println!("cargo:rerun-if-env-changed=PVAULT_PROFILE");
    for k in KEYS
        .iter()
        .chain([&APP_ID_KEY, &ROUTE_CHECK_KEY])
        .chain(POLICY_KEYS.iter())
    {
        println!("cargo:rerun-if-env-changed={k}");
    }
    // The deploy directory too: creating the profile there must rebuild.
    let deploy = workspace.join("deploy");
    if deploy.is_dir() {
        println!("cargo:rerun-if-changed={}", deploy.display());
    }

    let file = match std::env::var_os("PVAULT_PROFILE") {
        Some(p) if !p.is_empty() => {
            let p = PathBuf::from(p);
            println!("cargo:rerun-if-changed={}", p.display());
            if !p.is_file() {
                panic!("PVAULT_PROFILE={} is not a file", p.display());
            }
            Some(p)
        }
        _ => Some(deploy.join("profile.env")).filter(|p| p.is_file()),
    };
    let text = file.as_deref().map(read).unwrap_or_default();
    let where_ = file
        .as_deref()
        .map(|p| format!(" {}", p.display()))
        .unwrap_or_default();
    let get = |key: &str| -> Option<String> {
        std::env::var(key)
            .ok()
            .filter(|v| !v.is_empty())
            .or_else(|| lookup(&text, key))
    };

    // Network (api.md §21.3): the host is required; each address is optional.
    let host = get(KEYS[0]);
    let (host, net, placeholder) = match host {
        None => {
            if get(KEYS[1]).is_some() || get(KEYS[2]).is_some() || get(ROUTE_CHECK_KEY).is_some() {
                panic!(
                    "deployment profile{where_}: PVAULT_SERVER_HOST is required when \
                     PVAULT_SERVER_IPV4/IPV6 or {ROUTE_CHECK_KEY} is set"
                );
            }
            let net = NetworkProfile::parse(Some(PLACEHOLDER.1), Some(PLACEHOLDER.2), None)
                .expect("placeholder profile");
            (PLACEHOLDER.0.to_owned(), net, true)
        }
        Some(h) => {
            let net = NetworkProfile::parse(
                get(KEYS[1]).as_deref(),
                get(KEYS[2]).as_deref(),
                get(ROUTE_CHECK_KEY).as_deref(),
            )
            .unwrap_or_else(|e| panic!("deployment profile{where_}: {e}"));
            (h, net, false)
        }
    };

    // Client trust anchors (install-policy.md §1 kind C, §8).
    let mut present: Vec<String> = std::env::vars()
        .map(|(k, _)| k)
        .filter(|k| k.starts_with(POLICY_PREFIX))
        .collect();
    present.extend(
        text.lines()
            .filter_map(|l| l.trim().split_once('=').map(|(k, _)| k.trim().to_owned()))
            .filter(|k| k.starts_with(POLICY_PREFIX)),
    );
    // A misspelt key must fail the build even after a cached one: rebuild when it changes.
    for k in &present {
        println!("cargo:rerun-if-env-changed={k}");
    }
    let policy = CompiledPolicy::from_profile(get, present.iter().map(String::as_str))
        .unwrap_or_else(|e| panic!("deployment profile{where_}: {e}"));

    let app_id = get(APP_ID_KEY).unwrap_or_else(|| PLACEHOLDER_APP_ID.to_owned());
    if !valid_app_id(&app_id) {
        panic!(
            "PVAULT_APP_ID: not a reverse-DNS id (dot-separated parts of letters, digits and '_', each starting with a letter): {app_id:?}"
        );
    }
    let host = host.to_ascii_lowercase();
    if !valid_host(&host) {
        panic!("PVAULT_SERVER_HOST: not a DNS name with at least two labels: {host:?}");
    }
    if placeholder {
        println!(
            "cargo:warning=pvault: no deployment profile (deploy/profile.env, PVAULT_PROFILE or \
             PVAULT_SERVER_*): this build is pinned to the PLACEHOLDER server {host} and its clients \
             can reach no real server. See docs/SELF-HOSTING.md."
        );
    }

    let v4 = net.ipv4.map(|a| a.octets());
    let v6 = net.ipv6.map(|a| a.segments());
    let route = match &net.route {
        RouteCheck::Tailscale => "RouteCheck::Tailscale".to_owned(),
        RouteCheck::Vpn(i) => format!("RouteCheck::Vpn({i:?})"),
        RouteCheck::None => "RouteCheck::None".to_owned(),
    };
    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR"));
    let code = format!(
        "/// The server's host name: TLS SNI, certificate name, `Host` header and WebAuthn RP ID.\n\
         pub const SERVER_HOST: &str = {host:?};\n\
         /// The server's origin, `https://` + [`SERVER_HOST`].\n\
         pub const SERVER_ORIGIN: &str = {origin:?};\n\
         /// The server's pinned IPv4 address, if the profile pins one (api.md §21.3).\n\
         pub const SERVER_IPV4: Option<[u8; 4]> = {v4:?};\n\
         /// The server's pinned IPv6 address (segments), if the profile pins one (api.md §21.3).\n\
         pub const SERVER_IPV6: Option<[u16; 8]> = {v6:?};\n\
         /// The client route check (`PVAULT_ROUTE_CHECK`, api.md §21.3).\n\
         pub const ROUTE_CHECK: RouteCheck = {route};\n\
         /// `true` when no deployment profile was found and the placeholder values are compiled in.\n\
         pub const IS_PLACEHOLDER: bool = {placeholder};\n\
         /// The app id (`PVAULT_APP_ID`): Android `applicationId`, iOS bundle prefix, the browser\n\
         /// native-messaging host name, and on the desktop the window's app id, the `.desktop`\n\
         /// file and icon names and the Windows assembly identity.\n\
         pub const APP_ID: &str = {app_id:?};\n\
         /// [`APP_ID`](crate::deployment::APP_ID) as a string literal, for `concat!` in constants\n\
         /// derived from it (the prompt window's app id, the tray icon names).\n\
         #[macro_export]\n\
         macro_rules! app_id {{\n    () => {{\n        {app_id:?}\n    }};\n}}\n",
        origin = format!("https://{host}"),
    );
    fs::write(out_dir.join("deployment.rs"), code).expect("write deployment.rs");
    // For the build scripts of crates that depend on this one directly (`links` in Cargo.toml):
    // `DEP_PVAULT_PROFILE_APP_ID` (the Windows assembly identity, pvault-win's winres.rs).
    println!("cargo:app_id={app_id}");
    let policy_code = format!(
        "/// The client trust anchors compiled into this build (install-policy.md §1 kind C, §8).\n\
         pub const COMPILED: CompiledPolicy = {};\n",
        policy.rust_literal()
    );
    fs::write(out_dir.join("policy.rs"), policy_code).expect("write policy.rs");
}

fn read(p: &Path) -> String {
    fs::read_to_string(p).unwrap_or_else(|e| panic!("deployment profile {}: {e}", p.display()))
}

/// `KEY=value` (no quotes, no spaces), the last one wins; `#` lines are comments.
fn lookup(text: &str, key: &str) -> Option<String> {
    text.lines()
        .filter_map(|l| l.trim().strip_prefix(key)?.strip_prefix('='))
        .map(|v| v.trim().to_owned())
        .rfind(|v| !v.is_empty())
}

fn valid_host(h: &str) -> bool {
    h.len() <= 253
        && h.split('.').count() >= 2
        && h.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

fn valid_app_id(id: &str) -> bool {
    id.len() <= 155
        && id.split('.').count() >= 2
        && id.split('.').all(|p| {
            !p.is_empty()
                && p.as_bytes()[0].is_ascii_alphabetic()
                && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
}
