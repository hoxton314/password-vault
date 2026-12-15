//! Public Suffix List (url-matching.md §9) and host classes (§2: loopback, port-strict, non-unique).
//!
//! The list is the upstream `public_suffix_list.dat`, vendored next to this file with its MPL-2.0 header
//! and recorded in `data/PSL-VERSION`. It is embedded with `include_str!` and parsed once, on first
//! use, by the `publicsuffix` crate (§11). Both sections (ICANN and private) are used.

use std::sync::OnceLock;

use publicsuffix::{List, Psl};

use super::normalise::Host;

// SPEC-DEVIATION: url-matching.md §9: the spec vendors the list as
// `crates/pvault-core/data/public_suffix_list.dat` + `data/PSL-VERSION`; Phase 1 keeps it under
// `src/matcher/data/` (the matcher agent's owned path). Same content and provenance record; the
// orchestrator may move it (two `include_str!` paths) and update the cases file's `psl_snapshot` text.
/// The embedded list, verbatim (url-matching.md §9). Refresh: see `data/PSL-VERSION` and the module
/// docs of [`crate::matcher`].
pub const PSL_DAT: &str = include_str!("data/public_suffix_list.dat");

/// The provenance record of the embedded list (`data/PSL-VERSION`).
pub const PSL_VERSION: &str = include_str!("data/PSL-VERSION");

static LIST: OnceLock<List> = OnceLock::new();

fn list() -> &'static List {
    LIST.get_or_init(|| {
        // The embedded file is checked by a unit test; a broken vendored file is a build defect, not
        // untrusted input.
        PSL_DAT
            .parse()
            .expect("embedded public_suffix_list.dat must parse")
    })
}

/// The registrable domain (public suffix plus one label) of `host`, or `None` for IPs, single-label
/// hosts and hosts that are themselves public suffixes (url-matching.md §2). `host` must be normalised
/// (lower-case A-labels, no trailing dot).
pub fn registrable_domain(host: &Host) -> Option<String> {
    let d = host.as_domain()?;
    if !d.contains('.') {
        return None;
    }
    let dom = list().domain(d.as_bytes())?;
    core::str::from_utf8(dom.as_bytes()).ok().map(str::to_owned)
}

/// True when the public suffix of `domain` comes from an explicit PSL rule, false when only the
/// implicit `*` rule applies (TLD not in the list).
fn suffix_is_listed(domain: &str) -> bool {
    list()
        .suffix(domain.as_bytes())
        .is_some_and(|s| s.is_known())
}

/// Classes of a normalised host (url-matching.md §2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HostClass {
    /// `localhost`, `*.localhost`, `127.0.0.0/8`, `0.0.0.0`, `[::1]`, `[::]`, `[::ffff:127.0.0.0/104]`.
    pub loopback: bool,
    /// `host` mode compares effective ports on this host (DC-15).
    pub port_strict: bool,
    /// The name or address means different machines on different networks (DC-15).
    pub non_unique: bool,
}

const SPECIAL_USE_TLDS: [&str; 3] = ["local", "lan", "internal"];

/// Classifies a normalised host (url-matching.md §2).
pub fn classify(host: &Host) -> HostClass {
    match host {
        Host::V4(o) => {
            let loopback = o[0] == 127 || *o == [0, 0, 0, 0];
            HostClass {
                loopback,
                port_strict: true,
                non_unique: !loopback && v4_private(*o),
            }
        }
        Host::V6(p) => {
            let mapped = if p[..5] == [0, 0, 0, 0, 0] && p[5] == 0xffff {
                Some([(p[6] >> 8) as u8, p[6] as u8, (p[7] >> 8) as u8, p[7] as u8])
            } else {
                None
            };
            let loopback = *p == [0, 0, 0, 0, 0, 0, 0, 1]
                || *p == [0; 8]
                || mapped.is_some_and(|o| o[0] == 127);
            let non_unique = !loopback
                && ((p[0] & 0xfe00) == 0xfc00
                    || (p[0] & 0xffc0) == 0xfe80
                    // Not in the spec's list, but the same networks as their IPv4 forms (resolved
                    // ambiguity: flagging more is the safe direction).
                    || mapped.is_some_and(v4_private));
            HostClass {
                loopback,
                port_strict: true,
                non_unique,
            }
        }
        Host::Domain(d) => {
            let loopback = d == "localhost" || d.ends_with(".localhost");
            let single_label = !d.contains('.');
            let tld = d.rsplit('.').next().unwrap_or(d);
            let special =
                SPECIAL_USE_TLDS.contains(&tld) || d == "home.arpa" || d.ends_with(".home.arpa");
            let unlisted = !single_label && !suffix_is_listed(d);
            let local_name = single_label || special || unlisted;
            HostClass {
                loopback,
                port_strict: loopback || local_name,
                non_unique: !loopback && local_name,
            }
        }
    }
}

fn v4_private(o: [u8; 4]) -> bool {
    o[0] == 10
        || (o[0] == 172 && (o[1] & 0xf0) == 16)
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
        || (o[0] == 169 && o[1] == 254)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(s: &str) -> Host {
        Host::Domain(s.to_owned())
    }

    #[test]
    fn embedded_list_parses_and_is_recorded() {
        let _ = list();
        assert!(
            PSL_DAT.starts_with("// This Source Code Form is subject to the terms of the Mozilla")
        );
        assert!(PSL_DAT.contains("===BEGIN PRIVATE DOMAINS==="));
        assert!(
            PSL_VERSION
                .contains("source_url = https://publicsuffix.org/list/public_suffix_list.dat")
        );
        let v = PSL_VERSION
            .lines()
            .find_map(|l| l.strip_prefix("list_version = "))
            .unwrap();
        assert!(PSL_DAT.contains(&format!("// VERSION: {v}")));
    }

    #[test]
    fn registrable_domains() {
        for (host, want) in [
            ("www.example.com", Some("example.com")),
            ("example.com", Some("example.com")),
            ("com", None),
            ("shop.example.co.uk", Some("example.co.uk")),
            ("co.uk", None),
            ("alice.github.io", Some("alice.github.io")),
            ("www.alice.github.io", Some("alice.github.io")),
            ("github.io", None),
            ("a.shop.example.ck", Some("shop.example.ck")),
            ("example.ck", None),
            ("a.www.ck", Some("www.ck")),
            ("www.ck", Some("www.ck")),
            ("wiki.corp.test", Some("corp.test")),
            ("nas", None),
            ("localhost", None),
            ("shop.xn--bcher-kva.example", Some("xn--bcher-kva.example")),
        ] {
            assert_eq!(registrable_domain(&d(host)).as_deref(), want, "{host}");
        }
        assert_eq!(registrable_domain(&Host::V4([192, 0, 2, 1])), None);
    }

    #[test]
    fn classes() {
        let c = classify(&d("example.com"));
        assert!(!c.port_strict && !c.non_unique && !c.loopback);
        let c = classify(&d("wiki.corp.test"));
        assert!(c.port_strict && c.non_unique);
        let c = classify(&d("printer.home.arpa"));
        assert!(c.port_strict && c.non_unique);
        let c = classify(&d("app.localhost"));
        assert!(c.port_strict && c.loopback && !c.non_unique);
        let c = classify(&d("nas"));
        assert!(c.port_strict && c.non_unique);
        let c = classify(&Host::V4([0, 0, 0, 0]));
        assert!(c.loopback && !c.non_unique);
        let c = classify(&Host::V4([192, 0, 2, 10]));
        assert!(c.port_strict && !c.non_unique && !c.loopback);
        let c = classify(&Host::V4([100, 100, 1, 1]));
        assert!(c.non_unique);
        let c = classify(&Host::V6([0, 0, 0, 0, 0, 0xffff, 0x7f00, 1]));
        assert!(c.loopback);
        let c = classify(&Host::V6([0xfd00, 0, 0, 0, 0, 0, 0, 5]));
        assert!(c.non_unique);
        let c = classify(&Host::V6([0xfe80, 0, 0, 0, 0, 0, 0, 1]));
        assert!(c.non_unique);
        let c = classify(&Host::V6([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]));
        assert!(c.port_strict && !c.non_unique);
    }
}
