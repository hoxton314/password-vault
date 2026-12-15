//! Which logins the iOS app may register in `ASCredentialIdentityStore` (QuickType suggestions
//! above the keyboard): the url-matching §7.3 gate with the DC-15 host classes, decided here with
//! the core's normaliser and host classifier rather than in Swift (review P78A-2).
//!
//! iOS offers a stored `.domain` identity on its host **without our matcher** (and
//! `provideCredentialWithoutUserInteraction` sees only the identity, not the page), and a `.domain`
//! service identifier has no scheme and no port. So only entries whose whole match rule is "this
//! https host, any port" may go in, on hosts that mean the same machine everywhere:
//!
//! - `host` mode only (no `host+port`, `domain`, `prefix`, `regex`, `never`, apps);
//! - `https` only;
//! - not D24-sensitive;
//! - a domain name that is not port-strict (DC-15: no IP literal, no loopback, no single-label,
//!   `.local` / `.lan` / `.internal` / `.home.arpa`, no TLD outside the PSL) and not non-unique
//!   (private, CGNAT and link-local ranges are IP literals, refused above), and has a registrable
//!   domain (not itself a public suffix);
//! - a host that only one login item names (two items on one host can't be told apart by the
//!   QuickType bar; the sheet, where our matcher runs, handles those);
//! - while iOS may fold IDNA deviations (DC-17, §7.4, pending the measurement), no host with `ss`
//!   or an `xn--` label.
//!
//! Whether iOS then matches a `.domain` identity exactly as D7 does is the owner's on-device D40
//! test (apps/ios/README "f"); until it passes, the app registers nothing.

use std::collections::{HashMap, HashSet};

use pvault_core::matcher::{Host, Scheme, classify, normalise, registrable_domain};

use crate::client_items::CredentialIdentity;

/// A login the iOS app may register for QuickType: a `.domain` service identifier `domain`, the
/// user name, and the item id as the record identifier.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct QuickTypeIdentity {
    /// Item id (`recordIdentifier`).
    pub item_id: String,
    /// User name.
    pub username: String,
    /// The host, as the core normalises it (lower-case A-labels): the `.domain` identifier.
    pub domain: String,
}

/// Why an entry is not registered (for tests and debug logs; no data).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refused {
    Sensitive,
    Mode,
    Unparsable,
    NotHttps,
    IpLiteral,
    PortStrictOrNonUnique,
    PublicSuffix,
    IdnaFolding,
}

/// The host to register for one entry, or why not.
pub(crate) fn eligible_host(c: &CredentialIdentity, folds_idna: bool) -> Result<String, Refused> {
    if c.sensitive {
        return Err(Refused::Sensitive);
    }
    let mode = if c.rule.mode.is_empty() {
        "host"
    } else {
        c.rule.mode.as_str()
    };
    if mode != "host" {
        return Err(Refused::Mode);
    }
    let url = normalise(&c.rule.value, true).map_err(|_| Refused::Unparsable)?;
    if url.scheme != Scheme::Https {
        return Err(Refused::NotHttps);
    }
    let Host::Domain(d) = &url.host else {
        return Err(Refused::IpLiteral);
    };
    let class = classify(&url.host);
    if class.port_strict || class.non_unique || class.loopback {
        return Err(Refused::PortStrictOrNonUnique);
    }
    if registrable_domain(&url.host).is_none() {
        return Err(Refused::PublicSuffix);
    }
    if folds_idna && (d.contains("ss") || d.split('.').any(|l| l.starts_with("xn--"))) {
        return Err(Refused::IdnaFolding);
    }
    Ok(d.clone())
}

/// The identities the iOS app may register in `ASCredentialIdentityStore`, from
/// `VaultClient::credential_identities` (url-matching §7.3, DC-15; module docs). Set
/// `folds_idna_deviations` until the DC-17 measurement shows iOS keeps `ß` / `ς` / ZWJ apart.
#[uniffi::export]
pub fn ios_quicktype_identities(
    identities: Vec<CredentialIdentity>,
    folds_idna_deviations: bool,
) -> Vec<QuickTypeIdentity> {
    let kept: Vec<(&CredentialIdentity, String)> = identities
        .iter()
        .filter(|c| !c.username.is_empty())
        .filter_map(|c| eligible_host(c, folds_idna_deviations).ok().map(|h| (c, h)))
        .collect();
    // Hosts named by more than one item (counting every entry of every login, not only the kept
    // ones: an `http` or `host+port` entry of another item still makes the host ambiguous).
    let mut items_per_host: HashMap<String, HashSet<&str>> = HashMap::new();
    for c in &identities {
        if let Ok(u) = normalise(&c.rule.value, true)
            && let Host::Domain(d) = u.host
        {
            items_per_host
                .entry(d)
                .or_default()
                .insert(c.item_id.as_str());
        }
    }
    let mut seen = HashSet::new();
    kept.into_iter()
        .filter(|(_, h)| items_per_host.get(h).is_none_or(|s| s.len() == 1))
        .filter(|(c, h)| seen.insert((c.item_id.clone(), h.clone())))
        .map(|(c, h)| QuickTypeIdentity {
            item_id: c.item_id.clone(),
            username: c.username.clone(),
            domain: h,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::UrlRule;

    fn ident(id: &str, url: &str, mode: &str) -> CredentialIdentity {
        CredentialIdentity {
            item_id: id.into(),
            title: "t".into(),
            username: "u".into(),
            rule: UrlRule {
                value: url.into(),
                mode: mode.into(),
                cert_sha256: vec![],
            },
            sensitive: false,
        }
    }

    fn refused(url: &str, mode: &str) -> Refused {
        eligible_host(&ident("x", url, mode), false).unwrap_err()
    }

    /// The seven hosts review P78A-2 found registered, plus the other §7.3 / DC-15 cases.
    #[test]
    fn non_unique_port_strict_and_port_bound_entries_are_refused() {
        use Refused::*;
        // The review's seven.
        assert_eq!(refused("https://192.168.1.1/", "host"), IpLiteral);
        assert_eq!(refused("https://100.64.0.10/", "host"), IpLiteral);
        assert_eq!(refused("https://nas.local/", "host"), PortStrictOrNonUnique);
        assert_eq!(refused("https://router/", "host"), PortStrictOrNonUnique);
        assert_eq!(
            refused("https://printer.lan:8443/", "host"),
            PortStrictOrNonUnique
        );
        assert_eq!(refused("https://192.0.2.64:8096/", "host"), IpLiteral);
        assert_eq!(refused("https://shop.example.com:8443/", "host+port"), Mode);
        // More DC-15 / §7.3 cases.
        assert_eq!(refused("https://box.internal/", ""), PortStrictOrNonUnique);
        assert_eq!(refused("https://nas.home.arpa/", ""), PortStrictOrNonUnique);
        assert_eq!(refused("https://intranet.corp/", ""), PortStrictOrNonUnique);
        assert_eq!(refused("https://localhost/", ""), PortStrictOrNonUnique);
        assert_eq!(refused("https://[fd00::1]/", ""), IpLiteral);
        assert_eq!(refused("https://8.8.8.8/", ""), IpLiteral);
        assert_eq!(refused("http://git.example.com/", ""), NotHttps);
        assert_eq!(refused("https://example.com/", "domain"), Mode);
        assert_eq!(refused("https://example.com/a", "prefix"), Mode);
        assert_eq!(refused("https://example\\.com/.*", "regex"), Mode);
        assert_eq!(refused("https://example.com/", "never"), Mode);
        assert_eq!(refused("com.example.app", "android_app"), Mode);
        assert_eq!(refused("https://github.io/", ""), PublicSuffix);
        assert_eq!(refused("not a url", ""), Unparsable);
        let mut s = ident("s", "https://bank.example.com/", "host");
        s.sensitive = true;
        assert_eq!(eligible_host(&s, false), Err(Sensitive));
        assert_eq!(
            eligible_host(&ident("f", "https://fass.example.com/", ""), true),
            Err(IdnaFolding)
        );
        assert_eq!(
            eligible_host(&ident("f", "https://fass.example.com/", ""), false).as_deref(),
            Ok("fass.example.com")
        );
    }

    #[test]
    fn only_unique_https_host_entries_are_registered() {
        let ids = vec![
            ident("router", "https://192.168.1.1/", "host"),
            ident("cgnat", "https://100.64.0.10/", "host"),
            ident("nas", "https://nas.local/", "host"),
            ident("single", "https://router/", "host"),
            ident("lan", "https://printer.lan:8443/", "host"),
            ident("jf", "https://192.0.2.64:8096/", "host"),
            ident("hp", "https://shop.example.com:8443/", "host+port"),
            ident("ok", "https://Git.Example.com/login", ""),
            ident("ok", "https://git.example.com:8443/", "host"),
            // Two items on one host: neither.
            ident("a", "https://shared.example.com/", "host"),
            ident("b", "https://shared.example.com/", "host"),
            // Another item names the host only over http: still ambiguous.
            ident("c", "https://twice.example.org/", "host"),
            ident("d", "http://twice.example.org/", "host"),
        ];
        let kept = ios_quicktype_identities(ids, false);
        assert_eq!(
            kept,
            vec![QuickTypeIdentity {
                item_id: "ok".into(),
                username: "u".into(),
                domain: "git.example.com".into(),
            }]
        );
        let mut empty_user = ident("e", "https://e.example.com/", "");
        empty_user.username.clear();
        assert!(ios_quicktype_identities(vec![empty_user], false).is_empty());
    }
}
