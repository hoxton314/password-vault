//! Sites that offer 2FA the vault can hold (a TOTP seed or a security key / passkey): the vendored
//! 2fa.directory list, `data/two_factor_sites.txt` (provenance and filter in `data/SOURCE.md`). Embedded
//! with `include_str!` (works on `wasm32`), parsed once on first use, never fetched at runtime.
//!
//! A login is "missing 2FA" when one of its web URLs is on a listed site. A URL is on a listed site
//! when its registrable domain is listed (owner answer 2026-11-18), **or** its host is a listed entry
//! or below one: the list also names some hosts below a registrable domain (`aws.amazon.com`,
//! `artists.spotify.com`), which the registrable-domain rule alone could never match; they are
//! matched as hosts so that, say, `open.spotify.com` isn't flagged because `artists.spotify.com` is
//! listed.

use std::collections::HashSet;
use std::sync::OnceLock;

use crate::matcher::{Host, normalise, registrable_domain};

/// The embedded list, one lower-case domain per line, sorted.
pub const TWO_FACTOR_SITES: &str = include_str!("data/two_factor_sites.txt");

fn sites() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| {
        TWO_FACTOR_SITES
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect()
    })
}

/// Whether the normalised `host` is on a listed site (module docs). IPs and hosts without a
/// registrable domain never are.
pub fn host_offers_2fa(host: &Host) -> bool {
    let (Some(d), Some(reg)) = (host.as_domain(), registrable_domain(host)) else {
        return false;
    };
    let set = sites();
    // `d` itself, then each parent down to (and including) the registrable domain.
    let mut rest = d;
    loop {
        if set.contains(rest) {
            return true;
        }
        if rest.len() <= reg.len() {
            return false;
        }
        match rest.split_once('.') {
            Some((_, parent)) => rest = parent,
            None => return false,
        }
    }
}

/// Whether a stored URL value (as in a login's web URL entry; scheme-less means `https://`) is on a
/// listed site. Values that don't parse as http(s) URLs never are.
pub fn url_offers_2fa(value: &str) -> bool {
    normalise(value, true).is_ok_and(|u| host_offers_2fa(&u.host))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::Encoder;

    #[test]
    fn file_matches_source_md() {
        let mut e = Encoder::sha256();
        e.fixed(TWO_FACTOR_SITES.as_bytes());
        let digest = e.finish().unwrap();
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        let pinned = "67c645187a24c86771c8d37f87fde04ffe94c73a4bef51b7c71f36b1a213f3a5";
        assert_eq!(hex, pinned);
        assert!(include_str!("data/SOURCE.md").contains(pinned));
        assert_eq!(sites().len(), 1710);
    }

    #[test]
    fn matching() {
        // Registrable domain listed: any host below it.
        assert!(url_offers_2fa("https://github.com/login"));
        assert!(url_offers_2fa("gist.github.com"));
        assert!(url_offers_2fa("https://WWW.GitHub.com:443/"));
        // A listed host below a registrable domain: that host and below, not its siblings.
        assert!(url_offers_2fa("https://artists.spotify.com/"));
        assert!(url_offers_2fa("https://x.artists.spotify.com/"));
        assert!(!sites().contains("spotify.com"));
        assert!(!url_offers_2fa("https://open.spotify.com/"));
        // Unlisted, IPs, non-http and junk.
        assert!(!url_offers_2fa("https://example.invalid/"));
        assert!(!url_offers_2fa("https://192.0.2.1/"));
        assert!(!url_offers_2fa("ftp://github.com/"));
        assert!(!url_offers_2fa("not a url at all"));
    }
}
