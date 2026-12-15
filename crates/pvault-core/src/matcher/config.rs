//! Matcher configuration: the trusted Android browser list (url-matching.md §7.2), the no-sibling list
//! (§8, DC-16) and the per-source IDNA folding flags (§7.4). Bundled data files live in `data/`.

use super::entry::parse_cert_sha256;
use super::normalise::{Host, normalise};

/// The bundled trusted-browser list (`data/trusted_android_browsers.txt`).
pub const BUNDLED_TRUSTED_BROWSERS: &str = include_str!("data/trusted_android_browsers.txt");
/// The bundled no-sibling list (`data/no_sibling_hosts.txt`).
pub const BUNDLED_NO_SIBLING_HOSTS: &str = include_str!("data/no_sibling_hosts.txt");

/// An Android browser whose reported web domain the core honours (url-matching.md §7.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedBrowser {
    /// Application id.
    pub package: String,
    /// SHA-256 digests of the browser's signing certificates.
    pub cert_sha256: Vec<[u8; 32]>,
    /// The browser hands over domains with IDNA deviations folded (DC-17, §7.4).
    pub folds_idna_deviations: bool,
}

/// Inputs that are not part of an item or a context.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MatcherConfig {
    /// Browsers whose `web_domain` is honoured.
    pub trusted_browsers: Vec<TrustedBrowser>,
    /// No-sibling hosts: exact hosts or `*.` + host (url-matching.md §8). The bundled list plus the
    /// account's own entries.
    pub no_sibling_hosts: Vec<String>,
    /// iOS hands over service identifiers with IDNA deviations folded (DC-17, §7.4). Default false,
    /// pending the Phase 7 measurement.
    pub ios_folds_idna_deviations: bool,
}

impl MatcherConfig {
    /// The bundled lists, with no account entries and both folding flags unset.
    pub fn bundled() -> Self {
        Self {
            trusted_browsers: parse_trusted_browsers(BUNDLED_TRUSTED_BROWSERS).0,
            no_sibling_hosts: data_lines(BUNDLED_NO_SIBLING_HOSTS)
                .map(str::to_owned)
                .collect(),
            ios_folds_idna_deviations: false,
        }
    }

    /// Adds the account's own no-sibling entries (settings, url-matching.md §8).
    pub fn with_account_no_sibling_hosts<I, S>(mut self, hosts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.no_sibling_hosts
            .extend(hosts.into_iter().map(Into::into));
        self
    }
}

fn data_lines(s: &str) -> impl Iterator<Item = &str> {
    s.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
}

/// Parses the trusted-browser file format. Returns the browsers and the number of malformed lines
/// (which are skipped: a malformed line never trusts anything).
pub fn parse_trusted_browsers(s: &str) -> (Vec<TrustedBrowser>, usize) {
    let mut out = Vec::new();
    let mut bad = 0;
    for line in data_lines(s) {
        let mut parts = line.split_whitespace();
        let Some(package) = parts.next() else {
            continue;
        };
        let mut b = TrustedBrowser {
            package: package.to_owned(),
            cert_sha256: Vec::new(),
            folds_idna_deviations: false,
        };
        let mut ok = super::entry::is_valid_package(package);
        for p in parts {
            if p == "folds_idna_deviations" {
                b.folds_idna_deviations = true;
            } else if let Ok(d) = parse_cert_sha256(p) {
                b.cert_sha256.push(d);
            } else {
                ok = false;
            }
        }
        if ok && !b.cert_sha256.is_empty() {
            out.push(b);
        } else {
            bad += 1;
        }
    }
    (out, bad)
}

/// A normalised no-sibling list entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NoSiblingEntry {
    Exact(Host),
    /// Every host strictly below this domain.
    Below(String),
}

/// Normalises one no-sibling entry to A-labels (url-matching.md §8). Returns `None` if it is invalid;
/// the settings editor can use this to reject a typo.
pub(crate) fn parse_no_sibling(entry: &str) -> Option<NoSiblingEntry> {
    let (wild, host) = match entry.strip_prefix("*.") {
        Some(rest) => (true, rest),
        None => (false, entry),
    };
    let host = super::normalise::normalise_top(host).ok()?;
    let n = normalise(&format!("https://{host}/"), false).ok()?;
    if wild {
        let d = n.host.as_domain()?.to_owned();
        Some(NoSiblingEntry::Below(d))
    } else {
        Some(NoSiblingEntry::Exact(n.host))
    }
}

/// True if `entry` is a valid no-sibling list entry (an exact host or `*.` + domain).
pub fn is_valid_no_sibling_entry(entry: &str) -> bool {
    parse_no_sibling(entry).is_some()
}

impl NoSiblingEntry {
    pub(crate) fn covers(&self, host: &Host) -> bool {
        match self {
            NoSiblingEntry::Exact(h) => h == host,
            NoSiblingEntry::Below(d) => host.as_domain().is_some_and(|h| {
                h.len() > d.len() + 1
                    && h.ends_with(d.as_str())
                    && h.as_bytes()[h.len() - d.len() - 1] == b'.'
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_files_are_well_formed() {
        let (_, bad) = parse_trusted_browsers(BUNDLED_TRUSTED_BROWSERS);
        assert_eq!(bad, 0);
        for l in data_lines(BUNDLED_NO_SIBLING_HOSTS) {
            assert!(is_valid_no_sibling_entry(l), "{l}");
        }
    }

    #[test]
    fn trusted_browser_format() {
        let (b, bad) = parse_trusted_browsers(&format!(
            "# c\ncom.example.browser {} folds_idna_deviations\nbad line\ncom.x.y\n",
            "cc".repeat(32)
        ));
        assert_eq!(bad, 2);
        assert_eq!(b.len(), 1);
        assert!(b[0].folds_idna_deviations);
        assert_eq!(b[0].cert_sha256, vec![[0xcc; 32]]);
    }

    #[test]
    fn no_sibling_entries() {
        let w = parse_no_sibling("*.usercontent.example.net").unwrap();
        let d = |s: &str| Host::Domain(s.to_owned());
        assert!(w.covers(&d("abc.usercontent.example.net")));
        assert!(w.covers(&d("a.b.usercontent.example.net")));
        assert!(!w.covers(&d("usercontent.example.net")));
        assert!(!w.covers(&d("xusercontent.example.net")));
        let e = parse_no_sibling("Docs.Example.NET.").unwrap();
        assert!(e.covers(&d("docs.example.net")));
        assert!(parse_no_sibling("https://x.example/").is_none());
        assert!(parse_no_sibling("").is_none());
    }
}
