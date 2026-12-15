//! Embedded data of the rotation queue: Apple's quirks (rotation-agent.md §2.4, §2.5) and the
//! bundled category table (§2.2 step 2). Each file is parsed once, on first use.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use super::category::Category;
use crate::generator::PasswordRules;
use crate::matcher::{Host, registrable_domain};

/// `quirks/change-password-URLs.json`, verbatim (see `SOURCE.md`).
pub const CHANGE_PASSWORD_URLS_JSON: &str = include_str!("data/change-password-URLs.json");
/// `quirks/password-rules.json`, verbatim (see `SOURCE.md`).
pub const PASSWORD_RULES_JSON: &str = include_str!("data/password-rules.json");
/// Provenance of the two quirks files (upstream commit, date, SHA-256).
pub const SOURCE_MD: &str = include_str!("data/SOURCE.md");
/// The bundled category table (OPEN-6): generic, hand-curated, public.
pub const CATEGORIES_TXT: &str = include_str!("data/categories.txt");

static CHANGE_URLS: OnceLock<BTreeMap<String, String>> = OnceLock::new();
static RULES: OnceLock<BTreeMap<String, String>> = OnceLock::new();
static CATEGORIES: OnceLock<BTreeMap<String, Category>> = OnceLock::new();

// The embedded files are checked by unit tests; a broken vendored file is a build defect, not
// untrusted input, so parsing them may panic.

fn change_urls() -> &'static BTreeMap<String, String> {
    CHANGE_URLS.get_or_init(|| {
        serde_json::from_str(CHANGE_PASSWORD_URLS_JSON)
            .expect("embedded change-password-URLs.json must parse")
    })
}

fn rules() -> &'static BTreeMap<String, String> {
    RULES.get_or_init(|| {
        let raw: BTreeMap<String, serde_json::Value> = serde_json::from_str(PASSWORD_RULES_JSON)
            .expect("embedded password-rules.json must parse");
        raw.into_iter()
            .filter_map(|(k, v)| {
                v.get("password-rules")
                    .and_then(serde_json::Value::as_str)
                    .map(|s| (k, s.to_owned()))
            })
            .collect()
    })
}

pub(super) fn categories() -> &'static BTreeMap<String, Category> {
    CATEGORIES.get_or_init(|| parse_categories(CATEGORIES_TXT).expect("categories.txt must parse"))
}

/// Parses the category table format: `<domain> <category>` per line, `#` comments. Returns the
/// 1-based number of the first bad line on error.
pub(super) fn parse_categories(text: &str) -> Result<BTreeMap<String, Category>, usize> {
    let mut out = BTreeMap::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let (Some(d), Some(c), None) = (parts.next(), parts.next(), parts.next()) else {
            return Err(i + 1);
        };
        let c = Category::parse(c).ok_or(i + 1)?;
        if out.insert(d.to_owned(), c).is_some() {
            return Err(i + 1);
        }
    }
    Ok(out)
}

/// The host and each parent domain down to the registrable domain, most specific first. An IP or a
/// host with no registrable domain yields only itself.
pub(super) fn lookup_keys(host: &Host) -> Vec<String> {
    let full = host.to_string();
    let Some(reg) = registrable_domain(host) else {
        return vec![full];
    };
    let mut out = Vec::new();
    let mut cur = full.as_str();
    loop {
        out.push(cur.to_owned());
        if cur.len() <= reg.len() {
            break;
        }
        match cur.split_once('.') {
            Some((_, rest)) if rest.len() >= reg.len() => cur = rest,
            _ => break,
        }
    }
    out
}

fn lookup<'a>(map: &'a BTreeMap<String, String>, host: &Host) -> Option<&'a str> {
    lookup_keys(host)
        .iter()
        .find_map(|k| map.get(k.as_str()).map(String::as_str))
}

/// The quirks change-password URL for `host` (most specific key from the host down to its
/// registrable domain), if any. Every vendored URL is `https://`.
///
/// A quirk URL whose host differs from the item's host is **only navigated to**: it never widens
/// where a fill may go. Filling on another host still needs a URL the owner listed on the item
/// (rotation-agent.md §2.9 M2, D49).
pub fn quirk_change_url(host: &Host) -> Option<&'static str> {
    lookup(change_urls(), host)
}

/// The quirks `passwordrules` text for `host`, verbatim (most specific key wins).
pub fn quirk_password_rules_text(host: &Host) -> Option<&'static str> {
    lookup(rules(), host)
}

/// The quirks rules for `host`, parsed. A quirk that doesn't parse is skipped (`None`); the unit
/// tests check that every vendored entry parses.
pub fn quirk_password_rules(host: &Host) -> Option<PasswordRules> {
    quirk_password_rules_text(host).and_then(|t| PasswordRules::parse(t).ok())
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::matcher::normalise;

    fn host(s: &str) -> Host {
        normalise(s, true).unwrap().host
    }

    fn recorded_sha(file: &str) -> String {
        let line = SOURCE_MD
            .lines()
            .find(|l| l.contains(&format!("`{file}`")))
            .expect("file listed in SOURCE.md");
        let after = line.split("sha256 `").nth(1).expect("sha256 recorded");
        after.split('`').next().unwrap().to_owned()
    }

    #[test]
    fn vendored_files_match_source_md() {
        for (name, body) in [
            ("change-password-URLs.json", CHANGE_PASSWORD_URLS_JSON),
            ("password-rules.json", PASSWORD_RULES_JSON),
        ] {
            let got = hex::encode(Sha256::digest(body.as_bytes()));
            assert_eq!(got, recorded_sha(name), "{name}");
        }
    }

    #[test]
    fn quirks_parse_and_are_https() {
        assert!(change_urls().len() > 500);
        for (k, v) in change_urls() {
            assert!(v.starts_with("https://"), "{k}");
            assert_eq!(k.to_ascii_lowercase(), *k);
        }
        assert!(rules().len() > 300);
        // Every quirk parses except these five, whose custom classes hold non-ASCII characters
        // (`§`, `ä`, `’`, `£`). The generator only ever emits printable ASCII (§2.5), and the parser
        // refuses a class with anything else, so those sites fall back to the next source.
        const NON_ASCII: [&str; 5] = [
            "axa.de",
            "dkb.de",
            "kundenportal.edeka-smart.de",
            "posteo.de",
            "unito.it",
        ];
        let bad: Vec<&str> = rules()
            .iter()
            .filter(|(_, v)| PasswordRules::parse(v).is_err())
            .map(|(k, _)| k.as_str())
            .collect();
        assert_eq!(bad, NON_ASCII);
        for k in NON_ASCII {
            assert!(!rules()[k].is_ascii());
        }
    }

    #[test]
    fn category_table_is_keyed_by_registrable_domain() {
        let t = categories();
        assert!(t.len() > 100);
        for k in t.keys() {
            let h = host(k);
            assert_eq!(registrable_domain(&h).as_deref(), Some(k.as_str()), "{k}");
        }
        assert_eq!(parse_categories("a.com email\nb.com nope\n"), Err(2));
        assert_eq!(parse_categories("a.com email\na.com finance\n"), Err(2));
        assert_eq!(parse_categories("a.com\n"), Err(1));
    }

    #[test]
    fn lookup_goes_from_host_to_registrable_domain() {
        assert_eq!(
            lookup_keys(&host("a.b.example.co.uk")),
            ["a.b.example.co.uk", "b.example.co.uk", "example.co.uk"]
        );
        assert_eq!(lookup_keys(&host("192.168.1.1")), ["192.168.1.1"]);
        // Exact host keys (account.xiaomi.com) and parent keys both resolve.
        assert!(quirk_password_rules_text(&host("account.xiaomi.com")).is_some());
        assert!(quirk_password_rules_text(&host("www.163.com")).is_some());
        assert_eq!(
            quirk_password_rules_text(&host("163.com")),
            Some("minlength: 6; maxlength: 16;")
        );
        assert!(quirk_change_url(&host("www.1800contacts.com")).is_some());
        assert!(quirk_change_url(&host("example.test")).is_none());
        // Never goes above the registrable domain.
        assert!(quirk_change_url(&host("co.uk")).is_none());
    }
}
