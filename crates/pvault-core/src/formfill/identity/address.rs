//! The Polish street split (form-fill.md §11.4, Chromium's PL model, research §5):
//! `[prefix] street-name house[letter][("/" | " m. " | " lok. " | " m ") flat]`.

use std::sync::OnceLock;

use regex::Regex;

use super::super::text::norm;

/// A street line split into its parts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreetParts {
    /// The street name: `ul.` dropped, other prefixes (`al.`, `pl.`, `os.`) kept.
    pub street: String,
    /// The house number with its letter, e.g. `123A`.
    pub house: String,
    /// The flat number, or empty.
    pub flat: String,
}

fn re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)^\s*(?P<street>.*?\S)\s*,?\s+(?:nr\.?\s*)?(?P<house>\d+[a-z]?(?:-\d+[a-z]?)?)\s*(?:(?:/|\s(?:m\.?|lok\.?|lokal|mieszk\.?|apt\.?|flat)\s*)\s*(?P<flat>\d+[a-z]?))?\s*$",
        )
        .expect("street regex")
    })
}

fn prefix_ul() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^\s*(ul\.?|ulica)\s+").expect("ul regex"))
}

/// Splits a street line (`"ul. Marszałkowska 10/5"` → Marszałkowska / 10 / 5). `None` when the line
/// has no house number at its end.
pub fn split_street(line: &str) -> Option<StreetParts> {
    let c = re().captures(line.trim())?;
    let street = prefix_ul()
        .replace(c.name("street")?.as_str(), "")
        .trim()
        .to_owned();
    if street.is_empty() {
        return None;
    }
    Some(StreetParts {
        street,
        house: c.name("house")?.as_str().to_owned(),
        flat: c
            .name("flat")
            .map_or_else(String::new, |m| m.as_str().to_owned()),
    })
}

/// Builds a street line back from split fields (save capture): `street house/flat`.
pub fn join_street(street: &str, house: &str, flat: &str) -> String {
    let (s, h, f) = (street.trim(), house.trim(), flat.trim());
    let mut out = s.to_owned();
    if !h.is_empty() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(h);
        if !f.is_empty() {
            out.push('/');
            out.push_str(f);
        }
    }
    out
}

/// A comparison key for a street line: normalised, `ul.` dropped, the flat separator unified.
pub(crate) fn street_key(line: &str) -> String {
    match split_street(line) {
        Some(p) => format!(
            "{}|{}|{}",
            norm(&p.street).trim(),
            p.house.to_lowercase(),
            p.flat.to_lowercase()
        ),
        None => norm(&prefix_ul().replace(line.trim(), ""))
            .trim()
            .to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(l: &str) -> Option<(String, String, String)> {
        split_street(l).map(|p| (p.street, p.house, p.flat))
    }

    fn t(a: &str, b: &str, c: &str) -> Option<(String, String, String)> {
        Some((a.into(), b.into(), c.into()))
    }

    #[test]
    fn polish_forms() {
        assert_eq!(s("ul. Marszałkowska 10/5"), t("Marszałkowska", "10", "5"));
        assert_eq!(
            s("al. Jerozolimskie 123A m. 7"),
            t("al. Jerozolimskie", "123A", "7")
        );
        assert_eq!(s("Wólka 15"), t("Wólka", "15", ""));
        assert_eq!(s("ulica Długa 3 lok. 12"), t("Długa", "3", "12"));
        assert_eq!(s("os. Tysiąclecia 40 m 2"), t("os. Tysiąclecia", "40", "2"));
        assert_eq!(s("pl. Konstytucji 5/12A"), t("pl. Konstytucji", "5", "12A"));
        assert_eq!(
            s("Generała Józefa Bema 2B"),
            t("Generała Józefa Bema", "2B", "")
        );
        assert_eq!(s("ul. 3 Maja 14"), t("3 Maja", "14", ""));
        assert_eq!(s("Main Street"), None);
        assert_eq!(s("15"), None);
    }

    #[test]
    fn join_and_key() {
        assert_eq!(
            join_street("Marszałkowska", "10", "5"),
            "Marszałkowska 10/5"
        );
        assert_eq!(join_street("Wólka", "15", ""), "Wólka 15");
        assert_eq!(
            street_key("ul. Marszałkowska 10 m. 5"),
            street_key("Marszałkowska 10/5")
        );
        assert_ne!(
            street_key("Marszałkowska 10/5"),
            street_key("Marszałkowska 10/6")
        );
    }
}
