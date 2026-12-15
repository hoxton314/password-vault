//! Phone numbers for identity fill and save (form-fill.md §11.4): a stored number starting `+` or
//! `00` is international (its calling code found in libphonenumber's table, `calling_codes.rs`);
//! otherwise it is national to the identity's country (PL when none), its trunk prefix dropped.

use super::calling_codes::CALLING_CODES;

/// A parsed phone number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Phone {
    /// The country calling code (`48`).
    pub cc: u16,
    /// The national significant number, digits only.
    pub national: String,
}

impl Phone {
    /// `+48 600100200`.
    pub fn international(&self) -> String {
        format!("+{} {}", self.cc, self.national)
    }

    /// `+48600100200` (comparison key).
    pub fn e164(&self) -> String {
        format!("+{}{}", self.cc, self.national)
    }
}

fn digits(s: &str) -> String {
    s.chars().filter(char::is_ascii_digit).collect()
}

/// Whether `cc` is a known calling code.
pub(crate) fn known_cc(cc: u16) -> bool {
    CALLING_CODES.iter().any(|(_, c, _)| *c == cc)
}

/// The calling code and trunk prefix of a region.
pub(crate) fn region_cc(region: &str) -> Option<(u16, &'static str)> {
    CALLING_CODES
        .iter()
        .find(|(r, ..)| r.eq_ignore_ascii_case(region))
        .map(|(_, c, p)| (*c, *p))
}

/// Parses `raw` (as the owner typed it); `country` is the identity's address country.
pub fn parse_phone(raw: &str, country: Option<&str>) -> Option<Phone> {
    let t = raw.trim();
    let intl = t.starts_with('+') || t.starts_with("00");
    let mut d = digits(t);
    if d.is_empty() {
        return None;
    }
    if intl {
        if t.starts_with("00") {
            d.drain(..2);
        }
        // Calling codes are prefix-free: at most one length matches.
        for len in 1..=3 {
            if d.len() <= len {
                break;
            }
            let cc: u16 = d[..len].parse().ok()?;
            if known_cc(cc) {
                return Some(Phone {
                    cc,
                    national: d[len..].to_owned(),
                });
            }
        }
        return None;
    }
    let (cc, trunk) = region_cc(country.unwrap_or("PL")).or_else(|| region_cc("PL"))?;
    if !trunk.is_empty() && d.starts_with(trunk) && d.len() > trunk.len() + 4 {
        d.drain(..trunk.len());
    }
    Some(Phone { cc, national: d })
}

/// Splits a value typed into a calling-code field (`+48`, `48`, `0048`, `PL (+48)`).
pub(crate) fn parse_cc(raw: &str) -> Option<u16> {
    let d = digits(raw);
    let d = d.strip_prefix("00").unwrap_or(&d);
    let cc: u16 = d.parse().ok()?;
    known_cc(cc).then_some(cc)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(raw: &str, c: Option<&str>) -> Option<(u16, String)> {
        parse_phone(raw, c).map(|p| (p.cc, p.national))
    }

    #[test]
    fn formats() {
        assert_eq!(p("+48 600 100 200", None), Some((48, "600100200".into())));
        assert_eq!(p("0048600100200", None), Some((48, "600100200".into())));
        assert_eq!(p("600-100-200", None), Some((48, "600100200".into())));
        assert_eq!(p("600100200", Some("PL")), Some((48, "600100200".into())));
        assert_eq!(p("+44 20 7946 0000", None), Some((44, "2079460000".into())));
        assert_eq!(
            p("020 7946 0000", Some("GB")),
            Some((44, "2079460000".into()))
        );
        assert_eq!(p("+1 (202) 555-0100", None), Some((1, "2025550100".into())));
        assert_eq!(p("+420 601 234 567", None), Some((420, "601234567".into())));
        assert_eq!(p("abc", None), None);
        assert_eq!(parse_cc("+48"), Some(48));
        assert_eq!(parse_cc("Polska (+48)"), Some(48));
        assert_eq!(parse_cc("0049"), Some(49));
        let ph = parse_phone("+48 600 100 200", None).unwrap_or_else(|| unreachable!());
        assert_eq!(ph.international(), "+48 600100200");
        assert_eq!(ph.e164(), "+48600100200");
    }
}
