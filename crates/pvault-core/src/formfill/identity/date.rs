//! Birth dates (form-fill.md §11.4): stored as ISO `YYYY-MM-DD`; a text field gets the format its
//! placeholder, label or nearby text shows (`DD.MM.RRRR`, `dd/mm/yyyy`, `mm/dd/yyyy`, `rrrr-mm-dd`,
//! …); with no such hint it isn't filled.

use std::sync::OnceLock;

use regex::Regex;

/// A calendar date.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ymd {
    /// Year.
    pub y: u32,
    /// Month 1–12.
    pub m: u32,
    /// Day 1–31.
    pub d: u32,
}

impl Ymd {
    /// `YYYY-MM-DD`.
    pub fn iso(self) -> String {
        format!("{:04}-{:02}-{:02}", self.y, self.m, self.d)
    }

    fn valid(self) -> bool {
        (1..=12).contains(&self.m) && (1..=31).contains(&self.d) && (1000..=9999).contains(&self.y)
    }
}

/// Parses a stored ISO date.
pub fn parse_iso(s: &str) -> Option<Ymd> {
    let mut it = s.trim().splitn(3, '-');
    let y = it.next()?.parse().ok()?;
    let m = it.next()?.parse().ok()?;
    let d = it.next()?.get(..2)?.parse().ok()?;
    let v = Ymd { y, m, d };
    v.valid().then_some(v)
}

/// One date layout: the order of the parts and the separator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DateFormat {
    /// `'d'`, `'m'`, `'y'` in order.
    pub order: [char; 3],
    /// The separator.
    pub sep: char,
    /// Two-digit year.
    pub short_year: bool,
}

fn hint_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(dd|mm|rrrr|yyyy|rr|yy)\s*([./-])\s*(dd|mm|rrrr|yyyy|rr|yy)\s*([./-])\s*(dd|mm|rrrr|yyyy|rr|yy)\b",
        )
        .expect("date hint regex")
    })
}

fn sample_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b(\d{1,4})([./-])(\d{1,2})([./-])(\d{1,4})\b").expect("date sample regex")
    })
}

fn part(tok: &str) -> Option<(char, bool)> {
    match tok.to_ascii_lowercase().as_str() {
        "dd" => Some(('d', false)),
        "mm" => Some(('m', false)),
        "rrrr" | "yyyy" => Some(('y', false)),
        "rr" | "yy" => Some(('y', true)),
        _ => None,
    }
}

/// The format a field's visible hints show, if any (placeholder first, then label and near text).
pub fn format_hint(texts: &[&str]) -> Option<DateFormat> {
    for t in texts {
        if let Some(c) = hint_re().captures(t) {
            let (a, sa) = part(&c[1])?;
            let (b, sb) = part(&c[3])?;
            let (d, sd) = part(&c[5])?;
            let order = [a, b, d];
            let mut sorted = order;
            sorted.sort_unstable();
            if sorted != ['d', 'm', 'y'] || c[2] != c[4] {
                continue;
            }
            let sep = c[2].chars().next()?;
            return Some(DateFormat {
                order,
                sep,
                short_year: sa || sb || sd,
            });
        }
        // An example date ("np. 31.12.1990"): only an unambiguous one (a part > 12 or a 4-digit year
        // first) tells the order.
        if let Some(c) = sample_re().captures(t) {
            let (x, y, z) = (&c[1], &c[3], &c[5]);
            if c[2] != c[4] {
                continue;
            }
            let sep = c[2].chars().next()?;
            let n = |s: &str| s.parse::<u32>().unwrap_or(0);
            let order = if x.len() == 4 {
                ['y', 'm', 'd']
            } else if z.len() == 4 && n(x) > 12 {
                ['d', 'm', 'y']
            } else if z.len() == 4 && n(y) > 12 {
                ['m', 'd', 'y']
            } else {
                continue;
            };
            return Some(DateFormat {
                order,
                sep,
                short_year: false,
            });
        }
    }
    None
}

/// Formats `date` in `f`.
pub fn format_date(date: Ymd, f: DateFormat) -> String {
    let parts: Vec<String> = f
        .order
        .iter()
        .map(|p| match p {
            'd' => format!("{:02}", date.d),
            'm' => format!("{:02}", date.m),
            _ if f.short_year => format!("{:02}", date.y % 100),
            _ => format!("{:04}", date.y),
        })
        .collect();
    parts.join(&f.sep.to_string())
}

/// Parses a typed date in `f` (save capture).
pub fn parse_in(s: &str, f: DateFormat) -> Option<Ymd> {
    let parts: Vec<&str> = s.trim().split(f.sep).collect();
    if parts.len() != 3 || f.short_year {
        return None;
    }
    let (mut y, mut m, mut d) = (0, 0, 0);
    for (p, v) in f.order.iter().zip(parts) {
        let n: u32 = v.trim().parse().ok()?;
        match p {
            'd' => d = n,
            'm' => m = n,
            _ => y = n,
        }
    }
    let v = Ymd { y, m, d };
    v.valid().then_some(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hints() {
        let d = Ymd {
            y: 1990,
            m: 4,
            d: 7,
        };
        let f = |t: &str| format_hint(&[t]).map(|f| format_date(d, f));
        assert_eq!(f("DD.MM.RRRR").as_deref(), Some("07.04.1990"));
        assert_eq!(f("dd/mm/yyyy").as_deref(), Some("07/04/1990"));
        assert_eq!(f("MM/DD/YYYY").as_deref(), Some("04/07/1990"));
        assert_eq!(f("rrrr-mm-dd").as_deref(), Some("1990-04-07"));
        assert_eq!(f("np. 31.12.1990").as_deref(), Some("07.04.1990"));
        assert_eq!(f("e.g. 12/31/1990").as_deref(), Some("04/07/1990"));
        assert_eq!(f("01.02.1990"), None);
        assert_eq!(f("Data urodzenia"), None);
        assert_eq!(parse_iso("1990-04-07"), Some(d));
        assert_eq!(parse_iso("1990-13-07"), None);
        let pl = format_hint(&["DD.MM.RRRR"]).unwrap_or_else(|| unreachable!());
        assert_eq!(parse_in("07.04.1990", pl), Some(d));
    }
}
