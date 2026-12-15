//! The account's UI theme (data-model §2.9 `vault_settings.theme`, owner request 2026-11-18).
//!
//! The value lives in the personal vault's `vault_settings` overview, so it is encrypted, signed into
//! the manifest and synced like any item; the server never sees it. Devices may also cache the last
//! synced value as non-secret device-local metadata for screens shown before an unlock. Every value,
//! from the vault or from a cache, goes through [`Theme::parse`]: a missing, unknown or malformed value
//! is [`Theme::Graphite`]. The only thing a theme decides is which built-in token set a client draws
//! with; it never changes layout, wording, or what a screen shows.

/// A built-in theme. All are dark (D25).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Theme {
    /// System C v2 "graphite" (the canvas's page 1). The default.
    #[default]
    Graphite,
    /// System C v2 "Signal" (blue ground, orange action; the canvas's page 2).
    Signal,
    /// System C v2 "Kreatura" (plum ground, cream action; the canvas's page 3, owner request
    /// 2026-11-25).
    Kreatura,
}

impl Theme {
    /// Every theme, in the order a picker lists them.
    pub const ALL: [Theme; 3] = [Theme::Graphite, Theme::Signal, Theme::Kreatura];

    /// The stored value: `"graphite"`, `"signal"` or `"kreatura"`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Graphite => "graphite",
            Self::Signal => "signal",
            Self::Kreatura => "kreatura",
        }
    }

    /// The name a picker shows.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Graphite => "Graphite",
            Self::Signal => "Signal",
            Self::Kreatura => "Kreatura",
        }
    }

    /// Parses a stored or cached value. Exact match only; anything else (including `None`) is the
    /// default, [`Theme::Graphite`].
    pub fn parse(value: Option<&str>) -> Theme {
        match value {
            Some("signal") => Self::Signal,
            Some("kreatura") => Self::Kreatura,
            _ => Self::Graphite,
        }
    }

    /// The theme a client draws with after a status or event that may carry `value`: a value
    /// replaces `self` (parsed as [`Theme::parse`]); none keeps `self`. A message without a theme
    /// says nothing new, so it never falls back to the default once a theme is known (owner report
    /// 2026-11-19: Signal flashed graphite while unlocking).
    pub fn follow(self, value: Option<&str>) -> Theme {
        match value {
            Some(v) => Self::parse(Some(v)),
            None => self,
        }
    }

    /// Parses a value that must be one of [`Theme::ALL`] (a request to change the theme): `None` for
    /// anything else, so an unknown value is refused rather than stored.
    pub fn from_known(value: &str) -> Option<Theme> {
        Self::ALL.into_iter().find(|t| t.as_str() == value)
    }
}

impl std::fmt::Display for Theme {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::Theme;

    #[test]
    fn parse_defaults_to_graphite() {
        assert_eq!(Theme::parse(None), Theme::Graphite);
        assert_eq!(Theme::parse(Some("graphite")), Theme::Graphite);
        assert_eq!(Theme::parse(Some("signal")), Theme::Signal);
        assert_eq!(Theme::parse(Some("kreatura")), Theme::Kreatura);
        for odd in [
            "Kreatura",
            "KREATURA",
            " kreatura",
            "kreatura\n",
            "kreatura ",
            "",
            "Signal",
            "SIGNAL",
            " signal",
            "signal ",
            "light",
            "solarized",
            "\u{0}",
        ] {
            assert_eq!(Theme::parse(Some(odd)), Theme::Graphite, "{odd:?}");
        }
    }

    #[test]
    fn follow_keeps_the_known_theme_without_a_value() {
        for t in Theme::ALL {
            assert_eq!(t.follow(None), t);
            assert_eq!(t.follow(Some("signal")), Theme::Signal);
            assert_eq!(t.follow(Some("graphite")), Theme::Graphite);
            assert_eq!(t.follow(Some("kreatura")), Theme::Kreatura);
            assert_eq!(t.follow(Some("solarized")), Theme::Graphite);
        }
    }

    #[test]
    fn known_values_round_trip() {
        for t in Theme::ALL {
            assert_eq!(Theme::from_known(t.as_str()), Some(t));
            assert_eq!(Theme::parse(Some(t.as_str())), t);
        }
        assert_eq!(Theme::from_known("light"), None);
        assert_eq!(Theme::from_known("Kreatura"), None);
        assert_eq!(Theme::ALL.len(), 3);
    }
}
