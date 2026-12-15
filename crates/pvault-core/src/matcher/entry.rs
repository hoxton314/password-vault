//! Matcher input types (url-matching.md §3): URL entries, allowed frame origins, items, and their
//! validation. These mirror the encrypted item payload (data-model.md `UrlEntry`,
//! `AllowedFrameOrigin`); the `From` impls and [`ItemUrls::from_login`] / [`ItemUrls::from_overview`]
//! map the model's stored types onto them.

use crate::encoding::ItemId;
use crate::model;

use super::normalise::{NormError, normalise, normalise_origin, normalise_top};
use super::regex_rule::{RegexError, compile};

/// How a `Web` entry matches (url-matching.md §3, §5). Default `Host` (D7).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub enum WebMode {
    /// Exact host; ports compared only on port-strict hosts.
    #[default]
    Host,
    /// Exact host and port.
    HostPort,
    /// Same registrable domain.
    Domain,
    /// Same origin and a path (and query) prefix.
    Prefix,
    /// Fully anchored regex over the canonical URL.
    Regex,
    /// Never matches; display only.
    Never,
    /// A mode this core doesn't know, kept verbatim (data-model.md §1.2): inert.
    Unknown(String),
}

impl WebMode {
    /// Reads the wire name (`"host"`, `"host+port"`, `"domain"`, `"prefix"`, `"regex"`, `"never"`);
    /// anything else becomes [`WebMode::Unknown`].
    pub fn from_wire(s: &str) -> Self {
        match s {
            "host" => WebMode::Host,
            "host+port" => WebMode::HostPort,
            "domain" => WebMode::Domain,
            "prefix" => WebMode::Prefix,
            "regex" => WebMode::Regex,
            "never" => WebMode::Never,
            other => WebMode::Unknown(other.to_owned()),
        }
    }

    /// The wire name.
    pub fn as_wire(&self) -> &str {
        match self {
            WebMode::Host => "host",
            WebMode::HostPort => "host+port",
            WebMode::Domain => "domain",
            WebMode::Prefix => "prefix",
            WebMode::Regex => "regex",
            WebMode::Never => "never",
            WebMode::Unknown(s) => s,
        }
    }
}

/// One element of a login item's `urls` list (url-matching.md §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UrlEntry {
    /// A web URL (or, for `Regex`, a pattern) plus its match mode.
    Web {
        /// As typed or imported, not normalised; for `Regex`, the pattern.
        value: String,
        /// The match mode.
        mode: WebMode,
    },
    /// An Android application.
    AndroidApp {
        /// Application id, compared byte-exact.
        package: String,
        /// Pinned SHA-256 digests of signing certificates (DER); may be empty.
        cert_sha256: Vec<[u8; 32]>,
    },
    /// A stored entry the model couldn't read: an unknown kind, or one whose structure doesn't decode
    /// ([`model::UrlEntry::Raw`]). Kept so entry indices line up with the item's `urls`; **inert**: it
    /// never matches and never makes a sibling.
    Unreadable,
}

impl UrlEntry {
    /// A `Web` entry.
    pub fn web(value: impl Into<String>, mode: WebMode) -> Self {
        UrlEntry::Web {
            value: value.into(),
            mode,
        }
    }
}

/// An element of an item's `allowed_frame_origins` (url-matching.md §3, D49). Stored as written; one
/// that fails validation is inert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedFrameOrigin {
    /// Serialized origin `scheme://host[:port]` of the frame.
    pub origin: String,
    /// Registrable domain of the top-level page (exact host when it has none).
    pub top: String,
}

// SPEC-DEVIATION: url-matching.md §12 says `ItemUrls` carries id, title, last_used and the URL entries
// "nothing else"; it also needs the item's `allowed_frame_origins` (§3, §7.1, D49, added after §12 was
// written) to decide `copy_only`.
/// What the matcher needs of one login item (url-matching.md §12): id, title, last use and the
/// decrypted URL entries, plus the D49 frame allowances.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemUrls {
    /// The item id (ranking key 6).
    pub id: ItemId,
    /// The title (ranking key 5).
    pub title: String,
    /// When the item was last used, any monotonic unit (larger is more recent); `None` = never.
    pub last_used: Option<u64>,
    /// The URL entries, in order.
    pub urls: Vec<UrlEntry>,
    /// Cross-origin frames this item may be filled into (url-matching.md §7.1).
    pub allowed_frame_origins: Vec<AllowedFrameOrigin>,
}

impl From<&model::WebMode> for WebMode {
    fn from(m: &model::WebMode) -> Self {
        match m {
            model::WebMode::Host => WebMode::Host,
            model::WebMode::HostPort => WebMode::HostPort,
            model::WebMode::Domain => WebMode::Domain,
            model::WebMode::Prefix => WebMode::Prefix,
            model::WebMode::Regex => WebMode::Regex,
            model::WebMode::Never => WebMode::Never,
            model::WebMode::Unknown(s) => WebMode::Unknown(s.clone()),
        }
    }
}

impl From<&model::UrlEntry> for UrlEntry {
    /// Unknown keys of the stored entry are dropped (the matcher never reads them); an unreadable
    /// stored entry becomes [`UrlEntry::Unreadable`], so indices still line up.
    fn from(e: &model::UrlEntry) -> Self {
        match e {
            model::UrlEntry::Web(w) => UrlEntry::Web {
                value: w.value.clone(),
                mode: (&w.mode).into(),
            },
            model::UrlEntry::AndroidApp(a) => UrlEntry::AndroidApp {
                package: a.package.clone(),
                cert_sha256: a.cert_sha256.clone(),
            },
            model::UrlEntry::Raw(_) => UrlEntry::Unreadable,
        }
    }
}

impl From<&model::AllowedFrameOrigin> for AllowedFrameOrigin {
    fn from(a: &model::AllowedFrameOrigin) -> Self {
        AllowedFrameOrigin {
            origin: a.origin.clone(),
            top: a.top.clone(),
        }
    }
}

impl ItemUrls {
    /// The matcher's view of a login item: its `urls` in order (unreadable ones kept as inert
    /// [`UrlEntry::Unreadable`] so `entry_index` points into the stored list) and its
    /// `allowed_frame_origins`. A frame origin the model couldn't read
    /// ([`model::FrameOriginEntry::Raw`]) is left out: an allowance only widens where a password may be
    /// filled, so dropping an unreadable one is the restrictive reading (D49).
    pub fn from_login(
        id: ItemId,
        title: impl Into<String>,
        last_used: Option<u64>,
        login: &model::LoginOverview,
    ) -> Self {
        ItemUrls {
            id,
            title: title.into(),
            last_used,
            urls: login.urls.iter().map(UrlEntry::from).collect(),
            allowed_frame_origins: login
                .allowed_frame_origins
                .iter()
                .filter_map(|f| match f {
                    model::FrameOriginEntry::Valid(a) => Some(a.into()),
                    model::FrameOriginEntry::Raw(_) => None,
                })
                .collect(),
        }
    }

    /// [`from_login`](Self::from_login) for a decoded overview part. `None` for anything that must not
    /// be offered ([`Overview::fill_eligible`](model::Overview::fill_eligible)): an item that isn't a
    /// login, an archived or trashed one (data-model.md §3.1), and one whose overview part needs a
    /// newer reader (§1.2 rule 3). The title is the overview's. The details part has its own version:
    /// the fill path checks [`Details::fill_eligible`](model::Details::fill_eligible) before it uses
    /// the password.
    pub fn from_overview(
        id: ItemId,
        overview: &model::Overview,
        last_used: Option<u64>,
    ) -> Option<Self> {
        if !overview.fill_eligible() {
            return None;
        }
        let model::OverviewBody::Login(login) = &overview.body else {
            return None;
        };
        Some(Self::from_login(
            id,
            overview.common.title.clone(),
            last_used,
            login,
        ))
    }
}

/// Why an entry is invalid and therefore inert (url-matching.md §3).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EntryError {
    /// The URL value does not normalise (§4).
    #[error(transparent)]
    Url(#[from] NormError),
    /// The regex pattern is rejected (§6).
    #[error(transparent)]
    Regex(#[from] RegexError),
    /// The package name does not follow the application-id grammar.
    #[error("not a valid Android package name")]
    InvalidPackage,
    /// The match mode is unknown to this version (data-model.md §1.2).
    #[error("unknown match mode {0:?}")]
    UnknownMode(String),
    /// The stored entry is of an unknown kind or doesn't decode ([`UrlEntry::Unreadable`]).
    #[error("unreadable URL entry")]
    Unreadable,
}

impl EntryError {
    /// Stable snake_case code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Url(e) => e.code(),
            Self::Regex(e) => e.code(),
            Self::InvalidPackage => "invalid_package",
            Self::UnknownMode(_) => "unknown_mode",
            Self::Unreadable => "unreadable_entry",
        }
    }
}

/// Why a certificate digest string is invalid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a certificate digest is 32 bytes of hex (colons allowed)")]
pub struct CertDigestError;

impl CertDigestError {
    /// Stable snake_case code.
    pub fn code(&self) -> &'static str {
        "invalid_cert_digest"
    }
}

/// Checks an entry for the editor (url-matching.md §12 `validate_entry`). An entry that fails is kept,
/// shown with the error, and inert. A `Never` entry is validated like a URL so the editor can show
/// problems, though it never matches either way.
pub fn validate_entry(entry: &UrlEntry) -> Result<(), EntryError> {
    match entry {
        UrlEntry::Web { value, mode } => match mode {
            WebMode::Regex => compile(value).map(|_| ()).map_err(EntryError::from),
            WebMode::Unknown(m) => Err(EntryError::UnknownMode(m.clone())),
            _ => normalise(value, true).map(|_| ()).map_err(EntryError::from),
        },
        UrlEntry::AndroidApp { package, .. } => {
            if is_valid_package(package) {
                Ok(())
            } else {
                Err(EntryError::InvalidPackage)
            }
        }
        UrlEntry::Unreadable => Err(EntryError::Unreadable),
    }
}

/// Checks an `allowed_frame_origins` element (url-matching.md §3).
pub fn validate_allowed_frame_origin(a: &AllowedFrameOrigin) -> Result<(), NormError> {
    normalise_origin(&a.origin)?;
    normalise_top(&a.top)?;
    Ok(())
}

/// Android application id grammar (url-matching.md §3):
/// `[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+`, at most 255 bytes.
pub fn is_valid_package(p: &str) -> bool {
    if p.is_empty() || p.len() > 255 {
        return false;
    }
    let mut segments = 0;
    for seg in p.split('.') {
        let mut chars = seg.bytes();
        match chars.next() {
            Some(c) if c.is_ascii_alphabetic() => {}
            _ => return false,
        }
        if !chars.all(|c| c.is_ascii_alphanumeric() || c == b'_') {
            return false;
        }
        segments += 1;
    }
    segments >= 2
}

/// Parses a SHA-256 certificate digest typed in hex, with or without colons, any case
/// (url-matching.md §3).
pub fn parse_cert_sha256(s: &str) -> Result<[u8; 32], CertDigestError> {
    let hex: Vec<u8> = s.bytes().filter(|&b| b != b':').collect();
    if hex.len() != 64 {
        return Err(CertDigestError);
    }
    let mut out = [0u8; 32];
    for (i, pair) in hex.as_chunks::<2>().0.iter().enumerate() {
        let hi = (pair[0] as char).to_digit(16).ok_or(CertDigestError)?;
        let lo = (pair[1] as char).to_digit(16).ok_or(CertDigestError)?;
        out[i] = ((hi << 4) | lo) as u8;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::matcher::{Context, Matcher, Outcome, Reason};
    use crate::model::{
        AndroidAppEntry, CommonOverview, Extra, Overview, OverviewBody, RawElement, WebEntry,
    };

    fn login() -> model::LoginOverview {
        model::LoginOverview {
            urls: vec![
                model::UrlEntry::web("https://login.example.com"),
                model::UrlEntry::Raw(RawElement::new(ciborium::Value::Text("?".into()))),
                model::UrlEntry::AndroidApp(AndroidAppEntry {
                    package: "com.example.app".into(),
                    cert_sha256: vec![[7; 32]],
                    extra: Extra::default(),
                }),
                model::UrlEntry::Web(WebEntry {
                    value: "https://example.org/a".into(),
                    mode: model::WebMode::Unknown("glob".into()),
                    extra: Extra::default(),
                }),
                model::UrlEntry::Web(WebEntry {
                    value: "https://shop.example.net/".into(),
                    mode: model::WebMode::Prefix,
                    extra: Extra::default(),
                }),
            ],
            allowed_frame_origins: vec![
                model::FrameOriginEntry::Raw(RawElement::new(ciborium::Value::Null)),
                model::FrameOriginEntry::Valid(model::AllowedFrameOrigin {
                    origin: "https://auth.example.com".into(),
                    top: "example.com".into(),
                    extra: Extra::default(),
                }),
            ],
            ..Default::default()
        }
    }

    #[test]
    fn model_login_maps_onto_item_urls() {
        let id = ItemId::from_bytes([3; 16]);
        let item = ItemUrls::from_login(id, "Example", Some(9), &login());
        assert_eq!(item.id, id);
        assert_eq!(item.title, "Example");
        assert_eq!(item.last_used, Some(9));
        assert_eq!(
            item.urls,
            vec![
                UrlEntry::web("https://login.example.com", WebMode::Host),
                UrlEntry::Unreadable,
                UrlEntry::AndroidApp {
                    package: "com.example.app".into(),
                    cert_sha256: vec![[7; 32]],
                },
                UrlEntry::web("https://example.org/a", WebMode::Unknown("glob".into())),
                UrlEntry::web("https://shop.example.net/", WebMode::Prefix),
            ]
        );
        // The unreadable allowance is dropped (restrictive), the valid one kept.
        assert_eq!(
            item.allowed_frame_origins,
            vec![AllowedFrameOrigin {
                origin: "https://auth.example.com".into(),
                top: "example.com".into(),
            }]
        );
        for m in [
            model::WebMode::Host,
            model::WebMode::HostPort,
            model::WebMode::Domain,
            model::WebMode::Prefix,
            model::WebMode::Regex,
            model::WebMode::Never,
        ] {
            assert_eq!(WebMode::from(&m).as_wire(), m.as_str());
        }
    }

    #[test]
    fn indices_point_into_the_stored_list() {
        let item = ItemUrls::from_login(ItemId::from_bytes([3; 16]), "x", None, &login());
        let m = Matcher::default();
        let page = Context::Web {
            url: "https://shop.example.net/cart".into(),
            top_url: None,
        };
        let r = m.match_items(core::slice::from_ref(&item), &page);
        assert_eq!(r.matches.len(), 1);
        assert_eq!(r.matches[0].entry_index, 4, "index in the model's urls");
        let e = m.explain(&item, &page);
        assert!(matches!(e.outcome, Outcome::Match { .. }));
        assert_eq!(
            e.entries[1].reason,
            Reason::EntryInvalid(EntryError::Unreadable)
        );
        assert_eq!(
            e.entries[3].reason,
            Reason::EntryInvalid(EntryError::UnknownMode("glob".into()))
        );
        assert_eq!(
            validate_entry(&UrlEntry::Unreadable),
            Err(EntryError::Unreadable)
        );
    }

    #[test]
    fn only_live_logins_are_offered() {
        let id = ItemId::from_bytes([3; 16]);
        let ov = Overview::new(
            CommonOverview::new("Example", 1),
            OverviewBody::Login(login()),
        );
        let item = ItemUrls::from_overview(id, &ov, None).unwrap();
        assert_eq!(item.title, "Example");
        assert_eq!(item.urls.len(), 5);

        let mut archived = ov.clone();
        archived.common.archived_at = Some(2);
        assert!(ItemUrls::from_overview(id, &archived, None).is_none());
        let mut trashed = ov;
        trashed.common.trashed_at = Some(2);
        assert!(ItemUrls::from_overview(id, &trashed, None).is_none());
        let note = Overview::new(CommonOverview::new("n", 1), OverviewBody::SecureNote);
        assert!(ItemUrls::from_overview(id, &note, None).is_none());
    }

    /// Security review 2026-11-12: an overview part that needs a newer reader (data-model.md §1.2
    /// rule 3) must never be offered, even with an exact URL match.
    #[test]
    fn items_needing_a_newer_reader_are_not_offered() {
        let id = ItemId::from_bytes([3; 16]);
        let mut ov = Overview::new(
            CommonOverview::new("Example", 1),
            OverviewBody::Login(login()),
        );
        ov.version = model::PartVersion {
            v: model::SCHEMA_VERSION + 1,
            min_reader: Some(model::SCHEMA_VERSION + 1),
        };
        assert!(ItemUrls::from_overview(id, &ov, None).is_none());
        // A newer `v` that older readers may still use is offered.
        ov.version.min_reader = Some(model::SCHEMA_VERSION);
        assert!(ItemUrls::from_overview(id, &ov, None).is_some());
        // `min_reader` absent = `v`: a v2 part needs a v2 reader.
        ov.version.min_reader = None;
        assert!(ItemUrls::from_overview(id, &ov, None).is_none());
    }

    #[test]
    fn packages() {
        assert!(is_valid_package("com.example.app"));
        assert!(is_valid_package("a.b"));
        assert!(is_valid_package("com.Example_1.app"));
        assert!(!is_valid_package("com"));
        assert!(!is_valid_package("not a package"));
        assert!(!is_valid_package("com..app"));
        assert!(!is_valid_package("com.1app"));
        assert!(!is_valid_package(".com.app"));
        assert!(!is_valid_package(&format!("a.{}", "b".repeat(254))));
    }

    #[test]
    fn digests() {
        let a = parse_cert_sha256(&format!("{}AA", "AA:".repeat(31))).unwrap();
        assert_eq!(a, [0xaa; 32]);
        assert_eq!(parse_cert_sha256(&"aa".repeat(32)).unwrap(), [0xaa; 32]);
        assert!(parse_cert_sha256(&"aa".repeat(31)).is_err());
        assert!(parse_cert_sha256(&"zz".repeat(32)).is_err());
        assert!(parse_cert_sha256(&"+a".repeat(32)).is_err());
    }

    #[test]
    fn modes_roundtrip() {
        for m in [
            "host",
            "host+port",
            "domain",
            "prefix",
            "regex",
            "never",
            "future",
        ] {
            assert_eq!(WebMode::from_wire(m).as_wire(), m);
        }
        assert_eq!(
            validate_entry(&UrlEntry::web(
                "https://x.example",
                WebMode::from_wire("future")
            )),
            Err(EntryError::UnknownMode("future".into()))
        );
    }
}
