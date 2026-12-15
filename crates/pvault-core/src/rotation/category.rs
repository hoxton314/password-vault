//! Category inference and tiers (rotation-agent.md §2.2). Local only: no site name, URL or username
//! leaves the device to compute it.

use crate::matcher::{Host, registrable_domain};
use crate::model::LoginOverview;

/// An item's category (rotation-agent.md §2.2 table). `pinned` is a tier, not a category: a pinned
/// item keeps its category and moves to tier 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Category {
    /// Mail providers (tier 1).
    Email,
    /// Identity providers (tier 1).
    Identity,
    /// Banks, payment providers, brokers (tier 2).
    Finance,
    /// Mobile carriers (tier 3).
    Carrier,
    /// Government portals (tier 3).
    Government,
    /// Health (tier 3).
    Health,
    /// Developer services (tier 4).
    Developer,
    /// Shops (tier 4).
    Shopping,
    /// Social networks (tier 4).
    Social,
    /// Everything else (tier 5).
    Other,
}

impl Category {
    /// Every category, in tier order.
    pub const ALL: [Category; 10] = [
        Self::Email,
        Self::Identity,
        Self::Finance,
        Self::Carrier,
        Self::Government,
        Self::Health,
        Self::Developer,
        Self::Shopping,
        Self::Social,
        Self::Other,
    ];

    /// The stored text (`category_override`) and table name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Email => "email",
            Self::Identity => "identity",
            Self::Finance => "finance",
            Self::Carrier => "carrier",
            Self::Government => "government",
            Self::Health => "health",
            Self::Developer => "developer",
            Self::Shopping => "shopping",
            Self::Social => "social",
            Self::Other => "other",
        }
    }

    /// Parses a stored name; `None` for anything else.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.as_str() == s)
    }

    /// Tier 1–5 (§2.2 table); tier 0 is `pinned` (and the recovery-address boost).
    pub fn tier(self) -> u8 {
        match self {
            Self::Email | Self::Identity => 1,
            Self::Finance => 2,
            Self::Carrier | Self::Government | Self::Health => 3,
            Self::Developer | Self::Shopping | Self::Social => 4,
            Self::Other => 5,
        }
    }

    /// Short English label for the queue board's "why" line (`identity provider`, `banking`, …).
    pub fn label(self) -> &'static str {
        match self {
            Self::Email => "email",
            Self::Identity => "identity provider",
            Self::Finance => "banking",
            Self::Carrier => "mobile carrier",
            Self::Government => "government",
            Self::Health => "health",
            Self::Developer => "developer",
            Self::Shopping => "shopping",
            Self::Social => "social",
            Self::Other => "other",
        }
    }
}

/// Which step of the §2.2 inference order chose the category.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CategorySource {
    /// 1. The item's `category_override`.
    Override,
    /// 2. The bundled table, by registrable domain.
    Table,
    /// 3. A host-label keyword.
    Keyword,
    /// 4. A TLD / public-suffix hint.
    Suffix,
    /// 5. Nothing matched: `other`.
    Default,
}

/// The inferred category of an item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CategoryInfo {
    /// The category.
    pub category: Category,
    /// Where it came from.
    pub source: CategorySource,
    /// The stored `category_override` is not a known category name, so it was ignored (the editor
    /// shows it as invalid).
    pub override_invalid: bool,
}

const FINANCE_WORDS: &[&str] = &[
    "bank", "banking", "pay", "card", "credit", "invest", "bitcoin",
];
const EMAIL_WORDS: &[&str] = &["mail", "webmail"];
const IDENTITY_WORDS: &[&str] = &["login", "sso", "auth", "id", "account", "accounts"];
/// Public-suffix labels that mark a government domain (`gov`, `gov.pl`, `gov.uk`, `gouv.fr`,
/// `gob.es`, `govt.nz`, `gv.at`, `mil`).
const GOV_SUFFIX_LABELS: &[&str] = &["gov", "gouv", "gob", "govt", "gv", "mil"];

fn label_has(label: &str, words: &[&str]) -> bool {
    words.contains(&label) || label.split('-').any(|p| words.contains(&p))
}

/// Steps 2–5 of the §2.2 inference for one host: bundled table (registrable domain), host-label
/// keywords, suffix hints, `other`. IP hosts are `other`.
pub fn category_for_host(host: &Host) -> (Category, CategorySource) {
    let Some(d) = host.as_domain() else {
        return (Category::Other, CategorySource::Default);
    };
    let reg = registrable_domain(host);
    let table = super::data::categories();
    if let Some(c) = reg.as_deref().and_then(|r| table.get(r)) {
        return (*c, CategorySource::Table);
    }
    // Labels left of the public suffix (the registrable label and the subdomains), and the suffix.
    let (own, suffix): (Vec<&str>, Vec<&str>) = match reg.as_deref() {
        Some(r) => {
            let sub = d.strip_suffix(r).unwrap_or("").trim_end_matches('.');
            let (first, rest) = r.split_once('.').unwrap_or((r, ""));
            let mut own: Vec<&str> = sub.split('.').filter(|l| !l.is_empty()).collect();
            own.push(first);
            (own, rest.split('.').filter(|l| !l.is_empty()).collect())
        }
        // The host is itself a public suffix (or a single label): every label is "suffix".
        None => (Vec::new(), d.split('.').collect()),
    };
    if own.iter().any(|l| label_has(l, FINANCE_WORDS)) {
        return (Category::Finance, CategorySource::Keyword);
    }
    if own.iter().any(|l| label_has(l, EMAIL_WORDS)) {
        return (Category::Email, CategorySource::Keyword);
    }
    // `login`, `sso`, `auth`, `id`, `account(s)` count only under an identity-provider domain,
    // i.e. a registrable domain the table lists as `identity`. Such a domain is already caught by
    // step 2, so this rule is kept for completeness (a table entry can be another category).
    if own.iter().any(|l| label_has(l, IDENTITY_WORDS))
        && reg
            .as_deref()
            .and_then(|r| table.get(r))
            .is_some_and(|c| *c == Category::Identity)
    {
        return (Category::Identity, CategorySource::Keyword);
    }
    if suffix.iter().any(|l| GOV_SUFFIX_LABELS.contains(l)) {
        return (Category::Government, CategorySource::Suffix);
    }
    (Category::Other, CategorySource::Default)
}

/// The category of a login (§2.2): the override if it names a category, else the most critical
/// (lowest tier) category over the item's URL hosts, the first host winning a tie.
pub fn infer_category(ov: &LoginOverview) -> CategoryInfo {
    let over = ov
        .rotation
        .as_ref()
        .and_then(|r| r.category_override.as_deref());
    if let Some(c) = over.and_then(Category::parse) {
        return CategoryInfo {
            category: c,
            source: CategorySource::Override,
            override_invalid: false,
        };
    }
    let mut best = (Category::Other, CategorySource::Default);
    for u in super::item_urls(ov) {
        let c = category_for_host(&u.host);
        if c.0.tier() < best.0.tier() {
            best = c;
        }
    }
    CategoryInfo {
        category: best.0,
        source: best.1,
        override_invalid: over.is_some(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::matcher::normalise;
    use crate::model::{RotationOverview, UrlEntry};

    fn cat(s: &str) -> (Category, CategorySource) {
        category_for_host(&normalise(s, true).unwrap().host)
    }

    #[test]
    fn inference_order() {
        use Category::*;
        use CategorySource::*;
        assert_eq!(cat("accounts.google.com"), (Identity, Table));
        assert_eq!(cat("www.paypal.com"), (Finance, Table));
        assert_eq!(cat("online.mbank.pl"), (Finance, Table));
        assert_eq!(cat("bank.example.test"), (Finance, Keyword));
        assert_eq!(cat("my-banking.example.test"), (Finance, Keyword));
        assert_eq!(cat("webmail.example.test"), (Email, Keyword));
        // Substrings don't count: "cardiff" is not "card", "paypalish" not "pay".
        assert_eq!(cat("cardiff.example.test"), (Other, Default));
        assert_eq!(cat("login.example.test"), (Other, Default));
        assert_eq!(cat("www.tax.service.gov.uk"), (Government, Suffix));
        assert_eq!(cat("podatki.gov.pl"), (Government, Suffix));
        assert_eq!(cat("gov.pl"), (Government, Suffix));
        assert_eq!(cat("example.gouv.fr"), (Government, Suffix));
        assert_eq!(cat("192.168.1.1"), (Other, Default));
        assert_eq!(cat("example.test"), (Other, Default));
        // A keyword in the public suffix doesn't count (`bank` is not a label of our own here).
        assert_eq!(cat("example.com"), (Other, Default));
    }

    #[test]
    fn override_and_most_critical_host() {
        let mut ov = LoginOverview {
            urls: vec![
                UrlEntry::web("shop.example.test"),
                UrlEntry::web("https://www.paypal.com/"),
            ],
            ..LoginOverview::default()
        };
        let i = infer_category(&ov);
        assert_eq!(
            (i.category, i.source),
            (Category::Finance, CategorySource::Table)
        );
        let mut r = RotationOverview::queued(vec![]);
        r.category_override = Some("health".into());
        ov.rotation = Some(r);
        let i = infer_category(&ov);
        assert_eq!(
            (i.category, i.source),
            (Category::Health, CategorySource::Override)
        );
        ov.rotation.as_mut().unwrap().category_override = Some("bogus".into());
        let i = infer_category(&ov);
        assert_eq!(i.category, Category::Finance);
        assert!(i.override_invalid);
        for c in Category::ALL {
            assert_eq!(Category::parse(c.as_str()), Some(c));
        }
        assert_eq!(Category::Other.tier(), 5);
    }
}
