//! Change-password page discovery (rotation-agent.md §2.4) as a plan the extension executes in the
//! owner's browser. Nothing here touches the network, and the server never fetches any of these URLs:
//! The server must not learn the list of sites, and sites must not see the server IP.
//!
//! Every URL in a plan is `https://` (D39), on one of the item's own hosts, except a learned URL
//! or a quirks URL, which may name another host. Such a URL is **only navigated to**: it never
//! widens where a fill may go, because filling on another host than the item's still needs a URL
//! the owner listed on the item (§2.9 M2, D49).

use crate::matcher::{Host, NormUrl, Scheme, normalise, registrable_domain};
use crate::model::{FoundBy, LoginOverview};

/// The W3C "A Well-Known URL for Changing Passwords" path.
pub const WELL_KNOWN_PATH: &str = "/.well-known/change-password";
/// The reliability probe of the same draft: a 2xx answer here means the server answers 200 to
/// everything, so the host is treated as having no well-known support. Fetched with credentials
/// omitted.
pub const WELL_KNOWN_PROBE_PATH: &str =
    "/.well-known/resource-that-should-not-exist-whose-status-code-should-not-be-200";
/// Where to look by hand (§2.4 step 4), shown as a checklist.
pub const CHECKLIST: &[&str] = &["account", "security", "settings", "profile", "password"];

/// One step of the plan, in §2.4 order. The rotation panel records the step that found the page
/// as the attempt's `found_by` ([`DiscoveryStep::found_by`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoveryStep {
    /// Step 1, the learned URL stored on the item (`rotation.change_url`).
    Learned {
        /// The URL to open.
        url: String,
    },
    /// Step 2, the bundled quirks list (`change-password-URLs.json`).
    Quirks {
        /// The item host it was found for.
        host: String,
        /// The URL to open.
        url: String,
    },
    /// Step 3, `/.well-known/change-password`: first fetch `probe_url` (credentials omitted); a
    /// 2xx there means "no well-known support", skip. Otherwise open `url` in the tab.
    WellKnown {
        /// The item host.
        host: String,
        /// `https://<host>/.well-known/change-password`.
        url: String,
        /// `https://<host>/.well-known/resource-that-should-not-exist-…`.
        probe_url: String,
    },
    /// Step 4, heuristics: open the registrable domain's root if the item host is a subdomain,
    /// then show the checklist.
    Heuristics {
        /// The item host.
        host: String,
        /// `https://<registrable domain>/` when the host is a subdomain.
        root_url: Option<String>,
        /// [`CHECKLIST`].
        checklist: &'static [&'static str],
    },
    /// Step 5, give up: offer `site_broken` or "do it by hand" (open the site; the panel stays).
    ByHand {
        /// The item's first site, `https://<host>/`, if it has one.
        site_url: Option<String>,
    },
}

impl DiscoveryStep {
    /// The `found_by` value to record when this step found the page.
    pub fn found_by(&self) -> FoundBy {
        match self {
            Self::Learned { .. } => FoundBy::Learned,
            Self::Quirks { .. } => FoundBy::Quirks,
            Self::WellKnown { .. } => FoundBy::WellKnown,
            Self::Heuristics { .. } => FoundBy::Heuristics,
            Self::ByHand { .. } => FoundBy::ByHand,
        }
    }
}

/// The ordered plan; the extension tries the steps in order, first hit wins.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DiscoveryPlan {
    /// The steps.
    pub steps: Vec<DiscoveryStep>,
}

/// `https://host[:port]` for an item URL. A port is kept only when the stored URL was already
/// https (an http entry's port is the http service's).
fn https_origin(u: &NormUrl) -> String {
    let mut s = format!("https://{}", u.host);
    if u.scheme == Scheme::Https
        && let Some(p) = u.port
    {
        s.push(':');
        s.push_str(&p.to_string());
    }
    s
}

/// The §2.4 plan for a login: learned URL (if valid https), quirks for each item host, well-known
/// for each item host, heuristics for each item host, by hand.
pub fn discovery_plan(ov: &LoginOverview) -> DiscoveryPlan {
    let urls = super::item_urls(ov);
    let mut steps = Vec::new();
    if let Some(u) = ov.rotation.as_ref().and_then(|r| r.change_url.as_deref())
        && let Ok(n) = normalise(u, false)
        && n.scheme == Scheme::Https
    {
        steps.push(DiscoveryStep::Learned { url: n.canonical() });
    }
    let mut hosts: Vec<(&NormUrl, String)> = Vec::new();
    for u in &urls {
        let h = u.host.to_string();
        if !hosts.iter().any(|(_, x)| *x == h) {
            hosts.push((u, h));
        }
    }
    for (u, h) in &hosts {
        if let Some(q) = super::quirk_change_url(&u.host)
            && !steps
                .iter()
                .any(|s| matches!(s, DiscoveryStep::Quirks { url, .. } if url == q))
        {
            steps.push(DiscoveryStep::Quirks {
                host: h.clone(),
                url: q.to_owned(),
            });
        }
    }
    for (u, h) in &hosts {
        let o = https_origin(u);
        steps.push(DiscoveryStep::WellKnown {
            host: h.clone(),
            url: format!("{o}{WELL_KNOWN_PATH}"),
            probe_url: format!("{o}{WELL_KNOWN_PROBE_PATH}"),
        });
    }
    for (u, h) in &hosts {
        let root_url = match (&u.host, registrable_domain(&u.host)) {
            (Host::Domain(d), Some(r)) if *d != r => Some(format!("https://{r}/")),
            _ => None,
        };
        steps.push(DiscoveryStep::Heuristics {
            host: h.clone(),
            root_url,
            checklist: CHECKLIST,
        });
    }
    steps.push(DiscoveryStep::ByHand {
        site_url: hosts.first().map(|(u, _)| format!("{}/", https_origin(u))),
    });
    DiscoveryPlan { steps }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{RotationOverview, UrlEntry};

    fn login(urls: &[&str], change_url: Option<&str>) -> LoginOverview {
        let mut r = RotationOverview::queued(vec![]);
        r.change_url = change_url.map(str::to_owned);
        LoginOverview {
            urls: urls.iter().map(|u| UrlEntry::web(*u)).collect(),
            rotation: Some(r),
            ..LoginOverview::default()
        }
    }

    #[test]
    fn full_plan_in_order() {
        let p = discovery_plan(&login(
            &["www.1800contacts.com", "http://shop.example.test:8080/x"],
            Some("https://www.1800contacts.com/learned"),
        ));
        let kinds: Vec<FoundBy> = p.steps.iter().map(DiscoveryStep::found_by).collect();
        use FoundBy::*;
        assert_eq!(
            kinds,
            [
                Learned, Quirks, WellKnown, WellKnown, Heuristics, Heuristics, ByHand
            ]
        );
        assert_eq!(
            p.steps[0],
            DiscoveryStep::Learned {
                url: "https://www.1800contacts.com/learned".into()
            }
        );
        assert_eq!(
            p.steps[3],
            DiscoveryStep::WellKnown {
                host: "shop.example.test".into(),
                url: "https://shop.example.test/.well-known/change-password".into(),
                probe_url: format!("https://shop.example.test{WELL_KNOWN_PROBE_PATH}"),
            }
        );
        assert_eq!(
            p.steps[4],
            DiscoveryStep::Heuristics {
                host: "www.1800contacts.com".into(),
                root_url: Some("https://1800contacts.com/".into()),
                checklist: CHECKLIST,
            }
        );
        assert_eq!(
            p.steps[6],
            DiscoveryStep::ByHand {
                site_url: Some("https://www.1800contacts.com/".into())
            }
        );
        for s in &p.steps {
            let urls: Vec<&String> = match s {
                DiscoveryStep::Learned { url } | DiscoveryStep::Quirks { url, .. } => vec![url],
                DiscoveryStep::WellKnown { url, probe_url, .. } => vec![url, probe_url],
                DiscoveryStep::Heuristics { root_url, .. } => root_url.iter().collect(),
                DiscoveryStep::ByHand { site_url } => site_url.iter().collect(),
            };
            assert!(urls.iter().all(|u| u.starts_with("https://")), "{s:?}");
        }
    }

    #[test]
    fn http_learned_url_and_bad_entries_are_skipped() {
        let p = discovery_plan(&login(
            &["https://example.test:8443/"],
            Some("http://x.test/"),
        ));
        assert_eq!(p.steps.len(), 3);
        assert_eq!(
            p.steps[0],
            DiscoveryStep::WellKnown {
                host: "example.test".into(),
                url: "https://example.test:8443/.well-known/change-password".into(),
                probe_url: format!("https://example.test:8443{WELL_KNOWN_PROBE_PATH}"),
            }
        );
        assert!(matches!(
            p.steps[1],
            DiscoveryStep::Heuristics { root_url: None, .. }
        ));
        // No usable URL at all: by hand only.
        let p = discovery_plan(&login(&[], None));
        assert_eq!(p.steps, [DiscoveryStep::ByHand { site_url: None }]);
    }
}
