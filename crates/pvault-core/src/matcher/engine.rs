//! Contexts (url-matching.md §7), match modes (§5), item results, ranking and the sibling hint (§8).

use core::cmp::{Ordering, Reverse};
use std::collections::HashMap;
use std::sync::Mutex;

use regex::Regex;

use crate::encoding::ItemId;

use super::config::{MatcherConfig, NoSiblingEntry, TrustedBrowser, parse_no_sibling};
use super::entry::{EntryError, ItemUrls, UrlEntry, WebMode, is_valid_package};
use super::normalise::{NormError, NormUrl, Scheme, normalise, normalise_origin, normalise_top};
use super::psl::{HostClass, classify, registrable_domain};
use super::regex_rule::{RegexError, compile};

/// Kind of an iOS service identifier (`ASCredentialServiceIdentifier`, url-matching.md §7.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IosServiceKind {
    /// `.domain`: evaluated as `https://<domain>/`.
    Domain,
    /// `.URL`: evaluated as that URL.
    Url,
}

/// What the matcher is asked about (url-matching.md §7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Context {
    /// A web document (extension, §7.1).
    Web {
        /// URL of the document that contains the field (the frame, not the tab).
        url: String,
        /// The tab's top-level URL when `url` is a frame; `None` when `url` is top-level.
        top_url: Option<String>,
    },
    /// An Android autofill or Credential Manager request (§7.2).
    Android {
        /// The requesting app's package.
        package: String,
        /// SHA-256 digests of the app's current signing certificates.
        signers: Vec<[u8; 32]>,
        /// SHA-256 digests of past certificates in its signing lineage (APK v3 rotation).
        lineage: Vec<[u8; 32]>,
        /// `ViewNode.getWebDomain()` of the focused node or an ancestor, if any.
        web_domain: Option<String>,
        /// `ViewNode.getWebScheme()`, if reported.
        web_scheme: Option<String>,
        /// The focused node or an ancestor is a WebView.
        in_webview: bool,
    },
    /// An iOS credential provider request (§7.3).
    IosService {
        /// Identifier type.
        kind: IosServiceKind,
        /// The domain or URL, already IDNA-converted by iOS.
        identifier: String,
    },
}

/// Result flags (url-matching.md §8 "What the clients may do with results"). Field names are the wire
/// names used by the test table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Flags {
    /// `http` page, not loopback: picker only, deliberate fill.
    pub insecure_page: bool,
    /// The field's document is a frame whose origin differs from the top-level page.
    pub cross_origin_frame: bool,
    /// Copy allowed, fill not.
    pub copy_only: bool,
    /// Android app entry without a pinned signer: deliberate action, then offer to pin.
    pub app_unpinned: bool,
    /// The page host is not globally unique (DC-15): picker only.
    pub non_unique_host: bool,
    /// Android browser context, frames indistinguishable from the top page (DC-29).
    pub possibly_framed: bool,
}

impl Flags {
    /// The wire names of the set flags, in declaration order.
    pub fn names(&self) -> Vec<&'static str> {
        let mut v = Vec::new();
        for (set, name) in [
            (self.insecure_page, "insecure_page"),
            (self.cross_origin_frame, "cross_origin_frame"),
            (self.copy_only, "copy_only"),
            (self.app_unpinned, "app_unpinned"),
            (self.non_unique_host, "non_unique_host"),
            (self.possibly_framed, "possibly_framed"),
        ] {
            if set {
                v.push(name);
            }
        }
        v
    }

    /// True when no flag is set: the result may be offered inline.
    pub fn is_empty(&self) -> bool {
        *self == Flags::default()
    }

    fn union(self, o: Flags) -> Flags {
        Flags {
            insecure_page: self.insecure_page || o.insecure_page,
            cross_origin_frame: self.cross_origin_frame || o.cross_origin_frame,
            copy_only: self.copy_only || o.copy_only,
            app_unpinned: self.app_unpinned || o.app_unpinned,
            non_unique_host: self.non_unique_host || o.non_unique_host,
            possibly_framed: self.possibly_framed || o.possibly_framed,
        }
    }

    fn restrictive_count(&self) -> u8 {
        u8::from(self.copy_only) + u8::from(self.app_unpinned)
    }
}

/// Match tier, best first (url-matching.md §8 key 1). `Ord`: a smaller value ranks higher. Android app
/// matches rank as [`Tier::Host`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Tier {
    /// `prefix`.
    Prefix,
    /// `host+port`.
    HostPort,
    /// `host`, and Android app entries.
    Host,
    /// `regex`.
    Regex,
    /// `domain`, including its exact-host fallback.
    Domain,
}

/// One matched item (url-matching.md §8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemMatch {
    /// The item.
    pub item_id: ItemId,
    /// Tier of its best matching entry.
    pub tier: Tier,
    /// Flags; empty means it may be offered inline.
    pub flags: Flags,
    /// Index of the best matching entry in the item's `urls`.
    pub entry_index: usize,
}

/// One sibling item (url-matching.md §8): a login for another subdomain of the page's registrable
/// domain. Never filled automatically.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemSibling {
    /// The item.
    pub item_id: ItemId,
    /// Flags (page and frame flags; a sibling in a cross-origin frame is always `copy_only`).
    pub flags: Flags,
    /// Index of the entry that produced the hint.
    pub entry_index: usize,
    /// The stored host, for the confirm sheet ("This login is for git.example.com").
    pub stored_host: String,
}

/// A warning about the context as a whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContextWarning {
    /// Web content inside a non-browser Android app (DC-9, url-matching.md §7.2): nothing is offered;
    /// the client offers manual search and copy only.
    WebContentInApp {
        /// The app's package.
        package: String,
        /// The web domain the app claimed, if any.
        claimed_domain: Option<String>,
    },
    /// The page (or the domain a trusted browser or iOS reported) is not matchable (§4).
    PageNotMatchable(NormError),
    /// The top-level page is not matchable, so nothing is offered in its frames (§7.1).
    TopNotMatchable(NormError),
}

/// Result of [`Matcher::match_items`] (url-matching.md §12).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MatchResult {
    /// Matches, ranked (§8 keys 1–6).
    pub matches: Vec<ItemMatch>,
    /// Siblings, after the matches, ranked by keys 4–6.
    pub siblings: Vec<ItemSibling>,
    /// Set when the context itself is the reason nothing (or less) is offered.
    pub context_warning: Option<ContextWarning>,
}

/// Per-entry or per-item outcome (url-matching.md §2 "Result").
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Matched.
    Match {
        /// Tier.
        tier: Tier,
        /// Flags.
        flags: Flags,
    },
    /// A sibling hint.
    Sibling {
        /// Flags.
        flags: Flags,
    },
    /// Not offered.
    NoMatch,
}

/// Why an entry produced its outcome ("why (not) offered", url-matching.md §12 `explain`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reason {
    /// It matched.
    Matched,
    /// Another subdomain of the same registrable domain.
    Sibling,
    /// The entry is invalid, hence inert.
    EntryInvalid(EntryError),
    /// `never` mode.
    Never,
    /// The context is not matchable or is web content in an app; see the context warning.
    ContextNotMatchable,
    /// An Android app entry in a web context, or a web entry in an app context.
    WrongContextKind,
    /// https entry on an http page (D39): no match and no sibling.
    SchemeDowngrade,
    /// Different host, and not a sibling.
    HostDiffers,
    /// Would be a sibling, but the page host is on the no-sibling list (DC-16).
    NoSiblingHost,
    /// Same host, different (effective) port.
    PortDiffers,
    /// `prefix`: the path is not covered.
    PathDiffers,
    /// `prefix`: the query is not covered.
    QueryDiffers,
    /// `domain`: different registrable domain.
    RegistrableDomainDiffers,
    /// `regex`: the pattern does not match the canonical URL.
    RegexNoMatch,
    /// Android: different package.
    PackageDiffers,
    /// Android: a signer is pinned but the app's signers don't satisfy the pin.
    SignerNotPinned,
    /// Android: a signer is pinned but the client supplied no signers.
    NoSignersSupplied,
}

/// One entry's part of an [`ItemExplanation`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryExplanation {
    /// Index in the item's `urls`.
    pub entry_index: usize,
    /// The entry's own outcome (item-level frame flags included).
    pub outcome: Outcome,
    /// Why.
    pub reason: Reason,
}

/// Result of [`Matcher::explain`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemExplanation {
    /// The item's result, as `match_items` would give it.
    pub outcome: Outcome,
    /// Per entry.
    pub entries: Vec<EntryExplanation>,
    /// The context warning, if any.
    pub context_warning: Option<ContextWarning>,
    /// The item's `allowed_frame_origins` lift `copy_only` in this frame (§7.1).
    pub frame_allowed: bool,
}

/// Most regexes kept in the per-session cache before it is cleared.
const REGEX_CACHE_MAX: usize = 4096;

/// The matcher: configuration plus a per-session cache of compiled regexes (url-matching.md §6, §12).
/// Pure: no I/O, no clock, no network.
pub struct Matcher {
    trusted_browsers: Vec<TrustedBrowser>,
    no_sibling: Vec<NoSiblingEntry>,
    ios_folds_idna_deviations: bool,
    regex_cache: Mutex<HashMap<String, Result<Regex, RegexError>>>,
}

impl core::fmt::Debug for Matcher {
    /// Counts only: cached patterns come from vault items and are not printed.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let cached = self.regex_cache.lock().map_or(0, |c| c.len());
        f.debug_struct("Matcher")
            .field("trusted_browsers", &self.trusted_browsers.len())
            .field("no_sibling", &self.no_sibling.len())
            .field("ios_folds_idna_deviations", &self.ios_folds_idna_deviations)
            .field("cached_regexes", &cached)
            .finish()
    }
}

impl Default for Matcher {
    fn default() -> Self {
        Self::new(MatcherConfig::bundled())
    }
}

/// A context after resolution (§7): web page, Android app, or nothing.
enum Resolved<'a> {
    Web(WebCtx),
    App {
        package: &'a str,
        signers: &'a [[u8; 32]],
        lineage: &'a [[u8; 32]],
    },
    Nothing(ContextWarning),
}

struct WebCtx {
    page: NormUrl,
    canonical: String,
    class: HostClass,
    rd: Option<String>,
    /// Page-level flags: insecure_page, non_unique_host, possibly_framed.
    page_flags: Flags,
    /// The frame is cross-origin to the top page.
    cross_origin: bool,
    /// The top page's registrable domain, or its exact host (for `allowed_frame_origins`). `None`
    /// when there is no top page, or when an allowance may not apply to it: a plain `http:` top page
    /// on a host that is neither loopback nor port-strict (§7.1, D39).
    top_key: Option<String>,
    /// The source folds IDNA deviations (§7.4).
    folds_idna: bool,
    /// The page host is on the no-sibling list.
    no_sibling: bool,
}

enum Eval {
    Match {
        tier: Tier,
        exact_scheme: bool,
        prefix_len: usize,
        flags: Flags,
    },
    Sibling {
        stored_host: String,
    },
    NoMatch,
}

/// The ranking key of a match within an item and across items (§8 keys 1–3), plus restrictive flags
/// and entry order as the within-item tie-break.
fn entry_key(tier: Tier, exact: bool, prefix_len: usize) -> (Tier, bool, Reverse<usize>) {
    let len = if tier == Tier::Prefix { prefix_len } else { 0 };
    (tier, !exact, Reverse(len))
}

impl Matcher {
    /// A matcher with the given configuration.
    pub fn new(config: MatcherConfig) -> Self {
        Self {
            trusted_browsers: config.trusted_browsers,
            no_sibling: config
                .no_sibling_hosts
                .iter()
                .filter_map(|h| parse_no_sibling(h))
                .collect(),
            ios_folds_idna_deviations: config.ios_folds_idna_deviations,
            regex_cache: Mutex::new(HashMap::new()),
        }
    }

    fn regex(&self, pattern: &str) -> Result<Regex, RegexError> {
        let mut cache = self
            .regex_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(r) = cache.get(pattern) {
            return r.clone();
        }
        let r = compile(pattern);
        if cache.len() >= REGEX_CACHE_MAX {
            cache.clear();
        }
        cache.insert(pattern.to_owned(), r.clone());
        r
    }

    fn resolve_web<'a>(
        &self,
        url: &str,
        top_url: Option<&str>,
        framed: bool,
        folds: bool,
    ) -> Resolved<'a> {
        let page = match normalise(url, false) {
            Ok(p) => p,
            Err(e) => return Resolved::Nothing(ContextWarning::PageNotMatchable(e)),
        };
        let top = match top_url.map(|t| normalise(t, false)).transpose() {
            Ok(t) => t,
            Err(e) => return Resolved::Nothing(ContextWarning::TopNotMatchable(e)),
        };
        let class = classify(&page.host);
        let page_flags = Flags {
            insecure_page: page.scheme == Scheme::Http && !class.loopback,
            non_unique_host: class.non_unique,
            possibly_framed: framed,
            ..Flags::default()
        };
        let cross_origin = top.as_ref().is_some_and(|t| !t.same_origin(&page));
        // §7.1 (D49) with D39's rule that an https credential never goes to a plain-http page: an
        // allowance is never honoured inside a plain-http top page on a public host, which anyone on
        // the path can forge. Loopback and port-strict (LAN-only) hosts keep it.
        let top_key = top
            .as_ref()
            .filter(|t| {
                let c = classify(&t.host);
                t.scheme != Scheme::Http || c.loopback || c.port_strict
            })
            .map(|t| registrable_domain(&t.host).unwrap_or_else(|| t.host.to_string()));
        let no_sibling = self.no_sibling.iter().any(|e| e.covers(&page.host));
        Resolved::Web(WebCtx {
            canonical: page.canonical(),
            rd: registrable_domain(&page.host),
            page,
            class,
            page_flags,
            cross_origin,
            top_key,
            folds_idna: folds,
            no_sibling,
        })
    }

    fn resolve<'a>(&self, ctx: &'a Context) -> Resolved<'a> {
        match ctx {
            Context::Web { url, top_url } => {
                self.resolve_web(url, top_url.as_deref(), false, false)
            }
            Context::IosService { kind, identifier } => {
                let folds = self.ios_folds_idna_deviations;
                match kind {
                    IosServiceKind::Url => self.resolve_web(identifier, None, false, folds),
                    IosServiceKind::Domain => match bare_domain(identifier) {
                        Some(d) => self.resolve_web(&format!("https://{d}/"), None, false, folds),
                        None => Resolved::Nothing(ContextWarning::PageNotMatchable(
                            NormError::NotAnOrigin,
                        )),
                    },
                }
            }
            Context::Android {
                package,
                signers,
                lineage,
                web_domain,
                web_scheme,
                in_webview,
            } => {
                let trusted = self.trusted_browsers.iter().find(|b| {
                    b.package == *package && signers.iter().any(|s| b.cert_sha256.contains(s))
                });
                match (trusted, web_domain) {
                    (Some(b), Some(d)) => {
                        // §7.2: a missing scheme is taken as http (OPEN-6).
                        let scheme = match web_scheme.as_deref().map(str::to_ascii_lowercase) {
                            None => "http".to_owned(),
                            Some(s) if s == "http" || s == "https" => s,
                            Some(s) => {
                                return Resolved::Nothing(ContextWarning::PageNotMatchable(
                                    NormError::SchemeNotAllowed(s),
                                ));
                            }
                        };
                        match bare_domain(d) {
                            Some(d) => self.resolve_web(
                                &format!("{scheme}://{d}/"),
                                None,
                                true,
                                b.folds_idna_deviations,
                            ),
                            None => Resolved::Nothing(ContextWarning::PageNotMatchable(
                                NormError::NotAnOrigin,
                            )),
                        }
                    }
                    // A trusted browser's own UI (no web content): an ordinary app context. A WebView
                    // with no reported domain is web content we can't place, so nothing (resolved
                    // ambiguity, safe side).
                    (Some(_), None) if !*in_webview => Resolved::App {
                        package,
                        signers,
                        lineage,
                    },
                    (None, None) if !*in_webview => Resolved::App {
                        package,
                        signers,
                        lineage,
                    },
                    // DC-9: web content in an app that is not a trusted browser.
                    _ => Resolved::Nothing(ContextWarning::WebContentInApp {
                        package: package.clone(),
                        claimed_domain: web_domain.clone(),
                    }),
                }
            }
        }
    }

    fn eval_entry(&self, entry: &UrlEntry, ctx: &Resolved<'_>) -> (Eval, Reason) {
        let no = |r: Reason| (Eval::NoMatch, r);
        match (entry, ctx) {
            (UrlEntry::Unreadable, _) => no(Reason::EntryInvalid(EntryError::Unreadable)),
            (_, Resolved::Nothing(_)) => no(Reason::ContextNotMatchable),
            (UrlEntry::Web { .. }, Resolved::App { .. }) => no(Reason::WrongContextKind),
            (UrlEntry::AndroidApp { package, .. }, Resolved::Web(_)) => {
                if is_valid_package(package) {
                    no(Reason::WrongContextKind)
                } else {
                    no(Reason::EntryInvalid(EntryError::InvalidPackage))
                }
            }
            (
                UrlEntry::AndroidApp {
                    package,
                    cert_sha256,
                },
                Resolved::App {
                    package: ctx_package,
                    signers,
                    lineage,
                },
            ) => eval_app(package, cert_sha256, ctx_package, signers, lineage),
            (UrlEntry::Web { value, mode }, Resolved::Web(w)) => self.eval_web(value, mode, w),
        }
    }

    fn eval_web(&self, value: &str, mode: &WebMode, w: &WebCtx) -> (Eval, Reason) {
        let no = |r: Reason| (Eval::NoMatch, r);
        let p = &w.page;
        match mode {
            WebMode::Never => return no(Reason::Never),
            WebMode::Unknown(m) => {
                return no(Reason::EntryInvalid(EntryError::UnknownMode(m.clone())));
            }
            WebMode::Regex => {
                return match self.regex(value) {
                    Err(e) => no(Reason::EntryInvalid(EntryError::Regex(e))),
                    Ok(r) if r.is_match(&w.canonical) => (
                        Eval::Match {
                            tier: Tier::Regex,
                            exact_scheme: true,
                            prefix_len: 0,
                            // §7.4: a pattern has no stored host to inspect for `ss` / `σ`, so any
                            // regex match from a source that folds IDNA deviations is copy-only.
                            flags: Flags {
                                copy_only: w.folds_idna,
                                ..Flags::default()
                            },
                        },
                        Reason::Matched,
                    ),
                    Ok(_) => no(Reason::RegexNoMatch),
                };
            }
            WebMode::Host | WebMode::HostPort | WebMode::Domain | WebMode::Prefix => {}
        }
        let s = match normalise(value, true) {
            Ok(s) => s,
            Err(e) => return no(Reason::EntryInvalid(EntryError::Url(e))),
        };
        // Scheme policy (§4): https stored on an http page is neither a match nor a sibling.
        let exact = s.scheme == p.scheme;
        if !(exact || (s.scheme == Scheme::Http && p.scheme == Scheme::Https)) {
            return no(Reason::SchemeDowngrade);
        }
        let matched = |tier: Tier, prefix_len: usize| {
            let mut flags = Flags::default();
            if w.folds_idna && folding_sensitive(&s) {
                flags.copy_only = true;
            }
            (
                Eval::Match {
                    tier,
                    exact_scheme: exact,
                    prefix_len,
                    flags,
                },
                Reason::Matched,
            )
        };
        let same_host = s.host == p.host;
        // Port rule of `host` and `domain` (§2, §5): ports compared only on port-strict hosts, as
        // effective ports.
        let host_ports_ok = !w.class.port_strict || s.effective_port() == p.effective_port();
        match mode {
            WebMode::Host => {
                if !same_host {
                    self.sibling_or(&s, w)
                } else if host_ports_ok {
                    matched(Tier::Host, 0)
                } else {
                    no(Reason::PortDiffers)
                }
            }
            WebMode::HostPort => {
                if !same_host {
                    self.sibling_or(&s, w)
                } else if host_port_equal(&s, p) {
                    matched(Tier::HostPort, 0)
                } else {
                    no(Reason::PortDiffers)
                }
            }
            WebMode::Domain => match registrable_domain(&s.host) {
                // On a port-strict page host (`app.localhost`, `nas.lan`, `corp.test`: they get a
                // registrable domain from the PSL's `*` rule) the ports must match too (§2, §5;
                // audit run 1, C6): any local process can bind another port.
                Some(rd) => {
                    if w.rd.as_deref() != Some(rd.as_str()) {
                        no(Reason::RegistrableDomainDiffers)
                    } else if host_ports_ok {
                        matched(Tier::Domain, 0)
                    } else {
                        no(Reason::PortDiffers)
                    }
                }
                // No registrable domain: exact host, port-strict rule included. Still ranks as domain.
                None => {
                    if !same_host {
                        no(Reason::HostDiffers)
                    } else if host_ports_ok {
                        matched(Tier::Domain, 0)
                    } else {
                        no(Reason::PortDiffers)
                    }
                }
            },
            WebMode::Prefix => {
                if !same_host {
                    return self.sibling_or(&s, w);
                }
                if !host_port_equal(&s, p) {
                    return no(Reason::PortDiffers);
                }
                match &s.query {
                    None => {
                        if path_covers(&s.path, &p.path) {
                            matched(Tier::Prefix, s.path_query_len())
                        } else {
                            no(Reason::PathDiffers)
                        }
                    }
                    Some(q) => {
                        if s.path != p.path {
                            no(Reason::PathDiffers)
                        } else if p.query.as_deref().is_some_and(|pq| {
                            pq == q
                                || pq
                                    .strip_prefix(q.as_str())
                                    .is_some_and(|r| r.starts_with('&'))
                        }) {
                            matched(Tier::Prefix, s.path_query_len())
                        } else {
                            no(Reason::QueryDiffers)
                        }
                    }
                }
            }
            WebMode::Regex | WebMode::Never | WebMode::Unknown(_) => no(Reason::HostDiffers),
        }
    }

    /// Sibling rule (§8 step 2) for an entry whose host differs from the page's. The scheme policy has
    /// already passed; the mode is host, host+port or prefix.
    fn sibling_or(&self, s: &NormUrl, w: &WebCtx) -> (Eval, Reason) {
        let rd_s = registrable_domain(&s.host);
        if rd_s.is_none() || rd_s != w.rd {
            return (Eval::NoMatch, Reason::HostDiffers);
        }
        if w.no_sibling {
            return (Eval::NoMatch, Reason::NoSiblingHost);
        }
        (
            Eval::Sibling {
                stored_host: s.host.to_string(),
            },
            Reason::Sibling,
        )
    }

    /// Whether the item's `allowed_frame_origins` lift `copy_only` for this frame (§7.1, D49).
    fn frame_allowed(item: &ItemUrls, w: &WebCtx) -> bool {
        let Some(top_key) = &w.top_key else {
            return false;
        };
        item.allowed_frame_origins.iter().any(|a| {
            normalise_origin(&a.origin).is_ok_and(|o| o.same_origin(&w.page))
                && normalise_top(&a.top).is_ok_and(|t| t == *top_key)
        })
    }

    /// Evaluates one item. Returns the item outcome with its best entry, the per-entry explanations and
    /// whether the frame is allowed.
    fn eval_item(
        &self,
        item: &ItemUrls,
        ctx: &Resolved<'_>,
    ) -> (ItemOutcome, Vec<EntryExplanation>, bool) {
        let (page_flags, cross_origin, allowed) = match ctx {
            Resolved::Web(w) => (
                w.page_flags,
                w.cross_origin,
                w.cross_origin && Self::frame_allowed(item, w),
            ),
            _ => (Flags::default(), false, false),
        };
        let frame_flags = |is_match: bool| Flags {
            cross_origin_frame: cross_origin,
            // Allowances lift copy_only on a match only, never on a sibling.
            copy_only: cross_origin && !(is_match && allowed),
            ..Flags::default()
        };
        let mut best: Option<(usize, Tier, bool, usize, Flags)> = None;
        let mut sibling: Option<(usize, String)> = None;
        let mut explanations = Vec::with_capacity(item.urls.len());
        for (i, entry) in item.urls.iter().enumerate() {
            let (eval, reason) = self.eval_entry(entry, ctx);
            let outcome = match eval {
                Eval::Match {
                    tier,
                    exact_scheme,
                    prefix_len,
                    flags,
                } => {
                    let flags = flags.union(page_flags).union(frame_flags(true));
                    let better = match &best {
                        None => true,
                        Some((bi, bt, be, bl, bf)) => {
                            let a = (
                                entry_key(tier, exact_scheme, prefix_len),
                                flags.restrictive_count(),
                                i,
                            );
                            let b = (entry_key(*bt, *be, *bl), bf.restrictive_count(), *bi);
                            a < b
                        }
                    };
                    if better {
                        best = Some((i, tier, exact_scheme, prefix_len, flags));
                    }
                    Outcome::Match { tier, flags }
                }
                Eval::Sibling { stored_host } => {
                    if sibling.is_none() {
                        sibling = Some((i, stored_host));
                    }
                    Outcome::Sibling {
                        flags: page_flags.union(frame_flags(false)),
                    }
                }
                Eval::NoMatch => Outcome::NoMatch,
            };
            explanations.push(EntryExplanation {
                entry_index: i,
                outcome,
                reason,
            });
        }
        let outcome = if let Some((i, tier, exact, prefix_len, flags)) = best {
            ItemOutcome::Match {
                entry_index: i,
                tier,
                exact_scheme: exact,
                prefix_len,
                flags,
            }
        } else if let Some((i, stored_host)) = sibling {
            ItemOutcome::Sibling {
                entry_index: i,
                flags: page_flags.union(frame_flags(false)),
                stored_host,
            }
        } else {
            ItemOutcome::NoMatch
        };
        (outcome, explanations, allowed)
    }

    /// Matches every item against a context and ranks the results (url-matching.md §8, §12).
    pub fn match_items(&self, items: &[ItemUrls], ctx: &Context) -> MatchResult {
        let resolved = self.resolve(ctx);
        if let Resolved::Nothing(w) = resolved {
            return MatchResult {
                context_warning: Some(w),
                ..MatchResult::default()
            };
        }
        let mut matches: Vec<(&ItemUrls, Tier, bool, usize, Flags, usize)> = Vec::new();
        let mut siblings: Vec<(&ItemUrls, Flags, usize, String)> = Vec::new();
        for item in items {
            match self.eval_item(item, &resolved).0 {
                ItemOutcome::Match {
                    entry_index,
                    tier,
                    exact_scheme,
                    prefix_len,
                    flags,
                } => matches.push((item, tier, exact_scheme, prefix_len, flags, entry_index)),
                ItemOutcome::Sibling {
                    entry_index,
                    flags,
                    stored_host,
                } => siblings.push((item, flags, entry_index, stored_host)),
                ItemOutcome::NoMatch => {}
            }
        }
        matches.sort_by(|a, b| {
            entry_key(a.1, a.2, a.3)
                .cmp(&entry_key(b.1, b.2, b.3))
                .then_with(|| item_order(a.0, b.0))
        });
        siblings.sort_by(|a, b| item_order(a.0, b.0));
        MatchResult {
            matches: matches
                .into_iter()
                .map(|(item, tier, _, _, flags, entry_index)| ItemMatch {
                    item_id: item.id,
                    tier,
                    flags,
                    entry_index,
                })
                .collect(),
            siblings: siblings
                .into_iter()
                .map(|(item, flags, entry_index, stored_host)| ItemSibling {
                    item_id: item.id,
                    flags,
                    entry_index,
                    stored_host,
                })
                .collect(),
            context_warning: None,
        }
    }

    // SPEC-DEVIATION: url-matching.md §12 sketches `explain(entry, ctx)`; it takes the whole item so the
    // frame allowance (§7.1, item level) and the item's own outcome are explained too. Per-entry reasons
    // are in `ItemExplanation::entries`.
    /// "Why (not) offered" for one item in one context (url-matching.md §12 `explain`, debug UI).
    pub fn explain(&self, item: &ItemUrls, ctx: &Context) -> ItemExplanation {
        let resolved = self.resolve(ctx);
        let (outcome, entries, frame_allowed) = self.eval_item(item, &resolved);
        ItemExplanation {
            outcome: outcome.public(),
            entries,
            context_warning: match resolved {
                Resolved::Nothing(w) => Some(w),
                _ => None,
            },
            frame_allowed,
        }
    }

    /// Editor live preview (url-matching.md §12 `preview`): the entry's outcome on each sample URL,
    /// as a top-level web page.
    pub fn preview(&self, entry: &UrlEntry, sample_urls: &[&str]) -> Vec<(String, Outcome)> {
        let item = ItemUrls {
            id: ItemId::from_bytes([0; 16]),
            title: String::new(),
            last_used: None,
            urls: vec![entry.clone()],
            allowed_frame_origins: Vec::new(),
        };
        sample_urls
            .iter()
            .map(|u| {
                let ctx = self.resolve_web(u, None, false, false);
                ((*u).to_owned(), self.eval_item(&item, &ctx).0.public())
            })
            .collect()
    }
}

enum ItemOutcome {
    Match {
        entry_index: usize,
        tier: Tier,
        exact_scheme: bool,
        prefix_len: usize,
        flags: Flags,
    },
    Sibling {
        entry_index: usize,
        flags: Flags,
        stored_host: String,
    },
    NoMatch,
}

impl ItemOutcome {
    fn public(&self) -> Outcome {
        match self {
            ItemOutcome::Match { tier, flags, .. } => Outcome::Match {
                tier: *tier,
                flags: *flags,
            },
            ItemOutcome::Sibling { flags, .. } => Outcome::Sibling { flags: *flags },
            ItemOutcome::NoMatch => Outcome::NoMatch,
        }
    }
}

/// Android app entry (url-matching.md §5 "Android apps").
fn eval_app(
    package: &str,
    pins: &[[u8; 32]],
    ctx_package: &str,
    signers: &[[u8; 32]],
    lineage: &[[u8; 32]],
) -> (Eval, Reason) {
    if !is_valid_package(package) {
        return (
            Eval::NoMatch,
            Reason::EntryInvalid(EntryError::InvalidPackage),
        );
    }
    if package != ctx_package {
        return (Eval::NoMatch, Reason::PackageDiffers);
    }
    let matched = |unpinned: bool| {
        (
            Eval::Match {
                tier: Tier::Host,
                exact_scheme: true,
                prefix_len: 0,
                flags: Flags {
                    app_unpinned: unpinned,
                    ..Flags::default()
                },
            },
            Reason::Matched,
        )
    };
    if pins.is_empty() {
        return matched(true);
    }
    let ok = match signers {
        [] => return (Eval::NoMatch, Reason::NoSignersSupplied),
        [one] => pins.contains(one) || lineage.iter().any(|l| pins.contains(l)),
        several => several.iter().all(|s| pins.contains(s)),
    };
    if ok {
        matched(false)
    } else {
        (Eval::NoMatch, Reason::SignerNotPinned)
    }
}

/// `host+port` port rule (§5): both at their scheme default are equal (even across the upgrade);
/// otherwise effective ports compare numerically.
fn host_port_equal(s: &NormUrl, p: &NormUrl) -> bool {
    (s.port.is_none() && p.port.is_none()) || s.effective_port() == p.effective_port()
}

/// `prefix` path rule (§5 step 3): `page` starts with `stored` at a segment boundary.
fn path_covers(stored: &str, page: &str) -> bool {
    match page.strip_prefix(stored) {
        None => false,
        Some(rest) => rest.is_empty() || stored.ends_with('/') || rest.starts_with('/'),
    }
}

/// A web domain or iOS domain identifier must be a bare host (optionally with a port), so it cannot
/// smuggle a path, userinfo or another URL into the context we build from it.
fn bare_domain(d: &str) -> Option<&str> {
    if d.is_empty()
        || d.chars()
            .any(|c| matches!(c, '/' | '\\' | '?' | '#' | '@') || c <= ' ' || c == '\u{7f}')
    {
        None
    } else {
        Some(d)
    }
}

/// DC-17 (§7.4): the stored host contains `ss` or `σ` (in its Unicode form).
fn folding_sensitive(s: &NormUrl) -> bool {
    match s.host.as_domain() {
        Some(d) => {
            let (unicode, _) = idna::domain_to_unicode(d);
            unicode.contains("ss") || unicode.contains('σ')
        }
        None => false,
    }
}

/// Ranking keys 4–6 (§8): last use (most recent first, never used last), title (simple case folding),
/// item id.
fn item_order(a: &ItemUrls, b: &ItemUrls) -> Ordering {
    let lu = |i: &ItemUrls| Reverse(i.last_used.map(|t| (1u8, t)).unwrap_or((0, 0)));
    lu(a)
        .cmp(&lu(b))
        .then_with(|| fold_title(&a.title).cmp(fold_title(&b.title)))
        .then_with(|| a.id.cmp(&b.id))
}

fn fold_title(s: &str) -> impl Iterator<Item = char> + '_ {
    s.chars().map(simple_fold)
}

/// Unicode simple case folding (CaseFolding.txt status C + S), approximated as the single-character
/// lower-case mapping plus the characters whose fold differs from their lower case. Used only for
/// ordering titles.
fn simple_fold(c: char) -> char {
    match c {
        'ς' => 'σ',
        'ſ' => 's',
        'ϐ' => 'β',
        'ϑ' => 'θ',
        'ϕ' => 'φ',
        'ϖ' => 'π',
        'ϰ' => 'κ',
        'ϱ' => 'ρ',
        'ϵ' => 'ε',
        'ẛ' => 'ṡ',
        '\u{345}' | '\u{1fbe}' => 'ι',
        'ẞ' => 'ß',
        _ => {
            let mut lower = c.to_lowercase();
            match (lower.next(), lower.next()) {
                (Some(l), None) => l,
                _ => c,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folding() {
        assert_eq!(fold_title("ΣΑΣ").collect::<String>(), "σασ");
        assert_eq!(fold_title("ας").collect::<String>(), "ασ");
        assert_eq!(fold_title("İx").collect::<String>(), "İx");
        assert_eq!(
            fold_title("Zeta").cmp(fold_title("alpha")),
            Ordering::Greater
        );
    }

    #[test]
    fn prefix_paths() {
        assert!(path_covers("/app", "/app"));
        assert!(path_covers("/app", "/app/"));
        assert!(path_covers("/app", "/app/x"));
        assert!(!path_covers("/app", "/application"));
        assert!(!path_covers("/app/", "/app"));
        assert!(path_covers("/", "/anything"));
    }
}
