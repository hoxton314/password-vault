//! Matcher behaviour the shared table does not cover: configuration, explain/preview, validation,
//! lints, and the readings chosen where url-matching.md is silent (each noted in the Phase 1 report).

use pvault_core::encoding::ItemId;
use pvault_core::matcher::{
    AllowedFrameOrigin, Context, ContextWarning, EntryError, IosServiceKind, ItemUrls, Lint,
    Matcher, MatcherConfig, NormError, Outcome, Reason, RegexError, Tier, TrustedBrowser, UrlEntry,
    WebMode, lint_regex, normalise, validate_allowed_frame_origin, validate_entry,
};

fn item(urls: Vec<UrlEntry>) -> ItemUrls {
    ItemUrls {
        id: ItemId::from_bytes([1; 16]),
        title: "t".into(),
        last_used: None,
        urls,
        allowed_frame_origins: Vec::new(),
    }
}

fn web(url: &str) -> Context {
    Context::Web {
        url: url.into(),
        top_url: None,
    }
}

fn host(v: &str) -> UrlEntry {
    UrlEntry::web(v, WebMode::Host)
}

fn outcome(m: &Matcher, i: &ItemUrls, ctx: &Context) -> Outcome {
    m.explain(i, ctx).outcome
}

#[test]
fn bundled_matcher_works_and_trusts_no_browser_yet() {
    let m = Matcher::default();
    let i = item(vec![host("https://example.com")]);
    assert!(matches!(
        outcome(&m, &i, &web("https://example.com/x")),
        Outcome::Match {
            tier: Tier::Host,
            ..
        }
    ));
    // The bundled trusted-browser list is empty in Phase 1, so any reported web domain is DC-9.
    let r = m.match_items(
        std::slice::from_ref(&i),
        &Context::Android {
            package: "com.android.chrome".into(),
            signers: vec![[7; 32]],
            lineage: vec![],
            web_domain: Some("example.com".into()),
            web_scheme: Some("https".into()),
            in_webview: false,
        },
    );
    assert!(r.matches.is_empty() && r.siblings.is_empty());
    assert_eq!(
        r.context_warning,
        Some(ContextWarning::WebContentInApp {
            package: "com.android.chrome".into(),
            claimed_domain: Some("example.com".into()),
        })
    );
}

#[test]
fn bundled_no_sibling_list_applies() {
    let m = Matcher::default();
    let i = item(vec![host("https://accounts.google.com")]);
    assert_eq!(
        outcome(&m, &i, &web("https://docs.google.com/forms/x")),
        Outcome::NoMatch
    );
    assert!(matches!(
        outcome(&m, &i, &web("https://mail.google.com/")),
        Outcome::Sibling { .. }
    ));
    // Account entries add to the bundled list.
    let m = Matcher::new(MatcherConfig::bundled().with_account_no_sibling_hosts(["*.example.org"]));
    let i = item(vec![host("https://git.example.org")]);
    assert_eq!(
        outcome(&m, &i, &web("https://drive.example.org/")),
        Outcome::NoMatch
    );
    assert_eq!(
        m.explain(&i, &web("https://drive.example.org/")).entries[0].reason,
        Reason::NoSiblingHost
    );
}

#[test]
fn idna_folding_sources_get_copy_only() {
    let m = Matcher::new(MatcherConfig {
        ios_folds_idna_deviations: true,
        trusted_browsers: vec![TrustedBrowser {
            package: "com.example.browser".into(),
            cert_sha256: vec![[0xcc; 32]],
            folds_idna_deviations: true,
        }],
        ..MatcherConfig::default()
    });
    let ios = |d: &str| Context::IosService {
        kind: IosServiceKind::Domain,
        identifier: d.into(),
    };
    let i = item(vec![host("https://fass.example")]);
    let Outcome::Match { flags, .. } = outcome(&m, &i, &ios("fass.example")) else {
        panic!("expected a match")
    };
    assert!(flags.copy_only && flags.non_unique_host);
    let i = item(vec![host("https://xn--4xa.example")]); // σ.example
    let Outcome::Match { flags, .. } = outcome(&m, &i, &ios("xn--4xa.example")) else {
        panic!("expected a match")
    };
    assert!(flags.copy_only);
    let i = item(vec![host("https://example.com")]);
    let Outcome::Match { flags, .. } = outcome(&m, &i, &ios("example.com")) else {
        panic!("expected a match")
    };
    assert!(flags.is_empty());
    let android = Context::Android {
        package: "com.example.browser".into(),
        signers: vec![[0xcc; 32]],
        lineage: vec![],
        web_domain: Some("business.example.com".into()),
        web_scheme: Some("https".into()),
        in_webview: false,
    };
    let i = item(vec![host("https://business.example.com")]);
    let Outcome::Match { flags, .. } = outcome(&m, &i, &android) else {
        panic!("expected a match")
    };
    assert!(flags.copy_only && flags.possibly_framed);
}

#[test]
fn android_edge_readings() {
    let m = Matcher::new(MatcherConfig {
        trusted_browsers: vec![TrustedBrowser {
            package: "com.example.browser".into(),
            cert_sha256: vec![[0xcc; 32]],
            folds_idna_deviations: false,
        }],
        ..MatcherConfig::default()
    });
    let app = UrlEntry::AndroidApp {
        package: "com.example.browser".into(),
        cert_sha256: vec![],
    };
    let ctx = |web_domain: Option<&str>, in_webview: bool| Context::Android {
        package: "com.example.browser".into(),
        signers: vec![[0xcc; 32]],
        lineage: vec![],
        web_domain: web_domain.map(String::from),
        web_scheme: Some("https".into()),
        in_webview,
    };
    // A trusted browser's own UI is an app context.
    let i = item(vec![app]);
    assert!(matches!(
        outcome(&m, &i, &ctx(None, false)),
        Outcome::Match { .. }
    ));
    // A trusted browser WebView with no domain: nothing.
    assert_eq!(outcome(&m, &i, &ctx(None, true)), Outcome::NoMatch);
    // A reported domain that smuggles a path or userinfo is not matchable.
    let i = item(vec![host("https://example.com")]);
    for bad in [
        "evil.test/@example.com",
        "example.com@evil.test",
        "evil.test#example.com",
    ] {
        let r = m.match_items(std::slice::from_ref(&i), &ctx(Some(bad), false));
        assert!(r.matches.is_empty(), "{bad}");
        assert!(matches!(
            r.context_warning,
            Some(ContextWarning::PageNotMatchable(_))
        ));
    }
    // A scheme other than http(s) is not matchable.
    let r = m.match_items(
        std::slice::from_ref(&i),
        &Context::Android {
            package: "com.example.browser".into(),
            signers: vec![[0xcc; 32]],
            lineage: vec![],
            web_domain: Some("example.com".into()),
            web_scheme: Some("javascript".into()),
            in_webview: false,
        },
    );
    assert!(r.matches.is_empty());
}

#[test]
fn port_strict_host_compares_effective_ports_even_on_upgrade() {
    // Reading of §5 `host` on a port-strict host: effective ports must be equal, so the http→https
    // upgrade (80 vs 443) does not match there. host+port and prefix keep their own rule.
    let m = Matcher::default();
    let i = item(vec![host("http://nas")]);
    assert_eq!(outcome(&m, &i, &web("https://nas/")), Outcome::NoMatch);
    let i = item(vec![UrlEntry::web("http://nas", WebMode::HostPort)]);
    assert!(matches!(
        outcome(&m, &i, &web("https://nas/")),
        Outcome::Match { .. }
    ));
}

#[test]
fn scheme_less_host_port_is_read_as_a_scheme() {
    // §4 step 2, literally: "example.com:8080" starts with a valid WHATWG scheme ("example.com"), so no
    // https:// is prepended and the scheme gate rejects it.
    assert_eq!(
        normalise("example.com:8080", true),
        Err(NormError::SchemeNotAllowed("example.com".into()))
    );
    assert!(normalise("example.com/login", true).is_ok());
}

#[test]
fn frame_allowance_never_lifts_copy_only_on_a_sibling() {
    let m = Matcher::default();
    let mut i = item(vec![host("https://git.example.com")]);
    i.allowed_frame_origins = vec![AllowedFrameOrigin {
        origin: "https://drive.example.com".into(),
        top: "example.org".into(),
    }];
    let ctx = Context::Web {
        url: "https://drive.example.com/".into(),
        top_url: Some("https://www.example.org/".into()),
    };
    let e = m.explain(&i, &ctx);
    assert!(e.frame_allowed);
    let Outcome::Sibling { flags } = e.outcome else {
        panic!("expected a sibling")
    };
    assert!(flags.cross_origin_frame && flags.copy_only);
}

/// Security review 2026-11-12 (§7.1 with D39): an allowance never lifts `copy_only` inside a plain-http
/// top page on a public host; https, loopback and port-strict (LAN) top pages keep it.
#[test]
fn frame_allowance_needs_a_secure_top_page() {
    let m = Matcher::default();
    let framed = |frame: &str, top: &str, allow_top: &str| {
        let mut i = item(vec![host(frame)]);
        i.allowed_frame_origins = vec![AllowedFrameOrigin {
            origin: frame.into(),
            top: allow_top.into(),
        }];
        let e = m.explain(
            &i,
            &Context::Web {
                url: format!("{frame}/login"),
                top_url: Some(top.into()),
            },
        );
        let Outcome::Match { flags, .. } = e.outcome else {
            panic!("expected a match for {frame} in {top}")
        };
        assert!(flags.cross_origin_frame, "{top}");
        assert_eq!(flags.copy_only, !e.frame_allowed, "{top}");
        e.frame_allowed
    };
    let f = "https://login.example.net";
    assert!(framed(f, "https://www.example.com/", "example.com"));
    assert!(!framed(f, "http://www.example.com/", "example.com"));
    assert!(!framed(f, "http://example.com:8080/", "example.com"));
    assert!(framed(f, "http://localhost:3000/", "localhost"));
    assert!(framed(f, "http://127.0.0.1/", "127.0.0.1"));
    assert!(framed(f, "http://192.168.1.20/", "192.168.1.20"));
    assert!(framed(f, "http://nas/", "nas"));
    assert!(framed(f, "http://printer.home.arpa/", "printer.home.arpa"));
}

/// Security review 2026-11-12 (§7.4): a regex entry has no stored host to inspect for `ss` / `σ`, so
/// every regex match from a source that folds IDNA deviations is copy-only.
#[test]
fn regex_matches_from_folding_sources_are_copy_only() {
    let ios = |folds: bool| {
        Matcher::new(MatcherConfig {
            ios_folds_idna_deviations: folds,
            ..MatcherConfig::default()
        })
    };
    let ctx = Context::IosService {
        kind: IosServiceKind::Url,
        identifier: "https://shop.example.com/".into(),
    };
    let i = item(vec![UrlEntry::web(
        r"^https://shop\.example\.com/",
        WebMode::Regex,
    )]);
    let Outcome::Match { tier, flags, .. } = outcome(&ios(true), &i, &ctx) else {
        panic!("expected a match")
    };
    assert_eq!(tier, Tier::Regex);
    assert!(flags.copy_only);
    let Outcome::Match { flags, .. } = outcome(&ios(false), &i, &ctx) else {
        panic!("expected a match")
    };
    assert!(!flags.copy_only);
}

#[test]
fn malformed_frame_allowance_is_inert() {
    let m = Matcher::default();
    let ctx = Context::Web {
        url: "https://login.example.net/".into(),
        top_url: Some("https://www.example.com/".into()),
    };
    for (origin, top) in [
        ("https://login.example.net/path", "example.com"),
        ("ftp://login.example.net", "example.com"),
        ("https://user@login.example.net", "example.com"),
        ("https://login.example.net", "example.com/x"),
        ("https://login.example.net", "www.example.com"),
    ] {
        let mut i = item(vec![host("https://login.example.net")]);
        i.allowed_frame_origins = vec![AllowedFrameOrigin {
            origin: origin.into(),
            top: top.into(),
        }];
        let Outcome::Match { flags, .. } = outcome(&m, &i, &ctx) else {
            panic!("expected a match")
        };
        assert!(flags.copy_only, "{origin} {top}");
    }
    assert!(
        validate_allowed_frame_origin(&AllowedFrameOrigin {
            origin: "https://login.example.net:443".into(),
            top: "Example.COM".into()
        })
        .is_ok()
    );
}

#[test]
fn explain_reasons() {
    let m = Matcher::default();
    let i = item(vec![
        host("https://example.com"),
        UrlEntry::web("https://example.com", WebMode::Never),
        UrlEntry::web("https://example.com", WebMode::from_wire("exclude")),
        UrlEntry::web(".*", WebMode::Regex),
        UrlEntry::AndroidApp {
            package: "com.example.app".into(),
            cert_sha256: vec![],
        },
    ]);
    let e = m.explain(&i, &web("http://example.com/"));
    let reasons: Vec<_> = e.entries.iter().map(|x| x.reason.clone()).collect();
    assert_eq!(
        reasons,
        vec![
            Reason::SchemeDowngrade,
            Reason::Never,
            Reason::EntryInvalid(EntryError::UnknownMode("exclude".into())),
            Reason::EntryInvalid(EntryError::Regex(RegexError::MatchesEverySite)),
            Reason::WrongContextKind,
        ]
    );
    assert_eq!(e.outcome, Outcome::NoMatch);
    let e = m.explain(&i, &web("about:blank"));
    assert!(matches!(
        e.context_warning,
        Some(ContextWarning::PageNotMatchable(_))
    ));
}

#[test]
fn preview_shows_where_a_rule_applies() {
    let m = Matcher::default();
    let rule = UrlEntry::web(r"https://login.example.com/.*", WebMode::Regex);
    let p = m.preview(
        &rule,
        &[
            "https://login.example.com/x",
            "https://login-example.com/x",
            "https://canary.invalid/",
            "not a url",
        ],
    );
    let kinds: Vec<bool> = p
        .iter()
        .map(|(_, o)| matches!(o, Outcome::Match { .. }))
        .collect();
    assert_eq!(kinds, vec![true, true, false, false]);
    assert_eq!(
        lint_regex(r"https://login.example.com/.*"),
        vec![Lint::UnescapedDotInHost]
    );
}

#[test]
fn validation() {
    assert!(validate_entry(&host("example.com")).is_ok());
    assert!(matches!(
        validate_entry(&host("ftp://example.com")),
        Err(EntryError::Url(NormError::SchemeNotAllowed(_)))
    ));
    assert!(matches!(
        validate_entry(&UrlEntry::web("https://(", WebMode::Regex)),
        Err(EntryError::Regex(RegexError::Syntax(_)))
    ));
    assert_eq!(
        validate_entry(&UrlEntry::AndroidApp {
            package: "app".into(),
            cert_sha256: vec![]
        }),
        Err(EntryError::InvalidPackage)
    );
    assert_eq!(
        normalise(
            &format!("https://example.com/{}", "a".repeat(8 * 1024)),
            true
        ),
        Err(NormError::TooLong)
    );
    assert!(
        normalise(
            &format!("https://example.com/{}", "a".repeat(8 * 1024)),
            false
        )
        .is_ok()
    );
    assert_eq!(
        normalise(
            &format!("https://example.com/{}", "a".repeat(64 * 1024)),
            false
        ),
        Err(NormError::TooLong)
    );
}

#[test]
fn ranking_prefers_unflagged_entry_within_an_item() {
    let m = Matcher::default();
    // Two app entries for one package: the pinned one wins over the unpinned one.
    let i = item(vec![
        UrlEntry::AndroidApp {
            package: "com.example.app".into(),
            cert_sha256: vec![],
        },
        UrlEntry::AndroidApp {
            package: "com.example.app".into(),
            cert_sha256: vec![[0xaa; 32]],
        },
    ]);
    let r = m.match_items(
        std::slice::from_ref(&i),
        &Context::Android {
            package: "com.example.app".into(),
            signers: vec![[0xaa; 32]],
            lineage: vec![],
            web_domain: None,
            web_scheme: None,
            in_webview: false,
        },
    );
    assert_eq!(r.matches.len(), 1);
    assert_eq!(r.matches[0].entry_index, 1);
    assert!(r.matches[0].flags.is_empty());
}
