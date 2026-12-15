//! URL normalisation and matching (url-matching.md, D7, D39, D49). The matcher decides which logins a
//! client offers for a web page, an Android app or an iOS service identifier. It is the phishing
//! defence, so every rule fails closed: when in doubt, `NoMatch`.
//!
//! Interface (url-matching.md §12):
//!
//! - [`normalise`] (§4), [`validate_entry`], [`lint_regex`] (§6): free functions for the editor.
//! - [`Matcher`]: holds the configuration (trusted Android browsers, no-sibling list, IDNA folding
//!   flags) and a per-session regex cache; [`Matcher::match_items`] ranks items for a [`Context`]
//!   (§7, §8), [`Matcher::preview`] and [`Matcher::explain`] serve the editor and debug UI.
//!
//! Input types ([`UrlEntry`], [`AllowedFrameOrigin`], [`ItemUrls`]) mirror url-matching.md §3; the
//! model module maps its stored types onto them.
//!
//! # Embedded data (`src/matcher/data/`)
//!
//! - `public_suffix_list.dat`: the Public Suffix List (MPL-2.0, header kept), with provenance in
//!   `PSL-VERSION` (source URL, upstream version and commit, SHA-256). Parsed once on first use (§9).
//! - `no_sibling_hosts.txt`: bundled no-sibling list (§8, DC-16).
//! - `trusted_android_browsers.txt`: bundled trusted-browser list (§7.2); empty until Phase 8.
//!
//! **Refreshing the PSL** (§9: its own PR, at least once per release and every 6 months): download
//! `https://publicsuffix.org/list/public_suffix_list.dat` (the only URL upstream supports) into
//! `data/public_suffix_list.dat` unmodified; copy its `// VERSION:` and `// COMMIT:` header lines into
//! `PSL-VERSION` (`list_version`, `repo_head_commit`), with the date fetched and the file's SHA-256;
//! run `cargo test -p pvault-core` (the URL table must not change; if a case changes, stop and ask);
//! show the diff of added and removed private-section suffixes in the PR. The unit test
//! `psl::tests::embedded_list_parses_and_is_recorded` checks that `PSL-VERSION` names the version in
//! the file's header.

mod config;
mod engine;
mod entry;
mod normalise;
mod psl;
mod regex_rule;
pub mod view;

pub use config::{
    BUNDLED_NO_SIBLING_HOSTS, BUNDLED_TRUSTED_BROWSERS, MatcherConfig, TrustedBrowser,
    is_valid_no_sibling_entry, parse_trusted_browsers,
};
pub use engine::{
    Context, ContextWarning, EntryExplanation, Flags, IosServiceKind, ItemExplanation, ItemMatch,
    ItemSibling, MatchResult, Matcher, Outcome, Reason, Tier,
};
pub use entry::{
    AllowedFrameOrigin, CertDigestError, EntryError, ItemUrls, UrlEntry, WebMode, is_valid_package,
    parse_cert_sha256, validate_allowed_frame_origin, validate_entry,
};
pub(crate) use normalise::strip_stored_userinfo;
pub use normalise::{
    Host, MAX_PAGE_LEN, MAX_STORED_LEN, NormError, NormUrl, Scheme, normalise, normalise_origin,
    normalise_top,
};
pub use psl::{HostClass, PSL_DAT, PSL_VERSION, classify, registrable_domain};
pub use regex_rule::{
    CANARY_URLS, Lint, MAX_PATTERN_LEN, NEST_LIMIT, RegexError, SIZE_LIMIT, lint_regex,
};
