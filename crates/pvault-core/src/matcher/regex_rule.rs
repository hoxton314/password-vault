//! `regex` match mode (url-matching.md §6): compilation limits, anchoring, canary check, lints.

use regex::{Regex, RegexBuilder};

/// Longest pattern accepted, in bytes (url-matching.md §6).
pub const MAX_PATTERN_LEN: usize = 1024;
/// `RegexBuilder::size_limit` and `dfa_size_limit` (url-matching.md §6): 1 MiB each.
pub const SIZE_LIMIT: usize = 1 << 20;
/// `RegexBuilder::nest_limit` (url-matching.md §6).
pub const NEST_LIMIT: u32 = 64;

/// The fixed canary URLs (url-matching.md §6). A pattern that fully matches any of them is rejected
/// as "matches every site".
pub const CANARY_URLS: [&str; 3] = [
    "https://canary.invalid/",
    "http://canary.invalid/",
    "https://canary.invalid/x?y=z",
];

/// Why a regex pattern is invalid; the entry is then inert (url-matching.md §6).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RegexError {
    /// Over 1024 bytes.
    #[error("pattern is longer than 1024 bytes")]
    TooLong,
    /// Contains a non-ASCII character; use the punycode (A-label) form of the host.
    #[error("pattern contains non-ASCII characters; use the punycode form of the host")]
    NonAscii,
    /// The `regex` crate rejected it (syntax, backreference, look-around, nesting too deep).
    #[error("invalid pattern: {0}")]
    Syntax(String),
    /// The compiled program exceeds the size limit.
    #[error("pattern is too large once compiled")]
    TooBig,
    /// It fully matches one of the canary URLs, so it would match every site.
    #[error("pattern matches every site")]
    MatchesEverySite,
}

impl RegexError {
    /// Stable snake_case code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::TooLong => "regex_too_long",
            Self::NonAscii => "regex_non_ascii",
            Self::Syntax(_) => "regex_syntax",
            Self::TooBig => "regex_too_big",
            Self::MatchesEverySite => "regex_matches_every_site",
        }
    }
}

fn build(pattern: &str) -> Result<Regex, RegexError> {
    RegexBuilder::new(pattern)
        .size_limit(SIZE_LIMIT)
        .dfa_size_limit(SIZE_LIMIT)
        .nest_limit(NEST_LIMIT)
        .build()
        .map_err(|e| match e {
            regex::Error::CompiledTooBig(_) => RegexError::TooBig,
            regex::Error::Syntax(msg) => RegexError::Syntax(msg),
            other => RegexError::Syntax(other.to_string()),
        })
}

/// Compiles a stored pattern with the url-matching.md §6 rules: length and ASCII checks, limits, full
/// anchoring with `\A(?:…)\z`, and the canary check.
pub fn compile(pattern: &str) -> Result<Regex, RegexError> {
    if pattern.len() > MAX_PATTERN_LEN {
        return Err(RegexError::TooLong);
    }
    if !pattern.is_ascii() {
        return Err(RegexError::NonAscii);
    }
    // The pattern must be a complete regex on its own. Without this, an unbalanced `)` could close the
    // anchoring group early (`x)|(?:.*`) and leave an unanchored alternative.
    build(pattern)?;
    let anchored = build(&format!(r"\A(?:{pattern})\z"))?;
    if CANARY_URLS.iter().any(|c| anchored.is_match(c)) {
        return Err(RegexError::MatchesEverySite);
    }
    Ok(anchored)
}

/// An editor warning about a pattern that compiles but is probably broader than intended
/// (url-matching.md §6 "Lints"). Warnings, not errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Lint {
    /// The pattern does not start with a literal `https://`, so it may match http pages.
    NotHttpsLiteral,
    /// An unescaped `.` before the first `/` after the scheme: `login.example.com` also matches
    /// `login-example.com`.
    UnescapedDotInHost,
    /// No literal `/` after the host: `example\.com.*` also matches `example.com.evil.test`.
    NoSlashAfterHost,
    /// `.*` or `[^/]*` (or a similar wildcard) inside the authority.
    WildcardInHost,
}

/// Lints a regex pattern (url-matching.md §6). A heuristic scan of the pattern text; it never changes
/// what matches.
pub fn lint_regex(pattern: &str) -> Vec<Lint> {
    let mut lints = Vec::new();
    // Strip leading inline flags such as `(?i)` for the prefix check.
    let mut body = pattern;
    while let Some(rest) = body.strip_prefix("(?") {
        match rest.find(')') {
            Some(end)
                if rest[..end]
                    .chars()
                    .all(|c| c.is_ascii_alphabetic() || c == '-') =>
            {
                body = &rest[end + 1..];
            }
            _ => break,
        }
    }
    if !body.starts_with("https://") {
        lints.push(Lint::NotHttpsLiteral);
    }
    // The authority: from after the first "://" (or the start) to the first unescaped, unbracketed `/`.
    let start = body.find("://").map_or(0, |i| i + 3);
    let auth_bytes = body.as_bytes();
    let mut i = start;
    let mut in_class = false;
    let mut found_slash = false;
    let mut dot = false;
    let mut wildcard = false;
    while i < auth_bytes.len() {
        let c = auth_bytes[i];
        if c == b'\\' {
            i += 2;
            continue;
        }
        if in_class {
            if c == b']' {
                in_class = false;
                // A class followed by a repetition is a wildcard over several characters.
                if matches!(auth_bytes.get(i + 1), Some(b'*' | b'+' | b'{')) {
                    wildcard = true;
                }
            }
            i += 1;
            continue;
        }
        match c {
            b'[' => in_class = true,
            b'/' => {
                found_slash = true;
                break;
            }
            b'.' => {
                if matches!(auth_bytes.get(i + 1), Some(b'*' | b'+' | b'{')) {
                    wildcard = true;
                } else {
                    dot = true;
                }
            }
            _ => {}
        }
        i += 1;
    }
    if dot {
        lints.push(Lint::UnescapedDotInHost);
    }
    if !found_slash {
        lints.push(Lint::NoSlashAfterHost);
    }
    if wildcard {
        lints.push(Lint::WildcardInHost);
    }
    lints
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anchoring_cannot_be_escaped() {
        // Unbalanced parenthesis that would close the anchoring group.
        assert!(matches!(
            compile(r"https://example\.com/)|(?:evil\.test/.*"),
            Err(RegexError::Syntax(_))
        ));
        let r = compile(r"(?m)https://example\.com/x$").unwrap();
        assert!(r.is_match("https://example.com/x"));
        assert!(!r.is_match("https://example.com/x\nhttps://evil.test/"));
        // A verbose-mode comment swallowing the closing group fails to compile instead of unanchoring.
        assert!(compile(r"(?x)https://example\.com/ #").is_err());
    }

    #[test]
    fn limits() {
        assert_eq!(compile(&"a".repeat(1025)).err(), Some(RegexError::TooLong));
        assert_eq!(compile("https://bücher").err(), Some(RegexError::NonAscii));
        assert_eq!(compile(".*").err(), Some(RegexError::MatchesEverySite));
        assert_eq!(
            compile("https?://.*").err(),
            Some(RegexError::MatchesEverySite)
        );
        assert_eq!(
            compile("(?:(?:a{100}){100}){100}").err(),
            Some(RegexError::TooBig)
        );
        assert!(matches!(compile(r"(a)\1"), Err(RegexError::Syntax(_))));
        let deep = format!("{}a{}", "(".repeat(70), ")".repeat(70));
        assert!(matches!(compile(&deep), Err(RegexError::Syntax(_))));
    }

    #[test]
    fn lints() {
        assert_eq!(
            lint_regex(r"https://login.example.com/.*"),
            vec![Lint::UnescapedDotInHost]
        );
        assert_eq!(
            lint_regex(r"https://example\.com.*"),
            vec![Lint::NoSlashAfterHost, Lint::WildcardInHost]
        );
        assert_eq!(lint_regex(r"https://example\.com/.*"), vec![]);
        assert_eq!(lint_regex(r"(?i)https://example\.com/.*"), vec![]);
        assert_eq!(
            lint_regex(r"https?://example\.com/.*"),
            vec![Lint::NotHttpsLiteral]
        );
        assert_eq!(
            lint_regex(r"https://[^/]*\.example\.com/"),
            vec![Lint::WildcardInHost]
        );
    }
}
