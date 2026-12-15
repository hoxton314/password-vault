//! URL normalisation (url-matching.md §4) and the scheme gate.

use core::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

/// Longest stored value accepted (url-matching.md §4 step 1): 8 KiB.
pub const MAX_STORED_LEN: usize = 8 * 1024;
/// Longest page URL accepted (url-matching.md §4 step 1): 64 KiB.
pub const MAX_PAGE_LEN: usize = 64 * 1024;

/// Why a value or page URL could not be normalised (url-matching.md §4). A stored entry that fails is
/// inert; a page that fails matches nothing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NormError {
    /// Over 8 KiB (stored value) or 64 KiB (page URL), step 1.
    #[error("URL is too long")]
    TooLong,
    /// The WHATWG parser rejected the input (step 3): bad host, bad port, forbidden code point, IDNA
    /// failure, IPv6 zone id, and so on.
    #[error("not a valid URL: {0}")]
    Unparseable(url::ParseError),
    /// The scheme is not `http` or `https` (step 4). Carries the lower-cased scheme.
    #[error("scheme {0:?} is not http or https")]
    SchemeNotAllowed(String),
    /// No host, or an empty one (step 5).
    #[error("URL has no host")]
    NoHost,
    /// After removing one trailing dot the host is empty or still has an empty label (step 6).
    #[error("host has an empty label")]
    EmptyLabel,
    /// A frame origin or top domain (url-matching.md §3) has a part an origin may not have: a path,
    /// query, fragment or userinfo, or a `top` that is not a bare host.
    #[error("not a bare origin or host")]
    NotAnOrigin,
}

impl NormError {
    /// Stable snake_case code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::TooLong => "url_too_long",
            Self::Unparseable(_) => "url_unparseable",
            Self::SchemeNotAllowed(_) => "scheme_not_allowed",
            Self::NoHost => "no_host",
            Self::EmptyLabel => "empty_label",
            Self::NotAnOrigin => "not_an_origin",
        }
    }
}

/// The two schemes that pass the scheme gate (url-matching.md §4 step 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scheme {
    /// `http`, default port 80.
    Http,
    /// `https`, default port 443.
    Https,
}

impl Scheme {
    /// The scheme's default port.
    pub const fn default_port(self) -> u16 {
        match self {
            Scheme::Http => 80,
            Scheme::Https => 443,
        }
    }

    /// `"http"` or `"https"`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Scheme::Http => "http",
            Scheme::Https => "https",
        }
    }
}

/// A normalised host (url-matching.md §4 output): lower-case A-labels without a trailing dot, or an
/// IP address.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Host {
    /// A domain name in A-label form, lower case, no trailing dot.
    Domain(String),
    /// An IPv4 address (every WHATWG form canonicalised).
    V4([u8; 4]),
    /// An IPv6 address, as eight 16-bit pieces.
    V6([u16; 8]),
}

impl Host {
    /// True for an IP literal.
    pub const fn is_ip(&self) -> bool {
        matches!(self, Host::V4(_) | Host::V6(_))
    }

    /// The domain, if this is one.
    pub fn as_domain(&self) -> Option<&str> {
        match self {
            Host::Domain(d) => Some(d),
            _ => None,
        }
    }
}

impl fmt::Display for Host {
    /// WHATWG host serialisation: the domain, dotted IPv4, or bracketed RFC 5952 IPv6.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Host::Domain(d) => f.write_str(d),
            Host::V4(o) => write!(f, "{}", Ipv4Addr::from(*o)),
            Host::V6(p) => {
                // WHATWG IPv6 serializer: the first longest run of two or more zero pieces becomes
                // "::"; pieces are lower-case hex without leading zeros; no dotted-quad tail.
                let (mut best_start, mut best_len) = (usize::MAX, 1usize);
                let mut i = 0;
                while i < 8 {
                    if p[i] == 0 {
                        let start = i;
                        while i < 8 && p[i] == 0 {
                            i += 1;
                        }
                        if i - start > best_len {
                            best_start = start;
                            best_len = i - start;
                        }
                    } else {
                        i += 1;
                    }
                }
                f.write_str("[")?;
                let mut i = 0;
                let mut first = true;
                while i < 8 {
                    if i == best_start {
                        f.write_str("::")?;
                        i += best_len;
                        first = true;
                        continue;
                    }
                    if !first {
                        f.write_str(":")?;
                    }
                    write!(f, "{:x}", p[i])?;
                    first = false;
                    i += 1;
                }
                f.write_str("]")
            }
        }
    }
}

/// A normalised URL (url-matching.md §4): scheme, host, port, path, query. No userinfo, no fragment;
/// path and query have the step 9 percent-encoding normalisation applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormUrl {
    /// `http` or `https`.
    pub scheme: Scheme,
    /// The host.
    pub host: Host,
    /// The explicit port, `None` when it equals the scheme's default.
    pub port: Option<u16>,
    /// The path, starting with `/`.
    pub path: String,
    /// The query without `?`; `Some("")` for a bare `?`.
    pub query: Option<String>,
}

impl NormUrl {
    /// The explicit port or the scheme's default.
    pub fn effective_port(&self) -> u16 {
        self.port.unwrap_or(self.scheme.default_port())
    }

    /// The canonical string `scheme://host[:port]path[?query]`, the regex subject (§6) and the
    /// editor's display form.
    pub fn canonical(&self) -> String {
        let mut s = format!("{}://{}", self.scheme.as_str(), self.host);
        if let Some(p) = self.port {
            s.push(':');
            s.push_str(&p.to_string());
        }
        s.push_str(&self.path);
        if let Some(q) = &self.query {
            s.push('?');
            s.push_str(q);
        }
        s
    }

    /// The WHATWG serialized origin `scheme://host[:port]` (default port omitted).
    pub fn origin_string(&self) -> String {
        let mut s = format!("{}://{}", self.scheme.as_str(), self.host);
        if let Some(p) = self.port {
            s.push(':');
            s.push_str(&p.to_string());
        }
        s
    }

    /// Same origin: scheme, host and effective port equal (url-matching.md §7.1).
    pub fn same_origin(&self, other: &NormUrl) -> bool {
        self.scheme == other.scheme
            && self.host == other.host
            && self.effective_port() == other.effective_port()
    }

    /// Length of the normalised `path[?query]`, the prefix ranking key (url-matching.md §8 key 3).
    pub(crate) fn path_query_len(&self) -> usize {
        self.path.len() + self.query.as_ref().map_or(0, |q| q.len() + 1)
    }
}

/// Normalises a stored value (`is_stored = true`: 8 KiB limit and `https://` defaulting) or a page URL
/// (`is_stored = false`: 64 KiB limit, no defaulting), url-matching.md §4 steps 1–9.
pub fn normalise(value: &str, is_stored: bool) -> Result<NormUrl, NormError> {
    let limit = if is_stored {
        MAX_STORED_LEN
    } else {
        MAX_PAGE_LEN
    };
    if value.len() > limit {
        return Err(NormError::TooLong);
    }
    let parsed = if is_stored && !has_scheme(value) {
        url::Url::parse(&format!("https://{value}"))
    } else {
        url::Url::parse(value)
    }
    .map_err(NormError::Unparseable)?;
    from_parsed(&parsed)
}

/// A stored URL value with its userinfo removed (`https://user:pw@host/x` → `https://host/x`), read as
/// [`normalise`] reads a stored value (scheme-less = `https://`) and re-serialised by the same WHATWG
/// parser. `None` when the value has no userinfo or doesn't parse. The matcher ignores userinfo
/// (§4 step 7); this is for callers that store a value, so that a password in a URL isn't kept in the
/// overview (the importer, rotation-agent.md §1.5).
pub(crate) fn strip_stored_userinfo(value: &str) -> Option<String> {
    if value.len() > MAX_STORED_LEN {
        return None;
    }
    let mut u = if has_scheme(value) {
        url::Url::parse(value)
    } else {
        url::Url::parse(&format!("https://{value}"))
    }
    .ok()?;
    if u.username().is_empty() && u.password().is_none() {
        return None;
    }
    u.set_username("").ok()?;
    u.set_password(None).ok()?;
    Some(u.into())
}

/// Normalises an `allowed_frame_origins` element's `origin` (url-matching.md §3): an http(s) URL with
/// no userinfo, no path other than `/`, no query and no fragment. No scheme defaulting.
pub fn normalise_origin(value: &str) -> Result<NormUrl, NormError> {
    if value.len() > MAX_STORED_LEN {
        return Err(NormError::TooLong);
    }
    let parsed = url::Url::parse(value).map_err(NormError::Unparseable)?;
    let n = from_parsed(&parsed)?;
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some()
        || n.query.is_some()
        || n.path != "/"
    {
        return Err(NormError::NotAnOrigin);
    }
    Ok(n)
}

/// Normalises an `allowed_frame_origins` element's `top` (url-matching.md §3): a bare host (a
/// registrable domain, or an exact host when the top page has none), returned in its WHATWG
/// serialisation. A port, path, query, fragment or userinfo makes it invalid.
pub fn normalise_top(value: &str) -> Result<String, NormError> {
    if value.len() > MAX_STORED_LEN {
        return Err(NormError::TooLong);
    }
    if value.is_empty()
        || value
            .chars()
            .any(|c| matches!(c, '/' | '\\' | '?' | '#' | '@') || c <= ' ')
    {
        return Err(NormError::NotAnOrigin);
    }
    // A colon is only allowed inside an IPv6 literal.
    if value.contains(':') && !(value.starts_with('[') && value.ends_with(']')) {
        return Err(NormError::NotAnOrigin);
    }
    let n = normalise(&format!("https://{value}/"), false)?;
    Ok(n.host.to_string())
}

/// WHATWG "scheme start" check (url-matching.md §4 step 2): after stripping leading C0 controls and
/// spaces and removing tabs and newlines, does the input begin with `ALPHA *(ALPHA / DIGIT / + / - / .)`
/// followed by `:`?
fn has_scheme(value: &str) -> bool {
    let mut chars = value
        .trim_start_matches(|c: char| c <= '\u{20}')
        .chars()
        .filter(|c| !matches!(c, '\t' | '\n' | '\r'));
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() => {}
        _ => return false,
    }
    for c in chars {
        if c == ':' {
            return true;
        }
        if !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')) {
            return false;
        }
    }
    false
}

fn from_parsed(u: &url::Url) -> Result<NormUrl, NormError> {
    // Step 4: scheme gate.
    let scheme = match u.scheme() {
        "http" => Scheme::Http,
        "https" => Scheme::Https,
        other => return Err(NormError::SchemeNotAllowed(other.to_owned())),
    };
    // Steps 5 and 6.
    let host = match u.host() {
        None => return Err(NormError::NoHost),
        Some(url::Host::Domain(d)) => {
            if d.is_empty() {
                return Err(NormError::NoHost);
            }
            let d = d.strip_suffix('.').unwrap_or(d);
            if d.is_empty() || d.split('.').any(str::is_empty) {
                return Err(NormError::EmptyLabel);
            }
            Host::Domain(d.to_owned())
        }
        Some(url::Host::Ipv4(a)) => Host::V4(a.octets()),
        Some(url::Host::Ipv6(a)) => Host::V6(a.segments()),
    };
    // Steps 7 and 8: userinfo and fragment are simply not carried over.
    Ok(NormUrl {
        scheme,
        host,
        port: u.port(),
        path: normalise_escapes(u.path()),
        query: u.query().map(normalise_escapes),
    })
}

/// Step 9 (RFC 3986 §6.2.2): decode escapes of unreserved characters, upper-case the hex of every other
/// escape. Reserved characters (`%2F`, `%3F`, `%23`, `%25`, …) stay encoded.
fn normalise_escapes(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && b[i + 1].is_ascii_hexdigit()
            && b[i + 2].is_ascii_hexdigit()
        {
            let v = (hex_val(b[i + 1]) << 4) | hex_val(b[i + 2]);
            if v.is_ascii_alphanumeric() || matches!(v, b'-' | b'.' | b'_' | b'~') {
                out.push(char::from(v));
            } else {
                out.push('%');
                out.push(char::from(b[i + 1].to_ascii_uppercase()));
                out.push(char::from(b[i + 2].to_ascii_uppercase()));
            }
            i += 3;
        } else {
            // The WHATWG serialiser output is ASCII, so byte-wise copying is safe; fall back to the
            // char for robustness.
            let ch = s[i..].chars().next().unwrap_or('\u{FFFD}');
            out.push(ch);
            i += ch.len_utf8().max(1);
        }
    }
    out
}

fn hex_val(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => 0,
    }
}

impl From<Ipv4Addr> for Host {
    fn from(a: Ipv4Addr) -> Self {
        Host::V4(a.octets())
    }
}

impl From<Ipv6Addr> for Host {
    fn from(a: Ipv6Addr) -> Self {
        Host::V6(a.segments())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes() {
        assert_eq!(normalise_escapes("/%7euser/%2fx%3a"), "/~user/%2Fx%3A");
        assert_eq!(normalise_escapes("/a%2"), "/a%2");
        assert_eq!(normalise_escapes("%41%5a%30"), "AZ0");
    }

    #[test]
    fn scheme_detection() {
        assert!(has_scheme("https://x"));
        assert!(has_scheme("  HTTP://x"));
        assert!(!has_scheme("example.com"));
        assert!(!has_scheme("1http://x"));
        assert!(!has_scheme("/x:y"));
    }

    #[test]
    fn ipv6_serialisation_matches_whatwg() {
        for (input, want) in [
            ("https://[2001:db8::1]/", "[2001:db8::1]"),
            ("https://[::ffff:127.0.0.1]/", "[::ffff:7f00:1]"),
            ("https://[::]/", "[::]"),
            ("https://[1:0:0:2:0:0:0:3]/", "[1:0:0:2::3]"),
            ("https://[1:0:0:2:0:0:3:4]/", "[1::2:0:0:3:4]"),
            ("https://[1:2:3:4:5:6:7:0]/", "[1:2:3:4:5:6:7:0]"),
        ] {
            let u = url::Url::parse(input).unwrap();
            let n = normalise(input, false).unwrap();
            assert_eq!(n.host.to_string(), want, "{input}");
            assert_eq!(u.host_str().unwrap(), want, "{input}");
        }
    }

    #[test]
    fn userinfo_is_stripped_for_storage() {
        assert_eq!(
            strip_stored_userinfo("https://alice:fake-pw@Example.com:8443/a?b#c").as_deref(),
            Some("https://example.com:8443/a?b#c")
        );
        assert_eq!(
            strip_stored_userinfo("alice@example.com/login").as_deref(),
            Some("https://example.com/login")
        );
        assert_eq!(
            strip_stored_userinfo("https://example.com@evil.test/").as_deref(),
            Some("https://evil.test/")
        );
        assert_eq!(strip_stored_userinfo("https://example.com/a@b"), None);
        assert_eq!(strip_stored_userinfo("https://example.com/"), None);
        assert_eq!(strip_stored_userinfo("http://[::1"), None);
    }

    #[test]
    fn canonical_form() {
        let n = normalise(
            "HTTPS://user:pw@Example.COM:443/a/../b%7e?q=%2f#frag",
            false,
        )
        .unwrap();
        assert_eq!(n.canonical(), "https://example.com/b~?q=%2F");
        assert_eq!(n.origin_string(), "https://example.com");
    }

    #[test]
    fn origins_and_tops() {
        assert!(normalise_origin("https://login.example.net:443").is_ok());
        assert!(normalise_origin("https://login.example.net/").is_ok());
        assert_eq!(
            normalise_origin("https://login.example.net/x"),
            Err(NormError::NotAnOrigin)
        );
        assert_eq!(
            normalise_origin("https://u@login.example.net"),
            Err(NormError::NotAnOrigin)
        );
        assert!(normalise_origin("login.example.net").is_err());
        assert_eq!(normalise_top("Example.COM.").unwrap(), "example.com");
        assert_eq!(normalise_top("[::1]").unwrap(), "[::1]");
        assert!(normalise_top("example.com:443").is_err());
        assert!(normalise_top("example.com/x").is_err());
        assert!(normalise_top("").is_err());
    }
}
