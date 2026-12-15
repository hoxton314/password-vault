//! Generator policy per site (rotation-agent.md §2.5): Apple `passwordrules` parsing, the resolution
//! order, and the floor a page can't push the generator below.

use super::{
    DEFAULT_LENGTH, DEFAULT_SYMBOLS, MAX_LENGTH, MIN_BITS, MIN_LENGTH, PolicyError, charset_entropy,
};

/// A set of ASCII characters, sorted and without duplicates. The generator never uses the space
/// character (sites and forms trim it), so no `CharSet` contains it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CharSet(Vec<u8>);

impl CharSet {
    /// The characters in `chars` that are printable ASCII other than space (0x21..=0x7e).
    pub fn from_chars(chars: &str) -> Self {
        let mut v: Vec<u8> = chars.bytes().filter(|b| is_generatable(*b)).collect();
        v.sort_unstable();
        v.dedup();
        Self(v)
    }

    /// `A`–`Z`.
    pub fn upper() -> Self {
        Self((b'A'..=b'Z').collect())
    }

    /// `a`–`z`.
    pub fn lower() -> Self {
        Self((b'a'..=b'z').collect())
    }

    /// `0`–`9`.
    pub fn digit() -> Self {
        Self((b'0'..=b'9').collect())
    }

    /// Apple's `special` class (`-~!@#$%^&*_+=`|(){}[:;"'<>,.?]` and space), without the space.
    pub fn special() -> Self {
        Self::from_chars("-~!@#$%^&*_+=`|(){}[:;\"'<>,.?]")
    }

    /// Every printable ASCII character except space (Apple's `ascii-printable`, minus space).
    pub fn ascii_printable() -> Self {
        Self((0x21..=0x7e).collect())
    }

    /// The characters, in ascending byte order (the generator's index order).
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Number of characters.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the set is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether `b` is in the set.
    pub fn contains(&self, b: u8) -> bool {
        self.0.binary_search(&b).is_ok()
    }

    fn union(&self, other: &Self) -> Self {
        let mut v = self.0.clone();
        v.extend_from_slice(&other.0);
        v.sort_unstable();
        v.dedup();
        Self(v)
    }

    fn intersect(&self, other: &Self) -> Self {
        Self(
            self.0
                .iter()
                .copied()
                .filter(|b| other.contains(*b))
                .collect(),
        )
    }
}

fn is_generatable(b: u8) -> bool {
    (0x21..=0x7e).contains(&b)
}

/// Parsed Apple `passwordrules` (the HTML attribute and the quirks file, same syntax):
/// `required: upper; required: digit; allowed: lower, [-_]; max-consecutive: 2; minlength: 12;
/// maxlength: 20;`
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PasswordRules {
    /// One entry per `required:` rule: the password needs at least one character from each.
    pub required: Vec<CharSet>,
    /// Union of every `allowed:` rule (empty if there is none).
    pub allowed: CharSet,
    /// `minlength:` (the largest, if repeated).
    pub min_length: Option<usize>,
    /// `maxlength:` (the smallest, if repeated).
    pub max_length: Option<usize>,
    /// `max-consecutive:`: no run of the same character longer than this (the smallest, if repeated).
    pub max_consecutive: Option<usize>,
}

/// Most `required:` rules accepted (keeps the inclusion–exclusion entropy count small).
const MAX_REQUIRED_RULES: usize = 8;

impl PasswordRules {
    /// Parses Apple's `passwordrules` syntax. Names and class names are ASCII case-insensitive.
    /// Classes: `upper`, `lower`, `digit`, `special`, `ascii-printable`, `unicode` (generated as
    /// `ascii-printable`), and custom `[...]` (no ranges: `-` is literal; a `]` right after `[` is literal). Unknown
    /// rule names are ignored, as Apple's parser does; anything else malformed is an error, and the
    /// caller falls back to the next policy source.
    pub fn parse(text: &str) -> Result<Self, PolicyError> {
        if text.len() > 4096 {
            return Err(PolicyError::BadRules);
        }
        let mut rules = Self::default();
        for rule in split_rules(text)? {
            let rule = rule.trim();
            if rule.is_empty() {
                continue;
            }
            let (name, value) = rule.split_once(':').ok_or(PolicyError::BadRules)?;
            let name = name.trim().to_ascii_lowercase();
            let value = value.trim();
            match name.as_str() {
                "required" => {
                    if rules.required.len() == MAX_REQUIRED_RULES {
                        return Err(PolicyError::BadRules);
                    }
                    rules.required.push(parse_classes(value)?);
                }
                "allowed" => rules.allowed = rules.allowed.union(&parse_classes(value)?),
                "minlength" => {
                    let n = parse_count(value)?;
                    rules.min_length = Some(rules.min_length.map_or(n, |m| m.max(n)));
                }
                "maxlength" => {
                    let n = parse_count(value)?;
                    rules.max_length = Some(rules.max_length.map_or(n, |m| m.min(n)));
                }
                "max-consecutive" => {
                    let n = parse_count(value)?;
                    if n == 0 {
                        return Err(PolicyError::BadRules);
                    }
                    rules.max_consecutive = Some(rules.max_consecutive.map_or(n, |m| m.min(n)));
                }
                _ => {}
            }
        }
        Ok(rules)
    }

    /// Letters and digits only (a preset for sites that refuse symbols, rotation-agent.md §2.5).
    pub fn alphanumeric() -> Self {
        Self {
            required: vec![CharSet::upper(), CharSet::lower(), CharSet::digit()],
            ..Self::default()
        }
    }

    fn has_classes(&self) -> bool {
        !self.required.is_empty() || !self.allowed.is_empty()
    }
}

/// Splits on `;` outside custom classes (a class may contain `;`).
fn split_rules(text: &str) -> Result<Vec<&str>, PolicyError> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'[' => i = class_end(bytes, i)? + 1,
            b';' => {
                out.push(&text[start..i]);
                i += 1;
                start = i;
            }
            _ => i += 1,
        }
    }
    out.push(&text[start..]);
    Ok(out)
}

/// Index of the `]` closing the class that opens at `open`.
fn class_end(bytes: &[u8], open: usize) -> Result<usize, PolicyError> {
    let mut i = open + 1;
    // A ']' right after '[' is literal ("[]-]" = ']' and '-'); '-' is always literal (no ranges).
    if bytes.get(i) == Some(&b']') {
        i += 1;
    }
    while i < bytes.len() {
        if bytes[i] == b']' {
            // Apple's syntax also allows ']' as the last character of a class: "[-a]]" = '-', 'a',
            // ']' (the second ']' closes it).
            if bytes.get(i + 1) == Some(&b']') {
                return Ok(i + 1);
            }
            return Ok(i);
        }
        i += 1;
    }
    Err(PolicyError::BadRules)
}

fn parse_classes(value: &str) -> Result<CharSet, PolicyError> {
    let bytes = value.as_bytes();
    let mut set = CharSet::default();
    let mut i = 0;
    loop {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i == bytes.len() {
            return Err(PolicyError::BadRules); // empty value or trailing comma
        }
        let class = if bytes[i] == b'[' {
            let end = class_end(bytes, i)?;
            let inner = &value[i + 1..end];
            if !inner.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
                return Err(PolicyError::BadRules);
            }
            i = end + 1;
            CharSet::from_chars(inner)
        } else {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphabetic() || bytes[i] == b'-') {
                i += 1;
            }
            match value[start..i].to_ascii_lowercase().as_str() {
                "upper" => CharSet::upper(),
                "lower" => CharSet::lower(),
                "digit" => CharSet::digit(),
                "special" => CharSet::special(),
                "ascii-printable" | "unicode" => CharSet::ascii_printable(),
                _ => return Err(PolicyError::BadRules),
            }
        };
        set = set.union(&class);
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i == bytes.len() {
            return Ok(set);
        }
        if bytes[i] != b',' {
            return Err(PolicyError::BadRules);
        }
        i += 1;
    }
}

fn parse_count(value: &str) -> Result<usize, PolicyError> {
    if value.is_empty() || value.len() > 6 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PolicyError::BadRules);
    }
    value.parse().map_err(|_| PolicyError::BadRules)
}

/// What the new-password field on the page says (rotation-agent.md §2.5 step 2). Untrusted input.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PageHints {
    /// The `passwordrules` attribute, verbatim.
    pub passwordrules: Option<String>,
    /// The `minlength` attribute.
    pub min_length: Option<usize>,
    /// The `maxlength` attribute.
    pub max_length: Option<usize>,
}

impl PageHints {
    fn is_empty(&self) -> bool {
        self.passwordrules.is_none() && self.min_length.is_none() && self.max_length.is_none()
    }
}

/// Which source a [`ResolvedPolicy`] came from (rotation-agent.md §2.5 resolution order).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicySource {
    /// 1. The item's own override (`rotation.generator_policy`).
    ItemOverride,
    /// 2. The page's `passwordrules` / `minlength` / `maxlength`.
    Page,
    /// 3. The bundled `quirks/password-rules.json` entry.
    Quirks,
    /// 4. The default: 24 characters, upper + lower + digits + `-_.!@#$%^&*+=?`.
    Default,
}

/// A policy ready to generate from: exact length, character pool, required sets.
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedPolicy {
    pub(super) length: usize,
    pub(super) pool: CharSet,
    pub(super) required: Vec<CharSet>,
    pub(super) max_consecutive: Option<usize>,
    pub(super) source: PolicySource,
    pub(super) entropy_bits: f64,
    pub(super) page_rules_ignored: bool,
}

impl ResolvedPolicy {
    /// The default policy (rotation-agent.md §2.5 step 4).
    pub fn default_policy() -> Self {
        let rules = default_rules();
        let Ok(p) = finish(&rules, None, None, PolicySource::Default, false) else {
            unreachable!("the default policy is above the floor")
        };
        p
    }

    /// Password length that will be generated.
    pub fn length(&self) -> usize {
        self.length
    }

    /// Characters the password is drawn from, in index order.
    pub fn pool(&self) -> &CharSet {
        &self.pool
    }

    /// Sets the password needs at least one character from.
    pub fn required(&self) -> &[CharSet] {
        &self.required
    }

    /// Longest run of one repeated character, if limited.
    pub fn max_consecutive(&self) -> Option<usize> {
        self.max_consecutive
    }

    /// Where the rules came from.
    pub fn source(&self) -> PolicySource {
        self.source
    }

    /// Entropy of a password generated under this policy, in bits (see
    /// [`generate_password`](super::generate_password)).
    pub fn entropy_bits(&self) -> f64 {
        self.entropy_bits
    }

    /// The page's `passwordrules` attribute was present but malformed, so it was skipped.
    pub fn page_rules_ignored(&self) -> bool {
        self.page_rules_ignored
    }
}

fn default_rules() -> PasswordRules {
    PasswordRules {
        required: vec![
            CharSet::upper(),
            CharSet::lower(),
            CharSet::digit(),
            CharSet::from_chars(DEFAULT_SYMBOLS),
        ],
        ..PasswordRules::default()
    }
}

/// Resolves the policy for one generation (rotation-agent.md §2.5):
///
/// - Character rules come from the first source present: the item override, the page's
///   `passwordrules`, the quirks entry, the default. Rules with no character classes at all (only
///   lengths) use the default classes.
/// - Length limits: an item override is authoritative (only its own limits apply). Otherwise every
///   limit the site states (the page's `minlength`/`maxlength` attributes, the length rules of the
///   chosen `passwordrules`) applies at once.
/// - Length: 24, moved into the limits, and then lengthened (within them) until the entropy reaches
///   64 bits.
/// - Floor, for every source: never under 12 characters or 64 bits; never over 128 characters. If the
///   limits can't be met above the floor, the result is [`PolicyError::BelowFloor`] and the caller asks
///   the user (pick a preset, or type a password by hand).
pub fn resolve_policy(
    item_override: Option<&PasswordRules>,
    page: Option<&PageHints>,
    quirks: Option<&PasswordRules>,
) -> Result<ResolvedPolicy, PolicyError> {
    if let Some(rules) = item_override {
        return finish(rules, None, None, PolicySource::ItemOverride, false);
    }
    let page = page.filter(|p| !p.is_empty());
    let mut page_rules_ignored = false;
    let page_rules = match page.and_then(|p| p.passwordrules.as_deref()) {
        Some(text) => match PasswordRules::parse(text) {
            Ok(r) => Some(r),
            Err(_) => {
                page_rules_ignored = true;
                None
            }
        },
        None => None,
    };
    let (rules, source) = match (page_rules, page, quirks) {
        (Some(r), _, _) => (r, PolicySource::Page),
        (None, Some(_), _) => (PasswordRules::default(), PolicySource::Page),
        (None, None, Some(q)) => (q.clone(), PolicySource::Quirks),
        (None, None, None) => (PasswordRules::default(), PolicySource::Default),
    };
    let (min, max) = page.map_or((None, None), |p| (p.min_length, p.max_length));
    finish(&rules, min, max, source, page_rules_ignored)
}

fn finish(
    rules: &PasswordRules,
    extra_min: Option<usize>,
    extra_max: Option<usize>,
    source: PolicySource,
    page_rules_ignored: bool,
) -> Result<ResolvedPolicy, PolicyError> {
    let classes = if rules.has_classes() {
        rules.clone()
    } else {
        PasswordRules {
            min_length: rules.min_length,
            max_length: rules.max_length,
            max_consecutive: rules.max_consecutive,
            ..default_rules()
        }
    };
    let mut pool = classes.allowed.clone();
    for r in &classes.required {
        pool = pool.union(r);
    }
    let required: Vec<CharSet> = classes
        .required
        .iter()
        .map(|r| r.intersect(&pool))
        .collect();
    if pool.len() < 2 || required.iter().any(CharSet::is_empty) {
        return Err(PolicyError::Unsatisfiable);
    }

    let min = [rules.min_length, extra_min]
        .into_iter()
        .flatten()
        .max()
        .unwrap_or(0)
        .max(MIN_LENGTH);
    let max = [rules.max_length, extra_max]
        .into_iter()
        .flatten()
        .min()
        .unwrap_or(MAX_LENGTH)
        .min(MAX_LENGTH);
    if min > max {
        return Err(PolicyError::BelowFloor);
    }
    let max_consecutive = classes.max_consecutive;
    let mut length = DEFAULT_LENGTH.clamp(min, max);
    let mut bits = charset_entropy(&required, &pool, length, max_consecutive);
    while bits.is_some_and(|b| b < MIN_BITS) && length < max {
        length += 1;
        bits = charset_entropy(&required, &pool, length, max_consecutive);
    }
    // None: the constraints leave too small a share of strings for rejection sampling.
    let bits = bits.ok_or(PolicyError::Unsatisfiable)?;
    if bits < MIN_BITS {
        return Err(PolicyError::BelowFloor);
    }
    Ok(ResolvedPolicy {
        length,
        pool,
        required,
        max_consecutive,
        source,
        entropy_bits: bits,
        page_rules_ignored,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_apple_examples() {
        let r = PasswordRules::parse(
            "required: upper; required: digit; allowed: lower, [-_]; max-consecutive: 2; \
             minlength: 12; maxlength: 20;",
        )
        .unwrap();
        assert_eq!(r.required, vec![CharSet::upper(), CharSet::digit()]);
        assert_eq!(r.allowed.as_bytes().len(), 28);
        assert!(r.allowed.contains(b'-') && r.allowed.contains(b'_'));
        assert_eq!(
            (r.min_length, r.max_length, r.max_consecutive),
            (Some(12), Some(20), Some(2))
        );

        let r = PasswordRules::parse("required: lower, upper; required: []-];").unwrap();
        assert_eq!(r.required[1].as_bytes(), b"-]");
        // ']' as the last character and '-' as the first, as Apple's quirks write them.
        let r = PasswordRules::parse("required: [-!@[^]]; allowed: lower").unwrap();
        assert_eq!(r.required[0].as_bytes(), b"!-@[]^");
        let r = PasswordRules::parse("allowed: digit, [-#]]; minlength: 8;").unwrap();
        assert!(r.allowed.contains(b']') && r.allowed.contains(b'-') && r.allowed.contains(b'#'));
        assert_eq!(r.min_length, Some(8));
        let r = PasswordRules::parse("required: []]").unwrap();
        assert_eq!(r.required[0].as_bytes(), b"]");
        let r = PasswordRules::parse("required: [;,]; allowed: unicode").unwrap();
        assert_eq!(r.required[0].as_bytes(), b",;");
        assert_eq!(r.allowed, CharSet::ascii_printable());
        // Space is never generated.
        let r = PasswordRules::parse("allowed: [ a]").unwrap();
        assert_eq!(r.allowed.as_bytes(), b"a");
        // Repeats: strictest wins; unknown names ignored.
        let r = PasswordRules::parse(
            "minlength: 8; minlength: 10; maxlength: 30; maxlength: 16; foo: bar",
        )
        .unwrap();
        assert_eq!((r.min_length, r.max_length), (Some(10), Some(16)));
    }

    #[test]
    fn rejects_malformed_rules() {
        for bad in [
            "required upper",
            "required: ",
            "required: upper,",
            "required: uppr",
            "required: [abc",
            "required: [a]]]",
            "minlength: -1",
            "minlength: 1e3",
            "max-consecutive: 0",
            "required: upper lower",
            "allowed: [é]",
        ] {
            assert_eq!(
                PasswordRules::parse(bad),
                Err(PolicyError::BadRules),
                "{bad}"
            );
        }
    }

    #[test]
    fn default_policy_matches_spec() {
        let p = ResolvedPolicy::default_policy();
        assert_eq!(p.length(), 24);
        assert_eq!(p.source(), PolicySource::Default);
        assert_eq!(p.pool().len(), 26 + 26 + 10 + 14);
        assert_eq!(p.required().len(), 4);
        assert!(p.entropy_bits() > 140.0 && p.entropy_bits() < 24.0 * 76f64.log2());
    }

    #[test]
    fn resolution_order() {
        let over = PasswordRules::alphanumeric();
        let quirk = PasswordRules::parse("required: digit; maxlength: 30").unwrap();
        let page = PageHints {
            passwordrules: Some("required: lower; required: digit".into()),
            min_length: None,
            max_length: Some(16),
        };
        let p = resolve_policy(Some(&over), Some(&page), Some(&quirk)).unwrap();
        assert_eq!((p.source(), p.length()), (PolicySource::ItemOverride, 24));
        let p = resolve_policy(None, Some(&page), Some(&quirk)).unwrap();
        assert_eq!(
            (p.source(), p.length(), p.pool().len()),
            (PolicySource::Page, 16, 36)
        );
        let p = resolve_policy(None, None, Some(&quirk)).unwrap();
        assert_eq!(
            (p.source(), p.length(), p.pool().len()),
            (PolicySource::Quirks, 24, 10)
        );
        let p = resolve_policy(None, None, None).unwrap();
        assert_eq!(p.source(), PolicySource::Default);

        // Only a maxlength attribute: default classes, page limits.
        let only_len = PageHints {
            max_length: Some(20),
            ..PageHints::default()
        };
        let p = resolve_policy(None, Some(&only_len), Some(&quirk)).unwrap();
        assert_eq!(
            (p.source(), p.length(), p.required().len()),
            (PolicySource::Page, 20, 4)
        );

        // Malformed page rules: skipped, flagged; the page's length attributes still apply.
        let bad = PageHints {
            passwordrules: Some("required: [oops".into()),
            max_length: Some(18),
            ..PageHints::default()
        };
        let p = resolve_policy(None, Some(&bad), None).unwrap();
        assert!(p.page_rules_ignored());
        assert_eq!(p.length(), 18);
    }

    #[test]
    fn digits_only_is_lengthened_to_reach_64_bits() {
        let rules = PasswordRules::parse("required: digit; maxlength: 40").unwrap();
        let p = resolve_policy(None, None, Some(&rules)).unwrap();
        // 10^24 ≈ 2^79.7, already above the floor.
        assert_eq!(p.length(), 24);
        let rules = PasswordRules::parse("allowed: [ab]; maxlength: 100").unwrap();
        let p = resolve_policy(None, None, Some(&rules)).unwrap();
        assert_eq!(p.length(), 64);
        assert!((p.entropy_bits() - 64.0).abs() < 1e-9);
    }

    #[test]
    fn floor_is_kept() {
        let short = PageHints {
            max_length: Some(11),
            ..PageHints::default()
        };
        assert_eq!(
            resolve_policy(None, Some(&short), None),
            Err(PolicyError::BelowFloor)
        );
        let pin = PageHints {
            passwordrules: Some("required: digit; maxlength: 16".into()),
            ..PageHints::default()
        };
        assert_eq!(
            resolve_policy(None, Some(&pin), None),
            Err(PolicyError::BelowFloor)
        );
        // The floor holds for overrides too.
        let over = PasswordRules::parse("required: digit; maxlength: 12").unwrap();
        assert_eq!(
            resolve_policy(Some(&over), None, None),
            Err(PolicyError::BelowFloor)
        );
        // minlength above the 128-character ceiling.
        let long = PageHints {
            min_length: Some(129),
            ..PageHints::default()
        };
        assert_eq!(
            resolve_policy(None, Some(&long), None),
            Err(PolicyError::BelowFloor)
        );
    }

    #[test]
    fn unsatisfiable_rules() {
        let empty_required = PasswordRules::parse("required: [ ]").unwrap();
        assert_eq!(
            resolve_policy(Some(&empty_required), None, None),
            Err(PolicyError::Unsatisfiable)
        );
        let single = PasswordRules::parse("allowed: [a]").unwrap();
        assert_eq!(
            resolve_policy(Some(&single), None, None),
            Err(PolicyError::Unsatisfiable)
        );
    }
}
