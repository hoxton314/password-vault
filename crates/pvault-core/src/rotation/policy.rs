//! Generator policy per site (rotation-agent.md §2.5, data-model.md §3.2 `GeneratorPolicy`).
//!
//! The HTML `pattern` attribute stays ignored: the spec gives no rule for turning a regex into a
//! character policy, so nothing is built for it (Phase 6 report, "not built").

use ciborium::Value;

use crate::generator::{
    CharSet, PageHints, PasswordRules, PolicyError, ResolvedPolicy, resolve_policy,
};
use crate::model::{GeneratorPolicy, LoginOverview};

/// Most `required` sets in a `GeneratorPolicy` (data-model §3.2).
pub const MAX_REQUIRED_SETS: usize = 8;

/// The state of an item's stored override, for the editor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyStatus {
    /// No override stored.
    Absent,
    /// A valid override; it is resolution step 1.
    Valid,
    /// A map that doesn't follow the schema: ignored (the next source applies), shown as invalid.
    Invalid,
}

/// The map doesn't follow data-model §3.2 `GeneratorPolicy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidPolicy;

fn uint(v: &Value) -> Result<usize, InvalidPolicy> {
    match v {
        Value::Integer(i) => u64::try_from(*i)
            .ok()
            .and_then(|n| usize::try_from(n).ok())
            .ok_or(InvalidPolicy),
        _ => Err(InvalidPolicy),
    }
}

fn charset(v: &Value) -> Result<CharSet, InvalidPolicy> {
    match v {
        Value::Text(s) => Ok(CharSet::from_chars(s)),
        _ => Err(InvalidPolicy),
    }
}

/// Converts a stored `GeneratorPolicy` to the generator's rules (data-model §3.2): `required` (≤ 8
/// `CharSet` texts), `allowed`, `min_length`, `max_length`, `max_consecutive` (≥ 1); unknown keys
/// are ignored (and kept in the stored map). Characters outside printable ASCII 0x21–0x7E are
/// dropped. A required set left empty is schema-valid; the generator then stops and asks the user
/// ([`PolicyError::Unsatisfiable`]).
pub fn rules_from_policy(gp: &GeneratorPolicy) -> Result<PasswordRules, InvalidPolicy> {
    let mut r = PasswordRules::default();
    let mut seen: Vec<&str> = Vec::new();
    for (k, v) in &gp.0 {
        if seen.contains(&k.as_str()) {
            return Err(InvalidPolicy);
        }
        seen.push(k);
        match k.as_str() {
            "required" => {
                let Value::Array(sets) = v else {
                    return Err(InvalidPolicy);
                };
                if sets.len() > MAX_REQUIRED_SETS {
                    return Err(InvalidPolicy);
                }
                r.required = sets.iter().map(charset).collect::<Result<_, _>>()?;
            }
            "allowed" => r.allowed = charset(v)?,
            "min_length" => r.min_length = Some(uint(v)?),
            "max_length" => r.max_length = Some(uint(v)?),
            "max_consecutive" => {
                let n = uint(v)?;
                if n == 0 {
                    return Err(InvalidPolicy);
                }
                r.max_consecutive = Some(n);
            }
            _ => {}
        }
    }
    Ok(r)
}

/// The `GeneratorPolicy` map for `rules` (to save a preset or a stricter choice as the item
/// override, §2.5 "On a site rejection"). Absent fields are omitted.
pub fn policy_from_rules(rules: &PasswordRules) -> GeneratorPolicy {
    let text = |c: &CharSet| Value::Text(String::from_utf8_lossy(c.as_bytes()).into_owned());
    let mut m = Vec::new();
    if !rules.required.is_empty() {
        m.push((
            "required".to_owned(),
            Value::Array(rules.required.iter().map(text).collect()),
        ));
    }
    if !rules.allowed.is_empty() {
        m.push(("allowed".to_owned(), text(&rules.allowed)));
    }
    for (k, v) in [
        ("min_length", rules.min_length),
        ("max_length", rules.max_length),
        ("max_consecutive", rules.max_consecutive),
    ] {
        if let Some(n) = v {
            m.push((k.to_owned(), Value::Integer((n as u64).into())));
        }
    }
    GeneratorPolicy(m)
}

/// The JSON policy map of the panels (PHASE6-IPC §3 `rotation_set_generator_policy`, §5
/// `rotationSetGeneratorPolicy`; the desktop IPC's `GeneratorPolicyView` shape): character sets as
/// text, lengths as numbers. Unknown keys are refused here.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyMap {
    #[serde(default)]
    required: Vec<String>,
    #[serde(default)]
    allowed: Option<String>,
    #[serde(default)]
    min_length: Option<u64>,
    #[serde(default)]
    max_length: Option<u64>,
    #[serde(default)]
    max_consecutive: Option<u64>,
}

/// An item override from the panels' JSON (rotation-agent §2.5 presets, e.g. "Letters and digits
/// only" = [`PasswordRules::alphanumeric`], "At most 16 characters" = `{"max_length": 16}`):
/// `null` clears it (`Ok(None)`), else `{required: [text], allowed: text|null, min_length,
/// max_length, max_consecutive}` (all optional). Refused ([`InvalidPolicy`]): another JSON shape or
/// an unknown key, a set that is empty or holds anything but printable ASCII 0x21–0x7E, more than
/// [`MAX_REQUIRED_SETS`] required sets, `max_consecutive` 0, and rules the generator can't build
/// above its floor ([`resolve_policy`] with the rules as the override fails: `min_length` over
/// `max_length`, under 12 characters, …). The map is the one [`policy_from_rules`] stores, as the
/// desktop's `SetGeneratorPolicy` does.
pub fn policy_from_json(json: &str) -> Result<Option<GeneratorPolicy>, InvalidPolicy> {
    let v: serde_json::Value = serde_json::from_str(json).map_err(|_| InvalidPolicy)?;
    if v.is_null() {
        return Ok(None);
    }
    if !v.is_object() {
        return Err(InvalidPolicy);
    }
    let m: PolicyMap = serde_json::from_value(v).map_err(|_| InvalidPolicy)?;
    let set = |s: &str| {
        if s.is_empty() || !s.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            Err(InvalidPolicy)
        } else {
            Ok(CharSet::from_chars(s))
        }
    };
    let n = |v: Option<u64>| {
        v.map(|n| usize::try_from(n).map_err(|_| InvalidPolicy))
            .transpose()
    };
    if m.required.len() > MAX_REQUIRED_SETS || m.max_consecutive == Some(0) {
        return Err(InvalidPolicy);
    }
    let rules = PasswordRules {
        required: m
            .required
            .iter()
            .map(|s| set(s))
            .collect::<Result<_, _>>()?,
        allowed: m
            .allowed
            .as_deref()
            .map(set)
            .transpose()?
            .unwrap_or_default(),
        min_length: n(m.min_length)?,
        max_length: n(m.max_length)?,
        max_consecutive: n(m.max_consecutive)?,
    };
    resolve_policy(Some(&rules), None, None).map_err(|_| InvalidPolicy)?;
    Ok(Some(policy_from_rules(&rules)))
}

/// The item's override, converted, and its status.
pub fn item_override(ov: &LoginOverview) -> (Option<PasswordRules>, PolicyStatus) {
    match ov
        .rotation
        .as_ref()
        .and_then(|r| r.generator_policy.as_ref())
    {
        None => (None, PolicyStatus::Absent),
        Some(gp) => match rules_from_policy(gp) {
            Ok(r) => (Some(r), PolicyStatus::Valid),
            Err(InvalidPolicy) => (None, PolicyStatus::Invalid),
        },
    }
}

/// A policy resolved for one item, with what the UI needs to explain it.
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedForItem {
    /// The policy to generate from ([`ResolvedPolicy::source`] says which step it came from).
    pub policy: ResolvedPolicy,
    /// The stored override's status (an invalid one was skipped).
    pub override_status: PolicyStatus,
    /// The item host whose quirks entry was available (step 3), if any.
    pub quirks_host: Option<String>,
}

/// §2.5 for one item: (1) the item override (lengths authoritative), (2) the page's
/// `passwordrules` / `minlength` / `maxlength` (clamped; a malformed `passwordrules` is skipped and
/// reported by [`ResolvedPolicy::page_rules_ignored`]), (3) the bundled quirks for the first item
/// host that has an entry, (4) the default. The floor holds for every source; an error means the
/// generator stops and the user picks a preset or types a password by hand. The page's `pattern`
/// attribute is not an input.
pub fn resolve_for_item(
    ov: &LoginOverview,
    page: Option<&PageHints>,
) -> Result<ResolvedForItem, PolicyError> {
    let (over, override_status) = item_override(ov);
    let mut quirks = None;
    let mut quirks_host = None;
    for u in super::item_urls(ov) {
        if let Some(r) = super::quirk_password_rules(&u.host) {
            quirks = Some(r);
            quirks_host = Some(u.host.to_string());
            break;
        }
    }
    let policy = resolve_policy(over.as_ref(), page, quirks.as_ref())?;
    Ok(ResolvedForItem {
        policy,
        override_status,
        quirks_host,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::generator::PolicySource;
    use crate::model::{RotationOverview, UrlEntry};

    fn gp(entries: Vec<(&str, Value)>) -> GeneratorPolicy {
        GeneratorPolicy(entries.into_iter().map(|(k, v)| (k.into(), v)).collect())
    }

    fn int(n: u64) -> Value {
        Value::Integer(n.into())
    }

    fn login(urls: &[&str], policy: Option<GeneratorPolicy>) -> LoginOverview {
        let mut r = RotationOverview::queued(vec![]);
        r.generator_policy = policy;
        LoginOverview {
            urls: urls.iter().map(|u| UrlEntry::web(*u)).collect(),
            rotation: Some(r),
            ..LoginOverview::default()
        }
    }

    #[test]
    fn valid_and_invalid_maps() {
        let ok = gp(vec![
            (
                "required",
                Value::Array(vec![Value::Text("ABC".into()), Value::Text("123 é".into())]),
            ),
            ("allowed", Value::Text("xyz".into())),
            ("min_length", int(14)),
            ("max_length", int(20)),
            ("max_consecutive", int(2)),
            ("future_key", Value::Bool(true)),
        ]);
        let r = rules_from_policy(&ok).unwrap();
        assert_eq!(r.required.len(), 2);
        assert_eq!(r.required[1].as_bytes(), b"123");
        assert_eq!(
            (r.min_length, r.max_length, r.max_consecutive),
            (Some(14), Some(20), Some(2))
        );
        // Round trip through the map.
        assert_eq!(rules_from_policy(&policy_from_rules(&r)).unwrap(), r);

        for bad in [
            gp(vec![("required", Value::Text("ABC".into()))]),
            gp(vec![("required", Value::Array(vec![int(1)]))]),
            gp(vec![(
                "required",
                Value::Array(vec![Value::Text("a".into()); 9]),
            )]),
            gp(vec![("allowed", int(3))]),
            gp(vec![("min_length", Value::Integer((-1i64).into()))]),
            gp(vec![("max_length", Value::Text("20".into()))]),
            gp(vec![("max_consecutive", int(0))]),
            gp(vec![("min_length", int(12)), ("min_length", int(13))]),
        ] {
            assert_eq!(rules_from_policy(&bad), Err(InvalidPolicy), "{bad:?}");
        }
        assert_eq!(
            rules_from_policy(&gp(vec![])).unwrap(),
            PasswordRules::default()
        );
    }

    #[test]
    fn resolution_order() {
        // Default.
        let r = resolve_for_item(&login(&["example.test"], None), None).unwrap();
        assert_eq!(r.policy.source(), PolicySource::Default);
        assert_eq!(r.override_status, PolicyStatus::Absent);
        assert_eq!(r.policy.length(), 24);

        // Quirk hit (163.com: minlength 6, maxlength 16) → floor still 12, max 16.
        let r = resolve_for_item(&login(&["mail.163.com"], None), None).unwrap();
        assert_eq!(r.policy.source(), PolicySource::Quirks);
        assert_eq!(r.quirks_host.as_deref(), Some("mail.163.com"));
        assert!(r.policy.length() >= 12 && r.policy.length() <= 16);

        // Page beats quirks.
        let page = PageHints {
            passwordrules: Some("required: digit; required: lower; maxlength: 30;".into()),
            ..PageHints::default()
        };
        let r = resolve_for_item(&login(&["mail.163.com"], None), Some(&page)).unwrap();
        assert_eq!(r.policy.source(), PolicySource::Page);

        // A valid override beats everything; an invalid one is skipped and reported.
        let over = policy_from_rules(&PasswordRules::alphanumeric());
        let r = resolve_for_item(&login(&["mail.163.com"], Some(over)), Some(&page)).unwrap();
        assert_eq!(r.policy.source(), PolicySource::ItemOverride);
        assert!(
            r.policy
                .pool()
                .as_bytes()
                .iter()
                .all(u8::is_ascii_alphanumeric)
        );
        let bad = gp(vec![("max_length", Value::Text("x".into()))]);
        let r = resolve_for_item(&login(&["mail.163.com"], Some(bad)), None).unwrap();
        assert_eq!(r.override_status, PolicyStatus::Invalid);
        assert_eq!(r.policy.source(), PolicySource::Quirks);

        // Floor: an override under 12 characters stops the generator.
        let short = gp(vec![("max_length", int(8))]);
        assert_eq!(
            resolve_for_item(&login(&["example.test"], Some(short)), None),
            Err(PolicyError::BelowFloor)
        );
        // An empty required set stops it too.
        let empty = gp(vec![(
            "required",
            Value::Array(vec![Value::Text(" ".into())]),
        )]);
        assert_eq!(
            resolve_for_item(&login(&["example.test"], Some(empty)), None),
            Err(PolicyError::Unsatisfiable)
        );
    }

    #[test]
    fn panel_presets_and_maps() {
        // The extension panel's two presets (rotation-agent §2.5), as maps.
        let alnum = r#"{"required": ["ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz", "0123456789"]}"#;
        let gp = policy_from_json(alnum).unwrap().unwrap();
        assert_eq!(gp, policy_from_rules(&PasswordRules::alphanumeric()));
        assert_eq!(
            rules_from_policy(&gp).unwrap(),
            PasswordRules::alphanumeric()
        );
        let short = policy_from_json(r#"{"max_length": 16}"#).unwrap().unwrap();
        assert_eq!(rules_from_policy(&short).unwrap().max_length, Some(16));
        // The desktop view's full shape, with nulls.
        assert!(
            policy_from_json(
                r#"{"required": ["abcdefghijklmnopqrstuvwxyz", "0123456789"], "allowed": "-_", "min_length": 14, "max_length": 20, "max_consecutive": 2}"#
            )
            .unwrap()
            .is_some()
        );
        assert_eq!(policy_from_json("null"), Ok(None));
        for bad in [
            "",
            "[]",
            r#""alphanumeric""#,
            r#"{"max_len": 16}"#,
            r#"{"required": [""]}"#,
            r#"{"required": ["ab c"]}"#,
            r#"{"required": ["é"]}"#,
            r#"{"allowed": ""}"#,
            r#"{"required": ["a","b","c","d","e","f","g","h","i"]}"#,
            r#"{"max_consecutive": 0}"#,
            r#"{"max_length": 8}"#,
            r#"{"min_length": 30, "max_length": 20}"#,
            r#"{"max_length": -1}"#,
            r#"{"max_length": "16"}"#,
            // Too few characters to reach the generator's 64-bit floor.
            r#"{"required": ["abc"], "max_length": 20}"#,
        ] {
            assert_eq!(policy_from_json(bad), Err(InvalidPolicy), "{bad}");
        }
    }
}
