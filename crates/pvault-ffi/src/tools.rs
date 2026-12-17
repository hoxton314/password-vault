//! Pure functions (no account, no network): the generator, the master-password strength rule
//! (D33/D56), TOTP, the URL / app matcher (url-matching.md, D7) and key fingerprints. All of it is
//! core; this module only converts.

use pvault_core::encoding::ItemId;
use pvault_core::generator::{
    PassphraseOptions, PasswordRules, ResolvedPolicy, Separator, resolve_policy,
};
use pvault_core::matcher::{
    Context, ContextWarning, Flags, IosServiceKind, ItemUrls, MatchResult, Matcher, MatcherConfig,
    Tier, UrlEntry, WebMode, parse_cert_sha256,
};
use pvault_core::otp::parse_otpauth_uri;
use pvault_core::rng::OsRng;

use crate::error::{PvaultError, Result};
use crate::types::{UrlRule, secret_string};

// --- generator ------------------------------------------------------------------------------------

/// A generated password or passphrase. `value` is a secret: put it into the item draft and drop it.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct GeneratedSecret {
    /// The secret.
    pub value: String,
    /// Entropy in bits.
    pub entropy_bits: f64,
}

/// Password generator options. With nothing set, the default policy (all classes).
#[derive(Debug, Clone, Default, PartialEq, Eq, uniffi::Record)]
pub struct PasswordOptions {
    /// Length.
    #[uniffi(default = None)]
    pub length: Option<u32>,
    /// Require digits (default on).
    #[uniffi(default = None)]
    pub digits: Option<bool>,
    /// Require symbols (default on).
    #[uniffi(default = None)]
    pub symbols: Option<bool>,
    /// A site's `passwordrules` text (Apple's format), when known; overrides the three above.
    #[uniffi(default = None)]
    pub rules: Option<String>,
}

fn gen_err(code: &str) -> PvaultError {
    PvaultError::invalid(code, "the generator options are not usable")
}

/// A random password (the same rules as the Linux desktop's generator).
#[uniffi::export]
pub fn generate_password(options: PasswordOptions) -> Result<GeneratedSecret> {
    let policy = if let Some(r) = &options.rules {
        let rules = PasswordRules::parse(r).map_err(|e| gen_err(e.code()))?;
        resolve_policy(Some(&rules), None, None).map_err(|e| gen_err(e.code()))?
    } else if options.length.is_none() && options.digits.is_none() && options.symbols.is_none() {
        ResolvedPolicy::default_policy()
    } else {
        let len = options
            .length
            .map_or(ResolvedPolicy::default_policy().length(), |n| n as usize);
        let mut text =
            format!("required: lower; required: upper; minlength: {len}; maxlength: {len};");
        if options.digits != Some(false) {
            text.push_str(" required: digit;");
        }
        if options.symbols != Some(false) {
            text.push_str(" required: [-_.!@#$%^&*+=?];");
        }
        let rules = PasswordRules::parse(&text).map_err(|e| gen_err(e.code()))?;
        resolve_policy(Some(&rules), None, None).map_err(|e| gen_err(e.code()))?
    };
    let g = pvault_core::generator::generate_password(&mut OsRng, &policy)
        .map_err(|e| gen_err(e.code()))?;
    Ok(GeneratedSecret {
        value: g.secret.expose_secret().to_owned(),
        entropy_bits: g.entropy_bits,
    })
}

/// Passphrase word separators.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PassphraseSeparator {
    /// `' '` (easiest on a phone).
    Space,
    /// `'-'`.
    Hyphen,
    /// `'.'`.
    Dot,
    /// `'_'`.
    Underscore,
}

/// A diceware passphrase from the EFF long list: `words` distinct words (7 = the master-password
/// default, ≈ 90 bits).
#[uniffi::export]
pub fn generate_passphrase(words: u32, separator: PassphraseSeparator) -> Result<GeneratedSecret> {
    let g = pvault_core::generator::generate_passphrase(
        &mut OsRng,
        &PassphraseOptions {
            words: words as usize,
            separator: match separator {
                PassphraseSeparator::Space => Separator::Space,
                PassphraseSeparator::Hyphen => Separator::Hyphen,
                PassphraseSeparator::Dot => Separator::Dot,
                PassphraseSeparator::Underscore => Separator::Underscore,
            },
        },
    )
    .map_err(|e| gen_err(e.code()))?;
    Ok(GeneratedSecret {
        value: g.secret.expose_secret().to_owned(),
        entropy_bits: g.entropy_bits,
    })
}

// --- MP strength (D33, D56) -----------------------------------------------------------------------

/// The master-password estimate (D56). Contains nothing of the password.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct MpStrengthReport {
    /// Meets D33/D56; sign-up, MP change and recovery refuse anything else.
    pub accepted: bool,
    /// `None`, or `empty` / `too_weak`.
    pub refused: Option<String>,
    /// Estimated bits (display only; `accepted` decides).
    pub bits: f64,
    /// `diceware`, `zxcvbn` or `charset`.
    pub method: String,
    /// Distinct EFF list words found.
    pub diceware_words: u32,
    /// zxcvbn's warning (English).
    pub warning: Option<String>,
    /// zxcvbn's suggestions (English).
    pub suggestions: Vec<String>,
}

/// The D56 estimate for a candidate master password. `user_inputs`: the username and other words
/// the password must not lean on.
#[uniffi::export]
pub fn master_password_strength(
    master_password: String,
    user_inputs: Vec<String>,
) -> MpStrengthReport {
    let mp = secret_string(master_password);
    let inputs: Vec<&str> = user_inputs.iter().map(String::as_str).collect();
    let s = pvault_core::strength::estimate_master_password(&mp, &inputs);
    MpStrengthReport {
        accepted: s.is_accepted(),
        refused: s.refused.map(|r| r.code().to_owned()),
        bits: s.bits,
        method: s.method.as_str().to_owned(),
        diceware_words: u32::try_from(s.diceware_words).unwrap_or(u32::MAX),
        warning: s.warning,
        suggestions: s.suggestions,
    }
}

/// [`master_password_strength`] against a raised floor: `min_bits` is the effective `mp_min_bits`
/// (`PolicyInfo.mp_min_bits`, install-policy §3.2 option 7) for the meter of an existing account's
/// new password. A value under this build's floor counts as that floor.
#[uniffi::export]
pub fn master_password_strength_min(
    master_password: String,
    user_inputs: Vec<String>,
    min_bits: u32,
) -> MpStrengthReport {
    let mp = secret_string(master_password);
    let inputs: Vec<&str> = user_inputs.iter().map(String::as_str).collect();
    let floor = min_bits.max(pvault_core::strength::compiled_min_bits_u32());
    let s = pvault_core::strength::estimate_master_password_min(&mp, &inputs, f64::from(floor));
    MpStrengthReport {
        accepted: s.is_accepted(),
        refused: s.refused.map(|r| r.code().to_owned()),
        bits: s.bits,
        method: s.method.as_str().to_owned(),
        diceware_words: u32::try_from(s.diceware_words).unwrap_or(u32::MAX),
        warning: s.warning,
        suggestions: s.suggestions,
    }
}

/// Refuses a master password that doesn't meet D33/D56 against the floor of `record`, the record
/// the core made for this new password (`weak_master_password`, naming the floor applied: the
/// effective `mp_min_bits`). The derivation enforces the same rule; this gives the message first.
pub(crate) fn require_strong(
    mp: &pvault_core::secret::SecretString,
    record: &pvault_core::kdf::CheckedKdfParams,
) -> Result<()> {
    let Some(s) = record.new_mp_strength(mp) else {
        return Err(PvaultError::bad(
            "the key-derivation record wasn't made for a new master password",
        ));
    };
    if s.is_accepted() {
        Ok(())
    } else {
        Err(weak_mp(s.bits, s.min_bits))
    }
}

/// The `weak_master_password` error, naming the floor that was applied.
pub(crate) fn weak_mp(bits: f64, min_bits: f64) -> PvaultError {
    PvaultError::invalid(
        "weak_master_password",
        format!(
            "the master password does not meet the strength rule (about {bits:.0} bits; at least {min_bits:.0} needed, no guessable pattern)"
        ),
    )
}

// --- TOTP -------------------------------------------------------------------------------------------

/// A one-time code. `code` is a secret for its period.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OtpCode {
    /// The code.
    pub code: String,
    /// Period (s).
    pub period: u32,
    /// Seconds left in this period.
    pub seconds_remaining: u32,
}

/// The TOTP code of an `otpauth://totp/…` URI at `unix_time_s` (RFC 6238). For a stored login use
/// [`crate::VaultClient::otp_code`]; this is for previews (a scanned QR code) and tests.
#[uniffi::export]
pub fn totp_from_uri(uri: String, unix_time_s: u64) -> Result<OtpCode> {
    let uri = secret_string(uri);
    let cfg = parse_otpauth_uri(uri.expose_secret())
        .map_err(|e| PvaultError::invalid(e.code(), "not a usable otpauth URI"))?;
    let pvault_core::otp::OtpKind::Totp { period } = cfg.kind else {
        return Err(PvaultError::invalid(
            "unsupported",
            "HOTP codes aren't supported here",
        ));
    };
    Ok(OtpCode {
        code: cfg.code(unix_time_s).expose_secret().to_owned(),
        period: period.get(),
        seconds_remaining: pvault_core::otp::totp_seconds_remaining(period, unix_time_s),
    })
}

// --- display text ---------------------------------------------------------------------------------

/// A server-supplied string cleaned for display (client review L6, IP-9): C0/C1 controls, bidi
/// controls (U+061C, U+200E/F, U+202A–E, U+2066–9) and zero-width characters (U+200B–D, U+2060,
/// U+FEFF) removed; a tab or line break becomes a space. Use it on every device name, platform,
/// nickname, key model or notice the server sends before a screen shows it.
#[uniffi::export]
pub fn clean_display_text(text: String) -> String {
    pvault_core::text::clean_display_text(&text)
}

// --- fingerprints ---------------------------------------------------------------------------------

/// The enrolment fingerprint of a device public key (api.md §4.4): `"1a2b 3c4d 5e6f 7a8b"`. Accepts
/// SEC1 or SPKI DER like [`crate::DeviceKey::public_key`].
#[uniffi::export]
pub fn key_fingerprint(public_key: Vec<u8>) -> Result<String> {
    let k = crate::signer::normalise_public_key(&public_key)?;
    Ok(pvault_core::client::key_fingerprint_text(
        k.to_sec1_point(false).as_bytes(),
    ))
}

// --- matcher (url-matching.md) --------------------------------------------------------------------

/// Where a fill is asked for (url-matching.md §7).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum MatchContext {
    /// A web page.
    Web {
        /// The document's URL (the frame's, not the tab's).
        url: String,
        /// The top-level URL when `url` is a frame.
        top_url: Option<String>,
    },
    /// An Android autofill / Credential Manager request (§7.2).
    AndroidApp {
        /// The requesting app's package.
        package: String,
        /// SHA-256 of its current signing certificates.
        signers: Vec<Vec<u8>>,
        /// SHA-256 of past certificates in its signing lineage.
        lineage: Vec<Vec<u8>>,
        /// `ViewNode.getWebDomain()`, if any.
        web_domain: Option<String>,
        /// `ViewNode.getWebScheme()`, if any.
        web_scheme: Option<String>,
        /// The focused node is in a WebView.
        in_webview: bool,
    },
    /// An iOS credential-provider request (§7.3): an `ASCredentialServiceIdentifier`.
    IosService {
        /// `.URL` (true) or `.domain` (false).
        is_url: bool,
        /// The identifier as iOS gives it.
        identifier: String,
    },
}

fn digests(v: &[Vec<u8>]) -> Result<Vec<[u8; 32]>> {
    v.iter()
        .map(|d| {
            <[u8; 32]>::try_from(d.as_slice())
                .map_err(|_| PvaultError::bad("a certificate digest is 32 bytes"))
        })
        .collect()
}

impl MatchContext {
    pub(crate) fn core(&self) -> Result<Context> {
        Ok(match self {
            Self::Web { url, top_url } => Context::Web {
                url: url.clone(),
                top_url: top_url.clone(),
            },
            Self::AndroidApp {
                package,
                signers,
                lineage,
                web_domain,
                web_scheme,
                in_webview,
            } => Context::Android {
                package: package.clone(),
                signers: digests(signers)?,
                lineage: digests(lineage)?,
                web_domain: web_domain.clone(),
                web_scheme: web_scheme.clone(),
                in_webview: *in_webview,
            },
            Self::IosService { is_url, identifier } => Context::IosService {
                kind: if *is_url {
                    IosServiceKind::Url
                } else {
                    IosServiceKind::Domain
                },
                identifier: identifier.clone(),
            },
        })
    }
}

/// An item for [`match_items`].
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct MatchItem {
    /// Item id (base64url).
    pub item_id: String,
    /// Title (ranking key).
    pub title: String,
    /// Last used (ranking key; larger = more recent).
    pub last_used: Option<u64>,
    /// URL entries in order.
    pub rules: Vec<UrlRule>,
}

/// One match: an item that may be offered for the context.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct MatchHit {
    /// Item id.
    pub item_id: String,
    /// `prefix`, `host+port`, `host`, `regex`, `domain`.
    pub tier: String,
    /// Flags (`insecure_page`, `cross_origin_frame`, `copy_only`, `app_unpinned`, …); empty = may
    /// be offered inline.
    pub flags: Vec<String>,
    /// The matching entry's index in the item's rules.
    pub entry_index: u32,
}

/// A sibling: a login for another subdomain of the page's registrable domain. Never filled
/// automatically; offer it behind "This login is for `stored_host`".
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct MatchSibling {
    /// Item id.
    pub item_id: String,
    /// Flags.
    pub flags: Vec<String>,
    /// The entry's index.
    pub entry_index: u32,
    /// The stored host.
    pub stored_host: String,
}

/// The matcher's answer.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct MatchOutcome {
    /// Matches, ranked.
    pub matches: Vec<MatchHit>,
    /// Siblings, ranked.
    pub siblings: Vec<MatchSibling>,
    /// `web_content_in_app` (nothing offered: manual search and copy only), `page_not_matchable`,
    /// `top_not_matchable`.
    pub warning: Option<String>,
}

fn tier(t: Tier) -> &'static str {
    match t {
        Tier::Prefix => "prefix",
        Tier::HostPort => "host+port",
        Tier::Host => "host",
        Tier::Regex => "regex",
        Tier::Domain => "domain",
    }
}

fn flags(f: &Flags) -> Vec<String> {
    f.names().into_iter().map(str::to_owned).collect()
}

fn index(i: usize) -> u32 {
    u32::try_from(i).unwrap_or(u32::MAX)
}

pub(crate) fn outcome(r: &MatchResult) -> MatchOutcome {
    MatchOutcome {
        matches: r
            .matches
            .iter()
            .map(|m| MatchHit {
                item_id: m.item_id.to_b64url(),
                tier: tier(m.tier).to_owned(),
                flags: flags(&m.flags),
                entry_index: index(m.entry_index),
            })
            .collect(),
        siblings: r
            .siblings
            .iter()
            .map(|s| MatchSibling {
                item_id: s.item_id.to_b64url(),
                flags: flags(&s.flags),
                entry_index: index(s.entry_index),
                stored_host: s.stored_host.clone(),
            })
            .collect(),
        warning: r.context_warning.as_ref().map(|w| {
            match w {
                ContextWarning::WebContentInApp { .. } => "web_content_in_app",
                ContextWarning::PageNotMatchable(_) => "page_not_matchable",
                ContextWarning::TopNotMatchable(_) => "top_not_matchable",
            }
            .to_owned()
        }),
    }
}

fn rule(r: &UrlRule) -> UrlEntry {
    if r.mode == "android_app" {
        match r
            .cert_sha256
            .iter()
            .map(|h| parse_cert_sha256(h))
            .collect::<core::result::Result<Vec<_>, _>>()
        {
            Ok(cert_sha256) => UrlEntry::AndroidApp {
                package: r.value.clone(),
                cert_sha256,
            },
            Err(_) => UrlEntry::Unreadable,
        }
    } else {
        // An empty mode is the default rule, exact host (D7), as in item drafts.
        let mode = if r.mode.is_empty() {
            WebMode::Host
        } else {
            WebMode::from_wire(&r.mode)
        };
        UrlEntry::web(r.value.clone(), mode)
    }
}

/// The matcher over a list of items (the vault's own fill path is
/// [`crate::VaultClient::fill_candidates`]). `no_sibling_hosts`: the account's extra no-sibling
/// list.
#[uniffi::export]
pub fn match_items(
    items: Vec<MatchItem>,
    context: MatchContext,
    no_sibling_hosts: Vec<String>,
) -> Result<MatchOutcome> {
    let items = items
        .into_iter()
        .map(|i| {
            Ok(ItemUrls {
                id: crate::types::parse_id(&i.item_id, "item_id", ItemId::from_b64url)?,
                urls: i.rules.iter().map(rule).collect(),
                title: i.title,
                last_used: i.last_used,
                allowed_frame_origins: Vec::new(),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let m = Matcher::new(MatcherConfig::bundled().with_account_no_sibling_hosts(no_sibling_hosts));
    Ok(outcome(&m.match_items(&items, &context.core()?)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generator_and_strength() {
        let p = generate_password(PasswordOptions::default()).unwrap();
        assert!(p.value.len() >= 16 && p.entropy_bits > 80.0);
        let p = generate_password(PasswordOptions {
            length: Some(12),
            symbols: Some(false),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(p.value.len(), 12);
        assert!(p.value.chars().all(char::is_alphanumeric));
        // Space, not Hyphen: the EFF list has hyphenated words (drop-down, t-shirt, …), so splitting a
        // hyphen-separated phrase would sometimes count 8.
        let w = generate_passphrase(7, PassphraseSeparator::Space).unwrap();
        assert_eq!(w.value.split(' ').count(), 7);
        assert!(master_password_strength(w.value.clone(), vec![]).accepted);
        let h = generate_passphrase(7, PassphraseSeparator::Hyphen).unwrap();
        assert!(h.value.split('-').count() >= 7);
        let weak = master_password_strength("password123".into(), vec![]);
        assert!(!weak.accepted);
        assert_eq!(weak.refused.as_deref(), Some("too_weak"));
        assert!(generate_passphrase(0, PassphraseSeparator::Space).is_err());
    }

    #[test]
    fn totp_rfc6238_vector() {
        // RFC 6238 appendix B, SHA-1, T = 59: 94287082 (8 digits).
        let uri = "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30";
        let c = totp_from_uri(uri.into(), 59).unwrap();
        assert_eq!(c.code, "94287082");
        assert_eq!((c.period, c.seconds_remaining), (30, 1));
        assert!(totp_from_uri("https://x".into(), 0).is_err());
    }

    #[test]
    fn matcher_host_rule_and_apps() {
        let id = |n: u8| ItemId::from_bytes([n; 16]).to_b64url();
        let web = |n, url: &str| MatchItem {
            item_id: id(n),
            title: format!("t{n}"),
            last_used: None,
            rules: vec![UrlRule {
                value: url.into(),
                mode: String::new(),
                cert_sha256: vec![],
            }],
        };
        let items = vec![
            web(1, "https://git.example.com/"),
            web(2, "https://drive.example.com/"),
        ];
        let r = match_items(
            items.clone(),
            MatchContext::Web {
                url: "https://git.example.com/login".into(),
                top_url: None,
            },
            vec![],
        )
        .unwrap();
        // D7: exact host. drive.* is at most a sibling.
        assert_eq!(r.matches.len(), 1);
        assert_eq!(r.matches[0].item_id, id(1));
        assert_eq!(r.matches[0].tier, "host");
        assert!(r.siblings.iter().all(|s| s.item_id == id(2)));
        // An iOS service identifier (domain form).
        let r = match_items(
            items,
            MatchContext::IosService {
                is_url: false,
                identifier: "git.example.com".into(),
            },
            vec![],
        )
        .unwrap();
        assert_eq!(r.matches[0].item_id, id(1));
        // An Android app entry pinned to a certificate.
        let digest = [7u8; 32];
        let app = MatchItem {
            item_id: id(3),
            title: "app".into(),
            last_used: None,
            rules: vec![UrlRule {
                value: "com.example.app".into(),
                mode: "android_app".into(),
                cert_sha256: vec![hex::encode(digest)],
            }],
        };
        let ctx = |signer: [u8; 32]| MatchContext::AndroidApp {
            package: "com.example.app".into(),
            signers: vec![signer.to_vec()],
            lineage: vec![],
            web_domain: None,
            web_scheme: None,
            in_webview: false,
        };
        let r = match_items(vec![app.clone()], ctx(digest), vec![]).unwrap();
        assert_eq!(r.matches.len(), 1);
        let r = match_items(vec![app], ctx([8; 32]), vec![]).unwrap();
        assert!(r.matches.is_empty(), "another signer never matches");
    }
}
