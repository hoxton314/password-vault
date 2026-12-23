//! Is a password the user just sent one to save (form-fill.md §7.6, D123)? A login, a new account's or
//! a changed password is; an API key pasted into a settings page, a one-time code or a Wi-Fi key
//! isn't, although the page draws the same kind of field for all of them.
//!
//! [`classify`] says what the fields of a form are; it never says "this isn't an account at all"
//! about a visible password field (§6.3 rule 2: a fill must find it). This module answers that second
//! question, from the same record plus the *shape* of the value ([`shape`]: a known key prefix, a
//! token's length). The value goes nowhere: it is looked at here and dropped.
//!
//! The answer says how sure it is. A client may ask someone else about an unsure one, with
//! [`SaveVerdict::ask`]: what the form looks like in words, without values, addresses, e-mails or
//! long numbers.

use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::text::{norm, norm_attr};
use super::vocab::{Concept, Cue};
use super::{FieldRecord, FieldType, FormIntent, PageRecord, RecordError, classify};

/// What the sent password is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SaveKind {
    /// An existing account's password.
    Login,
    /// A new account's password.
    Signup,
    /// A changed password.
    Change,
    /// A key, a token or another secret that belongs to the page's settings, not to an account here.
    Secret,
    /// A one-time code, a card's security code.
    Code,
    /// The form doesn't say.
    Unknown,
}

/// The answer.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SaveVerdict {
    /// What it is.
    pub kind: SaveKind,
    /// Whether to offer saving it.
    pub offer: bool,
    /// Whether the form (or the value) says so plainly.
    pub sure: bool,
    /// The form in words, for a second opinion on an unsure answer; absent when it is sure.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ask: Option<FormWords>,
}

/// A form in words (see [`SaveVerdict::ask`]). No values, no address of the page.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct FormWords {
    /// The password field: its label, placeholder, description, attributes.
    pub password_field: Vec<String>,
    /// Whether an account name was sent with it.
    pub has_account_name: bool,
    /// The labels of the form's other visible fields.
    pub other_fields: Vec<String>,
    /// The form's headings.
    pub headings: Vec<String>,
    /// The form's buttons and links.
    pub buttons: Vec<String>,
}

/// What a value looks like by itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    /// A key or token of a known kind (`ghp_…`, `sk-…`, a JWT, a private key).
    Key,
    /// Random text longer than people's (or the generator's default) passwords: hex, base64, a UUID.
    Token,
    /// Anything else.
    Plain,
}

/// Prefixes that only keys and tokens have, with the shortest whole value that counts.
const KEY_PREFIXES: &[(&str, usize)] = &[
    ("sk-", 20),
    ("sk_live_", 20),
    ("sk_test_", 20),
    ("pk_live_", 20),
    ("pk_test_", 20),
    ("rk_live_", 20),
    ("rk_test_", 20),
    ("whsec_", 20),
    ("ghp_", 30),
    ("gho_", 30),
    ("ghu_", 30),
    ("ghs_", 30),
    ("ghr_", 30),
    ("github_pat_", 30),
    ("glpat-", 20),
    ("gldt-", 20),
    ("glrt-", 20),
    ("xoxb-", 20),
    ("xoxp-", 20),
    ("xoxa-", 20),
    ("xoxe-", 20),
    ("xapp-", 20),
    ("AIza", 35),
    ("ya29.", 30),
    ("SG.", 40),
    ("hf_", 20),
    ("npm_", 30),
    ("pypi-", 30),
    ("dop_v1_", 40),
    ("shpat_", 30),
    ("shpss_", 30),
    ("lin_api_", 30),
    ("ntn_", 30),
    ("secret_", 30),
    ("tskey-", 20),
    ("AGE-SECRET-KEY-", 40),
    ("ops_", 60),
    ("Bearer ", 20),
    ("ssh-rsa ", 40),
    ("ssh-ed25519 ", 40),
];

/// The shape of a value. Looks at characters only; keeps and returns nothing of it.
pub fn shape(value: &str) -> Shape {
    let v = value.trim();
    let n = v.chars().count();
    if v.contains("-----BEGIN ") {
        return Shape::Key;
    }
    if KEY_PREFIXES
        .iter()
        .any(|(p, min)| n >= *min && v.starts_with(p))
    {
        return Shape::Key;
    }
    // AWS access key ids
    if n == 20
        && (v.starts_with("AKIA") || v.starts_with("ASIA"))
        && v.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    {
        return Shape::Key;
    }
    let b64 = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    };
    // a JWT: three base64url parts, the first one an object
    let parts: Vec<&str> = v.split('.').collect();
    if parts.len() == 3 && v.starts_with("eyJ") && parts.iter().all(|p| b64(p)) {
        return Shape::Key;
    }
    // user:password@ in a connection string
    if let Some((scheme, rest)) = v.split_once("://")
        && !scheme.is_empty()
        && scheme.len() <= 20
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+')
        && rest.contains('@')
    {
        return Shape::Key;
    }
    let hex = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit());
    let digits = v.bytes().filter(u8::is_ascii_digit).count();
    if n >= 32 && hex(v) && digits > 0 {
        return Shape::Token;
    }
    if n == 36 && v.split('-').map(str::len).eq([8, 4, 4, 4, 12]) && v.split('-').all(hex) {
        return Shape::Token;
    }
    // A passphrase has separators all over; a token has digits and both cases in one long run.
    if n >= 40
        && v.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+' | b'/' | b'=' | b'.' | b':')
        })
        && digits >= 3
        && v.bytes().any(|b| b.is_ascii_uppercase())
        && v.bytes().any(|b| b.is_ascii_lowercase())
    {
        return Shape::Token;
    }
    Shape::Plain
}

fn re(cell: &'static OnceLock<Regex>, pattern: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pattern).expect("save regex"))
}

/// Words of a key or another secret of a service.
fn secret_words(text: &str) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    re(
        &R,
        r"\b(api ?(keys?|tokens?|secrets?)|apikeys?|access ?(keys?|tokens?)|(secret|private|signing|encryption|license|licence|master|shared|service|deploy|ssh|gpg|pre ?shared) ?keys?|psk|(client|app|application|consumer|signing|shared|webhook) ?secrets?|secrets?|(auth|bearer|refresh|deploy|personal access|bot|registration) ?tokens?|tokens?|webhooks?|connection ?string|dsn|environment variables?|env vars?|klucz\w*|sekret\w*|token\w*|zmienn\w* srodowiskow\w*)\b",
    )
    .is_match(text)
}

/// Words of a settings form: what is typed there is for another machine or service.
fn settings_words(text: &str) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    re(
        &R,
        r"\b(settings?|preferences|configur\w*|config|integrations?|connections?|connect|servers?|host|smtp|imap|pop3|ftp|sftp|smb|ldap|mqtt|database|proxy|wi ?fi|wlan|wpa\d?|ssid|network|router|environment|variables?|credentials?|secrets?|webhooks?|backups?|api|developers?|provider|ustawieni\w*|konfigurac\w*|integracj\w*|polaczeni\w*|polacz\w*|serwer\w*|baz\w* danych|siec\w*|sieci|zmienn\w*|poswiadczen\w*|dewelop\w*|dostawc\w*)\b",
    )
    .is_match(text)
}

/// Buttons of a form that stores something, rather than letting anyone in.
fn store_words(text: &str) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    re(
        &R,
        r"\b(save|add|create|test|apply|generate|connect|update|store|deploy|import|encrypt|decrypt|zapisz|dodaj|utworz|test\w*|zastosuj|wygeneruj|polacz|zaktualizuj|importuj|zaszyfruj|odszyfruj)\b",
    )
    .is_match(text)
}

/// What a client sends: the form as it was when it was sent, which field held the password, and the
/// value for [`shape`].
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    record: PageRecord,
    group: usize,
    field: usize,
    /// An account name went with it (in the form, or on the page before).
    #[serde(default)]
    account: bool,
    #[serde(default, deserialize_with = "secret")]
    value: Zeroizing<String>,
    /// The account name and the page's host, only to keep them out of [`SaveVerdict::ask`].
    #[serde(default)]
    username: String,
    #[serde(default)]
    host: String,
}

fn secret<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Zeroizing<String>, D::Error> {
    String::deserialize(d).map(Zeroizing::new)
}

/// [`verdict`] over JSON: `{record, group, field, account, value, username, host}` in, a [`SaveVerdict`] out.
///
/// # Errors
/// [`RecordError`] for a malformed or over-limit request.
pub fn save_verdict_json(json: &str) -> Result<String, RecordError> {
    if json.len() > 300 * 1024 {
        return Err(RecordError::TooLarge);
    }
    let r: Request = serde_json::from_str(json).map_err(|_| RecordError::Malformed)?;
    r.record.check()?;
    let mut v = verdict(&r.record, r.group, r.field, r.account, shape(&r.value))
        .ok_or(RecordError::Malformed)?;
    if let Some(w) = &mut v.ask {
        w.hide(&r.username, &r.host);
    }
    serde_json::to_string(&v).map_err(|_| RecordError::Malformed)
}

/// Whether the password sent from `group`/`field` is one to save. `None` when there is no such field.
pub fn verdict(
    page: &PageRecord,
    group: usize,
    field: usize,
    account: bool,
    shape: Shape,
) -> Option<SaveVerdict> {
    let g = page.groups.get(group)?;
    let f = g.fields.get(field)?;
    let class = classify(page);
    let gc = class.groups.get(group)?;
    let fc = gc.fields.get(field)?;

    let own_visible = [norm(&f.label), norm(&f.placeholder), norm_attr(&f.aria)];
    let own_attr = norm_attr(&f.attrs);
    let near = norm(&f.near);
    let headings: Vec<String> = g.headings.iter().map(|h| norm(h)).collect();
    let buttons: Vec<String> = page
        .buttons
        .iter()
        .filter(|b| b.group.is_some_and(|i| i as usize == group))
        .map(|b| {
            norm(if b.text.trim().is_empty() {
                &b.aria
            } else {
                &b.text
            })
        })
        .collect();
    let any = |hit: &dyn Fn(&str) -> bool| headings.iter().chain(&buttons).any(|t| hit(t));
    let cue = |c: Cue| any(&|t| c.hit(t));

    let says_secret = own_visible.iter().any(|t| secret_words(t));
    let says_password = own_visible.iter().any(|t| Concept::Password.hit(t));
    let attr_secret = secret_words(&own_attr);
    let around_secret = secret_words(&near) || headings.iter().any(|t| secret_words(t));

    let answer = |kind, offer, sure| {
        Some(SaveVerdict {
            kind,
            offer,
            sure,
            ask: (!sure).then(|| words(page, group, field, account)),
        })
    };
    let secret = || answer(SaveKind::Secret, false, true);

    if fc.field_type == FieldType::Otp || fc.cc_type.is_some() || fc.field_type == FieldType::Other
    {
        return answer(SaveKind::Code, false, true);
    }
    // The field names itself: "API key", "Client secret". "Password or token" stays a password.
    if (says_secret && !says_password) || shape == Shape::Key {
        return secret();
    }
    if attr_secret && !says_password {
        return secret();
    }

    // A new password, repeated, or on a form that says what it does.
    let repeated = gc
        .fields
        .iter()
        .any(|x| x.field_type == FieldType::ConfirmPassword);
    let new_words = own_visible
        .iter()
        .any(|t| Concept::Password.hit(t) && Concept::New.hit(t));
    let is_new = matches!(
        fc.field_type,
        FieldType::NewPassword | FieldType::ConfirmPassword
    );
    let has_current = gc
        .fields
        .iter()
        .any(|x| x.field_type == FieldType::CurrentPassword);
    if repeated || cue(Cue::Change) || (is_new && (new_words || cue(Cue::Signup) || has_current)) {
        let kind = if has_current || (!cue(Cue::Signup) && gc.intent == FormIntent::ChangePassword)
        {
            SaveKind::Change
        } else {
            SaveKind::Signup
        };
        return answer(kind, true, true);
    }

    let signs_in = cue(Cue::Login) || cue(Cue::Forgot);
    if signs_in || cue(Cue::Signup) {
        let kind = if cue(Cue::Signup) && !signs_in {
            SaveKind::Signup
        } else {
            SaveKind::Login
        };
        // A settings page of a service with "Log in to …" in its menu, and a token in the field.
        let doubt = shape == Shape::Token && !account;
        return answer(kind, !doubt, !doubt);
    }

    // Nothing says it is an account. A long random value then is a key.
    let settings = any(&|t| settings_words(t)) || settings_words(&near);
    if shape == Shape::Token || (around_secret && !account) {
        return secret();
    }
    let stores = buttons.iter().any(|t| store_words(t));
    let looks_like_login = account
        && !settings
        && !stores
        && matches!(gc.intent, FormIntent::Login | FormIntent::Other);
    if looks_like_login {
        // An arrow for a button, no heading: a login more often than not.
        return answer(SaveKind::Login, true, false);
    }
    answer(SaveKind::Unknown, false, settings && stores && !account)
}

/// Parts of a host name that say what a page is for, not whose it is.
const HOST_WORDS: &[&str] = &[
    "www",
    "login",
    "logowanie",
    "auth",
    "account",
    "accounts",
    "konto",
    "panel",
    "secure",
    "admin",
    "portal",
    "cloud",
    "mail",
    "poczta",
    "bank",
    "shop",
    "sklep",
    "router",
    "server",
    "localhost",
    "sign",
    "signin",
    "signup",
    "register",
    "settings",
    "dashboard",
    "console",
    "home",
    "mobile",
];

impl FormWords {
    /// Takes the account's name and the page's own name out ("Hello alice", "Sign in to Example").
    fn hide(&mut self, username: &str, host: &str) {
        let user = username.trim();
        let mut names = vec![(user, "[name]")];
        // the name in front of an address, and its parts ("Alice Example" from alice.example@…)
        let local = user.split('@').next().unwrap_or_default();
        names.push((local, "[name]"));
        names.extend(local.split(['.', '_', '-', '+']).map(|p| (p, "[name]")));
        let labels: Vec<&str> = host.split('.').collect();
        // not the last one: "com", "pl"
        for l in &labels[..labels.len().saturating_sub(1).max(1)] {
            names.extend((!HOST_WORDS.contains(l)).then_some((*l, "[site]")));
            names.extend(
                l.split('-')
                    .filter(|p| !HOST_WORDS.contains(p))
                    .map(|p| (p, "[site]")),
            );
        }
        names.retain(|(n, _)| n.chars().count() >= 3);
        names.sort_by_key(|(n, _)| std::cmp::Reverse(n.len()));
        let hits: Vec<(Regex, &str)> = names
            .iter()
            .filter_map(|(n, with)| {
                let r = Regex::new(&format!(r"(?i)\b{}\b", regex::escape(n))).ok()?;
                Some((r, *with))
            })
            .collect();
        for t in [
            &mut self.password_field,
            &mut self.other_fields,
            &mut self.headings,
            &mut self.buttons,
        ]
        .into_iter()
        .flatten()
        {
            for (r, with) in &hits {
                if r.is_match(t) {
                    *t = r.replace_all(t, *with).into_owned();
                }
            }
        }
    }
}

/// Longest piece of text in [`FormWords`], in characters.
const MAX_WORDS: usize = 80;

/// `s` without what could be somebody's: e-mails, links, long numbers, codes of letters and digits.
fn masked(s: &str) -> String {
    static MAIL: OnceLock<Regex> = OnceLock::new();
    static LINK: OnceLock<Regex> = OnceLock::new();
    static NUMBER: OnceLock<Regex> = OnceLock::new();
    static WORD: OnceLock<Regex> = OnceLock::new();
    let s = re(&MAIL, r"[^\s@]+@[^\s@]+").replace_all(s, "[e-mail]");
    let s = re(
        &LINK,
        r"(?i)\b(?:[a-z][a-z0-9+.-]*://\S+|(?:[a-z0-9-]+\.)+[a-z]{2,}(?:[:/]\S*)?)",
    )
    .replace_all(&s, "[link]");
    let s = re(&WORD, r"[A-Za-z0-9_+/=-]{8,}").replace_all(&s, |c: &regex::Captures<'_>| {
        let w = &c[0];
        let digits = w.bytes().filter(u8::is_ascii_digit).count();
        let letters = w.bytes().any(|b| b.is_ascii_alphabetic());
        if letters && digits >= 2 {
            "[code]".to_owned()
        } else {
            w.to_owned()
        }
    });
    let s = re(&NUMBER, r"\d[\d \-]{2,}\d|\d{3,}").replace_all(&s, "[number]");
    let s = s.split_whitespace().collect::<Vec<_>>().join(" ");
    s.chars().take(MAX_WORDS).collect()
}

fn unique(texts: impl IntoIterator<Item = String>, max: usize) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for t in texts {
        if out.len() == max {
            break;
        }
        if !t.is_empty() && !out.contains(&t) {
            out.push(t);
        }
    }
    out
}

fn name_of(f: &FieldRecord) -> String {
    let t = [&f.label, &f.placeholder, &f.aria, &f.name]
        .into_iter()
        .find(|s| !s.trim().is_empty());
    masked(t.map_or("", String::as_str))
}

fn words(page: &PageRecord, group: usize, field: usize, account: bool) -> FormWords {
    let g = &page.groups[group];
    let f = &g.fields[field];
    FormWords {
        password_field: unique(
            [&f.label, &f.placeholder, &f.aria, &f.name, &f.id, &f.near].map(|s| masked(s)),
            6,
        ),
        has_account_name: account,
        other_fields: unique(
            g.fields
                .iter()
                .enumerate()
                .filter(|(i, x)| *i != field && x.visible)
                .map(|(_, x)| name_of(x)),
            12,
        ),
        headings: unique(g.headings.iter().map(|h| masked(h)), 4),
        buttons: unique(
            page.buttons
                .iter()
                .filter(|b| b.group.is_some_and(|i| i as usize == group))
                .map(|b| {
                    masked(if b.text.trim().is_empty() {
                        &b.aria
                    } else {
                        &b.text
                    })
                }),
            8,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::super::{ButtonKind, ButtonRecord, GroupRecord, LabelSource};
    use super::*;

    fn field(ty: &str, label: &str, attrs: &str) -> FieldRecord {
        FieldRecord {
            input_type: ty.into(),
            label: label.into(),
            label_source: if label.is_empty() {
                LabelSource::None
            } else {
                LabelSource::LabelFor
            },
            attrs: attrs.into(),
            max_length: -1,
            visible: true,
            ..FieldRecord::default()
        }
    }

    fn page(headings: &[&str], fields: Vec<FieldRecord>, buttons: &[&str]) -> PageRecord {
        PageRecord {
            groups: vec![GroupRecord {
                form: true,
                headings: headings.iter().map(|s| (*s).to_owned()).collect(),
                fields,
            }],
            buttons: buttons
                .iter()
                .map(|t| ButtonRecord {
                    text: (*t).to_owned(),
                    kind: ButtonKind::Submit,
                    group: Some(0),
                    ..ButtonRecord::default()
                })
                .collect(),
        }
    }

    fn ask(p: &PageRecord, field: usize, account: bool, value: &str) -> SaveVerdict {
        verdict(p, 0, field, account, shape(value)).unwrap()
    }

    #[test]
    fn logins_are_offered() {
        for (h, u, pw, b) in [
            ("Zaloguj się", "E-mail", "Hasło", "Zaloguj"),
            ("Sign in to Example", "Username", "Password", "Sign in"),
            ("", "Numer klienta", "Hasło", "Zaloguj się"),
        ] {
            let p = page(
                &[h],
                vec![field("text", u, ""), field("password", pw, "")],
                &[b],
            );
            let v = ask(&p, 1, true, "kotek123");
            assert_eq!(
                (v.kind, v.offer, v.sure),
                (SaveKind::Login, true, true),
                "{h}"
            );
            assert!(v.ask.is_none());
        }
        // a router: the password only
        let p = page(
            &["Router"],
            vec![field("password", "Password", "pwd")],
            &["Log in"],
        );
        assert!(ask(&p, 0, false, "kotek123").offer);
        // a generated password is long and random, and still a login's
        let p = page(
            &["Zaloguj się"],
            vec![field("text", "Login", ""), field("password", "Hasło", "")],
            &["Zaloguj"],
        );
        assert!(ask(&p, 1, true, "Zx8KpQ2mVn7RtY4wLc9HsD3fGj6BaE5uTqWeMoIz").offer);
    }

    #[test]
    fn new_and_changed_passwords_are_offered() {
        let p = page(
            &["Załóż konto"],
            vec![
                field("email", "E-mail", ""),
                field("password", "Hasło", ""),
                field("password", "Powtórz hasło", ""),
            ],
            &["Zarejestruj się"],
        );
        let v = ask(&p, 1, true, "kotek123");
        assert_eq!((v.kind, v.offer, v.sure), (SaveKind::Signup, true, true));
        // in the account's settings, with no account name on the form
        let p = page(
            &["Ustawienia konta", "Zmiana hasła"],
            vec![
                field("password", "Obecne hasło", ""),
                field("password", "Nowe hasło", ""),
                field("password", "Powtórz nowe hasło", ""),
            ],
            &["Zapisz"],
        );
        let v = ask(&p, 1, false, "kotek123");
        assert_eq!((v.kind, v.offer, v.sure), (SaveKind::Change, true, true));
    }

    #[test]
    fn keys_are_not() {
        for (h, label, attrs, b) in [
            ("API keys", "Secret key", "secret", "Save"),
            ("Integracje", "Klucz API", "api_key", "Zapisz"),
            ("OAuth", "Client Secret", "clientSecret", "Save changes"),
            ("Webhooks", "Signing secret", "", "Add webhook"),
            ("Environment variables", "Value", "secretValue", "Add"),
            ("Repository", "Personal access token", "", "Import"),
            ("Sieć", "Klucz Wi-Fi", "psk", "Zastosuj"),
        ] {
            let p = page(
                &[h],
                vec![
                    field("text", "Name", "name"),
                    field("password", label, attrs),
                ],
                &[b],
            );
            for account in [false, true] {
                let v = ask(&p, 1, account, "whatever");
                assert_eq!(
                    (v.kind, v.offer, v.sure),
                    (SaveKind::Secret, false, true),
                    "{label}"
                );
            }
        }
    }

    #[test]
    fn the_value_can_say_it() {
        // The form itself could be anything.
        let p = page(
            &["Połącz konto"],
            vec![field("password", "Hasło", "")],
            &["Dalej"],
        );
        for v in [
            "ghp_0123456789abcdefghijABCDEFGHIJ012345",
            "sk-proj-0123456789abcdefghij",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl",
            "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
            "6f1c9f0e-3b7a-4c61-9a53-0f6f4f0b7c11",
            "AKIAIOSFODNN7EXAMPLE",
            "postgres://user:pass@db/x",
        ] {
            assert_eq!(ask(&p, 0, false, v).kind, SaveKind::Secret, "{v}");
        }
        assert_eq!(
            shape("correct horse battery staple and four more words"),
            Shape::Plain
        );
        assert_eq!(shape("q7#Vd!2mZ.x9Kp&LwR4tBn8s"), Shape::Plain);
        assert_eq!(shape("sk-ola"), Shape::Plain);
        assert_eq!(shape(""), Shape::Plain);
    }

    #[test]
    fn settings_of_other_machines_are_not() {
        let p = page(
            &["Serwer SMTP"],
            vec![
                field("text", "Host", "host"),
                field("text", "Użytkownik", "user"),
                field("password", "Hasło", "pass"),
            ],
            &["Zapisz", "Wyślij test"],
        );
        let v = ask(&p, 2, true, "kotek123");
        assert!(!v.offer);
        // worth a second opinion, in words only
        let q = v.ask.unwrap();
        assert_eq!(q.password_field, ["Hasło"]);
        assert_eq!(q.other_fields, ["Host", "Użytkownik"]);
        assert_eq!(q.headings, ["Serwer SMTP"]);
        assert!(q.has_account_name);
    }

    #[test]
    fn a_bare_login_is_a_guess() {
        let p = page(
            &[],
            vec![field("text", "", "user"), field("password", "", "pass")],
            &[""],
        );
        let v = ask(&p, 1, true, "kotek123");
        assert_eq!((v.kind, v.offer, v.sure), (SaveKind::Login, true, false));
        assert!(!ask(&p, 1, false, "kotek123").offer);
    }

    #[test]
    fn codes_are_not() {
        let p = page(
            &["Weryfikacja dwuetapowa"],
            vec![field("password", "Kod z aplikacji", "otp")],
            &["Potwierdź"],
        );
        assert_eq!(ask(&p, 0, false, "123456").kind, SaveKind::Code);
    }

    #[test]
    fn words_hide_what_is_somebodys() {
        assert_eq!(
            masked(
                "Hello alice@example.com, card 4242 4242 4242 4242, https://a.example/x?y at vault.example.com"
            ),
            "Hello [e-mail] card [number], [link] at [link]"
        );
        assert_eq!(
            masked("Token a8Kd93nXq2 (input_7)"),
            "Token [code] (input_7)"
        );
        assert_eq!(masked(&"x".repeat(500)).len(), MAX_WORDS);
        assert_eq!(masked("Hasło (min. 8 znaków)"), "Hasło (min. 8 znaków)");
    }

    #[test]
    fn words_hide_the_account_and_the_site() {
        let p = page(
            &["Hello Alice Example", "Acme settings: alice.example"],
            vec![field("password", "Your acme password", "")],
            &["Save"],
        );
        let req = |user: &str, host: &str| {
            let r = serde_json::json!({ "record": p, "group": 0, "field": 0, "account": true, "value": "x", "username": user, "host": host });
            let v: serde_json::Value =
                serde_json::from_str(&save_verdict_json(&r.to_string()).unwrap()).unwrap();
            v["ask"].clone()
        };
        let q = req("alice.example@example.com", "login.acme.com");
        assert_eq!(
            q["headings"],
            serde_json::json!(["Hello [name] [name]", "[site] settings: [link]"])
        );
        assert_eq!(q["password_field"][0], "Your [site] password");
        // words that say what the page is for stay
        let q = req("", "settings.pl");
        assert_eq!(q["headings"][1], "Acme settings: [link]");
    }

    #[test]
    fn json() {
        let p = page(&["API"], vec![field("password", "API key", "")], &["Save"]);
        let req = serde_json::json!({ "record": p, "group": 0, "field": 0, "value": "x" });
        assert_eq!(
            save_verdict_json(&req.to_string()).unwrap(),
            r#"{"kind":"secret","offer":false,"sure":true}"#
        );
        let req = serde_json::json!({ "record": p, "group": 0, "field": 3, "value": "x" });
        assert!(save_verdict_json(&req.to_string()).is_err());
        assert!(save_verdict_json("{}").is_err());
    }
}
