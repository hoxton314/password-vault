//! Items between core's model and the IPC shapes.
//!
//! Field ids in [`ItemView`](pvault_native::ipc::ItemView) and [`FieldDraft`]: a built-in field is
//! reported with its [`kinds`] name as the id (`username`, `password`, `otp`, `body`, `number`,
//! `given_name`, `private_key`, …) and a display type (`text`, `hidden`, `otp`) as the kind. Lists
//! get a suffix after the first entry: identity `email`, `email:1`, …, `phone`, `phone:1`, … (kind
//! `email` / `phone`); keyring attributes are `attr:<name>` (kind `attribute`, label = name).
//! Besides those:
//!
//! | Id | What |
//! |---|---|
//! | `notes` | the notes (reveal only; drafts carry them in `notes` / `keep_notes`) |
//! | `cf:<id>` | a custom field |
//! | `row:<id>` | a row of a form recipe: keep it, change its literal, or leave it out |
//! | `history:<n>` | reveal only: password `n` of a login's history (0 = newest) |
//! | `attachment:<id>` | reveal only: an attachment's name (the gate before a download) |
//!
//! The built-in `otp` is never revealed or copied (codes only, D112, TM-R61); a draft keeps it or
//! replaces it from an `otpauth://` URI.
//!
//! A draft carries the item's whole field list: a field with `keep = true` keeps its stored value,
//! a field missing from the list is deleted, a field without an id whose `kind` isn't a built-in name
//! of the item's type is a new custom field. Derived ssh fields (`public_key`, `fingerprint`,
//! `key_type`) are ignored in drafts. Notes are kept with `keep_notes`. Every value from `details` is
//! concealed (no value in the view); custom fields are concealed when masked or when the item is
//! flagged `sensitive` (D24).

use std::collections::BTreeMap;

use pvault_core::model::{
    Address, AgentPolicy, AllowedFrameOrigin, AndroidAppEntry, CardDetails, CardOverview,
    CommonDetails, CommonOverview, ConfirmMode, CustomField, CustomFieldId, Details, DetailsBody,
    Extra, FieldKind, FormRecipeDetails, FrameOriginEntry, HistoryEntry, HistoryReason, HistoryVia,
    IdentityDetails, IdentityOverview, KEYRING_DEFAULT_CONTENT_TYPE, KeyringSecretDetails,
    KeyringSecretOverview, LoginDetails, LoginOverview, MAX_HISTORY, MAX_RECIPE_TEXT,
    MAX_TAG_CHARS, MAX_TAGS, Otp, OtpAlg, OtpKind, Overview, OverviewBody, RecipeFieldEntry,
    RecipeValue, SecureNoteDetails, SshKeyDetails, SshKeyOverview, UrlEntry, WebEntry, WebMode,
};
use pvault_core::otp::{
    Digits, OtpAlgorithm, OtpConfig, OtpSecret, Period, parse_otpauth_uri, totp,
    totp_seconds_remaining,
};
use pvault_core::rng::OsRng;
use pvault_core::secret::{SecretBytes, SecretString};
use pvault_native::ipc::{
    AttachmentView, ErrorCode, FieldCorrectionView, FieldDraft, FieldView, FrameOriginView,
    HistoryEntryView, IpcError, ItemDraft, ItemFilter, ItemSummary, SecretField, UrlEntryView,
    kinds,
};

use super::errors::{bad, internal};
use pvault_core::encoding::{ItemId, VaultId};

/// The kind name of an overview body; `None` for items the user doesn't list (folders, the vault
/// settings, the rotation log).
pub(crate) fn kind_name(body: &OverviewBody) -> Option<&'static str> {
    match body {
        OverviewBody::Login(_) => Some(kinds::LOGIN),
        OverviewBody::SecureNote => Some(kinds::SECURE_NOTE),
        OverviewBody::Card(_) => Some(kinds::CARD),
        OverviewBody::Identity(_) => Some(kinds::IDENTITY),
        OverviewBody::SshKey(_) => Some(kinds::SSH_KEY),
        OverviewBody::KeyringSecret(_) => Some(kinds::KEYRING_SECRET),
        OverviewBody::FormRecipe(_) => Some(kinds::FORM_RECIPE),
        OverviewBody::Unknown(_) => Some("unknown"),
        OverviewBody::Folder(_) | OverviewBody::VaultSettings(_) | OverviewBody::RotationLog(_) => {
            None
        }
    }
}

/// Mode name of an Android app entry in [`UrlEntryView::mode`].
const ANDROID_APP: &str = "android_app";

fn web_urls(ov: &Overview) -> Vec<String> {
    match &ov.body {
        OverviewBody::Login(l) => l
            .urls
            .iter()
            .filter_map(|u| match u {
                UrlEntry::Web(w) => Some(w.value.clone()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// The URL entries of a login with their rules (entries of unknown kinds are left out).
fn url_views(ov: &Overview) -> Vec<UrlEntryView> {
    let OverviewBody::Login(l) = &ov.body else {
        return Vec::new();
    };
    l.urls
        .iter()
        .filter_map(|u| match u {
            UrlEntry::Web(w) => Some(UrlEntryView {
                value: w.value.clone(),
                mode: w.mode.as_str().to_owned(),
                cert_sha256: Vec::new(),
            }),
            UrlEntry::AndroidApp(a) => Some(UrlEntryView {
                value: a.package.clone(),
                mode: ANDROID_APP.to_owned(),
                cert_sha256: a.cert_sha256.iter().map(hex::encode).collect(),
            }),
            UrlEntry::Raw(_) => None,
        })
        .collect()
}

pub(crate) fn ms(t: u64) -> i64 {
    i64::try_from(t).unwrap_or(i64::MAX)
}

/// The list entry of an item (no secrets); `None` for items the user doesn't list.
pub(crate) fn summary(
    vault: VaultId,
    item: ItemId,
    revision: u64,
    ov: &Overview,
) -> Option<ItemSummary> {
    let login = match &ov.body {
        OverviewBody::Login(l) => Some(l),
        _ => None,
    };
    Some(ItemSummary {
        id: item.to_b64url(),
        vault: vault.to_b64url(),
        kind: kind_name(&ov.body)?.to_owned(),
        title: ov.common.title.clone(),
        subtitle: match &ov.body {
            OverviewBody::Login(l) => l.username.clone(),
            OverviewBody::Card(c) if !c.last4.is_empty() => {
                Some(format!("{} •••• {}", c.brand, c.last4).trim().to_owned())
            }
            OverviewBody::Identity(i) => i.display_name.clone().or_else(|| i.email.clone()),
            OverviewBody::SshKey(s) => Some(s.fingerprint.clone()),
            OverviewBody::FormRecipe(r) => r.site.clone(),
            _ => None,
        },
        urls: web_urls(ov),
        favorite: ov.common.favourite,
        trashed: ov.common.trashed_at.is_some(),
        revision,
        sensitive: ov.common.sensitive,
        tags: ov.common.tags.clone(),
        needs_rotation: login
            .and_then(|l| l.rotation.as_ref())
            .is_some_and(|r| r.needs_rotation),
        conflict_of: ov.common.conflict_of.map(|c| c.to_b64url()),
        otp_kind: login
            .and_then(|l| l.otp_kind.as_ref())
            .map(|k| k.as_str().to_owned()),
        archived: ov.common.archived_at.is_some(),
        updated_ms: ms(ov.common.updated_at),
        attachment_count: ov
            .common
            .attachment_count
            .map_or(0, |n| u32::try_from(n).unwrap_or(u32::MAX)),
        url_entries: url_views(ov),
        icon: super::icons::summary_key(ov),
    })
}

/// Whether `s` passes `filter`.
pub(crate) fn matches(s: &ItemSummary, filter: &ItemFilter) -> bool {
    if s.trashed && !filter.include_trashed {
        return false;
    }
    if filter.vault.as_ref().is_some_and(|v| *v != s.vault) {
        return false;
    }
    match filter.query.as_deref().map(str::trim) {
        None | Some("") => true,
        Some(q) => {
            let q = q.to_lowercase();
            s.title.to_lowercase().contains(&q)
                || s.subtitle
                    .as_ref()
                    .is_some_and(|u| u.to_lowercase().contains(&q))
                || s.urls.iter().any(|u| u.to_lowercase().contains(&q))
                || s.tags.iter().any(|t| t.to_lowercase().contains(&q))
        }
    }
}

fn secret(field: SecretField) -> Result<SecretString, IpcError> {
    field
        .into_secret_string()
        .ok_or_else(|| bad("a value is not UTF-8"))
}

fn non_empty(s: SecretString) -> Option<SecretString> {
    (!s.is_empty()).then_some(s)
}

/// A new item's parts for `kind` (placeholders the draft fills in).
pub(crate) fn new_parts(kind: &str, now: u64) -> Result<(Overview, Details), IpcError> {
    let common = CommonOverview::new("", now);
    let empty = || SecretString::from_str_copy("");
    let (ob, db) = match kind {
        kinds::LOGIN => (
            OverviewBody::Login(LoginOverview::default()),
            DetailsBody::Login(LoginDetails::default()),
        ),
        kinds::SECURE_NOTE => (
            OverviewBody::SecureNote,
            DetailsBody::SecureNote(SecureNoteDetails { body: empty() }),
        ),
        kinds::CARD => (
            OverviewBody::Card(CardOverview {
                brand: String::new(),
                last4: String::new(),
                cardholder: None,
                exp_month: None,
                exp_year: None,
            }),
            DetailsBody::Card(CardDetails {
                number: empty(),
                cvv: None,
                pin: None,
                valid_from: None,
            }),
        ),
        kinds::IDENTITY => (
            OverviewBody::Identity(IdentityOverview::default()),
            DetailsBody::Identity(IdentityDetails::default()),
        ),
        kinds::SSH_KEY => (
            OverviewBody::SshKey(SshKeyOverview {
                key_type: String::new(),
                public_key: String::new(),
                fingerprint: String::new(),
                comment: None,
                agent: AgentPolicy::default(),
            }),
            DetailsBody::SshKey(SshKeyDetails {
                private_key: SecretBytes::from_slice(b""),
                passphrase: None,
            }),
        ),
        kinds::KEYRING_SECRET => (
            OverviewBody::KeyringSecret(KeyringSecretOverview::default()),
            DetailsBody::KeyringSecret(KeyringSecretDetails::new(SecretBytes::from_slice(b""))),
        ),
        other => {
            return Err(bad(format!(
                "items of kind {other:?} can't be created here"
            )));
        }
    };
    Ok((
        Overview::new(common, ob),
        Details::new(CommonDetails::default(), db),
    ))
}

/// The model's `Otp` for a parsed `otpauth://` URI (as core's importer builds it).
fn model_otp(cfg: &OtpConfig) -> Otp {
    let (kind, period, counter) = match cfg.kind {
        pvault_core::otp::OtpKind::Totp { period } => {
            (OtpKind::Totp, Some(u64::from(period.get())), None)
        }
        pvault_core::otp::OtpKind::Hotp { counter } => (OtpKind::Hotp, None, Some(counter)),
    };
    Otp {
        kind,
        secret: SecretBytes::from_slice(cfg.secret.expose_secret()),
        alg: match cfg.algorithm {
            OtpAlgorithm::Sha1 => OtpAlg::Sha1,
            OtpAlgorithm::Sha256 => OtpAlg::Sha256,
            OtpAlgorithm::Sha512 => OtpAlg::Sha512,
        },
        digits: u64::from(cfg.digits.get()),
        period,
        counter,
        issuer: cfg.issuer.clone(),
        label: cfg.label.clone(),
        extra: Extra::default(),
    }
}

/// The current TOTP code of a login: `(code, period, seconds left)`.
pub(crate) fn otp_code(det: &Details, unix_s: u64) -> Result<(SecretString, u32, u32), IpcError> {
    let DetailsBody::Login(l) = &det.body else {
        return Err(IpcError::new(ErrorCode::NotFound, "not a login"));
    };
    let o = l
        .otp
        .as_ref()
        .ok_or_else(|| IpcError::new(ErrorCode::NotFound, "this login has no OTP"))?;
    if !o.is_usable() {
        return Err(bad("this OTP's settings aren't supported"));
    }
    if o.kind != OtpKind::Totp {
        // HOTP: the counter is written before a code is shown (audit C6), so only
        // `Request::OtpHotpNext` makes one (`authenticator.rs`); reading a code never steps it.
        return Err(bad("hotp_needs_step"));
    }
    let period = Period::new(u32::try_from(o.period_or_default()).map_err(|_| bad("period"))?)
        .map_err(|e| bad(e.code()))?;
    let digits = Digits::new(u8::try_from(o.digits).map_err(|_| bad("digits"))?)
        .map_err(|e| bad(e.code()))?;
    let alg = match o.alg {
        OtpAlg::Sha256 => OtpAlgorithm::Sha256,
        OtpAlg::Sha512 => OtpAlgorithm::Sha512,
        _ => OtpAlgorithm::Sha1,
    };
    let seed = OtpSecret::from_bytes(SecretBytes::from_slice(o.secret.expose_secret()))
        .map_err(|e| bad(e.code()))?;
    let code = totp(&seed, alg, digits, period, unix_s);
    Ok((code, period.get(), totp_seconds_remaining(period, unix_s)))
}

// --- drafts -------------------------------------------------------------------------------------

const LOGIN_FIELDS: &[&str] = &[kinds::USERNAME, kinds::PASSWORD, kinds::OTP];
const NOTE_FIELDS: &[&str] = &[kinds::NOTE_BODY];
const CARD_FIELDS: &[&str] = &[
    kinds::CARD_HOLDER,
    kinds::CARD_BRAND,
    kinds::CARD_NUMBER,
    kinds::CARD_EXP_MONTH,
    kinds::CARD_EXP_YEAR,
    kinds::CARD_CVV,
    kinds::CARD_PIN,
    kinds::CARD_VALID_FROM,
];
const IDENTITY_FIELDS: &[&str] = &[
    kinds::ID_HONORIFIC,
    kinds::ID_GIVEN_NAME,
    kinds::ID_MIDDLE_NAME,
    kinds::ID_FAMILY_NAME,
    kinds::ID_DISPLAY_NAME,
    kinds::ID_BIRTH_DATE,
    kinds::ID_EMAIL,
    kinds::ID_PHONE,
    kinds::ID_COMPANY,
    kinds::ID_ADDRESS_LINE1,
    kinds::ID_ADDRESS_LINE2,
    kinds::ID_CITY,
    kinds::ID_REGION,
    kinds::ID_POSTAL_CODE,
    kinds::ID_COUNTRY,
    kinds::ID_NATIONAL_ID,
    kinds::ID_PASSPORT_NO,
    kinds::ID_LICENCE_NO,
];
const SSH_FIELDS: &[&str] = &[
    kinds::SSH_PRIVATE_KEY,
    kinds::SSH_PASSPHRASE,
    kinds::SSH_COMMENT,
    kinds::SSH_AGENT_EXPOSE,
    kinds::SSH_AGENT_CONFIRM,
    kinds::SSH_AGENT_ALLOW_FORWARDED,
];
/// Derived from the private key; ignored in drafts.
const SSH_DERIVED: &[&str] = &[
    kinds::SSH_PUBLIC_KEY,
    kinds::SSH_FINGERPRINT,
    kinds::SSH_KEY_TYPE,
];
const KEYRING_FIELDS: &[&str] = &[
    kinds::KEYRING_SECRET_VALUE,
    kinds::KEYRING_CONTENT_TYPE,
    kinds::KEYRING_ATTRIBUTE,
];

fn builtin_names(kind: &str) -> &'static [&'static str] {
    match kind {
        kinds::LOGIN => LOGIN_FIELDS,
        kinds::SECURE_NOTE => NOTE_FIELDS,
        kinds::CARD => CARD_FIELDS,
        kinds::IDENTITY => IDENTITY_FIELDS,
        kinds::SSH_KEY => SSH_FIELDS,
        kinds::KEYRING_SECRET => KEYRING_FIELDS,
        _ => &[],
    }
}

/// Whether `name` is a built-in field of some item type and not also a custom field kind.
fn foreign_builtin(name: &str) -> bool {
    [
        LOGIN_FIELDS,
        NOTE_FIELDS,
        CARD_FIELDS,
        IDENTITY_FIELDS,
        SSH_FIELDS,
        SSH_DERIVED,
        KEYRING_FIELDS,
    ]
    .iter()
    .any(|l| l.contains(&name))
        && !FieldKind::parse(name.to_owned()).is_known()
}

/// Which built-in field (by name) a draft field targets; `None` for a custom field.
fn builtin_of(kind: &str, f: &FieldDraft) -> Result<Option<String>, IpcError> {
    let names = builtin_names(kind);
    match f.id.as_deref() {
        Some(id) if names.contains(&id) => Ok(Some(id.to_owned())),
        Some(id) if kind == kinds::SSH_KEY && SSH_DERIVED.contains(&id) => Ok(Some(id.to_owned())),
        Some(id) if id.starts_with("cf:") => Ok(None),
        Some(id) => {
            let base = match id.split_once(':') {
                Some((b @ (kinds::ID_EMAIL | kinds::ID_PHONE), n))
                    if kind == kinds::IDENTITY && n.parse::<usize>().is_ok() =>
                {
                    b
                }
                Some(("attr", _)) if kind == kinds::KEYRING_SECRET => kinds::KEYRING_ATTRIBUTE,
                _ => return Err(bad("unknown field id")),
            };
            Ok(Some(base.to_owned()))
        }
        None if names.contains(&f.kind.as_str()) => Ok(Some(f.kind.clone())),
        None if kind == kinds::SSH_KEY && SSH_DERIVED.contains(&f.kind.as_str()) => {
            Ok(Some(f.kind.clone()))
        }
        None if foreign_builtin(&f.kind) => Err(bad(format!(
            "an item of kind {kind} has no field {:?}",
            f.kind
        ))),
        None => Ok(None),
    }
}

/// A draft value of a built-in field.
enum V {
    /// A new value (or a kept one, read back as text).
    New(SecretString),
    /// Keep the stored value as it is (OTP, ssh private key, keyring secret: not round-tripped
    /// through text).
    Kept,
}

/// The built-in fields of a draft: `(name, label, value)` in draft order.
struct Builtins(Vec<(String, String, V)>);

impl Builtins {
    fn take(&mut self, name: &str) -> Vec<(String, V)> {
        let mut out = Vec::new();
        let mut rest = Vec::new();
        for (n, label, v) in self.0.drain(..) {
            if n == name {
                out.push((label, v));
            } else {
                rest.push((n, label, v));
            }
        }
        self.0 = rest;
        out
    }

    fn one(&mut self, name: &str) -> Result<Option<V>, IpcError> {
        let mut all = self.take(name);
        if all.len() > 1 {
            return Err(bad(format!("field {name:?} is given twice")));
        }
        Ok(all.pop().map(|(_, v)| v))
    }

    /// A text value; empty = none.
    fn text(&mut self, name: &str) -> Result<Option<SecretString>, IpcError> {
        match self.one(name)? {
            None => Ok(None),
            Some(V::New(s)) => Ok(non_empty(s)),
            Some(V::Kept) => Err(internal("kept value not resolved")),
        }
    }

    /// A plain (overview) text value, trimmed; empty = none.
    fn plain(&mut self, name: &str) -> Result<Option<String>, IpcError> {
        Ok(self
            .text(name)?
            .map(|s| s.expose_secret().trim().to_owned())
            .filter(|s| !s.is_empty()))
    }

    fn texts(&mut self, name: &str) -> Result<Vec<SecretString>, IpcError> {
        let mut out = Vec::new();
        for (_, v) in self.take(name) {
            match v {
                V::New(s) => out.extend(non_empty(s)),
                V::Kept => return Err(internal("kept value not resolved")),
            }
        }
        Ok(out)
    }

    fn finish(self) -> Result<(), IpcError> {
        match self.0.first() {
            None => Ok(()),
            Some((n, _, _)) => Err(bad(format!("this kind of item has no field {n:?}"))),
        }
    }
}

/// Built-ins whose kept value stays as stored (not read back as text).
const KEPT_RAW: &[&str] = &[
    kinds::OTP,
    kinds::SSH_PRIVATE_KEY,
    kinds::KEYRING_SECRET_VALUE,
];

fn parse_bool(name: &str, s: Option<String>, default: bool) -> Result<bool, IpcError> {
    match s.map(|s| s.to_ascii_lowercase()) {
        None => Ok(default),
        Some(v) => match v.as_str() {
            "true" | "yes" | "on" | "1" => Ok(true),
            "false" | "no" | "off" | "0" => Ok(false),
            _ => Err(bad(format!("{name}: \"true\" or \"false\""))),
        },
    }
}

/// The card brand from the number's prefix (a hint shown in lists; "" when unknown).
fn card_brand(number: &str) -> String {
    let d: String = number.chars().filter(char::is_ascii_digit).collect();
    let p = |n: usize| d.get(..n).and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
    let brand = if d.starts_with('4') {
        "Visa"
    } else if (51..=55).contains(&p(2)) || (2221..=2720).contains(&p(4)) {
        "Mastercard"
    } else if matches!(p(2), 34 | 37) {
        "American Express"
    } else if d.starts_with("6011") || d.starts_with("65") {
        "Discover"
    } else {
        ""
    };
    brand.to_owned()
}

/// What an OpenSSH private key gives the overview: `(key_type, public_key, fingerprint, comment)`.
/// Works for keys encrypted with their own passphrase too (the public half is in clear).
fn ssh_public_parts(private: &[u8]) -> Result<(String, String, String, String), IpcError> {
    let key = ssh_key::PrivateKey::from_openssh(private).map_err(|_| {
        bad("the private key does not parse (an OpenSSH private-key file is needed)")
    })?;
    let public = key.public_key();
    let line = ssh_key::PublicKey::new(public.key_data().clone(), "")
        .to_openssh()
        .map_err(|_| bad("the public key can't be encoded"))?;
    Ok((
        public.algorithm().as_str().to_owned(),
        line,
        public.fingerprint(ssh_key::HashAlg::Sha256).to_string(),
        key.comment().to_string(),
    ))
}

/// Checks tags before the core normalises them on write (its error would be an internal one).
fn check_tags(tags: &[String]) -> Result<(), IpcError> {
    let n = tags.iter().filter(|t| !t.trim().is_empty()).count();
    if n > MAX_TAGS {
        return Err(bad(format!("at most {MAX_TAGS} tags")));
    }
    if tags
        .iter()
        .any(|t| t.trim().chars().count() > MAX_TAG_CHARS)
    {
        return Err(bad(format!(
            "a tag is longer than {MAX_TAG_CHARS} characters"
        )));
    }
    Ok(())
}

/// The login URL list of a draft: `url_entries` when given (rules as sent), else `urls` with the
/// stored rule of each value already there (new values: `host`, D7). Entries the IPC can't show
/// (unknown kinds) are kept; with `urls` only, Android entries are kept too.
fn draft_urls(
    stored: &[UrlEntry],
    urls: Vec<String>,
    entries: Option<Vec<UrlEntryView>>,
) -> Result<Vec<UrlEntry>, IpcError> {
    let mut out: Vec<UrlEntry> = Vec::new();
    let Some(entries) = entries else {
        for u in urls {
            let kept = stored
                .iter()
                .find(|e| matches!(e, UrlEntry::Web(w) if w.value == u))
                .cloned();
            out.push(kept.unwrap_or_else(|| UrlEntry::web(u)));
        }
        out.extend(
            stored
                .iter()
                .filter(|e| !matches!(e, UrlEntry::Web(_)))
                .cloned(),
        );
        return Ok(out);
    };
    for e in entries {
        let value = e.value.trim().to_owned();
        if value.is_empty() {
            continue;
        }
        if e.mode == ANDROID_APP {
            let mut pins = Vec::new();
            for h in &e.cert_sha256 {
                let mut d = [0u8; 32];
                hex::decode_to_slice(h.trim().replace(':', ""), &mut d)
                    .map_err(|_| bad("cert_sha256: 64 hex digits"))?;
                pins.push(d);
            }
            let extra = stored
                .iter()
                .find_map(|s| match s {
                    UrlEntry::AndroidApp(a) if a.package == value => Some(a.extra.clone()),
                    _ => None,
                })
                .unwrap_or_default();
            out.push(UrlEntry::AndroidApp(AndroidAppEntry {
                package: value,
                cert_sha256: pins,
                extra,
            }));
        } else {
            let mode = if e.mode.is_empty() {
                WebMode::Host
            } else {
                WebMode::parse(e.mode)
            };
            let extra = stored
                .iter()
                .find_map(|s| match s {
                    UrlEntry::Web(w) if w.value == value => Some(w.extra.clone()),
                    _ => None,
                })
                .unwrap_or_default();
            out.push(UrlEntry::Web(WebEntry { value, mode, extra }));
        }
    }
    out.extend(
        stored
            .iter()
            .filter(|e| matches!(e, UrlEntry::Raw(_)))
            .cloned(),
    );
    Ok(out)
}

/// The D49 frame allowances of a draft (D65, url-matching §3): the given entries, each checked by
/// the matcher's rules (`validate_allowed_frame_origin`), duplicates dropped; malformed stored entries
/// are kept (inert), like unknown URL entries.
fn draft_frame_origins(
    stored: &[FrameOriginEntry],
    given: Vec<FrameOriginView>,
) -> Result<Vec<FrameOriginEntry>, IpcError> {
    let mut out: Vec<FrameOriginEntry> = Vec::new();
    for f in given {
        let a = pvault_core::matcher::AllowedFrameOrigin {
            origin: f.origin,
            top: f.top,
        };
        pvault_core::matcher::validate_allowed_frame_origin(&a)
            .map_err(|e| bad(format!("allowed_frame_origins: {}", e.code())))?;
        let extra = stored
            .iter()
            .find_map(|s| match s {
                FrameOriginEntry::Valid(v) if v.origin == a.origin && v.top == a.top => {
                    Some(v.extra.clone())
                }
                _ => None,
            })
            .unwrap_or_default();
        let dup = out.iter().any(
            |e| matches!(e, FrameOriginEntry::Valid(v) if v.origin == a.origin && v.top == a.top),
        );
        if !dup {
            out.push(FrameOriginEntry::Valid(AllowedFrameOrigin {
                origin: a.origin,
                top: a.top,
                extra,
            }));
        }
    }
    out.extend(
        stored
            .iter()
            .filter(|e| matches!(e, FrameOriginEntry::Raw(_)))
            .cloned(),
    );
    Ok(out)
}

/// Applies `draft` to the parts (module docs for the rules).
pub(crate) fn apply_draft(
    ov: &mut Overview,
    det: &mut Details,
    draft: ItemDraft,
    now: u64,
) -> Result<(), IpcError> {
    let kind = kind_name(&ov.body).unwrap_or("unknown");
    if kind != draft.kind {
        return Err(bad("the item's kind can't change"));
    }
    let keep_missing = || bad("a kept field has no stored value");
    if let Some(t) = &draft.tags {
        check_tags(t)?;
    }
    let has_urls =
        !draft.urls.is_empty() || draft.url_entries.as_ref().is_some_and(|e| !e.is_empty());
    if has_urls && kind != kinds::LOGIN {
        return Err(bad("only logins have URLs"));
    }
    if draft
        .allowed_frame_origins
        .as_ref()
        .is_some_and(|f| !f.is_empty())
        && kind != kinds::LOGIN
    {
        return Err(bad("only logins have frame allowances"));
    }

    let mut fields = draft.fields;
    if let DetailsBody::FormRecipe(r) = &mut det.body {
        fields = recipe_rows(r, fields)?;
    }

    // Split the fields; kept built-ins are read back now, before anything changes.
    let mut builtins = Builtins(Vec::new());
    let mut old_custom: Vec<CustomField> = std::mem::take(&mut det.common.custom_fields);
    let mut custom = Vec::new();
    for f in fields {
        match builtin_of(kind, &f)? {
            Some(name) if SSH_DERIVED.contains(&name.as_str()) => {}
            Some(name) => {
                let v = if !f.keep {
                    V::New(secret(f.value)?)
                } else if KEPT_RAW.contains(&name.as_str()) {
                    V::Kept
                } else {
                    let id = f.id.as_deref().ok_or_else(keep_missing)?;
                    V::New(reveal_field(ov, det, id).map_err(|_| keep_missing())?)
                };
                // A keyring attribute's name is its label (a kept one may be renamed).
                builtins.0.push((name, f.label, v));
            }
            None => {
                // The desktop names custom kinds `custom_<kind>` (proto `kinds::CUSTOM_*`).
                let fk = FieldKind::parse(match f.kind.strip_prefix("custom_") {
                    Some(k) => k.to_owned(),
                    None => f.kind,
                });
                match f.id {
                    Some(id) => {
                        let cid = id
                            .strip_prefix("cf:")
                            .and_then(|s| CustomFieldId::from_b64url(s).ok())
                            .ok_or_else(|| bad("unknown field id"))?;
                        let pos = old_custom
                            .iter()
                            .position(|c| c.id == cid)
                            .ok_or_else(|| bad("unknown field id"))?;
                        let old = old_custom.swap_remove(pos);
                        let value = if f.keep { old.value } else { secret(f.value)? };
                        custom.push(CustomField {
                            id: cid,
                            label: f.label,
                            kind: fk,
                            value,
                            extra: old.extra,
                        });
                    }
                    None if f.keep => return Err(keep_missing()),
                    None => custom.push(CustomField {
                        id: CustomFieldId::random(&mut OsRng).map_err(|_| internal("rng"))?,
                        label: f.label,
                        kind: fk,
                        value: secret(f.value)?,
                        extra: Extra::default(),
                    }),
                }
            }
        }
    }

    ov.common.title = draft.title;
    ov.common.favourite = draft.favorite;
    ov.common.updated_at = now;
    if let Some(s) = draft.sensitive {
        ov.common.sensitive = s;
    }
    if let Some(t) = draft.tags {
        ov.common.tags = t;
    }
    det.common.custom_fields = custom;
    if !draft.keep_notes {
        det.common.notes = draft.notes.map(secret).transpose()?.and_then(non_empty);
    }

    let b = &mut builtins;
    match (&mut ov.body, &mut det.body) {
        (OverviewBody::Login(lo), DetailsBody::Login(ld)) => {
            let username = b
                .text(kinds::USERNAME)?
                .map(|v| v.expose_secret().to_owned());
            let password = b.text(kinds::PASSWORD)?;
            let otp = match b.one(kinds::OTP)? {
                None => None,
                Some(V::Kept) => Some(ld.otp.take().ok_or_else(keep_missing)?),
                Some(V::New(uri)) => match non_empty(uri) {
                    None => None,
                    Some(uri) => Some(model_otp(
                        &parse_otpauth_uri(uri.expose_secret())
                            .map_err(|e| bad(format!("otp: {}", e.code())))?,
                    )),
                },
            };
            let had_password = ld.password.take();
            let changed = match (&had_password, &password) {
                (Some(a), Some(b)) => a.expose_secret() != b.expose_secret(),
                (None, None) => false,
                _ => true,
            };
            if changed {
                if let Some(old) = had_password {
                    ld.history.insert(
                        0,
                        HistoryEntry {
                            password: old,
                            retired_at: now,
                            reason: HistoryReason::Edited,
                            via: Some(HistoryVia::Manual),
                            extra: Extra::default(),
                        },
                    );
                    ld.history.truncate(MAX_HISTORY);
                }
                lo.password_updated_at = Some(now);
            }
            lo.username = username;
            lo.has_password = password.is_some();
            ld.password = password;
            lo.otp_kind = otp.as_ref().map(|o| o.kind.clone());
            ld.otp = otp;
            lo.urls = draft_urls(&lo.urls, draft.urls, draft.url_entries)?;
            if let Some(f) = draft.allowed_frame_origins {
                lo.allowed_frame_origins = draft_frame_origins(&lo.allowed_frame_origins, f)?;
            }
        }
        (_, DetailsBody::SecureNote(n)) => {
            n.body = b
                .text(kinds::NOTE_BODY)?
                .unwrap_or_else(|| SecretString::from_str_copy(""));
        }
        (OverviewBody::Card(co), DetailsBody::Card(cd)) => {
            cd.number = b
                .text(kinds::CARD_NUMBER)?
                .ok_or_else(|| bad("a card needs its number"))?;
            cd.cvv = b.text(kinds::CARD_CVV)?;
            cd.pin = b.text(kinds::CARD_PIN)?;
            cd.valid_from = b.plain(kinds::CARD_VALID_FROM)?;
            co.cardholder = b.plain(kinds::CARD_HOLDER)?;
            co.brand = b
                .plain(kinds::CARD_BRAND)?
                .unwrap_or_else(|| card_brand(cd.number.expose_secret()));
            co.exp_month = match b.plain(kinds::CARD_EXP_MONTH)? {
                None => None,
                Some(m) => Some(
                    m.parse::<u8>()
                        .ok()
                        .filter(|m| (1..=12).contains(m))
                        .ok_or_else(|| bad("exp_month: 1 to 12"))?,
                ),
            };
            co.exp_year = match b.plain(kinds::CARD_EXP_YEAR)? {
                None => None,
                Some(y) => Some(y.parse::<u64>().map_err(|_| bad("exp_year: a year"))?),
            };
            co.last4 = cd.last4();
        }
        (OverviewBody::Identity(io), DetailsBody::Identity(id)) => {
            id.honorific = b.text(kinds::ID_HONORIFIC)?;
            id.given_name = b.text(kinds::ID_GIVEN_NAME)?;
            id.middle_name = b.text(kinds::ID_MIDDLE_NAME)?;
            id.family_name = b.text(kinds::ID_FAMILY_NAME)?;
            id.birth_date = b.text(kinds::ID_BIRTH_DATE)?;
            id.emails = b.texts(kinds::ID_EMAIL)?;
            id.phones = b.texts(kinds::ID_PHONE)?;
            id.company = b.text(kinds::ID_COMPANY)?;
            id.national_id = b.text(kinds::ID_NATIONAL_ID)?;
            id.passport_no = b.text(kinds::ID_PASSPORT_NO)?;
            id.licence_no = b.text(kinds::ID_LICENCE_NO)?;
            let line1 = b.text(kinds::ID_ADDRESS_LINE1)?;
            let line2 = b.text(kinds::ID_ADDRESS_LINE2)?;
            let city = b.text(kinds::ID_CITY)?;
            let region = b.text(kinds::ID_REGION)?;
            let postal = b.text(kinds::ID_POSTAL_CODE)?;
            let country = b.plain(kinds::ID_COUNTRY)?;
            let any = line1.is_some()
                || line2.is_some()
                || city.is_some()
                || region.is_some()
                || postal.is_some()
                || country.is_some();
            id.address = if any {
                let need = || bad("an address needs line 1, city, postal code and country");
                let country = country.ok_or_else(need)?.to_ascii_uppercase();
                if country.len() != 2 || !country.bytes().all(|c| c.is_ascii_uppercase()) {
                    return Err(bad("country: two letters (ISO 3166-1, e.g. PL)"));
                }
                Some(Address {
                    line1: line1.ok_or_else(need)?,
                    line2,
                    city: city.ok_or_else(need)?,
                    region,
                    postal_code: postal.ok_or_else(need)?,
                    country,
                    extra: id.address.take().map(|a| a.extra).unwrap_or_default(),
                })
            } else {
                None
            };
            let derived = [&id.given_name, &id.family_name]
                .into_iter()
                .flatten()
                .map(|s| s.expose_secret().trim().to_owned())
                .collect::<Vec<_>>()
                .join(" ");
            io.display_name = b
                .plain(kinds::ID_DISPLAY_NAME)?
                .or_else(|| (!derived.is_empty()).then_some(derived));
            io.email = id.emails.first().map(|e| e.expose_secret().to_owned());
        }
        (OverviewBody::SshKey(so), DetailsBody::SshKey(sd)) => {
            // A new key's own comment is used when the draft has no comment field.
            let mut key_comment = None;
            match b.one(kinds::SSH_PRIVATE_KEY)? {
                None => return Err(bad("an ssh key needs its private key")),
                Some(V::Kept) => {
                    if sd.private_key.expose_secret().is_empty() {
                        return Err(keep_missing());
                    }
                }
                Some(V::New(text)) => {
                    let mut bytes = text.expose_secret().trim().as_bytes().to_vec();
                    bytes.push(b'\n');
                    let bytes = SecretBytes::from_vec(bytes);
                    let (key_type, public_key, fingerprint, comment) =
                        ssh_public_parts(bytes.expose_secret())?;
                    so.key_type = key_type;
                    so.public_key = public_key;
                    so.fingerprint = fingerprint;
                    key_comment = (!comment.is_empty()).then_some(comment);
                    sd.private_key = bytes;
                }
            }
            sd.passphrase = b.text(kinds::SSH_PASSPHRASE)?;
            so.comment = b.plain(kinds::SSH_COMMENT)?.or(key_comment);
            let expose = b.plain(kinds::SSH_AGENT_EXPOSE)?;
            so.agent.expose = parse_bool(kinds::SSH_AGENT_EXPOSE, expose, true)?;
            so.agent.confirm = match b.plain(kinds::SSH_AGENT_CONFIRM)? {
                None => ConfirmMode::EachUse,
                Some(c) => match ConfirmMode::parse(c) {
                    m @ (ConfirmMode::EachUse | ConfirmMode::PerSession) => m,
                    _ => return Err(bad("agent_confirm: \"each_use\" or \"per_session\"")),
                },
            };
            let fwd = b.plain(kinds::SSH_AGENT_ALLOW_FORWARDED)?;
            so.agent.allow_forwarded = parse_bool(kinds::SSH_AGENT_ALLOW_FORWARDED, fwd, false)?;
        }
        (OverviewBody::KeyringSecret(ko), DetailsBody::KeyringSecret(kd)) => {
            match b.one(kinds::KEYRING_SECRET_VALUE)? {
                None => kd.secret = SecretBytes::from_slice(b""),
                Some(V::Kept) => {}
                Some(V::New(t)) => {
                    kd.secret = SecretBytes::from_slice(t.expose_secret().as_bytes());
                }
            }
            kd.content_type = b
                .plain(kinds::KEYRING_CONTENT_TYPE)?
                .unwrap_or_else(|| KEYRING_DEFAULT_CONTENT_TYPE.to_owned());
            let mut attrs = BTreeMap::new();
            for (label, v) in b.take(kinds::KEYRING_ATTRIBUTE) {
                let V::New(value) = v else {
                    return Err(internal("kept value not resolved"));
                };
                let name = label.trim().to_owned();
                if name.is_empty() {
                    return Err(bad("an attribute needs a name"));
                }
                if attrs
                    .insert(name, value.expose_secret().to_owned())
                    .is_some()
                {
                    return Err(bad("an attribute is given twice"));
                }
            }
            ko.attributes = attrs;
        }
        (OverviewBody::FormRecipe(ro), DetailsBody::FormRecipe(rd)) => {
            ro.field_count = rd.fields.len() as u64;
        }
        _ => return Err(bad("items of this kind can't be edited here")),
    }
    builtins.finish()
}

/// Applies the `row:<id>` fields of a draft to a form recipe (form-fill §14.5) and gives back the
/// other fields. A row the draft leaves out is removed; a link can only be kept; rows this version
/// can't read stay. The host is not a draft's to change.
fn recipe_rows(
    r: &mut FormRecipeDetails,
    fields: Vec<FieldDraft>,
) -> Result<Vec<FieldDraft>, IpcError> {
    let mut given: BTreeMap<String, FieldDraft> = BTreeMap::new();
    let mut rest = Vec::new();
    for f in fields {
        match f.id.as_deref() {
            Some(kinds::RECIPE_SITE) => {}
            Some(id) if id.starts_with("row:") => {
                if given.insert(id.to_owned(), f).is_some() {
                    return Err(bad("a row is given twice"));
                }
            }
            _ => rest.push(f),
        }
    }
    let mut out = Vec::with_capacity(r.fields.len());
    for e in std::mem::take(&mut r.fields) {
        let RecipeFieldEntry::Valid(mut row) = e else {
            out.push(e);
            continue;
        };
        let Some(f) = given.remove(&format!("row:{}", row.id.to_b64url())) else {
            continue;
        };
        if !f.keep {
            let RecipeValue::Text(_) = row.value else {
                return Err(bad("a linked row can only be kept or removed"));
            };
            let v = secret(f.value)?;
            let n = v.expose_secret().chars().count();
            if v.expose_secret().trim().is_empty() || n > MAX_RECIPE_TEXT {
                return Err(bad("a row needs a value of at most 2048 characters"));
            }
            row.value = RecipeValue::Text(v);
        }
        out.push(RecipeFieldEntry::Valid(row));
    }
    if !given.is_empty() {
        return Err(bad("unknown field id"));
    }
    if out.is_empty() {
        return Err(bad("a recipe needs a row; move it to the trash instead"));
    }
    r.fields = out;
    Ok(rest)
}

// --- views --------------------------------------------------------------------------------------

fn shown(id: &str, label: &str, kind: &str, value: Option<String>) -> FieldView {
    FieldView {
        id: id.into(),
        label: label.into(),
        kind: kind.into(),
        concealed: false,
        value,
    }
}

fn concealed(id: &str, label: &str, kind: &str) -> FieldView {
    FieldView {
        id: id.into(),
        label: label.into(),
        kind: kind.into(),
        concealed: true,
        value: None,
    }
}

/// Pushes a concealed field when the value is present.
fn opt(out: &mut Vec<FieldView>, id: &str, label: &str, kind: &str, present: bool) {
    if present {
        out.push(concealed(id, label, kind));
    }
}

/// `name`, `name:1`, `name:2`, … for the entries of a list field.
fn list_id(name: &str, i: usize) -> String {
    if i == 0 {
        name.to_owned()
    } else {
        format!("{name}:{i}")
    }
}

/// What an edit newly shows or loosens (TM-R23/TM-R40, audit run 1 C2): every kind found, so the
/// approval names all of them and a retry must expose exactly the same set.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Exposure(u8);

impl Exposure {
    /// A concealed field shown in clear.
    pub const UNHIDE: Self = Self(1);
    /// A weaker ssh-agent policy.
    pub const WEAKER_SSH: Self = Self(2);
    /// An identity's shown name or e-mail changed (they are derived from concealed fields).
    pub const IDENTITY_MIRROR: Self = Self(4);

    /// Nothing exposed.
    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    fn with(self, other: Self, on: bool) -> Self {
        if on { Self(self.0 | other.0) } else { self }
    }

    fn has(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    /// The approval prompt's "what" (`<requester> wants <what> of <item>`).
    pub fn describe(self) -> String {
        let parts: Vec<&str> = [
            (Self::UNHIDE, "to unhide a hidden field"),
            (Self::WEAKER_SSH, "to weaken the ssh-agent approval policy"),
            (
                Self::IDENTITY_MIRROR,
                "to change an identity's shown name or e-mail",
            ),
        ]
        .into_iter()
        .filter(|(e, _)| self.has(*e))
        .map(|(_, t)| t)
        .collect();
        format!("{} (an edit)", parts.join(" and "))
    }
}

/// What an edit newly shows or loosens, comparing the base the draft was applied to with the
/// result. Decided on the result, not on the draft: a built-in field may come by its kind with no
/// id and `apply_draft` trims values, so a draft-side check could be bypassed.
/// - A field id the item showed concealed and now shows in clear (a hidden custom field retyped,
///   `sensitive` cleared, any future masked kind). A kept built-in reads its value from its own id
///   (`builtin_of`), so a kept value can't move to another field id.
/// - An identity's shown `display_name` / `email` changed: both are derived from concealed fields
///   (the names, the first e-mail), so an edit that drops `display_name` or reorders the e-mails
///   would show a concealed value (review of the C2 fix). Any change counts, so the check is no
///   oracle on the concealed values.
/// - An ssh key whose agent policy gets weaker (confirm each_use → per_session, forwarding or agent
///   exposure turned on): a per-item approval policy.
pub(crate) fn exposure_change(
    old_ov: &Overview,
    old_det: &Details,
    new_ov: &Overview,
    new_det: &Details,
) -> Exposure {
    let before: std::collections::HashMap<String, bool> = field_views(old_ov, old_det)
        .into_iter()
        .map(|v| (v.id, v.concealed))
        .collect();
    let unhide = field_views(new_ov, new_det)
        .iter()
        .any(|v| !v.concealed && before.get(&v.id) == Some(&true));
    let mut out = Exposure::default().with(Exposure::UNHIDE, unhide);
    match (&old_ov.body, &new_ov.body) {
        (OverviewBody::SshKey(a), OverviewBody::SshKey(b)) => {
            let (a, b) = (&a.agent, &b.agent);
            let weaker = (b.confirm.effective() == ConfirmMode::PerSession
                && a.confirm.effective() != ConfirmMode::PerSession)
                || (b.allow_forwarded && !a.allow_forwarded)
                || (b.expose && !a.expose);
            out = out.with(Exposure::WEAKER_SSH, weaker);
        }
        (OverviewBody::Identity(a), OverviewBody::Identity(b)) => {
            let changed = a.display_name != b.display_name || a.email != b.email;
            out = out.with(Exposure::IDENTITY_MIRROR, changed);
        }
        _ => {}
    }
    out
}

/// The fields of an item: overview values shown, `details` values concealed (no value), custom
/// fields concealed when masked or when the item is sensitive.
pub(crate) fn field_views(ov: &Overview, det: &Details) -> Vec<FieldView> {
    let sensitive = ov.common.sensitive;
    let mut out = Vec::new();
    match (&ov.body, &det.body) {
        (OverviewBody::Login(lo), DetailsBody::Login(ld)) => {
            out.push(shown(
                kinds::USERNAME,
                "Username",
                "text",
                lo.username.clone(),
            ));
            opt(
                &mut out,
                kinds::PASSWORD,
                "Password",
                "hidden",
                ld.password.is_some(),
            );
            opt(
                &mut out,
                kinds::OTP,
                "One-time code",
                "otp",
                ld.otp.is_some(),
            );
        }
        (_, DetailsBody::SecureNote(_)) => out.push(concealed(kinds::NOTE_BODY, "Note", "text")),
        (OverviewBody::Card(co), DetailsBody::Card(cd)) => {
            if let Some(h) = &co.cardholder {
                out.push(shown(
                    kinds::CARD_HOLDER,
                    "Cardholder",
                    "text",
                    Some(h.clone()),
                ));
            }
            out.push(concealed(kinds::CARD_NUMBER, "Number", "hidden"));
            if let Some(m) = co.exp_month {
                out.push(shown(
                    kinds::CARD_EXP_MONTH,
                    "Expiry month",
                    "text",
                    Some(m.to_string()),
                ));
            }
            if let Some(y) = co.exp_year {
                out.push(shown(
                    kinds::CARD_EXP_YEAR,
                    "Expiry year",
                    "text",
                    Some(y.to_string()),
                ));
            }
            opt(
                &mut out,
                kinds::CARD_CVV,
                "Security code",
                "hidden",
                cd.cvv.is_some(),
            );
            opt(&mut out, kinds::CARD_PIN, "PIN", "hidden", cd.pin.is_some());
            opt(
                &mut out,
                kinds::CARD_VALID_FROM,
                "Valid from",
                "text",
                cd.valid_from.is_some(),
            );
            if !co.brand.is_empty() {
                out.push(shown(
                    kinds::CARD_BRAND,
                    "Brand",
                    "text",
                    Some(co.brand.clone()),
                ));
            }
        }
        (OverviewBody::Identity(io), DetailsBody::Identity(id)) => {
            if let Some(n) = &io.display_name {
                out.push(shown(
                    kinds::ID_DISPLAY_NAME,
                    "Name",
                    "text",
                    Some(n.clone()),
                ));
            }
            let names = [
                (kinds::ID_HONORIFIC, "Title", &id.honorific),
                (kinds::ID_GIVEN_NAME, "Given name", &id.given_name),
                (kinds::ID_MIDDLE_NAME, "Middle name", &id.middle_name),
                (kinds::ID_FAMILY_NAME, "Family name", &id.family_name),
                (kinds::ID_BIRTH_DATE, "Birth date", &id.birth_date),
            ];
            for (fid, label, v) in names {
                opt(&mut out, fid, label, "text", v.is_some());
            }
            for i in 0..id.emails.len() {
                out.push(concealed(
                    &list_id(kinds::ID_EMAIL, i),
                    "Email",
                    kinds::ID_EMAIL,
                ));
            }
            for i in 0..id.phones.len() {
                out.push(concealed(
                    &list_id(kinds::ID_PHONE, i),
                    "Phone",
                    kinds::ID_PHONE,
                ));
            }
            opt(
                &mut out,
                kinds::ID_COMPANY,
                "Company",
                "text",
                id.company.is_some(),
            );
            if let Some(a) = &id.address {
                out.push(concealed(kinds::ID_ADDRESS_LINE1, "Address", "text"));
                opt(
                    &mut out,
                    kinds::ID_ADDRESS_LINE2,
                    "Address line 2",
                    "text",
                    a.line2.is_some(),
                );
                out.push(concealed(kinds::ID_CITY, "City", "text"));
                opt(
                    &mut out,
                    kinds::ID_REGION,
                    "Region",
                    "text",
                    a.region.is_some(),
                );
                out.push(concealed(kinds::ID_POSTAL_CODE, "Postal code", "text"));
                out.push(concealed(kinds::ID_COUNTRY, "Country", "text"));
            }
            let docs = [
                (kinds::ID_NATIONAL_ID, "National id", &id.national_id),
                (kinds::ID_PASSPORT_NO, "Passport number", &id.passport_no),
                (kinds::ID_LICENCE_NO, "Driving licence", &id.licence_no),
            ];
            for (fid, label, v) in docs {
                opt(&mut out, fid, label, "hidden", v.is_some());
            }
        }
        (OverviewBody::SshKey(so), DetailsBody::SshKey(sd)) => {
            let text = |id: &str, label: &str, v: &str| shown(id, label, "text", Some(v.into()));
            out.push(text(kinds::SSH_KEY_TYPE, "Type", &so.key_type));
            out.push(text(kinds::SSH_PUBLIC_KEY, "Public key", &so.public_key));
            out.push(text(kinds::SSH_FINGERPRINT, "Fingerprint", &so.fingerprint));
            if let Some(c) = &so.comment {
                out.push(text(kinds::SSH_COMMENT, "Comment", c));
            }
            out.push(concealed(kinds::SSH_PRIVATE_KEY, "Private key", "hidden"));
            opt(
                &mut out,
                kinds::SSH_PASSPHRASE,
                "Key passphrase",
                "hidden",
                sd.passphrase.is_some(),
            );
            let a = &so.agent;
            out.push(text(
                kinds::SSH_AGENT_EXPOSE,
                "Offer to ssh-agent",
                &a.expose.to_string(),
            ));
            out.push(text(
                kinds::SSH_AGENT_CONFIRM,
                "Approve",
                a.confirm.as_str(),
            ));
            out.push(text(
                kinds::SSH_AGENT_ALLOW_FORWARDED,
                "Allow forwarded use",
                &a.allow_forwarded.to_string(),
            ));
        }
        (OverviewBody::KeyringSecret(ko), DetailsBody::KeyringSecret(_)) => {
            for (k, v) in &ko.attributes {
                out.push(shown(
                    &format!("attr:{k}"),
                    k,
                    kinds::KEYRING_ATTRIBUTE,
                    Some(v.clone()),
                ));
            }
            out.push(concealed(kinds::KEYRING_SECRET_VALUE, "Secret", "hidden"));
            out.push(concealed(
                kinds::KEYRING_CONTENT_TYPE,
                "Content type",
                "text",
            ));
        }
        (OverviewBody::FormRecipe(ro), DetailsBody::FormRecipe(rd)) => {
            out.push(shown(
                kinds::RECIPE_SITE,
                "Fills on",
                "text",
                Some(ro.site.clone().unwrap_or_else(|| "Any site".into())),
            ));
            for f in rd.valid() {
                let id = format!("row:{}", f.id.to_b64url());
                out.push(match &f.value {
                    RecipeValue::Text(_) => concealed(&id, f.title(), kinds::RECIPE_TEXT),
                    RecipeValue::Link(l) => {
                        shown(&id, f.title(), kinds::RECIPE_LINK, Some(l.describe()))
                    }
                });
            }
        }
        _ => {}
    }
    if det.common.notes.is_some() {
        out.push(concealed(kinds::NOTES, "Notes", "text"));
    }
    for c in &det.common.custom_fields {
        let hidden = sensitive || c.kind.masked_by_default();
        out.push(FieldView {
            id: format!("cf:{}", c.id.to_b64url()),
            label: c.label.clone(),
            kind: c.kind.as_str().to_owned(),
            concealed: hidden,
            value: (!hidden).then(|| c.value.expose_secret().to_owned()),
        });
    }
    out
}

/// The attachments of an item (no keys).
pub(crate) fn attachment_views(det: &Details) -> Vec<AttachmentView> {
    det.common
        .attachments
        .iter()
        .map(|a| AttachmentView {
            id: a.attachment_id.to_b64url(),
            name: a.name.clone(),
            size: a.size,
            mime: (!a.mime.is_empty()).then(|| a.mime.clone()),
            added_ms: ms(a.added_at),
        })
        .collect()
}

/// A login's password history, newest first, without the passwords.
pub(crate) fn history_views(det: &Details) -> Result<Vec<HistoryEntryView>, IpcError> {
    let DetailsBody::Login(l) = &det.body else {
        return Err(bad("only logins have a password history"));
    };
    Ok(l.history
        .iter()
        .enumerate()
        .map(|(i, h)| HistoryEntryView {
            index: u32::try_from(i).unwrap_or(u32::MAX),
            retired_ms: ms(h.retired_at),
            reason: h.reason.as_str().to_owned(),
            via: h.via.as_ref().map(|v| v.as_str().to_owned()),
        })
        .collect())
}

fn text(s: &str) -> SecretString {
    SecretString::from_str_copy(s)
}

fn utf8(b: &SecretBytes) -> Result<SecretString, IpcError> {
    std::str::from_utf8(b.expose_secret())
        .map(SecretString::from_str_copy)
        .map_err(|_| bad("the value is binary, not text"))
}

/// The index of a list field id `name`, `name:1`, … (`None` if `field` isn't one).
fn list_index(field: &str, name: &str) -> Option<usize> {
    if field == name {
        return Some(0);
    }
    field
        .strip_prefix(name)?
        .strip_prefix(':')?
        .parse()
        .ok()
        .filter(|n| *n > 0)
}

/// The refusal for the built-in `otp` field: a stored TOTP/HOTP seed (its `otpauth://` URI) is never
/// revealed or copied, only the current code (D112, TM-R61).
pub(crate) fn seed_refused() -> IpcError {
    IpcError::new(
        ErrorCode::BadRequest,
        "the seed of a one-time code is never revealed; ask for the current code",
    )
}

/// A field's value (ids in the [module docs](self)).
pub(crate) fn reveal_field(
    ov: &Overview,
    det: &Details,
    field: &str,
) -> Result<SecretString, IpcError> {
    let none = || IpcError::new(ErrorCode::NotFound, "no such field");
    let cl = |s: &Option<SecretString>| s.as_ref().map(SecretString::clone_secret).ok_or_else(none);
    let pl = |s: &Option<String>| s.as_deref().map(text).ok_or_else(none);
    if field == kinds::NOTES {
        return cl(&det.common.notes);
    }
    if let Some(id) = field.strip_prefix("cf:") {
        let id = CustomFieldId::from_b64url(id).map_err(|_| none())?;
        return det
            .common
            .custom_fields
            .iter()
            .find(|c| c.id == id)
            .map(|c| c.value.clone_secret())
            .ok_or_else(none);
    }
    if let Some(id) = field.strip_prefix("attachment:") {
        return det
            .common
            .attachments
            .iter()
            .find(|a| a.attachment_id.to_b64url() == id)
            .map(|a| text(&a.name))
            .ok_or_else(none);
    }
    match (&ov.body, &det.body) {
        (OverviewBody::Login(lo), DetailsBody::Login(ld)) => {
            if let Some(n) = field.strip_prefix("history:") {
                let n: usize = n.parse().map_err(|_| none())?;
                return ld
                    .history
                    .get(n)
                    .map(|h| h.password.clone_secret())
                    .ok_or_else(none);
            }
            match field {
                kinds::USERNAME => pl(&lo.username),
                kinds::PASSWORD => cl(&ld.password),
                // Codes, never seeds (D111/D112, TM-R61): the stored seed is never revealed or
                // copied; the current code comes from `otp_code`.
                kinds::OTP => Err(seed_refused()),
                _ => Err(none()),
            }
        }
        (_, DetailsBody::SecureNote(n)) if field == kinds::NOTE_BODY => Ok(n.body.clone_secret()),
        (OverviewBody::Card(co), DetailsBody::Card(cd)) => match field {
            kinds::CARD_HOLDER => pl(&co.cardholder),
            kinds::CARD_BRAND => Ok(text(&co.brand)),
            kinds::CARD_NUMBER => Ok(cd.number.clone_secret()),
            kinds::CARD_EXP_MONTH => co.exp_month.map(|m| text(&m.to_string())).ok_or_else(none),
            kinds::CARD_EXP_YEAR => co.exp_year.map(|y| text(&y.to_string())).ok_or_else(none),
            kinds::CARD_CVV => cl(&cd.cvv),
            kinds::CARD_PIN => cl(&cd.pin),
            kinds::CARD_VALID_FROM => pl(&cd.valid_from),
            _ => Err(none()),
        },
        (OverviewBody::Identity(io), DetailsBody::Identity(id)) => {
            if let Some(i) = list_index(field, kinds::ID_EMAIL) {
                return id
                    .emails
                    .get(i)
                    .map(SecretString::clone_secret)
                    .ok_or_else(none);
            }
            if let Some(i) = list_index(field, kinds::ID_PHONE) {
                return id
                    .phones
                    .get(i)
                    .map(SecretString::clone_secret)
                    .ok_or_else(none);
            }
            let a = id.address.as_ref();
            match field {
                kinds::ID_DISPLAY_NAME => pl(&io.display_name),
                kinds::ID_HONORIFIC => cl(&id.honorific),
                kinds::ID_GIVEN_NAME => cl(&id.given_name),
                kinds::ID_MIDDLE_NAME => cl(&id.middle_name),
                kinds::ID_FAMILY_NAME => cl(&id.family_name),
                kinds::ID_BIRTH_DATE => cl(&id.birth_date),
                kinds::ID_COMPANY => cl(&id.company),
                kinds::ID_NATIONAL_ID => cl(&id.national_id),
                kinds::ID_PASSPORT_NO => cl(&id.passport_no),
                kinds::ID_LICENCE_NO => cl(&id.licence_no),
                kinds::ID_ADDRESS_LINE1 => a.map(|a| a.line1.clone_secret()).ok_or_else(none),
                kinds::ID_ADDRESS_LINE2 => cl(&a.ok_or_else(none)?.line2),
                kinds::ID_CITY => a.map(|a| a.city.clone_secret()).ok_or_else(none),
                kinds::ID_REGION => cl(&a.ok_or_else(none)?.region),
                kinds::ID_POSTAL_CODE => a.map(|a| a.postal_code.clone_secret()).ok_or_else(none),
                kinds::ID_COUNTRY => a.map(|a| text(&a.country)).ok_or_else(none),
                _ => Err(none()),
            }
        }
        (OverviewBody::SshKey(so), DetailsBody::SshKey(sd)) => match field {
            kinds::SSH_PRIVATE_KEY => utf8(&sd.private_key),
            kinds::SSH_PASSPHRASE => cl(&sd.passphrase),
            kinds::SSH_PUBLIC_KEY => Ok(text(&so.public_key)),
            kinds::SSH_FINGERPRINT => Ok(text(&so.fingerprint)),
            kinds::SSH_KEY_TYPE => Ok(text(&so.key_type)),
            kinds::SSH_COMMENT => pl(&so.comment),
            kinds::SSH_AGENT_EXPOSE => Ok(text(&so.agent.expose.to_string())),
            kinds::SSH_AGENT_CONFIRM => Ok(text(so.agent.confirm.as_str())),
            kinds::SSH_AGENT_ALLOW_FORWARDED => Ok(text(&so.agent.allow_forwarded.to_string())),
            _ => Err(none()),
        },
        (OverviewBody::FormRecipe(ro), DetailsBody::FormRecipe(rd)) => {
            if field == kinds::RECIPE_SITE {
                return pl(&ro.site);
            }
            rd.valid()
                .find(|f| field.strip_prefix("row:") == Some(f.id.to_b64url().as_str()))
                .map(|f| match &f.value {
                    RecipeValue::Text(t) => t.clone_secret(),
                    RecipeValue::Link(l) => text(&l.describe()),
                })
                .ok_or_else(none)
        }
        (OverviewBody::KeyringSecret(ko), DetailsBody::KeyringSecret(kd)) => match field {
            kinds::KEYRING_SECRET_VALUE => utf8(&kd.secret),
            kinds::KEYRING_CONTENT_TYPE => Ok(text(&kd.content_type)),
            f => f
                .strip_prefix("attr:")
                .and_then(|k| ko.attributes.get(k))
                .map(|v| text(v))
                .ok_or_else(none),
        },
        _ => Err(none()),
    }
}

/// A login's corrections for the item views (form-fill §10.5): valid ones, every host.
pub(crate) fn correction_views(ov: &Overview) -> Vec<FieldCorrectionView> {
    let OverviewBody::Login(lo) = &ov.body else {
        return Vec::new();
    };
    lo.corrections()
        .map(|c| FieldCorrectionView {
            id: c.id.to_b64url(),
            kind: c.kind.clone(),
            host: c.host.clone(),
            label: c.field.label.clone(),
            ordinal: c.field.ordinal,
            created_ms: c.created_at,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn draft(fields: Vec<FieldDraft>) -> ItemDraft {
        ItemDraft {
            kind: "login".into(),
            title: "Mail".into(),
            fields,
            urls: vec!["https://mail.example.test/".into()],
            notes: Some(SecretField::from_str_copy("n1")),
            favorite: true,
            keep_notes: false,
            sensitive: None,
            ..ItemDraft::default()
        }
    }

    fn f(id: Option<&str>, kind: &str, v: &str) -> FieldDraft {
        FieldDraft {
            id: id.map(Into::into),
            label: kind.into(),
            kind: kind.into(),
            value: SecretField::from_str_copy(v),
            keep: false,
        }
    }

    fn keep(id: &str, kind: &str) -> FieldDraft {
        FieldDraft {
            keep: true,
            ..f(Some(id), kind, "")
        }
    }

    const URI: &str = "otpauth://totp/Example:alex?secret=JBSWY3DPEHPK3PXP&issuer=Example";

    #[test]
    fn drafts_build_and_edit_logins() {
        let (mut ov, mut det) = new_parts("login", 1).unwrap();
        apply_draft(
            &mut ov,
            &mut det,
            draft(vec![
                f(None, "username", "alex"),
                f(None, "password", "pw-1"),
                f(None, "otp", URI),
                f(None, "hidden", "pin-1"),
                f(None, "text", "plain"),
            ]),
            1,
        )
        .unwrap();
        let views = field_views(&ov, &det);
        let ids: Vec<&str> = views.iter().map(|v| v.id.as_str()).collect();
        assert_eq!(&ids[..4], &["username", "password", "otp", "notes"]);
        assert!(views.iter().all(|v| v.concealed == v.value.is_none()));
        let hidden = views
            .iter()
            .find(|v| v.id.starts_with("cf:") && v.kind == "hidden")
            .unwrap()
            .id
            .clone();
        let text = views
            .iter()
            .find(|v| v.id.starts_with("cf:") && v.kind == "text")
            .unwrap()
            .id
            .clone();
        assert_eq!(
            reveal_field(&ov, &det, "password").unwrap().expose_secret(),
            "pw-1"
        );
        assert_eq!(
            reveal_field(&ov, &det, &hidden).unwrap().expose_secret(),
            "pin-1"
        );
        // Codes, never seeds (D112): the stored URI is not revealed.
        assert_eq!(
            reveal_field(&ov, &det, "otp").unwrap_err().code,
            ErrorCode::BadRequest
        );
        let DetailsBody::Login(ld) = &det.body else {
            unreachable!()
        };
        assert_eq!(ld.otp.as_ref().unwrap().issuer.as_deref(), Some("Example"));
        // RFC 6238 style check: same seed, same code as core's own config.
        let cfg = parse_otpauth_uri(URI).unwrap();
        let (code, period, left) = otp_code(&det, 59).unwrap();
        assert_eq!(code.expose_secret(), cfg.code(59).expose_secret());
        assert_eq!((period, left), (30, 1));

        // Edit: new password (old one goes to history), username + otp kept, the text field
        // dropped, notes kept.
        let mut d = draft(vec![
            keep("username", "username"),
            f(Some("password"), "password", "pw-2"),
            keep("otp", "otp"),
            keep(&hidden, "hidden"),
        ]);
        d.keep_notes = true;
        d.notes = None;
        d.sensitive = Some(true);
        apply_draft(&mut ov, &mut det, d, 2).unwrap();
        assert_eq!(
            reveal_field(&ov, &det, "username").unwrap().expose_secret(),
            "alex"
        );
        assert_eq!(
            reveal_field(&ov, &det, "password").unwrap().expose_secret(),
            "pw-2"
        );
        assert_eq!(
            reveal_field(&ov, &det, &hidden).unwrap().expose_secret(),
            "pin-1"
        );
        assert_eq!(
            reveal_field(&ov, &det, "notes").unwrap().expose_secret(),
            "n1"
        );
        assert!(reveal_field(&ov, &det, &text).is_err());
        assert!(otp_code(&det, 1).is_ok());
        let DetailsBody::Login(ld) = &det.body else {
            panic!()
        };
        assert_eq!(ld.history.len(), 1);
        // Sensitive: nothing from details is shown in the view.
        assert!(
            field_views(&ov, &det)
                .iter()
                .all(|v| v.id == "username" || v.value.is_none())
        );
        // Missing built-ins are deleted.
        apply_draft(&mut ov, &mut det, draft(vec![]), 3).unwrap();
        assert!(reveal_field(&ov, &det, "password").is_err());
        assert!(reveal_field(&ov, &det, "username").is_err());
        assert!(
            apply_draft(
                &mut ov,
                &mut det,
                draft(vec![f(Some("cf:AAAA"), "text", "x")]),
                4
            )
            .is_err()
        );
        assert!(
            apply_draft(
                &mut ov,
                &mut det,
                draft(vec![keep("password", "password")]),
                4
            )
            .is_err()
        );
        let mut d = draft(vec![]);
        d.kind = "secure_note".into();
        assert!(apply_draft(&mut ov, &mut det, d, 4).is_err());
    }

    #[test]
    fn secure_notes() {
        let (mut ov, mut det) = new_parts("secure_note", 1).unwrap();
        let mut d = draft(vec![f(None, "body", "the body")]);
        d.kind = "secure_note".into();
        d.urls.clear();
        apply_draft(&mut ov, &mut det, d, 1).unwrap();
        assert_eq!(
            reveal_field(&ov, &det, "body").unwrap().expose_secret(),
            "the body"
        );
        let ids: Vec<String> = field_views(&ov, &det).into_iter().map(|v| v.id).collect();
        assert_eq!(ids, ["body", "notes"]);
    }

    #[test]
    fn filters() {
        let s = ItemSummary {
            id: "i".into(),
            vault: "v".into(),
            kind: "login".into(),
            title: "Bank".into(),
            subtitle: Some("alex".into()),
            urls: vec!["https://bank.example.test".into()],
            favorite: false,
            trashed: false,
            revision: 1,
            sensitive: false,
            ..ItemSummary::default()
        };
        let q = |q: &str| ItemFilter {
            query: Some(q.into()),
            ..ItemFilter::default()
        };
        assert!(matches(&s, &q("BANK")));
        assert!(matches(&s, &q("alex")));
        assert!(matches(&s, &q("example.test")));
        assert!(!matches(&s, &q("mail")));
        let t = ItemSummary { trashed: true, ..s };
        assert!(!matches(&t, &ItemFilter::default()));
    }

    fn kind_draft(kind: &str, fields: Vec<FieldDraft>) -> ItemDraft {
        ItemDraft {
            kind: kind.into(),
            title: "T".into(),
            fields,
            ..ItemDraft::default()
        }
    }

    fn ids(ov: &Overview, det: &Details) -> Vec<String> {
        field_views(ov, det).into_iter().map(|v| v.id).collect()
    }

    fn rv(ov: &Overview, det: &Details, id: &str) -> String {
        reveal_field(ov, det, id)
            .unwrap()
            .expose_secret()
            .to_owned()
    }

    #[test]
    fn cards() {
        let (mut ov, mut det) = new_parts("card", 1).unwrap();
        apply_draft(
            &mut ov,
            &mut det,
            kind_draft(
                "card",
                vec![
                    f(None, "cardholder", "I. Test"),
                    f(None, "number", "4111 1111 1111 1234"),
                    f(None, "exp_month", "7"),
                    f(None, "exp_year", "2031"),
                    f(None, "cvv", "123"),
                ],
            ),
            1,
        )
        .unwrap();
        let s = summary(
            VaultId::from_bytes([1; 16]),
            ItemId::from_bytes([2; 16]),
            1,
            &ov,
        )
        .unwrap();
        assert_eq!(s.subtitle.as_deref(), Some("Visa •••• 1234"));
        assert_eq!(
            ids(&ov, &det),
            [
                "cardholder",
                "number",
                "exp_month",
                "exp_year",
                "cvv",
                "brand"
            ]
        );
        assert_eq!(rv(&ov, &det, "cvv"), "123");
        // Edit: number kept, cvv dropped, month changed.
        apply_draft(
            &mut ov,
            &mut det,
            kind_draft(
                "card",
                vec![
                    keep("number", "number"),
                    f(Some("exp_month"), "exp_month", "12"),
                    keep("brand", "brand"),
                ],
            ),
            2,
        )
        .unwrap();
        assert_eq!(rv(&ov, &det, "number"), "4111 1111 1111 1234");
        assert_eq!(rv(&ov, &det, "exp_month"), "12");
        assert!(reveal_field(&ov, &det, "cvv").is_err());
        assert!(
            apply_draft(
                &mut ov,
                &mut det,
                kind_draft(
                    "card",
                    vec![f(None, "exp_month", "13"), keep("number", "number")]
                ),
                3
            )
            .is_err()
        );
        assert!(apply_draft(&mut ov, &mut det, kind_draft("card", vec![]), 3).is_err());
        // A login's built-in on a card is refused, not made a custom field.
        assert!(
            apply_draft(
                &mut ov,
                &mut det,
                kind_draft(
                    "card",
                    vec![keep("number", "number"), f(None, "password", "x")]
                ),
                3
            )
            .is_err()
        );
    }

    #[test]
    fn identities() {
        let (mut ov, mut det) = new_parts("identity", 1).unwrap();
        apply_draft(
            &mut ov,
            &mut det,
            kind_draft(
                "identity",
                vec![
                    f(None, "given_name", "Ada"),
                    f(None, "family_name", "Test"),
                    f(None, "email", "a@example.test"),
                    f(None, "email", "b@example.test"),
                    f(None, "address_line1", "1 Main St"),
                    f(None, "city", "Town"),
                    f(None, "postal_code", "00-001"),
                    f(None, "country", "pl"),
                    f(None, "passport_no", "X1"),
                ],
            ),
            1,
        )
        .unwrap();
        let v = ids(&ov, &det);
        assert!(v.contains(&"email:1".to_owned()) && v.contains(&"display_name".to_owned()));
        assert_eq!(rv(&ov, &det, "display_name"), "Ada Test");
        assert_eq!(rv(&ov, &det, "email:1"), "b@example.test");
        assert_eq!(rv(&ov, &det, "country"), "PL");
        // Keep the first email, drop the second, drop the address.
        apply_draft(
            &mut ov,
            &mut det,
            kind_draft(
                "identity",
                vec![keep("email", "email"), keep("given_name", "given_name")],
            ),
            2,
        )
        .unwrap();
        assert!(reveal_field(&ov, &det, "email:1").is_err());
        assert!(reveal_field(&ov, &det, "city").is_err());
        assert_eq!(rv(&ov, &det, "display_name"), "Ada");
        // A partial address is refused.
        assert!(
            apply_draft(
                &mut ov,
                &mut det,
                kind_draft("identity", vec![f(None, "city", "Town")]),
                3
            )
            .is_err()
        );
    }

    fn openssh_key() -> String {
        let kp = ssh_key::private::Ed25519Keypair::from_seed(&[7; 32]);
        let mut k = ssh_key::PrivateKey::from(kp);
        k.set_comment("me@host");
        k.to_openssh(ssh_key::LineEnding::LF).unwrap().to_string()
    }

    #[test]
    fn ssh_keys() {
        let key = openssh_key();
        let (mut ov, mut det) = new_parts("ssh_key", 1).unwrap();
        apply_draft(
            &mut ov,
            &mut det,
            kind_draft(
                "ssh_key",
                vec![
                    f(None, "private_key", &key),
                    f(None, "agent_confirm", "per_session"),
                ],
            ),
            1,
        )
        .unwrap();
        assert_eq!(rv(&ov, &det, "key_type"), "ssh-ed25519");
        assert!(rv(&ov, &det, "fingerprint").starts_with("SHA256:"));
        assert!(rv(&ov, &det, "public_key").starts_with("ssh-ed25519 AAAA"));
        assert_eq!(rv(&ov, &det, "comment"), "me@host");
        assert_eq!(rv(&ov, &det, "agent_expose"), "true");
        assert_eq!(rv(&ov, &det, "agent_confirm"), "per_session");
        assert_eq!(rv(&ov, &det, "private_key").trim(), key.trim());
        let fp = rv(&ov, &det, "fingerprint");
        // Edit: keep the key (derived fields sent back are ignored), new comment, no forwarding.
        apply_draft(
            &mut ov,
            &mut det,
            kind_draft(
                "ssh_key",
                vec![
                    keep("private_key", "private_key"),
                    f(Some("fingerprint"), "fingerprint", "SHA256:forged"),
                    f(Some("comment"), "comment", "work"),
                    f(Some("agent_expose"), "agent_expose", "false"),
                ],
            ),
            2,
        )
        .unwrap();
        assert_eq!(rv(&ov, &det, "fingerprint"), fp);
        assert_eq!(rv(&ov, &det, "comment"), "work");
        assert_eq!(rv(&ov, &det, "agent_expose"), "false");
        assert_eq!(rv(&ov, &det, "agent_confirm"), "each_use");
        assert!(
            apply_draft(
                &mut ov,
                &mut det,
                kind_draft("ssh_key", vec![f(None, "private_key", "not a key")]),
                3
            )
            .is_err()
        );
    }

    #[test]
    fn keyring_secrets() {
        let (mut ov, mut det) = new_parts("keyring_secret", 1).unwrap();
        let mut attr = f(None, "attribute", "example.test");
        attr.label = "server".into();
        apply_draft(
            &mut ov,
            &mut det,
            kind_draft("keyring_secret", vec![f(None, "secret", "s1"), attr]),
            1,
        )
        .unwrap();
        assert_eq!(rv(&ov, &det, "attr:server"), "example.test");
        let mut renamed = keep("attr:server", "attribute");
        renamed.label = "host".into();
        apply_draft(
            &mut ov,
            &mut det,
            kind_draft("keyring_secret", vec![keep("secret", "secret"), renamed]),
            2,
        )
        .unwrap();
        assert_eq!(rv(&ov, &det, "secret"), "s1");
        assert_eq!(rv(&ov, &det, "attr:host"), "example.test");
    }

    #[test]
    fn url_rules_and_tags() {
        let (mut ov, mut det) = new_parts("login", 1).unwrap();
        let mut d = draft(vec![]);
        d.url_entries = Some(vec![
            UrlEntryView {
                value: "https://a.example.test/".into(),
                mode: "domain".into(),
                cert_sha256: vec![],
            },
            UrlEntryView {
                value: "com.example.app".into(),
                mode: "android_app".into(),
                cert_sha256: vec!["ab".repeat(32)],
            },
        ]);
        d.tags = Some(vec!["Work".into(), "work".into()]);
        apply_draft(&mut ov, &mut det, d, 1).unwrap();
        let s = summary(
            VaultId::from_bytes([1; 16]),
            ItemId::from_bytes([2; 16]),
            1,
            &ov,
        )
        .unwrap();
        assert_eq!(s.url_entries.len(), 2);
        assert_eq!(s.url_entries[0].mode, "domain");
        assert_eq!(s.url_entries[1].cert_sha256, vec!["ab".repeat(32)]);
        assert_eq!(s.urls, ["https://a.example.test/"]);
        // `url_entries: None` keeps the stored rules (and the Android entry).
        let mut d = draft(vec![]);
        d.urls = vec!["https://a.example.test/".into()];
        apply_draft(&mut ov, &mut det, d, 2).unwrap();
        let s = summary(
            VaultId::from_bytes([1; 16]),
            ItemId::from_bytes([2; 16]),
            2,
            &ov,
        )
        .unwrap();
        assert_eq!(s.url_entries.len(), 2);
        assert_eq!(s.url_entries[0].mode, "domain");
        // `tags: None` keeps them.
        assert_eq!(s.tags.len(), 2, "normalised by the core on write");
        let mut d = draft(vec![]);
        d.tags = Some((0..40).map(|i| format!("t{i}")).collect());
        assert!(apply_draft(&mut ov, &mut det, d, 3).is_err());
    }

    /// A copy of an item's parts (through the canonical encoding; `Details` isn't `Clone`).
    fn dup(ov: &Overview, det: &Details) -> (Overview, Details) {
        use pvault_core::model::{
            decode_details, decode_overview, encode_details, encode_overview,
        };
        (
            decode_overview(ov.item_type(), &encode_overview(ov).unwrap()).unwrap(),
            decode_details(
                det.item_type(),
                encode_details(det).unwrap().expose_secret(),
            )
            .unwrap(),
        )
    }

    /// F5: in a recipe's edit a literal row is kept, changed or removed, a linked one kept or removed;
    /// the site is only shown, and rows this version can't read stay.
    #[test]
    fn form_recipes() {
        use pvault_core::encoding::VaultId;
        use pvault_core::formfill::FieldAnchor;
        use pvault_core::model::{
            CommonDetails, CommonOverview, FormRecipeOverview, RecipeField, RecipeFieldId,
            RecipeLink,
        };
        let row = |id: u8, label: &str, value| {
            RecipeFieldEntry::Valid(RecipeField {
                id: RecipeFieldId::from_bytes([id; 16]),
                field: FieldAnchor {
                    label: label.into(),
                    count: 3,
                    ..FieldAnchor::default()
                },
                field_extra: Extra::default(),
                value,
                extra: Extra::default(),
            })
        };
        let text = |s: &str| RecipeValue::Text(SecretString::from_str_copy(s));
        let mut ov = Overview::new(
            CommonOverview::new("Parcel", 1),
            OverviewBody::FormRecipe(FormRecipeOverview {
                site: Some("shop.test".into()),
                field_count: 3,
            }),
        );
        let mut det = Details::new(
            CommonDetails::default(),
            DetailsBody::FormRecipe(FormRecipeDetails {
                fields: vec![
                    row(1, "Locker", text("WAW01A")),
                    row(
                        2,
                        "City",
                        RecipeValue::Link(RecipeLink {
                            vault_id: VaultId::from_bytes([8; 16]),
                            item_id: ItemId::from_bytes([9; 16]),
                            field: "city".into(),
                            extra: Extra::default(),
                        }),
                    ),
                    row(3, "Gate", text("7")),
                ],
            }),
        );
        let views = field_views(&ov, &det);
        assert_eq!(views[0].id, kinds::RECIPE_SITE);
        assert_eq!(views[0].value.as_deref(), Some("shop.test"));
        let id = |n: usize| views[n].id.clone();
        assert!(views[1].concealed && views[1].value.is_none());
        assert_eq!(rv(&ov, &det, &id(1)), "WAW01A");
        assert_eq!(views[2].value.as_deref(), Some("city from another item"));

        // Row 1 changed, the link kept, row 3 removed.
        let edit = |fields| kind_draft(kinds::FORM_RECIPE, fields);
        apply_draft(
            &mut ov,
            &mut det,
            edit(vec![
                keep("site", kinds::RECIPE_SITE),
                f(Some(&id(1)), kinds::RECIPE_TEXT, "KRK02B"),
                keep(&id(2), kinds::RECIPE_LINK),
            ]),
            2,
        )
        .unwrap();
        assert_eq!(rv(&ov, &det, &id(1)), "KRK02B");
        let OverviewBody::FormRecipe(r) = &ov.body else {
            panic!()
        };
        assert_eq!((r.site.as_deref(), r.field_count), (Some("shop.test"), 2));

        for (bad, why) in [
            (vec![], "the last row"),
            (
                vec![f(Some(&id(2)), kinds::RECIPE_LINK, "Warszawa")],
                "a link's value",
            ),
            (vec![f(Some(&id(1)), kinds::RECIPE_TEXT, " ")], "empty"),
            (vec![keep(&id(3), kinds::RECIPE_TEXT)], "a removed row"),
            (
                vec![
                    keep(&id(1), kinds::RECIPE_TEXT),
                    keep(&id(1), kinds::RECIPE_TEXT),
                ],
                "twice",
            ),
        ] {
            let (mut o, mut d) = dup(&ov, &det);
            assert!(apply_draft(&mut o, &mut d, edit(bad), 3).is_err(), "{why}");
        }
    }

    /// Audit run 1, C2: what an edit exposes is decided on the result of `apply_draft`.
    #[test]
    fn audit_c2_exposure_change_on_the_result() {
        let (mut ov, mut det) = new_parts("login", 1).unwrap();
        apply_draft(
            &mut ov,
            &mut det,
            draft(vec![
                f(None, "username", "alex"),
                f(None, "password", "pw-1"),
                f(None, "hidden", "DUMMY-SECRET-c2"),
            ]),
            1,
        )
        .unwrap();
        let cf = field_views(&ov, &det)
            .into_iter()
            .find(|v| v.id.starts_with("cf:"))
            .unwrap();
        assert!(cf.concealed);
        let edit = |kind: &str, sensitive: Option<bool>| {
            let mut d = draft(vec![
                keep("username", "username"),
                keep("password", "password"),
                keep(&cf.id, kind),
            ]);
            d.keep_notes = true;
            d.sensitive = sensitive;
            let (mut o, mut t) = dup(&ov, &det);
            apply_draft(&mut o, &mut t, d, 2).unwrap();
            exposure_change(&ov, &det, &o, &t)
        };
        // The audit's unmask: every field kept by id, the custom field retyped hidden → text.
        assert_eq!(edit("text", None), Exposure::UNHIDE);
        assert_eq!(edit("custom_text", None), Exposure::UNHIDE);
        assert_eq!(
            Exposure::UNHIDE.describe(),
            "to unhide a hidden field (an edit)"
        );
        // A benign kept edit (hidden stays hidden) exposes nothing.
        assert!(edit("hidden", None).is_empty());
        // Making an item sensitive conceals more; clearing it again shows the custom fields.
        let (mut so, mut sd) = dup(&ov, &det);
        let mut d = draft(vec![
            keep("username", "username"),
            keep("password", "password"),
            keep(&cf.id, "text"),
        ]);
        d.sensitive = Some(true);
        d.keep_notes = true;
        apply_draft(&mut so, &mut sd, d, 2).unwrap();
        assert!(exposure_change(&ov, &det, &so, &sd).is_empty());
        let (mut co, mut cd) = dup(&so, &sd);
        let mut d = draft(vec![
            keep("username", "username"),
            keep("password", "password"),
            keep(&cf.id, "text"),
        ]);
        d.sensitive = Some(false);
        d.keep_notes = true;
        apply_draft(&mut co, &mut cd, d, 3).unwrap();
        assert_eq!(exposure_change(&so, &sd, &co, &cd), Exposure::UNHIDE);
    }

    /// Audit run 1, C2 (ssh variant): a weaker agent policy is caught whatever form the draft uses,
    /// including a built-in sent by kind with no id and a padded value (which a draft-side check by
    /// id would miss).
    #[test]
    fn audit_c2_weaker_ssh_policy() {
        let key = openssh_key();
        let (mut ov, mut det) = new_parts("ssh_key", 1).unwrap();
        apply_draft(
            &mut ov,
            &mut det,
            kind_draft(
                "ssh_key",
                vec![
                    f(None, "private_key", &key),
                    f(None, "agent_expose", "false"),
                ],
            ),
            1,
        )
        .unwrap();
        let weaker = |extra: Vec<FieldDraft>| {
            let mut fields = vec![keep("private_key", "private_key")];
            fields.extend(extra);
            let (mut o, mut t) = dup(&ov, &det);
            apply_draft(&mut o, &mut t, kind_draft("ssh_key", fields), 2).unwrap();
            exposure_change(&ov, &det, &o, &t)
        };
        let loosened = Exposure::WEAKER_SSH;
        assert_eq!(
            weaker(vec![
                f(None, "agent_confirm", "  per_session "),
                f(None, "agent_expose", "false"),
            ]),
            loosened
        );
        assert_eq!(
            weaker(vec![
                f(
                    Some("agent_allow_forwarded"),
                    "agent_allow_forwarded",
                    "true"
                ),
                f(None, "agent_expose", "false"),
            ]),
            loosened
        );
        // Leaving agent_expose out turns it back on (its default): looser too.
        assert_eq!(weaker(vec![]), loosened);
        // Unchanged: nothing.
        assert!(weaker(vec![f(None, "agent_expose", "false")]).is_empty());
    }

    /// Review of the C2 fix: an identity's shown name and e-mail are derived from concealed fields;
    /// dropping `display_name` (the names show) or reordering the e-mails (the second one shows)
    /// is an exposure. Several kinds in one edit are all named.
    #[test]
    fn audit_c2_identity_mirrors_and_combined_exposures() {
        let (mut ov, mut det) = new_parts("identity", 1).unwrap();
        apply_draft(
            &mut ov,
            &mut det,
            kind_draft(
                "identity",
                vec![
                    f(None, "given_name", "Ada"),
                    f(None, "family_name", "Test"),
                    f(None, "display_name", "Personal"),
                    f(None, "email", "a@example.test"),
                    f(None, "email", "secret@example.test"),
                ],
            ),
            1,
        )
        .unwrap();
        let edit = |fields: Vec<FieldDraft>| {
            let (mut o, mut t) = dup(&ov, &det);
            apply_draft(&mut o, &mut t, kind_draft("identity", fields), 2).unwrap();
            exposure_change(&ov, &det, &o, &t)
        };
        let names = || {
            vec![
                keep("given_name", "given_name"),
                keep("family_name", "family_name"),
            ]
        };
        let mut drop_display = names();
        drop_display.extend([keep("email", "email"), keep("email:1", "email")]);
        assert_eq!(edit(drop_display), Exposure::IDENTITY_MIRROR);
        let mut reorder = names();
        reorder.extend([
            keep("display_name", "display_name"),
            keep("email:1", "email"),
            keep("email", "email"),
        ]);
        assert_eq!(edit(reorder), Exposure::IDENTITY_MIRROR);
        let mut same = names();
        same.extend([
            keep("display_name", "display_name"),
            keep("email", "email"),
            keep("email:1", "email"),
        ]);
        assert!(edit(same).is_empty());
        let both = Exposure::UNHIDE.with(Exposure::WEAKER_SSH, true);
        assert_eq!(
            both.describe(),
            "to unhide a hidden field and to weaken the ssh-agent approval policy (an edit)"
        );
    }
}
