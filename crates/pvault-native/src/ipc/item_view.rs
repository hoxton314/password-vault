//! An opened item as the IPC shapes, read-only: shared by the daemon and the rescue reader (D119), so
//! both show, reveal and refuse the same things. Drafts (the other direction) are the daemon's.
//!
//! Field ids: a built-in field is reported with its [`kinds`] name as the id (`username`, `password`,
//! `otp`, `body`, `number`, `given_name`, `private_key`, …) and a display type (`text`, `hidden`,
//! `otp`) as the kind. Lists get a suffix after the first entry: identity `email`, `email:1`, …,
//! `phone`, `phone:1`, … (kind `email` / `phone`); keyring attributes are `attr:<name>` (kind
//! `attribute`, label = name). Besides those:
//!
//! | Id | What |
//! |---|---|
//! | `notes` | the notes |
//! | `cf:<id>` | a custom field |
//! | `row:<id>` | a row of a form recipe |
//! | `history:<n>` | reveal only: password `n` of a login's history (0 = newest) |
//! | `attachment:<id>` | reveal only: an attachment's name |
//!
//! The built-in `otp` is never revealed (codes only, D112, TM-R61). Every value from `details` is
//! concealed (no value in the view); custom fields are concealed when masked or when the item is
//! flagged `sensitive` (D24).

use pvault_core::encoding::{ItemId, VaultId};
use pvault_core::model::{
    CustomFieldId, Details, DetailsBody, OtpAlg, OtpKind, Overview, OverviewBody, RecipeValue,
    UrlEntry,
};
use pvault_core::otp::{Digits, OtpAlgorithm, OtpSecret, Period, totp, totp_seconds_remaining};
use pvault_core::secret::{SecretBytes, SecretString};

use super::{
    AttachmentView, ErrorCode, FieldCorrectionView, FieldView, HistoryEntryView, IpcError,
    ItemFilter, ItemSummary, UrlEntryView, kinds,
};

fn bad(message: impl Into<String>) -> IpcError {
    IpcError::new(ErrorCode::BadRequest, message)
}

/// The kind name of an overview body; `None` for items the user doesn't list (folders, the vault
/// settings, the rotation log).
pub fn kind_name(body: &OverviewBody) -> Option<&'static str> {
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
pub const ANDROID_APP: &str = "android_app";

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

/// Milliseconds as the IPC's signed time.
pub fn ms(t: u64) -> i64 {
    i64::try_from(t).unwrap_or(i64::MAX)
}

/// The list entry of an item (no secrets); `None` for items the user doesn't list. `icon` is
/// [`ItemSummary::icon`].
pub fn summary(
    vault: VaultId,
    item: ItemId,
    revision: u64,
    ov: &Overview,
    icon: Option<String>,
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
            OverviewBody::Identity(i) => i
                .display_name
                .clone()
                .or_else(|| i.email.clone())
                .or_else(|| i.site.clone()),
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
        icon,
    })
}

/// Whether `s` passes `filter`.
pub fn matches(s: &ItemSummary, filter: &ItemFilter) -> bool {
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

/// The current TOTP code of a login: `(code, period, seconds left)`.
pub fn otp_code(det: &Details, unix_s: u64) -> Result<(SecretString, u32, u32), IpcError> {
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

/// The fields of an item: overview values shown, `details` values concealed (no value), custom
/// fields concealed when masked or when the item is sensitive.
pub fn field_views(ov: &Overview, det: &Details) -> Vec<FieldView> {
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
            if let Some(s) = &io.site {
                out.push(shown(
                    kinds::RECIPE_SITE,
                    "Works on",
                    "text",
                    Some(s.clone()),
                ));
            }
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
pub fn attachment_views(det: &Details) -> Vec<AttachmentView> {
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
pub fn history_views(det: &Details) -> Result<Vec<HistoryEntryView>, IpcError> {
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
pub fn seed_refused() -> IpcError {
    IpcError::new(
        ErrorCode::BadRequest,
        "the seed of a one-time code is never revealed; ask for the current code",
    )
}

/// A field's value (ids in the [module docs](self)).
pub fn reveal_field(ov: &Overview, det: &Details, field: &str) -> Result<SecretString, IpcError> {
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
                kinds::RECIPE_SITE => pl(&io.site),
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
pub fn correction_views(ov: &Overview) -> Vec<FieldCorrectionView> {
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
