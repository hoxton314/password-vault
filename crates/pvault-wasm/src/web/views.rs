//! The viewer's item views (D38: read and copy): the list for `search`, the detail of one item and the
//! value of one field on demand. Every item type the core has is covered generically, as a field
//! list; no view carries a value from an item's `details` (crypto §4.1: overviews eagerly, details on
//! demand, crypto §11: JS gets a value only to show or copy it).
//!
//! **Field ids are the cross-platform contract** of the Linux desktop and the mobile apps
//! (`pvault-native::ipc::kinds`, `pvault-daemon/src/backend/items.rs`, copied into
//! `pvault-ffi/src/items/model.rs`): a built-in field is reported with its kind name as the id
//! (`username`, `password`, `otp`, `body`, `number`, `given_name`, `private_key`, …), list fields get a
//! suffix after the first entry (`email`, `email:1`, …), keyring attributes are `attr:<name>`, custom
//! fields `cf:<id>`, notes `notes`. The ids are copied here (`pvault-native` isn't a wasm32 crate);
//! keep them in sync. Differences from those views, both because this is a viewer: every custom field
//! is concealed (its value comes from `copyValue`), and `otp` gives the **current code**, never the
//! `otpauth://` URI with the seed. Password history and attachments aren't offered (not built in
//! Phase 5).

use pvault_core::client::OtpListEntry;
use pvault_core::encoding::{ItemId, VaultId, encode_b64url};
use pvault_core::matcher::normalise;
use pvault_core::model::{
    CustomFieldId, Details, DetailsBody, OtpKind, Overview, OverviewBody, RecipeValue,
};
use pvault_core::passkey::PasskeyInfo;
use pvault_core::secret::{SecretBytes, SecretString};
use serde::Serialize;

use crate::Code;

/// Field ids and item kind names (`pvault-native::ipc::kinds`, copied: see the module docs).
pub(crate) mod kinds {
    pub const LOGIN: &str = "login";
    pub const SECURE_NOTE: &str = "secure_note";
    pub const CARD: &str = "card";
    pub const IDENTITY: &str = "identity";
    pub const SSH_KEY: &str = "ssh_key";
    pub const KEYRING_SECRET: &str = "keyring_secret";
    pub const FORM_RECIPE: &str = "form_recipe";
    pub const UNKNOWN: &str = "unknown";
    pub const USERNAME: &str = "username";
    pub const PASSWORD: &str = "password";
    pub const OTP: &str = "otp";
    pub const NOTE_BODY: &str = "body";
    pub const NOTES: &str = "notes";
    pub const CARD_HOLDER: &str = "cardholder";
    pub const CARD_BRAND: &str = "brand";
    pub const CARD_NUMBER: &str = "number";
    pub const CARD_EXP_MONTH: &str = "exp_month";
    pub const CARD_EXP_YEAR: &str = "exp_year";
    pub const CARD_CVV: &str = "cvv";
    pub const CARD_PIN: &str = "pin";
    pub const CARD_VALID_FROM: &str = "valid_from";
    pub const ID_HONORIFIC: &str = "honorific";
    pub const ID_GIVEN_NAME: &str = "given_name";
    pub const ID_MIDDLE_NAME: &str = "middle_name";
    pub const ID_FAMILY_NAME: &str = "family_name";
    pub const ID_DISPLAY_NAME: &str = "display_name";
    pub const ID_BIRTH_DATE: &str = "birth_date";
    pub const ID_EMAIL: &str = "email";
    pub const ID_PHONE: &str = "phone";
    pub const ID_COMPANY: &str = "company";
    pub const ID_ADDRESS_LINE1: &str = "address_line1";
    pub const ID_ADDRESS_LINE2: &str = "address_line2";
    pub const ID_CITY: &str = "city";
    pub const ID_REGION: &str = "region";
    pub const ID_POSTAL_CODE: &str = "postal_code";
    pub const ID_COUNTRY: &str = "country";
    pub const ID_NATIONAL_ID: &str = "national_id";
    pub const ID_PASSPORT_NO: &str = "passport_no";
    pub const ID_LICENCE_NO: &str = "licence_no";
    pub const SSH_PRIVATE_KEY: &str = "private_key";
    pub const SSH_PASSPHRASE: &str = "passphrase";
    pub const SSH_PUBLIC_KEY: &str = "public_key";
    pub const SSH_FINGERPRINT: &str = "fingerprint";
    pub const SSH_KEY_TYPE: &str = "key_type";
    pub const SSH_COMMENT: &str = "comment";
    pub const KEYRING_SECRET_VALUE: &str = "secret";
    pub const KEYRING_ATTRIBUTE: &str = "attribute";
    pub const KEYRING_CONTENT_TYPE: &str = "content_type";
    pub const RECIPE_SITE: &str = "site";
    pub const RECIPE_TEXT: &str = "recipe_text";
    pub const RECIPE_LINK: &str = "recipe_link";
}

/// The kind name of an item the viewer lists; `None` for folders, the vault settings and the rotation
/// log (not user items).
pub(crate) fn kind_name(body: &OverviewBody) -> Option<&'static str> {
    match body {
        OverviewBody::Login(_) => Some(kinds::LOGIN),
        OverviewBody::SecureNote => Some(kinds::SECURE_NOTE),
        OverviewBody::Card(_) => Some(kinds::CARD),
        OverviewBody::Identity(_) => Some(kinds::IDENTITY),
        OverviewBody::SshKey(_) => Some(kinds::SSH_KEY),
        OverviewBody::KeyringSecret(_) => Some(kinds::KEYRING_SECRET),
        OverviewBody::FormRecipe(_) => Some(kinds::FORM_RECIPE),
        OverviewBody::Unknown(_) => Some(kinds::UNKNOWN),
        OverviewBody::Folder(_) | OverviewBody::VaultSettings(_) | OverviewBody::RotationLog(_) => {
            None
        }
    }
}

/// The list line under the title (overview values only).
fn subtitle(ov: &Overview) -> Option<String> {
    match &ov.body {
        OverviewBody::Login(l) => l.username.clone(),
        OverviewBody::Card(c) if !c.last4.is_empty() => {
            Some(format!("{} •••• {}", c.brand, c.last4).trim().to_owned())
        }
        OverviewBody::Card(c) if !c.brand.is_empty() => Some(c.brand.clone()),
        OverviewBody::Identity(i) => i
            .display_name
            .clone()
            .or_else(|| i.email.clone())
            .or_else(|| i.site.clone()),
        OverviewBody::SshKey(s) => Some(s.fingerprint.clone()),
        OverviewBody::FormRecipe(r) => r.site.clone(),
        _ => None,
    }
}

/// The hosts of a login's web entries (normalised, deduplicated), as the extension's list shows them.
fn hosts(ov: &Overview) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if let OverviewBody::Login(l) = &ov.body {
        for e in &l.urls {
            if let pvault_core::model::UrlEntry::Web(w) = e
                && let Ok(n) = normalise(&w.value, true)
            {
                let h = n.host.to_string();
                if !out.contains(&h) {
                    out.push(h);
                }
            }
        }
    }
    out
}

/// A login's stored web URLs as entered (display and "open" links).
fn urls(ov: &Overview) -> Vec<&str> {
    match &ov.body {
        OverviewBody::Login(l) => l
            .urls
            .iter()
            .filter_map(|u| match u {
                pvault_core::model::UrlEntry::Web(w) => Some(w.value.as_str()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

fn has_totp(ov: &Overview) -> bool {
    matches!(&ov.body, OverviewBody::Login(l) if matches!(l.otp_kind, Some(OtpKind::Totp)))
}

/// One item of the unlocked account.
pub(crate) struct ViewRow {
    pub vault_id: VaultId,
    pub item_id: ItemId,
    pub overview: Overview,
}

#[derive(Serialize)]
struct ListOut<'a> {
    vault_id: String,
    item_id: String,
    #[serde(rename = "type")]
    kind: &'static str,
    title: &'a str,
    subtitle: Option<String>,
    hosts: Vec<String>,
    has_totp: bool,
    sensitive: bool,
    favourite: bool,
    archived: bool,
    /// A login's icon key ([`pvault_core::matcher::view::icon_key`]) or `null`: fetch the pixels once
    /// per key with `itemIcon`.
    icon: Option<String>,
}

/// The viewer's list: every user item (not trashed) whose title, subtitle or a stored host contains
/// `query` (case-insensitive; empty lists all), sorted by title then item id. No secret.
pub(crate) fn search_json(rows: &[ViewRow], query: &str) -> String {
    let q = query.trim().to_lowercase();
    let mut out: Vec<ListOut<'_>> = rows
        .iter()
        .filter(|r| !r.overview.common.is_trashed())
        .filter_map(|r| {
            Some(ListOut {
                vault_id: r.vault_id.to_b64url(),
                item_id: r.item_id.to_b64url(),
                kind: kind_name(&r.overview.body)?,
                title: &r.overview.common.title,
                subtitle: subtitle(&r.overview),
                hosts: hosts(&r.overview),
                has_totp: has_totp(&r.overview),
                sensitive: r.overview.common.details_need_reauth(),
                favourite: r.overview.common.favourite,
                archived: r.overview.common.is_archived(),
                icon: match &r.overview.body {
                    OverviewBody::Login(l) => pvault_core::matcher::view::icon_key(l),
                    _ => None,
                },
            })
        })
        .filter(|s| {
            q.is_empty()
                || s.title.to_lowercase().contains(&q)
                || s.subtitle
                    .as_deref()
                    .is_some_and(|u| u.to_lowercase().contains(&q))
                || s.hosts.iter().any(|h| h.contains(&q))
        })
        .collect();
    out.sort_by(|a, b| {
        a.title
            .to_lowercase()
            .cmp(&b.title.to_lowercase())
            .then_with(|| a.item_id.cmp(&b.item_id))
    });
    super::to_json(&out)
}

/// One field of the detail view. `value` only for overview values (never from `details`).
#[derive(Serialize)]
pub(crate) struct FieldOut {
    pub id: String,
    pub label: String,
    /// Display type: `text`, `hidden`, `otp`, `email`, `phone`, `attribute`, or a custom field kind.
    pub kind: String,
    /// The value isn't in the view: `copyValue` gives it on demand.
    pub concealed: bool,
    /// `copyValue(field = id)` answers for it.
    pub copyable: bool,
    /// The value, for an overview field (not concealed).
    pub value: Option<String>,
}

fn shown(id: &str, label: &str, value: String) -> FieldOut {
    FieldOut {
        id: id.into(),
        label: label.into(),
        kind: "text".into(),
        concealed: false,
        copyable: true,
        value: Some(value),
    }
}

fn concealed(id: &str, label: &str, kind: &str) -> FieldOut {
    FieldOut {
        id: id.into(),
        label: label.into(),
        kind: kind.into(),
        concealed: true,
        copyable: true,
        value: None,
    }
}

fn opt(out: &mut Vec<FieldOut>, id: &str, label: &str, kind: &str, present: bool) {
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

/// The fields of an item: overview values shown, every `details` value concealed.
pub(crate) fn field_views(ov: &Overview, det: &Details) -> Vec<FieldOut> {
    let mut out = Vec::new();
    match (&ov.body, &det.body) {
        (OverviewBody::Login(lo), DetailsBody::Login(ld)) => {
            if let Some(u) = &lo.username {
                out.push(shown(kinds::USERNAME, "Username", u.clone()));
            }
            opt(
                &mut out,
                kinds::PASSWORD,
                "Password",
                "hidden",
                ld.password.is_some(),
            );
            // Only a usable TOTP can be shown; an HOTP needs its counter saved after each use (a
            // write the viewer doesn't make).
            if ld
                .otp
                .as_ref()
                .is_some_and(|o| o.kind == OtpKind::Totp && o.is_usable())
            {
                out.push(concealed(kinds::OTP, "One-time code", "otp"));
            }
        }
        (_, DetailsBody::SecureNote(_)) => out.push(concealed(kinds::NOTE_BODY, "Note", "text")),
        (OverviewBody::Card(co), DetailsBody::Card(cd)) => {
            if let Some(h) = &co.cardholder {
                out.push(shown(kinds::CARD_HOLDER, "Cardholder", h.clone()));
            }
            out.push(concealed(kinds::CARD_NUMBER, "Number", "hidden"));
            if let Some(m) = co.exp_month {
                out.push(shown(kinds::CARD_EXP_MONTH, "Expiry month", m.to_string()));
            }
            if let Some(y) = co.exp_year {
                out.push(shown(kinds::CARD_EXP_YEAR, "Expiry year", y.to_string()));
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
                out.push(shown(kinds::CARD_BRAND, "Brand", co.brand.clone()));
            }
        }
        (OverviewBody::Identity(io), DetailsBody::Identity(id)) => {
            if let Some(s) = &io.site {
                out.push(shown(kinds::RECIPE_SITE, "Works on", s.clone()));
            }
            if let Some(n) = &io.display_name {
                out.push(shown(kinds::ID_DISPLAY_NAME, "Name", n.clone()));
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
            out.push(shown(kinds::SSH_KEY_TYPE, "Type", so.key_type.clone()));
            out.push(shown(
                kinds::SSH_PUBLIC_KEY,
                "Public key",
                so.public_key.clone(),
            ));
            out.push(shown(
                kinds::SSH_FINGERPRINT,
                "Fingerprint",
                so.fingerprint.clone(),
            ));
            if let Some(c) = &so.comment {
                out.push(shown(kinds::SSH_COMMENT, "Comment", c.clone()));
            }
            out.push(concealed(kinds::SSH_PRIVATE_KEY, "Private key", "hidden"));
            opt(
                &mut out,
                kinds::SSH_PASSPHRASE,
                "Key passphrase",
                "hidden",
                sd.passphrase.is_some(),
            );
        }
        (OverviewBody::KeyringSecret(ko), DetailsBody::KeyringSecret(_)) => {
            for (k, v) in &ko.attributes {
                out.push(FieldOut {
                    id: format!("attr:{k}"),
                    label: k.clone(),
                    kind: kinds::KEYRING_ATTRIBUTE.into(),
                    concealed: false,
                    copyable: true,
                    value: Some(v.clone()),
                });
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
                ro.site.clone().unwrap_or_else(|| "Any site".into()),
            ));
            for f in rd.valid() {
                let id = format!("row:{}", f.id.to_b64url());
                out.push(match &f.value {
                    RecipeValue::Text(_) => concealed(&id, f.title(), kinds::RECIPE_TEXT),
                    RecipeValue::Link(l) => FieldOut {
                        id,
                        label: f.title().to_owned(),
                        kind: kinds::RECIPE_LINK.into(),
                        concealed: false,
                        copyable: false,
                        value: Some(l.describe()),
                    },
                });
            }
        }
        _ => {}
    }
    if det.common.notes.is_some() {
        out.push(concealed(kinds::NOTES, "Notes", "text"));
    }
    for c in &det.common.custom_fields {
        out.push(concealed(
            &format!("cf:{}", c.id.to_b64url()),
            &c.label,
            c.kind.as_str(),
        ));
    }
    out
}

/// Whether `field` of `fields` is a concealed one (a `details` value: D24-gated on a sensitive item).
pub(crate) fn is_concealed(fields: &[FieldOut], field: &str) -> Option<bool> {
    fields.iter().find(|f| f.id == field).map(|f| f.concealed)
}

#[derive(Serialize)]
struct DetailOut<'a> {
    vault_id: String,
    item_id: String,
    #[serde(rename = "type")]
    kind: &'static str,
    title: &'a str,
    subtitle: Option<String>,
    urls: Vec<&'a str>,
    hosts: Vec<String>,
    has_totp: bool,
    sensitive: bool,
    favourite: bool,
    archived: bool,
    tags: &'a [String],
    created_at: u64,
    updated_at: u64,
    /// Written by a newer app (data-model §1.2 rule 3): shown, never filled.
    newer_version: bool,
    attachment_count: u64,
    fields: Vec<FieldOut>,
}

/// The detail of one item: JSON, no value from `details`. `unknown_item` for trashed items and for
/// folders, vault settings and the rotation log.
pub(crate) fn detail_json(
    vault_id: &VaultId,
    item_id: &ItemId,
    ov: &Overview,
    det: &Details,
) -> Result<String, Code> {
    if ov.common.is_trashed() {
        return Err("unknown_item");
    }
    let kind = kind_name(&ov.body).ok_or("unknown_item")?;
    let fields = field_views(ov, det);
    let has_totp = fields.iter().any(|f| f.id == kinds::OTP);
    Ok(super::to_json(&DetailOut {
        vault_id: vault_id.to_b64url(),
        item_id: item_id.to_b64url(),
        kind,
        title: &ov.common.title,
        subtitle: subtitle(ov),
        urls: urls(ov),
        hosts: hosts(ov),
        has_totp,
        sensitive: ov.common.details_need_reauth(),
        favourite: ov.common.favourite,
        archived: ov.common.is_archived(),
        tags: &ov.common.tags,
        created_at: ov.common.created_at,
        updated_at: ov.common.updated_at,
        newer_version: ov.version.needs_newer_reader() || det.version.needs_newer_reader(),
        attachment_count: ov.common.attachment_count.unwrap_or(0),
        fields,
    }))
}

fn text(s: &str) -> SecretString {
    SecretString::from_str_copy(s)
}

fn utf8(b: &SecretBytes) -> Result<SecretString, Code> {
    std::str::from_utf8(b.expose_secret())
        .map(SecretString::from_str_copy)
        .map_err(|_| "binary_value")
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

/// A field's value (ids as in [`field_views`]), except `otp` (the caller computes the code). **A
/// secret.** `no_such_field` for anything else.
pub(crate) fn reveal_field(
    ov: &Overview,
    det: &Details,
    field: &str,
) -> Result<SecretString, Code> {
    const NONE: Code = "no_such_field";
    let cl = |s: &Option<SecretString>| s.as_ref().map(SecretString::clone_secret).ok_or(NONE);
    let pl = |s: &Option<String>| s.as_deref().map(text).ok_or(NONE);
    if field == kinds::NOTES {
        return cl(&det.common.notes);
    }
    if let Some(id) = field.strip_prefix("cf:") {
        let id = CustomFieldId::from_b64url(id).map_err(|_| NONE)?;
        return det
            .common
            .custom_fields
            .iter()
            .find(|c| c.id == id)
            .map(|c| c.value.clone_secret())
            .ok_or(NONE);
    }
    match (&ov.body, &det.body) {
        (OverviewBody::Login(lo), DetailsBody::Login(ld)) => match field {
            kinds::USERNAME => pl(&lo.username),
            kinds::PASSWORD => cl(&ld.password),
            _ => Err(NONE),
        },
        (_, DetailsBody::SecureNote(n)) if field == kinds::NOTE_BODY => Ok(n.body.clone_secret()),
        (OverviewBody::Card(co), DetailsBody::Card(cd)) => match field {
            kinds::CARD_HOLDER => pl(&co.cardholder),
            kinds::CARD_BRAND if !co.brand.is_empty() => Ok(text(&co.brand)),
            kinds::CARD_NUMBER => Ok(cd.number.clone_secret()),
            kinds::CARD_EXP_MONTH => co.exp_month.map(|m| text(&m.to_string())).ok_or(NONE),
            kinds::CARD_EXP_YEAR => co.exp_year.map(|y| text(&y.to_string())).ok_or(NONE),
            kinds::CARD_CVV => cl(&cd.cvv),
            kinds::CARD_PIN => cl(&cd.pin),
            kinds::CARD_VALID_FROM => pl(&cd.valid_from),
            _ => Err(NONE),
        },
        (OverviewBody::Identity(io), DetailsBody::Identity(id)) => {
            if let Some(i) = list_index(field, kinds::ID_EMAIL) {
                return id.emails.get(i).map(SecretString::clone_secret).ok_or(NONE);
            }
            if let Some(i) = list_index(field, kinds::ID_PHONE) {
                return id.phones.get(i).map(SecretString::clone_secret).ok_or(NONE);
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
                kinds::ID_ADDRESS_LINE1 => a.map(|a| a.line1.clone_secret()).ok_or(NONE),
                kinds::ID_ADDRESS_LINE2 => cl(&a.ok_or(NONE)?.line2),
                kinds::ID_CITY => a.map(|a| a.city.clone_secret()).ok_or(NONE),
                kinds::ID_REGION => cl(&a.ok_or(NONE)?.region),
                kinds::ID_POSTAL_CODE => a.map(|a| a.postal_code.clone_secret()).ok_or(NONE),
                kinds::ID_COUNTRY => a.map(|a| text(&a.country)).ok_or(NONE),
                _ => Err(NONE),
            }
        }
        (OverviewBody::SshKey(so), DetailsBody::SshKey(sd)) => match field {
            kinds::SSH_PRIVATE_KEY => utf8(&sd.private_key),
            kinds::SSH_PASSPHRASE => cl(&sd.passphrase),
            kinds::SSH_PUBLIC_KEY => Ok(text(&so.public_key)),
            kinds::SSH_FINGERPRINT => Ok(text(&so.fingerprint)),
            kinds::SSH_KEY_TYPE => Ok(text(&so.key_type)),
            kinds::SSH_COMMENT => pl(&so.comment),
            _ => Err(NONE),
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
                .ok_or(NONE)
        }
        (OverviewBody::KeyringSecret(ko), DetailsBody::KeyringSecret(kd)) => match field {
            kinds::KEYRING_SECRET_VALUE => utf8(&kd.secret),
            kinds::KEYRING_CONTENT_TYPE => Ok(text(&kd.content_type)),
            f => f
                .strip_prefix("attr:")
                .and_then(|k| ko.attributes.get(k))
                .map(|v| text(v))
                .ok_or(NONE),
        },
        _ => Err(NONE),
    }
}

/// `otpList()`'s JSON (api.md §22, AP-D4): TOTP rows only (HOTP left out: the viewer can't write the
/// counter), in the core's order (title). `code` and `remaining_s` are `null` for a sensitive login
/// (D24), an unusable `otp`, and an item `newer` says a newer version saved. **The codes are
/// secrets**: built in a wiping buffer.
pub(crate) fn otp_list_json(
    rows: &[OtpListEntry],
    newer: impl Fn(&VaultId, &ItemId) -> bool,
) -> zeroize::Zeroizing<String> {
    #[derive(Serialize)]
    struct Row<'a> {
        vault_id: String,
        item_id: String,
        title: &'a str,
        issuer: Option<&'a str>,
        label: Option<&'a str>,
        digits: Option<u64>,
        period: Option<u64>,
        sensitive: bool,
        code: Option<&'a str>,
        remaining_s: Option<u32>,
    }
    let mut code_len = 0;
    let out: Vec<Row<'_>> = rows
        .iter()
        .filter(|e| e.kind == OtpKind::Totp)
        .map(|e| {
            let code = e
                .code
                .as_ref()
                .filter(|_| !e.sensitive && !newer(&e.vault_id, &e.item_id))
                .map(|c| c.expose_secret());
            code_len += code.map_or(0, str::len);
            Row {
                vault_id: e.vault_id.to_b64url(),
                item_id: e.item_id.to_b64url(),
                title: &e.title,
                issuer: e.issuer.as_deref(),
                label: e.label.as_deref(),
                digits: e.digits,
                period: e.period,
                sensitive: e.sensitive,
                remaining_s: code.and(e.remaining),
                code,
            }
        })
        .collect();
    crate::client::session::secret_json(&out, code_len)
}

/// `passkeys(vaultId, itemId)`'s JSON (api.md §22 `PasskeyList` fields): metadata only, no key
/// material.
pub(crate) fn passkeys_json(list: &[PasskeyInfo]) -> String {
    let out: Vec<serde_json::Value> = list
        .iter()
        .map(|p| {
            serde_json::json!({
                "credential_id_b64": encode_b64url(&p.credential_id),
                "rp_id": p.rp_id,
                "user_name": p.user_name,
                "user_display_name": p.user_display_name,
                "label": p.label,
                "created_at": p.created_at,
                "last_used_at": p.last_used_at,
            })
        })
        .collect();
    super::to_json(&out)
}

#[cfg(test)]
mod tests {
    use pvault_core::secret::SecretString;
    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    use super::*;

    fn row(title: &str, kind: OtpKind, sensitive: bool, code: Option<&str>) -> OtpListEntry {
        let totp = kind == OtpKind::Totp;
        OtpListEntry {
            vault_id: VaultId::from_bytes([1; 16]),
            item_id: ItemId::from_bytes([title.len() as u8; 16]),
            title: title.into(),
            issuer: (!sensitive).then(|| "Issuer".into()),
            label: (!sensitive).then(|| "alex@example.com".into()),
            kind,
            digits: (!sensitive).then_some(6),
            period: (!sensitive && totp).then_some(30),
            sensitive,
            code: code.map(SecretString::from_str_copy),
            remaining: code.map(|_| 17),
        }
    }

    fn parse(s: &str) -> serde_json::Value {
        serde_json::from_str(s).unwrap()
    }

    /// AP-D4: TOTP only, D24 rows without a code, newer-version rows without a code; no seed field.
    #[test]
    fn otp_list_is_totp_codes_only() {
        let rows = [
            row("A", OtpKind::Totp, false, Some("123456")),
            row("Bb", OtpKind::Hotp, false, None),
            row("Ccc", OtpKind::Totp, true, None),
            row("Dddd", OtpKind::Totp, false, Some("654321")),
            row("Eeeee", OtpKind::Totp, false, None),
        ];
        let newer_id = rows[3].item_id;
        let j = parse(&otp_list_json(&rows, |_, i| *i == newer_id));
        let list = j.as_array().unwrap();
        let titles: Vec<&str> = list.iter().map(|r| r["title"].as_str().unwrap()).collect();
        assert_eq!(titles, ["A", "Ccc", "Dddd", "Eeeee"], "no HOTP");
        assert_eq!(list[0]["code"], "123456");
        assert_eq!(list[0]["remaining_s"], 17);
        assert_eq!(list[0]["period"], 30);
        assert_eq!(list[0]["digits"], 6);
        assert_eq!(list[0]["issuer"], "Issuer");
        assert_eq!(list[0]["item_id"], rows[0].item_id.to_b64url());
        assert_eq!(list[1]["sensitive"], true);
        for k in ["code", "remaining_s", "issuer", "label", "digits", "period"] {
            assert!(list[1][k].is_null(), "sensitive {k}");
        }
        assert!(
            list[2]["code"].is_null() && list[2]["remaining_s"].is_null(),
            "newer"
        );
        assert!(list[3]["code"].is_null(), "unusable otp");
        let keys: Vec<&String> = list[0].as_object().unwrap().keys().collect();
        assert_eq!(
            keys.len(),
            10,
            "exactly the documented fields, no seed: {keys:?}"
        );
    }

    /// The defence in depth: a sensitive row never carries a code, even if one were given.
    #[test]
    fn otp_list_never_codes_a_sensitive_row() {
        let j = parse(&otp_list_json(
            &[row("S", OtpKind::Totp, true, Some("111111"))],
            |_, _| false,
        ));
        assert!(j[0]["code"].is_null());
    }

    #[test]
    fn passkeys_are_metadata_only() {
        let p = PasskeyInfo {
            credential_id: vec![1, 2, 3, 250],
            rp_id: "example.test".into(),
            user_name: "alex".into(),
            user_display_name: None,
            label: Some("Work laptop".into()),
            created_at: 1_700_000_000_000,
            last_used_at: Some(1_700_006_400_000),
        };
        let j = parse(&passkeys_json(&[p]));
        assert_eq!(
            j,
            serde_json::json!([{
                "credential_id_b64": "AQID-g",
                "rp_id": "example.test",
                "user_name": "alex",
                "user_display_name": null,
                "label": "Work laptop",
                "created_at": 1_700_000_000_000_i64,
                "last_used_at": 1_700_006_400_000_i64,
            }])
        );
        assert_eq!(passkeys_json(&[]), "[]");
    }
}
