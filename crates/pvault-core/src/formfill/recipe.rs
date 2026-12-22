//! Custom form recipes (form-fill.md §14, F5): which of a form's fields may go into a recipe
//! ([`draft`]), which saved item a typed value came from ([`link_offers`]), and how a recipe's rows land
//! on a page ([`plan`]). Pure functions; the vault side is
//! [`Client::recipe_*`](crate::client::Client).
//!
//! A recipe has no PIN, no master password and no origin match of its own for the values it holds, so it
//! must never carry what those guard: a password, a one-time code, a card value or an ID number. The cut
//! is [`blocked`], made when a recipe is drafted and again when it is filled.

use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::anchor::{FieldAnchor, candidates};
use super::corrections::best_field;
use super::idclass::{IdConcept, IdType};
use super::identity::{IdentityValues, PlanChoice, Skip, identity_plan, label_of, option_eq};
use super::record::{FieldRecord, PageRecord};
use super::text::norm;
use super::{Classification, FieldClass, FieldType, RecordError, cardclass, classify};
use crate::model::{MAX_RECIPE_FIELDS, MAX_RECIPE_TEXT};

/// Shortest value a saved item's field is offered for (a shorter one matches by accident).
const MIN_LINK_CHARS: usize = 3;

/// Whether a recipe may neither read nor write this field: a password, a one-time code, a card value or
/// an ID number (form-fill.md §14.1).
pub fn blocked(f: &FieldRecord, c: &FieldClass) -> bool {
    f.input_type == "password"
        || matches!(
            c.field_type,
            FieldType::CurrentPassword
                | FieldType::NewPassword
                | FieldType::ConfirmPassword
                | FieldType::Otp
        )
        || c.cc_type.is_some()
        || c.id_type.is_some_and(IdType::is_id_number)
        // A card field outside a card group has no card type (§12.2), but is one all the same.
        || cardclass::card_text(f)
        || secret_text(f)
        // A login form's identifier gets no identity type (§11.2), but may be such a number.
        || id_number_text(f)
}

/// A field whose label or placeholder says by itself that it is a national ID, passport, ID-card or
/// driving-licence number.
fn id_number_text(f: &FieldRecord) -> bool {
    static CARD: OnceLock<Regex> = OnceLock::new();
    let card = CARD.get_or_init(|| {
        Regex::new(r"\b(dowodu?|id card|identity card|document (number|no)|(numer|nr) dokumentu)\b")
            .expect("id card regex")
    });
    [&f.label, &f.placeholder].iter().any(|t| {
        let t = norm(t);
        [IdConcept::Pesel, IdConcept::Passport, IdConcept::Licence]
            .iter()
            .any(|c| c.hit(&t))
            || card.is_match(&t)
    })
}

/// A field that says it is a password (one shown as text) or a one-time code, whatever the classifier
/// made of the form around it. Narrower than the classifier's own words: "Kod paczkomatu" is no code.
fn secret_text(f: &FieldRecord) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(
            r"\b(password|passwd|passphrase|haslo|hasla|pin|otp|totp|2fa|mfa|sms|passcode|authenticator|jednorazow\w*|one time (code|pass\w*)|(authentication|verification|security) code|kod (weryfikacyjny|autoryzacyjny|uwierzytelniajacy))\b",
        )
        .expect("secret regex")
    });
    let ac = f.autocomplete.to_ascii_lowercase();
    ac.split_ascii_whitespace()
        .any(|w| w == "one-time-code" || w.ends_with("-password") || w.starts_with("cc-"))
        || [&f.label, &f.placeholder]
            .iter()
            .any(|t| re.is_match(&norm(t)))
}

/// Whether an anchor alone names a field that may not be in a recipe: the cut made when a recipe is
/// saved, where there is no page to classify. [`blocked`] stays the full one.
pub fn anchor_blocked(a: &FieldAnchor) -> bool {
    let f = FieldRecord {
        input_type: a.input_type.clone(),
        label: a.label.clone(),
        name: a.name.clone(),
        id: a.id.clone(),
        max_length: -1,
        ..FieldRecord::default()
    };
    f.input_type == "password" || secret_text(&f) || cardclass::card_text(&f) || id_number_text(&f)
}

/// The identity value kinds a recipe may link to (§11.2 without the ID numbers).
pub fn link_type(word: &str) -> Option<IdType> {
    IdType::ALL
        .into_iter()
        .find(|t| t.as_str() == word && !t.is_id_number())
}

/// The value of one field when the recipe is made.
#[derive(Debug, Clone, PartialEq, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct FormValue {
    /// Group index in the record.
    pub group: usize,
    /// Field index in the group.
    pub field: usize,
    /// What the field holds (a select: the option's text).
    pub value: String,
}

/// One field of a draft: what the popup lists.
#[derive(Debug, Clone, PartialEq, Serialize, Zeroize, ZeroizeOnDrop)]
pub struct DraftRow {
    /// Group index in the record.
    pub group: usize,
    /// Field index in the group.
    pub field: usize,
    /// Its visible label, for the owner.
    pub label: String,
    /// How the recipe will name it.
    #[zeroize(skip)]
    pub anchor: FieldAnchor,
    /// Its value.
    pub value: String,
}

/// The fields of a form that may go into a recipe: visible, not empty, not [`blocked`], at most
/// [`MAX_RECIPE_FIELDS`], in page order (form-fill.md §14.2).
pub fn draft(page: &PageRecord, values: &[FormValue]) -> Vec<DraftRow> {
    let class = classify(page);
    let intents: Vec<&str> = class.groups.iter().map(|g| g.intent.as_str()).collect();
    let mut out = Vec::new();
    for c in candidates(page, &intents) {
        let Some(v) = values
            .iter()
            .find(|v| v.group == c.group && v.field == c.field)
        else {
            continue;
        };
        let f = &page.groups[c.group].fields[c.field];
        let value = v.value.trim();
        if value.is_empty()
            || value.chars().count() > MAX_RECIPE_TEXT
            || !c.anchor.is_valid()
            || blocked(f, &class.groups[c.group].fields[c.field])
        {
            continue;
        }
        out.push(DraftRow {
            group: c.group,
            field: c.field,
            label: label_of(f),
            anchor: c.anchor,
            value: value.to_owned(),
        });
        if out.len() == MAX_RECIPE_FIELDS {
            break;
        }
    }
    out
}

/// A saved item a value may come from.
pub struct LinkSource {
    /// Vault id (b64url).
    pub vault_id: String,
    /// Item id (b64url).
    pub item_id: String,
    /// Title.
    pub title: String,
    /// What it holds.
    pub values: LinkValues,
}

/// The values of a [`LinkSource`].
// A few per request: no box.
#[allow(clippy::large_enum_variant)]
pub enum LinkValues {
    /// An identity's fillable values.
    Identity(IdentityValues),
    /// A login's user name.
    Username(String),
}

/// "From `<item>`" for one row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LinkOffer {
    /// Vault id (b64url).
    pub vault_id: String,
    /// Item id (b64url).
    pub item_id: String,
    /// The item's title.
    pub title: String,
    /// `RecipeValue.link.field`.
    pub field: String,
}

/// The kinds tried on a field the classifier has no identity type for: values that mean the same on
/// every form (no split parts, no birth day "5").
const PLAIN_TYPES: [IdType; 11] = [
    IdType::NameFull,
    IdType::NameGiven,
    IdType::NameFamily,
    IdType::Email,
    IdType::Phone,
    IdType::StreetLine1,
    IdType::Postcode,
    IdType::City,
    IdType::Region,
    IdType::Company,
    IdType::BirthDate,
];

/// The text for a field, and a select's option index.
type Written = (Zeroizing<String>, Option<usize>);

/// What identity value `t` of `v` writes into field `field` of group `group`, by the identity plan's
/// own formatting (dates, phones, countries, selects).
fn identity_value(
    page: &PageRecord,
    class: &Classification,
    group: usize,
    field: usize,
    t: IdType,
    v: &IdentityValues,
) -> Result<Option<Written>, Skip> {
    let mut c = class.clone();
    for (i, f) in c.groups[group].fields.iter_mut().enumerate() {
        f.id_type = (i == field).then_some(t);
    }
    c.groups[group].identity = true;
    let rows = identity_plan(page, &c, group, v, PlanChoice::default());
    match rows.iter().find(|r| r.field == field) {
        None => Ok(None),
        Some(r) => match (&r.value, r.skip) {
            (Some(x), _) => Ok(Some((Zeroizing::new(x.clone()), r.option))),
            (None, s) => Err(s.unwrap_or(Skip::NoOption)),
        },
    }
}

/// For each value, the saved item it equals, if any (form-fill.md §14.2): an identity's field as the
/// identity fill would write it there, or a login's user name. The first source wins.
pub fn link_offers(
    page: &PageRecord,
    values: &[FormValue],
    sources: &[LinkSource],
) -> Vec<Option<LinkOffer>> {
    let class = classify(page);
    values
        .iter()
        .map(|v| {
            let f = page.groups.get(v.group)?.fields.get(v.field)?;
            let c = &class.groups[v.group].fields[v.field];
            let want = v.value.trim();
            if !f.visible || blocked(f, c) || want.chars().count() < MIN_LINK_CHARS {
                return None;
            }
            sources.iter().find_map(|s| {
                let field = match &s.values {
                    LinkValues::Username(u) => (u.trim() == want).then_some("username"),
                    LinkValues::Identity(i) => {
                        let typed = c.id_type.filter(|t| !t.is_id_number());
                        typed
                            .into_iter()
                            .chain(PLAIN_TYPES.into_iter().filter(|t| Some(*t) != typed))
                            .find(|t| {
                                matches!(
                                    identity_value(page, &class, v.group, v.field, *t, i),
                                    Ok(Some((x, _))) if x.trim() == want
                                )
                            })
                            .map(IdType::as_str)
                    }
                }?;
                Some(LinkOffer {
                    vault_id: s.vault_id.clone(),
                    item_id: s.item_id.clone(),
                    title: s.title.clone(),
                    field: field.to_owned(),
                })
            })
        })
        .collect()
}

/// Why a row fills nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecipeSkip {
    /// No field here fits the row.
    NoField,
    /// The field is a password, code, card or ID-number field.
    Blocked,
    /// The linked item is gone (deleted, in the trash, archived, another vault).
    LinkGone,
    /// The linked item needs the master password (D24); a recipe has no step for it.
    LinkSensitive,
    /// The linked item has no such value.
    LinkEmpty,
    /// The select has no such option.
    NoOption,
    /// The page doesn't show which date format it wants (§11.4).
    DateFormat,
}

/// The identity values a linked row needs, and which one it is.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IdentityPart {
    /// [`IdType`] wire name.
    #[serde(rename = "as")]
    pub kind: String,
    /// Only the values `kind` is made of.
    pub values: IdentityValues,
}

impl IdentityPart {
    /// The part of `v` that `t` is made of. The country goes along with a phone (its national form).
    pub fn new(t: IdType, v: &IdentityValues) -> Self {
        let mut p = IdentityValues::default();
        match t.family() {
            "name" => {
                p.given_name = v.given_name.clone();
                p.middle_name = v.middle_name.clone();
                p.family_name = v.family_name.clone();
            }
            "email" => p.emails = v.emails.first().cloned().into_iter().collect(),
            "phone" => {
                p.phones = v.phones.first().cloned().into_iter().collect();
                p.country = v.country.clone();
            }
            "street" => {
                p.line1 = v.line1.clone();
                p.line2 = v.line2.clone();
            }
            "postcode" => p.postal_code = v.postal_code.clone(),
            "city" => p.city = v.city.clone(),
            "region" => p.region = v.region.clone(),
            "country" => p.country = v.country.clone(),
            "company" => p.company = v.company.clone(),
            "birth" => p.birth_date = v.birth_date.clone(),
            _ => {}
        }
        Self {
            kind: t.as_str().to_owned(),
            values: p,
        }
    }
}

/// One row of a recipe with its value resolved: what `recipe_values` answers and [`plan`] takes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ResolvedRow {
    /// `RecipeFieldId`, base64url.
    pub id: String,
    /// Which field.
    #[zeroize(skip)]
    pub field: FieldAnchor,
    /// A literal, or a login's user name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// An identity's value (wiped by its own drop).
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<IdentityPart>,
    /// Why there is no value.
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skip: Option<RecipeSkip>,
}

/// One row of the preview; Fill writes the rows with a value.
#[derive(Debug, Clone, PartialEq, Serialize, Zeroize, ZeroizeOnDrop)]
pub struct RecipePlanRow {
    /// `RecipeFieldId`, base64url.
    pub id: String,
    /// The page's label, or the recipe's when the page has no such field.
    pub label: String,
    /// Group index of the field.
    pub group: Option<usize>,
    /// Field index in the group.
    pub field: Option<usize>,
    /// The value to write (a select: the option's text).
    pub value: Option<String>,
    /// A select: the option to choose.
    pub option: Option<usize>,
    /// Why there is no value.
    #[zeroize(skip)]
    pub skip: Option<RecipeSkip>,
}

/// How a recipe fills `page` (form-fill.md §14.3): each row to the one field its anchor names (§10.2),
/// best match first, one row per field, never a [`blocked`] field. Rows keep the recipe's order.
pub fn plan(page: &PageRecord, rows: &[ResolvedRow]) -> Vec<RecipePlanRow> {
    let class = classify(page);
    let intents: Vec<&str> = class.groups.iter().map(|g| g.intent.as_str()).collect();
    let cands = candidates(page, &intents);
    let rows = &rows[..rows.len().min(MAX_RECIPE_FIELDS)];
    let mut best: Vec<(i32, usize, usize)> = rows
        .iter()
        .enumerate()
        .filter_map(|(r, row)| best_field(&cands, &row.field).map(|(s, c)| (s, r, c)))
        .collect();
    best.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    let mut target: Vec<Option<usize>> = vec![None; rows.len()];
    let mut taken = vec![false; cands.len()];
    for (_, r, c) in best {
        if !taken[c] {
            taken[c] = true;
            target[r] = Some(c);
        }
    }
    rows.iter()
        .zip(target)
        .map(|(row, t)| {
            let mut out = RecipePlanRow {
                id: row.id.clone(),
                label: row.field.label.clone(),
                group: None,
                field: None,
                value: None,
                option: None,
                skip: None,
            };
            let Some(c) = t.map(|t| &cands[t]) else {
                out.skip = Some(RecipeSkip::NoField);
                return out;
            };
            let f = &page.groups[c.group].fields[c.field];
            let label = label_of(f);
            if !label.is_empty() {
                out.label = label;
            }
            if blocked(f, &class.groups[c.group].fields[c.field]) {
                out.skip = Some(RecipeSkip::Blocked);
                return out;
            }
            out.group = Some(c.group);
            out.field = Some(c.field);
            if row.skip.is_some() {
                out.skip = row.skip;
                return out;
            }
            match value_for(page, &class, c.group, c.field, row) {
                Ok((v, o)) => {
                    out.value = Some(v.to_string());
                    out.option = o;
                }
                Err(s) => out.skip = Some(s),
            }
            out
        })
        .collect()
}

fn value_for(
    page: &PageRecord,
    class: &Classification,
    group: usize,
    field: usize,
    row: &ResolvedRow,
) -> Result<(Zeroizing<String>, Option<usize>), RecipeSkip> {
    if let Some(p) = &row.identity {
        let t = link_type(&p.kind).ok_or(RecipeSkip::LinkEmpty)?;
        return match identity_value(page, class, group, field, t, &p.values) {
            Ok(Some(v)) => Ok(v),
            Ok(None) => Err(RecipeSkip::LinkEmpty),
            Err(Skip::DateFormat) => Err(RecipeSkip::DateFormat),
            Err(Skip::NoOption) => Err(RecipeSkip::NoOption),
            Err(_) => Err(RecipeSkip::LinkEmpty),
        };
    }
    let text = row
        .text
        .as_deref()
        .filter(|t| !t.trim().is_empty())
        .ok_or(RecipeSkip::LinkEmpty)?;
    let f = &page.groups[group].fields[field];
    if f.input_type != "select" {
        return Ok((Zeroizing::new(text.to_owned()), None));
    }
    let k = option_eq(&f.options, text).ok_or(RecipeSkip::NoOption)?;
    Ok((Zeroizing::new(f.options[k].text.trim().to_owned()), Some(k)))
}

/// Why a recipe wasn't read or saved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RecipeError {
    /// The page, or the tab's top page, isn't `https`.
    #[error("recipes work on https pages only")]
    NotHttps,
    /// The recipe is another site's.
    #[error("the recipe belongs to another site")]
    OriginMismatch,
    /// A vault this reader may not write to.
    #[error("the vault can't be changed")]
    ReadOnly,
    /// Not one field.
    #[error("a recipe needs a field")]
    NoFields,
    /// More than [`MAX_RECIPE_FIELDS`].
    #[error("too many fields")]
    TooMany,
    /// A malformed anchor, an empty or too long value, or a field a recipe may not hold.
    #[error("a field that can't be in a recipe")]
    BadField,
    /// A link to an item that isn't there, is sensitive, or has no such value.
    #[error("a link that can't be in a recipe")]
    BadLink,
}

impl RecipeError {
    /// Stable code.
    pub fn code(self) -> &'static str {
        match self {
            Self::NotHttps => "not_https",
            Self::OriginMismatch => "origin_mismatch",
            Self::ReadOnly => "not_writable",
            Self::NoFields => "no_fields",
            Self::TooMany => "too_many",
            Self::BadField => "bad_field",
            Self::BadLink => "bad_link",
        }
    }
}

/// A recipe to save, as the popup's form gives it.
#[derive(Debug, Clone, PartialEq, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct NewRecipe {
    /// Its title; empty = one made from the host.
    #[serde(default)]
    pub title: String,
    /// Only on this host, or a profile for any page.
    pub site_only: bool,
    /// The rows.
    pub fields: Vec<NewRecipeField>,
}

impl NewRecipe {
    /// Parses one.
    ///
    /// # Errors
    /// [`RecordError`] for a malformed or too large one.
    pub fn from_json(req: &str) -> Result<Self, RecordError> {
        if req.len() > 512 * 1024 {
            return Err(RecordError::TooLarge);
        }
        serde_json::from_str(req).map_err(|_| RecordError::Malformed)
    }
}

/// One row of a [`NewRecipe`].
#[derive(Debug, Clone, PartialEq, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct NewRecipeField {
    /// Which field, from the draft.
    #[zeroize(skip)]
    pub field: FieldAnchor,
    /// What goes in.
    pub value: NewRecipeValue,
}

/// `{"text": …}` or `{"link": …}`.
#[derive(Debug, Clone, PartialEq, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "snake_case")]
pub enum NewRecipeValue {
    /// A literal.
    Text(String),
    /// Another item's field.
    Link(NewRecipeLink),
}

/// The link of a [`NewRecipeValue`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct NewRecipeLink {
    /// Vault id (b64url).
    pub vault_id: String,
    /// Item id (b64url).
    pub item_id: String,
    /// [`LinkOffer::field`].
    pub field: String,
}

fn json<T: Serialize>(v: &T) -> Result<Zeroizing<String>, RecordError> {
    serde_json::to_string(v)
        .map(Zeroizing::new)
        .map_err(|_| RecordError::Malformed)
}

/// The record of a page with values of its fields: `{record, values}`.
#[derive(Deserialize)]
pub struct FormRequest {
    /// The page.
    pub record: PageRecord,
    /// The fields' values.
    pub values: Vec<FormValue>,
}

impl FormRequest {
    /// Parses and checks a request.
    ///
    /// # Errors
    /// [`RecordError`] for a malformed or too large one.
    pub fn from_json(req: &str) -> Result<Self, RecordError> {
        if req.len() > 512 * 1024 {
            return Err(RecordError::TooLarge);
        }
        let r: Self = serde_json::from_str(req).map_err(|_| RecordError::Malformed)?;
        r.record.check()?;
        if r.values.len() > super::MAX_FIELDS {
            return Err(RecordError::TooLarge);
        }
        Ok(r)
    }
}

/// [`draft`] over JSON for the bindings: `{record, values}` in, the rows out. Holds values.
///
/// # Errors
/// [`RecordError`] for a malformed record or request.
pub fn recipe_draft_json(req: &str) -> Result<Zeroizing<String>, RecordError> {
    let r = FormRequest::from_json(req)?;
    json(&draft(&r.record, &r.values))
}

/// [`plan`] over JSON for the bindings: `{record, rows}` in, the preview out. Holds values.
///
/// # Errors
/// [`RecordError`] for a malformed record or request.
pub fn recipe_plan_json(req: &str) -> Result<Zeroizing<String>, RecordError> {
    #[derive(Deserialize)]
    struct Req {
        record: PageRecord,
        rows: Vec<ResolvedRow>,
    }
    if req.len() > 1024 * 1024 {
        return Err(RecordError::TooLarge);
    }
    let r: Req = serde_json::from_str(req).map_err(|_| RecordError::Malformed)?;
    r.record.check()?;
    if r.rows.len() > MAX_RECIPE_FIELDS {
        return Err(RecordError::TooLarge);
    }
    json(&plan(&r.record, &r.rows))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::formfill::{GroupRecord, OptionRecord};

    fn f(input_type: &str, label: &str) -> FieldRecord {
        FieldRecord {
            input_type: input_type.into(),
            label: label.into(),
            visible: true,
            max_length: -1,
            ..FieldRecord::default()
        }
    }

    fn page(fields: Vec<FieldRecord>) -> PageRecord {
        PageRecord {
            groups: vec![GroupRecord {
                form: true,
                headings: vec![],
                fields,
            }],
            buttons: vec![],
        }
    }

    fn val(field: usize, value: &str) -> FormValue {
        FormValue {
            group: 0,
            field,
            value: value.into(),
        }
    }

    fn select(label: &str, opts: &[&str]) -> FieldRecord {
        let mut s = f("select", label);
        s.options = opts
            .iter()
            .enumerate()
            .map(|(i, t)| OptionRecord {
                text: (*t).into(),
                value: i.to_string(),
            })
            .collect();
        s
    }

    fn locker() -> PageRecord {
        page(vec![
            f("text", "Kod paczkomatu"),
            f("text", "Numer klienta"),
            select("Powód wizyty", &["Odbiór", "Nadanie"]),
            f("textarea", "Uwagi"),
        ])
    }

    fn rows_of(p: &PageRecord, vals: &[FormValue]) -> Vec<ResolvedRow> {
        draft(p, vals)
            .iter()
            .enumerate()
            .map(|(i, d)| ResolvedRow {
                id: i.to_string(),
                field: d.anchor.clone(),
                text: Some(d.value.clone()),
                identity: None,
                skip: None,
            })
            .collect()
    }

    fn all() -> Vec<FormValue> {
        vec![
            val(0, "WAW123"),
            val(1, " 00-771 "),
            val(2, "Nadanie"),
            val(3, "Proszę dzwonić"),
        ]
    }

    #[test]
    fn drafts_and_fills_the_same_form() {
        let p = locker();
        let rows = rows_of(&p, &all());
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[1].text.as_deref(), Some("00-771"), "trimmed");
        let out = plan(&p, &rows);
        assert_eq!(
            out.iter()
                .map(|r| (r.field, r.value.as_deref(), r.option, r.skip))
                .collect::<Vec<_>>(),
            [
                (Some(0), Some("WAW123"), None, None),
                (Some(1), Some("00-771"), None, None),
                (Some(2), Some("Nadanie"), Some(1), None),
                (Some(3), Some("Proszę dzwonić"), None, None),
            ]
        );
        assert_eq!(out[0].label, "Kod paczkomatu", "the page's own label");
    }

    #[test]
    fn follows_a_changed_form_or_says_why_not() {
        let rows = rows_of(&locker(), &all());
        // Reordered, one field gone, one option gone.
        let p = page(vec![
            f("text", "Imię"),
            f("text", "Numer klienta"),
            f("text", "Kod paczkomatu"),
            select("Powód wizyty", &["Odbiór", "Reklamacja"]),
        ]);
        let out = plan(&p, &rows);
        assert_eq!(
            (out[0].field, out[0].value.as_deref()),
            (Some(2), Some("WAW123"))
        );
        assert_eq!(
            (out[1].field, out[1].value.as_deref()),
            (Some(1), Some("00-771"))
        );
        assert_eq!(
            (out[2].value.as_deref(), out[2].skip),
            (None, Some(RecipeSkip::NoOption))
        );
        assert_eq!(
            (out[3].field, out[3].skip),
            (None, Some(RecipeSkip::NoField))
        );
        // Never two rows in one field.
        let twice = [rows[0].clone(), rows[0].clone()];
        let out = plan(&locker(), &twice);
        assert_eq!(out[1].skip, Some(RecipeSkip::NoField));
    }

    #[test]
    fn guarded_fields_are_never_drafted_or_filled() {
        let p = page(vec![
            f("text", "Numer klienta"),
            f("password", "Hasło"),
            f("text", "Card number"),
            f("text", "PESEL"),
            f("text", "Kod z SMS"),
            f("text", "CVV"),
            f("text", "Hasło"),
        ]);
        let vals: Vec<FormValue> = (0..7).map(|i| val(i, "123456")).collect();
        let d = draft(&p, &vals);
        assert_eq!(d.iter().map(|r| r.field).collect::<Vec<_>>(), [0]);
        // A row that names such a field (hand-made, or the site changed what the field is).
        let class = classify(&p);
        let cands = candidates(&p, &[class.groups[0].intent.as_str()]);
        for (i, cand) in cands.iter().enumerate().take(7).skip(1) {
            let row = ResolvedRow {
                id: "x".into(),
                field: cand.anchor.clone(),
                text: Some("123456".into()),
                identity: None,
                skip: None,
            };
            let out = plan(&p, &[row]);
            assert_eq!(
                (out[0].field, out[0].value.as_deref(), out[0].skip),
                (None, None, Some(RecipeSkip::Blocked)),
                "field {i}"
            );
        }
    }

    #[test]
    fn hidden_empty_and_oversized_values_are_left_out() {
        let mut p = locker();
        p.groups[0].fields[0].visible = false;
        let mut v = all();
        v[1].value = "  ".into();
        v[3].value = "x".repeat(MAX_RECIPE_TEXT + 1);
        assert_eq!(
            draft(&p, &v).iter().map(|r| r.field).collect::<Vec<_>>(),
            [2]
        );
        // Indices from nowhere are ignored.
        assert!(draft(&p, &[val(99, "x")]).is_empty());
        assert_eq!(link_offers(&p, &[val(99, "abc")], &[]), [None]);
    }

    fn jan() -> IdentityValues {
        let mut i = IdentityValues::default();
        i.given_name = "Jan".into();
        i.family_name = "Kowalski".into();
        i.emails = vec!["jan@example.test".into()];
        i.phones = vec!["+48 600 100 200".into()];
        i.city = "Warszawa".into();
        i.birth_date = "1990-02-05".into();
        i
    }

    #[test]
    fn links_to_identities_and_user_names() {
        let p = page(vec![
            f("text", "Kto odbiera"),
            f("text", "Login w sklepie"),
            f("text", "Data urodzenia (DD.MM.RRRR)"),
            f("text", "Uwagi"),
        ]);
        let vals = [
            val(0, "Jan Kowalski"),
            val(1, "jan77"),
            val(2, "05.02.1990"),
            val(3, "Ja"),
        ];
        let src = [
            LinkSource {
                vault_id: "v".into(),
                item_id: "i".into(),
                title: "Dom".into(),
                values: LinkValues::Identity(jan()),
            },
            LinkSource {
                vault_id: "v".into(),
                item_id: "l".into(),
                title: "Sklep".into(),
                values: LinkValues::Username("jan77".into()),
            },
        ];
        let o = link_offers(&p, &vals, &src);
        let got: Vec<Option<(&str, &str)>> = o
            .iter()
            .map(|x| x.as_ref().map(|x| (x.item_id.as_str(), x.field.as_str())))
            .collect();
        assert_eq!(
            got,
            [
                Some(("i", "name_full")),
                Some(("l", "username")),
                Some(("i", "birth_date")),
                None
            ]
        );
        // The linked row follows the identity: a changed name is what gets filled.
        let mut now = jan();
        now.family_name = "Nowak".into();
        let d = draft(&p, &vals);
        let row = ResolvedRow {
            id: "a".into(),
            field: d[0].anchor.clone(),
            text: None,
            identity: Some(IdentityPart::new(IdType::NameFull, &now)),
            skip: None,
        };
        assert_eq!(
            plan(&p, std::slice::from_ref(&row))[0].value.as_deref(),
            Some("Jan Nowak")
        );
        // Only what the kind needs goes along.
        let part = row.identity.as_ref().unwrap();
        assert!(part.values.emails.is_empty() && part.values.birth_date.is_empty());
        let mut gone = row.clone();
        gone.identity = None;
        gone.skip = Some(RecipeSkip::LinkGone);
        assert_eq!(plan(&p, &[gone])[0].skip, Some(RecipeSkip::LinkGone));
        let mut empty = row;
        empty.identity = Some(IdentityPart::new(IdType::Company, &now));
        assert_eq!(plan(&p, &[empty])[0].skip, Some(RecipeSkip::LinkEmpty));
    }

    /// An identifier of a login form stays a login field for the classifier (§11.2), also when it is
    /// a PESEL or a passport number: its own words cut it.
    #[test]
    fn a_login_identifier_that_is_an_id_number_is_cut() {
        let login = |label: &str| {
            let mut p = page(vec![
                FieldRecord {
                    input_type: "text".into(),
                    label: label.into(),
                    visible: true,
                    max_length: -1,
                    ..FieldRecord::default()
                },
                FieldRecord {
                    input_type: "password".into(),
                    label: "Hasło".into(),
                    visible: true,
                    max_length: -1,
                    ..FieldRecord::default()
                },
            ]);
            p.groups[0].headings = vec!["Zaloguj się".into()];
            draft(&p, &[val(0, "synthetic"), val(1, "synthetic")]).len()
        };
        for l in [
            "PESEL",
            "Numer PESEL lub login",
            "Passport number",
            "Numer paszportu",
            "Seria i numer dowodu osobistego",
            "Driving licence number",
            "Kod PIN",
        ] {
            assert_eq!(login(l), 0, "{l}");
        }
        for l in ["Login", "E-mail", "Numer klienta", "Kod paczkomatu"] {
            assert_eq!(login(l), 1, "{l}");
        }
        for (l, cut) in [
            ("PESEL", true),
            ("Passport number", true),
            ("Miasto", false),
        ] {
            let a = FieldAnchor {
                label: l.into(),
                ..FieldAnchor::default()
            };
            assert_eq!(anchor_blocked(&a), cut, "{l}");
        }
    }

    #[test]
    fn id_numbers_are_no_link_type() {
        for w in ["national_id", "passport_no", "licence_no", "password", ""] {
            assert_eq!(link_type(w), None, "{w}");
        }
        assert_eq!(link_type("phone"), Some(IdType::Phone));
    }

    #[test]
    fn json_requests_are_checked() {
        assert!(matches!(
            recipe_draft_json("{"),
            Err(RecordError::Malformed)
        ));
        let rows = vec![
            serde_json::json!({"id": "a", "field": {"ordinal": 0, "count": 1}, "text": "x"});
            65
        ];
        let req = serde_json::json!({"record": {"groups": []}, "rows": rows}).to_string();
        assert!(matches!(recipe_plan_json(&req), Err(RecordError::TooLarge)));
    }
}
