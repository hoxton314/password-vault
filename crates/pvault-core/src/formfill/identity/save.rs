//! Save and update offers for submitted identity forms (form-fill.md §11.7, D70: never silent).

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::super::idclass::IdType;
use super::super::record::PageRecord;
use super::super::text::norm;
use super::super::{Classification, RecordError};
use super::IdentityValues;
use super::address::{join_street, street_key};
use super::countries::{country_by_code, country_by_name};
use super::date::{format_hint, parse_in, parse_iso};
use super::phone::{parse_cc, parse_phone};

/// One submitted field with the value the owner typed (or a vault fill they changed).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct TypedField {
    /// Field index in the group.
    #[serde(default)]
    pub field: usize,
    /// The value (a select: the chosen option's `value`).
    #[serde(default)]
    pub value: String,
    /// A select: the chosen option's text.
    #[serde(default)]
    pub option_text: String,
    /// The vault filled this value and the owner left it unchanged (review M5): used to find the
    /// identity, never offered as a change.
    #[serde(default)]
    #[zeroize(skip)]
    pub filled: bool,
}

/// The change key a field's value belongs to.
fn key_of(t: IdType) -> &'static str {
    match t {
        IdType::NameFull | IdType::NameGiven | IdType::NameFamily => "name",
        IdType::Email => "email",
        IdType::Phone | IdType::PhoneCc | IdType::PhoneNational => "phone",
        IdType::Company => "company",
        IdType::BirthDate | IdType::BirthDay | IdType::BirthMonth | IdType::BirthYear => {
            "birth_date"
        }
        _ => "address",
    }
}

/// What a submitted identity form carries (§11.7). Never an ID number, password or card.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Captured {
    /// Given name.
    #[serde(default)]
    pub given_name: String,
    /// Family name.
    #[serde(default)]
    pub family_name: String,
    /// E-mail.
    #[serde(default)]
    pub email: String,
    /// Phone, as typed (`+CC national` when split).
    #[serde(default)]
    pub phone: String,
    /// Company.
    #[serde(default)]
    pub company: String,
    /// Street line 1 (built back from split fields).
    #[serde(default)]
    pub line1: String,
    /// Street line 2.
    #[serde(default)]
    pub line2: String,
    /// City.
    #[serde(default)]
    pub city: String,
    /// Region.
    #[serde(default)]
    pub region: String,
    /// Postal code.
    #[serde(default)]
    pub postal_code: String,
    /// ISO 3166-1 alpha-2, empty when the form had none and the postcode doesn't tell (the bar asks).
    #[serde(default)]
    pub country: String,
    /// ISO birth date, empty unless its format was known.
    #[serde(default)]
    pub birth_date: String,
    /// Change keys whose values were all vault-filled and unchanged: matching only (review M5).
    #[serde(default)]
    #[zeroize(skip)]
    pub filled: Vec<String>,
}

impl Captured {
    /// Whether it holds an address (line 1, city and postcode): the save trigger.
    pub fn has_address(&self) -> bool {
        !self.line1.trim().is_empty()
            && !self.city.trim().is_empty()
            && !self.postal_code.trim().is_empty()
    }

    fn full_name(&self) -> String {
        format!("{} {}", self.given_name.trim(), self.family_name.trim())
            .trim()
            .to_owned()
    }

    fn is_filled(&self, key: &str) -> bool {
        self.filled.iter().any(|k| k == key)
    }
}

fn is_pl_postcode(s: &str) -> bool {
    let b = s.trim().as_bytes();
    b.len() == 6
        && b[2] == b'-'
        && b.iter()
            .enumerate()
            .all(|(k, c)| k == 2 || c.is_ascii_digit())
}

/// Builds the capture of group `group` from the fields the owner typed. `None` when the group isn't an
/// identity group or carries no address (§11.7: no offer).
pub fn capture(
    page: &PageRecord,
    class: &Classification,
    group: usize,
    typed: &[TypedField],
) -> Option<Captured> {
    let g = page.groups.get(group)?;
    let gc = class.groups.get(group)?;
    if !gc.identity {
        return None;
    }
    let mut c = Captured::default();
    let (mut street, mut house, mut flat, mut house_flat) =
        (String::new(), String::new(), String::new(), String::new());
    let (mut pc1, mut pc2) = (String::new(), String::new());
    let (mut cc, mut national) = (None, String::new());
    let (mut bd, mut bm, mut by) = (None, None, None);
    let mut full = String::new();
    let (mut typed_keys, mut filled_keys): (Vec<&str>, Vec<&str>) = (Vec::new(), Vec::new());
    for t in typed {
        let (Some(f), Some(fc)) = (g.fields.get(t.field), gc.fields.get(t.field)) else {
            continue;
        };
        let Some(ty) = fc.id_type else { continue };
        if !f.visible || ty.is_id_number() {
            continue;
        }
        let v = t.value.trim().to_owned();
        let shown = if t.option_text.trim().is_empty() {
            v.clone()
        } else {
            t.option_text.trim().to_owned()
        };
        if v.is_empty() && shown.is_empty() {
            continue;
        }
        if t.filled {
            filled_keys.push(key_of(ty));
        } else {
            typed_keys.push(key_of(ty));
        }
        let first = |slot: &mut String, val: String| {
            if slot.is_empty() {
                *slot = val;
            }
        };
        match ty {
            IdType::NameFull => first(&mut full, shown),
            IdType::NameGiven => first(&mut c.given_name, shown),
            IdType::NameFamily => first(&mut c.family_name, shown),
            IdType::Email => first(&mut c.email, v),
            IdType::Phone => first(&mut c.phone, v),
            IdType::PhoneCc => cc = cc.or(parse_cc(&v)).or(parse_cc(&shown)),
            IdType::PhoneNational => first(&mut national, v),
            IdType::StreetLine1 => first(&mut c.line1, v),
            IdType::StreetLine2 => first(&mut c.line2, v),
            IdType::StreetName => first(&mut street, v),
            IdType::HouseNumber => first(&mut house, v),
            IdType::FlatNumber => first(&mut flat, v),
            IdType::HouseFlat => first(&mut house_flat, v),
            IdType::Postcode => first(&mut c.postal_code, v),
            IdType::Postcode1 => first(&mut pc1, v),
            IdType::Postcode2 => first(&mut pc2, v),
            IdType::City => first(&mut c.city, shown),
            IdType::Region => first(&mut c.region, shown),
            IdType::Country => {
                if c.country.is_empty() {
                    c.country = country_by_code(&v)
                        .or_else(|| country_by_name(&shown))
                        .or_else(|| country_by_name(&v))
                        .unwrap_or_default()
                        .to_owned();
                }
            }
            IdType::Company => first(&mut c.company, shown),
            IdType::BirthDate => {
                if c.birth_date.is_empty() {
                    let d = parse_iso(&v).or_else(|| {
                        format_hint(&[&f.placeholder, &f.label, &f.near])
                            .and_then(|fmt| parse_in(&v, fmt))
                    });
                    if let Some(d) = d {
                        c.birth_date = d.iso();
                    }
                }
            }
            IdType::BirthDay => bd = bd.or(v.parse::<u32>().ok()),
            IdType::BirthMonth => {
                bm = bm.or(v.parse::<u32>().ok()).or_else(|| {
                    let k = norm(&shown);
                    let k = k.trim();
                    super::MONTHS_EN
                        .iter()
                        .chain(&super::MONTHS_PL)
                        .chain(&super::MONTHS_PL_GEN)
                        .position(|m| *m == k)
                        .map(|i| u32::try_from(i % 12 + 1).unwrap_or(0))
                });
            }
            IdType::BirthYear => by = by.or(v.parse::<u32>().ok()),
            IdType::NationalId | IdType::PassportNo | IdType::LicenceNo => {}
        }
    }
    if c.given_name.is_empty() && c.family_name.is_empty() && !full.is_empty() {
        // Generic split on the last space (Chrome's generic rule, research §5).
        match full.rsplit_once(' ') {
            Some((a, b)) => {
                c.given_name = a.trim().to_owned();
                c.family_name = b.trim().to_owned();
            }
            None => c.given_name = full.clone(),
        }
    }
    if c.line1.is_empty() && !street.is_empty() {
        if house.is_empty() && !house_flat.is_empty() {
            match house_flat.split_once('/') {
                Some((h, f)) => {
                    house = h.trim().to_owned();
                    flat = f.trim().to_owned();
                }
                None => house = house_flat.clone(),
            }
        }
        c.line1 = join_street(&street, &house, &flat);
    }
    if c.postal_code.is_empty() && !pc1.is_empty() && !pc2.is_empty() {
        c.postal_code = format!("{pc1}-{pc2}");
    }
    if c.phone.is_empty() && !national.is_empty() {
        c.phone = match cc {
            Some(cc) => format!("+{cc} {national}"),
            None => national.clone(),
        };
    }
    if c.birth_date.is_empty()
        && let (Some(d), Some(m), Some(y)) = (bd, bm, by)
    {
        let s = format!("{y:04}-{m:02}-{d:02}");
        if parse_iso(&s).is_some() {
            c.birth_date = s;
        }
    }
    if c.country.is_empty() && is_pl_postcode(&c.postal_code) {
        c.country = "PL".to_owned();
    }
    // A key counts as typed when any of its fields was typed; the rest were only vault-filled.
    filled_keys.retain(|k| !typed_keys.contains(k));
    filled_keys.sort_unstable();
    filled_keys.dedup();
    c.filled = filled_keys.iter().map(|k| (*k).to_owned()).collect();
    // §11.7: the trigger is a typed address.
    (c.has_address() && typed_keys.contains(&"address")).then_some(c)
}

/// One possible identity for an update (the caller's view: writable, not trashed or archived).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Candidate {
    /// Vault id (b64url).
    pub vault_id: String,
    /// Item id (b64url).
    pub item_id: String,
    /// Title.
    pub title: String,
    /// D24 sensitive: the update needs the re-auth.
    pub sensitive: bool,
    /// Its values.
    pub values: IdentityValues,
}

/// One change an update makes (the bar lists them; each has a key the owner may untick).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Change {
    /// `name`, `email`, `phone`, `company`, `birth_date`, `address`.
    pub key: String,
    /// `replace` (a different value), `add` (to a list), `fill` (an empty field).
    pub mode: String,
    /// The stored value it replaces (`replace` only).
    pub old: Option<String>,
    /// The new value.
    pub new: String,
}

/// The update half of an offer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpdateOffer {
    /// Vault id.
    pub vault_id: String,
    /// Item id.
    pub item_id: String,
    /// The identity's title.
    pub title: String,
    /// D24 sensitive.
    pub sensitive: bool,
    /// What changes.
    pub changes: Vec<Change>,
}

/// What to offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SaveOfferKind {
    /// Nothing new.
    None,
    /// "Save address".
    New,
    /// "Update `<identity>`" (and "Save as new").
    Update,
}

/// The core's answer for a captured identity form.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SaveOffer {
    /// What to offer.
    pub kind: SaveOfferKind,
    /// The title a new identity gets.
    pub new_title: String,
    /// Whether the bar must ask for the country (the form had none).
    pub needs_country: bool,
    /// The update, for [`SaveOfferKind::Update`].
    pub update: Option<UpdateOffer>,
}

fn key(s: &str) -> String {
    norm(s).trim().to_owned()
}

fn postcode_key(s: &str) -> String {
    s.chars()
        .filter(char::is_ascii_alphanumeric)
        .collect::<String>()
        .to_lowercase()
}

fn same_address(c: &Captured, v: &IdentityValues) -> bool {
    let joined = format!("{}, {}", v.line1.trim(), v.line2.trim());
    // A form without a line-2 field: the stored line 2 isn't contradicted, and a single street
    // field may hold "line1, line2" as the plan filled it.
    let street = if c.line2.trim().is_empty() {
        street_key(&c.line1) == street_key(&v.line1)
            || (!v.line2.trim().is_empty() && key(&c.line1) == key(&joined))
    } else {
        street_key(&c.line1) == street_key(&v.line1) && key(&c.line2) == key(&v.line2)
    };
    !v.line1.is_empty()
        && street
        && key(&c.city) == key(&v.city)
        && postcode_key(&c.postal_code) == postcode_key(&v.postal_code)
}

fn same_name(c: &Captured, v: &IdentityValues) -> bool {
    let a = key(&c.full_name());
    !a.is_empty()
        && (a == key(&format!("{} {}", v.given_name, v.family_name))
            || a == key(&format!(
                "{} {} {}",
                v.given_name, v.middle_name, v.family_name
            )))
}

fn has_email(v: &IdentityValues, e: &str) -> bool {
    !e.trim().is_empty()
        && v.emails
            .iter()
            .any(|x| x.trim().eq_ignore_ascii_case(e.trim()))
}

fn phone_key(p: &str, country: &str) -> String {
    let c = (!country.is_empty()).then_some(country);
    parse_phone(p, c).map_or_else(
        || p.chars().filter(char::is_ascii_digit).collect(),
        |x| x.e164(),
    )
}

fn has_phone(v: &IdentityValues, p: &str) -> bool {
    let k = phone_key(p, &v.country);
    !p.trim().is_empty() && v.phones.iter().any(|x| phone_key(x, &v.country) == k)
}

fn address_text(line1: &str, line2: &str, postcode: &str, city: &str) -> String {
    let mut s = line1.trim().to_owned();
    if !line2.trim().is_empty() {
        s.push_str(", ");
        s.push_str(line2.trim());
    }
    format!("{s}, {} {}", postcode.trim(), city.trim())
}

/// The changes `c` makes to `v`.
pub fn changes(c: &Captured, v: &IdentityValues) -> Vec<Change> {
    let mut out = Vec::new();
    let mut push = |key: &str, mode: &str, old: Option<String>, new: String| {
        out.push(Change {
            key: key.to_owned(),
            mode: mode.to_owned(),
            old,
            new,
        });
    };
    let name = c.full_name();
    let two_parts = !c.given_name.trim().is_empty() && !c.family_name.trim().is_empty();
    if !name.is_empty() && !c.is_filled("name") && !same_name(c, v) {
        let old = [&v.given_name, &v.middle_name, &v.family_name]
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        if old.is_empty() {
            push("name", "fill", None, name);
        } else if two_parts {
            // A one-word name never replaces a stored one (review M3).
            push("name", "replace", Some(old), name);
        }
    }
    if !c.email.trim().is_empty() && !c.is_filled("email") && !has_email(v, &c.email) {
        push("email", "add", None, c.email.trim().to_owned());
    }
    if !c.phone.trim().is_empty() && !c.is_filled("phone") && !has_phone(v, &c.phone) {
        push("phone", "add", None, c.phone.trim().to_owned());
    }
    if !c.company.trim().is_empty() && !c.is_filled("company") && key(&c.company) != key(&v.company)
    {
        if v.company.trim().is_empty() {
            push("company", "fill", None, c.company.trim().to_owned());
        } else {
            push(
                "company",
                "replace",
                Some(v.company.clone()),
                c.company.trim().to_owned(),
            );
        }
    }
    if !c.birth_date.is_empty() && !c.is_filled("birth_date") && c.birth_date != v.birth_date {
        if v.birth_date.trim().is_empty() {
            push("birth_date", "fill", None, c.birth_date.clone());
        } else {
            push(
                "birth_date",
                "replace",
                Some(v.birth_date.clone()),
                c.birth_date.clone(),
            );
        }
    }
    let region_new = !c.region.trim().is_empty() && key(&c.region) != key(&v.region);
    let country_new = !c.country.is_empty() && !c.country.eq_ignore_ascii_case(&v.country);
    if !c.is_filled("address") && (!same_address(c, v) || region_new || country_new) {
        // No line-2 field on the form: the stored line 2 stays (review M4).
        let line2 = if c.line2.trim().is_empty() {
            &v.line2
        } else {
            &c.line2
        };
        let new = address_text(&c.line1, line2, &c.postal_code, &c.city);
        if v.line1.trim().is_empty() {
            push("address", "fill", None, new);
        } else {
            push(
                "address",
                "replace",
                Some(address_text(&v.line1, &v.line2, &v.postal_code, &v.city)),
                new,
            );
        }
    }
    out
}

/// What to offer for `c` against the owner's identities (§11.7).
pub fn save_offer(c: &Captured, candidates: &[Candidate]) -> SaveOffer {
    let new_title = if c.full_name().is_empty() {
        format!("Address, {}", c.city.trim())
    } else {
        c.full_name()
    };
    let needs_country = c.country.is_empty();
    // Same address first, then name and e-mail, then name, then e-mail.
    let rank = |x: &Candidate| -> u8 {
        let v = &x.values;
        if same_address(c, v) {
            4
        } else if same_name(c, v) && has_email(v, &c.email) {
            3
        } else if same_name(c, v) {
            2
        } else if has_email(v, &c.email) {
            1
        } else {
            0
        }
    };
    let best = candidates
        .iter()
        .filter(|x| rank(x) > 0)
        .max_by(|a, b| rank(a).cmp(&rank(b)).then_with(|| b.title.cmp(&a.title)));
    match best {
        Some(x) => {
            let ch = changes(c, &x.values);
            if ch.is_empty() {
                SaveOffer {
                    kind: SaveOfferKind::None,
                    new_title,
                    needs_country,
                    update: None,
                }
            } else {
                SaveOffer {
                    kind: SaveOfferKind::Update,
                    new_title,
                    needs_country,
                    update: Some(UpdateOffer {
                        vault_id: x.vault_id.clone(),
                        item_id: x.item_id.clone(),
                        title: x.title.clone(),
                        sensitive: x.sensitive,
                        changes: ch,
                    }),
                }
            }
        }
        None => SaveOffer {
            kind: SaveOfferKind::New,
            new_title,
            needs_country,
            update: None,
        },
    }
}

/// [`capture`] over JSON: `{record, group, typed}` in, the capture or `null` out.
///
/// # Errors
/// [`RecordError`] for a malformed request.
pub fn capture_json(req: &str) -> Result<String, RecordError> {
    #[derive(Deserialize)]
    struct Req {
        record: PageRecord,
        group: usize,
        typed: Vec<TypedField>,
    }
    if req.len() > 512 * 1024 {
        return Err(RecordError::TooLarge);
    }
    let r: Req = serde_json::from_str(req).map_err(|_| RecordError::Malformed)?;
    r.record.check()?;
    if r.typed.len() > super::super::record::MAX_FIELDS
        || r.typed
            .iter()
            .any(|t| t.value.chars().count() > 1024 || t.option_text.chars().count() > 256)
    {
        return Err(RecordError::TooLarge);
    }
    let class = super::super::classify(&r.record);
    serde_json::to_string(&capture(&r.record, &class, r.group, &r.typed))
        .map_err(|_| RecordError::Malformed)
}

/// [`save_offer`] over JSON: `{captured, candidates}` in, the offer out.
///
/// # Errors
/// [`RecordError::Malformed`] for a malformed request.
pub fn save_offer_json(req: &str) -> Result<String, RecordError> {
    #[derive(Deserialize)]
    struct Req {
        captured: Captured,
        candidates: Vec<Candidate>,
    }
    let r: Req = serde_json::from_str(req).map_err(|_| RecordError::Malformed)?;
    serde_json::to_string(&save_offer(&r.captured, &r.candidates))
        .map_err(|_| RecordError::Malformed)
}

/// Why an identity save or update was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum IdentitySaveError {
    /// No line 1, city or postcode.
    #[error("the capture holds no complete address")]
    NoAddress,
    /// The country isn't an ISO 3166-1 alpha-2 code.
    #[error("the country isn't a two-letter code")]
    BadCountry,
    /// Not an identity this reader may edit, or a read-only vault.
    #[error("the identity can't be changed")]
    ReadOnly,
}

impl IdentitySaveError {
    /// Stable code.
    pub fn code(self) -> &'static str {
        match self {
            Self::NoAddress => "no_address",
            Self::BadCountry => "bad_country",
            Self::ReadOnly => "not_writable",
        }
    }
}
