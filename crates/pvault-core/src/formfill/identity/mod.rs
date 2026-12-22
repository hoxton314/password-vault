//! Identity and address fill + save (form-fill.md §11, phase F3): how one identity maps onto a
//! classified form ([`identity_plan`]), which identity to offer by default ([`coverage`]), what a
//! submitted identity form carries ([`capture`]) and what to offer for it ([`save_offer`]). Pure
//! functions; the values come from the caller (the offscreen WASM with the item, or the paired
//! daemon's `identity_values`).

mod address;
#[rustfmt::skip]
mod calling_codes;
mod countries;
mod date;
mod phone;
mod save;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub use address::{StreetParts, join_street, split_street};
pub use countries::{country_by_code, country_by_name};
pub use date::{DateFormat, Ymd, format_date, format_hint, parse_iso};
pub use phone::{Phone, parse_phone};
pub use save::{
    Candidate, Captured, Change, IdentitySaveError, SaveOffer, SaveOfferKind, TypedField,
    UpdateOffer, capture, capture_json, changes, save_offer, save_offer_json,
};

use super::idclass::IdType;
use super::record::{FieldRecord, GroupRecord, OptionRecord, PageRecord};
use super::text::norm;
use super::{Classification, RecordError};
use countries::{country_name, names_country};

/// The fillable values of one identity (data-model §2.7), plain text. ID numbers are never here
/// (§11.3): they go one at a time through the per-field, PIN-gated path.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct IdentityValues {
    /// Given name.
    #[serde(default)]
    pub given_name: String,
    /// Middle name.
    #[serde(default)]
    pub middle_name: String,
    /// Family name.
    #[serde(default)]
    pub family_name: String,
    /// E-mail addresses.
    #[serde(default)]
    pub emails: Vec<String>,
    /// Phone numbers.
    #[serde(default)]
    pub phones: Vec<String>,
    /// Address line 1.
    #[serde(default)]
    pub line1: String,
    /// Address line 2.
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
    /// ISO 3166-1 alpha-2.
    #[serde(default)]
    pub country: String,
    /// Company.
    #[serde(default)]
    pub company: String,
    /// ISO birth date.
    #[serde(default)]
    pub birth_date: String,
}

impl IdentityValues {
    /// The value kinds this identity has, for [`coverage`] and the paired `identities` rows.
    pub fn kinds(&self) -> Vec<&'static str> {
        let mut k = Vec::new();
        let mut add = |c: bool, n| {
            if c {
                k.push(n);
            }
        };
        add(
            !self.given_name.is_empty() || !self.family_name.is_empty(),
            "name",
        );
        add(!self.emails.is_empty(), "email");
        add(!self.phones.is_empty(), "phone");
        add(!self.line1.is_empty(), "street");
        add(!self.postal_code.is_empty(), "postcode");
        add(!self.city.is_empty(), "city");
        add(!self.region.is_empty(), "region");
        add(!self.country.is_empty(), "country");
        add(!self.company.is_empty(), "company");
        add(!self.birth_date.is_empty(), "birth");
        k
    }

    fn full_name(&self) -> String {
        [&self.given_name, &self.middle_name, &self.family_name]
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// The owner's picks in the preview: which e-mail and phone (indices into the lists).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PlanChoice {
    /// E-mail index.
    pub email: usize,
    /// Phone index.
    pub phone: usize,
}

/// Why a classified field gets no value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Skip {
    /// A select with no option matching the value.
    NoOption,
    /// A date field whose format the page doesn't show (§11.4).
    DateFormat,
    /// The street line couldn't be split into name / house / flat.
    StreetUnsplit,
    /// The postcode isn't `NN-NNN`, so it can't go into two boxes.
    PostcodeUnsplit,
    /// A second phone or e-mail field of the group.
    OnePerGroup,
    /// An ID number: filled only from that field's own button, behind the PIN (§11.3).
    PinField,
}

/// One row of a fill plan (the preview shows it; Fill writes the rows with a value).
#[derive(Debug, Clone, PartialEq, Serialize, Zeroize, ZeroizeOnDrop)]
pub struct PlanRow {
    /// Field index in the group.
    pub field: usize,
    /// Its identity type.
    #[zeroize(skip)]
    #[serde(rename = "id")]
    pub id_type: IdType,
    /// Its visible label (or placeholder), for the preview.
    pub label: String,
    /// The value to write (a select: the chosen option's text).
    pub value: Option<String>,
    /// A select: the option index to choose.
    pub option: Option<usize>,
    /// Why there is no value.
    #[zeroize(skip)]
    pub skip: Option<Skip>,
}

fn is_select(f: &FieldRecord) -> bool {
    f.input_type == "select"
}

/// Whether the group's visible text is Polish (a country written into a text field then uses its
/// Polish name).
fn polish_group(g: &GroupRecord) -> bool {
    static PL: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = PL.get_or_init(|| {
        regex::Regex::new(
            r"\b(imie|nazwisko|ulica|miasto|miejscowosc|kod pocztowy|kraj|telefon|adres|wojewodztwo|lokalu|domu|urodzenia|firma|dostawy|zamowienie)\b",
        )
        .expect("polish regex")
    });
    g.headings.iter().any(|h| re.is_match(&norm(h)))
        || g.fields.iter().any(|f| {
            f.visible && (re.is_match(&norm(&f.label)) || re.is_match(&norm(&f.placeholder)))
        })
}

fn opt_key(s: &str) -> String {
    norm(s).trim().to_owned()
}

/// The option of a select whose text or value names `want` (normalised, exact).
pub(super) fn option_eq(opts: &[OptionRecord], want: &str) -> Option<usize> {
    let k = opt_key(want);
    if k.is_empty() {
        return None;
    }
    opts.iter()
        .position(|o| opt_key(&o.text) == k || opt_key(&o.value) == k)
}

fn option_where(opts: &[OptionRecord], pred: impl Fn(&OptionRecord) -> bool) -> Option<usize> {
    opts.iter().position(pred)
}

fn num_of(o: &OptionRecord) -> Option<u32> {
    let t = o.text.trim();
    let v = o.value.trim();
    t.parse().ok().or_else(|| v.parse().ok())
}

pub(crate) const MONTHS_EN: [&str; 12] = [
    "january",
    "february",
    "march",
    "april",
    "may",
    "june",
    "july",
    "august",
    "september",
    "october",
    "november",
    "december",
];
pub(crate) const MONTHS_PL: [&str; 12] = [
    "styczen",
    "luty",
    "marzec",
    "kwiecien",
    "maj",
    "czerwiec",
    "lipiec",
    "sierpien",
    "wrzesien",
    "pazdziernik",
    "listopad",
    "grudzien",
];
pub(crate) const MONTHS_PL_GEN: [&str; 12] = [
    "stycznia",
    "lutego",
    "marca",
    "kwietnia",
    "maja",
    "czerwca",
    "lipca",
    "sierpnia",
    "wrzesnia",
    "pazdziernika",
    "listopada",
    "grudnia",
];

/// The month an option's visible text names (number or EN/PL name), else its numeric `value`
/// (only when the text isn't a month name: some pages number months from 0 in `value`).
pub(crate) fn month_of(o: &OptionRecord) -> Option<u32> {
    let t = opt_key(&o.text);
    if let Ok(n) = t.parse::<u32>() {
        return (1..=12).contains(&n).then_some(n);
    }
    for (i, ((en, pl), gen_)) in MONTHS_EN
        .iter()
        .zip(&MONTHS_PL)
        .zip(&MONTHS_PL_GEN)
        .enumerate()
    {
        if [en, pl, gen_]
            .iter()
            .any(|n| t == **n || (t.len() == 3 && n.starts_with(&t)))
        {
            return u32::try_from(i + 1).ok();
        }
    }
    if t.is_empty() {
        return None;
    }
    o.value
        .trim()
        .parse::<u32>()
        .ok()
        .filter(|n| (1..=12).contains(n))
}

fn month_option(o: &OptionRecord, m: u32) -> bool {
    month_of(o) == Some(m)
}

fn pad(n: u32, f: &FieldRecord, width: usize) -> String {
    let w = usize::try_from(f.max_length)
        .ok()
        .filter(|l| (1..=4).contains(l))
        .unwrap_or(width);
    format!("{n:0w$}")
}

/// The field's visible label, else its placeholder.
pub(super) fn label_of(f: &FieldRecord) -> String {
    if f.label.trim().is_empty() {
        f.placeholder.trim().to_owned()
    } else {
        f.label.trim().to_owned()
    }
}

/// The default identity's score: how many identity fields of the group it has a value kind for.
pub fn coverage(page: &PageRecord, class: &Classification, group: usize, kinds: &[&str]) -> usize {
    let (Some(g), Some(gc)) = (page.groups.get(group), class.groups.get(group)) else {
        return 0;
    };
    g.fields
        .iter()
        .zip(&gc.fields)
        .filter(|(f, c)| {
            f.visible
                && c.id_type
                    .is_some_and(|t| !t.is_id_number() && kinds.contains(&t.family()))
        })
        .count()
}

/// How identity `v` fills group `group` of `page` (form-fill.md §11.4). Empty when the group isn't
/// an identity group. Rows follow the record's field order; rows whose identity value is empty are
/// left out.
pub fn identity_plan(
    page: &PageRecord,
    class: &Classification,
    group: usize,
    v: &IdentityValues,
    choice: PlanChoice,
) -> Vec<PlanRow> {
    let (Some(g), Some(gc)) = (page.groups.get(group), class.groups.get(group)) else {
        return Vec::new();
    };
    if !gc.identity {
        return Vec::new();
    }
    let types: Vec<Option<IdType>> = gc
        .fields
        .iter()
        .zip(&g.fields)
        .map(|(c, f)| if f.visible { c.id_type } else { None })
        .collect();
    let has = |t: IdType| types.contains(&Some(t));
    let polish = polish_group(g);
    let country = if v.country.is_empty() {
        None
    } else {
        Some(v.country.as_str())
    };
    let phone = v
        .phones
        .get(choice.phone)
        .or_else(|| v.phones.first())
        .and_then(|p| parse_phone(p, country));
    let email = v.emails.get(choice.email).or_else(|| v.emails.first());
    let street = split_street(&v.line1);
    let birth = parse_iso(&v.birth_date);
    let (mut seen_phone, mut seen_email) = (false, false);
    let mut rows = Vec::new();
    for (i, (f, t)) in g.fields.iter().zip(&types).enumerate() {
        let Some(t) = *t else { continue };
        let mut row = PlanRow {
            field: i,
            id_type: t,
            label: label_of(f),
            value: None,
            option: None,
            skip: None,
        };
        if t.is_id_number() {
            row.skip = Some(Skip::PinField);
            rows.push(row);
            continue;
        }
        if matches!(t, IdType::Email) {
            if seen_email {
                if email.is_some() {
                    row.skip = Some(Skip::OnePerGroup);
                    rows.push(row);
                }
                continue;
            }
            seen_email = true;
        }
        if matches!(t, IdType::Phone | IdType::PhoneNational) {
            if seen_phone {
                if phone.is_some() {
                    row.skip = Some(Skip::OnePerGroup);
                    rows.push(row);
                }
                continue;
            }
            seen_phone = true;
        }
        // The text value, or a reason; `None` = nothing to fill (empty identity value).
        let text: Result<Option<String>, Skip> = match t {
            IdType::NameFull => Ok(Some(v.full_name())),
            IdType::NameGiven => Ok(Some(v.given_name.clone())),
            IdType::NameFamily => Ok(Some(v.family_name.clone())),
            IdType::Email => Ok(email.cloned()),
            IdType::Phone => Ok(phone.as_ref().map(|p| {
                let national = has(IdType::PhoneCc)
                    || (f.max_length > 0 && f.max_length < 12)
                    || national_hint(f);
                let max = usize::try_from(f.max_length).ok().filter(|m| *m > 0);
                let fits = |s: &str| max.is_none_or(|m| s.chars().count() <= m);
                if national {
                    p.national.clone()
                } else if fits(&p.international()) {
                    p.international()
                } else if fits(&p.e164()) {
                    p.e164()
                } else {
                    p.national.clone()
                }
            })),
            IdType::PhoneNational => Ok(phone.as_ref().map(|p| p.national.clone())),
            IdType::PhoneCc => Ok(phone.as_ref().map(|p| format!("+{}", p.cc))),
            IdType::StreetLine1 => Ok(Some(if has(IdType::StreetLine2) || v.line2.is_empty() {
                v.line1.clone()
            } else {
                format!("{}, {}", v.line1.trim(), v.line2.trim())
            })),
            IdType::StreetLine2 => Ok(Some(v.line2.clone())),
            IdType::StreetName => Ok(Some(
                street
                    .as_ref()
                    .map_or_else(|| v.line1.clone(), |s| s.street.clone()),
            )),
            IdType::HouseNumber => match &street {
                Some(s) => Ok(Some(s.house.clone())),
                None if v.line1.is_empty() => Ok(None),
                None => Err(Skip::StreetUnsplit),
            },
            IdType::FlatNumber => match &street {
                Some(s) => Ok(Some(s.flat.clone())),
                None if v.line1.is_empty() => Ok(None),
                None => Err(Skip::StreetUnsplit),
            },
            IdType::HouseFlat => match &street {
                Some(s) if s.flat.is_empty() => Ok(Some(s.house.clone())),
                Some(s) => Ok(Some(format!("{}/{}", s.house, s.flat))),
                None if v.line1.is_empty() => Ok(None),
                None => Err(Skip::StreetUnsplit),
            },
            IdType::Postcode => Ok(Some(v.postal_code.clone())),
            IdType::Postcode1 | IdType::Postcode2 => {
                let pc = v.postal_code.trim();
                let b = pc.as_bytes();
                if pc.is_empty() {
                    Ok(None)
                } else if b.len() == 6
                    && b[2] == b'-'
                    && b.iter()
                        .enumerate()
                        .all(|(k, c)| k == 2 || c.is_ascii_digit())
                {
                    Ok(Some(if t == IdType::Postcode1 {
                        pc[..2].to_owned()
                    } else {
                        pc[3..].to_owned()
                    }))
                } else {
                    Err(Skip::PostcodeUnsplit)
                }
            }
            IdType::City => Ok(Some(v.city.clone())),
            IdType::Region => Ok(Some(v.region.clone())),
            IdType::Country => {
                Ok((!v.country.is_empty()).then(|| country_name(&v.country, polish)))
            }
            IdType::Company => Ok(Some(v.company.clone())),
            IdType::BirthDate => match birth {
                None => Ok(None),
                Some(d) if f.input_type == "date" => Ok(Some(d.iso())),
                Some(d) if is_select(f) => Ok(Some(d.iso())),
                Some(d) => match format_hint(&[&f.placeholder, &f.label, &f.near]) {
                    Some(fmt) => Ok(Some(format_date(d, fmt))),
                    None => Err(Skip::DateFormat),
                },
            },
            IdType::BirthDay => Ok(birth.map(|d| pad(d.d, f, 2))),
            IdType::BirthMonth => Ok(birth.map(|d| pad(d.m, f, 2))),
            IdType::BirthYear => Ok(birth.map(|d| format!("{:04}", d.y))),
            IdType::NationalId | IdType::PassportNo | IdType::LicenceNo => Ok(None),
        };
        let text = match text {
            Ok(Some(s)) if !s.trim().is_empty() => s,
            Ok(_) => continue,
            Err(s) => {
                row.skip = Some(s);
                rows.push(row);
                continue;
            }
        };
        if is_select(f) {
            let o = &f.options;
            let idx = match t {
                IdType::Country => option_where(o, |x| {
                    names_country(&x.value, &v.country) || names_country(&x.text, &v.country)
                }),
                IdType::PhoneCc => phone.as_ref().and_then(|p| {
                    let cc_of = |x: &OptionRecord| {
                        phone::parse_cc(&x.value) == Some(p.cc)
                            || phone::parse_cc(&x.text) == Some(p.cc)
                    };
                    // Codes are shared (+1: US, CA, …): the identity's own country first.
                    option_where(o, |x| {
                        cc_of(x)
                            && countries::country_by_code(&v.country).is_some_and(|c| {
                                names_country(&x.value, c)
                                    || x.text
                                        .split(|ch: char| !ch.is_alphanumeric())
                                        .any(|w| names_country(w, c))
                            })
                    })
                    .or_else(|| option_where(o, cc_of))
                    .or_else(|| {
                        countries::country_by_code(&v.country).and_then(|c| {
                            option_where(o, |x| {
                                names_country(&x.value, c) || names_country(&x.text, c)
                            })
                        })
                    })
                }),
                IdType::BirthDay => birth.and_then(|d| option_where(o, |x| num_of(x) == Some(d.d))),
                IdType::BirthMonth => birth.and_then(|d| option_where(o, |x| month_option(x, d.m))),
                IdType::BirthYear => {
                    birth.and_then(|d| option_where(o, |x| num_of(x) == Some(d.y)))
                }
                IdType::Region => option_eq(o, &text).or_else(|| {
                    let k = opt_key(&text);
                    option_where(o, |x| {
                        opt_key(&x.text).trim_start_matches("wojewodztwo ").trim() == k
                    })
                }),
                _ => option_eq(o, &text),
            };
            match idx {
                Some(k) => {
                    row.value = Some(o[k].text.trim().to_owned());
                    row.option = Some(k);
                }
                None => row.skip = Some(Skip::NoOption),
            }
        } else {
            row.value = Some(text);
        }
        rows.push(row);
    }
    rows
}

/// A whole-phone field whose visible hints show a national format (9 digits, no `+`).
fn national_hint(f: &FieldRecord) -> bool {
    let p = f.placeholder.trim();
    if p.is_empty() || p.contains('+') {
        return false;
    }
    let d = p.chars().filter(char::is_ascii_digit).count();
    (7..=10).contains(&d)
        || p.chars()
            .filter(|c| *c == 'x' || *c == '_' || *c == '#')
            .count()
            >= 7
}

/// [`identity_plan`] over JSON for the bindings: `{record, class, group, values, choice}` in, the rows
/// out.
///
/// # Errors
/// [`RecordError`] for a malformed record or request.
pub fn identity_plan_json(req: &str) -> Result<String, RecordError> {
    #[derive(Deserialize)]
    struct Req {
        record: PageRecord,
        group: usize,
        values: IdentityValues,
        #[serde(default)]
        choice: PlanChoice,
    }
    if req.len() > 512 * 1024 {
        return Err(RecordError::TooLarge);
    }
    let r: Req = serde_json::from_str(req).map_err(|_| RecordError::Malformed)?;
    r.record.check()?;
    let class = super::classify(&r.record);
    serde_json::to_string(&identity_plan(
        &r.record, &class, r.group, &r.values, r.choice,
    ))
    .map_err(|_| RecordError::Malformed)
}

/// [`coverage`] over JSON for the bindings: `{record, group, kinds}` in, the count out.
///
/// # Errors
/// [`RecordError`] for a malformed record or request.
pub fn identity_coverage_json(req: &str) -> Result<usize, RecordError> {
    #[derive(Deserialize)]
    struct Req {
        record: PageRecord,
        group: usize,
        kinds: Vec<String>,
    }
    if req.len() > 512 * 1024 {
        return Err(RecordError::TooLarge);
    }
    let r: Req = serde_json::from_str(req).map_err(|_| RecordError::Malformed)?;
    r.record.check()?;
    if r.kinds.len() > 32 {
        return Err(RecordError::TooLarge);
    }
    let class = super::classify(&r.record);
    let kinds: Vec<&str> = r.kinds.iter().map(String::as_str).collect();
    Ok(coverage(&r.record, &class, r.group, &kinds))
}

#[cfg(test)]
mod tests;
