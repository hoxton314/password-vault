//! The identity head of the classifier (form-fill.md §11.2, phase F3): which identity or address
//! value a visible field asks for (`id_type`), and whether a group is an identity group (§11.5).
//! Same machinery as the login head: named features from what the user sees (label, near text,
//! placeholder; attributes and `autocomplete` weak), one-vs-rest logistic models, a few structural
//! rules. Pure: no values.

use std::sync::OnceLock;

use regex::Regex;
use serde::Serialize;

use super::features::is_text_like;
use super::record::{FieldRecord, GroupRecord, LabelSource, OptionRecord};
use super::text::{norm, norm_attr};

/// What identity value a field asks for (form-fill.md §11.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum IdType {
    /// Given + family name in one field.
    NameFull,
    /// Given name.
    NameGiven,
    /// Family name.
    NameFamily,
    /// E-mail address.
    Email,
    /// Whole phone number.
    Phone,
    /// The calling-code part of a split phone.
    PhoneCc,
    /// The national-number part of a split phone.
    PhoneNational,
    /// Street address, line 1 (or a single street field).
    StreetLine1,
    /// Street address, line 2.
    StreetLine2,
    /// Street name (separate number fields).
    StreetName,
    /// House / building number.
    HouseNumber,
    /// Flat / apartment number.
    FlatNumber,
    /// House and flat number in one field ("10/5").
    HouseFlat,
    /// Postal code.
    Postcode,
    /// First part of a split Polish postcode (NN).
    #[serde(rename = "postcode_1")]
    Postcode1,
    /// Second part (NNN).
    #[serde(rename = "postcode_2")]
    Postcode2,
    /// City / town.
    City,
    /// Region / state / voivodeship.
    Region,
    /// Country.
    Country,
    /// Company.
    Company,
    /// Birth date, whole.
    BirthDate,
    /// Birth day.
    BirthDay,
    /// Birth month.
    BirthMonth,
    /// Birth year.
    BirthYear,
    /// National id number (PESEL): per field, behind the PIN (§11.3).
    NationalId,
    /// Passport number: per field, behind the PIN.
    PassportNo,
    /// Driving licence number: per field, behind the PIN.
    LicenceNo,
}

impl IdType {
    /// Every type, in model order.
    pub const ALL: [IdType; 27] = [
        IdType::NameFull,
        IdType::NameGiven,
        IdType::NameFamily,
        IdType::Email,
        IdType::Phone,
        IdType::PhoneCc,
        IdType::PhoneNational,
        IdType::StreetLine1,
        IdType::StreetLine2,
        IdType::StreetName,
        IdType::HouseNumber,
        IdType::FlatNumber,
        IdType::HouseFlat,
        IdType::Postcode,
        IdType::Postcode1,
        IdType::Postcode2,
        IdType::City,
        IdType::Region,
        IdType::Country,
        IdType::Company,
        IdType::BirthDate,
        IdType::BirthDay,
        IdType::BirthMonth,
        IdType::BirthYear,
        IdType::NationalId,
        IdType::PassportNo,
        IdType::LicenceNo,
    ];

    /// The wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            IdType::NameFull => "name_full",
            IdType::NameGiven => "name_given",
            IdType::NameFamily => "name_family",
            IdType::Email => "email",
            IdType::Phone => "phone",
            IdType::PhoneCc => "phone_cc",
            IdType::PhoneNational => "phone_national",
            IdType::StreetLine1 => "street_line1",
            IdType::StreetLine2 => "street_line2",
            IdType::StreetName => "street_name",
            IdType::HouseNumber => "house_number",
            IdType::FlatNumber => "flat_number",
            IdType::HouseFlat => "house_flat",
            IdType::Postcode => "postcode",
            IdType::Postcode1 => "postcode_1",
            IdType::Postcode2 => "postcode_2",
            IdType::City => "city",
            IdType::Region => "region",
            IdType::Country => "country",
            IdType::Company => "company",
            IdType::BirthDate => "birth_date",
            IdType::BirthDay => "birth_day",
            IdType::BirthMonth => "birth_month",
            IdType::BirthYear => "birth_year",
            IdType::NationalId => "national_id",
            IdType::PassportNo => "passport_no",
            IdType::LicenceNo => "licence_no",
        }
    }

    /// Parses a wire name (`none` and unknown names → `None`).
    pub fn parse(s: &str) -> Option<Self> {
        IdType::ALL.into_iter().find(|t| t.as_str() == s)
    }

    /// The ID numbers of §11.3: never in the one-click fill, never captured; per field behind the PIN.
    pub fn is_id_number(self) -> bool {
        matches!(
            self,
            IdType::NationalId | IdType::PassportNo | IdType::LicenceNo
        )
    }

    /// The "distinct type" this counts as for the identity-group rule (§11.5): split parts count once.
    pub(crate) fn family(self) -> &'static str {
        match self {
            IdType::Postcode | IdType::Postcode1 | IdType::Postcode2 => "postcode",
            IdType::StreetLine1
            | IdType::StreetLine2
            | IdType::StreetName
            | IdType::HouseNumber
            | IdType::FlatNumber
            | IdType::HouseFlat => "street",
            IdType::BirthDate | IdType::BirthDay | IdType::BirthMonth | IdType::BirthYear => {
                "birth"
            }
            IdType::Phone | IdType::PhoneCc | IdType::PhoneNational => "phone",
            IdType::NameFull | IdType::NameGiven | IdType::NameFamily => "name",
            t => t.as_str(),
        }
    }
}

/// What a piece of field text can mention, for the identity head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IdConcept {
    Given,
    Family,
    FullName,
    Name,
    Middle,
    Honorific,
    Email,
    Phone,
    PhoneCc,
    Street,
    Address,
    Line2,
    House,
    Flat,
    Number,
    Postal,
    City,
    Region,
    Country,
    Company,
    Birth,
    Day,
    Month,
    Year,
    Date,
    Pesel,
    Passport,
    Licence,
    IdCard,
    Tax,
    Nationality,
    Message,
    Misc,
    Account,
    Optional,
    Relative,
}

impl IdConcept {
    pub(crate) const ALL: [IdConcept; 36] = [
        IdConcept::Given,
        IdConcept::Family,
        IdConcept::FullName,
        IdConcept::Name,
        IdConcept::Middle,
        IdConcept::Honorific,
        IdConcept::Email,
        IdConcept::Phone,
        IdConcept::PhoneCc,
        IdConcept::Street,
        IdConcept::Address,
        IdConcept::Line2,
        IdConcept::House,
        IdConcept::Flat,
        IdConcept::Number,
        IdConcept::Postal,
        IdConcept::City,
        IdConcept::Region,
        IdConcept::Country,
        IdConcept::Company,
        IdConcept::Birth,
        IdConcept::Day,
        IdConcept::Month,
        IdConcept::Year,
        IdConcept::Date,
        IdConcept::Pesel,
        IdConcept::Passport,
        IdConcept::Licence,
        IdConcept::IdCard,
        IdConcept::Tax,
        IdConcept::Nationality,
        IdConcept::Message,
        IdConcept::Misc,
        IdConcept::Account,
        IdConcept::Optional,
        IdConcept::Relative,
    ];

    pub(crate) fn name(self) -> &'static str {
        match self {
            IdConcept::Given => "given",
            IdConcept::Family => "family",
            IdConcept::FullName => "full_name",
            IdConcept::Name => "name",
            IdConcept::Middle => "middle",
            IdConcept::Honorific => "honorific",
            IdConcept::Email => "email",
            IdConcept::Phone => "phone",
            IdConcept::PhoneCc => "phone_cc",
            IdConcept::Street => "street",
            IdConcept::Address => "address",
            IdConcept::Line2 => "line2",
            IdConcept::House => "house",
            IdConcept::Flat => "flat",
            IdConcept::Number => "number",
            IdConcept::Postal => "postal",
            IdConcept::City => "city",
            IdConcept::Region => "region",
            IdConcept::Country => "country",
            IdConcept::Company => "company",
            IdConcept::Birth => "birth",
            IdConcept::Day => "day",
            IdConcept::Month => "month",
            IdConcept::Year => "year",
            IdConcept::Date => "date",
            IdConcept::Pesel => "pesel",
            IdConcept::Passport => "passport",
            IdConcept::Licence => "licence",
            IdConcept::IdCard => "id_card",
            IdConcept::Tax => "tax",
            IdConcept::Nationality => "nationality",
            IdConcept::Message => "message",
            IdConcept::Misc => "misc",
            IdConcept::Account => "account",
            IdConcept::Optional => "optional",
            IdConcept::Relative => "relative",
        }
    }

    fn pattern(self) -> &'static str {
        match self {
            IdConcept::Given => {
                r"\b(first ?names?|given ?names?|forenames?|first|imie|imiona|imienia|fname|firstname)\b"
            }
            IdConcept::Family => {
                r"\b(last ?name|surname|family ?name|nazwisko|nazwiska|lname|lastname|last)\b"
            }
            IdConcept::FullName => {
                r"\b(full ?name|your name|imie i nazwisko|imie nazwisko|imie oraz nazwisko|name and surname|first and last name|odbiorca|recipient|contact person|osoba kontaktowa|cardholder name|fullname)\b"
            }
            IdConcept::Name => r"\b(name|nazwa|nazwe)\b",
            IdConcept::Middle => r"\b(middle( name)?|drugie imie)\b",
            IdConcept::Honorific => {
                r"\b(title|tytul|salutation|zwrot|forma grzecznosciowa|prefix name|honorific)\b"
            }
            IdConcept::Email => r"\b(e ?mail\w*|email address|mail|adres poczty)\b",
            IdConcept::Phone => {
                r"\b(phone|telephone|mobile|cell|tel|telefon\w*|komork\w*|numer kontaktowy|nr kontaktowy)\b"
            }
            IdConcept::PhoneCc => {
                r"\b(country code|dial(l)?ing code|calling code|kierunkow\w*|prefiks\w*|prefix|kod kraju)\b"
            }
            IdConcept::Street => r"\b(street|ulica|ul|ulicy|ulice|str)\b",
            IdConcept::Address => r"\b(address\w*|adres|adresu|addr|adres zamieszkania)\b",
            IdConcept::Line2 => {
                r"\b(line 2|address 2|line two|address line 2|apartment suite|apt suite|suite|unit|floor|c o|second line|druga linia|adres 2)\b"
            }
            IdConcept::House => {
                r"\b(house|building|budynk\w*|domu|dom|house number|house no|street number|bldg|numer budynku|nr budynku|nr domu|numer domu)\b"
            }
            IdConcept::Flat => {
                r"\b(flat|apartment|apt|lokal\w*|mieszkani\w*|nr lokalu|numer lokalu|nr mieszkania)\b"
            }
            IdConcept::Number => r"\b(nr|numer|number|no)\b",
            IdConcept::Postal => {
                r"\b(zip|postal|post ?code|postcode|pocztow\w*|zip code|postleitzahl|pin ?code)\b"
            }
            IdConcept::City => {
                r"\b(city|town|miasto|miasta|miejscowosc\w*|locality|suburb|village)\b"
            }
            IdConcept::Region => {
                r"\b(state|province|county|region|wojewodztw\w*|prowincj\w*|powiat\w*)\b"
            }
            IdConcept::Country => r"\b(country|kraj|kraju|panstwo|country region)\b",
            IdConcept::Company => {
                r"\b(company|organi[sz]ation|business|firma|firmy|employer|pracodawca|nazwa firmy|company name)\b"
            }
            IdConcept::Birth => r"\b(birth\w*|dob|born|urodzeni\w*|data ur|bday)\b",
            IdConcept::Day => r"\b(day|dzien|dd)\b",
            IdConcept::Month => r"\b(month|miesiac|mm)\b",
            IdConcept::Year => r"\b(year|rok|yyyy|rrrr|yy)\b",
            IdConcept::Date => r"\b(date|data)\b",
            IdConcept::Pesel => {
                r"\b(pesel|national id\w*|national identification|ssn|social security|personal identity number|personal number|national insurance)\b"
            }
            IdConcept::Passport => r"\b(passport|paszport\w*)\b",
            IdConcept::Licence => {
                r"\b(driving licen[cs]e|driver s licen[cs]e|drivers licen[cs]e|driver licen[cs]e|licen[cs]e (number|no)|prawo jazdy|prawa jazdy)\b"
            }
            IdConcept::IdCard => {
                r"\b(dowod\w*|id card|identity card|seria|document number|numer dokumentu|nr dokumentu)\b"
            }
            IdConcept::Tax => r"\b(nip|regon|vat|tax|krs|ein|tin|vat id|nip ue)\b",
            IdConcept::Nationality => r"\b(nationality|obywatelstw\w*|citizenship)\b",
            IdConcept::Message => {
                r"\b(message|comment\w*|wiadomosc\w*|komentarz\w*|uwagi|notes?|subject|temat|tresc|question|pytanie|opis|description|instructions)\b"
            }
            IdConcept::Misc => {
                r"\b(promo\w*|rabat\w*|coupon|voucher|discount|kupon\w*|gift|captcha|card|karty|karta|cvv|cvc|quantity|ilosc|amount|kwota|okres|search|szukaj|wyszukaj|password\w*|haslo|hasla|kod sms|verification code|kod weryfikacyjny|iban|account number|numer konta|rachunk\w*)\b"
            }
            IdConcept::Account => {
                r"\b(user ?name|login|nick|nickname|username|uzytkownik\w*|identyfikator\w*|numer klienta|nr klienta|client number|customer number)\b"
            }
            IdConcept::Optional => r"\b(optional|opcjonaln\w*|nieobowiazkow\w*)\b",
            IdConcept::Relative => {
                r"\b(matki|ojca|mother\w*|father\w*|maiden|rodowe|parent\w*|rodzic\w*|spouse|malzonk\w*|emergency|contact person|osoba kontaktowa)\b"
            }
        }
    }

    pub(crate) fn hit(self, text: &str) -> bool {
        static RES: OnceLock<Vec<Regex>> = OnceLock::new();
        let res = RES.get_or_init(|| {
            IdConcept::ALL
                .iter()
                .map(|c| Regex::new(c.pattern()).expect("id vocab regex"))
                .collect()
        });
        let i = IdConcept::ALL.iter().position(|c| *c == self).unwrap_or(0);
        res.get(i).is_some_and(|r| r.is_match(text))
    }
}

/// Text sources of a field, strongest first (the attribute source merges `aria`, `name`/`id`/`class`).
const SOURCES: [&str; 4] = ["label", "near", "ph", "attr"];

/// `autocomplete` tokens the identity head reads (weak).
const AC: [&str; 20] = [
    "name",
    "given-name",
    "family-name",
    "email",
    "tel",
    "tel-country-code",
    "tel-national",
    "street-address",
    "address-line1",
    "address-line2",
    "postal-code",
    "address-level2",
    "address-level1",
    "country",
    "country-name",
    "organization",
    "bday",
    "bday-day",
    "bday-month",
    "bday-year",
];

/// Neighbour concepts read from the previous / next visible field's label or placeholder.
const NEIGHBOUR: [IdConcept; 8] = [
    IdConcept::Postal,
    IdConcept::Street,
    IdConcept::House,
    IdConcept::Phone,
    IdConcept::PhoneCc,
    IdConcept::Birth,
    IdConcept::Day,
    IdConcept::Month,
];

/// The names of the identity field features, in vector order.
pub(crate) fn id_field_names() -> &'static [String] {
    static N: OnceLock<Vec<String>> = OnceLock::new();
    N.get_or_init(|| {
        let mut n: Vec<String> = Vec::new();
        for s in SOURCES {
            for c in IdConcept::ALL {
                n.push(format!("{s}.{}", c.name()));
            }
        }
        for a in AC {
            n.push(format!("ac.{a}"));
        }
        for s in [
            "type.text",
            "type.email",
            "type.tel",
            "type.number",
            "type.select",
            "type.textarea",
            "type.date",
            "type.other",
            "numeric",
            "maxlen.1_2",
            "maxlen.3",
            "maxlen.4_6",
            "maxlen.7_12",
            "label.none",
            "label.src.floating",
            "label.and",
            "label.slash",
            "date_hint",
            "opts.country",
            "opts.month",
            "opts.day",
            "opts.year",
            "opts.region",
            "opts.phone_cc",
            "opts.honorific",
            "opts.many",
            "same_label.prev",
            "same_label.next",
            "unlabelled_after_postal",
            "group.identity_many",
            "group.login_cue",
            "group.address_cue",
        ] {
            n.push(s.to_owned());
        }
        for side in ["prev", "next"] {
            for c in NEIGHBOUR {
                n.push(format!("{side}.{}", c.name()));
            }
        }
        n
    })
}

struct IdText {
    by_source: [String; 4],
    ac: Vec<String>,
}

impl IdText {
    fn of(f: &FieldRecord) -> Self {
        // A select's first option with an empty value ("Day", "Wybierz kraj") is its placeholder.
        let placeholder = match f.options.first() {
            Some(o) if f.placeholder.is_empty() && o.value.trim().is_empty() => o.text.as_str(),
            Some(o)
                if f.placeholder.is_empty()
                    && o.text.trim().parse::<u32>().is_err()
                    && f.options.len() > 2
                    && f.options[1..]
                        .iter()
                        .all(|x| x.text.trim().parse::<u32>().is_ok()) =>
            {
                o.text.as_str()
            }
            _ => f.placeholder.as_str(),
        };
        IdText {
            by_source: [
                norm(&f.label),
                norm(&f.near),
                norm(placeholder),
                norm_attr(&format!("{} {}", f.aria, f.attrs)),
            ],
            ac: f
                .autocomplete
                .split_whitespace()
                .map(str::to_ascii_lowercase)
                .collect(),
        }
    }

    /// The strong visible sources (label, placeholder).
    fn visible(&self, c: IdConcept) -> bool {
        c.hit(&self.by_source[0]) || c.hit(&self.by_source[2])
    }

    fn any_identity(&self) -> bool {
        IdConcept::ALL[..29].iter().any(|c| self.visible(*c))
    }
}

/// Visible fields whose label or placeholder names an identity value (§11.5 cue); a payment-card
/// field ("Card number", "Expiry date") doesn't count (§12.1).
pub(crate) fn identity_field_count(g: &GroupRecord) -> usize {
    g.fields
        .iter()
        .filter(|f| f.visible && IdText::of(f).any_identity() && !super::cardclass::card_text(f))
        .count()
}

/// Months, EN and PL, normalised (genitive and nominative).
const MONTHS: [&str; 36] = [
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

/// Polish voivodeships, normalised.
pub(crate) const VOIVODESHIPS: [&str; 16] = [
    "dolnoslaskie",
    "kujawsko pomorskie",
    "lubelskie",
    "lubuskie",
    "lodzkie",
    "malopolskie",
    "mazowieckie",
    "opolskie",
    "podkarpackie",
    "podlaskie",
    "pomorskie",
    "slaskie",
    "swietokrzyskie",
    "warminsko mazurskie",
    "wielkopolskie",
    "zachodniopomorskie",
];

fn opt_norm(o: &OptionRecord) -> String {
    norm(&o.text).trim().to_owned()
}

fn opts_count(opts: &[OptionRecord], pred: impl Fn(&str, &str) -> bool) -> usize {
    opts.iter()
        .filter(|o| pred(&opt_norm(o), o.value.trim()))
        .count()
}

fn is_month(t: &str) -> bool {
    MONTHS
        .iter()
        .any(|m| t == *m || (t.len() == 3 && m.starts_with(t)))
}

fn number_in(t: &str, lo: u32, hi: u32) -> bool {
    t.parse::<u32>().is_ok_and(|n| (lo..=hi).contains(&n))
}

/// Option-set facts of a `select` (§11.1).
fn option_facts(opts: &[OptionRecord]) -> [bool; 8] {
    let n = opts.len();
    let countries = opts_count(opts, |t, v| {
        super::identity::country_by_name(t).is_some()
            || (v.len() == 2
                && v.bytes().all(|b| b.is_ascii_alphabetic())
                && super::identity::country_by_code(v).is_some())
    });
    let months = opts_count(opts, |t, _| is_month(t));
    let numbers: Vec<u32> = opts
        .iter()
        .filter_map(|o| o.text.trim().parse::<u32>().ok())
        .collect();
    let years = opts_count(opts, |t, _| t.len() == 4 && number_in(t, 1900, 2100));
    let regions = opts_count(opts, |t, _| {
        VOIVODESHIPS.contains(&t.trim_start_matches("wojewodztwo ").trim())
    });
    let cc = opts
        .iter()
        .filter(|o| {
            let has = |s: &str| {
                s.char_indices()
                    .any(|(i, c)| c == '+' && s[i + 1..].starts_with(|d: char| d.is_ascii_digit()))
            };
            has(&o.text) || has(&o.value)
        })
        .count();
    let honor = opts_count(opts, |t, _| {
        matches!(
            t,
            "pan" | "pani" | "mr" | "mrs" | "ms" | "miss" | "dr" | "mx"
        )
    });
    [
        countries >= 2 && countries * 2 >= n.saturating_sub(1),
        months >= 1 && months * 2 >= n.saturating_sub(1),
        !numbers.is_empty()
            && numbers.len() * 2 >= n.saturating_sub(1)
            && numbers.iter().all(|x| (1..=31).contains(x))
            && years == 0,
        years >= 1 && years * 2 >= n.saturating_sub(1),
        regions >= 2,
        cc >= 2,
        honor >= 2,
        n > 40,
    ]
}

fn b(v: bool) -> f32 {
    if v { 1.0 } else { 0.0 }
}

/// Identity feature vectors of one group, one per field.
pub(crate) fn group_id_features(
    g: &GroupRecord,
    login_cue: bool,
    address_cue: bool,
) -> Vec<Vec<f32>> {
    let texts: Vec<IdText> = g.fields.iter().map(IdText::of).collect();
    let visible: Vec<usize> = (0..g.fields.len())
        .filter(|&i| g.fields[i].visible)
        .collect();
    let identity_many = visible.iter().filter(|&&i| texts[i].any_identity()).count() >= 3;
    g.fields
        .iter()
        .enumerate()
        .map(|(i, f)| {
            let t = &texts[i];
            let mut v: Vec<f32> = Vec::with_capacity(id_field_names().len());
            for text in &t.by_source {
                for c in IdConcept::ALL {
                    v.push(b(c.hit(text)));
                }
            }
            for a in AC {
                v.push(b(t.ac.iter().any(|x| x == a)));
            }
            let ty = f.input_type.as_str();
            let text_like = is_text_like(ty) && !matches!(ty, "email" | "tel" | "number");
            v.push(b(text_like && ty != "search"));
            v.push(b(ty == "email"));
            v.push(b(ty == "tel"));
            v.push(b(ty == "number"));
            v.push(b(ty == "select"));
            v.push(b(ty == "textarea"));
            v.push(b(ty == "date"));
            v.push(b(matches!(
                ty,
                "search" | "url" | "password" | "datetime-local" | "month" | "week" | "time"
            )));
            v.push(b(f.numeric || ty == "number"));
            v.push(b((1..=2).contains(&f.max_length)));
            v.push(b(f.max_length == 3));
            v.push(b((4..=6).contains(&f.max_length)));
            v.push(b((7..=12).contains(&f.max_length)));
            v.push(b(
                f.label_source == LabelSource::None && f.label.trim().is_empty()
            ));
            v.push(b(f.label_source == LabelSource::Floating));
            let l = &t.by_source[0];
            v.push(b(l.contains(" i ")
                || l.contains(" and ")
                || l.contains(" oraz ")));
            v.push(b(f.label.contains('/')));
            v.push(b(super::identity::format_hint(&[
                &f.placeholder,
                &f.label,
                &f.near,
            ])
            .is_some()));
            for o in option_facts(&f.options) {
                v.push(b(o));
            }
            let pos = visible.iter().position(|&x| x == i);
            let prev = pos.and_then(|p| p.checked_sub(1)).map(|p| visible[p]);
            let next = pos.and_then(|p| visible.get(p + 1)).copied();
            let same = |o: Option<usize>| {
                o.is_some_and(|j| {
                    !texts[j].by_source[0].trim().is_empty()
                        && texts[j].by_source[0] == texts[i].by_source[0]
                })
            };
            v.push(b(same(prev)));
            v.push(b(same(next)));
            let unlabelled = f.label.trim().is_empty() && f.placeholder.trim().is_empty();
            v.push(b(
                unlabelled && prev.is_some_and(|j| texts[j].visible(IdConcept::Postal))
            ));
            v.push(b(identity_many));
            v.push(b(login_cue));
            v.push(b(address_cue));
            for side in [prev, next] {
                for c in NEIGHBOUR {
                    v.push(b(side.is_some_and(|j| {
                        texts[j].visible(c)
                            || (c == IdConcept::PhoneCc && option_facts(&g.fields[j].options)[5])
                    })));
                }
            }
            debug_assert_eq!(v.len(), id_field_names().len());
            v
        })
        .collect()
}

/// One field's input to the identity decision.
pub(crate) struct IdScored {
    pub(crate) eligible: bool,
    pub(crate) probs: Vec<f32>,
    pub(crate) max_length: i64,
}

/// Threshold for an identity type.
pub(crate) const ID_THRESHOLD: f32 = 0.5;

/// The identity decision for one group (form-fill.md §11.2): `(type, score)` per field.
pub(crate) fn decide_id(fields: &[IdScored]) -> Vec<(Option<IdType>, f32)> {
    let mut out: Vec<(Option<IdType>, f32)> = fields
        .iter()
        .map(|s| {
            if !s.eligible {
                return (None, 0.0);
            }
            let mut best = (None, 0.0f32);
            for (k, p) in s.probs.iter().enumerate() {
                if *p >= ID_THRESHOLD && *p > best.1 {
                    best = (Some(IdType::ALL[k]), *p);
                }
            }
            best
        })
        .collect();
    // A split Polish postcode: two adjacent eligible postcode fields, 2 then 3 characters.
    let idx: Vec<usize> = (0..fields.len()).filter(|&i| fields[i].eligible).collect();
    for w in idx.windows(2) {
        let (a, c) = (w[0], w[1]);
        let pc = |t: Option<IdType>| {
            matches!(
                t,
                Some(IdType::Postcode | IdType::Postcode1 | IdType::Postcode2)
            )
        };
        if pc(out[a].0)
            && (pc(out[c].0) || out[c].0.is_none())
            && fields[a].max_length == 2
            && fields[c].max_length == 3
        {
            out[a].0 = Some(IdType::Postcode1);
            out[c] = (Some(IdType::Postcode2), out[c].1.max(out[a].1));
        }
    }
    out
}

/// Whether a group with these answers is an identity group (§11.5): ≥ 3 distinct fillable families.
pub(crate) fn identity_group(types: &[Option<IdType>]) -> bool {
    let mut fams: Vec<&str> = types
        .iter()
        .flatten()
        .filter(|t| !t.is_id_number())
        .map(|t| t.family())
        .collect();
    fams.sort_unstable();
    fams.dedup();
    fams.len() >= 3
}

#[cfg(test)]
mod tests {
    use super::IdType;

    #[test]
    fn serde_names_are_the_wire_names() {
        for t in IdType::ALL {
            let json = serde_json::to_string(&t).unwrap_or_default();
            assert_eq!(json, format!("\"{}\"", t.as_str()), "{t:?}");
            assert_eq!(IdType::parse(t.as_str()), Some(t));
        }
    }
}
