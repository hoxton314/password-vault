//! The card head of the classifier (form-fill.md §12.1, phase F4): which payment-card value a visible
//! field asks for (`cc`), and whether a group is a card group (§12.2). Same machinery as the login and
//! identity heads: named features from what the user sees (label, near text, placeholder and its
//! shape; attributes, `aria-label` and `autocomplete` weak), one-vs-rest logistic models, a few
//! structural rules. Pure: no values.

use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};

use super::features::is_text_like;
use super::record::{FieldRecord, GroupRecord, OptionRecord};
use super::text::{norm, norm_attr};

/// What card value a field asks for (form-fill.md §12.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum CcType {
    /// The whole card number.
    CcNumber,
    /// One box of a number split into groups.
    CcNumberPart,
    /// Expiry in one field.
    CcExp,
    /// Expiry month.
    CcExpMonth,
    /// Expiry year.
    CcExpYear,
    /// Card security code (CVC / CVV).
    CcCvc,
    /// Name on the card.
    CcName,
    /// Card type / brand (a select).
    CcBrand,
}

impl CcType {
    /// Every type, in model order.
    pub const ALL: [CcType; 8] = [
        CcType::CcNumber,
        CcType::CcNumberPart,
        CcType::CcExp,
        CcType::CcExpMonth,
        CcType::CcExpYear,
        CcType::CcCvc,
        CcType::CcName,
        CcType::CcBrand,
    ];

    /// The wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            CcType::CcNumber => "cc_number",
            CcType::CcNumberPart => "cc_number_part",
            CcType::CcExp => "cc_exp",
            CcType::CcExpMonth => "cc_exp_month",
            CcType::CcExpYear => "cc_exp_year",
            CcType::CcCvc => "cc_cvc",
            CcType::CcName => "cc_name",
            CcType::CcBrand => "cc_brand",
        }
    }

    /// Parses a wire name (`none` and unknown names → `None`).
    pub fn parse(s: &str) -> Option<Self> {
        CcType::ALL.into_iter().find(|t| t.as_str() == s)
    }

    /// Whether this is part of the card number.
    pub fn is_number(self) -> bool {
        matches!(self, CcType::CcNumber | CcType::CcNumberPart)
    }
}

/// What a piece of field text can mention, for the card head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CcConcept {
    Card,
    CardNumber,
    Number,
    Expiry,
    Month,
    Year,
    Date,
    Cvc,
    Holder,
    Name,
    Brand,
    Loyalty,
    Bank,
    Pin,
    Login,
    Otp,
    Identity,
    Message,
}

impl CcConcept {
    pub(crate) const ALL: [CcConcept; 18] = [
        CcConcept::Card,
        CcConcept::CardNumber,
        CcConcept::Number,
        CcConcept::Expiry,
        CcConcept::Month,
        CcConcept::Year,
        CcConcept::Date,
        CcConcept::Cvc,
        CcConcept::Holder,
        CcConcept::Name,
        CcConcept::Brand,
        CcConcept::Loyalty,
        CcConcept::Bank,
        CcConcept::Pin,
        CcConcept::Login,
        CcConcept::Otp,
        CcConcept::Identity,
        CcConcept::Message,
    ];

    /// The concepts that name a card value (visible evidence, §12.1).
    const CARD: [CcConcept; 8] = [
        CcConcept::Card,
        CcConcept::CardNumber,
        CcConcept::Expiry,
        CcConcept::Month,
        CcConcept::Year,
        CcConcept::Cvc,
        CcConcept::Holder,
        CcConcept::Brand,
    ];

    pub(crate) fn name(self) -> &'static str {
        match self {
            CcConcept::Card => "card",
            CcConcept::CardNumber => "card_number",
            CcConcept::Number => "number",
            CcConcept::Expiry => "expiry",
            CcConcept::Month => "month",
            CcConcept::Year => "year",
            CcConcept::Date => "date",
            CcConcept::Cvc => "cvc",
            CcConcept::Holder => "holder",
            CcConcept::Name => "name",
            CcConcept::Brand => "brand",
            CcConcept::Loyalty => "loyalty",
            CcConcept::Bank => "bank",
            CcConcept::Pin => "pin",
            CcConcept::Login => "login",
            CcConcept::Otp => "otp",
            CcConcept::Identity => "identity",
            CcConcept::Message => "message",
        }
    }

    fn pattern(self) -> &'static str {
        match self {
            CcConcept::Card => {
                r"\b(card|cards|karty|karta|karte|karcie|kart|credit|debit|kredytow\w*|debetow\w*|platnicz\w*)\b"
            }
            CcConcept::CardNumber => {
                r"\b(card ?number|card no|card num|number on (the |your )?card|numer karty|nr karty|numer twojej karty|credit card number|debit card number|cc ?number|cc ?num|ccnum|cardnumber|card ?no)\b"
            }
            CcConcept::Number => r"\b(number|numer|nr|no|num)\b",
            CcConcept::Expiry => {
                r"\b(expir\w*|exp|valid (thru|through|until|till|to)|good (thru|through)|data waznosci|wazna do|wazny do|waznosc\w*|termin waznosci|waznosci|expiry date|exp date)\b"
            }
            CcConcept::Month => r"\b(month|miesiac\w*|mm|mies)\b",
            CcConcept::Year => r"\b(year|rok|roku|yy|yyyy|rr|rrrr)\b",
            CcConcept::Date => r"\b(date|data)\b",
            CcConcept::Cvc => {
                r"\b(cvc\w*|cvv\w*|cvn|csc|cid|cvc2|cvv2|security code|card code|card verification|verification (value|number)|kod cvv|kod cvc|kod zabezpieczajacy|kod zabezpieczenia|kod bezpieczenstwa|3 cyfry|trzy cyfry|three digits?|3 digits?)\b"
            }
            CcConcept::Holder => {
                r"\b(name on (the |your )?card|cardholder\w*|card holder\w*|card owner|holder|nameoncard|na karcie|wlasciciel\w*|posiadacz\w*)\b"
            }
            CcConcept::Name => r"\b(name|imie|nazwisko|imie i nazwisko)\b",
            CcConcept::Brand => {
                r"\b(card type|typ karty|rodzaj karty|card brand|brand|issuer|wystawc\w*|visa|mastercard|maestro|amex|american express)\b"
            }
            CcConcept::Loyalty => {
                r"\b(gift|podarunk\w*|podarunkow\w*|voucher|bon\w*|kupon\w*|promo\w*|rabat\w*|coupon|discount|loyalty|lojalnosc\w*|klienta|customer|member\w*|czlonk\w*|club|klub\w*|bibliotec\w*|library|stal\w* klienta|punkt\w*|points|prepaid|doladowani\w*|sim)\b"
            }
            CcConcept::Bank => {
                r"\b(iban|account|konta|konto|rachunk\w*|bank|banku|swift|bic|routing|sort code|blik|przelew\w*|transfer)\b"
            }
            CcConcept::Pin => r"\b(pin)\b",
            CcConcept::Login => {
                r"\b(password\w*|haslo|hasla|user ?name|login|uzytkownik\w*|identyfikator\w*)\b"
            }
            CcConcept::Otp => {
                r"\b(sms|one ?time|otp|2fa|jednorazow\w*|kod z aplikacji|authenticator|verification code|kod weryfikacyjny)\b"
            }
            CcConcept::Identity => {
                r"\b(pesel|address\w*|adres\w*|street|ulica|postal|pocztow\w*|zip|city|miasto|miejscowosc\w*|phone|telefon\w*|e ?mail\w*|birth|urodzeni\w*|nip|passport|paszport\w*|dowod\w*|company|firma)\b"
            }
            CcConcept::Message => {
                r"\b(message|comment\w*|wiadomosc\w*|komentarz\w*|uwagi|notes?|search|szukaj|quantity|ilosc|amount|kwota)\b"
            }
        }
    }

    pub(crate) fn hit(self, text: &str) -> bool {
        static RES: OnceLock<Vec<Regex>> = OnceLock::new();
        let res = RES.get_or_init(|| {
            CcConcept::ALL
                .iter()
                .map(|c| Regex::new(c.pattern()).expect("card vocab regex"))
                .collect()
        });
        let i = CcConcept::ALL.iter().position(|c| *c == self).unwrap_or(0);
        res.get(i).is_some_and(|r| r.is_match(text))
    }
}

/// Text sources of a field, strongest first (the attribute source merges `aria`, `name`/`id`/`class`).
const SOURCES: [&str; 4] = ["label", "near", "ph", "attr"];

/// `autocomplete` tokens the card head reads (weak).
const AC: [&str; 9] = [
    "cc-number",
    "cc-exp",
    "cc-exp-month",
    "cc-exp-year",
    "cc-csc",
    "cc-name",
    "cc-given-name",
    "cc-family-name",
    "cc-type",
];

/// Neighbour concepts read from the previous / next visible field's label or placeholder.
const NEIGHBOUR: [CcConcept; 4] = [
    CcConcept::CardNumber,
    CcConcept::Expiry,
    CcConcept::Month,
    CcConcept::Cvc,
];

/// Placeholder shapes (visible text, medium signals): `(name, pattern)` over the lower-cased,
/// trimmed placeholder.
const SHAPES: [(&str, &str); 6] = [
    (
        "number",
        r"^(\d{4}|[•*x0#]{4})([ -]?(\d{4}|[•*x0#]{4}|\d{6}|[•*x0#]{6}|\d{5}|[•*x0#]{5})){2,3}$",
    ),
    (
        "exp",
        r"^(mm|\d\d|m)\s*[/\-. ]\s*(yy|rr|yyyy|rrrr|\d\d|\d{4})$",
    ),
    ("cvc", r"^(\d{3,4}|[•*x]{3,4}|cvc2?|cvv2?|csc|cvn|cid)$"),
    ("box4", r"^(\d{4}|[•*x0#]{4})$"),
    ("month", r"^(mm|m|miesiac)$"),
    ("year", r"^(yy|yyyy|rr|rrrr|rok)$"),
];

fn shape(ph: &str) -> [bool; 6] {
    static RES: OnceLock<Vec<Regex>> = OnceLock::new();
    let res = RES.get_or_init(|| {
        SHAPES
            .iter()
            .map(|(_, p)| Regex::new(p).expect("shape regex"))
            .collect()
    });
    let p = ph.trim().to_lowercase();
    let mut out = [false; 6];
    for (o, r) in out.iter_mut().zip(res) {
        *o = !p.is_empty() && r.is_match(&p);
    }
    out
}

/// The names of the card field features, in vector order.
pub(crate) fn cc_field_names() -> &'static [String] {
    static N: OnceLock<Vec<String>> = OnceLock::new();
    N.get_or_init(|| {
        let mut n: Vec<String> = Vec::new();
        for s in SOURCES {
            for c in CcConcept::ALL {
                n.push(format!("{s}.{}", c.name()));
            }
        }
        for a in AC {
            n.push(format!("ac.{a}"));
        }
        for (s, _) in SHAPES {
            n.push(format!("shape.{s}"));
        }
        for s in [
            "type.text",
            "type.tel",
            "type.number",
            "type.password",
            "type.select",
            "type.other",
            "numeric",
            "maxlen.1_2",
            "maxlen.3_4",
            "maxlen.5",
            "maxlen.6_7",
            "maxlen.long",
            "label.none",
            "opts.month",
            "opts.year",
            "opts.brand",
            "same_label.prev",
            "same_label.next",
            "unlabelled_after_number",
            "group.card_many",
            "group.payment_cue",
            "group.login_cue",
            "group.address_cue",
            "frame.alone",
        ] {
            n.push(s.to_owned());
        }
        for side in ["prev", "next"] {
            for c in NEIGHBOUR {
                n.push(format!("{side}.{}", c.name()));
            }
            n.push(format!("{side}.year_like"));
        }
        n
    })
}

struct CcText {
    by_source: [String; 4],
    ac: Vec<String>,
    shape: [bool; 6],
}

impl CcText {
    fn of(f: &FieldRecord) -> Self {
        // A select's first option with an empty value ("Miesiąc", "YYYY") is its placeholder.
        let placeholder = match f.options.first() {
            Some(o) if f.placeholder.is_empty() && o.value.trim().is_empty() => o.text.as_str(),
            _ => f.placeholder.as_str(),
        };
        CcText {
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
            shape: shape(&f.placeholder),
        }
    }

    /// The strong visible sources (label, placeholder).
    fn visible(&self, c: CcConcept) -> bool {
        c.hit(&self.by_source[0]) || c.hit(&self.by_source[2])
    }

    /// Any visible card word (label, near, placeholder) or a card-shaped placeholder.
    fn card_evidence(&self) -> bool {
        CcConcept::CARD.iter().any(|c| {
            c.hit(&self.by_source[0]) || c.hit(&self.by_source[1]) || c.hit(&self.by_source[2])
        }) || self.shape.iter().any(|s| *s)
    }

    /// A loyalty / gift / bank word next to the card word: "Numer karty klienta".
    fn not_payment(&self) -> bool {
        // An unlabelled field takes its words from the near text, its negatives too (review L3).
        let unlabelled = self.by_source[0].trim().is_empty() && self.by_source[2].trim().is_empty();
        [CcConcept::Loyalty, CcConcept::Bank]
            .iter()
            .any(|c| self.visible(*c) || (unlabelled && c.hit(&self.by_source[1])))
    }
}

/// Months, EN and PL, normalised.
const MONTHS: [&str; 24] = [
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
];

fn opt_text(o: &OptionRecord) -> String {
    norm(&o.text).trim().to_owned()
}

/// Brand names of a card-type select's options (normalised).
pub(crate) fn brand_of_text(t: &str) -> Option<&'static str> {
    let t = t.trim();
    let names: [(&str, &[&str]); 8] = [
        ("visa", &["visa", "visa electron"]),
        (
            "mastercard",
            &["mastercard", "master card", "mc", "eurocard mastercard"],
        ),
        ("amex", &["amex", "american express"]),
        ("maestro", &["maestro"]),
        ("discover", &["discover"]),
        ("jcb", &["jcb"]),
        ("diners", &["diners", "diners club"]),
        ("unionpay", &["unionpay", "union pay", "china unionpay"]),
    ];
    names
        .iter()
        .find(|(_, ns)| ns.contains(&t))
        .map(|(b, _)| *b)
}

fn option_facts(opts: &[OptionRecord]) -> [bool; 3] {
    let n = opts.len();
    let real = n.saturating_sub(1).max(1);
    let months = opts
        .iter()
        .filter(|o| {
            let t = opt_text(o);
            MONTHS
                .iter()
                .any(|m| t == *m || (t.len() == 3 && m.starts_with(t.as_str())))
                || t.parse::<u32>().is_ok_and(|v| (1..=12).contains(&v))
                    && (n <= 13 || t.len() == 2)
        })
        .count();
    let years = opts
        .iter()
        .filter(|o| {
            let t = opt_text(o);
            t.parse::<u32>().is_ok_and(|v| {
                (2015..=2060).contains(&v) || (t.len() == 2 && (15..=60).contains(&v))
            })
        })
        .count();
    let brands = opts
        .iter()
        .filter(|o| brand_of_text(&opt_text(o)).is_some())
        .count();
    [
        months >= 12 && months * 2 >= real && n <= 14,
        years >= 4 && years * 2 >= real,
        brands >= 2,
    ]
}

fn b(v: bool) -> f32 {
    if v { 1.0 } else { 0.0 }
}

/// Group-level cues the card head reads, from the group vector the runtime already has.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct CcCues {
    pub(crate) payment: bool,
    pub(crate) login: bool,
    pub(crate) address: bool,
    /// The frame's record has at most three visible candidate fields (a processor frame, §12.2).
    pub(crate) alone: bool,
}

/// Card feature vectors of one group, one per field.
pub(crate) fn group_cc_features(g: &GroupRecord, cues: CcCues) -> Vec<Vec<f32>> {
    let texts: Vec<CcText> = g.fields.iter().map(CcText::of).collect();
    let visible: Vec<usize> = (0..g.fields.len())
        .filter(|&i| g.fields[i].visible)
        .collect();
    let card_many = visible
        .iter()
        .filter(|&&i| texts[i].card_evidence())
        .count()
        >= 2;
    let facts: Vec<[bool; 3]> = g.fields.iter().map(|f| option_facts(&f.options)).collect();
    g.fields
        .iter()
        .enumerate()
        .map(|(i, f)| {
            let t = &texts[i];
            let mut v: Vec<f32> = Vec::with_capacity(cc_field_names().len());
            for text in &t.by_source {
                for c in CcConcept::ALL {
                    v.push(b(c.hit(text)));
                }
            }
            for a in AC {
                v.push(b(t.ac.iter().any(|x| x == a)));
            }
            for s in t.shape {
                v.push(b(s));
            }
            let ty = f.input_type.as_str();
            let text_like = is_text_like(ty) && !matches!(ty, "email" | "tel" | "number");
            v.push(b(text_like && ty != "search"));
            v.push(b(ty == "tel"));
            v.push(b(ty == "number"));
            v.push(b(ty == "password"));
            v.push(b(ty == "select"));
            v.push(b(matches!(
                ty,
                "search"
                    | "url"
                    | "email"
                    | "textarea"
                    | "date"
                    | "datetime-local"
                    | "week"
                    | "time"
            )));
            v.push(b(f.numeric || ty == "number"));
            v.push(b((1..=2).contains(&f.max_length)));
            v.push(b((3..=4).contains(&f.max_length)));
            v.push(b(f.max_length == 5));
            v.push(b((6..=7).contains(&f.max_length)));
            v.push(b((16..=23).contains(&f.max_length)));
            v.push(b(f.label.trim().is_empty()));
            for o in facts[i] {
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
            let unlabelled = f.label.trim().is_empty();
            v.push(b(unlabelled
                && prev.is_some_and(|j| {
                    texts[j].visible(CcConcept::CardNumber) || texts[j].shape[3]
                })));
            v.push(b(card_many));
            v.push(b(cues.payment));
            v.push(b(cues.login));
            v.push(b(cues.address));
            v.push(b(cues.alone));
            for side in [prev, next] {
                for c in NEIGHBOUR {
                    v.push(b(side.is_some_and(|j| texts[j].visible(c))));
                }
                v.push(b(side.is_some_and(|j| {
                    texts[j].visible(CcConcept::Year) || facts[j][1] || texts[j].shape[5]
                })));
            }
            debug_assert_eq!(v.len(), cc_field_names().len());
            v
        })
        .collect()
}

/// Whether a field has visible card evidence of its own or from a labelled neighbour (a split
/// number's later boxes, a year select beside the month): `cc` types need it (§12.1, D68: weak
/// signals never decide alone).
pub(crate) fn visible_evidence(g: &GroupRecord) -> Vec<bool> {
    let texts: Vec<CcText> = g.fields.iter().map(CcText::of).collect();
    let visible: Vec<usize> = (0..g.fields.len())
        .filter(|&i| g.fields[i].visible)
        .collect();
    let own: Vec<bool> = g
        .fields
        .iter()
        .zip(&texts)
        .map(|(f, t)| {
            let o = option_facts(&f.options);
            (t.card_evidence() || o.iter().any(|x| *x)) && !t.not_payment()
        })
        .collect();
    let mut out = own.clone();
    for (p, &i) in visible.iter().enumerate() {
        if out[i] {
            continue;
        }
        let f = &g.fields[i];
        let unlabelled = f.label.trim().is_empty() && texts[i].by_source[2].trim().is_empty();
        let prev = p.checked_sub(1).map(|q| visible[q]);
        if unlabelled && prev.is_some_and(|j| own[j] || out[j]) {
            out[i] = true;
        }
    }
    out
}

/// A text field visibly labelled as a card value (and not a loyalty / gift / bank card): never a
/// username or a one-time code (form-fill.md §12.1).
pub(crate) fn card_text(f: &FieldRecord) -> bool {
    // "Security code", "4-digit code", "kod zabezpieczający" are also two-step words: only the
    // card's own names count, and "3 digits" (no one-time code is that short); one-time-code words
    // (SMS, one-time, verification code) veto it (review M1).
    static CVC: OnceLock<Regex> = OnceLock::new();
    let cvc = CVC.get_or_init(|| {
        Regex::new(
            r"\b(cvc\w*|cvv\w*|cvn|csc|card code|card verification|kod (cvv|cvc)|(3|three|trzy) (or 4 |lub 4 )?(digits?|cyfry))\b",
        )
        .expect("cvc regex")
    });
    let t = CcText::of(f);
    let card_word = t.visible(CcConcept::Card) || CcConcept::Card.hit(&t.by_source[1]);
    let strong = [CcConcept::CardNumber, CcConcept::Expiry, CcConcept::Holder]
        .iter()
        .any(|c| t.visible(*c))
        || cvc.is_match(&t.by_source[0])
        || cvc.is_match(&t.by_source[2])
        || (card_word && t.visible(CcConcept::Cvc))
        || t.shape[0]
        || t.shape[1];
    strong
        && !t.not_payment()
        && !t.visible(CcConcept::Login)
        && !t.visible(CcConcept::Pin)
        && !t.visible(CcConcept::Otp)
}

/// One field's input to the card decision.
pub(crate) struct CcScored {
    pub(crate) eligible: bool,
    pub(crate) probs: Vec<f32>,
    pub(crate) max_length: i64,
}

/// Threshold for a card type.
pub(crate) const CC_THRESHOLD: f32 = 0.5;

/// The card decision for one group (form-fill.md §12.1): `(type, score)` per field.
pub(crate) fn decide_cc(fields: &[CcScored]) -> Vec<(Option<CcType>, f32)> {
    let mut out: Vec<(Option<CcType>, f32)> = fields
        .iter()
        .map(|s| {
            if !s.eligible {
                return (None, 0.0);
            }
            let mut best = (None, 0.0f32);
            for (k, p) in s.probs.iter().enumerate() {
                if *p >= CC_THRESHOLD && *p > best.1 {
                    best = (Some(CcType::ALL[k]), *p);
                }
            }
            best
        })
        .collect();
    let prob = |i: usize, t: CcType| {
        let k = CcType::ALL.iter().position(|x| *x == t).unwrap_or(0);
        fields[i].probs.get(k).copied().unwrap_or(0.0)
    };
    // Split number: 3–5 adjacent eligible boxes of 3–6 characters starting at a number field.
    let idx: Vec<usize> = (0..fields.len()).filter(|&i| fields[i].eligible).collect();
    let boxlen = |i: usize| (3..=6).contains(&fields[i].max_length);
    let mut p = 0;
    while p < idx.len() {
        let i = idx[p];
        if out[i].0.is_some_and(CcType::is_number) && boxlen(i) {
            let mut q = p + 1;
            while q < idx.len()
                && q - p < 5
                && boxlen(idx[q])
                && (out[idx[q]].0.is_none_or(CcType::is_number))
                && (out[idx[q]].0.is_some() || prob(idx[q], CcType::CcNumberPart) >= 0.2)
            {
                q += 1;
            }
            if q - p >= 3 {
                for &j in &idx[p..q] {
                    out[j] = (
                        Some(CcType::CcNumberPart),
                        prob(j, CcType::CcNumberPart).max(out[j].1),
                    );
                }
                p = q;
                continue;
            }
        }
        p += 1;
    }
    // A lone box is the whole number; at most one number, expiry and CVC per group (the best).
    let parts = out
        .iter()
        .filter(|o| o.0 == Some(CcType::CcNumberPart))
        .count();
    if parts < 3 {
        for (i, o) in out.iter_mut().enumerate() {
            if o.0 == Some(CcType::CcNumberPart) {
                *o = (Some(CcType::CcNumber), prob(i, CcType::CcNumber));
            }
        }
    }
    for t in [
        CcType::CcNumber,
        CcType::CcExp,
        CcType::CcCvc,
        CcType::CcName,
    ] {
        let ix: Vec<usize> = (0..out.len()).filter(|&i| out[i].0 == Some(t)).collect();
        if ix.len() > 1 {
            let keep = ix
                .iter()
                .copied()
                .max_by(|&a, &c| out[a].1.total_cmp(&out[c].1))
                .unwrap_or(ix[0]);
            for i in ix {
                if i != keep {
                    out[i] = (None, 0.0);
                }
            }
        }
    }
    out
}

/// Whether a group with these answers is a card group (§12.2): a visible number (or a full set of
/// boxes), or a processor frame whose few visible fields all have a card type.
pub(crate) fn card_group(
    types: &[Option<CcType>],
    frame_visible: usize,
    frame_card: usize,
) -> bool {
    let number = types.iter().flatten().any(|t| *t == CcType::CcNumber)
        || types
            .iter()
            .flatten()
            .filter(|t| **t == CcType::CcNumberPart)
            .count()
            >= 3;
    let any = types.iter().any(Option::is_some);
    number || (any && (1..=3).contains(&frame_visible) && frame_card == frame_visible)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serde_names_are_the_wire_names() {
        for t in CcType::ALL {
            let json = serde_json::to_string(&t).unwrap_or_default();
            assert_eq!(json, format!("\"{}\"", t.as_str()), "{t:?}");
            assert_eq!(CcType::parse(t.as_str()), Some(t));
        }
    }

    #[test]
    fn placeholder_shapes() {
        assert!(shape("1234 1234 1234 1234")[0]);
        assert!(shape("0000-0000-0000-0000")[0]);
        assert!(shape("•••• •••• •••• ••••")[0]);
        assert!(shape("3782 822463 10005")[0]);
        assert!(shape("MM / YY")[1]);
        assert!(shape("MM/RR")[1]);
        assert!(shape("mm/yyyy")[1]);
        assert!(shape("CVC")[2]);
        assert!(shape("123")[2]);
        assert!(shape("1234")[3]);
        assert!(!shape("00-000")[1]);
        assert!(!shape("DD/MM/YYYY")[1]);
        assert!(!shape("123456")[2]);
    }

    #[test]
    fn polish_and_english_words() {
        let h = |c: CcConcept, s: &str| c.hit(&norm(s));
        assert!(h(CcConcept::CardNumber, "Numer karty"));
        assert!(h(CcConcept::Expiry, "Data ważności"));
        assert!(h(CcConcept::Expiry, "Ważna do"));
        assert!(h(CcConcept::Cvc, "Kod CVV/CVC"));
        assert!(h(CcConcept::Cvc, "Kod zabezpieczający"));
        assert!(h(CcConcept::Holder, "Imię i nazwisko na karcie"));
        assert!(h(CcConcept::Holder, "Name on card"));
        assert!(h(CcConcept::Holder, "Cardholder name"));
        assert!(h(CcConcept::Loyalty, "Numer karty klienta"));
        assert!(h(CcConcept::Bank, "Numer konta"));
        assert!(!h(CcConcept::Cvc, "Kod pocztowy"));
    }
}
