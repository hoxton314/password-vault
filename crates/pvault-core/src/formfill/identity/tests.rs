//! Identity fill and save (form-fill.md §11): the plan on hand-built records, Polish split, phone
//! formats, dates, selects, capture and the save offer.

use super::*;
use crate::formfill::record::{GroupRecord, LabelSource, Rect};
use crate::formfill::{FieldClass, FieldType, FormIntent, GroupClass, classify};

fn field(input_type: &str, label: &str) -> FieldRecord {
    FieldRecord {
        input_type: input_type.into(),
        label: label.into(),
        label_source: LabelSource::LabelFor,
        max_length: -1,
        rect: Rect {
            x: 0.0,
            y: 0.0,
            w: 200.0,
            h: 30.0,
        },
        visible: true,
        ..FieldRecord::default()
    }
}

fn opts(list: &[(&str, &str)]) -> Vec<OptionRecord> {
    list.iter()
        .map(|(t, v)| OptionRecord {
            text: (*t).into(),
            value: (*v).into(),
        })
        .collect()
}

/// A record with one group, and a classification that types its fields as given (the plan and the
/// capture take the classification as input, so these tests don't depend on the trained weights).
fn page(fields: Vec<(FieldRecord, Option<IdType>)>) -> (PageRecord, Classification) {
    let (recs, types): (Vec<_>, Vec<_>) = fields.into_iter().unzip();
    let page = PageRecord {
        groups: vec![GroupRecord {
            form: true,
            headings: vec![],
            fields: recs,
        }],
        buttons: vec![],
    };
    let class = Classification {
        groups: vec![GroupClass {
            intent: FormIntent::Address,
            intent_score: 0.9,
            identity: true,
            card: false,
            fields: types
                .into_iter()
                .map(|t| FieldClass {
                    field_type: FieldType::Other,
                    score: 1.0,
                    corrected: false,
                    id_type: t,
                    id_score: if t.is_some() { 0.9 } else { 0.0 },
                    cc_type: None,
                    cc_score: 0.0,
                })
                .collect(),
        }],
        submit: vec![],
    };
    (page, class)
}

fn jan() -> IdentityValues {
    let mut v = IdentityValues::default();
    v.given_name = "Jan".into();
    v.family_name = "Kowalski".into();
    v.emails = vec!["jan@example.test".into(), "jk@example.test".into()];
    v.phones = vec!["+48 600 100 200".into()];
    v.line1 = "ul. Marszałkowska 10/5".into();
    v.city = "Warszawa".into();
    v.postal_code = "00-950".into();
    v.country = "PL".into();
    v.birth_date = "1990-04-07".into();
    v
}

fn values(rows: &[PlanRow]) -> Vec<(IdType, Option<String>, Option<Skip>)> {
    rows.iter()
        .map(|r| (r.id_type, r.value.clone(), r.skip))
        .collect()
}

fn s(v: &str) -> Option<String> {
    Some(v.to_owned())
}

#[test]
fn polish_split_form() {
    let (p, c) = page(vec![
        (field("text", "Imię"), Some(IdType::NameGiven)),
        (field("text", "Nazwisko"), Some(IdType::NameFamily)),
        (field("text", "Ulica"), Some(IdType::StreetName)),
        (field("text", "Nr domu"), Some(IdType::HouseNumber)),
        (field("text", "Nr lokalu"), Some(IdType::FlatNumber)),
        (
            FieldRecord {
                max_length: 2,
                ..field("text", "Kod pocztowy")
            },
            Some(IdType::Postcode1),
        ),
        (
            FieldRecord {
                max_length: 3,
                ..field("text", "")
            },
            Some(IdType::Postcode2),
        ),
        (field("text", "Miejscowość"), Some(IdType::City)),
        (field("text", "PESEL"), Some(IdType::NationalId)),
    ]);
    let rows = identity_plan(&p, &c, 0, &jan(), PlanChoice::default());
    assert_eq!(
        values(&rows),
        vec![
            (IdType::NameGiven, s("Jan"), None),
            (IdType::NameFamily, s("Kowalski"), None),
            (IdType::StreetName, s("Marszałkowska"), None),
            (IdType::HouseNumber, s("10"), None),
            (IdType::FlatNumber, s("5"), None),
            (IdType::Postcode1, s("00"), None),
            (IdType::Postcode2, s("950"), None),
            (IdType::City, s("Warszawa"), None),
            (IdType::NationalId, None, Some(Skip::PinField)),
        ]
    );
}

#[test]
fn one_street_field_and_full_name() {
    let mut v = jan();
    v.line2 = "klatka B".into();
    let (p, c) = page(vec![
        (field("text", "Imię i nazwisko"), Some(IdType::NameFull)),
        (field("text", "Adres"), Some(IdType::StreetLine1)),
        (field("text", "Nr domu/lokalu"), Some(IdType::HouseFlat)),
        (field("text", "Kod pocztowy"), Some(IdType::Postcode)),
    ]);
    let rows = identity_plan(&p, &c, 0, &v, PlanChoice::default());
    assert_eq!(
        values(&rows),
        vec![
            (IdType::NameFull, s("Jan Kowalski"), None),
            (
                IdType::StreetLine1,
                s("ul. Marszałkowska 10/5, klatka B"),
                None
            ),
            (IdType::HouseFlat, s("10/5"), None),
            (IdType::Postcode, s("00-950"), None),
        ]
    );
}

#[test]
fn unparsed_street_and_foreign_postcode() {
    let mut v = jan();
    v.line1 = "Rynek".into();
    v.postal_code = "SW1A 1AA".into();
    let (p, c) = page(vec![
        (field("text", "Ulica"), Some(IdType::StreetName)),
        (field("text", "Nr domu"), Some(IdType::HouseNumber)),
        (field("text", "Kod"), Some(IdType::Postcode1)),
        (field("text", ""), Some(IdType::Postcode2)),
    ]);
    let rows = identity_plan(&p, &c, 0, &v, PlanChoice::default());
    assert_eq!(
        values(&rows),
        vec![
            (IdType::StreetName, s("Rynek"), None),
            (IdType::HouseNumber, None, Some(Skip::StreetUnsplit)),
            (IdType::Postcode1, None, Some(Skip::PostcodeUnsplit)),
            (IdType::Postcode2, None, Some(Skip::PostcodeUnsplit)),
        ]
    );
}

#[test]
fn phone_formats() {
    // Split: a calling-code select and the national number.
    let (p, c) = page(vec![
        (
            FieldRecord {
                options: opts(&[("+49", "49"), ("+48", "48"), ("+44", "44")]),
                ..field("select", "Kierunkowy")
            },
            Some(IdType::PhoneCc),
        ),
        (field("tel", "Telefon"), Some(IdType::PhoneNational)),
    ]);
    let rows = identity_plan(&p, &c, 0, &jan(), PlanChoice::default());
    assert_eq!(rows[0].option, Some(1));
    assert_eq!(rows[0].value, s("+48"));
    assert_eq!(rows[1].value, s("600100200"));
    // Whole: international unless the field shows a national format.
    let (p, c) = page(vec![(field("tel", "Phone"), Some(IdType::Phone))]);
    let rows = identity_plan(&p, &c, 0, &jan(), PlanChoice::default());
    assert_eq!(rows[0].value, s("+48 600100200"));
    let (p, c) = page(vec![(
        FieldRecord {
            max_length: 9,
            ..field("tel", "Telefon")
        },
        Some(IdType::Phone),
    )]);
    assert_eq!(
        identity_plan(&p, &c, 0, &jan(), PlanChoice::default())[0].value,
        s("600100200")
    );
    let (p, c) = page(vec![(
        FieldRecord {
            placeholder: "123 456 789".into(),
            ..field("tel", "Telefon")
        },
        Some(IdType::Phone),
    )]);
    assert_eq!(
        identity_plan(&p, &c, 0, &jan(), PlanChoice::default())[0].value,
        s("600100200")
    );
}

#[test]
fn one_email_per_group_and_choice() {
    let (p, c) = page(vec![
        (field("email", "E-mail"), Some(IdType::Email)),
        (field("email", "Powtórz e-mail"), Some(IdType::Email)),
    ]);
    let rows = identity_plan(&p, &c, 0, &jan(), PlanChoice { email: 1, phone: 0 });
    assert_eq!(
        values(&rows),
        vec![
            (IdType::Email, s("jk@example.test"), None),
            (IdType::Email, None, Some(Skip::OnePerGroup)),
        ]
    );
}

#[test]
fn birth_dates() {
    let (p, c) = page(vec![
        (field("date", "Data urodzenia"), Some(IdType::BirthDate)),
        (
            FieldRecord {
                placeholder: "DD.MM.RRRR".into(),
                ..field("text", "Data urodzenia")
            },
            Some(IdType::BirthDate),
        ),
        (field("text", "Date of birth"), Some(IdType::BirthDate)),
        (
            FieldRecord {
                options: opts(&[("Dzień", ""), ("6", "6"), ("7", "7")]),
                ..field("select", "")
            },
            Some(IdType::BirthDay),
        ),
        (
            FieldRecord {
                options: opts(&[("Miesiąc", ""), ("marzec", "3"), ("kwiecień", "4")]),
                ..field("select", "")
            },
            Some(IdType::BirthMonth),
        ),
        (
            FieldRecord {
                options: opts(&[("Rok", ""), ("1991", "1991")]),
                ..field("select", "")
            },
            Some(IdType::BirthYear),
        ),
    ]);
    let rows = identity_plan(&p, &c, 0, &jan(), PlanChoice::default());
    assert_eq!(rows[0].value, s("1990-04-07"));
    assert_eq!(rows[1].value, s("07.04.1990"));
    assert_eq!(rows[2].skip, Some(Skip::DateFormat));
    assert_eq!((rows[3].option, rows[3].value.clone()), (Some(2), s("7")));
    assert_eq!(rows[4].option, Some(2));
    assert_eq!(rows[5].skip, Some(Skip::NoOption));
}

#[test]
fn country_and_region() {
    let mut v = jan();
    v.region = "mazowieckie".into();
    let (p, c) = page(vec![
        (
            FieldRecord {
                options: opts(&[("Wybierz", ""), ("Niemcy", "DE"), ("Polska", "PL")]),
                ..field("select", "Kraj")
            },
            Some(IdType::Country),
        ),
        (
            FieldRecord {
                options: opts(&[("—", ""), ("małopolskie", "12"), ("mazowieckie", "14")]),
                ..field("select", "Województwo")
            },
            Some(IdType::Region),
        ),
        (field("text", "Kraj"), Some(IdType::Country)),
        (
            FieldRecord {
                options: opts(&[("Germany", "de"), ("France", "fr")]),
                ..field("select", "Country")
            },
            Some(IdType::Country),
        ),
    ]);
    let rows = identity_plan(&p, &c, 0, &v, PlanChoice::default());
    assert_eq!(rows[0].option, Some(2));
    assert_eq!(rows[1].option, Some(2));
    assert_eq!(rows[2].value, s("Polska"));
    assert_eq!(rows[3].skip, Some(Skip::NoOption));
}

#[test]
fn not_an_identity_group_gives_nothing() {
    let (p, mut c) = page(vec![(field("text", "Imię"), Some(IdType::NameGiven))]);
    c.groups[0].identity = false;
    assert!(identity_plan(&p, &c, 0, &jan(), PlanChoice::default()).is_empty());
}

#[test]
fn hidden_fields_are_never_planned() {
    let (p, c) = page(vec![
        (field("text", "Imię"), Some(IdType::NameGiven)),
        (
            FieldRecord {
                visible: false,
                ..field("text", "Ulica")
            },
            Some(IdType::StreetLine1),
        ),
    ]);
    let rows = identity_plan(&p, &c, 0, &jan(), PlanChoice::default());
    assert_eq!(rows.len(), 1);
}

#[test]
fn coverage_counts_kinds() {
    let (p, c) = page(vec![
        (field("text", "Imię"), Some(IdType::NameGiven)),
        (field("text", "Firma"), Some(IdType::Company)),
        (field("text", "PESEL"), Some(IdType::NationalId)),
    ]);
    assert_eq!(coverage(&p, &c, 0, &jan().kinds()), 1);
}

fn typed(field: usize, value: &str) -> TypedField {
    TypedField {
        field,
        value: value.into(),
        option_text: String::new(),
        filled: false,
    }
}

#[test]
fn capture_split_polish() {
    let (p, c) = page(vec![
        (field("text", "Imię i nazwisko"), Some(IdType::NameFull)),
        (field("text", "Ulica"), Some(IdType::StreetName)),
        (field("text", "Nr domu"), Some(IdType::HouseNumber)),
        (field("text", "Nr lokalu"), Some(IdType::FlatNumber)),
        (field("text", "Kod"), Some(IdType::Postcode1)),
        (field("text", ""), Some(IdType::Postcode2)),
        (field("text", "Miasto"), Some(IdType::City)),
        (field("text", "Kierunkowy"), Some(IdType::PhoneCc)),
        (field("tel", "Telefon"), Some(IdType::PhoneNational)),
        (field("text", "PESEL"), Some(IdType::NationalId)),
    ]);
    let t = vec![
        typed(0, "Anna Maria Nowak"),
        typed(1, "Długa"),
        typed(2, "3"),
        typed(3, "12"),
        typed(4, "31"),
        typed(5, "042"),
        typed(6, "Kraków"),
        typed(7, "+48"),
        typed(8, "501 002 003"),
        typed(9, "90010112345"),
    ];
    let cap = capture(&p, &c, 0, &t).unwrap_or_else(|| unreachable!());
    assert_eq!(cap.given_name, "Anna Maria");
    assert_eq!(cap.family_name, "Nowak");
    assert_eq!(cap.line1, "Długa 3/12");
    assert_eq!(cap.postal_code, "31-042");
    assert_eq!(cap.country, "PL");
    assert_eq!(cap.phone, "+48 501 002 003");
    // ID numbers are never captured (§11.3): nothing of the PESEL anywhere.
    let json = serde_json::to_string(&cap).unwrap_or_default();
    assert!(!json.contains("90010112345"));
    // No address → no capture.
    assert!(capture(&p, &c, 0, &t[..1]).is_none());
}

fn candidate(v: IdentityValues) -> Candidate {
    Candidate {
        vault_id: "v".into(),
        item_id: "i".into(),
        title: "Jan".into(),
        sensitive: false,
        values: v,
    }
}

fn cap_of(v: &IdentityValues) -> Captured {
    let mut c = Captured::default();
    c.given_name = v.given_name.clone();
    c.family_name = v.family_name.clone();
    c.email = v.emails.first().cloned().unwrap_or_default();
    c.phone = v.phones.first().cloned().unwrap_or_default();
    c.line1 = v.line1.clone();
    c.city = v.city.clone();
    c.postal_code = v.postal_code.clone();
    c.country = v.country.clone();
    c
}

#[test]
fn save_offers() {
    let j = jan();
    // The same values, written differently: no offer.
    let mut c = cap_of(&j);
    c.line1 = "Marszałkowska 10 m. 5".into();
    c.phone = "600-100-200".into();
    c.email = "JAN@example.test".into();
    assert_eq!(
        save_offer(&c, &[candidate(jan())]).kind,
        SaveOfferKind::None
    );
    // Same address, a new phone: update (add).
    c.phone = "+48 700 000 000".into();
    let o = save_offer(&c, &[candidate(jan())]);
    assert_eq!(o.kind, SaveOfferKind::Update);
    let ch = &o.update.as_ref().unwrap_or_else(|| unreachable!()).changes;
    assert_eq!(ch.len(), 1);
    assert_eq!((ch[0].key.as_str(), ch[0].mode.as_str()), ("phone", "add"));
    // Same name, a new address: update (replace the address).
    let mut c = cap_of(&j);
    c.line1 = "Długa 3".into();
    c.city = "Kraków".into();
    c.postal_code = "31-042".into();
    let o = save_offer(&c, &[candidate(jan())]);
    assert_eq!(o.kind, SaveOfferKind::Update);
    let ch = &o.update.as_ref().unwrap_or_else(|| unreachable!()).changes;
    assert_eq!(ch[0].key, "address");
    assert_eq!(ch[0].mode, "replace");
    // Nobody alike: a new identity, titled by the name.
    let mut c = cap_of(&j);
    c.given_name = "Ewa".into();
    c.email = "ewa@example.test".into();
    c.line1 = "Krótka 1".into();
    let o = save_offer(&c, &[candidate(jan())]);
    assert_eq!(o.kind, SaveOfferKind::New);
    assert_eq!(o.new_title, "Ewa Kowalski");
    // No country and no Polish postcode: the bar asks.
    c.country = String::new();
    c.postal_code = "SW1A 1AA".into();
    assert!(save_offer(&c, &[]).needs_country);
}

#[test]
fn classify_answers_identity_and_keeps_logins() {
    // A real classification: a delivery form is an identity group; a login form is not.
    let mut rec = PageRecord {
        groups: vec![GroupRecord {
            form: true,
            headings: vec!["Adres dostawy".into()],
            fields: vec![
                field("text", "Imię"),
                field("text", "Nazwisko"),
                field("text", "Ulica i numer"),
                field("text", "Kod pocztowy"),
                field("text", "Miejscowość"),
                field("tel", "Telefon"),
            ],
        }],
        buttons: vec![],
    };
    let c = classify(&rec);
    assert!(c.groups[0].identity);
    let types: Vec<Option<IdType>> = c.groups[0].fields.iter().map(|f| f.id_type).collect();
    assert_eq!(
        types,
        vec![
            Some(IdType::NameGiven),
            Some(IdType::NameFamily),
            Some(IdType::StreetLine1),
            Some(IdType::Postcode),
            Some(IdType::City),
            Some(IdType::Phone),
        ]
    );
    rec.groups[0].headings = vec!["Zaloguj się".into()];
    rec.groups[0].fields = vec![field("email", "E-mail"), field("password", "Hasło")];
    let c = classify(&rec);
    assert!(!c.groups[0].identity);
    assert_eq!(c.groups[0].fields[0].field_type, FieldType::Username);
    assert_eq!(c.groups[0].fields[0].id_type, None);
    assert_eq!(c.groups[0].fields[1].id_type, None);
}

#[test]
fn review_fixes_names_line2_filled() {
    // M3: a stored middle name matches a full name with it; a one-word name never replaces.
    let mut v = jan();
    v.middle_name = "Maria".into();
    let mut c = cap_of(&v);
    c.given_name = "Jan Maria".into();
    assert_eq!(
        save_offer(&c, &[candidate(v.clone())]).kind,
        SaveOfferKind::None
    );
    let mut c1 = cap_of(&v);
    c1.given_name = "Kowalski".into();
    c1.family_name = String::new();
    assert!(changes(&c1, &v).iter().all(|x| x.key != "name"));
    // M4: no line-2 field on the form → the stored line 2 isn't contradicted …
    let mut v2 = jan();
    v2.line2 = "klatka B".into();
    let c2 = cap_of(&jan());
    assert!(changes(&c2, &v2).is_empty());
    // … and the plan's joined single-field value counts as the same address.
    let mut c3 = cap_of(&jan());
    c3.line1 = "ul. Marszałkowska 10/5, klatka B".into();
    assert!(changes(&c3, &v2).iter().all(|x| x.key != "address"));
    // M5: vault-filled values find the identity but are never offered as changes.
    let mut c4 = cap_of(&jan());
    c4.line1 = "Długa 3".into();
    c4.city = "Kraków".into();
    c4.postal_code = "31-042".into();
    c4.phone = "+48 700 000 000".into();
    c4.filled = vec!["name".into(), "email".into(), "phone".into()];
    let o = save_offer(&c4, &[candidate(jan())]);
    assert_eq!(o.kind, SaveOfferKind::Update);
    let ch = &o.update.as_ref().unwrap_or_else(|| unreachable!()).changes;
    assert_eq!(ch.len(), 1);
    assert_eq!(ch[0].key, "address");
}

#[test]
fn capture_needs_a_typed_address() {
    let (p, c) = page(vec![
        (field("text", "Imię i nazwisko"), Some(IdType::NameFull)),
        (field("text", "Adres"), Some(IdType::StreetLine1)),
        (field("text", "Kod"), Some(IdType::Postcode)),
        (field("text", "Miasto"), Some(IdType::City)),
    ]);
    let f = |field: usize, value: &str, filled: bool| TypedField {
        field,
        value: value.into(),
        option_text: String::new(),
        filled,
    };
    // Everything vault-filled and unchanged: nothing to offer.
    let all = vec![
        f(0, "Jan Kowalski", true),
        f(1, "Marszałkowska 10/5", true),
        f(2, "00-950", true),
        f(3, "Warszawa", true),
    ];
    assert!(capture(&p, &c, 0, &all).is_none());
    // A typed street: the address counts as typed; the name stays filled (matching only).
    let mut some = all.clone();
    some[1] = f(1, "Długa 3", false);
    let cap = capture(&p, &c, 0, &some).unwrap_or_else(|| unreachable!());
    assert_eq!(cap.filled, vec!["name".to_owned()]);
}

#[test]
fn months_by_text_and_phone_length() {
    // L4: zero-based values: the text decides.
    let o = opts(&[("January", "0"), ("February", "1")]);
    assert_eq!(o.iter().position(|x| month_option(x, 1)), Some(0));
    // L5: an international number that doesn't fit falls back to E.164 without the space.
    let (p, c) = page(vec![(
        FieldRecord {
            max_length: 12,
            ..field("tel", "Phone")
        },
        Some(IdType::Phone),
    )]);
    assert_eq!(
        identity_plan(&p, &c, 0, &jan(), PlanChoice::default())[0].value,
        s("+48600100200")
    );
}
