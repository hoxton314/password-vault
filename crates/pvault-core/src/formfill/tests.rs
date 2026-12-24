use super::features::{field_names, group_names};
use super::*;

fn field(t: &str, label: &str) -> FieldRecord {
    FieldRecord {
        input_type: t.to_owned(),
        label: label.to_owned(),
        label_source: if label.is_empty() {
            LabelSource::None
        } else {
            LabelSource::LabelFor
        },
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

fn types(c: &Classification) -> Vec<FieldType> {
    c.groups[0].fields.iter().map(|f| f.field_type).collect()
}

#[test]
fn weight_names_exist() {
    for (model, _, ws) in weights::FIELD {
        assert!(FieldType::parse(model).is_some(), "{model}");
        for (n, _) in *ws {
            assert!(
                field_names().iter().any(|x| x == n),
                "unknown field feature {n}"
            );
        }
    }
    for (model, _, ws) in weights::INTENT {
        assert!(FormIntent::parse(model).is_some(), "{model}");
        for (n, _) in *ws {
            assert!(
                group_names().iter().any(|x| x == n),
                "unknown group feature {n}"
            );
        }
    }
}

#[test]
fn polish_login() {
    let p = page(
        &["Logowanie"],
        vec![
            field("text", "Numer klienta lub login"),
            field("password", "Hasło"),
        ],
        &["Zaloguj się"],
    );
    let c = classify(&p);
    assert_eq!(types(&c), [FieldType::Username, FieldType::CurrentPassword]);
    assert_eq!(c.groups[0].intent, FormIntent::Login);
    assert_eq!(c.submit, [true]);
}

#[test]
fn signup_with_confirm() {
    let p = page(
        &["Create your account"],
        vec![
            field("email", "Email"),
            field("password", "Password"),
            field("password", "Confirm password"),
        ],
        &["Sign up"],
    );
    let c = classify(&p);
    assert_eq!(
        types(&c),
        [
            FieldType::Username,
            FieldType::NewPassword,
            FieldType::ConfirmPassword
        ]
    );
    assert_eq!(c.groups[0].intent, FormIntent::Signup);
}

#[test]
fn change_three_fields() {
    let p = page(
        &["Zmiana hasła"],
        vec![
            field("password", "Obecne hasło"),
            field("password", "Nowe hasło"),
            field("password", "Powtórz nowe hasło"),
        ],
        &["Zapisz"],
    );
    let c = classify(&p);
    assert_eq!(
        types(&c),
        [
            FieldType::CurrentPassword,
            FieldType::NewPassword,
            FieldType::ConfirmPassword
        ]
    );
    assert_eq!(c.groups[0].intent, FormIntent::ChangePassword);
}

#[test]
fn otp_and_not_otp() {
    let mut code = field("text", "Kod SMS");
    code.max_length = 6;
    code.numeric = true;
    let c = classify(&page(&["Weryfikacja"], vec![code], &["Potwierdź"]));
    assert_eq!(types(&c), [FieldType::Otp]);
    let c = classify(&page(
        &[],
        vec![field("text", "Kod pocztowy"), field("text", "Kod rabatowy")],
        &[],
    ));
    assert_eq!(types(&c), [FieldType::Other, FieldType::Other]);
}

/// Pages that ask for a mailed or texted code without `autocomplete="one-time-code"`.
#[test]
fn otp_by_words() {
    let shaped = |label: &str| {
        let mut f = field("text", label);
        f.max_length = 6;
        f
    };
    let numeric = |label: &str| {
        let mut f = field("text", label);
        f.numeric = true;
        f
    };
    let hinted = |hint: &str| {
        let mut f = numeric("");
        f.placeholder = hint.to_owned();
        f
    };
    let yes: Vec<(&[&str], FieldRecord, &[&str])> = vec![
        (
            &["Wpisz kod"],
            field("text", "Kod jednorazowy"),
            &["Zaloguj się"],
        ),
        (&[], field("text", "Kod jednorazowy"), &[]),
        (&[], field("text", "Kod weryfikacyjny"), &["Dalej"]),
        (&[], field("tel", "Verification code"), &["Continue"]),
        (
            &["Check your email"],
            field("text", "One-time code"),
            &["Log in"],
        ),
        (
            &["Sprawdź skrzynkę"],
            field("text", "Kod z e-maila"),
            &["Dalej"],
        ),
        (&["Wpisz kod"], field("text", "Kod"), &["Dalej"]),
        (
            &["Enter the code we sent you"],
            field("text", "Code"),
            &["Next"],
        ),
        (&[], shaped("Wpisz kod"), &["Zaloguj się"]),
        (&[], numeric("Enter code"), &["Next"]),
        (&["Wpisz 6-cyfrowy kod"], hinted("000000"), &["Dalej"]),
        (&["Two-step verification"], hinted(""), &["Submit"]),
    ];
    for (headings, f, buttons) in yes {
        let c = classify(&page(headings, vec![f.clone()], buttons));
        assert_eq!(types(&c), [FieldType::Otp], "{headings:?} {f:?}");
    }
    let no: Vec<(&[&str], FieldRecord, &[&str])> = vec![
        (&["Koszyk"], shaped("Kod rabatowy"), &["Zastosuj"]),
        (&["Koszyk"], field("text", "Kod"), &["Zastosuj"]),
        (
            &["Masz kod rabatowy?"],
            field("text", "Wpisz kod"),
            &["Zastosuj"],
        ),
        (&["Dostawa"], shaped("Kod pocztowy"), &["Dalej"]),
        (&["Enter your ZIP code"], shaped("ZIP code"), &["Check"]),
        (&["Szukaj"], numeric("Kod produktu"), &["Szukaj"]),
        (&["Logowanie"], numeric("Kod klienta"), &["Dalej"]),
        (&["Kontakt"], numeric("Kod kraju"), &["Wyślij"]),
        (&[], field("text", "Kod z obrazka"), &["Wyślij"]),
        (
            &["Zweryfikuj konto"],
            field("text", "Numer telefonu"),
            &["Dalej"],
        ),
        (
            &["Verify your account"],
            field("email", "Email"),
            &["Send code"],
        ),
        (&["Newsletter"], hinted(""), &["Zapisz się"]),
        (&["Redeem"], field("text", "Gift card code"), &["Redeem"]),
    ];
    for (headings, f, buttons) in no {
        let c = classify(&page(headings, vec![f.clone()], buttons));
        assert_ne!(types(&c), [FieldType::Otp], "{headings:?} {f:?}");
    }
}

#[test]
fn otp_digit_boxes() {
    let boxes = |n: usize| -> Vec<FieldRecord> {
        (0..n)
            .map(|_| {
                let mut f = field("text", "");
                f.max_length = 1;
                f
            })
            .collect()
    };
    let c = classify(&page(&["Wpisz kod"], boxes(6), &["Dalej"]));
    assert_eq!(types(&c), [FieldType::Otp; 6]);
    // a crossword, a serial number
    let c = classify(&page(&["Krzyżówka"], boxes(6), &["Sprawdź"]));
    assert!(!types(&c).contains(&FieldType::Otp));
}

#[test]
fn visible_label_beats_attributes() {
    let mut f = field("text", "Szukaj w pomocy");
    f.attrs = "username login".to_owned();
    f.autocomplete = "username".to_owned();
    let c = classify(&page(&[], vec![f], &[]));
    assert_eq!(types(&c), [FieldType::Other]);
}

#[test]
fn invisible_is_other() {
    let mut f = field("password", "Hasło");
    f.visible = false;
    let c = classify(&page(&[], vec![field("text", "Login"), f], &[]));
    assert_eq!(c.groups[0].fields[1].field_type, FieldType::Other);
}

#[test]
fn limits() {
    assert_eq!(PageRecord::from_json("[]"), Err(RecordError::Malformed));
    let big = PageRecord {
        groups: vec![GroupRecord {
            fields: vec![FieldRecord::default(); MAX_FIELDS + 1],
            ..GroupRecord::default()
        }],
        buttons: vec![],
    };
    assert_eq!(big.check(), Err(RecordError::TooLarge));
    let long = page(&[], vec![field("text", &"a".repeat(MAX_STR + 1))], &[]);
    assert_eq!(long.check(), Err(RecordError::TooLarge));
    let bad_group = PageRecord {
        groups: vec![],
        buttons: vec![ButtonRecord {
            group: Some(0),
            ..ButtonRecord::default()
        }],
    };
    assert_eq!(bad_group.check(), Err(RecordError::Malformed));
    let ok = classify_json(
        r#"{"groups":[{"fields":[{"input_type":"password","label":"Hasło","visible":true}]}]}"#,
    )
    .unwrap();
    assert!(ok.contains("current_password"));
}

#[test]
fn explain_names_features() {
    let p = page(&[], vec![field("password", "Hasło")], &[]);
    let e = explain(&p, 3);
    assert!(
        e[0][0]
            .top
            .iter()
            .all(|(_, n, _)| field_names().contains(n))
    );
}

#[test]
fn cc_weight_names_exist() {
    for (model, _, ws) in weights::CC_FIELD {
        assert!(CcType::parse(model).is_some(), "{model}");
        for (n, _) in *ws {
            assert!(
                super::cardclass::cc_field_names().iter().any(|x| x == n),
                "unknown card feature {n}"
            );
        }
    }
    assert_eq!(
        weights::CC_FIELD.len(),
        CcType::ALL.len(),
        "every card head trained"
    );
}

fn ccs(c: &Classification) -> Vec<Option<CcType>> {
    c.groups[0].fields.iter().map(|f| f.cc_type).collect()
}

#[test]
fn polish_card_form() {
    let mut exp = field("text", "Data ważności");
    exp.placeholder = "MM/RR".into();
    let mut cvv = field("password", "Kod CVV");
    cvv.max_length = 3;
    let p = page(
        &["Płatność kartą"],
        vec![
            field("text", "Numer karty"),
            field("text", "Imię i nazwisko na karcie"),
            exp,
            cvv,
        ],
        &["Zapłać"],
    );
    let c = classify(&p);
    assert_eq!(
        ccs(&c),
        [
            Some(CcType::CcNumber),
            Some(CcType::CcName),
            Some(CcType::CcExp),
            Some(CcType::CcCvc)
        ]
    );
    assert!(
        types(&c).iter().all(|t| *t == FieldType::Other),
        "{:?}",
        types(&c)
    );
    assert!(
        c.groups[0].fields.iter().all(|f| f.id_type.is_none()),
        "no identity type on a card field"
    );
    assert!(c.groups[0].card);
    assert_eq!(c.groups[0].intent, FormIntent::Payment);
}

#[test]
fn card_words_in_a_login_stay_login() {
    // A loyalty card number is the account identifier, never a payment card.
    let p = page(
        &["Zaloguj się"],
        vec![
            field("text", "Numer karty klienta"),
            field("password", "Hasło"),
        ],
        &["Zaloguj"],
    );
    let c = classify(&p);
    assert_eq!(types(&c), [FieldType::Username, FieldType::CurrentPassword]);
    assert_eq!(ccs(&c), [None, None]);
    assert!(!c.groups[0].card);
}

#[test]
fn weak_signals_alone_make_no_card_field() {
    // No visible label, placeholder or neighbour: aria-label and autocomplete only (D68).
    let mut f = field("text", "");
    f.aria = "Card number".into();
    f.autocomplete = "cc-number".into();
    f.attrs = "cardnumber".into();
    let c = classify(&page(&[], vec![f], &[]));
    assert_eq!(ccs(&c), [None]);
    assert!(!c.groups[0].card);
}

#[test]
fn processor_frame_with_one_field_is_a_card_group() {
    // A Stripe-style CVC frame: one input, placeholder "CVC" (visible), aria-label.
    let mut f = field("text", "");
    f.placeholder = "CVC".into();
    f.aria = "Credit or debit card CVC/CVV".into();
    let c = classify(&page(&[], vec![f.clone()], &[]));
    assert_eq!(ccs(&c), [Some(CcType::CcCvc)]);
    assert!(c.groups[0].card, "a frame whose only field is a card field");
    // The same field next to a non-card field is no card group (no number).
    let c = classify(&page(&[], vec![f, field("text", "Kod rabatowy")], &[]));
    assert!(!c.groups[0].card);
}

#[test]
fn a_two_factor_security_code_is_no_cvc() {
    let p = page(
        &["Two-step verification"],
        vec![field("text", "Security code")],
        &["Verify"],
    );
    let c = classify(&p);
    assert_eq!(ccs(&c), [None]);
}

#[test]
fn hidden_card_field_gets_nothing() {
    let mut h = field("text", "Numer karty");
    h.visible = false;
    let c = classify(&page(
        &["Płatność"],
        vec![h, field("text", "Numer karty")],
        &[],
    ));
    assert_eq!(ccs(&c), [None, Some(CcType::CcNumber)]);
    assert_eq!(c.groups[0].fields[0].field_type, FieldType::Other);
}

#[test]
fn one_time_code_wording_is_no_card_field() {
    // Review M1: digit counts and "kod zabezpieczający" are also two-step words.
    for (label, heading) in [
        ("Enter the 4-digit code", "Verify it's you"),
        ("Kod zabezpieczający z SMS", "Weryfikacja"),
        ("Wpisz 4 cyfry", "Potwierdź logowanie"),
    ] {
        let mut f = field("text", label);
        f.max_length = 4;
        f.numeric = true;
        let c = classify(&page(&[heading], vec![f], &["Dalej"]));
        assert!(
            !super::cardclass::card_text(
                &page(&[], vec![field("text", label)], &[]).groups[0].fields[0]
            ),
            "{label}"
        );
        assert_eq!(ccs(&c), [None], "{label}");
    }
}

#[test]
fn unlabelled_field_near_a_loyalty_word_is_no_card_field() {
    let mut f = field("text", "");
    f.near = "Numer karty klienta".into();
    let c = classify(&page(&[], vec![f], &[]));
    assert_eq!(ccs(&c), [None]);
}

/// Boxes that say what they are in every way but `maxlength` (Spotify's sign-in code, 2026-12).
#[test]
fn otp_boxes_without_maxlength() {
    let boxes = |aria: &str, token: &str, w: f64| -> Vec<FieldRecord> {
        (0..6u8)
            .map(|i| {
                let mut f = field("text", "");
                f.aria = aria.replace('#', &(i + 1).to_string());
                f.autocomplete = token.to_owned();
                f.numeric = true;
                f.rect = Rect {
                    x: 100.0 + (w + 12.0) * f64::from(i),
                    y: 226.0,
                    w,
                    h: 52.0,
                };
                f
            })
            .collect()
    };
    let otc = "one-time-code";
    for (heading, aria, token) in [
        (
            "Podaj kod wysłany na adres jan@example.com",
            "Cyfra # z 6",
            otc,
        ),
        ("Podaj kod wysłany na adres j***n@e*****e.com", "", ""),
        ("Podaj kod wysłany na adres j n@e e.com", "", ""),
        ("Enter the code we sent to ja @gmail.com", "", ""),
        ("Enter the code sent to jan@example.com", "Digit # of 6", ""),
        ("Witaj ponownie", "Cyfra # z 6", ""),
        ("", "", otc),
    ] {
        let c = classify(&page(&[heading], boxes(aria, token, 44.0), &["Dalej"]));
        assert_eq!(types(&c), [FieldType::Otp; 6], "{heading} {aria} {token}");
    }
    for (heading, aria, token, w) in [
        // small boxes that say nothing about a code
        ("Lotto", "", "", 44.0),
        ("Wymiary", "Wymiar #", "", 44.0),
        // ordinary fields, with the token to keep suggestions away
        ("Twoje dane", "", otc, 300.0),
    ] {
        let c = classify(&page(&[heading], boxes(aria, token, w), &["Dalej"]));
        assert!(!types(&c).contains(&FieldType::Otp), "{heading} {aria}");
    }
}

/// `autocomplete="one-time-code"` counts when nothing the user sees speaks against it.
#[test]
fn otp_by_token() {
    let marked = |label: &str, numeric: bool| {
        let mut f = field("text", label);
        f.autocomplete = "one-time-code".to_owned();
        f.numeric = numeric;
        f
    };
    for (heading, f) in [
        ("", marked("", true)),
        ("Enter the code sent to jan@example.com", marked("", false)),
        ("", marked("Kod", false)),
    ] {
        let c = classify(&page(&[heading], vec![f], &["Dalej"]));
        assert_eq!(types(&c), [FieldType::Otp], "{heading}");
    }
    for f in [
        marked("Szukaj", false),
        marked("Imię i nazwisko", false),
        marked("Kod pocztowy", true),
        marked("Kod rabatowy", false),
        marked("Numer telefonu", true),
    ] {
        let c = classify(&page(&[], vec![f.clone()], &["Dalej"]));
        assert_ne!(types(&c), [FieldType::Otp], "{}", f.label);
    }
}
