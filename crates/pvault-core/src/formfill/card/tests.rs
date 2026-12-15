//! Card fill and save (form-fill.md §12): Luhn, brands, formats, split numbers, the preview (no
//! secret in it), the all-or-nothing fill of the previewed fields only, capture and the save offer.

use super::*;
use crate::formfill::record::{GroupRecord, LabelSource, Rect};
use crate::formfill::{FieldClass, FieldType, FormIntent, GroupClass};

const VISA: &str = "4242424242424242";
const AMEX: &str = "378282246310005";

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

fn ml(mut f: FieldRecord, n: i64) -> FieldRecord {
    f.max_length = n;
    f
}

fn ph(mut f: FieldRecord, p: &str) -> FieldRecord {
    f.placeholder = p.into();
    f
}

fn opts(mut f: FieldRecord, list: &[(&str, &str)]) -> FieldRecord {
    f.options = list
        .iter()
        .map(|(t, v)| OptionRecord {
            text: (*t).into(),
            value: (*v).into(),
        })
        .collect();
    f
}

/// One card group typed as given (the mapping takes the classification as input).
fn page(fields: Vec<(FieldRecord, Option<CcType>)>) -> (PageRecord, Classification) {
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
            intent: FormIntent::Payment,
            intent_score: 0.9,
            identity: false,
            card: true,
            fields: types
                .into_iter()
                .map(|t| FieldClass {
                    field_type: FieldType::Other,
                    score: 1.0,
                    corrected: false,
                    id_type: None,
                    id_score: 0.0,
                    cc_type: t,
                    cc_score: if t.is_some() { 0.9 } else { 0.0 },
                })
                .collect(),
        }],
        submit: vec![],
    };
    (page, class)
}

fn meta(number: &str) -> CardMeta {
    let d = digits_of(number);
    CardMeta {
        brand: brand_of_number(&d).into(),
        last4: d[d.len() - 4..].into(),
        exp_month: Some(8),
        exp_year: Some(2028),
        cardholder: "Jan Kowalski".into(),
        has_cvv: true,
        cvv_len: 3,
        number_len: d.len(),
        number_ok: number_ok(&d),
    }
}

fn values(number: &str) -> CardValues {
    CardValues {
        number: number.into(),
        exp_month: Some(8),
        exp_year: Some(2028),
        cardholder: "Jan Kowalski".into(),
        brand: brand_of_number(&digits_of(number)).into(),
        cvv: "123".into(),
    }
}

const NOW: (u64, u8) = (2026, 11);

#[test]
fn luhn_and_lengths() {
    assert!(luhn_ok(VISA));
    assert!(luhn_ok(AMEX));
    assert!(luhn_ok("5555555555554444"));
    assert!(!luhn_ok("4242424242424241"));
    assert!(!luhn_ok(""));
    assert!(!luhn_ok("4242 4242"));
    assert!(number_ok(VISA));
    assert!(!number_ok("42424242424"), "11 digits");
    assert!(!number_ok("0"), "too short even though Luhn-valid");
}

#[test]
fn brands_by_prefix() {
    assert_eq!(brand_of_number(VISA), "visa");
    assert_eq!(brand_of_number(AMEX), "amex");
    assert_eq!(brand_of_number("5555555555554444"), "mastercard");
    assert_eq!(brand_of_number("2223003122003222"), "mastercard");
    assert_eq!(brand_of_number("6011111111111117"), "discover");
    assert_eq!(brand_of_number("3530111333300000"), "jcb");
    assert_eq!(brand_of_number("30569309025904"), "diners");
    assert_eq!(brand_of_number("6200000000000005"), "unionpay");
    assert_eq!(brand_of_number("9999999999999995"), "");
}

#[test]
fn year_month_of_unix_time() {
    assert_eq!(year_month(0), (1970, 1));
    // 2026-11-21T12:00:00Z
    assert_eq!(year_month(1_795_262_400_000), (2026, 11));
    // 2028-02-29T00:00:00Z
    assert_eq!(year_month(1_835_395_200_000), (2028, 2));
}

#[test]
fn preview_has_no_secret_and_fill_formats() {
    let (p, c) = page(vec![
        (
            ph(field("text", "Numer karty"), "1234 1234 1234 1234"),
            Some(CcType::CcNumber),
        ),
        (
            field("text", "Imię i nazwisko na karcie"),
            Some(CcType::CcName),
        ),
        (
            ph(field("text", "Data ważności"), "MM / RR"),
            Some(CcType::CcExp),
        ),
        (ml(field("password", "CVC"), 3), Some(CcType::CcCvc)),
        (field("text", "Kod rabatowy"), None),
    ]);
    let pv = card_preview(&p, &c, 0, &meta(VISA), NOW);
    assert!(pv.fillable && !pv.expired);
    assert_eq!(pv.rows.len(), 4);
    let json = serde_json::to_string(&pv).unwrap_or_default();
    assert!(
        !json.contains("4242424242"),
        "the preview never holds the number"
    );
    assert!(!json.contains("123"), "nor the CVV");
    assert_eq!(pv.rows[0].display, "Visa •••• 4242");
    assert_eq!(pv.rows[3].display, "•••");
    let fields: Vec<usize> = pv.rows.iter().map(|r| r.field).collect();
    let rows = card_fill(&p, &c, 0, &values(VISA), &fields).unwrap_or_default();
    let v: Vec<&str> = rows.iter().map(|r| r.value.as_str()).collect();
    assert_eq!(v, ["4242 4242 4242 4242", "Jan Kowalski", "08 / 28", "123"]);
}

#[test]
fn fill_writes_only_the_previewed_fields() {
    let (p, c) = page(vec![
        (field("text", "Card number"), Some(CcType::CcNumber)),
        (field("text", "CVC"), Some(CcType::CcCvc)),
    ]);
    let rows = card_fill(&p, &c, 0, &values(VISA), &[0]).unwrap_or_default();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].value, VISA);
    // A field that isn't a card field: refused, nothing filled.
    let (p2, c2) = page(vec![
        (field("text", "Card number"), Some(CcType::CcNumber)),
        (field("text", "Promo"), None),
    ]);
    assert_eq!(
        card_fill(&p2, &c2, 0, &values(VISA), &[0, 1]),
        Err(CardFillError::PageChanged)
    );
}

#[test]
fn not_a_card_group_gets_nothing() {
    let (p, mut c) = page(vec![(field("text", "Card number"), Some(CcType::CcNumber))]);
    c.groups[0].card = false;
    assert!(card_preview(&p, &c, 0, &meta(VISA), NOW).rows.is_empty());
    assert_eq!(
        card_fill(&p, &c, 0, &values(VISA), &[0]),
        Err(CardFillError::PageChanged)
    );
}

#[test]
fn hidden_card_field_is_never_listed() {
    let mut hidden = field("text", "Numer karty");
    hidden.visible = false;
    let (p, c) = page(vec![
        (hidden, Some(CcType::CcNumber)),
        (field("text", "Numer karty"), Some(CcType::CcNumber)),
    ]);
    let pv = card_preview(&p, &c, 0, &meta(VISA), NOW);
    assert_eq!(pv.rows.iter().map(|r| r.field).collect::<Vec<_>>(), [1]);
    assert_eq!(
        card_fill(&p, &c, 0, &values(VISA), &[0]),
        Err(CardFillError::PageChanged)
    );
}

#[test]
fn bad_number_blocks_the_fill() {
    let bad = "4242424242424241";
    let (p, c) = page(vec![
        (field("text", "Card number"), Some(CcType::CcNumber)),
        (field("text", "CVC"), Some(CcType::CcCvc)),
    ]);
    let pv = card_preview(&p, &c, 0, &meta(bad), NOW);
    assert_eq!(pv.rows[0].skip, Some(CardSkip::BadNumber));
    assert!(!pv.fillable);
    assert_eq!(
        card_fill(&p, &c, 0, &values(bad), &[0, 1]),
        Err(CardFillError::BadNumber)
    );
}

#[test]
fn number_formats_and_maxlength() {
    let (p, c) = page(vec![(
        ml(field("text", "Card number"), 16),
        Some(CcType::CcNumber),
    )]);
    assert_eq!(
        card_fill(&p, &c, 0, &values(VISA), &[0]).unwrap_or_default()[0].value,
        VISA
    );
    // Grouped placeholder but no room for spaces: digits.
    let (p, c) = page(vec![(
        ml(ph(field("text", "Card number"), "0000 0000 0000 0000"), 16),
        Some(CcType::CcNumber),
    )]);
    assert_eq!(
        card_fill(&p, &c, 0, &values(VISA), &[0]).unwrap_or_default()[0].value,
        VISA
    );
    // Amex grouping with dashes.
    let (p, c) = page(vec![(
        ph(field("text", "Card number"), "0000-000000-00000"),
        Some(CcType::CcNumber),
    )]);
    assert_eq!(
        card_fill(&p, &c, 0, &values(AMEX), &[0]).unwrap_or_default()[0].value,
        "3782-822463-10005"
    );
    // Too short a field.
    let (p, c) = page(vec![(
        ml(field("text", "Card number"), 12),
        Some(CcType::CcNumber),
    )]);
    assert_eq!(
        card_preview(&p, &c, 0, &meta(VISA), NOW).rows[0].skip,
        Some(CardSkip::DoesntFit)
    );
    assert_eq!(
        card_fill(&p, &c, 0, &values(VISA), &[0]),
        Err(CardFillError::DoesntFit)
    );
}

#[test]
fn split_number_boxes() {
    let boxes = |n: usize, l: i64| -> Vec<(FieldRecord, Option<CcType>)> {
        (0..n)
            .map(|_| (ml(field("text", ""), l), Some(CcType::CcNumberPart)))
            .collect()
    };
    let (p, c) = page(boxes(4, 4));
    let rows = card_fill(&p, &c, 0, &values(VISA), &[0, 1, 2, 3]).unwrap_or_default();
    assert_eq!(
        rows.iter().map(|r| r.value.as_str()).collect::<Vec<_>>(),
        ["4242", "4242", "4242", "4242"]
    );
    // Amex into 3 boxes of 4/6/5.
    let mut f = boxes(3, 6);
    f[0].0.max_length = 4;
    f[2].0.max_length = 5;
    let (p, c) = page(f);
    let rows = card_fill(&p, &c, 0, &values(AMEX), &[0, 1, 2]).unwrap_or_default();
    assert_eq!(
        rows.iter().map(|r| r.value.as_str()).collect::<Vec<_>>(),
        ["3782", "822463", "10005"]
    );
    // Amex into 4 boxes of 4: doesn't fit, refused.
    let (p, c) = page(boxes(4, 4));
    assert_eq!(
        card_preview(&p, &c, 0, &meta(AMEX), NOW).rows[0].skip,
        Some(CardSkip::DoesntFit)
    );
    assert_eq!(
        card_fill(&p, &c, 0, &values(AMEX), &[0, 1, 2, 3]),
        Err(CardFillError::DoesntFit)
    );
}

#[test]
fn expiry_formats() {
    let one = |f: FieldRecord| {
        let (p, c) = page(vec![(f, Some(CcType::CcExp))]);
        card_fill(&p, &c, 0, &values(VISA), &[0])
            .map(|r| r[0].value.clone())
            .unwrap_or_default()
    };
    assert_eq!(one(ph(field("text", "Expiry"), "MM/YY")), "08/28");
    assert_eq!(one(ph(field("text", "Expiry"), "MM / YY")), "08 / 28");
    assert_eq!(one(ph(field("text", "Expiry"), "MM-YY")), "08-28");
    assert_eq!(
        one(ph(field("text", "Data ważności"), "MM/RRRR")),
        "08/2028"
    );
    assert_eq!(one(field("text", "Valid thru (MM/YYYY)")), "08/2028");
    assert_eq!(one(ml(field("text", "Expiry"), 4)), "0828");
    assert_eq!(one(ml(field("text", "Expiry"), 7)), "08/2028");
    assert_eq!(one(field("text", "Expiry")), "08/28");
    // Too short for its own format: the compact one.
    assert_eq!(one(ml(ph(field("text", "Expiry"), "MM/YYYY"), 5)), "08/28");
}

#[test]
fn month_and_year_fields() {
    let months_en: Vec<(String, String)> = [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
    ]
    .iter()
    .enumerate()
    .map(|(i, m)| ((*m).to_owned(), (i + 1).to_string()))
    .collect();
    let mo: Vec<(&str, &str)> = std::iter::once(("Month", ""))
        .chain(months_en.iter().map(|(a, b)| (a.as_str(), b.as_str())))
        .collect();
    let years: Vec<(String, String)> = (2026..2036)
        .map(|y| (y.to_string(), y.to_string()))
        .collect();
    let yo: Vec<(&str, &str)> = years
        .iter()
        .map(|(a, b)| (a.as_str(), b.as_str()))
        .collect();
    let (p, c) = page(vec![
        (
            opts(field("select", "Expiry month"), &mo),
            Some(CcType::CcExpMonth),
        ),
        (
            opts(field("select", "Expiry year"), &yo),
            Some(CcType::CcExpYear),
        ),
    ]);
    let rows = card_fill(&p, &c, 0, &values(VISA), &[0, 1]).unwrap_or_default();
    assert_eq!(rows[0].option, Some(8));
    assert_eq!(rows[0].value, "August");
    assert_eq!(rows[1].value, "2028");
    // Text month / two-digit year.
    let (p, c) = page(vec![
        (ml(ph(field("text", ""), "MM"), 2), Some(CcType::CcExpMonth)),
        (ml(ph(field("text", ""), "RR"), 2), Some(CcType::CcExpYear)),
    ]);
    let rows = card_fill(&p, &c, 0, &values(VISA), &[0, 1]).unwrap_or_default();
    assert_eq!(
        (rows[0].value.as_str(), rows[1].value.as_str()),
        ("08", "28")
    );
    // A year select without the card's year: the preview says so, the fill refuses.
    let few = [("2024", "2024"), ("2025", "2025")];
    let (p, c) = page(vec![(
        opts(field("select", "Year"), &few),
        Some(CcType::CcExpYear),
    )]);
    assert_eq!(
        card_preview(&p, &c, 0, &meta(VISA), NOW).rows[0].skip,
        Some(CardSkip::NoOption)
    );
    assert_eq!(
        card_fill(&p, &c, 0, &values(VISA), &[0]),
        Err(CardFillError::NoValue)
    );
}

#[test]
fn brand_select_matches_exactly() {
    let o = [
        ("wybierz", ""),
        ("Visa", "VI"),
        ("Mastercard", "MC"),
        ("American Express", "AX"),
    ];
    let (p, c) = page(vec![(
        opts(field("select", "Typ karty"), &o),
        Some(CcType::CcBrand),
    )]);
    assert_eq!(
        card_fill(&p, &c, 0, &values(AMEX), &[0]).unwrap_or_default()[0].option,
        Some(3)
    );
    let none = [("Karta A", "a"), ("Karta B", "b")];
    let (p, c) = page(vec![(
        opts(field("select", "Typ karty"), &none),
        Some(CcType::CcBrand),
    )]);
    assert_eq!(
        card_preview(&p, &c, 0, &meta(VISA), NOW).rows[0].skip,
        Some(CardSkip::NoOption)
    );
}

#[test]
fn missing_values_leave_rows_out_and_expired_is_flagged() {
    let (p, c) = page(vec![
        (field("text", "Card number"), Some(CcType::CcNumber)),
        (field("text", "Expiry"), Some(CcType::CcExp)),
        (field("text", "CVC"), Some(CcType::CcCvc)),
        (field("text", "Name on card"), Some(CcType::CcName)),
    ]);
    let mut m = meta(VISA);
    m.has_cvv = false;
    m.cardholder.clear();
    m.exp_year = Some(24);
    let pv = card_preview(&p, &c, 0, &m, NOW);
    assert_eq!(pv.rows.iter().map(|r| r.field).collect::<Vec<_>>(), [0, 1]);
    assert!(pv.expired);
    assert!(pv.fillable, "an expired card can still be filled");
}

fn typed(field: usize, v: &str) -> TypedField {
    TypedField {
        field,
        value: v.into(),
        option_text: String::new(),
        filled: false,
    }
}

#[test]
fn capture_needs_a_valid_number_and_expiry() {
    let (p, c) = page(vec![
        (field("text", "Card number"), Some(CcType::CcNumber)),
        (field("text", "Expiry"), Some(CcType::CcExp)),
        (field("text", "CVC"), Some(CcType::CcCvc)),
        (field("text", "Name on card"), Some(CcType::CcName)),
    ]);
    let got = card_capture(
        &p,
        &c,
        0,
        &[
            typed(0, "4242 4242 4242 4242"),
            typed(1, "08/28"),
            typed(2, "123"),
            typed(3, " Jan Kowalski "),
        ],
    );
    let got = got.unwrap_or_default();
    assert_eq!(got.number, VISA);
    assert_eq!((got.exp_month, got.exp_year), (8, 2028));
    assert_eq!(got.cardholder, "Jan Kowalski");
    assert_eq!(got.brand, "visa");
    assert!(got.valid());
    assert_eq!(got.title(), "Visa •••• 4242");
    // Luhn failure, no expiry, or everything vault-filled: no capture.
    assert!(
        card_capture(
            &p,
            &c,
            0,
            &[typed(0, "4242424242424241"), typed(1, "08/28")]
        )
        .is_none()
    );
    assert!(card_capture(&p, &c, 0, &[typed(0, VISA)]).is_none());
    let filled = |f: usize, v: &str| TypedField {
        field: f,
        value: v.into(),
        option_text: String::new(),
        filled: true,
    };
    assert!(card_capture(&p, &c, 0, &[filled(0, VISA), filled(1, "08/28")]).is_none());
}

#[test]
fn capture_from_boxes_and_selects() {
    let mo = [("--", ""), ("08", "8")];
    let yo = [("--", ""), ("2028", "2028")];
    let (p, c) = page(vec![
        (ml(field("text", ""), 4), Some(CcType::CcNumberPart)),
        (ml(field("text", ""), 4), Some(CcType::CcNumberPart)),
        (ml(field("text", ""), 4), Some(CcType::CcNumberPart)),
        (ml(field("text", ""), 4), Some(CcType::CcNumberPart)),
        (
            opts(field("select", "Miesiąc"), &mo),
            Some(CcType::CcExpMonth),
        ),
        (opts(field("select", "Rok"), &yo), Some(CcType::CcExpYear)),
    ]);
    let sel = |f: usize, t: &str, v: &str| TypedField {
        field: f,
        value: v.into(),
        option_text: t.into(),
        filled: false,
    };
    let got = card_capture(
        &p,
        &c,
        0,
        &[
            typed(0, "4242"),
            typed(1, "4242"),
            typed(2, "4242"),
            typed(3, "4242"),
            sel(4, "08", "8"),
            sel(5, "2028", "2028"),
        ],
    )
    .unwrap_or_default();
    assert_eq!(got.number, VISA);
    assert_eq!((got.exp_month, got.exp_year), (8, 2028));
}

fn cand(number: &str, m: u8, y: u64, holder: &str) -> CardCandidate {
    CardCandidate {
        vault_id: "v".into(),
        item_id: "i".into(),
        title: "Visa •••• 4242".into(),
        sensitive: false,
        number: number.into(),
        exp_month: Some(m),
        exp_year: Some(y),
        cardholder: holder.into(),
        has_cvv: false,
    }
}

fn cap(cvv: &str) -> CardCaptured {
    CardCaptured {
        number: VISA.into(),
        exp_month: 8,
        exp_year: 2028,
        cardholder: "Jan Kowalski".into(),
        cvv: cvv.into(),
        brand: "visa".into(),
    }
}

#[test]
fn save_offer_dedups_by_number() {
    // New card.
    let o = card_save_offer(&cap(""), &[cand("5555555555554444", 1, 2030, "")]);
    assert_eq!(o.kind, CardOfferKind::New);
    assert_eq!(o.new_title, "Visa •••• 4242");
    // Same number, same everything: nothing.
    let o = card_save_offer(
        &cap(""),
        &[cand("4242 4242 4242 4242", 8, 28, "JAN KOWALSKI")],
    );
    assert_eq!(o.kind, CardOfferKind::None);
    // Same number, new expiry and holder: update, both ticked.
    let o = card_save_offer(&cap(""), &[cand(VISA, 8, 2025, "J Kowalski")]);
    assert_eq!(o.kind, CardOfferKind::Update);
    let keys: Vec<(&str, bool)> = o
        .changes
        .iter()
        .map(|c| (c.key.as_str(), c.ticked))
        .collect();
    assert_eq!(keys, [("expiry", true), ("cardholder", true)]);
    assert_eq!(o.changes[0].old.as_deref(), Some("08/25"));
    // A typed CVV on an otherwise equal card: update offering the CVV, unticked, never shown.
    let o = card_save_offer(&cap("123"), &[cand(VISA, 8, 2028, "Jan Kowalski")]);
    assert_eq!(o.kind, CardOfferKind::Update);
    assert_eq!(o.changes.len(), 1);
    assert_eq!(
        (o.changes[0].key.as_str(), o.changes[0].ticked),
        ("cvv", false)
    );
    assert!(
        !serde_json::to_string(&o)
            .unwrap_or_default()
            .contains("123")
    );
    // A sensitive card's changes carry no old values.
    let mut s = cand(VISA, 8, 2025, "");
    s.sensitive = true;
    let o = card_save_offer(&cap(""), &[s]);
    assert!(o.sensitive && o.changes.iter().all(|c| c.old.is_none()));
}

#[test]
fn expiry_falls_back_to_compact_before_refusing() {
    // "MM / YY" shown but only 5 characters allowed: "08/28", previewed as fine (review M2).
    let f = ml(ph(field("text", "Expiry"), "MM / YY"), 5);
    let (p, c) = page(vec![(f, Some(CcType::CcExp))]);
    assert_eq!(card_preview(&p, &c, 0, &meta(VISA), NOW).rows[0].skip, None);
    assert_eq!(
        card_fill(&p, &c, 0, &values(VISA), &[0]).unwrap_or_default()[0].value,
        "08/28"
    );
    // Three characters can't hold any expiry: refused in the preview, before the PIN.
    let (p, c) = page(vec![(ml(field("text", "Expiry"), 3), Some(CcType::CcExp))]);
    assert_eq!(
        card_preview(&p, &c, 0, &meta(VISA), NOW).rows[0].skip,
        Some(CardSkip::DoesntFit)
    );
}

#[test]
fn cvv_longer_than_the_field_is_refused_in_the_preview() {
    let (p, c) = page(vec![(ml(field("text", "CVC"), 3), Some(CcType::CcCvc))]);
    let mut m = meta(AMEX);
    m.cvv_len = 4;
    assert_eq!(
        card_preview(&p, &c, 0, &m, NOW).rows[0].skip,
        Some(CardSkip::DoesntFit)
    );
}

#[test]
fn nearby_prices_and_years_are_no_expiry_hint() {
    // Review M3: "1299 zł" or "© 2025" near the field must not set the format.
    for near in ["Razem: 1299 zł", "© 2025 Sklep", "49.99"] {
        let mut f = field("text", "Data ważności");
        f.near = near.into();
        let (p, c) = page(vec![(f, Some(CcType::CcExp))]);
        assert_eq!(
            card_fill(&p, &c, 0, &values(VISA), &[0]).unwrap_or_default()[0].value,
            "08/28",
            "{near}"
        );
    }
    // A digit example in the placeholder itself does count.
    let (p, c) = page(vec![(
        ph(field("text", "Expiry"), "12-30"),
        Some(CcType::CcExp),
    )]);
    assert_eq!(
        card_fill(&p, &c, 0, &values(VISA), &[0]).unwrap_or_default()[0].value,
        "08-28"
    );
}
