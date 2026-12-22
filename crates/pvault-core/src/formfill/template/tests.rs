use super::*;
use crate::formfill::{FieldRecord, GroupRecord, OptionRecord};

fn f(input_type: &str, label: &str) -> FieldRecord {
    FieldRecord {
        input_type: input_type.into(),
        label: label.into(),
        visible: true,
        max_length: -1,
        ..FieldRecord::default()
    }
}

fn select(label: &str, opts: &[&str]) -> FieldRecord {
    let mut s = f("select", label);
    s.options = opts
        .iter()
        .map(|t| OptionRecord {
            text: (*t).into(),
            value: (*t).into(),
        })
        .collect();
    s
}

fn page(groups: Vec<Vec<FieldRecord>>) -> PageRecord {
    PageRecord {
        groups: groups
            .into_iter()
            .map(|fields| GroupRecord {
                form: true,
                headings: vec![],
                fields,
            })
            .collect(),
        buttons: vec![],
    }
}

fn order() -> PageRecord {
    page(vec![vec![
        select("Kraj", &["Niemcy", "Polska"]),
        f("text", "Imię"),
        f("text", "Nazwisko"),
        f("text", "Miejscowość"),
        f("text", "Numer klienta *"),
        f("text", "Powód wizyty (opcjonalnie)"),
    ]])
}

fn jan() -> IdentityValues {
    let mut v = IdentityValues::default();
    v.given_name = "Jan".into();
    v.family_name = "Kowalski".into();
    v.city = "Warszawa".into();
    v.country = "PL".into();
    v
}

fn own(label: &str, text: &str) -> OwnField {
    OwnField {
        id: label.into(),
        label: label.into(),
        text: text.into(),
    }
}

fn template(o: &[(&str, &str)]) -> TemplateValues {
    TemplateValues {
        values: jan(),
        own: o.iter().map(|(l, t)| own(l, t)).collect(),
        rows: vec![],
    }
}

type Seen<'a> = (Option<usize>, Option<&'a str>, Option<TemplateSkip>);

fn seen(rows: &[TemplatePlanRow]) -> Vec<Seen<'_>> {
    rows.iter()
        .map(|r| (r.field, r.value.as_deref(), r.skip))
        .collect()
}

#[test]
fn ordinary_and_own_fields_at_once() {
    let p = order();
    let t = template(&[("numer klienta", "K-77"), ("Powód wizyty", "Odbiór")]);
    let rows = plan(&p, 0, &t, PlanChoice::default());
    assert_eq!(
        seen(&rows),
        [
            (Some(0), Some("Polska"), None),
            (Some(1), Some("Jan"), None),
            (Some(2), Some("Kowalski"), None),
            (Some(3), Some("Warszawa"), None),
            (Some(4), Some("K-77"), None),
            (Some(5), Some("Odbiór"), None),
        ]
    );
    assert_eq!(rows[4].label, "Numer klienta *", "the page's own label");
    assert_eq!(writes(&rows).len(), 6);
}

#[test]
fn the_country_is_written_first() {
    let mut p = order();
    p.groups[0].fields.rotate_left(1);
    let rows = plan(&p, 0, &template(&[]), PlanChoice::default());
    let w = writes(&rows);
    assert_eq!((w[0].field, w[0].value.as_str()), (5, "Polska"));
    assert_eq!(w[0].option, Some(1));
    assert_eq!(
        w.iter().skip(1).map(|w| w.field).collect::<Vec<_>>(),
        [0, 1, 2]
    );
}

#[test]
fn an_own_field_with_the_same_label_goes_before_the_ordinary_value() {
    let p = order();
    let rows = plan(
        &p,
        0,
        &template(&[("Miejscowość", "Gdańsk")]),
        PlanChoice::default(),
    );
    let city: Vec<_> = rows.iter().filter(|r| r.field == Some(3)).collect();
    assert_eq!(city.len(), 1);
    assert_eq!(city[0].value.as_deref(), Some("Gdańsk"));
    // Only partly the same: the ordinary value stays and the own field finds no place.
    let p = page(vec![vec![
        f("text", "Imię"),
        f("text", "Nazwisko"),
        f("text", "Miejscowość dostawy"),
    ]]);
    let rows = plan(
        &p,
        0,
        &template(&[("Dostawy", "rano")]),
        PlanChoice::default(),
    );
    assert_eq!(
        rows.last().unwrap().skip,
        Some(TemplateSkip::Row(RecipeSkip::NoField))
    );
    assert!(rows.iter().any(|r| r.value.as_deref() == Some("Warszawa")));
}

#[test]
fn two_equally_good_fields_get_neither() {
    let p = page(vec![vec![
        f("text", "Numer klienta"),
        f("text", "Numer klienta"),
        f("text", "Uwagi"),
    ]]);
    let rows = plan(
        &p,
        0,
        &template(&[("Numer klienta", "K-77")]),
        PlanChoice::default(),
    );
    assert_eq!(
        seen(&rows),
        [(None, None, Some(TemplateSkip::Row(RecipeSkip::NoField)))]
    );
    // Only the chosen form counts.
    let p = page(vec![
        vec![f("text", "Numer klienta")],
        vec![f("text", "Numer klienta")],
    ]);
    let rows = plan(
        &p,
        1,
        &template(&[("Numer klienta", "K-77")]),
        PlanChoice::default(),
    );
    assert_eq!((rows[0].group, rows[0].field), (Some(1), Some(0)));
}

#[test]
fn guarded_fields_get_nothing() {
    let labels = ["Hasło", "Card number", "PESEL", "Kod z SMS", "CVV"];
    for l in labels {
        assert!(!own_field_fills(l, &FieldKind::parse("text".into())), "{l}");
        // Also when a caller sends such an own field anyway.
        let p = page(vec![vec![f("text", l), f("text", "Uwagi")]]);
        let rows = plan(&p, 0, &template(&[(l, "123456")]), PlanChoice::default());
        assert!(
            rows.iter().all(|r| r.value.as_deref() != Some("123456")),
            "{l}"
        );
    }
    assert!(own_field_fills(
        "Numer klienta",
        &FieldKind::parse("text".into())
    ));
    assert!(!own_field_fills(
        "Numer klienta",
        &FieldKind::parse("hidden".into())
    ));
    assert!(!own_field_fills("  ", &FieldKind::parse("text".into())));
    // A password input, whatever its label says.
    let p = page(vec![vec![
        f("password", "Numer klienta"),
        f("text", "Uwagi"),
    ]]);
    let rows = plan(
        &p,
        0,
        &template(&[("Numer klienta", "K-77")]),
        PlanChoice::default(),
    );
    assert!(writes(&rows).is_empty());
}

#[test]
fn a_login_form_gets_no_ordinary_values() {
    let p = page(vec![vec![f("text", "E-mail"), f("password", "Hasło")]]);
    let mut t = template(&[]);
    t.values.emails = vec!["jan@example.test".into()];
    assert!(plan(&p, 0, &t, PlanChoice::default()).is_empty());
}

#[test]
fn dates_and_options() {
    let p = page(vec![vec![
        f("date", "Data wizyty"),
        select("Oddział", &["Północ", "Południe"]),
        f("text", "Uwagi"),
    ]]);
    let t = |d: &str, o: &str| TemplateValues {
        own: vec![own("Data wizyty", d), own("Oddział", o)],
        ..TemplateValues::default()
    };
    let rows = plan(&p, 0, &t("2026-01-05", "południe"), PlanChoice::default());
    assert_eq!(rows[0].value.as_deref(), Some("2026-01-05"));
    assert_eq!(
        (rows[1].value.as_deref(), rows[1].option),
        (Some("Południe"), Some(1))
    );
    let rows = plan(&p, 0, &t("5 stycznia", "Zachód"), PlanChoice::default());
    assert_eq!(
        rows[0].skip,
        Some(TemplateSkip::Row(RecipeSkip::DateFormat))
    );
    assert_eq!(rows[1].skip, Some(TemplateSkip::Row(RecipeSkip::NoOption)));
}

fn row(title: &str, site: Option<&str>, kinds: &[&str], labels: &[&str]) -> OfferRow {
    OfferRow {
        title: title.into(),
        site: site.map(str::to_owned),
        kinds: kinds.iter().map(|k| (*k).to_owned()).collect(),
        labels: labels.iter().map(|l| (*l).to_owned()).collect(),
        ..OfferRow::default()
    }
}

#[test]
fn offers_by_themselves_only_where_a_template_helps() {
    let p = order();
    let home = row("Dom", None, &["name", "city"], &[]);
    let work = row(
        "Praca",
        None,
        &["name", "city", "country"],
        &["Numer klienta"],
    );
    let here = row("Sklep", Some("shop.test"), &[], &["Uwagi"]);
    let rows = [home.clone(), work, here];
    // A name field of an identity group: always, this site's first, then the fullest.
    let o = offers(&p, 0, 1, &rows);
    assert!(o.open);
    assert_eq!(o.order, [2, 1, 0]);
    // The customer number: only while some template has it.
    assert!(offers(&p, 0, 4, &rows).open);
    assert!(!offers(&p, 0, 4, std::slice::from_ref(&home)).open);
    // A form that is nothing special: only at the very field a template knows.
    let p = page(vec![vec![f("text", "Szukaj"), f("text", "Numer klienta")]]);
    assert!(!offers(&p, 0, 0, &rows).open);
    assert!(offers(&p, 0, 1, &rows).open);
    // Never at a password, nor in a login form.
    let p = page(vec![vec![
        f("text", "Numer klienta"),
        f("password", "Hasło"),
    ]]);
    assert!(!offers(&p, 0, 0, &rows).open && !offers(&p, 0, 1, &rows).open);
    assert_eq!(offers(&p, 9, 9, &rows), Offers::default());
}

#[test]
fn a_sensitive_template_of_the_site_is_offered_blind() {
    let p = page(vec![vec![f("text", "Uwagi"), f("text", "Pole")]]);
    let mut r = row("Ukryty", Some("shop.test"), &[], &[]);
    assert!(!offers(&p, 0, 0, std::slice::from_ref(&r)).open);
    r.sensitive = true;
    assert!(offers(&p, 0, 0, std::slice::from_ref(&r)).open);
    r.site = None;
    assert!(!offers(&p, 0, 0, &[r]).open);
}

#[test]
fn sites() {
    let ok = |t: &str| parse_site(t).unwrap();
    assert_eq!(ok("  "), None);
    assert_eq!(
        ok("shop.example.test").as_deref(),
        Some("shop.example.test")
    );
    assert_eq!(
        ok("https://Shop.Example.test:8443/a?b=c").as_deref(),
        Some("shop.example.test")
    );
    for bad in ["ftp://shop.test", "two words", "https://", "file:///etc"] {
        assert_eq!(parse_site(bad), Err(BadSite), "{bad}");
    }
    assert!(site_matches(None, "a.test"));
    assert!(site_matches(Some("shop.test"), "www.shop.test"));
    assert!(site_matches(Some("www.shop.test"), "shop.test"));
    assert!(!site_matches(Some("shop.test"), "evil-shop.test"));
    assert!(!site_matches(Some("shop.test"), "a.shop.test"));
}

#[test]
fn json_round_trip_and_saved_rows() {
    let p = order();
    let class = classify(&p);
    let intents: Vec<&str> = class.groups.iter().map(|g| g.intent.as_str()).collect();
    let anchor = candidates(&p, &intents)[4].anchor.clone();
    let t = serde_json::json!({
        "rows": [{ "id": "a", "field": anchor, "text": "K-88" }],
    });
    let req = serde_json::json!({ "record": p, "group": 0, "template": t }).to_string();
    let out: serde_json::Value = serde_json::from_str(&plan_json(&req).unwrap()).unwrap();
    assert_eq!(out["rows"][0]["value"], "K-88");
    assert_eq!(
        out["writes"],
        serde_json::json!([{ "group": 0, "field": 4, "value": "K-88", "option": null }])
    );
    // a saved form shows its own rows only, not the page's ID number field
    let mut with_id = p.clone();
    with_id.groups[0].fields.push(f("text", "PESEL"));
    let req = serde_json::json!({ "record": with_id, "group": 0, "template": t }).to_string();
    let out: serde_json::Value = serde_json::from_str(&plan_json(&req).unwrap()).unwrap();
    assert_eq!(out["rows"].as_array().unwrap().len(), 1);
    let req = serde_json::json!({
        "record": p, "group": 0, "field": 4,
        "rows": [{ "title": "Zapisany", "site": "shop.test", "anchors": [anchor], "saved": true }],
    })
    .to_string();
    assert_eq!(offers_json(&req).unwrap(), r#"{"open":true,"order":[0]}"#);
    assert!(plan_json("{}").is_err() && offers_json("[]").is_err());
}
