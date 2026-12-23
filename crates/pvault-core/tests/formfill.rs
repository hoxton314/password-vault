//! The classifier on the fixture corpus (form-fill.md §8): our own pages, extracted in Chromium by
//! the extension's content-script code (`extension/scripts/formfill-corpus.mjs`).

use pvault_core::formfill::classify;
use pvault_core::formfill::training::{Corpus, evaluate};

fn corpus() -> Corpus {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/formfill/corpus.json"
    ))
    .expect("corpus");
    serde_json::from_str(&text).expect("corpus json")
}

#[test]
fn corpus_accuracy() {
    let c = corpus();
    assert!(c.pages.len() >= 120, "corpus too small");
    for p in &c.pages {
        p.record.check().expect("record within limits");
        assert_eq!(p.record.groups.len(), p.expect.len(), "{}", p.name);
    }
    let r = evaluate(&c.pages, classify);
    for m in &r.misses {
        eprintln!("miss {m}");
    }
    for m in &r.intent_misses {
        eprintln!("intent miss {m}");
    }
    eprint!("{}", r.confusion_table());
    eprintln!(
        "fields {}/{} = {:.1}%, intents {}/{} = {:.1}%",
        r.correct,
        r.fields,
        r.accuracy(),
        r.intents_correct,
        r.groups,
        r.intent_accuracy()
    );
    assert!(
        r.violations.is_empty(),
        "security negatives broken: {:#?}",
        r.violations
    );
    assert!(
        r.accuracy() >= 95.0,
        "field accuracy {:.1}% < 95%",
        r.accuracy()
    );
    // F3 (form-fill.md §11.10): identity types and identity groups.
    for m in r.id_misses.iter().chain(&r.group_misses) {
        eprintln!("{m}");
    }
    eprint!("{}", r.id_confusion_table());
    let (ok, n) = r.id_recall();
    eprintln!(
        "id types {}/{} = {:.1}%, identity fields {ok}/{n}",
        r.id_correct,
        r.fields,
        r.id_accuracy()
    );
    assert!(
        r.id_violations.is_empty(),
        "identity security negatives broken: {:#?}",
        r.id_violations
    );
    assert!(
        r.id_accuracy() >= 95.0,
        "identity accuracy {:.1}% < 95%",
        r.id_accuracy()
    );
    assert!(
        100.0 * ok as f64 / n.max(1) as f64 >= 95.0,
        "identity-field accuracy {ok}/{n} < 95%"
    );
    // F4 (form-fill.md §12.10): card types and card groups.
    for m in r.cc_misses.iter().chain(&r.card_group_misses) {
        eprintln!("{m}");
    }
    eprint!("{}", r.cc_confusion_table());
    let (cok, cn) = r.cc_recall();
    eprintln!(
        "cc types {}/{} = {:.1}%, card fields {cok}/{cn}",
        r.cc_correct,
        r.fields,
        r.cc_accuracy()
    );
    assert!(
        r.cc_violations.is_empty(),
        "card security negatives broken: {:#?}",
        r.cc_violations
    );
    assert!(cn >= 60, "too few card fields in the corpus: {cn}");
    assert!(
        100.0 * cok as f64 / cn.max(1) as f64 >= 95.0,
        "card-field accuracy {cok}/{cn} < 95%"
    );
    assert!(r.card_group_misses.is_empty(), "{:#?}", r.card_group_misses);
}

/// Which sent passwords are offered for saving (form-fill.md §7.6): every account password of the
/// corpus, and nothing else that looks like one.
#[test]
fn corpus_save_offers() {
    use pvault_core::formfill::save::{Shape, verdict};
    let mut wrong = Vec::new();
    let (mut accounts, mut others) = (0, 0);
    for p in &corpus().pages {
        for (gi, g) in p.expect.iter().enumerate() {
            let account = g
                .fields
                .iter()
                .any(|f| f.field_type == "username" && !f.hidden);
            for (fi, f) in g.fields.iter().enumerate() {
                let rec = &p.record.groups[gi].fields[fi];
                if f.hidden || !rec.visible || rec.input_type != "password" {
                    continue;
                }
                let password = matches!(
                    f.field_type.as_str(),
                    "current_password" | "new_password" | "confirm_password"
                );
                // "Create an account (optional)" of a checkout is one too
                let want = password
                    && (f.field_type != "current_password"
                        || matches!(g.intent.as_str(), "login" | "signup" | "change_password"));
                *(if want { &mut accounts } else { &mut others }) += 1;
                let v = verdict(&p.record, gi, fi, account, Shape::Plain).expect("a field");
                if v.offer != want {
                    wrong.push(format!("{}#{}: want {want}, {v:?}", p.name, f.fx));
                }
            }
        }
    }
    eprintln!("{accounts} account passwords, {others} others");
    assert!(accounts >= 50 && others >= 5, "corpus too small");
    assert!(wrong.is_empty(), "{wrong:#?}");
}
