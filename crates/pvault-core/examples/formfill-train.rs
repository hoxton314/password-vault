//! Offline trainer for the form-field classifier (docs/spec/form-fill.md §8).
//!
//! ```text
//! cargo run -p pvault-core --release --example formfill-train            # fit, report, write weights.rs
//! cargo run -p pvault-core --release --example formfill-train -- --loo   # also leave-one-page-out
//! cargo run -p pvault-core --release --example formfill-train -- --check # fail if weights.rs is stale
//! ```
//!
//! Reads `tests/formfill/corpus.json` (the extension's `scripts/formfill-corpus.mjs` writes it from
//! our own fixture pages, extracted in Chromium), computes the core's own feature vectors, and fits
//! each one-vs-rest logistic model by full-batch gradient descent on the mean log loss plus an L2
//! pull towards the hand-set weights of `prior.rs` (so a feature the corpus never shows keeps its
//! hand-set weight). Deterministic: no randomness, fixed iterations, f64 arithmetic, so the same
//! corpus and prior give byte-identical weights.

use std::fmt::Write as _;
use std::path::PathBuf;

use pvault_core::formfill::training::{
    Corpus, CorpusPage, FieldType, Model, Priors, Report, cc_evidence, cc_feature_names, cc_types,
    cc_vectors, classify_with, evaluate, field_feature_names, field_types, group_feature_names,
    id_feature_names, id_types, id_vectors, intents, prior, vectors,
};

const ITERATIONS: usize = 3000;
const RATE: f64 = 0.5;
/// L2 strength of the pull towards the prior, per weight.
const LAMBDA: f64 = 0.002;

struct Sample {
    x: Vec<f32>,
    y: f64,
}

fn fit(samples: &[Sample], prior: &Model) -> Model {
    let n = prior.w.len();
    let w0: Vec<f64> = prior.w.iter().map(|v| f64::from(*v)).collect();
    let b0 = f64::from(prior.bias);
    let mut w = w0.clone();
    let mut b = b0;
    if samples.is_empty() {
        return prior.clone();
    }
    let m = samples.len() as f64;
    let mut grad = vec![0.0f64; n];
    for _ in 0..ITERATIONS {
        grad.iter_mut().for_each(|g| *g = 0.0);
        let mut gb = 0.0;
        for s in samples {
            let z = b + s
                .x
                .iter()
                .zip(&w)
                .map(|(x, w)| f64::from(*x) * w)
                .sum::<f64>();
            let p = 1.0 / (1.0 + (-z).exp());
            let d = p - s.y;
            gb += d;
            for (g, x) in grad.iter_mut().zip(&s.x) {
                *g += d * f64::from(*x);
            }
        }
        for i in 0..n {
            w[i] -= RATE * (grad[i] / m + 2.0 * LAMBDA * (w[i] - w0[i]));
        }
        b -= RATE * (gb / m + 2.0 * LAMBDA * (b - b0));
    }
    // Rounded as written, so the in-memory model equals the file.
    Model {
        bias: round(b),
        w: w.iter().map(|v| round(*v)).collect(),
    }
}

fn round(v: f64) -> f32 {
    ((v * 1000.0).round() / 1000.0) as f32
}

type Trained = Priors;

fn cls(
    rec: &pvault_core::formfill::PageRecord,
    t: &Trained,
) -> pvault_core::formfill::Classification {
    classify_with(rec, &t.field, &t.intent, &t.id, &t.cc)
}

fn train(pages: &[&CorpusPage]) -> Trained {
    let Priors {
        field: pf,
        intent: pi,
        id: pid,
        cc: pcc,
    } = prior();
    let mut cc_samples: Vec<Vec<Sample>> = cc_types().iter().map(|_| Vec::new()).collect();
    let mut id_samples: Vec<Vec<Sample>> = id_types().iter().map(|_| Vec::new()).collect();
    let types = field_types();
    let mut field_samples: Vec<Vec<Sample>> = types.iter().map(|_| Vec::new()).collect();
    let mut intent_samples: Vec<Vec<Sample>> = intents().iter().map(|_| Vec::new()).collect();
    for p in pages {
        let (fx, gx) = vectors(&p.record);
        let ix = id_vectors(&p.record);
        let cx = cc_vectors(&p.record);
        let ev = cc_evidence(&p.record);
        for (gi, g) in p.record.groups.iter().enumerate() {
            // The card head only sees visible `other` fields with visible card evidence, outside
            // login, change and code forms (§12.1).
            let intent = p.expect[gi].intent.as_str();
            if matches!(intent, "login" | "change_password" | "otp_step") {
                continue;
            }
            for (fi, f) in g.fields.iter().enumerate() {
                let x = &p.expect[gi].fields[fi];
                if !f.visible || x.hidden || x.field_type != "other" || !ev[gi][fi] {
                    continue;
                }
                for (k, t) in cc_types().iter().enumerate() {
                    let yes = x.cc == t.as_str();
                    if !yes && x.cc_accept.iter().any(|a| a == t.as_str()) {
                        continue;
                    }
                    cc_samples[k].push(Sample {
                        x: cx[gi][fi].clone(),
                        y: f64::from(u8::from(yes)),
                    });
                }
            }
        }
        for (gi, g) in p.record.groups.iter().enumerate() {
            for (fi, f) in g.fields.iter().enumerate() {
                let x = &p.expect[gi].fields[fi];
                // The identity head only sees visible, non-password, non-code fields (§11.2).
                let login = matches!(
                    x.field_type.as_str(),
                    "current_password" | "new_password" | "confirm_password" | "otp"
                ) || (x.field_type == "username"
                    && matches!(p.expect[gi].intent.as_str(), "login" | "otp_step"));
                if !f.visible
                    || x.hidden
                    || f.input_type == "password"
                    || login
                    || (x.cc != "none" && ev[gi][fi])
                {
                    continue;
                }
                for (k, t) in id_types().iter().enumerate() {
                    let yes = x.id == t.as_str();
                    if !yes && x.id_accept.iter().any(|a| a == t.as_str()) {
                        continue;
                    }
                    id_samples[k].push(Sample {
                        x: ix[gi][fi].clone(),
                        y: f64::from(u8::from(yes)),
                    });
                }
            }
        }
        for (gi, g) in p.record.groups.iter().enumerate() {
            let e = &p.expect[gi];
            if g.fields.iter().any(|f| f.visible) {
                for (k, t) in intents().iter().enumerate() {
                    intent_samples[k].push(Sample {
                        x: gx[gi].clone(),
                        y: f64::from(u8::from(e.intent == t.as_str())),
                    });
                }
            }
            for (fi, f) in g.fields.iter().enumerate() {
                let x = &e.fields[fi];
                if !f.visible || x.hidden {
                    continue;
                }
                let password = f.input_type == "password";
                for (k, t) in types.iter().enumerate() {
                    // Which fields each model decides between (form-fill.md §6.3).
                    let relevant = match t {
                        FieldType::Username => !password,
                        FieldType::Otp => true,
                        _ => password,
                    };
                    if !relevant {
                        continue;
                    }
                    let yes = x.field_type == t.as_str();
                    // Genuinely ambiguous for this type: no sample.
                    if !yes && x.accept.iter().any(|a| a == t.as_str()) {
                        continue;
                    }
                    field_samples[k].push(Sample {
                        x: fx[gi][fi].clone(),
                        y: f64::from(u8::from(yes)),
                    });
                }
            }
        }
    }
    let field = field_samples
        .iter()
        .zip(&pf)
        .map(|(s, p)| fit(s, p))
        .collect();
    let intent = intent_samples
        .iter()
        .zip(&pi)
        .map(|(s, p)| fit(s, p))
        .collect();
    let id = id_samples
        .iter()
        .zip(&pid)
        .map(|(s, p)| fit(s, p))
        .collect();
    let cc = cc_samples
        .iter()
        .zip(&pcc)
        .map(|(s, p)| fit(s, p))
        .collect();
    Trained {
        field,
        intent,
        id,
        cc,
    }
}

fn table(
    out: &mut String,
    title: &str,
    konst: &str,
    names: &[String],
    models: &[Model],
    model_names: &[&str],
) {
    let _ = writeln!(out, "/// {title}: `(name, bias, weights)`.");
    let _ = writeln!(out, "pub(super) const {konst}: &Table = &[");
    for (m, name) in models.iter().zip(model_names) {
        let _ = writeln!(
            out,
            "    (\n        \"{name}\",\n        {:?},\n        &[",
            m.bias
        );
        for (n, w) in names.iter().zip(&m.w) {
            if *w != 0.0 {
                let _ = writeln!(out, "            (\"{n}\", {w:?}),");
            }
        }
        let _ = writeln!(out, "        ],\n    ),");
    }
    let _ = writeln!(out, "];");
}

fn render(t: &Trained) -> String {
    let (field, intent) = (&t.field, &t.intent);
    let mut out = String::from(
        "//! The classifier's weights (form-fill.md §6.2). **Generated** by `cargo run -p pvault-core --release\n\
         //! --example formfill-train` from `tests/formfill/corpus.json` and the hand-set `prior.rs`; don't edit\n\
         //! by hand. Each entry: the model's name, its bias and the non-zero feature weights by name.\n\n\
         // Learned numbers may land near a named constant (0.318 ≈ 1/π); they aren't one.\n\
         #![allow(clippy::approx_constant)]\n\n\
         use super::model::Table;\n\n",
    );
    let fnames: Vec<&str> = field_types().iter().map(|t| t.as_str()).collect();
    let inames: Vec<&str> = intents().iter().map(|t| t.as_str()).collect();
    table(
        &mut out,
        "Field-type models",
        "FIELD",
        field_feature_names(),
        field,
        &fnames,
    );
    out.push('\n');
    table(
        &mut out,
        "Form-intent models",
        "INTENT",
        group_feature_names(),
        intent,
        &inames,
    );
    out.push('\n');
    let idnames: Vec<&str> = id_types().iter().map(|t| t.as_str()).collect();
    table(
        &mut out,
        "Identity-type models (form-fill.md §11.2)",
        "ID_FIELD",
        id_feature_names(),
        &t.id,
        &idnames,
    );
    out.push('\n');
    let ccnames: Vec<&str> = cc_types().iter().map(|t| t.as_str()).collect();
    table(
        &mut out,
        "Card-type models (form-fill.md §12.1)",
        "CC_FIELD",
        cc_feature_names(),
        &t.cc,
        &ccnames,
    );
    out
}

fn report(label: &str, r: &Report) {
    let (ok, n) = r.id_recall();
    println!(
        "{label}: fields {:.1}%, intents {:.1}%, violations {}; id types {:.1}% (identity fields {ok}/{n}), id violations {}, identity-group misses {}",
        r.accuracy(),
        r.intent_accuracy(),
        r.violations.len(),
        r.id_accuracy(),
        r.id_violations.len(),
        r.group_misses.len()
    );
    let (cok, cn) = r.cc_recall();
    println!(
        "{label}: cc types {:.1}% (card fields {cok}/{cn}), cc violations {}, card-group misses {}",
        r.cc_accuracy(),
        r.cc_violations.len(),
        r.card_group_misses.len()
    );
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let text =
        std::fs::read_to_string(dir.join("tests/formfill/corpus.json")).expect("read corpus.json");
    let corpus: Corpus = serde_json::from_str(&text).expect("corpus json");
    let all: Vec<&CorpusPage> = corpus.pages.iter().collect();
    // `--subset <file>`: also report on the pages named in the file (one per line), e.g. F1's 53
    // pages, for a before/after comparison (training still uses every page).
    if let Some(i) = args.iter().position(|a| a == "--subset") {
        let names = std::fs::read_to_string(&args[i + 1]).expect("subset file");
        let names: Vec<&str> = names
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        let sub: Vec<CorpusPage> = corpus
            .pages
            .iter()
            .filter(|p| names.contains(&p.name.as_str()))
            .cloned()
            .collect();
        let t = train(&all);
        let r = evaluate(&sub, |rec| cls(rec, &t));
        report(&format!("subset ({} pages), trained on all", sub.len()), &r);
        for m in r.misses.iter().chain(&r.intent_misses) {
            println!("  subset miss {m}");
        }
        print!("{}", r.confusion_table());
        let mut loo = Report::default();
        for p in &sub {
            let rest: Vec<&CorpusPage> = all.iter().copied().filter(|q| q.name != p.name).collect();
            let tr = train(&rest);
            let r = evaluate(std::slice::from_ref(p), |rec| cls(rec, &tr));
            loo.fields += r.fields;
            loo.correct += r.correct;
            for v in &r.violations {
                println!("  subset loo VIOLATION {v}");
            }
            loo.violations.extend(r.violations);
            for m in &r.misses {
                println!("  subset loo miss {m}");
            }
            for (k, c) in &r.confusion {
                *loo.confusion.entry(k.clone()).or_default() += c;
            }
        }
        println!(
            "subset leave-one-page-out: fields {}/{} = {:.1}%, violations {}",
            loo.correct,
            loo.fields,
            loo.accuracy(),
            loo.violations.len()
        );
        print!("{}", loo.confusion_table());
        return;
    }

    let pr = prior();
    let before = evaluate(&corpus.pages, |r| cls(r, &pr));
    report("prior (hand-set)", &before);
    if args.iter().any(|a| a == "--prior-misses") {
        for m in before
            .id_misses
            .iter()
            .chain(&before.group_misses)
            .chain(&before.cc_misses)
            .chain(&before.card_group_misses)
        {
            println!("  prior {m}");
        }
    }

    let t = train(&all);
    let after = evaluate(&corpus.pages, |r| cls(r, &t));
    report("trained (on all)", &after);
    for m in &after.misses {
        println!("  miss {m}");
    }
    for m in &after.intent_misses {
        println!("  intent miss {m}");
    }
    for m in after.id_misses.iter().chain(&after.group_misses) {
        println!("  {m}");
    }
    for m in after.cc_misses.iter().chain(&after.card_group_misses) {
        println!("  {m}");
    }
    for m in &after.cc_violations {
        println!("  CC VIOLATION {m}");
    }
    print!("{}", after.confusion_table());
    print!("{}", after.id_confusion_table());
    print!("{}", after.cc_confusion_table());

    if args.iter().any(|a| a == "--loo") {
        // Leave one page out: train on the others, score the page; summed over all pages.
        let (mut ok, mut n, mut viol) = (0, 0, 0);
        let (mut id_ok, mut id_viol, mut gm) = (0, 0, 0);
        let (mut cc_ok, mut cc_viol, mut cgm) = (0, 0, 0);
        let mut loo = Report::default();
        for (i, p) in corpus.pages.iter().enumerate() {
            let rest: Vec<&CorpusPage> = all
                .iter()
                .enumerate()
                .filter(|(j, _)| *j != i)
                .map(|(_, p)| *p)
                .collect();
            let tr = train(&rest);
            let r = evaluate(std::slice::from_ref(p), |rec| cls(rec, &tr));
            ok += r.correct;
            n += r.fields;
            viol += r.violations.len();
            id_ok += r.id_correct;
            id_viol += r.id_violations.len();
            gm += r.group_misses.len();
            cc_ok += r.cc_correct;
            cc_viol += r.cc_violations.len();
            cgm += r.card_group_misses.len();
            for (k, c) in &r.cc_confusion {
                *loo.cc_confusion.entry(k.clone()).or_default() += c;
            }
            for (k, c) in &r.card_group_confusion {
                *loo.card_group_confusion.entry(*k).or_default() += c;
            }
            for m in r.cc_misses.iter().chain(&r.card_group_misses) {
                println!("  loo miss {m}");
            }
            for m in &r.cc_violations {
                println!("  loo CC VIOLATION {m}");
            }
            for (k, c) in &r.confusion {
                *loo.confusion.entry(k.clone()).or_default() += c;
            }
            for (k, c) in &r.id_confusion {
                *loo.id_confusion.entry(k.clone()).or_default() += c;
            }
            for (k, c) in &r.group_confusion {
                *loo.group_confusion.entry(*k).or_default() += c;
            }
            for m in r.misses.iter().chain(&r.id_misses).chain(&r.group_misses) {
                println!("  loo miss {m}");
            }
            for m in r.violations.iter().chain(&r.id_violations) {
                println!("  loo VIOLATION {m}");
            }
        }
        println!(
            "leave-one-page-out: fields {ok}/{n} = {:.1}%, violations {viol}",
            100.0 * ok as f64 / n.max(1) as f64
        );
        print!("{}", loo.confusion_table());
        let (iok, inn) = loo.id_recall();
        println!(
            "leave-one-page-out identity: all fields {id_ok}/{n} = {:.1}%, identity fields {iok}/{inn} = {:.1}%, id violations {id_viol}, identity-group misses {gm}",
            100.0 * id_ok as f64 / n.max(1) as f64,
            100.0 * iok as f64 / inn.max(1) as f64
        );
        print!("{}", loo.id_confusion_table());
        let (cok, cn) = loo.cc_recall();
        println!(
            "leave-one-page-out cards: all fields {cc_ok}/{n} = {:.1}%, card fields {cok}/{cn} = {:.1}%, cc violations {cc_viol}, card-group misses {cgm}",
            100.0 * cc_ok as f64 / n.max(1) as f64,
            100.0 * cok as f64 / cn.max(1) as f64
        );
        print!("{}", loo.cc_confusion_table());
    }

    let path = dir.join("src/formfill/weights.rs");
    let rendered = render(&t);
    if args.iter().any(|a| a == "--check") {
        let old = std::fs::read_to_string(&path).unwrap_or_default();
        if old != rendered {
            eprintln!("{} is out of date: run the trainer", path.display());
            std::process::exit(1);
        }
        println!("weights.rs is up to date");
    } else {
        std::fs::write(&path, rendered).expect("write weights.rs");
        println!("wrote {}", path.display());
    }
}
