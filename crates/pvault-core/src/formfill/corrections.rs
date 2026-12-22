//! Corrections, "teach this field" (form-fill.md §10.2–10.3, D68 F2): the owner's per-item fixes of
//! the classifier, matched to a page by [`FieldAnchor`]s and applied over [`classify`](super::classify).
//!
//! A correction only changes **which** field gets which of the item's values. It can't put a password
//! into a field that isn't `type=password` (review F1-1): a password kind on any other input is inert,
//! and so is `username` on a password input.

use serde::{Deserialize, Serialize};

use super::anchor::{Candidate, FieldAnchor, anchor_label, candidates};
use super::record::PageRecord;
use super::{Classification, FieldType, FormIntent, GroupClass, RecordError};

/// Most corrections per item (form-fill.md §10.5).
pub const MAX_CORRECTIONS: usize = 32;
/// Most correction sets in one classify request (one per matching item).
pub const MAX_SETS: usize = 64;

/// Lowest score at which a correction applies (§10.2).
pub(crate) const APPLY_AT: i32 = 4;
/// How far the best field must lead the next one.
const MARGIN: i32 = 1;

/// What the owner said a field is (form-fill.md §10.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CorrectionKind {
    /// The account identifier.
    Username,
    /// The password of an existing account.
    CurrentPassword,
    /// A new password.
    NewPassword,
    /// A one-time code.
    Otp,
    /// "Don't fill here".
    Ignore,
}

impl CorrectionKind {
    /// The wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Username => "username",
            Self::CurrentPassword => "current_password",
            Self::NewPassword => "new_password",
            Self::Otp => "otp",
            Self::Ignore => "ignore",
        }
    }

    /// Parses a wire name; an unknown one is `None` (inert, data-model §1.2 rule 2).
    pub fn parse(s: &str) -> Option<Self> {
        [
            Self::Username,
            Self::CurrentPassword,
            Self::NewPassword,
            Self::Otp,
            Self::Ignore,
        ]
        .into_iter()
        .find(|k| k.as_str() == s)
    }

    /// Whether this kind may be placed on an input of `input_type` (the F1-1 hard rule: password kinds
    /// only on `type=password`, the username never there).
    pub fn fits(self, input_type: &str) -> bool {
        let password = input_type == "password";
        match self {
            Self::CurrentPassword | Self::NewPassword => password,
            Self::Username => !password,
            Self::Otp | Self::Ignore => true,
        }
    }

    fn field_type(self) -> FieldType {
        match self {
            Self::Username => FieldType::Username,
            Self::CurrentPassword => FieldType::CurrentPassword,
            Self::NewPassword => FieldType::NewPassword,
            Self::Otp => FieldType::Otp,
            Self::Ignore => FieldType::Other,
        }
    }
}

/// One correction as the classifier sees it: no host (the caller filtered by host). Other keys (a
/// match row's `id`) are ignored, so the worker can pass the rows' `field_corrections` as they are.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Correction {
    /// [`CorrectionKind`] wire name; unknown = inert.
    pub kind: String,
    /// Which field.
    pub field: FieldAnchor,
}

fn words(s: &str) -> Vec<&str> {
    let mut w: Vec<&str> = s.split_whitespace().collect();
    w.sort_unstable();
    w.dedup();
    w
}

/// `(score, strong)`: how well a stored anchor `a` fits a page field `b` (§10.2), and whether a strong
/// anchor (label or exact position) agrees.
pub(crate) fn score(a: &FieldAnchor, b: &FieldAnchor) -> (i32, bool) {
    let mut s = 0;
    let mut strong = false;
    let (la, lb) = (anchor_label(&a.label), anchor_label(&b.label));
    if la.is_empty() && lb.is_empty() {
        s += 1;
    } else if la == lb {
        s += 4;
        strong = true;
    } else if !la.is_empty() && !lb.is_empty() {
        let (wa, wb) = (words(&la), words(&lb));
        let common = wa.iter().filter(|w| wb.contains(w)).count();
        let union = wa.len() + wb.len() - common;
        if common == 0 {
            s -= 1;
        } else if union > 0 && common * 2 >= union {
            s += 2;
            strong = true;
        }
    }
    if a.ordinal == b.ordinal {
        s += 2;
        strong = true;
    } else if a.ordinal.abs_diff(b.ordinal) == 1 {
        s += 1;
    }
    s += if a.input_type == b.input_type { 1 } else { -2 };
    if a.intent == b.intent && FormIntent::parse(&a.intent).is_some() {
        s += 1;
    }
    if !a.name.is_empty() && a.name == b.name {
        s += 1;
    }
    if !a.id.is_empty() && a.id == b.id {
        s += 1;
    }
    (s, strong)
}

/// The one candidate an anchor names, with its score (§10.2): at least [`APPLY_AT`], a strong anchor
/// agreeing, ahead of the next one by [`MARGIN`].
pub(crate) fn best_field(cands: &[Candidate], a: &FieldAnchor) -> Option<(i32, usize)> {
    if !a.is_valid() {
        return None;
    }
    let mut scored: Vec<(i32, bool, usize)> = cands
        .iter()
        .enumerate()
        .map(|(i, f)| {
            let (s, strong) = score(a, &f.anchor);
            (s, strong, i)
        })
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then(a.2.cmp(&b.2)));
    let &(top, strong, i) = scored.first()?;
    let next = scored.get(1).map_or(i32::MIN, |x| x.0);
    (top >= APPLY_AT && strong && top.saturating_sub(next) >= MARGIN).then_some((top, i))
}

/// Places one item's corrections on the page: per candidate, the kind placed there.
fn place(cands: &[Candidate], set: &[Correction]) -> Vec<Option<CorrectionKind>> {
    let mut best: Vec<(i32, usize, usize, CorrectionKind)> = Vec::new();
    for (ci, c) in set.iter().enumerate().take(MAX_CORRECTIONS) {
        let Some(kind) = CorrectionKind::parse(&c.kind) else {
            continue;
        };
        if let Some((top, i)) = best_field(cands, &c.field) {
            best.push((top, ci, i, kind));
        }
    }
    best.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    let mut out = vec![None; cands.len()];
    for (_, _, i, kind) in best {
        if out[i].is_none() {
            out[i] = Some(kind);
        }
    }
    out
}

/// [`classify`](super::classify) with the corrections of the matching items applied (§10.2–10.3).
/// `sets` holds one entry per matching item (an item with no correction here is an empty set): a
/// field is overridden when every set that places a correction on it agrees, and `ignore` only when
/// every set ignores it.
pub fn classify_corrected(page: &PageRecord, sets: &[Vec<Correction>]) -> Classification {
    let mut c = super::classify(page);
    let sets = &sets[..sets.len().min(MAX_SETS)];
    if sets.iter().all(Vec::is_empty) {
        return c;
    }
    let intents: Vec<&str> = c.groups.iter().map(|g| g.intent.as_str()).collect();
    let cands = candidates(page, &intents);
    let placed: Vec<Vec<Option<CorrectionKind>>> = sets.iter().map(|s| place(&cands, s)).collect();
    let mut per_group: Vec<Vec<(usize, CorrectionKind)>> = vec![Vec::new(); page.groups.len()];
    for (i, cand) in cands.iter().enumerate() {
        let kinds: Vec<CorrectionKind> = placed.iter().filter_map(|p| p[i]).collect();
        let Some(&k) = kinds.first() else { continue };
        if !kinds.iter().all(|x| *x == k) {
            continue;
        }
        if k == CorrectionKind::Ignore && kinds.len() != sets.len() {
            continue;
        }
        let input_type = &page.groups[cand.group].fields[cand.field].input_type;
        if k.fits(input_type) {
            per_group[cand.group].push((cand.field, k));
        }
    }
    for (gi, fixes) in per_group.into_iter().enumerate() {
        if !fixes.is_empty() {
            apply(&mut c.groups[gi], &fixes);
        }
    }
    c
}

/// Applies a group's overrides and repairs the structure around them (§10.3, §6.3).
fn apply(g: &mut GroupClass, fixes: &[(usize, CorrectionKind)]) {
    let fixed = |i: usize| fixes.iter().any(|(f, _)| *f == i);
    for &(i, k) in fixes {
        let f = &mut g.fields[i];
        f.field_type = k.field_type();
        f.score = 1.0;
        f.corrected = true;
        // A field the owner corrected (a login, password or code field, or "don't fill here") is
        // never an identity field (form-fill.md §11.10).
        f.id_type = None;
        f.id_score = 0.0;
        // … and never a card field (form-fill.md §12.10).
        f.cc_type = None;
        f.cc_score = 0.0;
    }
    g.card = g.card && g.fields.iter().any(|f| f.cc_type.is_some());
    let types: Vec<_> = g.fields.iter().map(|f| f.id_type).collect();
    g.identity = g.identity && super::idclass::identity_group(&types);
    let has = |k: CorrectionKind| fixes.iter().any(|(_, x)| *x == k);
    if has(CorrectionKind::Username) {
        for (i, f) in g.fields.iter_mut().enumerate() {
            if !fixed(i) && f.field_type == FieldType::Username {
                f.field_type = FieldType::Other;
            }
        }
        // A lone card-worded field taught as the username ("Numer karty" of a loyalty login) made
        // the group look like a payment form (form-fill.md §12.1).
        if matches!(g.intent, FormIntent::Other | FormIntent::Payment) {
            g.intent = FormIntent::Login;
        }
    }
    if has(CorrectionKind::CurrentPassword) {
        for (i, f) in g.fields.iter_mut().enumerate() {
            if !fixed(i) && f.field_type == FieldType::CurrentPassword {
                f.field_type = FieldType::NewPassword;
            }
        }
    }
    // §6.3 password order, for the fields the owner didn't fix: a confirm needs a new (or confirm)
    // before it; a new right after a new is its confirm.
    let mut prev: Option<FieldType> = None;
    for (i, f) in g.fields.iter_mut().enumerate() {
        let t = f.field_type;
        if !matches!(
            t,
            FieldType::CurrentPassword | FieldType::NewPassword | FieldType::ConfirmPassword
        ) {
            continue;
        }
        if !fixed(i) {
            if t == FieldType::ConfirmPassword
                && !matches!(
                    prev,
                    Some(FieldType::NewPassword | FieldType::ConfirmPassword)
                )
            {
                f.field_type = FieldType::NewPassword;
            } else if t == FieldType::NewPassword && prev == Some(FieldType::NewPassword) {
                f.field_type = FieldType::ConfirmPassword;
            }
        }
        prev = Some(f.field_type);
    }
}

/// [`classify_corrected`] over JSON, for the bindings: `sets` is `[[{kind, field}], …]`.
///
/// # Errors
/// [`RecordError`] for a malformed or over-limit record or sets.
pub fn classify_corrected_json(record: &str, sets: &str) -> Result<String, RecordError> {
    let page = PageRecord::from_json(record)?;
    if sets.len() > 256 * 1024 {
        return Err(RecordError::TooLarge);
    }
    let raw: Vec<Vec<serde_json::Value>> =
        serde_json::from_str(sets).map_err(|_| RecordError::Malformed)?;
    if raw.len() > MAX_SETS || raw.iter().any(|s| s.len() > MAX_CORRECTIONS) {
        return Err(RecordError::TooLarge);
    }
    // One element a reader can't use is skipped (inert), never the whole answer: the classifier
    // must keep working for every other field (forward compatibility, data-model §1.2).
    let sets: Vec<Vec<Correction>> = raw
        .into_iter()
        .map(|s| {
            s.into_iter()
                .filter_map(|c| serde_json::from_value(c).ok())
                .collect()
        })
        .collect();
    serde_json::to_string(&classify_corrected(&page, &sets)).map_err(|_| RecordError::Malformed)
}

#[cfg(test)]
mod tests {
    use super::super::record::{FieldRecord, GroupRecord, LabelSource};
    use super::super::{anchor_for, classify};
    use super::*;

    fn f(t: &str, label: &str, name: &str) -> FieldRecord {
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
            name: name.to_owned(),
            id: name.to_owned(),
            ..FieldRecord::default()
        }
    }

    fn page(fields: Vec<FieldRecord>) -> PageRecord {
        PageRecord {
            groups: vec![GroupRecord {
                form: true,
                headings: vec!["Sign in".to_owned()],
                fields,
            }],
            buttons: vec![],
        }
    }

    /// A bank-style login: a customer number the classifier may not call a username, a nickname
    /// field, a password.
    fn bank() -> PageRecord {
        page(vec![
            f("text", "Numer klienta", "nik"),
            f("text", "Pseudonim", "nick"),
            f("password", "Hasło", "pw"),
        ])
    }

    fn teach(p: &PageRecord, field: usize, kind: CorrectionKind) -> Correction {
        Correction {
            kind: kind.as_str().to_owned(),
            field: anchor_for(p, 0, field).expect("visible field"),
        }
    }

    fn types(c: &Classification) -> Vec<(FieldType, bool)> {
        c.groups[0]
            .fields
            .iter()
            .map(|f| (f.field_type, f.corrected))
            .collect()
    }

    #[test]
    fn taught_field_applies_on_same_page() {
        let p = bank();
        let c = classify_corrected(&p, &[vec![teach(&p, 0, CorrectionKind::Username)]]);
        assert_eq!(types(&c)[0], (FieldType::Username, true));
        assert_ne!(
            types(&c)[1].0,
            FieldType::Username,
            "one username per group"
        );
        assert_eq!(c.groups[0].fields[2].field_type, FieldType::CurrentPassword);
    }

    #[test]
    fn label_renamed_position_and_attrs_kept() {
        let taught = bank();
        let corr = teach(&taught, 0, CorrectionKind::Username);
        let mut p = bank();
        p.groups[0].fields[0].label = "Identyfikator".to_owned();
        let c = classify_corrected(&p, &[vec![corr]]);
        assert_eq!(types(&c)[0], (FieldType::Username, true));
    }

    #[test]
    fn field_reordered_with_its_label() {
        let taught = bank();
        let corr = teach(&taught, 0, CorrectionKind::Username);
        let mut p = bank();
        p.groups[0].fields.swap(0, 1);
        // Attributes changed too: the label carries it.
        p.groups[0].fields[1].name = "x1".to_owned();
        p.groups[0].fields[1].id = "x1".to_owned();
        let c = classify_corrected(&p, &[vec![corr]]);
        assert_eq!(types(&c)[1], (FieldType::Username, true));
        assert!(!types(&c)[0].1);
    }

    #[test]
    fn two_identical_labels_ordinal_decides() {
        let mk = || {
            page(vec![
                f("text", "Kod", ""),
                f("text", "Kod", ""),
                f("password", "Hasło", ""),
            ])
        };
        let taught = mk();
        let corr = teach(&taught, 1, CorrectionKind::Username);
        let c = classify_corrected(&mk(), &[vec![corr]]);
        assert!(!types(&c)[0].1);
        assert_eq!(types(&c)[1], (FieldType::Username, true));
    }

    #[test]
    fn page_changed_falls_back_to_classifier() {
        let taught = bank();
        let corr = teach(&taught, 1, CorrectionKind::Username);
        let p = page(vec![
            f("email", "Adres e-mail", "mail"),
            f("password", "Hasło", "pass"),
        ]);
        let c = classify_corrected(&p, &[vec![corr]]);
        assert_eq!(c, classify(&p));
        assert!(c.groups[0].fields.iter().all(|f| !f.corrected));
    }

    #[test]
    fn weak_attributes_alone_never_place() {
        let mut a = anchor_for(&bank(), 0, 1).unwrap();
        // Same name/id/type/intent, but another label and position.
        a.label = "zupelnie inne".to_owned();
        a.ordinal = 9;
        a.count = 10;
        let p = bank();
        let c = classify_corrected(
            &p,
            &[vec![Correction {
                kind: "username".to_owned(),
                field: a,
            }]],
        );
        assert_eq!(c, classify(&p));
    }

    /// The F1-1 hard rule: a password kind never lands on a non-password input, a username never on a
    /// password input.
    #[test]
    fn corrected_fields_lose_their_identity_type() {
        // An address form: the postcode field taught as a one-time code is no identity field any
        // more (form-fill.md §11.10, review F3 L1).
        let f = |label: &str, y: f64| FieldRecord {
            input_type: "text".into(),
            label: label.into(),
            label_source: LabelSource::LabelFor,
            max_length: -1,
            rect: crate::formfill::Rect {
                x: 0.0,
                y,
                w: 200.0,
                h: 30.0,
            },
            visible: true,
            ..FieldRecord::default()
        };
        let p = PageRecord {
            groups: vec![GroupRecord {
                form: true,
                headings: vec!["Adres dostawy".into()],
                fields: vec![
                    f("Imię", 0.0),
                    f("Nazwisko", 40.0),
                    f("Ulica i numer", 80.0),
                    f("Kod pocztowy", 120.0),
                    f("Miejscowość", 160.0),
                ],
            }],
            buttons: vec![],
        };
        assert!(classify(&p).groups[0].fields[3].id_type.is_some());
        let c = classify_corrected(&p, &[vec![teach(&p, 3, CorrectionKind::Otp)]]);
        assert_eq!(c.groups[0].fields[3].id_type, None);
        assert!(c.groups[0].identity, "four families left");
    }

    #[test]
    fn password_kinds_only_on_password_inputs() {
        let p = bank();
        for k in [CorrectionKind::CurrentPassword, CorrectionKind::NewPassword] {
            let c = classify_corrected(&p, &[vec![teach(&p, 0, k)]]);
            assert_eq!(c, classify(&p), "{k:?} on a text input is inert");
            assert!(!k.fits("text") && !k.fits("email") && k.fits("password"));
        }
        let c = classify_corrected(&p, &[vec![teach(&p, 2, CorrectionKind::Username)]]);
        assert_eq!(c, classify(&p));
        assert!(!CorrectionKind::Username.fits("password"));
    }

    #[test]
    fn ignore_hides_and_needs_every_item() {
        let p = bank();
        let ign = teach(&p, 2, CorrectionKind::Ignore);
        let c = classify_corrected(&p, &[vec![ign.clone()]]);
        assert_eq!(types(&c)[2], (FieldType::Other, true));
        // A second matching item without the correction: it could still fill there.
        let c = classify_corrected(&p, &[vec![ign.clone()], vec![]]);
        assert_eq!(c.groups[0].fields[2].field_type, FieldType::CurrentPassword);
        let c = classify_corrected(&p, &[vec![ign.clone()], vec![ign]]);
        assert_eq!(types(&c)[2], (FieldType::Other, true));
    }

    #[test]
    fn disagreeing_items_leave_the_classifier() {
        let p = bank();
        let c = classify_corrected(
            &p,
            &[
                vec![teach(&p, 0, CorrectionKind::Username)],
                vec![teach(&p, 0, CorrectionKind::Otp)],
            ],
        );
        assert!(!types(&c)[0].1);
        // An item with nothing there doesn't block a non-ignore kind.
        let c = classify_corrected(&p, &[vec![teach(&p, 0, CorrectionKind::Username)], vec![]]);
        assert_eq!(types(&c)[0], (FieldType::Username, true));
    }

    #[test]
    fn unknown_kind_and_bad_anchor_are_inert() {
        let p = bank();
        let mut c1 = teach(&p, 0, CorrectionKind::Username);
        c1.kind = "future_kind".to_owned();
        let mut c2 = teach(&p, 0, CorrectionKind::Username);
        c2.field.count = 0;
        assert_eq!(classify_corrected(&p, &[vec![c1, c2]]), classify(&p));
    }

    #[test]
    fn username_makes_an_other_group_a_login() {
        let p = PageRecord {
            groups: vec![GroupRecord {
                form: false,
                headings: vec![],
                fields: vec![f("text", "Numer karty", "card")],
            }],
            buttons: vec![],
        };
        let c = classify_corrected(&p, &[vec![teach(&p, 0, CorrectionKind::Username)]]);
        assert_eq!(c.groups[0].intent, FormIntent::Login);
        assert_eq!(types(&c)[0], (FieldType::Username, true));
    }

    #[test]
    fn current_password_demotes_the_other_current() {
        let p = page(vec![
            f("password", "Stare hasło", ""),
            f("password", "Kod PIN", ""),
        ]);
        let c = classify_corrected(&p, &[vec![teach(&p, 1, CorrectionKind::CurrentPassword)]]);
        assert_eq!(types(&c)[1], (FieldType::CurrentPassword, true));
        assert_ne!(c.groups[0].fields[0].field_type, FieldType::CurrentPassword);
    }

    #[test]
    fn anchor_counts_visible_fields_only() {
        let mut p = bank();
        p.groups[0].fields[0].visible = false;
        assert!(anchor_for(&p, 0, 0).is_none());
        let a = anchor_for(&p, 0, 1).unwrap();
        assert_eq!((a.ordinal, a.count), (0, 2));
        assert_eq!(a.label, "pseudonim");
        assert_eq!(a.intent, classify(&p).groups[0].intent.as_str());
        assert!(a.is_valid());
    }

    #[test]
    fn placeholder_stands_in_for_a_missing_label() {
        let mut p = bank();
        p.groups[0].fields[0].label = String::new();
        p.groups[0].fields[0].placeholder = "Twój LOGIN".to_owned();
        assert_eq!(anchor_for(&p, 0, 0).unwrap().label, "twoj login");
    }

    #[test]
    fn json_roundtrip_and_limits() {
        let p = bank();
        let rec = serde_json::to_string(&p).unwrap();
        let a = super::super::anchor_json(&rec, 0, 0).unwrap();
        let sets = format!(r#"[[{{"kind":"username","field":{a}}}]]"#);
        let out = classify_corrected_json(&rec, &sets).unwrap();
        assert!(out.contains(r#""corrected":true"#));
        assert_eq!(super::super::anchor_json(&rec, 0, 9).unwrap(), "null");
        let many = format!("[{}]", vec!["[]"; MAX_SETS + 1].join(","));
        assert_eq!(
            classify_corrected_json(&rec, &many),
            Err(RecordError::TooLarge)
        );
        assert_eq!(
            classify_corrected_json(&rec, "{}"),
            Err(RecordError::Malformed)
        );
        // The plain answer never carries the marker.
        assert!(
            !super::super::classify_json(&rec)
                .unwrap()
                .contains("corrected")
        );
    }
}
