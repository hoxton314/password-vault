//! Feature vectors (form-fill.md §6.2): named, mostly boolean, computed from a [`PageRecord`]. The
//! trainer and the runtime use this same code, so they can't drift.

use std::sync::OnceLock;

use super::record::{FieldRecord, GroupRecord, LabelSource, PageRecord};
use super::text::{norm, norm_attr};
use super::vocab::{Concept, Cue};

/// Text sources of a field, strongest first.
const SOURCES: [&str; 5] = ["label", "near", "ph", "aria", "attr"];

/// The names of the field features, in vector order.
pub(crate) fn field_names() -> &'static [String] {
    static N: OnceLock<Vec<String>> = OnceLock::new();
    N.get_or_init(|| {
        let mut n: Vec<String> = Vec::new();
        for s in SOURCES {
            for c in Concept::ALL {
                n.push(format!("{s}.{}", c.name()));
            }
        }
        for s in [
            "ac.username",
            "ac.email",
            "ac.current",
            "ac.new",
            "ac.otp",
            "ac.off",
            "ac.tel",
            "type.password",
            "type.email",
            "type.tel",
            "type.number",
            "type.text",
            "type.search",
            "numeric",
            "maxlen.1",
            "maxlen.2_3",
            "maxlen.4_8",
            "label.none",
            "label.src.label",
            "label.src.geometry",
            "label.src.floating",
            "pw.count1",
            "pw.count2",
            "pw.count3plus",
            "pw.index0",
            "pw.index1",
            "pw.index2plus",
            "pw.none_in_group",
            "text.before_pw",
            "text.nearest_before_pw",
            "text.after_pw",
            "group.single_field",
            "run.digit_boxes",
            "prev_pw.new_cue",
            "prev_pw.exists",
            "next_pw.confirm_cue",
            "next_pw.exists",
            "group.form",
            "nopw.login_cue",
            "nopw.no_login_cue",
            "group.identity_fields",
            "group.otp_cue_field",
            "group.user_label_elsewhere",
        ] {
            n.push(s.to_owned());
        }
        for s in ["heading", "button"] {
            for c in Cue::ALL {
                n.push(format!("{s}.{}", c.name()));
            }
        }
        n
    })
}

/// The names of the group (intent) features, in vector order.
pub(crate) fn group_names() -> &'static [String] {
    static N: OnceLock<Vec<String>> = OnceLock::new();
    N.get_or_init(|| {
        let mut n: Vec<String> = Vec::new();
        for s in ["heading", "button"] {
            for c in Cue::ALL {
                n.push(format!("{s}.{}", c.name()));
            }
        }
        for s in [
            "pw.count0",
            "pw.count1",
            "pw.count2",
            "pw.count3plus",
            "fields.user_cue",
            "fields.password_cue",
            "fields.current_cue",
            "fields.new_cue",
            "fields.confirm_cue",
            "fields.otp_cue",
            "fields.identity_cue",
            "fields.newsletter_cue",
            "fields.search_cue",
            "fields.digit_boxes",
            "fields.text1",
            "fields.text_many",
            "group.form",
            "fields.identity_many",
            "fields.card_cue",
        ] {
            n.push(s.to_owned());
        }
        n
    })
}

/// Normalised texts of one field, by source.
struct FieldText {
    by_source: [String; 5],
    ac: Vec<String>,
}

impl FieldText {
    fn of(f: &FieldRecord) -> Self {
        FieldText {
            by_source: [
                norm(&f.label),
                norm(&f.near),
                norm(&f.placeholder),
                norm_attr(&f.aria),
                norm_attr(&f.attrs),
            ],
            ac: f
                .autocomplete
                .split_whitespace()
                .map(str::to_ascii_lowercase)
                .collect(),
        }
    }

    /// Whether the strong visible sources (label, placeholder) mention `c`.
    fn visible(&self, c: Concept) -> bool {
        c.hit(&self.by_source[0]) || c.hit(&self.by_source[2])
    }
}

/// Whether a field is one of F1's candidates: an `input` (not a `select`, `textarea` or date input,
/// which only the identity head reads, form-fill.md §11.1).
pub(crate) fn f1_candidate(f: &FieldRecord) -> bool {
    !matches!(
        f.input_type.as_str(),
        "select" | "textarea" | "date" | "datetime-local" | "month" | "week" | "time"
    )
}

pub(crate) fn is_text_like(t: &str) -> bool {
    !matches!(
        t,
        "select"
            | "textarea"
            | "date"
            | "datetime-local"
            | "month"
            | "week"
            | "time"
            | "password"
            | "checkbox"
            | "radio"
            | "submit"
            | "button"
            | "hidden"
            | "file"
            | "image"
            | "reset"
            | "range"
            | "color"
    )
}

/// Per-group facts the field features need.
struct GroupFacts {
    texts: Vec<FieldText>,
    /// Indices of visible password fields.
    pws: Vec<usize>,
    /// Visible fields.
    visible: usize,
    /// Fields in a run of ≥ 4 adjacent visible one-character fields.
    digit_box: Vec<bool>,
    heading_cues: Vec<bool>,
    button_cues: Vec<bool>,
}

fn group_facts(page: &PageRecord, gi: usize, g: &GroupRecord) -> GroupFacts {
    let texts: Vec<FieldText> = g.fields.iter().map(FieldText::of).collect();
    let pws: Vec<usize> = g
        .fields
        .iter()
        .enumerate()
        .filter(|(_, f)| f.visible && f.input_type == "password")
        .map(|(i, _)| i)
        .collect();
    let visible = g
        .fields
        .iter()
        .filter(|f| f.visible && f1_candidate(f))
        .count();
    let mut digit_box = vec![false; g.fields.len()];
    let mut run: Vec<usize> = Vec::new();
    let flush = |run: &mut Vec<usize>, digit_box: &mut Vec<bool>| {
        if run.len() >= 4 {
            for &i in run.iter() {
                digit_box[i] = true;
            }
        }
        run.clear();
    };
    for (i, f) in g.fields.iter().enumerate() {
        if !f.visible {
            continue;
        }
        if f.max_length == 1 {
            run.push(i);
        } else {
            flush(&mut run, &mut digit_box);
        }
    }
    flush(&mut run, &mut digit_box);
    let headings: Vec<String> = g.headings.iter().map(|h| norm(h)).collect();
    let buttons: Vec<String> = page
        .buttons
        .iter()
        .filter(|b| b.group == u32::try_from(gi).ok())
        .map(|b| {
            let t = norm(&b.text);
            if t.trim().is_empty() {
                norm_attr(&b.aria)
            } else {
                t
            }
        })
        .collect();
    let heading_cues = Cue::ALL
        .iter()
        .map(|c| headings.iter().any(|h| c.hit(h)))
        .collect();
    let button_cues = Cue::ALL
        .iter()
        .map(|c| buttons.iter().any(|b| c.hit(b)))
        .collect();
    GroupFacts {
        texts,
        pws,
        visible,
        digit_box,
        heading_cues,
        button_cues,
    }
}

fn b(v: bool) -> f32 {
    if v { 1.0 } else { 0.0 }
}

/// Feature vectors of one page: per group, the group vector and one vector per field.
pub(crate) struct PageFeatures {
    /// `[group][field]` field vectors.
    pub(crate) fields: Vec<Vec<Vec<f32>>>,
    /// `[group]` group vectors.
    pub(crate) groups: Vec<Vec<f32>>,
}

/// Computes every feature vector of `page`.
pub(crate) fn page_features(page: &PageRecord) -> PageFeatures {
    let mut fields = Vec::with_capacity(page.groups.len());
    let mut groups = Vec::with_capacity(page.groups.len());
    for (gi, g) in page.groups.iter().enumerate() {
        let facts = group_facts(page, gi, g);
        let mut fv = Vec::with_capacity(g.fields.len());
        for (i, f) in g.fields.iter().enumerate() {
            fv.push(field_vector(g, &facts, i, f));
        }
        fields.push(fv);
        groups.push(group_vector(g, &facts));
    }
    PageFeatures { fields, groups }
}

fn field_vector(g: &GroupRecord, facts: &GroupFacts, i: usize, f: &FieldRecord) -> Vec<f32> {
    let t = &facts.texts[i];
    let mut v: Vec<f32> = Vec::with_capacity(field_names().len());
    for text in &t.by_source {
        for c in Concept::ALL {
            v.push(b(c.hit(text)));
        }
    }
    let ac = |s: &str| t.ac.iter().any(|a| a == s);
    v.push(b(ac("username")));
    v.push(b(ac("email")));
    v.push(b(ac("current-password")));
    v.push(b(ac("new-password")));
    v.push(b(ac("one-time-code")));
    v.push(b(ac("off") || ac("nope") || ac("false")));
    v.push(b(t.ac.iter().any(|a| a.starts_with("tel"))));
    let ty = f.input_type.as_str();
    v.push(b(ty == "password"));
    v.push(b(ty == "email"));
    v.push(b(ty == "tel"));
    v.push(b(ty == "number"));
    v.push(b(
        is_text_like(ty) && !matches!(ty, "email" | "tel" | "number" | "search")
    ));
    v.push(b(ty == "search"));
    v.push(b(f.numeric || ty == "number"));
    v.push(b(f.max_length == 1));
    v.push(b((2..=3).contains(&f.max_length)));
    v.push(b((4..=8).contains(&f.max_length)));
    v.push(b(f.label_source == LabelSource::None));
    v.push(b(matches!(
        f.label_source,
        LabelSource::LabelFor | LabelSource::LabelWrap | LabelSource::AriaLabelledby
    )));
    v.push(b(matches!(
        f.label_source,
        LabelSource::Left | LabelSource::Above | LabelSource::Table
    )));
    v.push(b(f.label_source == LabelSource::Floating));
    let n = facts.pws.len();
    v.push(b(n == 1));
    v.push(b(n == 2));
    v.push(b(n >= 3));
    let pw_index = facts.pws.iter().position(|&p| p == i);
    v.push(b(pw_index == Some(0)));
    v.push(b(pw_index == Some(1)));
    v.push(b(pw_index.is_some_and(|p| p >= 2)));
    v.push(b(n == 0));
    let text_like = ty != "password" && is_text_like(ty) && f.visible;
    let first_pw = facts.pws.first().copied();
    let last_pw = facts.pws.last().copied();
    v.push(b(text_like && first_pw.is_some_and(|p| i < p)));
    let nearest_before = first_pw.and_then(|p| {
        (0..p).rev().find(|&j| {
            let o = &g.fields[j];
            o.visible && o.input_type != "password" && is_text_like(&o.input_type)
        })
    });
    v.push(b(text_like && nearest_before == Some(i)));
    v.push(b(text_like && last_pw.is_some_and(|p| i > p)));
    v.push(b(facts.visible == 1 && f.visible));
    v.push(b(facts.digit_box[i]));
    let (prev, next) = match pw_index {
        Some(p) => (
            p.checked_sub(1).and_then(|q| facts.pws.get(q)).copied(),
            facts.pws.get(p + 1).copied(),
        ),
        None => (None, None),
    };
    v.push(b(prev.is_some_and(|q| {
        facts.texts[q].visible(Concept::New) || facts.texts[q].visible(Concept::Confirm)
    })));
    v.push(b(prev.is_some()));
    v.push(b(
        next.is_some_and(|q| facts.texts[q].visible(Concept::Confirm))
    ));
    v.push(b(next.is_some()));
    v.push(b(g.form));
    let cue = |c: Cue| {
        let k = Cue::ALL.iter().position(|x| *x == c).unwrap_or(0);
        facts.heading_cues[k] || facts.button_cues[k]
    };
    let login_cue = cue(Cue::Login) || cue(Cue::Next) || cue(Cue::Forgot);
    v.push(b(n == 0 && login_cue));
    v.push(b(n == 0
        && !login_cue
        && !cue(Cue::Signup)
        && !cue(Cue::OtpStep)));
    v.push(b(g.fields.iter().zip(&facts.texts).enumerate().any(
        |(j, (o, t))| j != i && o.visible && f1_candidate(o) && t.visible(Concept::Identity),
    )));
    v.push(b(g.fields.iter().zip(&facts.texts).enumerate().any(
        |(j, (o, t))| {
            j != i
                && o.visible
                && f1_candidate(o)
                && t.visible(Concept::Otp)
                && !t.visible(Concept::NotOtp)
        },
    )));
    // Another visible field is visibly labelled as the account identifier ("Login", "Numer klienta"):
    // an e-mail field next to it is contact data, not the username (F3 corpus).
    v.push(b(g.fields.iter().zip(&facts.texts).enumerate().any(
        |(j, (o, t))| j != i && o.visible && f1_candidate(o) && t.visible(Concept::User),
    ) && !t.visible(Concept::User)));
    for c in &facts.heading_cues {
        v.push(b(*c));
    }
    for c in &facts.button_cues {
        v.push(b(*c));
    }
    debug_assert_eq!(v.len(), field_names().len());
    v
}

fn group_vector(g: &GroupRecord, facts: &GroupFacts) -> Vec<f32> {
    let mut v: Vec<f32> = Vec::with_capacity(group_names().len());
    for c in &facts.heading_cues {
        v.push(b(*c));
    }
    for c in &facts.button_cues {
        v.push(b(*c));
    }
    let n = facts.pws.len();
    v.push(b(n == 0));
    v.push(b(n == 1));
    v.push(b(n == 2));
    v.push(b(n >= 3));
    let vis = |c: Concept| {
        g.fields
            .iter()
            .zip(&facts.texts)
            .any(|(f, t)| f.visible && f1_candidate(f) && t.visible(c))
    };
    v.push(b(vis(Concept::User) || vis(Concept::Email)));
    v.push(b(vis(Concept::Password)));
    v.push(b(vis(Concept::Current)));
    v.push(b(vis(Concept::New)));
    v.push(b(vis(Concept::Confirm)));
    v.push(b(g.fields.iter().zip(&facts.texts).any(|(f, t)| {
        f.visible && f1_candidate(f) && t.visible(Concept::Otp) && !t.visible(Concept::NotOtp)
    })));
    v.push(b(vis(Concept::Identity)));
    v.push(b(vis(Concept::Newsletter)));
    v.push(b(vis(Concept::Search)));
    v.push(b(facts.digit_box.iter().any(|d| *d)));
    let texts = g
        .fields
        .iter()
        .filter(|f| f.visible && f.input_type != "password" && is_text_like(&f.input_type))
        .count();
    v.push(b(texts == 1));
    v.push(b(texts >= 4));
    v.push(b(g.form));
    v.push(b(super::idclass::identity_field_count(g) >= 3));
    v.push(b(g
        .fields
        .iter()
        .any(|f| f.visible && super::cardclass::card_text(f))));
    debug_assert_eq!(v.len(), group_names().len());
    v
}

/// Whether a password-type field is visibly something else: a card security code, a postcode, a
/// security answer (the not-a-code vocabulary) with no password word in its label or placeholder.
pub(crate) fn not_a_password(f: &FieldRecord) -> bool {
    let t = FieldText::of(f);
    (t.visible(Concept::NotOtp) || super::cardclass::card_text(f)) && !t.visible(Concept::Password)
}

/// Whether a text field is visibly a repeat of another ("Confirm e-mail", "Powtórz e-mail") and not
/// a password field.
pub(crate) fn confirm_text(f: &FieldRecord) -> bool {
    let t = FieldText::of(f);
    f.input_type != "password" && t.visible(Concept::Confirm) && !t.visible(Concept::Password)
}

/// Whether a button's text reads like a submit (form-fill.md §7.5).
pub(crate) fn button_is_submit(text: &str, aria: &str) -> bool {
    let t = norm(text);
    let t = if t.trim().is_empty() {
        norm_attr(aria)
    } else {
        t
    };
    super::vocab::submit_text(&t)
}
