//! One-time-code fields the model misses: a lone field that says it is one ("Kod jednorazowy"), a
//! bare "Kod" or an unlabelled field on a page that asks for a code, and boxes of one digit each.
//!
//! The model learned codes mostly from `maxlength`, which many pages don't set, and gives
//! `autocomplete="one-time-code"` next to no weight. That token alone isn't enough here either: pages
//! put it on names and searches to keep the browser's own suggestions away. "Kod" alone means little (postcode, discount, product), so it counts only when
//! every word around it is about receiving a code, and the page or the field's shape agrees.

use std::sync::OnceLock;

use regex::Regex;

use super::cardclass;
use super::features::{f1_candidate, is_text_like};
use super::text::norm;
use super::vocab::{Concept, Cue};
use super::{ButtonRecord, FieldRecord, GroupRecord};

/// Fewest and most boxes of a code typed one digit per box.
pub(super) const BOXES: std::ops::RangeInclusive<usize> = 4..=8;

fn re(cell: &'static OnceLock<Regex>, pattern: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pattern).expect("otp regex"))
}

/// Text that names a one-time code and can't mean another code.
fn names_code(text: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    re(
        &RE,
        r"\b(otp|totp|2fa|mfa|one ?time (pass ?)?(code|password|pin)|(verification|security|authentication|confirmation|authenticator|login|sign ?in|sms|email|e mail) code|(\d|six|four|eight) digit code|kod\w* (sms|jednorazow\w*|weryfikac\w*|autoryzac\w*|uwierzytelni\w*|potwierdzaj\w*|bezpieczenstwa|logowania|dostepu|z (sms\w*|e ?mail\w*|wiadomosci|aplikacji))|(jednorazow\w*|weryfikac\w*|autoryzac\w*|\d cyfrow\w*|(szescio|cztero|osmio)cyfrow\w*) kod\w*|haslo jednorazowe)\b",
    )
    .is_match(text)
}

/// Text that is about typing in a code and nothing else: "Kod", "Wpisz kod", "Enter the code we sent
/// you". "Kod klienta" is not: every word has to fit.
fn asks_for_code(text: &str) -> bool {
    static CODE: OnceLock<Regex> = OnceLock::new();
    static WORDS: OnceLock<Regex> = OnceLock::new();
    re(&CODE, r"\b(kod|kodu|code)\b").is_match(text)
        && re(
            &WORDS,
            r"^\s*((kod|kodu|code|wpisz|wprowadz|podaj|przepisz|prosze|enter|type|insert|your|the|a|we|you|just|sent|to|from|by|via|in|here|below|twoj|swoj|tutaj|ponizej|otrzyman\w*|wyslan\w*|wyslalismy|przeslan\w*|ktory|do|ciebie|na|z|w|e|mail|maila|mailem|email|emaila|sms|smsa|sms em|wiadomosci|message|text|digit|cyfrow\w*|cyfr\w*|adres|address|numer|number|phone|telefonu|\d+)\s*)+$",
        )
        .is_match(text)
}

/// `text` with `with` for the e-mail addresses in it, also masked ones: "j***n@e***e.com", which the
/// page script reads as "j n@e e.com" (it drops the asterisks, form-record.ts).
pub(super) fn without_mail(text: &str, with: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    re(
        &RE,
        r"(?:\b\w{1,3}[\s*•]+)?(?:[^\s@]*@|\B@)[^\s@]*(?:\s+\w{0,3}(?:\.[a-z]{2,})+)?",
    )
    .replace_all(text, with)
    .into_owned()
}

/// A heading without the address the code went to: "Podaj kod wysłany na adres jan@example.com".
fn heading(text: &str) -> String {
    norm(&without_mail(text, " "))
}

/// The name of one box: "Cyfra 1 z 6", "Digit 1".
fn names_box(text: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    re(
        &RE,
        r"^\s*(cyfra|digit|znak|character)( (nr|number))? \d( (z|of) \d)?\s*$",
    )
    .is_match(text)
}

/// `autocomplete="one-time-code"`.
pub(super) fn has_token(f: &FieldRecord) -> bool {
    f.autocomplete
        .split_whitespace()
        .any(|t| t.eq_ignore_ascii_case("one-time-code"))
}

/// Boxes for one character each: they say so with `maxlength`, or they are small, of one size and in
/// one row (a box without `maxlength` takes a pasted code and spreads it).
pub(super) fn one_each(fields: &[&FieldRecord]) -> bool {
    let near = |a: f64, b: f64| (a - b).abs() <= 2.0;
    let first = &fields[0].rect;
    fields.iter().all(|f| f.max_length == 1)
        || fields.iter().all(|f| {
            let r = &f.rect;
            r.w >= 16.0
                && r.w <= 96.0
                && r.w <= r.h * 1.6
                && near(r.w, first.w)
                && near(r.h, first.h)
                && near(r.y, first.y)
        })
}

/// Text that makes a field something else even next to code words.
pub(super) fn other_code(text: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    Concept::NotOtp.hit(text)
        || re(
            &RE,
            r"\b(image|picture|obraz\w*|captcha|invit\w*|zaproszen\w*|backup|zapasow\w*|recovery|odzyskiwani\w*|produkt\w*|product|klient\w*|customer|kraj\w*|country|swift|bic)\b",
        )
        .is_match(text)
}

/// Nothing but an example: "000000", "••• •••", "123-456", "".
fn no_words(text: &str) -> bool {
    !text.chars().any(char::is_alphabetic)
}

/// The fields of `g` that take a one-time code by these rules (positions), none when unsure.
/// `buttons`: the group's own.
pub(crate) fn code_fields(g: &GroupRecord, buttons: &[&ButtonRecord]) -> Vec<usize> {
    let shown: Vec<usize> = (0..g.fields.len())
        .filter(|&i| {
            let f = &g.fields[i];
            f.visible
                && !matches!(
                    f.input_type.as_str(),
                    "checkbox" | "radio" | "submit" | "button" | "reset" | "image"
                )
        })
        .collect();
    let headings: Vec<String> = g.headings.iter().map(|h| heading(h)).collect();
    let page_says = headings
        .iter()
        .any(|h| (names_code(h) || asks_for_code(h) || Cue::OtpStep.hit(h)) && !other_code(h))
        || buttons.iter().any(|b| Cue::OtpStep.hit(&norm(&b.text)));

    // one digit per box: they are the whole form
    if BOXES.contains(&shown.len()) {
        let fields: Vec<&FieldRecord> = shown.iter().map(|&i| &g.fields[i]).collect();
        let boxes = one_each(&fields)
            && fields.iter().all(|f| {
                is_text_like(&f.input_type)
                    || matches!(f.input_type.as_str(), "password" | "number")
            });
        let said = page_says
            || fields.iter().any(|f| field_names_code(f))
            || fields
                .iter()
                .all(|f| has_token(f) || names_box(&norm(&f.aria)));
        return if boxes && said { shown } else { Vec::new() };
    }

    let &[i] = shown.as_slice() else {
        return Vec::new();
    };
    let f = &g.fields[i];
    if !is_text_like(&f.input_type) || !f1_candidate(f) || cardclass::card_text(f) {
        return Vec::new();
    }
    let (label, hint) = (norm(&f.label), norm(&f.placeholder));
    if other_code(&label) || other_code(&hint) || f.input_type == "email" {
        return Vec::new();
    }
    let shape = (4..=8).contains(&f.max_length) || f.numeric || f.input_type == "number";
    let yes = names_code(&label)
        || names_code(&hint)
        || ((asks_for_code(&label) || (no_words(&label) && asks_for_code(&hint)))
            && (page_says || shape))
        || (no_words(&label) && no_words(&hint) && page_says && shape)
        || (has_token(f)
            && (asks_for_code(&label)
                || (no_words(&label)
                    && (asks_for_code(&hint) || (no_words(&hint) && (page_says || shape))))));
    if yes { vec![i] } else { Vec::new() }
}

fn field_names_code(f: &FieldRecord) -> bool {
    [&f.label, &f.placeholder, &f.aria].iter().any(|t| {
        let t = norm(t);
        names_code(&t) && !other_code(&t)
    })
}
