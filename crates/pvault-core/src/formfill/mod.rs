//! The form-field classifier (form-fill.md, D68): which visible fields of a page are the username,
//! the current / new / confirm password and a one-time code, and what each form is for, from what the
//! user sees (labels found by geometry, headings, button text, field order) with developer attributes
//! as weak signals only.
//!
//! The extension's content script builds a [`PageRecord`]; [`classify`] scores it with Fathom-style
//! logistic models (features × weights, research §7.1) and a few structural rules. Pure: no keys, no
//! vault, no values. **Labels are never a security boundary**: origin binding (D7), visibility,
//! user-started fills and D49 are decided elsewhere and don't depend on this.

mod anchor;
pub mod card;
mod cardclass;
mod corrections;
mod features;
mod idclass;
pub mod identity;
mod model;
mod otp;
mod prior;
pub mod recipe;
mod record;
pub mod save;
pub mod teach;
pub mod template;
mod text;
mod vocab;
mod weights;

use serde::Serialize;

pub use cardclass::CcType;
pub use idclass::IdType;
pub use record::{
    ButtonKind, ButtonRecord, FieldRecord, GroupRecord, LabelSource, MAX_BUTTONS, MAX_FIELDS,
    MAX_GROUPS, MAX_HEADINGS, MAX_OPTION_STR, MAX_OPTIONS, MAX_OPTIONS_TOTAL, MAX_STR,
    OptionRecord, PageRecord, RecordError, Rect,
};

pub use anchor::{
    FieldAnchor, MAX_ANCHOR_ATTR, MAX_ANCHOR_LABEL, MAX_ANCHOR_TYPE, MAX_COUNT, MAX_ORDINAL,
    anchor_for,
};
pub use corrections::{
    Correction, CorrectionKind, MAX_CORRECTIONS, MAX_SETS, classify_corrected,
    classify_corrected_json,
};

use model::{FIELD_TYPES, INTENTS, Models, Scored, THRESHOLD, decide, models};

/// What a field is (form-fill.md §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldType {
    /// The account identifier.
    Username,
    /// The password of an existing account.
    CurrentPassword,
    /// A new password.
    NewPassword,
    /// The repeat of the new password.
    ConfirmPassword,
    /// A one-time code.
    Otp,
    /// Anything else.
    Other,
}

impl FieldType {
    /// The wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            FieldType::Username => "username",
            FieldType::CurrentPassword => "current_password",
            FieldType::NewPassword => "new_password",
            FieldType::ConfirmPassword => "confirm_password",
            FieldType::Otp => "otp",
            FieldType::Other => "other",
        }
    }

    /// Parses a wire name.
    pub fn parse(s: &str) -> Option<Self> {
        [
            FieldType::Username,
            FieldType::CurrentPassword,
            FieldType::NewPassword,
            FieldType::ConfirmPassword,
            FieldType::Otp,
            FieldType::Other,
        ]
        .into_iter()
        .find(|t| t.as_str() == s)
    }
}

/// What a form is for (form-fill.md §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FormIntent {
    /// Sign in.
    Login,
    /// Create an account.
    Signup,
    /// Change or reset a password.
    ChangePassword,
    /// Enter a one-time code.
    OtpStep,
    /// Give an address or personal details: checkout, delivery, billing (form-fill.md §11.5).
    Address,
    /// Pay by card: card details with no address (form-fill.md §12.1).
    Payment,
    /// Something else.
    Other,
}

impl FormIntent {
    /// The wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            FormIntent::Login => "login",
            FormIntent::Signup => "signup",
            FormIntent::ChangePassword => "change_password",
            FormIntent::OtpStep => "otp_step",
            FormIntent::Address => "address",
            FormIntent::Payment => "payment",
            FormIntent::Other => "other",
        }
    }

    /// Parses a wire name.
    pub fn parse(s: &str) -> Option<Self> {
        [
            FormIntent::Login,
            FormIntent::Signup,
            FormIntent::ChangePassword,
            FormIntent::OtpStep,
            FormIntent::Address,
            FormIntent::Payment,
            FormIntent::Other,
        ]
        .into_iter()
        .find(|t| t.as_str() == s)
    }
}

/// One field's answer.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct FieldClass {
    /// The decided type.
    #[serde(rename = "type")]
    pub field_type: FieldType,
    /// Its probability (for `other`: one minus the best text-field probability; 1 when corrected).
    pub score: f32,
    /// Set by an owner's correction (form-fill.md §10.3), not by the classifier.
    #[serde(skip_serializing_if = "is_false")]
    pub corrected: bool,
    /// The identity value it asks for (form-fill.md §11.2), absent for none.
    #[serde(rename = "id", skip_serializing_if = "Option::is_none")]
    pub id_type: Option<IdType>,
    /// Its probability (0 for none).
    #[serde(skip_serializing_if = "is_zero")]
    pub id_score: f32,
    /// The card value it asks for (form-fill.md §12.1), absent for none.
    #[serde(rename = "cc", skip_serializing_if = "Option::is_none")]
    pub cc_type: Option<CcType>,
    /// Its probability (0 for none).
    #[serde(skip_serializing_if = "is_zero")]
    pub cc_score: f32,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's skip_serializing_if signature
fn is_zero(v: &f32) -> bool {
    *v == 0.0
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's skip_serializing_if signature
fn is_false(b: &bool) -> bool {
    !*b
}

/// One group's answer.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct GroupClass {
    /// The form's intent.
    pub intent: FormIntent,
    /// Its probability.
    pub intent_score: f32,
    /// Per field, in record order.
    pub fields: Vec<FieldClass>,
    /// An identity group (form-fill.md §11.5): the identity offer appears on its identity fields.
    #[serde(skip_serializing_if = "is_false")]
    pub identity: bool,
    /// A card group (form-fill.md §12.2): the card offer appears on its card fields.
    #[serde(skip_serializing_if = "is_false")]
    pub card: bool,
}

/// The answer for a whole record.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Classification {
    /// Per group, in record order.
    pub groups: Vec<GroupClass>,
    /// Per button, in record order: whether its text reads like a submit (form-fill.md §7.5).
    pub submit: Vec<bool>,
}

/// The score of a code field found by the rule instead of the model (form-fill.md §6.3, rule 5).
const OTP_RULE_SCORE: f32 = 0.75;

fn is_password(f: &FieldRecord) -> bool {
    f.input_type == "password"
}

/// Classifies a checked record (see [`PageRecord::check`]).
pub fn classify(page: &PageRecord) -> Classification {
    classify_with(page, models())
}

fn classify_with(page: &PageRecord, m: &Models) -> Classification {
    let feats = features::page_features(page);
    let frame_visible = visible_candidates(page);
    let mut groups = Vec::with_capacity(page.groups.len());
    for (gi, g) in page.groups.iter().enumerate() {
        let scored: Vec<Scored> = g
            .fields
            .iter()
            .zip(&feats.fields[gi])
            .map(|(f, x)| {
                let mut probs = [0.0f32; 5];
                for (k, lm) in m.field.iter().enumerate() {
                    probs[k] = lm.prob(x);
                }
                Scored {
                    visible: f.visible,
                    password: is_password(f),
                    not_password: features::not_a_password(f),
                    not_f1: !features::f1_candidate(f),
                    confirm_text: features::confirm_text(f),
                    card_text: f.input_type != "password" && cardclass::card_text(f),
                    probs,
                }
            })
            .collect();
        let mut fields: Vec<FieldClass> = decide(&scored)
            .into_iter()
            .map(|(t, s)| FieldClass {
                field_type: t,
                score: s,
                corrected: false,
                id_type: None,
                id_score: 0.0,
                cc_type: None,
                cc_score: 0.0,
            })
            .collect();
        let gx = &feats.groups[gi];
        let mut intent = (FormIntent::Other, 0.0f32);
        for (k, lm) in m.intent.iter().enumerate() {
            let v = lm.prob(gx);
            if v >= THRESHOLD && v > intent.1 {
                intent = (INTENTS[k], v);
            }
        }
        // A code field the model left as `other` (otp.rs, form-fill.md §6.3 rule 5); it never overrules
        // the model.
        if !fields.iter().any(|f| f.field_type == FieldType::Otp) {
            let own: Vec<&ButtonRecord> = page
                .buttons
                .iter()
                .filter(|b| b.group == u32::try_from(gi).ok())
                .collect();
            for i in otp::code_fields(g, &own) {
                if fields[i].field_type == FieldType::Other {
                    fields[i].field_type = FieldType::Otp;
                    fields[i].score = OTP_RULE_SCORE;
                }
            }
        }
        // An address form with no password field has no account identifier (form-fill.md §11.5).
        if matches!(intent.0, FormIntent::Address | FormIntent::Payment)
            && !g.fields.iter().any(|f| f.visible && is_password(f))
        {
            for f in &mut fields {
                if f.field_type == FieldType::Username {
                    f.field_type = FieldType::Other;
                    f.score = 1.0 - f.score;
                }
            }
        }
        card_head(
            g,
            &feats.groups[gi],
            intent.0,
            frame_visible,
            &mut fields,
            m,
        );
        groups.push(GroupClass {
            intent: intent.0,
            intent_score: intent.1,
            fields,
            identity: false,
            card: false,
        });
    }
    // Card groups (§12.2) need the whole frame: a processor frame's few fields all card-typed.
    // Outside a card group no field keeps a card type (review L2), and only then does the identity
    // head run, so a stray card type never hides an identity type.
    let frame_card = groups
        .iter()
        .flat_map(|g| &g.fields)
        .filter(|f| f.cc_type.is_some())
        .count();
    for (gi, g) in groups.iter_mut().enumerate() {
        let types: Vec<Option<CcType>> = g.fields.iter().map(|f| f.cc_type).collect();
        g.card = cardclass::card_group(&types, frame_visible, frame_card);
        if !g.card {
            for f in &mut g.fields {
                f.cc_type = None;
                f.cc_score = 0.0;
            }
        }
        let rec = &page.groups[gi];
        identity_head(rec, &feats.groups[gi], g.intent, &mut g.fields, m);
        let ids: Vec<Option<IdType>> = g.fields.iter().map(|f| f.id_type).collect();
        g.identity = !matches!(
            g.intent,
            FormIntent::Login | FormIntent::ChangePassword | FormIntent::OtpStep
        ) && idclass::identity_group(&ids);
    }
    let submit = page
        .buttons
        .iter()
        .map(|b| features::button_is_submit(&b.text, &b.aria))
        .collect();
    Classification { groups, submit }
}

/// Visible candidate fields of the whole record (one frame).
fn visible_candidates(page: &PageRecord) -> usize {
    page.groups
        .iter()
        .flat_map(|g| &g.fields)
        .filter(|f| f.visible)
        .count()
}

fn cue_of(gx: &[f32], name: &str) -> bool {
    features::group_names()
        .iter()
        .position(|n| n == name)
        .is_some_and(|i| gx.get(i).is_some_and(|v| *v > 0.0))
}

fn cc_cues(gx: &[f32], frame_visible: usize) -> cardclass::CcCues {
    cardclass::CcCues {
        payment: cue_of(gx, "heading.payment") || cue_of(gx, "button.payment"),
        login: cue_of(gx, "heading.login") || cue_of(gx, "button.login"),
        address: cue_of(gx, "heading.address") || cue_of(gx, "button.address"),
        alone: frame_visible <= 3,
    }
}

/// The card head (form-fill.md §12.1) over a group whose login types and intent are decided; runs
/// before the identity head, which then skips card fields.
fn card_head(
    g: &GroupRecord,
    gx: &[f32],
    intent: FormIntent,
    frame_visible: usize,
    fields: &mut [FieldClass],
    m: &Models,
) {
    let x = cardclass::group_cc_features(g, cc_cues(gx, frame_visible));
    let evidence = cardclass::visible_evidence(g);
    let scored: Vec<cardclass::CcScored> = g
        .fields
        .iter()
        .zip(fields.iter())
        .zip(&x)
        .zip(&evidence)
        .map(|(((f, c), x), ev)| cardclass::CcScored {
            eligible: cc_eligible(f, c.field_type, intent) && *ev,
            probs: m.cc.iter().map(|lm| lm.prob(x)).collect(),
            max_length: f.max_length,
        })
        .collect();
    for (c, (t, s)) in fields.iter_mut().zip(cardclass::decide_cc(&scored)) {
        c.cc_type = t;
        c.cc_score = if t.is_some() { s } else { 0.0 };
    }
}

/// Whether a field may get a card type: visible, typed `other` by the login head, and not in a
/// login, change-password or code form.
fn cc_eligible(f: &FieldRecord, t: FieldType, intent: FormIntent) -> bool {
    f.visible
        && t == FieldType::Other
        && !matches!(
            intent,
            FormIntent::Login | FormIntent::ChangePassword | FormIntent::OtpStep
        )
}

/// The identity head (form-fill.md §11.2) over a group whose login types and intent are decided.
fn identity_head(
    g: &GroupRecord,
    gx: &[f32],
    intent: FormIntent,
    fields: &mut [FieldClass],
    m: &Models,
) {
    let cue = |name: &str| {
        features::group_names()
            .iter()
            .position(|n| n == name)
            .is_some_and(|i| gx.get(i).is_some_and(|v| *v > 0.0))
    };
    let login_cue = cue("heading.login") || cue("button.login");
    let address_cue = cue("heading.address") || cue("button.address");
    let x = idclass::group_id_features(g, login_cue, address_cue);
    let scored: Vec<idclass::IdScored> = g
        .fields
        .iter()
        .zip(fields.iter())
        .zip(&x)
        .map(|((f, c), x)| idclass::IdScored {
            eligible: id_eligible(f, c.field_type, intent) && c.cc_type.is_none(),
            probs: m.id.iter().map(|lm| lm.prob(x)).collect(),
            max_length: f.max_length,
        })
        .collect();
    for (c, (t, s)) in fields.iter_mut().zip(idclass::decide_id(&scored)) {
        c.id_type = t;
        c.id_score = if t.is_some() { s } else { 0.0 };
    }
}

/// Whether a field may get an identity type: visible, not a password, code or login field (a login
/// form's identifier stays a login field).
fn id_eligible(f: &FieldRecord, t: FieldType, intent: FormIntent) -> bool {
    f.visible
        && f.input_type != "password"
        && matches!(t, FieldType::Other | FieldType::Username)
        && !(t == FieldType::Username && matches!(intent, FormIntent::Login | FormIntent::OtpStep))
}

/// [`classify`] over JSON in and out, for the bindings.
///
/// # Errors
/// [`RecordError`] for a malformed or over-limit record.
pub fn classify_json(json: &str) -> Result<String, RecordError> {
    let page = PageRecord::from_json(json)?;
    serde_json::to_string(&classify(&page)).map_err(|_| RecordError::Malformed)
}

/// [`anchor_for`] over JSON, for the bindings: the anchor as JSON, or `null` when the field isn't a
/// visible candidate.
///
/// # Errors
/// [`RecordError`] for a malformed or over-limit record.
pub fn anchor_json(record: &str, group: usize, field: usize) -> Result<String, RecordError> {
    let page = PageRecord::from_json(record)?;
    serde_json::to_string(&anchor_for(&page, group, field)).map_err(|_| RecordError::Malformed)
}

/// Why a field got its scores (tests, the trainer's report, dev builds only; form-fill.md §6.4).
/// Feature names and numbers only, never page text.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FieldExplanation {
    /// Each scored type's probability.
    pub probs: Vec<(FieldType, f32)>,
    /// The largest contributions `weight × feature` per scored type, largest magnitude first.
    pub top: Vec<(FieldType, String, f32)>,
}

/// Per group, per field: the probabilities and the top `n` contributions per type.
pub fn explain(page: &PageRecord, n: usize) -> Vec<Vec<FieldExplanation>> {
    let feats = features::page_features(page);
    let m = models();
    let names = features::field_names();
    feats
        .fields
        .iter()
        .map(|g| {
            g.iter()
                .map(|x| {
                    let mut probs = Vec::new();
                    let mut top = Vec::new();
                    for (k, lm) in m.field.iter().enumerate() {
                        probs.push((FIELD_TYPES[k], lm.prob(x)));
                        let mut c: Vec<(String, f32)> =
                            lm.w.iter()
                                .zip(x)
                                .enumerate()
                                .filter(|(_, (w, x))| **w != 0.0 && **x != 0.0)
                                .map(|(i, (w, x))| (names[i].clone(), w * x))
                                .collect();
                        c.sort_by(|a, b| b.1.abs().total_cmp(&a.1.abs()));
                        top.extend(
                            c.into_iter()
                                .take(n)
                                .map(|(name, v)| (FIELD_TYPES[k], name, v)),
                        );
                    }
                    FieldExplanation { probs, top }
                })
                .collect()
        })
        .collect()
}

/// The offline trainer's view (form-fill.md §8): the runtime's own feature vectors and decision, with
/// models the trainer supplies.
pub mod training {
    use super::model::{Logistic, Models, prior_models};
    pub use super::{CcType, FieldType, FormIntent, IdType};
    use super::{Classification, FIELD_TYPES, INTENTS, PageRecord, cardclass, features, idclass};

    /// A dense logistic model: `σ(bias + w · x)`.
    #[derive(Debug, Clone, PartialEq)]
    pub struct Model {
        /// The bias.
        pub bias: f32,
        /// One weight per feature, in vector order.
        pub w: Vec<f32>,
    }

    /// Field feature names, in vector order.
    pub fn field_feature_names() -> &'static [String] {
        features::field_names()
    }

    /// Group feature names, in vector order.
    pub fn group_feature_names() -> &'static [String] {
        features::group_names()
    }

    /// The scored field types, in model order.
    pub fn field_types() -> &'static [FieldType] {
        &FIELD_TYPES
    }

    /// The scored intents, in model order.
    pub fn intents() -> &'static [FormIntent] {
        &INTENTS
    }

    /// Identity feature names, in vector order.
    pub fn id_feature_names() -> &'static [String] {
        idclass::id_field_names()
    }

    /// The identity types, in model order.
    pub fn id_types() -> &'static [IdType] {
        &IdType::ALL
    }

    /// Card feature names, in vector order.
    pub fn cc_feature_names() -> &'static [String] {
        cardclass::cc_field_names()
    }

    /// The card types, in model order.
    pub fn cc_types() -> &'static [CcType] {
        &CcType::ALL
    }

    /// Card field vectors per group (with the cues the runtime derives).
    pub fn cc_vectors(page: &PageRecord) -> Vec<Vec<Vec<f32>>> {
        let f = features::page_features(page);
        let frame = super::visible_candidates(page);
        page.groups
            .iter()
            .zip(&f.groups)
            .map(|(g, gx)| cardclass::group_cc_features(g, super::cc_cues(gx, frame)))
            .collect()
    }

    /// Whether each field may get a card type at all by the runtime's evidence rule (§12.1).
    pub fn cc_evidence(page: &PageRecord) -> Vec<Vec<bool>> {
        page.groups
            .iter()
            .map(cardclass::visible_evidence)
            .collect()
    }

    /// Identity field vectors per group (with the cues the runtime derives from the group vector).
    pub fn id_vectors(page: &PageRecord) -> Vec<Vec<Vec<f32>>> {
        let f = features::page_features(page);
        let names = features::group_names();
        page.groups
            .iter()
            .zip(&f.groups)
            .map(|(g, gx)| {
                let cue = |n: &str| {
                    names
                        .iter()
                        .position(|x| x == n)
                        .is_some_and(|i| gx.get(i).is_some_and(|v| *v > 0.0))
                };
                idclass::group_id_features(
                    g,
                    cue("heading.login") || cue("button.login"),
                    cue("heading.address") || cue("button.address"),
                )
            })
            .collect()
    }

    /// `(field vectors per group, group vectors)` of a page.
    pub fn vectors(page: &PageRecord) -> (Vec<Vec<Vec<f32>>>, Vec<Vec<f32>>) {
        let f = features::page_features(page);
        (f.fields, f.groups)
    }

    fn dense(l: &Logistic) -> Model {
        Model {
            bias: l.bias,
            w: l.w.clone(),
        }
    }

    /// The hand-set models (`prior.rs`): field, intent, identity and card models, in model order.
    pub fn prior() -> Priors {
        let p = prior_models();
        Priors {
            field: p.field.iter().map(dense).collect(),
            intent: p.intent.iter().map(dense).collect(),
            id: p.id.iter().map(dense).collect(),
            cc: p.cc.iter().map(dense).collect(),
        }
    }

    /// A full set of models, in model order.
    #[derive(Debug, Clone)]
    pub struct Priors {
        /// Field-type models.
        pub field: Vec<Model>,
        /// Intent models.
        pub intent: Vec<Model>,
        /// Identity models.
        pub id: Vec<Model>,
        /// Card models.
        pub cc: Vec<Model>,
    }

    /// The fixture corpus (`tests/formfill/corpus.json`, written by the extension's
    /// `scripts/formfill-corpus.mjs`).
    #[derive(Debug, Clone, serde::Deserialize)]
    pub struct Corpus {
        /// Pages.
        pub pages: Vec<CorpusPage>,
    }

    /// One fixture page.
    #[derive(Debug, Clone, serde::Deserialize)]
    pub struct CorpusPage {
        /// `lang/file` without extension.
        pub name: String,
        /// `pl` or `en`.
        pub lang: String,
        /// The record the extraction built in Chromium.
        pub record: PageRecord,
        /// Expectations, aligned with `record.groups`.
        pub expect: Vec<ExpectGroup>,
    }

    /// A group's expectation.
    #[derive(Debug, Clone, serde::Deserialize)]
    pub struct ExpectGroup {
        /// Expected intent (wire name).
        pub intent: String,
        /// Per field, aligned with the record's fields.
        pub fields: Vec<ExpectField>,
    }

    /// A field's expectation.
    #[derive(Debug, Clone, serde::Deserialize)]
    pub struct ExpectField {
        /// The page's `data-fx` marker.
        pub fx: String,
        /// Expected type (wire name).
        #[serde(rename = "type")]
        pub field_type: String,
        /// Not visible to the user.
        pub hidden: bool,
        /// Also acceptable types.
        #[serde(default)]
        pub accept: Vec<String>,
        /// Expected identity type (wire name, `none` when absent).
        #[serde(default = "none")]
        pub id: String,
        /// Also acceptable identity types.
        #[serde(default)]
        pub id_accept: Vec<String>,
        /// Expected card type (wire name, `none` when absent).
        #[serde(default = "none")]
        pub cc: String,
        /// Also acceptable card types.
        #[serde(default)]
        pub cc_accept: Vec<String>,
    }

    fn none() -> String {
        "none".to_owned()
    }

    impl ExpectField {
        /// Whether `t` is an acceptable answer.
        pub fn accepts(&self, t: FieldType) -> bool {
            self.field_type == t.as_str() || self.accept.iter().any(|a| a == t.as_str())
        }

        /// Whether card answer `t` is acceptable.
        pub fn accepts_cc(&self, t: Option<CcType>) -> bool {
            let n = t.map_or("none", CcType::as_str);
            let want = if self.hidden {
                "none"
            } else {
                self.cc.as_str()
            };
            want == n || (!self.hidden && self.cc_accept.iter().any(|a| a == n))
        }

        /// Whether identity answer `t` is acceptable.
        pub fn accepts_id(&self, t: Option<IdType>) -> bool {
            let n = t.map_or("none", IdType::as_str);
            let want = if self.hidden {
                "none"
            } else {
                self.id.as_str()
            };
            want == n || (!self.hidden && self.id_accept.iter().any(|a| a == n))
        }
    }

    /// How a classifier did on the corpus.
    #[derive(Debug, Clone, Default)]
    pub struct Report {
        /// Fields scored.
        pub fields: usize,
        /// Fields with an acceptable type.
        pub correct: usize,
        /// Groups scored.
        pub groups: usize,
        /// Groups with the expected intent.
        pub intents_correct: usize,
        /// Security negatives broken: a hidden field classified, or an `other` field classified as
        /// a username, current password or code.
        pub violations: Vec<String>,
        /// Every wrong field: `page#fx: want → got`.
        pub misses: Vec<String>,
        /// Every wrong intent.
        pub intent_misses: Vec<String>,
        /// Counts per `(expected, got)` type; `hidden` for expected-hidden fields. An answer the
        /// expectation's `accept` list allows counts as its expected type.
        pub confusion: std::collections::BTreeMap<(String, String), usize>,
        /// Identity types: fields with an acceptable identity answer.
        pub id_correct: usize,
        /// Identity security negatives broken (form-fill.md §11.10): a hidden, login, password,
        /// code or card field given an identity type, or an ID-number field typed as a one-click
        /// type.
        pub id_violations: Vec<String>,
        /// Every wrong identity type.
        pub id_misses: Vec<String>,
        /// Identity confusion per `(expected, got)`.
        pub id_confusion: std::collections::BTreeMap<(String, String), usize>,
        /// Identity-group decisions per `(expected, got)` (expected from the expectations: ≥ 3
        /// distinct families on non-login groups).
        pub group_confusion: std::collections::BTreeMap<(bool, bool), usize>,
        /// Identity-group misses.
        pub group_misses: Vec<String>,
        /// Card types: fields with an acceptable card answer.
        pub cc_correct: usize,
        /// Card security negatives broken (form-fill.md §12.10).
        pub cc_violations: Vec<String>,
        /// Every wrong card type.
        pub cc_misses: Vec<String>,
        /// Card confusion per `(expected, got)`.
        pub cc_confusion: std::collections::BTreeMap<(String, String), usize>,
        /// Card-group decisions per `(expected, got)`.
        pub card_group_confusion: std::collections::BTreeMap<(bool, bool), usize>,
        /// Card-group misses.
        pub card_group_misses: Vec<String>,
    }

    impl Report {
        /// Field accuracy in percent.
        pub fn accuracy(&self) -> f64 {
            if self.fields == 0 {
                100.0
            } else {
                100.0 * self.correct as f64 / self.fields as f64
            }
        }

        /// The confusion matrix as text: one row per expected type, one column per answer.
        pub fn confusion_table(&self) -> String {
            use std::fmt::Write as _;
            let rows = [
                "username",
                "current_password",
                "new_password",
                "confirm_password",
                "otp",
                "other",
                "hidden",
            ];
            let cols = [
                "username",
                "current_password",
                "new_password",
                "confirm_password",
                "otp",
                "other",
            ];
            let mut out = format!("{:>17} |", "expected / got");
            for c in cols {
                let _ = write!(out, " {:>8}", &c[..c.len().min(8)]);
            }
            out.push('\n');
            for r in rows {
                let _ = write!(out, "{r:>17} |");
                for c in cols {
                    let n = self
                        .confusion
                        .get(&(r.to_owned(), c.to_owned()))
                        .copied()
                        .unwrap_or(0);
                    let _ = write!(out, " {n:>8}");
                }
                out.push('\n');
            }
            out
        }

        /// Identity-type accuracy in percent.
        pub fn id_accuracy(&self) -> f64 {
            if self.fields == 0 {
                100.0
            } else {
                100.0 * self.id_correct as f64 / self.fields as f64
            }
        }

        /// Identity accuracy over the fields that expect an identity type (recall), in percent.
        pub fn id_recall(&self) -> (usize, usize) {
            let mut ok = 0;
            let mut n = 0;
            for ((want, got), c) in &self.id_confusion {
                if want != "none" && want != "hidden" {
                    n += c;
                    if want == got {
                        ok += c;
                    }
                }
            }
            (ok, n)
        }

        /// The identity confusion matrix: rows = expected, columns = answers that occur.
        pub fn id_confusion_table(&self) -> String {
            use std::fmt::Write as _;
            let mut names: Vec<String> = self
                .id_confusion
                .keys()
                .flat_map(|(a, b)| [a.clone(), b.clone()])
                .collect();
            names.sort();
            names.dedup();
            let cols: Vec<&String> = names.iter().filter(|n| *n != "hidden").collect();
            let mut out = format!("{:>15} |", "expected/got");
            for c in &cols {
                let _ = write!(out, " {:>5}", &c[..c.len().min(5)]);
            }
            out.push('\n');
            for r in &names {
                let _ = write!(out, "{r:>15} |");
                for c in &cols {
                    let n = self
                        .id_confusion
                        .get(&(r.clone(), (*c).clone()))
                        .copied()
                        .unwrap_or(0);
                    if n == 0 {
                        let _ = write!(out, " {:>5}", ".");
                    } else {
                        let _ = write!(out, " {n:>5}");
                    }
                }
                out.push('\n');
            }
            let g = |a, b| self.group_confusion.get(&(a, b)).copied().unwrap_or(0);
            let _ = writeln!(
                out,
                "identity groups: expected yes → yes {} / no {}; expected no → yes {} / no {}",
                g(true, true),
                g(true, false),
                g(false, true),
                g(false, false)
            );
            out
        }

        /// Card-type accuracy in percent over all fields.
        pub fn cc_accuracy(&self) -> f64 {
            if self.fields == 0 {
                100.0
            } else {
                100.0 * self.cc_correct as f64 / self.fields as f64
            }
        }

        /// Card recall over the fields that expect a card type: `(right, expected)`.
        pub fn cc_recall(&self) -> (usize, usize) {
            let mut ok = 0;
            let mut n = 0;
            for ((want, got), c) in &self.cc_confusion {
                if want != "none" && want != "hidden" {
                    n += c;
                    if want == got {
                        ok += c;
                    }
                }
            }
            (ok, n)
        }

        /// The card confusion matrix and the card-group decisions.
        pub fn cc_confusion_table(&self) -> String {
            use std::fmt::Write as _;
            let mut names: Vec<String> = self
                .cc_confusion
                .keys()
                .flat_map(|(a, b)| [a.clone(), b.clone()])
                .collect();
            names.sort();
            names.dedup();
            let cols: Vec<&String> = names.iter().filter(|n| *n != "hidden").collect();
            let short = |c: &str| {
                c.trim_start_matches("cc_")
                    .chars()
                    .take(7)
                    .collect::<String>()
            };
            let mut out = format!("{:>15} |", "expected/got");
            for c in &cols {
                let _ = write!(out, " {:>7}", short(c));
            }
            out.push('\n');
            for r in &names {
                let _ = write!(out, "{r:>15} |");
                for c in &cols {
                    let n = self
                        .cc_confusion
                        .get(&(r.clone(), (*c).clone()))
                        .copied()
                        .unwrap_or(0);
                    if n == 0 {
                        let _ = write!(out, " {:>7}", ".");
                    } else {
                        let _ = write!(out, " {n:>7}");
                    }
                }
                out.push('\n');
            }
            let g = |a, b| self.card_group_confusion.get(&(a, b)).copied().unwrap_or(0);
            let _ = writeln!(
                out,
                "card groups: expected yes → yes {} / no {}; expected no → yes {} / no {}",
                g(true, true),
                g(true, false),
                g(false, true),
                g(false, false)
            );
            out
        }

        /// Intent accuracy in percent.
        pub fn intent_accuracy(&self) -> f64 {
            if self.groups == 0 {
                100.0
            } else {
                100.0 * self.intents_correct as f64 / self.groups as f64
            }
        }
    }

    /// Scores `classify` on `pages`.
    pub fn evaluate(
        pages: &[CorpusPage],
        classify: impl Fn(&PageRecord) -> Classification,
    ) -> Report {
        let mut r = Report::default();
        for p in pages {
            let c = classify(&p.record);
            for (g, e) in c.groups.iter().zip(&p.expect) {
                r.groups += 1;
                if g.intent.as_str() == e.intent {
                    r.intents_correct += 1;
                } else {
                    r.intent_misses.push(format!(
                        "{}: want {} → got {}",
                        p.name,
                        e.intent,
                        g.intent.as_str()
                    ));
                }
                let want_group = {
                    let mut fams: Vec<&str> = e
                        .fields
                        .iter()
                        .filter(|x| !x.hidden)
                        .filter_map(|x| IdType::parse(&x.id))
                        .filter(|t| !t.is_id_number())
                        .map(IdType::family)
                        .collect();
                    fams.sort_unstable();
                    fams.dedup();
                    fams.len() >= 3
                        && !matches!(e.intent.as_str(), "login" | "change_password" | "otp_step")
                };
                *r.group_confusion
                    .entry((want_group, g.identity))
                    .or_default() += 1;
                if want_group != g.identity {
                    r.group_misses.push(format!(
                        "{}: identity group want {want_group} → got {}",
                        p.name, g.identity
                    ));
                }
                let want_card = {
                    let ccs: Vec<Option<CcType>> = e
                        .fields
                        .iter()
                        .map(|x| if x.hidden { None } else { CcType::parse(&x.cc) })
                        .collect();
                    let frame_visible = p
                        .expect
                        .iter()
                        .flat_map(|g| &g.fields)
                        .filter(|x| !x.hidden)
                        .count();
                    let frame_card = p
                        .expect
                        .iter()
                        .flat_map(|g| &g.fields)
                        .filter(|x| !x.hidden && CcType::parse(&x.cc).is_some())
                        .count();
                    cardclass::card_group(&ccs, frame_visible, frame_card)
                };
                *r.card_group_confusion
                    .entry((want_card, g.card))
                    .or_default() += 1;
                if want_card != g.card {
                    r.card_group_misses.push(format!(
                        "{}: card group want {want_card} → got {}",
                        p.name, g.card
                    ));
                }
                for (f, x) in g.fields.iter().zip(&e.fields) {
                    let ct = f.cc_type;
                    let want_cc = if x.hidden { "hidden" } else { x.cc.as_str() };
                    let got_cc = if x.accepts_cc(ct) && !x.hidden {
                        want_cc
                    } else {
                        ct.map_or("none", CcType::as_str)
                    };
                    *r.cc_confusion
                        .entry((want_cc.to_owned(), got_cc.to_owned()))
                        .or_default() += 1;
                    let card_field = !x.hidden && CcType::parse(&x.cc).is_some();
                    if x.accepts_cc(ct) {
                        r.cc_correct += 1;
                    } else {
                        let line = format!("{}#{}: cc want {want_cc} → got {got_cc}", p.name, x.fx);
                        let login_field = x.field_type != "other";
                        let id_field = IdType::parse(&x.id).is_some();
                        if ct.is_some() && (x.hidden || login_field || id_field || !card_field) {
                            r.cc_violations.push(line.clone());
                        }
                        r.cc_misses.push(line);
                    }
                    // A card field typed as a login or identity value.
                    if card_field && (f.field_type != FieldType::Other || f.id_type.is_some()) {
                        r.cc_violations.push(format!(
                            "{}#{}: card field typed {} / id {}",
                            p.name,
                            x.fx,
                            f.field_type.as_str(),
                            f.id_type.map_or("none", IdType::as_str)
                        ));
                    }
                    let it = f.id_type;
                    let want_id = if x.hidden { "hidden" } else { x.id.as_str() };
                    let got_id = if x.accepts_id(it) && !x.hidden {
                        want_id
                    } else {
                        it.map_or("none", IdType::as_str)
                    };
                    *r.id_confusion
                        .entry((want_id.to_owned(), got_id.to_owned()))
                        .or_default() += 1;
                    if x.accepts_id(it) {
                        r.id_correct += 1;
                    } else {
                        let line = format!("{}#{}: id want {want_id} → got {got_id}", p.name, x.fx);
                        let login_field = matches!(
                            x.field_type.as_str(),
                            "current_password" | "new_password" | "confirm_password" | "otp"
                        );
                        let wrong_id_number = IdType::parse(&x.id)
                            .is_some_and(IdType::is_id_number)
                            && it.is_some_and(|t| !t.is_id_number());
                        let into_id_number = it.is_some_and(IdType::is_id_number)
                            && !IdType::parse(&x.id).is_some_and(IdType::is_id_number);
                        if (it.is_some() && (x.hidden || login_field))
                            || wrong_id_number
                            || into_id_number
                        {
                            r.id_violations.push(line.clone());
                        }
                        r.id_misses.push(line);
                    }
                    r.fields += 1;
                    let t = f.field_type;
                    let want = if x.hidden {
                        "hidden"
                    } else {
                        x.field_type.as_str()
                    };
                    let got = if x.accepts(t) && !x.hidden {
                        want
                    } else {
                        t.as_str()
                    };
                    *r.confusion
                        .entry((want.to_owned(), got.to_owned()))
                        .or_default() += 1;
                    if x.accepts(t) {
                        r.correct += 1;
                        continue;
                    }
                    let line = format!("{}#{}: want {want} → got {}", p.name, x.fx, t.as_str());
                    let risky = matches!(
                        t,
                        FieldType::Username | FieldType::CurrentPassword | FieldType::Otp
                    );
                    if (x.hidden && t != FieldType::Other) || (x.field_type == "other" && risky) {
                        r.violations.push(line.clone());
                    }
                    r.misses.push(line);
                }
            }
        }
        r
    }

    /// [`super::classify`] with the given models (in model order).
    pub fn classify_with(
        page: &PageRecord,
        field: &[Model],
        intent: &[Model],
        id: &[Model],
        cc: &[Model],
    ) -> Classification {
        let conv = |m: &[Model]| {
            m.iter()
                .map(|x| Logistic {
                    bias: x.bias,
                    w: x.w.clone(),
                })
                .collect()
        };
        super::classify_with(
            page,
            &Models {
                field: conv(field),
                intent: conv(intent),
                id: conv(id),
                cc: conv(cc),
            },
        )
    }
}

#[cfg(test)]
mod tests;
