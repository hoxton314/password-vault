//! Scoring and the decision rules (form-fill.md §6.2–6.3).

use std::sync::OnceLock;

use super::cardclass::{CcType, cc_field_names};
use super::features::{field_names, group_names};
use super::idclass::{IdType, id_field_names};
use super::{FieldType, FormIntent};
use super::{prior, weights};

/// A logistic model over a dense feature vector.
#[derive(Debug, Clone)]
pub(crate) struct Logistic {
    pub(crate) bias: f32,
    pub(crate) w: Vec<f32>,
}

impl Logistic {
    pub(crate) fn resolve(names: &[String], bias: f32, sparse: &[(&str, f32)]) -> Self {
        let mut w = vec![0.0; names.len()];
        for (n, v) in sparse {
            // A name missing from the feature list is a bug in weights.rs; a test checks every name.
            if let Some(i) = names.iter().position(|x| x == n) {
                w[i] = *v;
            }
        }
        Logistic { bias, w }
    }

    /// The linear score before the sigmoid.
    pub(crate) fn logit(&self, x: &[f32]) -> f32 {
        self.bias + self.w.iter().zip(x).map(|(w, x)| w * x).sum::<f32>()
    }

    /// The probability.
    pub(crate) fn prob(&self, x: &[f32]) -> f32 {
        sigmoid(self.logit(x))
    }
}

pub(crate) fn sigmoid(z: f32) -> f32 {
    1.0 / (1.0 + (-z).exp())
}

/// The scored field types, in model order.
pub(crate) const FIELD_TYPES: [FieldType; 5] = [
    FieldType::Username,
    FieldType::CurrentPassword,
    FieldType::NewPassword,
    FieldType::ConfirmPassword,
    FieldType::Otp,
];

/// The scored intents, in model order.
pub(crate) const INTENTS: [FormIntent; 6] = [
    FormIntent::Login,
    FormIntent::Signup,
    FormIntent::ChangePassword,
    FormIntent::OtpStep,
    FormIntent::Address,
    FormIntent::Payment,
];

pub(crate) struct Models {
    pub(crate) field: Vec<Logistic>,
    pub(crate) intent: Vec<Logistic>,
    /// Identity-type models, in [`IdType::ALL`] order (form-fill.md §11.2).
    pub(crate) id: Vec<Logistic>,
    /// Card-type models, in [`CcType::ALL`] order (form-fill.md §12.1).
    pub(crate) cc: Vec<Logistic>,
}

fn find(table: &Table, name: &str) -> (f32, &'static [(&'static str, f32)]) {
    table
        .iter()
        .find(|(n, _, _)| *n == name)
        .map_or((0.0, &[][..]), |(_, b, w)| (*b, *w))
}

/// A sparse weight table: `(model name, bias, [(feature name, weight)])`.
pub(crate) type Table = [(&'static str, f32, &'static [(&'static str, f32)])];

/// Dense models from sparse tables.
pub(crate) fn build(field: &Table, intent: &Table, id: &Table, cc: &Table) -> Models {
    Models {
        cc: CcType::ALL
            .iter()
            .map(|t| {
                let (b, w) = find(cc, t.as_str());
                Logistic::resolve(cc_field_names(), b, w)
            })
            .collect(),
        id: IdType::ALL
            .iter()
            .map(|t| {
                let (b, w) = find(id, t.as_str());
                Logistic::resolve(id_field_names(), b, w)
            })
            .collect(),
        field: FIELD_TYPES
            .iter()
            .map(|t| {
                let (b, w) = find(field, t.as_str());
                Logistic::resolve(field_names(), b, w)
            })
            .collect(),
        intent: INTENTS
            .iter()
            .map(|t| {
                let (b, w) = find(intent, t.as_str());
                Logistic::resolve(group_names(), b, w)
            })
            .collect(),
    }
}

/// The models that run (`weights.rs`).
pub(crate) fn models() -> &'static Models {
    static M: OnceLock<Models> = OnceLock::new();
    M.get_or_init(|| {
        build(
            weights::FIELD,
            weights::INTENT,
            weights::ID_FIELD,
            weights::CC_FIELD,
        )
    })
}

/// The hand-set models (`prior.rs`).
pub(crate) fn prior_models() -> &'static Models {
    static M: OnceLock<Models> = OnceLock::new();
    M.get_or_init(|| {
        let mut m = build(prior::FIELD, prior::INTENT, &[], &[]);
        for (n, b, w) in [prior::INTENT_ADDRESS, prior::INTENT_PAYMENT] {
            let k = INTENTS.iter().position(|t| t.as_str() == n).unwrap_or(0);
            m.intent[k] = Logistic::resolve(group_names(), b, w);
        }
        m.id = prior_id();
        m.cc = prior_cc();
        m
    })
}

/// The hand-set identity models, expanded from `prior::ID_FIELD`'s compact form.
fn prior_id() -> Vec<Logistic> {
    let spread = |out: &mut Vec<(String, f32)>, c: &str, w: f32| {
        for (src, k) in [("label", 1.0), ("ph", 0.85), ("near", 0.3), ("attr", 0.2)] {
            out.push((format!("{src}.{c}"), w * k));
        }
    };
    IdType::ALL
        .iter()
        .map(|t| {
            let Some((_, b, concepts, other)) =
                prior::ID_FIELD.iter().find(|(n, ..)| *n == t.as_str())
            else {
                return Logistic::resolve(id_field_names(), -4.0, &[]);
            };
            let mut w: Vec<(String, f32)> = Vec::new();
            for (c, v) in *concepts {
                spread(&mut w, c, *v);
            }
            for (c, v) in prior::ID_NEGATIVE {
                if !concepts.iter().any(|(x, _)| x == c) {
                    spread(&mut w, c, *v);
                }
            }
            for (f, v) in other.iter().chain(prior::ID_NEGATIVE_OTHER) {
                w.push(((*f).to_owned(), *v));
            }
            let sparse: Vec<(&str, f32)> = w.iter().map(|(n, v)| (n.as_str(), *v)).collect();
            Logistic::resolve(id_field_names(), *b, &sparse)
        })
        .collect()
}

/// The hand-set card models, expanded from `prior::CC_FIELD`'s compact form (as [`prior_id`]).
fn prior_cc() -> Vec<Logistic> {
    let spread = |out: &mut Vec<(String, f32)>, c: &str, w: f32| {
        for (src, k) in [("label", 1.0), ("ph", 0.85), ("near", 0.3), ("attr", 0.2)] {
            out.push((format!("{src}.{c}"), w * k));
        }
    };
    CcType::ALL
        .iter()
        .map(|t| {
            let Some((_, b, concepts, other)) =
                prior::CC_FIELD.iter().find(|(n, ..)| *n == t.as_str())
            else {
                return Logistic::resolve(cc_field_names(), -4.0, &[]);
            };
            let mut w: Vec<(String, f32)> = Vec::new();
            for (c, v) in *concepts {
                spread(&mut w, c, *v);
            }
            for (c, v) in prior::CC_NEGATIVE {
                if !concepts.iter().any(|(x, _)| x == c) {
                    spread(&mut w, c, *v);
                }
            }
            for (f, v) in other.iter().chain(prior::CC_NEGATIVE_OTHER) {
                w.push(((*f).to_owned(), *v));
            }
            let sparse: Vec<(&str, f32)> = w.iter().map(|(n, v)| (n.as_str(), *v)).collect();
            Logistic::resolve(cc_field_names(), *b, &sparse)
        })
        .collect()
}

/// Threshold for a text-like field to be a username or a code, and for a group intent.
pub(crate) const THRESHOLD: f32 = 0.5;

/// One field's input to the decision.
pub(crate) struct Scored {
    pub(crate) visible: bool,
    pub(crate) password: bool,
    /// A password-type field visibly labelled as something else (`features::not_a_password`).
    pub(crate) not_password: bool,
    /// A `select`, `textarea` or date input: never a login, password or code field (§11.1).
    pub(crate) not_f1: bool,
    /// A text field visibly labelled as a repeat ("Confirm e-mail"): never the account identifier.
    pub(crate) confirm_text: bool,
    /// A text field visibly labelled as a payment-card value: never a username or a code (§12.1).
    pub(crate) card_text: bool,
    /// Probabilities in [`FIELD_TYPES`] order.
    pub(crate) probs: [f32; 5],
}

fn p(s: &Scored, t: FieldType) -> f32 {
    FIELD_TYPES
        .iter()
        .position(|x| *x == t)
        .map_or(0.0, |i| s.probs[i])
}

/// The type decision for one group (form-fill.md §6.3), returning `(type, score)` per field.
pub(crate) fn decide(fields: &[Scored]) -> Vec<(FieldType, f32)> {
    let mut out: Vec<(FieldType, f32)> = fields
        .iter()
        .map(|s| {
            if !s.visible {
                return (FieldType::Other, 0.0);
            }
            if s.not_f1 {
                return (FieldType::Other, 1.0);
            }
            if s.password && s.not_password {
                return (FieldType::Other, 1.0);
            }
            if s.password {
                let mut best = (FieldType::CurrentPassword, p(s, FieldType::CurrentPassword));
                for t in [
                    FieldType::NewPassword,
                    FieldType::ConfirmPassword,
                    FieldType::Otp,
                ] {
                    let v = p(s, t);
                    if v > best.1 {
                        best = (t, v);
                    }
                }
                return best;
            }
            let (u, o) = (p(s, FieldType::Username), p(s, FieldType::Otp));
            let u = if s.confirm_text || s.card_text {
                0.0
            } else {
                u
            };
            let o = if s.card_text { 0.0 } else { o };
            if u >= o && u >= THRESHOLD {
                (FieldType::Username, u)
            } else if o > u && o >= THRESHOLD {
                (FieldType::Otp, o)
            } else {
                (FieldType::Other, 1.0 - u.max(o))
            }
        })
        .collect();

    // Password structure: in order, a confirm needs a new before it; a new right after a new is its
    // confirm; at most one current (the most likely; the others are new).
    let pw: Vec<usize> = (0..out.len())
        .filter(|&i| {
            matches!(
                out[i].0,
                FieldType::CurrentPassword | FieldType::NewPassword | FieldType::ConfirmPassword
            )
        })
        .collect();
    let currents: Vec<usize> = pw
        .iter()
        .copied()
        .filter(|&i| out[i].0 == FieldType::CurrentPassword)
        .collect();
    if currents.len() > 1 {
        let keep = currents
            .iter()
            .copied()
            .max_by(|&a, &b| {
                p(&fields[a], FieldType::CurrentPassword)
                    .total_cmp(&p(&fields[b], FieldType::CurrentPassword))
            })
            .unwrap_or(currents[0]);
        for &i in &currents {
            if i != keep {
                out[i] = (
                    FieldType::NewPassword,
                    p(&fields[i], FieldType::NewPassword),
                );
            }
        }
    }
    let mut prev: Option<FieldType> = None;
    for &i in &pw {
        let t = out[i].0;
        if t == FieldType::ConfirmPassword
            && prev != Some(FieldType::NewPassword)
            && prev != Some(FieldType::ConfirmPassword)
        {
            out[i] = (
                FieldType::NewPassword,
                p(&fields[i], FieldType::NewPassword),
            );
        } else if t == FieldType::NewPassword && prev == Some(FieldType::NewPassword) {
            out[i] = (
                FieldType::ConfirmPassword,
                p(&fields[i], FieldType::ConfirmPassword),
            );
        }
        prev = Some(out[i].0);
    }

    // Usernames: one per group: the best before the first password field; with no password field,
    // the best of the group (a username-only step); none after the passwords.
    let users: Vec<usize> = (0..out.len())
        .filter(|&i| out[i].0 == FieldType::Username)
        .collect();
    if !users.is_empty() {
        let first_pw = pw.first().copied();
        let allowed: Vec<usize> = users
            .iter()
            .copied()
            .filter(|&i| first_pw.is_none_or(|f| i < f))
            .collect();
        let keep = allowed.iter().copied().max_by(|&a, &b| {
            p(&fields[a], FieldType::Username).total_cmp(&p(&fields[b], FieldType::Username))
        });
        for &i in &users {
            if Some(i) != keep {
                out[i] = (FieldType::Other, 1.0 - p(&fields[i], FieldType::Username));
            }
        }
    }
    out
}
