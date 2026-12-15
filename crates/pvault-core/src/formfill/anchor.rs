//! Field anchors (form-fill.md §10.1, D71): how a correction (and later an F5 recipe) names a field of a
//! page without a CSS selector or a value: its visible label, its place among the group's visible
//! fields, its input type and the group's intent, with the raw `name` / `id` as tie-breakers only.

use serde::{Deserialize, Serialize};

use super::record::PageRecord;
use super::text::norm;

/// Longest anchor label, in characters.
pub const MAX_ANCHOR_LABEL: usize = 128;
/// Longest `input_type` / `intent` of an anchor, in characters.
pub const MAX_ANCHOR_TYPE: usize = 32;
/// Longest anchor `name` / `id`, in characters.
pub const MAX_ANCHOR_ATTR: usize = 128;
/// Largest `ordinal` (one less than [`MAX_FIELDS`](super::MAX_FIELDS)).
pub const MAX_ORDINAL: u32 = 199;
/// Largest `count`.
pub const MAX_COUNT: u32 = 200;

/// A field of a page, as a correction names it (form-fill.md §10.1).
/// Unknown keys are ignored on read (a newer writer, F5 recipes, may add some).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldAnchor {
    /// The visible label (or, without one, the placeholder), normalised (§6.1); `""` = none.
    #[serde(default)]
    pub label: String,
    /// Index among the visible candidate fields of its group.
    pub ordinal: u32,
    /// Visible candidate fields in that group.
    pub count: u32,
    /// The field's `input_type` (§3).
    #[serde(default)]
    pub input_type: String,
    /// The group's intent when taught (§5 wire name; unknown values kept, never equal).
    #[serde(default)]
    pub intent: String,
    /// The raw `name` attribute, `""` if none (tie-breaker only).
    #[serde(default)]
    pub name: String,
    /// The raw `id` attribute, `""` if none (tie-breaker only).
    #[serde(default)]
    pub id: String,
}

fn chars_le(s: &str, n: usize) -> bool {
    s.chars().count() <= n
}

fn truncate(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// The comparable label of a field or anchor: normalised and trimmed, at most [`MAX_ANCHOR_LABEL`]
/// characters. Idempotent, so stored labels are compared through it too.
pub(crate) fn anchor_label(s: &str) -> String {
    truncate(norm(s).trim(), MAX_ANCHOR_LABEL)
        .trim_end()
        .to_owned()
}

impl FieldAnchor {
    /// Whether every limit of §10.1 holds.
    pub fn is_valid(&self) -> bool {
        chars_le(&self.label, MAX_ANCHOR_LABEL)
            && self.ordinal <= MAX_ORDINAL
            && (1..=MAX_COUNT).contains(&self.count)
            && self.ordinal < self.count
            && chars_le(&self.input_type, MAX_ANCHOR_TYPE)
            && chars_le(&self.intent, MAX_ANCHOR_TYPE)
            && chars_le(&self.name, MAX_ANCHOR_ATTR)
            && chars_le(&self.id, MAX_ANCHOR_ATTR)
    }
}

/// One visible candidate field of a page, with what matching compares.
pub(crate) struct Candidate {
    pub(crate) group: usize,
    pub(crate) field: usize,
    pub(crate) anchor: FieldAnchor,
}

/// The visible candidate fields of a checked record, each with its anchor. `intents` are the plain
/// classifier's group intents (wire names), in group order.
pub(crate) fn candidates(page: &PageRecord, intents: &[&str]) -> Vec<Candidate> {
    let mut out = Vec::new();
    for (gi, g) in page.groups.iter().enumerate() {
        let visible: Vec<usize> = (0..g.fields.len())
            .filter(|&i| g.fields[i].visible)
            .collect();
        let count = u32::try_from(visible.len()).unwrap_or(MAX_COUNT);
        for (ordinal, &fi) in visible.iter().enumerate() {
            let f = &g.fields[fi];
            let mut label = anchor_label(&f.label);
            if label.is_empty() {
                label = anchor_label(&f.placeholder);
            }
            out.push(Candidate {
                group: gi,
                field: fi,
                anchor: FieldAnchor {
                    label,
                    ordinal: u32::try_from(ordinal).unwrap_or(MAX_ORDINAL),
                    count,
                    input_type: truncate(&f.input_type, MAX_ANCHOR_TYPE),
                    intent: intents.get(gi).copied().unwrap_or("other").to_owned(),
                    name: truncate(&f.name, MAX_ANCHOR_ATTR),
                    id: truncate(&f.id, MAX_ANCHOR_ATTR),
                },
            });
        }
    }
    out
}

/// The anchor of field `field` of group `group` of a checked record (form-fill.md §10.1): `None` when
/// there is no such field or it isn't visible (only a visible field can be taught).
pub fn anchor_for(page: &PageRecord, group: usize, field: usize) -> Option<FieldAnchor> {
    let c = super::classify(page);
    let intents: Vec<&str> = c.groups.iter().map(|g| g.intent.as_str()).collect();
    candidates(page, &intents)
        .into_iter()
        .find(|c| c.group == group && c.field == field)
        .map(|c| c.anchor)
}
