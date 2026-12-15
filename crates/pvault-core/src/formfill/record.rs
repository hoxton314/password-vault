//! The feature record the content script sends (form-fill.md §3). Plain page text and layout, never a
//! field value. Every limit of §2 is checked by [`PageRecord::check`].

use serde::{Deserialize, Serialize};

/// Most fields in one record (Chromium's cap, research §1.1).
pub const MAX_FIELDS: usize = 200;
/// Most groups in one record.
pub const MAX_GROUPS: usize = 50;
/// Most buttons in one record.
pub const MAX_BUTTONS: usize = 64;
/// Most heading strings per group.
pub const MAX_HEADINGS: usize = 8;
/// Longest string, in characters.
pub const MAX_STR: usize = 256;
/// Most options of one `select` (form-fill.md §11.1).
pub const MAX_OPTIONS: usize = 300;
/// Most options in one record.
pub const MAX_OPTIONS_TOTAL: usize = 1000;
/// Longest option text or value, in characters.
pub const MAX_OPTION_STR: usize = 64;

/// One scan of one frame.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageRecord {
    /// Forms, and one group for the frame's formless fields.
    pub groups: Vec<GroupRecord>,
    /// Visible submit-like controls of the frame, tree order.
    #[serde(default)]
    pub buttons: Vec<ButtonRecord>,
}

/// A `<form>`, or the frame's formless candidate fields.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupRecord {
    /// A real `<form>` element.
    #[serde(default)]
    pub form: bool,
    /// Visible legend / headings of the group, nearest first.
    #[serde(default)]
    pub headings: Vec<String>,
    /// Candidate fields, tree order.
    pub fields: Vec<FieldRecord>,
}

/// What kind of control a button is.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ButtonKind {
    /// `button[type=submit]`, `input[type=submit|image]`, a button without type in a form.
    Submit,
    /// Another `button` / `input[type=button]`.
    Button,
    /// A link.
    Link,
    /// `[role=button]` and the like.
    #[default]
    Other,
}

/// A visible button or link of the frame.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ButtonRecord {
    /// Visible text (or the value of `input[type=submit]`).
    #[serde(default)]
    pub text: String,
    /// `aria-label` (not visible: weak).
    #[serde(default)]
    pub aria: String,
    /// The control's kind.
    #[serde(default)]
    pub kind: ButtonKind,
    /// Index of the group it belongs to, if any.
    #[serde(default)]
    pub group: Option<u32>,
}

/// Where a field's label text came from (form-fill.md §4.2).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LabelSource {
    /// `<label for>`.
    LabelFor,
    /// A wrapping `<label>`.
    LabelWrap,
    /// `aria-labelledby` (visible text of the referenced elements).
    AriaLabelledby,
    /// An overlaying successor (floating label).
    Floating,
    /// Visible text to the left on the same line.
    Left,
    /// Visible text directly above.
    Above,
    /// A table cell.
    Table,
    /// No visible label.
    #[default]
    None,
}

/// A rectangle in CSS pixels.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rect {
    /// Left.
    pub x: f64,
    /// Top.
    pub y: f64,
    /// Width.
    pub w: f64,
    /// Height.
    pub h: f64,
}

/// One candidate input.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldRecord {
    /// Lower-cased `type` (`""` → `text`).
    #[serde(default)]
    pub input_type: String,
    /// Best visible label.
    #[serde(default)]
    pub label: String,
    /// Where `label` came from.
    #[serde(default)]
    pub label_source: LabelSource,
    /// Other visible text nearby.
    #[serde(default)]
    pub near: String,
    /// The placeholder (only while the field is empty).
    #[serde(default)]
    pub placeholder: String,
    /// `aria-label` (weak).
    #[serde(default)]
    pub aria: String,
    /// `name`, `id`, `class` joined (weak).
    #[serde(default)]
    pub attrs: String,
    /// `autocomplete` (weak).
    #[serde(default)]
    pub autocomplete: String,
    /// `maxlength`, -1 when unset.
    #[serde(default = "minus_one")]
    pub max_length: i64,
    /// Numeric input mode, `type=number` or a digits-only pattern.
    #[serde(default)]
    pub numeric: bool,
    /// Viewport rectangle at scan time.
    #[serde(default)]
    pub rect: Rect,
    /// Rendered, enabled and editable.
    #[serde(default)]
    pub visible: bool,
    /// The raw `name` attribute (weak; only a tie-breaker of a correction's anchor, §10.1).
    #[serde(default)]
    pub name: String,
    /// The raw `id` attribute (weak; only a tie-breaker of a correction's anchor, §10.1).
    #[serde(default)]
    pub id: String,
    /// A `select`'s options (form-fill.md §11.1): visible text and `value`, never which is selected.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<OptionRecord>,
}

/// One option of a `select` (page markup, not a value).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OptionRecord {
    /// The option's text.
    #[serde(default)]
    pub text: String,
    /// The option's `value` attribute.
    #[serde(default)]
    pub value: String,
}

fn minus_one() -> i64 {
    -1
}

/// Why a record was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RecordError {
    /// Not JSON of the record's shape.
    #[error("formfill record malformed")]
    Malformed,
    /// Over a limit of form-fill.md §2.
    #[error("formfill record too large")]
    TooLarge,
}

impl RecordError {
    /// Stable code for the bindings.
    pub fn code(self) -> &'static str {
        match self {
            RecordError::Malformed => "malformed",
            RecordError::TooLarge => "too_large",
        }
    }
}

fn short(s: &str) -> bool {
    s.chars().count() <= MAX_STR
}

impl PageRecord {
    /// Parses and checks a record.
    ///
    /// # Errors
    /// [`RecordError::Malformed`] for anything but a record; [`RecordError::TooLarge`] over a limit.
    pub fn from_json(json: &str) -> Result<Self, RecordError> {
        if json.len() > 256 * 1024 {
            return Err(RecordError::TooLarge);
        }
        let r: PageRecord = serde_json::from_str(json).map_err(|_| RecordError::Malformed)?;
        r.check()?;
        Ok(r)
    }

    /// Checks the limits of form-fill.md §2.
    ///
    /// # Errors
    /// [`RecordError::TooLarge`] over a limit, [`RecordError::Malformed`] for a bad group index or
    /// a non-finite rectangle.
    pub fn check(&self) -> Result<(), RecordError> {
        let fields: usize = self.groups.iter().map(|g| g.fields.len()).sum();
        if self.groups.len() > MAX_GROUPS || fields > MAX_FIELDS || self.buttons.len() > MAX_BUTTONS
        {
            return Err(RecordError::TooLarge);
        }
        let options: usize = self
            .groups
            .iter()
            .flat_map(|g| &g.fields)
            .map(|f| f.options.len())
            .sum();
        if options > MAX_OPTIONS_TOTAL {
            return Err(RecordError::TooLarge);
        }
        for g in &self.groups {
            if g.headings.len() > MAX_HEADINGS || !g.headings.iter().all(|h| short(h)) {
                return Err(RecordError::TooLarge);
            }
            for f in &g.fields {
                let strs = [
                    &f.input_type,
                    &f.label,
                    &f.near,
                    &f.placeholder,
                    &f.aria,
                    &f.attrs,
                    &f.autocomplete,
                    &f.name,
                    &f.id,
                ];
                if !strs.iter().all(|s| short(s)) {
                    return Err(RecordError::TooLarge);
                }
                let opt_short = |s: &str| s.chars().count() <= MAX_OPTION_STR;
                if f.options.len() > MAX_OPTIONS
                    || !f
                        .options
                        .iter()
                        .all(|o| opt_short(&o.text) && opt_short(&o.value))
                {
                    return Err(RecordError::TooLarge);
                }
                let r = f.rect;
                if ![r.x, r.y, r.w, r.h].iter().all(|v| v.is_finite()) {
                    return Err(RecordError::Malformed);
                }
            }
        }
        for b in &self.buttons {
            if !short(&b.text) || !short(&b.aria) {
                return Err(RecordError::TooLarge);
            }
            if b.group.is_some_and(|i| i as usize >= self.groups.len()) {
                return Err(RecordError::Malformed);
            }
        }
        Ok(())
    }
}
