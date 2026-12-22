//! `form_recipe` (data-model.md §22.2, form-fill.md §14, F5): how the owner fills one form.

use ciborium::Value;

use super::cbor::{self, Extra, Fields, MapW, RawElement, ZVal};
use super::login::{MAX_CORRECTION_HOST, anchor_value, read_anchor};
use super::{Ctx, ModelError, invalid};
use crate::encoding::{ItemId, VaultId};
use crate::formfill::FieldAnchor;
use crate::secret::SecretString;

type Result<T> = core::result::Result<T, ModelError>;

/// Most fields of a recipe.
pub const MAX_RECIPE_FIELDS: usize = 64;
/// Longest literal value, in Unicode scalar values.
pub const MAX_RECIPE_TEXT: usize = 2_048;
/// Longest `link.field` word, in characters.
pub const MAX_RECIPE_LINK_FIELD: usize = 32;

crate::encoding::define_id!(
    /// A recipe field's id; unique within the item (the merge identity, api.md §5.5).
    RecipeFieldId
);

/// `form_recipe` overview.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FormRecipeOverview {
    /// The url-matching §4 host it fills on; `None` = a reusable profile.
    pub site: Option<String>,
    /// How many fields the details hold (a mirror, recomputed on write paths and merges).
    pub field_count: u64,
}

impl FormRecipeOverview {
    pub(crate) fn read(f: &mut Fields, ctx: Ctx) -> Result<Self> {
        let site = f.opt("site", ZVal::text)?;
        if ctx.strict
            && site
                .as_ref()
                .is_some_and(|s| s.is_empty() || s.len() > MAX_CORRECTION_HOST)
        {
            return Err(invalid("site", "not a host"));
        }
        Ok(Self {
            site,
            field_count: f.req("field_count", ZVal::uint)?,
        })
    }

    pub(crate) fn write(&self, w: &mut MapW) -> Result<()> {
        if let Some(s) = &self.site {
            if s.is_empty() || s.len() > MAX_CORRECTION_HOST {
                return Err(invalid("site", "not a host"));
            }
            w.put("site", cbor::text(s));
        }
        w.put("field_count", cbor::uint(self.field_count));
        Ok(())
    }
}

/// What a recipe puts into a field.
#[derive(Debug, PartialEq)]
pub enum RecipeValue {
    /// A literal, at most [`MAX_RECIPE_TEXT`] characters.
    Text(SecretString),
    /// Another item's field, resolved when the form is filled.
    Link(RecipeLink),
}

/// `RecipeValue.link`.
#[derive(Clone, Debug, PartialEq)]
pub struct RecipeLink {
    /// The item's vault.
    pub vault_id: VaultId,
    /// The item.
    pub item_id: ItemId,
    /// An identity `id_type` (form-fill §11.2, not an ID number) or a login's `username`. Another word
    /// is kept and never resolved.
    pub field: String,
    /// Unknown keys.
    pub extra: Extra,
}

impl RecipeLink {
    /// The link in words for an item view ("city from another item"); the value itself is only
    /// resolved for a page.
    pub fn describe(&self) -> String {
        format!("{} from another item", self.field.replace('_', " "))
    }
}

/// One field of a recipe.
#[derive(Debug, PartialEq)]
pub struct RecipeField {
    /// List identity.
    pub id: RecipeFieldId,
    /// Which field of the page.
    pub field: FieldAnchor,
    /// Unknown keys of the anchor map.
    pub field_extra: Extra,
    /// What goes in.
    pub value: RecipeValue,
    /// Unknown keys.
    pub extra: Extra,
}

impl RecipeField {
    /// Its name in an item view: the anchor's label, else its raw `name` or `id`, else "Field".
    pub fn title(&self) -> &str {
        [&self.field.label, &self.field.name, &self.field.id]
            .into_iter()
            .map(|t| t.trim())
            .find(|t| !t.is_empty())
            .unwrap_or("Field")
    }

    fn well_formed(&self) -> bool {
        self.field.is_valid()
            && match &self.value {
                RecipeValue::Text(t) => t.expose_secret().chars().count() <= MAX_RECIPE_TEXT,
                RecipeValue::Link(l) => {
                    !l.field.is_empty() && l.field.chars().count() <= MAX_RECIPE_LINK_FIELD
                }
            }
    }
}

// At most 64 per item, nearly all of them the large one: no box.
#[allow(clippy::large_enum_variant)]
/// One element of `fields`: typed, or kept as it is (a newer writer's value kind) and never filled.
#[derive(Debug, PartialEq)]
pub enum RecipeFieldEntry {
    /// A field this reader understands.
    Valid(RecipeField),
    /// Anything else, written back unchanged.
    Raw(RawElement),
}

impl RecipeFieldEntry {
    /// The typed field.
    pub fn valid(&self) -> Option<&RecipeField> {
        match self {
            Self::Valid(f) => Some(f),
            Self::Raw(_) => None,
        }
    }

    fn read(z: ZVal) -> Self {
        let mut raw = z.0.clone();
        let typed = (|| -> Result<RecipeField> {
            let mut f = z.fields()?;
            let id = f.req("id", ZVal::id)?;
            let (field, field_extra) = f.req("field", read_anchor)?;
            let mut v = f.req("value", ZVal::fields)?;
            let text = v.opt("text", ZVal::secret_text)?;
            let link = v.opt("link", ZVal::fields)?;
            let value = match (text, link) {
                (Some(t), None) => RecipeValue::Text(t),
                (None, Some(mut l)) => RecipeValue::Link(RecipeLink {
                    vault_id: l.req("vault_id", ZVal::id)?,
                    item_id: l.req("item_id", ZVal::id)?,
                    field: l.req("field", ZVal::text)?,
                    extra: l.finish(),
                }),
                _ => return Err(invalid("value", "not a recipe value")),
            };
            // A key next to `text` / `link` is a newer writer's: the element is kept, not rewritten.
            if !v.finish().is_empty() {
                return Err(invalid("value", "unknown key"));
            }
            Ok(RecipeField {
                id,
                field,
                field_extra,
                value,
                extra: f.finish(),
            })
        })();
        match typed {
            Ok(f) if f.well_formed() => {
                cbor::wipe(&mut raw);
                Self::Valid(f)
            }
            _ => Self::Raw(RawElement::new(raw)),
        }
    }

    fn value(&self) -> Result<Value> {
        match self {
            Self::Raw(r) => Ok(r.value().clone()),
            Self::Valid(f) => {
                if !f.well_formed() {
                    return Err(invalid("fields", "not a recipe field"));
                }
                let mut v = MapW::new();
                match &f.value {
                    RecipeValue::Text(t) => v.put("text", cbor::text(t.expose_secret())),
                    RecipeValue::Link(l) => {
                        let mut lw = MapW::new();
                        lw.put("vault_id", cbor::id(&l.vault_id));
                        lw.put("item_id", cbor::id(&l.item_id));
                        lw.put("field", cbor::text(&l.field));
                        v.put("link", lw.finish(&l.extra));
                    }
                }
                let mut w = MapW::new();
                w.put("id", cbor::id(&f.id));
                w.put("field", anchor_value(&f.field, &f.field_extra));
                w.put("value", v.finish(&Extra::default()));
                Ok(w.finish(&f.extra))
            }
        }
    }
}

/// `form_recipe` details.
#[derive(Debug, Default, PartialEq)]
pub struct FormRecipeDetails {
    /// 1–64 fields, in the order they were made.
    pub fields: Vec<RecipeFieldEntry>,
}

impl FormRecipeDetails {
    pub(crate) fn read(f: &mut Fields, ctx: Ctx) -> Result<Self> {
        let fields = f.list("fields", |z| Ok(RecipeFieldEntry::read(z)))?;
        if ctx.strict && fields.len() > MAX_RECIPE_FIELDS {
            return Err(invalid("fields", "more than 64"));
        }
        Ok(Self { fields })
    }

    pub(crate) fn write(&self, w: &mut MapW) -> Result<()> {
        if self.fields.is_empty() || self.fields.len() > MAX_RECIPE_FIELDS {
            return Err(invalid("fields", "not 1-64"));
        }
        w.put_list(
            "fields",
            self.fields
                .iter()
                .map(RecipeFieldEntry::value)
                .collect::<Result<_>>()?,
        );
        Ok(())
    }

    /// The fields this reader understands.
    pub fn valid(&self) -> impl Iterator<Item = &RecipeField> {
        self.fields.iter().filter_map(RecipeFieldEntry::valid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        CommonDetails, CommonOverview, Details, DetailsBody, ItemType, Overview, OverviewBody,
        decode_details, decode_overview, encode_details, encode_overview,
    };

    fn anchor(label: &str) -> FieldAnchor {
        FieldAnchor {
            label: label.into(),
            count: 3,
            input_type: "text".into(),
            ..FieldAnchor::default()
        }
    }

    fn row(id: u8, label: &str, value: RecipeValue) -> RecipeFieldEntry {
        RecipeFieldEntry::Valid(RecipeField {
            id: RecipeFieldId::from_bytes([id; 16]),
            field: anchor(label),
            field_extra: Extra::default(),
            value,
            extra: Extra::default(),
        })
    }

    fn text(s: &str) -> RecipeValue {
        RecipeValue::Text(SecretString::from_str_copy(s))
    }

    fn details(fields: Vec<RecipeFieldEntry>) -> Details {
        Details::new(
            CommonDetails::default(),
            DetailsBody::FormRecipe(FormRecipeDetails { fields }),
        )
    }

    fn fields(d: &Details) -> &[RecipeFieldEntry] {
        let DetailsBody::FormRecipe(r) = &d.body else {
            panic!("form_recipe")
        };
        &r.fields
    }

    #[test]
    fn round_trip() {
        let ov = Overview::new(
            CommonOverview::new("Parcel form", 1_000),
            OverviewBody::FormRecipe(FormRecipeOverview {
                site: Some("shop.test".into()),
                field_count: 2,
            }),
        );
        let bytes = encode_overview(&ov).unwrap();
        assert_eq!(decode_overview(ItemType::FormRecipe, &bytes).unwrap(), ov);
        let det = details(vec![
            row(1, "kod paczkomatu", text("WAW01A")),
            row(
                2,
                "miasto",
                RecipeValue::Link(RecipeLink {
                    vault_id: VaultId::from_bytes([8; 16]),
                    item_id: ItemId::from_bytes([9; 16]),
                    field: "city".into(),
                    extra: Extra::default(),
                }),
            ),
        ]);
        let bytes = encode_details(&det).unwrap();
        let back = decode_details(ItemType::FormRecipe, bytes.expose_secret()).unwrap();
        assert_eq!(back, det);
        assert_eq!(fields(&back)[0].valid().unwrap().title(), "kod paczkomatu");
        let RecipeValue::Link(l) = &fields(&back)[1].valid().unwrap().value else {
            panic!("link")
        };
        assert_eq!(l.describe(), "city from another item");
    }

    /// A row this version doesn't know (another value kind, or a key beside `text`) is kept byte for
    /// byte and never offered as a row to fill.
    #[test]
    fn newer_rows_are_kept_and_not_read() {
        let bytes = encode_details(&details(vec![row(1, "a", text("one"))])).unwrap();
        let mut v: Value = ciborium::from_reader(bytes.expose_secret()).unwrap();
        fn entry<'a>(v: &'a mut Value, k: &str) -> &'a mut Value {
            let Value::Map(m) = v else { panic!("map") };
            &mut m
                .iter_mut()
                .find(|(x, _)| x.as_text() == Some(k))
                .unwrap()
                .1
        }
        let Value::Array(list) = entry(&mut v, "fields") else {
            panic!("fields")
        };
        let mut both = list[0].clone();
        let Value::Map(m) = entry(&mut both, "value") else {
            panic!("value")
        };
        m.push((Value::Text("when".into()), Value::Bool(true)));
        list.push(both.clone());
        let mut buf = Vec::new();
        ciborium::into_writer(&v, &mut buf).unwrap();

        let det = decode_details(ItemType::FormRecipe, &buf).unwrap();
        assert!(fields(&det)[0].valid().is_some());
        let RecipeFieldEntry::Raw(raw) = &fields(&det)[1] else {
            panic!("kept raw")
        };
        assert_eq!(raw.value(), &both);
        let again = encode_details(&det).unwrap();
        let again = decode_details(ItemType::FormRecipe, again.expose_secret()).unwrap();
        assert_eq!(again, det);
    }

    #[test]
    fn limits_on_write() {
        assert!(encode_details(&details(vec![])).is_err());
        let many = |n: usize| {
            details(
                (0..n)
                    .map(|i| row(i as u8, "x", text("v")))
                    .collect::<Vec<_>>(),
            )
        };
        assert!(encode_details(&many(MAX_RECIPE_FIELDS)).is_ok());
        assert!(encode_details(&many(MAX_RECIPE_FIELDS + 1)).is_err());
        let long = "x".repeat(MAX_RECIPE_TEXT + 1);
        assert!(encode_details(&details(vec![row(1, "x", text(&long))])).is_err());
        // Never in a debug print.
        assert!(!format!("{:?}", row(1, "x", text("WAW01A"))).contains("WAW01A"));
    }
}
