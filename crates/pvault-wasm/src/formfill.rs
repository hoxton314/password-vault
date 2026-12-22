//! The form-field classifier (docs/spec/form-fill.md, D68) for the extension: the content script's
//! feature record in, the field types and form intents out, both as JSON. Pure: no session, keys or
//! vault data, so the offscreen document serves it in every mode and lock state.

use wasm_bindgen::prelude::*;

use crate::js_err;

/// Classifies one frame's feature record (`PageRecord`, form-fill.md §3) and returns the
/// `Classification` JSON (`{ groups: [{ intent, intent_score, fields: [{ type, score }] }],
/// submit: [bool] }`). Not a secret either way: page text and layout in, types out.
///
/// With `correctionsJson` (form-fill.md §10.4, F2: `[[{kind, field}], …]`, one set per matching
/// item, from the worker only), the owner's corrections are applied over the classifier and such
/// fields carry `corrected: true`.
///
/// Errors (`Error.message`): `malformed` (not a record), `too_large` (over a limit of §2).
#[wasm_bindgen(js_name = classifyForm)]
pub fn classify_form(
    record_json: &str,
    #[wasm_bindgen(js_name = correctionsJson)] corrections_json: Option<String>,
) -> Result<String, JsError> {
    match corrections_json {
        Some(c) => pvault_core::formfill::classify_corrected_json(record_json, &c),
        None => pvault_core::formfill::classify_json(record_json),
    }
    .map_err(|e| js_err(e.code()))
}

/// The anchor (form-fill.md §10.1) of field `field` of group `group` of a record: JSON, or `"null"`
/// when that field isn't a visible candidate. Pure, like [`classify_form`].
///
/// Errors (`Error.message`): `malformed`, `too_large`.
#[wasm_bindgen(js_name = fieldAnchor)]
pub fn field_anchor(record_json: &str, group: u32, field: u32) -> Result<String, JsError> {
    pvault_core::formfill::anchor_json(record_json, group as usize, field as usize)
        .map_err(|e| js_err(e.code()))
}

/// The fill plan of an identity for one group (form-fill.md §11.4, F3): `{record, group, values,
/// choice?}` in (`values` = the identity's fillable values), the rows
/// `[{field, id, label, value?, option?, skip?}]` out. **The rows hold the identity's values**: show
/// them only in the extension's own pages, send only the previewed ones to the frame on Fill.
///
/// Errors (`Error.message`): `malformed`, `too_large`.
#[wasm_bindgen(js_name = identityPlan)]
pub fn identity_plan(request_json: &str) -> Result<String, JsError> {
    pvault_core::formfill::identity::identity_plan_json(request_json).map_err(|e| js_err(e.code()))
}

/// What a submitted identity group carries (form-fill.md §11.7): `{record, group, typed: [{field,
/// value, option_text}]}` in, the capture JSON or `"null"` (not an identity group, or no address)
/// out. Never an ID number.
///
/// Errors (`Error.message`): `malformed`, `too_large`.
#[wasm_bindgen(js_name = identityCapture)]
pub fn identity_capture(request_json: &str) -> Result<String, JsError> {
    pvault_core::formfill::identity::capture_json(request_json).map_err(|e| js_err(e.code()))
}

/// The fields of a form that may go into a recipe (form-fill.md §14.2, F5): `{record, values: [{group,
/// field, value}]}` in, the rows `[{group, field, label, anchor, value}]` out; passwords, one-time codes,
/// card values and ID numbers are cut here. **The rows hold the form's values.**
///
/// Errors (`Error.message`): `malformed`, `too_large`.
#[wasm_bindgen(js_name = recipeDraft)]
pub fn recipe_draft(request_json: &str) -> Result<String, JsError> {
    pvault_core::formfill::recipe::recipe_draft_json(request_json)
        .map(|s| s.to_string())
        .map_err(|e| js_err(e.code()))
}

/// How a recipe fills a page (form-fill.md §14.3): `{record, rows}` in (`rows` = `recipeValues`), the
/// preview `[{id, label, group?, field?, value?, option?, skip?}]` out. **The rows hold values**: show
/// them only in the extension's own pages, send only the previewed ones to the frame on Fill.
///
/// Errors (`Error.message`): `malformed`, `too_large`.
#[wasm_bindgen(js_name = recipePlan)]
pub fn recipe_plan(request_json: &str) -> Result<String, JsError> {
    pvault_core::formfill::recipe::recipe_plan_json(request_json)
        .map(|s| s.to_string())
        .map_err(|e| js_err(e.code()))
}

/// How many identity fields of a group an identity has values for (the preview's default pick,
/// §11.6): `{record, group, kinds}` in (the identity row's `kinds`).
///
/// Errors (`Error.message`): `malformed`, `too_large`.
#[wasm_bindgen(js_name = identityCoverage)]
pub fn identity_coverage(request_json: &str) -> Result<u32, JsError> {
    pvault_core::formfill::identity::identity_coverage_json(request_json)
        .map(|n| u32::try_from(n).unwrap_or(u32::MAX))
        .map_err(|e| js_err(e.code()))
}

/// The preview of a card on one group (form-fill.md §12.4, F4): `{record, group, card, now_ms}` in
/// (`card` = a `cards` row: overview facts only), `{rows: [{field, cc, label, kind, display, skip?}],
/// expired, fillable}` out. No secret in or out: the number shows as "Visa •••• 4242".
///
/// Errors (`Error.message`): `malformed`, `too_large`.
#[wasm_bindgen(js_name = cardPreview)]
pub fn card_preview(request_json: &str) -> Result<String, JsError> {
    pvault_core::formfill::card::card_preview_json(request_json).map_err(|e| js_err(e.code()))
}

/// The values for the previewed card fields (form-fill.md §12.5): `{record, group, values, fields}`
/// in (`values` from `cardValues` / the paired `card_values`), `{rows: [{field, cc, value, option?}]}`
/// or `{error}` (`page_changed`, `bad_number`, `doesnt_fit`, `no_value`: nothing is filled) out.
/// **The rows hold card values**: send them only to the frame the fill started in.
///
/// Errors (`Error.message`): `malformed`, `too_large`.
#[wasm_bindgen(js_name = cardFill, unchecked_return_type = "string")]
pub fn card_fill(request_json: &str) -> Result<JsValue, JsError> {
    let req = zeroize::Zeroizing::new(request_json.to_owned());
    pvault_core::formfill::card::card_fill_json(&req)
        .map(|z| JsValue::from_str(&z))
        .map_err(|e| js_err(e.code()))
}

/// What a submitted card group carries (form-fill.md §12.7): `{record, group, typed: [{field, value,
/// option_text, filled}]}` in, the capture JSON or `"null"` (no valid typed number + expiry) out.
/// **Holds the card number** (and a typed CVV).
///
/// Errors (`Error.message`): `malformed`, `too_large`.
#[wasm_bindgen(js_name = cardCapture, unchecked_return_type = "string")]
pub fn card_capture(request_json: &str) -> Result<JsValue, JsError> {
    let req = zeroize::Zeroizing::new(request_json.to_owned());
    pvault_core::formfill::card::card_capture_json(&req)
        .map(|z| JsValue::from_str(&z))
        .map_err(|e| js_err(e.code()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let out = pvault_core::formfill::classify_json(
            r#"{"groups":[{"form":true,"headings":["Logowanie"],"fields":[
                {"input_type":"text","label":"Login","label_source":"label_for","visible":true},
                {"input_type":"password","label":"Hasło","label_source":"label_for","visible":true}]}],
              "buttons":[{"text":"Zaloguj się","kind":"submit","group":0}]}"#,
        )
        .unwrap();
        assert!(out.contains(r#""type":"username""#), "{out}");
        assert!(out.contains(r#""type":"current_password""#), "{out}");
        assert!(out.contains(r#""submit":[true]"#), "{out}");
        let _ = classify_form; // exported
    }
}
