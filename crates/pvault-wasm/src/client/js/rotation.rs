//! `VaultSession`'s rotation queue and vault health methods (Phase 6, docs/PHASE6-IPC.md §5). Glue
//! only: the logic is `pvault_core`'s, run in [`crate::client::session`]. Results have exactly the JSON
//! shapes of the native-messaging kinds of the same name (PHASE6-IPC §3, §6), so the extension has
//! one code path for paired and standalone mode. Nothing here returns a password except
//! `rotationFillValues`.

use js_sys::{JSON, Promise, Uint8Array};
use pvault_core::encoding::VaultId;
use wasm_bindgen::prelude::*;

use super::{VaultSession, ids, reject, take_secret};
use crate::Code;

fn opt_vault(v: Option<String>) -> Result<Option<VaultId>, Code> {
    v.as_deref()
        .map(|s| VaultId::from_b64url(s).map_err(|_| "bad_vault_id"))
        .transpose()
}

fn ms(v: Option<f64>) -> Result<Option<u64>, Code> {
    match v {
        None => Ok(None),
        Some(x) if (0.0..=9_007_199_254_740_991.0).contains(&x) => Ok(Some(x as u64)),
        Some(_) => Err("bad_number"),
    }
}

#[wasm_bindgen]
impl VaultSession {
    /// The rotation queue of `vaultId` (the personal vault when `null`): JSON `{vault_id, ready,
    /// waiting, needs_you, unconfirmed, progress, discovery, health_checked_at}` (PHASE6-IPC §6.1).
    /// `dayStartMs` = the owner's local midnight. Not a secret. Errors: `vault_choice_required`,
    /// `no_owned_vault`, `unknown_vault`, `bad_vault_id`.
    #[wasm_bindgen(js_name = rotationQueue)]
    pub fn rotation_queue(
        &self,
        #[wasm_bindgen(js_name = dayStartMs)] day_start_ms: f64,
        #[wasm_bindgen(js_name = vaultId)] vault_id: Option<String>,
    ) -> Result<String, JsError> {
        self.read(|s| {
            let day = ms(Some(day_start_ms))?.unwrap_or(0);
            s.rotation_queue(day, opt_vault(vault_id)?)
        })
    }

    /// The rotation for this tab, or `"null"`: JSON `{vault_id, item_id, revision, title, host,
    /// username, state, sub_step, unconfirmed, has_candidate, plan, subtasks, category}` (§6.2): the
    /// best-ranked match for `url` that is `in_progress`, else one shown as unconfirmed.
    #[wasm_bindgen(js_name = rotationCurrent)]
    pub fn rotation_current(
        &self,
        url: String,
        #[wasm_bindgen(js_name = topUrl)] top_url: Option<String>,
    ) -> Result<String, JsError> {
        self.read(|s| s.rotation_current(&url, top_url.as_deref()))
    }

    /// Starts the item: resolves to JSON `{attempt_id, revision}`.
    #[wasm_bindgen(js_name = rotationStart, unchecked_return_type = "Promise<string>")]
    pub fn rotation_start(
        &self,
        #[wasm_bindgen(js_name = vaultId)] vault_id: String,
        #[wasm_bindgen(js_name = itemId)] item_id: String,
    ) -> Promise {
        let (v, i) = match ids(&vault_id, &item_id) {
            Ok(x) => x,
            Err(c) => return reject(c),
        };
        self.call(move |mut s| async move {
            let r = s.rotation_start(v, i).await;
            (s, r)
        })
    }

    /// Records how the change page was found (`learned`, `quirks`, `well_known`, `heuristics`,
    /// `by_hand`) and how long locating took.
    #[wasm_bindgen(js_name = rotationRecordDiscovery, unchecked_return_type = "Promise<void>")]
    pub fn rotation_record_discovery(
        &self,
        #[wasm_bindgen(js_name = vaultId)] vault_id: String,
        #[wasm_bindgen(js_name = itemId)] item_id: String,
        #[wasm_bindgen(js_name = foundBy)] found_by: String,
        #[wasm_bindgen(js_name = locatingMs)] locating_ms: Option<f64>,
    ) -> Promise {
        let (v, i) = match ids(&vault_id, &item_id) {
            Ok(x) => x,
            Err(c) => return reject(c),
        };
        let locating = match ms(locating_ms) {
            Ok(x) => x,
            Err(c) => return reject(c),
        };
        self.call(move |mut s| async move {
            let r = s
                .rotation_record_discovery(v, i, &found_by, locating)
                .await
                .map(|()| JsValue::UNDEFINED);
            (s, r)
        })
    }

    /// Sets the sub-step: `"signing_in"` or `"verifying"` (`bad_sub_step` otherwise).
    #[wasm_bindgen(js_name = rotationSetSubStep, unchecked_return_type = "Promise<void>")]
    pub fn rotation_set_sub_step(
        &self,
        #[wasm_bindgen(js_name = vaultId)] vault_id: String,
        #[wasm_bindgen(js_name = itemId)] item_id: String,
        #[wasm_bindgen(js_name = subStep, unchecked_param_type = "\"signing_in\" | \"verifying\"")]
        sub_step: String,
    ) -> Promise {
        let (v, i) = match ids(&vault_id, &item_id) {
            Ok(x) => x,
            Err(c) => return reject(c),
        };
        self.call(move |mut s| async move {
            let r = s
                .rotation_set_sub_step(v, i, &sub_step)
                .await
                .map(|()| JsValue::UNDEFINED);
            (s, r)
        })
    }

    /// Generates a candidate for the change form in `url` (tab `topUrl`), checks it against HIBP,
    /// saves it, and resolves only after the server acknowledged it (M14): JSON `{revision, length,
    /// entropy_bits, policy_source, page_rules_ignored, quirks_host, override_status}` (§6.3).
    /// **Never the password.** `pageHints` = `{passwordrules?, min_length?, max_length?}` or `null`.
    /// Errors: `no_match`, `copy_only`, `bad_page_hints`, `wrong_rotation_state`, `candidate_breached`,
    /// `candidate_not_saved` (don't fill), the policy codes, HIBP and transport codes.
    #[wasm_bindgen(js_name = rotationGenerate, unchecked_return_type = "Promise<string>")]
    pub fn rotation_generate(
        &self,
        #[wasm_bindgen(js_name = vaultId)] vault_id: String,
        #[wasm_bindgen(js_name = itemId)] item_id: String,
        url: String,
        #[wasm_bindgen(js_name = topUrl)] top_url: Option<String>,
        #[wasm_bindgen(
            js_name = pageHints,
            unchecked_param_type = "{passwordrules?: string | null, min_length?: number | null, max_length?: number | null} | null"
        )]
        page_hints: JsValue,
    ) -> Promise {
        let (v, i) = match ids(&vault_id, &item_id) {
            Ok(x) => x,
            Err(c) => return reject(c),
        };
        let hints = if page_hints.is_null() || page_hints.is_undefined() {
            None
        } else {
            match JSON::stringify(&page_hints)
                .ok()
                .and_then(|s| s.as_string())
            {
                Some(s) => Some(s),
                None => return reject("bad_page_hints"),
            }
        };
        self.call(move |mut s| async move {
            let r = s
                .rotation_generate(v, i, &url, top_url.as_deref(), hints.as_deref())
                .await;
            (s, r)
        })
    }

    /// A password the owner typed in the side panel (never in the page) as the candidate
    /// (rotation-agent §2.5, Q8): JSON `{revision, length, entropy_bits, policy_source: "typed",
    /// page_rules_ignored, quirks_host, override_status, weak}` (§6.3 + `weak`), only after the
    /// server acknowledged it. **Never the password.** `url` must be a fillable https match of the
    /// item (its origin is the candidate's); a sensitive (D24) item needs `reauthenticate` first.
    /// `password` is zeroed before this returns. Errors: `no_match`, `copy_only`,
    /// `bad_candidate_origin`, `reauth_required`, `empty_password`, `wrong_rotation_state`,
    /// `candidate_breached` (no override), `candidate_not_saved`, HIBP and transport codes.
    #[wasm_bindgen(js_name = rotationSaveTyped, unchecked_return_type = "Promise<string>")]
    pub fn rotation_save_typed(
        &self,
        #[wasm_bindgen(js_name = vaultId)] vault_id: String,
        #[wasm_bindgen(js_name = itemId)] item_id: String,
        url: String,
        #[wasm_bindgen(js_name = topUrl)] top_url: Option<String>,
        password: &Uint8Array,
    ) -> Promise {
        let pw = match take_secret(password) {
            Ok(p) => p,
            Err(c) => return reject(c),
        };
        let (v, i) = match ids(&vault_id, &item_id) {
            Ok(x) => x,
            Err(c) => return reject(c),
        };
        self.call(move |mut s| async move {
            let r = s
                .rotation_save_typed(v, i, &url, top_url.as_deref(), pw)
                .await;
            (s, r)
        })
    }

    /// `{username, current, candidate}` for the change form in `url` (tab `topUrl`). **A secret.**
    /// The same checks as `fillValues` (`no_match`, `copy_only`, `not_fill_eligible`,
    /// `reauth_required`), and only with a saved candidate (`no_candidate`). Fill current + new +
    /// confirm and submit in one task, then call `rotationSubmitted`.
    #[wasm_bindgen(js_name = rotationFillValues, unchecked_return_type = "string")]
    pub fn rotation_fill_values(
        &self,
        #[wasm_bindgen(js_name = vaultId)] vault_id: String,
        #[wasm_bindgen(js_name = itemId)] item_id: String,
        url: String,
        #[wasm_bindgen(js_name = topUrl)] top_url: Option<String>,
    ) -> Result<JsValue, JsError> {
        self.read(|s| {
            let (v, i) = ids(&vault_id, &item_id)?;
            s.rotation_fill_values(v, i, &url, top_url.as_deref())
                .map(|z| JsValue::from_str(&z))
        })
    }

    /// Sub-step `submitted` (retry until it succeeds).
    #[wasm_bindgen(js_name = rotationSubmitted, unchecked_return_type = "Promise<void>")]
    pub fn rotation_submitted(
        &self,
        #[wasm_bindgen(js_name = vaultId)] vault_id: String,
        #[wasm_bindgen(js_name = itemId)] item_id: String,
    ) -> Promise {
        let (v, i) = match ids(&vault_id, &item_id) {
            Ok(x) => x,
            Err(c) => return reject(c),
        };
        self.call(move |mut s| async move {
            let r = s
                .rotation_submitted(v, i)
                .await
                .map(|()| JsValue::UNDEFINED);
            (s, r)
        })
    }

    /// The outcome: `rotated`, `rejected`, `abandon`, `skip` (`snooze`: `day` | `week` | `month` |
    /// `never`), `site_broken`, `account_closed` (`reason`: `closed` | `abandoned`), `resolve`
    /// (`works`: `current` | `candidate`).
    #[wasm_bindgen(js_name = rotationOutcome, unchecked_return_type = "Promise<void>")]
    pub fn rotation_outcome(
        &self,
        #[wasm_bindgen(js_name = vaultId)] vault_id: String,
        #[wasm_bindgen(js_name = itemId)] item_id: String,
        outcome: String,
        snooze: Option<String>,
        reason: Option<String>,
        works: Option<String>,
    ) -> Promise {
        let (v, i) = match ids(&vault_id, &item_id) {
            Ok(x) => x,
            Err(c) => return reject(c),
        };
        self.call(move |mut s| async move {
            let r = s
                .rotation_outcome(
                    v,
                    i,
                    &outcome,
                    snooze.as_deref(),
                    reason.as_deref(),
                    works.as_deref(),
                )
                .await
                .map(|()| JsValue::UNDEFINED);
            (s, r)
        })
    }

    /// Stores the tab's URL as the learned change URL (https only): resolves to JSON `{other_host}`
    /// (true when its host isn't one of the item's hosts: warn). It never authorises a fill.
    #[wasm_bindgen(js_name = rotationLearnUrl, unchecked_return_type = "Promise<string>")]
    pub fn rotation_learn_url(
        &self,
        #[wasm_bindgen(js_name = vaultId)] vault_id: String,
        #[wasm_bindgen(js_name = itemId)] item_id: String,
        url: String,
    ) -> Promise {
        let (v, i) = match ids(&vault_id, &item_id) {
            Ok(x) => x,
            Err(c) => return reject(c),
        };
        self.call(move |mut s| async move {
            let r = s.rotation_learn_url(v, i, &url).await;
            (s, r)
        })
    }

    /// Stores `policy` as the item's generator override (the side panel's presets, rotation-agent
    /// §2.5): `{required?: string[], allowed?: string | null, min_length?: number | null,
    /// max_length?: number | null, max_consecutive?: number | null}` (the desktop IPC's
    /// `GeneratorPolicyView`; sets are printable ASCII), or `null` to clear. Resolves to
    /// `undefined`. Errors: `bad_request` (a map core can't build, unknown keys, `undefined`),
    /// `not_started_here` (the item's open attempt wasn't started in this session), transport and
    /// rotation codes. Nothing secret.
    #[wasm_bindgen(js_name = rotationSetGeneratorPolicy, unchecked_return_type = "Promise<void>")]
    pub fn rotation_set_generator_policy(
        &self,
        #[wasm_bindgen(js_name = vaultId)] vault_id: String,
        #[wasm_bindgen(js_name = itemId)] item_id: String,
        #[wasm_bindgen(
            unchecked_param_type = "{required?: string[], allowed?: string | null, min_length?: number | null, max_length?: number | null, max_consecutive?: number | null} | null"
        )]
        policy: JsValue,
    ) -> Promise {
        let (v, i) = match ids(&vault_id, &item_id) {
            Ok(x) => x,
            Err(c) => return reject(c),
        };
        if policy.is_undefined() {
            return reject("bad_request");
        }
        let Some(json) = JSON::stringify(&policy).ok().and_then(|s| s.as_string()) else {
            return reject("bad_request");
        };
        self.call(move |mut s| async move {
            let r = s
                .rotation_set_generator_policy(v, i, &json)
                .await
                .map(|()| JsValue::UNDEFINED);
            (s, r)
        })
    }

    /// The health report of `vaultId` (the personal vault when `null`): JSON `{vault_id, counts,
    /// items, reuse_groups, checked_at, check}` (§6.4), from this session's HIBP results. Not a
    /// secret.
    #[wasm_bindgen(js_name = healthReport)]
    pub fn health_report(
        &self,
        #[wasm_bindgen(js_name = vaultId)] vault_id: Option<String>,
    ) -> Result<String, JsError> {
        self.read(|s| s.health_report(opt_vault(vault_id)?))
    }

    /// One step of the HIBP check (§2): at most one request. Resolves to JSON `{done, total,
    /// next_after_ms}`; call again after `next_after_ms` (≥ 3 s while a check runs, the time to the
    /// next 24 h check when idle, longer after a retryable error). Rejects with the code of a
    /// non-retryable error (the check stops; `healthReport` shows `check.state = "failed"`).
    #[wasm_bindgen(js_name = hibpCheckStep, unchecked_return_type = "Promise<string>")]
    pub fn hibp_check_step(&self) -> Promise {
        self.call(|mut s| async move {
            let r = s.hibp_check_step().await;
            (s, r)
        })
    }
}

#[cfg(test)]
mod tests {
    use wasm_bindgen_test::wasm_bindgen_test as test;

    use super::*;

    #[test]
    fn argument_checks() {
        assert_eq!(ms(None), Ok(None));
        assert_eq!(ms(Some(1234.0)), Ok(Some(1234)));
        for bad in [-1.0, f64::NAN, f64::INFINITY, 1e300] {
            assert_eq!(ms(Some(bad)), Err("bad_number"));
        }
        assert_eq!(opt_vault(None), Ok(None));
        assert_eq!(opt_vault(Some("!".into())), Err("bad_vault_id"));
        let v = VaultId::from_bytes([3; 16]);
        assert_eq!(opt_vault(Some(v.to_b64url())), Ok(Some(v)));
    }
}
