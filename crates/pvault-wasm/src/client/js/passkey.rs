//! `VaultSession`'s passkey methods (PLAN §4 "Passkeys (D5b)", TM-R26). Glue only: the checks and the
//! authenticator run in [`super::super::session`] and `pvault_core::passkey`. `frameUrl` / `topUrl`
//! are the browser-reported URLs of the calling frame and of the tab's top page (`null` when the frame
//! is the top page), never page data; `ancestorOrigins` the frame's ancestor origins, nearest first
//! (Chromium `location.ancestorOrigins` read by the isolated content script, review P4C-6; `[]` for
//! the top page). `mp`: the `MP` the owner typed in the extension's passkey window: required for
//! every create and every assertion (TM-R26 per-use UV, C2; `null` → `uv_required`); zeroed before
//! the call returns.

use js_sys::{Promise, Uint8Array};
use pvault_core::encoding::{VaultId, decode_b64url};
use pvault_core::secret::SecretString;
use wasm_bindgen::prelude::*;

use super::{VaultSession, ids, take_secret};
use crate::client::session::Frame;
use crate::{Code, js_err};

fn take_opt(mp: Option<Uint8Array>) -> Result<Option<SecretString>, Code> {
    mp.as_ref().map(take_secret).transpose()
}

#[wasm_bindgen]
impl VaultSession {
    /// What the confirm window shows before `passkeyCreate` (no secret). JSON `{rp_id, rp_name,
    /// user_name, user_display_name, uv_required, excluded, target}`, `target` = `{action: "add",
    /// vault_id, item_id, title, sensitive}` | `{action: "new", vaults: null | [{vault_id, name}]}`.
    /// Errors (fall back to the browser): `passkey_rp_id_mismatch`, `passkey_rp_id_invalid`,
    /// `passkey_insecure_origin`, `passkey_ip_origin`, `passkey_bad_url`, `passkey_bad_options`,
    /// `passkey_unsupported_algorithm`, `passkey_cross_platform`, `no_writable_vault`.
    #[wasm_bindgen(js_name = passkeyCreatePreflight)]
    pub fn passkey_create_preflight(
        &self,
        #[wasm_bindgen(js_name = optionsJson)] options_json: String,
        #[wasm_bindgen(js_name = frameUrl)] frame_url: String,
        #[wasm_bindgen(js_name = topUrl)] top_url: Option<String>,
        #[wasm_bindgen(js_name = ancestorOrigins)] ancestor_origins: Vec<String>,
    ) -> Result<String, JsError> {
        let frame = Frame {
            url: &frame_url,
            top: top_url.as_deref(),
            ancestors: &ancestor_origins,
        };
        self.read(|s| s.passkey_create_preflight(&options_json, frame))
    }

    /// `navigator.credentials.create` for the caller, first half (review P4C-4): checks, the UV /
    /// `MP` check (every create, C2), makes an ES256 passkey for the login that already has one for this RP ID and
    /// user handle, else a new login in `vaultId` or the only writable vault, and keeps it under
    /// `requestId` **without writing anything**. UV = 1 after the right `mp`. A request id already
    /// prepared or committed is a no-op. Errors: the preflight's, `passkey_excluded`, `uv_required`,
    /// `invalid_credentials`, `reauth_locked`, `vault_choice_required`,
    /// `not_writable`, `passkey_inconsistent`.
    #[allow(clippy::too_many_arguments)]
    #[wasm_bindgen(js_name = passkeyCreatePrepare)]
    pub fn passkey_create_prepare(
        &self,
        #[wasm_bindgen(js_name = optionsJson)] options_json: String,
        #[wasm_bindgen(js_name = frameUrl)] frame_url: String,
        #[wasm_bindgen(js_name = topUrl)] top_url: Option<String>,
        #[wasm_bindgen(js_name = ancestorOrigins)] ancestor_origins: Vec<String>,
        #[wasm_bindgen(unchecked_param_type = "Uint8Array | null")] mp: Option<Uint8Array>,
        #[wasm_bindgen(js_name = vaultId)] vault_id: Option<String>,
        #[wasm_bindgen(js_name = requestId)] request_id: String,
    ) -> Result<(), JsError> {
        let mp = take_opt(mp).map_err(js_err)?;
        let vault_id = match vault_id.as_deref().map(VaultId::from_b64url) {
            None => None,
            Some(Ok(v)) => Some(v),
            Some(Err(_)) => return Err(js_err("bad_vault_id")),
        };
        let frame = Frame {
            url: &frame_url,
            top: top_url.as_deref(),
            ancestors: &ancestor_origins,
        };
        self.read(|s| s.passkey_create_prepare(&options_json, frame, mp, vault_id, &request_id))
    }

    /// Second half: writes the passkey prepared under `requestId` and resolves to JSON
    /// `{credential: RegistrationResponseJSON, vault_id, item_id}`; the same JSON again for a
    /// repeated commit. The extension calls it only after re-checking that the page's request is
    /// still open. Errors: `no_request`, `transport`, api codes (the prepared passkey is then gone).
    #[wasm_bindgen(js_name = passkeyCreateCommit, unchecked_return_type = "Promise<string>")]
    pub fn passkey_create_commit(
        &self,
        #[wasm_bindgen(js_name = requestId)] request_id: String,
    ) -> Promise {
        self.call(move |mut s| async move {
            let r = s.passkey_create_commit(&request_id).await;
            (s, r)
        })
    }

    /// Drops what `passkeyCreatePrepare` kept under `requestId` (the request ended uncommitted).
    #[wasm_bindgen(js_name = passkeyCreateDiscard)]
    pub fn passkey_create_discard(
        &self,
        #[wasm_bindgen(js_name = requestId)] request_id: String,
    ) -> Result<(), JsError> {
        self.read(|s| {
            s.passkey_create_discard(&request_id);
            Ok(())
        })
    }

    /// The passkeys that may answer `navigator.credentials.get` for the caller (no secret): JSON
    /// `{rp_id, uv_required, candidates: [{vault_id, item_id, credential_id, user_name,
    /// user_display_name, title, sensitive}]}` (`allowCredentials` honoured). Errors: the RP ID / URL /
    /// options codes of the preflight.
    #[wasm_bindgen(js_name = passkeyGetCandidates)]
    pub fn passkey_get_candidates(
        &self,
        #[wasm_bindgen(js_name = optionsJson)] options_json: String,
        #[wasm_bindgen(js_name = frameUrl)] frame_url: String,
        #[wasm_bindgen(js_name = topUrl)] top_url: Option<String>,
        #[wasm_bindgen(js_name = ancestorOrigins)] ancestor_origins: Vec<String>,
    ) -> Result<String, JsError> {
        let frame = Frame {
            url: &frame_url,
            top: top_url.as_deref(),
            ancestors: &ancestor_origins,
        };
        self.read(|s| s.passkey_candidates(&options_json, frame))
    }

    /// `navigator.credentials.get` with one candidate: JSON `AuthenticationResponseJSON`. The `mp` is
    /// required (C2) and UV = 1 after it; signs with exactly the picked login's passkey (review P4C-5). Errors:
    /// `no_match`, `uv_required`, `invalid_credentials`,
    /// `reauth_locked`, `passkey_inconsistent`, `passkey_bad_key`, the RP ID / URL / options codes.
    #[allow(clippy::too_many_arguments)]
    #[wasm_bindgen(js_name = passkeyGet)]
    pub fn passkey_get(
        &self,
        #[wasm_bindgen(js_name = optionsJson)] options_json: String,
        #[wasm_bindgen(js_name = vaultId)] vault_id: String,
        #[wasm_bindgen(js_name = itemId)] item_id: String,
        #[wasm_bindgen(js_name = credentialId)] credential_id: String,
        #[wasm_bindgen(js_name = frameUrl)] frame_url: String,
        #[wasm_bindgen(js_name = topUrl)] top_url: Option<String>,
        #[wasm_bindgen(js_name = ancestorOrigins)] ancestor_origins: Vec<String>,
        #[wasm_bindgen(unchecked_param_type = "Uint8Array | null")] mp: Option<Uint8Array>,
    ) -> Result<String, JsError> {
        let mp = take_opt(mp).map_err(js_err)?;
        let frame = Frame {
            url: &frame_url,
            top: top_url.as_deref(),
            ancestors: &ancestor_origins,
        };
        self.read(|s| {
            let (v, i) = ids(&vault_id, &item_id)?;
            let cred = decode_b64url(&credential_id).map_err(|_| "bad_credential_id")?;
            s.passkey_get(&options_json, v, i, &cred, frame, mp)
        })
    }

    /// Records the use of the passkey the last successful `passkeyGet` signed with (AP-D3,
    /// data-model §21.2): `last_used_at` = today (UTC), written at most once per passkey per day as
    /// an ordinary item write. Call it after the credential went back to the page; a failure doesn't
    /// affect the sign-in. Resolves to whether a write was made (`false`: nothing pending or already
    /// recorded today). Errors: `transport`, api codes.
    #[wasm_bindgen(js_name = passkeyRecordUse, unchecked_return_type = "Promise<boolean>")]
    pub fn passkey_record_use(&self) -> Promise {
        self.call(move |mut s| async move {
            let r = s.passkey_record_use().await;
            (s, r)
        })
    }
}
