//! The extension's passkey provider (PLAN §4 "Passkeys (D5b)", TM-R26): every check and the
//! authenticator are `pvault_core::passkey`'s; this module picks the items and enforces who may use
//! them. JS passes the browser-reported URL of the calling frame and of the tab's top page, never page
//! data, and the `MP` when the owner typed it in the extension's confirm window.
//!
//! - **User verification on every use** (TM-R26 "user verification prompt per use", review P4C
//!   concern C1, owner decision C2): every create and every assertion checks the `MP` in the same
//!   call (the extension's passkey window asks for it every time); UV = 1 only after it, and without
//!   it there is no create and no assertion (`uv_required`), whatever the RP's `userVerification`. A
//!   wrong `MP` counts against the same three tries as `reauthenticate` (P4B-6).
//! - **Where a new passkey goes** (owner to confirm, data-model.md implementation feedback): into the
//!   login that already holds a passkey of the same RP ID and user handle (WebAuthn's "same account",
//!   `Client::passkey_account`), added next to it (the older credential is kept, never overwritten:
//!   the RP may still know it); otherwise a new login titled with the RP ID, `username` = `user.name`,
//!   one `host` URL entry for the calling frame's origin (D7), in the given vault or the only writable
//!   one (review P4B-5). The storing, D24 and eligibility rules are `pvault_core::client`'s passkey
//!   operations (shared with iOS and Android); this module adds the extension's parts: the RP ID
//!   check against the calling frame, `clientDataJSON` from browser data, and UV by `MP`.
//! - **Sensitive items (D24)** are covered by the same `MP` check (it also counts as the re-auth).
//! - Archived, trashed and newer-reader items are never offered (data-model.md §3.1); a login whose
//!   `passkeys` / `passkey_secrets` sets differ is unusable (`passkey_inconsistent`, §2.4).
//! - **The calling frame's chain** (review P4C-6): `ancestors` are the frame's ancestor origins
//!   (Chromium `location.ancestorOrigins`, nearest first); `crossOrigin` is true when any of them
//!   isn't same-origin with the frame (`Caller::from_frame_chain`).
//! - **Create = prepare + commit** (review P4C-4): `passkey_create_prepare` checks, makes the key
//!   and builds the item edit under the extension's request id without writing anything; the worker
//!   re-checks that the page's request is still open and only then calls `passkey_create_commit`.
//!   Both are idempotent per request id (a double confirm makes one credential).
//! - **The owner's pick decides** (review P4C-5): `passkey_get` signs with exactly the chosen login's
//!   passkey (`Client::passkey_assert_from`), also when another login holds the same credential id.
//! - A new login is titled with the RP ID, not the page's `rp.name` (review P4C-2 concern C2: a page
//!   could title its login "PayPal"); `user.name` stays the username, it is the RP's account name.

use pvault_core::client::{PasskeyCreate, PasskeyEntry, PasskeyPrepared, PasskeyTarget, Transport};
use pvault_core::encoding::{ItemId, VaultId, encode_b64url};
use pvault_core::passkey::{
    self, COSE_ES256, Caller, Ceremony, CreateOptions, GetOptions, client_data_hash,
    client_data_json,
};
use pvault_core::secret::SecretString;

use super::{REAUTH_TRIES, Session, ce};
use crate::Code;
use crate::client::view;

/// The calling frame as the browser reported it: its URL, the tab's top URL (`None` for the top
/// page) and the ancestor origins (nearest first, review P4C-6).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Frame<'a> {
    pub(crate) url: &'a str,
    pub(crate) top: Option<&'a str>,
    pub(crate) ancestors: &'a [String],
}

impl<'a> Frame<'a> {
    /// A frame with no ancestors beyond the top page (tests; the top page itself).
    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(crate) fn of(url: &'a str, top: Option<&'a str>) -> Self {
        Self {
            url,
            top,
            ancestors: &[],
        }
    }

    fn caller(&self) -> Result<Caller, Code> {
        let a: Vec<&str> = self.ancestors.iter().map(String::as_str).collect();
        Caller::from_frame_chain(self.url, self.top, &a).map_err(|e| e.code())
    }
}

/// Most prepared or committed creates kept per session (one per open request in practice).
const MAX_PENDING_CREATES: usize = 8;

/// A create under one request id (review P4C-4).
pub(crate) enum CreateState {
    /// Made and checked, not written: the passkey, the `clientDataJSON` and `credProps`.
    Prepared(Box<PasskeyPrepared>, String, bool),
    /// Written: the result JSON (answered again for a repeated commit).
    Committed(String),
}

impl<T: Transport> Session<T> {
    /// Checks the `MP` like [`reauthenticate`](Session::reauthenticate) (Argon2id with this unlock's
    /// record, the result compared with the session's `KEK`), with the same failure counter, but grants
    /// nothing beyond the call it is part of.
    fn verify_mp(&mut self, mp: SecretString) -> Result<(), Code> {
        if self.reauth_failures >= REAUTH_TRIES {
            return Err("reauth_locked");
        }
        if !self.mp_matches(mp)? {
            self.reauth_failures += 1;
            return Err(if self.reauth_failures >= REAUTH_TRIES {
                "reauth_locked"
            } else {
                "invalid_credentials"
            });
        }
        self.reauth_failures = 0;
        Ok(())
    }

    /// User verification for this call (C2): the `MP` must be given and right; `uv_required` without
    /// one. Then UV = 1, and the check also counts as the D24 re-auth for a sensitive login.
    fn verify_user(&mut self, mp: Option<SecretString>) -> Result<(), Code> {
        match mp {
            Some(mp) => self.verify_mp(mp),
            None => Err("uv_required"),
        }
    }

    /// What the confirm window shows before a `create` (no secret): `{rp_id, rp_name, user_name,
    /// user_display_name, uv_required, excluded, target}`, `target` = `{action: "add", vault_id,
    /// item_id, title, sensitive}` (an existing login of this account, see the module docs) or
    /// `{action: "new", vaults: null | [{vault_id, name}]}` (`vaults` when the owner must pick one).
    /// Errors: the `passkey_*` codes of the checks (the extension then falls back to the browser),
    /// `no_writable_vault`.
    pub(crate) fn passkey_create_preflight(
        &self,
        options_json: &str,
        frame: Frame<'_>,
    ) -> Result<String, Code> {
        let c = frame.caller()?;
        let o = CreateOptions::parse(options_json, &c).map_err(|e| e.code())?;
        let target = match self
            .client
            .passkey_account(&o.rp_id, &o.user_handle)
            .map_err(ce)?
        {
            Some(e) => serde_json::json!({
                "action": "add",
                "vault_id": e.vault_id.to_b64url(),
                "item_id": e.item_id.to_b64url(),
                "title": e.title,
                "sensitive": e.sensitive,
            }),
            None => {
                let vaults = match self.client.passkey_vault(None).map_err(ce) {
                    Ok(_) => serde_json::Value::Null,
                    Err("vault_choice_required") => {
                        serde_json::from_str(&self.writable_vaults()?).map_err(|_| "bad_json")?
                    }
                    Err(e) => return Err(e),
                };
                serde_json::json!({"action": "new", "vaults": vaults})
            }
        };
        Ok(view::to_json(&serde_json::json!({
            "rp_id": o.rp_id,
            "rp_name": o.rp_name,
            "user_name": o.user_name,
            "user_display_name": o.user_display_name,
            "uv_required": o.user_verification.required(),
            "excluded": self.client.passkey_excluded(&o.rp_id, &o.exclude).map_err(ce)?,
            "target": target,
        })))
    }

    /// `navigator.credentials.create`, first half: checks (RP ID, https, options) again, refuses an
    /// excluded credential (`passkey_excluded`), checks the `MP` ([`verify_user`](Self::verify_user)),
    /// builds `clientDataJSON` from the caller and prepares the passkey with the core's
    /// `Client::passkey_create_prepare` into the login the preflight named or a new one (`vault_id`:
    /// the owner's pick when there is more than one writable vault). Nothing is written; kept under
    /// `request_id` for [`passkey_create_commit`](Self::passkey_create_commit). A request id that
    /// is already prepared or committed is left as it is (no second credential, no MP check).
    pub(crate) fn passkey_create_prepare(
        &mut self,
        options_json: &str,
        frame: Frame<'_>,
        mp: Option<SecretString>,
        vault_id: Option<VaultId>,
        request_id: &str,
    ) -> Result<(), Code> {
        if self.passkey_creates.iter().any(|(id, _)| id == request_id) {
            return Ok(());
        }
        let c = frame.caller()?;
        let o = CreateOptions::parse(options_json, &c).map_err(|e| e.code())?;
        if self
            .client
            .passkey_excluded(&o.rp_id, &o.exclude)
            .map_err(ce)?
        {
            return Err("passkey_excluded");
        }
        let account = self
            .client
            .passkey_account(&o.rp_id, &o.user_handle)
            .map_err(ce)?;
        self.verify_user(mp)?;
        let cdj = client_data_json(Ceremony::Create, &o.challenge, &c);
        let hash = client_data_hash(&cdj);
        let login_url = format!("{}/", c.origin);
        let prepared = self
            .client
            .passkey_create_prepare(PasskeyCreate {
                rp_id: &o.rp_id,
                user_handle: &o.user_handle,
                user_name: &o.user_name,
                display_name: Some(&o.user_display_name),
                client_data_hash: &hash,
                // CreateOptions::parse already checked that ES256 is allowed.
                algs: &[COSE_ES256],
                exclude: &o.exclude,
                target: account.map_or(PasskeyTarget::NewLogin(vault_id), |e| {
                    PasskeyTarget::Item(e.vault_id, e.item_id)
                }),
                uv: true,
                reauth: true,
                login_url: Some(&login_url),
                // The RP ID, not `rp.name` (concern C2).
                title: None,
            })
            .map_err(ce)?;
        if self.passkey_creates.len() >= MAX_PENDING_CREATES {
            self.passkey_creates.remove(0);
        }
        self.passkey_creates.push((
            request_id.to_owned(),
            CreateState::Prepared(Box::new(prepared), cdj, o.cred_props),
        ));
        Ok(())
    }

    /// `navigator.credentials.create`, second half: commits the passkey prepared under
    /// `request_id` (`no_request` when there is none) and returns `{credential:
    /// RegistrationResponseJSON, vault_id, item_id}`. A repeated commit answers the same JSON. On an
    /// error the prepared passkey is gone (prepare again).
    pub(crate) async fn passkey_create_commit(&mut self, request_id: &str) -> Result<String, Code> {
        let i = self
            .passkey_creates
            .iter()
            .position(|(id, _)| id == request_id)
            .ok_or("no_request")?;
        let (id, state) = self.passkey_creates.remove(i);
        let (prepared, cdj, cred_props) = match state {
            CreateState::Committed(json) => {
                let out = json.clone();
                self.passkey_creates
                    .push((id, CreateState::Committed(json)));
                return Ok(out);
            }
            CreateState::Prepared(p, cdj, cp) => (p, cdj, cp),
        };
        let created = self
            .client
            .passkey_create_commit(*prepared)
            .await
            .map_err(ce)?;
        let credential: serde_json::Value =
            serde_json::from_str(&passkey::registration_response_json(
                &cdj,
                &created.credential_id,
                &created.attestation_object,
                &created.authenticator_data,
                &created.public_key_spki,
                cred_props,
            ))
            .map_err(|_| "bad_json")?;
        let out = view::to_json(&serde_json::json!({
            "credential": credential,
            "vault_id": created.vault_id.to_b64url(),
            "item_id": created.item_id.to_b64url(),
        }));
        self.passkey_creates
            .push((id, CreateState::Committed(out.clone())));
        Ok(out)
    }

    /// Drops whatever is kept under `request_id` (the request ended without a commit).
    pub(crate) fn passkey_create_discard(&mut self, request_id: &str) {
        self.passkey_creates.retain(|(id, _)| id != request_id);
    }

    /// Prepare + commit in one call (the binding tests).
    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(crate) async fn passkey_create(
        &mut self,
        options_json: &str,
        frame_url: &str,
        top_url: Option<&str>,
        mp: Option<SecretString>,
        vault_id: Option<VaultId>,
    ) -> Result<String, Code> {
        let id = "test-request";
        self.passkey_create_discard(id);
        self.passkey_create_prepare(
            options_json,
            Frame::of(frame_url, top_url),
            mp,
            vault_id,
            id,
        )?;
        let r = self.passkey_create_commit(id).await;
        self.passkey_create_discard(id);
        r
    }

    /// The core's passkeys for these options: RP ID, and `allowCredentials` when not empty.
    fn passkey_candidates_of(&self, o: &GetOptions) -> Result<Vec<PasskeyEntry>, Code> {
        let mut v = self.client.passkey_refs(&o.rp_id).map_err(ce)?;
        v.retain(|e| o.accepts(&e.reference));
        Ok(v)
    }

    /// The passkeys that may answer a `get` (no secret): `{rp_id, uv_required, candidates: [{vault_id,
    /// item_id, credential_id, user_name, user_display_name, title, sensitive}]}`: logins offered for
    /// passkeys, with a passkey of this RP ID listed in `allowCredentials` (any, when empty).
    pub(crate) fn passkey_candidates(
        &self,
        options_json: &str,
        frame: Frame<'_>,
    ) -> Result<String, Code> {
        let c = frame.caller()?;
        let o = GetOptions::parse(options_json, &c).map_err(|e| e.code())?;
        let out: Vec<serde_json::Value> = self
            .passkey_candidates_of(&o)?
            .into_iter()
            .map(|e| {
                serde_json::json!({
                    "vault_id": e.vault_id.to_b64url(),
                    "item_id": e.item_id.to_b64url(),
                    "credential_id": encode_b64url(&e.reference.credential_id),
                    "user_name": e.reference.user_name,
                    "user_display_name": e.reference.user_display_name,
                    "title": e.title,
                    "sensitive": e.sensitive,
                })
            })
            .collect();
        Ok(view::to_json(&serde_json::json!({
            "rp_id": o.rp_id,
            "uv_required": o.user_verification.required(),
            "candidates": out,
        })))
    }

    /// `navigator.credentials.get` with the passkey `credential_id` of `(vault_id, item_id)`, which
    /// must be one of [`passkey_candidates`](Self::passkey_candidates) for these options and caller
    /// (`no_match`). Checks the `MP` ([`verify_user`](Self::verify_user)), builds `clientDataJSON` from the caller, signs with the core's
    /// `Client::passkey_assert`. Returns `AuthenticationResponseJSON`. Nothing is written (sign count
    /// 0, data-model.md §2.4).
    pub(crate) fn passkey_get(
        &mut self,
        options_json: &str,
        vault_id: VaultId,
        item_id: ItemId,
        credential_id: &[u8],
        frame: Frame<'_>,
        mp: Option<SecretString>,
    ) -> Result<String, Code> {
        let c = frame.caller()?;
        let o = GetOptions::parse(options_json, &c).map_err(|e| e.code())?;
        // One of the candidates for these options and this caller, else `no_match`.
        self.passkey_candidates_of(&o)?
            .into_iter()
            .find(|e| {
                e.vault_id == vault_id
                    && e.item_id == item_id
                    && e.reference.credential_id == credential_id
            })
            .ok_or("no_match")?;
        self.verify_user(mp)?;
        let cdj = client_data_json(Ceremony::Get, &o.challenge, &c);
        // Exactly the picked login's key (review P4C-5).
        let a = self
            .client
            .passkey_assert_from(
                Some((vault_id, item_id)),
                &o.rp_id,
                credential_id,
                &o.allow,
                &client_data_hash(&cdj),
                true,
                true,
            )
            .map_err(ce)?;
        self.passkey_used = Some((vault_id, item_id, credential_id.to_vec()));
        Ok(passkey::assertion_response_json(&cdj, &a.assertion))
    }

    /// After a successful [`passkey_get`](Self::passkey_get) (AP-D3, data-model §21.2): records the
    /// use of that passkey (`Client::passkey_record_use`: `last_used_at` = today's UTC day, at most
    /// one write per passkey per day). Only the passkey that last signed is recorded, once; `false`
    /// when there was none or no write was due. The sign-in itself never depends on this call.
    pub(crate) async fn passkey_record_use(&mut self) -> Result<bool, Code> {
        let Some((v, i, cred)) = self.passkey_used.take() else {
            return Ok(false);
        };
        Ok(self
            .client
            .passkey_record_use(v, i, &cred)
            .await
            .map_err(ce)?
            .is_some())
    }
}
