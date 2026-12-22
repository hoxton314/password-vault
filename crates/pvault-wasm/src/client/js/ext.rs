//! The `wasm-bindgen` classes of the extension's client: [`Enrolment`] and [`VaultSession`] (feature
//! `extension`, in the defaults). The web viewer's build leaves this module out, so its WASM has no
//! write-capable class (D38). Glue only: every call converts its arguments and runs
//! [`super::super::session`].

use std::future::Future;

use js_sys::{Function, Promise, Uint8Array};
use pvault_core::encoding::VaultId;
use wasm_bindgen::prelude::*;

use super::super::session::{Enrolling, Session, decode_state, strip_legacy_key};
use super::{
    JsTransport, Shared, State, acquire, config, device_key, ids, promise, reject, release, shared,
    take_secret, wake_all,
};
use crate::{Code, js_err};

// `VaultSession`'s passkey methods (PLAN §4 "Passkeys (D5b)", TM-R26).
#[path = "passkey.rs"]
mod passkey;
// `VaultSession`'s rotation queue and health methods (Phase 6, docs/PHASE6-IPC.md §5).
#[path = "rotation.rs"]
mod rotation;
// `VaultSession`'s paste methods (D72, paste.md §8.6).
#[path = "pastes.rs"]
mod pastes;

// --- Enrolment ------------------------------------------------------------------------------------

/// An enrolment of this extension as a device (api.md §4.4) between `begin` and `finish`.
#[wasm_bindgen]
pub struct Enrolment {
    slot: Shared<Enrolling<JsTransport>>,
    fingerprint: String,
    ceremony: String,
    approval: Option<String>,
}

#[wasm_bindgen]
impl Enrolment {
    /// Pre-login, Argon2id, `enrol/begin` as platform `extension` registering `deviceKey`, a fresh
    /// non-extractable WebCrypto key (crypto §8.1). `mp` is zeroed before this returns.
    /// `previousDeviceState`: this browser's stored state when it enrols again (after unlock answered
    /// `reenrol_required`); its remembered KDF record, account and HWMs carry over (review P4B-1).
    /// `null` only after "forget this server". Errors: `not_utf8`, `bad_device_state`,
    /// `bad_device_key`, the pre-login/KDF codes (`kdf_below_floor`, `kdf_downgraded`,
    /// `account_id_changed`, …), `invalid_credentials`, `transport`, any api.md §1.7 code.
    #[wasm_bindgen(unchecked_return_type = "Promise<Enrolment>")]
    pub fn begin(
        #[wasm_bindgen(unchecked_param_type = "SendFn")] send: Function,
        #[wasm_bindgen(js_name = clientHeader)] client_header: String,
        username: String,
        mp: &Uint8Array,
        #[wasm_bindgen(js_name = deviceName)] device_name: String,
        #[wasm_bindgen(
            js_name = previousDeviceState,
            unchecked_param_type = "Uint8Array | null"
        )]
        previous_device_state: Option<Vec<u8>>,
        #[wasm_bindgen(js_name = deviceKey, unchecked_param_type = "DeviceKey")]
        device_key_v: JsValue,
    ) -> Promise {
        let mp = match take_secret(mp) {
            Ok(m) => m,
            Err(c) => return reject(c),
        };
        let signer = match device_key(&device_key_v) {
            Ok(s) => s,
            Err(c) => return reject(c),
        };
        let previous = match previous_device_state.as_deref().map(decode_state) {
            None => None,
            Some(Ok(s)) => Some(s),
            Some(Err(c)) => return reject(c),
        };
        promise(async move {
            let e = Enrolling::begin(
                JsTransport { send },
                config(client_header),
                &username,
                mp,
                &device_name,
                previous,
                signer,
            )
            .await?;
            Ok(Enrolment {
                fingerprint: e.fingerprint().to_owned(),
                ceremony: e.ceremony_json(),
                approval: e.approval_json(),
                slot: shared(e),
            })
        })
    }

    /// This device's key fingerprint as the server bound it (`"1a2b 3c4d 5e6f 7a8b"`).
    pub fn fingerprint(&self) -> String {
        self.fingerprint.clone()
    }

    /// The assertion ceremony: `{ceremony_id, kind, options, expires_at}`; pass `options` (WebAuthn
    /// `toJSON` form) to `PublicKeyCredential.parseRequestOptionsFromJSON`.
    #[wasm_bindgen(js_name = ceremonyJson)]
    pub fn ceremony_json(&self) -> String {
        self.ceremony.clone()
    }

    /// Posts the assertion (`credential.toJSON()` as a string), finishes the enrolment and runs the first
    /// sync. Usable once. Errors: `bad_credential_json`, `webauthn_failed`, `ceremony_expired`,
    /// `transport`, verification codes, `enrolment_used`.
    #[wasm_bindgen(unchecked_return_type = "Promise<VaultSession>")]
    pub fn finish(
        &self,
        #[wasm_bindgen(js_name = credentialJson)] credential_json: String,
    ) -> Promise {
        let slot = self.slot.clone();
        promise(async move {
            let e = acquire(&slot, "enrolment_used").await?;
            release(&slot, None);
            let s = e.finish(&credential_json).await?;
            Ok(VaultSession::wrap(s))
        })
    }

    /// A keyless account's approval (crypto §26.4): `{approval_id, code, expires_at, fingerprint}` JSON, or
    /// `undefined` on a keyed account (use `ceremonyJson` then). Show `code` in the extension only;
    /// the owner types it on an enrolled native device.
    #[wasm_bindgen(js_name = approvalJson)]
    pub fn approval_json(&self) -> Option<String> {
        self.approval.clone()
    }

    /// The approval's state: `waiting`, `approved`, `denied`, `expired`, `used` (poll every 2 s).
    #[wasm_bindgen(js_name = approvalState, unchecked_return_type = "Promise<string>")]
    pub fn approval_state(&self) -> Promise {
        let slot = self.slot.clone();
        promise(async move {
            let e = acquire(&slot, "enrolment_used").await?;
            let r = e.approval_state().await;
            release(&slot, Some(e));
            r.map(JsValue::from)
        })
    }

    /// Finishes an approved keyless enrolment and runs the first sync. Usable once. Errors:
    /// `no_approval`, `approval_required`, `transport`, verification codes, `enrolment_used`.
    #[wasm_bindgen(js_name = finishApproved, unchecked_return_type = "Promise<VaultSession>")]
    pub fn finish_approved(&self) -> Promise {
        let slot = self.slot.clone();
        promise(async move {
            let e = acquire(&slot, "enrolment_used").await?;
            release(&slot, None);
            let s = e.finish_approved().await?;
            Ok(VaultSession::wrap(s))
        })
    }
}

// --- VaultSession ---------------------------------------------------------------------------------

/// An unlocked vault: keys, session and decrypted overviews stay in WASM. Values reach JS only from
/// `fillValues`, `manualFillValues`, `copyValue` and `totp`.
#[wasm_bindgen]
pub struct VaultSession {
    slot: Shared<Session<JsTransport>>,
}

impl VaultSession {
    fn wrap(s: Session<JsTransport>) -> Self {
        Self { slot: shared(s) }
    }

    /// Runs a synchronous read on the session.
    fn read<R>(
        &self,
        f: impl FnOnce(&mut Session<JsTransport>) -> Result<R, Code>,
    ) -> Result<R, JsError> {
        crate::client::js::read_slot(&self.slot, f).map_err(js_err)
    }

    /// Runs an async call on the session (one at a time).
    fn call<F, Fut, V>(&self, f: F) -> Promise
    where
        F: FnOnce(Box<Session<JsTransport>>) -> Fut + 'static,
        Fut: Future<Output = (Box<Session<JsTransport>>, Result<V, Code>)> + 'static,
        V: Into<JsValue> + 'static,
    {
        let slot = self.slot.clone();
        promise(async move {
            let s = acquire(&slot, "locked").await?;
            let (s, r) = f(s).await;
            if slot.borrow().drop_on_release {
                // `lock()` came meanwhile: the slot is dropped now, then the server session ends.
                release(&slot, None);
                wake_all(&slot);
                s.lock().await;
                return Err("locked");
            }
            release(&slot, Some(s));
            r
        })
    }
}

#[wasm_bindgen]
impl VaultSession {
    /// Pre-login (checked against the remembered record), Argon2id, `MP` login signed by `deviceKey`
    /// (the WebCrypto key from IndexedDB), sync. `mp` is zeroed before this returns. Errors:
    /// `bad_device_state`, `state_newer_version`, `not_utf8`, `bad_device_key`, `reenrol_required`
    /// (a state from before the WebCrypto key, or `deviceKey` isn't the registered key: say "set up this
    /// browser again", passing this state to `Enrolment.begin`), `invalid_credentials` (wrong `MP`),
    /// `kdf_changed_mp_refused` (the record changed and the server refused the `MP`: it was probably
    /// changed on another device, type the new one), `signer_failed` (the key didn't sign), `account_id_changed`, `kdf_downgraded`, `kdf_mismatch`, `device_revoked`,
    /// `native_app_required`, `transport`, other KDF and verification codes (review P4B-1).
    #[wasm_bindgen(unchecked_return_type = "Promise<VaultSession>")]
    pub fn unlock(
        #[wasm_bindgen(unchecked_param_type = "SendFn")] send: Function,
        #[wasm_bindgen(js_name = clientHeader)] client_header: String,
        #[wasm_bindgen(js_name = deviceState, unchecked_param_type = "Uint8Array")]
        device_state: &[u8],
        mp: &Uint8Array,
        #[wasm_bindgen(js_name = deviceKey, unchecked_param_type = "DeviceKey")]
        device_key_v: JsValue,
    ) -> Promise {
        let mp = match take_secret(mp) {
            Ok(m) => m,
            Err(c) => return reject(c),
        };
        let state = match decode_state(device_state) {
            Ok(s) => s,
            Err(c) => return reject(c),
        };
        let signer = match device_key(&device_key_v) {
            Ok(s) => s,
            Err(c) => return reject(c),
        };
        promise(async move {
            let s = Session::unlock(
                JsTransport { send },
                config(client_header),
                state,
                signer,
                mp,
            )
            .await?;
            Ok(VaultSession::wrap(s))
        })
    }

    /// Review D65B-4: `deviceState` without its `KEK`-wrapped seed when it is the old kind (from before
    /// the WebCrypto key; unlock answers `reenrol_required` for it), else `undefined`. What a later
    /// re-enrolment carries over (remembered record, HWMs, account id, event cursor) stays. Errors:
    /// `bad_device_state`, `state_newer_version`.
    #[wasm_bindgen(js_name = stripLegacyDeviceKey)]
    pub fn strip_legacy_device_key(
        #[wasm_bindgen(js_name = deviceState)] device_state: &[u8],
    ) -> Result<Option<Vec<u8>>, JsError> {
        strip_legacy_key(device_state).map_err(js_err)
    }

    /// The device state to persist (`chrome.storage.local`) after unlock, enrolment, sync and writes.
    #[wasm_bindgen(js_name = deviceState)]
    pub fn device_state(&self) -> Result<Vec<u8>, JsError> {
        self.read(|s| Ok(s.device_state()))
    }

    /// The account's username.
    pub fn username(&self) -> Result<String, JsError> {
        self.read(|s| Ok(s.username().to_owned()))
    }

    /// Sync and verify. Resolves to the report JSON: `{account_seq, chain_events: [{kind, …}],
    /// account_events: [{id, ts, kind}], recovery: null | {state, started_at, not_before, claim_until},
    /// account_state, kdf_changed}`. A verification error (`rollback`, `fork`, …): lock and alert.
    #[wasm_bindgen(unchecked_return_type = "Promise<string>")]
    pub fn sync(&self) -> Promise {
        self.call(|mut s| async move {
            let r = s.sync().await;
            (s, r)
        })
    }

    /// The open delayed actions (api.md §19.2) as a JSON array, for read-only banners: the
    /// extension never cancels (crypto §26.2). `keyless_not_allowed` in a build without keyless
    /// mode (`compiledPolicyJson().allow_keyless` false; no request is made).
    #[wasm_bindgen(unchecked_return_type = "Promise<string>")]
    pub fn actions(&self) -> Promise {
        self.call(|mut s| async move {
            let r = s.actions_json().await;
            (s, r)
        })
    }

    /// The ended delayed actions worth a notice (D89: cancelled because a key was added, expired
    /// because this device was being removed) as a JSON array, read-only; the core decides which.
    /// `keyless_not_allowed` in a build without keyless mode (no request is made).
    #[wasm_bindgen(js_name = actionNotices, unchecked_return_type = "Promise<string>")]
    pub fn action_notices(&self) -> Promise {
        self.call(|mut s| async move {
            let r = s.action_notices_json().await;
            (s, r)
        })
    }

    /// The class of the last failed `sync` (`undefined` after a good one): `"verification"` (lock
    /// and alert), `"session"` (the session or device is gone: lock), `"other"` (network, server:
    /// try again later). For a sync the extension didn't ask for (a socket nudge).
    #[wasm_bindgen(js_name = lastSyncFailure)]
    pub fn last_sync_failure(&self) -> Result<Option<String>, JsError> {
        self.read(|s| Ok(s.last_sync_failure().map(str::to_owned)))
    }

    /// The account head this browser verified first as a **fresh device** (crypto §5.3, D105 (h)):
    /// JSON `{seq, created_at_ms, writer_device_id, user_key_epoch}` for the "This browser is
    /// ready" screen (the user is the only check that the server didn't serve an old state; name
    /// the writer from the device list). `undefined` for a session from an unlock, or from a
    /// re-enrolment in the same profile (its remembered state was carried over and checked).
    #[wasm_bindgen(js_name = firstVerifiedHead)]
    pub fn first_verified_head(&self) -> Result<Option<String>, JsError> {
        self.read(|s| Ok(s.first_verified_head_json()))
    }

    /// Refreshes the session token when it expires within a minute (call it every minute).
    #[wasm_bindgen(js_name = ensureFresh, unchecked_return_type = "Promise<void>")]
    pub fn ensure_fresh(&self) -> Promise {
        self.call(|mut s| async move {
            let r = s.ensure_fresh().await.map(|()| JsValue::UNDEFINED);
            (s, r)
        })
    }

    /// Logins for the document `url` (the frame holding the field) in a tab whose top page is `topUrl`
    /// (`null` when `url` is the top page). JSON: `{matches: [Item], siblings: [Item], context_warning:
    /// null | "page_not_matchable" | "top_not_matchable"}`, Item = `{vault_id, item_id, title,
    /// username, tier (matches only), flags: {insecure_page, cross_origin_frame, copy_only,
    /// app_unpinned, non_unique_host, possibly_framed}, has_totp, sensitive, stored_host (siblings
    /// only), rotation: {in_progress, unconfirmed} (Phase 6)}`. Not a secret.
    #[wasm_bindgen(js_name = matchWeb)]
    pub fn match_web(
        &self,
        url: String,
        #[wasm_bindgen(js_name = topUrl)] top_url: Option<String>,
    ) -> Result<String, JsError> {
        self.read(|s| s.match_web(&url, top_url.as_deref()))
    }

    /// The account's theme (data-model §2.9): `"graphite"` (default), `"signal"` or `"kreatura"`, or `undefined`
    /// while it isn't known yet (before the first sync: keep the cached one). Not a secret; cache it
    /// in `storage.local` for the locked popup and read the cache back through `themeFromCache`.
    pub fn theme(&self) -> Result<Option<String>, JsError> {
        self.read(|s| s.theme())
    }

    /// Sets the account's theme: `"graphite"`, `"signal"` or `"kreatura"` (else `unknown_value`). Resolves to
    /// `true` when it changed, `false` when it already was that theme. Online only.
    #[wasm_bindgen(js_name = setTheme, unchecked_return_type = "Promise<boolean>")]
    pub fn set_theme(&self, theme: String) -> Promise {
        self.call(move |mut s| async move {
            let r = s.set_theme(&theme).await.map(JsValue::from_bool);
            (s, r)
        })
    }

    /// "Never here" (D115, form-fill §13.2): whether new logins on `url`'s exact host aren't offered
    /// for saving. `false` for anything that isn't a web page.
    #[wasm_bindgen(js_name = isNeverSave)]
    pub fn is_never_save(&self, url: String) -> Result<bool, JsError> {
        self.read(|s| Ok(s.is_never_save(&url)))
    }

    /// Puts `url`'s host on the "Never here" list (`on`) or takes it off. Resolves to `true` when it
    /// changed. Online only. Rejects with `bad_url` or `too_many`.
    #[wasm_bindgen(js_name = setNeverSave, unchecked_return_type = "Promise<boolean>")]
    pub fn set_never_save(&self, url: String, on: bool) -> Promise {
        self.call(move |mut s| async move {
            let r = s.set_never_save(&url, on).await.map(JsValue::from_bool);
            (s, r)
        })
    }

    /// Item icons (data-model §17). Whether a fill or save of `(vaultId, itemId)` on the tab's
    /// top-level page `pageUrl` could write the login's icon: https, the page host equals the host of
    /// one of its `web` entries, a writable vault, not trashed or archived, and no icon or one older
    /// than 30 days (a legacy 32×32 icon always counts as old). Check it before reading `_favicon`;
    /// `false` means don't read it. Never throws.
    #[wasm_bindgen(js_name = iconWanted)]
    pub fn icon_wanted(
        &self,
        #[wasm_bindgen(js_name = vaultId)] vault_id: String,
        #[wasm_bindgen(js_name = itemId)] item_id: String,
        #[wasm_bindgen(js_name = pageUrl)] page_url: String,
    ) -> bool {
        self.read(|s| {
            let (v, i) = ids(&vault_id, &item_id)?;
            Ok(s.icon_wanted(&v, &i, &page_url))
        })
        .unwrap_or(false)
    }

    /// Stores the favicon `png` (the bytes `_favicon` gave for `pageUrl`, untrusted) as the login's
    /// icon after a fill or save there. The core re-checks everything `iconWanted` checks, normalises
    /// the PNG (≤ 32 KiB, ≤ 128×128, PNG only, re-encoded to 64×64) and rate-limits writes (one per
    /// item per minute, 20 per 10 minutes). Resolves to `true` when written, `false` when nothing
    /// changed. Errors are codes only: `icon_*` (e.g. `icon_not_png`, `icon_host_mismatch`,
    /// `icon_rate_limited`), `read_only_item`, `unknown_item`, `bad_vault_id`, `bad_item_id`,
    /// `transport`, api codes. Log the code at most, never the page.
    #[wasm_bindgen(js_name = setItemIcon, unchecked_return_type = "Promise<boolean>")]
    pub fn set_item_icon(
        &self,
        #[wasm_bindgen(js_name = vaultId)] vault_id: String,
        #[wasm_bindgen(js_name = itemId)] item_id: String,
        #[wasm_bindgen(js_name = pageUrl)] page_url: String,
        png: Vec<u8>,
    ) -> Promise {
        let (v, i) = match ids(&vault_id, &item_id) {
            Ok(x) => x,
            Err(c) => return reject(c),
        };
        self.call(move |mut s| async move {
            let r = s
                .set_item_icon(&v, i, &page_url, &png)
                .await
                .map(JsValue::from_bool);
            (s, r)
        })
    }

    /// "Teach this field" (form-fill.md §10.5): stores that the field `anchorJson` (from `fieldAnchor`
    /// over the frame's record) is `kind` (`username`, `current_password`, `new_password`, `otp`,
    /// `ignore`) for this login on the frame `url`'s host. The item must match `url` (`topUrl`: the
    /// tab's top page when `url` is a frame). Resolves to `undefined`. Errors are codes only:
    /// `not_https`, `no_match`, `read_only_item`, `unknown_item`, `bad_anchor`, `too_many`,
    /// `rate_limited`, `bad_vault_id`, `bad_item_id`, `transport`, api codes.
    #[wasm_bindgen(js_name = addFieldCorrection, unchecked_return_type = "Promise<void>")]
    pub fn add_field_correction(
        &self,
        #[wasm_bindgen(js_name = vaultId)] vault_id: String,
        #[wasm_bindgen(js_name = itemId)] item_id: String,
        url: String,
        #[wasm_bindgen(js_name = topUrl)] top_url: Option<String>,
        #[wasm_bindgen(js_name = anchorJson)] anchor_json: String,
        kind: String,
    ) -> Promise {
        let (v, i) = match ids(&vault_id, &item_id) {
            Ok(x) => x,
            Err(c) => return reject(c),
        };
        self.call(move |mut s| async move {
            let r = s
                .add_field_correction(v, i, &url, top_url.as_deref(), &anchor_json, &kind)
                .await
                .map(|()| JsValue::UNDEFINED);
            (s, r)
        })
    }

    /// Removes one correction (the popup item view's Remove). Resolves to `true` when one was removed.
    #[wasm_bindgen(js_name = removeFieldCorrection, unchecked_return_type = "Promise<boolean>")]
    pub fn remove_field_correction(
        &self,
        #[wasm_bindgen(js_name = vaultId)] vault_id: String,
        #[wasm_bindgen(js_name = itemId)] item_id: String,
        #[wasm_bindgen(js_name = correctionId)] correction_id: String,
    ) -> Promise {
        let (v, i) = match ids(&vault_id, &item_id) {
            Ok(x) => x,
            Err(c) => return reject(c),
        };
        self.call(move |mut s| async move {
            let r = s
                .remove_field_correction(v, i, &correction_id)
                .await
                .map(JsValue::from_bool);
            (s, r)
        })
    }

    /// Removes the login's icon. Resolves to `true` when one was removed.
    #[wasm_bindgen(js_name = removeItemIcon, unchecked_return_type = "Promise<boolean>")]
    pub fn remove_item_icon(
        &self,
        #[wasm_bindgen(js_name = vaultId)] vault_id: String,
        #[wasm_bindgen(js_name = itemId)] item_id: String,
    ) -> Promise {
        let (v, i) = match ids(&vault_id, &item_id) {
            Ok(x) => x,
            Err(c) => return reject(c),
        };
        self.call(move |mut s| async move {
            let r = s.remove_item_icon(&v, i).await.map(JsValue::from_bool);
            (s, r)
        })
    }

    /// The login's icon for `ImageData`, or `undefined` (no icon, or stored bytes that fail the
    /// check: show the letter tile). Square 8-bit RGBA at the stored size, straight alpha: 64×64
    /// (16384 bytes), or 32×32 (4096 bytes) for a legacy icon written before 2026-11-19; the side
    /// is `sqrt(length / 4)`. Draw it at the tile's size in device pixels with smooth scaling. Cache it in memory by the
    /// row's `icon` key, never in storage. Lists and the item header only: never in the in-page UI,
    /// a prompt or a confirm sheet. Errors: `unknown_item`, `unknown_vault`, `bad_vault_id`,
    /// `bad_item_id`.
    #[wasm_bindgen(js_name = itemIcon)]
    pub fn item_icon(
        &self,
        #[wasm_bindgen(js_name = vaultId)] vault_id: String,
        #[wasm_bindgen(js_name = itemId)] item_id: String,
    ) -> Result<Option<Vec<u8>>, JsError> {
        self.read(|s| {
            let (v, i) = ids(&vault_id, &item_id)?;
            s.item_icon(&v, &i)
        })
    }

    /// The popup's list: JSON `[{vault_id, item_id, title, username, hosts, has_totp, sensitive,
    /// icon}]`; `icon` is the login's icon key (hex) or `null` (fetch pixels once per key with
    /// `itemIcon`).
    pub fn search(&self, query: String) -> Result<String, JsError> {
        self.read(|s| s.search(&query))
    }

    /// `{username, password}` (either may be `null`) for a fill into the document `url` in the tab
    /// `topUrl`. **A secret.** The matcher runs again for this item: errors `no_match`, `copy_only`,
    /// `not_fill_eligible`, `reauth_required` (sensitive item, D24). `allowSibling`: the popup's
    /// "Fill once" for a sibling after its confirm sheet, never the in-page picker. `which` (Phase 6):
    /// `"current"` (default) or `"candidate"` (the saved rotation candidate as `password`;
    /// `no_candidate` without one, `bad_which` for anything else).
    #[wasm_bindgen(js_name = fillValues, unchecked_return_type = "string")]
    pub fn fill_values(
        &self,
        #[wasm_bindgen(js_name = vaultId)] vault_id: String,
        #[wasm_bindgen(js_name = itemId)] item_id: String,
        url: String,
        #[wasm_bindgen(js_name = topUrl)] top_url: Option<String>,
        #[wasm_bindgen(js_name = allowSibling)] allow_sibling: Option<bool>,
        #[wasm_bindgen(unchecked_param_type = "\"current\" | \"candidate\" | null")] which: Option<
            String,
        >,
    ) -> Result<JsValue, JsError> {
        self.read(|s| {
            let (v, i) = ids(&vault_id, &item_id)?;
            s.fill_values_which(
                v,
                i,
                &url,
                top_url.as_deref(),
                allow_sibling == Some(true),
                which.as_deref(),
            )
            .map(|z| JsValue::from_str(&z))
        })
    }

    /// TM-R25 manual fill of a login the owner picked for a page it doesn't match (after the popup's
    /// warning): `{username, password}` like `fillValues`. **A secret.** No matcher check, but only into
    /// an https document `url` that is the top page (`topUrl` `null`) or a frame of the top page's own
    /// https origin. Errors: `manual_fill_not_allowed`, `not_fill_eligible`, `not_a_login`,
    /// `unknown_item`, `reauth_required` (concern C4).
    #[wasm_bindgen(js_name = manualFillValues, unchecked_return_type = "string")]
    pub fn manual_fill_values(
        &self,
        #[wasm_bindgen(js_name = vaultId)] vault_id: String,
        #[wasm_bindgen(js_name = itemId)] item_id: String,
        url: String,
        #[wasm_bindgen(js_name = topUrl)] top_url: Option<String>,
    ) -> Result<JsValue, JsError> {
        self.read(|s| {
            let (v, i) = ids(&vault_id, &item_id)?;
            s.manual_fill_values(v, i, &url, top_url.as_deref())
                .map(|z| JsValue::from_str(&z))
        })
    }

    /// One field of a login the user picked: `"username"`, `"password"` or `"totp"` (the current
    /// code). **A secret.** Errors: `bad_field`, `no_password`, `no_totp`, `not_a_login`,
    /// `reauth_required`.
    #[wasm_bindgen(js_name = copyValue, unchecked_return_type = "string")]
    pub fn copy_value(
        &self,
        #[wasm_bindgen(js_name = vaultId)] vault_id: String,
        #[wasm_bindgen(js_name = itemId)] item_id: String,
        #[wasm_bindgen(unchecked_param_type = "\"username\" | \"password\" | \"totp\"")]
        field: String,
    ) -> Result<JsValue, JsError> {
        self.read(|s| {
            let (v, i) = ids(&vault_id, &item_id)?;
            s.copy_value(v, i, &field).map(|z| JsValue::from_str(&z))
        })
    }

    /// The current TOTP code: JSON `{code, period, remaining_s}`. **The code is a secret.** Errors:
    /// `no_totp`, `reauth_required`.
    #[wasm_bindgen(unchecked_return_type = "string")]
    pub fn totp(
        &self,
        #[wasm_bindgen(js_name = vaultId)] vault_id: String,
        #[wasm_bindgen(js_name = itemId)] item_id: String,
    ) -> Result<JsValue, JsError> {
        self.read(|s| {
            let (v, i) = ids(&vault_id, &item_id)?;
            s.totp(v, i).map(|z| JsValue::from_str(&z))
        })
    }

    /// D24: the `MP` typed again before one use of the sensitive item `(vaultId, itemId)` (the next
    /// `fillValues` / `manualFillValues` / `copyValue("password" | "totp")` / `totp` /
    /// `updatePassword` of that item), valid for 60 s (review P4B-4). Runs Argon2id (about a second);
    /// `mp` is zeroed before this returns. Errors: `invalid_credentials`, `unknown_item`,
    /// `reauth_locked` (the third wrong `MP` in a row, and every call after it: lock the vault, a full
    /// unlock is needed, review P4B-6).
    pub fn reauthenticate(
        &self,
        #[wasm_bindgen(js_name = vaultId)] vault_id: String,
        #[wasm_bindgen(js_name = itemId)] item_id: String,
        mp: &Uint8Array,
    ) -> Result<(), JsError> {
        let mp = take_secret(mp).map_err(js_err)?;
        self.read(|s| {
            let (v, i) = ids(&vault_id, &item_id)?;
            s.reauthenticate(v, i, mp)
        })
    }

    /// What a submitted login means: JSON `{"action":"new"}`, `{"action":"same"}` or
    /// `{"action":"update", vault_id, item_id, sensitive}`. A sensitive login is never compared
    /// (review P4B-2): it is `update` with `sensitive: true` for any password; ask the owner, and
    /// `reauthenticate` before `updatePassword`. `password` is zeroed before this returns.
    #[wasm_bindgen(js_name = findForSave)]
    pub fn find_for_save(
        &self,
        url: String,
        username: String,
        password: &Uint8Array,
    ) -> Result<String, JsError> {
        let pw = take_secret(password).map_err(js_err)?;
        self.read(|s| s.find_for_save(&url, &username, &pw))
    }

    /// The identities a page may be filled from (form-fill.md §11.6, F3): JSON
    /// `[{vault_id, item_id, title, email?, city?, sensitive, kinds}]`, no secret values (a sensitive
    /// identity has no city or kinds). Errors: `not_https`.
    pub fn identities(
        &self,
        url: String,
        #[wasm_bindgen(js_name = topUrl)] top_url: Option<String>,
    ) -> Result<String, JsError> {
        self.read(|s| s.identities(&url, top_url.as_deref()))
    }

    /// One identity's fillable values for a fill into `url` (§11.4): JSON `{given_name, middle_name,
    /// family_name, emails, phones, line1, line2, city, region, postal_code, country, company,
    /// birth_date}`, never an ID number. **A secret.** A sensitive (D24) identity needs
    /// `reauthenticate` first. Errors: `not_https`, `unknown_item`, `reauth_required`.
    #[wasm_bindgen(js_name = identityValues, unchecked_return_type = "string")]
    pub fn identity_values(
        &self,
        #[wasm_bindgen(js_name = vaultId)] vault_id: String,
        #[wasm_bindgen(js_name = itemId)] item_id: String,
        url: String,
        #[wasm_bindgen(js_name = topUrl)] top_url: Option<String>,
    ) -> Result<JsValue, JsError> {
        self.read(|s| {
            let (v, i) = ids(&vault_id, &item_id)?;
            s.identity_values(v, i, &url, top_url.as_deref())
                .map(|z| JsValue::from_str(&z))
        })
    }

    /// One ID number (`national_id`, `passport_no`, `licence_no`; §11.3) for the field the owner
    /// pressed our icon on. Needs `reauthenticate` right before, **every time**. `""` when the identity
    /// has none. **A secret.** Errors: `not_https`, `bad_field`, `unknown_item`, `reauth_required`.
    #[wasm_bindgen(js_name = identityIdValue, unchecked_return_type = "string")]
    pub fn identity_id_value(
        &self,
        #[wasm_bindgen(js_name = vaultId)] vault_id: String,
        #[wasm_bindgen(js_name = itemId)] item_id: String,
        #[wasm_bindgen(
            unchecked_param_type = "\"national_id\" | \"passport_no\" | \"licence_no\""
        )]
        field: String,
        url: String,
        #[wasm_bindgen(js_name = topUrl)] top_url: Option<String>,
    ) -> Result<JsValue, JsError> {
        self.read(|s| {
            let (v, i) = ids(&vault_id, &item_id)?;
            s.identity_id_value(v, i, &field, &url, top_url.as_deref())
                .map(|z| JsValue::from_str(&z))
        })
    }

    /// What to offer for a submitted identity form (§11.7): the capture (`identityCapture`) in, JSON
    /// `{kind: "none"|"new"|"update", new_title, needs_country, update?: {vault_id, item_id, title,
    /// sensitive, changes: [{key, mode, old?, new}]}}` out (a sensitive identity's changes carry no old
    /// value). Errors: `malformed`, `too_large`.
    #[wasm_bindgen(js_name = identitySaveOffer)]
    pub fn identity_save_offer(
        &self,
        url: String,
        #[wasm_bindgen(js_name = capturedJson)] captured_json: String,
    ) -> Result<String, JsError> {
        self.read(|s| s.identity_save_offer(&url, &captured_json))
    }

    /// "Save address": a new identity from the capture, in `vaultId` or, when it is `null`, the only
    /// writable vault (as `saveLogin`). Resolves to JSON `{vault_id, item_id}`. Errors:
    /// `vault_choice_required`, `not_writable`, `no_writable_vault`, `bad_vault_id`, `no_address`,
    /// `bad_country`, `malformed`.
    #[wasm_bindgen(js_name = saveIdentity, unchecked_return_type = "Promise<string>")]
    pub fn save_identity(
        &self,
        #[wasm_bindgen(js_name = capturedJson)] captured_json: String,
        title: Option<String>,
        #[wasm_bindgen(js_name = vaultId)] vault_id: Option<String>,
    ) -> Promise {
        let vault_id = match vault_id.as_deref().map(VaultId::from_b64url) {
            None => None,
            Some(Ok(v)) => Some(v),
            Some(Err(_)) => return reject("bad_vault_id"),
        };
        self.call(move |mut s| async move {
            let r = s
                .save_identity(&captured_json, title.as_deref(), vault_id)
                .await;
            (s, r)
        })
    }

    /// "Update <identity>": writes the accepted change keys (`acceptedJson`, e.g. `["address",
    /// "phone"]`) of the capture into the identity. A sensitive identity needs `reauthenticate` first.
    /// Errors: `reauth_required`, `unknown_item`, `not_writable`, `bad_country`, `malformed`.
    #[wasm_bindgen(js_name = updateIdentity, unchecked_return_type = "Promise<void>")]
    pub fn update_identity(
        &self,
        #[wasm_bindgen(js_name = vaultId)] vault_id: String,
        #[wasm_bindgen(js_name = itemId)] item_id: String,
        #[wasm_bindgen(js_name = capturedJson)] captured_json: String,
        #[wasm_bindgen(js_name = acceptedJson)] accepted_json: String,
    ) -> Promise {
        let ids = match ids(&vault_id, &item_id) {
            Ok(i) => i,
            Err(c) => return reject(c),
        };
        let accepted: Vec<String> = match serde_json::from_str(&accepted_json) {
            Ok(a) => a,
            Err(_) => return reject("malformed"),
        };
        self.call(move |mut s| async move {
            let r = s
                .update_identity(ids.0, ids.1, &captured_json, &accepted)
                .await
                .map(|()| JsValue::UNDEFINED);
            (s, r)
        })
    }

    /// The custom form recipes offered on a page (form-fill.md §14.3, F5): JSON `[{vault_id, item_id,
    /// title, site?, field_count, sensitive}]`, the host's first, then the profiles; no values. Errors:
    /// `not_https`.
    pub fn recipes(
        &self,
        url: String,
        #[wasm_bindgen(js_name = topUrl)] top_url: Option<String>,
    ) -> Result<String, JsError> {
        self.read(|s| s.recipes(&url, top_url.as_deref()))
    }

    /// One recipe's rows with their values for `recipePlan` (§14.3): JSON `[{id, field, text?,
    /// identity?, skip?}]`. **A secret.** A sensitive (D24) recipe needs `reauthenticate` first.
    /// Errors: `not_https`, `unknown_item`, `origin_mismatch`, `reauth_required`.
    #[wasm_bindgen(js_name = recipeValues, unchecked_return_type = "string")]
    pub fn recipe_values(
        &self,
        #[wasm_bindgen(js_name = vaultId)] vault_id: String,
        #[wasm_bindgen(js_name = itemId)] item_id: String,
        url: String,
        #[wasm_bindgen(js_name = topUrl)] top_url: Option<String>,
    ) -> Result<JsValue, JsError> {
        self.read(|s| {
            let (v, i) = ids(&vault_id, &item_id)?;
            s.recipe_values(v, i, &url, top_url.as_deref())
                .map(|z| JsValue::from_str(&z))
        })
    }

    /// For each value of `formJson` (`{record, values: [{group, field, value}]}`) the saved item it
    /// equals (§14.2): JSON `[{vault_id, item_id, title, field} | null]`, in the same order. Errors:
    /// `not_https`, `malformed`, `too_large`.
    #[wasm_bindgen(js_name = recipeLinks)]
    pub fn recipe_links(
        &self,
        url: String,
        #[wasm_bindgen(js_name = topUrl)] top_url: Option<String>,
        #[wasm_bindgen(js_name = formJson)] form_json: String,
    ) -> Result<String, JsError> {
        self.read(|s| s.recipe_links(&url, top_url.as_deref(), &form_json))
    }

    /// "Save this form as a recipe" (§14.2): `recipeJson` = `{title, site_only, fields: [{field:
    /// anchor, value: {text} | {link: {vault_id, item_id, field}}}]}`, in `vaultId` or, when it is
    /// `null`, the only writable vault (as `saveLogin`). Resolves to JSON `{vault_id, item_id}`. Errors:
    /// `not_https`, `no_fields`, `too_many`, `bad_field`, `bad_link`, `vault_choice_required`,
    /// `not_writable`, `no_writable_vault`, `bad_vault_id`, `malformed`.
    #[wasm_bindgen(js_name = saveRecipe, unchecked_return_type = "Promise<string>")]
    pub fn save_recipe(
        &self,
        url: String,
        #[wasm_bindgen(js_name = topUrl)] top_url: Option<String>,
        #[wasm_bindgen(js_name = recipeJson)] recipe_json: String,
        #[wasm_bindgen(js_name = vaultId)] vault_id: Option<String>,
    ) -> Promise {
        let vault_id = match vault_id.as_deref().map(VaultId::from_b64url) {
            None => None,
            Some(Ok(v)) => Some(v),
            Some(Err(_)) => return reject("bad_vault_id"),
        };
        self.call(move |mut s| async move {
            let r = s
                .save_recipe(&url, top_url.as_deref(), &recipe_json, vault_id)
                .await;
            (s, r)
        })
    }

    /// The cards a page may be filled from (form-fill.md §12.5, F4): JSON `[{vault_id, item_id,
    /// title, sensitive, brand, last4, exp_month?, exp_year?, cardholder, has_cvv, number_len,
    /// number_ok}]`, never the number, CVV or PIN. Errors: `not_https`.
    pub fn cards(
        &self,
        url: String,
        #[wasm_bindgen(js_name = topUrl)] top_url: Option<String>,
    ) -> Result<String, JsError> {
        self.read(|s| s.cards(&url, top_url.as_deref()))
    }

    /// One card's values for the kinds the preview showed (`kindsJson`, e.g. `["number","expiry"]`;
    /// `number`, `expiry`, `cardholder`, `brand`, `cvv`), for a fill into `url` (§12.5). Needs
    /// `reauthenticate` right before, **every time** (D70). JSON `{number, exp_month?, exp_year?,
    /// cardholder, brand, cvv}` (unasked kinds empty), never the card's PIN. **A secret.** Errors:
    /// `not_https`, `bad_field`, `unknown_item`, `reauth_required`.
    #[wasm_bindgen(js_name = cardValues, unchecked_return_type = "string")]
    pub fn card_values(
        &self,
        #[wasm_bindgen(js_name = vaultId)] vault_id: String,
        #[wasm_bindgen(js_name = itemId)] item_id: String,
        #[wasm_bindgen(js_name = kindsJson)] kinds_json: String,
        url: String,
        #[wasm_bindgen(js_name = topUrl)] top_url: Option<String>,
    ) -> Result<JsValue, JsError> {
        self.read(|s| {
            let (v, i) = ids(&vault_id, &item_id)?;
            let kinds: Vec<String> = serde_json::from_str(&kinds_json).map_err(|_| "malformed")?;
            s.card_values(v, i, &kinds, &url, top_url.as_deref())
                .map(|z| JsValue::from_str(&z))
        })
    }

    /// What to offer for a submitted card form (§12.7): the capture (`cardCapture`) in, JSON
    /// `{kind: "none"|"new"|"update", new_title, has_cvv, vault_id?, item_id?, title?, sensitive,
    /// changes: [{key, mode, old?, new, ticked}]}` out (no number or CVV). Errors: `malformed`,
    /// `too_large`, `bad_capture`.
    #[wasm_bindgen(js_name = cardSaveOffer)]
    pub fn card_save_offer(
        &self,
        #[wasm_bindgen(js_name = capturedJson)] captured_json: String,
    ) -> Result<String, JsError> {
        self.read(|s| s.card_save_offer(&captured_json))
    }

    /// "Save card": a new card from the capture, in `vaultId` or, when it is `null`, the only
    /// writable vault. The CVV only with `saveCvv`. Resolves to JSON `{vault_id, item_id}`. Errors:
    /// `vault_choice_required`, `not_writable`, `no_writable_vault`, `bad_vault_id`, `bad_capture`,
    /// `malformed`.
    #[wasm_bindgen(js_name = saveCard, unchecked_return_type = "Promise<string>")]
    pub fn save_card(
        &self,
        #[wasm_bindgen(js_name = capturedJson)] captured_json: String,
        #[wasm_bindgen(js_name = saveCvv)] save_cvv: bool,
        #[wasm_bindgen(js_name = vaultId)] vault_id: Option<String>,
    ) -> Promise {
        let vault_id = match vault_id.as_deref().map(VaultId::from_b64url) {
            None => None,
            Some(Ok(v)) => Some(v),
            Some(Err(_)) => return reject("bad_vault_id"),
        };
        self.call(move |mut s| async move {
            let r = s.save_card(&captured_json, save_cvv, vault_id).await;
            (s, r)
        })
    }

    /// "Update <card>": writes the accepted change keys (`acceptedJson`: `expiry`, `cardholder`,
    /// `cvv`) of the capture into the card with the same number. A sensitive card needs
    /// `reauthenticate` first. Errors: `reauth_required`, `unknown_item`, `not_writable`,
    /// `bad_capture`, `malformed`.
    #[wasm_bindgen(js_name = updateCard, unchecked_return_type = "Promise<void>")]
    pub fn update_card(
        &self,
        #[wasm_bindgen(js_name = vaultId)] vault_id: String,
        #[wasm_bindgen(js_name = itemId)] item_id: String,
        #[wasm_bindgen(js_name = capturedJson)] captured_json: String,
        #[wasm_bindgen(js_name = acceptedJson)] accepted_json: String,
    ) -> Promise {
        let ids = match ids(&vault_id, &item_id) {
            Ok(i) => i,
            Err(c) => return reject(c),
        };
        let accepted: Vec<String> = match serde_json::from_str(&accepted_json) {
            Ok(a) => a,
            Err(_) => return reject("malformed"),
        };
        self.call(move |mut s| async move {
            let r = s
                .update_card(ids.0, ids.1, &captured_json, &accepted)
                .await
                .map(|()| JsValue::UNDEFINED);
            (s, r)
        })
    }

    /// The writable vaults, for the save picker: JSON `[{vault_id, name}]` (names are display only).
    #[wasm_bindgen(js_name = writableVaults)]
    pub fn writable_vaults(&self) -> Result<String, JsError> {
        self.read(|s| s.writable_vaults())
    }

    /// Saves a new login for the page `url` (one `host` entry for its origin, D7) in `vaultId`, or,
    /// when it is `null`, in the account's only writable vault (review P4B-5); `title` defaults to the
    /// host. `password` is zeroed before this returns. Resolves to JSON `{vault_id, item_id}`. Errors:
    /// `vault_choice_required` (more than one writable vault and `vaultId` `null`: ask with
    /// `writableVaults`), `not_writable`, `no_writable_vault`, `bad_vault_id`.
    #[wasm_bindgen(js_name = saveLogin, unchecked_return_type = "Promise<string>")]
    pub fn save_login(
        &self,
        url: String,
        username: String,
        password: &Uint8Array,
        title: Option<String>,
        #[wasm_bindgen(js_name = vaultId)] vault_id: Option<String>,
    ) -> Promise {
        let pw = match take_secret(password) {
            Ok(p) => p,
            Err(c) => return reject(c),
        };
        let vault_id = match vault_id.as_deref().map(VaultId::from_b64url) {
            None => None,
            Some(Ok(v)) => Some(v),
            Some(Err(_)) => return reject("bad_vault_id"),
        };
        self.call(move |mut s| async move {
            let r = s
                .save_login(&url, &username, pw, title.as_deref(), vault_id)
                .await;
            (s, r)
        })
    }

    /// Sets a login's password; the old one goes into its history. The item must match the page
    /// `url` the password was submitted on (as `findForSave` picked it), and a sensitive item needs a
    /// fresh `reauthenticate` (review P4B-2/3). `password` is zeroed before this returns. Errors:
    /// `no_match`, `reauth_required`, `not_a_login`, `unknown_item`.
    #[wasm_bindgen(js_name = updatePassword, unchecked_return_type = "Promise<void>")]
    pub fn update_password(
        &self,
        #[wasm_bindgen(js_name = vaultId)] vault_id: String,
        #[wasm_bindgen(js_name = itemId)] item_id: String,
        url: String,
        password: &Uint8Array,
    ) -> Promise {
        let pw = match take_secret(password) {
            Ok(p) => p,
            Err(c) => return reject(c),
        };
        let ids = match ids(&vault_id, &item_id) {
            Ok(i) => i,
            Err(c) => return reject(c),
        };
        self.call(move |mut s| async move {
            let r = s
                .update_password(ids.0, ids.1, &url, pw)
                .await
                .map(|()| JsValue::UNDEFINED);
            (s, r)
        })
    }

    /// The D49 confirm sheet's "Allow": fill into the origin of the frame document `frameUrl` when the
    /// top page is under `topUrl`'s registrable domain. The item must be a `copy_only` match for that
    /// frame in that tab (review P4B-3). A sensitive (D24) item needs `reauthenticate` first. Errors:
    /// `no_match`, `not_cross_origin`, the URL codes, `not_fill_eligible`, `reauth_required`.
    #[wasm_bindgen(js_name = allowFrameOrigin, unchecked_return_type = "Promise<void>")]
    pub fn allow_frame_origin(
        &self,
        #[wasm_bindgen(js_name = vaultId)] vault_id: String,
        #[wasm_bindgen(js_name = itemId)] item_id: String,
        #[wasm_bindgen(js_name = frameUrl)] frame_url: String,
        #[wasm_bindgen(js_name = topUrl)] top_url: String,
    ) -> Promise {
        let ids = match ids(&vault_id, &item_id) {
            Ok(i) => i,
            Err(c) => return reject(c),
        };
        self.call(move |mut s| async move {
            let r = s
                .allow_frame_origin(ids.0, ids.1, &frame_url, &top_url)
                .await
                .map(|()| JsValue::UNDEFINED);
            (s, r)
        })
    }

    /// Locks: the keys are dropped now (or when the running call finishes), then the server session is
    /// ended (best effort). Call `free()` afterwards.
    #[wasm_bindgen(unchecked_return_type = "Promise<void>")]
    pub fn lock(&self) -> Promise {
        let taken = {
            let mut s = self.slot.borrow_mut();
            match std::mem::replace(&mut s.state, State::Gone) {
                State::Ready(v) => Some(v),
                State::Busy => {
                    s.state = State::Busy;
                    s.drop_on_release = true;
                    None
                }
                State::Gone => None,
            }
        };
        wake_all(&self.slot);
        promise(async move {
            if let Some(s) = taken {
                s.lock().await;
            }
            Ok(JsValue::UNDEFINED)
        })
    }

    /// Forgets this device (D54): revokes it on the server, drops every key. The keys are dropped even
    /// if the revoke fails (the error is still returned; the device then shows in the native app's
    /// device list). Delete the stored device state afterwards.
    #[wasm_bindgen(js_name = signOut, unchecked_return_type = "Promise<void>")]
    pub fn sign_out(&self) -> Promise {
        let slot = self.slot.clone();
        promise(async move {
            let s = acquire(&slot, "locked").await?;
            release(&slot, None);
            wake_all(&slot);
            s.sign_out().await.map(|()| JsValue::UNDEFINED)
        })
    }
}
