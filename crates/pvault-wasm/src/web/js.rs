//! The `wasm-bindgen` classes of the web viewer: [`WebEnrolment`], [`WebLogin`] and [`WebSession`].
//! Glue only: the transport, the promise glue and the one-call-at-a-time slot are the extension's
//! (`crate::client::js`), unchanged; every call runs [`super::session`].
//!
//! As in the extension, async methods return a `Promise` built here, so a secret `Uint8Array` is
//! copied and wiped **before** the call returns. A session runs one async call at a time; while one
//! runs, the synchronous reads fail with `busy`. `lock()` / `signOut()` never wait: the keys are
//! dropped at once, or as soon as the running call finishes (which then fails with `locked`).

use std::cell::Cell;
use std::future::Future;
use std::rc::Rc;

use js_sys::{Function, Promise, Uint8Array};
use wasm_bindgen::prelude::*;

use super::session::{Enrolling, LoggingIn, Session, decode_state};
use crate::client::js::{
    JsTransport, Shared, State, acquire, config, device_key, ids, promise, reject, release, shared,
    take_secret, wake_all,
};
use crate::{Code, js_err};

// --- abandoning a ceremony ------------------------------------------------------------------------

/// Drops what a `WebEnrolment` / `WebLogin` holds (`AuthKey`, `KEK`) now; a running `finish` keeps its
/// own copy until it settles. Later calls fail with `gone`.
fn cancel_slot<T>(slot: &Shared<T>) {
    let taken = {
        let mut s = slot.borrow_mut();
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
    drop(taken);
    wake_all(slot);
}

// --- WebEnrolment ---------------------------------------------------------------------------------

/// The first sign-in on this browser profile: an enrolment as a `web` device (api.md §4.4) between
/// `begin` and `finish`.
#[wasm_bindgen]
pub struct WebEnrolment {
    slot: Shared<Enrolling<JsTransport>>,
    fingerprint: String,
    ceremony: String,
    approval: Option<String>,
}

#[wasm_bindgen]
impl WebEnrolment {
    /// Pre-login, Argon2id, `enrol/begin` as platform `web` registering `deviceKey`, a fresh
    /// non-extractable WebCrypto key (Ed25519, else P-256; crypto §8.1). `mp` is zeroed before this
    /// returns. `previousDeviceState`: this profile's stored state when a sign-in answered
    /// `reenrol_required` (its remembered KDF record, account and HWMs carry over), else `null`.
    /// Errors: `not_utf8`, `bad_device_state`, `state_newer_version`, `bad_device_key`, the
    /// pre-login/KDF codes (`kdf_below_floor`, `kdf_downgraded`, `account_id_changed`, …),
    /// `invalid_credentials` (wrong `MP` or username), `transport`, any api.md §1.7 code.
    #[wasm_bindgen(unchecked_return_type = "Promise<WebEnrolment>")]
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
            Ok(WebEnrolment {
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

    /// The assertion ceremony: `{ceremony_id, kind, options, expires_at}`; pass `options` to
    /// `PublicKeyCredential.parseRequestOptionsFromJSON`, then `navigator.credentials.get`.
    #[wasm_bindgen(js_name = ceremonyJson)]
    pub fn ceremony_json(&self) -> String {
        self.ceremony.clone()
    }

    /// Posts the assertion (`credential.toJSON()` as a string), finishes the enrolment (the server
    /// sets the session cookie) and runs the first sync. Usable once. Errors: `bad_credential_json`,
    /// `webauthn_failed`, `webauthn_required`, `ceremony_expired`, `transport`,
    /// `native_reanchor_required`, `not_a_web_session`, `unexpected_token`, verification codes,
    /// `enrolment_used`. `ceremony_expired` once the ceremony's `expires_at` passed (the keys are
    /// dropped, nothing is sent).
    #[wasm_bindgen(unchecked_return_type = "Promise<WebSession>")]
    pub fn finish(
        &self,
        #[wasm_bindgen(js_name = credentialJson)] credential_json: String,
    ) -> Promise {
        let slot = self.slot.clone();
        promise(async move {
            let e = acquire(&slot, "enrolment_used").await?;
            release(&slot, None);
            let s = e.finish(&credential_json).await?;
            Ok(WebSession::wrap(s))
        })
    }

    /// A keyless account's approval (crypto §26.4): `{code, expires_at, fingerprint}` as JSON, or
    /// `undefined` on a keyed account (use `ceremonyJson` then). Show `code` on this page only: the
    /// owner types it on an enrolled native device. Poll `approvalState()` every 2 s, then
    /// `finishApproved()`.
    #[wasm_bindgen(js_name = approvalJson)]
    pub fn approval_json(&self) -> Option<String> {
        self.approval.clone()
    }

    /// The approval's state: `waiting`, `approved`, `denied`, `expired`, `used`. Errors:
    /// `no_approval`, `transport`, api.md §1.7 codes.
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

    /// Finishes an approved keyless enrolment (`enrol/finish` with the approval) and runs the first
    /// sync. Usable once. Errors: `no_approval`, `approval_expired`, `approval_required`,
    /// `transport`, verification codes, `enrolment_used`.
    #[wasm_bindgen(js_name = finishApproved, unchecked_return_type = "Promise<WebSession>")]
    pub fn finish_approved(&self) -> Promise {
        let slot = self.slot.clone();
        promise(async move {
            let e = acquire(&slot, "enrolment_used").await?;
            release(&slot, None);
            let s = e.finish_approved().await?;
            Ok(WebSession::wrap(s))
        })
    }

    /// Abandons the enrolment: drops its `AuthKey` and `KEK` now (Start over, a cancelled key prompt,
    /// an error). `finish` then fails with `enrolment_used`. `free()` does the same.
    pub fn cancel(&self) {
        cancel_slot(&self.slot);
    }
}

// --- WebLogin -------------------------------------------------------------------------------------

/// A sign-in of an enrolled browser profile (api.md §4.3, D43: `MP` + YubiKey every time) between
/// `begin` and `finish`.
#[wasm_bindgen]
pub struct WebLogin {
    slot: Shared<LoggingIn<JsTransport>>,
    ceremony: String,
    approval: Option<String>,
}

#[wasm_bindgen]
impl WebLogin {
    /// Pre-login (checked against the remembered record), Argon2id, `auth/challenge {purpose:
    /// login}`. `deviceState` and `deviceKey` are what this profile keeps in IndexedDB. `mp` is zeroed
    /// before this returns. Errors: `bad_device_state`, `state_newer_version`, `not_utf8`,
    /// `bad_device_key`, **`reenrol_required`** (the stored key isn't the registered one, or the
    /// device is unknown or revoked: enrol again with `WebEnrolment.begin`, passing this state as
    /// `previousDeviceState`), `account_id_changed`, `kdf_downgraded`, other KDF codes, `transport`,
    /// api.md §1.7 codes.
    #[wasm_bindgen(unchecked_return_type = "Promise<WebLogin>")]
    pub fn begin(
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
            let l = LoggingIn::begin(
                JsTransport { send },
                config(client_header),
                state,
                signer,
                mp,
            )
            .await?;
            Ok(WebLogin {
                ceremony: l.ceremony_json(),
                approval: l.approval_json(),
                slot: shared(l),
            })
        })
    }

    /// The `login` assertion ceremony: `{ceremony_id, kind, options, expires_at}` (as
    /// `WebEnrolment.ceremonyJson`).
    #[wasm_bindgen(js_name = ceremonyJson)]
    pub fn ceremony_json(&self) -> String {
        self.ceremony.clone()
    }

    /// Posts the assertion to `/v1/ceremonies/{id}`, calls `auth/login` with `ceremony_id` (the server
    /// sets the session cookie) and runs a sync. Usable once; after an error start again with
    /// `begin`. Errors: `bad_credential_json`, `webauthn_failed`, `invalid_credentials` (wrong `MP`),
    /// `kdf_changed_mp_refused`, `webauthn_required`, `reenrol_required` (the device was revoked),
    /// `signer_failed`, `kdf_mismatch`, `native_reanchor_required`, `not_a_web_session`,
    /// `unexpected_token`, `transport`, verification codes, `login_used`. `ceremony_expired` once the
    /// ceremony's `expires_at` passed (the keys are dropped, nothing is sent).
    #[wasm_bindgen(unchecked_return_type = "Promise<WebSession>")]
    pub fn finish(
        &self,
        #[wasm_bindgen(js_name = credentialJson)] credential_json: String,
    ) -> Promise {
        let slot = self.slot.clone();
        promise(async move {
            let l = acquire(&slot, "login_used").await?;
            release(&slot, None);
            let s = l.finish(&credential_json).await?;
            Ok(WebSession::wrap(s))
        })
    }

    /// A keyless account's approval at this sign-in (crypto §26.4, at **every** sign-in as D43 asks
    /// for the key): `{code, expires_at, fingerprint}` JSON, or `undefined` on a keyed account.
    #[wasm_bindgen(js_name = approvalJson)]
    pub fn approval_json(&self) -> Option<String> {
        self.approval.clone()
    }

    /// The approval's state (as `WebEnrolment.approvalState`).
    #[wasm_bindgen(js_name = approvalState, unchecked_return_type = "Promise<string>")]
    pub fn approval_state(&self) -> Promise {
        let slot = self.slot.clone();
        promise(async move {
            let l = acquire(&slot, "login_used").await?;
            let r = l.approval_state().await;
            release(&slot, Some(l));
            r.map(JsValue::from)
        })
    }

    /// Finishes an approved keyless sign-in (`auth/login` with the approval, everything verified
    /// again) and runs a sync. Usable once. Errors: `no_approval`, `approval_expired`,
    /// `approval_required`, `invalid_credentials`, `reenrol_required`, `transport`, verification
    /// codes, `login_used`.
    #[wasm_bindgen(js_name = finishApproved, unchecked_return_type = "Promise<WebSession>")]
    pub fn finish_approved(&self) -> Promise {
        let slot = self.slot.clone();
        promise(async move {
            let l = acquire(&slot, "login_used").await?;
            release(&slot, None);
            let s = l.finish_approved().await?;
            Ok(WebSession::wrap(s))
        })
    }

    /// Abandons the sign-in: drops its `AuthKey` and `KEK` now (Start over, a cancelled key prompt,
    /// another sign-in, an error). `finish` then fails with `login_used`. `free()` does the same.
    pub fn cancel(&self) {
        cancel_slot(&self.slot);
    }
}

// --- WebSession -----------------------------------------------------------------------------------

/// A signed-in viewer: keys, verified vaults and decrypted overviews stay in WASM; the session is the
/// `__Host-pvault` cookie. Values reach JS only from `copyValue` and `totp`. No method writes to the
/// vault or the account (D38, api.md §4.16).
#[wasm_bindgen]
pub struct WebSession {
    slot: Shared<Session<JsTransport>>,
    /// `signOut()` came while a call held the session: end it with `logout`, not `lock`.
    sign_out_pending: Rc<Cell<bool>>,
}

impl WebSession {
    fn wrap(s: Session<JsTransport>) -> Self {
        Self {
            slot: shared(s),
            sign_out_pending: Rc::new(Cell::new(false)),
        }
    }

    fn read<R>(
        &self,
        f: impl FnOnce(&mut Session<JsTransport>) -> Result<R, Code>,
    ) -> Result<R, JsError> {
        crate::client::js::read_slot(&self.slot, f).map_err(js_err)
    }

    fn call<F, Fut, V>(&self, f: F) -> Promise
    where
        F: FnOnce(Box<Session<JsTransport>>) -> Fut + 'static,
        Fut: Future<Output = (Box<Session<JsTransport>>, Result<V, Code>)> + 'static,
        V: Into<JsValue> + 'static,
    {
        let slot = self.slot.clone();
        let sign_out = self.sign_out_pending.clone();
        promise(async move {
            let s = acquire(&slot, "locked").await?;
            let (s, r) = f(s).await;
            if slot.borrow().drop_on_release {
                release(&slot, None);
                wake_all(&slot);
                if sign_out.get() {
                    s.sign_out().await;
                } else {
                    s.lock().await;
                }
                return Err("locked");
            }
            release(&slot, Some(s));
            r
        })
    }

    /// Takes the session out of the slot for `lock`/`signOut`: now, or (while a call runs) when that
    /// call gives it back, which then locks it.
    fn take(&self) -> Option<Box<Session<JsTransport>>> {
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
        taken
    }
}

// The paste methods (D72 P6: the viewer reads and writes pastes, never items; no "Save to vault").
crate::client::js::paste_methods!(WebSession);

#[wasm_bindgen]
impl WebSession {
    /// The device state to persist in IndexedDB (next to the `CryptoKey`) after sign-in, enrolment
    /// and every sync. Holds no key material and no token.
    #[wasm_bindgen(js_name = deviceState)]
    pub fn device_state(&self) -> Result<Vec<u8>, JsError> {
        self.read(|s| Ok(s.device_state()))
    }

    /// The account's username.
    pub fn username(&self) -> Result<String, JsError> {
        self.read(|s| Ok(s.username().to_owned()))
    }

    /// When the session token needs a refresh (ms since the epoch): call `ensureFresh()` (or
    /// `refresh()`) before it, e.g. every minute.
    #[wasm_bindgen(js_name = tokenExpiresAt)]
    pub fn token_expires_at(&self) -> Result<f64, JsError> {
        #[allow(clippy::cast_precision_loss)] // ms timestamps are far below 2^53
        self.read(|s| s.token_expires_at().map(|t| t as f64))
    }

    /// When the session ends (ms since the epoch; created + 12 h): sign in again after that.
    #[wasm_bindgen(js_name = absoluteExpiresAt)]
    pub fn absolute_expires_at(&self) -> Result<f64, JsError> {
        #[allow(clippy::cast_precision_loss)] // ms timestamps are far below 2^53
        self.read(|s| s.absolute_expires_at().map(|t| t as f64))
    }

    /// JSON `{kind: "web", token_expires_at, absolute_expires_at, account_state: "active" |
    /// "needs_security_keys"}` (ms). No token.
    #[wasm_bindgen(js_name = sessionJson)]
    pub fn session_json(&self) -> Result<String, JsError> {
        self.read(|s| s.session_json())
    }

    /// Sync and verify. Resolves to the report JSON (as the extension's `sync`): `{account_seq,
    /// chain_events, account_events, recovery: null | {state, started_at, not_before, claim_until},
    /// account_state, kdf_changed}`. Errors: `native_reanchor_required` (say "Open Password Vault on
    /// your computer"), verification codes (`rollback`, `fork`, …: lock and alert), session codes
    /// (`session_expired`, `session_ended`, …: sign in again), `transport`.
    #[wasm_bindgen(unchecked_return_type = "Promise<string>")]
    pub fn sync(&self) -> Promise {
        self.call(|mut s| async move {
            let r = s.sync().await;
            (s, r)
        })
    }

    /// The open delayed actions (api.md §19.2) as a JSON array, for read-only banners: the viewer
    /// never cancels (crypto §26.2).
    #[wasm_bindgen(unchecked_return_type = "Promise<string>")]
    pub fn actions(&self) -> Promise {
        self.call(|mut s| async move {
            let r = s.actions_json().await.map(JsValue::from);
            (s, r)
        })
    }

    /// The ended delayed actions worth a notice (D89) as a JSON array, read-only; the core
    /// decides which (`ended_notices`).
    #[wasm_bindgen(js_name = actionNotices, unchecked_return_type = "Promise<string>")]
    pub fn action_notices(&self) -> Promise {
        self.call(|mut s| async move {
            let r = s.action_notices_json().await.map(JsValue::from);
            (s, r)
        })
    }

    /// Refreshes the session token (with the cookie, signed by the device key) when it expires within
    /// a minute; call it every minute while signed in. A refreshed session object that carries a
    /// token ends the session: `unexpected_token` (the viewer's session is the cookie only).
    #[wasm_bindgen(js_name = ensureFresh, unchecked_return_type = "Promise<void>")]
    pub fn ensure_fresh(&self) -> Promise {
        self.call(|mut s| async move {
            let r = s.ensure_fresh().await.map(|()| JsValue::UNDEFINED);
            (s, r)
        })
    }

    /// Refreshes the session token now.
    #[wasm_bindgen(unchecked_return_type = "Promise<void>")]
    pub fn refresh(&self) -> Promise {
        self.call(|mut s| async move {
            let r = s.refresh().await.map(|()| JsValue::UNDEFINED);
            (s, r)
        })
    }

    /// The account's theme (data-model §2.9): `"graphite"` (default), `"signal"` or `"kreatura"`, or `undefined`
    /// while it isn't known yet (before the first sync: keep showing the cached one). Read-only here:
    /// the viewer can't commit (api.md §4.16). Not a secret; cache it for the sign-in page and
    /// `/ceremony`, and read the cache back through `themeFromCache`.
    pub fn theme(&self) -> Result<Option<String>, JsError> {
        self.read(|s| s.theme())
    }

    /// A login's icon (data-model §17) for `ImageData`, or `undefined` when it has none or the
    /// stored bytes fail the check (show the letter tile). Square 8-bit RGBA at the stored size,
    /// straight alpha, rows top to bottom: 64×64 (16384 bytes), or 32×32 (4096 bytes) for a legacy
    /// icon written before 2026-11-19; the side is `sqrt(length / 4)`. Draw it at the tile's size
    /// in device pixels with smooth scaling. Decoded by the core; the viewer never parses PNG.
    /// Cache it in memory by the row's `icon` key, never in storage. Lists and the item header only: never on a
    /// security surface. Errors: `unknown_item`, `unknown_vault`, `bad_vault_id`, `bad_item_id`.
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

    /// The list: JSON `[{vault_id, item_id, type, title, subtitle, hosts, has_totp, sensitive,
    /// favourite, archived, icon}]` of every item (not trashed) whose title, subtitle or a host
    /// contains `query` (case-insensitive; `""` lists all), sorted by title. `type` ∈ `login`,
    /// `secure_note`, `card`, `identity`, `ssh_key`, `keyring_secret`, `unknown`. `icon`: a login's
    /// icon key (hex) or `null`; fetch the pixels once per key with `itemIcon`. Not a secret.
    pub fn search(&self, query: String) -> Result<String, JsError> {
        self.read(|s| s.search(&query))
    }

    /// One item: JSON `{vault_id, item_id, type, title, subtitle, urls, hosts, has_totp, sensitive,
    /// favourite, archived, tags, created_at, updated_at, newer_version, attachment_count, fields:
    /// [{id, label, kind, concealed, copyable, value}]}`. `value` is set only for overview values
    /// (`concealed: false`); a concealed one comes from `copyValue`. Not a secret. Errors:
    /// `unknown_item`, `unknown_vault`, `bad_vault_id`, `bad_item_id`.
    pub fn item(
        &self,
        #[wasm_bindgen(js_name = vaultId)] vault_id: String,
        #[wasm_bindgen(js_name = itemId)] item_id: String,
    ) -> Result<String, JsError> {
        self.read(|s| {
            let (v, i) = ids(&vault_id, &item_id)?;
            s.item(&v, &i)
        })
    }

    /// One field's value, to show or copy (`field` = a field `id` of `item`); `"otp"` is the current
    /// code. **A secret.** A concealed value of a sensitive item needs `reauthenticate` first.
    /// Errors: `no_such_field`, `binary_value`, `no_totp`, `reauth_required`, `unknown_item`,
    /// `newer_version` (a newer version saved the item: "Open it in the desktop app").
    #[wasm_bindgen(js_name = copyValue, unchecked_return_type = "string")]
    pub fn copy_value(
        &self,
        #[wasm_bindgen(js_name = vaultId)] vault_id: String,
        #[wasm_bindgen(js_name = itemId)] item_id: String,
        field: String,
    ) -> Result<JsValue, JsError> {
        self.read(|s| {
            let (v, i) = ids(&vault_id, &item_id)?;
            s.copy_value(v, i, &field).map(|z| JsValue::from_str(&z))
        })
    }

    /// The current TOTP code: JSON `{code, period, remaining_s}`. **The code is a secret.** Errors:
    /// `no_totp`, `reauth_required`, `unknown_item`, `newer_version`.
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

    /// The codes list (api.md §22, AP-D4): JSON `[{vault_id, item_id, title, issuer, label, digits,
    /// period, sensitive, code, remaining_s}]`, TOTP logins only (no HOTP), not archived or trashed,
    /// sorted by title. A sensitive login has `code` (and `issuer`, `label`, `digits`, `period`)
    /// `null`: its code comes from `totp` after `reauthenticate`. `code: null` too for an item a
    /// newer version saved or an unusable `otp`. Call it again when a `remaining_s` runs out.
    /// **The codes are secrets.**
    #[wasm_bindgen(js_name = otpList, unchecked_return_type = "string")]
    pub fn otp_list(&self) -> Result<JsValue, JsError> {
        self.read(|s| s.otp_list().map(|z| JsValue::from_str(&z)))
    }

    /// A login's passkeys, read only (api.md §22, AP-D4): JSON `[{credential_id_b64, rp_id,
    /// user_name, user_display_name, label, created_at, last_used_at}]` (`created_at` ms,
    /// `last_used_at` a UTC day in ms or `null`); `[]` for an item without passkeys. No key
    /// material; not a secret. Errors: `unknown_item`, `unknown_vault`, `bad_vault_id`,
    /// `bad_item_id`.
    pub fn passkeys(
        &self,
        #[wasm_bindgen(js_name = vaultId)] vault_id: String,
        #[wasm_bindgen(js_name = itemId)] item_id: String,
    ) -> Result<String, JsError> {
        self.read(|s| {
            let (v, i) = ids(&vault_id, &item_id)?;
            s.passkeys(&v, &i)
        })
    }

    /// D24: the `MP` typed again before one use of the sensitive item `(vaultId, itemId)` (the next
    /// concealed `copyValue` or `totp` of that item), valid for 60 s. Runs Argon2id (about a second);
    /// `mp` is zeroed before this returns. Errors: `invalid_credentials`, `unknown_item`,
    /// `reauth_locked` (the third wrong `MP` in a row and every call after it: lock).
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

    /// Locks: the keys are dropped now (or when the running call finishes), then `session/end
    /// {reason: "lock"}` (best effort). Reload the page afterwards (crypto §11).
    #[wasm_bindgen(unchecked_return_type = "Promise<void>")]
    pub fn lock(&self) -> Promise {
        let taken = self.take();
        promise(async move {
            if let Some(s) = taken {
                s.lock().await;
            }
            Ok(JsValue::UNDEFINED)
        })
    }

    /// Signs out: the keys are dropped now (or when the running call finishes), then `session/end
    /// {reason: "logout"}` (best effort; the server expires the cookie). The device stays enrolled
    /// (the next sign-in is `WebLogin`). Reload the page afterwards.
    #[wasm_bindgen(js_name = signOut, unchecked_return_type = "Promise<void>")]
    pub fn sign_out(&self) -> Promise {
        self.sign_out_pending.set(true);
        let taken = self.take();
        promise(async move {
            if let Some(s) = taken {
                s.sign_out().await;
            }
            Ok(JsValue::UNDEFINED)
        })
    }

    /// "Forget this browser" (api.md §4.10 logout): revokes this device on the server
    /// (`POST /v1/devices/{own id}/revoke`, no step-up), which ends its sessions, and drops the keys.
    /// Waits for a running call first. The keys are dropped whatever the answer; on an error (e.g.
    /// `transport`) the device stays enrolled on the server and the session is ended with `logout`
    /// (best effort). Either way the page then deletes its IndexedDB data and reloads.
    #[wasm_bindgen(js_name = forgetDevice, unchecked_return_type = "Promise<void>")]
    pub fn forget_device(&self) -> Promise {
        let slot = self.slot.clone();
        promise(async move {
            let s = acquire(&slot, "locked").await?;
            release(&slot, None);
            wake_all(&slot);
            s.forget_device().await.map(|()| JsValue::UNDEFINED)
        })
    }
}
