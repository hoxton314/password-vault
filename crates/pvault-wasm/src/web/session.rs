//! The web viewer's session logic, generic over the transport so it runs natively in tests. The
//! `wasm-bindgen` classes in [`super::js`] are thin wrappers around these.
//!
//! Every flow is `pvault_core::client`'s: enrolment (api.md §4.4), the web `MP` login with its
//! ceremony (§4.3, D43), token refresh with the cookie (§4.8), sync and verification (§5.2), lock and
//! session end (§4.10). The device key is the extension's WebCrypto signer, unchanged
//! (`crate::client::signer`).

use pvault_core::client::{
    Client, ClientConfig, Clock, DeviceSigner, DeviceState, EnrolStart, Enrolment as CoreEnrolment,
    Error, KeylessEnrolment, LoginChallenge, PendingApproval, Platform, SessionKind, Setup,
    Transport,
};
use pvault_core::device::SignAlg;
use pvault_core::encoding::{DeviceId, ItemId, VaultId};
use pvault_core::kdf::{
    CheckedKdfParams, KdfNotice, KdfParams, Kek, check_prelogin, derive_auth_key_and_kek,
};
use pvault_core::model::{Details, DetailsBody, Overview};
use pvault_core::persist::PersistError;
use pvault_core::rng::OsRng;
use pvault_core::secret::SecretString;
use serde::Serialize;
use zeroize::Zeroizing;

use super::views::{self, ViewRow, kinds};
use crate::Code;
use crate::client::session::{
    REAUTH_GRANT_MS, REAUTH_TRIES, REENROL_REQUIRED, code, secret_json, sync_json, totp_now,
};
use crate::client::signer::ExtSigner;

/// A vault chain is unavailable and only a manual re-anchor could continue (crypto §5.6: `MP` + a
/// YubiKey step-up `reanchor` + a `client-events` post, all native-only, api.md §4.16). The viewer
/// fails closed; the page says "Open Password Vault on your computer".
pub(crate) const NATIVE_REANCHOR_REQUIRED: Code = "native_reanchor_required";

/// An item a newer version saved (data-model §1.2 rule 3): the viewer shows it but gives no value
/// from it; the page says "This item was saved by a newer version. Open it in the desktop app."
pub(crate) const NEWER_VERSION: Code = "newer_version";

pub(crate) fn map_error(e: Error) -> Code {
    match code(&e) {
        "chain_unavailable" => NATIVE_REANCHOR_REQUIRED,
        c => c,
    }
}

/// Decodes a stored device state and checks it is a `web` device with a WebCrypto key (no
/// `KEK`-wrapped key in it). `bad_device_state` / `state_newer_version` otherwise.
pub(crate) fn decode_state(bytes: &[u8]) -> Result<DeviceState, Code> {
    let s = DeviceState::decode(bytes).map_err(|e| match e {
        PersistError::NewerVersion { .. } => e.code(),
        PersistError::Malformed(_) => "bad_device_state",
    })?;
    if s.platform != Platform::Web
        || SignAlg::from_code(s.sign_alg).is_err()
        || s.device_key_blob.is_some()
    {
        return Err("bad_device_state");
    }
    Ok(s)
}

/// A session object that carries a bearer token: the viewer's session lives only in the
/// `__Host-pvault` cookie (api.md §1.5, §4.16), so one with a token is refused and ended (with the
/// cookie; the token is never sent).
pub(crate) const UNEXPECTED_TOKEN: Code = "unexpected_token";

/// The client's session must be a `web` one without a token (a cookie): `not_a_web_session` /
/// [`UNEXPECTED_TOKEN`] otherwise.
fn check_web_session<T: Transport>(client: &Client<T, ExtSigner>) -> Result<(), Code> {
    if client.session().map(|s| s.kind) != Some(SessionKind::Web) {
        return Err("not_a_web_session");
    }
    if client.session_has_token() {
        return Err(UNEXPECTED_TOKEN);
    }
    Ok(())
}

/// A ceremony whose `expires_at` passed: `finish` drops the keys and refuses (the server would too).
fn expired(clock: &Clock, expires_at: i64) -> bool {
    i64::try_from(clock()).unwrap_or(i64::MAX) >= expires_at
}

/// Turns a client the server just signed in into the viewer's [`Session`] and runs the first sync.
/// If the client refuses what the server created (not a cookie session, a token in it), the server
/// session is ended at once (best effort) and the keys dropped, so it doesn't stay alive on the
/// cookie (review W4).
async fn start_session<T: Transport>(
    mut client: Client<T, ExtSigner>,
    params: KdfParams,
    kek: Kek,
) -> Result<Session<T>, Code> {
    if let Err(c) = check_web_session(&client) {
        drop(kek);
        client.discard_session_token();
        client.lock().await;
        return Err(c);
    }
    let mut s = Session {
        client,
        params,
        kek: Some(kek),
        reauth: None,
        reauth_failures: 0,
        paste: Default::default(),
    };
    s.first_sync().await?;
    Ok(s)
}

fn credential(json: &str) -> Result<serde_json::Value, Code> {
    serde_json::from_str(json).map_err(|_| "bad_credential_json")
}

/// The ceremony as the server sent it: `{ceremony_id, kind, options, expires_at}`, `options` being
/// the `PublicKeyCredentialRequestOptions` JSON (WebAuthn L3 `toJSON` form).
fn ceremony_json(c: &pvault_core::client::Ceremony) -> String {
    super::to_json(&serde_json::json!({
        "ceremony_id": c.ceremony_id,
        "kind": c.kind,
        "options": c.options,
        "expires_at": c.expires_at,
    }))
}

// --- enrolment (first sign-in on this browser profile) --------------------------------------------

/// How the account enrols this device: a YubiKey ceremony (keyed) or an approval by an enrolled
/// native device with a typed code (keyless, crypto §26.4).
enum EnrolWay {
    Keyed(CoreEnrolment),
    Keyless(KeylessEnrolment),
}

/// `{code, expires_at, fingerprint}` of an approval: the code is shown on this page only.
pub(crate) fn approval_json(a: &PendingApproval) -> String {
    super::to_json(&serde_json::json!({
        "code": a.code.display(),
        "expires_at": a.expires_at,
        "fingerprint": a.fingerprint,
    }))
}

fn approval_state_code(s: pvault_core::client::ApprovalState) -> &'static str {
    use pvault_core::client::ApprovalState as A;
    match s {
        A::Waiting => "waiting",
        A::Approved => "approved",
        A::Denied => "denied",
        A::Expired => "expired",
        A::Used => "used",
        A::Unknown => "unknown",
    }
}

/// An enrolment between `begin` and `finish` (api.md §4.4).
pub(crate) struct Enrolling<T> {
    setup: Setup<T, ExtSigner>,
    enrolment: EnrolWay,
    params: KdfParams,
    kek: Kek,
    previous: Option<DeviceState>,
    clock: Clock,
}

impl<T: Transport> Enrolling<T> {
    /// Pre-login, Argon2id, `enrol/begin` as platform `web` with `signer`, a fresh non-extractable
    /// WebCrypto key (crypto §8.1). `previous`: this profile's stored state when it enrols again after
    /// a sign-in answered [`REENROL_REQUIRED`]; its remembered record, account and HWMs carry over, so
    /// a re-enrolment is not a fresh device (crypto §2.3, review P4B-1, as the extension does).
    pub(crate) async fn begin(
        transport: T,
        config: ClientConfig,
        username: &str,
        mp: SecretString,
        device_name: &str,
        previous: Option<DeviceState>,
        signer: ExtSigner,
    ) -> Result<Self, Code> {
        let device_id = DeviceId::random(&mut OsRng).map_err(|e| e.code())?;
        let clock = config.clock.clone();
        let setup = Setup::new(
            transport,
            signer,
            config,
            device_id,
            Platform::Web,
            device_name,
        );
        let mut pre = setup.prelogin(username).await.map_err(map_error)?;
        if let Some(p) = &previous {
            let remembered = p.remembered().map_err(map_error)?;
            if *pre.params.account_id() != p.account_id {
                return Err("account_id_changed");
            }
            pre = check_prelogin(
                pre.params.account_id(),
                &pre.params.params().to_bytes(),
                remembered.as_ref(),
            )
            .map_err(|e| e.code())?;
        }
        let (auth_key, kek) = derive_auth_key_and_kek(&mp, &pre.params).map_err(|e| e.code())?;
        drop(mp);
        let kept = kek.clone_secret();
        let enrolment = match setup
            .enrol_start(username, &pre.params, auth_key, kek)
            .await
            .map_err(map_error)?
        {
            EnrolStart::Ceremony(e) => EnrolWay::Keyed(e),
            EnrolStart::Approval(e) => EnrolWay::Keyless(e),
        };
        Ok(Self {
            setup,
            enrolment,
            params: *pre.params.params(),
            kek: kept,
            previous,
            clock,
        })
    }

    /// The device key fingerprint the server bound (`"1a2b 3c4d 5e6f 7a8b"`).
    pub(crate) fn fingerprint(&self) -> &str {
        match &self.enrolment {
            EnrolWay::Keyed(e) => &e.fingerprint,
            EnrolWay::Keyless(e) => &e.approval.fingerprint,
        }
    }

    /// The `enrol` assertion ceremony; empty for a keyless account (see
    /// [`approval_json`](Self::approval_json)).
    pub(crate) fn ceremony_json(&self) -> String {
        match &self.enrolment {
            EnrolWay::Keyed(e) => ceremony_json(&e.ceremony),
            EnrolWay::Keyless(_) => String::new(),
        }
    }

    /// A keyless account's approval (crypto §26.4): `{code, expires_at, fingerprint}`, the code to
    /// show on this page only; `None` for a keyed account.
    pub(crate) fn approval_json(&self) -> Option<String> {
        match &self.enrolment {
            EnrolWay::Keyless(e) => Some(approval_json(&e.approval)),
            EnrolWay::Keyed(_) => None,
        }
    }

    /// The approval's state (`waiting`, `approved`, `denied`, `expired`, `used`), polled every 2 s.
    pub(crate) async fn approval_state(&self) -> Result<&'static str, Code> {
        let EnrolWay::Keyless(e) = &self.enrolment else {
            return Err("no_approval");
        };
        self.setup
            .approval_state(&e.approval)
            .await
            .map(approval_state_code)
            .map_err(map_error)
    }

    /// Finishes an **approved** keyless enrolment (`enrol/finish` with `approval_id`; a web device
    /// registers no approval key, it never approves) and runs the first sync.
    pub(crate) async fn finish_approved(self) -> Result<Session<T>, Code> {
        let Self {
            setup,
            enrolment,
            params,
            kek,
            previous,
            clock,
        } = self;
        let EnrolWay::Keyless(e) = enrolment else {
            return Err("no_approval");
        };
        if expired(&clock, e.approval.expires_at) {
            return Err("approval_expired");
        }
        let mut client = setup
            .enrol_finish_approved(e, None, None)
            .await
            .map_err(map_error)?;
        if let Some(p) = &previous
            && let Err(e) = client.carry_over(p)
        {
            drop(kek);
            client.lock().await;
            return Err(map_error(e));
        }
        start_session(client, params, kek).await
    }

    /// Posts the YubiKey assertion, finishes the enrolment (a `web` session: the cookie) and runs the
    /// first sync. `ceremony_expired` (keys dropped, no request) once the ceremony's `expires_at`
    /// passed. If the client refuses the session the server created (`account_id_changed` from the
    /// carry-over, `not_a_web_session`, [`UNEXPECTED_TOKEN`]), that session is ended before the error
    /// is returned.
    pub(crate) async fn finish(self, credential_json: &str) -> Result<Session<T>, Code> {
        let EnrolWay::Keyed(enrolment_ref) = &self.enrolment else {
            return Err("approval_required");
        };
        if expired(&self.clock, enrolment_ref.ceremony.expires_at) {
            return Err("ceremony_expired");
        }
        let credential = credential(credential_json)?;
        let Self {
            setup,
            enrolment,
            params,
            kek,
            previous,
            clock: _,
        } = self;
        let EnrolWay::Keyed(enrolment) = enrolment else {
            return Err("approval_required");
        };
        let mut client = setup
            .enrol_finish(enrolment, &credential)
            .await
            .map_err(map_error)?;
        if let Some(p) = &previous
            && let Err(e) = client.carry_over(p)
        {
            drop(kek);
            client.lock().await;
            return Err(map_error(e));
        }
        start_session(client, params, kek).await
    }
}

// --- sign-in of an enrolled browser profile -------------------------------------------------------

/// A web `MP` sign-in between `begin` (pre-login, Argon2id, challenge + ceremony) and `finish`
/// (ceremony answer, `auth/login`, sync), api.md §4.3.
pub(crate) struct LoggingIn<T> {
    client: Client<T, ExtSigner>,
    /// The `login` ceremony's (or the approval's) `expires_at` (ms).
    expires_at: i64,
    /// A keyless account's approval (crypto §26.4); `None` on a keyed account.
    approval: Option<PendingApproval>,
    challenge: LoginChallenge,
    checked: CheckedKdfParams,
    auth_key: pvault_core::kdf::AuthKey,
    kek: Kek,
    kept: Kek,
    kdf_changed: bool,
}

impl<T: Transport> LoggingIn<T> {
    /// Pre-login (checked against the remembered record, crypto §2.3), Argon2id, then
    /// `auth/challenge {purpose: login}`. [`REENROL_REQUIRED`] when `signer` isn't the registered key
    /// (before any network call), or when the challenge comes without a `login` ceremony: the server
    /// creates one only for an enrolled, non-revoked `web` device (§4.2), so this profile's device is
    /// gone. The `MP` is checked by the server at `finish` (nothing in the browser can check it,
    /// threat-model OPEN-11).
    pub(crate) async fn begin(
        transport: T,
        config: ClientConfig,
        state: DeviceState,
        signer: ExtSigner,
        mp: SecretString,
    ) -> Result<Self, Code> {
        if state.sign_alg != signer.sign_alg().code() || state.sign_pk != signer.public_key() {
            return Err(REENROL_REQUIRED);
        }
        let client = Client::new(transport, signer, config, state);
        let pre = client.prelogin().await.map_err(map_error)?;
        let (auth_key, kek) = derive_auth_key_and_kek(&mp, &pre.params).map_err(|e| e.code())?;
        drop(mp);
        let mut client = client;
        let challenge = client.login_challenge().await.map_err(map_error)?;
        let (expires_at, approval) = match challenge.ceremony.as_ref() {
            Some(c) => (c.expires_at, None),
            // No ceremony: a keyless account signs in with an approval (crypto §26.4, api.md §19.1
            // row 7). A build without keyless mode reads it as before: the device is gone.
            None if pvault_core::policy::COMPILED.allow_keyless => {
                let a = client
                    .login_approval_start(&challenge, &pre.params, &auth_key)
                    .await
                    .map_err(|e| match map_error(e) {
                        "device_revoked" => REENROL_REQUIRED,
                        c => c,
                    })?;
                (a.expires_at, Some(a))
            }
            None => return Err(REENROL_REQUIRED),
        };
        Ok(Self {
            client,
            expires_at,
            approval,
            challenge,
            kept: kek.clone_secret(),
            checked: pre.params,
            auth_key,
            kek,
            kdf_changed: pre.notice == KdfNotice::Changed,
        })
    }

    /// The `login` assertion ceremony (empty with an approval).
    pub(crate) fn ceremony_json(&self) -> String {
        self.challenge
            .ceremony
            .as_ref()
            .map(ceremony_json)
            .unwrap_or_default()
    }

    /// A keyless account's approval: `{code, expires_at, fingerprint}` (show the code on this page);
    /// `None` on a keyed account.
    pub(crate) fn approval_json(&self) -> Option<String> {
        self.approval.as_ref().map(approval_json)
    }

    /// The approval's state, polled every 2 s.
    pub(crate) async fn approval_state(&self) -> Result<&'static str, Code> {
        let a = self.approval.as_ref().ok_or("no_approval")?;
        self.client
            .approval_state(a)
            .await
            .map(approval_state_code)
            .map_err(map_error)
    }

    /// Finishes an approved keyless sign-in: `auth/login` again with `approval_id`, the `AuthKey`
    /// and a fresh device signature (api.md §19.1 row 8), then a sync.
    pub(crate) async fn finish_approved(self) -> Result<Session<T>, Code> {
        if expired(&self.client.config().clock, self.expires_at) {
            return Err("approval_expired");
        }
        let Self {
            mut client,
            expires_at: _,
            approval,
            challenge,
            checked,
            auth_key,
            kek,
            kept,
            kdf_changed: _,
        } = self;
        let approval = approval.ok_or("no_approval")?;
        client
            .login_approved(challenge, &approval, &checked, auth_key, kek)
            .await
            .map_err(|e| match map_error(e) {
                "device_revoked" => REENROL_REQUIRED,
                c => c,
            })?;
        start_session(client, *checked.params(), kept).await
    }

    /// Posts the assertion to `/v1/ceremonies/{id}`, then `auth/login` with `ceremony_id`, then a sync.
    /// `device_revoked` (the device was revoked meanwhile) is [`REENROL_REQUIRED`]; a refused `MP`
    /// after a changed KDF record is `kdf_changed_mp_refused` (as in the extension).
    /// `ceremony_expired` (keys dropped, no request) once the ceremony's `expires_at` passed. If the
    /// client refuses the session the server created (`not_a_web_session`, [`UNEXPECTED_TOKEN`]),
    /// that session is ended before the error is returned.
    pub(crate) async fn finish(self, credential_json: &str) -> Result<Session<T>, Code> {
        if expired(&self.client.config().clock, self.expires_at) {
            return Err("ceremony_expired");
        }
        let credential = credential(credential_json)?;
        let Self {
            mut client,
            expires_at: _,
            approval: _,
            challenge,
            checked,
            auth_key,
            kek,
            kept,
            kdf_changed,
        } = self;
        let ceremony = challenge.ceremony.clone().ok_or(REENROL_REQUIRED)?;
        client
            .answer_ceremony(&ceremony, &credential)
            .await
            .map_err(map_error)?;
        client
            .login(challenge, &checked, auth_key, kek, None)
            .await
            .map_err(|e| match map_error(e) {
                "device_revoked" => REENROL_REQUIRED,
                "invalid_credentials" if kdf_changed => "kdf_changed_mp_refused",
                c => c,
            })?;
        start_session(client, *checked.params(), kept).await
    }
}

// --- the signed-in viewer -------------------------------------------------------------------------

/// One use of one sensitive item, granted by [`Session::reauthenticate`] (D24, crypto §10).
#[derive(Clone, Copy)]
struct Grant {
    vault_id: VaultId,
    item_id: ItemId,
    at_ms: u64,
}

/// A signed-in viewer: the core client (cookie session, keys, verified vaults in RAM).
pub(crate) struct Session<T> {
    client: Client<T, ExtSigner>,
    params: KdfParams,
    /// The sign-in's `KEK`, for the D24 re-auth compare; `None` once the session ended.
    kek: Option<Kek>,
    reauth: Option<Grant>,
    reauth_failures: u8,
    /// Pastes sealed and waiting for their upload (D72 P6, `crate::client::pastes`); RAM only.
    paste: crate::client::pastes::PasteRam,
}

impl<T: Transport> Session<T> {
    /// The client and the sealed pastes, for the paste calls (`crate::client::pastes`, D72 P6: the
    /// viewer's narrow write exception covers pastes only, never items).
    pub(crate) fn paste_parts(
        &mut self,
    ) -> (
        &mut Client<T, ExtSigner>,
        &mut crate::client::pastes::PasteRam,
    ) {
        (&mut self.client, &mut self.paste)
    }

    /// The persisted device state. Save it (IndexedDB) after sign-in, enrolment and every sync.
    pub(crate) fn device_state(&self) -> Vec<u8> {
        self.client.device_state().encode()
    }

    /// The account's username.
    pub(crate) fn username(&self) -> &str {
        &self.client.device_state().username
    }

    /// `{kind, token_expires_at, absolute_expires_at, account_state}` (ms), no token. `null` fields
    /// never appear: a session exists while this object does.
    pub(crate) fn session_json(&self) -> Result<String, Code> {
        let s = self.client.session().ok_or("locked")?;
        Ok(super::to_json(&serde_json::json!({
            "kind": s.kind,
            "token_expires_at": s.token_expires_at,
            "absolute_expires_at": s.absolute_expires_at,
            "account_state": s.account_state,
        })))
    }

    /// When the token needs a refresh (ms).
    pub(crate) fn token_expires_at(&self) -> Result<i64, Code> {
        Ok(self.client.session().ok_or("locked")?.token_expires_at)
    }

    /// When the session ends: `MP` + YubiKey again after that (ms).
    pub(crate) fn absolute_expires_at(&self) -> Result<i64, Code> {
        Ok(self.client.session().ok_or("locked")?.absolute_expires_at)
    }

    /// The sync right after sign-in: on failure the server session is ended at once (best effort)
    /// and the keys dropped, so a session the page never got doesn't stay alive on the cookie.
    async fn first_sync(&mut self) -> Result<(), Code> {
        if let Err(c) = self.sync().await {
            self.client.lock().await;
            return Err(c);
        }
        Ok(())
    }

    /// The open delayed actions (api.md §19.2), for read-only banners (the viewer never cancels:
    /// crypto §26.2). JSON array of the action objects.
    pub(crate) async fn actions_json(&mut self) -> Result<String, Code> {
        let a = self.client.actions(true).await.map_err(map_error)?;
        Ok(super::to_json(&a))
    }

    /// The ended delayed actions still worth a notice (D89), as a JSON array of the action objects:
    /// core's `ended_notices` over `GET /v1/actions` (all). Read-only, like `actions_json`.
    pub(crate) async fn action_notices_json(&mut self) -> Result<String, Code> {
        let all = self.client.actions(false).await.map_err(map_error)?;
        let me = self.client.device_state().device_id;
        let now = i64::try_from(self.now_ms()).unwrap_or(i64::MAX);
        let notices = pvault_core::client::ended_notices(&all, &me, now);
        Ok(super::to_json(&notices))
    }

    /// Sync and verify (api.md §5.2). Report JSON as the extension's.
    pub(crate) async fn sync(&mut self) -> Result<String, Code> {
        let r = self.client.sync().await.map_err(map_error)?;
        Ok(sync_json(&r))
    }

    /// Refreshes the cookie's token when it expires within a minute (api.md §4.8).
    pub(crate) async fn ensure_fresh(&mut self) -> Result<(), Code> {
        let r = self.client.ensure_fresh().await.map_err(map_error);
        self.still_web(r).await
    }

    /// Refreshes the cookie's token now.
    pub(crate) async fn refresh(&mut self) -> Result<(), Code> {
        let r = self.client.refresh().await.map_err(map_error);
        self.still_web(r).await
    }

    /// After a refresh: a session object that is no longer a cookie-only `web` one (a token in it)
    /// ends the session (keys dropped, `session/end` best effort) and fails with that code; every
    /// later call then fails `locked`/`not_signed_in`.
    async fn still_web(&mut self, r: Result<(), Code>) -> Result<(), Code> {
        r?;
        if let Err(c) = check_web_session(&self.client) {
            self.kek = None;
            self.reauth = None;
            self.client.discard_session_token();
            self.client.lock().await;
            return Err(c);
        }
        Ok(())
    }

    fn rows(&self) -> Result<Vec<ViewRow>, Code> {
        let mut rows = Vec::new();
        for v in self.client.vault_ids() {
            for (item_id, overview) in self.client.overviews(&v).map_err(map_error)? {
                rows.push(ViewRow {
                    vault_id: v,
                    item_id,
                    overview,
                });
            }
        }
        Ok(rows)
    }

    /// The account's theme (data-model §2.9), `"graphite"` (default), `"signal"` or `"kreatura"`; `None` while it
    /// isn't known yet (no settings item before the first sync: keep the cached one). Read-only.
    pub(crate) fn theme(&self) -> Result<Option<String>, Code> {
        Ok(self
            .client
            .theme_known()
            .map_err(map_error)?
            .map(|t| t.as_str().to_owned()))
    }

    /// A login's icon as square RGBA at its stored size (64×64, or legacy 32×32; data-model §17),
    /// `None` when it has none or it fails the stored
    /// check. Read-only: the viewer never writes icons.
    pub(crate) fn item_icon(
        &self,
        vault_id: &VaultId,
        item_id: &ItemId,
    ) -> Result<Option<Vec<u8>>, Code> {
        Ok(self
            .client
            .item_icon_pixels(vault_id, item_id)
            .map_err(map_error)?
            .map(pvault_core::icon::IconPixels::into_rgba))
    }

    /// The list: JSON `[{vault_id, item_id, type, title, subtitle, hosts, has_totp, sensitive,
    /// favourite, archived, icon}]`, every item type. No secret.
    pub(crate) fn search(&self, query: &str) -> Result<String, Code> {
        Ok(views::search_json(&self.rows()?, query))
    }

    fn parts(&self, vault_id: &VaultId, item_id: &ItemId) -> Result<(Overview, Details), Code> {
        let (ov, det) = self.client.item(vault_id, item_id).map_err(map_error)?;
        if ov.common.is_trashed() || views::kind_name(&ov.body).is_none() {
            return Err("unknown_item");
        }
        Ok((ov, det))
    }

    /// [`parts`](Self::parts) for a value: an item a newer version saved (data-model §1.2 rule 3) is
    /// shown but gives no value ([`NEWER_VERSION`]), as the extension's `details_of` refuses it.
    fn value_parts(
        &self,
        vault_id: &VaultId,
        item_id: &ItemId,
    ) -> Result<(Overview, Details), Code> {
        let (ov, det) = self.parts(vault_id, item_id)?;
        if ov.version.needs_newer_reader() || det.version.needs_newer_reader() {
            return Err(NEWER_VERSION);
        }
        Ok((ov, det))
    }

    /// One item's detail: JSON without any `details` value.
    pub(crate) fn item(&self, vault_id: &VaultId, item_id: &ItemId) -> Result<String, Code> {
        let (ov, det) = self.parts(vault_id, item_id)?;
        views::detail_json(vault_id, item_id, &ov, &det)
    }

    /// D24: a concealed value (or the TOTP code) of a sensitive item needs this item's re-auth grant,
    /// at most [`REAUTH_GRANT_MS`] old; any grant is used up here (as the extension's gate).
    fn gate(&mut self, vault_id: &VaultId, item_id: &ItemId, ov: &Overview) -> Result<(), Code> {
        if !ov.common.details_need_reauth() {
            return Ok(());
        }
        let now = self.now_ms();
        match self.reauth.take() {
            Some(g)
                if g.vault_id == *vault_id
                    && g.item_id == *item_id
                    && g.at_ms <= now
                    && now - g.at_ms <= REAUTH_GRANT_MS =>
            {
                Ok(())
            }
            _ => Err("reauth_required"),
        }
    }

    /// The `MP` typed again for one use of a sensitive item (D24, crypto §10), exactly as the
    /// extension's `reauthenticate`: `KEK` re-derived with this sign-in's record (no server call),
    /// compared in constant time; grants the next value of `(vault, item)` within
    /// [`REAUTH_GRANT_MS`]. `invalid_credentials`, then `reauth_locked` from the [`REAUTH_TRIES`]th
    /// wrong one on (until the session ends).
    pub(crate) fn reauthenticate(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        mp: SecretString,
    ) -> Result<(), Code> {
        self.reauth = None;
        if self.reauth_failures >= REAUTH_TRIES {
            return Err("reauth_locked");
        }
        if self.kek.is_none() {
            return Err("locked");
        }
        self.parts(&vault_id, &item_id)?;
        let account_id = self.client.device_state().account_id;
        let checked =
            check_prelogin(&account_id, &self.params.to_bytes(), None).map_err(|e| e.code())?;
        let (_, kek) = derive_auth_key_and_kek(&mp, &checked.params).map_err(|e| e.code())?;
        drop(mp);
        // `Kek`'s `PartialEq` is constant-time.
        if self.kek.as_ref() != Some(&kek) {
            self.reauth_failures += 1;
            return Err(if self.reauth_failures >= REAUTH_TRIES {
                "reauth_locked"
            } else {
                "invalid_credentials"
            });
        }
        self.reauth_failures = 0;
        self.reauth = Some(Grant {
            vault_id,
            item_id,
            at_ms: self.now_ms(),
        });
        Ok(())
    }

    /// One field's value, on demand (ids as in the detail's `fields`). **A secret.** `otp` is the
    /// current TOTP code. A concealed value of a sensitive item needs `reauthenticate` first.
    /// Errors: `no_such_field`, `binary_value`, `no_totp`, `reauth_required`, `unknown_item`,
    /// [`NEWER_VERSION`].
    pub(crate) fn copy_value(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        field: &str,
    ) -> Result<Zeroizing<String>, Code> {
        let (ov, det) = self.value_parts(&vault_id, &item_id)?;
        let fields = views::field_views(&ov, &det);
        let concealed = views::is_concealed(&fields, field).ok_or("no_such_field")?;
        if concealed {
            self.gate(&vault_id, &item_id, &ov)?;
        }
        if field == kinds::OTP {
            let (code, _, _) = self.totp_of(&det)?;
            return Ok(secret_str(code.expose_secret()));
        }
        let v = views::reveal_field(&ov, &det, field)?;
        Ok(secret_str(v.expose_secret()))
    }

    /// The current TOTP code: JSON `{code, period, remaining_s}` (D24-gated). **The code is a
    /// secret.** `no_totp` for an item without a usable TOTP, [`NEWER_VERSION`].
    pub(crate) fn totp(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
    ) -> Result<Zeroizing<String>, Code> {
        let (ov, det) = self.value_parts(&vault_id, &item_id)?;
        self.gate(&vault_id, &item_id, &ov)?;
        let (code, period, remaining_s) = self.totp_of(&det)?;
        #[derive(Serialize)]
        struct Out<'a> {
            code: &'a str,
            period: u32,
            remaining_s: u32,
        }
        Ok(secret_json(
            &Out {
                code: code.expose_secret(),
                period,
                remaining_s,
            },
            code.expose_secret().len(),
        ))
    }

    /// The codes list (api.md §22 `otpList()`, D111 AP-D4, TM-R61): JSON `[{vault_id, item_id, title,
    /// issuer, label, digits, period, sensitive, code, remaining_s}]`, sorted by title (audit C7).
    /// **TOTP only**: HOTP logins are left out (the viewer can't write the counter, AP-D4). Archived
    /// and trashed logins are left out. A sensitive login (D24) is listed with `code`, `issuer`,
    /// `label`, `digits` and `period` `null` and never gets a code here: its code comes from `totp`
    /// after `reauthenticate`. An item a newer version saved, or an `otp` that can't make a code, has
    /// `code: null`. Codes only, never a seed (AP-D1). **The codes are secrets.**
    pub(crate) fn otp_list(&self) -> Result<Zeroizing<String>, Code> {
        let rows = self
            .client
            .otp_list(self.now_ms() / 1000)
            .map_err(map_error)?;
        // An item a newer version saved gives no value (data-model §1.2 rule 3, as `totp`).
        let mut newer = Vec::new();
        for e in rows.iter().filter(|e| e.code.is_some()) {
            let (ov, det) = self
                .client
                .item(&e.vault_id, &e.item_id)
                .map_err(map_error)?;
            if ov.version.needs_newer_reader() || det.version.needs_newer_reader() {
                newer.push((e.vault_id, e.item_id));
            }
        }
        Ok(views::otp_list_json(&rows, |v, i| {
            newer.contains(&(*v, *i))
        }))
    }

    /// A login's passkeys, read only (api.md §22 `passkeys(itemId)`, AP-D4): JSON
    /// `[{credential_id_b64, rp_id, user_name, user_display_name, label, created_at, last_used_at}]`
    /// in the item's order (`created_at` in ms, `last_used_at` a UTC day in ms or `null`); `[]` for a
    /// login without passkeys or another item type. Metadata only, no key material; not a secret.
    /// Errors: `unknown_item`.
    pub(crate) fn passkeys(&self, vault_id: &VaultId, item_id: &ItemId) -> Result<String, Code> {
        self.parts(vault_id, item_id)?;
        let list = self
            .client
            .passkey_list(vault_id, item_id)
            .map_err(map_error)?;
        Ok(views::passkeys_json(&list))
    }

    fn totp_of(&self, det: &Details) -> Result<(SecretString, u32, u32), Code> {
        let DetailsBody::Login(l) = &det.body else {
            return Err("no_totp");
        };
        totp_now(l, self.now_ms() / 1000)
    }

    fn now_ms(&self) -> u64 {
        (self.client.config().clock)()
    }

    /// Drops this session's own copy of the `KEK` (and the re-auth state) and gives back the client,
    /// so nothing of it is alive while a closing call awaits the network (review W2).
    fn into_client(self) -> Client<T, ExtSigner> {
        let Self {
            client,
            params: _,
            kek,
            reauth: _,
            reauth_failures: _,
            paste,
        } = self;
        drop(kek);
        // Sealed pastes hold plaintext: gone before the closing call awaits the network too.
        drop(paste);
        client
    }

    /// [`into_client`](Self::into_client) plus the client's own keys (`KEK`, `AuthKey`, vault keys,
    /// records), keeping only the session and the device key: all a self-revoke needs.
    pub(super) fn into_forgetting(self) -> Client<T, ExtSigner> {
        let mut client = self.into_client();
        client.drop_keys_keep_session();
        client
    }

    /// Lock (api.md §4.10, crypto §11): drops the keys, then `session/end {reason: "lock"}` (best
    /// effort). The page then reloads (the only reliable wipe in a browser).
    pub(crate) async fn lock(self) {
        self.into_client().lock().await;
    }

    /// Sign out: drops the keys, then `session/end {reason: "logout"}` (best effort; the server also
    /// expires the cookie). The device stays enrolled; the page then reloads.
    pub(crate) async fn sign_out(self) {
        self.into_client().end_session().await;
    }

    /// "Forget this browser" (api.md §4.10 logout, owner 2026-11-18): revokes this device on the
    /// server (`POST /v1/devices/{own id}/revoke`, device-op `0x01`, no step-up: a self-revoke, which
    /// a `web` session may do, §4.16; it also ends the device's sessions), then drops the keys. If the
    /// revoke fails (offline, refused), the keys are dropped anyway, the session is ended with `logout`
    /// (best effort) and the error is returned: the page still wipes its storage, and the device stays
    /// in the desktop app's device list until it is revoked there.
    /// The keys (this session's and the client's) are dropped before the revoke goes out.
    pub(crate) async fn forget_device(self) -> Result<(), Code> {
        let mut client = self.into_forgetting();
        match client.logout().await {
            Ok(()) => Ok(()),
            Err(e) => {
                client.end_session().await;
                Err(map_error(e))
            }
        }
    }
}

/// A copy of a secret string in an exact-size wiping buffer.
fn secret_str(v: &str) -> Zeroizing<String> {
    let mut s = Zeroizing::new(String::with_capacity(v.len()));
    s.push_str(v);
    s
}
