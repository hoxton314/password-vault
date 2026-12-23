//! The extension's session logic, generic over the transport so it runs natively in tests. The
//! `wasm-bindgen` classes in [`super::js`] are thin wrappers around these functions.
//!
//! Every flow is `pvault_core::client`'s: enrolment (api.md §4.4), the `MP` login (§4.3), sync and
//! verification (§5.2), commits (§5.3), lock and logout (§4.10). This module only picks the items and
//! fields the extension asks for, and enforces what the extension may get (url-matching.md §8, D24).

use pvault_core::client::{
    Client, ClientConfig, DeviceSigner, DeviceState, Enrolment as CoreEnrolment, Error, ItemEdit,
    Platform, Setup, SyncReport, Transport,
};
use pvault_core::device::SignAlg;
use pvault_core::encoding::{DeviceId, ItemId, VaultId};
use pvault_core::kdf::{KdfNotice, KdfParams, Kek, check_prelogin, derive_auth_key_and_kek};
use pvault_core::manifest::ChainEvent;
use pvault_core::matcher::{
    Matcher, MatcherConfig, Scheme, normalise, normalise_origin, normalise_top, registrable_domain,
    validate_allowed_frame_origin,
};
use pvault_core::model::{
    AllowedFrameOrigin, AttemptId, CommonDetails, CommonOverview, Details, DetailsBody, Extra,
    FrameOriginEntry, HistoryReason, HistoryVia, LoginDetails, LoginOverview, OtpAlg, OtpKind,
    Overview, OverviewBody, UrlEntry, WebEntry, WebMode,
};
use pvault_core::otp::{
    Digits, OtpAlgorithm, OtpSecret, Period, totp as totp_code, totp_seconds_remaining,
};
use pvault_core::persist::PersistError;
use pvault_core::rng::OsRng;
use pvault_core::secret::{SecretBytes, SecretString};
use serde::Serialize;
use zeroize::Zeroizing;

use super::signer::ExtSigner;
use super::view::{self, Row, Use};
use crate::Code;

// Passkey provider (PLAN §4 "Passkeys (D5b)", TM-R26): more `Session` methods.
mod passkey;
// Rotation queue and vault health (Phase 6, docs/PHASE6-IPC.md §5): more `Session` methods.
mod rotation;
// Identity fill and save (form-fill.md §11, F3): more `Session` methods.
mod card;
mod identity;
// Custom form recipes (form-fill.md §14, F5).
mod recipe;
#[cfg_attr(
    not(any(
        all(target_arch = "wasm32", feature = "extension"),
        all(test, not(target_arch = "wasm32"))
    )),
    allow(unused_imports)
)]
pub(crate) use passkey::Frame;

/// The stable code of a client error at the JS boundary. Every transport failure is `transport`
/// (the extension's `send` rejected or broke); server errors keep their api.md §1.7 code.
pub(crate) fn code(e: &Error) -> Code {
    match e {
        Error::Transport(_) => "transport",
        other => other.code(),
    }
}

fn ce(e: Error) -> Code {
    code(&e)
}

// --- device states -------------------------------------------------------------------------------

/// Unlock's answer when this browser must be set up again (enrolled anew, keeping its stored state as
/// `previous`, P4B-1): the stored state is from before the WebCrypto key (an Ed25519 seed wrapped by
/// `KEK`, Phase 4's first build), or the device key in IndexedDB is gone or isn't the registered one.
/// The extension says "set up this browser again"; the stale device can be revoked from the desktop
/// app's device list.
pub(crate) const REENROL_REQUIRED: Code = "reenrol_required";

/// Decodes a stored device state and checks it is an `extension` device. Both kinds are accepted here,
/// so an old state can still be carried into a re-enrolment; [`Session::unlock`] refuses the old kind
/// ([`is_software_key_state`]).
pub(crate) fn decode_state(bytes: &[u8]) -> Result<DeviceState, Code> {
    let s = DeviceState::decode(bytes).map_err(|e| match e {
        PersistError::NewerVersion { .. } => e.code(),
        PersistError::Malformed(_) => "bad_device_state",
    })?;
    if s.platform != Platform::Extension || SignAlg::from_code(s.sign_alg).is_err() {
        return Err("bad_device_state");
    }
    if s.device_key_blob.is_some() && !is_software_key_state(&s) {
        return Err("bad_device_state");
    }
    Ok(s)
}

/// A state from before the WebCrypto key: an Ed25519 seed wrapped by `KEK` in the state itself.
/// Unlock refuses it with [`REENROL_REQUIRED`] (project lead, 2026-11-17: no old path is kept).
pub(crate) fn is_software_key_state(s: &DeviceState) -> bool {
    s.device_key_blob.is_some() && s.sign_alg == SignAlg::Ed25519.code()
}

/// Review D65B-4: once unlock refused an old-kind state, the extension keeps that state only for a
/// later re-enrolment's carry-over (remembered record, verifier state, event cursor, account id: what
/// [`Enrolling::begin`] and `Client::carry_over` read). The `KEK`-wrapped seed in it would let a copied
/// profile test `MP` guesses offline, so it is dropped at once. `Some(new state)` for an old-kind state,
/// `None` for anything else (left as it is).
pub(crate) fn strip_legacy_key(bytes: &[u8]) -> Result<Option<Vec<u8>>, Code> {
    let mut s = decode_state(bytes)?;
    if !is_software_key_state(&s) {
        return Ok(None);
    }
    s.device_key_blob = None;
    Ok(Some(s.encode()))
}

// --- enrolment ------------------------------------------------------------------------------------

/// A YubiKey ceremony (keyed account) or an approval with a typed code (keyless, crypto §26.4).
enum EnrolWay {
    Keyed(CoreEnrolment),
    Keyless(pvault_core::client::KeylessEnrolment),
}

/// An enrolment between `begin` and `finish` (api.md §4.4).
pub(crate) struct Enrolling<T> {
    setup: Setup<T, ExtSigner>,
    enrolment: EnrolWay,
    /// The record the keys were derived with (the session's, for the D24 re-auth).
    params: KdfParams,
    /// This enrolment's `KEK`, kept for the D24 re-auth (crypto §10).
    kek: Kek,
    /// The device state of this browser's earlier enrolment, carried into the new one (P4B-1).
    previous: Option<DeviceState>,
}

impl<T: Transport> Enrolling<T> {
    /// Pre-login, Argon2id, `enrol/begin` as platform `extension` with `signer`, the extension's new
    /// WebCrypto device key (crypto §8.1; enrolment always makes a fresh one).
    ///
    /// `previous` is this browser's stored device state when it enrols again (after unlock answered
    /// [`REENROL_REQUIRED`]): the pre-login is checked against its remembered record and account
    /// (crypto §2.3: `account_id_changed`, `kdf_downgraded`), and [`finish`](Self::finish) carries its
    /// remembered record, HWMs and `last_restore` into the new state, so the server can't use a
    /// re-enrolment to make this a fresh device (review P4B-1). Only "forget this server" (the
    /// extension deletes the state, then `previous` is `None`) starts from nothing.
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
        let setup = Setup::new(
            transport,
            signer,
            config,
            device_id,
            Platform::Extension,
            device_name,
        );
        let mut pre = setup.prelogin(username).await.map_err(ce)?;
        if let Some(p) = &previous {
            let remembered = p.remembered().map_err(ce)?;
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
            .map_err(ce)?
        {
            pvault_core::client::EnrolStart::Ceremony(e) => EnrolWay::Keyed(e),
            pvault_core::client::EnrolStart::Approval(e) => EnrolWay::Keyless(e),
        };
        Ok(Self {
            setup,
            enrolment,
            params: *pre.params.params(),
            kek: kept,
            previous,
        })
    }

    /// The device key fingerprint the server bound (`"1a2b 3c4d 5e6f 7a8b"`); the ceremony page shows
    /// the same.
    pub(crate) fn fingerprint(&self) -> &str {
        match &self.enrolment {
            EnrolWay::Keyed(e) => &e.fingerprint,
            EnrolWay::Keyless(e) => &e.approval.fingerprint,
        }
    }

    /// A keyless account's approval: `{approval_id, code, expires_at, fingerprint}` JSON (show the code in the
    /// extension only); `None` for a keyed account.
    pub(crate) fn approval_json(&self) -> Option<String> {
        match &self.enrolment {
            EnrolWay::Keyless(e) => Some(view::to_json(&serde_json::json!({
                "approval_id": e.approval.approval_id.to_b64url(),
                "code": e.approval.code.display(),
                "expires_at": e.approval.expires_at,
                "fingerprint": e.approval.fingerprint,
            }))),
            EnrolWay::Keyed(_) => None,
        }
    }

    /// The approval's state (`waiting`, `approved`, `denied`, `expired`, `used`), polled every 2 s.
    pub(crate) async fn approval_state(&self) -> Result<&'static str, Code> {
        use pvault_core::client::ApprovalState as A;
        let EnrolWay::Keyless(e) = &self.enrolment else {
            return Err("no_approval");
        };
        Ok(
            match self.setup.approval_state(&e.approval).await.map_err(ce)? {
                A::Waiting => "waiting",
                A::Approved => "approved",
                A::Denied => "denied",
                A::Expired => "expired",
                A::Used => "used",
                A::Unknown => "unknown",
            },
        )
    }

    /// Finishes an approved keyless enrolment (the extension registers no approval key: it never
    /// approves, crypto §26.2) and runs the first sync.
    pub(crate) async fn finish_approved(self) -> Result<Session<T>, Code> {
        let EnrolWay::Keyless(e) = self.enrolment else {
            return Err("no_approval");
        };
        let mut client = self
            .setup
            .enrol_finish_approved(e, None, None)
            .await
            .map_err(ce)?;
        if let Some(p) = &self.previous {
            client.carry_over(p).map_err(ce)?;
        }
        let mut s = Session::new(client, self.params, self.kek);
        s.sync().await?;
        Ok(s)
    }

    /// The assertion ceremony as the server sent it: `{ceremony_id, kind, options, expires_at}`,
    /// `options` being the `PublicKeyCredentialRequestOptions` JSON (WebAuthn L3 `toJSON` form).
    pub(crate) fn ceremony_json(&self) -> String {
        let EnrolWay::Keyed(e) = &self.enrolment else {
            return String::new();
        };
        let c = &e.ceremony;
        view::to_json(&serde_json::json!({
            "ceremony_id": c.ceremony_id,
            "kind": c.kind,
            "options": c.options,
            "expires_at": c.expires_at,
        }))
    }

    /// Posts the YubiKey assertion, finishes the enrolment and runs the first sync.
    pub(crate) async fn finish(self, credential_json: &str) -> Result<Session<T>, Code> {
        let credential: serde_json::Value =
            serde_json::from_str(credential_json).map_err(|_| "bad_credential_json")?;
        let params = self.params;
        let kek = self.kek;
        let EnrolWay::Keyed(enrolment) = self.enrolment else {
            return Err("approval_required");
        };
        let mut client = self
            .setup
            .enrol_finish(enrolment, &credential)
            .await
            .map_err(ce)?;
        if let Some(p) = &self.previous {
            client.carry_over(p).map_err(ce)?;
        }
        let mut s = Session::new(client, params, kek);
        s.sync().await?;
        Ok(s)
    }
}

// --- the unlocked session -------------------------------------------------------------------------

/// How long a D24 re-auth grant stays usable (review P4B-4): long enough to pick the field after
/// typing the `MP`, short enough that an unused grant can't be spent later at an unattended browser.
pub(crate) const REAUTH_GRANT_MS: u64 = 60_000;

/// Wrong `MP`s `reauthenticate` takes before it refuses until the next unlock (review P4B-6; the
/// daemon's three tries per use, crypto §20).
pub(crate) const REAUTH_TRIES: u8 = 3;

/// One use of one sensitive item, granted by [`Session::reauthenticate`] (D24, crypto §10).
#[derive(Clone, Copy)]
struct Grant {
    vault_id: VaultId,
    item_id: ItemId,
    /// Device clock (ms) when the `MP` was checked.
    at_ms: u64,
}

/// An unlocked extension session: the core client (session token, keys, verified vaults in RAM) and
/// the matcher.
pub(crate) struct Session<T> {
    client: Client<T, ExtSigner>,
    matcher: Matcher,
    /// The `KdfParams` of this unlock, for the D24 re-auth (not a secret).
    params: KdfParams,
    /// This unlock's `KEK`, the D24 re-auth's reference (crypto §10: re-derived `KEK` compared in
    /// constant time with the session's). Wiped with the session.
    kek: Kek,
    /// The pending re-auth grant: one use, [`REAUTH_GRANT_MS`], gone with the session (lock).
    reauth: Option<Grant>,
    /// Wrong `MP`s at `reauthenticate` since the last right one.
    reauth_failures: u8,
    /// Passkey creates by request id, prepared or committed (review P4C-4, session/passkey.rs).
    passkey_creates: Vec<(String, passkey::CreateState)>,
    /// The passkey of the last successful `passkey_get`, not yet recorded as used (AP-D3,
    /// data-model §21.2): `passkey_record_use` writes its `last_used_at` and clears it.
    passkey_used: Option<(VaultId, ItemId, Vec<u8>)>,
    /// Rotation and health state in RAM (attempts started here, HIBP results), session/rotation.rs.
    rotation: rotation::Ram,
    /// Item icon writes of this extension instance (data-model §17): one per item per minute, a small
    /// global cap. Lock ends the session (and the offscreen document), and the limiter with it.
    icon_limiter: pvault_core::icon::IconRateLimiter,
    /// Field-correction writes of this extension instance (form-fill.md §10.5): 10 a minute.
    correction_limiter: pvault_core::formfill::teach::CorrectionRateLimiter,
    /// Pastes sealed and waiting for their upload (D72, `super::pastes`); RAM only.
    paste: super::pastes::PasteRam,
    /// [`sync_failure_class`] of the last failed sync.
    last_sync_failure: Option<&'static str>,
}

impl<T: Transport> Session<T> {
    /// `theme`: the account's theme from the synced vault, `"graphite"` (default), `"signal"` or `"kreatura"`;
    /// `None` while it isn't known yet (no settings item before the first sync).
    pub(crate) fn theme(&self) -> Result<Option<String>, Code> {
        Ok(self
            .client
            .theme_known()
            .map_err(ce)?
            .map(|t| t.as_str().to_owned()))
    }

    /// `setTheme`: sets the account's theme (an ordinary commit, extension role). `true` when it
    /// changed. Anything but a known theme id is `unknown_value` and writes nothing.
    pub(crate) async fn set_theme(&mut self, value: &str) -> Result<bool, Code> {
        let theme = pvault_core::theme::Theme::from_known(value).ok_or("unknown_value")?;
        Ok(self.client.set_theme(theme).await.map_err(ce)?.is_some())
    }

    /// `isNeverSave` (D115, form-fill §13.2): whether new logins on `url`'s host aren't offered for
    /// saving. `false` for anything that isn't a web page.
    pub(crate) fn is_never_save(&self, url: &str) -> bool {
        self.client.is_never_save(url)
    }

    /// `setNeverSave`: puts `url`'s host on the account's list or takes it off (an ordinary commit).
    /// `true` when it changed; `bad_url`, `too_many`.
    pub(crate) async fn set_never_save(&mut self, url: &str, on: bool) -> Result<bool, Code> {
        Ok(self
            .client
            .set_never_save(url, on)
            .await
            .map_err(ce)?
            .is_some())
    }

    /// The item, checked to be in `vault_id` (`unknown_item` otherwise).
    fn icon_item(&self, vault_id: &VaultId, item_id: &ItemId) -> Result<(), Code> {
        let v = self.client.vault(vault_id).map_err(ce)?;
        if v.records.contains_key(item_id) {
            Ok(())
        } else {
            Err("unknown_item")
        }
    }

    /// `iconWanted` (data-model §17): whether a fill or save on the top-level page `page_url` could
    /// write this login's icon (https, host rule, writable, not trashed/archived, icon missing or
    /// older than 30 days). `false` for anything unknown. Call it before reading `_favicon`.
    pub(crate) fn icon_wanted(&self, vault_id: &VaultId, item_id: &ItemId, page_url: &str) -> bool {
        self.icon_item(vault_id, item_id).is_ok()
            && self
                .client
                .item_icon_wanted(item_id, page_url, now_ms(&self.client))
    }

    /// `setItemIcon`: the favicon `png` of the top-level page `page_url`, after a fill or save of this
    /// login there. `true` when it was written, `false` when nothing changed. Refusals are codes only
    /// (`icon_*`, `read_only_item`, `unknown_item`); `icon_rate_limited` past one write per item per
    /// minute or the global cap (counted only for writes that would go out).
    pub(crate) async fn set_item_icon(
        &mut self,
        vault_id: &VaultId,
        item_id: ItemId,
        page_url: &str,
        png: &[u8],
    ) -> Result<bool, Code> {
        self.icon_item(vault_id, &item_id)?;
        let now = now_ms(&self.client);
        // The rate limit before the PNG is decoded; counted only for a write that goes out.
        self.icon_limiter
            .check(&item_id, now)
            .map_err(|e| e.code())?;
        let Some(w) = self
            .client
            .set_item_icon_prepare(item_id, page_url, png, now)
            .map_err(ce)?
        else {
            return Ok(false);
        };
        self.icon_limiter
            .try_acquire(w.item_id(), now)
            .map_err(|e| e.code())?;
        self.client.commit_item_icon(w).await.map_err(ce)?;
        Ok(true)
    }

    /// `removeItemIcon`: `true` when an icon was removed.
    pub(crate) async fn remove_item_icon(
        &mut self,
        vault_id: &VaultId,
        item_id: ItemId,
    ) -> Result<bool, Code> {
        self.icon_item(vault_id, &item_id)?;
        Ok(self
            .client
            .remove_item_icon(item_id)
            .await
            .map_err(ce)?
            .is_some())
    }

    /// `itemIcon`: the login's icon as square RGBA at its stored size (64×64, or legacy 32×32), or
    /// `None` when it has none or the
    /// stored bytes fail the check. Not a secret; keep decoded icons in RAM only.
    pub(crate) fn item_icon(
        &self,
        vault_id: &VaultId,
        item_id: &ItemId,
    ) -> Result<Option<Vec<u8>>, Code> {
        Ok(self
            .client
            .item_icon_pixels(vault_id, item_id)
            .map_err(ce)?
            .map(pvault_core::icon::IconPixels::into_rgba))
    }

    fn new(client: Client<T, ExtSigner>, params: KdfParams, kek: Kek) -> Self {
        Self {
            client,
            // The account's own no-sibling hosts (url-matching.md §8) have no settings item yet.
            matcher: Matcher::new(MatcherConfig::bundled()),
            params,
            kek,
            reauth: None,
            reauth_failures: 0,
            passkey_creates: Vec::new(),
            passkey_used: None,
            rotation: rotation::Ram::default(),
            icon_limiter: pvault_core::icon::IconRateLimiter::new(),
            correction_limiter: pvault_core::formfill::teach::CorrectionRateLimiter::new(),
            paste: super::pastes::PasteRam::default(),
            last_sync_failure: None,
        }
    }

    /// The client and the sealed pastes, for the paste calls (`super::pastes`, D72).
    pub(crate) fn paste_parts(
        &mut self,
    ) -> (&mut Client<T, ExtSigner>, &mut super::pastes::PasteRam) {
        (&mut self.client, &mut self.paste)
    }

    /// Pre-login (checked against the remembered record, crypto §2.3), Argon2id, the `MP` login signed
    /// by the WebCrypto device key `signer` (api.md §4.3), then a sync. The server's `AuthKey` check is
    /// the only `MP` check: nothing stored in the browser can tell a right `MP` from a wrong one
    /// (crypto §8.1, threat-model §14 OPEN-11).
    ///
    /// [`REENROL_REQUIRED`] (before any network call) when the stored state is the old kind
    /// ([`is_software_key_state`]) or `signer` isn't the registered key (`sign_alg` and public key).
    ///
    /// The pre-login answer is unauthenticated, so it never sends the extension back to enrolment
    /// (review P4B-1). The core's remembered-record checks run first (`account_id_changed`,
    /// `kdf_downgraded`, floor and ceiling); the login then runs with the served record, so an honest
    /// re-salt or cost upgrade just works (the first sync demands the signed change, crypto §2.3 "after
    /// unlock", else `kdf_mismatch`), and so does an `MP` changed on another device, typed new. When the
    /// record changed and the server refuses the `MP`, the answer is `kdf_changed_mp_refused` (the `MP`
    /// was probably changed on another device: type the new one); nothing is reset.
    pub(crate) async fn unlock(
        transport: T,
        config: ClientConfig,
        state: DeviceState,
        signer: ExtSigner,
        mp: SecretString,
    ) -> Result<Self, Code> {
        if is_software_key_state(&state)
            || state.sign_alg != signer.sign_alg().code()
            || state.sign_pk != signer.public_key()
        {
            return Err(REENROL_REQUIRED);
        }
        let mut client = Client::new(transport, signer, config, state);
        let pre = client.prelogin().await.map_err(ce)?;
        let (auth_key, kek) = derive_auth_key_and_kek(&mp, &pre.params).map_err(|e| e.code())?;
        drop(mp);
        let params = *pre.params.params();
        let kept = kek.clone_secret();
        let changed = pre.notice == KdfNotice::Changed;
        client
            .login_native(&pre.params, auth_key, kek, None)
            .await
            .map_err(|e| match code(&e) {
                "invalid_credentials" if changed => "kdf_changed_mp_refused",
                c => c,
            })?;
        let mut session = Session::new(client, params, kept);
        session.sync().await?;
        Ok(session)
    }

    /// The persisted device state (`DeviceState::encode`). Save it after unlock, enrolment and sync.
    pub(crate) fn device_state(&self) -> Vec<u8> {
        self.client.device_state().encode()
    }

    /// The account's username.
    pub(crate) fn username(&self) -> &str {
        &self.client.device_state().username
    }

    /// Sync and verify (api.md §5.2). A verification error (`rollback`, `fork`, …) comes back as its
    /// core code: lock and alert.
    pub(crate) async fn sync(&mut self) -> Result<String, Code> {
        match self.client.sync().await {
            Ok(r) => {
                self.last_sync_failure = None;
                Ok(sync_json(&r))
            }
            Err(e) => {
                self.last_sync_failure = Some(sync_failure_class(&e));
                Err(ce(e))
            }
        }
    }

    /// The account head this device verified first with no remembered chain state (a fresh
    /// enrolment, crypto §5.3, D105 (h)): `{seq, created_at_ms, writer_device_id,
    /// user_key_epoch}`. `None` for a session from an unlock or from a re-enrolment that carried
    /// its state over (those had verified a head before).
    pub(crate) fn first_verified_head_json(&self) -> Option<String> {
        self.client.first_verified_head().map(|h| {
            view::to_json(&serde_json::json!({
                "seq": h.seq,
                "created_at_ms": h.created_at_ms,
                "writer_device_id": h.writer_device_id.to_b64url(),
                "user_key_epoch": h.user_key_epoch,
            }))
        })
    }

    /// The open delayed actions (api.md §19.2, row 60) as a JSON array of the action objects, for
    /// read-only banners: the extension never approves or cancels (crypto §26.2, §26.4).
    /// `keyless_not_allowed` in a build without keyless mode (no request is made).
    pub(crate) async fn actions_json(&mut self) -> Result<String, Code> {
        let a = self.client.actions(true).await.map_err(ce)?;
        Ok(view::to_json(&a))
    }

    /// The ended delayed actions still worth a notice (D89; api.md §19.2 `end_reason`), as a JSON
    /// array of the action objects: core's `ended_notices` over `GET /v1/actions` (all), so which
    /// ended actions qualify is decided in the core (`key_added`; `frozen` only for this device's
    /// own claims; ended within `ENDED_NOTICE_MS`). Read-only, like [`actions_json`](Self::actions_json).
    pub(crate) async fn action_notices_json(&mut self) -> Result<String, Code> {
        let all = self.client.actions(false).await.map_err(ce)?;
        let me = self.client.device_state().device_id;
        let now = i64::try_from(now_ms(&self.client)).unwrap_or(i64::MAX);
        let notices = pvault_core::client::ended_notices(&all, &me, now);
        Ok(view::to_json(&notices))
    }

    /// The class of the last failed [`sync`](Self::sync) (`None` after a good one): what the
    /// extension does about a sync it didn't ask for (a socket nudge, review fix M1).
    pub(crate) fn last_sync_failure(&self) -> Option<&'static str> {
        self.last_sync_failure
    }

    /// Refreshes the session token when it is due (api.md §4.8).
    pub(crate) async fn ensure_fresh(&mut self) -> Result<(), Code> {
        self.client.ensure_fresh().await.map_err(ce)
    }

    fn rows(&self) -> Result<Vec<Row>, Code> {
        let mut rows = Vec::new();
        for v in self.client.vault_ids() {
            for (item_id, overview) in self.client.overviews(&v).map_err(ce)? {
                rows.push(Row {
                    vault_id: v,
                    item_id,
                    overview,
                });
            }
        }
        Ok(rows)
    }

    /// `matchWeb` (url-matching.md §7.1, §8): JSON, no secret. Each entry also carries
    /// `rotation: {in_progress, unconfirmed}` (Phase 6, PHASE6-IPC §3).
    pub(crate) fn match_web(&self, url: &str, top_url: Option<&str>) -> Result<String, Code> {
        self.match_web_rotation(url, top_url)
    }

    /// The popup's search list: JSON, no secret.
    pub(crate) fn search(&self, query: &str) -> Result<String, Code> {
        Ok(view::search_json(&self.rows()?, query))
    }

    fn parts(&self, vault_id: &VaultId, item_id: &ItemId) -> Result<(Overview, Details), Code> {
        self.client.item(vault_id, item_id).map_err(ce)
    }

    /// D24: a sensitive item's secret (and a password change, P4B-2/3) needs this item's re-auth
    /// grant, at most [`REAUTH_GRANT_MS`] old (P4B-4); any grant is used up here.
    fn gate(&mut self, vault_id: &VaultId, item_id: &ItemId, ov: &Overview) -> Result<(), Code> {
        if !ov.common.details_need_reauth() {
            return Ok(());
        }
        let now = now_ms(&self.client);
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

    /// A re-auth grant for this item, whatever its D24 flag (the ID numbers of form-fill.md §11.3:
    /// every value, every time); any grant is used up here.
    fn gate_always(&mut self, vault_id: &VaultId, item_id: &ItemId) -> Result<(), Code> {
        let now = now_ms(&self.client);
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

    /// The `MP` typed again for one use of a sensitive item (D24, crypto §10): `KEK` re-derived with
    /// this unlock's record (no server call) and compared in constant time with the session's
    /// ([`mp_matches`](Self::mp_matches)). Grants the next secret read (or
    /// password change) of `(vault, item)` only, within [`REAUTH_GRANT_MS`]. A wrong `MP` is
    /// `invalid_credentials`; the [`REAUTH_TRIES`]th wrong one in a row is `reauth_locked`, and from
    /// then on every call is `reauth_locked` without checking anything until the session ends (lock,
    /// then a full `MP` unlock, which goes through the server's login, P4B-6).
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
        self.parts(&vault_id, &item_id)?;
        if !self.mp_matches(mp)? {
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
            at_ms: now_ms(&self.client),
        });
        Ok(())
    }

    /// Whether `mp` is this session's `MP` (crypto §10): `KEK` re-derived with this unlock's record and
    /// compared in constant time with the session's `KEK`. Pays one Argon2id; no server call.
    fn mp_matches(&self, mp: SecretString) -> Result<bool, Code> {
        let account_id = self.client.device_state().account_id;
        let checked =
            check_prelogin(&account_id, &self.params.to_bytes(), None).map_err(|e| e.code())?;
        let (_, kek) = derive_auth_key_and_kek(&mp, &checked.params).map_err(|e| e.code())?;
        drop(mp);
        // `Kek`'s `PartialEq` is constant-time (`ConstantTimeEq`).
        Ok(kek == self.kek)
    }

    /// `{username, password}` for a fill into the document `url` (in tab `top_url`). The matcher runs
    /// again for this item: `no_match` unless it matches (or, with `allow_sibling`, is a sibling: the
    /// popup's "Fill once" after its confirm sheet), `copy_only` for a cross-origin frame not allowed by
    /// the item (D49, TM-R25), `not_fill_eligible` for a details part this reader can't use. https logins
    /// never match http pages (D39). A secret: hand it to the content script and drop it.
    pub(crate) fn fill_values(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        url: &str,
        top_url: Option<&str>,
        allow_sibling: bool,
    ) -> Result<Zeroizing<String>, Code> {
        let (ov, det) = self.fill_parts(vault_id, item_id, url, top_url, allow_sibling)?;
        fill_json(&ov, &det)
    }

    /// The checks of [`fill_values`](Self::fill_values), shared with the rotation fills (Phase 6):
    /// the matcher again for this item, the D49 frame rule, fill eligibility, the D24 grant. Returns
    /// the item's parts.
    fn fill_parts(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        url: &str,
        top_url: Option<&str>,
        allow_sibling: bool,
    ) -> Result<(Overview, Details), Code> {
        let rows = self.rows()?;
        match view::use_of(&self.matcher, &rows, &vault_id, &item_id, url, top_url) {
            Use::Fill => {}
            Use::SiblingFill if allow_sibling => {}
            Use::SiblingFill | Use::NoMatch => return Err("no_match"),
            Use::CopyOnly => return Err("copy_only"),
        }
        let (ov, det) = self.parts(&vault_id, &item_id)?;
        if !ov.fill_eligible() || !det.fill_eligible() {
            return Err("not_fill_eligible");
        }
        self.gate(&vault_id, &item_id, &ov)?;
        Ok((ov, det))
    }

    /// TM-R25 manual fill: the popup's search result the owner picked for a page it doesn't match,
    /// after the popup's warning. `{username, password}` like [`fill_values`](Self::fill_values), with
    /// no matcher check by design, but only into an https top page (`topUrl` `None`) or an https frame
    /// of the top page's own origin (else `manual_fill_not_allowed`, concern C4), for a fill-eligible
    /// login (`not_fill_eligible`), with the D24 grant for a sensitive one (`reauth_required`).
    pub(crate) fn manual_fill_values(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        url: &str,
        top_url: Option<&str>,
    ) -> Result<Zeroizing<String>, Code> {
        let page = normalise(url, false).map_err(|_| "manual_fill_not_allowed")?;
        if page.scheme != Scheme::Https {
            return Err("manual_fill_not_allowed");
        }
        if let Some(t) = top_url {
            let top = normalise(t, false).map_err(|_| "manual_fill_not_allowed")?;
            if top.scheme != Scheme::Https || !page.same_origin(&top) {
                return Err("manual_fill_not_allowed");
            }
        }
        let (ov, det) = self.login_parts(&vault_id, &item_id)?;
        if !ov.fill_eligible() || !det.fill_eligible() {
            return Err("not_fill_eligible");
        }
        self.gate(&vault_id, &item_id, &ov)?;
        fill_json(&ov, &det)
    }

    /// One field, for the popup's copy button (the user picked the item; no context check). `username`,
    /// `password` (D24-gated) or `totp` (the current code, D24-gated). Logins only, not trashed.
    pub(crate) fn copy_value(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        field: &str,
    ) -> Result<Zeroizing<String>, Code> {
        let (ov, det) = self.login_parts(&vault_id, &item_id)?;
        match field {
            "username" => Ok(secret_str(
                login_of(&ov)?.username.as_deref().unwrap_or_default(),
            )),
            "password" => {
                self.gate(&vault_id, &item_id, &ov)?;
                let pw = details_of(&det)?.password.as_ref().ok_or("no_password")?;
                Ok(secret_str(pw.expose_secret()))
            }
            "totp" => {
                self.gate(&vault_id, &item_id, &ov)?;
                let (c, _, _) = self.totp_of(&det)?;
                Ok(secret_str(c.expose_secret()))
            }
            _ => Err("bad_field"),
        }
    }

    /// The current TOTP code: `{code, period, remaining_s}` (D24-gated). `no_totp` for a login without
    /// a usable TOTP (HOTP needs its counter saved after each use: not supported here).
    pub(crate) fn totp(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
    ) -> Result<Zeroizing<String>, Code> {
        let (ov, det) = self.login_parts(&vault_id, &item_id)?;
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

    fn login_parts(
        &self,
        vault_id: &VaultId,
        item_id: &ItemId,
    ) -> Result<(Overview, Details), Code> {
        let (ov, det) = self.parts(vault_id, item_id)?;
        if ov.common.is_trashed() {
            return Err("unknown_item");
        }
        login_of(&ov)?;
        details_of(&det)?;
        Ok((ov, det))
    }

    fn totp_of(&self, det: &Details) -> Result<(SecretString, u32, u32), Code> {
        let unix_s = now_ms(&self.client) / 1000;
        totp_now(details_of(det)?, unix_s)
    }

    /// What a submitted login means for the vault: `{"action":"same"}` when a login matching `url`
    /// already has this username and password, `{"action":"update", vault_id, item_id, sensitive}`
    /// when the best such login in a writable vault has another password, `{"action":"never"}` when
    /// the page's host is on the account's "Never here" list (D115), else `{"action":"new"}`.
    ///
    /// A **sensitive** login (D24) with this username is never compared (review P4B-2: the answer
    /// would be a password oracle for page script): it is an `update` candidate with `sensitive:
    /// true`, whatever the submitted password. The UI asks ("Update?"), and the commit needs the re-auth
    /// ([`update_password`](Self::update_password)).
    pub(crate) fn find_for_save(
        &self,
        url: &str,
        username: &str,
        password: &SecretString,
    ) -> Result<String, Code> {
        let rows = self.rows()?;
        let m = view::match_web(&self.matcher, &rows, url, None);
        let mut update = None;
        for (r, _, _) in &m.matches {
            let same_user = match &r.overview.body {
                OverviewBody::Login(l) => l.username.as_deref().unwrap_or("") == username,
                _ => false,
            };
            if !same_user {
                continue;
            }
            let sensitive = r.overview.common.details_need_reauth();
            if !sensitive {
                let (_, det) = self.parts(&r.vault_id, &r.item_id)?;
                let Ok(ld) = details_of(&det) else {
                    continue;
                };
                if ld.password.as_ref() == Some(password) {
                    return Ok(r#"{"action":"same"}"#.to_owned());
                }
            }
            if update.is_none() && self.writable(&r.vault_id) {
                update = Some((r.vault_id, r.item_id, sensitive));
            }
        }
        Ok(match update {
            Some((v, i, sensitive)) => view::to_json(&serde_json::json!({
                "action": "update",
                "vault_id": v.to_b64url(),
                "item_id": i.to_b64url(),
                "sensitive": sensitive,
            })),
            None if self.client.is_never_save(url) => r#"{"action":"never"}"#.to_owned(),
            None => r#"{"action":"new"}"#.to_owned(),
        })
    }

    fn writable(&self, vault_id: &VaultId) -> bool {
        self.client
            .vault(vault_id)
            .is_ok_and(|v| matches!(v.role.as_str(), "owner" | "write"))
    }

    /// The writable vaults of the verified account head, sorted by id.
    fn writable_vault_ids(&self) -> Vec<VaultId> {
        self.client
            .vault_ids()
            .into_iter()
            .filter(|v| self.writable(v))
            .collect()
    }

    /// The popup's vault picker for a save: JSON `[{vault_id, name}]` of the writable vaults, `name`
    /// from each vault's settings item (display only; only the Keyring vault's exact name keeps it
    /// from being the default, `save_vault`).
    pub(crate) fn writable_vaults(&self) -> Result<String, Code> {
        let mut out = Vec::new();
        for v in self.writable_vault_ids() {
            let name = self
                .client
                .overviews(&v)
                .map_err(ce)?
                .into_iter()
                .find(|(_, o)| matches!(o.body, OverviewBody::VaultSettings(_)))
                .map(|(_, o)| o.common.title)
                .unwrap_or_default();
            out.push(serde_json::json!({"vault_id": v.to_b64url(), "name": name}));
        }
        Ok(view::to_json(&out))
    }

    /// The vault a new login goes to (review P4B-5). Nothing signed says which vault is the one made at
    /// sign-up: the signed account head lists vaults sorted by their random ids (which whoever creates a
    /// vault chooses), and `created_at` / the name are inside a settings item any writer of that vault
    /// chooses. So the only automatic choice is the account's **only** writable vault (the signed head's
    /// vault set is the property), not counting the daemon's Keyring vault (core's
    /// `default_vault_candidates`, orchestrator 2026-11-18); with more than one the owner picks
    /// (`vault_id` from [`writable_vaults`](Self::writable_vaults), the Keyring vault included), else
    /// `vault_choice_required`. A picked vault must be writable (`not_writable`).
    fn save_vault(&self, chosen: Option<VaultId>) -> Result<VaultId, Code> {
        let writable = self.writable_vault_ids();
        match chosen {
            Some(v) if writable.contains(&v) => Ok(v),
            Some(_) => Err("not_writable"),
            None => match self
                .client
                .default_vault_candidates(writable)
                .map_err(ce)?
                .as_slice()
            {
                [only] => Ok(*only),
                [] => Err("no_writable_vault"),
                _ => Err("vault_choice_required"),
            },
        }
    }

    /// A new login for the page `url`: one `host` entry (D7) for the page's origin (no path or query:
    /// they can carry tokens), the title defaulting to the host, in `vault_id` or the only writable
    /// vault ([`save_vault`](Self::save_vault)). Returns `{vault_id, item_id}`.
    pub(crate) async fn save_login(
        &mut self,
        url: &str,
        username: &str,
        password: SecretString,
        title: Option<&str>,
        vault_id: Option<VaultId>,
    ) -> Result<String, Code> {
        let page = normalise(url, false).map_err(|e| e.code())?;
        let vault_id = self.save_vault(vault_id)?;
        let now = now_ms(&self.client);
        let title = match title.map(str::trim) {
            Some(t) if !t.is_empty() => t.to_owned(),
            _ => page.host.to_string(),
        };
        let mut common = CommonOverview::new(title, now);
        common.updated_by = Some(self.client.device_state().device_id);
        let mut lo = LoginOverview {
            urls: vec![UrlEntry::Web(WebEntry {
                value: format!("{}/", page.origin_string()),
                mode: WebMode::Host,
                extra: Extra::default(),
            })],
            username: (!username.is_empty()).then(|| username.to_owned()),
            ..LoginOverview::default()
        };
        let mut ld = LoginDetails::default();
        ld.set_password(
            &mut lo,
            (!password.is_empty()).then_some(password),
            now,
            HistoryReason::Edited,
            Some(HistoryVia::Manual),
        );
        let ov = Overview::new(common, OverviewBody::Login(lo));
        let det = Details::new(CommonDetails::default(), DetailsBody::Login(ld));
        let edit = ItemEdit::new_item(vault_id, &ov, &det).map_err(ce)?;
        let item_id = edit.item_id;
        self.client
            .commit(vault_id, vec![edit], vec![])
            .await
            .map_err(ce)?;
        Ok(ids_json(vault_id, item_id))
    }

    /// Sets a login's password; the old one goes into the item's history (`edited`, `manual`; the
    /// core's `LoginDetails::set_password`, data-model §2.4). The same password changes nothing.
    ///
    /// Review P4B-3: the item must be a match (not a sibling) for the page `url` the password was
    /// submitted on (`no_match`), as [`find_for_save`](Self::find_for_save) picks it; a sensitive item
    /// needs a fresh re-auth grant (`reauth_required`, D24, P4B-2).
    pub(crate) async fn update_password(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        url: &str,
        password: SecretString,
    ) -> Result<(), Code> {
        let rows = self.rows()?;
        let m = view::match_web(&self.matcher, &rows, url, None);
        if !m
            .matches
            .iter()
            .any(|(r, _, _)| r.vault_id == vault_id && r.item_id == item_id)
        {
            return Err("no_match");
        }
        let (ov, _) = self.login_parts(&vault_id, &item_id)?;
        self.gate(&vault_id, &item_id, &ov)?;
        let now = now_ms(&self.client);
        let device_id = self.client.device_state().device_id;
        let base = self.client.edit_base(&vault_id, &item_id).map_err(ce)?;
        let (mut ov, mut det) = base.parts().map_err(ce)?;
        if ov.common.is_trashed() {
            return Err("unknown_item");
        }
        let (OverviewBody::Login(lo), DetailsBody::Login(ld)) = (&mut ov.body, &mut det.body)
        else {
            return Err("not_a_login");
        };
        if !ld.set_password(
            lo,
            Some(password),
            now,
            HistoryReason::Edited,
            Some(HistoryVia::Manual),
        ) {
            return Ok(());
        }
        let attempt = AttemptId::random(&mut OsRng).map_err(|_| "rng")?;
        pvault_core::rotation::password_changed(&mut ov, &mut det, attempt, now);
        ov.common.updated_at = now;
        ov.common.updated_by = Some(device_id);
        let edit = ItemEdit::update(base, &ov, &det).map_err(ce)?;
        self.client
            .commit(vault_id, vec![edit], vec![])
            .await
            .map_err(ce)?;
        Ok(())
    }

    /// The D49 confirm sheet's "Allow": adds `{origin, top}` to the item's `allowed_frame_origins`
    /// (url-matching.md §3, §7.1): `origin` = the origin of the frame document `frame_url`, `top` = the
    /// registrable domain of `top_url` (its exact host when it has none). A frame of the top page's own
    /// origin is refused (`not_cross_origin`). Review P4B-3: the item must be a `copy_only` match (not a
    /// sibling) for exactly this frame in this tab, by its own rules (`no_match`); a match that is
    /// already fillable there (the allowance exists) changes nothing. A sensitive (D24) item needs this
    /// item's fresh re-auth grant (`reauth_required`), as for its secret.
    pub(crate) async fn allow_frame_origin(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        frame_url: &str,
        top_url: &str,
    ) -> Result<(), Code> {
        let frame = normalise(frame_url, false).map_err(|e| e.code())?;
        let entry = frame_allowance(&frame.origin_string(), top_url)?;
        let rows = self.rows()?;
        let m = view::match_web(&self.matcher, &rows, frame_url, Some(top_url));
        match m
            .matches
            .iter()
            .find(|(r, _, _)| r.vault_id == vault_id && r.item_id == item_id)
        {
            None => return Err("no_match"),
            Some((_, _, f)) if !f.copy_only => return Ok(()),
            Some(_) => {}
        }
        let now = now_ms(&self.client);
        let device_id = self.client.device_state().device_id;
        let base = self.client.edit_base(&vault_id, &item_id).map_err(ce)?;
        let (mut ov, det) = base.parts().map_err(ce)?;
        if !ov.fill_eligible() {
            return Err("not_fill_eligible");
        }
        let OverviewBody::Login(lo) = &ov.body else {
            return Err("not_a_login");
        };
        let present = lo.allowed_frame_origins.iter().any(|e| {
            matches!(e, FrameOriginEntry::Valid(a) if a.origin == entry.origin && a.top == entry.top)
        });
        if present {
            return Ok(());
        }
        // Lead decision 2026-11-17: widening where a D24 (sensitive) item fills needs the `MP` again,
        // like its secret (the popup asks first, `reauth_required` otherwise; crypto §10).
        self.gate(&vault_id, &item_id, &ov)?;
        let OverviewBody::Login(lo) = &mut ov.body else {
            return Err("not_a_login");
        };
        lo.allowed_frame_origins
            .push(FrameOriginEntry::Valid(entry));
        ov.common.updated_at = now;
        ov.common.updated_by = Some(device_id);
        let edit = ItemEdit::update(base, &ov, &det).map_err(ce)?;
        self.client
            .commit(vault_id, vec![edit], vec![])
            .await
            .map_err(ce)?;
        Ok(())
    }

    /// `addFieldCorrection` (form-fill.md §10.5, D68 F2): teaches `anchor_json` (the page's own field,
    /// from `fieldAnchor`) as `kind` for the item on the frame `url`. The core's rules
    /// ([`pvault_core::formfill::teach`]); no re-auth, D24 items included (a correction never releases
    /// a value). Codes: `not_https`, `no_match`, `read_only_item`, `unknown_item`, `bad_anchor`,
    /// `too_many`, `rate_limited` (counted only for a write that goes out).
    pub(crate) async fn add_field_correction(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        url: &str,
        top_url: Option<&str>,
        anchor_json: &str,
        kind: &str,
    ) -> Result<(), Code> {
        let anchor: pvault_core::formfill::FieldAnchor =
            serde_json::from_str(anchor_json).map_err(|_| "bad_anchor")?;
        let now = now_ms(&self.client);
        let w = self
            .client
            .add_field_correction_prepare(
                &self.matcher,
                vault_id,
                item_id,
                url,
                top_url,
                anchor,
                kind,
                now,
            )
            .map_err(ce)?;
        self.correction_limiter
            .try_acquire(now)
            .map_err(|e| e.code())?;
        self.client.commit_field_correction(w).await.map_err(ce)?;
        Ok(())
    }

    /// `removeFieldCorrection`: `true` when one was removed.
    pub(crate) async fn remove_field_correction(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        correction_id: &str,
    ) -> Result<bool, Code> {
        let id = pvault_core::model::CorrectionId::from_b64url(correction_id)
            .map_err(|_| "bad_correction_id")?;
        Ok(self
            .client
            .remove_field_correction(vault_id, item_id, id)
            .await
            .map_err(ce)?
            .is_some())
    }

    /// Lock (api.md §4.10): drops the keys, then ends the server session (best effort).
    pub(crate) async fn lock(mut self) {
        // Sealed pastes hold plaintext: dropped before the server call awaits the network.
        self.paste = super::pastes::PasteRam::default();
        self.client.lock().await;
    }

    /// Logout = "forget this device" (api.md §4.10, D54): revokes this device, drops every key. The
    /// keys are dropped even when the revoke fails.
    pub(crate) async fn sign_out(mut self) -> Result<(), Code> {
        self.paste = super::pastes::PasteRam::default();
        let r = self.client.logout().await.map_err(ce);
        self.client.forget_secrets();
        r
    }
}

/// What a failed sync means (review fix M1): `verification` = the served chain or its data failed
/// the client's checks (rollback, fork, a bad signature, a manifest or envelope that doesn't verify:
/// lock and alert); `session` = the session or device is gone (`401`, a revoked device: lock, no
/// alert); `other` = anything else (network, `5xx`, a protocol hiccup: try again later).
pub(crate) fn sync_failure_class(e: &Error) -> &'static str {
    if e.is_rollback_detected() {
        return "verification";
    }
    match e {
        Error::Core(c)
            if matches!(
                **c,
                pvault_core::Error::Manifest(_)
                    | pvault_core::Error::Sig(_)
                    | pvault_core::Error::Envelope(_)
                    | pvault_core::Error::Keys(_)
            ) =>
        {
            "verification"
        }
        Error::NotSignedIn => "session",
        Error::Api(a) if a.status == 401 || a.code == "device_revoked" => "session",
        _ => "other",
    }
}

/// `{username, password}` of a login, built in a wiping buffer (review P4B-10).
fn fill_json(ov: &Overview, det: &Details) -> Result<Zeroizing<String>, Code> {
    let (OverviewBody::Login(lo), DetailsBody::Login(ld)) = (&ov.body, &det.body) else {
        return Err("not_fill_eligible");
    };
    #[derive(Serialize)]
    struct Out<'a> {
        username: Option<&'a str>,
        password: Option<&'a str>,
    }
    let out = Out {
        username: lo.username.as_deref(),
        password: ld.password.as_ref().map(SecretString::expose_secret),
    };
    let len = out.username.map_or(0, str::len) + out.password.map_or(0, str::len);
    Ok(secret_json(&out, len))
}

/// A secret value as JSON in a pre-sized wiping buffer (crypto §11, review P4B-10). `secret_len` is
/// the byte length of the strings in `v`: the worst JSON escape is 6 bytes per byte (`\u00XX`), so the
/// buffer never grows (growth would leave unwiped copies). The JS side gets a string copied straight
/// out of this buffer (`JsValue::from_str`); that JS string is the documented residual (§11).
pub(crate) fn secret_json<S: Serialize>(v: &S, secret_len: usize) -> Zeroizing<String> {
    let cap = 128 + 6 * secret_len;
    let mut buf = Zeroizing::new(Vec::with_capacity(cap));
    serde_json::to_writer(&mut *buf, v).unwrap_or_else(|_| unreachable!("plain structs serialize"));
    let bytes = std::mem::take(&mut *buf);
    Zeroizing::new(String::from_utf8(bytes).unwrap_or_else(|_| unreachable!("JSON is UTF-8")))
}

/// A copy of a secret string in an exact-size wiping buffer.
fn secret_str(v: &str) -> Zeroizing<String> {
    let mut s = Zeroizing::new(String::with_capacity(v.len()));
    s.push_str(v);
    s
}

/// The device clock (the config's; the core never reads one itself).
fn now_ms<T: Transport>(c: &Client<T, ExtSigner>) -> u64 {
    (c.config().clock)()
}

/// The ids of a written item, as JSON.
fn ids_json(vault_id: VaultId, item_id: ItemId) -> String {
    view::to_json(&serde_json::json!({
        "vault_id": vault_id.to_b64url(),
        "item_id": item_id.to_b64url(),
    }))
}

/// The `allowed_frame_origins` element for a frame `frame_origin` inside the page `top_url`
/// (url-matching.md §3, §7.1).
pub(crate) fn frame_allowance(
    frame_origin: &str,
    top_url: &str,
) -> Result<AllowedFrameOrigin, Code> {
    let frame = normalise_origin(frame_origin).map_err(|e| e.code())?;
    let top = normalise(top_url, false).map_err(|e| e.code())?;
    if frame.same_origin(&top) {
        return Err("not_cross_origin");
    }
    let top_name = registrable_domain(&top.host).unwrap_or_else(|| top.host.to_string());
    let a = pvault_core::matcher::AllowedFrameOrigin {
        origin: frame.origin_string(),
        top: normalise_top(&top_name).map_err(|e| e.code())?,
    };
    validate_allowed_frame_origin(&a).map_err(|e| e.code())?;
    Ok(AllowedFrameOrigin {
        origin: a.origin,
        top: a.top,
        extra: Extra::default(),
    })
}

fn login_of(ov: &Overview) -> Result<&LoginOverview, Code> {
    match &ov.body {
        OverviewBody::Login(l) => Ok(l),
        _ => Err("not_a_login"),
    }
}

fn details_of(det: &Details) -> Result<&LoginDetails, Code> {
    match &det.body {
        DetailsBody::Login(l) if !det.version.needs_newer_reader() => Ok(l),
        DetailsBody::Login(_) => Err("not_fill_eligible"),
        _ => Err("not_a_login"),
    }
}

/// The current TOTP code of a login: `(code, period, seconds left)`, computed by the core's RFC 6238
/// code from the item's stored OTP.
pub(crate) fn totp_now(l: &LoginDetails, unix_s: u64) -> Result<(SecretString, u32, u32), Code> {
    let o = l.otp.as_ref().ok_or("no_totp")?;
    if o.kind != OtpKind::Totp || !o.is_usable() {
        return Err("no_totp");
    }
    let period = Period::new(u32::try_from(o.period_or_default()).map_err(|_| "no_totp")?)
        .map_err(|e| e.code())?;
    let digits =
        Digits::new(u8::try_from(o.digits).map_err(|_| "no_totp")?).map_err(|e| e.code())?;
    let alg = match o.alg {
        OtpAlg::Sha1 => OtpAlgorithm::Sha1,
        OtpAlg::Sha256 => OtpAlgorithm::Sha256,
        OtpAlg::Sha512 => OtpAlgorithm::Sha512,
        OtpAlg::Unknown(_) => return Err("no_totp"),
    };
    let seed = OtpSecret::from_bytes(SecretBytes::from_slice(o.secret.expose_secret()))
        .map_err(|e| e.code())?;
    let code = totp_code(&seed, alg, digits, period, unix_s);
    Ok((code, period.get(), totp_seconds_remaining(period, unix_s)))
}

/// `sync`'s JSON: the `SyncReport` without anything secret.
pub(crate) fn sync_json(r: &SyncReport) -> String {
    let chain_events: Vec<serde_json::Value> = r
        .chain_events
        .iter()
        .map(|e| match e {
            ChainEvent::KeyTransition { seq, new_epoch } => {
                serde_json::json!({"kind": "key_transition", "seq": seq, "new_epoch": new_epoch})
            }
            ChainEvent::Restore(n) => serde_json::json!({
                "kind": "restore",
                "seq": n.seq,
                "writer_device_id": n.writer_device_id.to_b64url(),
                "created_at_ms": n.created_at_ms,
                "regressed": n.regressed,
            }),
            ChainEvent::VaultReanchored(a) | ChainEvent::VaultForkSuspect(a) => serde_json::json!({
                "kind": if matches!(e, ChainEvent::VaultForkSuspect(_)) {
                    "vault_fork_suspect"
                } else {
                    "vault_reanchored"
                },
                "vault_id": a.vault_id.to_b64url(),
                "from_seq": a.from_seq,
                "to_seq": a.to_seq,
                "manual": a.manual,
            }),
        })
        .collect();
    view::to_json(&serde_json::json!({
        "account_seq": r.account_seq,
        "chain_events": chain_events,
        "account_events": r.account_events.iter().map(|e| serde_json::json!({
            "id": e.id, "ts": e.ts, "kind": e.kind,
        })).collect::<Vec<_>>(),
        "recovery": r.recovery.as_ref().map(|b| serde_json::json!({
            "state": b.state,
            "started_at": b.started_at,
            "not_before": b.not_before,
            "claim_until": b.claim_until,
        })),
        "account_state": r.account_state,
        "kdf_changed": r.kdf_changed,
    }))
}

#[cfg(test)]
mod tests {

    #[test]
    fn sync_failures_are_classed() {
        use pvault_core::client::ApiError;
        use pvault_core::manifest::ManifestError;
        let core = |e: pvault_core::Error| Error::Core(Box::new(e));
        assert_eq!(
            sync_failure_class(&core(ManifestError::Rollback.into())),
            "verification"
        );
        assert_eq!(
            sync_failure_class(&core(ManifestError::Fork.into())),
            "verification"
        );
        assert_eq!(
            sync_failure_class(&core(ManifestError::BadSignature.into())),
            "verification"
        );
        let api = |status: u16, code: &str| {
            Error::from(ApiError {
                status,
                code: code.into(),
                message: String::new(),
                retry_after_s: None,
                details: serde_json::Value::Null,
            })
        };
        assert_eq!(sync_failure_class(&api(401, "session_expired")), "session");
        assert_eq!(sync_failure_class(&api(403, "device_revoked")), "session");
        assert_eq!(sync_failure_class(&Error::NotSignedIn), "session");
        assert_eq!(sync_failure_class(&api(503, "unavailable")), "other");
        assert_eq!(sync_failure_class(&api(500, "internal")), "other");
        assert_eq!(sync_failure_class(&Error::Protocol("x")), "other");
        assert_eq!(
            sync_failure_class(&Error::Transport(
                pvault_core::client::TransportError::Timeout
            )),
            "other"
        );
    }
    use pvault_core::client::{ApiError, TransportError};
    use pvault_core::encoding::AccountId;
    use pvault_core::model::Otp;
    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    use super::*;

    fn otp(kind: OtpKind, alg: OtpAlg, digits: u64, period: Option<u64>) -> LoginDetails {
        LoginDetails {
            otp: Some(Otp {
                kind,
                secret: SecretBytes::from_slice(b"12345678901234567890"),
                alg,
                digits,
                period,
                counter: None,
                issuer: None,
                label: None,
                extra: Extra::default(),
            }),
            ..LoginDetails::default()
        }
    }

    /// RFC 6238 appendix B, SHA-1, T = 59 s.
    #[test]
    fn totp_from_the_stored_otp() {
        let (code, period, left) =
            totp_now(&otp(OtpKind::Totp, OtpAlg::Sha1, 8, None), 59).unwrap();
        assert_eq!(code.expose_secret(), "94287082");
        assert_eq!((period, left), (30, 1));
        for bad in [
            otp(OtpKind::Hotp, OtpAlg::Sha1, 6, None),
            otp(OtpKind::Totp, OtpAlg::Unknown("md5".into()), 6, None),
            otp(OtpKind::Totp, OtpAlg::Sha1, 9, None),
            otp(OtpKind::Totp, OtpAlg::Sha1, 6, Some(0)),
            LoginDetails::default(),
        ] {
            assert_eq!(totp_now(&bad, 59).err(), Some("no_totp"));
        }
    }

    /// P4B-10: secret JSON is written into a buffer sized for the worst escape, so it never grows
    /// (growth would leave unwiped copies behind).
    #[test]
    fn secret_json_never_grows_its_buffer() {
        let worst = "\u{1}".repeat(40);
        let z = secret_json(
            &serde_json::json!({"password": worst, "username": worst}),
            80,
        );
        assert_eq!(z.capacity(), 128 + 6 * 80, "no reallocation");
        let v: serde_json::Value = serde_json::from_str(&z).unwrap();
        assert_eq!(v["password"].as_str().unwrap(), worst);
        assert_eq!(secret_str("abc").capacity(), 3);
    }

    #[test]
    fn frame_allowance_is_origin_and_registrable_top() {
        let a = frame_allowance(
            "https://Pay.Example.net:443",
            "https://www.shop.example.co.uk/x",
        )
        .unwrap();
        assert_eq!(a.origin, "https://pay.example.net");
        assert_eq!(a.top, "example.co.uk");
        let a = frame_allowance("https://pay.example.net:8443", "http://localhost:3000/").unwrap();
        assert_eq!(a.origin, "https://pay.example.net:8443");
        assert_eq!(a.top, "localhost", "no registrable domain: the exact host");
        assert!(frame_allowance("https://a.example/login", "https://b.example/").is_err());
        assert_eq!(
            frame_allowance("https://a.example", "https://a.example/login"),
            Err("not_cross_origin")
        );
        assert!(frame_allowance("ftp://a.example", "https://b.example/").is_err());
    }

    #[test]
    fn device_states_of_both_kinds_decode() {
        let mut s = DeviceState::new(
            "owner",
            AccountId::from_bytes([1; 16]),
            DeviceId::from_bytes([2; 16]),
            Platform::Extension,
            "Edge",
            SignAlg::Ed25519,
            vec![9; 32],
        );
        // The WebCrypto kind: no key material in the state, Ed25519 or P-256.
        assert_eq!(decode_state(&s.encode()).unwrap(), s);
        assert!(!is_software_key_state(&s));
        s.sign_alg = SignAlg::P256.code();
        assert_eq!(decode_state(&s.encode()).unwrap(), s);
        // A P-256 state never carried a wrapped seed.
        s.device_key_blob = Some(vec![5; 72]);
        assert_eq!(decode_state(&s.encode()).err(), Some("bad_device_state"));
        // The old kind (Ed25519 seed wrapped by `KEK`): decodes, so it can be carried into a
        // re-enrolment; unlock refuses it.
        s.sign_alg = SignAlg::Ed25519.code();
        assert_eq!(decode_state(&s.encode()).unwrap(), s);
        assert!(is_software_key_state(&s));
        s.sign_alg = 9;
        assert_eq!(decode_state(&s.encode()).err(), Some("bad_device_state"));
        s.sign_alg = SignAlg::Ed25519.code();
        s.platform = Platform::Linux;
        assert_eq!(decode_state(&s.encode()).err(), Some("bad_device_state"));
        assert_eq!(decode_state(b"junk").err(), Some("bad_device_state"));
        s.platform = Platform::Extension;
        s.version = 99;
        assert_eq!(decode_state(&s.encode()).err(), Some("state_newer_version"));
    }

    #[test]
    fn error_codes_at_the_boundary() {
        assert_eq!(
            code(&Error::Transport(TransportError::Connect("x".into()))),
            "transport"
        );
        assert_eq!(
            code(&Error::Transport(TransportError::Timeout)),
            "transport"
        );
        let api = |c: &str| {
            Error::from(ApiError {
                status: 401,
                code: c.into(),
                message: "secret-free text".into(),
                retry_after_s: None,
                details: serde_json::Value::Null,
            })
        };
        assert_eq!(code(&api("device_revoked")), "device_revoked");
        assert_eq!(code(&api("native_app_required")), "native_app_required");
        assert_eq!(code(&api("made_up")), "api_error");
        assert_eq!(code(&Error::Locked), "locked");
    }

    #[test]
    fn sync_report_json() {
        let r = SyncReport {
            account_seq: 4,
            chain_events: vec![ChainEvent::KeyTransition {
                seq: 3,
                new_epoch: 2,
            }],
            account_events: vec![],
            recovery: None,
            account_state: pvault_core::client::AccountState::Active,
            kdf_changed: false,
            torn_retries: 0,
        };
        let v: serde_json::Value = serde_json::from_str(&sync_json(&r)).unwrap();
        assert_eq!(v["account_seq"], 4);
        assert_eq!(v["chain_events"][0]["kind"], "key_transition");
        assert_eq!(v["account_state"], "active");
        assert_eq!(v["recovery"], serde_json::Value::Null);
        assert_eq!(v["kdf_changed"], false);
    }
}
