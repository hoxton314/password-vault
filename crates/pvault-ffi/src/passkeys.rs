//! Passkeys for the iOS and Android credential providers (PLAN §4 "Passkeys (D5b)", data-model.md
//! §2.4), over `pvault_core::client`'s passkey API. All keys stay in the core: the app passes the
//! platform's request in (RP ID, `clientDataHash`) and gets the response parts back.
//!
//! **What is checked where (review P78D-2).** iOS binds the RP ID to the caller (associated
//! domains, or the browser's origin) before the extension sees it. Android does **not** for a
//! third-party provider: the RP ID and the user fields come from the calling app's JSON, checked
//! only by the app's parser and here, with no association check (no Digital Asset Links). So this
//! module checks, for both apps, on create and assert: the RP ID is a lower-case A-label domain that
//! is registrable or under a registrable domain (the core's [`check_rp_id`] rules and PSL; no IP
//! literal, single label, public suffix, path, port or upper case: `passkey_rp_id_invalid`), and
//! `user.name` / `displayName` / a title are cleaned before they are stored
//! ([`passkey_display_text`]: controls and line breaks become one space, bidi / zero-width / format
//! characters are dropped, at most 256 characters).
//!
//! **A create whose caller went away commits nothing (review P78D-3).** The work is split as in the
//! core: prepare (checks, new key, item edit; nothing written), then commit. Swift doesn't cancel
//! a running UniFFI future, so iOS calls [`VaultClient::passkey_create_prepare`], checks that its
//! request is still live, then [`VaultClient::passkey_create_commit`] (or
//! [`VaultClient::passkey_create_discard`]). [`VaultClient::passkey_create`] does both in one call
//! and, when its future is dropped (a cancelled Kotlin coroutine) before the commit starts,
//! discards the prepared passkey. Residual (as review P4C-4): a cancel while the commit request is
//! in flight still leaves the passkey in the vault.
//!
//! **User verification (review C1, D24), decided here and not in the apps.** A passkey call has
//! UV = 1 only when it **consumes a fresh single-use proof** from the D24 gate (module `sensitive`)
//! for [`SensitivePurpose::Passkey`], bound to the login it uses (assert: the login the user picked;
//! create into a login: that login; create of a new login: a binding from
//! [`VaultClient::passkey_new_login_binding`]). The same consumed proof is the D24 re-auth of a
//! sensitive login. Without a proof the call runs with UV = 0 (user presence only), and is refused
//! (`Locked { code: "uv_required" }`) when the RP asked for `userVerification: "required"`; a
//! sensitive login without a proof is refused (`reauth_required`). Each proof is used by exactly
//! one passkey call, whatever its outcome, and counts only for the ceremony it was made for: its
//! challenge comes from [`VaultClient::passkey_challenge`] with that call's `clientDataHash`.

use std::sync::Arc;
use std::time::{Duration, Instant};

use pvault_core::client::{
    PasskeyAssertion as CoreAssertion, PasskeyCreate, PasskeyCreated as CoreCreated, PasskeyEntry,
    PasskeyPrepared, PasskeyTarget as CoreTarget,
};
use pvault_core::encoding::{ItemId, VaultId};
use pvault_core::passkey::{
    Assertion, COSE_ES256, Caller, assertion_response_json, check_rp_id, registration_response_json,
};
use pvault_core::rng::{OsRng, SecureRng as _};
use pvault_native::ipc::text::is_format;

use crate::client::{Inner, VaultClient};
use crate::client_items::{item_id_of, unlocked, vault_id};
use crate::error::{PvaultError, Result};
#[allow(unused_imports, reason = "the doc links name it")]
use crate::sensitive::SensitivePurpose;

/// How long a prepared passkey waits for its commit (review P78D-3). The app commits right after
/// checking that its request is still live.
pub(crate) const PREPARED_TTL: Duration = Duration::from_secs(30);

/// Longest `user.name` / `displayName` / title kept, in characters (the core's title bound; at
/// most 1024 bytes, the extension's options bound).
const MAX_TEXT_CHARS: usize = 256;

/// A passkey made by [`VaultClient::passkey_create_prepare`] and not yet committed. It holds the
/// new private key in the item edit: kept in [`Inner`] (dropped by every lock), for at most
/// [`PREPARED_TTL`], one at a time.
pub(crate) struct PendingPasskey {
    id: u64,
    made: Instant,
    prepared: PasskeyPrepared,
    uv: bool,
}

/// `user.name` / `displayName` / a title as the providers store and show it (review P78D-2):
/// control characters and line or paragraph breaks become one space (runs collapse, ends trimmed),
/// bidi, zero-width and other format characters are dropped, and the result is cut to 256
/// characters. Use it for any RP-supplied text the app shows (Android's "Save passkey?").
#[uniffi::export]
pub fn passkey_display_text(text: String) -> String {
    clean_text(&text)
}

pub(crate) fn clean_text(s: &str) -> String {
    let mut out = String::new();
    let mut n = 0;
    let mut gap = false;
    for c in s.chars() {
        if c.is_control() || c.is_whitespace() {
            gap = true;
            continue;
        }
        if is_format(c) {
            continue;
        }
        if gap && !out.is_empty() {
            if n + 1 >= MAX_TEXT_CHARS {
                break;
            }
            out.push(' ');
            n += 1;
        }
        gap = false;
        if n >= MAX_TEXT_CHARS {
            break;
        }
        out.push(c);
        n += 1;
    }
    out
}

/// Checks a WebAuthn RP ID as the providers receive it (review P78D-2): a lower-case A-label domain
/// (`a-z`, `0-9`, `-`, `.`) that is registrable or under a registrable domain by the core's PSL
/// (the rules of the core's `check_rp_id`, with the RP ID as its own caller). IP literals, single
/// labels (`localhost`), public suffixes (`com`, `co.uk`, `github.io`), upper case, paths and ports
/// are refused with `InvalidInput { code: "passkey_rp_id_invalid" }`. `passkey_create` and
/// `passkey_assert` run it themselves; the apps may call it to refuse a request early.
#[uniffi::export]
pub fn passkey_check_rp_id(rp_id: String) -> Result<()> {
    check_rp(&rp_id)
}

fn check_rp(rp_id: &str) -> Result<()> {
    let refused = || {
        PvaultError::invalid(
            "passkey_rp_id_invalid",
            "the RP ID isn't a registrable domain name (or a name under one)",
        )
    };
    let label_ok = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    if rp_id.len() > 253 || !rp_id.split('.').all(label_ok) {
        return Err(refused());
    }
    let caller = Caller {
        origin: format!("https://{rp_id}"),
        host: rp_id.to_owned(),
        cross_origin: false,
        top_origin: None,
    };
    match check_rp_id(rp_id, &caller) {
        Ok(norm) if norm == rp_id => Ok(()),
        _ => Err(refused()),
    }
}

/// One stored passkey, metadata only (D45: the iOS `ASPasskeyCredentialIdentity` store, Android
/// candidate lists). No key material.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PasskeyIdentity {
    /// The vault (base64url).
    pub vault_id: String,
    /// The login holding it (base64url; iOS `recordIdentifier`).
    pub item_id: String,
    /// The login's title.
    pub title: String,
    /// The login is D24-sensitive: using it needs a [`SensitivePurpose::Passkey`] proof.
    pub sensitive: bool,
    /// The credential id.
    pub credential_id: Vec<u8>,
    /// The relying party id.
    pub rp_id: String,
    /// The WebAuthn user handle (`user.id`).
    pub user_handle: Vec<u8>,
    /// `user.name`.
    pub user_name: String,
    /// `user.displayName`, if the RP gave one.
    pub display_name: Option<String>,
    /// When it was made (ms).
    pub created_at_ms: u64,
}

impl From<PasskeyEntry> for PasskeyIdentity {
    fn from(e: PasskeyEntry) -> Self {
        let r = e.reference;
        Self {
            vault_id: e.vault_id.to_b64url(),
            item_id: e.item_id.to_b64url(),
            title: e.title,
            sensitive: e.sensitive,
            credential_id: r.credential_id,
            rp_id: r.rp_id,
            user_handle: r.user_handle,
            user_name: r.user_name,
            display_name: r.user_display_name,
            created_at_ms: r.created_at,
        }
    }
}

/// The RP's `userVerification` (WebAuthn L3 §5.8.6): iOS
/// `ASPasskeyCredentialRequest.userVerificationPreference`, Android from the request JSON.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PasskeyUserVerification {
    /// `"required"`: refused without a [`SensitivePurpose::Passkey`] proof (`uv_required`).
    Required,
    /// `"preferred"` (the default; unknown values too): UV = 1 with a proof, else UV = 0.
    Preferred,
    /// `"discouraged"`: as `Preferred` (a proof the app obtained anyway still counts).
    Discouraged,
}

/// Where [`VaultClient::passkey_create`] stores the new passkey.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum PasskeyTarget {
    /// Next to the passkeys an existing login already has (never replacing one). A sensitive
    /// login needs a [`SensitivePurpose::Passkey`] proof on `item_id`.
    Item {
        /// The vault (base64url).
        vault_id: String,
        /// The login (base64url).
        item_id: String,
    },
    /// A new login titled with the RP ID (or `title`), URL `https://<rp_id>/` in `host` mode.
    NewLogin {
        /// The vault; `None` = the account's only writable vault (`vault_choice_required` when
        /// there are several).
        vault_id: Option<String>,
        /// A binding from [`VaultClient::passkey_new_login_binding`], used up by this call: its
        /// [`SensitivePurpose::Passkey`] proof (if answered) makes UV = 1. `None` = no proof.
        binding: Option<String>,
    },
}

/// A registration request (`PublicKeyCredentialCreationOptions` as the platform hands it over).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PasskeyCreateRequest {
    /// The RP ID. iOS has checked it against the caller (associated domains / the browser's
    /// origin); Android has not (no association check for third-party providers: only the app's
    /// parser and this library check it). Checked here ([`passkey_check_rp_id`]):
    /// `passkey_rp_id_invalid`.
    pub rp_id: String,
    /// `user.id` (1–64 bytes).
    pub user_handle: Vec<u8>,
    /// `user.name`: stored cleaned ([`passkey_display_text`]).
    pub user_name: String,
    /// `user.displayName`: stored cleaned.
    #[uniffi(default = None)]
    pub display_name: Option<String>,
    /// SHA-256 of the `clientDataJSON` (32 bytes; the OS's, or the app's own for Android apps).
    pub client_data_hash: Vec<u8>,
    /// `pubKeyCredParams` algorithms (COSE ids; empty = ES256 + RS256 per WebAuthn). Must allow
    /// ES256 (−7): `passkey_unsupported_algorithm` otherwise.
    pub algorithms: Vec<i64>,
    /// `excludeCredentials` ids: `passkey_excluded` when the vault holds one for this RP.
    pub exclude_credentials: Vec<Vec<u8>>,
    /// The RP's `authenticatorSelection.userVerification`.
    pub user_verification: PasskeyUserVerification,
    /// Where it goes.
    pub target: PasskeyTarget,
    /// A new login's title (default the RP ID). Pass only what the user typed, never `rp.name`
    /// (review P4C C2: page-controlled text). Stored cleaned.
    #[uniffi(default = None)]
    pub title: Option<String>,
}

/// A new passkey, committed to the vault (`AuthenticatorAttestationResponse` parts). No secret.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PasskeyCreated {
    /// The vault it went to.
    pub vault_id: String,
    /// The login holding it (new or existing).
    pub item_id: String,
    /// The new credential id (32 random bytes).
    pub credential_id: Vec<u8>,
    /// The `"none"` attestation object (CBOR).
    pub attestation_object: Vec<u8>,
    /// The attested `authenticatorData` (UP, UV when proven, BE, BS, AT; sign count 0).
    pub authenticator_data: Vec<u8>,
    /// The public key as SubjectPublicKeyInfo DER (`getPublicKey()`).
    pub public_key_spki: Vec<u8>,
    /// The COSE algorithm, always −7 (ES256).
    pub public_key_algorithm: i64,
    /// Whether the UV flag is set (a proof was consumed).
    pub user_verified: bool,
}

impl PasskeyCreated {
    fn from_core(c: CoreCreated, uv: bool) -> Self {
        Self {
            vault_id: c.vault_id.to_b64url(),
            item_id: c.item_id.to_b64url(),
            credential_id: c.credential_id,
            attestation_object: c.attestation_object,
            authenticator_data: c.authenticator_data,
            public_key_spki: c.public_key_spki,
            public_key_algorithm: COSE_ES256,
            user_verified: uv,
        }
    }
}

/// An assertion request for the passkey **the user picked** (iOS: the identity iOS passed in;
/// Android: the entry the user chose in the selector).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PasskeyAssertRequest {
    /// The picked login's vault (from [`PasskeyIdentity::vault_id`]).
    pub vault_id: String,
    /// The picked login (from [`PasskeyIdentity::item_id`]).
    pub item_id: String,
    /// The RP ID (iOS: checked against the caller by the OS; Android: by the app's parser and
    /// here, no association check). Checked here as for a create: `passkey_rp_id_invalid`.
    pub rp_id: String,
    /// The picked credential id.
    pub credential_id: Vec<u8>,
    /// `allowCredentials` ids (empty = any): the picked id must be among them.
    pub allow_credentials: Vec<Vec<u8>>,
    /// SHA-256 of the `clientDataJSON` (32 bytes).
    pub client_data_hash: Vec<u8>,
    /// The RP's `userVerification`.
    pub user_verification: PasskeyUserVerification,
}

/// An assertion (`AuthenticatorAssertionResponse` parts). No secret.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PasskeyAssertion {
    /// The login used (as requested).
    pub vault_id: String,
    /// The login used.
    pub item_id: String,
    /// The credential used.
    pub credential_id: Vec<u8>,
    /// Its user handle (`userHandle`).
    pub user_handle: Vec<u8>,
    /// `authenticatorData` (UP, UV when proven, BE, BS; sign count 0).
    pub authenticator_data: Vec<u8>,
    /// ECDSA P-256 / SHA-256 over `authenticatorData ‖ clientDataHash`, DER.
    pub signature: Vec<u8>,
    /// Whether the UV flag is set (a proof was consumed).
    pub user_verified: bool,
}

impl PasskeyAssertion {
    fn from_core(a: CoreAssertion, uv: bool) -> Self {
        Self {
            vault_id: a.vault_id.to_b64url(),
            item_id: a.item_id.to_b64url(),
            credential_id: a.assertion.credential_id,
            user_handle: a.assertion.user_handle,
            authenticator_data: a.assertion.authenticator_data,
            signature: a.assertion.signature,
            user_verified: uv,
        }
    }
}

fn hash32(v: &[u8]) -> Result<[u8; 32]> {
    v.try_into()
        .map_err(|_| PvaultError::bad("client_data_hash must be 32 bytes (SHA-256)"))
}

fn not_prepared() -> PvaultError {
    PvaultError::invalid(
        "passkey_not_prepared",
        "no prepared passkey with that id (committed, discarded, expired or locked); nothing was stored",
    )
}

fn uv_required() -> PvaultError {
    PvaultError::locked(
        "uv_required",
        "the site requires user verification: confirm with biometrics or the master password first",
    )
}

/// The checked inputs of a create, parsed before the client is locked.
enum Target {
    Item(VaultId, ItemId),
    NewLogin(Option<VaultId>, Option<ItemId>),
}

/// A create request with its inputs checked and its texts cleaned.
struct CheckedCreate {
    request: PasskeyCreateRequest,
    hash: [u8; 32],
    target: Target,
}

impl CheckedCreate {
    fn new(mut request: PasskeyCreateRequest) -> Result<Self> {
        let hash = hash32(&request.client_data_hash)?;
        check_rp(&request.rp_id)?;
        request.user_name = clean_text(&request.user_name);
        request.display_name = request
            .display_name
            .as_deref()
            .map(clean_text)
            .filter(|d| !d.is_empty());
        request.title = request
            .title
            .as_deref()
            .map(clean_text)
            .filter(|t| !t.is_empty());
        let target = match &request.target {
            PasskeyTarget::Item {
                vault_id: v,
                item_id,
            } => Target::Item(vault_id(v)?, item_id_of(item_id)?),
            PasskeyTarget::NewLogin {
                vault_id: v,
                binding,
            } => Target::NewLogin(
                v.as_deref().map(vault_id).transpose()?,
                binding.as_deref().map(item_id_of).transpose()?,
            ),
        };
        Ok(Self {
            request,
            hash,
            target,
        })
    }

    /// The core's prepare, with the proof (if any) consumed from the target: nothing written.
    fn prepare(self, g: &mut Inner) -> Result<(PasskeyPrepared, bool)> {
        unlocked(&g.client)?;
        let Self {
            request,
            hash,
            target,
        } = self;
        let (core_target, proven) = match target {
            Target::Item(v, i) => {
                if !g.client.vault(&v)?.records.contains_key(&i) {
                    return Err(PvaultError::invalid(
                        "not_found",
                        "no such item in that vault",
                    ));
                }
                (CoreTarget::Item(v, i), g.gate().consume_passkey(i, &hash))
            }
            Target::NewLogin(v, b) => {
                let proven = match b {
                    Some(b) => g.gate().take_binding(b, &hash)?,
                    None => false,
                };
                (CoreTarget::NewLogin(v), proven)
            }
        };
        if request.user_verification == PasskeyUserVerification::Required && !proven {
            return Err(uv_required());
        }
        let prepared = g.client.passkey_create_prepare(PasskeyCreate {
            rp_id: &request.rp_id,
            user_handle: &request.user_handle,
            user_name: &request.user_name,
            display_name: request.display_name.as_deref(),
            client_data_hash: &hash,
            algs: &request.algorithms,
            exclude: &request.exclude_credentials,
            target: core_target,
            uv: proven,
            reauth: proven,
            login_url: None,
            title: request.title.as_deref(),
        })?;
        Ok((prepared, proven))
    }
}

/// Shared by a [`VaultClient::passkey_create`] future and its task (review P78D-3).
#[derive(Default)]
struct CreateWatch {
    /// The future was dropped before it returned: the caller went away.
    gone: bool,
    /// Committed, not yet delivered: what takes it out again, and the task's [`Running`] mark.
    committed: Option<(pvault_core::client::PasskeyUndo, Running)>,
}

fn watch_of(w: &std::sync::Mutex<CreateWatch>) -> std::sync::MutexGuard<'_, CreateWatch> {
    w.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Dropped with the [`VaultClient::passkey_create`] future. Before the result was delivered, it marks
/// the caller gone; a passkey already committed for it is then taken out (in a task of its own:
/// the RP never got it). Never a half-written item: the undo is one commit.
struct CreateGuard {
    watch: Arc<std::sync::Mutex<CreateWatch>>,
    inner: Arc<tokio::sync::Mutex<Inner>>,
    delivered: bool,
}

impl Drop for CreateGuard {
    fn drop(&mut self) {
        let committed = {
            let mut w = watch_of(&self.watch);
            if self.delivered {
                // Delivered: the passkey is the RP's now; release the task's mark.
                w.committed.take();
                return;
            }
            w.gone = true;
            w.committed.take()
        };
        let Some((undo, running)) = committed else {
            return;
        };
        let inner = self.inner.clone();
        crate::runtime::detach(async move {
            let mut g = inner.lock_owned().await;
            // Locked meanwhile: the client can't write; the passkey stays (the residual).
            let _ = g.client.passkey_create_undo(&undo).await;
            drop(running);
        });
    }
}

/// Counts a [`VaultClient::passkey_create`] whose work (the task, or an undo after it) hasn't
/// finished; see [`VaultClient::passkey_creates_settled`].
struct Running(Arc<tokio::sync::watch::Sender<usize>>);

impl Running {
    fn start(creates: &Arc<tokio::sync::watch::Sender<usize>>) -> Self {
        creates.send_modify(|n| *n += 1);
        Self(creates.clone())
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.0.send_modify(|n| *n = n.saturating_sub(1));
    }
}

impl VaultClient {
    /// Waits until no [`passkey_create`](Self::passkey_create) is still working, including the undo
    /// of an abandoned one, at most `max` (`false` then). For tests; not in the bindings.
    #[doc(hidden)]
    pub async fn passkey_creates_settled(&self, max: Duration) -> bool {
        let mut rx = self.creates.subscribe();
        tokio::time::timeout(max, rx.wait_for(|n| *n == 0))
            .await
            .is_ok_and(|r| r.is_ok())
    }
}

fn abandoned() -> PvaultError {
    PvaultError::invalid(
        "passkey_abandoned",
        "the request was cancelled before the passkey was saved; nothing was stored",
    )
}

#[uniffi::export]
impl VaultClient {
    /// Every stored passkey of the logins offered for passkeys (not trashed or archived), in vault
    /// and item order, metadata only. Replace the platform's passkey index with it after each sync
    /// (iOS `ASPasskeyCredentialIdentity`, D45), and clear it on sign-out.
    pub async fn all_passkey_refs(&self) -> Result<Vec<PasskeyIdentity>> {
        self.op(|g| async move {
            unlocked(&g.client)?;
            Ok(g.client
                .all_passkey_refs()?
                .into_iter()
                .map(Into::into)
                .collect())
        })
        .await
    }

    /// The stored passkeys of `rp_id` (filtered by `allow_credentials` when it isn't empty): the
    /// candidates to show the user. Metadata only.
    pub async fn passkey_refs(
        &self,
        rp_id: String,
        allow_credentials: Vec<Vec<u8>>,
    ) -> Result<Vec<PasskeyIdentity>> {
        self.op(move |g| async move {
            unlocked(&g.client)?;
            Ok(g.client
                .passkey_refs(&rp_id)?
                .into_iter()
                .filter(|e| {
                    allow_credentials.is_empty()
                        || allow_credentials.contains(&e.reference.credential_id)
                })
                .map(Into::into)
                .collect())
        })
        .await
    }

    /// The writable login that already holds a passkey for (`rp_id`, `user_handle`) (WebAuthn's
    /// "same account"): the target to suggest for a new passkey of that account.
    pub async fn passkey_account(
        &self,
        rp_id: String,
        user_handle: Vec<u8>,
    ) -> Result<Option<PasskeyIdentity>> {
        self.op(move |g| async move {
            unlocked(&g.client)?;
            Ok(g.client
                .passkey_account(&rp_id, &user_handle)?
                .map(Into::into))
        })
        .await
    }

    /// A fresh single-use id standing for "the new login a passkey create will make", for
    /// [`PasskeyTarget::NewLogin`]: prove it like an item (`passkey_challenge(binding,
    /// client_data_hash)` + an answer), then pass it to [`passkey_create`](Self::passkey_create)
    /// (or the prepare), which uses it up. Valid for 5 minutes; locking drops it.
    pub fn passkey_new_login_binding(&self) -> Result<String> {
        Ok(crate::client::gate(&self.gate).new_binding()?.to_b64url())
    }

    /// A fresh single-use [`SensitivePurpose::Passkey`] challenge on `item_id` (the login the call
    /// uses, or a [`passkey_new_login_binding`](Self::passkey_new_login_binding)) **bound to the
    /// ceremony**: `client_data_hash` (32 bytes) is part of the signed message, and the grant it
    /// leads to counts only for the passkey call with the same hash (review P78D owner note: a
    /// proof made for "Sign in to X" can't verify another request). Answer it like any D24
    /// challenge ([`answer_sensitive_challenge`](Self::answer_sensitive_challenge) or
    /// [`answer_sensitive_challenge_with_password`](Self::answer_sensitive_challenge_with_password)
    /// with `Passkey`).
    pub fn passkey_challenge(&self, item_id: String, client_data_hash: Vec<u8>) -> Result<Vec<u8>> {
        let id = item_id_of(&item_id)?;
        let hash = hash32(&client_data_hash)?;
        crate::client::gate(&self.gate).passkey_challenge(id, hash)
    }

    /// `authenticatorMakeCredential` into the vault (ES256, `"none"` attestation, BE/BS, sign
    /// count 0), committed before it returns (so the RP never gets a credential the vault doesn't
    /// hold). = [`passkey_create_prepare`](Self::passkey_create_prepare) +
    /// [`passkey_create_commit`](Self::passkey_create_commit) in one call: if this call's future is
    /// dropped (a cancelled Kotlin coroutine) before the commit starts, the prepared passkey is
    /// discarded and nothing is stored; dropped during or after the commit but before the result
    /// was delivered, the commit completes and the passkey is taken out again in one more commit
    /// (`pvault_core` `passkey_create_undo`; review P78D-3). The residual: a `lock()` or a lost
    /// connection during that undo leaves the passkey, whole, in the vault. Swift doesn't cancel running UniFFI
    /// futures: iOS uses the two-step form. UV and D24 as in the module docs: the proof is
    /// consumed from the target login (or the binding). Errors: `passkey_rp_id_invalid`,
    /// `uv_required`, `reauth_required`, `challenge_expired` (binding), `passkey_excluded`,
    /// `passkey_unsupported_algorithm`, `passkey_bad_options` (user handle not 1–64 bytes),
    /// `passkey_inconsistent`, `not_a_login` (trashed / archived / not a login), `not_writable`,
    /// `no_writable_vault`, `vault_choice_required`, `not_found`, and the usual commit errors.
    pub async fn passkey_create(&self, request: PasskeyCreateRequest) -> Result<PasskeyCreated> {
        let checked = CheckedCreate::new(request)?;
        let watch = Arc::new(std::sync::Mutex::new(CreateWatch::default()));
        let mut guard = CreateGuard {
            watch: watch.clone(),
            inner: self.inner.clone(),
            delivered: false,
        };
        let running = Running::start(&self.creates);
        let r = self
            .op(move |mut g| async move {
                let (prepared, proven) = checked.prepare(&mut g)?;
                // The caller is gone: drop the new key here instead of storing a passkey the RP
                // never receives.
                if watch_of(&watch).gone {
                    return Err(abandoned());
                }
                let undo = prepared.undo();
                // The task runs on when the caller's future is dropped (UniFFI drops it on a
                // cancel; `runtime::run` detaches the spawned task), so a commit once started
                // completes; only `lock()` cuts it.
                let created = g.client.passkey_create_commit(prepared).await?;
                // One step under the watch's lock: either the caller is still there (the passkey
                // waits for delivery, `CreateGuard` takes it out if the future is dropped before
                // that), or it left during the commit and the passkey goes here.
                let gone = {
                    let mut w = watch_of(&watch);
                    if !w.gone {
                        w.committed = Some((undo.clone(), running));
                    }
                    w.gone
                };
                if gone {
                    let _ = g.client.passkey_create_undo(&undo).await;
                    return Err(abandoned());
                }
                Ok(PasskeyCreated::from_core(created, proven))
            })
            .await;
        guard.delivered = true;
        r
    }

    /// The first half of a create (review P78D-3): every check of
    /// [`passkey_create`](Self::passkey_create), the proof consumed, the new key made and the item
    /// edit built, **nothing written**. Returns the id to pass to
    /// [`passkey_create_commit`](Self::passkey_create_commit) once the app has checked that its
    /// request is still live (iOS: not cancelled), or to
    /// [`passkey_create_discard`](Self::passkey_create_discard). One prepared passkey at a time (a
    /// new prepare discards the previous one); it waits at most 30 s and every lock drops it. Same
    /// errors as `passkey_create` but the commit's.
    pub async fn passkey_create_prepare(&self, request: PasskeyCreateRequest) -> Result<u64> {
        let checked = CheckedCreate::new(request)?;
        let id = u64::from_le_bytes(OsRng.array().map_err(|_| PvaultError::internal("rng"))?);
        self.op(move |mut g| async move {
            g.passkey_pending = None;
            let (prepared, uv) = checked.prepare(&mut g)?;
            g.passkey_pending = Some(PendingPasskey {
                id,
                made: Instant::now(),
                prepared,
                uv,
            });
            Ok(id)
        })
        .await
    }

    /// Commits the passkey [`passkey_create_prepare`](Self::passkey_create_prepare) made under
    /// `pending_id` and returns it for the RP. `passkey_not_prepared` when it is unknown, already
    /// committed or discarded, older than 30 s, or dropped by a lock (nothing is stored then).
    /// Once this runs, deliver the result: a cancel during the commit request leaves the passkey
    /// in the vault (the residual of review P4C-4).
    pub async fn passkey_create_commit(&self, pending_id: u64) -> Result<PasskeyCreated> {
        self.op(move |mut g| async move {
            unlocked(&g.client)?;
            let p = match g.passkey_pending.take() {
                Some(p) if p.id == pending_id => p,
                other => {
                    g.passkey_pending = other;
                    return Err(not_prepared());
                }
            };
            if p.made.elapsed() > PREPARED_TTL {
                return Err(not_prepared());
            }
            let created = g.client.passkey_create_commit(p.prepared).await?;
            Ok(PasskeyCreated::from_core(created, p.uv))
        })
        .await
    }

    /// Drops the prepared passkey `pending_id` without storing anything (the request was
    /// cancelled). Unknown ids are ignored. Never fails.
    pub async fn passkey_create_discard(&self, pending_id: u64) {
        let _ = self
            .op(move |mut g| async move {
                if g.passkey_pending
                    .as_ref()
                    .is_some_and(|p| p.id == pending_id)
                {
                    g.passkey_pending = None;
                }
                Ok(())
            })
            .await;
    }

    /// `authenticatorGetAssertion` with the passkey the user picked: exactly (`vault_id`,
    /// `item_id`, `credential_id`), never another login holding the same id (review P4C-5). UV and
    /// D24 as in the module docs: the proof is consumed from that login. Writes nothing (synced
    /// passkeys keep sign count 0). Errors: `passkey_rp_id_invalid`, `uv_required`, `reauth_required`,
    /// `passkey_no_credential` (not that login's, wrong RP, not in `allow_credentials`, trashed or
    /// archived), `passkey_inconsistent`, `passkey_bad_key`, `not_found`.
    pub async fn passkey_assert(&self, request: PasskeyAssertRequest) -> Result<PasskeyAssertion> {
        let hash = hash32(&request.client_data_hash)?;
        check_rp(&request.rp_id)?;
        let v = vault_id(&request.vault_id)?;
        let i = item_id_of(&request.item_id)?;
        self.op(move |g| async move {
            unlocked(&g.client)?;
            let proven = g.gate().consume_passkey(i, &hash);
            if request.user_verification == PasskeyUserVerification::Required && !proven {
                return Err(uv_required());
            }
            let a = g.client.passkey_assert_from(
                Some((v, i)),
                &request.rp_id,
                &request.credential_id,
                &request.allow_credentials,
                &hash,
                proven,
                proven,
            )?;
            Ok(PasskeyAssertion::from_core(a, proven))
        })
        .await
    }
}

/// `RegistrationResponseJSON` (WebAuthn L3 §5.1, Android `CreatePublicKeyCredentialResponse`) of a
/// created passkey over the `clientDataJSON` the app built (pass `""` when a privileged browser
/// gave only the hash; the browser fills it in). `cred_props` = the RP asked for `credProps`.
#[uniffi::export]
pub fn passkey_registration_response_json(
    client_data_json: String,
    created: PasskeyCreated,
    cred_props: bool,
) -> String {
    registration_response_json(
        &client_data_json,
        &created.credential_id,
        &created.attestation_object,
        &created.authenticator_data,
        &created.public_key_spki,
        cred_props,
    )
}

/// `AuthenticationResponseJSON` (WebAuthn L3 §5.1, Android `PublicKeyCredential`) of an assertion
/// over the `clientDataJSON` the app built (`""` as above).
#[uniffi::export]
pub fn passkey_assertion_response_json(
    client_data_json: String,
    assertion: PasskeyAssertion,
) -> String {
    assertion_response_json(
        &client_data_json,
        &Assertion {
            credential_id: assertion.credential_id,
            user_handle: assertion.user_handle,
            authenticator_data: assertion.authenticator_data,
            signature: assertion.signature,
        },
    )
}
