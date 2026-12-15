//! Account creation (api.md §3, D41, TM-R51): `POST /v1/signup/begin` (row 2) and
//! `POST /v1/signup/finish` (row 3).
//!
//! The one-time setup token (D41): 32 random bytes, handed to the owner as base64url without padding;
//! the deploy script passes only `base64url(SHA-256(raw 32 bytes))` (`PVAULT_SETUP_TOKEN_SHA256`),
//! stored raw in `server_meta.setup_token_hash`. Both endpoints decode the submitted `setup_token` as
//! base64url to exactly 32 bytes (anything else is `setup_token_invalid`, counted like a wrong
//! token), hash it and compare in constant time (`subtle`). Wrong tokens count per node
//! (5 / h, then the node is blocked 24 h) and push at the first failure. `signup/finish` creates the
//! account, deletes the hash and sets `signup_closed = 1` in one transaction; from then on both
//! endpoints answer `403 signup_closed`, and nothing in the API reopens it.

use axum::extract::State;
use axum::response::Response;
use pvault_core::device::{DevicePublicKey, Purpose, SignAlg};
use pvault_core::encoding::{AccountId, VaultId, decode_b64url_array, encode_b64url};
use pvault_core::kdf::server::{AuthHashError, auth_hash, recovery_auth_hash};
use pvault_core::kdf::{AuthKey, KdfError, KdfParams, RecoveryAuthKey};
use pvault_core::keys::{GRANT_LEN, UserKemPublicKey, XWING_PK_LEN};
use pvault_core::manifest::{
    AccountManifest, AccountManifestKind, HeadKeys, ItemRecordRef, SyncInput, VaultManifest,
    VaultSyncInput, VerifierState, record_hash, verify_sync,
};
use pvault_core::rng::OsRng;
use pvault_core::sig::Ed25519PublicKey;
use rusqlite::Connection;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use super::ceremony::{Begin, CeremonyDevice, PendingKey, create_registration};
use super::store::{self, CredentialRow, SignupRow};
use super::wire::{DeviceIn, KeyNickname, field_error, validate_label, validate_username};
use crate::auth::challenge;
use crate::auth::device_sig::{DlParams, record_devsig_failure, verify_dl_signature};
use crate::auth::session::{self, NewSession};
use crate::clock::as_core_ms;
use crate::db::accounts::{self, AccountRow, AccountState};
use crate::db::audit::{self, AuditEntry, Outcome};
use crate::db::ceremonies::CeremonyKind;
use crate::db::devices::{self, DeviceRow};
use crate::db::manifests;
use crate::db::meta;
use crate::db::sessions::SessionKind;
use crate::error::{ApiError, ApiResult};
use crate::gate::NodeIdentity;
use crate::http::encoding::{ApiJson, B64, B64Bytes, WireKey32};
use crate::http::limits::{DETAILS_MAX, OVERVIEW_MAX, PUTS_PER_COMMIT};
use crate::http::ratelimit::{self, FailureKind, ThrottleKind, keys};
use crate::http::role::{Platform, Roles};
use crate::rng::random_array;
use crate::routes::misc::push::{Alert, enqueue_alert};
use crate::routes::sync::vault_write;
use crate::state::AppState;
use crate::webauthn::RelyingParty;

/// Minimum security keys at sign-up under Strict (D18, TM-R17; the server uses
/// `policy.accounts.min_security_keys`).
pub const MIN_SIGNUP_KEYS: usize = 2;
/// `item_type` of `vault_settings` (data-model §2.1).
pub const VAULT_SETTINGS_TYPE: u16 = 0x0101;
/// `bundle_kek` / `bundle_recovery` length (data-model §5.2).
pub const BUNDLE_LEN: usize = 105;

// --- setup token ----------------------------------------------------------------------------------

/// D41: sign-up closed? → `403 signup_closed`; node blocked → 429; `SHA-256(token)` ≠ the stored hash
/// (or none stored) → count the failure for the node, push at the first, audit, `403
/// setup_token_invalid`.
async fn check_setup_token(state: &AppState, node: &NodeIdentity, token: &str) -> ApiResult<()> {
    let now = state.now();
    let key = keys::setup_token(&node.node_stable_id);
    let k = key.clone();
    let (closed, stored) = state
        .db
        .read(move |c| {
            let closed = signup_closed(c)?;
            if !closed {
                ratelimit::check_blocked(c, &k, now)?;
            }
            Ok((closed, meta::get(c, meta::SETUP_TOKEN_HASH)?))
        })
        .await?;
    if closed {
        return Err(ApiError::signup_closed());
    }
    if token_matches(token, stored.as_deref()) {
        return Ok(());
    }
    let node = node.clone();
    state
        .db
        .write_always(move |c| {
            let n = ratelimit::record_failure(c, FailureKind::SetupToken, &key, now)?;
            if n == 1 {
                enqueue_alert(
                    c,
                    now,
                    Alert::SetupTokenFailure,
                    None,
                    Some(&node.node_name),
                )?;
            }
            audit::record(
                c,
                now,
                &AuditEntry::new("signup", Outcome::Denied)
                    .node(&node)
                    .detail(json!({ "reason": "setup_token" })),
            )?;
            Err(ApiError::setup_token_invalid())
        })
        .await
}

/// `token` decodes as base64url to exactly 32 bytes and `SHA-256` of them equals `stored` (constant
/// time). A malformed token is simply a wrong one.
fn token_matches(token: &str, stored: Option<&[u8]>) -> bool {
    let Ok(raw) = decode_b64url_array::<32>(token) else {
        return false;
    };
    let raw = zeroize::Zeroizing::new(raw);
    let h: [u8; 32] = Sha256::digest(raw.as_slice()).into();
    stored.is_some_and(|s| s.len() == 32 && bool::from(h.ct_eq(s)))
}

/// Closed for good: `signup_closed = 1`, or an account exists.
fn signup_closed(c: &Connection) -> ApiResult<bool> {
    let any: bool = c.query_row("SELECT EXISTS (SELECT 1 FROM accounts)", [], |r| r.get(0))?;
    Ok(any || meta::signup_closed(c)?)
}

// --- signup/begin ---------------------------------------------------------------------------------

/// Row 2 body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignupBeginReq {
    /// The one-time token: base64url (no padding) of 32 random bytes.
    pub setup_token: zeroize::Zeroizing<String>,
    /// Client-generated account id (UUIDv4; also the WebAuthn `user.id`).
    pub account_id: AccountId,
    /// Username (normalised to lower-case NFC, `[a-z0-9._-]{3,64}`).
    pub username: String,
    /// The first device (native platforms only).
    pub device: DeviceIn,
    /// A row-71 attestation challenge the device made its keys with (D92 Q-A): it becomes the
    /// flow's `signup` challenge.
    #[serde(default)]
    pub attest_challenge: Option<B64<32>>,
    /// A keyless sign-up (D100 F2, api.md §19.1): no security-key ceremony is started, so it never
    /// needs FIDO metadata; `signup/finish` then accepts only the keyless form.
    #[serde(default)]
    pub keyless: bool,
}

/// Row 2: `{setup_token, account_id, username, device, attest_challenge?, keyless?}` →
/// `{signup_id, challenge, challenge_expires_at, ceremony?}` (`ceremony` absent for a keyless
/// sign-up).
///
/// Order: `device.platform` role (`403 native_app_required` for `web`/`extension`) → field checks
/// (400) → per-node throttle (10 / h) → setup token (D41) → a `signups` row (15 min), a `signup`
/// challenge for `(account_id, device_id)` and the first `signup_register` ceremony of the window
/// `signup_id`. With `keyless: true` (D100 F2), after the field checks: keyless accounts allowed
/// (`409 min_security_keys`), the client build allows them (`409 client_policy`), a hardware device
/// key (`403 hardware_key_required`); then no ceremony (and so no FIDO metadata check).
pub async fn signup_begin(
    State(state): State<AppState>,
    node: NodeIdentity,
    headers: http::HeaderMap,
    ApiJson(req): ApiJson<SignupBeginReq>,
) -> ApiResult<ApiJson<Value>> {
    let device = req.device.validate(Roles::NATIVE)?;
    state
        .config
        .policy
        .check_software_key(device.platform, device.sign_alg)?;
    let keyless = req.keyless;
    if keyless {
        if !state.config.policy.keyless_allowed() {
            return Err(ApiError::min_security_keys());
        }
        if crate::keyless::register::client_refuses_keyless(&headers) {
            return Err(ApiError::client_policy());
        }
        crate::keyless::register::require_hardware(device.platform, device.sign_alg.code())?;
    }
    let username = validate_username(&req.username)?;
    let now = state.now();
    state
        .throttle
        .check(ThrottleKind::SignupBegin, &node.node_stable_id, now)?;
    check_setup_token(&state, &node, &req.setup_token).await?;
    let rp = RelyingParty::from_config(&state.config)?;
    let account_id = req.account_id;
    let attest = req.attest_challenge.map(|b| b.0);
    if let Some(ch) = attest {
        challenge::spend_attest(
            &state.db,
            now,
            ch,
            Purpose::Signup,
            account_id,
            device.device_id,
        )
        .await?;
    }
    let st = state.clone();
    let out = state
        .db
        .write(move |c| {
            if signup_closed(c)? {
                return Err(ApiError::signup_closed());
            }
            if devices::get(c, &device.device_id)?.is_some() {
                return Err(field_error("device.device_id"));
            }
            let rng = st.rng.as_ref();
            let signup_id = random_array::<16>(rng)?;
            let ch = challenge::issue_for_flow(
                c,
                rng,
                now,
                &account_id,
                &device.device_id,
                Purpose::Signup,
                attest.as_ref(),
            )?;
            store::insert_signup(
                c,
                &SignupRow {
                    signup_id,
                    account_id,
                    username: username.clone(),
                    device_id: device.device_id,
                    device_name: device.name.clone(),
                    platform: device.platform.as_str().to_owned(),
                    sign_alg: device.sign_alg.code(),
                    sign_pk: device.sign_pk.clone(),
                    created_at: now,
                    expires_at: ch.expires_at,
                    consumed_at: None,
                    created_node: node.node_stable_id.clone(),
                    keyless,
                },
            )?;
            if keyless {
                return Ok(json!({
                    "signup_id": encode_b64url(&signup_id),
                    "challenge": encode_b64url(&ch.challenge),
                    "challenge_expires_at": ch.expires_at,
                }));
            }
            let cd = CeremonyDevice {
                device_id: device.device_id,
                name: device.name.clone(),
                platform: device.platform,
                sign_alg: device.sign_alg,
                sign_pk: device.sign_pk.clone(),
            };
            let cer = create_registration(
                c,
                &rp,
                rng,
                now,
                &Begin {
                    kind: CeremonyKind::SignupRegister,
                    account_id: None,
                    purpose: None,
                    window_id: Some(signup_id),
                    authenticated: true,
                    device: &cd,
                    session_id: None,
                    exclude_credential: None,
                    stepup_target: None,
                    bound_challenge: None,
                    node: &node,
                },
                *account_id.as_bytes(),
                &username,
                &[],
            )?;
            Ok(json!({
                "signup_id": encode_b64url(&signup_id),
                "challenge": encode_b64url(&ch.challenge),
                "challenge_expires_at": ch.expires_at,
                "ceremony": cer.to_json(),
            }))
        })
        .await?;
    Ok(ApiJson(out))
}

// --- signup/finish --------------------------------------------------------------------------------

// The first vault's records and puts have the wire shape of every commit (`sync::wire`); a put's
// `attachment_ids` must be empty here (no attachment exists before the account).
pub use crate::routes::sync::wire::{ItemRecordIn, PutIn};

/// The first vault (api.md §3 `vault{…}`, the shape of `account/commit`'s `vault_creates[]`).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultIn {
    /// Vault id.
    pub vault_id: VaultId,
    /// The owner's HPKE grant (1168 B).
    pub grant: B64Bytes,
    /// `VaultManifest` seq 1, full signed bytes.
    pub vault_manifest: B64Bytes,
    /// Its items (exactly the manifest's; one `vault_settings`).
    pub puts: Vec<PutIn>,
}

/// Row 3 body (api.md §3).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignupFinishReq {
    /// From `signup/begin`.
    pub signup_id: B64<16>,
    /// The one-time token again (base64url of 32 bytes).
    pub setup_token: zeroize::Zeroizing<String>,
    /// Canonical `KdfParams` (29 B).
    pub kdf_params: B64Bytes,
    /// `AuthKey` (hashed with Argon2id, then dropped).
    pub auth_key: WireKey32,
    /// `RecoveryAuthKey` (hashed, then dropped).
    pub recovery_auth_key: WireKey32,
    /// `UserKeyBundle` wrapped by `KEK` (105 B), stored as uploaded.
    pub bundle_kek: B64Bytes,
    /// `UserKeyBundle` wrapped by `RecoveryWrapKey` (105 B).
    pub bundle_recovery: B64Bytes,
    /// X-Wing public key (1216 B).
    pub user_kem_pk: B64Bytes,
    /// Ed25519 public key of epoch 1.
    pub user_ed25519_pk: B64<32>,
    /// `AccountManifest` seq 1, full signed bytes.
    pub account_manifest: B64Bytes,
    /// The first vault.
    pub vault: VaultIn,
    /// Nicknames of the registered keys (default "YubiKey 1", "YubiKey 2", … in registration order).
    #[serde(default)]
    pub key_nicknames: Vec<KeyNickname>,
    /// The `signup` challenge from `signup/begin`.
    pub challenge: B64<32>,
    /// Device-login signature, purpose `signup`, over `SHA-256(auth_key)` of this body.
    pub device_sig: B64Bytes,
    /// Keyless sign-up (api.md §19.1 row 3, crypto §26.8): the device's approval key (65 B SEC1).
    #[serde(default)]
    pub approval_key: Option<B64<65>>,
    /// Its proof of possession over the `approval-key` message (crypto §26.5).
    #[serde(default)]
    pub approval_key_sig: Option<B64<64>>,
    /// The device key's signature over the same message.
    #[serde(default)]
    pub approval_key_device_sig: Option<B64<64>>,
    /// Platform key attestation (crypto §26.11), required for approvers on keyless accounts.
    #[serde(default)]
    pub attestation: Option<pvault_core::client::Attestation>,
}

/// What the checks before the final transaction established.
struct Checked {
    signup: SignupRow,
    platform: Platform,
    sign_alg: SignAlg,
    keys: Vec<(PendingKey, String)>,
    kdf_params: [u8; 29],
    account_manifest: AccountManifest,
    vault_manifest: VaultManifest,
    /// Server-recomputed `record_hash` of each put, in request order.
    record_hashes: Vec<[u8; 32]>,
}

/// Row 3: creates the account (api.md §3). Not idempotency-cached (it creates a session, CR-14): a
/// retry after success gets `409 already_processed`.
///
/// Checks: a consumed sign-up → `409 already_processed` (the retry case) → setup token (D41) → the
/// sign-up exists (404) and isn't expired (410) →
/// ≥ 2 keys registered in its window (`403 webauthn_required`) → field lengths (400) → `kdf_params`
/// at or above the floor (`422 kdf_below_floor`) → the `AccountManifest` (seq 1, kind 0x00, epoch 1,
/// `recovery_gen` 1, signed by `user_ed25519_pk`, bound to both bundles, both public keys and
/// `kdf_params`, listing exactly the submitted vault with `SHA-256(grant)`) and the `VaultManifest`
/// (seq 1, epoch 1, signed, listing exactly the submitted items, one `vault_settings`) with the core's
/// `verify_sync` (`422 manifest_invalid`) → the device-login signature (purpose `signup`,
/// `SHA-256(auth_key)`, `401 signature_invalid`) → Argon2id `AuthHash` / `RecoveryAuthHash` → one
/// transaction: token still valid and sign-up still open, the challenge consumed, every row created,
/// the token hash deleted, `signup_closed = 1`, an `mp` session; audit `signup`; Pushover.
pub async fn signup_finish(
    State(state): State<AppState>,
    node: NodeIdentity,
    headers: http::HeaderMap,
    ApiJson(req): ApiJson<SignupFinishReq>,
) -> ApiResult<Response> {
    let now = state.now();
    let signup_id = req.signup_id.0;
    let (signup, window) = state
        .db
        .read(move |c| {
            let s = store::get_signup(c, &signup_id)?;
            let w = store::window_registrations(c, &signup_id)?;
            Ok((s, w))
        })
        .await?;
    // A retry of the request that created the account (CR-14) answers 409 even though sign-up is
    // closed by then; everything else goes through the token check first.
    if signup.as_ref().is_some_and(|s| s.consumed_at.is_some()) {
        return Err(ApiError::already_processed());
    }
    check_setup_token(&state, &node, &req.setup_token).await?;
    let signup = signup.ok_or_else(ApiError::not_found)?;
    if now >= signup.expires_at {
        return Err(ApiError::ceremony_expired());
    }
    // Keyless sign-up (api.md §19.1 row 3, crypto §26.8): bound at `signup/begin` (D100 F2). It
    // needs an approval key (and no key can be in its window: no ceremony was started); a keyed
    // sign-up is never finished as a keyless one.
    let keyless = signup.keyless;
    if keyless && (req.approval_key.is_none() || !window.is_empty()) {
        return Err(ApiError::webauthn_required()
            .with_details(json!({ "registered_count": window.len(), "required": 0 })));
    }
    let min_keys = if keyless {
        crate::keyless::register::check_allowed(&state, &headers, &signup)?;
        0
    } else {
        usize::try_from(state.config.policy.keyed_min_keys()).unwrap_or(MIN_SIGNUP_KEYS)
    };
    let checked = check_finish(&req, signup, &window, now, min_keys)?;
    let keyless_reg = if keyless {
        Some(
            crate::keyless::register::Registration::check(
                &state,
                &crate::keyless::register::Fields {
                    approval_key: req.approval_key.as_ref().map(|b| b.0),
                    approval_key_sig: req.approval_key_sig.as_ref().map(|b| b.0),
                    approval_key_device_sig: req.approval_key_device_sig.as_ref().map(|b| b.0),
                    attestation: req.attestation.clone(),
                },
                checked.signup.account_id,
                checked.signup.device_id,
                checked.platform,
                checked.sign_alg,
                &checked.signup.sign_pk,
                req.challenge.0,
                req.challenge.0,
            )
            .await?,
        )
    } else {
        None
    };
    let auth_key = req.auth_key.into_auth_key();
    let recovery_auth_key = req.recovery_auth_key.into_recovery_auth_key();

    // Device-login signature (crypto §8.1, purpose signup). Verified here, consumed in the final
    // transaction; a bad signature burns the challenge and counts for the device.
    let pk = DevicePublicKey::from_bytes(checked.sign_alg, &checked.signup.sign_pk)
        .map_err(|_| ApiError::internal())?;
    let dl = DlParams {
        purpose: Purpose::Signup,
        account_id: checked.signup.account_id,
        device_id: checked.signup.device_id,
        sign_alg: checked.sign_alg,
        public_key: &pk,
        auth_key: Some(&auth_key),
    };
    let ch = req.challenge.0;
    if verify_dl_signature(&dl, &ch, &req.device_sig.0).is_err() {
        let (a, d) = (checked.signup.account_id, checked.signup.device_id);
        let n = node.clone();
        state
            .db
            .write_always(move |c| {
                let _ = challenge::consume(c, now, &ch, Purpose::Signup, &a, &d)?;
                record_devsig_failure(c, &d, &n, now)?;
                Err(ApiError::signature_invalid())
            })
            .await?;
        return Err(ApiError::signature_invalid());
    }

    let (auth_hash, recovery_hash) = hash_keys(&state, &auth_key, &recovery_auth_key).await?;
    drop(auth_key);
    drop(recovery_auth_key);

    let token = req.setup_token;
    let grant = req.vault.grant.0;
    let bundle_kek = req.bundle_kek.0;
    let bundle_recovery = req.bundle_recovery.0;
    let user_kem_pk = req.user_kem_pk.0;
    let user_ed25519_pk = req.user_ed25519_pk.0;
    let vault_id = req.vault.vault_id;
    // The first vault is written by the sync feature's `vault_write::apply` (the same rows as every
    // later vault create): the plan is the one `check_finish` verified with the core's `verify_sync`.
    let plan = vault_write::Plan {
        vault_id,
        manifest: checked.vault_manifest.clone(),
        puts: req
            .vault
            .puts
            .into_iter()
            .zip(checked.record_hashes.iter().copied())
            .collect(),
        deletes: Vec::new(),
    };
    // The registered keys as the app shows them (api.md §3, §4.5; review 2026-11-13, finding 5).
    let security_keys: Vec<Value> = checked
        .keys
        .iter()
        .map(|(k, nickname)| {
            let mut v = k.registered_json();
            v["nickname"] = json!(nickname);
            v
        })
        .collect();
    let st = state.clone();
    let node2 = node.clone();
    let binding = state.config.policy.peer_binding;
    let new_mp_age = state.config.policy.mp_max_age_s;
    let issued = state
        .db
        .write(move |c| {
            let signup = &checked.signup;
            if signup_closed(c)? {
                return Err(ApiError::signup_closed());
            }
            if !token_matches(&token, meta::get(c, meta::SETUP_TOKEN_HASH)?.as_deref()) {
                return Err(ApiError::setup_token_invalid());
            }
            if !store::consume_signup(c, &signup.signup_id, now)? {
                return Err(ApiError::already_processed());
            }
            if challenge::consume(
                c,
                now,
                &ch,
                Purpose::Signup,
                &signup.account_id,
                &signup.device_id,
            )?
            .is_err()
            {
                return Err(ApiError::signature_invalid());
            }
            if devices::get(c, &signup.device_id)?.is_some() {
                return Err(field_error("device.device_id"));
            }
            let account_id = signup.account_id;
            let head = &checked.account_manifest;
            accounts::insert(
                c,
                &AccountRow {
                    account_id,
                    username: signup.username.clone(),
                    created_at: now,
                    kdf_params: checked.kdf_params,
                    auth_hash,
                    recovery_auth_hash: recovery_hash,
                    recovery_gen: 1,
                    user_key_epoch: 1,
                    user_kem_pk,
                    user_ed25519_pk,
                    bundle_kek,
                    bundle_recovery,
                    state: AccountState::Active,
                    mp_max_age_s: new_mp_age,
                    mp_changed_at: now,
                    kit_generated_at: now,
                },
            )?;
            manifests::insert_account_manifest(
                c,
                &account_id,
                1,
                0,
                1,
                head.bytes(),
                head.hash(),
                &signup.device_id,
                now,
            )?;
            accounts::insert_epoch_key(c, &account_id, 1, &user_ed25519_pk, 1)?;
            vault_write::apply(
                c,
                &plan,
                Some((&account_id, &grant[..])),
                &signup.device_id,
                now,
            )?;
            for (k, nickname) in &checked.keys {
                store::insert_credential(
                    c,
                    &CredentialRow {
                        credential_id: k.credential_id().to_vec(),
                        account_id,
                        credential: crate::webauthn::write_passkey(&k.passkey)?,
                        aaguid: k.aaguid,
                        model: k.model.clone(),
                        nickname: nickname.clone(),
                        created_at: now,
                        last_used_at: None,
                        created_origin: k.origin.clone(),
                        sign_count: 0,
                    },
                )?;
                store::set_mds_fields(c, k.credential_id(), k.cert_level.as_deref(), k.mds_no)?;
            }
            let origin = match checked.keys.first() {
                Some((k, _)) => k.origin.clone(),
                None => crate::keyless::register::origin_label(&st, checked.platform),
            };
            devices::insert(
                c,
                &DeviceRow {
                    device_id: signup.device_id,
                    account_id,
                    name: signup.device_name.clone(),
                    platform: checked.platform,
                    sign_alg: checked.sign_alg,
                    sign_pk: signup.sign_pk.clone(),
                    quick_unlock: devices::quick_unlock_for(checked.platform, checked.sign_alg),
                    enrolled_at: now,
                    enrolled_with_credential: None,
                    enrolled_node: node2.node_stable_id.clone(),
                    last_seen_at: Some(now),
                    last_seen_node: Some(node2.node_stable_id.clone()),
                    last_mp_login_at: Some(now),
                    boot_marker: None,
                    revoked_at: None,
                    revoked_by: None,
                    revoke_reason: None,
                    enrolled_origin: origin.clone(),
                },
            )?;
            if let Some(reg) = &keyless_reg {
                reg.apply(c, &st, now)?;
                let delay = st.config.policy.keyless_delay_default_s;
                crate::keyless::set_mode(
                    c,
                    &account_id,
                    crate::keyless::Mode::Keyless,
                    Some(delay),
                )?;
            }
            store::consume_window(c, &signup.signup_id, now)?;
            meta::delete(c, meta::SETUP_TOKEN_HASH)?;
            meta::set(c, meta::SIGNUP_CLOSED, b"1")?;
            let issued = session::create(
                c,
                st.rng.as_ref(),
                now,
                &NewSession {
                    account_id,
                    device_id: signup.device_id,
                    kind: SessionKind::Mp,
                    node_stable_id: node2.session_key(binding),
                    absolute_expires_at: session::absolute_expiry(
                        SessionKind::Mp,
                        now,
                        now,
                        new_mp_age,
                    ),
                    account_state: AccountState::Active,
                },
            )?;
            audit::record(
                c,
                now,
                &AuditEntry::new("signup", Outcome::Ok)
                    .account(account_id)
                    .device(signup.device_id)
                    .session(issued.session_id)
                    .node(&node2)
                    .origin(&origin)
                    .detail(json!({
                        "platform": checked.platform.as_str(),
                        "security_keys": checked.keys.len(),
                    })),
            )?;
            enqueue_alert(
                c,
                now,
                Alert::Signup,
                Some(&signup.device_name),
                Some(&node2.node_name),
            )?;
            Ok(issued)
        })
        .await?;
    Ok(issued.into_response_with(json!({ "security_keys": security_keys })))
}

/// Everything about the body that needs no secret and no database write.
fn check_finish(
    req: &SignupFinishReq,
    signup: SignupRow,
    window: &[Vec<u8>],
    now: i64,
    min_keys: usize,
) -> ApiResult<Checked> {
    let platform = Platform::parse(&signup.platform).ok_or_else(ApiError::internal)?;
    let sign_alg = SignAlg::from_code(signup.sign_alg).map_err(|_| ApiError::internal())?;

    // ≥ `min_security_keys` keys registered in this sign-up (D18, TM-R17; install-policy §3.1); distinct ids by construction (each POST
    // refused an id already in the window or stored).
    let mut keys: Vec<PendingKey> = Vec::new();
    for b in window {
        keys.push(PendingKey::read(b)?);
    }
    if keys.len() < min_keys {
        return Err(ApiError::webauthn_required()
            .with_details(json!({ "registered_count": keys.len(), "required": min_keys })));
    }
    let mut named = Vec::with_capacity(keys.len());
    for n in &req.key_nicknames {
        if !keys
            .iter()
            .any(|k| k.credential_id() == n.credential_id.0.as_slice())
        {
            return Err(field_error("key_nicknames"));
        }
    }
    for (i, k) in keys.into_iter().enumerate() {
        let nickname = match req
            .key_nicknames
            .iter()
            .find(|n| n.credential_id.0.as_slice() == k.credential_id())
        {
            Some(n) => validate_label(&n.nickname, "key_nicknames")?,
            None => format!("YubiKey {}", i + 1),
        };
        named.push((k, nickname));
    }

    // Lengths and formats (400).
    let kdf = KdfParams::from_bytes(&req.kdf_params.0).map_err(|_| field_error("kdf_params"))?;
    match kdf.check_bounds() {
        Ok(()) => {}
        Err(KdfError::BelowFloor) => return Err(ApiError::kdf_below_floor()),
        Err(_) => return Err(field_error("kdf_params")),
    }
    if req.bundle_kek.0.len() != BUNDLE_LEN {
        return Err(field_error("bundle_kek"));
    }
    if req.bundle_recovery.0.len() != BUNDLE_LEN {
        return Err(field_error("bundle_recovery"));
    }
    if req.user_kem_pk.0.len() != XWING_PK_LEN {
        return Err(field_error("user_kem_pk"));
    }
    let kem =
        UserKemPublicKey::from_bytes(&req.user_kem_pk.0).map_err(|_| field_error("user_kem_pk"))?;
    let ed = Ed25519PublicKey::from_bytes(&req.user_ed25519_pk.0)
        .map_err(|_| field_error("user_ed25519_pk"))?;
    if req.vault.grant.0.len() != GRANT_LEN {
        return Err(field_error("vault.grant"));
    }
    if req.device_sig.0.len() != 64 {
        return Err(field_error("device_sig"));
    }
    if req.vault.puts.is_empty() || req.vault.puts.len() > PUTS_PER_COMMIT {
        return Err(field_error("vault.puts"));
    }
    let mut settings = 0usize;
    for p in &req.vault.puts {
        let r = &p.record;
        if r.vault_id != req.vault.vault_id {
            return Err(manifest_invalid("item_vault_mismatch"));
        }
        if r.revision != 1 || r.vault_key_epoch != 1 {
            return Err(manifest_invalid("item_revision"));
        }
        if r.overview.0.len() > OVERVIEW_MAX || r.details.0.len() > DETAILS_MAX {
            return Err(ApiError::too_large());
        }
        if r.item_type == VAULT_SETTINGS_TYPE {
            settings += 1;
        }
        // No attachment can exist before the account does.
        if !p.attachment_ids.is_empty() {
            return Err(field_error("vault.puts"));
        }
    }
    // data-model §2.9: exactly one `vault_settings`, created with the vault (api.md §5.3).
    if settings != 1 {
        return Err(manifest_invalid("vault_settings"));
    }

    // Manifests, with the core's read rule from a fresh state (genesis trusts seq 1's key, crypto §5.3).
    let account_id = signup.account_id;
    let records: Vec<ItemRecordRef<'_>> = req
        .vault
        .puts
        .iter()
        .map(|p| ItemRecordRef {
            vault_id: p.record.vault_id,
            item_id: p.record.item_id,
            item_type: p.record.item_type,
            revision: p.record.revision,
            vault_key_epoch: p.record.vault_key_epoch,
            wrapped_item_key: &p.record.wrapped_item_key.0,
            overview: &p.record.overview.0,
            details: &p.record.details.0,
        })
        .collect();
    let vm_bytes = req.vault.vault_manifest.0.as_slice();
    let vault_chain = [vm_bytes];
    let vaults = [VaultSyncInput {
        vault_id: req.vault.vault_id,
        grant: &req.vault.grant.0,
        chain: &vault_chain,
        head: vm_bytes,
        records: &records,
    }];
    let am_bytes = req.account_manifest.0.as_slice();
    let account_chain = [am_bytes];
    let kem_bytes: &[u8; XWING_PK_LEN] = kem.as_bytes();
    let out = verify_sync(
        &VerifierState::new(account_id),
        &SyncInput {
            account_chain: &account_chain,
            account_head: am_bytes,
            bundle_kek: &req.bundle_kek.0,
            bundle_recovery: &req.bundle_recovery.0,
            public_keys: HeadKeys {
                user_kem_pk: kem_bytes,
                user_ed25519_pk: ed,
            },
            kdf_params: Some(&kdf),
            vaults: &vaults,
            now_ms: as_core_ms(now),
        },
    )
    .map_err(|e| manifest_invalid(e.code()))?;
    let head = out.account_head;
    let b = head.body();
    if b.kind != AccountManifestKind::Normal
        || b.seq != 1
        || b.user_key_epoch != 1
        || b.recovery_gen != 1
        || b.vaults.len() != 1
    {
        return Err(manifest_invalid("signup_head"));
    }
    let vm = out
        .vault_heads
        .get(&req.vault.vault_id)
        .cloned()
        .ok_or_else(|| manifest_invalid("vault_missing"))?;
    let vb = vm.body();
    if vb.seq != 1 || vb.vault_key_epoch != 1 || vb.signer_epoch != 1 {
        return Err(manifest_invalid("signup_vault_head"));
    }
    let record_hashes = records
        .iter()
        .map(|r| record_hash(r).map_err(|e| manifest_invalid(e.code())))
        .collect::<ApiResult<Vec<[u8; 32]>>>()?;
    Ok(Checked {
        signup,
        platform,
        sign_alg,
        keys: named,
        kdf_params: kdf.to_bytes(),
        account_manifest: head,
        vault_manifest: vm,
        record_hashes,
    })
}

fn manifest_invalid(reason: &str) -> ApiError {
    ApiError::manifest_invalid().with_details(json!({ "reason": reason }))
}

/// `AuthHash` and `RecoveryAuthHash` (Argon2id, server parameters, fresh salts; crypto §2.4, §7.1;
/// no pepper, D32) on the blocking pool, outside any transaction, within the KDF concurrency limit.
async fn hash_keys(
    state: &AppState,
    auth_key: &AuthKey,
    recovery_auth_key: &RecoveryAuthKey,
) -> ApiResult<(String, String)> {
    let _permit = state
        .kdf_permits
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| ApiError::unavailable())?;
    let (ak, rk) = (auth_key.clone_secret(), recovery_auth_key.clone_secret());
    let r = tokio::task::spawn_blocking(move || {
        let mut rng = OsRng;
        Ok::<_, AuthHashError>((
            auth_hash(&ak, &mut rng)?,
            recovery_auth_hash(&rk, &mut rng)?,
        ))
    })
    .await
    .map_err(|_| ApiError::internal())?;
    r.map_err(|e| match e {
        AuthHashError::OutOfMemory => ApiError::unavailable(),
        _ => ApiError::internal(),
    })
}
