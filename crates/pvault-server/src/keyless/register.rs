//! Registering a native device's approval key and platform attestation in the requests that create
//! a device on a keyless account (`signup/finish`, `enrol/finish`, `recover/finish`; crypto §26.5,
//! §26.8, §26.11). The checks that need no transaction run first ([`Registration::check`]); the
//! bindings that do run inside the request's transaction ([`Registration::apply`]).

use http::HeaderMap;
use pvault_core::client::Attestation;
use pvault_core::device::{ApprovalKeyMessage, DevicePublicKey, P256PublicKey, SignAlg};
use pvault_core::encoding::{AccountId, DeviceId};
use rusqlite::Connection;
use serde_json::json;

use crate::attest::{self, Prepared, Subject};
use crate::error::{ApiError, ApiResult};
use crate::http::role::Platform;
use crate::state::AppState;

/// The fields a registering request carries (flattened in its body).
#[derive(Debug, Clone, Default)]
pub struct Fields {
    /// `approval_key` (65 B SEC1).
    pub approval_key: Option<[u8; 65]>,
    /// `approval_key_sig`.
    pub approval_key_sig: Option<[u8; 64]>,
    /// `approval_key_device_sig`.
    pub approval_key_device_sig: Option<[u8; 64]>,
    /// `attestation`.
    pub attestation: Option<Attestation>,
}

impl Fields {
    /// Whether any keyless field is present.
    pub fn any(&self) -> bool {
        self.approval_key.is_some() || self.attestation.is_some()
    }
}

/// `Pvault-Client-Policy: keyless=0` (api.md §19.1): a client that can't follow keyless mode never
/// creates it (`409 client_policy`).
pub fn client_refuses_keyless(headers: &HeaderMap) -> bool {
    headers
        .get(pvault_core::policy::CLIENT_POLICY_HEADER)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.split(',').any(|p| p.trim() == "keyless=0"))
}

/// Before a keyless sign-up: the server allows keyless accounts (`min_security_keys = 0`), the client
/// build does, and the device is native with a hardware key.
pub fn check_allowed(
    state: &AppState,
    headers: &HeaderMap,
    signup: &crate::routes::signup_webauthn::store::SignupRow,
) -> ApiResult<()> {
    if !state.config.policy.keyless_allowed() {
        return Err(ApiError::webauthn_required().with_details(json!({
            "registered_count": 0,
            "required": state.config.policy.keyed_min_keys(),
        })));
    }
    if client_refuses_keyless(headers) {
        return Err(ApiError::client_policy());
    }
    let platform = Platform::parse(&signup.platform).ok_or_else(ApiError::internal)?;
    require_hardware(platform, signup.sign_alg)
}

/// A native platform needs `sign_alg = 2` on a keyless account (crypto §26.2).
pub fn require_hardware(platform: Platform, sign_alg: u8) -> ApiResult<()> {
    if crate::keyless::is_native(platform) && sign_alg != SignAlg::P256.code() {
        return Err(ApiError::hardware_key_required());
    }
    Ok(())
}

/// The enrolment `origin` label of a device created without a WebAuthn ceremony.
pub fn origin_label(state: &AppState, platform: Platform) -> String {
    crate::webauthn::RelyingParty::from_config(&state.config)
        .ok()
        .and_then(|rp| rp.origins().for_platform(platform).map(str::to_owned))
        .unwrap_or_else(|| "keyless".to_owned())
}

struct Ids {
    account_id: AccountId,
    device_id: DeviceId,
    platform: Platform,
    sign_alg: SignAlg,
}

/// What [`Registration::check`] verified.
#[derive(Debug, Clone)]
pub struct Registration {
    approval_pk: Option<[u8; 65]>,
    attestation: Option<(Attestation, Prepared)>,
    account_id: AccountId,
    device_id: DeviceId,
    platform: Platform,
    sign_pk: Vec<u8>,
    challenge: [u8; 32],
    sign_challenge: [u8; 32],
}

impl Registration {
    /// The approval-key message (both signatures, over the request's own challenge) and the
    /// attestation's outside-the-transaction part. Native devices need an approval key; attestation
    /// is required except on the platforms that may be sign-in only (D84/D85). `sign_challenge`:
    /// the challenge of the request that fixed the device key (the flow's own, or a recovery's
    /// row-71 challenge; [`Subject::sign_challenge`]).
    #[allow(clippy::too_many_arguments)]
    pub async fn check(
        state: &AppState,
        f: &Fields,
        account_id: AccountId,
        device_id: DeviceId,
        platform: Platform,
        sign_alg: SignAlg,
        sign_pk: &[u8],
        challenge: [u8; 32],
        sign_challenge: [u8; 32],
    ) -> ApiResult<Self> {
        Self::check_with(
            state,
            f,
            Ids {
                account_id,
                device_id,
                platform,
                sign_alg,
            },
            sign_pk,
            (challenge, sign_challenge),
            true,
        )
        .await
    }

    /// A keyed account's registering request (`enrol/finish` with a ceremony): the same evidence is
    /// accepted and recorded but optional (crypto §26.11), and so is the approval key.
    #[allow(clippy::too_many_arguments)]
    pub async fn check_optional(
        state: &AppState,
        f: &Fields,
        account_id: AccountId,
        device_id: DeviceId,
        platform: Platform,
        sign_alg: SignAlg,
        sign_pk: &[u8],
        challenge: [u8; 32],
    ) -> ApiResult<Self> {
        // An approval key only next to a hardware-declared (P-256) device key (review L3, D93):
        // a software device key can't anchor one.
        if f.approval_key.is_some() && sign_alg != SignAlg::P256 {
            return Err(ApiError::hardware_key_required());
        }
        Self::check_with(
            state,
            f,
            Ids {
                account_id,
                device_id,
                platform,
                sign_alg,
            },
            sign_pk,
            (challenge, challenge),
            false,
        )
        .await
    }

    async fn check_with(
        state: &AppState,
        f: &Fields,
        ids: Ids,
        sign_pk: &[u8],
        (challenge, sign_challenge): ([u8; 32], [u8; 32]),
        required: bool,
    ) -> ApiResult<Self> {
        let Ids {
            account_id,
            device_id,
            platform,
            sign_alg,
        } = ids;
        if required {
            require_hardware(platform, sign_alg.code())?;
        }
        let native = required && crate::keyless::is_native(platform);
        let approval_pk = match (
            f.approval_key,
            f.approval_key_sig,
            f.approval_key_device_sig,
        ) {
            (Some(pk), Some(sig), Some(dsig)) => {
                let apk = P256PublicKey::from_sec1_uncompressed(&pk).map_err(|_| {
                    ApiError::bad_request().with_details(json!({ "field": "approval_key" }))
                })?;
                let dk = DevicePublicKey::from_bytes(sign_alg, sign_pk)
                    .map_err(|_| ApiError::internal())?;
                let m = ApprovalKeyMessage::new(apk, challenge, account_id, device_id, dk);
                m.verify(&sig).map_err(|_| ApiError::signature_invalid())?;
                m.verify_device(&dsig)
                    .map_err(|_| ApiError::signature_invalid())?;
                Some(pk)
            }
            (None, None, None) if !native => None,
            (None, None, None) => return Err(ApiError::approval_key_required()),
            _ => {
                return Err(
                    ApiError::bad_request().with_details(json!({ "field": "approval_key" }))
                );
            }
        };
        let attestation = match &f.attestation {
            Some(a) => Some((a.clone(), attest::prepare(state, platform, a).await?)),
            None if native && !crate::keyless::may_be_sign_in_only(platform) => {
                return Err(ApiError::attestation_required());
            }
            None => None,
        };
        Ok(Self {
            approval_pk,
            attestation,
            account_id,
            device_id,
            platform,
            sign_pk: sign_pk.to_vec(),
            challenge,
            sign_challenge,
        })
    }

    /// Inside the request's transaction, after the device row exists: the attestation bindings, the
    /// approval key, the attested flag.
    pub fn apply(&self, c: &Connection, state: &AppState, now: i64) -> ApiResult<()> {
        if let Some((a, p)) = &self.attestation {
            let rec = attest::finish(
                c,
                state,
                a,
                p,
                &Subject {
                    account_id: self.account_id,
                    device_id: self.device_id,
                    platform: self.platform,
                    challenge: self.challenge,
                    sign_challenge: Some(self.sign_challenge),
                    tpm_context: Some(self.challenge),
                    sign_pk: &self.sign_pk,
                    approval_pk: self.approval_pk.as_ref().map(|p| &p[..]),
                },
                now,
            )?;
            crate::keyless::set_attested(c, &self.device_id, &rec, now)?;
        }
        if let Some(pk) = &self.approval_pk {
            crate::keyless::set_approval_key(c, &self.device_id, pk)?;
        }
        Ok(())
    }
}
