//! Row 68: `POST /v1/attestation/tpm/begin` (crypto §26.11 Linux/Windows row, api.md §19.3).
//!
//! Auth: gate + a context: an unused or reserved `enrol` / `signup` / `recover` challenge of this
//! `(account, device)`, or (only with a session of this device: D90) its `op` challenge. The
//! challenge isn't consumed here: the registering request consumes it (and checks the activation
//! session names it); an `op` context is re-checked and burnt by the finishing session request
//! (rows 66 and 69, `attest::finish`).

use axum::extract::State;
use pvault_core::client::{TpmActivation, TpmAttestationBegin};
use pvault_core::encoding::encode_b64url;
use rusqlite::params;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::attest::tpm::{self, credential};
use crate::attest::{TPM_SESSION_TTL_MS, invalid};
use crate::auth::session::{Authed, SessionRejection};
use crate::error::ApiError;
use crate::gate::NodeIdentity;
use crate::http::encoding::ApiJson;
use crate::http::ratelimit::ThrottleKind;
use crate::rng::{ServerRng, random_array};
use crate::state::AppState;

struct Rng<'a>(&'a dyn ServerRng);

impl credential::CredentialRng for Rng<'_> {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), credential::CredentialError> {
        self.0
            .fill(buf)
            .map_err(|_| credential::CredentialError::Crypto)
    }
}

/// Row 71 body.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ChallengeBody {
    account_id: pvault_core::encoding::AccountId,
    device_id: pvault_core::encoding::DeviceId,
    purpose: String,
}

/// Row 71: `POST /v1/attestation/challenge {account_id, device_id, purpose}` → `{challenge,
/// expires_at}` (gate only; D92 Q-A). The challenge a client makes its keys with **before**
/// `signup/begin`, `enrol/begin` or `recover/start`, which take it as `attest_challenge`. Nothing
/// about the account is checked or revealed; the per-node throttle of `enrol/begin` applies.
pub(super) async fn challenge(
    State(state): State<AppState>,
    node: NodeIdentity,
    ApiJson(req): ApiJson<ChallengeBody>,
) -> crate::error::ApiResult<ApiJson<Value>> {
    state
        .throttle
        .check(ThrottleKind::EnrolBegin, &node.node_stable_id, state.now())?;
    let purpose = crate::auth::challenge::attest_purpose(&req.purpose).ok_or_else(|| {
        ApiError::bad_request().with_details(serde_json::json!({ "field": "purpose" }))
    })?;
    let now = state.now();
    let rng = state.rng.clone();
    let ch = state
        .db
        .write(move |c| {
            crate::auth::challenge::issue_attest(
                c,
                rng.as_ref(),
                now,
                &req.account_id,
                &req.device_id,
                purpose,
            )
        })
        .await?;
    Ok(ApiJson(serde_json::json!({
        "challenge": encode_b64url(&ch.challenge),
        "expires_at": ch.expires_at,
    })))
}

/// Row 68.
pub(super) async fn tpm_begin(
    State(state): State<AppState>,
    session: Result<Authed, SessionRejection>,
    node: NodeIdentity,
    ApiJson(req): ApiJson<TpmAttestationBegin>,
) -> Result<ApiJson<Value>, SessionRejection> {
    state
        .throttle
        .check(ThrottleKind::EnrolBegin, &node.node_stable_id, state.now())?;
    if req.ek_cert.len() > 8192 || req.ek_pub.len() > 1024 || req.ak_public.len() > 1024 {
        return Err(ApiError::bad_request().into());
    }
    // An `op` context counts only with a session of this very device (D90: rows 68/69 strict).
    let op_context_ok = session
        .as_ref()
        .is_ok_and(|a| a.account_id == req.account_id && a.device_id == req.device_id);
    // The AK's own public area first (a non-restricted key could sign a forged TPMS_ATTEST).
    let ak = tpm::check_ak(&req.ak_public).map_err(|e| invalid(e.as_str()))?;
    let _ = ak;
    let ek = tpm::check_ek(&req.ek_pub).map_err(|e| invalid(e.as_str()))?;
    let ek_hash: [u8; 32] = Sha256::digest(&req.ek_pub).into();
    let allowlisted = state.ek_allow.contains(&ek_hash);
    if !allowlisted {
        let cert = crate::pki::parse_cert(&req.ek_cert).map_err(|_| invalid("tpm_malformed"))?;
        if !tpm::ek_cert_matches(&cert, &ek) {
            return Err(invalid("tpm_ek_mismatch").into());
        }
    }
    let ak_name = tpm::wire::name(&req.ak_public).map_err(|_| invalid("tpm_malformed"))?;
    let now = state.now();
    let rng = state.rng.clone();
    let out = state
        .db
        .write(move |c| {
            // The context: an open challenge of this (account, device), any purpose this row allows
            // (`op` only with the device's session; otherwise -1 matches no purpose).
            let ok: i64 = c.query_row(
                "SELECT COUNT(*) FROM challenges WHERE challenge = ?1 AND account_id = ?2 AND device_id = ?3
                 AND used_at IS NULL AND expires_at > ?4 AND purpose IN (?5, ?6, ?7, ?8)",
                params![
                    &req.context_challenge[..],
                    &req.account_id.as_bytes()[..],
                    &req.device_id.as_bytes()[..],
                    now,
                    i64::from(pvault_core::device::Purpose::Enrol.code()),
                    i64::from(pvault_core::device::Purpose::Signup.code()),
                    i64::from(pvault_core::device::Purpose::Recover.code()),
                    if op_context_ok {
                        i64::from(pvault_core::device::Purpose::Op.code())
                    } else {
                        -1
                    },
                ],
                |r| r.get(0),
            )?;
            if ok == 0 {
                return Err(ApiError::signature_invalid());
            }
            let secret = random_array::<32>(rng.as_ref())?;
            let cred = credential::make_credential(&req.ek_pub, &ak_name, &secret, &mut Rng(rng.as_ref()))
                .map_err(|_| invalid("tpm_ek_mismatch"))?;
            let id = random_array::<16>(rng.as_ref())?;
            let challenge = random_array::<32>(rng.as_ref())?;
            let expires_at = now + TPM_SESSION_TTL_MS;
            c.execute(
                "INSERT INTO attestation_sessions (attestation_id, account_id, device_id, context_challenge,
                     ak_public, ek_public, ek_cert, secret_hash, attestation_challenge, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    &id[..],
                    &req.account_id.as_bytes()[..],
                    &req.device_id.as_bytes()[..],
                    &req.context_challenge[..],
                    req.ak_public,
                    req.ek_pub,
                    req.ek_cert,
                    &Sha256::digest(secret)[..],
                    &challenge[..],
                    expires_at
                ],
            )?;
            Ok(TpmActivation {
                attestation_id: encode_b64url(&id),
                credential_blob: cred.credential_blob,
                encrypted_secret: cred.encrypted_secret,
                attestation_challenge: challenge,
                expires_at,
            })
        })
        .await?;
    Ok(ApiJson(
        serde_json::to_value(out).map_err(|_| ApiError::internal())?,
    ))
}
