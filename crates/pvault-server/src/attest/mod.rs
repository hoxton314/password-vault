//! Platform key attestation (crypto §26.11; D83 Q3, D84–D87): the server-side verifiers and the
//! dispatcher the registering requests call.
//!
//! Every registering request (`signup/finish`, `enrol/finish`, `recover/finish`, `devices/{id}/key`,
//! `devices/{id}/approval-key`, `devices/{id}/attest`) that carries `attestation` runs
//! [`prepare`] before its transaction (TPM: the EK chain and its revocation, which may need the
//! network) and [`finish`] inside it (the bindings to the request's challenge and keys, the TPM
//! activation session, App Attest counters). On keyless accounts attestation is required for
//! approvers; on keyed accounts it is optional and only recorded.

pub mod android;
pub mod android_status;
pub mod apple;
pub mod derlite;
pub mod ek_allow;
pub mod revocation;
pub mod tpm;
pub mod tpm_roots;

use pvault_core::client::{Attestation, TpmEvidence};
use pvault_core::encoding::{AccountId, DeviceId};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::error::{ApiError, ApiResult};
use crate::http::role::Platform;
use crate::keyless::AttestationRecord;
use crate::state::AppState;

/// TTL of a TPM activation session (api row 68: 5 min).
pub const TPM_SESSION_TTL_MS: i64 = 5 * 60 * 1000;

/// `422 attestation_invalid` with `details.reason`.
pub fn invalid(reason: &str) -> ApiError {
    ApiError::attestation_invalid().with_details(json!({ "reason": reason }))
}

/// What the request registers, and the challenge it is bound to.
#[derive(Debug, Clone)]
pub struct Subject<'a> {
    /// Account.
    pub account_id: AccountId,
    /// Device.
    pub device_id: DeviceId,
    /// Its platform.
    pub platform: Platform,
    /// The request's own challenge (`enrol` / `signup` / `recover` / `op`): Android and App Attest
    /// evidence is bound to it.
    pub challenge: [u8; 32],
    /// Android: the challenge `DeviceSignKP`'s chain must carry (check 5): the challenge of the
    /// request that registered that key. Equal to `challenge` except for a recovery (the key is
    /// fixed by `recover/start`, whose row-71 challenge is kept on the row). `None`: the request
    /// registers no device key and the device is attested already (row 66), so that chain isn't
    /// sent or checked (D92 Q-A: never a stale challenge).
    pub sign_challenge: Option<[u8; 32]>,
    /// TPM: the context the activation session must name (the `enrol` / `signup` / `recover`
    /// challenge); `None` for session requests (rows 66 and 69), whose context was a separate `op`
    /// challenge of the device: re-checked at finish (still unused, of this account and device)
    /// and burnt then, so a context serves one attestation (D90, rows 68/69 strict).
    pub tpm_context: Option<[u8; 32]>,
    /// `DeviceSignKP` (65 B SEC1).
    pub sign_pk: &'a [u8],
    /// `ApprovalSignKP` (65 B SEC1), when the request registers one.
    pub approval_pk: Option<&'a [u8]>,
}

/// The outcome of [`prepare`] that [`finish`] needs.
#[derive(Debug, Clone)]
pub enum Prepared {
    /// TPM: the EK chain verdict.
    Tpm {
        /// `checked` / `unchecked` (D87).
        revocation: &'static str,
        /// The EK passed through the admin allowlist (D84 (a)).
        allowlisted: bool,
    },
    /// Android and Apple need nothing from outside the transaction.
    Local,
}

/// The format word of evidence.
pub fn format_of(a: &Attestation) -> &'static str {
    match a {
        Attestation::Tpm(_) => "tpm",
        Attestation::AndroidKey(_) => "android-key",
        Attestation::AppleAppAttest(_) => "apple-appattest",
    }
}

fn platform_fits(p: Platform, a: &Attestation) -> bool {
    matches!(
        (p, a),
        (
            Platform::Linux | Platform::Cli | Platform::Windows,
            Attestation::Tpm(_)
        ) | (Platform::Android, Attestation::AndroidKey(_))
            | (Platform::Ios, Attestation::AppleAppAttest(_))
    )
}

/// Before the transaction: platform/format fit, and for TPM the EK certificate chain (or the
/// allowlist) and revocation.
pub async fn prepare(state: &AppState, p: Platform, a: &Attestation) -> ApiResult<Prepared> {
    if !platform_fits(p, a) {
        return Err(invalid("format_platform"));
    }
    match a {
        Attestation::Tpm(t) => {
            let (revocation, allowlisted) = tpm_ek_verdict(state, t).await?;
            Ok(Prepared::Tpm {
                revocation,
                allowlisted,
            })
        }
        _ => Ok(Prepared::Local),
    }
}

async fn tpm_ek_verdict(state: &AppState, t: &TpmEvidence) -> ApiResult<(&'static str, bool)> {
    let aid: [u8; 16] = pvault_core::encoding::decode_b64url_array(&t.attestation_id)
        .map_err(|_| invalid("tpm_activation"))?;
    let sess = state
        .db
        .read(move |c| get_session(c, &aid))
        .await?
        .ok_or_else(|| invalid("tpm_activation"))?;
    let ek = tpm::check_ek(&sess.ek_public).map_err(|e| invalid(e.as_str()))?;
    // The EK allowlist (D84 (a)): SHA-256 of the EK's TPMT_PUBLIC; skips only the chain check.
    let ek_hash: [u8; 32] = Sha256::digest(&sess.ek_public).into();
    if state.ek_allow.contains(&ek_hash) {
        return Ok(("unchecked", true));
    }
    if t.ek_cert != sess.ek_cert {
        return Err(invalid("tpm_ek_mismatch"));
    }
    if t.intermediates.len() > 8 {
        return Err(invalid("tpm_malformed"));
    }
    let mut chain = vec![crate::pki::parse_cert(&t.ek_cert).map_err(|_| invalid("tpm_malformed"))?];
    for d in &t.intermediates {
        chain.push(crate::pki::parse_cert(d).map_err(|_| invalid("tpm_malformed"))?);
    }
    if !tpm::ek_cert_matches(&chain[0], &ek) {
        return Err(invalid("tpm_ek_mismatch"));
    }
    let roots = tpm_roots::roots();
    let (path, root) =
        tpm_roots::verify_ek_chain(&chain, &roots, crate::pki::system_time(state.now()))
            .map_err(|_| invalid("tpm_ek_untrusted"))?;
    // The verified path only: its own issuers, and only URLs that certificates chaining to a pinned
    // root list (no fetches for certificates off the path).
    let rev = revocation::check_chain(&path, &root).await;
    match rev {
        revocation::Verdict::Revoked => Err(invalid("tpm_ek_revoked")),
        revocation::Verdict::Checked => Ok(("checked", false)),
        revocation::Verdict::Unchecked => Ok(("unchecked", false)),
    }
}

/// Inside the transaction: the bindings to `s`.
pub fn finish(
    c: &Connection,
    state: &AppState,
    a: &Attestation,
    prepared: &Prepared,
    s: &Subject<'_>,
    now: i64,
) -> ApiResult<AttestationRecord> {
    let digest: [u8; 32] = Sha256::digest(serde_json::to_vec(a).unwrap_or_default()).into();
    match (a, prepared) {
        (
            Attestation::Tpm(t),
            Prepared::Tpm {
                revocation,
                allowlisted,
            },
        ) => {
            finish_tpm(c, t, s, now)?;
            Ok(AttestationRecord {
                format: "tpm",
                digest,
                revocation: Some(revocation),
                ek_allowlisted: *allowlisted,
                app_attest: None,
            })
        }
        (Attestation::AndroidKey(ev), Prepared::Local) => {
            let app = state.config.android_identity();
            let list = android_status::load(c, now)?;
            if list.too_stale(now) {
                return Err(invalid(android::AndroidError::StatusListStale.as_str()));
            }
            let revoked = |serial: &str| list.revoked(serial);
            let now_t = crate::pki::system_time(now);
            if let Some(sc) = &s.sign_challenge {
                android::verify_chain(
                    &ev.sign_key_chain,
                    android::Role::DeviceKey,
                    sc,
                    s.sign_pk,
                    app.as_ref(),
                    &revoked,
                    now_t,
                )
                .map_err(|e| invalid(e.as_str()))?;
            }
            match (s.approval_pk, &ev.approval_key_chain) {
                (Some(pk), Some(chain)) => {
                    android::verify_chain(
                        chain,
                        android::Role::ApprovalKey,
                        &s.challenge,
                        pk,
                        app.as_ref(),
                        &revoked,
                        now_t,
                    )
                    .map_err(|e| invalid(e.as_str()))?;
                }
                (Some(_), None) => return Err(invalid("android_approval_key_missing")),
                _ => {}
            }
            Ok(AttestationRecord {
                format: "android-key",
                digest,
                revocation: None,
                ek_allowlisted: false,
                app_attest: None,
            })
        }
        (Attestation::AppleAppAttest(ev), Prepared::Local) => {
            let dk = pvault_core::device::DevicePublicKey::from_bytes(
                pvault_core::device::SignAlg::P256,
                s.sign_pk,
            )
            .map_err(|_| invalid("appattest_key"))?;
            let ak = s
                .approval_pk
                .ok_or_else(|| invalid("appattest_approval_key_missing"))
                .and_then(|p| {
                    pvault_core::device::P256PublicKey::from_sec1_uncompressed(p)
                        .map_err(|_| invalid("appattest_key"))
                })?;
            let cdh = pvault_core::device::app_attest_client_data_hash(&s.challenge, &dk, &ak);
            let app_ids = state.config.apple_app_ids();
            let now_t = crate::pki::system_time(now);
            match (&ev.attestation, &ev.assertion) {
                (Some(att), _) => {
                    let r = apple::verify_attestation(
                        att,
                        &ev.key_id,
                        &cdh,
                        &app_ids,
                        state.config.policy.apple_development,
                        now_t,
                    )
                    .map_err(|e| invalid(e.as_str()))?;
                    Ok(AttestationRecord {
                        format: "apple-appattest",
                        digest,
                        revocation: None,
                        ek_allowlisted: false,
                        app_attest: Some((r.key_id, r.public_key, i64::from(r.counter))),
                    })
                }
                (None, Some(asr)) => {
                    let f = crate::keyless::facts(c, &s.device_id)?;
                    let (Some(kid), Some(pk), Some(ctr)) =
                        (f.app_attest_key_id, f.app_attest_pk, f.app_attest_counter)
                    else {
                        return Err(invalid("appattest_no_key"));
                    };
                    if kid != ev.key_id {
                        return Err(invalid("appattest_key_id"));
                    }
                    let new = apple::verify_assertion(
                        asr,
                        &pk,
                        u32::try_from(ctr).unwrap_or(0),
                        &cdh,
                        &app_ids,
                    )
                    .map_err(|e| invalid(e.as_str()))?;
                    Ok(AttestationRecord {
                        format: "apple-appattest",
                        digest,
                        revocation: None,
                        ek_allowlisted: false,
                        app_attest: Some((kid, pk, i64::from(new))),
                    })
                }
                (None, None) => Err(invalid("appattest_malformed")),
            }
        }
        _ => Err(invalid("format_platform")),
    }
}

fn finish_tpm(c: &Connection, t: &TpmEvidence, s: &Subject<'_>, now: i64) -> ApiResult<()> {
    let aid: [u8; 16] = pvault_core::encoding::decode_b64url_array(&t.attestation_id)
        .map_err(|_| invalid("tpm_activation"))?;
    let sess = get_session(c, &aid)?.ok_or_else(|| invalid("tpm_activation"))?;
    if sess.used_at.is_some()
        || now >= sess.expires_at
        || sess.account_id != *s.account_id.as_bytes()
        || sess.device_id != *s.device_id.as_bytes()
        || s.tpm_context
            .is_some_and(|ctx| ctx != sess.context_challenge)
    {
        return Err(invalid("tpm_activation"));
    }
    if s.tpm_context.is_none() {
        // A session request: the context must still be an unused `op` challenge of this device
        // (row 68 accepted it only with that device's session). Its 60 s TTL isn't applied again:
        // the activation session's own 5 min bound it. Burnt here (rolled back if the request
        // fails later in this transaction).
        let burnt = c.execute(
            "UPDATE challenges SET used_at = ?4 WHERE challenge = ?1 AND account_id = ?2
             AND device_id = ?3 AND purpose = ?5 AND used_at IS NULL",
            params![
                &sess.context_challenge[..],
                &sess.account_id[..],
                &sess.device_id[..],
                now,
                i64::from(pvault_core::device::Purpose::Op.code()),
            ],
        )?;
        if burnt != 1 {
            return Err(invalid("tpm_context"));
        }
    }
    let got: [u8; 32] = Sha256::digest(&t.activation_secret).into();
    if !bool::from(subtle::ConstantTimeEq::ct_eq(
        &got[..],
        &sess.secret_hash[..],
    )) {
        return Err(invalid("tpm_activation"));
    }
    let ak = tpm::check_ak(&sess.ak_public).map_err(|e| invalid(e.as_str()))?;
    let k = &t.sign_key;
    tpm::check_certified(
        &ak,
        &k.public_area,
        &k.certify_info,
        &k.signature,
        &sess.attestation_challenge,
        s.sign_pk,
        false,
    )
    .map_err(|e| invalid(e.as_str()))?;
    match (s.approval_pk, &t.approval_key) {
        (Some(pk), Some(k)) => {
            tpm::check_certified(
                &ak,
                &k.public_area,
                &k.certify_info,
                &k.signature,
                &sess.attestation_challenge,
                pk,
                true,
            )
            .map_err(|e| invalid(e.as_str()))?;
        }
        (Some(_), None) => return Err(invalid("tpm_approval_key_missing")),
        _ => {}
    }
    c.execute(
        "UPDATE attestation_sessions SET used_at = ?2 WHERE attestation_id = ?1",
        params![&aid[..], now],
    )?;
    Ok(())
}

/// One `attestation_sessions` row.
#[derive(Debug, Clone)]
pub struct TpmSession {
    /// Account.
    pub account_id: [u8; 16],
    /// Device.
    pub device_id: [u8; 16],
    /// The context challenge.
    pub context_challenge: [u8; 32],
    /// The AK's `TPMT_PUBLIC`.
    pub ak_public: Vec<u8>,
    /// The EK's `TPMT_PUBLIC`.
    pub ek_public: Vec<u8>,
    /// The EK certificate.
    pub ek_cert: Vec<u8>,
    /// SHA-256 of the activation secret.
    pub secret_hash: [u8; 32],
    /// `qualifyingData` for the certifies.
    pub attestation_challenge: [u8; 32],
    /// Expiry.
    pub expires_at: i64,
    /// Used.
    pub used_at: Option<i64>,
}

fn arr<const N: usize>(v: Vec<u8>) -> rusqlite::Result<[u8; N]> {
    v.try_into().map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Blob,
            "attestation_sessions".into(),
        )
    })
}

/// The activation session `id`.
pub fn get_session(c: &Connection, id: &[u8; 16]) -> ApiResult<Option<TpmSession>> {
    Ok(c.query_row(
        "SELECT account_id, device_id, context_challenge, ak_public, ek_public, ek_cert, secret_hash,
                attestation_challenge, expires_at, used_at FROM attestation_sessions WHERE attestation_id = ?1",
        [&id[..]],
        |r| {
            Ok(TpmSession {
                account_id: arr(r.get(0)?)?,
                device_id: arr(r.get(1)?)?,
                context_challenge: arr(r.get(2)?)?,
                ak_public: r.get(3)?,
                ek_public: r.get(4)?,
                ek_cert: r.get(5)?,
                secret_hash: arr(r.get(6)?)?,
                attestation_challenge: arr(r.get(7)?)?,
                expires_at: r.get(8)?,
                used_at: r.get(9)?,
            })
        },
    )
    .optional()?)
}

/// Expired activation sessions are deleted.
pub fn housekeeping(c: &Connection, now: i64) -> ApiResult<()> {
    c.execute(
        "DELETE FROM attestation_sessions WHERE expires_at < ?1",
        [now - 86_400_000],
    )?;
    Ok(())
}
