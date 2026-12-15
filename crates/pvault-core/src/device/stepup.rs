//! YubiKey step-up binding (D42; crypto.md §8.2 "How the step-up binds to the device signature";
//! api.md §4.9).
//!
//! The step-up and the device-op signature are two separate proofs that the server checks together:
//! the step-up record says "this session touched a YubiKey for this purpose and target at this time";
//! the device-op signature ([`DeviceOpMessage`]) binds the operation, target and body to the device.
//! The core decides which step-up an operation needs ([`required_step_up`]) and whether a record covers
//! it ([`check_step_up`]: same session, matching purpose, same target, at most 5 minutes old). Single
//! use is the server's job: it consumes the record in the same transaction as the operation.

use super::DeviceError;
use super::message::{DeviceOpMessage, OpCode, OpTarget};

crate::encoding::define_id!(
    /// `session_id` (server-generated 16 B id, data-model.md §1.3, §5 `sessions`). Not secret.
    SessionId
);

/// How long a step-up stays usable by default: 5 minutes (crypto.md §8.2, api.md §4.9). A server
/// passes its configured window (install-policy §3.3 option 15: 1–15 min) to [`check_step_up`].
pub const STEP_UP_MAX_AGE_MS: u64 = 5 * 60 * 1000;

/// Step-up purposes (api.md §4.9; data-model.md `ceremonies.purpose`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StepUpPurpose {
    /// `key_add`: add a YubiKey (op `0x02`).
    KeyAdd,
    /// `key_remove`: remove a YubiKey (op `0x04`); the step-up must come from another key.
    KeyRemove,
    /// `kit_regen`: regenerate the recovery kit (op `0x06`).
    KitRegen,
    /// `rotate_keys`: user key rotation (op `0x09`).
    RotateKeys,
    /// `revoke`: revoke another device (op `0x01`).
    Revoke,
    /// `recover_cancel`: cancel a pending recovery (op `0x0A`).
    RecoverCancel,
    /// `policy`: change account policy (op `0x07`).
    Policy,
    /// `mp_change`: MP or `KdfParams` change (op `0x05`).
    MpChange,
    /// `restore`: restore manifest, `account/commit` kind `0x02` (op `0x08`).
    Restore,
    /// `reanchor`: manual vault re-anchor (crypto.md §5.6); no device-op of its own.
    Reanchor,
    /// `export`: client-side export (client policy, CR-26); no device-op of its own.
    Export,
    /// `device_key`: replace this device's own key in place (op `0x0B`, D74, crypto.md §25);
    /// target = the caller's own `device_id`.
    DeviceKey,
    /// `approval_key`: register or replace this device's `ApprovalSignKP` on a keyed account (op
    /// `0x0F`, crypto.md §26.5, api.md §19 row 66); target = the caller's own `device_id`. Its own
    /// purpose, so a `device_key` touch can't be spent here.
    ApprovalKey,
}

impl StepUpPurpose {
    /// Every purpose.
    pub const ALL: [StepUpPurpose; 13] = [
        Self::KeyAdd,
        Self::KeyRemove,
        Self::KitRegen,
        Self::RotateKeys,
        Self::Revoke,
        Self::RecoverCancel,
        Self::Policy,
        Self::MpChange,
        Self::Restore,
        Self::Reanchor,
        Self::Export,
        Self::DeviceKey,
        Self::ApprovalKey,
    ];

    /// The API name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::KeyAdd => "key_add",
            Self::KeyRemove => "key_remove",
            Self::KitRegen => "kit_regen",
            Self::RotateKeys => "rotate_keys",
            Self::Revoke => "revoke",
            Self::RecoverCancel => "recover_cancel",
            Self::Policy => "policy",
            Self::MpChange => "mp_change",
            Self::Restore => "restore",
            Self::Reanchor => "reanchor",
            Self::Export => "export",
            Self::DeviceKey => "device_key",
            Self::ApprovalKey => "approval_key",
        }
    }

    /// Parses the API name.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.name() == name)
    }
}

/// The step-up an operation needs, or `None` if the device-op signature alone is enough.
///
/// - `0x01` revoke: `revoke`, **except** when the target is the caller's own device (sign-out, D54).
/// - `0x02` security-key begin: `key_add`. `0x03` finish: none of its own: the step-up was consumed at
///   `begin`, and `finish` completes that begin's ceremony (api.md §4.11).
/// - `0x04` delete: `key_remove`. `0x05`: `mp_change`. `0x06`: `kit_regen`. `0x07`: `policy`.
///   `0x09`: `rotate_keys`. `0x0A`: `recover_cancel`.
/// - `0x0F` approval key: `approval_key` (keyed accounts; keyless: the delayed action instead).
///   `0x0C` approve, `0x0D` cancel, `0x0E` deny, `0x10` re-anchor (keyless only), `0x11` attest:
///   none.
/// - `0x08` account commit: `restore` when the commit is a restore (manifest kind `0x02`,
///   `is_restore_commit`), otherwise none.
///
/// The server may skip `key_add` while the account is in `needs_security_keys` (api.md §4.11); that is
/// account state the core doesn't see.
pub fn required_step_up(op: &DeviceOpMessage, is_restore_commit: bool) -> Option<StepUpPurpose> {
    match op.op_code() {
        OpCode::RevokeDevice => match op.target() {
            OpTarget::Device(target) if *target == op.device_id() => None,
            _ => Some(StepUpPurpose::Revoke),
        },
        OpCode::SecurityKeyBegin => Some(StepUpPurpose::KeyAdd),
        OpCode::SecurityKeyFinish => None,
        OpCode::SecurityKeyDelete => Some(StepUpPurpose::KeyRemove),
        OpCode::AccountPassword => Some(StepUpPurpose::MpChange),
        OpCode::RecoveryKit => Some(StepUpPurpose::KitRegen),
        OpCode::AccountPolicy => Some(StepUpPurpose::Policy),
        OpCode::AccountCommit if is_restore_commit => Some(StepUpPurpose::Restore),
        OpCode::AccountCommit => None,
        OpCode::RotateKeys => Some(StepUpPurpose::RotateKeys),
        OpCode::RecoveryCancel => Some(StepUpPurpose::RecoverCancel),
        OpCode::DeviceKey => Some(StepUpPurpose::DeviceKey),
        // Keyless-only operations (crypto.md §26.3–§26.4): the approval-key signature or `AuthKey`
        // is their factor, never a step-up. Attesting only adds evidence (§26.11): no step-up.
        OpCode::ApprovalApprove | OpCode::ActionCancel | OpCode::ApprovalDeny | OpCode::Attest => {
            None
        }
        OpCode::ApprovalKey => Some(StepUpPurpose::ApprovalKey),
        // A keyed account re-anchors with the `reanchor` step-up (crypto.md §5.6); row 67's device
        // op carries the vault as its target.
        OpCode::Reanchor => Some(StepUpPurpose::Reanchor),
    }
}

/// A server-verified YubiKey step-up (data-model.md `sessions.stepup_*`): which session made it, for
/// which purpose and target, and when.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepUpRecord {
    /// The session that ran the step-up ceremony (sessions belong to exactly one device).
    pub session_id: SessionId,
    /// The purpose it was made for.
    pub purpose: StepUpPurpose,
    /// The target it was made for ([`OpTarget::None`] for purposes without one). For `key_remove` this
    /// is the credential being removed (`exclude_credential_id`).
    pub target: OpTarget,
    /// When the assertion was verified, Unix milliseconds (server clock).
    pub at_ms: u64,
}

/// Checks that `record` covers the operation `op`, requested in session `session_id` at `now_ms`.
///
/// Returns `Ok(Some(purpose))` when a step-up was needed and `record` covers it (the server must then
/// consume the record together with the op challenge), `Ok(None)` when the operation needs no step-up
/// (the record, if any, is left alone). Errors, in check order: [`StepUpMissing`](DeviceError::StepUpMissing),
/// [`StepUpOtherSession`](DeviceError::StepUpOtherSession),
/// [`StepUpWrongPurpose`](DeviceError::StepUpWrongPurpose),
/// [`StepUpWrongTarget`](DeviceError::StepUpWrongTarget),
/// [`StepUpExpired`](DeviceError::StepUpExpired) (older than `max_age_ms`, or dated after `now_ms`).
///
/// `max_age_ms` is the validity window: [`STEP_UP_MAX_AGE_MS`] by default, the server's configured
/// value under install-policy §3.3 option 15 (1–15 min; IP-9 review core L7).
///
/// The target must match exactly, including for operations without one (a record made for a target
/// can't be spent on a target-less operation).
pub fn check_step_up(
    record: Option<&StepUpRecord>,
    session_id: &SessionId,
    op: &DeviceOpMessage,
    is_restore_commit: bool,
    now_ms: u64,
    max_age_ms: u64,
) -> Result<Option<StepUpPurpose>, DeviceError> {
    let Some(needed) = required_step_up(op, is_restore_commit) else {
        return Ok(None);
    };
    let record = record.ok_or(DeviceError::StepUpMissing)?;
    if record.session_id != *session_id {
        return Err(DeviceError::StepUpOtherSession);
    }
    if record.purpose != needed {
        return Err(DeviceError::StepUpWrongPurpose);
    }
    if record.target != *op.target() {
        return Err(DeviceError::StepUpWrongTarget);
    }
    match now_ms.checked_sub(record.at_ms) {
        Some(age) if age <= max_age_ms => Ok(Some(needed)),
        _ => Err(DeviceError::StepUpExpired),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::SignAlg;
    use crate::encoding::{AccountId, DeviceId, RecoveryId};

    const ME: DeviceId = DeviceId::from_bytes([2; 16]);
    const OTHER: DeviceId = DeviceId::from_bytes([3; 16]);
    const SESSION: SessionId = SessionId::from_bytes([9; 16]);
    const NOW: u64 = 1_800_000_000_000;

    fn op(code: OpCode, target: OpTarget) -> DeviceOpMessage {
        DeviceOpMessage::new(
            SignAlg::Ed25519,
            code,
            [0; 32],
            AccountId::from_bytes([1; 16]),
            ME,
            target,
            b"{}",
        )
        .unwrap()
    }

    fn rec(purpose: StepUpPurpose, target: OpTarget, at_ms: u64) -> StepUpRecord {
        StepUpRecord {
            session_id: SESSION,
            purpose,
            target,
            at_ms,
        }
    }

    #[test]
    fn requirement_table() {
        let none = OpTarget::None;
        let cases = [
            (
                op(OpCode::RevokeDevice, OpTarget::Device(OTHER)),
                false,
                Some(StepUpPurpose::Revoke),
            ),
            (op(OpCode::RevokeDevice, OpTarget::Device(ME)), false, None),
            (
                op(OpCode::SecurityKeyBegin, none.clone()),
                false,
                Some(StepUpPurpose::KeyAdd),
            ),
            (op(OpCode::SecurityKeyFinish, none.clone()), false, None),
            (
                op(OpCode::SecurityKeyDelete, OpTarget::Credential(vec![1, 2])),
                false,
                Some(StepUpPurpose::KeyRemove),
            ),
            (
                op(OpCode::AccountPassword, none.clone()),
                false,
                Some(StepUpPurpose::MpChange),
            ),
            (
                op(OpCode::RecoveryKit, none.clone()),
                false,
                Some(StepUpPurpose::KitRegen),
            ),
            (
                op(OpCode::AccountPolicy, none.clone()),
                false,
                Some(StepUpPurpose::Policy),
            ),
            (op(OpCode::AccountCommit, none.clone()), false, None),
            (
                op(OpCode::AccountCommit, none.clone()),
                true,
                Some(StepUpPurpose::Restore),
            ),
            (
                op(OpCode::RotateKeys, none.clone()),
                false,
                Some(StepUpPurpose::RotateKeys),
            ),
            (
                op(
                    OpCode::RecoveryCancel,
                    OpTarget::Recovery(RecoveryId::from_bytes([4; 16])),
                ),
                false,
                Some(StepUpPurpose::RecoverCancel),
            ),
        ];
        for (m, restore, want) in cases {
            assert_eq!(required_step_up(&m, restore), want, "{:?}", m.op_code());
        }
        for p in StepUpPurpose::ALL {
            assert_eq!(StepUpPurpose::from_name(p.name()), Some(p));
        }
    }

    #[test]
    fn binding_checks() {
        let target = OpTarget::Device(OTHER);
        let m = op(OpCode::RevokeDevice, target.clone());
        let good = rec(StepUpPurpose::Revoke, target.clone(), NOW - 1000);
        let chk = |r: Option<&StepUpRecord>, s: &SessionId, now| {
            check_step_up(r, s, &m, false, now, STEP_UP_MAX_AGE_MS)
        };

        assert_eq!(
            chk(Some(&good), &SESSION, NOW),
            Ok(Some(StepUpPurpose::Revoke))
        );
        assert_eq!(chk(None, &SESSION, NOW), Err(DeviceError::StepUpMissing));
        assert_eq!(
            chk(Some(&good), &SessionId::from_bytes([8; 16]), NOW),
            Err(DeviceError::StepUpOtherSession)
        );
        let wrong_purpose = rec(StepUpPurpose::RecoverCancel, target.clone(), NOW);
        assert_eq!(
            chk(Some(&wrong_purpose), &SESSION, NOW),
            Err(DeviceError::StepUpWrongPurpose)
        );
        let wrong_target = rec(
            StepUpPurpose::Revoke,
            OpTarget::Device(DeviceId::from_bytes([5; 16])),
            NOW,
        );
        assert_eq!(
            chk(Some(&wrong_target), &SESSION, NOW),
            Err(DeviceError::StepUpWrongTarget)
        );
        let untargeted = rec(StepUpPurpose::Revoke, OpTarget::None, NOW);
        assert_eq!(
            chk(Some(&untargeted), &SESSION, NOW),
            Err(DeviceError::StepUpWrongTarget)
        );
        // Exactly 5 minutes is still fine; one millisecond more is not; the future is not.
        let edge = rec(
            StepUpPurpose::Revoke,
            target.clone(),
            NOW - STEP_UP_MAX_AGE_MS,
        );
        assert_eq!(
            chk(Some(&edge), &SESSION, NOW),
            Ok(Some(StepUpPurpose::Revoke))
        );
        assert_eq!(
            chk(Some(&edge), &SESSION, NOW + 1),
            Err(DeviceError::StepUpExpired)
        );
        let future = rec(StepUpPurpose::Revoke, target, NOW + 1);
        assert_eq!(
            chk(Some(&future), &SESSION, NOW),
            Err(DeviceError::StepUpExpired)
        );
    }

    /// IP-9 review core L7: the window is the caller's (install-policy §3.3 option 15, 1–15 min).
    #[test]
    fn configured_max_age() {
        let target = OpTarget::Device(OTHER);
        let m = op(OpCode::RevokeDevice, target.clone());
        let min = 60_000;
        let max = 15 * 60_000;
        let at = |age| rec(StepUpPurpose::Revoke, target.clone(), NOW - age);
        // 1 min: 61 s is too old, 60 s is fine.
        assert_eq!(
            check_step_up(Some(&at(min)), &SESSION, &m, false, NOW, min),
            Ok(Some(StepUpPurpose::Revoke))
        );
        assert_eq!(
            check_step_up(Some(&at(min + 1)), &SESSION, &m, false, NOW, min),
            Err(DeviceError::StepUpExpired)
        );
        // 15 min: 14 min is fine (more than the 5 min default), 15 min + 1 ms is not.
        assert_eq!(
            check_step_up(Some(&at(14 * 60_000)), &SESSION, &m, false, NOW, max),
            Ok(Some(StepUpPurpose::Revoke))
        );
        assert_eq!(
            check_step_up(
                Some(&at(14 * 60_000)),
                &SESSION,
                &m,
                false,
                NOW,
                STEP_UP_MAX_AGE_MS
            ),
            Err(DeviceError::StepUpExpired)
        );
        assert_eq!(
            check_step_up(Some(&at(max + 1)), &SESSION, &m, false, NOW, max),
            Err(DeviceError::StepUpExpired)
        );
        // A record dated in the future is refused whatever the window.
        let future = rec(StepUpPurpose::Revoke, target, NOW + 1);
        assert_eq!(
            check_step_up(Some(&future), &SESSION, &m, false, NOW, max),
            Err(DeviceError::StepUpExpired)
        );
    }

    #[test]
    fn self_revoke_and_plain_commit_need_nothing() {
        let me = op(OpCode::RevokeDevice, OpTarget::Device(ME));
        assert_eq!(
            check_step_up(None, &SESSION, &me, false, NOW, STEP_UP_MAX_AGE_MS),
            Ok(None)
        );
        let commit = op(OpCode::AccountCommit, OpTarget::None);
        assert_eq!(
            check_step_up(None, &SESSION, &commit, false, NOW, STEP_UP_MAX_AGE_MS),
            Ok(None)
        );
        assert_eq!(
            check_step_up(None, &SESSION, &commit, true, NOW, STEP_UP_MAX_AGE_MS),
            Err(DeviceError::StepUpMissing)
        );
        // A key-add step-up can't be spent on removing a key, nor on another credential.
        let del = op(OpCode::SecurityKeyDelete, OpTarget::Credential(vec![7; 20]));
        let add = rec(StepUpPurpose::KeyAdd, OpTarget::None, NOW);
        assert_eq!(
            check_step_up(Some(&add), &SESSION, &del, false, NOW, STEP_UP_MAX_AGE_MS),
            Err(DeviceError::StepUpWrongPurpose)
        );
        let other_cred = rec(
            StepUpPurpose::KeyRemove,
            OpTarget::Credential(vec![8; 20]),
            NOW,
        );
        assert_eq!(
            check_step_up(
                Some(&other_cred),
                &SESSION,
                &del,
                false,
                NOW,
                STEP_UP_MAX_AGE_MS
            ),
            Err(DeviceError::StepUpWrongTarget)
        );
    }
}

// --- The derived step-up challenge and its verification by other devices (crypto §8.2, IP-4) -----

/// The WebAuthn challenge of a step-up (crypto §8.2, orchestrator decision 2026-11-25, IP-4):
///
/// ```text
/// SHA-256("pvault/v1/stepup-challenge"\0 ‖ nonce (32) ‖ purpose name (u32 len ‖ UTF-8)
///         ‖ target (u32 len ‖ bytes) ‖ account_id (16) ‖ device_id (16))
/// ```
///
/// The server draws `nonce` and issues this as the `get` ceremony's challenge; it keeps the nonce
/// and returns it with the account event the step-up authorised (`GET /v1/account/events/{id}`), so
/// another device can check which purpose and target the touch was for. The single source for both
/// sides: the server calls this function too.
pub fn stepup_challenge(
    nonce: &[u8; 32],
    purpose: StepUpPurpose,
    target: &[u8],
    account_id: &crate::encoding::AccountId,
    device_id: &crate::encoding::DeviceId,
) -> [u8; 32] {
    let mut e = crate::encoding::Encoder::sha256();
    e.tag(crate::encoding::tags::STEPUP_CHALLENGE)
        .fixed(nonce)
        .var(purpose.name().as_bytes())
        .var(target)
        .fixed(account_id.as_bytes())
        .fixed(device_id.as_bytes());
    e.finish()
        .unwrap_or_else(|_| unreachable!("tag(), fixed() and var() of bounded data never fail"))
}

/// The client's check of a step-up ceremony before it asserts (crypto §8.2, IP-9 weakness 1, D97):
/// `options` (the `get` options of `stepup/begin`, bare or as `{"publicKey": …}`) must carry as its
/// `challenge` exactly [`stepup_challenge`] of `nonce` (the `stepup_nonce` the server returned with
/// the ceremony) and the purpose and target **this client asked for**, for its own account and
/// device. Otherwise the server could collect a touch for one operation (a key removal, a policy
/// loosening) while the owner believes they approve another, and spend it or keep it as evidence.
/// A missing nonce or challenge fails the same way ([`DeviceError::StepUpChallengeMismatch`]).
pub fn check_stepup_options(
    options: &serde_json::Value,
    nonce: Option<&[u8; 32]>,
    purpose: StepUpPurpose,
    target: &[u8],
    account_id: &crate::encoding::AccountId,
    device_id: &crate::encoding::DeviceId,
) -> Result<(), DeviceError> {
    let nonce = nonce.ok_or(DeviceError::StepUpChallengeMismatch)?;
    let o = options.get("publicKey").unwrap_or(options);
    let got = o
        .get("challenge")
        .and_then(serde_json::Value::as_str)
        .and_then(|c| crate::encoding::decode_b64url(c.trim_end_matches('=')).ok())
        .ok_or(DeviceError::StepUpChallengeMismatch)?;
    let want = stepup_challenge(nonce, purpose, target, account_id, device_id);
    if got.as_slice() != want.as_slice() {
        return Err(DeviceError::StepUpChallengeMismatch);
    }
    Ok(())
}

/// The client's check of a `key_remove` step-up's `allowCredentials` (D97 review F3): the touch
/// must come from **another** key (api.md §4.11, TM-R17), so the list must be non-empty and must
/// not name `target`, the key being removed. Otherwise a hostile server could collect the removed
/// key's own `key_remove` assertion for itself, which looks like the downgrade's evidence
/// (crypto §26.6; `policy::keys::removal_evidence`). The one exception is the explicit downgrade
/// (`downgrade`, the last key removing itself, crypto §26.6): its list must then be exactly
/// `target`. Entries are compared by their base64url `id`; a list that can't be read fails.
pub fn check_key_remove_credentials(
    options: &serde_json::Value,
    target: &[u8],
    downgrade: bool,
) -> Result<(), DeviceError> {
    let o = options.get("publicKey").unwrap_or(options);
    let ids = o
        .get("allowCredentials")
        .and_then(serde_json::Value::as_array)
        .ok_or(DeviceError::StepUpChallengeMismatch)?
        .iter()
        .map(|c| {
            c.get("id")
                .and_then(serde_json::Value::as_str)
                .and_then(|s| crate::encoding::decode_b64url(s.trim_end_matches('=')).ok())
        })
        .collect::<Option<Vec<Vec<u8>>>>()
        .ok_or(DeviceError::StepUpChallengeMismatch)?;
    let ok = if downgrade {
        ids.len() == 1 && ids[0] == target
    } else {
        !ids.is_empty() && ids.iter().all(|id| id != target)
    };
    if ok {
        Ok(())
    } else {
        Err(DeviceError::StepUpChallengeMismatch)
    }
}

/// A step-up assertion as an account event returns it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepUpAssertion<'a> {
    /// `authenticatorData`.
    pub authenticator_data: &'a [u8],
    /// `clientDataJSON`, as the authenticator's client sent it.
    pub client_data_json: &'a [u8],
    /// The ES256 signature (ASN.1 DER, as WebAuthn sends it).
    pub signature: &'a [u8],
}

/// Verifies `a` as a step-up for `purpose` / `target` by `device_id` of `account_id` with `nonce`
/// (crypto §8.2): `clientDataJSON.type` = `webauthn.get` and `.challenge` = base64url of
/// [`stepup_challenge`]; `rpIdHash` = SHA-256 of `rp_id`; UP and UV set (D52); the ES256 signature
/// over `authenticatorData ‖ SHA-256(clientDataJSON)` verifies under `public_key` (65 B SEC1, the
/// key's public key from a list this device trusts). The origin is not checked (each platform has its
/// own; `rpIdHash` binds the relying party).
#[allow(clippy::too_many_arguments)]
pub fn verify_stepup_assertion(
    a: &StepUpAssertion<'_>,
    public_key: &[u8],
    rp_id: &str,
    nonce: &[u8; 32],
    purpose: StepUpPurpose,
    target: &[u8],
    account_id: &crate::encoding::AccountId,
    device_id: &crate::encoding::DeviceId,
) -> Result<(), DeviceError> {
    use p256::ecdsa::signature::Verifier as _;
    use sha2::Digest as _;
    #[derive(serde::Deserialize)]
    struct ClientData<'b> {
        #[serde(rename = "type")]
        kind: &'b str,
        challenge: &'b str,
    }
    let cd: ClientData<'_> = serde_json::from_slice(a.client_data_json)
        .map_err(|_| DeviceError::InvalidField("clientDataJSON"))?;
    if cd.kind != "webauthn.get" {
        return Err(DeviceError::InvalidField("clientDataJSON type"));
    }
    let want = crate::encoding::encode_b64url(&stepup_challenge(
        nonce, purpose, target, account_id, device_id,
    ));
    if cd.challenge.trim_end_matches('=') != want {
        return Err(DeviceError::InvalidField("step-up challenge"));
    }
    let ad = a.authenticator_data;
    if ad.len() < 37 {
        return Err(DeviceError::InvalidField("authenticator data too short"));
    }
    let rp_hash: [u8; 32] = sha2::Sha256::digest(rp_id.as_bytes()).into();
    if ad[..32] != rp_hash {
        return Err(DeviceError::InvalidField("rp id"));
    }
    const UP: u8 = 0x01;
    const UV: u8 = 0x04;
    if ad[32] & UP == 0 || ad[32] & UV == 0 {
        return Err(DeviceError::InvalidField(
            "step-up without user presence and verification",
        ));
    }
    let sig = p256::ecdsa::Signature::from_der(a.signature)
        .map_err(|_| DeviceError::SignatureMalformed)?
        .normalize_s();
    let mut msg = Vec::with_capacity(ad.len() + 32);
    msg.extend_from_slice(ad);
    msg.extend_from_slice(&sha2::Sha256::digest(a.client_data_json));
    p256::ecdsa::VerifyingKey::from_sec1_bytes(public_key)
        .map_err(|_| DeviceError::InvalidPublicKey)?
        .verify(&msg, &sig)
        .map_err(|_| DeviceError::SignatureInvalid)
}
