//! Keyless-mode messages (crypto.md §26, D76): the `ApprovalSignKP` signature, its proof of
//! possession, the typed approval code and the App Attest binding.
//!
//! ```text
//! device-approval = "pvault/v1/device-approval"\0 ‖ op_code u8 ‖ challenge (32) ‖ account_id (16)
//!                   ‖ device_id (16) ‖ target (u32 len ‖ bytes) ‖ SHA-256(exact request body)
//!
//! approval-key    = "pvault/v1/approval-key"\0 ‖ 0x02 ‖ challenge (32) ‖ account_id (16)
//!                   ‖ device_id (16) ‖ sign_alg u8 ‖ SHA-256(sign_pk) (32)
//!                   ‖ approval_pk (u32 len ‖ 65 B)
//!
//! app-attest      = SHA-256("pvault/v1/app-attest"\0 ‖ challenge (32)
//!                   ‖ SHA-256(DeviceSignKP.pk) ‖ SHA-256(ApprovalSignKP.pk))
//!
//! code_hash       = SHA-256(approval_id (16) ‖ code (8 ASCII, canonical Crockford))
//! ```
//!
//! - `device-approval` has the same fields as `device-op` with a distinct tag and no `sign_alg`
//!   (approval keys are always P-256), so a `DeviceSignKP` signature can never stand in for it nor the
//!   reverse (§26.5). It travels as `Pvault-Approval-Sig` beside the device-op signature, over the
//!   same `op` challenge and body hash (api.md §19.1).
//! - `approval-key` is §25's `device-key-change` pattern with the device's own `DeviceSignKP` in the
//!   "old key" slot. **Both** keys sign it (orchestrator 2026-11-25, Q1): the new approval key
//!   (`approval_key_sig`, proof of possession) and the device key (`approval_key_device_sig`), so
//!   the approval key is bound to the device key that registers it. `challenge` is the registering request's own challenge (`enrol`, `signup`,
//!   `recover`, or the `op` challenge of row 66).
//! - The approval code is 8 Crockford base32 characters (40 bits) from the server's CSPRNG (§26.4).
//!   Typed codes are normalised the Crockford way before hashing: upper case, `I`/`L` → `1`,
//!   `O` → `0`, spaces and hyphens dropped.

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use super::DeviceError;
use super::message::{CHALLENGE_LEN, OpCode, OpTarget};
use super::sign::{DevicePublicKey, P256PublicKey, SignAlg};
use crate::encoding::{AccountId, ApprovalId, DeviceId, Encoder, HASH_LEN, ID_LEN, tags};
use crate::rng::{RngError, SecureRng};

fn sha256(b: &[u8]) -> [u8; HASH_LEN] {
    Sha256::digest(b).into()
}

/// An `ApprovalSignKP` signature message (crypto.md §26.5): approvals (op `0x0C`), action cancels
/// (`0x0D`) and every other request that asks for an approval-key signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceApprovalMessage {
    op_code: OpCode,
    challenge: [u8; CHALLENGE_LEN],
    account_id: AccountId,
    device_id: DeviceId,
    target: OpTarget,
    body_hash: [u8; HASH_LEN],
}

impl DeviceApprovalMessage {
    /// Builds the message over the exact request body. The target must fit the op code
    /// ([`TargetMismatch`](DeviceError::TargetMismatch)).
    pub fn new(
        op_code: OpCode,
        challenge: [u8; CHALLENGE_LEN],
        account_id: AccountId,
        device_id: DeviceId,
        target: OpTarget,
        request_body: &[u8],
    ) -> Result<Self, DeviceError> {
        Self::with_body_hash(
            op_code,
            challenge,
            account_id,
            device_id,
            target,
            sha256(request_body),
        )
    }

    /// As [`new`](Self::new) with `SHA-256(body)` already computed.
    pub fn with_body_hash(
        op_code: OpCode,
        challenge: [u8; CHALLENGE_LEN],
        account_id: AccountId,
        device_id: DeviceId,
        target: OpTarget,
        body_hash: [u8; HASH_LEN],
    ) -> Result<Self, DeviceError> {
        // Reuse the device-op target rules.
        OpTarget::from_bytes(op_code, target.as_bytes())?;
        Ok(Self {
            op_code,
            challenge,
            account_id,
            device_id,
            target,
            body_hash,
        })
    }

    /// The operation.
    pub fn op_code(&self) -> OpCode {
        self.op_code
    }

    /// The exact bytes the approval key signs.
    pub fn encode(&self) -> Vec<u8> {
        let target = self.target.as_bytes();
        let mut e = Encoder::with_capacity(
            tags::DEVICE_APPROVAL.len()
                + 1
                + CHALLENGE_LEN
                + 2 * ID_LEN
                + 4
                + target.len()
                + HASH_LEN,
        );
        e.tag(tags::DEVICE_APPROVAL)
            .u8(self.op_code.code())
            .fixed(&self.challenge)
            .id(&self.account_id)
            .id(&self.device_id)
            .var(target)
            .fixed(&self.body_hash);
        e.finish()
            .unwrap_or_else(|_| unreachable!("target length is bounded"))
    }

    /// Verifies `sig` (64 B P1363, low-S) under the device's registered approval key.
    pub fn verify(&self, approval_pk: &P256PublicKey, sig: &[u8]) -> Result<(), DeviceError> {
        approval_pk.verify(&self.encode(), sig)
    }
}

/// The new `ApprovalSignKP`'s proof of possession at registration (crypto.md §26.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalKeyMessage {
    approval_pk: P256PublicKey,
    challenge: [u8; CHALLENGE_LEN],
    account_id: AccountId,
    device_id: DeviceId,
    device_key: DevicePublicKey,
}

impl ApprovalKeyMessage {
    /// Builds the message: the new approval key, the registering request's challenge, the account,
    /// the device and the device's own `DeviceSignKP` (a verifier uses the **stored** key, or the
    /// `sign_pk` of the same enrolment request).
    pub fn new(
        approval_pk: P256PublicKey,
        challenge: [u8; CHALLENGE_LEN],
        account_id: AccountId,
        device_id: DeviceId,
        device_key: DevicePublicKey,
    ) -> Self {
        Self {
            approval_pk,
            challenge,
            account_id,
            device_id,
            device_key,
        }
    }

    /// The exact bytes the new approval key signs.
    pub fn encode(&self) -> Vec<u8> {
        let pk = self.approval_pk.to_bytes();
        let mut e = Encoder::with_capacity(
            tags::APPROVAL_KEY.len() + 2 + CHALLENGE_LEN + 2 * ID_LEN + HASH_LEN + 4 + pk.len(),
        );
        e.tag(tags::APPROVAL_KEY)
            .u8(SignAlg::P256.code())
            .fixed(&self.challenge)
            .id(&self.account_id)
            .id(&self.device_id)
            .u8(self.device_key.sign_alg().code())
            .fixed(&sha256(&self.device_key.to_bytes()))
            .var(&pk);
        e.finish()
            .unwrap_or_else(|_| unreachable!("a public key is 65 bytes"))
    }

    /// Verifies the proof under the new key it names.
    pub fn verify(&self, sig: &[u8]) -> Result<(), DeviceError> {
        self.approval_pk.verify(&self.encode(), sig)
    }

    /// Verifies the device's own signature over the same message (crypto §26.5, following §25: the
    /// `DeviceSignKP` signs it too, `approval_key_device_sig`), under the key the message names.
    pub fn verify_device(&self, sig: &[u8]) -> Result<(), DeviceError> {
        self.device_key.verify_encoded(&self.encode(), sig)
    }

    /// Signs the message with an Ed25519 device key (a software `DeviceSignKP`; tests). A P-256
    /// device key signs [`encode`](Self::encode) in hardware.
    pub fn sign_device(&self, key: &crate::sig::Ed25519Seed) -> Result<[u8; 64], DeviceError> {
        if self.device_key.sign_alg() != SignAlg::Ed25519 {
            return Err(DeviceError::SignAlgMismatch);
        }
        Ok(key.sign(&self.encode()))
    }
}

/// The App Attest `clientDataHash` binding the device's two keys (crypto.md §26.11, iOS / macOS):
/// `SHA-256("pvault/v1/app-attest"\0 ‖ challenge ‖ SHA-256(DeviceSignKP.pk) ‖
/// SHA-256(ApprovalSignKP.pk))`, keys in their registered encodings (65 B SEC1).
pub fn app_attest_client_data_hash(
    challenge: &[u8; CHALLENGE_LEN],
    device_key: &DevicePublicKey,
    approval_pk: &P256PublicKey,
) -> [u8; HASH_LEN] {
    let mut h = Sha256::new();
    h.update(tags::APP_ATTEST.as_bytes());
    h.update(challenge);
    h.update(sha256(&device_key.to_bytes()));
    h.update(sha256(&approval_pk.to_bytes()));
    h.finalize().into()
}

/// Crockford's base32 alphabet (no I, L, O, U).
pub const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// Characters of an approval code (40 bits).
pub const APPROVAL_CODE_LEN: usize = 8;

/// A typed approval code in canonical form (8 upper-case Crockford characters). A live code is a
/// one-time factor: zeroized on drop and not `Clone` (IP-9 review L11).
#[derive(PartialEq, Eq, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct ApprovalCode([u8; APPROVAL_CODE_LEN]);

impl core::fmt::Debug for ApprovalCode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // A live code is a one-time factor: never in logs.
        f.write_str("ApprovalCode(…)")
    }
}

impl ApprovalCode {
    /// A fresh code from 5 random bytes (server side, §26.4).
    pub fn generate<R: SecureRng + ?Sized>(rng: &mut R) -> Result<Self, RngError> {
        let b: [u8; 5] = rng.array()?;
        Ok(Self::from_bits(b))
    }

    /// The code of 40 bits, big-endian, 5 bits per character.
    pub fn from_bits(b: [u8; 5]) -> Self {
        let mut n: u64 = 0;
        for x in b {
            n = (n << 8) | u64::from(x);
        }
        let mut out = [0u8; APPROVAL_CODE_LEN];
        for (i, c) in out.iter_mut().enumerate() {
            let shift = 5 * (APPROVAL_CODE_LEN - 1 - i);
            *c = CROCKFORD[((n >> shift) & 31) as usize];
        }
        Self(out)
    }

    /// Normalises what the owner typed (Crockford decoding rules): ASCII letters any case; `I`, `L`
    /// read as `1`, `O` as `0`; spaces and `-` ignored; anything else, `U`, or not exactly 8
    /// characters → [`DeviceError::ApprovalCodeMalformed`].
    pub fn parse(typed: &str) -> Result<Self, DeviceError> {
        let mut out = [0u8; APPROVAL_CODE_LEN];
        let mut n = 0usize;
        for c in typed.bytes() {
            let c = match c.to_ascii_uppercase() {
                b' ' | b'-' => continue,
                b'I' | b'L' => b'1',
                b'O' => b'0',
                c if CROCKFORD.contains(&c) => c,
                _ => return Err(DeviceError::ApprovalCodeMalformed),
            };
            if n == APPROVAL_CODE_LEN {
                return Err(DeviceError::ApprovalCodeMalformed);
            }
            out[n] = c;
            n += 1;
        }
        if n != APPROVAL_CODE_LEN {
            return Err(DeviceError::ApprovalCodeMalformed);
        }
        Ok(Self(out))
    }

    /// The canonical 8 characters (shown on the new side only; never logged).
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.0).unwrap_or_else(|_| unreachable!("ASCII alphabet"))
    }

    /// Display form `ABCD-EFGH`.
    pub fn display(&self) -> String {
        let s = self.as_str();
        format!("{}-{}", &s[..4], &s[4..])
    }

    /// `SHA-256(approval_id ‖ code)`, what the server stores (data-model.md §20.3).
    pub fn hash(&self, approval_id: &ApprovalId) -> [u8; HASH_LEN] {
        let mut h = Sha256::new();
        h.update(approval_id.as_bytes());
        h.update(self.0);
        h.finalize().into()
    }

    /// Constant-time check of this (typed) code against a stored hash (§26.4 step 3).
    pub fn matches(&self, approval_id: &ApprovalId, stored: &[u8; HASH_LEN]) -> bool {
        self.hash(approval_id).ct_eq(stored).into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_round_trip_and_normalisation() {
        let c = ApprovalCode::from_bits([0xff; 5]);
        assert_eq!(c.as_str(), "ZZZZZZZZ");
        assert_eq!(ApprovalCode::from_bits([0; 5]).as_str(), "00000000");
        let c = ApprovalCode::from_bits([0x01, 0x23, 0x45, 0x67, 0x89]);
        assert_eq!(ApprovalCode::parse(&c.as_str().to_lowercase()).unwrap(), c);
        assert_eq!(ApprovalCode::parse(&c.display()).unwrap(), c);
        assert_eq!(
            ApprovalCode::parse("o1l1-iabc").unwrap().as_str(),
            "01111ABC"
        );
        for bad in [
            "",
            "1234567",
            "123456789",
            "1234567U",
            "1234567!",
            "1234 567é",
        ] {
            assert_eq!(
                ApprovalCode::parse(bad),
                Err(DeviceError::ApprovalCodeMalformed),
                "{bad}"
            );
        }
        let id = ApprovalId::from_bytes([7; 16]);
        let h = c.hash(&id);
        assert!(c.matches(&id, &h));
        assert!(!c.matches(&ApprovalId::from_bytes([8; 16]), &h));
        assert_eq!(format!("{c:?}"), "ApprovalCode(…)");
    }

    #[test]
    fn approval_targets_follow_the_op() {
        let (a, d) = (
            AccountId::from_bytes([1; 16]),
            DeviceId::from_bytes([2; 16]),
        );
        let ok = DeviceApprovalMessage::new(
            OpCode::ApprovalApprove,
            [0; 32],
            a,
            d,
            OpTarget::Approval(ApprovalId::from_bytes([3; 16])),
            b"{}",
        );
        assert!(ok.is_ok());
        let bad =
            DeviceApprovalMessage::new(OpCode::ActionCancel, [0; 32], a, d, OpTarget::None, b"{}");
        assert_eq!(bad, Err(DeviceError::TargetMismatch));
        // Distinct tag from device-op: never the same bytes.
        let m = ok.unwrap().encode();
        assert!(m.starts_with(b"pvault/v1/device-approval\0\x0c"));
    }
}
