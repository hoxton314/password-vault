//! `DeviceSignKP` algorithms and public keys (crypto.md §8.1 "Signature formats").

use p256::ecdsa::signature::Verifier;
use p256::elliptic_curve::scalar::IsHigh;

use super::DeviceError;
use crate::encoding::{Encoder, SIG_LEN};
use crate::sig::Ed25519PublicKey;

/// `sign_alg`: the device key's algorithm, stored with the public key at enrolment and bound into
/// every device signature (crypto.md §8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignAlg {
    /// `0x01`: Ed25519, RFC 8032 pure, strict verification; 32 B public key, 64 B signature.
    Ed25519,
    /// `0x02`: ECDSA P-256 with SHA-256 over the message; 65 B uncompressed SEC1 public key, 64 B IEEE
    /// P1363 `r ‖ s` signature, low-S only.
    P256,
}

impl SignAlg {
    /// The wire / signed byte.
    pub const fn code(self) -> u8 {
        match self {
            Self::Ed25519 => 0x01,
            Self::P256 => 0x02,
        }
    }

    /// Parses the wire / signed byte.
    pub const fn from_code(code: u8) -> Result<Self, DeviceError> {
        match code {
            0x01 => Ok(Self::Ed25519),
            0x02 => Ok(Self::P256),
            other => Err(DeviceError::UnknownSignAlg(other)),
        }
    }
}

/// Length of a P-256 public key in uncompressed SEC1 form (`0x04 ‖ x ‖ y`, api.md §2).
pub const P256_PUBLIC_KEY_LEN: usize = 65;

/// A validated ECDSA P-256 public key (a point on the curve, not the identity). Not secret.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct P256PublicKey(p256::ecdsa::VerifyingKey);

impl P256PublicKey {
    /// Parses the 65 B uncompressed SEC1 encoding. Compressed and other forms are refused, so every
    /// key has exactly one registered encoding.
    pub fn from_sec1_uncompressed(bytes: &[u8]) -> Result<Self, DeviceError> {
        if bytes.len() != P256_PUBLIC_KEY_LEN || bytes[0] != 0x04 {
            return Err(DeviceError::InvalidPublicKey);
        }
        p256::ecdsa::VerifyingKey::from_sec1_bytes(bytes)
            .map(Self)
            .map_err(|_| DeviceError::InvalidPublicKey)
    }

    /// The 65 B uncompressed SEC1 encoding.
    pub fn to_bytes(&self) -> [u8; P256_PUBLIC_KEY_LEN] {
        let point = self.0.to_sec1_point(false);
        let mut out = [0u8; P256_PUBLIC_KEY_LEN];
        out.copy_from_slice(point.as_bytes());
        out
    }

    /// Verifies a 64 B P1363 `r ‖ s` signature over `msg` (ECDSA, SHA-256 of `msg`). Refuses `r` or `s`
    /// out of range and high-S signatures (crypto.md §8.1: "the server rejects high-S").
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<(), DeviceError> {
        if sig.len() != SIG_LEN {
            return Err(DeviceError::SignatureMalformed);
        }
        let sig =
            p256::ecdsa::Signature::from_slice(sig).map_err(|_| DeviceError::SignatureMalformed)?;
        if bool::from(sig.s().is_high()) {
            return Err(DeviceError::SignatureHighS);
        }
        self.0
            .verify(msg, &sig)
            .map_err(|_| DeviceError::SignatureInvalid)
    }
}

impl core::fmt::Debug for P256PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "P256PublicKey({})",
            crate::encoding::encode_b64url(&self.to_bytes())
        )
    }
}

/// A device's registered public key (`sign_pk`) with its algorithm (`sign_alg`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DevicePublicKey {
    /// `sign_alg = 0x01`.
    Ed25519(Ed25519PublicKey),
    /// `sign_alg = 0x02`.
    P256(P256PublicKey),
}

impl DevicePublicKey {
    /// Parses `sign_pk` for the stored `sign_alg`: 32 B for Ed25519 (strictly validated), 65 B
    /// uncompressed SEC1 for P-256.
    pub fn from_bytes(alg: SignAlg, bytes: &[u8]) -> Result<Self, DeviceError> {
        match alg {
            SignAlg::Ed25519 => Ok(Self::Ed25519(Ed25519PublicKey::from_slice(bytes)?)),
            SignAlg::P256 => P256PublicKey::from_sec1_uncompressed(bytes).map(Self::P256),
        }
    }

    /// The key's algorithm.
    pub fn sign_alg(&self) -> SignAlg {
        match self {
            Self::Ed25519(_) => SignAlg::Ed25519,
            Self::P256(_) => SignAlg::P256,
        }
    }

    /// The `sign_pk` bytes (32 B or 65 B).
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::Ed25519(k) => k.to_bytes().to_vec(),
            Self::P256(k) => k.to_bytes().to_vec(),
        }
    }

    /// Verifies `sig` over the already-encoded `msg`. Callers go through
    /// [`DeviceLoginMessage::verify`](super::DeviceLoginMessage::verify) /
    /// [`DeviceOpMessage::verify`](super::DeviceOpMessage::verify), which check `sign_alg` first.
    pub(crate) fn verify_encoded(&self, msg: &[u8], sig: &[u8]) -> Result<(), DeviceError> {
        match self {
            Self::Ed25519(k) => Ok(k.verify_slice(msg, sig)?),
            Self::P256(k) => k.verify(msg, sig),
        }
    }

    /// The enrolment fingerprint (api.md §4.4): the first 8 bytes of `SHA-256(sign_pk)`.
    pub fn fingerprint(&self) -> [u8; 8] {
        fingerprint(&self.to_bytes())
    }
}

/// The enrolment fingerprint of raw `sign_pk` bytes (api.md §4.4): the first 8 bytes of
/// `SHA-256(sign_pk)`. The app and the ceremony page show it as 4 groups of 4 hex digits; that
/// formatting is the UI's.
pub fn fingerprint(sign_pk: &[u8]) -> [u8; 8] {
    let mut e = Encoder::sha256();
    e.fixed(sign_pk);
    let digest = e
        .finish()
        .unwrap_or_else(|_| unreachable!("fixed() never fails"));
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest[..8]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_alg_codes() {
        assert_eq!(SignAlg::from_code(1), Ok(SignAlg::Ed25519));
        assert_eq!(SignAlg::from_code(2), Ok(SignAlg::P256));
        assert_eq!(SignAlg::from_code(0), Err(DeviceError::UnknownSignAlg(0)));
        assert_eq!(SignAlg::from_code(3), Err(DeviceError::UnknownSignAlg(3)));
        assert_eq!(SignAlg::P256.code(), 2);
    }

    #[test]
    fn p256_key_forms() {
        // The P-256 generator G (SEC 2 §2.4.2), uncompressed.
        let g = hex_literal(
            "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296\
             4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
        );
        let k = P256PublicKey::from_sec1_uncompressed(&g).unwrap();
        assert_eq!(k.to_bytes().to_vec(), g);
        // Compressed form of the same point is refused.
        let mut c = vec![0x03];
        c.extend_from_slice(&g[1..33]);
        assert_eq!(
            P256PublicKey::from_sec1_uncompressed(&c),
            Err(DeviceError::InvalidPublicKey)
        );
        // Off the curve.
        let mut bad = g.clone();
        bad[64] ^= 1;
        assert_eq!(
            P256PublicKey::from_sec1_uncompressed(&bad),
            Err(DeviceError::InvalidPublicKey)
        );
        let dk = DevicePublicKey::from_bytes(SignAlg::P256, &g).unwrap();
        assert_eq!(dk.sign_alg(), SignAlg::P256);
        assert_eq!(dk.to_bytes(), g);
        assert_eq!(
            k.verify(b"m", &[0u8; 64]),
            Err(DeviceError::SignatureMalformed)
        );
        assert_eq!(
            k.verify(b"m", &[1u8; 63]),
            Err(DeviceError::SignatureMalformed)
        );
    }

    fn hex_literal(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
}
