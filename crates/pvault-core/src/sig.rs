//! Strict Ed25519 (RFC 8032 pure Ed25519, crypto.md §1 "`verify_strict`"): the **one** Ed25519
//! verifier of the crate. Manifests (`UserSignKP`), device signatures (`DeviceSignKP`) and the
//! web-bundle manifest (`ReleaseSignKP`) all verify through [`Ed25519PublicKey::verify`]; nothing
//! else calls `ed25519-dalek`'s verification.
//!
//! Verification is `ed25519_dalek::VerifyingKey::verify_strict` plus checks that give each rejection
//! its own error code and close the one gap `verify_strict` leaves (it accepts a public key in a
//! non-canonical encoding):
//!
//! | Check | Where | Error |
//! |---|---|---|
//! | `A` decodes to a curve point | [`Ed25519PublicKey::from_bytes`] | [`InvalidPublicKey`](SigError::InvalidPublicKey) |
//! | `A` is canonically encoded (re-encoding gives the same bytes) | same | [`NonCanonicalPublicKey`](SigError::NonCanonicalPublicKey) |
//! | `A` is not of small order | same | [`WeakPublicKey`](SigError::WeakPublicKey) |
//! | `S < L` (no malleable `S + L`) | [`Ed25519PublicKey::verify`] | [`SignatureNonCanonical`](SigError::SignatureNonCanonical) |
//! | `R` decodes and is canonically encoded | same | [`SignatureInvalid`](SigError::SignatureInvalid) / [`SignatureNonCanonical`](SigError::SignatureNonCanonical) |
//! | `R` is not of small order | same | [`SignatureSmallOrderR`](SigError::SignatureSmallOrderR) |
//! | `[S]B = R + [k]A`, cofactorless, `R` compared as bytes | `verify_strict` | [`SignatureInvalid`](SigError::SignatureInvalid) |
//!
//! None of this is new cryptography: the curve arithmetic is ed25519-dalek's; the extra checks are
//! decode/re-encode comparisons and an integer range check on `S`.

use ed25519_dalek::{Signer, VerifyingKey};

use crate::encoding::SIG_LEN;

/// An Ed25519 key or signature was refused. [`code`](Self::code) gives the stable snake_case code the
/// test vectors use (`ed25519.json`, `device.json`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SigError {
    /// The public key bytes aren't 32 bytes or don't decode to a curve point.
    #[error("invalid public key")]
    InvalidPublicKey,
    /// A public key in a non-canonical encoding (y ≥ p, or a negative zero x).
    #[error("non-canonical public key encoding")]
    NonCanonicalPublicKey,
    /// A public key of small order (a "weak" key that verifies forged signatures).
    #[error("weak (small-order) public key")]
    WeakPublicKey,
    /// The signature isn't 64 bytes.
    #[error("malformed signature")]
    SignatureMalformed,
    /// A signature with `S ≥ L` (malleable) or a non-canonical `R` encoding.
    #[error("non-canonical signature")]
    SignatureNonCanonical,
    /// A signature whose `R` is a small-order point.
    #[error("signature R has small order")]
    SignatureSmallOrderR,
    /// The signature doesn't verify over this message with this key.
    #[error("signature does not verify")]
    SignatureInvalid,
}

impl SigError {
    /// Stable snake_case code, as used in the test vectors' `"error"` field.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidPublicKey => "invalid_public_key",
            Self::NonCanonicalPublicKey => "non_canonical_public_key",
            Self::WeakPublicKey => "weak_public_key",
            Self::SignatureMalformed => "signature_malformed",
            Self::SignatureNonCanonical => "signature_non_canonical",
            Self::SignatureSmallOrderR => "signature_small_order_r",
            Self::SignatureInvalid => "signature_invalid",
        }
    }
}

/// Length of an Ed25519 public key.
pub const PUBLIC_KEY_LEN: usize = 32;
/// Length of an Ed25519 seed (the RFC 8032 "secret key").
pub const SEED_LEN: usize = 32;

/// The group order `L = 2^252 + 27742317777372353535851937790883648493`, little-endian (RFC 8032 §5.1).
const ORDER_L_LE: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

/// `true` if the little-endian integer `s` is below `L`. `S` is public, so this need not be
/// constant-time.
fn scalar_is_canonical(s: &[u8; 32]) -> bool {
    for i in (0..32).rev() {
        match s[i].cmp(&ORDER_L_LE[i]) {
            core::cmp::Ordering::Less => return true,
            core::cmp::Ordering::Greater => return false,
            core::cmp::Ordering::Equal => {}
        }
    }
    false // S == L
}

/// Decodes a compressed Edwards point and reports whether its encoding is canonical and whether it
/// has small order. `VerifyingKey` is used here only as ed25519-dalek's point decoder.
fn decode_point(bytes: &[u8; 32]) -> Option<(VerifyingKey, bool, bool)> {
    let p = VerifyingKey::from_bytes(bytes).ok()?;
    let canonical = p.to_edwards().compress().to_bytes() == *bytes;
    let small_order = p.is_weak();
    Some((p, canonical, small_order))
}

/// An Ed25519 public key that passed strict validation: on the curve, canonically encoded, not of small
/// order. Not secret.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Ed25519PublicKey(VerifyingKey);

impl Ed25519PublicKey {
    /// Validates 32 public-key bytes.
    pub fn from_bytes(bytes: &[u8; PUBLIC_KEY_LEN]) -> Result<Self, SigError> {
        let (key, canonical, small_order) =
            decode_point(bytes).ok_or(SigError::InvalidPublicKey)?;
        if !canonical {
            return Err(SigError::NonCanonicalPublicKey);
        }
        if small_order {
            return Err(SigError::WeakPublicKey);
        }
        Ok(Self(key))
    }

    /// Validates a public key given as a slice (must be exactly 32 bytes).
    pub fn from_slice(bytes: &[u8]) -> Result<Self, SigError> {
        let bytes: &[u8; PUBLIC_KEY_LEN] =
            bytes.try_into().map_err(|_| SigError::InvalidPublicKey)?;
        Self::from_bytes(bytes)
    }

    /// The 32 encoded bytes.
    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.0.to_bytes()
    }

    /// Verifies `sig` over `msg` strictly (see the module table). Pure Ed25519: `msg` is the whole
    /// message, never a prehash.
    pub fn verify(&self, msg: &[u8], sig: &[u8; SIG_LEN]) -> Result<(), SigError> {
        let mut r = [0u8; 32];
        let mut s = [0u8; 32];
        r.copy_from_slice(&sig[..32]);
        s.copy_from_slice(&sig[32..]);
        if !scalar_is_canonical(&s) {
            return Err(SigError::SignatureNonCanonical);
        }
        let (_, canonical, small_order) = decode_point(&r).ok_or(SigError::SignatureInvalid)?;
        if !canonical {
            return Err(SigError::SignatureNonCanonical);
        }
        if small_order {
            return Err(SigError::SignatureSmallOrderR);
        }
        let sig = ed25519_dalek::Signature::from_bytes(sig);
        self.0
            .verify_strict(msg, &sig)
            .map_err(|_| SigError::SignatureInvalid)
    }

    /// [`verify`](Self::verify) for a signature given as a slice (must be exactly 64 bytes).
    pub fn verify_slice(&self, msg: &[u8], sig: &[u8]) -> Result<(), SigError> {
        let sig: &[u8; SIG_LEN] = sig.try_into().map_err(|_| SigError::SignatureMalformed)?;
        self.verify(msg, sig)
    }
}

impl core::fmt::Debug for Ed25519PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "Ed25519PublicKey({})",
            crate::encoding::encode_b64url(&self.to_bytes())
        )
    }
}

crate::secret::secret_key_newtype!(
    /// An Ed25519 seed (RFC 8032 §5.1.5 "private key", 32 B): the seed of `UserSignKP`
    /// ([`UserSignKp`](crate::keys::UserSignKp) wraps one) and of the Ed25519 `DeviceSignKP` the core
    /// signs with (no-TPM Linux, and the extension/web viewer where WebCrypto can't hold the key;
    /// crypto.md §8.1). Generate with `Ed25519Seed::random` (draws 32 B). Zeroized on drop.
    pub struct Ed25519Seed(32);
);

impl Ed25519Seed {
    fn signing_key(&self) -> ed25519_dalek::SigningKey {
        // `SigningKey` zeroizes its secret on drop (ed25519-dalek `zeroize` feature).
        ed25519_dalek::SigningKey::from_bytes(self.expose_secret())
    }

    /// The public key. A clamped RFC 8032 scalar times the base point is never of small order and
    /// ed25519-dalek encodes canonically, so this doesn't fail in practice; the `Result` only keeps the
    /// strict checks on every path that makes an [`Ed25519PublicKey`].
    pub fn public_key(&self) -> Result<Ed25519PublicKey, SigError> {
        Ed25519PublicKey::from_bytes(&self.signing_key().verifying_key().to_bytes())
    }

    /// Signs `msg` (pure Ed25519, deterministic).
    pub fn sign(&self, msg: &[u8]) -> [u8; SIG_LEN] {
        self.signing_key().sign(msg).to_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn order_bounds() {
        let mut l = ORDER_L_LE;
        assert!(!scalar_is_canonical(&l), "S = L");
        l[0] -= 1;
        assert!(scalar_is_canonical(&l), "S = L - 1");
        assert!(scalar_is_canonical(&[0; 32]));
        assert!(!scalar_is_canonical(&[0xff; 32]));
    }

    #[test]
    fn sign_and_verify_round_trip() {
        let seed = Ed25519Seed::from_secret(crate::secret::SecretArray::from_array([7; 32]));
        let pk = seed.public_key().unwrap();
        let sig = seed.sign(b"msg");
        pk.verify(b"msg", &sig).unwrap();
        assert_eq!(pk.verify(b"msh", &sig), Err(SigError::SignatureInvalid));
        assert_eq!(
            pk.verify_slice(b"msg", &sig[..63]),
            Err(SigError::SignatureMalformed)
        );
        assert_eq!(
            Ed25519PublicKey::from_slice(&[0; 31]),
            Err(SigError::InvalidPublicKey)
        );
        assert!(format!("{pk:?}").starts_with("Ed25519PublicKey("));
        assert_eq!(format!("{seed:?}"), "Ed25519Seed([REDACTED])");
    }
}
