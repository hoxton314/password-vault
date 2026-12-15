//! Signature verification for manifests, through the crate's one strict Ed25519 verifier
//! ([`crate::sig`]). Signing is [`UserSignKp::sign`](crate::keys::UserSignKp::sign).

use crate::encoding::SIG_LEN;
use crate::sig::Ed25519PublicKey;

/// Strict verification ([`Ed25519PublicKey::verify`]): rejects a public key that isn't a canonically
/// encoded point of large order, a non-canonical `S` or `R`, a small-order `R`, and every signature
/// that doesn't verify. Every rejection is the same to a manifest: `bad_signature`.
pub(super) fn verify(pk: &[u8; 32], msg: &[u8], sig: &[u8; SIG_LEN]) -> bool {
    Ed25519PublicKey::from_bytes(pk)
        .and_then(|k| k.verify(msg, sig))
        .is_ok()
}
