//! The one-time sign-up token (api.md §3, D41): 32 random bytes, base64url without padding in
//! `/etc/password-vault/setup-token`; the server gets `base64url(SHA-256(the 32 raw bytes))`.

use pvault_core::encoding::{decode_b64url, encode_b64url};
use pvault_core::rng::{OsRng, SecureRng};
use sha2::{Digest, Sha256};

use crate::AdminResult;

/// A new token (base64url of 32 bytes from the OS).
pub fn new_token() -> AdminResult<String> {
    let mut b = [0u8; 32];
    OsRng
        .try_fill(&mut b)
        .map_err(|_| "the OS random source failed".to_owned())?;
    Ok(encode_b64url(&b))
}

/// The hash the server is configured with, from the token file's text.
pub fn token_hash(text: &str) -> AdminResult<String> {
    let raw = decode_b64url(text.trim())
        .ok()
        .filter(|r| r.len() == 32)
        .ok_or_else(|| "setup token is not 32 bytes of base64url".to_owned())?;
    Ok(encode_b64url(&Sha256::digest(&raw)))
}
