//! XChaCha20-Poly1305 for the two 32 B secrets this module seals (`KEK` in the local blob, the
//! Ed25519 device seed in the no-TPM blob). Blob layout `nonce (24) ‖ ciphertext (32) ‖ tag (16)`
//! (crypto.md §1.1). The plaintext only ever sits in its `SecretArray` or in the output buffer, which
//! holds ciphertext by the time it is returned.

use chacha20poly1305::aead::AeadInOut;
use chacha20poly1305::{KeyInit, Tag, XChaCha20Poly1305, XNonce};

use super::DeviceError;
use crate::encoding::{AEAD_TAG_LEN, KEY_LEN, NONCE_LEN};
use crate::secret::SecretArray;

/// Length of a sealed 32 B secret: nonce + ciphertext + tag.
pub(crate) const SEALED_32_LEN: usize = NONCE_LEN + KEY_LEN + AEAD_TAG_LEN;

fn cipher(key: &SecretArray<KEY_LEN>) -> XChaCha20Poly1305 {
    // A 32 B key always fits; `new_from_slice` avoids a stack copy of the key.
    XChaCha20Poly1305::new_from_slice(key.expose_secret())
        .unwrap_or_else(|_| unreachable!("XChaCha20-Poly1305 takes a 32 B key"))
}

/// Seals a 32 B secret under `key` with `nonce` and `ad`.
pub(crate) fn seal_32(
    key: &SecretArray<KEY_LEN>,
    nonce: &[u8; NONCE_LEN],
    plaintext: &SecretArray<KEY_LEN>,
    ad: &[u8],
) -> Result<[u8; SEALED_32_LEN], DeviceError> {
    let mut out = [0u8; SEALED_32_LEN];
    out[..NONCE_LEN].copy_from_slice(nonce);
    let (body, tag_out) = out[NONCE_LEN..].split_at_mut(KEY_LEN);
    body.copy_from_slice(plaintext.expose_secret());
    let tag = cipher(key)
        .encrypt_inout_detached(&XNonce::from(*nonce), ad, body.into())
        // Only fails for inputs longer than the cipher's limit; 32 B never is.
        .map_err(|_| DeviceError::DecryptFailed)?;
    tag_out.copy_from_slice(&tag);
    Ok(out)
}

/// Opens a blob made by [`seal_32`]. The plaintext is decrypted in place inside the returned secret;
/// on failure that buffer is wiped as it drops.
pub(crate) fn open_32(
    key: &SecretArray<KEY_LEN>,
    blob: &[u8],
    ad: &[u8],
) -> Result<SecretArray<KEY_LEN>, DeviceError> {
    let blob: &[u8; SEALED_32_LEN] = blob.try_into().map_err(|_| {
        DeviceError::Malformed(crate::encoding::EncodingError::Length {
            expected: SEALED_32_LEN,
            got: blob.len(),
        })
    })?;
    let (nonce, rest) = blob.split_at(NONCE_LEN);
    let (ct, tag) = rest.split_at(KEY_LEN);
    let nonce = XNonce::try_from(nonce).map_err(|_| DeviceError::DecryptFailed)?;
    let tag = Tag::try_from(tag).map_err(|_| DeviceError::DecryptFailed)?;
    let mut out = SecretArray::<KEY_LEN>::zeroed();
    out.expose_secret_mut().copy_from_slice(ct);
    cipher(key)
        .decrypt_inout_detached(&nonce, ad, (&mut out.expose_secret_mut()[..]).into(), &tag)
        .map_err(|_| DeviceError::DecryptFailed)?;
    Ok(out)
}
