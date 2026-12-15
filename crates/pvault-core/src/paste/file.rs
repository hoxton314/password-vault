//! Paste files (crypto.md §23.4): the attachment STREAM of §6 (`StreamBE32<XChaCha20Poly1305>`,
//! 64 KiB canonical chunks, `"PVA1" ‖ fmt ‖ prefix ‖ chunks`, nothing released before the whole blob
//! verified) under a fresh [`FileKey`], with its own per-chunk AD:
//!
//! ```text
//! chunk AD = "pvault/v1/paste/file"\0 ‖ fmt u8 ‖ account_id ‖ paste_id ‖ chunk_size u32
//! ```
//!
//! So a paste blob never opens as an attachment and vice versa; the body's `blob_hash` pins the blob.
//! Blob sizes follow [`crate::attachment::blob_len`] / [`crate::attachment::plaintext_len`].

use super::PasteError;
use super::body::PasteFile;
use super::record::PasteId;
use crate::attachment::{
    AttachmentError, AttachmentSummary, CHUNK_SIZE, blob_len, decrypt_with_ad, encrypt_with_ad,
};
use crate::encoding::{AccountId, Encoder, FMT_V1, tags};
use crate::rng::SecureRng;
use crate::secret::SecretBytes;

crate::secret::secret_key_newtype!(
    /// A paste file's key (32 random bytes per file), carried in the encrypted body (§23.4).
    pub struct FileKey(32);
);

/// What a paste file's chunks are bound to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PasteFileContext {
    /// The account.
    pub account_id: AccountId,
    /// The paste.
    pub paste_id: PasteId,
}

/// The per-chunk AD (same for every chunk).
pub fn paste_file_ad(ctx: &PasteFileContext) -> Vec<u8> {
    let mut e = Encoder::with_capacity(tags::PASTE_FILE.len() + 1 + 32 + 4);
    e.tag(tags::PASTE_FILE)
        .u8(FMT_V1)
        .id(&ctx.account_id)
        .id(&ctx.paste_id)
        .u32(CHUNK_SIZE as u32);
    e.finish()
        .unwrap_or_else(|_| unreachable!("fixed-width fields only"))
}

/// Encrypts a whole file held in memory. Draws the 19 B STREAM prefix.
pub fn encrypt_paste_file<R: SecureRng>(
    key: &FileKey,
    ctx: &PasteFileContext,
    plaintext: &[u8],
    rng: &mut R,
) -> Result<(Vec<u8>, AttachmentSummary), PasteError> {
    Ok(encrypt_with_ad(
        key.expose_secret(),
        paste_file_ad(ctx),
        plaintext,
        rng,
    )?)
}

/// Decrypts a downloaded blob of `file` (§23.5 check 3): the blob length must be the canonical length
/// of `file.size`, every chunk must authenticate, nothing may follow the last chunk, `SHA-256(blob)`
/// must equal `file.blob_hash`, and the plaintext must be `file.size` bytes. Nothing is returned
/// unless all of that holds.
pub fn decrypt_paste_file(
    ctx: &PasteFileContext,
    file: &PasteFile,
    blob: &[u8],
) -> Result<SecretBytes, PasteError> {
    let chunk_size = u32::try_from(file.chunk_size)
        .map_err(|_| AttachmentError::UnsupportedChunkSize(u32::MAX))?;
    if blob_len(file.size) != Some(blob.len() as u64) {
        return Err(AttachmentError::SizeMismatch.into());
    }
    let out = decrypt_with_ad(
        file.key.expose_secret(),
        paste_file_ad(ctx),
        chunk_size,
        blob,
        &file.blob_hash,
    )?;
    if out.len() as u64 != file.size {
        return Err(AttachmentError::SizeMismatch.into());
    }
    Ok(out)
}
