//! Attachment encryption (crypto.md §6): STREAM (Hoang–Reyhanitabar–Rogaway–Vizár 2015) with
//! `StreamBE32<XChaCha20Poly1305>` from `aead-stream`, 64 KiB plaintext chunks.
//!
//! Blob layout: `magic "PVA1" (4) ‖ fmt u8 ‖ prefix (19) ‖ chunk₀ ‖ … ‖ chunkₙ`. Chunk *i* is sealed
//! under the [`AttachmentKey`] with nonce `prefix ‖ i u32 ‖ last_flag u8` and the same AD for every
//! chunk ([`attachment_ad`]): `"pvault/v1/attachment"\0 ‖ fmt u8 ‖ vault_id ‖ item_id ‖ attachment_id
//! ‖ chunk_size u32`. Only the final chunk has `last_flag = 1`, so truncation, reordering and
//! extension fail authentication.
//!
//! **Chunking rule** (the spec leaves the exact boundary case open; this is the rule the vectors pin):
//! a file of `n` bytes has `max(1, ⌈n / 65536⌉)` chunks; every chunk but the last is exactly 64 KiB, and
//! the last is 1..=64 KiB, or empty only when the whole file is empty ("an empty file is one empty last
//! chunk"). So a 64 KiB file is one full last chunk, not a full chunk plus an empty one. The decryptor
//! rejects the other shape ([`AttachmentError::NonCanonicalChunking`]), so every file has exactly one
//! valid blob for a given key and prefix. [`blob_len`] and [`plaintext_len`] convert sizes.
//!
//! Both directions are incremental ([`AttachmentEncryptor`], [`AttachmentDecryptor`]) and hold at most
//! one chunk, so a file never has to be in memory at once; nothing here needs threads or a file
//! system, so it runs on `wasm32-unknown-unknown`. [`encrypt_attachment`] / [`decrypt_attachment`] do
//! the whole thing in RAM.
//!
//! **Releasing plaintext (§6).** The decryptor hands out each chunk's plaintext as soon as that chunk
//! authenticates, but the *file* is only verified when [`AttachmentDecryptor::finish`] returns `Ok`
//! (last chunk authenticated, no data after it, blob hash matches). Until then, plaintext may go only
//! to something that can be rolled back, such as a buffer in RAM; never to "open with" or another app.

use chacha20poly1305::{KeyInit, XChaCha20Poly1305};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use aead_stream::{DecryptorBE32, EncryptorBE32, Nonce as StreamNonce};

use crate::encoding::{
    AEAD_TAG_LEN, AttachmentId, Encoder, FMT_V1, HASH_LEN, ItemId, VaultId, tags,
};
use crate::rng::{RngError, SecureRng};
use crate::secret::SecretBytes;

crate::secret::secret_key_newtype!(
    /// `AttachmentKey` (crypto.md §2.1, §6): random per file, stored in the item's details part
    /// (`AttachmentRef.key`). A replaced file gets a new key.
    pub struct AttachmentKey(32);
);

/// Plaintext bytes per chunk in v1 (crypto.md §6). Also the `chunk_size` the AD binds and
/// `AttachmentRef.chunk_size` records.
pub const CHUNK_SIZE: usize = 65_536;
/// Ciphertext bytes of a full chunk: 65 552.
pub const CHUNK_CT_LEN: usize = CHUNK_SIZE + AEAD_TAG_LEN;
/// Blob magic (crypto.md §6).
pub const MAGIC: [u8; 4] = *b"PVA1";
/// Length of the random STREAM nonce prefix: 24 B XChaCha nonce − 4 B counter − 1 B flag.
pub const PREFIX_LEN: usize = 19;
/// Length of the blob header `magic ‖ fmt ‖ prefix`.
pub const HEADER_LEN: usize = MAGIC.len() + 1 + PREFIX_LEN;
/// Most chunks a blob can have: the `u32` counter runs 0..=u32::MAX, the last value usable only by the
/// last chunk (`aead-stream` refuses a non-last chunk there).
pub const MAX_CHUNKS: u64 = 1 << 32;

type Stream = XChaCha20Poly1305;

/// What a blob is bound to (crypto.md §6). `chunk_size` is always [`CHUNK_SIZE`] in v1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AttachmentContext {
    /// The vault of the item the file belongs to.
    pub vault_id: VaultId,
    /// The item the file belongs to.
    pub item_id: ItemId,
    /// The file.
    pub attachment_id: AttachmentId,
}

/// Facts about a finished blob, for the item's `AttachmentRef` (data-model.md §2.3) and the upload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttachmentSummary {
    /// `SHA-256(blob)`, the `AttachmentRef.blob_hash`.
    pub blob_hash: [u8; HASH_LEN],
    /// Blob bytes (what the server stores and sees).
    pub blob_len: u64,
    /// Plaintext bytes (`AttachmentRef.size`).
    pub plaintext_len: u64,
    /// `AttachmentRef.chunk_size`.
    pub chunk_size: u32,
}

/// An attachment operation failed. After any error the encryptor or decryptor refuses further use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AttachmentError {
    /// The RNG failed (crypto.md §12).
    #[error(transparent)]
    Rng(#[from] RngError),
    /// `chunk_size` isn't 65 536, the only v1 value.
    #[error("unsupported chunk size {0}")]
    UnsupportedChunkSize(u32),
    /// The blob doesn't start with `"PVA1"`.
    #[error("not an attachment blob")]
    BadMagic,
    /// The format byte isn't `0x01`.
    #[error("unsupported attachment format {0:#04x}")]
    UnsupportedFormat(u8),
    /// The blob ended inside the header, or with less than one tag of chunk data.
    #[error("attachment blob truncated")]
    Truncated,
    /// A chunk failed authentication: wrong key or context, or chunks truncated, reordered, extended,
    /// modified, or the last flag missing.
    #[error("attachment chunk failed authentication")]
    DecryptFailed,
    /// The blob authenticated but isn't the canonical chunking (an empty last chunk after a full one).
    #[error("non-canonical attachment chunking")]
    NonCanonicalChunking,
    /// More than [`MAX_CHUNKS`] chunks.
    #[error("attachment too large")]
    TooLarge,
    /// `SHA-256(blob)` doesn't match the expected `blob_hash`.
    #[error("attachment blob hash mismatch")]
    BlobHashMismatch,
    /// The encryptor or decryptor was used after an earlier error.
    #[error("attachment stream already failed")]
    Poisoned,
    /// The file verified, but its length isn't the `AttachmentRef.size` the item records.
    #[error("attachment size differs from the item's record")]
    SizeMismatch,
}

impl AttachmentError {
    /// A stable short code, as used in the test vectors' `"error"` field.
    pub const fn code(&self) -> &'static str {
        match self {
            AttachmentError::Rng(_) => "rng",
            AttachmentError::UnsupportedChunkSize(_) => "unsupported_chunk_size",
            AttachmentError::BadMagic => "bad_magic",
            AttachmentError::UnsupportedFormat(_) => "unsupported_format",
            AttachmentError::Truncated => "truncated",
            AttachmentError::DecryptFailed => "decrypt_failed",
            AttachmentError::NonCanonicalChunking => "noncanonical_chunking",
            AttachmentError::TooLarge => "too_large",
            AttachmentError::BlobHashMismatch => "blob_hash_mismatch",
            AttachmentError::Poisoned => "poisoned",
            AttachmentError::SizeMismatch => "size_mismatch",
        }
    }
}

/// The AD of every chunk: `"pvault/v1/attachment"\0 ‖ fmt u8 ‖ vault_id ‖ item_id ‖ attachment_id ‖
/// chunk_size u32` (crypto.md §6).
pub fn attachment_ad(ctx: &AttachmentContext) -> Vec<u8> {
    let mut e = Encoder::with_capacity(tags::ATTACHMENT.len() + 53);
    e.tag(tags::ATTACHMENT)
        .u8(FMT_V1)
        .id(&ctx.vault_id)
        .id(&ctx.item_id)
        .id(&ctx.attachment_id)
        .u32(CHUNK_SIZE as u32);
    // Only fixed-width fields: encoding can't fail. Fail closed rather than fall back to an empty
    // AD if that ever changed (audit run 1, hardening).
    e.finish()
        .unwrap_or_else(|_| unreachable!("fixed-size fields only"))
}

/// Number of chunks for a file of `plaintext_len` bytes: `max(1, ⌈n / 65536⌉)`.
pub const fn chunk_count(plaintext_len: u64) -> u64 {
    let n = plaintext_len.div_ceil(CHUNK_SIZE as u64);
    if n == 0 { 1 } else { n }
}

/// Blob length for a file of `plaintext_len` bytes, or `None` if it exceeds [`MAX_CHUNKS`].
pub const fn blob_len(plaintext_len: u64) -> Option<u64> {
    let chunks = chunk_count(plaintext_len);
    if chunks > MAX_CHUNKS {
        return None;
    }
    // chunks ≤ 2^32 and plaintext ≤ 2^48: no overflow.
    Some(HEADER_LEN as u64 + plaintext_len + chunks * AEAD_TAG_LEN as u64)
}

/// Plaintext length of a canonical blob of `blob_len` bytes, or `None` if no canonical blob has that
/// length (the server can use it to check an upload's declared size).
pub const fn plaintext_len(blob_len: u64) -> Option<u64> {
    if blob_len < (HEADER_LEN + AEAD_TAG_LEN) as u64 {
        return None;
    }
    let body = blob_len - HEADER_LEN as u64;
    let full = body / CHUNK_CT_LEN as u64;
    let rem = body % CHUNK_CT_LEN as u64;
    let n = if rem == 0 {
        // Ends with a full last chunk (body ≥ one tag, so full ≥ 1).
        full * CHUNK_SIZE as u64
    } else if rem > AEAD_TAG_LEN as u64 {
        full * CHUNK_SIZE as u64 + (rem - AEAD_TAG_LEN as u64)
    } else if rem == AEAD_TAG_LEN as u64 && full == 0 {
        0 // the empty file
    } else {
        return None; // a partial tag, or an empty last chunk after a full one
    };
    if chunk_count(n) > MAX_CHUNKS {
        return None;
    }
    Some(n)
}

fn check_chunk_size(chunk_size: u32) -> Result<(), AttachmentError> {
    if chunk_size as usize == CHUNK_SIZE {
        Ok(())
    } else {
        Err(AttachmentError::UnsupportedChunkSize(chunk_size))
    }
}

fn cipher(key: &[u8; 32]) -> Stream {
    // The cipher zeroizes its key copy on drop (`chacha20poly1305` feature `zeroize`).
    XChaCha20Poly1305::new(key.into())
}

fn stream_nonce(prefix: &[u8; PREFIX_LEN]) -> StreamNonce<Stream, aead_stream::StreamBE32<Stream>> {
    let mut n = StreamNonce::<Stream, aead_stream::StreamBE32<Stream>>::default();
    n.copy_from_slice(prefix);
    n
}

// --- encryption -----------------------------------------------------------------------------------

/// Incremental attachment encryptor. Feed plaintext with [`update`](Self::update) in pieces of any
/// size, then call [`finish`](Self::finish). Ciphertext (header first) is appended to the `out` vector
/// you pass; it holds at most one plaintext chunk (zeroized on drop) between calls.
pub struct AttachmentEncryptor {
    stream: EncryptorBE32<Stream>,
    ad: Vec<u8>,
    header: Option<[u8; HEADER_LEN]>,
    /// Plaintext of the chunk being filled; capacity `CHUNK_CT_LEN` so in-place sealing never
    /// reallocates.
    buf: Zeroizing<Vec<u8>>,
    hasher: Sha256,
    chunks_sealed: u64,
    plaintext_len: u64,
    blob_len: u64,
    poisoned: bool,
}

impl core::fmt::Debug for AttachmentEncryptor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AttachmentEncryptor")
            .field("chunks_sealed", &self.chunks_sealed)
            .finish_non_exhaustive()
    }
}

impl AttachmentEncryptor {
    /// Starts a blob for `ctx`. Draws the 19 B STREAM prefix (the only draw).
    pub fn new<R: SecureRng>(
        key: &AttachmentKey,
        ctx: &AttachmentContext,
        rng: &mut R,
    ) -> Result<Self, AttachmentError> {
        Self::with_ad(key.expose_secret(), attachment_ad(ctx), rng)
    }

    /// The same STREAM under another per-chunk AD: the paste file AD (crypto.md §23.4). Every other
    /// rule (layout, chunking, release) is §6's.
    pub(crate) fn with_ad<R: SecureRng>(
        key: &[u8; 32],
        ad: Vec<u8>,
        rng: &mut R,
    ) -> Result<Self, AttachmentError> {
        let prefix: [u8; PREFIX_LEN] = rng.array()?;
        let mut header = [0u8; HEADER_LEN];
        header[..4].copy_from_slice(&MAGIC);
        header[4] = FMT_V1;
        header[5..].copy_from_slice(&prefix);
        Ok(Self {
            stream: EncryptorBE32::from_aead(cipher(key), &stream_nonce(&prefix)),
            ad,
            header: Some(header),
            buf: Zeroizing::new(Vec::with_capacity(CHUNK_CT_LEN)),
            hasher: Sha256::new(),
            chunks_sealed: 0,
            plaintext_len: 0,
            blob_len: 0,
            poisoned: false,
        })
    }

    fn emit(&mut self, bytes_from_buf: bool, out: &mut Vec<u8>) {
        if let Some(h) = self.header.take() {
            self.hasher.update(h);
            out.extend_from_slice(&h);
            self.blob_len += HEADER_LEN as u64;
        }
        if bytes_from_buf {
            self.hasher.update(self.buf.as_slice());
            out.extend_from_slice(&self.buf);
            self.blob_len += self.buf.len() as u64;
            // Ciphertext now; no wipe needed, but clearing keeps the capacity.
            self.buf.clear();
        }
    }

    /// Encrypts more plaintext. Appends zero or more whole ciphertext chunks to `out` (the header with
    /// the first output). A full chunk is sealed only once more data arrives, since a full chunk may
    /// turn out to be the last.
    pub fn update(
        &mut self,
        mut plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), AttachmentError> {
        if self.poisoned {
            return Err(AttachmentError::Poisoned);
        }
        self.emit(false, out);
        while !plaintext.is_empty() {
            if self.buf.len() == CHUNK_SIZE {
                // More data follows, so the buffered chunk isn't the last.
                if self.chunks_sealed + 1 >= MAX_CHUNKS {
                    self.poisoned = true;
                    return Err(AttachmentError::TooLarge);
                }
                if self
                    .stream
                    .encrypt_next_in_place(&self.ad, &mut *self.buf)
                    .is_err()
                {
                    self.poisoned = true;
                    return Err(AttachmentError::TooLarge);
                }
                self.chunks_sealed += 1;
                self.emit(true, out);
            }
            let take = (CHUNK_SIZE - self.buf.len()).min(plaintext.len());
            self.buf.extend_from_slice(&plaintext[..take]);
            self.plaintext_len += take as u64;
            plaintext = &plaintext[take..];
        }
        Ok(())
    }

    /// Seals the last chunk (empty if the file is empty), appends it to `out`, and returns the blob's
    /// hash and sizes.
    pub fn finish(mut self, out: &mut Vec<u8>) -> Result<AttachmentSummary, AttachmentError> {
        if self.poisoned {
            return Err(AttachmentError::Poisoned);
        }
        self.emit(false, out);
        let stream = self.stream;
        stream
            .encrypt_last_in_place(&self.ad, &mut *self.buf)
            .map_err(|_| AttachmentError::TooLarge)?;
        self.hasher.update(self.buf.as_slice());
        out.extend_from_slice(&self.buf);
        self.blob_len += self.buf.len() as u64;
        Ok(AttachmentSummary {
            blob_hash: self.hasher.finalize().into(),
            blob_len: self.blob_len,
            plaintext_len: self.plaintext_len,
            chunk_size: CHUNK_SIZE as u32,
        })
    }
}

// --- decryption -----------------------------------------------------------------------------------

/// Incremental attachment decryptor. Feed the blob with [`update`](Self::update) in pieces of any size,
/// then call [`finish`](Self::finish) with the `blob_hash` from the item's `AttachmentRef`.
///
/// Plaintext goes to the `sink` closure one chunk at a time, from an internal buffer that is wiped
/// right after; copy what you need. **The file is verified only when `finish` returns `Ok`** (module
/// docs, crypto.md §6). After any error, discard everything the sink received.
pub struct AttachmentDecryptor {
    /// Held until the header is complete, then moved into the stream.
    cipher: Option<Stream>,
    stream: Option<DecryptorBE32<Stream>>,
    ad: Vec<u8>,
    header: [u8; HEADER_LEN],
    header_len: usize,
    /// Ciphertext of the current chunk, decrypted in place. Holds at most one chunk.
    pending: Zeroizing<Vec<u8>>,
    hasher: Sha256,
    chunks_opened: u64,
    plaintext_len: u64,
    blob_len: u64,
    poisoned: bool,
}

impl core::fmt::Debug for AttachmentDecryptor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AttachmentDecryptor")
            .field("chunks_opened", &self.chunks_opened)
            .finish_non_exhaustive()
    }
}

impl AttachmentDecryptor {
    /// Starts decrypting a blob for `ctx`. `chunk_size` is `AttachmentRef.chunk_size`; only 65 536 is
    /// accepted in v1.
    pub fn new(
        key: &AttachmentKey,
        ctx: &AttachmentContext,
        chunk_size: u32,
    ) -> Result<Self, AttachmentError> {
        Self::with_ad(key.expose_secret(), attachment_ad(ctx), chunk_size)
    }

    /// The same STREAM under another per-chunk AD: the paste file AD (crypto.md §23.4).
    pub(crate) fn with_ad(
        key: &[u8; 32],
        ad: Vec<u8>,
        chunk_size: u32,
    ) -> Result<Self, AttachmentError> {
        check_chunk_size(chunk_size)?;
        Ok(Self {
            cipher: Some(cipher(key)),
            stream: None,
            ad,
            header: [0; HEADER_LEN],
            header_len: 0,
            pending: Zeroizing::new(Vec::with_capacity(CHUNK_CT_LEN)),
            hasher: Sha256::new(),
            chunks_opened: 0,
            plaintext_len: 0,
            blob_len: 0,
            poisoned: false,
        })
    }

    fn fail(&mut self, e: AttachmentError) -> AttachmentError {
        self.poisoned = true;
        self.pending.zeroize();
        e
    }

    /// Reads header bytes from `input`; returns what's left.
    fn read_header<'a>(&mut self, input: &'a [u8]) -> Result<&'a [u8], AttachmentError> {
        if self.stream.is_some() {
            return Ok(input);
        }
        let take = (HEADER_LEN - self.header_len).min(input.len());
        self.header[self.header_len..self.header_len + take].copy_from_slice(&input[..take]);
        self.header_len += take;
        if self.header_len == HEADER_LEN {
            if self.header[..4] != MAGIC {
                return Err(self.fail(AttachmentError::BadMagic));
            }
            if self.header[4] != FMT_V1 {
                let fmt = self.header[4];
                return Err(self.fail(AttachmentError::UnsupportedFormat(fmt)));
            }
            let mut prefix = [0u8; PREFIX_LEN];
            prefix.copy_from_slice(&self.header[5..]);
            let Some(cipher) = self.cipher.take() else {
                return Err(self.fail(AttachmentError::Poisoned));
            };
            self.stream = Some(DecryptorBE32::from_aead(cipher, &stream_nonce(&prefix)));
        }
        Ok(&input[take..])
    }

    /// Decrypts more of the blob. Calls `sink` with the plaintext of each non-last chunk that
    /// authenticates. A full chunk is opened only once more data arrives, since it may be the last.
    pub fn update(
        &mut self,
        input: &[u8],
        mut sink: impl FnMut(&[u8]),
    ) -> Result<(), AttachmentError> {
        if self.poisoned {
            return Err(AttachmentError::Poisoned);
        }
        self.hasher.update(input);
        self.blob_len += input.len() as u64;
        let mut input = self.read_header(input)?;
        while !input.is_empty() {
            if self.pending.len() == CHUNK_CT_LEN {
                // More data follows, so this chunk must not be the last.
                if self.chunks_opened + 1 >= MAX_CHUNKS {
                    return Err(self.fail(AttachmentError::TooLarge));
                }
                let Some(stream) = self.stream.as_mut() else {
                    return Err(self.fail(AttachmentError::Poisoned));
                };
                if stream
                    .decrypt_next_in_place(&self.ad, &mut *self.pending)
                    .is_err()
                {
                    return Err(self.fail(AttachmentError::DecryptFailed));
                }
                self.chunks_opened += 1;
                self.plaintext_len += self.pending.len() as u64;
                sink(&self.pending);
                self.pending.zeroize();
            }
            let take = (CHUNK_CT_LEN - self.pending.len()).min(input.len());
            self.pending.extend_from_slice(&input[..take]);
            input = &input[take..];
        }
        Ok(())
    }

    /// Opens the last chunk, checks the blob hash against `expected_blob_hash`, and only then passes the
    /// last chunk's plaintext to `sink`. `Ok` means the whole file is authentic and complete.
    pub fn finish(
        mut self,
        expected_blob_hash: &[u8; HASH_LEN],
        mut sink: impl FnMut(&[u8]),
    ) -> Result<AttachmentSummary, AttachmentError> {
        if self.poisoned {
            return Err(AttachmentError::Poisoned);
        }
        let Some(stream) = self.stream.take() else {
            return Err(self.fail(AttachmentError::Truncated));
        };
        if self.pending.len() < AEAD_TAG_LEN {
            return Err(self.fail(AttachmentError::Truncated));
        }
        if stream
            .decrypt_last_in_place(&self.ad, &mut *self.pending)
            .is_err()
        {
            return Err(self.fail(AttachmentError::DecryptFailed));
        }
        // An empty last chunk is only valid as the only chunk (the empty file).
        if self.pending.is_empty() && self.chunks_opened > 0 {
            return Err(self.fail(AttachmentError::NonCanonicalChunking));
        }
        let hash: [u8; HASH_LEN] = self.hasher.clone().finalize().into();
        if !bool::from(hash.ct_eq(expected_blob_hash)) {
            return Err(self.fail(AttachmentError::BlobHashMismatch));
        }
        self.plaintext_len += self.pending.len() as u64;
        sink(&self.pending);
        self.pending.zeroize();
        Ok(AttachmentSummary {
            blob_hash: hash,
            blob_len: self.blob_len,
            plaintext_len: self.plaintext_len,
            chunk_size: CHUNK_SIZE as u32,
        })
    }
}

// --- one-shot helpers -----------------------------------------------------------------------------

/// Encrypts a whole file held in memory. Draws the 19 B prefix. Returns the blob and its summary.
pub fn encrypt_attachment<R: SecureRng>(
    key: &AttachmentKey,
    ctx: &AttachmentContext,
    plaintext: &[u8],
    rng: &mut R,
) -> Result<(Vec<u8>, AttachmentSummary), AttachmentError> {
    encrypt_with_ad(key.expose_secret(), attachment_ad(ctx), plaintext, rng)
}

/// [`encrypt_attachment`] under another per-chunk AD (the paste file AD, crypto.md §23.4).
pub(crate) fn encrypt_with_ad<R: SecureRng>(
    key: &[u8; 32],
    ad: Vec<u8>,
    plaintext: &[u8],
    rng: &mut R,
) -> Result<(Vec<u8>, AttachmentSummary), AttachmentError> {
    let len = blob_len(plaintext.len() as u64).ok_or(AttachmentError::TooLarge)?;
    let cap = usize::try_from(len).map_err(|_| AttachmentError::TooLarge)?;
    let mut out = Vec::with_capacity(cap);
    let mut enc = AttachmentEncryptor::with_ad(key, ad, rng)?;
    enc.update(plaintext, &mut out)?;
    let summary = enc.finish(&mut out)?;
    Ok((out, summary))
}

/// Decrypts a whole blob into one pre-sized secret buffer, checking `blob_hash`. `chunk_size` is
/// `AttachmentRef.chunk_size`. Nothing is returned unless the whole file verifies.
pub fn decrypt_attachment(
    key: &AttachmentKey,
    ctx: &AttachmentContext,
    chunk_size: u32,
    blob: &[u8],
    blob_hash: &[u8; HASH_LEN],
) -> Result<SecretBytes, AttachmentError> {
    decrypt_with_ad(
        key.expose_secret(),
        attachment_ad(ctx),
        chunk_size,
        blob,
        blob_hash,
    )
}

/// [`decrypt_attachment`] under another per-chunk AD (the paste file AD, crypto.md §23.4).
pub(crate) fn decrypt_with_ad(
    key: &[u8; 32],
    ad: Vec<u8>,
    chunk_size: u32,
    blob: &[u8],
    blob_hash: &[u8; HASH_LEN],
) -> Result<SecretBytes, AttachmentError> {
    let mut dec = AttachmentDecryptor::with_ad(key, ad, chunk_size)?;
    // Pre-size from the blob length so the buffer never regrows; a non-canonical length still gets
    // a buffer big enough (the decryptor rejects it anyway).
    let cap = plaintext_len(blob.len() as u64)
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(blob.len());
    let mut out = Zeroizing::new(Vec::with_capacity(cap));
    let mut push = |chunk: &[u8]| {
        if out.len() + chunk.len() <= out.capacity() {
            out.extend_from_slice(chunk);
        } else {
            // Can't happen for a blob that verifies; refuse to regrow (it would leave a stale copy).
            out.zeroize();
        }
    };
    dec.update(blob, &mut push)?;
    let summary = dec.finish(blob_hash, &mut push)?;
    if out.len() as u64 != summary.plaintext_len {
        return Err(AttachmentError::DecryptFailed);
    }
    Ok(SecretBytes::from_slice(&out))
}

/// A fresh `AttachmentKey` for a new or replaced file. Draws 32 B.
pub fn generate_attachment_key<R: SecureRng>(
    rng: &mut R,
) -> Result<AttachmentKey, AttachmentError> {
    Ok(AttachmentKey::random(rng)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::{FixedRng, OsRng};

    const _: () = assert!(HEADER_LEN == 24 && CHUNK_CT_LEN == 65_552);

    fn ctx() -> AttachmentContext {
        AttachmentContext {
            vault_id: VaultId::from_bytes([1; 16]),
            item_id: ItemId::from_bytes([2; 16]),
            attachment_id: AttachmentId::from_bytes([3; 16]),
        }
    }

    fn key() -> AttachmentKey {
        AttachmentKey::from_secret(crate::secret::SecretKey::from_array([9; 32]))
    }

    fn pattern(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i % 251) as u8).collect()
    }

    #[test]
    fn sizes() {
        for (n, chunks) in [
            (0u64, 1u64),
            (1, 1),
            (65_535, 1),
            (65_536, 1),
            (65_537, 2),
            (131_072, 2),
            (131_073, 3),
        ] {
            assert_eq!(chunk_count(n), chunks, "{n}");
            let b = blob_len(n).unwrap();
            assert_eq!(b, 24 + n + 16 * chunks);
            assert_eq!(plaintext_len(b), Some(n), "{n}");
        }
        // Not canonical: header only, partial tag, empty chunk after a full one.
        assert_eq!(plaintext_len(24), None);
        assert_eq!(plaintext_len(24 + 15), None);
        assert_eq!(plaintext_len(24 + 65_552 + 16), None);
        assert_eq!(plaintext_len(24 + 65_552 + 15), None);
        assert_eq!(plaintext_len(24 + 65_552 + 17), Some(65_537));
        assert_eq!(
            blob_len(MAX_CHUNKS * CHUNK_SIZE as u64),
            Some(24 + (1 << 48) + (1 << 36))
        );
        assert_eq!(blob_len(MAX_CHUNKS * CHUNK_SIZE as u64 + 1), None);
    }

    #[test]
    fn ad_layout() {
        let ad = attachment_ad(&ctx());
        assert!(ad.starts_with(b"pvault/v1/attachment\0\x01"));
        assert_eq!(ad.len(), 21 + 1 + 48 + 4);
        assert_eq!(&ad[ad.len() - 4..], &[0, 1, 0, 0]);
    }

    #[test]
    fn roundtrip_with_every_split() {
        for n in [0usize, 1, 100, 65_535, 65_536, 65_537, 131_072, 200_000] {
            let pt = pattern(n);
            let (blob, s) = encrypt_attachment(&key(), &ctx(), &pt, &mut OsRng).unwrap();
            assert_eq!(s.blob_len, blob.len() as u64);
            assert_eq!(Some(s.blob_len), blob_len(n as u64));
            assert_eq!(s.plaintext_len, n as u64);
            let d = decrypt_attachment(&key(), &ctx(), 65_536, &blob, &s.blob_hash).unwrap();
            assert_eq!(d.expose_secret(), pt.as_slice());

            // Incremental, in odd piece sizes, both ways.
            for piece in [1usize, 7, 4096, 65_552, 65_553] {
                if n > 70_000 && piece < 4096 {
                    continue; // slow in debug, covered by the other sizes
                }
                let mut rng = FixedRng::strict([blob[5..24].to_vec()]);
                let mut enc = AttachmentEncryptor::new(&key(), &ctx(), &mut rng).unwrap();
                let mut out = Vec::new();
                for c in pt.chunks(piece) {
                    enc.update(c, &mut out).unwrap();
                }
                let s2 = enc.finish(&mut out).unwrap();
                assert_eq!(out, blob, "n={n} piece={piece}");
                assert_eq!(s2, s);

                let mut dec = AttachmentDecryptor::new(&key(), &ctx(), 65_536).unwrap();
                let mut got = Vec::new();
                for c in blob.chunks(piece) {
                    dec.update(c, |p| got.extend_from_slice(p)).unwrap();
                }
                dec.finish(&s.blob_hash, |p| got.extend_from_slice(p))
                    .unwrap();
                assert_eq!(got, pt, "n={n} piece={piece}");
            }
        }
    }

    #[test]
    fn tamper_cases() {
        let pt = pattern(65_537);
        let (blob, s) = encrypt_attachment(&key(), &ctx(), &pt, &mut OsRng).unwrap();
        let hash = |b: &[u8]| -> [u8; 32] { Sha256::digest(b).into() };
        let dec = |b: &[u8]| decrypt_attachment(&key(), &ctx(), 65_536, b, &hash(b)).unwrap_err();

        // Truncated: drop the last chunk; cut inside a chunk; header only; inside the header.
        assert_eq!(dec(&blob[..24 + 65_552]), AttachmentError::DecryptFailed);
        assert_eq!(dec(&blob[..blob.len() - 1]), AttachmentError::DecryptFailed);
        assert_eq!(dec(&blob[..24]), AttachmentError::Truncated);
        assert_eq!(dec(&blob[..10]), AttachmentError::Truncated);
        // Extended with garbage.
        let mut ext = blob.clone();
        ext.extend_from_slice(&[0; 17]);
        assert_eq!(dec(&ext), AttachmentError::DecryptFailed);
        // Bit flip in a chunk, header magic, fmt.
        let mut flip = blob.clone();
        flip[100] ^= 1;
        assert_eq!(dec(&flip), AttachmentError::DecryptFailed);
        let mut m = blob.clone();
        m[0] = b'X';
        assert_eq!(dec(&m), AttachmentError::BadMagic);
        let mut f = blob.clone();
        f[4] = 2;
        assert_eq!(dec(&f), AttachmentError::UnsupportedFormat(2));
        // Wrong context, wrong hash, wrong chunk size.
        let other = AttachmentContext {
            attachment_id: AttachmentId::from_bytes([4; 16]),
            ..ctx()
        };
        assert_eq!(
            decrypt_attachment(&key(), &other, 65_536, &blob, &s.blob_hash).unwrap_err(),
            AttachmentError::DecryptFailed
        );
        assert_eq!(
            decrypt_attachment(&key(), &ctx(), 65_536, &blob, &[0; 32]).unwrap_err(),
            AttachmentError::BlobHashMismatch
        );
        assert_eq!(
            AttachmentDecryptor::new(&key(), &ctx(), 4096).unwrap_err(),
            AttachmentError::UnsupportedChunkSize(4096)
        );
    }

    #[test]
    fn poisoned_after_error() {
        let (blob, _) = encrypt_attachment(&key(), &ctx(), &pattern(70_000), &mut OsRng).unwrap();
        let mut bad = blob.clone();
        bad[30] ^= 1;
        let mut dec = AttachmentDecryptor::new(&key(), &ctx(), 65_536).unwrap();
        let mut released = 0usize;
        assert_eq!(
            dec.update(&bad, |p| released += p.len()).unwrap_err(),
            AttachmentError::DecryptFailed
        );
        assert_eq!(released, 0);
        assert_eq!(
            dec.update(&[], |_| ()).unwrap_err(),
            AttachmentError::Poisoned
        );
        assert_eq!(
            dec.finish(&[0; 32], |_| ()).unwrap_err(),
            AttachmentError::Poisoned
        );
    }

    #[test]
    fn rng_failure_draws_nothing_else() {
        let mut rng = FixedRng::strict(Vec::<Vec<u8>>::new());
        assert!(matches!(
            AttachmentEncryptor::new(&key(), &ctx(), &mut rng),
            Err(AttachmentError::Rng(_))
        ));
    }

    #[test]
    fn debug_is_redacted() {
        assert_eq!(format!("{:?}", key()), "AttachmentKey([REDACTED])");
        let enc = AttachmentEncryptor::new(&key(), &ctx(), &mut OsRng).unwrap();
        assert!(!format!("{enc:?}").contains("09"));
    }
}
