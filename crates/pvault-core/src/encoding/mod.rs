//! Encoding rules and domain tags (crypto.md §1.1, §1.2), shared by every construction.
//!
//! - [`tags`]: every domain tag as a constant.
//! - [`Encoder`] / [`Decoder`]: big-endian fixed-width integers, 16 B ids, tags, `u32`-length-prefixed
//!   variable fields, `u32`-counted lists sorted ascending by a unique key. Build every AD, HKDF
//!   `info`, HPKE `info`, hash input and signed message with [`Encoder`], exactly in the field order
//!   the spec lists; parse signed structures with [`Decoder`].
//! - Id types ([`AccountId`], [`VaultId`], [`ItemId`], [`DeviceId`], [`AttachmentId`], [`RecoveryId`],
//!   [`ApprovalId`], [`ActionId`]).
//! - Wire helpers: base64url without padding, and the `nonce ‖ ciphertext ‖ tag` AEAD blob layout.
//!
//! Owner: foundation (Phase 1). Other modules use this and don't edit it.

mod ids;
mod reader;
pub mod tags;
mod writer;

pub(crate) use ids::define_id;
pub use ids::{
    AccountId, ActionId, ApprovalId, AttachmentId, DeviceId, IdBytes, ItemId, RecoveryId, VaultId,
};
#[doc(hidden)]
pub use ids::{deserialize_id, random_uuid_v4, serialize_id};
pub use reader::Decoder;
pub use tags::DomainTag;
pub use writer::{Encoder, HmacSha256Sink, SecretVecSink, Sha256Sink, Sink};

use data_encoding::BASE64URL_NOPAD;

/// The format byte of every v1 blob and signed structure (crypto.md §1, "Suite agility").
pub const FMT_V1: u8 = 0x01;
/// Length of every id (crypto.md §1.1).
pub const ID_LEN: usize = 16;
/// Length of every symmetric key and of SHA-256 output.
pub const KEY_LEN: usize = 32;
/// SHA-256 output length.
pub const HASH_LEN: usize = 32;
/// XChaCha20-Poly1305 nonce length.
pub const NONCE_LEN: usize = 24;
/// Poly1305 tag length.
pub const AEAD_TAG_LEN: usize = 16;
/// Ed25519 and P1363 P-256 signature length.
pub const SIG_LEN: usize = 64;

/// A byte string didn't follow the encoding rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EncodingError {
    /// The input ended before a field did.
    #[error("input truncated: {needed} more bytes needed")]
    Truncated {
        /// How many more bytes the field needed.
        needed: usize,
    },
    /// Bytes were left after the last field.
    #[error("{0} unexpected trailing bytes")]
    TrailingBytes(usize),
    /// The domain tag wasn't the expected one.
    #[error("wrong domain tag")]
    WrongTag,
    /// The format byte isn't `0x01`.
    #[error("unsupported format byte {0:#04x}")]
    UnsupportedFormat(u8),
    /// A variable field or list is longer than a `u32` can count.
    #[error("field too long for a u32 length prefix")]
    TooLong,
    /// A list count is larger than the remaining input could hold.
    #[error("list count larger than the input")]
    CountTooLarge,
    /// A list isn't sorted ascending by its key.
    #[error("list not sorted ascending by key")]
    Unsorted,
    /// A list has two entries with the same key.
    #[error("list has a duplicate key")]
    Duplicate,
    /// A string field isn't valid UTF-8.
    #[error("invalid UTF-8")]
    InvalidUtf8,
    /// Invalid base64url (padding, a bad character, or non-zero trailing bits).
    #[error("invalid base64url")]
    Base64,
    /// A value has the wrong length.
    #[error("wrong length: expected {expected} bytes, got {got}")]
    Length {
        /// Required length.
        expected: usize,
        /// Length found.
        got: usize,
    },
}

impl EncodingError {
    /// Stable snake_case code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Truncated { .. } => "truncated",
            Self::TrailingBytes(_) => "trailing_bytes",
            Self::WrongTag => "wrong_tag",
            Self::UnsupportedFormat(_) => "unsupported_format",
            Self::TooLong => "too_long",
            Self::CountTooLarge => "count_too_large",
            Self::Unsorted => "unsorted",
            Self::Duplicate => "duplicate",
            Self::InvalidUtf8 => "invalid_utf8",
            Self::Base64 => "base64",
            Self::Length { .. } => "wrong_length",
        }
    }
}

/// Checks that `keys` are strictly ascending (sorted and unique, crypto.md §1.1).
pub fn check_sorted_unique<K: Ord>(keys: impl IntoIterator<Item = K>) -> Result<(), EncodingError> {
    let mut prev: Option<K> = None;
    for k in keys {
        if let Some(p) = &prev {
            match p.cmp(&k) {
                core::cmp::Ordering::Less => {}
                core::cmp::Ordering::Equal => return Err(EncodingError::Duplicate),
                core::cmp::Ordering::Greater => return Err(EncodingError::Unsorted),
            }
        }
        prev = Some(k);
    }
    Ok(())
}

// --- wire: base64url (crypto.md §1.1, data-model.md §1.3) -----------------------------------------

/// Base64url without padding (RFC 4648 §5), the wire form of binary values in JSON.
pub fn encode_b64url(bytes: &[u8]) -> String {
    BASE64URL_NOPAD.encode(bytes)
}

/// Strict base64url decoding: no padding, no whitespace, URL alphabet only, trailing bits zero (so
/// each value has exactly one encoding).
pub fn decode_b64url(s: &str) -> Result<Vec<u8>, EncodingError> {
    BASE64URL_NOPAD
        .decode(s.as_bytes())
        .map_err(|_| EncodingError::Base64)
}

/// [`decode_b64url`] into an array of exactly `N` bytes.
pub fn decode_b64url_array<const N: usize>(s: &str) -> Result<[u8; N], EncodingError> {
    let v = decode_b64url(s)?;
    <[u8; N]>::try_from(v.as_slice()).map_err(|_| EncodingError::Length {
        expected: N,
        got: v.len(),
    })
}

// --- AEAD blob layout (crypto.md §1.1) -------------------------------------------------------------

/// Splits an AEAD blob `nonce (24) ‖ ciphertext ‖ tag (16)` into the nonce and `ciphertext ‖ tag` (the
/// form the `aead` crate decrypts). Fails if the blob is shorter than nonce + tag.
pub fn split_aead_blob(blob: &[u8]) -> Result<(&[u8; NONCE_LEN], &[u8]), EncodingError> {
    if blob.len() < NONCE_LEN + AEAD_TAG_LEN {
        return Err(EncodingError::Truncated {
            needed: NONCE_LEN + AEAD_TAG_LEN - blob.len(),
        });
    }
    let (nonce, rest) = blob.split_at(NONCE_LEN);
    let nonce = <&[u8; NONCE_LEN]>::try_from(nonce).map_err(|_| EncodingError::Length {
        expected: NONCE_LEN,
        got: nonce.len(),
    })?;
    Ok((nonce, rest))
}

/// Joins `nonce ‖ ciphertext_and_tag` into one blob, allocated once at its final size.
pub fn join_aead_blob(nonce: &[u8; NONCE_LEN], ciphertext_and_tag: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(NONCE_LEN + ciphertext_and_tag.len());
    out.extend_from_slice(nonce);
    out.extend_from_slice(ciphertext_and_tag);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sorted_unique() {
        assert_eq!(check_sorted_unique([1, 2, 3]), Ok(()));
        assert_eq!(check_sorted_unique::<u8>([]), Ok(()));
        assert_eq!(check_sorted_unique([1, 3, 2]), Err(EncodingError::Unsorted));
        assert_eq!(check_sorted_unique([1, 1]), Err(EncodingError::Duplicate));
        // Byte-wise order for ids (lexicographic on the raw bytes).
        assert_eq!(check_sorted_unique([[0u8, 255], [1, 0]]), Ok(()));
    }

    #[test]
    fn base64url_rfc4648_vectors() {
        // RFC 4648 §10, URL alphabet, padding stripped.
        for (raw, enc) in [
            ("", ""),
            ("f", "Zg"),
            ("fo", "Zm8"),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg"),
            ("fooba", "Zm9vYmE"),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(encode_b64url(raw.as_bytes()), enc);
            assert_eq!(decode_b64url(enc).unwrap(), raw.as_bytes());
        }
        assert_eq!(encode_b64url(&[0xfb, 0xff]), "-_8");
    }

    #[test]
    fn base64url_is_strict() {
        assert_eq!(decode_b64url("Zg=="), Err(EncodingError::Base64), "padding");
        assert_eq!(
            decode_b64url("Zh"),
            Err(EncodingError::Base64),
            "trailing bits"
        );
        assert_eq!(
            decode_b64url("+/8"),
            Err(EncodingError::Base64),
            "std alphabet"
        );
        assert_eq!(
            decode_b64url("Zm 9v"),
            Err(EncodingError::Base64),
            "whitespace"
        );
        assert_eq!(
            decode_b64url_array::<4>("Zm9v"),
            Err(EncodingError::Length {
                expected: 4,
                got: 3
            })
        );
    }

    #[test]
    fn aead_blob_split_and_join() {
        let nonce = [7u8; NONCE_LEN];
        let blob = join_aead_blob(&nonce, &[1; 20]);
        assert_eq!(blob.len(), 44);
        let (n, rest) = split_aead_blob(&blob).unwrap();
        assert_eq!(n, &nonce);
        assert_eq!(rest, &[1; 20]);
        assert!(split_aead_blob(&blob[..39]).is_err());
        assert!(
            split_aead_blob(&blob[..40]).is_ok(),
            "empty plaintext is nonce + tag"
        );
    }
}
