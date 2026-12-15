//! Canonical encoder for every hashed, signed or authenticated byte string (crypto.md §1.1).

use hmac::{KeyInit, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::EncodingError;
use super::ids::IdBytes;
use super::tags::DomainTag;
use crate::secret::SecretArray;

/// Where an [`Encoder`] writes: a buffer, or a hash/MAC that consumes the bytes as they come.
///
/// Hash and MAC sinks never hold the encoded bytes, so use them when the input contains a secret
/// (e.g. `SHA-256(tag ‖ RecoveryKey)`). For a secret that must be kept as bytes, use
/// [`SecretVecSink`].
pub trait Sink {
    /// What [`Encoder::finish`] returns.
    type Output;
    /// Appends bytes.
    fn put(&mut self, bytes: &[u8]);
    /// Finishes the sink.
    fn into_output(self) -> Self::Output;
}

impl Sink for Vec<u8> {
    type Output = Vec<u8>;
    fn put(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }
    fn into_output(self) -> Vec<u8> {
        self
    }
}

/// A buffer for encodings that contain secrets (e.g. the 65 B `UserKeyBundle` plaintext). It is
/// zeroized on drop, including spare capacity. Pre-size it with [`Encoder::secret_vec`] so it never
/// reallocates (a reallocation would leave a stale copy behind, crypto.md §11).
pub struct SecretVecSink(Zeroizing<Vec<u8>>);

impl Sink for SecretVecSink {
    type Output = Zeroizing<Vec<u8>>;
    fn put(&mut self, bytes: &[u8]) {
        if self.0.len() + bytes.len() > self.0.capacity() {
            // Grow by copying into a fresh buffer and wiping the old one ourselves, instead of
            // letting `Vec` reallocate and free the old bytes unwiped.
            let mut bigger = Zeroizing::new(Vec::with_capacity(
                (self.0.len() + bytes.len()).max(2 * self.0.capacity()),
            ));
            bigger.extend_from_slice(&self.0);
            self.0 = bigger; // the old buffer is zeroized as it drops
        }
        self.0.extend_from_slice(bytes);
    }
    fn into_output(self) -> Zeroizing<Vec<u8>> {
        self.0
    }
}

/// SHA-256 sink; [`Encoder::finish`] returns the 32 B digest.
pub struct Sha256Sink(Sha256);

impl Sink for Sha256Sink {
    type Output = [u8; 32];
    fn put(&mut self, bytes: &[u8]) {
        Digest::update(&mut self.0, bytes);
    }
    fn into_output(self) -> [u8; 32] {
        self.0.finalize().into()
    }
}

/// HMAC-SHA256 sink (RFC 2104); [`Encoder::finish`] returns the 32 B tag.
pub struct HmacSha256Sink(hmac::Hmac<Sha256>);

impl Sink for HmacSha256Sink {
    type Output = [u8; 32];
    fn put(&mut self, bytes: &[u8]) {
        Mac::update(&mut self.0, bytes);
    }
    fn into_output(self) -> [u8; 32] {
        self.0.finalize().into_bytes().into()
    }
}

/// Writes the canonical encodings of crypto.md §1.1: big-endian fixed-width integers, 16 B ids,
/// domain tags with their `0x00`, `u32`-length-prefixed variable fields, and `u32`-counted lists sorted
/// ascending by a unique key.
///
/// Methods chain on `&mut self`; [`finish`](Self::finish) reports the first error (a field longer than
/// `u32::MAX`, or an unsorted or duplicate list), so a caller checks once:
///
/// ```
/// use pvault_core::encoding::{tags, Encoder, VaultId, ItemId};
/// let (vault, item) = (VaultId::from_bytes([1; 16]), ItemId::from_bytes([2; 16]));
/// let mut e = Encoder::new();
/// e.tag(tags::ITEM_KEY).id(&vault).id(&item).u32(1);
/// let ad = e.finish().unwrap();
/// assert_eq!(ad.len(), tags::ITEM_KEY.len() + 16 + 16 + 4);
/// ```
#[must_use = "call finish() to get the bytes and the error status"]
pub struct Encoder<S: Sink = Vec<u8>> {
    sink: S,
    error: Option<EncodingError>,
}

impl Encoder<Vec<u8>> {
    /// Encodes into a plain buffer (for non-secret data: AD, HKDF info, signed messages).
    pub fn new() -> Self {
        Self::with_capacity(64)
    }

    /// Encodes into a plain buffer with room for `capacity` bytes.
    pub fn with_capacity(capacity: usize) -> Self {
        Self::into_sink(Vec::with_capacity(capacity))
    }
}

impl Default for Encoder<Vec<u8>> {
    fn default() -> Self {
        Self::new()
    }
}

impl Encoder<SecretVecSink> {
    /// Encodes into a zeroize-on-drop buffer pre-sized to `capacity` bytes, for encodings that contain
    /// secrets. Size it exactly to avoid any regrowth.
    pub fn secret_vec(capacity: usize) -> Self {
        Self::into_sink(SecretVecSink(Zeroizing::new(Vec::with_capacity(capacity))))
    }
}

impl Encoder<Sha256Sink> {
    /// Encodes straight into SHA-256; `finish` returns the digest.
    pub fn sha256() -> Self {
        Self::into_sink(Sha256Sink(Sha256::new()))
    }
}

impl Encoder<HmacSha256Sink> {
    /// Encodes straight into HMAC-SHA256 keyed with `key`; `finish` returns the MAC.
    pub fn hmac_sha256(key: &SecretArray<32>) -> Self {
        // HMAC accepts keys of any length, so this cannot fail for 32 B.
        let mac = <hmac::Hmac<Sha256> as KeyInit>::new_from_slice(key.expose_secret())
            .unwrap_or_else(|_| unreachable!("HMAC takes any key length"));
        Self::into_sink(HmacSha256Sink(mac))
    }
}

impl<S: Sink> Encoder<S> {
    /// Encodes into any sink.
    pub fn into_sink(sink: S) -> Self {
        Self { sink, error: None }
    }

    fn fail(&mut self, e: EncodingError) {
        if self.error.is_none() {
            self.error = Some(e);
        }
    }

    /// Writes a domain tag including its trailing `0x00`.
    pub fn tag(&mut self, tag: DomainTag) -> &mut Self {
        self.sink.put(tag.as_bytes());
        self
    }

    /// Writes one byte.
    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.sink.put(&[v]);
        self
    }

    /// Writes a big-endian `u16`.
    pub fn u16(&mut self, v: u16) -> &mut Self {
        self.sink.put(&v.to_be_bytes());
        self
    }

    /// Writes a big-endian `u32`.
    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.sink.put(&v.to_be_bytes());
        self
    }

    /// Writes a big-endian `u64`.
    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.sink.put(&v.to_be_bytes());
        self
    }

    /// Writes a 16 B id (any of the id types, or a raw `[u8; 16]`).
    pub fn id<I: IdBytes + ?Sized>(&mut self, id: &I) -> &mut Self {
        self.sink.put(id.id_bytes());
        self
    }

    /// Writes bytes whose length the format fixes (hashes, keys, nonces, `KdfParams`). No prefix.
    pub fn fixed(&mut self, bytes: &[u8]) -> &mut Self {
        self.sink.put(bytes);
        self
    }

    /// Writes a variable-length field: `u32` length prefix, then the bytes.
    pub fn var(&mut self, bytes: &[u8]) -> &mut Self {
        match u32::try_from(bytes.len()) {
            Ok(n) => {
                self.u32(n);
                self.sink.put(bytes);
            }
            Err(_) => self.fail(EncodingError::TooLong),
        }
        self
    }

    /// Writes a list: `count u32`, then each item via `each`. The items must already be sorted
    /// strictly ascending by `key` (sorted, unique; crypto.md §1.1); otherwise `finish` fails with
    /// [`EncodingError::Unsorted`] or [`EncodingError::Duplicate`]. The encoder never sorts for you:
    /// a signer must sign exactly the list it means.
    pub fn list<T, K: Ord>(
        &mut self,
        items: &[T],
        key: impl Fn(&T) -> K,
        mut each: impl FnMut(&mut Self, &T),
    ) -> &mut Self {
        if let Err(e) = super::check_sorted_unique(items.iter().map(&key)) {
            self.fail(e);
        }
        match u32::try_from(items.len()) {
            Ok(n) => {
                self.u32(n);
                for item in items {
                    each(self, item);
                }
            }
            Err(_) => self.fail(EncodingError::TooLong),
        }
        self
    }

    /// Finishes: returns the sink's output, or the first error recorded while encoding.
    pub fn finish(self) -> Result<S::Output, EncodingError> {
        match self.error {
            Some(e) => Err(e),
            None => Ok(self.sink.into_output()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::{ItemId, VaultId, tags};

    #[test]
    fn integers_are_big_endian_fixed_width() {
        let mut e = Encoder::new();
        e.u8(0x01)
            .u16(0x0203)
            .u32(0x0405_0607)
            .u64(0x0809_0a0b_0c0d_0e0f);
        assert_eq!(
            e.finish().unwrap(),
            [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]
        );
    }

    #[test]
    fn item_key_ad_layout() {
        // crypto.md §4.1: "pvault/v1/item-key"\0 ‖ vault_id ‖ item_id ‖ vault_key_epoch u32
        let mut e = Encoder::new();
        e.tag(tags::ITEM_KEY)
            .id(&VaultId::from_bytes([0xaa; 16]))
            .id(&ItemId::from_bytes([0xbb; 16]))
            .u32(7);
        let mut want = b"pvault/v1/item-key\0".to_vec();
        want.extend([0xaa; 16]);
        want.extend([0xbb; 16]);
        want.extend([0, 0, 0, 7]);
        assert_eq!(e.finish().unwrap(), want);
    }

    #[test]
    fn var_is_u32_length_prefixed() {
        let mut e = Encoder::new();
        e.var(b"abc").var(b"");
        assert_eq!(
            e.finish().unwrap(),
            [0, 0, 0, 3, b'a', b'b', b'c', 0, 0, 0, 0]
        );
    }

    #[test]
    fn list_writes_count_then_items() {
        let mut e = Encoder::new();
        e.list(
            &[1u16, 2, 300],
            |v| *v,
            |e, v| {
                e.u16(*v);
            },
        );
        assert_eq!(e.finish().unwrap(), [0, 0, 0, 3, 0, 1, 0, 2, 1, 44]);
    }

    #[test]
    fn list_rejects_unsorted_and_duplicates() {
        let mut e = Encoder::new();
        e.list(
            &[2u8, 1],
            |v| *v,
            |e, v| {
                e.u8(*v);
            },
        );
        assert_eq!(e.finish(), Err(EncodingError::Unsorted));

        let mut e = Encoder::new();
        e.list(
            &[1u8, 1],
            |v| *v,
            |e, v| {
                e.u8(*v);
            },
        );
        assert_eq!(e.finish(), Err(EncodingError::Duplicate));
    }

    #[test]
    fn first_error_wins() {
        let mut e = Encoder::new();
        e.list(&[1u8, 1], |v| *v, |_, _| {})
            .list(&[2u8, 1], |v| *v, |_, _| {});
        assert_eq!(e.finish(), Err(EncodingError::Duplicate));
    }

    #[test]
    fn sha256_sink_known_answer() {
        // FIPS 180-2 appendix B.1: SHA-256("abc").
        let mut e = Encoder::sha256();
        e.fixed(b"a").fixed(b"bc");
        assert_eq!(
            e.finish().unwrap(),
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
                0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
                0xf2, 0x00, 0x15, 0xad
            ]
        );
    }

    #[test]
    fn hmac_sha256_sink_known_answer() {
        // RFC 4231 §4.3 (test case 2): key "Jefe", data "what do ya want for nothing?". The sink takes
        // a 32 B key, so the key is zero-extended; HMAC zero-pads short keys to the block size anyway
        // (RFC 2104 §2), so the MAC is the RFC's.
        let mut key = [0u8; 32];
        key[..4].copy_from_slice(b"Jefe");
        let key = SecretArray::from_array(key);
        let mut e = Encoder::hmac_sha256(&key);
        e.fixed(b"what do ya want ").fixed(b"for nothing?");
        assert_eq!(
            e.finish().unwrap(),
            [
                0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95,
                0x75, 0xc7, 0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9,
                0x64, 0xec, 0x38, 0x43
            ]
        );
    }

    #[test]
    fn secret_vec_grows_without_losing_bytes() {
        let mut e = Encoder::secret_vec(2);
        e.u8(1).u32(0x0203_0405).fixed(&[6; 10]);
        let out = e.finish().unwrap();
        assert_eq!(&out[..5], &[1, 2, 3, 4, 5]);
        assert_eq!(&out[5..], &[6; 10]);
    }
}
