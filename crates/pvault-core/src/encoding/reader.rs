//! Strict decoder for the encodings of crypto.md §1.1. Every read is bounds-checked; nothing panics on
//! untrusted input.

use super::tags::DomainTag;
use super::{EncodingError, FMT_V1};

/// Reads a byte string written by [`Encoder`](super::Encoder), front to back.
///
/// Call [`finish`](Self::finish) at the end: trailing bytes are an error, so two different byte
/// strings never decode to the same value.
#[derive(Debug, Clone)]
pub struct Decoder<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Decoder<'a> {
    /// Starts reading `buf` from the beginning.
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Bytes not read yet.
    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// Bytes read so far (the offset of the next read).
    pub fn position(&self) -> usize {
        self.pos
    }

    /// The bytes read so far, e.g. a signed body before its signature.
    pub fn consumed(&self) -> &'a [u8] {
        &self.buf[..self.pos]
    }

    /// Reads `n` bytes.
    pub fn fixed(&mut self, n: usize) -> Result<&'a [u8], EncodingError> {
        if n > self.remaining() {
            return Err(EncodingError::Truncated {
                needed: n - self.remaining(),
            });
        }
        let out = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }

    /// Reads exactly `N` bytes into an array.
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], EncodingError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.fixed(N)?);
        Ok(out)
    }

    /// Checks that the next bytes are `tag` (including its `0x00`).
    pub fn tag(&mut self, tag: DomainTag) -> Result<(), EncodingError> {
        if self.fixed(tag.len())? == tag.as_bytes() {
            Ok(())
        } else {
            Err(EncodingError::WrongTag)
        }
    }

    /// Reads one byte.
    pub fn u8(&mut self) -> Result<u8, EncodingError> {
        Ok(self.array::<1>()?[0])
    }

    /// Reads the format byte and checks it is `0x01` (crypto.md §1, "Suite agility").
    pub fn fmt_v1(&mut self) -> Result<(), EncodingError> {
        match self.u8()? {
            FMT_V1 => Ok(()),
            other => Err(EncodingError::UnsupportedFormat(other)),
        }
    }

    /// Reads a big-endian `u16`.
    pub fn u16(&mut self) -> Result<u16, EncodingError> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    /// Reads a big-endian `u32`.
    pub fn u32(&mut self) -> Result<u32, EncodingError> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    /// Reads a big-endian `u64`.
    pub fn u64(&mut self) -> Result<u64, EncodingError> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    /// Reads a 16 B id into any id type.
    pub fn id<I: From<[u8; 16]>>(&mut self) -> Result<I, EncodingError> {
        Ok(I::from(self.array::<16>()?))
    }

    /// Reads a `u32`-length-prefixed field.
    pub fn var(&mut self) -> Result<&'a [u8], EncodingError> {
        let n = self.u32()?;
        let n = usize::try_from(n).map_err(|_| EncodingError::TooLong)?;
        self.fixed(n)
    }

    /// Reads a `u32`-length-prefixed UTF-8 string.
    pub fn var_str(&mut self) -> Result<&'a str, EncodingError> {
        core::str::from_utf8(self.var()?).map_err(|_| EncodingError::InvalidUtf8)
    }

    /// Reads a list count and checks that `count × min_item_len` bytes can still follow, so a forged
    /// count can't make the caller allocate or loop far beyond the input. `min_item_len` must be > 0.
    pub fn count(&mut self, min_item_len: usize) -> Result<usize, EncodingError> {
        let count = usize::try_from(self.u32()?).map_err(|_| EncodingError::CountTooLarge)?;
        let need = count
            .checked_mul(min_item_len.max(1))
            .ok_or(EncodingError::CountTooLarge)?;
        if need > self.remaining() {
            return Err(EncodingError::CountTooLarge);
        }
        Ok(count)
    }

    /// Reads a list: `count u32`, then `count` items via `item`, and checks the items are sorted
    /// strictly ascending by `key` (crypto.md §1.1). `min_item_len` is the smallest encoded size of one
    /// item (see [`count`](Self::count)).
    pub fn list<T, K: Ord>(
        &mut self,
        min_item_len: usize,
        mut item: impl FnMut(&mut Self) -> Result<T, EncodingError>,
        key: impl Fn(&T) -> K,
    ) -> Result<Vec<T>, EncodingError> {
        let count = self.count(min_item_len)?;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(item(self)?);
        }
        super::check_sorted_unique(out.iter().map(key))?;
        Ok(out)
    }

    /// The rest of the input, consuming it.
    pub fn rest(&mut self) -> &'a [u8] {
        let out = &self.buf[self.pos..];
        self.pos = self.buf.len();
        out
    }

    /// Ends decoding: fails if any bytes are left.
    pub fn finish(self) -> Result<(), EncodingError> {
        match self.remaining() {
            0 => Ok(()),
            n => Err(EncodingError::TrailingBytes(n)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::{Encoder, VaultId, tags};

    #[test]
    fn round_trip() {
        let mut e = Encoder::new();
        e.tag(tags::VAULT_MANIFEST)
            .u8(FMT_V1)
            .id(&VaultId::from_bytes([9; 16]))
            .u16(2)
            .u32(3)
            .u64(4)
            .var(b"hello")
            .list(
                &[[1u8; 2], [2u8; 2]],
                |v| *v,
                |e, v| {
                    e.fixed(v);
                },
            )
            .fixed(&[0xee; 4]);
        let bytes = e.finish().unwrap();

        let mut d = Decoder::new(&bytes);
        d.tag(tags::VAULT_MANIFEST).unwrap();
        d.fmt_v1().unwrap();
        assert_eq!(d.id::<VaultId>().unwrap(), VaultId::from_bytes([9; 16]));
        assert_eq!(d.u16().unwrap(), 2);
        assert_eq!(d.u32().unwrap(), 3);
        assert_eq!(d.u64().unwrap(), 4);
        assert_eq!(d.var_str().unwrap(), "hello");
        let list = d.list(2, |d| d.array::<2>(), |v| *v).unwrap();
        assert_eq!(list, [[1; 2], [2; 2]]);
        let body_len = d.position();
        assert_eq!(d.consumed().len(), body_len);
        assert_eq!(d.rest(), [0xee; 4]);
        d.finish().unwrap();
    }

    #[test]
    fn truncation_is_an_error_not_a_panic() {
        let bytes = [0u8, 0, 0];
        assert_eq!(
            Decoder::new(&bytes).u32(),
            Err(EncodingError::Truncated { needed: 1 })
        );
        // var whose prefix promises more than is there
        let bytes = [0u8, 0, 0, 9, 1, 2];
        assert_eq!(
            Decoder::new(&bytes).var(),
            Err(EncodingError::Truncated { needed: 7 })
        );
        assert!(Decoder::new(&[]).u8().is_err());
    }

    #[test]
    fn wrong_tag_and_format() {
        let mut d = Decoder::new(b"pvault/v1/kek\0");
        assert_eq!(
            d.tag(tags::ITEM_KEY),
            Err(EncodingError::Truncated { needed: 5 })
        );
        let mut d = Decoder::new(b"pvault/v1/kek\0");
        assert_eq!(
            d.tag(tags::AUTH_KEY),
            Err(EncodingError::Truncated { needed: 5 })
        );
        let mut d = Decoder::new(b"pvault/v1/xyz\0");
        assert_eq!(d.tag(tags::KEK), Err(EncodingError::WrongTag));
        assert_eq!(
            Decoder::new(&[2]).fmt_v1(),
            Err(EncodingError::UnsupportedFormat(2))
        );
    }

    #[test]
    fn trailing_bytes_rejected() {
        let mut d = Decoder::new(&[0, 1, 2]);
        d.u16().unwrap();
        assert_eq!(d.finish(), Err(EncodingError::TrailingBytes(1)));
    }

    #[test]
    fn forged_count_rejected_before_allocating() {
        let bytes = [0xff, 0xff, 0xff, 0xff, 0, 0];
        let mut d = Decoder::new(&bytes);
        assert_eq!(
            d.list(1, |d| d.u8(), |v| *v),
            Err(EncodingError::CountTooLarge)
        );
    }

    #[test]
    fn unsorted_or_duplicate_list_rejected() {
        let mut d = Decoder::new(&[0, 0, 0, 2, 5, 4]);
        assert_eq!(d.list(1, |d| d.u8(), |v| *v), Err(EncodingError::Unsorted));
        let mut d = Decoder::new(&[0, 0, 0, 2, 4, 4]);
        assert_eq!(d.list(1, |d| d.u8(), |v| *v), Err(EncodingError::Duplicate));
    }

    #[test]
    fn invalid_utf8_rejected() {
        let mut d = Decoder::new(&[0, 0, 0, 1, 0xff]);
        assert_eq!(d.var_str(), Err(EncodingError::InvalidUtf8));
    }
}
