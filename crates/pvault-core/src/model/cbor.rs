//! Strict CBOR layer under the typed model (data-model.md §1.1).
//!
//! Decoding is two steps:
//!
//! 1. [`check_structure`], a hand-written walk over the CBOR heads, which enforces what ciborium alone
//!    would not: no tags (ciborium silently turns tag 2/3 bignums into integers), no `undefined` or other
//!    simple values (ciborium maps `undefined` to `null`, which would change an unknown field on a
//!    round trip), nesting at most [`MAX_DEPTH`], valid UTF-8 in every text chunk, exactly one item and
//!    no trailing bytes. It reads heads only; it never allocates for a declared length, so a huge
//!    declared count just runs into the end of the input.
//! 2. ciborium decodes the (now known-good) bytes into a [`Value`] tree, and [`check_duplicates`]
//!    rejects any map with a repeated key, at every level.
//!
//! The typed layer then reads maps through [`Fields`] and [`ZVal`], which wipe whatever they still hold
//! when dropped, so unknown keys of a details part (which may hold secrets) don't linger in freed
//! memory. Encoding goes through [`MapW`] to a [`Value`] and then to bytes in a buffer sized exactly in
//! advance (no reallocation leaves copies behind).

use core::fmt;
use std::collections::BTreeSet;

use ciborium::Value;
use zeroize::Zeroize;

use super::{MAX_DEPTH, ModelError};
use crate::encoding::IdBytes;
use crate::secret::{SecretArray, SecretBytes, SecretString};

type Result<T> = core::result::Result<T, ModelError>;

// ---------------------------------------------------------------------------------------------------
// Step 1: structure walk

/// Checks that `buf` is exactly one well-formed CBOR item that our decoder accepts.
pub(crate) fn check_structure(buf: &[u8]) -> Result<()> {
    let end = walk(buf, 0, 0)?;
    if end != buf.len() {
        return Err(ModelError::TrailingBytes);
    }
    Ok(())
}

/// One CBOR head: major type, additional info, argument, offset after the head.
fn head(buf: &[u8], pos: usize) -> Result<(u8, u8, u64, usize)> {
    let ib = *buf.get(pos).ok_or(ModelError::Malformed)?;
    let major = ib >> 5;
    let ai = ib & 0x1f;
    let start = pos + 1;
    let (arg, next) = match ai {
        0..=23 => (u64::from(ai), start),
        24..=27 => {
            let n = 1usize << (ai - 24);
            let bytes = buf.get(start..start + n).ok_or(ModelError::Malformed)?;
            let mut arg = 0u64;
            for b in bytes {
                arg = (arg << 8) | u64::from(*b);
            }
            (arg, start + n)
        }
        28..=30 => return Err(ModelError::Malformed),
        _ => (0, start), // 31: indefinite length / break
    };
    Ok((major, ai, arg, next))
}

/// Skips `len` bytes from `pos` and returns the new offset, without overflow.
fn skip(buf: &[u8], pos: usize, len: u64) -> Result<usize> {
    let len = usize::try_from(len).map_err(|_| ModelError::Malformed)?;
    let end = pos.checked_add(len).ok_or(ModelError::Malformed)?;
    if end > buf.len() {
        return Err(ModelError::Malformed);
    }
    Ok(end)
}

const BREAK: u8 = 0xff;

fn walk(buf: &[u8], pos: usize, depth: usize) -> Result<usize> {
    let (major, ai, arg, next) = head(buf, pos)?;
    match major {
        0 | 1 => {
            if ai == 31 {
                return Err(ModelError::Malformed);
            }
            Ok(next)
        }
        2 | 3 => {
            if ai != 31 {
                let end = skip(buf, next, arg)?;
                if major == 3 && core::str::from_utf8(&buf[next..end]).is_err() {
                    return Err(ModelError::Malformed);
                }
                return Ok(end);
            }
            // Indefinite string: definite chunks of the same major type, then a break.
            let mut p = next;
            loop {
                if *buf.get(p).ok_or(ModelError::Malformed)? == BREAK {
                    return Ok(p + 1);
                }
                let (cmajor, cai, clen, cnext) = head(buf, p)?;
                if cmajor != major || cai == 31 {
                    return Err(ModelError::Malformed);
                }
                let end = skip(buf, cnext, clen)?;
                if major == 3 && core::str::from_utf8(&buf[cnext..end]).is_err() {
                    return Err(ModelError::Malformed);
                }
                p = end;
            }
        }
        4 | 5 => {
            if depth + 1 > MAX_DEPTH {
                return Err(ModelError::TooDeep);
            }
            let per_entry = if major == 5 { 2 } else { 1 };
            let mut p = next;
            if ai == 31 {
                loop {
                    if *buf.get(p).ok_or(ModelError::Malformed)? == BREAK {
                        return Ok(p + 1);
                    }
                    for _ in 0..per_entry {
                        if buf.get(p) == Some(&BREAK) {
                            return Err(ModelError::Malformed); // map with an odd item count
                        }
                        p = walk(buf, p, depth + 1)?;
                    }
                }
            }
            // Each item takes at least one byte, so a huge declared count fails on truncation within
            // `buf.len()` iterations.
            let mut remaining = arg;
            while remaining > 0 {
                for _ in 0..per_entry {
                    p = walk(buf, p, depth + 1)?;
                }
                remaining -= 1;
            }
            Ok(p)
        }
        6 => Err(ModelError::TagNotAllowed),
        _ => match ai {
            20..=22 => Ok(next),                    // false, true, null
            25..=27 => Ok(next),                    // half, single, double float
            31 => Err(ModelError::Malformed),       // break outside an indefinite item
            _ => Err(ModelError::SimpleNotAllowed), // undefined and every other simple value
        },
    }
}

// ---------------------------------------------------------------------------------------------------
// Step 2: decode into a Value tree

/// Decodes exactly one CBOR item into a [`Value`], after [`check_structure`] and with
/// [`check_duplicates`]. The ciborium scratch buffer is as large as the input (so every definite
/// string is read in one piece, without growing a buffer) and wiped afterwards.
pub(crate) fn decode_value(buf: &[u8]) -> Result<ZVal> {
    check_structure(buf)?;
    let mut scratch = zeroize::Zeroizing::new(vec![0u8; buf.len().max(16)]);
    let value: Value = ciborium::de::from_reader_with_buffer(buf, &mut scratch[..])
        .map_err(|_| ModelError::Malformed)?;
    let value = ZVal::new(value, "payload");
    check_duplicates(&value.0)?;
    Ok(value)
}

/// Rejects any map, at any depth, with two equal keys. Text keys compare as strings; any other key
/// compares by its CBOR encoding (ciborium's encoder is deterministic, so equal values give equal
/// bytes).
pub(crate) fn check_duplicates(v: &Value) -> Result<()> {
    match v {
        Value::Array(items) => items.iter().try_for_each(check_duplicates),
        Value::Map(entries) => {
            let mut text: BTreeSet<&str> = BTreeSet::new();
            let mut other: BTreeSet<Vec<u8>> = BTreeSet::new();
            for (k, val) in entries {
                let fresh = match k {
                    Value::Text(s) => text.insert(s.as_str()),
                    _ => {
                        let mut bytes = Vec::new();
                        ciborium::into_writer(k, &mut bytes).map_err(|_| ModelError::Malformed)?;
                        other.insert(bytes)
                    }
                };
                if !fresh {
                    return Err(ModelError::DuplicateKey);
                }
                check_duplicates(k)?;
                check_duplicates(val)?;
            }
            Ok(())
        }
        Value::Tag(_, inner) => check_duplicates(inner),
        _ => Ok(()),
    }
}

/// Overwrites every string and byte string in `v` with zeros (recursively).
pub(crate) fn wipe(v: &mut Value) {
    match v {
        Value::Text(s) => s.zeroize(),
        Value::Bytes(b) => b.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(wipe),
        Value::Map(entries) => {
            for (k, val) in entries.iter_mut() {
                wipe(k);
                wipe(val);
            }
        }
        Value::Tag(_, inner) => wipe(inner),
        _ => {}
    }
}

// ---------------------------------------------------------------------------------------------------
// Encoding

struct Counter(usize);

impl std::io::Write for Counter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Encodes `v` into a buffer of exactly the right capacity (no reallocation, so no stray copies).
pub(crate) fn encode_value(v: &Value) -> Result<Vec<u8>> {
    let mut counter = Counter(0);
    ciborium::into_writer(v, &mut counter).map_err(|_| ModelError::Malformed)?;
    let mut out = Vec::with_capacity(counter.0);
    if ciborium::into_writer(v, &mut out).is_err() {
        out.zeroize();
        return Err(ModelError::Malformed);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------------
// Extra (unknown keys) and raw elements

/// Unknown keys of one map, kept in their original order and written back unchanged after the known
/// keys (data-model.md §1.2 rule 1). Wiped on drop (an unknown key of a details part may hold a
/// secret); `Debug` shows the key names only, never values.
#[derive(Clone, Default, PartialEq)]
pub struct Extra(Vec<(String, Value)>);

impl Extra {
    /// No unknown keys.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Number of unknown keys.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// The unknown key names, in order.
    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(|(k, _)| k.as_str())
    }

    /// The value of one unknown key.
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.0.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    /// Adds an entry (for tests and for writers of a newer schema); returns `false` and changes nothing
    /// if the key is already present.
    pub fn insert(&mut self, key: &str, value: Value) -> bool {
        if self.get(key).is_some() {
            return false;
        }
        self.0.push((key.to_owned(), value));
        true
    }

    pub(crate) fn into_entries(mut self) -> Vec<(String, Value)> {
        core::mem::take(&mut self.0)
    }
}

impl Drop for Extra {
    fn drop(&mut self) {
        for (k, v) in &mut self.0 {
            k.zeroize();
            wipe(v);
        }
    }
}

impl fmt::Debug for Extra {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Extra")
            .field(&self.keys().collect::<Vec<_>>())
            .finish()
    }
}

/// An element kept verbatim because it is malformed or of a kind this reader doesn't know (a URL entry
/// or an allowed frame origin, data-model.md §2.4, url-matching.md §3). It is **inert**: never matches,
/// never allows a fill. Written back unchanged. `Debug` doesn't print it.
#[derive(Clone, PartialEq)]
pub struct RawElement(Value);

impl RawElement {
    /// The element as decoded.
    pub fn value(&self) -> &Value {
        &self.0
    }

    pub(crate) fn new(v: Value) -> Self {
        Self(v)
    }
}

impl Drop for RawElement {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

impl fmt::Debug for RawElement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RawElement(..)")
    }
}

// ---------------------------------------------------------------------------------------------------
// Typed reading

/// A decoded value on its way into a typed field; wiped on drop unless taken.
pub(crate) struct ZVal(pub(crate) Value, pub(crate) &'static str);

impl Drop for ZVal {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

impl ZVal {
    pub(crate) fn new(v: Value, field: &'static str) -> Self {
        Self(v, field)
    }

    fn wrong(&self) -> ModelError {
        ModelError::WrongType { field: self.1 }
    }

    /// Moves the value out, leaving `Null` behind.
    pub(crate) fn take(mut self) -> Value {
        core::mem::replace(&mut self.0, Value::Null)
    }

    pub(crate) fn text(mut self) -> Result<String> {
        match &mut self.0 {
            Value::Text(s) => Ok(core::mem::take(s)),
            _ => Err(self.wrong()),
        }
    }

    pub(crate) fn secret_text(self) -> Result<SecretString> {
        self.text().map(SecretString::from_string)
    }

    pub(crate) fn uint(self) -> Result<u64> {
        match &self.0 {
            Value::Integer(i) => u64::try_from(*i).map_err(|_| self.wrong()),
            _ => Err(self.wrong()),
        }
    }

    pub(crate) fn int(self) -> Result<i64> {
        match &self.0 {
            Value::Integer(i) => i64::try_from(*i).map_err(|_| self.wrong()),
            _ => Err(self.wrong()),
        }
    }

    pub(crate) fn boolean(self) -> Result<bool> {
        match self.0 {
            Value::Bool(b) => Ok(b),
            _ => Err(self.wrong()),
        }
    }

    pub(crate) fn bytes(mut self) -> Result<Vec<u8>> {
        match &mut self.0 {
            Value::Bytes(b) => Ok(core::mem::take(b)),
            _ => Err(self.wrong()),
        }
    }

    pub(crate) fn secret_bytes(self) -> Result<SecretBytes> {
        self.bytes().map(SecretBytes::from_vec)
    }

    pub(crate) fn fixed<const N: usize>(self) -> Result<[u8; N]> {
        let field = self.1;
        let b = self.bytes()?;
        <[u8; N]>::try_from(b.as_slice()).map_err(|_| ModelError::InvalidValue {
            field,
            reason: "wrong byte length",
        })
    }

    pub(crate) fn secret_array<const N: usize>(self) -> Result<SecretArray<N>> {
        let field = self.1;
        let mut b = self.bytes()?;
        let out = SecretArray::<N>::from_slice(&b).map_err(|_| ModelError::InvalidValue {
            field,
            reason: "wrong byte length",
        });
        b.zeroize();
        out
    }

    pub(crate) fn id<T: From<[u8; 16]>>(self) -> Result<T> {
        self.fixed::<16>().map(T::from)
    }

    pub(crate) fn array(mut self) -> Result<Vec<ZVal>> {
        let field = self.1;
        match &mut self.0 {
            Value::Array(items) => Ok(core::mem::take(items)
                .into_iter()
                .map(|v| ZVal::new(v, field))
                .collect()),
            _ => Err(self.wrong()),
        }
    }

    pub(crate) fn fields(self) -> Result<Fields> {
        Fields::from_value(self)
    }

    pub(crate) fn is_map(&self) -> bool {
        matches!(self.0, Value::Map(_))
    }
}

/// The entries of one CBOR map with text keys, consumed field by field; the rest becomes [`Extra`].
pub(crate) struct Fields {
    entries: Vec<(String, Value)>,
}

impl Drop for Fields {
    fn drop(&mut self) {
        for (k, v) in &mut self.entries {
            k.zeroize();
            wipe(v);
        }
    }
}

impl Fields {
    pub(crate) fn from_value(mut z: ZVal) -> Result<Self> {
        let field = z.1;
        let Value::Map(entries) = &mut z.0 else {
            return Err(ModelError::NotAMap { field });
        };
        let entries = core::mem::take(entries);
        let mut out = Fields {
            entries: Vec::with_capacity(entries.len()),
        };
        let mut bad = false;
        for (k, mut v) in entries {
            match k {
                Value::Text(k) if !bad => out.entries.push((k, v)),
                mut k => {
                    bad = true;
                    wipe(&mut k);
                    wipe(&mut v);
                }
            }
        }
        if bad {
            return Err(ModelError::NonTextKey { field });
        }
        Ok(out)
    }

    /// Removes and returns the value of `key`.
    pub(crate) fn take(&mut self, key: &'static str) -> Option<ZVal> {
        let i = self.entries.iter().position(|(k, _)| k == key)?;
        let (_, v) = self.entries.remove(i);
        Some(ZVal::new(v, key))
    }

    pub(crate) fn req<T>(
        &mut self,
        key: &'static str,
        f: impl FnOnce(ZVal) -> Result<T>,
    ) -> Result<T> {
        f(self
            .take(key)
            .ok_or(ModelError::MissingField { field: key })?)
    }

    pub(crate) fn opt<T>(
        &mut self,
        key: &'static str,
        f: impl FnOnce(ZVal) -> Result<T>,
    ) -> Result<Option<T>> {
        self.take(key).map(f).transpose()
    }

    /// An optional list; absent reads as empty.
    pub(crate) fn list<T>(
        &mut self,
        key: &'static str,
        mut f: impl FnMut(ZVal) -> Result<T>,
    ) -> Result<Vec<T>> {
        match self.take(key) {
            None => Ok(Vec::new()),
            Some(z) => z.array()?.into_iter().map(&mut f).collect(),
        }
    }

    pub(crate) fn finish(mut self) -> Extra {
        Extra(core::mem::take(&mut self.entries))
    }
}

// ---------------------------------------------------------------------------------------------------
// Typed writing

/// Builds one map in field order; [`finish`](MapW::finish) appends the unknown keys.
pub(crate) struct MapW(Vec<(Value, Value)>);

impl MapW {
    pub(crate) fn new() -> Self {
        Self(Vec::new())
    }

    pub(crate) fn put(&mut self, key: &'static str, v: Value) {
        self.0.push((Value::Text(key.to_owned()), v));
    }

    pub(crate) fn put_opt(&mut self, key: &'static str, v: Option<Value>) {
        if let Some(v) = v {
            self.put(key, v);
        }
    }

    /// Writes a list only when it is non-empty (absent and empty mean the same everywhere in the model).
    pub(crate) fn put_list(&mut self, key: &'static str, items: Vec<Value>) {
        if !items.is_empty() {
            self.put(key, Value::Array(items));
        }
    }

    pub(crate) fn finish(mut self, extra: &Extra) -> Value {
        for (k, v) in &extra.0 {
            self.0.push((Value::Text(k.clone()), v.clone()));
        }
        Value::Map(core::mem::take(&mut self.0))
    }
}

impl Drop for MapW {
    fn drop(&mut self) {
        for (k, v) in &mut self.0 {
            wipe(k);
            wipe(v);
        }
    }
}

pub(crate) fn text(s: &str) -> Value {
    Value::Text(s.to_owned())
}

pub(crate) fn uint(n: u64) -> Value {
    Value::Integer(n.into())
}

pub(crate) fn int(n: i64) -> Value {
    Value::Integer(n.into())
}

pub(crate) fn bytes(b: &[u8]) -> Value {
    Value::Bytes(b.to_vec())
}

pub(crate) fn id(i: &impl IdBytes) -> Value {
    Value::Bytes(i.id_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn err(b: &[u8]) -> ModelError {
        check_structure(b).unwrap_err()
    }

    #[test]
    fn structure_accepts_plain_items() {
        for ok in [
            &[0xa0][..],                           // {}
            &[0x80],                               // []
            &[0x9f, 0x01, 0x02, 0xff],             // indefinite array
            &[0xbf, 0x61, 0x61, 0x01, 0xff],       // indefinite map
            &[0x7f, 0x61, 0x61, 0x61, 0x62, 0xff], // indefinite text
            &[0xf4],
            &[0xf5],
            &[0xf6],
            &[0xf9, 0x3c, 0x00], // half float 1.0
            &[0x3b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], // -2^64
        ] {
            check_structure(ok).unwrap();
        }
    }

    #[test]
    fn structure_rejects() {
        assert_eq!(err(&[0xc2, 0x41, 0x01]), ModelError::TagNotAllowed);
        assert_eq!(err(&[0xf7]), ModelError::SimpleNotAllowed); // undefined
        assert_eq!(err(&[0xf0]), ModelError::SimpleNotAllowed);
        assert_eq!(err(&[0xf8, 0x20]), ModelError::SimpleNotAllowed);
        assert_eq!(err(&[0xff]), ModelError::Malformed);
        assert_eq!(err(&[0x1c]), ModelError::Malformed);
        assert_eq!(err(&[0x1f]), ModelError::Malformed);
        assert_eq!(err(&[0xa0, 0x00]), ModelError::TrailingBytes);
        assert_eq!(err(&[]), ModelError::Malformed);
        assert_eq!(err(&[0x62, 0xff, 0xfe]), ModelError::Malformed); // bad UTF-8
        assert_eq!(err(&[0x7f, 0x41, 0x61, 0xff]), ModelError::Malformed); // bytes chunk in text
        assert_eq!(err(&[0xbf, 0x01, 0xff]), ModelError::Malformed); // odd map
        assert_eq!(
            err(&[0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
            ModelError::Malformed
        );
        assert_eq!(
            err(&[0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
            ModelError::Malformed
        );
    }

    #[test]
    fn depth_limit_is_32() {
        let ok: Vec<u8> = core::iter::repeat_n(0x81, MAX_DEPTH - 1)
            .chain([0x80])
            .collect();
        check_structure(&ok).unwrap();
        let deep: Vec<u8> = core::iter::repeat_n(0x81, MAX_DEPTH)
            .chain([0x80])
            .collect();
        assert_eq!(err(&deep), ModelError::TooDeep);
        let deep_indef: Vec<u8> = core::iter::repeat_n(0x9f, MAX_DEPTH + 1).collect();
        assert_eq!(err(&deep_indef), ModelError::TooDeep);
    }

    #[test]
    fn duplicates_rejected_at_any_level() {
        // {"a": 1, "a": 2}
        assert_eq!(
            decode_value(&[0xa2, 0x61, 0x61, 0x01, 0x61, 0x61, 0x02])
                .err()
                .unwrap(),
            ModelError::DuplicateKey
        );
        // [{1: 0, 1: 0}]
        assert_eq!(
            decode_value(&[0x81, 0xa2, 0x01, 0x00, 0x01, 0x00])
                .err()
                .unwrap(),
            ModelError::DuplicateKey
        );
        // {"a": 1, "b": 2} is fine
        decode_value(&[0xa2, 0x61, 0x61, 0x01, 0x61, 0x62, 0x02]).unwrap();
    }

    #[test]
    fn extra_debug_hides_values() {
        let mut e = Extra::default();
        e.insert("future", Value::Text("hunter2-synthetic".into()));
        assert!(!e.insert("future", Value::Null));
        let s = format!("{e:?}");
        assert!(s.contains("future"));
        assert!(!s.contains("hunter2"));
    }
}
