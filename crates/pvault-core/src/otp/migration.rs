//! `otpauth-migration://` payloads (Google Authenticator's export; data-model.md §21.4, crypto.md
//! §27, D111 AP-D6): `otpauth-migration://offline?data=<base64 of a protobuf MigrationPayload>`.
//!
//! The protobuf is read with `prost` from the hand-written structs below (no `protoc`, no build
//! script). Each entry is mapped to an [`OtpConfig`] with the limits of `otpauth://` (seed 10–256
//! bytes, 6 or 8 digits); an entry that doesn't fit is refused **on its own** with a reason
//! ([`EntryRefusal`]), never silently changed: `MD5`, an unknown or unspecified algorithm, digit
//! count or type, a bad seed length, a negative HOTP counter. The format has no period: TOTP entries
//! get 30 s (audit C4).
//!
//! Seeds are wiped: the decoded payload buffer and every `secret` field are zeroized on drop, and an
//! accepted seed goes straight into an [`OtpSecret`]. Errors carry codes, never payload text.

use prost::Message;
use zeroize::{Zeroize, Zeroizing};

use super::{Digits, OtpAlgorithm, OtpConfig, OtpError, OtpKind, OtpSecret, Period};
use crate::secret::SecretBytes;

/// Longest `otpauth-migration://` URI accepted, in bytes (a QR holds less than 3 KiB; a bound for
/// pasted text).
pub const MAX_MIGRATION_URI_LEN: usize = 16 * 1024;
/// Most entries read from one payload.
pub const MAX_MIGRATION_ENTRIES: usize = 1000;

// ---------------------------------------------------------------------------------------------------
// The five messages (Google Authenticator's `MigrationPayload`, field numbers as exported).

/// `MigrationPayload.Algorithm`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
enum PbAlgorithm {
    Unspecified = 0,
    Sha1 = 1,
    Sha256 = 2,
    Sha512 = 3,
    Md5 = 4,
}

/// `MigrationPayload.DigitCount`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
enum PbDigitCount {
    Unspecified = 0,
    Six = 1,
    Eight = 2,
}

/// `MigrationPayload.OtpType`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
enum PbOtpType {
    Unspecified = 0,
    Hotp = 1,
    Totp = 2,
}

/// `MigrationPayload.OtpParameters`.
#[derive(Clone, PartialEq, prost::Message)]
struct PbOtpParameters {
    #[prost(bytes = "vec", tag = "1")]
    secret: Vec<u8>,
    #[prost(string, tag = "2")]
    name: String,
    #[prost(string, tag = "3")]
    issuer: String,
    #[prost(enumeration = "PbAlgorithm", tag = "4")]
    algorithm: i32,
    #[prost(enumeration = "PbDigitCount", tag = "5")]
    digits: i32,
    #[prost(enumeration = "PbOtpType", tag = "6")]
    r#type: i32,
    #[prost(int64, tag = "7")]
    counter: i64,
}

/// `MigrationPayload`.
#[derive(Clone, PartialEq, prost::Message)]
struct PbMigrationPayload {
    #[prost(message, repeated, tag = "1")]
    otp_parameters: Vec<PbOtpParameters>,
    #[prost(int32, tag = "2")]
    version: i32,
    #[prost(int32, tag = "3")]
    batch_size: i32,
    #[prost(int32, tag = "4")]
    batch_index: i32,
    #[prost(int32, tag = "5")]
    batch_id: i32,
}

// Every decoded entry wipes its seed (and the names) when dropped, also when the decode of the
// payload fails halfway and prost drops what it had (review F5).
impl Drop for PbOtpParameters {
    fn drop(&mut self) {
        self.secret.zeroize();
        self.name.zeroize();
        self.issuer.zeroize();
    }
}

// ---------------------------------------------------------------------------------------------------
// Public types

/// Why a whole `otpauth-migration://` payload was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum MigrationError {
    /// Not `otpauth-migration://offline?data=…`, or longer than [`MAX_MIGRATION_URI_LEN`].
    #[error("not an otpauth-migration:// URI")]
    Malformed,
    /// `data` isn't valid percent-encoded Base64.
    #[error("the migration data is not valid Base64")]
    BadEncoding,
    /// The protobuf doesn't decode (truncated, an over-long varint, a wrong wire type).
    #[error("the migration data doesn't decode")]
    BadPayload,
    /// More than [`MAX_MIGRATION_ENTRIES`] entries.
    #[error("too many entries in the migration data")]
    TooManyEntries,
    /// `batch_size` / `batch_index` out of range.
    #[error("bad batch numbers in the migration data")]
    BadBatch,
}

impl MigrationError {
    /// Stable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Malformed => "migration_malformed",
            Self::BadEncoding => "migration_bad_encoding",
            Self::BadPayload => "migration_bad_payload",
            Self::TooManyEntries => "migration_too_many_entries",
            Self::BadBatch => "migration_bad_batch",
        }
    }
}

/// Why one entry of a payload is not imported (data-model §21.4: refused, never changed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EntryRefusal {
    /// `MD5`.
    Md5,
    /// An algorithm value that isn't SHA1/SHA256/SHA512/MD5 (unspecified included).
    UnknownAlgorithm,
    /// A digit count that isn't SIX or EIGHT (unspecified included).
    UnknownDigits,
    /// A type that isn't HOTP or TOTP (unspecified included).
    UnknownType,
    /// The seed is shorter than 10 or longer than 256 bytes.
    SecretLength,
    /// A negative HOTP counter.
    BadCounter,
    /// The same seed came earlier in this import (another scan or part); imported once.
    DuplicateInImport,
}

impl EntryRefusal {
    /// Stable reason code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Md5 => "md5",
            Self::UnknownAlgorithm => "unknown_algorithm",
            Self::UnknownDigits => "unknown_digits",
            Self::UnknownType => "unknown_type",
            Self::SecretLength => "secret_length",
            Self::BadCounter => "bad_counter",
            Self::DuplicateInImport => "duplicate_in_import",
        }
    }
}

/// One entry of a payload, mapped.
#[derive(Debug)]
pub struct MigrationEntry {
    /// Position in the payload (0-based).
    pub index: usize,
    /// The service (`issuer`, else the `Issuer:` prefix of `name`); for the preview.
    pub issuer: Option<String>,
    /// The account (`name` without its `Issuer:` prefix); for the preview.
    pub account: Option<String>,
    /// The parameters, or why the entry is refused. The seed is inside and never shown (AP-D1).
    pub otp: Result<OtpConfig, EntryRefusal>,
}

/// One decoded `otpauth-migration://` payload: one QR of an export.
#[derive(Debug)]
pub struct MigrationPayload {
    /// `version`.
    pub version: i32,
    /// `batch_size` (a value below 1 is read as 1: a single QR).
    pub batch_size: u32,
    /// `batch_index`, 0-based, below `batch_size`.
    pub batch_index: u32,
    /// `batch_id`, the same on every QR of one export.
    pub batch_id: i32,
    /// The entries, in payload order.
    pub entries: Vec<MigrationEntry>,
}

/// Parses an `otpauth-migration://offline?data=…` URI (scheme and host case-insensitive).
pub fn parse_migration_uri(uri: &str) -> Result<MigrationPayload, MigrationError> {
    let uri = uri.trim();
    if uri.len() > MAX_MIGRATION_URI_LEN {
        return Err(MigrationError::Malformed);
    }
    const PREFIX: &str = "otpauth-migration://offline";
    let head = uri.get(..PREFIX.len()).ok_or(MigrationError::Malformed)?;
    if !head.eq_ignore_ascii_case(PREFIX) {
        return Err(MigrationError::Malformed);
    }
    let rest = &uri[PREFIX.len()..];
    let rest = rest.strip_prefix('/').unwrap_or(rest);
    let query = rest.strip_prefix('?').ok_or(MigrationError::Malformed)?;
    if query.contains('#') {
        return Err(MigrationError::Malformed);
    }
    let mut data = None;
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').ok_or(MigrationError::Malformed)?;
        if k == "data" {
            if data.is_some() {
                return Err(MigrationError::Malformed);
            }
            data = Some(v);
        }
    }
    let b64 = percent_decode(data.ok_or(MigrationError::Malformed)?)?;
    let bytes = base64_decode(&b64)?;
    parse_migration_payload(bytes.expose_secret())
}

/// Parses the protobuf `MigrationPayload` bytes (the decoded `data` parameter).
pub fn parse_migration_payload(bytes: &[u8]) -> Result<MigrationPayload, MigrationError> {
    let pb = PbMigrationPayload::decode(bytes).map_err(|_| MigrationError::BadPayload)?;
    map_payload(&pb)
}

fn map_payload(pb: &PbMigrationPayload) -> Result<MigrationPayload, MigrationError> {
    if pb.otp_parameters.len() > MAX_MIGRATION_ENTRIES {
        return Err(MigrationError::TooManyEntries);
    }
    let batch_size = u32::try_from(pb.batch_size.max(1)).map_err(|_| MigrationError::BadBatch)?;
    let batch_index = u32::try_from(pb.batch_index).map_err(|_| MigrationError::BadBatch)?;
    if batch_index >= batch_size || batch_size > 1000 {
        return Err(MigrationError::BadBatch);
    }
    let entries = pb
        .otp_parameters
        .iter()
        .enumerate()
        .map(|(index, p)| map_entry(index, p))
        .collect();
    Ok(MigrationPayload {
        version: pb.version,
        batch_size,
        batch_index,
        batch_id: pb.batch_id,
        entries,
    })
}

fn map_entry(index: usize, p: &PbOtpParameters) -> MigrationEntry {
    // `name` is "Issuer:account" or "account", as an otpauth:// label.
    let (name_issuer, account) = match p.name.split_once(':') {
        Some((i, a)) => (non_empty(i.trim()), non_empty(a.trim())),
        None => (None, non_empty(p.name.trim())),
    };
    let issuer = non_empty(p.issuer.trim()).or(name_issuer);
    MigrationEntry {
        index,
        issuer: issuer.clone(),
        account: account.clone(),
        otp: map_otp(p).map(|(kind, secret, algorithm, digits)| OtpConfig {
            kind,
            secret,
            algorithm,
            digits,
            issuer,
            label: account,
        }),
    }
}

type Mapped = (OtpKind, OtpSecret, OtpAlgorithm, Digits);

fn map_otp(p: &PbOtpParameters) -> Result<Mapped, EntryRefusal> {
    let algorithm = match PbAlgorithm::try_from(p.algorithm) {
        Ok(PbAlgorithm::Sha1) => OtpAlgorithm::Sha1,
        Ok(PbAlgorithm::Sha256) => OtpAlgorithm::Sha256,
        Ok(PbAlgorithm::Sha512) => OtpAlgorithm::Sha512,
        Ok(PbAlgorithm::Md5) => return Err(EntryRefusal::Md5),
        Ok(PbAlgorithm::Unspecified) | Err(_) => return Err(EntryRefusal::UnknownAlgorithm),
    };
    let digits = match PbDigitCount::try_from(p.digits) {
        Ok(PbDigitCount::Six) => 6,
        Ok(PbDigitCount::Eight) => 8,
        Ok(PbDigitCount::Unspecified) | Err(_) => return Err(EntryRefusal::UnknownDigits),
    };
    let digits = Digits::new(digits).map_err(|_| EntryRefusal::UnknownDigits)?;
    let kind = match PbOtpType::try_from(p.r#type) {
        Ok(PbOtpType::Totp) => OtpKind::Totp {
            period: Period::DEFAULT,
        },
        Ok(PbOtpType::Hotp) => OtpKind::Hotp {
            counter: u64::try_from(p.counter).map_err(|_| EntryRefusal::BadCounter)?,
        },
        Ok(PbOtpType::Unspecified) | Err(_) => return Err(EntryRefusal::UnknownType),
    };
    let secret =
        OtpSecret::from_bytes(SecretBytes::from_slice(&p.secret)).map_err(|e| match e {
            OtpError::SecretLength => EntryRefusal::SecretLength,
            _ => EntryRefusal::SecretLength,
        })?;
    Ok((kind, secret, algorithm, digits))
}

fn non_empty(s: &str) -> Option<String> {
    (!s.is_empty()).then(|| s.to_owned())
}

/// Strict percent-decoding into a wiped buffer. `+` stays `+` (Base64 has no spaces).
fn percent_decode(s: &str) -> Result<Zeroizing<Vec<u8>>, MigrationError> {
    let b = s.as_bytes();
    let mut out = Zeroizing::new(Vec::with_capacity(b.len()));
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = b.get(i + 1..i + 3).ok_or(MigrationError::BadEncoding)?;
            let s = core::str::from_utf8(hex).map_err(|_| MigrationError::BadEncoding)?;
            out.push(u8::from_str_radix(s, 16).map_err(|_| MigrationError::BadEncoding)?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    Ok(out)
}

/// Standard Base64, padded or not.
fn base64_decode(b: &[u8]) -> Result<SecretBytes, MigrationError> {
    let enc = if b.ends_with(b"=") {
        &data_encoding::BASE64
    } else {
        &data_encoding::BASE64_NOPAD
    };
    let len = enc
        .decode_len(b.len())
        .map_err(|_| MigrationError::BadEncoding)?;
    let mut out = Zeroizing::new(vec![0u8; len]);
    let n = enc
        .decode_mut(b, &mut out)
        .map_err(|_| MigrationError::BadEncoding)?;
    out.truncate(n);
    Ok(SecretBytes::from_zeroizing(out))
}

/// Builds the protobuf bytes of a payload (test vectors and fuzz seeds only; never used on a
/// stored seed).
#[cfg(any(test, feature = "test-vectors"))]
pub mod encode {
    use prost::Message;

    /// One entry: `(secret, name, issuer, algorithm, digits, type, counter)` as raw enum numbers.
    pub type RawEntry<'a> = (&'a [u8], &'a str, &'a str, i32, i32, i32, i64);

    /// Encodes a `MigrationPayload` with the given batch numbers.
    pub fn payload(entries: &[RawEntry<'_>], batch: (i32, i32, i32)) -> Vec<u8> {
        super::PbMigrationPayload {
            otp_parameters: entries
                .iter()
                .map(|e| super::PbOtpParameters {
                    secret: e.0.to_vec(),
                    name: e.1.to_owned(),
                    issuer: e.2.to_owned(),
                    algorithm: e.3,
                    digits: e.4,
                    r#type: e.5,
                    counter: e.6,
                })
                .collect(),
            version: 1,
            batch_size: batch.0,
            batch_index: batch.1,
            batch_id: batch.2,
        }
        .encode_to_vec()
    }

    /// The `otpauth-migration://offline?data=…` URI of payload bytes.
    pub fn uri(payload: &[u8]) -> String {
        let b64 = data_encoding::BASE64.encode(payload);
        let mut q = String::new();
        for c in b64.chars() {
            match c {
                '+' => q.push_str("%2B"),
                '/' => q.push_str("%2F"),
                '=' => q.push_str("%3D"),
                c => q.push(c),
            }
        }
        format!("otpauth-migration://offline?data={q}")
    }
}

#[cfg(test)]
mod tests {
    use super::encode::{payload, uri};
    use super::*;

    const SEED: &[u8] = b"12345678901234567890";

    fn one(e: encode::RawEntry<'_>) -> MigrationEntry {
        let p = parse_migration_uri(&uri(&payload(&[e], (1, 0, 7)))).unwrap();
        p.entries.into_iter().next().unwrap()
    }

    #[test]
    fn maps_a_totp_entry() {
        let e = one((SEED, "Example:alice@example.com", "Example", 1, 1, 2, 0));
        assert_eq!(e.issuer.as_deref(), Some("Example"));
        assert_eq!(e.account.as_deref(), Some("alice@example.com"));
        let c = e.otp.unwrap();
        assert_eq!(
            c.kind,
            OtpKind::Totp {
                period: Period::DEFAULT
            }
        );
        assert_eq!(c.algorithm, OtpAlgorithm::Sha1);
        assert_eq!(c.digits.get(), 6);
        assert_eq!(c.secret.expose_secret(), SEED);
        // RFC 6238 SHA-1 vector at T = 59 (8 digits: 94287082).
        assert_eq!(c.code(59).expose_secret(), "287082");
    }

    #[test]
    fn issuer_from_name_prefix_and_hotp() {
        let e = one((SEED, "Svc: bob", "", 3, 2, 1, 5));
        assert_eq!(e.issuer.as_deref(), Some("Svc"));
        assert_eq!(e.account.as_deref(), Some("bob"));
        let c = e.otp.unwrap();
        assert_eq!(c.kind, OtpKind::Hotp { counter: 5 });
        assert_eq!(c.algorithm, OtpAlgorithm::Sha512);
        assert_eq!(c.digits.get(), 8);
    }

    #[test]
    fn refusals_per_entry() {
        let cases: [(encode::RawEntry<'_>, EntryRefusal); 8] = [
            ((SEED, "a", "", 4, 1, 2, 0), EntryRefusal::Md5),
            ((SEED, "a", "", 0, 1, 2, 0), EntryRefusal::UnknownAlgorithm),
            ((SEED, "a", "", 9, 1, 2, 0), EntryRefusal::UnknownAlgorithm),
            ((SEED, "a", "", 1, 0, 2, 0), EntryRefusal::UnknownDigits),
            ((SEED, "a", "", 1, 7, 2, 0), EntryRefusal::UnknownDigits),
            ((SEED, "a", "", 1, 1, 3, 0), EntryRefusal::UnknownType),
            ((b"short", "a", "", 1, 1, 2, 0), EntryRefusal::SecretLength),
            ((SEED, "a", "", 1, 1, 1, -1), EntryRefusal::BadCounter),
        ];
        for (e, want) in cases {
            assert_eq!(one(e).otp.unwrap_err(), want);
        }
        // One bad entry doesn't refuse its neighbours.
        let p = parse_migration_payload(&payload(
            &[(SEED, "a", "", 4, 1, 2, 0), (SEED, "b", "", 1, 1, 2, 0)],
            (1, 0, 1),
        ))
        .unwrap();
        assert!(p.entries[0].otp.is_err());
        assert!(p.entries[1].otp.is_ok());
    }

    #[test]
    fn payload_errors() {
        let good = payload(&[(SEED, "a", "", 1, 1, 2, 0)], (1, 0, 1));
        // Truncated.
        assert_eq!(
            parse_migration_payload(&good[..good.len() - 3]).unwrap_err(),
            MigrationError::BadPayload
        );
        // An over-long varint (11 continuation bytes) as field 2.
        let mut bad = vec![0x10];
        bad.extend([0xff; 11]);
        assert_eq!(
            parse_migration_payload(&bad).unwrap_err(),
            MigrationError::BadPayload
        );
        assert_eq!(
            parse_migration_uri("otpauth://totp/x?secret=A").unwrap_err(),
            MigrationError::Malformed
        );
        assert_eq!(
            parse_migration_uri("otpauth-migration://offline?data=%zz").unwrap_err(),
            MigrationError::BadEncoding
        );
        assert_eq!(
            parse_migration_uri("otpauth-migration://offline?data=!!!").unwrap_err(),
            MigrationError::BadEncoding
        );
        assert_eq!(
            parse_migration_payload(&payload(&[], (2, 2, 1))).unwrap_err(),
            MigrationError::BadBatch
        );
        // Unpadded Base64 with a raw `+` / `/` is read too.
        let raw = format!(
            "OTPAUTH-MIGRATION://offline?data={}",
            data_encoding::BASE64_NOPAD.encode(&good)
        );
        assert_eq!(parse_migration_uri(&raw).unwrap().entries.len(), 1);
    }
}
