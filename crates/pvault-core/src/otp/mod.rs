//! One-time passwords: HOTP (RFC 4226) and TOTP (RFC 6238) over HMAC-SHA-1/SHA-256/SHA-512, and
//! `otpauth://` Key URI parsing (data-model.md §2 `Otp`, PLAN §4 "OTP", rotation-agent.md §1.3).
//!
//! - [`OtpSecret`]: the shared seed, a secret type (zeroized, redacted `Debug`).
//! - [`hotp`] / [`totp`]: code generation. Time is always a parameter (Unix seconds); the core never
//!   reads a clock.
//! - [`OtpConfig`] + [`parse_otpauth_uri`]: the parsed form of an `otpauth://` URI, with the same
//!   fields as data-model's `Otp` record.
//! - [`parse_base32_secret`]: a seed typed or pasted by hand.
//! - [`migration`]: `otpauth-migration://` export payloads (data-model.md §21.4).
//! - [`OtpConfig::to_model`] (and the crate-internal `from_model`): between the stored `Otp` and
//!   this form;
//!   [`hotp_step`]: the HOTP counter step (audit C6).
//!
//! No API here returns a stored seed in a showable form: codes only (D111 AP-D1, D112, TM-R61).
//! `OtpSecret::to_base32` exists for this module's tests only.
//!
//! Codes come back as [`SecretString`]: a code is a live credential for up to one period.
//!
//! Validation (imports keep a value that doesn't parse as "unparsed OTP", rotation-agent.md §1.3, so
//! strictness loses nothing):
//!
//! - The fields that change the codes (`secret`, `algorithm`, `digits`, `period`, `counter`, the type)
//!   are strict: a bad or duplicated value is an error, never a silent default.
//! - `digits` must be 6, 7 or 8 (data-model `Otp.digits`); `period` 1..=[`MAX_PERIOD`] s.
//! - The decoded seed must be [`MIN_SECRET_LEN`]..=[`MAX_SECRET_LEN`] bytes.
//! - `encoder=` (Steam's 5-character alphabet) is refused: we would show wrong codes.
//! - Display fields (`issuer`, the label) are lenient: an issuer prefix that differs from the
//!   `issuer=` parameter is not an error; the parameter wins (Key URI format: "should be equal").
//! - Unknown parameters (`image`, `color`, …) are ignored.

mod base32;
pub mod migration;
mod uri;

pub use base32::parse_base32_secret;
pub use uri::{OtpUriError, parse_otpauth_uri};

use hmac::{Hmac, KeyInit, Mac};
use zeroize::Zeroizing;

use crate::secret::{SecretBytes, SecretString};

/// Smallest accepted seed, in bytes (80 bits, the shortest seed in common use; RFC 4226 §4 asks for
/// 128 and recommends 160, but refusing 80-bit seeds would refuse real sites' enrolments).
pub const MIN_SECRET_LEN: usize = 10;
/// Largest accepted seed, in bytes (a sanity bound; RFC 6238's SHA-512 vectors use 64).
pub const MAX_SECRET_LEN: usize = 256;
/// Default TOTP period in seconds (RFC 6238 §4.1, Key URI format).
pub const DEFAULT_PERIOD: u32 = 30;
/// Largest accepted TOTP period in seconds.
pub const MAX_PERIOD: u32 = 3600;

/// Errors from seed handling and parameter validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OtpError {
    /// The seed is shorter than [`MIN_SECRET_LEN`] or longer than [`MAX_SECRET_LEN`] bytes.
    #[error("OTP secret must be {MIN_SECRET_LEN}..={MAX_SECRET_LEN} bytes")]
    SecretLength,
    /// The seed is not valid Base32 (RFC 4648 §6).
    #[error("OTP secret is not valid Base32")]
    BadBase32,
    /// Digits other than 6, 7 or 8.
    #[error("OTP digits must be 6, 7 or 8")]
    BadDigits,
    /// A TOTP period of 0 or above [`MAX_PERIOD`].
    #[error("TOTP period must be 1..={MAX_PERIOD} seconds")]
    BadPeriod,
}

impl OtpError {
    /// Stable error code, as used in the test vectors.
    pub fn code(&self) -> &'static str {
        match self {
            Self::SecretLength => "secret_length",
            Self::BadBase32 => "bad_base32",
            Self::BadDigits => "bad_digits",
            Self::BadPeriod => "bad_period",
        }
    }
}

/// The HMAC hash of an OTP (RFC 6238 §1.2: SHA-1, SHA-256, SHA-512).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OtpAlgorithm {
    /// HMAC-SHA-1, the default.
    #[default]
    Sha1,
    /// HMAC-SHA-256.
    Sha256,
    /// HMAC-SHA-512.
    Sha512,
}

impl OtpAlgorithm {
    /// The data-model name: `"sha1"`, `"sha256"`, `"sha512"`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
            Self::Sha512 => "sha512",
        }
    }

    /// Parses a name, ASCII case-insensitively (`SHA1` in URIs, `sha1` in the data model).
    pub fn from_name(name: &str) -> Option<Self> {
        if name.eq_ignore_ascii_case("sha1") {
            Some(Self::Sha1)
        } else if name.eq_ignore_ascii_case("sha256") {
            Some(Self::Sha256)
        } else if name.eq_ignore_ascii_case("sha512") {
            Some(Self::Sha512)
        } else {
            None
        }
    }
}

/// Number of code digits: 6, 7 or 8 (data-model `Otp.digits`; RFC 4226 §5.3 requires at least 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Digits(u8);

impl Digits {
    /// Six digits, the default.
    pub const SIX: Self = Self(6);
    /// Eight digits (RFC 6238 Appendix B).
    pub const EIGHT: Self = Self(8);

    /// Validates 6, 7 or 8.
    pub fn new(n: u8) -> Result<Self, OtpError> {
        match n {
            6..=8 => Ok(Self(n)),
            _ => Err(OtpError::BadDigits),
        }
    }

    /// The number of digits.
    pub fn get(self) -> u8 {
        self.0
    }
}

impl Default for Digits {
    fn default() -> Self {
        Self::SIX
    }
}

/// A validated TOTP period in seconds (1..=[`MAX_PERIOD`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Period(u32);

impl Period {
    /// 30 seconds, the default.
    pub const DEFAULT: Self = Self(DEFAULT_PERIOD);

    /// Validates 1..=[`MAX_PERIOD`].
    pub fn new(seconds: u32) -> Result<Self, OtpError> {
        match seconds {
            1..=MAX_PERIOD => Ok(Self(seconds)),
            _ => Err(OtpError::BadPeriod),
        }
    }

    /// The period in seconds.
    pub fn get(self) -> u32 {
        self.0
    }
}

impl Default for Period {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// An OTP seed (the HMAC key K of RFC 4226), [`MIN_SECRET_LEN`]..=[`MAX_SECRET_LEN`] bytes. Zeroized on
/// drop; `Debug` prints nothing of it; equality is constant-time.
#[derive(Debug, PartialEq, Eq)]
pub struct OtpSecret(SecretBytes);

impl OtpSecret {
    /// Wraps decoded seed bytes, checking the length.
    pub fn from_bytes(bytes: SecretBytes) -> Result<Self, OtpError> {
        if (MIN_SECRET_LEN..=MAX_SECRET_LEN).contains(&bytes.len()) {
            Ok(Self(bytes))
        } else {
            Err(OtpError::SecretLength)
        }
    }

    /// Read access to the seed bytes (data-model `Otp.secret` stores these, not the Base32 text).
    pub fn expose_secret(&self) -> &[u8] {
        self.0.expose_secret()
    }

    /// Length in bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Always false: a seed is never empty (kept for the `len`/`is_empty` pair).
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The seed as unpadded upper-case Base32 (tests only: no client shows a seed, D112).
    #[cfg(test)]
    pub(crate) fn to_base32(&self) -> SecretString {
        let enc = data_encoding::BASE32_NOPAD;
        let mut buf = Zeroizing::new(vec![0u8; enc.encode_len(self.len())]);
        enc.encode_mut(self.expose_secret(), &mut buf);
        // Base32 output is ASCII, so this never falls back.
        let s = core::str::from_utf8(&buf).unwrap_or_default();
        SecretString::from_str_copy(s)
    }

    /// An explicit copy.
    pub fn clone_secret(&self) -> Self {
        Self(self.0.clone_secret())
    }
}

/// HOTP or TOTP, with the moving factor's parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OtpKind {
    /// Time-based (RFC 6238).
    Totp {
        /// Time step X in seconds.
        period: Period,
    },
    /// Counter-based (RFC 4226).
    Hotp {
        /// The next counter value C to use.
        counter: u64,
    },
}

impl OtpKind {
    /// `"totp"` or `"hotp"` (data-model `Otp.kind`, overview `otp_kind`).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Totp { .. } => "totp",
            Self::Hotp { .. } => "hotp",
        }
    }
}

/// A complete OTP configuration: what data-model.md §2 stores as `Otp`.
#[derive(Debug, PartialEq, Eq)]
pub struct OtpConfig {
    /// TOTP or HOTP, with period or counter.
    pub kind: OtpKind,
    /// The seed.
    pub secret: OtpSecret,
    /// The HMAC hash.
    pub algorithm: OtpAlgorithm,
    /// Code length.
    pub digits: Digits,
    /// The service name (`issuer=` parameter, else the label's prefix).
    pub issuer: Option<String>,
    /// The account name (the label without its `Issuer:` prefix).
    pub label: Option<String>,
}

impl OtpConfig {
    /// The TOTP code at `unix_time` (seconds since 1970-01-01 UTC), or the HOTP code for the stored
    /// counter (`unix_time` is then unused; the caller increments and saves the counter after use).
    pub fn code(&self, unix_time: u64) -> SecretString {
        match self.kind {
            OtpKind::Totp { period } => {
                totp(&self.secret, self.algorithm, self.digits, period, unix_time)
            }
            OtpKind::Hotp { counter } => hotp(&self.secret, self.algorithm, self.digits, counter),
        }
    }
}

impl OtpConfig {
    /// The configuration of a stored `Otp` (data-model.md §2.4), or `None` when it can't make a code
    /// (unknown kind or algorithm, digits other than 6–8, period 0 or above [`MAX_PERIOD`], a seed of
    /// the wrong length, HOTP without a counter).
    pub(crate) fn from_model(otp: &crate::model::Otp) -> Option<Self> {
        use crate::model::{OtpAlg, OtpKind as Kind};
        if !otp.is_usable() {
            return None;
        }
        let kind = match otp.kind {
            Kind::Totp => OtpKind::Totp {
                period: Period::new(u32::try_from(otp.period_or_default()).ok()?).ok()?,
            },
            Kind::Hotp => OtpKind::Hotp {
                counter: otp.counter?,
            },
            Kind::Unknown(_) => return None,
        };
        Some(Self {
            kind,
            secret: OtpSecret::from_bytes(otp.secret.clone_secret()).ok()?,
            algorithm: match otp.alg {
                OtpAlg::Sha1 => OtpAlgorithm::Sha1,
                OtpAlg::Sha256 => OtpAlgorithm::Sha256,
                OtpAlg::Sha512 => OtpAlgorithm::Sha512,
                OtpAlg::Unknown(_) => return None,
            },
            digits: Digits::new(u8::try_from(otp.digits).ok()?).ok()?,
            issuer: otp.issuer.clone(),
            label: otp.label.clone(),
        })
    }

    /// The stored form (data-model.md §2.4): TOTP with its period, HOTP with its counter.
    pub fn to_model(&self) -> crate::model::Otp {
        use crate::model::{Extra, OtpAlg, OtpKind as Kind};
        let (kind, period, counter) = match self.kind {
            OtpKind::Totp { period } => (Kind::Totp, Some(u64::from(period.get())), None),
            OtpKind::Hotp { counter } => (Kind::Hotp, None, Some(counter)),
        };
        crate::model::Otp {
            kind,
            secret: SecretBytes::from_slice(self.secret.expose_secret()),
            alg: match self.algorithm {
                OtpAlgorithm::Sha1 => OtpAlg::Sha1,
                OtpAlgorithm::Sha256 => OtpAlg::Sha256,
                OtpAlgorithm::Sha512 => OtpAlg::Sha512,
            },
            digits: u64::from(self.digits.get()),
            period,
            counter,
            issuer: self.issuer.clone(),
            label: self.label.clone(),
            extra: Extra::default(),
        }
    }
}

/// Why [`hotp_step`] can't step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HotpStepError {
    /// The `Otp` isn't a usable HOTP (TOTP, unknown values, no counter).
    #[error("not a usable HOTP")]
    NotHotp,
    /// The counter is at `u64::MAX`.
    #[error("the HOTP counter is exhausted")]
    CounterExhausted,
    /// The login is sensitive (D24): the caller must pass a fresh re-auth.
    #[error("re-authentication required")]
    ReauthRequired,
}

impl HotpStepError {
    /// Stable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotHotp => "not_hotp",
            Self::CounterExhausted => "hotp_counter_exhausted",
            Self::ReauthRequired => "reauth_required",
        }
    }
}

/// The HOTP counter step of audit C6 (data-model §21.5): the stored `counter` is the **next** counter
/// to use (`otpauth://` `counter=`). Increments it and returns the counter whose code the caller may
/// show **once this write is committed** ([`hotp_code`]). After a concurrent change (the merge keeps
/// the higher counter, api §5.5) the caller steps again from the committed item: `max` + 1.
pub fn hotp_step(otp: &mut crate::model::Otp) -> Result<u64, HotpStepError> {
    if OtpConfig::from_model(otp).is_none_or(|c| !matches!(c.kind, OtpKind::Hotp { .. })) {
        return Err(HotpStepError::NotHotp);
    }
    let current = otp.counter.ok_or(HotpStepError::NotHotp)?;
    otp.counter = Some(
        current
            .checked_add(1)
            .ok_or(HotpStepError::CounterExhausted)?,
    );
    Ok(current)
}

/// The HOTP code for `counter` of a stored `Otp` (the value [`hotp_step`] returned, after its write
/// was committed). `None` for an `Otp` that isn't a usable HOTP.
pub fn hotp_code(otp: &crate::model::Otp, counter: u64) -> Option<SecretString> {
    let c = OtpConfig::from_model(otp)?;
    matches!(c.kind, OtpKind::Hotp { .. }).then(|| hotp(&c.secret, c.algorithm, c.digits, counter))
}

/// HOTP(K, C) per RFC 4226 §5.3: HMAC over the 8-byte big-endian counter, dynamic truncation,
/// modulo 10^digits, zero-padded on the left.
pub fn hotp(
    secret: &OtpSecret,
    algorithm: OtpAlgorithm,
    digits: Digits,
    counter: u64,
) -> SecretString {
    let msg = counter.to_be_bytes();
    let value = Zeroizing::new(match algorithm {
        OtpAlgorithm::Sha1 => truncate::<Hmac<sha1::Sha1>>(secret, &msg),
        OtpAlgorithm::Sha256 => truncate::<Hmac<sha2::Sha256>>(secret, &msg),
        OtpAlgorithm::Sha512 => truncate::<Hmac<sha2::Sha512>>(secret, &msg),
    });
    let modulus = 10u32.pow(u32::from(digits.get()));
    let code = Zeroizing::new(*value % modulus);
    let width = usize::from(digits.get());
    SecretString::from_string(format!("{:0width$}", *code))
}

/// TOTP per RFC 6238 §4: HOTP with C = floor(unix_time / period) (T0 = 0).
pub fn totp(
    secret: &OtpSecret,
    algorithm: OtpAlgorithm,
    digits: Digits,
    period: Period,
    unix_time: u64,
) -> SecretString {
    hotp(secret, algorithm, digits, totp_counter(period, unix_time))
}

/// The TOTP time-step counter T = floor(unix_time / period) (RFC 6238 §4.2, T0 = 0).
pub fn totp_counter(period: Period, unix_time: u64) -> u64 {
    unix_time / u64::from(period.get())
}

/// Seconds until the TOTP code at `unix_time` changes (1..=period).
pub fn totp_seconds_remaining(period: Period, unix_time: u64) -> u32 {
    let p = u64::from(period.get());
    // p - (t mod p) is in 1..=p, and p fits in u32.
    u32::try_from(p - unix_time % p).unwrap_or(period.get())
}

/// HMAC, then RFC 4226 §5.3 dynamic truncation to a 31-bit value.
fn truncate<M: Mac + KeyInit>(secret: &OtpSecret, msg: &[u8]) -> u32 {
    let Ok(mut mac) = <M as KeyInit>::new_from_slice(secret.expose_secret()) else {
        unreachable!("HMAC accepts keys of any length")
    };
    mac.update(msg);
    let out = Zeroizing::new(mac.finalize().into_bytes().to_vec());
    // The last byte's low 4 bits pick a 4-byte window (offset ≤ 15, output ≥ 20 bytes); the top bit
    // is masked off.
    let offset = usize::from(out[out.len() - 1] & 0x0f);
    let word = [
        out[offset],
        out[offset + 1],
        out[offset + 2],
        out[offset + 3],
    ];
    u32::from_be_bytes(word) & 0x7fff_ffff
}

#[cfg(test)]
mod tests {
    #[test]
    fn hotp_step_writes_before_the_code() {
        use crate::model::{Extra, Otp, OtpAlg, OtpKind as Kind};
        let mut otp = Otp {
            kind: Kind::Hotp,
            secret: SecretBytes::from_slice(b"12345678901234567890"),
            alg: OtpAlg::Sha1,
            digits: 6,
            period: None,
            counter: Some(0),
            issuer: None,
            label: None,
            extra: Extra::default(),
        };
        // RFC 4226 Appendix D: counters 0 and 1.
        let c = hotp_step(&mut otp).unwrap();
        assert_eq!((c, otp.counter), (0, Some(1)));
        assert_eq!(hotp_code(&otp, c).unwrap().expose_secret(), "755224");
        let c = hotp_step(&mut otp).unwrap();
        assert_eq!(hotp_code(&otp, c).unwrap().expose_secret(), "287082");
        otp.counter = Some(u64::MAX);
        assert_eq!(hotp_step(&mut otp), Err(HotpStepError::CounterExhausted));
        otp.counter = None;
        assert_eq!(hotp_step(&mut otp), Err(HotpStepError::NotHotp));
        otp.kind = Kind::Totp;
        otp.counter = Some(1);
        assert_eq!(hotp_step(&mut otp), Err(HotpStepError::NotHotp));
        assert!(hotp_code(&otp, 1).is_none());
        // TOTP round-trips through the model form.
        let cfg = OtpConfig::from_model(&otp).unwrap();
        assert_eq!(
            cfg.to_model(),
            Otp {
                counter: None,
                period: Some(30),
                ..otp
            }
        );
    }

    use super::*;

    fn secret(bytes: &[u8]) -> OtpSecret {
        OtpSecret::from_bytes(SecretBytes::from_slice(bytes)).unwrap()
    }

    #[test]
    fn rfc4226_first_value() {
        // RFC 4226 Appendix D, count 0.
        let s = secret(b"12345678901234567890");
        assert_eq!(
            hotp(&s, OtpAlgorithm::Sha1, Digits::SIX, 0).expose_secret(),
            "755224"
        );
    }

    #[test]
    fn seven_and_eight_digits() {
        // RFC 4226 Appendix D truncated decimals: count 7 = 82162583, count 3 = 1726969429.
        let s = secret(b"12345678901234567890");
        let d7 = Digits::new(7).unwrap();
        assert_eq!(
            hotp(&s, OtpAlgorithm::Sha1, d7, 7).expose_secret(),
            "2162583"
        );
        assert_eq!(
            hotp(&s, OtpAlgorithm::Sha1, Digits::EIGHT, 7).expose_secret(),
            "82162583"
        );
        assert_eq!(
            hotp(&s, OtpAlgorithm::Sha1, Digits::EIGHT, 3).expose_secret(),
            "26969429"
        );
    }

    #[test]
    fn period_and_digit_bounds() {
        assert_eq!(Digits::new(5), Err(OtpError::BadDigits));
        assert_eq!(Digits::new(9), Err(OtpError::BadDigits));
        assert_eq!(Period::new(0), Err(OtpError::BadPeriod));
        assert_eq!(Period::new(MAX_PERIOD + 1), Err(OtpError::BadPeriod));
        assert!(Period::new(MAX_PERIOD).is_ok());
    }

    #[test]
    fn counter_and_remaining() {
        let p = Period::new(30).unwrap();
        assert_eq!(totp_counter(p, 59), 1);
        assert_eq!(totp_counter(p, 20_000_000_000), 0x27BC_86AA);
        assert_eq!(totp_seconds_remaining(p, 0), 30);
        assert_eq!(totp_seconds_remaining(p, 59), 1);
        assert_eq!(totp_seconds_remaining(p, 60), 30);
    }

    #[test]
    fn secret_length_bounds() {
        assert_eq!(
            OtpSecret::from_bytes(SecretBytes::from_slice(&[1; MIN_SECRET_LEN - 1])),
            Err(OtpError::SecretLength)
        );
        assert_eq!(
            OtpSecret::from_bytes(SecretBytes::from_slice(&[1; MAX_SECRET_LEN + 1])),
            Err(OtpError::SecretLength)
        );
        assert!(OtpSecret::from_bytes(SecretBytes::from_slice(&[1; MIN_SECRET_LEN])).is_ok());
    }

    #[test]
    fn base32_round_trip_and_redacted_debug() {
        let s = secret(b"12345678901234567890");
        assert_eq!(
            s.to_base32().expose_secret(),
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        );
        let dbg = format!("{s:?}");
        assert!(dbg.contains("REDACTED") && !dbg.contains("GEZ"), "{dbg}");
        let back = parse_base32_secret("gezd gnbv gy3t qojq gezd gnbv gy3t qojq").unwrap();
        assert_eq!(back, s);
    }

    #[test]
    fn algorithm_names() {
        for a in [
            OtpAlgorithm::Sha1,
            OtpAlgorithm::Sha256,
            OtpAlgorithm::Sha512,
        ] {
            assert_eq!(OtpAlgorithm::from_name(a.as_str()), Some(a));
            assert_eq!(
                OtpAlgorithm::from_name(&a.as_str().to_ascii_uppercase()),
                Some(a)
            );
        }
        assert_eq!(OtpAlgorithm::from_name("SHA-1"), None);
        assert_eq!(OtpAlgorithm::from_name("md5"), None);
    }
}
