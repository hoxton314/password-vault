//! `otpauth://` Key URI parsing (Google Authenticator "Key Uri Format", the de-facto standard that
//! rotation-agent.md §1.3 and PLAN §4 refer to).
//!
//! ```text
//! otpauth://TYPE/LABEL?secret=BASE32[&issuer=…][&algorithm=SHA1|SHA256|SHA512][&digits=6|7|8]
//!                      [&period=30 (totp)][&counter=N (hotp, required)]
//! LABEL = [issuer ":" [spaces]] account      (percent-encoded)
//! ```
//!
//! The scheme and TYPE are ASCII case-insensitive, parameter names too. A fragment, a duplicated
//! known parameter, a malformed `%`-escape or text that isn't UTF-8 after decoding are errors. In the
//! query, `+` decodes to a space (form encoding, which many generators use); in the label it stays
//! `+`. See the module docs of [`crate::otp`] for which fields are strict.

use zeroize::Zeroizing;

use super::base32::decode_strict;
use super::{Digits, OtpAlgorithm, OtpConfig, OtpError, OtpKind, Period};

/// Longest URI accepted, in bytes (a sanity bound for QR payloads and CSV cells).
const MAX_URI_LEN: usize = 4096;

/// Why an `otpauth://` URI was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OtpUriError {
    /// Not an `otpauth://` URI, or its structure is broken (no type/label separator, a fragment,
    /// a parameter without `=`, longer than 4096 bytes).
    #[error("not a well-formed otpauth:// URI")]
    Malformed,
    /// A malformed `%`-escape, or decoded text that isn't UTF-8.
    #[error("bad percent-encoding in otpauth:// URI")]
    BadEncoding,
    /// TYPE is neither `totp` nor `hotp`.
    #[error("unknown OTP type")]
    UnknownType,
    /// A parameter that changes the codes appears twice.
    #[error("duplicate parameter in otpauth:// URI")]
    DuplicateParameter,
    /// No `secret=` parameter.
    #[error("otpauth:// URI has no secret")]
    MissingSecret,
    /// HOTP without `counter=`.
    #[error("HOTP URI has no counter")]
    MissingCounter,
    /// `algorithm=` other than SHA1, SHA256, SHA512.
    #[error("unsupported OTP algorithm")]
    BadAlgorithm,
    /// `counter=` is not a decimal u64.
    #[error("bad HOTP counter")]
    BadCounter,
    /// `encoder=` (e.g. Steam Guard's alphabet) is not supported.
    #[error("unsupported OTP encoder")]
    UnsupportedEncoder,
    /// A seed, digits or period problem.
    #[error(transparent)]
    Otp(#[from] OtpError),
}

impl OtpUriError {
    /// Stable error code, as used in the test vectors.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::BadEncoding => "bad_encoding",
            Self::UnknownType => "unknown_type",
            Self::DuplicateParameter => "duplicate_parameter",
            Self::MissingSecret => "missing_secret",
            Self::MissingCounter => "missing_counter",
            Self::BadAlgorithm => "bad_algorithm",
            Self::BadCounter => "bad_counter",
            Self::UnsupportedEncoder => "unsupported_encoder",
            Self::Otp(e) => e.code(),
        }
    }
}

/// Parses an `otpauth://totp/…` or `otpauth://hotp/…` URI into an [`OtpConfig`].
///
/// Defaults when a parameter is absent: SHA-1, 6 digits, period 30 s.
pub fn parse_otpauth_uri(uri: &str) -> Result<OtpConfig, OtpUriError> {
    const SCHEME: &str = "otpauth://";
    if uri.len() > MAX_URI_LEN || uri.contains('#') {
        return Err(OtpUriError::Malformed);
    }
    let prefix = uri.get(..SCHEME.len()).ok_or(OtpUriError::Malformed)?;
    if !prefix.eq_ignore_ascii_case(SCHEME) {
        return Err(OtpUriError::Malformed);
    }
    let rest = &uri[SCHEME.len()..];
    let (otp_type, rest) = rest.split_once('/').ok_or(OtpUriError::Malformed)?;
    let (label_raw, query) = rest.split_once('?').unwrap_or((rest, ""));

    let is_totp = if otp_type.eq_ignore_ascii_case("totp") {
        true
    } else if otp_type.eq_ignore_ascii_case("hotp") {
        false
    } else {
        return Err(OtpUriError::UnknownType);
    };

    let label = percent_decode(label_raw, false)?;

    let mut secret: Option<Zeroizing<String>> = None;
    let mut issuer: Option<String> = None;
    let mut algorithm: Option<String> = None;
    let mut digits: Option<String> = None;
    let mut period: Option<String> = None;
    let mut counter: Option<String> = None;
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (key, value) = pair.split_once('=').ok_or(OtpUriError::Malformed)?;
        let key = key.to_ascii_lowercase();
        let slot = match key.as_str() {
            "secret" => {
                // Decoded straight into a zeroizing buffer.
                if secret.is_some() {
                    return Err(OtpUriError::DuplicateParameter);
                }
                secret = Some(Zeroizing::new(percent_decode(value, true)?));
                continue;
            }
            "issuer" => &mut issuer,
            "algorithm" => &mut algorithm,
            "digits" => &mut digits,
            "period" => &mut period,
            "counter" => &mut counter,
            "encoder" => return Err(OtpUriError::UnsupportedEncoder),
            _ => continue,
        };
        if slot.is_some() {
            return Err(OtpUriError::DuplicateParameter);
        }
        *slot = Some(percent_decode(value, true)?);
    }

    let secret = secret.ok_or(OtpUriError::MissingSecret)?;
    let secret = decode_strict(secret.as_bytes())?;

    let algorithm = match algorithm {
        None => OtpAlgorithm::Sha1,
        Some(a) => OtpAlgorithm::from_name(&a).ok_or(OtpUriError::BadAlgorithm)?,
    };
    let digits = match digits {
        None => Digits::SIX,
        Some(d) => Digits::new(
            parse_decimal(&d)
                .and_then(|n| u8::try_from(n).ok())
                .ok_or(OtpError::BadDigits)?,
        )?,
    };
    let kind = if is_totp {
        let period = match period {
            None => Period::DEFAULT,
            Some(p) => Period::new(
                parse_decimal(&p)
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or(OtpError::BadPeriod)?,
            )?,
        };
        OtpKind::Totp { period }
    } else {
        let counter = counter.ok_or(OtpUriError::MissingCounter)?;
        OtpKind::Hotp {
            counter: parse_decimal(&counter).ok_or(OtpUriError::BadCounter)?,
        }
    };

    // Label: "Issuer:account" or "account"; spaces may follow the colon.
    let (label_issuer, account) = match label.split_once(':') {
        Some((i, a)) => (non_empty(i.trim()), non_empty(a.trim_start())),
        None => (None, non_empty(&label)),
    };
    let issuer = issuer.and_then(|i| non_empty(&i)).or(label_issuer);

    Ok(OtpConfig {
        kind,
        secret,
        algorithm,
        digits,
        issuer,
        label: account,
    })
}

fn non_empty(s: &str) -> Option<String> {
    (!s.is_empty()).then(|| s.to_owned())
}

/// A plain unsigned decimal (ASCII digits only, no sign, at most 20 digits) that fits a u64.
fn parse_decimal(s: &str) -> Option<u64> {
    if s.is_empty() || s.len() > 20 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// Strict percent-decoding to UTF-8. `plus_is_space`: form encoding (query values).
fn percent_decode(s: &str, plus_is_space: bool) -> Result<String, OtpUriError> {
    let bytes = s.as_bytes();
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let hex = bytes.get(i + 1..i + 3).ok_or(OtpUriError::BadEncoding)?;
                let hi = hex_val(hex[0]).ok_or(OtpUriError::BadEncoding)?;
                let lo = hex_val(hex[1]).ok_or(OtpUriError::BadEncoding)?;
                out.push(hi << 4 | lo);
                i += 3;
            }
            b'+' if plus_is_space => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    let text = core::str::from_utf8(&out).map_err(|_| OtpUriError::BadEncoding)?;
    Ok(text.to_owned())
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    fn err(uri: &str) -> &'static str {
        parse_otpauth_uri(uri).unwrap_err().code()
    }

    #[test]
    fn minimal_totp_takes_defaults() {
        let c = parse_otpauth_uri(&format!("otpauth://totp/alice?secret={S}")).unwrap();
        assert_eq!(
            c.kind,
            OtpKind::Totp {
                period: Period::DEFAULT
            }
        );
        assert_eq!(c.algorithm, OtpAlgorithm::Sha1);
        assert_eq!(c.digits, Digits::SIX);
        assert_eq!(c.issuer, None);
        assert_eq!(c.label.as_deref(), Some("alice"));
        assert_eq!(c.secret.expose_secret(), b"12345678901234567890");
    }

    #[test]
    fn label_and_issuer() {
        let c = parse_otpauth_uri(&format!(
            "OTPAUTH://TOTP/Example%20Co:%20%20alice%40example.test?SECRET={S}&issuer=Example+Co"
        ))
        .unwrap();
        assert_eq!(c.issuer.as_deref(), Some("Example Co"));
        assert_eq!(c.label.as_deref(), Some("alice@example.test"));
        // The parameter wins over a different label prefix.
        let c =
            parse_otpauth_uri(&format!("otpauth://totp/Old:bob?secret={S}&issuer=New")).unwrap();
        assert_eq!(c.issuer.as_deref(), Some("New"));
        // '+' in the label is literal.
        let c = parse_otpauth_uri(&format!("otpauth://totp/a+b?secret={S}")).unwrap();
        assert_eq!(c.label.as_deref(), Some("a+b"));
    }

    #[test]
    fn hotp_needs_a_counter() {
        assert_eq!(
            err(&format!("otpauth://hotp/x?secret={S}")),
            "missing_counter"
        );
        assert_eq!(
            err(&format!("otpauth://hotp/x?secret={S}&counter=-1")),
            "bad_counter"
        );
        assert_eq!(
            err(&format!(
                "otpauth://hotp/x?secret={S}&counter=18446744073709551616"
            )),
            "bad_counter"
        );
        let c = parse_otpauth_uri(&format!(
            "otpauth://hotp/x?secret={S}&counter=18446744073709551615"
        ))
        .unwrap();
        assert_eq!(c.kind, OtpKind::Hotp { counter: u64::MAX });
    }

    #[test]
    fn strict_fields() {
        assert_eq!(err("https://totp/x?secret=GEZDGNBVGY3TQOJQ"), "malformed");
        assert_eq!(err("otpauth://totp"), "malformed");
        assert_eq!(
            err(&format!("otpauth://totp/x?secret={S}#frag")),
            "malformed"
        );
        assert_eq!(
            err(&format!("otpauth://totp/x?secret={S}&digits")),
            "malformed"
        );
        assert_eq!(err(&format!("otpauth://motp/x?secret={S}")), "unknown_type");
        assert_eq!(err("otpauth://totp/x?issuer=a"), "missing_secret");
        assert_eq!(
            err(&format!("otpauth://totp/x?secret={S}&secret={S}")),
            "duplicate_parameter"
        );
        assert_eq!(
            err(&format!("otpauth://totp/x?secret={S}&Digits=6&digits=6")),
            "duplicate_parameter"
        );
        assert_eq!(
            err(&format!("otpauth://totp/x?secret={S}&algorithm=MD5")),
            "bad_algorithm"
        );
        assert_eq!(
            err(&format!("otpauth://totp/x?secret={S}&digits=5")),
            "bad_digits"
        );
        assert_eq!(
            err(&format!("otpauth://totp/x?secret={S}&digits=+6")),
            "bad_digits"
        );
        assert_eq!(
            err(&format!("otpauth://totp/x?secret={S}&period=0")),
            "bad_period"
        );
        assert_eq!(
            err(&format!("otpauth://totp/x?secret={S}&encoder=steam")),
            "unsupported_encoder"
        );
        assert_eq!(
            err("otpauth://totp/x?secret=GEZDGNBVGY3TQOJ1"),
            "bad_base32"
        );
        assert_eq!(err("otpauth://totp/x?secret=GEZDGNBV"), "secret_length");
        assert_eq!(
            err(&format!("otpauth://totp/%zz?secret={S}")),
            "bad_encoding"
        );
        assert_eq!(
            err(&format!("otpauth://totp/%ff?secret={S}")),
            "bad_encoding"
        );
    }

    #[test]
    fn unknown_parameters_are_ignored() {
        let c = parse_otpauth_uri(&format!(
            "otpauth://totp/x?secret={S}&image=https%3A%2F%2Fexample.test%2Fa.png&&color=red"
        ))
        .unwrap();
        assert_eq!(c.label.as_deref(), Some("x"));
    }
}
