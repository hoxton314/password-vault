//! Base32 seeds (RFC 4648 §6), as found in `otpauth://` URIs and typed by hand.
//!
//! Rules: the RFC 4648 alphabet, ASCII case-insensitive; padding optional, but if present it must be
//! the exact RFC 4648 padding for the length; a length that can't be Base32 (1, 3 or 6 symbols mod 8)
//! is refused. Non-zero trailing bits in the last symbol are ignored, as every authenticator does:
//! many sites issue a random string of Base32 symbols rather than an encoding of random bytes, and the
//! codes depend only on the decoded bytes.

use zeroize::Zeroizing;

use super::{MAX_SECRET_LEN, OtpError, OtpSecret};
use crate::secret::SecretBytes;

/// Parses a seed typed or pasted by hand: Base32 (RFC 4648 §6), case-insensitive, with any ASCII
/// spaces, tabs, newlines and hyphens (the grouping sites show, `ABCD EFGH …`) removed first.
pub fn parse_base32_secret(input: &str) -> Result<OtpSecret, OtpError> {
    let cleaned: Zeroizing<Vec<u8>> = Zeroizing::new(
        input
            .bytes()
            .filter(|b| !b.is_ascii_whitespace() && *b != b'-')
            .collect(),
    );
    decode_strict(&cleaned)
}

/// Strict Base32 decoding of a seed (no separators of any kind).
pub(crate) fn decode_strict(input: &[u8]) -> Result<OtpSecret, OtpError> {
    // Longest Base32 text for MAX_SECRET_LEN bytes, padded.
    let max_text = MAX_SECRET_LEN.div_ceil(5) * 8;
    if input.len() > max_text {
        return Err(OtpError::SecretLength);
    }
    let pad = input.iter().rev().take_while(|&&b| b == b'=').count();
    let body = &input[..input.len() - pad];
    if pad > 0 {
        let expected_pad = match body.len() % 8 {
            2 => 6,
            4 => 4,
            5 => 3,
            7 => 1,
            _ => return Err(OtpError::BadBase32),
        };
        if pad != expected_pad {
            return Err(OtpError::BadBase32);
        }
    }
    let upper: Zeroizing<Vec<u8>> = Zeroizing::new(body.to_ascii_uppercase());

    let mut spec = data_encoding::BASE32_NOPAD.specification();
    spec.check_trailing_bits = false;
    let Ok(enc) = spec.encoding() else {
        unreachable!("a valid variant of the RFC 4648 alphabet")
    };
    let len = enc
        .decode_len(upper.len())
        .map_err(|_| OtpError::BadBase32)?;
    let mut out = SecretBytes::zeroed(len);
    let written = enc
        .decode_mut(&upper, out.expose_secret_mut())
        .map_err(|_| OtpError::BadBase32)?;
    if written != len {
        return Err(OtpError::BadBase32);
    }
    OtpSecret::from_bytes(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(s: &str) -> Result<Vec<u8>, OtpError> {
        decode_strict(s.as_bytes()).map(|k| k.expose_secret().to_vec())
    }

    #[test]
    fn padding_rules() {
        // 11 bytes = 18 symbols (rem 2) + 6 '='.
        let unpadded = "MFRGGZDFMZTWQ2LKNM";
        let padded = "MFRGGZDFMZTWQ2LKNM======";
        assert_eq!(bytes(unpadded).unwrap(), b"abcdefghijk");
        assert_eq!(bytes(padded).unwrap(), b"abcdefghijk");
        assert_eq!(
            bytes("MFRGGZDFMZTWQ2LKNM=").unwrap_err(),
            OtpError::BadBase32
        );
        assert_eq!(
            bytes("MFRGGZDFMZTWQ2LKNM====").unwrap_err(),
            OtpError::BadBase32
        );
        // A whole number of blocks takes no padding.
        assert_eq!(bytes("GEZDGNBVGY3TQOJQ=").unwrap_err(), OtpError::BadBase32);
    }

    #[test]
    fn alphabet_case_and_length() {
        assert_eq!(bytes("gezdgnbvgy3tqojq").unwrap(), b"1234567890");
        assert_eq!(bytes("GEZDGNBVGY3TQOJ1").unwrap_err(), OtpError::BadBase32);
        assert_eq!(bytes("GEZD GNBVGY3TQOJQ").unwrap_err(), OtpError::BadBase32);
        // 17 symbols: 17 mod 8 = 1 can't be Base32.
        assert_eq!(bytes("GEZDGNBVGY3TQOJQG").unwrap_err(), OtpError::BadBase32);
        assert_eq!(bytes("").unwrap_err(), OtpError::SecretLength);
        assert_eq!(bytes("GEZDGNBV").unwrap_err(), OtpError::SecretLength);
    }

    #[test]
    fn trailing_bits_are_ignored() {
        // "GEZDGNBVGY3TQOJQGE" = 10 bytes + 2 trailing bits; "GF" sets them.
        let canonical = bytes("GEZDGNBVGY3TQOJQGE").unwrap();
        assert_eq!(bytes("GEZDGNBVGY3TQOJQGF").unwrap(), canonical);
    }

    #[test]
    fn hand_entry_strips_grouping() {
        let k = parse_base32_secret(" gezd-gnbv\tgy3t qojq\n").unwrap();
        assert_eq!(k.expose_secret(), b"1234567890");
    }
}
