//! One-time codes (data-model.md §2, RFC 4226 / RFC 6238).

use pvault_core::otp::{OtpKind, parse_otpauth_uri, totp_seconds_remaining};
use pvault_core::secret::SecretString;
use wasm_bindgen::prelude::*;

use crate::{Code, js_err, take_secret_utf8};

/// A one-time code. The code is held in WASM until JS asks for it with [`code`](Self::code).
#[wasm_bindgen]
pub struct OtpCode {
    code: SecretString,
    seconds_remaining: Option<u32>,
}

#[wasm_bindgen]
impl OtpCode {
    /// The code as a JS string, for display or copy. **A secret** (valid until the period ends):
    /// don't log it, don't keep it longer than it is shown.
    pub fn code(&self) -> String {
        self.code.expose_secret().to_owned()
    }

    /// Seconds until a TOTP code changes (1..=period), or `undefined` for HOTP. Not a secret.
    #[wasm_bindgen(getter, js_name = secondsRemaining)]
    pub fn seconds_remaining(&self) -> Option<u32> {
        self.seconds_remaining
    }
}

/// The current code for an `otpauth://` URI (`totp` or `hotp`).
///
/// - `otpauth_uri_utf8`: the URI as UTF-8 bytes. It contains the seed, so **it is zeroed before this
///   returns**. (Phase 3 computes codes from the item's decrypted details inside WASM, and the seed
///   never reaches JS.)
/// - `unix_time`: seconds since 1970-01-01 UTC (`Date.now() / 1000`; the fraction is dropped). The
///   core never reads a clock. Unused for HOTP (which uses the URI's `counter`).
///
/// Returns an [`OtpCode`]. Errors (`Error.message`): `not_utf8`, `bad_time`, and the core's URI and
/// seed codes (`malformed`, `unknown_type`, `missing_secret`, `bad_base32`, `secret_length`,
/// `bad_digits`, `bad_period`, `bad_algorithm`, …).
#[wasm_bindgen]
pub fn otp_code(otpauth_uri_utf8: &mut [u8], unix_time: f64) -> Result<OtpCode, JsError> {
    otp_code_inner(otpauth_uri_utf8, unix_time).map_err(js_err)
}

pub(crate) fn otp_code_inner(uri: &mut [u8], unix_time: f64) -> Result<OtpCode, Code> {
    let uri = take_secret_utf8(uri)?;
    // 2^53: the largest integer every f64 holds exactly.
    if !(0.0..=9_007_199_254_740_992.0).contains(&unix_time) {
        return Err("bad_time");
    }
    let t = unix_time as u64; // truncates the fraction; in range by the check above
    let config = parse_otpauth_uri(uri.expose_secret()).map_err(|e| e.code())?;
    let seconds_remaining = match config.kind {
        OtpKind::Totp { period } => Some(totp_seconds_remaining(period, t)),
        OtpKind::Hotp { .. } => None,
    };
    Ok(OtpCode {
        code: config.code(t),
        seconds_remaining,
    })
}

#[cfg(test)]
mod tests {
    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    use super::*;

    /// `totp.json`'s `uri` vectors through the binding.
    #[test]
    fn otp_code_matches_uri_vectors() {
        let file: serde_json::Value =
            serde_json::from_str(include_str!("../../pvault-core/tests/vectors/totp.json"))
                .unwrap();
        let mut ran = 0;
        for v in file["vectors"].as_array().unwrap() {
            let i = &v["inputs"];
            if i["op"] != "uri" {
                continue;
            }
            let mut uri = i["uri"].as_str().unwrap().as_bytes().to_vec();
            let time = i.get("time").and_then(|t| t.as_u64()).unwrap_or(0) as f64;
            let result = otp_code_inner(&mut uri, time);
            assert!(uri.iter().all(|&b| b == 0), "{}: URI wiped", v["name"]);
            match v["error"].as_str() {
                Some(code) => assert_eq!(result.err(), Some(code), "{}", v["name"]),
                None => {
                    let c = result.unwrap_or_else(|e| panic!("{}: {e}", v["name"]));
                    assert_eq!(c.code(), v["expected"]["code"], "{}", v["name"]);
                    assert_eq!(
                        c.seconds_remaining.is_some(),
                        v["expected"]["kind"] == "totp",
                        "{}",
                        v["name"]
                    );
                }
            }
            ran += 1;
        }
        assert!(ran > 0);
    }

    #[test]
    fn time_is_checked() {
        let uri = b"otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        for bad in [-1.0, f64::NAN, f64::INFINITY, 1e300] {
            assert_eq!(
                otp_code_inner(&mut uri.to_vec(), bad).err(),
                Some("bad_time")
            );
        }
        let c = otp_code_inner(&mut uri.to_vec(), 59.9).unwrap();
        assert_eq!(c.seconds_remaining(), Some(1));
        assert_eq!(
            c.code(),
            "287082",
            "RFC 6238 Appendix B, T = 59, SHA-1, 6 digits"
        );
    }
}
