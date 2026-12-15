//! Master-password strength (D33, crypto.md §2.5).

use pvault_core::strength::{MpStrength, estimate_master_password};
use wasm_bindgen::prelude::*;

use crate::{Code, js_err, take_secret_utf8};

/// The strength estimate for a master password. Holds nothing of the password itself: every getter
/// is safe to show and log.
#[wasm_bindgen]
pub struct MpStrengthReport(MpStrength);

#[wasm_bindgen]
impl MpStrengthReport {
    /// Whether the MP meets D33 as refined by D56 (≥ 80 bits: e.g. 7 diceware words, or a long random
    /// string in which `zxcvbn` finds no pattern; crypto.md §2.5).
    /// Sign-up and MP change refuse it otherwise; there is no override.
    #[wasm_bindgen(getter)]
    pub fn accepted(&self) -> bool {
        self.0.is_accepted()
    }

    /// Why it was refused: `"empty"`, `"too_weak"`, or `undefined` when accepted.
    #[wasm_bindgen(getter)]
    pub fn refused(&self) -> Option<String> {
        self.0.refused.map(|r| r.code().to_owned())
    }

    /// Estimated strength in bits, for display.
    #[wasm_bindgen(getter)]
    pub fn bits(&self) -> f64 {
        self.0.bits
    }

    /// Where `bits` comes from: `"diceware"`, `"zxcvbn"` or `"charset"` (D56 branch (b)).
    #[wasm_bindgen(getter)]
    pub fn method(&self) -> String {
        self.0.method.as_str().to_owned()
    }

    /// Distinct EFF long-list words found.
    #[wasm_bindgen(getter, js_name = dicewareWords)]
    pub fn diceware_words(&self) -> u32 {
        u32::try_from(self.0.diceware_words).unwrap_or(u32::MAX)
    }

    /// `zxcvbn`'s warning (English), if any.
    #[wasm_bindgen(getter)]
    pub fn warning(&self) -> Option<String> {
        self.0.warning.clone()
    }

    /// `zxcvbn`'s suggestions (English).
    #[wasm_bindgen(getter)]
    pub fn suggestions(&self) -> Vec<String> {
        self.0.suggestions.clone()
    }
}

/// Estimates a master password's strength under D33 (as the user types, and as the sign-up gate).
///
/// - `mp_utf8`: the candidate MP as UTF-8 bytes. **It is zeroed before this returns.**
/// - `user_inputs`: words an attacker would know (the account's email or user name); may be empty.
///
/// Returns an [`MpStrengthReport`]. Errors (`Error.message`): `not_utf8`.
#[wasm_bindgen]
pub fn mp_strength(
    mp_utf8: &mut [u8],
    user_inputs: Vec<String>,
) -> Result<MpStrengthReport, JsError> {
    mp_strength_inner(mp_utf8, &user_inputs).map_err(js_err)
}

pub(crate) fn mp_strength_inner(
    mp_utf8: &mut [u8],
    user_inputs: &[String],
) -> Result<MpStrengthReport, Code> {
    let mp = take_secret_utf8(mp_utf8)?;
    let inputs: Vec<&str> = user_inputs.iter().map(String::as_str).collect();
    Ok(MpStrengthReport(estimate_master_password(&mp, &inputs)))
}

/// [`mp_strength`] against a raised floor: `min_bits` is the effective `mp_min_bits`
/// (install-policy §3.2 option 7; the signed account policy may raise this build's floor), for the
/// meter of an existing account's new password. A value under this build's floor counts as that
/// floor. `mp_utf8` is zeroed before this returns. Errors: `not_utf8`.
#[wasm_bindgen(js_name = mpStrengthMin)]
pub fn mp_strength_min(
    mp_utf8: &mut [u8],
    user_inputs: Vec<String>,
    min_bits: u32,
) -> Result<MpStrengthReport, JsError> {
    mp_strength_min_inner(mp_utf8, &user_inputs, min_bits).map_err(js_err)
}

pub(crate) fn mp_strength_min_inner(
    mp_utf8: &mut [u8],
    user_inputs: &[String],
    min_bits: u32,
) -> Result<MpStrengthReport, Code> {
    let mp = take_secret_utf8(mp_utf8)?;
    let inputs: Vec<&str> = user_inputs.iter().map(String::as_str).collect();
    let floor = min_bits.max(pvault_core::strength::compiled_min_bits_u32());
    Ok(MpStrengthReport(
        pvault_core::strength::estimate_master_password_min(&mp, &inputs, f64::from(floor)),
    ))
}

#[cfg(test)]
mod tests {
    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    use super::*;

    /// `mp-strength.json` through the binding.
    #[test]
    fn mp_strength_matches_vectors() {
        let file: serde_json::Value = serde_json::from_str(include_str!(
            "../../pvault-core/tests/vectors/mp-strength.json"
        ))
        .unwrap();
        let (mut accepted, mut refused) = (0, 0);
        for v in file["vectors"].as_array().unwrap() {
            let mut mp = v["inputs"]["mp"].as_str().unwrap().as_bytes().to_vec();
            let r = mp_strength_inner(&mut mp, &[]).unwrap();
            assert!(mp.iter().all(|&b| b == 0), "{}: MP wiped", v["name"]);
            match v["error"].as_str() {
                None => {
                    assert!(r.accepted(), "{}", v["name"]);
                    assert_eq!(r.method(), v["expected"]["method"], "{}", v["name"]);
                    assert_eq!(
                        u64::from(r.diceware_words()),
                        v["expected"]["diceware_words"].as_u64().unwrap(),
                        "{}",
                        v["name"]
                    );
                    accepted += 1;
                }
                Some(code) => {
                    assert_eq!(r.refused().as_deref(), Some(code), "{}", v["name"]);
                    refused += 1;
                }
            }
        }
        assert!(accepted >= 10 && refused >= 20, "{accepted} / {refused}");
    }
}
