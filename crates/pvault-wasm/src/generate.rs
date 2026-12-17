//! Password and passphrase generator (rotation-agent.md §2.5, D33).

use pvault_core::generator::{
    self, Generated, PageHints, PassphraseOptions, Separator, resolve_policy,
};
use pvault_core::rng::OsRng;
use pvault_core::secret::SecretString;
use wasm_bindgen::prelude::*;

use crate::{Code, js_err};

/// A generated password or passphrase, held in WASM until JS asks for it with
/// [`value`](Self::value).
#[wasm_bindgen]
pub struct GeneratedSecret {
    secret: SecretString,
    entropy_bits: f64,
}

#[wasm_bindgen]
impl GeneratedSecret {
    /// The password as a JS string, to show or copy. **A secret.** (Phase 3 saves a generated
    /// password into an item inside WASM, so it reaches JS only when the user asks to see it.)
    pub fn value(&self) -> String {
        self.secret.expose_secret().to_owned()
    }

    /// Entropy in bits (log2 of the number of equally likely outputs). Not a secret.
    #[wasm_bindgen(getter, js_name = entropyBits)]
    pub fn entropy_bits(&self) -> f64 {
        self.entropy_bits
    }
}

impl From<Generated> for GeneratedSecret {
    fn from(g: Generated) -> Self {
        Self {
            secret: g.secret,
            entropy_bits: g.entropy_bits,
        }
    }
}

/// A random password for a page's new-password field.
///
/// `passwordrules`, `min_length`, `max_length`: the field's attributes, verbatim (untrusted page
/// input), or `undefined`. With none of them the default applies: 24 characters, upper + lower +
/// digits + `-_.!@#$%^&*+=?`. Never under 12 characters or 64 bits.
///
/// Returns a [`GeneratedSecret`]. Errors (`Error.message`): `below_floor` (the page's limits can't
/// be met above the floor: ask the user), `unsatisfiable`, `rng`. Malformed `passwordrules` are
/// ignored (the length limits still apply), as the core's resolver does.
#[wasm_bindgen]
pub fn generate_password(
    passwordrules: Option<String>,
    min_length: Option<u32>,
    max_length: Option<u32>,
) -> Result<GeneratedSecret, JsError> {
    generate_password_inner(passwordrules, min_length, max_length).map_err(js_err)
}

pub(crate) fn generate_password_inner(
    passwordrules: Option<String>,
    min_length: Option<u32>,
    max_length: Option<u32>,
) -> Result<GeneratedSecret, Code> {
    let hints = PageHints {
        passwordrules,
        min_length: min_length.map(|n| n as usize),
        max_length: max_length.map(|n| n as usize),
    };
    let policy = resolve_policy(None, Some(&hints), None).map_err(|e| e.code())?;
    generator::generate_password(&mut OsRng, &policy)
        .map(Into::into)
        .map_err(|e| e.code())
}

/// A diceware passphrase from the EFF long list.
///
/// - `words`: 1..=32. A master password needs 7 (D33); fewer is for other uses.
/// - `separator`: `"space"` (default when `undefined`), `"hyphen"`, `"dot"` or `"underscore"`.
///
/// Returns a [`GeneratedSecret`]. Errors (`Error.message`): `bad_word_count`, `bad_separator`, `rng`.
#[wasm_bindgen]
pub fn generate_passphrase(
    words: u32,
    separator: Option<String>,
) -> Result<GeneratedSecret, JsError> {
    generate_passphrase_inner(words, separator.as_deref()).map_err(js_err)
}

pub(crate) fn generate_passphrase_inner(
    words: u32,
    separator: Option<&str>,
) -> Result<GeneratedSecret, Code> {
    let separator = match separator.unwrap_or("space") {
        "space" => Separator::Space,
        "hyphen" => Separator::Hyphen,
        "dot" => Separator::Dot,
        "underscore" => Separator::Underscore,
        _ => return Err("bad_separator"),
    };
    let options = PassphraseOptions {
        words: words as usize,
        separator,
    };
    generator::generate_passphrase(&mut OsRng, &options)
        .map(Into::into)
        .map_err(|e| e.code())
}

#[cfg(test)]
mod tests {
    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    use super::*;

    // Draws from the real RNG: under wasm32 this is the `wasm_js` backend (crypto.getRandomValues).
    #[test]
    fn default_password_is_24_chars_and_random() {
        let a = generate_password_inner(None, None, None).unwrap();
        let b = generate_password_inner(None, None, None).unwrap();
        assert_eq!(a.value().chars().count(), 24);
        assert!(a.entropy_bits() >= 64.0);
        assert_ne!(a.value(), b.value());
    }

    #[test]
    fn page_rules_apply() {
        let rules = "required: lower; required: upper; required: digit;";
        let p = generate_password_inner(Some(rules.into()), None, Some(16)).unwrap();
        assert_eq!(p.value().len(), 16);
        assert!(p.value().bytes().any(|b| b.is_ascii_digit()));
        assert!(p.value().bytes().all(|b| b.is_ascii_alphanumeric()));
        assert_eq!(
            generate_password_inner(None, None, Some(8)).err(),
            Some("below_floor")
        );
    }

    #[test]
    fn passphrase() {
        // Space: the EFF list has hyphenated words (drop-down, t-shirt, …), so a hyphen split could count 8.
        let p = generate_passphrase_inner(7, Some("space")).unwrap();
        assert_eq!(p.value().split(' ').count(), 7);
        assert!(
            generate_passphrase_inner(7, Some("hyphen"))
                .unwrap()
                .value()
                .split('-')
                .count()
                >= 7
        );
        assert!(p.entropy_bits() > 90.0);
        assert_eq!(
            generate_passphrase_inner(0, None).err(),
            Some("bad_word_count")
        );
        assert_eq!(
            generate_passphrase_inner(7, Some("tab")).err(),
            Some("bad_separator")
        );
    }
}
