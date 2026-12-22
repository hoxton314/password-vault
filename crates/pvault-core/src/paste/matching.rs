//! Matching a paste against vault secrets (crypto.md §23.7, D72 P5).
//!
//! A [`MatchSet`] holds `HMAC-SHA256(MatchKey, "pvault/v1/paste-match"\0 ‖ normalised value)` for every
//! secret field of the vault ([`collect_match_values`]), where `MatchKey` is 32 random bytes drawn when
//! the set is built and never leaves the process. Each value is wiped as soon as its tag is computed;
//! the set keeps only the 32-byte tags. A check is one HMAC per normalised form of the text and a
//! lookup.
//!
//! **Normalisation** (both sides): trim leading and trailing Unicode whitespace. Card numbers keep
//! digits only: an entry from a card `number`, and a candidate text that is 12–19 digits once spaces
//! and dashes are removed (such a text is checked in that form as well as trimmed). Values under 4
//! characters after normalisation are neither stored nor matched.
//!
//! The set is a hint, not a guarantee: a secret the vault doesn't hold, or one inside a longer text, is
//! not detected (paste.md §6).

use zeroize::Zeroizing;

use crate::encoding::{Encoder, tags};
use crate::model::{Details, DetailsBody, FieldKind};
use crate::rng::{RngError, SecureRng};
use crate::secret::SecretKey;

/// Values shorter than this (in Unicode scalar values, after normalisation) are ignored.
pub const MIN_MATCH_CHARS: usize = 4;
/// Card-number candidates: this many digits after removing spaces and dashes.
pub const CARD_DIGITS: core::ops::RangeInclusive<usize> = 12..=19;

/// Trimmed value, or `None` when under [`MIN_MATCH_CHARS`].
fn normalise(value: &str) -> Option<Zeroizing<String>> {
    let t = value.trim();
    (t.chars().count() >= MIN_MATCH_CHARS).then(|| Zeroizing::new(t.to_owned()))
}

/// Digits only (an entry from a card `number`), or `None` when under [`MIN_MATCH_CHARS`].
fn normalise_card_entry(value: &str) -> Option<Zeroizing<String>> {
    let mut out = Zeroizing::new(String::with_capacity(value.len()));
    out.extend(value.trim().chars().filter(char::is_ascii_digit));
    (out.chars().count() >= MIN_MATCH_CHARS).then_some(out)
}

/// Spaces and dashes a card number may be written with (§23.7): any Unicode whitespace, `-`, the
/// dashes U+2010–U+2015 and the minus sign U+2212.
fn is_space_or_dash(c: char) -> bool {
    c.is_whitespace() || matches!(c, '-' | '\u{2010}'..='\u{2015}' | '\u{2212}')
}

/// A candidate's card-number form: the trimmed text without spaces and dashes, if that is 12–19
/// ASCII digits.
fn card_candidate(text: &str) -> Option<Zeroizing<String>> {
    let mut out = Zeroizing::new(String::with_capacity(text.len()));
    for c in text.trim().chars() {
        if c.is_ascii_digit() {
            out.push(c);
        } else if !is_space_or_dash(c) {
            return None;
        }
    }
    CARD_DIGITS.contains(&out.len()).then_some(out)
}

fn tag_of(key: &SecretKey, normalised: &str) -> [u8; 32] {
    let mut e = Encoder::hmac_sha256(key);
    e.tag(tags::PASTE_MATCH).fixed(normalised.as_bytes());
    // The HMAC sink never fails on fixed-width input.
    e.finish().unwrap_or([0; 32])
}

/// Builds a [`MatchSet`]: draws the `MatchKey`, then takes values one by one.
pub struct MatchSetBuilder {
    key: SecretKey,
    tags: Zeroizing<Vec<[u8; 32]>>,
}

impl core::fmt::Debug for MatchSetBuilder {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MatchSetBuilder")
            .field("tags", &self.tags.len())
            .finish_non_exhaustive()
    }
}

impl MatchSetBuilder {
    /// Draws a fresh 32 B `MatchKey`.
    pub fn new<R: SecureRng>(rng: &mut R) -> Result<Self, RngError> {
        Ok(Self {
            key: rng.secret_array::<32>()?,
            tags: Zeroizing::new(Vec::new()),
        })
    }

    /// Adds one secret value (trimmed; ignored under 4 characters).
    pub fn add(&mut self, value: &str) {
        if let Some(n) = normalise(value) {
            self.tags.push(tag_of(&self.key, &n));
        }
    }

    /// Adds a card `number` (digits only; ignored under 4 digits).
    pub fn add_card_number(&mut self, value: &str) {
        if let Some(n) = normalise_card_entry(value) {
            self.tags.push(tag_of(&self.key, &n));
        }
    }

    /// The finished set.
    pub fn finish(mut self) -> MatchSet {
        self.tags.sort_unstable();
        self.tags.dedup();
        MatchSet {
            key: self.key,
            tags: self.tags,
        }
    }
}

/// The vault-secret match set of one unlock (§23.7). Holds only the `MatchKey` and the tags, both wiped
/// on drop. `Debug` shows the count only.
pub struct MatchSet {
    key: SecretKey,
    tags: Zeroizing<Vec<[u8; 32]>>,
}

impl core::fmt::Debug for MatchSet {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MatchSet")
            .field("tags", &self.tags.len())
            .finish_non_exhaustive()
    }
}

impl MatchSet {
    /// Number of distinct tags.
    pub fn len(&self) -> usize {
        self.tags.len()
    }

    /// Whether the set is empty.
    pub fn is_empty(&self) -> bool {
        self.tags.is_empty()
    }

    fn contains(&self, normalised: &str) -> bool {
        self.tags
            .binary_search(&tag_of(&self.key, normalised))
            .is_ok()
    }

    /// Whether `text`, normalised, equals a vault secret: its trimmed form, or its card-number form
    /// when it has one. Texts under 4 characters never match.
    pub fn matches(&self, text: &str) -> bool {
        if normalise(text).is_some_and(|n| self.contains(&n)) {
            return true;
        }
        card_candidate(text).is_some_and(|n| self.contains(&n))
    }
}

/// Feeds every field of §23.7's list from one item's details into `b`: login `password` and its
/// history, the TOTP/HOTP secret (as unpadded upper-case Base32, the form the vault shows and copies),
/// card `number` (digits only), `cvv` and `pin`, `hidden` custom fields, the `ssh_key` private key text
/// (if UTF-8) and passphrase, a `keyring_secret` secret that is valid UTF-8, and identity
/// `national_id`, `passport_no` and `licence_no`. Nothing else (notes, note bodies and other fields
/// are not in the list).
pub fn collect_match_values(details: &Details, b: &mut MatchSetBuilder) {
    for cf in &details.common.custom_fields {
        if cf.kind == FieldKind::Hidden {
            b.add(cf.value.expose_secret());
        }
    }
    match &details.body {
        DetailsBody::Login(l) => {
            if let Some(p) = &l.password {
                b.add(p.expose_secret());
            }
            for h in &l.history {
                b.add(h.password.expose_secret());
            }
            if let Some(otp) = &l.otp {
                let enc = data_encoding::BASE32_NOPAD;
                let secret = otp.secret.expose_secret();
                let mut buf = Zeroizing::new(vec![0u8; enc.encode_len(secret.len())]);
                enc.encode_mut(secret, &mut buf);
                if let Ok(s) = core::str::from_utf8(&buf) {
                    b.add(s);
                }
            }
        }
        DetailsBody::Card(c) => {
            b.add_card_number(c.number.expose_secret());
            if let Some(v) = &c.cvv {
                b.add(v.expose_secret());
            }
            if let Some(v) = &c.pin {
                b.add(v.expose_secret());
            }
        }
        DetailsBody::SshKey(k) => {
            if let Ok(s) = core::str::from_utf8(k.private_key.expose_secret()) {
                b.add(s);
            }
            if let Some(p) = &k.passphrase {
                b.add(p.expose_secret());
            }
        }
        DetailsBody::KeyringSecret(k) => {
            if let Ok(s) = core::str::from_utf8(k.secret.expose_secret()) {
                b.add(s);
            }
        }
        DetailsBody::Identity(i) => {
            for v in [&i.national_id, &i.passport_no, &i.licence_no]
                .into_iter()
                .flatten()
            {
                b.add(v.expose_secret());
            }
        }
        DetailsBody::SecureNote(_)
        | DetailsBody::FormRecipe(_)
        | DetailsBody::Folder
        | DetailsBody::VaultSettings(_)
        | DetailsBody::RotationLog(_)
        | DetailsBody::Unknown(_) => {}
    }
}

/// Known-answer hooks for `tests/vectors/paste.json` (test builds and the `test-vectors` feature
/// only): the normalised form and tag of one value under a given `MatchKey`.
#[cfg(any(test, feature = "test-vectors"))]
#[doc(hidden)]
pub mod kat {
    use super::*;

    /// `(normalised, tag)` of a set entry, or `None` when it isn't stored (under 4 characters).
    pub fn entry_tag(
        key: &SecretKey,
        value: &str,
        card_number: bool,
    ) -> Option<(String, [u8; 32])> {
        let n = if card_number {
            normalise_card_entry(value)?
        } else {
            normalise(value)?
        };
        Some((n.to_string(), tag_of(key, &n)))
    }
}
