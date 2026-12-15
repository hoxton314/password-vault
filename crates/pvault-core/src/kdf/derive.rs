//! `MK = Argon2id(NFC(MP), salt, KdfParams)` (crypto.md §2.2) and the auth-key split `MK → AuthKey,
//! KEK` (§2.4, D19).

use hkdf::Hkdf;
use sha2::Sha256;
use unicode_normalization::UnicodeNormalization;

use super::argon::{ArgonFailure, argon2id};
#[cfg(any(test, feature = "test-vectors"))]
use super::params::KdfParams;
use super::params::{CheckedKdfParams, KDF_P, KdfError};
use super::{AuthKey, Kek};
use crate::encoding::{AccountId, DomainTag, Encoder, KEY_LEN, tags};
use crate::secret::{SecretArray, SecretBytes, SecretString};

crate::secret::secret_key_newtype!(
    /// `MK` (crypto.md §2.1): `Argon2id(NFC(MP), salt, KdfParams)`. Lives only during derivation;
    /// [`split`](MasterKey::split) consumes it, so it is zeroized right after the HKDF step.
    pub struct MasterKey(32);
);

/// `UTF-8(NFC(MP))` (crypto.md §2.2): Unicode NFC (UAX #15), not NFKC; no trimming, no case folding.
///
/// The output buffer is sized exactly in a first pass, so it never grows and leaves no stale copy.
/// (`unicode-normalization` keeps a few characters in its own small internal buffer while it
/// composes; that buffer isn't wiped.)
pub fn normalize_mp(mp: &SecretString) -> SecretBytes {
    let len: usize = mp.expose_secret().nfc().map(char::len_utf8).sum();
    let mut out = SecretBytes::zeroed(len);
    let buf = out.expose_secret_mut();
    let mut pos = 0;
    for c in mp.expose_secret().nfc() {
        let n = c.len_utf8();
        c.encode_utf8(&mut buf[pos..pos + n]);
        pos += n;
    }
    debug_assert_eq!(pos, len);
    out
}

fn map_argon(e: ArgonFailure) -> KdfError {
    match e {
        ArgonFailure::OutOfMemory => KdfError::OutOfMemory,
        ArgonFailure::Rejected => KdfError::Internal,
    }
}

/// `MK = Argon2id(P = UTF-8(NFC(MP)), S = salt, m, t, p = 1, K = X = empty, T = 32)` (crypto.md §2.2).
///
/// Takes a [`CheckedKdfParams`], so it can only run after the floor/ceiling/downgrade checks of §2.3.
/// A record made for a **new** master password (sign-up, `MP` change, recovery) also carries the
/// strength rule: `mp` must meet it ([`CheckedKdfParams::new_mp_strength`]) or nothing is derived
/// ([`KdfError::WeakMasterPassword`], install-policy §3.2 option 7, IP-9 review M1).
/// Prefer [`derive_auth_key_and_kek`], which never hands `MK` out.
pub fn derive_master_key(
    mp: &SecretString,
    params: &CheckedKdfParams,
) -> Result<MasterKey, KdfError> {
    if params.new_mp_strength(mp).is_some_and(|s| !s.is_accepted()) {
        return Err(KdfError::WeakMasterPassword);
    }
    let p = params.params();
    let pwd = normalize_mp(mp);
    argon2id(pwd.expose_secret(), p.salt(), p.m_kib(), p.t(), KDF_P)
        .map(MasterKey::from_secret)
        .map_err(map_argon)
}

/// [`derive_master_key`] **without** the §2.3 checks, for test vectors with tiny `m` (KATs) only.
/// Exists only under `cfg(test)` or the `test-vectors` feature, which release builds never enable
/// (crypto.md §12). Still requires the v1 format (`p = 1`) and `argon2`'s own minimums.
#[cfg(any(test, feature = "test-vectors"))]
pub fn derive_master_key_unchecked(
    mp: &SecretString,
    params: &KdfParams,
) -> Result<MasterKey, KdfError> {
    let pwd = normalize_mp(mp);
    argon2id(
        pwd.expose_secret(),
        params.salt(),
        params.m_kib(),
        params.t(),
        KDF_P,
    )
    .map(MasterKey::from_secret)
    .map_err(map_argon)
}

fn expand(mk: &MasterKey, tag: DomainTag, account_id: &AccountId) -> SecretArray<KEY_LEN> {
    let mut info = Encoder::with_capacity(tag.len() + 16);
    info.tag(tag).id(account_id);
    let info = info
        .finish()
        .unwrap_or_else(|_| unreachable!("fixed-width fields"));
    // MK is already uniform, so Extract is skipped (crypto.md §2.4).
    let hk = Hkdf::<Sha256>::from_prk(mk.expose_secret())
        .unwrap_or_else(|_| unreachable!("32-byte PRK is valid for SHA-256"));
    let mut okm = SecretArray::<KEY_LEN>::zeroed();
    hk.expand(&info, okm.expose_secret_mut())
        .unwrap_or_else(|_| unreachable!("32 bytes is a valid HKDF-SHA256 length"));
    okm
}

impl MasterKey {
    /// The auth-key split (crypto.md §2.4, D19), consuming `MK`:
    ///
    /// ```text
    /// AuthKey = HKDF-Expand(PRK = MK, info = "pvault/v1/auth-key"\0 ‖ account_id, L = 32)
    /// KEK     = HKDF-Expand(PRK = MK, info = "pvault/v1/kek"\0      ‖ account_id, L = 32)
    /// ```
    pub fn split(self, account_id: &AccountId) -> (AuthKey, Kek) {
        let auth = AuthKey::from_secret(expand(&self, tags::AUTH_KEY, account_id));
        let kek = Kek::from_secret(expand(&self, tags::KEK, account_id));
        (auth, kek)
    }
}

/// `MP` → `MK` → (`AuthKey`, `KEK`) in one step, using the `account_id` the record was checked for.
/// `MK` never leaves this function.
pub fn derive_auth_key_and_kek(
    mp: &SecretString,
    params: &CheckedKdfParams,
) -> Result<(AuthKey, Kek), KdfError> {
    Ok(derive_master_key(mp, params)?.split(params.account_id()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nfc_composes_and_keeps_compatibility_characters() {
        let decomposed = SecretString::from_str_copy("cafe\u{301}");
        assert_eq!(
            normalize_mp(&decomposed).expose_secret(),
            "caf\u{e9}".as_bytes()
        );
        // Angstrom sign (singleton) → Å.
        let angstrom = SecretString::from_str_copy("\u{212b}");
        assert_eq!(normalize_mp(&angstrom).expose_secret(), "\u{c5}".as_bytes());
        // NFC, not NFKC: the ﬁ ligature stays.
        let lig = SecretString::from_str_copy("\u{fb01}");
        assert_eq!(normalize_mp(&lig).expose_secret(), "\u{fb01}".as_bytes());
        // No trimming.
        let spaced = SecretString::from_str_copy(" x ");
        assert_eq!(normalize_mp(&spaced).expose_secret(), b" x ");
        assert!(normalize_mp(&SecretString::from_str_copy("")).is_empty());
    }

    /// Synthetic test passwords (never real ones): one D56 refuses, one it accepts at about 108 bits.
    const WEAK: &str = "correct horse battery staple violin quarry 1";
    const STRONG: &str = "test-only Kq7vR2xL9pT4wZ8mN3sB6yD1fG5";

    fn fresh(account: &AccountId) -> CheckedKdfParams {
        crate::kdf::new_record_for_signup_or_change(
            account,
            crate::kdf::DEFAULT_M_KIB,
            crate::kdf::DEFAULT_T,
            None,
            &mut crate::rng::OsRng,
        )
        .unwrap()
    }

    #[test]
    fn a_new_password_record_refuses_a_weak_password_before_argon2() {
        // IP-9 review M1: the floor travels with the record; nothing is derived below it.
        let acct = AccountId::from_bytes([1; 16]);
        let r = fresh(&acct).with_new_mp_rule(80, "alice");
        assert_eq!(r.new_mp_min_bits(), Some(80));
        assert_eq!(
            derive_auth_key_and_kek(&SecretString::from_str_copy(WEAK), &r).err(),
            Some(KdfError::WeakMasterPassword)
        );
        assert_eq!(KdfError::WeakMasterPassword.code(), "weak_master_password");
        // A raised floor (the signed policy's mp_min_bits) applies the same way.
        let raised = fresh(&acct).with_new_mp_rule(120, "alice");
        assert_eq!(raised.new_mp_min_bits(), Some(120));
        assert_eq!(
            derive_auth_key_and_kek(&SecretString::from_str_copy(STRONG), &raised).err(),
            Some(KdfError::WeakMasterPassword)
        );
        let s = raised
            .new_mp_strength(&SecretString::from_str_copy(STRONG))
            .unwrap();
        assert!(!s.is_accepted() && s.min_bits == 120.0);
        // The same password passes a floor it meets.
        let ok = fresh(&acct).with_new_mp_rule(100, "alice");
        assert!(
            ok.new_mp_strength(&SecretString::from_str_copy(STRONG))
                .unwrap()
                .is_accepted()
        );
        // A floor under the compiled one counts as the compiled one; the account name is a known word.
        let low = fresh(&acct).with_new_mp_rule(10, "  bob ");
        assert_eq!(
            low.new_mp_min_bits(),
            Some(crate::strength::compiled_min_bits_u32())
        );
    }

    #[test]
    fn records_without_the_rule_derive_as_before() {
        // A pre-login record (or the raw new record) carries no rule: an unlock never checks
        // strength (an existing password below a raised floor still opens the vault).
        let acct = AccountId::from_bytes([1; 16]);
        let r = fresh(&acct);
        assert_eq!(r.new_mp_min_bits(), None);
        assert!(
            r.new_mp_strength(&SecretString::from_str_copy(WEAK))
                .is_none()
        );
    }

    #[test]
    fn split_outputs_differ() {
        let mk = MasterKey::from_secret(SecretArray::from_array([7; 32]));
        let (a, k) = mk.split(&AccountId::from_bytes([1; 16]));
        assert_ne!(a.expose_secret(), k.expose_secret());
    }
}
