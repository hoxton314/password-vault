//! Recovery key and kit (crypto.md §7.1–§7.4, D4, D18): generation, `RecoveryWrapKey` /
//! `RecoveryAuthKey`, the printed string with its checksum, the QR payload and the kit self-test.

use data_encoding::{Encoding, Specification};
use hkdf::Hkdf;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::{RecoveryAuthKey, RecoveryWrapKey};
use crate::encoding::{AccountId, DomainTag, Encoder, HASH_LEN, KEY_LEN, tags};
use crate::keys::{BundleRecoveryAd, KeysError, UserKeyBundle, UserPublicKeys};
use crate::rng::{RngError, SecureRng};
use crate::secret::{SecretArray, SecretString};

crate::secret::secret_key_newtype!(
    /// `RecoveryKey` (crypto.md §7.1): 32 random bytes (256 bit), printed in the recovery kit. Paper
    /// only: never on the server, never on disk. A new one at sign-up, every kit regeneration, every
    /// user key rotation and every recovery (CR-3).
    pub struct RecoveryKey(32);
);

/// Crockford Base32 alphabet (crypto.md §7.2).
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// 256 bit → 52 symbols; the last holds 1 key bit + 4 zero pad bits.
const DATA_SYMBOLS: usize = 52;
/// 20-bit checksum → 4 symbols.
const CHECK_SYMBOLS: usize = 4;
/// Symbols without the prefix.
const SYMBOLS: usize = DATA_SYMBOLS + CHECK_SYMBOLS;
/// Groups of 4 (the last is the checksum).
const GROUPS: usize = SYMBOLS / 4;
/// Prefix of the printed string.
pub const PRINTED_PREFIX: &str = "PV1";
/// Length of the printed string `PV1-XXXX-…-CCCC` (3 + 14 × 5 characters).
pub const PRINTED_LEN: usize = PRINTED_PREFIX.len() + GROUPS * 5;
/// QR error-correction level for the kit (crypto.md §7.2): **M**, alphanumeric mode, payload =
/// [`RecoveryKey::qr_payload`]. Rendering the QR itself is the client's job.
pub const QR_ECC_LEVEL: char = 'M';

/// Most symbols a parse ever stores (56 + the 3-symbol prefix).
const MAX_INPUT_SYMBOLS: usize = SYMBOLS + 3;

/// A typed or scanned kit string was rejected (crypto.md §7.2). Each typo class has its own
/// [`code`](Self::code) (crypto.md §13, `recovery-key.json`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RecoveryKitError {
    /// A character outside Crockford Base32 (after case folding and `I`/`L`→`1`, `O`→`0`), e.g. `U`.
    /// `group` (1–14) when the length is right and the character isn't in the prefix.
    #[error("invalid character in the recovery kit")]
    InvalidCharacter {
        /// The group (1–14) holding the first bad character, if known.
        group: Option<u8>,
    },
    /// Not 56 symbols (or 59 starting with `PV1`), ignoring spaces and hyphens.
    #[error("the recovery kit has {symbols} symbols; it needs 56")]
    WrongLength {
        /// Symbols found.
        symbols: usize,
    },
    /// 59 symbols, but the first three aren't `PV1`.
    #[error("the recovery kit doesn't start with PV1")]
    BadPrefix,
    /// The 4 pad bits in the last key symbol (group 13) aren't zero.
    #[error("the last symbol of group 13 is not possible in a recovery kit")]
    NonzeroPadding,
    /// The checksum doesn't match: a typo. `group_hint` names the one group where a single changed
    /// symbol or one swap of neighbours would fix it, when exactly one group can; it is a hint only
    /// (crypto.md §7.2).
    #[error("typo in the recovery kit")]
    BadChecksum {
        /// "Typo in group N?" (1–14), if exactly one group explains it.
        group_hint: Option<u8>,
    },
}

impl RecoveryKitError {
    /// Stable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidCharacter { .. } => "recovery_invalid_char",
            Self::WrongLength { .. } => "recovery_wrong_length",
            Self::BadPrefix => "recovery_bad_prefix",
            Self::NonzeroPadding => "recovery_nonzero_padding",
            Self::BadChecksum { .. } => "recovery_bad_checksum",
        }
    }
}

fn crockford() -> Encoding {
    let mut spec = Specification::new();
    spec.symbols
        .push_str(core::str::from_utf8(ALPHABET).unwrap_or_default());
    spec.check_trailing_bits = true;
    spec.encoding()
        .unwrap_or_else(|_| unreachable!("valid 32-symbol alphabet"))
}

/// 5-bit value of an alphabet symbol (callers pass only alphabet bytes).
fn value(sym: u8) -> u8 {
    ALPHABET
        .iter()
        .position(|&s| s == sym)
        .map_or(0xff, |v| v as u8)
}

/// Maps one input character to an alphabet byte: ASCII case-insensitive, `I`/`L` → `1`, `O` → `0`.
fn map_symbol(c: char) -> Option<u8> {
    if !c.is_ascii() {
        return None;
    }
    let u = (c as u8).to_ascii_uppercase();
    let u = match u {
        b'I' | b'L' => b'1',
        b'O' => b'0',
        other => other,
    };
    ALPHABET.contains(&u).then_some(u)
}

/// The 4 checksum symbols: the first 20 bits of `SHA-256("pvault/v1/recovery-checksum"\0 ‖ key)`.
fn checksum_symbols(key: &[u8; KEY_LEN]) -> [u8; CHECK_SYMBOLS] {
    let mut e = Encoder::sha256();
    e.tag(tags::RECOVERY_CHECKSUM).fixed(key);
    let h = e
        .finish()
        .unwrap_or_else(|_| unreachable!("fixed-width fields"));
    let v = (u32::from(h[0]) << 12) | (u32::from(h[1]) << 4) | (u32::from(h[2]) >> 4);
    [15, 10, 5, 0].map(|shift| ALPHABET[((v >> shift) & 31) as usize])
}

/// Decodes 52 data symbols (pad bits already checked) into a key.
fn decode_data(enc: &Encoding, data: &[u8]) -> SecretArray<KEY_LEN> {
    let mut key = SecretArray::<KEY_LEN>::zeroed();
    // Only fails on symbols outside the alphabet or nonzero trailing bits; both are checked first.
    if enc.decode_mut(data, key.expose_secret_mut()).is_err() {
        unreachable!("validated symbols")
    }
    key
}

fn checksum_matches(enc: &Encoding, syms: &[u8; SYMBOLS]) -> bool {
    let key = decode_data(enc, &syms[..DATA_SYMBOLS]);
    let check = checksum_symbols(key.expose_secret());
    bool::from(check[..].ct_eq(&syms[DATA_SYMBOLS..]))
}

fn pad_ok(sym: u8) -> bool {
    value(sym) & 0x0f == 0
}

/// "Typo in group N?": the groups where one substituted symbol or one swap of neighbours makes the
/// checksum match. A hint only if exactly one group does.
fn checksum_hint(enc: &Encoding, syms: &[u8; SYMBOLS]) -> Option<u8> {
    let mut work = Zeroizing::new(*syms);
    let mut groups: u16 = 0;
    let last = DATA_SYMBOLS - 1;

    for i in 0..DATA_SYMBOLS {
        let orig = work[i];
        for &s in ALPHABET {
            if s == orig || (i == last && !pad_ok(s)) {
                continue;
            }
            work[i] = s;
            if checksum_matches(enc, &work) {
                groups |= 1 << (i / 4);
            }
        }
        work[i] = orig;
    }
    for i in 0..last {
        if work[i] == work[i + 1] || (i + 1 == last && !pad_ok(work[i])) {
            continue;
        }
        work.swap(i, i + 1);
        if checksum_matches(enc, &work) {
            groups |= (1 << (i / 4)) | (1 << ((i + 1) / 4));
        }
        work.swap(i, i + 1);
    }
    // The checksum group itself: one wrong symbol, or one swap of neighbours.
    let key = decode_data(enc, &syms[..DATA_SYMBOLS]);
    let right = checksum_symbols(key.expose_secret());
    let typed = &syms[DATA_SYMBOLS..];
    let diffs: Vec<usize> = (0..CHECK_SYMBOLS)
        .filter(|&j| right[j] != typed[j])
        .collect();
    let swapped = diffs.len() == 2
        && diffs[1] == diffs[0] + 1
        && right[diffs[0]] == typed[diffs[1]]
        && right[diffs[1]] == typed[diffs[0]];
    if diffs.len() == 1 || swapped {
        groups |= 1 << (GROUPS - 1);
    }

    (groups.count_ones() == 1).then(|| groups.trailing_zeros() as u8 + 1)
}

fn hkdf_expand(prk: &Hkdf<Sha256>, tag: DomainTag, recovery_gen: u32) -> SecretArray<KEY_LEN> {
    let mut info = Encoder::with_capacity(tag.len() + 4);
    info.tag(tag).u32(recovery_gen);
    let info = info
        .finish()
        .unwrap_or_else(|_| unreachable!("fixed-width fields"));
    let mut okm = SecretArray::<KEY_LEN>::zeroed();
    prk.expand(&info, okm.expose_secret_mut())
        .unwrap_or_else(|_| unreachable!("32 bytes is a valid HKDF-SHA256 length"));
    okm
}

impl RecoveryKey {
    /// A new recovery key: one 32-byte draw from the core RNG (crypto.md §7.1, §12).
    pub fn generate<R: SecureRng>(rng: &mut R) -> Result<Self, RngError> {
        Self::random(rng)
    }

    fn prk(&self, account_id: &AccountId) -> Hkdf<Sha256> {
        // PRK = HKDF-Extract(salt = account_id, IKM = RecoveryKey) (crypto.md §7.1).
        Hkdf::<Sha256>::new(Some(account_id.as_bytes()), self.expose_secret())
    }

    /// `RecoveryWrapKey = HKDF-Expand(PRK, "pvault/v1/recovery-wrap"\0 ‖ recovery_gen u32, 32)`.
    pub fn wrap_key(&self, account_id: &AccountId, recovery_gen: u32) -> RecoveryWrapKey {
        RecoveryWrapKey::from_secret(hkdf_expand(
            &self.prk(account_id),
            tags::RECOVERY_WRAP,
            recovery_gen,
        ))
    }

    /// `RecoveryAuthKey = HKDF-Expand(PRK, "pvault/v1/recovery-auth"\0 ‖ recovery_gen u32, 32)`.
    pub fn auth_key(&self, account_id: &AccountId, recovery_gen: u32) -> RecoveryAuthKey {
        RecoveryAuthKey::from_secret(hkdf_expand(
            &self.prk(account_id),
            tags::RECOVERY_AUTH,
            recovery_gen,
        ))
    }

    /// The 56 symbols: 52 Crockford Base32 data symbols ‖ 4 checksum symbols.
    fn symbols(&self) -> Zeroizing<[u8; SYMBOLS]> {
        let mut syms = Zeroizing::new([0u8; SYMBOLS]);
        crockford().encode_mut(self.expose_secret(), &mut syms[..DATA_SYMBOLS]);
        syms[DATA_SYMBOLS..].copy_from_slice(&checksum_symbols(self.expose_secret()));
        syms
    }

    /// The printed string (crypto.md §7.2): `PV1-XXXX-…-XXXX-CCCC`, 14 groups of 4, uppercase.
    pub fn to_printed(&self) -> SecretString {
        let syms = self.symbols();
        let mut s = String::with_capacity(PRINTED_LEN);
        s.push_str(PRINTED_PREFIX);
        for group in syms.chunks(4) {
            s.push('-');
            for &b in group {
                s.push(char::from(b));
            }
        }
        debug_assert_eq!(s.len(), PRINTED_LEN);
        SecretString::from_string(s)
    }

    /// The QR payload (crypto.md §7.2): the printed string, uppercase, for QR **alphanumeric** mode at
    /// ECC level [`QR_ECC_LEVEL`]. Plain text, no URL scheme.
    pub fn qr_payload(&self) -> SecretString {
        self.to_printed()
    }

    /// Parses a typed or scanned kit (crypto.md §7.2): case-insensitive; spaces, tabs, line breaks and
    /// hyphens are ignored; `I`/`L` → `1`, `O` → `0`. Must be 56 symbols, or 59 starting with `PV1`.
    /// Checks, in order: characters, length, prefix, pad bits, checksum.
    pub fn parse_printed(input: &str) -> Result<Self, RecoveryKitError> {
        let mut buf = Zeroizing::new([0u8; MAX_INPUT_SYMBOLS]);
        let mut count = 0usize;
        let mut first_invalid: Option<usize> = None;
        for c in input.chars() {
            if matches!(c, ' ' | '\t' | '\r' | '\n' | '-') {
                continue;
            }
            match map_symbol(c) {
                Some(b) => {
                    if let Some(slot) = buf.get_mut(count) {
                        *slot = b;
                    }
                }
                None => {
                    first_invalid.get_or_insert(count);
                }
            }
            count += 1;
        }

        let prefix = match count {
            SYMBOLS => Some(0),
            MAX_INPUT_SYMBOLS => Some(PRINTED_PREFIX.len()),
            _ => None,
        };
        if let Some(i) = first_invalid {
            let group = prefix
                .and_then(|p| i.checked_sub(p))
                .map(|j| (j / 4 + 1) as u8);
            return Err(RecoveryKitError::InvalidCharacter { group });
        }
        let prefix = prefix.ok_or(RecoveryKitError::WrongLength { symbols: count })?;
        if buf[..prefix] != PRINTED_PREFIX.as_bytes()[..prefix] {
            return Err(RecoveryKitError::BadPrefix);
        }
        let mut syms = Zeroizing::new([0u8; SYMBOLS]);
        syms.copy_from_slice(&buf[prefix..prefix + SYMBOLS]);

        if !pad_ok(syms[DATA_SYMBOLS - 1]) {
            return Err(RecoveryKitError::NonzeroPadding);
        }
        let enc = crockford();
        if !checksum_matches(&enc, &syms) {
            return Err(RecoveryKitError::BadChecksum {
                group_hint: checksum_hint(&enc, &syms),
            });
        }
        Ok(Self::from_secret(decode_data(&enc, &syms[..DATA_SYMBOLS])))
    }
}

/// The kit self-test failed (crypto.md §7.4).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KitSelfTestError<E> {
    /// The kit string didn't parse.
    #[error(transparent)]
    Kit(#[from] RecoveryKitError),
    /// The derived `RecoveryWrapKey` didn't open `bundle_recovery`, or the bundle's AD fields or public
    /// keys didn't match (the caller's check). A kit of another `recovery_gen` ends here.
    #[error("the recovery kit does not open the current recovery bundle")]
    Bundle(E),
    /// `SHA-256(bundle_recovery)` isn't the head's `bundle_recovery_hash`.
    #[error("the recovery bundle is not the one the account manifest commits to")]
    BundleHashMismatch,
}

impl<E> KitSelfTestError<E> {
    /// Stable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Kit(e) => e.code(),
            Self::Bundle(_) => "kit_self_test_failed",
            Self::BundleHashMismatch => "bundle_hash_mismatch",
        }
    }
}

/// The local kit self-test (crypto.md §7.4, CR-8). Makes no network call and never derives
/// `RecoveryAuthKey`.
///
/// 1. Parses `kit` (§7.2) and derives `RecoveryWrapKey` for `ad.recovery_gen`.
/// 2. Opens `bundle_recovery` with it ([`UserKeyBundle::open_recovery`], which checks the AD:
///    `account_id`, `user_key_epoch`, `recovery_gen`), recomputes both public keys and compares them
///    with `expected`: the session's keys, or the new ones at sign-up and user key rotation (§7.4 steps
///    2 and 3). A kit of another generation, or one that opens a bundle of other keys, ends here as
///    [`KitSelfTestError::Bundle`].
/// 3. If `committed_hash` is given (the head's `bundle_recovery_hash`, once committed), checks
///    `SHA-256(bundle_recovery)` against it.
///
/// Run it before the commit at sign-up, kit regeneration, user key rotation and recovery; the commit
/// is sent only if it passes.
pub fn kit_self_test(
    kit: &str,
    ad: &BundleRecoveryAd,
    bundle_recovery: &[u8],
    expected: &UserPublicKeys,
    committed_hash: Option<&[u8; HASH_LEN]>,
) -> Result<(), KitSelfTestError<KeysError>> {
    kit_self_test_with(
        kit,
        &ad.account_id,
        ad.recovery_gen,
        bundle_recovery,
        committed_hash,
        |wrap, blob| {
            let bundle = UserKeyBundle::open_recovery(blob, wrap, ad)?;
            if bundle.public_keys() == *expected {
                Ok(())
            } else {
                Err(KeysError::PublicKeyMismatch)
            }
        },
    )
}

/// [`kit_self_test`] with the bundle check supplied by the caller: `open_bundle` gets the derived
/// `RecoveryWrapKey` and `bundle_recovery`, and must open it and compare the keys it holds with the
/// ones the caller expects (e.g. a caller that knows only `user_ed25519_pk`). Steps 1 and 3 are the
/// same.
pub fn kit_self_test_with<E>(
    kit: &str,
    account_id: &AccountId,
    recovery_gen: u32,
    bundle_recovery: &[u8],
    committed_hash: Option<&[u8; HASH_LEN]>,
    open_bundle: impl FnOnce(&RecoveryWrapKey, &[u8]) -> Result<(), E>,
) -> Result<(), KitSelfTestError<E>> {
    let key = RecoveryKey::parse_printed(kit)?;
    let wrap = key.wrap_key(account_id, recovery_gen);
    drop(key);
    open_bundle(&wrap, bundle_recovery).map_err(KitSelfTestError::Bundle)?;
    if let Some(expected) = committed_hash {
        let mut e = Encoder::sha256();
        e.fixed(bundle_recovery);
        let actual = e
            .finish()
            .unwrap_or_else(|_| unreachable!("fixed-width field"));
        if !bool::from(actual.ct_eq(expected)) {
            return Err(KitSelfTestError::BundleHashMismatch);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::FixedRng;

    fn key(b: u8) -> RecoveryKey {
        RecoveryKey::from_secret(SecretArray::from_array([b; 32]))
    }

    #[test]
    fn printed_round_trip_and_shape() {
        for b in [0x00, 0x5a, 0xff] {
            let k = key(b);
            let s = k.to_printed();
            assert_eq!(s.len(), PRINTED_LEN);
            assert!(s.expose_secret().starts_with("PV1-"));
            assert_eq!(s.expose_secret().split('-').count(), 15);
            assert_eq!(RecoveryKey::parse_printed(s.expose_secret()).unwrap(), k);
            let lower = s.expose_secret().to_lowercase();
            assert_eq!(RecoveryKey::parse_printed(&lower).unwrap(), k);
            let bare: String = s.expose_secret()[4..].replace('-', "");
            assert_eq!(RecoveryKey::parse_printed(&bare).unwrap(), k);
        }
    }

    #[test]
    fn debug_is_redacted() {
        let k = key(0x41);
        let id = AccountId::from_bytes([0; 16]);
        for out in [
            format!("{k:?}"),
            format!("{:?}", k.wrap_key(&id, 1)),
            format!("{:?}", k.auth_key(&id, 1)),
            format!("{:?}", k.to_printed()),
        ] {
            assert!(out.contains("REDACTED"), "{out}");
            assert!(!out.contains("41") && !out.contains("PV1"), "{out}");
        }
    }

    #[test]
    fn generate_draws_one_key() {
        let mut rng = FixedRng::new([vec![0x33; 32]]);
        assert_eq!(RecoveryKey::generate(&mut rng).unwrap(), key(0x33));
        assert!(rng.is_exhausted());
    }

    #[test]
    fn errors() {
        let s = key(0x5a).to_printed();
        let s = s.expose_secret();
        assert_eq!(
            RecoveryKey::parse_printed(&s[..s.len() - 1]),
            Err(RecoveryKitError::WrongLength { symbols: 58 })
        );
        let u = format!("{}U{}", &s[..5], &s[6..]);
        assert_eq!(
            RecoveryKey::parse_printed(&u),
            Err(RecoveryKitError::InvalidCharacter { group: Some(1) })
        );
        let bad_prefix = format!("PV2{}", &s[3..]);
        assert_eq!(
            RecoveryKey::parse_printed(&bad_prefix),
            Err(RecoveryKitError::BadPrefix)
        );
    }

    #[test]
    fn wired_self_test_opens_the_real_bundle() {
        use crate::rng::OsRng;
        let bundle = UserKeyBundle::generate(&mut OsRng).unwrap();
        let rk = RecoveryKey::generate(&mut OsRng).unwrap();
        let ad = BundleRecoveryAd {
            account_id: AccountId::from_bytes([5; 16]),
            user_key_epoch: 1,
            recovery_gen: 2,
        };
        let blob = bundle
            .seal_recovery(&rk.wrap_key(&ad.account_id, 2), &ad, &mut OsRng)
            .unwrap();
        let kit = rk.to_printed();
        let hash: [u8; 32] = {
            let mut e = Encoder::sha256();
            e.fixed(&blob);
            e.finish().unwrap()
        };
        let keys = bundle.public_keys();
        kit_self_test(kit.expose_secret(), &ad, &blob, &keys, Some(&hash)).unwrap();
        kit_self_test(kit.expose_secret(), &ad, &blob, &keys, None).unwrap();

        // Another generation: the derived key doesn't open the bundle.
        let gen1 = BundleRecoveryAd {
            recovery_gen: 1,
            ..ad
        };
        let err = kit_self_test(kit.expose_secret(), &gen1, &blob, &keys, None).unwrap_err();
        assert_eq!(err, KitSelfTestError::Bundle(KeysError::BundleOpenFailed));
        assert_eq!(err.code(), "kit_self_test_failed");

        // A bundle of other keys.
        let other = UserKeyBundle::generate(&mut OsRng).unwrap().public_keys();
        let err = kit_self_test(kit.expose_secret(), &ad, &blob, &other, None).unwrap_err();
        assert_eq!(err, KitSelfTestError::Bundle(KeysError::PublicKeyMismatch));

        let err =
            kit_self_test(kit.expose_secret(), &ad, &blob, &keys, Some(&[0; 32])).unwrap_err();
        assert_eq!(err, KitSelfTestError::BundleHashMismatch);
    }

    #[test]
    fn wrap_and_auth_keys_differ_by_tag_and_gen() {
        let k = key(1);
        let id = AccountId::from_bytes([9; 16]);
        assert_ne!(
            k.wrap_key(&id, 1).expose_secret(),
            k.auth_key(&id, 1).expose_secret()
        );
        assert_ne!(
            k.wrap_key(&id, 1).expose_secret(),
            k.wrap_key(&id, 2).expose_secret()
        );
    }
}
