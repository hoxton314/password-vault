//! `UserKP` (X-Wing) and `UserSignKP` (Ed25519), crypto.md §3.1.

use core::fmt;

use hpke::kem::{X25519HkdfSha256, XWing};
use hpke::{Deserializable, HpkeError, Kem, Serializable};

use super::KeysError;
use crate::encoding::SIG_LEN;
use crate::secret::SecretArray;
use crate::sig::{Ed25519PublicKey, Ed25519Seed};

/// X-Wing decapsulation key (seed) length (draft-connolly-cfrg-xwing-kem-10 §5.1).
pub const XWING_SEED_LEN: usize = 32;
/// X-Wing encapsulation (public) key length: ML-KEM-768 key (1184) ‖ X25519 key (32).
pub const XWING_PK_LEN: usize = 1216;
/// X-Wing ciphertext length: ML-KEM-768 ciphertext (1088) ‖ X25519 ephemeral key (32). HPKE `enc`.
pub const XWING_ENC_LEN: usize = 1120;

/// Offset of the X25519 part inside an X-Wing public key and inside an X-Wing ciphertext.
const XWING_PK_X25519_AT: usize = 1184;
pub(super) const XWING_ENC_X25519_AT: usize = 1088;

/// Whether X25519 with this u-coordinate gives the all-zero shared secret, i.e. `u` is a small-order
/// point (on the curve or its twist, any encoding).
///
/// X-Wing (draft-connolly-cfrg-xwing-kem-10 §5.4/§5.5) defines no such check, and `hpke` 0.15's X-Wing
/// doesn't make one; crypto.md §3.3 relies on HPKE's RFC 9180 §7.1.4 all-zero check. We get exactly
/// that check from `hpke`'s own DHKEM(X25519): its `Decap` computes `X25519(sk, enc)` and fails if and
/// only if the result is all-zero. Every clamped scalar gives zero on exactly the small-order inputs
/// (the scalar is a multiple of the cofactor and smaller than either prime subgroup order), so a fixed,
/// public probe scalar decides it for every key. `u` is public; nothing secret is involved.
pub(super) fn x25519_is_small_order(u: &[u8]) -> bool {
    const PROBE_SCALAR: [u8; 32] = [0x01; 32];
    let (Ok(sk), Ok(enc)) = (
        <X25519HkdfSha256 as Kem>::PrivateKey::from_bytes(&PROBE_SCALAR),
        <X25519HkdfSha256 as Kem>::EncappedKey::from_bytes(u),
    ) else {
        // Wrong length: callers pass exactly 32 B; treat anything else as unusable.
        return true;
    };
    matches!(
        X25519HkdfSha256::decap(&sk, None, &enc),
        Err(HpkeError::DecapError)
    )
}

// --- UserKP ---------------------------------------------------------------------------------------

/// A validated X-Wing public key (`UserKP.pk`, 1216 B): the ML-KEM-768 part passes the FIPS 203 §7.2
/// encapsulation key check and the X25519 part is not a small-order point.
#[derive(Clone, PartialEq, Eq)]
pub struct UserKemPublicKey {
    pk: <XWing as Kem>::PublicKey,
    bytes: Box<[u8; XWING_PK_LEN]>,
}

impl UserKemPublicKey {
    /// Parses and validates a public key, e.g. a recipient's key from a verified manifest.
    ///
    /// Errors: [`KeysError::PublicKeyInvalid`] (length, ML-KEM check),
    /// [`KeysError::X25519LowOrder`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KeysError> {
        let arr: [u8; XWING_PK_LEN] = bytes.try_into().map_err(|_| KeysError::PublicKeyInvalid)?;
        let pk =
            <XWing as Kem>::PublicKey::from_bytes(&arr).map_err(|_| KeysError::PublicKeyInvalid)?;
        // crypto.md §3.3 "Small-order X25519 points": X-Wing itself accepts a small-order X25519
        // public key (the hybrid then rests on ML-KEM alone); the core refuses it, as in grant.rs.
        if x25519_is_small_order(&arr[XWING_PK_X25519_AT..]) {
            return Err(KeysError::X25519LowOrder);
        }
        Ok(Self {
            pk,
            bytes: Box::new(arr),
        })
    }

    /// The 1216 encoded bytes.
    pub fn as_bytes(&self) -> &[u8; XWING_PK_LEN] {
        &self.bytes
    }

    pub(super) fn hpke(&self) -> &<XWing as Kem>::PublicKey {
        &self.pk
    }
}

impl fmt::Debug for UserKemPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "UserKemPublicKey(")?;
        for b in &self.bytes[..8] {
            write!(f, "{b:02x}")?;
        }
        write!(f, "…)")
    }
}

/// `UserKP`: the user's X-Wing key pair for vault grants (crypto.md §3.1, D35). The private key is the
/// 32 B X-Wing decapsulation key ("seed"); the public key is derived from it with X-Wing's
/// `GenerateKeyPairDerand` (draft §5.2.1). Zeroized on drop, no `Clone`, redacted `Debug`.
pub struct UserKp {
    seed: SecretArray<XWING_SEED_LEN>,
    public: UserKemPublicKey,
}

impl UserKp {
    /// Builds the key pair from its seed (e.g. out of an opened bundle).
    pub fn from_seed(seed: SecretArray<XWING_SEED_LEN>) -> Self {
        let sk = Self::hpke_private(&seed);
        let pk = <XWing as Kem>::sk_to_pk(&sk);
        let mut bytes = Box::new([0u8; XWING_PK_LEN]);
        pk.write_exact(&mut bytes[..]);
        // A derived X25519 key is a multiple of the base point, never of small order, and a derived
        // ML-KEM key always passes its own check; no validation needed.
        Self {
            seed,
            public: UserKemPublicKey { pk, bytes },
        }
    }

    /// The public key.
    pub fn public_key(&self) -> &UserKemPublicKey {
        &self.public
    }

    /// The 32 B seed, for writing the bundle plaintext. Keep the borrow short.
    pub(crate) fn expose_seed(&self) -> &[u8; XWING_SEED_LEN] {
        self.seed.expose_secret()
    }

    /// The `hpke` private key (owns a copy of the seed, zeroized on drop).
    pub(super) fn hpke_private_key(&self) -> <XWing as Kem>::PrivateKey {
        Self::hpke_private(&self.seed)
    }

    fn hpke_private(seed: &SecretArray<XWING_SEED_LEN>) -> <XWing as Kem>::PrivateKey {
        <XWing as Kem>::PrivateKey::from_bytes(seed.expose_secret())
            .unwrap_or_else(|_| unreachable!("an X-Wing private key is any 32 bytes"))
    }
}

impl fmt::Debug for UserKp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UserKp([REDACTED])")
    }
}

impl zeroize::ZeroizeOnDrop for UserKp {}

// --- UserSignKP -----------------------------------------------------------------------------------

/// `UserSignKP`: the user's Ed25519 key pair (RFC 8032, pure), which signs the manifests (crypto.md
/// §3.1, §5). Made from a 32 B seed. Zeroized on drop, no `Clone`, redacted `Debug`. Its signatures are
/// verified through [`Ed25519PublicKey::verify`], the crate's one strict verifier.
pub struct UserSignKp {
    seed: Ed25519Seed,
    public: Ed25519PublicKey,
}

impl UserSignKp {
    /// Builds the key pair from its seed (e.g. out of an opened bundle).
    pub fn from_seed(seed: SecretArray<32>) -> Self {
        let seed = Ed25519Seed::from_secret(seed);
        // A clamped RFC 8032 scalar times the base point is never of small order, and ed25519-dalek
        // encodes it canonically, so the strict public-key checks always pass here.
        let public = seed
            .public_key()
            .unwrap_or_else(|_| unreachable!("an Ed25519 seed always gives a valid public key"));
        Self { seed, public }
    }

    /// The Ed25519 public key (`user_ed25519_pk`).
    pub fn public_key(&self) -> Ed25519PublicKey {
        self.public
    }

    /// Signs `message` (Ed25519, pure). Callers build `message` with the encoder, starting with the
    /// construction's domain tag (crypto.md §1.2, §5.1).
    pub fn sign(&self, message: &[u8]) -> [u8; SIG_LEN] {
        self.seed.sign(message)
    }

    /// The 32 B seed, for writing the bundle plaintext. Keep the borrow short.
    pub(crate) fn expose_seed(&self) -> &[u8; 32] {
        self.seed.expose_secret()
    }
}

impl fmt::Debug for UserSignKp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UserSignKp([REDACTED])")
    }
}

impl zeroize::ZeroizeOnDrop for UserSignKp {}

// --- both public keys -----------------------------------------------------------------------------

/// The user's two public keys, as listed in the `AccountManifest` (`user_kem_pk ‖ user_ed25519_pk`,
/// crypto.md §5.1).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct UserPublicKeys {
    /// `UserKP.pk` (X-Wing, 1216 B).
    pub kem: UserKemPublicKey,
    /// `UserSignKP.pk` (Ed25519, 32 B).
    pub sign: Ed25519PublicKey,
}

impl UserPublicKeys {
    /// Compares with the public keys of the verified `AccountManifest` head (crypto.md §3.1: a client
    /// never trusts a public key the server serves for its own account). Mismatch = lock + alert.
    pub fn check_matches(
        &self,
        manifest_kem_pk: &[u8],
        manifest_ed25519_pk: &[u8],
    ) -> Result<(), KeysError> {
        if self.kem.as_bytes()[..] == *manifest_kem_pk
            && self.sign.to_bytes()[..] == *manifest_ed25519_pk
        {
            Ok(())
        } else {
            Err(KeysError::PublicKeyMismatch)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::{OsRng, SecureRng};

    #[test]
    fn small_order_probe() {
        assert!(x25519_is_small_order(&[0; 32]));
        let mut one = [0; 32];
        one[0] = 1;
        assert!(x25519_is_small_order(&one));
        assert!(x25519_is_small_order(&[0; 31]), "wrong length is refused");
        // The X25519 base point (u = 9) has prime order.
        let mut nine = [0; 32];
        nine[0] = 9;
        assert!(!x25519_is_small_order(&nine));
    }

    #[test]
    fn derived_public_key_round_trips_and_validates() {
        let kp = UserKp::from_seed(OsRng.secret_array().unwrap());
        let parsed = UserKemPublicKey::from_bytes(kp.public_key().as_bytes()).unwrap();
        assert_eq!(&parsed, kp.public_key());
        assert!(format!("{parsed:?}").starts_with("UserKemPublicKey("));
    }

    #[test]
    fn sign_and_verify_strict() {
        let kp = UserSignKp::from_seed(OsRng.secret_array().unwrap());
        let sig = kp.sign(b"pvault/v1/account-manifest\0synthetic");
        kp.public_key()
            .verify(b"pvault/v1/account-manifest\0synthetic", &sig)
            .unwrap();
    }

    #[test]
    fn rfc8032_test_1_public_key() {
        // RFC 8032 §7.1 TEST 1.
        let seed: [u8; 32] = [
            0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec,
            0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03,
            0x1c, 0xae, 0x7f, 0x60,
        ];
        let kp = UserSignKp::from_seed(SecretArray::from_array(seed));
        assert_eq!(
            kp.public_key().to_bytes()[..4],
            [0xd7, 0x5a, 0x98, 0x01],
            "RFC 8032 TEST 1 public key prefix"
        );
        assert_eq!(kp.sign(b"")[..4], [0xe5, 0x56, 0x43, 0x00]);
    }

    #[test]
    fn debug_is_redacted() {
        let kp = UserKp::from_seed(SecretArray::from_array([0x41; 32]));
        let sk = UserSignKp::from_seed(SecretArray::from_array([0x41; 32]));
        assert_eq!(format!("{kp:?}"), "UserKp([REDACTED])");
        assert_eq!(format!("{sk:?}"), "UserSignKp([REDACTED])");
    }

    #[test]
    fn mismatch_is_detected() {
        let kp = UserKp::from_seed(SecretArray::from_array([1; 32]));
        let sk = UserSignKp::from_seed(SecretArray::from_array([2; 32]));
        let pubs = UserPublicKeys {
            kem: kp.public_key().clone(),
            sign: sk.public_key(),
        };
        pubs.check_matches(kp.public_key().as_bytes(), &sk.public_key().to_bytes())
            .unwrap();
        assert_eq!(
            pubs.check_matches(kp.public_key().as_bytes(), &[0; 32]),
            Err(KeysError::PublicKeyMismatch)
        );
        let other = UserKp::from_seed(SecretArray::from_array([3; 32]));
        assert_eq!(
            pubs.check_matches(other.public_key().as_bytes(), &sk.public_key().to_bytes()),
            Err(KeysError::PublicKeyMismatch)
        );
        assert_eq!(
            pubs.check_matches(&[], &sk.public_key().to_bytes()),
            Err(KeysError::PublicKeyMismatch)
        );
    }
}
