//! `UserKeyBundle` and its two wrapped copies, crypto.md §3.2.

use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce};

use super::KeysError;
use super::user_kp::{UserKp, UserPublicKeys, UserSignKp, XWING_SEED_LEN};
use crate::encoding::{AEAD_TAG_LEN, AccountId, Encoder, FMT_V1, KEY_LEN, NONCE_LEN, tags};
use crate::kdf::{KDF_PARAMS_LEN, KdfParams, Kek, RecoveryWrapKey};
use crate::rng::SecureRng;
use crate::secret::SecretArray;

/// Bundle plaintext length: `fmt (1) ‖ xwing_seed (32) ‖ ed25519_seed (32)`.
pub const BUNDLE_PLAINTEXT_LEN: usize = 1 + XWING_SEED_LEN + 32;
/// Wrapped bundle length: `nonce (24) ‖ ciphertext (65) ‖ tag (16)`.
pub const BUNDLE_BLOB_LEN: usize = NONCE_LEN + BUNDLE_PLAINTEXT_LEN + AEAD_TAG_LEN;

/// AD of `bundle_kek`: `"pvault/v1/bundle/kek"\0 ‖ account_id ‖ user_key_epoch u32 ‖ KdfParams (29)`.
/// Binding `KdfParams` makes a lied-about record fail decryption (crypto.md §3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BundleKekAd {
    /// The account.
    pub account_id: AccountId,
    /// User key epoch, starts at 1.
    pub user_key_epoch: u32,
    /// The `KdfParams` record the `KEK` was derived with; the AD carries its canonical 29 B encoding
    /// (crypto.md §2.2).
    pub kdf_params: KdfParams,
}

impl BundleKekAd {
    /// The AD bytes. Fails with [`KeysError::InvalidEpoch`] for epoch 0.
    pub fn encode(&self) -> Result<Vec<u8>, KeysError> {
        check_epoch(self.user_key_epoch)?;
        let mut e = Encoder::with_capacity(tags::BUNDLE_KEK.len() + 16 + 4 + KDF_PARAMS_LEN);
        e.tag(tags::BUNDLE_KEK)
            .id(&self.account_id)
            .u32(self.user_key_epoch)
            .fixed(&self.kdf_params.to_bytes());
        e.finish().map_err(|_| KeysError::SealFailed)
    }
}

/// AD of `bundle_recovery`:
/// `"pvault/v1/bundle/recovery"\0 ‖ account_id ‖ user_key_epoch u32 ‖ recovery_gen u32`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BundleRecoveryAd {
    /// The account.
    pub account_id: AccountId,
    /// User key epoch, starts at 1.
    pub user_key_epoch: u32,
    /// Recovery key generation, starts at 1.
    pub recovery_gen: u32,
}

impl BundleRecoveryAd {
    /// The AD bytes. Fails with [`KeysError::InvalidEpoch`] if the epoch or generation is 0.
    pub fn encode(&self) -> Result<Vec<u8>, KeysError> {
        check_epoch(self.user_key_epoch)?;
        check_epoch(self.recovery_gen)?;
        let mut e = Encoder::with_capacity(tags::BUNDLE_RECOVERY.len() + 16 + 4 + 4);
        e.tag(tags::BUNDLE_RECOVERY)
            .id(&self.account_id)
            .u32(self.user_key_epoch)
            .u32(self.recovery_gen);
        e.finish().map_err(|_| KeysError::SealFailed)
    }
}

fn check_epoch(v: u32) -> Result<(), KeysError> {
    if v == 0 {
        Err(KeysError::InvalidEpoch)
    } else {
        Ok(())
    }
}

/// `UserKeyBundle`: the user's two private keys, `UserKP` (X-Wing seed) and `UserSignKP` (Ed25519
/// seed). Plaintext `fmt (0x01) ‖ xwing_seed (32) ‖ ed25519_seed (32)`; stored only wrapped, as
/// `bundle_kek` and `bundle_recovery` (crypto.md §3.2). Zeroized on drop, redacted `Debug`.
#[derive(Debug)]
pub struct UserKeyBundle {
    user_kp: UserKp,
    user_sign_kp: UserSignKp,
}

impl zeroize::ZeroizeOnDrop for UserKeyBundle {}

impl UserKeyBundle {
    /// New key pairs at sign-up or user key rotation (crypto.md §3.1).
    ///
    /// Draw order: the X-Wing seed (32 B), then the Ed25519 seed (32 B).
    pub fn generate<R: SecureRng>(rng: &mut R) -> Result<Self, KeysError> {
        let xwing_seed = rng.secret_array::<XWING_SEED_LEN>()?;
        let ed25519_seed = rng.secret_array::<32>()?;
        Ok(Self::from_seeds(xwing_seed, ed25519_seed))
    }

    /// Builds the bundle from the two seeds.
    pub fn from_seeds(
        xwing_seed: SecretArray<XWING_SEED_LEN>,
        ed25519_seed: SecretArray<32>,
    ) -> Self {
        Self {
            user_kp: UserKp::from_seed(xwing_seed),
            user_sign_kp: UserSignKp::from_seed(ed25519_seed),
        }
    }

    /// `UserKP`.
    pub fn user_kp(&self) -> &UserKp {
        &self.user_kp
    }

    /// `UserSignKP`.
    pub fn user_sign_kp(&self) -> &UserSignKp {
        &self.user_sign_kp
    }

    /// Both public keys, recomputed from the private keys.
    pub fn public_keys(&self) -> UserPublicKeys {
        UserPublicKeys {
            kem: self.user_kp.public_key().clone(),
            sign: self.user_sign_kp.public_key(),
        }
    }

    /// The 65 B plaintext, in a zeroize-on-drop buffer.
    pub fn to_plaintext(&self) -> SecretArray<BUNDLE_PLAINTEXT_LEN> {
        let mut pt = SecretArray::<BUNDLE_PLAINTEXT_LEN>::zeroed();
        let buf = pt.expose_secret_mut();
        buf[0] = FMT_V1;
        buf[1..1 + XWING_SEED_LEN].copy_from_slice(self.user_kp.expose_seed());
        buf[1 + XWING_SEED_LEN..].copy_from_slice(self.user_sign_kp.expose_seed());
        pt
    }

    /// Parses the 65 B plaintext. Fails with [`KeysError::UnsupportedFormat`] if `fmt != 0x01`.
    pub fn from_plaintext(pt: &SecretArray<BUNDLE_PLAINTEXT_LEN>) -> Result<Self, KeysError> {
        let buf = pt.expose_secret();
        if buf[0] != FMT_V1 {
            return Err(KeysError::UnsupportedFormat(buf[0]));
        }
        let mut xwing = SecretArray::<XWING_SEED_LEN>::zeroed();
        xwing
            .expose_secret_mut()
            .copy_from_slice(&buf[1..1 + XWING_SEED_LEN]);
        let mut ed = SecretArray::<32>::zeroed();
        ed.expose_secret_mut()
            .copy_from_slice(&buf[1 + XWING_SEED_LEN..]);
        Ok(Self::from_seeds(xwing, ed))
    }

    /// `bundle_kek`: wraps the bundle under `KEK`. Draws one 24 B nonce.
    pub fn seal_kek<R: SecureRng>(
        &self,
        kek: &Kek,
        ad: &BundleKekAd,
        rng: &mut R,
    ) -> Result<[u8; BUNDLE_BLOB_LEN], KeysError> {
        let ad = ad.encode()?;
        self.seal(kek.as_secret(), &ad, rng)
    }

    /// Opens `bundle_kek`. Any AD difference (account, epoch, `KdfParams`) or a wrong `KEK` gives
    /// [`KeysError::BundleOpenFailed`].
    pub fn open_kek(blob: &[u8], kek: &Kek, ad: &BundleKekAd) -> Result<Self, KeysError> {
        let ad = ad.encode()?;
        Self::open(blob, kek.as_secret(), &ad)
    }

    /// `bundle_recovery`: wraps the bundle under `RecoveryWrapKey`. Draws one 24 B nonce.
    pub fn seal_recovery<R: SecureRng>(
        &self,
        recovery_wrap_key: &RecoveryWrapKey,
        ad: &BundleRecoveryAd,
        rng: &mut R,
    ) -> Result<[u8; BUNDLE_BLOB_LEN], KeysError> {
        let ad = ad.encode()?;
        self.seal(recovery_wrap_key.as_secret(), &ad, rng)
    }

    /// Opens `bundle_recovery`.
    pub fn open_recovery(
        blob: &[u8],
        recovery_wrap_key: &RecoveryWrapKey,
        ad: &BundleRecoveryAd,
    ) -> Result<Self, KeysError> {
        let ad = ad.encode()?;
        Self::open(blob, recovery_wrap_key.as_secret(), &ad)
    }

    fn seal<R: SecureRng>(
        &self,
        key: &SecretArray<KEY_LEN>,
        ad: &[u8],
        rng: &mut R,
    ) -> Result<[u8; BUNDLE_BLOB_LEN], KeysError> {
        let nonce: [u8; NONCE_LEN] = rng.array()?;
        let cipher = XChaCha20Poly1305::new_from_slice(key.expose_secret())
            .map_err(|_| KeysError::SealFailed)?;
        // Encrypt in a zeroizing buffer, so a failure can't leave plaintext behind.
        let mut buf = self.to_plaintext();
        let tag = cipher
            .encrypt_inout_detached(
                &XNonce::from(nonce),
                ad,
                buf.expose_secret_mut().as_mut_slice().into(),
            )
            .map_err(|_| KeysError::SealFailed)?;
        let mut blob = [0u8; BUNDLE_BLOB_LEN];
        blob[..NONCE_LEN].copy_from_slice(&nonce);
        blob[NONCE_LEN..NONCE_LEN + BUNDLE_PLAINTEXT_LEN].copy_from_slice(buf.expose_secret());
        blob[NONCE_LEN + BUNDLE_PLAINTEXT_LEN..].copy_from_slice(&tag);
        Ok(blob)
    }

    fn open(blob: &[u8], key: &SecretArray<KEY_LEN>, ad: &[u8]) -> Result<Self, KeysError> {
        if blob.len() != BUNDLE_BLOB_LEN {
            return Err(KeysError::BundleMalformed);
        }
        let (nonce, rest) = blob.split_at(NONCE_LEN);
        let (ct, tag) = rest.split_at(BUNDLE_PLAINTEXT_LEN);
        let nonce = XNonce::try_from(nonce).map_err(|_| KeysError::BundleMalformed)?;
        let tag = Tag::try_from(tag).map_err(|_| KeysError::BundleMalformed)?;
        let cipher = XChaCha20Poly1305::new_from_slice(key.expose_secret())
            .map_err(|_| KeysError::BundleOpenFailed)?;
        let mut pt = SecretArray::<BUNDLE_PLAINTEXT_LEN>::zeroed();
        pt.expose_secret_mut().copy_from_slice(ct);
        cipher
            .decrypt_inout_detached(
                &nonce,
                ad,
                pt.expose_secret_mut().as_mut_slice().into(),
                &tag,
            )
            .map_err(|_| KeysError::BundleOpenFailed)?;
        Self::from_plaintext(&pt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::{FixedRng, OsRng};

    fn kek_ad() -> BundleKekAd {
        BundleKekAd {
            account_id: AccountId::from_bytes([7; 16]),
            user_key_epoch: 1,
            kdf_params: KdfParams::new(65_536, 3, [3; 16]),
        }
    }

    #[test]
    fn round_trip_with_os_rng() {
        let b = UserKeyBundle::generate(&mut OsRng).unwrap();
        let kek = Kek::random(&mut OsRng).unwrap();
        let blob = b.seal_kek(&kek, &kek_ad(), &mut OsRng).unwrap();
        let back = UserKeyBundle::open_kek(&blob, &kek, &kek_ad()).unwrap();
        assert_eq!(back.public_keys(), b.public_keys());
        assert_eq!(back.to_plaintext(), b.to_plaintext());

        let rwk = RecoveryWrapKey::random(&mut OsRng).unwrap();
        let rad = BundleRecoveryAd {
            account_id: kek_ad().account_id,
            user_key_epoch: 1,
            recovery_gen: 1,
        };
        let blob = b.seal_recovery(&rwk, &rad, &mut OsRng).unwrap();
        let back = UserKeyBundle::open_recovery(&blob, &rwk, &rad).unwrap();
        assert_eq!(back.public_keys(), b.public_keys());
    }

    #[test]
    fn epoch_zero_draws_nothing() {
        let b = UserKeyBundle::from_seeds(
            SecretArray::from_array([1; 32]),
            SecretArray::from_array([2; 32]),
        );
        let mut rng = FixedRng::strict([vec![0; 24]]);
        let ad = BundleKekAd {
            user_key_epoch: 0,
            ..kek_ad()
        };
        assert_eq!(
            b.seal_kek(
                &Kek::from_secret(SecretArray::from_array([9; 32])),
                &ad,
                &mut rng
            ),
            Err(KeysError::InvalidEpoch)
        );
        assert!(!rng.is_exhausted(), "no nonce drawn");
    }

    #[test]
    fn rng_failure_is_reported() {
        let mut rng = FixedRng::strict([vec![0; 32]]);
        assert!(matches!(
            UserKeyBundle::generate(&mut rng),
            Err(KeysError::Rng(_))
        ));
    }

    #[test]
    fn debug_is_redacted() {
        let b = UserKeyBundle::from_seeds(
            SecretArray::from_array([0x41; 32]),
            SecretArray::from_array([0x42; 32]),
        );
        let s = format!("{b:?}");
        assert!(
            s.contains("REDACTED") && !s.contains("41") && !s.contains("42"),
            "{s}"
        );
    }
}
