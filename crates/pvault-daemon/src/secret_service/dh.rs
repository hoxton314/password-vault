//! The `dh-ietf1024-sha256-aes128-cbc-pkcs7` session algorithm (Secret Service spec, "Transfer of
//! Secrets").
//!
//! What both ends do, as gnome-keyring (`daemon/dbus/gkd-secret-session.c`, `pkcs11/gkm/gkm-dh-*`,
//! `egg/egg-dh.c`) and libsecret (`libsecret/secret-session.c`, `egg/egg-dh-libgcrypt.c`) do it:
//!
//! - Group: the 1024-bit MODP group of RFC 2409 §6.2 ("Second Oakley Group"), generator 2.
//! - Public keys travel as unsigned big-endian integers with **no** leading zero bytes
//!   (`gcry_mpi_print(GCRYMPI_FMT_USG)`); either side reads any length (`gcry_mpi_scan`).
//! - The shared secret, left-padded with zeros to the prime's length (128 bytes), is the HKDF
//!   input: HKDF-SHA-256, no salt, empty info, 16 bytes out = the AES-128 key.
//! - A secret is AES-128-CBC with PKCS#7 padding; `Secret.parameters` is the random 16-byte IV.
//!
//! Where it lives: this is a local D-Bus transport fixed by freedesktop, not vault crypto, and only
//! the Linux daemon speaks it, so it sits here rather than in `pvault-core` (which would carry a
//! 1024-bit DH group into the wasm and mobile builds for nothing). The primitives are RustCrypto's
//! (`crypto-bigint`'s constant-time Montgomery exponentiation, `hkdf`, `aes`, `cbc`); nothing here
//! is home-made beyond wiring them the way the two C implementations do.
//!
//! What it protects: little on a same-machine bus (spec §7: anything that can read the bus or
//! either process sees the secret anyway). It exists because sync libsecret clients that pass a
//! NULL `GError` (gvfsd-smb) dereference it when the DH `OpenSession` fails, so a plain-only
//! service crashes them.

use aes::Aes128;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use crypto_bigint::modular::ConstMontyForm;
use crypto_bigint::{U1024, const_monty_params};
use hkdf::Hkdf;
use pvault_core::secret::SecretBytes;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// RFC 2409 §6.2, the Second Oakley Group (`ietf-ike-grp-modp-1024` in egg-dh.c), big-endian hex.
const MODP1024_HEX: &str = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF";

const_monty_params!(
    Modp1024,
    U1024,
    MODP1024_HEX,
    "The 1024-bit MODP group's prime as a constant Montgomery modulus."
);

type Fe = ConstMontyForm<Modp1024, { U1024::LIMBS }>;

/// Bytes in the prime, and so the most a public key can have.
pub const GROUP_BYTES: usize = 128;
/// AES-128 key length.
const KEY_BYTES: usize = 16;
/// AES block = IV length.
pub const IV_BYTES: usize = 16;

/// Why a DH session step failed. None of these carry secret material.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DhError {
    /// The peer's public key is 0, 1, p−1, ≥ p or longer than the group.
    #[error("invalid DH public key")]
    BadPublicKey,
    /// A private key given for a known-answer test is out of range.
    #[error("invalid DH private key")]
    BadPrivateKey,
    /// The system random generator failed.
    #[error("no randomness available")]
    Random,
    /// `parameters` is not a 16-byte IV.
    #[error("the IV must be 16 bytes")]
    BadIv,
    /// The ciphertext is empty or not whole AES blocks.
    #[error("the encrypted secret is not whole AES blocks")]
    BadLength,
    /// The PKCS#7 padding is wrong (wrong key, or a corrupted value).
    #[error("the encrypted secret does not decrypt")]
    BadPadding,
}

fn p() -> U1024 {
    U1024::from_be_hex(MODP1024_HEX)
}

/// Reads an unsigned big-endian integer of any length into the group's width.
fn parse_be(bytes: &[u8]) -> Option<U1024> {
    let start = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
    let digits = &bytes[start..];
    if digits.len() > GROUP_BYTES {
        return None;
    }
    let mut buf = Zeroizing::new([0u8; GROUP_BYTES]);
    buf[GROUP_BYTES - digits.len()..].copy_from_slice(digits);
    Some(U1024::from_be_slice(&buf[..]))
}

/// `1 < x < p − 1`: rejects the values that force the shared secret into a tiny subgroup.
fn in_range(x: &U1024) -> bool {
    let p_minus_1 = p().wrapping_sub(&U1024::ONE);
    *x > U1024::ONE && *x < p_minus_1
}

/// One side's DH key pair. The private exponent is wiped on drop.
pub struct Keypair {
    private: U1024,
    public: U1024,
}

impl Drop for Keypair {
    fn drop(&mut self) {
        self.private.zeroize();
    }
}

impl ZeroizeOnDrop for Keypair {}

impl std::fmt::Debug for Keypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keypair").finish_non_exhaustive()
    }
}

impl Keypair {
    /// A fresh key pair: a random exponent below 2^1023 (so below p, as libsecret's
    /// `egg_dh_gen_pair` makes it), from the OS generator.
    pub fn generate() -> Result<Self, DhError> {
        let mut bytes = Zeroizing::new([0u8; GROUP_BYTES]);
        loop {
            getrandom::fill(&mut bytes[..]).map_err(|_| DhError::Random)?;
            bytes[0] &= 0x7f;
            match Self::from_private_be(&bytes) {
                Ok(k) => return Ok(k),
                // Only 0 or 1 (probability 2^-1022): draw again.
                Err(DhError::BadPrivateKey) => {}
                Err(e) => return Err(e),
            }
        }
    }

    /// A key pair from a fixed exponent (known-answer tests). The exponent must be in `2..p−1`.
    #[doc(hidden)]
    pub fn from_private_be(private: &[u8; GROUP_BYTES]) -> Result<Self, DhError> {
        let x = U1024::from_be_slice(&private[..]);
        if !in_range(&x) {
            return Err(DhError::BadPrivateKey);
        }
        let g = Fe::new(&U1024::from_u8(2));
        let public = g.pow(&x).retrieve();
        Ok(Self { private: x, public })
    }

    /// The public key as it goes on the wire: big-endian, without leading zero bytes.
    pub fn public_key(&self) -> Vec<u8> {
        let be = self.public.to_be_bytes();
        let start = be.iter().position(|b| *b != 0).unwrap_or(be.len());
        be[start..].to_vec()
    }

    /// The session key shared with the holder of `peer_public` (any length, leading zeros
    /// allowed). Refuses 0, 1, p−1 and anything ≥ p.
    pub fn derive(&self, peer_public: &[u8]) -> Result<SessionKey, DhError> {
        let y = parse_be(peer_public).ok_or(DhError::BadPublicKey)?;
        if !in_range(&y) {
            return Err(DhError::BadPublicKey);
        }
        let mut shared = Fe::new(&y).pow(&self.private).retrieve();
        // Unreachable for an in-range y and exponent, but cheap: never key a session off 1 / p−1.
        if !in_range(&shared) {
            shared.zeroize();
            return Err(DhError::BadPublicKey);
        }
        // Padded to the prime's length, as egg_dh_gen_secret does.
        let mut ikm = shared.to_be_bytes();
        shared.zeroize();
        let mut key = [0u8; KEY_BYTES];
        let expanded = Hkdf::<Sha256>::new(None, &ikm).expand(&[], &mut key);
        ikm.zeroize();
        // 16 bytes is far below HKDF-SHA-256's 255 × 32 limit.
        expanded.map_err(|_| DhError::Random)?;
        Ok(SessionKey { key })
    }
}

/// An AES-128 session key. Wiped on drop; never printed.
pub struct SessionKey {
    key: [u8; KEY_BYTES],
}

impl Drop for SessionKey {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl ZeroizeOnDrop for SessionKey {}

impl std::fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SessionKey(..)")
    }
}

impl SessionKey {
    /// Encrypts `plaintext` under a fresh random IV: `(iv, ciphertext)`.
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<(Vec<u8>, Vec<u8>), DhError> {
        let mut iv = [0u8; IV_BYTES];
        getrandom::fill(&mut iv).map_err(|_| DhError::Random)?;
        Ok((iv.to_vec(), self.encrypt_with_iv(&iv, plaintext)))
    }

    /// Encrypts with a given IV (known-answer tests; use [`Self::encrypt`] otherwise).
    #[doc(hidden)]
    pub fn encrypt_with_iv(&self, iv: &[u8; IV_BYTES], plaintext: &[u8]) -> Vec<u8> {
        // PKCS#7 always adds 1..=16 bytes.
        let padded_len = (plaintext.len() / IV_BYTES + 1) * IV_BYTES;
        let mut buf = vec![0u8; padded_len];
        buf[..plaintext.len()].copy_from_slice(plaintext);
        let n = cbc::Encryptor::<Aes128>::new(&self.key.into(), iv.into())
            .encrypt_padded::<Pkcs7>(&mut buf, plaintext.len())
            .map(<[u8]>::len)
            .expect("the buffer has room for the padding");
        debug_assert_eq!(n, padded_len);
        buf
    }

    /// Decrypts a value from the peer. The plaintext comes back in wiped-on-drop memory.
    pub fn decrypt(&self, iv: &[u8], ciphertext: &[u8]) -> Result<SecretBytes, DhError> {
        let iv: &[u8; IV_BYTES] = iv.try_into().map_err(|_| DhError::BadIv)?;
        if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(IV_BYTES) {
            return Err(DhError::BadLength);
        }
        let mut buf = ciphertext.to_vec();
        let n = cbc::Decryptor::<Aes128>::new(&self.key.into(), iv.into())
            .decrypt_padded::<Pkcs7>(&mut buf)
            .map(<[u8]>::len);
        match n {
            Ok(n) => {
                // Wipe the padding bytes before shortening (they are plaintext-adjacent).
                buf[n..].zeroize();
                buf.truncate(n);
                Ok(SecretBytes::from_vec(buf))
            }
            Err(_) => {
                buf.zeroize();
                Err(DhError::BadPadding)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    // Known answers computed independently with Python's integer `pow` and the `cryptography`
    // package (HKDF-SHA256 salt=None info=b"" over the 128-byte padded secret; AES-128-CBC with
    // PKCS7), following libsecret's encoding rules. Synthetic keys and values.
    const A1: &str = "0801943b23ea3af0b48c1afc4c5905de5251679f7f2aaf9254cd826086462ec90f8595dbb1cee62f0225c662916a099e43698a80ac9ec968782ffb8dd6e9c676cbf4319edd89affca201cad7950b593db43f862fde4ccce9aa4e93a6eba285ef2a7192dfeaeab61c0bbaa7eb162bfdf0083f6bf2f73be0c7e69d20d2f2a76fc5";
    const B1: &str = "3bc281ec7d9f43ee5da4d793d2360a69a6d8a24ec4404c52e31a9b557cdb9f1fa48c306b9447b184a452f247e78e4819811677471fdbeb1febfaea1c9d6bc98d877517317ec3d8e1047eba587cd9672ccfbab52b374cc2640d4e9267c7a34460f3ea0874af7a6ecb293c27ecd543630289b98803c81ce5f8a3172d05ef07fc89";
    const B2: &str = "845933f2b17c61cb780586979c7ba614789dbb8b01cd621df2bbfdac1465ff076c6115d64239d670d769f9af14fc5178dc0247349c2d5286deb49943060e2ab2de365f4037e437ee42cff884bd7ba67bd3154f55380fd7bf26ef5776e8d0ccaf36218dda996a02bb7fce930aed47536294cbe65f596dce7a65e9b6c3d621122d";

    fn small(x: u16) -> [u8; GROUP_BYTES] {
        let mut b = [0u8; GROUP_BYTES];
        b[GROUP_BYTES - 2..].copy_from_slice(&x.to_be_bytes());
        b
    }

    #[test]
    fn known_answer_full_length() {
        let a = Keypair::from_private_be(&[0x11; GROUP_BYTES]).unwrap();
        let b = Keypair::from_private_be(&[0x22; GROUP_BYTES]).unwrap();
        assert_eq!(a.public_key(), h(A1));
        assert_eq!(b.public_key(), h(B1));
        let ka = a.derive(&b.public_key()).unwrap();
        let kb = b.derive(&a.public_key()).unwrap();
        assert_eq!(ka.key.to_vec(), h("6f539ac173773065cd8eb629e4979f02"));
        assert_eq!(ka.key, kb.key);
        let iv: [u8; 16] = std::array::from_fn(|i| i as u8);
        let ct = ka.encrypt_with_iv(&iv, b"synthetic-dh-secret");
        assert_eq!(
            ct,
            h("3b2dd911ab27cadbf02e9383925135bd46374ceccabfc0629ad38f4b6e620789")
        );
        let pt = kb.decrypt(&iv, &ct).unwrap();
        assert_eq!(pt.expose_secret(), b"synthetic-dh-secret");
    }

    /// A one-byte public key (2² = 4) and a shared secret with a leading zero byte: the wire form
    /// drops zeros, the HKDF input keeps them (padded to 128 bytes).
    #[test]
    fn known_answer_short_public_key_and_padded_secret() {
        let a = Keypair::from_private_be(&small(2)).unwrap();
        let b = Keypair::from_private_be(&small(0x04f6)).unwrap();
        assert_eq!(a.public_key(), vec![4]);
        assert_eq!(b.public_key(), h(B2));
        let k = a.derive(&b.public_key()).unwrap();
        assert_eq!(k.key.to_vec(), h("cbd52a69c0844af81f9d0e236cc969de"));
        // The peer may send leading zeros; they don't change the key.
        let mut padded = vec![0u8; GROUP_BYTES - 1];
        padded.push(4);
        assert_eq!(b.derive(&padded).unwrap().key, k.key);
        let ct = k.encrypt_with_iv(&[0xa5; 16], b"0123456789abcdef");
        assert_eq!(
            ct,
            h("d563378d0188750a64ce7162dffc99d350f404af2384ba7bf8d6f9d424e950be")
        );
    }

    #[test]
    fn random_pairs_agree_and_round_trip() {
        for len in [0usize, 1, 15, 16, 17, 100] {
            let a = Keypair::generate().unwrap();
            let b = Keypair::generate().unwrap();
            assert!(a.public_key().len() <= GROUP_BYTES);
            let ka = a.derive(&b.public_key()).unwrap();
            let kb = b.derive(&a.public_key()).unwrap();
            let msg = vec![0x5a; len];
            let (iv, ct) = ka.encrypt(&msg).unwrap();
            assert_eq!(iv.len(), IV_BYTES);
            assert_eq!(ct.len(), (len / 16 + 1) * 16);
            assert_eq!(kb.decrypt(&iv, &ct).unwrap().expose_secret(), &msg[..]);
            // Fresh IV per value.
            let (iv2, _) = ka.encrypt(&msg).unwrap();
            assert_ne!(iv, iv2);
        }
    }

    #[test]
    fn bad_public_keys_are_refused() {
        let k = Keypair::generate().unwrap();
        let prime = p().to_be_bytes().to_vec();
        let p_minus_1 = p().wrapping_sub(&U1024::ONE).to_be_bytes().to_vec();
        let p_plus_1 = p().wrapping_add(&U1024::ONE).to_be_bytes().to_vec();
        let mut too_long = vec![1u8];
        too_long.extend_from_slice(&[0u8; GROUP_BYTES]);
        for bad in [
            vec![],
            vec![0],
            vec![1],
            vec![0, 0, 1],
            p_minus_1,
            prime,
            p_plus_1,
            vec![0xff; GROUP_BYTES],
            too_long,
        ] {
            assert_eq!(k.derive(&bad).unwrap_err(), DhError::BadPublicKey);
        }
        // 2 and p−2 are allowed.
        assert!(k.derive(&[2]).is_ok());
        let p_minus_2 = p().wrapping_sub(&U1024::from_u8(2)).to_be_bytes().to_vec();
        assert!(k.derive(&p_minus_2).is_ok());
    }

    #[test]
    fn bad_private_keys_are_refused() {
        assert_eq!(
            Keypair::from_private_be(&small(0)).unwrap_err(),
            DhError::BadPrivateKey
        );
        assert_eq!(
            Keypair::from_private_be(&small(1)).unwrap_err(),
            DhError::BadPrivateKey
        );
        assert_eq!(
            Keypair::from_private_be(&[0xff; GROUP_BYTES]).unwrap_err(),
            DhError::BadPrivateKey
        );
    }

    #[test]
    fn bad_ciphertexts_are_refused() {
        let a = Keypair::generate().unwrap();
        let b = Keypair::generate().unwrap();
        let k = a.derive(&b.public_key()).unwrap();
        let (iv, ct) = k.encrypt(b"synthetic").unwrap();
        assert_eq!(k.decrypt(&iv[..15], &ct).unwrap_err(), DhError::BadIv);
        assert_eq!(k.decrypt(&[], &ct).unwrap_err(), DhError::BadIv);
        assert_eq!(k.decrypt(&iv, &[]).unwrap_err(), DhError::BadLength);
        assert_eq!(k.decrypt(&iv, &ct[..15]).unwrap_err(), DhError::BadLength);
        // A different key: the padding check fails (or, rarely, garbage that isn't the value).
        let other = b
            .derive(&Keypair::generate().unwrap().public_key())
            .unwrap();
        match other.decrypt(&iv, &ct) {
            Err(e) => assert_eq!(e, DhError::BadPadding),
            Ok(v) => assert_ne!(v.expose_secret(), b"synthetic"),
        }
        // Hand-made bad padding: the first block of a 16-zero-byte value decrypts to a block
        // ending in 0x00, which is not PKCS#7.
        let two_blocks = k.encrypt_with_iv(&[0; 16], &[0u8; 16]);
        assert_eq!(
            k.decrypt(&[0; 16], &two_blocks[..16]).unwrap_err(),
            DhError::BadPadding
        );
    }

    #[test]
    fn debug_never_shows_keys() {
        let a = Keypair::from_private_be(&[0x11; GROUP_BYTES]).unwrap();
        let k = a.derive(&[2]).unwrap();
        assert_eq!(format!("{k:?}"), "SessionKey(..)");
        assert!(!format!("{a:?}").contains("11"));
    }
}
