//! Server-side TCG credential activation: `MakeCredential` (TPM 2.0 Library Part 1, rev 1.59,
//! §24 "Credential Protection", with §11.4.10.2 KDFa, §11.4.10.3 KDFe, Annex B.10.4 RSA and C.6.4
//! ECC secret sharing). The owner's explicit, scoped exception to "no home-made cryptography" (D84
//! GAP-ATT-3c): a standard protocol built from maintained primitive crates:
//!
//! - KDFa = NIST SP 800-108 counter-mode KDF with HMAC (`kbkdf`, RustCrypto): `[i]32 ‖ Label ‖ 0x00
//!   ‖ ContextU ‖ ContextV ‖ [L]32`, exactly TPM KDFa;
//! - KDFe = NIST SP 800-56A concatenation KDF (`H([i]32 ‖ Z ‖ Label ‖ 0x00 ‖ PartyU ‖ PartyV)`),
//!   written out here: one hash round per digest of output;
//! - AES-CFB (`aes` + `cfb-mode`), IV zero; HMAC (`hmac`); RSA-OAEP with label `"IDENTITY\0"`
//!   (`rsa` through `crypto-glue`); ECDH P-256 (`p256` / `elliptic-curve`).
//!
//! What it produces, for an EK public key, the AK's Name and a fresh 32-byte secret:
//! - `seed`: RSA: random bytes of the EK `nameAlg` digest size, RSA-OAEP-encrypted to the EK;
//!   ECC: KDFe over the ECDH of an ephemeral key with the EK, the ephemeral point is sent;
//! - `symKey = KDFa(nameAlg, seed, "STORAGE", Name, ε, symBits)`;
//! - `encIdentity = AES-CFB(symKey, IV = 0, TPM2B_DIGEST(secret))`;
//! - `HMACkey = KDFa(nameAlg, seed, "INTEGRITY", ε, ε, digestBits)`;
//! - `outerHMAC = HMAC(HMACkey, encIdentity ‖ Name)`;
//! - `credentialBlob = TPM2B_ID_OBJECT(TPM2B_DIGEST(outerHMAC) ‖ encIdentity)`,
//!   `secret = TPM2B_ENCRYPTED_SECRET(…)`.
//!
//! Only the TPM holding the EK private key can recover `seed`, and `TPM2_ActivateCredential` only
//! releases the secret if the object named `Name` (the AK) is loaded in that same TPM.
//!
//! Test vectors: google/go-tpm `legacy/tpm2/credactivation` (RSA, deterministic), and vectors from an
//! independent Python generator on pyca/cryptography (`tests/vectors/gen/tpm_credential_vectors.py`:
//! SP 800-108 / SP 800-56A ConcatKDF, OAEP, AES-CFB, HMAC), see `tests/tpm_credential.rs`.

use aes::cipher::KeyIvInit;
use hmac::{Hmac, KeyInit, Mac};
use kbkdf::{Counter, Kbkdf, Params};
use sha2::{Digest, Sha256};

use super::wire::{self, KeyParams, Public, WireError};

/// What failed (never secret material).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialError {
    /// The EK public area isn't a supported storage key (RSA-2048+/OAEP or ECC P-256, nameAlg
    /// SHA-256, AES-128/256-CFB symmetric).
    UnsupportedEk,
    /// A primitive refused its input.
    Crypto,
}

impl From<WireError> for CredentialError {
    fn from(_: WireError) -> Self {
        Self::UnsupportedEk
    }
}

/// The two blobs the client passes to `TPM2_ActivateCredential`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credential {
    /// `TPM2B_ID_OBJECT`.
    pub credential_blob: Vec<u8>,
    /// `TPM2B_ENCRYPTED_SECRET`.
    pub encrypted_secret: Vec<u8>,
}

struct Out16;
impl aes::cipher::KeySizeUser for Out16 {
    type KeySize = aes::cipher::consts::U16;
}
struct Out32;
impl aes::cipher::KeySizeUser for Out32 {
    type KeySize = aes::cipher::consts::U32;
}

type HmacSha256 = Hmac<Sha256>;

/// KDFa with SHA-256 (Part 1 §11.4.10.2), `bits` = 128 or 256.
pub fn kdfa_sha256(
    key: &[u8],
    label: &str,
    context_u: &[u8],
    context_v: &[u8],
    bits: u16,
) -> Result<Vec<u8>, CredentialError> {
    let mut context = Vec::with_capacity(context_u.len() + context_v.len());
    context.extend_from_slice(context_u);
    context.extend_from_slice(context_v);
    let params = Params::builder(key)
        .with_label(label.as_bytes())
        .with_context(&context)
        .use_l(true)
        .use_separator(true)
        .use_counter(true)
        .build();
    match bits {
        128 => Counter::<HmacSha256, Out16>::default()
            .derive(params)
            .map(|a| a.to_vec())
            .map_err(|_| CredentialError::Crypto),
        256 => Counter::<HmacSha256, Out32>::default()
            .derive(params)
            .map(|a| a.to_vec())
            .map_err(|_| CredentialError::Crypto),
        _ => Err(CredentialError::Crypto),
    }
}

/// KDFe with SHA-256 for 256 bits of output (Part 1 §11.4.10.3; one round):
/// `SHA-256([1]32 ‖ Z ‖ label ‖ 0x00 ‖ PartyUInfo ‖ PartyVInfo)`.
pub fn kdfe_sha256_256(z: &[u8], label: &str, party_u: &[u8], party_v: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(1u32.to_be_bytes());
    h.update(z);
    h.update(label.as_bytes());
    h.update([0u8]);
    h.update(party_u);
    h.update(party_v);
    h.finalize().into()
}

fn tpm2b(b: &[u8]) -> Result<Vec<u8>, CredentialError> {
    let n = u16::try_from(b.len()).map_err(|_| CredentialError::Crypto)?;
    let mut v = n.to_be_bytes().to_vec();
    v.extend_from_slice(b);
    Ok(v)
}

/// Randomness for one `MakeCredential`: the RSA path draws 32 (seed) + 32 (OAEP) bytes, the ECC path
/// 32 bytes for the ephemeral scalar (redrawn while it isn't a valid scalar).
pub trait CredentialRng {
    /// Fills `buf`.
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), CredentialError>;
}

/// A replay of pre-drawn bytes as the RNG `rsa` asks for (OAEP's seed).
struct Replay<'a>(&'a [u8]);

impl rand_core::TryRng for Replay<'_> {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        // OAEP asks for exactly hLen bytes once; anything beyond the pre-drawn bytes would be a
        // change in the `rsa` crate, so it gets an obviously-wrong all-zero tail that the vectors
        // catch, never silently weak randomness in production (the caller draws 32, hLen is 32).
        let n = dst.len().min(self.0.len());
        dst[..n].copy_from_slice(&self.0[..n]);
        dst[n..].fill(0);
        self.0 = &self.0[n..];
        Ok(())
    }
}
impl rand_core::TryCryptoRng for Replay<'_> {}

/// `MakeCredential` for the EK `ek_public_area` (`TPMT_PUBLIC`), the AK's Name and `secret`.
pub fn make_credential(
    ek_public_area: &[u8],
    ak_name: &[u8],
    secret: &[u8],
    rng: &mut dyn CredentialRng,
) -> Result<Credential, CredentialError> {
    let ek = wire::parse_public(ek_public_area)?;
    make_credential_parsed(&ek, ak_name, secret, rng, None)
}

/// [`make_credential`] on a parsed EK; `rsa_seed_len` overrides the RSA seed length (the go-tpm
/// vectors use 16 bytes; Part 1 B.10.4 and tpm2-tools use the `nameAlg` digest size, 32).
pub fn make_credential_parsed(
    ek: &Public,
    ak_name: &[u8],
    secret: &[u8],
    rng: &mut dyn CredentialRng,
    rsa_seed_len: Option<usize>,
) -> Result<Credential, CredentialError> {
    if ek.name_alg != wire::ALG_SHA256
        || ek.symmetric.aes_bits == 0
        || ek.attributes & wire::attr::DECRYPT == 0
        || ek.attributes & wire::attr::RESTRICTED == 0
    {
        return Err(CredentialError::UnsupportedEk);
    }
    let (seed, encrypted_secret) = match &ek.key {
        KeyParams::Rsa {
            exponent, modulus, ..
        } => rsa_seed(*exponent, modulus, rng, rsa_seed_len.unwrap_or(32))?,
        KeyParams::Ecc { curve, x, y } => {
            if *curve != wire::ECC_NIST_P256 {
                return Err(CredentialError::UnsupportedEk);
            }
            ecc_seed(x, y, rng)?
        }
    };
    wrap(
        &seed,
        ek.symmetric.aes_bits,
        ak_name,
        secret,
        encrypted_secret,
    )
}

/// The part after the seed (§24.4–§24.5), separate for the vectors.
pub fn wrap(
    seed: &[u8],
    sym_bits: u16,
    ak_name: &[u8],
    secret: &[u8],
    encrypted_secret_inner: Vec<u8>,
) -> Result<Credential, CredentialError> {
    let sym_key = kdfa_sha256(seed, "STORAGE", ak_name, &[], sym_bits)?;
    let mut enc_identity = tpm2b(secret)?;
    let iv = [0u8; 16];
    match sym_bits {
        128 => cfb_mode::Encryptor::<aes::Aes128>::new_from_slices(&sym_key, &iv)
            .map_err(|_| CredentialError::Crypto)?
            .encrypt(&mut enc_identity),
        256 => cfb_mode::Encryptor::<aes::Aes256>::new_from_slices(&sym_key, &iv)
            .map_err(|_| CredentialError::Crypto)?
            .encrypt(&mut enc_identity),
        _ => return Err(CredentialError::UnsupportedEk),
    }
    let hmac_key = kdfa_sha256(seed, "INTEGRITY", &[], &[], 256)?;
    let mut mac =
        <HmacSha256 as KeyInit>::new_from_slice(&hmac_key).map_err(|_| CredentialError::Crypto)?;
    mac.update(&enc_identity);
    mac.update(ak_name);
    let outer = mac.finalize().into_bytes();
    let mut id_object = tpm2b(&outer)?;
    id_object.extend_from_slice(&enc_identity);
    Ok(Credential {
        credential_blob: tpm2b(&id_object)?,
        encrypted_secret: tpm2b(&encrypted_secret_inner)?,
    })
}

fn rsa_seed(
    exponent: u32,
    modulus: &[u8],
    rng: &mut dyn CredentialRng,
    seed_len: usize,
) -> Result<(Vec<u8>, Vec<u8>), CredentialError> {
    use crypto_glue::rsa::{BigUint, Oaep, RS256PublicKey, Sha256 as OaepSha256};
    let e = if exponent == 0 { 65_537 } else { exponent };
    let n = BigUint::from_be_slice_vartime(modulus);
    let key = RS256PublicKey::new(n, BigUint::from(u64::from(e)))
        .map_err(|_| CredentialError::UnsupportedEk)?;
    let mut seed = vec![0u8; seed_len];
    rng.fill(&mut seed)?;
    let mut oaep_rand = [0u8; 32];
    rng.fill(&mut oaep_rand)?;
    let padding = Oaep::<OaepSha256>::new_with_label(&b"IDENTITY\0"[..]);
    let enc = key
        .encrypt(&mut Replay(&oaep_rand), padding, &seed)
        .map_err(|_| CredentialError::Crypto)?;
    Ok((seed, enc))
}

fn ecc_seed(
    ek_x: &[u8],
    ek_y: &[u8],
    rng: &mut dyn CredentialRng,
) -> Result<(Vec<u8>, Vec<u8>), CredentialError> {
    use p256::elliptic_curve::sec1::ToSec1Point;
    if ek_x.len() != 32 || ek_y.len() != 32 {
        return Err(CredentialError::UnsupportedEk);
    }
    let mut sec1 = vec![0x04];
    sec1.extend_from_slice(ek_x);
    sec1.extend_from_slice(ek_y);
    let ek_point =
        p256::PublicKey::from_sec1_bytes(&sec1).map_err(|_| CredentialError::UnsupportedEk)?;
    let scalar = loop {
        let mut b = [0u8; 32];
        rng.fill(&mut b)?;
        if let Ok(s) = p256::NonZeroScalar::try_from(&b[..]) {
            break s;
        }
    };
    let (seed, eph) = ecc_seed_with(&ek_point, &scalar, ek_x)?;
    let p = eph.to_sec1_point(false);
    let x = p.x().ok_or(CredentialError::Crypto)?;
    let y = p.y().ok_or(CredentialError::Crypto)?;
    let mut enc = tpm2b(x)?;
    enc.extend(tpm2b(y)?);
    Ok((seed, enc))
}

/// The ECC seed for a given ephemeral scalar (exposed for the vectors): `Z` = x of `d·EK`,
/// `seed = KDFe(SHA-256, Z, "IDENTITY", ephemeral.x, EK.x, 256)`.
pub fn ecc_seed_with(
    ek: &p256::PublicKey,
    ephemeral: &p256::NonZeroScalar,
    ek_x: &[u8],
) -> Result<(Vec<u8>, p256::PublicKey), CredentialError> {
    use p256::elliptic_curve::sec1::ToSec1Point;
    let eph_pub = p256::PublicKey::from_secret_scalar(ephemeral);
    let shared = p256::elliptic_curve::ecdh::diffie_hellman(ephemeral, ek.as_affine());
    let eph_x = eph_pub.to_sec1_point(false);
    let ex = eph_x.x().ok_or(CredentialError::Crypto)?;
    let seed = kdfe_sha256_256(shared.raw_secret_bytes(), "IDENTITY", ex, ek_x);
    Ok((seed.to_vec(), eph_pub))
}
