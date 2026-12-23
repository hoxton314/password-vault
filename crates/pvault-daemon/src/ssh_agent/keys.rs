//! Private keys from vault items: decode the stored OpenSSH key (decrypting it if it has its own
//! passphrase), check it is the key the item claims, and sign.
//!
//! Decoded keys are `ssh_key::PrivateKey`, whose key material zeroizes on drop.

use pvault_core::model::SshKeyDetails;
use pvault_core::rng::{OsRng, SecureRng};
use rsa::pkcs1v15::SigningKey;
use rsa::sha2::{Sha256, Sha512};
use signature::{RandomizedSigner, SignatureEncoding, Signer};
use ssh_key::encoding::Encode;
use ssh_key::private::{KeypairData, RsaKeypair};
use ssh_key::public::KeyData;
use ssh_key::{Algorithm, HashAlg, PrivateKey, PublicKey};

/// Why a key can't be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    /// The stored private key doesn't parse.
    #[error("stored private key does not parse")]
    Parse,
    /// The stored key is encrypted and the item has no (or a wrong) passphrase.
    #[error("stored private key is encrypted and the passphrase is missing or wrong")]
    Passphrase,
    /// The private key is not the item's public key.
    #[error("private key does not match the item's public key")]
    Mismatch,
    /// The algorithm is not served (DSA, security keys, short RSA keys; see the docs).
    #[error("key type not supported by the agent")]
    Unsupported,
    /// An RSA signature was asked for with SHA-1 (no `SSH_AGENT_RSA_SHA2_*` flag).
    #[error("RSA signature with SHA-1 asked for")]
    Sha1,
    /// The signature could not be made.
    #[error("signing failed")]
    Sign,
}

/// The shortest RSA modulus served.
const MIN_RSA_BITS: usize = 2048;

/// `SSH_AGENT_RSA_SHA2_256` and `SSH_AGENT_RSA_SHA2_512` (RFC draft ssh-agent §5.3 / OpenSSH).
const RSA_SHA2_256: u32 = 2;
const RSA_SHA2_512: u32 = 4;

/// Whether the agent serves this key: Ed25519, ECDSA (P-256/384/521), RSA of at least 2048 bits.
/// `sk-*` keys need the hardware token, not the agent.
pub fn supported(key: &KeyData) -> bool {
    match key {
        KeyData::Ed25519(_) | KeyData::Ecdsa(_) => true,
        KeyData::Rsa(k) => (k.n().as_positive_bytes()).is_some_and(|n| {
            let zeros = n.first().map_or(0, |b| b.leading_zeros() as usize);
            n.len() * 8 - zeros >= MIN_RSA_BITS
        }),
        _ => false,
    }
}

/// The RSA hash the flags of a sign request ask for (`None` for other key types, which ignore the
/// flags like OpenSSH). Never SHA-1: a request without a SHA-2 flag is refused.
pub(crate) fn rsa_hash(key: &KeyData, flags: u32) -> Result<Option<HashAlg>, KeyError> {
    match key {
        KeyData::Rsa(_) if flags & RSA_SHA2_256 != 0 => Ok(Some(HashAlg::Sha256)),
        KeyData::Rsa(_) if flags & RSA_SHA2_512 != 0 => Ok(Some(HashAlg::Sha512)),
        KeyData::Rsa(_) => Err(KeyError::Sha1),
        _ => Ok(None),
    }
}

/// Whether a login request's algorithm name fits the key: its own name, for RSA the SHA-2 ones.
pub(crate) fn fits(key: &KeyData, name: &str) -> bool {
    match (Algorithm::new(name), key) {
        (Ok(Algorithm::Rsa { hash }), KeyData::Rsa(_)) => hash.is_some(),
        (Ok(a), k) => a == k.algorithm(),
        (Err(_), _) => false,
    }
}

impl KeyError {
    /// The reason in plain words, for the owner.
    pub fn text(self) -> &'static str {
        match self {
            Self::Parse | Self::Mismatch => {
                "the stored private key is damaged or doesn't belong to its public key"
            }
            Self::Passphrase => {
                "the key has a passphrase of its own, and the one on its page is missing or wrong"
            }
            Self::Unsupported => "this kind of key isn't supported",
            Self::Sha1 => "the program asked for an outdated kind of signature (SHA-1)",
            Self::Sign => "signing failed",
        }
    }
}

/// Whether the agent can use the key with this OpenSSH one-line public key (an `ssh_key` item's
/// `public_key`). The desktop app warns on an item where it can't.
pub fn served(public_key_line: &str) -> bool {
    usable(public_key_line).is_ok()
}

/// The public key and its wire blob, or why the agent doesn't serve it.
pub(crate) fn usable(public_key_line: &str) -> Result<(PublicKey, Vec<u8>), KeyError> {
    let (public, blob) = public_blob(public_key_line).ok_or(KeyError::Parse)?;
    if !supported(public.key_data()) {
        return Err(KeyError::Unsupported);
    }
    Ok((public, blob))
}

/// The wire blob of an OpenSSH one-line public key (the item overview's `public_key`).
pub fn public_blob(openssh_line: &str) -> Option<(PublicKey, Vec<u8>)> {
    let pk = PublicKey::from_openssh(openssh_line.trim()).ok()?;
    let blob = pk.key_data().encode_vec().ok()?;
    Some((pk, blob))
}

/// Decodes the item's private key. Slow when the stored key is passphrase-encrypted
/// (bcrypt-pbkdf): call it on a blocking thread.
pub fn load(details: &SshKeyDetails, expected_blob: &[u8]) -> Result<PrivateKey, KeyError> {
    let bytes = details.private_key.expose_secret();
    let parsed = if bytes.trim_ascii_start().starts_with(b"-----BEGIN") {
        PrivateKey::from_openssh(bytes)
    } else {
        PrivateKey::from_bytes(bytes)
    }
    .map_err(|_| KeyError::Parse)?;
    let key = if parsed.is_encrypted() {
        let pass = details.passphrase.as_ref().ok_or(KeyError::Passphrase)?;
        parsed
            .decrypt(pass.expose_secret().as_bytes())
            .map_err(|_| KeyError::Passphrase)?
    } else {
        parsed
    };
    if !supported(key.public_key().key_data()) {
        return Err(KeyError::Unsupported);
    }
    let blob = key
        .public_key()
        .key_data()
        .encode_vec()
        .map_err(|_| KeyError::Parse)?;
    if blob != expected_blob {
        return Err(KeyError::Mismatch);
    }
    Ok(key)
}

/// Signs `data` and returns the SSH signature blob (`string alg, string sig`). `flags` are the sign
/// request's: they choose the RSA hash and nothing else.
pub fn sign(key: &PrivateKey, data: &[u8], flags: u32) -> Result<Vec<u8>, KeyError> {
    let public = key.public_key().key_data();
    if !supported(public) {
        return Err(KeyError::Unsupported);
    }
    let sig = match (key.key_data(), rsa_hash(public, flags)?) {
        (KeypairData::Rsa(k), Some(HashAlg::Sha256)) => {
            rsa_signature(HashAlg::Sha256, sign_rsa::<Sha256>(k, data)?)?
        }
        (KeypairData::Rsa(k), Some(HashAlg::Sha512)) => {
            rsa_signature(HashAlg::Sha512, sign_rsa::<Sha512>(k, data)?)?
        }
        (KeypairData::Rsa(_), _) => return Err(KeyError::Sha1),
        _ => Signer::<ssh_key::Signature>::try_sign(key, data).map_err(|_| KeyError::Sign)?,
    };
    sig.encode_vec().map_err(|_| KeyError::Sign)
}

fn rsa_signature(hash: HashAlg, bytes: Vec<u8>) -> Result<ssh_key::Signature, KeyError> {
    ssh_key::Signature::new(Algorithm::Rsa { hash: Some(hash) }, bytes).map_err(|_| KeyError::Sign)
}

/// PKCS#1 v1.5 with random blinding (`ssh-key`'s own signer doesn't blind).
fn sign_rsa<D>(key: &RsaKeypair, data: &[u8]) -> Result<Vec<u8>, KeyError>
where
    D: rsa::sha2::Digest + rsa::sha2::digest::const_oid::AssociatedOid,
{
    let key = SigningKey::<D>::try_from(key).map_err(|_| KeyError::Sign)?;
    let sig = OsRng
        .with_crypto_rng(|rng| key.try_sign_with_rng(rng, data))
        .map_err(|_| KeyError::Sign)?
        .map_err(|_| KeyError::Sign)?;
    Ok(sig.to_vec())
}
