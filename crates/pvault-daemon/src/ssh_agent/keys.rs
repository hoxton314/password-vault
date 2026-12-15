//! Private keys from vault items: decode the stored OpenSSH key (decrypting it if it has its own
//! passphrase), check it is the key the item claims, and sign.
//!
//! Decoded keys are `ssh_key::PrivateKey`, whose key material zeroizes on drop.

use pvault_core::model::SshKeyDetails;
use signature::Signer;
use ssh_key::encoding::Encode;
use ssh_key::{Algorithm, PrivateKey, PublicKey};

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
    /// The algorithm is not served (RSA, DSA, security keys; see the docs).
    #[error("key type not supported by the agent")]
    Unsupported,
    /// The signature could not be made.
    #[error("signing failed")]
    Sign,
}

/// Whether the agent serves keys of this algorithm: Ed25519 and ECDSA (P-256/384/521).
///
/// RSA is not served: the only `rsa` the workspace can hold is webauthn-rs's 0.10 release
/// candidate, which carries RUSTSEC-2023-0071 (timing side channel on private-key operations), so
/// it must not do private-key work here. `sk-*` keys need the hardware token, not the agent.
// SPEC-DEVIATION: data-model §2.8 lists `ssh-rsa` items; the agent lists and signs only Ed25519
// and ECDSA until an `rsa` >= 0.10.0 can join the tree (data-model §14).
pub fn supported(alg: &Algorithm) -> bool {
    matches!(alg, Algorithm::Ed25519 | Algorithm::Ecdsa { .. })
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
    if !supported(&key.algorithm()) {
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

/// Signs `data` and returns the SSH signature blob (`string alg, string sig`). Flags only select
/// RSA hashes, which we don't serve, so they are ignored like OpenSSH does for other key types.
pub fn sign(key: &PrivateKey, data: &[u8]) -> Result<Vec<u8>, KeyError> {
    if !supported(&key.algorithm()) {
        return Err(KeyError::Unsupported);
    }
    let sig = Signer::<ssh_key::Signature>::try_sign(key, data).map_err(|_| KeyError::Sign)?;
    sig.encode_vec().map_err(|_| KeyError::Sign)
}
