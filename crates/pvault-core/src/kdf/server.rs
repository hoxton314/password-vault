//! Server-side slow hashes (crypto.md §2.4, §7.1, OPEN-3): `AuthHash = Argon2id(AuthKey, server_salt,
//! 19 456 KiB, t=2, p=1)` and `RecoveryAuthHash` the same over `RecoveryAuthKey`, stored as PHC strings.
//! **No pepper** (D32).
//!
//! The server calls these; clients never do. `AuthKey` has 256 bits, so the slow hash is only defence
//! in depth against someone guessing `MP` from a stolen `AuthHash` (§2.4).

use argon2::password_hash::phc::{Output, ParamsString, PasswordHash, Salt};
use argon2::{ARGON2ID_IDENT, Params};
use subtle::ConstantTimeEq;

use super::argon::{ArgonFailure, argon2id};
use super::{AuthKey, RecoveryAuthKey};
use crate::encoding::KEY_LEN;
use crate::rng::{RngError, SecureRng};

/// Server hash memory, KiB (OPEN-3: 19 MiB).
pub const SERVER_M_KIB: u32 = 19_456;
/// Server hash iterations (OPEN-3).
pub const SERVER_T: u32 = 2;
/// Server hash lanes.
pub const SERVER_P: u32 = 1;
/// `server_salt` length (crypto.md §2.4: 16 B, server RNG).
pub const SERVER_SALT_LEN: usize = 16;

/// Argon2 version 0x13 as written in PHC strings.
const PHC_VERSION: u32 = 19;

/// Hashing or verifying an `AuthHash` / `RecoveryAuthHash` failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AuthHashError {
    /// The key doesn't match the stored hash.
    #[error("key does not match")]
    Mismatch,
    /// The stored string isn't an Argon2id v19 PHC string with exactly the server parameters
    /// ([`SERVER_M_KIB`], [`SERVER_T`], [`SERVER_P`]), a 16-byte salt and a 32-byte hash.
    #[error("stored hash is malformed or uses other parameters")]
    Malformed,
    /// Argon2id's working memory couldn't be allocated.
    #[error("not enough memory for the hash")]
    OutOfMemory,
    /// The RNG failed while drawing the salt.
    #[error(transparent)]
    Rng(#[from] RngError),
}

impl AuthHashError {
    /// Stable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Mismatch => "auth_hash_mismatch",
            Self::Malformed => "auth_hash_malformed",
            Self::OutOfMemory => "kdf_out_of_memory",
            Self::Rng(_) => "rng_failed",
        }
    }
}

fn raw(
    key: &[u8; KEY_LEN],
    salt: &[u8],
) -> Result<crate::secret::SecretArray<KEY_LEN>, AuthHashError> {
    argon2id(key, salt, SERVER_M_KIB, SERVER_T, SERVER_P).map_err(|e| match e {
        ArgonFailure::OutOfMemory => AuthHashError::OutOfMemory,
        ArgonFailure::Rejected => AuthHashError::Malformed,
    })
}

fn hash<R: SecureRng>(key: &[u8; KEY_LEN], rng: &mut R) -> Result<String, AuthHashError> {
    let salt = rng.array::<SERVER_SALT_LEN>()?;
    let out = raw(key, &salt)?;
    let params = Params::new(SERVER_M_KIB, SERVER_T, SERVER_P, Some(KEY_LEN))
        .map_err(|_| AuthHashError::Malformed)?;
    let phc = PasswordHash {
        algorithm: ARGON2ID_IDENT,
        version: Some(PHC_VERSION),
        params: ParamsString::try_from(&params).map_err(|_| AuthHashError::Malformed)?,
        salt: Some(Salt::new(&salt).map_err(|_| AuthHashError::Malformed)?),
        hash: Some(Output::new(out.expose_secret()).map_err(|_| AuthHashError::Malformed)?),
    };
    Ok(phc.to_string())
}

fn verify(key: &[u8; KEY_LEN], stored: &str) -> Result<(), AuthHashError> {
    let phc = PasswordHash::new(stored).map_err(|_| AuthHashError::Malformed)?;
    if phc.algorithm != ARGON2ID_IDENT || phc.version != Some(PHC_VERSION) {
        return Err(AuthHashError::Malformed);
    }
    let params = Params::try_from(&phc).map_err(|_| AuthHashError::Malformed)?;
    if params.m_cost() != SERVER_M_KIB
        || params.t_cost() != SERVER_T
        || params.p_cost() != SERVER_P
        || !params.keyid().is_empty()
        || !params.data().is_empty()
    {
        return Err(AuthHashError::Malformed);
    }
    let salt = phc.salt.ok_or(AuthHashError::Malformed)?;
    let expected = phc.hash.ok_or(AuthHashError::Malformed)?;
    if salt.as_ref().len() != SERVER_SALT_LEN || expected.len() != KEY_LEN {
        return Err(AuthHashError::Malformed);
    }
    let actual = raw(key, salt.as_ref())?;
    if bool::from(actual.expose_secret()[..].ct_eq(expected.as_bytes())) {
        Ok(())
    } else {
        Err(AuthHashError::Mismatch)
    }
}

/// `AuthHash` (crypto.md §2.4): Argon2id over `AuthKey` with a fresh 16-byte `server_salt` (one draw),
/// as a PHC string `$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>`.
pub fn auth_hash<R: SecureRng>(auth_key: &AuthKey, rng: &mut R) -> Result<String, AuthHashError> {
    hash(auth_key.expose_secret(), rng)
}

/// Verifies an `AuthKey` against a stored `AuthHash`, comparing in constant time.
pub fn verify_auth_hash(auth_key: &AuthKey, stored: &str) -> Result<(), AuthHashError> {
    verify(auth_key.expose_secret(), stored)
}

/// `RecoveryAuthHash` (crypto.md §7.1): as [`auth_hash`], over `RecoveryAuthKey`.
pub fn recovery_auth_hash<R: SecureRng>(
    recovery_auth_key: &RecoveryAuthKey,
    rng: &mut R,
) -> Result<String, AuthHashError> {
    hash(recovery_auth_key.expose_secret(), rng)
}

/// Verifies a `RecoveryAuthKey` against a stored `RecoveryAuthHash`, comparing in constant time.
pub fn verify_recovery_auth_hash(
    recovery_auth_key: &RecoveryAuthKey,
    stored: &str,
) -> Result<(), AuthHashError> {
    verify(recovery_auth_key.expose_secret(), stored)
}

/// One Argon2id at the server parameters whose result is thrown away. Every endpoint that verifies an
/// `AuthKey` runs this when the account is unknown, so the timing doesn't reveal account existence
/// (crypto.md §2.4). `input` is whatever key the request carried (any 32 bytes).
pub fn dummy_verify(input: &[u8; KEY_LEN]) -> Result<(), AuthHashError> {
    const DUMMY_SALT: [u8; SERVER_SALT_LEN] = [0u8; SERVER_SALT_LEN];
    raw(input, &DUMMY_SALT).map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::FixedRng;
    use crate::secret::SecretArray;

    #[test]
    fn hash_then_verify() {
        let key = AuthKey::from_secret(SecretArray::from_array([0x42; 32]));
        let mut rng = FixedRng::new([vec![0x24; 16]]);
        let phc = auth_hash(&key, &mut rng).unwrap();
        assert!(phc.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"), "{phc}");
        assert_eq!(verify_auth_hash(&key, &phc), Ok(()));
        let other = AuthKey::from_secret(SecretArray::from_array([0x43; 32]));
        assert_eq!(verify_auth_hash(&other, &phc), Err(AuthHashError::Mismatch));
        assert_eq!(
            verify_auth_hash(
                &key,
                "$argon2i$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            ),
            Err(AuthHashError::Malformed)
        );
        assert_eq!(
            verify_auth_hash(&key, "nonsense"),
            Err(AuthHashError::Malformed)
        );
        assert_eq!(dummy_verify(&[0; 32]), Ok(()));
    }
}
