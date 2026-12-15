//! The one Argon2id call (RFC 9106, version 0x13) used by the client KDF and the server hashes.

use argon2::{Algorithm, Argon2, Block, Params, Version};
use zeroize::Zeroizing;

use crate::encoding::KEY_LEN;
use crate::secret::SecretArray;

/// Why a raw Argon2id call failed. Mapped to each caller's own error type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ArgonFailure {
    /// The working memory couldn't be allocated (the call returns an error instead of aborting).
    OutOfMemory,
    /// `argon2` refused the parameters or inputs (only reachable with unchecked parameters).
    Rejected,
}

/// `Argon2id(P = pwd, S = salt, m = m_kib, t, p, K = empty, X = empty, T = 32)` into a fresh secret.
///
/// The working memory (`m_kib` KiB) is allocated here with `try_reserve_exact`, so an allocation
/// failure (WASM, a small phone) is an error, not an abort, and it is **zeroized before it is freed**:
/// `argon2`'s own `hash_password_into` frees its blocks without wiping them even with its `zeroize`
/// feature, and the last blocks are enough to recompute the output (crypto.md §11).
pub(crate) fn argon2id(
    pwd: &[u8],
    salt: &[u8],
    m_kib: u32,
    t: u32,
    p: u32,
) -> Result<SecretArray<KEY_LEN>, ArgonFailure> {
    let params = Params::new(m_kib, t, p, Some(KEY_LEN)).map_err(|_| ArgonFailure::Rejected)?;
    let blocks = params.block_count();
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut memory: Zeroizing<Vec<Block>> = Zeroizing::new(Vec::new());
    memory
        .try_reserve_exact(blocks)
        .map_err(|_| ArgonFailure::OutOfMemory)?;
    memory.resize(blocks, Block::default());

    let mut out = SecretArray::<KEY_LEN>::zeroed();
    argon
        .hash_password_into_with_memory(pwd, salt, out.expose_secret_mut(), memory.as_mut_slice())
        .map_err(|_| ArgonFailure::Rejected)?;
    Ok(out)
}
