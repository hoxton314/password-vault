//! The server's randomness (ids, challenges, session tokens, ceremony ids), injectable so tests can
//! seed it. Production uses the core's OS RNG ([`OsServerRng`]). Calls into `pvault-core` that take a
//! `SecureRng` (e.g. `kdf::server::auth_hash` drawing a salt) use `pvault_core::rng::OsRng` directly.

use pvault_core::rng::{OsRng, SecureRng};

use crate::error::{ApiError, ApiResult};

/// A random source for server-generated values. `fill` must be a CSPRNG in production.
pub trait ServerRng: Send + Sync + 'static {
    /// Fills `buf` entirely, or fails.
    fn fill(&self, buf: &mut [u8]) -> ApiResult<()>;
}

/// `N` random bytes.
pub fn random_array<const N: usize>(rng: &dyn ServerRng) -> ApiResult<[u8; N]> {
    let mut out = [0u8; N];
    rng.fill(&mut out)?;
    Ok(out)
}

/// The OS CSPRNG through `pvault_core::rng::OsRng` (getrandom).
#[derive(Debug, Clone, Copy, Default)]
pub struct OsServerRng;

impl ServerRng for OsServerRng {
    fn fill(&self, buf: &mut [u8]) -> ApiResult<()> {
        OsRng.try_fill(buf).map_err(|_| {
            tracing::error!("OS RNG failure");
            ApiError::internal()
        })
    }
}
