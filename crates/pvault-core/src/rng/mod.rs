//! The one source of randomness in the core (crypto.md §12).
//!
//! Every construction that draws randomness takes `rng: &mut R` with `R: SecureRng`:
//!
//! - Production code passes [`OsRng`]: the OS CSPRNG through `getrandom` 0.4 (on
//!   `wasm32-unknown-unknown` that is `crypto.getRandomValues`, enabled by the `wasm_js` feature in
//!   `pvault-wasm` only). No userspace PRNG, no seeding. On error the operation fails; there is no
//!   fallback.
//! - Test vectors pass `FixedRng`, which replays the `"rng"` array of a vector (crypto.md §13). It
//!   exists only under `cfg(test)` or the non-default `test-vectors` feature.
//!
//! The trait is sealed: no other generator can be plugged in.
//!
//! Library calls that want a `rand_core` generator (HPKE seal, X-Wing/ML-KEM, Ed25519 key generation)
//! get one through [`SecureRng::with_crypto_rng`], which keeps the "fail on RNG error" rule even though
//! those APIs take an infallible `CryptoRng`.
//!
//! **Draw order is part of the vector format.** A construction must draw its randomness in the order
//! its spec section lists it (e.g. key, then nonce), and document that order next to the function, so
//! a vector's `"rng"` entries line up with the draws.

use core::convert::Infallible;

use crate::secret::{SecretArray, SecretBytes};

/// Randomness was unavailable. The operation that needed it failed and released nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RngError {
    /// The OS generator returned an error.
    #[error("the operating system's random number generator failed")]
    Os,
    /// Test RNG: the vector's `"rng"` entries ran out.
    #[error("test rng exhausted: {requested} more bytes requested")]
    Exhausted {
        /// Bytes asked for by the failing draw.
        requested: usize,
    },
    /// Test RNG in strict mode: a draw didn't match the length of the next `"rng"` entry.
    #[error("test rng draw of {requested} bytes, but the next entry has {expected}")]
    DrawMismatch {
        /// Length of the next entry.
        expected: usize,
        /// Bytes asked for.
        requested: usize,
    },
}

impl RngError {
    /// Stable snake_case code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Os => "rng_failed",
            Self::Exhausted { .. } => "rng_exhausted",
            Self::DrawMismatch { .. } => "rng_draw_mismatch",
        }
    }
}

mod sealed {
    pub trait Sealed {}
}

/// A cryptographically secure random source: [`OsRng`], or `FixedRng` in tests. Sealed.
pub trait SecureRng: sealed::Sealed {
    /// Fills `dest` entirely, or fails.
    fn try_fill(&mut self, dest: &mut [u8]) -> Result<(), RngError>;

    /// `N` random bytes for public values: nonces, salts, ids, STREAM prefixes.
    fn array<const N: usize>(&mut self) -> Result<[u8; N], RngError> {
        let mut out = [0u8; N];
        self.try_fill(&mut out)?;
        Ok(out)
    }

    /// `N` random secret bytes (a key), filled in place on the heap so no stack copy is left.
    fn secret_array<const N: usize>(&mut self) -> Result<SecretArray<N>, RngError> {
        let mut out = SecretArray::<N>::zeroed();
        self.try_fill(out.expose_secret_mut())?;
        Ok(out)
    }

    /// `len` random secret bytes.
    fn secret_bytes(&mut self, len: usize) -> Result<SecretBytes, RngError> {
        let mut out = SecretBytes::zeroed(len);
        self.try_fill(out.expose_secret_mut())?;
        Ok(out)
    }

    /// Runs `f` with a `rand_core` [`CryptoRng`](rand_core::CryptoRng) view of this generator, for
    /// library APIs that take one (`hpke::single_shot_seal`, `ed25519_dalek::SigningKey::generate`, …).
    ///
    /// Those APIs can't report an RNG failure, so the bridge latches the first error, hands out
    /// zero bytes from then on, and this function returns `Err` **instead of** `f`'s result, which is
    /// dropped (and zeroized, if it holds secrets). Never smuggle a value out of `f` by any other route
    /// (a captured `&mut`, a side effect): only the returned value is guarded.
    fn with_crypto_rng<T>(
        &mut self,
        f: impl FnOnce(&mut CryptoRngBridge<'_, Self>) -> T,
    ) -> Result<T, RngError>
    where
        Self: Sized,
    {
        let mut bridge = CryptoRngBridge {
            inner: self,
            error: None,
        };
        let out = f(&mut bridge);
        match bridge.error {
            None => Ok(out),
            Some(e) => {
                drop(out);
                Err(e)
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------------

/// The OS CSPRNG via `getrandom` 0.4. Zero-sized; construct it as `OsRng`.
#[derive(Debug, Clone, Copy, Default)]
pub struct OsRng;

impl sealed::Sealed for OsRng {}

impl SecureRng for OsRng {
    fn try_fill(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        getrandom::fill(dest).map_err(|_| RngError::Os)
    }
}

// ---------------------------------------------------------------------------------------------------

/// A `rand_core` generator backed by a [`SecureRng`]; only exists inside
/// [`SecureRng::with_crypto_rng`].
pub struct CryptoRngBridge<'a, R: SecureRng> {
    inner: &'a mut R,
    error: Option<RngError>,
}

impl<R: SecureRng> CryptoRngBridge<'_, R> {
    fn fill(&mut self, dest: &mut [u8]) {
        if self.error.is_none() {
            match self.inner.try_fill(dest) {
                Ok(()) => return,
                Err(e) => self.error = Some(e),
            }
        }
        // Failed now or earlier: the result of this operation will be discarded.
        dest.fill(0);
    }
}

impl<R: SecureRng> rand_core::TryRng for CryptoRngBridge<'_, R> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut b = [0u8; 4];
        self.fill(&mut b);
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0u8; 8];
        self.fill(&mut b);
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        self.fill(dst);
        Ok(())
    }
}

impl<R: SecureRng> rand_core::TryCryptoRng for CryptoRngBridge<'_, R> {}

// ---------------------------------------------------------------------------------------------------

/// Deterministic generator for test vectors: replays a vector's `"rng"` entries (crypto.md §13).
///
/// Two modes:
///
/// - [`new`](Self::new) (stream): the entries are concatenated and read front to back, whatever the
///   draw sizes. Use it when a library draws internally in sizes we don't control (HPKE, X-Wing).
/// - [`strict`](Self::strict): every draw must take exactly the next entry, same length. Use it for our
///   own constructions, so a swapped key/nonce order fails loudly.
///
/// After the operation, check [`is_exhausted`](Self::is_exhausted): a vector must use all its entries.
///
/// Only compiled under `cfg(test)` or the `test-vectors` feature; release builds never enable it.
#[cfg(any(test, feature = "test-vectors"))]
#[derive(Debug, Clone)]
pub struct FixedRng {
    entries: Vec<Vec<u8>>,
    /// Index of the current entry and offset inside it.
    entry: usize,
    offset: usize,
    strict: bool,
}

#[cfg(any(test, feature = "test-vectors"))]
impl FixedRng {
    /// Stream mode over `entries`.
    pub fn new<I, B>(entries: I) -> Self
    where
        I: IntoIterator<Item = B>,
        B: Into<Vec<u8>>,
    {
        Self {
            entries: entries.into_iter().map(Into::into).collect(),
            entry: 0,
            offset: 0,
            strict: false,
        }
    }

    /// Strict mode over `entries`: one draw per entry, lengths must match.
    pub fn strict<I, B>(entries: I) -> Self
    where
        I: IntoIterator<Item = B>,
        B: Into<Vec<u8>>,
    {
        Self {
            strict: true,
            ..Self::new(entries)
        }
    }

    /// Bytes not drawn yet.
    pub fn remaining(&self) -> usize {
        let rest: usize = self.entries.iter().skip(self.entry).map(Vec::len).sum();
        rest - self.offset
    }

    /// Whether every entry has been drawn completely.
    pub fn is_exhausted(&self) -> bool {
        self.remaining() == 0
    }
}

#[cfg(any(test, feature = "test-vectors"))]
impl sealed::Sealed for FixedRng {}

#[cfg(any(test, feature = "test-vectors"))]
impl SecureRng for FixedRng {
    fn try_fill(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        if self.strict {
            let Some(next) = self.entries.get(self.entry) else {
                return Err(RngError::Exhausted {
                    requested: dest.len(),
                });
            };
            if next.len() != dest.len() {
                return Err(RngError::DrawMismatch {
                    expected: next.len(),
                    requested: dest.len(),
                });
            }
            dest.copy_from_slice(next);
            self.entry += 1;
            return Ok(());
        }
        if dest.len() > self.remaining() {
            return Err(RngError::Exhausted {
                requested: dest.len(),
            });
        }
        let mut written = 0;
        while written < dest.len() {
            let cur = &self.entries[self.entry];
            let take = (cur.len() - self.offset).min(dest.len() - written);
            dest[written..written + take].copy_from_slice(&cur[self.offset..self.offset + take]);
            written += take;
            self.offset += take;
            if self.offset == cur.len() {
                self.entry += 1;
                self.offset = 0;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::{CryptoRng, Rng};

    #[test]
    fn os_rng_fills() {
        let a: [u8; 32] = OsRng.array().unwrap();
        let b: [u8; 32] = OsRng.array().unwrap();
        assert_ne!(a, b, "two 256-bit draws collided");
        let k = OsRng.secret_array::<32>().unwrap();
        assert_ne!(k.expose_secret(), &[0; 32]);
        assert_eq!(OsRng.secret_bytes(5).unwrap().len(), 5);
    }

    #[test]
    fn stream_mode_spans_entries() {
        let mut r = FixedRng::new([vec![1, 2, 3], vec![], vec![4, 5]]);
        assert_eq!(r.remaining(), 5);
        assert_eq!(r.array::<2>().unwrap(), [1, 2]);
        assert_eq!(r.array::<3>().unwrap(), [3, 4, 5]);
        assert!(r.is_exhausted());
        assert_eq!(r.array::<1>(), Err(RngError::Exhausted { requested: 1 }));
    }

    #[test]
    fn stream_mode_refuses_partial_draws() {
        let mut r = FixedRng::new([vec![1, 2]]);
        assert_eq!(r.array::<3>(), Err(RngError::Exhausted { requested: 3 }));
        assert_eq!(r.remaining(), 2, "a failed draw consumes nothing");
    }

    #[test]
    fn strict_mode_matches_draws_to_entries() {
        let mut r = FixedRng::strict([vec![9; 32], vec![8; 24]]);
        assert_eq!(r.secret_array::<32>().unwrap().expose_secret(), &[9; 32]);
        assert_eq!(
            r.array::<16>(),
            Err(RngError::DrawMismatch {
                expected: 24,
                requested: 16
            })
        );
        assert_eq!(r.array::<24>().unwrap(), [8; 24]);
        assert!(r.is_exhausted());
        assert_eq!(r.array::<1>(), Err(RngError::Exhausted { requested: 1 }));
    }

    fn uses_crypto_rng<C: CryptoRng>(c: &mut C) -> [u8; 8] {
        let mut b = [0u8; 8];
        c.fill_bytes(&mut b);
        b
    }

    #[test]
    fn bridge_passes_bytes_through() {
        let mut r = FixedRng::new([vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]]);
        let out = r.with_crypto_rng(|c| uses_crypto_rng(c)).unwrap();
        assert_eq!(out, [1, 2, 3, 4, 5, 6, 7, 8]);
        let w = r.with_crypto_rng(|c| c.next_u32()).unwrap();
        assert_eq!(w, u32::from_le_bytes([9, 10, 11, 12]));
    }

    #[test]
    fn bridge_turns_rng_failure_into_an_error() {
        let mut r = FixedRng::new([vec![1, 2, 3]]);
        let res = r.with_crypto_rng(|c| uses_crypto_rng(c));
        assert_eq!(res, Err(RngError::Exhausted { requested: 8 }));
    }

    #[test]
    fn bridge_works_with_a_real_library() {
        // ed25519-dalek's key generation draws one 32 B seed through the bridge.
        let mut r = FixedRng::strict([vec![0x11; 32]]);
        let sk = r
            .with_crypto_rng(|c| ed25519_dalek::SigningKey::generate(c))
            .unwrap();
        assert_eq!(sk.to_bytes(), [0x11; 32]);
        assert!(r.is_exhausted());
    }
}
