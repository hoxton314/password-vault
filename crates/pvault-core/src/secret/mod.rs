//! Secret wrapper types (crypto.md §11, memory hygiene).
//!
//! - [`SecretArray<N>`] (alias [`SecretKey`] for 32 B): fixed-size key material on the heap.
//! - [`SecretBytes`]: variable-length secret bytes (plaintext parts, seeds of other sizes).
//! - [`SecretString`]: decrypted text (passwords, notes, `MP`).
//!
//! All three are zeroized on drop ([`ZeroizeOnDrop`]), have no `Clone` (use the explicit
//! `clone_secret`), no `Serialize`, and a `Debug` that prints `[REDACTED]` only, not even the length.
//! Equality is constant-time in the contents (via `subtle`); it may leak the length, which is not
//! secret for keys.
//!
//! Module code wraps each named key (`KEK`, `VaultKey`, …) in its own newtype with
//! the crate-private `secret_key_newtype!` macro, so keys of different roles can't be
//! mixed up.

use core::fmt;

use secrecy::{ExposeSecret, ExposeSecretMut, SecretBox};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// A slice had the wrong length for a fixed-size secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("secret has the wrong length: expected {expected} bytes, got {got}")]
pub struct SecretLengthError {
    /// Required length.
    pub expected: usize,
    /// Length given.
    pub got: usize,
}

impl SecretLengthError {
    /// Stable snake_case code.
    pub fn code(&self) -> &'static str {
        "secret_wrong_length"
    }
}

// ---------------------------------------------------------------------------------------------------

/// `N` bytes of secret key material, heap-allocated and zeroized on drop.
pub struct SecretArray<const N: usize>(SecretBox<[u8; N]>);

/// A 32-byte key: `MK`, `KEK`, `VaultKey`, `ItemKey`, … (crypto.md §2.1). Wrap it in a role newtype.
pub type SecretKey = SecretArray<32>;

impl<const N: usize> SecretArray<N> {
    /// All-zero bytes, to be filled in place through [`expose_secret_mut`](Self::expose_secret_mut).
    /// Filling in place avoids a stack copy of the secret.
    pub fn zeroed() -> Self {
        Self(SecretBox::new(Box::new([0u8; N])))
    }

    /// Takes ownership of `bytes` and wipes the caller's array. The value still passed through a
    /// stack slot on the way in; prefer [`zeroed`](Self::zeroed) + fill, or
    /// [`SecureRng::secret_array`](crate::rng::SecureRng::secret_array), when you produce the bytes.
    pub fn from_array(mut bytes: [u8; N]) -> Self {
        let out = Self::from_slice(&bytes).unwrap_or_else(|_| unreachable!("same length"));
        bytes.zeroize();
        out
    }

    /// Copies a slice of exactly `N` bytes. The caller still owns (and should wipe) the source.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, SecretLengthError> {
        if bytes.len() != N {
            return Err(SecretLengthError {
                expected: N,
                got: bytes.len(),
            });
        }
        let mut out = Self::zeroed();
        out.expose_secret_mut().copy_from_slice(bytes);
        Ok(out)
    }

    /// Read access to the bytes. Keep the borrow short; never copy them into an unwrapped buffer.
    pub fn expose_secret(&self) -> &[u8; N] {
        self.0.expose_secret()
    }

    /// Write access, for filling in place.
    pub fn expose_secret_mut(&mut self) -> &mut [u8; N] {
        self.0.expose_secret_mut()
    }

    /// An explicit copy. Not `Clone`, so every copy of a key is visible in review (crypto.md §11).
    pub fn clone_secret(&self) -> Self {
        let mut out = Self::zeroed();
        out.expose_secret_mut()
            .copy_from_slice(self.expose_secret());
        out
    }
}

impl<const N: usize> ConstantTimeEq for SecretArray<N> {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.expose_secret()[..].ct_eq(&other.expose_secret()[..])
    }
}

impl<const N: usize> PartialEq for SecretArray<N> {
    /// Constant-time.
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}
impl<const N: usize> Eq for SecretArray<N> {}

impl<const N: usize> ZeroizeOnDrop for SecretArray<N> {}

impl<const N: usize> fmt::Debug for SecretArray<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretArray<{N}>([REDACTED])")
    }
}

// ---------------------------------------------------------------------------------------------------

/// Variable-length secret bytes, zeroized on drop.
pub struct SecretBytes(SecretBox<[u8]>);

impl SecretBytes {
    /// `len` zero bytes, to be filled in place.
    pub fn zeroed(len: usize) -> Self {
        Self(SecretBox::new(vec![0u8; len].into_boxed_slice()))
    }

    /// Takes ownership of `v` without leaving a copy behind: if `v` has spare capacity (so
    /// `into_boxed_slice` would reallocate), the bytes are copied into an exact-size box and the whole
    /// old buffer, spare capacity included, is wiped.
    pub fn from_vec(v: Vec<u8>) -> Self {
        if v.len() == v.capacity() {
            return Self(SecretBox::new(v.into_boxed_slice()));
        }
        let v = Zeroizing::new(v);
        Self::from_slice(&v)
    }

    /// Takes the bytes out of a zeroizing buffer (e.g. an [`Encoder::secret_vec`](crate::encoding::Encoder::secret_vec) result).
    pub fn from_zeroizing(v: Zeroizing<Vec<u8>>) -> Self {
        Self::from_slice(&v)
    }

    /// Copies a slice. The caller still owns (and should wipe) the source.
    pub fn from_slice(bytes: &[u8]) -> Self {
        let mut out = Self::zeroed(bytes.len());
        out.expose_secret_mut().copy_from_slice(bytes);
        out
    }

    /// Read access to the bytes.
    pub fn expose_secret(&self) -> &[u8] {
        self.0.expose_secret()
    }

    /// Write access, for filling or decrypting in place.
    pub fn expose_secret_mut(&mut self) -> &mut [u8] {
        self.0.expose_secret_mut()
    }

    /// Length in bytes.
    pub fn len(&self) -> usize {
        self.expose_secret().len()
    }

    /// Whether there are no bytes.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// An explicit copy (see [`SecretArray::clone_secret`]).
    pub fn clone_secret(&self) -> Self {
        Self::from_slice(self.expose_secret())
    }
}

impl ConstantTimeEq for SecretBytes {
    /// Constant-time in the contents; returns false at once if the lengths differ.
    fn ct_eq(&self, other: &Self) -> Choice {
        self.expose_secret().ct_eq(other.expose_secret())
    }
}

impl PartialEq for SecretBytes {
    /// Constant-time in the contents.
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}
impl Eq for SecretBytes {}

impl ZeroizeOnDrop for SecretBytes {}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes([REDACTED])")
    }
}

// ---------------------------------------------------------------------------------------------------

/// Secret UTF-8 text (a password, a note, the `MP`), zeroized on drop.
pub struct SecretString(SecretBox<str>);

impl SecretString {
    /// Takes ownership of `s` without leaving a copy behind (same rule as [`SecretBytes::from_vec`]).
    pub fn from_string(s: String) -> Self {
        if s.len() == s.capacity() {
            return Self(SecretBox::new(s.into_boxed_str()));
        }
        let s = Zeroizing::new(s);
        Self::from_str_copy(&s)
    }

    /// Copies a `&str`. The caller still owns (and should wipe) the source.
    pub fn from_str_copy(s: &str) -> Self {
        Self(SecretBox::new(Box::from(s)))
    }

    /// Validates UTF-8 and takes the bytes; on error the input is wiped and dropped.
    pub fn from_utf8(bytes: SecretBytes) -> Result<Self, core::str::Utf8Error> {
        let s = core::str::from_utf8(bytes.expose_secret())?;
        Ok(Self::from_str_copy(s))
    }

    /// Read access to the text.
    pub fn expose_secret(&self) -> &str {
        self.0.expose_secret()
    }

    /// Length in bytes (UTF-8).
    pub fn len(&self) -> usize {
        self.expose_secret().len()
    }

    /// Whether the text is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// An explicit copy (see [`SecretArray::clone_secret`]).
    pub fn clone_secret(&self) -> Self {
        Self::from_str_copy(self.expose_secret())
    }
}

impl ConstantTimeEq for SecretString {
    /// Constant-time in the contents; returns false at once if the lengths differ.
    fn ct_eq(&self, other: &Self) -> Choice {
        self.expose_secret()
            .as_bytes()
            .ct_eq(other.expose_secret().as_bytes())
    }
}

impl PartialEq for SecretString {
    /// Constant-time in the contents.
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}
impl Eq for SecretString {}

impl ZeroizeOnDrop for SecretString {}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString([REDACTED])")
    }
}

// ---------------------------------------------------------------------------------------------------

/// Defines a role-named key newtype over [`SecretArray<N>`] (crypto.md §11: one type per key, so a
/// `KEK` can't be passed where an `ItemKey` is expected). Usage, inside a module:
///
/// ```ignore
/// crate::secret::secret_key_newtype!(
///     /// Key-encryption key (crypto.md §2.4).
///     pub struct Kek(32);
/// );
/// ```
///
/// The type gets `from_secret`, `into_secret`, `expose_secret`, `random`, `clone_secret`, the
/// crate-internal `as_secret`, constant-time `PartialEq`/`ConstantTimeEq`, `ZeroizeOnDrop`, and a
/// redacted `Debug`. Nothing else: add role-specific constructors next to it.
macro_rules! secret_key_newtype {
    ($(#[$meta:meta])* $vis:vis struct $name:ident($n:literal);) => {
        $(#[$meta])*
        $vis struct $name($crate::secret::SecretArray<$n>);

        #[allow(dead_code)]
        impl $name {
            /// Wraps key bytes.
            $vis fn from_secret(key: $crate::secret::SecretArray<$n>) -> Self {
                Self(key)
            }

            /// Unwraps the key bytes.
            $vis fn into_secret(self) -> $crate::secret::SecretArray<$n> {
                self.0
            }

            /// Read access to the key bytes.
            $vis fn expose_secret(&self) -> &[u8; $n] {
                self.0.expose_secret()
            }

            /// The key as a plain [`SecretArray`]($crate::secret::SecretArray), for code inside the
            /// crate that seals or copies it without a stack copy.
            pub(crate) fn as_secret(&self) -> &$crate::secret::SecretArray<$n> {
                &self.0
            }

            /// A fresh random key from the core RNG.
            $vis fn random<R: $crate::rng::SecureRng>(
                rng: &mut R,
            ) -> Result<Self, $crate::rng::RngError> {
                rng.secret_array::<$n>().map(Self)
            }

            /// An explicit copy.
            $vis fn clone_secret(&self) -> Self {
                Self(self.0.clone_secret())
            }
        }

        impl ::subtle::ConstantTimeEq for $name {
            fn ct_eq(&self, other: &Self) -> ::subtle::Choice {
                ::subtle::ConstantTimeEq::ct_eq(&self.0, &other.0)
            }
        }

        impl PartialEq for $name {
            /// Constant-time.
            fn eq(&self, other: &Self) -> bool {
                self.0 == other.0
            }
        }
        impl Eq for $name {}

        impl ::zeroize::ZeroizeOnDrop for $name {}

        impl ::core::fmt::Debug for $name {
            fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                f.write_str(concat!(stringify!($name), "([REDACTED])"))
            }
        }
    };
}
pub(crate) use secret_key_newtype;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::{FixedRng, SecureRng};

    secret_key_newtype!(
        /// Test key.
        struct TestKey(32);
    );

    #[test]
    fn debug_never_prints_contents_or_length() {
        let k = SecretArray::<32>::from_array([0x41; 32]);
        let b = SecretBytes::from_slice(b"hunter2-synthetic");
        let s = SecretString::from_str_copy("synthetic-password");
        let t = TestKey::from_secret(k.clone_secret());
        for out in [
            format!("{k:?}"),
            format!("{b:?}"),
            format!("{s:?}"),
            format!("{t:?}"),
        ] {
            assert!(out.contains("REDACTED"), "{out}");
            assert!(!out.contains("41") && !out.contains("hunter") && !out.contains("synthetic"));
            assert!(
                !out.contains("17") && !out.contains("18"),
                "no length: {out}"
            );
        }
    }

    #[test]
    fn constant_time_equality() {
        let a = SecretArray::<4>::from_array([1, 2, 3, 4]);
        assert_eq!(a, a.clone_secret());
        assert_ne!(a, SecretArray::from_array([1, 2, 3, 5]));
        assert!(bool::from(a.ct_eq(&a.clone_secret())));

        assert_eq!(
            SecretBytes::from_slice(b"ab"),
            SecretBytes::from_slice(b"ab")
        );
        assert_ne!(
            SecretBytes::from_slice(b"ab"),
            SecretBytes::from_slice(b"abc")
        );
        assert_ne!(
            SecretString::from_str_copy("x"),
            SecretString::from_str_copy("y")
        );

        let t = TestKey::from_secret(SecretArray::from_array([7; 32]));
        assert_eq!(t, t.clone_secret());
    }

    #[test]
    fn from_slice_checks_length() {
        assert_eq!(
            SecretArray::<32>::from_slice(&[0; 31]).unwrap_err(),
            SecretLengthError {
                expected: 32,
                got: 31
            }
        );
    }

    #[test]
    fn from_vec_and_string_keep_contents() {
        let mut v = Vec::with_capacity(64);
        v.extend_from_slice(b"spare-capacity");
        assert_eq!(SecretBytes::from_vec(v).expose_secret(), b"spare-capacity");
        assert_eq!(SecretBytes::from_vec(b"exact".to_vec()).len(), 5);

        let mut s = String::with_capacity(64);
        s.push_str("zażółć");
        let s = SecretString::from_string(s);
        assert_eq!(s.expose_secret(), "zażółć");
        assert!(!s.is_empty());

        let bytes = SecretBytes::from_slice("ok".as_bytes());
        assert_eq!(
            SecretString::from_utf8(bytes).unwrap().expose_secret(),
            "ok"
        );
        assert!(SecretString::from_utf8(SecretBytes::from_slice(&[0xff])).is_err());
    }

    #[test]
    fn newtype_random_and_round_trip() {
        let mut rng = FixedRng::new([vec![0x5a; 32]]);
        let k = TestKey::random(&mut rng).unwrap();
        assert_eq!(k.expose_secret(), &[0x5a; 32]);
        let inner = k.into_secret();
        assert_eq!(inner.expose_secret(), &[0x5a; 32]);
        assert!(rng.secret_array::<1>().is_err(), "rng exhausted");
    }

    #[test]
    fn zeroize_on_drop_is_implemented() {
        fn assert_zod<T: ZeroizeOnDrop>() {}
        assert_zod::<SecretArray<32>>();
        assert_zod::<SecretBytes>();
        assert_zod::<SecretString>();
        assert_zod::<TestKey>();
    }
}
