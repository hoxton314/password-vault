//! Pre-login decoy for unknown usernames (crypto.md §2.4, TM-R1).
//!
//! `POST /v1/prelogin {username}` must answer an unknown username with the same shape as a real one,
//! so the server derives a stable fake `{account_id, kdf_params}` from a server secret:
//!
//! ```text
//! u    = UTF-8(normalize_username(username))          // NFC, lower-case, NFC (crypto.md §2.3)
//! h    = HMAC-SHA256(decoy_secret, "pvault/v1/prelogin-decoy"\0 ‖ u)
//! account_id = h[0..16]
//! kdf_params = { alg 0x01, m_kib = DEFAULT_M_KIB, t = DEFAULT_T, p 1, salt = h[16..32] }
//! ```
//!
//! `u` is the last field of the HMAC input, so it carries no length prefix. The same username always
//! gets the same decoy (a repeated query can't tell a decoy from a real, unchanging record), and two
//! spellings that normalise to the same string get the same one, as they would reach the same
//! account. Server-only: clients never call this.

use super::{DEFAULT_M_KIB, DEFAULT_T, KdfParams, SALT_LEN, normalize_username};
use crate::encoding::{AccountId, Encoder, ID_LEN, tags};
use crate::secret::SecretArray;

/// Length of `decoy_secret` (crypto.md §2.4: 32 B server random).
pub const DECOY_SECRET_LEN: usize = 32;

/// The decoy answer for one username.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreloginDecoy {
    /// `h[0..16]`.
    pub account_id: AccountId,
    /// Default cost, `salt = h[16..32]`.
    pub kdf_params: KdfParams,
}

/// Derives the pre-login decoy for `username` (normalised here with [`normalize_username`]).
pub fn prelogin_decoy(
    decoy_secret: &SecretArray<DECOY_SECRET_LEN>,
    username: &str,
) -> PreloginDecoy {
    let normalized = normalize_username(username);
    let mut e = Encoder::hmac_sha256(decoy_secret);
    e.tag(tags::PRELOGIN_DECOY).fixed(normalized.as_bytes());
    // Only fixed-width writes: the encoder can't fail.
    let h: [u8; 32] = e
        .finish()
        .unwrap_or_else(|_| unreachable!("HMAC encoder with fixed fields only"));
    let mut id = [0u8; ID_LEN];
    id.copy_from_slice(&h[..ID_LEN]);
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&h[ID_LEN..ID_LEN + SALT_LEN]);
    PreloginDecoy {
        account_id: AccountId::from_bytes(id),
        kdf_params: KdfParams::new(DEFAULT_M_KIB, DEFAULT_T, salt),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret(b: u8) -> SecretArray<32> {
        SecretArray::from_array([b; 32])
    }

    #[test]
    fn stable_and_normalised() {
        let a = prelogin_decoy(&secret(1), "alice");
        assert_eq!(a, prelogin_decoy(&secret(1), "alice"));
        assert_eq!(a, prelogin_decoy(&secret(1), "ALICE"));
        assert_ne!(a, prelogin_decoy(&secret(1), "alice2"));
        assert_ne!(a, prelogin_decoy(&secret(2), "alice"));
        assert_eq!(a.kdf_params.m_kib(), DEFAULT_M_KIB);
        assert_eq!(a.kdf_params.t(), DEFAULT_T);
        // Composed and decomposed spellings meet.
        assert_eq!(
            prelogin_decoy(&secret(1), "zo\u{eb}"),
            prelogin_decoy(&secret(1), "zoe\u{308}")
        );
    }
}
