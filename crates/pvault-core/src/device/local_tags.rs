//! `KEK`-tagged device-local state (D94, IP-9 review H1/M3; crypto §26.5.1): local files a client
//! must not take from other code of the same user. Moved here from the Linux daemon (D95 follow-up)
//! so every client tags the same way: the daemon's data files and, through the FFI hook, Android's
//! trusted key set.
//!
//! A tagged file is one line `pvault-tag v1 <64 hex>` followed by the body. The tag is
//!
//! ```text
//! key = HKDF-SHA-256(salt = "pvault/v1/linux-local-tags", IKM = KEK, info = account_id ‖ device_id)
//! tag = HMAC-SHA-256(key, file name ‖ 0x00 ‖ body)
//! ```
//!
//! The `KEK` is in RAM only while the vault is unlocked, so other code can read, delete or replay a
//! tagged file but can't write one that verifies. A file whose tag doesn't verify (edited, planted,
//! from before the tag, or tagged under an older `KEK` after a master-password change on another
//! device) is **refused**: [`TagKey::open`] gives a reason code, never content, and the caller treats
//! the file as absent. A master-password change on this device tags the files again under the new
//! `KEK`.

use data_encoding::{HEXLOWER, HEXLOWER_PERMISSIVE};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::kdf::Kek;

/// The HKDF salt (the name stays as the daemon introduced it, so its existing files verify).
pub const TAG_SALT: &[u8] = b"pvault/v1/linux-local-tags";
const HEADER: &str = "pvault-tag v1 ";

/// Why a tagged file was refused (a reason code for the log, never content).
pub type Refusal = &'static str;

/// The tag key (32 B from the `KEK`). Never printed.
pub struct TagKey(Zeroizing<[u8; 32]>);

impl TagKey {
    /// The key for `kek` on this account and device (16 B ids).
    pub fn derive(kek: &Kek, account_id: &[u8], device_id: &[u8]) -> Self {
        Self::derive_raw(kek.expose_secret(), account_id, device_id)
    }

    /// [`derive`](Self::derive) from the `KEK`'s bytes.
    pub fn derive_raw(kek: &[u8; 32], account_id: &[u8], device_id: &[u8]) -> Self {
        let mut info = Vec::with_capacity(account_id.len() + device_id.len());
        info.extend_from_slice(account_id);
        info.extend_from_slice(device_id);
        let mut out = Zeroizing::new([0u8; 32]);
        hkdf::Hkdf::<Sha256>::new(Some(TAG_SALT), kek)
            .expand(&info, &mut out[..])
            .unwrap_or_else(|_| unreachable!("32 B is a valid HKDF-SHA-256 output"));
        Self(out)
    }

    fn mac(&self, name: &str, body: &[u8]) -> Hmac<Sha256> {
        let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(&self.0[..])
            .unwrap_or_else(|_| unreachable!("HMAC takes any key length"));
        m.update(name.as_bytes());
        m.update(&[0]);
        m.update(body);
        m
    }

    /// The tagged file `name` holding `body`.
    pub fn seal(&self, name: &str, body: &[u8]) -> Vec<u8> {
        let tag = self.mac(name, body).finalize().into_bytes();
        let mut out = format!("{HEADER}{}\n", HEXLOWER.encode(&tag)).into_bytes();
        out.extend_from_slice(body);
        out
    }

    /// The body of the tagged file `name` (`raw` as stored), if its tag verifies (constant time).
    /// Refusals: `not_tagged`, `malformed`, `bad_tag`.
    pub fn open(&self, name: &str, raw: &[u8]) -> Result<Vec<u8>, Refusal> {
        let (tag, body) = split(raw)?;
        self.mac(name, body)
            .verify_slice(&tag)
            .map(|()| body.to_vec())
            .map_err(|_| "bad_tag")
    }
}

impl core::fmt::Debug for TagKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("TagKey(..)")
    }
}

fn split(raw: &[u8]) -> Result<([u8; 32], &[u8]), Refusal> {
    let nl = raw.iter().position(|b| *b == b'\n').ok_or("not_tagged")?;
    let line = core::str::from_utf8(&raw[..nl]).map_err(|_| "not_tagged")?;
    let hex_tag = line.strip_prefix(HEADER).ok_or("not_tagged")?;
    let tag = HEXLOWER_PERMISSIVE
        .decode(hex_tag.as_bytes())
        .ok()
        .and_then(|t| <[u8; 32]>::try_from(t).ok())
        .ok_or("malformed")?;
    Ok((tag, &raw[nl + 1..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(b: u8) -> TagKey {
        TagKey::derive_raw(&[b; 32], &[1; 16], &[2; 16])
    }

    /// An independent vector (Python `hmac`/`hashlib`: HKDF-SHA-256 per RFC 5869, then HMAC).
    #[test]
    fn vector() {
        let k = key(7);
        assert_eq!(
            hex::encode(&k.0[..]),
            "b5ca79d782857723185190474c7bdc6fe8b79cf18505d814cfcaef89d67ac732"
        );
        assert_eq!(
            k.seal("trusted-keys.json", b"{}"),
            b"pvault-tag v1 36988abc676193e6a6d30100a23e950fd4a1ad1195112caaee2fa56ab4a9f65b\n{}"
        );
    }

    #[test]
    fn opens_only_under_its_key_and_name() {
        let raw = key(7).seal("a", b"body");
        assert_eq!(key(7).open("a", &raw).unwrap(), b"body");
        assert_eq!(key(8).open("a", &raw), Err("bad_tag"));
        assert_eq!(key(7).open("b", &raw), Err("bad_tag"));
        let mut edited = raw.clone();
        *edited.last_mut().unwrap() ^= 1;
        assert_eq!(key(7).open("a", &edited), Err("bad_tag"));
        assert_eq!(key(7).open("a", b"body"), Err("not_tagged"));
        assert_eq!(
            key(7).open("a", b"pvault-tag v1 zz\nbody"),
            Err("malformed")
        );
        // Another account or device: another key.
        let other = TagKey::derive_raw(&[7; 32], &[1; 16], &[3; 16]);
        assert_eq!(other.open("a", &raw), Err("bad_tag"));
        assert_eq!(format!("{:?}", key(7)), "TagKey(..)");
    }
}
