//! Request pieces shared by this feature's endpoints and their validation (api.md §1.3, §2).

use pvault_core::device::{DevicePublicKey, SignAlg, fingerprint};
use pvault_core::encoding::DeviceId;
use pvault_core::kdf::normalize_username;
use serde::Deserialize;
use serde_json::json;

use crate::error::{ApiError, ApiResult};
use crate::http::encoding::B64Bytes;
use crate::http::role::{Platform, Roles, require_platform};

/// Longest device name / key nickname, in characters (and 4× that in bytes).
pub const LABEL_MAX_CHARS: usize = 64;

/// The `device` object of api.md §2, as sent at sign-up and enrolment.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceIn {
    /// Client-generated id.
    pub device_id: DeviceId,
    /// User-visible name.
    pub name: String,
    /// `devices.platform` string.
    pub platform: String,
    /// crypto §8.1: 1 = Ed25519, 2 = ECDSA P-256.
    pub sign_alg: u8,
    /// `DeviceSignKP` public key (32 B Ed25519 / 65 B uncompressed P-256).
    pub sign_pk: B64Bytes,
}

/// A validated device.
#[derive(Debug, Clone)]
pub struct ValidDevice {
    /// Id.
    pub device_id: DeviceId,
    /// Name (trimmed).
    pub name: String,
    /// Platform (decides the role and the allowed WebAuthn origin).
    pub platform: Platform,
    /// Algorithm.
    pub sign_alg: SignAlg,
    /// Public key bytes (parsed by the core).
    pub sign_pk: Vec<u8>,
}

impl DeviceIn {
    /// Platform and role first (`403 native_app_required` if the platform's role isn't in `roles`,
    /// before any other check, api.md §4.16), then name, `sign_alg` and a key the core accepts (400).
    pub fn validate(self, roles: Roles) -> ApiResult<ValidDevice> {
        let platform = require_platform(&self.platform, roles)?;
        let name = validate_label(&self.name, "device.name")?;
        let sign_alg =
            SignAlg::from_code(self.sign_alg).map_err(|_| field_error("device.sign_alg"))?;
        DevicePublicKey::from_bytes(sign_alg, &self.sign_pk.0)
            .map_err(|_| field_error("device.sign_pk"))?;
        Ok(ValidDevice {
            device_id: self.device_id,
            name,
            platform,
            sign_alg,
            sign_pk: self.sign_pk.0,
        })
    }
}

/// A key's nickname at sign-up (`key_nicknames[]`).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyNickname {
    /// The credential id the sign-up registered.
    pub credential_id: B64Bytes,
    /// Its label (1–64 characters).
    pub nickname: String,
}

/// `400 bad_request` naming the field (never its value).
pub fn field_error(field: &'static str) -> ApiError {
    ApiError::bad_request().with_details(json!({ "field": field }))
}

/// A user label (device name, key nickname): trimmed, 1–64 characters, no control characters.
pub fn validate_label(s: &str, field: &'static str) -> ApiResult<String> {
    let t = s.trim();
    let n = t.chars().count();
    if n == 0 || n > LABEL_MAX_CHARS || t.chars().any(char::is_control) {
        return Err(field_error(field));
    }
    Ok(t.to_owned())
}

/// data-model §5.2 `accounts.username`: lower-case NFC (the core's `normalize_username`), then
/// `[a-z0-9._-]{3,64}`.
pub fn validate_username(s: &str) -> ApiResult<String> {
    let u = normalize_username(s);
    let ok = (3..=64).contains(&u.len())
        && u.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        });
    if ok {
        Ok(u)
    } else {
        Err(field_error("username"))
    }
}

/// The enrolment fingerprint (api.md §4.4): the core's first 8 bytes of `SHA-256(sign_pk)` as four
/// groups of four hex digits, `"1a2b 3c4d 5e6f 7a8b"`.
pub fn fingerprint_text(sign_pk: &[u8]) -> String {
    let f = fingerprint(sign_pk);
    f.chunks(2)
        .map(|c| format!("{:02x}{:02x}", c[0], c[1]))
        .collect::<Vec<_>>()
        .join(" ")
}

/// A registered security key's credential fingerprint (review 2026-11-13, finding 5; api.md §4.5):
/// the first 8 bytes of `SHA-256(credential_id)` in the device-fingerprint format, so a client can
/// compare it with the credential its own WebAuthn call created.
pub fn credential_fingerprint_text(credential_id: &[u8]) -> String {
    fingerprint_text(credential_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_and_usernames() {
        assert_eq!(validate_label("  Pixel 9 ", "n").unwrap(), "Pixel 9");
        assert!(validate_label("", "n").is_err());
        assert!(validate_label("a\nb", "n").is_err());
        assert!(validate_label(&"x".repeat(65), "n").is_err());
        assert_eq!(validate_username("Owner.Name").unwrap(), "owner.name");
        assert!(validate_username("ab").is_err());
        assert!(validate_username("a b c").is_err());
        assert!(validate_username("żółw").is_err());
        assert_eq!(fingerprint_text(&[0u8; 32]).len(), 19);
    }
}
