//! Quick unlock on the device (crypto §8.3, api.md §4.6): the core seals `KEK` under a fresh 32 B
//! `LocalWrapKey`; the app's [`LocalKeyWrapper`] wraps only that key (Secure Enclave / Keystore).
//!
//! ```text
//! stored = local_blob ‖ platform_wrap(LocalWrapKey) ‖ boot_id ‖ not_after_ms
//! ```
//!
//! `stored` is not a secret by itself (it opens only with the platform key and biometrics) and is
//! the one record the app keeps for quick unlock (D3 allows it). The boot id binds it to this boot:
//! iOS `kern.bootsessionuuid` ([`ios_boot_id`]), Android `Settings.Global.BOOT_COUNT`
//! ([`android_boot_id`]).

use pvault_core::client::DeviceState;
use pvault_core::device::{
    BOOT_ID_LEN, LocalUnlockContext, LocalWrapKey, StoredLocalUnlock, encode_stored_local_unlock,
    local_unlock_ad, seal_local_unlock,
};
use pvault_core::kdf::Kek;
use pvault_core::rng::OsRng;
use zeroize::Zeroizing;

use crate::error::{PvaultError, Result};
use crate::signer::LocalKeyWrapper;

/// The boot id of an iOS boot: `kern.bootsessionuuid` (a UUID string) as its 16 bytes.
#[uniffi::export]
pub fn ios_boot_id(boot_session_uuid: String) -> Result<Vec<u8>> {
    let hex: String = boot_session_uuid
        .trim()
        .chars()
        .filter(|c| *c != '-')
        .collect();
    let mut out = [0u8; BOOT_ID_LEN];
    hex::decode_to_slice(&hex, &mut out)
        .map_err(|_| PvaultError::bad("kern.bootsessionuuid is not a UUID"))?;
    Ok(out.to_vec())
}

/// The boot id of an Android boot: `Settings.Global.BOOT_COUNT` as a zero-padded u32 (crypto
/// §8.3): 12 zero bytes, then the count big-endian. (The spec doesn't fix the byte order; only this
/// device ever compares its own boot ids, so any fixed encoding works.)
#[uniffi::export]
pub fn android_boot_id(boot_count: u32) -> Vec<u8> {
    let mut out = [0u8; BOOT_ID_LEN];
    out[BOOT_ID_LEN - 4..].copy_from_slice(&boot_count.to_be_bytes());
    out.to_vec()
}

pub(crate) fn boot_id(bytes: &[u8]) -> Result<[u8; BOOT_ID_LEN]> {
    <[u8; BOOT_ID_LEN]>::try_from(bytes)
        .map_err(|_| PvaultError::bad("a boot id is 16 bytes (ios_boot_id / android_boot_id)"))
}

/// Whether a stored record can still be tried, before any prompt.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct LocalUnlockCheck {
    /// Offer biometric unlock. When false, delete the record and ask for the master password.
    pub usable: bool,
    /// Why not: `stale_boot_id` (the device restarted), `expired` (the master password is due),
    /// `malformed`.
    pub reason: Option<String>,
    /// Until when it is valid (ms), when usable.
    pub not_after_ms: Option<u64>,
    /// The platform's wrap inside the record (Android: the IV for the `Cipher` to authenticate with
    /// `BiometricPrompt` before calling quick unlock).
    pub platform_wrap: Option<Vec<u8>>,
}

/// The policy checks of crypto §8.3 on a stored record (same boot, not past `not_after`), without
/// touching any key.
#[uniffi::export]
pub fn check_local_unlock(stored: Vec<u8>, boot_id: Vec<u8>, now_ms: u64) -> LocalUnlockCheck {
    let no = |reason: &str| LocalUnlockCheck {
        usable: false,
        reason: Some(reason.to_owned()),
        not_after_ms: None,
        platform_wrap: None,
    };
    let Ok(boot) = self::boot_id(&boot_id) else {
        return no("malformed");
    };
    match StoredLocalUnlock::parse(&stored, &boot, now_ms) {
        Ok(p) => LocalUnlockCheck {
            usable: true,
            reason: None,
            not_after_ms: Some(p.not_after_ms()),
            platform_wrap: Some(p.platform_wrap().to_vec()),
        },
        Err(e) => no(match e.code() {
            "stale_boot_id" | "expired" => e.code(),
            _ => "malformed",
        }),
    }
}

/// What the record is bound to (crypto §8.3): needs the remembered `KdfParams` and the user-key
/// epoch of a verified sync.
pub(crate) fn context(state: &DeviceState) -> Result<LocalUnlockContext> {
    let need_mp = || PvaultError::locked("mp_entry_required", "sign in with the master password");
    let remembered = state.remembered()?.ok_or_else(need_mp)?;
    Ok(LocalUnlockContext {
        account_id: state.account_id,
        device_id: state.device_id,
        user_key_epoch: state.verifier.current_epoch.ok_or_else(need_mp)?,
        kdf_params: remembered.params,
    })
}

/// Seals `kek` and has the platform wrap the `LocalWrapKey`: the `stored` record.
pub(crate) fn seal(
    kek: &Kek,
    ctx: &LocalUnlockContext,
    boot: &[u8; BOOT_ID_LEN],
    not_after_ms: u64,
    wrapper: &dyn LocalKeyWrapper,
) -> Result<Vec<u8>> {
    let (lwk, blob) = seal_local_unlock(&mut OsRng, kek, ctx, boot, not_after_ms)?;
    let aad = local_unlock_ad(ctx, boot, not_after_ms);
    let wrap = wrapper.wrap(lwk.expose_secret().to_vec(), aad)?;
    drop(lwk);
    if wrap.is_empty() {
        return Err(PvaultError::key("key_failed", "the platform wrap is empty"));
    }
    Ok(encode_stored_local_unlock(
        &blob,
        &wrap,
        boot,
        not_after_ms,
    )?)
}

/// Checks `stored` (boot, expiry), has the platform unwrap the `LocalWrapKey` and opens `KEK`.
pub(crate) fn open(
    stored: &[u8],
    ctx: &LocalUnlockContext,
    boot: &[u8; BOOT_ID_LEN],
    now_ms: u64,
    wrapper: &dyn LocalKeyWrapper,
) -> Result<Kek> {
    let parsed = StoredLocalUnlock::parse(stored, boot, now_ms).map_err(|e| {
        PvaultError::quick(
            match e.code() {
                "stale_boot_id" | "expired" => e.code(),
                _ => "malformed",
            },
            "the quick-unlock record can't be used; delete it",
        )
    })?;
    let aad = local_unlock_ad(ctx, parsed.boot_id(), parsed.not_after_ms());
    let key = Zeroizing::new(wrapper.unwrap(parsed.platform_wrap().to_vec(), aad)?);
    let lwk = pvault_core::secret::SecretArray::<32>::from_slice(&key)
        .map(LocalWrapKey::from_secret)
        .map_err(|_| PvaultError::key("key_failed", "the unwrapped key is not 32 bytes"))?;
    parsed.open(&lwk, ctx).map_err(|_| {
        PvaultError::quick(
            "decrypt_failed",
            "the quick-unlock record does not open (account or master password changed); delete it",
        )
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::signer::KeyError;
    use pvault_core::encoding::{AccountId, DeviceId};
    use pvault_core::kdf::KdfParams;

    /// A software stand-in for the Secure Enclave / Keystore wrap: XOR with a pad, AAD remembered
    /// and checked (like AES-GCM's AAD would be).
    #[derive(Default)]
    pub(crate) struct SoftWrapper {
        pub aad: Mutex<Option<Vec<u8>>>,
        pub fail: Mutex<Option<KeyError>>,
    }

    impl LocalKeyWrapper for SoftWrapper {
        fn wrap(&self, key: Vec<u8>, aad: Vec<u8>) -> core::result::Result<Vec<u8>, KeyError> {
            *self.aad.lock().unwrap() = Some(aad);
            Ok(key.iter().map(|b| b ^ 0x5a).collect())
        }
        fn unwrap(&self, w: Vec<u8>, aad: Vec<u8>) -> core::result::Result<Vec<u8>, KeyError> {
            if let Some(e) = self.fail.lock().unwrap().take() {
                return Err(e);
            }
            if self.aad.lock().unwrap().as_ref() != Some(&aad) {
                return Err(KeyError::Failed {
                    detail: "aad".into(),
                });
            }
            Ok(w.iter().map(|b| b ^ 0x5a).collect())
        }
    }

    fn ctx() -> LocalUnlockContext {
        LocalUnlockContext {
            account_id: AccountId::from_bytes([1; 16]),
            device_id: DeviceId::from_bytes([2; 16]),
            user_key_epoch: 1,
            kdf_params: KdfParams::new(
                pvault_core::kdf::DEFAULT_M_KIB,
                pvault_core::kdf::DEFAULT_T,
                [3; 16],
            ),
        }
    }

    #[test]
    fn seal_check_open() {
        let kek = Kek::random(&mut OsRng).unwrap();
        let w = SoftWrapper::default();
        let boot = boot_id(&android_boot_id(7)).unwrap();
        let stored = seal(&kek, &ctx(), &boot, 1_000, &w).unwrap();
        let c = check_local_unlock(stored.clone(), boot.to_vec(), 999);
        assert!(c.usable);
        assert_eq!(c.not_after_ms, Some(1_000));
        assert_eq!(c.platform_wrap.unwrap().len(), 32);
        let back = open(&stored, &ctx(), &boot, 1_000, &w).unwrap();
        assert!(back == kek);
        // Another boot, past the limit, garbage: not usable, with the reason.
        let other = android_boot_id(8);
        assert_eq!(
            check_local_unlock(stored.clone(), other.clone(), 0)
                .reason
                .as_deref(),
            Some("stale_boot_id")
        );
        assert_eq!(
            check_local_unlock(stored.clone(), boot.to_vec(), 1_001)
                .reason
                .as_deref(),
            Some("expired")
        );
        assert_eq!(
            check_local_unlock(vec![1, 2], boot.to_vec(), 0)
                .reason
                .as_deref(),
            Some("malformed")
        );
        let e = open(&stored, &ctx(), &boot_id(&other).unwrap(), 0, &w).unwrap_err();
        assert_eq!(e.code(), "stale_boot_id");
        // Another context: the blob does not open.
        let mut c2 = ctx();
        c2.user_key_epoch = 2;
        assert_eq!(
            open(&stored, &c2, &boot, 0, &w).unwrap_err().code(),
            "key_failed",
            "the AAD differs, so the platform refuses first"
        );
        // A cancelled prompt keeps its code.
        *w.fail.lock().unwrap() = Some(KeyError::Cancelled);
        assert_eq!(
            open(&stored, &ctx(), &boot, 0, &w).unwrap_err().code(),
            "key_cancelled"
        );
    }

    #[test]
    fn boot_ids() {
        assert_eq!(
            ios_boot_id("A1B2C3D4-0000-1111-2222-333344445555".into()).unwrap(),
            hex::decode("a1b2c3d4000011112222333344445555").unwrap()
        );
        assert!(ios_boot_id("nope".into()).is_err());
        assert_eq!(android_boot_id(258)[14..], [1, 2]);
        assert_eq!(android_boot_id(258)[..12], [0; 12]);
    }
}
