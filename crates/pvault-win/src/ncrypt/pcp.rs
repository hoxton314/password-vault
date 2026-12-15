//! The NCrypt calls (Windows only). Every call passes `NCRYPT_SILENT_FLAG` where the API takes it:
//! a provider that would need UI fails with `NTE_SILENT_CONTEXT` instead of showing a dialog.
//!
//! Handles are freed on drop (`NCryptFreeObject`). NCrypt handles are plain integers here; the
//! callers serialise use of one key handle (pvault-winsvc keeps it behind a `Mutex`).

use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_ECCPUBLIC_BLOB, BCRYPT_ECDSA_P256_ALGORITHM, BCRYPT_OAEP_PADDING_INFO,
    BCRYPT_RSA_ALGORITHM, BCRYPT_SHA256_ALGORITHM, MS_PLATFORM_CRYPTO_PROVIDER,
    NCRYPT_ALLOW_DECRYPT_FLAG, NCRYPT_KEY_USAGE_PROPERTY, NCRYPT_LENGTH_PROPERTY,
    NCRYPT_OVERWRITE_KEY_FLAG, NCRYPT_PAD_OAEP_FLAG, NCRYPT_PCP_PLATFORM_TYPE_PROPERTY,
    NCRYPT_PIN_PROPERTY, NCRYPT_SILENT_FLAG, NCryptCreatePersistedKey, NCryptDecrypt,
    NCryptDeleteKey, NCryptEncrypt, NCryptEnumKeys, NCryptExportKey, NCryptFinalizeKey,
    NCryptFreeBuffer, NCryptFreeObject, NCryptGetProperty, NCryptKeyName, NCryptOpenKey,
    NCryptOpenStorageProvider, NCryptSetProperty, NCryptSignHash,
};
use windows_sys::core::{HRESULT, PCWSTR};
use zeroize::Zeroizing;

use super::{
    HrKind, NcryptError, Pin, QUICK_CT_LEN, TpmInfo, ecc_public_blob_to_sec1, hr, parse_tpm_version,
};
use crate::wide::{from_wide_ptr, to_wide};

type Result<T> = std::result::Result<T, NcryptError>;

fn check(op: &'static str, rc: HRESULT) -> Result<()> {
    if rc == 0 {
        Ok(())
    } else {
        Err(NcryptError { op, hr: rc as u32 })
    }
}

/// An NCrypt object handle, freed on drop.
struct Handle(usize);

impl Drop for Handle {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: `self.0` is a handle NCrypt gave us that nothing else frees.
            unsafe { NCryptFreeObject(self.0) };
        }
    }
}

/// Opens the Platform Crypto Provider.
fn provider() -> Result<Handle> {
    let mut h = 0usize;
    // SAFETY: `h` is a valid out pointer; the provider name is a static NUL-terminated string.
    check("NCryptOpenStorageProvider", unsafe {
        NCryptOpenStorageProvider(&mut h, MS_PLATFORM_CRYPTO_PROVIDER, 0)
    })?;
    Ok(Handle(h))
}

fn get_property(h: &Handle, name: PCWSTR, op: &'static str) -> Result<Vec<u8>> {
    let mut len = 0u32;
    // SAFETY: a size query: null output buffer with length 0; `len` a valid out pointer.
    check(op, unsafe {
        NCryptGetProperty(h.0, name, std::ptr::null_mut(), 0, &mut len, 0)
    })?;
    let mut buf = vec![0u8; len as usize];
    // SAFETY: `buf` holds `len` writable bytes for the call.
    check(op, unsafe {
        NCryptGetProperty(h.0, name, buf.as_mut_ptr(), len, &mut len, 0)
    })?;
    buf.truncate(len as usize);
    Ok(buf)
}

fn set_property(h: &Handle, name: PCWSTR, value: &[u8], op: &'static str) -> Result<()> {
    // SAFETY: `value` is readable for `value.len()` bytes during the call; `name` is a static
    // NUL-terminated string.
    check(op, unsafe {
        NCryptSetProperty(
            h.0,
            name,
            value.as_ptr(),
            value.len() as u32,
            NCRYPT_SILENT_FLAG,
        )
    })
}

fn set_pin(h: &Handle, pin: &Pin) -> Result<()> {
    // The PIN goes to PCP as the key's usage auth (see the module docs); the byte copy is wiped.
    set_property(
        h,
        NCRYPT_PIN_PROPERTY,
        &pin.as_property_bytes(),
        "NCryptSetProperty(PIN)",
    )
}

/// Whether this machine has a usable TPM 2.0 behind PCP. Fails with an error of kind
/// [`HrKind::NoTpm`] when there is none (or only a TPM 1.2, which has no ECC).
pub fn probe() -> Result<TpmInfo> {
    let prov = provider()?;
    let raw = get_property(
        &prov,
        NCRYPT_PCP_PLATFORM_TYPE_PROPERTY,
        "NCryptGetProperty(PCP_PLATFORM_TYPE)",
    )?;
    let wide: Vec<u16> = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .take_while(|&u| u != 0)
        .collect();
    let platform_type = String::from_utf16_lossy(&wide);
    match parse_tpm_version(&platform_type) {
        Some((2, _)) => Ok(TpmInfo { platform_type }),
        _ => Err(NcryptError {
            op: "probe: TPM 2.0 required",
            hr: hr::TPM_E_VERSION_NOT_SUPPORTED,
        }),
    }
}

fn create_persisted(prov: &Handle, alg: PCWSTR, name: &str) -> Result<Handle> {
    let wname = to_wide(name);
    let mut k = 0usize;
    // SAFETY: `prov` is an open provider; `alg` is a static NUL-terminated string, `wname` a
    // NUL-terminated buffer alive for the call; `k` a valid out pointer. Legacy key spec 0 = a CNG
    // key; no NCRYPT_MACHINE_KEY_FLAG = a per-user key.
    check("NCryptCreatePersistedKey", unsafe {
        NCryptCreatePersistedKey(
            prov.0,
            &mut k,
            alg,
            wname.as_ptr(),
            0,
            NCRYPT_OVERWRITE_KEY_FLAG,
        )
    })?;
    Ok(Handle(k))
}

fn finalize(k: &Handle) -> Result<()> {
    // SAFETY: `k` is a key handle that hasn't been finalized yet.
    check("NCryptFinalizeKey", unsafe {
        NCryptFinalizeKey(k.0, NCRYPT_SILENT_FLAG)
    })
}

fn open_key(prov: &Handle, name: &str) -> Result<Handle> {
    let wname = to_wide(name);
    let mut k = 0usize;
    // SAFETY: as in `create_persisted`.
    check("NCryptOpenKey", unsafe {
        NCryptOpenKey(prov.0, &mut k, wname.as_ptr(), 0, NCRYPT_SILENT_FLAG)
    })?;
    Ok(Handle(k))
}

/// Deletes the persisted key behind `k` (the TPM-wrapped key file in the user profile).
fn delete_handle(mut k: Handle) -> Result<()> {
    // SAFETY: `k.0` is an open key handle. On success NCryptDeleteKey frees it, so it must not be
    // freed again (zeroed below); on failure it stays ours and `Drop` frees it.
    check("NCryptDeleteKey", unsafe {
        NCryptDeleteKey(k.0, NCRYPT_SILENT_FLAG)
    })?;
    k.0 = 0;
    Ok(())
}

/// Deletes the key `name` of this user, if it exists (a missing key is `Ok`).
pub fn delete_key(name: &str) -> Result<()> {
    let prov = provider()?;
    match open_key(&prov, name) {
        Ok(k) => delete_handle(k),
        Err(e) if e.kind() == HrKind::KeyMissing => Ok(()),
        Err(e) => Err(e),
    }
}

/// The names of this user's PCP keys that start with `prefix`.
pub fn list_keys(prefix: &str) -> Result<Vec<String>> {
    let prov = provider()?;
    let mut out = Vec::new();
    let mut state: *mut core::ffi::c_void = std::ptr::null_mut();
    let result = loop {
        let mut item: *mut NCryptKeyName = std::ptr::null_mut();
        // SAFETY: `item` and `state` are valid out pointers; `state` is null on the first call and
        // then whatever NCrypt put there; null scope = the user's keys.
        let rc = unsafe {
            NCryptEnumKeys(
                prov.0,
                std::ptr::null(),
                &mut item,
                &mut state,
                NCRYPT_SILENT_FLAG,
            )
        };
        if rc as u32 == hr::NTE_NO_MORE_ITEMS {
            break Ok(());
        }
        if let Err(e) = check("NCryptEnumKeys", rc) {
            break Err(e);
        }
        if !item.is_null() {
            // SAFETY: NCrypt returned a valid NCryptKeyName whose name is NUL-terminated.
            let name = unsafe { from_wide_ptr((*item).pszName) };
            // SAFETY: `item` was allocated by NCrypt and is freed once.
            unsafe { NCryptFreeBuffer(item.cast()) };
            if name.starts_with(prefix) {
                out.push(name);
            }
        }
    };
    if !state.is_null() {
        // SAFETY: the enumeration state was allocated by NCryptEnumKeys and is freed once.
        unsafe { NCryptFreeBuffer(state) };
    }
    result.map(|()| out)
}

/// A PCP ECDSA P-256 key: the `DeviceSignKP` (crypto §8.1). No usage auth.
pub struct SignKey {
    key: Handle,
    _prov: Handle,
}

impl SignKey {
    /// Makes (or replaces) the persisted key `name`. Blocking: a TPM key generation.
    pub fn create(name: &str) -> Result<Self> {
        let prov = provider()?;
        let key = create_persisted(&prov, BCRYPT_ECDSA_P256_ALGORITHM, name)?;
        finalize(&key)?;
        Ok(Self { key, _prov: prov })
    }

    /// Opens the persisted key `name`.
    pub fn open(name: &str) -> Result<Self> {
        let prov = provider()?;
        let key = open_key(&prov, name)?;
        Ok(Self { key, _prov: prov })
    }

    /// The public key, 65 B uncompressed SEC1.
    pub fn public_key(&self) -> Result<[u8; 65]> {
        let mut buf = [0u8; 72];
        let mut len = 0u32;
        // SAFETY: `buf` has 72 writable bytes (the P-256 BCRYPT_ECCPUBLIC_BLOB size); no export
        // key and no parameters.
        check("NCryptExportKey", unsafe {
            NCryptExportKey(
                self.key.0,
                0,
                BCRYPT_ECCPUBLIC_BLOB,
                std::ptr::null(),
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut len,
                0,
            )
        })?;
        ecc_public_blob_to_sec1(&buf[..len as usize])
            .ok_or(NcryptError::malformed("ECC public blob"))
    }

    /// Signs a SHA-256 digest: P1363 `r ‖ s` as the TPM made it (not yet low-S; see
    /// [`super::normalize_low_s`]).
    pub fn sign_digest(&self, digest: &[u8; 32]) -> Result<[u8; 64]> {
        let mut sig = [0u8; 64];
        let mut len = 0u32;
        // SAFETY: `digest` is 32 readable bytes and `sig` 64 writable bytes during the call; ECDSA
        // takes no padding info.
        check("NCryptSignHash", unsafe {
            NCryptSignHash(
                self.key.0,
                std::ptr::null(),
                digest.as_ptr(),
                32,
                sig.as_mut_ptr(),
                64,
                &mut len,
                NCRYPT_SILENT_FLAG,
            )
        })?;
        if len != 64 {
            return Err(NcryptError::malformed("ECDSA signature length"));
        }
        Ok(sig)
    }

    /// Deletes the key from the user's PCP store.
    pub fn delete(self) -> Result<()> {
        delete_handle(self.key)
    }
}

/// OAEP with SHA-256 and no label.
fn oaep() -> BCRYPT_OAEP_PADDING_INFO {
    BCRYPT_OAEP_PADDING_INFO {
        pszAlgId: BCRYPT_SHA256_ALGORITHM,
        pbLabel: std::ptr::null_mut(),
        cbLabel: 0,
    }
}

/// A PCP RSA-2048 decryption key whose usage auth is the quick-unlock PIN (crypto §8.3).
pub struct QuickKey {
    key: Handle,
    _prov: Handle,
}

impl QuickKey {
    /// Makes (or replaces) the persisted key `name` with usage auth `pin`. Blocking and slow:
    /// RSA-2048 generation in the TPM (about 1 s to tens of seconds).
    pub fn create(name: &str, pin: &Pin) -> Result<Self> {
        let prov = provider()?;
        let key = create_persisted(&prov, BCRYPT_RSA_ALGORITHM, name)?;
        set_property(
            &key,
            NCRYPT_LENGTH_PROPERTY,
            &2048u32.to_le_bytes(),
            "NCryptSetProperty(Length)",
        )?;
        // Decrypt only. Best effort: a provider that refuses the restriction still makes a key
        // whose every private operation needs the PIN.
        let _ = set_property(
            &key,
            NCRYPT_KEY_USAGE_PROPERTY,
            &NCRYPT_ALLOW_DECRYPT_FLAG.to_le_bytes(),
            "NCryptSetProperty(Key Usage)",
        );
        set_pin(&key, pin)?;
        finalize(&key)?;
        Ok(Self { key, _prov: prov })
    }

    /// Opens the persisted key `name` and gives it `pin` (checked by the TPM at decryption).
    pub fn open(name: &str, pin: &Pin) -> Result<Self> {
        let prov = provider()?;
        let key = open_key(&prov, name)?;
        set_pin(&key, pin)?;
        Ok(Self { key, _prov: prov })
    }

    /// RSA-OAEP-SHA-256 encryption of `data` (a public-key operation: no PIN, no DA count).
    pub fn encrypt(&self, data: &[u8; 32]) -> Result<[u8; QUICK_CT_LEN]> {
        let mut out = [0u8; QUICK_CT_LEN];
        let mut len = 0u32;
        let pad = oaep();
        // SAFETY: `data` is 32 readable bytes, `out` 256 writable bytes, `pad` a valid
        // BCRYPT_OAEP_PADDING_INFO, all alive for the call.
        check("NCryptEncrypt", unsafe {
            NCryptEncrypt(
                self.key.0,
                data.as_ptr(),
                32,
                (&pad as *const BCRYPT_OAEP_PADDING_INFO).cast(),
                out.as_mut_ptr(),
                QUICK_CT_LEN as u32,
                &mut len,
                NCRYPT_PAD_OAEP_FLAG | NCRYPT_SILENT_FLAG,
            )
        })?;
        if len as usize != QUICK_CT_LEN {
            return Err(NcryptError::malformed("RSA ciphertext length"));
        }
        Ok(out)
    }

    /// Decrypts with the PIN given at [`open`](Self::open) / [`create`](Self::create). A wrong
    /// PIN is [`HrKind::WrongPin`] and costs a TPM DA try.
    pub fn decrypt(&self, ct: &[u8; QUICK_CT_LEN]) -> Result<Zeroizing<[u8; 32]>> {
        let mut out = Zeroizing::new([0u8; QUICK_CT_LEN]);
        let mut len = 0u32;
        let pad = oaep();
        // SAFETY: as in `encrypt`, with `ct` readable and `out` writable for 256 bytes.
        check("NCryptDecrypt", unsafe {
            NCryptDecrypt(
                self.key.0,
                ct.as_ptr(),
                QUICK_CT_LEN as u32,
                (&pad as *const BCRYPT_OAEP_PADDING_INFO).cast(),
                out.as_mut_ptr(),
                QUICK_CT_LEN as u32,
                &mut len,
                NCRYPT_PAD_OAEP_FLAG | NCRYPT_SILENT_FLAG,
            )
        })?;
        if len != 32 {
            return Err(NcryptError {
                op: "NCryptDecrypt: plaintext length",
                hr: hr::NTE_BAD_DATA,
            });
        }
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&out[..32]);
        Ok(key)
    }

    /// Deletes the key from the user's PCP store.
    pub fn delete(self) -> Result<()> {
        delete_handle(self.key)
    }
}

#[cfg(test)]
mod tests {
    use super::super::*;

    /// The pure copies of the HRESULTs equal windows-sys's.
    #[test]
    fn hresults_match_windows_sys() {
        use windows_sys::Win32::Foundation as F;
        let pairs: &[(u32, i32)] = &[
            (hr::NTE_BAD_DATA, F::NTE_BAD_DATA),
            (hr::NTE_NO_KEY, F::NTE_NO_KEY),
            (hr::NTE_NOT_FOUND, F::NTE_NOT_FOUND),
            (hr::NTE_BAD_KEYSET, F::NTE_BAD_KEYSET),
            (hr::NTE_PROV_DLL_NOT_FOUND, F::NTE_PROV_DLL_NOT_FOUND),
            (hr::NTE_NOT_SUPPORTED, F::NTE_NOT_SUPPORTED),
            (hr::NTE_NO_MORE_ITEMS, F::NTE_NO_MORE_ITEMS),
            (hr::NTE_DEVICE_NOT_READY, F::NTE_DEVICE_NOT_READY),
            (hr::NTE_INCORRECT_PASSWORD, F::NTE_INCORRECT_PASSWORD),
            (hr::NTE_DEVICE_NOT_FOUND, F::NTE_DEVICE_NOT_FOUND),
            (hr::SCARD_W_WRONG_CHV, F::SCARD_W_WRONG_CHV),
            (hr::SCARD_W_CHV_BLOCKED, F::SCARD_W_CHV_BLOCKED),
            (hr::TPM_E_AUTHFAIL, F::TPM_E_AUTHFAIL),
            (hr::TPM_E_DEFEND_LOCK_RUNNING, F::TPM_E_DEFEND_LOCK_RUNNING),
            (hr::TPM_20_E_VALUE, F::TPM_20_E_VALUE),
            (hr::TPM_20_E_AUTH_FAIL, F::TPM_20_E_AUTH_FAIL),
            (hr::TPM_20_E_SIZE, F::TPM_20_E_SIZE),
            (hr::TPM_20_E_KEY, F::TPM_20_E_KEY),
            (hr::TPM_20_E_INTEGRITY, F::TPM_20_E_INTEGRITY),
            (hr::TPM_20_E_BAD_AUTH, F::TPM_20_E_BAD_AUTH),
            (hr::TPM_20_E_BINDING, F::TPM_20_E_BINDING),
            (hr::TPM_20_E_LOCKOUT, F::TPM_20_E_LOCKOUT),
            (hr::TBS_E_SERVICE_NOT_RUNNING, F::TBS_E_SERVICE_NOT_RUNNING),
            (hr::TBS_E_TPM_NOT_FOUND, F::TBS_E_TPM_NOT_FOUND),
            (hr::TBS_E_SERVICE_DISABLED, F::TBS_E_SERVICE_DISABLED),
            (
                hr::TPM_E_PCP_DEVICE_NOT_READY,
                F::TPM_E_PCP_DEVICE_NOT_READY,
            ),
            (
                hr::TPM_E_PCP_AUTHENTICATION_FAILED,
                F::TPM_E_PCP_AUTHENTICATION_FAILED,
            ),
            (
                hr::TPM_E_PCP_AUTHENTICATION_IGNORED,
                F::TPM_E_PCP_AUTHENTICATION_IGNORED,
            ),
            (
                hr::TPM_E_PCP_VALIDATION_FAILED,
                F::TPM_E_PCP_VALIDATION_FAILED,
            ),
            (hr::TPM_E_PCP_WRONG_PARENT, F::TPM_E_PCP_WRONG_PARENT),
            (hr::TPM_E_LOCKED_OUT, F::TPM_E_LOCKED_OUT),
            (
                hr::TPM_E_VERSION_NOT_SUPPORTED,
                F::TPM_E_VERSION_NOT_SUPPORTED,
            ),
            (
                hr::TPM_E_PCP_KEY_HANDLE_INVALIDATED,
                F::TPM_E_PCP_KEY_HANDLE_INVALIDATED,
            ),
        ];
        for &(ours, theirs) in pairs {
            assert_eq!(ours, theirs as u32);
        }
        assert_eq!(
            ECDSA_PUBLIC_P256_MAGIC,
            windows_sys::Win32::Security::Cryptography::BCRYPT_ECDSA_PUBLIC_P256_MAGIC
        );
    }

    /// Runs on a machine with a TPM 2.0 (skips without one): create, sign, verify, delete.
    #[test]
    fn sign_key_round_trip() {
        if probe().is_err() {
            eprintln!("no TPM 2.0: skipped");
            return;
        }
        use p256::ecdsa::signature::hazmat::PrehashVerifier;
        use sha2::Digest;
        let name = sign_key_name(&[0x11; 16]);
        let k = SignKey::create(&name).unwrap();
        let pk = k.public_key().unwrap();
        let digest: [u8; 32] = sha2::Sha256::digest(b"pvault test").into();
        let raw = k.sign_digest(&digest).unwrap();
        let low = normalize_low_s(&raw).unwrap();
        let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&pk).unwrap();
        let sig = p256::ecdsa::Signature::from_slice(&low).unwrap();
        vk.verify_prehash(&digest, &sig).unwrap();
        assert!(list_keys(SIGN_PREFIX).unwrap().contains(&name));
        // Reopen by name: the same key.
        assert_eq!(SignKey::open(&name).unwrap().public_key().unwrap(), pk);
        k.delete().unwrap();
        assert_eq!(
            SignKey::open(&name).err().map(|e| e.kind()),
            Some(HrKind::KeyMissing)
        );
        delete_key(&name).unwrap();
    }

    /// Wrap / unwrap / wrong PIN / delete. Costs one TPM DA try (the wrong PIN).
    #[test]
    fn quick_key_round_trip() {
        if probe().is_err() {
            eprintln!("no TPM 2.0: skipped");
            return;
        }
        let name = quick_key_name(&[0x22; 16]);
        let pin = Pin::new("2468").unwrap();
        let k = QuickKey::create(&name, &pin).unwrap();
        let secret = [0x5au8; 32];
        let ct = k.encrypt(&secret).unwrap();
        drop(k);
        let back = QuickKey::open(&name, &pin).unwrap().decrypt(&ct).unwrap();
        assert_eq!(*back, secret);
        let wrong = QuickKey::open(&name, &Pin::new("1357").unwrap())
            .and_then(|k| k.decrypt(&ct))
            .err()
            .map(|e| e.kind());
        assert!(
            matches!(wrong, Some(HrKind::WrongPin | HrKind::LockedOut)),
            "{wrong:?}"
        );
        QuickKey::open(&name, &pin).unwrap().delete().unwrap();
        assert_eq!(
            QuickKey::open(&name, &pin).err().map(|e| e.kind()),
            Some(HrKind::KeyMissing)
        );
    }
}
