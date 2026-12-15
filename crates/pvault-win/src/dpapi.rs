//! DPAPI (`CryptProtectData`): data protected under the user's logon credentials, for secrets the
//! Windows client keeps at rest without a TPM (crypto §8.1 software-key fallback). Never shows UI
//! (`CRYPTPROTECT_UI_FORBIDDEN`). `label` is both the description stored in the blob and the
//! optional entropy, so a blob protected for one purpose doesn't open for another.
//!
//! DPAPI protects against other users and offline disk theft, not against code running as the same
//! user (which can call `CryptUnprotectData` too) — the same boundary as the rest of the client.

use std::io;

use windows_sys::Win32::Foundation::{HLOCAL, LocalFree};
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
use zeroize::Zeroizing;

fn blob(data: &[u8]) -> CRYPT_INTEGER_BLOB {
    CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr().cast_mut(),
    }
}

/// Copies DPAPI's output out, wipes it, and frees it.
///
/// # Safety
/// `out` must be a blob DPAPI filled (LocalAlloc'd, `cbData` bytes), not yet freed.
unsafe fn take(out: &CRYPT_INTEGER_BLOB) -> Zeroizing<Vec<u8>> {
    // An empty output may come with no buffer at all: nothing to copy, wipe or free (a null
    // pointer in from_raw_parts would be undefined behaviour; audit run 1, hardening).
    if out.pbData.is_null() || out.cbData == 0 {
        if !out.pbData.is_null() {
            // SAFETY: allocated by DPAPI with LocalAlloc, freed once.
            unsafe { LocalFree(out.pbData as HLOCAL) };
        }
        return Zeroizing::new(Vec::new());
    }
    // SAFETY: the caller guarantees `pbData` holds `cbData` readable bytes.
    let v = Zeroizing::new(unsafe {
        std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec()
    });
    for i in 0..out.cbData as usize {
        // SAFETY: in bounds of the same allocation; volatile so the wipe isn't optimised out.
        unsafe { out.pbData.add(i).write_volatile(0) };
    }
    // SAFETY: allocated by DPAPI with LocalAlloc, freed once.
    unsafe { LocalFree(out.pbData as HLOCAL) };
    v
}

/// Protects `data` for the current user.
pub fn protect(data: &[u8], label: &str) -> io::Result<Vec<u8>> {
    let input = blob(data);
    let entropy = blob(label.as_bytes());
    let descr = crate::wide::to_wide(label);
    let mut out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    // SAFETY: `input`, `entropy` and `descr` point to buffers alive for the call (DPAPI only reads
    // them); `out` is a valid out blob; no prompt struct, reserved null.
    let ok = unsafe {
        CryptProtectData(
            &input,
            descr.as_ptr(),
            &entropy,
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call succeeded, so `out` is DPAPI's allocation.
    Ok(unsafe { take(&out) }.to_vec())
}

/// Unprotects what [`protect`] made with the same `label`.
pub fn unprotect(protected: &[u8], label: &str) -> io::Result<Zeroizing<Vec<u8>>> {
    let input = blob(protected);
    let entropy = blob(label.as_bytes());
    let mut out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    // SAFETY: as in `protect`; the description out pointer is null (not wanted).
    let ok = unsafe {
        CryptUnprotectData(
            &input,
            std::ptr::null_mut(),
            &entropy,
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call succeeded, so `out` is DPAPI's allocation.
    Ok(unsafe { take(&out) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_label_bound() {
        let p = protect(b"synthetic secret", "pvault test").unwrap();
        assert_ne!(&p[..], b"synthetic secret");
        assert_eq!(
            &unprotect(&p, "pvault test").unwrap()[..],
            b"synthetic secret"
        );
        assert!(unprotect(&p, "another label").is_err());
        let mut bad = p.clone();
        let n = bad.len() - 1;
        bad[n] ^= 1;
        assert!(unprotect(&bad, "pvault test").is_err());
    }
}
