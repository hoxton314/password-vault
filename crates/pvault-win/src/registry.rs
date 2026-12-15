//! Per-user registry writes (`HKEY_CURRENT_USER` only; nothing here needs or asks for admin).
//! Used by `pvault-nm-host --register` for the browsers' `NativeMessagingHosts` keys.

use std::io;

use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ, RegCloseKey,
    RegCreateKeyExW, RegDeleteKeyW, RegSetValueExW,
};

use crate::wide::to_wide;

fn check(code: u32) -> io::Result<()> {
    if code == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

/// Creates `HKCU\<subkey>` if needed and sets its default value to the string `value` (REG_SZ).
pub fn set_hkcu_default_string(subkey: &str, value: &str) -> io::Result<()> {
    let key_w = to_wide(subkey);
    let mut key: HKEY = std::ptr::null_mut();
    // SAFETY: `key_w` is NUL-terminated UTF-16 alive for the call; `key` is a valid out pointer;
    // class, security attributes and disposition may be null.
    check(unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            key_w.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            std::ptr::null(),
            &mut key,
            std::ptr::null_mut(),
        )
    })?;
    let data = to_wide(value);
    // SAFETY: `key` is the open key from above; a null value name means the default value;
    // `data` is NUL-terminated UTF-16 and its byte length (terminator included, as REG_SZ wants)
    // is passed.
    let r = check(unsafe {
        RegSetValueExW(
            key,
            std::ptr::null(),
            0,
            REG_SZ,
            data.as_ptr().cast(),
            (data.len() * 2) as u32,
        )
    });
    // SAFETY: closes the key opened above, once.
    unsafe { RegCloseKey(key) };
    r
}

/// Deletes `HKCU\<subkey>` (it must have no subkeys). `Ok(false)` if it didn't exist.
pub fn delete_hkcu_key(subkey: &str) -> io::Result<bool> {
    let key_w = to_wide(subkey);
    // SAFETY: `key_w` is NUL-terminated UTF-16 alive for the call.
    match unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, key_w.as_ptr()) } {
        ERROR_SUCCESS => Ok(true),
        ERROR_FILE_NOT_FOUND => Ok(false),
        code => Err(io::Error::from_raw_os_error(code as i32)),
    }
}
