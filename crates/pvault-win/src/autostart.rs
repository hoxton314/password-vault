//! Start `pvault-winsvc` at logon: the value `PasswordVault` under
//! `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, holding the quoted absolute path of the
//! exe. Per user, no admin rights. [`run_command`] is pure (tested on Linux); `install`,
//! `uninstall` and `installed` (Windows) write, delete and read the value.
//!
//! The path is quoted so a path with spaces (`C:\Program Files\…`, `C:\Users\Jane Doe\…`) isn't
//! split by the shell's "first token is the program" rule; an unquoted path with spaces is the
//! classic hijack (`C:\Program.exe`). Paths that are relative, contain a `"` or a control character
//! are refused rather than written.

/// The key under `HKEY_CURRENT_USER`.
pub const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
/// The value name.
pub const RUN_VALUE: &str = "PasswordVault";

/// The `Run` value for the exe at `exe` (`"C:\…\pvault-winsvc.exe"`), or `None` if `exe` isn't a
/// plain absolute Windows path.
pub fn run_command(exe: &str) -> Option<String> {
    let ok = crate::paths::is_absolute_windows(exe)
        && !exe.starts_with(r"\\?\")
        && !exe.contains('"')
        && !exe.chars().any(char::is_control);
    ok.then(|| format!("\"{exe}\""))
}

#[cfg(windows)]
pub use imp::{install, installed, uninstall};

#[cfg(windows)]
mod imp {
    use std::io;
    use std::path::Path;

    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ, RRF_RT_REG_SZ,
        RegCloseKey, RegCreateKeyExW, RegDeleteKeyValueW, RegGetValueW, RegSetValueExW,
    };

    use super::{RUN_KEY, RUN_VALUE, run_command};
    use crate::wide::to_wide;

    fn check(code: u32) -> io::Result<()> {
        if code == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(code as i32))
        }
    }

    /// Writes the `Run` value for `exe` (idempotent: an existing value is replaced). Returns the
    /// value written.
    pub fn install(exe: &Path) -> io::Result<String> {
        let exe = exe
            .to_str()
            .ok_or_else(|| io::Error::other("the exe path is not valid Unicode"))?;
        let value = run_command(exe).ok_or_else(|| {
            io::Error::other("the exe path must be absolute, without quotes or control characters")
        })?;
        let key_name = to_wide(RUN_KEY);
        let mut key: HKEY = std::ptr::null_mut();
        // SAFETY: `key_name` is NUL-terminated and outlives the call; class, security attributes
        // and disposition may be null; `key` is a valid out pointer.
        check(unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                key_name.as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE,
                std::ptr::null(),
                &mut key,
                std::ptr::null_mut(),
            )
        })?;
        let name = to_wide(RUN_VALUE);
        let data = to_wide(&value);
        let bytes = u32::try_from(data.len() * 2).map_err(io::Error::other)?;
        // SAFETY: `key` was opened above with KEY_SET_VALUE; `name` is NUL-terminated; `data` is
        // `bytes` long including its NUL terminator (REG_SZ wants it counted).
        let r =
            unsafe { RegSetValueExW(key, name.as_ptr(), 0, REG_SZ, data.as_ptr().cast(), bytes) };
        // SAFETY: `key` is open and closed exactly once.
        unsafe { RegCloseKey(key) };
        check(r)?;
        Ok(value)
    }

    /// Deletes the `Run` value. `Ok(false)`: there was none (idempotent).
    pub fn uninstall() -> io::Result<bool> {
        let key_name = to_wide(RUN_KEY);
        let name = to_wide(RUN_VALUE);
        // SAFETY: both strings are NUL-terminated and outlive the call.
        let r = unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, key_name.as_ptr(), name.as_ptr()) };
        if r == ERROR_FILE_NOT_FOUND {
            return Ok(false);
        }
        check(r).map(|()| true)
    }

    /// The current `Run` value, if any.
    pub fn installed() -> io::Result<Option<String>> {
        let key_name = to_wide(RUN_KEY);
        let name = to_wide(RUN_VALUE);
        let mut buf = vec![0u16; 1024];
        let mut len = u32::try_from(buf.len() * 2).map_err(io::Error::other)?;
        // SAFETY: strings NUL-terminated; `buf` is `len` bytes, writable; type out pointer null.
        let r = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                key_name.as_ptr(),
                name.as_ptr(),
                RRF_RT_REG_SZ,
                std::ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &mut len,
            )
        };
        if r == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        check(r)?;
        let n = (len as usize / 2).min(buf.len());
        let s = String::from_utf16_lossy(&buf[..n]);
        Ok(Some(s.trim_end_matches('\0').to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoted_absolute_paths_only() {
        assert_eq!(
            run_command(r"C:\Program Files\Password Vault\pvault-winsvc.exe").unwrap(),
            r#""C:\Program Files\Password Vault\pvault-winsvc.exe""#
        );
        assert_eq!(
            run_command(r"D:\pv\pvault-winsvc.exe").unwrap(),
            r#""D:\pv\pvault-winsvc.exe""#
        );
        for bad in [
            "pvault-winsvc.exe",
            r"bin\pvault-winsvc.exe",
            r"C:pvault-winsvc.exe",
            r#"C:\a" --evil "\b.exe"#,
            "C:\\a\nb.exe",
            r"\\?\C:\pv\pvault-winsvc.exe",
            "",
        ] {
            assert!(run_command(bad).is_none(), "{bad:?}");
        }
    }
}
