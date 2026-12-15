//! UTF-16 helpers for Win32 strings.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;

/// `s` as a NUL-terminated UTF-16 string.
pub(crate) fn to_wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
}

/// Reads a NUL-terminated UTF-16 string.
///
/// # Safety
/// `p` must be null or point to a NUL-terminated UTF-16 string that stays valid during the call.
pub(crate) unsafe fn from_wide_ptr(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    // SAFETY: the caller guarantees a NUL terminator, so every read up to it is in bounds.
    while unsafe { *p.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: `len` u16s from `p` were just read, so the slice is valid.
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, len) })
}
