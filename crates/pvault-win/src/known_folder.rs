//! Folders as Windows itself knows them. Unlike `%ProgramFiles%` or `%SystemRoot%`, a program of the
//! user can't lead these elsewhere by changing the environment.

use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;

use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::UI::Shell::{
    FOLDERID_ProgramFiles, FOLDERID_Windows, KF_FLAG_DEFAULT, SHGetKnownFolderPath,
};
use windows_sys::core::GUID;

/// `C:\Program Files` (only administrators write there).
pub fn program_files() -> Option<PathBuf> {
    get(&FOLDERID_ProgramFiles)
}

/// `C:\Windows`.
pub fn windows() -> Option<PathBuf> {
    get(&FOLDERID_Windows)
}

fn get(id: &GUID) -> Option<PathBuf> {
    let mut p: *mut u16 = std::ptr::null_mut();
    // SAFETY: `id` is a valid GUID and `p` a writable pointer for the call; a null token means the
    // calling user.
    let hr =
        unsafe { SHGetKnownFolderPath(id, KF_FLAG_DEFAULT as u32, std::ptr::null_mut(), &mut p) };
    let path = (hr >= 0 && !p.is_null()).then(|| {
        let mut len = 0usize;
        // SAFETY: on success `p` is a NUL-terminated UTF-16 string, so every read up to the NUL is in
        // bounds.
        while unsafe { *p.add(len) } != 0 {
            len += 1;
        }
        // SAFETY: the `len` units before the NUL were just read; the memory is freed only below.
        PathBuf::from(OsString::from_wide(unsafe {
            std::slice::from_raw_parts(p, len)
        }))
    });
    // SAFETY: the caller frees `p`, also after a failure; null is allowed. Not used afterwards.
    unsafe { CoTaskMemFree(p.cast()) };
    path.filter(|p| p.is_absolute())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_folders_exist() {
        for p in [program_files(), windows()] {
            assert!(p.as_ref().is_some_and(|p| p.is_dir()), "{p:?}");
        }
        assert!(program_files() != windows());
    }
}
