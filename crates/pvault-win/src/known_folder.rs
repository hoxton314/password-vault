//! Folders as Windows itself knows them. Unlike `%ProgramFiles%` or `%SystemRoot%`, a program of the
//! user can't lead these elsewhere by changing the environment. [`admin_only`] checks that a program in
//! one of them really can't be replaced by the user's other programs.

use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::ErrorKind;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_FLAG_BACKUP_SEMANTICS, FILE_WRITE_DATA, WRITE_DAC, WRITE_OWNER,
};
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

/// Whether `dir` holds programs whose names start with `prefix`, and only an administrator can change
/// them: each is in `Program Files` after links are followed, and neither it nor a folder on the way there
/// lets this process write, delete or set permissions. The place alone doesn't show that: a file **moved**
/// there from the user's folders keeps its old permissions, and a link can lead out.
///
/// A process that runs elevated itself could change everything, so there only the place counts.
pub fn admin_only(dir: &Path, prefix: &str) -> bool {
    let Some(root) = program_files().and_then(|p| std::fs::canonicalize(p).ok()) else {
        return false;
    };
    let elevated = crate::token::own_facts().is_ok_and(|f| f.integrity_rid >= HIGH_RID);
    let good = |p: &Path| {
        std::fs::canonicalize(p).is_ok_and(|real| {
            real.starts_with(&root)
                && (elevated || !real.ancestors().take_while(|a| *a != root).any(can_change))
        })
    };
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    let mut found = false;
    for e in entries {
        let Ok(e) = e else { return false };
        let name = e.file_name().to_string_lossy().to_ascii_lowercase();
        if name.starts_with(prefix) {
            found = true;
            if !good(&e.path()) {
                return false;
            }
        }
    }
    found && good(dir)
}

/// `SECURITY_MANDATORY_HIGH_RID`.
const HIGH_RID: u32 = 0x3000;

/// Whether this process may change `path` (a file or a folder). It only asks for the access and changes
/// nothing. Everything but a clear refusal counts as yes.
fn can_change(path: &Path) -> bool {
    [FILE_WRITE_DATA, DELETE, WRITE_DAC, WRITE_OWNER]
        .into_iter()
        .any(|access| {
            let opened = OpenOptions::new()
                .access_mode(access)
                // Without it a folder can't be opened.
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(path);
            !matches!(opened, Err(e) if e.kind() == ErrorKind::PermissionDenied)
        })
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

    #[test]
    fn a_users_own_file_is_not_admin_only() {
        let dir = std::env::temp_dir().join(format!("pvault-kf-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("age.exe");
        std::fs::write(&file, b"synthetic").unwrap();
        assert!(can_change(&dir) && can_change(&file));
        assert!(!admin_only(&dir, "age"));
        assert_eq!(std::fs::read(&file).unwrap(), b"synthetic");
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(!admin_only(&dir, "age"), "a missing folder");
        // Even an elevated process can't change the system's own files.
        assert!(!can_change(
            &windows().unwrap().join("System32").join("kernel32.dll")
        ));
    }
}
