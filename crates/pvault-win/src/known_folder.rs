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
    let elevated = crate::token::own_facts().is_ok_and(|f| f.integrity_rid >= HIGH_RID);
    in_place(dir, prefix, elevated)
}

/// [`admin_only`]; `elevated`: only the place counts.
fn in_place(dir: &Path, prefix: &str, elevated: bool) -> bool {
    let Some(root) = program_files().and_then(|p| std::fs::canonicalize(p).ok()) else {
        return false;
    };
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
    }

    /// Runs `f` on this thread as the same user without administrator rights and privileges.
    fn without_admin<R>(f: impl FnOnce() -> R) -> R {
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
        use windows_sys::Win32::Security::{
            CreateRestrictedToken, DISABLE_MAX_PRIVILEGE, ImpersonateLoggedOnUser, LUA_TOKEN,
            RevertToSelf, TOKEN_DUPLICATE, TOKEN_QUERY,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
        let (mut own, mut limited): (HANDLE, HANDLE) = (std::ptr::null_mut(), std::ptr::null_mut());
        // SAFETY: both out pointers are valid; the empty lists may be null with a count of 0; each handle
        // is used while open and closed once.
        unsafe {
            assert!(
                OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &mut own) != 0
            );
            assert!(
                CreateRestrictedToken(
                    own,
                    DISABLE_MAX_PRIVILEGE | LUA_TOKEN,
                    0,
                    std::ptr::null(),
                    0,
                    std::ptr::null(),
                    0,
                    std::ptr::null(),
                    &mut limited,
                ) != 0
            );
            assert!(ImpersonateLoggedOnUser(limited) != 0);
            CloseHandle(limited);
            CloseHandle(own);
        }
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
        // SAFETY: no arguments; ends the impersonation of this thread.
        assert!(unsafe { RevertToSelf() } != 0);
        r.unwrap_or_else(|e| std::panic::resume_unwind(e))
    }

    /// `icacls path args`; what it says.
    fn icacls(path: &Path, args: &[&str]) -> String {
        let out =
            std::process::Command::new(windows().unwrap().join("System32").join("icacls.exe"))
                .arg(path)
                .args(args)
                .output()
                .unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// A program copied into `Program Files` is accepted, one moved there from the user's folders isn't.
    #[test]
    fn a_moved_program_is_not_admin_only() {
        let system = windows().unwrap().join("System32").join("kernel32.dll");
        assert!(!without_admin(|| can_change(&system)));

        let name = format!("pvault-kf-moved-{}", std::process::id());
        let dir = program_files().unwrap().join(&name);
        if std::fs::create_dir(&dir).is_err() {
            eprintln!("the rest is skipped: it needs an administrator");
            return;
        }
        let (own, there) = (std::env::temp_dir().join(&name), dir.join("age.exe"));
        std::fs::write(&own, b"synthetic").unwrap();
        std::fs::copy(&own, &there).unwrap();
        let before = icacls(&there, &[]);
        // What an elevated program makes belongs to the Administrators. Where UAC is off (GitHub's
        // machines) it belongs to the user, who may then change it: made as with UAC here.
        icacls(&dir, &["/setowner", "*S-1-5-32-544", "/T"]);
        icacls(&dir, &["/reset", "/T"]);
        let after = icacls(&there, &[]);
        let copied = without_admin(|| in_place(&dir, "age", false));
        std::fs::remove_file(&there).unwrap();
        std::fs::rename(&own, &there).unwrap();
        let moved = without_admin(|| in_place(&dir, "age", false));
        let place = in_place(&dir, "age", true);
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(copied, "a copied program: {before}\n{after}");
        assert!(!moved, "a moved program");
        assert!(place, "an elevated process");
    }
}
