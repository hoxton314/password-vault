//! Files only the user can open (the printable recovery-kit page), and opening a file with its
//! default program.
//!
//! `create_new` makes the file with `CREATE_NEW` (fails if anything exists at the path,
//! including a planted link) and a security descriptor from [`user_only_file_sddl`]: a
//! **protected** DACL (`P`: nothing inherited from the folder) with one entry granting
//! `FILE_ALL_ACCESS` to the user's SID. No SYSTEM, no Administrators, no other user. The analog of
//! Linux's `O_EXCL` + mode 0600.
//!
//! `open_with_default_app` runs `ShellExecuteW(NULL, "open", <absolute path>, NULL, NULL,
//! SW_SHOWNORMAL)`: the path is passed as the file to open, never through a command line or shell
//! string, so nothing in it is interpreted.

use crate::sddl::is_sid_string;

/// The SDDL of a user-only file: `D:P(A;;FA;;;<sid>)`. `None` for a bad SID.
pub fn user_only_file_sddl(sid: &str) -> Option<String> {
    is_sid_string(sid).then(|| format!("D:P(A;;FA;;;{sid})"))
}

#[cfg(windows)]
pub use imp::{create_new, open_with_default_app};

#[cfg(windows)]
mod imp {
    use std::io;
    use std::os::windows::io::FromRawHandle;
    use std::path::Path;

    use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_NORMAL};
    use windows_sys::Win32::System::Com::{
        COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize,
    };
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    use crate::pipe::SecurityDescriptor;
    use crate::wide::to_wide;

    /// Creates `path` (must not exist) readable and writable by the current user only.
    pub fn create_new(path: &Path) -> io::Result<std::fs::File> {
        if !path.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "use an absolute path",
            ));
        }
        let sid = crate::token::own_sid()?;
        let sddl = super::user_only_file_sddl(&sid)
            .ok_or_else(|| io::Error::other("own SID is not a SID string"))?;
        let sd = SecurityDescriptor::from_sddl(&sddl)?;
        let sa = sd.attributes();
        let w = to_wide(path.as_os_str());
        // SAFETY: `w` is NUL-terminated UTF-16 alive for the call; `sa` points to a descriptor
        // `sd` keeps alive for the call; no template handle. Share mode 0: nobody else may open
        // it while we write.
        let h = unsafe {
            CreateFileW(
                w.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                &sa,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: CreateFileW succeeded, so `h` is a new file handle nothing else owns.
        Ok(unsafe { std::fs::File::from_raw_handle(h) })
    }

    /// Opens `path` with its default program (for an `.html` file: the default browser).
    pub fn open_with_default_app(path: &Path) -> io::Result<()> {
        if !path.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "use an absolute path",
            ));
        }
        let file = to_wide(path.as_os_str());
        let verb = to_wide("open");
        // ShellExecute may hand over to shell extensions, which want COM on the calling thread:
        // run it on a short-lived thread of our own with an STA (as the docs recommend).
        std::thread::scope(|s| {
            s.spawn(|| {
                // SAFETY: initialises COM on this new thread; balanced by CoUninitialize below
                // when it succeeded (S_OK or S_FALSE, both >= 0).
                let hr = unsafe {
                    CoInitializeEx(
                        std::ptr::null(),
                        (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
                    )
                };
                // SAFETY: `verb` and `file` are NUL-terminated UTF-16 alive for the call; the
                // other pointers may be null.
                let r = unsafe {
                    ShellExecuteW(
                        std::ptr::null_mut(),
                        verb.as_ptr(),
                        file.as_ptr(),
                        std::ptr::null(),
                        std::ptr::null(),
                        SW_SHOWNORMAL,
                    )
                };
                if hr >= 0 {
                    // SAFETY: balances the successful CoInitializeEx on this thread.
                    unsafe { CoUninitialize() };
                }
                // "If the function succeeds, it returns a value greater than 32."
                if r as isize > 32 {
                    Ok(())
                } else {
                    Err(io::Error::other(format!(
                        "ShellExecute failed (code {})",
                        r as isize
                    )))
                }
            })
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("ShellExecute thread panicked")))
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::io::Write;

        #[test]
        fn create_new_is_exclusive() {
            let p = std::env::temp_dir().join(format!("pvault-pf-{}.txt", std::process::id()));
            let _ = std::fs::remove_file(&p);
            let mut f = create_new(&p).unwrap();
            f.write_all(b"synthetic").unwrap();
            drop(f);
            assert!(
                create_new(&p).is_err(),
                "CREATE_NEW refuses an existing file"
            );
            assert_eq!(std::fs::read(&p).unwrap(), b"synthetic");
            std::fs::remove_file(&p).unwrap();
            assert!(create_new(Path::new("relative.txt")).is_err());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sddl() {
        let sid = "S-1-5-21-1004336348-1177238915-682003330-1001";
        assert_eq!(
            user_only_file_sddl(sid).unwrap(),
            format!("D:P(A;;FA;;;{sid})")
        );
        assert!(user_only_file_sddl("S-1-1-0)(A;;FA;;;WD").is_none());
    }
}
