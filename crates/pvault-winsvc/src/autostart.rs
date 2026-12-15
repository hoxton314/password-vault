//! "Start with Windows" (design board 18) for the daemon's `GetAutostart` / `SetAutostart`: the
//! same HKCU `Run` value and path rules as `pvault-winsvc --install` / `--uninstall`
//! (`pvault_win::autostart`). The logic is pure over a [`RunValue`] store (tested on Linux); the
//! Windows build plugs in the registry and implements the daemon's `AutostartPort`.
//!
//! **On** means the value starts *this* executable (`"<current exe>"`, compared without regard to
//! ASCII case, as Windows paths are). A value left by a copy elsewhere reads as off, and turning
//! the switch on rewrites it to this executable, as `--install` does.

use std::io;

/// Where the `Run` value lives (the registry on Windows, a fake in tests).
pub trait RunValue: Send + Sync + 'static {
    /// The current value, if any.
    fn read(&self) -> io::Result<Option<String>>;
    /// Writes the value for `exe` (quoted, path rules checked); returns what was written.
    fn write(&self, exe: &str) -> io::Result<String>;
    /// Deletes the value (no error if there is none).
    fn delete(&self) -> io::Result<()>;
}

/// Start at logon for the executable at `exe`.
pub struct Autostart<R> {
    store: R,
    /// This executable's absolute path (`std::env::current_exe`).
    exe: String,
}

impl<R: RunValue> Autostart<R> {
    /// For the executable at `exe`.
    pub fn new(store: R, exe: String) -> Self {
        Self { store, exe }
    }

    /// Whether the value starts this executable.
    pub fn get(&self) -> io::Result<bool> {
        let Some(want) = pvault_win::autostart::run_command(&self.exe) else {
            return Ok(false);
        };
        Ok(self
            .store
            .read()?
            .is_some_and(|v| v.trim().eq_ignore_ascii_case(&want)))
    }

    /// Writes (on) or deletes (off) the value.
    pub fn set(&self, on: bool) -> io::Result<()> {
        if on {
            self.store.write(&self.exe).map(drop)
        } else {
            self.store.delete()
        }
    }
}

/// The registry's `HKCU\…\Run\PasswordVault`.
#[cfg(windows)]
pub struct HkcuRun;

#[cfg(windows)]
impl RunValue for HkcuRun {
    fn read(&self) -> io::Result<Option<String>> {
        pvault_win::autostart::installed()
    }

    fn write(&self, exe: &str) -> io::Result<String> {
        pvault_win::autostart::install(std::path::Path::new(exe))
    }

    fn delete(&self) -> io::Result<()> {
        pvault_win::autostart::uninstall().map(drop)
    }
}

#[cfg(windows)]
impl<R: RunValue> pvault_daemon::daemon::AutostartPort for Autostart<R> {
    fn get(&self) -> io::Result<bool> {
        Autostart::get(self)
    }

    fn set(&self, on: bool) -> io::Result<()> {
        Autostart::set(self, on)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// The registry, with `--install`'s path rules.
    #[derive(Default)]
    struct Fake(Mutex<Option<String>>);

    impl RunValue for &'static Fake {
        fn read(&self) -> io::Result<Option<String>> {
            Ok(self.0.lock().unwrap().clone())
        }
        fn write(&self, exe: &str) -> io::Result<String> {
            let v = pvault_win::autostart::run_command(exe)
                .ok_or_else(|| io::Error::other("bad path"))?;
            *self.0.lock().unwrap() = Some(v.clone());
            Ok(v)
        }
        fn delete(&self) -> io::Result<()> {
            *self.0.lock().unwrap() = None;
            Ok(())
        }
    }

    const EXE: &str = r"C:\Users\Synthetic User\AppData\Local\PasswordVault\pvault-winsvc.exe";

    fn fake() -> &'static Fake {
        Box::leak(Box::default())
    }

    #[test]
    fn on_off_round_trip() {
        let f = fake();
        let a = Autostart::new(f, EXE.into());
        assert!(!a.get().unwrap());
        a.set(true).unwrap();
        assert_eq!(f.0.lock().unwrap().as_deref(), Some(&*format!("\"{EXE}\"")));
        assert!(a.get().unwrap());
        a.set(false).unwrap();
        assert!(!a.get().unwrap());
        // Off twice is fine.
        a.set(false).unwrap();
    }

    #[test]
    fn only_this_exe_counts_as_on() {
        let f = fake();
        let a = Autostart::new(f, EXE.into());
        *f.0.lock().unwrap() = Some(r#""D:\old\pvault-winsvc.exe""#.into());
        assert!(!a.get().unwrap(), "another copy's value");
        *f.0.lock().unwrap() = Some(format!("\"{}\"", EXE.to_ascii_uppercase()));
        assert!(a.get().unwrap(), "case doesn't matter");
        // Turning on rewrites it to this exe.
        *f.0.lock().unwrap() = Some(r#""D:\old\pvault-winsvc.exe""#.into());
        a.set(true).unwrap();
        assert!(a.get().unwrap());
    }

    #[test]
    fn a_bad_own_path_is_refused_not_written() {
        let f = fake();
        let a = Autostart::new(f, r"relative\pvault-winsvc.exe".into());
        assert!(!a.get().unwrap());
        assert!(a.set(true).is_err());
        assert_eq!(*f.0.lock().unwrap(), None);
    }
}
