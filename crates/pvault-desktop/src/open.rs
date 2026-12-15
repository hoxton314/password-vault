//! `pvault-desktop --open <screen>`: start on a screen, or switch the window that already runs to
//! it (the Windows tray's "Settings" item uses `--open settings`; Linux can too).
//!
//! A fresh start just records the screen ([`set_initial`]); the app reads it at boot. A second
//! start can't reach the running window's event loop directly, so it writes the screen's name to
//! `<runtime dir>/desktop.open` (0600 on Unix) before it focuses that window and exits; the running
//! window reads and deletes the file on its 1 s tick ([`take_request`]). Navigation only: a
//! same-uid process writing the file can at most switch the screen, which it could do anyway by
//! starting the binary. Locked or not connected, the window goes there after the unlock (the
//! normal "wanted screen" rule).

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::screens::Route;

/// The request file's name in the runtime dir.
const REQUEST_FILE: &str = "desktop.open";

static INITIAL: OnceLock<Route> = OnceLock::new();

/// The screen for `name` (the window's own route names); `None` for anything else.
pub fn parse_screen(name: &str) -> Option<Route> {
    Some(match name.trim().to_ascii_lowercase().as_str() {
        "items" | "vault" => Route::Items,
        "settings" => Route::Settings,
        "devices" => Route::Devices,
        "keys" | "security-keys" => Route::SecurityKeys,
        // D72: the daemon's `OpenWindow { screen: "pastes" }` (a paste notification's Open).
        "pastes" | "paste" => Route::Pastes,
        _ => return None,
    })
}

/// The screen named by `--open <screen>` (or `--open=<screen>`) in `args`. An unknown name is
/// logged and ignored.
pub fn from_args(args: &[String]) -> Option<Route> {
    let name = args.iter().enumerate().find_map(|(i, a)| {
        if a == "--open" {
            args.get(i + 1).cloned()
        } else {
            a.strip_prefix("--open=").map(str::to_owned)
        }
    })?;
    let route = parse_screen(&name);
    if route.is_none() {
        eprintln!(
            "pvault-desktop: --open {name}: unknown screen (items, settings, devices, keys, pastes)"
        );
    }
    route
}

/// Records the screen this window starts on (once, before the app boots).
pub fn set_initial(route: Route) {
    let _ = INITIAL.set(route);
}

/// The screen this window starts on, if `--open` named one.
pub fn initial() -> Option<Route> {
    INITIAL.get().copied()
}

fn request_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join(REQUEST_FILE)
}

/// A second start: asks the running window to switch to `route`.
pub fn write_request(runtime_dir: &Path, route: Route) -> std::io::Result<()> {
    let name = name_of(route);
    let path = request_path(runtime_dir);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    use std::io::Write;
    opts.open(path)?.write_all(name.as_bytes())
}

/// The running window: a pending switch request, read and deleted. Anything unreadable or unknown
/// is deleted and ignored.
pub fn take_request(runtime_dir: &Path) -> Option<Route> {
    let path = request_path(runtime_dir);
    let text = std::fs::read(&path).ok()?;
    let _ = std::fs::remove_file(&path);
    // Short names only; anything else isn't ours.
    if text.len() > 32 {
        return None;
    }
    parse_screen(std::str::from_utf8(&text).ok()?)
}

pub(crate) fn name_of(route: Route) -> &'static str {
    match route {
        Route::Settings => "settings",
        Route::Devices => "devices",
        Route::SecurityKeys => "keys",
        Route::Pastes => "pastes",
        _ => "items",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn args_and_names() {
        let a = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            from_args(&a(&["--open", "settings"])),
            Some(Route::Settings)
        );
        assert_eq!(from_args(&a(&["--open=Keys"])), Some(Route::SecurityKeys));
        assert_eq!(from_args(&a(&["--open", "nope"])), None);
        assert_eq!(from_args(&a(&["--open", "pastes"])), Some(Route::Pastes));
        assert_eq!(from_args(&a(&["--version"])), None);
        for r in [
            Route::Items,
            Route::Settings,
            Route::Devices,
            Route::SecurityKeys,
            Route::Pastes,
        ] {
            assert_eq!(parse_screen(name_of(r)), Some(r));
        }
    }

    #[test]
    fn request_round_trip_is_taken_once() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(take_request(dir.path()), None);
        write_request(dir.path(), Route::Devices).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(request_path(dir.path()))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert_eq!(take_request(dir.path()), Some(Route::Devices));
        assert_eq!(take_request(dir.path()), None, "deleted once read");
        std::fs::write(request_path(dir.path()), b"rm -rf /").unwrap();
        assert_eq!(take_request(dir.path()), None);
        assert!(!request_path(dir.path()).exists());
    }
}
