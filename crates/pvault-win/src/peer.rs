//! Who may serve the daemon pipe, and who may use it: the client's checks on the server process
//! (P9A-2) and the server's on each client process (D103). Pure: tested on Linux; `pipe` gathers
//! the facts with `token` (Windows only).
//!
//! **The client on the server.**
//! The pipe's DACL (`sddl`) only protects instances `pvault-winsvc` created. When it isn't running,
//! any process of the user may create a pipe under the same name first, including a sandboxed one
//! (a browser renderer at low integrity, an AppContainer app, a restricted token), so the client
//! checks the process that serves the pipe before it sends anything:
//!
//! 1. **Token user SID** = ours (another user's squatter is refused).
//! 2. **Integrity level** ≥ ours, capped at medium: a low-integrity or untrusted process can't
//!    serve an ordinary client. The cap keeps an elevated (high-integrity) CLI working against the
//!    normal, medium-integrity `pvault-winsvc`; a medium process of the user is outside the
//!    boundary anyway (TM-R40, as on Linux).
//! 3. **Not an AppContainer** (`TokenIsAppContainer`) and **not a restricted token**
//!    (`IsTokenRestricted`).
//! 4. **Image path** (see [`check_image`]): when the client runs from an installed layout (a
//!    `pvault-winsvc.exe` next to the client's exe), the server must be exactly that file; refused
//!    otherwise. Without that layout (a development build, a test binary) a server that isn't
//!    named `pvault-winsvc.exe` only gets a warning.
//!
//! **The server on each client** (D103, "sandboxed pipe clients refused"): checks 1-3
//! ([`check_token`], the same function). The pipe's DACL and the missing label already keep
//! AppContainer and low-integrity processes from opening it (`sddl`); this doesn't depend on them.
//! The client's image isn't checked: any medium-integrity program of the user may connect, as on
//! Linux (TM-R40).

use std::path::{Path, PathBuf};

/// `SECURITY_MANDATORY_MEDIUM_RID`.
pub const MEDIUM_RID: u32 = 0x2000;

/// The daemon's executable name.
pub const SERVER_EXE: &str = "pvault-winsvc.exe";

/// What one end of the pipe learned about the other process's token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenFacts {
    /// The token user's string SID.
    pub sid: String,
    /// The mandatory integrity level's RID (`0x2000` medium, `0x3000` high, `0x1000` low).
    pub integrity_rid: u32,
    /// `TokenIsAppContainer`.
    pub app_container: bool,
    /// `IsTokenRestricted`.
    pub restricted: bool,
}

/// Why the process at the other end of the pipe was refused. The text names that process ("served
/// by ...", "refused a pipe client: ...").
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// It runs as another user.
    #[error("a process of another user")]
    OtherUser,
    /// It runs at a lower integrity level than ours (capped at medium).
    #[error("a process at a lower integrity level (0x{0:x})")]
    LowIntegrity(u32),
    /// It is an AppContainer process.
    #[error("an AppContainer process")]
    AppContainer,
    /// It has a restricted token.
    #[error("a process with a restricted token")]
    Restricted,
    /// The server isn't the installed `pvault-winsvc.exe`.
    #[error("{0}, not by the installed pvault-winsvc.exe")]
    WrongImage(String),
}

/// Checks 1–3 of the module docs, by either end on the `other` process.
pub fn check_token(own: &TokenFacts, other: &TokenFacts) -> Result<(), Refusal> {
    if other.sid != own.sid {
        return Err(Refusal::OtherUser);
    }
    if other.integrity_rid < own.integrity_rid.min(MEDIUM_RID) {
        return Err(Refusal::LowIntegrity(other.integrity_rid));
    }
    if other.app_container {
        return Err(Refusal::AppContainer);
    }
    if other.restricted {
        return Err(Refusal::Restricted);
    }
    Ok(())
}

/// The image check's verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImageVerdict {
    /// The installed `pvault-winsvc.exe` (or a development layout whose server has that name).
    Ok,
    /// No installed layout to compare against and the server has another name: allowed, logged.
    Warn(String),
}

/// Lower-cased, `\\?\`-less, `/` → `\` form of a Windows path, for comparing (NTFS names are
/// case-insensitive; `canonicalize` adds the verbatim prefix).
pub fn normalize_windows_path(p: &str) -> String {
    let p = p.replace('/', "\\");
    let p = p
        .strip_prefix(r"\\?\UNC\")
        .map(|r| format!(r"\\{r}"))
        .or_else(|| p.strip_prefix(r"\\?\").map(str::to_owned))
        .unwrap_or(p);
    p.to_lowercase()
}

/// Check 4 of the module docs. `installed_server` = `<client exe's dir>\pvault-winsvc.exe` if that
/// file exists; `server_image` = the serving process's image path. Both should already be
/// canonical (the caller resolves links) when available.
pub fn check_image(
    installed_server: Option<&Path>,
    server_image: &Path,
) -> Result<ImageVerdict, Refusal> {
    let server = normalize_windows_path(&server_image.to_string_lossy());
    match installed_server {
        Some(expected) => {
            if normalize_windows_path(&expected.to_string_lossy()) == server {
                Ok(ImageVerdict::Ok)
            } else {
                Err(Refusal::WrongImage(server_image.display().to_string()))
            }
        }
        None => {
            let name = server.rsplit('\\').next().unwrap_or_default();
            if name == SERVER_EXE {
                Ok(ImageVerdict::Ok)
            } else {
                Ok(ImageVerdict::Warn(format!(
                    "the daemon pipe is served by {} (no installed pvault-winsvc.exe next to this \
                     program to compare with)",
                    server_image.display()
                )))
            }
        }
    }
}

/// `<dir of exe>\pvault-winsvc.exe`, the installed layout's server, for [`check_image`].
pub fn installed_server_beside(exe: &Path) -> Option<PathBuf> {
    exe.parent().map(|d| d.join(SERVER_EXE))
}

/// Whether `name` is a local named pipe path `\\.\pipe\<name>` (the `--socket` override on Windows,
/// P9A-5): not a UNC pipe on another machine (`\\host\pipe\…`), no `.`/`..` components (Win32
/// normalises `\\.\` paths, so `\\.\pipe\..\x` would leave the pipe namespace), no `/`, no NUL.
pub fn is_local_pipe_name(name: &str) -> bool {
    const PREFIX: &str = r"\\.\pipe\";
    if name.len() <= PREFIX.len() || !name.is_char_boundary(PREFIX.len()) {
        return false;
    }
    let (head, rest) = name.split_at(PREFIX.len());
    head.eq_ignore_ascii_case(PREFIX)
        && !rest.contains(['/', '\0'])
        && rest
            .split('\\')
            .all(|c| !c.is_empty() && c != "." && c != "..")
}

#[cfg(test)]
mod tests {
    use super::*;

    const SID: &str = "S-1-5-21-1-2-3-1001";

    fn facts(rid: u32) -> TokenFacts {
        TokenFacts {
            sid: SID.into(),
            integrity_rid: rid,
            app_container: false,
            restricted: false,
        }
    }

    #[test]
    fn token_checks() {
        let me = facts(MEDIUM_RID);
        assert_eq!(check_token(&me, &facts(MEDIUM_RID)), Ok(()));
        assert_eq!(check_token(&me, &facts(0x3000)), Ok(()));
        assert_eq!(
            check_token(&me, &facts(0x1000)),
            Err(Refusal::LowIntegrity(0x1000))
        );
        assert_eq!(check_token(&me, &facts(0)), Err(Refusal::LowIntegrity(0)));
        // An elevated client accepts the medium daemon (cap at medium).
        assert_eq!(check_token(&facts(0x3000), &facts(MEDIUM_RID)), Ok(()));
        // A low-integrity client accepts a low server (nothing above it to protect).
        assert_eq!(check_token(&facts(0x1000), &facts(0x1000)), Ok(()));
        let other = TokenFacts {
            sid: "S-1-5-21-1-2-3-1002".into(),
            ..facts(MEDIUM_RID)
        };
        assert_eq!(check_token(&me, &other), Err(Refusal::OtherUser));
        let ac = TokenFacts {
            app_container: true,
            ..facts(MEDIUM_RID)
        };
        assert_eq!(check_token(&me, &ac), Err(Refusal::AppContainer));
        let r = TokenFacts {
            restricted: true,
            ..facts(MEDIUM_RID)
        };
        assert_eq!(check_token(&me, &r), Err(Refusal::Restricted));
    }

    /// D103: what the daemon (medium) says about a client that is sandboxed in more than one way,
    /// as browser renderers and Store apps are; the browser's own native host is an ordinary
    /// medium process.
    #[test]
    fn sandboxed_clients() {
        let daemon = facts(MEDIUM_RID);
        assert_eq!(check_token(&daemon, &facts(MEDIUM_RID)), Ok(()));
        let store_app = TokenFacts {
            app_container: true,
            ..facts(0x1000)
        };
        let renderer = TokenFacts {
            restricted: true,
            ..facts(0)
        };
        for c in [store_app, renderer] {
            assert!(check_token(&daemon, &c).is_err(), "{c:?}");
        }
        // An elevated daemon (started from an administrator's console) caps at medium too.
        assert_eq!(check_token(&facts(0x3000), &facts(MEDIUM_RID)), Ok(()));
        assert!(check_token(&facts(0x3000), &facts(0x1000)).is_err());
        assert_eq!(Refusal::AppContainer.to_string(), "an AppContainer process");
    }

    #[test]
    fn image_checks() {
        let installed = Path::new(r"C:\Program Files\Password Vault\pvault-winsvc.exe");
        assert_eq!(
            check_image(
                Some(installed),
                Path::new(r"\\?\c:\program files\password vault\PVAULT-WINSVC.EXE")
            ),
            Ok(ImageVerdict::Ok)
        );
        assert!(matches!(
            check_image(
                Some(installed),
                Path::new(r"C:\Users\u\AppData\Local\Temp\pvault-winsvc.exe")
            ),
            Err(Refusal::WrongImage(_))
        ));
        assert_eq!(
            check_image(None, Path::new(r"C:\dev\target\debug\pvault-winsvc.exe")),
            Ok(ImageVerdict::Ok)
        );
        assert!(matches!(
            check_image(
                None,
                Path::new(r"C:\dev\target\debug\deps\pvault_win-1234.exe")
            ),
            Ok(ImageVerdict::Warn(_))
        ));
        assert_eq!(
            normalize_windows_path(r"\\?\UNC\srv\share\x.exe"),
            r"\\srv\share\x.exe"
        );
    }

    #[test]
    fn local_pipe_names() {
        assert!(is_local_pipe_name(r"\\.\pipe\pvault-S-1-5-18-daemon"));
        assert!(is_local_pipe_name(r"\\.\PIPE\test\sub"));
        for bad in [
            r"\\.\pipe\",
            r"\\host\pipe\pvault",
            r"\\?\pipe\pvault",
            r"C:\pipe\pvault",
            r"\\.\pipe\..\C:\x",
            r"\\.\pipe\a\..\b",
            r"\\.\pipe\a\.\b",
            r"\\.\pipe\a\\b",
            r"\\.\pipe\a/b",
            "\\\\.\\pipe\\a\0",
            r"\\.\pipeX",
            "\\\\.\\pip\u{e9}\\x",
        ] {
            assert!(!is_local_pipe_name(bad), "{bad}");
        }
    }
}
