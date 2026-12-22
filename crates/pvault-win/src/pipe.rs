//! The daemon's named pipe (Windows IPC transport): the listener `pvault-winsvc` serves and the
//! connect the CLI, the desktop and the native-messaging host use.
//!
//! - **Name and DACL** from [`crate::sddl`]: `\\.\pipe\pvault-<SID>-daemon`, protected DACL granting
//!   only the user SID, owner = the user.
//! - **Server**: the first instance is created with `FILE_FLAG_FIRST_PIPE_INSTANCE`, so if the name
//!   exists already (another `pvault-winsvc`, or a squatter) [`PipeListener::bind`] fails with
//!   `ERROR_ACCESS_DENIED` and the daemon exits: single instance falls out of this. Every instance
//!   has `PIPE_REJECT_REMOTE_CLIENTS` (no SMB clients). After a client connects, the server checks
//!   the client process's token (`GetNamedPipeClientProcessId` → `OpenProcess` → token,
//!   `crate::peer`): user SID = ours (the analog of `SO_PEERCRED`), integrity level ≥ ours capped
//!   at medium, not an AppContainer, not a restricted token (D103: no sandboxed clients). It drops
//!   the connection otherwise.
//! - **Client**: [`connect`] opens the pipe (tokio's default `SECURITY_SQOS_PRESENT |
//!   SECURITY_IDENTIFICATION`, so the server can't impersonate us beyond identification) and checks
//!   the server process (`GetNamedPipeServerProcessId`) before sending anything (`crate::peer`):
//!   token user SID = ours, integrity level ≥ ours (capped at medium), not an AppContainer, not a
//!   restricted token, and, in an installed layout, the image is the `pvault-winsvc.exe` next to
//!   the client. So a pipe squatted under our name by another user or by a sandboxed process of
//!   ours (while `pvault-winsvc` isn't running) is refused. `--socket` overrides must be local
//!   `\\.\pipe\…` names (no UNC pipes on other machines).
//!
//! Limits: the pid checks have the usual pid-reuse window (a process that connects and exits at
//! once could be replaced by another under the same pid before the check); a process of the same
//! user passes them, which matches Linux, where same-uid code is outside the boundary too (TM-R40:
//! the daemon trusts a factor, not a connection).

use std::io;
use std::os::windows::io::AsRawHandle;
use std::time::Duration;

use tokio::net::windows::named_pipe::{
    ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
};
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_PIPE_BUSY, HLOCAL, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows_sys::Win32::System::Pipes::{GetNamedPipeClientProcessId, GetNamedPipeServerProcessId};

use crate::sddl;

/// How long [`connect`] waits for a free pipe instance.
const BUSY_WAIT: Duration = Duration::from_secs(2);

/// The daemon's pipe name for the current user.
pub fn own_pipe_name() -> io::Result<String> {
    let sid = crate::token::own_sid()?;
    sddl::pipe_name(&sid).ok_or_else(|| io::Error::other("own SID is not a SID string"))
}

/// A security descriptor built from SDDL, freed on drop.
pub(crate) struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

// SAFETY: the descriptor is a self-relative block owned by this value and never written after
// creation; Win32 only reads it (CreateNamedPipeW copies what it needs).
unsafe impl Send for SecurityDescriptor {}
// SAFETY: as above: read-only after creation.
unsafe impl Sync for SecurityDescriptor {}

impl SecurityDescriptor {
    pub(crate) fn from_sddl(sddl: &str) -> io::Result<Self> {
        let w = crate::wide::to_wide(sddl);
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: `w` is NUL-terminated UTF-16 alive for the call; `sd` is a valid out pointer;
        // the size out pointer may be null.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                w.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(sd))
    }

    pub(crate) fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW (LocalAlloc),
        // freed exactly once.
        unsafe { LocalFree(self.0 as HLOCAL) };
    }
}

/// A connected, verified client.
#[derive(Debug)]
pub struct Accepted {
    /// The pipe instance, ready for the IPC protocol.
    pub pipe: NamedPipeServer,
    /// The client's process id.
    pub pid: u32,
}

/// The daemon's listener: one pending pipe instance at a time.
pub struct PipeListener {
    name: String,
    own: crate::peer::TokenFacts,
    sd: SecurityDescriptor,
    next: NamedPipeServer,
}

impl std::fmt::Debug for PipeListener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PipeListener")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl PipeListener {
    /// Creates the first instance of the current user's pipe. Fails if the pipe exists already
    /// (another daemon runs, or the name is squatted). Needs a tokio runtime.
    pub fn bind() -> io::Result<Self> {
        Self::bind_to(own_pipe_name()?)
    }

    /// [`Self::bind`] under `name` (tests use names of their own).
    fn bind_to(name: String) -> io::Result<Self> {
        let own = crate::token::own_facts()?;
        let sd = SecurityDescriptor::from_sddl(
            &sddl::pipe_sddl(&own.sid).ok_or_else(|| io::Error::other("bad own SID"))?,
        )?;
        let next = create(&name, &sd, true)?;
        Ok(Self {
            name,
            own,
            sd,
            next,
        })
    }

    /// The pipe's name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Waits for the next client whose process passes [`crate::peer::check_token`]. Clients that fail the check are
    /// disconnected and logged; only errors creating a new instance are returned.
    pub async fn accept(&mut self) -> io::Result<Accepted> {
        loop {
            let connected = self.next.connect().await;
            // A fresh instance takes the next client while this one is checked and served.
            let fresh = create(&self.name, &self.sd, false)?;
            let pipe = std::mem::replace(&mut self.next, fresh);
            if let Err(e) = connected {
                tracing::debug!(error = %e, "pipe connect failed; waiting for the next client");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
            match client_pid(&pipe).and_then(|pid| Ok((pid, crate::token::process_token(pid)?))) {
                Ok((pid, facts)) => match crate::peer::check_token(&self.own, &facts) {
                    Ok(()) => return Ok(Accepted { pipe, pid }),
                    Err(r) => tracing::warn!(pid, "refused a pipe client: {r}"),
                },
                Err(e) => tracing::warn!(error = %e, "refused a pipe client: identity unknown"),
            }
            let _ = pipe.disconnect();
        }
    }
}

/// Whether a [`PipeListener::bind`] error means the name is taken already (by another
/// `pvault-winsvc` or a squatter): `FILE_FLAG_FIRST_PIPE_INSTANCE` answers `ERROR_ACCESS_DENIED`.
/// [`connect`] then tells the two apart (a squatter fails the client's checks).
pub fn name_taken(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(c) if c == ERROR_ACCESS_DENIED as i32 || c == ERROR_PIPE_BUSY as i32)
}

fn create(name: &str, sd: &SecurityDescriptor, first: bool) -> io::Result<NamedPipeServer> {
    let mut attrs = sd.attributes();
    // SAFETY: `attrs` is a valid SECURITY_ATTRIBUTES whose descriptor lives in `sd`, both alive
    // for the call (CreateNamedPipeW copies the descriptor into the pipe object).
    unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .access_inbound(true)
            .access_outbound(true)
            .create_with_security_attributes_raw(
                name,
                (&mut attrs as *mut SECURITY_ATTRIBUTES).cast(),
            )
    }
}

fn client_pid(pipe: &NamedPipeServer) -> io::Result<u32> {
    let mut pid = 0u32;
    // SAFETY: the handle is a live pipe instance owned by `pipe`; `pid` is a valid out pointer.
    if unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &mut pid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(pid)
}

fn server_pid(pipe: &NamedPipeClient) -> io::Result<u32> {
    let mut pid = 0u32;
    // SAFETY: as in `client_pid`.
    if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut pid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(pid)
}

/// Connects to the current user's daemon pipe and checks the process that serves it.
/// `NotFound` when no daemon runs.
pub async fn connect() -> io::Result<NamedPipeClient> {
    connect_to(&own_pipe_name()?).await
}

/// [`connect`] to a pipe by name (`--socket` overrides, tests): a local `\\.\pipe\…` name only.
/// The server must pass `check_server`.
pub async fn connect_to(name: &str) -> io::Result<NamedPipeClient> {
    if !crate::peer::is_local_pipe_name(name) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            r"the daemon pipe must be a local \\.\pipe\ name",
        ));
    }
    let own = crate::token::own_facts()?;
    let start = std::time::Instant::now();
    let client = loop {
        match ClientOptions::new().open(name) {
            Ok(c) => break c,
            Err(e)
                if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32)
                    && start.elapsed() < BUSY_WAIT =>
            {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(e) => return Err(e),
        }
    };
    check_server(&client, &own)?;
    Ok(client)
}

/// The client's checks on the pipe's server process (`crate::peer`). `PermissionDenied` when it
/// fails them.
fn check_server(client: &NamedPipeClient, own: &crate::peer::TokenFacts) -> io::Result<()> {
    let pid = server_pid(client)?;
    let (facts, image) = crate::token::process_facts(pid)?;
    let refused = |r: crate::peer::Refusal| {
        tracing::error!(pid, refusal = %r, "refused the daemon pipe's server");
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("the daemon pipe is served by {r}; refusing"),
        )
    };
    crate::peer::check_token(own, &facts).map_err(refused)?;
    let installed = std::env::current_exe()
        .ok()
        .and_then(|exe| crate::peer::installed_server_beside(&exe))
        .filter(|p| p.is_file());
    let Some(image) = image else {
        // An installed layout requires the image; without one there is nothing to compare.
        return match installed {
            Some(_) => Err(refused(crate::peer::Refusal::WrongImage(
                "an unknown image".into(),
            ))),
            None => Ok(()),
        };
    };
    // Resolve links / short names on both sides where possible (compared case-insensitively).
    let canon = |p: &std::path::Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let installed = installed.map(|p| canon(&p));
    match crate::peer::check_image(installed.as_deref(), &canon(&image)).map_err(refused)? {
        crate::peer::ImageVerdict::Ok => Ok(()),
        crate::peer::ImageVerdict::Warn(w) => {
            tracing::warn!(pid, "{w}");
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn round_trip_and_single_instance() {
        let mut l = PipeListener::bind().unwrap();
        assert!(
            PipeListener::bind().is_err(),
            "a second server must not start"
        );
        let server = tokio::spawn(async move {
            let mut a = l.accept().await.unwrap();
            assert_eq!(a.pid, std::process::id());
            let mut b = [0u8; 4];
            a.pipe.read_exact(&mut b).await.unwrap();
            a.pipe.write_all(&b).await.unwrap();
        });
        let mut c = connect().await.unwrap();
        c.write_all(b"ping").await.unwrap();
        let mut b = [0u8; 4];
        c.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"ping");
        server.await.unwrap();
    }

    /// Lowers this process's own token to low integrity (allowed without privileges). Test only.
    fn lower_own_integrity() -> io::Result<()> {
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
        use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
        use windows_sys::Win32::Security::{
            GetLengthSid, PSID, SID_AND_ATTRIBUTES, SetTokenInformation, TOKEN_ADJUST_DEFAULT,
            TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TokenIntegrityLevel,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
        /// `SE_GROUP_INTEGRITY`.
        const SE_GROUP_INTEGRITY: u32 = 0x20;
        let w = crate::wide::to_wide("S-1-16-4096");
        let mut sid: PSID = std::ptr::null_mut();
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: `w` is NUL-terminated and alive; both out pointers are valid; the label points
        // to the SID allocated by the first call, freed once after its last use; the token handle
        // is closed once.
        unsafe {
            if ConvertStringSidToSidW(w.as_ptr(), &mut sid) == 0 {
                return Err(io::Error::last_os_error());
            }
            let access = TOKEN_QUERY | TOKEN_ADJUST_DEFAULT;
            let mut r = Ok(());
            if OpenProcessToken(GetCurrentProcess(), access, &mut token) == 0 {
                r = Err(io::Error::last_os_error());
            } else {
                let label = TOKEN_MANDATORY_LABEL {
                    Label: SID_AND_ATTRIBUTES {
                        Sid: sid,
                        Attributes: SE_GROUP_INTEGRITY,
                    },
                };
                let len = size_of::<TOKEN_MANDATORY_LABEL>() as u32 + GetLengthSid(sid);
                let label = (&raw const label).cast();
                if SetTokenInformation(token, TokenIntegrityLevel, label, len) == 0 {
                    r = Err(io::Error::last_os_error());
                }
                CloseHandle(token);
            }
            LocalFree(sid as HLOCAL);
            r
        }
    }

    const CHILD_ENV: &str = "PVAULT_TEST_LOW_CLIENT";

    /// The child of [`sandboxed_client_is_refused`]: opens the pipe while still at medium (a low
    /// process can't: no write up), then drops to low integrity and says so. Nothing in a normal
    /// test run.
    #[tokio::test]
    async fn low_client_child() {
        let Ok(name) = std::env::var(CHILD_ENV) else {
            return;
        };
        let _pipe = ClientOptions::new().open(&name).unwrap();
        let low = lower_own_integrity().is_ok()
            && crate::token::own_facts().unwrap().integrity_rid < crate::peer::MEDIUM_RID;
        println!("\nchild: {}", if low { "low" } else { "medium" });
        // Until the parent has looked at this process.
        let _ = std::io::stdin().read_line(&mut String::new());
    }

    /// D103: a client whose process is at low integrity by the time the server looks is refused,
    /// and the next ordinary client is served.
    #[tokio::test]
    async fn sandboxed_client_is_refused() {
        use std::io::{BufRead as _, Write as _};
        use std::process::{Command, Stdio};
        let name = format!("{}-test-{}", own_pipe_name().unwrap(), std::process::id());
        let mut l = PipeListener::bind_to(name.clone()).unwrap();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "pipe::tests::low_client_child", "--nocapture"])
            .env(CHILD_ENV, &name)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let said = std::io::BufReader::new(child.stdout.take().unwrap())
            .lines()
            .map_while(Result::ok)
            .find_map(|l| l.strip_prefix("child: ").map(str::to_owned))
            .expect("the child connects and reports");
        let ours = tokio::spawn(async move {
            // The child holds the only instance until the server accepts it.
            let c = connect_to(&name).await.unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
            drop(c);
        });
        let first = l.accept().await.unwrap().pid;
        if said == "low" {
            assert_eq!(first, std::process::id(), "the low client was served");
        } else {
            // Wine doesn't lower a token's integrity level.
            eprintln!("SKIPPED: this system can't lower a process's integrity level");
            assert_eq!(first, child.id());
            assert_eq!(l.accept().await.unwrap().pid, std::process::id());
        }
        ours.await.unwrap();
        child.stdin.take().unwrap().write_all(b"\n").unwrap();
        child.wait().unwrap();
    }
}
