//! The prompt overlay's launcher: approvals (D46 / TM-R40: Secret Service access, ssh-agent
//! signatures, secret releases to non-owner connections, and their PIN prompts) are shown by
//! `pvault-picker --prompt-overlay`, a floating dialog window (a normal xdg toplevel, app id
//! [`pvault_native::desktop::PROMPT_APP_ID`], `<app id>.prompt`) that the compositor centres on the
//! active monitor, instead of inside the vault window ([`crate::daemon::Prompter`] routes them).
//!
//! **Started on demand by the daemon, over a socket pair.** When an approval opens and no overlay
//! runs, the daemon makes a `socketpair`, starts `pvault-picker --prompt-overlay` from its
//! own directory with the other end as **stdin**, and serves its end itself
//! ([`serve_overlay`]), with a connection id chosen before the process even runs, so the prompt is
//! queued for it at once. The connection is the overlay *by construction*: a same-uid process that
//! connects to the public socket and says it is a `PromptOverlay` gets no prompts (they are
//! routed by connection id) and the same request limits. The overlay gets the session's variables
//! as the user manager has them **now** ([`crate::session_env`]), not the daemon's own environment
//! from its start (it may start before the session imports `WAYLAND_DISPLAY`).
//!
//! Why on demand and not a resident client: a resident one would have to connect to the public
//! socket and *say* what it is (no better than any same-uid process). Starting it costs a process
//! start and a wgpu surface (a few hundred ms), which is small next to reaching for the YubiKey;
//! while approvals follow each other (approval → PIN → approval again) the same process stays
//! (its window closes between prompts and opens again for the next), and the daemon closes it
//! [`OVERLAY_GRACE`](crate::daemon::OVERLAY_GRACE) after its last prompt.
//!
//! **Trust.** The overlay is never the owner connection and may send only `Status` and
//! `AnswerPrompt` for the prompts routed to it. On a touch-only prompt an `Approve` is ignored (the
//! touch approves); it can deny or cancel (a denial of service), or type a PIN (a wrong one costs
//! one of the key's PIN retries; a ceremony sends at most one wrong PIN, P3B-3). Same-uid code
//! that replaces the binary is out of scope (Phase 3 handoff, "Same-uid code").

use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Weak};
use std::time::Duration;

use pvault_native::ipc::ClientKind;
use pvault_native::ipc::server::{ConnConfig, ServeOptions, serve_connection_with};
use tokio::sync::watch;

use crate::daemon::{Backend, Daemon, OverlayLauncher};

/// The overlay's program next to the daemon (both are installed to `/opt/pvault/bin`, root-owned).
pub const OVERLAY_PROGRAM: &str = "pvault-picker";
/// The flag that makes `pvault-picker` the overlay.
pub const OVERLAY_FLAG: &str = "--prompt-overlay";
/// How long an overlay whose connection closed may take to exit before it is killed.
const EXIT_GRACE: Duration = Duration::from_secs(3);

/// Serves `stream` (the daemon's end of a socket pair) as the overlay connection `conn_id`:
/// subscribes to the events now (prompts sent from here on wait for the handshake), then serves in
/// a task until the overlay leaves or `stop` turns `true`, then tells the prompter
/// ([`Prompter::overlay_ended`](crate::daemon::Prompter::overlay_ended)) and runs `on_end`. Needs a
/// tokio runtime.
pub fn serve_overlay<B: Backend>(
    daemon: &Arc<Daemon<B>>,
    conn_id: u64,
    stream: UnixStream,
    stop: watch::Receiver<bool>,
    on_end: impl FnOnce() + Send + 'static,
) -> Result<(), String> {
    let rt = tokio::runtime::Handle::try_current().map_err(|e| e.to_string())?;
    stream
        .set_nonblocking(true)
        .map_err(|e| format!("socket: {e}"))?;
    let stream = {
        let _guard = rt.enter();
        tokio::net::UnixStream::from_std(stream).map_err(|e| format!("socket: {e}"))?
    };
    let events = daemon.subscribe();
    let d = daemon.clone();
    rt.spawn(async move {
        let opts = ServeOptions {
            conn_id: Some(conn_id),
            require_kind: Some(ClientKind::PromptOverlay),
            stop: Some(stop),
        };
        let cfg = ConnConfig::for_current_user();
        if let Err(e) = serve_connection_with(stream, d.clone(), events, cfg, opts).await {
            tracing::info!(error = %e, "prompt overlay connection ended");
        }
        d.prompter().overlay_ended(conn_id);
        on_end();
    });
    Ok(())
}

/// Waits for an overlay process to exit, killing it after [`EXIT_GRACE`] (on a blocking thread).
fn reap(mut child: Child) {
    let mut wait = move || {
        let deadline = std::time::Instant::now() + EXIT_GRACE;
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    if !status.success() {
                        tracing::info!(%status, "prompt overlay exited");
                    }
                    return;
                }
                Ok(None) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return;
                }
            }
        }
    };
    match tokio::runtime::Handle::try_current() {
        Ok(rt) => {
            rt.spawn_blocking(wait);
        }
        Err(_) => wait(),
    }
}

/// The real launcher: starts [`OVERLAY_PROGRAM`] `--prompt-overlay` as a child process.
pub struct ProcessLauncher<B: Backend> {
    daemon: Weak<Daemon<B>>,
    program: PathBuf,
}

impl<B: Backend> ProcessLauncher<B> {
    /// A launcher that starts `program`.
    pub fn new(daemon: &Arc<Daemon<B>>, program: PathBuf) -> Self {
        Self {
            daemon: Arc::downgrade(daemon),
            program,
        }
    }

    /// A launcher for [`OVERLAY_PROGRAM`] in the daemon's own directory.
    pub fn next_to_current_exe(daemon: &Arc<Daemon<B>>) -> std::io::Result<Self> {
        let exe = std::env::current_exe()?;
        let dir = exe.parent().unwrap_or(Path::new("/"));
        Ok(Self::new(daemon, dir.join(OVERLAY_PROGRAM)))
    }

    /// The program it starts.
    pub fn program(&self) -> &Path {
        &self.program
    }
}

impl<B: Backend> OverlayLauncher for ProcessLauncher<B> {
    fn launch(&self, conn_id: u64, stop: watch::Receiver<bool>) -> Result<(), String> {
        tokio::runtime::Handle::try_current().map_err(|e| e.to_string())?;
        let env = crate::session_env::current();
        if let Some(why) = crate::session_env::missing_wayland(&env) {
            return Err(why);
        }
        let daemon = self
            .daemon
            .upgrade()
            .ok_or_else(|| "the daemon is stopping".to_owned())?;
        // The overlay answers prompts: only a program no one else can have swapped gets its
        // connection (audit run 1, major threat 2).
        let program = crate::child_exe::check(&self.program, "prompt overlay")?;
        let (ours, theirs) = UnixStream::pair().map_err(|e| format!("socket pair: {e}"))?;
        let mut cmd = Command::new(&program);
        cmd.arg(OVERLAY_FLAG);
        env.apply(&mut cmd);
        cmd.stdin(Stdio::from(OwnedFd::from(theirs)))
            .stdout(Stdio::null())
            .stderr(Stdio::inherit());
        let child = cmd
            .spawn()
            .map_err(|e| format!("{}: {e}", self.program.display()))?;
        drop(cmd);
        serve_overlay(&daemon, conn_id, ours, stop, move || reap(child))
    }
}
