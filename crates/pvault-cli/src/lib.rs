//! `pvault`, the Password Vault command line client.
//!
//! A thin client of `pvault-daemon` over its IPC socket (`pvault_native::ipc`): all vault logic is in
//! the daemon and `pvault-core`. When the daemon isn't running the CLI says how to start it
//! (`systemctl --user start pvault-daemon`) and exits with code 3. (PLAN §2 also wants a direct
//! mode with its own `cli` device; that is a later step.) `pvault rescue` needs no daemon: it reads a
//! server backup or this computer's own copy (D119, docs/spec/rescue.md).
//!
//! # Secrets
//!
//! - Never in argv or the environment: the master password, PINs, the setup token, new passwords
//!   and notes come from a no-echo prompt on `/dev/tty` or from stdin (`--password-stdin`).
//! - Never printed to a terminal by default: `get` copies when stdout is a terminal, unless
//!   `--reveal`. `--json` never holds a secret except from `get`.
//! - Held in zeroizing buffers ([`pvault_core::secret`], [`pvault_native::ipc::SecretField`]).
//! - On a terminal, `get --reveal` and `otp` escape control, bidi and format characters in the value
//!   (`\xNN`, with a note); piped or redirected output gets the raw bytes.
//!
//! # Approvals (TM-R23, TM-R40)
//!
//! Each `pvault` run is its own IPC connection, and the daemon trusts a factor, not a program: only
//! the connection that unlocked (typed the master password or PIN) is the *owner connection*.
//! `pvault get`, `copy` and `otp` from any other connection need a **YubiKey touch** per value: the
//! CLI shows "touch your security key" (and the owner's desktop window shows the same request) and
//! waits. A click or a keystroke can't approve; the CLI never answers an approval itself (see
//! [`prompts`]). `pvault unlock` makes its own connection the owner, for that one command only:
//! once it exits, the next `pvault` run is another connection again. Changes that weaken locking
//! (`settings` with a longer idle time, screen-lock locking off, quick unlock on or off) ask for the
//! master password again, from any connection.
//!
//! # Exit codes
//!
//! See [`error::code`] and `pvault --help`:
//! 0 ok, 1 failure, 2 usage, 3 no daemon, 4 locked, 5 not found / ambiguous, 6 cancelled,
//! 7 wrong credentials, 8 conflict, 9 server, 10 unsupported.

#![forbid(unsafe_code)]

mod account;
pub mod cli;
pub use pvault_native::clipboard;
mod commands;
pub mod error;
mod format;
mod keyless;
mod localtime;
mod paste;
pub mod prompts;
mod rescue;
mod rescue_copy;
mod rotate;
mod setup;
pub mod ui;

use std::io::Write;
use std::sync::Arc;

use pvault_native::ipc::{ClientKind, IpcClient};

pub use cli::Cli;
use clipboard::{ClearScheduler, ClipboardBackend};
pub use error::CliError;
use ui::Ui;

/// What a run needs from the outside world; tests swap every piece.
pub struct Deps {
    /// The terminal.
    pub ui: Arc<dyn Ui>,
    /// The clipboard.
    pub clipboard: Arc<dyn ClipboardBackend>,
    /// Who clears the clipboard later.
    pub scheduler: Arc<dyn ClearScheduler>,
    /// Where stdout output goes.
    pub out: Box<dyn Write + Send>,
}

impl Deps {
    /// The real terminal, `wl-copy`, a detached clearer, and stdout.
    pub fn real() -> Self {
        Self {
            ui: Arc::new(ui::TerminalUi),
            #[cfg(not(windows))]
            clipboard: Arc::new(clipboard::WlClipboard),
            #[cfg(windows)]
            clipboard: Arc::new(clipboard::WinClipboard),
            scheduler: Arc::new(clipboard::DetachedClearer),
            out: Box::new(std::io::stdout()),
        }
    }
}

/// Connects to the daemon and runs one command. `rescue` runs without the daemon.
pub async fn run(cli: Cli, deps: Deps) -> Result<(), CliError> {
    if let cli::Command::Rescue(args) = cli.command {
        if cli.json {
            return Err(CliError::Usage(
                "rescue is an interactive session; it has no --json output".into(),
            ));
        }
        return rescue::run(args, deps);
    }
    let client = match &cli.socket {
        Some(path) => IpcClient::connect(path, ClientKind::Cli).await?,
        None => IpcClient::connect_default(ClientKind::Cli).await?,
    };
    let mut app = commands::App {
        client,
        ui: deps.ui,
        clipboard: deps.clipboard,
        scheduler: deps.scheduler,
        out: deps.out,
        json: cli.json,
    };
    let result = app.dispatch(cli.command).await;
    app.out.flush()?;
    result
}
