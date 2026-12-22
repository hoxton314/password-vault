//! [`CliError`] and the exit codes (documented in the [crate docs](crate)).

use pvault_native::ipc::{ClientError, ErrorCode, IpcError};

/// Exit codes. Stable: scripts may rely on them.
pub mod code {
    /// Success.
    pub const OK: u8 = 0;
    /// Any other failure.
    pub const FAILURE: u8 = 1;
    /// Bad arguments (clap uses 2 as well).
    pub const USAGE: u8 = 2;
    /// pvault-daemon isn't running or can't be reached.
    pub const NO_DAEMON: u8 = 3;
    /// The vault is locked (or needs the master password).
    pub const LOCKED: u8 = 4;
    /// No such item, field, vault, device or key; or the name matches several.
    pub const NOT_FOUND: u8 = 5;
    /// The user (or the daemon's approval) said no, cancelled, or a prompt timed out.
    pub const CANCELLED: u8 = 6;
    /// Wrong master password, PIN or recovery kit.
    pub const WRONG_CREDENTIALS: u8 = 7;
    /// The item changed on another device; nothing was saved. Also: `keyring import` left items
    /// in conflict (already in the vault with another secret; the rest was imported).
    pub const CONFLICT: u8 = 8;
    /// The server can't be reached or refused.
    pub const SERVER: u8 = 9;
    /// The daemon doesn't support this yet.
    pub const UNSUPPORTED: u8 = 10;
}

/// The hint printed when no daemon answers.
pub const START_DAEMON_HINT: &str =
    "pvault-daemon is not running. Start it with: systemctl --user start pvault-daemon";

/// Why a command failed. Messages never hold a secret.
#[derive(Debug, thiserror::Error)]
pub enum CliError {
    /// No daemon (socket missing, refused, runtime dir unsafe).
    #[error("{START_DAEMON_HINT} ({0})")]
    NoDaemon(String),
    /// The daemon refused.
    #[error("{}", daemon_message(.0))]
    Daemon(IpcError),
    /// The IPC connection broke.
    #[error("talking to pvault-daemon failed: {0}")]
    Ipc(String),
    /// Bad arguments or input.
    #[error("{0}")]
    Usage(String),
    /// Nothing matched.
    #[error("{0}")]
    NotFound(String),
    /// Several things matched.
    #[error("{what} matches several entries; use the id:\n{}", .candidates.join("\n"))]
    Ambiguous {
        /// What the user typed (a name, never a secret).
        what: String,
        /// One line per candidate.
        candidates: Vec<String>,
    },
    /// The user cancelled or said no.
    #[error("cancelled")]
    Cancelled,
    /// A prompt needs a terminal and there is none.
    #[error("{0} needs a terminal; none is available")]
    NoTty(&'static str),
    /// Local I/O.
    #[error("{0}")]
    Io(String),
    /// The clipboard tool failed.
    #[error("clipboard: {0}")]
    Clipboard(String),
    /// `rescue`: the copy can't be read.
    #[error("{0}")]
    Rescue(pvault_rescue::RescueError),
    /// `rescue`: another master password or kit than the copy's, or damaged key material.
    #[error("wrong {0} for this copy, or a damaged copy")]
    RescueFactor(&'static str),
    /// `rescue`: something in the copy doesn't match its signatures.
    #[error("the copy failed its checks and was not opened ({0}); try another copy")]
    RescueUnverified(String),
    /// The daemon sent a reply this command didn't expect.
    #[error("pvault-daemon sent an unexpected reply to {0}")]
    UnexpectedReply(&'static str),
    /// `keyring import` finished but left items in conflict or failed (the report was printed).
    #[error(
        "keyring import incomplete: {conflicts} conflicts, {failed} failed (see the report above; \
         don't switch off gnome-keyring until both are 0)"
    )]
    ImportIncomplete {
        /// Items already in the vault with another secret (left unchanged).
        conflicts: u32,
        /// Items that couldn't be written.
        failed: u32,
    },
}

fn daemon_message(e: &IpcError) -> String {
    let hint = match e.code {
        ErrorCode::Locked => " (run `pvault unlock`)",
        ErrorCode::MasterPasswordRequired => " (run `pvault unlock` with the master password)",
        ErrorCode::NotImplemented | ErrorCode::Unsupported => " (not supported by this daemon yet)",
        _ => "",
    };
    match &e.server_code {
        Some(sc) => format!("{} [server: {sc}]{hint}", e.message),
        None => format!("{}{hint}", e.message),
    }
}

impl CliError {
    /// The process exit code for this error.
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::NoDaemon(_) => code::NO_DAEMON,
            Self::Daemon(e) => match e.code {
                ErrorCode::Locked | ErrorCode::MasterPasswordRequired => code::LOCKED,
                ErrorCode::NotFound => code::NOT_FOUND,
                ErrorCode::Cancelled | ErrorCode::Timeout => code::CANCELLED,
                ErrorCode::WrongCredentials => code::WRONG_CREDENTIALS,
                ErrorCode::Conflict => code::CONFLICT,
                ErrorCode::Network | ErrorCode::Server => code::SERVER,
                ErrorCode::NotImplemented | ErrorCode::Unsupported => code::UNSUPPORTED,
                _ => code::FAILURE,
            },
            Self::Usage(_) => code::USAGE,
            Self::NotFound(_) | Self::Ambiguous { .. } => code::NOT_FOUND,
            Self::Cancelled | Self::NoTty(_) => code::CANCELLED,
            Self::Rescue(e) => match e {
                pvault_rescue::RescueError::IdentityNeeded => code::USAGE,
                pvault_rescue::RescueError::NoAccount(_) => code::NOT_FOUND,
                _ => code::FAILURE,
            },
            Self::RescueFactor(_) => code::WRONG_CREDENTIALS,
            Self::RescueUnverified(_) => code::FAILURE,
            Self::Ipc(_) | Self::Io(_) | Self::Clipboard(_) | Self::UnexpectedReply(_) => {
                code::FAILURE
            }
            Self::ImportIncomplete { conflicts, .. } if *conflicts > 0 => code::CONFLICT,
            Self::ImportIncomplete { .. } => code::FAILURE,
        }
    }

    /// A short machine-readable name for `--json` error output.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::NoDaemon(_) => "no_daemon",
            Self::Daemon(_) => "daemon",
            Self::Ipc(_) => "ipc",
            Self::Usage(_) => "usage",
            Self::NotFound(_) => "not_found",
            Self::Ambiguous { .. } => "ambiguous",
            Self::Cancelled => "cancelled",
            Self::NoTty(_) => "no_tty",
            Self::Io(_) => "io",
            Self::Clipboard(_) => "clipboard",
            Self::UnexpectedReply(_) => "unexpected_reply",
            Self::Rescue(_) => "rescue",
            Self::RescueFactor(_) => "wrong_credentials",
            Self::RescueUnverified(_) => "rescue_unverified",
            Self::ImportIncomplete { .. } => "import_incomplete",
        }
    }

    /// The daemon's error code, if the daemon refused.
    pub fn daemon_code(&self) -> Option<ErrorCode> {
        match self {
            Self::Daemon(e) => Some(e.code),
            _ => None,
        }
    }
}

impl From<pvault_rescue::RescueError> for CliError {
    fn from(e: pvault_rescue::RescueError) -> Self {
        Self::Rescue(e)
    }
}

impl From<ClientError> for CliError {
    fn from(e: ClientError) -> Self {
        match e {
            ClientError::Paths(p) => Self::NoDaemon(p.to_string()),
            ClientError::Connect(io) => Self::NoDaemon(io.to_string()),
            ClientError::Daemon(e) => Self::Daemon(e),
            other => Self::Ipc(other.to_string()),
        }
    }
}

impl From<pvault_native::clipboard::ClipboardError> for CliError {
    fn from(e: pvault_native::clipboard::ClipboardError) -> Self {
        match e {
            pvault_native::clipboard::ClipboardError::Unavailable(m) => Self::Clipboard(m),
            pvault_native::clipboard::ClipboardError::Io(m) => Self::Io(m),
            e @ pvault_native::clipboard::ClipboardError::TooLarge => {
                Self::Clipboard(e.to_string())
            }
        }
    }
}

impl From<std::io::Error> for CliError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e.to_string())
    }
}
