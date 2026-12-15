//! D67: how this `pvault-desktop` was started (Linux).
//!
//! - **By the daemon** (`--daemon-fd 0`): its stdin is a socket pair the daemon serves as the
//!   owner connection (`pvault_daemon::window`); the window uses it ([`crate::ipc`]) and does no
//!   factor confirmation of its own.
//! - **By hand** (a launcher entry, a terminal; no flag): it asks the daemon to start its own
//!   window (`Request::OpenWindow`, which grants this process nothing) and exits. If the daemon
//!   isn't there or can't (an older one, no tray), it opens itself as before.
//! - **`--direct`**: opens itself as before (a daemon launcher without a window server).

use pvault_native::ipc::{ClientKind, ErrorCode, IpcClient, Request};

use crate::open;
use crate::screens::Route;

/// How this process runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Started by the daemon: the connection is on stdin.
    Daemon,
    /// Started by hand: ask the daemon to start the window.
    AskDaemon,
    /// Open as before.
    Direct,
}

/// The mode from the command line. `--daemon-fd` names fd 0 only (anything else is refused, so
/// no other inherited fd is ever taken).
pub fn mode(args: &[String]) -> Mode {
    if let Some(i) = args.iter().position(|a| a == "--daemon-fd") {
        return if args.get(i + 1).map(String::as_str) == Some("0") {
            Mode::Daemon
        } else {
            eprintln!("pvault-desktop: --daemon-fd takes 0 (stdin)");
            Mode::Direct
        };
    }
    if args.iter().any(|a| a == "--direct") {
        return Mode::Direct;
    }
    Mode::AskDaemon
}

/// Whether the outcome of `OpenWindow` means the daemon took over (this process exits).
pub fn handled(outcome: &Result<(), Option<ErrorCode>>) -> bool {
    match outcome {
        Ok(()) => true,
        // Asked a moment ago: that window comes.
        Err(Some(ErrorCode::Busy)) => true,
        // No daemon, an older one, no tray (Unsupported): open here.
        Err(_) => false,
    }
}

/// Asks the daemon to start (or focus) its window on `screen`. `true`: it did; exit.
pub fn ask_daemon(screen: Option<Route>) -> bool {
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(_) => return false,
    };
    let screen = screen.map(|r| open::name_of(r).to_owned());
    let outcome = rt.block_on(async move {
        let client = IpcClient::connect_default(ClientKind::Desktop)
            .await
            .map_err(|_| None)?;
        client
            .call(Request::OpenWindow { screen })
            .await
            .map(drop)
            .map_err(|e| match e {
                pvault_native::ipc::ClientError::Daemon(e) => Some(e.code),
                _ => None,
            })
    });
    handled(&outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn modes() {
        assert_eq!(mode(&a(&[])), Mode::AskDaemon);
        assert_eq!(mode(&a(&["--open", "settings"])), Mode::AskDaemon);
        assert_eq!(mode(&a(&["--daemon-fd", "0"])), Mode::Daemon);
        assert_eq!(
            mode(&a(&["--open", "keys", "--daemon-fd", "0"])),
            Mode::Daemon
        );
        // Only stdin: another fd number never makes this process take an inherited fd.
        assert_eq!(mode(&a(&["--daemon-fd", "3"])), Mode::Direct);
        assert_eq!(mode(&a(&["--daemon-fd"])), Mode::Direct);
        assert_eq!(mode(&a(&["--direct"])), Mode::Direct);
    }

    #[test]
    fn only_a_real_answer_hands_over() {
        assert!(handled(&Ok(())));
        assert!(handled(&Err(Some(ErrorCode::Busy))));
        assert!(!handled(&Err(Some(ErrorCode::Unsupported))));
        assert!(!handled(&Err(Some(ErrorCode::BadRequest))));
        assert!(!handled(&Err(None)), "no daemon: open here");
    }
}
