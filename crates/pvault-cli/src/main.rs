//! The `pvault` binary: parse, run one command, map the error to an exit code.

#![forbid(unsafe_code)]

use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use pvault_cli::cli::{Cli, Command};
use pvault_cli::error::code;
use pvault_cli::{Deps, run};
// Windows: the Win32 clipboard under the name the clearer below uses.
#[cfg(windows)]
use pvault_native::clipboard::WinClipboard as WlClipboard;
#[cfg(not(windows))]
use pvault_native::clipboard::WlClipboard;
use pvault_native::clipboard::run_clearer;

fn main() -> ExitCode {
    // Windows (P9A-4): process mitigations, no crash dumps (no JIT here, but keep the CLI's
    // posture the desktop's: no arbitrary code guard).
    #[cfg(windows)]
    let _ = pvault_win::harden::harden_process(false);
    let cli = Cli::parse();
    if let Command::ClearClipboard { seconds } = cli.command {
        // Detached helper from `copy`: no daemon, no runtime, no output.
        let after = Duration::from_secs(seconds.min(600).into());
        return match run_clearer(&WlClipboard, &mut std::io::stdin().lock(), after) {
            Ok(_) => ExitCode::SUCCESS,
            Err(_) => ExitCode::from(code::FAILURE),
        };
    }
    let json = cli.json;
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("pvault: cannot start: {e}");
            return ExitCode::from(code::FAILURE);
        }
    };
    match rt.block_on(run(cli, Deps::real())) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            if json {
                let v = serde_json::json!({
                    "error": e.kind(),
                    "daemon_code": e.daemon_code().map(|c| format!("{c:?}")),
                    "message": e.to_string(),
                });
                eprintln!("{v}");
            } else {
                eprintln!("pvault: {e}");
            }
            ExitCode::from(e.exit_code())
        }
    }
}
