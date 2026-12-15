//! `pvault-picker` binary. `pvault-picker __clear-clipboard <seconds>` is the detached clipboard
//! clearer the copy fallback starts (same as `pvault`'s); `pvault-picker --prompt-overlay`
//! is the daemon's approval prompt window and `pvault-picker --tray-panel` the tray's quick-use
//! panel (both get their IPC connection on stdin).

#![forbid(unsafe_code)]

use std::process::ExitCode;
use std::time::Duration;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let [cmd, secs] = args.as_slice()
        && cmd == "__clear-clipboard"
    {
        let secs: u64 = secs.parse().unwrap_or(30).min(600);
        let r = pvault_native::clipboard::run_clearer(
            &pvault_native::clipboard::WlClipboard,
            &mut std::io::stdin().lock(),
            Duration::from_secs(secs),
        );
        return if r.is_ok() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }
    if let Some((flag, rest)) = args.split_first()
        && flag == "--tray-panel"
    {
        let Some(panel_args) = pvault_picker::panel::parse_args(rest) else {
            return usage();
        };
        init_log();
        return match pvault_picker::panel::run(&panel_args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("pvault-picker --tray-panel: {e}");
                ExitCode::FAILURE
            }
        };
    }
    let overlay = match args.as_slice() {
        [] => false,
        [flag] if flag == "--prompt-overlay" => true,
        // A daemon from before f959d3c, still running after an install, passes `--near-pid N`:
        // accept and ignore it, so approvals keep working until that daemon restarts.
        [flag, near, _] if flag == "--prompt-overlay" && near == "--near-pid" => true,
        _ => return usage(),
    };
    init_log();
    if overlay {
        return match pvault_picker::overlay::run() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("pvault-picker --prompt-overlay: {e}");
                ExitCode::FAILURE
            }
        };
    }
    match pvault_picker::app::run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("pvault-picker: {e}");
            ExitCode::FAILURE
        }
    }
}

fn init_log() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("PVAULT_LOG")
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .init();
}

fn usage() -> ExitCode {
    eprintln!(
        "usage: pvault-picker   (bind it to a key; see docs/linux-fill.md)\n       \
         pvault-picker --prompt-overlay   (started by pvault-daemon)\n       \
         pvault-picker --tray-panel [--output NAME] [--margin-right N]   (started by pvault-daemon)"
    );
    ExitCode::from(2)
}
