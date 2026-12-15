//! `pvault-nm-host <origin>`: started by the browser (see `dist/` for the manifest). Never prints
//! to stdout except protocol frames; diagnostics go to stderr (the browser's log).

#![forbid(unsafe_code)]

// SPEC-DEVIATION: TM-R42 wants the host manifest system-wide and root-owned; it is still installed per
// user (no sudo on the desktop; threat-model §13, TM-R42 row). Since D65 the host also relays protocol 2,
// but it holds no keys: the extension and the daemon authenticate each other end to end, so a
// same-uid process that shadows the manifest can't pair without the owner or pass as either side.
// It can read what it relays and add requests to an authenticated connection, the same accepted X9
// class as copying the extension's key (threat-model §15). Still to do: a system-wide manifest from a
// root script + Edge policy `NativeMessagingUserLevelHosts = false` (docs/linux-fill.md).
// Windows (Phase 9): `--register` writes HKCU (Edge + Chrome), not HKLM (needs admin): the same
// per-user deviation, recorded in `register.rs`.

use std::process::ExitCode;

use pvault_nm_host::bridge::{DefaultConnector, serve};
use pvault_nm_host::config::{FILE_NAME, HostConfig};

fn main() -> ExitCode {
    // Windows (P9A-4): process mitigations, no crash dumps.
    #[cfg(windows)]
    let _ = pvault_win::harden::harden_process(false);
    // Windows: `--register <id>` / `--unregister` (install); anything else is a browser start.
    #[cfg(windows)]
    if let Some(action) =
        pvault_nm_host::register::parse_args(&std::env::args().skip(1).collect::<Vec<_>>())
    {
        return match action.and_then(|a| pvault_nm_host::register::run(&a)) {
            Ok(msg) => {
                eprintln!("{msg}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("pvault-nm-host: {e}");
                ExitCode::from(2)
            }
        };
    }
    // Chrome/Edge pass the origin first; on Windows a `--parent-window=` follows (ignored).
    let origin = std::env::args().nth(1).unwrap_or_default();
    let config = match pvault_native::paths::Paths::from_env() {
        Ok(p) => {
            let file = p
                .config_file
                .parent()
                .map(|d| d.join(FILE_NAME))
                .unwrap_or_default();
            match HostConfig::load(&file) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("pvault-nm-host: {e}");
                    HostConfig::default()
                }
            }
        }
        Err(e) => {
            eprintln!("pvault-nm-host: {e}");
            HostConfig::default()
        }
    };
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("pvault-nm-host: {e}");
            return ExitCode::FAILURE;
        }
    };
    let r = rt.block_on(serve(
        tokio::io::stdin(),
        tokio::io::stdout(),
        &origin,
        &config,
        &DefaultConnector,
    ));
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("pvault-nm-host: {e}");
            ExitCode::FAILURE
        }
    }
}
