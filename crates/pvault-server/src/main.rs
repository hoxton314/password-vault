//! `pvault-server` binary.
//!
//! ```text
//! pvault-server [--config /etc/password-vault/server.toml]
//! ```
//!
//! The config path can also come from `PVAULT_CONFIG`; `PVAULT_SETUP_TOKEN_SHA256` overrides the
//! setup-token hash. Logs go to stderr (journald) as plain text.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use pvault_server::clock::{Clock, SystemClock};
use pvault_server::config::{Config, DEFAULT_PATH};

fn config_path() -> Result<PathBuf, String> {
    let mut args = std::env::args().skip(1);
    let mut path = std::env::var_os("PVAULT_CONFIG").map(PathBuf::from);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--config" => path = Some(PathBuf::from(args.next().ok_or("--config needs a value")?)),
            other => return Err(format!("unknown argument {other}")),
        }
    }
    Ok(path.unwrap_or_else(|| PathBuf::from(DEFAULT_PATH)))
}

/// Start-up hooks that must run before the server accepts a request: today only the reaction to a
/// `restore_pending` flag set by `deploy/restore.sh` (`routes::sync::restore`: end every session the
/// restored database still holds, turn quick unlock off, supersede an open recovery, alert). The job
/// of the same name repeats it every minute, but a request must never be served with a stale
/// pre-restore session first. As root it does nothing: `listen::run` refuses root before touching
/// the database, and this must not create root-owned files either.
fn startup_hooks(config: &Config) -> Result<(), String> {
    if pvault_whois::unix::euid() == 0 {
        return Ok(());
    }
    pvault_whois::unix::set_umask(0o077);
    let db = pvault_server::db::Db::open(&config.paths.db).map_err(|e| format!("database: {e}"))?;
    let now = SystemClock.now_ms();
    db.blocking(|c| {
        pvault_server::db::run_tx(
            c,
            |c| pvault_server::routes::sync::restore::on_restore_pending(c, now),
            false,
        )
    })
    .map_err(|e| format!("restore_pending start-up hook: {}", e.code))?;
    // Pastes that expired while the server was down (or since the backup a restore put back) are
    // deleted before anything can serve them (data-model §18.2, §18.4).
    let paste_blobs = pvault_server::blobs::BlobStore::open(&config.paths.paste_blobs_dir())
        .map_err(|e| format!("paste blob directory: {e}"))?;
    pvault_server::routes::pastes::gc::startup(
        &db,
        &paste_blobs,
        now,
        config.policy.paste_max_lifetime_s,
    )
    .map_err(|e| format!("paste start-up GC: {}", e.code))?;
    Ok(())
}

fn main() -> ExitCode {
    let path = match config_path() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("pvault-server: {e}");
            return ExitCode::from(2);
        }
    };
    let config = match Config::load(&path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("pvault-server: {e}");
            return ExitCode::from(2);
        }
    };
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new(
            &config.server.log_filter,
        ))
        .with_ansi(false)
        .with_writer(std::io::stderr)
        .init();
    // api.md §1.9: panics are logged without request data, so only the location is kept (a panic
    // message could quote whatever the panicking code formatted). CatchPanicLayer answers 500.
    std::panic::set_hook(Box::new(|info| {
        let location = info
            .location()
            .map(|l| format!("{}:{}", l.file(), l.line()))
            .unwrap_or_default();
        tracing::error!(%location, "panic");
    }));
    if let Err(e) = startup_hooks(&config) {
        tracing::error!(error = %e, "pvault-server start-up failed");
        return ExitCode::from(1);
    }
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("pvault-server: runtime: {e}");
            return ExitCode::from(1);
        }
    };
    match rt.block_on(pvault_server::listen::run(config)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(error = %e, "pvault-server stopped");
            ExitCode::from(1)
        }
    }
}
