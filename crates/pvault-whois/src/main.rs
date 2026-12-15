//! `pvault-whois` binary. Run by systemd as the static user `pvault-whois` (member of `tailscale-api`).
//!
//! ```text
//! pvault-whois --server-uid <pvault uid> --server-gid <pvault gid>
//!              [--listen /run/pvault-whois/whois.sock]
//!              [--tailscaled-socket /run/tailscale/tailscaled.sock]
//! ```
//!
//! Refuses to start unless the socket directory is `<own uid>:<server gid>` mode 2750 (created by
//! `systemd-tmpfiles`, api.md §1.1). Creates `whois.sock` mode 0660 (group from the setgid dir).
//! Exits cleanly on SIGTERM / SIGINT.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use pvault_whois::shim::{Shim, ShimConfig, serve};
use pvault_whois::unix::{DirSpec, bind_socket, check_dir, euid, set_umask};

struct Args {
    listen: PathBuf,
    tailscaled: PathBuf,
    server_uid: u32,
    server_gid: u32,
}

fn parse_args() -> Result<Args, String> {
    let mut listen = PathBuf::from("/run/pvault-whois/whois.sock");
    let mut tailscaled = PathBuf::from("/run/tailscale/tailscaled.sock");
    let mut server_uid = None;
    let mut server_gid = None;
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let mut val = || it.next().ok_or_else(|| format!("{flag} needs a value"));
        match flag.as_str() {
            "--listen" => listen = PathBuf::from(val()?),
            "--tailscaled-socket" => tailscaled = PathBuf::from(val()?),
            "--server-uid" => server_uid = Some(val()?.parse().map_err(|_| "bad --server-uid")?),
            "--server-gid" => server_gid = Some(val()?.parse().map_err(|_| "bad --server-gid")?),
            other => return Err(format!("unknown argument {other}")),
        }
    }
    Ok(Args {
        listen,
        tailscaled,
        server_uid: server_uid.ok_or("--server-uid is required")?,
        server_gid: server_gid.ok_or("--server-gid is required")?,
    })
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("pvault-whois: {e}");
            return ExitCode::from(2);
        }
    };
    if euid() == 0 {
        eprintln!("pvault-whois: refusing to run as root");
        return ExitCode::from(1);
    }
    // Owner-only by default; the socket is widened to 0660 explicitly after bind().
    set_umask(0o077);
    let Some(dir) = args.listen.parent() else {
        eprintln!("pvault-whois: --listen has no parent directory");
        return ExitCode::from(2);
    };
    let spec = DirSpec {
        uid: euid(),
        gid: args.server_gid,
        mode: 0o2750,
    };
    if let Err(e) = check_dir(dir, &spec) {
        eprintln!("pvault-whois: socket directory check failed: {e}");
        return ExitCode::from(1);
    }
    let std_listener = match bind_socket(&args.listen, 0o660) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("pvault-whois: bind failed: {e}");
            return ExitCode::from(1);
        }
    };
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("pvault-whois: runtime: {e}");
            return ExitCode::from(1);
        }
    };
    rt.block_on(async move {
        let listener = match tokio::net::UnixListener::from_std(std_listener) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("pvault-whois: listener: {e}");
                return ExitCode::from(1);
            }
        };
        let shim = Shim::new(ShimConfig {
            tailscaled_socket: args.tailscaled,
            allowed_uid: args.server_uid,
            timeout: Duration::from_millis(900),
        });
        eprintln!("pvault-whois: listening on {}", args.listen.display());
        serve(listener, shim, shutdown_signal()).await;
        let _ = std::fs::remove_file(&args.listen);
        ExitCode::SUCCESS
    })
}

async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let (Ok(mut term), Ok(mut int)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) else {
        // Without signal handlers, run until killed.
        std::future::pending::<()>().await;
        return;
    };
    tokio::select! {
        _ = term.recv() => {}
        _ = int.recv() => {}
    }
}
