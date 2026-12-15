//! Test stand-in for the daemon's prompt overlay, for `scripts/keyless-live-run.sh` only (never
//! installed; the live run copies this file into its own build copy as a `pvault-native` example).
//!
//! ```text
//! live-overlay-stub --prompt-overlay [--near-pid N]   (started by pvault-daemon as `pvault-picker`)
//! live-overlay-stub --ek-hash <tcti>                   SHA-256 of the TPM's EK TPMT_PUBLIC (hex)
//! ```
//!
//! **Overlay mode.** The live run hard-links this binary as `pvault-picker` next to one device's
//! `pvault-daemon`, so the daemon starts it with its end of the socket pair on stdin (crates/
//! pvault-daemon/src/overlay.rs). It answers what a person at that device would type:
//! `VerifyUser` with the synthetic PIN (method `QuickUnlockPin`) or master password (method
//! `MasterPassword`) from the files `pin` / `mp` next to the binary (0600, synthetic test values);
//! every other prompt is cancelled. Each prompt is appended to `overlay.log` next to the binary as
//! one line: the prompt kind, the method and the display text the daemon chose (never a secret; the
//! run checks D94 / D96 display text against it). A file `wrong-pin-once` next to the binary makes
//! the next PIN answer a wrong one (and is removed), to exercise the retry.
//!
//! **EK mode.** Prints the hex SHA-256 of the EK's marshalled `TPMT_PUBLIC` (a public value), as
//! the server's `tpm-ek-allow.conf` lists it (crypto §26.11 GAP-ATT-3 (a)): a swtpm has no EK
//! certificate chaining to a TrustedTpm.cab root.

use std::io::Write;
use std::os::fd::AsFd;
use std::path::PathBuf;
use std::sync::Arc;

use pvault_native::ipc::{
    ClientKind, Event, IpcClient, PromptAnswer, PromptKind, PromptUnlockMethod, Request,
    SecretField,
};
use sha2::{Digest, Sha256};

fn here() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("."))
}

fn read_secret(name: &str) -> Option<String> {
    std::fs::read_to_string(here().join(name))
        .ok()
        .map(|s| s.trim_end_matches('\n').to_owned())
}

fn log(line: &str) {
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(here().join("overlay.log"))
    {
        let clean: String = line
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        let _ = writeln!(f, "{clean}");
    }
}

fn kind_name(k: &PromptKind) -> String {
    let dbg = format!("{k:?}");
    dbg.split([' ', '{', '(']).next().unwrap_or("?").to_owned()
}

fn ek_hash(tcti: &str) -> std::process::ExitCode {
    let target = pvault_native::tpm::TpmTarget::Tcti(tcti.to_owned());
    match pvault_native::tpm::read_ek(&target) {
        Ok(ek) => {
            println!("{}", hex(&Sha256::digest(&ek.ek_pub)));
            std::process::ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("live-overlay-stub: read EK: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("--ek-hash") if args.len() == 2 => return ek_hash(&args[1]),
        Some("--prompt-overlay") => {}
        _ => {
            eprintln!("usage: live-overlay-stub --prompt-overlay | --ek-hash <tcti>");
            return std::process::ExitCode::from(2);
        }
    }
    let fd = match std::io::stdin().as_fd().try_clone_to_owned() {
        Ok(fd) => fd,
        Err(e) => {
            log(&format!("error stdin: {e}"));
            return std::process::ExitCode::FAILURE;
        }
    };
    let std_stream = std::os::unix::net::UnixStream::from(fd);
    if std_stream.set_nonblocking(true).is_err() {
        return std::process::ExitCode::FAILURE;
    }
    let Ok(stream) = tokio::net::UnixStream::from_std(std_stream) else {
        return std::process::ExitCode::FAILURE;
    };
    let client = match IpcClient::connect_stream(stream, ClientKind::PromptOverlay).await {
        Ok(c) => Arc::new(c),
        Err(e) => {
            log(&format!("error handshake: {e}"));
            return std::process::ExitCode::FAILURE;
        }
    };
    log("overlay started");
    let mut events = client.events();
    let closed = client.closed();
    tokio::pin!(closed);
    loop {
        let ev = tokio::select! {
            e = events.recv() => e,
            () = &mut closed => break,
        };
        let p = match ev {
            Ok(Event::Prompt(p)) => p,
            Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
        };
        let answer = match &p.kind {
            PromptKind::VerifyUser {
                purpose,
                method,
                error,
                ..
            } => {
                let (m, file) = match method {
                    PromptUnlockMethod::QuickUnlockPin => ("pin", "pin"),
                    PromptUnlockMethod::MasterPassword => ("mp", "mp"),
                };
                log(&format!(
                    "prompt VerifyUser method={m} purpose={purpose:?} error={error:?}"
                ));
                let wrong = here().join("wrong-pin-once");
                let secret = if m == "pin" && wrong.exists() {
                    let _ = std::fs::remove_file(&wrong);
                    log("answer wrong pin (wrong-pin-once)");
                    Some("00000000".to_owned())
                } else {
                    read_secret(file)
                };
                match secret {
                    Some(s) => PromptAnswer::Secret(SecretField::from_str_copy(&s)),
                    None => PromptAnswer::Cancel,
                }
            }
            other => {
                log(&format!("prompt {} (cancelled)", kind_name(other)));
                PromptAnswer::Cancel
            }
        };
        let c = client.clone();
        tokio::spawn(async move {
            let r = c
                .call(Request::AnswerPrompt {
                    prompt_id: p.prompt_id,
                    answer,
                })
                .await;
            if let Err(e) = r {
                log(&format!("answer refused: {e}"));
            }
        });
    }
    log("overlay ended");
    std::process::ExitCode::SUCCESS
}
