//! The `/ceremony` page e2e harness (`web/ceremony/e2e/`): a throwaway dev server that serves the
//! built page, a synthetic account, and an Android device whose enrolment waits for the page.
//! **Test only** (fake gate, synthetic secrets).
//!
//! ```text
//! ceremony-harness --dir <private dir> --port <p> --static-dir <web/ceremony/dist> --out <state.json>
//! ```
//!
//! Serves `http://127.0.0.1:<p>` (proxy to the server's socket with `X-Pvault-Peer` set), writes
//! `state.json` (0600: `{api_base, enrol: {ceremony_id, kind, handoff_url}, device_name, fingerprint,
//! credentials: [{credential_id, private_key_pkcs8, user_handle, rp_id, sign_count}]}`) and prints
//! `ready <state.json>`. Then reads commands on stdin, one per line, and answers each with one JSON
//! line on stdout (`{"ok": true, "result": …}` / `{"ok": false, "error": …}`): `status`, `finish`,
//! `stepup <purpose>`, `key_add` (see `tests/support/ceremony_harness.rs`). Ends on stdin EOF,
//! SIGTERM or Ctrl-C; removes nothing.

#[path = "../tests/support/authenticator.rs"]
mod authenticator;
#[path = "../tests/support/ceremony_harness.rs"]
mod ceremony_harness;
#[path = "../tests/support/dev_server.rs"]
mod dev_server;
#[path = "../tests/support/ext_harness.rs"]
mod ext_harness;

use std::io::Write;
use std::path::PathBuf;

use tokio::io::AsyncBufReadExt;

fn usage() -> ! {
    eprintln!(
        "usage: ceremony-harness --dir <dir> --port <p> --static-dir <dir> --out <state.json>"
    );
    std::process::exit(2);
}

fn say(line: &str) {
    let mut stdout = std::io::stdout().lock();
    let _ = writeln!(stdout, "{line}");
    let _ = stdout.flush();
}

#[tokio::main]
async fn main() {
    let (mut dir, mut port, mut static_dir, mut out) = (None, None, None, None);
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let v = args.next().unwrap_or_else(|| usage());
        match a.as_str() {
            "--dir" => dir = Some(PathBuf::from(v)),
            "--port" => port = Some(v.parse::<u16>().unwrap_or_else(|_| usage())),
            "--static-dir" => static_dir = Some(PathBuf::from(v)),
            "--out" => out = Some(PathBuf::from(v)),
            _ => usage(),
        }
    }
    let (Some(dir), Some(port), Some(static_dir), Some(out)) = (dir, port, static_dir, out) else {
        usage()
    };
    pvault_whois::unix::set_umask(0o077);
    let mut harness = ceremony_harness::start(ceremony_harness::Options {
        dir,
        port,
        static_dir,
        out,
    })
    .await
    .unwrap_or_else(|e| {
        eprintln!("ceremony-harness: {e}");
        std::process::exit(1);
    });
    say(&format!("ready {}", harness.state_path.display()));

    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .unwrap_or_else(|e| {
            eprintln!("ceremony-harness: SIGTERM handler: {e}");
            std::process::exit(1);
        });
    let mut lines = tokio::io::BufReader::new(tokio::io::stdin()).lines();
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = term.recv() => break,
            line = lines.next_line() => match line {
                Ok(Some(l)) => {
                    let answer = harness.command(&l).await;
                    say(&answer.to_string());
                }
                _ => break,
            },
        }
    }
    harness.stop().await;
}
