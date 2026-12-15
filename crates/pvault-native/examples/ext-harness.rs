//! The extension e2e harness (Phase 4, `extension/e2e/`): a throwaway dev server with a synthetic
//! account, reachable over plain HTTP on loopback. **Test only** (fake gate, synthetic secrets).
//!
//! ```text
//! ext-harness --dir <private dir> --port <p> --extension-id <id> --seed <seed.json> --out <state.json>
//! ```
//!
//! Starts the dev server (test CA trusted, `extension_origin = chrome-extension://<id>`), signs up
//! a synthetic account as a `linux` device with two synthetic YubiKeys, seeds the logins of
//! `seed.json` (format: `ext-harness-seed.example.json`), writes the MP to `<dir>/mp` and
//! `state.json` (both 0600), then serves `http://127.0.0.1:<p>` by proxying to the server's socket
//! with `X-Pvault-Peer` set. Prints only `ready <state.json>` on stdout; runs until SIGTERM or
//! Ctrl-C and removes nothing.
//!
//! `state.json`: `{api_base, username, mp_file, account_id, vault_id, extension_origin,
//! credentials: [{credential_id (b64url), private_key_pkcs8 (base64), user_handle (b64url), rp_id,
//! sign_count}]}`. For CDP `WebAuthn.addCredential`, convert the b64url ids to standard base64.

#[path = "../tests/support/authenticator.rs"]
mod authenticator;
#[path = "../tests/support/dev_server.rs"]
mod dev_server;
#[path = "../tests/support/ext_harness.rs"]
mod ext_harness;

use std::io::Write;
use std::path::PathBuf;

fn usage() -> ! {
    eprintln!(
        "usage: ext-harness --dir <dir> --port <p> --extension-id <id> --seed <seed.json> --out <state.json>"
    );
    std::process::exit(2);
}

#[tokio::main]
async fn main() {
    let (mut dir, mut port, mut id, mut seed, mut out) = (None, None, None, None, None);
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let v = args.next().unwrap_or_else(|| usage());
        match a.as_str() {
            "--dir" => dir = Some(PathBuf::from(v)),
            "--port" => port = Some(v.parse::<u16>().unwrap_or_else(|_| usage())),
            "--extension-id" => id = Some(v),
            "--seed" => seed = Some(PathBuf::from(v)),
            "--out" => out = Some(PathBuf::from(v)),
            _ => usage(),
        }
    }
    let (Some(dir), Some(port), Some(extension_id), Some(seed), Some(out)) =
        (dir, port, id, seed, out)
    else {
        usage()
    };
    pvault_whois::unix::set_umask(0o077);
    let fail = |e: String| -> ! {
        eprintln!("ext-harness: {e}");
        std::process::exit(1);
    };
    let seed = ext_harness::read_seed(&seed).unwrap_or_else(|e| fail(e));
    let harness = ext_harness::start(ext_harness::Options {
        dir,
        port,
        extension_id,
        seed,
        out,
    })
    .await
    .unwrap_or_else(|e| fail(e));

    let mut stdout = std::io::stdout().lock();
    let _ = writeln!(stdout, "ready {}", harness.state_path.display());
    let _ = stdout.flush();
    drop(stdout);

    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .unwrap_or_else(|e| fail(format!("SIGTERM handler: {e}")));
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
    harness.stop().await;
}
