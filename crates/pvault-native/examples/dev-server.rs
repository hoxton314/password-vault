//! A throwaway local `pvault-server` for manual testing on the server (`scripts/dev-server.sh`).
//!
//! ```text
//! dev-server --dir <private dir> [--token-file <path>]
//! ```
//!
//! With `--token-file`, a fresh one-time setup token (32 random bytes, base64url) is written there
//! with mode 0600 and sign-up is open; the token is never printed. Prints the socket path and the
//! peer IP for the client's config. Ctrl-C stops it. **Never for real data** (fake gate).

#[path = "../tests/support/dev_server.rs"]
mod dev_server;

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

use pvault_server::rng::{OsServerRng, random_array};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

fn usage() -> ! {
    eprintln!("usage: dev-server --dir <dir> [--token-file <path>]");
    std::process::exit(2);
}

#[tokio::main]
async fn main() {
    let mut dir = None;
    let mut token_file = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--dir" => dir = Some(PathBuf::from(args.next().unwrap_or_else(|| usage()))),
            "--token-file" => {
                token_file = Some(PathBuf::from(args.next().unwrap_or_else(|| usage())))
            }
            _ => usage(),
        }
    }
    let dir = dir.unwrap_or_else(|| usage());
    pvault_whois::unix::set_umask(0o077);

    let hash = token_file.as_ref().map(|path| {
        let raw = Zeroizing::new(random_array::<32>(&OsServerRng).expect("os rng"));
        let token = Zeroizing::new(pvault_core::encoding::encode_b64url(raw.as_ref()));
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap_or_else(|e| {
                eprintln!("dev-server: {}: {e}", path.display());
                std::process::exit(1);
            });
        f.write_all(token.as_bytes()).expect("write token file");
        let h: [u8; 32] = Sha256::digest(raw.as_ref()).into();
        h
    });

    let mut server = dev_server::DevServer::start(&dir, hash).await;
    println!("pvault dev server (fake gate, NOT for real data)");
    println!("  socket:     {}", server.socket.display());
    println!("  health:     {}", server.health.display());
    println!("  peer IP:    {}", dev_server::DEV_PEER);
    if let Some(p) = &token_file {
        println!("  setup token written to {} (0600, not shown)", p.display());
    }
    println!("client config (~/.config/pvault/config.toml):");
    println!("  server = \"unix:{}\"", server.socket.display());
    println!("  [dev]");
    println!("  peer = \"{}\"", dev_server::DEV_PEER);
    let stop = server.take_shutdown();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        if let Some(tx) = stop {
            let _ = tx.send(());
        }
    });
    if let Err(e) = server.wait().await {
        eprintln!("dev-server: {e}");
        std::process::exit(1);
    }
}
