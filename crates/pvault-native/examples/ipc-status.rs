//! Connects to the daemon and prints the session status (a smoke test until `pvault` exists).
//!
//! ```text
//! ipc-status [socket]      # default: $XDG_RUNTIME_DIR/pvault/daemon.sock
//! ```

use pvault_native::ipc::{ClientKind, IpcClient, Reply, Request};

#[tokio::main]
async fn main() {
    let client = match std::env::args_os().nth(1) {
        Some(p) => IpcClient::connect(std::path::Path::new(&p), ClientKind::Other).await,
        None => IpcClient::connect_default(ClientKind::Other).await,
    };
    let client = match client {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ipc-status: {e}");
            std::process::exit(1);
        }
    };
    println!("daemon {}", client.welcome().daemon_version);
    match client.call(Request::Status).await {
        Ok(Reply::Status(s)) => println!("{s:?}"),
        Ok(other) => println!("unexpected reply: {other:?}"),
        Err(e) => {
            eprintln!("ipc-status: {e}");
            std::process::exit(1);
        }
    }
}
