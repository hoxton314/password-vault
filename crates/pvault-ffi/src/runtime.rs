//! The crate's own tokio runtime. Every async export spawns its work here and awaits the
//! `JoinHandle`, so the futures UniFFI hands to Swift / Kotlin are runtime-agnostic, and hyper
//! (which needs a tokio context to spawn its connection tasks) always runs inside one.
//!
//! A foreign cancellation (a cancelled Kotlin coroutine; Swift's `Task.cancel` doesn't reach a
//! running UniFFI future at all) drops the `JoinHandle`, not the task: a request already on its way
//! completes and its result is applied (a commit is never half-applied in RAM).
//! [`crate::VaultClient::lock`] is what stops work in flight, an unlock whose caller went away is
//! undone (`VaultClient::op_unlock`, review P78A-7), and a passkey create whose caller went away
//! before its commit stores nothing (`VaultClient::passkey_create`, review P78D-3).

use std::future::Future;
use std::sync::OnceLock;

use crate::error::{PvaultError, Result};

/// Two workers: requests are I/O-bound; Argon2id runs on the blocking pool.
fn runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("pvault-ffi")
            .enable_all()
            .build()
            .unwrap_or_else(|e| panic!("pvault-ffi: cannot start the tokio runtime: {e}"))
    })
}

/// Runs `fut` on the runtime and waits for it.
pub(crate) async fn run<F, R>(fut: F) -> Result<R>
where
    F: Future<Output = Result<R>> + Send + 'static,
    R: Send + 'static,
{
    runtime()
        .spawn(fut)
        .await
        .map_err(|_| PvaultError::internal("the operation's task failed"))?
}

/// Starts `fut` on the runtime without waiting for it (cleanup from a `Drop`).
pub(crate) fn detach<F>(fut: F)
where
    F: Future<Output = ()> + Send + 'static,
{
    drop(runtime().spawn(fut));
}

/// Runs a CPU-heavy closure (Argon2id) on the blocking pool.
pub(crate) async fn blocking<F, R>(f: F) -> Result<R>
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| PvaultError::internal("the key derivation task failed"))
}
