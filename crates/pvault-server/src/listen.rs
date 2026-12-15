//! Start-up, the two unix-socket listeners and graceful shutdown (api.md §1.1).
//!
//! - Refuses to run as root.
//! - Checks the three socket directories created by `systemd-tmpfiles` (owner, group, mode exactly as
//!   api.md §1.1's table) and refuses to start on any difference (DC-28):
//!   `server.sock`'s dir `<own uid>:<caddy gid>` 2750, `health.sock`'s dir `<own uid>:<own gid>` 0700,
//!   the shim's dir `<shim uid>:<own gid>` 2750.
//! - Sets umask 077, then binds `health.sock` (0600) and `server.sock` (0660, group from the setgid
//!   dir; `chmod` right after `bind`, so the socket only widens from owner-only); a stale socket is
//!   unlinked only if this uid owns it.
//! - Every connection to `server.sock` is checked with `SO_PEERCRED` (audit run 1, hardening): only
//!   a peer whose effective gid is `caddy_gid` (Caddy) or that runs as the server's own uid is
//!   served. Gate 2 trusts the `X-Pvault-Peer` header Caddy sets; without this check any process
//!   in group `caddy` could connect and set it itself.
//! - SIGHUP re-reads `clients.conf`; SIGTERM / SIGINT stop accepting, finish in-flight requests,
//!   stop the jobs and remove the sockets.

use std::future::Future;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use pvault_whois::unix::{DirSpec, bind_socket, check_dir, egid, euid};

use crate::blobs::BlobStore;
use crate::clock::SystemClock;
use crate::config::Config;
use crate::db::Db;
use crate::gate::{Gate, ShimClient};
use crate::rng::{OsServerRng, random_array};
use crate::state::AppState;

/// A start-up failure (message names paths and settings, never secrets).
#[derive(Debug, thiserror::Error)]
pub enum RunError {
    /// Running as root.
    #[error("refusing to run as root")]
    Root,
    /// A socket directory differs from the spec, or binding failed.
    #[error("socket setup: {0}")]
    Socket(std::io::Error),
    /// The database couldn't be opened or migrated.
    #[error("database: {0}")]
    Db(#[from] crate::db::DbOpenError),
    /// The blob directory couldn't be opened.
    #[error("blob directory: {0}")]
    Blobs(std::io::Error),
    /// A start-up row couldn't be written.
    #[error("start-up: {0}")]
    Startup(crate::error::ApiError),
    /// Serving failed.
    #[error("serve: {0}")]
    Serve(std::io::Error),
    /// The configuration can't be served as it stands (e.g. `[policy]` without a `without_mds` choice
    /// and no verified FIDO metadata).
    #[error("configuration: {0}")]
    Config(String),
}

/// api.md §20.2 at start: with a `[policy]` table, no `webauthn.without_mds` and no verified BLOB the
/// server refuses to start ("choose without_mds"); a legacy `server.toml` without `[policy]` keeps
/// today's YubiKey list (orchestrator decision Q5).
pub fn check_mds_choice(
    mds_no: Option<u64>,
    policy: &crate::policy::ServerPolicyConfig,
) -> Result<(), RunError> {
    match (mds_no, policy.without_mds, policy.present) {
        (Some(no), _, _) => {
            tracing::info!(no, "FIDO metadata loaded");
            Ok(())
        }
        (None, Some(_), _) | (None, None, false) => {
            tracing::warn!("no FIDO metadata: registrations follow policy.webauthn.without_mds");
            Ok(())
        }
        (None, None, true) => Err(RunError::Config(
            "no verified FIDO metadata and policy.webauthn.without_mds not set: choose without_mds \
             (\"yubikey\" or \"refuse\") or import a BLOB with `pvault-admin mds import`"
                .into(),
        )),
    }
}

/// The two bound (not yet serving) listeners.
#[derive(Debug)]
pub struct Sockets {
    /// `server.sock`.
    pub server: std::os::unix::net::UnixListener,
    /// `health.sock`.
    pub health: std::os::unix::net::UnixListener,
}

fn parent(p: &Path) -> std::io::Result<&Path> {
    p.parent()
        .ok_or_else(|| std::io::Error::other(format!("{} has no parent directory", p.display())))
}

/// Checks the socket directories and binds both sockets (see the module docs).
pub fn bind_sockets(config: &Config) -> std::io::Result<Sockets> {
    let (uid, gid) = (euid(), egid());
    check_dir(
        parent(&config.listen.server_socket)?,
        &DirSpec {
            uid,
            gid: config.listen.caddy_gid,
            mode: 0o2750,
        },
    )?;
    check_dir(
        parent(&config.listen.health_socket)?,
        &DirSpec {
            uid,
            gid,
            mode: 0o700,
        },
    )?;
    if config.policy.gate_mode == crate::policy::GateMode::Tailscale {
        let w = &config.whois;
        check_dir(
            parent(&w.socket)?,
            &DirSpec {
                uid: w.shim_uid,
                gid,
                mode: 0o2750,
            },
        )?;
    }
    let health = bind_socket(&config.listen.health_socket, 0o600)?;
    let server = bind_socket(&config.listen.server_socket, 0o660)?;
    Ok(Sockets { server, health })
}

/// Whether a `server.sock` peer with effective `uid`/`gid` may be served (module docs).
pub fn server_peer_allowed(uid: u32, gid: u32, own_uid: u32, caddy_gid: u32) -> bool {
    uid == own_uid || gid == caddy_gid
}

/// `server.sock`'s listener: drops connections from peers [`server_peer_allowed`] refuses.
struct PeerChecked {
    inner: tokio::net::UnixListener,
    own_uid: u32,
    caddy_gid: u32,
}

impl axum::serve::Listener for PeerChecked {
    type Io = tokio::net::UnixStream;
    type Addr = tokio::net::unix::SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let (stream, addr) = axum::serve::Listener::accept(&mut self.inner).await;
            match stream.peer_cred() {
                Ok(c) if server_peer_allowed(c.uid(), c.gid(), self.own_uid, self.caddy_gid) => {
                    return (stream, addr);
                }
                Ok(c) => tracing::warn!(
                    uid = c.uid(),
                    gid = c.gid(),
                    "server.sock: connection from a peer that isn't Caddy refused"
                ),
                Err(e) => tracing::warn!(error = %e, "server.sock: peer credentials unreadable"),
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

/// Serves both routers on the bound sockets until `shutdown` resolves, running `jobs` meanwhile.
/// In-flight requests finish before this returns.
pub async fn serve(
    state: AppState,
    sockets: Sockets,
    jobs: Vec<crate::jobs::Job>,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    let server = PeerChecked {
        inner: tokio::net::UnixListener::from_std(sockets.server)?,
        own_uid: euid(),
        caddy_gid: state.config.listen.caddy_gid,
    };
    let health = tokio::net::UnixListener::from_std(sockets.health)?;
    let (tx, rx) = tokio::sync::watch::channel(false);
    let job_handles = crate::jobs::spawn_all(&state, jobs, rx.clone());

    let wait = |mut rx: tokio::sync::watch::Receiver<bool>| async move {
        while !*rx.borrow() {
            if rx.changed().await.is_err() {
                return;
            }
        }
    };
    let api = axum::serve(server, crate::app::api_router(state.clone()))
        .with_graceful_shutdown(wait(rx.clone()));
    let hl = axum::serve(health, crate::app::health_router(state.clone()))
        .with_graceful_shutdown(wait(rx.clone()));
    let api = tokio::spawn(async move { api.await });
    let hl = tokio::spawn(async move { hl.await });

    shutdown.await;
    tracing::info!("shutting down");
    let _ = tx.send(true);
    // Upgraded WebSockets aren't connections axum waits for: tell them to close (1001).
    state.paste_hub.shutdown();
    let r1 = api.await.map_err(std::io::Error::other)?;
    let r2 = hl.await.map_err(std::io::Error::other)?;
    for h in job_handles {
        let _ = tokio::time::timeout(Duration::from_secs(5), h).await;
    }
    r1.and(r2)
}

/// The production entry point: everything in the module docs, with the system clock, the OS RNG and
/// the shim client.
pub async fn run(config: Config) -> Result<(), RunError> {
    if euid() == 0 {
        return Err(RunError::Root);
    }
    // Owner-only for every file created from here on (sockets are widened explicitly after bind,
    // the DB and blobs stay 0600).
    pvault_whois::unix::set_umask(0o077);
    let sockets = bind_sockets(&config).map_err(RunError::Socket)?;

    let blobs = BlobStore::open(&config.paths.blobs).map_err(RunError::Blobs)?;
    // The paste blob directory must exist before AppState opens it (data-model §18.2).
    BlobStore::open(&config.paths.paste_blobs_dir()).map_err(RunError::Blobs)?;
    let db = Db::open(&config.paths.db)?;
    let rng = Arc::new(OsServerRng);
    let decoy = random_array::<32>(rng.as_ref()).map_err(RunError::Startup)?;
    let setup_hash = config
        .server
        .setup_token_sha256
        .as_deref()
        .and_then(|h| pvault_core::encoding::decode_b64url_array::<32>(h).ok());
    let min_keys = i64::from(config.policy.min_security_keys);
    db.blocking(move |c| {
        crate::db::run_tx(
            c,
            |c| {
                crate::db::meta::ensure_startup_rows(c, decoy, setup_hash)?;
                crate::db::accounts::refresh_below_key_count(c, min_keys).map(drop)
            },
            false,
        )
    })
    .map_err(RunError::Startup)?;
    // api.md §20.2: the cached FIDO metadata, re-verified (none = `without_mds` applies).
    let policy = config.policy.clone();
    let mds_no = db
        .blocking(move |c| crate::webauthn::mds::service::load_at_start(c, &policy))
        .map_err(RunError::Startup)?;
    check_mds_choice(mds_no, &config.policy)?;

    let clock = Arc::new(SystemClock);
    let gate = match config.policy.gate_mode {
        crate::policy::GateMode::Tailscale => {
            let w = &config.whois;
            let shim = Arc::new(ShimClient::new(
                w.socket.clone(),
                w.shim_uid,
                Duration::from_millis(w.timeout_ms),
            ));
            Gate::new(
                shim,
                config.server.owner_login.clone(),
                config.paths.clients_conf.clone(),
                clock.clone(),
            )
            .with_logins(config.gate_logins())
        }
        crate::policy::GateMode::None => Gate::new_none(
            crate::gate::NoneGate {
                sources: config.policy.gate_sources.clone(),
                binding: config.policy.peer_binding,
            },
            clock.clone(),
        ),
    };
    let socket_paths = (
        config.listen.server_socket.clone(),
        config.listen.health_socket.clone(),
    );
    let state = AppState::new(config, db, blobs, gate, clock, rng);

    let gate = state.gate.clone();
    let ek_allow = state.ek_allow.clone();
    tokio::spawn(async move {
        let Ok(mut hup) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        else {
            return;
        };
        while hup.recv().await.is_some() {
            match ek_allow.reload() {
                Ok(n) => tracing::info!(entries = n, "tpm-ek-allow.conf reloaded"),
                Err(e) => {
                    tracing::error!(error = %e, "tpm-ek-allow.conf rejected; no EK allowlisted")
                }
            }
            match gate.reload_clients() {
                Ok(n) => tracing::info!(nodes = n, "clients.conf reloaded"),
                Err(e) => {
                    tracing::error!(error = %e, "clients.conf rejected; gate denies every request")
                }
            }
        }
    });

    tracing::info!(
        server = %socket_paths.0.display(),
        health = %socket_paths.1.display(),
        "listening"
    );
    let r = serve(state, sockets, crate::app::all_jobs(), shutdown_signal()).await;
    let _ = std::fs::remove_file(&socket_paths.0);
    let _ = std::fs::remove_file(&socket_paths.1);
    r.map_err(RunError::Serve)
}

async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let (Ok(mut term), Ok(mut int)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) else {
        std::future::pending::<()>().await;
        return;
    };
    tokio::select! {
        _ = term.recv() => {}
        _ = int.recv() => {}
    }
}

#[cfg(test)]
mod tests {
    use super::server_peer_allowed;

    #[test]
    fn server_peers() {
        // Caddy (primary group caddy), or the server's own uid.
        assert!(server_peer_allowed(986, 986, 990, 986));
        assert!(server_peer_allowed(990, 990, 990, 986));
        // Anyone else. (A supplementary member of group caddy could switch to it with `sg`, so
        // setup/verify/healthcheck require that group to have no members.)
        assert!(!server_peer_allowed(1000, 1000, 990, 986));
        assert!(!server_peer_allowed(0, 0, 990, 986));
    }
}
