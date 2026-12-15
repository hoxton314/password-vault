//! A real `pvault-server` (routers, middleware, jobs, unix sockets) with the test-support fake gate,
//! in a temp dir, as alice. Shared by `tests/unix_transport.rs` and `examples/dev-server.rs`.
//! Never for real data: the gate believes whatever `X-Pvault-Peer` says.

#![allow(dead_code)] // each includer uses a different part

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use pvault_server::AppState;
use pvault_server::blobs::BlobStore;
use pvault_server::clock::{Clock, SystemClock};
use pvault_server::config::Config;
use pvault_server::db::Db;
use pvault_server::gate::{ClientsList, Gate};
use pvault_server::listen::Sockets;
use pvault_server::rng::{OsServerRng, random_array};
use pvault_server::testing::FakeWhois;
use pvault_whois::WhoisReply;

/// The owner login the fake gate expects.
pub const DEV_OWNER: &str = "owner@dev.invalid";
/// The tailnet IP the dev client claims (`[dev] peer`).
pub const DEV_PEER: &str = "100.100.1.1";
const DEV_STABLE_ID: &str = "nDEV0CNTRL";
/// The HIBP upstream of a dev server started without one: the discard port on loopback, so every
/// range fetch fails at once (`502 upstream_unavailable`) instead of reaching the real API.
pub const NO_HIBP_UPSTREAM: &str = "http://127.0.0.1:9/range/";

/// A running dev server.
pub struct DevServer {
    /// `server.sock`.
    pub socket: PathBuf,
    /// `health.sock`.
    pub health: PathBuf,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<std::io::Result<()>>>,
}

impl DevServer {
    /// Starts a server with its database, blobs and sockets under `dir` (which must exist and be
    /// private). `setup_token_hash` = SHA-256 of the raw 32-byte setup token, if sign-up should be
    /// possible.
    pub async fn start(dir: &Path, setup_token_hash: Option<[u8; 32]>) -> Self {
        Self::start_with_clock(dir, setup_token_hash, Arc::new(SystemClock)).await
    }

    /// [`start`](Self::start) with the server's clock supplied (tests: a `ManualClock` to step
    /// past the 24 h recovery wait). Test support only.
    pub async fn start_with_clock(
        dir: &Path,
        setup_token_hash: Option<[u8; 32]>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self::start_with(dir, setup_token_hash, clock, None).await
    }

    /// [`start_with_clock`](Self::start_with_clock) that also accepts WebAuthn ceremonies from
    /// `extension_origin` (`chrome-extension://<id>`, config `[webauthn] extension_origin`). The
    /// extension e2e harness only.
    pub async fn start_with(
        dir: &Path,
        setup_token_hash: Option<[u8; 32]>,
        clock: Arc<dyn Clock>,
        extension_origin: Option<&str>,
    ) -> Self {
        Self::start_full(dir, setup_token_hash, clock, extension_origin, None).await
    }

    /// [`start_with`](Self::start_with) that also serves the static web app from `static_dir`
    /// (config `[outbound] static_dir`, api.md §1.10). The `/ceremony` page e2e harness only.
    pub async fn start_full(
        dir: &Path,
        setup_token_hash: Option<[u8; 32]>,
        clock: Arc<dyn Clock>,
        extension_origin: Option<&str>,
        static_dir: Option<&Path>,
    ) -> Self {
        Self::start_inner(
            dir,
            setup_token_hash,
            clock,
            extension_origin,
            static_dir,
            None,
            None,
        )
        .await
    }

    /// [`start`](Self::start) with the HIBP range proxy pointed at `hibp_base` (a local fake
    /// upstream, `http://127.0.0.1:<port>/range/`). Without it the proxy points at
    /// [`NO_HIBP_UPSTREAM`], so no test ever reaches the real HIBP API.
    pub async fn start_with_hibp(
        dir: &Path,
        setup_token_hash: Option<[u8; 32]>,
        hibp_base: &str,
    ) -> Self {
        Self::start_inner(
            dir,
            setup_token_hash,
            Arc::new(SystemClock),
            None,
            None,
            Some(hibp_base),
            None,
        )
        .await
    }

    /// [`start`](Self::start) with the server policy `policy_toml` (the `policy.toml` text, e.g.
    /// `[accounts] min_security_keys = 0` for keyless sign-ups).
    pub async fn start_with_policy(
        dir: &Path,
        setup_token_hash: Option<[u8; 32]>,
        policy_toml: &str,
    ) -> Self {
        Self::start_inner(
            dir,
            setup_token_hash,
            Arc::new(SystemClock),
            None,
            None,
            None,
            Some(policy_toml),
        )
        .await
    }

    async fn start_inner(
        dir: &Path,
        setup_token_hash: Option<[u8; 32]>,
        clock: Arc<dyn Clock>,
        extension_origin: Option<&str>,
        static_dir: Option<&Path>,
        hibp_base: Option<&str>,
        policy_toml: Option<&str>,
    ) -> Self {
        for sub in ["srv", "hl", "wh"] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
            std::fs::set_permissions(dir.join(sub), std::fs::Permissions::from_mode(0o700))
                .unwrap();
        }
        let text = format!(
            r#"
[paths]
db = "{d}/pvault.db"
blobs = "{d}/blobs"
clients_conf = "{d}/clients.conf"
[listen]
server_socket = "{d}/srv/server.sock"
health_socket = "{d}/hl/health.sock"
caddy_gid = 0
[whois]
socket = "{d}/wh/whois.sock"
shim_uid = 0
self_ip = "100.64.0.10"
[server]
rp_id = "{rp}"
owner_login = "{DEV_OWNER}"
min_free_bytes = 1
"#,
            d = dir.display(),
            rp = pvault_core::client::RP_ID,
        );
        // The deployment profile's origin (pvault-core), as the clients under test expect.
        let text = format!(
            "{text}[webauthn]\nweb_origin = {:?}\n",
            pvault_core::client::WEB_ORIGIN
        );
        let text = match extension_origin {
            // Debug-formatted: a quoted TOML basic string (the id is [a-p]{32}).
            Some(o) => format!("{text}extension_origin = {o:?}\n"),
            None => text,
        };
        // Debug-formatted: quoted TOML basic strings (escapes `"` and `\\`).
        let mut text = format!(
            "{text}[outbound]\nhibp_range_base = {:?}\n",
            hibp_base.unwrap_or(NO_HIBP_UPSTREAM)
        );
        if let Some(d) = static_dir {
            text = format!("{text}static_dir = {:?}\n", d.display().to_string());
        }
        let mut config = Config::from_toml(&text).unwrap();
        if let Some(p) = policy_toml {
            config.policy = pvault_server::policy::ServerPolicyConfig::from_policy_toml(p).unwrap();
        }
        let socket = config.listen.server_socket.clone();
        let health = config.listen.health_socket.clone();
        let db = Db::open(&config.paths.db).unwrap();
        let blobs = BlobStore::open(&config.paths.blobs).unwrap();
        let rng = Arc::new(OsServerRng);
        let decoy = random_array::<32>(rng.as_ref()).unwrap();
        db.blocking(|c| {
            pvault_server::db::run_tx(
                c,
                |c| pvault_server::db::meta::ensure_startup_rows(c, decoy, setup_token_hash),
                false,
            )
        })
        .unwrap();
        let whois = Arc::new(FakeWhois::default());
        whois.set(
            DEV_PEER.parse().unwrap(),
            WhoisReply {
                login: DEV_OWNER.into(),
                node_stable_id: DEV_STABLE_ID.into(),
                node_name: "dev".into(),
                tagged: false,
                sharee: false,
                is_self: false,
            },
        );
        let gate = Gate::with_clients(
            whois,
            DEV_OWNER.into(),
            Some(ClientsList::from_pairs([(DEV_STABLE_ID, "dev")])),
            clock.clone(),
        );
        let state = AppState::new(config, db, blobs, gate, clock, rng);
        let bind = |p: &Path| {
            let _ = std::fs::remove_file(p);
            let l = std::os::unix::net::UnixListener::bind(p).unwrap();
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).unwrap();
            l.set_nonblocking(true).unwrap();
            l
        };
        let sockets = Sockets {
            server: bind(&socket),
            health: bind(&health),
        };
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(pvault_server::listen::serve(
            state,
            sockets,
            pvault_server::app::all_jobs(),
            async move {
                let _ = rx.await;
            },
        ));
        Self {
            socket,
            health,
            shutdown: Some(tx),
            task: Some(task),
        }
    }

    /// Stops the server and waits for in-flight requests.
    pub async fn stop(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(t) = self.task.take() {
            t.await.unwrap().unwrap();
        }
    }

    /// Runs until the server task ends (the example's Ctrl-C path sends the shutdown).
    pub fn take_shutdown(&mut self) -> Option<tokio::sync::oneshot::Sender<()>> {
        self.shutdown.take()
    }

    /// Waits for the server task.
    pub async fn wait(mut self) -> std::io::Result<()> {
        match self.task.take() {
            Some(t) => t.await.map_err(std::io::Error::other)?,
            None => Ok(()),
        }
    }
}
