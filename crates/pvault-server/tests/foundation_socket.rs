//! Smoke test over real unix sockets: the server's two listeners with the directory checks, the real
//! `pvault-whois` shim (in-process) in front of a fake tailscaled LocalAPI, mutual `SO_PEERCRED`
//! checks, and graceful shutdown.

mod common;

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use common::*;
use http_body_util::{BodyExt, Empty};
use hyper::{Request, StatusCode};
use hyper_util::rt::TokioIo;
use pvault_server::AppState;
use pvault_server::blobs::BlobStore;
use pvault_server::config::Config;
use pvault_server::db::Db;
use pvault_server::gate::{Gate, ShimClient};
use pvault_server::testing::{ManualClock, SeededRng};
use pvault_whois::fake_localapi::{FakeLocalApi, FakeNode};
use pvault_whois::shim::{Shim, ShimConfig};
use pvault_whois::unix::{bind_socket, egid, euid};

async fn get(sock: &Path, uri: &str, peer: Option<&str>) -> Result<(StatusCode, Bytes), String> {
    let stream = tokio::net::UnixStream::connect(sock)
        .await
        .map_err(|e| e.to_string())?;
    let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|e| e.to_string())?;
    tokio::spawn(conn);
    let mut b = Request::get(uri).header("host", pvault_core::client::RP_ID);
    if let Some(p) = peer {
        b = b.header("x-pvault-peer", p);
    }
    let resp = tx
        .send_request(b.body(Empty::<Bytes>::new()).unwrap())
        .await
        .map_err(|e| e.to_string())?;
    let status = resp.status();
    Ok((status, resp.into_body().collect().await.unwrap().to_bytes()))
}

fn mkdir(p: &Path, mode: u32) {
    std::fs::create_dir_all(p).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

struct Env {
    _tmp: tempfile::TempDir,
    config: Config,
    fake: Arc<FakeLocalApi>,
    whois_sock: PathBuf,
}

/// Directories with the spec's modes; the test process plays every uid (pvault, caddy group,
/// pvault-whois), so all owners are this uid / gid.
fn env() -> Env {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    mkdir(&d.join("srv"), 0o2750);
    mkdir(&d.join("hl"), 0o700);
    mkdir(&d.join("wh"), 0o2750);
    let mut config = test_config(d);
    config.listen.caddy_gid = std::fs::metadata(d.join("srv")).unwrap().gid();
    config.whois.shim_uid = euid();
    let fake = Arc::new(FakeLocalApi::default());
    *fake.self_id.lock().unwrap() = SELF_NODE.stable_id.into();
    {
        let mut n = fake.nodes.lock().unwrap();
        for node in [PHONE, LAPTOP, MAC, SELF_NODE, COWORKER] {
            n.insert(
                node.addr(),
                FakeNode {
                    stable_id: node.stable_id.into(),
                    name: node.name.into(),
                    login: node.login.into(),
                    tags: vec![],
                    sharee: false,
                },
            );
        }
    }
    let whois_sock = config.whois.socket.clone();
    Env {
        _tmp: tmp,
        config,
        fake,
        whois_sock,
    }
}

fn state(config: Config, shim_uid: u32) -> AppState {
    let db = Db::open(&config.paths.db).unwrap();
    let blobs = BlobStore::open(&config.paths.blobs).unwrap();
    let clock = Arc::new(ManualClock::new(T0));
    let shim = Arc::new(ShimClient::new(
        config.whois.socket.clone(),
        shim_uid,
        Duration::from_millis(1000),
    ));
    let gate = Gate::with_clients(shim, OWNER.into(), Some(default_clients()), clock.clone());
    AppState::new(
        config,
        db,
        blobs,
        gate,
        clock,
        Arc::new(SeededRng::new([1; 32])),
    )
}

async fn start_shim(e: &Env) {
    let ts = e._tmp.path().join("tailscaled.sock");
    e.fake.spawn(&ts).unwrap();
    let l = tokio::net::UnixListener::from_std(bind_socket(&e.whois_sock, 0o660).unwrap()).unwrap();
    let shim = Shim::new(ShimConfig {
        tailscaled_socket: ts,
        allowed_uid: euid(),
        timeout: Duration::from_millis(900),
    });
    tokio::spawn(pvault_whois::shim::serve(l, shim, std::future::pending()));
}

#[tokio::test(flavor = "multi_thread")]
async fn serves_both_sockets_end_to_end() {
    let e = env();
    start_shim(&e).await;
    let sockets = pvault_server::listen::bind_sockets(&e.config).unwrap();
    let (srv, hl) = (
        e.config.listen.server_socket.clone(),
        e.config.listen.health_socket.clone(),
    );
    assert_eq!(std::fs::metadata(&srv).unwrap().mode() & 0o777, 0o660);
    assert_eq!(std::fs::metadata(&hl).unwrap().mode() & 0o777, 0o600);
    // The setgid directory gives server.sock the directory's group.
    assert_eq!(
        std::fs::metadata(&srv).unwrap().gid(),
        e.config.listen.caddy_gid
    );

    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let st = state(e.config.clone(), euid());
    let server = tokio::spawn(pvault_server::listen::serve(
        st,
        sockets,
        vec![],
        async move {
            let _ = stop_rx.await;
        },
    ));

    let (s, b) = get(&srv, "/v1/meta", Some(PHONE.ip)).await.unwrap();
    assert_eq!(s, StatusCode::OK, "{b:?}");
    let (s, _) = get(&srv, "/v1/meta", Some(LAPTOP.ip)).await.unwrap();
    assert_eq!(s, StatusCode::OK);
    for peer in [
        Some(MAC.ip),
        Some(COWORKER.ip),
        Some(SELF_NODE.ip),
        Some("100.100.99.99"),
        None,
    ] {
        let (s, _) = get(&srv, "/v1/meta", peer).await.unwrap();
        assert_eq!(s, StatusCode::FORBIDDEN, "{peer:?}");
    }
    let (s, _) = get(&hl, "/healthz", None).await.unwrap();
    assert_eq!(s, StatusCode::OK);
    let (s, b) = get(&hl, "/readyz", None).await.unwrap();
    assert_eq!(s, StatusCode::OK, "{b:?}");
    let (s, _) = get(&hl, "/v1/meta", Some(PHONE.ip)).await.unwrap();
    assert_eq!(s, StatusCode::NOT_FOUND);

    stop_tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_shim_uid_fails_closed_with_503() {
    let e = env();
    start_shim(&e).await;
    let sockets = pvault_server::listen::bind_sockets(&e.config).unwrap();
    let srv = e.config.listen.server_socket.clone();
    let hl = e.config.listen.health_socket.clone();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let st = state(e.config.clone(), euid() + 1);
    let server = tokio::spawn(pvault_server::listen::serve(
        st,
        sockets,
        vec![],
        async move {
            let _ = stop_rx.await;
        },
    ));
    let (s, _) = get(&srv, "/v1/meta", Some(PHONE.ip)).await.unwrap();
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    let (s, _) = get(&hl, "/readyz", None).await.unwrap();
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    stop_tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[test]
fn refuses_wrong_socket_directories() {
    let e = env();
    // server dir without setgid
    std::fs::set_permissions(
        e.config.listen.server_socket.parent().unwrap(),
        std::fs::Permissions::from_mode(0o750),
    )
    .unwrap();
    assert!(pvault_server::listen::bind_sockets(&e.config).is_err());
    std::fs::set_permissions(
        e.config.listen.server_socket.parent().unwrap(),
        std::fs::Permissions::from_mode(0o2750),
    )
    .unwrap();
    // health dir group-readable
    std::fs::set_permissions(
        e.config.listen.health_socket.parent().unwrap(),
        std::fs::Permissions::from_mode(0o750),
    )
    .unwrap();
    assert!(pvault_server::listen::bind_sockets(&e.config).is_err());
    std::fs::set_permissions(
        e.config.listen.health_socket.parent().unwrap(),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    // wrong caddy gid / shim uid
    let mut c = e.config.clone();
    c.listen.caddy_gid = egid().wrapping_add(4242);
    assert!(pvault_server::listen::bind_sockets(&c).is_err());
    let mut c = e.config.clone();
    c.whois.shim_uid = euid() + 1;
    assert!(pvault_server::listen::bind_sockets(&c).is_err());
    // A non-socket file at the socket path is never removed.
    std::fs::write(&e.config.listen.server_socket, b"x").unwrap();
    assert!(pvault_server::listen::bind_sockets(&e.config).is_err());
    assert!(e.config.listen.server_socket.exists());
    std::fs::remove_file(&e.config.listen.server_socket).unwrap();
    pvault_server::listen::bind_sockets(&e.config).unwrap();
}
