//! The bridge against a fake daemon (`ipc::server` with a test `Handler`) over a real unix socket,
//! with the browser side on in-memory pipes.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use pvault_native::ipc::server::{ConnConfig, Handler, PeerInfo, serve_connection};
use pvault_native::ipc::{
    ErrorCode, Event, IpcError, LockReason, PromptAudience, Reply, Request, SecretField,
    SessionState, SessionStatus,
};
use pvault_nm_host::bridge::{BridgeError, SocketConnector, serve};
use pvault_nm_host::config::HostConfig;
use pvault_nm_host::frame::{MAX_IN, MAX_OUT, read_message, write_message};
use serde_json::{Value, json};
use tokio::io::{AsyncWriteExt, DuplexStream, duplex};
use tokio::sync::broadcast;

const ID: &str = "abcdefghijklmnopabcdefghijklmnop";

struct FakeDaemon {
    locked: AtomicBool,
    /// Speaks protocol 2 (D65).
    v2: AtomicBool,
    /// Pairing v2.1: the extension revealed its nonce.
    revealed: AtomicBool,
    events: broadcast::Sender<Event>,
}

impl Handler for FakeDaemon {
    fn status(&self) -> SessionStatus {
        SessionStatus {
            state: if self.locked.load(Ordering::SeqCst) {
                SessionState::Locked
            } else {
                SessionState::Unlocked
            },
            username: Some("synthetic".into()),
            quick_unlock_available: false,
            idle_lock_in_seconds: None,
            mp_required_in_seconds: None,
            restore_pending: false,
            ..Default::default()
        }
    }
    async fn handle(&self, peer: &PeerInfo, request: Request) -> Result<Reply, IpcError> {
        assert_eq!(peer.client, pvault_native::ipc::ClientKind::NativeMessaging);
        match request {
            Request::Status => Ok(Reply::Status(self.status())),
            Request::Lock => {
                self.locked.store(true, Ordering::SeqCst);
                let _ = self.events.send(Event::Locked {
                    reason: LockReason::User,
                });
                Ok(Reply::Ok)
            }
            Request::NmMessage { message } if self.v2.load(Ordering::SeqCst) => {
                let m: Value = serde_json::from_slice(message.expose()).unwrap();
                let id = m["id"].clone();
                let out = match m["type"].as_str().unwrap() {
                    "hello" => {
                        json!({"type":"welcome","id":id,"protocol":2,"state":"unlocked","daemon_key":"KEY"})
                    }
                    "pair_begin" => {
                        assert_eq!(m["commit"], "C", "relayed untouched");
                        json!({"type":"pair_pending","id":id,"pairing_id":"PID","daemon_nonce":"N"})
                    }
                    "pair_reveal" => {
                        assert_eq!(
                            (&m["pairing_id"], &m["ext_nonce"]),
                            (&json!("PID"), &json!("E"))
                        );
                        self.revealed.store(true, Ordering::SeqCst);
                        json!({"type":"ok","id":id})
                    }
                    "pair_wait" => {
                        assert_eq!(m["pairing_id"], "PID");
                        // The decision comes only after the reveal (v2.1).
                        while !self.revealed.load(Ordering::SeqCst) {
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        json!({"type":"paired","id":id,"pairing_id":"PID","daemon_sig":"SIG"})
                    }
                    "slow" => {
                        tokio::time::sleep(Duration::from_millis(400)).await;
                        json!({"type":"slow","id":id})
                    }
                    "remove_me" => {
                        let _ = self.events.send(Event::PairingRemoved {
                            audience: PromptAudience::Connection(peer.conn_id),
                        });
                        json!({"type":"ok","id":id})
                    }
                    "big" => json!({"type":"big","id":id,"result":"x".repeat(MAX_OUT)}),
                    // Echo: the host must pass every field through untouched.
                    _ => json!({"type":"echo","id":id,"got":m}),
                };
                Ok(Reply::NmMessage {
                    message: SecretField::from_slice(&serde_json::to_vec(&out).unwrap()),
                })
            }
            _ => Err(IpcError::new(ErrorCode::NotImplemented, "fake")),
        }
    }
}

struct Rig {
    _dir: tempfile::TempDir,
    socket: std::path::PathBuf,
    events: broadcast::Sender<Event>,
    server: tokio::task::JoinHandle<()>,
    conns: Arc<std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>>,
}

impl Rig {
    /// The daemon dies: listener and every connection gone.
    fn kill(&self) {
        self.server.abort();
        for c in self.conns.lock().unwrap().drain(..) {
            c.abort();
        }
    }
}

fn daemon() -> Rig {
    daemon_with(false)
}

fn daemon_with(v2: bool) -> Rig {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("daemon.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let (events, _) = broadcast::channel(16);
    let h = Arc::new(FakeDaemon {
        locked: AtomicBool::new(false),
        v2: AtomicBool::new(v2),
        revealed: AtomicBool::new(false),
        events: events.clone(),
    });
    let ev = events.clone();
    let conns: Arc<std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>> = Arc::default();
    let cs = conns.clone();
    let server = tokio::spawn(async move {
        while let Ok((s, _)) = listener.accept().await {
            let h = h.clone();
            let rx = ev.subscribe();
            cs.lock().unwrap().push(tokio::spawn(async move {
                let _ = serve_connection(s, h, rx, ConnConfig::for_current_user()).await;
            }));
        }
    });
    Rig {
        _dir: dir,
        socket,
        events,
        server,
        conns,
    }
}

fn allowed() -> HostConfig {
    HostConfig {
        allowed_extension_ids: vec![ID.into()],
    }
}

fn origin() -> String {
    format!("chrome-extension://{ID}/")
}

struct Browser {
    to_host: DuplexStream,
    from_host: DuplexStream,
}

impl Browser {
    async fn send(&mut self, v: Value) {
        write_message(&mut self.to_host, &serde_json::to_vec(&v).unwrap())
            .await
            .unwrap();
    }
    async fn recv(&mut self) -> Value {
        let m = tokio::time::timeout(Duration::from_secs(10), read_message(&mut self.from_host))
            .await
            .expect("host answered in time")
            .unwrap()
            .expect("host still open");
        serde_json::from_slice(&m).unwrap()
    }
}

/// Starts the host bridge; returns the browser end and the host task.
fn host(
    socket: std::path::PathBuf,
    origin: String,
    config: HostConfig,
) -> (Browser, tokio::task::JoinHandle<Result<(), BridgeError>>) {
    let (to_host, host_in) = duplex(1 << 20);
    let (host_out, from_host) = duplex(1 << 21);
    let task = tokio::spawn(async move {
        serve(
            host_in,
            host_out,
            &origin,
            &config,
            &SocketConnector(socket),
        )
        .await
    });
    (Browser { to_host, from_host }, task)
}

#[tokio::test]
async fn hello_status_lock_and_the_lock_event() {
    let r = daemon();
    let (mut b, task) = host(r.socket.clone(), origin(), allowed());
    b.send(json!({"type":"hello","id":1,"protocol":1})).await;
    let w = b.recv().await;
    assert_eq!(w["type"], "welcome");
    assert_eq!(w["id"], 1);
    assert_eq!(w["state"], "unlocked");
    assert!(
        w.get("username").is_none(),
        "no account metadata to the extension"
    );

    b.send(json!({"type":"status","id":"s"})).await;
    assert_eq!(
        b.recv().await,
        json!({"type":"status","id":"s","state":"unlocked"})
    );

    // A lock from elsewhere (logind, idle): pushed as an event (TM-R47).
    r.events
        .send(Event::Locked {
            reason: LockReason::ScreenLocked,
        })
        .unwrap();
    assert_eq!(
        b.recv().await,
        json!({"type":"event","event":"locked","reason":"screen_locked"})
    );

    // A lock from the extension: answered, and the daemon's event follows.
    b.send(json!({"type":"lock","id":2})).await;
    let mut got = [b.recv().await, b.recv().await];
    got.sort_by_key(|v| v["type"].as_str().unwrap().to_owned());
    assert_eq!(got[0]["event"], "locked");
    assert_eq!(got[1], json!({"type":"ok","id":2}));

    b.send(json!({"type":"status","id":3})).await;
    assert_eq!(b.recv().await["state"], "locked");

    // Phase 4 requests are stubs; unknown ones are refused.
    b.send(json!({"type":"fill","id":4,"item":"x"})).await;
    let e = b.recv().await;
    assert_eq!(
        (e["type"].as_str(), e["code"].as_str()),
        (Some("error"), Some("not_implemented"))
    );
    b.send(json!({"type":"reveal","id":5})).await;
    assert_eq!(b.recv().await["code"], "unsupported");

    // The browser closes the port: the host exits cleanly.
    drop(b);
    assert!(task.await.unwrap().is_ok());
    r.server.abort();
}

#[tokio::test]
async fn origin_not_on_the_list_is_refused() {
    let r = daemon();
    for (o, cfg) in [
        (origin(), HostConfig::default()),
        (
            "chrome-extension://bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/".to_owned(),
            allowed(),
        ),
        (String::new(), allowed()),
    ] {
        let (mut b, task) = host(r.socket.clone(), o, cfg);
        assert_eq!(b.recv().await["code"], "origin_not_allowed");
        assert!(matches!(
            task.await.unwrap(),
            Err(BridgeError::OriginNotAllowed)
        ));
    }
}

#[tokio::test]
async fn handshake_rules() {
    let r = daemon();
    // Not a hello first.
    let (mut b, task) = host(r.socket.clone(), origin(), allowed());
    b.send(json!({"type":"status","id":1})).await;
    assert_eq!(b.recv().await["code"], "hello_required");
    assert!(matches!(
        task.await.unwrap(),
        Err(BridgeError::Handshake(_))
    ));
    // Wrong version.
    let (mut b, task) = host(r.socket.clone(), origin(), allowed());
    b.send(json!({"type":"hello","id":1,"protocol":3})).await;
    assert_eq!(b.recv().await["code"], "version_mismatch");
    assert!(task.await.unwrap().is_err());
    // Protocol 2 against a daemon that speaks only protocol 1: the extension falls back.
    let (mut b, task) = host(r.socket.clone(), origin(), allowed());
    b.send(json!({"type":"hello","id":1,"protocol":2})).await;
    assert_eq!(b.recv().await["code"], "version_mismatch");
    assert!(task.await.unwrap().is_err());
    // A second hello is a bad request, not fatal.
    let (mut b, _task) = host(r.socket.clone(), origin(), allowed());
    b.send(json!({"type":"hello","protocol":1})).await;
    b.recv().await;
    b.send(json!({"type":"hello","protocol":1})).await;
    assert_eq!(b.recv().await["code"], "bad_request");
}

#[tokio::test]
async fn garbage_and_oversized_messages() {
    let r = daemon();
    let (mut b, task) = host(r.socket.clone(), origin(), allowed());
    b.send(json!({"type":"hello","protocol":1})).await;
    b.recv().await;
    // Malformed JSON is answered and survived …
    write_message(&mut b.to_host, b"{not json").await.unwrap();
    assert_eq!(b.recv().await["code"], "bad_request");
    write_message(&mut b.to_host, br#"{"type":"status","id":-4}"#)
        .await
        .unwrap();
    assert_eq!(b.recv().await["code"], "bad_request");
    b.send(json!({"type":"status","id":9})).await;
    assert_eq!(b.recv().await["id"], 9);
    // … but an oversized length ends the connection.
    b.to_host
        .write_all(&((MAX_IN as u32) + 1).to_ne_bytes())
        .await
        .unwrap();
    assert!(matches!(task.await.unwrap(), Err(BridgeError::Frame(_))));

    // Eight malformed messages in a row end it too.
    let (mut b, task) = host(r.socket.clone(), origin(), allowed());
    b.send(json!({"type":"hello","protocol":1})).await;
    b.recv().await;
    for _ in 0..8 {
        write_message(&mut b.to_host, b"[]").await.unwrap();
    }
    assert!(matches!(task.await.unwrap(), Err(BridgeError::Garbage)));
}

#[tokio::test]
async fn no_daemon_and_daemon_going_away() {
    let dir = tempfile::tempdir().unwrap();
    let (mut b, _task) = host(dir.path().join("none.sock"), origin(), allowed());
    b.send(json!({"type":"hello","id":1,"protocol":1})).await;
    assert_eq!(b.recv().await["state"], "daemon_unavailable");
    b.send(json!({"type":"lock","id":2})).await;
    assert_eq!(b.recv().await, json!({"type":"ok","id":2}));

    // Connected, then the daemon's connections close: the extension hears about it.
    let r = daemon();
    let (mut b, _task) = host(r.socket.clone(), origin(), allowed());
    b.send(json!({"type":"hello","protocol":1})).await;
    assert_eq!(b.recv().await["state"], "unlocked");
    r.kill();
    // Noticed by the liveness check within LIVENESS_EVERY.
    let ev = tokio::time::timeout(Duration::from_secs(10), b.recv())
        .await
        .unwrap();
    assert_eq!(ev["event"], "daemon_unavailable");
}

// --- protocol 2 (D65): relayed to the daemon ---------------------------------------------------

#[tokio::test]
async fn v2_hello_is_answered_by_the_daemon() {
    let r = daemon_with(true);
    let (mut b, _task) = host(r.socket.clone(), origin(), allowed());
    b.send(json!({"type":"hello","id":1,"protocol":2})).await;
    let w = b.recv().await;
    assert_eq!(w["type"], "welcome");
    assert_eq!(w["protocol"], 2);
    assert_eq!(w["daemon_key"], "KEY");
    assert_eq!(w["state"], "unlocked");
    assert_eq!(w["host_version"], pvault_native::VERSION);
    // A second hello is refused here; `pair_wait` is the host's own and never relayed.
    b.send(json!({"type":"hello","id":2,"protocol":2})).await;
    assert_eq!(b.recv().await["code"], "bad_request");
    b.send(json!({"type":"pair_wait","id":3,"pairing_id":"PID"}))
        .await;
    assert_eq!(b.recv().await["code"], "unsupported");
}

#[tokio::test]
async fn v2_messages_relay_untouched_and_concurrently() {
    let r = daemon_with(true);
    let (mut b, _task) = host(r.socket.clone(), origin(), allowed());
    b.send(json!({"type":"hello","id":1,"protocol":2})).await;
    b.recv().await;
    // Every field passes through unchanged (the daemon parses; the host holds no keys).
    let msg = json!({"type":"save_login","id":"x","url":"https://a.test/","password":"pw é \"q\""});
    b.send(msg.clone()).await;
    let e = b.recv().await;
    assert_eq!(e["type"], "echo");
    assert_eq!(e["got"], msg);
    // A slow request doesn't hold up a later one.
    b.send(json!({"type":"slow","id":10})).await;
    b.send(json!({"type":"match","id":11})).await;
    assert_eq!(b.recv().await["id"], 11);
    assert_eq!(b.recv().await["id"], 10);
    // An answer over the browser's 1 MiB limit becomes an error, not a dead port.
    b.send(json!({"type":"big","id":12})).await;
    let e = b.recv().await;
    assert_eq!(
        (e["code"].as_str(), e["id"].as_u64()),
        (Some("too_large"), Some(12))
    );
    b.send(json!({"type":"status","id":13})).await;
    assert_eq!(b.recv().await["id"], 13);
}

#[tokio::test]
async fn v2_pairing_answer_follows_under_the_same_id() {
    let r = daemon_with(true);
    let (mut b, _task) = host(r.socket.clone(), origin(), allowed());
    b.send(json!({"type":"hello","id":1,"protocol":2})).await;
    b.recv().await;
    b.send(json!({"type":"pair_begin","id":7,"ext_key":"k","label":"Edge","commit":"C"}))
        .await;
    let p = b.recv().await;
    assert_eq!(
        (p["type"].as_str(), p["id"].as_u64()),
        (Some("pair_pending"), Some(7))
    );
    // Pairing v2.1: the reveal is relayed like any request, while the host's pair_wait waits.
    b.send(json!({"type":"pair_reveal","id":8,"pairing_id":"PID","ext_nonce":"E"}))
        .await;
    assert_eq!(b.recv().await, json!({"type":"ok","id":8}));
    let d = b.recv().await;
    assert_eq!(
        d,
        json!({"type":"paired","id":7,"pairing_id":"PID","daemon_sig":"SIG"}),
        "the host asked for the decision itself"
    );
}

#[tokio::test]
async fn v2_pairing_removed_is_forwarded() {
    let r = daemon_with(true);
    let (mut b, _task) = host(r.socket.clone(), origin(), allowed());
    b.send(json!({"type":"hello","id":1,"protocol":2})).await;
    b.recv().await;
    b.send(json!({"type":"remove_me","id":2})).await;
    let mut got = [b.recv().await, b.recv().await];
    got.sort_by_key(|v| v["type"].as_str().unwrap().to_owned());
    assert_eq!(got[0], json!({"type":"event","event":"pairing_removed"}));
    assert_eq!(got[1]["type"], "ok");
}

/// D72: a moved `paste_seq` in `StateChanged` reaches a protocol-2 extension as `pastes_changed`
/// (no payload), after the state event; the first status seen only sets the baseline.
#[tokio::test]
async fn v2_pastes_changed_is_forwarded() {
    let r = daemon_with(true);
    let (mut b, _task) = host(r.socket.clone(), origin(), allowed());
    b.send(json!({"type":"hello","id":1,"protocol":2})).await;
    b.recv().await;
    let st = |seq| {
        Event::StateChanged(pvault_native::ipc::SessionStatus {
            state: pvault_native::ipc::SessionState::Unlocked,
            paste_seq: Some(seq),
            ..Default::default()
        })
    };
    r.events.send(st(1)).unwrap();
    assert_eq!(b.recv().await["event"], "state");
    r.events.send(st(1)).unwrap();
    assert_eq!(b.recv().await["event"], "state");
    r.events.send(st(2)).unwrap();
    assert_eq!(b.recv().await["event"], "state");
    assert_eq!(
        b.recv().await,
        json!({"type":"event","event":"pastes_changed"})
    );
}

#[tokio::test]
async fn v2_without_a_daemon() {
    let dir = tempfile::tempdir().unwrap();
    let (mut b, _task) = host(dir.path().join("none.sock"), origin(), allowed());
    b.send(json!({"type":"hello","id":1,"protocol":2})).await;
    let w = b.recv().await;
    assert_eq!(
        (w["state"].as_str(), w["daemon_key"].is_null()),
        (Some("daemon_unavailable"), true)
    );
    b.send(json!({"type":"match","id":2})).await;
    assert_eq!(b.recv().await["code"], "daemon_unavailable");
}
