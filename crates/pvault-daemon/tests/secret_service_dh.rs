//! `dh-ietf1024-sha256-aes128-cbc-pkcs7` sessions on a private `dbus-daemon`: a zbus client that
//! does the client side the way libsecret's `secret-session.c` does (its own key pair, minimal
//! big-endian public key, AES-128-CBC/PKCS#7 with the IV in `parameters`), and, when libsecret is
//! available (`SECRET_TOOL` set, its library on `LD_LIBRARY_PATH`, see
//! `docs/linux-keyring-switch.md`), gvfsd-smb's NULL-`GError` sync lookup through Python `ctypes`.
//! All values are synthetic.

mod ss_common;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use pvault_daemon::secret_service::client::{self, PromptOutcome};
use pvault_daemon::secret_service::dh::{IV_BYTES, Keypair, SessionKey};
use pvault_daemon::secret_service::wire::{ALGO_DH, BUS_NAME, DEFAULT_ALIAS_PATH, Secret};
use pvault_daemon::secret_service::{Config, SecretService, SessionStats};
use ss_common::{FakeStore, PrivateBus, attrs, text};
use zbus::{Connection, OwnedObjectPath, Variant};

const LONG: Duration = Duration::from_secs(10);

fn op(s: &str) -> OwnedObjectPath {
    OwnedObjectPath::try_from(s.to_owned()).unwrap()
}

fn error_name(e: &zbus::Error) -> String {
    match e {
        zbus::Error::MethodError(name, _, _) => name.to_string(),
        zbus::Error::FDO(f) => format!("{f:?}"),
        other => format!("{other:?}"),
    }
}

async fn start(bus: &PrivateBus, store: Arc<FakeStore>) -> (Connection, SecretService) {
    let conn = bus.connect().await;
    let ss = SecretService::start(&conn, store, Config::default())
        .await
        .unwrap();
    (conn, ss)
}

/// libsecret's `request_open_session_aes` + `response_open_session_aes`.
async fn open_dh(
    svc: &client::SecretServiceProxy<'_>,
) -> zbus::Result<(OwnedObjectPath, SessionKey)> {
    let ours = Keypair::generate().unwrap();
    let (output, path) = svc
        .open_session(ALGO_DH, &Variant::from(ours.public_key()))
        .await?;
    let server_public: Vec<u8> = output.try_into().expect("the reply is ay");
    assert!(!server_public.is_empty() && server_public.len() <= 128);
    assert_ne!(server_public[0], 0, "minimal big-endian, as gnome-keyring");
    Ok((path, ours.derive(&server_public).unwrap()))
}

fn encrypted(session: &OwnedObjectPath, key: &SessionKey, value: &[u8]) -> Secret {
    let (parameters, value) = key.encrypt(value).unwrap();
    Secret {
        session: session.clone(),
        parameters,
        value,
        content_type: "text/plain".into(),
    }
}

fn open(key: &SessionKey, s: &Secret) -> Vec<u8> {
    assert_eq!(s.parameters.len(), IV_BYTES);
    key.decrypt(&s.parameters, &s.value)
        .unwrap()
        .expose_secret()
        .to_vec()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dh_session_stores_and_reads_back() {
    let Some(bus) = PrivateBus::start() else {
        return;
    };
    let store = FakeStore::new(true);
    let (_server, ss) = start(&bus, store.clone()).await;
    let conn = bus.connect().await;
    let svc = client::service(&conn, BUS_NAME).await.unwrap();
    let (session, key) = open_dh(&svc).await.unwrap();
    assert_eq!(ss.session_stats(), SessionStats { plain: 0, dh: 1 });

    // CreateItem with an encrypted secret (libsecret's store path), approved by the prompt.
    let col = client::collection(&conn, BUS_NAME, op(DEFAULT_ALIAS_PATH))
        .await
        .unwrap();
    let props = HashMap::from([
        (
            "org.freedesktop.Secret.Item.Label",
            Variant::from("Synthetic DH item"),
        ),
        (
            "org.freedesktop.Secret.Item.Attributes",
            Variant::from(HashMap::from([("service", "synthetic-dh")])),
        ),
    ]);
    let sent = encrypted(&session, &key, b"synthetic-dh-value-1");
    assert_ne!(sent.value, b"synthetic-dh-value-1");
    let (_, prompt) = col.create_item(props.clone(), &sent, true).await.unwrap();
    let PromptOutcome::Completed(v) = client::run_prompt(&conn, BUS_NAME, &prompt, LONG)
        .await
        .unwrap()
    else {
        panic!("prompt did not complete");
    };
    let item = OwnedObjectPath::try_from(v).unwrap();
    // The vault got the plaintext, not the ciphertext.
    let id = store.metas()[0].id.clone();
    assert_eq!(store.secret_of(&id), b"synthetic-dh-value-1");

    // Read it back (after the read approval): encrypted under a fresh IV each time.
    let (_, prompt) = svc.unlock(&[item.as_ref()]).await.unwrap();
    assert!(matches!(
        client::run_prompt(&conn, BUS_NAME, &prompt, LONG)
            .await
            .unwrap(),
        PromptOutcome::Completed(_)
    ));
    let ip = client::item(&conn, BUS_NAME, item.clone()).await.unwrap();
    let got = ip.get_secret(&session.as_ref()).await.unwrap();
    assert_ne!(got.value, b"synthetic-dh-value-1");
    assert_eq!(got.content_type, "text/plain");
    assert_eq!(open(&key, &got), b"synthetic-dh-value-1");
    // The spec's `GetSecret` returns ONE out argument, a `(oayays)` struct. Clients that check the
    // reply type (GLib's `g_dbus_connection_call` with `((oayays))`, python secretstorage) refuse
    // four loose arguments (seen on the desktop 2026-11-17).
    let reply = conn
        .call_method(
            Some(BUS_NAME),
            item.as_ref(),
            Some("org.freedesktop.Secret.Item"),
            "GetSecret",
            &(session.as_ref(),),
        )
        .await
        .unwrap();
    // The SIGNATURE header field on the wire (length byte, then the string): one struct argument
    // is `(oayays)`; four loose arguments would be `oayays`. zbus's own `Signature` view shows
    // both the same way, so check the raw bytes.
    let raw_msg = reply.data().to_vec();
    let has = |needle: &[u8]| raw_msg.windows(needle.len()).any(|w| w == needle);
    assert!(
        has(b"\x08(oayays)\x00"),
        "GetSecret must reply with one (oayays) argument"
    );
    assert!(!has(b"\x06oayays\x00"));
    let (raw,): (Secret,) = reply.body().deserialize().unwrap();
    assert_eq!(open(&key, &raw), b"synthetic-dh-value-1");
    let all = svc
        .get_secrets(&[item.as_ref()], &session.as_ref())
        .await
        .unwrap();
    assert_eq!(open(&key, &all[&item]), b"synthetic-dh-value-1");
    assert_ne!(
        all[&item].parameters, got.parameters,
        "a fresh IV per value"
    );

    // SetSecret (this connection created the item) and CreateItem(replace) through DH.
    ip.set_secret(&encrypted(&session, &key, b"synthetic-dh-value-2"))
        .await
        .unwrap();
    assert_eq!(store.secret_of(&id), b"synthetic-dh-value-2");
    let (again, prompt) = col
        .create_item(
            props,
            &encrypted(&session, &key, b"synthetic-dh-value-3"),
            true,
        )
        .await
        .unwrap();
    assert_eq!((again, prompt.as_str()), (item.clone(), "/"));
    assert_eq!(
        open(&key, &ip.get_secret(&session.as_ref()).await.unwrap()),
        b"synthetic-dh-value-3"
    );

    // Malformed encrypted secrets are refused as InvalidArgs and change nothing.
    let mut bad_iv = encrypted(&session, &key, b"x");
    bad_iv.parameters.pop();
    let mut no_iv = encrypted(&session, &key, b"x");
    no_iv.parameters.clear();
    let mut short = encrypted(&session, &key, b"x");
    short.value.pop();
    // Bad padding: the first block of a 16-zero-byte value decrypts to a block ending in 0x00.
    let mut bad_pad = encrypted(&session, &key, &[0u8; 16]);
    bad_pad.value.truncate(16);
    for bad in [&bad_iv, &no_iv, &short, &bad_pad] {
        let err = ip.set_secret(bad).await.unwrap_err();
        assert!(error_name(&err).contains("InvalidArgs"), "{err:?}");
    }
    assert_eq!(store.secret_of(&id), b"synthetic-dh-value-3");

    // The session is this connection's only: another one gets NoSession.
    let other = bus.connect().await;
    let other_item = client::item(&other, BUS_NAME, item.clone()).await.unwrap();
    let err = other_item.get_secret(&session.as_ref()).await.unwrap_err();
    assert!(error_name(&err).contains("NoSession"), "{err:?}");

    // Close ends it (and wipes the key on the daemon side).
    zbus::Proxy::new(
        &conn,
        BUS_NAME,
        session.as_str(),
        "org.freedesktop.Secret.Session",
    )
    .await
    .unwrap()
    .call_method("Close", &())
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let err = ip.get_secret(&session.as_ref()).await.unwrap_err();
    assert!(error_name(&err).contains("NoSession"), "{err:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dh_bad_public_keys_are_refused() {
    let Some(bus) = PrivateBus::start() else {
        return;
    };
    let (_server, ss) = start(&bus, FakeStore::new(true)).await;
    let conn = bus.connect().await;
    let svc = client::service(&conn, BUS_NAME).await.unwrap();
    let p = hex_p();
    let mut p_minus_1 = p.clone();
    *p_minus_1.last_mut().unwrap() -= 1;
    for bad in [vec![], vec![0], vec![1], p_minus_1, p, vec![0xff; 129]] {
        let err = svc
            .open_session(ALGO_DH, &Variant::from(bad))
            .await
            .unwrap_err();
        assert!(error_name(&err).contains("InvalidArgs"), "{err:?}");
    }
    // Not a byte array.
    let err = svc
        .open_session(ALGO_DH, &Variant::from("abc"))
        .await
        .unwrap_err();
    assert!(error_name(&err).contains("InvalidArgs"), "{err:?}");
    assert_eq!(ss.session_stats(), SessionStats::default());
    // plain still works.
    client::open_plain_session(&svc).await.unwrap();
    assert_eq!(ss.session_stats(), SessionStats { plain: 1, dh: 0 });
}

fn hex_p() -> Vec<u8> {
    let h = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF";
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
        .collect()
}

/// gvfsd-smb's lookup (sync libsecret, NULL `GError`) through Python `ctypes`: it crashed with
/// SIGSEGV against the plain-only service; now it negotiates DH and finds the item.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn libsecret_sync_lookup_with_null_error_negotiates_dh() {
    if std::env::var("SECRET_TOOL").map_or(true, |p| p.is_empty()) {
        eprintln!("SECRET_TOOL not set (libsecret not available): skipping");
        return;
    }
    if std::process::Command::new("python3")
        .arg("--version")
        .output()
        .is_err()
    {
        eprintln!("python3 not available: skipping");
        return;
    }
    let Some(bus) = PrivateBus::start() else {
        return;
    };
    let store = FakeStore::new(true);
    store.insert(
        "Synthetic SMB password",
        attrs(&[("server", "192.0.2.10"), ("protocol", "smb")]),
        text("synthetic-smb-value"),
    );
    let (_server, ss) = start(&bus, store.clone()).await;
    let addr = bus.address.clone();
    let out = tokio::task::spawn_blocking(move || {
        std::process::Command::new("python3")
            .args(["-I", "-c", include_str!("ss_common/gvfs_lookup.py")])
            .args(["server", "192.0.2.10", "protocol", "smb"])
            .env("DBUS_SESSION_BUS_ADDRESS", addr)
            .env("EXPECTED", "synthetic-smb-value")
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    {
        use std::os::unix::process::ExitStatusExt;
        assert_ne!(
            out.status.signal(),
            Some(11),
            "libsecret crashed (SIGSEGV): {stderr}"
        );
    }
    assert!(out.status.success(), "{stdout}\n{stderr}");
    assert!(
        stdout.contains(&format!("algorithms: {ALGO_DH}")),
        "{stdout}"
    );
    assert!(stdout.contains("found: 1"), "{stdout}\n{stderr}");
    assert!(stdout.contains("match: yes"), "{stdout}");
    assert_eq!(ss.session_stats().plain, 0);
    assert!(ss.session_stats().dh >= 1);
}
