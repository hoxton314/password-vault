//! The extension e2e harness (`examples/ext-harness.rs`) in process: its TCP front answers, it
//! replaces a spoofed `X-Pvault-Peer`, an `Origin: chrome-extension://…` request is served normally,
//! and the server side of the extension's enrolment works (api.md §4.4, D38): a second device with
//! platform `extension` enrols with an assertion made at `chrome-extension://<id>` by a credential
//! loaded from `state.json` (what Playwright installs in the CDP virtual authenticator), while the
//! Linux origin is refused for it.

#[path = "support/authenticator.rs"]
mod authenticator;
#[path = "support/dev_server.rs"]
mod dev_server;
#[path = "support/ext_harness.rs"]
mod ext_harness;

use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;

use authenticator::Key;
use axum::body::Body;
use hyper_util::rt::TokioIo;
use p256::ecdsa::SigningKey;
use p256::pkcs8::DecodePrivateKey;
use pvault_core::client::{
    Method, Platform, Request, Response, Setup, SoftwareSigner, Transport, TransportError,
};
use pvault_core::encoding::{DeviceId, decode_b64url};
use pvault_core::kdf::derive_auth_key_and_kek;
use pvault_core::rng::OsRng;
use pvault_core::secret::SecretString;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const EXT_ID: &str = "abcdefghijklmnopabcdefghijklmnop";

/// The core client's transport over the harness's plain-HTTP front (what the extension does).
struct Tcp(SocketAddr);

impl Transport for Tcp {
    async fn send(&self, mut req: Request) -> Result<Response, TransportError> {
        let method = match req.method {
            Method::Get => http::Method::GET,
            Method::Post => http::Method::POST,
            Method::Put => http::Method::PUT,
            Method::Delete => http::Method::DELETE,
            Method::Patch => http::Method::PATCH,
        };
        let mut b = http::Request::builder()
            .method(method)
            .uri(req.path.clone())
            .header("host", self.0.to_string())
            .header("origin", format!("chrome-extension://{EXT_ID}"));
        for (k, v) in &req.headers {
            b = b.header(k, v);
        }
        let body = req.body.take().map(Body::from).unwrap_or_else(Body::empty);
        let up = b
            .body(body)
            .map_err(|e| TransportError::Io(e.to_string()))?;
        let stream = tokio::net::TcpStream::connect(self.0)
            .await
            .map_err(|e| TransportError::Connect(e.to_string()))?;
        let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|e| TransportError::Connect(e.to_string()))?;
        tokio::spawn(conn);
        let resp = tx
            .send_request(up)
            .await
            .map_err(|e| TransportError::Io(e.to_string()))?;
        let status = resp.status().as_u16();
        let headers = resp
            .headers()
            .iter()
            .filter_map(|(k, v)| Some((k.as_str().to_owned(), v.to_str().ok()?.to_owned())))
            .collect();
        let body = axum::body::to_bytes(Body::new(resp.into_body()), 64 << 20)
            .await
            .map_err(|e| TransportError::Io(e.to_string()))?
            .to_vec();
        Ok(Response {
            status,
            headers,
            body,
        })
    }
}

/// A raw HTTP/1.1 exchange (so nothing but these bytes reaches the front).
async fn raw(port: u16, request: &str) -> String {
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    s.write_all(request.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    String::from_utf8_lossy(&out).into_owned()
}

fn mode(p: &std::path::Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn harness_front_and_extension_enrolment() {
    let tmp = tempfile::tempdir().unwrap();
    let seed_path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/examples/ext-harness-seed.example.json"
    );
    let seed = ext_harness::read_seed(std::path::Path::new(seed_path)).unwrap();
    let n_seed = seed
        .iter()
        .filter(|s| matches!(s, ext_harness::SeedEntry::Login(_)))
        .count();
    let out = tmp.path().join("state.json");
    let h = ext_harness::start(ext_harness::Options {
        dir: tmp.path().join("h"),
        port: 0,
        extension_id: EXT_ID.into(),
        seed,
        out: out.clone(),
    })
    .await
    .unwrap();

    // state.json and the MP file: private, with what Playwright needs.
    assert_eq!(mode(&out), 0o600);
    let state: serde_json::Value = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
    assert_eq!(
        state["api_base"].as_str().unwrap(),
        format!("http://127.0.0.1:{}", h.port)
    );
    let mp_file = std::path::PathBuf::from(state["mp_file"].as_str().unwrap());
    assert_eq!(mode(&mp_file), 0o600);
    let mp = SecretString::from_str_copy(std::fs::read_to_string(&mp_file).unwrap().trim_end());
    assert_eq!(mp.expose_secret().split(' ').count(), 7, "7 EFF words");
    let creds = state["credentials"].as_array().unwrap();
    assert_eq!(creds.len(), 2, "D18: two keys");
    for c in creds {
        assert_eq!(c["rp_id"], pvault_core::client::RP_ID);
        assert_eq!(c["sign_count"], 0);
        assert_eq!(
            decode_b64url(c["user_handle"].as_str().unwrap())
                .unwrap()
                .len(),
            16
        );
    }

    // GET /v1/meta over TCP, with a spoofed peer header (dropped: two values would be refused)
    // and an extension Origin (no CORS/CSRF refusal on a GET).
    let r = raw(
        h.port,
        &format!(
            "GET /v1/meta HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: chrome-extension://{EXT_ID}\r\n\
             X-Pvault-Peer: 100.100.9.9\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    assert!(!r.to_ascii_lowercase().contains("access-control-"), "{r}");
    // A non-GET without `Pvault-Csrf: 1` is refused whatever the origin (api.md §1.5).
    let r = raw(
        h.port,
        "POST /v1/prelogin HTTP/1.1\r\nHost: 127.0.0.1\r\nPvault-Client: extension/0.1.0\r\n\
         Content-Length: 2\r\n\
         Content-Type: application/json\r\nConnection: close\r\n\r\n{}",
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 403"), "{r}");

    // The extension enrols through the front: MP + one YubiKey assertion at its own origin.
    let addr: SocketAddr = format!("127.0.0.1:{}", h.port).parse().unwrap();
    let setup = |name: &str| {
        Setup::new(
            Tcp(addr),
            SoftwareSigner::generate(&mut OsRng).unwrap(),
            ext_harness::client_config("extension/0.1.0"),
            DeviceId::random(&mut OsRng).unwrap(),
            Platform::Extension,
            name,
        )
    };
    let c0 = &creds[0];
    let mut key = Key {
        cred_id: decode_b64url(c0["credential_id"].as_str().unwrap()).unwrap(),
        sk: SigningKey::from_pkcs8_der(&b64_std_decode(c0["private_key_pkcs8"].as_str().unwrap()))
            .unwrap(),
        counter: u32::try_from(c0["sign_count"].as_u64().unwrap()).unwrap(),
    };
    let origin = format!("chrome-extension://{EXT_ID}");

    // The Linux origin is not the extension's (D38).
    let s = setup("Edge (wrong origin)");
    let pre = s.prelogin(&h.username).await.unwrap();
    let (ak, kek) = derive_auth_key_and_kek(&mp, &pre.params).unwrap();
    let e = s
        .enrol_begin(&h.username, &pre.params, ak, kek)
        .await
        .unwrap();
    let cred = key.assert(&e.ceremony.options, authenticator::LINUX_ORIGIN);
    let err = s.enrol_finish(e, &cred).await.err().unwrap();
    assert!(format!("{err:?}").contains("wrong_origin"), "{err:?}");

    let s = setup("Edge");
    let pre = s.prelogin(&h.username).await.unwrap();
    let (ak, kek) = derive_auth_key_and_kek(&mp, &pre.params).unwrap();
    let e = s
        .enrol_begin(&h.username, &pre.params, ak, kek)
        .await
        .unwrap();
    let cred = key.assert(&e.ceremony.options, &origin);
    let mut c = s.enrol_finish(e, &cred).await.unwrap();
    c.sync().await.unwrap();
    let vault =
        pvault_core::encoding::VaultId::from_b64url(state["vault_id"].as_str().unwrap()).unwrap();
    let logins = c
        .overviews(&vault)
        .unwrap()
        .into_iter()
        .filter(|(_, o)| matches!(o.body, pvault_core::model::OverviewBody::Login(_)))
        .count();
    assert_eq!(logins, n_seed, "every seeded login synced to the extension");
    c.lock().await;

    h.stop().await;
    assert!(
        out.exists() && mp_file.exists(),
        "the harness removes nothing"
    );
}

fn b64_std_decode(s: &str) -> Vec<u8> {
    // Standard → url alphabet, unpadded, then the core's decoder.
    let u: String = s
        .trim_end_matches('=')
        .chars()
        .map(|c| match c {
            '+' => '-',
            '/' => '_',
            c => c,
        })
        .collect();
    decode_b64url(&u).unwrap()
}

#[test]
fn b64_std_matches_known_vectors() {
    for (i, o) in [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("\u{ff}\u{fe}", "w7/Dvg=="),
    ] {
        assert_eq!(ext_harness::b64_std(i.as_bytes()), o);
        assert_eq!(b64_std_decode(o), i.as_bytes());
    }
}
