//! The `/ceremony` page e2e harness (`web/ceremony/e2e/`): a dev server that serves the built page
//! (`[outbound] static_dir`), the plain HTTP front of the extension harness (plays Caddy, sets
//! `X-Pvault-Peer`), a synthetic account signed up as a `linux` device with two synthetic YubiKeys,
//! and a new `android` device whose enrolment is started with `enrol/begin`. The browser answers the
//! ceremony on the page; the harness then finishes with `enrol_finish_handoff`, exactly as the
//! Android app does (api.md §4.4, §4.5). **Test only**: fake gate, synthetic secrets.

#![allow(dead_code)] // each includer uses a different part

use std::path::PathBuf;
use std::sync::Arc;

use axum::Router;
use pvault_core::client::{Client, Enrolment, Platform, Setup, SoftwareSigner};
use pvault_core::device::StepUpPurpose;
use pvault_core::encoding::{DeviceId, encode_b64url};
use pvault_core::generator::{PassphraseOptions, generate_passphrase};
use pvault_core::kdf::derive_auth_key_and_kek;
use pvault_core::rng::{OsRng, SecureRng};
use pvault_core::secret::SecretString;
use pvault_native::transport::{TransportOptions, UnixTransport};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::authenticator::{self, Key, LINUX_ORIGIN, RP_ID};
use super::dev_server::{DEV_PEER, DevServer};
use super::ext_harness::{b64_std, client_config, proxy, write_private};

/// The synthetic account.
pub const USERNAME: &str = "ceremony-owner";
/// The device being enrolled through the page.
pub const ANDROID_NAME: &str = "Pixel e2e";

type Dev = Client<UnixTransport, SoftwareSigner>;
type DevSetup = Setup<UnixTransport, SoftwareSigner>;

/// What to start.
pub struct Options {
    /// Private working dir (database, sockets).
    pub dir: PathBuf,
    /// TCP port on 127.0.0.1 (0 = any free one).
    pub port: u16,
    /// The built page (`web/ceremony/dist`).
    pub static_dir: PathBuf,
    /// Where `state.json` goes.
    pub out: PathBuf,
}

/// A running harness: the server, the front, the half-enrolled Android device.
pub struct Harness {
    /// The bound TCP port.
    pub port: u16,
    /// `state.json`.
    pub state_path: PathBuf,
    server: Option<DevServer>,
    proxy_stop: Option<tokio::sync::oneshot::Sender<()>>,
    proxy: Option<tokio::task::JoinHandle<std::io::Result<()>>>,
    setup: Option<DevSetup>,
    enrolment: Option<Enrolment>,
    client: Option<Dev>,
    /// The last ceremony this harness started (enrolment, step-up or key add).
    current: Option<pvault_core::client::Ceremony>,
}

fn ceremony_json(c: &pvault_core::client::Ceremony) -> Value {
    json!({ "ceremony_id": c.ceremony_id, "kind": c.kind, "handoff_url": c.handoff_url })
}

/// Starts everything and writes `state.json` (0600). The TCP front is listening when this returns.
pub async fn start(opts: Options) -> Result<Harness, String> {
    std::fs::create_dir_all(&opts.dir).map_err(|e| format!("{}: {e}", opts.dir.display()))?;
    let static_dir = opts
        .static_dir
        .canonicalize()
        .map_err(|e| format!("{}: {e}", opts.static_dir.display()))?;

    authenticator::trust_ca();
    let raw = Zeroizing::new(OsRng.array::<32>().map_err(|e| format!("rng: {e:?}"))?);
    let token = SecretString::from_str_copy(&encode_b64url(raw.as_ref()));
    let hash: [u8; 32] = Sha256::digest(raw.as_ref()).into();
    let server = DevServer::start_full(
        &opts.dir.join("server"),
        Some(hash),
        Arc::new(pvault_server::clock::SystemClock),
        None,
        Some(&static_dir),
    )
    .await;
    let transport = || UnixTransport::new(&server.socket, DEV_PEER, TransportOptions::default());
    let rng_err = |e| format!("rng: {e:?}");

    // The account, from a Linux device (raw-CTAP origin label), with two synthetic YubiKeys.
    let mp = generate_passphrase(&mut OsRng, &PassphraseOptions::default())
        .map_err(|e| format!("passphrase: {e:?}"))?
        .secret;
    let linux = Setup::new(
        transport(),
        SoftwareSigner::generate(&mut OsRng).map_err(|e| format!("signer: {e:?}"))?,
        client_config("linux/0.0.0"),
        DeviceId::random(&mut OsRng).map_err(rng_err)?,
        Platform::Linux,
        "ceremony-harness",
    );
    let mut flow = linux
        .signup_begin(&token, USERNAME)
        .await
        .map_err(|e| format!("signup begin: {e}"))?;
    let keys = vec![Key::new(), Key::new()];
    for k in &keys {
        let options = flow
            .ceremony
            .as_ref()
            .ok_or("sign-up expired")?
            .options
            .clone();
        linux
            .signup_register(&mut flow, &k.register(&options, LINUX_ORIGIN))
            .await
            .map_err(|e| format!("signup register: {e}"))?;
    }
    let account_id = flow.account_id();
    let record = flow
        .new_kdf_record()
        .map_err(|e| format!("kdf record: {e}"))?;
    let derive = |record: pvault_core::kdf::CheckedKdfParams| {
        let mp = mp.clone_secret();
        async move {
            tokio::task::spawn_blocking(move || derive_auth_key_and_kek(&mp, &record))
                .await
                .map_err(|e| format!("kdf: {e}"))?
                .map_err(|e| format!("kdf: {e:?}"))
        }
    };
    let (ak, kek) = derive(record.clone()).await?;
    let material = linux
        .signup_material(&flow, &record, &kek)
        .map_err(|e| format!("signup material: {e}"))?;
    let kit = material.printed_kit();
    let (mut first, _vault) = linux
        .signup_finish(
            flow,
            material,
            kit.expose_secret(),
            ak,
            kek,
            "Personal",
            &["YubiKey A", "YubiKey B"],
        )
        .await
        .map_err(|e| format!("signup finish: {e}"))?;
    drop(kit);
    first.lock().await;

    // The new Android device: prelogin, Argon2id, `enrol/begin` (api.md §4.4).
    let android = Setup::new(
        transport(),
        SoftwareSigner::generate(&mut OsRng).map_err(|e| format!("signer: {e:?}"))?,
        client_config("android/0.0.0"),
        DeviceId::random(&mut OsRng).map_err(rng_err)?,
        Platform::Android,
        ANDROID_NAME,
    );
    let pre = android
        .prelogin(USERNAME)
        .await
        .map_err(|e| format!("prelogin: {e}"))?;
    let (ak, kek) = derive(pre.params.clone()).await?;
    let enrolment = android
        .enrol_begin(USERNAME, &pre.params, ak, kek)
        .await
        .map_err(|e| format!("enrol begin: {e}"))?;

    // The TCP front (loopback only).
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", opts.port))
        .await
        .map_err(|e| format!("bind 127.0.0.1:{}: {e}", opts.port))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("local addr: {e}"))?
        .port();
    let app = Router::new()
        .fallback(proxy)
        .with_state(Arc::new(server.socket.clone()));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let proxy_task = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = rx.await;
            })
            .await
    });

    let state = json!({
        "api_base": format!("http://127.0.0.1:{port}"),
        "enrol": ceremony_json(&enrolment.ceremony),
        "device_name": ANDROID_NAME,
        "fingerprint": enrolment.fingerprint,
        "credentials": keys.iter().map(|k| json!({
            "credential_id": k.id_b64(),
            "private_key_pkcs8": b64_std(&Zeroizing::new(k.pkcs8_der())),
            "user_handle": encode_b64url(account_id.as_bytes()),
            "rp_id": RP_ID,
            "sign_count": k.counter,
        })).collect::<Vec<_>>(),
    });
    let text = Zeroizing::new(serde_json::to_vec_pretty(&state).map_err(|e| e.to_string())?);
    let _ = std::fs::remove_file(&opts.out);
    write_private(&opts.out, &text)?;

    Ok(Harness {
        port,
        state_path: opts.out,
        server: Some(server),
        proxy_stop: Some(tx),
        proxy: Some(proxy_task),
        current: Some(enrolment.ceremony.clone()),
        setup: Some(android),
        enrolment: Some(enrolment),
        client: None,
    })
}

impl Harness {
    /// One command of the e2e test's line protocol; the answer is one JSON line (no secrets).
    ///
    /// - `status`: `GET /v1/ceremonies/{id}` of the current ceremony, as the app sees it.
    /// - `finish`: `enrol_finish_handoff` (the Android app's finish after the page answered).
    /// - `stepup <purpose>`: a step-up ceremony for the enrolled device (purposes without a target).
    /// - `key_add`: `security-keys/begin` (needs a satisfied `key_add` step-up).
    pub async fn command(&mut self, line: &str) -> Value {
        match self.run(line.trim()).await {
            Ok(v) => json!({ "ok": true, "result": v }),
            Err(e) => json!({ "ok": false, "error": e }),
        }
    }

    async fn run(&mut self, line: &str) -> Result<Value, String> {
        let (cmd, arg) = line.split_once(' ').unwrap_or((line, ""));
        match cmd {
            "status" => {
                let c = self.current.as_ref().ok_or("no ceremony")?;
                let st = match (&self.client, &self.setup) {
                    (Some(cl), _) => cl.ceremony_status(c).await,
                    (None, Some(s)) => s.ceremony_status(c).await,
                    (None, None) => return Err("no device".into()),
                }
                .map_err(|e| e.to_string())?;
                Ok(json!({
                    "kind": st.kind,
                    "satisfied": st.satisfied,
                    "fingerprint": st.fingerprint,
                    "device_name": st.device_name,
                    "registered": st.registered.map(|r| json!({
                        "credential_fingerprint": r.credential_fingerprint,
                    })),
                }))
            }
            "finish" => {
                let setup = self.setup.take().ok_or("already finished")?;
                let enrolment = self.enrolment.take().ok_or("already finished")?;
                let client = setup
                    .enrol_finish_handoff(enrolment)
                    .await
                    .map_err(|e| e.to_string())?;
                self.client = Some(client);
                Ok(json!({ "enrolled": true }))
            }
            "stepup" => {
                let purpose = StepUpPurpose::from_name(arg).ok_or("unknown purpose")?;
                let client = self.client.as_mut().ok_or("not enrolled")?;
                let c = client
                    .begin_stepup(purpose, None)
                    .await
                    .map_err(|e| e.to_string())?;
                let v = ceremony_json(&c);
                self.current = Some(c);
                Ok(v)
            }
            "key_add" => {
                let client = self.client.as_mut().ok_or("not enrolled")?;
                let c = client.begin_key_add().await.map_err(|e| e.to_string())?;
                let v = ceremony_json(&c);
                self.current = Some(c);
                Ok(v)
            }
            _ => Err("unknown command".into()),
        }
    }

    /// Stops the front, then the server. Leaves every file in place (the caller owns the dir).
    pub async fn stop(mut self) {
        if let Some(tx) = self.proxy_stop.take() {
            let _ = tx.send(());
        }
        if let Some(t) = self.proxy.take() {
            let _ = t.await;
        }
        drop(self.client.take());
        if let Some(s) = self.server.take() {
            s.stop().await;
        }
    }
}
