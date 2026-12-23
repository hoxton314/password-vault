//! The ssh-agent against the real OpenSSH tools (`ssh-add`, `ssh-keygen -Y sign/verify`) and raw
//! protocol frames, with a fake key source holding synthetic keys made by `ssh-keygen` here.
//! Skipped (with a note) when the OpenSSH tools are missing.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pvault_core::encoding::{ItemId, VaultId};
use pvault_core::model::{AgentPolicy, ConfirmMode, Extra, SshKeyDetails, SshKeyOverview};
use pvault_core::secret::{SecretBytes, SecretString};
use pvault_daemon::ssh_agent::{
    Agent, AgentConfig, AgentSocket, ApprovalRequest, Approver, Decision, LockState, Purpose,
    SourceError, SshKeyId, SshKeyInfo, SshKeySource,
};
use signature::{Signer, Verifier};
use ssh_key::{PrivateKey, PublicKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::watch;

// --- fakes --------------------------------------------------------------------------------------

struct StoredKey {
    info: SshKeyInfo,
    private: Vec<u8>,
    passphrase: Option<String>,
}

struct SourceState {
    lock: watch::Sender<LockState>,
    keys: Mutex<Vec<StoredKey>>,
    private_reads: AtomicUsize,
    /// Short names of clients that started waiting for the unlock (the daemon's nudge).
    waiting: Mutex<Vec<String>>,
    /// What the owner was told: the key's title, if one is named, and why.
    refused: Mutex<Vec<(Option<String>, &'static str)>>,
}

#[derive(Clone)]
struct FakeSource(Arc<SourceState>);

impl SshKeySource for FakeSource {
    fn lock_state(&self) -> watch::Receiver<LockState> {
        self.0.lock.subscribe()
    }

    async fn list_keys(&self) -> Result<Vec<SshKeyInfo>, SourceError> {
        if self.0.lock.borrow().is_none() {
            return Err(SourceError::Locked);
        }
        Ok(self
            .0
            .keys
            .lock()
            .unwrap()
            .iter()
            .map(|k| k.info.clone())
            .collect())
    }

    fn caller_waiting(&self, client: &pvault_daemon::ssh_agent::ClientInfo, _wants: &str) {
        self.0
            .waiting
            .lock()
            .unwrap()
            .push(pvault_daemon::nudge::ssh_app(client));
    }

    fn refused(
        &self,
        _client: &pvault_daemon::ssh_agent::ClientInfo,
        key: Option<&str>,
        why: &'static str,
    ) {
        (self.0.refused.lock().unwrap()).push((key.map(str::to_owned), why));
    }

    async fn private_key(&self, id: &SshKeyId) -> Result<SshKeyDetails, SourceError> {
        if self.0.lock.borrow().is_none() {
            return Err(SourceError::Locked);
        }
        self.0.private_reads.fetch_add(1, Ordering::SeqCst);
        let keys = self.0.keys.lock().unwrap();
        let k = keys
            .iter()
            .find(|k| k.info.id == *id)
            .ok_or(SourceError::NotFound)?;
        Ok(SshKeyDetails {
            private_key: SecretBytes::from_slice(&k.private),
            passphrase: k.passphrase.as_deref().map(SecretString::from_str_copy),
        })
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Approve,
    Deny,
    Hang,
}

struct ApproverState {
    mode: Mutex<Mode>,
    seen: Mutex<Vec<ApprovalRequest>>,
}

#[derive(Clone)]
struct FakeApprover(Arc<ApproverState>);

impl Approver for FakeApprover {
    async fn approve(&self, request: ApprovalRequest) -> Decision {
        let mode = *self.0.mode.lock().unwrap();
        self.0.seen.lock().unwrap().push(request);
        match mode {
            Mode::Approve => Decision::Approve,
            Mode::Deny => Decision::Deny,
            Mode::Hang => {
                tokio::time::sleep(Duration::from_secs(3600)).await;
                Decision::Approve
            }
        }
    }
}

// --- helpers ------------------------------------------------------------------------------------

fn have_openssh() -> bool {
    let ok = ["ssh-keygen", "ssh-add"].iter().all(|t| {
        Command::new(t)
            .arg("-?")
            .output()
            .map(|_| true)
            .unwrap_or(false)
    });
    if !ok {
        eprintln!("NOTE: OpenSSH tools missing; ssh-agent interop tests skipped");
    }
    ok
}

/// A synthetic key from ssh-keygen: (private file bytes, public line, path of the .pub file).
fn keygen(dir: &Path, name: &str, args: &[&str], passphrase: &str) -> (Vec<u8>, String, PathBuf) {
    let path = dir.join(name);
    let st = Command::new("ssh-keygen")
        .args(["-q", "-C", name, "-N", passphrase, "-f"])
        .arg(&path)
        .args(args)
        .status()
        .unwrap();
    assert!(st.success());
    let pubp = dir.join(format!("{name}.pub"));
    let private = std::fs::read(&path).unwrap();
    // Only the agent may sign: ssh-keygen -Y sign would fall back to a private file next to .pub.
    std::fs::remove_file(&path).unwrap();
    (
        private,
        std::fs::read_to_string(&pubp).unwrap().trim().to_string(),
        pubp,
    )
}

struct Harness {
    _dir: tempfile::TempDir,
    dir: PathBuf,
    sock: PathBuf,
    source: Arc<SourceState>,
    approver: Arc<ApproverState>,
    agent: Arc<Agent<FakeSource, FakeApprover>>,
    _shutdown: tokio::sync::oneshot::Sender<()>,
}

impl Harness {
    fn add_key(
        &self,
        n: u8,
        name: &str,
        args: &[&str],
        passphrase: Option<&str>,
        policy: AgentPolicy,
    ) -> (String, PathBuf) {
        let (private, public, pubp) = keygen(&self.dir, name, args, passphrase.unwrap_or(""));
        self.source.keys.lock().unwrap().push(StoredKey {
            info: SshKeyInfo {
                id: id(n),
                name: format!("Key {name}"),
                overview: SshKeyOverview {
                    key_type: public.split_whitespace().next().unwrap().into(),
                    public_key: public.clone(),
                    fingerprint: String::new(),
                    comment: Some(name.into()),
                    agent: policy,
                },
            },
            private,
            passphrase: passphrase.map(str::to_string),
        });
        (public, pubp)
    }

    fn set_mode(&self, m: Mode) {
        *self.approver.mode.lock().unwrap() = m;
    }

    fn seen(&self) -> Vec<ApprovalRequest> {
        self.approver.seen.lock().unwrap().clone()
    }

    fn lock(&self) {
        self.source.lock.send_replace(None);
    }

    fn unlock(&self, epoch: u64) {
        self.source.lock.send_replace(Some(epoch));
    }

    /// Runs an OpenSSH tool with SSH_AUTH_SOCK on our socket.
    async fn run(
        &self,
        prog: &str,
        args: Vec<String>,
        stdin: Option<PathBuf>,
    ) -> std::process::Output {
        let sock = self.sock.clone();
        let prog = prog.to_string();
        tokio::task::spawn_blocking(move || {
            let mut c = Command::new(prog);
            c.args(args).env("SSH_AUTH_SOCK", sock);
            if let Some(f) = stdin {
                c.stdin(std::fs::File::open(f).unwrap());
            }
            c.output().unwrap()
        })
        .await
        .unwrap()
    }

    /// `ssh-keygen -Y sign` of a fresh file with the key `pubp`; returns (ok, file, sig path).
    async fn sshsig(&self, pubp: &Path, namespace: &str) -> (bool, PathBuf) {
        let file = self.dir.join(format!("msg-{}", rand_suffix()));
        std::fs::write(&file, b"synthetic message to sign\n").unwrap();
        let out = self
            .run(
                "ssh-keygen",
                vec![
                    "-Y".into(),
                    "sign".into(),
                    "-n".into(),
                    namespace.into(),
                    "-f".into(),
                    pubp.display().to_string(),
                    file.display().to_string(),
                ],
                None,
            )
            .await;
        (out.status.success(), file)
    }
}

fn rand_suffix() -> u64 {
    static N: AtomicUsize = AtomicUsize::new(0);
    N.fetch_add(1, Ordering::SeqCst) as u64
}

fn id(n: u8) -> SshKeyId {
    SshKeyId {
        vault: VaultId::from_bytes([1; 16]),
        item: ItemId::from_bytes([n; 16]),
    }
}

fn policy(confirm: ConfirmMode, allow_forwarded: bool) -> AgentPolicy {
    AgentPolicy {
        expose: true,
        confirm,
        allow_forwarded,
        extra: Extra::default(),
    }
}

async fn harness(config: impl FnOnce(&mut AgentConfig), locked: bool) -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_path_buf();
    let (lock, _) = watch::channel(if locked { None } else { Some(1) });
    let source = Arc::new(SourceState {
        lock,
        keys: Mutex::new(Vec::new()),
        private_reads: AtomicUsize::new(0),
        waiting: Mutex::new(Vec::new()),
        refused: Mutex::new(Vec::new()),
    });
    let approver = Arc::new(ApproverState {
        mode: Mutex::new(Mode::Approve),
        seen: Mutex::new(Vec::new()),
    });
    let mut cfg = AgentConfig {
        unlock_wait: Duration::from_secs(10),
        approval_timeout: Duration::from_secs(10),
        known_hosts: vec![path.join("known_hosts")],
        ..AgentConfig::default()
    };
    config(&mut cfg);
    let agent = Agent::new(
        FakeSource(source.clone()),
        FakeApprover(approver.clone()),
        cfg,
    );
    tokio::spawn(agent.clone().watch_locks());
    let sock = path.join("ssh-agent.sock");
    let mut socket = AgentSocket::bind_at(&sock).unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let a = agent.clone();
    tokio::spawn(async move {
        socket
            .serve(a, async {
                let _ = rx.await;
            })
            .await
            .unwrap();
    });
    Harness {
        dir: path,
        _dir: dir,
        sock,
        source,
        approver,
        agent,
        _shutdown: tx,
    }
}

fn verify_sshsig(h: &Harness, public: &str, file: &Path, namespace: &str) -> bool {
    let allowed = h.dir.join(format!("allowed-{}", rand_suffix()));
    std::fs::write(&allowed, format!("tester {public}\n")).unwrap();
    Command::new("ssh-keygen")
        .args(["-Y", "verify", "-I", "tester", "-n", namespace, "-f"])
        .arg(&allowed)
        .arg("-s")
        .arg(format!("{}.sig", file.display()))
        .stdin(std::fs::File::open(file).unwrap())
        .output()
        .unwrap()
        .status
        .success()
}

// --- raw protocol client ------------------------------------------------------------------------

fn s(b: &[u8]) -> Vec<u8> {
    let mut v = (b.len() as u32).to_be_bytes().to_vec();
    v.extend_from_slice(b);
    v
}

async fn call(c: &mut UnixStream, msg: &[u8]) -> Vec<u8> {
    let mut f = (msg.len() as u32).to_be_bytes().to_vec();
    f.extend_from_slice(msg);
    c.write_all(&f).await.unwrap();
    let mut len = [0; 4];
    c.read_exact(&mut len).await.unwrap();
    let mut r = vec![0; u32::from_be_bytes(len) as usize];
    c.read_exact(&mut r).await.unwrap();
    r
}

/// Expects the agent to close the connection.
async fn expect_closed(c: &mut UnixStream) {
    let mut b = [0; 1];
    let n = tokio::time::timeout(Duration::from_secs(5), c.read(&mut b))
        .await
        .unwrap()
        .unwrap_or(0);
    assert_eq!(n, 0, "connection should be closed");
}

fn blob(public_line: &str) -> Vec<u8> {
    PublicKey::from_openssh(public_line)
        .unwrap()
        .to_bytes()
        .unwrap()
}

fn session_bind(host: &PrivateKey, sid: &[u8], fwd: bool) -> Vec<u8> {
    let sig: ssh_key::Signature = host.try_sign(sid).unwrap();
    let mut m = vec![27];
    m.extend(s(b"session-bind@openssh.com"));
    m.extend(s(&host.public_key().to_bytes().unwrap()));
    m.extend(s(sid));
    m.extend(s(&ssh_key::encoding::Encode::encode_vec(&sig).unwrap()));
    m.push(u8::from(fwd));
    m
}

fn userauth(sid: &[u8], user: &str, key_blob: &[u8], alg: &str) -> Vec<u8> {
    let mut d = s(sid);
    d.push(50);
    d.extend(s(user.as_bytes()));
    d.extend(s(b"ssh-connection"));
    d.extend(s(b"publickey"));
    d.push(1);
    d.extend(s(alg.as_bytes()));
    d.extend(s(key_blob));
    d
}

fn sign_req(key_blob: &[u8], data: &[u8]) -> Vec<u8> {
    sign_req_flags(key_blob, data, 0)
}

fn sign_req_flags(key_blob: &[u8], data: &[u8], flags: u32) -> Vec<u8> {
    let mut m = vec![13];
    m.extend(s(key_blob));
    m.extend(s(data));
    m.extend(flags.to_be_bytes());
    m
}

fn sshsig_data(ns: &str) -> Vec<u8> {
    let mut d = b"SSHSIG".to_vec();
    d.extend(s(ns.as_bytes()));
    d.extend(s(b""));
    d.extend(s(b"sha512"));
    d.extend(s(&[7; 64]));
    d
}

fn verify_response(resp: &[u8], public_line: &str, data: &[u8]) {
    assert_eq!(resp[0], 14, "SIGN_RESPONSE");
    let n = u32::from_be_bytes(resp[1..5].try_into().unwrap()) as usize;
    let sig = ssh_key::Signature::try_from(&resp[5..5 + n]).unwrap();
    let pk = PublicKey::from_openssh(public_line).unwrap();
    Verifier::verify(&pk, data, &sig).unwrap();
}

// --- tests --------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn lists_and_signs_with_real_openssh() {
    if !have_openssh() {
        return;
    }
    let h = harness(|_| {}, false).await;
    let each = policy(ConfirmMode::EachUse, false);
    let (ed, ed_pub) = h.add_key(1, "ed", &["-t", "ed25519"], None, each.clone());
    let (ec, ec_pub) = h.add_key(2, "ec", &["-t", "ecdsa", "-b", "256"], None, each.clone());
    let (enc, enc_pub) = h.add_key(
        3,
        "enc",
        &["-t", "ed25519"],
        Some("synthetic-test-passphrase"),
        each.clone(),
    );
    let (rsa, rsa_pub) = h.add_key(4, "rsa", &["-t", "rsa", "-b", "2048"], None, each.clone());
    let (short, _) = h.add_key(6, "short", &["-t", "rsa", "-b", "1024"], None, each.clone());
    let mut hidden_p = each.clone();
    hidden_p.expose = false;
    let (hidden, _) = h.add_key(5, "hidden", &["-t", "ed25519"], None, hidden_p);

    let out = h.run("ssh-add", vec!["-L".into()], None).await;
    assert!(out.status.success());
    let listed = String::from_utf8(out.stdout).unwrap();
    for (k, want) in [
        (&ed, true),
        (&ec, true),
        (&enc, true),
        (&rsa, true),
        (&short, false),
        (&hidden, false),
    ] {
        let b64 = k.split_whitespace().nth(1).unwrap();
        assert_eq!(listed.contains(b64), want, "listing of {k}");
    }

    for (public, pubp) in [
        (&ed, &ed_pub),
        (&ec, &ec_pub),
        (&enc, &enc_pub),
        (&rsa, &rsa_pub),
    ] {
        let (ok, file) = h.sshsig(pubp, "git").await;
        assert!(ok, "ssh-keygen -Y sign");
        assert!(verify_sshsig(&h, public, &file, "git"));
    }
    let seen = h.seen();
    assert_eq!(seen.len(), 4, "one approval per signature");
    for r in &seen {
        assert_eq!(
            r.purpose,
            Purpose::Signature {
                namespace: "git".into()
            }
        );
        assert!(!r.once_per_unlock && !r.forwarded);
        assert!(r.fingerprint.starts_with("SHA256:"));
        assert!(
            r.client
                .exe
                .as_deref()
                .unwrap_or("")
                .ends_with("ssh-keygen"),
            "requesting process shown"
        );
        let pk = format!("{:?}", r.prompt_kind());
        assert!(pk.contains("namespace \\\"git\\\""), "{pk}");
    }
    assert_eq!(h.agent.cached_keys(), 0, "each-use keys are not kept");
    assert_eq!(h.source.private_reads.load(Ordering::SeqCst), 4);
    // The key that can't be used is named once, however often the keys are listed.
    assert_eq!(
        *h.source.refused.lock().unwrap(),
        [(
            Some("Key short".to_owned()),
            "this kind of key isn't supported"
        )]
    );
}

#[test]
fn which_keys_are_served() {
    use pvault_daemon::ssh_agent::served;
    if !have_openssh() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    for (name, args, want) in [
        ("ed", &["-t", "ed25519"][..], true),
        ("ec", &["-t", "ecdsa", "-b", "384"], true),
        ("rsa", &["-t", "rsa", "-b", "2048"], true),
        ("short", &["-t", "rsa", "-b", "1024"], false),
    ] {
        let (_, line, _) = keygen(dir.path(), name, args, "");
        assert_eq!(served(&line), want, "{name}");
    }
    assert!(!served("ssh-rsa not-a-key"));
}

/// RSA signs with the SHA-2 hash the client asked for, and never with SHA-1.
#[tokio::test(flavor = "multi_thread")]
async fn rsa_signs_with_sha2_only() {
    if !have_openssh() {
        return;
    }
    let h = harness(|_| {}, false).await;
    let (public, _) = h.add_key(
        1,
        "rsa",
        &["-t", "rsa", "-b", "2048"],
        None,
        policy(ConfirmMode::EachUse, false),
    );
    let (host_priv, _, _) = keygen(&h.dir, "hostkey", &["-t", "ed25519"], "");
    let host = PrivateKey::from_openssh(&host_priv).unwrap();
    let mut c = UnixStream::connect(&h.sock).await.unwrap();
    assert_eq!(call(&mut c, &session_bind(&host, b"sid", false)).await, [6]);
    for (flags, name) in [(2, "rsa-sha2-256"), (4, "rsa-sha2-512")] {
        let data = userauth(b"sid", "alice", &blob(&public), name);
        let resp = call(&mut c, &sign_req_flags(&blob(&public), &data, flags)).await;
        assert_eq!(resp[0], 14, "{name}");
        let inner = &resp[5..];
        let n = u32::from_be_bytes(inner[..4].try_into().unwrap()) as usize;
        assert_eq!(&inner[4..4 + n], name.as_bytes());
        verify_response(&resp, &public, &data);
    }
    let asked = h.seen().len();
    let data = userauth(b"sid", "alice", &blob(&public), "ssh-rsa");
    let resp = call(&mut c, &sign_req_flags(&blob(&public), &data, 0)).await;
    assert_eq!(resp, [5], "no SHA-1");
    assert_eq!(h.seen().len(), asked, "refused before the owner is asked");
    let said = h.source.refused.lock().unwrap().clone();
    assert_eq!(said.len(), 1);
    assert!(said[0].1.contains("SHA-1"), "{said:?}");
}

/// D123: a refused login says why; the owner's own "no" doesn't.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_login_says_why() {
    if !have_openssh() {
        return;
    }
    let h = harness(|_| {}, false).await;
    let (public, _) = h.add_key(
        1,
        "ed",
        &["-t", "ed25519"],
        None,
        policy(ConfirmMode::EachUse, false),
    );
    let data = userauth(b"sid", "alice", &blob(&public), "ssh-ed25519");
    let mut c = UnixStream::connect(&h.sock).await.unwrap();
    assert_eq!(call(&mut c, &sign_req(&blob(&public), &data)).await, [5]);
    let said = h.source.refused.lock().unwrap().clone();
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(!said[0].1.is_empty());

    h.set_mode(Mode::Deny);
    let sig = sshsig_data("git");
    assert_eq!(call(&mut c, &sign_req(&blob(&public), &sig)).await, [5]);
    assert_eq!(h.source.refused.lock().unwrap().len(), 1, "the owner knows");
}

#[tokio::test(flavor = "multi_thread")]
async fn denied_and_timed_out_approvals_fail() {
    if !have_openssh() {
        return;
    }
    let h = harness(|c| c.approval_timeout = Duration::from_millis(300), false).await;
    let (_, pubp) = h.add_key(
        1,
        "ed",
        &["-t", "ed25519"],
        None,
        policy(ConfirmMode::EachUse, false),
    );
    h.set_mode(Mode::Deny);
    assert!(!h.sshsig(&pubp, "file").await.0);
    h.set_mode(Mode::Hang);
    assert!(!h.sshsig(&pubp, "file").await.0);
    assert_eq!(h.seen().len(), 2);
    assert_eq!(
        h.source.private_reads.load(Ordering::SeqCst),
        0,
        "no decryption without approval"
    );
    h.set_mode(Mode::Approve);
    assert!(h.sshsig(&pubp, "file").await.0);
}

#[tokio::test(flavor = "multi_thread")]
async fn waits_for_unlock_then_signs() {
    if !have_openssh() {
        return;
    }
    let h = harness(|_| {}, true).await;
    let (public, pubp) = h.add_key(
        1,
        "ed",
        &["-t", "ed25519"],
        None,
        policy(ConfirmMode::EachUse, false),
    );
    let h = Arc::new(h);
    let h2 = h.clone();
    let p2 = pubp.clone();
    let task = tokio::spawn(async move { h2.sshsig(&p2, "git").await });
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!task.is_finished(), "request waits while locked");
    assert!(h.seen().is_empty(), "no prompt while locked");
    {
        let waiting = h.source.waiting.lock().unwrap();
        assert!(!waiting.is_empty(), "the locked wait nudges");
        assert!(waiting.iter().all(|w| w.starts_with("ssh")), "{waiting:?}");
    }
    h.unlock(7);
    let (ok, file) = task.await.unwrap();
    assert!(ok);
    assert!(verify_sshsig(&h, &public, &file, "git"));
}

#[tokio::test(flavor = "multi_thread")]
async fn locked_past_the_wait_gives_nothing() {
    if !have_openssh() {
        return;
    }
    let h = harness(|c| c.unlock_wait = Duration::from_millis(300), true).await;
    let (_, pubp) = h.add_key(
        1,
        "ed",
        &["-t", "ed25519"],
        None,
        policy(ConfirmMode::EachUse, false),
    );
    let out = h.run("ssh-add", vec!["-L".into()], None).await;
    assert!(!out.status.success(), "no identities while locked");
    assert!(!h.sshsig(&pubp, "git").await.0);
    assert!(h.seen().is_empty());
    // Both the listing and the signature waited (and nudged).
    assert!(h.source.waiting.lock().unwrap().len() >= 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn unlocked_requests_do_not_nudge() {
    if !have_openssh() {
        return;
    }
    let h = harness(|_| {}, false).await;
    let _ = h.run("ssh-add", vec!["-L".into()], None).await;
    assert!(h.source.waiting.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn once_per_unlock_caches_until_lock() {
    if !have_openssh() {
        return;
    }
    let h = harness(|_| {}, false).await;
    let (public, pubp) = h.add_key(
        1,
        "ed",
        &["-t", "ed25519"],
        None,
        policy(ConfirmMode::PerSession, false),
    );
    for _ in 0..3 {
        let (ok, file) = h.sshsig(&pubp, "git").await;
        assert!(ok);
        assert!(verify_sshsig(&h, &public, &file, "git"));
    }
    assert_eq!(h.seen().len(), 1, "approved once");
    assert!(h.seen()[0].once_per_unlock);
    assert_eq!(
        h.source.private_reads.load(Ordering::SeqCst),
        1,
        "decrypted once"
    );
    assert_eq!(h.agent.cached_keys(), 1);

    h.lock();
    for _ in 0..50 {
        if h.agent.cached_keys() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(h.agent.cached_keys(), 0, "wiped on lock");
    h.unlock(2);
    assert!(h.sshsig(&pubp, "git").await.0);
    assert_eq!(h.seen().len(), 2, "new unlock, new approval");
    assert_eq!(h.source.private_reads.load(Ordering::SeqCst), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn session_bind_userauth_and_forwarding() {
    if !have_openssh() {
        return;
    }
    let h = harness(|_| {}, false).await;
    let (public, _) = h.add_key(
        1,
        "ed",
        &["-t", "ed25519"],
        None,
        policy(ConfirmMode::EachUse, false),
    );
    let (fwd_public, _) = h.add_key(
        2,
        "fwd",
        &["-t", "ed25519"],
        None,
        policy(ConfirmMode::EachUse, true),
    );
    let (host_priv, host_pub, _) = keygen(&h.dir, "hostkey", &["-t", "ed25519"], "");
    let host = PrivateKey::from_openssh(&host_priv).unwrap();
    std::fs::write(
        h.dir.join("known_hosts"),
        format!("test.example,192.0.2.7 {host_pub}\n"),
    )
    .unwrap();
    let kb = blob(&public);

    // Unbound login: refused without a prompt (TM-R22, DC-21).
    let mut c = UnixStream::connect(&h.sock).await.unwrap();
    let data = userauth(b"sid-1", "git", &kb, "ssh-ed25519");
    assert_eq!(call(&mut c, &sign_req(&kb, &data)).await, vec![5]);
    assert!(h.seen().is_empty());

    // Bound login: the prompt names the host from known_hosts; the signature verifies.
    assert_eq!(
        call(&mut c, &session_bind(&host, b"sid-1", false)).await,
        vec![6]
    );
    let resp = call(&mut c, &sign_req(&kb, &data)).await;
    verify_response(&resp, &public, &data);
    let seen = h.seen();
    let Purpose::Login {
        user,
        host_names,
        system_host_names,
        host_key_fingerprint,
        via,
    } = &seen[0].purpose
    else {
        panic!("login purpose")
    };
    assert_eq!(user, "git");
    assert_eq!(
        host_names,
        &vec!["test.example".to_string(), "192.0.2.7".to_string()]
    );
    assert!(system_host_names.is_empty());
    // P3B-10: the names are labelled as known_hosts' claim; the fingerprint comes first.
    let text = seen[0].purpose.text();
    assert!(
        text.starts_with(&format!("log in to the host with key {host_key_fingerprint} (~/.ssh/known_hosts says \"test.example\"")),
        "{text}"
    );
    assert!(host_key_fingerprint.starts_with("SHA256:"));
    assert!(via.is_none());
    // Wrong session id: refused. A second bind after an auth bind: extension failure.
    let other = userauth(b"sid-2", "git", &kb, "ssh-ed25519");
    assert_eq!(call(&mut c, &sign_req(&kb, &other)).await, vec![5]);
    assert_eq!(
        call(&mut c, &session_bind(&host, b"sid-2", false)).await,
        vec![28]
    );
    // A userauth claiming another algorithm is not a login: unrecognised data, refused.
    let wrong_alg = userauth(b"sid-1", "git", &kb, "ecdsa-sha2-nistp256");
    assert_eq!(call(&mut c, &sign_req(&kb, &wrong_alg)).await, vec![5]);

    // Bad host signature: extension failure.
    let mut c2 = UnixStream::connect(&h.sock).await.unwrap();
    let mut bad = session_bind(&host, b"sid-3", false);
    let n = bad.len();
    bad[n - 3] ^= 1; // inside the signature
    assert_eq!(call(&mut c2, &bad).await, vec![28]);

    // Forwarded connection: refused for a key that doesn't allow it, allowed (and flagged) for one
    // that does.
    let before = h.seen().len();
    let mut f = UnixStream::connect(&h.sock).await.unwrap();
    assert_eq!(
        call(&mut f, &session_bind(&host, b"sid-f", true)).await,
        vec![6]
    );
    let sd = sshsig_data("git");
    assert_eq!(call(&mut f, &sign_req(&kb, &sd)).await, vec![5]);
    assert_eq!(h.seen().len(), before, "refused before any prompt");
    let fb = blob(&fwd_public);
    let resp = call(&mut f, &sign_req(&fb, &sd)).await;
    verify_response(&resp, &fwd_public, &sd);
    assert!(h.seen().last().unwrap().forwarded);

    // Unrecognised data: refused by default.
    let mut u = UnixStream::connect(&h.sock).await.unwrap();
    assert_eq!(
        call(&mut u, &sign_req(&kb, b"arbitrary bytes")).await,
        vec![5]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn malformed_frames_and_refused_operations() {
    let h = harness(|_| {}, false).await;
    let mode = std::fs::metadata(&h.sock).unwrap().permissions();
    assert_eq!(
        std::os::unix::fs::PermissionsExt::mode(&mode) & 0o777,
        0o600
    );

    let mut c = UnixStream::connect(&h.sock).await.unwrap();
    // Unknown type, add identity, remove all, lock, unlock, unknown extension: failure, and the
    // connection stays up.
    for m in [
        vec![99u8],
        vec![17, 0, 0],
        vec![19],
        vec![22, 0, 0, 0, 0],
        vec![23, 0, 0, 0, 0],
    ] {
        assert_eq!(call(&mut c, &m).await, vec![5]);
    }
    let mut ext = vec![27];
    ext.extend(s(b"foo@example.com"));
    assert_eq!(call(&mut c, &ext).await, vec![5]);
    // Truncated sign request and trailing bytes: failure.
    assert_eq!(call(&mut c, &[13, 0, 0, 0, 9, 1]).await, vec![5]);
    assert_eq!(call(&mut c, &[11, 0]).await, vec![5]);
    // Query lists session-bind.
    let mut q = vec![27];
    q.extend(s(b"query"));
    let r = call(&mut c, &q).await;
    assert_eq!(r[0], 29);
    assert!(r.windows(24).any(|w| w == b"session-bind@openssh.com"));
    // Empty identity list while there are no keys.
    assert_eq!(call(&mut c, &[11]).await, vec![12, 0, 0, 0, 0]);

    // Zero length closes the connection.
    c.write_all(&[0, 0, 0, 0]).await.unwrap();
    expect_closed(&mut c).await;
    // Over the size cap closes it too, without reading the body.
    let mut c = UnixStream::connect(&h.sock).await.unwrap();
    c.write_all(&(256 * 1024 + 1u32).to_be_bytes())
        .await
        .unwrap();
    expect_closed(&mut c).await;
    // A frame at the cap is read and answered.
    let mut c = UnixStream::connect(&h.sock).await.unwrap();
    let mut big = vec![99u8];
    big.resize(256 * 1024, 0);
    assert_eq!(call(&mut c, &big).await, vec![5]);
}

#[tokio::test]
async fn socket_path_rules() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("ssh-agent.sock");
    let first = AgentSocket::bind_at(&p).unwrap();
    assert!(AgentSocket::bind_at(&p).is_err(), "live socket refused");
    drop(first);
    assert!(!p.exists(), "removed on drop");
    // A stale socket: a file left by a socket that is bound but not listening, as a crashed agent
    // leaves it. It is made without `listen()` on purpose. A `UnixListener` here would make the
    // test racy: the other tests in this binary spawn `ssh-keygen`, `ssh-add` and `sshd`, and a
    // child forked while the listener is open holds a copy of its descriptor until it calls
    // `exec` (CLOEXEC closes it only then). If our drop lands in that window, the socket is still
    // listening, `bind_at`'s probe connects, and it rightly answers "already running". A socket
    // that never listened refuses every connect, however many copies of it exist; `held` is one
    // such copy, kept open across the rebind to show it.
    let stale = rustix::net::socket_with(
        rustix::net::AddressFamily::UNIX,
        rustix::net::SocketType::STREAM,
        rustix::net::SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    rustix::net::bind(&stale, &rustix::net::SocketAddrUnix::new(&p).unwrap()).unwrap();
    let held = stale.try_clone().unwrap();
    drop(stale);
    let again = AgentSocket::bind_at(&p).unwrap();
    drop(held);
    drop(again);
    std::fs::write(&p, b"not a socket").unwrap();
    assert!(AgentSocket::bind_at(&p).is_err(), "foreign file refused");
}

/// A throwaway sshd (as the current user, loopback, temp host key) for real `ssh` logins.
struct TestSshd {
    child: std::process::Child,
    port: u16,
}

impl Drop for TestSshd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start_sshd(h: &Harness, authorized: &[&str]) -> Option<TestSshd> {
    if !Path::new("/usr/sbin/sshd").exists() {
        eprintln!("NOTE: /usr/sbin/sshd missing; real login test skipped");
        return None;
    }
    let (host_priv, host_pub, _) = keygen(&h.dir, "sshd_host", &["-t", "ed25519"], "");
    let hk = h.dir.join("sshd_host_key");
    std::fs::write(&hk, host_priv).unwrap();
    std::fs::set_permissions(&hk, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    std::fs::write(h.dir.join("authorized_keys"), authorized.join("\n") + "\n").unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let cfg = h.dir.join("sshd_config");
    std::fs::write(
        &cfg,
        format!(
            "Port {port}\nListenAddress 127.0.0.1\nHostKey {}\nAuthorizedKeysFile {}\n\
             StrictModes no\nUsePAM no\nPidFile none\nPasswordAuthentication no\n\
             KbdInteractiveAuthentication no\nAllowAgentForwarding yes\n",
            hk.display(),
            h.dir.join("authorized_keys").display()
        ),
    )
    .unwrap();
    std::fs::write(
        h.dir.join("known_hosts"),
        format!("[127.0.0.1]:{port} {host_pub}\n"),
    )
    .unwrap();
    let mut child = Command::new("/usr/sbin/sshd")
        .arg("-f")
        .arg(&cfg)
        .args(["-D", "-o", "LogLevel=ERROR"])
        .spawn()
        .unwrap();
    for _ in 0..100 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return Some(TestSshd { child, port });
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = child.kill();
    let _ = child.wait();
    panic!("test sshd did not start");
}

fn ssh_args(h: &Harness, port: u16, forward: bool, remote: &str) -> Vec<String> {
    let mut v: Vec<String> = vec![
        "-F".into(),
        "/dev/null".into(),
        "-o".into(),
        format!("UserKnownHostsFile={}", h.dir.join("known_hosts").display()),
        "-o".into(),
        "BatchMode=yes".into(),
        "-o".into(),
        "IdentitiesOnly=no".into(),
        "-o".into(),
        format!("ForwardAgent={}", if forward { "yes" } else { "no" }),
        "-p".into(),
        port.to_string(),
        "127.0.0.1".into(),
    ];
    v.push(remote.into());
    v
}

#[tokio::test(flavor = "multi_thread")]
async fn real_ssh_login_and_forwarded_agent() {
    if !have_openssh() {
        return;
    }
    let h = harness(|_| {}, false).await;
    let (plain, plain_pub) = h.add_key(
        1,
        "plain",
        &["-t", "ed25519"],
        None,
        policy(ConfirmMode::EachUse, false),
    );
    let (fwd, fwd_pub) = h.add_key(
        2,
        "fwdok",
        &["-t", "ecdsa", "-b", "256"],
        None,
        policy(ConfirmMode::EachUse, true),
    );
    let Some(sshd) = start_sshd(&h, &[&plain, &fwd]) else {
        return;
    };
    let port = sshd.port;

    // A login: session-bind'd by ssh, approved, with the destination from known_hosts.
    let out = h
        .run("ssh", ssh_args(&h, port, false, "echo logged-in"), None)
        .await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "logged-in");
    let seen = h.seen();
    let login = seen.first().expect("login approval");
    let Purpose::Login {
        host_names,
        via,
        user,
        ..
    } = &login.purpose
    else {
        panic!("login purpose: {:?}", login.purpose)
    };
    assert_eq!(host_names, &vec![format!("[127.0.0.1]:{port}")]);
    assert!(via.is_none());
    assert!(!user.is_empty());
    assert!(!login.forwarded);

    // Through a forwarded agent: the remote side's signature uses a forwarded connection. The
    // plain key is refused there, the forwardable one works and is flagged.
    for (pubp, want_ok) in [(&plain_pub, false), (&fwd_pub, true)] {
        let file = h.dir.join(format!("remote-msg-{}", rand_suffix()));
        std::fs::write(&file, b"synthetic\n").unwrap();
        let before = h.seen().len();
        let remote = format!(
            "ssh-keygen -Y sign -n git -f {} {}",
            pubp.display(),
            file.display()
        );
        let out = h.run("ssh", ssh_args(&h, port, true, &remote), None).await;
        assert_eq!(
            out.status.success(),
            want_ok,
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let new: Vec<_> = h.seen().into_iter().skip(before).collect();
        // The login itself (local, not forwarded) plus, for the forwardable key, the remote use.
        assert!(new.iter().any(|r| !r.forwarded));
        let remote_use = new.iter().find(|r| r.forwarded);
        assert_eq!(remote_use.is_some(), want_ok);
        if let Some(r) = remote_use {
            assert_eq!(
                r.purpose,
                Purpose::Signature {
                    namespace: "git".into()
                }
            );
        }
    }
    drop(sshd);
}
