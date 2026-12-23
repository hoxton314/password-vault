//! The ssh-agent (D11, TM-R22): serves the vault's `ssh_key` items on
//! `$XDG_RUNTIME_DIR/pvault/ssh-agent.sock`.
//!
//! - Protocol: RFC 9987 (draft-ietf-sshm-ssh-agent) `REQUEST_IDENTITIES` and `SIGN_REQUEST`, plus
//!   OpenSSH's `session-bind@openssh.com` and the `query` extension. Adding, removing and locking
//!   keys are refused: keys come from the vault only.
//! - Keys: Ed25519 and ECDSA (P-256/384/521), from the item's OpenSSH private key, decrypted with
//!   the item's passphrase if the stored key has one. RSA signs with SHA-2 only (see `keys`).
//! - Every signature needs an approval from the [`Approver`] (TM-R22, D46: a YubiKey touch; the
//!   daemon's implementation owns that). A key whose policy is `per_session` ("once per unlock")
//!   is approved once per unlock; its decrypted key is then kept until the vault locks. Every
//!   other key is decrypted for one signature and dropped (zeroized) at once.
//! - Login signatures must be bound to the session with `session-bind` (TM-R22, DC-21); the
//!   prompt names the destination from known_hosts. Forwarded connections are refused unless the
//!   key allows forwarded use. SSHSIG requests show their namespace. Anything else is refused by
//!   default.
//! - While the vault is locked, requests wait (up to [`AgentConfig::unlock_wait`]) and tell
//!   [`SshKeySource::caller_waiting`] (the daemon's unlock nudge: the vault window and a
//!   notification); the agent never asks for the master password itself (TM-R21).
//!
//! # Wiring (for `main.rs` / the backend)
//!
//! ```text
//! let (lock_tx, lock_rx) = tokio::sync::watch::channel(None);   // None = locked
//! // on every unlock: lock_tx.send_replace(Some(next_epoch));  on lock: lock_tx.send_replace(None)
//! let agent = Agent::new(source /* impl SshKeySource, holds lock_rx */, approver, AgentConfig::default());
//! tokio::spawn(agent.clone().watch_locks());                    // wipes cached keys on lock
//! let mut socket = AgentSocket::bind(&paths)?;                   // after listen::bind (instance lock held)
//! tokio::spawn(async move { socket.serve(agent, shutdown).await });
//! ```
//!
//! The [`Approver`] raises [`ApprovalRequest::prompt_kind`] through the daemon's `Prompter` and
//! requires a YubiKey touch before it answers [`Decision::Approve`].

mod binding;
mod keys;
mod known_hosts;
pub mod messages;
mod peer;
pub(crate) mod text;
mod wire;

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use pvault_core::encoding::{ItemId, VaultId};
use pvault_core::model::{ConfirmMode, SshKeyDetails, SshKeyOverview};
use pvault_native::ipc::PromptKind;
use pvault_native::paths::Paths;
use ssh_key::{HashAlg, PrivateKey, PublicKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::{Semaphore, watch};

pub use binding::{BindError, BindMismatch, Binding, ConnBindings};
pub use keys::{KeyError, served};
pub use peer::ClientInfo;

use crate::listen::ListenError;
use messages::{AgentRequest, SignedData, num};

/// The socket's file name in `$XDG_RUNTIME_DIR/pvault/`.
pub const SOCKET_NAME: &str = "ssh-agent.sock";

/// Most agent connections served at once (P3B-16).
const MAX_CONNECTIONS: usize = 64;
/// Most connections from one peer pid at once (P3B-16).
const MAX_PER_PID: usize = 8;
/// Once a message's length has arrived, its body must follow within this.
const BODY_TIMEOUT: Duration = Duration::from_secs(10);

/// The vault's lock state as the agent sees it: `None` while locked, `Some(epoch)` while unlocked,
/// with a new epoch for every unlock (so "once per unlock" approvals never outlive a lock).
pub type LockState = Option<u64>;

/// An `ssh_key` item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SshKeyId {
    /// Its vault.
    pub vault: VaultId,
    /// The item.
    pub item: ItemId,
}

/// One `ssh_key` item as listed (overview only; nothing is decrypted to list keys).
#[derive(Debug, Clone)]
pub struct SshKeyInfo {
    /// Which item.
    pub id: SshKeyId,
    /// The item's title (shown in prompts).
    pub name: String,
    /// Public key, fingerprint, comment and agent policy.
    pub overview: SshKeyOverview,
}

/// Why the key source failed. Carries no secret text.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SourceError {
    /// The vault locked.
    #[error("vault locked")]
    Locked,
    /// No such item (deleted meanwhile).
    #[error("no such ssh key item")]
    NotFound,
    /// Anything else.
    #[error("{0}")]
    Failed(String),
}

/// Where the keys come from: the daemon's unlocked session. Implemented by the daemon's backend.
pub trait SshKeySource: Send + Sync + 'static {
    /// The lock state. The agent waits on it while locked and wipes its cache on every change.
    fn lock_state(&self) -> watch::Receiver<LockState>;

    /// Every `ssh_key` item of the unlocked vaults (overviews; policies decide what is listed).
    fn list_keys(&self) -> impl Future<Output = Result<Vec<SshKeyInfo>, SourceError>> + Send;

    /// One item's details (the private key). Called only after the approval.
    fn private_key(
        &self,
        id: &SshKeyId,
    ) -> impl Future<Output = Result<SshKeyDetails, SourceError>> + Send;

    /// A request from `client` starts waiting because the vault is locked; `wants` says what for
    /// ("to sign with an ssh key"). The daemon asks for the PIN or master password in its own
    /// prompt window (D61), else nudges the owner (window + notification, rate-limited); nothing
    /// else may ask for a credential. Default: nothing.
    fn caller_waiting(&self, _client: &ClientInfo, _wants: &str) {}

    /// D123: a signature for `client` was refused, or (`key`: its title) a key of the vault can't be
    /// used; `why` is the reason in plain words. ssh itself only says that the agent failed, so the
    /// daemon tells the owner. Default: nothing.
    fn refused(&self, _client: &ClientInfo, _key: Option<&str>, _why: &'static str) {}
}

/// The owner's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Sign.
    Approve,
    /// Don't.
    Deny,
}

/// Asks the owner. The daemon's implementation **must** require a factor a same-uid process
/// can't inject (TM-R40, D46: YubiKey touch); a click alone is not enough. The agent applies its
/// own timeout ([`AgentConfig::approval_timeout`]) around the call.
pub trait Approver: Send + Sync + 'static {
    /// Shows `request` and waits for the answer.
    fn approve(&self, request: ApprovalRequest) -> impl Future<Output = Decision> + Send;
}

/// What a signature is for (TM-R22). Text from the requester is cleaned of control characters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Purpose {
    /// A login bound with `session-bind`.
    Login {
        /// Server-side user (requester text, cleaned; quoted and escaped in the prompt).
        user: String,
        /// The host key's names in the user's known_hosts (may be empty). Advisory: same-uid code
        /// can edit that file (P3B-10).
        host_names: Vec<String>,
        /// The host key's names in system known_hosts files (under `/etc`, root-owned).
        system_host_names: Vec<String>,
        /// The host key's fingerprint.
        host_key_fingerprint: String,
        /// For a forwarded agent: the names of the host the agent was forwarded to.
        via: Option<Vec<String>>,
    },
    /// A login the client did not bind (only if [`AgentConfig::allow_unbound_userauth`]).
    UnboundLogin {
        /// Server-side user.
        user: String,
    },
    /// An SSHSIG signature (`ssh-keygen -Y sign`, git).
    Signature {
        /// Its namespace.
        namespace: String,
    },
    /// Data that is neither (only if [`AgentConfig::allow_unrecognised_data`]).
    Unrecognised {
        /// Its length.
        len: usize,
    },
}

fn quoted_list(names: &[String]) -> String {
    names
        .iter()
        .map(|n| text::quote(n, 80))
        .collect::<Vec<_>>()
        .join(", ")
}

/// "known_hosts says …" for a host key's names (P3B-10): the names are advisory, the fingerprint
/// next to them is what identifies the host.
fn known_hosts_says(user: &[String], system: &[String]) -> String {
    let mut parts = Vec::new();
    if !user.is_empty() {
        parts.push(format!("~/.ssh/known_hosts says {}", quoted_list(user)));
    }
    if !system.is_empty() {
        parts.push(format!("system known_hosts says {}", quoted_list(system)));
    }
    if parts.is_empty() {
        return "not in known_hosts".into();
    }
    let mut s = parts.join("; ");
    if !user.is_empty() && !system.is_empty() && !user.iter().any(|n| system.contains(n)) {
        s.push_str(" (the two files disagree)");
    }
    s
}

impl Purpose {
    /// One line for the prompt. The trustworthy part comes first (the host key fingerprint);
    /// requester text (the user name) comes last, quoted and escaped (P3B-9).
    pub fn text(&self) -> String {
        match self {
            Self::Login {
                user,
                host_names,
                system_host_names,
                host_key_fingerprint,
                via,
            } => {
                let mut s = format!(
                    "log in to the host with key {host_key_fingerprint} ({}) as user {}",
                    known_hosts_says(host_names, system_host_names),
                    text::quote(user, 64)
                );
                if let Some(v) = via {
                    let v = if v.is_empty() {
                        "a host not in known_hosts".to_owned()
                    } else {
                        format!("a host known_hosts calls {}", quoted_list(v))
                    };
                    s.push_str(&format!(", through the agent forwarded to {v}"));
                }
                s
            }
            Self::UnboundLogin { user } => format!(
                "log in to an unknown host (the ssh client did not bind the session) as user {}",
                text::quote(user, 64)
            ),
            Self::Signature { namespace } => {
                format!(
                    "make an SSH signature in namespace {}",
                    text::quote(namespace, 64)
                )
            }
            Self::Unrecognised { len } => format!("sign {len} bytes of unrecognised data"),
        }
    }
}

/// One approval to ask for.
#[derive(Debug, Clone)]
pub struct ApprovalRequest {
    /// The key's item.
    pub key: SshKeyId,
    /// The item's title.
    pub key_name: String,
    /// `SHA256:…` of the key.
    pub fingerprint: String,
    /// The requesting process (advisory, DC-19).
    pub client: ClientInfo,
    /// What for.
    pub purpose: Purpose,
    /// Came over a forwarded agent (the key allows it).
    pub forwarded: bool,
    /// The key's policy is "once per unlock": this approval covers later uses until lock.
    pub once_per_unlock: bool,
}

impl ApprovalRequest {
    /// The IPC prompt for the daemon's UIs.
    pub fn prompt_kind(&self) -> PromptKind {
        PromptKind::ApproveSshUse {
            key_name: self.key_name.clone(),
            client: self.client.describe(),
            fingerprint: self.fingerprint.clone(),
            purpose: self.purpose.text(),
            forwarded: self.forwarded,
            once_per_unlock: self.once_per_unlock,
        }
    }
}

/// Agent settings.
#[derive(Debug, Clone)]
pub struct AgentConfig {
    /// How long a request waits for the vault to unlock (then: an empty key list, or a failure).
    pub unlock_wait: Duration,
    /// How long an approval may take.
    pub approval_timeout: Duration,
    /// Sign login requests on connections without `session-bind` (TM-R22 says no by default:
    /// the prompt could not name the destination). For clients other than OpenSSH ≥ 8.9.
    pub allow_unbound_userauth: bool,
    /// Sign data that is neither a login nor an SSHSIG request (default no).
    pub allow_unrecognised_data: bool,
    /// known_hosts files for host names in prompts.
    pub known_hosts: Vec<PathBuf>,
    /// A connection that sends nothing for this long is closed (P3B-16). ssh opens a connection
    /// per authentication or forwarded request, so idle ones are leftovers or a slot hog.
    pub idle_timeout: Duration,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            unlock_wait: Duration::from_secs(30),
            approval_timeout: Duration::from_secs(60),
            allow_unbound_userauth: false,
            allow_unrecognised_data: false,
            known_hosts: known_hosts::default_files(),
            idle_timeout: Duration::from_secs(300),
        }
    }
}

/// One client connection's state.
#[derive(Debug)]
pub struct Connection {
    /// Who connected.
    pub client: ClientInfo,
    /// Its `session-bind`s.
    pub binds: ConnBindings,
    /// Why the last `session-bind` was refused, if it was.
    bind_error: Option<BindError>,
}

impl Connection {
    /// A fresh connection from `client`.
    pub fn new(client: ClientInfo) -> Self {
        Self {
            client,
            binds: ConnBindings::default(),
            bind_error: None,
        }
    }
}

#[derive(Default)]
struct Cache {
    epoch: LockState,
    approved: HashSet<SshKeyId>,
    keys: HashMap<SshKeyId, Arc<PrivateKey>>,
}

/// Why a signature was refused (logged, never sent: the client only gets `SSH_AGENT_FAILURE`).
#[derive(Debug, thiserror::Error)]
enum Refusal {
    #[error("vault stayed locked")]
    Locked,
    #[error("no such key")]
    NoKey,
    #[error("forwarded use not allowed for this key")]
    Forwarded,
    #[error("login signature: {0}")]
    Binding(BindMismatch),
    #[error("unrecognised data")]
    Unrecognised,
    #[error("approval denied")]
    Denied,
    #[error("approval timed out")]
    ApprovalTimeout,
    #[error("vault locked during the request")]
    LockedMeanwhile,
    #[error("key source: {0}")]
    Source(SourceError),
    #[error("key: {0}")]
    Key(KeyError),
}

impl Refusal {
    /// The reason in plain words, for the owner; `None` when it was the owner who said no.
    /// `bind`: why the connection's `session-bind` was refused, if it was.
    fn text(&self, bind: Option<BindError>) -> Option<&'static str> {
        Some(match self {
            Self::Denied => return None,
            Self::Locked => "the vault stayed locked",
            Self::LockedMeanwhile => "the vault was locked meanwhile",
            Self::NoKey => "the vault doesn't offer this key",
            Self::Forwarded => {
                "this key isn't allowed on a forwarded connection; the key's page can allow it"
            }
            Self::Binding(BindMismatch::Unbound) => match bind {
                Some(BindError::HostKey) => {
                    "the server identifies itself with a kind of key that can't be checked here"
                }
                Some(BindError::Signature) => "the server couldn't prove who it is",
                _ => "the program didn't say which server it signs in to",
            },
            Self::Binding(_) => "the request isn't for the server ssh is connected to",
            Self::Unrecognised => "the program asked to sign something that isn't an ssh sign-in",
            Self::ApprovalTimeout => "nobody approved it in time",
            Self::Source(_) => "the key couldn't be read from the vault",
            Self::Key(e) => e.text(),
        })
    }
}

/// The agent: policy, approvals and the per-unlock cache.
pub struct Agent<S: SshKeySource, A: Approver> {
    source: S,
    approver: A,
    config: AgentConfig,
    cache: Mutex<Cache>,
    /// Keys the owner was told of that can't be used (once each while the daemon runs).
    unusable_said: Mutex<HashSet<SshKeyId>>,
}

struct Found {
    info: SshKeyInfo,
    public: PublicKey,
    blob: Vec<u8>,
}

impl<S: SshKeySource, A: Approver> Agent<S, A> {
    /// A new agent.
    pub fn new(source: S, approver: A, config: AgentConfig) -> Arc<Self> {
        Arc::new(Self {
            source,
            approver,
            config,
            cache: Mutex::new(Cache::default()),
            unusable_said: Mutex::default(),
        })
    }

    /// Wipes cached approvals and decrypted keys on every lock-state change. Runs until the
    /// source's lock-state sender is dropped. Spawn it next to [`AgentSocket::serve`].
    pub async fn watch_locks(self: Arc<Self>) {
        let mut rx = self.source.lock_state();
        loop {
            self.wipe();
            if rx.changed().await.is_err() {
                self.wipe();
                return;
            }
        }
    }

    /// Drops every cached approval and key.
    pub fn wipe(&self) {
        let old = {
            let mut c = self.lock_cache();
            std::mem::take(&mut *c)
        };
        drop(old);
    }

    /// How many decrypted keys are cached (tests: "wiped on lock").
    pub fn cached_keys(&self) -> usize {
        self.lock_cache().keys.len()
    }

    fn lock_cache(&self) -> MutexGuard<'_, Cache> {
        self.cache.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The cache for `epoch`, reset if it belongs to another unlock.
    fn cache_for(&self, epoch: u64) -> MutexGuard<'_, Cache> {
        let mut c = self.lock_cache();
        if c.epoch != Some(epoch) {
            *c = Cache {
                epoch: Some(epoch),
                ..Cache::default()
            };
        }
        c
    }

    fn current(&self) -> LockState {
        *self.source.lock_state().borrow()
    }

    async fn wait_unlocked(&self, client: &ClientInfo, wants: &str) -> Option<u64> {
        let mut rx = self.source.lock_state();
        if rx.borrow().is_none() {
            self.source.caller_waiting(client, wants);
        }
        let wait = async {
            loop {
                if let Some(e) = *rx.borrow_and_update() {
                    return Some(e);
                }
                if rx.changed().await.is_err() {
                    return None;
                }
            }
        };
        tokio::time::timeout(self.config.unlock_wait, wait)
            .await
            .ok()
            .flatten()
    }

    /// Answers one message (type byte + contents). Never fails: problems become failure replies.
    pub async fn handle(&self, conn: &mut Connection, msg: &[u8]) -> Vec<u8> {
        let Ok(req) = messages::parse_request(msg) else {
            tracing::info!("ssh-agent: malformed request");
            return messages::status(num::FAILURE);
        };
        match req {
            AgentRequest::RequestIdentities => self.identities(&conn.client).await,
            AgentRequest::Sign {
                key_blob,
                data,
                flags,
            } => match self.sign(conn, key_blob, data, flags).await {
                Ok(sig) => messages::sign_response(&sig),
                Err(r) => {
                    tracing::info!(reason = %r, "ssh-agent: signature refused");
                    if let Some(why) = r.text(conn.bind_error) {
                        self.source.refused(&conn.client, None, why);
                    }
                    messages::status(num::FAILURE)
                }
            },
            AgentRequest::SessionBind {
                host_key,
                session_id,
                signature,
                forwarding,
            } => match conn.binds.bind(host_key, session_id, signature, forwarding) {
                Ok(()) => {
                    conn.bind_error = None;
                    messages::status(num::SUCCESS)
                }
                Err(e) => {
                    tracing::info!(error = %e, "ssh-agent: session-bind refused");
                    conn.bind_error = Some(e);
                    messages::status(num::EXTENSION_FAILURE)
                }
            },
            AgentRequest::Query => messages::query_response(),
            AgentRequest::Unsupported(t) => {
                tracing::debug!(message_type = t, "ssh-agent: unsupported request");
                messages::status(num::FAILURE)
            }
        }
    }

    /// Exposed, served keys with their blobs.
    async fn served_keys(&self, client: &ClientInfo) -> Result<Vec<Found>, SourceError> {
        let list = self.source.list_keys().await?;
        let mut out = Vec::new();
        for info in list.into_iter().filter(|k| k.overview.agent.expose) {
            match keys::usable(&info.overview.public_key) {
                Ok((public, blob)) => out.push(Found { info, public, blob }),
                Err(e) => self.unusable(client, &info, e),
            }
        }
        Ok(out)
    }

    /// Says once that a key which is meant for ssh can't be used.
    fn unusable(&self, client: &ClientInfo, info: &SshKeyInfo, e: KeyError) {
        let mut said = self.unusable_said.lock().unwrap_or_else(|p| p.into_inner());
        if said.insert(info.id) {
            tracing::info!(error = %e, "ssh-agent: a key of the vault is not served");
            self.source.refused(client, Some(&info.name), e.text());
        }
    }

    async fn identities(&self, client: &ClientInfo) -> Vec<u8> {
        if self
            .wait_unlocked(client, "the list of ssh keys")
            .await
            .is_none()
        {
            return messages::identities_answer(std::iter::empty());
        }
        match self.served_keys(client).await {
            Ok(found) => {
                let comments: Vec<String> = found
                    .iter()
                    .map(|f| {
                        f.info
                            .overview
                            .comment
                            .clone()
                            .unwrap_or_else(|| f.info.name.clone())
                    })
                    .collect();
                messages::identities_answer(
                    found
                        .iter()
                        .zip(&comments)
                        .map(|(f, c)| (f.blob.as_slice(), c.as_str())),
                )
            }
            Err(e) => {
                tracing::info!(error = %e, "ssh-agent: listing keys failed");
                messages::identities_answer(std::iter::empty())
            }
        }
    }

    fn purpose(
        &self,
        conn: &Connection,
        found: &Found,
        data: &[u8],
        forwarded: bool,
    ) -> Result<Purpose, Refusal> {
        let classified = messages::classify(data, &found.blob, |name| {
            keys::fits(found.public.key_data(), name)
        });
        match classified {
            SignedData::Userauth {
                session_id,
                user,
                host_key,
            } => {
                let user = text::clean(user, 64);
                match conn.binds.check_userauth(session_id, host_key) {
                    Ok(b) => {
                        let via = forwarded.then(|| {
                            conn.binds
                                .all()
                                .iter()
                                .find(|b| b.forwarded)
                                .map(|b| {
                                    let n = known_hosts::names_for(
                                        &b.host_key,
                                        &self.config.known_hosts,
                                    );
                                    let mut all = n.system;
                                    all.extend(n.user);
                                    all
                                })
                                .unwrap_or_default()
                        });
                        let names = known_hosts::names_for(&b.host_key, &self.config.known_hosts);
                        Ok(Purpose::Login {
                            user,
                            host_names: names.user,
                            system_host_names: names.system,
                            host_key_fingerprint: b
                                .host_key
                                .fingerprint(HashAlg::Sha256)
                                .to_string(),
                            via,
                        })
                    }
                    Err(BindMismatch::Unbound) if self.config.allow_unbound_userauth => {
                        Ok(Purpose::UnboundLogin { user })
                    }
                    Err(e) => Err(Refusal::Binding(e)),
                }
            }
            SignedData::SshSig { namespace } => Ok(Purpose::Signature {
                namespace: text::clean(namespace, 64),
            }),
            SignedData::Other if self.config.allow_unrecognised_data => {
                Ok(Purpose::Unrecognised { len: data.len() })
            }
            SignedData::Other => Err(Refusal::Unrecognised),
        }
    }

    async fn sign(
        &self,
        conn: &Connection,
        key_blob: &[u8],
        data: &[u8],
        flags: u32,
    ) -> Result<Vec<u8>, Refusal> {
        let epoch = self
            .wait_unlocked(&conn.client, "to sign with an ssh key")
            .await
            .ok_or(Refusal::Locked)?;
        let found = self
            .served_keys(&conn.client)
            .await
            .map_err(Refusal::Source)?
            .into_iter()
            .find(|f| f.blob == key_blob)
            .ok_or(Refusal::NoKey)?;
        // Before the owner is asked: a SHA-1 signature is never made.
        keys::rsa_hash(found.public.key_data(), flags).map_err(Refusal::Key)?;
        let policy = &found.info.overview.agent;
        let forwarded = conn.binds.is_forwarded();
        if forwarded && !policy.allow_forwarded {
            return Err(Refusal::Forwarded);
        }
        let purpose = self.purpose(conn, &found, data, forwarded)?;
        // Install-policy option 13 = `forbid`: every use is confirmed.
        let once = policy.confirm.effective() == ConfirmMode::PerSession
            && pvault_core::policy::COMPILED.ssh_session_confirm
                == pvault_core::policy::Permit::Allow;
        let id = found.info.id;

        let pre_approved = once && self.cache_for(epoch).approved.contains(&id);
        if !pre_approved {
            let request = ApprovalRequest {
                key: id,
                key_name: text::clean(&found.info.name, 80),
                fingerprint: found.public.fingerprint(HashAlg::Sha256).to_string(),
                client: conn.client.clone(),
                purpose,
                forwarded,
                once_per_unlock: once,
            };
            let decision =
                tokio::time::timeout(self.config.approval_timeout, self.approver.approve(request))
                    .await
                    .map_err(|_| Refusal::ApprovalTimeout)?;
            if decision != Decision::Approve {
                return Err(Refusal::Denied);
            }
        }
        if self.current() != Some(epoch) {
            return Err(Refusal::LockedMeanwhile);
        }

        let cached = if once {
            self.cache_for(epoch).keys.get(&id).cloned()
        } else {
            None
        };
        let data = data.to_vec();
        let (sig, key) = match cached {
            Some(key) => {
                let k = key.clone();
                let sig = tokio::task::spawn_blocking(move || keys::sign(&k, &data, flags))
                    .await
                    .map_err(|_| Refusal::Key(KeyError::Sign))?
                    .map_err(Refusal::Key)?;
                (sig, Some(key))
            }
            None => {
                let details = self
                    .source
                    .private_key(&id)
                    .await
                    .map_err(Refusal::Source)?;
                let blob = found.blob.clone();
                tokio::task::spawn_blocking(move || {
                    let key = keys::load(&details, &blob)?;
                    drop(details);
                    let sig = keys::sign(&key, &data, flags)?;
                    // Each-use keys are dropped (zeroized) here, right after the one signature.
                    Ok::<_, KeyError>((sig, once.then(|| Arc::new(key))))
                })
                .await
                .map_err(|_| Refusal::Key(KeyError::Sign))?
                .map_err(Refusal::Key)?
            }
        };
        if once {
            let mut c = self.cache_for(epoch);
            // Only while this unlock is still current (a lock wipes the cache after this).
            if self.current() == Some(epoch) {
                c.approved.insert(id);
                if let Some(k) = key {
                    c.keys.insert(id, k);
                }
            }
        }
        Ok(sig)
    }
}

// --- socket -------------------------------------------------------------------------------------

/// The agent's listening socket. Removed when dropped.
#[derive(Debug)]
pub struct AgentSocket {
    /// The socket path (what `SSH_AUTH_SOCK` points at).
    pub path: PathBuf,
    listener: Option<std::os::unix::net::UnixListener>,
}

impl Drop for AgentSocket {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

impl AgentSocket {
    /// Binds `$XDG_RUNTIME_DIR/pvault/ssh-agent.sock`. Call it after `listen::bind`, so this
    /// process holds the instance lock and a stale socket here can only be ours.
    pub fn bind(paths: &Paths) -> Result<Self, ListenError> {
        paths.ensure_runtime_dir()?;
        Self::bind_at(&paths.runtime_dir.join(SOCKET_NAME))
    }

    /// Binds at `path` (mode 0600). A stale socket of ours is replaced; a live one or anything
    /// else at the path is an error.
    pub fn bind_at(path: &Path) -> Result<Self, ListenError> {
        let io_err = |source| ListenError::Io {
            path: path.to_path_buf(),
            source,
        };
        match std::fs::symlink_metadata(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_err(e)),
            Ok(md) => {
                if !md.file_type().is_socket() || md.uid() != rustix::process::geteuid().as_raw() {
                    return Err(ListenError::NotOurSocket(path.to_path_buf()));
                }
                if std::os::unix::net::UnixStream::connect(path).is_ok() {
                    return Err(ListenError::AlreadyRunning(path.to_path_buf()));
                }
                std::fs::remove_file(path).map_err(io_err)?;
            }
        }
        let listener = std::os::unix::net::UnixListener::bind(path).map_err(io_err)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(io_err)?;
        listener.set_nonblocking(true).map_err(io_err)?;
        Ok(Self {
            path: path.to_path_buf(),
            listener: Some(listener),
        })
    }

    /// Accepts connections until `shutdown` resolves.
    pub async fn serve<S: SshKeySource, A: Approver>(
        &mut self,
        agent: Arc<Agent<S, A>>,
        shutdown: impl Future<Output = ()>,
    ) -> io::Result<()> {
        let std_listener = self
            .listener
            .take()
            .ok_or_else(|| io::Error::other("listener already taken"))?;
        let listener = tokio::net::UnixListener::from_std(std_listener)?;
        let uid = rustix::process::geteuid().as_raw();
        let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        let per_pid: Arc<Mutex<HashMap<i32, usize>>> = Arc::default();
        tokio::pin!(shutdown);
        loop {
            let (stream, _) = tokio::select! {
                _ = &mut shutdown => return Ok(()),
                r = listener.accept() => match r {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::warn!(error = %e, "ssh-agent: accept failed");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                },
            };
            let Ok(permit) = slots.clone().try_acquire_owned() else {
                tracing::warn!("ssh-agent: too many connections; dropping one");
                continue;
            };
            let pid = stream.peer_cred().ok().and_then(|c| c.pid()).unwrap_or(0);
            {
                let mut m = per_pid.lock().unwrap_or_else(|e| e.into_inner());
                let n = m.entry(pid).or_default();
                if *n >= MAX_PER_PID {
                    tracing::warn!(
                        pid,
                        "ssh-agent: too many connections from one process; dropping one"
                    );
                    continue;
                }
                *n += 1;
            }
            let agent = agent.clone();
            let per_pid = per_pid.clone();
            tokio::spawn(async move {
                if let Err(e) = serve_connection(&agent, stream, uid).await {
                    tracing::debug!(error = %e, "ssh-agent: connection ended");
                }
                let mut m = per_pid.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(n) = m.get_mut(&pid) {
                    *n -= 1;
                    if *n == 0 {
                        m.remove(&pid);
                    }
                }
                drop(permit);
            });
        }
    }
}

/// Serves one connection: peer uid must be `uid`; frames are `uint32 length` + message, length
/// 1..=[`messages::MAX_MESSAGE`] (anything else closes the connection, like OpenSSH). A connection
/// idle for [`AgentConfig::idle_timeout`], or a body slower than 10 s, is closed (P3B-16).
pub async fn serve_connection<S: SshKeySource, A: Approver>(
    agent: &Agent<S, A>,
    mut stream: UnixStream,
    uid: u32,
) -> io::Result<()> {
    let cred = stream.peer_cred()?;
    if cred.uid() != uid {
        tracing::warn!(peer_uid = cred.uid(), "ssh-agent: refused another user");
        return Ok(());
    }
    let mut conn = Connection::new(ClientInfo::from_pid(cred.pid()));
    loop {
        let mut len = [0u8; 4];
        match tokio::time::timeout(agent.config.idle_timeout, stream.read_exact(&mut len)).await {
            Err(_) => {
                tracing::debug!("ssh-agent: idle connection closed");
                return Ok(());
            }
            Ok(Ok(_)) => {}
            Ok(Err(e)) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Ok(Err(e)) => return Err(e),
        }
        let n = u32::from_be_bytes(len) as usize;
        if n == 0 || n > messages::MAX_MESSAGE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "bad agent message length",
            ));
        }
        let mut buf = vec![0u8; n];
        tokio::time::timeout(BODY_TIMEOUT, stream.read_exact(&mut buf))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "agent message too slow"))??;
        let reply = agent.handle(&mut conn, &buf).await;
        let mut out = Vec::with_capacity(4 + reply.len());
        out.extend_from_slice(&u32::try_from(reply.len()).unwrap_or(0).to_be_bytes());
        out.extend_from_slice(&reply);
        stream.write_all(&out).await?;
    }
}
