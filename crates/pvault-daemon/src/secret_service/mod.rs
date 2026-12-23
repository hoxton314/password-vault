//! The freedesktop Secret Service (API 0.2) on the session bus: the app **is** the keyring (D8).
//!
//! # What is exposed
//!
//! One collection: this device's own Keyring vault plus the shared one, merged (D73, data-model §19;
//! TM-R21: never logins, cards, notes or TOTP), at
//! `/org/freedesktop/secrets/collection/login`, with the `default` and `login` aliases. Items keep
//! their label, lookup attributes, content type and created/modified times.
//!
//! # Locked and approval behaviour
//!
//! An item is "unlocked" for a caller only when the vault is unlocked **and** the caller's app was
//! approved (D46). Everything else is "locked", and the spec's own unlock flow does the rest:
//!
//! - `SearchItems` while the vault is locked answers from an on-disk index of item ids and
//!   attribute hashes (`index.rs`), so callers find their items as *locked* instead of "not found"
//!   (Chromium/Edge would otherwise create a new Safe Storage key). With no index yet it fails with
//!   `IsLocked`, never "not found".
//! - `Unlock` (and `CreateItem` / `Item.Delete` when not open) return a `Prompt`. Its `Prompt()`
//!   waits, with no time limit and **no** unlock dialog of ours (TM-R21), until the owner unlocks in
//!   the app; then asks the daemon for the approval ([`KeyringStore::approve`], a YubiKey touch);
//!   then completes. libsecret does this on its own: `secret-tool`, Chromium and Edge just block.
//! - A "yes" covers **one D-Bus connection**, the access kind shown (read, replace, create,
//!   delete) and the items shown, until the connection closes, it calls `Lock`, or the vault's
//!   lock state changes (P3B-4, P3B-5). Nothing is remembered per app: the caller's exe is a
//!   display hint (`caller.rs`). **Except with D63's switch on** ([`crate::keyring_keep`]): a
//!   touch-approved app is then remembered across reboots ([`KeyringStore::remember`]) and its
//!   later requests for those items pass with no touch ([`KeyringStore::remembered`], logged);
//!   and when the vault locks the Keyring can stay open read-only ([`StoreState::read_only`]):
//!   reads go on, writes and approvals wait for the vault, and approvals given in it stay. A create's yes lets that connection change the item it created,
//!   nothing else. `Unlock` approves reading only; changing an existing item goes through
//!   `CreateItem(replace = true)`, which asks for that change.
//! - Approvals are tied to the store's lock epoch, so a lock and an unlock that reach the service
//!   as one coalesced update still end them (P3B-11). One given after the latest unlock is kept
//!   when the service's lock watcher only gets to that unlock later: a prompt that waited for the
//!   unlock races the watcher, and the app's next call must find its approval.
//! - D62, one touch per app: requests of the same app (pid + exe) waiting at the same time share
//!   one prompt and one touch (each yes still recorded per connection, for what it asked); a
//!   request that joins an open prompt updates it in place and is covered only once a UI confirmed
//!   showing it ([`Config::batch_shown_min`] before the touch). For [`Config::follow_on`] after a
//!   touch, the same connection may make more requests of the approved kinds (never a create)
//!   without a touch; each is logged.
//! - Same-uid code can do anything the owner can **after the owner touches**, for that one
//!   connection: the touch is the boundary, and the prompt says what it is for.
//! - `Lock` withdraws the caller's own approvals; it does not lock the vault for everyone.
//!
//! # Sessions
//!
//! `plain` and `dh-ietf1024-sha256-aes128-cbc-pkcs7` (`dh.rs`, done exactly as gnome-keyring and
//! libsecret do it). libsecret, Python `secretstorage` and `oo7` try DH first. Until 2026-11-16 we
//! answered it with `NotSupported` and relied on their fallback to `plain`, but libsecret's *sync*
//! fallback (`_secret_session_open_sync`) reads `*error` to test for `NotSupported`, so a caller
//! that passes a NULL `GError` (gvfsd-smb's `g_vfs_keyring_lookup_password`) crashed. DH over a
//! same-machine bus protects against nothing that can read the bus or either process (spec §7);
//! it is here for compatibility. A session belongs to the connection that opened it; its AES key
//! is wiped when the session closes or the connection goes.
//!
//! # Wiring (for the daemon)
//!
//! ```ignore
//! let conn = zbus::Connection::session().await?;
//! let store = Arc::new(MyKeyringStore::new(/* core session handle, events */));
//! let config = secret_service::Config {
//!     index_path: Some(paths.data_dir.join("keyring-index")),
//!     ..Default::default()
//! };
//! match secret_service::SecretService::start(&conn, store, config).await {
//!     Ok(ss) => { /* keep `ss` (and `conn`) alive for the daemon's lifetime */ }
//!     Err(secret_service::StartError::NameTaken { owner }) => {
//!         // gnome-keyring still runs: log it and carry on without the Secret Service.
//!         // The keyring import (keyring_import::import_from_bus) needs exactly this state.
//!     }
//!     Err(e) => { /* log */ }
//! }
//! ```
//!
//! `MyKeyringStore` implements [`KeyringStore`]: a `watch` of [`StoreState`] fed from the daemon's
//! session (unlocked on unlock, locked on lock, `generation += 1` after every sync or edit that
//! touched a Keyring vault), item CRUD over core's client on this device's own Keyring vault (created
//! on first use; D73: shared items are copy-on-write, never deleted from here), and `approve` = `Prompter::ask(PromptKind::ApproveSecretAccess { app, item_title })`
//! plus the YubiKey touch.

pub mod caller;
pub mod client;
mod collection;
pub mod dh;
mod index;
mod item;
pub mod keyring_import;
mod prompt;
mod service;
pub mod store;
pub mod wire;

use std::future::poll_fn;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use futures_core::Stream;
use tokio::task::JoinHandle;
use zbus::Connection;
use zbus::fdo::{DBusProxy, RequestNameFlags, RequestNameReply};
use zbus::names::BusName;

pub use caller::CallerInfo;
pub use store::{
    Access, Approval, ApprovalPart, ApprovalRequest, Attributes, DEFAULT_APPROVAL_WAIT_LIMIT,
    FailedWrite, ItemId, ItemMeta, ItemUpdate, KeyringSecret, KeyringStore, LiveApproval, NewItem,
    StoreError, StoreState,
};

use collection::CollectionIface;
use index::{IndexKey, LockedIndex};
use service::{Inner, ServiceIface};
use store::DynStore;
use wire::{BUS_NAME, COLLECTION_PATH, DEFAULT_ALIAS_PATH, SERVICE_PATH};

/// Service settings.
#[derive(Debug, Clone)]
pub struct Config {
    /// Where the locked index lives (`~/.local/share/pvault/keyring-index`, its key next to it in
    /// `keyring-index.key`). `None` = in memory only: after a restart, searches fail with
    /// `IsLocked` until the first unlock.
    pub index_path: Option<PathBuf>,
    /// The collection's label.
    pub collection_label: String,
    /// The shortest an approval round counts as: a round that ends as
    /// [`Approval::TimedOut`] sooner (a key that reports a timeout at once) waits out the rest
    /// before the next round, so a misbehaving key can't make prompts flicker.
    pub approval_round_min: std::time::Duration,
    /// D62: how long the first request of an app waits before its prompt shows, so that requests
    /// made at nearly the same moment start in one prompt.
    pub batch_collect: std::time::Duration,
    /// D62: a request that joined a batch while its prompt was open is covered by the touch only
    /// if a UI confirmed showing it at least this long before the touch completed.
    pub batch_shown_min: std::time::Duration,
    /// D62: after a touch approved an app's batch, that app's connections may make more requests
    /// of the same access kinds without another touch for this long (not extended by use).
    pub follow_on: std::time::Duration,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            index_path: None,
            collection_label: "Keyring".into(),
            approval_round_min: std::time::Duration::from_secs(5),
            batch_collect: std::time::Duration::from_millis(300),
            batch_shown_min: std::time::Duration::from_secs(1),
            follow_on: std::time::Duration::from_secs(10),
        }
    }
}

/// Why the service did not start.
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    /// Another process owns `org.freedesktop.secrets` (usually gnome-keyring or KWallet).
    #[error(
        "org.freedesktop.secrets is already owned by {owner}; disable gnome-keyring's secrets \
         component first (docs/linux-keyring-switch.md)"
    )]
    NameTaken {
        /// "pid 1234 (gnome-keyring-d)" or the unique name.
        owner: String,
    },
    /// The bus.
    #[error("D-Bus: {0}")]
    Bus(#[from] zbus::Error),
}

/// The running service. Dropping it stops the background tasks; call [`stop`](Self::stop) to also
/// release the name and remove the objects.
pub struct SecretService {
    inner: Arc<Inner>,
    tasks: Vec<JoinHandle<()>>,
}

/// How many sessions of each algorithm callers have opened since the service started.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SessionStats {
    /// `plain` sessions.
    pub plain: u64,
    /// `dh-ietf1024-sha256-aes128-cbc-pkcs7` sessions.
    pub dh: u64,
}

impl SecretService {
    /// Tests only: the connection `info.bus_name` is identified as `info` from now on (e.g. as
    /// another app, D62's "same app" being pid + exe). Not reachable over D-Bus.
    #[doc(hidden)]
    pub fn pretend_caller(&self, info: CallerInfo) {
        self.inner.set_caller(info);
    }

    /// D63: a hook that drops the live grants and D62 follow-on windows of every connection whose
    /// remembered identity is `program` (an app the owner just forgot). Holds the service weakly.
    pub fn app_revoker(&self) -> Arc<dyn Fn(&str) + Send + Sync> {
        let inner = Arc::downgrade(&self.inner);
        Arc::new(move |program| {
            if let Some(i) = inner.upgrade() {
                i.revoke_app(program);
            }
        })
    }

    /// Sessions opened so far, by algorithm (no secrets; for tests and diagnostics).
    pub fn session_stats(&self) -> SessionStats {
        use std::sync::atomic::Ordering::Relaxed;
        SessionStats {
            plain: self.inner.sessions_opened.plain.load(Relaxed),
            dh: self.inner.sessions_opened.dh.load(Relaxed),
        }
    }
}

async fn describe_owner(conn: &Connection, name: &str) -> String {
    let Ok(dbus) = DBusProxy::new(conn).await else {
        return "another process".into();
    };
    let Ok(bus) = BusName::try_from(name) else {
        return "another process".into();
    };
    let owner = match dbus.get_name_owner(bus.clone()).await {
        Ok(o) => o.to_string(),
        Err(_) => return "another process".into(),
    };
    match dbus.get_connection_unix_process_id(bus).await {
        Ok(pid) => {
            let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
            format!("pid {pid} ({}, {owner})", comm.trim())
        }
        Err(_) => owner,
    }
}

impl SecretService {
    /// Registers the objects and takes `org.freedesktop.secrets` with `DoNotQueue`. Fails with
    /// [`StartError::NameTaken`] (and leaves nothing behind) while gnome-keyring holds the name.
    pub async fn start<S: KeyringStore>(
        conn: &Connection,
        store: Arc<S>,
        config: Config,
    ) -> Result<Self, StartError> {
        let our_uid = rustix::process::getuid().as_raw();
        let key = config
            .index_path
            .as_deref()
            .map(|p| IndexKey::load_or_create(&IndexKey::path_for(p)));
        let (key, index_path) = match key {
            Some(Ok(k)) => (k, config.index_path),
            Some(Err(e)) => {
                // Without its key the index can't be read or written: keep it in memory only.
                tracing::warn!(error = %e, "secret service: keyring index key unusable, index kept in memory");
                (
                    IndexKey::random().map_err(|e| zbus::Error::Failure(e.to_string()))?,
                    None,
                )
            }
            None => (
                IndexKey::random().map_err(|e| zbus::Error::Failure(e.to_string()))?,
                None,
            ),
        };
        let index = match &index_path {
            Some(p) => LockedIndex::load(p).unwrap_or_else(|e| {
                tracing::warn!(error = %e, "secret service: keyring index unreadable, ignoring it");
                LockedIndex::default()
            }),
            None => LockedIndex::default(),
        };
        let store: Arc<dyn DynStore> = store;
        let mut inner = Inner::new(
            store,
            conn.clone(),
            our_uid,
            config.collection_label,
            index_path,
            key,
            index,
        );
        inner.approval_round_min = config.approval_round_min;
        inner.times = service::BatchTimes {
            collect: config.batch_collect,
            shown_min: config.batch_shown_min,
            follow_on: config.follow_on,
        };
        let inner = Arc::new(inner);
        let server = conn.object_server();
        server
            .at(
                SERVICE_PATH,
                ServiceIface {
                    inner: inner.clone(),
                },
            )
            .await?;
        server
            .at(
                COLLECTION_PATH,
                CollectionIface {
                    inner: inner.clone(),
                },
            )
            .await?;
        server
            .at(
                DEFAULT_ALIAS_PATH,
                CollectionIface {
                    inner: inner.clone(),
                },
            )
            .await?;
        inner.sync_objects(false).await;

        let mut tasks = vec![tokio::spawn(watch_store(inner.clone()))];
        match DBusProxy::new(conn).await {
            Ok(dbus) => match dbus.receive_name_owner_changed().await {
                Ok(stream) => tasks.push(tokio::spawn(watch_disconnects(inner.clone(), stream))),
                Err(e) => tracing::warn!(error = %e, "secret service: no NameOwnerChanged"),
            },
            Err(e) => tracing::warn!(error = %e, "secret service: no bus proxy"),
        }
        let this = Self { inner, tasks };

        wait_listening(conn).await;
        let reply = conn
            .request_name_with_flags(BUS_NAME, RequestNameFlags::DO_NOT_QUEUE)
            .await;
        match reply {
            Ok(RequestNameReply::PrimaryOwner | RequestNameReply::AlreadyOwner) => {
                tracing::info!("secret service: serving {BUS_NAME}");
                Ok(this)
            }
            // zbus maps the `Exists` reply of a DoNotQueue request to `Error::NameTaken`.
            Ok(_) | Err(zbus::Error::NameTaken) => {
                let owner = describe_owner(conn, BUS_NAME).await;
                this.inner.remove_all().await;
                Err(StartError::NameTaken { owner })
            }
            Err(e) => {
                this.inner.remove_all().await;
                Err(e.into())
            }
        }
    }

    /// Releases the name and removes every object.
    pub async fn stop(mut self) {
        for t in self.tasks.drain(..) {
            t.abort();
        }
        let _ = self.inner.conn.release_name(BUS_NAME).await;
        self.inner.remove_all().await;
    }
}

impl Drop for SecretService {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

/// Waits until this connection answers method calls. zbus subscribes to them in a task that the first
/// `object_server()` starts; a call that arrives before that is dropped without a reply, and the
/// caller waits for good. So the name isn't taken before a call to ourselves came back.
async fn wait_listening(conn: &Connection) {
    let Some(us) = conn.unique_name() else { return };
    // A dropped ping never answers: ask again. 100 × 100 ms, far beyond any real start.
    for _ in 0..100 {
        let ping = conn.call_method(
            Some(us),
            SERVICE_PATH,
            Some("org.freedesktop.DBus.Peer"),
            "Ping",
            &(),
        );
        if let Ok(r) = tokio::time::timeout(std::time::Duration::from_millis(100), ping).await {
            if let Err(e) = r {
                tracing::warn!(error = %e, "secret service: the self-check call failed");
            }
            return;
        }
    }
    tracing::warn!("secret service: no answer to the self-check call");
}

async fn watch_store(inner: Arc<Inner>) {
    let mut rx = inner.store.state();
    let mut last = *rx.borrow_and_update();
    while rx.changed().await.is_ok() {
        let now = *rx.borrow_and_update();
        // The epoch, not the `unlocked` edge: a lock + unlock seen as one update still moves it.
        if now.epoch != last.epoch || now.unlocked != last.unlocked {
            inner.on_lock_change().await;
        } else if now.generation != last.generation {
            inner.sync_objects(true).await;
        }
        last = now;
    }
}

async fn watch_disconnects(inner: Arc<Inner>, mut stream: zbus::fdo::NameOwnerChangedStream) {
    while let Some(signal) = poll_fn(|cx| Pin::new(&mut stream).poll_next(cx)).await {
        let Ok(args) = signal.args() else { continue };
        let name = args.name().to_string();
        if name.starts_with(':') && args.new_owner().is_none() {
            inner.forget_connection(&name).await;
        }
    }
}
