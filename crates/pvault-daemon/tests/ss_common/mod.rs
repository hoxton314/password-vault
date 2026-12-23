//! Shared by the Secret Service tests: a private session bus and an in-memory [`KeyringStore`].
//! All data is synthetic.

#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pvault_core::secret::SecretBytes;
use pvault_daemon::secret_service::{
    Approval, ApprovalRequest, Attributes, CallerInfo, FailedWrite, ItemId, ItemMeta, ItemUpdate,
    KeyringSecret, KeyringStore, LiveApproval, NewItem, StoreError, StoreState,
};
use tokio::sync::watch;
use zbus::Connection;

/// A throwaway `dbus-daemon --session`, killed on drop.
pub struct PrivateBus {
    child: Child,
    pub address: String,
}

impl PrivateBus {
    /// `None` (with a note on stderr) when `dbus-daemon` is not installed, so the tests skip.
    pub fn start() -> Option<Self> {
        let spawned = Command::new("dbus-daemon")
            .args([
                "--config-file",
                concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/tests/support/private-bus.conf"
                ),
                "--nofork",
                "--nopidfile",
                "--print-address=1",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn();
        let mut child = match spawned {
            Ok(c) => c,
            Err(e) => {
                eprintln!("dbus-daemon not available ({e}): skipping this Secret Service test");
                return None;
            }
        };
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        Some(Self {
            child,
            address: line.trim().to_owned(),
        })
    }

    pub async fn connect(&self) -> Connection {
        zbus::connection::Builder::address(self.address.as_str())
            .build()
            .await
            .unwrap()
    }
}

impl Drop for PrivateBus {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// In-memory Keyring vault.
pub struct FakeStore {
    state: watch::Sender<StoreState>,
    items: Mutex<BTreeMap<ItemId, (ItemMeta, KeyringSecret)>>,
    /// D73: the items of the shared Keyring vault (the rest are the device's own).
    shared: Mutex<BTreeSet<ItemId>>,
    next: AtomicU64,
    /// The answer once the timeouts below are used up: approve (`true`) or refuse.
    pub approve_answer: AtomicBool,
    /// This many rounds end as `TimedOut` first (nobody touched).
    pub timeouts_first: AtomicU64,
    /// Every round ends as `TimedOut` (nobody ever touches).
    pub never_touched: AtomicBool,
    /// How long a timed-out round takes, in ms (a real one: the key's ~30 s).
    pub round_ms: AtomicU64,
    /// `approval_wait_limit` in ms (0 = the trait's default).
    pub wait_limit_ms: AtomicU64,
    /// Rounds running now (the prompt shown); back to 0 when a round's future is dropped.
    pub in_flight: Arc<AtomicU64>,
    pub approvals: Mutex<Vec<ApprovalRequest>>,
    /// Every write fails, as with a server that is away.
    pub server_away: AtomicBool,
    /// D123: the failed writes the owner was told about.
    pub failed: Mutex<Vec<(FailedWrite, String)>>,
    pub waiting: AtomicU64,
    /// The unlock nudge `caller_waiting` tells, like the daemon's bridge (unset: none).
    pub nudge: std::sync::OnceLock<pvault_daemon::nudge::Nudge>,
    /// Set by [`hold_next_list`](Self::hold_next_list): the next `list()` waits for it.
    list_hold: Mutex<Option<Arc<tokio::sync::Notify>>>,
    /// A `list()` is waiting on the hold now.
    pub list_held: AtomicBool,
    /// `list()` calls finished so far.
    pub list_calls: AtomicU64,
    /// D62: when set, an approving round waits for this (the touch) before it answers.
    pub touch: Mutex<Option<Arc<tokio::sync::Notify>>>,
    /// D62: while a round waits for the touch, confirm every content change as shown (a UI that
    /// updates the prompt in place); unset = a UI that ignores the updates.
    pub ack_updates: AtomicBool,
    /// D62: content changes seen by rounds waiting for the touch.
    pub updates: AtomicU64,
    /// D62: the live content of the latest round.
    pub live: Mutex<Option<LiveApproval>>,
    /// D62 review: an approving round reports its touch, then waits this long (ms) before it
    /// answers (a second touch making an approval key, or a wait for the vault client).
    pub post_touch_ms: AtomicU64,
}

/// Counts a running round; dropped with the round's future (= its prompt closes).
struct InFlight(Arc<AtomicU64>);

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

pub fn attrs(pairs: &[(&str, &str)]) -> Attributes {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

pub fn text(s: &str) -> KeyringSecret {
    KeyringSecret {
        value: SecretBytes::from_slice(s.as_bytes()),
        content_type: "text/plain".into(),
    }
}

const NOW: u64 = 1_763_200_000;

impl FakeStore {
    pub fn new(unlocked: bool) -> Arc<Self> {
        Arc::new(Self {
            state: watch::Sender::new(StoreState {
                unlocked,
                generation: 0,
                epoch: 0,
                read_only: false,
            }),
            items: Mutex::default(),
            shared: Mutex::default(),
            next: AtomicU64::new(1),
            approve_answer: AtomicBool::new(true),
            timeouts_first: AtomicU64::new(0),
            never_touched: AtomicBool::new(false),
            round_ms: AtomicU64::new(0),
            wait_limit_ms: AtomicU64::new(0),
            in_flight: Arc::default(),
            approvals: Mutex::default(),
            server_away: AtomicBool::new(false),
            failed: Mutex::default(),
            waiting: AtomicU64::new(0),
            nudge: std::sync::OnceLock::new(),
            list_hold: Mutex::default(),
            list_held: AtomicBool::new(false),
            list_calls: AtomicU64::new(0),
            touch: Mutex::default(),
            ack_updates: AtomicBool::new(false),
            updates: AtomicU64::new(0),
            live: Mutex::default(),
            post_touch_ms: AtomicU64::new(0),
        })
    }

    /// Like the daemon's bridge: every lock-state change bumps the epoch.
    pub fn unlock(&self) {
        self.state.send_modify(|s| {
            s.unlocked = true;
            s.epoch += 1;
        });
    }

    pub fn lock(&self) {
        self.state.send_modify(|s| {
            s.unlocked = false;
            s.epoch += 1;
        });
    }

    /// The next `list()` call (whoever makes it) waits until the returned `Notify` is notified.
    /// Lets a test park the service's lock watcher in a listing.
    pub fn hold_next_list(&self) -> Arc<tokio::sync::Notify> {
        let n = Arc::new(tokio::sync::Notify::new());
        *self.list_hold.lock().unwrap() = Some(n.clone());
        n
    }

    pub fn approvals(&self) -> usize {
        self.approvals.lock().unwrap().len()
    }

    /// Adds an item directly (as a sync from another device would), bumping the generation.
    pub fn insert(&self, label: &str, attributes: Attributes, secret: KeyringSecret) -> ItemId {
        let id = ItemId::new(format!("i{}", self.next.fetch_add(1, Ordering::SeqCst))).unwrap();
        let meta = ItemMeta {
            id: id.clone(),
            label: label.into(),
            attributes,
            created: NOW,
            modified: NOW,
        };
        self.items
            .lock()
            .unwrap()
            .insert(id.clone(), (meta, secret));
        self.state.send_modify(|s| s.generation += 1);
        id
    }

    /// D73: adds an item of the shared Keyring vault (as a sync would).
    pub fn insert_shared(
        &self,
        label: &str,
        attributes: Attributes,
        secret: KeyringSecret,
    ) -> ItemId {
        let id = self.insert(label, attributes, secret);
        self.shared.lock().unwrap().insert(id.clone());
        id
    }

    /// D73: what the bridge exposes: own items, then shared ones no own item hides (same
    /// attribute map).
    fn exposed(&self) -> Vec<ItemMeta> {
        let shared = self.shared.lock().unwrap().clone();
        let all = self.metas();
        let own_attrs: BTreeSet<_> = all
            .iter()
            .filter(|m| !shared.contains(&m.id))
            .map(|m| m.attributes.clone())
            .collect();
        all.into_iter()
            .filter(|m| !shared.contains(&m.id) || !own_attrs.contains(&m.attributes))
            .collect()
    }

    pub fn metas(&self) -> Vec<ItemMeta> {
        self.items
            .lock()
            .unwrap()
            .values()
            .map(|(m, _)| m.clone())
            .collect()
    }

    pub fn secret_of(&self, id: &ItemId) -> Vec<u8> {
        self.items.lock().unwrap()[id]
            .1
            .value
            .expose_secret()
            .to_vec()
    }

    fn check(&self) -> Result<(), StoreError> {
        if self.state.borrow().unlocked {
            Ok(())
        } else {
            Err(StoreError::Locked)
        }
    }
}

impl FakeStore {
    fn check_server(&self) -> Result<(), StoreError> {
        if self.server_away.load(Ordering::SeqCst) {
            return Err(StoreError::Failed("synthetic: no connection".into()));
        }
        Ok(())
    }
}

impl KeyringStore for FakeStore {
    fn write_failed(&self, _caller: &CallerInfo, write: FailedWrite, label: &str) {
        (self.failed.lock().unwrap()).push((write, label.to_owned()));
    }

    fn state(&self) -> watch::Receiver<StoreState> {
        self.state.subscribe()
    }

    async fn list(&self) -> Result<Vec<ItemMeta>, StoreError> {
        let hold = self.list_hold.lock().unwrap().take();
        if let Some(n) = hold {
            self.list_held.store(true, Ordering::SeqCst);
            n.notified().await;
            self.list_held.store(false, Ordering::SeqCst);
        }
        let r = self.check().map(|()| self.exposed());
        self.list_calls.fetch_add(1, Ordering::SeqCst);
        r
    }

    async fn list_own(&self) -> Result<Vec<ItemMeta>, StoreError> {
        self.check()?;
        let shared = self.shared.lock().unwrap().clone();
        Ok(self
            .metas()
            .into_iter()
            .filter(|m| !shared.contains(&m.id))
            .collect())
    }

    async fn is_shared(&self, id: &ItemId) -> bool {
        self.shared.lock().unwrap().contains(id)
    }

    async fn get_secret(&self, id: &ItemId) -> Result<KeyringSecret, StoreError> {
        self.check()?;
        self.items
            .lock()
            .unwrap()
            .get(id)
            .map(|(_, s)| s.clone_secret())
            .ok_or(StoreError::NotFound)
    }

    async fn create(&self, item: NewItem) -> Result<ItemMeta, StoreError> {
        self.check()?;
        self.check_server()?;
        let id = ItemId::new(format!("i{}", self.next.fetch_add(1, Ordering::SeqCst))).unwrap();
        let meta = ItemMeta {
            id: id.clone(),
            label: item.label,
            attributes: item.attributes,
            created: item.created.unwrap_or(NOW),
            modified: item.modified.unwrap_or(NOW),
        };
        self.items
            .lock()
            .unwrap()
            .insert(id, (meta.clone(), item.secret));
        Ok(meta)
    }

    async fn update(&self, id: &ItemId, update: ItemUpdate) -> Result<ItemMeta, StoreError> {
        self.check()?;
        self.check_server()?;
        if self.shared.lock().unwrap().contains(id) {
            // D73 copy-on-write, like the bridge: a new own item, the shared one unchanged.
            let (meta, secret) = {
                let items = self.items.lock().unwrap();
                let (m, s) = items.get(id).ok_or(StoreError::NotFound)?;
                (m.clone(), s.clone_secret())
            };
            return self
                .create(NewItem {
                    label: update.label.unwrap_or(meta.label),
                    attributes: update.attributes.unwrap_or(meta.attributes),
                    secret: update.secret.unwrap_or(secret),
                    created: Some(meta.created),
                    modified: Some(update.modified.unwrap_or(NOW + 1)),
                })
                .await;
        }
        let mut items = self.items.lock().unwrap();
        let (meta, secret) = items.get_mut(id).ok_or(StoreError::NotFound)?;
        if let Some(l) = update.label {
            meta.label = l;
        }
        if let Some(a) = update.attributes {
            meta.attributes = a;
        }
        if let Some(s) = update.secret {
            *secret = s;
        }
        meta.modified = update.modified.unwrap_or(NOW + 1);
        Ok(meta.clone())
    }

    async fn delete(&self, id: &ItemId) -> Result<(), StoreError> {
        self.check()?;
        self.check_server()?;
        if self.shared.lock().unwrap().contains(id) {
            return Err(StoreError::NotSupported("a shared keyring item"));
        }
        self.items
            .lock()
            .unwrap()
            .remove(id)
            .map(|_| ())
            .ok_or(StoreError::NotFound)
    }

    async fn approve(&self, request: ApprovalRequest) -> Approval {
        let live = request.live.clone();
        *self.live.lock().unwrap() = live.clone();
        self.approvals.lock().unwrap().push(request);
        self.in_flight.fetch_add(1, Ordering::SeqCst);
        let _round = InFlight(self.in_flight.clone());
        let timed_out = self.never_touched.load(Ordering::SeqCst)
            || self
                .timeouts_first
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok();
        if timed_out {
            tokio::time::sleep(Duration::from_millis(self.round_ms.load(Ordering::SeqCst))).await;
            return Approval::TimedOut;
        }
        let touch = self.touch.lock().unwrap().clone();
        if let Some(touch) = touch {
            let mut changes = live.as_ref().map(LiveApproval::changes);
            loop {
                tokio::select! {
                    () = touch.notified() => break,
                    Ok(()) = async {
                        match &mut changes {
                            Some(c) => c.changed().await,
                            None => std::future::pending().await,
                        }
                    } => {
                        self.updates.fetch_add(1, Ordering::SeqCst);
                        if self.ack_updates.load(Ordering::SeqCst)
                            && let Some(l) = &live
                        {
                            l.shown(l.current().0);
                        }
                    }
                }
            }
        }
        if self.approve_answer.load(Ordering::SeqCst) {
            // Like the daemon's ceremony: the touch is reported when the assertion completes.
            if let Some(l) = &live {
                l.touched(tokio::time::Instant::now());
            }
            let post = self.post_touch_ms.load(Ordering::SeqCst);
            if post > 0 {
                tokio::time::sleep(Duration::from_millis(post)).await;
            }
            Approval::Approved
        } else {
            Approval::Refused
        }
    }

    fn approval_wait_limit(&self) -> Duration {
        match self.wait_limit_ms.load(Ordering::SeqCst) {
            0 => pvault_daemon::secret_service::DEFAULT_APPROVAL_WAIT_LIMIT,
            ms => Duration::from_millis(ms),
        }
    }

    fn caller_waiting(&self, caller: &pvault_daemon::secret_service::CallerInfo, _wants: &str) {
        self.waiting.fetch_add(1, Ordering::SeqCst);
        if let Some(n) = self.nudge.get() {
            n.waiting(pvault_daemon::nudge::secret_service_app(caller));
        }
    }
}
