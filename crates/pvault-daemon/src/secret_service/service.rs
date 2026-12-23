//! Shared state ([`Inner`]) and the `org.freedesktop.Secret.Service` / `.Session` objects.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use pvault_core::secret::SecretBytes;
use tokio::sync::{Notify, oneshot, watch};
use zbus::message::Header;
use zbus::object_server::SignalEmitter;
use zbus::{Connection, ObjectServer, OwnedObjectPath, OwnedVariant, Variant, interface};

use super::caller::{self, CallerInfo, HashCache};
use super::collection::CollectionIface;
use super::dh::{self, DhError};
use super::index::{IndexKey, LockedIndex};
use super::item::ItemIface;
use super::prompt::{PromptAction, PromptIface};
use super::store::{
    Access, Approval, ApprovalPart, ApprovalRequest, Attributes, DynStore, FailedWrite, ItemId,
    ItemMeta, ItemUpdate, KeyringSecret, LiveApproval, LiveSource, NewItem, TEXT_PLAIN, matches,
};
use super::wire::{
    ALGO_DH, ALGO_PLAIN, COLLECTION_PATH, DEFAULT_ALIAS_PATH, NO_OBJECT, PROMPT_PREFIX,
    SESSION_PREFIX, Secret, SsError,
};

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

pub(crate) fn path(s: &str) -> OwnedObjectPath {
    OwnedObjectPath::try_from(s.to_owned()).expect("static object path is valid")
}

pub(crate) fn no_object() -> OwnedObjectPath {
    path(NO_OBJECT)
}

/// Prompts one connection may have open at once (a same-uid process could otherwise queue
/// thousands of approval requests for the moment the vault unlocks).
const MAX_PROMPTS_PER_CONNECTION: usize = 16;

/// What one D-Bus connection may do (P3B-4, P3B-5): kept per connection only, tied to the lock
/// epoch it was given in, and scoped to the items and access kind the owner saw. Item ids are the
/// public (D-Bus) ids.
#[derive(Default)]
struct Grants {
    epoch: u64,
    read_all: bool,
    read: HashSet<ItemId>,
    write: HashSet<ItemId>,
    delete: HashSet<ItemId>,
}

impl Grants {
    fn allows(&self, access: Access, id: Option<&ItemId>) -> bool {
        match (access, id) {
            (Access::Read, None) => self.read_all,
            (Access::Read, Some(id)) => self.read_all || self.read.contains(id),
            (Access::Write, Some(id)) => self.write.contains(id),
            (Access::Delete, Some(id)) => self.delete.contains(id),
            // A create is never pre-approved: each new item is its own approval.
            (Access::Create, _) | (Access::Write | Access::Delete, None) => false,
        }
    }
}

/// What a prompt asks for, decided when the vault is unlocked.
#[derive(Clone)]
pub(crate) struct Ask {
    pub(crate) access: Access,
    /// Public ids (empty for a create, or for the whole keyring).
    pub(crate) ids: Vec<ItemId>,
    /// An `Unlock` of the collection: read every item.
    pub(crate) whole: bool,
    /// Labels to show.
    pub(crate) labels: Vec<String>,
}

/// State shared by every object of the service.
pub(crate) struct Inner {
    pub(crate) store: Arc<dyn DynStore>,
    pub(crate) conn: Connection,
    pub(crate) our_uid: u32,
    pub(crate) label: String,
    pub(crate) index_path: Option<PathBuf>,
    key: IndexKey,
    sessions: Mutex<HashMap<String, SessionEntry>>,
    /// Sessions opened so far, `plain` and DH (for tests and the log; no secrets).
    pub(crate) sessions_opened: SessionCounts,
    prompts: Mutex<HashMap<String, (String, Arc<Notify>)>>,
    callers: Mutex<HashMap<String, Arc<CallerInfo>>>,
    grants: Mutex<HashMap<String, Grants>>,
    approval_gate: tokio::sync::Mutex<()>,
    /// D62: the batch each app has waiting for (or showing) its prompt, and the follow-on windows.
    batches: Mutex<Batches>,
    /// D62 timings.
    pub(crate) times: BatchTimes,
    pub(crate) index: Mutex<LockedIndex>,
    /// Public id → the store's id, refreshed from every listing.
    ids: Mutex<HashMap<ItemId, ItemId>>,
    registered: tokio::sync::Mutex<BTreeSet<ItemId>>,
    next: AtomicU64,
    hashes: Arc<HashCache>,
    /// [`Config::approval_round_min`](super::Config::approval_round_min).
    pub(crate) approval_round_min: Duration,
}

impl Inner {
    pub(crate) fn new(
        store: Arc<dyn DynStore>,
        conn: Connection,
        our_uid: u32,
        label: String,
        index_path: Option<PathBuf>,
        key: IndexKey,
        index: LockedIndex,
    ) -> Self {
        Self {
            store,
            conn,
            our_uid,
            label,
            index_path,
            key,
            sessions: Mutex::default(),
            sessions_opened: SessionCounts::default(),
            prompts: Mutex::default(),
            callers: Mutex::default(),
            grants: Mutex::default(),
            approval_gate: tokio::sync::Mutex::new(()),
            batches: Mutex::default(),
            times: BatchTimes::default(),
            index: Mutex::new(index),
            ids: Mutex::default(),
            registered: tokio::sync::Mutex::default(),
            next: AtomicU64::new(1),
            hashes: Arc::default(),
            approval_round_min: super::Config::default().approval_round_min,
        }
    }

    pub(crate) fn unlocked(&self) -> bool {
        self.store.state().borrow().unlocked
    }

    fn state(&self) -> super::store::StoreState {
        *self.store.state().borrow()
    }

    pub(crate) async fn wait_unlocked(&self) {
        let mut rx = self.store.state();
        let _ = rx.wait_for(|s| s.unlocked).await;
    }

    /// D63: waits until items can be written and approvals asked ([`StoreState::writable`]), or
    /// the Keyring closes.
    ///
    /// [`StoreState::writable`]: super::store::StoreState::writable
    async fn wait_writable_or_closed(&self) {
        let mut rx = self.store.state();
        let _ = rx.wait_for(|s| s.writable() || !s.unlocked).await;
    }

    fn next_id(&self) -> u64 {
        self.next.fetch_add(1, Ordering::Relaxed)
    }

    // --- ids --------------------------------------------------------------------------------

    /// The public (D-Bus) id of a store item: keyed per install, so the on-disk index holds no
    /// vault item ids (P3B-13).
    pub(crate) fn public_id(&self, store_id: &ItemId) -> ItemId {
        self.key.public_id(store_id)
    }

    /// Every item, with public ids (and the id map refreshed).
    pub(crate) async fn list(&self) -> Result<Vec<ItemMeta>, SsError> {
        let items = self.store.list().await?;
        let mut map = HashMap::with_capacity(items.len());
        let out = items
            .into_iter()
            .map(|mut m| {
                let public = self.public_id(&m.id);
                map.insert(public.clone(), std::mem::replace(&mut m.id, public));
                m
            })
            .collect();
        *lock(&self.ids) = map;
        Ok(out)
    }

    /// The store's id for a public id.
    pub(crate) async fn store_id(&self, public: &ItemId) -> Result<ItemId, SsError> {
        if let Some(id) = lock(&self.ids).get(public) {
            return Ok(id.clone());
        }
        self.list().await?;
        lock(&self.ids)
            .get(public)
            .cloned()
            .ok_or_else(|| SsError::NoSuchObject(format!("no item {public}")))
    }

    /// D73: whether the public id is an item of the shared Keyring vault (`false` when unknown).
    pub(crate) async fn is_shared(&self, public: &ItemId) -> bool {
        match self.store_id(public).await {
            Ok(id) => self.store.is_shared(&id).await,
            Err(_) => false,
        }
    }

    pub(crate) async fn get_secret(&self, public: &ItemId) -> Result<KeyringSecret, SsError> {
        let id = self.store_id(public).await?;
        Ok(self.store.get_secret(&id).await?)
    }

    // --- callers and approvals --------------------------------------------------------------

    /// The caller of a method call, identified once per connection. Refuses other uids.
    pub(crate) async fn caller(&self, hdr: &Header<'_>) -> Result<Arc<CallerInfo>, SsError> {
        let sender = hdr
            .sender()
            .ok_or_else(|| SsError::AccessDenied("message has no sender".into()))?
            .to_string();
        self.caller_by_name(&sender).await
    }

    pub(crate) async fn caller_by_name(&self, sender: &str) -> Result<Arc<CallerInfo>, SsError> {
        if let Some(c) = lock(&self.callers).get(sender) {
            return Ok(c.clone());
        }
        let info = caller::identify(&self.conn, sender, self.our_uid, self.hashes.clone()).await?;
        if info.uid != Some(self.our_uid) {
            return Err(SsError::AccessDenied("caller runs as another user".into()));
        }
        let info = Arc::new(info);
        lock(&self.callers).insert(sender.to_owned(), info.clone());
        Ok(info)
    }

    /// Identifies the connection `info.bus_name` as `info` (tests: another app).
    pub(crate) fn set_caller(&self, info: CallerInfo) {
        lock(&self.callers).insert(info.bus_name.clone(), Arc::new(info));
    }

    /// Whether `c`'s connection may do `access` on `id` (`None` = the whole keyring, read only):
    /// the Keyring is open (writes: and not read-only, D63), and an approval for exactly that was
    /// given in this lock epoch, or (D63) `c`'s app is remembered for it.
    pub(crate) fn allowed(&self, c: &CallerInfo, access: Access, id: Option<&ItemId>) -> bool {
        let st = self.state();
        if !st.unlocked || (st.read_only && access != Access::Read) {
            return false;
        }
        self.granted(c, st.epoch, access, id) || self.remembered(c, access, id)
    }

    /// The per-connection approval part of [`allowed`](Self::allowed).
    fn granted(&self, c: &CallerInfo, epoch: u64, access: Access, id: Option<&ItemId>) -> bool {
        lock(&self.grants)
            .get(&c.bus_name)
            .is_some_and(|g| g.epoch == epoch && g.allows(access, id))
    }

    /// D63: whether `c`'s app is remembered for `access` to the item `id` (public id). Never for
    /// the whole keyring as such, nor a create.
    fn remembered(&self, c: &CallerInfo, access: Access, id: Option<&ItemId>) -> bool {
        let Some(public) = id else { return false };
        if access == Access::Create {
            return false;
        }
        let Some(store_id) = lock(&self.ids).get(public).cloned() else {
            return false;
        };
        self.store.remembered(c, access, &store_id)
    }

    /// D63: a remembered app asks for items it is remembered for (or the whole keyring, every item
    /// of which it is remembered for): recorded as a yes for this connection, with no touch, and
    /// logged. Returns the epoch, or `None` when a touch is needed.
    async fn remembered_shortcut(&self, c: &CallerInfo, ask: &Ask) -> Option<u64> {
        if ask.access == Access::Create {
            return None;
        }
        let ids: Vec<ItemId> = if ask.whole {
            self.list().await.ok()?.into_iter().map(|m| m.id).collect()
        } else {
            ask.ids.clone()
        };
        let st = self.state();
        if ids.is_empty() || !st.unlocked || (st.read_only && ask.access != Access::Read) {
            return None;
        }
        let mut by_memory = Vec::new();
        for id in &ids {
            if self.granted(c, st.epoch, ask.access, Some(id)) {
                continue;
            }
            if !self.remembered(c, ask.access, Some(id)) {
                return None;
            }
            by_memory.push(id.clone());
        }
        let narrowed = Ask {
            access: ask.access,
            ids,
            whole: false,
            labels: Vec::new(),
        };
        if !self.grant(c, st.epoch, &narrowed) {
            return None;
        }
        // A Forget between the check and the grant: its revoke may have run before the grant, so
        // check again (the keep forgets before it revokes).
        if !by_memory
            .iter()
            .all(|id| self.remembered(c, ask.access, Some(id)))
        {
            self.revoke(c);
            return None;
        }
        if !by_memory.is_empty() {
            tracing::info!(
                app = %c.display_name(),
                access = ask.access.verb(),
                count = by_memory.len(),
                "secret service: access allowed without a touch (remembered app, D63)"
            );
        }
        Some(st.epoch)
    }

    /// D63: offers a touch-approved `ask` to the store to remember for `c`'s app (store ids).
    fn remember(&self, c: &CallerInfo, ask: &Ask) {
        if ask.access == Access::Create {
            // Recorded by `grant_created`, once the item exists.
            return;
        }
        let store_ids: Vec<ItemId> = {
            let ids = lock(&self.ids);
            if ask.whole {
                ids.values().cloned().collect()
            } else {
                ask.ids.iter().filter_map(|p| ids.get(p).cloned()).collect()
            }
        };
        if !store_ids.is_empty() {
            self.store.remember(c, ask.access, &store_ids);
        }
    }

    /// Whether every one of `ids` is allowed (and `whole` → the whole keyring).
    pub(crate) fn allowed_all(&self, c: &CallerInfo, ask: &Ask) -> bool {
        if ask.whole {
            return self.allowed(c, Access::Read, None);
        }
        !ask.ids.is_empty()
            && ask
                .ids
                .iter()
                .all(|id| self.allowed(c, ask.access, Some(id)))
    }

    /// Records a yes for `c`'s connection, if the epoch is still `epoch`.
    fn grant(&self, c: &CallerInfo, epoch: u64, ask: &Ask) -> bool {
        let st = self.state();
        if !st.unlocked || st.epoch != epoch {
            return false;
        }
        let mut all = lock(&self.grants);
        let g = all.entry(c.bus_name.clone()).or_default();
        if g.epoch != epoch {
            *g = Grants {
                epoch,
                ..Grants::default()
            };
        }
        if ask.whole {
            g.read_all = true;
        }
        let set = match ask.access {
            Access::Read => &mut g.read,
            // A create's yes is recorded by `grant_created` once the item exists.
            Access::Write | Access::Create => &mut g.write,
            Access::Delete => &mut g.delete,
        };
        set.extend(ask.ids.iter().cloned());
        true
    }

    /// A create was approved and done: the connection may change (not read) that one item. With
    /// D63 on, the app is remembered as the item's owner.
    pub(crate) fn grant_created(&self, c: &CallerInfo, epoch: u64, id: &ItemId) {
        let ask = Ask {
            access: Access::Write,
            ids: vec![id.clone()],
            whole: false,
            labels: Vec::new(),
        };
        self.grant(c, epoch, &ask);
        let store_id = lock(&self.ids).get(id).cloned();
        if let Some(store_id) = store_id {
            self.store.remember(c, Access::Create, &[store_id]);
        }
    }

    /// Asks the owner (approvals are serialised here and daemon-wide in the bridge), records a yes
    /// for this connection. Returns the epoch the yes belongs to.
    ///
    /// D62, one touch per app: the request joins its app's batch (same pid + exe, any of its
    /// connections) while that batch waits for its turn or its prompt is open, and one touch
    /// approves the whole batch; a Deny/Cancel, a timeout or a lock refuses all of it. The first
    /// request of a batch waits [`BatchTimes::collect`] before the prompt shows. A request that
    /// joins an open prompt changes it in place, and the touch covers it only if a UI confirmed
    /// showing it at least [`BatchTimes::shown_min`] before the touch completed; otherwise it gets
    /// the follow-on or a new prompt. For [`BatchTimes::follow_on`] after a touch, a request of the
    /// same connection, of an access kind that touch approved (never a create), in the same lock
    /// epoch, is allowed without a touch (logged). Each yes is recorded per connection.
    ///
    /// A round that times out (nobody touched, nobody refused) is asked again, with a new prompt
    /// and a new countdown, until the store's [`approval_wait_limit`] has passed in total: libsecret
    /// callers wait for `Completed` with no limit of their own, and Chromium/Edge throw away their
    /// encrypted cookies when the Safe Storage prompt is dismissed. Any other end stops at once: a
    /// touch, a Deny/Cancel, a wrong PIN, the vault locking (also seen here as a changed epoch).
    /// The caller's `Dismiss()` or disconnect drops this future: it leaves the batch, and a batch
    /// nobody waits for any more closes its prompt. This service's gate is held over every round
    /// of a batch, so other apps' batches queue behind it; the daemon-wide gate is taken per round,
    /// so an ssh-agent approval can go between two rounds.
    ///
    /// [`approval_wait_limit`]: super::KeyringStore::approval_wait_limit
    pub(crate) async fn approve(self: &Arc<Self>, c: &Arc<CallerInfo>, ask: &Ask) -> Option<u64> {
        loop {
            if let Some(epoch) = self.remembered_shortcut(c, ask).await {
                return Some(epoch);
            }
            let st = self.state();
            if st.unlocked && st.read_only {
                // D63: the Keyring is open but the vault is locked. A touch (and a write) needs
                // the vault: wait for the owner to unlock it, as a locked keyring waits.
                let wants = match ask.access {
                    Access::Read => "to read keyring secrets",
                    Access::Write | Access::Create => "to save a keyring secret",
                    Access::Delete => "to delete a keyring secret",
                };
                self.store.caller_waiting(c, wants);
                self.wait_writable_or_closed().await;
                continue;
            }
            let waiting = {
                let st = self.state();
                if !st.unlocked {
                    return None;
                }
                let mut all = lock(&self.batches);
                if ask.access != Access::Create && self.allowed_all(c, ask) {
                    return Some(st.epoch);
                }
                if self.follow_on(&all, c, ask, st.epoch) {
                    return Some(st.epoch);
                }
                let (tx, rx) = oneshot::channel();
                let key = app_key(c);
                let open = all.open.get(&key).filter(|b| b.epoch == st.epoch).cloned();
                let batch = match open {
                    Some(b) => {
                        b.join(c, ask, tx);
                        b
                    }
                    None => {
                        let b = Arc::new(Batch::new(key.clone(), st.epoch, c.clone()));
                        // Joined before the driver runs: it ends a batch nobody waits for.
                        b.join(c, ask, tx);
                        all.open.insert(key, b.clone());
                        tokio::spawn(self.clone().drive(b.clone()));
                        b
                    }
                };
                Waiting { rx, batch }
            };
            match waiting.outcome().await {
                Some(Outcome::Granted(epoch)) => return Some(epoch),
                Some(Outcome::Retry) => {}
                Some(Outcome::Refused) | None => return None,
            }
        }
    }

    /// Whether `c`'s follow-on window allows `ask` now (D62); if so, records the yes and logs it.
    fn follow_on(&self, all: &Batches, c: &CallerInfo, ask: &Ask, epoch: u64) -> bool {
        let Some(f) = all.follow.get(&c.bus_name) else {
            return false;
        };
        if f.epoch != epoch
            || tokio::time::Instant::now() >= f.until
            || !f.kinds.covers(ask)
            || !self.grant(c, epoch, ask)
        {
            return false;
        }
        let count = if ask.whole {
            ask.labels.len()
        } else {
            ask.ids.len()
        };
        tracing::info!(
            app = %c.display_name(),
            access = ask.access.verb(),
            count,
            "secret service: access allowed without a touch (follow-on after the app's touch)"
        );
        true
    }

    /// Runs one app's batch to its end (D62).
    async fn drive(self: Arc<Self>, batch: Arc<Batch>) {
        let answer = self.run_batch(&batch).await;
        self.finish(&batch, answer);
    }

    async fn run_batch(&self, batch: &Arc<Batch>) -> Approval {
        tokio::select! {
            () = tokio::time::sleep(self.times.collect) => {}
            () = batch.all_left() => return Approval::Refused,
        }
        let _gate = tokio::select! {
            g = self.approval_gate.lock() => g,
            () = batch.all_left() => return Approval::Refused,
        };
        let st = self.state();
        if !st.unlocked || st.epoch != batch.epoch {
            return Approval::Refused;
        }
        // Requests something else allowed while this batch waited (the same items) need no touch.
        batch.settle(|m| m.ask.access != Access::Create && self.allowed_all(&m.caller, &m.ask));
        tokio::select! {
            a = self.approve_rounds(batch) => a,
            () = batch.all_left() => Approval::Refused,
        }
    }

    /// The rounds of one batch's approval (see [`approve`](Self::approve)). A round ending after
    /// the lock epoch moved ends the request.
    async fn approve_rounds(&self, batch: &Arc<Batch>) -> Approval {
        let c = &batch.caller;
        let limit = self.store.approval_wait_limit();
        let started = tokio::time::Instant::now();
        let mut round: u32 = 1;
        loop {
            let left = limit.saturating_sub(started.elapsed());
            if left.is_zero() {
                return Approval::TimedOut;
            }
            let Some(request) = batch.start_round() else {
                return Approval::Refused;
            };
            let round_started = tokio::time::Instant::now();
            // The cap is for the whole request: the last round is cut short (dropping the store's
            // future closes its prompt).
            let answer = tokio::time::timeout(left, self.store.approve(request))
                .await
                .unwrap_or(Approval::TimedOut);
            if answer != Approval::TimedOut {
                return answer;
            }
            let pause = self
                .approval_round_min
                .saturating_sub(round_started.elapsed());
            if !pause.is_zero() {
                tokio::time::sleep(pause.min(limit.saturating_sub(started.elapsed()))).await;
            }
            let now = self.state();
            if !now.unlocked || now.epoch != batch.epoch {
                return Approval::Refused;
            }
            if started.elapsed() >= limit {
                tracing::info!(app = %c.display_name(), rounds = round, "secret service: approval wait limit reached");
                return Approval::TimedOut;
            }
            round += 1;
            tracing::info!(app = %c.display_name(), round, "secret service: no touch yet, asking again");
        }
    }

    /// A batch ended with `answer`: records the yes of every request the touch covered (per
    /// connection), opens their follow-on windows, and tells every request how it went.
    ///
    /// Both are measured from the moment the approving touch completed, as the store reported it
    /// ([`LiveApproval::touched`]), not from now: an approval-key creation (a second touch) or a
    /// wait for the vault client can come between the two.
    fn finish(&self, batch: &Arc<Batch>, answer: Approval) {
        let now = tokio::time::Instant::now();
        let mut all = lock(&self.batches);
        if all
            .open
            .get(&batch.key)
            .is_some_and(|b| Arc::ptr_eq(b, batch))
        {
            all.open.remove(&batch.key);
        }
        let (members, covered, asked, touched) = {
            let mut st = lock(&batch.st);
            st.open = false;
            let touched = st.touched.map_or(now, |t| t.min(now));
            let covered = st.covered(touched, self.times.shown_min);
            (std::mem::take(&mut st.members), covered, st.asked, touched)
        };
        let members: Vec<Member> = members.into_iter().filter(|m| !m.tx.is_closed()).collect();
        if members.is_empty() {
            return;
        }
        if !asked {
            // Ended before any prompt (everyone left, or the vault locked, as a request joined):
            // whoever is still there starts over.
            for m in members {
                let _ = m.tx.send(Outcome::Retry);
            }
            return;
        }
        let st = self.state();
        if answer != Approval::Approved || !st.unlocked || st.epoch != batch.epoch {
            tracing::info!(app = %batch.caller.display_name(), answer = ?answer, requests = members.len(), "secret service: access refused");
            for m in members {
                let _ = m.tx.send(Outcome::Refused);
            }
            return;
        }
        let epoch = batch.epoch;
        let mut kinds: HashMap<String, Kinds> = HashMap::new();
        let mut verbs: Vec<&'static str> = Vec::new();
        let mut later = Vec::new();
        let mut granted = 0usize;
        for m in members {
            if m.revision <= covered && self.grant(&m.caller, epoch, &m.ask) {
                // D63: a touch approved it; the store may remember it for the app.
                self.remember(&m.caller, &m.ask);
                kinds
                    .entry(m.caller.bus_name.clone())
                    .or_default()
                    .add(&m.ask);
                if !verbs.contains(&m.ask.access.verb()) {
                    verbs.push(m.ask.access.verb());
                }
                granted += 1;
                let _ = m.tx.send(Outcome::Granted(epoch));
            } else {
                later.push(m);
            }
        }
        tracing::info!(app = %batch.caller.display_name(), access = %verbs.join("+"), requests = granted, "secret service: access approved");
        let until = touched + self.times.follow_on;
        for (conn, kinds) in kinds {
            all.follow.insert(
                conn,
                FollowOn {
                    epoch,
                    until,
                    kinds,
                },
            );
        }
        for m in later {
            let out = if self.follow_on(&all, &m.caller, &m.ask, epoch) {
                Outcome::Granted(epoch)
            } else {
                tracing::info!(app = %m.caller.display_name(), access = m.ask.access.verb(), "secret service: request joined too late for the touch, asking again");
                Outcome::Retry
            };
            let _ = m.tx.send(out);
        }
    }

    /// Withdraws a caller's approvals (its own `Lock` call).
    pub(crate) fn revoke(&self, c: &CallerInfo) {
        lock(&self.batches).follow.remove(&c.bus_name);
        lock(&self.grants).remove(&c.bus_name);
    }

    /// D63: the owner forgot the remembered app `program`: every connection of it (by
    /// [`CallerInfo::remember_identity`]) loses its approvals and follow-on window now, so a
    /// long-lived connection can't keep reading through what it got as a remembered app.
    pub(crate) fn revoke_app(&self, program: &str) {
        let names: Vec<String> = lock(&self.callers)
            .iter()
            .filter(|(_, c)| {
                c.remember_identity()
                    .is_ok_and(|who| who.program == program)
            })
            .map(|(n, _)| n.clone())
            .collect();
        let mut batches = lock(&self.batches);
        let mut grants = lock(&self.grants);
        for n in &names {
            batches.follow.remove(n);
            grants.remove(n);
        }
    }

    /// The lock state moved: withdraws every approval that doesn't belong to the current unlock.
    /// One given in this unlock stays: the watcher that calls this runs concurrently with prompts
    /// waiting for the same unlock, and can come after one of them recorded its yes (the caller's
    /// next `GetSecrets` was then refused, 2026-11-16). Every use checks the epoch again, so an
    /// approval of an earlier unlock never counts, whenever this runs.
    pub(crate) fn drop_stale_approvals(&self) {
        let st = self.state();
        lock(&self.batches)
            .follow
            .retain(|_, f| st.unlocked && f.epoch == st.epoch);
        lock(&self.grants).retain(|_, g| st.unlocked && g.epoch == st.epoch);
    }

    /// A connection went away: its sessions, prompts and per-connection approval go with it.
    pub(crate) async fn forget_connection(&self, name: &str) {
        lock(&self.callers).remove(name);
        lock(&self.batches).follow.remove(name);
        lock(&self.grants).remove(name);
        let sessions: Vec<String> = {
            let mut s = lock(&self.sessions);
            let gone: Vec<String> = s
                .iter()
                .filter(|(_, e)| e.owner == name)
                .map(|(p, _)| p.clone())
                .collect();
            for p in &gone {
                s.remove(p);
            }
            gone
        };
        for p in sessions {
            let _ = self
                .conn
                .object_server()
                .remove::<SessionIface, _>(p.as_str())
                .await;
        }
        let prompts: Vec<(String, Arc<Notify>)> = lock(&self.prompts)
            .iter()
            .filter(|(_, (o, _))| o == name)
            .map(|(p, (_, n))| (p.clone(), n.clone()))
            .collect();
        for (p, n) in prompts {
            n.notify_one();
            self.drop_prompt(&p).await;
        }
    }

    // --- items ------------------------------------------------------------------------------

    pub(crate) fn item_path(id: &ItemId) -> OwnedObjectPath {
        path(&format!("{COLLECTION_PATH}/{id}"))
    }

    pub(crate) fn id_of(p: &str) -> Option<ItemId> {
        let rest = p
            .strip_prefix(COLLECTION_PATH)
            .or_else(|| p.strip_prefix(DEFAULT_ALIAS_PATH))?
            .strip_prefix('/')?;
        ItemId::new(rest).ok()
    }

    pub(crate) fn is_collection(p: &str) -> bool {
        p == COLLECTION_PATH || p == DEFAULT_ALIAS_PATH
    }

    pub(crate) async fn is_known_item(&self, id: &ItemId) -> bool {
        self.registered.lock().await.contains(id)
    }

    pub(crate) async fn meta(&self, id: &ItemId) -> Result<ItemMeta, SsError> {
        let items = self.list().await?;
        items
            .into_iter()
            .find(|m| &m.id == id)
            .ok_or_else(|| SsError::NoSuchObject(format!("no item {id}")))
    }

    /// Ids matching `query`. Locked: from the on-disk index; with no index at all this is
    /// `IsLocked`, never "nothing found" (see `index.rs`).
    pub(crate) async fn search(&self, query: &Attributes) -> Result<Vec<ItemId>, SsError> {
        if self.unlocked() {
            let items = self.list().await?;
            return Ok(items
                .into_iter()
                .filter(|m| matches(&m.attributes, query))
                .map(|m| m.id)
                .collect());
        }
        let idx = lock(&self.index);
        if !idx.known {
            return Err(SsError::IsLocked(
                "the vault is locked and its items are not known yet; unlock it".into(),
            ));
        }
        Ok(idx.search(&self.key, query))
    }

    // --- sessions and secrets ---------------------------------------------------------------

    pub(crate) async fn open_session(
        &self,
        owner: &str,
        key: Option<dh::SessionKey>,
        server: &ObjectServer,
        self_arc: Arc<Inner>,
    ) -> Result<OwnedObjectPath, SsError> {
        let p = format!("{SESSION_PREFIX}s{}", self.next_id());
        let obj = path(&p);
        server
            .at(
                p.as_str(),
                SessionIface {
                    inner: self_arc,
                    path: p.clone(),
                },
            )
            .await?;
        let counter = if key.is_some() {
            &self.sessions_opened.dh
        } else {
            &self.sessions_opened.plain
        };
        counter.fetch_add(1, Ordering::Relaxed);
        lock(&self.sessions).insert(
            p,
            SessionEntry {
                owner: owner.to_owned(),
                key: key.map(Arc::new),
            },
        );
        Ok(obj)
    }

    pub(crate) fn check_session(&self, sender: &str, session: &str) -> Result<(), SsError> {
        self.session_key(sender, session).map(|_| ())
    }

    /// The caller's session: `None` for `plain`, the AES key for DH. Only the connection that
    /// opened a session may use it.
    fn session_key(
        &self,
        sender: &str,
        session: &str,
    ) -> Result<Option<Arc<dh::SessionKey>>, SsError> {
        match lock(&self.sessions).get(session) {
            Some(e) if e.owner == sender => Ok(e.key.clone()),
            _ => Err(SsError::NoSession(format!("no session {session}"))),
        }
    }

    /// A `Secret` from a caller, through its session (`plain`, or DH: AES-128-CBC with the IV in
    /// `parameters`).
    pub(crate) fn decode(&self, sender: &str, mut s: Secret) -> Result<KeyringSecret, SsError> {
        let value = match self.session_key(sender, s.session.as_str())? {
            None => {
                if !s.parameters.is_empty() {
                    return Err(SsError::InvalidArgs(
                        "plain sessions take no parameters".into(),
                    ));
                }
                SecretBytes::from_vec(std::mem::take(&mut s.value))
            }
            Some(key) => key
                .decrypt(&s.parameters, &s.value)
                .map_err(|e| SsError::InvalidArgs(format!("the secret: {e}")))?,
        };
        let content_type = if s.content_type.is_empty() {
            TEXT_PLAIN.to_owned()
        } else {
            std::mem::take(&mut s.content_type)
        };
        Ok(KeyringSecret {
            value,
            content_type,
        })
    }

    pub(crate) fn encode(
        &self,
        sender: &str,
        session: &OwnedObjectPath,
        k: KeyringSecret,
    ) -> Result<Secret, SsError> {
        let (parameters, value) = match self.session_key(sender, session.as_str())? {
            None => (Vec::new(), k.value.expose_secret().to_vec()),
            Some(key) => key
                .encrypt(k.value.expose_secret())
                .map_err(|e| SsError::Failed(format!("couldn't encrypt the secret: {e}")))?,
        };
        Ok(Secret {
            session: session.clone(),
            parameters,
            value,
            content_type: k.content_type,
        })
    }

    // --- writes -----------------------------------------------------------------------------

    /// The existing item a `CreateItem(replace = true)` would replace (public id), if any.
    ///
    /// Like gnome-keyring (`collection_find_matching_item` → `gkm_secret_fields_match`), an item
    /// matches when it has **every** attribute of the request; extra attributes on the stored item
    /// don't matter. gnome-keyring adds `xdg:schema=org.freedesktop.Secret.Generic` to items stored
    /// without a schema, so items imported from it carry that pair while clients such as `gh`
    /// (go-keyring) replace with `{service, username}` only; an exact comparison created a second
    /// copy instead (the desktop, 2026-11-16). An exact match wins, then the most recently modified.
    /// SPEC-DEVIATION (gnome-keyring compatibility): a request with no attributes never replaces
    /// (gnome-keyring would replace an arbitrary item).
    pub(crate) async fn replace_target(
        &self,
        attributes: &Attributes,
        replace: bool,
    ) -> Result<Option<ItemMeta>, SsError> {
        if !replace || attributes.is_empty() {
            return Ok(None);
        }
        Ok(pick_replace_target(self.list().await?, attributes))
    }

    /// Hands on the result of a write of `caller`; one that failed because of the vault or the server
    /// is reported to the owner ([`KeyringStore::write_failed`](super::KeyringStore::write_failed)).
    pub(crate) fn written<T>(
        &self,
        caller: &CallerInfo,
        write: FailedWrite,
        label: &str,
        result: Result<T, SsError>,
    ) -> Result<T, SsError> {
        if let Err(SsError::Failed(_) | SsError::IsLocked(_)) = &result {
            self.store.write_failed(caller, write, label);
        }
        result
    }

    /// Replaces the secret (and label) of the existing item `public`.
    pub(crate) async fn replace(
        self: &Arc<Self>,
        public: &ItemId,
        label: String,
        secret: KeyringSecret,
    ) -> Result<ItemId, SsError> {
        let update = ItemUpdate {
            label: Some(label),
            attributes: None,
            secret: Some(secret),
            modified: None,
        };
        let id = self.store_id(public).await?;
        let meta = self.store.update(&id, update).await?;
        self.after_update(public, &id, &meta).await
    }

    /// After a store update: the same item → `ItemChanged`. D73 copy-on-write (a shared item
    /// was changed, so the change is a new item of the own vault): the connections' grants on
    /// the shared item carry over to the copy, the objects are re-synced (the copy appears, the
    /// shared item disappears when the copy hides it) and the copy's public id is returned.
    async fn after_update(
        self: &Arc<Self>,
        public: &ItemId,
        store_id: &ItemId,
        meta: &ItemMeta,
    ) -> Result<ItemId, SsError> {
        if &meta.id == store_id {
            self.refresh_index().await;
            self.emit_item(SignalKind::Changed, public).await;
            return Ok(public.clone());
        }
        let copy = self.public_id(&meta.id);
        self.carry_grants(public, &copy);
        self.sync_objects(true).await;
        Ok(copy)
    }

    /// D73 copy-on-write: every connection's grants on `from` (this epoch) also cover `to`.
    fn carry_grants(&self, from: &ItemId, to: &ItemId) {
        for g in lock(&self.grants).values_mut() {
            for set in [&mut g.read, &mut g.write, &mut g.delete] {
                if set.contains(from) {
                    set.insert(to.clone());
                }
            }
        }
    }

    /// Creates a new item. Returns its public id.
    pub(crate) async fn create_new(
        self: &Arc<Self>,
        label: String,
        attributes: Attributes,
        secret: KeyringSecret,
    ) -> Result<ItemId, SsError> {
        let meta = self
            .store
            .create(NewItem {
                label,
                attributes,
                secret,
                created: None,
                modified: None,
            })
            .await?;
        self.sync_objects(true).await;
        Ok(self.public_id(&meta.id))
    }

    pub(crate) async fn delete(self: &Arc<Self>, public: &ItemId) -> Result<(), SsError> {
        let id = self.store_id(public).await?;
        self.store.delete(&id).await?;
        self.sync_objects(true).await;
        Ok(())
    }

    pub(crate) async fn update(
        self: &Arc<Self>,
        public: &ItemId,
        update: ItemUpdate,
    ) -> Result<(), SsError> {
        let id = self.store_id(public).await?;
        let meta = self.store.update(&id, update).await?;
        self.after_update(public, &id, &meta).await.map(|_| ())
    }

    // --- objects and signals ----------------------------------------------------------------

    async fn refresh_index(&self) {
        if !self.unlocked() {
            return;
        }
        let Ok(items) = self.list().await else {
            return;
        };
        let idx = LockedIndex::from_items(&self.key, &items);
        if let Some(p) = &self.index_path
            && let Err(e) = idx.save(p)
        {
            tracing::warn!(error = %e, "secret service: could not save the keyring index");
        }
        *lock(&self.index) = idx;
    }

    /// Registers an Item object per item and removes stale ones. Unlocked: from the vault (and the
    /// index is rewritten); locked: from the index. `emit` = send ItemCreated/ItemDeleted.
    pub(crate) async fn sync_objects(self: &Arc<Self>, emit: bool) {
        let ids: BTreeSet<ItemId> = if self.unlocked() {
            match self.list().await {
                Ok(items) => {
                    let idx = LockedIndex::from_items(&self.key, &items);
                    if let Some(p) = &self.index_path
                        && let Err(e) = idx.save(p)
                    {
                        tracing::warn!(error = %e, "secret service: could not save the keyring index");
                    }
                    *lock(&self.index) = idx;
                    items.into_iter().map(|m| m.id).collect()
                }
                Err(e) => {
                    tracing::warn!(error = %e, "secret service: could not list keyring items");
                    return;
                }
            }
        } else {
            lock(&self.index).ids().cloned().collect()
        };
        let server = self.conn.object_server();
        let mut reg = self.registered.lock().await;
        let added: Vec<ItemId> = ids.difference(&reg).cloned().collect();
        let removed: Vec<ItemId> = reg.difference(&ids).cloned().collect();
        for id in &added {
            let p = Self::item_path(id);
            let iface = ItemIface {
                inner: self.clone(),
                id: id.clone(),
            };
            if let Err(e) = server.at(p.as_str(), iface).await {
                tracing::warn!(error = %e, "secret service: could not register an item");
                continue;
            }
            reg.insert(id.clone());
        }
        for id in &removed {
            let p = Self::item_path(id);
            let _ = server.remove::<ItemIface, _>(p.as_str()).await;
            reg.remove(id);
        }
        drop(reg);
        if emit {
            for id in &added {
                self.emit_item(SignalKind::Created, id).await;
            }
            for id in &removed {
                self.emit_item(SignalKind::Deleted, id).await;
            }
        }
        if !added.is_empty() || !removed.is_empty() {
            self.emit_items_changed().await;
        }
    }

    pub(crate) async fn registered_paths(&self) -> Vec<OwnedObjectPath> {
        self.registered
            .lock()
            .await
            .iter()
            .map(Self::item_path)
            .collect()
    }

    pub(crate) async fn emit_item(&self, kind: SignalKind, id: &ItemId) {
        let item = Self::item_path(id);
        let Ok(em) = SignalEmitter::new(&self.conn, COLLECTION_PATH) else {
            return;
        };
        let r = match kind {
            SignalKind::Created => CollectionIface::item_created(&em, item.as_ref()).await,
            SignalKind::Deleted => CollectionIface::item_deleted(&em, item.as_ref()).await,
            SignalKind::Changed => CollectionIface::item_changed(&em, item.as_ref()).await,
        };
        if let Err(e) = r {
            tracing::debug!(error = %e, "secret service: signal not sent");
        }
    }

    async fn emit_items_changed(&self) {
        let server = self.conn.object_server();
        if let Ok(iface) = server
            .interface::<_, CollectionIface>(COLLECTION_PATH)
            .await
        {
            let _ = iface
                .get()
                .await
                .items_changed(iface.signal_emitter())
                .await;
        }
        if let Ok(em) = SignalEmitter::new(&self.conn, super::wire::SERVICE_PATH) {
            let _ = ServiceIface::collection_changed(&em, path(COLLECTION_PATH).as_ref()).await;
        }
    }

    /// Lock state changed (the epoch moved): every approval of an earlier unlock ends (they are
    /// also checked against the epoch on use, so a late watcher can't keep one alive, and one
    /// given after this unlock isn't lost to it); `Locked` properties change.
    pub(crate) async fn on_lock_change(self: &Arc<Self>) {
        self.drop_stale_approvals();
        self.sync_objects(false).await;
        let server = self.conn.object_server();
        if let Ok(iface) = server
            .interface::<_, CollectionIface>(COLLECTION_PATH)
            .await
        {
            let _ = iface
                .get()
                .await
                .locked_changed(iface.signal_emitter())
                .await;
        }
    }

    // --- prompts ----------------------------------------------------------------------------

    pub(crate) async fn new_prompt(
        self: &Arc<Self>,
        caller: Arc<CallerInfo>,
        action: PromptAction,
    ) -> Result<OwnedObjectPath, SsError> {
        let p = format!("{PROMPT_PREFIX}p{}", self.next_id());
        let cancel = Arc::new(Notify::new());
        {
            let mut prompts = lock(&self.prompts);
            let open = prompts
                .values()
                .filter(|(o, _)| *o == caller.bus_name)
                .count();
            if open >= MAX_PROMPTS_PER_CONNECTION {
                return Err(SsError::AccessDenied("too many open prompts".into()));
            }
            prompts.insert(p.clone(), (caller.bus_name.clone(), cancel.clone()));
        }
        let iface = PromptIface::new(self.clone(), p.clone(), caller, action, cancel);
        self.conn.object_server().at(p.as_str(), iface).await?;
        Ok(path(&p))
    }

    pub(crate) async fn drop_prompt(&self, p: &str) {
        lock(&self.prompts).remove(p);
        let _ = self.conn.object_server().remove::<PromptIface, _>(p).await;
    }

    pub(crate) async fn remove_session(&self, p: &str) {
        lock(&self.sessions).remove(p);
        let _ = self.conn.object_server().remove::<SessionIface, _>(p).await;
    }

    pub(crate) fn session_owner(&self, p: &str) -> Option<String> {
        lock(&self.sessions).get(p).map(|e| e.owner.clone())
    }

    /// Removes every object (shutdown).
    pub(crate) async fn remove_all(&self) {
        let server = self.conn.object_server();
        let sessions: Vec<String> = lock(&self.sessions).drain().map(|(p, _)| p).collect();
        for p in sessions {
            let _ = server.remove::<SessionIface, _>(p.as_str()).await;
        }
        let prompts: Vec<(String, Arc<Notify>)> = lock(&self.prompts)
            .drain()
            .map(|(p, (_, n))| (p, n))
            .collect();
        for (p, n) in prompts {
            n.notify_one();
            let _ = server.remove::<PromptIface, _>(p.as_str()).await;
        }
        let ids: Vec<ItemId> = std::mem::take(&mut *self.registered.lock().await)
            .into_iter()
            .collect();
        for id in ids {
            let _ = server
                .remove::<ItemIface, _>(Self::item_path(&id).as_str())
                .await;
        }
        let _ = server.remove::<CollectionIface, _>(COLLECTION_PATH).await;
        let _ = server
            .remove::<CollectionIface, _>(DEFAULT_ALIAS_PATH)
            .await;
        let _ = server
            .remove::<ServiceIface, _>(super::wire::SERVICE_PATH)
            .await;
    }
}

// --- D62: one touch per app ---------------------------------------------------------------------

/// D62 timings ([`Config`](super::Config)).
#[derive(Clone, Copy, Debug)]
pub(crate) struct BatchTimes {
    /// [`Config::batch_collect`](super::Config::batch_collect).
    pub(crate) collect: Duration,
    /// [`Config::batch_shown_min`](super::Config::batch_shown_min).
    pub(crate) shown_min: Duration,
    /// [`Config::follow_on`](super::Config::follow_on).
    pub(crate) follow_on: Duration,
}

impl Default for BatchTimes {
    fn default() -> Self {
        let c = super::Config::default();
        Self {
            collect: c.batch_collect,
            shown_min: c.batch_shown_min,
            follow_on: c.follow_on,
        }
    }
}

/// "The same app" (D62): what the prompt names as the caller, pid + exe. A caller with no pid is
/// an app of its own per connection. A hint only, like the prompt's name (same-uid code can pose
/// as any app): batching only saves touches, every yes is still per connection.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum AppKey {
    Process(u32, Option<PathBuf>),
    Connection(String),
}

fn app_key(c: &CallerInfo) -> AppKey {
    match c.pid {
        Some(pid) => AppKey::Process(pid, c.exe.clone()),
        None => AppKey::Connection(c.bus_name.clone()),
    }
}

/// The access kinds a touch approved for one connection: what its follow-on allows.
#[derive(Clone, Copy, Debug, Default)]
struct Kinds {
    read: bool,
    read_all: bool,
    write: bool,
    delete: bool,
}

impl Kinds {
    fn add(&mut self, ask: &Ask) {
        match ask.access {
            Access::Read if ask.whole => self.read_all = true,
            Access::Read => self.read = true,
            Access::Write => self.write = true,
            Access::Delete => self.delete = true,
            // A follow-on never creates: every new item is shown in a prompt.
            Access::Create => {}
        }
    }

    fn covers(&self, ask: &Ask) -> bool {
        match ask.access {
            Access::Read if ask.whole => self.read_all,
            Access::Read => self.read || self.read_all,
            Access::Write => self.write,
            Access::Delete => self.delete,
            Access::Create => false,
        }
    }
}

/// A connection's follow-on window after a touch (D62).
struct FollowOn {
    epoch: u64,
    until: tokio::time::Instant,
    kinds: Kinds,
}

#[derive(Default)]
struct Batches {
    /// The batch of each app that waits for its turn or shows its prompt.
    open: HashMap<AppKey, Arc<Batch>>,
    /// Follow-on windows, per connection.
    follow: HashMap<String, FollowOn>,
}

/// How one request's part of a batch ended.
enum Outcome {
    Granted(u64),
    Refused,
    /// Approved, but the request joined too late for the touch to cover it: ask again.
    Retry,
}

struct Member {
    caller: Arc<CallerInfo>,
    ask: Ask,
    /// The content revision it joined in.
    revision: u32,
    tx: oneshot::Sender<Outcome>,
}

#[derive(Default)]
struct BatchState {
    members: Vec<Member>,
    /// A round runs (a prompt is up or about to be): a request that joins changes the content.
    open: bool,
    revision: u32,
    /// The revision the current round started with (its prompt showed it from the start).
    base: u32,
    /// A round started (the owner was asked).
    asked: bool,
    /// What a UI first confirmed showing, and when (each revision once, so a UI repeating its
    /// confirmation can't grow this; revisions only come from requests that joined).
    shown: BTreeMap<u32, tokio::time::Instant>,
    /// When the approving touch of the current round completed (the store reports it).
    touched: Option<tokio::time::Instant>,
}

impl BatchState {
    /// The newest revision a touch completing at `touched` covers: the round's own start, or one a
    /// UI confirmed showing at least `shown_min` before the touch. A confirmation recorded after
    /// the touch never counts, whatever `shown_min` is.
    fn covered(&self, touched: tokio::time::Instant, shown_min: Duration) -> u32 {
        self.shown
            .iter()
            .filter(|(_, at)| **at <= touched && touched.duration_since(**at) >= shown_min)
            .map(|(r, _)| *r)
            .fold(self.base, u32::max)
    }
}

/// One app's requests that one touch answers (D62).
struct Batch {
    key: AppKey,
    epoch: u64,
    /// The first caller: who the prompt names.
    caller: Arc<CallerInfo>,
    st: Mutex<BatchState>,
    changes: watch::Sender<u32>,
    /// A request left (its caller dismissed or went away).
    left: Notify,
}

impl Batch {
    fn new(key: AppKey, epoch: u64, caller: Arc<CallerInfo>) -> Self {
        Self {
            key,
            epoch,
            caller,
            st: Mutex::default(),
            changes: watch::Sender::new(0),
            left: Notify::new(),
        }
    }

    fn join(&self, c: &Arc<CallerInfo>, ask: &Ask, tx: oneshot::Sender<Outcome>) {
        let mut st = lock(&self.st);
        let open = st.open;
        if open {
            st.revision += 1;
        }
        let revision = st.revision;
        st.members.push(Member {
            caller: c.clone(),
            ask: ask.clone(),
            revision,
            tx,
        });
        drop(st);
        if open {
            self.changes.send_replace(revision);
        }
    }

    fn waiting(&self) -> usize {
        lock(&self.st)
            .members
            .iter()
            .filter(|m| !m.tx.is_closed())
            .count()
    }

    /// Returns once nobody waits for this batch any more.
    async fn all_left(&self) {
        while self.waiting() > 0 {
            self.left.notified().await;
        }
    }

    /// Answers the requests `done` says need no touch.
    fn settle(&self, done: impl Fn(&Member) -> bool) {
        let mut st = lock(&self.st);
        let (now, rest): (Vec<Member>, Vec<Member>) = std::mem::take(&mut st.members)
            .into_iter()
            .partition(|m| done(m));
        st.members = rest;
        drop(st);
        for m in now {
            let _ = m.tx.send(Outcome::Granted(self.epoch));
        }
        self.left.notify_one();
    }

    /// A round starts: the request for the store, showing everything joined so far.
    fn start_round(self: &Arc<Self>) -> Option<ApprovalRequest> {
        let parts = {
            let mut st = lock(&self.st);
            st.open = true;
            st.asked = true;
            st.base = st.revision;
            st.touched = None;
            parts_of(&st.members)
        };
        let first = parts.first()?.clone();
        Some(ApprovalRequest {
            caller: self.caller.clone(),
            access: first.access,
            items: first.items,
            whole_keyring: first.whole_keyring,
            parts,
            live: Some(LiveApproval(self.clone())),
        })
    }
}

impl LiveSource for Batch {
    fn current(&self) -> (u32, Vec<ApprovalPart>) {
        let st = lock(&self.st);
        (st.revision, parts_of(&st.members))
    }

    fn changes(&self) -> watch::Receiver<u32> {
        self.changes.subscribe()
    }

    fn shown(&self, revision: u32) {
        let mut st = lock(&self.st);
        if revision <= st.revision {
            st.shown
                .entry(revision)
                .or_insert_with(tokio::time::Instant::now);
        }
    }

    fn touched(&self, at: tokio::time::Instant) {
        let mut st = lock(&self.st);
        if st.open {
            st.touched = Some(at);
        }
    }
}

/// What a batch asks for, one part per access kind in the order they came, each item once.
fn parts_of(members: &[Member]) -> Vec<ApprovalPart> {
    let mut parts: Vec<(ApprovalPart, HashSet<ItemId>)> = Vec::new();
    for m in members.iter().filter(|m| !m.tx.is_closed()) {
        let i = match parts.iter().position(|(p, _)| p.access == m.ask.access) {
            Some(i) => i,
            None => {
                parts.push((
                    ApprovalPart {
                        access: m.ask.access,
                        items: Vec::new(),
                        whole_keyring: None,
                    },
                    HashSet::new(),
                ));
                parts.len() - 1
            }
        };
        let (part, seen) = &mut parts[i];
        if m.ask.whole {
            part.whole_keyring = Some(m.ask.labels.len());
        } else if m.ask.ids.len() == m.ask.labels.len() {
            for (id, label) in m.ask.ids.iter().zip(&m.ask.labels) {
                if seen.insert(id.clone()) {
                    part.items.push(label.clone());
                }
            }
        } else {
            part.items.extend(m.ask.labels.iter().cloned());
        }
    }
    parts
        .into_iter()
        .map(|(mut p, _)| {
            if p.whole_keyring.is_some() {
                p.items.clear();
            }
            p
        })
        .collect()
}

/// A request waiting for its batch; leaving (dropped) wakes the batch to check who's left.
struct Waiting {
    rx: oneshot::Receiver<Outcome>,
    batch: Arc<Batch>,
}

impl Waiting {
    async fn outcome(mut self) -> Option<Outcome> {
        (&mut self.rx).await.ok()
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        self.rx.close();
        self.batch.left.notify_one();
    }
}

#[derive(Clone, Copy)]
pub(crate) enum SignalKind {
    Created,
    Deleted,
    Changed,
}

/// Variant helpers.
pub(crate) fn variant_paths(paths: Vec<OwnedObjectPath>) -> OwnedVariant {
    OwnedVariant::try_from(Variant::from(paths)).expect("an object path array has no fds")
}

pub(crate) fn variant_path(p: OwnedObjectPath) -> OwnedVariant {
    OwnedVariant::try_from(Variant::from(p)).expect("an object path has no fds")
}

pub(crate) fn variant_empty() -> OwnedVariant {
    OwnedVariant::try_from(Variant::from("")).expect("a string has no fds")
}

pub(crate) fn sender_of(hdr: &Header<'_>) -> Result<String, SsError> {
    hdr.sender()
        .map(|s| s.to_string())
        .ok_or_else(|| SsError::AccessDenied("message has no sender".into()))
}

// --- org.freedesktop.Secret.Service ----------------------------------------------------------

/// `/org/freedesktop/secrets`.
pub(crate) struct ServiceIface {
    pub(crate) inner: Arc<Inner>,
}

#[interface(name = "org.freedesktop.Secret.Service")]
impl ServiceIface {
    /// `plain`, or `dh-ietf1024-sha256-aes128-cbc-pkcs7` (see `dh.rs`), which libsecret tries
    /// first.
    #[zbus(out_args("output", "result"))]
    async fn open_session(
        &self,
        algorithm: &str,
        input: OwnedVariant,
        #[zbus(header)] hdr: Header<'_>,
        #[zbus(object_server)] server: &ObjectServer,
    ) -> Result<(OwnedVariant, OwnedObjectPath), SsError> {
        let caller = self.inner.caller(&hdr).await?;
        let (output, key) = match algorithm {
            ALGO_PLAIN => (variant_empty(), None),
            ALGO_DH => {
                let peer: Vec<u8> = input.try_into().map_err(|_| {
                    SsError::InvalidArgs("the DH input must be the client's public key (ay)".into())
                })?;
                let ours = dh::Keypair::generate().map_err(dh_failed)?;
                let key = ours.derive(&peer).map_err(|e| match e {
                    DhError::BadPublicKey => SsError::InvalidArgs("invalid DH public key".into()),
                    other => dh_failed(other),
                })?;
                let output = OwnedVariant::try_from(Variant::from(ours.public_key()))
                    .expect("a byte array has no fds");
                (output, Some(key))
            }
            other => {
                return Err(SsError::NotSupported(format!(
                    "algorithm {other} is not supported; use {ALGO_DH} or {ALGO_PLAIN}"
                )));
            }
        };
        tracing::debug!(app = %caller.display_name(), algorithm, "secret service: session opened");
        let p = self
            .inner
            .open_session(&caller.bus_name, key, server, self.inner.clone())
            .await?;
        Ok((output, p))
    }

    /// Only the `default`/`login` alias exists: it is the Keyring vault.
    #[zbus(out_args("collection", "prompt"))]
    async fn create_collection(
        &self,
        _properties: HashMap<String, OwnedVariant>,
        alias: &str,
        #[zbus(header)] hdr: Header<'_>,
    ) -> Result<(OwnedObjectPath, OwnedObjectPath), SsError> {
        self.inner.caller(&hdr).await?;
        if alias == "default" || alias == "login" {
            return Ok((path(COLLECTION_PATH), no_object()));
        }
        // SPEC-DEVIATION: one collection (the Keyring vault, TM-R21); new collections are refused.
        Err(SsError::NotSupported(
            "pvault exposes one collection (the Keyring vault); use the default alias".into(),
        ))
    }

    #[zbus(out_args("unlocked", "locked"))]
    async fn search_items(
        &self,
        attributes: HashMap<String, String>,
        #[zbus(header)] hdr: Header<'_>,
    ) -> Result<(Vec<OwnedObjectPath>, Vec<OwnedObjectPath>), SsError> {
        let caller = self.inner.caller(&hdr).await?;
        let query: Attributes = attributes.into_iter().collect();
        let ids = self.inner.search(&query).await?;
        let (open, shut): (Vec<ItemId>, Vec<ItemId>) = ids
            .into_iter()
            .partition(|id| self.inner.allowed(&caller, Access::Read, Some(id)));
        Ok((
            open.iter().map(Inner::item_path).collect(),
            shut.iter().map(Inner::item_path).collect(),
        ))
    }

    /// Open already → returned at once. Otherwise a prompt that waits for the vault to unlock
    /// (no unlock dialog is raised, TM-R21) and then asks for the approval (D46).
    #[zbus(out_args("unlocked", "prompt"))]
    async fn unlock(
        &self,
        objects: Vec<OwnedObjectPath>,
        #[zbus(header)] hdr: Header<'_>,
    ) -> Result<(Vec<OwnedObjectPath>, OwnedObjectPath), SsError> {
        let caller = self.inner.caller(&hdr).await?;
        let mut ours = Vec::new();
        let mut open = true;
        for o in objects {
            let known = if Inner::is_collection(o.as_str()) {
                open &= self.inner.allowed(&caller, Access::Read, None);
                true
            } else {
                match Inner::id_of(o.as_str()) {
                    Some(id) if self.inner.is_known_item(&id).await => {
                        open &= self.inner.allowed(&caller, Access::Read, Some(&id));
                        true
                    }
                    _ => false,
                }
            };
            if known {
                ours.push(o);
            }
        }
        if ours.is_empty() || open {
            return Ok((ours, no_object()));
        }
        let prompt = self
            .inner
            .new_prompt(caller, PromptAction::Unlock { objects: ours })
            .await?;
        Ok((Vec::new(), prompt))
    }

    /// Locks for this caller only: its approval is withdrawn. The vault itself stays as it is (a
    /// same-uid app must not be able to lock the user's session, nor is that what it asked for).
    #[zbus(out_args("locked", "Prompt"))]
    async fn lock(
        &self,
        objects: Vec<OwnedObjectPath>,
        #[zbus(header)] hdr: Header<'_>,
    ) -> Result<(Vec<OwnedObjectPath>, OwnedObjectPath), SsError> {
        let caller = self.inner.caller(&hdr).await?;
        // SPEC-DEVIATION: the spec lets a service lock "just for a single client"; we do only
        // that (the caller's approval ends), never the vault itself.
        self.inner.revoke(&caller);
        let ours = objects
            .into_iter()
            .filter(|o| Inner::is_collection(o.as_str()) || Inner::id_of(o.as_str()).is_some())
            .collect();
        Ok((ours, no_object()))
    }

    async fn get_secrets(
        &self,
        items: Vec<OwnedObjectPath>,
        session: OwnedObjectPath,
        #[zbus(header)] hdr: Header<'_>,
    ) -> Result<HashMap<OwnedObjectPath, Secret>, SsError> {
        let caller = self.inner.caller(&hdr).await?;
        let sender = sender_of(&hdr)?;
        if self.inner.session_owner(session.as_str()).as_deref() != Some(sender.as_str()) {
            return Err(SsError::NoSession(format!(
                "no session {}",
                session.as_str()
            )));
        }
        let ids: Vec<(OwnedObjectPath, ItemId)> = items
            .into_iter()
            .filter_map(|p| Inner::id_of(p.as_str()).map(|id| (p, id)))
            .collect();
        if !ids
            .iter()
            .all(|(_, id)| self.inner.allowed(&caller, Access::Read, Some(id)))
        {
            return Err(SsError::IsLocked(
                "locked: call Unlock on the items first".into(),
            ));
        }
        tracing::info!(app = %caller.display_name(), count = ids.len(), "secret service: secrets read");
        let mut out = HashMap::new();
        for (item, id) in ids {
            match self.inner.get_secret(&id).await {
                Ok(k) => {
                    out.insert(item, self.inner.encode(&sender, &session, k)?);
                }
                Err(SsError::NoSuchObject(_)) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    }

    async fn read_alias(
        &self,
        name: &str,
        #[zbus(header)] hdr: Header<'_>,
    ) -> Result<OwnedObjectPath, SsError> {
        self.inner.caller(&hdr).await?;
        Ok(if name == "default" || name == "login" {
            path(COLLECTION_PATH)
        } else {
            no_object()
        })
    }

    async fn set_alias(
        &self,
        name: &str,
        collection: OwnedObjectPath,
        #[zbus(header)] hdr: Header<'_>,
    ) -> Result<(), SsError> {
        self.inner.caller(&hdr).await?;
        if (name == "default" || name == "login") && Inner::is_collection(collection.as_str()) {
            return Ok(());
        }
        Err(SsError::NotSupported(
            "aliases are fixed: default and login name the Keyring vault".into(),
        ))
    }

    #[zbus(signal)]
    async fn collection_created(
        emitter: &SignalEmitter<'_>,
        collection: zbus::ObjectPath<'_>,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn collection_deleted(
        emitter: &SignalEmitter<'_>,
        collection: zbus::ObjectPath<'_>,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn collection_changed(
        emitter: &SignalEmitter<'_>,
        collection: zbus::ObjectPath<'_>,
    ) -> zbus::Result<()>;

    #[zbus(property)]
    fn collections(&self) -> Vec<OwnedObjectPath> {
        vec![path(COLLECTION_PATH)]
    }
}

// --- org.freedesktop.Secret.Session ----------------------------------------------------------

/// An open session: who opened it, and the AES key for a DH one (wiped when the last reference,
/// the map's or an in-flight encode's, drops).
pub(crate) struct SessionEntry {
    owner: String,
    key: Option<Arc<dh::SessionKey>>,
}

/// How many sessions of each kind were opened.
#[derive(Debug, Default)]
pub(crate) struct SessionCounts {
    pub(crate) plain: AtomicU64,
    pub(crate) dh: AtomicU64,
}

fn dh_failed(e: DhError) -> SsError {
    SsError::Failed(format!("couldn't open a DH session: {e}"))
}

/// A session (`plain` or DH), owned by the connection that opened it.
pub(crate) struct SessionIface {
    inner: Arc<Inner>,
    path: String,
}

#[interface(name = "org.freedesktop.Secret.Session")]
impl SessionIface {
    async fn close(&self, #[zbus(header)] hdr: Header<'_>) -> Result<(), SsError> {
        let sender = sender_of(&hdr)?;
        if self.inner.session_owner(&self.path).as_deref() != Some(sender.as_str()) {
            return Err(SsError::AccessDenied("not your session".into()));
        }
        // Removed from a task: the object server is busy dispatching this very call.
        let inner = self.inner.clone();
        let p = self.path.clone();
        tokio::spawn(async move { inner.remove_session(&p).await });
        Ok(())
    }
}

/// [`Inner::replace_target`]'s choice among `items` (pure, for tests).
pub(crate) fn pick_replace_target(
    items: Vec<ItemMeta>,
    attributes: &Attributes,
) -> Option<ItemMeta> {
    items
        .into_iter()
        .filter(|m| matches(&m.attributes, attributes))
        .max_by_key(|m| (&m.attributes == attributes, m.modified, m.created))
}

#[cfg(test)]
mod replace_tests {
    use super::*;

    fn item(id: &str, attrs: &[(&str, &str)], modified: u64) -> ItemMeta {
        ItemMeta {
            id: ItemId::new(id).unwrap(),
            label: "synthetic".into(),
            attributes: attrs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            created: 1,
            modified,
        }
    }

    fn q(attrs: &[(&str, &str)]) -> Attributes {
        attrs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn a_confirmation_after_the_touch_never_counts() {
        let t0 = tokio::time::Instant::now();
        let touch = t0 + Duration::from_secs(5);
        let mut st = BatchState::default();
        st.shown.insert(1, t0);
        st.shown.insert(2, touch + Duration::from_millis(1));
        // Even with no minimum, a revision confirmed after the touch isn't covered.
        assert_eq!(st.covered(touch, Duration::ZERO), 1);
        assert_eq!(st.covered(touch, Duration::from_secs(5)), 1);
        assert_eq!(st.covered(touch, Duration::from_secs(6)), 0);
    }

    #[test]
    fn imported_item_with_extra_schema_is_replaced() {
        // gnome-keyring import: has xdg:schema; go-keyring (gh) replaces with service+username.
        let items = vec![
            item(
                "imported",
                &[
                    ("service", "gh:example.com"),
                    ("username", "alice"),
                    ("xdg:schema", "org.freedesktop.Secret.Generic"),
                ],
                10,
            ),
            item(
                "other",
                &[("service", "gh:example.com"), ("username", "bob")],
                20,
            ),
        ];
        let got = pick_replace_target(
            items,
            &q(&[("service", "gh:example.com"), ("username", "alice")]),
        );
        assert_eq!(got.map(|m| m.id), Some(ItemId::new("imported").unwrap()));
    }

    #[test]
    fn exact_match_wins_then_newest() {
        let a = [("service", "s"), ("username", "u")];
        let items = vec![
            item(
                "superset_new",
                &[("service", "s"), ("username", "u"), ("x", "1")],
                30,
            ),
            item("exact_old", &a, 5),
        ];
        assert_eq!(
            pick_replace_target(items, &q(&a)).map(|m| m.id),
            Some(ItemId::new("exact_old").unwrap())
        );
        let items = vec![
            item("old", &[("service", "s"), ("username", "u"), ("x", "1")], 5),
            item(
                "new",
                &[("service", "s"), ("username", "u"), ("y", "2")],
                30,
            ),
        ];
        assert_eq!(
            pick_replace_target(items, &q(&a)).map(|m| m.id),
            Some(ItemId::new("new").unwrap())
        );
    }

    #[test]
    fn missing_or_different_attribute_does_not_match() {
        let items = vec![item("i", &[("service", "s")], 1)];
        assert!(
            pick_replace_target(items.clone(), &q(&[("service", "s"), ("username", "u")]))
                .is_none()
        );
        assert!(pick_replace_target(items, &q(&[("service", "t")])).is_none());
    }
}
