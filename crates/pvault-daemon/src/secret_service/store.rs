//! What the Secret Service needs from the daemon: [`KeyringStore`].
//!
//! The daemon implements it over core's unlocked session: this device's own Keyring vault plus the
//! shared one (TM-R21 as changed by D73, data-model §19). The service never sees any other vault.

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use pvault_core::secret::SecretBytes;
use tokio::sync::watch;

use super::caller::CallerInfo;

/// Lookup attributes: case-sensitive name → value (spec §5).
pub type Attributes = BTreeMap<String, String>;

/// Longest label the vault keeps (the item title, data-model §2.10).
pub const MAX_LABEL_CHARS: usize = 256;

/// A label as the vault stores it: NFC, then cut to [`MAX_LABEL_CHARS`] characters.
pub fn keyring_label(label: &str) -> String {
    use unicode_normalization::UnicodeNormalization;
    label.nfc().take(MAX_LABEL_CHARS).collect()
}

/// The content type libsecret and most clients use.
pub const TEXT_PLAIN: &str = "text/plain";

/// A stable item id. It becomes the last element of the item's D-Bus object path, so it is limited
/// to `[A-Za-z0-9_]`, 1–64 characters (an item id in hex fits).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ItemId(String);

impl ItemId {
    /// Checks the charset and length.
    pub fn new(id: impl Into<String>) -> Result<Self, StoreError> {
        let id = id.into();
        let ok = !id.is_empty()
            && id.len() <= 64
            && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
        if ok {
            Ok(Self(id))
        } else {
            Err(StoreError::Invalid("item id"))
        }
    }

    /// The id.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ItemId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// An item without its secret. Times are unix seconds, as on D-Bus; the store keeps them as the
/// item's `created_at` / `updated_at` (ms).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ItemMeta {
    /// Stable id.
    pub id: ItemId,
    /// Display label (the item title).
    pub label: String,
    /// Lookup attributes.
    pub attributes: Attributes,
    /// Unix seconds.
    pub created: u64,
    /// Unix seconds.
    pub modified: u64,
}

/// A secret value and its content type. `Debug` never shows the value.
pub struct KeyringSecret {
    /// The bytes (any bytes, not only UTF-8).
    pub value: SecretBytes,
    /// For example `text/plain` or `text/plain; charset=utf8`.
    pub content_type: String,
}

impl fmt::Debug for KeyringSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyringSecret")
            .field("len", &self.value.len())
            .field("content_type", &self.content_type)
            .finish()
    }
}

impl KeyringSecret {
    /// A copy.
    pub fn clone_secret(&self) -> Self {
        Self {
            value: self.value.clone_secret(),
            content_type: self.content_type.clone(),
        }
    }
}

/// A new item.
#[derive(Debug)]
pub struct NewItem {
    /// Label.
    pub label: String,
    /// Lookup attributes.
    pub attributes: Attributes,
    /// The secret.
    pub secret: KeyringSecret,
    /// Keep this creation time (keyring import); `None` = now.
    pub created: Option<u64>,
    /// Keep this modification time (keyring import); `None` = now.
    pub modified: Option<u64>,
}

/// A change to an item; `None` fields stay as they are.
#[derive(Debug, Default)]
pub struct ItemUpdate {
    /// New label.
    pub label: Option<String>,
    /// New attributes (replace all).
    pub attributes: Option<Attributes>,
    /// New secret.
    pub secret: Option<KeyringSecret>,
    /// Keep this modification time (keyring import); `None` = now.
    pub modified: Option<u64>,
}

/// Lock state, plus a counter the store bumps whenever the Keyring vault's items change for any
/// reason (a sync from another device, the desktop app). The service re-reads the items then.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StoreState {
    /// Whether the Keyring can be read: the vault is unlocked, or (D63) it is locked but the
    /// Keyring stays open until reboot (then [`read_only`](Self::read_only) is set).
    pub unlocked: bool,
    /// Bumped on every item change.
    pub generation: u64,
    /// Bumped on **every** lock-state change (lock and unlock), and whenever the store can't be
    /// sure it saw them all. Approvals are tied to the epoch they were given in (TM-R19, P3B-11):
    /// a lock and an unlock that reach the service as one coalesced update still change it.
    pub epoch: u64,
    // Added for D63 (additive).
    /// D63: the vault is locked and the Keyring stays open for reading only. Writes and new
    /// approvals wait for the vault to unlock (the approval touch needs the unlocked vault, and a
    /// commit needs the whole account). Moving in or out of it is not a lock-state change: the
    /// epoch stays, and so do the approvals given in it. `false` from a store without D63.
    pub read_only: bool,
}

impl StoreState {
    /// Whether items can be written and approvals asked now (unlocked, not [`read_only`]).
    ///
    /// [`read_only`]: Self::read_only
    pub fn writable(&self) -> bool {
        self.unlocked && !self.read_only
    }
}

/// Why a store call failed. Messages never hold secrets.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// The vault is locked.
    #[error("the vault is locked")]
    Locked,
    /// No such item.
    #[error("no such item")]
    NotFound,
    /// A value was refused.
    #[error("invalid {0}")]
    Invalid(&'static str),
    /// Anything else (network, server, conflict). No secret in the text.
    #[error("{0}")]
    Failed(String),
    /// Not allowed on this item over the Secret Service (D73: deleting a shared item).
    #[error("{0}")]
    NotSupported(&'static str),
    /// D73 (data-model §19.4): this device has no own Keyring vault yet and the pre-D73 vault isn't
    /// claimed, so none is created.
    #[error(
        "the old Keyring vault isn't claimed yet; run `pvault keyring claim` on the device it \
         belongs to"
    )]
    Unclaimed,
}

/// A write that failed ([`KeyringStore::write_failed`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailedWrite {
    /// A new secret, or a change of one.
    Save,
    /// A delete.
    Delete,
}

/// What an approval is for. A yes covers exactly this kind of access to exactly the items shown
/// (P3B-5): reading doesn't allow changing, and creating an item allows changing only that item.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// Read the secrets of the items shown (Unlock, then GetSecret).
    Read,
    /// Change the items shown (`CreateItem` with `replace` on an existing item).
    Write,
    /// Create one new item. The yes then covers changing that item only (not reading it).
    Create,
    /// Delete the items shown.
    Delete,
}

impl Access {
    /// The verb for a prompt.
    pub fn verb(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "replace",
            Self::Create => "create",
            Self::Delete => "delete",
        }
    }
}

/// One approval question (D46, TM-R40). The daemon asks the user (YubiKey touch) and answers.
///
/// A yes lasts for **this D-Bus connection only**, until it closes, calls `Lock`, or the vault's
/// lock state changes (P3B-4). Nothing is remembered per app (any same-uid process can run, or
/// pose as, any app), except with the D63 switch on: see [`KeyringStore::remember`].
#[derive(Debug, Clone)]
pub struct ApprovalRequest {
    /// Who asks. Advisory only: same-uid code can pose as another app (DC-19).
    pub caller: Arc<CallerInfo>,
    /// What for.
    pub access: Access,
    /// Labels of the items involved (cleaned for display by the daemon).
    pub items: Vec<String>,
    /// `Some(n)`: the request is for the whole keyring (an `Unlock` of the collection), which holds
    /// `n` items now. `items` is empty then.
    pub whole_keyring: Option<usize>,
    // D62: one touch per app.
    /// Everything this approval covers when its round starts, one part per access kind in the
    /// order the requests came (D62: requests of the same app are batched). `access`, `items` and
    /// `whole_keyring` above repeat the first part.
    pub parts: Vec<ApprovalPart>,
    /// The batch while the round runs: requests of the same app that join it change the content
    /// ([`LiveApproval::changes`]). The prompt shows each change in place and reports what a UI
    /// confirmed showing ([`LiveApproval::shown`]); only that is covered by the touch. `None` = the
    /// content is fixed.
    pub live: Option<LiveApproval>,
}

/// One access kind of a batched approval (D62).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalPart {
    /// What for.
    pub access: Access,
    /// Labels of the items involved (each item once; for a create, the new items' labels).
    pub items: Vec<String>,
    /// `Some(n)`: reading the whole keyring (`n` items now). `items` is empty then.
    pub whole_keyring: Option<usize>,
}

/// Where a batched approval's content comes from (the Secret Service's batch).
pub(crate) trait LiveSource: Send + Sync {
    fn current(&self) -> (u32, Vec<ApprovalPart>);
    fn changes(&self) -> watch::Receiver<u32>;
    fn shown(&self, revision: u32);
    fn touched(&self, at: tokio::time::Instant);
}

/// The content of an approval while its round runs (D62). Revision 0 is what the round started
/// with; every request that joins bumps it.
#[derive(Clone)]
pub struct LiveApproval(pub(crate) Arc<dyn LiveSource>);

impl LiveApproval {
    /// The current revision and content.
    pub fn current(&self) -> (u32, Vec<ApprovalPart>) {
        self.0.current()
    }

    /// Changes whenever the content does (the value is the revision).
    pub fn changes(&self) -> watch::Receiver<u32> {
        self.0.changes()
    }

    /// A UI confirmed it shows `revision` now (for a re-shown prompt: it was just shown). A touch
    /// covers a revision only when this came at least a second before the touch completed; the
    /// revision the round started with is covered without it.
    pub fn shown(&self, revision: u32) {
        self.0.shown(revision);
    }

    /// The touch that approves this round completed at `at` (the approving assertion, before any
    /// approval-key creation or other work that comes before [`KeyringStore::approve`] returns).
    /// What the touch covers and the follow-on window are measured from this instant; a store
    /// that never calls it gets the moment `approve` returned instead.
    pub fn touched(&self, at: tokio::time::Instant) {
        self.0.touched(at);
    }
}

impl fmt::Debug for LiveApproval {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (revision, parts) = self.current();
        f.debug_struct("LiveApproval")
            .field("revision", &revision)
            .field("parts", &parts.len())
            .finish()
    }
}

/// How one approval round ended ([`KeyringStore::approve`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Approval {
    /// A touch approved it.
    Approved,
    /// Refused for good: a Deny/Cancel in a UI, a wrong PIN, no key, the vault locked, any error.
    Refused,
    /// Nobody touched the key in time (and nobody refused). The service asks again, in a new round,
    /// until [`KeyringStore::approval_wait_limit`] has passed in total: a libsecret caller (Chromium,
    /// Edge) waits for the prompt with no time limit of its own, and a dismissed prompt can make it
    /// throw away data encrypted with the key it asked for.
    TimedOut,
}

/// How long one Secret Service request may wait for its approval in total, over every round, unless
/// the store says otherwise: the D22 idle-lock default.
pub const DEFAULT_APPROVAL_WAIT_LIMIT: Duration = Duration::from_secs(15 * 60);

/// The daemon side of the Secret Service. Implemented by the daemon over core's session; the
/// Keyring vault is the only collection.
///
/// Every method except [`state`](Self::state) and [`approve`](Self::approve) may return
/// [`StoreError::Locked`]; the service checks the state first, so that is only a race.
pub trait KeyringStore: Send + Sync + 'static {
    /// The lock state and the change counter. The service waits on it (callers wait while locked,
    /// PLAN §4 Linux) and re-reads items when the counter moves.
    fn state(&self) -> watch::Receiver<StoreState>;

    /// Every item the service exposes (trash excluded). D73: this device's own Keyring vault plus
    /// the shared one, a shared item hidden when an own item has the same attributes.
    fn list(&self) -> impl Future<Output = Result<Vec<ItemMeta>, StoreError>> + Send;

    /// The items of this device's own Keyring vault only (D73: what `keyring import` compares
    /// with, data-model §19.8). Defaults to [`list`](Self::list) for a store with one vault.
    fn list_own(&self) -> impl Future<Output = Result<Vec<ItemMeta>, StoreError>> + Send {
        self.list()
    }

    /// One item's secret.
    fn get_secret(
        &self,
        id: &ItemId,
    ) -> impl Future<Output = Result<KeyringSecret, StoreError>> + Send;

    /// Adds an item (a commit to the server; the daemon decides how it handles being offline).
    fn create(&self, item: NewItem) -> impl Future<Output = Result<ItemMeta, StoreError>> + Send;

    /// Changes an item. Returns the item as it is now. D73: a shared item is not changed; the
    /// change is written as a new item of the own vault (copy-on-write), whose id is returned.
    fn update(
        &self,
        id: &ItemId,
        update: ItemUpdate,
    ) -> impl Future<Output = Result<ItemMeta, StoreError>> + Send;

    /// D73: whether `id` is an item of the shared Keyring vault (its delete is refused before
    /// any prompt). Defaults to `false` for a store with one vault.
    fn is_shared(&self, _id: &ItemId) -> impl Future<Output = bool> + Send {
        async { false }
    }

    /// Deletes an item (to the trash, data-model §3). D73: a shared item is refused with
    /// [`StoreError::NotSupported`].
    fn delete(&self, id: &ItemId) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Asks the user to approve an app's access (D46: a YubiKey touch, not a click): **one round**
    /// (one prompt and one touch wait, with at most one PIN). Called at most once at a time; the
    /// service keeps a yes for that connection only (see [`ApprovalRequest`]), and asks again after
    /// [`Approval::TimedOut`] (see [`approval_wait_limit`](Self::approval_wait_limit)).
    fn approve(&self, request: ApprovalRequest) -> impl Future<Output = Approval> + Send;

    /// The longest one request may wait for its approval, over every round. Read once per request.
    /// Default: [`DEFAULT_APPROVAL_WAIT_LIMIT`]; the daemon uses its idle-lock time.
    fn approval_wait_limit(&self) -> Duration {
        DEFAULT_APPROVAL_WAIT_LIMIT
    }

    /// A caller starts waiting for the vault to unlock (`Prompt()` while locked, the moment
    /// gnome-keyring would show its unlock dialog); `wants` says what for ("to read a keyring
    /// secret"). The daemon asks for the PIN or master password in its own prompt window (D61,
    /// [`crate::unlock_prompt`]), or, when that window can't open, nudges the owner: it opens the
    /// vault window and shows a notification ([`crate::nudge`]). Nowhere else may ask for a
    /// credential (TM-R21). Default: nothing.
    fn caller_waiting(&self, _caller: &CallerInfo, _wants: &str) {}

    /// D123: `caller`'s write of the item labelled `label` failed, and it wasn't the caller's fault.
    /// A prompt can't tell the app why, and most apps don't tell their user, so the store tells the
    /// owner. Default: nothing.
    fn write_failed(&self, _caller: &CallerInfo, _write: FailedWrite, _label: &str) {}

    /// D63: whether `caller`'s app is remembered for `access` to `id` (a store id): it then gets it
    /// with no touch. `access` is never [`Access::Create`]. Default: nothing is remembered.
    fn remembered(&self, _caller: &CallerInfo, _access: Access, _id: &ItemId) -> bool {
        false
    }

    /// D63: a touch approved `access` to `ids` (store ids) for `caller`; the store may remember
    /// that for the caller's app. For [`Access::Create`], `ids` holds the item the app created,
    /// which it then owns (read, change, delete). Never called for access given without a touch
    /// (D62 follow-on, or a remembered app). Default: nothing is remembered.
    fn remember(&self, _caller: &CallerInfo, _access: Access, _ids: &[ItemId]) {}

    /// How an approval prompt names item `id` whose label is `label` (audit run 1, C3: the daemon
    /// names it by its title before another app renamed it in this lock period, with a warning).
    /// Default: the label.
    fn prompt_label(&self, _id: &ItemId, label: &str) -> String {
        label.to_owned()
    }
}

pub(crate) type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Object-safe twin of [`KeyringStore`], so the D-Bus objects need no generic parameter.
pub(crate) trait DynStore: Send + Sync + 'static {
    fn state(&self) -> watch::Receiver<StoreState>;
    fn list(&self) -> BoxFuture<'_, Result<Vec<ItemMeta>, StoreError>>;
    fn get_secret<'a>(&'a self, id: &'a ItemId)
    -> BoxFuture<'a, Result<KeyringSecret, StoreError>>;
    fn create(&self, item: NewItem) -> BoxFuture<'_, Result<ItemMeta, StoreError>>;
    fn update<'a>(
        &'a self,
        id: &'a ItemId,
        update: ItemUpdate,
    ) -> BoxFuture<'a, Result<ItemMeta, StoreError>>;
    fn delete<'a>(&'a self, id: &'a ItemId) -> BoxFuture<'a, Result<(), StoreError>>;
    fn is_shared<'a>(&'a self, id: &'a ItemId) -> BoxFuture<'a, bool>;
    fn approve(&self, request: ApprovalRequest) -> BoxFuture<'_, Approval>;
    fn approval_wait_limit(&self) -> Duration;
    fn caller_waiting(&self, caller: &CallerInfo, wants: &str);
    fn write_failed(&self, caller: &CallerInfo, write: FailedWrite, label: &str);
    fn remembered(&self, caller: &CallerInfo, access: Access, id: &ItemId) -> bool;
    fn remember(&self, caller: &CallerInfo, access: Access, ids: &[ItemId]);
    fn prompt_label(&self, id: &ItemId, label: &str) -> String;
}

impl<S: KeyringStore> DynStore for S {
    fn state(&self) -> watch::Receiver<StoreState> {
        KeyringStore::state(self)
    }
    fn list(&self) -> BoxFuture<'_, Result<Vec<ItemMeta>, StoreError>> {
        Box::pin(KeyringStore::list(self))
    }
    fn get_secret<'a>(
        &'a self,
        id: &'a ItemId,
    ) -> BoxFuture<'a, Result<KeyringSecret, StoreError>> {
        Box::pin(KeyringStore::get_secret(self, id))
    }
    fn create(&self, item: NewItem) -> BoxFuture<'_, Result<ItemMeta, StoreError>> {
        Box::pin(KeyringStore::create(self, item))
    }
    fn update<'a>(
        &'a self,
        id: &'a ItemId,
        update: ItemUpdate,
    ) -> BoxFuture<'a, Result<ItemMeta, StoreError>> {
        Box::pin(KeyringStore::update(self, id, update))
    }
    fn delete<'a>(&'a self, id: &'a ItemId) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(KeyringStore::delete(self, id))
    }
    fn is_shared<'a>(&'a self, id: &'a ItemId) -> BoxFuture<'a, bool> {
        Box::pin(KeyringStore::is_shared(self, id))
    }
    fn approve(&self, request: ApprovalRequest) -> BoxFuture<'_, Approval> {
        Box::pin(KeyringStore::approve(self, request))
    }
    fn approval_wait_limit(&self) -> Duration {
        KeyringStore::approval_wait_limit(self)
    }
    fn caller_waiting(&self, caller: &CallerInfo, wants: &str) {
        KeyringStore::caller_waiting(self, caller, wants);
    }
    fn write_failed(&self, caller: &CallerInfo, write: FailedWrite, label: &str) {
        KeyringStore::write_failed(self, caller, write, label);
    }
    fn remembered(&self, caller: &CallerInfo, access: Access, id: &ItemId) -> bool {
        KeyringStore::remembered(self, caller, access, id)
    }
    fn remember(&self, caller: &CallerInfo, access: Access, ids: &[ItemId]) {
        KeyringStore::remember(self, caller, access, ids);
    }
    fn prompt_label(&self, id: &ItemId, label: &str) -> String {
        KeyringStore::prompt_label(self, id, label)
    }
}

/// Whether `attributes` has every pair of `query` (spec §5: case-sensitive equality). An empty
/// query matches everything.
pub(crate) fn matches(attributes: &Attributes, query: &Attributes) -> bool {
    query
        .iter()
        .all(|(k, v)| attributes.get(k).is_some_and(|have| have == v))
}
