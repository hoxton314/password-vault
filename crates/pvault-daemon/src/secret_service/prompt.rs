//! `org.freedesktop.Secret.Prompt`: how callers wait.
//!
//! `Prompt()` waits, as long as it takes, for the vault to be unlocked (the store's
//! `caller_waiting` asks for the PIN or master password in the daemon's own prompt window, D61,
//! or nudges the owner to the vault window when that can't open), then
//! asks the daemon for the D46 approval (YubiKey touch) of exactly this operation on exactly these
//! items, unless this connection was approved for it already, then does the operation and emits
//! `Completed`. `Dismiss()`, the caller disconnecting, a lock or a refused approval end it with
//! `Completed(dismissed = true)`. An approval nobody answers in time is asked again
//! (`Inner::approve`) until the idle-lock time has passed: Chromium/Edge drop their encrypted
//! cookies when the Safe Storage prompt comes back dismissed.

use std::sync::{Arc, Mutex};

use tokio::sync::Notify;
use zbus::message::Header;
use zbus::object_server::SignalEmitter;
use zbus::{OwnedObjectPath, OwnedVariant, interface};

use super::caller::CallerInfo;
use super::service::{Ask, Inner, lock, sender_of, variant_empty, variant_path, variant_paths};
use super::store::{Access, Attributes, FailedWrite, ItemId, KeyringSecret};
use super::wire::SsError;

/// What a prompt does once the vault is open for the caller.
pub(crate) enum PromptAction {
    /// `Service.Unlock`: result `ao`.
    Unlock {
        /// The objects to report unlocked.
        objects: Vec<OwnedObjectPath>,
    },
    /// `Collection.CreateItem`: result `o`.
    Create {
        label: String,
        attributes: Attributes,
        secret: KeyringSecret,
        replace: bool,
    },
    /// `Item.Delete`: result empty.
    Delete { id: ItemId },
}

impl PromptAction {
    /// The `Completed` result sent when this prompt is dismissed: an empty value **of the type the
    /// request's result has** (gnome-keyring's shape). libsecret checks the type even when
    /// `dismissed` is true: 0.21.8 logs "received unexpected result type s from Completed signal
    /// instead of expected o" for a `CreateItem` and then fails its task with no error
    /// (`g_task_return_error: assertion 'error != NULL' failed`; owner report 2026-11-24, gvfsd-smb).
    pub(crate) fn dismissed_result(&self) -> fn() -> OwnedVariant {
        match self {
            // `ao`: no objects unlocked.
            Self::Unlock { .. } => || variant_paths(Vec::new()),
            // `o`: the null path `/`, as the spec uses for "no item".
            Self::Create { .. } => || variant_path(OwnedObjectPath::try_from("/").expect("valid")),
            // Same type as the successful result (libsecret asks for no type here).
            Self::Delete { .. } => variant_empty,
        }
    }
}

pub(crate) struct PromptIface {
    inner: Arc<Inner>,
    path: String,
    caller: Arc<CallerInfo>,
    action: Mutex<Option<PromptAction>>,
    cancel: Arc<Notify>,
    /// The `Completed` result for a dismissal ([`PromptAction::dismissed_result`]).
    dismissed: fn() -> OwnedVariant,
}

impl PromptIface {
    pub(crate) fn new(
        inner: Arc<Inner>,
        path: String,
        caller: Arc<CallerInfo>,
        action: PromptAction,
        cancel: Arc<Notify>,
    ) -> Self {
        Self {
            inner,
            path,
            caller,
            dismissed: action.dismissed_result(),
            action: Mutex::new(Some(action)),
            cancel,
        }
    }

    fn check_owner(&self, hdr: &Header<'_>) -> Result<(), SsError> {
        if sender_of(hdr)? == self.caller.bus_name {
            Ok(())
        } else {
            Err(SsError::AccessDenied("not your prompt".into()))
        }
    }
}

/// Labels of `ids` (public ids) as approval prompts name them (audit run 1, C3), in order;
/// unknown ids are skipped.
async fn labels_of(inner: &Inner, ids: &[ItemId]) -> Vec<String> {
    let Ok(items) = inner.list().await else {
        return Vec::new();
    };
    ids.iter()
        .filter_map(|id| {
            items
                .iter()
                .find(|m| &m.id == id)
                .map(|m| inner.store.prompt_label(&m.id, &m.label))
        })
        .collect()
}

/// Waits for the unlock, asks for the approval of exactly what will happen, runs the action.
/// `None` = dismissed.
async fn run(
    inner: Arc<Inner>,
    caller: Arc<CallerInfo>,
    action: PromptAction,
) -> Option<OwnedVariant> {
    if !inner.unlocked() {
        let wants = match &action {
            PromptAction::Unlock { .. } => "to read keyring secrets",
            PromptAction::Create { .. } => "to save a keyring secret",
            PromptAction::Delete { .. } => "to delete a keyring secret",
        };
        inner.store.caller_waiting(&caller, wants);
        inner.wait_unlocked().await;
    }
    let result = match action {
        PromptAction::Unlock { objects } => {
            let whole = objects.iter().any(|o| Inner::is_collection(o.as_str()));
            let ids: Vec<ItemId> = objects
                .iter()
                .filter_map(|o| Inner::id_of(o.as_str()))
                .collect();
            let labels = if whole {
                inner
                    .list()
                    .await
                    .map(|v| {
                        v.into_iter()
                            .map(|m| inner.store.prompt_label(&m.id, &m.label))
                            .collect()
                    })
                    .unwrap_or_default()
            } else {
                labels_of(&inner, &ids).await
            };
            let ask = Ask {
                access: Access::Read,
                ids,
                whole,
                labels,
            };
            inner.approve(&caller, &ask).await?;
            Ok(variant_paths(objects))
        }
        PromptAction::Create {
            label,
            attributes,
            secret,
            replace,
        } => match inner.replace_target(&attributes, replace).await {
            Err(e) => Err(e),
            Ok(Some(old)) => {
                let ask = Ask {
                    access: Access::Write,
                    ids: vec![old.id.clone()],
                    whole: false,
                    labels: vec![inner.store.prompt_label(&old.id, &old.label)],
                };
                inner.approve(&caller, &ask).await?;
                let done = inner.replace(&old.id, label.clone(), secret).await;
                inner
                    .written(&caller, FailedWrite::Save, &label, done)
                    .map(|id| variant_path(Inner::item_path(&id)))
            }
            Ok(None) => {
                let ask = Ask {
                    access: Access::Create,
                    ids: Vec::new(),
                    whole: false,
                    labels: vec![label.clone()],
                };
                let epoch = inner.approve(&caller, &ask).await?;
                let done = inner.create_new(label.clone(), attributes, secret).await;
                inner
                    .written(&caller, FailedWrite::Save, &label, done)
                    .map(|id| {
                        inner.grant_created(&caller, epoch, &id);
                        variant_path(Inner::item_path(&id))
                    })
            }
        },
        PromptAction::Delete { id } => {
            let ask = Ask {
                access: Access::Delete,
                labels: labels_of(&inner, std::slice::from_ref(&id)).await,
                ids: vec![id.clone()],
                whole: false,
            };
            inner.approve(&caller, &ask).await?;
            let label = ask.labels.first().map_or("", String::as_str);
            let done = inner.delete(&id).await;
            inner
                .written(&caller, FailedWrite::Delete, label, done)
                .map(|()| variant_empty())
        }
    };
    match result {
        Ok(v) => Some(v),
        Err(e) => {
            // The spec gives a prompt no error channel: report it as dismissed. The owner was told
            // (`Inner::written`).
            tracing::warn!(error = %e, "secret service: prompted operation failed");
            None
        }
    }
}

async fn complete(
    inner: &Inner,
    path: &str,
    result: Option<OwnedVariant>,
    on_dismiss: fn() -> OwnedVariant,
) {
    let dismissed = result.is_none();
    let value = result.unwrap_or_else(on_dismiss);
    if let Ok(em) = SignalEmitter::new(&inner.conn, path.to_owned())
        && let Err(e) = PromptIface::completed(&em, dismissed, value).await
    {
        tracing::debug!(error = %e, "secret service: Completed not sent");
    }
    inner.drop_prompt(path).await;
}

#[interface(name = "org.freedesktop.Secret.Prompt")]
impl PromptIface {
    /// Starts the wait. `window_id` is ignored: there is no dialog of ours to attach.
    async fn prompt(
        &self,
        _window_id: &str,
        #[zbus(header)] hdr: Header<'_>,
    ) -> Result<(), SsError> {
        self.check_owner(&hdr)?;
        let Some(action) = lock(&self.action).take() else {
            return Ok(()); // already running
        };
        let inner = self.inner.clone();
        let caller = self.caller.clone();
        let cancel = self.cancel.clone();
        let path = self.path.clone();
        let on_dismiss = self.dismissed;
        tokio::spawn(async move {
            let result = tokio::select! {
                r = run(inner.clone(), caller, action) => r,
                () = cancel.notified() => None,
            };
            complete(&inner, &path, result, on_dismiss).await;
        });
        Ok(())
    }

    async fn dismiss(&self, #[zbus(header)] hdr: Header<'_>) -> Result<(), SsError> {
        self.check_owner(&hdr)?;
        if lock(&self.action).take().is_some() {
            // Never started: complete it here.
            let inner = self.inner.clone();
            let path = self.path.clone();
            let on_dismiss = self.dismissed;
            tokio::spawn(async move { complete(&inner, &path, None, on_dismiss).await });
        } else {
            self.cancel.notify_one();
        }
        Ok(())
    }

    #[zbus(signal)]
    async fn completed(
        emitter: &SignalEmitter<'_>,
        dismissed: bool,
        result: OwnedVariant,
    ) -> zbus::Result<()>;
}
