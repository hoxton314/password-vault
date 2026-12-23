//! `org.freedesktop.Secret.Collection`: the Keyring vault, at `collection/login` and at the
//! `default` alias path.

use std::collections::HashMap;
use std::sync::Arc;

use zbus::message::Header;
use zbus::object_server::SignalEmitter;
use zbus::{OwnedObjectPath, OwnedVariant, interface};

use super::prompt::PromptAction;
use super::service::{Inner, no_object, sender_of};
use super::store::{Access, Attributes, FailedWrite, ItemId};
use super::wire::{Secret, SsError};

pub(crate) const PROP_LABEL: &str = "org.freedesktop.Secret.Item.Label";
pub(crate) const PROP_ATTRIBUTES: &str = "org.freedesktop.Secret.Item.Attributes";

/// Label and attributes from `CreateItem` properties (unknown properties are ignored, as the spec
/// allows).
pub(crate) fn item_properties(
    props: HashMap<String, OwnedVariant>,
) -> Result<(String, Attributes), SsError> {
    let mut label = String::new();
    let mut attributes = Attributes::new();
    for (k, v) in props {
        match k.as_str() {
            PROP_LABEL => {
                label = String::try_from(v)
                    .map_err(|_| SsError::InvalidArgs("Label must be a string".into()))?;
            }
            PROP_ATTRIBUTES => {
                let map = HashMap::<String, String>::try_from(v)
                    .map_err(|_| SsError::InvalidArgs("Attributes must be a{ss}".into()))?;
                attributes = map.into_iter().collect();
            }
            _ => {}
        }
    }
    Ok((label, attributes))
}

/// The collection object (served twice: real path and alias path).
pub(crate) struct CollectionIface {
    pub(crate) inner: Arc<Inner>,
}

#[interface(name = "org.freedesktop.Secret.Collection")]
impl CollectionIface {
    /// The Keyring vault can't be deleted over D-Bus.
    async fn delete(&self, #[zbus(header)] hdr: Header<'_>) -> Result<OwnedObjectPath, SsError> {
        self.inner.caller(&hdr).await?;
        Err(SsError::AccessDenied(
            "the Keyring vault can only be deleted in the app".into(),
        ))
    }

    async fn search_items(
        &self,
        attributes: HashMap<String, String>,
        #[zbus(header)] hdr: Header<'_>,
    ) -> Result<Vec<OwnedObjectPath>, SsError> {
        self.inner.caller(&hdr).await?;
        let query: Attributes = attributes.into_iter().collect();
        let ids = self.inner.search(&query).await?;
        Ok(ids.iter().map(Inner::item_path).collect())
    }

    /// Done at once when open for the caller; else a prompt (wait for unlock, then approval).
    #[zbus(out_args("item", "prompt"))]
    async fn create_item(
        &self,
        properties: HashMap<String, OwnedVariant>,
        secret: Secret,
        replace: bool,
        #[zbus(header)] hdr: Header<'_>,
    ) -> Result<(OwnedObjectPath, OwnedObjectPath), SsError> {
        let caller = self.inner.caller(&hdr).await?;
        let sender = sender_of(&hdr)?;
        let (label, attributes) = item_properties(properties)?;
        let secret = self.inner.decode(&sender, secret)?;
        // Replacing an item this connection may already change needs no new approval. A new item
        // always does (P3B-5: an approval covers only what it showed).
        if self.inner.unlocked()
            && let Some(old) = self.inner.replace_target(&attributes, replace).await?
            && self.inner.allowed(&caller, Access::Write, Some(&old.id))
        {
            let done = self.inner.replace(&old.id, label.clone(), secret).await;
            let id = (self.inner).written(&caller, FailedWrite::Save, &label, done)?;
            return Ok((Inner::item_path(&id), no_object()));
        }
        let prompt = self
            .inner
            .new_prompt(
                caller,
                PromptAction::Create {
                    label,
                    attributes,
                    secret,
                    replace,
                },
            )
            .await?;
        Ok((no_object(), prompt))
    }

    #[zbus(signal)]
    pub(crate) async fn item_created(
        emitter: &SignalEmitter<'_>,
        item: zbus::ObjectPath<'_>,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    pub(crate) async fn item_deleted(
        emitter: &SignalEmitter<'_>,
        item: zbus::ObjectPath<'_>,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    pub(crate) async fn item_changed(
        emitter: &SignalEmitter<'_>,
        item: zbus::ObjectPath<'_>,
    ) -> zbus::Result<()>;

    #[zbus(property)]
    async fn items(&self) -> Vec<OwnedObjectPath> {
        self.inner.registered_paths().await
    }

    #[zbus(property)]
    fn label(&self) -> String {
        self.inner.label.clone()
    }

    #[zbus(property)]
    fn set_label(&mut self, _label: String) -> zbus::fdo::Result<()> {
        Err(zbus::fdo::Error::PropertyReadOnly(
            "rename the Keyring vault in the app".into(),
        ))
    }

    /// Per caller: locked until the vault is unlocked **and** this app is approved.
    #[zbus(property)]
    async fn locked(&self, #[zbus(header)] hdr: Option<Header<'_>>) -> bool {
        locked_for(&self.inner, hdr.as_ref(), None).await
    }

    #[zbus(property)]
    async fn created(&self) -> u64 {
        if !self.inner.unlocked() {
            return 0;
        }
        match self.inner.list().await {
            Ok(items) => items.iter().map(|m| m.created).min().unwrap_or(0),
            Err(_) => 0,
        }
    }

    #[zbus(property)]
    async fn modified(&self) -> u64 {
        if !self.inner.unlocked() {
            return 0;
        }
        match self.inner.list().await {
            Ok(items) => items.iter().map(|m| m.modified).max().unwrap_or(0),
            Err(_) => 0,
        }
    }
}

/// `Locked` for whoever reads the property (no header = a change signal: vault state only). For
/// an item: unless this connection may read it; for the collection (`None`): unless it may read
/// every item.
pub(crate) async fn locked_for(
    inner: &Inner,
    hdr: Option<&Header<'_>>,
    item: Option<&ItemId>,
) -> bool {
    if !inner.unlocked() {
        return true;
    }
    match hdr {
        Some(h) => match inner.caller(h).await {
            Ok(c) => !inner.allowed(&c, Access::Read, item),
            Err(_) => true,
        },
        None => false,
    }
}
