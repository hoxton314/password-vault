//! `org.freedesktop.Secret.Item`: one item of the Keyring vault.

use std::collections::HashMap;
use std::sync::Arc;

use zbus::message::Header;
use zbus::{OwnedObjectPath, interface};

use super::collection::locked_for;
use super::prompt::PromptAction;
use super::service::{Inner, no_object, sender_of};
use super::store::{Access, FailedWrite, ItemId, ItemMeta, ItemUpdate};
use super::wire::{Secret, SsError};

pub(crate) struct ItemIface {
    pub(crate) inner: Arc<Inner>,
    pub(crate) id: ItemId,
}

impl ItemIface {
    /// The item's metadata, only while the vault is unlocked (locked: nothing but the id is known).
    async fn meta(&self) -> Option<ItemMeta> {
        if !self.inner.unlocked() {
            return None;
        }
        self.inner.meta(&self.id).await.ok()
    }

    /// The item's label as the owner's prompts and notifications name it.
    async fn label_for_owner(&self) -> String {
        self.meta()
            .await
            .map(|m| self.inner.store.prompt_label(&m.id, &m.label))
            .unwrap_or_default()
    }

    /// The caller's connection was approved for `access` on this item (P3B-5).
    async fn require(&self, hdr: &Header<'_>, access: Access) -> Result<(), SsError> {
        let caller = self.inner.caller(hdr).await?;
        if self.inner.allowed(&caller, access, Some(&self.id)) {
            Ok(())
        } else if access == Access::Read {
            Err(SsError::IsLocked(
                "locked: call Unlock on the item first".into(),
            ))
        } else {
            // SPEC-DEVIATION: Unlock approves reading only (P3B-5). Changing an item needs an
            // approval for that change: CreateItem with replace = true (libsecret's own store
            // path) asks for it; SetSecret and the property setters can't raise a prompt.
            Err(SsError::IsLocked(
                "not approved to change this item: store it with CreateItem(replace = true)".into(),
            ))
        }
    }

    async fn set_open(&self, hdr: Option<&Header<'_>>) -> zbus::fdo::Result<()> {
        let Some(hdr) = hdr else {
            return Err(zbus::fdo::Error::AccessDenied("no caller".into()));
        };
        let caller = self
            .inner
            .caller(hdr)
            .await
            .map_err(|e| zbus::fdo::Error::AccessDenied(e.to_string()))?;
        if self.inner.allowed(&caller, Access::Write, Some(&self.id)) {
            Ok(())
        } else {
            // SPEC-DEVIATION: property setters can only return the standard D-Bus errors in zbus,
            // so a locked item answers AccessDenied (text names IsLocked) instead of IsLocked.
            Err(zbus::fdo::Error::AccessDenied(
                "org.freedesktop.Secret.Error.IsLocked: unlock the item first".into(),
            ))
        }
    }
}

#[interface(name = "org.freedesktop.Secret.Item")]
impl ItemIface {
    /// Done at once when open for the caller; else a prompt.
    async fn delete(&self, #[zbus(header)] hdr: Header<'_>) -> Result<OwnedObjectPath, SsError> {
        let caller = self.inner.caller(&hdr).await?;
        // D73: a shared item is never deleted over D-Bus; refused before any prompt or touch.
        if self.inner.is_shared(&self.id).await {
            return Err(SsError::NotSupported(
                "a shared keyring item can't be deleted by an app; move or trash it in pvault"
                    .into(),
            ));
        }
        if self.inner.allowed(&caller, Access::Delete, Some(&self.id)) {
            let label = self.label_for_owner().await;
            let done = self.inner.delete(&self.id).await;
            (self.inner).written(&caller, FailedWrite::Delete, &label, done)?;
            return Ok(no_object());
        }
        self.inner
            .new_prompt(
                caller,
                PromptAction::Delete {
                    id: self.id.clone(),
                },
            )
            .await
    }

    async fn get_secret(
        &self,
        session: OwnedObjectPath,
        #[zbus(header)] hdr: Header<'_>,
    ) -> Result<(Secret,), SsError> {
        // One out argument, the `(oayays)` struct (spec): a bare `Secret` would go out as four
        // loose arguments, which GLib/python callers refuse.
        let sender = sender_of(&hdr)?;
        self.inner.check_session(&sender, session.as_str())?;
        self.require(&hdr, Access::Read).await?;
        let k = self.inner.get_secret(&self.id).await?;
        if let Ok(c) = self.inner.caller(&hdr).await {
            tracing::info!(app = %c.display_name(), "secret service: secret read");
        }
        self.inner.encode(&sender, &session, k).map(|s| (s,))
    }

    async fn set_secret(
        &self,
        secret: Secret,
        #[zbus(header)] hdr: Header<'_>,
    ) -> Result<(), SsError> {
        let sender = sender_of(&hdr)?;
        self.inner.check_session(&sender, secret.session.as_str())?;
        self.require(&hdr, Access::Write).await?;
        let secret = self.inner.decode(&sender, secret)?;
        let caller = self.inner.caller(&hdr).await?;
        let label = self.label_for_owner().await;
        let done = self
            .inner
            .update(
                &self.id,
                ItemUpdate {
                    secret: Some(secret),
                    ..ItemUpdate::default()
                },
            )
            .await;
        (self.inner).written(&caller, FailedWrite::Save, &label, done)
    }

    #[zbus(property)]
    async fn locked(&self, #[zbus(header)] hdr: Option<Header<'_>>) -> bool {
        locked_for(&self.inner, hdr.as_ref(), Some(&self.id)).await
    }

    /// Metadata (D20): readable whenever the vault is unlocked, approved or not, as with
    /// gnome-keyring. Empty while locked.
    #[zbus(property)]
    async fn attributes(&self) -> HashMap<String, String> {
        self.meta()
            .await
            .map(|m| m.attributes.into_iter().collect())
            .unwrap_or_default()
    }

    #[zbus(property)]
    async fn set_attributes(
        &mut self,
        attributes: HashMap<String, String>,
        #[zbus(header)] hdr: Option<Header<'_>>,
    ) -> zbus::fdo::Result<()> {
        self.set_open(hdr.as_ref()).await?;
        let update = ItemUpdate {
            attributes: Some(attributes.into_iter().collect()),
            ..ItemUpdate::default()
        };
        self.inner
            .update(&self.id, update)
            .await
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))
    }

    #[zbus(property)]
    async fn label(&self) -> String {
        self.meta().await.map(|m| m.label).unwrap_or_default()
    }

    #[zbus(property)]
    async fn set_label(
        &mut self,
        label: String,
        #[zbus(header)] hdr: Option<Header<'_>>,
    ) -> zbus::fdo::Result<()> {
        self.set_open(hdr.as_ref()).await?;
        let update = ItemUpdate {
            label: Some(label),
            ..ItemUpdate::default()
        };
        self.inner
            .update(&self.id, update)
            .await
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))
    }

    #[zbus(property)]
    async fn created(&self) -> u64 {
        self.meta().await.map(|m| m.created).unwrap_or(0)
    }

    #[zbus(property)]
    async fn modified(&self) -> u64 {
        self.meta().await.map(|m| m.modified).unwrap_or(0)
    }
}
