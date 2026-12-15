//! Attachments (api.md §6, crypto §6): STREAM-encrypted on the client, uploaded in 8 MiB parts
//! **before** the item commit that lists them, downloaded and checked against the item's
//! `AttachmentRef`.
//!
//! Uploads are resumable: [`Client::prepare_attachment`] encrypts once and returns the blob with its
//! `AttachmentRef`; [`Client::upload_attachment`] creates the upload (a repeat answers with the bytes
//! already received) and sends only the missing parts. Keep the [`UploadedAttachment`] until the item
//! commit succeeded.

use serde::Serialize;

use super::Client;
use super::device::DeviceSigner;
use super::error::{Error, Result};
use super::http::Call;
use super::transport::{Method, Transport};
use super::wire::{UploadWire, b64_arr};
use crate::attachment::{
    AttachmentContext, decrypt_attachment, encrypt_attachment, generate_attachment_key,
};
use crate::encoding::{AttachmentId, ItemId, VaultId};
use crate::model::{AttachmentRef, Extra};
use crate::rng::OsRng;
use crate::secret::SecretBytes;

/// Upload part size (api.md §6).
pub const PART_SIZE: usize = 8 << 20;

/// An encrypted attachment ready to upload: the blob (ciphertext) and the `AttachmentRef` to put
/// into the item's details (it holds the `AttachmentKey`: treat it as a secret).
pub struct UploadedAttachment {
    /// Vault.
    pub vault_id: VaultId,
    /// Item it belongs to.
    pub item_id: ItemId,
    /// The reference for `details.attachments` (data-model §2.3).
    pub reference: AttachmentRef,
    blob: Vec<u8>,
}

impl UploadedAttachment {
    /// An encrypted blob and its reference (the rotation's re-encryption, crypto §9).
    pub(crate) fn new(
        vault_id: VaultId,
        item_id: ItemId,
        reference: AttachmentRef,
        blob: Vec<u8>,
    ) -> Self {
        Self {
            vault_id,
            item_id,
            reference,
            blob,
        }
    }

    /// The reference, once the upload completed (it goes into the item's details).
    pub fn into_reference(self) -> AttachmentRef {
        self.reference
    }
}

impl core::fmt::Debug for UploadedAttachment {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UploadedAttachment")
            .field("attachment_id", &self.reference.attachment_id)
            .field("blob_len", &self.blob.len())
            .finish_non_exhaustive()
    }
}

impl<T: Transport, S: DeviceSigner> Client<T, S> {
    /// Encrypts `plaintext` for `(vault, item)` under a fresh `AttachmentKey` (crypto §6).
    pub fn prepare_attachment(
        &self,
        vault_id: VaultId,
        item_id: ItemId,
        name: &str,
        mime: &str,
        plaintext: &[u8],
    ) -> Result<UploadedAttachment> {
        self.vault(&vault_id)?;
        let attachment_id = AttachmentId::random(&mut OsRng)?;
        let key = generate_attachment_key(&mut OsRng)?;
        let ctx = AttachmentContext {
            vault_id,
            item_id,
            attachment_id,
        };
        let (blob, summary) = encrypt_attachment(&key, &ctx, plaintext, &mut OsRng)?;
        Ok(UploadedAttachment {
            vault_id,
            item_id,
            reference: AttachmentRef {
                attachment_id,
                name: name.to_owned(),
                mime: mime.to_owned(),
                size: summary.plaintext_len,
                chunk_size: u64::from(summary.chunk_size),
                blob_hash: summary.blob_hash,
                key,
                added_at: self.config.now(),
                extra: Extra::default(),
            },
            blob,
        })
    }

    /// Creates the upload (or resumes it: a repeat answers with `received`), sends the missing
    /// parts and completes it (the server checks length, hash and header). Then list the id in the
    /// item's commit (`attachment_ids`) and the reference in its details.
    pub async fn upload_attachment(&mut self, a: &UploadedAttachment) -> Result<()> {
        #[derive(Serialize)]
        struct Create {
            attachment_id: AttachmentId,
            item_id: ItemId,
            size: u64,
        }
        #[derive(Serialize)]
        struct Complete {
            #[serde(with = "b64_arr")]
            blob_hash: [u8; 32],
        }
        self.ensure_fresh().await?;
        let id = a.reference.attachment_id;
        let size = a.blob.len() as u64;
        let created: UploadWire = self
            .call_json(
                Call::post(format!("/v1/vaults/{}/attachments", a.vault_id))
                    .json(&Create {
                        attachment_id: id,
                        item_id: a.item_id,
                        size,
                    })?
                    .idem()?,
                "attachment create",
            )
            .await?;
        let received =
            usize::try_from(created.received).map_err(|_| Error::Protocol("received"))?;
        if received % PART_SIZE != 0 && received != a.blob.len() {
            return Err(Error::Protocol("received is not at a part boundary"));
        }
        let first = if received >= a.blob.len() {
            usize::MAX // everything received: complete only
        } else {
            received / PART_SIZE
        };
        for (n, part) in a.blob.chunks(PART_SIZE).enumerate().skip(first) {
            self.ensure_fresh().await?;
            let _: UploadWire = self
                .call_json(
                    Call::new(Method::Put, format!("/v1/attachments/{id}/parts/{n}"))
                        .raw(part.to_vec(), "application/octet-stream"),
                    "attachment part",
                )
                .await?;
        }
        self.call(
            Call::post(format!("/v1/attachments/{id}/complete")).json(&Complete {
                blob_hash: a.reference.blob_hash,
            })?,
        )
        .await?;
        Ok(())
    }

    /// Downloads an attachment and decrypts it with the key from the item's details, checking the
    /// blob hash and the STREAM authentication (crypto §6).
    pub async fn download_attachment(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        reference: &AttachmentRef,
    ) -> Result<SecretBytes> {
        self.ensure_fresh().await?;
        let r = self
            .call(Call::get(format!(
                "/v1/attachments/{}",
                reference.attachment_id
            )))
            .await?;
        let chunk = u32::try_from(reference.chunk_size).map_err(|_| Error::Protocol("chunk"))?;
        Ok(decrypt_attachment(
            &reference.key,
            &AttachmentContext {
                vault_id,
                item_id,
                attachment_id: reference.attachment_id,
            },
            chunk,
            &r.body,
            &reference.blob_hash,
        )?)
    }

    /// Aborts an upload that no commit linked (`DELETE /v1/attachments/{id}`).
    pub async fn abort_attachment(&mut self, attachment_id: AttachmentId) -> Result<()> {
        self.ensure_fresh().await?;
        self.call(Call::new(
            Method::Delete,
            format!("/v1/attachments/{attachment_id}"),
        ))
        .await?;
        Ok(())
    }
}
