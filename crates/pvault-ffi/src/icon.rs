//! Item icons (data-model §2.4 `icon`, §17): a login's site favicon, stored inside the encrypted
//! overview. The apps never parse PNG: the core validates the stored bytes and hands out RGBA
//! ([`IconImage`]: 64×64, or 32×32 for a legacy icon written before 2026-11-19). Draw it at the
//! tile's size in device pixels with the platform's high-quality (smooth) scaling. List rows carry [`ItemSummary::icon_key`](crate::ItemSummary::icon_key); fetch the
//! pixels once per key with [`VaultClient::item_icon`] and keep them in memory only (never on disk,
//! data-model §7). Show icons in lists and the item header only, never on a security surface
//! (AutoFill confirmations, re-auth sheets, passkey sheets, unlock), always next to the title and host.

use pvault_core::icon::{IconPixels, decode_stored};

use crate::client::{VaultClient, now_ms};
use crate::client_items::item_id_of;
use crate::error::{PvaultError, Result};

/// A decoded icon: `width` × `height` 8-bit RGBA, straight alpha, rows top to bottom
/// (`rgba.len() == width * height * 4`). Square: 64 × 64, or 32 × 32 for a legacy icon.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct IconImage {
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
    /// The pixels.
    pub rgba: Vec<u8>,
}

impl From<IconPixels> for IconImage {
    fn from(p: IconPixels) -> Self {
        Self {
            width: p.width(),
            height: p.height(),
            rgba: p.into_rgba(),
        }
    }
}

/// Decodes stored icon bytes (the strict stored-format check first): anything but a ≤ 12 KiB 64×64
/// (or legacy ≤ 4 KiB 32×32) RGBA PNG is `InvalidInput` `icon_bad_stored` (show the letter tile).
#[uniffi::export]
pub fn icon_decode(png: Vec<u8>) -> Result<IconImage> {
    decode_stored(&png)
        .map(Into::into)
        .map_err(|e| PvaultError::invalid(e.code(), e.to_string()))
}

#[uniffi::export]
impl VaultClient {
    /// The login's icon as pixels, or `None` (not a login, no icon, or stored bytes that fail the
    /// check). Decrypts only the overview.
    pub async fn item_icon(&self, item_id: String) -> Result<Option<IconImage>> {
        let id = item_id_of(&item_id)?;
        self.op(move |g| async move {
            let v = crate::client_items::locate(&g.client, &id)?;
            Ok(g.client.item_icon_pixels(&v, &id)?.map(Into::into))
        })
        .await
    }

    /// Whether a fill or save of this login on the web page `page_url` (the top-level page) could
    /// write its icon: https, the page host equals the host of one of its `web` entries, a writable
    /// vault, not trashed or archived, no icon or one older than 30 days (or a legacy 32×32 one).
    /// Check it before reading a
    /// favicon. `false` for anything unknown or locked.
    pub async fn item_icon_wanted(&self, item_id: String, page_url: String) -> bool {
        let Ok(id) = item_id_of(&item_id) else {
            return false;
        };
        self.op(move |g| async move { Ok(g.client.item_icon_wanted(&id, &page_url, now_ms())) })
            .await
            .unwrap_or(false)
    }

    /// Stores the favicon `png` (untrusted bytes, as read for `page_url`) as the login's icon: the
    /// core re-checks the rules of [`item_icon_wanted`](Self::item_icon_wanted), normalises the PNG
    /// (≤ 32 KiB, ≤ 128×128, re-encoded to 64×64, ≤ 12 KiB) and the write is rate-limited (one per
    /// item per minute, 20 per 10 minutes). `true` when written (persist the device state as after any
    /// commit), `false` when nothing changed. Refusals are `InvalidInput` with an `icon_*` code
    /// (`icon_not_png`, `icon_host_mismatch`, `icon_rate_limited`, …), `Conflict` `read_only_item`,
    /// `InvalidInput` `not_found`. Never log the page.
    pub async fn set_item_icon(
        &self,
        item_id: String,
        page_url: String,
        png: Vec<u8>,
    ) -> Result<bool> {
        let id = item_id_of(&item_id)?;
        self.op(move |mut g| async move {
            crate::client_items::unlocked(&g.client)?;
            let now = now_ms();
            // The rate limit before the PNG is decoded; counted only for a write that goes out.
            g.icon_limiter
                .check(&id, now)
                .map_err(|e| PvaultError::invalid(e.code(), e.to_string()))?;
            let Some(w) = g.client.set_item_icon_prepare(id, &page_url, &png, now)? else {
                return Ok(false);
            };
            g.icon_limiter
                .try_acquire(w.item_id(), now)
                .map_err(|e| PvaultError::invalid(e.code(), e.to_string()))?;
            g.client.commit_item_icon(w).await?;
            Ok(true)
        })
        .await
    }

    /// Removes the login's icon (the item editor's "Remove icon"). `true` when one was removed.
    pub async fn remove_item_icon(&self, item_id: String) -> Result<bool> {
        let id = item_id_of(&item_id)?;
        self.op(move |mut g| async move { Ok(g.client.remove_item_icon(id).await?.is_some()) })
            .await
    }
}
