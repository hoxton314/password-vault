//! Payment-card fill and save in the standalone extension (form-fill.md §12, phase F4). Every rule is
//! the core's (`Client::card_*`, `formfill::card`); this file adds the session's gates: https pages
//! only, and a fresh re-auth (`MP`) before **every** card fill (D70: the standalone extension has no
//! quick-unlock PIN, so the `MP` is the fallback; D24 is covered by the same step), releasing only the
//! value kinds the preview showed.

use pvault_core::client::Transport;
use pvault_core::encoding::{ItemId, VaultId};
use pvault_core::formfill::card::{CardCaptured, KINDS, card_save_offer, year_month};
use zeroize::Zeroizing;

use super::identity::https_page;
use super::{Session, ce, ids_json, now_ms, secret_json};
use crate::Code;

fn captured(json: &str) -> Result<CardCaptured, Code> {
    if json.len() > 16 * 1024 {
        return Err("too_large");
    }
    let c: CardCaptured = serde_json::from_str(json).map_err(|_| "malformed")?;
    if c.valid() { Ok(c) } else { Err("bad_capture") }
}

impl<T: Transport> Session<T> {
    /// `cards`: the cards a page may be filled from (§12.5). Overview facts only.
    pub(crate) fn cards(&self, url: &str, top_url: Option<&str>) -> Result<String, Code> {
        https_page(url, top_url)?;
        let now = year_month(now_ms(&self.client));
        let rows = self.client.card_rows(now).map_err(ce)?;
        Ok(super::view::to_json(&rows))
    }

    /// `cardValues`: the asked kinds of one card, after a fresh re-auth every time. A secret.
    pub(crate) fn card_values(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        kinds: &[String],
        url: &str,
        top_url: Option<&str>,
    ) -> Result<Zeroizing<String>, Code> {
        https_page(url, top_url)?;
        if kinds.is_empty()
            || kinds.len() > KINDS.len()
            || kinds.iter().any(|k| !KINDS.contains(&k.as_str()))
        {
            return Err("bad_field");
        }
        self.client
            .card_sensitive(&vault_id, &item_id)
            .map_err(ce)?;
        self.gate_always(&vault_id, &item_id)?;
        let v = self
            .client
            .card_values(&vault_id, &item_id, kinds)
            .map_err(ce)?;
        let len = serde_json::to_string(&v).map_or(0, |s| Zeroizing::new(s).len());
        Ok(secret_json(&v, len))
    }

    /// `cardSaveOffer`: what to offer for a captured card (§12.7). No number or CVV in it.
    pub(crate) fn card_save_offer(&self, captured_json: &str) -> Result<String, Code> {
        let c = captured(captured_json)?;
        let cands = self.client.card_candidates().map_err(ce)?;
        Ok(super::view::to_json(&card_save_offer(&c, &cands)))
    }

    /// `saveCard`: "Save card" (a new card in `vault_id` or the only writable vault).
    pub(crate) async fn save_card(
        &mut self,
        captured_json: &str,
        save_cvv: bool,
        vault_id: Option<VaultId>,
    ) -> Result<String, Code> {
        let c = captured(captured_json)?;
        let vault_id = self.save_vault(vault_id)?;
        let now = now_ms(&self.client);
        let w = self
            .client
            .save_card_prepare(vault_id, &c, save_cvv, now)
            .map_err(ce)?;
        let (v, i) = w.ids();
        self.client.commit_card(w).await.map_err(ce)?;
        Ok(ids_json(v, i))
    }

    /// `updateCard`: the accepted changes written into the card (D24 re-auth first for a sensitive
    /// one).
    pub(crate) async fn update_card(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        captured_json: &str,
        accepted: &[String],
    ) -> Result<(), Code> {
        let c = captured(captured_json)?;
        let (ov, _) = self.parts(&vault_id, &item_id)?;
        self.gate(&vault_id, &item_id, &ov)?;
        let now = now_ms(&self.client);
        if let Some(w) = self
            .client
            .update_card_prepare(vault_id, item_id, &c, accepted, now)
            .map_err(ce)?
        {
            self.client.commit_card(w).await.map_err(ce)?;
        }
        Ok(())
    }
}
