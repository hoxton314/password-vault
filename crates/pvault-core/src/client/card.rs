//! Payment-card fill and save (form-fill.md §12, phase F4) on the client: the cards a page may be
//! filled from (overview facts only), the values of one card after the caller's PIN / re-auth step
//! (only the kinds the preview showed, never the card's PIN or "valid from"), and the writes behind
//! "Save card" / "Update `<card>`". Used by the standalone extension (WASM) and the Linux daemon
//! (paired, D65) alike, so both apply the same rules.

use serde::Serialize;

use super::Client;
use super::device::DeviceSigner;
use super::error::{Error, Result};
use super::items::{CommitReport, ItemEdit};
use super::transport::Transport;
use crate::encoding::{ItemId, VaultId};
use crate::formfill::card::{
    CardCandidate, CardCaptured, CardMeta, CardSaveError, CardValues, card_changes, digits_of,
    number_ok,
};
use crate::model::{
    CardDetails, CardOverview, CommonDetails, CommonOverview, Details, DetailsBody, Ms, Overview,
    OverviewBody,
};
use crate::secret::SecretString;

/// One card for the popup and the preview's picker: overview facts plus two facts about the number
/// (its length and whether it passes Luhn). No number, CVV or PIN.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CardRow {
    /// Vault id (b64url).
    pub vault_id: String,
    /// Item id (b64url).
    pub item_id: String,
    /// Title.
    pub title: String,
    /// D24 sensitive: values only after the master password.
    pub sensitive: bool,
    /// What the preview may know.
    #[serde(flatten)]
    pub meta: CardMeta,
}

fn meta_of(o: &CardOverview, d: &CardDetails) -> CardMeta {
    let digits = digits_of(d.number.expose_secret());
    CardMeta {
        brand: o.brand.clone(),
        last4: o.last4.clone(),
        exp_month: o.exp_month,
        exp_year: o.exp_year,
        cardholder: o.cardholder.clone().unwrap_or_default(),
        has_cvv: d
            .cvv
            .as_ref()
            .is_some_and(|c| !c.expose_secret().is_empty()),
        cvv_len: d
            .cvv
            .as_ref()
            .map_or(0, |c| c.expose_secret().chars().count()),
        number_len: digits.len(),
        number_ok: number_ok(&digits),
    }
}

/// A prepared card write: nothing is sent until [`Client::commit_card`].
pub struct CardWrite {
    vault_id: VaultId,
    item_id: ItemId,
    edit: ItemEdit,
}

impl CardWrite {
    /// The item written.
    pub fn ids(&self) -> (VaultId, ItemId) {
        (self.vault_id, self.item_id)
    }
}

impl core::fmt::Debug for CardWrite {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CardWrite").finish_non_exhaustive()
    }
}

/// A new card from a capture (§12.7 "Save card"). The CVV only when `save_cvv`.
///
/// # Errors
/// [`CardSaveError::BadCapture`] for an invalid capture.
pub fn new_card(c: &CardCaptured, save_cvv: bool, now: Ms) -> Result<(Overview, Details)> {
    if !c.valid() {
        return Err(CardSaveError::BadCapture.into());
    }
    let holder = c.cardholder.trim();
    let ov = CardOverview {
        brand: c.brand.clone(),
        last4: c.last4(),
        cardholder: (!holder.is_empty()).then(|| holder.to_owned()),
        exp_month: Some(c.exp_month),
        exp_year: Some(c.exp_year),
    };
    let det = CardDetails {
        number: SecretString::from_str_copy(&c.number),
        cvv: (save_cvv && !c.cvv.is_empty()).then(|| SecretString::from_str_copy(&c.cvv)),
        pin: None,
        valid_from: None,
    };
    Ok((
        Overview::new(CommonOverview::new(c.title(), now), OverviewBody::Card(ov)),
        Details::new(CommonDetails::default(), DetailsBody::Card(det)),
    ))
}

fn candidate(
    vid: &VaultId,
    iid: &ItemId,
    ov: &Overview,
    o: &CardOverview,
    d: &CardDetails,
) -> CardCandidate {
    CardCandidate {
        vault_id: vid.to_b64url(),
        item_id: iid.to_b64url(),
        title: ov.common.title.clone(),
        sensitive: ov.common.details_need_reauth(),
        number: digits_of(d.number.expose_secret()).as_str().to_owned(),
        exp_month: o.exp_month,
        exp_year: o.exp_year,
        cardholder: o.cardholder.clone().unwrap_or_default(),
        has_cvv: d
            .cvv
            .as_ref()
            .is_some_and(|c| !c.expose_secret().is_empty()),
    }
}

/// Applies the accepted changes (`expiry`, `cardholder`, `cvv`) of a capture to a card (§12.7
/// "Update `<card>`"). Returns whether anything changed. The number is never changed (dedup is by
/// number).
pub fn apply_card_update(
    o: &mut CardOverview,
    d: &mut CardDetails,
    c: &CardCaptured,
    accepted: &[String],
) -> bool {
    let mut cur = CardCandidate::default();
    cur.exp_month = o.exp_month;
    cur.exp_year = o.exp_year;
    cur.cardholder = o.cardholder.clone().unwrap_or_default();
    let mut changed = false;
    for ch in card_changes(c, &cur) {
        if !accepted.contains(&ch.key) {
            continue;
        }
        match ch.key.as_str() {
            "expiry" => {
                o.exp_month = Some(c.exp_month);
                o.exp_year = Some(c.exp_year);
                changed = true;
            }
            "cardholder" => {
                o.cardholder = Some(c.cardholder.trim().to_owned());
                changed = true;
            }
            _ => {}
        }
    }
    if accepted.iter().any(|k| k == "cvv") && !c.cvv.is_empty() {
        let same = d.cvv.as_ref().is_some_and(|x| x.expose_secret() == c.cvv);
        if !same {
            d.cvv = Some(SecretString::from_str_copy(&c.cvv));
            changed = true;
        }
    }
    changed
}

impl<T: Transport, S: DeviceSigner> Client<T, S> {
    fn card_writable(&self, vault_id: &VaultId) -> bool {
        self.vault(vault_id)
            .is_ok_and(|v| matches!(v.role.as_str(), "owner" | "write"))
    }

    /// The cards a page may be filled from (§12.5): not trashed or archived, readable here; not
    /// expired first, then by title.
    pub fn card_rows(&self, now: (u64, u8)) -> Result<Vec<CardRow>> {
        let mut out = Vec::new();
        for vid in self.vault_ids() {
            for (iid, ov) in self.overviews(&vid)? {
                if !matches!(ov.body, OverviewBody::Card(_)) || ov.common.hidden_from_fill() {
                    continue;
                }
                let Ok((ov, o, d)) = self.card_parts(&vid, &iid) else {
                    continue;
                };
                out.push(CardRow {
                    vault_id: vid.to_b64url(),
                    item_id: iid.to_b64url(),
                    title: ov.common.title.clone(),
                    sensitive: ov.common.details_need_reauth(),
                    meta: meta_of(&o, &d),
                });
            }
        }
        out.sort_by(|a, b| {
            a.meta
                .expired(now)
                .cmp(&b.meta.expired(now))
                .then_with(|| a.title.cmp(&b.title))
                .then_with(|| a.item_id.cmp(&b.item_id))
        });
        Ok(out)
    }

    fn card_parts(
        &self,
        vault_id: &VaultId,
        item_id: &ItemId,
    ) -> Result<(Overview, CardOverview, CardDetails)> {
        let (ov, det) = self.item(vault_id, item_id)?;
        if ov.common.hidden_from_fill() {
            return Err(Error::UnknownItem);
        }
        let o = match &ov.body {
            OverviewBody::Card(o) => o.clone(),
            _ => return Err(Error::UnknownItem),
        };
        match det.body {
            DetailsBody::Card(d) => Ok((ov, o, d)),
            _ => Err(Error::UnknownItem),
        }
    }

    /// Whether the card is D24 sensitive (the caller asks for the master password instead of the
    /// PIN).
    pub fn card_sensitive(&self, vault_id: &VaultId, item_id: &ItemId) -> Result<bool> {
        let (ov, ..) = self.card_parts(vault_id, item_id)?;
        Ok(ov.common.details_need_reauth())
    }

    /// The values of one card for the kinds the preview showed (`number`, `expiry`, `cardholder`,
    /// `brand`, `cvv`); unknown kinds are ignored. The caller runs the PIN / MP step first, every
    /// time (D70). Never the card's PIN or "valid from".
    pub fn card_values(
        &self,
        vault_id: &VaultId,
        item_id: &ItemId,
        kinds: &[String],
    ) -> Result<CardValues> {
        let (_, o, d) = self.card_parts(vault_id, item_id)?;
        let want = |k: &str| kinds.iter().any(|x| x == k);
        let mut v = CardValues::default();
        if want("number") {
            v.number = d.number.expose_secret().to_owned();
        }
        if want("expiry") {
            v.exp_month = o.exp_month;
            v.exp_year = o.exp_year;
        }
        if want("cardholder") {
            v.cardholder = o.cardholder.clone().unwrap_or_default();
        }
        if want("brand") || want("number") {
            v.brand = o.brand.clone();
        }
        if want("cvv") {
            v.cvv = d
                .cvv
                .as_ref()
                .map(|c| c.expose_secret().to_owned())
                .unwrap_or_default();
        }
        Ok(v)
    }

    /// The cards an update may target (writable vaults, not trashed or archived), with their numbers
    /// for the dedup of [`card_save_offer`](crate::formfill::card::card_save_offer). The numbers
    /// never leave the core: the offer carries ids, titles and changes only.
    pub fn card_candidates(&self) -> Result<Vec<CardCandidate>> {
        let mut out = Vec::new();
        for vid in self.vault_ids() {
            if !self.card_writable(&vid) {
                continue;
            }
            for (iid, ov) in self.overviews(&vid)? {
                if !matches!(ov.body, OverviewBody::Card(_))
                    || ov.common.hidden_from_fill()
                    || !ov.editable()
                {
                    continue;
                }
                let Ok((ov, o, d)) = self.card_parts(&vid, &iid) else {
                    continue;
                };
                out.push(candidate(&vid, &iid, &ov, &o, &d));
            }
        }
        Ok(out)
    }

    /// "Save card": a new card in `vault_id` (a writable vault; the caller picks it as for a login
    /// save). The CVV only when `save_cvv`.
    pub fn save_card_prepare(
        &self,
        vault_id: VaultId,
        c: &CardCaptured,
        save_cvv: bool,
        now: Ms,
    ) -> Result<CardWrite> {
        if !self.card_writable(&vault_id) {
            return Err(CardSaveError::ReadOnly.into());
        }
        let (mut ov, det) = new_card(c, save_cvv, now)?;
        ov.common.updated_by = Some(self.device.device_id);
        let edit = ItemEdit::new_item(vault_id, &ov, &det)?;
        Ok(CardWrite {
            vault_id,
            item_id: edit.item_id,
            edit,
        })
    }

    /// "Update `<card>`": the accepted changes of `c` written into the card, which must have the same
    /// number. `Ok(None)` when nothing changes. The caller applies D24 first for a sensitive card.
    pub fn update_card_prepare(
        &self,
        vault_id: VaultId,
        item_id: ItemId,
        c: &CardCaptured,
        accepted: &[String],
        now: Ms,
    ) -> Result<Option<CardWrite>> {
        if !self.card_writable(&vault_id) {
            return Err(CardSaveError::ReadOnly.into());
        }
        if !c.valid() {
            return Err(CardSaveError::BadCapture.into());
        }
        let (ov0, _, d0) = self.card_parts(&vault_id, &item_id)?;
        if !ov0.editable() {
            return Err(CardSaveError::ReadOnly.into());
        }
        if *digits_of(d0.number.expose_secret()) != c.number {
            return Err(CardSaveError::BadCapture.into());
        }
        let base = self.edit_base(&vault_id, &item_id)?;
        let (mut ov, mut det) = base.parts()?;
        let (OverviewBody::Card(o), DetailsBody::Card(d)) = (&mut ov.body, &mut det.body) else {
            return Err(Error::UnknownItem);
        };
        if !apply_card_update(o, d, c, accepted) {
            return Ok(None);
        }
        ov.common.updated_at = now;
        ov.common.updated_by = Some(self.device.device_id);
        let edit = ItemEdit::update(base, &ov, &det)?;
        Ok(Some(CardWrite {
            vault_id,
            item_id,
            edit,
        }))
    }

    /// Commits a [`CardWrite`].
    pub async fn commit_card(&mut self, w: CardWrite) -> Result<CommitReport> {
        self.commit(w.vault_id, vec![w.edit], vec![]).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cap(cvv: &str) -> CardCaptured {
        CardCaptured {
            number: "4242424242424242".into(),
            exp_month: 8,
            exp_year: 2028,
            cardholder: "Jan Kowalski".into(),
            cvv: cvv.into(),
            brand: "visa".into(),
        }
    }

    #[test]
    fn new_card_and_update() {
        let (ov, det) = new_card(&cap("123"), false, 1).unwrap_or_else(|_| unreachable!());
        assert_eq!(ov.common.title, "Visa •••• 4242");
        let (OverviewBody::Card(mut o), DetailsBody::Card(mut d)) = (ov.body, det.body) else {
            unreachable!()
        };
        assert_eq!(o.last4, "4242");
        assert!(d.cvv.is_none(), "the CVV only when ticked");
        let m = meta_of(&o, &d);
        assert!(m.number_ok && m.number_len == 16 && !m.has_cvv);
        let mut c = cap("123");
        c.exp_year = 2030;
        c.cardholder = "J. Kowalski".into();
        assert!(apply_card_update(
            &mut o,
            &mut d,
            &c,
            &["expiry".to_owned()]
        ));
        assert_eq!(o.exp_year, Some(2030));
        assert_eq!(o.cardholder.as_deref(), Some("Jan Kowalski"));
        assert!(apply_card_update(&mut o, &mut d, &c, &["cvv".to_owned()]));
        assert_eq!(d.cvv.as_ref().map(SecretString::expose_secret), Some("123"));
        assert!(!apply_card_update(
            &mut o,
            &mut d,
            &c,
            &["expiry".to_owned()]
        ));
        // An invalid capture is refused.
        let mut bad = cap("");
        bad.number = "4242424242424241".into();
        assert!(new_card(&bad, false, 1).is_err());
    }
}
