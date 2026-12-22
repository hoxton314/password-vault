//! Identity fill and save in the standalone extension (form-fill.md §11, phase F3). Every rule is the
//! core's (`Client::identity_*`, `formfill::identity`); this file adds the session's gates: https pages
//! only, D24 re-auth for a sensitive identity, and a fresh re-auth (`MP`) before **every** ID number
//! (§11.3: the standalone extension has no quick-unlock PIN, so the `MP` is the fallback the owner
//! decided).

use pvault_core::client::{IdNumber, Transport};
use pvault_core::encoding::{ItemId, VaultId};
use pvault_core::formfill::identity::{Captured, SaveOffer, save_offer};
use pvault_core::matcher::{Scheme, normalise};
use pvault_core::secret::SecretString;
use zeroize::Zeroizing;

use super::{Session, ce, ids_json, now_ms, secret_json, secret_str};
use crate::Code;

/// The page (and its tab's top page) must be https (§11.6).
pub(crate) fn https_page(url: &str, top_url: Option<&str>) -> Result<(), Code> {
    for u in std::iter::once(url).chain(top_url) {
        let p = normalise(u, false).map_err(|_| "not_https")?;
        if p.scheme != Scheme::Https {
            return Err("not_https");
        }
    }
    Ok(())
}

fn captured(json: &str) -> Result<Captured, Code> {
    if json.len() > 64 * 1024 {
        return Err("too_large");
    }
    serde_json::from_str(json).map_err(|_| "malformed")
}

/// A sensitive candidate's stored values never reach the page's bar: its changes show no old value.
pub(crate) fn strip_sensitive(mut o: SaveOffer) -> SaveOffer {
    if let Some(u) = &mut o.update
        && u.sensitive
    {
        for c in &mut u.changes {
            c.old = None;
        }
    }
    o
}

impl<T: Transport> Session<T> {
    /// `identities`: the identities a page may be filled from (§11.6). No secret values.
    pub(crate) fn identities(&self, url: &str, top_url: Option<&str>) -> Result<String, Code> {
        https_page(url, top_url)?;
        let rows = self.client.identity_rows(url).map_err(ce)?;
        Ok(super::view::to_json(&rows))
    }

    /// `identityValues`: the fillable values of one identity, D24-gated. A secret.
    pub(crate) fn identity_values(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        url: &str,
        top_url: Option<&str>,
    ) -> Result<Zeroizing<String>, Code> {
        https_page(url, top_url)?;
        let (ov, _) = self.parts(&vault_id, &item_id)?;
        let v = self
            .client
            .identity_values(&vault_id, &item_id, url)
            .map_err(ce)?;
        self.gate(&vault_id, &item_id, &ov)?;
        let len = serde_json::to_string(&v).map_or(0, |s| Zeroizing::new(s).len());
        Ok(secret_json(&v, len))
    }

    /// `identityIdValue`: one ID number (§11.3), after a fresh re-auth every time (whether or not the
    /// identity is sensitive). `""` when the identity has none. A secret.
    pub(crate) fn identity_id_value(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        field: &str,
        url: &str,
        top_url: Option<&str>,
    ) -> Result<Zeroizing<String>, Code> {
        https_page(url, top_url)?;
        let which = IdNumber::parse(field).ok_or("bad_field")?;
        self.client
            .identity_sensitive(&vault_id, &item_id, url)
            .map_err(ce)?;
        self.gate_always(&vault_id, &item_id)?;
        let v = self
            .client
            .identity_id_value(&vault_id, &item_id, which, url)
            .map_err(ce)?;
        Ok(secret_str(
            v.as_ref().map_or("", SecretString::expose_secret),
        ))
    }

    /// `identitySaveOffer`: what to offer for a captured identity form (§11.7).
    pub(crate) fn identity_save_offer(
        &self,
        url: &str,
        captured_json: &str,
    ) -> Result<String, Code> {
        let c = captured(captured_json)?;
        let cands = self.client.identity_candidates(url).map_err(ce)?;
        Ok(super::view::to_json(&strip_sensitive(save_offer(
            &c, &cands,
        ))))
    }

    /// `saveIdentity`: "Save address" (a new identity in `vault_id` or the only writable vault).
    pub(crate) async fn save_identity(
        &mut self,
        captured_json: &str,
        title: Option<&str>,
        vault_id: Option<VaultId>,
    ) -> Result<String, Code> {
        let c = captured(captured_json)?;
        let vault_id = self.save_vault(vault_id)?;
        let now = now_ms(&self.client);
        let w = self
            .client
            .save_identity_prepare(vault_id, &c, title.unwrap_or(""), now)
            .map_err(ce)?;
        let (v, i) = w.ids();
        self.client.commit_identity(w).await.map_err(ce)?;
        Ok(ids_json(v, i))
    }

    /// `updateIdentity`: the accepted changes written into the identity (D24 re-auth first for a
    /// sensitive one).
    pub(crate) async fn update_identity(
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
            .update_identity_prepare(vault_id, item_id, &c, accepted, now)
            .map_err(ce)?
        {
            self.client.commit_identity(w).await.map_err(ce)?;
        }
        Ok(())
    }
}
