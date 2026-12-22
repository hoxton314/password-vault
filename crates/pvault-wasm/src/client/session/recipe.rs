//! Custom form recipes in the standalone extension (form-fill.md §14, phase F5). Every rule is the
//! core's (`Client::recipe_*`, `formfill::recipe`); this file adds the session's gates: https pages
//! only (the core's own check) and the D24 re-auth for a sensitive recipe.

use pvault_core::client::Transport;
use pvault_core::encoding::{ItemId, VaultId};
use pvault_core::formfill::recipe::{FormRequest, NewRecipe};
use zeroize::Zeroizing;

use super::{Session, ce, ids_json, now_ms, secret_json};
use crate::Code;

impl<T: Transport> Session<T> {
    /// `recipes`: the recipes offered on a page (§14.3). No values.
    pub(crate) fn recipes(&self, url: &str, top_url: Option<&str>) -> Result<String, Code> {
        let rows = self.client.recipe_rows(url, top_url).map_err(ce)?;
        Ok(super::view::to_json(&rows))
    }

    /// `recipeValues`: a recipe's rows with their values, D24-gated. A secret.
    pub(crate) fn recipe_values(
        &mut self,
        vault_id: VaultId,
        item_id: ItemId,
        url: &str,
        top_url: Option<&str>,
    ) -> Result<Zeroizing<String>, Code> {
        let (ov, _) = self.parts(&vault_id, &item_id)?;
        let rows = self
            .client
            .recipe_values(&vault_id, &item_id, url, top_url)
            .map_err(ce)?;
        self.gate(&vault_id, &item_id, &ov)?;
        let len = serde_json::to_string(&rows).map_or(0, |s| Zeroizing::new(s).len());
        Ok(secret_json(&rows, len))
    }

    /// `recipeLinks`: for each value of the form, the saved item it equals (§14.2), or `null`.
    pub(crate) fn recipe_links(
        &self,
        url: &str,
        top_url: Option<&str>,
        form_json: &str,
    ) -> Result<String, Code> {
        let f = FormRequest::from_json(form_json).map_err(|e| e.code())?;
        let links = self
            .client
            .recipe_links(&self.matcher, url, top_url, &f.record, &f.values)
            .map_err(ce)?;
        Ok(super::view::to_json(&links))
    }

    /// `saveRecipe`: a new recipe in `vault_id` or the only writable vault.
    pub(crate) async fn save_recipe(
        &mut self,
        url: &str,
        top_url: Option<&str>,
        recipe_json: &str,
        vault_id: Option<VaultId>,
    ) -> Result<String, Code> {
        let new = NewRecipe::from_json(recipe_json).map_err(|e| e.code())?;
        let vault_id = self.save_vault(vault_id)?;
        let now = now_ms(&self.client);
        let w = self
            .client
            .save_recipe_prepare(vault_id, url, top_url, &new, now)
            .map_err(ce)?;
        let (v, i) = w.ids();
        self.client.commit_recipe(w).await.map_err(ce)?;
        Ok(ids_json(v, i))
    }
}
