//! Custom form recipes (form-fill.md §14, phase F5) on the client: the recipes a page may be filled
//! from, their rows with the linked values resolved, the saved items a form's values came from, and
//! the write behind "Save this form as a recipe". Used by the standalone extension (WASM) and the Linux
//! daemon (paired, D65) alike, so both apply the same rules. How the rows land on the page is
//! [`formfill::recipe::plan`](crate::formfill::recipe::plan)'s, in the extension.

use serde::Serialize;

use super::Client;
use super::device::DeviceSigner;
use super::error::{Error, Result};
use super::items::{CommitReport, ItemEdit};
use super::sync::open_overview;
use super::transport::Transport;
use crate::encoding::{ItemId, VaultId};
use crate::formfill::PageRecord;
use crate::formfill::recipe::{
    FormValue, IdentityPart, LinkOffer, LinkSource, LinkValues, NewRecipe, NewRecipeLink,
    NewRecipeValue, RecipeError, RecipeSkip, ResolvedRow, anchor_blocked, link_offers, link_type,
};
use crate::formfill::teach::teach_host;
use crate::matcher::Matcher;
use crate::matcher::view::{self, Row};
use crate::model::{
    CommonDetails, CommonOverview, Details, DetailsBody, FormRecipeDetails, FormRecipeOverview,
    MAX_RECIPE_FIELDS, MAX_RECIPE_TEXT, Ms, Overview, OverviewBody, RecipeField, RecipeFieldEntry,
    RecipeFieldId, RecipeLink, RecipeValue,
};
use crate::rng::OsRng;
use crate::secret::SecretString;

/// `link.field` of a login's user name.
const USERNAME: &str = "username";

/// One recipe for the popup's list (no values).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecipeRow {
    /// Vault id (b64url).
    pub vault_id: String,
    /// Item id (b64url).
    pub item_id: String,
    /// Title.
    pub title: String,
    /// Its host; `None` = a profile for any page.
    pub site: Option<String>,
    /// How many fields it fills.
    pub field_count: u64,
    /// D24 sensitive: rows only after the re-auth.
    pub sensitive: bool,
}

/// A prepared recipe: nothing is sent until [`Client::commit_recipe`].
pub struct RecipeWrite {
    vault_id: VaultId,
    item_id: ItemId,
    edit: ItemEdit,
}

impl RecipeWrite {
    /// The item written.
    pub fn ids(&self) -> (VaultId, ItemId) {
        (self.vault_id, self.item_id)
    }
}

impl core::fmt::Debug for RecipeWrite {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RecipeWrite").finish_non_exhaustive()
    }
}

/// The host of the frame, when it and the tab's top page are both `https`.
fn page_host(url: &str, top_url: Option<&str>) -> core::result::Result<String, RecipeError> {
    if let Some(t) = top_url {
        teach_host(t).map_err(|_| RecipeError::NotHttps)?;
    }
    teach_host(url).map_err(|_| RecipeError::NotHttps)
}

/// What a link resolved to.
// One at a time, never stored: no box.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
enum Linked {
    Text(String),
    Identity(IdentityPart),
}

impl<T: Transport, S: DeviceSigner> Client<T, S> {
    fn recipe_writable(&self, vault_id: &VaultId) -> bool {
        self.vault(vault_id)
            .is_ok_and(|v| matches!(v.role.as_str(), "owner" | "write"))
    }

    /// The recipes offered on a page (§14.3): its host's, then the profiles, each by title.
    pub fn recipe_rows(&self, url: &str, top_url: Option<&str>) -> Result<Vec<RecipeRow>> {
        let host = page_host(url, top_url)?;
        let mut out = Vec::new();
        for vid in self.vault_ids() {
            for (iid, ov) in self.overviews(&vid)? {
                let OverviewBody::FormRecipe(r) = &ov.body else {
                    continue;
                };
                if ov.common.hidden_from_fill()
                    || !ov.editable()
                    || r.site.as_ref().is_some_and(|s| *s != host)
                {
                    continue;
                }
                out.push(RecipeRow {
                    vault_id: vid.to_b64url(),
                    item_id: iid.to_b64url(),
                    title: ov.common.title.clone(),
                    site: r.site.clone(),
                    field_count: r.field_count,
                    sensitive: ov.common.details_need_reauth(),
                });
            }
        }
        out.sort_by(|a, b| {
            a.site
                .is_none()
                .cmp(&b.site.is_none())
                .then_with(|| a.title.cmp(&b.title))
                .then_with(|| a.item_id.cmp(&b.item_id))
        });
        Ok(out)
    }

    /// The overview of an item a page may be filled from.
    fn fillable_overview(&self, vault_id: &VaultId, item_id: &ItemId) -> Result<Overview> {
        let v = self.vault(vault_id)?;
        let r = v.records.get(item_id).ok_or(Error::UnknownItem)?;
        let ov = open_overview(v, r)?;
        if ov.common.hidden_from_fill() || !ov.editable() {
            return Err(Error::UnknownItem);
        }
        Ok(ov)
    }

    fn recipe_overview(&self, vault_id: &VaultId, item_id: &ItemId) -> Result<Overview> {
        let ov = self.fillable_overview(vault_id, item_id)?;
        if !matches!(ov.body, OverviewBody::FormRecipe(_)) {
            return Err(Error::UnknownItem);
        }
        Ok(ov)
    }

    /// Whether the recipe is D24 sensitive (the caller's re-auth gate).
    pub fn recipe_sensitive(&self, vault_id: &VaultId, item_id: &ItemId) -> Result<bool> {
        Ok(self
            .recipe_overview(vault_id, item_id)?
            .common
            .details_need_reauth())
    }

    fn resolve_link(&self, l: &RecipeLink) -> core::result::Result<Linked, RecipeSkip> {
        let ov = self
            .fillable_overview(&l.vault_id, &l.item_id)
            .map_err(|_| RecipeSkip::LinkGone)?;
        if ov.common.details_need_reauth() {
            return Err(RecipeSkip::LinkSensitive);
        }
        match &ov.body {
            OverviewBody::Login(lo) if l.field == USERNAME => lo
                .username
                .clone()
                .filter(|u| !u.trim().is_empty())
                .map(Linked::Text)
                .ok_or(RecipeSkip::LinkEmpty),
            OverviewBody::Identity(_) => {
                let t = link_type(&l.field).ok_or(RecipeSkip::LinkEmpty)?;
                let v = self
                    .linked_identity(&l.vault_id, &l.item_id)
                    .map_err(|_| RecipeSkip::LinkGone)?;
                Ok(Linked::Identity(IdentityPart::new(t, &v)))
            }
            _ => Err(RecipeSkip::LinkGone),
        }
    }

    /// A recipe's rows with their values for the page (§14.3), in the recipe's order; a link that gives
    /// nothing carries the reason. The caller applies D24 to the recipe itself first.
    pub fn recipe_values(
        &self,
        vault_id: &VaultId,
        item_id: &ItemId,
        url: &str,
        top_url: Option<&str>,
    ) -> Result<Vec<ResolvedRow>> {
        let host = page_host(url, top_url)?;
        let ov = self.recipe_overview(vault_id, item_id)?;
        let OverviewBody::FormRecipe(r) = &ov.body else {
            return Err(Error::UnknownItem);
        };
        if r.site.as_ref().is_some_and(|s| *s != host) {
            return Err(RecipeError::OriginMismatch.into());
        }
        let (_, det) = self.item(vault_id, item_id)?;
        let DetailsBody::FormRecipe(d) = &det.body else {
            return Err(Error::UnknownItem);
        };
        Ok(d.valid()
            .map(|f| {
                let mut row = ResolvedRow {
                    id: f.id.to_b64url(),
                    field: f.field.clone(),
                    text: None,
                    identity: None,
                    skip: None,
                };
                match &f.value {
                    RecipeValue::Text(t) => row.text = Some(t.expose_secret().to_owned()),
                    RecipeValue::Link(l) => match self.resolve_link(l) {
                        Ok(Linked::Text(t)) => row.text = Some(t),
                        Ok(Linked::Identity(p)) => row.identity = Some(p),
                        Err(s) => row.skip = Some(s),
                    },
                }
                row
            })
            .collect())
    }

    /// For each value of the form, the saved item it equals (§14.2): the identities, then the user
    /// names of the logins that match the page. A sensitive item is never named.
    pub fn recipe_links(
        &self,
        matcher: &Matcher,
        url: &str,
        top_url: Option<&str>,
        page: &PageRecord,
        values: &[FormValue],
    ) -> Result<Vec<Option<LinkOffer>>> {
        page_host(url, top_url)?;
        let mut sources = Vec::new();
        for r in self
            .identity_rows(url)?
            .into_iter()
            .filter(|r| !r.sensitive)
        {
            let (Ok(v), Ok(i)) = (
                VaultId::from_b64url(&r.vault_id),
                ItemId::from_b64url(&r.item_id),
            ) else {
                continue;
            };
            let Ok(vals) = self.identity_values(&v, &i, url) else {
                continue;
            };
            sources.push(LinkSource {
                vault_id: r.vault_id,
                item_id: r.item_id,
                title: r.title,
                values: LinkValues::Identity(vals),
            });
        }
        let mut rows = Vec::new();
        for vid in self.vault_ids() {
            for (iid, overview) in self.overviews(&vid)? {
                rows.push(Row {
                    vault_id: vid,
                    item_id: iid,
                    overview,
                });
            }
        }
        for (r, _, _) in view::match_web(matcher, &rows, url, top_url).matches {
            let OverviewBody::Login(lo) = &r.overview.body else {
                continue;
            };
            let c = &r.overview.common;
            if c.details_need_reauth() || c.hidden_from_fill() {
                continue;
            }
            if let Some(u) = lo.username.clone() {
                sources.push(LinkSource {
                    vault_id: r.vault_id.to_b64url(),
                    item_id: r.item_id.to_b64url(),
                    title: c.title.clone(),
                    values: LinkValues::Username(u),
                });
            }
        }
        Ok(link_offers(page, values, &sources))
    }

    fn new_link(&self, l: &NewRecipeLink) -> core::result::Result<RecipeLink, RecipeError> {
        let link = RecipeLink {
            vault_id: VaultId::from_b64url(&l.vault_id).map_err(|_| RecipeError::BadLink)?,
            item_id: ItemId::from_b64url(&l.item_id).map_err(|_| RecipeError::BadLink)?,
            field: l.field.clone(),
            extra: Default::default(),
        };
        self.resolve_link(&link).map_err(|_| RecipeError::BadLink)?;
        Ok(link)
    }

    /// "Save this form as a recipe" (§14.2): a new item in `vault_id` (a writable vault; the caller
    /// picks it as for a login save). The host is taken from `url`.
    pub fn save_recipe_prepare(
        &self,
        vault_id: VaultId,
        url: &str,
        top_url: Option<&str>,
        new: &NewRecipe,
        now: Ms,
    ) -> Result<RecipeWrite> {
        let host = page_host(url, top_url)?;
        if !self.recipe_writable(&vault_id) {
            return Err(RecipeError::ReadOnly.into());
        }
        if new.fields.is_empty() {
            return Err(RecipeError::NoFields.into());
        }
        if new.fields.len() > MAX_RECIPE_FIELDS {
            return Err(RecipeError::TooMany.into());
        }
        let mut fields = Vec::with_capacity(new.fields.len());
        for f in &new.fields {
            if !f.field.is_valid() || anchor_blocked(&f.field) {
                return Err(RecipeError::BadField.into());
            }
            let value = match &f.value {
                NewRecipeValue::Text(t) => {
                    if t.trim().is_empty() || t.chars().count() > MAX_RECIPE_TEXT {
                        return Err(RecipeError::BadField.into());
                    }
                    RecipeValue::Text(SecretString::from_str_copy(t))
                }
                NewRecipeValue::Link(l) => RecipeValue::Link(self.new_link(l)?),
            };
            fields.push(RecipeFieldEntry::Valid(RecipeField {
                id: RecipeFieldId::random(&mut OsRng)?,
                field: f.field.clone(),
                field_extra: Default::default(),
                value,
                extra: Default::default(),
            }));
        }
        let title = match new.title.trim() {
            "" => format!("Form on {host}").chars().take(256).collect(),
            t => t.chars().take(256).collect::<String>(),
        };
        let mut common = CommonOverview::new(title, now);
        common.updated_by = Some(self.device.device_id);
        let ov = Overview::new(
            common,
            OverviewBody::FormRecipe(FormRecipeOverview {
                site: new.site_only.then_some(host),
                field_count: fields.len() as u64,
            }),
        );
        let det = Details::new(
            CommonDetails::default(),
            DetailsBody::FormRecipe(FormRecipeDetails { fields }),
        );
        let edit = ItemEdit::new_item(vault_id, &ov, &det)?;
        Ok(RecipeWrite {
            vault_id,
            item_id: edit.item_id,
            edit,
        })
    }

    /// Commits a [`RecipeWrite`].
    pub async fn commit_recipe(&mut self, w: RecipeWrite) -> Result<CommitReport> {
        self.commit(w.vault_id, vec![w.edit], vec![]).await
    }
}
