//! Form fill templates (form-fill.md §16, D122) on the client: identities and saved forms as one list,
//! and what one of them puts into a form. How it lands on the page is
//! [`formfill::template`](crate::formfill::template)'s.

use serde::Serialize;

use super::Client;
use super::device::DeviceSigner;
use super::error::{Error, Result};
use super::identity::values_of;
use super::transport::Transport;
use crate::encoding::{ItemId, VaultId};
use crate::formfill::FieldAnchor;
use crate::formfill::recipe::RecipeError;
use crate::formfill::teach::teach_host;
use crate::formfill::template::{MAX_OWN_FIELDS, OwnField, TemplateValues, own_field_fills};
use crate::model::{CommonDetails, Details, DetailsBody, OverviewBody};

/// One template for the browser's list (no values).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TemplateRow {
    /// Vault id (b64url).
    pub vault_id: String,
    /// Item id (b64url).
    pub item_id: String,
    /// Title.
    pub title: String,
    /// The overview e-mail of an identity.
    pub email: Option<String>,
    /// Its city (non-sensitive only).
    pub city: Option<String>,
    /// The host it is tied to; `None` = everywhere.
    pub site: Option<String>,
    /// D24 sensitive: values only after the re-auth, and nothing about its fields before.
    pub sensitive: bool,
    /// The ordinary value kinds it has.
    pub kinds: Vec<&'static str>,
    /// The labels of its own fields.
    pub labels: Vec<String>,
    /// The anchors of a saved form's rows.
    pub anchors: Vec<FieldAnchor>,
    /// A form saved from a page (`form_recipe`).
    pub saved: bool,
}

/// The page and the tab's top page are both `https` (§16.1).
fn https(url: &str, top_url: Option<&str>) -> Result<()> {
    for u in std::iter::once(url).chain(top_url) {
        teach_host(u).map_err(|_| RecipeError::NotHttps)?;
    }
    Ok(())
}

/// The own fields that may be filled (§16.2): label and value.
fn own_fields(c: &CommonDetails) -> impl Iterator<Item = OwnField> + '_ {
    c.custom_fields
        .iter()
        .filter(|f| {
            own_field_fills(&f.label, &f.kind) && !f.value.expose_secret().trim().is_empty()
        })
        .take(MAX_OWN_FIELDS)
        .map(|f| OwnField {
            id: f.id.to_b64url(),
            label: f.label.clone(),
            text: f.value.expose_secret().to_owned(),
        })
}

impl TemplateRow {
    fn describe(&mut self, d: &Details) {
        match &d.body {
            DetailsBody::Identity(i) => {
                let v = values_of(i);
                self.city = (!v.city.is_empty()).then(|| v.city.clone());
                self.kinds = v.kinds();
                self.labels = own_fields(&d.common).map(|o| o.label.clone()).collect();
            }
            DetailsBody::FormRecipe(r) => {
                self.anchors = r.valid().map(|f| f.field.clone()).collect();
            }
            _ => {}
        }
    }
}

impl<T: Transport, S: DeviceSigner> Client<T, S> {
    /// The templates of a page (§16.1): this host's first, then the ones that work everywhere, by title.
    pub fn template_rows(&self, url: &str, top_url: Option<&str>) -> Result<Vec<TemplateRow>> {
        let saved = self.recipe_rows(url, top_url)?;
        let mut out: Vec<TemplateRow> = self
            .identity_rows(url)?
            .into_iter()
            .map(|r| TemplateRow {
                vault_id: r.vault_id,
                item_id: r.item_id,
                title: r.title,
                email: r.email,
                city: None,
                site: r.site,
                sensitive: r.sensitive,
                kinds: Vec::new(),
                labels: Vec::new(),
                anchors: Vec::new(),
                saved: false,
            })
            .collect();
        out.extend(saved.into_iter().map(|r| TemplateRow {
            vault_id: r.vault_id,
            item_id: r.item_id,
            title: r.title,
            email: None,
            city: None,
            site: r.site,
            sensitive: r.sensitive,
            kinds: Vec::new(),
            labels: Vec::new(),
            anchors: Vec::new(),
            saved: true,
        }));
        for r in out.iter_mut().filter(|r| !r.sensitive) {
            let (Ok(v), Ok(i)) = (
                VaultId::from_b64url(&r.vault_id),
                ItemId::from_b64url(&r.item_id),
            ) else {
                continue;
            };
            if let Ok((_, d)) = self.item(&v, &i) {
                r.describe(&d);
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

    /// Whether the template is D24 sensitive (the caller's re-auth gate). It must be one that fills on
    /// this page.
    pub fn template_sensitive(
        &self,
        vault_id: &VaultId,
        item_id: &ItemId,
        url: &str,
        top_url: Option<&str>,
    ) -> Result<bool> {
        https(url, top_url)?;
        let (ov, _) = self.item(vault_id, item_id)?;
        if matches!(ov.body, OverviewBody::FormRecipe(_)) {
            self.recipe_values(vault_id, item_id, url, top_url)?;
            return self.recipe_sensitive(vault_id, item_id);
        }
        self.identity_sensitive(vault_id, item_id, url)
    }

    /// What a template puts into a form of the page (§16.5). The caller applies D24 first.
    pub fn template_values(
        &self,
        vault_id: &VaultId,
        item_id: &ItemId,
        url: &str,
        top_url: Option<&str>,
    ) -> Result<TemplateValues> {
        https(url, top_url)?;
        let (ov, det) = self.item(vault_id, item_id)?;
        match ov.body {
            OverviewBody::Identity(_) => Ok(TemplateValues {
                values: self.identity_values(vault_id, item_id, url)?,
                own: own_fields(&det.common).collect(),
                rows: Vec::new(),
            }),
            OverviewBody::FormRecipe(_) => Ok(TemplateValues {
                rows: self.recipe_values(vault_id, item_id, url, top_url)?,
                ..TemplateValues::default()
            }),
            _ => Err(Error::UnknownItem),
        }
    }
}
