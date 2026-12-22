//! Custom form recipes for the paired extension (form-fill.md §14.4, phase F5; D65, additive, protocol
//! stays 2). Every rule is the core's (`Client::recipe_*`, `formfill::recipe`), the same code the
//! standalone extension runs in WASM; the plan on the page is made in the extension's own WASM. This
//! file adds the daemon's gates: the master password in the desktop prompt for a D24 sensitive recipe,
//! and the connection's write rate limit (shared with F2's corrections: 10 writes a minute).
//!
//! Nothing about recipes is logged beyond refusal codes.

use pvault_core::client::Error as ClientError;
use pvault_core::encoding::{ItemId, VaultId};
use pvault_core::formfill::recipe::{FormRequest, NewRecipe};
use pvault_core::formfill::teach::CorrectionRateLimiter;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{D, In, NmErr, Out, Paired, secret_out};
use crate::backend::{DaemonTransport, Vault};

fn client_err(e: &ClientError) -> NmErr {
    match e {
        ClientError::Locked | ClientError::NotSignedIn => {
            NmErr::new("locked", "the vault is locked")
        }
        ClientError::UnknownItem | ClientError::UnknownVault => {
            NmErr::new("unknown_item", "no such recipe")
        }
        e => NmErr::new(e.code(), "the recipe request was refused"),
    }
}

fn page(m: &In) -> Result<(&str, Option<&str>), NmErr> {
    Ok((
        m.need(&m.url, "url")?,
        m.top_url.as_deref().filter(|t| !t.is_empty()),
    ))
}

fn live<T: DaemonTransport>(vault: &Vault<T>) -> Result<(), NmErr> {
    if vault.is_dead() {
        Err(NmErr::new("locked", "the vault is locked"))
    } else {
        Ok(())
    }
}

/// The JSON of a request object that holds form values, wiped after the parse.
fn body(v: &Option<Value>, name: &str) -> Result<Zeroizing<String>, NmErr> {
    v.as_ref()
        .map(|v| Zeroizing::new(v.to_string()))
        .ok_or_else(|| NmErr::new("bad_request", format!("missing {name:?}")))
}

fn plain(id: &Value, result: Value) -> Out {
    Out::Plain(json!({ "type": "result", "id": id, "result": result }))
}

/// `recipes {url, top_url}` → the recipes offered on the page (no values).
pub(super) async fn recipes<T: DaemonTransport>(vault: &Vault<T>, m: &In) -> Result<Out, NmErr> {
    let (url, top) = page(m)?;
    let c = vault.client().await;
    live(vault)?;
    let rows = c.recipe_rows(url, top).map_err(|e| client_err(&e))?;
    Ok(plain(
        &m.id,
        serde_json::to_value(rows).unwrap_or(Value::Null),
    ))
}

/// `recipe_values {vault_id, item_id, url, top_url}` → the rows with resolved values.
pub(super) async fn recipe_values<T: DaemonTransport>(
    d: &D<T>,
    vault: &Vault<T>,
    paired: &Paired,
    m: &In,
) -> Result<Out, NmErr> {
    let (url, top) = page(m)?;
    let v = VaultId::from_b64url(m.need(&m.vault_id, "vault_id")?)
        .map_err(|_| NmErr::new("bad_request", "bad vault_id"))?;
    let i = ItemId::from_b64url(m.need(&m.item_id, "item_id")?)
        .map_err(|_| NmErr::new("bad_request", "bad item_id"))?;
    let sensitive = {
        let c = vault.client().await;
        live(vault)?;
        // The page's own checks first: no prompt for a recipe that can't fill here.
        c.recipe_values(&v, &i, url, top)
            .map_err(|e| client_err(&e))?;
        c.recipe_sensitive(&v, &i).map_err(|e| client_err(&e))?
    };
    if sensitive {
        super::items::confirm_sensitive(d, vault, paired, "fill a form recipe").await?;
    }
    let c = vault.client().await;
    live(vault)?;
    let rows = c
        .recipe_values(&v, &i, url, top)
        .map_err(|e| client_err(&e))?;
    let len = serde_json::to_vec(&rows).map_or(0, |b| Zeroizing::new(b).len());
    Ok(secret_out(&m.id, &rows, len))
}

/// `recipe_links {url, top_url, form: {record, values}}` → for each value the saved item it equals,
/// or `null` (titles and field names, no values).
pub(super) async fn recipe_links<T: DaemonTransport>(
    vault: &Vault<T>,
    m: &In,
) -> Result<Out, NmErr> {
    let (url, top) = page(m)?;
    let f = FormRequest::from_json(&body(&m.form, "form")?)
        .map_err(|e| NmErr::new(e.code(), "bad form"))?;
    let c = vault.client().await;
    live(vault)?;
    let links = c
        .recipe_links(&super::items::matcher(), url, top, &f.record, &f.values)
        .map_err(|e| client_err(&e))?;
    Ok(plain(
        &m.id,
        serde_json::to_value(links).unwrap_or(Value::Null),
    ))
}

/// `save_recipe {url, top_url, recipe: {title, site_only, fields}, vault_id?}` → `{vault_id,
/// item_id}`. The host is the daemon's own reading of `url`.
pub(super) async fn save_recipe<T: DaemonTransport>(
    d: &D<T>,
    vault: &Vault<T>,
    paired: &Paired,
    m: &In,
    limiter: &std::sync::Mutex<CorrectionRateLimiter>,
) -> Result<Out, NmErr> {
    let (url, top) = page(m)?;
    let new = NewRecipe::from_json(&body(&m.recipe, "recipe")?)
        .map_err(|e| NmErr::new(e.code(), "bad recipe"))?;
    let vault_id = super::items::save_vault(d, vault, paired, m).await?;
    let now = u64::try_from(super::now_ms()).unwrap_or(0);
    let mut c = vault.client().await;
    live(vault)?;
    let w = c
        .save_recipe_prepare(vault_id, url, top, &new, now)
        .map_err(|e| client_err(&e))?;
    limiter
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .try_acquire(now)
        .map_err(|e| NmErr::new(e.code(), "too many writes in a minute"))?;
    let (v, i) = w.ids();
    if let Err(e) = c.commit_recipe(w).await {
        return Err(NmErr::from_ipc(&vault.note_error(&c, &e).await));
    }
    vault.save(&c).map_err(|e| NmErr::from_ipc(&e))?;
    vault.changed(&c);
    Ok(plain(
        &m.id,
        json!({ "vault_id": v.to_b64url(), "item_id": i.to_b64url() }),
    ))
}
