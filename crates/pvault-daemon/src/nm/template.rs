//! Form fill templates for the paired browser (form-fill.md §16.5; D65 and D122, additive, protocol stays
//! 2): identities and saved forms as one list, and what one of them fills. Every rule is the core's
//! (`Client::template_*`, `formfill::template`); this file adds the daemon's gate, the master password
//! in the desktop prompt for a D24 sensitive template.
//!
//! Nothing about templates is logged beyond refusal codes.

use pvault_core::client::Error as ClientError;
use pvault_core::encoding::{ItemId, VaultId};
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
            NmErr::new("unknown_item", "no such form fill template")
        }
        e => NmErr::new(e.code(), "the form fill request was refused"),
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

/// `templates {url, top_url}` → the templates that work on the page (no values).
pub(super) async fn templates<T: DaemonTransport>(vault: &Vault<T>, m: &In) -> Result<Out, NmErr> {
    let (url, top) = page(m)?;
    let c = vault.client().await;
    live(vault)?;
    let rows = c.template_rows(url, top).map_err(|e| client_err(&e))?;
    Ok(Out::Plain(json!({
        "type": "result",
        "id": m.id,
        "result": serde_json::to_value(rows).unwrap_or(Value::Null),
    })))
}

/// `template_values {vault_id, item_id, url, top_url}` → `{values, own, rows}` (never an ID number).
pub(super) async fn template_values<T: DaemonTransport>(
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
    // Checks the page as well: no prompt for a template that can't fill here.
    let sensitive = {
        let c = vault.client().await;
        live(vault)?;
        c.template_sensitive(&v, &i, url, top)
            .map_err(|e| client_err(&e))?
    };
    if sensitive {
        super::items::confirm_sensitive(d, vault, paired, "fill a form").await?;
    }
    let c = vault.client().await;
    live(vault)?;
    let values = c
        .template_values(&v, &i, url, top)
        .map_err(|e| client_err(&e))?;
    let len = serde_json::to_vec(&values).map_or(0, |b| Zeroizing::new(b).len());
    Ok(secret_out(&m.id, &values, len))
}
