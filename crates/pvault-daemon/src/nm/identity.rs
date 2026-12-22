//! Identity fill and save for the paired extension (form-fill.md §11.8, phase F3; D65, additive,
//! protocol stays 2). Every rule is the core's (`Client::identity_*`, `formfill::identity`), the same
//! code the standalone extension runs in WASM; this file adds the daemon's gates:
//!
//! - https pages only (§11.6);
//! - a D24 sensitive identity's values only after the master password in the desktop prompt
//!   (`confirm_sensitive`), as for logins;
//! - an ID number (§11.3) only after a user verification **every time**: the quick-unlock PIN in the
//!   daemon's prompt (D66's `verify_user`, checked through the TPM, same wrong-PIN count; no usable
//!   record → the master password), the master password for a sensitive identity. The PIN is typed in
//!   the desktop prompt, never sent over NM; the value is never part of `identity_values`;
//! - writes through the core client, then the connection's write rate limit (shared with F2's
//!   corrections: 10 writes a minute).
//!
//! Nothing about identities is logged beyond refusal codes.

use pvault_core::client::{Error as ClientError, IdNumber};
use pvault_core::encoding::{ItemId, VaultId};
use pvault_core::formfill::identity::{Captured, save_offer};
use pvault_core::formfill::teach::CorrectionRateLimiter;
use pvault_core::matcher::{Scheme, normalise};
use pvault_core::secret::SecretString;
use pvault_native::ipc::PromptAudience;
use serde_json::{Value, json};

use super::{D, In, NmErr, Out, Paired, secret_out};
#[cfg(unix)]
use crate::backend::VerifyFor;
use crate::backend::{DaemonTransport, Vault};
use crate::daemon::{as_approval, with_audience, with_requester};

fn https(m: &In) -> Result<(), NmErr> {
    let url = m.need(&m.url, "url")?;
    for u in std::iter::once(url).chain(m.top_url.as_deref().filter(|t| !t.is_empty())) {
        match normalise(u, false) {
            Ok(p) if p.scheme == Scheme::Https => {}
            _ => return Err(NmErr::new("not_https", "identities fill https pages only")),
        }
    }
    Ok(())
}

fn ids(m: &In) -> Result<(VaultId, ItemId), NmErr> {
    let v = VaultId::from_b64url(m.need(&m.vault_id, "vault_id")?)
        .map_err(|_| NmErr::new("bad_request", "bad vault_id"))?;
    let i = ItemId::from_b64url(m.need(&m.item_id, "item_id")?)
        .map_err(|_| NmErr::new("bad_request", "bad item_id"))?;
    Ok((v, i))
}

fn client_err(e: &ClientError) -> NmErr {
    match e {
        ClientError::Locked | ClientError::NotSignedIn => {
            NmErr::new("locked", "the vault is locked")
        }
        ClientError::UnknownItem | ClientError::UnknownVault => {
            NmErr::new("unknown_item", "no such identity")
        }
        e => NmErr::new(e.code(), "the identity request was refused"),
    }
}

fn captured(m: &In) -> Result<Captured, NmErr> {
    let v = m
        .captured
        .clone()
        .ok_or_else(|| NmErr::new("bad_request", "missing \"captured\""))?;
    serde_json::from_value(v).map_err(|_| NmErr::new("malformed", "bad capture"))
}

fn live<T: DaemonTransport>(vault: &Vault<T>) -> Result<(), NmErr> {
    if vault.is_dead() {
        Err(NmErr::new("locked", "the vault is locked"))
    } else {
        Ok(())
    }
}

/// D24 for a sensitive identity's values or update: the master password in the desktop prompt.
async fn confirm_mp<T: DaemonTransport>(
    d: &D<T>,
    vault: &Vault<T>,
    paired: &Paired,
    purpose: &str,
) -> Result<(), NmErr> {
    super::items::confirm_sensitive(d, vault, paired, purpose).await
}

/// §11.3: the quick-unlock PIN (or the master password) for one ID number, every time.
async fn verify_user<T: DaemonTransport>(
    d: &D<T>,
    vault: &Vault<T>,
    paired: &Paired,
    purpose: &str,
) -> Result<(), NmErr> {
    #[cfg(unix)]
    let fut = d
        .backend()
        .verify_user(vault, d.prompter(), VerifyFor::Value, purpose);
    #[cfg(not(unix))]
    let fut = vault.confirm_mp(d.prompter(), purpose);
    as_approval(
        paired.pid,
        with_audience(
            PromptAudience::Desktop,
            with_requester(paired.who(), Box::pin(fut)),
        ),
    )
    .await
    .map_err(|_| {
        NmErr::new(
            "reauth_required",
            "the PIN or master password was not confirmed",
        )
    })
}

fn lock<X>(m: &std::sync::Mutex<X>) -> std::sync::MutexGuard<'_, X> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn plain(id: &Value, result: Value) -> Out {
    Out::Plain(json!({ "type": "result", "id": id, "result": result }))
}

/// `identities {url, top_url}` → the identity rows (no secret values).
pub(super) async fn identities<T: DaemonTransport>(vault: &Vault<T>, m: &In) -> Result<Out, NmErr> {
    https(m)?;
    let url = m.need(&m.url, "url")?;
    let c = vault.client().await;
    live(vault)?;
    let rows = c.identity_rows(url).map_err(|e| client_err(&e))?;
    Ok(plain(
        &m.id,
        serde_json::to_value(rows).unwrap_or(Value::Null),
    ))
}

/// `identity_values {vault_id, item_id, url, top_url}` → the fillable values (never an ID number).
pub(super) async fn identity_values<T: DaemonTransport>(
    d: &D<T>,
    vault: &Vault<T>,
    paired: &Paired,
    m: &In,
) -> Result<Out, NmErr> {
    https(m)?;
    let url = m.need(&m.url, "url")?;
    let (v, i) = ids(m)?;
    let sensitive = {
        let c = vault.client().await;
        live(vault)?;
        c.identity_sensitive(&v, &i, url)
            .map_err(|e| client_err(&e))?
    };
    if sensitive {
        confirm_mp(d, vault, paired, "fill an identity").await?;
    }
    let c = vault.client().await;
    live(vault)?;
    let values = c.identity_values(&v, &i, url).map_err(|e| client_err(&e))?;
    let len = serde_json::to_vec(&values).map_or(0, |b| zeroize::Zeroizing::new(b).len());
    Ok(secret_out(&m.id, &values, len))
}

/// `identity_id_value {vault_id, item_id, url, top_url, field}` → `{value}` (§11.3).
pub(super) async fn identity_id_value<T: DaemonTransport>(
    d: &D<T>,
    vault: &Vault<T>,
    paired: &Paired,
    m: &In,
) -> Result<Out, NmErr> {
    https(m)?;
    let url = m.need(&m.url, "url")?;
    let (v, i) = ids(m)?;
    let which = IdNumber::parse(m.need(&m.field, "field")?)
        .ok_or_else(|| NmErr::new("bad_field", "not an ID number field"))?;
    let sensitive = {
        let c = vault.client().await;
        live(vault)?;
        c.identity_sensitive(&v, &i, url)
            .map_err(|e| client_err(&e))?
    };
    if sensitive {
        confirm_mp(d, vault, paired, "fill an ID number").await?;
    } else {
        verify_user(d, vault, paired, "fill an ID number").await?;
    }
    let c = vault.client().await;
    live(vault)?;
    let value = c
        .identity_id_value(&v, &i, which, url)
        .map_err(|e| client_err(&e))?;
    #[derive(serde::Serialize)]
    struct R<'a> {
        value: &'a str,
    }
    let s = value.as_ref().map_or("", SecretString::expose_secret);
    Ok(secret_out(&m.id, &R { value: s }, s.len()))
}

/// `identity_save_offer {url, top_url, captured}` → the core's offer (a sensitive identity's changes
/// carry no old value).
pub(super) async fn identity_save_offer<T: DaemonTransport>(
    vault: &Vault<T>,
    m: &In,
) -> Result<Out, NmErr> {
    https(m)?;
    let url = m.need(&m.url, "url")?;
    let cap = captured(m)?;
    let c = vault.client().await;
    live(vault)?;
    let cands = c.identity_candidates(url).map_err(|e| client_err(&e))?;
    let mut offer = save_offer(&cap, &cands);
    if let Some(u) = &mut offer.update
        && u.sensitive
    {
        for ch in &mut u.changes {
            ch.old = None;
        }
    }
    Ok(plain(
        &m.id,
        serde_json::to_value(offer).unwrap_or(Value::Null),
    ))
}

/// `save_identity {url, top_url, captured, title?, vault_id?}` → `{vault_id, item_id}`.
pub(super) async fn save_identity<T: DaemonTransport>(
    d: &D<T>,
    vault: &Vault<T>,
    paired: &Paired,
    m: &In,
    limiter: &std::sync::Mutex<CorrectionRateLimiter>,
) -> Result<Out, NmErr> {
    https(m)?;
    let cap = captured(m)?;
    let vault_id = super::items::save_vault(d, vault, paired, m).await?;
    let now = u64::try_from(super::now_ms()).unwrap_or(0);
    let mut c = vault.client().await;
    live(vault)?;
    let w = c
        .save_identity_prepare(vault_id, &cap, m.title.as_deref().unwrap_or(""), now)
        .map_err(|e| client_err(&e))?;
    lock(limiter)
        .try_acquire(now)
        .map_err(|e| NmErr::new(e.code(), "too many writes in a minute"))?;
    let (v, i) = w.ids();
    if let Err(e) = c.commit_identity(w).await {
        return Err(NmErr::from_ipc(&vault.note_error(&c, &e).await));
    }
    vault.save(&c).map_err(|e| NmErr::from_ipc(&e))?;
    vault.changed(&c);
    Ok(plain(
        &m.id,
        json!({ "vault_id": v.to_b64url(), "item_id": i.to_b64url() }),
    ))
}

/// `update_identity {vault_id, item_id, url, top_url, captured, accepted}` → ok.
pub(super) async fn update_identity<T: DaemonTransport>(
    d: &D<T>,
    vault: &Vault<T>,
    paired: &Paired,
    m: &In,
    limiter: &std::sync::Mutex<CorrectionRateLimiter>,
) -> Result<Out, NmErr> {
    https(m)?;
    let url = m.need(&m.url, "url")?;
    let (v, i) = ids(m)?;
    let cap = captured(m)?;
    let sensitive = {
        let c = vault.client().await;
        live(vault)?;
        c.identity_sensitive(&v, &i, url)
            .map_err(|e| client_err(&e))?
    };
    if sensitive {
        confirm_mp(d, vault, paired, "update an identity").await?;
    }
    let now = u64::try_from(super::now_ms()).unwrap_or(0);
    let mut c = vault.client().await;
    live(vault)?;
    let Some(w) = c
        .update_identity_prepare(v, i, &cap, &m.accepted, now)
        .map_err(|e| client_err(&e))?
    else {
        return Ok(Out::Plain(json!({ "type": "ok", "id": m.id })));
    };
    lock(limiter)
        .try_acquire(now)
        .map_err(|e| NmErr::new(e.code(), "too many writes in a minute"))?;
    if let Err(e) = c.commit_identity(w).await {
        return Err(NmErr::from_ipc(&vault.note_error(&c, &e).await));
    }
    vault.save(&c).map_err(|e| NmErr::from_ipc(&e))?;
    vault.changed(&c);
    Ok(Out::Plain(json!({ "type": "ok", "id": m.id })))
}
