//! Payment-card fill and save for the paired extension (form-fill.md §12.8, phase F4; D65, additive,
//! protocol stays 2). Every rule is the core's (`Client::card_*`, `formfill::card`), the same code the
//! standalone extension runs in WASM; this file adds the daemon's gates:
//!
//! - https pages only (§12.3);
//! - card values only after a user verification **every time** (D70): the quick-unlock PIN in the
//!   daemon's prompt (D66's `verify_user`, checked through the TPM, same wrong-PIN count; no usable
//!   record → the master password), the master password for a D24 sensitive card. The PIN is typed
//!   in the desktop prompt, never sent over NM;
//! - only the value kinds the preview showed (`fields`), never the card's PIN or "valid from";
//! - writes through the core client, then the connection's write rate limit (shared with F2 and F3:
//!   10 writes a minute).
//!
//! Nothing about cards is logged beyond refusal codes.

use pvault_core::client::Error as ClientError;
use pvault_core::encoding::{ItemId, VaultId};
use pvault_core::formfill::card::{CardCaptured, KINDS, card_save_offer, year_month};
use pvault_core::formfill::teach::CorrectionRateLimiter;
use pvault_core::matcher::{Scheme, normalise};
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
            _ => return Err(NmErr::new("not_https", "cards fill https pages only")),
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
            NmErr::new("unknown_item", "no such card")
        }
        e => NmErr::new(e.code(), "the card request was refused"),
    }
}

fn captured(m: &In) -> Result<CardCaptured, NmErr> {
    let v = m
        .captured
        .clone()
        .ok_or_else(|| NmErr::new("bad_request", "missing \"captured\""))?;
    let c: CardCaptured =
        serde_json::from_value(v).map_err(|_| NmErr::new("malformed", "bad capture"))?;
    if c.valid() {
        Ok(c)
    } else {
        Err(NmErr::new("bad_capture", "not a valid card"))
    }
}

fn live<T: DaemonTransport>(vault: &Vault<T>) -> Result<(), NmErr> {
    if vault.is_dead() {
        Err(NmErr::new("locked", "the vault is locked"))
    } else {
        Ok(())
    }
}

/// D70: the quick-unlock PIN (or the master password) for one card fill, every time.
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

fn now_ym() -> (u64, u8) {
    year_month(u64::try_from(super::now_ms()).unwrap_or(0))
}

/// `cards {url, top_url}` → the card rows (overview facts, number length and Luhn result; no number,
/// CVV or PIN).
pub(super) async fn cards<T: DaemonTransport>(vault: &Vault<T>, m: &In) -> Result<Out, NmErr> {
    https(m)?;
    let c = vault.client().await;
    live(vault)?;
    let rows = c.card_rows(now_ym()).map_err(|e| client_err(&e))?;
    Ok(plain(
        &m.id,
        serde_json::to_value(rows).unwrap_or(Value::Null),
    ))
}

/// `card_values {vault_id, item_id, url, top_url, fields}` → the asked kinds only, after the PIN (or
/// the master password) every time.
pub(super) async fn card_values<T: DaemonTransport>(
    d: &D<T>,
    vault: &Vault<T>,
    paired: &Paired,
    m: &In,
) -> Result<Out, NmErr> {
    https(m)?;
    let (v, i) = ids(m)?;
    if m.fields.is_empty() || m.fields.len() > KINDS.len() {
        return Err(NmErr::new("bad_field", "no card fields asked"));
    }
    if m.fields.iter().any(|f| !KINDS.contains(&f.as_str())) {
        return Err(NmErr::new("bad_field", "not a fillable card field"));
    }
    let sensitive = {
        let c = vault.client().await;
        live(vault)?;
        c.card_sensitive(&v, &i).map_err(|e| client_err(&e))?
    };
    if sensitive {
        super::items::confirm_sensitive(d, vault, paired, "fill a card").await?;
    } else {
        verify_user(d, vault, paired, "fill a card").await?;
    }
    let c = vault.client().await;
    live(vault)?;
    let values = c
        .card_values(&v, &i, &m.fields)
        .map_err(|e| client_err(&e))?;
    let len = serde_json::to_vec(&values).map_or(0, |b| zeroize::Zeroizing::new(b).len());
    Ok(secret_out(&m.id, &values, len))
}

/// `card_save_offer {url, top_url, captured}` → the core's offer (no number or CVV in it).
pub(super) async fn card_save_offer_nm<T: DaemonTransport>(
    vault: &Vault<T>,
    m: &In,
) -> Result<Out, NmErr> {
    https(m)?;
    let cap = captured(m)?;
    let c = vault.client().await;
    live(vault)?;
    let cands = c.card_candidates().map_err(|e| client_err(&e))?;
    let offer = card_save_offer(&cap, &cands);
    Ok(plain(
        &m.id,
        serde_json::to_value(offer).unwrap_or(Value::Null),
    ))
}

/// `save_card {url, top_url, captured, save_cvv, vault_id?}` → `{vault_id, item_id}`.
pub(super) async fn save_card<T: DaemonTransport>(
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
        .save_card_prepare(vault_id, &cap, m.save_cvv, now)
        .map_err(|e| client_err(&e))?;
    lock(limiter)
        .try_acquire(now)
        .map_err(|e| NmErr::new(e.code(), "too many writes in a minute"))?;
    let (v, i) = w.ids();
    if let Err(e) = c.commit_card(w).await {
        return Err(NmErr::from_ipc(&vault.note_error(&c, &e).await));
    }
    vault.save(&c).map_err(|e| NmErr::from_ipc(&e))?;
    vault.changed(&c);
    Ok(plain(
        &m.id,
        json!({ "vault_id": v.to_b64url(), "item_id": i.to_b64url() }),
    ))
}

/// `update_card {vault_id, item_id, url, top_url, captured, accepted}` → ok.
pub(super) async fn update_card<T: DaemonTransport>(
    d: &D<T>,
    vault: &Vault<T>,
    paired: &Paired,
    m: &In,
    limiter: &std::sync::Mutex<CorrectionRateLimiter>,
) -> Result<Out, NmErr> {
    https(m)?;
    let (v, i) = ids(m)?;
    let cap = captured(m)?;
    let sensitive = {
        let c = vault.client().await;
        live(vault)?;
        c.card_sensitive(&v, &i).map_err(|e| client_err(&e))?
    };
    if sensitive {
        super::items::confirm_sensitive(d, vault, paired, "update a card").await?;
    }
    let now = u64::try_from(super::now_ms()).unwrap_or(0);
    let mut c = vault.client().await;
    live(vault)?;
    let Some(w) = c
        .update_card_prepare(v, i, &cap, &m.accepted, now)
        .map_err(|e| client_err(&e))?
    else {
        return Ok(Out::Plain(json!({ "type": "ok", "id": m.id })));
    };
    lock(limiter)
        .try_acquire(now)
        .map_err(|e| NmErr::new(e.code(), "too many writes in a minute"))?;
    if let Err(e) = c.commit_card(w).await {
        return Err(NmErr::from_ipc(&vault.note_error(&c, &e).await));
    }
    vault.save(&c).map_err(|e| NmErr::from_ipc(&e))?;
    vault.changed(&c);
    Ok(Out::Plain(json!({ "type": "ok", "id": m.id })))
}
