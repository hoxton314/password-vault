//! The paired requests that need the unlocked vault (D65). Item access goes through the daemon's
//! request layer ([`Backend::handle_unlocked`] with `ListItems`, `GetItem`, `RevealField`, `Otp`,
//! `CreateItem`, `UpdateItem` (also for `allow_frame_origin`, with `ItemDraft::allowed_frame_origins`),
//! `ListVaults`, the `Passkey*` requests), the same path every IPC client takes; the core client is
//! read only for the overviews of the items `ListItems` returned (the matcher's input; `ListItems`
//! already leaves out the daemon's D63/D64 records, review 6) and for the vault roles. Prompts (D24 re-auth) go to the prompt overlay, else the owner's vault window.
//!
//! JSON shapes are the WASM `VaultSession`'s (`crates/pvault-wasm/src/client/session.rs`), carried
//! as `result` in `{"type": "result", "id", "result"}` (the extension's envelope).

use std::collections::HashSet;
use std::sync::Arc;

use pvault_core::encoding::{ItemId, VaultId};
use pvault_core::formfill::FieldAnchor;
use pvault_core::formfill::teach::{CorrectionError, CorrectionRateLimiter};
use pvault_core::matcher::{Matcher, MatcherConfig, normalise};
use pvault_core::model::{CorrectionId, FrameOriginEntry, OverviewBody};
use pvault_native::ipc::{
    ErrorCode, FieldDraft, FrameOriginView, IpcError, ItemDraft, ItemFilter, ItemView,
    PasskeyCaller, PromptAudience, Reply, Request, SecretField, UrlEntryView, kinds,
};
use serde_json::{Value, json};

use super::view::{self, Row, Use};
use super::{D, In, NmErr, Out, Paired, secret_out};
use crate::backend::{DaemonTransport, Vault};
use crate::daemon::{Backend as _, as_approval, with_audience, with_requester};

/// The request types that need an authenticated connection.
pub(crate) const PAIRED: &[&str] = &[
    "status",
    "unlock_request",
    "lock",
    "open_app",
    "match",
    "search",
    "fill_values",
    "copy_value",
    "totp",
    "find_for_save",
    // D115 "Never here".
    "never_save",
    "set_never_save",
    "save_login",
    "update_password",
    "allow_frame_origin",
    "writable_vaults",
    // F2 field corrections (`add_field_correction` is dispatched in `super` for its rate limit).
    "add_field_correction",
    "remove_field_correction",
    // F3 identities (`super::identity`; the two writes are dispatched in `super` for the rate limit).
    "identities",
    "identity_values",
    // D72 Paste (`super::pastes`, dispatched in `super`).
    "paste_list",
    "paste_get",
    "paste_send",
    "paste_take",
    "paste_pin",
    "paste_expiry",
    "paste_delete",
    "paste_devices",
    "identity_id_value",
    "identity_save_offer",
    "save_identity",
    "update_identity",
    // F5 form recipes (`super::recipe`; the write is dispatched in `super` for the rate limit).
    "recipes",
    "recipe_values",
    "recipe_links",
    "save_recipe",
    // D122 form fill templates: identities and saved forms as one list (`super::template`).
    "templates",
    "template_values",
    // F4 cards (`super::card`; the two writes are dispatched in `super` for the rate limit).
    "cards",
    "card_values",
    "card_save_offer",
    "save_card",
    "update_card",
    "passkey_create_preflight",
    "passkey_get_candidates",
    "passkey_get",
    "passkey_create_prepare",
    "passkey_create_commit",
    "passkey_create_discard",
    // Phase 6 (`super::rotation`).
    "rotation_queue",
    "rotation_current",
    "rotation_start",
    "rotation_record_discovery",
    "rotation_set_sub_step",
    "rotation_generate",
    "rotation_fill_values",
    "rotation_submitted",
    "rotation_outcome",
    "rotation_learn_url",
    "rotation_save_typed",
    "rotation_pending_open",
    "rotation_set_generator_policy",
    // The account theme (`super`).
    "set_theme",
    // Item icons (`super`).
    "set_item_icon",
    "item_icons",
];

/// One request through the daemon's request layer, its prompts routed to the approval UI and
/// naming the browser and the page origin.
async fn layer<T: DaemonTransport>(
    d: &D<T>,
    vault: &Vault<T>,
    paired: &Paired,
    request: Request,
) -> Result<Reply, IpcError> {
    as_approval(
        paired.pid,
        with_audience(
            PromptAudience::Desktop,
            with_requester(
                paired.who(),
                Box::pin(d.backend().handle_unlocked(vault, request, d.prompter())),
            ),
        ),
    )
    .await
}

/// The master password for a paired change to a D24 sensitive item (`update_password`,
/// `allow_frame_origin`, `rotation_outcome` making the candidate the password,
/// `rotation_save_typed`), in the daemon's prompt naming the browser; refused →
/// `reauth_required`.
pub(super) async fn confirm_sensitive<T: DaemonTransport>(
    d: &D<T>,
    vault: &Vault<T>,
    paired: &Paired,
    purpose: &str,
) -> Result<(), NmErr> {
    as_approval(
        paired.pid,
        with_audience(
            PromptAudience::Desktop,
            with_requester(
                paired.who(),
                d.backend()
                    .confirm_master_password(vault, d.prompter(), purpose, Vec::new()),
            ),
        ),
    )
    .await
    .map_err(|e| value_err(true, &e))
}

fn plain(id: &Value, result: Value) -> Out {
    Out::Plain(json!({ "type": "result", "id": id, "result": result }))
}

fn ok(id: &Value) -> Out {
    Out::Plain(json!({ "type": "ok", "id": id }))
}

fn unexpected() -> NmErr {
    NmErr::new("internal", "unexpected reply")
}

fn parse_ids(m: &In) -> Result<(VaultId, ItemId), NmErr> {
    let v = VaultId::from_b64url(m.need(&m.vault_id, "vault_id")?)
        .map_err(|_| NmErr::new("bad_request", "bad vault_id"))?;
    let i = ItemId::from_b64url(m.need(&m.item_id, "item_id")?)
        .map_err(|_| NmErr::new("bad_request", "bad item_id"))?;
    Ok((v, i))
}

/// The items the request layer lists (not trashed), with their overviews for the matcher.
pub(super) async fn rows<T: DaemonTransport>(
    d: &D<T>,
    vault: &Vault<T>,
    paired: &Paired,
) -> Result<Vec<Row>, NmErr> {
    let Reply::Items(list) = layer(
        d,
        vault,
        paired,
        Request::ListItems {
            filter: ItemFilter::default(),
        },
    )
    .await
    .map_err(|e| NmErr::from_ipc(&e))?
    else {
        return Err(unexpected());
    };
    let visible: HashSet<(String, String)> = list.into_iter().map(|s| (s.vault, s.id)).collect();
    let c = vault.client().await;
    let mut out = Vec::new();
    for v in c.vault_ids() {
        let vb = v.to_b64url();
        for (item_id, overview) in c.overviews(&v).map_err(|_| locked_or_internal())? {
            if visible.contains(&(vb.clone(), item_id.to_b64url())) {
                out.push(Row {
                    vault_id: v,
                    item_id,
                    overview,
                });
            }
        }
    }
    Ok(out)
}

fn locked_or_internal() -> NmErr {
    NmErr::new("locked", "the vault can't be read now")
}

pub(super) fn matcher() -> Matcher {
    // The account's own no-sibling hosts (url-matching.md §8) have no settings item yet (as WASM).
    Matcher::new(MatcherConfig::bundled())
}

/// [`view::use_of`] with the bundled matcher (Phase 6: `super::rotation`).
pub(super) fn use_of_item(
    rows: &[Row],
    v: &VaultId,
    i: &ItemId,
    url: &str,
    top: Option<&str>,
) -> Use {
    view::use_of(&matcher(), rows, v, i, url, top)
}

fn row<'a>(rows: &'a [Row], v: &VaultId, i: &ItemId) -> Option<&'a Row> {
    rows.iter().find(|r| r.vault_id == *v && r.item_id == *i)
}

/// A value of a sensitive item: a refused D24 prompt is `reauth_required`.
fn value_err(sensitive: bool, e: &IpcError) -> NmErr {
    if sensitive
        && matches!(
            e.code,
            ErrorCode::Cancelled
                | ErrorCode::Timeout
                | ErrorCode::WrongCredentials
                | ErrorCode::Unauthorized
                | ErrorCode::MasterPasswordRequired
        )
    {
        NmErr::new("reauth_required", "the master password was not confirmed")
    } else {
        NmErr::from_ipc(e)
    }
}

async fn reveal<T: DaemonTransport>(
    d: &D<T>,
    vault: &Vault<T>,
    paired: &Paired,
    item: &str,
    field: &str,
    sensitive: bool,
) -> Result<SecretField, NmErr> {
    match layer(
        d,
        vault,
        paired,
        Request::RevealField {
            item: item.to_owned(),
            field: field.to_owned(),
        },
    )
    .await
    {
        Ok(Reply::Secret { value, .. }) => Ok(value),
        Ok(_) => Err(unexpected()),
        Err(e) => Err(value_err(sensitive, &e)),
    }
}

fn top(m: &In) -> Option<&str> {
    m.top_url.as_deref().filter(|t| !t.is_empty())
}

/// Serves a paired request that needs the vault.
pub(crate) async fn handle<T: DaemonTransport>(
    d: &Arc<D<T>>,
    vault: &Arc<Vault<T>>,
    paired: &Paired,
    m: &In,
) -> Result<Out, NmErr> {
    let id = &m.id;
    match m.kind.as_str() {
        "match" => {
            let url = m.need(&m.url, "url")?;
            let rows = rows(d, vault, paired).await?;
            // Phase 6: each entry's `rotation: {in_progress, unconfirmed}` (PHASE6-IPC §3).
            let flags = super::rotation::flags(vault, &rows).await;
            let json = view::matches_json_with_rotation(
                &view::match_web(&matcher(), &rows, url, top(m)),
                |r| {
                    flags
                        .get(&(r.vault_id, r.item_id))
                        .copied()
                        .unwrap_or_default()
                },
            );
            Ok(plain(
                id,
                serde_json::from_str(&json).unwrap_or(Value::Null),
            ))
        }
        "search" => {
            let rows = rows(d, vault, paired).await?;
            let json = view::search_json(&rows, m.query.as_deref().unwrap_or(""));
            Ok(plain(
                id,
                serde_json::from_str(&json).unwrap_or(Value::Null),
            ))
        }
        "fill_values" => fill_values(d, vault, paired, m).await,
        "copy_value" | "totp" => scoped_value(d, vault, paired, m).await,
        "find_for_save" => find_for_save(d, vault, paired, m).await,
        "never_save" => {
            let url = m.need(&m.url, "url")?;
            let never = vault.client().await.is_never_save(url);
            Ok(plain(id, json!({ "never": never })))
        }
        "set_never_save" => {
            let url = m.need(&m.url, "url")?;
            let on =
                m.on.ok_or_else(|| NmErr::new("bad_request", "missing \"on\""))?;
            let changed = vault.set_never_save(url, on).await.map_err(|e| match e {
                crate::backend::IconFail::Code(c) => {
                    NmErr::new(c, "the \"Never here\" list can't take that")
                }
                crate::backend::IconFail::Ipc(e) => NmErr::from_ipc(&e),
            })?;
            Ok(plain(id, json!({ "changed": changed })))
        }
        "save_login" => save_login(d, vault, paired, m).await,
        "identities" => super::identity::identities(vault, m).await,
        "identity_values" => super::identity::identity_values(d, vault, paired, m).await,
        "identity_id_value" => super::identity::identity_id_value(d, vault, paired, m).await,
        "identity_save_offer" => super::identity::identity_save_offer(vault, m).await,
        "recipes" => super::recipe::recipes(vault, m).await,
        "recipe_values" => super::recipe::recipe_values(d, vault, paired, m).await,
        "recipe_links" => super::recipe::recipe_links(vault, m).await,
        "templates" => super::template::templates(vault, m).await,
        "template_values" => super::template::template_values(d, vault, paired, m).await,
        "cards" => super::card::cards(vault, m).await,
        "card_values" => super::card::card_values(d, vault, paired, m).await,
        "card_save_offer" => super::card::card_save_offer_nm(vault, m).await,
        "update_password" => update_password(d, vault, paired, m).await,
        "writable_vaults" => {
            let list = writable(d, vault, paired).await?;
            Ok(plain(
                id,
                Value::Array(
                    list.into_iter()
                        .map(|(v, name)| json!({ "vault_id": v.to_b64url(), "name": name }))
                        .collect(),
                ),
            ))
        }
        "allow_frame_origin" => allow_frame_origin(d, vault, paired, m).await,
        "remove_field_correction" => remove_field_correction(d, vault, paired, m).await,
        k if k.starts_with("passkey_") => passkey(d, vault, paired, m).await,
        k if k.starts_with("rotation_") => super::rotation::handle(d, vault, paired, m).await,
        _ => Err(NmErr::new("unsupported", "unknown request type")),
    }
}

/// `{username, password}` for a fill: the WASM `fillValues` rules (the matcher runs again for
/// this item; `no_match`, `copy_only`, `not_fill_eligible`).
async fn fill_values<T: DaemonTransport>(
    d: &D<T>,
    vault: &Vault<T>,
    paired: &Paired,
    m: &In,
) -> Result<Out, NmErr> {
    let (v, i) = parse_ids(m)?;
    let url = m.need(&m.url, "url")?;
    let rows = rows(d, vault, paired).await?;
    let item = i.to_b64url();
    // Exactly what the standalone `fillValues` allows (the lead's D65 decision): the core matcher
    // with the item's own rules; a sibling only with `allow_sibling` (the popup's confirm sheet),
    // logged as such.
    let mut kind = "fill";
    match view::use_of(&matcher(), &rows, &v, &i, url, top(m)) {
        Use::Fill => {}
        Use::SiblingFill if m.allow_sibling => kind = "fill-sibling",
        Use::SiblingFill | Use::NoMatch => {
            paired.refused("no_match", &item, url);
            return Err(NmErr::new("no_match", "the item doesn't match this page"));
        }
        Use::CopyOnly => {
            paired.refused("copy_only", &item, url);
            return Err(NmErr::new(
                "copy_only",
                "this frame may not be filled (D49)",
            ));
        }
    }
    let r = row(&rows, &v, &i).ok_or_else(|| NmErr::new("unknown_item", "no such item"))?;
    let (has_password, details_ok) = {
        let c = vault.client().await;
        match c.item(&v, &i) {
            Ok((_, det)) => (
                matches!(&det.body, pvault_core::model::DetailsBody::Login(l) if l.password.is_some()),
                det.fill_eligible(),
            ),
            Err(_) => (false, false),
        }
    };
    if !r.overview.fill_eligible() || !details_ok {
        return Err(NmErr::new(
            "not_fill_eligible",
            "this item can't be filled here",
        ));
    }
    let username = match &r.overview.body {
        OverviewBody::Login(l) => l.username.clone(),
        _ => None,
    };
    let sensitive = r.overview.common.details_need_reauth();
    // Phase 6 (PHASE6-IPC §3): `which: "candidate"` fills the rotation candidate, same checks.
    let password = if super::rotation::wants_candidate(m)? {
        let t = &r.overview.common.title;
        Some(super::rotation::candidate_field(d, vault, paired, &v, &i, sensitive, t).await?)
    } else if has_password {
        Some(reveal(d, vault, paired, &item, "password", sensitive).await?)
    } else {
        None
    };
    #[derive(serde::Serialize)]
    struct Fill<'a> {
        username: Option<&'a str>,
        password: Option<&'a str>,
    }
    let pw = password.as_ref().and_then(|p| p.expose_str());
    if password.is_some() && pw.is_none() {
        return Err(NmErr::new("internal", "the password is not UTF-8"));
    }
    let len = username.as_deref().map_or(0, str::len) + pw.map_or(0, str::len);
    paired.still()?;
    let out = secret_out(
        &m.id,
        &Fill {
            username: username.as_deref(),
            password: pw,
        },
        len,
    );
    paired.served(kind, &item);
    Ok(out)
}

/// `copy_value` / `totp`: only for an item that matches `url` by its own rules (a match, also a
/// `copy_only` one; not a sibling), else `origin_mismatch`, logged. With `approve: true` (D116,
/// form-fill §13.5: the owner said "copy anyway" in the popup) a login that doesn't match is served
/// after the TM-R40 approval in the desktop's prompt; its username without one. Never a fill.
async fn scoped_value<T: DaemonTransport>(
    d: &Arc<D<T>>,
    vault: &Arc<Vault<T>>,
    paired: &Paired,
    m: &In,
) -> Result<Out, NmErr> {
    let (v, i) = parse_ids(m)?;
    let url = m.need(&m.url, "url")?;
    let rows = rows(d, vault, paired).await?;
    let item = i.to_b64url();
    let matches_page = matches!(
        view::use_of(&matcher(), &rows, &v, &i, url, top(m)),
        Use::Fill | Use::CopyOnly
    );
    let mismatch = || {
        paired.refused("origin_mismatch", &item, url);
        NmErr::new(
            "origin_mismatch",
            "the item doesn't match this page: open the desktop app",
        )
    };
    if !matches_page && !m.approve {
        return Err(mismatch());
    }
    let r = row(&rows, &v, &i).ok_or_else(|| NmErr::new("unknown_item", "no such item"))?;
    let OverviewBody::Login(login) = &r.overview.body else {
        return Err(NmErr::new("not_a_login", "not a login"));
    };
    let sensitive = r.overview.common.details_need_reauth();
    let field = if m.kind == "totp" {
        "totp"
    } else {
        m.need(&m.field, "field")?
    };
    if !matches_page {
        let what = match field {
            "username" => None,
            "password" => Some("the password (to copy; this login isn't for that page)"),
            "totp" => Some("a TOTP code (to copy; this login isn't for that page)"),
            _ => return Err(bad_field()),
        };
        if let Some(what) = what {
            let release = crate::daemon::Release {
                what: what.into(),
                item: Some(item.clone()),
                requester: paired.who(),
            };
            d.approve_release_to(paired.pid, vault, release)
                .await
                .map_err(|e| match e.code {
                    ErrorCode::Locked => NmErr::from_ipc(&e),
                    _ => mismatch(),
                })?;
        }
    }
    match field {
        "username" => {
            let u = login.username.as_deref().unwrap_or_default();
            paired.still()?;
            let out = secret_out(&m.id, &u, u.len());
            paired.served("username", &item);
            Ok(out)
        }
        "password" => {
            let pw = reveal(d, vault, paired, &item, "password", sensitive).await?;
            let s = pw
                .expose_str()
                .ok_or_else(|| NmErr::new("internal", "the password is not UTF-8"))?;
            paired.still()?;
            let out = secret_out(&m.id, &s, s.len());
            paired.served("password", &item);
            Ok(out)
        }
        "totp" => {
            let r = layer(d, vault, paired, Request::Otp { item: item.clone() }).await;
            let (code, period, remaining) = match r {
                Ok(Reply::Otp {
                    code,
                    period_seconds,
                    remaining_seconds,
                    ..
                }) => (code, period_seconds, remaining_seconds),
                Ok(_) => return Err(unexpected()),
                Err(e) if e.code == ErrorCode::NotFound || e.code == ErrorCode::BadRequest => {
                    return Err(NmErr::new("no_totp", "this login has no TOTP"));
                }
                Err(e) => return Err(value_err(sensitive, &e)),
            };
            let c = code
                .expose_str()
                .ok_or_else(|| NmErr::new("internal", "bad code"))?;
            paired.still()?;
            let out = if m.kind == "totp" {
                #[derive(serde::Serialize)]
                struct Totp<'a> {
                    code: &'a str,
                    period: u32,
                    remaining_s: u32,
                }
                secret_out(
                    &m.id,
                    &Totp {
                        code: c,
                        period,
                        remaining_s: remaining,
                    },
                    c.len(),
                )
            } else {
                secret_out(&m.id, &c, c.len())
            };
            paired.served("totp", &item);
            Ok(out)
        }
        _ => Err(bad_field()),
    }
}

fn bad_field() -> NmErr {
    NmErr::new("bad_field", "field is username, password or totp")
}

/// The writable vaults (role `owner` or `write`) the request layer lists, with their names.
async fn writable<T: DaemonTransport>(
    d: &D<T>,
    vault: &Vault<T>,
    paired: &Paired,
) -> Result<Vec<(VaultId, String)>, NmErr> {
    let Reply::Vaults(list) = layer(d, vault, paired, Request::ListVaults)
        .await
        .map_err(|e| NmErr::from_ipc(&e))?
    else {
        return Err(unexpected());
    };
    let c = vault.client().await;
    let mut out = Vec::new();
    for v in list {
        let Ok(id) = VaultId::from_b64url(&v.id) else {
            continue;
        };
        if c.vault(&id)
            .is_ok_and(|vv| matches!(vv.role.as_str(), "owner" | "write"))
        {
            out.push((id, v.name));
        }
    }
    out.sort_by_key(|(id, _)| *id.as_bytes());
    Ok(out)
}

/// Most logins a `new` answer offers to update instead.
const MAX_CANDIDATES: usize = 10;

/// `same`, `update` (the login to update), `never` (the host is on the "Never here" list, D115) or
/// `new` (form-fill.md §7.3). A sensitive login is never compared (P4B-2).
///
/// The logins of the page with that username count. Without one (a change-password form often has
/// none), and when the browser asks for `candidates`, all of the page's logins do: one that can be
/// written is the one to update; else the answer lists those that can (`candidates`, maybe empty). `vault_id` + `item_id` name the login the
/// browser filled in this tab: if it is the page's, writable and the username agrees, it is the one.
async fn find_for_save<T: DaemonTransport>(
    d: &D<T>,
    vault: &Vault<T>,
    paired: &Paired,
    m: &In,
) -> Result<Out, NmErr> {
    let url = m.need(&m.url, "url")?;
    let username = m.username.as_deref().unwrap_or("");
    let password = m
        .password
        .as_ref()
        .map(|p| p.0.as_str())
        .ok_or_else(|| NmErr::new("bad_request", "missing \"password\""))?;
    let named = match (&m.vault_id, &m.item_id) {
        (Some(_), Some(_)) => Some(parse_ids(m)?),
        _ => None,
    };
    let any_user = username.is_empty() && (m.candidates || named.is_some());
    let rows = rows(d, vault, paired).await?;
    let writable: Vec<VaultId> = writable(d, vault, paired)
        .await?
        .into_iter()
        .map(|(v, _)| v)
        .collect();
    let matcher = matcher();
    let mw = view::match_web(&matcher, &rows, url, None);
    // The page's logins that count for this username, best first.
    let mut found: Vec<(&Row, &str)> = (mw.matches.iter())
        .filter_map(|(r, _, _)| match &r.overview.body {
            OverviewBody::Login(l) => Some((*r, l.username.as_deref().unwrap_or(""))),
            _ => None,
        })
        .filter(|(_, u)| any_user || *u == username)
        .collect();
    let used = named.and_then(|(v, i)| {
        (found.iter())
            .find(|(r, _)| r.vault_id == v && r.item_id == i && writable.contains(&v))
            .copied()
    });
    if let Some(one) = used {
        found = vec![one];
    }
    for (r, _) in &found {
        if !r.overview.common.details_need_reauth()
            && let Ok(stored) =
                reveal(d, vault, paired, &r.item_id.to_b64url(), "password", false).await
            && stored.expose() == password.as_bytes()
        {
            return Ok(plain(&m.id, json!({ "action": "same" })));
        }
    }
    found.retain(|(r, _)| writable.contains(&r.vault_id));
    let login = |(r, user): &(&Row, &str)| {
        json!({
            "vault_id": r.vault_id.to_b64url(),
            "item_id": r.item_id.to_b64url(),
            "title": r.overview.common.title,
            "username": user,
            "sensitive": r.overview.common.details_need_reauth(),
        })
    };
    let several = any_user && found.len() > 1;
    Ok(plain(
        &m.id,
        match found.first() {
            Some(best) if !several => {
                let mut out = login(best);
                out["action"] = json!("update");
                out
            }
            _ if vault.client().await.is_never_save(url) => json!({ "action": "never" }),
            _ if !any_user => json!({ "action": "new" }),
            _ => json!({
                "action": "new",
                "candidates": found.iter().take(MAX_CANDIDATES).map(login).collect::<Vec<_>>(),
            }),
        },
    ))
}

fn draft_field(label: &str, kind: &str, value: &str) -> FieldDraft {
    FieldDraft {
        id: None,
        label: label.into(),
        kind: kind.into(),
        value: SecretField::from_str_copy(value),
        keep: false,
    }
}

/// The WASM `saveLogin`: one `host` entry (D7) for the page's origin, the title defaulting to the
/// host, in `vault_id` or the only writable vault other than the Keyring vault. Committed by the request layer (`CreateItem`).
async fn save_login<T: DaemonTransport>(
    d: &D<T>,
    vault: &Vault<T>,
    paired: &Paired,
    m: &In,
) -> Result<Out, NmErr> {
    let url = m.need(&m.url, "url")?;
    let page = normalise(url, false).map_err(|e| NmErr::new("bad_url", e.code()))?;
    let username = m.username.as_deref().unwrap_or("");
    let password = m.password.as_ref().map(|p| p.0.as_str()).unwrap_or("");
    let vault_id = save_vault(d, vault, paired, m).await?;
    let title = match m.title.as_deref().map(str::trim) {
        Some(t) if !t.is_empty() => t.to_owned(),
        _ => page.host.to_string(),
    };
    save_login_in(d, vault, paired, m, vault_id, title, username, password).await
}

/// The vault a save goes to: `vault_id` (writable) or the only writable vault besides the Keyring
/// vault (core's rule, as the WASM `saveLogin` / `saveIdentity`).
pub(super) async fn save_vault<T: DaemonTransport>(
    d: &D<T>,
    vault: &Vault<T>,
    paired: &Paired,
    m: &In,
) -> Result<VaultId, NmErr> {
    let writable: Vec<VaultId> = writable(d, vault, paired)
        .await?
        .into_iter()
        .map(|(v, _)| v)
        .collect();
    let chosen = match m.vault_id.as_deref() {
        Some(s) => {
            Some(VaultId::from_b64url(s).map_err(|_| NmErr::new("bad_request", "bad vault_id"))?)
        }
        None => None,
    };
    let vault_id = match chosen {
        Some(v) if writable.contains(&v) => v,
        Some(_) => return Err(NmErr::new("not_writable", "that vault is not writable")),
        // The only writable vault besides the Keyring vault (core's rule, as the WASM `saveLogin`).
        None => match vault
            .client()
            .await
            .default_vault_candidates(writable)
            .map_err(|e| NmErr::new(e.code(), "couldn't read the vaults"))?
            .as_slice()
        {
            [only] => *only,
            [] => return Err(NmErr::new("no_writable_vault", "no writable vault")),
            _ => return Err(NmErr::new("vault_choice_required", "choose a vault")),
        },
    };
    Ok(vault_id)
}

#[allow(clippy::too_many_arguments)]
async fn save_login_in<T: DaemonTransport>(
    d: &D<T>,
    vault: &Vault<T>,
    paired: &Paired,
    m: &In,
    vault_id: VaultId,
    title: String,
    username: &str,
    password: &str,
) -> Result<Out, NmErr> {
    let url = m.need(&m.url, "url")?;
    let page = normalise(url, false).map_err(|e| NmErr::new("bad_url", e.code()))?;
    let mut fields = Vec::new();
    if !username.is_empty() {
        fields.push(draft_field("Username", kinds::USERNAME, username));
    }
    if !password.is_empty() {
        fields.push(draft_field("Password", kinds::PASSWORD, password));
    }
    let draft = ItemDraft {
        kind: kinds::LOGIN.into(),
        title,
        fields,
        url_entries: Some(vec![UrlEntryView {
            value: format!("{}/", page.origin_string()),
            mode: "host".into(),
            cert_sha256: Vec::new(),
        }]),
        ..ItemDraft::default()
    };
    let r = layer(
        d,
        vault,
        paired,
        Request::CreateItem {
            vault: vault_id.to_b64url(),
            draft,
        },
    )
    .await
    .map_err(|e| NmErr::from_ipc(&e))?;
    let Reply::ItemSaved { item, .. } = r else {
        return Err(unexpected());
    };
    tracing::info!(
        "nm: saved a new login item={item} for \"{}\" ({})",
        paired.pairing.label,
        paired.short()
    );
    Ok(plain(
        &m.id,
        json!({ "vault_id": vault_id.to_b64url(), "item_id": item }),
    ))
}

/// The WASM `updatePassword`: the item must be a match (not a sibling) for `url`; a sensitive item
/// needs the master password (D24); the request layer's `UpdateItem` keeps everything else and
/// moves the old password into the history.
async fn update_password<T: DaemonTransport>(
    d: &D<T>,
    vault: &Vault<T>,
    paired: &Paired,
    m: &In,
) -> Result<Out, NmErr> {
    let (v, i) = parse_ids(m)?;
    let url = m.need(&m.url, "url")?;
    let password = m
        .password
        .as_ref()
        .map(|p| p.0.as_str())
        .ok_or_else(|| NmErr::new("bad_request", "missing \"password\""))?;
    let item = i.to_b64url();
    let rows = rows(d, vault, paired).await?;
    let mw = view::match_web(&matcher(), &rows, url, None);
    let Some((r, _, _)) = mw
        .matches
        .iter()
        .find(|(r, _, _)| r.vault_id == v && r.item_id == i)
    else {
        paired.refused("no_match", &item, url);
        return Err(NmErr::new("no_match", "the item doesn't match this page"));
    };
    if !matches!(r.overview.body, OverviewBody::Login(_)) {
        return Err(NmErr::new("not_a_login", "not a login"));
    }
    if r.overview.common.details_need_reauth() {
        confirm_sensitive(d, vault, paired, "change the password of a sensitive login").await?;
    }
    let Reply::Item(view) = layer(d, vault, paired, Request::GetItem { item: item.clone() })
        .await
        .map_err(|e| NmErr::from_ipc(&e))?
    else {
        return Err(unexpected());
    };
    if view.summary.trashed {
        return Err(NmErr::new("unknown_item", "no such item"));
    }
    let mut draft = kept_draft(&view);
    let mut had_password = false;
    for f in &mut draft.fields {
        // Built-in fields are named by their id (the kind is how they display).
        if f.id.as_deref() == Some(kinds::PASSWORD) {
            f.value = SecretField::from_str_copy(password);
            f.keep = false;
            had_password = true;
            break;
        }
    }
    if !had_password {
        draft
            .fields
            .push(draft_field("Password", kinds::PASSWORD, password));
    }
    layer(
        d,
        vault,
        paired,
        Request::UpdateItem {
            item: item.clone(),
            base_revision: view.summary.revision,
            draft,
        },
    )
    .await
    .map_err(|e| NmErr::from_ipc(&e))?;
    tracing::info!(
        "nm: updated the password of item={item} for \"{}\" ({})",
        paired.pairing.label,
        paired.short()
    );
    Ok(ok(&m.id))
}

/// A draft of `view` that changes nothing: every field, the notes and the URL rules kept (the
/// request layer's `keep` flags), tags and the sensitive flag as stored.
fn kept_draft(view: &ItemView) -> ItemDraft {
    ItemDraft {
        kind: view.summary.kind.clone(),
        title: view.summary.title.clone(),
        fields: view
            .fields
            .iter()
            .map(|f| FieldDraft {
                id: Some(f.id.clone()),
                label: f.label.clone(),
                kind: f.kind.clone(),
                value: SecretField::from_str_copy(""),
                keep: true,
            })
            .collect(),
        urls: view.summary.urls.clone(),
        favorite: view.summary.favorite,
        keep_notes: true,
        ..ItemDraft::default()
    }
}

/// The WASM `allowFrameOrigin` (the D49 confirm sheet's "Allow", url-matching.md §3, §7.1): adds
/// `{origin of frame_url, registrable domain of top_url}` to the item's allowances. The frame must be
/// cross-origin to the top page (`not_cross_origin`), and the item a `copy_only` **match** (not a
/// sibling) for exactly this frame in this tab by its own rules (`no_match`, logged); an item already
/// fillable there changes nothing. A D24 sensitive item asks for the master password first (the
/// lead's D65 decision; refused → `reauth_required`). Committed by the request layer (`UpdateItem` with
/// `ItemDraft::allowed_frame_origins`), so the daemon's own records stay out of reach.
async fn allow_frame_origin<T: DaemonTransport>(
    d: &D<T>,
    vault: &Vault<T>,
    paired: &Paired,
    m: &In,
) -> Result<Out, NmErr> {
    let (v, i) = parse_ids(m)?;
    let frame_url = m.need(&m.frame_url, "frame_url")?;
    let top_url = m.need(&m.top_url, "top_url")?;
    let item = i.to_b64url();
    let frame = normalise(frame_url, false).map_err(|e| NmErr::new("bad_url", e.code()))?;
    let entry = view::frame_allowance(&frame.origin_string(), top_url)
        .map_err(|code| NmErr::new(code, "this frame can't be allowed"))?;
    let rows = rows(d, vault, paired).await?;
    let mw = view::match_web(&matcher(), &rows, frame_url, Some(top_url));
    let Some((r, _, flags)) = mw
        .matches
        .iter()
        .find(|(r, _, _)| r.vault_id == v && r.item_id == i)
    else {
        paired.refused("no_match", &item, frame_url);
        return Err(NmErr::new("no_match", "the item doesn't match this frame"));
    };
    if !flags.copy_only {
        return Ok(ok(&m.id));
    }
    if !r.overview.fill_eligible() {
        return Err(NmErr::new(
            "not_fill_eligible",
            "this item can't be filled here",
        ));
    }
    let OverviewBody::Login(login) = &r.overview.body else {
        return Err(NmErr::new("not_a_login", "not a login"));
    };
    if r.overview.common.details_need_reauth() {
        // The lead's D65 decision: a frame allowance on a D24 sensitive item needs the master
        // password (it weakens D49 for that item).
        confirm_sensitive(
            d,
            vault,
            paired,
            &format!(
                "let the frame {} fill a sensitive login",
                frame.origin_string()
            ),
        )
        .await?;
    }
    let mut allowed: Vec<FrameOriginView> = login
        .allowed_frame_origins
        .iter()
        .filter_map(|e| match e {
            FrameOriginEntry::Valid(a) => Some(FrameOriginView {
                origin: a.origin.clone(),
                top: a.top.clone(),
            }),
            FrameOriginEntry::Raw(_) => None,
        })
        .collect();
    if allowed
        .iter()
        .any(|a| a.origin == entry.origin && a.top == entry.top)
    {
        return Ok(ok(&m.id));
    }
    allowed.push(FrameOriginView {
        origin: entry.origin,
        top: entry.top,
    });
    let Reply::Item(view) = layer(d, vault, paired, Request::GetItem { item: item.clone() })
        .await
        .map_err(|e| NmErr::from_ipc(&e))?
    else {
        return Err(unexpected());
    };
    if view.summary.trashed || view.summary.vault != v.to_b64url() {
        return Err(NmErr::new("unknown_item", "no such item"));
    }
    let draft = ItemDraft {
        allowed_frame_origins: Some(allowed),
        ..kept_draft(&view)
    };
    layer(
        d,
        vault,
        paired,
        Request::UpdateItem {
            item: item.clone(),
            base_revision: view.summary.revision,
            draft,
        },
    )
    .await
    .map_err(|e| NmErr::from_ipc(&e))?;
    tracing::info!(
        "nm: allowed a frame origin for item={item} for \"{}\" ({})",
        paired.pairing.label,
        paired.short()
    );
    Ok(ok(&m.id))
}

fn correction_refused(code: &'static str) -> NmErr {
    match code {
        "locked" => NmErr::new("locked", "the vault is locked"),
        "unknown_item" => NmErr::new("unknown_item", "no such item"),
        c => NmErr::new(c, "the correction was not saved"),
    }
}

/// `add_field_correction` (form-fill §10.5–10.6): teaches one field of the frame `url` for an item
/// that **matches** it. Every write rule is the core's (`pvault_core::formfill::teach`, through
/// `Vault::add_field_correction_from_page`, like `set_item_icon`), then the connection's rate limit.
/// No prompt, D24 items included: a correction never releases a value. Logged by refusal code only.
pub(super) async fn add_field_correction<T: DaemonTransport>(
    _d: &D<T>,
    vault: &Vault<T>,
    paired: &Paired,
    m: &In,
    limiter: &std::sync::Mutex<CorrectionRateLimiter>,
) -> Result<Out, NmErr> {
    let (v, i) = parse_ids(m)?;
    let url = m.need(&m.url, "url")?;
    let anchor: FieldAnchor = m
        .anchor
        .clone()
        .and_then(|a| serde_json::from_value(a).ok())
        .ok_or_else(|| correction_refused(CorrectionError::BadAnchor.code()))?;
    let kind = m.need(&m.correction_kind, "kind")?;
    let now = u64::try_from(super::now_ms()).unwrap_or(0);
    match vault
        .add_field_correction_from_page(&matcher(), v, i, url, top(m), anchor, kind, now, limiter)
        .await
    {
        Ok(()) => Ok(ok(&m.id)),
        Err(crate::backend::IconFail::Code(c)) => {
            if c == "no_match" {
                paired.refused("no_match", &i.to_b64url(), url);
            }
            Err(correction_refused(c))
        }
        Err(crate::backend::IconFail::Ipc(e)) => Err(NmErr::from_ipc(&e)),
    }
}

/// `remove_field_correction {vault_id, item_id, correction_id}` (the popup item view's Remove): the
/// request layer's `RemoveFieldCorrection` (an ordinary edit, allowed in the trash); `ok` also when the
/// item has no such correction.
async fn remove_field_correction<T: DaemonTransport>(
    d: &D<T>,
    vault: &Vault<T>,
    paired: &Paired,
    m: &In,
) -> Result<Out, NmErr> {
    let (_, i) = parse_ids(m)?;
    let cid = m.need(&m.correction_id, "correction_id")?;
    CorrectionId::from_b64url(cid).map_err(|_| NmErr::new("bad_request", "bad correction_id"))?;
    layer(
        d,
        vault,
        paired,
        Request::RemoveFieldCorrection {
            item: i.to_b64url(),
            correction: cid.to_owned(),
        },
    )
    .await
    .map_err(|e| NmErr::from_ipc(&e))?;
    Ok(ok(&m.id))
}

/// The passkey requests (PLAN §4 "Passkeys (D5b)", D65): the request layer's `Passkey*` requests
/// (`backend/passkeys.rs`: the core's checks and authenticator, the daemon's own records left out).
/// **Every create and every assertion asks for a user verification in the daemon's prompt**
/// (concern C2; D66: the quick-unlock PIN checked through the TPM, else the master password; the
/// master password for a D24 sensitive login): the extension's `uv` field is ignored, UV = 1 only
/// after it, and a refused prompt is `reauth_required`. Replies are the WASM shapes (`result` = the JSON; for
/// `passkey_get` the `AuthenticationResponseJSON` string).
async fn passkey<T: DaemonTransport>(
    d: &D<T>,
    vault: &Vault<T>,
    paired: &Paired,
    m: &In,
) -> Result<Out, NmErr> {
    let caller = || -> Result<PasskeyCaller, NmErr> {
        Ok(PasskeyCaller {
            frame_url: m.need(&m.frame_url, "frame_url")?.to_owned(),
            top_url: top(m).map(str::to_owned),
            ancestor_origins: m.ancestor_origins.clone(),
        })
    };
    let options = || m.need(&m.options_json, "options_json").map(str::to_owned);
    let request_id = || m.need(&m.request_id, "request_id").map(str::to_owned);
    let (request, served) = match m.kind.as_str() {
        "passkey_create_preflight" => (
            Request::PasskeyCreatePreflight {
                caller: caller()?,
                options_json: options()?,
            },
            None,
        ),
        "passkey_get_candidates" => (
            Request::PasskeyCandidates {
                caller: caller()?,
                options_json: options()?,
            },
            None,
        ),
        "passkey_get" => {
            let (v, i) = parse_ids(m)?;
            (
                Request::PasskeyAssert {
                    caller: caller()?,
                    options_json: options()?,
                    vault: v.to_b64url(),
                    item: i.to_b64url(),
                    credential_id: m.need(&m.credential_id, "credential_id")?.to_owned(),
                    verify_user: true,
                },
                Some(("passkey assertion", i.to_b64url())),
            )
        }
        "passkey_create_prepare" => (
            Request::PasskeyCreatePrepare {
                caller: caller()?,
                options_json: options()?,
                vault: m.vault_id.clone(),
                request_id: request_id()?,
                verify_user: true,
            },
            None,
        ),
        "passkey_create_commit" => (
            Request::PasskeyCreateCommit {
                request_id: request_id()?,
            },
            None,
        ),
        "passkey_create_discard" => (
            Request::PasskeyCreateDiscard {
                request_id: request_id()?,
            },
            None,
        ),
        _ => return Err(NmErr::new("unsupported", "unknown request type")),
    };
    let commit = matches!(request, Request::PasskeyCreateCommit { .. });
    let r = layer(d, vault, paired, request)
        .await
        .map_err(|e| passkey_err(&e))?;
    match r {
        Reply::Ok => Ok(Out::Plain(
            json!({ "type": "result", "id": m.id, "result": null }),
        )),
        Reply::Passkey { json } => {
            let v: Value =
                serde_json::from_str(&json).map_err(|_| NmErr::new("internal", "bad json"))?;
            if let Some((kind, item)) = served {
                paired.still()?;
                paired.served(kind, &item);
            }
            if commit && let Some(item) = v.get("item_id").and_then(Value::as_str) {
                tracing::info!(
                    "nm: saved a passkey item={item} for \"{}\" ({})",
                    paired.pairing.label,
                    paired.short()
                );
            }
            // `passkey_get`'s answer is the credential JSON as a string (the WASM shape).
            Ok(plain(
                &m.id,
                if m.kind == "passkey_get" {
                    Value::String(json)
                } else {
                    v
                },
            ))
        }
        _ => Err(unexpected()),
    }
}

/// A passkey request's error: the passkey codes as they are, a refused verification prompt
/// `reauth_required`, the rest as for any request.
fn passkey_err(e: &IpcError) -> NmErr {
    if let Some(code) = crate::backend::passkey_code(e) {
        return NmErr::new(code, e.message.clone());
    }
    value_err(true, e)
}
