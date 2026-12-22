//! Passkeys from the vault for a browser caller (D65; PLAN §4 "Passkeys (D5b)", TM-R26): the
//! [`Request::PasskeyCreatePreflight`] … [`Request::PasskeyCreateDiscard`] requests. The owner
//! connection may send them; the paired extension gets them through the daemon (`crate::nm`).
//!
//! Every check and the authenticator are `pvault_core`'s: the caller from the browser-reported frame
//! chain ([`Caller::from_frame_chain`]), the options and the RP ID check ([`CreateOptions::parse`],
//! [`GetOptions::parse`]), `clientDataJSON`, and the storing / D24 / eligibility rules of the core
//! client's passkey operations. This module picks the items, keeps the prepared creates, and does
//! the user verification. The replies are the WASM `VaultSession` JSON
//! (`crates/pvault-wasm/src/client/session/passkey.rs`), so the extension reuses its parsers.
//!
//! - **User verification (C2, D66).** UV = 1 only after the user was verified in the daemon's
//!   prompt for **this** use. It is asked when the client asks for it (`verify_user`; the paired
//!   extension always does), when the RP requires UV, and for a sensitive login. On Linux the
//!   verification is D66's ([`DaemonBackend::verify_user`]: the quick-unlock PIN checked through
//!   the TPM, the master password when no record is usable); elsewhere the master password
//!   ([`Vault::confirm_mp`]). A **sensitive** login (D24) always asks for the master password
//!   ([`Vault::confirm_mp`], the existing D24 / P3B-2 prompt; three tries): D24 says "biometrics (or
//!   the master password)", and the lead decided D66 doesn't change it, so the PIN doesn't count as
//!   the D24 re-auth. A YubiKey touch is never UV. A refused prompt fails the request with the
//!   prompt's error (`Cancelled`, `WrongCredentials`, `Timeout`). Without it UV = 0.
//! - **The daemon's own records** (D63/D64, review 6) are never offered or used: candidates skip
//!   them, a named item is found through [`locate`], and the login a passkey is added to is checked
//!   with [`refuse_record_lookalike`]. A new passkey login is a login, never a record (records are
//!   secure notes).
//! - **Create = prepare + commit** (review P4C-4): prepare keeps the made passkey under the client's
//!   request id **for that connection**; commit writes it; both are idempotent per request id. Kept
//!   creates go when the vault locks or the connection closes.
//! - Errors from the passkey checks carry their core code as the message
//!   ([`passkey_code`]), so a client can name them (`passkey_excluded`, `no_match`, `no_request`…).

use std::sync::Mutex;

use pvault_core::client::{
    Error as ClientError, PasskeyCreate, PasskeyEntry, PasskeyPrepared, PasskeyTarget,
};
use pvault_core::encoding::{ItemId, VaultId, decode_b64url, encode_b64url};
use pvault_core::matcher::view::to_json;
use pvault_core::model::OverviewBody;
use pvault_core::passkey::{
    self, COSE_ES256, Caller, Ceremony, CreateOptions, GetOptions, client_data_hash,
    client_data_json,
};
use pvault_native::ipc::{ErrorCode, IpcError, PasskeyCaller, Reply, Request};
use serde_json::{Value, json};

use super::errors::{ce, internal};
use super::vault::{DaemonClient, Vault, locate, parse_item, refuse_record_lookalike};
#[cfg(unix)]
use super::verify_user::VerifyFor;
use super::{DaemonBackend, DaemonTransport, quick_anchor};
use crate::daemon::{Prompter, request_connection};

/// Most kept creates (prepared or committed), daemon-wide; the oldest goes first.
const MAX_KEPT: usize = 16;

/// Most passkey uses waiting for their `last_used_at` write; more are dropped (a day stamp, best
/// effort).
const MAX_QUEUED_USES: usize = 16;

/// How long one `last_used_at` commit may hold the client (final review M1): a hung server holds
/// up other requests at most this long, and the write is given up (logged) after it.
pub(crate) const RECORD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

/// Queues the `last_used_at` write of a passkey that just signed in (once per passkey in the
/// queue).
fn queue_use<T: DaemonTransport>(vault: &Vault<T>, v: VaultId, i: ItemId, cred: Vec<u8>) {
    let mut q = vault.passkey_uses.lock().unwrap_or_else(|e| e.into_inner());
    if q.len() < MAX_QUEUED_USES && !q.iter().any(|(qv, qi, qc)| (qv, qi, qc) == (&v, &i, &cred)) {
        q.push((v, i, cred));
    }
}

/// The background step that writes the queued passkey uses (AP-D3), if any are queued. The daemon
/// spawns it after the request that queued them (and on its timer), and drops it if the vault
/// locks. Each write holds the client at most [`RECORD_TIMEOUT`]; a failure is logged and a gone
/// session noted, never an error of the sign-in.
pub(crate) fn record_uses<T: DaemonTransport>(
    vault: &std::sync::Arc<Vault<T>>,
) -> Option<crate::daemon::BoxedStep> {
    if vault.is_dead() {
        return None;
    }
    let uses = std::mem::take(&mut *vault.passkey_uses.lock().unwrap_or_else(|e| e.into_inner()));
    if uses.is_empty() {
        return None;
    }
    let vault = vault.clone();
    Some(Box::pin(async move {
        for (v, i, cred) in uses {
            record_use(&vault, v, i, &cred).await;
        }
    }))
}

async fn record_use<T: DaemonTransport>(vault: &Vault<T>, v: VaultId, i: ItemId, cred: &[u8]) {
    let mut cl = vault.client().await;
    match tokio::time::timeout(RECORD_TIMEOUT, cl.passkey_record_use(v, i, cred)).await {
        Ok(Ok(Some(_))) => {
            if let Err(e) = vault.save(&cl) {
                tracing::warn!(code = ?e.code, "passkey last-used: device state not saved");
            }
            vault.changed(&cl);
        }
        Ok(Ok(None)) => {}
        Ok(Err(e)) => {
            let err = vault.note_error(&cl, &e).await;
            tracing::warn!(code = ?err.code, "passkey last-used not recorded");
        }
        Err(_) => tracing::warn!("passkey last-used not recorded: the commit timed out"),
    }
}

/// Codes a passkey request may fail with (the core's [`passkey::PasskeyError`] codes and this
/// module's own), carried as the error message.
const CODES: &[&str] = &[
    "passkey_bad_options",
    "passkey_insecure_origin",
    "passkey_ip_origin",
    "passkey_bad_url",
    "passkey_rp_id_invalid",
    "passkey_rp_id_mismatch",
    "passkey_unsupported_algorithm",
    "passkey_cross_platform",
    "passkey_bad_key",
    "passkey_excluded",
    "passkey_no_credential",
    "passkey_inconsistent",
    "passkey_ambiguous",
    "reauth_required",
    "not_a_login",
    "no_writable_vault",
    "vault_choice_required",
    "not_writable",
    "no_match",
    "no_request",
];

/// The passkey code of an error from these requests, if it is one.
pub(crate) fn passkey_code(e: &IpcError) -> Option<&'static str> {
    CODES.iter().copied().find(|c| *c == e.message)
}

fn refused(code: &'static str) -> IpcError {
    let kind = match code {
        "passkey_no_credential" | "no_match" | "no_request" => ErrorCode::NotFound,
        _ => ErrorCode::BadRequest,
    };
    IpcError::new(kind, code)
}

/// A core client error: a passkey check keeps its code, anything else maps as usual.
fn pk(e: ClientError) -> IpcError {
    match CODES.iter().copied().find(|c| *c == e.code()) {
        Some(code) => refused(code),
        None => ce(e),
    }
}

/// A create kept under one connection's request id.
enum Kept {
    /// Made and checked, not written: the passkey, the `clientDataJSON` and `credProps`.
    Prepared(Box<PasskeyPrepared>, String, bool),
    /// Written: the reply JSON (answered again for a repeated commit).
    Committed(String),
}

/// The kept creates: `(connection, request id, state)`.
#[derive(Default)]
pub(crate) struct Pending(Mutex<Vec<(u64, String, Kept)>>);

impl Pending {
    fn with<R>(&self, f: impl FnOnce(&mut Vec<(u64, String, Kept)>) -> R) -> R {
        f(&mut self.0.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// The vault locked: every kept create goes.
    pub(crate) fn clear(&self) {
        self.with(Vec::clear);
    }

    /// A connection closed: its kept creates go.
    pub(crate) fn drop_connection(&self, conn: u64) {
        self.with(|v| v.retain(|(c, _, _)| *c != conn));
    }

    fn take(&self, conn: u64, request_id: &str) -> Option<Kept> {
        self.with(|v| {
            let i = v
                .iter()
                .position(|(c, id, _)| *c == conn && id == request_id)?;
            Some(v.remove(i).2)
        })
    }

    fn has(&self, conn: u64, request_id: &str) -> bool {
        self.with(|v| v.iter().any(|(c, id, _)| *c == conn && id == request_id))
    }

    fn put(&self, conn: u64, request_id: &str, kept: Kept) {
        self.with(|v| {
            if v.len() >= MAX_KEPT {
                v.remove(0);
            }
            v.push((conn, request_id.to_owned(), kept));
        });
    }
}

/// The connection the current request came on (0 outside a request: tests).
fn conn() -> u64 {
    request_connection().unwrap_or(0)
}

fn caller(c: &PasskeyCaller) -> Result<Caller, IpcError> {
    let a: Vec<&str> = c.ancestor_origins.iter().map(String::as_str).collect();
    Caller::from_frame_chain(&c.frame_url, c.top_url.as_deref(), &a)
        .map_err(|e| refused_code(e.code()))
}

fn refused_code(code: &str) -> IpcError {
    match CODES.iter().copied().find(|c| *c == code) {
        Some(c) => refused(c),
        None => internal(format!("passkey: {code}")),
    }
}

fn parse_vault(s: &str) -> Result<VaultId, IpcError> {
    VaultId::from_b64url(s).map_err(|_| IpcError::new(ErrorCode::BadRequest, "bad vault id"))
}

/// The passkeys of `rp_id` the options accept, without the daemon's own records (review 6).
fn candidates(
    c: &DaemonClient<impl DaemonTransport>,
    o: &GetOptions,
) -> Result<Vec<PasskeyEntry>, IpcError> {
    let mut v = c.passkey_refs(&o.rp_id).map_err(pk)?;
    v.retain(|e| o.accepts(&e.reference) && !is_record(c, &e.vault_id, &e.item_id));
    Ok(v)
}

fn is_record<T: DaemonTransport>(c: &DaemonClient<T>, v: &VaultId, i: &ItemId) -> bool {
    c.overviews(v).is_ok_and(|ovs| {
        ovs.iter()
            .any(|(id, ov)| id == i && quick_anchor::is_daemon_record(c, v, ov))
    })
}

/// The writable vaults with their names (the WASM `writableVaults`).
fn writable_vaults<T: DaemonTransport>(c: &DaemonClient<T>) -> Value {
    let mut out = Vec::new();
    for v in c.vault_ids() {
        if !c
            .vault(&v)
            .is_ok_and(|vv| matches!(vv.role.as_str(), "owner" | "write"))
        {
            continue;
        }
        let name = c
            .overviews(&v)
            .ok()
            .and_then(|ovs| {
                ovs.into_iter()
                    .find(|(_, o)| matches!(o.body, OverviewBody::VaultSettings(_)))
                    .map(|(_, o)| o.common.title)
            })
            .unwrap_or_default();
        out.push(json!({"vault_id": v.to_b64url(), "name": name}));
    }
    Value::Array(out)
}

fn reply(v: &Value) -> Reply {
    Reply::Passkey { json: to_json(v) }
}

impl<T: DaemonTransport> DaemonBackend<T> {
    /// Serves one passkey request (see the module docs).
    pub(crate) async fn passkey_request(
        &self,
        vault: &Vault<T>,
        request: Request,
        prompts: &Prompter,
    ) -> Result<Reply, IpcError> {
        match request {
            Request::PasskeyCreatePreflight {
                caller: who,
                options_json,
            } => preflight(vault, &who, &options_json).await,
            Request::PasskeyCandidates {
                caller: who,
                options_json,
            } => {
                let c = caller(&who)?;
                let o = GetOptions::parse(&options_json, &c).map_err(|e| refused_code(e.code()))?;
                let cl = vault.client().await;
                let list: Vec<Value> = candidates(&cl, &o)?
                    .into_iter()
                    .map(|e| {
                        json!({
                            "vault_id": e.vault_id.to_b64url(),
                            "item_id": e.item_id.to_b64url(),
                            "credential_id": encode_b64url(&e.reference.credential_id),
                            "user_name": e.reference.user_name,
                            "user_display_name": e.reference.user_display_name,
                            "title": e.title,
                            "sensitive": e.sensitive,
                        })
                    })
                    .collect();
                Ok(reply(&json!({
                    "rp_id": o.rp_id,
                    "uv_required": o.user_verification.required(),
                    "candidates": list,
                })))
            }
            Request::PasskeyAssert {
                caller: who,
                options_json,
                vault: v,
                item,
                credential_id,
                verify_user,
            } => {
                let c = caller(&who)?;
                let o = GetOptions::parse(&options_json, &c).map_err(|e| refused_code(e.code()))?;
                let vault_id = parse_vault(&v)?;
                let item_id = parse_item(&item)?;
                let cred = decode_b64url(&credential_id)
                    .map_err(|_| IpcError::new(ErrorCode::BadRequest, "bad credential id"))?;
                let entry = {
                    let cl = vault.client().await;
                    // The daemon's records don't exist for a client (review 6).
                    if locate(&cl, &item_id)? != vault_id {
                        return Err(refused("no_match"));
                    }
                    candidates(&cl, &o)?
                        .into_iter()
                        .find(|e| {
                            e.vault_id == vault_id
                                && e.item_id == item_id
                                && e.reference.credential_id == cred
                        })
                        .ok_or_else(|| refused("no_match"))?
                };
                let Verified { uv, reauth } = self
                    .verify(
                        vault,
                        prompts,
                        verify_user || o.user_verification.required(),
                        entry.sensitive,
                        &format!("sign in to {} with a passkey", o.rp_id),
                    )
                    .await?;
                let cdj = client_data_json(Ceremony::Get, &o.challenge, &c);
                let cl = vault.client().await;
                if locate(&cl, &item_id)? != vault_id {
                    return Err(refused("no_match"));
                }
                // Exactly the picked login's key (review P4C-5); UV and the D24 re-auth only after
                // this use's verification.
                let a = cl
                    .passkey_assert_from(
                        Some((vault_id, item_id)),
                        &o.rp_id,
                        &cred,
                        &o.allow,
                        &client_data_hash(&cdj),
                        uv,
                        reauth,
                    )
                    .map_err(pk)?;
                drop(cl);
                // AP-D3 (data-model §21.2): "last used", written at most once per passkey per UTC
                // day as an ordinary item commit. The sign-in doesn't wait for it (final review
                // M1): the write is queued and runs after this answer as a background step
                // ([`record_uses`]), bounded by [`RECORD_TIMEOUT`]; its failure is only logged.
                vault.ensure_live()?;
                queue_use(vault, vault_id, item_id, cred);
                Ok(Reply::Passkey {
                    json: passkey::assertion_response_json(&cdj, &a.assertion),
                })
            }
            Request::PasskeyCreatePrepare {
                caller: who,
                options_json,
                vault: v,
                request_id,
                verify_user,
            } => {
                self.passkey_prepare(
                    vault,
                    prompts,
                    &who,
                    &options_json,
                    v.as_deref(),
                    &request_id,
                    verify_user,
                )
                .await
            }
            Request::PasskeyCreateCommit { request_id } => {
                self.passkey_commit(vault, &request_id).await
            }
            Request::PasskeyCreateDiscard { request_id } => {
                let _ = self.passkeys.take(conn(), &request_id);
                Ok(Reply::Ok)
            }
            _ => Err(internal("not a passkey request")),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn passkey_prepare(
        &self,
        vault: &Vault<T>,
        prompts: &Prompter,
        who: &PasskeyCaller,
        options_json: &str,
        vault_choice: Option<&str>,
        request_id: &str,
        verify_user: bool,
    ) -> Result<Reply, IpcError> {
        let conn = conn();
        if request_id.is_empty() || request_id.len() > 64 {
            return Err(IpcError::new(ErrorCode::BadRequest, "bad request id"));
        }
        if self.passkeys.has(conn, request_id) {
            return Ok(Reply::Ok);
        }
        let c = caller(who)?;
        let o = CreateOptions::parse(options_json, &c).map_err(|e| refused_code(e.code()))?;
        let chosen = vault_choice.map(parse_vault).transpose()?;
        let (account, sensitive) = {
            let cl = vault.client().await;
            if cl.passkey_excluded(&o.rp_id, &o.exclude).map_err(pk)? {
                return Err(refused("passkey_excluded"));
            }
            let account = cl
                .passkey_account(&o.rp_id, &o.user_handle)
                .map_err(pk)?
                .filter(|e| !is_record(&cl, &e.vault_id, &e.item_id));
            let sensitive = account.as_ref().is_some_and(|e| e.sensitive);
            (account, sensitive)
        };
        let Verified { uv, reauth } = self
            .verify(
                vault,
                prompts,
                verify_user || o.user_verification.required(),
                sensitive,
                &format!("save a new passkey for {}", o.rp_id),
            )
            .await?;
        let cdj = client_data_json(Ceremony::Create, &o.challenge, &c);
        let hash = client_data_hash(&cdj);
        let login_url = format!("{}/", c.origin);
        let prepared = {
            let cl = vault.client().await;
            let target = match &account {
                Some(e) => {
                    // The login it goes into: found like any item (records don't exist for a
                    // client) and never a record lookalike (review 6).
                    if locate(&cl, &e.item_id)? != e.vault_id {
                        return Err(refused("no_match"));
                    }
                    if let Some((_, ov)) = cl
                        .overviews(&e.vault_id)
                        .map_err(ce)?
                        .into_iter()
                        .find(|(i, _)| *i == e.item_id)
                    {
                        refuse_record_lookalike(&cl, &e.vault_id, &ov)?;
                    }
                    PasskeyTarget::Item(e.vault_id, e.item_id)
                }
                None => PasskeyTarget::NewLogin(chosen),
            };
            cl.passkey_create_prepare(PasskeyCreate {
                rp_id: &o.rp_id,
                user_handle: &o.user_handle,
                user_name: &o.user_name,
                display_name: Some(&o.user_display_name),
                client_data_hash: &hash,
                // CreateOptions::parse already checked that ES256 is allowed.
                algs: &[COSE_ES256],
                exclude: &o.exclude,
                target,
                uv,
                reauth,
                login_url: Some(&login_url),
                // The RP ID, not `rp.name` (review P4C-2 concern C2).
                title: None,
            })
            .map_err(pk)?
        };
        vault.ensure_live()?;
        self.passkeys.put(
            conn,
            request_id,
            Kept::Prepared(Box::new(prepared), cdj, o.cred_props),
        );
        Ok(Reply::Ok)
    }

    async fn passkey_commit(&self, vault: &Vault<T>, request_id: &str) -> Result<Reply, IpcError> {
        let conn = conn();
        let (prepared, cdj, cred_props) = match self.passkeys.take(conn, request_id) {
            None => return Err(refused("no_request")),
            Some(Kept::Committed(json)) => {
                self.passkeys
                    .put(conn, request_id, Kept::Committed(json.clone()));
                return Ok(Reply::Passkey { json });
            }
            Some(Kept::Prepared(p, cdj, cp)) => (p, cdj, cp),
        };
        vault.ensure_live()?;
        let created = {
            let mut cl = vault.client().await;
            match cl.passkey_create_commit(*prepared).await {
                Ok(created) => {
                    vault.save(&cl)?;
                    vault.changed(&cl);
                    created
                }
                Err(e) => {
                    if CODES.contains(&e.code()) {
                        return Err(pk(e));
                    }
                    return Err(vault.note_error(&cl, &e).await);
                }
            }
        };
        let credential: Value = serde_json::from_str(&passkey::registration_response_json(
            &cdj,
            &created.credential_id,
            &created.attestation_object,
            &created.authenticator_data,
            &created.public_key_spki,
            cred_props,
        ))
        .map_err(|_| internal("bad json"))?;
        let json = to_json(&json!({
            "credential": credential,
            "vault_id": created.vault_id.to_b64url(),
            "item_id": created.item_id.to_b64url(),
        }));
        tracing::info!(item = %created.item_id.to_b64url(), "passkey created");
        self.passkeys
            .put(conn, request_id, Kept::Committed(json.clone()));
        Ok(Reply::Passkey { json })
    }
}

/// The confirm window's data before a create (the WASM `passkeyCreatePreflight`).
async fn preflight<T: DaemonTransport>(
    vault: &Vault<T>,
    who: &PasskeyCaller,
    options_json: &str,
) -> Result<Reply, IpcError> {
    let c = caller(who)?;
    let o = CreateOptions::parse(options_json, &c).map_err(|e| refused_code(e.code()))?;
    let cl = vault.client().await;
    let account = cl
        .passkey_account(&o.rp_id, &o.user_handle)
        .map_err(pk)?
        .filter(|e| !is_record(&cl, &e.vault_id, &e.item_id));
    let target = match account {
        Some(e) => json!({
            "action": "add",
            "vault_id": e.vault_id.to_b64url(),
            "item_id": e.item_id.to_b64url(),
            "title": e.title,
            "sensitive": e.sensitive,
        }),
        None => {
            let vaults = match cl.passkey_vault(None).map_err(pk) {
                Ok(_) => Value::Null,
                Err(e) if passkey_code(&e) == Some("vault_choice_required") => writable_vaults(&cl),
                Err(e) => return Err(e),
            };
            json!({"action": "new", "vaults": vaults})
        }
    };
    let excluded = cl.passkey_excluded(&o.rp_id, &o.exclude).map_err(pk)?;
    Ok(reply(&json!({
        "rp_id": o.rp_id,
        "rp_name": o.rp_name,
        "user_name": o.user_name,
        "user_display_name": o.user_display_name,
        "uv_required": o.user_verification.required(),
        "excluded": excluded,
        "target": target,
    })))
}

/// What one use's verification proved.
pub(crate) struct Verified {
    /// The user was verified for this use (UV = 1).
    pub(crate) uv: bool,
    /// The master password was typed for this use: D24's re-auth.
    pub(crate) reauth: bool,
}

impl<T: DaemonTransport> DaemonBackend<T> {
    /// The user verification of one use (C2, D66): a sensitive login (D24) asks for the master
    /// password (UV = 1 and the re-auth); otherwise, when `ask`, D66's verification on Linux (the
    /// quick-unlock PIN through the TPM, else the master password; or a fingerprint, D114) or the master password
    /// elsewhere (UV = 1, no re-auth). Without either UV = 0.
    pub(crate) async fn verify(
        &self,
        vault: &Vault<T>,
        prompts: &Prompter,
        ask: bool,
        sensitive: bool,
        purpose: &str,
    ) -> Result<Verified, IpcError> {
        if sensitive {
            vault.confirm_mp(prompts, purpose).await?;
            return Ok(Verified {
                uv: true,
                reauth: true,
            });
        }
        if !ask {
            return Ok(Verified {
                uv: false,
                reauth: false,
            });
        }
        #[cfg(unix)]
        self.verify_user(vault, prompts, VerifyFor::Passkey, purpose)
            .await?;
        #[cfg(not(unix))]
        vault.confirm_mp(prompts, purpose).await?;
        Ok(Verified {
            uv: true,
            reauth: false,
        })
    }
}
