//! D72 Paste for the paired extension (paste.md §8.5): native-messaging protocol-2 requests served
//! by the daemon's paste service ([`crate::paste`]) under the D65 thin-client rules. They come
//! through the same dispatch as every paired request (`super::NmService::dispatch`: authenticated
//! connection, live pairing, cancelled on removal, the reply re-checked), and go through the same
//! request layer as every IPC client ([`PasteHook::handle`]) as a trusted caller (D65: no touch while
//! unlocked).
//!
//! | Request | Fields | Answer (`result`) |
//! |---|---|---|
//! | `paste_list` | — | `{state, live, seq, max_file_bytes, max_lifetime_s, entries: [summary]}` (`max_lifetime_s`: the server's paste lifetime cap, `null` = none, D90) |
//! | `paste_get` | `paste_id`, `reveal` | `{paste_id, text, secret}`; a Secret paste only with `reveal: true` (else `bad_request`) |
//! | `paste_send` | `text` and/or `page_url`, `target` (device id; absent/`null`/`"all"` = all), `lifetime` (`10m` `1h` `1d` `7d` `30d` `never`; absent = the device default, not chosen), `secret`, `once`, `title` | `{paste: summary, auto_secret}` |
//! | `paste_take` | `paste_id` | `summary` |
//! | `paste_pin` | `paste_id`, `pinned` | `summary` |
//! | `paste_expiry` | `paste_id`, `lifetime` | `summary` |
//! | `paste_delete` | `paste_id` | `{}` |
//! | `paste_devices` | — | `{device_id, devices: [{device_id, name, platform}]}` (api.md §18.5a: the account's non-revoked devices; `device_id` = this computer) |
//!
//! A summary is [`PasteSummary`] with snake_case values (`state`: `not_opened`, `opened`,
//! `unreadable`; `kind`: `text`, `image`, `file`). Files are sent and saved through the desktop app.
//! The extension refreshes on the `pastes_changed` event (`pvault-nm-host`). The text of
//! `paste_get` is the only content that crosses, in a wiped buffer; it is never logged.

use std::sync::Arc;

use pvault_native::ipc::{
    ClientKind, PasteDraftView, PasteEntryState, PasteKind, PasteLifetime, PasteListView,
    PasteSendContent, PasteServiceState, PasteSummary, PasteTarget, Reply, Request, SecretField,
};
use serde_json::{Value, json};

use super::{D, In, NmErr, Out, Paired, locked, secret_out};
use crate::backend::DaemonTransport;
use crate::paste_hook::PasteCaller;

/// The paste kinds (in `items::PAIRED`).
pub(crate) const KINDS: &[&str] = &[
    "paste_list",
    "paste_get",
    "paste_send",
    "paste_take",
    "paste_pin",
    "paste_expiry",
    "paste_delete",
    "paste_devices",
];

fn state_name(s: PasteServiceState) -> &'static str {
    match s {
        PasteServiceState::Off => "off",
        PasteServiceState::Starting => "starting",
        PasteServiceState::Ready => "ready",
        PasteServiceState::NeedsReset => "needs_reset",
        PasteServiceState::RollbackDetected => "rollback_detected",
        PasteServiceState::Unavailable => "unavailable",
        PasteServiceState::Unknown => "unknown",
    }
}

/// A summary as the extension sees it.
pub(crate) fn summary_json(s: &PasteSummary) -> Value {
    json!({
        "paste_id": s.id,
        "sender_device_id": s.sender_device_id,
        "sender_name": s.sender_name,
        "from_this_device": s.from_this_device,
        "target_device_id": s.target_device_id,
        "target_name": s.target_name,
        "to_this_device": s.to_this_device,
        "created_at": s.created_at,
        "expires_at": s.expires_at,
        "pinned": s.pinned,
        "one_time": s.one_time,
        "taken": s.taken,
        "state": match s.state {
            PasteEntryState::NotOpened => "not_opened",
            PasteEntryState::Opened => "opened",
            PasteEntryState::Unreadable => "unreadable",
            PasteEntryState::Unknown => "unknown",
        },
        "unreadable": s.unreadable,
        "secret": s.secret,
        "kind": s.kind.map(|k| match k {
            PasteKind::Text => "text",
            PasteKind::Image => "image",
            PasteKind::File => "file",
            PasteKind::Unknown => "unknown",
        }),
        "size": s.size,
        "title": s.title,
        "file_name": s.file_name,
        "mime": s.mime,
        "preview": s.preview,
        "preview_truncated": s.preview_truncated,
        "page_url": s.page_url,
        "link": s.link,
        "source": s.source,
    })
}

fn list_json(v: &PasteListView) -> Value {
    json!({
        "state": state_name(v.state),
        "live": v.live,
        "seq": v.seq,
        "max_file_bytes": v.max_file_bytes,
        "max_lifetime_s": v.max_lifetime_s,
        "entries": v.entries.iter().map(summary_json).collect::<Vec<_>>(),
    })
}

fn plain(id: &Value, result: Value) -> Out {
    Out::Plain(json!({ "type": "result", "id": id, "result": result }))
}

fn lifetime(m: &In) -> Result<Option<PasteLifetime>, NmErr> {
    match m.lifetime.as_deref() {
        None => Ok(None),
        Some(s) => PasteLifetime::parse(s)
            .map(Some)
            .ok_or_else(|| NmErr::new("unknown_value", "unknown lifetime")),
    }
}

fn the_id(m: &In) -> Result<String, NmErr> {
    m.need(&m.paste_id, "paste_id").map(str::to_owned)
}

/// One paste request of the paired extension.
pub(crate) async fn handle<T: DaemonTransport>(
    daemon: &Arc<D<T>>,
    conn_id: u64,
    paired: &Paired,
    m: &In,
) -> Result<Out, NmErr> {
    if daemon.vault().is_none() {
        return Err(locked());
    }
    // Targets and sender names (api.md §18.5a; orchestrator 2026-11-23, D72 P6): the server's
    // `GET /v1/paste-devices`, the same list a standalone extension gets. Metadata only.
    if m.kind == "paste_devices" {
        let vault = daemon.vault().ok_or_else(locked)?;
        let c = vault.client().await;
        let me = c.device_state().device_id.to_b64url();
        // Errors as the other paste requests report them (locked, network, server, …).
        let list = c
            .paste_devices()
            .await
            .map_err(|e| NmErr::from_ipc(&crate::backend::ipc_error(&e)))?;
        drop(c);
        let devices: Vec<Value> = list
            .into_iter()
            .map(|d| json!({ "device_id": d.device_id.to_b64url(), "name": d.name, "platform": d.platform }))
            .collect();
        return Ok(plain(&m.id, json!({ "device_id": me, "devices": devices })));
    }
    let hook = daemon
        .paste_hook()
        .ok_or_else(|| NmErr::new("unsupported", "this daemon has no Paste"))?;
    let request = match m.kind.as_str() {
        "paste_list" => Request::PasteList,
        "paste_get" => Request::PasteGet {
            paste_id: the_id(m)?,
            reveal: m.reveal,
        },
        "paste_send" => {
            let content = match &m.text {
                Some(t) => PasteSendContent::Text(SecretField::from_str_copy(&t.0)),
                None if m.page_url.is_some() => {
                    PasteSendContent::Text(SecretField::from_str_copy(""))
                }
                None => {
                    return Err(NmErr::new(
                        "bad_request",
                        "missing \"text\" or \"page_url\"",
                    ));
                }
            };
            let target = match m.target.as_deref() {
                None => None,
                Some("all") => Some(PasteTarget::All),
                Some(d) => Some(PasteTarget::Device(d.to_owned())),
            };
            Request::PasteSend {
                draft: PasteDraftView {
                    content,
                    target,
                    lifetime: lifetime(m)?,
                    secret: m.secret,
                    once: m.once,
                    pinned: false,
                    title: m.title.clone(),
                    page_url: m.page_url.clone(),
                    toast: false,
                },
            }
        }
        "paste_take" => Request::PasteTake {
            paste_id: the_id(m)?,
        },
        "paste_pin" => Request::PastePin {
            paste_id: the_id(m)?,
            pinned: m
                .pinned
                .ok_or_else(|| NmErr::new("bad_request", "missing \"pinned\""))?,
        },
        "paste_expiry" => Request::PasteSetExpiry {
            paste_id: the_id(m)?,
            lifetime: lifetime(m)?
                .ok_or_else(|| NmErr::new("bad_request", "missing \"lifetime\""))?,
        },
        "paste_delete" => Request::PasteDelete {
            paste_id: the_id(m)?,
        },
        _ => return Err(NmErr::new("unsupported", "unknown request type")),
    };
    let caller = PasteCaller {
        conn_id,
        pid: paired.pid,
        client: ClientKind::NativeMessaging,
        owner: false,
        panel: false,
        trusted: true,
        paired: true,
    };
    // Review L4: a lock while it runs cancels it, like the IPC requests.
    let reply = daemon
        .until_lock(hook.handle(caller, request))
        .await
        .map_err(|e| NmErr::from_ipc(&e))?;
    let id = &m.id;
    Ok(match reply {
        Reply::Pastes(v) => plain(id, list_json(&v)),
        Reply::PasteText {
            paste_id,
            text,
            secret,
        } => {
            paired.still()?;
            let t = text.expose_str().unwrap_or_default();
            tracing::info!(
                "nm: served paste item={paste_id} to \"{}\" ({})",
                paired.pairing.label,
                paired.short()
            );
            // Serialised straight into the wiped buffer (no unwiped copy in a JSON value).
            #[derive(serde::Serialize)]
            struct TextOut<'a> {
                paste_id: &'a str,
                text: &'a str,
                secret: bool,
            }
            secret_out(
                id,
                &TextOut {
                    paste_id: &paste_id,
                    text: t,
                    secret,
                },
                t.len(),
            )
        }
        Reply::PasteSent(s) => plain(
            id,
            json!({ "paste": summary_json(&s.paste), "auto_secret": s.auto_secret }),
        ),
        Reply::Paste(s) => plain(id, summary_json(&s)),
        Reply::Ok => plain(id, json!({})),
        _ => return Err(NmErr::new("internal", "unexpected reply")),
    })
}
