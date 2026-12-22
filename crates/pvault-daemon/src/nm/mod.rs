//! D65: the browser extension paired with this daemon (TM-R42 as amended by D65), on Linux
//! and on Windows (D103).
//!
//! **Windows** (`pvault-winsvc`): the same protocol, checks and prompts, with these differences.
//! The prompts show in the owner's vault window (there is no prompt overlay; with no window open
//! the request fails and the window opens). The approval touch is Windows' own dialog, PIN + touch.
//! The two files are in the app's data directory with a DACL for the user only (`private`).
//! `paste_*`, `rotation_*` and `passkey_*` requests answer `unsupported` (`served_on`). Card fills
//! and identity numbers ask for the master password, not the quick-unlock PIN (D66 is Linux only).
//!
//! `pvault-nm-host` relays the extension's native-messaging protocol v2 messages as
//! [`Request::NmMessage`]; this module parses them, pairs, authenticates and serves. The protocol is
//! documented in `pvault-nm-host`'s crate docs. In short:
//!
//! - **Pairing** (v2.1, commit then reveal: `pair_begin {ext_key, label, commit}`, `pair_reveal
//!   {pairing_id, ext_nonce}`, then the host's internal `pair_wait`): needs the vault unlocked. The
//!   `label` must be exactly `<browser> on <system>` from the extension's fixed set
//!   ([`pvault_native::ipc::text::pair_label`], review D65D-1), else `bad_request` (counted toward
//!   the limit); the prompt shows nothing the peer typed freely. The
//!   daemon answers `pair_begin` with its nonce and raises no prompt until the extension reveals the
//!   nonce it committed to (a bad reveal refuses with `bad_reveal`), so neither side can choose its
//!   random value after seeing the other's (review D65A-1). The extension then shows a 6-character
//!   code over both nonces; the owner types it into [`PromptKind::PairBrowser`] in the
//!   prompt overlay (else the owner's vault window), then touches a YubiKey (the D46 approval touch
//!   through [`DaemonBackend::approve`], one approval at a time daemon-wide). Three wrong codes,
//!   a deny, no touch or two minutes refuse it. Then (v2.2, review D65C-3) the daemon answers
//!   `paired` (signed, **provisional**: nothing is stored yet) and its prompt switches to
//!   [`PairStage::ShowCode`], showing **code 2** ([`crypto::pairing_code2`]), which the owner
//!   types into the extension; the extension's `pair_confirm` stores the pairing (`ok`), its
//!   `pair_abort` (a wrong code 2, or cancelled there), the owner's Cancel or two more minutes
//!   end it unstored. So a host that never raised this prompt can't complete a pairing on the
//!   extension's side. A daemon-wide limit ([`limit`]) counts every
//!   pairing that ends without `paired`, abandoned ones included: a `pair_begin` that finds 3 in
//!   the last minute starts a 5-minute cool-down, refused at once (`pair_refused`, reason
//!   `cooldown`, `details.retry_after_s`); a successful (confirmed) pairing clears it; an
//!   abandoned confirmation counts. The pairing (`{pairing_id, label, ext_key, …}`) is
//!   pinned in `$XDG_DATA_HOME/pvault/paired-browsers.json` ([`store`]) on `pair_confirm`, and
//!   `paired` carries the daemon's signature over the whole transcript (the extension checks it
//!   before asking for code 2).
//! - **Authentication** (`auth_begin`, `auth_finish`), once per IPC connection: a challenge and
//!   response both ways with the daemon key ([`crypto::DaemonKey`], pinned by the extension at
//!   pairing) and the extension key. The daemon nonce is fresh per connection and used once; a bad
//!   signature closes the connection. Only that connection is the paired client (an internal
//!   per-connection state, not a [`ClientKind`]: a self-declared kind would prove nothing).
//! - **Paired requests** (`items.rs`): matching, search and values go through the daemon's own
//!   request layer ([`crate::daemon::Backend::handle_unlocked`]: `ListItems`, `GetItem`,
//!   `RevealField`, `Otp`, `CreateItem`, `UpdateItem`, `ListVaults`, the `Passkey*` requests), the
//!   same path as every IPC client, so its filtering and D24 gate apply. The matcher and its JSON
//!   view are the core's (`pvault_core::matcher::view`), over the overviews of the items `ListItems`
//!   returns (the daemon's own D63/D64 records are never among them). Every passkey create and
//!   assertion asks for a user verification in the daemon's prompt (D66: the quick-unlock PIN
//!   checked through the TPM, else the master password; UV only then; a YubiKey touch is never
//!   UV). No YubiKey touch per value (the D65 decision); D24 sensitive items (their passkeys too)
//!   ask for the master password in the prompt overlay / vault window. Every master-password and
//!   verification prompt of a paired request names the browser and the page origin
//!   ([`crate::daemon::with_requester`]). Values only for an item that matches the stated URL by
//!   its own rules: `fill_values` allows exactly what the standalone extension's `fillValues`
//!   allows (the core matcher, the item's own rules, a sibling only with `allow_sibling` as after
//!   the popup's confirm sheet, the D49 frame rules); `copy_value`/`totp` never a sibling
//!   (`origin_mismatch`, logged).
//! - **Removal** ([`Request::RemovePairedBrowser`], owner only): the live connections lose their
//!   rights at once, get [`Event::PairingRemoved`], and are closed. Their requests in flight are
//!   cancelled (their prompts close) and every reply is re-checked against the pairing before it
//!   goes out (review D65A-2).
//!
//! - **Open the app** (`open_app`, lead's decision 6 of the extension board, 2026-11-18): the paired
//!   peer may open or focus the vault window through the tray's own launcher
//!   ([`crate::daemon::PanelHooks::open_app`], the path of the tray panel's `OpenApp`), locked or
//!   unlocked (the window is where the owner unlocks). It returns nothing but `ok`. At most one per
//!   [`OPEN_APP_INTERVAL`] per connection; another one sooner answers `busy` and launches nothing.
//!
//! - **Theme** (the account's UI theme, data-model §2.9): `status` carries `theme` (`graphite`,
//!   `signal` or `kreatura`, always present: the daemon's current theme, the vault's while unlocked, else this
//!   device's cache). `set_theme {theme}` sets it like the window's [`Request::SetTheme`] (unlocked
//!   like the other paired writes; no touch and no user verification: a display preference) and
//!   answers `{type: "set_theme", changed}` (`changed: false` when the vault already held it); an
//!   id other than those three is `unknown_value`.
//!
//! - **Item icons** (data-model §17): `set_item_icon {vault_id, item_id, page_url, png}` sets a
//!   login's website icon from the favicon of the page the extension fills or saves on, through the
//!   core ([`pvault_core::client::Client::set_item_icon_prepare`]: the host rule, the item and the
//!   PNG); `png`'s base64 length is checked before decoding. Unlocked only, never prompts, at most
//!   one write per item per minute and a small global cap per connection (the connection's
//!   [`IconRateLimiter`], checked before the PNG is decoded and counted only for a write that goes out); refusals are logged by code only.
//!   `item_icons {items}` (at most [`MAX_ICON_ITEMS`]) answers the stored icons' RGBA pixels from
//!   the vault's RAM cache ([`crate::backend::icons`]).
//!
//! - **Field corrections** (form-fill §10, D68 F2): `match` rows carry `field_corrections` (the
//!   item's corrections for the URL's host). `add_field_correction {vault_id, item_id, url, top_url,
//!   anchor, kind}` teaches one field under the core's rules ([`pvault_core::formfill::teach`]: https,
//!   the item a match for `url`, editable and not trashed/archived, a valid anchor and a known kind,
//!   at most 32 per item; at most 10 writes per minute per connection), committed through the
//!   request layer (`Vault::add_field_correction_from_page`, the core's rules as for `set_item_icon`). `remove_field_correction {vault_id, item_id,
//!   correction_id}` removes one (no-op when absent). Neither prompts, D24 items included (a
//!   correction never releases a value); refusals are codes only (`not_https`, `no_match`,
//!   `read_only_item`, `unknown_item`, `bad_anchor`, `too_many`, `rate_limited`, `locked`).
//!
//! - **Paste** (D72, paste.md §8.5, `pastes`): `paste_list`, `paste_get` (a Secret paste only with
//!   `reveal`), `paste_send` (text or `page_url`), `paste_take`, `paste_pin`, `paste_expiry`,
//!   `paste_delete`, through the daemon's paste service like every other client; files go through
//!   the desktop app. The `pastes_changed` event says when to list again.
//!
//! Every value served is logged as `nm: served <kind> item=<id> to "<label>" (<pairing short>)`;
//! values are never logged, and refusals log the page's origin only, never its path, query or
//! fragment (review D65A-3).

mod card;
pub mod crypto;
mod identity;
mod items;
pub mod limit;
mod pastes;
mod private;
mod recipe;
mod rotation;
pub mod store;
use pvault_core::matcher::view;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use pvault_core::encoding::{ItemId, VaultId, decode_b64url, encode_b64url};
use pvault_core::formfill::teach::CorrectionRateLimiter;
use pvault_core::icon::{IconRateLimiter, MAX_INPUT_BYTES};
use pvault_core::theme::Theme;
use pvault_native::ipc::server::{Handler as _, PeerInfo};
use pvault_native::ipc::{
    ClientKind, ErrorCode, Event, IpcError, LockReason, PairStage, PairedBrowserView, PromptAnswer,
    PromptAudience, PromptKind, Reply, Request, SecretField, SessionState,
};
use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};
use tokio::sync::watch;
use zeroize::Zeroizing;

use crate::backend::{DaemonBackend, DaemonTransport, Vault};
use crate::daemon::{BootClock, Clock, Daemon, as_approval, with_audience};
use crate::nm_hook::{NmFuture, NmHook};
use crypto::DaemonKey;
use limit::{Check, PairLimit};
use store::{Pairing, PairingStore};

type D<T> = Daemon<DaemonBackend<T>>;

/// How long a pairing may take, code and touch together (D65).
pub const PAIR_TIMEOUT: Duration = Duration::from_secs(120);
/// Codes the owner may type before the pairing is refused.
pub const CODE_ATTEMPTS: u8 = 3;
/// Longest label, in characters (the longest allowed label, "Chromium on ChromeOS", is 20).
pub const MAX_LABEL: usize = 64;
/// The protocol version this daemon speaks with the extension.
pub const NM_PROTOCOL: u64 = 2;
/// `open_app`: at most one launch per connection in this long (more answer `busy`).
pub const OPEN_APP_INTERVAL: Duration = Duration::from_secs(2);
/// What a paired browser can't ask on Windows, by the prefix of the request type: Paste and rotation
/// (D103), and passkeys (D66, their user verification, is Linux only; D103 doesn't name it).
const NOT_ON_WINDOWS: [&str; 3] = ["paste_", "rotation_", "passkey_"];

/// Whether the daemon serves paired requests of type `kind` on this platform.
fn served_on(windows: bool, kind: &str) -> bool {
    !(windows && NOT_ON_WINDOWS.iter().any(|p| kind.starts_with(p)))
}

/// Time the `pairing_removed` event gets before the connection closes.
const REMOVED_GRACE: Duration = Duration::from_millis(250);

/// The protocol's error: a snake_case code, a message for people (never a secret), and for
/// `pair_refused` the reason.
#[derive(Debug)]
pub(crate) struct NmErr {
    code: &'static str,
    message: String,
    reason: Option<&'static str>,
    /// `details.retry_after_s` of a `cooldown` refusal.
    retry_after_s: Option<u64>,
}

impl NmErr {
    pub(crate) fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            reason: None,
            retry_after_s: None,
        }
    }

    fn refused(reason: &'static str) -> Self {
        Self {
            code: "pair_refused",
            message: match reason {
                "denied" => "the pairing was denied",
                "wrong_code" => "the code was typed wrong three times",
                "no_touch" => "no security key was touched",
                "timeout" => "nobody answered in time",
                "locked" => "the vault is locked",
                "bad_reveal" => "the revealed nonce does not match the commitment",
                _ => "the pairing was refused",
            }
            .into(),
            reason: Some(reason),
            retry_after_s: None,
        }
    }

    /// `pair_refused`, reason `cooldown`, with the seconds left.
    fn cooldown(left_ms: u64) -> Self {
        let secs = limit::secs_up(left_ms);
        Self {
            code: "pair_refused",
            message: format!(
                "too many pairing attempts; try again in {} min",
                secs.div_ceil(60)
            ),
            reason: Some("cooldown"),
            retry_after_s: Some(secs),
        }
    }

    /// From a request-layer error.
    pub(crate) fn from_ipc(e: &IpcError) -> Self {
        let code = match e.code {
            ErrorCode::Locked => "locked",
            ErrorCode::NotFound => "unknown_item",
            ErrorCode::BadRequest => "bad_request",
            ErrorCode::Conflict => "conflict",
            ErrorCode::Cancelled => "cancelled",
            ErrorCode::Timeout => "timeout",
            ErrorCode::Busy => "busy",
            ErrorCode::Network => "network",
            ErrorCode::Server => "server",
            ErrorCode::Unauthorized => "unauthorized",
            _ => "internal",
        };
        Self::new(code, e.message.clone())
    }
}

fn locked() -> NmErr {
    NmErr::new("locked", "the vault is locked")
}

/// A string that is wiped when dropped (a password in a save or update).
pub(crate) struct Wiped(pub(crate) Zeroizing<String>);

impl<'de> Deserialize<'de> for Wiped {
    fn deserialize<De: Deserializer<'de>>(d: De) -> Result<Self, De::Error> {
        String::deserialize(d).map(|s| Self(Zeroizing::new(s)))
    }
}

/// One message from the extension: every field any request uses (unknown ones are ignored).
#[derive(Default, Deserialize)]
#[serde(default)]
pub(crate) struct In {
    #[serde(rename = "type")]
    pub(crate) kind: String,
    pub(crate) id: Value,
    pub(crate) protocol: Option<u64>,
    pub(crate) ext_key: Option<String>,
    pub(crate) label: Option<String>,
    pub(crate) pairing_id: Option<String>,
    pub(crate) ext_nonce: Option<String>,
    pub(crate) commit: Option<String>,
    pub(crate) ext_sig: Option<String>,
    pub(crate) url: Option<String>,
    pub(crate) top_url: Option<String>,
    pub(crate) frame_url: Option<String>,
    pub(crate) query: Option<String>,
    pub(crate) vault_id: Option<String>,
    pub(crate) item_id: Option<String>,
    pub(crate) allow_sibling: bool,
    pub(crate) field: Option<String>,
    pub(crate) username: Option<String>,
    pub(crate) password: Option<Wiped>,
    pub(crate) title: Option<String>,
    // Passkeys (the WASM passkey calls' parameters).
    pub(crate) options_json: Option<String>,
    pub(crate) ancestor_origins: Vec<String>,
    pub(crate) credential_id: Option<String>,
    pub(crate) request_id: Option<String>,
    // Phase 6 rotation kinds (`rotation`) and `fill_values`' `which`.
    pub(crate) day_start_ms: Option<u64>,
    pub(crate) page_hints: Option<rotation::PageHintsIn>,
    pub(crate) sub_step: Option<String>,
    pub(crate) found_by: Option<String>,
    pub(crate) locating_ms: Option<u64>,
    pub(crate) outcome: Option<String>,
    pub(crate) snooze: Option<String>,
    pub(crate) reason: Option<String>,
    pub(crate) works: Option<String>,
    pub(crate) which: Option<String>,
    /// `rotation_set_generator_policy`: present (`Some`, even `null`) or absent (`None`).
    #[serde(deserialize_with = "rotation::present")]
    pub(crate) policy: Option<Value>,
    /// `set_theme`.
    pub(crate) theme: Option<String>,
    /// `set_item_icon`: the tab's top-level page and the favicon (base64url of the PNG).
    pub(crate) page_url: Option<String>,
    pub(crate) png: Option<String>,
    /// `item_icons`.
    pub(crate) items: Vec<IconRefIn>,
    /// `add_field_correction` (form-fill §10.6): the field's anchor and the correction's kind.
    pub(crate) anchor: Option<Value>,
    #[serde(rename = "kind")]
    pub(crate) correction_kind: Option<String>,
    /// `remove_field_correction`.
    pub(crate) correction_id: Option<String>,
    /// F3 (form-fill.md §11.8): `identity_save_offer`, `save_identity`, `update_identity`'s capture.
    pub(crate) captured: Option<Value>,
    /// `update_identity` / `update_card`: the accepted change keys.
    pub(crate) accepted: Vec<String>,
    /// F5 (form-fill.md §14.4): `recipe_links`' `{record, values}` and `save_recipe`'s recipe.
    pub(crate) form: Option<Value>,
    pub(crate) recipe: Option<Value>,
    /// F4 (form-fill.md §12.8) `card_values`: the value kinds the preview showed.
    pub(crate) fields: Vec<String>,
    /// D72 paste requests (`pastes`): the paste, the reveal rule, and `paste_send`'s fields.
    pub(crate) paste_id: Option<String>,
    pub(crate) reveal: bool,
    pub(crate) text: Option<Wiped>,
    pub(crate) target: Option<String>,
    pub(crate) lifetime: Option<String>,
    pub(crate) secret: bool,
    pub(crate) once: bool,
    pub(crate) pinned: Option<bool>,
    /// `save_card`: also write the typed CVV (the owner ticked it).
    pub(crate) save_cvv: bool,
    /// `set_never_save` (D115): on the list or off it.
    pub(crate) on: Option<bool>,
    /// `copy_value` / `totp` (D116): ask in the desktop's prompt for a login that doesn't match the
    /// page, instead of refusing.
    pub(crate) approve: bool,
}

/// One item of `item_icons`.
#[derive(Deserialize)]
pub(crate) struct IconRefIn {
    vault_id: String,
    item_id: String,
}

impl In {
    pub(crate) fn need<'a>(&self, v: &'a Option<String>, name: &str) -> Result<&'a str, NmErr> {
        v.as_deref()
            .ok_or_else(|| NmErr::new("bad_request", format!("missing \"{name}\"")))
    }
}

/// An answer: plain JSON, or JSON already holding a secret (a fill value), in a wiped buffer.
pub(crate) enum Out {
    Plain(Value),
    Secret(Zeroizing<Vec<u8>>),
}

impl Out {
    fn into_field(self) -> SecretField {
        match self {
            Self::Plain(v) => {
                SecretField::from_slice(&Zeroizing::new(serde_json::to_vec(&v).unwrap_or_default()))
            }
            Self::Secret(b) => SecretField::from_slice(&b),
        }
    }
}

/// `{"type":"result", id, result}` with a secret inside, in a pre-sized buffer that never grows (the worst JSON
/// escape is 6 bytes per byte), so no unwiped copy is left behind.
pub(crate) fn secret_out<S: serde::Serialize>(id: &Value, result: &S, secret_len: usize) -> Out {
    #[derive(serde::Serialize)]
    struct Env<'a, S> {
        #[serde(rename = "type")]
        kind: &'a str,
        id: &'a Value,
        result: &'a S,
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(512 + 6 * secret_len));
    if serde_json::to_writer(
        &mut *buf,
        &Env {
            kind: "result",
            id,
            result,
        },
    )
    .is_err()
    {
        buf.clear();
    }
    Out::Secret(buf)
}

fn error_json(id: &Value, e: &NmErr) -> Value {
    let mut v = json!({ "type": "error", "id": id, "code": e.code, "message": e.message });
    if let Some(r) = e.reason {
        v["details"] = json!({ "reason": r });
        if let Some(s) = e.retry_after_s {
            v["details"]["retry_after_s"] = json!(s);
        }
    }
    v
}

/// `Locked` → `locked`, `LockedPendingMp` → `locked_pending_mp`.
pub(crate) fn snake(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 4);
    for (i, c) in name.chars().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

fn state_name(s: SessionState) -> String {
    snake(&format!("{s:?}"))
}

fn b64_exact<const N: usize>(v: Option<&str>, name: &str) -> Result<[u8; N], NmErr> {
    let s = v.ok_or_else(|| NmErr::new("bad_request", format!("missing \"{name}\"")))?;
    decode_b64url(s)
        .ok()
        .and_then(|b| <[u8; N]>::try_from(b.as_slice()).ok())
        .ok_or_else(|| NmErr::new("bad_request", format!("\"{name}\" must be {N} bytes")))
}

fn short(pairing_id: &[u8]) -> String {
    hex::encode(&pairing_id[..4])
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[derive(Clone)]
enum Auth {
    None,
    Challenged {
        pairing_id: [u8; crypto::PAIRING_ID_LEN],
        ext_nonce: [u8; crypto::NONCE_LEN],
        daemon_nonce: [u8; crypto::NONCE_LEN],
    },
    Authenticated {
        pairing_id: [u8; crypto::PAIRING_ID_LEN],
    },
    /// A bad signature or a removed pairing: nothing more on this connection.
    Burned,
}

struct Conn {
    /// Closes the connection (the read loop ends).
    stop: watch::Sender<bool>,
    /// Set the moment the connection loses its rights (burned, its pairing removed, closed): its
    /// paired requests in flight are cancelled (review D65A-2).
    cancel: watch::Sender<bool>,
    auth: Auth,
    /// When this connection's last `open_app` launched (boot clock, ms).
    last_open_app: Option<u64>,
    /// `set_item_icon`'s rate limit (one per item per minute, a small global cap).
    icons: Arc<Mutex<IconRateLimiter>>,
    /// `add_field_correction`'s rate limit (10 per minute, form-fill §10.5).
    corrections: Arc<Mutex<CorrectionRateLimiter>>,
}

/// Where a pairing stands: what the host's `pair_wait` and the extension's `pair_confirm` /
/// `pair_abort` wait for.
#[derive(Clone, Copy)]
enum PairState {
    /// Waiting for the reveal, the code or the touch.
    Waiting,
    /// Code and touch done (v2.2): `paired` (signed, provisional) goes out with this signature;
    /// the prompt shows code 2 and the daemon waits for `pair_confirm` (nothing stored yet).
    Provisional([u8; crypto::SIG_LEN]),
    /// Over: stored (`Ok`, after `pair_confirm`), or the refusal reason.
    Done(Result<(), &'static str>),
}

/// The extension's reveal: its nonce, or `Err` when it didn't open the commitment.
type Reveal = Result<[u8; crypto::NONCE_LEN], ()>;

struct PendingPair {
    pairing_id: [u8; crypto::PAIRING_ID_LEN],
    conn_id: u64,
    commit: [u8; 32],
    /// Taken by the one `pair_reveal`.
    reveal: Option<tokio::sync::oneshot::Sender<Reveal>>,
    /// Taken by the one `pair_confirm` (`true`) or `pair_abort` (`false`), v2.2.
    confirm: Option<tokio::sync::oneshot::Sender<bool>>,
    state: watch::Receiver<PairState>,
    /// Finished only once its future, and with it the attempt's record for the limit, is gone:
    /// a finished entry may stay in place and is replaced by the next `pair_begin` (D65C-1).
    task: tokio::task::AbortHandle,
}

/// What a paired request runs as.
pub(crate) struct Paired {
    pub(crate) pairing: Pairing,
    pub(crate) pairing_id: [u8; crypto::PAIRING_ID_LEN],
    pub(crate) pid: Option<i32>,
    /// The origin of the page the request is for (`url`, else `frame_url`), for prompts.
    pub(crate) origin: Option<String>,
    cancel: watch::Receiver<bool>,
    store: Arc<PairingStore>,
}

/// `scheme://host[:port]` of `url`, or `None` (review D65A-3: logs and prompts carry no path,
/// query, fragment or userinfo).
pub(crate) fn origin_of(url: &str) -> Option<String> {
    pvault_core::matcher::normalise(url, false)
        .ok()
        .map(|u| pvault_native::ipc::text::clean(&u.origin_string()))
}

fn revoked() -> NmErr {
    NmErr::new("not_authenticated", "this browser is no longer paired")
}

impl Paired {
    pub(crate) fn short(&self) -> String {
        short(&self.pairing_id)
    }

    /// Who asks, for prompts: `the browser "<label>" on <origin>`.
    pub(crate) fn who(&self) -> String {
        match &self.origin {
            Some(o) => format!("the browser \"{}\" on {o}", self.pairing.label),
            None => format!("the browser \"{}\"", self.pairing.label),
        }
    }

    /// Whether the connection is still authenticated and its pairing still stored; checked right
    /// before a value is serialised (review D65A-2).
    pub(crate) fn still(&self) -> Result<(), NmErr> {
        if *self.cancel.borrow() || self.cancel.has_changed().is_err() {
            return Err(revoked());
        }
        match self.store.get(&self.pairing_id) {
            Ok(Some(_)) => Ok(()),
            _ => Err(revoked()),
        }
    }

    /// The served-value log line (never the value).
    pub(crate) fn served(&self, kind: &str, item: &str) {
        tracing::info!(
            "nm: served {kind} item={item} to \"{}\" ({})",
            self.pairing.label,
            self.short()
        );
    }

    /// The refusal log line: the page's origin only (review D65A-3).
    pub(crate) fn refused(&self, code: &str, item: &str, url: &str) {
        let origin = origin_of(url).unwrap_or_else(|| "(not a web URL)".to_owned());
        tracing::info!(
            "nm: refused {code} item={item} origin={origin} to \"{}\" ({})",
            self.pairing.label,
            self.short()
        );
    }
}

/// The native-messaging service (one per daemon).
pub struct NmService<T: DaemonTransport> {
    daemon: Weak<D<T>>,
    dir: PathBuf,
    key: Mutex<Option<Arc<DaemonKey>>>,
    store: Arc<PairingStore>,
    conns: Mutex<HashMap<u64, Conn>>,
    pending: Mutex<Option<PendingPair>>,
    pair_timeout: Duration,
    /// Failed pairings, daemon-wide ([`limit`]).
    limit: Arc<Mutex<PairLimit>>,
    clock: Arc<dyn Clock>,
    /// [`Self::set_open_window`].
    open_window: std::sync::OnceLock<Arc<dyn Fn() + Send + Sync>>,
}

fn lock<V>(m: &Mutex<V>) -> std::sync::MutexGuard<'_, V> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Installs the service on `daemon`; its files live in `data_dir` (`$XDG_DATA_HOME/pvault`).
pub fn install<T: DaemonTransport>(daemon: &Arc<D<T>>, data_dir: &Path) -> Arc<NmService<T>> {
    install_with(daemon, data_dir, PAIR_TIMEOUT)
}

/// [`install`] with another pairing timeout (tests).
pub fn install_with<T: DaemonTransport>(
    daemon: &Arc<D<T>>,
    data_dir: &Path,
    pair_timeout: Duration,
) -> Arc<NmService<T>> {
    install_with_clock(daemon, data_dir, pair_timeout, Arc::new(BootClock))
}

/// [`install_with`] with another clock for the pairing limit (tests).
pub fn install_with_clock<T: DaemonTransport>(
    daemon: &Arc<D<T>>,
    data_dir: &Path,
    pair_timeout: Duration,
    clock: Arc<dyn Clock>,
) -> Arc<NmService<T>> {
    let svc = Arc::new(NmService {
        daemon: Arc::downgrade(daemon),
        dir: data_dir.to_owned(),
        key: Mutex::new(None),
        store: Arc::new(PairingStore::new(data_dir)),
        conns: Mutex::new(HashMap::new()),
        pending: Mutex::new(None),
        pair_timeout,
        limit: Arc::new(Mutex::new(PairLimit::default())),
        clock,
        open_window: std::sync::OnceLock::new(),
    });
    daemon.set_nm_hook(svc.clone());
    svc
}

impl<T: DaemonTransport> NmHook for NmService<T> {
    fn handle<'a>(&'a self, peer: &'a PeerInfo, request: Request) -> NmFuture<'a> {
        Box::pin(async move {
            match request {
                Request::NmMessage { message } => {
                    let out = Box::pin(self.message(peer, &message)).await;
                    drop(message);
                    Ok(Reply::NmMessage {
                        message: out.into_field(),
                    })
                }
                Request::ListPairedBrowsers => {
                    let list = self
                        .store
                        .list()
                        .map_err(|e| IpcError::new(ErrorCode::Internal, e.to_string()))?;
                    Ok(Reply::PairedBrowsers(
                        list.into_iter()
                            .map(|p| PairedBrowserView {
                                key_fingerprint: p
                                    .ext_key_bytes()
                                    .map(|k| crypto::fingerprint(&k))
                                    .unwrap_or_default(),
                                id: p.pairing_id,
                                label: p.label,
                                created_ms: p.created_at,
                                last_used_ms: p.last_used_at,
                            })
                            .collect(),
                    ))
                }
                Request::RemovePairedBrowser { id } => self.remove(&id),
                Request::PairingCooldown => Ok(Reply::PairingCooldown {
                    remaining_s: lock(&self.limit)
                        .remaining(self.clock.now_ms())
                        .map(limit::secs_up),
                }),
                _ => Err(IpcError::new(ErrorCode::BadRequest, "not a D65 request")),
            }
        })
    }

    fn disconnected(&self, conn_id: u64) {
        if let Some(c) = lock(&self.conns).remove(&conn_id) {
            c.cancel.send_replace(true);
        }
        // Review D65C-1: the entry stays until the aborted task is really gone (its `Attempt` has
        // recorded the failure by then), so the busy check in `pair_begin` covers the gap; that
        // `pair_begin` replaces a finished entry.
        if let Some(p) = lock(&self.pending)
            .as_ref()
            .filter(|p| p.conn_id == conn_id)
        {
            p.task.abort();
        }
    }

    fn connection_stop(&self, peer: &PeerInfo) -> Option<watch::Receiver<bool>> {
        if peer.client != ClientKind::NativeMessaging {
            return None;
        }
        let (stop, rx) = watch::channel(false);
        let (cancel, _) = watch::channel(false);
        lock(&self.conns).insert(
            peer.conn_id,
            Conn {
                stop,
                cancel,
                auth: Auth::None,
                last_open_app: None,
                icons: Arc::new(Mutex::new(IconRateLimiter::new())),
                corrections: Arc::new(Mutex::new(CorrectionRateLimiter::new())),
            },
        );
        Some(rx)
    }

    fn rotation_open(&self) -> usize {
        rotation::push_open(self)
    }
}

impl<T: DaemonTransport> NmService<T> {
    /// What `open_app` does on a daemon without the tray panel's hooks (Windows: `pvault-winsvc`'s
    /// own launcher), once. It may block: it runs on a blocking thread.
    pub fn set_open_window(&self, open: Arc<dyn Fn() + Send + Sync>) {
        let _ = self.open_window.set(open);
    }

    fn daemon(&self) -> Result<Arc<D<T>>, NmErr> {
        self.daemon
            .upgrade()
            .ok_or_else(|| NmErr::new("daemon_unavailable", "the daemon is stopping"))
    }

    fn key(&self) -> Result<Arc<DaemonKey>, NmErr> {
        let mut k = lock(&self.key);
        if let Some(k) = k.as_ref() {
            return Ok(k.clone());
        }
        let new = Arc::new(DaemonKey::load_or_create(&self.dir).map_err(|e| {
            tracing::error!(error = %e, "nm: daemon key");
            NmErr::new("internal", "the daemon key can't be read")
        })?);
        *k = Some(new.clone());
        Ok(new)
    }

    fn state(&self) -> Result<String, NmErr> {
        Ok(state_name(self.daemon()?.status().state))
    }

    fn remove(&self, id: &str) -> Result<Reply, IpcError> {
        let raw = decode_b64url(id)
            .ok()
            .filter(|b| b.len() == crypto::PAIRING_ID_LEN)
            .ok_or_else(|| IpcError::new(ErrorCode::NotFound, "no such paired browser"))?;
        let found = self
            .store
            .remove(id)
            .map_err(|e| IpcError::new(ErrorCode::Internal, e.to_string()))?;
        if !found {
            return Err(IpcError::new(ErrorCode::NotFound, "no such paired browser"));
        }
        tracing::info!("nm: paired browser removed ({})", short(&raw));
        self.end_sessions_of(&raw);
        if let Ok(d) = self.daemon() {
            let _ = d.events_sender().send(Event::PairedBrowsersChanged);
        }
        Ok(Reply::Ok)
    }

    /// Every connection authenticated as `pairing_id` loses its rights now, gets
    /// `pairing_removed`, and is closed a moment later.
    fn end_sessions_of(&self, pairing_id: &[u8]) {
        let events = self.daemon().ok().map(|d| d.events_sender());
        let mut conns = lock(&self.conns);
        for (conn_id, c) in conns.iter_mut() {
            let ours = match &c.auth {
                Auth::Authenticated { pairing_id: p } | Auth::Challenged { pairing_id: p, .. } => {
                    p.as_slice() == pairing_id
                }
                _ => false,
            };
            if !ours {
                continue;
            }
            c.auth = Auth::Burned;
            // Requests in flight end now (their prompts close), not when they're answered.
            c.cancel.send_replace(true);
            if let Some(ev) = &events {
                let _ = ev.send(Event::PairingRemoved {
                    audience: PromptAudience::Connection(*conn_id),
                });
            }
            let stop = c.stop.clone();
            tokio::spawn(async move {
                tokio::time::sleep(REMOVED_GRACE).await;
                let _ = stop.send(true);
            });
        }
    }

    async fn message(&self, peer: &PeerInfo, raw: &SecretField) -> Out {
        let msg: In = match serde_json::from_slice(raw.expose()) {
            Ok(m) => m,
            Err(_) => {
                return Out::Plain(error_json(
                    &Value::Null,
                    &NmErr::new(
                        "bad_request",
                        "expected a JSON object with a string \"type\"",
                    ),
                ));
            }
        };
        let id = msg.id.clone();
        if !(id.is_null() || id.is_u64() || id.is_string()) {
            return Out::Plain(error_json(
                &Value::Null,
                &NmErr::new(
                    "bad_request",
                    "\"id\" must be a non-negative integer or a string",
                ),
            ));
        }
        match self.dispatch(peer, &msg).await {
            Ok(out) => out,
            Err(e) => Out::Plain(error_json(&id, &e)),
        }
    }

    async fn dispatch(&self, peer: &PeerInfo, m: &In) -> Result<Out, NmErr> {
        if !lock(&self.conns).contains_key(&peer.conn_id) {
            return Err(NmErr::new(
                "not_authenticated",
                "this connection can't be paired",
            ));
        }
        let id = &m.id;
        match m.kind.as_str() {
            "hello" => {
                if m.protocol != Some(NM_PROTOCOL) {
                    return Err(NmErr::new(
                        "version_mismatch",
                        format!("the daemon speaks protocol {NM_PROTOCOL}"),
                    ));
                }
                let key = self.key()?;
                Ok(Out::Plain(json!({
                    "type": "welcome",
                    "id": id,
                    "protocol": NM_PROTOCOL,
                    "state": self.state()?,
                    "daemon_key": encode_b64url(key.public()),
                })))
            }
            "pair_begin" => self.pair_begin(peer, m).await,
            "pair_reveal" => self.pair_reveal(peer, m),
            "pair_wait" => self.pair_wait(peer, m).await,
            "pair_confirm" => self.pair_finish(peer, m, true).await,
            "pair_abort" => self.pair_finish(peer, m, false).await,
            "auth_begin" => self.auth_begin(peer, m),
            "auth_finish" => self.auth_finish(peer, m),
            kind if items::PAIRED.contains(&kind) => {
                let mut paired = self.paired(peer)?;
                if !served_on(cfg!(windows), kind) {
                    return Err(NmErr::new("unsupported", "not available on Windows"));
                }
                paired.origin = m
                    .url
                    .as_deref()
                    .or(m.frame_url.as_deref())
                    .and_then(origin_of);
                // A removal or a burn cancels the request where it is (review D65A-2): dropping
                // it closes its prompts. The handlers re-check right before they serialise a
                // value, and the reply is checked once more here.
                let mut cancel = paired.cancel.clone();
                let out = tokio::select! {
                    biased;
                    _ = cancel.wait_for(|c| *c) => return Err(revoked()),
                    r = self.paired_request(peer.conn_id, &paired, m) => r?,
                };
                paired.still()?;
                Ok(out)
            }
            _ => Err(NmErr::new("unsupported", "unknown request type")),
        }
    }

    // --- pairing ----------------------------------------------------------------------------------

    async fn pair_begin(&self, peer: &PeerInfo, m: &In) -> Result<Out, NmErr> {
        let daemon = self.daemon()?;
        if daemon.vault().is_none() {
            return Err(locked());
        }
        let ext_key = decode_b64url(m.need(&m.ext_key, "ext_key")?)
            .map_err(|_| NmErr::new("bad_request", "\"ext_key\" is not base64url"))?;
        let commit = b64_exact::<32>(m.commit.as_deref(), "commit")?;
        crypto::parse_public_key(&ext_key).map_err(|e| NmErr::new("bad_request", e.to_string()))?;
        // Review D65D-1: the label is shown in the owner's prompt before any code or touch, so
        // it may only be one of the 20 fixed strings (the extension's, and goon's, D98) (`<browser> on <system>`);
        // free text could carry a fake code 2 or an instruction. Checked below, after the limit.
        let label = m
            .label
            .as_deref()
            .and_then(pvault_native::ipc::text::pair_label)
            .map(str::to_owned);
        let key = self.key()?;
        let rng = || NmErr::new("internal", "rng");
        let pairing_id = crypto::random::<{ crypto::PAIRING_ID_LEN }>().ok_or_else(rng)?;
        let daemon_nonce = crypto::random::<{ crypto::NONCE_LEN }>().ok_or_else(rng)?;
        let mut pending = lock(&self.pending);
        if pending.as_ref().is_some_and(|p| !p.task.is_finished()) {
            return Err(NmErr::new(
                "busy",
                "another pairing is waiting for the owner",
            ));
        }
        // The daemon-wide limit on failed pairings (review D65A-1's residual).
        let check = lock(&self.limit).check(self.clock.now_ms());
        match check {
            Check::Allowed => {}
            Check::Started(left) | Check::Cooling(left) => {
                tracing::info!(
                    "nm: pairing asked by \"{}\" refused: cooldown ({}s left)",
                    label.as_deref().unwrap_or("(bad label)"),
                    limit::secs_up(left)
                );
                if matches!(check, Check::Started(_)) {
                    tracing::warn!(
                        "nm: {} pairings failed within a minute; pairing paused for {} min",
                        limit::MAX_FAILS,
                        limit::COOLDOWN.as_secs() / 60
                    );
                    let events = daemon.events_sender();
                    let _ = events.send(Event::PairedBrowsersChanged);
                    // The Settings screen hears when it ends, too.
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(left)).await;
                        let _ = events.send(Event::PairedBrowsersChanged);
                    });
                }
                return Err(NmErr::cooldown(left));
            }
        }
        // A label outside the set ends the attempt here and counts toward the limit like any
        // pairing that ends without `paired` (logged without the label's text).
        let Some(label) = label else {
            let n = lock(&self.limit).failed(self.clock.now_ms());
            tracing::info!(
                "nm: pairing refused: bad_request (the label is not one the extension makes; \
                 {n} failed in the last minute)"
            );
            return Err(NmErr::new(
                "bad_request",
                "\"label\" must be \"<browser> on <system>\" as the extension makes it",
            ));
        };
        let (tx, rx) = watch::channel(PairState::Waiting);
        let tx = Arc::new(tx);
        let (reveal_tx, reveal) = tokio::sync::oneshot::channel();
        let (confirm_tx, confirm) = tokio::sync::oneshot::channel();
        let flow = PairFlow {
            daemon: daemon.clone(),
            store: self.store.clone(),
            pid: peer.pid,
            label: label.clone(),
            pairing_id,
            ext_key,
            key,
            daemon_nonce,
            reveal,
            confirm,
            state: tx.clone(),
            timeout: self.pair_timeout,
        };
        let mut attempt = Attempt {
            limit: self.limit.clone(),
            clock: self.clock.clone(),
            events: daemon.events_sender(),
            label: label.clone(),
            short: short(&pairing_id),
            outcome: None,
        };
        let task = tokio::spawn(async move {
            let r = flow.run().await;
            attempt.outcome = Some(r);
            // The limit has the outcome before anyone sees it.
            drop(attempt);
            tx.send_replace(PairState::Done(r));
        });
        *pending = Some(PendingPair {
            pairing_id,
            conn_id: peer.conn_id,
            commit,
            reveal: Some(reveal_tx),
            confirm: Some(confirm_tx),
            state: rx,
            task: task.abort_handle(),
        });
        tracing::info!(
            "nm: pairing asked by \"{label}\" ({}), waiting for the extension's reveal",
            short(&pairing_id)
        );
        Ok(Out::Plain(json!({
            "type": "pair_pending",
            "id": m.id,
            "pairing_id": encode_b64url(&pairing_id),
            "daemon_nonce": encode_b64url(&daemon_nonce),
        })))
    }

    /// `pair_reveal {pairing_id, ext_nonce}` (v2.1): the nonce the extension committed to in
    /// `pair_begin`. A good reveal lets the pairing go on to the owner's prompt (`ok`); a bad one
    /// ends it (`pair_refused`, reason `bad_reveal`, here and on the pending `pair_begin`).
    fn pair_reveal(&self, peer: &PeerInfo, m: &In) -> Result<Out, NmErr> {
        let pairing_id =
            b64_exact::<{ crypto::PAIRING_ID_LEN }>(m.pairing_id.as_deref(), "pairing_id")?;
        let ext_nonce = b64_exact::<{ crypto::NONCE_LEN }>(m.ext_nonce.as_deref(), "ext_nonce")?;
        let (tx, commit) = {
            let mut pending = lock(&self.pending);
            match pending.as_mut() {
                Some(p) if p.pairing_id == pairing_id && p.conn_id == peer.conn_id => {
                    match p.reveal.take() {
                        Some(tx) => (tx, p.commit),
                        None => return Err(NmErr::new("bad_request", "already revealed")),
                    }
                }
                _ => return Err(NmErr::new("unknown_pairing", "no such pairing is waiting")),
            }
        };
        if crypto::commit_opens(&commit, &ext_nonce) {
            let _ = tx.send(Ok(ext_nonce));
            Ok(Out::Plain(json!({ "type": "ok", "id": m.id })))
        } else {
            tracing::warn!(
                "nm: pairing ({}) refused: the revealed nonce doesn't open the commitment",
                short(&pairing_id)
            );
            let _ = tx.send(Err(()));
            Err(NmErr::refused("bad_reveal"))
        }
    }

    /// The host's `pair_wait`: answers the pending `pair_begin` with `paired` (signed,
    /// provisional: v2.2 stores the pairing only on `pair_confirm`) or `pair_refused`.
    async fn pair_wait(&self, peer: &PeerInfo, m: &In) -> Result<Out, NmErr> {
        let pairing_id =
            b64_exact::<{ crypto::PAIRING_ID_LEN }>(m.pairing_id.as_deref(), "pairing_id")?;
        let rx = self.pending_state(peer, &pairing_id)?;
        match until(rx, |s| !matches!(s, PairState::Waiting)).await {
            PairState::Provisional(sig) => Ok(Out::Plain(json!({
                "type": "paired",
                "id": m.id,
                "pairing_id": encode_b64url(&pairing_id),
                "daemon_sig": encode_b64url(&sig),
            }))),
            PairState::Done(r) => {
                self.forget_pending(&pairing_id);
                Err(NmErr::refused(r.err().unwrap_or("denied")))
            }
            PairState::Waiting => Err(NmErr::refused("denied")),
        }
    }

    /// `pair_confirm {pairing_id}` (`confirm`) or `pair_abort {pairing_id}` (v2.2), after
    /// `paired`: the owner typed code 2 into the extension and it matched, or it didn't (or the
    /// owner cancelled there). Confirm stores the pairing and answers `ok`, or `pair_refused` if
    /// the pairing ended meanwhile (the owner cancelled the prompt, a timeout, a lock). Abort
    /// discards it (it counts toward the limit) and answers `ok`; before `paired` it abandons the
    /// pairing like a closed connection.
    async fn pair_finish(&self, peer: &PeerInfo, m: &In, confirm: bool) -> Result<Out, NmErr> {
        let pairing_id =
            b64_exact::<{ crypto::PAIRING_ID_LEN }>(m.pairing_id.as_deref(), "pairing_id")?;
        let rx = {
            let mut pending = lock(&self.pending);
            let Some(p) = pending
                .as_mut()
                .filter(|p| p.pairing_id == pairing_id && p.conn_id == peer.conn_id)
            else {
                return Err(NmErr::new("unknown_pairing", "no such pairing is waiting"));
            };
            let now = *p.state.borrow();
            match now {
                PairState::Provisional(_) => match p.confirm.take() {
                    Some(tx) => {
                        let _ = tx.send(confirm);
                    }
                    None => return Err(NmErr::new("bad_request", "already answered")),
                },
                PairState::Waiting if confirm => {
                    return Err(NmErr::new(
                        "bad_request",
                        "nothing to confirm before \"paired\"",
                    ));
                }
                PairState::Waiting => p.task.abort(),
                PairState::Done(_) => {}
            }
            p.state.clone()
        };
        let r = match until(rx, |s| matches!(s, PairState::Done(_))).await {
            PairState::Done(r) => r,
            // Aborted before `paired` (its task is gone without an outcome).
            _ => Err("abandoned"),
        };
        self.forget_pending(&pairing_id);
        match (confirm, r) {
            (true, Ok(())) | (false, _) => Ok(Out::Plain(json!({ "type": "ok", "id": m.id }))),
            (true, Err(reason)) => Err(NmErr::refused(reason)),
        }
    }

    /// The state of this connection's pending pairing `pairing_id`.
    fn pending_state(
        &self,
        peer: &PeerInfo,
        pairing_id: &[u8; crypto::PAIRING_ID_LEN],
    ) -> Result<watch::Receiver<PairState>, NmErr> {
        match lock(&self.pending).as_ref() {
            Some(p) if p.pairing_id == *pairing_id && p.conn_id == peer.conn_id => {
                Ok(p.state.clone())
            }
            _ => Err(NmErr::new("unknown_pairing", "no such pairing is waiting")),
        }
    }

    /// Drops the pending entry of `pairing_id` once its task is over (an unfinished one stays:
    /// it is still the daemon's one pairing, D65C-1).
    fn forget_pending(&self, pairing_id: &[u8; crypto::PAIRING_ID_LEN]) {
        let mut pending = lock(&self.pending);
        if pending
            .as_ref()
            .is_some_and(|p| p.pairing_id == *pairing_id && p.task.is_finished())
        {
            pending.take();
        }
    }

    // --- authentication ---------------------------------------------------------------------------

    fn auth_begin(&self, peer: &PeerInfo, m: &In) -> Result<Out, NmErr> {
        let pairing_id =
            b64_exact::<{ crypto::PAIRING_ID_LEN }>(m.pairing_id.as_deref(), "pairing_id")?;
        let ext_nonce = b64_exact::<{ crypto::NONCE_LEN }>(m.ext_nonce.as_deref(), "ext_nonce")?;
        match lock(&self.conns).get(&peer.conn_id).map(|c| c.auth.clone()) {
            Some(Auth::None | Auth::Challenged { .. }) => {}
            Some(Auth::Authenticated { .. }) => {
                return Err(NmErr::new("bad_request", "already authenticated"));
            }
            Some(Auth::Burned) | None => {
                return Err(NmErr::new("not_authenticated", "this connection is closed"));
            }
        }
        let pairing = self.lookup(&pairing_id)?;
        let key = self.key()?;
        let daemon_nonce = crypto::random::<{ crypto::NONCE_LEN }>()
            .ok_or_else(|| NmErr::new("internal", "rng"))?;
        let sig = key.sign(&crypto::message(
            crypto::AUTH_DAEMON_LABEL,
            &[&pairing_id, &ext_nonce, &daemon_nonce],
        ));
        let mut conns = lock(&self.conns);
        let c = conns
            .get_mut(&peer.conn_id)
            .ok_or_else(|| NmErr::new("not_authenticated", "this connection is closed"))?;
        if matches!(c.auth, Auth::Burned) {
            return Err(NmErr::new("not_authenticated", "this connection is closed"));
        }
        c.auth = Auth::Challenged {
            pairing_id,
            ext_nonce,
            daemon_nonce,
        };
        drop(conns);
        tracing::debug!(
            "nm: auth challenge for \"{}\" ({})",
            pairing.label,
            short(&pairing_id)
        );
        Ok(Out::Plain(json!({
            "type": "auth_challenge",
            "id": m.id,
            "daemon_nonce": encode_b64url(&daemon_nonce),
            "daemon_sig": encode_b64url(&sig),
        })))
    }

    fn lookup(&self, pairing_id: &[u8]) -> Result<Pairing, NmErr> {
        self.store
            .get(pairing_id)
            .map_err(|e| {
                tracing::error!(error = %e, "nm: paired browsers");
                NmErr::new("internal", "the paired browsers can't be read")
            })?
            .ok_or_else(|| NmErr::new("not_paired", "this browser is not paired (or was removed)"))
    }

    fn burn(&self, conn_id: u64) {
        if let Some(c) = lock(&self.conns).get_mut(&conn_id) {
            c.auth = Auth::Burned;
            c.cancel.send_replace(true);
            let _ = c.stop.send(true);
        }
    }

    fn auth_finish(&self, peer: &PeerInfo, m: &In) -> Result<Out, NmErr> {
        // The challenge is used up whatever happens next (single use).
        let taken = {
            let mut conns = lock(&self.conns);
            let c = conns
                .get_mut(&peer.conn_id)
                .ok_or_else(|| NmErr::new("not_authenticated", "this connection is closed"))?;
            match std::mem::replace(&mut c.auth, Auth::None) {
                Auth::Challenged {
                    pairing_id,
                    ext_nonce,
                    daemon_nonce,
                } => (pairing_id, ext_nonce, daemon_nonce),
                other => {
                    c.auth = other;
                    return Err(NmErr::new("not_authenticated", "send auth_begin first"));
                }
            }
        };
        let (pairing_id, ext_nonce, daemon_nonce) = taken;
        let pairing = self.lookup(&pairing_id)?;
        let sig = m
            .ext_sig
            .as_deref()
            .and_then(|s| decode_b64url(s).ok())
            .unwrap_or_default();
        let ok = pairing
            .ext_key_bytes()
            .and_then(|k| crypto::parse_public_key(&k).ok())
            .is_some_and(|k| {
                crypto::verify(
                    &k,
                    &crypto::message(
                        crypto::AUTH_EXT_LABEL,
                        &[&pairing_id, &ext_nonce, &daemon_nonce],
                    ),
                    &sig,
                )
                .is_ok()
            });
        if !ok {
            tracing::warn!(
                "nm: bad authentication signature for \"{}\" ({}); connection closed",
                pairing.label,
                short(&pairing_id)
            );
            self.burn(peer.conn_id);
            return Err(NmErr::new("auth_failed", "the signature is not valid"));
        }
        {
            let mut conns = lock(&self.conns);
            let c = conns
                .get_mut(&peer.conn_id)
                .ok_or_else(|| NmErr::new("not_authenticated", "this connection is closed"))?;
            if matches!(c.auth, Auth::Burned) {
                return Err(NmErr::new("not_authenticated", "this connection is closed"));
            }
            c.auth = Auth::Authenticated { pairing_id };
        }
        if let Err(e) = self.store.touch(&pairing_id, now_ms()) {
            tracing::warn!(error = %e, "nm: last use not recorded");
        }
        tracing::info!(
            "nm: \"{}\" ({}) authenticated",
            pairing.label,
            short(&pairing_id)
        );
        if let Ok(d) = self.daemon() {
            let _ = d.events_sender().send(Event::PairedBrowsersChanged);
        }
        Ok(Out::Plain(json!({
            "type": "authenticated",
            "id": m.id,
            "state": self.state()?,
        })))
    }

    /// The paired client this connection is, if it authenticated and its pairing still exists.
    fn paired(&self, peer: &PeerInfo) -> Result<Paired, NmErr> {
        let found = lock(&self.conns)
            .get(&peer.conn_id)
            .map(|c| (c.auth.clone(), c.cancel.subscribe()));
        let Some((Auth::Authenticated { pairing_id }, cancel)) = found else {
            return Err(NmErr::new(
                "not_authenticated",
                "authenticate first (auth_begin, auth_finish)",
            ));
        };
        match self.lookup(&pairing_id) {
            Ok(pairing) => Ok(Paired {
                pairing,
                pairing_id,
                pid: peer.pid,
                origin: None,
                cancel,
                store: self.store.clone(),
            }),
            Err(e) if e.code == "not_paired" => {
                // Removed by editing the file: same as a removal.
                self.end_sessions_of(&pairing_id);
                Err(NmErr::new(
                    "not_authenticated",
                    "this browser is no longer paired",
                ))
            }
            Err(e) => Err(e),
        }
    }

    async fn paired_request(&self, conn_id: u64, paired: &Paired, m: &In) -> Result<Out, NmErr> {
        let daemon = self.daemon()?;
        match m.kind.as_str() {
            "status" => Ok(Out::Plain(json!({
                "type": "status",
                "id": m.id,
                "state": self.state()?,
                "theme": daemon.theme().as_str(),
            }))),
            "set_theme" => {
                let vault = daemon.vault().ok_or_else(locked)?;
                let theme = Theme::from_known(m.need(&m.theme, "theme")?).ok_or_else(|| {
                    NmErr::new(
                        "unknown_value",
                        "unknown theme (graphite, signal or kreatura)",
                    )
                })?;
                let before = vault.client().await.theme_value().ok().flatten();
                let changed = before.as_deref() != Some(theme.as_str());
                if changed {
                    tracing::info!(
                        theme = theme.as_str(),
                        "nm: theme set by \"{}\" ({})",
                        paired.pairing.label,
                        paired.short()
                    );
                    daemon
                        .set_theme(&vault, theme)
                        .await
                        .map_err(|e| match e.code {
                            ErrorCode::Locked | ErrorCode::Timeout => locked(),
                            _ => NmErr::from_ipc(&e),
                        })?;
                }
                Ok(Out::Plain(
                    json!({ "type": "set_theme", "id": m.id, "changed": changed }),
                ))
            }
            "lock" => {
                tracing::info!(
                    "nm: lock asked by \"{}\" ({})",
                    paired.pairing.label,
                    paired.short()
                );
                daemon.lock(LockReason::User);
                Ok(Out::Plain(json!({ "type": "ok", "id": m.id })))
            }
            "unlock_request" => {
                if daemon.vault().is_none() {
                    let events = daemon.events_sender();
                    let reason = format!("Browser: {}", paired.pairing.label);
                    daemon.unlock_needed(
                        crate::unlock_prompt::UnlockAsk {
                            requester: paired.pairing.label.clone(),
                            wants: "to fill in passwords in the browser".into(),
                            unverified: None,
                        },
                        // No prompt window: the vault windows show their unlock screen instead.
                        Box::new(move || {
                            let _ = events.send(Event::UnlockRequested { reason });
                        }),
                    );
                }
                Ok(Out::Plain(json!({ "type": "ok", "id": m.id })))
            }
            "open_app" => {
                self.open_app(conn_id, paired, &daemon)?;
                Ok(Out::Plain(json!({ "type": "ok", "id": m.id })))
            }
            kind if pastes::KINDS.contains(&kind) => {
                pastes::handle(&daemon, conn_id, paired, m).await
            }
            "set_item_icon" => self.set_item_icon(conn_id, paired, &daemon, m).await,
            "item_icons" => item_icons(&daemon, m).await,
            "save_card" | "update_card" => {
                let limiter = lock(&self.conns)
                    .get(&conn_id)
                    .map(|c| c.corrections.clone())
                    .ok_or_else(revoked)?;
                if daemon.vault().is_none() {
                    return Err(locked());
                }
                let save = m.kind == "save_card";
                let r = daemon
                    .with_vault("browser", Duration::ZERO, |vault: Arc<Vault<T>>| {
                        let d = daemon.clone();
                        async move {
                            Ok(if save {
                                Box::pin(card::save_card(&d, &vault, paired, m, &limiter)).await
                            } else {
                                Box::pin(card::update_card(&d, &vault, paired, m, &limiter)).await
                            })
                        }
                    })
                    .await;
                match r {
                    Ok(r) => r,
                    Err(e) if e.code == ErrorCode::Timeout || e.code == ErrorCode::Locked => {
                        Err(locked())
                    }
                    Err(e) => Err(NmErr::from_ipc(&e)),
                }
            }
            "save_recipe" => {
                let limiter = lock(&self.conns)
                    .get(&conn_id)
                    .map(|c| c.corrections.clone())
                    .ok_or_else(revoked)?;
                if daemon.vault().is_none() {
                    return Err(locked());
                }
                let r = daemon
                    .with_vault("browser", Duration::ZERO, |vault: Arc<Vault<T>>| {
                        let d = daemon.clone();
                        async move {
                            Ok(
                                Box::pin(recipe::save_recipe(&d, &vault, paired, m, &limiter))
                                    .await,
                            )
                        }
                    })
                    .await;
                match r {
                    Ok(r) => r,
                    Err(e) if e.code == ErrorCode::Timeout || e.code == ErrorCode::Locked => {
                        Err(locked())
                    }
                    Err(e) => Err(NmErr::from_ipc(&e)),
                }
            }
            "save_identity" | "update_identity" => {
                let limiter = lock(&self.conns)
                    .get(&conn_id)
                    .map(|c| c.corrections.clone())
                    .ok_or_else(revoked)?;
                if daemon.vault().is_none() {
                    return Err(locked());
                }
                let save = m.kind == "save_identity";
                let r = daemon
                    .with_vault("browser", Duration::ZERO, |vault: Arc<Vault<T>>| {
                        let d = daemon.clone();
                        async move {
                            Ok(if save {
                                Box::pin(identity::save_identity(&d, &vault, paired, m, &limiter))
                                    .await
                            } else {
                                Box::pin(identity::update_identity(&d, &vault, paired, m, &limiter))
                                    .await
                            })
                        }
                    })
                    .await;
                match r {
                    Ok(r) => r,
                    Err(e) if e.code == ErrorCode::Timeout || e.code == ErrorCode::Locked => {
                        Err(locked())
                    }
                    Err(e) => Err(NmErr::from_ipc(&e)),
                }
            }
            "add_field_correction" => {
                let limiter = lock(&self.conns)
                    .get(&conn_id)
                    .map(|c| c.corrections.clone())
                    .ok_or_else(revoked)?;
                if daemon.vault().is_none() {
                    return Err(locked());
                }
                let r = daemon
                    .with_vault("browser", Duration::ZERO, |vault: Arc<Vault<T>>| {
                        let d = daemon.clone();
                        async move {
                            Ok(Box::pin(items::add_field_correction(
                                &d, &vault, paired, m, &limiter,
                            ))
                            .await)
                        }
                    })
                    .await;
                match r {
                    Ok(r) => r,
                    Err(e) if e.code == ErrorCode::Timeout || e.code == ErrorCode::Locked => {
                        Err(locked())
                    }
                    Err(e) => Err(NmErr::from_ipc(&e)),
                }
            }
            _ => {
                if daemon.vault().is_none() {
                    return Err(locked());
                }
                let r = daemon
                    .with_vault("browser", Duration::ZERO, |vault: Arc<Vault<T>>| {
                        let d = daemon.clone();
                        async move { Ok(Box::pin(items::handle(&d, &vault, paired, m)).await) }
                    })
                    .await;
                match r {
                    Ok(r) => r,
                    Err(e) if e.code == ErrorCode::Timeout || e.code == ErrorCode::Locked => {
                        Err(locked())
                    }
                    Err(e) => Err(NmErr::from_ipc(&e)),
                }
            }
        }
    }
}

/// Longest base64url `png` of `set_item_icon`: [`MAX_INPUT_BYTES`] encoded (padding allowed).
pub const MAX_ICON_B64: usize = MAX_INPUT_BYTES.div_ceil(3) * 4;
/// Most items one `item_icons` asks for: 40, so that a full answer of 64×64 icons (base64url,
/// about 21.9 KB each) stays under Chrome's 1 MiB host → extension message limit. (50 while icons
/// were 32×32.)
pub const MAX_ICON_ITEMS: usize = 40;

/// A refused icon request: the code as the error code (`icon_*`, `unknown_item`, …).
fn icon_refused(code: &'static str) -> NmErr {
    match code {
        "locked" => locked(),
        "unknown_item" => NmErr::new("unknown_item", "no such item"),
        "icon_rate_limited" => NmErr::new(code, "too many icon writes; try later"),
        _ => NmErr::new(code, "the icon was not set"),
    }
}

/// `item_icons {items: [{vault_id, item_id}]}` (at most [`MAX_ICON_ITEMS`]): the stored website
/// icons' pixels of the items that have a valid one, from the daemon's RAM cache, each at its
/// stored size: `{vault_id, item_id, width, height, rgba}`, `rgba` = base64url of `width × height`
/// RGBA (64×64, or 32×32 for a legacy icon). Metadata for lists, like `search`; never prompts.
async fn item_icons<T: DaemonTransport>(daemon: &Arc<D<T>>, m: &In) -> Result<Out, NmErr> {
    if m.items.len() > MAX_ICON_ITEMS {
        return Err(NmErr::new(
            "bad_request",
            format!("at most {MAX_ICON_ITEMS} items per request"),
        ));
    }
    if daemon.vault().is_none() {
        return Err(locked());
    }
    let refs: Vec<pvault_native::ipc::ItemRef> = m
        .items
        .iter()
        .map(|r| pvault_native::ipc::ItemRef {
            vault: r.vault_id.clone(),
            id: r.item_id.clone(),
        })
        .collect();
    let r = daemon
        .with_vault(
            "browser",
            Duration::ZERO,
            |vault: Arc<Vault<T>>| async move { vault.item_icons(&refs, false).await },
        )
        .await;
    let icons = match r {
        Ok(v) => v,
        Err(e) if e.code == ErrorCode::Timeout || e.code == ErrorCode::Locked => {
            return Err(locked());
        }
        Err(e) => return Err(NmErr::from_ipc(&e)),
    };
    Ok(Out::Plain(icons_result(&m.id, icons)))
}

/// The `item_icons` answer.
fn icons_result(id: &Value, icons: Vec<pvault_native::ipc::ItemIconView>) -> Value {
    let icons: Vec<Value> = icons
        .into_iter()
        .map(|i| {
            json!({
                "vault_id": i.vault,
                "item_id": i.id,
                "width": i.width,
                "height": i.height,
                "rgba": encode_b64url(i.rgba.as_bytes()),
            })
        })
        .collect();
    json!({
        "type": "result",
        "id": id,
        "result": { "icons": icons },
    })
}

impl<T: DaemonTransport> NmService<T> {
    /// `set_item_icon {vault_id, item_id, page_url, png}`: the favicon of the page the extension
    /// fills or saves on, for that item (the core's host rule, item and PNG checks). Ignored
    /// (`locked`) while locked, never prompts, one per item per minute and a small global cap per
    /// connection; refusals are logged by code only (never a host or URL).
    async fn set_item_icon(
        &self,
        conn_id: u64,
        paired: &Paired,
        daemon: &Arc<D<T>>,
        m: &In,
    ) -> Result<Out, NmErr> {
        let r = self.set_item_icon_inner(conn_id, daemon, m).await;
        match &r {
            Ok(crate::backend::IconSet::Written) => tracing::info!(
                "nm: icon set item={} by \"{}\" ({})",
                m.item_id.as_deref().unwrap_or_default(),
                paired.pairing.label,
                paired.short()
            ),
            // Nothing written: the reason code only (never a host or URL).
            Ok(s) => tracing::info!(
                "nm: set_item_icon wrote nothing {} (\"{}\", {})",
                s.skip_code().unwrap_or("unchanged"),
                paired.pairing.label,
                paired.short()
            ),
            Err(e) => tracing::info!(
                "nm: set_item_icon refused {} (\"{}\", {})",
                e.code,
                paired.pairing.label,
                paired.short()
            ),
        }
        let written = r? == crate::backend::IconSet::Written;
        Ok(Out::Plain(json!({
            "type": "result",
            "id": m.id,
            "result": { "written": written },
        })))
    }

    async fn set_item_icon_inner(
        &self,
        conn_id: u64,
        daemon: &Arc<D<T>>,
        m: &In,
    ) -> Result<crate::backend::IconSet, NmErr> {
        if daemon.vault().is_none() {
            return Err(locked());
        }
        // The size bound before any decoding.
        let png = m.need(&m.png, "png")?;
        if png.len() > MAX_ICON_B64 {
            return Err(icon_refused("icon_too_large"));
        }
        let vault_id = VaultId::from_b64url(m.need(&m.vault_id, "vault_id")?)
            .map_err(|_| NmErr::new("bad_request", "bad vault_id"))?;
        let item_id = ItemId::from_b64url(m.need(&m.item_id, "item_id")?)
            .map_err(|_| NmErr::new("bad_request", "bad item_id"))?;
        let page_url = m.need(&m.page_url, "page_url")?.to_owned();
        let png = Zeroizing::new(
            decode_b64url(png.trim_end_matches('='))
                .map_err(|_| NmErr::new("bad_request", "\"png\" is not base64url"))?,
        );
        if png.len() > MAX_INPUT_BYTES {
            return Err(icon_refused("icon_too_large"));
        }
        let limiter = lock(&self.conns)
            .get(&conn_id)
            .map(|c| c.icons.clone())
            .ok_or_else(revoked)?;
        let now = u64::try_from(now_ms()).unwrap_or(0);
        let r = daemon
            .with_vault(
                "browser",
                Duration::ZERO,
                |vault: Arc<Vault<T>>| async move {
                    Ok(vault
                        .set_item_icon_from_page(&vault_id, item_id, &page_url, &png, now, &limiter)
                        .await)
                },
            )
            .await;
        match r {
            Ok(Ok(w)) => Ok(w),
            Ok(Err(crate::backend::IconFail::Code(c))) => Err(icon_refused(c)),
            Ok(Err(crate::backend::IconFail::Ipc(e))) => Err(NmErr::from_ipc(&e)),
            Err(e) if e.code == ErrorCode::Timeout || e.code == ErrorCode::Locked => Err(locked()),
            Err(e) => Err(NmErr::from_ipc(&e)),
        }
    }

    /// `open_app`: opens or focuses the vault window through the tray's launcher (the tray panel's
    /// `OpenApp` path; Windows: [`Self::set_open_window`]), at most once per [`OPEN_APP_INTERVAL`] per connection (else `busy`).
    fn open_app(&self, conn_id: u64, paired: &Paired, daemon: &D<T>) -> Result<(), NmErr> {
        let open: Arc<dyn Fn() + Send + Sync> = match self.open_window.get() {
            Some(f) => f.clone(),
            None => {
                let hooks = daemon.hooks().map_err(|_| {
                    NmErr::new("unsupported", "this daemon can't open the vault window")
                })?;
                Arc::new(move || hooks.open_app())
            }
        };
        let now = self.clock.now_ms();
        {
            let mut conns = lock(&self.conns);
            let conn = conns.get_mut(&conn_id).ok_or_else(revoked)?;
            let interval = u64::try_from(OPEN_APP_INTERVAL.as_millis()).unwrap_or(u64::MAX);
            if conn
                .last_open_app
                .is_some_and(|t| now.saturating_sub(t) < interval)
            {
                return Err(NmErr::new("busy", "the vault window was just opened"));
            }
            conn.last_open_app = Some(now);
        }
        tracing::info!(
            "nm: open_app from \"{}\" ({})",
            paired.pairing.label,
            paired.short()
        );
        // The launcher blocks (Hyprland focus, a spawn): off the runtime, not awaited, like the
        // tray panel's `OpenApp`.
        drop(tokio::task::spawn_blocking(move || open()));
        Ok(())
    }
}

/// The first state of `rx` (from now on) that `f` accepts; the last one if the pairing's task
/// ended without one.
async fn until(mut rx: watch::Receiver<PairState>, f: impl Fn(&PairState) -> bool) -> PairState {
    loop {
        let s = *rx.borrow_and_update();
        if f(&s) {
            return s;
        }
        if rx.changed().await.is_err() {
            return *rx.borrow();
        }
    }
}

/// One pairing attempt's outcome for the limit, recorded when it ends: also when its task is
/// aborted (the asking connection closed) or panics, which counts as `abandoned`. Logs the
/// refusal: reason, label and the pairing id's short form, never a code or nonce.
struct Attempt {
    limit: Arc<Mutex<PairLimit>>,
    clock: Arc<dyn Clock>,
    events: tokio::sync::broadcast::Sender<Event>,
    label: String,
    short: String,
    outcome: Option<Result<(), &'static str>>,
}

impl Drop for Attempt {
    fn drop(&mut self) {
        let reason = match self.outcome {
            Some(Ok(())) => {
                if lock(&self.limit).succeeded() {
                    let _ = self.events.send(Event::PairedBrowsersChanged);
                }
                return;
            }
            Some(Err(reason)) => reason,
            None => "abandoned",
        };
        let n = lock(&self.limit).failed(self.clock.now_ms());
        tracing::info!(
            "nm: pairing \"{}\" ({}) refused: {reason} ({n} failed in the last minute)",
            self.label,
            self.short
        );
    }
}

/// One pairing, code then touch, then code 2 (v2.2) until the extension confirms (runs as its own
/// task; the host's `pair_wait` collects `paired`, the extension's `pair_confirm` the end).
struct PairFlow<T: DaemonTransport> {
    daemon: Arc<D<T>>,
    store: Arc<PairingStore>,
    pid: Option<i32>,
    label: String,
    pairing_id: [u8; crypto::PAIRING_ID_LEN],
    ext_key: Vec<u8>,
    key: Arc<DaemonKey>,
    daemon_nonce: [u8; crypto::NONCE_LEN],
    reveal: tokio::sync::oneshot::Receiver<Reveal>,
    /// `pair_confirm` (`true`) or `pair_abort` (`false`).
    confirm: tokio::sync::oneshot::Receiver<bool>,
    state: Arc<watch::Sender<PairState>>,
    /// For code and touch together, and again for the confirmation after `paired`.
    timeout: Duration,
}

impl<T: DaemonTransport> PairFlow<T> {
    fn kind(&self, stage: PairStage, error: Option<String>, attempts_left: u8) -> PromptKind {
        PromptKind::PairBrowser {
            label: self.label.clone(),
            pairing_short: short(&self.pairing_id),
            stage,
            error,
            attempts_left,
            code: None,
        }
    }

    async fn run(mut self) -> Result<(), &'static str> {
        let vault = self.daemon.vault().ok_or("locked")?;
        let r = tokio::time::timeout(self.timeout, Box::pin(self.steps(&vault))).await;
        let (sig, ext_nonce) = self.settle(&vault, r)?;
        // v2.2: `paired` is provisional; the pairing is stored only when the extension confirms
        // code 2, within its own two minutes.
        let r = tokio::time::timeout(
            self.timeout,
            Box::pin(self.confirmation(&vault, sig, ext_nonce)),
        )
        .await;
        self.settle(&vault, r)?;
        tracing::info!(
            "nm: paired \"{}\" ({})",
            self.label,
            short(&self.pairing_id)
        );
        let _ = self
            .daemon
            .events_sender()
            .send(Event::PairedBrowsersChanged);
        Ok(())
    }

    /// A step's result: its own, `timeout` when it ran out of time, `locked` when the vault
    /// locked (or changed) meanwhile.
    fn settle<R>(
        &self,
        vault: &Arc<Vault<T>>,
        r: Result<Result<R, &'static str>, tokio::time::error::Elapsed>,
    ) -> Result<R, &'static str> {
        let still = self.daemon.vault().is_some_and(|v| Arc::ptr_eq(&v, vault));
        match r {
            Err(_) => Err("timeout"),
            Ok(Err(_)) if !still => Err("locked"),
            Ok(r) => r,
        }
    }

    /// Code and touch: the signature for `paired` and the extension's nonce.
    async fn steps(
        &mut self,
        vault: &Arc<Vault<T>>,
    ) -> Result<([u8; crypto::SIG_LEN], [u8; crypto::NONCE_LEN]), &'static str> {
        let deadline = tokio::time::Instant::now() + self.timeout;
        // 0. No prompt before the extension reveals the nonce it committed to (v2.1).
        let ext_nonce = match (&mut self.reveal).await {
            Ok(Ok(n)) => n,
            Ok(Err(())) => return Err("bad_reveal"),
            Err(_) => return Err("denied"),
        };
        let code = Zeroizing::new(crypto::pairing_code(
            &self.ext_key,
            self.key.public(),
            &self.pairing_id,
            &self.daemon_nonce,
            &ext_nonce,
        ));
        let prompts = self.daemon.prompter();
        // 1. The owner types the code the extension shows.
        let mut error = None;
        let mut left = CODE_ATTEMPTS;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let kind = self.kind(PairStage::EnterCode, error.take(), left);
            let answer = as_approval(
                self.pid,
                with_audience(PromptAudience::Desktop, prompts.ask(kind, remaining)),
            )
            .await;
            match answer {
                Ok(PromptAnswer::Secret(typed)) => {
                    // A character outside ASCII letters, digits, spaces and hyphens: no match.
                    let typed = Zeroizing::new(
                        crypto::normalise_code(typed.expose_str().unwrap_or_default())
                            .unwrap_or_default(),
                    );
                    if crypto::code_eq(&typed, &code) {
                        break;
                    }
                    left -= 1;
                    if left == 0 {
                        return Err("wrong_code");
                    }
                    error = Some("That code doesn't match the one the browser shows.".to_owned());
                }
                Ok(_) => return Err("denied"),
                Err(e) if e.code == ErrorCode::Timeout => return Err("timeout"),
                Err(_) => return Err("denied"),
            }
        }
        // 2. A YubiKey touch approves (D46), one approval at a time daemon-wide.
        {
            let _turn = crate::bridge::approval_gate().enter().await;
            if !self.daemon.vault().is_some_and(|v| Arc::ptr_eq(&v, vault)) {
                return Err("locked");
            }
            let kind = self.kind(PairStage::Touch, None, left);
            let r = as_approval(
                self.pid,
                with_audience(
                    PromptAudience::Desktop,
                    Box::pin(self.daemon.backend().approve(vault, prompts, kind)),
                ),
            )
            .await;
            match r {
                Ok(()) => {}
                Err(e) if e.code == ErrorCode::Locked => return Err("locked"),
                Err(e) if e.code == ErrorCode::Cancelled => return Err("denied"),
                Err(e) => {
                    tracing::info!(error = %e, "nm: pairing touch failed");
                    return Err("no_touch");
                }
            }
        }
        if !self.daemon.vault().is_some_and(|v| Arc::ptr_eq(&v, vault)) {
            return Err("locked");
        }
        // `paired` carries the daemon's signature over the transcript (v2.1); the extension checks
        // it with the key it got in `welcome` before going on.
        let sig = self.key.sign(&crypto::paired_message(
            &self.ext_key,
            self.key.public(),
            &self.pairing_id,
            &self.daemon_nonce,
            &ext_nonce,
        ));
        Ok((sig, ext_nonce))
    }

    /// v2.2: `paired` goes out, the prompt shows code 2, and the extension's `pair_confirm`
    /// stores the pairing. `pair_abort` (a wrong code 2 or the owner's cancel in the browser),
    /// the owner's Cancel here, or the time running out end it unstored (each counts toward the
    /// limit).
    async fn confirmation(
        &mut self,
        vault: &Arc<Vault<T>>,
        sig: [u8; crypto::SIG_LEN],
        ext_nonce: [u8; crypto::NONCE_LEN],
    ) -> Result<(), &'static str> {
        let code2 = Zeroizing::new(crypto::pairing_code2(
            &self.ext_key,
            self.key.public(),
            &self.pairing_id,
            &self.daemon_nonce,
            &ext_nonce,
        ));
        self.state.send_replace(PairState::Provisional(sig));
        tracing::info!(
            "nm: pairing \"{}\" ({}) approved; waiting for the browser to confirm the second code",
            self.label,
            short(&self.pairing_id)
        );
        let prompts = self.daemon.prompter();
        let kind = PromptKind::PairBrowser {
            label: self.label.clone(),
            pairing_short: short(&self.pairing_id),
            stage: PairStage::ShowCode,
            error: None,
            attempts_left: 0,
            code: Some(code2.to_string()),
        };
        // Dropping the prompt's future closes it (confirm, abort).
        let ask = as_approval(
            self.pid,
            with_audience(PromptAudience::Desktop, prompts.ask(kind, self.timeout)),
        );
        tokio::select! {
            c = &mut self.confirm => match c {
                Ok(true) => {}
                Ok(false) => {
                    tracing::info!(
                        "nm: pairing \"{}\" ({}) cancelled in the browser",
                        self.label,
                        short(&self.pairing_id)
                    );
                    return Err("cancelled_in_browser");
                }
                Err(_) => return Err("abandoned"),
            },
            a = ask => return match a {
                Err(e) if e.code == ErrorCode::Timeout => Err("timeout"),
                _ => Err("denied"),
            },
        }
        if !self.daemon.vault().is_some_and(|v| Arc::ptr_eq(&v, vault)) {
            return Err("locked");
        }
        let now = now_ms();
        self.store
            .add(Pairing {
                pairing_id: encode_b64url(&self.pairing_id),
                label: self.label.clone(),
                ext_key: encode_b64url(&self.ext_key),
                created_at: now,
                last_used_at: None,
            })
            .map_err(|e| {
                tracing::error!(error = %e, "nm: pairing not stored");
                "denied"
            })?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{items, origin_of, served_on};

    /// D103: Windows serves every paired request but Paste, rotation and passkeys; Linux all.
    #[test]
    fn served_per_platform() {
        let refused: Vec<&str> = items::PAIRED
            .iter()
            .copied()
            .filter(|k| !served_on(true, k))
            .collect();
        for k in super::pastes::KINDS {
            assert!(refused.contains(k), "{k}");
        }
        assert_eq!(
            refused
                .iter()
                .filter(|k| k.starts_with("rotation_"))
                .count(),
            super::rotation::KINDS.len()
        );
        assert_eq!(
            refused.iter().filter(|k| k.starts_with("passkey_")).count(),
            6
        );
        assert_eq!(
            refused.len(),
            super::pastes::KINDS.len() + super::rotation::KINDS.len() + 6
        );
        assert!(items::PAIRED.iter().all(|k| served_on(false, k)));
    }

    /// A full `item_icons` answer of 64×64 icons stays under the browser's 1 MiB host → extension
    /// limit, and the largest `set_item_icon` fits the host's inbound limit.
    #[test]
    fn icon_messages_fit_the_browser_limits() {
        use pvault_core::icon::{ICON_SIZE, RGBA_LEN};
        use pvault_nm_host::frame::{MAX_IN, MAX_OUT};
        let icons = (0..super::MAX_ICON_ITEMS)
            .map(|_| {
                pvault_native::ipc::ItemIconView::new(
                    "v".repeat(22),
                    "i".repeat(22),
                    "k".repeat(64),
                    ICON_SIZE,
                    ICON_SIZE,
                    vec![0xab; RGBA_LEN],
                )
                .unwrap()
            })
            .collect();
        let v = super::icons_result(&serde_json::json!(4_000_000_000u64), icons);
        let n = serde_json::to_vec(&v).unwrap().len();
        assert!(n < MAX_OUT - 64 * 1024, "{n}");
        assert_eq!(v["result"]["icons"][0]["width"], 64);
        // The largest PNG, base64url, plus a long page URL and the other fields.
        const { assert!(super::MAX_ICON_B64 + 16 * 1024 < MAX_IN) };
    }

    /// Review D65A-3: logs and prompts carry the origin only.
    #[test]
    fn origin_only() {
        assert_eq!(
            origin_of("https://user:pw@Bank.test:8443/reset?token=t#frag").as_deref(),
            Some("https://bank.test:8443")
        );
        assert_eq!(
            origin_of("https://bank.test/login?code=x").as_deref(),
            Some("https://bank.test")
        );
        assert_eq!(origin_of("not a url"), None);
    }
}
