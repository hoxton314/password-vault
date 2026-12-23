//! One-time codes (Phase AP-1, D111; api §22, data-model §21.4, threat-model §21): the all-codes
//! list, adding a code, and the `otpauth-migration://` import.
//!
//! - **The list** (audit C7): every login with a code in every vault, not archived, not trashed,
//!   sorted by title (the daemon's `OtpList` order). Search over title, issuer and account label.
//!   TOTP rows show the current code with its countdown; the list is asked again when a code
//!   expires. **Codes, never seeds** (AP-D1, TM-R61): nothing here ever shows or exports a stored
//!   seed.
//! - **Copy** (TM-R62, audit C5): a copied TOTP code is cleared at its period's end or after the
//!   lock policy's time (30 s), whichever comes first, if the clipboard still holds it.
//! - **D24 sensitive logins** come without a code: "Show code" asks the daemon (`Otp`), which asks
//!   for the re-auth first; the shown code isn't refreshed by itself.
//! - **HOTP** (audit C6): "Next code" steps the counter (`OtpHotpNext`); the code shown is the
//!   daemon's reply, i.e. for a counter that was committed. Never a code computed here.
//! - **Add a code**: paste an `otpauth://` link, or read a QR from an image file or the clipboard's
//!   image, on the owner's click only (AP-D7, TM-R63). The decode runs in this process off the UI
//!   thread ([`crate::qr_read`]); only the URI goes to the daemon (`OtpAdd`). Adding to a login that
//!   already has a code asks first (api §22).
//! - **Import** (`otpauth-migration://`, data-model §21.4): a preview (`MigrationPreview`) with the
//!   rows, refused entries with their reasons, missing parts of a multi-QR export, and conflicts
//!   with a Skip / New login choice; then `MigrationApply`. Afterwards the screen offers to clear
//!   the clipboard (if it still holds the image) and reminds the owner to delete the image file
//!   (TM-R64). Rows show issuer and account only.
//!
//! The tray panel is unchanged (audit C9). Leaving the screen (a lock leaves it) drops every code,
//! typed link and scanned payload.

mod view;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

use pvault_core::text::fold;
use pvault_native::ipc::{
    Event, ItemFilter, ItemSummary, MigrationChoiceView, MigrationPlanView, MigrationRowChoice,
    OtpKindView, Reply, Request, VaultSummary,
};

use super::Ctx;
use super::items::clear_seconds;
use crate::clipboard::ImageHash;
use crate::ipc::{Effect, Outcome, UiError};
use crate::portal::{self, Chosen};
use crate::qr_read::{self, Decoded, Input, Source};
use crate::secret_input::SecretInput;
use crate::widgets::Toast;

pub use view::view;

/// The search field.
pub const SEARCH_INPUT: &str = "codes-search";
/// The `otpauth://` link field.
pub const URI_INPUT: &str = "codes-uri";
/// The typed image path (no file dialog).
pub const PATH_INPUT: &str = "codes-path";
/// How long a stepped HOTP code (or a sensitive login's code) stays shown, at most.
pub const SHOWN_MS: i64 = 30_000;

/// One row of the list (`OtpListEntryView`, the code wiped on drop).
#[derive(Debug, Clone)]
pub struct Row {
    /// Item id.
    pub item: String,
    /// The login's title.
    pub title: String,
    /// The code's issuer.
    pub issuer: Option<String>,
    /// The code's account label.
    pub label: Option<String>,
    /// TOTP or HOTP.
    pub kind: OtpKindView,
    /// TOTP period, seconds.
    pub period: Option<u32>,
    /// D24: no code without the re-auth.
    pub sensitive: bool,
    /// The current TOTP code.
    pub code: Option<SecretInput>,
    /// When `code` expires, ms since the epoch.
    pub expires_ms: Option<i64>,
}

impl Row {
    /// Whether the search `q` (folded, `text::fold`) matches title, issuer or account label.
    pub fn matches(&self, q: &str) -> bool {
        if q.is_empty() {
            return true;
        }
        [Some(&self.title), self.issuer.as_ref(), self.label.as_ref()]
            .into_iter()
            .flatten()
            .any(|s| fold(s).contains(q))
    }

    /// Seconds left on the code at `now_ms` (0 once expired).
    pub fn remaining(&self, now_ms: i64) -> u32 {
        self.expires_ms
            .map_or(0, |t| ((t - now_ms).max(0) as u64).div_ceil(1000) as u32)
    }
}

/// A code shown on request: a sensitive login's TOTP after the re-auth, or a stepped HOTP code.
#[derive(Debug, Clone)]
pub struct Shown {
    /// The login.
    pub item: String,
    /// The code.
    pub code: SecretInput,
    /// TOTP period (0: HOTP).
    pub period: u32,
    /// Hidden at this time, ms (a TOTP code's end, or [`SHOWN_MS`] for HOTP).
    pub until_ms: i64,
    /// Clipboard time from the daemon (0: the default).
    pub clear_after_seconds: u32,
}

/// Where an added code goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// A new login in this vault.
    New(String),
    /// This existing login.
    Existing(String),
}

/// "Add a code".
#[derive(Debug, Default)]
pub struct Add {
    /// The `otpauth://` link (typed, pasted or read from a QR). Holds the seed; never shown back
    /// after a QR read.
    pub uri: SecretInput,
    /// The link came from a QR (the field shows what it names instead of the link).
    pub from_qr: bool,
    /// What the QR's link names (issuer · account), computed once when read.
    pub described: Option<String>,
    /// Several codes were in one image: the owner picks one (with what each names).
    pub found: Vec<(SecretInput, String)>,
    /// The image the code came from (the clipboard / delete-image hint after saving, TM-R64).
    pub source: Option<Source>,
    /// Where it goes.
    pub target: Option<Target>,
    /// Asking whether to replace the login's existing code.
    pub confirm_replace: bool,
    /// Saving.
    pub busy: bool,
    /// Last error.
    pub error: Option<String>,
}

/// The `otpauth-migration://` import.
#[derive(Debug, Default)]
pub struct Migration {
    /// The scanned payloads (hold seeds).
    pub payloads: Vec<SecretInput>,
    /// Where they came from (the clipboard offer and the file reminder afterwards).
    pub sources: Vec<Source>,
    /// The target vault.
    pub vault: Option<String>,
    /// The preview.
    pub plan: Option<MigrationPlanView>,
    /// The conflict rows' choices, by row index.
    pub choices: BTreeMap<u32, MigrationChoiceView>,
    /// A call is running.
    pub busy: bool,
    /// Last error.
    pub error: Option<String>,
}

/// After an import (TM-R64).
#[derive(Debug, Default)]
pub struct Imported {
    /// New logins.
    pub created: u32,
    /// Logins that got a code.
    pub updated: u32,
    /// Entries skipped.
    pub skipped: u32,
    /// The last clipboard image read (offer to clear it if unchanged).
    pub clipboard: Option<ImageHash>,
    /// Image files read (remind to delete them).
    pub files: Vec<String>,
    /// The clear's result: `Some(true)` cleared, `Some(false)` held something else.
    pub cleared: Option<bool>,
    /// One code added from an image (not an import): the hint only, no counts.
    pub single: bool,
    /// A later commit failed (`migration_partial`, api §22): the counts are what was written, the
    /// rest wasn't; previewing the export again finishes it.
    pub partial: bool,
}

/// The counts of a `migration_partial:` error (api §22: `created=N updated=N conflict_copies=N
/// skipped=N; …`), conflict copies counted as new logins as in `ImportApplied`. `None` if the
/// message isn't one.
pub fn partial_counts(message: &str) -> Option<(u32, u32, u32)> {
    let rest = message.strip_prefix("migration_partial:")?;
    let head = rest.split(';').next().unwrap_or("");
    let (mut created, mut updated, mut copies, mut skipped) = (0u32, 0u32, 0u32, 0u32);
    for kv in head.split_whitespace() {
        let Some((k, v)) = kv.split_once('=') else {
            continue;
        };
        let n = v.parse().unwrap_or(0);
        match k {
            "created" => created = n,
            "updated" => updated = n,
            "conflict_copies" => copies = n,
            "skipped" => skipped = n,
            _ => {}
        }
    }
    Some((created.saturating_add(copies), updated, skipped))
}

impl Imported {
    /// The hint after `sources` were read (the last clipboard image, every file).
    fn from_sources(sources: &[Source]) -> Self {
        Self {
            clipboard: sources.iter().rev().find_map(|x| match x {
                Source::Clipboard(h) => Some(*h),
                Source::File(_) => None,
            }),
            files: sources
                .iter()
                .filter_map(|x| match x {
                    Source::File(p) => Some(p.clone()),
                    Source::Clipboard(_) => None,
                })
                .collect(),
            ..Self::default()
        }
    }
}

/// After a failed list, wait this long before asking again.
pub const RETRY_MS: i64 = 10_000;

/// What the side of the screen shows.
#[derive(Debug, Default)]
pub enum Panel {
    /// The list only.
    #[default]
    None,
    /// Adding one code.
    Add(Add),
    /// An import preview.
    Migration(Migration),
    /// An import's result.
    Imported(Imported),
}

/// State.
#[derive(Debug, Default)]
pub struct State {
    /// The list (once loaded).
    pub rows: Vec<Row>,
    /// The first list arrived.
    pub loaded: bool,
    /// A list call is running.
    pub loading: bool,
    /// The lock policy's clipboard time (0: the default).
    pub clear_after_seconds: u32,
    /// The search text.
    pub query: String,
    /// A code shown on request.
    pub shown: Option<Shown>,
    /// The login whose call is running.
    pub busy_item: Option<String>,
    /// Last error.
    pub error: Option<String>,
    /// Add / import.
    pub panel: Panel,
    /// Vaults (targets).
    pub vaults: Vec<VaultSummary>,
    /// Logins (targets for "add to an existing login").
    pub logins: Vec<ItemSummary>,
    /// The running image read (its generation); `None`: none.
    pub decoding: Option<u64>,
    next_decode: u64,
    /// The typed image path, when no file dialog answered.
    pub path_ask: Option<String>,
    /// After a failed list: ask again at this time, ms.
    pub retry_at_ms: Option<i64>,
}

impl State {
    /// The rows the search shows.
    pub fn visible(&self) -> impl Iterator<Item = &Row> {
        let q = fold(self.query.trim());
        self.rows.iter().filter(move |r| r.matches(&q))
    }

    /// Vaults a new login can go to (not a Keyring vault).
    pub fn target_vaults(&self) -> impl Iterator<Item = &VaultSummary> {
        self.vaults.iter().filter(|v| !v.keyring)
    }

    fn default_vault(&self) -> Option<String> {
        self.target_vaults().next().map(|v| v.id.clone())
    }

    /// The login `id` (if listed).
    pub fn login(&self, id: &str) -> Option<&ItemSummary> {
        self.logins.iter().find(|l| l.id == id)
    }
}

/// Messages.
#[derive(Debug, Clone)]
pub enum Msg {
    /// List again.
    Reload,
    /// `OtpList` answer.
    Listed(Outcome),
    /// `ListVaults` answer.
    Vaults(Outcome),
    /// `ListItems` answer (the logins).
    Logins(Outcome),
    /// Search text.
    Query(String),
    /// Show a row's item.
    OpenItem(String),
    /// Copy a row's TOTP code.
    Copy(String),
    /// A sensitive row: ask for its code (`true`: copy it instead of showing it).
    AskCode(String, bool),
    /// `Otp` answer.
    CodeReply(String, bool, Outcome),
    /// Step a HOTP counter.
    HotpNext(String),
    /// `OtpHotpNext` answer.
    HotpReply(String, Outcome),
    /// Copy the shown code.
    CopyShown,
    /// Hide the shown code.
    HideShown,
    /// Open "Add a code".
    OpenAdd,
    /// The link text.
    Uri(SecretInput),
    /// Pick one of several codes read from one image.
    PickFound(usize),
    /// The target.
    Target(Target),
    /// Save the code.
    Save,
    /// Replace the login's code (confirmed).
    ConfirmReplace,
    /// `OtpAdd` answer.
    Saved(Outcome),
    /// Choose an image file.
    PickImage,
    /// The file dialog's answer.
    ImageChosen(Result<Chosen, String>),
    /// Read the clipboard's image.
    PasteImage,
    /// Typed image path.
    Path(String),
    /// Use the typed path.
    PathDone,
    /// Stop waiting for the image read.
    CancelDecode,
    /// The image read's result (generation).
    Decoded(u64, Result<Decoded, String>),
    /// The import's target vault.
    MigrationVault(String),
    /// A conflict row's choice.
    MigrationChoice(u32, MigrationChoiceView),
    /// Preview again.
    Preview,
    /// `MigrationPreview` answer.
    Planned(Outcome),
    /// Import.
    Apply,
    /// `MigrationApply` answer.
    Applied(Outcome),
    /// Clear the clipboard if it still holds the image.
    ClearClipboard,
    /// The clear's result.
    ClipboardCleared(bool),
    /// Close the panel.
    Close,
    /// Esc.
    Escape,
}

/// Enter: the list, vaults and logins.
pub fn enter(_ctx: &Ctx<'_>) -> (State, Effect<Msg>) {
    let mut s = State::default();
    let e = load(&mut s)
        .and(Effect::call(Request::ListVaults, Msg::Vaults))
        .and(load_logins());
    (s, e)
}

fn load(s: &mut State) -> Effect<Msg> {
    s.loading = true;
    Effect::call(Request::OtpList, Msg::Listed)
}

fn load_logins() -> Effect<Msg> {
    Effect::call(
        Request::ListItems {
            filter: ItemFilter::default(),
        },
        Msg::Logins,
    )
}

/// Ctrl+K: the search field.
pub fn on_key(key: &iced::keyboard::Key, mods: iced::keyboard::Modifiers) -> Option<Effect<Msg>> {
    use iced::keyboard::Key;
    match key {
        Key::Character(c) if mods.control() && c.as_str() == "k" => {
            Some(Effect::Focus(SEARCH_INPUT))
        }
        _ => None,
    }
}

/// A daemon event: items changed → list again.
pub fn on_event(s: &mut State, ev: &Event, _ctx: &Ctx<'_>) -> Effect<Msg> {
    match ev {
        Event::ItemsChanged if !s.loading => load(s).and(load_logins()),
        _ => Effect::None,
    }
}

/// The 1 s tick: hide an expired shown code; list again once a TOTP code expired.
pub fn tick(s: &mut State, now_ms: i64) -> Effect<Msg> {
    if s.shown.as_ref().is_some_and(|x| now_ms >= x.until_ms) {
        s.shown = None;
    }
    let expired = s
        .rows
        .iter()
        .any(|r| r.code.is_some() && r.expires_ms.is_some_and(|t| now_ms >= t));
    let retry = s.retry_at_ms.is_some_and(|t| now_ms >= t);
    if (expired || retry) && !s.loading && s.retry_at_ms.is_none_or(|t| now_ms >= t) {
        s.retry_at_ms = None;
        return load(s);
    }
    Effect::None
}

/// The sentence for a daemon error of these screens (the daemon names the problem by a code in the
/// message, api §22); `None` for a cancel (the user said no to a prompt).
pub fn error_text(e: &UiError) -> Option<String> {
    if e.is_cancel() {
        return None;
    }
    let t = match e.message.as_str() {
        "not_hotp" => "This login's code isn't a counter-based (HOTP) code.",
        "hotp_counter_exhausted" => "This code's counter is at its end: no more codes can be made.",
        "hotp_needs_step" => "This is a counter-based code: use “Next code”.",
        "reauth_required" => "This login is marked sensitive: confirm it's you first.",
        "passkey_no_credential" => "That passkey isn't in this login any more.",
        "passkey_label_too_long" => "The name is too long (128 characters at most).",
        "not_a_login" => "Codes and passkeys belong to logins only.",
        "vault_choice_required" => "Choose a vault for the new login.",
        "not_writable" => "That vault is read-only for you.",
        // Before the generic `migration_` arm: this one isn't a read error (final review M2).
        m if m.starts_with("migration_partial") => {
            "Some codes were imported, but the rest weren't written. Preview the export again \
             to finish: what's already imported is skipped."
        }
        m if m.starts_with("migration_") => {
            return Some(format!("The export couldn't be read ({m})."));
        }
        _ => return Some(e.text()),
    };
    Some(t.into())
}

/// A refused migration entry's reason, for people.
pub fn refused_reason(code: &str) -> String {
    match code {
        "md5" => "uses MD5, which isn't supported".into(),
        "unknown_algorithm" => "unknown algorithm".into(),
        "unknown_digits" => "unsupported number of digits".into(),
        "unknown_type" => "unknown code type".into(),
        "secret_length" => "secret too short or too long".into(),
        "bad_counter" => "invalid counter".into(),
        "duplicate_in_import" => "repeats another entry of this import".into(),
        other => other.replace('_', " "),
    }
}

/// What an `otpauth://` link names (issuer · account), checked by the core's parser; `Err` is the
/// parser's code. The seed is dropped at once.
pub fn describe_uri(uri: &str) -> Result<String, &'static str> {
    let cfg = pvault_core::otp::parse_otpauth_uri(uri.trim()).map_err(|e| e.code())?;
    let clean = |s: &Option<String>| {
        s.as_deref()
            .map(pvault_native::ipc::text::clean)
            .filter(|s| !s.trim().is_empty())
    };
    let parts: Vec<String> = [clean(&cfg.issuer), clean(&cfg.label)]
        .into_iter()
        .flatten()
        .collect();
    drop(cfg);
    Ok(if parts.is_empty() {
        "A one-time code without a name".into()
    } else {
        parts.join(" · ")
    })
}

fn read_image(s: &mut State, input: Input) -> Effect<Msg> {
    s.next_decode += 1;
    let g = s.next_decode;
    s.decoding = Some(g);
    s.error = None;
    Effect::Task(iced::Task::perform(qr_read::read(input), move |r| {
        Msg::Decoded(g, r)
    }))
}

fn set_panel_error(s: &mut State, text: String) {
    match &mut s.panel {
        Panel::Add(a) => a.error = Some(text),
        Panel::Migration(m) => m.error = Some(text),
        _ => s.error = Some(text),
    }
}

fn preview(m: &mut Migration) -> Effect<Msg> {
    let Some(vault) = m.vault.clone() else {
        m.error = Some("Choose a vault to import into.".into());
        return Effect::None;
    };
    m.busy = true;
    m.error = None;
    m.plan = None;
    m.choices.clear();
    Effect::call(
        Request::MigrationPreview {
            vault,
            payloads: m.payloads.iter().map(SecretInput::to_field).collect(),
        },
        Msg::Planned,
    )
}

/// What an image read brings: payloads into the import (an `otpauth-migration://` export, or the
/// next part of one), or one code into "Add a code".
fn on_decoded(s: &mut State, d: Decoded) -> Effect<Msg> {
    let migration = d.migration();
    if !migration.is_empty() {
        let vault = s.default_vault();
        if !matches!(s.panel, Panel::Migration(_)) {
            s.panel = Panel::Migration(Migration {
                vault,
                ..Migration::default()
            });
        }
        let Panel::Migration(m) = &mut s.panel else {
            return Effect::None;
        };
        for p in migration {
            if !m.payloads.iter().any(|x| x.same_as(&p)) {
                m.payloads.push(p);
            }
        }
        if !m.sources.contains(&d.source) {
            m.sources.push(d.source);
        }
        return preview(m);
    }
    let single = d.single();
    if let Panel::Migration(m) = &mut s.panel {
        m.error = Some(
            "That image holds a single code, not a part of the export. Add it from “Add a code” \
             after the import."
                .into(),
        );
        return Effect::None;
    }
    let target = match &s.panel {
        Panel::Add(a) => a.target.clone(),
        _ => s.default_vault().map(Target::New),
    };
    let mut a = Add {
        target,
        from_qr: true,
        source: Some(d.source),
        ..Add::default()
    };
    if single.len() > 1 {
        a.found = single
            .into_iter()
            .map(|u| {
                let l = describe_uri(u.expose()).unwrap_or_else(|c| format!("Invalid code ({c})"));
                (u, l)
            })
            .collect();
    } else if let Some(u) = single.into_iter().next() {
        a.described = Some(
            describe_uri(u.expose())
                .unwrap_or_else(|code| format!("A code that doesn't parse ({code})")),
        );
        a.uri = u;
    }
    s.panel = Panel::Add(a);
    Effect::None
}

fn otp_add(s: &mut State) -> Effect<Msg> {
    let Panel::Add(a) = &mut s.panel else {
        return Effect::None;
    };
    a.confirm_replace = false;
    let (item, vault) = match a.target.clone() {
        Some(Target::Existing(i)) => (Some(i), None),
        Some(Target::New(v)) => (None, Some(v)),
        None => {
            a.error = Some("Choose where the code goes.".into());
            return Effect::None;
        }
    };
    a.busy = true;
    a.error = None;
    Effect::call(
        Request::OtpAdd {
            item,
            vault,
            uri: a.uri.to_field(),
        },
        Msg::Saved,
    )
}

fn copy_code(code: &SecretInput, secs: u32, what: &str) -> Effect<Msg> {
    Effect::Copy {
        value: code.to_field(),
        clear_after_seconds: secs,
    }
    .and(Effect::Notify(Toast::safe(format!(
        "{what} copied. Clears in {secs} s."
    ))))
}

/// The clear time of a TOTP code copied with `remaining` seconds left (audit C5, TM-R62): its
/// period's end or the policy's time, whichever is first.
pub fn totp_clear_seconds(remaining: u32, policy: u32) -> u32 {
    remaining.min(clear_seconds(policy)).max(1)
}

/// Update.
pub fn update(s: &mut State, msg: Msg, ctx: &Ctx<'_>) -> Effect<Msg> {
    let now = ctx.now_ms;
    match msg {
        Msg::Reload => {
            s.error = None;
            return load(s);
        }
        Msg::Listed(o) => {
            s.loading = false;
            match o.as_deref() {
                Ok(Reply::OtpList {
                    entries,
                    clear_after_seconds,
                }) => {
                    s.loaded = true;
                    s.clear_after_seconds = *clear_after_seconds;
                    s.rows = entries
                        .iter()
                        .map(|e| Row {
                            item: e.item.clone(),
                            title: pvault_native::ipc::text::clean(&e.title),
                            issuer: e.issuer.as_deref().map(pvault_native::ipc::text::clean),
                            label: e.label.as_deref().map(pvault_native::ipc::text::clean),
                            kind: e.kind,
                            period: e.period,
                            sensitive: e.sensitive,
                            code: e
                                .code
                                .as_ref()
                                .and_then(|c| c.expose_str())
                                .map(|c| SecretInput::new(c.to_owned())),
                            expires_ms: e.remaining.map(|r| now + i64::from(r) * 1000),
                        })
                        .collect();
                }
                Ok(_) => {}
                Err(e) => {
                    // Expired codes go (never show a stale code); ask again after a pause.
                    for r in &mut s.rows {
                        if r.expires_ms.is_some_and(|t| now >= t) {
                            r.code = None;
                            r.expires_ms = None;
                        }
                    }
                    s.retry_at_ms = Some(now + RETRY_MS);
                    s.error = error_text(e);
                }
            }
        }
        Msg::Vaults(o) => {
            if let Ok(Reply::Vaults(v)) = o.as_deref() {
                s.vaults = v.clone();
                let d = s.default_vault();
                match &mut s.panel {
                    Panel::Add(a) if a.target.is_none() => a.target = d.map(Target::New),
                    Panel::Migration(m) if m.vault.is_none() => m.vault = d,
                    _ => {}
                }
            }
        }
        Msg::Logins(o) => {
            if let Ok(Reply::Items(v)) = o.as_deref() {
                let mut l: Vec<ItemSummary> = v
                    .iter()
                    .filter(|i| i.kind == "login" && !i.trashed && !i.archived)
                    .cloned()
                    .collect();
                l.sort_by_cached_key(|i| fold(&i.title));
                s.logins = l;
            }
        }
        Msg::Query(q) => s.query = q.chars().take(200).collect(),
        Msg::OpenItem(id) => return Effect::OpenItem(id),
        Msg::Copy(item) => {
            if let Some(r) = s.rows.iter().find(|r| r.item == item) {
                let left = r.remaining(now);
                if let (Some(code), true) = (&r.code, left > 0) {
                    let secs = totp_clear_seconds(left, s.clear_after_seconds);
                    return copy_code(code, secs, "Code");
                }
            }
        }
        Msg::AskCode(item, copy) if s.busy_item.is_none() => {
            s.busy_item = Some(item.clone());
            return Effect::call(Request::Otp { item: item.clone() }, move |o| {
                Msg::CodeReply(item, copy, o)
            });
        }
        Msg::HotpNext(item) if s.busy_item.is_none() => {
            s.busy_item = Some(item.clone());
            return Effect::call(Request::OtpHotpNext { item: item.clone() }, move |o| {
                Msg::HotpReply(item, o)
            });
        }
        Msg::AskCode(..) | Msg::HotpNext(_) => {}
        Msg::CodeReply(item, copy, o) => {
            s.busy_item = None;
            match o.as_deref() {
                Ok(Reply::Otp {
                    code,
                    period_seconds,
                    remaining_seconds,
                    clear_after_seconds,
                }) => {
                    let Some(c) = code.expose_str().map(|c| SecretInput::new(c.to_owned())) else {
                        return Effect::None;
                    };
                    if copy {
                        let secs = totp_clear_seconds(*remaining_seconds, *clear_after_seconds);
                        return copy_code(&c, secs, "Code");
                    }
                    s.shown = Some(Shown {
                        item,
                        code: c,
                        period: *period_seconds,
                        until_ms: now + i64::from(*remaining_seconds) * 1000,
                        clear_after_seconds: *clear_after_seconds,
                    });
                }
                Ok(_) => {}
                Err(e) => s.error = error_text(e),
            }
        }
        Msg::HotpReply(item, o) => {
            s.busy_item = None;
            match o.as_deref() {
                // The counter was committed before this reply (C6): this code may be shown.
                Ok(Reply::Otp {
                    code,
                    clear_after_seconds,
                    ..
                }) => {
                    if let Some(c) = code.expose_str() {
                        s.shown = Some(Shown {
                            item,
                            code: SecretInput::new(c.to_owned()),
                            period: 0,
                            until_ms: now + SHOWN_MS,
                            clear_after_seconds: *clear_after_seconds,
                        });
                    }
                }
                Ok(_) => {}
                Err(e) => s.error = error_text(e),
            }
        }
        Msg::CopyShown => {
            if let Some(x) = &s.shown {
                let secs = if x.period == 0 {
                    clear_seconds(x.clear_after_seconds)
                } else {
                    let left = ((x.until_ms - now).max(0) as u64).div_ceil(1000) as u32;
                    if left == 0 {
                        return Effect::None;
                    }
                    totp_clear_seconds(left, x.clear_after_seconds)
                };
                return copy_code(&x.code, secs, "Code");
            }
        }
        Msg::HideShown => s.shown = None,
        Msg::OpenAdd => {
            if s.decoding.is_none() {
                s.panel = Panel::Add(Add {
                    target: s.default_vault().map(Target::New),
                    ..Add::default()
                });
                return Effect::Focus(URI_INPUT);
            }
        }
        Msg::Uri(u) => {
            if let Panel::Add(a) = &mut s.panel {
                a.uri = u;
                a.from_qr = false;
                a.described = None;
                a.source = None;
                a.found.clear();
                a.error = None;
            }
        }
        Msg::PickFound(i) => {
            if let Panel::Add(a) = &mut s.panel
                && let Some((u, l)) = a.found.get(i).cloned()
            {
                a.uri = u;
                a.described = Some(l);
                a.found.clear();
            }
        }
        Msg::Target(t) => {
            if let Panel::Add(a) = &mut s.panel {
                a.target = Some(t);
                a.confirm_replace = false;
            }
        }
        Msg::Save => {
            let replaces = match &s.panel {
                Panel::Add(Add {
                    target: Some(Target::Existing(id)),
                    ..
                // Ask unless the login is known to have no code (unknown or stale: ask anyway).
                }) => {
                    s.login(id).is_none_or(|l| l.otp_kind.is_some())
                        || s.rows.iter().any(|r| r.item == *id)
                }
                _ => false,
            };
            let vault = s.default_vault();
            let Panel::Add(a) = &mut s.panel else {
                return Effect::None;
            };
            if a.busy {
                return Effect::None;
            }
            let text = a.uri.expose().trim().to_owned();
            if qr_read::is_migration(&text) {
                // A pasted export link: the import's preview, not a single code.
                let payload = SecretInput::new(text);
                let mut m = Migration {
                    vault,
                    payloads: vec![payload],
                    ..Migration::default()
                };
                let e = preview(&mut m);
                s.panel = Panel::Migration(m);
                return e;
            }
            if let Err(code) = describe_uri(&text) {
                a.error = Some(if text.is_empty() {
                    "Paste an otpauth:// link, or read a QR code from an image.".into()
                } else {
                    format!("That isn't a valid one-time-code link ({code}).")
                });
                return Effect::None;
            }
            // api §22: replacing a login's code asks first.
            if replaces {
                a.confirm_replace = true;
                return Effect::None;
            }
            return otp_add(s);
        }
        Msg::ConfirmReplace => {
            if matches!(&s.panel, Panel::Add(a) if a.confirm_replace && !a.busy) {
                return otp_add(s);
            }
        }
        Msg::Saved(o) => {
            if let Panel::Add(a) = &mut s.panel {
                a.busy = false;
                match o.as_deref() {
                    Ok(_) => {
                        // From an image: the same clipboard / delete-image hint as an import.
                        s.panel = match a.source.take() {
                            Some(src) => Panel::Imported(Imported {
                                single: true,
                                ..Imported::from_sources(&[src])
                            }),
                            None => Panel::None,
                        };
                        return Effect::Notify(Toast::safe("Code added.")).and(load(s));
                    }
                    Err(e) => a.error = error_text(e),
                }
            }
        }
        Msg::PickImage if s.decoding.is_none() => {
            return Effect::Task(iced::Task::perform(
                portal::open_file("Choose an image with a QR code".into()),
                Msg::ImageChosen,
            ));
        }
        Msg::PickImage => {}
        Msg::ImageChosen(r) => match r {
            Ok(Chosen::Path(p)) => return read_image(s, Input::File(p)),
            Ok(Chosen::Cancelled) => {}
            Err(_) => {
                s.path_ask = Some(String::new());
                return Effect::Focus(PATH_INPUT);
            }
        },
        Msg::PasteImage if s.decoding.is_none() => return read_image(s, Input::Clipboard),
        Msg::PasteImage => {}
        Msg::Path(p) => {
            if let Some(x) = s.path_ask.as_mut() {
                *x = p;
            }
        }
        Msg::PathDone => {
            let Some(raw) = s.path_ask.clone() else {
                return Effect::None;
            };
            let Some(path) = super::items::expand_path(&raw) else {
                set_panel_error(s, "Type a full path, starting with / or ~/.".into());
                return Effect::None;
            };
            s.path_ask = None;
            return read_image(s, Input::File(path));
        }
        Msg::CancelDecode => s.decoding = None,
        Msg::Decoded(g, r) => {
            if s.decoding != Some(g) {
                return Effect::None;
            }
            s.decoding = None;
            match r {
                Ok(d) => return on_decoded(s, d),
                Err(code) => set_panel_error(s, qr_read::error_text(&code)),
            }
        }
        Msg::MigrationVault(v) => {
            if let Panel::Migration(m) = &mut s.panel
                && !m.busy
                && m.vault.as_deref() != Some(v.as_str())
            {
                m.vault = Some(v);
                return preview(m);
            }
        }
        Msg::MigrationChoice(row, c) => {
            if let Panel::Migration(m) = &mut s.panel {
                m.choices.insert(row, c);
            }
        }
        Msg::Preview => {
            if let Panel::Migration(m) = &mut s.panel
                && !m.busy
            {
                return preview(m);
            }
        }
        Msg::Planned(o) => {
            if let Panel::Migration(m) = &mut s.panel {
                m.busy = false;
                match o.as_deref() {
                    Ok(Reply::MigrationPlan(p)) => {
                        m.choices = p
                            .rows
                            .iter()
                            .filter(|r| r.target.action == "conflict")
                            .map(|r| (r.index, r.target.choice))
                            .collect();
                        m.plan = Some(p.clone());
                    }
                    Ok(_) => {}
                    Err(e) => m.error = error_text(e),
                }
            }
        }
        Msg::Apply => {
            if let Panel::Migration(m) = &mut s.panel
                && !m.busy
                && let Some(p) = &m.plan
            {
                m.busy = true;
                m.error = None;
                let choices = m
                    .choices
                    .iter()
                    .map(|(row, choice)| MigrationRowChoice {
                        row: *row,
                        choice: *choice,
                    })
                    .collect();
                return Effect::call(
                    Request::MigrationApply {
                        plan_id: p.plan_id,
                        choices,
                    },
                    Msg::Applied,
                );
            }
        }
        Msg::Applied(o) => {
            if let Panel::Migration(m) = &mut s.panel {
                m.busy = false;
                match o.as_deref() {
                    Ok(Reply::ImportApplied {
                        created,
                        updated,
                        skipped,
                    }) => {
                        // Dropping the import wipes the scanned payloads.
                        s.panel = Panel::Imported(Imported {
                            created: *created,
                            updated: *updated,
                            skipped: *skipped,
                            ..Imported::from_sources(&m.sources)
                        });
                        return load(s);
                    }
                    Ok(_) => {}
                    // Part was written (final review M2): say what, and still show the hint
                    // (clipboard, image file: the payload's seeds are now partly in the vault).
                    Err(e) if partial_counts(&e.message).is_some() => {
                        let (created, updated, skipped) =
                            partial_counts(&e.message).unwrap_or_default();
                        s.panel = Panel::Imported(Imported {
                            created,
                            updated,
                            skipped,
                            partial: true,
                            ..Imported::from_sources(&m.sources)
                        });
                        return load(s);
                    }
                    // The plan is gone after a failed apply: preview again to retry.
                    Err(e) => {
                        m.plan = None;
                        m.error = error_text(e);
                    }
                }
            }
        }
        Msg::ClearClipboard => {
            if let Panel::Imported(i) = &s.panel
                && let Some(h) = i.clipboard
            {
                return Effect::Task(iced::Task::perform(
                    qr_read::clear_clipboard(h),
                    Msg::ClipboardCleared,
                ));
            }
        }
        Msg::ClipboardCleared(ok) => {
            if let Panel::Imported(i) = &mut s.panel {
                i.cleared = Some(ok);
                if ok {
                    i.clipboard = None;
                }
            }
        }
        Msg::Close => {
            s.panel = Panel::None;
            s.path_ask = None;
            s.decoding = None;
        }
        Msg::Escape => {
            if let Panel::Add(a) = &mut s.panel
                && a.confirm_replace
            {
                a.confirm_replace = false;
            } else if s.path_ask.is_some() {
                s.path_ask = None;
            } else if s.decoding.is_some() {
                s.decoding = None;
            } else if !matches!(s.panel, Panel::None) {
                s.panel = Panel::None;
            } else if s.shown.is_some() {
                s.shown = None;
            }
        }
    }
    Effect::None
}
