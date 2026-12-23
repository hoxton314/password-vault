//! The detail pane of one item: concealed fields revealed on demand, copy with auto-clear, the live
//! one-time code, password history, attachments, trash / restore / delete forever, and the
//! conflict-copy banner.
//!
//! Reveal, copy, the one-time code, history and attachment downloads of a **sensitive** item
//! (D24) make the daemon ask for a fresh re-authentication first; the shell shows that prompt and
//! this pane just waits for the reply (`Cancelled` = the user said no, no error banner).

use std::collections::BTreeMap;
use std::time::Duration;

use iced::alignment::Horizontal;
use iced::widget::text::Wrapping;
use iced::widget::{Space, column, container, mouse_area, progress_bar, row, stack};
use iced::{Alignment, Element, Length, Padding, Task};
use pvault_native::ipc::{
    ErrorCode, FieldView, HistoryEntryView, ItemSummary, ItemView, PasskeyView, RenameNoticeView,
    Reply, Request, RotationAction, SecretField, kinds,
};
use pvault_ui::ButtonKind as UiKind;
use pvault_ui::blocks::{self, field_row, rows_card, section, sunken_secret};
use pvault_ui::text;
use pvault_ui::widget::{ButtonSize, MenuEntry};

use super::edit::{MODES, Mark, UrlEdit, rule_label};
use super::list::{type_label, url_parts};
use super::{CLEAR_SECONDS, PATH_INPUT, clear_seconds, expand_path, mode_label};
use crate::ipc::{Effect, Outcome, UiError};
use crate::portal::{self, Chosen};
use crate::screens::pastes::{link_target, open_url};
use crate::secret_input::SecretInput;
use crate::widgets::{Toast, fmt_time};
use pvault_ui::widget as ui;
use pvault_ui::{Icon, icons};
use pvault_ui::{Tone, color, size, space};

/// A shown one-time code.
pub struct Otp {
    /// The code.
    pub code: SecretInput,
    /// Its period in seconds.
    pub period: u32,
    /// When it expires, ms since the epoch.
    pub expires_ms: i64,
}

impl Otp {
    /// Seconds left at `now_ms` (0 once expired).
    pub fn remaining(&self, now_ms: i64) -> u64 {
        ((self.expires_ms - now_ms).max(0) as u64).div_ceil(1000)
    }
}

/// An attachment transfer in progress.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transfer {
    /// Our transfer id.
    pub id: u64,
    /// "Uploading x" / "Saving x".
    pub label: String,
    /// Bytes done.
    pub done: u64,
    /// Bytes in all (0 = unknown yet).
    pub total: u64,
}

/// What the confirmation bar asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Confirm {
    /// Delete the trashed item for good.
    DeleteForever,
    /// Remove that attachment.
    RemoveAttachment(String),
    /// Remove that field correction (form-fill §10.5).
    RemoveCorrection(String),
    /// Delete the passkey with this credential id (AP-D2: names site and user; no undo).
    DeletePasskey(String),
}

/// A path being typed for an attachment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathAsk {
    /// Add a file.
    Add(String),
    /// Save attachment `id` to the path.
    Save(String, String),
}

/// Calls whose answer ends a busy state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// Trash.
    Trash,
    /// Restore.
    Restore,
    /// Take it out of the archive.
    Unarchive,
    /// Bring a closed account back, with its password to change.
    Reopen,
    /// Delete forever.
    Delete,
    /// Add an attachment.
    AddAttachment,
    /// Save an attachment.
    SaveAttachment,
    /// Remove an attachment.
    RemoveAttachment,
    /// Remove a field correction.
    RemoveCorrection,
    /// D73: move a keyring item to another Keyring vault (copy + trash).
    KeyringMove,
    /// Phase AP: rename a passkey (its `label`).
    RenamePasskey,
    /// Phase AP: delete a passkey.
    DeletePasskey,
}

/// The passkey label field.
pub const PASSKEY_LABEL_INPUT: &str = "item-passkey-label";
/// The longest passkey label (data-model §21.1).
pub const PASSKEY_LABEL_MAX: usize = 128;

/// State.
pub struct State {
    /// The item.
    pub view: ItemView,
    /// Revealed values by field id.
    pub revealed: BTreeMap<String, SecretInput>,
    /// The one-time code, while shown.
    pub otp: Option<Otp>,
    otp_generation: u64,
    /// Password history, once loaded.
    pub history: Option<Vec<HistoryEntryView>>,
    /// Whether the history section is open.
    pub history_open: bool,
    /// Revealed history passwords by index.
    pub history_revealed: BTreeMap<u32, SecretInput>,
    /// Waiting for confirmation.
    pub confirm: Option<Confirm>,
    /// A path being typed.
    pub path_ask: Option<PathAsk>,
    /// The system's file dialog is open.
    pub choosing: bool,
    /// Unarchive was refused: the item was archived because its account was closed.
    pub closed_account: bool,
    /// A transfer in progress.
    pub transfer: Option<Transfer>,
    next_transfer: u64,
    /// The running call.
    pub busy: Option<Op>,
    /// Last error.
    pub error: Option<String>,
    /// The More (⋯) menu is open.
    pub menu_open: bool,
    /// Another app (or the browser extension) renamed the item (audit run 1, C3): approval
    /// prompts name it by its earlier title until the owner keeps this name.
    pub rename: Option<RenameNoticeView>,
    /// The core matcher's preview of each URL entry (`url_entries` order), for the read-only
    /// "Offered on / Not offered on" boxes.
    previews: Vec<Vec<(String, Mark)>>,
    /// D73: the item's vault's Keyring role (`VaultSummary::keyring_role`), set by the screen.
    pub keyring_role: Option<String>,
    /// Phase AP: the login's passkeys (metadata only), once listed.
    pub passkeys: Option<Vec<PasskeyView>>,
    /// The passkey being renamed: (credential id, the label typed).
    pub renaming: Option<(String, String)>,
}

/// The matcher's preview of each URL entry of `view`, computed by the editor's `UrlEdit` (the
/// core matcher; nothing is matched here).
fn previews_of(view: &ItemView) -> Vec<Vec<(String, Mark)>> {
    view.summary
        .url_entries
        .iter()
        .map(|e| UrlEdit::new(e.value.clone(), e.mode.clone(), Vec::new()).preview)
        .collect()
}

/// Messages.
#[derive(Debug, Clone)]
pub enum Msg {
    /// Show a concealed field.
    Reveal(String),
    /// Hide it again.
    Hide(String),
    /// Copy a field (the daemon says when to clear).
    Copy(String),
    /// Revealed value.
    Revealed(String, Outcome),
    /// Copy answer, with what was copied (for the toast).
    Copied(String, Outcome),
    /// Show the one-time code.
    ShowOtp,
    /// Hide the one-time code.
    HideOtp,
    /// Copy the one-time code.
    CopyOtp,
    /// Code answer (`true` = copy it).
    OtpReply(bool, Outcome),
    /// The shown code expired (generation).
    OtpExpired(u64),
    /// Move to the trash.
    Trash,
    /// Restore from the trash.
    Restore,
    /// Take the item out of the archive.
    Unarchive,
    /// Bring a closed account back: out of the archive and into the rotation queue.
    Reopen,
    /// Ask before deleting for good.
    AskDeleteForever,
    /// Ask before removing an attachment.
    AskRemoveAttachment(String),
    /// Ask before removing a field correction (form-fill §10.5).
    AskRemoveCorrection(String),
    /// Confirmed.
    Confirm,
    /// Close the question or path field.
    Cancel,
    /// Open/close the password history.
    ToggleHistory,
    /// History answer.
    History(Outcome),
    /// Show an old password.
    RevealHistory(u32),
    /// Hide it again.
    HideHistory(u32),
    /// Copy an old password.
    CopyHistory(u32),
    /// Old password answer (`true` = copy it).
    HistoryRevealed(u32, bool, Outcome),
    /// Start adding an attachment: the system's file dialog.
    AskAddAttachment,
    /// Start adding an attachment by typing its path.
    TypeAddPath,
    /// Start saving attachment `id`: the system's file dialog.
    AskSaveAttachment(String),
    /// The dialog's answer for this item: what it was for, and the file.
    FileChosen(String, PathAsk, Result<Chosen, String>),
    /// Open this website in the browser (a click or the shortcut only).
    OpenWebsite(String),
    /// Ctrl+Shift+W: open the item's first website.
    OpenFirstWebsite,
    /// The browser was started, or why not.
    WebsiteOpened(Result<(), String>),
    /// Copy this address.
    CopyAddress(String),
    /// Path text.
    Path(String),
    /// Submit the path.
    SubmitPath,
    /// Progress of a transfer.
    Progress(u64, u64, u64),
    /// A call finished.
    Done(Op, Outcome),
    /// Edit (handled by the parent).
    Edit,
    /// Open the item this is a conflict copy of (handled by the parent).
    OpenOriginal(String),
    /// Open / close the More menu.
    ToggleMenu,
    /// Close the More menu.
    CloseMenu,
    /// D73: move this keyring item to `"shared"` or `"own"` (the daemon asks for the touch).
    KeyringMove(&'static str),
    /// Copy the field of this role (`password`, `username`, `otp`) like the screen's shortcut
    /// (handled by the parent).
    CopyRole(&'static str),
    /// Show the rotation queue (handled by the parent).
    OpenRotationQueue,
    /// The daemon's rename record of this item (C3).
    RenameNotice(Outcome),
    /// Keep the current title (forget the rename warning).
    KeepName,
    /// Answer to [`Msg::KeepName`].
    KeptName(Outcome),
    /// Phase AP: the login's passkeys (`PasskeyList`).
    Passkeys(Outcome),
    /// Start renaming the passkey with this credential id.
    RenamePasskey(String),
    /// The label typed.
    PasskeyLabel(String),
    /// Save the label.
    SaveLabel,
    /// Ask before deleting the passkey with this credential id.
    AskDeletePasskey(String),
}

/// Lists a login's passkeys (api §22 `PasskeyList`, metadata only), for [`Msg::Passkeys`].
pub fn load_passkeys(item: String) -> Effect<Msg> {
    Effect::call(Request::PasskeyList { item }, Msg::Passkeys)
}

/// Asks the daemon whether `item` was renamed by another app (C3), for [`Msg::RenameNotice`].
pub fn load_rename_notice(item: String) -> Effect<Msg> {
    Effect::call(Request::RenameNotice { item }, Msg::RenameNotice)
}

impl State {
    /// A pane for `view`.
    pub fn new(view: ItemView, now_ms: i64) -> Self {
        Self {
            previews: Vec::new(),
            view,
            revealed: BTreeMap::new(),
            otp: None,
            otp_generation: 0,
            history: None,
            history_open: false,
            history_revealed: BTreeMap::new(),
            confirm: None,
            path_ask: None,
            choosing: false,
            closed_account: false,
            transfer: None,
            next_transfer: now_ms.unsigned_abs(),
            busy: None,
            error: None,
            menu_open: false,
            rename: None,
            keyring_role: None,
            passkeys: None,
            renaming: None,
        }
        .with_previews()
    }

    fn with_previews(mut self) -> Self {
        self.previews = previews_of(&self.view);
        self
    }

    fn id(&self) -> String {
        self.view.summary.id.clone()
    }

    /// Replaces the item after a reload, keeping what is open where the field still exists.
    pub fn replace(&mut self, view: ItemView) {
        let changed = view.summary.revision != self.view.summary.revision;
        self.view = view;
        self.previews = previews_of(&self.view);
        if changed {
            self.revealed.clear();
            self.history = None;
            self.history_revealed.clear();
        }
    }

    /// The field id of the first field of `kind`.
    pub fn field_of(&self, kind: &str) -> Option<String> {
        self.view
            .fields
            .iter()
            .find(|f| role(f) == kind)
            .map(|f| f.id.clone())
    }

    /// An ssh key the ssh-agent doesn't offer, whatever its setting says.
    fn not_offered_to_ssh(&self) -> bool {
        self.view.fields.iter().any(|f| {
            role(f) == kinds::SSH_PUBLIC_KEY && !offered_to_ssh(f.value.as_deref().unwrap_or(""))
        })
    }

    /// Whether the item has a one-time code.
    pub fn has_otp(&self) -> bool {
        self.view.summary.otp_kind.is_some() || self.field_of(kinds::OTP).is_some()
    }
}

/// Field names the daemon uses as the id of a built-in field (its `kind` is then a display type
/// such as `text` or `hidden`).
const BUILT_IN: [&str; 47] = [
    kinds::USERNAME,
    kinds::PASSWORD,
    kinds::OTP,
    kinds::NOTE_BODY,
    kinds::NOTES,
    kinds::CARD_HOLDER,
    kinds::CARD_BRAND,
    kinds::CARD_NUMBER,
    kinds::CARD_EXP_MONTH,
    kinds::CARD_EXP_YEAR,
    kinds::CARD_CVV,
    kinds::CARD_PIN,
    kinds::CARD_VALID_FROM,
    kinds::ID_HONORIFIC,
    kinds::ID_GIVEN_NAME,
    kinds::ID_MIDDLE_NAME,
    kinds::ID_FAMILY_NAME,
    kinds::ID_DISPLAY_NAME,
    kinds::ID_BIRTH_DATE,
    kinds::ID_EMAIL,
    kinds::ID_PHONE,
    kinds::ID_COMPANY,
    kinds::ID_ADDRESS_LINE1,
    kinds::ID_ADDRESS_LINE2,
    kinds::ID_CITY,
    kinds::ID_REGION,
    kinds::ID_POSTAL_CODE,
    kinds::ID_COUNTRY,
    kinds::ID_NATIONAL_ID,
    kinds::ID_PASSPORT_NO,
    kinds::ID_LICENCE_NO,
    kinds::SSH_PRIVATE_KEY,
    kinds::SSH_PASSPHRASE,
    kinds::SSH_PUBLIC_KEY,
    kinds::SSH_FINGERPRINT,
    kinds::SSH_KEY_TYPE,
    kinds::SSH_COMMENT,
    kinds::SSH_AGENT_EXPOSE,
    kinds::SSH_AGENT_CONFIRM,
    kinds::SSH_AGENT_ALLOW_FORWARDED,
    kinds::KEYRING_SECRET_VALUE,
    kinds::KEYRING_ATTRIBUTE,
    kinds::KEYRING_CONTENT_TYPE,
    kinds::RECIPE_SITE,
    kinds::LOGIN,
    kinds::SECURE_NOTE,
    kinds::CARD,
];

/// What a field is, as one of the [`kinds`] names. The daemon names a built-in field by its id
/// (`username`, `password`, `otp`, `body`, `notes`, …) with a display type as `kind`, and a custom
/// field by an id starting `cf:` with the data-model kind (`text`, `hidden`, …), which becomes
/// `custom_<kind>` here. Anything else: the `kind` as it is.
pub fn role(f: &FieldView) -> String {
    if f.id.starts_with("cf:") {
        return format!("custom_{}", f.kind);
    }
    if BUILT_IN.contains(&f.id.as_str()) {
        return f.id.clone();
    }
    f.kind.clone()
}

/// Text from a reply value (`None` if it isn't UTF-8).
pub fn reveal_text(v: &SecretField) -> Option<SecretInput> {
    v.expose_str().map(|s| SecretInput::new(s.to_owned()))
}

/// The copy request for a field; `what` names it in the toast.
pub fn copy_field(item: String, field: String, what: String) -> Effect<Msg> {
    Effect::call(Request::CopyField { item, field }, move |o| {
        Msg::Copied(what, o)
    })
}

/// The one-time code request (`copy` = put it on the clipboard instead of showing it).
pub fn otp_call(item: String, copy: bool) -> Effect<Msg> {
    Effect::call(Request::Otp { item }, move |o| Msg::OtpReply(copy, o))
}

/// The effect of a `Reply::Copy`.
pub fn copied(o: &Outcome, what: &str) -> Effect<Msg> {
    match o.as_deref() {
        Ok(Reply::Copy {
            value,
            clear_after_seconds,
        }) => Effect::Copy {
            value: SecretField::from_slice(value.expose()),
            clear_after_seconds: *clear_after_seconds,
        }
        .and(Effect::Notify(Toast::safe(format!(
            "{what} copied. Clears in {clear_after_seconds} s."
        )))),
        Ok(_) => Effect::None,
        Err(e) if e.is_cancel() => Effect::None,
        Err(e) => Effect::Notify(Toast::danger(e.text())),
    }
}

fn err_text(e: &UiError) -> Option<String> {
    (!e.is_cancel()).then(|| e.text())
}

fn sleep_then(ms: u64, msg: Msg) -> Effect<Msg> {
    Effect::Task(Task::perform(
        async move { tokio::time::sleep(Duration::from_millis(ms)).await },
        move |()| msg.clone(),
    ))
}

/// Update.
pub fn update(s: &mut State, msg: Msg, now_ms: i64) -> Effect<Msg> {
    let item = s.id();
    // A menu action (or any click on the pane's controls) closes the More menu.
    if !matches!(
        msg,
        Msg::ToggleMenu
            | Msg::Revealed(..)
            | Msg::Copied(..)
            | Msg::OtpReply(..)
            | Msg::OtpExpired(_)
            | Msg::History(_)
            | Msg::HistoryRevealed(..)
            | Msg::Progress(..)
            | Msg::Done(..)
            | Msg::RenameNotice(_)
            | Msg::KeptName(_)
            | Msg::Passkeys(_)
            | Msg::PasskeyLabel(_)
    ) {
        s.menu_open = false;
    }
    match msg {
        Msg::RenameNotice(o) => {
            // Shown only when the daemon answers; an older daemon (no such request) shows none.
            s.rename = match o.as_deref() {
                Ok(Reply::RenameNotice(n)) => n.clone(),
                _ => None,
            };
            return Effect::None;
        }
        Msg::KeepName => {
            return Effect::call(Request::AcknowledgeRename { item }, Msg::KeptName);
        }
        Msg::KeptName(o) => {
            match o.as_deref() {
                Ok(_) => s.rename = None,
                Err(e) => s.error = Some(e.text()),
            }
            return Effect::None;
        }
        Msg::Passkeys(o) => {
            match o.as_deref() {
                Ok(Reply::Passkeys(v)) => {
                    // A rename of a passkey that is gone ends.
                    if let Some((id, _)) = &s.renaming
                        && !v.iter().any(|p| p.credential_id_b64 == *id)
                    {
                        s.renaming = None;
                    }
                    // A delete question about a passkey that is gone closes.
                    if let Some(Confirm::DeletePasskey(id)) = &s.confirm
                        && !v.iter().any(|p| p.credential_id_b64 == *id)
                    {
                        s.confirm = None;
                    }
                    s.passkeys = Some(v.clone());
                }
                // An older daemon without the request: no section.
                Ok(_) => s.passkeys = None,
                Err(e) if e.code == Some(pvault_native::ipc::ErrorCode::NotImplemented) => {
                    s.passkeys = None;
                }
                Err(e) => s.error = crate::screens::codes::error_text(e),
            }
            return Effect::None;
        }
        Msg::RenamePasskey(id) => {
            let label = s
                .passkeys
                .iter()
                .flatten()
                .find(|p| p.credential_id_b64 == id)
                .and_then(|p| p.label.clone())
                .unwrap_or_default();
            s.renaming = Some((id, label));
            s.confirm = None;
            return Effect::Focus(PASSKEY_LABEL_INPUT);
        }
        Msg::PasskeyLabel(t) => {
            if let Some((_, l)) = s.renaming.as_mut() {
                *l = t;
            }
            return Effect::None;
        }
        Msg::SaveLabel if s.busy.is_none() => {
            let Some((credential_id, label)) = s.renaming.clone() else {
                return Effect::None;
            };
            let label = label.trim().to_owned();
            if label.chars().count() > PASSKEY_LABEL_MAX {
                s.error = Some(format!(
                    "The name is too long ({PASSKEY_LABEL_MAX} characters at most)."
                ));
                return Effect::None;
            }
            s.error = None;
            s.busy = Some(Op::RenamePasskey);
            return Effect::call(
                Request::PasskeyRename {
                    item,
                    credential_id,
                    label,
                },
                |o| Msg::Done(Op::RenamePasskey, o),
            );
        }
        Msg::SaveLabel => {}
        Msg::AskDeletePasskey(id) => {
            s.renaming = None;
            s.confirm = Some(Confirm::DeletePasskey(id));
        }
        Msg::Reveal(f) => {
            return Effect::call(
                Request::RevealField {
                    item,
                    field: f.clone(),
                },
                move |o| Msg::Revealed(f, o),
            );
        }
        Msg::Hide(f) => {
            s.revealed.remove(&f);
        }
        Msg::Copy(f) => {
            let what = s
                .view
                .fields
                .iter()
                .find(|x| x.id == f)
                .map_or_else(|| "Value".to_owned(), |x| x.label.clone());
            return copy_field(item, f, what);
        }
        Msg::Revealed(f, o) => match o.as_deref() {
            Ok(Reply::Secret { value, .. }) => {
                let v = reveal_text(value).unwrap_or_else(|| {
                    SecretInput::new(format!("(binary, {} bytes)", value.len()))
                });
                s.revealed.insert(f, v);
            }
            Ok(_) => {}
            Err(e) => s.error = err_text(e),
        },
        Msg::Copied(what, o) => return copied(&o, &what),
        Msg::ShowOtp => return otp_call(item, false),
        Msg::HideOtp => {
            s.otp = None;
            s.otp_generation += 1;
        }
        Msg::CopyOtp => return otp_call(item, true),
        Msg::OtpReply(copy, o) => match o.as_deref() {
            Ok(Reply::Otp {
                code,
                period_seconds,
                remaining_seconds,
                clear_after_seconds,
            }) => {
                if copy {
                    let secs = clear_seconds(*clear_after_seconds);
                    return Effect::Copy {
                        value: SecretField::from_slice(code.expose()),
                        clear_after_seconds: secs,
                    }
                    .and(Effect::Notify(Toast::safe(format!(
                        "Code copied ({remaining_seconds} s left). Clears in {secs} s."
                    ))));
                }
                s.otp_generation += 1;
                s.otp = reveal_text(code).map(|c| Otp {
                    code: c,
                    period: *period_seconds,
                    expires_ms: now_ms + i64::from(*remaining_seconds) * 1000,
                });
                let g = s.otp_generation;
                return sleep_then(
                    u64::from(*remaining_seconds) * 1000 + 200,
                    Msg::OtpExpired(g),
                );
            }
            Ok(_) => {}
            Err(e) => s.error = err_text(e),
        },
        Msg::OtpExpired(g) if g == s.otp_generation && s.otp.is_some() => {
            // A sensitive item would prompt again every period: show it again on request only.
            if s.view.summary.sensitive {
                s.otp = None;
            } else {
                return otp_call(item, false);
            }
        }
        Msg::OtpExpired(_) => {}
        Msg::Trash if s.busy.is_none() => {
            s.busy = Some(Op::Trash);
            return Effect::call(Request::TrashItem { item }, |o| Msg::Done(Op::Trash, o));
        }
        Msg::Restore if s.busy.is_none() => {
            s.busy = Some(Op::Restore);
            return Effect::call(Request::RestoreItem { item }, |o| Msg::Done(Op::Restore, o));
        }
        Msg::Unarchive if s.busy.is_none() => {
            s.busy = Some(Op::Unarchive);
            return Effect::call(Request::UnarchiveItem { item }, |o| {
                Msg::Done(Op::Unarchive, o)
            });
        }
        Msg::Reopen if s.busy.is_none() => {
            s.busy = Some(Op::Reopen);
            s.error = None;
            return Effect::call(
                Request::RotationAction {
                    vault_id: Some(s.view.summary.vault.clone()),
                    item_id: item,
                    base_revision: s.view.summary.revision,
                    action: RotationAction::Flag {
                        reason: "manual".into(),
                    },
                },
                |o| Msg::Done(Op::Reopen, o),
            );
        }
        Msg::Trash | Msg::Restore | Msg::Unarchive | Msg::Reopen => {}
        Msg::KeyringMove(to) if s.busy.is_none() => {
            s.busy = Some(Op::KeyringMove);
            return Effect::call(
                Request::KeyringMove {
                    item,
                    to: to.to_owned(),
                },
                |o| Msg::Done(Op::KeyringMove, o),
            );
        }
        Msg::KeyringMove(_) => {}
        Msg::AskDeleteForever if s.view.summary.trashed => {
            s.confirm = Some(Confirm::DeleteForever);
        }
        Msg::AskDeleteForever => {}
        Msg::AskRemoveAttachment(id) => s.confirm = Some(Confirm::RemoveAttachment(id)),
        Msg::AskRemoveCorrection(id) => s.confirm = Some(Confirm::RemoveCorrection(id)),
        Msg::Confirm if s.busy.is_none() => match s.confirm.take() {
            Some(Confirm::DeleteForever) => {
                s.busy = Some(Op::Delete);
                return Effect::call(Request::DeleteItem { item }, |o| Msg::Done(Op::Delete, o));
            }
            Some(Confirm::RemoveAttachment(attachment)) => {
                s.busy = Some(Op::RemoveAttachment);
                return Effect::call(Request::RemoveAttachment { item, attachment }, |o| {
                    Msg::Done(Op::RemoveAttachment, o)
                });
            }
            Some(Confirm::RemoveCorrection(correction)) => {
                s.busy = Some(Op::RemoveCorrection);
                return Effect::call(Request::RemoveFieldCorrection { item, correction }, |o| {
                    Msg::Done(Op::RemoveCorrection, o)
                });
            }
            // The daemon asks for the D66 user verification before the write (AP-D2).
            Some(Confirm::DeletePasskey(credential_id)) => {
                s.busy = Some(Op::DeletePasskey);
                return Effect::call(
                    Request::PasskeyDelete {
                        item,
                        credential_id,
                    },
                    |o| Msg::Done(Op::DeletePasskey, o),
                );
            }
            None => {}
        },
        Msg::Confirm => {}
        Msg::Cancel => {
            s.confirm = None;
            s.path_ask = None;
            s.renaming = None;
        }
        Msg::ToggleHistory => {
            s.history_open = !s.history_open;
            // Leaving the history page forgets what was revealed there (review: reopening it
            // must not show them in clear again without a new request).
            if !s.history_open {
                s.history_revealed.clear();
            }
            if s.history_open && s.history.is_none() {
                return Effect::call(Request::PasswordHistory { item }, Msg::History);
            }
        }
        Msg::History(o) => match o.as_deref() {
            Ok(Reply::PasswordHistory(h)) => s.history = Some(h.clone()),
            Ok(_) => {}
            Err(e) => {
                s.history_open = false;
                s.error = err_text(e);
            }
        },
        Msg::RevealHistory(i) | Msg::CopyHistory(i) => {
            let copy = matches!(msg, Msg::CopyHistory(_));
            return Effect::call(
                Request::RevealHistoryPassword { item, index: i },
                move |o| Msg::HistoryRevealed(i, copy, o),
            );
        }
        Msg::HideHistory(i) => {
            s.history_revealed.remove(&i);
        }
        Msg::HistoryRevealed(i, copy, o) => match o.as_deref() {
            Ok(Reply::Secret {
                value,
                clear_after_seconds,
            }) => {
                if copy {
                    let secs = clear_seconds(*clear_after_seconds);
                    return Effect::Copy {
                        value: SecretField::from_slice(value.expose()),
                        clear_after_seconds: secs,
                    }
                    .and(Effect::Notify(Toast::safe(format!(
                        "Old password copied. Clears in {secs} s."
                    ))));
                }
                if let Some(v) = reveal_text(value) {
                    s.history_revealed.insert(i, v);
                }
            }
            Ok(_) => {}
            Err(e) => s.error = err_text(e),
        },
        Msg::AskAddAttachment => {
            let dialog = portal::open_file("Choose a file to attach".into());
            return choose_file(s, PathAsk::Add(String::new()), dialog);
        }
        Msg::TypeAddPath => return type_path(s, PathAsk::Add(String::new())),
        Msg::FileChosen(for_item, ask, r) => {
            s.choosing = false;
            // The dialog was for another item.
            if for_item != item {
                return Effect::None;
            }
            match r {
                Ok(Chosen::Path(path)) => return transfer(s, &ask, path),
                Ok(Chosen::Cancelled) => {}
                // No file dialog on this desktop: type the path instead.
                Err(_) => return type_path(s, ask),
            }
        }
        Msg::OpenWebsite(url) => {
            if let Some(u) = link_target(&url) {
                return open_url(u, Msg::WebsiteOpened);
            }
        }
        Msg::OpenFirstWebsite => {
            if let Some(u) = websites_of(&s.view.summary)
                .into_iter()
                .find_map(|w| w.open)
            {
                return open_url(&u, Msg::WebsiteOpened);
            }
        }
        Msg::WebsiteOpened(Ok(())) => {}
        Msg::WebsiteOpened(Err(e)) => s.error = Some(format!("The browser didn't start: {e}")),
        Msg::CopyAddress(a) => {
            return Effect::Copy {
                value: SecretField::from_str_copy(&a),
                clear_after_seconds: CLEAR_SECONDS,
            }
            .and(Effect::Notify(Toast::safe(format!(
                "Address copied. Clears in {CLEAR_SECONDS} s."
            ))));
        }
        Msg::AskSaveAttachment(id) => {
            let name = s
                .view
                .attachments
                .iter()
                .find(|a| a.id == id)
                .map(|a| a.name.clone())
                .unwrap_or_default();
            let ask = PathAsk::Save(id, format!("~/Downloads/{name}"));
            let dialog = portal::save_file("Save the attachment".into(), name);
            return choose_file(s, ask, dialog);
        }
        Msg::Path(p) => match s.path_ask.as_mut() {
            Some(PathAsk::Add(x) | PathAsk::Save(_, x)) => *x = p,
            None => {}
        },
        Msg::SubmitPath if s.busy.is_none() => {
            let Some(ask) = s.path_ask.clone() else {
                return Effect::None;
            };
            let raw = match &ask {
                PathAsk::Add(p) | PathAsk::Save(_, p) => p.clone(),
            };
            let Some(path) = expand_path(&raw) else {
                s.error = Some("Type a full path, starting with / or ~/.".into());
                return Effect::None;
            };
            return transfer(s, &ask, path);
        }
        Msg::SubmitPath => {}
        Msg::Progress(id, done, total) => {
            if let Some(t) = s.transfer.as_mut().filter(|t| t.id == id) {
                t.done = done;
                t.total = total;
            }
        }
        Msg::Done(op, o) => {
            s.busy = None;
            if matches!(op, Op::AddAttachment | Op::SaveAttachment) {
                s.transfer = None;
            }
            match o {
                // D73: the copy is there, the old one couldn't be trashed: say so, don't hide it.
                Ok(r)
                    if matches!(
                        &*r,
                        Reply::KeyringMoved {
                            source_kept: true,
                            ..
                        }
                    ) =>
                {
                    s.error = Some(
                        "Copied, but the old copy couldn't be moved to the trash: both copies \
                         exist now. Move the old one to the trash."
                            .into(),
                    );
                }
                Ok(_) if matches!(op, Op::RenamePasskey | Op::DeletePasskey) => {
                    s.error = None;
                    s.renaming = None;
                    let t = if op == Op::RenamePasskey {
                        "Passkey renamed."
                    } else {
                        "Passkey deleted. Remove it on the site too."
                    };
                    return Effect::Notify(Toast::safe(t)).and(load_passkeys(item));
                }
                Ok(_) => {
                    s.error = None;
                    return Effect::Notify(Toast::safe(done_text(op)));
                }
                // Archived because its account was closed: it only comes back to be rotated.
                Err(e) if op == Op::Unarchive && e.code == Some(ErrorCode::Rotation) => {
                    s.closed_account = true;
                }
                Err(e) if matches!(op, Op::RenamePasskey | Op::DeletePasskey) => {
                    s.error = crate::screens::codes::error_text(&e);
                }
                Err(e) => s.error = err_text(&e),
            }
        }
        Msg::ToggleMenu => s.menu_open = !s.menu_open,
        Msg::CloseMenu => s.menu_open = false,
        Msg::Edit | Msg::OpenOriginal(_) | Msg::CopyRole(_) | Msg::OpenRotationQueue => {}
    }
    Effect::None
}

/// The toast after `op`.
pub fn done_text(op: Op) -> &'static str {
    match op {
        Op::Trash => "Moved to the trash.",
        Op::Restore => "Restored.",
        Op::Unarchive => "Taken out of the archive.",
        Op::Reopen => "Back in your items, and in the rotation queue.",
        Op::Delete => "Deleted for good.",
        Op::AddAttachment => "Attachment added.",
        Op::SaveAttachment => "Saved (readable by you only).",
        Op::RemoveAttachment => "Attachment removed.",
        Op::RemoveCorrection => "Fixed field removed.",
        Op::KeyringMove => "Moved. The old copy is in the trash.",
        Op::RenamePasskey | Op::DeletePasskey => "Saved.",
    }
}

/// Opens the system's file dialog for `ask` (one at a time).
fn choose_file<F>(s: &mut State, ask: PathAsk, dialog: F) -> Effect<Msg>
where
    F: Future<Output = Result<Chosen, String>> + Send + 'static,
{
    if s.choosing || s.busy.is_some() {
        return Effect::None;
    }
    s.choosing = true;
    s.confirm = None;
    s.path_ask = None;
    let item = s.id();
    Effect::Task(Task::perform(dialog, move |r| {
        Msg::FileChosen(item.clone(), ask.clone(), r)
    }))
}

/// Shows the field for typing the path.
fn type_path(s: &mut State, ask: PathAsk) -> Effect<Msg> {
    s.path_ask = Some(ask);
    s.confirm = None;
    Effect::Focus(PATH_INPUT)
}

/// Starts the transfer `ask` is about, from or to `path` (a full path).
fn transfer(s: &mut State, ask: &PathAsk, path: String) -> Effect<Msg> {
    if s.busy.is_some() {
        return Effect::None;
    }
    let item = s.id();
    s.error = None;
    s.path_ask = None;
    s.next_transfer += 1;
    let transfer_id = s.next_transfer;
    let file = path.rsplit('/').next().unwrap_or_default();
    let (op, label, request) = match ask {
        PathAsk::Add(_) => (
            Op::AddAttachment,
            format!("Encrypting and uploading {file}"),
            Request::AddAttachment {
                item,
                path,
                transfer_id,
            },
        ),
        PathAsk::Save(attachment, _) => (
            Op::SaveAttachment,
            format!("Downloading and decrypting to {file}"),
            Request::SaveAttachment {
                item,
                attachment: attachment.clone(),
                path,
                transfer_id,
            },
        ),
    };
    s.busy = Some(op);
    s.transfer = Some(Transfer {
        id: transfer_id,
        label,
        done: 0,
        total: 0,
    });
    Effect::call(request, move |o| Msg::Done(op, o))
}

/// Whether the ssh-agent offers the key with this public key line (the daemon's rule). A line that
/// can't be read: `true`, there is nothing to warn about yet.
pub fn offered_to_ssh(public_key_line: &str) -> bool {
    pvault_native::ssh::line_served(public_key_line).unwrap_or(true)
}

/// What the item and the editor say about a key that isn't offered.
pub const NOT_OFFERED_TO_SSH: &str = "This key can't be used by ssh from here. Ed25519, ECDSA and RSA keys of at least 2048 bits can.";

// --- view ---------------------------------------------------------------------------------------

/// What the pane needs from the screen besides the item.
#[derive(Debug, Clone, Copy, Default)]
pub struct Info<'a> {
    /// The vault's name (empty: don't show it, e.g. there is only one vault).
    pub vault: &'a str,
    /// The item's icon for the header (the item view header may show it; the title stays).
    pub icon: Option<&'a pvault_ui::item_icon::IconImage>,
    /// How many days its vault keeps the trash, if known.
    pub trash_days: Option<u32>,
}

/// The More menu's width.
const MENU_WIDTH: f32 = 240.0;

fn field_value_label(kind: &str, v: &str) -> String {
    match (kind, v) {
        (kinds::SSH_AGENT_EXPOSE | kinds::SSH_AGENT_ALLOW_FORWARDED, "true") => "Yes".into(),
        (kinds::SSH_AGENT_EXPOSE | kinds::SSH_AGENT_ALLOW_FORWARDED, "false") => "No".into(),
        (kinds::SSH_AGENT_CONFIRM, "each_use") => "Every use".into(),
        (kinds::SSH_AGENT_CONFIRM, "per_session") => "Once per unlock".into(),
        _ => v.to_owned(),
    }
}

/// Values drawn in the UI font rather than mono (prose, choices).
fn is_prose(kind: &str) -> bool {
    matches!(
        kind,
        kinds::NOTES
            | kinds::NOTE_BODY
            | kinds::SSH_AGENT_EXPOSE
            | kinds::SSH_AGENT_CONFIRM
            | kinds::SSH_AGENT_ALLOW_FORWARDED
    )
}

/// "edited 3 days ago" from the item's change time (the writer's clock).
pub fn edited_ago(updated_ms: i64, now_ms: i64) -> String {
    let secs = (now_ms - updated_ms).max(0) / 1000;
    let (m, h, d) = (secs / 60, secs / 3600, secs / 86_400);
    match () {
        _ if m < 1 => "edited just now".into(),
        _ if h < 1 => format!("edited {m} min ago"),
        _ if d < 1 => format!("edited {h} h ago"),
        _ if d == 1 => "edited yesterday".into(),
        _ if d < 31 => format!("edited {d} days ago"),
        _ => format!("edited {}", &fmt_time(updated_ms)[..10]),
    }
}

/// The header's meta line: "Login · Personal · edited 3 days ago".
pub fn meta_line(it: &ItemSummary, vault: &str, now_ms: i64) -> String {
    let mut parts = vec![type_label(&it.kind).to_owned()];
    if !vault.is_empty() {
        parts.push(vault.to_owned());
    }
    if it.updated_ms > 0 {
        parts.push(edited_ago(it.updated_ms, now_ms));
    }
    parts.join(" · ")
}

/// The tags under the header (sensitive, favourite, archived, trash, the item's own tags).
pub fn tags<'a, M: 'a>(it: &'a ItemSummary) -> Option<Element<'a, M>> {
    let mut b: Vec<Element<'a, M>> = Vec::new();
    if it.sensitive {
        b.push(ui::tag_icon(Icon::Lock, "Sensitive · asks again"));
    }
    if it.favorite {
        b.push(ui::tag(Tone::Info, "Favourite"));
    }
    if it.archived {
        b.push(ui::tag(Tone::Info, "Archived"));
    }
    if it.trashed {
        b.push(ui::tag(Tone::Danger, "In trash"));
    }
    for t in &it.tags {
        b.push(ui::tag(Tone::Info, ui::ellipsize(t, 32).into_owned()));
    }
    (!b.is_empty()).then(|| row(b).spacing(space::S).wrap().into())
}

/// A ghost 30 px button with an optional key hint (Copy, Reveal, Show code).
fn ghost<'a>(label: &'a str, hint: Option<&'a str>, on_press: Option<Msg>) -> Element<'a, Msg> {
    ui::button(label, UiKind::Ghost, ButtonSize::Compact, hint, on_press).into()
}

fn label_text<'a>(s: impl iced::widget::text::IntoFragment<'a>) -> Element<'a, Msg> {
    ui::caption(s).into()
}

fn actions<'a>(v: Vec<Element<'a, Msg>>) -> Element<'a, Msg> {
    row(v).spacing(2).align_y(Alignment::Center).into()
}

/// The key hint of a field's Copy button (the screen's copy shortcuts).
fn copy_hint(role: &str) -> Option<&'static str> {
    match role {
        kinds::PASSWORD => Some("Ctrl+Shift+C"),
        kinds::USERNAME => Some("Ctrl+Shift+U"),
        _ => None,
    }
}

fn plain_field<'a>(s: &'a State, f: &'a FieldView) -> Element<'a, Msg> {
    let r = role(f);
    let hint = copy_hint(&r);
    let copy = ghost("Copy", hint, Some(Msg::Copy(f.id.clone())));
    if f.concealed {
        let revealed = s.revealed.get(&f.id).map(SecretInput::expose);
        let toggle = if revealed.is_some() {
            ghost("Hide", None, Some(Msg::Hide(f.id.clone())))
        } else {
            ghost("Reveal", None, Some(Msg::Reveal(f.id.clone())))
        };
        return field_row(
            label_text(f.label.as_str()),
            sunken_secret(revealed),
            Some(actions(vec![toggle, copy])),
        );
    }
    let mut v = field_value_label(&r, f.value.as_deref().unwrap_or(""));
    if r == kinds::SSH_AGENT_EXPOSE && s.not_offered_to_ssh() {
        v = "No".into();
    }
    let value: Element<'a, Msg> = if is_prose(&r) {
        ui::body(v).into()
    } else {
        ui::mono(v).into()
    };
    field_row(label_text(f.label.as_str()), value, Some(copy))
}

fn otp_row(s: &State, now_ms: i64) -> Element<'_, Msg> {
    let copy = ghost("Copy", Some("Ctrl+Shift+O"), Some(Msg::CopyOtp));
    let (value, toggle): (Element<'_, Msg>, Element<'_, Msg>) = match &s.otp {
        Some(o) => (
            ui::totp(o.code.expose(), o.remaining(now_ms) as u32, o.period),
            ghost("Hide", None, Some(Msg::HideOtp)),
        ),
        None => (
            ui::masked(size::SUBTITLE).into(),
            ghost("Show code", None, Some(Msg::ShowOtp)),
        ),
    };
    field_row(
        label_text("One-time code"),
        value,
        Some(actions(vec![toggle, copy])),
    )
}

/// A match rule as the editor's segmented control, read-only (the editor changes it).
fn match_rule<'a>(mode: &str) -> Element<'a, Msg> {
    let mode = if mode.is_empty() { "host" } else { mode };
    if !MODES.iter().any(|m| m.0 == mode) {
        return ui::tag(Tone::Info, mode_label(mode));
    }
    blocks::segmented_compact(
        MODES
            .iter()
            .map(|m| (rule_label(m.0), m.0 == mode, None::<Msg>)),
    )
}

/// A URL in mono with the scheme and path muted.
fn url_text<'a>(value: &'a str) -> Element<'a, Msg> {
    let (scheme, host, rest) = url_parts(value);
    container(
        row![
            ui::mono(scheme)
                .color(color::text_muted())
                .wrapping(Wrapping::None),
            ui::mono(host).wrapping(Wrapping::None),
            ui::mono(ui::ellipsize(rest, 48))
                .color(color::text_muted())
                .wrapping(Wrapping::None),
        ]
        .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .clip(true)
    .into()
}

/// One website of an item.
pub struct Website<'a> {
    /// As stored.
    pub value: &'a str,
    /// Its match rule (`None`: an older daemon didn't say).
    pub rule: Option<&'a str>,
    /// The address "Open website" opens; `None` for a pattern, an app or anything that isn't a
    /// web address.
    pub open: Option<String>,
}

/// The websites of `it`, in its order.
pub fn websites_of(it: &ItemSummary) -> Vec<Website<'_>> {
    let open = |value: &str, rule: &str| {
        if matches!(rule, "regex" | "android_app") {
            return None;
        }
        // Stored without a scheme (`example.com`): browsers open it over https.
        if value.contains("://") {
            link_target(value).map(str::to_owned)
        } else {
            let v = format!("https://{}", value.trim());
            (value.contains('.') && link_target(&v).is_some()).then_some(v)
        }
    };
    if it.url_entries.is_empty() {
        return it
            .urls
            .iter()
            .map(|u| Website {
                value: u,
                rule: None,
                open: open(u, ""),
            })
            .collect();
    }
    it.url_entries
        .iter()
        .map(|e| Website {
            value: &e.value,
            rule: Some(&e.mode),
            open: open(&e.value, &e.mode),
        })
        .collect()
}

/// "WEBSITE · WHERE THIS LOGIN IS OFFERED": each URL with Open and Copy, and its match rule.
fn websites(s: &State) -> Option<Element<'_, Msg>> {
    let all = websites_of(&s.view.summary);
    let n = all.len();
    if n == 0 {
        return None;
    }
    let mut c = column![].spacing(space::M);
    let mut first = true;
    for (i, w) in all.into_iter().enumerate() {
        let mut buttons = Vec::new();
        if let Some(u) = w.open {
            let hint = std::mem::take(&mut first).then_some("Ctrl+Shift+W");
            buttons.push(ghost("Open website", hint, Some(Msg::OpenWebsite(u))));
        }
        buttons.push(ghost(
            "Copy address",
            None,
            Some(Msg::CopyAddress(w.value.to_owned())),
        ));
        let mut one = column![
            row![url_text(w.value), actions(buttons)]
                .spacing(space::S)
                .align_y(Alignment::Center)
        ]
        .spacing(space::S);
        if let Some(rule) = w.rule {
            one = one.push(match_rule(rule));
        }
        c = c.push(one);
        if let Some(p) = s.previews.get(i).and_then(|p| blocks::url_preview(p)) {
            c = c.push(p);
        }
    }
    Some(section(
        "Website · where this login is offered",
        Some(format!("{n} {}", if n == 1 { "URL" } else { "URLs" })),
        container(c)
            .padding(Padding::from([14.0, 16.0]))
            .width(Length::Fill)
            .style(pvault_ui::style::card),
    ))
}

/// The More (⋯) menu: only actions the pane has, with their shortcuts; the destructive one last.
fn more_menu(s: &State) -> Element<'_, Msg> {
    let it = &s.view.summary;
    let busy = s.busy.is_some();
    let mut e: Vec<MenuEntry<'_, Msg>> = Vec::new();
    if s.field_of(kinds::PASSWORD).is_some() {
        e.push(MenuEntry::item(
            "Copy password",
            Some("Ctrl+Shift+C"),
            Some(Msg::CopyRole(kinds::PASSWORD)),
        ));
    }
    if s.field_of(kinds::USERNAME).is_some() {
        e.push(MenuEntry::item(
            "Copy username",
            Some("Ctrl+Shift+U"),
            Some(Msg::CopyRole(kinds::USERNAME)),
        ));
    }
    if s.has_otp() {
        e.push(MenuEntry::item(
            "Copy one-time code",
            Some("Ctrl+Shift+O"),
            Some(Msg::CopyRole(kinds::OTP)),
        ));
    }
    if it.kind == kinds::LOGIN {
        e.push(MenuEntry::item(
            if s.history_open {
                "Hide password history"
            } else {
                "Password history"
            },
            None,
            Some(Msg::ToggleHistory),
        ));
    }
    if !e.is_empty() {
        e.push(MenuEntry::Separator);
    }
    if it.trashed {
        e.push(MenuEntry::item(
            "Restore",
            None,
            (!busy).then_some(Msg::Restore),
        ));
        e.push(MenuEntry::destructive(
            "Delete forever…",
            Some("Delete"),
            (!busy).then_some(Msg::AskDeleteForever),
        ));
    } else {
        if it.kind != kinds::KEYRING_SECRET {
            e.push(MenuEntry::item(
                "Edit",
                Some("Ctrl+E"),
                (!busy).then_some(Msg::Edit),
            ));
        } else if let Some(role) = s.keyring_role.as_deref() {
            // D73: between the shared Keyring vault and this device's own.
            if role != "shared" {
                e.push(MenuEntry::item(
                    "Move to shared Keyring",
                    None,
                    (!busy).then_some(Msg::KeyringMove("shared")),
                ));
            }
            if role != "own" {
                e.push(MenuEntry::item(
                    "Move to this device's Keyring",
                    None,
                    (!busy).then_some(Msg::KeyringMove("own")),
                ));
            }
        }
        if it.archived && !s.closed_account {
            e.push(MenuEntry::item(
                "Unarchive",
                None,
                (!busy).then_some(Msg::Unarchive),
            ));
        }
        e.push(MenuEntry::destructive(
            "Move to trash…",
            Some("Delete"),
            (!busy).then_some(Msg::Trash),
        ));
    }
    ui::menu(MENU_WIDTH, e)
}

fn header<'a>(s: &'a State, info: Info<'a>, now_ms: i64) -> Element<'a, Msg> {
    let it = &s.view.summary;
    let busy = s.busy.is_some();
    let more = blocks::tip(
        blocks::icon_button_secondary(Icon::More, Some(Msg::ToggleMenu)),
        "More actions",
    );
    let actions: Vec<Element<'a, Msg>> = if it.trashed {
        // L-ItemTypes "Trash": both ways out of the trash in the header, Restore leading.
        vec![
            ui::button(
                "Delete forever…",
                UiKind::Secondary,
                ButtonSize::Regular,
                Some("Delete"),
                (!busy).then_some(Msg::AskDeleteForever),
            )
            .into(),
            ui::button(
                "Restore",
                UiKind::Primary,
                ButtonSize::Regular,
                Some("Ctrl+Z"),
                (!busy).then_some(Msg::Restore),
            )
            .into(),
            more,
        ]
    } else if it.kind == kinds::KEYRING_SECRET {
        // Keyring secrets are read-only here: the header offers the trash instead of Edit.
        vec![
            ui::button(
                "Move to trash",
                UiKind::Secondary,
                ButtonSize::Regular,
                Some("Delete"),
                (!busy).then_some(Msg::Trash),
            )
            .into(),
            more,
        ]
    } else {
        vec![
            ui::button(
                "Edit",
                UiKind::Secondary,
                ButtonSize::Regular,
                Some("Ctrl+E"),
                (!busy).then_some(Msg::Edit),
            )
            .into(),
            more,
        ]
    };
    blocks::pane_header(
        pvault_ui::item_icon::item_tile(&it.title, 40.0, info.icon),
        it.title.as_str(),
        meta_line(it, info.vault, now_ms),
        actions,
    )
}

/// View.
pub fn view<'a>(s: &'a State, info: Info<'a>, now_ms: i64) -> Element<'a, Msg> {
    if s.history_open && s.view.summary.kind == kinds::LOGIN {
        return history_page(s, info, now_ms);
    }
    let it = &s.view.summary;
    let busy = s.busy.is_some();
    let mut c = blocks::pane_column(header(s, info, now_ms), Vec::new());
    if let Some(t) = tags(it) {
        c = c.push(t);
    }

    // Banners.
    if it.needs_rotation && !it.trashed {
        c = c.push(ui::banner(
            Tone::Attention,
            "Needs rotation.",
            "Imported or exposed passwords count as leaked until changed. Change it on the \
             site, then save the new one here.",
            Some(
                ui::button(
                    "Open rotation queue",
                    UiKind::Secondary,
                    ButtonSize::Small,
                    None,
                    Some(Msg::OpenRotationQueue),
                )
                .into(),
            ),
        ));
    }
    if let Some(r) = &s.rename {
        c = c.push(ui::banner(
            Tone::Attention,
            format!("Renamed by {}.", r.by),
            format!(
                "It was \u{201c}{}\u{201d}. Approval prompts for this item name it that way, with \
                 a warning, until you keep this name or change the title yourself.",
                r.before
            ),
            Some(
                ui::button(
                    "Keep this name",
                    UiKind::Secondary,
                    ButtonSize::Small,
                    None,
                    Some(Msg::KeepName),
                )
                .into(),
            ),
        ));
    }
    if let Some(orig) = &it.conflict_of {
        c = c.push(ui::banner(
            Tone::Attention,
            "Conflict copy.",
            "Two devices changed this item at the same time and this copy kept the other \
             version. Compare it with the original, keep what you need, then move this copy to \
             the trash.",
            Some(
                ui::button(
                    "Open original",
                    UiKind::Secondary,
                    ButtonSize::Small,
                    None,
                    Some(Msg::OpenOriginal(orig.clone())),
                )
                .into(),
            ),
        ));
    }
    if it.trashed {
        c = c.push(ui::banner(
            Tone::Info,
            "In the trash.",
            format!(
                "Not offered anywhere. It is deleted for good {} unless you restore it.",
                super::list::after_days(info.trash_days)
            ),
            None,
        ));
    } else if it.archived {
        let idle = s.busy.is_none();
        let (text, label, msg) = if s.closed_account {
            (
                "This account is marked as closed. It can come back with its password to change.",
                "Bring back and rotate",
                Msg::Reopen,
            )
        } else {
            (
                "It stays out of your usual lists.",
                "Unarchive",
                Msg::Unarchive,
            )
        };
        c = c.push(ui::banner(
            Tone::Info,
            "Archived.",
            text,
            Some(
                ui::button(
                    label,
                    UiKind::Secondary,
                    ButtonSize::Small,
                    None,
                    idle.then_some(msg),
                )
                .into(),
            ),
        ));
    }

    // Fields: the main card, notes, custom fields.
    let (mut main, mut notes, mut custom) = (Vec::new(), Vec::new(), Vec::new());
    for f in &s.view.fields {
        let r = role(f);
        if r == kinds::OTP {
            main.push(otp_row(s, now_ms));
        } else if r == kinds::NOTES || r == kinds::NOTE_BODY {
            notes.push(plain_field(s, f));
        } else if r.starts_with("custom_") {
            custom.push(plain_field(s, f));
        } else {
            main.push(plain_field(s, f));
        }
    }
    if !main.is_empty() {
        c = c.push(rows_card(main));
    }
    if s.not_offered_to_ssh() {
        c = c.push(ui::banner(Tone::Attention, "", NOT_OFFERED_TO_SSH, None));
    }
    if let Some(w) = websites(s) {
        c = c.push(w);
    }
    if !notes.is_empty() {
        c = c.push(section("Notes", None, rows_card(notes)));
    }
    if !custom.is_empty() {
        c = c.push(section("Custom fields", None, rows_card(custom)));
    }

    // Password history (logins).
    if it.kind == kinds::LOGIN {
        c = c.push(history_view());
    }

    // F2 fixed fields (form-fill §10.5): listed with Remove; taught only in the browser.
    if let Some(v) = corrections_view(s, busy) {
        c = c.push(v);
    }

    // Phase AP: passkeys (logins).
    if let Some(v) = passkeys_view(s, busy) {
        c = c.push(v);
    }

    // Attachments.
    c = c.push(attachments_view(s, busy));

    if let Some(e) = &s.error {
        c = c.push(ui::banner(Tone::Danger, "", e.as_str(), None));
    }
    if it.kind == kinds::KEYRING_SECRET {
        c = c.push(ui::caption(
            "Keyring secrets belong to the apps that saved them; change them there. You can \
             view, copy and trash them here.",
        ));
    }

    if it.kind == kinds::FORM_RECIPE {
        c = c.push(ui::caption(
            "Saved from a form in the browser, which fills all these fields at once. Edit it to \
             rename it, change a value or remove a row.",
        ));
    }

    if !s.menu_open {
        return c.into();
    }
    // The open More menu: a click anywhere else closes it.
    stack![
        c,
        mouse_area(Space::new().width(Length::Fill).height(Length::Fill)).on_press(Msg::CloseMenu),
        container(more_menu(s))
            .width(Length::Fill)
            .align_x(Horizontal::Right)
            .padding(Padding {
                top: 44.0,
                ..Padding::ZERO
            }),
    ]
    .into()
}

/// `page` (the framed pane) with the open confirmation dialog on top, if any: delete for good or
/// remove an attachment. Esc goes back, Enter confirms.
pub fn overlay<'a>(s: &'a State, page: Element<'a, Msg>) -> Element<'a, Msg> {
    let Some(cf) = &s.confirm else {
        return page;
    };
    if let Confirm::DeletePasskey(id) = cf {
        return delete_passkey_dialog(s, id, page);
    }
    let (heading, body, go) = match cf {
        Confirm::DeleteForever => (
            "Delete this item for good?",
            "This can't be undone; its attachments go too.",
            "Delete forever",
        ),
        Confirm::RemoveAttachment(_) => (
            "Remove this attachment?",
            "It is removed from the item on every device.",
            "Remove",
        ),
        Confirm::RemoveCorrection(_) => (
            "Remove this fixed field?",
            "The browser decides that field by itself again, on every device.",
            "Remove",
        ),
        Confirm::DeletePasskey(_) => return page,
    };
    blocks::confirm(
        page,
        format!("item · {}", ui::ellipsize(&s.view.summary.title, 40)),
        heading,
        vec![ui::small(body).color(color::text_muted()).into()],
        ("Cancel", Msg::Cancel),
        (go, UiKind::Danger, s.busy.is_none().then_some(Msg::Confirm)),
    )
}

/// The pane while the item loads: the header from the list's summary and skeleton rows.
pub fn loading<'a>(it: &'a ItemSummary, info: Info<'a>, now_ms: i64) -> Element<'a, Msg> {
    let bar = |w: f32| blocks::skeleton_bar(w, 10.0, color::raised());
    let rows = [120.0, 220.0, 160.0]
        .into_iter()
        .map(|w| field_row(bar(70.0), bar(w), None))
        .collect();
    blocks::pane_column(
        blocks::pane_header(
            pvault_ui::item_icon::item_tile(&it.title, 40.0, info.icon),
            it.title.as_str(),
            meta_line(it, info.vault, now_ms),
            Vec::new(),
        ),
        vec![rows_card(rows)],
    )
    .into()
}

/// The detail's history line: the section label and "Show" (opens [`history_page`]).
fn history_view<'a>() -> Element<'a, Msg> {
    row![
        container(ui::section_label("Password history")).width(Length::Fill),
        ghost("Show", None, Some(Msg::ToggleHistory)),
    ]
    .align_y(Alignment::Center)
    .into()
}

/// The history entry's label: its date, and why it was replaced.
fn history_label(e: &HistoryEntryView) -> Element<'_, Msg> {
    let reason = match e.reason.as_str() {
        "edited" => "edited".to_owned(),
        "rotated" => "rotated".to_owned(),
        "imported_conflict" => "replaced by an import".to_owned(),
        "sync_conflict" => "sync conflict".to_owned(),
        other => other.replace('_', " "),
    };
    let via = e
        .via
        .as_deref()
        .map(|v| format!(" · {v}"))
        .unwrap_or_default();
    column![
        ui::caption(
            fmt_time(e.retired_ms)
                .get(..10)
                .unwrap_or_default()
                .to_owned()
        )
        .color(color::text()),
        ui::caption(format!("{reason}{via}")),
    ]
    .spacing(2)
    .into()
}

/// `L-ItemTypes` "Login · password history": the pane shows the current password and each earlier
/// one, all masked until revealed (a reveal asks what the current password's reveal asks, D24),
/// with Back (Esc) to the item.
fn history_page<'a>(s: &'a State, info: Info<'a>, now_ms: i64) -> Element<'a, Msg> {
    let it = &s.view.summary;
    let mut meta = vec!["Login".to_owned()];
    if !info.vault.is_empty() {
        meta.push(info.vault.to_owned());
    }
    meta.push("password history".to_owned());
    let header = blocks::pane_header(
        pvault_ui::item_icon::item_tile(&it.title, 40.0, info.icon),
        it.title.as_str(),
        meta.join(" · "),
        vec![
            ui::button(
                "Back",
                UiKind::Secondary,
                ButtonSize::Regular,
                Some("Esc"),
                Some(Msg::ToggleHistory),
            )
            .into(),
        ],
    );
    let mut rows: Vec<Element<'a, Msg>> = Vec::new();
    if let Some(f) = s.view.fields.iter().find(|f| role(f) == kinds::PASSWORD) {
        let revealed = s.revealed.get(&f.id).map(SecretInput::expose);
        let toggle = if revealed.is_some() {
            ghost("Hide", None, Some(Msg::Hide(f.id.clone())))
        } else {
            ghost("Reveal", None, Some(Msg::Reveal(f.id.clone())))
        };
        rows.push(field_row(
            column![
                ui::caption("Current").color(color::text()),
                ui::caption(if it.updated_ms > 0 {
                    edited_ago(it.updated_ms, now_ms)
                } else {
                    "in use".to_owned()
                }),
            ]
            .spacing(2)
            .into(),
            sunken_secret(revealed),
            Some(actions(vec![
                toggle,
                ghost("Copy", Some("Ctrl+Shift+C"), Some(Msg::Copy(f.id.clone()))),
            ])),
        ));
    }
    let mut blocks_v: Vec<Element<'a, Msg>> = Vec::new();
    match &s.history {
        None => rows.push(field_row(label_text("Loading…"), Space::new().into(), None)),
        Some(h) => {
            for e in h {
                let revealed = s.history_revealed.get(&e.index).map(SecretInput::expose);
                let toggle = if revealed.is_some() {
                    ghost("Hide", None, Some(Msg::HideHistory(e.index)))
                } else {
                    ghost("Reveal", None, Some(Msg::RevealHistory(e.index)))
                };
                rows.push(field_row(
                    history_label(e),
                    sunken_secret(revealed),
                    Some(actions(vec![
                        toggle,
                        ghost("Copy", None, Some(Msg::CopyHistory(e.index))),
                    ])),
                ));
            }
            if h.is_empty() {
                blocks_v.push(ui::muted("No earlier passwords yet.").into());
            }
        }
    }
    let mut c = blocks::pane_column(header, Vec::new());
    if !rows.is_empty() {
        c = c.push(rows_card(rows));
    }
    for b in blocks_v {
        c = c.push(b);
    }
    if let Some(e) = &s.error {
        c = c.push(ui::banner(Tone::Danger, "", e.as_str(), None));
    }
    c.push(ui::caption(
        "Up to 100 earlier passwords are kept, newest first; the oldest drop off. Revealing or \
         copying one asks exactly what the current password asks.",
    ))
    .into()
}

fn human_size(n: u64) -> String {
    const K: f64 = 1024.0;
    let f = n as f64;
    if f < K {
        format!("{n} B")
    } else if f < K * K {
        format!("{:.1} KiB", f / K)
    } else if f < K * K * K {
        format!("{:.1} MiB", f / K / K)
    } else {
        format!("{:.2} GiB", f / K / K / K)
    }
}

/// What a correction says a field is, as the item view lists it.
pub fn correction_kind_label(kind: &str) -> &'static str {
    match kind {
        "username" => "Username",
        "current_password" => "Password",
        "new_password" => "New password",
        "otp" => "One-time code",
        "ignore" => "Don't fill",
        _ => "Unknown (newer app)",
    }
}

/// `"Login" → Username`, or `field 2 → …` without a label.
pub fn correction_text(label: &str, ordinal: u32, kind: &str) -> String {
    let at = if label.is_empty() {
        format!("field {}", ordinal.saturating_add(1))
    } else {
        format!("\"{label}\"")
    };
    format!("{at} → {}", correction_kind_label(kind))
}

/// The login's fixed fields (form-fill §10.5), each with Remove…; `None` without any.
fn corrections_view(s: &State, busy: bool) -> Option<Element<'_, Msg>> {
    let list = &s.view.field_corrections;
    if list.is_empty() {
        return None;
    }
    let rows = list
        .iter()
        .map(|c| {
            let line = column![
                text(
                    ui::ellipsize(&correction_text(&c.label, c.ordinal, &c.kind), 60).into_owned()
                )
                .size(size::BODY)
                .wrapping(Wrapping::None),
                ui::caption(c.host.clone()),
            ];
            container(
                row![
                    container(line).width(Length::Fill).clip(true),
                    actions(vec![ghost(
                        "Remove…",
                        None,
                        (!busy).then(|| Msg::AskRemoveCorrection(c.id.clone())),
                    )]),
                    Space::new().width(0).height(40),
                ]
                .spacing(space::S)
                .align_y(Alignment::Center),
            )
            .padding(Padding {
                top: 4.0,
                right: 8.0,
                bottom: 4.0,
                left: 16.0,
            })
            .width(Length::Fill)
            .into()
        })
        .collect();
    Some(section(
        "Fixed fields",
        Some(format!("{}", list.len())),
        rows_card(rows),
    ))
}

fn attachments_view(s: &State, busy: bool) -> Element<'_, Msg> {
    let n = s.view.attachments.len();
    let mut c = column![].spacing(10);
    let mut rows = Vec::new();
    for a in &s.view.attachments {
        let mut meta = human_size(a.size);
        if let Some(m) = &a.mime {
            meta = format!("{meta} · {m}");
        }
        if a.added_ms > 0 {
            meta = format!("{meta} · added {}", &fmt_time(a.added_ms)[..10]);
        }
        let name = row![
            icons::icon(Icon::Attach, 16.0, color::text_muted()),
            column![
                text(ui::ellipsize(&a.name, 60).into_owned())
                    .size(size::BODY)
                    .font(pvault_ui::fonts::ui_medium())
                    .wrapping(Wrapping::None),
                ui::caption(meta),
            ]
        ]
        .spacing(10)
        .align_y(Alignment::Center);
        let mut r = row![container(name).width(Length::Fill).clip(true)]
            .spacing(space::S)
            .align_y(Alignment::Center);
        r = r.push(actions(vec![
            ghost(
                "Save as…",
                None,
                (!busy && !s.choosing).then(|| Msg::AskSaveAttachment(a.id.clone())),
            ),
            ghost(
                "Remove…",
                None,
                (!busy && !s.view.summary.trashed).then(|| Msg::AskRemoveAttachment(a.id.clone())),
            ),
        ]));
        rows.push(
            container(r.push(Space::new().width(0).height(40)))
                .padding(Padding {
                    top: 4.0,
                    right: 8.0,
                    bottom: 4.0,
                    left: 16.0,
                })
                .width(Length::Fill)
                .into(),
        );
    }
    if !rows.is_empty() {
        c = c.push(rows_card(rows));
    }
    if let Some(t) = &s.transfer {
        let frac = if t.total == 0 {
            0.0
        } else {
            t.done as f32 / t.total as f32
        };
        c = c.push(
            column![
                ui::caption(format!(
                    "{} · {} of {}",
                    t.label,
                    human_size(t.done),
                    if t.total == 0 {
                        "?".into()
                    } else {
                        human_size(t.total)
                    }
                )),
                upload_bar(frac),
            ]
            .spacing(space::XS),
        );
    }
    match &s.path_ask {
        Some(ask) => {
            let (label, value, go) = match ask {
                PathAsk::Add(p) => ("File to attach (full path)", p, "Attach"),
                PathAsk::Save(_, p) => (
                    "Save to (full path; an existing file is not replaced)",
                    p,
                    "Save",
                ),
            };
            c = c.push(
                column![
                    ui::caption(label),
                    row![
                        ui::mono_input(
                            "/home/you/Documents/file.pdf",
                            value,
                            pvault_ui::Field::Normal
                        )
                        .id(PATH_INPUT)
                        .on_input(Msg::Path)
                        .on_submit(Msg::SubmitPath),
                        ui::button(
                            go,
                            UiKind::Primary,
                            ButtonSize::Regular,
                            Some("Enter"),
                            (!busy).then_some(Msg::SubmitPath)
                        ),
                        ui::button(
                            "Cancel",
                            UiKind::Secondary,
                            ButtonSize::Regular,
                            Some("Esc"),
                            Some(Msg::Cancel)
                        ),
                    ]
                    .spacing(space::S)
                    .align_y(Alignment::Center),
                    ui::caption("Only you can read a saved file."),
                ]
                .spacing(space::XS),
            );
        }
        None if !s.view.summary.trashed => {
            let free = !busy && !s.choosing;
            let add: Element<'_, Msg> = row![
                ui::button(
                    "Type the path…",
                    UiKind::Ghost,
                    ButtonSize::Regular,
                    None,
                    free.then_some(Msg::TypeAddPath),
                ),
                ui::button(
                    "Add file…",
                    UiKind::Secondary,
                    ButtonSize::Regular,
                    None,
                    free.then_some(Msg::AskAddAttachment),
                ),
            ]
            .spacing(space::S)
            .into();
            c = c.push(if n == 0 {
                Element::from(
                    row![
                        container(ui::muted("No attachments.")).width(Length::Fill),
                        add
                    ]
                    .align_y(Alignment::Center),
                )
            } else {
                add
            });
        }
        None if n == 0 => c = c.push(ui::muted("No attachments.")),
        None => {}
    }
    section("Attachments", (n > 0).then(|| n.to_string()), c)
}

/// The attachment upload bar: iced's progress bar (accent on its track) in graphite and Signal, as
/// before; in Kreatura a square accent bar drawn as cut paper (rules 2 and 4 of the Kreatura look).
fn upload_bar<'a, M: 'a>(frac: f32) -> Element<'a, M> {
    if color::current_theme() != pvault_core::theme::Theme::Kreatura {
        return progress_bar(0.0..=1.0, frac).girth(6).into();
    }
    let f = if frac.is_finite() {
        frac.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let filled = (f * 1000.0).round() as u16;
    let mut r = iced::widget::row![];
    if filled > 0 {
        r = r.push(pvault_ui::kreatura::cut_solid(
            iced::widget::container(iced::widget::Space::new())
                .width(Length::FillPortion(filled))
                .height(6)
                .style(pvault_ui::style::cut_fill(color::accent(), 0.0)),
            color::accent(),
            0.0,
        ));
    }
    if filled < 1000 {
        r = r.push(
            iced::widget::Space::new()
                .width(Length::FillPortion(1000 - filled))
                .height(6),
        );
    }
    iced::widget::container(r)
        .width(Length::Fill)
        .height(6)
        .style(pvault_ui::style::fill(color::raised(), 0.0))
        .into()
}

// --- passkeys (Phase AP-2, D111) -----------------------------------------------------------------

/// The UTC day of `ms` (`2026-12-18`), "never" for none.
pub fn day(ms: Option<u64>) -> String {
    match ms.and_then(|m| i64::try_from(m).ok()) {
        Some(m) => fmt_time(m).chars().take(10).collect(),
        None => "never".into(),
    }
}

/// The passkey's site and user, cleaned for display (relying-party text is untrusted).
pub fn passkey_names(p: &PasskeyView) -> (String, String) {
    use pvault_native::ipc::text::clean;
    let user = p
        .user_display_name
        .as_deref()
        .filter(|d| !d.trim().is_empty() && *d != p.user_name)
        .map_or_else(
            || clean(&p.user_name),
            |d| format!("{} ({})", clean(&p.user_name), clean(d)),
        );
    (clean(&p.rp_id), user)
}

/// The gap between a passkey row's icon and its words (the rename editor is indented by icon + gap).
const PASSKEY_ICON_GAP: f32 = 10.0;

/// The login's passkeys: site, user name, label, created, last used day; Rename (the label only,
/// AP-D8) and Delete (asks first, AP-D2). `None` without passkeys.
fn passkeys_view(s: &State, busy: bool) -> Option<Element<'_, Msg>> {
    let list = s.passkeys.as_ref().filter(|l| !l.is_empty())?;
    let writable = !s.view.summary.trashed;
    let mut rows = Vec::new();
    for p in list {
        let (site, user) = passkey_names(p);
        let mut words = column![
            text(ui::ellipsize(&site, 60).into_owned())
                .size(size::BODY)
                .font(pvault_ui::fonts::ui_medium())
                .wrapping(Wrapping::None),
            ui::caption(ui::ellipsize(&user, 80).into_owned()),
        ];
        if let Some(l) = p.label.as_deref().filter(|l| !l.is_empty()) {
            words = words.push(
                ui::caption(format!(
                    "Name: {}",
                    ui::ellipsize(&pvault_native::ipc::text::clean(l), 80)
                ))
                .color(color::text()),
            );
        }
        words = words.push(ui::caption(format!(
            "Created {} · last used {}",
            day(Some(p.created_at)),
            day(p.last_used_at)
        )));
        let id = &p.credential_id_b64;
        let editing = s.renaming.as_ref().filter(|(r, _)| r == id);
        let body: Element<'_, Msg> = if let Some((_, label)) = editing {
            // The icon and the words stay where they were; the editor goes under the words.
            column![
                row![
                    icons::icon(Icon::Passkey, 16.0, color::text_muted()),
                    container(words).width(Length::Fill).clip(true),
                ]
                .spacing(PASSKEY_ICON_GAP)
                .align_y(Alignment::Center),
                column![
                    row![
                        ui::input("A name for this passkey", label, pvault_ui::Field::Normal)
                            .id(PASSKEY_LABEL_INPUT)
                            .on_input(Msg::PasskeyLabel)
                            .on_submit(Msg::SaveLabel)
                            .width(Length::Fill),
                        ghost("Save", Some("Enter"), (!busy).then_some(Msg::SaveLabel)),
                        ghost("Cancel", None, Some(Msg::Cancel)),
                    ]
                    .spacing(space::S)
                    .align_y(Alignment::Center),
                    ui::caption(
                        "Only your own name for it changes; the site's user name stays as it is."
                    ),
                ]
                .spacing(space::S)
                .padding(Padding {
                    left: 16.0 + PASSKEY_ICON_GAP,
                    ..Padding::ZERO
                }),
            ]
            .spacing(space::S)
            .into()
        } else {
            row![
                icons::icon(Icon::Passkey, 16.0, color::text_muted()),
                container(words).width(Length::Fill).clip(true),
                actions(vec![
                    ghost(
                        "Rename…",
                        None,
                        (!busy && writable).then(|| Msg::RenamePasskey(id.clone())),
                    ),
                    ghost(
                        "Delete…",
                        None,
                        (!busy && writable).then(|| Msg::AskDeletePasskey(id.clone())),
                    ),
                ]),
            ]
            .spacing(PASSKEY_ICON_GAP)
            .align_y(Alignment::Center)
            .into()
        };
        rows.push(
            container(body)
                .padding(Padding {
                    top: 8.0,
                    right: 8.0,
                    bottom: 8.0,
                    left: 16.0,
                })
                .width(Length::Fill)
                .into(),
        );
    }
    Some(section("Passkeys", None, rows_card(rows)))
}

/// AP-D2 / TM-R65: the delete question names the site and the user; no undo; the site keeps the
/// credential until it is removed there; the daemon asks for the user verification next.
fn delete_passkey_dialog<'a>(s: &'a State, id: &str, page: Element<'a, Msg>) -> Element<'a, Msg> {
    let Some(p) = s
        .passkeys
        .iter()
        .flatten()
        .find(|p| p.credential_id_b64 == id)
    else {
        return page;
    };
    let (site, user) = passkey_names(p);
    let site_short = ui::ellipsize(&site, 60).into_owned();
    blocks::confirm(
        page,
        format!("passkey · {}", ui::ellipsize(&site, 40)),
        "Delete this passkey?",
        vec![
            blocks::spans(vec![
                blocks::plain("Site: "),
                blocks::bold(site_short.clone()),
            ]),
            blocks::spans(vec![
                blocks::plain("User: "),
                blocks::bold(ui::ellipsize(&user, 60).into_owned()),
            ]),
            ui::small(format!(
                "You can't sign in to {site_short} with it any more, on any device. This can't \
                 be undone: the key isn't kept anywhere. {site_short} still lists the passkey \
                 until you remove it in your account there. You'll be asked to confirm it's you."
            ))
            .color(color::text_muted())
            .into(),
        ],
        ("Cancel", Msg::Cancel),
        (
            "Delete passkey",
            UiKind::Danger,
            s.busy.is_none().then_some(Msg::Confirm),
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::view as view_fn;
    use super::*;
    use crate::ipc::ok;
    use crate::screens::items::list::tests::item;
    use pvault_native::ipc::{AttachmentView, ErrorCode, FieldView};

    fn view(sensitive: bool) -> ItemView {
        let mut summary = item("i1", "v1", kinds::LOGIN, "Example");
        summary.sensitive = sensitive;
        summary.otp_kind = Some("totp".into());
        ItemView {
            summary,
            fields: vec![
                FieldView {
                    id: "f-user".into(),
                    label: "Username".into(),
                    kind: kinds::USERNAME.into(),
                    concealed: false,
                    value: Some("someone".into()),
                },
                FieldView {
                    id: "f-pw".into(),
                    label: "Password".into(),
                    kind: kinds::PASSWORD.into(),
                    concealed: true,
                    value: None,
                },
                FieldView {
                    id: "f-otp".into(),
                    label: "One-time code".into(),
                    kind: kinds::OTP.into(),
                    concealed: true,
                    value: None,
                },
            ],
            attachments: vec![AttachmentView {
                id: "att1".into(),
                name: "scan.pdf".into(),
                size: 2048,
                mime: None,
                added_ms: 0,
            }],
            field_corrections: Vec::new(),
        }
    }

    fn passkey(id: &str, label: Option<&str>) -> PasskeyView {
        PasskeyView {
            credential_id_b64: id.into(),
            rp_id: "pk.example.com".into(),
            user_name: "alice@example.com".into(),
            user_display_name: Some("Alice".into()),
            label: label.map(Into::into),
            created_at: 1_766_016_000_000,
            last_used_at: None,
        }
    }

    fn with_passkeys() -> State {
        let mut s = State::new(view(false), 0);
        update(
            &mut s,
            Msg::Passkeys(ok(Reply::Passkeys(vec![
                passkey("AQ", None),
                passkey("Ag", Some("Laptop")),
            ]))),
            0,
        );
        s
    }

    #[test]
    fn passkeys_list_and_rename_the_label_only() {
        let mut s = with_passkeys();
        assert_eq!(s.passkeys.as_ref().map(Vec::len), Some(2));
        let (site, user) = passkey_names(&s.passkeys.as_ref().unwrap()[0]);
        assert_eq!(site, "pk.example.com");
        assert_eq!(user, "alice@example.com (Alice)");
        assert_eq!(day(Some(1_766_016_000_000)), "2025-12-18");
        assert_eq!(day(None), "never");
        // Rename starts from the current label.
        assert!(matches!(
            update(&mut s, Msg::RenamePasskey("Ag".into()), 0),
            Effect::Focus(PASSKEY_LABEL_INPUT)
        ));
        assert_eq!(s.renaming, Some(("Ag".into(), "Laptop".into())));
        update(&mut s, Msg::PasskeyLabel("x".repeat(129)), 0);
        assert!(update(&mut s, Msg::SaveLabel, 0).requests().is_empty());
        assert!(s.error.as_deref().unwrap().contains("128"));
        update(&mut s, Msg::PasskeyLabel(" Work laptop ".into()), 0);
        let e = update(&mut s, Msg::SaveLabel, 0);
        let reqs = e.request_list();
        let [
            Request::PasskeyRename {
                item,
                credential_id,
                label,
            },
        ] = reqs.as_slice()
        else {
            panic!("{reqs:?}")
        };
        assert_eq!(
            (item.as_str(), credential_id.as_str(), label.as_str()),
            ("i1", "Ag", "Work laptop")
        );
        let m = e
            .answer(ok(Reply::ItemSaved {
                item: "i1".into(),
                revision: 2,
            }))
            .unwrap();
        let e = update(&mut s, m, 0);
        assert_eq!(e.requests(), ["passkey_list"]);
        assert!(s.renaming.is_none() && s.busy.is_none());
    }

    #[test]
    fn passkey_delete_asks_first_and_reports_daemon_codes() {
        let mut s = with_passkeys();
        assert!(
            update(&mut s, Msg::AskDeletePasskey("AQ".into()), 0)
                .requests()
                .is_empty()
        );
        assert_eq!(s.confirm, Some(Confirm::DeletePasskey("AQ".into())));
        // Cancel: nothing sent.
        update(&mut s, Msg::Cancel, 0);
        assert!(s.confirm.is_none());
        update(&mut s, Msg::AskDeletePasskey("AQ".into()), 0);
        let e = update(&mut s, Msg::Confirm, 0);
        let reqs = e.request_list();
        assert!(matches!(
            reqs.as_slice(),
            [Request::PasskeyDelete { item, credential_id }] if item == "i1" && credential_id == "AQ"
        ));
        // The D66 verification was cancelled: no banner.
        let m = e
            .answer(Err(UiError::with_code(ErrorCode::Cancelled, "cancelled")))
            .unwrap();
        update(&mut s, m, 0);
        assert!(s.error.is_none() && s.busy.is_none());
        update(&mut s, Msg::AskDeletePasskey("AQ".into()), 0);
        let m = update(&mut s, Msg::Confirm, 0)
            .answer(Err(UiError::with_code(
                ErrorCode::NotFound,
                "passkey_no_credential",
            )))
            .unwrap();
        update(&mut s, m, 0);
        assert!(s.error.as_deref().unwrap().contains("isn't in this login"));
        // An older daemon: no section, no error.
        let mut s = State::new(view(false), 0);
        update(
            &mut s,
            Msg::Passkeys(Err(UiError::with_code(ErrorCode::NotImplemented, "x"))),
            0,
        );
        assert!(s.passkeys.is_none() && s.error.is_none());
    }

    fn otp_reply(code: &str, remaining: u32) -> Outcome {
        ok(Reply::Otp {
            code: SecretField::from_str_copy(code),
            period_seconds: 30,
            remaining_seconds: remaining,
            clear_after_seconds: 45,
        })
    }

    #[test]
    fn urls_show_the_matchers_preview_and_delete_asks_in_a_dialog() {
        let mut v = view(false);
        v.summary.url_entries = vec![pvault_native::ipc::UrlEntryView {
            value: "https://git.example.com".into(),
            mode: "host".into(),
            cert_sha256: Vec::new(),
        }];
        let mut s = State::new(v, 0);
        assert_eq!(s.previews.len(), 1);
        let p = &s.previews[0];
        assert!(p.iter().any(|(_, m)| *m == Mark::Offered));
        assert!(p.iter().any(|(_, m)| *m == Mark::NotOffered));
        let info = Info {
            trash_days: Some(30),
            vault: "",
            icon: None,
        };
        let _: Element<'_, Msg> = overlay(&s, view_fn(&s, info, 0));
        s.view.summary.trashed = true;
        update(&mut s, Msg::AskDeleteForever, 0);
        assert_eq!(s.confirm, Some(Confirm::DeleteForever));
        let _: Element<'_, Msg> = overlay(&s, view_fn(&s, info, 0));
    }

    #[test]
    fn reveal_and_copy_go_through_the_daemon() {
        let mut s = State::new(view(false), 0);
        let e = update(&mut s, Msg::Reveal("f-pw".into()), 0);
        match e.request_list()[..] {
            [Request::RevealField { item, field }] => {
                assert_eq!((item.as_str(), field.as_str()), ("i1", "f-pw"));
            }
            _ => panic!("{e:?}"),
        }
        let m = e
            .answer(ok(Reply::Secret {
                value: SecretField::from_str_copy("synthetic-pw"),
                clear_after_seconds: 45,
            }))
            .unwrap();
        update(&mut s, m, 0);
        assert_eq!(s.revealed["f-pw"].expose(), "synthetic-pw");
        update(&mut s, Msg::Hide("f-pw".into()), 0);
        assert!(s.revealed.is_empty());

        let e = update(&mut s, Msg::Copy("f-pw".into()), 0);
        assert_eq!(e.requests(), ["copy_field"]);
        let m = e
            .answer(ok(Reply::Copy {
                value: SecretField::from_str_copy("synthetic-pw"),
                clear_after_seconds: 30,
            }))
            .unwrap();
        let e = update(&mut s, m, 0);
        assert!(format!("{e:?}").contains("Copy(..)"), "{e:?}");
        assert!(format!("{e:?}").contains("Password copied"), "{e:?}");
    }

    #[test]
    fn a_cancelled_reauth_is_not_an_error() {
        let mut s = State::new(view(true), 0);
        let e = update(&mut s, Msg::Reveal("f-pw".into()), 0);
        let m = e
            .answer(Err(UiError::with_code(ErrorCode::Cancelled, "no")))
            .unwrap();
        update(&mut s, m, 0);
        assert!(s.error.is_none());
        assert!(s.revealed.is_empty());
    }

    #[test]
    fn totp_counts_down_and_refreshes_unless_sensitive() {
        let mut s = State::new(view(false), 0);
        let now = 1_000_000;
        let e = update(&mut s, Msg::ShowOtp, now);
        assert_eq!(e.requests(), ["otp"]);
        let m = e.answer(otp_reply("123456", 12)).unwrap();
        update(&mut s, m, now);
        let o = s.otp.as_ref().unwrap();
        assert_eq!(o.remaining(now), 12);
        assert_eq!(o.remaining(now + 2_500), 10, "partial seconds round up");
        assert_eq!(o.remaining(now + 20_000), 0);
        // Expiry of an old generation does nothing.
        assert!(
            update(&mut s, Msg::OtpExpired(0), now)
                .requests()
                .is_empty()
        );
        let g = s.otp_generation;
        assert_eq!(
            update(&mut s, Msg::OtpExpired(g), now + 12_000).requests(),
            ["otp"]
        );

        let mut s = State::new(view(true), 0);
        let m = update(&mut s, Msg::ShowOtp, now)
            .answer(otp_reply("654321", 3))
            .unwrap();
        update(&mut s, m, now);
        let g = s.otp_generation;
        assert!(
            update(&mut s, Msg::OtpExpired(g), now)
                .requests()
                .is_empty()
        );
        assert!(s.otp.is_none(), "sensitive: no silent re-prompting");

        // Copying the code doesn't show it.
        let mut s = State::new(view(false), 0);
        let m = update(&mut s, Msg::CopyOtp, now)
            .answer(otp_reply("111222", 20))
            .unwrap();
        let e = update(&mut s, m, now);
        assert!(format!("{e:?}").contains("Copy(..)"));
        assert!(
            format!("{e:?}").contains("Clears in 45 s"),
            "the daemon's clipboard time: {e:?}"
        );
        assert!(s.otp.is_none());
    }

    /// Audit run 1, C3: the daemon's rename record shows a notice; "Keep this name" asks the
    /// daemon to forget it, and the notice goes once it agrees.
    #[test]
    fn rename_notice_and_keep_this_name() {
        let mut s = State::new(view(false), 0);
        assert!(s.rename.is_none());
        let notice = RenameNoticeView {
            before: "Dummy bank".into(),
            by: "another app".into(),
        };
        update(
            &mut s,
            Msg::RenameNotice(ok(Reply::RenameNotice(Some(notice.clone())))),
            0,
        );
        assert_eq!(s.rename.as_ref(), Some(&notice));
        assert_eq!(
            update(&mut s, Msg::KeepName, 0).requests(),
            ["acknowledge_rename"]
        );
        update(&mut s, Msg::KeptName(ok(Reply::Ok)), 0);
        assert!(s.rename.is_none());
        // No record (or an older daemon): no notice.
        update(&mut s, Msg::RenameNotice(ok(Reply::RenameNotice(None))), 0);
        assert!(s.rename.is_none());
    }

    #[test]
    fn delete_forever_only_from_the_trash_and_after_confirming() {
        let mut s = State::new(view(false), 0);
        update(&mut s, Msg::AskDeleteForever, 0);
        assert!(s.confirm.is_none());
        s.view.summary.trashed = true;
        update(&mut s, Msg::AskDeleteForever, 0);
        let e = update(&mut s, Msg::Confirm, 0);
        assert_eq!(e.requests(), ["delete_item"]);
    }

    #[test]
    fn attachments_add_with_progress_save_and_remove() {
        let mut s = State::new(view(false), 0);
        update(&mut s, Msg::TypeAddPath, 0);
        update(&mut s, Msg::Path("relative.txt".into()), 0);
        assert!(update(&mut s, Msg::SubmitPath, 0).requests().is_empty());
        assert!(s.error.is_some());
        update(&mut s, Msg::TypeAddPath, 0);
        update(&mut s, Msg::Path("/tmp/synthetic.bin".into()), 0);
        let e = update(&mut s, Msg::SubmitPath, 0);
        let id = match e.request_list()[..] {
            [
                Request::AddAttachment {
                    path, transfer_id, ..
                },
            ] => {
                assert_eq!(path, "/tmp/synthetic.bin");
                *transfer_id
            }
            _ => panic!("{e:?}"),
        };
        update(&mut s, Msg::Progress(id + 99, 5, 10), 0);
        assert_eq!(
            s.transfer.as_ref().unwrap().done,
            0,
            "other transfers ignored"
        );
        update(&mut s, Msg::Progress(id, 5, 10), 0);
        assert_eq!(s.transfer.as_ref().unwrap().done, 5);
        let m = e
            .answer(ok(Reply::ItemSaved {
                item: "i1".into(),
                revision: 2,
            }))
            .unwrap();
        update(&mut s, m, 0);
        assert!(s.transfer.is_none() && s.busy.is_none());

        // No file dialog on this desktop: the path field, with a place already filled in.
        update(&mut s, Msg::AskSaveAttachment("att1".into()), 0);
        assert!(s.choosing && s.path_ask.is_none());
        let ask = PathAsk::Save("att1".into(), "~/Downloads/scan.pdf".into());
        update(
            &mut s,
            Msg::FileChosen("i1".into(), ask, Err("no portal".into())),
            0,
        );
        assert_eq!(
            s.path_ask,
            Some(PathAsk::Save("att1".into(), "~/Downloads/scan.pdf".into()))
        );
        let e = update(&mut s, Msg::SubmitPath, 0);
        match e.request_list()[..] {
            [
                Request::SaveAttachment {
                    attachment, path, ..
                },
            ] => {
                assert_eq!(attachment, "att1");
                assert!(path.ends_with("/Downloads/scan.pdf") && path.starts_with('/'));
            }
            _ => panic!("{e:?}"),
        }
        s.busy = None;
        update(&mut s, Msg::AskRemoveAttachment("att1".into()), 0);
        assert_eq!(
            update(&mut s, Msg::Confirm, 0).requests(),
            ["remove_attachment"]
        );
    }

    /// The system's file dialog: a chosen file is sent at once, cancelling does nothing, and an
    /// answer for an item that isn't open any more is dropped.
    #[test]
    fn a_file_from_the_dialog_is_attached() {
        let mut s = State::new(view(false), 0);
        let e = update(&mut s, Msg::AskAddAttachment, 0);
        assert!(matches!(e, Effect::Task(_)));
        assert!(
            matches!(update(&mut s, Msg::AskAddAttachment, 0), Effect::None),
            "one dialog at a time"
        );
        let add = || PathAsk::Add(String::new());
        update(
            &mut s,
            Msg::FileChosen("i1".into(), add(), Ok(Chosen::Cancelled)),
            0,
        );
        assert!(!s.choosing && s.path_ask.is_none() && s.error.is_none());
        let file = || Ok(Chosen::Path("/tmp/synthetic scan.pdf".into()));
        let e = update(&mut s, Msg::FileChosen("other".into(), add(), file()), 0);
        assert!(e.requests().is_empty());
        let e = update(&mut s, Msg::FileChosen("i1".into(), add(), file()), 0);
        assert!(
            matches!(e.request_list()[..], [Request::AddAttachment { path, .. }] if path == "/tmp/synthetic scan.pdf")
        );
    }

    #[test]
    fn websites_open_only_web_addresses() {
        let mut it = item("i", "v1", kinds::LOGIN, "X");
        it.urls = vec!["https://shop.example.com/login".into()];
        let open = |it: &ItemSummary| -> Vec<Option<String>> {
            websites_of(it).into_iter().map(|w| w.open).collect()
        };
        assert_eq!(open(&it), [Some("https://shop.example.com/login".into())]);
        let entry = |value: &str, mode: &str| pvault_native::ipc::UrlEntryView {
            value: value.into(),
            mode: mode.into(),
            cert_sha256: Vec::new(),
        };
        it.url_entries = vec![
            entry("shop.example.com", "domain"),
            entry("http://192.0.2.1:8080/", "host+port"),
            entry(r"https://.*\.example\.com", "regex"),
            entry("com.example.app", "android_app"),
            entry("file:///etc/passwd", "host"),
            entry("javascript:alert(1)", "host"),
            entry("intranet", "host"),
        ];
        assert_eq!(
            open(&it),
            [
                Some("https://shop.example.com".into()),
                Some("http://192.0.2.1:8080/".into()),
                None,
                None,
                None,
                None,
                None,
            ]
        );
        assert_eq!(websites_of(&it)[0].rule, Some("domain"));
    }

    #[test]
    fn copy_address_says_so() {
        let mut s = State::new(view(false), 0);
        let e = update(
            &mut s,
            Msg::CopyAddress("https://shop.example.com".into()),
            0,
        );
        assert!(e.has("Copy"), "{e:?}");
        assert!(e.has("Address copied."), "{e:?}");
    }

    const RSA_1024: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQDO0x4NfBKqcF0TgCEs0gbKtrnCzQDZlDzTQT4jqKr3HeT9iWD85+6Lo4DHortxV5fsz7nixhNunLzkNp7HD/FmuOFeTCGzA3PCYNe/zw6wdWcoswih2D/LrS/auK5G7LaEhWIFTsCemHyyULVFpiK/vNxxymetlZKXHdQms6wpMw== test";
    const RSA_2048: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCGNjK0zMemOGSl8CGhUIFWuVBHKXldXGNGH2rqiLpQvnJrcEZ0bKzcFhXvERp0XUF5xgpEjYMue2jFQyJCp3IXTKikhD9wF5GWTEVyvxrsmQtK/J1NfsN17Pdf+BAfndgYZeg+UmMnyclwyqI61illQyS9CFAASxG9e/DtA2cYBqFuMFhc9LscO4DkOEu1Vomlic1biHTjroeiW/Dp2uECOqMyv/Jr7klf6Uwvgeq02yV3NUZQvcx4YgsNKBBKHtr1JIPlTJ47YNJbziAzk1z2p1C1r7Bu2uDh30NAMLulGt3gXmJMPrMt8o0dRfiQkpxe/zGA+qahqIHN8J7J9D99 test";

    #[test]
    fn keys_the_agent_does_not_serve_say_so() {
        assert!(!offered_to_ssh(RSA_1024));
        assert!(offered_to_ssh(RSA_2048));
        assert!(offered_to_ssh(""), "no key yet: nothing to warn about");
        let mut v = view(false);
        v.summary.kind = kinds::SSH_KEY.into();
        v.fields = vec![FieldView {
            id: "f-pub".into(),
            label: "Public key".into(),
            kind: kinds::SSH_PUBLIC_KEY.into(),
            concealed: false,
            value: Some(RSA_1024.into()),
        }];
        assert!(State::new(v.clone(), 0).not_offered_to_ssh());
        v.fields[0].value = Some(RSA_2048.into());
        assert!(!State::new(v, 0).not_offered_to_ssh());
    }

    #[test]
    fn unarchive_and_a_closed_account() {
        let mut v = view(false);
        v.summary.archived = true;
        let mut s = State::new(v, 0);
        let e = update(&mut s, Msg::Unarchive, 0);
        assert!(matches!(e.request_list()[..], [Request::UnarchiveItem { item }] if item == "i1"));
        let m = e.answer(ok(Reply::Ok)).unwrap();
        assert!(update(&mut s, m, 0).has("Taken out of the archive."));
        // Its account was closed: it only comes back to be rotated, and the banner offers that.
        let m = update(&mut s, Msg::Unarchive, 0)
            .answer(Err(UiError::with_code(
                ErrorCode::Rotation,
                "wrong_rotation_state",
            )))
            .unwrap();
        update(&mut s, m, 0);
        assert!(s.closed_account && s.error.is_none());
        let _ = view_fn(&s, Info::default(), 0);
        let e = update(&mut s, Msg::Reopen, 0);
        assert_eq!(e.requests(), ["rotation_action"]);
    }

    #[test]
    fn field_corrections_listed_and_removed() {
        let mut v = view(false);
        v.field_corrections = vec![pvault_native::ipc::FieldCorrectionView {
            id: "Y29ycmVjdGlvbi0wMDAwMQ".into(),
            kind: "ignore".into(),
            host: "bank.example.test".into(),
            label: String::new(),
            ordinal: 1,
            created_ms: 0,
        }];
        let mut s = State::new(v, 0);
        assert_eq!(correction_text("", 1, "ignore"), "field 2 → Don't fill");
        assert_eq!(
            correction_text("numer klienta", 0, "username"),
            "\"numer klienta\" → Username"
        );
        assert_eq!(correction_kind_label("later"), "Unknown (newer app)");
        update(
            &mut s,
            Msg::AskRemoveCorrection("Y29ycmVjdGlvbi0wMDAwMQ".into()),
            0,
        );
        assert_eq!(
            update(&mut s, Msg::Confirm, 0).requests(),
            ["remove_field_correction"]
        );
    }

    #[test]
    fn header_meta_and_tags() {
        let day = 86_400_000;
        let now = 100 * day;
        assert_eq!(edited_ago(now - 20_000, now), "edited just now");
        assert_eq!(edited_ago(now - 5 * 60_000, now), "edited 5 min ago");
        assert_eq!(edited_ago(now - 3 * 3_600_000, now), "edited 3 h ago");
        assert_eq!(edited_ago(now - day - 1, now), "edited yesterday");
        assert_eq!(edited_ago(now - 3 * day, now), "edited 3 days ago");
        assert_eq!(edited_ago(0, 1_794_746_096_000), "edited 1970-01-01");
        let mut it = item("i", "v1", kinds::LOGIN, "Forge");
        it.updated_ms = now - 3 * day;
        assert_eq!(meta_line(&it, "", now), "Login · edited 3 days ago");
        assert_eq!(
            meta_line(&it, "Work", now),
            "Login · Work · edited 3 days ago"
        );
        assert!(tags::<Msg>(&it).is_none());
        it.sensitive = true;
        assert!(tags::<Msg>(&it).is_some());
    }

    #[test]
    fn more_menu_closes_on_actions_but_not_on_replies() {
        let mut s = State::new(view(false), 0);
        update(&mut s, Msg::ToggleMenu, 0);
        assert!(s.menu_open);
        update(&mut s, Msg::Done(Op::Restore, ok(Reply::Ok)), 0);
        assert!(s.menu_open, "a late reply doesn't close it");
        let e = update(&mut s, Msg::Trash, 0);
        assert_eq!(e.requests(), ["trash_item"]);
        assert!(!s.menu_open);
        update(&mut s, Msg::ToggleMenu, 0);
        update(&mut s, Msg::CloseMenu, 0);
        assert!(!s.menu_open);
    }

    /// Secrets stay hidden until asked: a fresh pane has nothing revealed and no code shown, and
    /// the view builds for every field shape (concealed, OTP, notes, custom, URLs, history).
    #[test]
    fn secrets_hidden_until_asked() {
        let mut v = view(true);
        v.fields.push(FieldView {
            id: "notes".into(),
            label: "Notes".into(),
            kind: "text".into(),
            concealed: false,
            value: Some("ąę".into()),
        });
        v.fields.push(FieldView {
            id: "cf:1".into(),
            label: "PIN".into(),
            kind: "hidden".into(),
            concealed: true,
            value: None,
        });
        v.summary.url_entries = vec![pvault_native::ipc::UrlEntryView {
            value: "https://git.example.com/login".into(),
            mode: "domain".into(),
            cert_sha256: vec![],
        }];
        v.summary.needs_rotation = true;
        let mut s = State::new(v, 0);
        assert!(s.revealed.is_empty() && s.otp.is_none() && s.history_revealed.is_empty());
        let _: Element<'_, Msg> = super::view(&s, Info::default(), 0);
        s.menu_open = true;
        s.history_open = true;
        s.history = Some(vec![]);
        let _: Element<'_, Msg> = super::view(&s, Info::default(), 0);
        let _: Element<'_, Msg> = loading(&s.view.summary, Info::default(), 0);
    }

    #[test]
    fn history_loads_once_and_reveals_by_index() {
        let mut s = State::new(view(false), 0);
        let e = update(&mut s, Msg::ToggleHistory, 0);
        assert_eq!(e.requests(), ["password_history"]);
        let m = e
            .answer(ok(Reply::PasswordHistory(vec![HistoryEntryView {
                index: 0,
                retired_ms: 1,
                reason: "edited".into(),
                via: Some("manual".into()),
            }])))
            .unwrap();
        update(&mut s, m, 0);
        assert_eq!(s.history.as_ref().unwrap().len(), 1);
        update(&mut s, Msg::ToggleHistory, 0);
        assert!(
            update(&mut s, Msg::ToggleHistory, 0).requests().is_empty(),
            "cached"
        );
        let e = update(&mut s, Msg::RevealHistory(0), 0);
        assert!(matches!(
            e.request_list()[..],
            [Request::RevealHistoryPassword { index: 0, .. }]
        ));
        // Revealed, then the page is left: nothing stays in clear for the next visit.
        s.history_revealed
            .insert(0, SecretInput::new("synthetic".into()));
        update(&mut s, Msg::ToggleHistory, 0);
        assert!(s.history_revealed.is_empty());
    }
}
