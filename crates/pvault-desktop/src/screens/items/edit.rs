//! Create and edit items of every type the daemon takes (login, secure note, card, identity, ssh
//! key; keyring secrets are view-only), with custom fields, tags, the D24 sensitive flag, and per-URL
//! match rules with a live preview (url-matching §3, the core matcher's `preview`).
//!
//! **Edit semantics** (`Request::UpdateItem`): the draft carries the full field list. A concealed
//! field the user didn't touch is sent with `keep = true` and an empty value, so editing never needs
//! a reveal; a field left out is deleted; `keep_notes` keeps the stored notes. Values the user typed
//! stay in zeroizing buffers ([`SecretInput`]) until they are copied into the request.

use std::sync::OnceLock;

use iced::alignment::Vertical;
use iced::widget::text::Wrapping;
use iced::widget::{Space, column, container, pick_list, row, text_editor, text_input};
use iced::{Alignment, Element, Length, Padding, Task};
use pvault_core::formfill::template::{own_field_fills, parse_site};
use pvault_core::matcher::{
    Lint, Matcher, MatcherConfig, Outcome as MatchOutcome, UrlEntry, WebMode, lint_regex,
    normalise, registrable_domain, validate_entry,
};
use pvault_core::model::FieldKind;
use pvault_native::ipc::{
    AttachmentView, ErrorCode, FieldDraft, ItemDraft, ItemView, Reply, Request, SecretField,
    UrlEntryView, kinds,
};
use pvault_ui::blocks;
use pvault_ui::widget::ButtonSize;
use pvault_ui::{ButtonKind as UiKind, Field};
use zeroize::Zeroizing;

use super::generator;
use super::list::{type_icon, type_label};
use super::mode_label;
use crate::ipc::{Effect, Outcome};
use crate::secret_input::SecretInput;
use pvault_ui::widget as ui;
use pvault_ui::{Icon, icons};
use pvault_ui::{Tone, color, size, space};

/// The title field (focused on open).
pub const TITLE_INPUT: &str = "item-edit-title";

/// Longest title (data-model §2.3).
pub const MAX_TITLE: usize = 256;

/// What the form saves to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// A new item in this vault.
    New {
        /// Vault id.
        vault: String,
    },
    /// An edit of this item.
    Edit {
        /// Item id.
        item: String,
        /// The revision the edit started from.
        base_revision: u64,
    },
}

/// A field's value in the form.
pub enum Value {
    /// The stored (concealed) value, untouched: sent as `keep`.
    Kept,
    /// Typed on one line.
    Text(SecretInput),
    /// Typed on several lines (note body, private key).
    Multi(text_editor::Content),
}

impl Value {
    fn is_empty(&self) -> bool {
        match self {
            Self::Kept => false,
            Self::Text(v) => v.expose().trim().is_empty(),
            Self::Multi(c) => Zeroizing::new(c.text()).trim().is_empty(),
        }
    }
}

/// One field in the form.
pub struct FieldEdit {
    /// The stored field's id (`None` = new).
    pub id: Option<String>,
    /// Label.
    pub label: String,
    /// Field kind ([`kinds`]).
    pub kind: String,
    /// Masked by default.
    pub concealed: bool,
    /// Derived by the daemon (ssh public key, fingerprint, type): shown, never sent.
    pub readonly: bool,
    /// The value.
    pub value: Value,
    /// A masked value is shown while typing.
    pub show: bool,
}

/// How the matcher treats one sample URL in the preview.
pub use pvault_ui::blocks::Offer as Mark;

/// One URL entry in the form.
pub struct UrlEdit {
    /// As typed.
    pub value: String,
    /// Wire mode (`"host"`, …, or `"android_app"`).
    pub mode: String,
    /// Android pins, kept as they are.
    pub cert_sha256: Vec<String>,
    /// Live preview: sample URL → outcome.
    pub preview: Vec<(String, Mark)>,
    /// Why the entry is inert, if it is.
    pub error: Option<String>,
    /// D39: the bare host of a `www.` host-mode entry not listed yet ("Also use on …").
    pub bare_sibling: Option<String>,
    /// Regex mode: the core's lints of a valid pattern (warnings, url-matching §6). A regex entry
    /// has no preview list: the editor only says whether the pattern is valid.
    pub lints: Vec<Lint>,
}

/// The common notes.
pub enum Notes {
    /// Stored notes kept (`keep_notes`).
    Kept,
    /// Edited.
    Edit(text_editor::Content),
}

/// A choice in the URL rule picker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModeChoice(pub &'static str);

impl std::fmt::Display for ModeChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(mode_label(self.0))
    }
}

/// The web rules, default first (D7).
pub const MODES: [ModeChoice; 6] = [
    ModeChoice("host"),
    ModeChoice("host+port"),
    ModeChoice("domain"),
    ModeChoice("prefix"),
    ModeChoice("regex"),
    ModeChoice("never"),
];

/// A custom field kind in the "Add field" picker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CustomKind(pub &'static str);

impl std::fmt::Display for CustomKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self.0 {
            kinds::CUSTOM_TEXT => "Text",
            kinds::CUSTOM_HIDDEN => "Hidden text",
            kinds::CUSTOM_URL => "URL",
            kinds::CUSTOM_EMAIL => "Email",
            kinds::CUSTOM_PHONE => "Phone",
            kinds::CUSTOM_DATE => "Date",
            kinds::CUSTOM_NUMBER => "Number",
            kinds::ID_EMAIL => "Another email",
            kinds::ID_PHONE => "Another phone",
            other => other,
        })
    }
}

/// Custom field kinds (data-model §2.3 `CustomField`).
pub const CUSTOM_KINDS: [CustomKind; 7] = [
    CustomKind(kinds::CUSTOM_TEXT),
    CustomKind(kinds::CUSTOM_HIDDEN),
    CustomKind(kinds::CUSTOM_URL),
    CustomKind(kinds::CUSTOM_EMAIL),
    CustomKind(kinds::CUSTOM_PHONE),
    CustomKind(kinds::CUSTOM_DATE),
    CustomKind(kinds::CUSTOM_NUMBER),
];

/// The ssh-agent confirmation choices (D46).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfirmChoice(pub &'static str);

impl std::fmt::Display for ConfirmChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self.0 {
            "per_session" => "Once per unlock",
            _ => "Every use (touch the security key)",
        })
    }
}

const CONFIRMS: [ConfirmChoice; 2] = [ConfirmChoice("each_use"), ConfirmChoice("per_session")];

/// Masked in the form.
pub fn concealed_kind(kind: &str) -> bool {
    matches!(
        kind,
        kinds::PASSWORD
            | kinds::OTP
            | kinds::NOTE_BODY
            | kinds::CARD_NUMBER
            | kinds::CARD_CVV
            | kinds::CARD_PIN
            | kinds::SSH_PRIVATE_KEY
            | kinds::SSH_PASSPHRASE
            | kinds::KEYRING_SECRET_VALUE
            | kinds::CUSTOM_HIDDEN
            | kinds::ID_NATIONAL_ID
            | kinds::ID_PASSPORT_NO
            | kinds::ID_LICENCE_NO
    )
}

fn multiline_kind(kind: &str) -> bool {
    matches!(kind, kinds::NOTE_BODY | kinds::SSH_PRIVATE_KEY)
}

fn readonly_kind(kind: &str) -> bool {
    matches!(
        kind,
        kinds::SSH_PUBLIC_KEY | kinds::SSH_FINGERPRINT | kinds::SSH_KEY_TYPE | kinds::RECIPE_SITE
    )
}

fn is_custom(kind: &str) -> bool {
    kind.starts_with("custom_")
}

/// The fields a new item of `kind` starts with: `(label, kind, initial value)`.
pub fn template(kind: &str) -> Vec<(&'static str, &'static str, &'static str)> {
    match kind {
        kinds::LOGIN => vec![
            ("Username", kinds::USERNAME, ""),
            ("Password", kinds::PASSWORD, ""),
        ],
        kinds::SECURE_NOTE => vec![("Note", kinds::NOTE_BODY, "")],
        kinds::CARD => vec![
            ("Cardholder", kinds::CARD_HOLDER, ""),
            ("Number", kinds::CARD_NUMBER, ""),
            ("Expiry month (1–12)", kinds::CARD_EXP_MONTH, ""),
            ("Expiry year", kinds::CARD_EXP_YEAR, ""),
            ("Security code", kinds::CARD_CVV, ""),
            ("PIN", kinds::CARD_PIN, ""),
            ("Brand", kinds::CARD_BRAND, ""),
        ],
        kinds::IDENTITY => vec![
            ("Title (Mr, Ms, Dr)", kinds::ID_HONORIFIC, ""),
            ("Given name", kinds::ID_GIVEN_NAME, ""),
            ("Middle name", kinds::ID_MIDDLE_NAME, ""),
            ("Family name", kinds::ID_FAMILY_NAME, ""),
            ("Birth date (YYYY-MM-DD)", kinds::ID_BIRTH_DATE, ""),
            ("Email", kinds::ID_EMAIL, ""),
            ("Phone", kinds::ID_PHONE, ""),
            ("Company", kinds::ID_COMPANY, ""),
            ("Address", kinds::ID_ADDRESS_LINE1, ""),
            ("Address line 2", kinds::ID_ADDRESS_LINE2, ""),
            ("City", kinds::ID_CITY, ""),
            ("Region", kinds::ID_REGION, ""),
            ("Postal code", kinds::ID_POSTAL_CODE, ""),
            ("Country (2 letters)", kinds::ID_COUNTRY, ""),
            ("National id", kinds::ID_NATIONAL_ID, ""),
            ("Passport number", kinds::ID_PASSPORT_NO, ""),
            ("Driving licence", kinds::ID_LICENCE_NO, ""),
        ],
        kinds::SSH_KEY => vec![
            ("Private key (OpenSSH)", kinds::SSH_PRIVATE_KEY, ""),
            ("Key passphrase", kinds::SSH_PASSPHRASE, ""),
            ("Comment", kinds::SSH_COMMENT, ""),
            ("Offer to ssh-agent", kinds::SSH_AGENT_EXPOSE, "true"),
            ("Approve", kinds::SSH_AGENT_CONFIRM, "each_use"),
            (
                "Allow forwarded agents",
                kinds::SSH_AGENT_ALLOW_FORWARDED,
                "false",
            ),
        ],
        _ => Vec::new(),
    }
}

/// The item types a user can create here.
pub const CREATABLE: [&str; 5] = [
    kinds::LOGIN,
    kinds::SECURE_NOTE,
    kinds::CARD,
    kinds::IDENTITY,
    kinds::SSH_KEY,
];

/// State.
pub struct State {
    /// Where it saves.
    pub target: Target,
    /// Item type.
    pub kind: String,
    /// Title.
    pub title: String,
    /// Favourite.
    pub favorite: bool,
    /// D24.
    pub sensitive: bool,
    /// Tags, comma-separated.
    pub tags: String,
    /// Fields.
    pub fields: Vec<FieldEdit>,
    /// URLs (logins).
    pub urls: Vec<UrlEdit>,
    /// Notes.
    pub notes: Notes,
    /// Saving.
    pub busy: bool,
    /// Last error from the daemon.
    pub error: Option<String>,
    /// Why the form can't be saved yet ([`State::draft`]), shown at the field it is about.
    pub invalid: Option<String>,
    /// The save hit a newer revision (api.md §5.5).
    pub conflict: bool,
    /// The generator, open for field `.0`.
    pub generator: Option<(usize, generator::State)>,
    /// Something was changed since the form opened.
    pub dirty: bool,
    /// The "discard your changes?" dialog is open.
    pub confirm_discard: bool,
    /// The item's attachments (edit only; listed, managed from the item view).
    pub attachments: Vec<AttachmentView>,
    /// The login's stored website icon (edit only): "Remove icon" removes it at once.
    pub icon: IconEdit,
    /// Form fill (D122): the one site it works on, as typed; `None` = every site.
    pub site: Option<String>,
}

/// The stored website icon in the editor (remove only: there is no upload).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IconEdit {
    /// None stored (or not a login).
    None,
    /// One is stored.
    Stored,
    /// `RemoveItemIcon` is running.
    Removing,
    /// Removed in this editor.
    Removed,
}

/// Messages.
#[derive(Debug, Clone)]
pub enum Msg {
    /// Title.
    Title(String),
    /// Favourite.
    Favorite(bool),
    /// Sensitive.
    Sensitive(bool),
    /// Tags.
    Tags(String),
    /// A one-line value.
    FieldText(usize, SecretInput),
    /// A field's label (custom fields).
    FieldLabel(usize, String),
    /// A multi-line value.
    FieldEditor(usize, text_editor::Action),
    /// Show/hide a masked value while typing.
    ToggleShow(usize),
    /// Replace a kept value (start empty).
    Replace(usize),
    /// Reveal a kept value to edit it.
    RevealToEdit(usize),
    /// Its value.
    Revealed(usize, Outcome),
    /// Remove a field.
    RemoveField(usize),
    /// Add a field of this kind.
    AddField(&'static str),
    /// URL text.
    Url(usize, String),
    /// URL rule.
    UrlMode(usize, ModeChoice),
    /// Add a URL.
    AddUrl,
    /// Remove a URL.
    RemoveUrl(usize),
    /// D39: also use on the bare host.
    AlsoBareHost(usize),
    /// Notes text.
    Notes(text_editor::Action),
    /// Replace kept notes.
    ReplaceNotes,
    /// Open the generator for a field.
    Generate(usize),
    /// The generator.
    Gen(generator::Msg),
    /// Save.
    Save,
    /// Save answer (the parent closes the form on success).
    Saved(Outcome),
    /// Cancel or Esc: asks first when something changed (the dialog), closes the dialog if it is
    /// open, else becomes [`Msg::Cancel`].
    AskCancel,
    /// Close the "discard your changes?" dialog.
    KeepEditing,
    /// Cancel (the parent closes the form).
    Cancel,
    /// Form fill: "Works on" every site (`false`) or only on one.
    SiteOnly(bool),
    /// That site.
    Site(String),
    /// "Remove icon": removes the login's stored website icon at once (its own edit).
    RemoveIcon,
    /// Its answer.
    IconRemoved(Outcome),
}

fn matcher() -> &'static Matcher {
    static M: OnceLock<Matcher> = OnceLock::new();
    M.get_or_init(|| Matcher::new(MatcherConfig::bundled()))
}

impl UrlEdit {
    /// An entry with its preview computed.
    pub fn new(value: String, mode: String, cert_sha256: Vec<String>) -> Self {
        let mut u = Self {
            value,
            mode,
            cert_sha256,
            preview: Vec::new(),
            error: None,
            bare_sibling: None,
            lints: Vec::new(),
        };
        u.refresh();
        u
    }

    /// Recomputes the preview and the validation (pure: the core matcher).
    pub fn refresh(&mut self) {
        self.preview.clear();
        self.error = None;
        self.bare_sibling = None;
        self.lints.clear();
        if self.value.trim().is_empty() || self.mode == "android_app" {
            return;
        }
        let entry = UrlEntry::web(self.value.trim(), WebMode::from_wire(&self.mode));
        if let Err(e) = validate_entry(&entry) {
            self.error = Some(format!(
                "Never offered: this entry is invalid ({}).",
                e.code().replace('_', " ")
            ));
        }
        if self.mode == "regex" {
            // Validity and lints only, no preview list (url-matching §6).
            if self.error.is_none() {
                self.lints = lint_regex(self.value.trim());
            }
            return;
        }
        let Ok(n) = normalise(self.value.trim(), true) else {
            return;
        };
        let host = n.host.to_string();
        let scheme = n.scheme.as_str();
        let mut samples = vec![n.canonical()];
        samples.push(format!("{scheme}://{host}:8443/"));
        match registrable_domain(&n.host) {
            Some(rd) if rd != host => {
                samples.push(format!("https://{rd}/"));
                let sib = if host == format!("www.{rd}") {
                    format!("https://login.{rd}/")
                } else {
                    format!("https://www.{rd}/")
                };
                samples.push(sib);
            }
            Some(_) => samples.push(format!("https://sub.{host}/")),
            None => {}
        }
        if scheme == "https" {
            samples.push(format!("http://{host}/"));
        }
        if self.mode == "prefix" {
            samples.push(format!("{}/elsewhere", n.origin_string()));
        }
        samples.dedup();
        let refs: Vec<&str> = samples.iter().map(String::as_str).collect();
        self.preview = matcher()
            .preview(&entry, &refs)
            .into_iter()
            .map(|(u, o)| {
                let m = match o {
                    MatchOutcome::Match { .. } => Mark::Offered,
                    MatchOutcome::Sibling { .. } => Mark::Sibling,
                    MatchOutcome::NoMatch => Mark::NotOffered,
                };
                (u, m)
            })
            .collect();
        if self.mode == "host"
            && let Some(bare) = host.strip_prefix("www.")
            && registrable_domain(&n.host).is_some()
        {
            self.bare_sibling = Some(format!("{scheme}://{bare}"));
        }
    }

    fn host(&self) -> Option<String> {
        normalise(self.value.trim(), true)
            .ok()
            .map(|n| n.host.to_string())
    }
}

fn field(label: &str, kind: &str, value: &str) -> FieldEdit {
    FieldEdit {
        id: None,
        label: label.into(),
        kind: kind.into(),
        concealed: concealed_kind(kind),
        readonly: false,
        value: if multiline_kind(kind) {
            Value::Multi(text_editor::Content::with_text(value))
        } else {
            Value::Text(SecretInput::new(value.into()))
        },
        show: false,
    }
}

impl State {
    /// The index of the password field Ctrl+G generates for, if the form has one.
    pub fn password_field(&self) -> Option<usize> {
        self.fields.iter().position(|f| f.kind == kinds::PASSWORD)
    }

    /// A new item of `kind` in `vault`.
    pub fn new(kind: &str, vault: String) -> Self {
        Self {
            target: Target::New { vault },
            kind: kind.into(),
            title: String::new(),
            favorite: false,
            sensitive: false,
            tags: String::new(),
            fields: template(kind)
                .into_iter()
                .map(|(l, k, v)| field(l, k, v))
                .collect(),
            urls: if kind == kinds::LOGIN {
                vec![UrlEdit::new(String::new(), "host".into(), Vec::new())]
            } else {
                Vec::new()
            },
            notes: Notes::Edit(text_editor::Content::new()),
            busy: false,
            error: None,
            invalid: None,
            conflict: false,
            generator: None,
            dirty: false,
            confirm_discard: false,
            attachments: Vec::new(),
            icon: IconEdit::None,
            site: None,
        }
    }

    /// An edit of `view`.
    pub fn edit(view: &ItemView) -> Self {
        let it = &view.summary;
        let mut notes = Notes::Edit(text_editor::Content::new());
        let mut fields = Vec::new();
        let mut site = None;
        for f in &view.fields {
            let role = super::detail::role(f);
            if it.kind == kinds::IDENTITY && role == kinds::RECIPE_SITE {
                site.clone_from(&f.value);
                continue;
            }
            if role == kinds::NOTES {
                notes = match (&f.value, f.concealed) {
                    (Some(v), false) => Notes::Edit(text_editor::Content::with_text(v)),
                    _ => Notes::Kept,
                };
                continue;
            }
            // A linked recipe row is only kept or removed: its value is another item's.
            let value = if f.concealed || role == kinds::RECIPE_LINK {
                Value::Kept
            } else if multiline_kind(&role) {
                Value::Multi(text_editor::Content::with_text(
                    f.value.as_deref().unwrap_or(""),
                ))
            } else {
                Value::Text(SecretInput::new(f.value.clone().unwrap_or_default()))
            };
            fields.push(FieldEdit {
                id: Some(f.id.clone()),
                label: match &f.value {
                    Some(v) if role == kinds::RECIPE_LINK => format!("{}: {v}", f.label),
                    _ => f.label.clone(),
                },
                concealed: f.concealed || concealed_kind(&role),
                readonly: readonly_kind(&role),
                kind: role,
                value,
                show: false,
            });
        }
        let urls = if it.url_entries.is_empty() {
            it.urls
                .iter()
                .map(|u| UrlEdit::new(u.clone(), "host".into(), Vec::new()))
                .collect()
        } else {
            it.url_entries
                .iter()
                .map(|u| UrlEdit::new(u.value.clone(), u.mode.clone(), u.cert_sha256.clone()))
                .collect()
        };
        Self {
            target: Target::Edit {
                item: it.id.clone(),
                base_revision: it.revision,
            },
            kind: it.kind.clone(),
            title: it.title.clone(),
            favorite: it.favorite,
            sensitive: it.sensitive,
            tags: it.tags.join(", "),
            fields,
            urls,
            notes,
            busy: false,
            error: None,
            invalid: None,
            conflict: false,
            generator: None,
            dirty: false,
            confirm_discard: false,
            attachments: view.attachments.clone(),
            // A local app icon (`app:…`) isn't stored, so there's nothing to remove.
            icon: if it.kind == kinds::LOGIN
                && it.icon.as_deref().is_some_and(|k| !k.starts_with("app:"))
            {
                IconEdit::Stored
            } else {
                IconEdit::None
            },
            site,
        }
    }

    fn item_id(&self) -> Option<&str> {
        match &self.target {
            Target::Edit { item, .. } => Some(item),
            Target::New { .. } => None,
        }
    }

    /// The draft, or why it can't be saved.
    pub fn draft(&self) -> Result<ItemDraft, String> {
        let title = self.title.trim();
        if title.is_empty() {
            return Err("Give it a title.".into());
        }
        if title.chars().count() > MAX_TITLE {
            return Err(format!("The title is longer than {MAX_TITLE} characters."));
        }
        let mut fields = Vec::new();
        for f in &self.fields {
            if f.readonly {
                continue;
            }
            // An empty value means "none": a new empty field isn't created, an emptied one goes.
            if f.value.is_empty() {
                continue;
            }
            let (value, keep) = match &f.value {
                Value::Kept => (SecretField::from_slice(b""), true),
                Value::Text(v) => (v.to_field(), false),
                Value::Multi(c) => (SecretField::from_str_copy(&Zeroizing::new(c.text())), false),
            };
            if is_custom(&f.kind) && f.label.trim().is_empty() {
                return Err("Every custom field needs a label.".into());
            }
            fields.push(FieldDraft {
                id: f.id.clone(),
                label: f.label.trim().to_owned(),
                kind: f.kind.clone(),
                value,
                keep,
            });
        }
        if self.kind == kinds::SSH_KEY && !fields.iter().any(|f| f.kind == kinds::SSH_PRIVATE_KEY) {
            return Err("Paste the private key (the whole OpenSSH file).".into());
        }
        if self.kind == kinds::FORM_RECIPE
            && !fields
                .iter()
                .any(|f| f.id.as_deref().is_some_and(|i| i.starts_with("row:")))
        {
            return Err("A recipe needs a row. Move it to the trash to remove it.".into());
        }
        if let Some(typed) = &self.site {
            if !matches!(parse_site(typed), Ok(Some(_))) {
                return Err(NEED_SITE.into());
            }
            fields.push(FieldDraft {
                id: Some(kinds::RECIPE_SITE.into()),
                label: String::new(),
                kind: kinds::RECIPE_SITE.into(),
                value: SecretField::from_str_copy(typed.trim()),
                keep: false,
            });
        }
        let entries: Vec<UrlEntryView> = self
            .urls
            .iter()
            .filter(|u| !u.value.trim().is_empty())
            .map(|u| UrlEntryView {
                value: u.value.trim().to_owned(),
                mode: u.mode.clone(),
                cert_sha256: u.cert_sha256.clone(),
            })
            .collect();
        let (notes, keep_notes) = match &self.notes {
            Notes::Kept => (None, true),
            Notes::Edit(c) => {
                let t = Zeroizing::new(c.text());
                let t = t.trim_end();
                (
                    (!t.is_empty()).then(|| SecretField::from_str_copy(t)),
                    false,
                )
            }
        };
        let mut tags: Vec<String> = Vec::new();
        for t in self
            .tags
            .split(',')
            .map(str::trim)
            .filter(|t| !t.is_empty())
        {
            if !tags.iter().any(|x| x.to_lowercase() == t.to_lowercase()) {
                tags.push(t.to_owned());
            }
        }
        Ok(ItemDraft {
            kind: self.kind.clone(),
            title: title.to_owned(),
            fields,
            urls: entries.iter().map(|e| e.value.clone()).collect(),
            notes,
            favorite: self.favorite,
            keep_notes,
            url_entries: Some(entries),
            tags: Some(tags),
            sensitive: Some(self.sensitive),
            // Kept as stored: this editor doesn't edit D49 allowances yet (D65 field).
            allowed_frame_origins: None,
        })
    }

    /// The save request.
    pub fn request(&self) -> Result<Request, String> {
        let draft = self.draft()?;
        Ok(match &self.target {
            Target::New { vault } => Request::CreateItem {
                vault: vault.clone(),
                draft,
            },
            Target::Edit {
                item,
                base_revision,
            } => Request::UpdateItem {
                item: item.clone(),
                base_revision: *base_revision,
                draft,
            },
        })
    }
}

/// Whether `msg` changes what would be saved.
fn changes(msg: &Msg) -> bool {
    match msg {
        Msg::Title(_)
        | Msg::Favorite(_)
        | Msg::Sensitive(_)
        | Msg::Tags(_)
        | Msg::FieldText(..)
        | Msg::FieldLabel(..)
        | Msg::Replace(_)
        | Msg::RemoveField(_)
        | Msg::AddField(_)
        | Msg::Url(..)
        | Msg::UrlMode(..)
        | Msg::AddUrl
        | Msg::RemoveUrl(_)
        | Msg::AlsoBareHost(_)
        | Msg::ReplaceNotes
        | Msg::SiteOnly(_)
        | Msg::Site(_)
        | Msg::Gen(generator::Msg::Use) => true,
        Msg::FieldEditor(_, a) | Msg::Notes(a) => a.is_edit(),
        _ => false,
    }
}

/// Update.
pub fn update(s: &mut State, msg: Msg) -> Effect<Msg> {
    if changes(&msg) {
        s.dirty = true;
    }
    match msg {
        Msg::Title(v) => s.title = v,
        Msg::Favorite(v) => s.favorite = v,
        Msg::Sensitive(v) => s.sensitive = v,
        Msg::Tags(v) => s.tags = v,
        Msg::FieldText(i, v) => {
            if let Some(f) = s.fields.get_mut(i).filter(|f| !f.readonly) {
                f.value = Value::Text(v);
            }
        }
        Msg::FieldLabel(i, v) => {
            if let Some(f) = s.fields.get_mut(i) {
                f.label = v;
            }
        }
        Msg::FieldEditor(i, a) => {
            if let Some(FieldEdit {
                value: Value::Multi(c),
                ..
            }) = s.fields.get_mut(i)
            {
                c.perform(a);
            }
        }
        Msg::ToggleShow(i) => {
            if let Some(f) = s.fields.get_mut(i) {
                f.show = !f.show;
            }
        }
        Msg::Replace(i) => {
            if let Some(f) = s.fields.get_mut(i) {
                f.value = if multiline_kind(&f.kind) {
                    Value::Multi(text_editor::Content::new())
                } else {
                    Value::Text(SecretInput::default())
                };
            }
        }
        Msg::RevealToEdit(i) => {
            // A one-time code's seed is never revealed (D112); "Replace" is its only edit.
            if let (Some(item), Some(id)) = (
                s.item_id().map(str::to_owned),
                s.fields
                    .get(i)
                    .filter(|f| f.kind != kinds::OTP)
                    .and_then(|f| f.id.clone()),
            ) {
                return Effect::call(Request::RevealField { item, field: id }, move |o| {
                    Msg::Revealed(i, o)
                });
            }
        }
        Msg::Revealed(i, o) => match o.as_deref() {
            Ok(Reply::Secret { value, .. }) => {
                if let (Some(f), Some(v)) = (s.fields.get_mut(i), value.expose_str()) {
                    f.value = if multiline_kind(&f.kind) {
                        Value::Multi(text_editor::Content::with_text(v))
                    } else {
                        Value::Text(SecretInput::new(v.to_owned()))
                    };
                }
            }
            Ok(_) => {}
            Err(e) if e.is_cancel() => {}
            Err(e) => s.error = Some(e.text()),
        },
        Msg::RemoveField(i) => {
            if i < s.fields.len() && !s.fields[i].readonly {
                s.fields.remove(i);
                if s.generator.as_ref().is_some_and(|(g, _)| *g >= i) {
                    s.generator = None;
                }
            }
        }
        Msg::AddField(kind) => {
            let label = match kind {
                kinds::OTP => "One-time code (otpauth:// or secret)",
                kinds::ID_EMAIL => "Email",
                kinds::ID_PHONE => "Phone",
                kinds::PASSWORD => "Password",
                kinds::USERNAME => "Username",
                _ => "",
            };
            s.fields.push(field(label, kind, ""));
        }
        Msg::Url(i, v) => {
            if let Some(u) = s.urls.get_mut(i) {
                u.value = v;
                u.refresh();
            }
        }
        Msg::UrlMode(i, m) => {
            if let Some(u) = s.urls.get_mut(i).filter(|u| u.mode != "android_app") {
                u.mode = m.0.into();
                u.refresh();
            }
        }
        Msg::AddUrl => s
            .urls
            .push(UrlEdit::new(String::new(), "host".into(), Vec::new())),
        Msg::RemoveUrl(i) => {
            if i < s.urls.len() {
                s.urls.remove(i);
            }
        }
        Msg::AlsoBareHost(i) => {
            if let Some(bare) = s.urls.get(i).and_then(|u| u.bare_sibling.clone()) {
                let bare_host = bare.split("://").nth(1).unwrap_or_default().to_owned();
                if !s
                    .urls
                    .iter()
                    .any(|u| u.host().as_deref() == Some(&bare_host))
                {
                    s.urls.push(UrlEdit::new(bare, "host".into(), Vec::new()));
                }
            }
        }
        Msg::Notes(a) => {
            if let Notes::Edit(c) = &mut s.notes {
                c.perform(a);
            }
        }
        Msg::ReplaceNotes => s.notes = Notes::Edit(text_editor::Content::new()),
        Msg::Generate(i) => {
            let mut g = generator::State::default();
            let e = generator::generate(&mut g);
            s.generator = Some((i, g));
            return e.map(Msg::Gen);
        }
        Msg::Gen(generator::Msg::Use) => {
            if let Some((i, g)) = s.generator.take()
                && let (Some(f), Some(v)) = (s.fields.get_mut(i), g.value)
            {
                f.value = Value::Text(v);
            }
        }
        Msg::Gen(generator::Msg::Close) => s.generator = None,
        Msg::Gen(m) => {
            if let Some((_, g)) = s.generator.as_mut() {
                return generator::update(g, m).map(Msg::Gen);
            }
        }
        Msg::Save if !s.busy => match s.request() {
            Ok(r) => {
                s.busy = true;
                s.error = None;
                s.invalid = None;
                return Effect::call(r, Msg::Saved);
            }
            Err(e) => s.invalid = Some(e),
        },
        Msg::Save => {}
        Msg::Saved(o) => {
            s.busy = false;
            if let Err(e) = o {
                if e.code == Some(ErrorCode::Conflict) {
                    s.conflict = true;
                    s.error = Some(
                        "This item changed on another device since you opened it, so nothing \
                         was saved. Note your changes, cancel, and edit the new version."
                            .into(),
                    );
                } else if !e.is_cancel() {
                    s.error = Some(e.text());
                }
            }
        }
        Msg::AskCancel => {
            if s.confirm_discard {
                s.confirm_discard = false;
            } else if s.dirty {
                s.confirm_discard = true;
            } else {
                return Effect::Task(Task::done(Msg::Cancel));
            }
        }
        Msg::KeepEditing => s.confirm_discard = false,
        Msg::Cancel => {}
        Msg::SiteOnly(true) => {
            s.site.get_or_insert_default();
        }
        Msg::SiteOnly(false) => s.site = None,
        Msg::Site(v) => s.site = Some(v),
        Msg::RemoveIcon => {
            if let (IconEdit::Stored, Some(item)) = (s.icon, s.item_id()) {
                let item = item.to_owned();
                s.icon = IconEdit::Removing;
                s.error = None;
                return Effect::call(Request::RemoveItemIcon { item }, Msg::IconRemoved);
            }
        }
        Msg::IconRemoved(o) => match o {
            Ok(_) => s.icon = IconEdit::Removed,
            Err(e) => {
                s.icon = IconEdit::Stored;
                if !e.is_cancel() {
                    s.error = Some(e.text());
                }
            }
        },
    }
    Effect::None
}

// --- pane pieces shared by the editor, generator, import and fork views -------------------------

// --- view ---------------------------------------------------------------------------------------

/// Where a validation message from [`State::draft`] is shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Slot {
    Title,
    CustomLabel,
    PrivateKey,
    Site,
    Banner,
}

fn slot(e: &str) -> Slot {
    if e.starts_with("Give it a title") || e.starts_with("The title is longer") {
        Slot::Title
    } else if e.starts_with("Every custom field") {
        Slot::CustomLabel
    } else if e.starts_with("Paste the private key") {
        Slot::PrivateKey
    } else if e == NEED_SITE {
        Slot::Site
    } else {
        Slot::Banner
    }
}

/// What a form fill tied to one site needs.
const NEED_SITE: &str = "Type the site's address, for example shop.example.com.";

/// Why an own field of a form fill never gets into a form (form-fill §16.2), if so.
fn never_filled(f: &FieldEdit) -> Option<&'static str> {
    let kind = FieldKind::parse(f.kind.strip_prefix("custom_")?.to_owned());
    if f.label.trim().is_empty() || own_field_fills(&f.label, &kind) {
        return None;
    }
    Some(if kind.masked_by_default() {
        "Kept here only: hidden fields are never filled."
    } else {
        "Kept here only: a field named like a password, code, card or ID number is never filled."
    })
}

/// The match rules' names on the segmented control (`L-Items`).
pub(super) fn rule_label(wire: &str) -> &'static str {
    match wire {
        "host" => "Exact host",
        "host+port" => "Host + port",
        "domain" => "Domain",
        "prefix" => "Starts with",
        "regex" => "Regex",
        _ => "Never",
    }
}

fn fields_section_label(kind: &str) -> &'static str {
    match kind {
        kinds::LOGIN => "Sign-in",
        kinds::SECURE_NOTE => "Note",
        kinds::CARD => "Card",
        kinds::IDENTITY => "Ordinary fields",
        kinds::SSH_KEY => "Key",
        kinds::FORM_RECIPE => "Fields",
        _ => "Details",
    }
}

fn agent_kind(kind: &str) -> bool {
    matches!(
        kind,
        kinds::SSH_AGENT_EXPOSE | kinds::SSH_AGENT_CONFIRM | kinds::SSH_AGENT_ALLOW_FORWARDED
    )
}

/// The URL rules as the compact segmented control (`L-Items`).
fn rule_segments(i: usize, current: &str) -> Element<'static, Msg> {
    blocks::segmented_compact(
        MODES
            .iter()
            .map(|m| (rule_label(m.0), m.0 == current, Some(Msg::UrlMode(i, *m)))),
    )
}

/// A stored concealed value the form keeps without revealing it: masked, with "Reveal to edit"
/// (not for a one-time code: its seed is never revealed, D112) and "Replace".
fn kept_box(i: usize, revealable: bool) -> Element<'static, Msg> {
    let mut r = row![
        container(ui::masked(size::SUBTITLE))
            .width(Length::Fill)
            .clip(true)
    ];
    if revealable {
        r = r.push(ui::link("Reveal to edit", Some(Msg::RevealToEdit(i))));
    }
    container(
        r.push(ui::link("Replace", Some(Msg::Replace(i))))
            .spacing(space::XS)
            .align_y(Alignment::Center),
    )
    .height(pvault_ui::layout::SECRET_FIELD)
    .width(Length::Fill)
    .align_y(Vertical::Center)
    .padding(Padding {
        top: 0.0,
        right: 4.0,
        bottom: 0.0,
        left: 12.0,
    })
    .style(pvault_ui::style::sunken)
    .into()
}

/// A concealed value being typed: the sunken secret field with reveal (and generate for
/// passwords).
fn secret_edit<'a>(
    i: usize,
    f: &'a FieldEdit,
    v: &'a SecretInput,
    error: bool,
) -> Element<'a, Msg> {
    let input = text_input("", v.expose())
        .secure(!f.show)
        .font(pvault_ui::fonts::mono_medium())
        .size(size::SUBTITLE)
        .line_height(iced::Pixels(pvault_ui::line::BODY))
        .padding(Padding::from([10.0, 12.0]))
        .on_input(move |x| Msg::FieldText(i, SecretInput::new(x)))
        .style(pvault_ui::style::text_input(if error {
            Field::SunkenError
        } else {
            Field::Sunken
        }));
    let mut r = row![pvault_ui::kreatura::focus_frame(input)]
        .spacing(space::XS)
        .align_y(Alignment::Center);
    r = r.push(ui::icon_button(
        if f.show { Icon::Hide } else { Icon::Reveal },
        Some(Msg::ToggleShow(i)),
        f.show,
    ));
    if f.kind == kinds::PASSWORD {
        r = r.push(blocks::tip_key(
            ui::icon_button(Icon::Generate, Some(Msg::Generate(i)), false),
            "Generate",
            "Ctrl+G",
        ));
    }
    r.into()
}

fn field_view<'a>(
    i: usize,
    f: &'a FieldEdit,
    invalid: Option<(Slot, &'a str)>,
) -> Element<'a, Msg> {
    let label_missing = is_custom(&f.kind)
        && f.label.trim().is_empty()
        && matches!(invalid, Some((Slot::CustomLabel, _)));
    let key_missing =
        f.kind == kinds::SSH_PRIVATE_KEY && matches!(invalid, Some((Slot::PrivateKey, _)));
    let mut head = row![].spacing(space::S).align_y(Alignment::Center);
    head = head.push(if is_custom(&f.kind) {
        Element::from(
            ui::input(
                "Label",
                &f.label,
                if label_missing {
                    Field::Error
                } else {
                    Field::Normal
                },
            )
            .size(size::CAPTION)
            .padding(Padding::from([3.0, 8.0]))
            .on_input(move |v| Msg::FieldLabel(i, v))
            .width(220),
        )
    } else {
        ui::caption(f.label.clone()).into()
    });
    head = head.push(Space::new().width(Length::Fill));
    if !f.readonly && !agent_kind(&f.kind) {
        head = head.push(ui::icon_button(
            Icon::Close,
            Some(Msg::RemoveField(i)),
            false,
        ));
    }
    if f.kind == kinds::RECIPE_LINK {
        return head.into();
    }
    let control: Element<'a, Msg> = if f.readonly {
        let v = match &f.value {
            Value::Text(v) => v.expose(),
            _ => "",
        };
        container(ui::mono(v.to_owned()).wrapping(Wrapping::None))
            .padding(Padding::from([7.0, 10.0]))
            .width(Length::Fill)
            .clip(true)
            .style(pvault_ui::style::sunken)
            .into()
    } else {
        match (&f.value, f.kind.as_str()) {
            (Value::Text(v), kinds::SSH_AGENT_EXPOSE | kinds::SSH_AGENT_ALLOW_FORWARDED) => {
                let on = v.expose() == "true";
                return ui::toggle(
                    f.label.clone(),
                    on,
                    Some(Msg::FieldText(i, SecretInput::new((!on).to_string()))),
                )
                .into();
            }
            (Value::Text(v), kinds::SSH_AGENT_CONFIRM) => ui::segmented(CONFIRMS.iter().map(|c| {
                (
                    match c.0 {
                        "per_session" => "Once per unlock",
                        _ => "Every use (touch the key)",
                    },
                    c.0 == v.expose(),
                    Some(Msg::FieldText(i, SecretInput::new(c.0.into()))),
                )
            })),
            (Value::Kept, k) => kept_box(i, k != kinds::OTP),
            (Value::Text(v), _) if f.concealed => secret_edit(i, f, v, false),
            (Value::Text(v), _) => ui::input("", v.expose(), Field::Normal)
                .on_input(move |x| Msg::FieldText(i, SecretInput::new(x)))
                .into(),
            (Value::Multi(c), _) => pvault_ui::kreatura::focus_frame(
                text_editor(c)
                    .on_action(move |a| Msg::FieldEditor(i, a))
                    .font(pvault_ui::fonts::mono())
                    .size(size::BODY)
                    .padding(Padding::from([7.0, 10.0]))
                    .height(if f.kind == kinds::SSH_PRIVATE_KEY {
                        160
                    } else {
                        200
                    })
                    .style(pvault_ui::style::text_editor(
                        match (key_missing, f.concealed) {
                            (true, _) => Field::SunkenError,
                            (false, true) => Field::Sunken,
                            (false, false) => Field::Normal,
                        },
                    )),
            ),
        }
    };
    let mut c = column![head, control].spacing(6);
    if f.kind == kinds::OTP && !matches!(f.value, Value::Kept) {
        c = c.push(ui::hint(
            "Paste the otpauth:// link or the secret from the site's two-factor setup page.",
        ));
    }
    if let (true, Some((_, e))) = (label_missing || key_missing, invalid) {
        c = c.push(ui::error_line(e));
    }
    c.into()
}

fn url_view(i: usize, u: &UrlEdit) -> Element<'_, Msg> {
    let input = ui::mono_input(
        if u.mode == "regex" {
            "^https://login\\.example\\.com/.*$"
        } else {
            "https://example.com"
        },
        &u.value,
        if u.error.is_some() {
            Field::Error
        } else {
            Field::Normal
        },
    )
    .on_input(move |v| Msg::Url(i, v));
    let mut c = column![
        row![
            input,
            ui::icon_button(Icon::Close, Some(Msg::RemoveUrl(i)), false)
        ]
        .spacing(space::XS)
        .align_y(Alignment::Center)
    ]
    .spacing(space::M);
    c = c.push(if u.mode == "android_app" {
        Element::from(ui::caption("Android app · its certificate pins are kept"))
    } else {
        rule_segments(i, &u.mode)
    });
    if let Some(e) = &u.error {
        c = c.push(ui::error_line(e.as_str()));
    } else if u.mode == "never" {
        c = c.push(ui::caption("Never offered: kept for reference only."));
    } else if u.mode == "regex" && !u.value.trim().is_empty() {
        c = c.push(ui::caption(
            "Valid pattern. It is matched against the whole page address, \
             e.g. https://accounts.example.com/signin?x=1.",
        ));
        for l in &u.lints {
            c = c.push(
                row![
                    icons::glyph(icons::Glyph::Attention, 12.0, color::attention()),
                    ui::small(lint_text(*l)).color(color::attention()),
                ]
                .spacing(6)
                .align_y(Alignment::Center),
            );
        }
    }
    if let Some(p) = blocks::url_preview(&u.preview) {
        c = c.push(p);
    }
    if let Some(bare) = &u.bare_sibling {
        c = c.push(
            row![
                ui::small(format!("Also used on {bare}?")).color(color::text_muted()),
                ui::link("Also offer it there", Some(Msg::AlsoBareHost(i))),
            ]
            .spacing(space::S)
            .align_y(Alignment::Center),
        );
    }
    ui::card(c)
}

/// The editor's words for a regex lint (url-matching §6).
fn lint_text(l: Lint) -> &'static str {
    match l {
        Lint::NotHttpsLiteral => {
            "Does not start with https:// — it may also match insecure http pages."
        }
        Lint::UnescapedDotInHost => {
            "An unescaped . in the host matches any character: write \\. (login.example.com also matches login-example.com)."
        }
        Lint::NoSlashAfterHost => {
            "No / after the host: example\\.com.* also matches example.com.evil.test."
        }
        Lint::WildcardInHost => "A wildcard such as .* in the host part can match other sites.",
    }
}

fn size_label(bytes: u64) -> String {
    const K: f64 = 1024.0;
    let b = bytes as f64;
    if b < K {
        format!("{bytes} B")
    } else if b < K * K {
        format!("{:.1} KB", b / K)
    } else {
        format!("{:.1} MB", b / (K * K))
    }
}

/// The "discard your changes?" dialog's context line.
fn discard_context(s: &State) -> String {
    let what = if s.title.trim().is_empty() {
        type_label(&s.kind).to_lowercase()
    } else {
        s.title.trim().to_owned()
    };
    format!("edit · {}", ui::ellipsize(&what, 40))
}

/// The custom fields of an item, and the picker that adds one of a kind.
fn custom_fields(fields: Vec<Element<'_, Msg>>) -> Element<'_, Msg> {
    ui::card(
        column(fields).spacing(space::M).push(
            pick_list(CUSTOM_KINDS, None::<CustomKind>, |k: CustomKind| {
                Msg::AddField(k.0)
            })
            .placeholder("Add custom field…")
            .text_size(size::BODY)
            .font(pvault_ui::fonts::ui())
            .padding(Padding::from([7.0, 10.0]))
            .style(pvault_ui::style::pick_list),
        ),
    )
}

/// The own fields of a form fill (form-fill §16.2): the page's name of the field and what goes in it.
fn own_fields<'a>(s: &'a State, invalid: Option<(Slot, &'a str)>) -> Element<'a, Msg> {
    let mut c = column![ui::muted(
        "For anything the fields above don't have. Name it as the page does, for example \
         “Customer number”: the browser fills the field with that name."
    )]
    .spacing(space::M);
    for (i, f) in s
        .fields
        .iter()
        .enumerate()
        .filter(|(_, f)| is_custom(&f.kind))
    {
        c = c.push(field_view(i, f, invalid));
        if let Some(why) = never_filled(f) {
            c = c.push(ui::hint(why));
        }
    }
    ui::card(c.push(ui::button(
        "Add your own field",
        UiKind::Secondary,
        ButtonSize::Regular,
        None,
        Some(Msg::AddField(kinds::CUSTOM_TEXT)),
    )))
}

/// Where a form fill works (form-fill §16.1): every site, or only one.
fn works_on<'a>(s: &'a State, invalid: Option<(Slot, &'a str)>) -> Element<'a, Msg> {
    let one = s.site.is_some();
    let mut c = column![ui::segmented([
        ("Every site", !one, Some(Msg::SiteOnly(false))),
        ("Only one site", one, Some(Msg::SiteOnly(true))),
    ])]
    .spacing(space::M);
    if let Some(site) = &s.site {
        let error = invalid.filter(|(k, _)| *k == Slot::Site).map(|(_, e)| e);
        c = c.push(ui::field(
            "Site",
            ui::mono_input(
                "shop.example.com",
                site,
                if error.is_some() {
                    Field::Error
                } else {
                    Field::Normal
                },
            )
            .on_input(Msg::Site)
            .on_submit(Msg::Save),
            error,
        ));
    }
    ui::card(c)
}

/// View.
pub fn view(s: &State) -> Element<'_, Msg> {
    let tlabel = type_label(&s.kind);
    let invalid = s.invalid.as_deref().map(|e| (slot(e), e));
    let new = matches!(s.target, Target::New { .. });
    let heading = match (s.title.trim(), new) {
        ("", true) => format!("New {}", tlabel.to_lowercase()),
        ("", false) => "Untitled".to_owned(),
        (t, _) => t.to_owned(),
    };
    let mut meta = if new {
        format!("{tlabel} · new, not saved yet")
    } else {
        format!("{tlabel} · editing")
    };
    if s.dirty {
        meta.push_str(" · unsaved changes");
    }
    let lead = if new || s.title.trim().is_empty() {
        blocks::icon_tile(type_icon(&s.kind), None, 40.0)
    } else {
        ui::avatar(&s.title, 40.0)
    };
    let save: Element<'_, Msg> = if s.busy {
        ui::button_busy("Saving…", UiKind::Primary, ButtonSize::Regular, 0.0).into()
    } else {
        ui::button(
            "Save",
            UiKind::Primary,
            ButtonSize::Regular,
            Some("Ctrl+S"),
            (!s.conflict).then_some(Msg::Save),
        )
        .into()
    };
    let cancel = ui::button(
        "Cancel",
        UiKind::Ghost,
        ButtonSize::Regular,
        Some("Esc"),
        Some(Msg::AskCancel),
    )
    .into();
    let mut page = blocks::pane_column(
        blocks::pane_header(lead, heading, meta, vec![cancel, save]),
        Vec::new(),
    );

    if s.conflict {
        page = page.push(ui::banner(
            Tone::Attention,
            "Changed elsewhere.",
            s.error.as_deref().unwrap_or(""),
            None,
        ));
    } else if let Some(e) = &s.error {
        page = page.push(ui::banner(Tone::Danger, "Not saved.", e.as_str(), None));
    }
    if let Some((Slot::Banner, e)) = invalid {
        page = page.push(ui::banner(Tone::Danger, "", e, None));
    }

    let mut form = column![].spacing(20);

    // Title and tags.
    let title_err = matches!(invalid, Some((Slot::Title, _)));
    form = form.push(ui::card(
        column![
            ui::field(
                "Title",
                ui::input(
                    "",
                    &s.title,
                    if title_err {
                        Field::Error
                    } else {
                        Field::Normal
                    }
                )
                .id(TITLE_INPUT)
                .on_input(Msg::Title)
                .on_submit(Msg::Save),
                invalid.filter(|(k, _)| *k == Slot::Title).map(|(_, e)| e),
            ),
            ui::field(
                "Tags (comma-separated)",
                ui::input("work, finance", &s.tags, Field::Normal)
                    .id("item-edit-tags")
                    .on_input(Msg::Tags),
                None,
            ),
        ]
        .spacing(space::M),
    ));

    // The type's own fields, then the one-time code, ssh-agent settings and custom fields.
    let pick = |want: fn(&FieldEdit) -> bool| -> Vec<Element<'_, Msg>> {
        let mut out = Vec::new();
        for (i, f) in s.fields.iter().enumerate().filter(|(_, f)| want(f)) {
            out.push(field_view(i, f, invalid));
            if let Some((g, gen_state)) = &s.generator
                && *g == i
            {
                out.push(generator::view(gen_state, true).map(Msg::Gen));
            }
        }
        out
    };
    let builtin = pick(|f| !is_custom(&f.kind) && f.kind != kinds::OTP && !agent_kind(&f.kind));
    let mut adders = row![].spacing(space::S).align_y(Alignment::Center);
    let mut has_adders = false;
    if s.kind == kinds::LOGIN && !s.fields.iter().any(|f| f.kind == kinds::PASSWORD) {
        adders = adders.push(ui::button(
            "Add password",
            UiKind::Secondary,
            ButtonSize::Regular,
            None,
            Some(Msg::AddField(kinds::PASSWORD)),
        ));
        has_adders = true;
    }
    if s.kind == kinds::IDENTITY {
        adders = adders
            .push(ui::button(
                "Another email",
                UiKind::Secondary,
                ButtonSize::Regular,
                None,
                Some(Msg::AddField(kinds::ID_EMAIL)),
            ))
            .push(ui::button(
                "Another phone",
                UiKind::Secondary,
                ButtonSize::Regular,
                None,
                Some(Msg::AddField(kinds::ID_PHONE)),
            ));
        has_adders = true;
    }
    if !builtin.is_empty() || has_adders {
        let mut c = column(builtin).spacing(space::M);
        if has_adders {
            c = c.push(adders);
        }
        form = form.push(blocks::section(
            fields_section_label(&s.kind),
            None,
            ui::card(c),
        ));
    }

    let otp = pick(|f| f.kind == kinds::OTP);
    if !otp.is_empty() {
        form = form.push(blocks::section(
            "One-time code",
            None,
            ui::card(column(otp).spacing(space::M)),
        ));
    } else if s.kind == kinds::LOGIN {
        form = form.push(blocks::section(
            "One-time code",
            None,
            ui::card(
                row![
                    ui::muted("No one-time code. Add the site's two-factor secret to fill codes.")
                        .width(Length::Fill),
                    ui::button(
                        "Set up",
                        UiKind::Secondary,
                        ButtonSize::Regular,
                        None,
                        Some(Msg::AddField(kinds::OTP)),
                    ),
                ]
                .spacing(space::M)
                .align_y(Alignment::Center),
            ),
        ));
    }

    if s.kind == kinds::LOGIN {
        let n = s.urls.len();
        let mut u = column![ui::muted(
            "Each address has its own rule. The default, exact host, offers this login only on \
             that host: not on other subdomains."
        )]
        .spacing(space::M);
        for (i, e) in s.urls.iter().enumerate() {
            u = u.push(url_view(i, e));
        }
        u = u.push(ui::button(
            "Add website",
            UiKind::Secondary,
            ButtonSize::Regular,
            None,
            Some(Msg::AddUrl),
        ));
        form = form.push(blocks::section(
            "Website · where this login is offered",
            Some(if n == 1 {
                "1 URL".into()
            } else {
                format!("{n} URLs")
            }),
            u,
        ));
    }

    let agent = pick(|f| agent_kind(&f.kind));
    if !agent.is_empty() {
        form = form.push(blocks::section(
            "ssh-agent",
            None,
            ui::card(column(agent).spacing(space::M)),
        ));
    }

    if s.kind == kinds::IDENTITY {
        form = form
            .push(blocks::section(
                "Your own fields",
                None,
                own_fields(s, invalid),
            ))
            .push(blocks::section("Works on", None, works_on(s, invalid)));
    } else {
        form = form.push(blocks::section(
            "Custom fields",
            None,
            custom_fields(pick(|f| is_custom(&f.kind))),
        ));
    }

    form = form.push(blocks::section(
        "Notes",
        None,
        match &s.notes {
            Notes::Kept => container(
                row![
                    ui::muted("Stored notes kept").width(Length::Fill),
                    ui::link("Replace", Some(Msg::ReplaceNotes)),
                ]
                .align_y(Alignment::Center),
            )
            .height(pvault_ui::layout::SECRET_FIELD)
            .align_y(Vertical::Center)
            .padding(Padding {
                top: 0.0,
                right: 4.0,
                bottom: 0.0,
                left: 12.0,
            })
            .style(pvault_ui::style::sunken)
            .into(),
            Notes::Edit(content) => pvault_ui::kreatura::focus_frame(
                text_editor(content)
                    .on_action(Msg::Notes)
                    .size(size::BODY)
                    .font(pvault_ui::fonts::ui())
                    .padding(Padding::from([7.0, 10.0]))
                    .height(110)
                    .style(pvault_ui::style::text_editor(Field::Normal)),
            ),
        },
    ));

    if !s.attachments.is_empty() {
        let mut a = column![].spacing(space::S);
        for at in &s.attachments {
            a = a.push(
                row![
                    icons::icon(Icon::Attach, 16.0, color::text_muted()),
                    container(ui::body(at.name.clone()).wrapping(Wrapping::None))
                        .width(Length::Fill)
                        .clip(true),
                    ui::mono_caption(size_label(at.size)),
                ]
                .spacing(space::S)
                .align_y(Alignment::Center),
            );
        }
        a = a.push(ui::hint(
            "Add or remove attachments from the item view after saving.",
        ));
        let n = s.attachments.len();
        form = form.push(blocks::section(
            "Attachments",
            Some(if n == 1 {
                "1 file".into()
            } else {
                format!("{n} files")
            }),
            ui::card(a),
        ));
    }

    if s.icon != IconEdit::None {
        let (line, button): (&str, Element<'_, Msg>) = match s.icon {
            IconEdit::Removed => (
                "Removed. Lists show the letter again until the browser saves a new one.",
                Space::new().into(),
            ),
            IconEdit::Removing => (
                "Saved from the site when you filled or saved this login in the browser.",
                ui::button_busy("Removing…", UiKind::Secondary, ButtonSize::Regular, 0.0).into(),
            ),
            _ => (
                "Saved from the site when you filled or saved this login in the browser.",
                ui::button(
                    "Remove icon",
                    UiKind::Secondary,
                    ButtonSize::Regular,
                    None,
                    Some(Msg::RemoveIcon),
                )
                .into(),
            ),
        };
        form = form.push(blocks::section(
            "Website icon",
            None,
            ui::card(
                row![ui::muted(line).width(Length::Fill), button]
                    .spacing(space::M)
                    .align_y(Alignment::Center),
            ),
        ));
    }

    let mut opts = column![ui::toggle(
        "Favourite",
        s.favorite,
        Some(Msg::Favorite(!s.favorite))
    )]
    .spacing(space::M);
    let mut sens = row![ui::toggle(
        "Sensitive",
        s.sensitive,
        Some(Msg::Sensitive(!s.sensitive))
    )]
    .spacing(space::M)
    .align_y(Alignment::Center);
    if s.sensitive {
        sens = sens.push(ui::tag_icon(Icon::Lock, "Sensitive"));
    }
    opts = opts.push(
        column![
            sens,
            ui::hint("Asks you to confirm it is you again before every reveal, copy or fill.")
        ]
        .spacing(6),
    );
    form = form.push(blocks::section("Options", None, ui::card(opts)));

    page = page.push(form);
    page.into()
}

/// `page` (the framed pane) with the "discard your changes?" dialog on top while it is open.
/// Esc keeps editing, Enter discards.
pub fn overlay<'a>(s: &'a State, page: Element<'a, Msg>) -> Element<'a, Msg> {
    if !s.confirm_discard {
        return page;
    }
    blocks::confirm(
        page,
        discard_context(s),
        "Discard your changes?",
        vec![
            ui::small("Nothing you changed here has been saved. Discarding can't be undone.")
                .color(color::text_muted())
                .into(),
        ],
        ("Keep editing", Msg::KeepEditing),
        ("Discard", UiKind::Danger, Some(Msg::Cancel)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::{UiError, ok};
    use crate::screens::items::list::tests::item;
    use pvault_native::ipc::FieldView;

    fn fv(id: &str, label: &str, kind: &str, concealed: bool, value: Option<&str>) -> FieldView {
        FieldView {
            id: id.into(),
            label: label.into(),
            kind: kind.into(),
            concealed,
            value: value.map(Into::into),
        }
    }

    /// "Remove icon": offered for a login with a stored website icon (not a local app icon),
    /// sends `RemoveItemIcon` at once, and goes back to "Remove icon" if that fails.
    #[test]
    fn remove_icon() {
        let mut v = login_view();
        assert_eq!(State::edit(&v).icon, IconEdit::None);
        v.summary.icon = Some("app:0011223344556677".into());
        assert_eq!(State::edit(&v).icon, IconEdit::None);
        v.summary.icon = Some("ab".repeat(32));
        let mut s = State::edit(&v);
        assert_eq!(s.icon, IconEdit::Stored);
        let _: Element<'_, Msg> = view(&s);
        let e = update(&mut s, Msg::RemoveIcon);
        assert_eq!(e.requests(), ["remove_item_icon"]);
        assert_eq!(s.icon, IconEdit::Removing);
        assert!(!s.dirty, "its own edit, not the form's");
        assert!(update(&mut s, Msg::RemoveIcon).requests().is_empty());
        let m = e.answer(Err(crate::ipc::UiError::not_connected())).unwrap();
        update(&mut s, m);
        assert_eq!(s.icon, IconEdit::Stored);
        assert!(s.error.is_some());
        let e = update(&mut s, Msg::RemoveIcon);
        update(&mut s, e.answer(crate::ipc::ok(Reply::Ok)).unwrap());
        assert_eq!(s.icon, IconEdit::Removed);
        let _: Element<'_, Msg> = view(&s);
        // A new item has none.
        assert_eq!(State::new(kinds::LOGIN, "v1".into()).icon, IconEdit::None);
    }

    /// D122: a form fill has own fields and works everywhere or on one site.
    #[test]
    fn form_fill() {
        let mut s = State::new(kinds::IDENTITY, "v1".into());
        update(&mut s, Msg::Title("Work".into()));
        update(&mut s, Msg::AddField(kinds::CUSTOM_TEXT));
        let i = s.fields.len() - 1;
        update(&mut s, Msg::FieldLabel(i, "Customer number".into()));
        assert_eq!(never_filled(&s.fields[i]), None);
        update(&mut s, Msg::FieldText(i, SecretInput::new("K-77".into())));
        let d = s.draft().unwrap();
        assert_eq!(d.fields.len(), 1, "every site: no site is sent");
        assert_eq!(d.fields[0].kind, kinds::CUSTOM_TEXT);

        update(&mut s, Msg::SiteOnly(true));
        let _: Element<'_, Msg> = view(&s);
        for bad in ["", "  ", "two words"] {
            update(&mut s, Msg::Site(bad.into()));
            let e = s.draft().unwrap_err();
            assert_eq!(slot(&e), Slot::Site, "{bad:?}");
        }
        update(&mut s, Msg::Site(" https://shop.example.com/x ".into()));
        let d = s.draft().unwrap();
        assert_eq!(d.fields[1].id.as_deref(), Some("site"));
        assert_eq!(
            d.fields[1].value.expose_str(),
            Some("https://shop.example.com/x")
        );

        // Names and kinds that never reach a form say so.
        for (label, kind) in [
            ("PIN hasło", kinds::CUSTOM_TEXT),
            ("Note", kinds::CUSTOM_HIDDEN),
        ] {
            assert!(never_filled(&field(label, kind, "x")).is_some(), "{label}");
        }

        // An edit shows the stored site and can clear it.
        let v = ItemView {
            summary: item("i1", "v1", kinds::IDENTITY, "Work"),
            fields: vec![
                fv("site", "Works on", "text", false, Some("shop.test")),
                fv("cf:a", "Customer number", "text", true, None),
            ],
            attachments: vec![],
            field_corrections: Vec::new(),
        };
        let mut s = State::edit(&v);
        assert_eq!((s.site.as_deref(), s.fields.len()), (Some("shop.test"), 1));
        assert_eq!(s.draft().unwrap().fields.len(), 2);
        update(&mut s, Msg::SiteOnly(false));
        assert!(s.dirty);
        assert_eq!(s.draft().unwrap().fields.len(), 1);
    }

    /// F5: a recipe's site is only shown, a linked row kept or removed, a literal one concealed; the
    /// last row can't be removed here.
    #[test]
    fn form_recipe() {
        let v = ItemView {
            summary: item("i1", "v1", kinds::FORM_RECIPE, "Parcel"),
            fields: vec![
                fv("site", "Fills on", "text", false, Some("shop.test")),
                fv("row:a", "Locker", kinds::RECIPE_TEXT, true, None),
                fv(
                    "row:b",
                    "City",
                    kinds::RECIPE_LINK,
                    false,
                    Some("city from another item"),
                ),
            ],
            attachments: vec![],
            field_corrections: Vec::new(),
        };
        let mut s = State::edit(&v);
        let _: Element<'_, Msg> = view(&s);
        assert!(s.fields[0].readonly);
        assert_eq!(s.fields[2].label, "City: city from another item");
        let d = s.draft().unwrap();
        let ids: Vec<&str> = d.fields.iter().filter_map(|f| f.id.as_deref()).collect();
        assert_eq!(ids, ["row:a", "row:b"], "the site isn't sent");
        assert!(d.fields.iter().all(|f| f.keep));
        update(&mut s, Msg::RemoveField(2));
        assert_eq!(s.draft().unwrap().fields.len(), 1);
        update(&mut s, Msg::RemoveField(1));
        assert!(s.draft().unwrap_err().contains("needs a row"));
    }

    fn login_view() -> ItemView {
        let mut summary = item("i1", "v1", kinds::LOGIN, "Example");
        summary.revision = 7;
        summary.tags = vec!["work".into()];
        summary.sensitive = true;
        summary.url_entries = vec![UrlEntryView {
            value: "https://git.example.com".into(),
            mode: "domain".into(),
            cert_sha256: vec![],
        }];
        ItemView {
            summary,
            fields: vec![
                fv("f1", "Username", kinds::USERNAME, false, Some("someone")),
                fv("f2", "Password", kinds::PASSWORD, true, None),
                fv("f3", "One-time code", kinds::OTP, true, None),
                fv("f4", "Recovery codes", kinds::CUSTOM_HIDDEN, true, None),
                fv("f5", "Notes", kinds::NOTES, true, None),
            ],
            attachments: vec![],
            field_corrections: Vec::new(),
        }
    }

    fn draft_of(s: &State) -> (String, u64, ItemDraft) {
        match s.request().unwrap() {
            Request::UpdateItem {
                item,
                base_revision,
                draft,
            } => (item, base_revision, draft),
            _ => panic!("not an update"),
        }
    }

    #[test]
    fn untouched_edit_keeps_every_concealed_value() {
        let s = State::edit(&login_view());
        let (item, rev, d) = draft_of(&s);
        assert_eq!((item.as_str(), rev), ("i1", 7));
        let shape: Vec<(Option<&str>, &str, bool)> = d
            .fields
            .iter()
            .map(|f| (f.id.as_deref(), f.kind.as_str(), f.keep))
            .collect();
        assert_eq!(
            shape,
            [
                (Some("f1"), kinds::USERNAME, false),
                (Some("f2"), kinds::PASSWORD, true),
                (Some("f3"), kinds::OTP, true),
                (Some("f4"), kinds::CUSTOM_HIDDEN, true),
            ]
        );
        assert_eq!(d.fields[0].value.expose(), b"someone");
        assert!(d.fields[1].value.is_empty(), "kept values are sent empty");
        assert!(d.keep_notes && d.notes.is_none());
        assert_eq!(d.sensitive, Some(true));
        assert_eq!(d.tags.as_deref(), Some(&["work".to_owned()][..]));
        let e = d.url_entries.unwrap();
        assert_eq!(e[0].mode, "domain");
        assert_eq!(d.urls, ["https://git.example.com"]);
    }

    #[test]
    fn edits_replace_remove_and_add() {
        let mut s = State::edit(&login_view());
        update(&mut s, Msg::Replace(1));
        update(
            &mut s,
            Msg::FieldText(1, SecretInput::new("new-synthetic".into())),
        );
        update(&mut s, Msg::RemoveField(3)); // the hidden custom field
        update(&mut s, Msg::AddField(kinds::CUSTOM_TEXT));
        update(&mut s, Msg::FieldText(3, SecretInput::new("blue".into())));
        assert_eq!(
            s.request().unwrap_err(),
            "Every custom field needs a label."
        );
        update(&mut s, Msg::FieldLabel(3, "Colour".into()));
        update(&mut s, Msg::ReplaceNotes);
        update(&mut s, Msg::Tags("work, Home , work,,".into()));
        update(&mut s, Msg::Sensitive(false));
        let (_, _, d) = draft_of(&s);
        let shape: Vec<(Option<&str>, &str, bool)> = d
            .fields
            .iter()
            .map(|f| (f.id.as_deref(), f.kind.as_str(), f.keep))
            .collect();
        assert_eq!(
            shape,
            [
                (Some("f1"), kinds::USERNAME, false),
                (Some("f2"), kinds::PASSWORD, false),
                (Some("f3"), kinds::OTP, true),
                (None, kinds::CUSTOM_TEXT, false),
            ],
            "f4 left out = deleted"
        );
        assert_eq!(d.fields[1].value.expose(), b"new-synthetic");
        assert_eq!(d.fields[3].label, "Colour");
        assert!(
            !d.keep_notes && d.notes.is_none(),
            "notes emptied = removed"
        );
        assert_eq!(d.tags.unwrap(), ["work", "Home"]);
        assert_eq!(d.sensitive, Some(false));
    }

    #[test]
    fn a_kept_one_time_code_is_never_revealed() {
        let mut s = State::edit(&login_view());
        let i = s.fields.iter().position(|f| f.kind == kinds::OTP).unwrap();
        assert!(
            update(&mut s, Msg::RevealToEdit(i))
                .request_list()
                .is_empty()
        );
    }

    #[test]
    fn reveal_to_edit_fills_the_field() {
        let mut s = State::edit(&login_view());
        let e = update(&mut s, Msg::RevealToEdit(1));
        assert!(matches!(
            e.request_list()[..],
            [Request::RevealField { field, .. }] if field == "f2"
        ));
        let m = e
            .answer(ok(Reply::Secret {
                value: SecretField::from_str_copy("old-synthetic"),
                clear_after_seconds: 0,
            }))
            .unwrap();
        update(&mut s, m);
        let (_, _, d) = draft_of(&s);
        assert!(!d.fields[1].keep);
        assert_eq!(d.fields[1].value.expose(), b"old-synthetic");
    }

    #[test]
    fn new_items_per_type() {
        let mut s = State::new(kinds::LOGIN, "v1".into());
        assert_eq!(s.request().unwrap_err(), "Give it a title.");
        update(&mut s, Msg::Title("  Forge  ".into()));
        update(&mut s, Msg::FieldText(0, SecretInput::new("me".into())));
        update(&mut s, Msg::Url(0, "https://www.example.com/login".into()));
        assert!(!s.urls[0].preview.is_empty());
        assert!(s.urls[0].bare_sibling.is_some());
        update(&mut s, Msg::AlsoBareHost(0));
        update(&mut s, Msg::AlsoBareHost(0));
        assert_eq!(s.urls.len(), 2, "added once");
        match s.request().unwrap() {
            Request::CreateItem { vault, draft } => {
                assert_eq!(vault, "v1");
                assert_eq!(draft.title, "Forge");
                // The empty password isn't sent.
                assert_eq!(draft.fields.len(), 1);
                let e = draft.url_entries.unwrap();
                assert_eq!(e.len(), 2);
                assert_eq!(e[1].value, "https://example.com");
                assert_eq!(e[1].mode, "host");
            }
            _ => panic!(),
        }

        let mut s = State::new(kinds::SSH_KEY, "v1".into());
        update(&mut s, Msg::Title("the desktop".into()));
        assert!(s.request().unwrap_err().contains("private key"));
        update(
            &mut s,
            Msg::FieldEditor(
                0,
                text_editor::Action::Edit(text_editor::Edit::Paste(std::sync::Arc::new(
                    "-----BEGIN OPENSSH PRIVATE KEY-----\nsynthetic\n".into(),
                ))),
            ),
        );
        match s.request().unwrap() {
            Request::CreateItem { draft, .. } => {
                let k: Vec<&str> = draft.fields.iter().map(|f| f.kind.as_str()).collect();
                assert_eq!(
                    k,
                    [
                        kinds::SSH_PRIVATE_KEY,
                        kinds::SSH_AGENT_EXPOSE,
                        kinds::SSH_AGENT_CONFIRM,
                        kinds::SSH_AGENT_ALLOW_FORWARDED
                    ]
                );
            }
            _ => panic!(),
        }
        for k in CREATABLE {
            assert!(!template(k).is_empty(), "{k}");
        }
    }

    #[test]
    fn regex_entry_is_validated_without_a_preview() {
        let ok = UrlEdit::new(
            r"^https:\/\/([a-z0-9-]+\.)*google\.com(?::443)?(?:[\/?#].*)?$".into(),
            "regex".into(),
            Vec::new(),
        );
        assert!(ok.error.is_none());
        assert!(ok.preview.is_empty());
        assert!(ok.lints.contains(&Lint::WildcardInHost));

        let clean = UrlEdit::new(
            r"https://([a-z0-9-]+\.)*google\.com/.*".into(),
            "regex".into(),
            Vec::new(),
        );
        assert!(clean.error.is_none() && clean.preview.is_empty());

        let bad = UrlEdit::new("https://(example\\.com/".into(), "regex".into(), Vec::new());
        assert!(bad.error.is_some());
        assert!(bad.lints.is_empty() && bad.preview.is_empty());

        let everywhere = UrlEdit::new(".*".into(), "regex".into(), Vec::new());
        assert!(everywhere.error.is_some());
    }

    #[test]
    fn url_rules_and_preview() {
        let mut u = UrlEdit::new("https://git.example.com".into(), "host".into(), vec![]);
        let offered: Vec<&str> = u
            .preview
            .iter()
            .filter(|(_, m)| *m == Mark::Offered)
            .map(|(x, _)| x.as_str())
            .collect();
        assert!(offered.contains(&"https://git.example.com/"));
        assert!(!offered.contains(&"https://www.example.com/"));
        u.mode = "domain".into();
        u.refresh();
        assert!(
            u.preview
                .iter()
                .any(|(x, m)| x == "https://www.example.com/" && *m == Mark::Offered)
        );
        u.mode = "regex".into();
        u.value = "([".into();
        u.refresh();
        assert!(u.error.is_some());
    }

    #[test]
    fn a_conflict_blocks_saving() {
        let mut s = State::edit(&login_view());
        let e = update(&mut s, Msg::Save);
        assert_eq!(e.requests(), ["update_item"]);
        let m = e
            .answer(Err(UiError::with_code(ErrorCode::Conflict, "changed")))
            .unwrap();
        update(&mut s, m);
        assert!(s.conflict);
        assert!(!s.busy);
    }

    #[test]
    fn generator_fills_the_password() {
        let mut s = State::edit(&login_view());
        let e = update(&mut s, Msg::Generate(1));
        assert_eq!(e.requests(), ["generate"]);
        let m = e
            .answer(ok(Reply::Generated {
                value: SecretField::from_str_copy("gen-synthetic"),
                clear_after_seconds: 0,
            }))
            .unwrap();
        update(&mut s, m);
        update(&mut s, Msg::Gen(generator::Msg::Use));
        assert!(s.generator.is_none());
        let (_, _, d) = draft_of(&s);
        assert_eq!(d.fields[1].value.expose(), b"gen-synthetic");
    }

    /// The wired daemon's naming: built-ins by id with a display kind, custom fields `cf:`.
    #[test]
    fn daemon_field_naming() {
        let mut v = login_view();
        v.fields = vec![
            fv("username", "Username", "text", false, Some("someone")),
            fv("password", "Password", "hidden", true, None),
            fv("otp", "One-time code", "otp", true, None),
            fv("notes", "Notes", "text", true, None),
            fv("cf:AAAA", "PIN", "hidden", true, None),
        ];
        let s = State::edit(&v);
        let (_, _, d) = draft_of(&s);
        let shape: Vec<(Option<&str>, &str, bool)> = d
            .fields
            .iter()
            .map(|f| (f.id.as_deref(), f.kind.as_str(), f.keep))
            .collect();
        assert_eq!(
            shape,
            [
                (Some("username"), kinds::USERNAME, false),
                (Some("password"), kinds::PASSWORD, true),
                (Some("otp"), kinds::OTP, true),
                (Some("cf:AAAA"), kinds::CUSTOM_HIDDEN, true),
            ]
        );
        assert!(d.keep_notes);
        let det = super::super::detail::State::new(v, 0);
        assert_eq!(det.field_of(kinds::PASSWORD).as_deref(), Some("password"));
        assert!(det.has_otp());
    }

    #[test]
    fn cancel_asks_only_when_something_changed() {
        let mut s = State::edit(&login_view());
        // Revealing a value to edit it isn't a change by itself.
        let e = update(&mut s, Msg::RevealToEdit(1));
        let m = e
            .answer(ok(Reply::Secret {
                value: SecretField::from_str_copy("old-synthetic"),
                clear_after_seconds: 0,
            }))
            .unwrap();
        update(&mut s, m);
        assert!(!s.dirty);
        assert!(matches!(update(&mut s, Msg::AskCancel), Effect::Task(_)));
        assert!(!s.confirm_discard);

        update(&mut s, Msg::Title("Example 2".into()));
        assert!(s.dirty);
        assert!(matches!(update(&mut s, Msg::AskCancel), Effect::None));
        assert!(s.confirm_discard, "the dialog opens instead of closing");
        let _ = view(&s);
        update(&mut s, Msg::AskCancel);
        assert!(!s.confirm_discard, "Esc on the dialog keeps editing");
        update(&mut s, Msg::AskCancel);
        update(&mut s, Msg::KeepEditing);
        assert!(!s.confirm_discard);
    }

    #[test]
    fn validation_errors_stay_at_their_field() {
        let mut s = State::new(kinds::LOGIN, "v1".into());
        assert!(update(&mut s, Msg::Save).requests().is_empty());
        assert_eq!(s.invalid.as_deref(), Some("Give it a title."));
        assert_eq!(slot("Give it a title."), Slot::Title);
        assert!(s.error.is_none(), "not a daemon error");
        assert_eq!(slot("Every custom field needs a label."), Slot::CustomLabel);
        assert_eq!(
            slot("Paste the private key (the whole OpenSSH file)."),
            Slot::PrivateKey
        );
        update(&mut s, Msg::Title("Forge".into()));
        assert_eq!(update(&mut s, Msg::Save).requests(), ["create_item"]);
        assert!(s.invalid.is_none() && s.busy);
        let _ = view(&s);
    }

    #[test]
    fn every_type_renders() {
        for k in CREATABLE {
            let mut s = State::new(k, "v1".into());
            update(&mut s, Msg::AddField(kinds::CUSTOM_HIDDEN));
            let _ = view(&s);
        }
        let mut s = State::edit(&login_view());
        update(&mut s, Msg::Url(0, "https://www.example.com/login".into()));
        let _ = update(&mut s, Msg::Generate(1));
        let _ = view(&s);
    }
}
