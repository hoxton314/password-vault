//! Paste payloads (D72, `docs/spec/paste.md` §8.1): what the daemon answers the paste requests
//! with and what a UI sends to create or change a paste.
//!
//! The daemon owns the paste socket, the decrypted list (RAM only, dropped on lock), notifications,
//! auto-copy and clipboard sync; every client (CLI, window, tray panel, picker, paired extension)
//! goes through it. **No view here carries paste content** except
//! [`Reply::PasteText`](super::Reply::PasteText), whose text is a [`SecretField`]: a list entry has at
//! most a 200-character preview of a text paste that isn't Secret. Ids are the core's base64url strings; times are ms since
//! the Unix epoch.

use serde::{Deserialize, Serialize};

use super::SecretField;

/// Longest text preview in a [`PasteSummary`] (paste.md §8.1), in characters.
pub const PASTE_PREVIEW_CHARS: usize = 200;

/// Longest side of an image preview ([`Request::PastePreview`](super::Request::PastePreview)), in
/// px: at most 256 × 256 × 4 = 256 KiB of RGBA. 256 is the largest image the UIs' pixel pipeline
/// takes (`pvault_core::icon::IconPixels`, drawn by `pvault-ui`), enough for the window's 240 px
/// preview at scale 1 (scaled up smoothly above that).
pub const PASTE_PREVIEW_PX: u32 = 256;

/// Clipboard sync on this device ([`SessionStatus::paste_sync`](super::SessionStatus::paste_sync)).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PasteSyncStatus {
    /// The setting is off.
    Off,
    /// On and sending.
    On,
    /// On, paused ([`Request::PasteSyncPause`](super::Request::PasteSyncPause)).
    Paused,
    /// A value from a newer daemon.
    #[serde(other)]
    Unknown,
}

/// A lifetime choice (paste.md §2, D72 P8): the composer's list, `--expire` on the CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PasteLifetime {
    /// 10 minutes (the default of a new Secret paste, D72 P5).
    TenMinutes,
    /// 1 hour.
    OneHour,
    /// 1 day.
    OneDay,
    /// 7 days (the default, D72 P8).
    SevenDays,
    /// 30 days.
    ThirtyDays,
    /// Never expires ("Keep forever").
    Never,
    /// A value from a newer peer (refused with `BadRequest`).
    #[serde(other)]
    Unknown,
}

impl PasteLifetime {
    /// Every choice, shortest first (for pickers).
    pub const ALL: [Self; 6] = [
        Self::TenMinutes,
        Self::OneHour,
        Self::OneDay,
        Self::SevenDays,
        Self::ThirtyDays,
        Self::Never,
    ];

    /// The lifetime in ms: `Some(None)` = never expires, `None` = [`Self::Unknown`].
    pub fn ms(self) -> Option<Option<u64>> {
        const MIN: u64 = 60 * 1000;
        const DAY: u64 = 24 * 60 * MIN;
        Some(match self {
            Self::TenMinutes => Some(10 * MIN),
            Self::OneHour => Some(60 * MIN),
            Self::OneDay => Some(DAY),
            Self::SevenDays => Some(7 * DAY),
            Self::ThirtyDays => Some(30 * DAY),
            Self::Never => None,
            Self::Unknown => return None,
        })
    }

    /// The CLI's spelling: `10m`, `1h`, `1d`, `7d`, `30d`, `never`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TenMinutes => "10m",
            Self::OneHour => "1h",
            Self::OneDay => "1d",
            Self::SevenDays => "7d",
            Self::ThirtyDays => "30d",
            Self::Never => "never",
            Self::Unknown => "unknown",
        }
    }

    /// Whether this choice is offered under the server's paste lifetime cap (`GET /v1/meta`
    /// `paste_max_lifetime_s`, D90; paste.md §2): without a cap (`None`) every known choice; with
    /// one, no "never" and nothing longer than the cap. [`Self::Unknown`] never.
    pub fn allowed_under(self, max_lifetime_s: Option<u64>) -> bool {
        match (self.ms(), max_lifetime_s) {
            (None, _) => false,
            (Some(_), None) => true,
            (Some(None), Some(_)) => false,
            (Some(Some(ms)), Some(cap)) => ms <= cap.saturating_mul(1000),
        }
    }

    /// The choices offered under the cap, shortest first (pickers; see [`Self::allowed_under`]).
    /// Never empty: the shortest cap is 1 day (install-policy option 30).
    pub fn offered(max_lifetime_s: Option<u64>) -> Vec<Self> {
        let v: Vec<Self> = Self::ALL
            .into_iter()
            .filter(|l| l.allowed_under(max_lifetime_s))
            .collect();
        if v.is_empty() {
            vec![Self::TenMinutes]
        } else {
            v
        }
    }

    /// A saved default the cap doesn't offer becomes the longest choice it does (paste.md §2).
    pub fn clamp_to(self, max_lifetime_s: Option<u64>) -> Self {
        if self.allowed_under(max_lifetime_s) {
            return self;
        }
        Self::offered(max_lifetime_s)
            .last()
            .copied()
            .unwrap_or(Self::TenMinutes)
    }

    /// Parses [`as_str`](Self::as_str)'s spelling (case-insensitive, surrounding spaces ignored).
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim().to_ascii_lowercase();
        Self::ALL.into_iter().find(|l| l.as_str() == s)
    }
}

/// "Send to": every device of the account, or one of them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PasteTarget {
    /// All my devices.
    All,
    /// One device ([`DeviceView::id`](super::DeviceView::id)).
    Device(String),
    /// A value from a newer peer (refused with `BadRequest`).
    #[serde(other)]
    Unknown,
}

/// What a paste holds, as far as this device knows (paste.md §5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PasteKind {
    /// Text.
    Text,
    /// A file whose type field names a previewable image (PNG, JPEG, GIF, WebP). A hint for the
    /// label only: previews decide by the bytes (paste.md §10).
    Image,
    /// Any other file.
    File,
    /// A value from a newer daemon.
    #[serde(other)]
    Unknown,
}

/// Whether this device holds a paste's content (crypto §23.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum PasteEntryState {
    /// Not opened: a one-time paste waiting for a Take, or one that is being fetched.
    #[default]
    NotOpened,
    /// Opened: kind, size, title and preview are known.
    Opened,
    /// Can't be read here (another root epoch, a record or body that fails the checks): shown as
    /// "Unreadable paste", never partially. [`PasteSummary::unreadable`] has the core's code.
    Unreadable,
    /// A value from a newer daemon.
    #[serde(other)]
    Unknown,
}

/// One paste in a list (paste.md §5.1, §8.1). No content beyond [`preview`](Self::preview).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasteSummary {
    /// Paste id.
    pub id: String,
    /// The sending device's id.
    pub sender_device_id: String,
    /// Its name from the account's device list (`None` when unknown).
    #[serde(default)]
    pub sender_name: Option<String>,
    /// Sent by this device ("this device").
    #[serde(default)]
    pub from_this_device: bool,
    /// "To &lt;device&gt;": the target device's id; `None` = all devices.
    #[serde(default)]
    pub target_device_id: Option<String>,
    /// The target's name, when targeted and known.
    #[serde(default)]
    pub target_name: Option<String>,
    /// Targeted at this device.
    #[serde(default)]
    pub to_this_device: bool,
    /// Server time at completion.
    #[serde(default)]
    pub created_at: Option<u64>,
    /// When it expires; `None` = never.
    #[serde(default)]
    pub expires_at: Option<u64>,
    /// Pinned (sorted first).
    #[serde(default)]
    pub pinned: bool,
    /// One-time ("One-time paste from X": Reveal / Take).
    #[serde(default)]
    pub one_time: bool,
    /// A one-time paste this device took (gone on the server, kept here until lock or delete).
    #[serde(default)]
    pub taken: bool,
    /// Opened, not opened, unreadable.
    #[serde(default)]
    pub state: PasteEntryState,
    /// The core's code when [`PasteEntryState::Unreadable`].
    #[serde(default)]
    pub unreadable: Option<String>,
    /// Secret (masked, never previewed). `None` while not opened.
    #[serde(default)]
    pub secret: Option<bool>,
    /// Text, image or file. `None` while not opened.
    #[serde(default)]
    pub kind: Option<PasteKind>,
    /// Text length in bytes or the file's size. `None` while not opened.
    #[serde(default)]
    pub size: Option<u64>,
    /// The optional label, as the sender chose it.
    #[serde(default)]
    pub title: Option<String>,
    /// A file's name as sent (display only; reduce it to its last component before saving).
    #[serde(default)]
    pub file_name: Option<String>,
    /// A file's MIME type as sent (a hint).
    #[serde(default)]
    pub mime: Option<String>,
    /// The first [`PASTE_PREVIEW_CHARS`] characters of a text paste; `None` for a Secret one
    /// (`••••••`), a file, or one not opened.
    #[serde(default)]
    pub preview: Option<String>,
    /// The text is longer than the preview.
    #[serde(default)]
    pub preview_truncated: bool,
    /// "Send this page": the page's URL (never for a Secret paste: masked like its text).
    #[serde(default)]
    pub page_url: Option<String>,
    /// The whole text (or `page_url`) is an `http(s)` URL: the UI offers "Open" (on click only,
    /// paste.md §10). Never for a Secret paste.
    #[serde(default)]
    pub link: bool,
    /// Where it came from (`typed`, `clipboard`, `clipboard_sync`, `share`, `page`, `item`).
    #[serde(default)]
    pub source: Option<String>,
}

/// The paste service on this device ([`SessionStatus::paste_state`](super::SessionStatus::paste_state)).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum PasteServiceState {
    /// Locked (pastes are RAM only and dropped on lock), or not started.
    #[default]
    Off,
    /// Unlocked; the paste root and the first list are being fetched.
    Starting,
    /// Pastes work.
    Ready,
    /// The account's paste root is sealed to an older user key (a key rotation that couldn't
    /// re-grant it, api §18.3): pastes need a reset ([`Request::PasteReset`](super::Request::PasteReset)).
    NeedsReset,
    /// The server serves a paste root older than one this device verified (crypto §23.5 check 6):
    /// the rollback alert was raised; pastes stay off (the vault stays usable) until a root at or
    /// above it verifies, or a reset.
    RollbackDetected,
    /// The server can't be reached or refused; the daemon keeps retrying.
    Unavailable,
    /// A value from a newer daemon.
    #[serde(other)]
    Unknown,
}

/// [`Reply::Pastes`](super::Reply::Pastes): the live list (pinned first, then newest first).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasteListView {
    /// The service's state.
    pub state: PasteServiceState,
    /// The socket to the server is up (nudges arrive live); otherwise the daemon polls.
    #[serde(default)]
    pub live: bool,
    /// The account's paste sequence at the last list.
    #[serde(default)]
    pub seq: Option<u64>,
    /// The entries.
    #[serde(default)]
    pub entries: Vec<PasteSummary>,
    /// The server's file limit (`GET /v1/meta` `paste_max_file_bytes`), when known: a larger file
    /// is refused before it is read.
    #[serde(default)]
    pub max_file_bytes: Option<u64>,
    /// The server's paste lifetime cap in seconds (`GET /v1/meta` `paste_max_lifetime_s`, D90):
    /// `None` = no cap or not known; with one, "never" and longer choices aren't offered
    /// ([`PasteLifetime::offered`]).
    #[serde(default)]
    pub max_lifetime_s: Option<u64>,
}

/// What [`Request::PasteSend`](super::Request::PasteSend) sends.
#[derive(Debug, Serialize, Deserialize)]
pub enum PasteSendContent {
    /// Text as typed.
    Text(SecretField),
    /// A file the **daemon** reads (same user, like an attachment), checked against the server's
    /// limit before it is read. Images are files with an image type.
    File {
        /// Absolute path.
        path: String,
    },
    /// The clipboard now, read by the daemon: text, else a PNG image.
    FromClipboard,
    /// A value from a newer client (refused with `BadRequest`).
    #[serde(other)]
    Unknown,
}

/// A new paste ([`Request::PasteSend`](super::Request::PasteSend)). The per-device defaults
/// (paste.md §9) fill in what is `None`.
#[derive(Debug, Serialize, Deserialize)]
pub struct PasteDraftView {
    /// The content.
    pub content: PasteSendContent,
    /// "Send to"; `None` = the device's default target.
    #[serde(default)]
    pub target: Option<PasteTarget>,
    /// The lifetime; `None` = the device's default, **not chosen by the user**: a text that the
    /// auto-Secret rule marks Secret (it matches a vault secret, paste.md §4) then also becomes
    /// one-time with 10 minutes.
    #[serde(default)]
    pub lifetime: Option<PasteLifetime>,
    /// Secret (masked, 30 s clear on copy, never previewed).
    #[serde(default)]
    pub secret: bool,
    /// One-time (deleted when the first device takes it).
    #[serde(default)]
    pub once: bool,
    /// Pinned.
    #[serde(default)]
    pub pinned: bool,
    /// Optional label (at most 256 characters).
    #[serde(default)]
    pub title: Option<String>,
    /// "Send this page" (the paired extension, paste.md §4): the page's URL, kept in the body as
    /// `page_url` with `source: "page"`. With no text, the text is the URL.
    #[serde(default)]
    pub page_url: Option<String>,
    /// Show the confirmation toast when it was sent ("Sent to all devices", no content; the
    /// hotkey's `pvault paste send --clipboard`, paste.md §4).
    #[serde(default)]
    pub toast: bool,
}

/// [`Reply::PasteSent`](super::Reply::PasteSent).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasteSentView {
    /// The new paste as it now shows in the list.
    pub paste: PasteSummary,
    /// The auto-Secret rule marked it Secret ("Marked Secret: it matches a vault entry").
    #[serde(default)]
    pub auto_secret: bool,
}

/// The paste settings of this device (paste.md §9; non-secret, data-model §18.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasteSettingsView {
    /// System notifications for pastes from other devices (no content). Off by default.
    pub notifications: bool,
    /// Put received text and image pastes on the clipboard (live arrivals only). Off by default.
    pub auto_copy: bool,
    /// Send everything copied on this computer while unlocked (paste.md §7). Off by default.
    pub clipboard_sync: bool,
    /// Lifetime of synced pastes; `None` = the default lifetime. (Synced Secret pastes always live
    /// 2 minutes.)
    #[serde(default)]
    pub sync_lifetime: Option<PasteLifetime>,
    /// Clipboard sync sends PNG images too (up to 25 MiB). On by default.
    pub sync_images: bool,
    /// Where synced pastes go.
    pub sync_target: PasteTarget,
    /// The composer's default lifetime (7 days).
    pub default_lifetime: PasteLifetime,
    /// The composer's default target (all devices).
    pub default_target: PasteTarget,
    /// Clipboard sync is paused until then (wall clock); only in replies.
    #[serde(default)]
    pub sync_paused_until: Option<u64>,
    /// The server's paste lifetime cap in seconds (D90, as [`PasteListView::max_lifetime_s`]); only
    /// in replies. The two lifetimes above are shown clamped to it (paste.md §2).
    #[serde(default)]
    pub max_lifetime_s: Option<u64>,
}

impl Default for PasteSettingsView {
    fn default() -> Self {
        Self {
            notifications: false,
            auto_copy: false,
            clipboard_sync: false,
            sync_lifetime: None,
            sync_images: true,
            sync_target: PasteTarget::All,
            default_lifetime: PasteLifetime::SevenDays,
            default_target: PasteTarget::All,
            sync_paused_until: None,
            max_lifetime_s: None,
        }
    }
}

/// [`Request::SetPasteSettings`](super::Request::SetPasteSettings): `None` leaves a setting as it is.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasteSettingsChange {
    /// See [`PasteSettingsView::notifications`].
    #[serde(default)]
    pub notifications: Option<bool>,
    /// See [`PasteSettingsView::auto_copy`].
    #[serde(default)]
    pub auto_copy: Option<bool>,
    /// See [`PasteSettingsView::clipboard_sync`].
    #[serde(default)]
    pub clipboard_sync: Option<bool>,
    /// See [`PasteSettingsView::sync_lifetime`]; [`PasteLifetime::Unknown`] is refused.
    #[serde(default)]
    pub sync_lifetime: Option<PasteSyncLifetime>,
    /// See [`PasteSettingsView::sync_images`].
    #[serde(default)]
    pub sync_images: Option<bool>,
    /// See [`PasteSettingsView::sync_target`].
    #[serde(default)]
    pub sync_target: Option<PasteTarget>,
    /// See [`PasteSettingsView::default_lifetime`].
    #[serde(default)]
    pub default_lifetime: Option<PasteLifetime>,
    /// See [`PasteSettingsView::default_target`].
    #[serde(default)]
    pub default_target: Option<PasteTarget>,
}

/// The lifetime of synced pastes in a [`PasteSettingsChange`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PasteSyncLifetime {
    /// Follow the default lifetime.
    Default,
    /// This one.
    Fixed(PasteLifetime),
    /// A value from a newer client (refused with `BadRequest`).
    #[serde(other)]
    Unknown,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifetimes_parse_and_map() {
        for l in PasteLifetime::ALL {
            assert_eq!(PasteLifetime::parse(l.as_str()), Some(l));
        }
        assert_eq!(PasteLifetime::parse(" 1H "), Some(PasteLifetime::OneHour));
        assert_eq!(PasteLifetime::parse("2h"), None);
        assert_eq!(PasteLifetime::TenMinutes.ms(), Some(Some(600_000)));
        assert_eq!(PasteLifetime::Never.ms(), Some(None));
        assert_eq!(PasteLifetime::Unknown.ms(), None);
        // D90: the cap hides "never" and longer choices; a saved "never" clamps to the longest.
        assert_eq!(PasteLifetime::offered(None), PasteLifetime::ALL.to_vec());
        let day = 24 * 3600;
        assert_eq!(
            PasteLifetime::offered(Some(366 * day)),
            PasteLifetime::ALL[..5].to_vec()
        );
        assert_eq!(
            PasteLifetime::offered(Some(day)),
            [
                PasteLifetime::TenMinutes,
                PasteLifetime::OneHour,
                PasteLifetime::OneDay
            ]
        );
        assert_eq!(
            PasteLifetime::Never.clamp_to(Some(366 * day)),
            PasteLifetime::ThirtyDays
        );
        assert_eq!(
            PasteLifetime::SevenDays.clamp_to(Some(2 * day)),
            PasteLifetime::OneDay
        );
        assert_eq!(PasteLifetime::Never.clamp_to(None), PasteLifetime::Never);
        assert!(!PasteLifetime::Unknown.allowed_under(None));
    }

    /// The paste requests, replies and event survive the frame codec (CBOR), and a value from a
    /// newer peer falls back to `Unknown` instead of failing the frame.
    #[test]
    fn ipc_round_trips() {
        use crate::ipc::{
            ClientMsg, Event, Reply, Request, RequestFrame, ResponseFrame, ServerMsg, decode,
            encode,
        };
        let req = ClientMsg::Request(RequestFrame {
            id: 7,
            request: Request::PasteSend {
                draft: PasteDraftView {
                    content: PasteSendContent::Text(SecretField::from_str_copy("synthetic")),
                    target: Some(PasteTarget::Device("dev1".into())),
                    lifetime: Some(PasteLifetime::OneHour),
                    secret: true,
                    once: true,
                    pinned: false,
                    title: Some("t".into()),
                    page_url: None,
                    toast: true,
                },
            },
        });
        let bytes = encode(&req).unwrap();
        let ClientMsg::Request(f) = decode::<ClientMsg>(&bytes[4..]).unwrap() else {
            panic!()
        };
        let Request::PasteSend { draft } = f.request else {
            panic!()
        };
        let PasteSendContent::Text(t) = &draft.content else {
            panic!()
        };
        assert_eq!(t.expose_str(), Some("synthetic"));
        assert_eq!(draft.target, Some(PasteTarget::Device("dev1".into())));
        assert_eq!(draft.lifetime, Some(PasteLifetime::OneHour));
        assert!(draft.secret && draft.once && draft.toast);
        assert_eq!(Request::PasteList.name(), "paste_list");

        let list = PasteListView {
            state: PasteServiceState::NeedsReset,
            live: true,
            seq: Some(3),
            entries: vec![PasteSummary {
                id: "p1".into(),
                state: PasteEntryState::Opened,
                kind: Some(PasteKind::Image),
                secret: Some(false),
                ..PasteSummary::default()
            }],
            max_file_bytes: Some(100),
            max_lifetime_s: Some(86_400),
        };
        let resp = ServerMsg::Response(ResponseFrame {
            id: 7,
            result: Ok(Reply::Pastes(list.clone())),
        });
        let bytes = encode(&resp).unwrap();
        let ServerMsg::Response(r) = decode::<ServerMsg>(&bytes[4..]).unwrap() else {
            panic!()
        };
        assert!(matches!(r.result, Ok(Reply::Pastes(v)) if v == list));
        let status = crate::ipc::SessionStatus {
            paste_state: Some(PasteServiceState::Ready),
            paste_seq: Some(9),
            ..Default::default()
        };
        let bytes = encode(&ServerMsg::Event(Event::StateChanged(status.clone()))).unwrap();
        assert!(matches!(
            decode::<ServerMsg>(&bytes[4..]).unwrap(),
            ServerMsg::Event(Event::StateChanged(s)) if s == status
        ));

        // Newer values: `Unknown`, not an error.
        #[derive(serde::Serialize)]
        enum Newer {
            FiveYears,
        }
        let mut buf = Vec::new();
        ciborium::into_writer(&Newer::FiveYears, &mut buf).unwrap();
        let l: PasteLifetime = ciborium::from_reader(&buf[..]).unwrap();
        assert_eq!(l, PasteLifetime::Unknown);
        let st: PasteServiceState = ciborium::from_reader(&buf[..]).unwrap();
        assert_eq!(st, PasteServiceState::Unknown);
    }

    #[test]
    fn defaults_follow_paste_md_9() {
        let s = PasteSettingsView::default();
        assert!(!s.notifications && !s.auto_copy && !s.clipboard_sync);
        assert!(s.sync_images);
        assert_eq!(s.default_lifetime, PasteLifetime::SevenDays);
        assert_eq!(s.default_target, PasteTarget::All);
        assert_eq!(s.sync_target, PasteTarget::All);
        assert_eq!(s.sync_lifetime, None);
    }
}
