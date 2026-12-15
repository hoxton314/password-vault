//! The tray panel's "Pastes" tab (D72, paste.md §8.3, TM-R54): the newest five pastes with
//! Copy, and "Send clipboard". (A section of Home until the owner asked for the extension
//! popup's Logins | Paste tab split, 2026-12-11; what it may do is unchanged.)
//!
//! The panel never receives a paste's content: it lists **summaries** (`PasteList`; the daemon
//! sends the panel at most the newest five, and a Secret one without its title, file name, page URL
//! or preview: only "Secret paste"; a text that isn't Secret keeps its short preview) and asks the
//! daemon to copy (`PasteCopy`,
//! the daemon writes the clipboard; only "copied" comes back) or to send what the clipboard holds
//! (`PasteSend` with `FromClipboard`: the daemon reads it). Copies follow the panel's touch gate
//! like item copies (the daemon decides; a touch prompt shows in the prompt window, and the panel
//! waits with `busy` as for an item copy). Only the four requests of [`panel_may_send`] are ever
//! built here; the daemon's allow-list refuses anything else from the panel anyway.

use std::time::{SystemTime, UNIX_EPOCH};

use iced::Task;
use pvault_native::ipc::{
    ClientError, PasteDraftView, PasteEntryState, PasteKind, PasteLifetime, PasteSendContent,
    PasteServiceState, PasteSummary, Reply, Request,
};

use super::{Clip, Message, Panel, c, call, err_text};

/// Pastes the section lists.
pub const PASTE_ROWS: usize = 5;

/// The paste requests the panel may send (TM-R54 as amended for D72; the daemon's
/// `tray_panel_may` is the real gate): the list, Copy, Take, and Send of the clipboard.
pub fn panel_may_send(r: &Request) -> bool {
    match r {
        Request::PasteList | Request::PasteCopy { .. } | Request::PasteTake { .. } => true,
        Request::PasteSend { draft } => matches!(draft.content, PasteSendContent::FromClipboard),
        _ => false,
    }
}

/// "Send clipboard" (paste.md §4): the daemon reads the clipboard; target and lifetime are the
/// device's defaults unless a lifetime was picked here.
pub fn send_clipboard_request(lifetime: Option<PasteLifetime>) -> Request {
    Request::PasteSend {
        draft: PasteDraftView {
            content: PasteSendContent::FromClipboard,
            target: None,
            lifetime,
            secret: false,
            once: false,
            pinned: false,
            title: None,
            page_url: None,
            toast: false,
        },
    }
}

/// Whether the daemon can copy this paste (text, image, or a one-time paste waiting here, which
/// the copy takes).
pub fn copyable(e: &PasteSummary) -> bool {
    e.state != PasteEntryState::Unreadable
        && ((e.one_time && !e.taken && e.state == PasteEntryState::NotOpened)
            || matches!(e.kind, Some(PasteKind::Text | PasteKind::Image)))
}

/// A row's first line: never content of a Secret paste ("Secret paste"), a waiting one-time paste
/// as "One-time paste from X", a text's first preview line, a file's name.
pub fn row_label(e: &PasteSummary) -> String {
    let from = || {
        if e.from_this_device {
            "this device".to_owned()
        } else {
            e.sender_name
                .as_deref()
                .map(c)
                .unwrap_or_else(|| "another device".into())
        }
    };
    if e.state == PasteEntryState::Unreadable {
        return "Unreadable paste".into();
    }
    if e.one_time && !e.taken && e.state == PasteEntryState::NotOpened {
        return format!("One-time paste from {}", from());
    }
    if e.secret == Some(true) {
        return if e.kind == Some(PasteKind::Image) {
            "Secret image".into()
        } else {
            "Secret paste".into()
        };
    }
    if let Some(t) = e.title.as_deref().filter(|t| !t.trim().is_empty()) {
        return c(t);
    }
    match e.kind {
        Some(PasteKind::Text) => e
            .preview
            .as_deref()
            .and_then(|p| p.lines().find(|l| !l.trim().is_empty()))
            .map(|l| c(l.trim()))
            .unwrap_or_else(|| "Text".into()),
        Some(PasteKind::Image | PasteKind::File) => e
            .file_name
            .as_deref()
            .map(c)
            .unwrap_or_else(|| "File".into()),
        _ => "Paste".into(),
    }
}

/// A row's second line: who sent it, when, and when it expires (the extension's
/// `lifetimeLeft`): `Phone · 2 min ago · 1 h left`.
pub fn row_meta(e: &PasteSummary, now_ms: u64) -> String {
    let mut s = if e.pinned {
        "Pinned · ".to_owned()
    } else {
        String::new()
    };
    s.push_str(&sent_line(e, now_ms));
    if let Some(left) = expiry_left(e.expires_at, now_ms) {
        s.push_str(" · ");
        s.push_str(&left);
    }
    s
}

/// "9 min left", "3 h left", "6 d left", "expired"; `None` for a paste that never expires.
pub fn expiry_left(expires_at: Option<u64>, now_ms: u64) -> Option<String> {
    const MIN: u64 = 60_000;
    const HOUR: u64 = 60 * MIN;
    const DAY: u64 = 24 * HOUR;
    let at = expires_at?;
    let left = at.saturating_sub(now_ms);
    Some(match left {
        0 => "expired".to_owned(),
        l if l < HOUR => format!("{} min left", l.div_ceil(MIN).max(1)),
        l if l < DAY => format!("{} h left", l.div_ceil(HOUR)),
        l => format!("{} d left", l.div_ceil(DAY)),
    })
}

/// Who sent it and when.
fn sent_line(e: &PasteSummary, now_ms: u64) -> String {
    let who = if e.from_this_device {
        "this device".to_owned()
    } else {
        e.sender_name
            .as_deref()
            .map(c)
            .unwrap_or_else(|| "another device".into())
    };
    let when = e.created_at.map(|t| {
        let s = now_ms.saturating_sub(t) / 1000;
        match s {
            0..60 => "just now".to_owned(),
            60..3600 => format!("{} min ago", s / 60),
            3600..86_400 => format!("{} h ago", s / 3600),
            _ => format!("{} d ago", s / 86_400),
        }
    });
    match when {
        Some(w) => format!("{who} · {w}"),
        None => who,
    }
}

pub(super) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// A paste list in a message.
#[derive(Debug, Clone)]
pub struct PasteListMsg(
    pub(super) Vec<PasteSummary>,
    pub(super) PasteServiceState,
    /// The server's paste lifetime cap in seconds (D90; `None` = none).
    pub(super) Option<u64>,
);

impl Panel {
    /// Sends one of the panel's paste requests; anything outside [`panel_may_send`] is refused
    /// here before it is built into a call.
    fn paste_call<T: Send + 'static>(
        &mut self,
        request: Request,
        f: impl FnOnce(Result<Reply, ClientError>) -> T + Send + 'static,
        msg: impl Fn(T) -> Message + Send + 'static,
    ) -> Task<Message> {
        if !panel_may_send(&request) {
            debug_assert!(false, "the panel never sends {}", request.name());
            return Task::none();
        }
        #[cfg(test)]
        self.paste_sent.push(request.name());
        match &self.conn {
            Some(conn) => call(conn, request, f, msg),
            None => Task::none(),
        }
    }

    /// Lists pastes (only while unlocked and the service is up).
    pub(super) fn load_pastes(&mut self) -> Task<Message> {
        if !self.unlocked() {
            return Task::none();
        }
        self.paste_call(
            Request::PasteList,
            |r| match r {
                Ok(Reply::Pastes(v)) => Ok(PasteListMsg(v.entries, v.state, v.max_lifetime_s)),
                Ok(_) => Err("unexpected reply".to_owned()),
                Err(e) => Err(err_text(e)),
            },
            Message::Pastes,
        )
    }

    /// The paste counter in a status or `PastesChanged` moved: list again.
    pub(super) fn paste_seq_seen(&mut self, seq: Option<u64>) -> Task<Message> {
        match seq {
            Some(n) if self.paste_seq != Some(n) => {
                self.paste_seq = Some(n);
                self.load_pastes()
            }
            _ => Task::none(),
        }
    }

    /// The newest pastes the section shows (the daemon's order: pinned first, then newest).
    pub fn paste_rows(&self) -> &[PasteSummary] {
        &self.pastes[..self.pastes.len().min(PASTE_ROWS)]
    }

    pub(super) fn copy_paste(&mut self, id: String) -> Task<Message> {
        if self.busy || !self.unlocked() {
            return Task::none();
        }
        if !self.pastes.iter().any(|e| e.id == id && copyable(e)) {
            return Task::none();
        }
        self.busy = true;
        self.note = Some((pvault_ui::Tone::Info, "Copying…".into()));
        self.paste_call(
            Request::PasteCopy {
                paste_id: id.clone(),
            },
            |r| match r {
                Ok(Reply::Copied {
                    clear_after_seconds,
                }) => Ok(clear_after_seconds),
                Ok(_) => Err("unexpected reply".to_owned()),
                Err(e) => Err(err_text(e)),
            },
            move |r| Message::PasteCopied(id.clone(), r),
        )
    }

    pub(super) fn send_clipboard(&mut self) -> Task<Message> {
        if self.busy || !self.unlocked() {
            return Task::none();
        }
        self.busy = true;
        self.note = Some((pvault_ui::Tone::Info, "Sending the clipboard…".into()));
        self.paste_call(
            send_clipboard_request(self.send_lifetime),
            |r| match r {
                Ok(Reply::PasteSent(_)) => Ok(()),
                Ok(_) => Err("unexpected reply".to_owned()),
                Err(e) => Err(err_text(e)),
            },
            Message::PasteSent,
        )
    }

    /// The paste messages.
    pub(super) fn paste_step(&mut self, m: Message) -> Task<Message> {
        match m {
            Message::Pastes(Ok(PasteListMsg(entries, state, cap))) => {
                if self.unlocked() {
                    self.pastes = entries;
                    self.paste_state = Some(state);
                    self.paste_failed = false;
                    // The selection stays on a row that is there.
                    self.paste_sel = self
                        .paste_sel
                        .min(self.paste_rows().len().saturating_sub(1));
                    // D90: a pick the server's cap no longer allows goes back to the default.
                    self.paste_cap = cap;
                    if self.send_lifetime.is_some_and(|l| !l.allowed_under(cap)) {
                        self.send_lifetime = None;
                    }
                }
                Task::none()
            }
            Message::Pastes(Err(_)) => {
                // A daemon without Paste (or a service that isn't up): the tab says so.
                self.pastes.clear();
                self.paste_failed = true;
                Task::none()
            }
            Message::PasteSelect(i) => {
                self.paste_sel = i.min(self.paste_rows().len().saturating_sub(1));
                Task::none()
            }
            Message::PasteCopy(id) => self.copy_paste(id),
            Message::PasteCopied(_, r) => {
                self.busy = false;
                self.prompt = None;
                match r {
                    Ok(secs) if secs > 0 => {
                        self.note = None;
                        self.clip = Some(Clip {
                            label: "Paste copied".into(),
                            from: None,
                            total: secs,
                            until: std::time::Instant::now()
                                + std::time::Duration::from_secs(secs.into()),
                            own: None,
                        });
                    }
                    Ok(_) => self.note = Some((pvault_ui::Tone::Safe, "Paste copied.".into())),
                    Err(e) => self.note = Some((pvault_ui::Tone::Danger, e)),
                }
                self.poll()
            }
            Message::SendClipboard => self.send_clipboard(),
            Message::SendLifetime(l) => {
                self.send_lifetime = l;
                Task::none()
            }
            Message::PasteSent(r) => {
                self.busy = false;
                self.prompt = None;
                self.note = Some(match r {
                    Ok(()) => (pvault_ui::Tone::Safe, "Clipboard sent.".into()),
                    Err(e) => (pvault_ui::Tone::Danger, e),
                });
                Task::none()
            }
            _ => Task::none(),
        }
    }
}
