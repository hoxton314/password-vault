//! The picker's "Type the latest paste" (D72, paste.md §8.3, P12): the newest text paste from
//! another device, typed into the target by the **daemon** through the hotkey-fill path
//! (`Request::PasteType`): the text never reaches the picker. A Secret paste needs the same touch
//! as typing a password (the daemon asks; the picker shows the touch prompt as for an item).
//!
//! The picker gets the list's summaries only (`PasteList`, like the tray panel; the daemon strips a
//! Secret paste's title, file name, page URL and preview for the picker): which paste is the
//! latest, who sent it and whether it is Secret. Pastes don't show as search results (the search
//! is over item names only). A one-time paste that wasn't taken yet isn't
//! offered (its kind is unknown until it is taken, and typing would take it even if it turned out
//! to be a file).

use pvault_native::ipc::{PasteEntryState, PasteKind, PasteSummary};

/// What the picker offers to type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LatestPaste {
    /// Paste id.
    pub id: String,
    /// Who sent it (cleaned for display).
    pub from: String,
    /// When it was made (ms since the epoch).
    pub created_at: Option<u64>,
    /// Secret: typing asks for the touch.
    pub secret: bool,
}

/// The newest text paste from another device that this device can read.
pub fn latest(pastes: &[PasteSummary]) -> Option<LatestPaste> {
    pastes
        .iter()
        .filter(|e| {
            !e.from_this_device
                && e.state == PasteEntryState::Opened
                && e.kind == Some(PasteKind::Text)
        })
        .max_by_key(|e| e.created_at.unwrap_or(0))
        .map(|e| LatestPaste {
            id: e.id.clone(),
            from: e
                .sender_name
                .as_deref()
                .map(pvault_native::ipc::text::clean)
                .unwrap_or_else(|| "another device".into()),
            created_at: e.created_at,
            secret: e.secret == Some(true),
        })
}

/// The entry's line: "Type the latest paste from Phone" (Secret: "… Secret paste …").
pub fn label(p: &LatestPaste) -> String {
    let what = if p.secret { "Secret paste" } else { "paste" };
    format!(
        "Type the latest {what} from {}",
        pvault_ui::widget::ellipsize(&p.from, 32)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(id: &str, at: u64) -> PasteSummary {
        PasteSummary {
            id: id.into(),
            sender_name: Some("Phone".into()),
            created_at: Some(at),
            state: PasteEntryState::Opened,
            kind: Some(PasteKind::Text),
            secret: Some(false),
            ..PasteSummary::default()
        }
    }

    #[test]
    fn newest_readable_text_from_another_device() {
        let mut own = p("own", 900);
        own.from_this_device = true;
        let mut file = p("file", 800);
        file.kind = Some(PasteKind::File);
        let mut once = p("once", 700);
        once.state = PasteEntryState::NotOpened;
        once.kind = None;
        once.one_time = true;
        let mut bad = p("bad", 600);
        bad.state = PasteEntryState::Unreadable;
        let mut pinned_old = p("pinned", 100);
        pinned_old.pinned = true;
        let mut secret = p("secret", 500);
        secret.secret = Some(true);
        let list = vec![pinned_old, own, file, once, bad, secret, p("plain", 400)];
        let l = latest(&list).unwrap();
        assert_eq!(l.id, "secret", "newest by time, pinned or not");
        assert!(l.secret);
        assert_eq!(label(&l), "Type the latest Secret paste from Phone");
        assert_eq!(latest(&list[..1]).unwrap().id, "pinned");
        assert_eq!(latest(&list[1..5]), None);
    }
}
