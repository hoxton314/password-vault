//! List summaries and the arrival rules (paste.md §5): pure functions over the core's list and
//! opened pastes, so the rules are tested without a server.

use std::collections::{HashMap, HashSet};

use pvault_core::client::{PasteList, PasteListEntry, PastePlain, PasteState};
use pvault_core::encoding::DeviceId;
use pvault_core::paste::{PasteContent, PasteId};
use pvault_native::ipc::{
    PASTE_PREVIEW_CHARS, PasteEntryState, PasteKind, PasteListView, PasteSummary,
};

/// The previewable image types (paste.md §10). The `mime` field is only a hint for the label; a
/// preview decides by the bytes.
const IMAGE_MIMES: [&str; 4] = ["image/png", "image/jpeg", "image/gif", "image/webp"];

/// Longest text that counts as a link (`page_url` is at most 8 KiB, data-model §18.1).
const MAX_LINK: usize = 8 * 1024;

/// The label kind of a file with type `mime`.
pub(crate) fn file_kind(mime: &str) -> PasteKind {
    let base = mime
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if IMAGE_MIMES.contains(&base.as_str()) {
        PasteKind::Image
    } else {
        PasteKind::File
    }
}

/// Whether `s` (trimmed) is one `http(s)` URL and nothing else (paste.md §10: only those get an
/// "Open" button).
pub(crate) fn is_link(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() || t.len() > MAX_LINK || t.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return false;
    }
    let lower = t.get(..8).unwrap_or(t).to_ascii_lowercase();
    let rest = if lower.starts_with("https://") {
        &t[8..]
    } else if lower.starts_with("http://") {
        &t[7..]
    } else {
        return false;
    };
    !rest.is_empty() && !rest.starts_with('/')
}

/// The first [`PASTE_PREVIEW_CHARS`] characters of `text`, and whether it was cut.
pub(crate) fn preview(text: &str) -> (String, bool) {
    let mut out = String::new();
    for (n, c) in text.chars().enumerate() {
        if n == PASTE_PREVIEW_CHARS {
            return (out, true);
        }
        out.push(c);
    }
    (out, false)
}

/// The account's device names, and this device.
pub(crate) struct Devices<'a> {
    /// This device.
    pub(crate) me: DeviceId,
    /// Names by id (from `GET /v1/devices`).
    pub(crate) names: &'a HashMap<DeviceId, String>,
}

/// D106 (the sibling of D105 (c)): whether a paste is kept from a caller that isn't trusted.
///
/// Clipboard sync marks a paste Secret when the copied value is in the vault or is the daemon's own
/// last copy (paste.md §7.3). A process of the same user can put a value of its choice on the
/// clipboard, so everything about the resulting paste that follows from that marking (the Secret
/// flag, the missing preview, the 2-minute lifetime, whether a read asks for the touch) would tell
/// it whether the value matched. Such a caller therefore doesn't get this device's clipboard-sync
/// pastes at all: not in a list, and not by id. A paste of this device that isn't opened here (its
/// source is unknown) is kept back the same way, unless it is one-time (sync never sends those).
/// Pastes from other devices and the caller's own sends are not affected.
pub(crate) fn hidden_from_untrusted(
    header: &pvault_core::paste::PasteHeader,
    plain: Option<&PastePlain>,
    me: DeviceId,
) -> bool {
    if header.sender_device_id != me {
        return false;
    }
    match plain {
        Some(p) => p.body.source == Some(pvault_core::paste::PasteSource::ClipboardSync),
        None => !header.burn,
    }
}

/// One list entry as the IPC summary (no content beyond the preview of a text that isn't Secret).
pub(crate) fn summary(
    entry: &PasteListEntry,
    plain: Option<&PastePlain>,
    d: &Devices<'_>,
) -> PasteSummary {
    let h = &entry.header;
    let mut s = PasteSummary {
        id: h.paste_id.to_b64url(),
        sender_device_id: h.sender_device_id.to_b64url(),
        sender_name: d.names.get(&h.sender_device_id).cloned(),
        from_this_device: h.sender_device_id == d.me,
        target_device_id: h.target_device_id.map(|t| t.to_b64url()),
        target_name: h.target_device_id.and_then(|t| d.names.get(&t).cloned()),
        to_this_device: h.target_device_id == Some(d.me),
        created_at: h.created_at,
        expires_at: h.expires_at,
        pinned: h.pinned,
        one_time: h.burn,
        taken: h.taken,
        state: match entry.state {
            PasteState::NotOpened => PasteEntryState::NotOpened,
            PasteState::Opened => PasteEntryState::Opened,
            PasteState::Unreadable(_) => PasteEntryState::Unreadable,
        },
        unreadable: match entry.state {
            PasteState::Unreadable(code) => Some(code.to_owned()),
            _ => None,
        },
        ..PasteSummary::default()
    };
    let Some(p) = plain.filter(|_| entry.state == PasteState::Opened) else {
        return s;
    };
    let b = &p.body;
    s.secret = Some(b.secret);
    s.title = b.title.clone();
    s.source = b.source.as_ref().map(|x| x.as_str().to_owned());
    match &b.content {
        PasteContent::Text(t) => {
            let text = t.expose_secret();
            s.kind = Some(PasteKind::Text);
            s.size = Some(text.len() as u64);
            if !b.secret {
                let (pv, cut) = preview(text);
                s.preview = Some(pv);
                s.preview_truncated = cut;
                s.link = is_link(text);
            }
        }
        PasteContent::File(f) => {
            s.kind = Some(file_kind(&f.mime));
            s.size = Some(f.size);
            s.file_name = Some(f.name.clone());
            s.mime = Some(f.mime.clone());
        }
    }
    if !b.secret {
        s.page_url = b.page_url.clone();
        if let Some(u) = &b.page_url {
            s.link |= is_link(u);
        }
    }
    s
}

/// A new entry seen by a list (not in the previous one), for the notification and auto-copy rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Arrival {
    pub(crate) id: PasteId,
    pub(crate) sender: DeviceId,
    pub(crate) target: Option<DeviceId>,
    pub(crate) one_time: bool,
    /// The server's completion time (for "newest").
    pub(crate) created_at: u64,
    /// The sender's creation time, bound in the record's AD (for the liveness rule).
    pub(crate) client_created_at: u64,
    /// `blob_size` was set: a file (images are files).
    pub(crate) has_blob: bool,
    /// Known once opened.
    pub(crate) secret: Option<bool>,
    pub(crate) kind: Option<PasteKind>,
    pub(crate) size: Option<u64>,
}

/// The entries of `list` not in `known`, newest first.
pub(crate) fn arrivals(
    list: &PasteList,
    known: &HashSet<PasteId>,
    opened: impl Fn(&PasteId) -> Option<(bool, PasteKind, u64)>,
) -> Vec<Arrival> {
    let mut out: Vec<Arrival> = list
        .entries
        .iter()
        .filter(|e| {
            !known.contains(&e.header.paste_id) && !matches!(e.state, PasteState::Unreadable(_))
        })
        .map(|e| {
            let h = &e.header;
            let o = opened(&h.paste_id);
            Arrival {
                id: h.paste_id,
                sender: h.sender_device_id,
                target: h.target_device_id,
                one_time: h.burn,
                created_at: h.created_at.unwrap_or(0),
                client_created_at: h.client_created_at,
                has_blob: h.blob_size.is_some(),
                secret: o.map(|o| o.0),
                kind: o.map(|o| o.1),
                size: o.map(|o| o.2),
            }
        })
        .collect();
    out.sort_by(|a, b| b.created_at.cmp(&a.created_at).then(a.id.cmp(&b.id)));
    out
}

/// The arrivals that may be notified or auto-copied (paste.md §5.2, §5.3; D105 (b), audit run 2):
/// the core's [`is_live_arrival`](pvault_core::paste::is_live_arrival) for each. `arrivals` are
/// already the entries not seen before in this unlock ([`arrivals`]); `via_nudge` says the list
/// was started for a server `paste` nudge and wasn't this unlock's first. The others stay in the
/// list only: a paste the server withheld across a lock or serves again after its delete, take or
/// expiry has a sealed creation time before this unlock or outside the live window.
///
/// Review of the fix: the creation time counts only when it was verified, which is when the paste
/// was opened here (the open checks the record's AD). An arrival that wasn't opened (its fetch or
/// open failed for a reason other than the core's checks) still carries the header's unverified
/// time, which the server chooses, so it is never live. The exception is the spec's: a one-time
/// paste not yet taken, whose take verifies the time before anything is copied.
pub(crate) fn live_only(
    arrivals: Vec<Arrival>,
    via_nudge: bool,
    unlock_started_at: u64,
    now: u64,
) -> Vec<Arrival> {
    arrivals
        .into_iter()
        .filter(|a| a.one_time || a.secret.is_some())
        .filter(|a| {
            pvault_core::paste::is_live_arrival(&pvault_core::paste::LiveArrival {
                via_nudge,
                seen_before: false,
                client_created_at: a.client_created_at,
                unlock_started_at,
                now,
            })
        })
        .collect()
}

/// Whether an arrival is for this device at all: from another device, and untargeted or targeted
/// here (paste.md §5.2, §5.3).
pub(crate) fn for_me(a: &Arrival, me: DeviceId) -> bool {
    a.sender != me && a.target.is_none_or(|t| t == me)
}

/// The notifications for `arrivals` (paste.md §5.2): only for this device, never content.
pub(crate) fn notified(arrivals: &[Arrival], me: DeviceId) -> Vec<&Arrival> {
    arrivals.iter().filter(|a| for_me(a, me)).collect()
}

/// The one arrival auto-copy applies (paste.md §5.3), from a **live** list only: the newest one for
/// this device that is text or an image (a one-time paste only when targeted here, and then it is
/// taken first, so its kind is known only after; one with a blob may turn out a file and is then
/// not copied). Never a file. `None` on catch-up.
pub(crate) fn auto_copy_pick(arrivals: &[Arrival], me: DeviceId, live: bool) -> Option<&Arrival> {
    if !live {
        return None;
    }
    arrivals.iter().find(|a| {
        if !for_me(a, me) {
            return false;
        }
        if a.one_time {
            return a.target == Some(me);
        }
        matches!(a.kind, Some(PasteKind::Text | PasteKind::Image))
    })
}

/// "1.2 KB", "340 KB", "2.1 MB" (decimal units, as the spec writes them).
/// Review L5: the list for the tray panel and the picker: a Secret paste keeps no title, file name,
/// page URL or preview (summaries only, nothing beyond "Secret paste"), and with `newest` only
/// that many of the newest pastes stay, in the list's order (pinned first).
pub(crate) fn for_quick_use(v: &mut PasteListView, newest: Option<usize>) {
    if let Some(n) = newest {
        let mut times: Vec<(Option<u64>, String)> = v
            .entries
            .iter()
            .map(|e| (e.created_at, e.id.clone()))
            .collect();
        times.sort_by_key(|a| std::cmp::Reverse(a.0));
        let keep: HashSet<String> = times.into_iter().take(n).map(|(_, id)| id).collect();
        v.entries.retain(|e| keep.contains(&e.id));
    }
    for e in &mut v.entries {
        if e.secret == Some(true) {
            e.title = None;
            e.file_name = None;
            e.page_url = None;
            e.preview = None;
            e.preview_truncated = false;
            e.link = false;
            e.mime = None;
        }
    }
}

pub(crate) fn fmt_size(n: u64) -> String {
    const UNITS: [&str; 4] = ["KB", "MB", "GB", "TB"];
    if n < 1000 {
        return format!("{n} B");
    }
    let mut v = n as f64 / 1000.0;
    let mut i = 0;
    while v >= 1000.0 && i + 1 < UNITS.len() {
        v /= 1000.0;
        i += 1;
    }
    if v < 10.0 {
        format!("{v:.1} {}", UNITS[i])
    } else {
        format!("{v:.0} {}", UNITS[i])
    }
}

/// A notification's summary (paste.md §5.2): sender and kind only, never content, a file name, a
/// title, a URL or a preview. `sender` is already cleaned for a notification.
pub(crate) fn notice_text(a: &Arrival, sender: &str) -> (String, String) {
    if a.secret == Some(true) {
        return (format!("Secret paste from {sender}"), String::new());
    }
    if a.one_time && a.secret.is_none() {
        return (format!("One-time paste from {sender}"), String::new());
    }
    let what = match a.kind {
        Some(PasteKind::Text) => "text",
        Some(PasteKind::Image) => "image",
        Some(_) => "file",
        None if a.has_blob => "file",
        None => "text",
    };
    let body = match a.size {
        Some(n) => format!("{what}, {}", fmt_size(n)),
        None => what.to_owned(),
    };
    let head = if a.one_time {
        "One-time paste"
    } else {
        "Paste"
    };
    (format!("{head} from {sender}"), body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pvault_core::paste::PasteHeader;

    fn dev(b: u8) -> DeviceId {
        DeviceId::from_bytes([b; 16])
    }

    fn arrival(id: u8, sender: u8, target: Option<u8>, one_time: bool, t: u64) -> Arrival {
        Arrival {
            id: PasteId::from_bytes([id; 16]),
            sender: dev(sender),
            target: target.map(dev),
            one_time,
            created_at: t,
            client_created_at: t,
            has_blob: false,
            secret: Some(false),
            kind: Some(PasteKind::Text),
            size: Some(10),
        }
    }

    #[test]
    fn links_and_previews() {
        assert!(is_link("https://example.org/x?y=1"));
        assert!(is_link("  http://example.org  "));
        assert!(!is_link("https://"));
        assert!(!is_link("https:///path"));
        assert!(!is_link("see https://example.org"));
        assert!(!is_link("javascript:alert(1)"));
        assert!(!is_link("ftp://example.org"));
        assert!(!is_link("file:///etc/passwd"));
        let long = "é".repeat(250);
        let (p, cut) = preview(&long);
        assert_eq!(p.chars().count(), PASTE_PREVIEW_CHARS);
        assert!(cut);
        assert_eq!(preview("short"), ("short".into(), false));
        assert_eq!(file_kind("image/PNG; x=y"), PasteKind::Image);
        assert_eq!(file_kind("image/svg+xml"), PasteKind::File);
        assert_eq!(file_kind("application/pdf"), PasteKind::File);
    }

    #[test]
    fn sizes() {
        assert_eq!(fmt_size(999), "999 B");
        assert_eq!(fmt_size(1200), "1.2 KB");
        assert_eq!(fmt_size(340_000), "340 KB");
        assert_eq!(fmt_size(2_100_000), "2.1 MB");
    }

    /// paste.md §5.2: never for own pastes or pastes targeted elsewhere; Secret and one-time say
    /// only that.
    #[test]
    fn notifications_follow_the_rules() {
        let me = dev(1);
        let a = vec![
            arrival(1, 1, None, false, 5),    // own
            arrival(2, 2, Some(3), false, 4), // elsewhere
            arrival(3, 2, None, false, 3),    // for all
            arrival(4, 2, Some(1), false, 2), // for me
        ];
        let n: Vec<u8> = notified(&a, me)
            .iter()
            .map(|a| a.id.as_bytes()[0])
            .collect();
        assert_eq!(n, vec![3, 4]);
        let (s, b) = notice_text(&a[2], "the desktop");
        assert_eq!(
            (s.as_str(), b.as_str()),
            ("Paste from the desktop", "text, 10 B")
        );
        let mut sec = a[2].clone();
        sec.secret = Some(true);
        assert_eq!(
            notice_text(&sec, "the desktop").0,
            "Secret paste from the desktop"
        );
        assert_eq!(notice_text(&sec, "the desktop").1, "");
        let mut once = a[2].clone();
        once.one_time = true;
        once.secret = None;
        once.kind = None;
        once.size = None;
        assert_eq!(
            notice_text(&once, "the desktop").0,
            "One-time paste from the desktop"
        );
    }

    /// paste.md §5.3: live only, newest, text or image, never files, one-time only when targeted
    /// here, never own or elsewhere-targeted.
    #[test]
    fn auto_copy_rules() {
        let me = dev(1);
        let mut file = arrival(9, 2, None, false, 50);
        file.kind = Some(PasteKind::File);
        file.has_blob = true;
        let a = vec![
            arrival(1, 1, None, false, 40),    // own
            file,                              // a file
            arrival(2, 2, None, true, 30),     // one-time, untargeted
            arrival(3, 2, Some(4), false, 20), // elsewhere
            arrival(4, 2, None, false, 10),    // ok
            arrival(5, 2, None, false, 5),     // older
        ];
        assert_eq!(
            auto_copy_pick(&a, me, true).map(|a| a.id.as_bytes()[0]),
            Some(4)
        );
        assert_eq!(auto_copy_pick(&a, me, false), None, "never on catch-up");
        let targeted = vec![
            arrival(6, 2, Some(1), true, 60),
            arrival(7, 2, None, false, 1),
        ];
        assert_eq!(
            auto_copy_pick(&targeted, me, true).map(|a| a.id.as_bytes()[0]),
            Some(6),
            "a one-time paste targeted here"
        );
        let mut img = arrival(8, 2, None, false, 1);
        img.kind = Some(PasteKind::Image);
        assert!(auto_copy_pick(&[img], me, true).is_some());
    }

    /// Audit run 2, D105 (b): only arrivals through a nudge whose sealed creation time lies in
    /// this unlock and the live window are notified or auto-copied; a paste the server withheld
    /// across the lock or serves again later is listed only.
    #[test]
    fn audit2_only_live_arrivals_are_notified_or_copied() {
        const UNLOCK: u64 = 1_800_000_000_000;
        let me = dev(1);
        let now = UNLOCK + 600_000;
        let ids = |v: &[Arrival]| v.iter().map(|a| a.id.as_bytes()[0]).collect::<Vec<u8>>();
        let a = vec![
            arrival(1, 2, None, false, now - 1_000),      // just made
            arrival(2, 2, None, false, UNLOCK - 60_000),  // made while locked, withheld
            arrival(3, 2, None, false, now - 86_400_000), // an old paste served again
            arrival(4, 2, Some(1), true, now - 400_000),  // one-time, outside the window
        ];
        let live = live_only(a.clone(), true, UNLOCK, now);
        assert_eq!(ids(&live), vec![1]);
        assert_eq!(
            ids(&notified(&live, me).into_iter().cloned().collect::<Vec<_>>()),
            vec![1]
        );
        assert_eq!(
            auto_copy_pick(&live, me, true).map(|a| a.id.as_bytes()[0]),
            Some(1)
        );
        // Not through a nudge (catch-up, reconnect, poll, own change): nothing.
        assert!(live_only(a.clone(), false, UNLOCK, now).is_empty());
        // Only stale arrivals: nothing is notified or picked, whatever the nudge says.
        let stale = live_only(a[1..].to_vec(), true, UNLOCK, now);
        assert!(notified(&stale, me).is_empty());
        assert_eq!(auto_copy_pick(&stale, me, true), None);
    }

    /// Audit run 2 review (D105 (b)): an arrival that isn't opened and isn't one-time has an
    /// unverified creation time (the server's choice), so it is listed only, however fresh the
    /// time looks. A one-time paste not yet taken keeps the spec's rule.
    #[test]
    fn audit2_unopened_arrival_is_never_live() {
        const UNLOCK: u64 = 1_800_000_000_000;
        let now = UNLOCK + 600_000;
        let me = dev(1);
        let unopened = |mut a: Arrival| {
            a.secret = None;
            a.kind = None;
            a.size = None;
            a
        };
        let fresh = arrival(1, 2, None, false, now - 1_000);
        assert_eq!(live_only(vec![fresh.clone()], true, UNLOCK, now).len(), 1);
        let not_opened = unopened(fresh);
        let live = live_only(vec![not_opened], true, UNLOCK, now);
        assert!(live.is_empty(), "not opened, not one-time: listed only");
        assert!(notified(&live, me).is_empty());
        assert_eq!(auto_copy_pick(&live, me, true), None);
        let one_time = unopened(arrival(2, 2, Some(1), true, now - 1_000));
        assert_eq!(live_only(vec![one_time], true, UNLOCK, now).len(), 1);
    }

    #[test]
    fn arrivals_are_new_and_newest_first() {
        let h = |id: u8, t: u64| PasteListEntry {
            header: PasteHeader {
                paste_id: PasteId::from_bytes([id; 16]),
                sender_device_id: dev(2),
                target_device_id: None,
                paste_root_epoch: 1,
                client_created_at: t,
                created_at: Some(t),
                expires_at: None,
                burn: false,
                pinned: false,
                record_size: 400,
                blob_size: None,
                taken: false,
            },
            state: PasteState::NotOpened,
        };
        let list = PasteList {
            seq: 3,
            entries: vec![h(1, 10), h(2, 30), h(3, 20)],
        };
        let known: HashSet<PasteId> = [PasteId::from_bytes([1; 16])].into();
        let a = arrivals(&list, &known, |_| None);
        let ids: Vec<u8> = a.iter().map(|a| a.id.as_bytes()[0]).collect();
        assert_eq!(ids, vec![2, 3]);
    }

    /// Review L5: the panel gets the newest five, and no Secret paste's name, title or URL.
    #[test]
    fn quick_use_lists_are_minimal() {
        use pvault_native::ipc::PasteSummary;
        let e = |id: &str, at: u64, secret: bool, pinned: bool| PasteSummary {
            id: id.into(),
            created_at: Some(at),
            secret: Some(secret),
            pinned,
            title: Some("synthetic title".into()),
            file_name: Some("synthetic.txt".into()),
            page_url: Some("https://example.com/".into()),
            preview: (!secret).then(|| "synthetic".into()),
            ..PasteSummary::default()
        };
        let mut v = PasteListView {
            entries: vec![
                e("old-pinned", 1, false, true),
                e("s", 9, true, false),
                e("a", 8, false, false),
                e("b", 7, false, false),
                e("c", 6, false, false),
                e("d", 5, false, false),
                e("x", 4, false, false),
            ],
            ..PasteListView::default()
        };
        for_quick_use(&mut v, Some(5));
        let ids: Vec<&str> = v.entries.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(
            ids,
            ["s", "a", "b", "c", "d"],
            "newest five, list order kept"
        );
        let s = &v.entries[0];
        assert!(s.title.is_none() && s.file_name.is_none() && s.page_url.is_none());
        assert!(s.preview.is_none());
        assert_eq!(
            v.entries[1].preview.as_deref(),
            Some("synthetic"),
            "plain previews stay"
        );
        assert_eq!(v.entries[1].title.as_deref(), Some("synthetic title"));
        // The picker: no cut, Secret stripped.
        let mut all = PasteListView {
            entries: vec![e("s", 1, true, false), e("p", 2, false, false)],
            ..PasteListView::default()
        };
        for_quick_use(&mut all, None);
        assert_eq!(all.entries.len(), 2);
        assert!(all.entries[0].title.is_none());
    }
}
