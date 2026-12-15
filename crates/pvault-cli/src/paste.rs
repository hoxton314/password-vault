//! `pvault paste …` (D72, paste.md §8.2): everything goes through the daemon, which holds the list,
//! does the crypto and reads files and the clipboard itself. Secret content is never printed without
//! `--reveal`; the list shows Secret pastes as `••••••`.

use std::io::Write as _;

use pvault_native::ipc::{
    DeviceView, PasteDraftView, PasteEntryState, PasteKind, PasteLifetime, PasteListView,
    PasteSendContent, PasteSettingsChange, PasteSummary, PasteTarget, Reply, Request, SecretField,
};
use serde::Serialize;

use crate::cli::{PasteCommand, PasteSend, PasteSyncMode};
use crate::commands::{App, reply_as};
use crate::error::CliError;
use crate::format::{clean, date_ms, duration, table};

/// Rows `ls` shows without `--all`.
const LS_DEFAULT: usize = 20;
/// The shortest id prefix accepted.
const MIN_PREFIX: usize = 4;

/// `--expire`.
pub(crate) fn parse_lifetime(s: &str) -> Result<PasteLifetime, CliError> {
    PasteLifetime::parse(s).ok_or_else(|| {
        CliError::Usage(format!(
            "unknown lifetime {:?}: use 10m, 1h, 1d, 7d, 30d or never",
            clean(s)
        ))
    })
}

/// D90 (2), paste.md §2: a lifetime the server's cap doesn't allow (`keep`, `--expire never`, or
/// longer than the cap) is refused before anything is sent, naming what is allowed.
pub(crate) fn check_cap(l: PasteLifetime, cap: Option<u64>) -> Result<(), CliError> {
    if l.allowed_under(cap) || l == PasteLifetime::Unknown {
        return Ok(());
    }
    let offered: Vec<&str> = PasteLifetime::offered(cap)
        .into_iter()
        .map(PasteLifetime::as_str)
        .collect();
    let days = cap.unwrap_or(0) / 86_400;
    Err(CliError::Usage(if l == PasteLifetime::Never {
        format!(
            "this server doesn't keep pastes forever (at most {days} days): use one of {}",
            offered.join(", ")
        )
    } else {
        format!(
            "this server keeps pastes at most {days} days: use one of {}",
            offered.join(", ")
        )
    }))
}

/// `sync pause DURATION`: `90s`, `30m`, `1h`, `1d` (at most a day).
pub(crate) fn parse_pause(s: &str) -> Result<u64, CliError> {
    let s = s.trim().to_ascii_lowercase();
    let bad = || CliError::Usage("a duration like 30m, 1h or 1d (at most a day)".into());
    let (n, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit()).ok_or_else(bad)?);
    let n: u64 = n.parse().map_err(|_| bad())?;
    let secs = match unit {
        "s" => n,
        "m" => n * 60,
        "h" => n * 3600,
        "d" => n * 86_400,
        _ => return Err(bad()),
    };
    if secs == 0 || secs > 86_400 {
        return Err(bad());
    }
    Ok(secs)
}

/// What a list row shows of the content (never Secret content).
pub(crate) fn content_cell(e: &PasteSummary) -> String {
    match e.state {
        PasteEntryState::Unreadable => return "(unreadable paste)".into(),
        PasteEntryState::NotOpened if e.one_time => return "(one-time: take it)".into(),
        PasteEntryState::NotOpened => return "…".into(),
        _ => {}
    }
    if e.secret == Some(true) {
        return match e.kind {
            Some(PasteKind::Image) => "Secret image".into(),
            Some(PasteKind::File) => "Secret file".into(),
            _ => "••••••".into(),
        };
    }
    match e.kind {
        Some(PasteKind::Text) => {
            let first = e
                .preview
                .as_deref()
                .unwrap_or_default()
                .lines()
                .next()
                .unwrap_or_default();
            let mut t: String = first.chars().take(60).collect();
            if e.preview_truncated
                || first.chars().count() > 60
                || e.preview
                    .as_deref()
                    .is_some_and(|p| p.lines().nth(1).is_some())
            {
                t.push('…');
            }
            clean(&t)
        }
        Some(PasteKind::Image | PasteKind::File) => clean(e.file_name.as_deref().unwrap_or("file")),
        _ => String::new(),
    }
}

fn flags(e: &PasteSummary) -> String {
    let mut f = Vec::new();
    if e.pinned {
        f.push("pinned");
    }
    if e.secret == Some(true) {
        f.push("secret");
    }
    if e.one_time {
        f.push(if e.taken { "taken" } else { "one-time" });
    }
    if e.to_this_device {
        f.push("to me");
    } else if e.target_device_id.is_some() {
        f.push("targeted");
    }
    f.join(",")
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// The id of `query` in `list`: the full id or a unique start of it.
pub(crate) fn resolve(list: &PasteListView, query: &str) -> Result<String, CliError> {
    let q = query.trim();
    if q.len() < MIN_PREFIX {
        return Err(CliError::Usage(format!(
            "give at least {MIN_PREFIX} characters of the paste id"
        )));
    }
    let hits: Vec<&PasteSummary> = list
        .entries
        .iter()
        .filter(|e| e.id.starts_with(q))
        .collect();
    match hits.as_slice() {
        [one] => Ok(one.id.clone()),
        [] => Err(CliError::NotFound(format!("no paste {}", clean(q)))),
        many => Err(CliError::Ambiguous {
            what: clean(q),
            candidates: many.iter().map(|e| e.id.clone()).collect(),
        }),
    }
}

impl App {
    pub(crate) async fn paste(&mut self, action: PasteCommand) -> Result<(), CliError> {
        match action {
            PasteCommand::Send(s) => self.paste_send(s).await,
            PasteCommand::Ls { all } => self.paste_ls(all).await,
            PasteCommand::Show { id, reveal } => {
                let id = self.paste_id(&id).await?;
                self.paste_show(&id, reveal).await
            }
            PasteCommand::Copy { id } => {
                let id = self.paste_id(&id).await?;
                let secs = reply_as!(
                    self.call(Request::PasteCopy { paste_id: id }).await?,
                    Reply::Copied { clear_after_seconds } => clear_after_seconds,
                    "paste_copy"
                );
                if secs > 0 {
                    self.ui.notice(&format!("Copied; cleared in {secs} s."));
                } else {
                    self.ui.notice("Copied.");
                }
                Ok(())
            }
            PasteCommand::Take { id, reveal } => {
                let id = self.paste_id(&id).await?;
                let s = reply_as!(
                    self.call(Request::PasteTake { paste_id: id.clone() }).await?,
                    Reply::Paste(s) => s,
                    "paste_take"
                );
                match s.kind {
                    Some(PasteKind::Text) if s.secret != Some(true) || reveal => {
                        self.paste_show(&id, reveal).await
                    }
                    Some(PasteKind::Text) => {
                        self.ui.notice(
                            "Taken. It is Secret: `pvault paste copy` it, or `show --reveal`.",
                        );
                        Ok(())
                    }
                    _ => {
                        self.ui
                            .notice("Taken. It is a file: `pvault paste save ID PATH`.");
                        Ok(())
                    }
                }
            }
            PasteCommand::Save { id, path } => {
                let id = self.paste_id(&id).await?;
                let path = absolute(&path)?;
                self.call(Request::PasteSaveFile {
                    paste_id: id,
                    path: path.to_string_lossy().into_owned(),
                })
                .await?;
                self.ui
                    .notice(&format!("Saved to {}.", clean(&path.to_string_lossy())));
                Ok(())
            }
            PasteCommand::Pin { id } => self.paste_pin(&id, true).await,
            PasteCommand::Unpin { id } => self.paste_pin(&id, false).await,
            PasteCommand::Keep { id } => self.paste_expire(&id, PasteLifetime::Never).await,
            PasteCommand::Expire { id, lifetime } => {
                let l = parse_lifetime(&lifetime)?;
                self.paste_expire(&id, l).await
            }
            PasteCommand::Rm { ids } => {
                let list = self.paste_list().await?;
                let ids = ids
                    .iter()
                    .map(|q| resolve(&list, q))
                    .collect::<Result<Vec<_>, _>>()?;
                for id in &ids {
                    self.call(Request::PasteDelete {
                        paste_id: id.clone(),
                    })
                    .await?;
                }
                self.ui.notice(&format!(
                    "Deleted {} paste{}.",
                    ids.len(),
                    if ids.len() == 1 { "" } else { "s" }
                ));
                Ok(())
            }
            PasteCommand::Sync { mode, duration: d } => {
                let reply = match (mode, d) {
                    (PasteSyncMode::On, None) | (PasteSyncMode::Off, None) => {
                        self.call(Request::SetPasteSettings {
                            change: PasteSettingsChange {
                                clipboard_sync: Some(mode == PasteSyncMode::On),
                                ..Default::default()
                            },
                        })
                        .await?
                    }
                    (PasteSyncMode::Pause, Some(d)) => {
                        let seconds = parse_pause(&d)?;
                        self.call(Request::PasteSyncPause { seconds }).await?
                    }
                    (PasteSyncMode::Pause, None) => {
                        return Err(CliError::Usage("pause needs a duration: `pause 1h`".into()));
                    }
                    (_, Some(_)) => {
                        return Err(CliError::Usage("only `pause` takes a duration".into()));
                    }
                };
                let s = reply_as!(reply, Reply::PasteSettings(s) => s, "paste_settings");
                let state = match (s.clipboard_sync, s.sync_paused_until) {
                    (false, _) => "off".to_owned(),
                    (true, Some(t)) => format!(
                        "on, paused for {}",
                        duration(t.saturating_sub(now_ms()) / 1000)
                    ),
                    (true, None) => "on".to_owned(),
                };
                if self.json {
                    return self.emit_json(&s);
                }
                self.print(&format!("Clipboard sync: {state}\n"))
            }
        }
    }

    async fn paste_list(&mut self) -> Result<PasteListView, CliError> {
        Ok(reply_as!(
            self.call(Request::PasteList).await?,
            Reply::Pastes(v) => v,
            "paste_list"
        ))
    }

    async fn paste_id(&mut self, q: &str) -> Result<String, CliError> {
        let list = self.paste_list().await?;
        resolve(&list, q)
    }

    async fn paste_ls(&mut self, all: bool) -> Result<(), CliError> {
        let v = self.paste_list().await?;
        if self.json {
            // Summaries only: no Secret content is ever in them.
            return self.emit_json(&v);
        }
        let now = now_ms();
        let shown = if all {
            v.entries.len()
        } else {
            v.entries.len().min(LS_DEFAULT)
        };
        let rows: Vec<Vec<String>> = v.entries[..shown]
            .iter()
            .map(|e| {
                vec![
                    e.id.chars().take(8).collect(),
                    if e.from_this_device {
                        "this device".into()
                    } else {
                        clean(e.sender_name.as_deref().unwrap_or("?"))
                    },
                    e.created_at
                        .and_then(|t| i64::try_from(t).ok())
                        .map(date_ms)
                        .unwrap_or_default(),
                    e.expires_at.map_or_else(
                        || "never".into(),
                        |t| duration(t.saturating_sub(now) / 1000),
                    ),
                    flags(e),
                    content_cell(e),
                ]
            })
            .collect();
        let mut out = table(&["ID", "FROM", "SENT", "LEFT", "FLAGS", "CONTENT"], &rows);
        if shown < v.entries.len() {
            out.push_str(&format!(
                "({} more; --all lists every paste)\n",
                v.entries.len() - shown
            ));
        }
        self.print(&out)
    }

    async fn paste_show(&mut self, id: &str, reveal: bool) -> Result<(), CliError> {
        let (text, secret) = reply_as!(
            self.call(Request::PasteGet {
                paste_id: id.to_owned(),
                reveal,
            })
            .await?,
            Reply::PasteText { text, secret, .. } => (text, secret),
            "paste_get"
        );
        if secret && !reveal {
            // A daemon never answers that, but the rule is the CLI's too.
            return Err(CliError::Usage("a Secret paste: pass --reveal".into()));
        }
        if self.json {
            #[derive(Serialize)]
            struct Out<'a> {
                paste_id: &'a str,
                text: &'a str,
                secret: bool,
            }
            return self.emit_json(&Out {
                paste_id: id,
                text: text.expose_str().unwrap_or_default(),
                secret,
            });
        }
        self.write_value(text.expose())?;
        self.out.write_all(b"\n")?;
        Ok(())
    }

    async fn paste_pin(&mut self, q: &str, pinned: bool) -> Result<(), CliError> {
        let id = self.paste_id(q).await?;
        self.call(Request::PastePin {
            paste_id: id,
            pinned,
        })
        .await?;
        self.ui.notice(if pinned { "Pinned." } else { "Unpinned." });
        Ok(())
    }

    async fn paste_expire(&mut self, q: &str, lifetime: PasteLifetime) -> Result<(), CliError> {
        let list = self.paste_list().await?;
        check_cap(lifetime, list.max_lifetime_s)?;
        let id = resolve(&list, q)?;
        self.call(Request::PasteSetExpiry {
            paste_id: id,
            lifetime,
        })
        .await?;
        self.ui.notice(match lifetime {
            PasteLifetime::Never => "Kept forever.",
            _ => "Lifetime changed.",
        });
        Ok(())
    }

    async fn paste_send(&mut self, s: PasteSend) -> Result<(), CliError> {
        let content = if s.clipboard {
            PasteSendContent::FromClipboard
        } else if let Some(p) = &s.file {
            PasteSendContent::File {
                path: absolute(p)?.to_string_lossy().into_owned(),
            }
        } else {
            match s.text.as_deref() {
                Some("-") | None => {
                    let t = self.ui.stdin_secret()?;
                    if t.expose_secret().is_empty() {
                        return Err(CliError::Usage(
                            "nothing to send: give TEXT, `-` with stdin, --file or --clipboard"
                                .into(),
                        ));
                    }
                    PasteSendContent::Text(SecretField::from_secret_string(&t))
                }
                Some(t) => PasteSendContent::Text(SecretField::from_str_copy(t)),
            }
        };
        let target = match &s.to {
            None => None,
            Some(d) => Some(PasteTarget::Device(self.device_for(d).await?)),
        };
        let mut lifetime = s.expire.as_deref().map(parse_lifetime).transpose()?;
        // D90: a choice that some cap refuses (longer than the shortest cap, 1 day, or "never")
        // is checked against the server's cap from the list first.
        if let Some(l) = lifetime
            && !l.allowed_under(Some(86_400))
        {
            check_cap(l, self.paste_list().await?.max_lifetime_s)?;
        }
        let mut once = s.once;
        // D72 P5: a new Secret paste is one-time with 10 minutes unless chosen otherwise.
        if s.secret && lifetime.is_none() {
            lifetime = Some(PasteLifetime::TenMinutes);
            once = true;
        }
        let draft = PasteDraftView {
            content,
            target,
            lifetime,
            secret: s.secret,
            once,
            pinned: s.pin,
            title: s.title,
            page_url: None,
            toast: s.clipboard,
        };
        let sent = reply_as!(
            self.call(Request::PasteSend { draft }).await?,
            Reply::PasteSent(v) => v,
            "paste_send"
        );
        if self.json {
            return self.emit_json(&sent);
        }
        let to = sent
            .paste
            .target_name
            .as_deref()
            .map_or_else(|| "all your devices".to_owned(), clean);
        self.ui.notice(&format!(
            "Sent {} to {to}.",
            sent.paste.id.chars().take(8).collect::<String>()
        ));
        if sent.auto_secret {
            self.ui.notice("Marked Secret: it matches a vault entry.");
        }
        Ok(())
    }

    /// A device by name (case-insensitive) or id; revoked ones don't count.
    async fn device_for(&mut self, q: &str) -> Result<String, CliError> {
        let devices = reply_as!(
            self.call(Request::ListDevices).await?,
            Reply::Devices(d) => d,
            "list_devices"
        );
        let live: Vec<&DeviceView> = devices.iter().filter(|d| d.revoked_ms.is_none()).collect();
        if let Some(d) = live.iter().find(|d| d.id == q) {
            return Ok(d.id.clone());
        }
        let hits: Vec<&&DeviceView> = live
            .iter()
            .filter(|d| d.name.eq_ignore_ascii_case(q.trim()))
            .collect();
        match hits.as_slice() {
            [one] => Ok(one.id.clone()),
            [] => Err(CliError::NotFound(format!("no device {}", clean(q)))),
            many => Err(CliError::Ambiguous {
                what: clean(q),
                candidates: many.iter().map(|d| d.id.clone()).collect(),
            }),
        }
    }
}

fn absolute(p: &std::path::Path) -> Result<std::path::PathBuf, CliError> {
    if p.is_absolute() {
        return Ok(p.to_path_buf());
    }
    Ok(std::env::current_dir()?.join(p))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: &str) -> PasteSummary {
        PasteSummary {
            id: id.into(),
            state: PasteEntryState::Opened,
            ..PasteSummary::default()
        }
    }

    #[test]
    fn ids_resolve_by_a_unique_start() {
        let l = PasteListView {
            entries: vec![entry("abcdEF12"), entry("abcdXY34"), entry("zzzz9999")],
            ..Default::default()
        };
        assert_eq!(resolve(&l, "zzzz").unwrap(), "zzzz9999");
        assert_eq!(resolve(&l, "abcdE").unwrap(), "abcdEF12");
        assert!(matches!(
            resolve(&l, "abcd"),
            Err(CliError::Ambiguous { .. })
        ));
        assert!(matches!(resolve(&l, "nope"), Err(CliError::NotFound(_))));
        assert!(matches!(resolve(&l, "ab"), Err(CliError::Usage(_))));
    }

    #[test]
    fn durations_and_lifetimes() {
        assert_eq!(parse_pause("90s").unwrap(), 90);
        assert_eq!(parse_pause("1h").unwrap(), 3600);
        assert_eq!(parse_pause("1d").unwrap(), 86_400);
        assert!(parse_pause("2d").is_err());
        assert!(parse_pause("0m").is_err());
        assert!(parse_pause("h").is_err());
        assert_eq!(parse_lifetime("30d").unwrap(), PasteLifetime::ThirtyDays);
        assert!(parse_lifetime("3d").is_err());
        // D90: "never" and choices longer than the server's cap are refused before sending.
        let cap = Some(366 * 86_400);
        assert!(check_cap(PasteLifetime::ThirtyDays, cap).is_ok());
        assert!(check_cap(PasteLifetime::Never, None).is_ok());
        let e = check_cap(PasteLifetime::Never, cap)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("doesn't keep pastes forever") && e.contains("30d"),
            "{e}"
        );
        assert!(!e.contains("never"), "{e}");
        let e = check_cap(PasteLifetime::SevenDays, Some(2 * 86_400))
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("at most 2 days") && e.ends_with("10m, 1h, 1d"),
            "{e}"
        );
    }

    /// The list never shows Secret content, a one-time paste's or an unreadable one's.
    #[test]
    fn list_cells_mask_secrets() {
        let mut e = entry("a");
        e.kind = Some(PasteKind::Text);
        e.secret = Some(true);
        e.preview = None;
        assert_eq!(content_cell(&e), "••••••");
        e.secret = Some(false);
        e.preview = Some("line one\nline two".into());
        assert_eq!(content_cell(&e), "line one…");
        e.state = PasteEntryState::NotOpened;
        e.one_time = true;
        assert_eq!(content_cell(&e), "(one-time: take it)");
        e.state = PasteEntryState::Unreadable;
        assert_eq!(content_cell(&e), "(unreadable paste)");
    }
}
