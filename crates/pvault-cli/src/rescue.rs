//! `pvault rescue`: a read-only session over a server backup or this computer's own copy (D119,
//! `docs/spec/rescue.md`). No daemon,
//! no network; the copy and what is opened from it stay in this process's memory.
//!
//! Values go to the clipboard (cleared as after `pvault copy`) or, on request, to the terminal:
//! never to stdout, which may be a file.

use std::io::Write as _;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pvault_core::client::RescueFactor;
use pvault_core::secret::SecretString;
use pvault_native::ipc::{IpcError, ItemFilter, ItemSummary, ItemView};
use pvault_rescue::{Backup, Rescue, RescueError};

use crate::cli::RescueArgs;
use crate::clipboard::copy_with_autoclear;
use crate::commands::pick_field;
use crate::error::CliError;
use crate::format::{clean, table};
use crate::localtime::local_date_ms;
use crate::{Deps, Ui};

/// The session ends after this long at a prompt without input.
const IDLE: Duration = Duration::from_secs(5 * 60);
const IDLE_NOTICE: &str = "Nothing typed for 5 minutes.";
/// Tries for the master password: at the start, and per use of a sensitive item (crypto §10).
const TRIES: u32 = 3;

const HELP: &str = "  ls [text]          list items, or search titles, user names and addresses
  trash [text]       the same in the trash
  show N             the fields of item N of the last list
  copy N [field]     copy a field (default: the password); cleared after 30 s
  code N             the current one-time code
  reveal N [field]   print a field on this terminal
  quit               end (also after 5 minutes without a command)";

pub(crate) fn run(args: RescueArgs, deps: Deps) -> Result<(), CliError> {
    harden_process();
    let ui = deps.ui.clone();
    let (path, own_identity) = match args.path {
        Some(p) => (p, None),
        None => crate::rescue_copy::own_copy()?,
    };
    ui.notice(&format!("Reading the copy {}…", path.display()));
    let backup = Backup::read(&path, args.identity.or(own_identity).as_deref())?;
    let user = pick_account(&backup, args.user)?;
    let snapshot = backup.snapshot(&user)?;
    let made = backup.made_ms();
    let kind = if backup.is_device_copy() {
        "a PC's own copy"
    } else {
        "a server backup"
    };
    if backup.has_unmerged_changes() {
        ui.notice(
            "This is a database file with changes still in its -wal file, not a finished backup: the \
             newest changes are not shown.",
        );
    }
    drop(backup);
    let rescue = open(&*ui, &snapshot, &user, args.kit)?;
    drop(snapshot);

    let mut s = Session {
        rescue,
        kit: args.kit,
        listed: Vec::new(),
        revealed: false,
        idle: false,
        deps,
    };
    s.intro(kind, made)?;
    let result = s.commands();
    if s.revealed {
        ui.clear_screen();
    }
    ui.notice("The copy is closed.");
    result
}

/// `--user`, or the only account.
fn pick_account(backup: &Backup, wanted: Option<String>) -> Result<String, CliError> {
    if let Some(u) = wanted {
        return Ok(u);
    }
    let mut names = backup.accounts()?;
    match names.len() {
        0 => Err(RescueError::NotABackup("it has no account").into()),
        1 => Ok(names.remove(0)),
        _ => {
            let names: Vec<_> = names.iter().map(|n| clean(n)).collect();
            Err(CliError::Usage(format!(
                "the copy has several accounts; say which with --user: {}",
                names.join(", ")
            )))
        }
    }
}

fn open(
    ui: &dyn Ui,
    snapshot: &pvault_core::client::RescueSnapshot,
    user: &str,
    kit: bool,
) -> Result<Rescue, CliError> {
    let (what, prompt) = if kit {
        ("recovery kit", "Recovery kit (no echo): ".to_owned())
    } else {
        (
            "master password",
            format!("Master password of {} (no echo): ", clean(user)),
        )
    };
    let mut tries = 0;
    loop {
        let typed = ui
            .secret_within(&prompt, IDLE)?
            .ok_or(CliError::Cancelled)?;
        ui.notice("Opening and checking the copy…");
        let factor = if kit {
            RescueFactor::Kit(typed.expose_secret())
        } else {
            RescueFactor::MasterPassword(&typed)
        };
        let e = match Rescue::open(snapshot.clone(), &factor, now_ms()) {
            Ok(r) => return Ok(r),
            Err(e) => e,
        };
        let code = e.code();
        let again = if code == "bundle_open_failed" {
            CliError::RescueFactor(what)
        } else if kit && code.starts_with("recovery_") {
            CliError::Usage(format!("not a recovery kit as printed ({code})"))
        } else {
            return Err(CliError::RescueUnverified(code.into()));
        };
        tries += 1;
        if tries == TRIES {
            return Err(again);
        }
        ui.notice(&format!(
            "{again}. If it was changed since, type the one from before the copy was made."
        ));
    }
}

struct Session {
    rescue: Rescue,
    /// Opened with the kit: the master password may be lost.
    kit: bool,
    /// What the numbers mean: the last list.
    listed: Vec<ItemSummary>,
    /// Something was printed on the terminal that must not stay there.
    revealed: bool,
    /// A prompt ran into [`IDLE`]: the session is over.
    idle: bool,
    deps: Deps,
}

/// How a command ended.
enum Next {
    Go,
    Quit,
}

impl Session {
    fn ui(&self) -> Arc<dyn Ui> {
        self.deps.ui.clone()
    }

    fn print(&mut self, s: &str) -> Result<(), CliError> {
        self.deps.out.write_all(s.as_bytes())?;
        self.deps.out.flush()?;
        Ok(())
    }

    fn intro(&mut self, kind: &str, made: Option<i64>) -> Result<(), CliError> {
        let a = self.rescue.account();
        let last = i64::try_from(a.last_change_ms()).unwrap_or(i64::MAX);
        let made = made.map_or_else(|| "unknown".into(), local_date_ms);
        let text = format!(
            "\nRead-only copy of {}\n  kind:        {kind}\n  made:        {made} (as the copy says)\n  last change: {} (signed)\n\
             A newer copy may exist: this can't be told from the copy. Nothing you do here changes the \
             vault.\n\n{HELP}\n",
            clean(a.username()),
            local_date_ms(last),
        );
        self.print(&text)
    }

    fn commands(&mut self) -> Result<(), CliError> {
        let ui = self.ui();
        loop {
            let line = match ui.line_within("\nrescue> ", IDLE) {
                Ok(Some(l)) => l,
                Ok(None) => {
                    ui.notice(IDLE_NOTICE);
                    return Ok(());
                }
                // Ctrl-D.
                Err(CliError::Cancelled) => return Ok(()),
                Err(e) => return Err(e),
            };
            match self.command(line.trim()) {
                Ok(Next::Go) => {}
                Ok(Next::Quit) => return Ok(()),
                Err(_) if self.idle => {
                    ui.notice(IDLE_NOTICE);
                    return Ok(());
                }
                Err(e @ (CliError::Io(_) | CliError::NoTty(_))) => return Err(e),
                Err(e) => ui.notice(&e.to_string()),
            }
        }
    }

    fn command(&mut self, line: &str) -> Result<Next, CliError> {
        let (verb, rest) = split_word(line);
        match verb {
            "" => {}
            "ls" | "list" | "search" => self.list(rest, false)?,
            "trash" => self.list(rest, true)?,
            "show" => {
                let (item, _) = self.item(rest)?;
                self.show(&item)?;
            }
            "copy" => {
                let (item, field) = self.item(rest)?;
                let (label, value) = self.value(&item, field)?;
                self.copy(&value, &format!("{label} of {}", clean(&item.title)))?;
            }
            "code" => {
                let (item, _) = self.item(rest)?;
                self.code(&item)?;
            }
            "reveal" => {
                let (item, field) = self.item(rest)?;
                let (label, value) = self.value(&item, field)?;
                self.reveal(&label, &value)?;
            }
            "help" | "?" => self.print(&format!("{HELP}\n"))?,
            "quit" | "exit" | "q" => return Ok(Next::Quit),
            other => {
                return Err(CliError::Usage(format!(
                    "no command \"{}\"; `help` lists them",
                    clean(other)
                )));
            }
        }
        Ok(Next::Go)
    }

    fn list(&mut self, query: &str, trash: bool) -> Result<(), CliError> {
        let mut found = self
            .rescue
            .list(&ItemFilter {
                vault: None,
                query: (!query.is_empty()).then(|| query.to_owned()),
                include_trashed: trash,
            })
            .map_err(refused)?;
        if trash {
            found.retain(|s| s.trashed);
        }
        if found.is_empty() {
            self.listed = found;
            return self.print("Nothing found.\n");
        }
        let rows: Vec<Vec<String>> = found
            .iter()
            .enumerate()
            .map(|(i, s)| {
                vec![
                    (i + 1).to_string(),
                    clean(&s.title),
                    s.kind.clone(),
                    clean(s.subtitle.as_deref().unwrap_or("")),
                    clean(s.urls.first().map_or("", String::as_str)),
                ]
            })
            .collect();
        self.listed = found;
        self.print(&table(&["N", "TITLE", "TYPE", "USER", "ADDRESS"], &rows))
    }

    /// `N rest…`: the item with that number, and what follows.
    fn item<'a>(&self, args: &'a str) -> Result<(ItemSummary, Option<&'a str>), CliError> {
        let (n, rest) = split_word(args);
        let item = n
            .parse::<usize>()
            .ok()
            .and_then(|n| self.listed.get(n.checked_sub(1)?))
            .ok_or_else(|| {
                CliError::NotFound("give the number of an item from the last `ls`".into())
            })?;
        Ok((item.clone(), (!rest.is_empty()).then_some(rest)))
    }

    fn view(&self, item: &ItemSummary) -> Result<ItemView, CliError> {
        self.rescue.view(item).map_err(refused)
    }

    fn show(&mut self, item: &ItemSummary) -> Result<(), CliError> {
        let view = self.view(item)?;
        let mut out = format!("{} ({})\n", clean(&item.title), item.kind);
        for u in &item.urls {
            out += &format!("  address: {}\n", clean(u));
        }
        for f in &view.fields {
            let value = if f.concealed {
                "••••••••".to_owned()
            } else {
                clean(f.value.as_deref().unwrap_or(""))
            };
            out += &format!("  {}: {value}\n", clean(&f.label));
        }
        for a in &view.attachments {
            out += &format!(
                "  attachment: {} ({} bytes; not opened from a copy)\n",
                clean(&a.name),
                a.size
            );
        }
        self.print(&out)
    }

    /// A field's label and value, after the check a sensitive item asks for.
    fn value(
        &mut self,
        item: &ItemSummary,
        field: Option<&str>,
    ) -> Result<(String, SecretString), CliError> {
        let view = self.view(item)?;
        let f = pick_field(&view, field).map_err(|e| match e {
            // The only usage error there: the seed of a one-time code (D112).
            CliError::Usage(_) => CliError::Usage(
                "the seed of a one-time code is never shown; `code N` gives the current code"
                    .into(),
            ),
            e => e,
        })?;
        if f.concealed {
            self.check_sensitive(item)?;
        }
        let value = self.rescue.reveal(item, &f.id).map_err(refused)?;
        Ok((clean(&f.label), value))
    }

    fn copy(&mut self, value: &SecretString, what: &str) -> Result<(), CliError> {
        let r = copy_with_autoclear(
            &*self.deps.clipboard,
            &*self.deps.scheduler,
            value.expose_secret().as_bytes(),
            0,
        );
        match r {
            Ok(secs) => {
                self.ui().notice(&format!(
                    "Copied {what}. The clipboard is cleared in {secs} s."
                ));
                Ok(())
            }
            Err(_) => Err(CliError::Clipboard(
                "not available here; `reveal N` prints the value on the terminal".into(),
            )),
        }
    }

    fn code(&mut self, item: &ItemSummary) -> Result<(), CliError> {
        self.check_sensitive(item)?;
        let (code, left) = self.rescue.code(item, now_ms() / 1000).map_err(refused)?;
        // A code is worthless in seconds: it doesn't make the screen clear at the end.
        self.ui().show_sensitive(&zeroize::Zeroizing::new(format!(
            "{}  ({left} s left)",
            code.expose_secret()
        )))
    }

    fn reveal(&mut self, label: &str, value: &SecretString) -> Result<(), CliError> {
        let mut escaped = false;
        // Line breaks stay (notes, keys); every other control character is escaped.
        let lines: Vec<String> = value
            .expose_secret()
            .split('\n')
            .map(|l| {
                let l = l.strip_suffix('\r').unwrap_or(l);
                let (t, e) = pvault_native::ipc::text::escape_for_terminal(l.as_bytes());
                escaped |= e;
                t
            })
            .collect();
        let text = zeroize::Zeroizing::new(lines.join("\n"));
        for mut l in lines {
            zeroize::Zeroize::zeroize(&mut l);
        }
        let ui = self.ui();
        if !self.revealed {
            clear_on_signal(ui.clone());
            self.revealed = true;
        }
        ui.show_sensitive(&text)?;
        if escaped {
            ui.notice(&format!(
                "{label} holds backslashes, control or invisible characters: they are shown escaped \
                 (\\\\ is one backslash). `copy` gives the exact value."
            ));
        }
        Ok(())
    }

    /// D24: the master password again for each use. A session opened with the kit takes the kit again
    /// as well: the master password may be what is lost.
    fn check_sensitive(&mut self, item: &ItemSummary) -> Result<(), CliError> {
        if !item.sensitive {
            return Ok(());
        }
        let ui = self.ui();
        let what = if self.kit {
            "master password or recovery kit"
        } else {
            "master password"
        };
        let q = format!(
            "\"{}\" is marked sensitive. Type the {what} again (no echo): ",
            clean(&item.title)
        );
        for _ in 0..TRIES {
            let Some(typed) = ui.secret_within(&q, IDLE)? else {
                self.idle = true;
                return Err(CliError::Cancelled);
            };
            // The kit first: it costs no Argon2id run.
            if self.kit
                && self
                    .rescue
                    .check_factor(&RescueFactor::Kit(typed.expose_secret()))
                || self
                    .rescue
                    .check_factor(&RescueFactor::MasterPassword(&typed))
            {
                return Ok(());
            }
            ui.notice(&format!("Wrong {what}."));
        }
        Err(CliError::RescueFactor(what))
    }
}

/// From the first revealed value on, Ctrl-C, a terminate signal or a closed terminal clears the screen
/// before the process ends. (At a hidden prompt Ctrl-C isn't a signal; it cancels that prompt.)
fn clear_on_signal(ui: Arc<dyn Ui>) {
    let (ready, wait) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return;
        };
        let got = rt.block_on(async {
            #[cfg(unix)]
            {
                use tokio::signal::unix::{SignalKind, signal};
                let mut int = signal(SignalKind::interrupt()).ok()?;
                let mut term = signal(SignalKind::terminate()).ok()?;
                let mut hup = signal(SignalKind::hangup()).ok()?;
                let _ = ready.send(());
                tokio::select! {
                    r = int.recv() => r,
                    r = term.recv() => r,
                    r = hup.recv() => r,
                }
            }
            #[cfg(not(unix))]
            {
                let _ = ready.send(());
                tokio::signal::ctrl_c().await.ok()
            }
        });
        if got.is_some() {
            ui.clear_screen();
            std::process::exit(crate::error::code::CANCELLED.into());
        }
    });
    // Until the handlers are in place nothing is shown; without them the thread is gone already.
    let _ = wait.recv();
}

/// The reader's own refusals, without the daemon hints of [`CliError::Daemon`].
fn refused(e: IpcError) -> CliError {
    CliError::NotFound(e.message)
}

fn split_word(s: &str) -> (&str, &str) {
    let s = s.trim();
    s.split_once(char::is_whitespace)
        .map_or((s, ""), |(a, b)| (a, b.trim_start()))
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// No core dump and no ptrace by other processes of this user while the vault is open in this
/// process, as in the daemon (TM-R19). Windows: `main` does it for every command.
fn harden_process() {
    #[cfg(unix)]
    {
        use rustix::process::{Resource, Rlimit, setrlimit};
        let _ = setrlimit(
            Resource::Core,
            Rlimit {
                current: Some(0),
                maximum: Some(0),
            },
        );
    }
    #[cfg(target_os = "linux")]
    let _ = rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words() {
        assert_eq!(
            split_word("  copy  2 Card number "),
            ("copy", "2 Card number")
        );
        assert_eq!(split_word("ls"), ("ls", ""));
        assert_eq!(split_word(""), ("", ""));
    }
}
