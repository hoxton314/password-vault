//! `pvault rescue-copy`: the encrypted copy of the vault that this computer keeps by itself (D119
//! phase 2, `docs/spec/rescue.md` §7). The daemon writes it; `pvault rescue` opens it.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use pvault_native::ipc::{Reply, Request, RescueCopyState, RescueCopyView};
use pvault_native::rescue_copy::{YubiKeyIdentities, combine, needs_plugin, short};

use crate::cli::RescueCopyCommand;
use crate::commands::{App, reply_as};
use crate::error::CliError;
use crate::format::clean;
use crate::localtime::local_date_ms;

/// The largest identity file read.
const MAX_IDENTITY_BYTES: u64 = 64 * 1024;

impl App {
    pub(crate) async fn rescue_copy(
        &mut self,
        action: Option<RescueCopyCommand>,
    ) -> Result<(), CliError> {
        match action.unwrap_or(RescueCopyCommand::Status) {
            RescueCopyCommand::Status => {
                let v = self.rescue_copy_view(Request::RescueCopyStatus).await?;
                self.print_rescue_copy(&v)
            }
            RescueCopyCommand::Now => {
                let v = self.rescue_copy_view(Request::RescueCopyNow).await?;
                self.print_rescue_copy(&v)
            }
            RescueCopyCommand::On { yubikey, recipient } => {
                self.rescue_copy_on(yubikey.as_deref(), recipient).await
            }
            RescueCopyCommand::Off => {
                self.simple(
                    Request::RescueCopyOff,
                    "The rescue copy is off and its file is deleted.",
                )
                .await
            }
        }
    }

    async fn rescue_copy_on(
        &mut self,
        yubikey: Option<&Path>,
        recipients: Vec<String>,
    ) -> Result<(), CliError> {
        let identity = yubikey.map(read_identity).transpose()?;
        // Checked here first, so that the prompt for the master password comes after the list of keys.
        let refused =
            |e: pvault_native::rescue_copy::RecipientError| CliError::Usage(e.to_string());
        let yubikeys = identity
            .as_deref()
            .map(YubiKeyIdentities::parse)
            .transpose()
            .map_err(refused)?;
        let all = combine(&recipients, yubikeys.as_ref()).map_err(refused)?;
        self.ui
            .notice("The copy will open with any one of these keys:");
        for r in &all {
            self.ui.notice(&format!("  {}", short(r)));
        }
        if all.len() == 1 {
            self.ui.notice(
                "Only one key opens it. If that key is lost, the copy is useless (the server's own \
                 backups are not affected). Consider adding the offline backup key with --recipient.",
            );
        }
        let v = self
            .rescue_copy_view(Request::RescueCopyOn {
                recipients,
                identity,
            })
            .await?;
        self.print_rescue_copy(&v)?;
        if !self.json {
            self.ui.notice(if yubikeys.is_some() {
                "Try it now, while everything works: pvault rescue"
            } else {
                "Try it now, while everything works: pvault rescue --identity FILE"
            });
        }
        Ok(())
    }

    async fn rescue_copy_view(&self, r: Request) -> Result<RescueCopyView, CliError> {
        Ok(reply_as!(self.call(r).await?, Reply::RescueCopy(v) => v, "rescue_copy"))
    }

    fn print_rescue_copy(&mut self, v: &RescueCopyView) -> Result<(), CliError> {
        if self.json {
            return self.emit_json(v);
        }
        let text = view_text(v);
        self.print(&text)
    }
}

fn view_text(v: &RescueCopyView) -> String {
    let state = match v.state {
        RescueCopyState::Off => "off (turn it on with `pvault rescue-copy on`)",
        RescueCopyState::On => "on",
        RescueCopyState::NeedsTurningOn => {
            "NOT UPDATED: its settings don't match the current master password, or were changed. Turn it \
             on again with `pvault rescue-copy on`"
        }
        RescueCopyState::Unsupported => "not available on this system yet",
        RescueCopyState::Unknown => "unknown (this program is older than the daemon)",
    };
    let mut s = format!("Rescue copy: {state}\n");
    if v.state != RescueCopyState::On {
        return s;
    }
    s += &format!("File:        {}\n", clean(&v.path));
    let made = v.made_ms.and_then(|ms| i64::try_from(ms).ok());
    s += &format!(
        "Made:        {}{}\n",
        made.map_or_else(|| "never".into(), local_date_ms),
        if v.outdated {
            " (the vault changed since; a new copy follows)"
        } else {
            ""
        }
    );
    for (i, r) in v.recipients.iter().enumerate() {
        s += &format!(
            "{:13}{}{}\n",
            if i == 0 { "Opens with:" } else { "" },
            clean(&short(r)),
            if needs_plugin(r) {
                " (needs age-plugin-yubikey to write, too)"
            } else {
                ""
            }
        );
    }
    if let Some(e) = &v.error {
        s += &format!("Last try failed: {}\n", clean(e));
    }
    s
}

/// The identity file's text, or standard input for `-`.
fn read_identity(path: &Path) -> Result<String, CliError> {
    let mut text = String::new();
    let what = |e: std::io::Error| CliError::Usage(format!("{}: {e}", path.display()));
    if path == Path::new("-") {
        std::io::stdin()
            .take(MAX_IDENTITY_BYTES)
            .read_to_string(&mut text)
            .map_err(what)?;
    } else {
        std::fs::File::open(path)
            .and_then(|f| f.take(MAX_IDENTITY_BYTES).read_to_string(&mut text))
            .map_err(what)?;
    }
    Ok(text)
}

/// This computer's own copy and, if one was set up, its YubiKey's identity file.
pub(crate) fn own_copy() -> Result<(PathBuf, Option<PathBuf>), CliError> {
    let paths =
        pvault_native::paths::Paths::from_env().map_err(|e| CliError::Usage(e.to_string()))?;
    own_copy_in(&paths.data_dir)
}

fn own_copy_in(data_dir: &Path) -> Result<(PathBuf, Option<PathBuf>), CliError> {
    let copy = pvault_native::rescue_copy::copy_path(data_dir);
    if !copy.is_file() {
        return Err(CliError::NotFound(format!(
            "this computer has no copy of its own ({}): give the path of a backup",
            copy.display()
        )));
    }
    let identity =
        Some(pvault_native::rescue_copy::identity_path(data_dir)).filter(|p| p.is_file());
    Ok((copy, identity))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_text() {
        let mut v = RescueCopyView {
            state: RescueCopyState::On,
            path: "/x/rescue-copy.age".into(),
            recipients: vec!["age1aaa".into(), "age1yubikey1bbb".into()],
            made_ms: Some(1_790_000_000_000),
            outdated: true,
            error: Some("no\u{1b}[2J".into()),
        };
        let s = view_text(&v);
        for part in [
            "Rescue copy: on\n",
            "/x/rescue-copy.age",
            "the vault changed since",
            "Opens with:  age1aaa\n             age1yubikey1bbb (needs",
            "Last try failed: no",
        ] {
            assert!(s.contains(part), "{part}: {s}");
        }
        assert!(!s.contains('\u{1b}'));
        v.state = RescueCopyState::NeedsTurningOn;
        assert!(view_text(&v).contains("NOT UPDATED"));
    }

    #[test]
    fn own_copy_and_its_identity() {
        let d = tempfile::tempdir().unwrap();
        assert!(own_copy_in(d.path()).is_err());
        std::fs::write(d.path().join("rescue-copy.age"), b"x").unwrap();
        assert_eq!(own_copy_in(d.path()).unwrap().1, None);
        std::fs::write(d.path().join("rescue-copy.identity"), b"x").unwrap();
        let (copy, identity) = own_copy_in(d.path()).unwrap();
        assert!(copy.ends_with("rescue-copy.age"));
        assert!(identity.unwrap().ends_with("rescue-copy.identity"));
    }
}
