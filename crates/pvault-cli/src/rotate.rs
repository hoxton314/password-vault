//! `pvault rotate` (crypto §9, api.md §4.15): vault keys alone, or the account keys with a new
//! recovery kit (and optionally the vault keys in the same commit). The daemon allows these only on
//! the owner connection, so the run first makes itself the owner with the master password; the
//! daemon then asks for it again ([`crate::prompts`]) and for the `rotate_keys` security-key touch.

use std::path::PathBuf;

use pvault_native::ipc::{
    Reply, Request, RotationItem, RotationSkipped, RotationVaultKeys, SecretField,
};

use crate::cli::{RotateCommand, VaultKeysArg};
use crate::commands::{App, reply_as};
use crate::error::CliError;

/// Attempts at typing the new recovery kit back.
const KIT_ATTEMPTS: u32 = 3;

fn vault_keys(v: VaultKeysArg) -> RotationVaultKeys {
    match v {
        VaultKeysArg::Keep => RotationVaultKeys::Keep,
        VaultKeysArg::Light => RotationVaultKeys::Light,
        VaultKeysArg::Full => RotationVaultKeys::Full,
        VaultKeysArg::FullWithAttachments => RotationVaultKeys::FullWithAttachments,
    }
}

/// What the rotation asks for (D100 Q3): a keyless account has no security key to touch; the
/// master password starts (or finishes) its delayed `rotate_keys` change.
const ROTATING_KEYED: &str = "Rotating… (approve with the master password and a key touch)";
const ROTATING_KEYLESS: &str = "Rotating… (approve with the master password; this account has no \
                                security keys, so there is no key touch)";

/// The account's mode couldn't be read (the server didn't answer): neither wording is promised.
const ROTATING_UNKNOWN: &str = "Rotating… (approve with the master password; a key touch is asked \
                                for only if this account has security keys)";

impl App {
    async fn rotating_notice(&self) -> &'static str {
        use pvault_native::ipc::AccountModeView;
        match self.security_view().await {
            Ok(v) if v.mode == AccountModeView::Keyless => ROTATING_KEYLESS,
            Ok(_) => ROTATING_KEYED,
            Err(_) => ROTATING_UNKNOWN,
        }
    }

    pub(crate) async fn rotate(&mut self, action: RotateCommand) -> Result<(), CliError> {
        match action {
            RotateCommand::Vaults {
                full,
                attachments,
                yes,
            } => {
                let keys = match (full, attachments) {
                    (false, _) => RotationVaultKeys::Light,
                    (true, false) => RotationVaultKeys::Full,
                    (true, true) => RotationVaultKeys::FullWithAttachments,
                };
                let warn = if full {
                    "Rotate every vault's key and every item's key? Every item is re-encrypted \
                     on this device and sent in one change; other devices pick it up at their \
                     next sync. It can take a while."
                } else {
                    "Rotate every vault's key (light: item keys are kept and re-wrapped, \
                     attachments untouched)? Hygiene only: anyone who already had a key still has \
                     the items it opened. Other devices pick it up at their next sync."
                };
                if !yes && !self.ask(warn)? {
                    return Err(CliError::Cancelled);
                }
                self.owner_unlock().await?;
                let notice = self.rotating_notice().await;
                self.ui.notice(notice);
                let r = self
                    .call(Request::RotateVaultKeys { vault_keys: keys })
                    .await?;
                self.print_rotated(r, "rotate_vault_keys", !yes).await
            }
            RotateCommand::Account {
                vault_keys: vk,
                kit_file,
                yes,
            } => self.rotate_account(vault_keys(vk), kit_file, yes).await,
            RotateCommand::RetryAttachments { items } => {
                let items = items
                    .iter()
                    .map(|s| parse_item_ref(s))
                    .collect::<Result<Vec<_>, _>>()?;
                self.owner_unlock().await?;
                self.retry_attachments(items).await
            }
        }
    }

    /// "Retry these" (crypto §24 G11): the daemon re-encrypts the files and writes the items.
    async fn retry_attachments(&mut self, items: Vec<RotationItem>) -> Result<(), CliError> {
        self.ui.notice("Re-encrypting the attachments…");
        let (items, attachments, skipped) = reply_as!(
            self.call(Request::RetryRotationAttachments { items }).await?,
            Reply::AttachmentsRetried { items, attachments, skipped_items } =>
                (items, attachments, skipped_items),
            "retry_rotation_attachments"
        );
        if self.json {
            return self.emit_json(&serde_json::json!({
                "items": items,
                "attachments": attachments,
                "skipped_items": skipped,
            }));
        }
        let mut s = format!(
            "{items} item(s) written, {attachments} attachment(s) re-encrypted under new keys.\n"
        );
        if !skipped.is_empty() {
            s += &skipped_text(&skipped, false);
        }
        self.print(&s)
    }

    /// Makes this connection the owner: the master password typed here (the daemon's "Confirm it's
    /// you").
    pub(crate) async fn owner_unlock(&mut self) -> Result<(), CliError> {
        let mp = self.ui.secret("Master password: ")?;
        if mp.is_empty() {
            return Err(CliError::Usage("empty master password".into()));
        }
        reply_as!(
            self.call(Request::UnlockWithPassword {
                master_password: SecretField::from_secret_string(&mp),
            })
            .await?,
            Reply::Status(_) => (),
            "unlock"
        );
        Ok(())
    }

    async fn rotate_account(
        &mut self,
        keys: RotationVaultKeys,
        kit_file: Option<PathBuf>,
        yes: bool,
    ) -> Result<(), CliError> {
        if !yes
            && !self.ask(
                "Rotate the account keys? You get a NEW recovery kit; once the rotation is \
                 done the old kit is useless. Other devices pick the new keys up at their next \
                 sync.",
            )?
        {
            return Err(CliError::Cancelled);
        }
        if let Some(p) = &kit_file
            && p.exists()
        {
            return Err(CliError::Usage(format!("{} already exists", p.display())));
        }
        self.owner_unlock().await?;
        let notice = self.rotating_notice().await;
        let ui = self.ui.clone();
        let kit = match self.call(Request::PrepareKeyRotation).await? {
            Reply::RecoveryKit { kit, .. } => kit,
            // A keyless account: the rotation waits its delay (crypto §26.3, `rotate_keys`).
            Reply::ActionStarted(a) => return self.print_action_started(&a),
            _ => return Err(CliError::UnexpectedReply("prepare_key_rotation")),
        };
        let kit_text = kit
            .expose_str()
            .ok_or(CliError::UnexpectedReply("prepare_key_rotation"))?;
        if let Some(path) = &kit_file {
            crate::setup::write_private_file(path, kit.expose())?;
            ui.notice(&format!(
                "Saved the kit to {}. Print it, then delete the file.",
                path.display()
            ));
        }
        ui.notice(
            "\nYOUR NEW RECOVERY KIT. It replaces the old one once the rotation is done. Write it \
             down or print it, and keep it offline.\n",
        );
        ui.show_sensitive(kit_text)?;
        ui.line("Press Enter once it is saved (the screen will be cleared)…")?;
        ui.clear_screen();
        drop(kit);
        for attempt in 1..=KIT_ATTEMPTS {
            let check = ui.secret("Type the new recovery kit back (no echo): ")?;
            ui.notice(notice);
            match self
                .call(Request::ConfirmKeyRotation {
                    check: SecretField::from_secret_string(&check),
                    vault_keys: keys,
                })
                .await
            {
                Ok(r) => return self.print_rotated(r, "confirm_key_rotation", !yes).await,
                Err(e)
                    if e.exit_code() == crate::error::code::WRONG_CREDENTIALS
                        && attempt < KIT_ATTEMPTS =>
                {
                    ui.notice("That doesn't match the kit; try again.");
                }
                Err(e) => return Err(e),
            }
        }
        Err(CliError::Cancelled)
    }

    /// Prints the result; with skipped items, offers "Retry these" when `ask` (an interactive run).
    async fn print_rotated(
        &mut self,
        r: Reply,
        what: &'static str,
        ask: bool,
    ) -> Result<(), CliError> {
        if let Reply::ActionStarted(a) = &r {
            return self.print_action_started(a);
        }
        let Reply::KeysRotated {
            user_key_epoch,
            vaults,
            items,
            attachments,
            attachments_skipped,
            pastes_need_reset,
            skipped_items,
        } = r
        else {
            return Err(CliError::UnexpectedReply(what));
        };
        if self.json {
            return self.emit_json(&serde_json::json!({
                "user_key_epoch": user_key_epoch,
                "vaults": vaults,
                "items": items,
                "attachments": attachments,
                "attachments_skipped": attachments_skipped,
                "skipped_items": skipped_items,
                "pastes_need_reset": pastes_need_reset,
            }));
        }
        let mut s = String::new();
        if let Some(e) = user_key_epoch {
            s += &format!(
                "Account keys rotated (key generation {e}); the old recovery kit no longer works.\n"
            );
        }
        if vaults > 0 {
            s += &format!("{vaults} vault key(s) rotated, {items} item(s) re-encrypted");
            if attachments > 0 {
                s += &format!(", {attachments} attachment(s) re-encrypted");
            }
            s += ".\n";
        }
        if !skipped_items.is_empty() {
            // An account rotation with attachments is the compromise response's key step.
            s += &skipped_text(&skipped_items, user_key_epoch.is_some());
        } else if attachments_skipped > 0 {
            s += &format!(
                "{attachments_skipped} item(s) kept their attachments with the old keys (a file \
                 that couldn't be read, or written by a newer version).\n"
            );
        }
        if pastes_need_reset {
            s += "Pastes need a reset: open Pastes in the desktop app.\n";
        }
        self.print(&s)?;
        if skipped_items.is_empty() {
            return Ok(());
        }
        let refs: Vec<RotationItem> = skipped_items
            .iter()
            .map(|i| RotationItem {
                vault: i.vault.clone(),
                item: i.item.clone(),
            })
            .collect();
        if ask && self.ask("Retry these now?")? {
            return self.retry_attachments(refs).await;
        }
        self.print(&retry_hint(&refs))
    }
}

/// The skipped items, named (crypto §24 G11): vault, title, file names; never contents.
fn skipped_text(skipped: &[RotationSkipped], compromise: bool) -> String {
    let mut s = format!(
        "{} item(s) kept their attachments with the old keys (a file that couldn't be read, or \
         written by a newer version):\n",
        skipped.len()
    );
    for i in skipped {
        let title = if i.title.is_empty() {
            "(untitled)"
        } else {
            &i.title
        };
        s += &format!("  {} / {title}", i.vault_name);
        if !i.attachments.is_empty() {
            s += &format!(": {}", i.attachments.join(", "));
        }
        s += &format!("  [{}/{}]\n", i.vault, i.item);
    }
    if compromise {
        s += "These files stay under a possibly known key: replace or delete them.\n";
    }
    s
}

/// How to retry later.
fn retry_hint(items: &[RotationItem]) -> String {
    let ids: Vec<String> = items
        .iter()
        .map(|i| format!("{}/{}", i.vault, i.item))
        .collect();
    format!(
        "Retry later with: pvault rotate retry-attachments {}\n",
        ids.join(" ")
    )
}

/// `VAULT_ID/ITEM_ID`.
fn parse_item_ref(s: &str) -> Result<RotationItem, CliError> {
    match s.split_once('/') {
        Some((v, i)) if !v.is_empty() && !i.is_empty() && !i.contains('/') => Ok(RotationItem {
            vault: v.to_owned(),
            item: i.to_owned(),
        }),
        _ => Err(CliError::Usage(format!(
            "{s}: expected VAULT_ID/ITEM_ID (as the rotation printed it)"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn skipped() -> Vec<RotationSkipped> {
        vec![
            RotationSkipped {
                vault: "VVV".into(),
                vault_name: "Personal".into(),
                item: "III".into(),
                title: "Passport".into(),
                attachments: vec!["scan.pdf".into(), "back.jpg".into()],
            },
            RotationSkipped {
                vault: "VVV".into(),
                vault_name: "Personal".into(),
                item: "JJJ".into(),
                title: String::new(),
                attachments: Vec::new(),
            },
        ]
    }

    /// OC-15 / G11: every skipped item is named (vault, title, files), not only counted.
    #[test]
    fn skipped_items_are_named() {
        let t = skipped_text(&skipped(), false);
        assert!(t.starts_with("2 item(s) kept"));
        assert!(t.contains("Personal / Passport: scan.pdf, back.jpg  [VVV/III]"));
        assert!(t.contains("Personal / (untitled)  [VVV/JJJ]"));
        assert!(!t.contains("possibly known key"));
        assert!(skipped_text(&skipped(), true).contains("possibly known key: replace or delete"));
    }

    #[test]
    fn retry_hint_round_trips_through_the_parser() {
        let refs: Vec<RotationItem> = skipped()
            .iter()
            .map(|i| RotationItem {
                vault: i.vault.clone(),
                item: i.item.clone(),
            })
            .collect();
        let hint = retry_hint(&refs);
        let args = hint.trim().rsplit("retry-attachments ").next().unwrap();
        let parsed: Vec<RotationItem> = args
            .split(' ')
            .map(|a| parse_item_ref(a).unwrap())
            .collect();
        assert_eq!(parsed, refs);
        for bad in ["VVV", "/III", "VVV/", "a/b/c"] {
            assert!(parse_item_ref(bad).is_err(), "{bad}");
        }
    }
}
