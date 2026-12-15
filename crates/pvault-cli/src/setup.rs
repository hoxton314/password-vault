//! Guided terminal flows: sign-up (api.md §3) and enrolling this device (api.md §4). The daemon
//! drives the security key; its PIN, touch and fingerprint prompts arrive as events and are handled
//! in [`crate::prompts`].

use std::io::Write;
use std::path::PathBuf;

use pvault_native::ipc::{
    EnrolApprovalView, Reply, Request, SecretField, SessionStatus, SignupProgress, SignupStep,
};

use crate::cli::KEYLESS_BUILD;
use crate::commands::{App, reply_as};
use crate::error::CliError;
use crate::format::clean;
use crate::keyless::{ENROL_POLL, display_code, keyless_gate};
use crate::localtime::local_date_ms;

/// D18: an account needs at least two security keys.
const MIN_KEYS: usize = 2;
/// Attempts at typing the recovery kit back.
const KIT_ATTEMPTS: u32 = 3;

impl App {
    pub(crate) async fn signup(
        &mut self,
        username: Option<String>,
        kit_file: Option<PathBuf>,
        software_key: bool,
        keyless: bool,
        device_name: Option<String>,
    ) -> Result<(), CliError> {
        if keyless {
            keyless_gate(KEYLESS_BUILD, "signup --keyless")?;
        }
        if self.json {
            return Err(CliError::Usage("signup is interactive; drop --json".into()));
        }
        // Refuse an existing file before anything happens on the server.
        if let Some(p) = &kit_file
            && p.exists()
        {
            return Err(CliError::Usage(format!("{} already exists", p.display())));
        }
        let result = self
            .signup_steps(username, kit_file, software_key, keyless, device_name)
            .await;
        if result.is_err() {
            // Best effort: nothing half-made stays behind in the daemon.
            let _ = self.client.call(Request::SignupCancel).await;
        }
        result
    }

    async fn signup_steps(
        &mut self,
        username: Option<String>,
        kit_file: Option<PathBuf>,
        software_key: bool,
        keyless: bool,
        device_name: Option<String>,
    ) -> Result<(), CliError> {
        // D100 Q4: empty = the daemon names the device after the host, as before.
        let device_name = device_name.unwrap_or_default();
        let ui = self.ui.clone();
        if keyless {
            ui.notice(
                "Creating a keyless Password Vault account: no security keys. Account changes \
                 wait a delay and can be cancelled from your other devices; new devices are \
                 approved by typing a code. This computer needs its TPM.",
            );
        } else {
            ui.notice("Creating a Password Vault account. Have both security keys ready.");
        }
        let setup_token = ui.secret("Setup token (from the server admin): ")?;
        let username = match username {
            Some(u) => u,
            None => ui.line("Username: ")?,
        };
        if username.trim().is_empty() {
            return Err(CliError::Usage("empty username".into()));
        }
        ui.notice("Choose the master password. It can't be recovered without the recovery kit.");
        let mp = self.typed_twice("Master password").await?;
        let request = if keyless {
            ui.notice(
                "Choose this device's PIN: it unlocks this device quickly and confirms approvals \
                 of new devices and cancels of account changes.",
            );
            let pin = self.new_approval_pin()?;
            Request::SignupStartKeyless {
                setup_token: SecretField::from_secret_string(&setup_token),
                username: username.clone(),
                master_password: SecretField::from_secret_string(&mp),
                approval_pin: SecretField::from_secret_string(&pin),
                device_name,
            }
        } else {
            Request::SignupStart {
                software_key,
                setup_token: SecretField::from_secret_string(&setup_token),
                username: username.clone(),
                master_password: SecretField::from_secret_string(&mp),
                device_name,
            }
        };
        let mut progress = reply_as!(
            self.call(request).await?,
            Reply::Signup(p) => p,
            "signup_start"
        );
        drop((setup_token, mp));
        if let Some(score) = progress.mp_strength {
            ui.notice(&format!("Master password strength: {score}/4."));
        }

        // Security keys: at least two, then as many as the user wants (none when keyless).
        loop {
            if keyless {
                break;
            }
            let have = progress.keys.len();
            let must = progress.step == SignupStep::AddSecurityKeys || have < MIN_KEYS;
            if !must && !ui.confirm("Register another security key?")? {
                break;
            }
            let n = have + 1;
            let mut label = ui.line(&format!("Name for security key #{n} [YubiKey {n}]: "))?;
            if label.trim().is_empty() {
                label = format!("YubiKey {n}");
            }
            ui.notice("Insert the key. You'll be asked for its PIN, then to touch it.");
            progress = reply_as!(
                self.call(Request::SignupAddSecurityKey { label }).await?,
                Reply::Signup(p) => p,
                "signup_add_security_key"
            );
            if let Some(k) = progress.keys.last() {
                ui.notice(&format!(
                    "Registered \"{}\", fingerprint {}.",
                    clean(&k.label),
                    clean(&k.fingerprint)
                ));
            }
        }

        // Recovery kit: show it on the terminal only, then make the user type it back.
        let kit = reply_as!(
            self.call(Request::SignupRecoveryKit).await?,
            Reply::RecoveryKit { kit, .. } => kit,
            "signup_recovery_kit"
        );
        let kit_text = kit
            .expose_str()
            .ok_or(CliError::UnexpectedReply("signup_recovery_kit"))?;
        if let Some(path) = &kit_file {
            write_private_file(path, kit.expose())?;
            ui.notice(&format!(
                "Saved the kit to {}. Print it, then delete the file.",
                path.display()
            ));
        }
        ui.notice(
            "\nYOUR RECOVERY KIT. Write it down or print it, and keep it offline. \
             It is the only way back in if you forget the master password.\n",
        );
        ui.show_sensitive(kit_text)?;
        ui.line("Press Enter once it is saved (the screen will be cleared)…")?;
        ui.clear_screen();
        drop(kit);

        progress = self.confirm_kit().await?;
        if progress.step != SignupStep::ReadyToFinish {
            return Err(CliError::UnexpectedReply("signup_confirm_recovery_kit"));
        }
        let st = reply_as!(self.call(Request::SignupFinish).await?, Reply::Status(s) => s, "signup_finish");
        ui.notice("Account created; the vault is unlocked.");
        self.print_status(&st)
    }

    async fn confirm_kit(&mut self) -> Result<SignupProgress, CliError> {
        for attempt in 1..=KIT_ATTEMPTS {
            let check = self.ui.secret("Type the recovery kit back (no echo): ")?;
            match self
                .call(Request::SignupConfirmRecoveryKit {
                    check: SecretField::from_secret_string(&check),
                })
                .await
            {
                Ok(Reply::Signup(p)) => return Ok(p),
                Ok(_) => return Err(CliError::UnexpectedReply("signup_confirm_recovery_kit")),
                Err(e)
                    if e.exit_code() == crate::error::code::WRONG_CREDENTIALS
                        && attempt < KIT_ATTEMPTS =>
                {
                    self.ui.notice("That doesn't match the kit; try again.");
                }
                Err(e) => return Err(e),
            }
        }
        Err(CliError::Cancelled)
    }

    pub(crate) async fn enrol(
        &mut self,
        username: Option<String>,
        device_name: Option<String>,
        software_key: bool,
    ) -> Result<(), CliError> {
        if self.json {
            return Err(CliError::Usage("enrol is interactive; drop --json".into()));
        }
        let result = self.enrol_steps(username, device_name, software_key).await;
        if result.is_err() {
            let _ = self.client.call(Request::EnrolCancel).await;
        }
        result
    }

    async fn enrol_steps(
        &mut self,
        username: Option<String>,
        device_name: Option<String>,
        software_key: bool,
    ) -> Result<(), CliError> {
        let ui = self.ui.clone();
        let username = match username {
            Some(u) => u,
            None => ui.line("Username: ")?,
        };
        let device_name = match device_name {
            Some(d) => d,
            None => default_device_name(),
        };
        let mp = ui.secret("Master password: ")?;
        let mut progress = reply_as!(
            self.call(Request::EnrolStart {
                software_key,
                username,
                master_password: SecretField::from_secret_string(&mp),
                device_name: device_name.clone(),
            })
            .await?,
            Reply::Enrol(p) => p,
            "enrol_start"
        );
        drop(mp);
        let st = if let Some(approval) = progress.approval.take() {
            self.enrol_keyless(approval).await?
        } else {
            if progress.needs_security_key {
                ui.notice(
                    "Insert one of your security keys. You'll be asked for its PIN and a touch.",
                );
            }
            reply_as!(self.call(Request::EnrolFinish).await?, Reply::Status(s) => s, "enrol_finish")
        };
        ui.notice(&format!(
            "This device is enrolled as \"{}\".",
            clean(&device_name)
        ));
        // Crypto §5.3: a fresh device can't tell an old signed state from the current one.
        if let Some(h) = &st.first_head {
            ui.notice(&format!(
                "{} {FRESH_DEVICE_CHECK}",
                crate::account::served_head_text(
                    h.seq,
                    h.created_at_ms,
                    &h.writer_device,
                    h.user_key_epoch
                )
            ));
        }
        self.print_status(&st)
    }
}

impl App {
    /// A keyless account's enrolment (crypto §26.4): show the code, make the approval key, then
    /// ask every 2 s whether an enrolled device approved it. Ctrl-C stops (the caller then sends
    /// `EnrolCancel`).
    async fn enrol_keyless(
        &mut self,
        approval: EnrolApprovalView,
    ) -> Result<SessionStatus, CliError> {
        keyless_gate(KEYLESS_BUILD, "enrolling into a keyless account")?;
        let ui = self.ui.clone();
        ui.notice("This account is keyless: an enrolled device approves this one.");
        // The code goes to the terminal only (never stdout or a log).
        ui.show_sensitive(&format!(
            "\n    Code: {}\n    Fingerprint: {}\n    Expires: {}\n",
            display_code(&approval.code).as_str(),
            clean(&approval.fingerprint),
            local_date_ms(approval.expires_ms)
        ))?;
        drop(approval);
        ui.notice(
            "Type this code on a device that is already signed in (pvault approvals approve, or \
             the app's approval banner), and check that it shows the same fingerprint.",
        );
        ui.notice(
            "Meanwhile, choose this device's PIN: it unlocks this device quickly and confirms \
             approvals of new devices and cancels of account changes.",
        );
        let pin = self.new_approval_pin()?;
        reply_as!(
            self.call(Request::EnrolSetApprovalPin {
                approval_pin: SecretField::from_secret_string(&pin),
            })
            .await?,
            Reply::Enrol(_) => (),
            "enrol_set_approval_pin"
        );
        drop(pin);
        ui.notice("Waiting for the approval (Ctrl-C to stop)…");
        let ctrl_c = tokio::signal::ctrl_c();
        tokio::pin!(ctrl_c);
        loop {
            let reply = tokio::select! {
                r = self.call(Request::EnrolFinish) => r?,
                _ = &mut ctrl_c => return Err(CliError::Cancelled),
            };
            match reply {
                Reply::Status(st) => return Ok(st),
                Reply::Enrol(p) => {
                    let state = p.approval.as_ref().map(|a| a.state.as_str());
                    match state {
                        None | Some("waiting" | "approved") => {}
                        Some("denied") => {
                            ui.notice("The sign-in was denied on another device.");
                            return Err(CliError::Cancelled);
                        }
                        Some("expired") => {
                            ui.notice("The code expired; run pvault enrol again.");
                            return Err(CliError::Cancelled);
                        }
                        Some(other) => {
                            ui.notice(&format!("The approval ended ({}).", clean(other)));
                            return Err(CliError::Cancelled);
                        }
                    }
                }
                _ => return Err(CliError::UnexpectedReply("enrol_finish")),
            }
            tokio::select! {
                _ = tokio::time::sleep(ENROL_POLL) => {}
                _ = &mut ctrl_c => return Err(CliError::Cancelled),
            }
        }
    }
}

/// After the served head on a freshly enrolled device (crypto §5.3).
pub(crate) const FRESH_DEVICE_CHECK: &str = "Check that this matches the last change you remember \
     making. If it looks older, the server may be serving an old copy: sign this device out \
     (pvault signout) and find out why before you use it.";

#[cfg(unix)]
pub(crate) fn default_device_name() -> String {
    let host = std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|h| h.trim().to_owned())
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "linux".into());
    format!("{host} (cli)")
}

/// Windows: the computer's DNS host name (`GetComputerNameExW(ComputerNameDnsHostname)`).
#[cfg(windows)]
pub(crate) fn default_device_name() -> String {
    let host = pvault_win::console::computer_name().unwrap_or_else(|| "windows".into());
    format!("{host} (cli)")
}

/// Creates `path` (must not exist) with mode 0600 and writes `data`.
pub(crate) fn write_private_file(path: &std::path::Path, data: &[u8]) -> Result<(), CliError> {
    #[cfg(unix)]
    let mut f = {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        opts.open(path)
            .map_err(|e| CliError::Io(format!("{}: {e}", path.display())))?
    };
    // Windows: `CREATE_NEW` with a protected DACL granting only the user (P9A-3).
    #[cfg(windows)]
    let mut f = std::path::absolute(path)
        .and_then(|p| pvault_win::private_file::create_new(&p))
        .map_err(|e| CliError::Io(format!("{}: {e}", path.display())))?;
    f.write_all(data)?;
    f.write_all(b"\n")?;
    f.sync_all()?;
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn private_file_is_0600_and_new() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("kit.txt");
        write_private_file(&p, b"synthetic").unwrap();
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(write_private_file(&p, b"x").is_err());
    }
}
