//! Account-level commands: signing this device out (D54), recovery (api.md §4.12), the lock
//! settings and quick unlock. Secrets (the kit, the new master password, the PIN) come from a
//! no-echo prompt or stdin, never argv. Weakening a setting or toggling quick unlock makes the
//! daemon ask for the master password ([`PromptKind::ConfirmMasterPassword`], answered in
//! [`crate::prompts`]).
//!
//! [`PromptKind::ConfirmMasterPassword`]: pvault_native::ipc::PromptKind::ConfirmMasterPassword

use pvault_native::ipc::{
    PendingRecoveryView, RecoveryHeadView, RecoveryView, Reply, Request, SecretField, Settings,
};

use crate::cli::{QuickUnlockCommand, RecoveryCommand, SettingsCommand, SettingsSet};
use crate::commands::{App, reply_as};
use crate::error::CliError;
use crate::format::{clean, date_ms};

/// Attempts at typing the new recovery kit back.
const KIT_ATTEMPTS: u32 = 3;

impl App {
    // --- sign out (D54) -------------------------------------------------------------------------

    pub(crate) async fn signout(&mut self, yes: bool) -> Result<(), CliError> {
        if !yes
            && !self.ask(
                "Sign this device out? It is revoked on the server and its local vault data is \
                 wiped, with its rescue copy if it keeps one. Signing in again needs the master password and a security key. This \
                 device's rollback memory (what it has already seen of your account) is reset \
                 too: its next enrolment starts as a new device.",
            )?
        {
            return Err(CliError::Cancelled);
        }
        match self.call(Request::SignOutThisDevice).await? {
            Reply::Status(st) => {
                if !self.json {
                    self.ui.notice("Signed out; this device's data is wiped.");
                }
                self.print_status(&st)
            }
            Reply::Ok => self.done_json_or("Signed out; this device's data is wiped."),
            _ => Err(CliError::UnexpectedReply("sign_out_this_device")),
        }
    }

    fn done_json_or(&mut self, text: &str) -> Result<(), CliError> {
        if self.json {
            self.emit_json(&serde_json::json!({ "ok": true }))
        } else {
            self.print(&format!("{text}\n"))
        }
    }

    // --- recovery (api.md §4.12) ----------------------------------------------------------------

    pub(crate) async fn recovery(&mut self, action: RecoveryCommand) -> Result<(), CliError> {
        match action {
            RecoveryCommand::Status => {
                let view = reply_as!(
                    self.call(Request::RecoveryStatus).await?,
                    Reply::Recovery(v) => v,
                    "recovery_status"
                );
                self.print_recovery(&view)
            }
            RecoveryCommand::Begin {
                username,
                recovery_gen,
                device_name,
                kit_stdin,
                software_key,
            } => {
                let kit = if kit_stdin {
                    self.ui.stdin_secret()?
                } else {
                    self.ui.secret("Recovery kit (no echo): ")?
                };
                if kit.is_empty() {
                    return Err(CliError::Usage("empty recovery kit".into()));
                }
                let device_name = device_name.unwrap_or_else(crate::setup::default_device_name);
                let view = reply_as!(
                    self.call(Request::RecoveryBegin {
                        software_key,
                        username,
                        kit: SecretField::from_secret_string(&kit),
                        recovery_gen,
                        device_name,
                    })
                    .await?,
                    Reply::Recovery(v) => v,
                    "recovery_begin"
                );
                drop(kit);
                if !self.json {
                    self.ui.notice(
                        "Recovery started. Every enrolled device sees it and can cancel it. \
                         Run `pvault recovery claim` on this device once the wait is over.",
                    );
                }
                self.print_recovery(&view)
            }
            RecoveryCommand::Claim { keyless } => {
                if keyless {
                    crate::keyless::keyless_gate(
                        crate::cli::KEYLESS_BUILD,
                        "recovery claim --keyless",
                    )?;
                }
                if self.json {
                    return Err(CliError::Usage(
                        "recovery claim is interactive; drop --json".into(),
                    ));
                }
                self.recovery_claim(keyless).await
            }
            RecoveryCommand::Abandon { yes } => {
                if !yes
                    && !self.ask(
                        "Forget the recovery this device started? You'd have to begin again \
                         and wait another 24 hours.",
                    )?
                {
                    return Err(CliError::Cancelled);
                }
                reply_as!(self.call(Request::RecoveryAbandon).await?, Reply::Ok => (), "recovery_abandon");
                self.done_json_or("Recovery abandoned on this device.")
            }
            RecoveryCommand::Cancel { yes } => {
                if !yes
                    && !self.ask(
                        "Cancel the recovery running against this account? Do this if you \
                         didn't start it.",
                    )?
                {
                    return Err(CliError::Cancelled);
                }
                self.ui
                    .notice("Insert a security key. You'll be asked for its PIN and a touch.");
                reply_as!(
                    self.call(Request::CancelAccountRecovery).await?,
                    Reply::Ok => (),
                    "cancel_account_recovery"
                );
                self.done_json_or("Recovery cancelled.")
            }
        }
    }

    /// Claim → the user checks the served head (CR-3) → new master password → new kit shown →
    /// typed back → finish. All on this connection: the daemon drops a claim when the connection
    /// that made it closes.
    async fn recovery_claim(&mut self, keyless: bool) -> Result<(), CliError> {
        let ui = self.ui.clone();
        let kit = ui.secret("Recovery kit (no echo): ")?;
        let head = reply_as!(
            self.call(Request::RecoveryClaim {
                kit: SecretField::from_secret_string(&kit),
            })
            .await?,
            Reply::RecoveryClaimed(h) => h,
            "recovery_claim"
        );
        drop(kit);
        ui.notice(&head_text(&head));
        if !ui.confirm("Does this match the last change you remember making?")? {
            ui.notice(
                "Stopped. The server may be showing an old or altered account. Nothing was \
                 changed; the claim lapses when this command exits.",
            );
            return Err(CliError::Cancelled);
        }

        ui.notice("Choose a new master password.");
        let mp = self.typed_twice("New master password").await?;
        let kit = reply_as!(
            self.call(Request::RecoverySetPassword {
                new_master_password: SecretField::from_secret_string(&mp),
            })
            .await?,
            Reply::RecoveryKit { kit, .. } => kit,
            "recovery_set_password"
        );
        drop(mp);
        let kit_text = kit
            .expose_str()
            .ok_or(CliError::UnexpectedReply("recovery_set_password"))?;
        ui.notice(
            "\nYOUR NEW RECOVERY KIT. The old kit no longer works. Write this one down or print \
             it, and keep it offline.\n",
        );
        ui.show_sensitive(kit_text)?;
        ui.line("Press Enter once it is saved (the screen will be cleared)…")?;
        ui.clear_screen();
        drop(kit);

        // Keyless (crypto §26.8): the account stays active without security keys; this device's
        // approval key is made with this PIN and registered in the same request.
        let approval_pin = if keyless {
            ui.notice(
                "The account stays keyless. Choose this device's PIN: it unlocks this device \
                 quickly and confirms approvals of new devices and cancels of account changes.",
            );
            Some(self.new_approval_pin()?)
        } else {
            None
        };
        for attempt in 1..=KIT_ATTEMPTS {
            let check = ui.secret("Type the new recovery kit back (no echo): ")?;
            let request = match &approval_pin {
                Some(pin) => Request::RecoveryConfirmKitKeyless {
                    check: SecretField::from_secret_string(&check),
                    approval_pin: SecretField::from_secret_string(pin),
                },
                None => Request::RecoveryConfirmKit {
                    check: SecretField::from_secret_string(&check),
                },
            };
            match self.call(request).await {
                Ok(Reply::Status(st)) => {
                    ui.notice("Recovered: this device is enrolled and the vault is unlocked.");
                    return self.print_status(&st);
                }
                Ok(Reply::Ok) => return self.done_json_or("Recovered."),
                Ok(_) => return Err(CliError::UnexpectedReply("recovery_confirm_kit")),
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

    fn print_recovery(&mut self, v: &RecoveryView) -> Result<(), CliError> {
        if self.json {
            return self.emit_json(v);
        }
        let mut s = String::new();
        match &v.account_pending {
            Some(p) => {
                s += &format!(
                    "A recovery of this account is running ({}).\n",
                    pending_text(p)
                );
                s += "If you didn't start it: pvault recovery cancel\n";
            }
            None => s += "No recovery of this account is known here.\n",
        }
        if let Some(p) = &v.own {
            s += &format!("This device's recovery: {}.\n", pending_text(p));
        }
        self.print(&s)
    }

    // --- settings -------------------------------------------------------------------------------

    pub(crate) async fn settings(
        &mut self,
        action: Option<SettingsCommand>,
    ) -> Result<(), CliError> {
        let current = reply_as!(self.call(Request::GetSettings).await?, Reply::Settings(s) => s, "get_settings");
        let set = match action {
            None | Some(SettingsCommand::Show) => return self.print_settings(&current),
            Some(SettingsCommand::Set(set)) => set,
        };
        let SettingsSet {
            idle_minutes,
            mp_max_age_days,
            on_screen_lock,
            on_suspend,
            clipboard_clear_seconds,
        } = set;
        let mut p = current
            .lock
            .ok_or(CliError::UnexpectedReply("get_settings"))?;
        let before = p;
        if let Some(v) = idle_minutes {
            p.idle_minutes = v;
        }
        if let Some(v) = mp_max_age_days {
            p.mp_max_age_days = v;
        }
        if let Some(v) = on_screen_lock {
            p.on_screen_lock = v;
        }
        if let Some(v) = on_suspend {
            p.on_suspend = v;
        }
        if let Some(v) = clipboard_clear_seconds {
            p.clipboard_clear_seconds = v;
        }
        if p == before {
            return Err(CliError::Usage(
                "nothing to change (see pvault settings set --help)".into(),
            ));
        }
        let saved = reply_as!(
            self.call(Request::SetSettings {
                quick_unlock_pin: None,
                settings: Settings {
                    lock: Some(p),
                    ..Settings::default()
                },
            })
            .await?,
            Reply::Settings(s) => s,
            "set_settings"
        );
        self.print_settings(&saved)
    }

    fn print_settings(&mut self, s: &Settings) -> Result<(), CliError> {
        if self.json {
            return self.emit_json(s);
        }
        let Some(p) = &s.lock else {
            return self.print("No lock settings reported.\n");
        };
        let yes_no = |b: bool| if b { "yes" } else { "no" };
        self.print(&format!(
            "Lock after idle:        {} min\n\
             Master password every:  {} days\n\
             Lock on screen lock:    {}\n\
             Lock before suspend:    {}\n\
             Clear clipboard after:  {} s\n",
            p.idle_minutes,
            p.mp_max_age_days,
            yes_no(p.on_screen_lock),
            yes_no(p.on_suspend),
            p.clipboard_clear_seconds
        ))
    }

    // --- quick unlock ---------------------------------------------------------------------------

    pub(crate) async fn quick_unlock(
        &mut self,
        action: QuickUnlockCommand,
    ) -> Result<(), CliError> {
        match action {
            QuickUnlockCommand::Enable => {
                // Linux, one PIN (crypto §26.5.1): a device with an approval key turns quick
                // unlock on with that key's PIN, so it is asked once and the daemon checks it.
                let has_key = matches!(
                    self.call(Request::AccountSecurity).await,
                    Ok(Reply::AccountSecurity(v)) if v.approval_key
                );
                let pin = if has_key {
                    self.ui
                        .secret("This device's PIN, the one approvals use (no echo): ")?
                } else {
                    self.typed_twice("New quick-unlock PIN").await?
                };
                reply_as!(
                    self.call(Request::EnableQuickUnlock {
                        pin: SecretField::from_secret_string(&pin),
                    })
                    .await?,
                    Reply::Ok => (),
                    "enable_quick_unlock"
                );
                drop(pin);
                self.done_json_or("Quick unlock is on: `pvault unlock --quick` takes the PIN.")
            }
            QuickUnlockCommand::Disable => {
                reply_as!(
                    self.call(Request::DisableQuickUnlock).await?,
                    Reply::Ok => (),
                    "disable_quick_unlock"
                );
                self.done_json_or("Quick unlock is off.")
            }
        }
    }
}

fn pending_text(p: &PendingRecoveryView) -> String {
    let mut s = clean(&p.state);
    if let Some(n) = &p.device_name {
        s += &format!(", device \"{}\"", clean(n));
    }
    if let Some(n) = &p.node {
        s += &format!(", from {}", clean(n));
    }
    s += &format!(
        ", claim between {} and {} UTC",
        date_ms(p.not_before_ms),
        date_ms(p.claim_until_ms)
    );
    s
}

/// "The server says the account's newest change is …": the served head as the recovery claim and
/// a fresh enrolment show it (crypto §5.3, §7.3).
pub(crate) fn served_head_text(
    seq: u64,
    created_at_ms: u64,
    writer_device: &str,
    user_key_epoch: u32,
) -> String {
    let created = i64::try_from(created_at_ms).unwrap_or(i64::MAX);
    format!(
        "The server says the account's newest change is #{} from {} UTC, written by device {} \
         (key epoch {}).",
        seq,
        date_ms(created),
        clean(writer_device),
        user_key_epoch
    )
}

fn head_text(h: &RecoveryHeadView) -> String {
    let mut s = served_head_text(h.seq, h.created_at_ms, &h.writer_device, h.user_key_epoch);
    if let Some(until) = h.claim_until_ms {
        s += &format!(" Finish before {} UTC.", date_ms(until));
    }
    s
}
