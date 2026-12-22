//! Sending a request while answering the daemon's [`Prompt`] events (security-key PIN, "touch your
//! key", fingerprint checks).
//!
//! Which prompts the CLI answers: the PIN (after an "I understand" when the key has 3 PIN retries
//! or fewer), the fingerprint check, and master-password prompts (the user started something that
//! needs them: sign-up, enrolment, key add, a sensitive item, a setting that weakens locking). It
//! **never** approves [`PromptKind::ApproveSshUse`], [`PromptKind::ApproveSecretAccess`] or
//! [`PromptKind::ApproveRelease`]: only a YubiKey touch approves those (TM-R23, TM-R40), so the CLI
//! shows "touch your security key" and waits. A touch prompt is only shown; the key answers it.
//! Text from the daemon (titles, program names) is cleaned before it is printed.
//!
//! [`PromptKind::VerifyUser`] is answered with the master password, except in a run the user
//! started to approve a sign-in or cancel a delayed action on a keyless account
//! ([`VerifyMode::AsAsked`]): there the daemon checks this device's approval key, so the CLI asks
//! for this device's PIN when the prompt asks for a PIN.

use std::sync::Arc;

use pvault_native::ipc::prompt_ui;
use pvault_native::ipc::{
    ClientError, ErrorCode, Event, IpcClient, IpcError, Prompt, PromptAnswer, PromptKind,
    PromptUnlockMethod, Reply, Request, SecretField,
};
use tokio::sync::broadcast::error::RecvError;

use crate::error::CliError;
use crate::format::clean;
use crate::ui::Ui;

/// How [`PromptKind::VerifyUser`] is answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VerifyMode {
    /// Always with the master password (D66: the PIN is the vault window's and the prompt
    /// overlay's).
    #[default]
    MasterPassword,
    /// As the daemon asks: this device's PIN when `method` is the PIN, else the master password.
    /// Used for the keyless approvals the user started here (approve a sign-in, cancel a delayed
    /// action; crypto §26.4, §26.3.2), where the daemon checks this device's approval key.
    AsAsked,
}

/// Sends `request` and answers prompts until its reply arrives.
pub async fn call(
    client: &IpcClient,
    ui: &Arc<dyn Ui>,
    request: Request,
) -> Result<Reply, CliError> {
    call_with(client, ui, request, VerifyMode::MasterPassword).await
}

/// [`call`], answering [`PromptKind::VerifyUser`] as `mode` says.
pub async fn call_with(
    client: &IpcClient,
    ui: &Arc<dyn Ui>,
    request: Request,
    mode: VerifyMode,
) -> Result<Reply, CliError> {
    // Subscribe before sending, so a prompt raised at once isn't missed.
    let mut events = client.events();
    let fut = client.call(request);
    tokio::pin!(fut);
    loop {
        tokio::select! {
            biased;
            r = &mut fut => return r.map_err(CliError::from),
            ev = events.recv() => match ev {
                Ok(Event::Prompt(p)) => handle_prompt_with(client, ui, p, mode).await,
                Ok(_) | Err(RecvError::Lagged(_)) => {}
                Err(RecvError::Closed) => return fut.await.map_err(CliError::from),
            },
        }
    }
}

/// Answers one prompt (or shows it, for a touch).
pub async fn handle_prompt(client: &IpcClient, ui: &Arc<dyn Ui>, p: Prompt) {
    handle_prompt_with(client, ui, p, VerifyMode::MasterPassword).await
}

/// [`handle_prompt`], answering [`PromptKind::VerifyUser`] as `mode` says.
pub async fn handle_prompt_with(client: &IpcClient, ui: &Arc<dyn Ui>, p: Prompt, mode: VerifyMode) {
    // An approval waiting for a key to be plugged in (the same prompt, re-sent).
    if p.key_missing {
        ui.notice(prompt_ui::KEY_MISSING_NOTE);
    }
    // What the fingerprint reader says (D114), re-sent the same way.
    let finger = prompt_ui::fingerprint_note(p.fingerprint);
    if let Some(note) = finger {
        ui.notice(note);
    }
    if p.key_missing || finger.is_some() {
        return;
    }
    let answer = match p.kind {
        PromptKind::SecurityKeyPin {
            attempts_left,
            purpose,
        } => {
            if let Some(p) = &purpose {
                ui.notice(&format!("Security key PIN, to {}", clean(p)));
            }
            let text = match attempts_left {
                Some(n) => format!("Security key PIN ({n} attempts left): "),
                None => "Security key PIN: ".to_owned(),
            };
            let ui = ui.clone();
            match tokio::task::spawn_blocking(move || ui.secret(&text)).await {
                Ok(Ok(pin)) => PromptAnswer::Secret(SecretField::from_secret_string(&pin)),
                _ => PromptAnswer::Cancel,
            }
        }
        PromptKind::TouchSecurityKey {
            purpose,
            several_keys,
        } => {
            ui.notice(&format!("Touch your security key ({})…", clean(&purpose)));
            if several_keys {
                ui.notice(
                    "More than one key is plugged in: touch the one this is for, then touch it \
                     again when it blinks.",
                );
            }
            return;
        }
        PromptKind::ConfirmFingerprint { fingerprint, model } => {
            match model {
                Some(model) => ui.notice(&format!("Fingerprint: {fingerprint} ({model})")),
                None => ui.notice(&format!("Fingerprint: {fingerprint}")),
            }
            let ui = ui.clone();
            let asked = tokio::task::spawn_blocking(move || {
                ui.confirm("Does this match the fingerprint shown on your other screen?")
            })
            .await;
            match asked {
                Ok(Ok(true)) => PromptAnswer::Approve,
                Ok(Ok(false)) => PromptAnswer::Deny,
                _ => PromptAnswer::Cancel,
            }
        }
        PromptKind::Reauthenticate { item_title } => {
            let text = format!(
                "\"{}\" is a sensitive item. Master password: ",
                clean(&item_title)
            );
            let ui = ui.clone();
            match tokio::task::spawn_blocking(move || ui.secret(&text)).await {
                Ok(Ok(mp)) => PromptAnswer::Secret(SecretField::from_secret_string(&mp)),
                _ => PromptAnswer::Cancel,
            }
        }
        PromptKind::ConfirmMasterPassword {
            purpose, changes, ..
        } => {
            // What the daemon will change, from the daemon itself.
            for c in &changes {
                ui.notice(&format!(
                    "  {}: {} → {}",
                    clean(&c.label),
                    clean(&c.from),
                    clean(&c.to)
                ));
            }
            let text = format!("To {}, type the master password: ", clean(&purpose));
            let ui = ui.clone();
            match tokio::task::spawn_blocking(move || ui.secret(&text)).await {
                Ok(Ok(mp)) => PromptAnswer::Secret(SecretField::from_secret_string(&mp)),
                _ => PromptAnswer::Cancel,
            }
        }
        // D66: the CLI asks for the master password (the PIN is the vault window's and the
        // prompt overlay's); the daemon accepts it whatever `method` says.
        PromptKind::VerifyUser {
            purpose,
            method: PromptUnlockMethod::QuickUnlockPin,
            attempts_left,
            error,
        } if mode == VerifyMode::AsAsked
            || purpose.ends_with(pvault_native::ipc::APPROVAL_PIN_HINT) =>
        {
            if let Some(e) = error {
                ui.notice(&clean(&e));
            }
            let what = clean(purpose.trim_end_matches(pvault_native::ipc::APPROVAL_PIN_HINT));
            let text = match attempts_left {
                Some(n) => {
                    format!("To {what}, type this device's PIN ({n} attempts left): ")
                }
                None => format!("To {what}, type this device's PIN: "),
            };
            let ui = ui.clone();
            match tokio::task::spawn_blocking(move || ui.secret(&text)).await {
                Ok(Ok(pin)) => PromptAnswer::Unlock {
                    method: PromptUnlockMethod::QuickUnlockPin,
                    secret: SecretField::from_secret_string(&pin),
                    quick_unlock_pin: None,
                },
                _ => PromptAnswer::Cancel,
            }
        }
        PromptKind::VerifyUser { purpose, error, .. } => {
            if let Some(e) = error {
                ui.notice(&clean(&e));
            }
            let text = format!("To {}, type the master password: ", clean(&purpose));
            let ui = ui.clone();
            match tokio::task::spawn_blocking(move || ui.secret(&text)).await {
                Ok(Ok(mp)) => PromptAnswer::Unlock {
                    method: PromptUnlockMethod::MasterPassword,
                    secret: SecretField::from_secret_string(&mp),
                    quick_unlock_pin: None,
                },
                _ => PromptAnswer::Cancel,
            }
        }
        PromptKind::PinRetriesLow { attempts_left } => {
            ui.notice(&format!(
                "Your security key has only {attempts_left} PIN retries left. If the PIN gets \
                 blocked, the key must be reset, which deletes everything on it."
            ));
            let ui = ui.clone();
            let asked =
                tokio::task::spawn_blocking(move || ui.confirm("I understand; ask for the PIN"))
                    .await;
            match asked {
                Ok(Ok(true)) => PromptAnswer::Approve,
                _ => PromptAnswer::Cancel,
            }
        }
        PromptKind::ApproveRelease {
            what,
            item_title,
            requester,
        } => {
            let item = if item_title.is_empty() {
                String::new()
            } else {
                format!(" of \"{}\"", clean(&item_title))
            };
            ui.notice(&format!(
                "This command didn't unlock the vault. Touch your security key to release {}{item} \
                 to {} (Ctrl-C to refuse)…",
                clean(&what),
                clean(&requester)
            ));
            return;
        }
        // Shown in the window that unlocked; this connection never sees it.
        PromptKind::ConfirmRestore { .. } => return,
        // D61: only the daemon's own prompt window gets it; never a CLI.
        PromptKind::UnlockVault { .. } => return,
        // D65: the prompt overlay or the vault window asks the owner; never a CLI.
        PromptKind::PairBrowser { .. } => return,
        // TM-R23: not ours to answer. Unknown future kinds can't reach here (serde would fail the
        // whole event and the client skips it).
        PromptKind::ApproveSshUse { .. } | PromptKind::ApproveSecretAccess { .. } => return,
    };
    let sent = client
        .call(Request::AnswerPrompt {
            prompt_id: p.prompt_id,
            answer,
        })
        .await;
    match sent {
        Ok(_) => {}
        // Answered elsewhere or timed out meanwhile: the main request reports what happened.
        Err(ClientError::Daemon(IpcError {
            code: ErrorCode::NotFound,
            ..
        })) => {}
        Err(e) => ui.notice(&format!("could not answer the daemon's prompt: {e}")),
    }
}
