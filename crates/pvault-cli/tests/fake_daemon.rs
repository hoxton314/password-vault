//! Round trips of every command group against a fake daemon (`ipc::server` with a scripted
//! [`Handler`]), a scripted terminal, an in-memory clipboard and a recording clear scheduler.
//! All values are synthetic.

use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use clap::Parser;
use pvault_cli::error::code;
use pvault_cli::ui::Ui;
use pvault_cli::{Cli, CliError, Deps, run};
use pvault_core::secret::SecretString;
use pvault_native::clipboard::{
    ClearOutcome, ClearScheduler, ClipboardBackend, ClipboardError, Fingerprint, clear_if_unchanged,
};
use pvault_native::ipc::server::{ConnConfig, Handler, PeerInfo, serve_connection};
use pvault_native::ipc::*;
use tokio::sync::{broadcast, oneshot};
use zeroize::Zeroizing;

// --- scripted terminal ----------------------------------------------------------------------------

#[derive(Default)]
struct ScriptUi {
    stdout_tty: bool,
    secrets: Mutex<VecDeque<String>>,
    lines: Mutex<VecDeque<String>>,
    confirms: Mutex<VecDeque<bool>>,
    stdin: Mutex<Option<String>>,
    notices: Mutex<Vec<String>>,
    shown: Mutex<Vec<String>>,
    prompts: Mutex<Vec<String>>,
    cleared: Mutex<u32>,
}

impl ScriptUi {
    fn secrets(self, s: &[&str]) -> Self {
        *self.secrets.lock().unwrap() = s.iter().map(|s| s.to_string()).collect();
        self
    }
    fn lines(self, s: &[&str]) -> Self {
        *self.lines.lock().unwrap() = s.iter().map(|s| s.to_string()).collect();
        self
    }
    fn confirms(self, c: &[bool]) -> Self {
        *self.confirms.lock().unwrap() = c.iter().copied().collect();
        self
    }
    fn stdin(self, s: &str) -> Self {
        *self.stdin.lock().unwrap() = Some(s.to_owned());
        self
    }
    fn tty(mut self) -> Self {
        self.stdout_tty = true;
        self
    }
    fn notices(&self) -> String {
        self.notices.lock().unwrap().join("\n")
    }
}

impl Ui for ScriptUi {
    fn stdout_is_tty(&self) -> bool {
        self.stdout_tty
    }
    fn stdin_is_tty(&self) -> bool {
        false
    }
    fn secret(&self, prompt: &str) -> Result<SecretString, CliError> {
        self.prompts.lock().unwrap().push(prompt.to_owned());
        self.secrets
            .lock()
            .unwrap()
            .pop_front()
            .map(SecretString::from_string)
            .ok_or(CliError::NoTty("test"))
    }
    fn line(&self, prompt: &str) -> Result<String, CliError> {
        self.prompts.lock().unwrap().push(prompt.to_owned());
        Ok(self.lines.lock().unwrap().pop_front().unwrap_or_default())
    }
    fn confirm(&self, prompt: &str) -> Result<bool, CliError> {
        self.prompts.lock().unwrap().push(prompt.to_owned());
        self.confirms
            .lock()
            .unwrap()
            .pop_front()
            .ok_or(CliError::NoTty("test"))
    }
    fn notice(&self, msg: &str) {
        self.notices.lock().unwrap().push(msg.to_owned());
    }
    fn show_sensitive(&self, text: &str) -> Result<(), CliError> {
        self.shown.lock().unwrap().push(text.to_owned());
        Ok(())
    }
    fn clear_screen(&self) {
        *self.cleared.lock().unwrap() += 1;
    }
    fn stdin_secret(&self) -> Result<SecretString, CliError> {
        let s = self.stdin.lock().unwrap().take().unwrap_or_default();
        Ok(SecretString::from_string(
            s.strip_suffix('\n').unwrap_or(&s).to_owned(),
        ))
    }
}

// --- clipboard ------------------------------------------------------------------------------------

#[derive(Default)]
struct MemClipboard(Mutex<Option<Vec<u8>>>);

impl ClipboardBackend for MemClipboard {
    fn copy(&self, value: &[u8]) -> Result<(), ClipboardError> {
        *self.0.lock().unwrap() = Some(value.to_vec());
        Ok(())
    }
    fn paste(&self) -> Result<Option<Zeroizing<Vec<u8>>>, ClipboardError> {
        Ok(self.0.lock().unwrap().clone().map(Zeroizing::new))
    }
    fn clear(&self) -> Result<(), ClipboardError> {
        *self.0.lock().unwrap() = None;
        Ok(())
    }
}

#[derive(Default)]
struct Schedules(Mutex<Vec<(Fingerprint, Duration)>>);

impl ClearScheduler for Schedules {
    fn schedule(&self, fp: &Fingerprint, after: Duration) -> Result<(), ClipboardError> {
        self.0.lock().unwrap().push((fp.clone(), after));
        Ok(())
    }
}

#[derive(Clone, Default)]
struct Out(Arc<Mutex<Vec<u8>>>);

impl Write for Out {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Out {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

// --- the fake daemon ------------------------------------------------------------------------------

const PW: &str = "synthetic-pw-1";
const OTP_CODE: &str = "123456";
const KIT: &str = "SYNTH-KIT-AAAA-BBBB";
const NEW_KIT: &str = "SYNTH-KIT-CCCC-DDDD";
const PW2: &str = "synthetic-pw-2";
const APPROVAL_PIN: &str = "2580";
const CODE: &str = "ABCD-EFGH";

/// What a request carried, for the assertions (all synthetic).
#[derive(Debug, Clone, PartialEq)]
struct DraftSeen {
    kind: String,
    title: String,
    fields: Vec<(String, String, bool, String)>, // label, kind, keep, value
    urls: Vec<String>,
    keep_notes: bool,
}

struct Fake {
    locked: bool,
    events: broadcast::Sender<Event>,
    log: Mutex<Vec<String>>,
    secrets_in: Mutex<Vec<String>>,
    drafts: Mutex<Vec<DraftSeen>>,
    answers: Mutex<HashMap<u64, oneshot::Sender<PromptAnswer>>>,
    next_prompt: AtomicU64,
    keys: Mutex<Vec<SecurityKeyView>>,
    /// Raise an ssh approval prompt during reveals (TM-R23 test).
    foreign_prompt: bool,
    policy: Mutex<pvault_native::config::LockPolicy>,
    /// A keyless account (IP-4): account changes answer `ActionStarted`, enrolment an approval.
    keyless: bool,
    /// A device set up before D90 with two PINs (crypto §26.5.1).
    pins_separate: bool,
    /// An approval key not pinned yet (D101 confirm-PIN step).
    approval_key_unconfirmed: bool,
    /// `AccountSecurity` fails as it does without the server.
    security_unreachable: bool,
    /// `EnrolFinish` calls on a keyless enrolment (the second one finishes).
    enrol_polls: AtomicU64,
    /// The signed account policy record.
    policy_record: Mutex<AccountPolicyFields>,
}

impl Fake {
    fn new(events: broadcast::Sender<Event>) -> Self {
        Self {
            locked: false,
            events,
            log: Mutex::default(),
            secrets_in: Mutex::default(),
            drafts: Mutex::default(),
            answers: Mutex::default(),
            next_prompt: AtomicU64::new(1),
            keys: Mutex::default(),
            foreign_prompt: false,
            policy: Mutex::default(),
            keyless: false,
            pins_separate: false,
            approval_key_unconfirmed: false,
            security_unreachable: false,
            enrol_polls: AtomicU64::new(0),
            policy_record: Mutex::new(AccountPolicyFields {
                idle_lock_s: Some(600),
                ..Default::default()
            }),
        }
    }

    /// The daemon's approval-key check (crypto §26.5): a verify prompt asking for the PIN.
    async fn verify_approval_pin(&self, purpose: &str) -> Result<(), IpcError> {
        match self
            .ask(PromptKind::VerifyUser {
                purpose: purpose.into(),
                method: PromptUnlockMethod::QuickUnlockPin,
                attempts_left: Some(5),
                error: None,
            })
            .await
        {
            Some(PromptAnswer::Unlock {
                method: PromptUnlockMethod::QuickUnlockPin,
                secret,
                ..
            }) if secret.expose_str() == Some(APPROVAL_PIN) => {
                self.log
                    .lock()
                    .unwrap()
                    .push(format!("approval-pin-ok:{purpose}"));
                Ok(())
            }
            Some(PromptAnswer::Unlock { .. }) => {
                Err(IpcError::new(ErrorCode::WrongCredentials, "wrong PIN"))
            }
            _ => Err(IpcError::new(ErrorCode::Cancelled, "cancelled")),
        }
    }

    /// Owner-only, as in the daemon: this connection must have confirmed with the master
    /// password just before.
    fn require_owner(&self) -> Result<(), IpcError> {
        let log = self.log.lock().unwrap();
        // Reads of the security view in between don't count (`pin change` asks it).
        if log
            .iter()
            .rev()
            .skip(1)
            .find(|l| l.as_str() != "account_security")
            .map(String::as_str)
            == Some("unlock_with_password")
        {
            Ok(())
        } else {
            Err(IpcError::new(
                ErrorCode::Unauthorized,
                "only the connection that unlocked the vault may do this",
            ))
        }
    }

    fn security(&self) -> AccountSecurityView {
        AccountSecurityView {
            mode: if self.keyless {
                AccountModeView::Keyless
            } else {
                AccountModeView::Keyed
            },
            notice: ModeNoticeView::None,
            build_allows_keyless: pvault_core::policy::COMPILED.allow_keyless,
            server_allows_keyless: Some(self.keyless),
            below_key_count: self.keyless,
            keys_below_authenticator_policy: false,
            action_delay_s: self.keyless.then_some(86_400),
            approval_key: self.keyless,
            approval_key_unconfirmed: self.approval_key_unconfirmed,
            open_actions: if self.keyless {
                vec![action("a1", "revoke", "remove device \x1b[2Jdesktop")]
            } else {
                vec![]
            },
            waiting_approvals: if self.keyless {
                vec![approval()]
            } else {
                vec![]
            },
            ended_notices: vec![],
            anchor_mismatch: false,
            pins_separate: self.pins_separate,
            keys_unconfirmed: false,
            keys_to_confirm: 0,
        }
    }

    fn policy_view(&self) -> AccountPolicyView {
        AccountPolicyView {
            revision: 2,
            record: self.policy_record.lock().unwrap().clone(),
            compiled: AccountPolicyFields {
                mp_min_bits: Some(80),
                mp_max_age_s: Some(14 * 86_400),
                idle_lock_s: Some(900),
                clipboard_clear_s: Some(30),
                mobile_bg_lock_s: Some(60),
                pin_min: Some(4),
                pin_tries: Some(5),
                approval: Some("touch".into()),
                quick_unlock: Some("all".into()),
                ..Default::default()
            },
            effective: AccountPolicyFields::default(),
            loosening_available: false,
        }
    }

    /// The daemon's master-password check for a lock-weakening change (P3B-2).
    async fn confirm_mp(&self, purpose: &str) -> Result<(), IpcError> {
        match self
            .ask(PromptKind::ConfirmMasterPassword {
                purpose: purpose.into(),
                changes: vec![],
                offer_quick_pin: false,
                quick_pin_survives_restart: false,
            })
            .await
        {
            Some(PromptAnswer::Secret(mp)) if mp.expose_str() == Some(PW) => {
                self.log.lock().unwrap().push(format!("mp-ok:{purpose}"));
                Ok(())
            }
            Some(PromptAnswer::Secret(_)) => Err(IpcError::new(
                ErrorCode::WrongCredentials,
                "wrong master password",
            )),
            _ => Err(IpcError::new(ErrorCode::Cancelled, "cancelled")),
        }
    }

    fn log(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }

    async fn ask(&self, kind: PromptKind) -> Option<PromptAnswer> {
        let id = self.next_prompt.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = oneshot::channel();
        self.answers.lock().unwrap().insert(id, tx);
        let _ = self.events.send(Event::Prompt(Prompt {
            prompt_id: id,
            kind,
            timeout_seconds: 5,
            audience: Default::default(),
            requester_pid: None,
            fallback_reason: None,
            key_missing: false,
            fingerprint: None,
        }));
        let got = tokio::time::timeout(Duration::from_millis(500), rx).await;
        self.answers.lock().unwrap().remove(&id);
        let _ = self.events.send(Event::PromptClosed { prompt_id: id });
        got.ok().and_then(Result::ok)
    }

    /// PIN, touch, fingerprint confirm: what a key registration asks.
    async fn key_ceremony(&self, label: String) -> Result<SecurityKeyView, IpcError> {
        match self
            .ask(PromptKind::SecurityKeyPin {
                attempts_left: Some(8),
                purpose: None,
            })
            .await
        {
            Some(PromptAnswer::Secret(pin)) => {
                self.secrets_in
                    .lock()
                    .unwrap()
                    .push(format!("pin:{}", pin.expose_str().unwrap()));
            }
            _ => return Err(IpcError::new(ErrorCode::Cancelled, "no pin")),
        }
        let _ = self.events.send(Event::Prompt(Prompt {
            prompt_id: 999,
            kind: PromptKind::TouchSecurityKey {
                purpose: "add key".into(),
                several_keys: false,
            },
            timeout_seconds: 30,
            audience: Default::default(),
            requester_pid: None,
            fallback_reason: None,
            key_missing: false,
            fingerprint: None,
        }));
        let n = self.keys.lock().unwrap().len();
        let fp = format!("FP-{n}");
        match self
            .ask(PromptKind::ConfirmFingerprint {
                fingerprint: fp.clone(),
                model: Some("YubiKey 5 Series".into()),
            })
            .await
        {
            Some(PromptAnswer::Approve) => {}
            _ => return Err(IpcError::new(ErrorCode::Cancelled, "fingerprint refused")),
        }
        let k = SecurityKeyView {
            id: format!("k{n}"),
            label,
            fingerprint: fp,
            created_ms: 1_763_200_800_000,
            model: None,
            last_used_ms: None,
            cert_level: None,
            mds_no: None,
            mds_flag: None,
        };
        self.keys.lock().unwrap().push(k.clone());
        Ok(k)
    }

    fn status(&self, state: SessionState) -> SessionStatus {
        SessionStatus {
            state,
            username: Some("alice".into()),
            quick_unlock_available: true,
            idle_lock_in_seconds: Some(900),
            mp_required_in_seconds: Some(14 * 86_400),
            restore_pending: false,
            ..Default::default()
        }
    }

    fn items(&self) -> Vec<ItemSummary> {
        let item = |id: &str, title: &str, kind: &str, sub: Option<&str>| ItemSummary {
            id: id.into(),
            vault: "v1".into(),
            kind: kind.into(),
            title: title.into(),
            subtitle: sub.map(Into::into),
            urls: vec!["https://forge.example".into()],
            favorite: false,
            trashed: false,
            revision: 7,
            sensitive: false,
            ..ItemSummary::default()
        };
        vec![
            item("i1", "Forge", "login", Some("alice")),
            item("i2", "Mail", "login", Some("alice@example")),
            item("i3", "Mail backup", "login", Some("bob")),
            item("i4", "Note", "secure_note", None),
            item("i5", "Chromium Safe Storage", "keyring_secret", None),
        ]
    }
}

fn draft_seen(d: &ItemDraft) -> DraftSeen {
    DraftSeen {
        kind: d.kind.clone(),
        title: d.title.clone(),
        fields: d
            .fields
            .iter()
            .map(|f| {
                (
                    f.label.clone(),
                    f.kind.clone(),
                    f.keep,
                    f.value.expose_str().unwrap().to_owned(),
                )
            })
            .collect(),
        urls: d.urls.clone(),
        keep_notes: d.keep_notes,
    }
}

impl Handler for Fake {
    fn status(&self) -> SessionStatus {
        self.status(SessionState::Unlocked)
    }

    async fn handle(&self, _peer: &PeerInfo, request: Request) -> Result<Reply, IpcError> {
        self.log.lock().unwrap().push(request.name().to_owned());
        if self.locked && request.needs_unlock() {
            return Err(IpcError::new(ErrorCode::Locked, "the vault is locked"));
        }
        match request {
            // A keyless account: these start delayed actions (crypto §26.3).
            Request::RevokeDevice { .. } if self.keyless => Ok(Reply::ActionStarted(action(
                "a7",
                "revoke",
                "remove device desktop",
            ))),
            Request::AddSecurityKey { .. } if self.keyless => Ok(Reply::ActionStarted(action(
                "a8",
                "key_add",
                "add security key YubiKey 5C (1a2b 3c4d)",
            ))),
            Request::UpgradeDeviceKey if self.keyless => Ok(Reply::ActionStarted(action(
                "a9",
                "device_key",
                "move desktop's key to the TPM",
            ))),
            Request::PrepareKeyRotation if self.keyless => Ok(Reply::ActionStarted(action(
                "a10",
                "rotate_keys",
                "rotate the account keys",
            ))),
            Request::RotateVaultKeys { .. } if self.keyless => Ok(Reply::ActionStarted(action(
                "a12",
                "rotate_keys",
                "rotate the vault keys",
            ))),
            Request::EnrolStart { .. } if self.keyless => Ok(Reply::Enrol(EnrolProgress {
                needs_security_key: false,
                fingerprint: Some("1a2b 3c4d 5e6f 7a8b".into()),
                approval: Some(EnrolApprovalView {
                    code: "abcdefgh".into(),
                    expires_ms: 1_763_200_800_000,
                    fingerprint: "1a2b 3c4d 5e6f 7a8b".into(),
                    state: "waiting".into(),
                }),
            })),
            Request::EnrolFinish if self.keyless => {
                if self.enrol_polls.fetch_add(1, Ordering::SeqCst) == 0 {
                    Ok(Reply::Enrol(EnrolProgress {
                        needs_security_key: false,
                        fingerprint: None,
                        approval: Some(EnrolApprovalView {
                            code: String::new(),
                            expires_ms: 1_763_200_800_000,
                            fingerprint: "1a2b 3c4d 5e6f 7a8b".into(),
                            state: "waiting".into(),
                        }),
                    }))
                } else {
                    Ok(Reply::Status(self.status(SessionState::Unlocked)))
                }
            }
            Request::EnrolSetApprovalPin { approval_pin } => {
                self.secrets_in
                    .lock()
                    .unwrap()
                    .push(format!("enrol-pin:{}", approval_pin.expose_str().unwrap()));
                Ok(Reply::Enrol(EnrolProgress {
                    needs_security_key: false,
                    fingerprint: None,
                    approval: None,
                }))
            }
            Request::SignupStartKeyless {
                setup_token,
                username,
                master_password,
                approval_pin,
                device_name,
            } => {
                if !device_name.is_empty() {
                    self.secrets_in
                        .lock()
                        .unwrap()
                        .push(format!("signup-device:{device_name}"));
                }
                self.secrets_in.lock().unwrap().push(format!(
                    "signup-keyless:{}:{username}:{}:{}",
                    setup_token.expose_str().unwrap(),
                    master_password.expose_str().unwrap(),
                    approval_pin.expose_str().unwrap()
                ));
                Ok(Reply::Signup(SignupProgress {
                    step: SignupStep::RecoveryKit,
                    keys: vec![],
                    mp_strength: Some(4),
                }))
            }
            Request::RecoveryConfirmKitKeyless {
                check,
                approval_pin,
            } => {
                if check.expose_str() != Some(NEW_KIT) {
                    return Err(IpcError::new(ErrorCode::WrongCredentials, "kit mismatch"));
                }
                self.secrets_in.lock().unwrap().push(format!(
                    "recover-pin:{}",
                    approval_pin.expose_str().unwrap()
                ));
                Ok(Reply::Status(self.status(SessionState::Unlocked)))
            }
            Request::AccountSecurity if self.security_unreachable => Err(IpcError::new(
                ErrorCode::Network,
                "the server can't be reached",
            )),
            Request::AccountSecurity => Ok(Reply::AccountSecurity(self.security())),
            Request::ListApprovals => Ok(Reply::Approvals(vec![approval()])),
            Request::ApproveSignIn { approval_id, code } => {
                self.require_owner()?;
                if approval_id != "ap1" {
                    return Err(IpcError::new(ErrorCode::NotFound, "no such approval"));
                }
                self.secrets_in.lock().unwrap().push(format!(
                    "approve:{approval_id}:{}",
                    code.expose_str().unwrap()
                ));
                self.verify_approval_pin("approve the sign-in").await?;
                Ok(Reply::Ok)
            }
            Request::DenySignIn { .. } => Ok(Reply::Ok),
            Request::ListActions { open_only } => {
                let mut v = vec![
                    action("a1", "revoke", "remove device desktop"),
                    ActionView {
                        state: "ready".into(),
                        started_here: true,
                        can_cancel: true,
                        can_finish: true,
                        ..action("a2", "rotate_keys", "rotate the account keys")
                    },
                    ActionView {
                        can_cancel: false,
                        ..action("a3", "device_key", "move phone's key")
                    },
                ];
                if !open_only {
                    v.push(ActionView {
                        state: "cancelled".into(),
                        can_cancel: false,
                        end_reason: Some("key_added".into()),
                        note: Some("Cancelled because a security key was added.".into()),
                        ..action("a0", "mp_change", "change the master password")
                    });
                }
                Ok(Reply::Actions(v))
            }
            Request::CancelAction { action_id } => {
                self.require_owner()?;
                self.verify_approval_pin(&format!("cancel {action_id}"))
                    .await?;
                Ok(Reply::Ok)
            }
            Request::ClaimAction { .. } => Ok(Reply::Ok),
            Request::GetAccountPolicy => Ok(Reply::AccountPolicy(self.policy_view())),
            Request::SetAccountPolicy { fields } => {
                self.require_owner()?;
                self.confirm_mp("change the account policy").await?;
                *self.policy_record.lock().unwrap() = fields;
                Ok(Reply::AccountPolicy(self.policy_view()))
            }
            Request::ConfirmApprovalPin => {
                self.require_owner()?;
                self.secrets_in
                    .lock()
                    .unwrap()
                    .push("confirm-approval-pin".to_owned());
                let mut v = self.security();
                v.approval_key_unconfirmed = false;
                Ok(Reply::AccountSecurity(v))
            }
            Request::EkFingerprint => Ok(Reply::EkFingerprint {
                hash_hex: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".into(),
                fingerprint: "ba78 16bf 8f01 cfea".into(),
            }),
            Request::SetApprovalPin {
                current,
                current_quick,
                new,
            } => {
                self.require_owner()?;
                self.secrets_in.lock().unwrap().push(format!(
                    "approval-pin:{}:{}{}",
                    current.as_ref().map_or("-", |c| c.expose_str().unwrap()),
                    current_quick
                        .as_ref()
                        .map_or(String::new(), |c| format!("{}:", c.expose_str().unwrap())),
                    new.expose_str().unwrap()
                ));
                if self.keyless && current.is_none() {
                    Ok(Reply::ActionStarted(action(
                        "a11",
                        "approval_key",
                        "register desktop's approval key",
                    )))
                } else {
                    Ok(Reply::AccountSecurity(self.security()))
                }
            }
            Request::MakeAccountKeyless { key_id } => {
                self.require_owner()?;
                self.log.lock().unwrap().push(format!("downgrade:{key_id}"));
                Ok(Reply::AccountSecurity(self.security()))
            }
            Request::Status => Ok(Reply::Status(self.status(SessionState::Locked))),
            Request::Lock | Request::Sync => Ok(Reply::Ok),
            Request::UnlockWithPassword { master_password } => {
                let mp = master_password.expose_str().unwrap().to_owned();
                self.secrets_in.lock().unwrap().push(format!("mp:{mp}"));
                if mp == PW {
                    Ok(Reply::Status(self.status(SessionState::Unlocked)))
                } else {
                    Err(IpcError::new(
                        ErrorCode::WrongCredentials,
                        "wrong master password",
                    ))
                }
            }
            Request::QuickUnlock { pin } => {
                self.secrets_in
                    .lock()
                    .unwrap()
                    .push(format!("pin:{}", pin.expose_str().unwrap()));
                Ok(Reply::Status(self.status(SessionState::Unlocked)))
            }
            Request::AnswerPrompt { prompt_id, answer } => {
                match self.answers.lock().unwrap().remove(&prompt_id) {
                    Some(tx) => {
                        let _ = tx.send(answer);
                        Ok(Reply::Ok)
                    }
                    None => Err(IpcError::new(ErrorCode::NotFound, "no such prompt")),
                }
            }
            Request::ListVaults => Ok(Reply::Vaults(vec![VaultSummary {
                id: "v1".into(),
                name: "Personal".into(),
                items: 4,
                keyring: false,
                keyring_role: None,
                trash_retention_days: None,
            }])),
            Request::ListItems { filter } => {
                let mut items = self.items();
                if let Some(q) = filter.query {
                    let q = q.to_lowercase();
                    items.retain(|i| i.title.to_lowercase().contains(&q));
                }
                Ok(Reply::Items(items))
            }
            Request::GetItem { item } => {
                let summary = self
                    .items()
                    .into_iter()
                    .find(|i| i.id == item)
                    .ok_or_else(|| IpcError::new(ErrorCode::NotFound, "no item"))?;
                let fields = if summary.kind == "secure_note" {
                    vec![FieldView {
                        id: "fb".into(),
                        label: "Note".into(),
                        kind: "body".into(),
                        concealed: true,
                        value: None,
                    }]
                } else {
                    vec![
                        FieldView {
                            id: "fu".into(),
                            label: "Username".into(),
                            kind: "username".into(),
                            concealed: false,
                            value: summary.subtitle.clone(),
                        },
                        FieldView {
                            id: "fp".into(),
                            label: "Password".into(),
                            kind: "password".into(),
                            concealed: true,
                            value: None,
                        },
                        FieldView {
                            id: "fh".into(),
                            label: "Recovery codes".into(),
                            kind: "hidden".into(),
                            concealed: true,
                            value: None,
                        },
                    ]
                };
                Ok(Reply::Item(ItemView {
                    summary,
                    fields,
                    attachments: vec![],
                    field_corrections: Vec::new(),
                }))
            }
            Request::RevealField { field, .. } => {
                if self.foreign_prompt {
                    // Another app's ssh approval appears while we wait; the CLI must not answer it.
                    let answered = self
                        .ask(PromptKind::ApproveSshUse {
                            key_name: "id_test".into(),
                            client: "ssh".into(),
                            fingerprint: String::new(),
                            purpose: String::new(),
                            forwarded: false,
                            once_per_unlock: false,
                        })
                        .await;
                    if answered.is_some() {
                        return Err(IpcError::new(ErrorCode::Internal, "cli answered approval"));
                    }
                }
                Ok(Reply::Secret {
                    value: SecretField::from_str_copy(&format!("{PW}-{field}")),
                    clear_after_seconds: 0,
                })
            }
            Request::CopyField { field, .. } => Ok(Reply::Copy {
                value: SecretField::from_str_copy(&format!("{PW}-{field}")),
                clear_after_seconds: 30,
            }),
            Request::Otp { .. } => Ok(Reply::Otp {
                code: SecretField::from_str_copy(OTP_CODE),
                period_seconds: 30,
                remaining_seconds: 12,
                clear_after_seconds: 0,
            }),
            Request::CreateItem { draft, .. } => {
                self.drafts.lock().unwrap().push(draft_seen(&draft));
                Ok(Reply::ItemSaved {
                    item: "new1".into(),
                    revision: 1,
                })
            }
            Request::UpdateItem {
                item,
                base_revision,
                draft,
            } => {
                if base_revision != 7 {
                    return Err(IpcError::new(ErrorCode::Conflict, "changed"));
                }
                self.drafts.lock().unwrap().push(draft_seen(&draft));
                Ok(Reply::ItemSaved { item, revision: 8 })
            }
            Request::TrashItem { .. } => Ok(Reply::Ok),
            Request::Generate { options } => {
                let v = if options.passphrase {
                    vec!["word"; options.length.unwrap_or(5) as usize].join("-")
                } else {
                    "G".repeat(options.length.unwrap_or(20) as usize)
                };
                Ok(Reply::Generated {
                    value: SecretField::from_str_copy(&v),
                    clear_after_seconds: 0,
                })
            }
            Request::ImportPlan {
                format,
                path,
                vault,
            } => {
                assert!(matches!(
                    format,
                    ImportFormat::EdgeCsv | ImportFormat::KeePassXcCsv | ImportFormat::Auto
                ));
                assert!(path.starts_with('/'));
                assert_eq!(vault, "v1");
                Ok(Reply::ImportPlan(ImportPlanView {
                    plan_id: 42,
                    entries: (0..3)
                        .map(|i| ImportEntryView {
                            index: i,
                            title: format!("Site {i}"),
                            username: Some("u".into()),
                            url: Some(format!("https://s{i}.example")),
                            action: "create".into(),
                            warnings: if i == 2 {
                                vec!["weak password".into()]
                            } else {
                                vec![]
                            },
                            ..ImportEntryView::default()
                        })
                        .collect(),
                    not_imported: vec![ImportSkippedRowView {
                        row: 5,
                        reason: "in the recycle bin".into(),
                        had_otp: true,
                        had_notes: false,
                        had_fields: true,
                    }],
                    extra_columns: vec!["Icon".into()],
                    format: match format {
                        ImportFormat::Auto => ImportFormat::KeePassXcCsv,
                        f => f,
                    },
                    ..ImportPlanView::default()
                }))
            }
            Request::ImportApply { plan_id, skip } => {
                assert_eq!(plan_id, 42);
                Ok(Reply::ImportApplied {
                    created: 3 - skip.len() as u32,
                    updated: 0,
                    skipped: skip.len() as u32,
                })
            }
            Request::ListDevices => Ok(Reply::Devices(vec![DeviceView {
                id: "d1".into(),
                name: "desktop".into(),
                platform: "linux".into(),
                created_ms: 1_763_200_800_000,
                last_seen_ms: None,
                current: true,
                revoked_ms: None,
                hardware_key: None,
                key_fingerprint: None,
            }])),
            Request::RevokeDevice { .. } => Ok(Reply::Ok),
            Request::ListSecurityKeys => Ok(Reply::SecurityKeys(self.keys.lock().unwrap().clone())),
            Request::AddSecurityKey { label } => {
                self.key_ceremony(label).await?;
                Ok(Reply::SecurityKeys(self.keys.lock().unwrap().clone()))
            }
            Request::ForkFingerprint => Ok(Reply::ForkFingerprint {
                fingerprint: "AB12 CD34".into(),
                seq: 9,
            }),
            Request::SignupStart {
                software_key: false,
                setup_token,
                username,
                master_password,
                device_name,
            } => {
                if !device_name.is_empty() {
                    self.secrets_in
                        .lock()
                        .unwrap()
                        .push(format!("signup-device:{device_name}"));
                }
                self.secrets_in.lock().unwrap().push(format!(
                    "signup:{}:{username}:{}",
                    setup_token.expose_str().unwrap(),
                    master_password.expose_str().unwrap()
                ));
                Ok(Reply::Signup(SignupProgress {
                    step: SignupStep::AddSecurityKeys,
                    keys: vec![],
                    mp_strength: Some(4),
                }))
            }
            Request::SignupAddSecurityKey { label } => {
                self.key_ceremony(label).await?;
                let keys = self.keys.lock().unwrap().clone();
                Ok(Reply::Signup(SignupProgress {
                    step: if keys.len() >= 2 {
                        SignupStep::RecoveryKit
                    } else {
                        SignupStep::AddSecurityKeys
                    },
                    keys,
                    mp_strength: None,
                }))
            }
            Request::SignupRecoveryKit => Ok(Reply::RecoveryKit {
                kit: SecretField::from_str_copy(KIT),
                recovery_gen: Some(1),
                user_key_epoch: Some(1),
            }),
            Request::SignupConfirmRecoveryKit { check } => {
                if check.expose_str() == Some(KIT) {
                    Ok(Reply::Signup(SignupProgress {
                        step: SignupStep::ReadyToFinish,
                        keys: self.keys.lock().unwrap().clone(),
                        mp_strength: None,
                    }))
                } else {
                    Err(IpcError::new(ErrorCode::WrongCredentials, "kit mismatch"))
                }
            }
            Request::SignupFinish => Ok(Reply::Status(self.status(SessionState::Unlocked))),
            // D105 (h): an enrolment's status carries the first verified head.
            Request::EnrolFinish => Ok(Reply::Status(SessionStatus {
                first_head: Some(Box::new(pvault_native::ipc::AccountHeadView {
                    seq: 41,
                    created_at_ms: 1_763_200_800_000,
                    writer_device: "the\u{1b}[31m desktop".into(),
                    user_key_epoch: 3,
                })),
                ..self.status(SessionState::Unlocked)
            })),
            Request::SignupCancel | Request::EnrolCancel => Ok(Reply::Ok),
            Request::EnrolStart {
                software_key: false,
                username,
                master_password,
                device_name,
            } => {
                self.secrets_in.lock().unwrap().push(format!(
                    "enrol:{username}:{}:{device_name}",
                    master_password.expose_str().unwrap()
                ));
                Ok(Reply::Enrol(EnrolProgress {
                    needs_security_key: true,
                    fingerprint: None,
                    approval: None,
                }))
            }
            Request::KeyringClaim { dry_run } => Ok(Reply::KeyringClaim(KeyringClaimReport {
                dry_run,
                claimed: !dry_run,
                vault_id: "v2".into(),
                vault_name: if dry_run {
                    "Keyring".into()
                } else {
                    "Keyring \u{2013} desktop".into()
                },
                device_name: "desktop".into(),
                items: vec![
                    KeyringClaimItem {
                        id: "i5".into(),
                        label: "Chromium Safe Storage".into(),
                        created_ms: 1_763_200_800_000,
                        modified_ms: 1_763_200_800_000,
                        written_by: None,
                    },
                    KeyringClaimItem {
                        id: "i6".into(),
                        label: "Synthetic \x1b[2Jtoken".into(),
                        created_ms: 1_763_200_800_000,
                        modified_ms: 1_763_200_800_000,
                        written_by: Some("laptop".into()),
                    },
                ],
            })),
            Request::KeyringMove { item, to } => {
                self.secrets_in
                    .lock()
                    .unwrap()
                    .push(format!("move:{item}:{to}"));
                Ok(Reply::KeyringMoved {
                    item: "i9".into(),
                    vault: "v3".into(),
                    vault_name: "Keyring".into(),
                    source_kept: false,
                })
            }
            Request::KeyringImport { dry_run } => Ok(Reply::KeyringImport(KeyringImportReport {
                dry_run,
                collections: vec![
                    KeyringImportCollection {
                        label: "Login".into(),
                        path: "/org/freedesktop/secrets/collection/login".into(),
                        was_locked: true,
                        items: 2,
                        item_labels: vec!["Synthetic mail".into(), "Synthetic \x1b[2Jwifi".into()],
                        skipped: None,
                    },
                    KeyringImportCollection {
                        label: "session".into(),
                        path: "/org/freedesktop/secrets/collection/session".into(),
                        was_locked: false,
                        items: 0,
                        item_labels: vec![],
                        skipped: Some("temporary collection".into()),
                    },
                ],
                created: if dry_run { 0 } else { 1 },
                updated: 0,
                unchanged: if dry_run { 0 } else { 1 },
                duplicates: 0,
                failed: 0,
                conflicts: if dry_run { 0 } else { 1 },
                conflict_labels: if dry_run {
                    vec![]
                } else {
                    vec!["Synthetic \u{202e}conflict".into()]
                },
            })),
            Request::RenameDevice { device_id, name } => {
                assert_eq!(device_id, "d1");
                Ok(Reply::Devices(vec![DeviceView {
                    id: "d1".into(),
                    name,
                    platform: "linux".into(),
                    created_ms: 1_763_200_800_000,
                    last_seen_ms: None,
                    current: true,
                    revoked_ms: None,
                    hardware_key: None,
                    key_fingerprint: None,
                }]))
            }
            Request::RenameSecurityKey { key_id, label } => {
                let mut keys = self.keys.lock().unwrap();
                let k = keys
                    .iter_mut()
                    .find(|k| k.id == key_id)
                    .ok_or_else(|| IpcError::new(ErrorCode::NotFound, "no key"))?;
                k.label = label;
                Ok(Reply::SecurityKeys(keys.clone()))
            }
            Request::SignOutThisDevice => Ok(Reply::Status(SessionStatus {
                state: SessionState::NoAccount,
                ..Default::default()
            })),
            Request::RecoveryStatus => Ok(Reply::Recovery(RecoveryView {
                account_pending: Some(pending_recovery()),
                own: None,
            })),
            Request::RecoveryBegin {
                software_key: false,
                username,
                kit,
                recovery_gen,
                device_name,
            } => {
                self.secrets_in.lock().unwrap().push(format!(
                    "recover:{username}:{}:{recovery_gen}:{device_name}",
                    kit.expose_str().unwrap()
                ));
                Ok(Reply::Recovery(RecoveryView {
                    account_pending: None,
                    own: Some(pending_recovery()),
                }))
            }
            Request::RecoveryClaim { kit } => {
                if kit.expose_str() != Some(KIT) {
                    return Err(IpcError::new(ErrorCode::WrongCredentials, "kit"));
                }
                Ok(Reply::RecoveryClaimed(RecoveryHeadView {
                    seq: 41,
                    created_at_ms: 1_763_200_800_000,
                    writer_device: "\u{202e}dev-x".into(),
                    user_key_epoch: 2,
                    claim_until_ms: Some(1_763_300_000_000),
                }))
            }
            Request::RecoverySetPassword {
                new_master_password,
            } => {
                self.secrets_in.lock().unwrap().push(format!(
                    "newmp:{}",
                    new_master_password.expose_str().unwrap()
                ));
                Ok(Reply::RecoveryKit {
                    kit: SecretField::from_str_copy(NEW_KIT),
                    recovery_gen: Some(3),
                    user_key_epoch: Some(2),
                })
            }
            Request::RecoveryConfirmKit { check } => {
                if check.expose_str() == Some(NEW_KIT) {
                    Ok(Reply::Status(self.status(SessionState::Unlocked)))
                } else {
                    Err(IpcError::new(ErrorCode::WrongCredentials, "kit mismatch"))
                }
            }
            Request::RecoveryAbandon | Request::CancelAccountRecovery => Ok(Reply::Ok),
            Request::GetSettings => Ok(Reply::Settings(Settings {
                lock: Some(*self.policy.lock().unwrap()),
                ..Settings::default()
            })),
            Request::SetSettings {
                settings,
                quick_unlock_pin: None,
            } => {
                let new = settings.lock.unwrap();
                let old = *self.policy.lock().unwrap();
                if new.idle_minutes > old.idle_minutes || (old.on_suspend && !new.on_suspend) {
                    self.confirm_mp("change the lock settings (they get weaker)")
                        .await?;
                }
                *self.policy.lock().unwrap() = new;
                Ok(Reply::Settings(Settings {
                    lock: Some(new),
                    ..Settings::default()
                }))
            }
            Request::EnableQuickUnlock { pin } => {
                self.confirm_mp("turn on quick unlock").await?;
                self.secrets_in
                    .lock()
                    .unwrap()
                    .push(format!("qpin:{}", pin.expose_str().unwrap()));
                Ok(Reply::Ok)
            }
            Request::DisableQuickUnlock => {
                self.confirm_mp("turn off quick unlock").await?;
                Ok(Reply::Ok)
            }
            Request::PasteList => Ok(Reply::Pastes(PasteListView {
                state: PasteServiceState::Ready,
                live: true,
                entries: vec![
                    PasteSummary {
                        id: "aaaa1111plain".into(),
                        state: PasteEntryState::Opened,
                        kind: Some(PasteKind::Text),
                        secret: Some(false),
                        preview: Some("hello".into()),
                        sender_name: Some("phone".into()),
                        ..PasteSummary::default()
                    },
                    PasteSummary {
                        id: "bbbb2222secret".into(),
                        state: PasteEntryState::Opened,
                        kind: Some(PasteKind::Text),
                        secret: Some(true),
                        ..PasteSummary::default()
                    },
                ],
                ..PasteListView::default()
            })),
            Request::PasteGet { paste_id, reveal } => {
                if paste_id.starts_with("bbbb") && !reveal {
                    return Err(IpcError::new(ErrorCode::BadRequest, "Secret: reveal it"));
                }
                Ok(Reply::PasteText {
                    secret: paste_id.starts_with("bbbb"),
                    paste_id,
                    text: SecretField::from_str_copy(&format!("{PW}-paste")),
                })
            }
            Request::PasteSend { draft } => {
                let what = match &draft.content {
                    PasteSendContent::Text(t) => format!("text:{}", t.len()),
                    PasteSendContent::File { path } => format!("file:{path}"),
                    PasteSendContent::FromClipboard => "clipboard".into(),
                    PasteSendContent::Unknown => "?".into(),
                };
                self.log.lock().unwrap().push(format!(
                    "send:{what} secret={} once={} life={:?} toast={}",
                    draft.secret, draft.once, draft.lifetime, draft.toast
                ));
                Ok(Reply::PasteSent(PasteSentView {
                    paste: PasteSummary {
                        id: "cccc3333new".into(),
                        ..PasteSummary::default()
                    },
                    auto_secret: false,
                }))
            }
            Request::UpgradeDeviceKey => {
                // Owner-only, as in the daemon: this connection must have just confirmed with the
                // master password (the vault itself is already unlocked by someone else).
                let log = self.log.lock().unwrap();
                if log.iter().rev().nth(1).map(String::as_str) != Some("unlock_with_password") {
                    return Err(IpcError::new(
                        ErrorCode::Unauthorized,
                        "only the connection that unlocked the vault may do this",
                    ));
                }
                Ok(Reply::DeviceKeyUpgraded {
                    fingerprint: "SHA256:synthetic".into(),
                    quick_unlock_allowed: true,
                })
            }
            _ => Err(IpcError::new(ErrorCode::NotImplemented, "fake")),
        }
    }
}

fn action(id: &str, kind: &str, summary: &str) -> ActionView {
    ActionView {
        id: id.into(),
        kind: kind.into(),
        state: "pending".into(),
        started_ms: 1_763_200_800_000,
        not_before_ms: 1_763_287_200_000,
        claim_until_ms: None,
        started_by_name: "phone".into(),
        started_by_platform: "android".into(),
        started_here: false,
        summary: summary.into(),
        can_cancel: true,
        can_finish: false,
        end_reason: None,
        note: None,
    }
}

fn approval() -> ApprovalView {
    ApprovalView {
        id: "ap1".into(),
        kind: "enrol".into(),
        device_name: "new-laptop".into(),
        platform: "linux".into(),
        fingerprint: "1a2b 3c4d 5e6f 7a8b".into(),
        peer: "laptop.tailnet.example (100.64.0.10)".into(),
        created_ms: 1_763_200_800_000,
        expires_ms: 1_763_201_400_000,
        state: "waiting".into(),
        viewer_peer: String::new(),
        peer_warning: None,
    }
}

fn pending_recovery() -> PendingRecoveryView {
    PendingRecoveryView {
        recovery_id: "r1".into(),
        state: "pending".into(),
        node: Some("node\x1b[2J-1".into()),
        device_name: Some("new-laptop".into()),
        not_before_ms: 1_763_200_800_000,
        claim_until_ms: 1_763_300_000_000,
    }
}

// --- harness --------------------------------------------------------------------------------------

struct Rig {
    _dir: tempfile::TempDir,
    socket: PathBuf,
    fake: Arc<Fake>,
}

fn rig_with(f: impl FnOnce(&mut Fake)) -> Rig {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("daemon.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let (events, _) = broadcast::channel(64);
    let mut fake = Fake::new(events.clone());
    f(&mut fake);
    let fake = Arc::new(fake);
    let h = fake.clone();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = listener.accept().await else {
                break;
            };
            let h = h.clone();
            let ev = events.subscribe();
            tokio::spawn(serve_connection(s, h, ev, ConnConfig::for_current_user()));
        }
    });
    Rig {
        _dir: dir,
        socket,
        fake,
    }
}

fn rig() -> Rig {
    rig_with(|_| {})
}

struct Run {
    result: Result<(), CliError>,
    out: Out,
    ui: Arc<ScriptUi>,
    clip: Arc<MemClipboard>,
    sched: Arc<Schedules>,
}

impl Run {
    fn code(&self) -> u8 {
        self.result.as_ref().err().map_or(0, CliError::exit_code)
    }
}

async fn pvault(rig: &Rig, ui: ScriptUi, args: &[&str]) -> Run {
    let mut argv = vec!["pvault", "--socket", rig.socket.to_str().unwrap()];
    argv.extend_from_slice(args);
    let cli = Cli::try_parse_from(argv).unwrap();
    let ui = Arc::new(ui);
    let out = Out::default();
    let clip = Arc::new(MemClipboard::default());
    let sched = Arc::new(Schedules::default());
    let deps = Deps {
        ui: ui.clone(),
        clipboard: clip.clone(),
        scheduler: sched.clone(),
        out: Box::new(out.clone()),
    };
    let result = run(cli, deps).await;
    Run {
        result,
        out,
        ui,
        clip,
        sched,
    }
}

fn no_pw_anywhere(r: &Run) {
    assert!(!r.out.text().contains(PW), "secret on stdout");
    assert!(!r.ui.notices().contains(PW), "secret in a notice");
    if let Err(e) = &r.result {
        assert!(!e.to_string().contains(PW), "secret in an error");
    }
}

// --- tests ----------------------------------------------------------------------------------------

#[tokio::test]
async fn no_daemon_says_how_to_start_it() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("missing.sock");
    let cli =
        Cli::try_parse_from(["pvault", "--socket", sock.to_str().unwrap(), "status"]).unwrap();
    let deps = Deps {
        ui: Arc::new(ScriptUi::default()),
        clipboard: Arc::new(MemClipboard::default()),
        scheduler: Arc::new(Schedules::default()),
        out: Box::new(Out::default()),
    };
    let e = run(cli, deps).await.unwrap_err();
    assert_eq!(e.exit_code(), code::NO_DAEMON);
    assert!(
        e.to_string()
            .contains("systemctl --user start pvault-daemon")
    );
}

#[tokio::test]
async fn session_commands() {
    let r = rig();
    let s = pvault(&r, ScriptUi::default(), &["status"]).await;
    assert_eq!(s.code(), 0);
    assert!(s.out.text().contains("State:  locked"), "{}", s.out.text());
    assert!(s.out.text().contains("14d 0h"));

    let s = pvault(&r, ScriptUi::default(), &["--json", "status"]).await;
    let v: serde_json::Value = serde_json::from_str(&s.out.text()).unwrap();
    assert_eq!(v["state"], "Locked");

    let s = pvault(&r, ScriptUi::default().secrets(&[PW]), &["unlock"]).await;
    assert_eq!(s.code(), 0);
    assert!(s.out.text().contains("unlocked"));
    no_pw_anywhere(&s);

    let s = pvault(&r, ScriptUi::default().secrets(&["nope"]), &["unlock"]).await;
    assert_eq!(s.code(), code::WRONG_CREDENTIALS);

    let s = pvault(
        &r,
        ScriptUi::default().stdin(&format!("{PW}\n")),
        &["unlock", "--password-stdin"],
    )
    .await;
    assert_eq!(s.code(), 0);
    assert!(
        s.ui.prompts.lock().unwrap().is_empty(),
        "stdin needs no prompt"
    );

    let s = pvault(
        &r,
        ScriptUi::default().secrets(&["2468"]),
        &["unlock", "--quick"],
    )
    .await;
    assert_eq!(s.code(), 0);
    assert_eq!(s.ui.prompts.lock().unwrap()[0], "PIN: ");

    // No terminal and no stdin flag → cancelled, never a hang.
    let s = pvault(&r, ScriptUi::default(), &["unlock"]).await;
    assert_eq!(s.code(), code::CANCELLED);

    for (cmd, msg) in [("lock", "Locked."), ("sync", "Synced.")] {
        let s = pvault(&r, ScriptUi::default(), &[cmd]).await;
        assert_eq!(s.code(), 0);
        assert_eq!(s.out.text(), format!("{msg}\n"));
    }
    let secrets = r.fake.secrets_in.lock().unwrap().clone();
    assert_eq!(
        secrets,
        vec![
            format!("mp:{PW}"),
            "mp:nope".into(),
            format!("mp:{PW}"),
            "pin:2468".into()
        ]
    );
}

#[tokio::test]
async fn listing_and_showing_never_reveal() {
    let r = rig();
    let s = pvault(&r, ScriptUi::default(), &["ls"]).await;
    assert_eq!(s.code(), 0);
    let t = s.out.text();
    assert!(t.starts_with("TITLE"), "{t}");
    assert!(t.contains("Mail backup") && t.contains("i4"));

    let s = pvault(&r, ScriptUi::default(), &["--json", "ls", "mail"]).await;
    let v: Vec<serde_json::Value> = serde_json::from_str(&s.out.text()).unwrap();
    assert_eq!(v.len(), 2);

    let s = pvault(&r, ScriptUi::default(), &["ls", "--vault", "nope"]).await;
    assert_eq!(s.code(), code::NOT_FOUND);

    let s = pvault(&r, ScriptUi::default(), &["show", "forge"]).await;
    assert_eq!(s.code(), 0);
    let t = s.out.text();
    assert!(
        t.contains("Username: alice") && t.contains("Password: ••••"),
        "{t}"
    );
    no_pw_anywhere(&s);

    let s = pvault(&r, ScriptUi::default(), &["--json", "show", "i1"]).await;
    let v: serde_json::Value = serde_json::from_str(&s.out.text()).unwrap();
    assert_eq!(v["fields"][1]["concealed"], true);
    assert!(v["fields"][1]["value"].is_null());

    // "mail" is a substring of two titles but the exact title of one.
    let s = pvault(&r, ScriptUi::default(), &["show", "Mail"]).await;
    assert!(s.out.text().contains("alice@example"));
    // "mai" matches two items and the exact title of none.
    let s = pvault(&r, ScriptUi::default(), &["show", "mai"]).await;
    assert_eq!(s.code(), code::NOT_FOUND);
    let e = s.result.unwrap_err().to_string();
    assert!(e.contains("i2") && e.contains("i3"), "{e}");
    assert!(
        r.fake
            .log()
            .iter()
            .all(|n| n != "reveal_field" && n != "copy_field")
    );
}

#[tokio::test]
async fn get_prints_only_off_terminal_or_with_reveal() {
    let r = rig();
    // Piped stdout: printed.
    let s = pvault(&r, ScriptUi::default(), &["get", "forge"]).await;
    assert_eq!(s.code(), 0);
    assert_eq!(s.out.text(), format!("{PW}-fp\n"));
    let s = pvault(
        &r,
        ScriptUi::default(),
        &["get", "forge", "recovery codes", "-n"],
    )
    .await;
    assert_eq!(s.out.text(), format!("{PW}-fh"));
    let s = pvault(
        &r,
        ScriptUi::default(),
        &["--json", "get", "forge", "username"],
    )
    .await;
    let v: serde_json::Value = serde_json::from_str(&s.out.text()).unwrap();
    assert_eq!(v["field"], "fu");
    assert_eq!(v["value"], format!("{PW}-fu"));

    // A terminal: copied instead, nothing printed.
    let s = pvault(&r, ScriptUi::default().tty(), &["get", "forge"]).await;
    assert_eq!(s.code(), 0);
    assert_eq!(s.out.text(), "");
    assert_eq!(
        s.clip.0.lock().unwrap().as_deref(),
        Some(format!("{PW}-fp").as_bytes())
    );
    no_pw_anywhere(&s);
    // --reveal prints to the terminal.
    let s = pvault(&r, ScriptUi::default().tty(), &["get", "forge", "--reveal"]).await;
    assert_eq!(s.out.text(), format!("{PW}-fp\n"));

    let s = pvault(&r, ScriptUi::default(), &["get", "forge", "nonesuch"]).await;
    assert_eq!(s.code(), code::NOT_FOUND);
    // A note's default field is its body.
    let s = pvault(&r, ScriptUi::default(), &["get", "note"]).await;
    assert_eq!(s.out.text(), format!("{PW}-fb\n"));
}

#[tokio::test]
async fn copy_schedules_a_clear_that_only_clears_our_value() {
    let r = rig();
    let s = pvault(&r, ScriptUi::default(), &["copy", "forge"]).await;
    assert_eq!(s.code(), 0);
    no_pw_anywhere(&s);
    assert!(s.ui.notices().contains("cleared in 30 s"));
    let (fp, after) = s.sched.0.lock().unwrap()[0].clone();
    assert_eq!(after, Duration::from_secs(30));
    assert_eq!(
        clear_if_unchanged(&*s.clip, &fp).unwrap(),
        ClearOutcome::Cleared
    );

    let s = pvault(&r, ScriptUi::default(), &["copy", "forge", "username"]).await;
    let (fp, _) = s.sched.0.lock().unwrap()[0].clone();
    s.clip.copy(b"something the user copied later").unwrap();
    assert_eq!(
        clear_if_unchanged(&*s.clip, &fp).unwrap(),
        ClearOutcome::Changed
    );
    assert!(s.clip.0.lock().unwrap().is_some());

    let s = pvault(&r, ScriptUi::default(), &["--json", "copy", "forge"]).await;
    let v: serde_json::Value = serde_json::from_str(&s.out.text()).unwrap();
    assert_eq!(v["copied"], true);
    assert!(!s.out.text().contains(PW));
}

#[tokio::test]
async fn otp_and_generate() {
    let r = rig();
    let s = pvault(&r, ScriptUi::default(), &["otp", "forge"]).await;
    assert_eq!(s.out.text(), format!("{OTP_CODE}\n"));
    let s = pvault(&r, ScriptUi::default(), &["otp", "forge", "--copy"]).await;
    assert_eq!(s.out.text(), "");
    assert_eq!(
        s.clip.0.lock().unwrap().as_deref(),
        Some(OTP_CODE.as_bytes())
    );
    assert_eq!(s.sched.0.lock().unwrap().len(), 1);

    let s = pvault(&r, ScriptUi::default(), &["generate", "--words", "4"]).await;
    assert_eq!(s.out.text(), "word-word-word-word\n");
    let s = pvault(
        &r,
        ScriptUi::default(),
        &["generate", "--length", "8", "--copy"],
    )
    .await;
    assert_eq!(s.out.text(), "");
    assert_eq!(s.clip.0.lock().unwrap().as_deref(), Some(&b"GGGGGGGG"[..]));
}

#[tokio::test]
async fn add_edit_rm() {
    let r = rig();
    // Password typed twice (a mismatch first), never on argv.
    let ui = ScriptUi::default().secrets(&["a", "b", PW, PW]);
    let s = pvault(
        &r,
        ui,
        &[
            "add",
            "login",
            "Forge 2",
            "-u",
            "alice",
            "--url",
            "https://f.example",
        ],
    )
    .await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    assert!(s.ui.notices().contains("don't match"));
    assert_eq!(s.out.text(), "Saved new1.\n");

    let s = pvault(
        &r,
        ScriptUi::default().stdin("line 1\nline 2\n"),
        &["add", "note", "Diary"],
    )
    .await;
    assert_eq!(s.code(), 0);

    let s = pvault(
        &r,
        ScriptUi::default(),
        &["add", "login", "G", "--generate"],
    )
    .await;
    assert_eq!(s.code(), 0);

    // Edit the username only: concealed fields are kept, not resent.
    let s = pvault(
        &r,
        ScriptUi::default(),
        &["edit", "forge", "-u", "alice2", "--title", "Forge!"],
    )
    .await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    // New password from stdin.
    let s = pvault(
        &r,
        ScriptUi::default().stdin("synthetic-new\n"),
        &["edit", "i1", "--password-stdin", "--clear-urls"],
    )
    .await;
    assert_eq!(s.code(), 0);

    let d = r.fake.drafts.lock().unwrap().clone();
    let f = |label: &str, kind: &str, keep: bool, v: &str| {
        (label.to_owned(), kind.to_owned(), keep, v.to_owned())
    };
    assert_eq!(d[0].kind, "login");
    assert_eq!(
        d[0].fields,
        vec![
            f("Username", "username", false, "alice"),
            f("Password", "password", false, PW)
        ]
    );
    assert_eq!(d[0].urls, vec!["https://f.example".to_owned()]);
    assert_eq!(d[1].kind, "secure_note");
    assert_eq!(
        d[1].fields,
        vec![f("Note", "body", false, "line 1\nline 2")]
    );
    assert_eq!(
        d[2].fields[0],
        f("Password", "password", false, &"G".repeat(20))
    );
    assert_eq!(d[3].title, "Forge!");
    assert!(d[3].keep_notes);
    assert_eq!(
        d[3].fields,
        vec![
            f("Username", "username", false, "alice2"),
            f("Password", "password", true, ""),
            f("Recovery codes", "hidden", true, ""),
        ]
    );
    assert_eq!(d[3].urls, vec!["https://forge.example".to_owned()]);
    assert_eq!(
        d[4].fields[1],
        f("Password", "password", false, "synthetic-new")
    );
    assert_eq!(d[4].fields[2], f("Recovery codes", "hidden", true, ""));
    assert!(d[4].urls.is_empty());

    // rm: declined → cancelled; no terminal → asks for --yes; --yes → trashed.
    let s = pvault(&r, ScriptUi::default().confirms(&[false]), &["rm", "forge"]).await;
    assert_eq!(s.code(), code::CANCELLED);
    let s = pvault(&r, ScriptUi::default(), &["rm", "forge"]).await;
    assert_eq!(s.code(), code::USAGE);
    let s = pvault(&r, ScriptUi::default(), &["rm", "forge", "--yes"]).await;
    assert_eq!(s.code(), 0);
    assert_eq!(
        r.fake.log().iter().filter(|n| *n == "trash_item").count(),
        1
    );
}

#[tokio::test]
async fn import_previews_then_applies() {
    let r = rig();
    let dir = tempfile::tempdir().unwrap();
    let csv = dir.path().join("export.csv.fixture");
    std::fs::write(&csv, "name,url,username,password\n").unwrap();
    let path = csv.to_str().unwrap();

    let s = pvault(
        &r,
        ScriptUi::default(),
        &["import", "edge", path, "--dry-run"],
    )
    .await;
    assert_eq!(s.code(), 0);
    assert!(s.out.text().contains("Site 2") && s.out.text().contains("weak password"));
    assert!(!r.fake.log().contains(&"import_apply".to_owned()));
    let out = s.out.text();
    assert!(
        out.starts_with("Import from Microsoft Edge into vault"),
        "{out}"
    );
    assert!(
        out.contains(
            "not imported: row 5: in the recycle bin (its one-time code isn't imported either) \
             (its custom fields aren't imported either)\n"
        ),
        "{out}"
    );
    assert!(out.contains("ignored columns: Icon\n"), "{out}");

    // The other formats; `auto` shows what the daemon found.
    for f in ["keepassxc", "auto"] {
        let s = pvault(&r, ScriptUi::default(), &["import", f, path, "--dry-run"]).await;
        assert_eq!(s.code(), 0);
        assert!(
            s.out.text().starts_with("Import from KeePassXC into"),
            "{f}"
        );
    }

    let s = pvault(
        &r,
        ScriptUi::default().confirms(&[false]),
        &["import", "edge", path],
    )
    .await;
    assert_eq!(s.code(), code::CANCELLED);

    let s = pvault(
        &r,
        ScriptUi::default().confirms(&[true]),
        &["import", "edge", path, "--skip", "1"],
    )
    .await;
    assert_eq!(s.code(), 0);
    assert!(s.out.text().contains("skip (--skip)"));
    assert!(s.out.text().contains("2 created, 0 updated, 1 skipped"));
    assert!(s.ui.notices().contains("delete the export file"));

    let s = pvault(&r, ScriptUi::default(), &["--json", "import", "edge", path]).await;
    assert_eq!(s.code(), code::USAGE, "--json needs --yes");
    let s = pvault(
        &r,
        ScriptUi::default(),
        &["import", "edge", "/nonexistent/x.csv"],
    )
    .await;
    assert_eq!(s.code(), code::USAGE);
}

#[tokio::test]
async fn keyring_import_reports_labels_and_counts() {
    let r = rig();
    let s = pvault(&r, ScriptUi::default(), &["keyring", "import", "--dry-run"]).await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    let out = s.out.text();
    assert!(out.starts_with("Dry run: nothing was written.\n"), "{out}");
    assert!(out.contains("Login") && out.contains("was locked"));
    assert!(out.contains("skipped: temporary collection"));
    assert!(out.contains("  Synthetic mail\n"));
    assert!(!out.contains('\x1b'), "control characters are cleaned");
    assert!(out.contains("2 items would be imported"));
    assert!(s.ui.notices().is_empty());

    let s = pvault(&r, ScriptUi::default(), &["keyring", "import"]).await;
    assert_eq!(
        s.code(),
        code::CONFLICT,
        "conflicts are not success: {:?}",
        s.result
    );
    assert!(matches!(
        s.result,
        Err(pvault_cli::CliError::ImportIncomplete {
            conflicts: 1,
            failed: 0
        })
    ));
    assert!(
        s.out.text().contains("WARNING: 1 conflicts."),
        "{}",
        s.out.text()
    );
    assert!(s.ui.notices().contains("gnome-keyring's own prompt"));
    assert!(
        s.out
            .text()
            .contains("1 created, 0 updated, 1 unchanged, 0 duplicates, 1 conflicts, 0 failed")
    );
    assert!(
        s.out.text().contains("  Synthetic conflict\n"),
        "conflict labels are listed, bidi cleaned"
    );

    let s = pvault(
        &r,
        ScriptUi::default(),
        &["--json", "keyring", "import", "--dry-run"],
    )
    .await;
    assert_eq!(s.code(), 0);
    let v: serde_json::Value = serde_json::from_str(&s.out.text()).unwrap();
    assert_eq!(v["dry_run"], true);
    assert_eq!(v["collections"][0]["items"], 2);
    assert_eq!(v["collections"][1]["skipped"], "temporary collection");

    let log = r.fake.log();
    assert_eq!(
        log.iter().filter(|n| *n == "keyring_import").count(),
        3,
        "{log:?}"
    );
}

/// D73: the claim lists the vault's items by label (and says it can't tell which device imported
/// them), asks, confirms with the master password (or the PIN), then claims; moves resolve the
/// item, refuse a non-keyring item, and send the target.
#[tokio::test]
async fn keyring_claim_and_move() {
    let r = rig();
    let s = pvault(&r, ScriptUi::default(), &["keyring", "claim", "--dry-run"]).await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    let out = s.out.text();
    assert!(
        out.contains("Chromium Safe Storage") && out.contains("laptop"),
        "{out}"
    );
    assert!(out.contains("can't tell which device imported"), "{out}");
    assert!(!out.contains('\x1b'), "control characters are cleaned");

    // Declined: nothing claimed, no password asked.
    let s = pvault(
        &r,
        ScriptUi::default().confirms(&[false]),
        &["keyring", "claim"],
    )
    .await;
    assert_eq!(s.code(), code::CANCELLED);
    let s = pvault(
        &r,
        ScriptUi::default().confirms(&[true]).secrets(&[PW]),
        &["keyring", "claim"],
    )
    .await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    assert!(s.out.text().contains("Claimed: the vault is now"));
    let s = pvault(
        &r,
        ScriptUi::default().secrets(&["1234"]),
        &["keyring", "claim", "--pin", "--yes"],
    )
    .await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    let log = r.fake.log();
    assert_eq!(
        log.iter().filter(|n| *n == "keyring_claim").count(),
        6,
        "dry run, declined listing, two listings + claims: {log:?}"
    );

    let s = pvault(
        &r,
        ScriptUi::default().secrets(&[PW]),
        &["keyring", "share", "Chromium Safe Storage"],
    )
    .await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    assert!(
        s.out
            .text()
            .contains("Moved \"Chromium Safe Storage\" to \"Keyring\"")
    );
    let s = pvault(
        &r,
        ScriptUi::default().secrets(&["1234"]),
        &["keyring", "move", "i5", "--to", "laptop", "--pin"],
    )
    .await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    let s = pvault(
        &r,
        ScriptUi::default().secrets(&[PW]),
        &["keyring", "unshare", "Forge"],
    )
    .await;
    assert_eq!(s.code(), code::USAGE, "not a keyring item");
    let seen = r.fake.secrets_in.lock().unwrap().clone();
    assert!(seen.contains(&"move:i5:shared".to_owned()), "{seen:?}");
    assert!(seen.contains(&"move:i5:laptop".to_owned()), "{seen:?}");
    assert!(!seen.iter().any(|x| x.ends_with(":own")), "{seen:?}");
}

#[tokio::test]
async fn devices_keys_fingerprint_with_prompts() {
    let r = rig();
    let s = pvault(&r, ScriptUi::default(), &["devices"]).await;
    assert!(s.out.text().contains("desktop (this device)"));
    let s = pvault(
        &r,
        ScriptUi::default().confirms(&[true]),
        &["devices", "revoke", "d1"],
    )
    .await;
    assert_eq!(s.code(), 0);

    // keys add: PIN without echo, touch notice, fingerprint confirmed.
    let ui = ScriptUi::default().secrets(&["2468"]).confirms(&[true]);
    let s = pvault(&r, ui, &["keys", "add", "Backup"]).await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    assert!(s.ui.notices().contains("Touch your security key (add key)"));
    assert!(s.ui.notices().contains("Fingerprint: FP-0"));
    assert!(s.ui.prompts.lock().unwrap()[0].contains("8 attempts left"));
    assert!(s.out.text().contains("FP-0"));

    // A refused fingerprint aborts.
    let ui = ScriptUi::default().secrets(&["2468"]).confirms(&[false]);
    let s = pvault(&r, ui, &["keys", "add", "Evil"]).await;
    assert_eq!(s.code(), code::CANCELLED);

    let s = pvault(&r, ScriptUi::default(), &["fingerprint"]).await;
    assert!(s.out.text().starts_with("AB12 CD34\n"));
}

#[tokio::test]
async fn approval_prompts_are_never_answered_by_the_cli() {
    let r = rig_with(|f| f.foreign_prompt = true);
    let s = pvault(
        &r,
        ScriptUi::default().confirms(&[true, true]),
        &["get", "forge"],
    )
    .await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    assert!(!r.fake.log().contains(&"answer_prompt".to_owned()));
    assert!(s.ui.prompts.lock().unwrap().is_empty());
}

#[tokio::test]
async fn locked_vault_exit_code() {
    let r = rig_with(|f| f.locked = true);
    let s = pvault(&r, ScriptUi::default(), &["ls"]).await;
    assert_eq!(s.code(), code::LOCKED);
    assert!(s.result.unwrap_err().to_string().contains("pvault unlock"));
}

#[tokio::test]
async fn signup_guided_flow() {
    let r = rig();
    let dir = tempfile::tempdir().unwrap();
    let kit_file = dir.path().join("kit.txt");
    let ui = ScriptUi::default()
        // setup token, MP twice, PIN key 1, PIN key 2, wrong kit, right kit
        .secrets(&["SYNTH-TOKEN", PW, PW, "1111", "2222", "wrong", KIT])
        // label 1 (default), label 2, "press Enter"
        .lines(&["", "Backup", ""])
        // fingerprint 1, fingerprint 2, "another key?" no
        .confirms(&[true, true, false]);
    let s = pvault(
        &r,
        ui,
        &["signup", "alice", "--kit-file", kit_file.to_str().unwrap()],
    )
    .await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    assert_eq!(
        r.fake.secrets_in.lock().unwrap().clone(),
        vec![
            format!("signup:SYNTH-TOKEN:alice:{PW}"),
            "pin:1111".into(),
            "pin:2222".into()
        ]
    );
    let keys = r.fake.keys.lock().unwrap().clone();
    assert_eq!(keys[0].label, "YubiKey 1");
    assert_eq!(keys[1].label, "Backup");
    // The kit went to the terminal only (and the 0600 file), never stdout; then the screen cleared.
    assert_eq!(s.ui.shown.lock().unwrap().clone(), vec![KIT.to_owned()]);
    assert!(!s.out.text().contains(KIT));
    assert_eq!(*s.ui.cleared.lock().unwrap(), 1);
    assert_eq!(
        std::fs::read_to_string(&kit_file).unwrap(),
        format!("{KIT}\n")
    );
    assert!(s.ui.notices().contains("doesn't match the kit"));
    assert!(s.out.text().contains("unlocked"));
    no_pw_anywhere(&s);
    let log = r.fake.log();
    assert!(log.contains(&"signup_finish".to_owned()));
    assert!(!log.contains(&"signup_cancel".to_owned()));
}

#[tokio::test]
async fn signup_cancels_on_failure() {
    let r = rig();
    // The first key's PIN prompt gets no answer (the script runs dry) → cancelled → SignupCancel.
    let ui = ScriptUi::default()
        .secrets(&["SYNTH-TOKEN", PW, PW])
        .lines(&[""]);
    // D100 Q4: `--device-name` reaches the daemon's SignupStart.
    let s = pvault(&r, ui, &["signup", "alice", "--device-name", "work laptop"]).await;
    assert_eq!(s.code(), code::CANCELLED);
    assert!(
        r.fake
            .secrets_in
            .lock()
            .unwrap()
            .contains(&"signup-device:work laptop".to_owned())
    );
    let log = r.fake.log();
    assert!(
        log.contains(&"answer_prompt".to_owned()),
        "Cancel was sent: {log:?}"
    );
    assert_eq!(log.last().unwrap(), "signup_cancel");
}

#[tokio::test]
async fn enrol_guided_flow() {
    let r = rig();
    let ui = ScriptUi::default().secrets(&[PW]);
    let s = pvault(&r, ui, &["enrol", "alice", "--device-name", "desktop-cli"]).await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    assert_eq!(
        r.fake.secrets_in.lock().unwrap()[0],
        format!("enrol:alice:{PW}:desktop-cli")
    );
    assert!(s.ui.notices().contains("enrolled as \"desktop-cli\""));
    // D105 (h), crypto §5.3: the served head a fresh device accepted, cleaned for the terminal.
    let n = s.ui.notices();
    assert!(n.contains("newest change is #41 from 2025-11-15"), "{n}");
    assert!(
        n.contains("(key epoch 3)") && n.contains("pvault signout"),
        "{n}"
    );
    assert!(!n.contains('\u{1b}'), "{n}");
    let s = pvault(&r, ScriptUi::default(), &["--json", "enrol"]).await;
    assert_eq!(s.code(), code::USAGE);
}

#[tokio::test]
async fn rename_device_and_key() {
    let r = rig();
    let s = pvault(
        &r,
        ScriptUi::default(),
        &["devices", "rename", "d1", "Desk \u{1b}[2J"],
    )
    .await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    assert!(s.out.text().contains("Desk"), "{}", s.out.text());
    assert!(
        !s.out.text().contains('\u{1b}'),
        "control characters cleaned"
    );
    let ui = ScriptUi::default().secrets(&["2468"]).confirms(&[true]);
    assert_eq!(pvault(&r, ui, &["keys", "add", "Main"]).await.code(), 0);
    let s = pvault(&r, ScriptUi::default(), &["keys", "rename", "k0", "Spare"]).await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    assert!(s.out.text().contains("Spare"));
    let s = pvault(&r, ScriptUi::default(), &["keys", "rename", "k9", "X"]).await;
    assert_eq!(s.code(), code::NOT_FOUND);
}

#[tokio::test]
async fn signout_asks_first() {
    let r = rig();
    let s = pvault(&r, ScriptUi::default().confirms(&[false]), &["signout"]).await;
    assert_eq!(s.code(), code::CANCELLED);
    assert!(!r.fake.log().contains(&"sign_out_this_device".to_owned()));
    // D105 (g): the confirmation says the rollback memory goes too.
    let prompts = s.ui.prompts.lock().unwrap().clone();
    assert!(
        prompts[0].contains("rollback memory") && prompts[0].contains("starts as a new device"),
        "{prompts:?}"
    );
    // No terminal and no --yes: refused, nothing sent.
    let s = pvault(&r, ScriptUi::default(), &["signout"]).await;
    assert_eq!(s.code(), code::USAGE);
    let s = pvault(&r, ScriptUi::default().confirms(&[true]), &["signout"]).await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    assert!(s.out.text().contains("no account"), "{}", s.out.text());
    let s = pvault(&r, ScriptUi::default(), &["signout", "--yes"]).await;
    assert_eq!(s.code(), 0);
}

#[tokio::test]
async fn recovery_commands() {
    let r = rig();
    let s = pvault(&r, ScriptUi::default(), &["recovery", "status"]).await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    let text = s.out.text();
    assert!(text.contains("pvault recovery cancel"), "{text}");
    assert!(!text.contains('\u{1b}'), "{text}");

    // begin: the kit from a no-echo prompt, or stdin; never argv.
    let s = pvault(
        &r,
        ScriptUi::default().secrets(&[KIT]),
        &[
            "recovery",
            "begin",
            "alice",
            "--gen",
            "2",
            "--device-name",
            "new-laptop",
        ],
    )
    .await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    let s = pvault(
        &r,
        ScriptUi::default().stdin(&format!("{KIT}\n")),
        &[
            "recovery",
            "begin",
            "alice",
            "--gen",
            "2",
            "--device-name",
            "x",
            "--kit-stdin",
        ],
    )
    .await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    assert_eq!(
        r.fake.secrets_in.lock().unwrap().clone(),
        vec![
            format!("recover:alice:{KIT}:2:new-laptop"),
            format!("recover:alice:{KIT}:2:x")
        ]
    );
    assert!(!s.out.text().contains(KIT));

    // claim: head shown (cleaned) and confirmed, new MP twice, new kit shown on the terminal only,
    // a wrong type-back, then the right one.
    let ui = ScriptUi::default()
        .secrets(&[KIT, PW2, PW2, "wrong", NEW_KIT])
        .lines(&[""])
        .confirms(&[true]);
    let s = pvault(&r, ui, &["recovery", "claim"]).await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    assert!(s.ui.notices().contains("newest change is #41"));
    assert!(!s.ui.notices().contains('\u{202e}'), "bidi stripped");
    assert_eq!(s.ui.shown.lock().unwrap().clone(), vec![NEW_KIT.to_owned()]);
    assert_eq!(*s.ui.cleared.lock().unwrap(), 1);
    assert!(!s.out.text().contains(NEW_KIT));
    assert!(s.ui.notices().contains("doesn't match the kit"));
    assert!(
        r.fake
            .secrets_in
            .lock()
            .unwrap()
            .contains(&format!("newmp:{PW2}"))
    );
    let log = r.fake.log();
    assert_eq!(
        log[log.len() - 4..],
        [
            "recovery_claim",
            "recovery_set_password",
            "recovery_confirm_kit",
            "recovery_confirm_kit"
        ]
    );

    // The head doesn't look right: stop before any password is set.
    let before = r.fake.log().len();
    let ui = ScriptUi::default().secrets(&[KIT]).confirms(&[false]);
    let s = pvault(&r, ui, &["recovery", "claim"]).await;
    assert_eq!(s.code(), code::CANCELLED);
    assert!(!r.fake.log()[before..].contains(&"recovery_set_password".to_owned()));
    let s = pvault(&r, ScriptUi::default(), &["--json", "recovery", "claim"]).await;
    assert_eq!(s.code(), code::USAGE);

    let s = pvault(&r, ScriptUi::default(), &["recovery", "abandon", "-y"]).await;
    assert_eq!(s.code(), 0);
    let s = pvault(
        &r,
        ScriptUi::default().confirms(&[true]),
        &["recovery", "cancel"],
    )
    .await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    assert!(r.fake.log().contains(&"cancel_account_recovery".to_owned()));
}

#[tokio::test]
async fn settings_show_and_set() {
    let r = rig();
    let s = pvault(&r, ScriptUi::default(), &["settings"]).await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    assert!(s.out.text().contains("15 min"), "{}", s.out.text());
    let s = pvault(&r, ScriptUi::default(), &["--json", "settings", "show"]).await;
    let v: serde_json::Value = serde_json::from_str(&s.out.text()).unwrap();
    assert_eq!(v["lock"]["idle_minutes"], 15);

    // Tightening: no master password asked.
    let s = pvault(
        &r,
        ScriptUi::default(),
        &["settings", "set", "--idle-minutes", "5"],
    )
    .await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    assert!(s.ui.prompts.lock().unwrap().is_empty());
    // Weakening: the daemon asks for the master password; a wrong one refuses.
    let ui = ScriptUi::default().secrets(&["nope"]);
    let s = pvault(&r, ui, &["settings", "set", "--idle-minutes", "60"]).await;
    assert_eq!(s.code(), code::WRONG_CREDENTIALS);
    let ui = ScriptUi::default().secrets(&[PW]);
    let s = pvault(
        &r,
        ui,
        &[
            "settings",
            "set",
            "--idle-minutes",
            "60",
            "--on-suspend",
            "false",
        ],
    )
    .await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    assert!(s.ui.prompts.lock().unwrap()[0].contains("type the master password"));
    assert!(s.out.text().contains("60 min"));
    assert!(s.out.text().contains("Lock before suspend:    no"));
    no_pw_anywhere(&s);
    let s = pvault(&r, ScriptUi::default(), &["settings", "set"]).await;
    assert_eq!(s.code(), code::USAGE);
}

#[tokio::test]
async fn quick_unlock_enable_disable() {
    let r = rig();
    // PIN twice (a mismatch first), then the daemon's master-password check.
    let ui = ScriptUi::default().secrets(&["1357", "9999", "1357", "1357", PW]);
    let s = pvault(&r, ui, &["quick-unlock", "enable"]).await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    assert!(s.ui.notices().contains("don't match"));
    assert_eq!(
        r.fake.secrets_in.lock().unwrap().clone(),
        vec!["qpin:1357".to_owned()]
    );
    no_pw_anywhere(&s);
    let s = pvault(&r, ScriptUi::default(), &["quick-unlock", "disable"]).await;
    assert_eq!(s.code(), code::CANCELLED, "no MP typed");
    let s = pvault(
        &r,
        ScriptUi::default().secrets(&[PW]),
        &["quick-unlock", "disable"],
    )
    .await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    assert!(
        r.fake
            .log()
            .contains(&"mp-ok:turn off quick unlock".to_owned())
    );
}

/// D72 `pvault paste`: the list masks Secret pastes, `show` needs `--reveal` for them, sends carry
/// the right draft (`--clipboard` with the toast, `--secret` one-time with 10 minutes).
#[tokio::test]
async fn paste_commands() {
    let r = rig();
    let s = pvault(&r, ScriptUi::default(), &["paste", "ls"]).await;
    assert_eq!(s.code(), 0);
    let out = s.out.text();
    assert!(out.contains("hello") && out.contains("••••••"), "{out}");
    no_pw_anywhere(&s);
    let s = pvault(&r, ScriptUi::default(), &["paste", "show", "bbbb"]).await;
    assert_ne!(s.code(), 0);
    no_pw_anywhere(&s);
    let s = pvault(
        &r,
        ScriptUi::default(),
        &["paste", "show", "bbbb", "--reveal"],
    )
    .await;
    assert_eq!(s.out.text(), format!("{PW}-paste\n"));
    let s = pvault(&r, ScriptUi::default(), &["paste", "show", "aaaa"]).await;
    assert_eq!(s.code(), 0);
    // Too short an id.
    let s = pvault(&r, ScriptUi::default(), &["paste", "show", "aa"]).await;
    assert_eq!(s.code(), code::USAGE);
    let s = pvault(&r, ScriptUi::default(), &["paste", "send", "--clipboard"]).await;
    assert_eq!(s.code(), 0);
    let s = pvault(
        &r,
        ScriptUi::default(),
        &["paste", "send", "--secret", "hi"],
    )
    .await;
    assert_eq!(s.code(), 0);
    let log = r.fake.log();
    assert!(
        log.iter()
            .any(|l| l == "send:clipboard secret=false once=false life=None toast=true"),
        "{log:?}"
    );
    assert!(
        log.iter()
            .any(|l| l == "send:text:2 secret=true once=true life=Some(TenMinutes) toast=false"),
        "{log:?}"
    );
    let s = pvault(
        &r,
        ScriptUi::default().stdin("from stdin\n"),
        &["paste", "send", "-", "--expire", "never"],
    )
    .await;
    assert_eq!(s.code(), 0);
    assert!(
        r.fake
            .log()
            .iter()
            .any(|l| l == "send:text:10 secret=false once=false life=Some(Never) toast=false")
    );
    let s = pvault(
        &r,
        ScriptUi::default(),
        &["paste", "send", "x", "--expire", "2h"],
    )
    .await;
    assert_eq!(s.code(), code::USAGE);
}

#[tokio::test]
async fn upgrade_key_confirms_its_you_first() {
    // The vault is unlocked (by the D61 prompt or the desktop), but not by this CLI connection.
    let r = rig();
    let s = pvault(
        &r,
        ScriptUi::default().confirms(&[false]),
        &["device", "upgrade-key"],
    )
    .await;
    assert_eq!(s.code(), code::CANCELLED);
    assert!(!r.fake.log().contains(&"unlock_with_password".to_owned()));

    let s = pvault(
        &r,
        ScriptUi::default().secrets(&[PW]),
        &["device", "upgrade-key", "--yes"],
    )
    .await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    no_pw_anywhere(&s);
    assert!(s.out.text().contains("in the TPM now"), "{}", s.out.text());
    let log = r.fake.log();
    let i = log.iter().position(|n| n == "upgrade_device_key").unwrap();
    assert_eq!(log[i - 1], "unlock_with_password", "{log:?}");

    let s = pvault(
        &r,
        ScriptUi::default().secrets(&["wrong"]),
        &["device", "upgrade-key", "--yes"],
    )
    .await;
    assert_ne!(s.code(), 0);
    assert_eq!(
        r.fake
            .log()
            .iter()
            .filter(|n| *n == "upgrade_device_key")
            .count(),
        1,
        "a wrong master password never reaches the upgrade"
    );
}

// --- install policy and keyless mode (IP-4) -------------------------------------------------------

fn keyless_rig() -> Rig {
    rig_with(|f| f.keyless = true)
}

#[tokio::test]
async fn account_security_shows_mode_and_banners() {
    let r = keyless_rig();
    let s = pvault(&r, ScriptUi::default(), &["account", "security"]).await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    let t = s.out.text();
    assert!(t.contains("Mode: keyless"), "{t}");
    assert!(t.contains("Delay for account changes: 1d 0h"), "{t}");
    assert!(
        t.contains("Account change pending: remove device [2Jdesktop"),
        "{t}"
    );
    assert!(t.contains("pvault actions cancel a1"), "{t}");
    assert!(
        t.contains("Sign-in waiting for approval: \"new-laptop\""),
        "{t}"
    );
    assert!(t.contains("fewer security keys"), "{t}");
    assert!(!t.contains('\u{1b}'));
    let s = pvault(&r, ScriptUi::default(), &["--json", "account", "security"]).await;
    let v: serde_json::Value = serde_json::from_str(&s.out.text()).unwrap();
    assert_eq!(v["mode"], "keyless");

    let r = rig();
    let s = pvault(&r, ScriptUi::default(), &["account", "security"]).await;
    let t = s.out.text();
    assert!(t.contains("Mode: keyed"), "{t}");
    assert!(t.contains("Nothing needs your attention."), "{t}");
}

#[tokio::test]
async fn approvals_list_approve_with_typed_code_and_deny() {
    let r = keyless_rig();
    let s = pvault(&r, ScriptUi::default(), &["approvals"]).await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    let t = s.out.text();
    assert!(
        t.contains(
            "Only approve a device you are holding right now. Nobody from Password Vault will \
             ever ask you for this code."
        ),
        "{t}"
    );
    for want in [
        "ap1",
        "new-laptop (linux)",
        "1a2b 3c4d 5e6f 7a8b",
        // D94: the address stands out; name and platform are the new device's own claim.
        ">> NETWORK ADDRESS: laptop.tailnet.example (100.64.0.10) <<",
        "as reported by the new device",
        "Expires:",
    ] {
        assert!(t.contains(want), "{want}: {t}");
    }

    // A malformed code is asked again; spaces, dashes and case don't matter. Then the
    // fingerprint, the master password (owner), and the daemon's approval-PIN prompt.
    let ui = ScriptUi::default()
        .secrets(&["abc", "abcd efgh", PW, APPROVAL_PIN])
        .confirms(&[true]);
    let s = pvault(&r, ui, &["approvals", "approve", "ap1"]).await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    assert!(s.out.text().contains("Approved: \"new-laptop\""));
    assert!(s.ui.notices().contains("Password Vault prompt window"));
    assert!(
        s.ui.notices()
            .contains("Only approve a device you are holding")
    );
    assert!(s.ui.notices().contains("8 letters and digits"));
    assert!(
        r.fake
            .secrets_in
            .lock()
            .unwrap()
            .contains(&"approve:ap1:ABCDEFGH".to_owned())
    );
    let prompts = s.ui.prompts.lock().unwrap().clone();
    assert!(
        prompts
            .iter()
            .any(|p| p.contains("device's PIN (5 attempts left)")),
        "{prompts:?}"
    );
    assert!(
        r.fake
            .log()
            .contains(&"approval-pin-ok:approve the sign-in".to_owned())
    );
    no_pw_anywhere(&s);
    assert!(!s.out.text().contains("ABCD") && !s.ui.notices().contains("ABCD"));

    // A fingerprint that doesn't match: nothing is sent.
    let ui = ScriptUi::default().secrets(&[CODE]).confirms(&[false]);
    let s = pvault(&r, ui, &["approvals", "approve", "ap1"]).await;
    assert_eq!(s.code(), code::CANCELLED);
    assert_eq!(
        r.fake
            .log()
            .iter()
            .filter(|n| *n == "approve_sign_in")
            .count(),
        1
    );

    // Unknown id; --json is refused (the code is typed).
    let s = pvault(&r, ScriptUi::default(), &["approvals", "approve", "nope"]).await;
    assert_eq!(s.code(), code::NOT_FOUND);
    let s = pvault(
        &r,
        ScriptUi::default(),
        &["--json", "approvals", "approve", "ap1"],
    )
    .await;
    assert_eq!(s.code(), code::USAGE);

    // The owner connection first (IP-9 review M1).
    let ui = ScriptUi::default().secrets(&[PW]);
    let s = pvault(&r, ui, &["approvals", "deny", "ap1"]).await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    assert!(s.out.text().contains("Denied ap1."));
    assert!(r.fake.log().contains(&"deny_sign_in".to_owned()));
}

#[test]
fn the_approval_code_is_never_an_argument() {
    use clap::CommandFactory;
    let cmd = Cli::command();
    let approve = cmd
        .find_subcommand("approvals")
        .unwrap()
        .find_subcommand("approve")
        .unwrap();
    let args: Vec<_> = approve
        .get_arguments()
        .map(|a| a.get_id().as_str().to_owned())
        .collect();
    assert_eq!(args, vec!["id".to_owned()], "{args:?}");
}

#[tokio::test]
async fn actions_list_cancel_finish() {
    let r = keyless_rig();
    let s = pvault(&r, ScriptUi::default(), &["actions"]).await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    let t = s.out.text();
    assert!(
        t.contains("remove device desktop") && t.contains("a2"),
        "{t}"
    );
    assert!(!t.contains("a0 "), "ended actions only with --all: {t}");
    assert!(t.contains("pvault actions cancel ID"), "{t}");
    assert!(t.contains("phone"), "{t}");
    let s = pvault(&r, ScriptUi::default(), &["actions", "--all"]).await;
    let t = s.out.text();
    assert!(t.contains("change the master password"), "{t}");
    // D89: why it ended.
    assert!(t.contains("cancelled (key added)"), "{t}");
    assert!(
        t.contains("a0: Cancelled because a security key was added."),
        "{t}"
    );

    // Cancel: confirm, master password (owner), then the approval PIN in the daemon's prompt.
    let ui = ScriptUi::default()
        .confirms(&[true])
        .secrets(&[PW, APPROVAL_PIN]);
    let s = pvault(&r, ui, &["actions", "cancel", "a1"]).await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    assert!(s.out.text().contains("Cancelled: remove device desktop."));
    assert!(s.out.text().contains("revoke that device"));
    assert!(
        r.fake
            .log()
            .contains(&"approval-pin-ok:cancel a1".to_owned())
    );
    no_pw_anywhere(&s);

    // A wrong PIN fails with the credentials code.
    let ui = ScriptUi::default().secrets(&[PW, "0000"]);
    let s = pvault(&r, ui, &["actions", "cancel", "a1", "-y"]).await;
    assert_eq!(s.code(), code::WRONG_CREDENTIALS);

    // This device may not cancel a3: refused before anything is asked.
    let s = pvault(&r, ScriptUi::default(), &["actions", "cancel", "a3", "-y"]).await;
    assert_eq!(s.code(), code::USAGE);
    assert!(s.ui.prompts.lock().unwrap().is_empty());

    // Finish: only a ready one this device started.
    let ui = ScriptUi::default().secrets(&[PW]);
    let s = pvault(&r, ui, &["actions", "finish", "a2"]).await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    assert!(
        s.out.text().contains("pvault rotate account"),
        "{}",
        s.out.text()
    );
    assert!(r.fake.log().contains(&"claim_action".to_owned()));
    let s = pvault(&r, ScriptUi::default(), &["actions", "finish", "a1"]).await;
    assert_eq!(s.code(), code::USAGE);
    let s = pvault(&r, ScriptUi::default(), &["actions", "finish", "zz"]).await;
    assert_eq!(s.code(), code::NOT_FOUND);
}

#[tokio::test]
async fn account_policy_show_and_set_only_stricter() {
    let r = rig();
    let s = pvault(&r, ScriptUi::default(), &["account", "policy", "show"]).await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    let t = s.out.text();
    assert!(
        t.contains("revision 2") && t.contains("idle_lock") && t.contains("10m"),
        "{t}"
    );

    // Looser than the record (10 m) or equal: refused here, nothing asked or sent.
    for bad in ["idle_lock=15m", "idle_lock=10m", "paste=on", "nonsense=1"] {
        let s = pvault(&r, ScriptUi::default(), &["account", "policy", "set", bad]).await;
        assert_eq!(s.code(), code::USAGE, "{bad}");
        assert!(s.ui.prompts.lock().unwrap().is_empty(), "{bad}");
    }
    assert!(!r.fake.log().contains(&"set_account_policy".to_owned()));

    // Stricter: owner unlock, then the daemon's master-password prompt.
    let ui = ScriptUi::default().secrets(&[PW, PW]);
    let s = pvault(
        &r,
        ui,
        &[
            "account",
            "policy",
            "set",
            "idle_lock=5m",
            "mp_min_bits=90",
            "paste=off",
        ],
    )
    .await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    let rec = r.fake.policy_record.lock().unwrap().clone();
    assert_eq!(rec.idle_lock_s, Some(300));
    assert_eq!(rec.mp_min_bits, Some(90));
    assert_eq!(rec.features_off, vec!["paste".to_owned()]);
    assert!(
        r.fake
            .log()
            .contains(&"mp-ok:change the account policy".to_owned())
    );
    no_pw_anywhere(&s);
}

#[tokio::test]
async fn quick_unlock_enable_with_the_devices_pin() {
    // A device with an approval key: one PIN (crypto §26.5.1), asked once.
    let r = keyless_rig();
    let ui = ScriptUi::default().secrets(&["1357", PW]);
    let s = pvault(&r, ui, &["quick-unlock", "enable"]).await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    assert!(
        s.ui.prompts
            .lock()
            .unwrap()
            .iter()
            .any(|p| p.contains("the one approvals use"))
    );
    assert_eq!(
        r.fake.secrets_in.lock().unwrap().clone(),
        vec!["qpin:1357".to_owned()]
    );
}

#[tokio::test]
async fn approval_pin_set_and_change() {
    let r = rig();
    // Too short, then a mismatch, then twice the same.
    let ui = ScriptUi::default().secrets(&[PW, "12", "1234", "1235", "1234", "1234"]);
    let s = pvault(&r, ui, &["pin", "set"]).await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    assert!(s.ui.notices().contains("at least 4 characters"));
    assert!(s.ui.notices().contains("don't match"));
    assert!(s.out.text().contains("This device's PIN is set"));
    // The old name still works.
    let ui = ScriptUi::default().secrets(&[PW, "1234", "9876", "9876"]);
    let s = pvault(&r, ui, &["approval-pin", "change"]).await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    assert!(
        s.out
            .text()
            .contains("quick unlock and approvals use the new one")
    );
    assert_eq!(
        r.fake
            .secrets_in
            .lock()
            .unwrap()
            .iter()
            .filter(|x| x.starts_with("approval-pin:"))
            .cloned()
            .collect::<Vec<_>>(),
        vec![
            "approval-pin:-:1234".to_owned(),
            "approval-pin:1234:9876".to_owned()
        ]
    );
    // A device with two PINs from before D90: the old quick-unlock one is asked too.
    let r = rig_with(|f| f.pins_separate = true);
    let ui = ScriptUi::default().secrets(&[PW, "1234", "5555", "9876", "9876"]);
    let s = pvault(&r, ui, &["pin", "change"]).await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    assert_eq!(
        r.fake.secrets_in.lock().unwrap().last().unwrap(),
        "approval-pin:1234:5555:9876"
    );
    // Keyless: registering the key is a delayed action.
    let r = keyless_rig();
    let ui = ScriptUi::default().secrets(&[PW, "1234", "1234"]);
    let s = pvault(&r, ui, &["pin", "set"]).await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    assert!(
        s.out
            .text()
            .starts_with("Started: register desktop's approval key. Takes effect at ")
    );
}

#[tokio::test]
async fn pin_confirm_sends_row_69_only_for_an_unconfirmed_pin() {
    // D101: a keyless device whose PIN predates pinning confirms it once.
    let r = rig_with(|f| {
        f.keyless = true;
        f.approval_key_unconfirmed = true;
    });
    let ui = ScriptUi::default().secrets(&[PW]);
    let s = pvault(&r, ui, &["pin", "confirm"]).await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    assert!(
        s.out.text().contains("PIN is confirmed"),
        "{}",
        s.out.text()
    );
    assert!(
        r.fake
            .secrets_in
            .lock()
            .unwrap()
            .contains(&"confirm-approval-pin".to_owned())
    );
    // Already confirmed: nothing is sent.
    let r = keyless_rig();
    let ui = ScriptUi::default().secrets(&[PW]);
    let s = pvault(&r, ui, &["pin", "confirm"]).await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    assert!(s.out.text().contains("already confirmed"));
    assert!(
        !r.fake
            .secrets_in
            .lock()
            .unwrap()
            .contains(&"confirm-approval-pin".to_owned())
    );
    // No PIN at all: a usage error pointing at `pin set`.
    let r = rig();
    let ui = ScriptUi::default().secrets(&[PW]);
    let s = pvault(&r, ui, &["pin", "confirm"]).await;
    assert_ne!(s.code(), 0);
}

#[tokio::test]
async fn device_ek_fingerprint_prints_both_forms() {
    let r = rig();
    let s = pvault(&r, ScriptUi::default(), &["device", "ek-fingerprint"]).await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    assert!(s.out.text().contains("ba78 16bf 8f01 cfea"));
    assert!(
        s.out
            .text()
            .contains("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
}

#[tokio::test]
async fn keys_show_certification_and_replace_flag() {
    let r = rig_with(|f| {
        f.keys.lock().unwrap().extend([
            SecurityKeyView {
                id: "k1".into(),
                label: "Main".into(),
                fingerprint: "FP-A".into(),
                created_ms: 1_763_200_800_000,
                model: None,
                last_used_ms: None,
                cert_level: Some("L2".into()),
                mds_no: Some(77),
                mds_flag: None,
            },
            SecurityKeyView {
                id: "k2".into(),
                label: "Old".into(),
                fingerprint: "FP-B".into(),
                created_ms: 1_763_200_800_000,
                model: None,
                last_used_ms: None,
                cert_level: Some("L1".into()),
                mds_no: Some(77),
                mds_flag: Some("REVOKED".into()),
            },
        ])
    });
    let s = pvault(&r, ScriptUi::default(), &["keys"]).await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    let t = s.out.text();
    assert!(
        t.contains("CERT") && t.contains("L2") && t.contains("77"),
        "{t}"
    );
    assert!(
        t.contains("REPLACE THIS KEY (FIDO reports REVOKED): \"Old\" (k2)"),
        "{t}"
    );
    assert!(!t.contains("\"Main\" (k1)"), "{t}");
}

/// D100 Q3 (review low): when the account's mode can't be read, the rotate notice doesn't promise
/// a key touch (the keyed wording) to an account that may have no security keys.
#[tokio::test]
async fn rotate_notice_without_the_mode_promises_no_key_touch() {
    let r = rig_with(|f| {
        f.keyless = true;
        f.security_unreachable = true;
    });
    let s = pvault(
        &r,
        ScriptUi::default().secrets(&[PW]),
        &["rotate", "vaults", "-y"],
    )
    .await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    let n = s.ui.notices();
    assert!(n.contains("only if this account has security keys"), "{n}");
    assert!(!n.contains("and a key touch"), "{n}");
    assert!(!n.contains("there is no key touch"), "{n}");
}

#[tokio::test]
async fn keyless_account_changes_print_started() {
    let r = keyless_rig();
    let want = "Takes effect at ";
    let tail = " unless cancelled from another device.\n";
    let s = pvault(&r, ScriptUi::default(), &["devices", "revoke", "d1", "-y"]).await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    let t = s.out.text();
    assert!(
        t.starts_with("Started: remove device desktop. ") && t.contains(want) && t.ends_with(tail),
        "{t}"
    );

    let s = pvault(&r, ScriptUi::default(), &["keys", "add", "YubiKey 5C"]).await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    assert!(
        s.out
            .text()
            .starts_with("Started: add security key YubiKey 5C")
    );

    let s = pvault(
        &r,
        ScriptUi::default().secrets(&[PW]),
        &["device", "upgrade-key", "-y"],
    )
    .await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    assert!(
        s.out
            .text()
            .starts_with("Started: move desktop's key to the TPM.")
    );

    let s = pvault(
        &r,
        ScriptUi::default().secrets(&[PW]),
        &["rotate", "account", "-y"],
    )
    .await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    assert!(
        s.out
            .text()
            .starts_with("Started: rotate the account keys.")
    );

    // D100 Q3: no key touch is promised on an account without security keys.
    let s = pvault(
        &r,
        ScriptUi::default().secrets(&[PW]),
        &["rotate", "vaults", "-y"],
    )
    .await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    assert!(s.ui.notices().contains("there is no key touch"));
    assert!(!s.ui.notices().contains("and a key touch"));

    let s = pvault(
        &r,
        ScriptUi::default(),
        &["--json", "devices", "revoke", "d1", "-y"],
    )
    .await;
    let v: serde_json::Value = serde_json::from_str(&s.out.text()).unwrap();
    assert_eq!(v["action_started"]["id"], "a7");
}

/// The keyless sign-up, enrolment, recovery and downgrade exist only in a build that allows keyless
/// accounts; the owner's Strict build hides and refuses them.
#[tokio::test]
async fn keyless_setup_follows_the_build() {
    use clap::CommandFactory;
    let allowed = pvault_core::policy::COMPILED.allow_keyless;
    let cmd = Cli::command();
    let hidden = |path: &[&str], arg: Option<&str>| {
        let mut c = &cmd;
        for p in path {
            c = c.find_subcommand(p).unwrap();
        }
        match arg {
            Some(a) => c
                .get_arguments()
                .find(|x| x.get_id() == a)
                .unwrap()
                .is_hide_set(),
            None => c.is_hide_set(),
        }
    };
    assert_eq!(hidden(&["signup"], Some("keyless")), !allowed);
    assert_eq!(hidden(&["recovery", "claim"], Some("keyless")), !allowed);
    assert_eq!(hidden(&["keys", "make-keyless"], None), !allowed);

    if !allowed {
        // Strict: refused with a clear message before anything reaches the daemon.
        let r = keyless_rig();
        for args in [
            &["signup", "alice", "--keyless"][..],
            &["recovery", "claim", "--keyless"][..],
            &["keys", "make-keyless", "k1"][..],
        ] {
            let s = pvault(&r, ScriptUi::default(), args).await;
            assert_eq!(s.code(), code::USAGE, "{args:?}");
            let e = s.result.unwrap_err().to_string();
            assert!(e.contains("doesn't allow keyless accounts"), "{e}");
            assert!(s.ui.prompts.lock().unwrap().is_empty(), "{args:?}");
        }
        assert!(r.fake.log().is_empty(), "{:?}", r.fake.log());
        // A server that answers a keyless enrolment: refused, and the enrolment cancelled.
        let s = pvault(&r, ScriptUi::default().secrets(&[PW]), &["enrol", "alice"]).await;
        assert_eq!(s.code(), code::USAGE);
        assert!(s.ui.shown.lock().unwrap().is_empty(), "no code shown");
        assert_eq!(r.fake.log().last().unwrap(), "enrol_cancel");
        return;
    }

    // signup --keyless: token, MP twice, approval PIN twice, no keys, the kit as usual.
    let r = keyless_rig();
    let ui = ScriptUi::default()
        .secrets(&["SYNTH-TOKEN", PW, PW, "1357", "1357", KIT])
        .lines(&[""]);
    let s = pvault(&r, ui, &["signup", "alice", "--keyless"]).await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    assert_eq!(
        r.fake.secrets_in.lock().unwrap()[0],
        format!("signup-keyless:SYNTH-TOKEN:alice:{PW}:1357")
    );
    let log = r.fake.log();
    assert!(
        !log.contains(&"signup_add_security_key".to_owned()),
        "{log:?}"
    );
    assert!(log.contains(&"signup_finish".to_owned()));
    no_pw_anywhere(&s);

    // enrol into a keyless account: the code on the terminal only, the PIN, then polling.
    let r = keyless_rig();
    let ui = ScriptUi::default().secrets(&[PW, "2468", "2468"]);
    let s = pvault(&r, ui, &["enrol", "alice", "--device-name", "new-laptop"]).await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    let shown = s.ui.shown.lock().unwrap().join("\n");
    assert!(shown.contains("Code: ABCD-EFGH"), "{shown}");
    assert!(shown.contains("1a2b 3c4d 5e6f 7a8b"), "{shown}");
    assert!(!s.out.text().contains("ABCD") && !s.ui.notices().contains("ABCD"));
    assert!(
        s.ui.notices()
            .contains("Type this code on a device that is already signed in")
    );
    assert!(
        r.fake
            .secrets_in
            .lock()
            .unwrap()
            .contains(&"enrol-pin:2468".to_owned())
    );
    let log = r.fake.log();
    assert_eq!(
        log.iter().filter(|n| *n == "enrol_finish").count(),
        2,
        "{log:?}"
    );
    assert!(s.ui.notices().contains("enrolled as \"new-laptop\""));

    // recovery claim --keyless: the approval PIN, then the kit self-test without keys.
    let r = keyless_rig();
    let ui = ScriptUi::default()
        .secrets(&[KIT, PW2, PW2, "8642", "8642", NEW_KIT])
        .lines(&[""])
        .confirms(&[true]);
    let s = pvault(&r, ui, &["recovery", "claim", "--keyless"]).await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    assert!(
        r.fake
            .secrets_in
            .lock()
            .unwrap()
            .contains(&"recover-pin:8642".to_owned())
    );
    assert!(
        r.fake
            .log()
            .contains(&"recovery_confirm_kit_keyless".to_owned())
    );

    // keys make-keyless: typed confirmation, then owner unlock.
    let r = rig();
    let s = pvault(
        &r,
        ScriptUi::default().lines(&["yes"]),
        &["keys", "make-keyless", "k1"],
    )
    .await;
    assert_eq!(s.code(), code::CANCELLED);
    let s = pvault(
        &r,
        ScriptUi::default().lines(&["keyless"]).secrets(&[PW]),
        &["keys", "make-keyless", "k1"],
    )
    .await;
    assert_eq!(s.code(), 0, "{:?}", s.result);
    assert!(r.fake.log().contains(&"downgrade:k1".to_owned()));
}
