//! The commands: each is a few IPC requests and some output.

use std::io::Write;
use std::sync::Arc;

use pvault_core::secret::SecretString;
use pvault_native::ipc::{
    DeviceView, FieldDraft, FieldView, GeneratorOptions, ImportFormat, ImportPlanView, IpcClient,
    ItemDraft, ItemFilter, ItemSummary, ItemView, KeyringImportReport, Reply, Request, SecretField,
    SessionState, SessionStatus, VaultSummary, kinds,
};
use serde::Serialize;

use crate::cli::{
    AddCommand, AddLogin, AddNote, Command, DevicesCommand, EditArgs, GenerateArgs, ImportArgs,
    ImportFormatArg, ItemRef, KeyringCommand, KeysCommand, PasswordSource,
};
use crate::clipboard::{ClearScheduler, ClipboardBackend, copy_with_autoclear};
use crate::error::CliError;
use crate::format::{clean, date_ms, duration, table};
use crate::prompts;
use crate::ui::Ui;

pub(crate) struct App {
    pub client: IpcClient,
    pub ui: Arc<dyn Ui>,
    pub clipboard: Arc<dyn ClipboardBackend>,
    pub scheduler: Arc<dyn ClearScheduler>,
    pub out: Box<dyn Write + Send>,
    pub json: bool,
}

/// Unwraps the one reply variant a request is answered with.
macro_rules! reply_as {
    ($reply:expr, $pat:pat => $val:expr, $name:literal) => {
        match $reply {
            $pat => $val,
            _ => return Err(CliError::UnexpectedReply($name)),
        }
    };
}
pub(crate) use reply_as;

impl App {
    pub async fn call(&self, request: Request) -> Result<Reply, CliError> {
        prompts::call(&self.client, &self.ui, request).await
    }

    pub fn print(&mut self, text: &str) -> Result<(), CliError> {
        self.out.write_all(text.as_bytes())?;
        Ok(())
    }

    pub fn emit_json<T: Serialize + ?Sized>(&mut self, v: &T) -> Result<(), CliError> {
        serde_json::to_writer_pretty(&mut self.out, v).map_err(|e| CliError::Io(e.to_string()))?;
        self.out.write_all(b"\n")?;
        Ok(())
    }

    pub async fn dispatch(&mut self, command: Command) -> Result<(), CliError> {
        match command {
            Command::Status => self.status().await,
            Command::Unlock {
                quick,
                password_stdin,
            } => self.unlock(quick, password_stdin).await,
            Command::Lock => self.simple(Request::Lock, "Locked.").await,
            Command::Sync => self.simple(Request::Sync, "Synced.").await,
            Command::Vaults => self.vaults().await,
            Command::Ls {
                vault,
                trash,
                query,
            } => self.ls(vault, trash, query).await,
            Command::Show(item) => self.show(item).await,
            Command::Get {
                item,
                field,
                reveal,
                no_newline,
            } => self.get(item, field, reveal, no_newline).await,
            Command::Copy { item, field } => self.copy(item, field).await,
            Command::Otp { item, copy } => self.otp(item, copy).await,
            Command::Add(AddCommand::Login(a)) => self.add_login(a).await,
            Command::Add(AddCommand::Note(a)) => self.add_note(a).await,
            Command::Edit(a) => self.edit(a).await,
            Command::Rm { item, yes } => self.rm(item, yes).await,
            Command::Generate(a) => self.generate(a).await,
            Command::Import(a) => self.import(a).await,
            Command::Devices { action } => self.devices(action).await,
            Command::Keys { action } => self.keys(action).await,
            Command::Signup {
                username,
                kit_file,
                software_key,
                keyless,
                device_name,
            } => {
                self.signup(username, kit_file, software_key, keyless, device_name)
                    .await
            }
            Command::Enrol {
                username,
                device_name,
                software_key,
            } => self.enrol(username, device_name, software_key).await,
            Command::Fingerprint => self.fingerprint().await,
            Command::Keyring { action } => match action {
                KeyringCommand::Import { dry_run } => self.keyring_import(dry_run).await,
                KeyringCommand::Claim { dry_run, yes, pin } => {
                    self.keyring_claim(dry_run, yes, pin).await
                }
                KeyringCommand::Move { item, to, pin } => self.keyring_move(item, to, pin).await,
                KeyringCommand::Share { item, pin } => {
                    self.keyring_move(item, "shared".into(), pin).await
                }
                KeyringCommand::Unshare { item, pin } => {
                    self.keyring_move(item, "own".into(), pin).await
                }
            },
            Command::Signout { yes } => self.signout(yes).await,
            Command::Recovery { action } => self.recovery(action).await,
            Command::Settings { action } => self.settings(action).await,
            Command::QuickUnlock { action } => self.quick_unlock(action).await,
            Command::Paste { action } => self.paste(action).await,
            Command::Rotate { action } => self.rotate(action).await,
            Command::Account { action } => self.account(action).await,
            Command::Approvals { action } => self.approvals(action).await,
            Command::Actions { all, action } => self.actions(all, action).await,
            Command::ApprovalPin { action } => self.approval_pin(action).await,
            Command::RescueCopy { action } => self.rescue_copy(action).await,
            Command::Rescue(_) => Err(CliError::Usage("rescue runs without the daemon".into())),
            Command::ClearClipboard { .. } => Err(CliError::Usage(
                "__clear-clipboard is internal and runs without the daemon".into(),
            )),
        }
    }

    pub(crate) async fn simple(&mut self, request: Request, done: &str) -> Result<(), CliError> {
        let name = request.name();
        let reply = self.call(request).await?;
        if !matches!(reply, Reply::Ok) {
            return Err(CliError::UnexpectedReply(name));
        }
        if self.json {
            self.emit_json(&serde_json::json!({ "ok": true }))
        } else {
            self.print(&format!("{done}\n"))
        }
    }

    // --- session --------------------------------------------------------------------------------

    async fn status(&mut self) -> Result<(), CliError> {
        let st = reply_as!(self.call(Request::Status).await?, Reply::Status(s) => s, "status");
        self.print_status(&st)
    }

    pub fn print_status(&mut self, st: &SessionStatus) -> Result<(), CliError> {
        if self.json {
            return self.emit_json(st);
        }
        let state = match st.state {
            SessionState::NoAccount => "no account (run `pvault signup` or `pvault enrol`)",
            SessionState::LockedPendingMp => "locked (master password required)",
            SessionState::Locked => "locked",
            SessionState::Unlocking => "unlocking",
            SessionState::Unlocked => "unlocked",
            SessionState::Unknown => "unknown",
        };
        let mut s = format!("State:  {state}\n");
        if let Some(u) = &st.username {
            s += &format!("User:   {}\n", clean(u));
        }
        if st.quick_unlock_available {
            s += "Quick unlock: available (pvault unlock --quick)\n";
        }
        if let Some(why) = st.quick_unlock_unsupported {
            s += &format!("Quick unlock: not available. {}\n", why.text());
        }
        if let Some(t) = st.idle_lock_in_seconds {
            s += &format!("Locks when idle in: {}\n", duration(t));
        }
        if let Some(t) = st.mp_required_in_seconds {
            s += &format!("Master password needed again in: {}\n", duration(t));
        }
        if st.restore_pending {
            s += "The server was restored from a backup: confirm it in pvault-desktop.\n";
        }
        if st.keyring_claim_pending {
            s += "Keyring: the old Keyring vault isn't claimed yet, so this computer's Secret \
                  Service serves no items of its own. Run `pvault keyring claim` on the computer \
                  it belongs to.\n";
        }
        if let pvault_native::ipc::ModuleStatus::Unavailable(why) = &st.logind {
            s += &format!("Warning: {}\n", clean(why));
        }
        self.print(&s)
    }

    async fn unlock(&mut self, quick: bool, password_stdin: bool) -> Result<(), CliError> {
        let request = if quick {
            let pin = self.ui.secret("PIN: ")?;
            Request::QuickUnlock {
                pin: SecretField::from_secret_string(&pin),
            }
        } else {
            let mp = if password_stdin {
                self.ui.stdin_secret()?
            } else {
                self.ui.secret("Master password: ")?
            };
            if mp.is_empty() {
                return Err(CliError::Usage("empty master password".into()));
            }
            Request::UnlockWithPassword {
                master_password: SecretField::from_secret_string(&mp),
            }
        };
        let st = reply_as!(self.call(request).await?, Reply::Status(s) => s, "unlock");
        self.print_status(&st)
    }

    // --- vaults and items -----------------------------------------------------------------------

    async fn list_vaults(&self) -> Result<Vec<VaultSummary>, CliError> {
        Ok(reply_as!(self.call(Request::ListVaults).await?, Reply::Vaults(v) => v, "list_vaults"))
    }

    async fn vaults(&mut self) -> Result<(), CliError> {
        let v = self.list_vaults().await?;
        if self.json {
            return self.emit_json(&v);
        }
        let rows: Vec<_> = v
            .iter()
            .map(|v| {
                vec![
                    clean(&v.name),
                    v.items.to_string(),
                    v.keyring_role.as_deref().map_or_else(String::new, clean),
                    v.id.clone(),
                ]
            })
            .collect();
        self.print(&table(&["NAME", "ITEMS", "KEYRING", "ID"], &rows))
    }

    /// Finds a vault by id or (case-insensitive) name.
    async fn resolve_vault(&self, wanted: &str) -> Result<VaultSummary, CliError> {
        pick_vault(self.list_vaults().await?, Some(wanted))
    }

    /// The vault a new item goes to: the named one, or the only one besides the Keyring vault.
    async fn target_vault(&self, wanted: Option<&str>) -> Result<VaultSummary, CliError> {
        pick_vault(self.list_vaults().await?, wanted)
    }

    async fn list_items(&self, filter: ItemFilter) -> Result<Vec<ItemSummary>, CliError> {
        Ok(reply_as!(
            self.call(Request::ListItems { filter }).await?,
            Reply::Items(i) => i,
            "list_items"
        ))
    }

    async fn ls(
        &mut self,
        vault: Option<String>,
        trash: bool,
        query: Option<String>,
    ) -> Result<(), CliError> {
        let vaults = self.list_vaults().await?;
        let vault_id = match &vault {
            Some(v) => Some(pick_vault(vaults.clone(), Some(v))?.id),
            None => None,
        };
        let items = self
            .list_items(ItemFilter {
                vault: vault_id,
                query,
                include_trashed: trash,
            })
            .await?;
        if self.json {
            return self.emit_json(&items);
        }
        let name_of = |id: &str| {
            vaults
                .iter()
                .find(|v| v.id == id)
                .map_or_else(|| id.to_owned(), |v| clean(&v.name))
        };
        let rows: Vec<_> = items
            .iter()
            .map(|i| {
                let mut title = clean(&i.title);
                if i.favorite {
                    title.insert_str(0, "* ");
                }
                if i.trashed {
                    title.push_str(" (trash)");
                }
                vec![
                    title,
                    clean(i.subtitle.as_deref().unwrap_or("")),
                    i.kind.clone(),
                    name_of(&i.vault),
                    i.id.clone(),
                ]
            })
            .collect();
        if rows.is_empty() {
            self.ui.notice("No items.");
            return Ok(());
        }
        self.print(&table(&["TITLE", "USERNAME", "TYPE", "VAULT", "ID"], &rows))
    }

    /// Finds one item: by id, then by exact title (case-insensitive), then by the daemon's search
    /// when that finds exactly one.
    pub async fn resolve_item(&self, r: &ItemRef) -> Result<ItemSummary, CliError> {
        let vault = match &r.vault {
            Some(v) => Some(self.resolve_vault(v).await?.id),
            None => None,
        };
        let all = self
            .list_items(ItemFilter {
                vault: vault.clone(),
                query: None,
                include_trashed: false,
            })
            .await?;
        if let Some(i) = all.iter().find(|i| i.id == r.item) {
            return Ok(i.clone());
        }
        let exact: Vec<_> = all
            .iter()
            .filter(|i| i.title.to_lowercase() == r.item.to_lowercase())
            .cloned()
            .collect();
        let found = if exact.is_empty() {
            self.list_items(ItemFilter {
                vault,
                query: Some(r.item.clone()),
                include_trashed: false,
            })
            .await?
        } else {
            exact
        };
        one_item(found, &r.item)
    }

    async fn get_item(&self, id: &str) -> Result<ItemView, CliError> {
        Ok(reply_as!(
            self.call(Request::GetItem { item: id.to_owned() }).await?,
            Reply::Item(v) => v,
            "get_item"
        ))
    }

    async fn show(&mut self, r: ItemRef) -> Result<(), CliError> {
        let item = self.resolve_item(&r).await?;
        let view = self.get_item(&item.id).await?;
        if self.json {
            return self.emit_json(&view);
        }
        let s = &view.summary;
        let mut out = format!("{}\n", clean(&s.title));
        out += &format!("  type:     {}\n  id:       {}\n", s.kind, s.id);
        if let Some(sub) = &s.subtitle {
            out += &format!("  subtitle: {}\n", clean(sub));
        }
        for u in &s.urls {
            out += &format!("  url:      {}\n", clean(u));
        }
        if s.favorite {
            out += "  favourite\n";
        }
        if s.trashed {
            out += "  in the trash\n";
        }
        for f in &view.fields {
            let value = if f.concealed {
                "•••••••• (concealed; pvault get / copy)".to_owned()
            } else {
                clean(f.value.as_deref().unwrap_or(""))
            };
            out += &format!("  {}: {value}\n", clean(&f.label));
        }
        for a in &view.attachments {
            out += &format!("  attachment: {} ({} bytes)\n", clean(&a.name), a.size);
        }
        self.print(&out)
    }

    async fn get(
        &mut self,
        r: ItemRef,
        field: Option<String>,
        reveal: bool,
        no_newline: bool,
    ) -> Result<(), CliError> {
        if self.ui.stdout_is_tty() && !reveal {
            self.ui.notice(
                "stdout is a terminal, so the value is copied instead (use --reveal to print it).",
            );
            return self.copy(r, field).await;
        }
        let item = self.resolve_item(&r).await?;
        let view = self.get_item(&item.id).await?;
        let f = pick_field(&view, field.as_deref())?;
        let value = reply_as!(
            self.call(Request::RevealField {
                item: item.id.clone(),
                field: f.id.clone(),
            })
            .await?,
            Reply::Secret { value, .. } => value,
            "reveal_field"
        );
        if self.json {
            let v = value
                .expose_str()
                .ok_or_else(|| CliError::Io("the value is not text".into()))?;
            #[derive(Serialize)]
            struct Out<'a> {
                item: &'a str,
                field: &'a str,
                value: &'a str,
            }
            return self.emit_json(&Out {
                item: &item.id,
                field: &f.id,
                value: v,
            });
        }
        self.write_value(value.expose())?;
        if !no_newline {
            self.out.write_all(b"\n")?;
        }
        Ok(())
    }

    /// A revealed value: raw bytes into a pipe or file; on a terminal, control, bidi and format
    /// characters escaped (`\xNN`), so a hostile value can't drive the terminal (OSC 52 sets the
    /// clipboard on many; P3B-14).
    pub(crate) fn write_value(&mut self, value: &[u8]) -> Result<(), CliError> {
        if !self.ui.stdout_is_tty() {
            self.out.write_all(value)?;
            return Ok(());
        }
        let (text, escaped) = pvault_native::ipc::text::escape_for_terminal(value);
        self.out.write_all(text.as_bytes())?;
        if escaped {
            self.ui.notice(
                "The value holds control or invisible characters; they are shown escaped. Pipe the \
                 output to get the raw bytes.",
            );
        }
        Ok(())
    }

    async fn copy(&mut self, r: ItemRef, field: Option<String>) -> Result<(), CliError> {
        let item = self.resolve_item(&r).await?;
        let view = self.get_item(&item.id).await?;
        let f = pick_field(&view, field.as_deref())?;
        let (value, secs) = reply_as!(
            self.call(Request::CopyField {
                item: item.id.clone(),
                field: f.id.clone(),
            })
            .await?,
            Reply::Copy { value, clear_after_seconds } => (value, clear_after_seconds),
            "copy_field"
        );
        self.copy_value(
            &value,
            secs,
            &format!("{} of {}", clean(&f.label), clean(&item.title)),
        )
    }

    fn copy_value(&mut self, value: &SecretField, secs: u32, what: &str) -> Result<(), CliError> {
        let secs = copy_with_autoclear(&*self.clipboard, &*self.scheduler, value.expose(), secs)?;
        if self.json {
            self.emit_json(&serde_json::json!({ "copied": true, "clear_after_seconds": secs }))
        } else {
            self.ui.notice(&format!(
                "Copied {what}. The clipboard is cleared in {secs} s."
            ));
            Ok(())
        }
    }

    async fn otp(&mut self, r: ItemRef, copy: bool) -> Result<(), CliError> {
        let item = self.resolve_item(&r).await?;
        let (code, remaining) = reply_as!(
            self.call(Request::Otp { item: item.id.clone() }).await?,
            Reply::Otp { code, remaining_seconds, .. } => (code, remaining_seconds),
            "otp"
        );
        if copy {
            return self.copy_value(&code, 0, &format!("the code of {}", clean(&item.title)));
        }
        if self.json {
            let c = code.expose_str().unwrap_or("");
            return self
                .emit_json(&serde_json::json!({ "code": c, "remaining_seconds": remaining }));
        }
        self.write_value(code.expose())?;
        self.out.write_all(b"\n")?;
        if self.ui.stdout_is_tty() {
            self.ui.notice(&format!("(valid for {remaining} s)"));
        }
        Ok(())
    }

    // --- editing --------------------------------------------------------------------------------

    /// A new password: from stdin, generated, or typed twice without echo.
    async fn new_password(&self, src: &PasswordSource) -> Result<SecretString, CliError> {
        if src.password_stdin {
            return self.ui.stdin_secret();
        }
        if src.generate {
            let v = reply_as!(
                self.call(Request::Generate { options: GeneratorOptions::default() }).await?,
                Reply::Generated { value, .. } => value,
                "generate"
            );
            return v
                .into_secret_string()
                .ok_or(CliError::UnexpectedReply("generate"));
        }
        self.typed_twice("Password").await
    }

    pub async fn typed_twice(&self, what: &str) -> Result<SecretString, CliError> {
        for _ in 0..3 {
            let a = self.ui.secret(&format!("{what}: "))?;
            if a.is_empty() {
                self.ui.notice("Empty; try again.");
                continue;
            }
            let b = self.ui.secret(&format!("{what} again: "))?;
            if a.expose_secret() == b.expose_secret() {
                return Ok(a);
            }
            self.ui.notice("They don't match; try again.");
        }
        Err(CliError::Cancelled)
    }

    async fn save_new(&mut self, vault: &str, draft: ItemDraft) -> Result<(), CliError> {
        let (id, rev) = reply_as!(
            self.call(Request::CreateItem { vault: vault.to_owned(), draft }).await?,
            Reply::ItemSaved { item, revision } => (item, revision),
            "create_item"
        );
        if self.json {
            self.emit_json(&serde_json::json!({ "item": id, "revision": rev }))
        } else {
            self.print(&format!("Saved {id}.\n"))
        }
    }

    async fn add_login(&mut self, a: AddLogin) -> Result<(), CliError> {
        let vault = self.target_vault(a.vault.as_deref()).await?;
        let mut fields = Vec::new();
        if let Some(u) = &a.username {
            fields.push(new_field(
                "Username",
                kinds::USERNAME,
                SecretField::from_str_copy(u),
            ));
        }
        if !a.no_password {
            let pw = self.new_password(&a.password).await?;
            fields.push(new_field(
                "Password",
                kinds::PASSWORD,
                SecretField::from_secret_string(&pw),
            ));
        }
        if a.otp {
            let uri = self.ui.secret("otpauth:// URI: ")?;
            if !uri.expose_secret().starts_with("otpauth://") {
                return Err(CliError::Usage("that is not an otpauth:// URI".into()));
            }
            fields.push(new_field(
                "One-time password",
                kinds::OTP,
                SecretField::from_secret_string(&uri),
            ));
        }
        let draft = ItemDraft {
            sensitive: None,
            kind: kinds::LOGIN.into(),
            title: a.title,
            fields,
            urls: a.urls,
            notes: None,
            favorite: a.favorite,
            keep_notes: false,
            ..ItemDraft::default()
        };
        self.save_new(&vault.id, draft).await
    }

    async fn add_note(&mut self, a: AddNote) -> Result<(), CliError> {
        let vault = self.target_vault(a.vault.as_deref()).await?;
        if self.ui.stdin_is_tty() {
            self.ui
                .notice("Type the note; end with Ctrl-D on an empty line.");
        }
        let body = self.ui.stdin_secret()?;
        let draft = ItemDraft {
            sensitive: None,
            kind: kinds::SECURE_NOTE.into(),
            title: a.title,
            fields: vec![new_field(
                "Note",
                kinds::NOTE_BODY,
                SecretField::from_secret_string(&body),
            )],
            urls: Vec::new(),
            notes: None,
            favorite: a.favorite,
            keep_notes: false,
            ..ItemDraft::default()
        };
        self.save_new(&vault.id, draft).await
    }

    async fn edit(&mut self, a: EditArgs) -> Result<(), CliError> {
        let item = self.resolve_item(&a.item).await?;
        let view = self.get_item(&item.id).await?;
        let new_password =
            if a.password || a.password_source.password_stdin || a.password_source.generate {
                Some(self.new_password(&a.password_source).await?)
            } else {
                None
            };
        let new_body = if a.note_stdin {
            Some(self.ui.stdin_secret()?)
        } else {
            None
        };

        let mut fields = Vec::new();
        let (mut saw_user, mut saw_pw, mut saw_body) = (false, false, false);
        for f in &view.fields {
            let replace: Option<SecretField> = if is_builtin(f, kinds::USERNAME) && !saw_user {
                saw_user = true;
                a.username.as_deref().map(SecretField::from_str_copy)
            } else if is_builtin(f, kinds::PASSWORD) && !saw_pw {
                saw_pw = true;
                new_password.as_ref().map(SecretField::from_secret_string)
            } else if is_builtin(f, kinds::NOTE_BODY) && !saw_body {
                saw_body = true;
                new_body.as_ref().map(SecretField::from_secret_string)
            } else {
                None
            };
            fields.push(match replace {
                Some(value) => FieldDraft {
                    id: Some(f.id.clone()),
                    label: f.label.clone(),
                    kind: f.kind.clone(),
                    value,
                    keep: false,
                },
                None => keep_field(f),
            });
        }
        if let (Some(u), false) = (&a.username, saw_user) {
            fields.push(new_field(
                "Username",
                kinds::USERNAME,
                SecretField::from_str_copy(u),
            ));
        }
        if let (Some(p), false) = (&new_password, saw_pw) {
            fields.push(new_field(
                "Password",
                kinds::PASSWORD,
                SecretField::from_secret_string(p),
            ));
        }
        if let (Some(b), false) = (&new_body, saw_body) {
            fields.push(new_field(
                "Note",
                kinds::NOTE_BODY,
                SecretField::from_secret_string(b),
            ));
        }
        let urls = if a.clear_urls {
            Vec::new()
        } else if a.urls.is_empty() {
            view.summary.urls.clone()
        } else {
            a.urls
        };
        let draft = ItemDraft {
            sensitive: None,
            kind: view.summary.kind.clone(),
            title: a.title.unwrap_or_else(|| view.summary.title.clone()),
            fields,
            urls,
            notes: None,
            favorite: a.favorite.unwrap_or(view.summary.favorite),
            keep_notes: true,
            ..ItemDraft::default()
        };
        let (id, rev) = reply_as!(
            self.call(Request::UpdateItem {
                item: item.id.clone(),
                base_revision: view.summary.revision,
                draft,
            })
            .await?,
            Reply::ItemSaved { item, revision } => (item, revision),
            "update_item"
        );
        if self.json {
            self.emit_json(&serde_json::json!({ "item": id, "revision": rev }))
        } else {
            self.print(&format!("Saved {id}.\n"))
        }
    }

    async fn rm(&mut self, r: ItemRef, yes: bool) -> Result<(), CliError> {
        let item = self.resolve_item(&r).await?;
        if !yes && !self.ask(&format!("Move \"{}\" to the trash?", clean(&item.title)))? {
            return Err(CliError::Cancelled);
        }
        let reply = self
            .call(Request::TrashItem {
                item: item.id.clone(),
            })
            .await?;
        reply_as!(reply, Reply::Ok => (), "trash_item");
        if self.json {
            self.emit_json(&serde_json::json!({ "trashed": item.id }))
        } else {
            self.print(&format!("Moved {} to the trash.\n", item.id))
        }
    }

    /// Asks yes/no; refuses without a terminal (pass --yes).
    pub fn ask(&self, question: &str) -> Result<bool, CliError> {
        match self.ui.confirm(question) {
            Err(CliError::NoTty(_)) => Err(CliError::Usage(
                "no terminal to confirm on; pass --yes".into(),
            )),
            other => other,
        }
    }

    // --- tools ----------------------------------------------------------------------------------

    async fn generate(&mut self, a: GenerateArgs) -> Result<(), CliError> {
        let options = GeneratorOptions {
            passphrase: a.words.is_some(),
            length: a.words.or(a.length),
            digits: a.no_digits.then_some(false),
            symbols: a.no_symbols.then_some(false),
        };
        let value = reply_as!(
            self.call(Request::Generate { options }).await?,
            Reply::Generated { value, .. } => value,
            "generate"
        );
        if a.copy {
            return self.copy_value(&value, 0, "the generated value");
        }
        // A fresh value that isn't stored anywhere yet: printing it is the point.
        if self.json {
            let v = value.expose_str().unwrap_or("");
            return self.emit_json(&serde_json::json!({ "value": v }));
        }
        self.out.write_all(value.expose())?;
        self.out.write_all(b"\n")?;
        Ok(())
    }

    async fn import(&mut self, a: ImportArgs) -> Result<(), CliError> {
        let path = std::fs::canonicalize(&a.file)
            .map_err(|e| CliError::Usage(format!("{}: {e}", a.file.display())))?;
        let path_str = path
            .to_str()
            .ok_or_else(|| CliError::Usage("the file path is not UTF-8".into()))?
            .to_owned();
        let vault = self.target_vault(a.vault.as_deref()).await?;
        let format = match a.format {
            ImportFormatArg::Edge => ImportFormat::EdgeCsv,
            ImportFormatArg::Apple => ImportFormat::AppleCsv,
            ImportFormatArg::Auto => ImportFormat::Auto,
            ImportFormatArg::Bitwarden => ImportFormat::BitwardenCsv,
            ImportFormatArg::OnePassword => ImportFormat::OnePasswordCsv,
            ImportFormatArg::KeePassXc => ImportFormat::KeePassXcCsv,
            ImportFormatArg::KeePass2 => ImportFormat::KeePass2Csv,
            ImportFormatArg::Firefox => ImportFormat::FirefoxCsv,
        };
        let plan = reply_as!(
            self.call(Request::ImportPlan { format, path: path_str, vault: vault.id.clone() }).await?,
            Reply::ImportPlan(p) => p,
            "import_plan"
        );
        if self.json {
            self.emit_json(&plan)?;
        } else {
            self.print_plan(&plan, &a.skip, &vault.name)?;
        }
        if a.dry_run {
            return Ok(());
        }
        if !a.yes {
            if self.json {
                return Err(CliError::Usage("pass --yes to apply with --json".into()));
            }
            if !self.ask("Apply this import?")? {
                return Err(CliError::Cancelled);
            }
        }
        let (created, updated, skipped) = reply_as!(
            self.call(Request::ImportApply { plan_id: plan.plan_id, skip: a.skip }).await?,
            Reply::ImportApplied { created, updated, skipped } => (created, updated, skipped),
            "import_apply"
        );
        if self.json {
            self.emit_json(&serde_json::json!({
                "created": created, "updated": updated, "skipped": skipped
            }))?;
        } else {
            self.print(&format!(
                "Imported: {created} created, {updated} updated, {skipped} skipped.\n"
            ))?;
        }
        self.ui.notice(&format!(
            "Now delete the export file: it holds your passwords in plain text.\n  rm -- '{}'\n\
             Also empty it from the trash and from any Downloads sync.",
            path.display()
        ));
        Ok(())
    }

    fn print_plan(
        &mut self,
        plan: &ImportPlanView,
        skip: &[u32],
        vault: &str,
    ) -> Result<(), CliError> {
        let rows: Vec<_> = plan
            .entries
            .iter()
            .map(|e| {
                let action = if skip.contains(&e.index) {
                    "skip (--skip)".to_owned()
                } else {
                    clean(&e.action)
                };
                vec![
                    e.index.to_string(),
                    action,
                    clean(&e.title),
                    clean(e.username.as_deref().unwrap_or("")),
                    clean(e.url.as_deref().unwrap_or("")),
                ]
            })
            .collect();
        let mut s = match plan.format.name() {
            Some(f) => format!("Import from {f} into vault \"{}\":\n", clean(vault)),
            None => format!("Import into vault \"{}\":\n", clean(vault)),
        };
        s += &table(&["#", "ACTION", "TITLE", "USERNAME", "URL"], &rows);
        for e in &plan.entries {
            for w in &e.warnings {
                s += &format!("warning #{}: {}\n", e.index, clean(w));
            }
        }
        // The daemon lists rows it won't import separately (they used to be entries).
        for n in &plan.not_imported {
            s += &format!("not imported: row {}: {}", n.row, clean(&n.reason));
            for (had, what) in [
                (n.had_otp, "one-time code isn't"),
                (n.had_notes, "note isn't"),
                (n.had_fields, "custom fields aren't"),
            ] {
                if had {
                    s += &format!(" (its {what} imported either)");
                }
            }
            s += "\n";
        }
        if !plan.extra_columns.is_empty() {
            let columns: Vec<String> = plan.extra_columns.iter().map(|c| clean(c)).collect();
            s += &format!("ignored columns: {}\n", columns.join(", "));
        }
        s += &format!("{} entries.\n", plan.entries.len());
        self.print(&s)
    }

    async fn keyring_import(&mut self, dry_run: bool) -> Result<(), CliError> {
        if !dry_run && !self.json {
            self.ui.notice(
                "Reading gnome-keyring. A locked collection asks for its password in gnome-keyring's \
                 own prompt.",
            );
        }
        let report = reply_as!(
            self.call(Request::KeyringImport { dry_run }).await?,
            Reply::KeyringImport(r) => r,
            "keyring_import"
        );
        if self.json {
            self.emit_json(&report)?;
        } else {
            self.print(&keyring_report_text(&report))?;
        }
        // Conflicts and failures are not "all good" (owner, 2026-11-24: a `failed=0` read as
        // success hid 3 conflicts): a nonzero exit, `code::CONFLICT` when any item conflicts.
        if !report.dry_run && (report.conflicts > 0 || report.failed > 0) {
            return Err(CliError::ImportIncomplete {
                conflicts: report.conflicts,
                failed: report.failed,
            });
        }
        Ok(())
    }

    /// "Confirm it's you" for D73's owner-only keyring requests: the PIN or the master password.
    async fn keyring_owner(&mut self, pin: bool) -> Result<(), CliError> {
        if !pin {
            return self.owner_unlock().await;
        }
        let p = self.ui.secret("PIN: ")?;
        reply_as!(
            self.call(Request::QuickUnlock {
                pin: SecretField::from_secret_string(&p),
            })
            .await?,
            Reply::Status(_) => (),
            "unlock"
        );
        Ok(())
    }

    async fn keyring_claim(&mut self, dry_run: bool, yes: bool, pin: bool) -> Result<(), CliError> {
        let listing = reply_as!(
            self.call(Request::KeyringClaim { dry_run: true }).await?,
            Reply::KeyringClaim(r) => r,
            "keyring_claim"
        );
        if dry_run {
            if self.json {
                return self.emit_json(&listing);
            }
            return self.print(&keyring_claim_text(&listing));
        }
        if !self.json {
            self.print(&keyring_claim_text(&listing))?;
        }
        if !yes
            && !self.ask(&format!(
                "Claim \"{}\" as this device's ({}) own Keyring vault? Its apps will be served \
                 these items, and no other device's.",
                clean(&listing.vault_name),
                clean(&listing.device_name)
            ))?
        {
            return Err(CliError::Cancelled);
        }
        self.keyring_owner(pin).await?;
        if !self.json {
            self.ui
                .notice("Touch your security key to approve the claim.");
        }
        let r = reply_as!(
            self.call(Request::KeyringClaim { dry_run: false }).await?,
            Reply::KeyringClaim(r) => r,
            "keyring_claim"
        );
        if self.json {
            return self.emit_json(&r);
        }
        self.print(&format!(
            "Claimed: the vault is now \"{}\". Items that belong to another device: \
             `pvault keyring move <item> --to <device>`, `pvault keyring share <item>`, or \
             `pvault rm <item>`.\n",
            clean(&r.vault_name)
        ))
    }

    async fn keyring_move(&mut self, r: ItemRef, to: String, pin: bool) -> Result<(), CliError> {
        let item = self.resolve_item(&r).await?;
        if item.kind != pvault_native::ipc::kinds::KEYRING_SECRET {
            return Err(CliError::Usage(format!(
                "\"{}\" is not a keyring item",
                clean(&item.title)
            )));
        }
        self.keyring_owner(pin).await?;
        if !self.json {
            self.ui
                .notice("Touch your security key to approve the move.");
        }
        let reply = self
            .call(Request::KeyringMove {
                item: item.id.clone(),
                to,
            })
            .await?;
        let Reply::KeyringMoved {
            item: id,
            vault,
            vault_name,
            source_kept,
        } = reply
        else {
            return Err(CliError::UnexpectedReply("keyring_move"));
        };
        if self.json {
            return self.emit_json(&serde_json::json!({
                "item": id, "vault": vault, "vault_name": vault_name, "source_kept": source_kept,
            }));
        }
        if source_kept {
            return self.print(&format!(
                "Copied \"{}\" to \"{}\" (new id {id}), but the old copy couldn't be moved to \
                 the trash. WARNING: both copies exist now; remove the old one with \
                 `pvault rm {}`.\n",
                clean(&item.title),
                clean(&vault_name),
                item.id
            ));
        }
        self.print(&format!(
            "Moved \"{}\" to \"{}\" (new id {id}); the old copy is in the trash.\n",
            clean(&item.title),
            clean(&vault_name)
        ))
    }

    // --- devices, keys, fingerprint -------------------------------------------------------------

    async fn devices(&mut self, action: Option<DevicesCommand>) -> Result<(), CliError> {
        match action {
            Some(DevicesCommand::Revoke { id, yes }) => {
                if !yes && !self.ask(&format!("Revoke device {id}? It can't sync again."))? {
                    return Err(CliError::Cancelled);
                }
                let r = self
                    .call(Request::RevokeDevice {
                        device_id: id.clone(),
                    })
                    .await?;
                // A keyless account: the revoke waits its delay (crypto §26.3).
                if let Reply::ActionStarted(a) = r {
                    return self.print_action_started(&a);
                }
                reply_as!(r, Reply::Ok => (), "revoke_device");
                if self.json {
                    self.emit_json(&serde_json::json!({ "revoked": id }))
                } else {
                    self.print(&format!("Revoked {id}.\n"))
                }
            }
            Some(DevicesCommand::Rename { id, name }) => {
                let d = reply_as!(
                    self.call(Request::RenameDevice { device_id: id, name }).await?,
                    Reply::Devices(d) => d,
                    "rename_device"
                );
                self.print_devices(&d)
            }
            Some(DevicesCommand::UpgradeKey { yes }) => self.upgrade_device_key(yes).await,
            Some(DevicesCommand::EkFingerprint) => {
                let (hash_hex, fingerprint) = reply_as!(
                    self.call(Request::EkFingerprint).await?,
                    Reply::EkFingerprint { hash_hex, fingerprint } => (hash_hex, fingerprint),
                    "ek_fingerprint"
                );
                if self.json {
                    self.emit_json(&serde_json::json!({
                        "fingerprint": fingerprint,
                        "sha256": hash_hex,
                    }))
                } else {
                    self.print(&format!(
                        "TPM endorsement key fingerprint: {fingerprint}\n\
                         Full SHA-256 (for the server's EK allowlist): {hash_hex}\n"
                    ))
                }
            }
            None => {
                let d = reply_as!(self.call(Request::ListDevices).await?, Reply::Devices(d) => d, "list_devices");
                self.print_devices(&d)
            }
        }
    }

    /// `pvault device upgrade-key` (D74, crypto §25).
    async fn upgrade_device_key(&mut self, yes: bool) -> Result<(), CliError> {
        if !yes
            && !self.ask(
                "Move this device's key from software to the TPM? The device stays enrolled (same \
                 Keyring vault, settings and browser pairing). It needs a security key (PIN and \
                 touch). Your other devices get a notice.",
            )?
        {
            return Err(CliError::Cancelled);
        }
        // Owner-only request: "Confirm it's you" first, so it works however the vault was unlocked
        // (the D61 prompt or the desktop window leave this connection a non-owner). Master password
        // only: a device on a software key has no quick unlock.
        self.owner_unlock().await?;
        self.ui
            .notice("Insert a security key. You'll be asked for its PIN and a touch.");
        let r = self.call(Request::UpgradeDeviceKey).await?;
        if let Reply::ActionStarted(a) = r {
            return self.print_action_started(&a);
        }
        let (fingerprint, quick) = reply_as!(
            r,
            Reply::DeviceKeyUpgraded { fingerprint, quick_unlock_allowed } => (fingerprint, quick_unlock_allowed),
            "upgrade_device_key"
        );
        if self.json {
            return self.emit_json(&serde_json::json!({
                "key_fingerprint": fingerprint,
                "quick_unlock_allowed": quick,
            }));
        }
        let mut s = format!(
            "This device's key is in the TPM now (fingerprint {}).\n",
            clean(&fingerprint)
        );
        if quick {
            s += "Quick unlock can be turned on: `pvault quick-unlock enable` (asks for the master \
                  password and a PIN), or Settings → Quick unlock in pvault-desktop.\n";
        } else {
            s += "The server doesn't allow quick unlock for this device yet.\n";
        }
        self.print(&s)
    }

    fn print_devices(&mut self, d: &[DeviceView]) -> Result<(), CliError> {
        if self.json {
            return self.emit_json(d);
        }
        let rows: Vec<_> = d
            .iter()
            .map(|d| {
                let mut name = clean(&d.name);
                if d.current {
                    name.push_str(" (this device)");
                }
                vec![
                    name,
                    clean(&d.platform),
                    match d.hardware_key {
                        Some(true) => "TPM / hardware".to_owned(),
                        Some(false) => "software".to_owned(),
                        None => String::new(),
                    },
                    date_ms(d.created_ms),
                    d.last_seen_ms.map(date_ms).unwrap_or_default(),
                    d.id.clone(),
                ]
            })
            .collect();
        self.print(&table(
            &["NAME", "PLATFORM", "KEY", "ADDED", "LAST SEEN", "ID"],
            &rows,
        ))
    }

    async fn keys(&mut self, action: Option<KeysCommand>) -> Result<(), CliError> {
        let keys = match action {
            None => {
                reply_as!(self.call(Request::ListSecurityKeys).await?, Reply::SecurityKeys(k) => k, "list_security_keys")
            }
            Some(KeysCommand::Add { label }) => {
                self.ui
                    .notice("Insert the security key. You'll be asked for its PIN and a touch.");
                match self.call(Request::AddSecurityKey { label }).await? {
                    Reply::SecurityKeys(k) => k,
                    // A keyless account: the key becomes active after the delay (crypto §26.6).
                    Reply::ActionStarted(a) => return self.print_action_started(&a),
                    _ => return Err(CliError::UnexpectedReply("add_security_key")),
                }
            }
            Some(KeysCommand::Rm { id, yes }) => {
                if !yes && !self.ask(&format!("Remove security key {id}?"))? {
                    return Err(CliError::Cancelled);
                }
                reply_as!(
                    self.call(Request::RemoveSecurityKey { key_id: id }).await?,
                    Reply::SecurityKeys(k) => k,
                    "remove_security_key"
                )
            }
            Some(KeysCommand::Rename { id, label }) => reply_as!(
                self.call(Request::RenameSecurityKey { key_id: id, label }).await?,
                Reply::SecurityKeys(k) => k,
                "rename_security_key"
            ),
            Some(KeysCommand::MakeKeyless { id }) => return self.make_keyless(id).await,
            Some(KeysCommand::Confirm) => return self.confirm_keys().await,
        };
        if self.json {
            return self.emit_json(&keys);
        }
        let rows: Vec<_> = keys
            .iter()
            .map(|k| {
                vec![
                    clean(&k.label),
                    clean(&k.fingerprint),
                    date_ms(k.created_ms),
                    k.cert_level.as_deref().map(clean).unwrap_or_default(),
                    k.mds_no.map(|n| n.to_string()).unwrap_or_default(),
                    k.id.clone(),
                ]
            })
            .collect();
        let mut s = table(
            &["LABEL", "FINGERPRINT", "ADDED", "CERT", "MDS NO", "ID"],
            &rows,
        );
        // api.md §20.3: a compromise or REVOKED report for the key's model.
        for k in &keys {
            if let Some(flag) = &k.mds_flag {
                s += &format!(
                    "REPLACE THIS KEY (FIDO reports {}): \"{}\" ({})\n",
                    clean(flag),
                    clean(&k.label),
                    k.id
                );
            }
        }
        self.print(&s)
    }

    async fn fingerprint(&mut self) -> Result<(), CliError> {
        let (fp, seq) = reply_as!(
            self.call(Request::ForkFingerprint).await?,
            Reply::ForkFingerprint { fingerprint, seq } => (fingerprint, seq),
            "fork_fingerprint"
        );
        if self.json {
            return self.emit_json(&serde_json::json!({ "fingerprint": fp, "seq": seq }));
        }
        self.print(&format!(
            "{}\n(account head #{seq}; every device should show the same)\n",
            clean(&fp)
        ))
    }
}

/// Human text for a keyring import report (labels only; the report never holds secrets).
fn keyring_report_text(r: &KeyringImportReport) -> String {
    let mut s = String::new();
    if r.dry_run {
        s += "Dry run: nothing was written.\n";
    }
    let rows: Vec<_> = r
        .collections
        .iter()
        .map(|c| {
            let state = match &c.skipped {
                Some(why) => format!("skipped: {}", clean(why)),
                None if c.was_locked => "was locked".to_owned(),
                None => String::new(),
            };
            vec![clean(&c.label), c.items.to_string(), state]
        })
        .collect();
    s += &table(&["COLLECTION", "ITEMS", "NOTE"], &rows);
    for c in &r.collections {
        if c.item_labels.is_empty() {
            continue;
        }
        s += &format!("\n{}:\n", clean(&c.label));
        for l in &c.item_labels {
            s += &format!("  {}\n", clean(l));
        }
    }
    let total: u32 = r.collections.iter().map(|c| c.items).sum();
    if r.dry_run {
        s += &format!("\n{total} items would be imported into the Keyring vault.\n");
    } else {
        s += &format!(
            "\nKeyring import: {} created, {} updated, {} unchanged, {} duplicates, {} conflicts, {} failed.\n",
            r.created, r.updated, r.unchanged, r.duplicates, r.conflicts, r.failed
        );
        if r.conflicts > 0 {
            s += &format!(
                "\nWARNING: {} conflicts. These items are already in the Keyring vault with a \
                 DIFFERENT secret and were left unchanged. Stop here: don't switch off \
                 gnome-keyring until you have decided which copy is right \
                 (docs/linux-keyring-switch.md §2).\n",
                r.conflicts
            );
            for l in &r.conflict_labels {
                s += &format!("  {}\n", clean(l));
            }
        }
        if r.failed > 0 {
            s += &format!(
                "\nWARNING: {} items failed to import (journalctl --user -u pvault-daemon | grep \
                 'keyring import').\n",
                r.failed
            );
        }
    }
    s
}

/// D73: the claim's listing. Says plainly that items carry no device from before D73.
fn keyring_claim_text(r: &pvault_native::ipc::KeyringClaimReport) -> String {
    let mut s = format!(
        "Old Keyring vault \"{}\" ({} items), to become this device's ({}) own:\n",
        clean(&r.vault_name),
        r.items.len(),
        clean(&r.device_name)
    );
    let rows: Vec<_> = r
        .items
        .iter()
        .map(|i| {
            vec![
                clean(&i.label),
                date_ms(i64::try_from(i.created_ms).unwrap_or(i64::MAX)),
                date_ms(i64::try_from(i.modified_ms).unwrap_or(i64::MAX)),
                i.written_by
                    .as_deref()
                    .map_or_else(|| "?".to_owned(), clean),
                i.id.clone(),
            ]
        })
        .collect();
    s += &table(&["LABEL", "CREATED", "MODIFIED", "WRITTEN BY", "ID"], &rows);
    s += "\nItems written before D73 don't record which device wrote them (\"?\"), and an import \
          keeps the source item's dates, so this list can't tell which device imported an item. \
          To find another device's items, compare with `pvault keyring import --dry-run` on that \
          device (it lists its gnome-keyring labels).\n";
    s
}

fn new_field(label: &str, kind: &str, value: SecretField) -> FieldDraft {
    FieldDraft {
        id: None,
        label: label.into(),
        kind: kind.into(),
        value,
        keep: false,
    }
}

/// An unchanged field in an edit: concealed values stay on the daemon's side (`keep`).
fn keep_field(f: &FieldView) -> FieldDraft {
    if f.concealed {
        FieldDraft {
            id: Some(f.id.clone()),
            label: f.label.clone(),
            kind: f.kind.clone(),
            value: SecretField::from_slice(b""),
            keep: true,
        }
    } else {
        FieldDraft {
            id: Some(f.id.clone()),
            label: f.label.clone(),
            kind: f.kind.clone(),
            value: SecretField::from_str_copy(f.value.as_deref().unwrap_or("")),
            keep: false,
        }
    }
}

/// A vault by id or name (the Keyring vault too); with no name, the only vault other than the
/// daemon's Keyring vault (core's rule for a new item's default vault).
fn pick_vault(vaults: Vec<VaultSummary>, wanted: Option<&str>) -> Result<VaultSummary, CliError> {
    match wanted {
        Some(w) => {
            if let Some(v) = vaults.iter().find(|v| v.id == w) {
                return Ok(v.clone());
            }
            let m: Vec<_> = vaults
                .into_iter()
                .filter(|v| v.name.to_lowercase() == w.to_lowercase())
                .collect();
            match m.len() {
                0 => Err(CliError::NotFound(format!(
                    "no vault named \"{}\"",
                    clean(w)
                ))),
                1 => Ok(m.into_iter().next().expect("one")),
                _ => Err(CliError::Ambiguous {
                    what: format!("vault \"{}\"", clean(w)),
                    candidates: m
                        .iter()
                        .map(|v| format!("{}  {}", v.id, clean(&v.name)))
                        .collect(),
                }),
            }
        }
        None => match vaults.iter().filter(|v| !v.keyring).count() {
            1 => Ok(vaults.into_iter().find(|v| !v.keyring).expect("one")),
            0 if vaults.is_empty() => Err(CliError::NotFound("no vault".into())),
            _ => Err(CliError::Usage(format!(
                "choose a vault with --vault: {}",
                vaults
                    .iter()
                    .map(|v| clean(&v.name))
                    .collect::<Vec<_>>()
                    .join(", ")
            ))),
        },
    }
}

fn one_item(found: Vec<ItemSummary>, wanted: &str) -> Result<ItemSummary, CliError> {
    match found.len() {
        0 => Err(CliError::NotFound(format!(
            "no item matches \"{}\"",
            clean(wanted)
        ))),
        1 => Ok(found.into_iter().next().expect("one")),
        _ => Err(CliError::Ambiguous {
            what: format!("\"{}\"", clean(wanted)),
            candidates: found
                .iter()
                .map(|i| {
                    format!(
                        "{}  {}  {}",
                        i.id,
                        clean(&i.title),
                        clean(i.subtitle.as_deref().unwrap_or(""))
                    )
                })
                .collect(),
        }),
    }
}

/// Whether `f` is the built-in field `name`: the daemon reports a built-in field with its kinds
/// name as the id and a display type (`text`, `hidden`) as the kind; the kind is accepted too.
fn is_builtin(f: &FieldView, name: &str) -> bool {
    f.id == name || f.kind == name
}

/// The field to reveal or copy: by id, label (case-insensitive) or kind; by default the password,
/// else a note's body, else the only concealed field. Never the built-in `otp` (D112).
pub(crate) fn pick_field<'a>(
    view: &'a ItemView,
    wanted: Option<&str>,
) -> Result<&'a FieldView, CliError> {
    let fields = &view.fields;
    let found = match wanted {
        Some(w) => fields
            .iter()
            .find(|f| f.id == w)
            .or_else(|| {
                fields
                    .iter()
                    .find(|f| f.label.to_lowercase() == w.to_lowercase())
            })
            .or_else(|| fields.iter().find(|f| f.kind == w)),
        None => fields
            .iter()
            .find(|f| is_builtin(f, kinds::PASSWORD))
            .or_else(|| fields.iter().find(|f| is_builtin(f, kinds::NOTE_BODY)))
            .or_else(|| {
                let mut c = fields
                    .iter()
                    .filter(|f| f.concealed && !is_builtin(f, kinds::OTP));
                match (c.next(), c.next()) {
                    (Some(f), None) => Some(f),
                    _ => None,
                }
            }),
    };
    // Codes, never seeds (D112, TM-R61): the stored `otpauth://` URI is never printed or copied.
    if found.is_some_and(|f| is_builtin(f, kinds::OTP)) {
        return Err(CliError::Usage(
            "the seed of a one-time code is never shown; `pvault otp <item>` gives the current code"
                .into(),
        ));
    }
    found.ok_or_else(|| {
        let names: Vec<_> = fields.iter().map(|f| clean(&f.label)).collect();
        CliError::NotFound(match wanted {
            Some(w) => format!("no field \"{}\"; fields: {}", clean(w), names.join(", ")),
            None => format!("say which field: {}", names.join(", ")),
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(id: &str, label: &str, kind: &str, concealed: bool) -> FieldView {
        FieldView {
            id: id.into(),
            label: label.into(),
            kind: kind.into(),
            concealed,
            value: (!concealed).then(|| "shown".to_owned()),
        }
    }

    fn view(fields: Vec<FieldView>) -> ItemView {
        ItemView {
            summary: ItemSummary {
                sensitive: false,
                id: "i".into(),
                vault: "v".into(),
                kind: "login".into(),
                title: "T".into(),
                subtitle: None,
                urls: vec![],
                favorite: false,
                trashed: false,
                revision: 1,
                ..ItemSummary::default()
            },
            fields,
            attachments: vec![],
            field_corrections: Vec::new(),
        }
    }

    #[test]
    fn field_picking() {
        let v = view(vec![
            field("f1", "Username", "username", false),
            field("f2", "Password", "password", true),
            field("f3", "PIN", "hidden", true),
        ]);
        assert_eq!(pick_field(&v, None).unwrap().id, "f2");
        assert_eq!(pick_field(&v, Some("f3")).unwrap().id, "f3");
        assert_eq!(pick_field(&v, Some("pin")).unwrap().id, "f3");
        assert_eq!(pick_field(&v, Some("username")).unwrap().id, "f1");
        assert!(matches!(
            pick_field(&v, Some("nope")),
            Err(CliError::NotFound(_))
        ));
        let v = view(vec![
            field("a", "A", "hidden", true),
            field("b", "B", "hidden", true),
        ]);
        assert!(pick_field(&v, None).is_err());
        let v = view(vec![
            field("a", "A", "hidden", true),
            field("b", "B", "text", false),
        ]);
        assert_eq!(pick_field(&v, None).unwrap().id, "a");
        // The real daemon's shape: built-in fields carry their name as the id and a display
        // type as the kind (backend/items.rs); the password still wins over an OTP seed.
        let v = view(vec![
            field("username", "Username", "text", false),
            field("password", "Password", "hidden", true),
            field("otp", "One-time code", "otp", true),
        ]);
        assert_eq!(pick_field(&v, None).unwrap().id, "password");
        // D112: the seed is never picked, by id, label or kind, nor as the only concealed field.
        for w in ["otp", "one-time code"] {
            assert!(matches!(pick_field(&v, Some(w)), Err(CliError::Usage(_))));
        }
        let v = view(vec![
            field("username", "Username", "text", false),
            field("otp", "One-time code", "otp", true),
        ]);
        assert!(matches!(pick_field(&v, None), Err(CliError::NotFound(_))));
    }

    #[test]
    fn vault_picking() {
        let vault = |id: &str, name: &str, keyring: bool| VaultSummary {
            id: id.into(),
            name: name.into(),
            items: 1,
            keyring,
            keyring_role: None,
            trash_retention_days: None,
        };
        let vs = vec![vault("v1", "Personal", false), vault("v2", "Keyring", true)];
        assert_eq!(pick_vault(vs.clone(), Some("keyring")).unwrap().id, "v2");
        assert_eq!(pick_vault(vs.clone(), Some("v1")).unwrap().id, "v1");
        assert!(matches!(
            pick_vault(vs.clone(), Some("x")),
            Err(CliError::NotFound(_))
        ));
        // A new item's default skips the daemon's Keyring vault (owner bug 2026-11-18).
        assert_eq!(pick_vault(vs.clone(), None).unwrap().id, "v1");
        assert_eq!(pick_vault(vs[..1].to_vec(), None).unwrap().id, "v1");
        let mut three = vs.clone();
        three.push(vault("v3", "Work", false));
        assert!(matches!(pick_vault(three, None), Err(CliError::Usage(_))));
        assert!(matches!(
            pick_vault(vs[1..].to_vec(), None),
            Err(CliError::Usage(_))
        ));
        assert!(matches!(
            pick_vault(Vec::new(), None),
            Err(CliError::NotFound(_))
        ));
    }

    #[test]
    fn keep_field_never_carries_concealed_values() {
        let d = keep_field(&field("p", "Password", "password", true));
        assert!(d.keep && d.value.is_empty());
        let d = keep_field(&field("u", "Username", "username", false));
        assert!(!d.keep && d.value.expose_str() == Some("shown"));
    }
}
