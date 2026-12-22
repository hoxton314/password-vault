//! The PC's own encrypted copy of the vault (D119 phase 2, `docs/spec/rescue.md` §7).
//!
//! While the vault is unlocked and the copy is on, a background step ([`step`]) writes a new one
//! whenever a verified head moved, the file is missing or changed, or the last one is a day old. The
//! core reads the account again as a new device would and opens it once
//! ([`rescue_snapshot`](pvault_core::client::Client::rescue_snapshot)), the `age` program encrypts it
//! to the owner's recipients, and it replaces the old file. What reaches the disk is `age` around the
//! ciphertext and manifests the server has anyway; no plaintext and no key.
//!
//! - **Recipients are the setting to protect:** somebody who can add their own gets every item's
//!   ciphertext and can guess the master password offline. Setting them asks for the master password
//!   again, and they are kept in a `KEK`-tagged file ([`super::local_tags`]): other code of the same
//!   user can't write one that is accepted.
//! - **`age` is started by its full path** ([`AGE`]) with an empty environment.
//! - **A copy that stops being updated must be noticed:** [`RescueNotice`], at most once per unlock.

use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use pvault_core::client::{HeadFingerprints, RESCUE_COPY_MAX_BYTES, RescueCopy, RescueSnapshot};
use pvault_native::ipc::{
    ErrorCode, IpcError, RescueCopyState, RescueCopyView, SettingChange, text::clean,
};
use pvault_native::rescue_copy::{
    COPY_FILE, IDENTITY_FILE, YubiKeyIdentities, combine, needs_plugin, short,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::sync::broadcast;

use super::DaemonTransport;
use super::errors::{bad, internal, is_chain_error};
use super::local_tags::Tagged;
use super::store::Store;
use super::vault::{Vault, now_ms};
use crate::daemon::{BoxedStep, Prompter};

/// The settings (recipients, and what the last copy holds), `KEK`-tagged.
pub(crate) const CONF_FILE: &str = "rescue-copy.conf";

/// Where the `age` program may be: directories only root writes to, never `$PATH`.
const AGE: [&str; 2] = ["/usr/bin/age", "/usr/local/bin/age"];
/// The `PATH` it gets, for its plugins.
const AGE_PATH: &str = "/usr/bin:/usr/local/bin";
const AGE_MAGIC: &[u8] = b"age-encryption.org/v1\n";

/// A copy is written again after this long even if nothing changed, so that its date says something.
const MAX_AGE_MS: u64 = 24 * 3600 * 1000;
/// The owner is told when the last good copy is older than this and new ones fail.
const STALE_MS: u64 = 3 * MAX_AGE_MS;
/// Shortest gap between two copies in one unlock, and per MiB of the last one: a copy reads the whole
/// vault again.
const MIN_GAP: Duration = Duration::from_secs(60);
/// Wait after a failure; doubled after each further one, up to [`MAX_RETRY`].
const RETRY: Duration = Duration::from_secs(5 * 60);
const MAX_RETRY: Duration = Duration::from_secs(4 * 3600);
/// Longest read from the server, and longest run of `age`.
const TIMEOUT: Duration = Duration::from_secs(60);
/// Most of `age`'s messages kept.
const MAX_STDERR: u64 = 4096;

/// What the owner should know about the copy. Carries nothing about the vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RescueNotice {
    /// It isn't updated any more until it is turned on again.
    NeedsTurningOn,
    /// New copies have been failing; when the last good one was made (ms), if there is one.
    Failing(Option<u64>),
}

/// Whether this build can keep a copy (other systems: not built).
fn supported() -> bool {
    cfg!(target_os = "linux")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Conf {
    recipients: Vec<String>,
    last: Option<Last>,
}

/// The last copy written.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Last {
    /// The heads in it ([`heads_line`]).
    heads: String,
    /// SHA-256 of the file.
    sha256: String,
    at_ms: u64,
}

impl Conf {
    /// Whether a new copy is needed.
    fn due(&self, heads: &str, now_ms: u64) -> bool {
        self.last
            .as_ref()
            // `abs_diff`: a clock that was set back must not stop the copies.
            .is_none_or(|l| l.heads != heads || now_ms.abs_diff(l.at_ms) >= MAX_AGE_MS)
    }
}

#[derive(Debug, Clone, Default)]
enum Setting {
    #[default]
    NotRead,
    Off,
    Refused,
    On(Conf),
}

/// The copy's state for one unlock (RAM only).
#[derive(Debug, Default)]
pub(crate) struct RescueRam(Mutex<State>);

#[derive(Debug, Default)]
struct State {
    setting: Setting,
    /// Changes with the setting: a copy made for an earlier one isn't kept.
    turn: u64,
    /// The device signs out: nothing is kept any more.
    stopped: bool,
    /// Numbers the copies in the order they were begun, and the newest one kept.
    begun: u64,
    kept: u64,
    /// A step is running.
    running: bool,
    /// The file was compared with [`Last::sha256`] in this unlock.
    checked: bool,
    next: Option<Instant>,
    error: Option<String>,
    failures: u32,
    noticed: bool,
}

impl RescueRam {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Runs `f` while no copy or setting is being written (the tag key changes).
    pub(crate) fn hold<R>(&self, f: impl FnOnce() -> R) -> R {
        let _state = self.lock();
        f()
    }

    /// Nothing is written any more by this vault (the device signs out).
    pub(crate) fn stop(&self) {
        let mut s = self.lock();
        s.turn += 1;
        s.stopped = true;
        s.setting = Setting::Off;
    }
}

impl State {
    fn begin(&mut self) -> u64 {
        self.begun += 1;
        self.begun
    }

    /// Reads the setting once per unlock.
    fn load(&mut self, store: &Store) -> &Setting {
        if matches!(self.setting, Setting::NotRead) {
            self.setting = match store.load_tagged(CONF_FILE) {
                Ok(Tagged::Valid(body)) => match serde_json::from_slice(&body) {
                    Ok(conf) => Setting::On(conf),
                    Err(_) => Setting::Refused,
                },
                Ok(Tagged::Refused(why)) => {
                    tracing::warn!(reason = why, "the rescue copy's settings are refused");
                    Setting::Refused
                }
                // A copy without its settings: somebody or something removed them.
                Ok(Tagged::Absent) if store.has_data_file(COPY_FILE) => Setting::Refused,
                Ok(Tagged::Absent) => Setting::Off,
                Ok(Tagged::Locked) => Setting::NotRead,
                Err(e) => {
                    // Not "off": the owner would never hear that the copy is no longer updated.
                    tracing::warn!(error = %e, "the rescue copy's settings can't be read");
                    Setting::Refused
                }
            };
        }
        &self.setting
    }

    fn failed(&mut self, e: &IpcError) {
        tracing::warn!(code = ?e.code, "the rescue copy wasn't written");
        self.error = Some(clean(&e.message));
        let wait = RETRY.saturating_mul(1 << self.failures.min(10));
        self.next = Instant::now().checked_add(wait.min(MAX_RETRY));
        self.failures += 1;
    }

    /// The notice that is due now, if none was given in this unlock.
    fn notice(&mut self, now_ms: u64) -> Option<RescueNotice> {
        let n = match &self.setting {
            Setting::Refused => RescueNotice::NeedsTurningOn,
            // The first one counts: a PC that locks soon after each unlock never gets to a second.
            Setting::On(c) if self.failures > 0 => {
                let last = c.last.as_ref().map(|l| l.at_ms);
                if last.is_some_and(|at| now_ms.abs_diff(at) < STALE_MS) {
                    return None;
                }
                RescueNotice::Failing(last)
            }
            _ => return None,
        };
        (!std::mem::replace(&mut self.noticed, true)).then_some(n)
    }
}

/// The verified heads as one line: what a copy is compared by.
fn heads_line(h: &HeadFingerprints) -> String {
    use std::fmt::Write as _;
    let mut s = h.account.to_string();
    for (id, v) in &h.vaults {
        let _ = write!(s, "; {id} {v}");
    }
    s
}

fn sha256(b: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(b))
}

// --- making a copy -------------------------------------------------------------------------------

struct Made {
    file: Vec<u8>,
    last: Last,
}

/// Reads, checks and encrypts the account as it is now.
async fn make<T: DaemonTransport>(
    vault: &Vault<T>,
    recipients: &[String],
) -> Result<Made, IpcError> {
    let age = age_program()?;
    let (snapshot, heads) = read(vault).await?;
    let at_ms = now_ms();
    let plain = RescueCopy {
        made_at_ms: at_ms,
        snapshot,
    }
    .encode();
    if plain.len() > RESCUE_COPY_MAX_BYTES {
        return Err(internal("the vault is too large for a rescue copy"));
    }
    let file = encrypt(age, recipients, &plain).await?;
    Ok(Made {
        last: Last {
            heads,
            sha256: sha256(&file),
            at_ms,
        },
        file,
    })
}

async fn read<T: DaemonTransport>(vault: &Vault<T>) -> Result<(RescueSnapshot, String), IpcError> {
    for _ in 0..3 {
        {
            let mut c = vault.client().await;
            vault.ensure_live()?;
            // Before the time limit: a token refresh that is cut off loses the session.
            if let Err(e) = c.ensure_fresh().await {
                return Err(vault.note_error(&c, &e).await);
            }
            let read = tokio::time::timeout(TIMEOUT, c.rescue_snapshot())
                .await
                .map_err(|_| {
                    IpcError::new(ErrorCode::Timeout, "the server did not answer in time")
                })?;
            match read {
                Ok(Some(s)) => {
                    let heads = c.head_fingerprints().map_err(|e| super::errors::ipc(&e))?;
                    return Ok((s, heads_line(&heads)));
                }
                Ok(None) => {}
                // Reads around another device's writes don't fit together. If something is really
                // wrong with the chain, the sync below finds and reports it.
                Err(e) if is_chain_error(&e) => {}
                Err(e) => return Err(vault.note_error(&c, &e).await),
            }
        }
        // Another device wrote since the last sync, or while this one read.
        vault.sync().await?;
    }
    Err(IpcError::new(
        ErrorCode::Busy,
        "the vault kept changing while it was copied",
    ))
}

fn age_program() -> Result<&'static Path, IpcError> {
    if !supported() {
        return Err(IpcError::new(
            ErrorCode::Unsupported,
            "the rescue copy isn't available on this system yet",
        ));
    }
    AGE.iter()
        .map(Path::new)
        .find(|p| p.is_file())
        .ok_or_else(|| {
            IpcError::new(
                ErrorCode::NotFound,
                "the age program isn't installed in /usr/bin (install the package `age`)",
            )
        })
}

/// Runs `age --encrypt`: `plain` in through a pipe, the file out through another.
async fn encrypt(age: &Path, recipients: &[String], plain: &[u8]) -> Result<Vec<u8>, IpcError> {
    let failed = |what: &str| internal(format!("age could not encrypt the copy: {what}"));
    let mut cmd = tokio::process::Command::new(age);
    cmd.arg("--encrypt");
    for r in recipients {
        cmd.arg("--recipient").arg(r);
    }
    let mut child = cmd
        .env_clear()
        .env("PATH", AGE_PATH)
        .current_dir("/")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| failed(&e.to_string()))?;
    let (Some(mut stdin), Some(stdout), Some(stderr)) =
        (child.stdin.take(), child.stdout.take(), child.stderr.take())
    else {
        return Err(failed("no pipes"));
    };
    let work = async {
        let feed = async move {
            // `age` that gave up early closes the pipe; its exit status says why.
            let _ = stdin.write_all(plain).await;
            let _ = stdin.shutdown().await;
        };
        let ((), file, messages) = tokio::join!(feed, read_all(stdout), read_messages(stderr));
        let status = child.wait().await.map_err(|e| failed(&e.to_string()))?;
        if !status.success() {
            return Err(failed(&messages));
        }
        file.map_err(|e| failed(&e.to_string()))
    };
    let file = tokio::time::timeout(TIMEOUT, work)
        .await
        .map_err(|_| failed("it did not finish"))??;
    if !file.starts_with(AGE_MAGIC) || file.len() <= plain.len() {
        return Err(failed("its output isn't a complete age file"));
    }
    Ok(file)
}

async fn read_all(mut r: impl AsyncRead + Unpin) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    r.read_to_end(&mut out).await?;
    Ok(out)
}

/// `age`'s messages on one line, shortened. The rest is read and dropped, so `age` never waits.
async fn read_messages(mut r: impl AsyncRead + Unpin) -> String {
    let mut out = Vec::new();
    let _ = (&mut r).take(MAX_STDERR).read_to_end(&mut out).await;
    let _ = tokio::io::copy(&mut r, &mut tokio::io::sink()).await;
    let text = String::from_utf8_lossy(&out);
    let lines: Vec<_> = text
        .lines()
        .map(str::trim)
        // Its advice to report an unexpected error doesn't help here.
        .filter(|l| !l.is_empty() && !l.contains("report unexpected"))
        .collect();
    clean(&lines.join(" "))
}

// --- keeping it ----------------------------------------------------------------------------------

/// Clears [`State::running`] when the step ends or is dropped.
struct Running<T: DaemonTransport>(Arc<Vault<T>>);

impl<T: DaemonTransport> Drop for Running<T> {
    fn drop(&mut self) {
        self.0.rescue.lock().running = false;
    }
}

/// The background step, if there is something to do.
pub(crate) fn step<T: DaemonTransport>(
    vault: &Arc<Vault<T>>,
    notices: &broadcast::Sender<RescueNotice>,
) -> Option<BoxedStep> {
    if !supported() || vault.is_dead() {
        return None;
    }
    let heads = heads_line(&vault.heads()?);
    let mut s = vault.rescue.lock();
    if s.running || s.next.is_some_and(|at| Instant::now() < at) {
        return None;
    }
    let conf = match s.load(vault.store()) {
        Setting::On(c) => c.clone(),
        Setting::Refused => {
            if let Some(n) = s.notice(now_ms()) {
                let _ = notices.send(n);
            }
            return None;
        }
        Setting::Off | Setting::NotRead => return None,
    };
    // The whole file once per unlock, that it is there every time.
    let checked = s.checked && vault.store().has_data_file(COPY_FILE);
    if checked && !conf.due(&heads, now_ms()) {
        return None;
    }
    s.running = true;
    let turn = s.turn;
    let number = s.begin();
    drop(s);
    let running = Running(vault.clone());
    let notices = notices.clone();
    Some(Box::pin(async move {
        let vault = &running.0;
        if !checked {
            let ok = intact(vault.store(), &conf);
            let mut s = vault.rescue.lock();
            if s.turn != turn {
                return;
            }
            s.checked = true;
            if !ok && let Setting::On(c) = &mut s.setting {
                c.last = None;
            }
            if ok && !conf.due(&heads, now_ms()) {
                return;
            }
        }
        let made = make(vault, &conf.recipients).await;
        let mut s = vault.rescue.lock();
        if s.turn != turn || s.kept > number || vault.is_dead() {
            return;
        }
        if let Err(e) = made.and_then(|m| s.keep(vault.store(), conf.recipients, m, number)) {
            s.failed(&e);
            if let Some(n) = s.notice(now_ms()) {
                let _ = notices.send(n);
            }
        }
    }))
}

/// The wait after a copy of `bytes`.
fn gap(bytes: usize) -> Duration {
    MIN_GAP.saturating_mul(u32::try_from(bytes >> 20).unwrap_or(u32::MAX).max(1))
}

/// Whether the file is the one written last.
fn intact(store: &Store, conf: &Conf) -> bool {
    match (store.load_data_file(COPY_FILE), &conf.last) {
        (Ok(Some(b)), Some(l)) => sha256(&b) == l.sha256,
        _ => false,
    }
}

impl State {
    /// Replaces the copy, then its settings.
    fn keep(
        &mut self,
        store: &Store,
        recipients: Vec<String>,
        made: Made,
        number: u64,
    ) -> Result<(), IpcError> {
        if self.stopped {
            return Err(IpcError::new(ErrorCode::Locked, "the device signs out"));
        }
        let conf = Conf {
            recipients,
            last: Some(made.last),
        };
        let body = serde_json::to_vec(&conf).map_err(|_| internal("rescue copy settings"))?;
        store
            .save_data_file(COPY_FILE, &made.file)
            .map_err(|e| internal(e.to_string()))?;
        if !store
            .save_tagged(CONF_FILE, &body)
            .map_err(|e| internal(e.to_string()))?
        {
            return Err(IpcError::new(ErrorCode::Locked, "the vault locked"));
        }
        self.setting = Setting::On(conf);
        self.checked = true;
        self.error = None;
        self.failures = 0;
        self.kept = number;
        self.next = Instant::now().checked_add(gap(made.file.len()));
        Ok(())
    }
}

// --- requests ------------------------------------------------------------------------------------

/// [`Request::RescueCopyStatus`](pvault_native::ipc::Request::RescueCopyStatus).
pub(crate) fn status<T: DaemonTransport>(vault: &Vault<T>) -> RescueCopyView {
    let heads = vault.heads().map(|h| heads_line(&h));
    let mut s = vault.rescue.lock();
    let mut v = RescueCopyView {
        path: vault.store().data_path(COPY_FILE).display().to_string(),
        ..RescueCopyView::default()
    };
    if !supported() {
        v.state = RescueCopyState::Unsupported;
        return v;
    }
    match s.load(vault.store()) {
        Setting::On(c) => {
            v.state = RescueCopyState::On;
            v.recipients.clone_from(&c.recipients);
            v.made_ms = c.last.as_ref().map(|l| l.at_ms);
            v.outdated = !vault.store().has_data_file(COPY_FILE)
                || c.last
                    .as_ref()
                    .is_none_or(|l| Some(&l.heads) != heads.as_ref());
            v.error.clone_from(&s.error);
        }
        Setting::Refused => v.state = RescueCopyState::NeedsTurningOn,
        Setting::Off | Setting::NotRead => {}
    }
    v
}

/// [`Request::RescueCopyOn`](pvault_native::ipc::Request::RescueCopyOn): the master password, a first
/// copy, and only then the setting.
pub(crate) async fn turn_on<T: DaemonTransport>(
    vault: &Vault<T>,
    prompts: &Prompter,
    given: &[String],
    identity: Option<&str>,
) -> Result<RescueCopyView, IpcError> {
    age_program()?;
    let yubikeys = identity
        .map(YubiKeyIdentities::parse)
        .transpose()
        .map_err(|e| bad(e.to_string()))?;
    let recipients = combine(given, yubikeys.as_ref()).map_err(|e| bad(e.to_string()))?;
    let rows = key_rows(&status(vault).recipients, &recipients);
    vault
        .confirm_mp_showing(
            prompts,
            "keep an encrypted rescue copy of the vault on this computer",
            rows,
        )
        .await?;
    let (turn, number) = {
        let mut s = vault.rescue.lock();
        (s.turn, s.begin())
    };
    let made = make(vault, &recipients).await?;
    let store = vault.store();
    {
        let mut s = vault.rescue.lock();
        vault.ensure_live()?;
        if s.turn != turn {
            return Err(changed_meanwhile());
        }
        s.turn += 1;
        let io = |e: super::StoreError| internal(e.to_string());
        let old = [COPY_FILE, IDENTITY_FILE].map(|f| (f, store.load_data_file(f)));
        let done = match &yubikeys {
            Some(y) => store.save_data_file(IDENTITY_FILE, y.to_file().as_bytes()),
            None => store.remove_data_file(IDENTITY_FILE),
        }
        .map_err(io)
        .and_then(|()| s.keep(store, recipients, made, number));
        if let Err(e) = done {
            // All or nothing: the earlier copy still opens with its own keys.
            for (f, was) in old {
                let _ = match was {
                    Ok(Some(b)) => store.save_data_file(f, &b),
                    Ok(None) => store.remove_data_file(f),
                    Err(_) => Ok(()),
                };
            }
            return Err(e);
        }
        s.noticed = false;
    }
    tracing::info!("the rescue copy is on");
    Ok(status(vault))
}

fn changed_meanwhile() -> IpcError {
    IpcError::new(
        ErrorCode::Conflict,
        "the rescue copy's settings changed meanwhile",
    )
}

/// The prompt's rows: every key that will open the copy, and every one that no longer will.
fn key_rows(before: &[String], after: &[String]) -> Vec<SettingChange> {
    let row = |r: &String, from: String, to: String| SettingChange {
        label: if needs_plugin(r) || r.starts_with("age1tag") {
            "YubiKey that opens the copy".into()
        } else {
            "Key that opens the copy".into()
        },
        from,
        to,
    };
    after
        .iter()
        .map(|r| {
            let from = if before.contains(r) {
                short(r)
            } else {
                "none".into()
            };
            row(r, from, short(r))
        })
        .chain(
            before
                .iter()
                .filter(|r| !after.contains(r))
                .map(|r| row(r, short(r), "removed".into())),
        )
        .collect()
}

/// [`Request::RescueCopyNow`](pvault_native::ipc::Request::RescueCopyNow).
pub(crate) async fn write_now<T: DaemonTransport>(
    vault: &Vault<T>,
) -> Result<RescueCopyView, IpcError> {
    let (recipients, turn, number) = {
        let mut s = vault.rescue.lock();
        match s.load(vault.store()) {
            Setting::On(c) => {
                let recipients = c.recipients.clone();
                (recipients, s.turn, s.begin())
            }
            Setting::Refused => {
                return Err(bad("the rescue copy must be turned on again first"));
            }
            Setting::Off | Setting::NotRead => return Err(bad("the rescue copy is off")),
        }
    };
    let made = make(vault, &recipients).await;
    {
        let mut s = vault.rescue.lock();
        vault.ensure_live()?;
        if s.turn != turn {
            return Err(changed_meanwhile());
        }
        // A copy begun later is there already: this one must not replace it.
        if s.kept < number
            && let Err(e) = made.and_then(|m| s.keep(vault.store(), recipients, m, number))
        {
            s.failed(&e);
            return Err(e);
        }
    }
    Ok(status(vault))
}

/// [`Request::RescueCopyOff`](pvault_native::ipc::Request::RescueCopyOff).
pub(crate) fn turn_off<T: DaemonTransport>(vault: &Vault<T>) -> Result<(), IpcError> {
    let mut s = vault.rescue.lock();
    s.turn += 1;
    // The settings last: a copy without settings is reported, not forgotten.
    for f in [COPY_FILE, IDENTITY_FILE, CONF_FILE] {
        vault
            .store()
            .remove_data_file(f)
            .map_err(|e| internal(e.to_string()))?;
    }
    s.setting = Setting::Off;
    s.error = None;
    s.failures = 0;
    tracing::info!("the rescue copy is off");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conf(at_ms: u64) -> Conf {
        Conf {
            recipients: vec!["r".into()],
            last: Some(Last {
                heads: "h".into(),
                sha256: sha256(b"file"),
                at_ms,
            }),
        }
    }

    #[test]
    fn when_a_copy_is_due() {
        let t = 100 * MAX_AGE_MS;
        assert!(!conf(t).due("h", t));
        assert!(!conf(t).due("h", t + MAX_AGE_MS - 1));
        assert!(conf(t).due("h", t + MAX_AGE_MS));
        assert!(conf(t).due("other", t));
        // The clock was set back.
        assert!(conf(t).due("h", t - MAX_AGE_MS));
        let none = Conf {
            last: None,
            ..conf(t)
        };
        assert!(none.due("h", t));
    }

    #[test]
    fn failures_are_told_once_and_only_when_the_copy_is_old() {
        let t = 100 * MAX_AGE_MS;
        let e = internal("x");
        let mut s = State {
            setting: Setting::On(conf(t)),
            ..State::default()
        };
        assert_eq!(s.notice(t + STALE_MS), None);
        s.failed(&e);
        assert_eq!(s.notice(t + STALE_MS - 1), None);
        assert_eq!(s.notice(t + STALE_MS), Some(RescueNotice::Failing(Some(t))));
        assert_eq!(s.notice(t + STALE_MS), None);
        let mut s = State {
            setting: Setting::Refused,
            ..State::default()
        };
        assert_eq!(s.notice(t), Some(RescueNotice::NeedsTurningOn));
        assert_eq!(s.notice(t), None);
    }

    #[test]
    fn waits_grow_with_the_size_and_with_failures() {
        assert_eq!(gap(10), MIN_GAP);
        assert_eq!(gap(75 << 20), MIN_GAP * 75);
        let mut s = State::default();
        for want in [RETRY, RETRY * 2, RETRY * 4] {
            let before = Instant::now();
            s.failed(&internal("x"));
            let wait = s.next.unwrap() - before;
            assert!(wait >= want && wait < want + RETRY / 2, "{wait:?}");
        }
        for _ in 0..40 {
            s.failed(&internal("x"));
        }
        assert!(s.next.unwrap() <= Instant::now() + MAX_RETRY);
    }

    #[test]
    fn the_prompt_names_new_kept_and_removed_keys() {
        let k = |s: &str| s.to_owned();
        let rows = key_rows(&[k("age1a"), k("age1tag1b")], &[k("age1a"), k("age1c")]);
        let rows: Vec<_> = rows
            .iter()
            .map(|r| (r.label.as_str(), r.from.as_str(), r.to.as_str()))
            .collect();
        assert_eq!(
            rows,
            [
                ("Key that opens the copy", "age1a", "age1a"),
                ("Key that opens the copy", "none", "age1c"),
                ("YubiKey that opens the copy", "age1tag1b", "removed"),
            ]
        );
    }

    #[test]
    fn nothing_is_kept_after_a_sign_out() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::new(tmp.path().join("d"), tmp.path().join("r"));
        let ram = RescueRam::default();
        ram.stop();
        let made = Made {
            file: b"file".to_vec(),
            last: conf(0).last.unwrap(),
        };
        assert!(ram.lock().keep(&store, vec![], made, 1).is_err());
        assert!(!store.has_data_file(COPY_FILE));
    }

    #[test]
    fn a_changed_file_is_noticed() {
        let tmp = tempfile::tempdir().unwrap();
        let s = Store::new(tmp.path().join("d"), tmp.path().join("r"));
        assert!(!intact(&s, &conf(0)));
        s.save_data_file(COPY_FILE, b"file").unwrap();
        assert!(intact(&s, &conf(0)));
        s.save_data_file(COPY_FILE, b"another").unwrap();
        assert!(!intact(&s, &conf(0)));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_program_must_succeed_and_give_an_age_file() {
        // Programs that take `--encrypt` as an unknown option, or ignore it.
        for p in [
            "/usr/bin/false",
            "/usr/bin/true",
            "/usr/bin/echo",
            "/nowhere/age",
        ] {
            let e = encrypt(Path::new(p), &["r".into()], b"plain").await;
            assert!(e.is_err(), "{p}");
        }
    }
}
