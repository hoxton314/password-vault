//! "Fill the app that asks" (PLAN §4 Linux, url-matching §7.5, TM-R40, TM-R46): the daemon side.
//!
//! `pvault-picker` (a hotkey) asks [`FillService::begin`] to record the compositor's active window,
//! lets the user search items **by name** (never by window title), and sends the pick to
//! [`FillService::commit`]. The daemon then types the value itself through a Wayland virtual
//! keyboard. **The value never crosses IPC**: the picker gets titles and usernames only, so a fill
//! is not a reveal to a calling process.
//!
//! Commit, in order:
//! 1. The recorded target must still exist in this service (one use, expires after
//!    [`FillPolicy::target_ttl`]).
//! 2. The approval of [`FillPolicy::approval`] (a YubiKey touch by default, TM-R40): any same-uid
//!    process can send `FillCommit`, and it can also make its own window the active one, so the
//!    touch is what stops a script from having secrets typed into a window it reads.
//! 3. The value is resolved (D24 re-auth for sensitive items happens there, in the backend).
//! 4. After a short settle time (the picker drops its keyboard grab), the target must be the active
//!    window again within [`FillPolicy::focus_wait`]. Then, while typing (P3B-6, P3B-7):
//!    - before each keymap chunk: the active window **and** the layer surfaces (no layer mapped
//!      on the top/overlay level since the hotkey, nothing foreign on the overlay level: a layer
//!      surface can hold the keyboard while `activewindow` still names the target);
//!    - before **every key press**: the active window again (one IPC round trip), plus
//!    - Hyprland's event socket: an `activewindowv2` for another window, an `openlayer` or a
//!      `focusedmon` during typing aborts at the next key.
//!
//!    Any change aborts with [`ErrorCode::FillTargetChanged`] and nothing more is typed.
//! 5. Typing: a keymap made for the value (no user layout, no dead keys), never Enter.
//!
//! What this protects against: accidents (a notification, a focus-stealing window, a launcher).
//! **Not** against same-uid code, which can fake Hyprland's IPC socket before the daemon starts,
//! or win a race between a check and a key press. The YubiKey touch protects *which value* is
//! typed, the prompt names *where* (class, title, pid and exe, all hints); the touch is the
//! boundary (TM-R40, C-6).
//!
//! Approvals go through the daemon-wide [`approval_gate`](crate::bridge::approval_gate): one
//! touch prompt at a time across the Secret Service, the ssh-agent and fill (P3B-8). A lock while
//! an approval waits or runs cancels the fill (TM-R19).
//!
//! The approver and the value source are traits the backend implements ([`FillApprover`],
//! [`FillValues`]); the compositor and the keyboard are traits too, so everything here runs in
//! tests without Wayland or Hyprland.

pub mod hyprland;
pub mod keymap;
pub mod vkbd;

use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use pvault_core::secret::SecretString;
use pvault_native::ipc::{ErrorCode, FillTargetView, FillWhat, IpcError, ItemView, kinds};

pub use hyprland::{Compositor, FocusWatch, Hyprland, LayerInfo, WindowInfo};
pub use keymap::{PlanError, Segment};
pub use vkbd::{KeyboardFactory, VirtualKeyboard, WaylandKeyboards};

/// Why a fill failed (local side).
#[derive(Debug, thiserror::Error)]
pub enum FillError {
    /// No supported compositor in the daemon's environment.
    #[error("no compositor: {0}")]
    NoCompositor(&'static str),
    /// Talking to the compositor failed.
    #[error("{0}")]
    Compositor(String),
    /// The virtual keyboard failed.
    #[error("{0}")]
    Keyboard(String),
    /// No window has focus.
    #[error("no window has keyboard focus")]
    NoActiveWindow,
    /// The target is no longer the active window.
    #[error("the window to type into is no longer active; nothing more was typed")]
    TargetChanged,
    /// A layer surface (an overlay, launcher, notification) may hold the keyboard.
    #[error(
        "a layer surface ({0}) is open over the window and may take the keystrokes; close it and \
         press the hotkey again. Nothing more was typed"
    )]
    LayerOpen(String),
    /// The vault locked during the fill.
    #[error("the vault locked; nothing was typed")]
    Locked,
    /// The value can't be typed.
    #[error("{0}")]
    Plan(#[from] PlanError),
}

impl From<FillError> for IpcError {
    fn from(e: FillError) -> Self {
        let code = match &e {
            FillError::TargetChanged | FillError::LayerOpen(_) => ErrorCode::FillTargetChanged,
            FillError::Locked => ErrorCode::Locked,
            FillError::NoActiveWindow => ErrorCode::NotFound,
            FillError::Plan(_) => ErrorCode::BadRequest,
            FillError::NoCompositor(_) => ErrorCode::Unsupported,
            FillError::Compositor(_) | FillError::Keyboard(_) => ErrorCode::Internal,
        };
        IpcError::new(code, e.to_string())
    }
}

/// When a hotkey fill needs a YubiKey touch (TM-R40, D46).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FillApproval {
    /// Every fill (default; TM-R40 as written).
    #[default]
    EveryFill,
    /// The first fill after each unlock (like D46's "once per unlock" for ssh keys).
    OncePerUnlock,
    /// Never. Only for a compositor setup where nothing else can call the daemon; not offered in
    /// the UI.
    Never,
}

/// Fill settings.
#[derive(Debug, Clone)]
pub struct FillPolicy {
    /// Approval rule.
    pub approval: FillApproval,
    /// A recorded target expires after this.
    pub target_ttl: Duration,
    /// Pause before the first focus check (the picker gives up its keyboard grab).
    pub settle: Duration,
    /// How long the target may take to become the active window again.
    pub focus_wait: Duration,
}

impl Default for FillPolicy {
    fn default() -> Self {
        Self {
            approval: FillApproval::EveryFill,
            target_ttl: Duration::from_secs(120),
            settle: Duration::from_millis(120),
            focus_wait: Duration::from_millis(1500),
        }
    }
}

/// What an approval is for (shown to the user).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalRequest {
    /// The item's title.
    pub item_title: String,
    /// The target app (its self-declared class).
    pub app: String,
    /// The target window's title (self-declared).
    pub title: String,
    /// The target's pid.
    pub pid: Option<i32>,
    /// The target pid's exe, from `/proc` (a hint).
    pub exe: Option<String>,
    /// What will be typed.
    pub what: FillWhat,
    /// D72: a Secret paste is typed ([`FillService::commit_text`]); `item_title` then names it
    /// ("a Secret paste from the desktop") and `what` is ignored.
    pub paste: bool,
}

impl ApprovalRequest {
    /// Text for a `TouchSecurityKey { purpose }` prompt.
    pub fn purpose(&self) -> String {
        let what = match self.what {
            FillWhat::Username => "the username",
            FillWhat::Password => "the password",
            FillWhat::Otp => "the one-time code",
            FillWhat::UsernameTabPassword => "username and password",
            FillWhat::Unknown => "a value",
        };
        let q = |s: &str| crate::ssh_agent::text::quote(s, 80);
        let process = match (self.pid, &self.exe) {
            (Some(pid), Some(exe)) => format!("pid {pid}, {exe}"),
            (Some(pid), None) => format!("pid {pid}, exe unknown"),
            _ => "process unknown".to_owned(),
        };
        if self.paste {
            return format!(
                "type {} into the window {} of {} ({process}); class and title are the \
                 window's own claim",
                crate::ssh_agent::text::clean(&self.item_title, 80),
                q(&self.title),
                q(&self.app),
            );
        }
        format!(
            "type {what} of {} into the window {} of {} ({process}); class and title are the \
             window's own claim",
            q(&self.item_title),
            q(&self.title),
            q(&self.app),
        )
    }
}

/// The approval step (the backend's YubiKey touch, shown as `PromptKind::TouchSecurityKey`).
pub trait FillApprover: Send + Sync {
    /// `Ok` = approved. Errors (`Cancelled`, `Timeout`) abort the fill.
    fn approve(&self, req: &ApprovalRequest) -> impl Future<Output = Result<(), IpcError>> + Send;
}

/// Where values come from (the backend's unlocked vault).
pub trait FillValues: Send + Sync {
    /// The item, concealed fields without values.
    fn item(&self, item: &str) -> impl Future<Output = Result<ItemView, IpcError>> + Send;
    /// A concealed field's value (the backend applies D24 re-auth here).
    fn reveal(
        &self,
        item: &str,
        field: &str,
    ) -> impl Future<Output = Result<SecretString, IpcError>> + Send;
    /// The current TOTP code.
    fn otp(&self, item: &str) -> impl Future<Output = Result<SecretString, IpcError>> + Send;
}

/// What to type, resolved.
enum Part {
    Text(SecretString),
    Tab,
}

struct PendingFill {
    target: WindowInfo,
    /// Layer surfaces mapped when the hotkey was pressed (addresses).
    layers: Vec<String>,
    created: Instant,
}

#[derive(Default)]
struct State {
    pending: HashMap<u64, PendingFill>,
    approved_this_unlock: bool,
}

/// Most targets kept at once (each picker run makes one).
const MAX_PENDING: usize = 8;

/// The daemon's hotkey-fill service.
pub struct FillService<C: Compositor, K: KeyboardFactory> {
    compositor: Arc<C>,
    keyboards: Arc<K>,
    policy: FillPolicy,
    state: Mutex<State>,
    next_id: AtomicU64,
    typing: tokio::sync::Mutex<()>,
    /// Bumped by [`FillService::on_lock`]: a fill that spans a lock stops, even between two keys
    /// on the typing thread (TM-R19).
    epoch: Arc<AtomicU64>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn internal(e: impl std::fmt::Display) -> IpcError {
    IpcError::new(ErrorCode::Internal, e.to_string())
}

impl FillService<Hyprland, WaylandKeyboards> {
    /// Hyprland + Wayland, from the daemon's environment. `Err` when not running under Hyprland;
    /// the daemon then answers fill requests with `Unsupported`.
    pub fn hyprland(policy: FillPolicy) -> Result<Self, FillError> {
        Ok(Self::new(
            Hyprland::from_env()?,
            WaylandKeyboards::default(),
            policy,
        ))
    }

    /// Hyprland + Wayland from the session's variables as the user manager has them now
    /// ([`crate::session_env`]), not the daemon's own environment.
    pub fn hyprland_in(
        env: &crate::session_env::SessionEnv,
        policy: FillPolicy,
    ) -> Result<Self, FillError> {
        let compositor = Hyprland::open(hyprland::socket_path(|k| env.get(k))?)?;
        let socket = env.wayland_socket().ok_or(FillError::NoCompositor(
            "no Wayland session yet (WAYLAND_DISPLAY)",
        ))?;
        Ok(Self::new(
            compositor,
            WaylandKeyboards {
                socket: Some(socket),
                ..WaylandKeyboards::default()
            },
            policy,
        ))
    }
}

impl<C: Compositor, K: KeyboardFactory> FillService<C, K> {
    /// A service over the given compositor and keyboards.
    pub fn new(compositor: C, keyboards: K, policy: FillPolicy) -> Self {
        Self {
            compositor: Arc::new(compositor),
            keyboards: Arc::new(keyboards),
            policy,
            state: Mutex::new(State::default()),
            next_id: AtomicU64::new(1),
            typing: tokio::sync::Mutex::new(()),
            epoch: Arc::new(AtomicU64::new(0)),
        }
    }

    /// The policy.
    pub fn policy(&self) -> &FillPolicy {
        &self.policy
    }

    /// Forget every target and the once-per-unlock approval. Call on lock.
    pub fn on_lock(&self) {
        let mut s = lock(&self.state);
        s.pending.clear();
        s.approved_this_unlock = false;
        self.epoch.fetch_add(1, Ordering::SeqCst);
    }

    /// Drops a target.
    pub fn cancel(&self, fill_id: u64) {
        lock(&self.state).pending.remove(&fill_id);
    }

    /// Records the active window as the target (and which layer surfaces are mapped now).
    pub async fn begin(&self) -> Result<FillTargetView, IpcError> {
        let c = self.compositor.clone();
        let (target, layers) = tokio::task::spawn_blocking(move || {
            let mut w = c.active_window()?.ok_or(FillError::NoActiveWindow)?;
            w.exe = w.pid.and_then(exe_of);
            let layers: Vec<String> = c.layers()?.into_iter().map(|l| l.address).collect();
            Ok::<_, FillError>((w, layers))
        })
        .await
        .map_err(internal)??;
        let fill_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let view = FillTargetView {
            fill_id,
            app: target.class.clone(),
            title: target.title.clone(),
            pid: target.pid,
            expires_in_seconds: u32::try_from(self.policy.target_ttl.as_secs()).unwrap_or(u32::MAX),
        };
        let mut s = lock(&self.state);
        let ttl = self.policy.target_ttl;
        s.pending.retain(|_, p| p.created.elapsed() < ttl);
        while s.pending.len() >= MAX_PENDING {
            let oldest = s
                .pending
                .iter()
                .min_by_key(|(_, p)| p.created)
                .map(|(&id, _)| id);
            match oldest {
                Some(id) => s.pending.remove(&id),
                None => break,
            };
        }
        s.pending.insert(
            fill_id,
            PendingFill {
                target,
                layers,
                created: Instant::now(),
            },
        );
        Ok(view)
    }

    /// Whether `fill_id` names a recorded target that hasn't expired (without using it).
    pub fn check_target(&self, fill_id: u64) -> Result<(), IpcError> {
        match lock(&self.state).pending.get(&fill_id) {
            Some(p) if p.created.elapsed() < self.policy.target_ttl => Ok(()),
            _ => Err(IpcError::new(
                ErrorCode::NotFound,
                "no such fill target (expired or used); press the hotkey again",
            )),
        }
    }

    /// Takes the recorded target of `fill_id` (one use, whatever happens next): the target, the
    /// layer baseline and the lock epoch.
    fn take_target(&self, fill_id: u64) -> Result<(WindowInfo, Vec<String>, u64), IpcError> {
        let mut s = lock(&self.state);
        let epoch = self.epoch.load(Ordering::SeqCst);
        match s.pending.remove(&fill_id) {
            Some(p) if p.created.elapsed() < self.policy.target_ttl => {
                Ok((p.target, p.layers, epoch))
            }
            _ => Err(IpcError::new(
                ErrorCode::NotFound,
                "no such fill target (expired or used); press the hotkey again",
            )),
        }
    }

    /// The policy's approval for typing into `target` (`req`), if it needs one now.
    async fn approve_fill<A: FillApprover>(
        &self,
        epoch: u64,
        req: ApprovalRequest,
        approver: &A,
    ) -> Result<(), IpcError> {
        let need_touch = match self.policy.approval {
            FillApproval::EveryFill => true,
            FillApproval::OncePerUnlock => !lock(&self.state).approved_this_unlock,
            FillApproval::Never => false,
        };
        if !need_touch {
            return Ok(());
        }
        // One approval at a time, daemon-wide (P3B-8).
        let _turn = crate::bridge::approval_gate().enter().await;
        if self.epoch.load(Ordering::SeqCst) != epoch {
            return Err(FillError::Locked.into());
        }
        approver.approve(&req).await?;
        let mut s = lock(&self.state);
        if self.epoch.load(Ordering::SeqCst) != epoch {
            return Err(FillError::Locked.into());
        }
        if self.policy.approval == FillApproval::OncePerUnlock {
            s.approved_this_unlock = true;
        }
        Ok(())
    }

    /// Types `parts` into `target` (one fill at a time; checks before every chunk and key).
    async fn type_parts(
        &self,
        target: WindowInfo,
        baseline: Vec<String>,
        epoch: u64,
        parts: Vec<Part>,
    ) -> Result<(), IpcError> {
        // One fill types at a time: two keyboards interleaving keys would mix values.
        let _typing = self.typing.lock().await;
        let c = self.compositor.clone();
        let k = self.keyboards.clone();
        let policy = self.policy.clone();
        let locks = self.epoch.clone();
        let unlocked = move || locks.load(Ordering::SeqCst) == epoch;
        if !unlocked() {
            return Err(FillError::Locked.into());
        }
        tokio::task::spawn_blocking(move || {
            type_into(&*c, &*k, &policy, &target, &baseline, &parts, &unlocked)
        })
        .await
        .map_err(internal)??;
        Ok(())
    }

    /// Approves, resolves and types `what` of `item` into the target of `fill_id`.
    pub async fn commit<V: FillValues, A: FillApprover>(
        &self,
        fill_id: u64,
        item: &str,
        what: FillWhat,
        values: &V,
        approver: &A,
    ) -> Result<(), IpcError> {
        if what == FillWhat::Unknown {
            return Err(IpcError::new(ErrorCode::Unsupported, "unknown fill choice"));
        }
        let (target, baseline, epoch) = self.take_target(fill_id)?;
        let view = values.item(item).await?;
        let req = ApprovalRequest {
            item_title: view.summary.title.clone(),
            app: target.class.clone(),
            title: target.title.clone(),
            pid: target.pid,
            exe: target.exe.clone(),
            what,
            paste: false,
        };
        self.approve_fill(epoch, req, approver).await?;
        let parts = resolve(values, item, &view, what).await?;
        self.type_parts(target, baseline, epoch, parts).await
    }

    /// D72 (paste.md §8.3): types a paste's `text` into the target of `fill_id`. A Secret paste
    /// needs the same approval as typing a password (the policy's touch); any other paste none.
    /// `label` names it in the touch prompt ("a Secret paste from the desktop"). Never Enter.
    pub async fn commit_text<A: FillApprover>(
        &self,
        fill_id: u64,
        label: &str,
        text: SecretString,
        secret: bool,
        approver: &A,
    ) -> Result<(), IpcError> {
        let (target, baseline, epoch) = self.take_target(fill_id)?;
        if secret {
            let req = ApprovalRequest {
                item_title: label.to_owned(),
                app: target.class.clone(),
                title: target.title.clone(),
                pid: target.pid,
                exe: target.exe.clone(),
                what: FillWhat::Password,
                paste: true,
            };
            self.approve_fill(epoch, req, approver).await?;
        }
        self.type_parts(target, baseline, epoch, vec![Part::Text(text)])
            .await
    }
}

/// Whether `f` is the built-in field `name`. The daemon reports a built-in field with its kinds
/// name as the **id** and a display type (`text`, `hidden`) as the kind (backend/items.rs); the
/// kind is accepted too.
fn is_builtin(f: &pvault_native::ipc::FieldView, name: &str) -> bool {
    f.id == name || f.kind == name
}

/// Picks the fields for `what` and gets their values.
async fn resolve<V: FillValues>(
    values: &V,
    item: &str,
    view: &ItemView,
    what: FillWhat,
) -> Result<Vec<Part>, IpcError> {
    let username = || async {
        let f = view
            .fields
            .iter()
            .find(|f| is_builtin(f, kinds::USERNAME))
            .ok_or_else(|| IpcError::new(ErrorCode::NotFound, "the item has no username"))?;
        match (&f.value, f.concealed) {
            (Some(v), false) => Ok(SecretString::from_str_copy(v)),
            _ => values.reveal(item, &f.id).await,
        }
    };
    let password = || async {
        let f = view
            .fields
            .iter()
            .find(|f| is_builtin(f, kinds::PASSWORD))
            .ok_or_else(|| IpcError::new(ErrorCode::NotFound, "the item has no password"))?;
        values.reveal(item, &f.id).await
    };
    Ok(match what {
        FillWhat::Username => vec![Part::Text(username().await?)],
        FillWhat::Password => vec![Part::Text(password().await?)],
        FillWhat::Otp => vec![Part::Text(values.otp(item).await?)],
        FillWhat::UsernameTabPassword => vec![
            Part::Text(username().await?),
            Part::Tab,
            Part::Text(password().await?),
        ],
        FillWhat::Unknown => {
            return Err(IpcError::new(ErrorCode::Unsupported, "unknown fill choice"));
        }
    })
}

/// The exe of `pid`, cleaned for display (a hint).
fn exe_of(pid: i32) -> Option<String> {
    let p = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    Some(crate::ssh_agent::text::clean(&p.to_string_lossy(), 200))
}

/// What the keyboard is about to do (the daemon checks the target before each).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Upload a chunk's keymap (full check: window and layers).
    Chunk,
    /// Press one key (cheap check: events and the active window).
    Key,
}

/// Blocking: wait for the target, then type with a check before every chunk and every key.
fn type_into<C: Compositor, K: KeyboardFactory>(
    compositor: &C,
    keyboards: &K,
    policy: &FillPolicy,
    target: &WindowInfo,
    baseline: &[String],
    parts: &[Part],
    unlocked: &dyn Fn() -> bool,
) -> Result<(), FillError> {
    let segments: Vec<Segment<'_>> = parts
        .iter()
        .map(|p| match p {
            Part::Text(s) => Segment::Text(s.expose_secret()),
            Part::Tab => Segment::Tab,
        })
        .collect();
    let chunks = keymap::plan(&segments)?;

    std::thread::sleep(policy.settle);
    let deadline = Instant::now() + policy.focus_wait;
    loop {
        match compositor.active_window()? {
            Some(w) if w.same_window(target) => break,
            _ if Instant::now() >= deadline => return Err(FillError::TargetChanged),
            _ => std::thread::sleep(Duration::from_millis(40)),
        }
    }

    // From here on, any focus event aborts at the next key.
    let watch = compositor.watch(target);
    let mut kb = keyboards.open()?;
    let mut check = |step: Step| {
        if !unlocked() {
            return Err(FillError::Locked);
        }
        if watch.as_ref().is_some_and(FocusWatch::changed) {
            return Err(FillError::TargetChanged);
        }
        match compositor.active_window()? {
            Some(w) if w.same_window(target) => {}
            _ => return Err(FillError::TargetChanged),
        }
        if step == Step::Chunk {
            let layers = compositor.layers()?;
            if let Some(l) =
                hyprland::blocking_layer(&layers, baseline, |l| compositor.is_our_picker(l))
            {
                let who = match l.pid {
                    Some(pid) => format!(
                        "{} pid {pid}",
                        crate::ssh_agent::text::quote(&l.namespace, 40)
                    ),
                    None => crate::ssh_agent::text::quote(&l.namespace, 40),
                };
                return Err(FillError::LayerOpen(who));
            }
        }
        Ok(())
    };
    kb.type_chunks(&chunks, &mut check)
}

#[cfg(test)]
mod tests;
