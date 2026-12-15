//! Hotkey fill in the backend (docs/linux-fill.md "Wiring"): `FillBegin` / `FillCommit` /
//! `FillCancel` go to the [`FillService`]; values come from the unlocked vault (D24 re-auth on
//! reveal) and the approval is the D46 touch through [`ceremony::approve_with_touch`], shown as
//! `TouchSecurityKey { purpose }` (TM-R40: every fill by default).
//!
//! The picker can show a touch prompt but can't type a PIN or the master password, so a fill's
//! prompts go to the picker and the owner connection ([`PromptAudience::All`] in
//! [`with_audience`] means exactly those two): the owner's `pvault-desktop` answers them. No other
//! connection sees them (P3A-11).

use std::future::Future;
use std::pin::Pin;

#[cfg(unix)]
use pvault_core::secret::SecretString;
#[cfg(unix)]
use pvault_native::ipc::{ErrorCode, ItemView, PromptAudience, PromptKind};
use pvault_native::ipc::{IpcError, Reply, Request};

use super::{DaemonBackend, DaemonTransport, Vault};
use crate::daemon::Prompter;
#[cfg(unix)]
use crate::daemon::with_audience;
// The fill service itself is Linux only (Hyprland + Wayland); `FillPort` stays portable so the
// backend keeps its seam on Windows (no hotkey fill there yet: fill requests answer Unsupported).
#[cfg(unix)]
use crate::fill::{
    ApprovalRequest, Compositor, FillApprover, FillService, FillValues, KeyboardFactory,
};

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[cfg(unix)]
type HyprFill = FillService<crate::fill::hyprland::Hyprland, crate::fill::vkbd::WaylandKeyboards>;

#[cfg(unix)]
/// Hotkey fill that starts when the session does: the daemon may start before Hyprland exports
/// its variables, so the Hyprland + Wayland service is built at the first fill request that finds
/// them ([`crate::session_env`]), and built again when the session's variables change (a new
/// Hyprland instance). Until then fill requests answer `Unsupported` with the reason.
pub struct SessionFill {
    policy: crate::fill::FillPolicy,
    current: std::sync::Mutex<Option<(SessionKey, std::sync::Arc<HyprFill>)>>,
}

#[cfg(unix)]
type SessionKey = (Option<std::ffi::OsString>, Option<std::ffi::OsString>);

#[cfg(unix)]
impl SessionFill {
    /// Not started yet; the first fill request starts it.
    pub fn new(policy: crate::fill::FillPolicy) -> Self {
        Self {
            policy,
            current: std::sync::Mutex::new(None),
        }
    }

    async fn service(&self) -> Result<std::sync::Arc<HyprFill>, IpcError> {
        let env = tokio::task::spawn_blocking(crate::session_env::current)
            .await
            .map_err(|e| IpcError::new(ErrorCode::Internal, e.to_string()))?;
        let key = (
            env.get("HYPRLAND_INSTANCE_SIGNATURE"),
            env.get("WAYLAND_DISPLAY"),
        );
        let mut cur = self.current.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((k, s)) = cur.as_ref()
            && *k == key
        {
            return Ok(s.clone());
        }
        let s = std::sync::Arc::new(HyprFill::hyprland_in(&env, self.policy.clone()).map_err(
            |e| {
                IpcError::new(
                    ErrorCode::Unsupported,
                    format!("hotkey fill needs Hyprland: {e}"),
                )
            },
        )?);
        tracing::info!("hotkey fill on (Hyprland session found)");
        *cur = Some((key, s.clone()));
        Ok(s)
    }
}

#[cfg(unix)]
impl<T: DaemonTransport> FillPort<T> for SessionFill {
    fn check_target(&self, fill_id: u64) -> Result<(), IpcError> {
        let cur = self.current.lock().unwrap_or_else(|e| e.into_inner());
        match cur.as_ref() {
            Some((_, s)) => s.check_target(fill_id),
            None => Err(IpcError::new(
                ErrorCode::NotFound,
                "no such fill target; press the hotkey again",
            )),
        }
    }

    fn on_lock(&self) {
        let cur = self.current.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, s)) = cur.as_ref() {
            FillPort::<T>::on_lock(&**s);
        }
    }

    fn handle<'a>(
        &'a self,
        backend: &'a DaemonBackend<T>,
        vault: &'a Vault<T>,
        prompts: &'a Prompter,
        request: Request,
    ) -> BoxFuture<'a, Result<Reply, IpcError>> {
        Box::pin(async move {
            let s = self.service().await?;
            FillPort::<T>::handle(&*s, backend, vault, prompts, request).await
        })
    }

    fn type_text<'a>(
        &'a self,
        backend: &'a DaemonBackend<T>,
        vault: &'a Vault<T>,
        prompts: &'a Prompter,
        typed: TypeText,
    ) -> BoxFuture<'a, Result<(), IpcError>> {
        Box::pin(async move {
            let s = self.service().await?;
            FillPort::<T>::type_text(&*s, backend, vault, prompts, typed).await
        })
    }
}

/// The fill service as the backend holds it (type-erased over compositor and keyboard).
pub trait FillPort<T: DaemonTransport>: Send + Sync + 'static {
    /// Forget targets and the once-per-unlock approval.
    fn on_lock(&self);
    /// One of the three fill requests.
    fn handle<'a>(
        &'a self,
        backend: &'a DaemonBackend<T>,
        vault: &'a Vault<T>,
        prompts: &'a Prompter,
        request: Request,
    ) -> BoxFuture<'a, Result<Reply, IpcError>>;
    /// Review L3: whether `fill_id` names a recorded target that hasn't expired (it isn't used
    /// up): checked before a paste is opened for typing.
    fn check_target(&self, fill_id: u64) -> Result<(), IpcError>;
    /// D72 (paste.md §8.3): types a paste's text into a recorded target (the picker's "Type the
    /// latest paste"); a Secret one after the fill's approval.
    fn type_text<'a>(
        &'a self,
        backend: &'a DaemonBackend<T>,
        vault: &'a Vault<T>,
        prompts: &'a Prompter,
        typed: TypeText,
    ) -> BoxFuture<'a, Result<(), IpcError>>;
}

/// What [`FillPort::type_text`] types.
pub struct TypeText {
    /// From `Reply::FillTarget`.
    pub fill_id: u64,
    /// Names the paste in the touch prompt ("a Secret paste from the desktop").
    pub label: String,
    /// The text.
    pub text: pvault_core::secret::SecretString,
    /// Secret: the fill's approval first.
    pub secret: bool,
}

#[cfg(unix)]
struct VaultValues<'a, T: DaemonTransport> {
    vault: &'a Vault<T>,
    prompts: &'a Prompter,
}

#[cfg(unix)]
impl<T: DaemonTransport> FillValues for VaultValues<'_, T> {
    async fn item(&self, item: &str) -> Result<ItemView, IpcError> {
        self.vault.get_item(item).await
    }

    async fn reveal(&self, item: &str, field: &str) -> Result<SecretString, IpcError> {
        self.vault.reveal(item, field, self.prompts).await
    }

    async fn otp(&self, item: &str) -> Result<SecretString, IpcError> {
        self.vault.otp(item, self.prompts).await.map(|(c, _, _)| c)
    }
}

#[cfg(unix)]
struct TouchApprover<'a, T: DaemonTransport> {
    backend: &'a DaemonBackend<T>,
    vault: &'a Vault<T>,
    prompts: &'a Prompter,
}

#[cfg(unix)]
impl<T: DaemonTransport> FillApprover for TouchApprover<'_, T> {
    async fn approve(&self, req: &ApprovalRequest) -> Result<(), IpcError> {
        self.backend
            .approve(
                self.vault,
                self.prompts,
                PromptKind::TouchSecurityKey {
                    purpose: req.purpose(),
                    several_keys: false,
                },
            )
            .await
    }
}

#[cfg(unix)]
impl<T, C, K> FillPort<T> for FillService<C, K>
where
    T: DaemonTransport,
    C: Compositor + 'static,
    K: KeyboardFactory + 'static,
    Self: Send + Sync,
{
    fn on_lock(&self) {
        FillService::on_lock(self);
    }

    fn check_target(&self, fill_id: u64) -> Result<(), IpcError> {
        FillService::check_target(self, fill_id)
    }

    fn handle<'a>(
        &'a self,
        backend: &'a DaemonBackend<T>,
        vault: &'a Vault<T>,
        prompts: &'a Prompter,
        request: Request,
    ) -> BoxFuture<'a, Result<Reply, IpcError>> {
        Box::pin(async move {
            match request {
                Request::FillBegin => Ok(Reply::FillTarget(self.begin().await?)),
                Request::FillCommit {
                    fill_id,
                    item,
                    what,
                } => {
                    let values = VaultValues { vault, prompts };
                    let approver = TouchApprover {
                        backend,
                        vault,
                        prompts,
                    };
                    with_audience(
                        PromptAudience::All,
                        self.commit(fill_id, &item, what, &values, &approver),
                    )
                    .await?;
                    Ok(Reply::Ok)
                }
                Request::FillCancel { fill_id } => {
                    self.cancel(fill_id);
                    Ok(Reply::Ok)
                }
                other => Err(IpcError::new(
                    ErrorCode::Internal,
                    format!("{} is not a fill request", other.name()),
                )),
            }
        })
    }

    fn type_text<'a>(
        &'a self,
        backend: &'a DaemonBackend<T>,
        vault: &'a Vault<T>,
        prompts: &'a Prompter,
        typed: TypeText,
    ) -> BoxFuture<'a, Result<(), IpcError>> {
        Box::pin(async move {
            let approver = TouchApprover {
                backend,
                vault,
                prompts,
            };
            let TypeText {
                fill_id,
                label,
                text,
                secret,
            } = typed;
            with_audience(
                PromptAudience::All,
                self.commit_text(fill_id, &label, text, secret, &approver),
            )
            .await
        })
    }
}
