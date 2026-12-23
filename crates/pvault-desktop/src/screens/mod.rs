//! Screens and routing.
//!
//! Every screen is a module with the same shape, so the app treats them alike:
//!
//! ```text
//! pub struct State { .. }                 // owns its typed secrets (wiped on drop)
//! #[derive(Debug, Clone)] pub enum Msg { .. }
//! pub fn enter(ctx: &Ctx) -> (State, Effect<Msg>)          // initial loads
//! pub fn update(s: &mut State, m: Msg, ctx: &Ctx) -> Effect<Msg>   // pure: no I/O
//! pub fn view<'a>(s: &'a State, ctx: &Ctx<'a>) -> Element<'a, Msg>
//! pub fn on_event(s: &mut State, ev: &Event, ctx: &Ctx) -> Effect<Msg>  // optional
//! ```
//!
//! [`resolve`] decides which routes the session state allows (locked → unlock, no account → the
//! welcome/sign-up/enrol/recovery screens, restore pending → the restore screen). Leaving a route
//! drops its state, which wipes whatever the user typed there.

pub mod account_policy;
pub mod approvals;
pub mod codes;
pub mod devices;
pub mod enrol;
pub mod health;
pub mod items;
pub mod key_rotation;
pub mod keyless;
pub mod keys;
pub mod paired;
pub mod parts;
pub mod pastes;
pub mod recovery;
pub mod restore;
pub mod rotation;
pub mod settings;
pub mod signup;
pub mod unlock;
pub mod welcome;

use iced::Element;
use pvault_native::ipc::{AccountSecurityView, Event, SessionState, SessionStatus};

use crate::ipc::Effect;

/// Where the window is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Route {
    /// No daemon connection.
    Connect,
    /// No account on this device: sign up, enrol or recover.
    Welcome,
    /// Locked.
    Unlock,
    /// Sign-up wizard.
    Signup,
    /// Enrol this device.
    Enrol,
    /// Recovery (start/claim on a new device; banner + cancel on an enrolled one).
    Recovery,
    /// Restore acknowledgement.
    Restore,
    /// Items (the next agent's screens).
    Items,
    /// Security keys.
    SecurityKeys,
    /// Devices.
    Devices,
    /// Settings.
    Settings,
    /// Phase 6: the rotation queue (board 19).
    Rotation,
    /// Phase 6: vault health (board 19).
    Health,
    /// D72: Paste (composer, list, settings; paste.md §8.4).
    Pastes,
    /// IP-4: sign-ins waiting for an approval (keyless accounts, crypto §26.4).
    Approvals,
    /// Phase AP: one-time codes (all codes, add a code, import).
    Codes,
}

impl Route {
    /// The sidebar entries of the unlocked shell, in order (Ctrl+1 … Ctrl+5).
    pub const NAV: [Route; 5] = [
        Route::Items,
        Route::SecurityKeys,
        Route::Devices,
        Route::Recovery,
        Route::Settings,
    ];

    /// Label.
    pub fn label(self) -> &'static str {
        match self {
            Self::Connect => "Connect",
            Self::Welcome => "Welcome",
            Self::Unlock => "Unlock",
            Self::Signup => "Create account",
            Self::Enrol => "Add this device",
            Self::Recovery => "Recovery",
            Self::Restore => "Server restored",
            Self::Items => "Items",
            Self::SecurityKeys => "Security keys",
            Self::Devices => "Devices",
            Self::Settings => "Settings",
            Self::Rotation => "Rotation queue",
            Self::Health => "Vault health",
            Self::Pastes => "Paste",
            Self::Approvals => "Approve sign-ins",
            Self::Codes => "One-time codes",
        }
    }

    /// The sidebar icon of a route.
    pub fn icon(self) -> pvault_ui::Icon {
        use pvault_ui::Icon;
        match self {
            Self::Items => Icon::Menu,
            Self::SecurityKeys => Icon::SecurityKey,
            Self::Devices => Icon::Devices,
            Self::Recovery => Icon::Recovery,
            Self::Settings => Icon::Settings,
            Self::Rotation => Icon::Rotate,
            Self::Health => Icon::Rotate,
            Self::Pastes => Icon::Copy,
            Self::Approvals => Icon::Devices,
            Self::Codes => Icon::Totp,
            Self::Unlock => Icon::Unlock,
            Self::Restore => Icon::History,
            Self::Connect | Self::Welcome | Self::Signup | Self::Enrol => Icon::Lock,
        }
    }

    /// The Ctrl+digit shortcut of a sidebar entry.
    pub fn shortcut(self) -> Option<&'static str> {
        match Self::NAV.iter().position(|r| *r == self)? {
            0 => Some("Ctrl+1"),
            1 => Some("Ctrl+2"),
            2 => Some("Ctrl+3"),
            3 => Some("Ctrl+4"),
            _ => Some("Ctrl+5"),
        }
    }
}

/// Which route the session allows, given the one wanted.
pub fn resolve(connected: bool, status: Option<&SessionStatus>, wanted: Route) -> Route {
    let Some(status) = status.filter(|_| connected) else {
        return Route::Connect;
    };
    match status.state {
        SessionState::NoAccount => match wanted {
            Route::Welcome | Route::Signup | Route::Enrol | Route::Recovery => wanted,
            _ => Route::Welcome,
        },
        SessionState::Locked | SessionState::LockedPendingMp | SessionState::Unlocking => {
            Route::Unlock
        }
        // D61: unlocked from the approval prompt, and this window isn't the owner: confirm the
        // PIN or master password on the unlock screen first.
        SessionState::Unlocked if status.connection_is_owner == Some(false) => Route::Unlock,
        SessionState::Unlocked if status.restore_pending => Route::Restore,
        SessionState::Unlocked => match wanted {
            Route::Items
            | Route::SecurityKeys
            | Route::Devices
            | Route::Recovery
            | Route::Settings
            | Route::Rotation
            | Route::Health
            | Route::Pastes
            | Route::Approvals
            | Route::Codes
            // The last step of these wizards lands while the session is already unlocked.
            | Route::Signup
            | Route::Enrol
            | Route::Restore => wanted,
            _ => Route::Items,
        },
        SessionState::Unknown => Route::Connect,
    }
}

/// What every screen may read.
#[derive(Debug, Clone, Copy)]
pub struct Ctx<'a> {
    /// The session.
    pub status: &'a SessionStatus,
    /// The server origin from the config (read-only here).
    pub server: &'a str,
    /// ms since the epoch (ticks every second).
    pub now_ms: i64,
    /// The daemon's version, once it said hello (the unlock screen's footer).
    pub daemon_version: Option<&'a str>,
    /// Why the vault locked last, as the unlock footer says it ("on screen lock"); `None` before
    /// any lock this window saw.
    pub lock_reason: Option<&'static str>,
}

/// A screen's state.
pub enum Screen {
    /// No daemon (drawn by the app).
    Connect,
    /// Welcome.
    Welcome,
    /// Unlock.
    Unlock(unlock::State),
    /// Sign-up.
    Signup(Box<signup::State>),
    /// Enrolment.
    Enrol(enrol::State),
    /// Recovery.
    Recovery(Box<recovery::State>),
    /// Restore.
    Restore(restore::State),
    /// Items.
    Items(Box<items::State>),
    /// Security keys.
    SecurityKeys(keys::State),
    /// Devices.
    Devices(devices::State),
    /// Settings.
    Settings(settings::State),
    /// Rotation queue.
    Rotation(Box<rotation::State>),
    /// Vault health.
    Health(Box<health::State>),
    /// Paste.
    Pastes(Box<pastes::State>),
    /// Approvals.
    Approvals(approvals::State),
    /// One-time codes.
    Codes(Box<codes::State>),
}

/// Screen messages.
#[derive(Debug, Clone)]
pub enum Msg {
    /// Welcome.
    Welcome(welcome::Msg),
    /// Unlock.
    Unlock(unlock::Msg),
    /// Sign-up.
    Signup(signup::Msg),
    /// Enrolment.
    Enrol(enrol::Msg),
    /// Recovery.
    Recovery(recovery::Msg),
    /// Restore.
    Restore(restore::Msg),
    /// Items.
    Items(items::Msg),
    /// Security keys.
    SecurityKeys(keys::Msg),
    /// Devices.
    Devices(devices::Msg),
    /// Settings.
    Settings(settings::Msg),
    /// Rotation queue.
    Rotation(rotation::Msg),
    /// Vault health.
    Health(health::Msg),
    /// Paste.
    Pastes(pastes::Msg),
    /// Approvals.
    Approvals(approvals::Msg),
    /// One-time codes.
    Codes(codes::Msg),
}

impl Screen {
    /// The screen for `route`, with its initial loads.
    pub fn enter(route: Route, ctx: &Ctx<'_>) -> (Self, Effect<Msg>) {
        fn wrap<S, M: Send + 'static>(
            (s, e): (S, Effect<M>),
            screen: fn(S) -> Screen,
            msg: fn(M) -> Msg,
        ) -> (Screen, Effect<Msg>) {
            (screen(s), e.map(msg))
        }
        match route {
            Route::Connect => (Self::Connect, Effect::None),
            Route::Welcome => (Self::Welcome, Effect::None),
            Route::Unlock => wrap(unlock::enter(ctx), Self::Unlock, Msg::Unlock),
            Route::Signup => wrap(
                signup::enter(ctx),
                |s| Self::Signup(Box::new(s)),
                Msg::Signup,
            ),
            Route::Enrol => wrap(enrol::enter(ctx), Self::Enrol, Msg::Enrol),
            Route::Recovery => wrap(
                recovery::enter(ctx),
                |s| Self::Recovery(Box::new(s)),
                Msg::Recovery,
            ),
            Route::Restore => wrap(restore::enter(ctx), Self::Restore, Msg::Restore),
            Route::Items => wrap(items::enter(ctx), |s| Self::Items(Box::new(s)), Msg::Items),
            Route::SecurityKeys => wrap(keys::enter(ctx), Self::SecurityKeys, Msg::SecurityKeys),
            Route::Devices => wrap(devices::enter(ctx), Self::Devices, Msg::Devices),
            Route::Settings => wrap(settings::enter(ctx), Self::Settings, Msg::Settings),
            Route::Rotation => wrap(
                rotation::enter(ctx),
                |s| Self::Rotation(Box::new(s)),
                Msg::Rotation,
            ),
            Route::Health => wrap(
                health::enter(ctx),
                |s| Self::Health(Box::new(s)),
                Msg::Health,
            ),
            Route::Pastes => wrap(
                pastes::enter(ctx),
                |s| Self::Pastes(Box::new(s)),
                Msg::Pastes,
            ),
            Route::Approvals => wrap(approvals::enter(ctx), Self::Approvals, Msg::Approvals),
            Route::Codes => wrap(codes::enter(ctx), |s| Self::Codes(Box::new(s)), Msg::Codes),
        }
    }

    /// The items screen's state, if it is the open one.
    pub fn items(&self) -> Option<&items::State> {
        match self {
            Self::Items(s) => Some(s),
            _ => None,
        }
    }

    /// [`Self::items`], to change it.
    pub fn items_mut(&mut self) -> Option<&mut items::State> {
        match self {
            Self::Items(s) => Some(s),
            _ => None,
        }
    }

    /// The route this screen belongs to.
    pub fn route(&self) -> Route {
        match self {
            Self::Connect => Route::Connect,
            Self::Welcome => Route::Welcome,
            Self::Unlock(_) => Route::Unlock,
            Self::Signup(_) => Route::Signup,
            Self::Enrol(_) => Route::Enrol,
            Self::Recovery(_) => Route::Recovery,
            Self::Restore(_) => Route::Restore,
            Self::Items(_) => Route::Items,
            Self::SecurityKeys(_) => Route::SecurityKeys,
            Self::Devices(_) => Route::Devices,
            Self::Settings(_) => Route::Settings,
            Self::Rotation(_) => Route::Rotation,
            Self::Health(_) => Route::Health,
            Self::Pastes(_) => Route::Pastes,
            Self::Approvals(_) => Route::Approvals,
            Self::Codes(_) => Route::Codes,
        }
    }

    /// Routes a message to the screen it belongs to (late replies for a screen that was left are
    /// dropped).
    pub fn update(&mut self, msg: Msg, ctx: &Ctx<'_>) -> Effect<Msg> {
        match (self, msg) {
            (Self::Welcome, Msg::Welcome(m)) => welcome::update(m),
            (Self::Unlock(s), Msg::Unlock(m)) => unlock::update(s, m, ctx).map(Msg::Unlock),
            (Self::Signup(s), Msg::Signup(m)) => signup::update(s, m, ctx).map(Msg::Signup),
            (Self::Enrol(s), Msg::Enrol(m)) => enrol::update(s, m, ctx).map(Msg::Enrol),
            (Self::Recovery(s), Msg::Recovery(m)) => recovery::update(s, m, ctx).map(Msg::Recovery),
            (Self::Restore(s), Msg::Restore(m)) => restore::update(s, m, ctx).map(Msg::Restore),
            (Self::Items(s), Msg::Items(m)) => items::update(s, m, ctx).map(Msg::Items),
            (Self::SecurityKeys(s), Msg::SecurityKeys(m)) => {
                keys::update(s, m, ctx).map(Msg::SecurityKeys)
            }
            (Self::Devices(s), Msg::Devices(m)) => devices::update(s, m, ctx).map(Msg::Devices),
            (Self::Settings(s), Msg::Settings(m)) => settings::update(s, m, ctx).map(Msg::Settings),
            (Self::Rotation(s), Msg::Rotation(m)) => rotation::update(s, m, ctx).map(Msg::Rotation),
            (Self::Health(s), Msg::Health(m)) => health::update(s, m, ctx).map(Msg::Health),
            (Self::Pastes(s), Msg::Pastes(m)) => pastes::update(s, m, ctx).map(Msg::Pastes),
            (Self::Approvals(s), Msg::Approvals(m)) => {
                approvals::update(s, m, ctx).map(Msg::Approvals)
            }
            (Self::Codes(s), Msg::Codes(m)) => codes::update(s, m, ctx).map(Msg::Codes),
            _ => Effect::None,
        }
    }

    /// A daemon event the open screen may care about.
    pub fn on_event(&mut self, ev: &Event, ctx: &Ctx<'_>) -> Effect<Msg> {
        match self {
            Self::Items(s) => items::on_event(s, ev, ctx).map(Msg::Items),
            Self::Recovery(s) => recovery::on_event(s, ev, ctx).map(Msg::Recovery),
            Self::Settings(s) => settings::on_event(s, ev).map(Msg::Settings),
            Self::Rotation(s) => rotation::on_event(s, ev, ctx).map(Msg::Rotation),
            Self::Health(s) => health::on_event(s, ev, ctx).map(Msg::Health),
            Self::Pastes(s) => pastes::on_event(s, ev, ctx).map(Msg::Pastes),
            Self::Codes(s) => codes::on_event(s, ev, ctx).map(Msg::Codes),
            _ => Effect::None,
        }
    }

    /// The screen's view (`Connect` is drawn by the app).
    pub fn view<'a>(&'a self, ctx: &Ctx<'a>) -> Element<'a, Msg> {
        match self {
            Self::Connect => iced::widget::Space::new().into(),
            Self::Welcome => welcome::view(ctx).map(Msg::Welcome),
            Self::Unlock(s) => unlock::view(s, ctx).map(Msg::Unlock),
            Self::Signup(s) => signup::view(s, ctx).map(Msg::Signup),
            Self::Enrol(s) => enrol::view(s, ctx).map(Msg::Enrol),
            Self::Recovery(s) => recovery::view(s, ctx).map(Msg::Recovery),
            Self::Restore(s) => restore::view(s, ctx).map(Msg::Restore),
            Self::Items(s) => items::view(s, ctx).map(Msg::Items),
            Self::SecurityKeys(s) => keys::view(s, ctx).map(Msg::SecurityKeys),
            Self::Devices(s) => devices::view(s, ctx).map(Msg::Devices),
            Self::Settings(s) => settings::view(s, ctx).map(Msg::Settings),
            Self::Rotation(s) => rotation::view(s, ctx).map(Msg::Rotation),
            Self::Health(s) => health::view(s, ctx).map(Msg::Health),
            Self::Pastes(s) => pastes::view(s, ctx).map(Msg::Pastes),
            Self::Approvals(s) => approvals::view(s, ctx).map(Msg::Approvals),
            Self::Codes(s) => codes::view(s, ctx).map(Msg::Codes),
        }
    }

    /// A key the screen claims as its own shortcut (`None` = not handled; the app goes on).
    pub fn key(
        &mut self,
        key: &iced::keyboard::Key,
        mods: iced::keyboard::Modifiers,
        captured: bool,
        ctx: &Ctx<'_>,
    ) -> Option<Effect<Msg>> {
        match self {
            Self::Items(s) => items::on_key(s, key, mods, captured, ctx).map(|e| e.map(Msg::Items)),
            Self::Welcome => welcome::on_key(key, mods, captured).map(welcome::update),
            Self::SecurityKeys(s) => {
                keys::on_key(s, key, mods, captured, ctx).map(|e| e.map(Msg::SecurityKeys))
            }
            Self::Rotation(s) => {
                rotation::on_key(s, key, mods, captured, ctx).map(|e| e.map(Msg::Rotation))
            }
            Self::Health(s) => {
                health::on_key(s, key, mods, captured, ctx).map(|e| e.map(Msg::Health))
            }
            Self::Pastes(s) => {
                pastes::on_key(s, key, mods, captured, ctx).map(|e| e.map(Msg::Pastes))
            }
            Self::Codes(_) => codes::on_key(key, mods).map(|e| e.map(Msg::Codes)),
            _ => None,
        }
    }

    /// Escape on this screen (a modal or form of its own), if it handles it.
    pub fn escape(&mut self, ctx: &Ctx<'_>) -> Effect<Msg> {
        match self {
            Self::Items(s) => items::update(s, items::Msg::Escape, ctx).map(Msg::Items),
            Self::SecurityKeys(s) => keys::update(s, keys::Msg::Escape, ctx).map(Msg::SecurityKeys),
            Self::Devices(s) => devices::update(s, devices::Msg::Escape, ctx).map(Msg::Devices),
            Self::Settings(s) => {
                settings::update(s, settings::Msg::Paired(paired::Msg::Escape), ctx)
                    .map(Msg::Settings)
            }
            Self::Rotation(s) => rotation::escape(s, ctx).map(Msg::Rotation),
            Self::Health(s) => health::escape(s, ctx).map(Msg::Health),
            Self::Pastes(s) => pastes::update(s, pastes::Msg::Escape, ctx).map(Msg::Pastes),
            Self::Codes(s) => codes::update(s, codes::Msg::Escape, ctx).map(Msg::Codes),
            _ => Effect::None,
        }
    }

    /// The shell's latest account security view (IP-4): the screens that show it get it.
    pub fn set_security(&mut self, v: Option<&AccountSecurityView>) {
        match self {
            Self::SecurityKeys(s) => keys::set_security(s, v),
            Self::Settings(s) => settings::set_security(s, v),
            Self::Approvals(s) => {
                if let Some(v) = v {
                    approvals::set_security(s, v);
                }
            }
            _ => {}
        }
    }

    /// The window's 1 s tick (Paste hides a revealed Secret after 30 s; the codes list is asked
    /// again when a code expires).
    pub fn tick(&mut self, now_ms: i64) -> Effect<Msg> {
        match self {
            Self::Pastes(s) => {
                pastes::tick(s, now_ms);
                Effect::None
            }
            Self::Codes(s) => codes::tick(s, now_ms).map(Msg::Codes),
            _ => Effect::None,
        }
    }

    /// A file dropped on the window (Paste's composer takes it; other screens ignore it).
    pub fn file_dropped(&mut self, path: String, ctx: &Ctx<'_>) -> Effect<Msg> {
        match self {
            Self::Pastes(s) => pastes::update(s, pastes::Msg::Dropped(path), ctx).map(Msg::Pastes),
            _ => Effect::None,
        }
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use pvault_native::ipc::{SessionState, SessionStatus};

    /// A status in `state`.
    pub fn status(state: SessionState) -> SessionStatus {
        SessionStatus {
            state,
            username: Some("owner".into()),
            quick_unlock_available: false,
            idle_lock_in_seconds: None,
            mp_required_in_seconds: None,
            restore_pending: false,
            // The window's own status reply: unlocked = this window unlocked it.
            connection_is_owner: Some(state == SessionState::Unlocked),
            ..Default::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::status;
    use super::*;

    #[test]
    fn routes_follow_the_session() {
        let s = status(SessionState::NoAccount);
        assert_eq!(resolve(false, Some(&s), Route::Items), Route::Connect);
        assert_eq!(resolve(true, None, Route::Items), Route::Connect);
        assert_eq!(resolve(true, Some(&s), Route::Items), Route::Welcome);
        assert_eq!(resolve(true, Some(&s), Route::Signup), Route::Signup);
        assert_eq!(resolve(true, Some(&s), Route::Recovery), Route::Recovery);
        let l = status(SessionState::Locked);
        assert_eq!(resolve(true, Some(&l), Route::Devices), Route::Unlock);
        let mut u = status(SessionState::Unlocked);
        assert_eq!(resolve(true, Some(&u), Route::Unlock), Route::Items);
        assert_eq!(resolve(true, Some(&u), Route::Devices), Route::Devices);
        assert_eq!(resolve(true, Some(&u), Route::Welcome), Route::Items);
        u.restore_pending = true;
        assert_eq!(resolve(true, Some(&u), Route::Devices), Route::Restore);
        assert_eq!(Route::Settings.shortcut(), Some("Ctrl+5"));
        assert_eq!(Route::Unlock.shortcut(), None);
    }
}
