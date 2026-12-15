//! logind on the system bus → lock (TM-R47, D22).
//!
//! - `org.freedesktop.login1.Session.Lock` on one of **our** sessions (`loginctl lock-session`, which
//!   hypridle's `lock_cmd` runs on the desktop) → [`LogindEvent::ScreenLocked`].
//! - `LockedHint` turning true on one of our sessions (set by lockers that report it) → same.
//! - The last of our **graphical** sessions (`Type` x11/wayland/mir) ending — removed
//!   (`SessionRemoved`) or `State` "closing" (logind keeps a closed session around while its
//!   processes linger) → [`LogindEvent::LoggedOut`]. Checked on `SessionNew`/`SessionRemoved` and
//!   every `SESSION_POLL` (`State` sends no change signal). With linger on (the desktop) the daemon
//!   outlives a desktop sign-out; this closes the vault and D63's kept Keyring as an explicit
//!   Lock would. tty and ssh sessions don't count, and a daemon started with no graphical
//!   session (linger, before login) waits for one first.
//! - `org.freedesktop.login1.Manager.PrepareForSleep(true)` → [`LogindEvent::Suspending`]. We hold a
//!   `delay` sleep inhibitor, so logind waits (up to its `InhibitDelayMaxSec`) until the vault is
//!   locked, then we release it; after resume (`PrepareForSleep(false)`) we take a new one.
//!
//! The daemon is a user service, so it isn't inside a login session itself: "our" sessions are the
//! ones `ListSessions` reports for our uid. Signals are matched on the sender `org.freedesktop.login1`,
//! which the bus resolves to logind's unique name, so another process can't fake them (and a fake
//! could only lock, never unlock: nothing here unlocks).

use std::collections::HashSet;
use std::pin::Pin;
use std::time::Duration;

use futures_core::Stream;
use pvault_native::config::LockPolicy;
use pvault_native::ipc::LockReason;
use tokio::sync::{mpsc, oneshot};
use zbus::match_rule::MatchRule;
use zbus::message::Type as MsgType;
use zbus::{Connection, Message, MessageStream, OwnedFd, OwnedObjectPath, OwnedVariant};

const LOGIND: &str = "org.freedesktop.login1";
const MANAGER_PATH: &str = "/org/freedesktop/login1";
const MANAGER_IFACE: &str = "org.freedesktop.login1.Manager";
const SESSION_IFACE: &str = "org.freedesktop.login1.Session";
const SESSION_NS: &str = "/org/freedesktop/login1/session";
const PROPS_IFACE: &str = "org.freedesktop.DBus.Properties";
/// How long we keep logind waiting for the lock before releasing the inhibitor anyway.
const SLEEP_LOCK_WAIT: Duration = Duration::from_secs(3);
/// How often our graphical sessions are read again (a session's `State` has no change signal).
const SESSION_POLL: Duration = Duration::from_secs(15);
/// logind session types that are a desktop.
const GRAPHICAL: &[&str] = &["x11", "wayland", "mir"];

/// What logind told us, already filtered to our sessions.
#[derive(Debug)]
pub enum LogindEvent {
    /// Watching logind now (at start and after every reconnect; P3A-7).
    Watching,
    /// One of our sessions was locked.
    ScreenLocked,
    /// The last of our graphical sessions ended (a desktop sign-out).
    LoggedOut,
    /// The machine is about to sleep. Send on `done` once locked (the inhibitor is released then).
    Suspending {
        /// Lock finished.
        done: oneshot::Sender<()>,
    },
}

/// The policy decision: which events lock, and with which reason.
pub fn lock_reason(event: &LogindEvent, policy: &LockPolicy) -> Option<LockReason> {
    match event {
        LogindEvent::ScreenLocked => policy.on_screen_lock.then_some(LockReason::ScreenLocked),
        LogindEvent::Suspending { .. } => policy.on_suspend.then_some(LockReason::Suspend),
        // A sign-out always locks, like an explicit Lock (not a policy choice).
        LogindEvent::LoggedOut => Some(LockReason::LoggedOut),
        LogindEvent::Watching => None,
    }
}

/// A raw logind signal, decoded but not yet filtered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawSignal {
    /// `Session.Lock` on `path`.
    SessionLock {
        /// Session object path.
        path: String,
    },
    /// `Session.LockedHint` changed on `path`.
    LockedHint {
        /// Session object path.
        path: String,
        /// New value.
        locked: bool,
    },
    /// `Manager.PrepareForSleep(start)`.
    PrepareForSleep {
        /// true = going to sleep, false = resumed.
        start: bool,
    },
}

/// What to do with a raw signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// One of our sessions locked.
    ScreenLocked,
    /// Going to sleep.
    Sleep,
    /// Woke up.
    Resume,
    /// Not for us.
    Ignore,
}

/// Classifies a raw signal; `is_ours` says whether a session path belongs to our uid.
pub fn classify(sig: &RawSignal, is_ours: impl Fn(&str) -> bool) -> Action {
    match sig {
        RawSignal::SessionLock { path } if is_ours(path) => Action::ScreenLocked,
        RawSignal::LockedHint { path, locked: true } if is_ours(path) => Action::ScreenLocked,
        RawSignal::PrepareForSleep { start: true } => Action::Sleep,
        RawSignal::PrepareForSleep { start: false } => Action::Resume,
        _ => Action::Ignore,
    }
}

/// Decodes a signal message into a [`RawSignal`] (`None` for anything else).
fn decode(msg: &Message) -> Option<RawSignal> {
    let h = msg.header();
    if h.message_type() != MsgType::Signal {
        return None;
    }
    let path = h.path()?.as_str().to_owned();
    let iface = h.interface()?.as_str().to_owned();
    let member = h.member()?.as_str().to_owned();
    match (iface.as_str(), member.as_str()) {
        (SESSION_IFACE, "Lock") => Some(RawSignal::SessionLock { path }),
        (MANAGER_IFACE, "PrepareForSleep") => {
            let start: bool = msg.body().deserialize().ok()?;
            Some(RawSignal::PrepareForSleep { start })
        }
        (PROPS_IFACE, "PropertiesChanged") => {
            let (iface, changed, _invalidated): (
                String,
                std::collections::HashMap<String, OwnedVariant>,
                Vec<String>,
            ) = msg.body().deserialize().ok()?;
            if iface != SESSION_IFACE {
                return None;
            }
            let locked = bool::try_from(changed.get("LockedHint")?).ok()?;
            Some(RawSignal::LockedHint { path, locked })
        }
        _ => None,
    }
}

/// Our uid's session object paths, from `ListSessions` (`a(susso)`).
async fn our_sessions(conn: &Connection, uid: u32) -> zbus::Result<HashSet<String>> {
    let reply = conn
        .call_method(
            Some(LOGIND),
            MANAGER_PATH,
            Some(MANAGER_IFACE),
            "ListSessions",
            &(),
        )
        .await?;
    let list: Vec<(String, u32, String, String, OwnedObjectPath)> = reply.body().deserialize()?;
    Ok(list
        .into_iter()
        .filter(|(_, u, _, _, _)| *u == uid)
        .map(|(_, _, _, _, p)| p.as_str().to_owned())
        .collect())
}

/// Our graphical sessions that are still live: `Type` x11/wayland/mir and `State` not "closing".
async fn live_graphical(conn: &Connection, sessions: &HashSet<String>) -> HashSet<String> {
    let mut out = HashSet::new();
    for path in sessions {
        let get = |prop: &'static str| {
            let path = path.clone();
            async move {
                conn.call_method(
                    Some(LOGIND),
                    path.as_str(),
                    Some(PROPS_IFACE),
                    "Get",
                    &(SESSION_IFACE, prop),
                )
                .await
                .ok()
                .and_then(|m| m.body().deserialize::<OwnedVariant>().ok())
                .and_then(|v| String::try_from(v).ok())
            }
        };
        let (Some(ty), Some(state)) = (get("Type").await, get("State").await) else {
            continue;
        };
        if session_is_live_desktop(&ty, &state) {
            out.insert(path.clone());
        }
    }
    out
}

/// A session of `Type` `ty` in `State` `state` is a live desktop.
pub fn session_is_live_desktop(ty: &str, state: &str) -> bool {
    GRAPHICAL.contains(&ty) && state != "closing"
}

/// Follows our live graphical sessions; says when the last one ended.
#[derive(Debug, Default)]
pub struct Desktops(HashSet<String>);

impl Desktops {
    /// The sessions seen now. `true` when there were some and now there are none (a sign-out).
    pub fn update(&mut self, live: HashSet<String>) -> bool {
        let ended = !self.0.is_empty() && live.is_empty();
        self.0 = live;
        ended
    }
}

/// Whether any of `sessions` has `LockedHint` set now (read at every (re)connect, so a screen lock
/// during a gap isn't missed; P3A-7).
async fn any_locked(conn: &Connection, sessions: &HashSet<String>) -> bool {
    for path in sessions {
        let r = conn
            .call_method(
                Some(LOGIND),
                path.as_str(),
                Some(PROPS_IFACE),
                "Get",
                &(SESSION_IFACE, "LockedHint"),
            )
            .await;
        let locked = r
            .ok()
            .and_then(|m| m.body().deserialize::<OwnedVariant>().ok())
            .and_then(|v| bool::try_from(&*v).ok());
        if locked == Some(true) {
            return true;
        }
    }
    false
}

/// Takes a `delay` sleep inhibitor (released by dropping the fd).
async fn take_inhibitor(conn: &Connection) -> Option<OwnedFd> {
    let r = conn
        .call_method(
            Some(LOGIND),
            MANAGER_PATH,
            Some(MANAGER_IFACE),
            "Inhibit",
            &(
                "sleep",
                "Password Vault",
                "Lock the vault before sleep",
                "delay",
            ),
        )
        .await;
    match r.and_then(|m| m.body().deserialize::<OwnedFd>()) {
        Ok(fd) => Some(fd),
        Err(e) => {
            tracing::warn!(error = %e, "no sleep inhibitor; the vault still locks on PrepareForSleep, but logind may not wait for it");
            None
        }
    }
}

async fn stream(conn: &Connection, rule: MatchRule<'_>) -> zbus::Result<MessageStream> {
    MessageStream::for_match_rule(rule, conn, None).await
}

async fn next(s: &mut MessageStream) -> Option<zbus::Result<Message>> {
    std::future::poll_fn(|cx| Pin::new(&mut *s).poll_next(cx)).await
}

/// Connects to the system bus and forwards our logind events until the bus goes away.
pub async fn run(events: mpsc::Sender<LogindEvent>) -> zbus::Result<()> {
    let uid = rustix::process::geteuid().as_raw();
    let conn = Connection::system().await?;
    let mut sessions = our_sessions(&conn, uid).await?;
    tracing::info!(sessions = sessions.len(), "logind: watching our sessions");

    let sig = || {
        MatchRule::builder()
            .msg_type(MsgType::Signal)
            .sender(LOGIND)
    };
    let mut lock_s = stream(
        &conn,
        sig()
            .interface(SESSION_IFACE)
            .member("Lock")
            .path_namespace(SESSION_NS)
            .build()?,
    )
    .await?;
    let mut props_s = stream(
        &conn,
        sig()
            .interface(PROPS_IFACE)
            .member("PropertiesChanged")
            .path_namespace(SESSION_NS)
            .add_arg(SESSION_IFACE)
            .build()?,
    )
    .await?;
    let mut sleep_s = stream(
        &conn,
        sig()
            .interface(MANAGER_IFACE)
            .member("PrepareForSleep")
            .path(MANAGER_PATH)
            .build()?,
    )
    .await?;

    let mut new_s = stream(
        &conn,
        sig()
            .interface(MANAGER_IFACE)
            .member("SessionNew")
            .path(MANAGER_PATH)
            .build()?,
    )
    .await?;
    let mut removed_s = stream(
        &conn,
        sig()
            .interface(MANAGER_IFACE)
            .member("SessionRemoved")
            .path(MANAGER_PATH)
            .build()?,
    )
    .await?;
    let mut desktops = Desktops::default();
    desktops.update(live_graphical(&conn, &sessions).await);
    let mut poll = tokio::time::interval(SESSION_POLL);
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    poll.tick().await;

    let mut inhibitor = take_inhibitor(&conn).await;
    if events.send(LogindEvent::Watching).await.is_err() {
        return Ok(());
    }
    // Subscribed first, then read: a lock between the two is seen either way.
    if any_locked(&conn, &sessions).await {
        tracing::info!("logind: a session is locked already");
        if events.send(LogindEvent::ScreenLocked).await.is_err() {
            return Ok(());
        }
    }
    loop {
        let changed = tokio::select! {
            m = next(&mut lock_s) => Ok(m),
            m = next(&mut props_s) => Ok(m),
            m = next(&mut sleep_s) => Ok(m),
            m = next(&mut new_s) => Err(m.is_none()),
            m = next(&mut removed_s) => Err(m.is_none()),
            _ = poll.tick() => Err(false),
        };
        let msg = match changed {
            Ok(m) => m,
            Err(true) => {
                return Err(zbus::Error::Failure("system bus connection closed".into()));
            }
            Err(false) => {
                // A session came or went, or the poll: is a desktop still there?
                match our_sessions(&conn, uid).await {
                    Ok(s) => sessions = s,
                    Err(e) => tracing::warn!(error = %e, "logind: ListSessions failed"),
                }
                if desktops.update(live_graphical(&conn, &sessions).await) {
                    tracing::info!("logind: the last desktop session ended");
                    if events.send(LogindEvent::LoggedOut).await.is_err() {
                        return Ok(());
                    }
                }
                continue;
            }
        };
        let msg = match msg {
            Some(Ok(m)) => m,
            Some(Err(e)) => {
                tracing::warn!(error = %e, "logind: bad message");
                continue;
            }
            None => return Err(zbus::Error::Failure("system bus connection closed".into())),
        };
        let Some(raw) = decode(&msg) else { continue };
        // A session we haven't seen (a new login): refresh the list once.
        if let RawSignal::SessionLock { path } | RawSignal::LockedHint { path, .. } = &raw
            && !sessions.contains(path)
        {
            match our_sessions(&conn, uid).await {
                Ok(s) => sessions = s,
                Err(e) => tracing::warn!(error = %e, "logind: ListSessions failed"),
            }
        }
        match classify(&raw, |p| sessions.contains(p)) {
            Action::ScreenLocked => {
                tracing::info!("logind: session locked");
                if events.send(LogindEvent::ScreenLocked).await.is_err() {
                    return Ok(());
                }
            }
            Action::Sleep => {
                tracing::info!("logind: preparing for sleep");
                let (done, wait) = oneshot::channel();
                if events.send(LogindEvent::Suspending { done }).await.is_err() {
                    return Ok(());
                }
                let _ = tokio::time::timeout(SLEEP_LOCK_WAIT, wait).await;
                drop(inhibitor.take());
            }
            Action::Resume => {
                tracing::info!("logind: resumed");
                if inhibitor.is_none() {
                    inhibitor = take_inhibitor(&conn).await;
                }
            }
            Action::Ignore => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OURS: &str = "/org/freedesktop/login1/session/_31";
    const THEIRS: &str = "/org/freedesktop/login1/session/_32";

    fn ours(p: &str) -> bool {
        p == OURS
    }

    #[test]
    fn signals_map_to_actions() {
        let lock = |path: &str| RawSignal::SessionLock { path: path.into() };
        let hint = |path: &str, locked| RawSignal::LockedHint {
            path: path.into(),
            locked,
        };
        assert_eq!(classify(&lock(OURS), ours), Action::ScreenLocked);
        assert_eq!(classify(&lock(THEIRS), ours), Action::Ignore);
        assert_eq!(classify(&hint(OURS, true), ours), Action::ScreenLocked);
        assert_eq!(
            classify(&hint(OURS, false), ours),
            Action::Ignore,
            "unlock never unlocks"
        );
        assert_eq!(classify(&hint(THEIRS, true), ours), Action::Ignore);
        assert_eq!(
            classify(&RawSignal::PrepareForSleep { start: true }, ours),
            Action::Sleep
        );
        assert_eq!(
            classify(&RawSignal::PrepareForSleep { start: false }, ours),
            Action::Resume
        );
    }

    #[test]
    fn the_last_desktop_ending_is_a_sign_out() {
        let set = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<HashSet<_>>();
        assert!(session_is_live_desktop("wayland", "active"));
        assert!(session_is_live_desktop("x11", "online"));
        assert!(!session_is_live_desktop("wayland", "closing"));
        assert!(!session_is_live_desktop("tty", "active"));
        let mut d = Desktops::default();
        assert!(!d.update(set(&[])), "no desktop yet (linger): nothing");
        assert!(!d.update(set(&[OURS])));
        assert!(!d.update(set(&[OURS, THEIRS])));
        assert!(!d.update(set(&[THEIRS])), "one of two ended");
        assert!(d.update(set(&[])), "the last one ended");
        assert!(!d.update(set(&[])), "once");
        let p = LockPolicy {
            on_screen_lock: false,
            on_suspend: false,
            ..LockPolicy::default()
        };
        assert_eq!(
            lock_reason(&LogindEvent::LoggedOut, &p),
            Some(LockReason::LoggedOut),
            "a sign-out always locks"
        );
    }

    #[test]
    fn policy_decides_the_lock() {
        let p = LockPolicy::default();
        assert_eq!(
            lock_reason(&LogindEvent::ScreenLocked, &p),
            Some(LockReason::ScreenLocked)
        );
        let (done, _rx) = oneshot::channel();
        let sleeping = LogindEvent::Suspending { done };
        assert_eq!(lock_reason(&sleeping, &p), Some(LockReason::Suspend));
        let off = LockPolicy {
            on_screen_lock: false,
            on_suspend: false,
            ..p
        };
        assert_eq!(lock_reason(&LogindEvent::ScreenLocked, &off), None);
        assert_eq!(lock_reason(&sleeping, &off), None);
    }

    /// Real system bus: lists our sessions and takes (then drops) a sleep inhibitor. Needs a system
    /// bus with logind (the server and the desktop have one, CI containers don't).
    #[tokio::test]
    #[ignore = "needs the system D-Bus with logind"]
    async fn real_logind() {
        let conn = Connection::system().await.unwrap();
        let uid = rustix::process::geteuid().as_raw();
        let sessions = our_sessions(&conn, uid).await.unwrap();
        eprintln!("our sessions: {}", sessions.len());
        let fd = take_inhibitor(&conn).await;
        eprintln!("inhibitor taken: {}", fd.is_some());
    }
}
