//! D114: the fingerprint reader through fprintd (`docs/spec/fingerprint.md` §4), the Linux
//! [`FingerprintReader`].
//!
//! Each verification is one task with its own connection to the **system** bus:
//!
//! 1. Who answers: `net.reactivated.Fprint` is resolved to its unique owner (started first if
//!    needed), whose Unix user must be 0. Every call after that goes to the unique name, and only
//!    `VerifyStatus` signals with that sender and the claimed device's path are read. The bus
//!    itself sets a message's sender, so no other process can answer.
//! 2. `GetDefaultDevice`, `ListEnrolledFingers("")` not empty, `Claim("")`, `VerifyStart("any")`.
//! 3. Until `verify-match`, a word that isn't "try again", or the receiver is dropped.
//! 4. `VerifyStop` and `Release`, also when the receiver was dropped while a call was under way.
//!    The connection closes with the task, on which fprintd gives up a claim by itself.
//!
//! Everything waits for the receiver to be dropped at the same time, so a hanging fprintd holds up
//! nothing but this task; the last step has a timeout of its own.

use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_core::Stream;
use serde::Serialize;
use tokio::sync::Mutex;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use zbus::fdo::DBusProxy;
use zbus::match_rule::MatchRule;
use zbus::message::Type as MsgType;
use zbus::names::{BusName, OwnedUniqueName, WellKnownName};
use zbus::zvariant::DynamicType;
use zbus::{Connection, Message, MessageStream, OwnedObjectPath};

use crate::backend::{FingerprintEvent, FingerprintReader};

/// The system bus's own address. Not `DBUS_SYSTEM_BUS_ADDRESS`: whoever can set this process's
/// environment could point it at a bus of theirs.
const SYSTEM_BUS: &str = "unix:path=/run/dbus/system_bus_socket";
const FPRINT: &str = "net.reactivated.Fprint";
const MANAGER_PATH: &str = "/net/reactivated/Fprint/Manager";
const MANAGER_IFACE: &str = "net.reactivated.Fprint.Manager";
const DEVICE_IFACE: &str = "net.reactivated.Fprint.Device";
/// How long stopping and releasing may take before the connection is closed anyway.
const RELEASE_WAIT: Duration = Duration::from_secs(2);

/// fprintd on the system bus.
pub struct Fprintd {
    address: String,
    /// The Unix user fprintd must run as.
    uid: u32,
    /// Held by a verification until it released the reader: the next one waits for it instead of
    /// finding the reader in use by ourselves.
    turn: Arc<Mutex<()>>,
}

impl Fprintd {
    /// The system's fprintd, run by root.
    pub fn system() -> Self {
        Self {
            address: SYSTEM_BUS.to_owned(),
            uid: 0,
            turn: Arc::default(),
        }
    }

    /// A fake on a private bus, whose owner isn't root.
    #[cfg(test)]
    fn on(address: &str, uid: u32) -> Self {
        Self {
            address: address.to_owned(),
            uid,
            turn: Arc::default(),
        }
    }
}

impl FingerprintReader for Fprintd {
    fn start(&self) -> UnboundedReceiver<FingerprintEvent> {
        let (tx, rx) = unbounded_channel();
        let (address, uid, turn) = (self.address.clone(), self.uid, self.turn.clone());
        tokio::spawn(async move {
            let _turn = tokio::select! {
                () = tx.closed() => return,
                turn = turn.lock() => turn,
            };
            let mut claimed = None;
            let r = tokio::select! {
                biased;
                () = tx.closed() => Ok(()),
                r = verify(&address, uid, &tx, &mut claimed) => r,
            };
            if let Err(e) = r {
                // No reader, no finger enrolled, or in use: normal on most computers.
                tracing::debug!(error = %e, "no fingerprint for this prompt");
            }
            if let Some(device) = claimed {
                device.release().await;
            }
        });
        rx
    }
}

/// Why a verification ended without a match.
#[derive(Debug, thiserror::Error)]
enum Error {
    #[error("{0}")]
    Bus(#[from] zbus::Error),
    #[error("{0}")]
    Fdo(#[from] zbus::fdo::Error),
    #[error("fprintd runs as uid {0}")]
    Owner(u32),
    #[error("no finger enrolled")]
    NotEnrolled,
    #[error("fprintd went away")]
    Gone,
    /// `VerifyStatus` ended it: the word, if it is one we know.
    #[error("fprintd ended the verification ({0})")]
    Ended(&'static str),
}

/// A device of the checked fprintd.
struct Device {
    conn: Connection,
    owner: OwnedUniqueName,
    path: OwnedObjectPath,
}

impl Device {
    async fn call<B>(&self, method: &str, body: &B) -> zbus::Result<Message>
    where
        B: Serialize + DynamicType,
    {
        self.conn
            .call_method(
                Some(self.owner.as_str()),
                self.path.as_str(),
                Some(DEVICE_IFACE),
                method,
                body,
            )
            .await
    }

    /// Whatever state it is in: an error only says that there was nothing to stop or release.
    async fn release(self) {
        let done = tokio::time::timeout(RELEASE_WAIT, async {
            let _ = self.call("VerifyStop", &()).await;
            self.call("Release", &()).await
        })
        .await;
        if !matches!(done, Ok(Ok(_))) {
            tracing::debug!("fprintd didn't confirm the release; closing the connection");
        }
        let _ = tokio::time::timeout(RELEASE_WAIT, self.conn.close()).await;
    }
}

async fn next<S: Stream + Unpin>(s: &mut S) -> Option<S::Item> {
    std::future::poll_fn(|cx| std::pin::Pin::new(&mut *s).poll_next(cx)).await
}

/// One verification, up to its end. `claimed` is set from just before the claim: the caller
/// releases it, also when it stops this halfway.
async fn verify(
    address: &str,
    uid: u32,
    tx: &UnboundedSender<FingerprintEvent>,
    claimed: &mut Option<Device>,
) -> Result<(), Error> {
    let conn = zbus::connection::Builder::address(address).build().await?;
    let bus = DBusProxy::new(&conn).await?;
    let name = WellKnownName::try_from(FPRINT)?;
    // An error here is either "can't be started" or "runs without a service file": the next call
    // tells which.
    let _ = bus.start_service_by_name(name.clone(), 0).await;
    let owner = bus.get_name_owner(BusName::from(name)).await?;
    let runs_as = bus
        .get_connection_unix_user(BusName::from(owner.inner().clone()))
        .await?;
    if runs_as != uid {
        tracing::warn!(uid = runs_as, "fprintd isn't run by root; not used");
        return Err(Error::Owner(runs_as));
    }
    let path: OwnedObjectPath = conn
        .call_method(
            Some(owner.as_str()),
            MANAGER_PATH,
            Some(MANAGER_IFACE),
            "GetDefaultDevice",
            &(),
        )
        .await?
        .body()
        .deserialize()?;
    let device = Device { conn, owner, path };
    // The empty user name is the caller; the daemon never names another one.
    let fingers: Vec<String> = device
        .call("ListEnrolledFingers", &"")
        .await?
        .body()
        .deserialize()?;
    if fingers.is_empty() {
        return Err(Error::NotEnrolled);
    }
    let device = claimed.insert(device);
    device.call("Claim", &"").await?;
    // After the claim: only this verification's words are read.
    let status = MatchRule::builder()
        .msg_type(MsgType::Signal)
        .sender(device.owner.as_str())
        .path(device.path.as_str())
        .interface(DEVICE_IFACE)
        .member("VerifyStatus")
        .build()?;
    let mut status = MessageStream::for_match_rule(status, &device.conn, None).await?;
    let gone = MatchRule::builder()
        .msg_type(MsgType::Signal)
        .sender("org.freedesktop.DBus")
        .interface("org.freedesktop.DBus")
        .member("NameOwnerChanged")
        .arg(0, device.owner.as_str())
        .build()?;
    let mut gone = MessageStream::for_match_rule(gone, &device.conn, None).await?;
    device.call("VerifyStart", &"any").await?;
    if tx.send(FingerprintEvent::Ready).is_err() {
        return Ok(());
    }
    loop {
        let message = tokio::select! {
            m = next(&mut status) => m.ok_or(Error::Gone)??,
            _ = next(&mut gone) => return Err(Error::Gone),
        };
        let at = Instant::now();
        if !from_device(&message, device) {
            continue;
        }
        let (word, done): (String, bool) = message.body().deserialize()?;
        let event = match word.as_str() {
            "verify-match" if done => {
                let _ = tx.send(FingerprintEvent::Match(at));
                return Ok(());
            }
            "verify-no-match" => FingerprintEvent::NoMatch,
            "verify-retry-scan"
            | "verify-swipe-too-short"
            | "verify-finger-not-centered"
            | "verify-remove-and-retry" => FingerprintEvent::ScanAgain,
            "verify-match" => return Err(Error::Ended("a match that isn't done")),
            "verify-disconnected" => return Err(Error::Ended("the reader was unplugged")),
            "verify-unknown-error" => return Err(Error::Ended("an unknown error")),
            _ => return Err(Error::Ended("an unknown word")),
        };
        if tx.send(event).is_err() {
            return Ok(());
        }
        if done {
            // This scan is over; the next try is a new one, on the same claim.
            device.call("VerifyStop", &()).await?;
            device.call("VerifyStart", &"any").await?;
        }
    }
}

/// Whether the bus says `message` comes from the claimed device. The match rule asks for the same;
/// this doesn't rely on it.
fn from_device(message: &Message, device: &Device) -> bool {
    let h = message.header();
    h.message_type() == MsgType::Signal
        && h.sender().map(|s| s.as_str()) == Some(device.owner.as_str())
        && h.path().map(|p| p.as_str()) == Some(device.path.as_str())
        && h.interface().map(|i| i.as_str()) == Some(DEVICE_IFACE)
        && h.member().map(|m| m.as_str()) == Some("VerifyStatus")
}

#[cfg(test)]
mod tests;
