//! [`Fprintd`] against a fake `net.reactivated.Fprint` on a private bus. The system bus and its
//! fprintd are never touched. Skipped (with a note) where `dbus-daemon` isn't installed.

use std::collections::VecDeque;
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex as StdMutex;

use tokio::sync::Notify;
use zbus::object_server::SignalEmitter;
use zbus::{fdo, interface};

use super::*;

const DEVICE_PATH: &str = "/net/reactivated/Fprint/Device/0";
const WAIT: Duration = Duration::from_secs(5);

/// A throwaway `dbus-daemon`, killed on drop.
struct PrivateBus {
    child: Child,
    address: String,
}

impl PrivateBus {
    fn start() -> Option<Self> {
        let spawned = Command::new("dbus-daemon")
            .args([
                "--config-file",
                concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/tests/support/private-bus.conf"
                ),
                "--nofork",
                "--nopidfile",
                "--print-address=1",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn();
        let mut child = match spawned {
            Ok(c) => c,
            Err(e) => {
                eprintln!("dbus-daemon not available ({e}): skipping this fprintd test");
                return None;
            }
        };
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        Some(Self {
            child,
            address: line.trim().to_owned(),
        })
    }

    async fn connect(&self) -> Connection {
        zbus::connection::Builder::address(self.address.as_str())
            .build()
            .await
            .unwrap()
    }
}

impl Drop for PrivateBus {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// What the fake fprintd does and saw.
#[derive(Default)]
struct Fake {
    no_finger: bool,
    in_use: bool,
    /// `Claim` never answers.
    hang: bool,
    /// The `VerifyStatus` words each `VerifyStart` sends.
    scans: StdMutex<VecDeque<Vec<(&'static str, bool)>>>,
    log: StdMutex<Vec<String>>,
    logged: Notify,
    client: StdMutex<Option<String>>,
}

impl Fake {
    fn log(&self, what: impl Into<String>) {
        self.log.lock().unwrap().push(what.into());
        self.logged.notify_waiters();
    }

    fn calls(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }

    /// Waits until `what` was called `n` times.
    async fn saw(&self, what: &str, n: usize) {
        tokio::time::timeout(WAIT, async {
            loop {
                let next = self.logged.notified();
                tokio::pin!(next);
                next.as_mut().enable();
                if self.calls().iter().filter(|c| *c == what).count() >= n {
                    return;
                }
                next.await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("no {what} ({n}): {:?}", self.calls()));
    }
}

struct Manager;

#[interface(name = "net.reactivated.Fprint.Manager")]
impl Manager {
    async fn get_default_device(&self) -> OwnedObjectPath {
        OwnedObjectPath::try_from(DEVICE_PATH).unwrap()
    }
}

struct Reader(Arc<Fake>);

#[interface(name = "net.reactivated.Fprint.Device")]
impl Reader {
    async fn list_enrolled_fingers(&self, user: String) -> Vec<String> {
        self.0.log(format!("ListEnrolledFingers({user})"));
        if self.0.no_finger {
            Vec::new()
        } else {
            vec!["right-index-finger".into()]
        }
    }

    async fn claim(
        &self,
        user: String,
        #[zbus(header)] header: zbus::message::Header<'_>,
    ) -> fdo::Result<()> {
        *self.0.client.lock().unwrap() = header.sender().map(|s| s.to_string());
        self.0.log(format!("Claim({user})"));
        if self.0.hang {
            std::future::pending::<()>().await;
        }
        if self.0.in_use {
            return Err(fdo::Error::Failed("AlreadyInUse".into()));
        }
        Ok(())
    }

    async fn verify_start(
        &self,
        finger: String,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) {
        self.0.log(format!("VerifyStart({finger})"));
        let words = self.0.scans.lock().unwrap().pop_front();
        for (word, done) in words.unwrap_or_default() {
            Self::verify_status(&emitter, word, done).await.unwrap();
        }
    }

    async fn verify_stop(&self) {
        self.0.log("VerifyStop");
    }

    async fn release(&self) {
        self.0.log("Release");
    }

    #[zbus(signal)]
    async fn verify_status(
        emitter: &SignalEmitter<'_>,
        result: &str,
        done: bool,
    ) -> zbus::Result<()>;
}

fn me() -> u32 {
    rustix::process::getuid().as_raw()
}

struct Rig {
    bus: PrivateBus,
    service: Connection,
    fake: Arc<Fake>,
    reader: Fprintd,
}

async fn rig(fake: Fake) -> Option<Rig> {
    let bus = PrivateBus::start()?;
    let fake = Arc::new(fake);
    let service = zbus::connection::Builder::address(bus.address.as_str())
        .serve_at(MANAGER_PATH, Manager)
        .serve_at(DEVICE_PATH, Reader(fake.clone()))
        .name(FPRINT)
        .build()
        .await
        .unwrap();
    let reader = Fprintd::on(&bus.address, me());
    Some(Rig {
        bus,
        service,
        fake,
        reader,
    })
}

fn scans(list: &[&[(&'static str, bool)]]) -> Fake {
    Fake {
        scans: StdMutex::new(list.iter().map(|s| s.to_vec()).collect()),
        ..Fake::default()
    }
}

async fn event(rx: &mut UnboundedReceiver<FingerprintEvent>) -> Option<FingerprintEvent> {
    tokio::time::timeout(WAIT, rx.recv())
        .await
        .expect("an event or the end")
}

/// Every event up to the end.
async fn all(mut rx: UnboundedReceiver<FingerprintEvent>) -> Vec<&'static str> {
    let mut out = Vec::new();
    while let Some(e) = event(&mut rx).await {
        out.push(match e {
            FingerprintEvent::Ready => "ready",
            FingerprintEvent::ScanAgain => "again",
            FingerprintEvent::NoMatch => "no",
            FingerprintEvent::Match(_) => "match",
        });
    }
    out
}

async fn say(conn: &Connection, to: Option<&str>, path: &str, word: &str, done: bool) {
    conn.emit_signal(to, path, DEVICE_IFACE, "VerifyStatus", &(word, done))
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retries_a_wrong_finger_then_a_match() {
    let Some(r) = rig(scans(&[
        &[
            ("verify-retry-scan", false),
            ("verify-swipe-too-short", false),
            ("verify-finger-not-centered", false),
            ("verify-remove-and-retry", false),
            ("verify-no-match", true),
        ],
        &[("verify-match", true)],
    ]))
    .await
    else {
        return;
    };
    let got = all(r.reader.start()).await;
    assert_eq!(
        got,
        ["ready", "again", "again", "again", "again", "no", "match"]
    );
    r.fake.saw("Release", 1).await;
    assert_eq!(
        r.fake.calls(),
        [
            "ListEnrolledFingers()",
            "Claim()",
            "VerifyStart(any)",
            "VerifyStop",
            "VerifyStart(any)",
            "VerifyStop",
            "Release",
        ]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_else_approves() {
    for word in [
        ("verify-match", false),
        ("verify-disconnected", true),
        ("verify-unknown-error", true),
        ("verify-matched", true),
        ("", true),
    ] {
        // A match after it must not count either.
        let Some(r) = rig(scans(&[&[word, ("verify-match", true)]])).await else {
            return;
        };
        assert_eq!(all(r.reader.start()).await, ["ready"], "{word:?}");
        r.fake.saw("Release", 1).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_fprintd_of_another_user_is_not_used() {
    let Some(mut r) = rig(scans(&[&[("verify-match", true)]])).await else {
        return;
    };
    r.reader = Fprintd::on(&r.bus.address, me().wrapping_add(1));
    assert!(all(r.reader.start()).await.is_empty());
    assert!(r.fake.calls().is_empty(), "it isn't even asked");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_the_claimed_device_of_the_checked_fprintd_counts() {
    let Some(r) = rig(Fake::default()).await else {
        return;
    };
    let mut rx = r.reader.start();
    assert_eq!(event(&mut rx).await, Some(FingerprintEvent::Ready));
    let client = r.fake.client.lock().unwrap().clone().unwrap();
    let other = r.bus.connect().await;
    // Another process: to everyone, and straight to the daemon.
    say(&other, None, DEVICE_PATH, "verify-match", true).await;
    say(&other, Some(&client), DEVICE_PATH, "verify-match", true).await;
    // fprintd, about another device.
    let device_1 = "/net/reactivated/Fprint/Device/1";
    say(&r.service, None, device_1, "verify-match", true).await;
    say(&r.service, Some(&client), device_1, "verify-match", true).await;
    let early = tokio::time::timeout(Duration::from_millis(300), rx.recv()).await;
    assert!(early.is_err(), "{early:?}");
    say(&r.service, None, DEVICE_PATH, "verify-match", true).await;
    assert!(matches!(
        event(&mut rx).await,
        Some(FingerprintEvent::Match(_))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_service_no_finger_or_in_use_means_no_reader() {
    let Some(bus) = PrivateBus::start() else {
        return;
    };
    assert!(
        all(Fprintd::on(&bus.address, me()).start())
            .await
            .is_empty()
    );
    let gone = Fprintd::on("unix:path=/nonexistent/pvault-test-bus", me());
    assert!(all(gone.start()).await.is_empty());

    let none = Fake {
        no_finger: true,
        ..Fake::default()
    };
    let r = rig(none).await.unwrap();
    assert!(all(r.reader.start()).await.is_empty());
    assert_eq!(r.fake.calls(), ["ListEnrolledFingers()"], "never claimed");

    let in_use = Fake {
        in_use: true,
        ..Fake::default()
    };
    let r = rig(in_use).await.unwrap();
    assert!(all(r.reader.start()).await.is_empty());
    assert!(!r.fake.calls().contains(&"VerifyStart(any)".to_owned()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropping_the_receiver_releases_the_reader_for_the_next_one() {
    let Some(r) = rig(Fake::default()).await else {
        return;
    };
    let mut first = r.reader.start();
    assert_eq!(event(&mut first).await, Some(FingerprintEvent::Ready));
    let mut second = r.reader.start();
    drop(first);
    assert_eq!(event(&mut second).await, Some(FingerprintEvent::Ready));
    drop(second);
    r.fake.saw("Release", 2).await;
    let one = [
        "ListEnrolledFingers()",
        "Claim()",
        "VerifyStart(any)",
        "VerifyStop",
        "Release",
    ];
    assert_eq!(r.fake.calls(), [one, one].concat(), "never two at once");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_claim_given_up_halfway_is_released() {
    let Some(r) = rig(Fake {
        hang: true,
        ..Fake::default()
    })
    .await
    else {
        return;
    };
    let rx = r.reader.start();
    r.fake.saw("Claim()", 1).await;
    drop(rx);
    r.fake.saw("Release", 1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fprintd_going_away_ends_it() {
    let Some(r) = rig(Fake::default()).await else {
        return;
    };
    let mut rx = r.reader.start();
    assert_eq!(event(&mut rx).await, Some(FingerprintEvent::Ready));
    r.service.close().await.unwrap();
    assert_eq!(event(&mut rx).await, None);
}

#[test]
fn the_production_reader_is_roots_on_the_system_bus() {
    let f = Fprintd::system();
    assert_eq!(f.uid, 0);
    assert_eq!(f.address, "unix:path=/run/dbus/system_bus_socket");
}
