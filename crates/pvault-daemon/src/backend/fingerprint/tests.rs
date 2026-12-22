//! [`Finger`] in the approval ceremony and the verify prompt, with a fake reader and a fake key.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::SeqCst};
use std::sync::{Condvar, Mutex};
use std::time::Duration;

use pvault_core::secret::SecretString;
use pvault_native::ipc::server::PeerInfo;
use pvault_native::ipc::{
    ClientKind, ErrorCode, Event, IpcError, Prompt, PromptAnswer, PromptAudience, PromptKind,
    PromptUnlockMethod, SecretField,
};
use tokio::sync::broadcast;
use tokio::task::JoinHandle;

use super::*;
use crate::backend::ceremony::{Approved, approve_with_touch};
use crate::backend::verify_user::{Verify, ask};
use crate::backend::{KeyError, SecurityKeys, TouchApproval, TouchOutcome};
use crate::daemon::{LivePrompt, Owner, with_audience};

const CONN: u64 = 7;
const PIN: &str = "synthetic-pin";

/// A security key: a call waits until it is touched or cancelled.
#[derive(Default)]
struct FakeKey {
    unplugged: AtomicBool,
    /// It holds no approval key: the first call says `PinRequired` at once.
    needs_pin: AtomicBool,
    calls: AtomicU32,
    /// `Some(true)` = touched, `Some(false)` = cancelled.
    ended: Mutex<Option<bool>>,
    changed: Condvar,
}

impl FakeKey {
    fn end(&self, touched: bool) {
        *self.ended.lock().unwrap() = Some(touched);
        self.changed.notify_all();
    }
}

impl SecurityKeys for FakeKey {
    fn register(
        &self,
        _: &serde_json::Value,
        _: &str,
        _: &SecretString,
    ) -> Result<serde_json::Value, KeyError> {
        Err(KeyError::NoDevice)
    }
    fn assert(
        &self,
        _: &serde_json::Value,
        _: &str,
        _: &SecretString,
    ) -> Result<serde_json::Value, KeyError> {
        Err(KeyError::NoDevice)
    }
    fn approve_with_touch(
        &self,
        _: &TouchApproval,
        pin: Option<&SecretString>,
    ) -> Result<TouchOutcome, KeyError> {
        self.calls.fetch_add(1, SeqCst);
        if self.unplugged.load(SeqCst) {
            return Err(KeyError::NoDevice);
        }
        if pin.is_none() && self.needs_pin.load(SeqCst) {
            return Err(KeyError::PinRequired);
        }
        let ended = self.ended.lock().unwrap();
        let mut ended = self.changed.wait_while(ended, |e| e.is_none()).unwrap();
        if ended.take() == Some(true) {
            Ok(TouchOutcome::Verified {
                server_credential_id: vec![1; 16],
                created: None,
                approved_at: None,
            })
        } else {
            Err(KeyError::Timeout)
        }
    }
    fn key_present(&self) -> Option<bool> {
        Some(!self.unplugged.load(SeqCst))
    }
    fn cancel(&self) {
        self.end(false);
    }
}

struct Rig {
    prompts: Arc<Prompter>,
    events: broadcast::Receiver<Event>,
    key: Arc<FakeKey>,
    reader: Arc<FakeReader>,
}

/// The owner's window on [`CONN`], and a UI that confirms showing each prompt once.
fn rig() -> Rig {
    let r = hidden_rig();
    let (prompts, mut events) = (r.prompts.clone(), r.events.resubscribe());
    tokio::spawn(async move {
        let mut seen = std::collections::HashSet::new();
        while let Ok(e) = events.recv().await {
            if let Event::Prompt(p) = e
                && pvault_native::ipc::prompt_ui::confirms_shown(&p.kind)
                && seen.insert(p.prompt_id)
            {
                let _ = prompts.shown(&peer(CONN), p.prompt_id, p.kind);
            }
        }
    });
    r
}

fn peer(conn_id: u64) -> PeerInfo {
    PeerInfo {
        uid: 0,
        pid: None,
        client: ClientKind::Desktop,
        conn_id,
    }
}

/// Nobody says that a prompt is on screen.
fn hidden_rig() -> Rig {
    let (tx, events) = broadcast::channel(64);
    let prompts = Arc::new(Prompter::new(tx));
    prompts.set_owner(Some(Owner {
        conn_id: CONN,
        client: ClientKind::Desktop,
    }));
    Rig {
        prompts,
        events,
        key: Arc::default(),
        reader: Arc::default(),
    }
}

fn finger(reader: &Arc<FakeReader>) -> Finger<'static> {
    let reader: Arc<dyn FingerprintReader> = reader.clone();
    Finger::when(move || {
        let reader = reader.clone();
        Box::pin(async move { Some(reader) })
    })
}

fn release(title: &str) -> PromptKind {
    PromptKind::ApproveRelease {
        what: "the password".into(),
        item_title: title.into(),
        requester: "a synthetic client".into(),
    }
}

impl Rig {
    fn approve_with(
        &self,
        mut finger: Finger<'static>,
        live: Option<LivePrompt>,
    ) -> JoinHandle<Result<Approved, IpcError>> {
        let prompts = self.prompts.clone();
        let keys: Arc<dyn SecurityKeys> = self.key.clone();
        tokio::spawn(with_audience(
            PromptAudience::Connection(CONN),
            async move {
                approve_with_touch(
                    &keys,
                    &prompts,
                    &mut finger,
                    release("Forge"),
                    live,
                    vec![vec![1; 16]],
                    Vec::new(),
                )
                .await
            },
        ))
    }

    fn approve(&self) -> JoinHandle<Result<Approved, IpcError>> {
        self.approve_with(finger(&self.reader), None)
    }

    async fn prompt(&mut self) -> Prompt {
        self.prompt_where(|_| true).await
    }

    async fn prompt_where(&mut self, want: impl Fn(&Prompt) -> bool) -> Prompt {
        loop {
            let e = tokio::time::timeout(Duration::from_secs(5), self.events.recv())
                .await
                .expect("a prompt")
                .unwrap();
            if let Event::Prompt(p) = e
                && want(&p)
            {
                return p;
            }
        }
    }

    /// The prompt once it says `state`.
    async fn says(&mut self, state: Option<FingerprintState>) -> Prompt {
        self.prompt_where(|p| p.fingerprint == state).await
    }

    /// The `n`th verification's sender, once it was started.
    async fn scan(&self, n: usize) -> tokio::sync::mpsc::UnboundedSender<FingerprintEvent> {
        for _ in 0..500 {
            if let Some(tx) = self.reader.0.lock().unwrap().get(n) {
                return tx.clone();
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("the reader wasn't started ({n})");
    }

    fn scans(&self) -> usize {
        self.reader.0.lock().unwrap().len()
    }

    /// Waits until the key is asked.
    async fn blinking(&self, calls: u32) {
        while self.key.calls.load(SeqCst) < calls {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    fn answer(&self, id: u64, a: PromptAnswer) {
        self.prompts.answer(&peer(CONN), id, a).unwrap();
    }
}

async fn ended<T>(t: JoinHandle<T>) -> T {
    tokio::time::timeout(Duration::from_secs(5), t)
        .await
        .expect("it ends")
        .unwrap()
}

fn is_touch(r: &Result<Approved, IpcError>) -> bool {
    matches!(r, Ok(Approved::Touch(..)))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_match_approves_and_the_key_stops_waiting() {
    let mut r = rig();
    let touched: Arc<Mutex<Option<tokio::time::Instant>>> = Arc::default();
    let shown: Arc<Mutex<Vec<u32>>> = Arc::default();
    let (changes, changed) = tokio::sync::watch::channel(0u32);
    let live = LivePrompt {
        changes: changed,
        render: Box::new({
            let now = changes.subscribe();
            move || {
                let rev = *now.borrow();
                (rev, release(&format!("Forge {rev}")))
            }
        }),
        shown: Box::new({
            let shown = shown.clone();
            move |rev| shown.lock().unwrap().push(rev)
        }),
        touched: Box::new({
            let touched = touched.clone();
            move |at| *touched.lock().unwrap() = Some(at)
        }),
    };
    let t = r.approve_with(finger(&r.reader), Some(live));
    let first = r.prompt().await;
    assert_eq!(first.fingerprint, None, "nothing said before it works");
    let tx = r.scan(0).await;
    r.blinking(1).await;
    tx.send(FingerprintEvent::Ready).unwrap();
    let ready = r.says(Some(FingerprintState::Ready)).await;
    assert_eq!(ready.prompt_id, first.prompt_id);
    assert_eq!(ready.kind, first.kind, "only the note changed");
    // The content grows; nobody confirmed showing it when the finger matches.
    changes.send_replace(1);
    r.prompt_where(|p| p.kind == release("Forge 1")).await;
    let at = Instant::now();
    tx.send(FingerprintEvent::Match(at)).unwrap();
    assert!(matches!(ended(t).await, Ok(Approved::Fingerprint)));
    assert_eq!(
        *touched.lock().unwrap(),
        Some(tokio::time::Instant::from_std(at)),
        "what was confirmed after the match doesn't count"
    );
    assert_eq!(*shown.lock().unwrap(), [0], "only the first content");
    assert!(tx.is_closed(), "the reader is released");
    assert!(!r.prompts.is_open(first.prompt_id));
    // The key's call takes the cancel and returns.
    while r.key.ended.lock().unwrap().is_some() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // The next approval gets its own touch.
    let t = r.approve();
    r.blinking(2).await;
    r.key.end(true);
    assert!(is_touch(&ended(t).await));
}

/// A prompt queued behind another one: the finger given to the one in front must not approve it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_prompt_that_is_not_on_screen_gets_no_finger() {
    let mut r = hidden_rig();
    let hidden = r.approve();
    let p = r.prompt().await;
    r.blinking(1).await;
    // Someone else's word, and a word about another content, don't count.
    assert!(
        r.prompts
            .shown(&peer(CONN + 1), p.prompt_id, p.kind.clone())
            .is_err()
    );
    r.prompts
        .shown(&peer(CONN), p.prompt_id, release("Other"))
        .unwrap();
    tokio::time::sleep(SETTLE + Duration::from_millis(200)).await;
    assert_eq!(r.scans(), 0);
    // It reaches the front.
    let at = Instant::now();
    r.prompts
        .shown(&peer(CONN), p.prompt_id, p.kind.clone())
        .unwrap();
    let tx = r.scan(0).await;
    assert!(at.elapsed() >= SETTLE, "not the finger still lying there");
    tx.send(FingerprintEvent::Match(Instant::now())).unwrap();
    assert!(matches!(ended(hidden).await, Ok(Approved::Fingerprint)));
}

/// A release prompt also goes to the connection that asked for the secret: its own word that the
/// prompt is on screen starts no reader.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_requester_cannot_say_that_the_prompt_is_on_screen() {
    let mut r = hidden_rig();
    r.prompts.set_owner(Some(Owner {
        conn_id: CONN + 1,
        client: ClientKind::Desktop,
    }));
    let t = r.approve();
    let p = r.prompt().await;
    r.prompts
        .shown(&peer(CONN), p.prompt_id, p.kind.clone())
        .unwrap();
    tokio::time::sleep(SETTLE + Duration::from_millis(200)).await;
    assert_eq!(r.scans(), 0);
    r.key.end(true);
    assert!(is_touch(&ended(t).await));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_touch_wins_and_the_reader_is_released() {
    let r = rig();
    let t = r.approve();
    let tx = r.scan(0).await;
    tx.send(FingerprintEvent::Ready).unwrap();
    r.key.end(true);
    assert!(is_touch(&ended(t).await));
    assert!(tx.is_closed());
    assert_eq!(r.scans(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_match_approves_with_no_key_plugged_in() {
    let mut r = rig();
    r.key.unplugged.store(true, SeqCst);
    let t = r.approve();
    r.prompt_where(|p| p.key_missing).await;
    let tx = r.scan(0).await;
    tx.send(FingerprintEvent::Ready).unwrap();
    let p = r.says(Some(FingerprintState::Ready)).await;
    assert!(p.key_missing, "both notes show");
    tx.send(FingerprintEvent::Match(Instant::now())).unwrap();
    assert!(matches!(ended(t).await, Ok(Approved::Fingerprint)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn three_wrong_fingers_leave_only_the_key() {
    let mut r = rig();
    let t = r.approve();
    let tx = r.scan(0).await;
    tx.send(FingerprintEvent::Ready).unwrap();
    for _ in 0..5 {
        tx.send(FingerprintEvent::ScanAgain).unwrap();
    }
    r.says(Some(FingerprintState::ScanAgain)).await;
    for _ in 0..2 {
        tx.send(FingerprintEvent::NoMatch).unwrap();
    }
    r.says(Some(FingerprintState::NoMatch)).await;
    assert!(!tx.is_closed(), "scanning again isn't a try");
    tx.send(FingerprintEvent::NoMatch).unwrap();
    r.says(Some(FingerprintState::Failed)).await;
    assert!(tx.is_closed());
    // A match that comes too late has nobody to go to.
    assert!(tx.send(FingerprintEvent::Match(Instant::now())).is_err());
    assert!(!t.is_finished());
    r.key.end(true);
    assert!(is_touch(&ended(t).await));
    assert_eq!(r.scans(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reader_that_goes_away_leaves_the_prompt_as_without_one() {
    let mut r = rig();
    let t = r.approve();
    let tx = r.scan(0).await;
    tx.send(FingerprintEvent::Ready).unwrap();
    r.says(Some(FingerprintState::Ready)).await;
    r.reader.0.lock().unwrap().clear();
    drop(tx);
    r.says(None).await;
    r.key.end(true);
    assert!(is_touch(&ended(t).await));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn where_it_does_not_count_the_reader_is_never_started() {
    let mut r = rig();
    // The gate says no (a keyless account, or the policy `touch`).
    let asked = Arc::new(AtomicU32::new(0));
    let a = asked.clone();
    let t = r.approve_with(
        Finger::when(move || {
            a.fetch_add(1, SeqCst);
            Box::pin(async { None })
        }),
        None,
    );
    let p = r.prompt().await;
    r.blinking(1).await;
    // Past the time the reader waits after the prompt appeared.
    tokio::time::sleep(SETTLE + Duration::from_millis(100)).await;
    r.key.end(true);
    assert!(is_touch(&ended(t).await));
    assert_eq!(asked.load(SeqCst), 1);
    assert_eq!(r.scans(), 0);
    while let Ok(e) = r.events.try_recv() {
        assert!(!matches!(e, Event::Prompt(_)), "the prompt never changed");
    }
    assert_eq!(p.fingerprint, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_gate_that_hangs_delays_nothing() {
    let r = rig();
    let t = r.approve_with(Finger::when(|| Box::pin(std::future::pending())), None);
    r.blinking(1).await;
    r.key.end(true);
    assert!(is_touch(&ended(t).await));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancel_a_lock_and_a_dropped_request_release_the_reader() {
    for how in ["deny", "lock", "drop", "click"] {
        let mut r = rig();
        let t = r.approve();
        let p = r.prompt().await;
        let tx = r.scan(0).await;
        r.blinking(1).await;
        match how {
            "deny" => r.answer(p.prompt_id, PromptAnswer::Deny),
            // A lock closes every prompt.
            "lock" => r.prompts.close(p.prompt_id),
            "drop" => t.abort(),
            _ => r.answer(p.prompt_id, PromptAnswer::Approve),
        }
        tokio::time::timeout(Duration::from_secs(5), tx.closed())
            .await
            .expect(how);
        match how {
            // A click approves nothing: the key still can.
            "click" => {
                assert!(!t.is_finished());
                r.key.end(true);
                assert!(is_touch(&ended(t).await));
            }
            "drop" => assert!(t.await.unwrap_err().is_cancelled()),
            _ => assert_eq!(ended(t).await.unwrap_err().code, ErrorCode::Cancelled),
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_timeout_releases_the_reader() {
    let r = rig();
    // Unplugged, so no blocking call holds the paused clock.
    r.key.unplugged.store(true, SeqCst);
    let t = r.approve();
    let tx = r.scan(0).await;
    let e = t.await.unwrap().unwrap_err();
    assert_eq!(e.code, ErrorCode::Timeout);
    assert!(tx.is_closed());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_reader_is_off_while_the_keys_pin_is_asked() {
    let mut r = rig();
    r.key.needs_pin.store(true, SeqCst);
    let t = r.approve();
    let p = r
        .prompt_where(|p| matches!(p.kind, PromptKind::SecurityKeyPin { .. }))
        .await;
    let before = r.scans();
    for tx in r.reader.0.lock().unwrap().iter() {
        assert!(tx.is_closed(), "a match can't approve what isn't shown");
    }
    r.answer(
        p.prompt_id,
        PromptAnswer::Secret(SecretField::from_str_copy(PIN)),
    );
    // The approval is shown again, and the reader works for it.
    let tx = r.scan(before).await;
    tx.send(FingerprintEvent::Match(Instant::now())).unwrap();
    assert!(matches!(ended(t).await, Ok(Approved::Fingerprint)));
}

fn verify_kind() -> PromptKind {
    PromptKind::VerifyUser {
        purpose: "sign in to example.com with a passkey".into(),
        method: PromptUnlockMethod::QuickUnlockPin,
        attempts_left: Some(5),
        error: None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_verify_prompt_takes_the_pin_or_a_match() {
    let mut r = rig();
    let shared = r.prompts.clone();
    let run = |mut finger: Finger<'static>, timeout| {
        let prompts = shared.clone();
        tokio::spawn(with_audience(
            PromptAudience::Connection(CONN),
            async move {
                let a = ask(&prompts, &mut finger, verify_kind(), timeout).await;
                (a, finger)
            },
        ))
    };
    let long = Duration::from_secs(60);

    let t = run(finger(&r.reader), long);
    let tx = r.scan(0).await;
    // Two wrong fingers, then a typed PIN.
    tx.send(FingerprintEvent::NoMatch).unwrap();
    tx.send(FingerprintEvent::NoMatch).unwrap();
    let p = r.says(Some(FingerprintState::NoMatch)).await;
    r.answer(
        p.prompt_id,
        PromptAnswer::Secret(SecretField::from_str_copy(PIN)),
    );
    let (a, kept) = ended(t).await;
    assert!(matches!(a, Ok(Verify::Answer(PromptAnswer::Secret(_)))));
    assert!(tx.is_closed());

    // Asked again (the PIN was wrong): one finger is left, not three.
    let t = run(kept, long);
    let tx = r.scan(1).await;
    tx.send(FingerprintEvent::NoMatch).unwrap();
    let p = r.says(Some(FingerprintState::Failed)).await;
    assert!(tx.is_closed());
    r.answer(p.prompt_id, PromptAnswer::Cancel);
    let (a, kept) = ended(t).await;
    assert!(matches!(a, Ok(Verify::Answer(PromptAnswer::Cancel))));
    let t = run(kept, Duration::from_millis(100));
    let (a, _) = ended(t).await;
    assert_eq!(a.unwrap_err().code, ErrorCode::Timeout);
    assert_eq!(r.scans(), 2, "not started again after three");

    // A match.
    let t = run(finger(&r.reader), long);
    let tx = r.scan(2).await;
    tx.send(FingerprintEvent::Match(Instant::now())).unwrap();
    assert!(matches!(ended(t).await.0, Ok(Verify::Matched)));

    // A timeout and a lock release it.
    let t = run(finger(&r.reader), SETTLE + Duration::from_millis(900));
    let tx = r.scan(3).await;
    assert_eq!(ended(t).await.0.unwrap_err().code, ErrorCode::Timeout);
    assert!(tx.is_closed());
    while r.events.try_recv().is_ok() {}
    let t = run(finger(&r.reader), long);
    let p = r.prompt().await;
    let tx = r.scan(4).await;
    r.prompts.close(p.prompt_id);
    assert_eq!(ended(t).await.0.unwrap_err().code, ErrorCode::Cancelled);
    assert!(tx.is_closed());
}

#[test]
fn only_touch_or_biometric_takes_a_fingerprint() {
    let loose = CompiledPolicy {
        approval: Approval::TouchOrBiometric,
        ..CompiledPolicy::STRICT
    };
    let mut touch = AccountPolicy::default();
    touch.approval = Some(Approval::Touch);
    let touch = AccountPolicy::successor(None, &touch);
    assert!(policy_allows(&loose, None));
    assert!(!policy_allows(&loose, Some(&touch)));
    assert!(!policy_allows(&CompiledPolicy::STRICT, None));
}
