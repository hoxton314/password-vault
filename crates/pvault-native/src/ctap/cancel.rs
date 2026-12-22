//! Cancelling a CTAP call that waits for a touch.
//!
//! libfido2's own `fido_dev_cancel` needs the `fido_dev_t` that is busy in the blocking call, and
//! `fido2-rs` can't share it between threads. So the cancel goes around it: [`cancel_waiting`]
//! uses a second open handle of the same `hidraw` node. The kernel gives every reader of the node
//! every report the key sends, and a key waiting for a touch sends a CTAPHID `KEEPALIVE` about ten
//! times a second, which carries the channel id of the call. A CTAPHID `CANCEL` on that channel
//! (CTAP 2.1 §11.2.9.1.5) makes the key stop blinking and answer the call with
//! `KEEPALIVE_CANCEL`, so the blocked libfido2 call returns ([`CtapError::Cancelled`]).
//!
//! [`Calls`] is the bookkeeping: which operations run, which device calls block, and that nothing
//! of a cancelled operation starts afterwards.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use super::{CtapError, DeviceSource};

/// How long a new operation waits for cancelled calls to let go of the key. After that it goes on
/// anyway (a key that didn't take the cancel keeps its own ~30 s timeout).
const LET_GO: Duration = Duration::from_secs(2);

/// The operations of one caller ([`Ctap::for_one`](super::Ctap::for_one)); the flag says they are
/// cancelled, also the ones that start later.
#[derive(Clone, Default)]
pub(super) struct Scope(Arc<AtomicBool>);

/// One running operation; the flag says it is cancelled.
#[derive(Clone, Default)]
pub(super) struct Op {
    cancelled: Arc<AtomicBool>,
    scope: Option<Scope>,
}

impl Op {
    pub(super) fn cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
            || self
                .scope
                .as_ref()
                .is_some_and(|s| s.0.load(Ordering::SeqCst))
    }

    fn same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.cancelled, &other.cancelled)
    }

    fn of(&self, scope: &Scope) -> bool {
        self.scope
            .as_ref()
            .is_some_and(|s| Arc::ptr_eq(&s.0, &scope.0))
    }
}

/// A device call that blocks for a touch.
struct Call {
    id: u64,
    op: Op,
    path: String,
}

#[derive(Default)]
struct State {
    next: u64,
    ops: Vec<Op>,
    calls: Vec<Call>,
}

/// The running operations and the device calls they are blocked in.
#[derive(Default)]
pub(super) struct Calls {
    state: Mutex<State>,
    ended: Condvar,
}

/// Ends an operation when dropped.
pub(super) struct Running {
    calls: Arc<Calls>,
    op: Op,
}

impl std::ops::Deref for Running {
    type Target = Op;
    fn deref(&self) -> &Op {
        &self.op
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.calls.lock().ops.retain(|o| !o.same(&self.op));
    }
}

/// Ends a device call when dropped (also if it panics).
struct InCall<'a> {
    calls: &'a Calls,
    id: u64,
}

impl Drop for InCall<'_> {
    fn drop(&mut self) {
        self.calls.lock().calls.retain(|c| c.id != self.id);
        self.calls.ended.notify_all();
    }
}

impl Calls {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Starts an operation, after cancelled ones let go of the key. It counts as running while it
    /// waits: a cancel reaches it then too (and nothing of it touches the key).
    pub(super) fn begin(self: &Arc<Self>, scope: Option<&Scope>) -> Running {
        let deadline = Instant::now() + LET_GO;
        let mut st = self.lock();
        let running = self.add(&mut st, scope.cloned());
        while !running.cancelled() && st.calls.iter().any(|c| c.op.cancelled()) {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                tracing::warn!("the security key is still busy with a cancelled request");
                break;
            }
            st = self
                .ended
                .wait_timeout(st, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        drop(st);
        running
    }

    /// Starts a part of a running operation that is cancelled on its own (touch-to-select).
    pub(super) fn begin_part(self: &Arc<Self>, of: &Op) -> Result<Running, CtapError> {
        let mut st = self.lock();
        if of.cancelled() {
            return Err(CtapError::Cancelled);
        }
        Ok(self.add(&mut st, of.scope.clone()))
    }

    fn add(self: &Arc<Self>, st: &mut State, scope: Option<Scope>) -> Running {
        let op = Op {
            cancelled: Arc::default(),
            scope,
        };
        st.ops.push(op.clone());
        Running {
            calls: self.clone(),
            op,
        }
    }

    /// Runs `f`, a device call on `path` that blocks for a touch, unless `op` is cancelled.
    pub(super) fn run<T>(
        &self,
        op: &Op,
        path: &str,
        f: impl FnOnce() -> Result<T, CtapError>,
    ) -> Result<T, CtapError> {
        let _in_call = {
            let mut st = self.lock();
            if op.cancelled() {
                return Err(CtapError::Cancelled);
            }
            let id = st.next;
            st.next += 1;
            st.calls.push(Call {
                id,
                op: op.clone(),
                path: path.to_owned(),
            });
            InCall { calls: self, id }
        };
        f()
    }

    fn running(&self, id: u64) -> bool {
        self.lock().calls.iter().any(|c| c.id == id)
    }

    /// Cancels every running operation. Returns at once: the keys are told on their own threads.
    pub(super) fn cancel_all<S: DeviceSource>(self: &Arc<Self>, source: &Arc<S>) {
        self.cancel_where(source, |_| true, None);
    }

    /// Cancels every operation of `scope`, also those that start later.
    pub(super) fn cancel_scope<S: DeviceSource>(self: &Arc<Self>, source: &Arc<S>, scope: &Scope) {
        self.cancel_where(source, |o| o.of(scope), Some(scope));
    }

    /// Cancels one operation.
    pub(super) fn cancel_op<S: DeviceSource>(self: &Arc<Self>, source: &Arc<S>, op: &Op) {
        self.cancel_where(source, |o| o.same(op), None);
    }

    fn cancel_where<S: DeviceSource>(
        self: &Arc<Self>,
        source: &Arc<S>,
        which: impl Fn(&Op) -> bool,
        scope: Option<&Scope>,
    ) {
        let blocked: Vec<(u64, String)> = {
            let st = self.lock();
            // Not the ones cancelled before: their keys are being told already.
            let new: Vec<&Op> = st
                .ops
                .iter()
                .filter(|o| which(o) && !o.cancelled())
                .collect();
            for o in &new {
                o.cancelled.store(true, Ordering::SeqCst);
            }
            // Under the lock, as `run` looks: no call of the scope starts in between.
            if let Some(s) = scope {
                s.0.store(true, Ordering::SeqCst);
            }
            st.calls
                .iter()
                .filter(|c| new.iter().any(|o| o.same(&c.op)))
                .map(|c| (c.id, c.path.clone()))
                .collect()
        };
        // One that waits in `begin` stops waiting.
        self.ended.notify_all();
        for (id, path) in blocked {
            let (calls, source) = (self.clone(), source.clone());
            let spawned = std::thread::Builder::new()
                .name("pvault-ctap-cancel".into())
                .spawn(move || source.cancel(&path, &|| calls.running(id)));
            if spawned.is_err() {
                tracing::warn!("no thread to cancel a security key request");
            }
        }
    }
}

// CTAPHID (CTAP 2.1 §11.2): 64-byte reports; the first of a message is
// `channel id (4) ‖ command | 0x80 ‖ length (2, big endian) ‖ data`.
#[cfg(target_os = "linux")]
pub(super) use hid::cancel_waiting;

#[cfg(any(target_os = "linux", test))]
mod hid {
    use std::io::{self, ErrorKind, Read, Write};
    use std::time::{Duration, Instant};

    pub(in crate::ctap) const REPORT: usize = 64;
    pub(in crate::ctap) const KEEPALIVE: u8 = 0x80 | 0x3b;
    pub(in crate::ctap) const CANCEL: u8 = 0x80 | 0x11;
    /// Between two looks at the node (it is opened non-blocking).
    const POLL: Duration = Duration::from_millis(20);
    /// A key that still sends keepalives this long after a cancel gets another one.
    const AGAIN: Duration = Duration::from_millis(500);

    /// Tells the key behind `node` (its `hidraw` node, opened non-blocking) to give up the call it
    /// waits in, until `waiting` says the call returned. See the [module docs](super).
    pub(in crate::ctap) fn cancel_waiting(
        node: &mut (impl Read + Write),
        waiting: &dyn Fn() -> bool,
    ) -> io::Result<()> {
        let mut sent: Option<Instant> = None;
        let mut report = [0u8; REPORT];
        while waiting() {
            match node.read(&mut report) {
                Ok(REPORT) if report[4] == KEEPALIVE => {
                    if sent.is_some_and(|t| t.elapsed() < AGAIN) || !waiting() {
                        continue;
                    }
                    // hidraw wants the report number first: 0, the key's reports have none.
                    let mut out = [0u8; REPORT + 1];
                    out[1..5].copy_from_slice(&report[..4]);
                    out[5] = CANCEL;
                    node.write_all(&out)?;
                    sent = Some(Instant::now());
                }
                // Another report, or the end of a node that went away.
                Ok(0) => return Ok(()),
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::WouldBlock => std::thread::sleep(POLL),
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io::{self, ErrorKind, Read, Write};
    use std::sync::mpsc;

    use super::hid::{CANCEL, KEEPALIVE, REPORT, cancel_waiting};
    use super::*;

    /// A `hidraw` node: queued input reports, the output reports written.
    #[derive(Default)]
    struct Node {
        input: VecDeque<Vec<u8>>,
        written: Vec<Vec<u8>>,
    }

    impl Read for Node {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let r = self.input.pop_front().ok_or(ErrorKind::WouldBlock)?;
            buf[..r.len()].copy_from_slice(&r);
            Ok(r.len())
        }
    }

    impl Write for Node {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.written.push(buf.to_vec());
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn report(cid: [u8; 4], cmd: u8, data: &[u8]) -> Vec<u8> {
        let mut r = vec![0u8; REPORT];
        r[..4].copy_from_slice(&cid);
        r[4] = cmd;
        r[6] = u8::try_from(data.len()).unwrap();
        r[7..7 + data.len()].copy_from_slice(data);
        r
    }

    /// `true` for the first `n` looks.
    fn looks(n: usize) -> impl Fn() -> bool {
        let left = std::cell::Cell::new(n);
        move || {
            let l = left.get();
            left.set(l.saturating_sub(1));
            l > 0
        }
    }

    #[test]
    fn cancels_on_the_channel_that_waits_for_the_touch() {
        let cid = [0xde, 0xad, 0xbe, 0xef];
        let mut node = Node::default();
        // A continuation of an earlier answer, another command, then the keepalives.
        node.input.push_back(report([1, 2, 3, 4], 0x00, &[9; 20]));
        node.input.push_back(report([1, 2, 3, 4], 0x90, &[0]));
        for _ in 0..3 {
            node.input.push_back(report(cid, KEEPALIVE, &[2]));
        }
        cancel_waiting(&mut node, &looks(8)).unwrap();
        assert_eq!(node.written.len(), 1, "once, not per keepalive");
        let out = &node.written[0];
        assert_eq!(out.len(), 65);
        assert_eq!(out[0], 0, "report number");
        assert_eq!(out[1..5], cid);
        assert_eq!(out[5], CANCEL);
        assert!(out[6..].iter().all(|b| *b == 0), "no data");
    }

    #[test]
    fn writes_nothing_once_the_call_returned_or_without_a_keepalive() {
        let mut node = Node::default();
        node.input.push_back(report([7; 4], KEEPALIVE, &[2]));
        cancel_waiting(&mut node, &|| false).unwrap();
        // The call ends between the read and the write.
        cancel_waiting(&mut node, &looks(1)).unwrap();
        cancel_waiting(&mut node, &looks(3)).unwrap();
        assert!(node.written.is_empty());
    }

    struct NoKeys;
    impl DeviceSource for NoKeys {
        type Device = crate::ctap::Fido2Device;
        fn list(&self) -> Result<Vec<String>, CtapError> {
            Ok(Vec::new())
        }
        fn open(&self, _: &str) -> Result<Self::Device, CtapError> {
            Err(CtapError::NoDevice)
        }
    }

    #[test]
    fn nothing_of_a_cancelled_operation_starts_and_the_next_one_waits_for_it() {
        let calls = Arc::new(Calls::default());
        let source = Arc::new(NoKeys);
        let op = calls.begin(None);
        let (go, wait) = mpsc::channel::<()>();
        let (started, is_started) = mpsc::channel::<()>();
        let (c2, o2) = (calls.clone(), (*op).clone());
        let blocked = std::thread::spawn(move || {
            c2.run(&o2, "/dev/hidraw0", || {
                started.send(()).unwrap();
                wait.recv().unwrap();
                Err::<(), _>(CtapError::Cancelled)
            })
        });
        is_started.recv().unwrap();
        calls.cancel_all(&source);
        assert!(op.cancelled());
        assert_eq!(
            calls.run(&op, "/dev/hidraw0", || Ok(())),
            Err(CtapError::Cancelled),
            "no second step"
        );
        assert!(matches!(calls.begin_part(&op), Err(CtapError::Cancelled)));
        let (c3, t0) = (calls.clone(), Instant::now());
        let next = std::thread::spawn(move || {
            let op = c3.begin(None);
            (t0.elapsed(), op.cancelled())
        });
        std::thread::sleep(Duration::from_millis(150));
        go.send(()).unwrap();
        let (waited, cancelled) = next.join().unwrap();
        assert!(waited >= Duration::from_millis(150) && waited < LET_GO);
        assert!(!cancelled, "a cancel ends only what ran then");
        assert_eq!(blocked.join().unwrap(), Err(CtapError::Cancelled));
        drop(op);
        assert!(calls.lock().ops.is_empty() && calls.lock().calls.is_empty());
    }

    #[test]
    fn a_cancel_reaches_an_operation_that_still_waits_for_the_key() {
        let calls = Arc::new(Calls::default());
        let source = Arc::new(NoKeys);
        let (mine, other) = (Scope::default(), Scope::default());
        let old = calls.begin(Some(&other));
        let (go, wait) = mpsc::channel::<()>();
        let (started, is_started) = mpsc::channel::<()>();
        let (c2, o2) = (calls.clone(), (*old).clone());
        let blocked = std::thread::spawn(move || {
            c2.run(&o2, "/dev/hidraw0", || {
                started.send(()).unwrap();
                wait.recv().unwrap();
                Ok(())
            })
        });
        is_started.recv().unwrap();
        calls.cancel_scope(&source, &other);
        let (c3, m3, t0) = (calls.clone(), mine.clone(), Instant::now());
        let next = std::thread::spawn(move || {
            let op = c3.begin(Some(&m3));
            (t0.elapsed(), c3.run(&op, "/dev/hidraw0", || Ok(())))
        });
        while calls.lock().ops.len() < 2 {
            std::thread::sleep(Duration::from_millis(5));
        }
        calls.cancel_scope(&source, &mine);
        let (waited, ran) = next.join().unwrap();
        assert!(waited < LET_GO, "it stops waiting at once");
        assert_eq!(ran, Err(CtapError::Cancelled));
        // Nor does one that starts after the cancel.
        assert!(calls.begin(Some(&mine)).cancelled());
        go.send(()).unwrap();
        blocked.join().unwrap().unwrap();
    }
}
