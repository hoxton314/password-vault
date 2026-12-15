//! FillService against a fake compositor, keyboard, vault and approver.

use std::collections::VecDeque;
use std::sync::atomic::AtomicUsize;

use pvault_native::ipc::{FieldView, ItemSummary};

use super::keymap::Chunk;
use super::*;

fn win(addr: &str, pid: i32, class: &str) -> WindowInfo {
    WindowInfo {
        address: addr.into(),
        pid: Some(pid),
        class: class.into(),
        title: format!("{class} window"),
        exe: None,
    }
}

/// Answers from a script; the last answer repeats. Layers likewise.
#[derive(Clone, Default)]
struct FakeCompositor {
    script: Arc<Mutex<VecDeque<Option<WindowInfo>>>>,
    layers: Arc<Mutex<VecDeque<Vec<LayerInfo>>>>,
    calls: Arc<AtomicUsize>,
    /// Set by the test to fire a focus event; `None` = no event socket.
    event: Arc<Mutex<Option<Arc<std::sync::atomic::AtomicBool>>>>,
    watching: bool,
}

impl FakeCompositor {
    fn new(script: Vec<Option<WindowInfo>>) -> Self {
        Self {
            script: Arc::new(Mutex::new(script.into())),
            ..Self::default()
        }
    }
}

fn next<T: Clone + Default>(q: &Mutex<VecDeque<T>>) -> T {
    let mut s = lock(q);
    if s.len() > 1 {
        s.pop_front().unwrap()
    } else {
        s.front().cloned().unwrap_or_default()
    }
}

impl Compositor for FakeCompositor {
    fn active_window(&self) -> Result<Option<WindowInfo>, FillError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(next(&self.script))
    }

    fn layers(&self) -> Result<Vec<LayerInfo>, FillError> {
        Ok(next(&self.layers))
    }

    fn is_our_picker(&self, layer: &LayerInfo) -> bool {
        // The fake picker runs as pid 77 (`layer()`).
        layer.pid == Some(77)
    }

    fn watch(&self, _target: &WindowInfo) -> Option<FocusWatch> {
        if !self.watching {
            return None;
        }
        let (w, flag) = FocusWatch::manual();
        *lock(&self.event) = Some(flag);
        Some(w)
    }
}

fn layer(addr: &str, level: u8, ns: &str) -> LayerInfo {
    LayerInfo {
        address: addr.into(),
        level,
        namespace: ns.into(),
        pid: Some(77),
    }
}

/// Records what would have been typed, decoded back from keymap + keys.
#[derive(Clone, Default)]
struct FakeKeyboards {
    typed: Arc<Mutex<Vec<String>>>,
    opened: Arc<AtomicUsize>,
    after_key: Hook,
}

type Hook = Arc<Mutex<Option<Box<dyn Fn() + Send>>>>;

struct FakeKeyboard {
    typed: Arc<Mutex<Vec<String>>>,
    after_key: Hook,
}

fn decode(chunk: &Chunk) -> String {
    let mut table = Vec::new();
    for line in chunk.keymap.lines() {
        if let Some(rest) = line.strip_prefix("key <K") {
            let name = rest
                .split("{[ ")
                .nth(1)
                .unwrap()
                .split(" ]")
                .next()
                .unwrap();
            let c = if name == "Tab" {
                '\t'
            } else {
                char::from_u32(u32::from_str_radix(&name[1..], 16).unwrap()).unwrap()
            };
            table.push(c);
        }
    }
    chunk.keys.iter().map(|&k| table[k as usize - 1]).collect()
}

impl KeyboardFactory for FakeKeyboards {
    type Keyboard = FakeKeyboard;
    fn open(&self) -> Result<FakeKeyboard, FillError> {
        self.opened.fetch_add(1, Ordering::SeqCst);
        Ok(FakeKeyboard {
            typed: self.typed.clone(),
            after_key: self.after_key.clone(),
        })
    }
}

impl VirtualKeyboard for FakeKeyboard {
    fn type_chunks(
        &mut self,
        chunks: &[Chunk],
        check: &mut dyn FnMut(Step) -> Result<(), FillError>,
    ) -> Result<(), FillError> {
        for c in chunks {
            check(Step::Chunk)?;
            lock(&self.typed).push(String::new());
            for ch in decode(c).chars() {
                check(Step::Key)?;
                lock(&self.typed).last_mut().unwrap().push(ch);
                if let Some(hook) = lock(&self.after_key).as_ref() {
                    hook();
                }
            }
        }
        Ok(())
    }
}

struct FakeValues {
    password: String,
    reveals: AtomicUsize,
}

impl FakeValues {
    fn new(password: &str) -> Self {
        Self {
            password: password.into(),
            reveals: AtomicUsize::new(0),
        }
    }
}

fn field(id: &str, kind: &str, concealed: bool, value: Option<&str>) -> FieldView {
    FieldView {
        id: id.into(),
        label: kind.into(),
        kind: kind.into(),
        concealed,
        value: value.map(str::to_owned),
    }
}

impl FillValues for FakeValues {
    async fn item(&self, item: &str) -> Result<ItemView, IpcError> {
        if item != "i1" {
            return Err(IpcError::new(ErrorCode::NotFound, "no item"));
        }
        Ok(ItemView {
            summary: ItemSummary {
                id: "i1".into(),
                vault: "v".into(),
                kind: kinds::LOGIN.into(),
                title: "Example".into(),
                subtitle: Some("alice".into()),
                urls: vec![],
                favorite: false,
                trashed: false,
                revision: 1,
                sensitive: false,
                ..ItemSummary::default()
            },
            fields: vec![
                field("u", kinds::USERNAME, false, Some("alice")),
                field("p", kinds::PASSWORD, true, None),
            ],
            attachments: vec![],
            field_corrections: Vec::new(),
        })
    }
    async fn reveal(&self, _item: &str, field: &str) -> Result<SecretString, IpcError> {
        assert_eq!(field, "p");
        self.reveals.fetch_add(1, Ordering::SeqCst);
        Ok(SecretString::from_str_copy(&self.password))
    }
    async fn otp(&self, _item: &str) -> Result<SecretString, IpcError> {
        Ok(SecretString::from_str_copy("123456"))
    }
}

struct FakeApprover {
    answer: Result<(), ErrorCode>,
    calls: Mutex<Vec<ApprovalRequest>>,
}

impl FakeApprover {
    fn yes() -> Self {
        Self {
            answer: Ok(()),
            calls: Mutex::default(),
        }
    }
    fn no() -> Self {
        Self {
            answer: Err(ErrorCode::Cancelled),
            calls: Mutex::default(),
        }
    }
    fn count(&self) -> usize {
        lock(&self.calls).len()
    }
}

impl FillApprover for FakeApprover {
    async fn approve(&self, req: &ApprovalRequest) -> Result<(), IpcError> {
        lock(&self.calls).push(req.clone());
        self.answer.map_err(|c| IpcError::new(c, "test"))
    }
}

fn policy(approval: FillApproval) -> FillPolicy {
    FillPolicy {
        approval,
        target_ttl: Duration::from_secs(60),
        settle: Duration::ZERO,
        focus_wait: Duration::from_millis(200),
    }
}

type Svc = FillService<FakeCompositor, FakeKeyboards>;

fn svc(script: Vec<Option<WindowInfo>>, approval: FillApproval) -> (Svc, FakeKeyboards) {
    let kb = FakeKeyboards::default();
    (
        FillService::new(FakeCompositor::new(script), kb.clone(), policy(approval)),
        kb,
    )
}

#[tokio::test]
async fn types_username_tab_password_after_a_touch() {
    let t = win("0x1", 10, "kitty");
    let (s, kb) = svc(vec![Some(t.clone())], FillApproval::EveryFill);
    let target = s.begin().await.unwrap();
    assert_eq!(target.app, "kitty");
    assert_eq!(target.pid, Some(10));
    let values = FakeValues::new("synthetic-pässwörd");
    let ap = FakeApprover::yes();
    s.commit(
        target.fill_id,
        "i1",
        FillWhat::UsernameTabPassword,
        &values,
        &ap,
    )
    .await
    .unwrap();
    assert_eq!(
        lock(&kb.typed).as_slice(),
        &["alice\tsynthetic-pässwörd".to_owned()]
    );
    let req = lock(&ap.calls)[0].clone();
    assert_eq!(req.item_title, "Example");
    assert_eq!(req.app, "kitty");
    assert_eq!(req.pid, Some(10));
    let p = req.purpose();
    assert!(p.contains("username and password"), "{p}");
    // P3B-8: the prompt names the window by more than its self-declared class.
    assert!(
        p.contains("\"kitty window\"") && p.contains("pid 10"),
        "{p}"
    );

    // One use: the same id again is refused.
    let e = s
        .commit(target.fill_id, "i1", FillWhat::Password, &values, &ap)
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::NotFound);
}

#[tokio::test]
async fn refused_touch_types_nothing_and_reveals_nothing() {
    let t = win("0x1", 10, "kitty");
    let (s, kb) = svc(vec![Some(t)], FillApproval::EveryFill);
    let target = s.begin().await.unwrap();
    let values = FakeValues::new("synthetic");
    let e = s
        .commit(
            target.fill_id,
            "i1",
            FillWhat::Password,
            &values,
            &FakeApprover::no(),
        )
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::Cancelled);
    assert_eq!(values.reveals.load(Ordering::SeqCst), 0);
    assert!(lock(&kb.typed).is_empty());
    assert_eq!(kb.opened.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn once_per_unlock_asks_once_until_lock() {
    let t = win("0x1", 10, "kitty");
    let (s, kb) = svc(vec![Some(t)], FillApproval::OncePerUnlock);
    let values = FakeValues::new("synthetic");
    let ap = FakeApprover::yes();
    for _ in 0..2 {
        let id = s.begin().await.unwrap().fill_id;
        s.commit(id, "i1", FillWhat::Otp, &values, &ap)
            .await
            .unwrap();
    }
    assert_eq!(ap.count(), 1);
    s.on_lock();
    let id = s.begin().await.unwrap().fill_id;
    s.commit(id, "i1", FillWhat::Password, &values, &ap)
        .await
        .unwrap();
    assert_eq!(ap.count(), 2);
    assert_eq!(
        lock(&kb.typed).as_slice(),
        &["123456", "123456", "synthetic"]
    );
}

#[tokio::test]
async fn lock_forgets_targets() {
    let (s, _) = svc(vec![Some(win("0x1", 1, "a"))], FillApproval::Never);
    let id = s.begin().await.unwrap().fill_id;
    s.on_lock();
    let e = s
        .commit(
            id,
            "i1",
            FillWhat::Password,
            &FakeValues::new("x"),
            &FakeApprover::yes(),
        )
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::NotFound);
}

#[tokio::test]
async fn focus_moved_elsewhere_aborts_before_typing() {
    let t = win("0x1", 10, "kitty");
    let other = win("0x2", 11, "chat");
    // begin sees the target; afterwards another window stays active.
    let (s, kb) = svc(vec![Some(t), Some(other)], FillApproval::Never);
    let id = s.begin().await.unwrap().fill_id;
    let e = s
        .commit(
            id,
            "i1",
            FillWhat::Password,
            &FakeValues::new("x"),
            &FakeApprover::yes(),
        )
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::FillTargetChanged);
    assert!(lock(&kb.typed).is_empty());
    assert_eq!(kb.opened.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn waits_for_focus_to_come_back() {
    let t = win("0x1", 10, "kitty");
    // Briefly no window (the picker's grab), then the target again.
    let (s, kb) = svc(
        vec![Some(t.clone()), None, None, Some(t)],
        FillApproval::Never,
    );
    let id = s.begin().await.unwrap().fill_id;
    s.commit(
        id,
        "i1",
        FillWhat::Username,
        &FakeValues::new("x"),
        &FakeApprover::yes(),
    )
    .await
    .unwrap();
    assert_eq!(lock(&kb.typed).as_slice(), &["alice"]);
}

#[tokio::test]
async fn same_address_but_other_pid_is_another_window() {
    let t = win("0x1", 10, "kitty");
    let reused = win("0x1", 99, "kitty");
    let (s, _) = svc(vec![Some(t), Some(reused)], FillApproval::Never);
    let id = s.begin().await.unwrap().fill_id;
    let e = s
        .commit(
            id,
            "i1",
            FillWhat::Password,
            &FakeValues::new("x"),
            &FakeApprover::yes(),
        )
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::FillTargetChanged);
}

#[tokio::test]
async fn focus_change_mid_value_stops_typing_at_the_next_key() {
    let t = win("0x1", 10, "kitty");
    let other = win("0x2", 11, "chat");
    // begin, wait-check, chunk check, key 1, key 2 → target; key 3 → other.
    let (s, kb) = svc(
        vec![
            Some(t.clone()),
            Some(t.clone()),
            Some(t.clone()),
            Some(t.clone()),
            Some(t),
            Some(other),
        ],
        FillApproval::Never,
    );
    let id = s.begin().await.unwrap().fill_id;
    let e = s
        .commit(
            id,
            "i1",
            FillWhat::Password,
            &FakeValues::new("abcdef"),
            &FakeApprover::yes(),
        )
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::FillTargetChanged);
    assert_eq!(
        lock(&kb.typed).as_slice(),
        &["ab"],
        "stopped at the third key"
    );
}

#[tokio::test]
async fn a_new_overlay_layer_blocks_typing() {
    let t = win("0x1", 10, "kitty");
    let (s, kb) = svc(vec![Some(t)], FillApproval::Never);
    // At the hotkey: a bar and the picker. While typing: a new top-level layer appeared.
    *lock(&s.compositor.layers) = VecDeque::from([
        vec![
            layer("0xbar", 2, "waybar"),
            layer("0xpick", 3, "pvault-picker"),
        ],
        vec![
            layer("0xbar", 2, "waybar"),
            layer("0xpick", 3, "pvault-picker"),
            layer("0xevil", 2, "totally-not-a-grab"),
        ],
    ]);
    let id = s.begin().await.unwrap().fill_id;
    let e = s
        .commit(
            id,
            "i1",
            FillWhat::Password,
            &FakeValues::new("x"),
            &FakeApprover::yes(),
        )
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::FillTargetChanged);
    assert!(e.message.contains("totally-not-a-grab"), "{}", e.message);
    assert!(lock(&kb.typed).is_empty());
}

#[tokio::test]
async fn known_layers_and_the_picker_do_not_block() {
    let t = win("0x1", 10, "kitty");
    let (s, kb) = svc(vec![Some(t)], FillApproval::Never);
    *lock(&s.compositor.layers) = VecDeque::from([vec![
        layer("0xbar", 2, "waybar"),
        layer("0xp", 3, "pvault-picker"),
    ]]);
    let id = s.begin().await.unwrap().fill_id;
    s.commit(
        id,
        "i1",
        FillWhat::Password,
        &FakeValues::new("x"),
        &FakeApprover::yes(),
    )
    .await
    .unwrap();
    assert_eq!(lock(&kb.typed).as_slice(), &["x"]);
}

#[tokio::test]
async fn a_focus_event_while_typing_aborts() {
    let t = win("0x1", 10, "kitty");
    let kb = FakeKeyboards::default();
    let mut comp = FakeCompositor::new(vec![Some(t)]);
    comp.watching = true;
    let event = comp.event.clone();
    // The event fires right after the second key.
    let n = Arc::new(AtomicUsize::new(0));
    *lock(&kb.after_key) = Some(Box::new(move || {
        if n.fetch_add(1, Ordering::SeqCst) == 1
            && let Some(f) = lock(&event).as_ref()
        {
            f.store(true, Ordering::SeqCst);
        }
    }));
    let s = FillService::new(comp, kb.clone(), policy(FillApproval::Never));
    let id = s.begin().await.unwrap().fill_id;
    let e = s
        .commit(
            id,
            "i1",
            FillWhat::Password,
            &FakeValues::new("abcdef"),
            &FakeApprover::yes(),
        )
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::FillTargetChanged);
    assert_eq!(lock(&kb.typed).as_slice(), &["ab"]);
}

#[tokio::test]
async fn a_lock_during_the_approval_cancels_the_fill() {
    struct LockingApprover<'a>(&'a Svc);
    impl FillApprover for LockingApprover<'_> {
        async fn approve(&self, _: &ApprovalRequest) -> Result<(), IpcError> {
            self.0.on_lock();
            Ok(())
        }
    }
    let t = win("0x1", 10, "kitty");
    let (s, kb) = svc(vec![Some(t)], FillApproval::EveryFill);
    let id = s.begin().await.unwrap().fill_id;
    let values = FakeValues::new("x");
    let e = s
        .commit(id, "i1", FillWhat::Password, &values, &LockingApprover(&s))
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::Locked);
    assert_eq!(values.reveals.load(Ordering::SeqCst), 0);
    assert!(lock(&kb.typed).is_empty());
}

#[tokio::test]
async fn control_characters_are_never_typed() {
    let t = win("0x1", 10, "kitty");
    let (s, kb) = svc(vec![Some(t)], FillApproval::Never);
    let id = s.begin().await.unwrap().fill_id;
    let e = s
        .commit(
            id,
            "i1",
            FillWhat::Password,
            &FakeValues::new("a\nb"),
            &FakeApprover::yes(),
        )
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::BadRequest);
    assert!(lock(&kb.typed).is_empty());
}

#[tokio::test]
async fn no_focused_window_and_unknown_choice() {
    let (s, _) = svc(vec![None], FillApproval::Never);
    assert_eq!(s.begin().await.unwrap_err().code, ErrorCode::NotFound);

    let (s, _) = svc(vec![Some(win("0x1", 1, "a"))], FillApproval::Never);
    let id = s.begin().await.unwrap().fill_id;
    let e = s
        .commit(
            id,
            "i1",
            FillWhat::Unknown,
            &FakeValues::new("x"),
            &FakeApprover::yes(),
        )
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::Unsupported);
}

#[tokio::test]
async fn expired_targets_and_cap() {
    let (mut s, _) = svc(vec![Some(win("0x1", 1, "a"))], FillApproval::Never);
    s.policy.target_ttl = Duration::from_millis(30);
    let id = s.begin().await.unwrap().fill_id;
    tokio::time::sleep(Duration::from_millis(60)).await;
    let e = s
        .commit(
            id,
            "i1",
            FillWhat::Password,
            &FakeValues::new("x"),
            &FakeApprover::yes(),
        )
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::NotFound);

    let (s, _) = svc(vec![Some(win("0x1", 1, "a"))], FillApproval::Never);
    for _ in 0..(MAX_PENDING + 5) {
        s.begin().await.unwrap();
    }
    assert_eq!(lock(&s.state).pending.len(), MAX_PENDING);
    let id = s.begin().await.unwrap().fill_id;
    s.cancel(id);
    assert!(!lock(&s.state).pending.contains_key(&id));
}

/// D72 (paste.md §8.3): "Type the latest paste". A plain paste is typed without a touch; a Secret
/// one only after the same approval as a password, which names it as a paste; a refusal types
/// nothing.
#[tokio::test]
async fn pastes_are_typed_and_secret_ones_need_the_touch() {
    let t = win("0x1", 10, "kitty");
    let (s, kb) = svc(vec![Some(t.clone())], FillApproval::EveryFill);
    let ap = FakeApprover::yes();
    let target = s.begin().await.unwrap();
    s.commit_text(
        target.fill_id,
        "a Secret paste from Phone",
        SecretString::from_str_copy("synthetic plain paste"),
        false,
        &ap,
    )
    .await
    .unwrap();
    assert_eq!(ap.count(), 0, "no touch for a plain paste");
    assert_eq!(
        lock(&kb.typed).as_slice(),
        &["synthetic plain paste".to_owned()]
    );

    let target = s.begin().await.unwrap();
    s.commit_text(
        target.fill_id,
        "a Secret paste from Phone",
        SecretString::from_str_copy("synthetic secret paste"),
        true,
        &ap,
    )
    .await
    .unwrap();
    assert_eq!(ap.count(), 1, "a Secret paste: the fill's touch");
    let p = lock(&ap.calls)[0].purpose();
    assert!(p.starts_with("type a Secret paste from Phone into"), "{p}");
    assert!(!p.contains("synthetic"), "never the value: {p}");
    assert_eq!(lock(&kb.typed).len(), 2);

    let target = s.begin().await.unwrap();
    let e = s
        .commit_text(
            target.fill_id,
            "a Secret paste from Phone",
            SecretString::from_str_copy("synthetic refused"),
            true,
            &FakeApprover::no(),
        )
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::Cancelled);
    assert_eq!(lock(&kb.typed).len(), 2, "nothing typed after a refusal");
    // One use.
    let e = s
        .commit_text(
            target.fill_id,
            "x",
            SecretString::from_str_copy("synthetic"),
            false,
            &ap,
        )
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::NotFound);
}

/// Audit run 1, hardening: a layer that names itself `pvault-picker` but isn't the picker's process
/// blocks typing like any other overlay layer.
#[tokio::test]
async fn a_fake_picker_layer_blocks_typing() {
    let t = win("0x1", 10, "kitty");
    let (s, kb) = svc(vec![Some(t)], FillApproval::Never);
    let mut fake = layer("0xfake", 3, "pvault-picker");
    fake.pid = Some(4242);
    *lock(&s.compositor.layers) = VecDeque::from([vec![layer("0xbar", 2, "waybar"), fake]]);
    let id = s.begin().await.unwrap().fill_id;
    let e = s
        .commit(
            id,
            "i1",
            FillWhat::Password,
            &FakeValues::new("x"),
            &FakeApprover::yes(),
        )
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::FillTargetChanged);
    assert!(lock(&kb.typed).is_empty());
}
