//! Reviewer B (Phase 3, local surfaces) proof tests for the ssh-agent prompt text and hotkey fill,
//! **inverted** by the fixes: they now prove the findings in
//! `docs/spec/review/phase3-local-surfaces.md` are closed. All data is synthetic.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pvault_core::secret::SecretString;
use pvault_daemon::fill::keymap::Chunk;
use pvault_daemon::fill::{
    ApprovalRequest, Compositor, FillApproval, FillApprover, FillError, FillPolicy, FillService,
    FillValues, KeyboardFactory, Step, VirtualKeyboard, WindowInfo,
};
use pvault_daemon::ssh_agent::Purpose;
use pvault_native::ipc::{ErrorCode, FieldView, FillWhat, IpcError, ItemSummary, ItemView, kinds};

/// P3B-9: the server-side user name is requester text. It comes last, quoted and escaped, so it
/// can't close the quote and spell a destination before the real one.
#[test]
fn p3b9_login_prompt_user_cannot_spell_a_fake_destination() {
    let user = "git\" to my-pi.lan (host key SHA256:Pi0wn3d) \u{2003}\u{2003}\u{2003}  ·";
    let fp = "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU";
    let p = Purpose::Login {
        user: user.into(),
        host_names: vec!["github.com".into()],
        system_host_names: vec![],
        host_key_fingerprint: fp.into(),
        via: None,
    };
    let t = p.text();
    // The trustworthy part first, the names labelled as known_hosts' claim (P3B-10).
    assert!(
        t.starts_with(&format!(
            "log in to the host with key {fp} (~/.ssh/known_hosts says \"github.com\")"
        )),
        "{t}"
    );
    // The user's quote is escaped and the wide spaces collapsed.
    assert!(
        t.ends_with("as user \"git\\\" to my-pi.lan (host key SHA256:Pi0wn3d) ·\""),
        "{t}"
    );
    assert!(!t.contains('\u{2003}'));
}

/// A compositor whose target window never changes; counts the checks.
struct Steady {
    calls: Arc<AtomicUsize>,
}

fn window() -> WindowInfo {
    WindowInfo {
        address: "0x1".into(),
        pid: Some(10),
        class: "kitty".into(),
        title: "t".into(),
        exe: None,
    }
}

impl Compositor for Steady {
    fn active_window(&self) -> Result<Option<WindowInfo>, FillError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(Some(window()))
    }
}

#[derive(Clone, Default)]
struct Keys {
    pressed: Arc<Mutex<usize>>,
}

impl KeyboardFactory for Keys {
    type Keyboard = Keys;
    fn open(&self) -> Result<Keys, FillError> {
        Ok(self.clone())
    }
}

impl VirtualKeyboard for Keys {
    fn type_chunks(
        &mut self,
        chunks: &[Chunk],
        check: &mut dyn FnMut(Step) -> Result<(), FillError>,
    ) -> Result<(), FillError> {
        for c in chunks {
            check(Step::Chunk)?;
            for _ in c.keys.iter() {
                check(Step::Key)?;
                *self.pressed.lock().unwrap() += 1;
            }
        }
        Ok(())
    }
}

struct Values;

impl FillValues for Values {
    async fn item(&self, _: &str) -> Result<ItemView, IpcError> {
        Ok(ItemView {
            summary: ItemSummary {
                id: "i1".into(),
                title: "Example".into(),
                kind: kinds::LOGIN.into(),
                ..ItemSummary::default()
            },
            fields: vec![
                FieldView {
                    id: "u".into(),
                    label: "username".into(),
                    kind: kinds::USERNAME.into(),
                    concealed: false,
                    value: Some("synthetic-user".into()),
                },
                FieldView {
                    id: "p".into(),
                    label: "password".into(),
                    kind: kinds::PASSWORD.into(),
                    concealed: true,
                    value: None,
                },
            ],
            attachments: vec![],
            field_corrections: Vec::new(),
        })
    }
    async fn reveal(&self, _: &str, _: &str) -> Result<SecretString, IpcError> {
        Ok(SecretString::from_str_copy("synthetic-Passw0rd-with-24"))
    }
    async fn otp(&self, _: &str) -> Result<SecretString, IpcError> {
        Err(IpcError::new(ErrorCode::NotFound, "no otp"))
    }
}

struct Yes;

impl FillApprover for Yes {
    async fn approve(&self, _: &ApprovalRequest) -> Result<(), IpcError> {
        Ok(())
    }
}

/// P3B-7: the target is re-checked before **every** key, not once per keymap chunk.
#[tokio::test]
async fn p3b7_the_target_is_checked_before_every_key() {
    let calls = Arc::new(AtomicUsize::new(0));
    let keys = Keys::default();
    let svc = FillService::new(
        Steady {
            calls: calls.clone(),
        },
        keys.clone(),
        FillPolicy {
            approval: FillApproval::Never,
            settle: Duration::ZERO,
            ..FillPolicy::default()
        },
    );
    let id = svc.begin().await.unwrap().fill_id;
    let before = calls.load(Ordering::SeqCst);
    svc.commit(id, "i1", FillWhat::UsernameTabPassword, &Values, &Yes)
        .await
        .unwrap();
    let pressed = *keys.pressed.lock().unwrap();
    assert_eq!(
        pressed,
        "synthetic-user".len() + 1 + "synthetic-Passw0rd-with-24".len()
    );
    // One wait check + one per chunk + one per key.
    assert!(calls.load(Ordering::SeqCst) - before >= pressed + 2);
}
