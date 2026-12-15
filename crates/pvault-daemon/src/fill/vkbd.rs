//! Typing through the Wayland `zwp_virtual_keyboard_v1` protocol, in process (no `wtype` child,
//! so the value is never in argv, a pipe or another process).
//!
//! Each fill opens its own Wayland connection and virtual keyboard and closes both when done, so
//! the daemon holds no Wayland state between fills and doesn't care whether the compositor was up
//! when it started. Hyprland names the device `hl-virtual-keyboard-<exe file name>` and checks it
//! against its `keyboard` permission rules (docs/linux-fill.md).

use std::io::Write;
use std::os::fd::AsFd;
use std::time::{Duration, Instant};

use wayland_client::globals::{GlobalListContents, registry_queue_init};
use wayland_client::protocol::{wl_registry, wl_seat};
use wayland_client::{Connection, Dispatch, QueueHandle, delegate_noop};
use wayland_protocols_misc::zwp_virtual_keyboard_v1::client::{
    zwp_virtual_keyboard_manager_v1::ZwpVirtualKeyboardManagerV1,
    zwp_virtual_keyboard_v1::ZwpVirtualKeyboardV1,
};

use super::keymap::Chunk;
use super::{FillError, Step};

/// `wl_keyboard.keymap_format.xkb_v1`.
const KEYMAP_FORMAT_XKB_V1: u32 = 1;
/// `wl_keyboard.key_state`.
const PRESSED: u32 = 1;
const RELEASED: u32 = 0;

/// Something that can type planned chunks. Blocking; the daemon calls it on a blocking thread.
pub trait VirtualKeyboard {
    /// Uploads each chunk's keymap and presses its keys. `check` runs with [`Step::Chunk`] before
    /// each chunk and with [`Step::Key`] before **every** key press (the daemon re-checks the
    /// target there, P3B-7); an error stops typing at once.
    fn type_chunks(
        &mut self,
        chunks: &[Chunk],
        check: &mut dyn FnMut(Step) -> Result<(), FillError>,
    ) -> Result<(), FillError>;
}

/// Opens a [`VirtualKeyboard`] per fill.
pub trait KeyboardFactory: Send + Sync + 'static {
    /// The keyboard type.
    type Keyboard: VirtualKeyboard;
    /// Connects (blocking).
    fn open(&self) -> Result<Self::Keyboard, FillError>;
}

/// The Wayland implementation.
#[derive(Debug, Clone)]
pub struct WaylandKeyboards {
    /// Pause after each key event (some toolkits drop keys that come too fast). `wtype` uses 2 ms.
    pub key_delay: Duration,
    /// The compositor's socket (`$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY`); `None`: the process
    /// environment's.
    pub socket: Option<std::path::PathBuf>,
}

impl Default for WaylandKeyboards {
    fn default() -> Self {
        Self {
            key_delay: Duration::from_millis(2),
            socket: None,
        }
    }
}

struct State;

impl Dispatch<wl_registry::WlRegistry, GlobalListContents> for State {
    fn event(
        _: &mut Self,
        _: &wl_registry::WlRegistry,
        _: wl_registry::Event,
        _: &GlobalListContents,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}
delegate_noop!(State: ignore wl_seat::WlSeat);
delegate_noop!(State: ZwpVirtualKeyboardManagerV1);
delegate_noop!(State: ZwpVirtualKeyboardV1);

/// One open virtual keyboard.
pub struct WaylandKeyboard {
    queue: wayland_client::EventQueue<State>,
    keyboard: ZwpVirtualKeyboardV1,
    key_delay: Duration,
    started: Instant,
}

fn wl_err(what: &str, e: impl std::fmt::Display) -> FillError {
    FillError::Keyboard(format!("{what}: {e}"))
}

impl KeyboardFactory for WaylandKeyboards {
    type Keyboard = WaylandKeyboard;

    fn open(&self) -> Result<WaylandKeyboard, FillError> {
        let conn = match &self.socket {
            Some(p) => {
                let s =
                    std::os::unix::net::UnixStream::connect(p).map_err(|e| wl_err("Wayland", e))?;
                Connection::from_socket(s).map_err(|e| wl_err("Wayland", e))?
            }
            None => Connection::connect_to_env().map_err(|e| wl_err("Wayland", e))?,
        };
        let (globals, mut queue) =
            registry_queue_init::<State>(&conn).map_err(|e| wl_err("Wayland registry", e))?;
        let qh = queue.handle();
        let seat: wl_seat::WlSeat = globals
            .bind(&qh, 1..=1, ())
            .map_err(|e| wl_err("no wl_seat", e))?;
        let manager: ZwpVirtualKeyboardManagerV1 = globals
            .bind(&qh, 1..=1, ())
            .map_err(|e| wl_err("the compositor has no zwp_virtual_keyboard_manager_v1", e))?;
        let keyboard = manager.create_virtual_keyboard(&seat, &qh, ());
        queue
            .roundtrip(&mut State)
            .map_err(|e| wl_err("Wayland", e))?;
        Ok(WaylandKeyboard {
            queue,
            keyboard,
            key_delay: self.key_delay,
            started: Instant::now(),
        })
    }
}

impl WaylandKeyboard {
    fn time(&self) -> u32 {
        u32::try_from(self.started.elapsed().as_millis() % u128::from(u32::MAX)).unwrap_or(0)
    }

    fn sync(&mut self) -> Result<(), FillError> {
        self.queue
            .roundtrip(&mut State)
            .map(|_| ())
            .map_err(|e| wl_err("Wayland", e))
    }

    fn upload(&mut self, keymap: &str) -> Result<(), FillError> {
        use rustix::fs::{MemfdFlags, SealFlags, fcntl_add_seals, memfd_create};
        let fd = memfd_create(
            "pvault-keymap",
            MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
        )
        .map_err(|e| wl_err("memfd", e))?;
        let mut file = std::fs::File::from(fd);
        file.write_all(keymap.as_bytes())
            .and_then(|()| file.write_all(&[0]))
            .map_err(|e| wl_err("keymap", e))?;
        let size = u32::try_from(keymap.len() + 1).map_err(|e| wl_err("keymap", e))?;
        // The compositor maps it read-only; sealing it against growth is what wl_keyboard asks of
        // compositors sending keymaps, and costs nothing here.
        let _ = fcntl_add_seals(&file, SealFlags::SHRINK | SealFlags::GROW);
        self.keyboard
            .keymap(KEYMAP_FORMAT_XKB_V1, file.as_fd(), size);
        self.sync()?;
        // The compositor has compiled its own copy; wipe ours (it lists the value's characters).
        let _ = std::io::Seek::rewind(&mut file);
        let _ = file.write_all(&vec![0u8; keymap.len() + 1]);
        self.keyboard.modifiers(0, 0, 0, 0);
        self.sync()
    }

    fn key(&mut self, code: u32, state: u32) -> Result<(), FillError> {
        let t = self.time();
        self.keyboard.key(t, code, state);
        self.sync()?;
        if !self.key_delay.is_zero() {
            std::thread::sleep(self.key_delay);
        }
        Ok(())
    }
}

impl VirtualKeyboard for WaylandKeyboard {
    fn type_chunks(
        &mut self,
        chunks: &[Chunk],
        check: &mut dyn FnMut(Step) -> Result<(), FillError>,
    ) -> Result<(), FillError> {
        for chunk in chunks {
            check(Step::Chunk)?;
            self.upload(&chunk.keymap)?;
            for &code in chunk.keys.iter() {
                check(Step::Key)?;
                self.key(code, PRESSED)?;
                self.key(code, RELEASED)?;
            }
        }
        Ok(())
    }
}

impl Drop for WaylandKeyboard {
    fn drop(&mut self) {
        self.keyboard.destroy();
        let _ = self.queue.flush();
    }
}
