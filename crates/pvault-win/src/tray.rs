//! What the Windows tray icon shows, as pure data (design board 18 "W-Windows", screen "Tray menu"):
//! the tooltip, the popup menu and the icon's pixel formats. `session_window` (Windows) only turns
//! this into Win32 calls; everything here is tested on Linux.
//!
//! The status line and whether Lock is offered come from the Linux tray's model
//! (`pvault_daemon::tray::model::view`), the icon pixels from its `icons::render`; `pvault-winsvc`
//! passes them in, so this crate doesn't depend on the daemon. Nothing here carries a secret, an
//! item name or the username.
//!
//! Menu, top to bottom: the status line (disabled), a separator, **Open Password Vault** (the
//! default item, bold; also the left click), **Lock now** (greyed unless the vault can be locked),
//! a separator, **Settings** (`pvault-desktop --open settings`), **Quit**. The board's "Quick
//! picker" entry and its Win+Shift shortcuts are not built (no picker or global hotkey on Windows):
//! `docs/DESIGN-IMPLEMENTATION.md`, board 18.

use std::fmt;
use std::sync::Arc;

use crate::session::TrayCommand;

/// Renders the icon at `size`×`size` pixels: ARGB32, one `[A, R, G, B]` per pixel, rows top to
/// bottom, straight (not premultiplied) alpha — the format of `pvault_daemon::tray::icons`.
pub type IconRenderer = Arc<dyn Fn(u32) -> Vec<u8> + Send + Sync>;

/// What the tray shows now.
#[derive(Clone)]
pub struct TrayLook {
    /// The disabled first menu line, also in the tooltip (e.g. "Locked · server unreachable").
    pub status_line: String,
    /// Whether "Lock now" is enabled.
    pub can_lock: bool,
    /// The icon for this state, rendered at the size Windows asks for.
    pub icon: IconRenderer,
}

impl fmt::Debug for TrayLook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrayLook")
            .field("status_line", &self.status_line)
            .field("can_lock", &self.can_lock)
            .finish_non_exhaustive()
    }
}

/// The tooltip's maximum length in UTF-16 units (`NOTIFYICONDATAW::szTip` is 128 with the NUL).
pub const TIP_MAX: usize = 127;

/// The tooltip: `"Password Vault · <status line>"`, cut to [`TIP_MAX`] UTF-16 units.
pub fn tooltip(status_line: &str) -> Vec<u16> {
    let text = if status_line.is_empty() {
        "Password Vault".to_owned()
    } else {
        format!("Password Vault · {status_line}")
    };
    text.encode_utf16().take(TIP_MAX).collect()
}

/// Menu ids (> 0: `TrackPopupMenu` returns 0 for "nothing chosen").
pub mod ids {
    /// The status line (disabled, never returned).
    pub const STATUS: usize = 1;
    /// Open Password Vault.
    pub const OPEN: usize = 2;
    /// Lock now.
    pub const LOCK: usize = 3;
    /// Quit.
    pub const QUIT: usize = 4;
    /// Settings.
    pub const SETTINGS: usize = 5;
}

/// One menu line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MenuEntry {
    /// A disabled text line.
    Info {
        /// Its id.
        id: usize,
        /// Its text.
        text: String,
    },
    /// A separator.
    Separator,
    /// A command.
    Action {
        /// Its id.
        id: usize,
        /// Its label.
        label: &'static str,
        /// What it does.
        command: TrayCommand,
        /// Greyed out when false.
        enabled: bool,
        /// The default item (bold; what the left click does).
        default: bool,
    },
}

/// The menu for the current look, top to bottom.
pub fn menu(status_line: &str, can_lock: bool) -> Vec<MenuEntry> {
    vec![
        MenuEntry::Info {
            id: ids::STATUS,
            text: menu_text(status_line),
        },
        MenuEntry::Separator,
        MenuEntry::Action {
            id: ids::OPEN,
            label: "Open Password Vault",
            command: TrayCommand::Open,
            enabled: true,
            default: true,
        },
        MenuEntry::Action {
            id: ids::LOCK,
            label: "Lock now",
            command: TrayCommand::Lock,
            enabled: can_lock,
            default: false,
        },
        MenuEntry::Separator,
        MenuEntry::Action {
            id: ids::SETTINGS,
            label: "Settings",
            command: TrayCommand::Settings,
            enabled: true,
            default: false,
        },
        MenuEntry::Action {
            id: ids::QUIT,
            label: "Quit",
            command: TrayCommand::Quit,
            enabled: true,
            default: false,
        },
    ]
}

/// A menu string: `&` doubled (Win32 menus read a single `&` as the mnemonic marker).
fn menu_text(s: &str) -> String {
    s.replace('&', "&&")
}

/// The command of the chosen id, if it is an **enabled** action of `menu` (a greyed Lock can't be
/// chosen, and an id from another menu does nothing).
pub fn command_for(menu: &[MenuEntry], id: usize) -> Option<TrayCommand> {
    menu.iter().find_map(|e| match e {
        MenuEntry::Action {
            id: i,
            command,
            enabled: true,
            ..
        } if *i == id => Some(*command),
        _ => None,
    })
}

/// The size to render the notification-area icon at, from `GetSystemMetrics(SM_CXSMICON)` (16 at
/// 100 %, 20 at 125 %, 24 at 150 %, 32 at 200 %). Out-of-range answers are clamped; the renderer
/// switches to the heavier small cut at ≤ 22 px, as on Linux.
pub fn icon_size(sm_cxsmicon: i32) -> u32 {
    sm_cxsmicon.clamp(16, 256) as u32
}

/// ARGB32 (`[A, R, G, B]`) → the `BGRA` byte order of a 32-bit top-down DIB, straight alpha
/// (icons take non-premultiplied alpha). `None` if `argb` isn't `size`² pixels.
pub fn argb_to_bgra(argb: &[u8], size: u32) -> Option<Vec<u8>> {
    let n = (size as usize).checked_mul(size as usize)?.checked_mul(4)?;
    if argb.len() != n {
        return None;
    }
    Some(
        argb.as_chunks::<4>()
            .0
            .iter()
            .flat_map(|&[a, r, g, b]| [b, g, r, a])
            .collect(),
    )
}

/// The icon's monochrome AND mask for `CreateBitmap`: 1 = transparent (alpha 0), 0 = drawn; rows
/// top to bottom, each padded to a 16-bit boundary. Used only where alpha isn't honoured.
pub fn and_mask(argb: &[u8], size: u32) -> Option<Vec<u8>> {
    let s = size as usize;
    if argb.len() != s.checked_mul(s)?.checked_mul(4)? {
        return None;
    }
    let stride = s.div_ceil(16) * 2;
    let mut mask = vec![0u8; stride * s];
    for y in 0..s {
        for x in 0..s {
            if argb[(y * s + x) * 4] == 0 {
                mask[y * stride + x / 8] |= 0x80 >> (x % 8);
            }
        }
    }
    Some(mask)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn menu_order_and_rules() {
        let m = menu("Unlocked", true);
        assert_eq!(
            m.iter()
                .map(|e| match e {
                    MenuEntry::Info { text, .. } => text.as_str(),
                    MenuEntry::Separator => "-",
                    MenuEntry::Action { label, .. } => label,
                })
                .collect::<Vec<_>>(),
            [
                "Unlocked",
                "-",
                "Open Password Vault",
                "Lock now",
                "-",
                "Settings",
                "Quit"
            ]
        );
        assert_eq!(command_for(&m, ids::OPEN), Some(TrayCommand::Open));
        assert_eq!(command_for(&m, ids::LOCK), Some(TrayCommand::Lock));
        assert_eq!(command_for(&m, ids::QUIT), Some(TrayCommand::Quit));
        assert_eq!(command_for(&m, ids::SETTINGS), Some(TrayCommand::Settings));
        assert_eq!(command_for(&m, ids::STATUS), None, "status isn't clickable");
        assert_eq!(command_for(&m, 0), None, "dismissed");
        assert_eq!(command_for(&m, 99), None);
        // Exactly one default item: Open.
        let defaults: Vec<_> = m
            .iter()
            .filter_map(|e| match e {
                MenuEntry::Action {
                    id, default: true, ..
                } => Some(*id),
                _ => None,
            })
            .collect();
        assert_eq!(defaults, [ids::OPEN]);

        let locked = menu("Locked · server unreachable", false);
        assert!(
            locked.iter().any(|e| matches!(
                e,
                MenuEntry::Action {
                    id: ids::LOCK,
                    enabled: false,
                    ..
                }
            )),
            "Lock shown greyed"
        );
        assert_eq!(
            command_for(&locked, ids::LOCK),
            None,
            "greyed Lock does nothing"
        );
        assert_eq!(command_for(&locked, ids::OPEN), Some(TrayCommand::Open));
    }

    #[test]
    fn ampersands_are_literal() {
        assert_eq!(
            menu("A & B", false)[0],
            MenuEntry::Info {
                id: ids::STATUS,
                text: "A && B".into()
            }
        );
    }

    #[test]
    fn tooltip_text() {
        let t = String::from_utf16(&tooltip("Locked · server unreachable")).unwrap();
        assert_eq!(t, "Password Vault · Locked · server unreachable");
        assert_eq!(String::from_utf16(&tooltip("")).unwrap(), "Password Vault");
        assert_eq!(tooltip(&"x".repeat(500)).len(), TIP_MAX);
    }

    #[test]
    fn sizes() {
        assert_eq!(icon_size(16), 16);
        assert_eq!(icon_size(20), 20);
        assert_eq!(icon_size(24), 24);
        assert_eq!(icon_size(32), 32);
        assert_eq!(icon_size(0), 16, "GetSystemMetrics failed");
        assert_eq!(icon_size(-5), 16);
        assert_eq!(icon_size(10_000), 256);
    }

    #[test]
    fn pixel_formats() {
        // 2×2: opaque red, transparent, half-transparent green, opaque blue.
        let argb = [255, 255, 0, 0, 0, 0, 0, 0, 128, 0, 255, 0, 255, 0, 0, 255];
        assert_eq!(
            argb_to_bgra(&argb, 2).unwrap(),
            [0, 0, 255, 255, 0, 0, 0, 0, 0, 255, 0, 128, 255, 0, 0, 255]
        );
        assert_eq!(argb_to_bgra(&argb, 3), None);
        let mask = and_mask(&argb, 2).unwrap();
        // Two rows, each padded to 2 bytes; only (1, 0) is transparent.
        assert_eq!(mask, [0b0100_0000, 0, 0, 0]);
        assert_eq!(and_mask(&argb, 1), None);
        // 17 px wide rows need 4 bytes.
        let wide = vec![0u8; 17 * 17 * 4];
        let m = and_mask(&wide, 17).unwrap();
        assert_eq!(m.len(), 4 * 17);
        assert_eq!(&m[..4], [0xff, 0xff, 0x80, 0]);
    }
}
