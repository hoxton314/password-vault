//! `pvault-picker`: the hotkey picker for "fill the app that asks" (PLAN §4 Linux, D9; docs/linux-fill.md).
//!
//! Bound to a Hyprland key. It asks the daemon to record the active window, shows a search by
//! item **name** (url-matching §7.5: never preselected by window title), and on a pick asks the
//! daemon to type the username, password, username ⇥ password or TOTP code into that window. The
//! value never reaches this process; only "Copy password" (the clipboard fallback) brings one here,
//! through the same `CopyField` request as the CLI, and the clipboard is cleared after 30 s if it
//! still holds it (TM-R24).
//!
//! The same binary is also the daemon's **prompt overlay** (`--prompt-overlay`, [`overlay`]): the
//! approval prompts (keyring access, ssh signatures, secret releases, and their PIN) in a floating
//! dialog window centred on the active monitor.
//!
//! And the tray's **quick-use panel** (`--tray-panel`, [`panel`]): a 360 px layer-shell panel under
//! the tray icon for copying a code or a password (the daemon copies) or a fresh password.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

// Version pins only (root Cargo.toml): keep them out of the unused-crate lint.
use winit_common as _;
use winit_core as _;

pub mod app;
pub mod choice;
pub mod item_icons;
pub mod keys;
pub mod latest_paste;
pub mod overlay;
pub mod panel;
pub mod search;
