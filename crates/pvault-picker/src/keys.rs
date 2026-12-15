//! Keyboard shortcuts of the picker.

use iced::keyboard::key::Named;
use iced::keyboard::{Key, Modifiers};
use pvault_native::ipc::FillWhat;

/// What a key press does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAction {
    /// Selection up.
    Up,
    /// Selection down.
    Down,
    /// Type into the target: `None` = the item's default (Enter).
    Fill(Option<FillWhat>),
    /// Copy the password instead (clipboard, cleared after 30 s).
    CopyPassword,
    /// D72: type the latest paste (the daemon types it).
    TypePaste,
    /// Close without doing anything.
    Cancel,
}

/// The shortcut for a key press, if any. Plain letters are left to the search field.
pub fn action_for(key: &Key, mods: Modifiers) -> Option<KeyAction> {
    match key {
        Key::Named(Named::Escape) => Some(KeyAction::Cancel),
        Key::Named(Named::ArrowUp) => Some(KeyAction::Up),
        Key::Named(Named::ArrowDown) => Some(KeyAction::Down),
        Key::Named(Named::Tab) if mods.shift() => Some(KeyAction::Up),
        Key::Named(Named::Tab) => Some(KeyAction::Down),
        Key::Named(Named::Enter) => Some(KeyAction::Fill(None)),
        Key::Character(c) if mods.control() => match c.as_str() {
            "u" | "U" => Some(KeyAction::Fill(Some(FillWhat::Username))),
            "p" | "P" => Some(KeyAction::Fill(Some(FillWhat::Password))),
            "t" | "T" => Some(KeyAction::Fill(Some(FillWhat::Otp))),
            "b" | "B" => Some(KeyAction::Fill(Some(FillWhat::UsernameTabPassword))),
            "c" | "C" => Some(KeyAction::CopyPassword),
            // Not Ctrl+V: the search field would paste the clipboard into the query.
            "l" | "L" => Some(KeyAction::TypePaste),
            "n" | "N" | "j" | "J" => Some(KeyAction::Down),
            "k" | "K" => Some(KeyAction::Up),
            _ => None,
        },
        _ => None,
    }
}

/// The help line.
pub const HINTS: &str = "Enter type · Ctrl+B user⇥pass · Ctrl+U user · Ctrl+P password · Ctrl+T code · Ctrl+C copy · Ctrl+L latest paste · Esc close";

#[cfg(test)]
mod tests {
    use super::*;

    fn ch(s: &str) -> Key {
        Key::Character(s.into())
    }

    #[test]
    fn shortcuts() {
        let none = Modifiers::empty();
        let ctrl = Modifiers::CTRL;
        assert_eq!(
            action_for(&Key::Named(Named::Enter), none),
            Some(KeyAction::Fill(None))
        );
        assert_eq!(
            action_for(&Key::Named(Named::Escape), none),
            Some(KeyAction::Cancel)
        );
        assert_eq!(
            action_for(&ch("p"), ctrl),
            Some(KeyAction::Fill(Some(FillWhat::Password)))
        );
        assert_eq!(
            action_for(&ch("T"), ctrl | Modifiers::SHIFT),
            Some(KeyAction::Fill(Some(FillWhat::Otp)))
        );
        assert_eq!(action_for(&ch("c"), ctrl), Some(KeyAction::CopyPassword));
        assert_eq!(action_for(&ch("l"), ctrl), Some(KeyAction::TypePaste));
        assert_eq!(
            action_for(&ch("v"), ctrl),
            None,
            "Ctrl+V stays the field's paste"
        );
        assert_eq!(
            action_for(&Key::Named(Named::Tab), Modifiers::SHIFT),
            Some(KeyAction::Up)
        );
        // Plain letters go to the search field.
        assert_eq!(action_for(&ch("p"), none), None);
        assert_eq!(action_for(&ch("x"), ctrl), None);
    }
}
