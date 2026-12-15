//! No account on this device: create one, add this device to one, or recover with the kit. Drawn
//! as board 10 ("Welcome"): the setup top bar, the head ("Set up Password Vault on `<host name>`"),
//! and the three choices in one card, the first leading (accent tint) and taking Enter. The keys
//! 1, 2 and 3 pick the choices in order (the board's key chips).

use std::sync::OnceLock;

use iced::Element;
use iced::keyboard::{Key, Modifiers};
use pvault_ui::v3_setup::{self as v3, Choice};

use super::parts::{self, Chord};
use super::{Ctx, Route};
use crate::ipc::Effect;

/// Messages.
#[derive(Debug, Clone)]
pub enum Msg {
    /// Go.
    Go(Route),
}

/// Navigates.
pub fn update(msg: Msg) -> Effect<super::Msg> {
    match msg {
        Msg::Go(r) => Effect::Navigate(r),
    }
}

/// The three choices in board order: the digit that picks each, and where it goes.
const CHOICES: [(char, &str, Route); 3] = [
    ('1', "1", Route::Signup),
    ('2', "2", Route::Enrol),
    ('3', "3", Route::Recovery),
];

/// The digit shortcuts (the app calls this only while no prompt is open). `None` = not ours: a
/// key a text field took (`captured`), anything with Ctrl/Alt (Ctrl+1…5 stays the sidebar's), or
/// another key.
pub fn on_key(key: &Key, mods: Modifiers, captured: bool) -> Option<Msg> {
    if captured {
        return None;
    }
    CHOICES
        .iter()
        .find(|(d, _, _)| Chord::Digit(*d).matches(key, mods))
        .map(|(_, _, r)| Msg::Go(*r))
}

/// This computer's name, read once (the enrol screen's default device name).
fn computer() -> &'static str {
    static NAME: OnceLock<String> = OnceLock::new();
    NAME.get_or_init(super::enrol::default_device_name)
}

/// View.
pub fn view<'a>(ctx: &Ctx<'a>) -> Element<'a, Msg> {
    let page = v3::page(Some((None, parts::host(ctx.server))), false, |compact| {
        vec![
            v3::head(
                "no account on this device",
                format!("Set up Password Vault on {}", computer()),
                None,
                false,
                compact,
            ),
            v3::choices(vec![
                Choice {
                    title: "Create the account",
                    line: "First device. You need the setup token from the server and 2 \
                           security keys.",
                    key: Some(CHOICES[0].1),
                    lead: true,
                    on_press: Msg::Go(Route::Signup),
                },
                Choice {
                    title: "Enrol this device",
                    line: "You already have an account. Master password and one of your keys.",
                    key: Some(CHOICES[1].1),
                    lead: false,
                    on_press: Msg::Go(Route::Enrol),
                },
                Choice {
                    title: "Recover the account",
                    line: "Lost the master password or both keys. Needs the recovery kit and \
                           takes 24 hours.",
                    key: Some(CHOICES[2].1),
                    lead: false,
                    on_press: Msg::Go(Route::Recovery),
                },
            ]),
        ]
    });
    parts::with_keys(page, vec![(Chord::Enter, Msg::Go(Route::Signup))])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::screens::test_support::status;
    use pvault_native::ipc::SessionState;

    #[test]
    fn choices_navigate() {
        assert_eq!(
            update(Msg::Go(Route::Enrol)).navigation(),
            Some(Route::Enrol)
        );
        let st = status(SessionState::NoAccount);
        let c = Ctx {
            status: &st,
            server: "https://x.invalid",
            now_ms: 0,
            daemon_version: None,
            lock_reason: None,
        };
        let _ = view(&c);
        assert!(!computer().is_empty());
    }

    fn go(key: &str, mods: Modifiers, captured: bool) -> Option<Route> {
        match on_key(&Key::Character(key.into()), mods, captured)? {
            Msg::Go(r) => Some(r),
        }
    }

    #[test]
    fn digits_pick_the_choices_in_board_order() {
        assert_eq!(go("1", Modifiers::empty(), false), Some(Route::Signup));
        assert_eq!(go("2", Modifiers::empty(), false), Some(Route::Enrol));
        assert_eq!(go("3", Modifiers::empty(), false), Some(Route::Recovery));
        assert_eq!(go("4", Modifiers::empty(), false), None);
        assert_eq!(go("e", Modifiers::empty(), false), None);
    }

    #[test]
    fn digits_stay_out_of_text_fields_and_ctrl_digits() {
        // A text field took the key.
        assert_eq!(go("1", Modifiers::empty(), true), None);
        // Ctrl+1…3 belong to the sidebar navigation.
        for d in ["1", "2", "3"] {
            assert_eq!(go(d, Modifiers::CTRL, false), None);
            assert_eq!(go(d, Modifiers::ALT, false), None);
        }
    }
}
