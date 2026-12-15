//! Screen-local keyboard shortcuts: an invisible layer that turns a key chord into a message
//! (dialogs bind Esc and Enter this way, so their key-hint chips are true).

use iced::keyboard::{self, Key, Modifiers, key::Named};
use iced::widget::{canvas, stack};
use iced::{Element, Length, Rectangle, Renderer, Theme, mouse};

/// A key chord a view handles itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Chord {
    /// Enter without modifiers (only where no text field submits on Enter: the layer sees it
    /// first).
    Enter,
    /// Escape.
    Escape,
    /// Ctrl + a letter (lower case).
    Ctrl(char),
    /// A digit key on its own (row or keypad), never with Ctrl, Alt or the logo key, so it can't
    /// be mistaken for Ctrl+1…Ctrl+5. Shift is allowed: some layouts need it for digits. Bind it
    /// only where no text field can have focus, or check the key wasn't captured first.
    Digit(char),
}

impl Chord {
    /// Whether a key press is this chord.
    pub fn matches(self, key: &Key, mods: Modifiers) -> bool {
        let letter = |c: char| match key.as_ref() {
            Key::Character(s) => s.eq_ignore_ascii_case(c.encode_utf8(&mut [0; 4])),
            _ => false,
        };
        match self {
            Chord::Enter => {
                key == &Key::Named(Named::Enter) && !mods.control() && !mods.alt() && !mods.shift()
            }
            Chord::Escape => key == &Key::Named(Named::Escape),
            Chord::Ctrl(c) => mods.control() && !mods.shift() && !mods.alt() && letter(c),
            Chord::Digit(d) => {
                d.is_ascii_digit()
                    && !mods.control()
                    && !mods.alt()
                    && !mods.logo()
                    && matches!(key.as_ref(), Key::Character(s) if s == d.encode_utf8(&mut [0; 4]))
            }
        }
    }
}

struct Catcher<M> {
    map: Vec<(Chord, M)>,
}

impl<M: Clone> canvas::Program<M> for Catcher<M> {
    type State = ();

    fn update(
        &self,
        _: &mut (),
        event: &iced::Event,
        _: Rectangle,
        _: mouse::Cursor,
    ) -> Option<canvas::Action<M>> {
        let iced::Event::Keyboard(keyboard::Event::KeyPressed { key, modifiers, .. }) = event
        else {
            return None;
        };
        self.map
            .iter()
            .find(|(c, _)| c.matches(key, *modifiers))
            .map(|(_, m)| canvas::Action::publish(m.clone()).and_capture())
    }

    fn draw(
        &self,
        _: &(),
        _: &Renderer,
        _: &Theme,
        _: Rectangle,
        _: mouse::Cursor,
    ) -> Vec<canvas::Geometry> {
        Vec::new()
    }
}

/// `content` with view-local shortcuts: a chord in `map` sends its message (and is captured, so
/// the window's own handlers see it as handled). The layer sits on top, so it sees a key before
/// the widgets under it; bind Enter only where no text field submits on Enter.
pub fn with_keys<'a, M: Clone + 'a>(
    content: Element<'a, M>,
    map: Vec<(Chord, M)>,
) -> Element<'a, M> {
    if map.is_empty() {
        return content;
    }
    stack![
        content,
        canvas(Catcher { map })
            .width(Length::Fixed(0.0))
            .height(Length::Fixed(0.0))
    ]
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chords() {
        let m = Key::Character("m".into());
        assert!(Chord::Ctrl('m').matches(&m, Modifiers::CTRL));
        assert!(!Chord::Ctrl('m').matches(&m, Modifiers::empty()));
        assert!(!Chord::Ctrl('m').matches(&m, Modifiers::CTRL | Modifiers::SHIFT));
        let r = Key::Character("R".into());
        assert!(Chord::Ctrl('r').matches(&r, Modifiers::CTRL));
        let enter = Key::Named(Named::Enter);
        assert!(Chord::Enter.matches(&enter, Modifiers::empty()));
        assert!(!Chord::Enter.matches(&enter, Modifiers::CTRL));
        assert!(Chord::Escape.matches(&Key::Named(Named::Escape), Modifiers::empty()));
    }

    #[test]
    fn digits() {
        let one = Key::Character("1".into());
        assert!(Chord::Digit('1').matches(&one, Modifiers::empty()));
        assert!(Chord::Digit('1').matches(&one, Modifiers::SHIFT));
        // Ctrl+1…5 is the sidebar's: never a bare digit.
        assert!(!Chord::Digit('1').matches(&one, Modifiers::CTRL));
        assert!(!Chord::Digit('1').matches(&one, Modifiers::ALT));
        assert!(!Chord::Digit('1').matches(&one, Modifiers::LOGO));
        assert!(!Chord::Digit('2').matches(&one, Modifiers::empty()));
        assert!(!Chord::Digit('1').matches(&Key::Character("11".into()), Modifiers::empty()));
        // A digit chord never matches a Ctrl chord's key and the other way round.
        assert!(!Chord::Ctrl('1').matches(&one, Modifiers::empty()));
        assert!(!Chord::Digit('x').matches(&Key::Character("x".into()), Modifiers::empty()));
    }
}
