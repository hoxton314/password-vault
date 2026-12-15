//! Turning a value into virtual-keyboard key presses with a keymap of its own (TM-R46, DC-20).
//!
//! The virtual keyboard brings its own XKB keymap, so the user's layout (Polish, dead keys, …)
//! plays no part: each character to type has its own keycode, bound to the keysym of that character
//! (`U<hex>`, which xkbcommon maps to the legacy keysym below U+0100 and to a Unicode keysym above).
//! No modifiers are ever pressed. Same scheme as `wtype`.
//!
//! **The keymap doesn't spell the value** (audit run 1, N4). The compositor may send the virtual
//! keyboard's keymap to every Wayland client (Xwayland, sandboxed clients), not only to the window
//! being typed into. So every keymap binds Tab and all of printable ASCII in a fixed order, and only
//! the value's non-ASCII characters are added after them, sorted by code point: a client that sees
//! the keymap learns at most which non-ASCII characters occur, never their order, how many ASCII
//! ones there are, or where the username ends. The key presses themselves go to the focused window
//! only.
//!
//! A keymap holds at most [`MAX_KEYS_PER_MAP`] keys, so keycodes stay below 256 (X11 clients under
//! Xwayland ignore larger ones). A value with more distinct non-ASCII characters than fit next to
//! the fixed ones is typed in chunks, each with its own keymap.
//!
//! Refused: control characters (C0, DEL, C1) in a value. A newline would act as Enter, and
//! TM-R46 says never press Enter; Tab is only ever produced by [`Segment::Tab`].

use zeroize::Zeroizing;

/// Keys per keymap. Keycodes are `8 + 1 ..= 8 + MAX_KEYS_PER_MAP`.
pub const MAX_KEYS_PER_MAP: usize = 200;

/// Longest value we type (characters). Anything longer is not a password; use the clipboard.
pub const MAX_CHARS: usize = 4096;

/// One piece of what to type.
pub enum Segment<'a> {
    /// Literal text (a secret: never logged).
    Text(&'a str),
    /// The Tab key (username ⇥ password).
    Tab,
}

/// Why a value can't be typed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PlanError {
    /// Nothing to type.
    #[error("the value is empty")]
    Empty,
    /// A control character (newline, escape, …): typing it could press Enter or do something else.
    #[error("the value contains a control character; copy it instead")]
    ControlChar,
    /// More than [`MAX_CHARS`].
    #[error("the value is too long to type; copy it instead")]
    TooLong,
}

/// A keymap and the evdev key codes to press with it. The key codes reveal the value and the keymap
/// the set of its non-ASCII characters, so both are wiped on drop and never printed.
pub struct Chunk {
    /// XKB keymap text (`XKB_KEYMAP_FORMAT_TEXT_V1`), without the trailing NUL.
    pub keymap: Zeroizing<String>,
    /// Evdev key codes (XKB keycode − 8), pressed and released in order.
    pub keys: Zeroizing<Vec<u32>>,
}

impl std::fmt::Debug for Chunk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Chunk")
            .field("keys", &self.keys.len())
            .finish_non_exhaustive()
    }
}

/// A symbol on a key: a char's scalar value, or [`TAB`] (not a scalar value). Plain `u32` so the
/// buffers can be wiped.
type Sym = u32;
const TAB: Sym = u32::MAX;

fn is_control(c: char) -> bool {
    c.is_control()
}

/// Plans `segments` as chunks of key presses.
pub fn plan(segments: &[Segment<'_>]) -> Result<Vec<Chunk>, PlanError> {
    let mut syms: Zeroizing<Vec<Sym>> = Zeroizing::new(Vec::new());
    for s in segments {
        match s {
            Segment::Tab => syms.push(TAB),
            Segment::Text(t) => {
                for c in t.chars() {
                    if is_control(c) {
                        return Err(PlanError::ControlChar);
                    }
                    syms.push(u32::from(c));
                }
            }
        }
        if syms.len() > MAX_CHARS {
            return Err(PlanError::TooLong);
        }
    }
    if syms.is_empty() {
        return Err(PlanError::Empty);
    }

    let fixed = fixed_table();
    let mut chunks = Vec::new();
    let mut start = 0;
    while start < syms.len() {
        // This chunk: as many symbols as fit with their non-ASCII ones next to the fixed table.
        let mut extra: Zeroizing<Vec<Sym>> = Zeroizing::new(Vec::new());
        let mut end = start;
        while end < syms.len() {
            let sym = syms[end];
            if !fixed.contains(&sym) && !extra.contains(&sym) {
                if fixed.len() + extra.len() == MAX_KEYS_PER_MAP {
                    break;
                }
                extra.push(sym);
            }
            end += 1;
        }
        // Sorted by code point: the order says nothing about the value.
        extra.sort_unstable();
        let mut table: Zeroizing<Vec<Sym>> = Zeroizing::new(fixed.clone());
        table.extend_from_slice(&extra);
        let mut keys: Zeroizing<Vec<u32>> = Zeroizing::new(Vec::with_capacity(end - start));
        for &sym in &syms[start..end] {
            let idx = table.iter().position(|&t| t == sym).unwrap_or(0);
            // Index + 1 = evdev code.
            keys.push(u32::try_from(idx).unwrap_or(0) + 1);
        }
        chunks.push(Chunk {
            keymap: keymap_text(&table),
            keys,
        });
        start = end;
    }
    Ok(chunks)
}

/// The keys every keymap has, in this order: Tab, then printable ASCII (U+0020 ..= U+007E).
fn fixed_table() -> Vec<Sym> {
    std::iter::once(TAB).chain(0x20..=0x7E).collect()
}

fn keysym_name(sym: Sym) -> String {
    if sym == TAB {
        "Tab".to_owned()
    } else {
        format!("U{sym:04X}")
    }
}

fn keymap_text(table: &[Sym]) -> Zeroizing<String> {
    use std::fmt::Write;
    let mut s = Zeroizing::new(String::with_capacity(256 + table.len() * 40));
    let max = table.len() + 8;
    s.push_str("xkb_keymap {\nxkb_keycodes \"pvault\" {\nminimum = 8;\n");
    let _ = writeln!(s, "maximum = {max};");
    for i in 1..=table.len() {
        let _ = writeln!(s, "<K{i}> = {};", i + 8);
    }
    s.push_str("};\n");
    s.push_str("xkb_types \"pvault\" { include \"complete\" };\n");
    s.push_str("xkb_compatibility \"pvault\" { include \"complete\" };\n");
    s.push_str("xkb_symbols \"pvault\" {\n");
    for (i, sym) in table.iter().enumerate() {
        let mut name = Zeroizing::new(keysym_name(*sym));
        let _ = writeln!(s, "key <K{}> {{[ {} ]}};", i + 1, name.as_str());
        zeroize::Zeroize::zeroize(&mut *name);
    }
    s.push_str("};\n};\n");
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The evdev code of `c` in a keymap with no non-ASCII extras.
    fn code(c: char) -> u32 {
        1 + 1 + (u32::from(c) - 0x20)
    }

    #[test]
    fn ascii_and_tab() {
        let chunks = plan(&[Segment::Text("ab"), Segment::Tab, Segment::Text("ba")]).unwrap();
        assert_eq!(chunks.len(), 1);
        let c = &chunks[0];
        assert_eq!(
            c.keys.as_slice(),
            &[code('a'), code('b'), 1, code('b'), code('a')]
        );
        assert!(c.keymap.contains("<K1> = 9;"));
        assert!(c.keymap.contains("maximum = 104;"));
        assert!(c.keymap.contains("key <K1> {[ Tab ]};"));
        assert!(c.keymap.contains("key <K2> {[ U0020 ]};"));
        assert!(
            c.keymap
                .contains(&format!("key <K{}> {{[ U0061 ]}};", code('a')))
        );
        assert!(c.keymap.contains("key <K96> {[ U007E ]};"));
        assert!(!c.keymap.contains("Return"));
    }

    /// Audit run 1, N4: the keymap is the same for any ASCII value, so it can't spell it.
    #[test]
    fn audit_n4_keymap_does_not_depend_on_an_ascii_value() {
        let a = plan(&[
            Segment::Text("dummyuser"),
            Segment::Tab,
            Segment::Text("qwertyuiop"),
        ])
        .unwrap();
        let b = plan(&[Segment::Text("x")]).unwrap();
        assert_eq!(a[0].keymap.as_str(), b[0].keymap.as_str());
        assert!(!a[0].keymap.contains("U0064 ]};\nkey <K2> {[ U0075"));
        // Non-ASCII extras come sorted by code point, whatever their order in the value.
        let c = plan(&[Segment::Text("żaą")]).unwrap();
        let d = plan(&[Segment::Text("ąż")]).unwrap();
        assert_eq!(c[0].keymap.as_str(), d[0].keymap.as_str());
        assert!(c[0].keymap.contains("key <K97> {[ U0105 ]};"));
        assert!(c[0].keymap.contains("key <K98> {[ U017C ]};"));
        assert_eq!(c[0].keys.as_slice(), &[98, code('a'), 97]);
    }

    #[test]
    fn non_ascii_gets_unicode_keysyms() {
        // Polish letters, a euro sign, an emoji (outside the BMP), a space.
        let chunks = plan(&[Segment::Text("zażółć €😀 ")]).unwrap();
        let k = &chunks[0].keymap;
        for name in [
            "U017C", "U00F3", "U0142", "U0107", "U20AC", "U1F600", "U0020",
        ] {
            assert!(k.contains(&format!("{{[ {name} ]}}")), "{name}");
        }
        // The space twice → the same (fixed) key.
        assert_eq!(chunks[0].keys[0], code('z'));
        assert_eq!(chunks[0].keys[6], code(' '));
        assert_eq!(chunks[0].keys[9], code(' '));
        assert_eq!(chunks[0].keys.len(), 10);
    }

    #[test]
    fn control_characters_refused() {
        for bad in ["a\nb", "a\rb", "\t", "\u{1b}", "\u{7f}", "\u{85}"] {
            assert_eq!(
                plan(&[Segment::Text(bad)]).unwrap_err(),
                PlanError::ControlChar,
                "{:?}",
                bad.escape_debug().to_string()
            );
        }
    }

    #[test]
    fn empty_and_too_long() {
        assert_eq!(plan(&[]).unwrap_err(), PlanError::Empty);
        assert_eq!(plan(&[Segment::Text("")]).unwrap_err(), PlanError::Empty);
        let long = "x".repeat(MAX_CHARS + 1);
        assert_eq!(
            plan(&[Segment::Text(&long)]).unwrap_err(),
            PlanError::TooLong
        );
    }

    #[test]
    fn many_distinct_characters_split_into_chunks() {
        // 250 distinct non-ASCII characters, 104 fit next to the 96 fixed keys: 104 + 104 + 42.
        let text: String = (0..250u32)
            .map(|i| char::from_u32(0x4E00 + i).unwrap())
            .collect();
        let chunks = plan(&[Segment::Text(&text)]).unwrap();
        assert_eq!(chunks.len(), 3);
        assert_eq!(chunks[0].keys.len(), MAX_KEYS_PER_MAP - 96);
        assert_eq!(chunks[2].keys.len(), 42);
        for c in &chunks {
            assert!(
                c.keys
                    .iter()
                    .all(|&k| k >= 97 && k as usize <= MAX_KEYS_PER_MAP)
            );
            // Highest XKB keycode stays below 256.
            assert!(
                c.keymap
                    .contains(&format!("maximum = {};", 96 + c.keys.len() + 8))
            );
        }
        // The chunks together type the whole text, in order.
        let total: usize = chunks.iter().map(|c| c.keys.len()).sum();
        assert_eq!(total, 250);
    }

    #[test]
    fn repeated_characters_reuse_keys_across_a_long_value() {
        let text = "ab".repeat(1000);
        let chunks = plan(&[Segment::Text(&text)]).unwrap();
        assert_eq!(chunks.len(), 1);
        assert!(chunks[0].keymap.contains("maximum = 104;"));
    }

    #[test]
    fn debug_hides_contents() {
        let chunks = plan(&[Segment::Text("synthetic")]).unwrap();
        let d = format!("{:?}", chunks[0]);
        assert!(!d.contains("U0073"), "{d}");
    }
}
