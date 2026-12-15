//! Windows-1250 decoding (rotation-agent.md §1.4: "decode as Windows-1250", common for Polish text
//! exported on Windows). Only ever used when the user picks it.
//!
//! The upper half is the WHATWG Encoding Standard's `index-windows-1250` (bytes Python's `cp1250`
//! codec leaves undefined map to the C1 control of the same value). Generated, not typed:
//! `tests/data/import/gen_cp1250.py`. Every byte decodes, so decoding never fails.

use zeroize::Zeroizing;

/// Bytes `0x80..=0xFF`; `0x00..=0x7F` are ASCII.
const HIGH: [char; 128] = [
    '\u{20AC}', '\u{0081}', '\u{201A}', '\u{0083}', '\u{201E}', '\u{2026}', '\u{2020}',
    '\u{2021}', // 0x80
    '\u{0088}', '\u{2030}', '\u{0160}', '\u{2039}', '\u{015A}', '\u{0164}', '\u{017D}',
    '\u{0179}', // 0x88
    '\u{0090}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}', '\u{2022}', '\u{2013}',
    '\u{2014}', // 0x90
    '\u{0098}', '\u{2122}', '\u{0161}', '\u{203A}', '\u{015B}', '\u{0165}', '\u{017E}',
    '\u{017A}', // 0x98
    '\u{00A0}', '\u{02C7}', '\u{02D8}', '\u{0141}', '\u{00A4}', '\u{0104}', '\u{00A6}',
    '\u{00A7}', // 0xA0
    '\u{00A8}', '\u{00A9}', '\u{015E}', '\u{00AB}', '\u{00AC}', '\u{00AD}', '\u{00AE}',
    '\u{017B}', // 0xA8
    '\u{00B0}', '\u{00B1}', '\u{02DB}', '\u{0142}', '\u{00B4}', '\u{00B5}', '\u{00B6}',
    '\u{00B7}', // 0xB0
    '\u{00B8}', '\u{0105}', '\u{015F}', '\u{00BB}', '\u{013D}', '\u{02DD}', '\u{013E}',
    '\u{017C}', // 0xB8
    '\u{0154}', '\u{00C1}', '\u{00C2}', '\u{0102}', '\u{00C4}', '\u{0139}', '\u{0106}',
    '\u{00C7}', // 0xC0
    '\u{010C}', '\u{00C9}', '\u{0118}', '\u{00CB}', '\u{011A}', '\u{00CD}', '\u{00CE}',
    '\u{010E}', // 0xC8
    '\u{0110}', '\u{0143}', '\u{0147}', '\u{00D3}', '\u{00D4}', '\u{0150}', '\u{00D6}',
    '\u{00D7}', // 0xD0
    '\u{0158}', '\u{016E}', '\u{00DA}', '\u{0170}', '\u{00DC}', '\u{00DD}', '\u{0162}',
    '\u{00DF}', // 0xD8
    '\u{0155}', '\u{00E1}', '\u{00E2}', '\u{0103}', '\u{00E4}', '\u{013A}', '\u{0107}',
    '\u{00E7}', // 0xE0
    '\u{010D}', '\u{00E9}', '\u{0119}', '\u{00EB}', '\u{011B}', '\u{00ED}', '\u{00EE}',
    '\u{010F}', // 0xE8
    '\u{0111}', '\u{0144}', '\u{0148}', '\u{00F3}', '\u{00F4}', '\u{0151}', '\u{00F6}',
    '\u{00F7}', // 0xF0
    '\u{0159}', '\u{016F}', '\u{00FA}', '\u{0171}', '\u{00FC}', '\u{00FD}', '\u{0163}',
    '\u{02D9}', // 0xF8
];

fn decode_byte(b: u8) -> char {
    if b < 0x80 {
        char::from(b)
    } else {
        HIGH[usize::from(b - 0x80)]
    }
}

/// Decodes Windows-1250 into a zeroizing string sized up front, so no growth reallocation leaves a
/// copy of the text behind.
pub(super) fn decode(bytes: &[u8]) -> Zeroizing<String> {
    let len = bytes.iter().map(|&b| decode_byte(b).len_utf8()).sum();
    let mut out = Zeroizing::new(String::with_capacity(len));
    out.extend(bytes.iter().map(|&b| decode_byte(b)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn polish_letters_and_specials() {
        // "zażółć gęślą jaźń" plus the capitals and the euro sign, hand-checked against the code page.
        let bytes = [
            b'z', b'a', 0xBF, 0xF3, 0xB3, 0xE6, b' ', b'g', 0xEA, 0x9C, b'l', 0xB9, b' ', b'j',
            b'a', 0x9F, 0xF1, b' ', 0xA5, 0xC6, 0xCA, 0xA3, 0xD1, 0xD3, 0x8C, 0x8F, 0xAF, b' ',
            0x80,
        ];
        assert_eq!(&*decode(&bytes), "zażółć gęślą jaźń ĄĆĘŁŃÓŚŹŻ €");
    }

    #[test]
    fn every_byte_decodes_and_ascii_is_identity() {
        let all: Vec<u8> = (0..=255).collect();
        let s = decode(&all);
        assert_eq!(s.chars().count(), 256);
        assert!(
            s.chars()
                .take(128)
                .zip(0u8..)
                .all(|(c, b)| c == char::from(b))
        );
        // WHATWG maps the five undefined bytes to C1 controls.
        for b in [0x81u8, 0x83, 0x88, 0x90, 0x98] {
            assert_eq!(decode_byte(b), char::from(b));
        }
    }
}
