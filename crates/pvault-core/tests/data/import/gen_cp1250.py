#!/usr/bin/env python3
"""Prints the Windows-1250 upper half (0x80-0xFF) as a Rust `[char; 128]` table body.

Independent of the Rust code under test: it uses CPython's `cp1250` codec. The five bytes that codec
leaves undefined (0x81, 0x83, 0x88, 0x90, 0x98) map to the C1 control of the same value, as in the
WHATWG Encoding Standard's index-windows-1250 (https://encoding.spec.whatwg.org/index-windows-1250.txt).

Run: python3 -I gen_cp1250.py  (output pasted into src/import/cp1250.rs)
"""

rows = []
for b in range(0x80, 0x100):
    try:
        ch = bytes([b]).decode("cp1250")
    except UnicodeDecodeError:
        ch = chr(b)  # WHATWG: undefined bytes map to U+0080..U+009F
    rows.append(f"'\\u{{{ord(ch):04X}}}'")
for i in range(0, 128, 8):
    print("    " + ", ".join(rows[i : i + 8]) + f", // 0x{0x80 + i:02X}")
