#!/usr/bin/env python3
"""Generates crates/pvault-core/src/formfill/identity/calling_codes.rs from libphonenumber's
PhoneNumberMetadata.xml (Apache-2.0, https://github.com/google/libphonenumber), pinned by tag and
SHA-256 (form-fill.md §11.4, orchestrator 2026-11-19: a generated table, no runtime dependency).

    python3 scripts/gen-calling-codes.py            # download the pinned file, write the table
    python3 scripts/gen-calling-codes.py --check    # fail if the committed table is stale
    python3 scripts/gen-calling-codes.py --xml F    # use a local copy (must match the pinned hash)

Only the territory id (ISO 3166-1 alpha-2), its country calling code and its national (trunk)
prefix are taken. Non-geographic entities ("001") are left out.
"""
import hashlib
import os
import sys
import urllib.request
import xml.etree.ElementTree as ET

TAG = "v9.0.44"
SHA256 = "92ad96b290d62b0d391d49fc41f7c7b98d2bcb256f1ad4b555c5c32aef7c9e2d"
URL = f"https://raw.githubusercontent.com/google/libphonenumber/{TAG}/resources/PhoneNumberMetadata.xml"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "crates/pvault-core/src/formfill/identity/calling_codes.rs")


def load(path):
    if path:
        with open(path, "rb") as f:
            data = f.read()
    else:
        with urllib.request.urlopen(URL, timeout=60) as r:
            data = r.read()
    got = hashlib.sha256(data).hexdigest()
    if got != SHA256:
        sys.exit(f"PhoneNumberMetadata.xml hash {got} != pinned {SHA256}")
    return data


def render(data):
    root = ET.fromstring(data)
    rows = []
    for t in root.iter("territory"):
        tid = t.get("id")
        if not tid or not tid.isalpha() or len(tid) != 2:
            continue
        rows.append((tid, int(t.get("countryCode")), t.get("nationalPrefix") or ""))
    rows.sort()
    out = [
        "//! Country calling codes and national (trunk) prefixes per region. **Generated** by",
        "//! `scripts/gen-calling-codes.py` from libphonenumber's `resources/PhoneNumberMetadata.xml`",
        f"//! (tag {TAG}), Copyright (C) 2009 The Libphonenumber Authors, licensed under the Apache",
        "//! License, Version 2.0 (<http://www.apache.org/licenses/LICENSE-2.0>). Don't edit by hand.",
        "",
        "/// `(ISO 3166-1 alpha-2, country calling code, national prefix or \"\")`, sorted by region.",
        "pub(crate) const CALLING_CODES: &[(&str, u16, &str)] = &[",
    ]
    for tid, cc, np in rows:
        out.append(f'    ("{tid}", {cc}, "{np}"),')
    out.append("];")
    return "\n".join(out) + "\n"


def main():
    args = sys.argv[1:]
    xml = None
    if "--xml" in args:
        xml = args[args.index("--xml") + 1]
    text = render(load(xml))
    if "--check" in args:
        with open(OUT, encoding="utf-8") as f:
            if f.read() != text:
                sys.exit(f"{OUT} is stale: run scripts/gen-calling-codes.py")
        print("calling_codes.rs is up to date")
        return
    with open(OUT, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
