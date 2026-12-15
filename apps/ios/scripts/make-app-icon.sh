#!/usr/bin/env bash
# Regenerates the app icon (L-Icons board) into PasswordVault/Assets.xcassets/AppIcon.appiconset
# from the mark's path data: compiles scripts/app-icon/MakeAppIcon.swift with the app's own path
# reader (VaultKit/Design/PVPath.swift) and runs it. Needs a Mac (swiftc, CoreGraphics); no network.
# The PNGs are committed; rerun after the mark changes. Output is deterministic for a given
# toolchain (CoreGraphics' antialiasing).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
IOS="$(cd "$HERE/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
xcrun --sdk macosx swiftc -O -parse-as-library -o "$TMP/make-app-icon" \
    "$HERE/app-icon/MakeAppIcon.swift" "$IOS/VaultKit/Design/PVPath.swift"
OUT="$IOS/PasswordVault/Assets.xcassets"
mkdir -p "$OUT"
printf '{\n  "info" : {\n    "author" : "xcode",\n    "version" : 1\n  }\n}\n' > "$OUT/Contents.json"
rm -rf "$OUT/AppIcon.appiconset"
"$TMP/make-app-icon" "$OUT/AppIcon.appiconset"
