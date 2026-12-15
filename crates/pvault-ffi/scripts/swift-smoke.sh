#!/usr/bin/env bash
# The Swift bindings smoke test on macOS: generates the bindings from a host build
# (aarch64-apple-darwin, with `dev-server`) and runs the SwiftPM package in bindings-tests/swift.
# The async-flow test needs a dev server's socket in PVAULT_DEV_SOCKET (+ PVAULT_DEV_PEER), e.g.
# forwarded from a Linux dev host by scripts/mac-smoke.sh; without one it is skipped.
#
#   crates/pvault-ffi/scripts/swift-smoke.sh
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
PROJ="$HERE/../bindings-tests/swift"
GEN="$PROJ/Generated"
rm -rf "$GEN"
mkdir -p "$GEN/swift" "$GEN/ffi" "$GEN/raw"
LIB="$("$HERE/gen-swift.sh" "$GEN/raw" --dev-server | tail -1)"
mv "$GEN/raw/PvaultFFI.swift" "$GEN/swift/"
mv "$GEN/raw/pvault_ffiFFI.h" "$GEN/ffi/"
mv "$GEN/raw/pvault_ffiFFI.modulemap" "$GEN/ffi/module.modulemap"
rm -rf "$GEN/raw"
cd "$PROJ"
PVAULT_FFI_LIB_DIR="$(dirname "$LIB")" swift test --scratch-path "${SWIFT_SCRATCH:-$PROJ/.build}" "$@"
echo "swift smoke test: passed"
