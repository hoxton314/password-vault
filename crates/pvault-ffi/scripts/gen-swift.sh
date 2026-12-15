#!/usr/bin/env bash
# Generates the Swift bindings (library mode): `PvaultFFI.swift`, `pvault_ffiFFI.h` and
# `pvault_ffiFFI.modulemap` in <out-dir>, from a build of pvault-ffi for the host (macOS) or for
# `--target <triple>` (the metadata is the same on every target; the host build is the quickest).
#
#   crates/pvault-ffi/scripts/gen-swift.sh <out-dir> [--dev-server] [--release] [--target <triple>]
#
# Prints the static library it generated from. Bindings are generated, never committed.
set -euo pipefail
OUT="${1:?usage: gen-swift.sh <out-dir> [--dev-server] [--release] [--target <triple>]}"
shift
FEATURES=()
PROFILE=debug
TARGET=""
while [ $# -gt 0 ]; do
    case "$1" in
        --dev-server) FEATURES=(--features dev-server) ;;
        --release) PROFILE=release ;;
        --target) TARGET="$2"; shift ;;
        *) echo "unknown option $1" >&2; exit 2 ;;
    esac
    shift
done
REPO="$(cd "$(dirname "$0")/../../.." && pwd)"
export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$REPO/target}"
ARGS=(--manifest-path "$REPO/Cargo.toml" --locked -q -p pvault-ffi --lib)
[ "$PROFILE" = release ] && ARGS+=(--release)
DIR="$CARGO_TARGET_DIR"
if [ -n "$TARGET" ]; then
    ARGS+=(--target "$TARGET")
    DIR="$DIR/$TARGET"
fi
cargo build "${ARGS[@]}" ${FEATURES[@]+"${FEATURES[@]}"}
LIB="$DIR/$PROFILE/libpvault_ffi.a"
mkdir -p "$OUT"
cargo run --manifest-path "$REPO/Cargo.toml" --locked -q -p pvault-ffi --features bindgen \
    --bin uniffi-bindgen -- generate --library "$LIB" --language swift --no-format --out-dir "$OUT"
echo "$LIB"
