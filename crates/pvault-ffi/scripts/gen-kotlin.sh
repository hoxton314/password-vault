#!/usr/bin/env bash
# Generates the Kotlin bindings (library mode) from a host build of pvault-ffi.
#
#   crates/pvault-ffi/scripts/gen-kotlin.sh <out-dir> [--dev-server] [--release]
#
# Prints the path of the host library it generated from (JNA loads it in the JVM smoke test; the
# Android app ships per-ABI builds from `cargo ndk`, which export the same symbols). Bindings are
# generated, never committed. `--dev-server` adds `Endpoint.devUnixSocket` (dev builds only).
set -euo pipefail
OUT="${1:?usage: gen-kotlin.sh <out-dir> [--dev-server] [--release]}"
shift
FEATURES=()
PROFILE=debug
for a in "$@"; do
    case "$a" in
        --dev-server) FEATURES=(--features dev-server) ;;
        --release) PROFILE=release ;;
        *) echo "unknown option $a" >&2; exit 2 ;;
    esac
done
REPO="$(cd "$(dirname "$0")/../../.." && pwd)"
export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$REPO/target}"
PFLAG=()
[ "$PROFILE" = release ] && PFLAG=(--release)
cargo build --manifest-path "$REPO/Cargo.toml" --locked -q -p pvault-ffi --lib ${PFLAG[@]+"${PFLAG[@]}"} ${FEATURES[@]+"${FEATURES[@]}"}
case "$(uname -s)" in
    Darwin) LIB="$CARGO_TARGET_DIR/$PROFILE/libpvault_ffi.dylib" ;;
    *) LIB="$CARGO_TARGET_DIR/$PROFILE/libpvault_ffi.so" ;;
esac
cargo run --manifest-path "$REPO/Cargo.toml" --locked -q -p pvault-ffi --features bindgen \
    --bin uniffi-bindgen -- generate --library "$LIB" --language kotlin --no-format --out-dir "$OUT"
echo "$LIB"
