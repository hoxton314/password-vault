#!/bin/sh
# Phase 4 review B, P4B-7 (docs/spec/review/phase4-extension-b.md): the release WASM embeds absolute
# $CARGO_HOME paths (panic locations of registry crates), so two builds by different users or with a
# different CARGO_HOME differ byte for byte. Exits 0 (and prints the count) while the weakness is
# present, 1 when the binary carries no such path.
#
#   scripts/review/p4b7-wasm-paths.sh [path/to/pvault_wasm.wasm]
#
# Without an argument it builds pvault-wasm (release, wasm32) into $CARGO_TARGET_DIR first.
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
wasm=${1:-}
if [ -z "$wasm" ]; then
    cargo build --manifest-path "$root/Cargo.toml" -p pvault-wasm --target wasm32-unknown-unknown --release --locked >&2
    wasm=${CARGO_TARGET_DIR:-$root/target}/wasm32-unknown-unknown/release/pvault_wasm.wasm
fi
home=${CARGO_HOME:-$HOME/.cargo}
n=$(strings -n 8 "$wasm" | grep -c "^$home/registry/" || true)
echo "$n absolute paths under $home/registry/ in $wasm"
strings -n 8 "$wasm" | grep "^$home/registry/" | head -n 3
[ "$n" -gt 0 ]
