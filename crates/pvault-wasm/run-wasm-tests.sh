#!/bin/sh
# Runs pvault-wasm's tests compiled for wasm32-unknown-unknown (crypto.md §13): the unit tests of the
# bindings and tests/vectors.rs (the core's vector files under wasm32).
#
#   crates/pvault-wasm/run-wasm-tests.sh            # in Node (default)
#   crates/pvault-wasm/run-wasm-tests.sh --browser  # in a headless browser: needs geckodriver
#                                                   # (Firefox) or chromedriver (Chrome) on PATH, or
#                                                   # GECKODRIVER=/path / CHROMEDRIVER=/path
#
# Installs wasm-bindgen-cli (which provides wasm-bindgen-test-runner) with `cargo install --locked` if
# the installed one isn't the exact version in Cargo.lock; the runner refuses a mismatched version.
# No root needed.
set -eu

root=$(cd "$(dirname "$0")/../.." && pwd)

case "${1:-}" in
    "") ;;
    --browser) export WASM_BINDGEN_USE_BROWSER=1 ;;
    *) echo "usage: $0 [--browser]" >&2; exit 2 ;;
esac

version=$(awk '$0 == "name = \"wasm-bindgen\"" { getline; gsub(/version = |"/, ""); print; exit }' "$root/Cargo.lock")
[ -n "$version" ] || { echo "wasm-bindgen not found in Cargo.lock" >&2; exit 1; }
if ! wasm-bindgen-test-runner --version 2>/dev/null | grep -qx "wasm-bindgen-test-runner $version"; then
    cargo install --locked wasm-bindgen-cli --version "=$version"
fi

# Argon2id at 64 MiB in an unoptimised build takes a few seconds per vector; the default is 20 s
# per test.
export WASM_BINDGEN_TEST_TIMEOUT="${WASM_BINDGEN_TEST_TIMEOUT:-300}"
export CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner
cd "$root"
cargo test -p pvault-wasm --target wasm32-unknown-unknown --locked
# The web viewer's feature set (web/viewer/build-wasm.sh): src/web compiles for wasm32 only with
# `web`, so its wasm32 tests (the codes list and passkey list views) run in this build.
exec cargo test -p pvault-wasm --target wasm32-unknown-unknown --no-default-features --features web --locked --lib
