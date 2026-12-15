#!/bin/sh
# Builds the extension into extension/dist/<config>/ (BRIEF-P4 "Build configurations").
#
#   extension/build.sh [--no-wasm] [--allow-placeholder] dev|prod
#
# The server comes from the deployment profile (deploy/profile.env or PVAULT_PROFILE, see
# docs/SELF-HOSTING.md). prod refuses the placeholder profile unless --allow-placeholder (CI tests).
#
# 1. WASM (skipped with --no-wasm): `cargo build -p pvault-wasm --release` for wasm32-unknown-unknown,
#    then `wasm-bindgen --target web` into dist/<config>/wasm/ (wasm-bindgen-cli at the exact version
#    in Cargo.lock, installed with `cargo install --locked` if missing).
#    Reproducible across machines and users (TM-R43, reviews P4A-8 / P4B-7): the WASM build alone gets
#    RUSTFLAGS with --remap-path-prefix for $CARGO_HOME (registry + git checkouts → /cargo), the rustup
#    toolchain (→ /rustc), the repo (→ /src) and the target dir (→ /target), so no absolute path of
#    this machine ends up in the binary (panic locations). Any RUSTFLAGS from the caller are replaced,
#    not appended, for the same reason. wasm-opt is never run: whether it is installed must not change
#    the output, and binaryen 116 (wasm.yml's pin) can't parse the module anyway. Cost: the module is
#    shipped without binaryen's pass (about 5.2 MB; rustc's own opt-level still applies).
#    PVAULT_WASM_PREBUILT=<dir> copies pvault_wasm.js + pvault_wasm_bg.wasm from <dir> instead of
#    building (e2e and CI jobs that already have the WASM; no cargo needed).
# 2. TypeScript: `node build.mjs <config>` (esbuild bundles, static files, manifest). prod first checks
#    that the WASM was compiled with the same server pin as the bundle (api.md §21.3).
#
# dev reads PVAULT_API_BASE (default http://127.0.0.1:18443, loopback only). Needs `npm ci` first.
# No root, no network beyond what cargo/npm need.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/.." && pwd)

wasm=1
config=
placeholder=
for a in "$@"; do
    case "$a" in
        --no-wasm) wasm=0 ;;
        --allow-placeholder) placeholder=--allow-placeholder ;;
        dev|prod) config=$a ;;
        *) echo "usage: $0 [--no-wasm] [--allow-placeholder] dev|prod" >&2; exit 2 ;;
    esac
done
[ -n "$config" ] || { echo "usage: $0 [--no-wasm] [--allow-placeholder] dev|prod" >&2; exit 2; }

# The deployment profile first, before the slow WASM step: a prod build never falls back silently.
rc=0
PVAULT_ROOT="$root" node --input-type=module -e '
const { loadProfile } = await import(process.env.PVAULT_ROOT + "/scripts/lib/profile.mjs");
process.exit(loadProfile().placeholder ? 3 : 0);' || rc=$?
case "$rc" in
    0) ;;
    3) if [ "$config" = prod ] && [ -z "$placeholder" ]; then
           echo "extension/build.sh prod: no deployment profile (deploy/profile.env or PVAULT_PROFILE, see docs/SELF-HOSTING.md); refusing. Pass --allow-placeholder for a test build." >&2
           exit 1
       fi ;;
    *) echo "extension/build.sh: the deployment profile is invalid (see above)" >&2; exit 1 ;;
esac

dist="$here/dist/$config"
mkdir -p "$dist"

if [ "$wasm" = 1 ] && [ -n "${PVAULT_WASM_PREBUILT:-}" ]; then
    for f in pvault_wasm.js pvault_wasm_bg.wasm; do
        [ -f "$PVAULT_WASM_PREBUILT/$f" ] || { echo "PVAULT_WASM_PREBUILT: $PVAULT_WASM_PREBUILT/$f missing" >&2; exit 1; }
    done
    if [ "$(cd "$PVAULT_WASM_PREBUILT" && pwd)" != "$(cd "$dist" && pwd)/wasm" ]; then
        rm -rf "$dist/wasm"
        mkdir -p "$dist/wasm"
        cp "$PVAULT_WASM_PREBUILT/pvault_wasm.js" "$PVAULT_WASM_PREBUILT/pvault_wasm_bg.wasm" "$dist/wasm/"
    fi
    echo "PVAULT_WASM_PREBUILT: copied the WASM from $PVAULT_WASM_PREBUILT" >&2
elif [ "$wasm" = 1 ]; then
    case ":$PATH:" in *":$HOME/.cargo/bin:"*) ;; *) PATH="$HOME/.cargo/bin:$PATH"; export PATH ;; esac
    command -v cargo >/dev/null 2>&1 || { echo "cargo not found; install rustup first" >&2; exit 1; }
    # Build output under PVAULT_TARGET_ROOT (local.env) when set, else <repo>/target.
    REPO=$root
    # shellcheck source=../scripts/lib/local-env.sh
    . "$REPO/scripts/lib/local-env.sh"
    if [ -z "${CARGO_TARGET_DIR:-}" ] && [ -n "$(default_target_dir extension)" ]; then
        CARGO_TARGET_DIR=$(default_target_dir extension)
        export CARGO_TARGET_DIR
    fi
    target_dir=${CARGO_TARGET_DIR:-$root/target}

    version=$(awk '$0 == "name = \"wasm-bindgen\"" { getline; gsub(/version = |"/, ""); print; exit }' "$root/Cargo.lock")
    [ -n "$version" ] || { echo "wasm-bindgen not found in Cargo.lock" >&2; exit 1; }
    if ! wasm-bindgen --version 2>/dev/null | grep -qx "wasm-bindgen $version"; then
        cargo install --locked wasm-bindgen-cli --version "=$version"
    fi

    cargo_home=${CARGO_HOME:-$HOME/.cargo}
    cargo_home=$(cd "$cargo_home" && pwd)
    sysroot=$(cd "$root" && rustc --print sysroot)
    mkdir -p "$target_dir"
    target_abs=$(cd "$target_dir" && pwd)
    # When several prefixes match, the last one wins: the target dir may sit inside the repo.
    RUSTFLAGS="--remap-path-prefix=$cargo_home=/cargo --remap-path-prefix=$sysroot=/rustc --remap-path-prefix=$root=/src --remap-path-prefix=$target_abs=/target" \
        cargo build --manifest-path "$root/Cargo.toml" -p pvault-wasm \
        --target wasm32-unknown-unknown --release --locked

    rm -rf "$dist/wasm"
    mkdir -p "$dist/wasm"
    wasm-bindgen --target web --no-typescript --out-dir "$dist/wasm" \
        "$target_dir/wasm32-unknown-unknown/release/pvault_wasm.wasm"

    # Measured, not assumed: any absolute local path left in the module makes it machine-specific.
    if grep -a -q -F -e "$cargo_home" -e "$root" "$dist/wasm/pvault_wasm_bg.wasm"; then
        echo "pvault_wasm_bg.wasm still contains a local path ($cargo_home or $root): not reproducible" >&2
        exit 1
    fi
else
    echo "--no-wasm: skipping the WASM step (dist/$config/wasm/ left as it is)" >&2
fi

node "$here/build.mjs" "$config" ${placeholder:+"$placeholder"}
