#!/bin/sh
# Builds the WASM core for the web viewer: `cargo build -p pvault-wasm --release --no-default-features
# --features web` for wasm32-unknown-unknown, then `wasm-bindgen --target web` into web/viewer/wasm/
# (or the directory given), which build.mjs bundles (`--wasm <dir>`, default that directory). The
# feature set leaves the extension's write-capable classes (`Enrolment`, `VaultSession`) out of the
# viewer's WASM (D38, defence in depth); crates/pvault-wasm/check-classes.sh checks the glue.
#
#   web/viewer/build-wasm.sh [<out dir>]
#
# Same scheme as extension/build.sh (TM-R43): wasm-bindgen-cli at the exact version in Cargo.lock
# (`cargo install --locked` if missing), RUSTFLAGS replaced by --remap-path-prefix for $CARGO_HOME
# (→ /cargo), the rustup toolchain (→ /rustc), the repo (→ /src) and the target dir (→ /target), so no
# absolute path of this machine ends up in the module; no wasm-opt (its presence must not change the
# output). Reproducible across machines and users given the same toolchain and Cargo.lock.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
out=${1:-$here/wasm}

case ":$PATH:" in *":$HOME/.cargo/bin:"*) ;; *) PATH="$HOME/.cargo/bin:$PATH"; export PATH ;; esac
command -v cargo >/dev/null 2>&1 || { echo "cargo not found; install rustup first" >&2; exit 1; }
# Build output under PVAULT_TARGET_ROOT (local.env) when set, else <repo>/target.
REPO=$root
# shellcheck source=../../scripts/lib/local-env.sh
. "$REPO/scripts/lib/local-env.sh"
if [ -z "${CARGO_TARGET_DIR:-}" ] && [ -n "$(default_target_dir viewer)" ]; then
    CARGO_TARGET_DIR=$(default_target_dir viewer)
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
    --no-default-features --features web \
    --target wasm32-unknown-unknown --release --locked

rm -rf "$out"
mkdir -p "$out"
wasm-bindgen --target web --no-typescript --out-dir "$out" \
    "$target_dir/wasm32-unknown-unknown/release/pvault_wasm.wasm"

# Look for every local path that was remapped, except one that is its own replacement (in the image
# build the repo *is* /src, so the remapped `/src/...` strings would match it): those can't leak.
leaks=
for pair in "$cargo_home=/cargo" "$sysroot=/rustc" "$root=/src" "$target_abs=/target"; do
    path=${pair%=*}
    [ "$path" = "${pair#*=}" ] && continue
    [ "$path" = / ] && continue
    if grep -a -q -F -e "$path" "$out/pvault_wasm_bg.wasm"; then
        leaks="$leaks $path"
        # Show where (no secrets in a build artefact; just the paths, for the log).
        LC_ALL=C grep -a -o "$path[[:print:]]\{0,100\}" "$out/pvault_wasm_bg.wasm" | sort -u | head -n 5 >&2 || true
    fi
done
# Anything else under $HOME: only a source path (a panic location ends in `.rs`) counts. A bare
# `$HOME/` substring is too broad when HOME is /root: the public suffix list compiled into the matcher
# quotes IANA URLs like `…/domains/root/db/aaa.html`.
if LC_ALL=C grep -a -q -E "$HOME/[[:print:]]*\.rs" "$out/pvault_wasm_bg.wasm"; then
    leaks="$leaks $HOME/…*.rs"
    LC_ALL=C grep -a -o -E "$HOME/[[:print:]]{0,100}\.rs" "$out/pvault_wasm_bg.wasm" | sort -u | head -n 5 >&2 || true
fi
if [ -n "$leaks" ]; then
    echo "pvault_wasm_bg.wasm still contains a local path:$leaks (not reproducible)" >&2
    exit 1
fi
sh "$root/crates/pvault-wasm/check-classes.sh" viewer "$out/pvault_wasm.js"
echo "built the WASM core → $out"
