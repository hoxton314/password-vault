#!/bin/sh
# Builds web/bench/dist/: the release WASM core (crates/pvault-wasm) and the /bench page.
#
#   web/bench/build.sh
#
# Needs the repo's Rust toolchain (rust-toolchain.toml, with wasm32-unknown-unknown) and
# wasm-bindgen-cli at the exact version in Cargo.lock (installed with `cargo install --locked` if
# missing). Runs wasm-opt -O3 when it is on PATH (`cargo install --locked wasm-opt`), otherwise ships
# the unoptimised binary. No root, no network at run time, nothing loaded from a CDN.
#
# Serve it temporarily over the tailnet (as an unprivileged user; stop it with Ctrl-C when done):
#
#   python3 -m http.server 8765 --bind <this host's tailnet IP> --directory web/bench/dist
#
# then open http://<that IP>:8765/ in the browsers to measure (e.g. Safari on a Mac and a phone, on
# the tailnet). Python 3.13 serves .wasm as application/wasm. Every tailnet peer the ACL lets through
# to this host can open the page while it runs; it holds no secrets.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)

# rustup may be installed into ~/.cargo/bin without touching PATH (--no-modify-path).
case ":$PATH:" in *":$HOME/.cargo/bin:"*) ;; *) PATH="$HOME/.cargo/bin:$PATH"; export PATH ;; esac
command -v cargo >/dev/null 2>&1 || { echo "cargo not found; install rustup first" >&2; exit 1; }

# Build output under PVAULT_TARGET_ROOT (local.env) when set, else <repo>/target.
REPO=$root
# shellcheck source=../../scripts/lib/local-env.sh
. "$REPO/scripts/lib/local-env.sh"
if [ -z "${CARGO_TARGET_DIR:-}" ] && [ -n "$(default_target_dir bench)" ]; then
    CARGO_TARGET_DIR=$(default_target_dir bench)
    export CARGO_TARGET_DIR
fi
target_dir=${CARGO_TARGET_DIR:-$root/target}

version=$(awk '$0 == "name = \"wasm-bindgen\"" { getline; gsub(/version = |"/, ""); print; exit }' "$root/Cargo.lock")
[ -n "$version" ] || { echo "wasm-bindgen not found in Cargo.lock" >&2; exit 1; }
if ! wasm-bindgen --version 2>/dev/null | grep -qx "wasm-bindgen $version"; then
    cargo install --locked wasm-bindgen-cli --version "=$version"
fi

# The bench needs only the Phase 1 surface (Argon2id, matcher, strength): without the extension's
# `client` feature, whose JS futures emit `table.fill`, which the pinned wasm-opt 0.116.1 (binaryen
# 116) can't parse.
cargo build --manifest-path "$root/Cargo.toml" -p pvault-wasm \
    --no-default-features --features matcher,strength \
    --target wasm32-unknown-unknown --release --locked

dist="$here/dist"
rm -rf "$dist"
mkdir -p "$dist/pkg"
wasm-bindgen --target web --no-typescript --out-dir "$dist/pkg" \
    "$target_dir/wasm32-unknown-unknown/release/pvault_wasm.wasm"

wasm="$dist/pkg/pvault_wasm_bg.wasm"
if command -v wasm-opt >/dev/null 2>&1; then
    # -O3, not -Oz: Argon2id speed is the point of the page.
    wasm-opt -O3 "$wasm" -o "$wasm.opt"
    mv "$wasm.opt" "$wasm"
    opt="wasm-opt -O3 ($(wasm-opt --version))"
else
    echo "wasm-opt not found: shipping the unoptimised binary" >&2
    opt="none"
fi

cp "$here/src/index.html" "$here/src/bench.js" "$here/src/bench-core.js" "$dist/"
# For node-bench.mjs: Node reads .js as CommonJS unless told otherwise. Browsers ignore it.
printf '{"type": "module"}\n' > "$dist/package.json"
commit=$(git -C "$root" rev-parse --short HEAD 2>/dev/null || echo unknown)
if [ -n "$(git -C "$root" status --porcelain 2>/dev/null)" ]; then commit="$commit+dirty"; fi
printf '{"commit": "%s", "built": "%s", "wasm_bytes": %s, "wasm_opt": "%s"}\n' \
    "$commit" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(wc -c < "$wasm" | tr -d ' ')" "$opt" > "$dist/build.json"

echo "Built $dist ($(wc -c < "$wasm" | tr -d ' ') bytes of WASM, wasm-opt: $opt)."
echo "Serve: python3 -m http.server 8765 --bind \"\$(tailscale ip -4)\" --directory $dist"
