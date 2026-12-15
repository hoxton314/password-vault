#!/bin/sh
# Installs the toolchain pinned in rust-toolchain.toml for a CI job (Debian-based container, x86_64).
# rustup-init itself is pinned by version and SHA-256, and is always downloaded and checked: an
# existing ~/.rustup or ~/.cargo is never trusted (threat-model.md TM-R30, DC-24: no Actions cache,
# so nothing may short-circuit this step). rustup then fetches the toolchain from static.rust-lang.org
# over HTTPS and checks each component against the SHA-256 in the channel manifest.
#
# CI only: it deletes ~/.rustup and ~/.cargo first. Don't run it on a workstation.
set -eu

RUSTUP_VERSION=1.29.3
RUSTUP_SHA256=b1c8cb14e30889e7e2999e6b69e62d9e9b9ffc0f4df8180564d306d9680e6c55

CARGO_BIN="${CARGO_HOME:-$HOME/.cargo}/bin"

if [ "${CI:-}" != true ] && [ -z "${GITHUB_ACTIONS:-}" ]; then
    echo "install-rust.sh is for CI jobs only (it deletes ~/.rustup and ~/.cargo)" >&2
    exit 2
fi

# A fresh job container has neither; if one does (a reused container), start clean rather than run
# binaries of unknown origin.
rm -rf "${RUSTUP_HOME:-$HOME/.rustup}" "${CARGO_HOME:-$HOME/.cargo}"

tmp="$(mktemp -d)"
curl --proto '=https' --tlsv1.2 -sSf -o "$tmp/rustup-init" \
    "https://static.rust-lang.org/rustup/archive/$RUSTUP_VERSION/x86_64-unknown-linux-gnu/rustup-init"
echo "$RUSTUP_SHA256  $tmp/rustup-init" | sha256sum -c -
chmod +x "$tmp/rustup-init"
"$tmp/rustup-init" -y --no-modify-path --profile minimal --default-toolchain none
rm -rf "$tmp"

export PATH="$CARGO_BIN:$PATH"
# Later steps of the job find cargo on PATH.
if [ -n "${GITHUB_PATH:-}" ]; then
    echo "$CARGO_BIN" >> "$GITHUB_PATH"
fi

# No argument: installs the channel, components and targets named in rust-toolchain.toml.
rustup toolchain install --no-self-update
rustc --version
cargo --version
