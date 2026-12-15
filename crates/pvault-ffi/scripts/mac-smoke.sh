#!/usr/bin/env bash
# From a Linux dev host: runs the Swift smoke test on a Mac (ssh host PVAULT_MAC_SSH, home
# PVAULT_MAC_HOME, from the environment or local.env) against a dev server on this host.
# Copies this worktree to ~/pvault-dev/ffi-src (no .git, no target), starts a throwaway dev
# server here, forwards its unix socket to ~/pvault-dev/dev.sock on the Mac (ssh -R, socket to
# socket), and runs scripts/swift-smoke.sh there under `nice -n 10`, with the shared target dir
# ~/pvault-dev/target. Also builds pvault-ffi (release) for aarch64-apple-ios and
# aarch64-apple-ios-sim unless --no-ios.
#
#   crates/pvault-ffi/scripts/mac-smoke.sh [--no-ios]
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# The deployment profile's host (the dev server's RP ID, which the smoke test checks).
if [ -z "${PVAULT_SERVER_HOST:-}" ]; then
    PROFILE_FILE="${PVAULT_PROFILE:-$(cd "$HERE/../../.." && pwd)/deploy/profile.env}"
    if [ -r "$PROFILE_FILE" ]; then
        PVAULT_SERVER_HOST=$(sed -n -E 's/^[[:space:]]*PVAULT_SERVER_HOST=([A-Za-z0-9.-]+)[[:space:]]*$/\1/p' "$PROFILE_FILE" | tail -n 1)
    fi
fi
export PVAULT_SERVER_HOST="${PVAULT_SERVER_HOST:-vault.example.com}"
REPO="$(cd "$HERE/../../.." && pwd)"
# shellcheck source=../../../scripts/lib/local-env.sh
. "$REPO/scripts/lib/local-env.sh"
MAC=$(local_setting PVAULT_MAC_SSH)
MAC_HOME=$(local_setting PVAULT_MAC_HOME)
[ -n "$MAC" ] && [ -n "$MAC_HOME" ] || { echo "set PVAULT_MAC_SSH and PVAULT_MAC_HOME (local.env)" >&2; exit 2; }
IOS=1
[ "${1:-}" = "--no-ios" ] && IOS=0
rsync -a --delete --exclude .git --exclude target --exclude .build --exclude Generated \
    --exclude 'bindings-tests/kotlin/build' --exclude 'bindings-tests/kotlin/.gradle' \
    "$REPO/" "$MAC":pvault-dev/ffi-src/
read -r PID SOCK PEER DIR < <("$HERE/dev-server-start.sh" | tail -1)
trap 'kill -INT "$PID" 2>/dev/null || true; wait "$PID" 2>/dev/null || true; rm -rf "$DIR"' EXIT
ssh "$MAC" 'rm -f ~/pvault-dev/dev.sock'
# `rustup` honours RUSTUP_TOOLCHAIN over rust-toolchain.toml, so the Mac doesn't fetch the wasm
# target or the lint components the toolchain file lists.
# IPHONEOS_DEPLOYMENT_TARGET: rustc's default for aarch64-apple-ios is 10.0, which lacks
# `___chkstk_darwin` (the cdylib link fails), and cc builds aws-lc for the SDK's version (27.0)
# without it. The app's deployment target is iOS 17.0 (brief).
# The deployment profile, passed on to the Mac's builds (the profile file itself stays here).
PROFILE_FILE="${PVAULT_PROFILE:-$REPO/deploy/profile.env}"
PROFILE_ENV=""
for k in PVAULT_SERVER_HOST PVAULT_SERVER_IPV4 PVAULT_SERVER_IPV6 PVAULT_APP_ID; do
    v=$(eval "printf '%s' \"\${$k:-}\"")
    if [ -z "$v" ] && [ -r "$PROFILE_FILE" ]; then
        v=$(sed -n -E "s/^[[:space:]]*$k=([A-Za-z0-9_.:-]+)[[:space:]]*\$/\1/p" "$PROFILE_FILE" | tail -n 1)
    fi
    [ -z "$v" ] || PROFILE_ENV="$PROFILE_ENV $k=$v"
done
ENV='export PATH=$HOME/.cargo/bin:$PATH RUSTUP_TOOLCHAIN=1.100.0 CARGO_TARGET_DIR=$HOME/pvault-dev/target CARGO_BUILD_JOBS=4 CARGO_INCREMENTAL=0 IPHONEOS_DEPLOYMENT_TARGET=17.0'"${PROFILE_ENV:+; export$PROFILE_ENV}"
ssh -o ExitOnForwardFailure=yes -R "$MAC_HOME/pvault-dev/dev.sock:$SOCK" "$MAC" \
    "$ENV; cd ~/pvault-dev/ffi-src && PVAULT_DEV_SOCKET=\$HOME/pvault-dev/dev.sock PVAULT_DEV_PEER=$PEER PVAULT_SERVER_HOST=$PVAULT_SERVER_HOST SWIFT_SCRATCH=\$HOME/pvault-dev/swift-build nice -n 10 crates/pvault-ffi/scripts/swift-smoke.sh"
ssh "$MAC" 'rm -f ~/pvault-dev/dev.sock'
if [ "$IOS" = 1 ]; then
    for t in aarch64-apple-ios aarch64-apple-ios-sim; do
        ssh "$MAC" "$ENV; cd ~/pvault-dev/ffi-src && nice -n 10 cargo build --locked --release --target $t -p pvault-ffi --lib && ls -l \$CARGO_TARGET_DIR/$t/release/libpvault_ffi.a"
    done
fi
