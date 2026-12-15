#!/usr/bin/env bash
# From a Linux dev host: the iOS end-to-end tests (Tests/DevServerTests.swift) in the simulator on a
# Mac (PVAULT_MAC_SSH / PVAULT_MAC_HOME, environment or local.env) against a throwaway local
# pvault-server on this host (never the live server). Like
# crates/pvault-ffi/scripts/mac-smoke.sh: copies the worktree to ~/pvault-dev/ios-src, starts the
# dev server here, forwards its unix socket to ~/pvault-dev/dev.sock on the Mac (ssh -R), builds
# the core with --dev-server (simulator only), runs the tests, then rebuilds the normal core so no
# dev-server build is left in apps/ios/Rust.
#
#   apps/ios/scripts/dev-e2e.sh
#
# Needs: CARGO_TARGET_DIR for the dev server build here; on the Mac ~/pvault-dev/env.sh (Rust,
# XcodeGen) and the iOS 18.3 simulator runtime.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../../.." && pwd)"
# shellcheck source=../../../scripts/lib/local-env.sh
. "$REPO/scripts/lib/local-env.sh"
MAC=$(local_setting PVAULT_MAC_SSH)
MAC_HOME=$(local_setting PVAULT_MAC_HOME)
[ -n "$MAC" ] && [ -n "$MAC_HOME" ] || { echo "set PVAULT_MAC_SSH and PVAULT_MAC_HOME (local.env)" >&2; exit 2; }
SIM="${PVAULT_SIM:-iPhone 16}"
rsync -a --delete --exclude .git --exclude target --exclude .build --exclude Generated \
    --exclude 'apps/ios/Rust' --exclude '*.xcodeproj' --exclude 'apps/ios/Config/Local.xcconfig' \
    --exclude 'bindings-tests/kotlin/build' --exclude 'bindings-tests/kotlin/.gradle' \
    --exclude 'bindings-tests/kotlin/.kotlin' --exclude node_modules \
    "$REPO/" "$MAC":pvault-dev/ios-src/
read -r PID SOCK PEER DIR < <("$REPO/crates/pvault-ffi/scripts/dev-server-start.sh" | tail -1)
trap 'kill -INT "$PID" 2>/dev/null || true; wait "$PID" 2>/dev/null || true; rm -rf "$DIR"; ssh "$MAC" "rm -f ~/pvault-dev/dev.sock"' EXIT
ssh "$MAC" 'rm -f ~/pvault-dev/dev.sock'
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
ENV='source ~/pvault-dev/env.sh; export CARGO_TARGET_DIR=$HOME/pvault-dev/target CARGO_BUILD_JOBS=4'"${PROFILE_ENV:+; export$PROFILE_ENV}"
XCB="xcodebuild -project PasswordVault.xcodeproj -scheme PasswordVault -destination 'platform=iOS Simulator,name=$SIM' -derivedDataPath \$HOME/pvault-dev/DerivedData CODE_SIGNING_ALLOWED=NO"
STATUS=0
ssh -o ExitOnForwardFailure=yes -R "$MAC_HOME/pvault-dev/dev.sock:$SOCK" "$MAC" \
    "$ENV; cd ~/pvault-dev/ios-src && nice -n 10 apps/ios/scripts/build-rust.sh --dev-server && cd apps/ios && xcodegen generate --quiet && \
     TEST_RUNNER_PVAULT_DEV_SOCKET=\$HOME/pvault-dev/dev.sock TEST_RUNNER_PVAULT_DEV_PEER=$PEER nice -n 10 $XCB \
     SWIFT_ACTIVE_COMPILATION_CONDITIONS='DEBUG PVAULT_DEV_SERVER' -only-testing:VaultKitTests/DevServerTests test" || STATUS=$?
# Never leave a dev-server core behind.
ssh "$MAC" "$ENV; cd ~/pvault-dev/ios-src && nice -n 10 apps/ios/scripts/build-rust.sh --sim-only >/dev/null"
exit "$STATUS"
