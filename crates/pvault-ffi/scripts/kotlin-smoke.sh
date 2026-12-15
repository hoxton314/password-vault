#!/usr/bin/env bash
# The Kotlin bindings smoke test on the JVM (Linux dev host): generates the bindings from a host build
# (with `dev-server`), starts a throwaway dev server, and runs the Gradle project in
# bindings-tests/kotlin (JNA loads the host libpvault_ffi.so).
#
#   crates/pvault-ffi/scripts/kotlin-smoke.sh
#
# Needs a JDK 21 (JAVA_HOME) and network for the first Gradle run (wrapper distribution pinned by
# SHA-256, plugins and jars from the plugin portal / Maven Central into GRADLE_USER_HOME). Source
# your JDK/Gradle env file first if they aren't on PATH.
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
PROJ="$HERE/../bindings-tests/kotlin"
GEN="$PROJ/build/generated/uniffi"
rm -rf "$GEN"
LIB="$("$HERE/gen-kotlin.sh" "$GEN" --dev-server | tail -1)"
read -r PID SOCK PEER DIR < <("$HERE/dev-server-start.sh" | tail -1)
trap 'kill -INT "$PID" 2>/dev/null || true; wait "$PID" 2>/dev/null || true; rm -rf "$DIR"' EXIT
cd "$PROJ"
PVAULT_DEV_SOCKET="$SOCK" PVAULT_DEV_PEER="$PEER" ./gradlew --no-daemon --max-workers=4 -q \
    -PpvaultBindingsDir="$GEN" -PpvaultLibDir="$(dirname "$LIB")" test "$@"
echo "kotlin smoke test: passed"
