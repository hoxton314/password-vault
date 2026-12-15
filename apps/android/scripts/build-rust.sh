#!/usr/bin/env bash
# Builds the Rust side of the Android app. Called by the Gradle tasks in app/build.gradle.kts
# (`cargoNdk`, `uniffiBindings`); runnable by hand too.
#
#   scripts/build-rust.sh android-libs <jniLibs-dir>
#       libpvault_ffi.so for arm64-v8a + x86_64 (cargo-ndk, API 34, --release, **no dev-server
#       feature**: the app can only reach the profile's server at its pinned tailnet IPs).
#   scripts/build-rust.sh bindings <kotlin-out-dir> <host-lib-dir>
#       the Kotlin bindings (UniFFI library mode, crates/pvault-ffi/scripts/gen-kotlin.sh) from a
#       host build with the same features as the app, and that host libpvault_ffi.so for the JVM
#       unit tests (JNA loads it there).
#
# Needs: rustup toolchain from rust-toolchain.toml + the two Android targets, cargo-ndk, the NDK
# (ANDROID_NDK_HOME): source your toolchain env file first if they aren't set.
# CARGO_TARGET_DIR is honoured (default: <repo>/target).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../../.." && pwd)"
export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$REPO/target}"
export CARGO_INCREMENTAL="${CARGO_INCREMENTAL:-0}"
# Host builds are only for bindgen and the JVM unit tests: no debuginfo (most of a target dir's size).
export CARGO_PROFILE_DEV_DEBUG="${CARGO_PROFILE_DEV_DEBUG:-false}"

case "${1:-}" in
    android-libs)
        OUT="${2:?usage: build-rust.sh android-libs <jniLibs-dir>}"
        : "${ANDROID_NDK_HOME:?ANDROID_NDK_HOME is not set (the NDK, r28c)}"
        rm -rf "$OUT"
        mkdir -p "$OUT"
        cargo ndk --manifest-path "$REPO/Cargo.toml" -t arm64-v8a -t x86_64 --platform 34 -o "$OUT" \
            build --release --locked -p pvault-ffi --lib
        ls -l "$OUT"/*/libpvault_ffi.so
        ;;
    bindings)
        OUT="${2:?usage: build-rust.sh bindings <kotlin-out-dir> <host-lib-dir>}"
        HOSTLIB="${3:?usage: build-rust.sh bindings <kotlin-out-dir> <host-lib-dir>}"
        rm -rf "$OUT" "$HOSTLIB"
        mkdir -p "$OUT" "$HOSTLIB"
        LIB="$("$REPO/crates/pvault-ffi/scripts/gen-kotlin.sh" "$OUT" | tail -1)"
        cp "$LIB" "$HOSTLIB/"
        ;;
    *)
        echo "usage: build-rust.sh android-libs <dir> | bindings <kotlin-dir> <host-lib-dir>" >&2
        exit 2
        ;;
esac
