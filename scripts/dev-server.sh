#!/usr/bin/env bash
# Starts a throwaway local pvault-server for manual testing of the Linux client. Runs as an
# unprivileged user (no sudo), in a fresh private temp dir, with the test-support fake gate. NEVER for real data:
# the gate believes whatever X-Pvault-Peer the client sends.
#
#   scripts/dev-server.sh [--keep]
#
# - A fresh one-time setup token is written to <dir>/setup-token (mode 0600). It is never printed;
#   pass the file to the client (`pvault signup --setup-token-file …`), don't cat it into a log.
# - Prints the unix socket and the client config to use.
# - Ctrl-C stops it; the temp dir is deleted unless --keep.
#
# CARGO_TARGET_DIR defaults to $PVAULT_TARGET_ROOT/dev-server (local.env), else <repo>/target.
set -euo pipefail

KEEP=0
case "${1:-}" in
    --keep) KEEP=1 ;;
    "") ;;
    *) echo "usage: $0 [--keep]" >&2; exit 2 ;;
esac

if [ "$(id -u)" -eq 0 ]; then
    echo "run this as your normal user, not root" >&2
    exit 1
fi

REPO="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=lib/local-env.sh
. "$REPO/scripts/lib/local-env.sh"
export PATH="$HOME/.cargo/bin:$PATH"
CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$(default_target_dir dev-server)}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$REPO/target}"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-6}"

DIR="$(mktemp -d /tmp/pvault-dev.XXXXXX)"   # 0700
chmod 700 "$DIR"
if [ "$KEEP" -eq 0 ]; then
    trap 'rm -rf "$DIR"' EXIT
fi
echo "dev server dir: $DIR$([ "$KEEP" -eq 1 ] && echo ' (kept)')"

cargo build --manifest-path "$REPO/Cargo.toml" --locked -q -p pvault-native --example dev-server
"$CARGO_TARGET_DIR/debug/examples/dev-server" --dir "$DIR" --token-file "$DIR/setup-token"
