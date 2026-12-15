#!/usr/bin/env bash
# Starts a throwaway local pvault-server (pvault-native's `dev-server` example, test-support fake
# gate, sign-up open with a token nobody reads) for the bindings smoke tests, in the background.
# Prints `<pid> <socket> <peer> <dir>`. Stop it with `kill -INT <pid>` and remove <dir>.
# NEVER for real data. Same server as scripts/dev-server.sh.
set -euo pipefail
REPO="$(cd "$(dirname "$0")/../../.." && pwd)"
export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$REPO/target}"
cargo build --manifest-path "$REPO/Cargo.toml" --locked -q -p pvault-native --example dev-server
DIR="$(mktemp -d /tmp/pvault-ffi-dev.XXXXXX)" # short path: unix socket names max 108 bytes
chmod 700 "$DIR"
"$CARGO_TARGET_DIR/debug/examples/dev-server" --dir "$DIR" --token-file "$DIR/setup-token" \
    >"$DIR/server.log" 2>&1 &
PID=$!
for _ in $(seq 1 100); do
    [ -S "$DIR/srv/server.sock" ] && break
    sleep 0.1
done
[ -S "$DIR/srv/server.sock" ] || { cat "$DIR/server.log" >&2; kill "$PID" 2>/dev/null; exit 1; }
echo "$PID $DIR/srv/server.sock 100.100.1.1 $DIR"
