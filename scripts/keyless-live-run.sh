#!/usr/bin/env bash
# IP-9 live run (docs/PLAN.md §6 "IP-9 Review + live run"; report: internal development note): a keyless
# account end to end against the real `pvault-server` binary, driven by the real `pvault` CLI and
# `pvault-daemon`, plus the FIDO MDS fetch path. Everything is throwaway and unprivileged: a private
# temp dir, a server on unix sockets with gate `none`, synthetic devices (separate HOME and
# XDG_RUNTIME_DIR, one swtpm each), synthetic credentials. No sudo, no real host, no real data.
#
#   scripts/keyless-live-run.sh [--keep] [--skip-mds] [--fetch-swtpm] [--build-only]
#
#   --keep          keep the temp dir (logs, DB) instead of deleting it
#   --skip-mds      don't download the FIDO MDS BLOB (no internet)
#   --fetch-swtpm   no swtpm installed: `apt-get download` swtpm, swtpm-tools, libtpms, gnutls-bin
#                   (certtool), tpm2-abrmd and its TCTI into the target dir and use them from there
#                   (dpkg -x, no root)
#   --build-only    only render the policy and build
#
# Environment:
#   CARGO_TARGET_DIR   default $PVAULT_TARGET_ROOT/live-target (local.env), else <repo>/target/live.
#                      The build copy of the tree (live-src), the throwaway profile and a fetched
#                      swtpm live under it too; delete it when done.
#   CARGO_BUILD_JOBS   default 4.
#   PVAULT_SWTPM       the swtpm binary (default: from PATH, or --fetch-swtpm); swtpm_setup and
#                      swtpm_localca next to it, tpm2-abrmd in ../sbin or on PATH.
#   LIVE_WORKAROUNDS   1 (default) applies the workaround for finding F4 in the build copy; 0 shows F4.
#   LIVE_DAEMON_STACK  RUST_MIN_STACK for the daemons (default 16 MiB, finding F1); 0 = tokio's default.
#
# What it builds (debug, so the clients accept the `unix:` dev endpoint, crates/pvault-native/src/
# config.rs): pvault-server, pvault-admin, pvault-cli, pvault-daemon (`tpm`), from a copy of this
# tree with a **Balanced** client profile plus keyless (install-policy §2, §3.1: Balanced keeps
# `PVAULT_POLICY_ALLOW_KEYLESS=no`, so the run sets `yes`; host `vault.example.com`). The policy is
# rendered by the installer's own deploy/lib/policy.sh and checked by `pvault-admin policy check`.
#
# Two test seams, only in the build copy (never in the tree, never installed):
#   1. crates/pvault-daemon/src/backend/tpm.rs: `TpmTarget::default()` (/dev/tpmrm0) becomes the
#      TCTI in $PVAULT_LIVE_RUN_TCTI when set, so each synthetic device gets its own swtpm (the
#      build user is not in group `tss`, and no root is used).
#   2. scripts/keyless-live-run/overlay_stub.rs as a pvault-native example, copied as
#      `pvault-picker` next to each device's daemon: the daemon's prompt overlay (a GUI window) is
#      replaced by a stub that types the device's synthetic PIN / master password and logs what the
#      prompt showed (overlay.log; never a secret).
# Workarounds for product findings (build copy only, LIVE_WORKAROUNDS=0 turns them off), listed in
# the summary: F4 (TPM2B framing of the TPM credential, see below).
#
# TPMs: alpha–delta get an EK certificate from a throwaway local CA (swtpm_setup), epsilon none;
# the server accepts all five EKs through `tpm-ek-allow.conf` (crypto §26.11 GAP-ATT-3 (a)), since
# none chains to a TrustedTpm.cab root. Each swtpm sits behind its own tpm2-abrmd (the resource
# manager a real TPM gets from the kernel) on the device's private session bus ($XDG_RUNTIME_DIR/bus).
#
# Secrets: the setup token, master password, PINs, recovery kit and approval codes are synthetic,
# live only in 0600 files in the temp dir, and are never printed; terminal transcripts in the logs
# are redacted (scripts/keyless-live-run/drive.py).
#
# Exit status: 0 when every check passed, 1 when one failed (see the summary), 2 on a setup error.
set -euo pipefail

KEEP=0 SKIP_MDS=0 FETCH_SWTPM=0 BUILD_ONLY=0
for a in "$@"; do
    case $a in
        --keep) KEEP=1 ;;
        --skip-mds) SKIP_MDS=1 ;;
        --fetch-swtpm) FETCH_SWTPM=1 ;;
        --build-only) BUILD_ONLY=1 ;;
        *) echo "usage: $0 [--keep] [--skip-mds] [--fetch-swtpm] [--build-only]" >&2; exit 2 ;;
    esac
done

if [ "$(id -u)" -eq 0 ]; then
    echo "run this as your normal user, not root" >&2
    exit 2
fi

REPO="$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)"
HERE="$REPO/scripts/keyless-live-run"
# shellcheck source=lib/local-env.sh
. "$REPO/scripts/lib/local-env.sh"
export PATH="$HOME/.cargo/bin:$PATH"
CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$(default_target_dir live-target)}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$REPO/target/live}"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"

# Never the real deployment: drop every profile / policy / host setting this shell may carry
# (e.g. from a sourced machine-local env file), so the build sees only the throwaway profile below.
unset PVAULT_PROFILE PVAULT_HOST_ENV PVAULT_SERVER_HOST PVAULT_SERVER_IPV4 PVAULT_SERVER_IPV6 \
      PVAULT_ROUTE_CHECK PVAULT_OWNER_LOGIN PVAULT_CONFIG PVAULT_SETUP_TOKEN_SHA256
for v in $(env | sed -n 's/^\(PVAULT_POLICY_[A-Z0-9_]*\)=.*/\1/p'); do unset "$v"; done

command -v python3 >/dev/null || { echo "python3 is needed (the terminal driver)" >&2; exit 2; }
mkdir -p "$CARGO_TARGET_DIR"

WORK="$(mktemp -d /tmp/pvault-live.XXXXXX)"   # 0700
chmod 700 "$WORK"
PIDS=()
cleanup() {
    local p
    for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
    sleep 0.5
    for p in "${PIDS[@]}"; do kill -9 "$p" 2>/dev/null || true; done
    if [ "$KEEP" -eq 1 ]; then
        echo "kept: $WORK"
    else
        rm -rf "$WORK"
    fi
}
trap cleanup EXIT
umask 077
LOG="$WORK/run.log"
: > "$LOG"
say() { printf '\n== %s\n' "$*" | tee -a "$LOG"; }
note() { printf '   %s\n' "$*" | tee -a "$LOG"; }
die() { echo "!! $*" | tee -a "$LOG" >&2; exit 2; }

# ---------------------------------------------------------------------------------------------
# Results
NPASS=0 NFAIL=0
RESULTS=()
pass() { NPASS=$((NPASS + 1)); RESULTS+=("PASS  $1"); printf '   PASS  %s\n' "$1" | tee -a "$LOG"; }
fail() { NFAIL=$((NFAIL + 1)); RESULTS+=("FAIL  $1${2:+: $2}"); printf '   FAIL  %s%s\n' "$1" "${2:+: $2}" | tee -a "$LOG"; }
check() { local name=$1; shift; if "$@"; then pass "$name"; else fail "$name"; fi; }

# ---------------------------------------------------------------------------------------------
say "policy (Balanced + keyless, rendered by deploy/lib/policy.sh)"
POLICY_IN="$WORK/policy-input.toml"
cat > "$POLICY_IN" <<'EOF'
# Throwaway live-run policy: Balanced (install-policy §2) with keyless allowed (§3.1 option 1 = 0,
# client anchor 1a = yes), the shortest keyless delays (§3.3: 15b = 0 is a ⚠⚠ loosening; the run
# uses a 2 min default so a delayed action applies while it waits), gate none with a closed source
# list (api §21; D86: keyless needs one), FIDO metadata terms accepted (api §20.2).
preset = "balanced"
[server.accounts]
min_security_keys = 0
[server.webauthn]
mds_terms_accepted = true
without_mds = "refuse"
# The server's own background refresh is pointed at a closed port, so the "no BLOB yet" step is
# deterministic; `pvault-admin mds fetch --url` downloads from the real FIDO URL.
mds_url = "https://127.0.0.1:9/"
[server.keyless]
delay_default = "2m"
delay_min = "0s"
[server.recovery]
cooldown = "1h"
[server.gate]
mode = "none"
sources = ["100.100.1.0/24"]
[client]
PVAULT_POLICY_ALLOW_KEYLESS = "yes"
EOF
PROFILE="$CARGO_TARGET_DIR/live-profile.env"
render_policy() {   # $1 = out dir; POL_ADMIN may name a pvault-admin for the anchor
    bash -c '
        set -euo pipefail
        . "$1/deploy/lib/policy.sh"
        pol_load_input "$2" || { echo "policy: $POL_ERR" >&2; exit 1; }
        pol_cross || { echo "policy: $POL_ERR" >&2; exit 1; }
        pol_render_toml > "$3/policy.toml"
        {
            echo "# Throwaway profile of scripts/keyless-live-run.sh (placeholder host, no pinned address)."
            echo "PVAULT_SERVER_HOST=vault.example.com"
            echo "PVAULT_SERVER_IPV4="
            echo "PVAULT_SERVER_IPV6="
            echo "PVAULT_ROUTE_CHECK=none"
            pol_profile_block
        } > "$3/profile.env"
    ' _ "$REPO" "$POLICY_IN" "$1"
}
render_policy "$WORK" || die "policy rendering failed"
if ! cmp -s "$WORK/profile.env" "$PROFILE"; then cp "$WORK/profile.env" "$PROFILE"; fi
export PVAULT_PROFILE="$PROFILE"
grep -E '^PVAULT_POLICY_(ALLOW_KEYLESS|APPROVAL)=' "$PROFILE" | sed 's/^/   profile: /' | tee -a "$LOG"

# ---------------------------------------------------------------------------------------------
say "build copy and build ($CARGO_TARGET_DIR)"
SRC="$CARGO_TARGET_DIR/live-src"
mkdir -p "$SRC"
rsync -a --delete --exclude /.git --exclude /target --exclude /local.env --exclude /deploy/profile.env \
    --exclude /deploy/host.env --exclude /CLAUDE.local.md "$REPO/" "$SRC/"
TPM_RS="$SRC/crates/pvault-daemon/src/backend/tpm.rs"
SEAM_OLD='    parts_for(TpmTarget::default(), store, keys)'
SEAM_NEW='    parts_for(std::env::var("PVAULT_LIVE_RUN_TCTI").map(TpmTarget::Tcti).unwrap_or_default(), store, keys)'
[ "$(grep -cxF "$SEAM_OLD" "$TPM_RS")" = 1 ] || die "test seam: $TPM_RS no longer has the line to patch"
python3 - "$TPM_RS" "$SEAM_OLD" "$SEAM_NEW" <<'EOF'
import sys
p, old, new = sys.argv[1:]
s = open(p).read()
open(p, "w").write(s.replace(old + "\n", new + "\n", 1))
EOF
cp "$HERE/overlay_stub.rs" "$SRC/crates/pvault-native/examples/live-overlay-stub.rs"
# Workaround for finding F4 (internal development note), build copy only, LIVE_WORKAROUNDS=0 turns it
# off: the server sends `credential_blob` / `encrypted_secret` as TPM2B (size first), and the client
# hands them to tss-esapi's IdObject / EncryptedSecret, which add their own size, so every
# TPM2_ActivateCredential fails with TPM_RC_SIZE (0x2d5). The workaround drops the 2-byte size.
WORKAROUNDS=()
if [ "${LIVE_WORKAROUNDS:-1}" != 0 ]; then
    ATTEST_RS="$SRC/crates/pvault-native/src/tpm/attest.rs"
    for f in credential_blob encrypted_secret; do
        old="try_from($f.to_vec())"
        [ "$(grep -cF "$old" "$ATTEST_RS")" = 1 ] || die "F4 workaround: $ATTEST_RS changed (fixed?)"
        sed -i "s/try_from($f\.to_vec())/try_from($f.get(2..).unwrap_or_default().to_vec())/" "$ATTEST_RS"
    done
    WORKAROUNDS+=("F4: TPM2B size prefix of credential_blob/encrypted_secret dropped in the client (build copy)")
fi
(
    cd "$SRC"
    cargo build -q --locked -p pvault-server -p pvault-admin -p pvault-cli -p pvault-daemon \
        --features pvault-daemon/tpm --bins
    cargo build -q --locked -p pvault-native --features tpm --example live-overlay-stub
) 2>&1 | tee -a "$LOG" | grep -v '^warning: pvault: ' || true
BIN="$CARGO_TARGET_DIR/debug"
for b in pvault-server pvault-admin pvault pvault-daemon examples/live-overlay-stub; do
    [ -x "$BIN/$b" ] || die "build: $BIN/$b missing"
done
ADMIN="$BIN/pvault-admin"
POL_ADMIN="$ADMIN" render_policy "$WORK"   # again, with the anchor from pvault-core itself
export -n POL_ADMIN 2>/dev/null || true
cmp -s "$WORK/profile.env" "$PROFILE" || die "the profile changed after the build"
check "policy.toml passes pvault-admin policy check" "$ADMIN" policy check "$WORK/policy.toml"
[ "$BUILD_ONLY" -eq 0 ] || { echo "build done"; exit 0; }

# ---------------------------------------------------------------------------------------------
say "swtpm"
SWTPM="${PVAULT_SWTPM:-$(command -v swtpm || true)}"
SWTPM_LD=""
if [ -z "$SWTPM" ] && [ "$FETCH_SWTPM" -eq 1 ]; then
    SW="$CARGO_TARGET_DIR/swtpm"
    if [ ! -x "$SW/root/usr/bin/swtpm_setup" ] || [ ! -x "$SW/root/usr/sbin/tpm2-abrmd" ]; then
        mkdir -p "$SW/debs" "$SW/root"
        (cd "$SW/debs" && apt-get download swtpm swtpm-libs libtpms0 swtpm-tools gnutls-bin \
            tpm2-abrmd libtss2-tcti-tabrmd0 >> "$LOG" 2>&1) \
            || die "apt-get download swtpm failed"
        for d in "$SW"/debs/*.deb; do dpkg -x "$d" "$SW/root"; done
    fi
    SWTPM="$SW/root/usr/bin/swtpm"
    SWTPM_LD="$SW/root/usr/lib/x86_64-linux-gnu:$SW/root/usr/lib/x86_64-linux-gnu/swtpm"
fi
[ -n "$SWTPM" ] && [ -x "$SWTPM" ] || die "no swtpm (install it, set PVAULT_SWTPM, or pass --fetch-swtpm)"
# swtpm_setup (swtpm-tools, with certtool from gnutls-bin) next to swtpm: it writes an EK certificate
# from a throwaway local CA into the TPM's NV, as a TPM vendor would.
SWTPM_BIN=$(dirname "$SWTPM")
[ -x "$SWTPM_BIN/swtpm_setup" ] && [ -x "$SWTPM_BIN/swtpm_localca" ] \
    || die "no swtpm_setup/swtpm_localca next to $SWTPM (swtpm-tools; or pass --fetch-swtpm)"
# tpm2-abrmd: the resource manager a real TPM gets from the kernel (/dev/tpmrm0). Without one the
# daemon runs out of the TPM's 3 transient object slots (TPM_RC_OBJECT_MEMORY), which says nothing
# about the product. One per device, on that device's own private D-Bus.
ABRMD="$SWTPM_BIN/../sbin/tpm2-abrmd"
[ -x "$ABRMD" ] || ABRMD=$(command -v tpm2-abrmd || echo /usr/sbin/tpm2-abrmd)
[ -x "$ABRMD" ] || die "no tpm2-abrmd (install tpm2-abrmd, or pass --fetch-swtpm)"
free_port_pair() {
    python3 - <<'EOF'
import socket
while True:
    a = socket.socket(); a.bind(("127.0.0.1", 0)); p = a.getsockname()[1]
    b = socket.socket()
    try:
        b.bind(("127.0.0.1", p + 1))
    except OSError:
        a.close(); b.close(); continue
    a.close(); b.close(); print(p); break
EOF
}

# epsilon's TPM gets no EK certificate (only its EK allowlisted): the D84 (a) probe, step 9.
DEVICES="alpha beta gamma delta epsilon"
mkdir -p "$WORK/swtpm-ca"
cat > "$WORK/swtpm-ca/localca.conf" <<EOF
statedir = $WORK/swtpm-ca
signingkey = $WORK/swtpm-ca/signkey.pem
issuercert = $WORK/swtpm-ca/issuercert.pem
certserial = $WORK/swtpm-ca/certserial
EOF
: > "$WORK/swtpm-ca/localca.options"
cat > "$WORK/swtpm-ca/setup.conf" <<EOF
create_certs_tool = $SWTPM_BIN/swtpm_localca
create_certs_tool_config = $WORK/swtpm-ca/localca.conf
create_certs_tool_options = $WORK/swtpm-ca/localca.options
EOF
declare -A TCTI PEER
n=10
for dev in $DEVICES; do
    D="$WORK/dev/$dev"
    mkdir -p "$D/tpm" "$D/home/.config/pvault" "$D/run" "$D/bin"
    chmod 700 "$D/run"
    if [ "$dev" != epsilon ]; then
        PATH="$SWTPM_BIN:$PATH" LD_LIBRARY_PATH="$SWTPM_LD" "$SWTPM_BIN/swtpm_setup" --tpm2 \
            --tpmstate "$D/tpm" --create-ek-cert --config "$WORK/swtpm-ca/setup.conf" \
            --tpm "$SWTPM socket" --overwrite > "$D/swtpm-setup.log" 2>&1 \
            || { tail -n 5 "$D/swtpm-setup.log" >&2; die "swtpm_setup for $dev"; }
    fi
    port=$(free_port_pair)
    LD_LIBRARY_PATH="$SWTPM_LD" "$SWTPM" socket --tpm2 --tpmstate "dir=$D/tpm" \
        --server "type=tcp,port=$port,bindaddr=127.0.0.1" \
        --ctrl "type=tcp,port=$((port + 1)),bindaddr=127.0.0.1" \
        --flags not-need-init,startup-clear > "$D/swtpm.log" 2>&1 &
    PIDS+=($!)
    TCTI[$dev]="swtpm:host=127.0.0.1,port=$port"
    n=$((n + 1))
    PEER[$dev]="100.100.1.$n"
done
sleep 1
: > "$WORK/tpm-ek-allow.conf"
for dev in $DEVICES; do
    h=$("$BIN/examples/live-overlay-stub" --ek-hash "${TCTI[$dev]}") || die "EK of $dev's swtpm"
    echo "$h live-run-$dev" >> "$WORK/tpm-ek-allow.conf"
done
for dev in $DEVICES; do
    D="$WORK/dev/$dev"
    dbus-daemon --session --address="unix:path=$D/run/bus" --nofork --nopidfile > "$D/dbus.log" 2>&1 &
    PIDS+=($!)
    for _ in $(seq 1 50); do [ -S "$D/run/bus" ] && break; sleep 0.1; done
    DBUS_SESSION_BUS_ADDRESS="unix:path=$D/run/bus" LD_LIBRARY_PATH="$SWTPM_LD" "$ABRMD" --session \
        --dbus-name="com.intel.tss2.Tabrmd.live$dev" --tcti="${TCTI[$dev]}" > "$D/abrmd.log" 2>&1 &
    PIDS+=($!)
    TCTI[$dev]="tabrmd:bus_name=com.intel.tss2.Tabrmd.live$dev,bus_type=session"
done
sleep 2
note "5 swtpm instances (EK certificates from a local CA, none on epsilon), EKs listed in tpm-ek-allow.conf"
note "each behind its own tpm2-abrmd on the device's private session bus (\$XDG_RUNTIME_DIR/bus)"

# ---------------------------------------------------------------------------------------------
say "server (real pvault-server binary, gate none, unix sockets)"
S="$WORK/server"
mkdir -p "$S/srv" "$S/hl" "$S/data" "$S/static"
chmod 2750 "$S/srv"; chmod 700 "$S/hl" "$S/data"
: > "$S/clients.conf"
"$ADMIN" token new > "$WORK/setup-token"
TOKEN_HASH=$("$ADMIN" token hash "$WORK/setup-token")
{
    cat <<EOF
[paths]
db = "$S/data/pvault.db"
blobs = "$S/data/blobs"
clients_conf = "$S/clients.conf"
tpm_ek_allow = "$WORK/tpm-ek-allow.conf"

[listen]
server_socket = "$S/srv/server.sock"
health_socket = "$S/hl/health.sock"
caddy_gid = $(id -g)

[server]
rp_id = "vault.example.com"
min_free_bytes = 1
log_filter = "info,pvault_server=debug"

[webauthn]
web_origin = "https://vault.example.com"

[outbound]
# No breach checks and no Pushover delivery from a throwaway server: alerts stay in push_outbox.
hibp_range_base = "http://127.0.0.1:9/range/"
static_dir = "$S/static"
EOF
    bash -c '. "$1/deploy/lib/policy.sh"; pol_server_section "$2" "policy.toml"' _ "$REPO" "$WORK/policy.toml"
} > "$S/server.toml"
SERVER_PID=
start_server() {   # (re)starts the server on the same DB
    PVAULT_SETUP_TOKEN_SHA256="$TOKEN_HASH" "$BIN/pvault-server" --config "$S/server.toml" \
        >> "$S/server.log" 2>&1 &
    SERVER_PID=$!
    PIDS+=("$SERVER_PID")
    for _ in $(seq 1 100); do [ -S "$S/srv/server.sock" ] && return 0; sleep 0.2; done
    tail -n 20 "$S/server.log" >&2
    die "the server didn't start"
}
stop_server() {
    kill "$SERVER_PID" 2>/dev/null; wait "$SERVER_PID" 2>/dev/null
    for _ in $(seq 1 50); do [ -S "$S/srv/server.sock" ] || return 0; sleep 0.2; done
    rm -f "$S/srv/server.sock"
}
start_server
pass "pvault-server starts with the Balanced+keyless policy (gate none, closed sources)"

# Server-side state, read only (synthetic DB): `sql QUERY` prints rows tab-separated.
sql() {
    python3 - "$S/data/pvault.db" "$1" <<'EOF'
import sqlite3, sys
c = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True, timeout=5)
for row in c.execute(sys.argv[2]):
    print("\t".join("" if v is None else (v.hex() if isinstance(v, bytes) else str(v)) for v in row))
EOF
}

# ---------------------------------------------------------------------------------------------
# From here on every step is a check that records PASS or FAIL and the run goes on.
set +e
# ---------------------------------------------------------------------------------------------
say "devices"
USERNAME="live-run-user"
# A synthetic master password: seven random words from the generator's EFF list (the passphrase
# the client's strength rule expects, D33).
python3 -c '
import secrets, sys
words = [l.split()[-1] for l in open(sys.argv[1]) if l.strip()]
print(" ".join(secrets.choice(words) for _ in range(7)), end="")' \
    "$REPO/crates/pvault-core/src/generator/wordlists/eff_large_wordlist.txt" > "$WORK/mp"
cp "$WORK/mp" "$WORK/wrong-mp"; printf 'x' >> "$WORK/wrong-mp"
for dev in $DEVICES; do
    D="$WORK/dev/$dev"
    printf '%s' "$(( (RANDOM % 900000) + 100000 ))" > "$D/pin"
    cat > "$D/home/.config/pvault/config.toml" <<EOF
server = "unix:$S/srv/server.sock"
[dev]
peer = "${PEER[$dev]}"
EOF
    cp "$BIN/pvault-daemon" "$D/bin/pvault-daemon"
    cp "$BIN/examples/live-overlay-stub" "$D/bin/pvault-picker"
    cp "$D/pin" "$D/bin/pin"; cp "$WORK/mp" "$D/bin/mp"
    # A socket for WAYLAND_DISPLAY: the daemon opens its prompt window only in a Wayland session
    # (session_env.rs); nothing is drawn, the stub overlay talks IPC only.
    python3 -c '
import os, socket, sys
s = socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); s.listen(8)
while True:
    c, _ = s.accept(); c.close()
' "$D/run/wayland-live" > /dev/null 2>&1 &
    PIDS+=($!)
done
sleep 0.5

denv() {   # denv DEV: the device's environment for env -i
    local D="$WORK/dev/$1"
    echo "PATH=/usr/local/bin:/usr/bin:/bin HOME=$D/home XDG_RUNTIME_DIR=$D/run LANG=C.UTF-8 TERM=dumb"
}
start_daemon() {
    local dev=$1 D="$WORK/dev/$1"
    # RUST_MIN_STACK: the debug daemon overflows tokio's default 2 MiB worker stack in
    # signup_start_keyless (finding F1 in internal development note); LIVE_DAEMON_STACK=0 shows it.
    local stack=()
    [ "${LIVE_DAEMON_STACK:-16777216}" != 0 ] && stack=("RUST_MIN_STACK=${LIVE_DAEMON_STACK:-16777216}")
    # shellcheck disable=SC2046
    env -i $(denv "$dev") "${stack[@]}" WAYLAND_DISPLAY=wayland-live PVAULT_LOG=info,pvault_daemon=debug \
        DBUS_SESSION_BUS_ADDRESS="unix:path=$D/run/bus" LD_LIBRARY_PATH="$SWTPM_LD" \
        PVAULT_LIVE_RUN_TCTI="${TCTI[$dev]}" "$D/bin/pvault-daemon" >> "$D/daemon.log" 2>&1 &
    PIDS+=($!)
    for _ in $(seq 1 50); do [ -S "$D/run/pvault/daemon.sock" ] && return 0; sleep 0.2; done
    tail -n 20 "$D/daemon.log" >&2
    die "$dev: the daemon didn't start"
}
cli() {    # cli DEV ARGS…: non-interactive pvault on that device
    local dev=$1; shift
    # shellcheck disable=SC2046
    env -i $(denv "$dev") "$BIN/pvault" "$@"
}
drive() {  # drive DEV [drive.py steps] -- ARGS…: interactive pvault in a pty
    local dev=$1; shift
    # shellcheck disable=SC2046
    env -i $(denv "$dev") python3 "$HERE/drive.py" --log "$WORK/dev/$dev/cli.log" \
        --redact "$WORK/mp" --redact "$WORK/dev/$dev/pin" --redact "$WORK/setup-token" \
        --redact "$WORK/kit" "$@"
}
jq_py() {  # jq_py EXPR < json: a tiny jq (EXPR is Python over `d`)
    python3 -c "import json,sys; d=json.load(sys.stdin); r=($1); print('' if r is None else r)" 2>/dev/null
}
for dev in $DEVICES; do start_daemon "$dev"; done
pass "five daemons started, one swtpm each"

# ---------------------------------------------------------------------------------------------
signup_alpha() {
    drive alpha \
        --expect 'Setup token[^:]*: ' --send-file "$WORK/setup-token" \
        --expect 'Master password: ' --send-file "$WORK/mp" \
        --expect 'Master password again: ' --send-file "$WORK/mp" \
        --expect 'New PIN \(no echo\): ' --send-file "$WORK/dev/alpha/pin" \
        --expect 'New PIN again: ' --send-file "$WORK/dev/alpha/pin" \
        --expect 'Press Enter once it is saved' --send "" \
        --expect 'Type the recovery kit back' --send-file "$WORK/kit-file" \
        -- "$BIN/pvault" signup "$USERNAME" --keyless --kit-file "$WORK/kit-file" 2>/dev/null
}
: > "$WORK/kit"
SIGNED_UP=0
say "0. keyless sign-up while the server has no FIDO metadata (without_mds = refuse)"
# api §20.2: `refuse` makes every *security-key registration* answer 503 mds_unavailable. A keyless
# sign-up registers no security key, so it should go through (finding F2 when it doesn't).
if signup_alpha; then
    SIGNED_UP=1
    pass "keyless sign-up works without FIDO metadata (no security key is registered)"
elif grep -q 'mds_unavailable' "$WORK/dev/alpha/cli.log"; then
    fail "keyless sign-up works without FIDO metadata" "503 mds_unavailable (finding F2)"
else
    fail "keyless sign-up works without FIDO metadata" "see dev/alpha/cli.log"
fi

MDS_URL="https://mds.fidoalliance.org/"
MDS_OK=0
say "FIDO MDS (pvault-admin mds fetch / status)"
if [ "$SKIP_MDS" -eq 1 ]; then
    note "skipped (--skip-mds)"
else
    if "$ADMIN" mds fetch "$S/data/pvault.db" --policy "$WORK/policy.toml" --url "$MDS_URL" > "$WORK/mds-noterms.out" 2>&1; then
        fail "mds fetch without --accept-terms is refused"
    else
        pass "mds fetch without --accept-terms is refused"
    fi
    if "$ADMIN" mds fetch "$S/data/pvault.db" --accept-terms --policy "$WORK/policy.toml" --url "$MDS_URL" > "$WORK/mds-fetch.out" 2>&1; then
        sed 's/^/   fetch: /' "$WORK/mds-fetch.out" | head -n 3 | tee -a "$LOG"
        pass "mds fetch from the real FIDO MDS URL verifies and stores the BLOB"
    else
        sed 's/^/   fetch: /' "$WORK/mds-fetch.out" | tail -n 3 | tee -a "$LOG"
        fail "mds fetch from the real FIDO MDS URL verifies and stores the BLOB" "$(tail -n 1 "$WORK/mds-fetch.out")"
    fi
    "$ADMIN" mds status "$S/data/pvault.db" > "$WORK/mds-status.out" 2>&1 || true
    sed 's/^/   status: /' "$WORK/mds-status.out" | tee -a "$LOG"
    if grep -q '^no [0-9]' "$WORK/mds-status.out" && grep -q '^verified ' "$WORK/mds-status.out"; then
        MDS_OK=1; pass "mds status shows the verified BLOB"
    else
        fail "mds status shows the verified BLOB"
    fi
    # A second fetch: unchanged (ETag) or the same/newer number, never an error.
    if "$ADMIN" mds fetch "$S/data/pvault.db" --accept-terms --policy "$WORK/policy.toml" --url "$MDS_URL" > "$WORK/mds-fetch2.out" 2>&1; then
        pass "a second mds fetch succeeds ($(head -n 1 "$WORK/mds-fetch2.out"))"
    else
        fail "a second mds fetch succeeds" "$(tail -n 1 "$WORK/mds-fetch2.out")"
    fi
fi

if [ "$SIGNED_UP" -eq 0 ] && [ "$MDS_OK" -eq 0 ]; then
    # No BLOB (offline, rate limited or --skip-mds): restart with `without_mds = yubikey` so the
    # keyless scenarios can run at all (F2). Keyless accounts register no security key either way.
    note "no verified BLOB: restarting the server with without_mds = yubikey for the rest of the run"
    sed -i 's/^without_mds = "refuse"/without_mds = "yubikey"/' "$S/server.toml"
    grep -q '^without_mds = "yubikey"' "$S/server.toml" || note "(without_mds line not found in server.toml)"
    stop_server; start_server
fi

# ---------------------------------------------------------------------------------------------
say "1. keyless sign-up on alpha"
if [ "$SIGNED_UP" -eq 1 ]; then
    note "signed up in step 0"
elif signup_alpha; then
    pass "signup --keyless (setup token, MP, PIN, kit typed back)"
else
    fail "signup --keyless" "exit $? (see dev/alpha/cli.log)"
fi
[ -s "$WORK/kit-file" ] && cp "$WORK/kit-file" "$WORK/kit"
cli alpha --json account security > "$WORK/sec-alpha.json" 2>>"$LOG" || true
check "alpha: account mode keyless" grep -q '"mode": *"[Kk]eyless"' "$WORK/sec-alpha.json"
check "alpha: has an approval key" grep -q '"approval_key": *true' "$WORK/sec-alpha.json"
check "server: alpha's device attested through the EK allowlist" \
    test "$(sql "select attested, ek_allowlisted from devices" | head -n 1)" = "$(printf '1\t1')"
check "server: account action delay = 2 min (keyless.delay_default)" \
    test "$(sql "select action_delay_s from accounts")" = 120
# `pvault signup` has no --device-name: alpha's device carries the host name.
ALPHA_NAME=$(cli alpha --json devices 2>>"$LOG" | jq_py "next((x['name'] for x in d if x.get('current')), None)")

# ---------------------------------------------------------------------------------------------
say "2. enrol beta: a denied attempt, then an approval with a typed code and the PIN"
# beta's name carries format and control characters: the approval screens must show it cleaned
# (D95 L6 / D96 clean_display_text).
BETA_NAME=$'beta​‮device'
enrol_bg() {   # enrol_bg DEV NAME: starts `pvault enrol` in the background; the code lands in DEV/code
    local dev=$1 name=$2 D="$WORK/dev/$1"
    rm -f "$D/code"
    drive "$dev" --timeout 400 \
        --expect 'Master password: ' --send-file "$WORK/mp" \
        --expect 'Code: *([0-9A-Z][0-9A-Z -]{6,12}[0-9A-Z])' --capture "$D/code" \
        --expect 'New PIN \(no echo\): ' --send-file "$D/pin" \
        --expect 'New PIN again: ' --send-file "$D/pin" \
        -- "$BIN/pvault" enrol "$USERNAME" --device-name "$name" &
    ENROL_PID=$!
    for _ in $(seq 1 150); do [ -s "$D/code" ] && return 0; sleep 0.2; done
    return 1
}
waiting_approval() {  # prints the id of the waiting approval alpha sees
    cli alpha --json approvals 2>>"$LOG" | jq_py "next((a['id'] for a in d if a['state']=='waiting'), None)"
}
if enrol_bg beta "$BETA_NAME"; then
    pass "beta: keyless enrol shows a code and waits"
    sleep 3
    AID=$(waiting_approval)
    if [ -n "$AID" ]; then
        pass "alpha lists the waiting sign-in"
        cli alpha approvals > "$WORK/approvals-alpha.txt" 2>&1 || true
        cat "$WORK/approvals-alpha.txt" >> "$LOG"
        check "approvals list carries the fixed warning (crypto §26.4)" grep -q "Only approve a device you are holding right now" "$WORK/approvals-alpha.txt"
        check "approvals list shows the requesting peer address" grep -qF "${PEER[beta]}" "$WORK/approvals-alpha.txt"
        if grep -qP '[\x{200b}\x{202e}]' "$WORK/approvals-alpha.txt"; then
            fail "approvals list shows the device name without format characters (D96)"
        else
            pass "approvals list shows the device name without format characters (D96)"
        fi
        if drive alpha --expect 'Master password: ' --send-file "$WORK/mp" -- "$BIN/pvault" approvals deny "$AID"; then
            pass "alpha denies the first attempt"
        else
            fail "alpha denies the first attempt" "exit $?"
        fi
        if wait "$ENROL_PID"; then
            fail "beta's enrol ends after the denial" "it succeeded"
        else
            check "beta's enrol ends: denied" grep -q "denied" "$WORK/dev/beta/cli.log"
        fi
    else
        fail "alpha lists the waiting sign-in"
        kill "$ENROL_PID" 2>/dev/null || true
    fi
else
    fail "beta: keyless enrol shows a code and waits"
    kill "$ENROL_PID" 2>/dev/null || true
fi

: > "$WORK/dev/alpha/bin/overlay.log"
touch "$WORK/dev/alpha/bin/wrong-pin-once"
if enrol_bg beta "$BETA_NAME"; then
    sleep 3
    AID=$(waiting_approval)
    # The code is typed at a no-echo prompt (never an argument): drive.py reads it from the file.
    if [ -n "$AID" ] && drive alpha \
        --expect 'Code shown on the new device[^:]*: ' --send-file "$WORK/dev/beta/code" \
        --expect 'fingerprint[^?]*\?' --send y \
        --expect 'Master password: ' --send-file "$WORK/mp" \
        -- "$BIN/pvault" approvals approve "$AID"; then
        pass "alpha approves beta (typed code, MP for the owner connection, PIN in the overlay)"
    else
        fail "alpha approves beta" "see dev/alpha/cli.log"
    fi
    if wait "$ENROL_PID"; then pass "beta's enrol finishes after the approval"; else fail "beta's enrol finishes after the approval" "exit $?"; fi
else
    fail "beta: second enrol attempt shows a code"
fi
OV="$WORK/dev/alpha/bin/overlay.log"
cat "$OV" >> "$LOG" 2>/dev/null || true
check "the PIN was asked in the daemon's overlay, not the CLI (D94 H1)" grep -q 'prompt VerifyUser method=pin' "$OV"
check "a wrong PIN asks again with an error (wrong-pin-once)" grep -q 'method=pin.*error=Some' "$OV"
check "the overlay text names the device being approved" grep -q 'purpose=.*beta' "$OV"
if grep -qP '[\x{200b}\x{202e}]' "$OV"; then
    fail "the overlay text has no format characters (D96)"
else
    pass "the overlay text has no format characters (D96)"
fi
check "alpha pinned its approval key after the server took the PIN (D95 Linux 2)" \
    bash -c "ls '$WORK/dev/alpha/home/.local/share/pvault' 2>/dev/null | grep -q 'approval-key.pin'"
cli beta --json account security > "$WORK/sec-beta.json" 2>>"$LOG" || true
check "beta: account mode keyless with its own approval key" \
    bash -c "grep -q '\"approval_key\": *true' '$WORK/sec-beta.json' && grep -q '\"mode\": *\"[Kk]eyless\"' '$WORK/sec-beta.json'"
check "server: approval state used, one denied" \
    test "$(sql "select group_concat(state, ',') from (select state from approvals order by created_at)")" = "denied,used"

# ---------------------------------------------------------------------------------------------
say "3. enrol gamma (approved by beta, the junior device)"
GAMMA_NAME="gamma"
: > "$WORK/dev/beta/bin/overlay.log"
if enrol_bg gamma "$GAMMA_NAME"; then
    sleep 3
    AID=$(cli beta --json approvals 2>>"$LOG" | jq_py "next((a['id'] for a in d if a['state']=='waiting'), None)")
    if [ -n "$AID" ] && drive beta \
        --expect 'Code shown on the new device[^:]*: ' --send-file "$WORK/dev/gamma/code" \
        --expect 'fingerprint[^?]*\?' --send y \
        --expect 'Master password: ' --send-file "$WORK/mp" \
        -- "$BIN/pvault" approvals approve "$AID"; then
        pass "beta approves gamma"
    else
        fail "beta approves gamma"
    fi
    if wait "$ENROL_PID"; then pass "gamma enrolled"; else fail "gamma enrolled" "exit $?"; fi
else
    fail "gamma: enrol shows a code"
fi

device_id() {  # device_id SEEN_FROM NAME_PREFIX
    cli "$1" --json devices 2>>"$LOG" | jq_py "next((x['id'] for x in d if x['name'].startswith('$2') and not x.get('revoked_ms')), None)"
}
ALPHA_ID=$(device_id alpha alpha || true)
[ -n "$ALPHA_ID" ] || ALPHA_ID=$(cli alpha --json devices 2>>"$LOG" | jq_py "next((x['id'] for x in d if x.get('current')), None)")
GAMMA_ID=$(device_id alpha gamma || true)
note "alpha=$ALPHA_ID gamma=$GAMMA_ID"

action_field() {  # action_field DEV ACTION_ID FIELD
    cli "$1" --json actions --all 2>>"$LOG" | jq_py "next((a['$3'] for a in d if a['id']=='$2'), None)"
}
newest_action() {  # newest_action DEV KIND
    cli "$1" --json actions --all 2>>"$LOG" | jq_py "max((a for a in d if a['kind']=='$2'), key=lambda a: a['started_ms'], default={}).get('id')"
}

# ---------------------------------------------------------------------------------------------
say "4. delayed action: beta (junior) starts removing alpha; alpha (senior target) cancels it (D89 item 1)"
cli beta devices revoke "$ALPHA_ID" --yes >> "$WORK/dev/beta/cli.log" 2>&1 || true
X1=$(newest_action alpha revoke || true)
if [ -n "$X1" ] && [ "$(action_field alpha "$X1" state)" = pending ]; then
    pass "beta's revoke of alpha is a pending delayed action (202, not applied)"
    cli alpha actions > "$WORK/actions-alpha.txt" 2>&1 || true
    cat "$WORK/actions-alpha.txt" >> "$LOG"
    check "alpha sees it with a countdown and may cancel it" test "$(action_field alpha "$X1" can_cancel)" = True
    check "beta (initiator) may cancel it too" test "$(action_field beta "$X1" can_cancel)" = True
    check "gamma (junior to beta) may not cancel it" test "$(action_field gamma "$X1" can_cancel)" = False
    check "server: a high-priority alert went out for the start" \
        test -n "$(sql "select id from push_outbox where priority >= 1 and message like '%revoke (${ALPHA_NAME//\'/}%'")"
    : > "$WORK/dev/alpha/bin/overlay.log"
    if drive alpha --expect 'Master password: ' --send-file "$WORK/mp" -- "$BIN/pvault" actions cancel "$X1" --yes; then
        pass "alpha cancels the revoke aimed at itself (PIN in the overlay)"
    else
        fail "alpha cancels the revoke aimed at itself" "exit $?"
    fi
    check "server: the revoke ended cancelled" test "$(sql "select state from delayed_actions where hex(action_id) = upper('$(python3 -c "import base64,sys; s=sys.argv[1]; print(base64.urlsafe_b64decode(s + '=' * (-len(s) % 4)).hex())" "$X1")')")" = cancelled
    # The daemon reads summary.device_name; the server's revoke summary says target_name (F5).
    check "the cancel's overlay text names the device being removed" \
        grep -qF "remove device ${ALPHA_NAME:-?}\\\"" "$WORK/dev/alpha/bin/overlay.log"
else
    fail "beta's revoke of alpha is a pending delayed action" "action ${X1:-none}"
fi

# ---------------------------------------------------------------------------------------------
say "5. delayed action left to apply: alpha (senior) removes gamma after the 2 min delay"
cli alpha devices revoke "$GAMMA_ID" --yes >> "$WORK/dev/alpha/cli.log" 2>&1 || true
X2=$(newest_action alpha revoke || true)
if [ -n "$X2" ] && [ "$X2" != "${X1:-}" ] && [ "$(action_field alpha "$X2" state)" = pending ]; then
    pass "alpha's revoke of gamma is pending"
    check "gamma (junior target of a senior's revoke) can't cancel it (frozen)" test "$(action_field gamma "$X2" can_cancel)" = False
    if drive gamma --expect 'Master password: ' --send-file "$WORK/mp" -- "$BIN/pvault" actions cancel "$X2" --yes; then
        fail "the server refuses gamma's cancel of its own revoke"
    else
        pass "gamma's cancel of the revoke aimed at it is refused"
    fi
    nb=$(action_field alpha "$X2" not_before_ms)
    now_ms=$(python3 -c 'import time; print(int(time.time()*1000))')
    wait_s=$(( (nb - now_ms) / 1000 + 5 ))
    note "waiting ${wait_s}s for not_before"
    [ "$wait_s" -gt 0 ] && sleep "$wait_s"
    for _ in $(seq 1 18); do
        st=$(action_field alpha "$X2" state)
        [ "$st" = applied ] && break
        sleep 5
    done
    check "the revoke applied at not_before (state applied)" test "$st" = applied
    check "server: gamma is revoked" test -n "$(sql "select revoked_at from devices where name = 'gamma' and revoked_at is not null")"
    if cli gamma sync > /dev/null 2>&1; then fail "gamma can no longer sync"; else pass "gamma can no longer sync"; fi
else
    fail "alpha's revoke of gamma is pending" "action ${X2:-none}"
fi

# ---------------------------------------------------------------------------------------------
say "6. delayed claim action: a key rotation started on beta becomes ready and is finished"
drive beta --maybe '[Mm]aster password: ' --send-file "$WORK/mp" -- "$BIN/pvault" rotate vaults --yes || true
X3=$(newest_action beta rotate_keys || true)
if [ -n "$X3" ]; then
    pass "beta's vault-key rotation is a delayed rotate_keys action ($(action_field beta "$X3" state))"
    nb=$(action_field beta "$X3" not_before_ms)
    now_ms=$(python3 -c 'import time; print(int(time.time()*1000))')
    wait_s=$(( (nb - now_ms) / 1000 + 5 ))
    [ "$wait_s" -gt 0 ] && { note "waiting ${wait_s}s"; sleep "$wait_s"; }
    for _ in $(seq 1 18); do
        st=$(action_field beta "$X3" state); [ "$st" = ready ] && break; sleep 5
    done
    check "rotate_keys is ready after the delay" test "$st" = ready
    check "only the initiator may finish it" test "$(action_field alpha "$X3" can_finish)" = False
    if drive beta --maybe '[Mm]aster password: ' --send-file "$WORK/mp" -- "$BIN/pvault" actions finish "$X3" \
        && drive beta --maybe '[Mm]aster password: ' --send-file "$WORK/mp" -- "$BIN/pvault" rotate vaults --yes; then
        pass "beta finishes the rotation (actions finish, then rotate again)"
    else
        fail "beta finishes the rotation"
    fi
    check "server: rotate_keys finished" test "$(sql "select state from delayed_actions where kind='rotate_keys' order by started_at desc limit 1")" = finished
else
    fail "beta's vault-key rotation is a delayed rotate_keys action" "none started"
fi

# ---------------------------------------------------------------------------------------------
say "7. recovery on the keyless account: start from delta, no cancel (the kit wins, crypto §26.3.2)"
GEN=$(sql "select recovery_gen from accounts" 2>/dev/null || echo 1)
[ -n "$GEN" ] || GEN=1
# shellcheck disable=SC2046
if [ -s "$WORK/kit" ] && env -i $(denv delta) "$BIN/pvault" recovery begin "$USERNAME" --gen "$GEN" --device-name delta --kit-stdin \
        < "$WORK/kit" >> "$WORK/dev/delta/cli.log" 2>&1; then
    pass "delta starts a recovery with the kit"
    cli alpha recovery status > "$WORK/recovery-alpha.txt" 2>&1 || true
    cat "$WORK/recovery-alpha.txt" >> "$LOG"
    check "alpha sees the open recovery" test -s "$WORK/recovery-alpha.txt"
    check "server: the recovery row is not cancellable (keyless at start)" \
        test "$(sql "select cancellable from recoveries order by started_at desc limit 1")" = 0
    if cli alpha recovery cancel --yes >> "$WORK/dev/alpha/cli.log" 2>&1; then
        fail "alpha's recovery cancel is refused on a keyless account"
    else
        pass "alpha's recovery cancel is refused on a keyless account"
    fi
    if drive alpha --maybe '[Mm]aster password: ' --send-file "$WORK/mp" -- "$BIN/pvault" rotate account --yes; then
        fail "a key rotation can't start while the recovery is open (409 recovery_pending)"
    else
        check "a key rotation can't start while the recovery is open (recovery_pending)" \
            bash -c "tail -n 15 '$WORK/dev/alpha/cli.log' | grep -qi recovery"
    fi
    if cli delta recovery abandon --yes >> "$WORK/dev/delta/cli.log" 2>&1; then
        pass "delta abandons its recovery locally"
    else
        fail "delta abandons its recovery locally"
    fi
else
    fail "delta starts a recovery with the kit" "see dev/delta/cli.log"
fi

# ---------------------------------------------------------------------------------------------
say "8. alerts (push_outbox: queued, never sent from a throwaway server)"
sql "select priority, title from push_outbox order by id" | sed 's/^/   alert: /' | tee -a "$LOG"
check "start, cancel and apply alerts were queued" test "$(sql "select count(*) from push_outbox")" -ge 3

# ---------------------------------------------------------------------------------------------
say "9. a TPM without an EK certificate whose EK the admin allowlisted (crypto §26.11 D84 (a))"
# epsilon's swtpm has no EK certificate in NV and no vendor service; its EK is in tpm-ek-allow.conf.
# D84 (a) accepts it; the enrol should reach the code screen (finding F3 when the client refuses).
# The device attests when it finishes, after the approval: alpha approves it.
if enrol_bg epsilon epsilon; then
    sleep 3
    AID=$(waiting_approval)
    if [ -n "$AID" ] && drive alpha \
        --expect 'Code shown on the new device[^:]*: ' --send-file "$WORK/dev/epsilon/code" \
        --expect 'fingerprint[^?]*\?' --send y \
        --expect 'Master password: ' --send-file "$WORK/mp" \
        -- "$BIN/pvault" approvals approve "$AID"; then
        note "alpha approved epsilon"
    else
        note "alpha's approval of epsilon failed (see dev/alpha/cli.log)"
    fi
    wait "$ENROL_PID"; rc=$?
    if [ "$rc" -eq 0 ]; then
        pass "epsilon (EK allowlisted, no EK certificate) attests and enrols"
    elif grep -q 'no EK certificate' "$WORK/dev/epsilon/cli.log"; then
        fail "epsilon (EK allowlisted, no EK certificate) attests" "the client gives up before the server's allowlist (finding F3)"
    else
        fail "epsilon (EK allowlisted, no EK certificate) attests" "exit $rc, see dev/epsilon/cli.log"
    fi
else
    fail "epsilon: enrol shows a code"
fi


# ---------------------------------------------------------------------------------------------
say "summary"
for r in "${RESULTS[@]}"; do echo "  $r"; done | tee -a "$LOG"
for w in "${WORKAROUNDS[@]}"; do echo "  WORKAROUND  $w"; done | tee -a "$LOG"
echo "  $NPASS passed, $NFAIL failed" | tee -a "$LOG"
[ "$NFAIL" -eq 0 ]
