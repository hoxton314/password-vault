#!/usr/bin/env bash
# Builds the Linux client on this machine (the build host) and installs it on a Linux desktop over
# ssh. Runs as an unprivileged user, no sudo anywhere. Rerunnable.
#
#   scripts/install-desktop-remote.sh [--start] [--host <ssh host>] [--no-tpm] [--no-ctap] [--dry-run]
#                                     [--allow-placeholder]
#
# Settings (environment, else the file PVAULT_LOCAL_ENV names, else the gitignored local.env at the
# repo root; see local.env.example):
#   PVAULT_DESKTOP_SSH      ssh host of the desktop (or --host); required
#   PVAULT_BUILD_SSH        how the desktop reaches this build host over ssh, for the printed root
#                           step (default: this host's short name)
#   CARGO_TARGET_DIR        build output (default: PVAULT_TARGET_ROOT/release, else <repo>/target)
#   PVAULT_TARGET_ROOT      parent directory for per-task cargo target dirs
#   PVAULT_BUILD_DEPS_HINT  what to tell the user when a -dev package is missing
# The client build needs the deployment profile (PVAULT_PROFILE or deploy/profile.env, or the
# PVAULT_SERVER_* variables; docs/SELF-HOSTING.md). Without one the script refuses: the binaries
# would be pinned to the placeholder server (--allow-placeholder builds them anyway, for tests).
#
# - Release-builds pvault-daemon (with `--features tpm,ctap`: for a desktop with a TPM and security keys;
#   `--no-tpm` / `--no-ctap` leave one out), pvault-cli, pvault-desktop, pvault-picker (also the
#   daemon's approval overlay, `--prompt-overlay`, started from the daemon's own directory) and pvault-nm-host, one
#   `cargo build --release --locked -p <crate>` each. Never `--all-targets`: test features would
#   leak into the release binaries (Phase 1 handoff).
# - Build deps on the build host: pkg-config, libtss2-dev (tpm), libfido2-dev + libclang-dev (ctap),
#   libxkbcommon-dev (picker). The system pkg-config is used; PVAULT_TPM_PKG_CONFIG optionally names
#   another one for the daemon build only.
# - Run-time deps on the desktop: tpm2-tss (tpm), libfido2 (ctap), checked over ssh before anything
#   is copied.
# - The Edge native-messaging manifest is installed only with PVAULT_EXTENSION_ID set (Phase 4).
# - The binaries run from the root-owned prefix /opt/pvault/bin on the desktop (owner decision 2026-11-22,
#   audit run 1: the daemon hands its owner and panel connections only to root-owned binaries in
#   root-owned directories, so same-uid code can't swap them). This script stages them in
#   <host>:~/.cache/pvault-install/<rev>/ with a SHA256SUMS file (<rev> = the start of that file's
#   hash) and prints the root step to run on the desktop, piped from the build host so nothing the
#   desktop user can edit runs as root:
#   `ssh <build host> cat …/scripts/install-desktop-root.sh | sudo bash -s -- <dir> <hash>`.
#   That script checks every hash, installs /opt/pvault/releases/<rev>/, points /opt/pvault/bin at
#   it (keeping the previous one for --rollback) and makes ~/.local/bin/pvault and pvault-picker
#   symlinks to it (the CLI and a compositor fill keybind find them through PATH).
# - The user unit (ExecStart=/opt/pvault/bin/pvault-daemon), the .desktop file and the
#   native-messaging manifest name /opt/pvault/bin; then `systemctl --user daemon-reload`.
# - With --start, restarts pvault-daemon only if /opt/pvault/bin already points at this build (a
#   rerun after the root step); otherwise it prints the steps.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
# local_setting <KEY>: from the environment, else from PVAULT_LOCAL_ENV / local.env (read, never sourced).
local_setting() {
    local v=${!1:-}
    local f=${PVAULT_LOCAL_ENV:-$REPO/local.env}
    if [ -z "$v" ] && [ -r "$f" ]; then
        v=$(sed -n -E "s/^[[:space:]]*$1=(.*[^[:space:]])[[:space:]]*\$/\1/p" "$f" | tail -n 1)
    fi
    printf '%s' "$v"
}

HOST=$(local_setting PVAULT_DESKTOP_SSH)
BUILD_SSH=$(local_setting PVAULT_BUILD_SSH)
BUILD_SSH=${BUILD_SSH:-$(hostname -s)}
TARGET_ROOT=$(local_setting PVAULT_TARGET_ROOT)
DEPS_HINT=$(local_setting PVAULT_BUILD_DEPS_HINT)
DEPS_HINT=${DEPS_HINT:-install the -dev packages listed at the top of this script}
START=0
DRY=0
TPM=1
CTAP=1
ALLOW_PLACEHOLDER=0
while [ $# -gt 0 ]; do
    case "$1" in
        --start) START=1 ;;
        --host) HOST="${2:?--host needs a value}"; shift ;;
        --dry-run) DRY=1 ;;
        --no-tpm) TPM=0 ;;
        --no-ctap) CTAP=0 ;;
        --allow-placeholder) ALLOW_PLACEHOLDER=1 ;;
        -h|--help) sed -n '2,48p' "$0"; exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
    shift
done

if [ "$(id -u)" -eq 0 ]; then
    echo "run this as your normal user, not root" >&2
    exit 1
fi
[ -n "$HOST" ] || { echo "no desktop: pass --host <ssh host> or set PVAULT_DESKTOP_SSH (local.env)" >&2; exit 2; }

# The deployment profile: what pvault-core's build.rs will compile in (same sources, same order).
PROFILE_HOST=${PVAULT_SERVER_HOST:-}
PROFILE_FILE=${PVAULT_PROFILE:-$REPO/deploy/profile.env}
if [ -z "$PROFILE_HOST" ] && [ -r "$PROFILE_FILE" ]; then
    PROFILE_HOST=$(sed -n -E 's/^[[:space:]]*PVAULT_SERVER_HOST=([A-Za-z0-9.-]+)[[:space:]]*$/\1/p' "$PROFILE_FILE" | tail -n 1)
fi
if [ -z "$PROFILE_HOST" ] || [ "$PROFILE_HOST" = vault.example.com ]; then
    if [ "$ALLOW_PLACEHOLDER" -eq 0 ]; then
        echo "no deployment profile (PVAULT_PROFILE, $REPO/deploy/profile.env or PVAULT_SERVER_*): refusing to" >&2
        echo "install binaries pinned to the placeholder server. See docs/SELF-HOSTING.md (--allow-placeholder for tests)." >&2
        exit 2
    fi
    echo "WARNING: building with the placeholder deployment profile" >&2
else
    echo "deployment profile: $PROFILE_HOST"
fi

export PATH="$HOME/.cargo/bin:$PATH"
if [ -n "$TARGET_ROOT" ]; then default_target="$TARGET_ROOT/release"; else default_target="$REPO/target"; fi
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$default_target}"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-6}"

run() {
    echo "+ $*"
    if [ "$DRY" -eq 0 ]; then "$@"; fi
}

# crate:binary pairs. The CLI's binary is `pvault`.
CRATES=(pvault-daemon:pvault-daemon pvault-cli:pvault pvault-desktop:pvault-desktop pvault-picker:pvault-picker pvault-nm-host:pvault-nm-host)
BUILT=()
for pair in "${CRATES[@]}"; do
    crate="${pair%%:*}"
    bin="${pair##*:}"
    main="$REPO/crates/$crate/src/main.rs"
    if [ ! -f "$main" ] || grep -q 'Empty on purpose' "$main"; then
        echo "skip $crate (still an empty stub)"
        continue
    fi
    if [ "$crate" = pvault-daemon ] && { [ "$TPM" -eq 1 ] || [ "$CTAP" -eq 1 ]; }; then
        pc="${PVAULT_TPM_PKG_CONFIG:-pkg-config}"
        feats=()
        # The TPM signer and quick unlock link libtss2 (tpm2-tss 4.x on the desktop).
        if [ "$TPM" -eq 1 ]; then
            feats+=(tpm)
            if [ "$DRY" -eq 0 ] && ! "$pc" --exists tss2-esys tss2-tctildr 2>/dev/null; then
                echo "libtss2 not found by $pc: $DEPS_HINT" >&2
                echo "(or set PVAULT_TPM_PKG_CONFIG, or use --no-tpm)" >&2
                exit 1
            fi
        fi
        # Security keys through libfido2 (build: libfido2-dev + libclang; run: the desktop's libfido2).
        if [ "$CTAP" -eq 1 ]; then
            feats+=(ctap)
            if [ "$DRY" -eq 0 ] && ! "$pc" --exists libfido2 2>/dev/null; then
                echo "libfido2 not found by $pc: $DEPS_HINT" >&2
                echo "(or set PVAULT_TPM_PKG_CONFIG, or use --no-ctap)" >&2
                exit 1
            fi
            if [ "$DRY" -eq 0 ] && ! ssh "$HOST" 'if command -v pacman >/dev/null; then pacman -Q libfido2; else /sbin/ldconfig -p | grep -q "libfido2\.so"; fi' >/dev/null 2>&1; then
                echo "libfido2 is not installed on $HOST: install it there (or --no-ctap)" >&2
                exit 1
            fi
        fi
        run env PKG_CONFIG="$pc" cargo build --manifest-path "$REPO/Cargo.toml" --release --locked \
            -p "$crate" --features "$(IFS=,; echo "${feats[*]}")"
    else
        run cargo build --manifest-path "$REPO/Cargo.toml" --release --locked -p "$crate"
    fi
    path="$CARGO_TARGET_DIR/release/$bin"
    if [ "$DRY" -eq 0 ] && [ ! -x "$path" ]; then
        # Not renamed (yet): fall back to the package name.
        path="$CARGO_TARGET_DIR/release/$crate"
        bin="$crate"
    fi
    BUILT+=("$bin:$path")
done

if [ "${#BUILT[@]}" -eq 0 ]; then
    echo "nothing to install"
    exit 0
fi

UNIT="$REPO/crates/pvault-daemon/systemd/pvault-daemon.service"
PREFIX_BIN=/opt/pvault/bin
# Stage the binaries and their SHA256SUMS; the release name comes from that file's hash.
LOCAL_STAGE="$(mktemp -d)"
trap 'rm -rf "$LOCAL_STAGE"' EXIT
names=()
for pair in "${BUILT[@]}"; do
    bin="${pair%%:*}"
    path="${pair#*:}"
    names+=("$bin")
    [ "$DRY" -eq 1 ] || install -m 0755 "$path" "$LOCAL_STAGE/$bin"
done
if [ "$DRY" -eq 1 ]; then
    REV=dry-run
    SUMS_HASH=0000000000000000000000000000000000000000000000000000000000000000
else
    (cd "$LOCAL_STAGE" && sha256sum "${names[@]}" > SHA256SUMS)
    SUMS_HASH="$(sha256sum "$LOCAL_STAGE/SHA256SUMS" | cut -d' ' -f1)"
    REV="$(git -C "$REPO" rev-parse --short=10 HEAD 2>/dev/null || echo build)-${SUMS_HASH:0:12}"
fi
if [ "$DRY" -eq 1 ]; then RHOME='$HOME'; else RHOME="$(ssh "$HOST" 'printf %s "$HOME"')"; fi
case "$RHOME" in '$HOME') ;; /*) ;; *) echo "remote HOME is not absolute: $RHOME" >&2; exit 1 ;; esac
STAGE=".cache/pvault-install/$REV"
run ssh "$HOST" "mkdir -p -m 700 ~/.cache/pvault-install && rm -rf ~/$STAGE && mkdir -m 700 ~/$STAGE && mkdir -p ~/.config/systemd/user"
if [ "$DRY" -eq 0 ]; then
    scp -q "$LOCAL_STAGE"/* "$HOST:$STAGE/"
    ssh "$HOST" "cd ~/$STAGE && sha256sum -c --quiet SHA256SUMS" \
        || { echo "checksum mismatch after the copy to $HOST" >&2; exit 1; }
    while read -r sum name; do echo "staged $name (sha256 ${sum:0:16}…)"; done < "$LOCAL_STAGE/SHA256SUMS"
else
    echo "+ (stage ${names[*]} + SHA256SUMS in $HOST:~/$STAGE)"
fi

# The deployment profile's app id (PVAULT_APP_ID; the value crates/pvault-core/build.rs compiled into
# the binaries built above): the native-messaging host name, and the name of the .desktop file and of
# the icons (the window's app id, pvault_native::desktop::APP_ID).
APP_ID=${PVAULT_APP_ID:-}
PROFILE_FILE=${PVAULT_PROFILE:-$REPO/deploy/profile.env}
if [ -z "$APP_ID" ] && [ -r "$PROFILE_FILE" ]; then
    APP_ID=$(sed -n -E 's/^[[:space:]]*PVAULT_APP_ID=([A-Za-z0-9_.]+)[[:space:]]*$/\1/p' "$PROFILE_FILE" | tail -n 1)
fi
APP_ID=${APP_ID:-org.example.pvault}
if ! printf '%s' "$APP_ID" | grep -Eq '^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$'; then
    echo "PVAULT_APP_ID is not a reverse-DNS id: $APP_ID" >&2; exit 2
fi

# The Edge native-messaging manifest + the host's allowlist.
#    Only once the extension ID is pinned (Phase 4): PVAULT_EXTENSION_ID=<32 letters a-p>, the id of
#    the installed extension. For the prod build from this checkout's keys (PVAULT_EXTENSION_KEYS of
#    the profile, default extension/keys/): PVAULT_EXTENSION_ID=$(node scripts/lib/extension-keys.mjs prod).
if printf '%s\n' "${BUILT[@]}" | grep -q '^pvault-nm-host:'; then
    EXT_ID="${PVAULT_EXTENSION_ID:-}"
    if [ -z "$EXT_ID" ]; then
        echo "skip native-messaging manifest (set PVAULT_EXTENSION_ID once the extension ID is pinned)"
    elif ! printf '%s' "$EXT_ID" | grep -Eq '^[a-p]{32}$'; then
        echo "PVAULT_EXTENSION_ID is not an extension id (32 letters a-p)" >&2; exit 2
    else
        MANIFEST="$REPO/crates/pvault-nm-host/dist/native-messaging-host.json"
        # The host name = the app id (what the extension was built with).
        NMDIR=.config/microsoft-edge/NativeMessagingHosts
        run ssh "$HOST" "mkdir -p ~/$NMDIR ~/.config/pvault"
        if [ "$DRY" -eq 0 ]; then
            sed -e "s|@HOST_NAME@|$APP_ID|" -e "s|@HOST_PATH@|$PREFIX_BIN/pvault-nm-host|" -e "s|@EXTENSION_ID@|$EXT_ID|" "$MANIFEST" \
                | ssh "$HOST" "cat > ~/$NMDIR/.$APP_ID.json.new && chmod 644 ~/$NMDIR/.$APP_ID.json.new && mv -f ~/$NMDIR/.$APP_ID.json.new ~/$NMDIR/$APP_ID.json"
            printf 'allowed_extension_ids = ["%s"]\n' "$EXT_ID" \
                | ssh "$HOST" 'cat > ~/.config/pvault/.native-messaging.toml.new && mv -f ~/.config/pvault/.native-messaging.toml.new ~/.config/pvault/native-messaging.toml'
            echo "installed ~/$NMDIR/$APP_ID.json on $HOST (per user; TM-R42 wants system-wide in Phase 4)"
        fi
    fi
fi

# --- Launcher entry + icons (docs/linux-tray.md) --------------------------------------------------
# The .desktop file (Walker/elephant list it from ~/.local/share/applications; elephant watches that
# dir with inotify, so no restart) and the hicolor icons (app + the daemon's tray states). The
# file is written next to applications/ and renamed in, so elephant never parses a half-written one.
# In the tree they are templates with neutral names (app.desktop.in, app.svg, app-tray-<state>.svg):
# the installed names carry the app id, <app id>.desktop, <app id>.svg, <app id>-tray-<state>.svg,
# which is what the window, the tray and the notifications ask for.
# The icon cache is refreshed only if one exists already: a new cache in the user's hicolor dir
# would go stale when other apps (Steam) add icons without updating it, and hide theirs.
if printf '%s\n' "${BUILT[@]}" | grep -q '^pvault-desktop:'; then
    ASSETS="$REPO/crates/pvault-desktop/assets"
    APPS=.local/share/applications
    run ssh "$HOST" "mkdir -p ~/$APPS ~/.local/share/icons/hicolor"
    if [ "$DRY" -eq 0 ]; then
        sed -e "s|@BIN@|$PREFIX_BIN|g" -e "s|@APP_ID@|$APP_ID|g" "$ASSETS/app.desktop.in" \
            | ssh "$HOST" "cat > ~/.local/share/.$APP_ID.desktop.new && chmod 644 ~/.local/share/.$APP_ID.desktop.new && mv -f ~/.local/share/.$APP_ID.desktop.new ~/$APPS/$APP_ID.desktop"
        tar -C "$ASSETS/icons" --transform "s|/app\(-tray-[a-z]*\)\{0,1\}\.svg\$|/$APP_ID\1.svg|" -cf - hicolor \
            | ssh "$HOST" 'tar -C ~/.local/share/icons -xf - --no-same-owner'
        ssh "$HOST" "command -v update-desktop-database >/dev/null && update-desktop-database ~/$APPS || true
            if [ -f ~/.local/share/icons/hicolor/icon-theme.cache ] && command -v gtk-update-icon-cache >/dev/null; then gtk-update-icon-cache -q -f -t ~/.local/share/icons/hicolor; fi; true"
        echo "installed ~/$APPS/$APP_ID.desktop and the icons on $HOST"
    else
        echo "+ (desktop file + icons to $HOST:~/$APPS and ~/.local/share/icons/hicolor)"
    fi
fi

if printf '%s\n' "${BUILT[@]}" | grep -q '^pvault-daemon:'; then
    run scp -q "$UNIT" "$HOST:.config/systemd/user/pvault-daemon.service"
    run ssh "$HOST" 'systemctl --user daemon-reload'
    [ "$DRY" -eq 1 ] || echo "installed ~/.config/systemd/user/pvault-daemon.service on $HOST"
fi

current=""
[ "$DRY" -eq 1 ] || current="$(ssh "$HOST" "readlink $PREFIX_BIN 2>/dev/null" || true)"
if [ "$current" = "releases/$REV" ]; then
    echo "$PREFIX_BIN on $HOST already points at this build ($REV)"
    if [ "$START" -eq 1 ]; then
        run ssh "$HOST" 'systemctl --user enable pvault-daemon && systemctl --user restart pvault-daemon && systemctl --user --no-pager status pvault-daemon | head -5'
    fi
else
    cat <<ROOT

Root step, on $HOST (installs this build into $PREFIX_BIN; checks every hash first):
  ssh $BUILD_SSH cat $REPO/scripts/install-desktop-root.sh | sudo bash -s -- $RHOME/$STAGE $SUMS_HASH
then, on $HOST:
  systemctl --user daemon-reload && systemctl --user enable --now pvault-daemon && systemctl --user restart pvault-daemon
(rollback: the same pipe with  -- --rollback)
ROOT
fi

cat <<'STEPS'

One-time steps on the desktop (see docs/linux-ssh-agent.md and docs/linux-keyring-switch.md):
  1. ssh: append to ~/.ssh/config
       Host *
           IdentityAgent ${XDG_RUNTIME_DIR}/pvault/ssh-agent.sock
  2. Compositor env (e.g. Hyprland): SSH_AUTH_SOCK=$XDG_RUNTIME_DIR/pvault/ssh-agent.sock
     (ssh-add and `ssh-keygen -Y sign` for git signing read only SSH_AUTH_SOCK).
  3. ~/.config/environment.d/50-pvault-ssh.conf:
       SSH_AUTH_SOCK=${XDG_RUNTIME_DIR}/pvault/ssh-agent.sock
  4. The daemon needs the Hyprland/Wayland env for hotkey fill, the prompt window and the tray
     panel: Hyprland's autostart already runs `systemctl --user import-environment`, and the daemon
     reads the user manager's environment at each start of a window, so no restart after login.
  5. TPM quick unlock: your user in group `tss` (/dev/tpmrm0), then a fresh login.
  6. Keyring: `pvault keyring import` while gnome-keyring still runs, then disable its secrets
     component and restart pvault-daemon (its status then shows the Secret Service running).
STEPS
