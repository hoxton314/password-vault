#!/usr/bin/env bash
# Installs a staged Linux client build into the root-owned prefix /opt/pvault on the desktop (owner
# decision 2026-11-22, audit run 1 "Major threats" 2). Run as root, rerunnable, prints its rollback.
#
# scripts/install-desktop-remote.sh (on the build host, as an unprivileged user) builds the
# binaries, stages them in ~/.cache/pvault-install/<rev>/ on the desktop with a SHA256SUMS file, and
# prints the command to run this script. Run it on the desktop, piped from the build host, so that
# nothing the desktop user can edit runs as root:
#
#   ssh <build host> cat <repo>/scripts/install-desktop-root.sh \
#       | sudo bash -s -- /home/alice/.cache/pvault-install/<rev> <sha256 of SHA256SUMS>
#   ssh <build host> cat …/install-desktop-root.sh | sudo bash -s -- --rollback
#
# What it does:
# - Copies SHA256SUMS and the listed binaries out of the (user-writable) staging dir into a root-only
#   temp dir first, then checks the copies: SHA256SUMS against the hash given on the command line
#   (printed by install-desktop-remote.sh), each binary against SHA256SUMS. Only known binary names;
#   symlinks and anything else refused. Nothing is readable by others before it has been checked.
# - Installs them as /opt/pvault/releases/<rev>/ (root:root, dir and files 0755) and points the
#   symlink /opt/pvault/bin at that release (atomic rename). The previous target is kept for
#   --rollback; the 3 newest releases and the previous one are kept, older ones deleted. A running
#   daemon keeps its own release directory until it restarts.
# - The daemon hands its owner and panel connections only to root-owned binaries in root-owned
#   directories (crates/pvault-daemon/src/child_exe.rs, release builds), so /opt, /opt/pvault and
#   everything below must stay root-owned and closed to group and others; checked here.
# - For the invoking user (SUDO_USER): ~/.local/bin/pvault (the CLI) and ~/.local/bin/pvault-picker
#   (a compositor fill keybind runs `pvault-picker` through PATH) become symlinks to /opt/pvault/bin;
#   the old copies of pvault-daemon, pvault-desktop and pvault-nm-host there are deleted (the user
#   unit, the .desktop file and the native-messaging manifest name /opt/pvault/bin directly). Those
#   symlinks are user-writable, like anything on the user's PATH: they only affect what the user
#   starts by hand, never what the daemon starts.
# - Then: `systemctl --user restart pvault-daemon` as the user (printed).
#
# Test mode (no root, nothing outside the given dirs): PVAULT_TEST_PREFIX=<dir> PVAULT_TEST_HOME=<dir>
# skip the root and ownership checks and run the user steps directly.
set -euo pipefail

TEST=0
PREFIX=/opt/pvault
if [ -n "${PVAULT_TEST_PREFIX:-}" ]; then TEST=1; PREFIX=$PVAULT_TEST_PREFIX; fi
BINS=(pvault-daemon pvault pvault-desktop pvault-picker pvault-nm-host)
LINKS=(pvault pvault-picker)
STALE=(pvault-daemon pvault-desktop pvault-nm-host)
KEEP=3

die() { echo "install-desktop-root: $*" >&2; exit 1; }
[ "$TEST" = 1 ] || [ "$(id -u)" -eq 0 ] || die "run as root (sudo bash -s -- …)"
umask 022

# /opt and the prefix: root-owned, not writable by group or others (the daemon checks the same).
closed_dir() {
    local d=$1
    [ -d "$d" ] && [ ! -L "$d" ] || die "$d is not a directory"
    [ "$TEST" = 1 ] || [ "$(stat -c %u "$d")" = 0 ] || die "$d is not owned by root"
    [ $(( 0$(stat -c %a "$d") & 022 )) -eq 0 ] || die "$d is writable by its group or others"
}
if [ "$TEST" = 1 ]; then
    install -d -m 0755 "$PREFIX" "$PREFIX/releases"
else
    for d in / /opt; do closed_dir "$d"; done
    install -d -m 0755 -o root -g root "$PREFIX" "$PREFIX/releases"
fi
closed_dir "$PREFIX"; closed_dir "$PREFIX/releases"

flip() {
    ln -sfn "releases/$1" "$PREFIX/.bin.new"
    mv -Tf "$PREFIX/.bin.new" "$PREFIX/bin"
}

if [ "${1:-}" = --rollback ]; then
    prev=$(cat "$PREFIX/previous" 2>/dev/null || true)
    [ -n "$prev" ] && [ -d "$PREFIX/releases/$prev" ] || die "no previous release recorded"
    cur=$(basename "$(readlink "$PREFIX/bin" 2>/dev/null || echo none)")
    flip "$prev"
    printf '%s\n' "$cur" > "$PREFIX/previous"
    echo "rolled back: $PREFIX/bin -> releases/$prev (was $cur)"
    echo "now, as the user: systemctl --user restart pvault-daemon"
    exit 0
fi

STAGE=${1:?usage: <staging dir> <sha256 of SHA256SUMS> | --rollback}
WANT=${2:?usage: <staging dir> <sha256 of SHA256SUMS> | --rollback}
printf '%s' "$WANT" | grep -Eq '^[0-9a-f]{64}$' || die "the SHA256SUMS hash is not 64 hex digits"
case "$STAGE" in /*) ;; *) die "the staging dir must be an absolute path" ;; esac
REV=$(basename "$STAGE")
printf '%s' "$REV" | grep -Eq '^[A-Za-z0-9._-]{1,64}$' || die "bad release name: $REV"
if [ "$TEST" = 1 ]; then
    USER_NAME=$(id -un); USER_HOME=${PVAULT_TEST_HOME:?}
else
    USER_NAME=${SUDO_USER:-}
    [ -n "$USER_NAME" ] && [ "$USER_NAME" != root ] || die "run with sudo from the user's session (SUDO_USER)"
    USER_HOME=$(getent passwd "$USER_NAME" | cut -d: -f6)
fi
[ -n "$USER_HOME" ] || die "no home for $USER_NAME"

tmp=$(mktemp -d "$PREFIX/.incoming.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
chmod 0700 "$tmp"

take() { # copy a staged regular file (never through a symlink) into the root-only temp dir
    local src="$STAGE/$1"
    [ -f "$src" ] && [ ! -L "$src" ] || die "$src is not a regular file"
    cp --no-dereference -- "$src" "$tmp/$1"
    [ -f "$tmp/$1" ] && [ ! -L "$tmp/$1" ] || die "$1 changed while it was copied"
}
take SHA256SUMS
got=$(sha256sum "$tmp/SHA256SUMS" | cut -d' ' -f1)
[ "$got" = "$WANT" ] || die "SHA256SUMS hash $got, expected $WANT (staging changed after install-desktop-remote.sh?)"

names=()
while read -r sum name; do
    [ -n "$sum" ] || continue
    printf '%s' "$sum" | grep -Eq '^[0-9a-f]{64}$' || die "bad line in SHA256SUMS"
    name=${name#\*}
    ok=0; for b in "${BINS[@]}"; do [ "$b" = "$name" ] && ok=1; done
    [ "$ok" = 1 ] || die "unexpected file in SHA256SUMS: $name"
    take "$name"
    [ "$(sha256sum "$tmp/$name" | cut -d' ' -f1)" = "$sum" ] || die "$name does not match SHA256SUMS"
    names+=("$name")
done < "$tmp/SHA256SUMS"
[ "${#names[@]}" -gt 0 ] || die "SHA256SUMS lists no binary"
[ -f "$tmp/pvault-daemon" ] || [ -e "$PREFIX/bin/pvault-daemon" ] || die "no pvault-daemon in this build or the current one"

# A release holds every binary: ones this build didn't make come from the current release.
cur=$(basename "$(readlink "$PREFIX/bin" 2>/dev/null || echo none)")
for b in "${BINS[@]}"; do
    if [ ! -f "$tmp/$b" ] && [ -f "$PREFIX/releases/$cur/$b" ]; then
        cp --no-dereference -- "$PREFIX/releases/$cur/$b" "$tmp/$b"
    fi
done
rm -f "$tmp/SHA256SUMS"
[ "$TEST" = 1 ] || chown -R root:root "$tmp"
chmod 0755 "$tmp"/*
rel="$PREFIX/releases/$REV"
if [ -d "$rel" ]; then
    [ "$cur" = "$REV" ] && { echo "release $REV is installed and current already"; }
    rm -rf "$rel.old"; mv -T "$rel" "$rel.old"
fi
mv -T "$tmp" "$rel"
trap - EXIT
chmod 0755 "$rel"
rm -rf "$rel.old"
if [ "$cur" != "$REV" ] && [ "$cur" != none ]; then printf '%s\n' "$cur" > "$PREFIX/previous"; fi
flip "$REV"
echo "installed $rel (${names[*]}); $PREFIX/bin -> releases/$REV"

# Prune: the KEEP newest releases, the current and the previous one stay.
prev=$(cat "$PREFIX/previous" 2>/dev/null || true)
mapfile -t all < <(ls -1t "$PREFIX/releases")
n=0
for r in "${all[@]}"; do
    n=$((n + 1))
    [ "$r" = "$REV" ] || [ "$r" = "$prev" ] || [ "$n" -le "$KEEP" ] && continue
    rm -rf -- "${PREFIX:?}/releases/$r"
    echo "pruned release $r"
done

# The user's PATH entries (as the user: nothing in the home dir is created or deleted as root).
as_user() { if [ "$TEST" = 1 ]; then "$@"; else runuser -u "$USER_NAME" -- "$@"; fi; }
as_user mkdir -p "$USER_HOME/.local/bin"
for b in "${LINKS[@]}"; do
    as_user ln -sfn "$PREFIX/bin/$b" "$USER_HOME/.local/bin/$b"
done
for b in "${STALE[@]}"; do
    f="$USER_HOME/.local/bin/$b"
    if [ -f "$f" ] && [ ! -L "$f" ]; then as_user rm -f -- "$f"; echo "removed the old $f"; fi
done
echo "~/.local/bin/pvault and pvault-picker -> $PREFIX/bin (the CLI and the fill keybind)"

cat <<EOF

Next, as $USER_NAME:  systemctl --user daemon-reload && systemctl --user restart pvault-daemon
Rollback:  ssh <build host> cat …/scripts/install-desktop-root.sh | sudo bash -s -- --rollback
           (points $PREFIX/bin back at releases/${prev:-<none>}; then restart the daemon)
EOF
