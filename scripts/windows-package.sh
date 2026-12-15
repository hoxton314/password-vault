#!/usr/bin/env bash
# Builds the Windows binaries of Password Vault (x86_64-pc-windows-gnullvm, llvm-mingw) and packs
# them with the install scripts into dist/windows/PasswordVault-<git describe>-x86_64.zip.
#
#   scripts/windows-package.sh            # debug build (default: the shared target dir is tight)
#   scripts/windows-package.sh --release  # release build (a second profile: check disk first)
#   scripts/windows-package.sh --tests    # instead: the Windows-only test executables of pvault-win
#                                         # and pvault-winsvc in PasswordVault-tests-<ver>.zip
#
# Run as an unprivileged user on a Linux build host. Needs a shell file that puts llvm-mingw on PATH
# and sets WINTARGET (PVAULT_WIN_ENV_SH in local.env) and the rustup target. CARGO_TARGET_DIR
# defaults to $PVAULT_TARGET_ROOT/win-main/target, else <repo>/target. The zip holds: pvault-desktop.exe, pvault-winsvc.exe, pvault.exe,
# pvault-nm-host.exe (stripped), install.ps1, uninstall.ps1, README-windows.txt, SHA256SUMS, and
# any non-OS DLL the exes import (normally none; the script lists every imported DLL).
set -euo pipefail

PROFILE=debug
CARGO_PROFILE_ARGS=()
case "${1:-}" in
  "") ;;
  --release) PROFILE=release; CARGO_PROFILE_ARGS=(--release) ;;
  --tests) PROFILE=tests ;;
  *) echo "usage: $0 [--release | --tests]" >&2; exit 2 ;;
esac

REPO=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
# shellcheck source=lib/local-env.sh
. "$REPO/scripts/lib/local-env.sh"
ENV_SH=$(local_setting PVAULT_WIN_ENV_SH)
[ -n "$ENV_SH" ] || { echo "set PVAULT_WIN_ENV_SH (local.env) to the llvm-mingw env file" >&2; exit 2; }
# shellcheck source=/dev/null
. "$ENV_SH"
: "${WINTARGET:?env.sh did not set WINTARGET}"
: "${CARGO_TARGET_DIR:=$(default_target_dir win-main/target)}"
: "${CARGO_TARGET_DIR:=$REPO/target}"
export CARGO_TARGET_DIR
LLVM_MINGW=$(dirname "$(dirname "$(command -v x86_64-w64-mingw32-clang)")")
MINGW_DLL_DIR="$LLVM_MINGW/x86_64-w64-mingw32/bin"

DISK=$(local_setting PVAULT_DISK_CHECK)
used=$(df --output=pcent "${DISK:-$(dirname "$CARGO_TARGET_DIR")}" 2>/dev/null | tail -1 | tr -dc 0-9)
if [ "${used:-0}" -gt 85 ]; then
  echo "${DISK:-the target disk} is ${used}% full (limit 85%): not building." >&2
  exit 1
fi

cd "$REPO"
if [ "$PROFILE" = tests ]; then
  # Test executables (debug). Run them on Windows from a terminal; see the Phase 9 handoff.
  OUT_DIR="$REPO/dist/windows"; mkdir -p "$OUT_DIR"
  STAGE=$(mktemp -d "$OUT_DIR/.stage-XXXXXX"); trap 'rm -rf "$STAGE"' EXIT
  cargo test --locked --target "$WINTARGET" -p pvault-win -p pvault-winsvc --no-run \
      --message-format=json 2>/dev/null \
    | python3 -I -c 'import json,sys
for l in sys.stdin:
    try: m=json.loads(l)
    except ValueError: continue
    if m.get("reason")=="compiler-artifact" and m.get("executable") and m["profile"]["test"]:
        print(m["target"]["name"].replace("-","_"), m["executable"])' \
    | while read -r name exe; do cp "$exe" "$STAGE/test-$name.exe"; done
  (cd "$STAGE" && sha256sum -- * > SHA256SUMS)
  ZIP="$OUT_DIR/PasswordVault-tests-$(git describe --tags --always --dirty)-x86_64.zip"
  rm -f "$ZIP"
  python3 -I -c 'import os,sys,zipfile
st,out=sys.argv[1],sys.argv[2]
with zipfile.ZipFile(out,"w",zipfile.ZIP_DEFLATED,compresslevel=9) as z:
    [z.write(os.path.join(st,n),arcname="PasswordVault-tests/"+n) for n in sorted(os.listdir(st))]' "$STAGE" "$ZIP"
  echo "Wrote $ZIP ($(du -h "$ZIP" | cut -f1)); SHA-256 $(sha256sum "$ZIP" | cut -d' ' -f1)"
  exit 0
fi
cargo build --locked --target "$WINTARGET" "${CARGO_PROFILE_ARGS[@]}" \
  -p pvault-winsvc -p pvault-desktop -p pvault-cli -p pvault-nm-host
# Owner diagnostic (not installed): TPM timings and whether wrong PINs are lockout-counted.
cargo build --locked --target "$WINTARGET" "${CARGO_PROFILE_ARGS[@]}" -p pvault-win --example tpm-check

BIN="$CARGO_TARGET_DIR/$WINTARGET/$PROFILE"
EXES=(pvault-desktop.exe pvault-winsvc.exe pvault.exe pvault-nm-host.exe)
VERSION=$(git describe --tags --always --dirty)
[ "$PROFILE" = release ] || VERSION="$VERSION-debug"
OUT_DIR="$REPO/dist/windows"
STAGE="$OUT_DIR/.stage-$$"
mkdir -p "$OUT_DIR"
rm -rf "$STAGE"
mkdir -p "$STAGE"
trap 'rm -rf "$STAGE"' EXIT

for exe in "${EXES[@]}"; do
  llvm-strip --strip-all -o "$STAGE/$exe" "$BIN/$exe"
done
llvm-strip --strip-all -o "$STAGE/tpm-check.exe" "$BIN/examples/tpm-check.exe"

# Imported DLLs. Anything that is one of llvm-mingw's runtime DLLs (libunwind, libc++,
# libwinpthread, ...) is not part of Windows and has to ship next to the exes.
echo "Imported DLLs:"
declare -A shipped=()
for exe in "${EXES[@]}"; do
  dlls=$(llvm-objdump -p "$STAGE/$exe" | sed -n 's/^ *DLL Name: *//p' | sort -fu)
  echo "  $exe: $(echo "$dlls" | tr '\n' ' ')"
  while read -r dll; do
    [ -n "$dll" ] || continue
    for cand in "$MINGW_DLL_DIR"/*.dll; do
      if [ "${cand##*/}" = "$dll" ] || [ "$(echo "${cand##*/}" | tr A-Z a-z)" = "$(echo "$dll" | tr A-Z a-z)" ]; then
        shipped[$dll]="$cand"
      fi
    done
  done <<< "$dlls"
done
for dll in "${!shipped[@]}"; do
  echo "  shipping non-OS DLL: $dll"
  cp "${shipped[$dll]}" "$STAGE/$dll"
done
[ ${#shipped[@]} -gt 0 ] || echo "  (all are Windows system DLLs; nothing extra to ship)"

cp "$REPO/scripts/windows/install.ps1" "$STAGE/"
# The native-messaging host name = the deployment profile's PVAULT_APP_ID (as compiled into
# pvault-nm-host.exe; crates/pvault-core/build.rs).
APP_ID=${PVAULT_APP_ID:-}
PROFILE_FILE=${PVAULT_PROFILE:-$REPO/deploy/profile.env}
if [ -z "$APP_ID" ] && [ -r "$PROFILE_FILE" ]; then
  APP_ID=$(sed -n -E 's/^[[:space:]]*PVAULT_APP_ID=([A-Za-z0-9_.]+)[[:space:]]*$/\1/p' "$PROFILE_FILE" | tail -n 1)
fi
APP_ID=${APP_ID:-org.example.pvault}
sed "s/@HOST_NAME@/$APP_ID/g" "$REPO/scripts/windows/uninstall.ps1" > "$STAGE/uninstall.ps1"
# Windows tools (Notepad, PowerShell 5.1) are happiest with CRLF text files.
sed 's/$/\r/' "$REPO/scripts/windows/README-windows.txt" > "$STAGE/README-windows.txt"
(cd "$STAGE" && sha256sum -- * > SHA256SUMS)

ZIP="$OUT_DIR/PasswordVault-$VERSION-x86_64.zip"
rm -f "$ZIP"
python3 -I - "$STAGE" "$ZIP" <<'PY'
import os, sys, zipfile
stage, out = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
    for name in sorted(os.listdir(stage)):
        z.write(os.path.join(stage, name), arcname="PasswordVault/" + name)
PY
echo
echo "Wrote $ZIP ($(du -h "$ZIP" | cut -f1))"
echo "SHA-256 of the zip: $(sha256sum "$ZIP" | cut -d' ' -f1)"
