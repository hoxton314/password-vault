#!/usr/bin/env bash
# D55: the weekly rebuild + re-sign + re-install of the development build on the owner's iPhone,
# over Wi-Fi from the Mac, so the development profile and the install never lapse.
#
# OWNER STEP (README "h"). This file and weekly.plist.in (a template) are in the repo only;
# nothing installs them. Run it by hand first (`--dry-run`, then for real), then load the plist.
#
#   rebuild-install.sh [--dry-run]
#
# Configuration: ~/pvault-dev/weekly/config (not in the repo), shell assignments:
#   REPO_URL=https://git.example.com/alice/password-vault.git   # read access (credential helper)
#   BRANCH=master
#   DEVICE=<the iPhone's UDID or name, from `xcrun devicectl list devices`>
#   TEAM_ID=<Apple Team ID>                    # written to Config/Local.xcconfig
#   BUNDLE_PREFIX=org.example.pvault           # optional: the profile's PVAULT_APP_ID
#   PUSHOVER_ENV=$HOME/pvault-dev/weekly/pushover.env   # optional: PUSHOVER_TOKEN / PUSHOVER_USER
#
# It signs with the owner's development identity (that is its job: `-allowProvisioningUpdates`
# with the owner's Xcode account). Agents and CI never run it.
set -euo pipefail
DRY=0
[ "${1:-}" = "--dry-run" ] && DRY=1
BASE="$HOME/pvault-dev/weekly"
CONF="$BASE/config"
LOG_DIR="$BASE/logs"
mkdir -p "$LOG_DIR"
LOG="$LOG_DIR/$(date +%Y%m%d-%H%M%S).log"
exec > >(tee -a "$LOG") 2>&1
# shellcheck source=/dev/null
[ -f "$CONF" ] && . "$CONF"
: "${REPO_URL:?set REPO_URL in $CONF}" "${DEVICE:?set DEVICE in $CONF}" "${TEAM_ID:?set TEAM_ID in $CONF}"
BRANCH="${BRANCH:-master}"
BUNDLE_PREFIX="${BUNDLE_PREFIX:-${PVAULT_APP_ID:-org.example.pvault}}"
SRC="$BASE/repo"
DD="$BASE/DerivedData"
export PATH="$HOME/.cargo/bin:$HOME/pvault-dev/tools/xcodegen/bin:/usr/bin:/bin:/usr/sbin:/sbin"
export RUSTUP_TOOLCHAIN=1.100.0 IPHONEOS_DEPLOYMENT_TARGET=17.0 CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=4
export CARGO_TARGET_DIR="$BASE/target"

notify() {
    local title="$1" msg="$2" prio="${3:-0}"
    echo "$title: $msg"
    [ "$DRY" = 1 ] && return 0
    [ -n "${PUSHOVER_ENV:-}" ] && [ -f "$PUSHOVER_ENV" ] || return 0
    # shellcheck source=/dev/null
    (. "$PUSHOVER_ENV"; curl -s --form-string "token=$PUSHOVER_TOKEN" --form-string "user=$PUSHOVER_USER" \
        --form-string "title=$title" --form-string "message=$msg" --form-string "priority=$prio" \
        https://api.pushover.net/1/messages.json >/dev/null) || true
}
fail() { notify "pvault iOS weekly install FAILED" "$1 (log $LOG)" 1; exit 1; }
trap 'fail "line $LINENO"' ERR

# Don't compete with a CI job or the 05:00 reboot (the plist runs it on Sunday 03:30).
FREE_GB=$(df -g /System/Volumes/Data | awk 'NR==2 {print $4}')
[ "$FREE_GB" -ge 9 ] || fail "only ${FREE_GB} GB free"

if [ -d "$SRC/.git" ]; then
    git -C "$SRC" fetch --quiet origin "$BRANCH"
    git -C "$SRC" checkout --quiet --detach "origin/$BRANCH"
    git -C "$SRC" clean -fdxq -e apps/ios/Config/Local.xcconfig
else
    git clone --quiet --branch "$BRANCH" "$REPO_URL" "$SRC"
fi
COMMIT=$(git -C "$SRC" rev-parse --short HEAD)
printf 'DEVELOPMENT_TEAM = %s\nPVAULT_BUNDLE_PREFIX = %s\n' "$TEAM_ID" "$BUNDLE_PREFIX" > "$SRC/apps/ios/Config/Local.xcconfig"

nice -n 10 "$SRC/apps/ios/scripts/build-rust.sh"
grep -q '^dev_server=0' "$SRC/apps/ios/Rust/build-info.txt" || fail "dev-server core"
(cd "$SRC/apps/ios" && xcodegen generate --quiet)

nice -n 10 xcodebuild -project "$SRC/apps/ios/PasswordVault.xcodeproj" -scheme PasswordVault \
    -configuration Release -destination 'generic/platform=iOS' -derivedDataPath "$DD" \
    -allowProvisioningUpdates build
APP="$DD/Build/Products/Release-iphoneos/PasswordVault.app"
[ -d "$APP" ] || fail "no app built"
codesign -dv "$APP" 2>&1 | grep -E 'TeamIdentifier|Authority' || true

# TM-R49 (review P78A-4): never install a build a paired Mac could attach a debugger to. Every
# signed bundle (the app and each extension) must lack `get-task-allow` or have it false.
ENT="$BASE/entitlements.plist"
for B in "$APP" "$APP"/PlugIns/*.appex; do
    [ -d "$B" ] || continue
    codesign -d --entitlements :- "$B" > "$ENT" 2>/dev/null || fail "can't read the entitlements of ${B##*/}"
    GTA="$(/usr/libexec/PlistBuddy -c 'Print :get-task-allow' "$ENT" 2>/dev/null || echo absent)"
    echo "${B##*/}: get-task-allow = $GTA"
    [ "$GTA" = true ] && fail "${B##*/} is signed with get-task-allow (TM-R49): not installed"
done
rm -f "$ENT"
# The app shows this hash in Settings → About; it must be the commit just built.
BUILT="$(/usr/libexec/PlistBuddy -c 'Print :PvaultBuildCommit' "$APP/Info.plist" 2>/dev/null || echo unknown)"
echo "PvaultBuildCommit = $BUILT"
case "$BUILT" in "$COMMIT"*) ;; *) fail "the app's build hash ($BUILT) is not $COMMIT" ;; esac

if [ "$DRY" = 1 ]; then
    echo "dry run: would install $APP ($COMMIT) on $DEVICE"
else
    # Over Wi-Fi: the iPhone stays network-paired (D55). Installing over the existing app keeps its
    # keychain items and enrolment (B-1 point 5).
    xcrun devicectl device install app --device "$DEVICE" "$APP"
    notify "pvault iOS weekly install" "installed $COMMIT on $DEVICE"
fi

# Keep the Mac's disk free: DerivedData and the Rust build output go every time.
rm -rf "$DD" "$CARGO_TARGET_DIR" "$SRC/apps/ios/Rust"
find "$LOG_DIR" -name '*.log' -mtime +60 -delete
