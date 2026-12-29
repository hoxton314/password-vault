#!/bin/bash
# Runs in the Mac desktop session. Retry offline devices and renew before day seven.
set -euo pipefail
umask 077
root=$HOME/pvault-dev/push
trap 'echo $? > "$root/result"' EXIT
source "$HOME/hoxc-apple/src/apple/scripts/lib.sh"
: "${TEAM:?missing hoxc team}"
export PATH="$HOME/pvault-dev/tools/xcodegen/bin:$HOME/.cargo/bin:$PATH"
export CARGO_TARGET_DIR="$root/target" CARGO_BUILD_JOBS=5 PVAULT_PROFILE="$root/src/deploy/profile.env"
cd "$root/src/apps/ios"
# Reuse the Mac's existing host tool only for the locked UniFFI version.
version=$(awk '/^name = "uniffi"$/ { getline; gsub(/"/, "", $3); print $3 }' ../../Cargo.lock)
for tool in "$HOME"/pvault-dev/tools/uniffi-bindgen-*; do
    if [[ -x $tool && $("$tool" --version) == "uniffi-bindgen $version" ]]; then
        export UNIFFI_BINDGEN=$tool
        break
    fi
done
rev=$(cat ../../revision)
dd=$root/DerivedData
built=0
bundle="$(sed -n 's/^PVAULT_APP_ID=//p' "$PVAULT_PROFILE").personal"
[[ $bundle != .personal ]] || exit 1
# Xcode otherwise reuses the expiring profile. Keep a backup of this app's profile.
retire_expiring() {
    local file expiry plist="$root/profile.plist"
    for file in "$HOME/Library/Developer/Xcode/UserData/Provisioning Profiles/"*.mobileprovision; do
        [[ -f $file ]] || continue
        security cms -D -i "$file" > "$plist" 2>/dev/null || continue
        [[ $(plutil -extract Entitlements.application-identifier raw -o - "$plist") == "$TEAM.$bundle" ]] || continue
        expiry=$(plutil -extract ExpirationDate raw -o - "$plist")
        if (( $(date -ju -f '%Y-%m-%dT%H:%M:%SZ' "$expiry" +%s) <= $(date +%s) + 172800 )); then
            mv "$file" "$root/expired.mobileprovision"
        fi
    done
    rm -f "$plist"
}
deploy() {
    local name=$1 id="" pair app ent expiry
    for pair in $DEVICES; do
        if [[ ${pair%%=*} == "$name" ]]; then id=${pair#*=}; fi
    done
    [[ -n $id ]] || { echo "Missing $name in hoxc config"; exit 2; }
    if [[ -s $root/$name.until && $root/$name.until -nt ../../revision ]] &&
        (( $(cat "$root/$name.until") > $(date +%s) + 172800 )); then return 0; fi
    if locked || ! reached "$id"; then
        say "$name pending (Mac locked or device offline)"
        pending=3
        return 0
    fi
    if (( !built )); then
        say "Building $rev"
        scripts/build-rust.sh > "$root/build.log" 2>&1 || { tail -15 "$root/build.log"; exit 1; }
        if grep -q 'PLACEHOLDER' "$root/build.log"; then echo "Missing profile"; exit 1; fi
        grep -qx dev_server=0 Rust/build-info.txt
        printf 'PVAULT_BUILD_COMMIT = %s\n' "$rev" > Rust/BuildInfo.xcconfig
        ruby scripts/personal.rb
        xcodegen generate --spec personal.yml
        built=1
    fi
    if locked; then exit 5; fi
    account
    retire_expiring
    say "Signing for $name"
    limited 1800 caffeinate -d xcodebuild -project PasswordVault.xcodeproj -scheme PasswordVault \
        -configuration Release -derivedDataPath "$dd" -destination "id=$id" \
        "DEVELOPMENT_TEAM=$TEAM" -allowProvisioningUpdates -allowProvisioningDeviceRegistration build \
        > "$root/$name.log" 2>&1 || { grep -E 'error:|errSec' "$root/$name.log" | head -15; exit 1; }
    app="$dd/Build/Products/Release-iphoneos/PasswordVault.app"
    codesign --verify --deep --strict "$app"
    # Leave Xcode's incremental build output untouched when re-signing.
    local staging
    staging=$(mktemp -d "$root/install.XXXXXXXX")
    ditto "$app" "$staging/PasswordVault.app"
    app="$staging/PasswordVault.app"
    ent=$root/signed.plist
    codesign -d --entitlements :- "$app" > "$ent" 2>/dev/null
    plutil -lint "$ent"
    [[ $(plutil -extract application-identifier raw -o - "$ent") == "$TEAM.$bundle" ]] || exit 1
    # Personal Team injects get-task-allow even for Release. Sign with the same
    # development identity, dropping the optional debugger entitlement.
    if /usr/libexec/PlistBuddy -c 'Print :get-task-allow' "$ent" >/dev/null 2>&1; then
        local identity
        codesign -d --extract-certificates="$root/cert" "$app" 2>/dev/null
        identity=$(shasum -a 1 "$root/cert0" | cut -d' ' -f1)
        plutil -remove get-task-allow "$ent"
        codesign --force --sign "$identity" --entitlements "$ent" --generate-entitlement-der "$app"
    fi
    codesign --verify --deep --strict "$app"
    codesign -d --entitlements :- "$app" > "$ent" 2>/dev/null
    plutil -lint "$ent"
    [[ $(plutil -extract application-identifier raw -o - "$ent") == "$TEAM.$bundle" ]] || exit 1
    if /usr/libexec/PlistBuddy -c 'Print :get-task-allow' "$ent" >/dev/null 2>&1; then
        echo "Unsafe signing entitlements"
        exit 1
    fi
    [[ $(plutil -extract PvaultBuildCommit raw -o - "$app/Info.plist") == "$rev" ]] || exit 1
    [[ ! -d $app/PlugIns ]] || exit 1
    expiry=$(security cms -D -i "$app/embedded.mobileprovision" | plutil -extract ExpirationDate raw -o - -)
    xcrun devicectl device install app --device "$id" --timeout 900 "$app"
    date -ju -f '%Y-%m-%dT%H:%M:%SZ' "$expiry" +%s > "$root/$name.until"
    rm -rf "$staging"
    say "Installed $rev on $name until $expiry"
}
pending=0
while read -r device; do deploy "$device" </dev/null; done < "$root/devices"
exit "$pending"
