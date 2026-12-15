# shellcheck shell=sh
# Machine-local settings for the dev and build scripts (POSIX sh and bash). `local_setting KEY` prints
# the value of KEY from the environment, else from the file named by PVAULT_LOCAL_ENV, else from the
# gitignored local.env at the repo root (see local.env.example). The file is read, never sourced.
# Source this file after setting REPO.
local_setting() {
    case "$1" in *[!A-Z0-9_]*|'') return 1 ;; esac
    eval "_ls_v=\${$1:-}"
    _ls_f=${PVAULT_LOCAL_ENV:-${REPO:?}/local.env}
    if [ -z "$_ls_v" ] && [ -r "$_ls_f" ]; then
        _ls_v=$(sed -n -E "s/^[[:space:]]*$1=(.*[^[:space:]])[[:space:]]*\$/\1/p" "$_ls_f" | tail -n 1)
    fi
    printf '%s' "$_ls_v"
}

# default_target_dir <name>: $PVAULT_TARGET_ROOT/<name> when that root is set and writable (keeps
# build output off a small root disk), else nothing (cargo's default <repo>/target).
default_target_dir() {
    _ls_root=$(local_setting PVAULT_TARGET_ROOT)
    if [ -n "$_ls_root" ] && [ -d "$_ls_root" ] && [ -w "$_ls_root" ]; then printf '%s/%s' "$_ls_root" "$1"; fi
}
