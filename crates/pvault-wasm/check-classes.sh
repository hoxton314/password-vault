#!/bin/sh
# Checks which client classes a wasm-bindgen JS glue exports (D38, defence in depth): the web
# viewer's WASM (`--no-default-features --features web`) must not hold the extension's write-capable
# classes (nor `pasteToNote`: the viewer writes no items, D38), and the extension's (the defaults) must not hold the viewer's.
#
#   crates/pvault-wasm/check-classes.sh viewer    <dir>/pvault_wasm.js
#   crates/pvault-wasm/check-classes.sh extension <dir>/pvault_wasm.js
#
# Matches whole identifiers in the glue (`Enrolment` doesn't match `WebEnrolment`).
set -eu

[ $# -eq 2 ] || { echo "usage: $0 viewer|extension <pvault_wasm.js>" >&2; exit 2; }
glue=$2
[ -f "$glue" ] || { echo "$glue: no such file" >&2; exit 1; }

case "$1" in
    viewer) want="WebEnrolment WebLogin WebSession"; forbidden="Enrolment VaultSession pasteToNote" ;;
    extension) want="Enrolment VaultSession"; forbidden="WebEnrolment WebLogin WebSession" ;;
    *) echo "usage: $0 viewer|extension <pvault_wasm.js>" >&2; exit 2 ;;
esac

status=0
for c in $want; do
    if ! grep -q -E "^export class $c( |\{)" "$glue"; then
        echo "$glue: the $1 build doesn't export class $c" >&2
        status=1
    fi
done
for c in $forbidden; do
    if grep -q -w -F "$c" "$glue"; then
        echo "$glue: the $1 build names $c (it must not hold that class, D38)" >&2
        status=1
    fi
done
[ "$status" = 0 ] && echo "$glue: $1 classes only"
exit "$status"
