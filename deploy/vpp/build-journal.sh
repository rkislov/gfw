#!/bin/bash
# Build against the exact VPP headers on the target. No automatic activation.
set -euo pipefail
src=$(cd "$(dirname "$0")" && pwd)
dst=${1:-gfw_audit_plugin.so}
[[ ! -e $dst && ! -L $dst ]] || { echo "Output exists" >&2; exit 1; }
d=$(mktemp -d)
trap 'rm -f -- "$d/wal-tag.o" "$d/module.so"; rmdir "$d"' EXIT
[[ $(uname -m) == x86_64 ]]
cc -O3 -march=x86-64 -msha -mssse3 -msse4.2 -mno-popcnt -fPIC -c "$src/gfw_wal_tag.c" -o "$d/wal-tag.o"
cc -std=gnu11 -O3 -Wall -fPIC -shared -DGFW_VPP_JOURNAL -I"$src" \
  "$src/gfw_audit.c" "$d/wal-tag.o" -ldl -pthread -o "$d/module.so"
grep -aFq 'GFW journal backend=vpp' "$d/module.so"
if grep -aEq 'vpp\.sock|gfw test-flow-replay|gfw test-identity' "$d/module.so"; then exit 1; fi
install -m 0755 "$d/module.so" "$dst"
sha256sum "$dst"
