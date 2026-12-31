#!/bin/sh
# Apply only to a Suricata 7.0.3 source tree before running make.
set -eu
if [ "$#" != 1 ] || [ ! -f "$1/src/source-nfq.c" ]; then
    echo "usage: $0 /path/to/suricata-7.0.3" >&2
    exit 2
fi
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$1"
tmp=$(mktemp -d ./src/.gfw-ips.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
if grep -q '^#include "gfw-nfq-worker.h"' src/source-nfq.c; then
    patch -f -R -F0 -p1 -o "$tmp/original" < "$here/source-nfq.patch"
else
    patch -f -F0 -p1 -o "$tmp/patched" < "$here/source-nfq.patch"
fi
for f in gfw-nfq-ring.h gfw-nfq-worker.h; do
    install -m 0644 "$here/$f" "$tmp/$f"
    mv "$tmp/$f" "src/$f"
done
if [ -f "$tmp/patched" ]; then
    mv "$tmp/patched" src/source-nfq.c
fi
echo "Suricata NFQ GFW_IPS_SHARED support prepared. Rebuild before use."
