#!/bin/bash
# Use the actual patched functions with a deterministic PMD. No NIC or root.
set -euo pipefail
src=${1:?usage: bash check-batch.sh path/to/suricata-7.0.3/src/source-dpdk.c}
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT

awk '
    /^\/\* One page per isolated/ {copy=1}
    /^#define BURST_SIZE/ {copy=0}
    /^\/\* GFW idle policy/ {copy=1; print "#define GFW_TEST_IDLE"}
    /^\/\* GFW worker registration/ {copy=0}
    /^static void DPDKFreeMbufArray\(.*\)$/ {copy=1}
    /^static uint64_t CyclesToMicroseconds\(const uint64_t/ {copy=0}
    /^\/\* Any accepted prefix/ {copy=1}
    /^static void DPDKReleasePacket\(/ {finish=1}
    copy {print}
    finish && /^}/ {exit}
' "$src" > "$tmp/gfw-test.inc"

"${CC:-cc}" -std=gnu11 -O1 -g -Wall -Werror -pthread -fsanitize=address,undefined \
    -I"$tmp" "$(dirname "$0")/test-batch.c" -o "$tmp/check"
unset GFW_IPS_CREDITS
"$tmp/check"
export GFW_IPS_CREDITS="$tmp/ips.credits"
umask 077
dd if=/dev/zero of="$GFW_IPS_CREDITS" bs=4096 count=1 2>/dev/null
chmod 0644 "$GFW_IPS_CREDITS"
reject() {
    local rc=0
    "$tmp/check" || rc=$?
    [[ $rc == 61 ]]
}
reject
chmod 0600 "$GFW_IPS_CREDITS"
"$tmp/check"
# Never reuse a previous run's credits or accept a short mapping.
reject
: > "$GFW_IPS_CREDITS"
reject
echo 'PASS DPDK batch ownership, partial TX, counters, timeout, stop, access mode'
