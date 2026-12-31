#!/bin/bash
# Use the actual patched functions with a deterministic PMD. No NIC or root.
set -euo pipefail
src=${1:?usage: bash check-batch.sh path/to/suricata-8.0.9/src/source-dpdk.c}
dir=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT

awk '
    /^\/\* One page per isolated/ {copy=1}
    /^#define BURST_SIZE/ {copy=0}
    /^\/\* GFW idle policy/ {copy=1; print "#define GFW_TEST_IDLE"}
    /^\/\* GFW worker registration/ {copy=0}
    /^static inline void DPDKFreeMbufArray\(/ {copy=1}
    /^static void DevicePostStartPMDSpecificActions/ {copy=0}
    /^\/\* Any accepted prefix/ {copy=1}
    /^static void DPDKReleasePacket\(/ {finish=1; print "#include \"mbuf-test.h\""}
    copy {print}
    finish && /^}/ {exit}
' "$src" > "$tmp/gfw-test.inc"

# Reuse the v2 contract harness. Only the 8.x mock packet needs a flags field.
sed 's/unsigned drop;/unsigned drop, flags;/;s/int main(void)/static int batch_tests(void)/' \
    "$dir/../test-batch.c" > "$tmp/test.c"
cat >> "$tmp/test.c" <<'C'

int main(void)
{
    assert(batch_tests() == 0);
    if (!gfw_credits)
        return 0;
    struct rte_mbuf mb[3] = { 0 };
    DPDKThreadVars owner = { .out_port_id = 1, .queue_id = 1 };
    gfw_batch = &owner;
    unsigned sent = sends;
    uint64_t e = gfw_credits[97], d = gfw_credits[193];
    Packet a = { { DPDK_COPY_MODE_IPS, 1, 1, &mb[0] }, 0, PKT_STREAM_MODIFIED };
    DPDKReleasePacket(&a);
    assert(owner.tx_count == 1 && written == 1);
    Packet b = { { DPDK_COPY_MODE_IPS, 1, 1, &mb[1] }, 0, PKT_STREAM_MODIFIED | PKT_ZERO_COPY };
    DPDKReleasePacket(&b);
    assert(owner.tx_count == 2 && written == 1);
    shared = &mb[2];
    Packet c = { { DPDK_COPY_MODE_IPS, 1, 1, shared }, 0, PKT_STREAM_MODIFIED };
    DPDKReleasePacket(&c);
    assert(owner.tx_count == 2 && written == 1 && mb[2].consumed == 2);
    assert(gfw_credits[97] == e + 1 && gfw_credits[193] == d);
    Packet null_packet = { { DPDK_COPY_MODE_IPS, 1, 1, NULL }, 1, 0 };
    DPDKReleasePacket(&null_packet);
    assert(gfw_credits[193] == d && owner.tx_count == 2 && sends == sent);
    GFWFlushTx(&owner);
    assert(mb[0].consumed == 1 && mb[1].consumed == 1 && sends == sent + 1);
    return 0;
}
C

"${CC:-cc}" -std=gnu11 -O1 -g -Wall -Werror -pthread -fsanitize=address,undefined \
    -I"$tmp" -I"$dir" "$tmp/test.c" -o "$tmp/check"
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
awk '/^static void HandleShutdown\(/ || /^void DPDKCloseDevice\(/ {copy=1}
     copy {print}
     /^}/ {copy=0}' "$src" "$(dirname "$src")/util-dpdk.c" > "$tmp/gfw-stop.inc"
"${CC:-cc}" -std=gnu11 -O1 -g -Wall -Werror -fsanitize=address,undefined \
    -I"$tmp" "$dir/shutdown-test.c" -o "$tmp/shutdown"
unset TEST_FAIL_STOP TEST_FAIL_CLOSE
"$tmp/shutdown"
rc=0
TEST_FAIL_STOP=1 "$tmp/shutdown" || rc=$?
[[ $rc == 61 ]]
rc=0
TEST_FAIL_CLOSE=1 "$tmp/shutdown" || rc=$?
[[ $rc == 61 ]]
echo 'PASS 8.0.9 modified/shared mbufs, DPDK batch ownership, partial TX, counters, timeout, stop, access mode'
