#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
dir=$(mktemp -d)
db=
cleanup(){
 if [ -n "$db" ];then docker stop -t 2 "$db" >/dev/null || true;fi
 rm -rf "$dir"
}
trap cleanup EXIT
image=clickhouse/clickhouse-server:25.8
arch=$(docker image inspect "$image" --format '{{.Architecture}}')
GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go test -tags gfwload -c -o "$dir/audit.test" ./internal/traffic
db=$(docker run --network none --cpus=4 --memory=3g -v "$dir:/lab:ro" -d --rm "$image")
for i in {1..50};do
 if docker exec "$db" clickhouse-client -q 'SELECT version()' 2>/dev/null;then break;fi
 sleep .3
done
docker exec -e GFW_AUDIT_TARGETS="${GFW_AUDIT_TARGETS:-0}" -e GFW_AUDIT_CONTINUOUS="${GFW_AUDIT_CONTINUOUS:-0}" -e GFW_AUDIT_COMPRESS_TIME="${GFW_AUDIT_COMPRESS_TIME:-0}" -e GFW_AUDIT_OUTAGE_SECONDS="${GFW_AUDIT_OUTAGE_SECONDS:-0}" -e GFW_AUDIT_RATE_MATRIX="${GFW_AUDIT_RATE_MATRIX:-0}" -e GFW_TEST_NATIVE_PORT="${GFW_TEST_NATIVE_PORT:-}" -e GFW_PACKET_WAL="${GFW_PACKET_WAL:-sqlite}" -e GFW_AUDIT_BATCH="${GFW_AUDIT_BATCH:-2048}" -e GFW_AUDIT_RATE=isolated "$db" /lab/audit.test -test.timeout 65m -test.run '^Test(AuditLoad|HandoffState|HandoffLedger|HandoffDropCounters)$' -test.v
