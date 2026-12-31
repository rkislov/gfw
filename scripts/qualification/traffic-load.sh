#!/usr/bin/env bash
set -eu
d=$(mktemp -d)
image=clickhouse/clickhouse-server:25.8
id=
trap 'if [ -n "$id" ];then docker stop "$id" >/dev/null;fi; rm -rf "$d"' EXIT
arch=$(docker image inspect "$image" --format '{{.Architecture}}')
GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go test -tags gfwload -c -o "$d/load.test" ./internal/server
id=$(docker run -d --rm --network none --cpus=4 -v "$d/load.test:/load.test:ro" "$image")
for n in {1..30}; do
 if docker exec "$id" clickhouse-client -q 'SELECT version()' 2>/dev/null; then break; fi
 sleep 1
done
ok=0
docker exec -e "GFW_LAB_QUEUE_MODE=${GFW_LAB_QUEUE_MODE:-}" -e "GFW_TEST_LONG=${GFW_TEST_LONG:-0}" -e "GFW_TEST_OUTAGE=${GFW_TEST_OUTAGE:-0}" "$id" /load.test -test.run '^TestTrafficLoad$' -test.v || ok=1
result=$(docker exec "$id" clickhouse-client -q "SELECT count(), uniqExact(event_id), countIf(kind='rule' AND rule='lanToInet' AND dport=443 AND bytes=1440), countIf(kind='new'), countIf(kind='update'), countIf(kind='destroy') FROM gfw_traffic_v1")
echo "$result"
if [ "${GFW_TEST_LONG:-0}" = 1 ];then
 test "$result" = $'7500000\t7500000\t5250000\t750000\t750000\t750000'
else
 test "$result" = $'2000000\t2000000\t1400000\t200000\t200000\t200000'
fi
exit "$ok"
