#!/bin/bash
# Linux lab image with nft, iproute2, ethtool, Python, Suricata NFQ and VPP.
# No production volumes, devices, network or credentials.
set -euo pipefail
cd "$(dirname "$0")/../../.."
image=${GFW_AUDIT_IMAGE:?Specify the offline Linux image}
dbimage=clickhouse/clickhouse-server:25.8
arch=$(docker image inspect "$image" --format '{{.Architecture}}')
test "$arch" = "$(docker image inspect "$dbimage" --format '{{.Architecture}}')"
lab=$(mktemp -d)
db=
cleanup(){
 if [ -n "$db" ];then docker stop -t 2 "$db" >/dev/null || true;fi
 rm -rf "$lab"
}
trap cleanup EXIT
q=scripts/qualification/dataplane
cp "$q/audit.sh" "$q/audit.py" "$lab"
GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go test -c -o "$lab/audit.test" "./$q"
for path in ${GFW_AUDIT_PATHS:-linux vpp dpdk};do
 echo "path=$path"
 db=$(docker run --network none --sysctl net.ipv4.ip_forward=1 -d --rm "$dbimage")
 for i in {1..50};do
  if docker exec "$db" clickhouse-client -q 'SELECT 1' >/dev/null 2>&1;then break;fi
  sleep .3
 done
 docker exec "$db" clickhouse-client -q 'SELECT version()'
 docker run --rm --network "container:$db" --cpus=3 --memory=1g \
   --cap-add=NET_ADMIN --cap-add=SYS_ADMIN --cap-add=NET_RAW \
   -e GFW_AUDIT_LAB=isolated -v "$lab:/lab:ro" \
   --entrypoint /bin/bash "$image" /lab/audit.sh "$path"
 docker stop -t 2 "$db" >/dev/null
 db=
done
