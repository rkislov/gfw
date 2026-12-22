#!/bin/sh
# Exercise real dpkg, encrypted snapshots and rollback with synthetic DEBs.
# Never bind-mount host state or access the host service manager.
set -eu
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/lab"
export CGO_ENABLED=0 GOOS=linux GOARCH=amd64
go build -o "$work/lab/gfw-agent" ./cmd/gfw-agent
go test -c ./internal/update -o "$work/lab/update.test"
cd "$work/lab"
mkdir -p ../pkg/DEBIAN ../pkg/usr/share/gfw
for v in 20 20.1; do
    printf 'Package: gfw\nVersion: 0.22.7~dev.%s-1.ubuntu26.04\nArchitecture: amd64\nMaintainer: GFW lab <lab@example.org>\nDescription: GFW test fixture\n' "$v" >../pkg/DEBIAN/control
    echo "$v" >../pkg/usr/share/gfw/test-version
    if [ "$v" = 20.1 ] && [ "${GFW_SLOW_UPDATE:-0}" = 1 ]; then
        dd if=/dev/zero of=../pkg/usr/share/gfw/payload bs=1048576 count=34
    fi
    dpkg-deb -Znone --root-owner-group --build ../pkg "./0.22.7-dev.$v.deb"
done
docker run -e GFW_SLOW_UPDATE="${GFW_SLOW_UPDATE:-0}" --platform linux/amd64 --network none --rm -i -v "$PWD:/lab:ro" ubuntu:26.04 sh -s <<'LAB'
set -eu
useradd --system -U gfw
mkdir -m 700 /var/lib/gfw /var/lib/gfw-agent /var/lib/gfw-backup /var/lib/gfw-update /run/gfw-update
mkdir -p /etc/gfw/tls
for f in /etc/gfw/agent.env /etc/gfw/vpn-auth.key /etc/gfw/tls/server.crt /etc/gfw/tls/server.key;do echo fixture >"$f";done
install -m 755 /lab/gfw-agent /usr/sbin/gfw-agent
printf '#!/bin/sh\necho systemctl "$@" >> /tmp/units\n' >/usr/bin/systemctl
chmod 755 /usr/bin/systemctl
cp /lab/*.deb /tmp/
dpkg -i /tmp/0.22.7-dev.20.deb
GFW_DPKG_LAB=1 /lab/update.test -test.run '^TestIsolatedPackage$' -test.v
cat /tmp/units
LAB
