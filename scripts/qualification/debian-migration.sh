#!/usr/bin/env bash
# Run only disposable, offline Debian. Input is a trusted locally built package,
# its matching cache of distribution dependencies, and a cross-built Go test.
set -euo pipefail
if (( $# != 3 )); then
  echo "Usage: $0 PACKAGE.deb DIRECTORY_WITH_DEPS backup.test" >&2
  exit 2
fi
package=$(realpath "$1")
cache=$(realpath "$2")
backup_test=$(realpath "$3")
[[ -f $package && -d $cache && -f $backup_test ]]
podman run --network none --rm --pull=never --memory=2g --cpus=2 \
  -v "$cache:/cache:ro" -v "$package:/gfw.deb:ro" -v "$backup_test:/backup.test:ro" \
  -i docker.io/library/debian:13-slim bash -se <<'CONTAINER'
set -euo pipefail
export LC_ALL=C DEBIAN_FRONTEND=noninteractive
test "$(cat /etc/debian_version|cut -d. -f1)" = 13
printf '#!/bin/sh\nexit 101\n' >/usr/sbin/policy-rc.d
chmod +x /usr/sbin/policy-rc.d
dpkg-deb -x /gfw.deb /tmp/package
ln -s /tmp/package/usr/share/gfw/plugins /plugins
apt-get -y --no-install-recommends install /cache/*.deb /gfw.deb /plugins/gfw-{frr,haproxy,ndpi,nginx,prometheus,qemu-guest-agent,sd-wan}.deb >/tmp/install.log 2>&1 || { tail -16 /tmp/install.log;exit 1; }
dpkg --audit > /tmp/audit.log
test ! -s /tmp/audit.log
dpkg-query -W -f='${Package} ${Version}\n' 'gfw*' 'netplan.io' 'suricata' 'strongswan-charon'
test -x /usr/lib/ipsec/charon;test -s /etc/gfw/ids/classification.config;test -s /etc/gfw/vpn-auth.key
test -x /usr/sbin/gfwd;test -x /usr/sbin/gfw-agent
mkdir -p /tmp/rehearsal/etc/netplan
printf '%s\n' 'network:' '  version: 2' '  renderer: networkd' '  ethernets:' '    eth0:' '      dhcp4: true' '      dhcp4-overrides: {route-metric: 100}' '    eth1:' '      dhcp4: true' '      dhcp4-overrides: {route-metric: 200}' >/tmp/rehearsal/etc/netplan/10-dhcp.yaml
chmod 600 /tmp/rehearsal/etc/netplan/*.yaml
netplan generate --root-dir /tmp/rehearsal
grep -HE 'Name=|RouteMetric=|DHCP=' /tmp/rehearsal/run/systemd/network/*.network
for file in /usr/share/gfw/plugins/gfw-*.deb;do dpkg-deb -f "$file" Version|grep -q -F '.debian13';done
grep -q -F -- '-network-backend netplan' /usr/lib/systemd/system/gfw-agent.service
for exe in /usr/sbin/ip /usr/sbin/nft /usr/sbin/openvpn /usr/sbin/swanctl /usr/bin/tcpdump /usr/lib/systemd/systemd-networkd /usr/bin/suricata; do
  [[ -x $exe ]] || { echo "missing $exe" >&2; exit 1; }
done
dpkg-deb -x /plugins/gfw-vpp.deb /tmp/plugin
plugin=/tmp/plugin/usr/share/gfw/integrations/vpp
test -s "$plugin/gfw_audit.c"
test -s "$plugin/gfw_acl_index.h"
for header in $(sed -nE 's/^ *#include "(gfw_[a-z0-9_]+\.h)".*/\1/p' "$plugin/"*.[ch] | sort -u); do
  test -s "$plugin/$header" || { echo "missing $header" >&2; exit 1; }
done
test "$(grep -l 'RouteMetric=100' /tmp/rehearsal/run/systemd/network/*.network)" = /tmp/rehearsal/run/systemd/network/10-netplan-eth0.network
test "$(grep -l 'RouteMetric=200' /tmp/rehearsal/run/systemd/network/*.network)" = /tmp/rehearsal/run/systemd/network/10-netplan-eth1.network
/backup.test -test.run '^TestSignedMigrationToNewGateway$' -test.v | tee /tmp/rehearsal.log
grep -q '^--- PASS: TestSignedMigrationToNewGateway ' /tmp/rehearsal.log
echo offline-test-passed
CONTAINER
