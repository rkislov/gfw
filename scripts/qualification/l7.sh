#!/bin/sh
# Run only in a disposable, offline Linux container with CAP_NET_ADMIN,
# SYS_ADMIN (netns), NET_BIND_SERVICE (443), SETUID / SETGID, Python 3,
# nDPI 4.2 and a Linux policy.test binary. Enable IPv4 forwarding.
set -eu
test "${GFW_L7_FORWARD:-}" = isolated
ip link set lo up
for side in left right; do
  net=192.0.2
  if [ "$side" = right ]; then net=198.51.100; fi
  ip netns add "$side"
  ip link add "$side" type veth peer name eth0 netns "$side"
  ip addr add "$net.1/24" dev "$side"
  ip link set "$side" up
  ip -n "$side" addr add "$net.2/24" dev eth0
  ip -n "$side" link set eth0 up
  ip -n "$side" route add default via "$net.1"
done
if test "${GFW_PORTAL_LAB:-}" = isolated; then
  exec "$1" -test.run '^TestPortalForward$' -test.v
fi
if test -n "${GFW_L7_PROFILES:-}"; then
  exec "$1" -test.run '^TestL7Profiles$' -test.v
fi
exec "$1" -test.run '^TestL7Forward$' -test.v
