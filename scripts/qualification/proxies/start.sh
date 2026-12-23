#!/bin/sh
set -eu
test "${GFW_QUALIFICATION_LAB:-}" = 1
arch=$(dpkg --print-architecture)
dpkg -i /debs/gfw_*${arch}.deb /debs/gfw-*_*.ubuntu26.04_${arch}.deb > /tmp/install 2>&1 || { tail -18 /tmp/install;exit 1; }
systemd-analyze verify gfw-nginx.service gfw-haproxy.service gfw-nginx.socket gfw-haproxy.socket
for e in nginx haproxy;do
 python3 /lab/start.py "$e" &
done
mkdir -m 700 /tmp/test-gfw
chown gfw:gfw /tmp/test-gfw
runuser -u gfw -- /usr/sbin/gfwd -listen 127.0.0.1:19837 -data-dir /tmp/test-gfw &
sleep 2
python3 /lab/test.py
