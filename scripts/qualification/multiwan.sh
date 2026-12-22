#!/bin/sh
# The container has no uplink. Both providers and the LAN are synthetic.
set -eu
cd "$(dirname "$0")/../.."
arch=${GFW_LAB_ARCH:-$(go env GOARCH)}
case "$arch" in arm64|amd64) ;; *) exit 2;; esac
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go test -c ./internal/agent -o "$dir/agent.test"
docker run --rm --platform "linux/$arch" --network none \
  --sysctl net.ipv4.ip_forward=1 --cap-add NET_ADMIN --cap-add SYS_ADMIN \
  -e GFW_WAN_LAB=1 -v "$dir:/lab:ro" ubuntu:26.04 \
  /lab/agent.test -test.run '^TestWANIsolated$' -test.v -test.timeout=30s
