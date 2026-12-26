#!/bin/sh
# Use an isolated bridge. No host ports, remote hosts or production services.
set -eu
cd "$(dirname "$0")/../../.."
dir="$PWD/scripts/qualification/proxies"
debs=${GFW_PROXY_DEBS:-"$PWD/dist/v0.22.7-dev.40"}
image=${GFW_PROXY_IMAGE:-gfw-proxy-lab}
net=$(docker network create --internal "gfw-proxy-test-$$")
cleanup(){
    if [ -n "${backend:-}" ]; then docker rm -f "$backend" >/dev/null; fi
    docker network rm "$net" >/dev/null
}
trap cleanup EXIT
backend=$(docker run -v "$dir:/lab:ro" --network "$net" --rm -d "$image" sh -ec '
    mkdir -p /tmp/a /tmp/b/img
    echo FIRST >/tmp/a/index.html
    echo SECOND >/tmp/b/img/index.html
    GFW_QUALIFICATION_LAB=1 python3 /lab/backend.py &
    exec python3 -m http.server 8001 -d /tmp/b')
ip=$(docker inspect -f '{{range.NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$backend")
docker run --network "$net" --rm -e GFW_QUALIFICATION_LAB=1 -e SLOW_TEST -e BACKEND="$ip" \
    -v "$dir:/lab:ro" -v "$debs:/debs:ro" "$image" bash /lab/start.sh
