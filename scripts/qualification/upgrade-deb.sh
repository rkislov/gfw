#!/bin/sh
# Offline Ubuntu image must already contain the GFW dependencies and python3.
set -eu
cd "$(dirname "$0")/../.."
image=${GFW_UPGRADE_IMAGE:-gfw-upgrade39}
arch=$(docker image inspect "$image" --format '{{.Architecture}}')
to=${GFW_TARGET_VERSION:-0.22.7}
deb(){
    printf '%s/gfw_%s-1.ubuntu26.04_%s.deb' "$1" "$2" "$arch"
}
new=$(deb "$PWD/dist/v$to" "$to")
test -s "$new"
lab(){
    docker run --rm --network none --tmpfs /state -e GFW_QUALIFICATION_LAB=1 \
        -v "$new:/new.deb:ro" -v "$PWD/scripts/qualification:/tests:ro" "$@"
}
lab "$image" sh -ec '
    test ! -e /var/lib/gfw/identity/identity.db
    dpkg --path-include=/usr/share/doc/gfw/* -i /new.deb
    test -s /usr/share/doc/gfw/dev106.md
    cd /tests
    python3 -B - "$1" <<PY
import runpy,sys
lab = runpy.run_path("upgrade-auth.py")
with lab["controller"](lab["DATA"],sys.argv[1]) as headers:
    lab["login"]("admin","admin","admin",True)
    result = lab["api"]("/readiness",headers=headers)
    states = {c["id"]:c["state"] for c in result["checks"]}
    assert states["admin-password"]=="error" and states["db"]=="ok",states
print("PASS clean installation and password warning")
PY
' sh "$to"
for from in 0.22.6 0.22.7-dev.100 0.22.7-dev.106; do
    old=$(deb "$PWD/dist/v$from" "$from")
    if [ ! -s "$old" ]; then old=$(deb "$PWD/dist" "$from"); fi
    test -s "$old"
    lab -v "$old:/old.deb:ro" "$image" python3 /tests/upgrade-auth.py /old.deb /new.deb --from-version "$from" --to-version "$to"
done
lab -v "$old:/old.deb:ro" "$image" sh -ec '
    plugin=/usr/share/gfw/plugins/gfw-prometheus.deb
    for package in /old.deb /new.deb; do
        dpkg -i "$package"
        dpkg -i "$plugin"
        test "$(dpkg-query -W -f="\${Version}" gfw-prometheus)" = "$(dpkg-deb -f "$package" Version)"
        test -s /usr/lib/systemd/system/gfw-prometheus.service
    done
    dpkg -r gfw-prometheus
    test ! -e /usr/lib/systemd/system/gfw-prometheus.service
    test -x /usr/sbin/gfwd
    echo "PASS Prometheus package upgrade and removal"
'
