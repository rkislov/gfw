#!/bin/sh
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
gfw_arch=${GFW_PACKAGE_ARCH:-$(go env GOARCH)}
gfw_version=${GFW_PACKAGE_VERSION:-0.22.7-dev.204}
gfw_build=${GFW_PACKAGE_RELEASE:-1}
case "$gfw_build" in ''|0*|*[!0-9]*) echo 'Invalid package release' >&2; exit 1;; esac
gfw_target=${1:-altp10}
case "$gfw_version" in ''|*[!a-zA-Z0-9.+~-]*) echo 'Invalid package version' >&2; exit 1;; esac
case "$gfw_arch" in
    arm64) gfw_rpm_arch=aarch64 ;;
    amd64) gfw_rpm_arch=x86_64 ;;
    *) echo 'Use GFW_PACKAGE_ARCH=amd64 or arm64' >&2; exit 1 ;;
esac
case "$gfw_target" in
    altp10|altp11)
        gfw_format=rpm
        gfw_release=$gfw_build.$gfw_target
        gfw_filename=gfw-$gfw_version-$gfw_release.$gfw_rpm_arch.rpm
        gfw_dependencies='[systemd, nftables, etcnet, iproute2, ethtool, shadow-utils, openssl, "openvpn >= 2.6", "strongswan >= 5.9.13", "suricata >= 8.0.4", tcpdump]'
        ;;
    ubuntu26.04)
        gfw_format=deb
        gfw_release=$gfw_build.ubuntu26.04
        gfw_filename=gfw_${gfw_version}-${gfw_release}_${gfw_arch}.deb
        gfw_dependencies='[systemd, dbus, "netplan.io (>= 1.2)", nftables, iproute2, ethtool, passwd, openssl, ca-certificates, "openvpn (>= 2.6)", "strongswan-charon (>= 5.9.13)", strongswan-swanctl, libcharon-extra-plugins, libstrongswan-extra-plugins, "suricata (>= 1:8.0.3)", tcpdump]'
        ;;
    *) echo 'Use altp10, altp11 or ubuntu26.04' >&2; exit 1 ;;
esac
gfw_nfpm=${GFW_NFPM:-nfpm}
if ! command -v "$gfw_nfpm" >/dev/null 2>&1; then
    echo 'Install nfpm or set GFW_NFPM to its absolute path' >&2
    exit 1
fi
gfw_stage=$(mktemp -d /tmp/gfw-package.XXXXXX)
trap 'rm -rf "$gfw_stage"' EXIT
trap 'exit 1' HUP INT TERM
gfw_clock_service=chronyd
gfw_clock_config=/etc/chrony.conf
gfw_unit=./deploy/systemd/gfw-agent.service
case "$gfw_target" in
    altp11)
        gfw_unit=$gfw_stage/gfw-agent.service
        sed 's@ -nft /usr/sbin/nft @ -nft /usr/sbin/nft -charon /usr/libexec/strongswan/charon @' \
            deploy/systemd/gfw-agent.service > "$gfw_unit"
        ;;
    ubuntu26.04)
        gfw_clock_service=chrony
        gfw_clock_config=/etc/chrony/chrony.conf
        gfw_unit=$gfw_stage/gfw-agent.service
        sed 's/^Wants=network-online.target$/Wants=network-online.target dbus.socket/; s/^After=network-online.target /After=network-online.target systemd-networkd.service dbus.socket /; s/ -enable-network / -enable-network -network-backend netplan /; s@ /etc/net/ifaces@ /etc/netplan@; s@ -nft /usr/sbin/nft @ -nft /usr/sbin/nft -ip /usr/sbin/ip -charon /usr/lib/ipsec/charon @' \
            deploy/systemd/gfw-agent.service > "$gfw_unit"
        ;;
esac
printf '[Service]\nBindReadOnlyPaths=-/var/lib/gfw-agent/chrony-gfw.conf:%s\n' "$gfw_clock_config" > "$gfw_stage/50-gfw-clock.conf"
mkdir -p dist "bin/linux-$gfw_arch"
# Ship the optional exporter unit inside the signed base package. It runs
# the read-only exporter subcommand of the currently installed controller.
sed -e "s/__GFW_ARCH__/$gfw_arch/g" -e "s/__GFW_VERSION__/$gfw_version/g" -e "s/__GFW_RELEASE__/$gfw_release/g" \
    deploy/prometheus/nfpm.yaml > "$gfw_stage/exporter.yaml"
gfw_exporter="$gfw_stage/gfw-prometheus.$gfw_format"
"$gfw_nfpm" package -p "$gfw_format" -f "$gfw_stage/exporter.yaml" -t "$gfw_exporter"
if command -v sha256sum >/dev/null; then
    digest=$(sha256sum "$gfw_exporter")
else
    digest=$(shasum -a 256 "$gfw_exporter")
fi
GFW_PACKAGE_VERSION="$gfw_version" GFW_PACKAGE_ARCH="$gfw_arch" GFW_PROXY_TARGET="$gfw_target" GFW_PROXY_OUT="$gfw_stage" scripts/build-proxies.sh
plugin_flags=""
for engine in nginx haproxy; do
    file="$gfw_stage/gfw-$engine.$gfw_format"
    mv "$gfw_stage/gfw-$engine"*".$gfw_format" "$file"
    if command -v sha256sum >/dev/null; then hash=$(sha256sum "$file"); else hash=$(shasum -a 256 "$file"); fi
    plugin_flags="$plugin_flags -X github.com/rkislov/gfw/internal/update.${engine}SHA=${hash%% *}"
done
# Separate opt-in packages depend on vendor-maintained tools, never on a mirror executable.
for integration in dpdk vpp qemu-guest-agent open-vm-tools nut ndpi frr sd-wan; do
    dependency=$integration
    case "$integration" in
        qemu-guest-agent) key=qemu ;;
        open-vm-tools) key=vmware ;;
        dpdk) key=dpdk; dependency="dpdk-dev" ;;
        vpp) key=vpp; dependency="vpp, vpp-plugin-core, vpp-plugin-dpdk" ;;
        sd-wan) key=sdwan; dependency=iproute2 ;;
        frr) key=frr ;;
        ndpi) key=ndpi; dependency="libndpi.so.4.2()(64bit), python3"; if [ "$gfw_format" = deb ]; then dependency="libndpi4.2t64, python3"; fi ;;
        nut) key=nut; if [ "$gfw_format" = deb ]; then dependency=nut-client; fi ;;
    esac
    sed -e "s/__GFW_ARCH__/$gfw_arch/g" -e "s/__GFW_VERSION__/$gfw_version/g" -e "s/__GFW_RELEASE__/$gfw_release/g" \
        -e "s/__ID__/$integration/g" -e "s/__DEPENDENCY__/$dependency/g" deploy/integrations/nfpm.yaml > "$gfw_stage/$integration.yaml"
    if [ "$integration" = vpp ]; then
        # Ship source, never silently load a node built for a different VPP ABI.
        printf '  - src: ./deploy/vpp/gfw_audit.c\n    dst: /usr/share/gfw/integrations/vpp/gfw_audit.c\n' >> "$gfw_stage/$integration.yaml"
        printf '  - src: ./deploy/vpp/gfw_policy.h\n    dst: /usr/share/gfw/integrations/vpp/gfw_policy.h\n' >> "$gfw_stage/$integration.yaml"
        printf '  - src: ./deploy/vpp/gfw_l7.h\n    dst: /usr/share/gfw/integrations/vpp/gfw_l7.h\n' >> "$gfw_stage/$integration.yaml"
        printf '  - src: ./deploy/vpp/gfw_async.h\n    dst: /usr/share/gfw/integrations/vpp/gfw_async.h\n' >> "$gfw_stage/$integration.yaml"
        printf '  - src: ./deploy/vpp/gfw_pair.h\n    dst: /usr/share/gfw/integrations/vpp/gfw_pair.h\n' >> "$gfw_stage/$integration.yaml"
        printf '  - src: ./deploy/vpp/gfw_wal_native.h\n    dst: /usr/share/gfw/integrations/vpp/gfw_wal_native.h\n' >> "$gfw_stage/$integration.yaml"
        printf '  - src: ./deploy/vpp/gfw_wal_columns.h\n    dst: /usr/share/gfw/integrations/vpp/gfw_wal_columns.h\n' >> "$gfw_stage/$integration.yaml"
        printf '  - src: ./deploy/vpp/gfw_mpm.h\n    dst: /usr/share/gfw/integrations/vpp/gfw_mpm.h\n' >> "$gfw_stage/$integration.yaml"
        printf '  - src: ./deploy/vpp/gfw_regex.h\n    dst: /usr/share/gfw/integrations/vpp/gfw_regex.h\n' >> "$gfw_stage/$integration.yaml"
        printf '  - src: ./deploy/vpp/gfw_native_index.h\n    dst: /usr/share/gfw/integrations/vpp/gfw_native_index.h\n' >> "$gfw_stage/$integration.yaml"
        printf '  - src: ./deploy/vpp/gfw_native_tls.h\n    dst: /usr/share/gfw/integrations/vpp/gfw_native_tls.h\n' >> "$gfw_stage/$integration.yaml"
        printf '  - src: ./deploy/vpp/gfw_native_host.h\n    dst: /usr/share/gfw/integrations/vpp/gfw_native_host.h\n' >> "$gfw_stage/$integration.yaml"
        printf '  - src: ./deploy/vpp/gfw_native_uri.h\n    dst: /usr/share/gfw/integrations/vpp/gfw_native_uri.h\n' >> "$gfw_stage/$integration.yaml"
        printf '  - src: ./deploy/vpp/gfw_native_file.h\n    dst: /usr/share/gfw/integrations/vpp/gfw_native_file.h\n' >> "$gfw_stage/$integration.yaml"
        printf '  - src: ./deploy/vpp/gfw_native_match.h\n    dst: /usr/share/gfw/integrations/vpp/gfw_native_match.h\n' >> "$gfw_stage/$integration.yaml"
        printf '  - src: ./deploy/vpp/gfw_memif.h\n    dst: /usr/share/gfw/integrations/vpp/gfw_memif.h\n' >> "$gfw_stage/$integration.yaml"
        printf '  - src: ./deploy/vpp/gfw_shadow.h\n    dst: /usr/share/gfw/integrations/vpp/gfw_shadow.h\n' >> "$gfw_stage/$integration.yaml"
        printf '  - src: ./deploy/vpp/gfw_shadow_hs.h\n    dst: /usr/share/gfw/integrations/vpp/gfw_shadow_hs.h\n' >> "$gfw_stage/$integration.yaml"
        printf '  - src: ./deploy/vpp/gfw_shadow_dns.h\n    dst: /usr/share/gfw/integrations/vpp/gfw_shadow_dns.h\n' >> "$gfw_stage/$integration.yaml"
        printf '  - src: ./deploy/vpp/gfw_shadow_tcp.h\n    dst: /usr/share/gfw/integrations/vpp/gfw_shadow_tcp.h\n' >> "$gfw_stage/$integration.yaml"
        printf '  - src: ./deploy/vpp/gfw_ndpi.h\n    dst: /usr/share/gfw/integrations/vpp/gfw_ndpi.h\n' >> "$gfw_stage/$integration.yaml"
    fi
    if [ "$integration" = sd-wan ]; then
        printf '  - src: ./deploy/integrations/sd-wan.json\n    dst: /usr/share/gfw/integrations/sd-wan/profiles.json\n' >> "$gfw_stage/$integration.yaml"
    fi
    if [ "$integration" = frr ] && [ "$gfw_format" = deb ]; then
        printf "\nscripts:\n  postinstall: deploy/integrations/frr-apparmor\n  preremove: deploy/integrations/frr-apparmor\n" >> "$gfw_stage/$integration.yaml"
    fi
    file="$gfw_stage/gfw-$integration.$gfw_format"
    "$gfw_nfpm" package -p "$gfw_format" -f "$gfw_stage/$integration.yaml" -t "$file"
    if command -v sha256sum >/dev/null; then hash=$(sha256sum "$file"); else hash=$(shasum -a 256 "$file"); fi
    plugin_flags="$plugin_flags -X github.com/rkislov/gfw/internal/update.${key}SHA=${hash%% *}"
done
for gfw_command in gfwd gfw-agent; do
    CGO_ENABLED=0 GOOS=linux GOARCH="$gfw_arch" go build -trimpath \
        -ldflags "$plugin_flags -X github.com/rkislov/gfw/internal/server.version=$gfw_version -X github.com/rkislov/gfw/internal/update.exporterSHA=${digest%% *}" \
        -o "$gfw_stage/$gfw_command" "./cmd/$gfw_command"
done
# Use the release manifest even when building outside a Git checkout.
while IFS= read -r doc; do
    mkdir -p "$gfw_stage/$(dirname "$doc")"
    cp "$doc" "$gfw_stage/$doc"
done < deploy/package/docs.list
mkdir "$gfw_stage/go-licenses"
gfw_go_root=$(go env GOROOT)
cp "$gfw_go_root/LICENSE" "$gfw_go_root/PATENTS" "$gfw_stage/go-licenses/"
CGO_ENABLED=0 GOOS=linux GOARCH="$gfw_arch" go list -deps \
    -f '{{with .Module}}{{if not .Main}}{{.Path}}@{{.Version}}{{"\t"}}{{.Dir}}{{end}}{{end}}' \
    ./cmd/gfwd ./cmd/gfw-agent > "$gfw_stage/go-modules"
LC_ALL=C sort -u "$gfw_stage/go-modules" > "$gfw_stage/go-modules-unique"
while IFS="$(printf '\t')" read -r gfw_module gfw_module_dir; do
    [ -n "$gfw_module" ] || continue
    gfw_license_dir=$gfw_stage/go-licenses/$gfw_module
    mkdir -p "$gfw_license_dir"
    for gfw_license in "$gfw_module_dir"/LICENSE* "$gfw_module_dir"/license* \
        "$gfw_module_dir"/LICENCE* "$gfw_module_dir"/NOTICE* "$gfw_module_dir"/COPYING* \
        "$gfw_module_dir"/COPYRIGHT* "$gfw_module_dir"/PATENTS*; do
        if [ -f "$gfw_license" ]; then cp "$gfw_license" "$gfw_license_dir/"; fi
    done
    if [ -z "$(ls -A "$gfw_license_dir")" ]; then
        printf 'Missing dependency license: %s\n' "$gfw_module" >&2
        exit 1
    fi
done < "$gfw_stage/go-modules-unique"
sed -e "s/__GFW_ARCH__/$gfw_arch/g" \
    -e "s/__GFW_VERSION__/$gfw_version/g" \
    -e "s/__GFW_RELEASE__/$gfw_release/g" \
    -e "s|__GFW_CHRONY_SERVICE__|$gfw_clock_service|g" \
    -e "s|__GFW_AGENT_UNIT__|$gfw_unit|g" \
    -e "s|__GFW_FORMAT__|$gfw_format|g" \
    -e "s|__GFW_BIN_DIR__|$gfw_stage|g" \
    -e "s|__GFW_DEPENDENCIES__|$gfw_dependencies|g" \
    deploy/package/nfpm.yaml > "$gfw_stage/nfpm.yaml"
"$gfw_nfpm" package --packager "$gfw_format" --config "$gfw_stage/nfpm.yaml" --target "$gfw_stage/$gfw_filename"
mv "$gfw_stage/gfwd" "$gfw_stage/gfw-agent" "bin/linux-$gfw_arch/"
mv "$gfw_stage/$gfw_filename" "dist/$gfw_filename"
printf '%s\n' "dist/$gfw_filename"
