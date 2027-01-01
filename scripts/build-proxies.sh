#!/bin/sh
# Build the two optional native integrations independently of the base package.
set -eu
cd "$(dirname "$0")/.."
arch=${GFW_PACKAGE_ARCH:-$(go env GOARCH)}
version=${GFW_PACKAGE_VERSION:-0.22.7-dev.204}
build=${GFW_PACKAGE_RELEASE:-1}
case "$arch" in amd64) rpmarch=x86_64;; arm64) rpmarch=aarch64;; *) exit 2;; esac
out=${GFW_PROXY_OUT:-dist/v$version}
mkdir -p "$out"
tmp=$(mktemp -d /tmp/gfw-proxy.XXXXXXXX)
trap 'rm -rf "$tmp"' EXIT
GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$tmp/helper" ./cmd/gfw-proxy
for engine in nginx haproxy; do
 for file in socket service postinstall preremove; do
  sed "s/@ENGINE@/$engine/g" "deploy/proxy/$file" > "$tmp/$file"
 done
 for target in ${GFW_PROXY_TARGET:-ubuntu26.04 altp10 altp11}; do
  format=rpm
  filename=gfw-$engine-$version-$build.$target.$rpmarch.rpm
  dep='gfw >= 0.22.7~dev.40'
  if [ "$target" = ubuntu26.04 ] || [ "$target" = debian13 ]; then
   format=deb
   dep='gfw (>= 0.22.7~dev.40)'
   filename=gfw-${engine}_$version-$build.${target}_$arch.deb
  fi
  cat > "$tmp/nfpm.yaml" <<YAML
name: gfw-$engine
arch: $arch
platform: linux
version: $version
release: $build.$target
section: net
maintainer: 'Кислов Роман Сергеевич'
description: 'GFW $engine service controller and isolated systemd instance'
license: Apache-2.0
depends: ["$dep", systemd, $engine]
contents:
  - src: $tmp/helper
    dst: /usr/libexec/gfw-$engine
    file_info:
      mode: 0755
  - src: $tmp/service
    dst: /usr/lib/systemd/system/gfw-$engine.service
  - src: $tmp/socket
    dst: /usr/lib/systemd/system/gfw-$engine.socket
  - src: ./docs/proxies.md
    dst: /usr/share/doc/gfw-$engine/proxies.md
  - src: ./LICENSE
    dst: /usr/share/licenses/gfw-$engine/LICENSE
  - src: ./NOTICE
    dst: /usr/share/licenses/gfw-$engine/NOTICE
scripts:
  postinstall: $tmp/postinstall
  preremove: $tmp/preremove
YAML
  "${GFW_NFPM:-nfpm}" package -p "$format" -f "$tmp/nfpm.yaml" -t "$out/$filename"
 done
done
