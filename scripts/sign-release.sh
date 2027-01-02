#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
key=${GFW_SIGN_KEY:-"$HOME/.config/gfw-release/release.pem"}
dir=${1:?Usage: scripts/sign-release.sh dist/vVERSION}
pub=$PWD/internal/update/release.pub
test -f "$key"
case "$key" in /*) ;; *) key="$PWD/$key";; esac
cd "$dir"
version=${PWD##*/v}
case "$version" in ''|*[!0-9a-zA-Z.-]*) echo "Expected a vVERSION directory" >&2; exit 1;; esac
set -- *.rpm *.deb
case "$#" in
    6) packages=gfw ;;
    18|24) packages="gfw gfw-nginx gfw-haproxy" ;;
    *) echo "Expected 6 core packages, 18 packages with proxies, or 24 including Debian 13" >&2; exit 1 ;;
esac
check_file() {
    if [ ! -f "$1" ] || [ -L "$1" ]; then
        echo "Missing or unsafe package: $1" >&2
        exit 1
    fi
}
for package in $packages; do
    for distro in p10 p11; do
        for arch in aarch64 x86_64; do
            check_file "$package-$version-1.alt$distro.$arch.rpm"
        done
    done
    for arch in amd64 arm64; do
        check_file "${package}_$version-1.ubuntu26.04_${arch}.deb"
        if [ "$#" = 24 ]; then check_file "${package}_$version-1.debian13_${arch}.deb"; fi
    done
done
tmp=$(mktemp -d .sign.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
if command -v sha256sum >/dev/null; then sha256sum "$@" > "$tmp/sums"; else shasum -a 256 "$@" > "$tmp/sums"; fi
openssl pkeyutl -sign -rawin -inkey "$key" -in "$tmp/sums" -out "$tmp/sig"
openssl pkeyutl -verify -rawin -pubin -inkey "$pub" -in "$tmp/sums" -sigfile "$tmp/sig"
mv "$tmp/sums" SHA256SUMS
mv "$tmp/sig" SHA256SUMS.sig
