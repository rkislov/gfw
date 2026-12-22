#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
key=${GFW_SIGN_KEY:-"$HOME/.config/gfw-release/release.pem"}
dir=${1:?Usage: scripts/sign-release.sh dist/vVERSION}
pub=$PWD/internal/update/release.pub
test -f "$key"
case "$key" in /*) ;; *) key="$PWD/$key";; esac
cd "$dir"
set -- *.rpm *.deb
test "$#" -eq 6
for f do test -f "$f" && test ! -L "$f" || exit 1; done
tmp=$(mktemp -d .sign.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
if command -v sha256sum >/dev/null; then sha256sum "$@" > "$tmp/sums"; else shasum -a 256 "$@" > "$tmp/sums"; fi
openssl pkeyutl -sign -rawin -inkey "$key" -in "$tmp/sums" -out "$tmp/sig"
openssl pkeyutl -verify -rawin -pubin -inkey "$pub" -in "$tmp/sums" -sigfile "$tmp/sig"
mv "$tmp/sums" SHA256SUMS
mv "$tmp/sig" SHA256SUMS.sig
