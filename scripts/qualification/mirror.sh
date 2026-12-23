#!/bin/sh
# Use a disposable key and index, never the configured mirror.
set -eu
umask 077
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
"${OPENSSL:-openssl}" genpkey -algorithm ED25519 -out "$dir/key"
go build -o "$dir/mirror" ./cmd/gfw-mirror
mirror() {
    "$dir/mirror" -key "$dir/key" -out "$dir/pub" "$@"
}
index="$dir/pub/index.json"
mirror -days 1 internal/plugins/examples/*.json
cp "$index" "$dir/initial"
mirror -days 89 -renew-before 21
if cmp -s "$dir/initial" "$index"; then exit 1; fi
cp "$index" "$dir/good"
mirror -days 89 -renew-before 21
cmp "$dir/good" "$index"
echo broken >"$index"
if mirror -days 89 -renew-before 21; then exit 2; fi
grep -qx broken "$index"
echo PASS
