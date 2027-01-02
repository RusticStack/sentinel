#!/usr/bin/env bash
# Prints the signature of a release manifest, one line, made with the key in RELEASE_SIGNING_KEY (docs/releasing.md).
#   RELEASE_SIGNING_KEY=... scripts/release/sign.sh release-manifest.json keys.txt
#
# Installations take a release for the signature alone. So a key that keys.txt does not list, which is built into the
# program of this release, is an error now, and not when the next release finds nobody who believes it.
set -euo pipefail

[ $# = 2 ] || { echo "usage: sign.sh <release-manifest.json> <keys.txt>" >&2; exit 2; }
manifest=$1 keys=$2
die() { echo "::error::$1" >&2; exit 1; }

umask 077
key=$(mktemp)
trap 'rm -f "$key" "$key".*' EXIT
printf '%s\n' "${RELEASE_SIGNING_KEY-}" >"$key"
unset RELEASE_SIGNING_KEY
openssl pkey -in "$key" -pubout -out "$key.pem" 2>/dev/null \
  || die "the secret RELEASE_SIGNING_KEY of the environment release is missing or holds no key"
# The last 32 bytes of the DER form are the key itself (RFC 8410).
public=$(openssl pkey -pubin -in "$key.pem" -outform DER | tail -c 32 | base64 -w0)
sed 's/[[:space:]]*#.*//' "$keys" | grep -Fxq -- "$public" \
  || die "the key that signs is not in crates/sentinel/src/update/keys.txt"
openssl pkeyutl -sign -rawin -inkey "$key" -in "$manifest" -out "$key.sig"
openssl pkeyutl -verify -rawin -pubin -inkey "$key.pem" -in "$manifest" -sigfile "$key.sig" >&2
base64 -w0 "$key.sig"
echo
