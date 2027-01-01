#!/usr/bin/env bash
# The key that signs releases (docs/releasing.md).
#   scripts/release/signing-key.sh new FILE      makes a key in FILE, which must not exist yet, and says what to do with it
#   scripts/release/signing-key.sh public FILE   prints the public half of the key in FILE, as the program lists it
# The private half is never printed.
set -euo pipefail

die() { echo "error: $*" >&2; exit 1; }
usage() { sed -n '2,4s/^#  *//p' "$0" >&2; exit 2; }
[ $# = 2 ] || usage
file=$2

# The last 32 bytes of the DER form are the key itself (RFC 8410).
public() { openssl pkey -in "$1" -pubout -outform DER | tail -c 32 | base64 | tr -d '\n'; }

case $1 in
  new)
    [ ! -e "$file" ] || die "$file exists"
    (umask 077 && openssl genpkey -algorithm ed25519 -out "$file")
    cat <<EOF
The private key is in $file. Store it as the secret RELEASE_SIGNING_KEY of the environment "release":
  gh secret set RELEASE_SIGNING_KEY --env release <"$file"
Keep a copy where only you can read it, and delete $file.

Add the public half as a line to crates/sentinel/src/update/keys.txt:
$(public "$file")
EOF
    ;;
  public)
    [ -f "$file" ] || die "$file does not exist"
    openssl pkey -in "$file" -noout -text 2>/dev/null | grep -qi '^ED25519 private-key' || die "$file holds no Ed25519 key"
    public "$file"
    echo
    ;;
  *) usage ;;
esac
