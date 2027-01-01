#!/usr/bin/env bash
# Tests how a release is signed: scripts/release/signing-key.sh, and the step of release.yml that signs, taken from there
# as it is. It has no checkout where it runs, so it cannot call a script.
#   scripts/release/test-sign-release.sh
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fails=0
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fails=$((fails + 1)); }

# The lines of `run: |` in the step, without their indentation.
awk '
  /^      - name: sign the manifest$/ { step = 1; next }
  step && /^      - / { exit }
  step && /^        run: \|$/ { run = 1; next }
  run { sub(/^          /, ""); print }
' "$root/.github/workflows/release.yml" >"$work/sign.sh"
grep -q pkeyutl "$work/sign.sh" || { echo "the step was not found in release.yml" >&2; exit 1; }

key=$work/key.pem
said=$("$root/scripts/release/signing-key.sh" new "$key")
public=$("$root/scripts/release/signing-key.sh" public "$key")
[ "$(stat -c %a "$key")" = 600 ] && ok "a new key is its owner's alone" || bad "the key's mode"
[ "$(printf '%s' "$public" | base64 -d | wc -c)" = 32 ] && ok "a public key is 32 bytes" || bad "the public key"
case $said in *"$public"*) ok "the public key is said" ;; *) bad "the public key is not said" ;; esac
case $said in *PRIVATE*) bad "the private key was printed" ;; *) ok "the private key is not" ;; esac
if "$root/scripts/release/signing-key.sh" new "$key" >/dev/null 2>&1; then bad "a key was overwritten"; else ok "a key is not overwritten"; fi

fresh() {
  rm -rf "$work/run"
  mkdir -p "$work/run/dist"
  printf '{"schema": "sentinel.release/1", "version": "0.0.0"}\n' >"$work/run/dist/release-manifest.json"
  printf '# remark\n%s # the key\n' "$1" >"$work/run/dist/release-keys.txt"
}
# sign <secret>
sign() { (cd "$work/run" && RELEASE_SIGNING_KEY=$1 bash --noprofile --norc -eo pipefail "$work/sign.sh" >out 2>&1); }

fresh "$public"
if sign "$(cat "$key")"; then ok "a release is signed"; else bad "signing failed: $(cat "$work/run/out")"; fi
sig=$work/run/dist/release-manifest.json.sig
[ "$(wc -l <"$sig")" = 1 ] && [ "$(wc -c <"$sig")" = 89 ] && ok "the signature is one line" || bad "the form of the signature"
base64 -d "$sig" >"$work/raw"
openssl pkey -in "$key" -pubout -out "$work/public.pem"
check() { openssl pkeyutl -verify -rawin -pubin -inkey "$work/public.pem" -in "$1" -sigfile "$work/raw" >/dev/null 2>&1; }
check "$work/run/dist/release-manifest.json" && ok "it stands for the manifest" || bad "the signature does not verify"
printf x >>"$work/run/dist/release-manifest.json"
if check "$work/run/dist/release-manifest.json"; then bad "it stands for a changed manifest"; else ok "it does not stand for a changed one"; fi
if grep -q "PRIVATE KEY" "$work/run/out"; then bad "the log has the key"; else ok "the log has no key"; fi

refused() {
  if sign "$2"; then bad "$1 was signed"
  elif [ -e "$work/run/dist/release-manifest.json.sig" ]; then bad "$1 left a signature"
  elif grep -q -- "$3" "$work/run/out"; then ok "$1 is refused"
  else bad "$1 was refused for another reason: $(cat "$work/run/out")"; fi
}
fresh "$public"
refused "a release without the secret" "" "RELEASE_SIGNING_KEY"
fresh "$(head -c 32 /dev/zero | base64)"
refused "a key that the program does not know" "$(cat "$key")" "keys.txt"
fresh "$public"
refused "a secret that is no key" "nonsense" "RELEASE_SIGNING_KEY"

[ $fails = 0 ] || { echo "$fails failed" >&2; exit 1; }
echo "all passed"
