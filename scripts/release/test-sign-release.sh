#!/usr/bin/env bash
# Tests how a release is signed: scripts/release/signing-key.sh and scripts/release/sign.sh.
#   scripts/release/test-sign-release.sh
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fails=0
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fails=$((fails + 1)); }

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
  printf '# remark\n%s # the key\n' "$1" >"$work/run/keys.txt"
}
# sign <secret>: the signature is the output alone, as the workflow takes it.
sign() {
  (cd "$work/run" && RELEASE_SIGNING_KEY=$1 "$root/scripts/release/sign.sh" dist/release-manifest.json keys.txt >sig 2>out)
}

fresh "$public"
if sign "$(cat "$key")"; then ok "a release is signed"; else bad "signing failed: $(cat "$work/run/out")"; fi
sig=$work/run/sig
[ "$(wc -l <"$sig")" = 1 ] && [ "$(wc -c <"$sig")" = 89 ] && ok "the signature is one line" || bad "the form of the signature"
base64 -d "$sig" >"$work/raw"
openssl pkey -in "$key" -pubout -out "$work/public.pem"
check() { openssl pkeyutl -verify -rawin -pubin -inkey "$work/public.pem" -in "$1" -sigfile "$work/raw" >/dev/null 2>&1; }
check "$work/run/dist/release-manifest.json" && ok "it stands for the manifest" || bad "the signature does not verify"
printf x >>"$work/run/dist/release-manifest.json"
if check "$work/run/dist/release-manifest.json"; then bad "it stands for a changed manifest"; else ok "it does not stand for a changed one"; fi
if grep -q "PRIVATE KEY" "$work/run/out" "$work/run/sig"; then bad "the log has the key"; else ok "the log has no key"; fi

refused() {
  if sign "$2"; then bad "$1 was signed"
  elif [ -s "$work/run/sig" ]; then bad "$1 left a signature"
  elif grep -q -- "$3" "$work/run/out"; then ok "$1 is refused"
  else bad "$1 was refused for another reason: $(cat "$work/run/out")"; fi
}
fresh "$public"
refused "a release without the secret" "" "RELEASE_SIGNING_KEY"
fresh "$(head -c 32 /dev/zero | base64)"
refused "a key that the program does not know" "$(cat "$key")" "keys.txt"
fresh "$public"
refused "a secret that is no key" "nonsense" "RELEASE_SIGNING_KEY"

# The key is in one step of one job, and no action runs in that job.
job=$(awk '/^  sign:$/ { job = 1; print; next } job && /^  [^ ]/ { exit } job' "$root/.github/workflows/release.yml")
case $job in *uses:*) bad "an action runs beside the key" ;; *"environment: release"*) ok "no action runs beside the key" ;; *) bad "the job that signs" ;; esac
[ "$(grep -c 'secrets\.' "$root/.github/workflows/release.yml")" = 1 ] && ok "one step has the key" || bad "more than one step has a secret"
[ "$(grep -c 'environment: release' "$root/.github/workflows/release.yml")" = 1 ] && ok "one job is in the environment" || bad "more than one job is in the environment"

[ $fails = 0 ] || { echo "$fails failed" >&2; exit 1; }
echo "all passed"
