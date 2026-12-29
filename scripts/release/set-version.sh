#!/usr/bin/env bash
# Writes the version of the next release everywhere it stands, checks that a tag names it, or prints its notes. A release
# candidate has the notes of its release.
#
#   scripts/release/set-version.sh 0.1.0
#   scripts/release/set-version.sh --check v0.1.0
#   scripts/release/set-version.sh --notes
set -euo pipefail
cd "$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"

old=$(sed -n '/^\[workspace.package\]/,/^\[/{s/^version *= *"\(.*\)"/\1/p}' Cargo.toml)
if [ "${1:-}" = --check ]; then
  [ "${2:?--check needs a tag}" = "v$old" ] || { echo "the tag is $2, and Cargo.toml says $old" >&2; exit 1; }
  # From the first release on databases have to survive, so its schema must be one that cannot change unnoticed.
  if [[ $old != *-* ]] && grep -q 'FROZEN: .* = &\[\];' crates/sentinel-store/src/schema.rs; then
    echo "the database schema is not frozen: docs/releasing.md#make-a-release" >&2
    exit 1
  fi
  exit
fi
if [ "${1:-}" = --notes ]; then
  cat "docs/releases/${old%%-*}.md"
  exit
fi
new=${1:?a version, as in 0.1.0}
[[ $new =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || { echo "$new is not a version" >&2; exit 2; }

sed -i "/^\[workspace.package\]/,/^\[/s/^version = .*/version = \"$new\"/" Cargo.toml
sed -i "/^name = \"sentinel\(-[a-z]*\)\?\"$/{n;s/^version = .*/version = \"$new\"/}" Cargo.lock
sed -i "s/^\(- sentinel\(-[a-z]*\)\?\) [^ ]* (/\1 $new (/" THIRD-PARTY-LICENSES.md
# The names that the container files give the images they build.
quoted=${old//./\\.}
sed -i "s/^\( *[Ii]mage[:=] *localhost\/sentinel-.*\)$quoted/\1$new/" examples/compose.*.yaml examples/*.container
echo "$old is now $new"
