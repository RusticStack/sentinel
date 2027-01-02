#!/usr/bin/env bash
# Build and package a Sentinel release for this host's architecture, or verify
# one that was built (docs/releasing.md).
#
#   scripts/release/package.sh build  [--out DIR] [--allow-dirty] [--skip-microvm] [--skip-web] [--assets DIR]
#   scripts/release/package.sh fetch-assets [--assets DIR] [--accept-microsoft-terms]
#   scripts/release/package.sh assemble [--out DIR]
#   scripts/release/package.sh verify [--out DIR] [--skip-microvm] [--skip-web]
#
# `build` runs `cargo build --locked --release` for each package from the
# checkout it is in and writes, for <arch> in x86_64|aarch64:
#
#   sentinel-<version>-<arch>-linux-server.tar.gz       sentinel with the server role, in web/ the web interface with its Node, and in
#                                                       workers/ the worker packages it hands out
#   sentinel-<version>-<arch>-linux-worker.tar.gz       sentinel with the worker role
#   sentinel-<version>-<arch>-linux-cli.tar.gz          sentinel with default features
#   SHA256SUMS
#   release-manifest.json                               sentinel.release/1: digests and pinned helpers (docs/releasing.md)
#
# Run it once on an x86_64 host and once on an arm64 host: each packages the
# architecture it builds on. The agent needs the <arch>-unknown-linux-musl
# standard library (`rustup target add`).
#
# The x86_64 worker package also carries microvm/: the pinned Firecracker and the guest kernel, and for Windows jobs the
# pinned Cloud Hypervisor and its firmware (docs/releasing.md#microvm-assets). Their pinned digests are in
# scripts/release/pins.env. The inputs are in --assets DIR (default <target dir>/release-assets): `fetch-assets`
# downloads them, checks them against the pins, and builds the kernel with bench/microvm/build-kernel.sh in a container
# unless it is there. --skip-microvm builds an x86_64 worker without them (development).
#
# The server package carries the web interface, built with pnpm (web/package.json names the version) and Go, and the
# pinned Node that runs it, which `fetch-assets` downloads for the architecture of the host. --skip-web builds a server
# package without them (development): `sentinel server install` refuses it.
#
# The agent for the machines of Windows jobs is built here too, with the linker that comes with Rust and two archives of
# Microsoft's libraries, which `fetch-assets --accept-microsoft-terms` downloads. Without them the x86_64 worker has none.
# It needs `rustup target add x86_64-pc-windows-msvc`.
#
# The Windows CLI is built by scripts/release/package.ps1 on a Windows host
# (sentinel-<version>-x86_64-windows-cli.zip). Copy the archives of every host
# into one directory and run `assemble` in the checkout of the release commit:
# it puts the worker packages of both architectures into every server package and rewrites SHA256SUMS and
# release-manifest.json over everything in there.
#
# The tarballs are deterministic for a given set of binaries (sorted entries,
# the commit's timestamp, root ownership, `gzip -n`); the binaries themselves
# are not claimed to be bit-for-bit reproducible.
set -euo pipefail

die() { echo "error: $*" >&2; exit 1; }

mode=${1:-}
[ -n "$mode" ] && shift
if [ "$mode" = build ]; then
  [ "$(uname -s)" = Linux ] || die "the Linux packages are built on Linux (the Windows CLI: scripts/release/package.ps1)"
fi
case "$(uname -m)" in
  x86_64) arch=x86_64 ;;
  aarch64 | arm64) arch=aarch64 ;;
  *) [ "$mode" = build ] && die "unsupported architecture $(uname -m)"; arch=$(uname -m) ;;
esac

root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
out=
allow_dirty=0
skip_microvm=0
skip_web=0
accepted=0
assets=
while [ $# -gt 0 ]; do
  case "$1" in
    --out) out=${2:?--out needs a directory}; shift 2 ;;
    --allow-dirty) allow_dirty=1; shift ;;
    --skip-microvm) skip_microvm=1; shift ;;
    --skip-web) skip_web=1; shift ;;
    --accept-microsoft-terms) accepted=1; shift ;;
    --assets) assets=${2:?--assets needs a directory}; shift 2 ;;
    *) die "unknown option $1" ;;
  esac
done
target_dir=${CARGO_TARGET_DIR:-$root/target}
out=${out:-$target_dir/dist}
assets=${assets:-$target_dir/release-assets}
# Packing works from other directories.
[[ $out = /* ]] || out=$PWD/$out
[[ $assets = /* ]] || assets=$PWD/$assets
# shellcheck source=pins.env
. "$root/scripts/release/pins.env"
# The x86_64 worker carries the microVM files unless told otherwise.
with_microvm=0
[ "$arch" = x86_64 ] && [ $skip_microvm = 0 ] && with_microvm=1

version=$(sed -n '/^\[workspace.package\]/,/^\[/{s/^version *= *"\(.*\)"/\1/p}' "$root/Cargo.toml")
[ -n "$version" ] || die "no workspace version in Cargo.toml"

# Entries a package must contain, as paths relative to the archive's top directory.
expected() {
  case "$1" in
    server)
      [ $skip_web = 1 ] || echo "web/server.mjs web/bin/node web/NODE-LICENSE"
      echo "bin/sentinel BUILD-INFO LICENSE THIRD-PARTY-LICENSES.md examples/server.toml examples/sentinel-server.service examples/sentinel-web.service examples/server-container.toml examples/Containerfile.server examples/Containerfile.web examples/compose.server.yaml examples/sentinel.nginx.conf examples/Caddyfile examples/sentinel.traefik.yaml examples/sentinel-bridge@.socket examples/sentinel-bridge@.service examples/sentinel-server.container examples/sentinel-web.container examples/sentinel.network examples/sentinel-data.volume workers/SHA256SUMS workers/$(archive_name worker).tar.gz"
      ;;
    worker)
      echo "bin/sentinel bin/sentinel-agent BUILD-INFO LICENSE THIRD-PARTY-LICENSES.md examples/worker.toml examples/sentinel-worker.service examples/Containerfile.worker examples/compose.worker.yaml"
      if [ $with_microvm = 1 ]; then echo "microvm/firecracker microvm/vmlinux microvm/vmlinux.config microvm/vmlinux.build microvm/build-kernel.sh microvm/SOURCES.md microvm/SHA256SUMS microvm/licenses/firecracker-LICENSE microvm/licenses/firecracker-NOTICE microvm/licenses/firecracker-THIRD-PARTY microvm/cloud-hypervisor microvm/CLOUDHV.fd microvm/licenses/cloud-hypervisor-Apache-2.0 microvm/licenses/cloud-hypervisor-BSD-3-Clause microvm/licenses/CLOUDHV-License.txt"; fi
      ;;
    cli) echo "bin/sentinel BUILD-INFO LICENSE THIRD-PARTY-LICENSES.md" ;;
  esac
}
archive_name() { echo "sentinel-$version-$arch-linux-$1"; }

# What the machines of Windows jobs need beside the agent: <file in microvm/> <mode> <sha256> <url>, one to a line.
windows_files() {
  local ch=cloud-hypervisor/cloud-hypervisor edk=cloud-hypervisor/edk2
  echo "cloud-hypervisor 0755 $CLOUD_HYPERVISOR_X86_64_SHA256 https://github.com/$ch/releases/download/$CLOUD_HYPERVISOR_VERSION/cloud-hypervisor-static
CLOUDHV.fd 0644 $CLOUDHV_FIRMWARE_X86_64_SHA256 https://github.com/$edk/releases/download/$CLOUDHV_FIRMWARE_VERSION/CLOUDHV.fd
licenses/cloud-hypervisor-Apache-2.0 0644 $CLOUD_HYPERVISOR_APACHE_SHA256 https://raw.githubusercontent.com/$ch/$CLOUD_HYPERVISOR_VERSION/LICENSES/Apache-2.0.txt
licenses/cloud-hypervisor-BSD-3-Clause 0644 $CLOUD_HYPERVISOR_BSD_SHA256 https://raw.githubusercontent.com/$ch/$CLOUD_HYPERVISOR_VERSION/LICENSES/BSD-3-Clause.txt
licenses/CLOUDHV-License.txt 0644 $CLOUDHV_FIRMWARE_LICENSE_SHA256 https://raw.githubusercontent.com/$edk/$CLOUDHV_FIRMWARE_VERSION/License.txt"
}

# The libraries the Windows agent is linked with: <file in the assets> <sha256> <url>, one to a line.
windows_libraries() {
  local sdk=microsoft.windows.sdk.cpp.x64
  echo "windows/crt-$WINDOWS_CRT_VERSION.zip $WINDOWS_CRT_SHA256 $WINDOWS_CRT_URL
windows/sdk-$WINDOWS_SDK_VERSION.zip $WINDOWS_SDK_SHA256 https://api.nuget.org/v3-flatcontainer/$sdk/$WINDOWS_SDK_VERSION/$sdk.$WINDOWS_SDK_VERSION.nupkg"
}

# helper <name> <version> <arch> <sha256> <license> <source> <archive sha256 or ""> <package> <path in package>:
# one entry of the manifest's helpers array, for an executable inside a package (verify-manifest.py hashes it there).
helper_sep=
helper() {
  printf '%s\n    {"name": "%s", "version": "%s", "arch": "%s", "sha256": "%s", "license": "%s", "source": "%s"' \
    "$helper_sep" "$1" "$2" "$3" "$4" "$5" "$6"
  [ -z "$7" ] || printf ', "archive_sha256": "%s"' "$7"
  printf ', "package": "%s", "path": "%s"}' "$8" "$9"
  helper_sep=,
}
# node_pin <suffix>: the pinned digest of Node for this architecture.
node_pin() {
  local name=NODE_${arch^^}_$1
  echo "${!name}"
}
node_archive() {
  case $arch in
    x86_64) echo "node-$NODE_VERSION-linux-x64" ;;
    aarch64) echo "node-$NODE_VERSION-linux-arm64" ;;
  esac
}
# helpers_json: Node, for each server package in $out that carries it, and the files for microVMs, when the x86_64
# worker does.
helpers_json() {
  local arch worker server
  helper_sep=
  for arch in aarch64 x86_64; do
    server=$out/$(archive_name server).tar.gz
    if [ -f "$server" ] && [ -n "$(tar -tzf "$server" | grep '/web/bin/node$')" ]; then
      helper node "$NODE_VERSION" "$arch" "$(node_pin SHA256)" MIT \
        "https://nodejs.org/dist/$NODE_VERSION/" "$(node_pin TGZ_SHA256)" server web/bin/node
    fi
  done
  worker=$out/$(archive_name worker).tar.gz
  if [ -f "$worker" ] && [ -n "$(tar -tzf "$worker" | grep '/microvm/firecracker$')" ]; then
    helper firecracker "$FIRECRACKER_VERSION" x86_64 "$FIRECRACKER_X86_64_SHA256" Apache-2.0 \
      "https://github.com/firecracker-microvm/firecracker/releases/tag/$FIRECRACKER_VERSION" \
      "$FIRECRACKER_X86_64_TGZ_SHA256" worker microvm/firecracker
    helper kernel "$KERNEL_VERSION" x86_64 "$KERNEL_SHA256" GPL-2.0-only \
      "https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-$KERNEL_VERSION.tar.xz" \
      "" worker microvm/vmlinux
    helper cloud-hypervisor "$CLOUD_HYPERVISOR_VERSION" x86_64 "$CLOUD_HYPERVISOR_X86_64_SHA256" "Apache-2.0 AND BSD-3-Clause" \
      "https://github.com/cloud-hypervisor/cloud-hypervisor/releases/tag/$CLOUD_HYPERVISOR_VERSION" \
      "" worker microvm/cloud-hypervisor
    helper cloudhv-firmware "$CLOUDHV_FIRMWARE_VERSION" x86_64 "$CLOUDHV_FIRMWARE_X86_64_SHA256" BSD-2-Clause-Patent \
      "https://github.com/cloud-hypervisor/edk2/releases/tag/$CLOUDHV_FIRMWARE_VERSION" \
      "" worker microvm/CLOUDHV.fd
  fi
}

# pack <directory> <name>: write $out/<name>.tar.gz from <directory>/<name>, the same bytes for the same files.
pack() {
  (cd "$1" && find "$2" -type d -exec chmod 0755 {} + \
    && tar --sort=name --mtime="@$(git -C "$root" log -1 --format=%ct)" --owner=0 --group=0 --numeric-owner -cf - "$2" \
      | gzip -n -9 >"$out/$2.tar.gz")
}

# embed_agent: put the Windows agent into the x86_64 worker package, in the place of its archive. It is of the same commit:
# a worker gives every Windows machine its own version.
embed_agent() {
  local work worker agent=sentinel-$version-x86_64-windows-agent commit
  [ -f "$out/$agent.zip" ] || return 0
  worker=sentinel-$version-x86_64-linux-worker
  [ -f "$out/$worker.tar.gz" ] || die "$out has the Windows agent and no x86_64 worker package for it"
  work=$(mktemp -d)
  tar -xzf "$out/$worker.tar.gz" -C "$work"
  commit=$(grep '^commit: ' "$work/$worker/BUILD-INFO")
  [ "$(member "$out/$agent.zip" "$agent/BUILD-INFO" | tr -d '\r' | grep '^commit: ')" = "$commit" ] \
    || die "$agent.zip is of another commit than the worker"
  [ -d "$work/$worker/microvm" ] || die "the worker package has no microvm/ for the Windows agent"
  member "$out/$agent.zip" "$agent/bin/sentinel-agent.exe" >"$work/$worker/microvm/sentinel-agent.exe"
  chmod 0644 "$work/$worker/microvm/sentinel-agent.exe"
  (cd "$work/$worker/microvm" && sha256sum sentinel-agent.exe >>SHA256SUMS)
  pack "$work" "$worker"
  rm -rf "$work" "${out:?}/$agent.zip"
}

# embed_workers: put every Linux worker package in $out into every server package there. A controller installs its
# workers from these files, so the two are always of one version.
embed_workers() {
  local work server name file
  work=$(mktemp -d)
  for server in "$out"/sentinel-"$version"-*-linux-server.tar.gz; do
    [ -f "$server" ] || continue
    name=$(basename "$server" .tar.gz)
    tar -xzf "$server" -C "$work"
    rm -rf "${work:?}/$name/workers"
    mkdir "$work/$name/workers"
    for file in "$out"/sentinel-"$version"-*-linux-worker.tar.gz; do
      [ -f "$file" ] || die "$out has no worker package for the server package to hand out"
      install -m 0644 "$file" "$work/$name/workers/"
    done
    (cd "$work/$name/workers" && sha256sum -- *.tar.gz >SHA256SUMS && chmod 0644 SHA256SUMS)
    pack "$work" "$name"
  done
  rm -rf "$work"
}

# assemble: the Windows agent in the worker, the workers in the server packages, then SHA256SUMS and
# release-manifest.json over every archive in $out.
assemble() {
  [ -d "$out" ] || die "$out does not exist"
  embed_agent
  embed_workers
  local commit date file base rest first=1 sha bytes kind os a
  commit=$(git -C "$root" rev-parse HEAD)
  # Of the commit and not of the clock: the same commit makes the same manifest.
  date=$(TZ=UTC git -C "$root" show -s --format=%cd --date=format-local:%Y-%m-%d HEAD)
  (cd "$out" && ls -1 | grep -E '^sentinel-.*\.(tar\.gz|zip)$' | LC_ALL=C sort | xargs sha256sum -- >SHA256SUMS) \
    || die "no release archives in $out"
  {
    printf '{\n  "schema": "sentinel.release/1",\n  "version": "%s",\n  "date": "%s",\n  "commit": "%s",\n  "artifacts": [' "$version" "$date" "$commit"
    while read -r sha file; do
      file=${file#\*}
      base=${file%.tar.gz}; base=${base%.zip}
      case "$base" in
        sentinel-"$version"-*) rest=${base#sentinel-"$version"-}; kind=${rest##*-} ;;
        *) die "$file does not carry version $version" ;;
      esac
      a=${rest%%-*}; os=${rest#*-}; os=${os%%-*}
      bytes=$(wc -c <"$out/$file" | tr -d ' ')
      [ $first = 1 ] || printf ','
      first=0
      printf '\n    {"file": "%s", "kind": "%s", "os": "%s", "arch": "%s", "sha256": "%s", "bytes": %s}' \
        "$file" "$kind" "$os" "$a" "$sha" "$bytes"
    done <"$out/SHA256SUMS"
    printf '\n  ],\n  "helpers": ['
    helpers_json
    printf '\n  ]\n}\n'
  } >"$out/release-manifest.json"
  echo "wrote SHA256SUMS and release-manifest.json in $out"
}

# listing <archive>: the entry names of a .tar.gz or .zip, one per line.
listing() {
  case "$1" in
    *.tar.gz) tar -tzf "$1" ;;
    *.zip) if command -v unzip >/dev/null; then unzip -Z1 "$1"; else tar -tf "$1"; fi ;;
  esac
}
# member <archive> <entry>: print one entry's content.
member() {
  case "$1" in
    *.tar.gz) tar -xzOf "$1" "$2" ;;
    *.zip) if command -v unzip >/dev/null; then unzip -p "$1" "$2"; else tar -xOf "$1" "$2"; fi ;;
  esac
}

# check_digest <file> <expected sha256> <what>: die unless the file has the pinned digest.
check_digest() {
  local actual
  [ -n "$2" ] || die "$3 has no digest in scripts/release/pins.env"
  actual=$(sha256sum "$1" | cut -d' ' -f1)
  [ "$actual" = "$2" ] || die "$3: sha256 is $actual, pinned $2 ($1)"
}

# stage_web <top>: add web/, the built interface and the Node that runs it.
stage_web() {
  local top=$1 name unpack=$stage/node-unpacked
  name=$(node_archive)
  [ -f "$assets/$name.tar.gz" ] || die "$assets/$name.tar.gz is missing; run package.sh fetch-assets, or pass --skip-web"
  check_digest "$assets/$name.tar.gz" "$(node_pin TGZ_SHA256)" "the Node archive"
  mkdir -p "$unpack"
  tar -xzf "$assets/$name.tar.gz" -C "$unpack" "$name/bin/node" "$name/LICENSE"
  check_digest "$unpack/$name/bin/node" "$(node_pin SHA256)" "the Node executable"
  (cd "$root" && pnpm install --frozen-lockfile && pnpm -C web build) || die "the web interface does not build"
  mkdir -p "$top/web"
  cp -a "$root/web/.next/standalone/." "$top/web/"
  chmod -R u=rwX,go=rX "$top/web"
  install -D -m 0755 "$unpack/$name/bin/node" "$top/web/bin/node"
  install -m 0644 "$unpack/$name/LICENSE" "$top/web/NODE-LICENSE"
  rm -rf "$unpack"
}

# fetch-assets: what a build needs and $assets lacks: the pinned Node, Firecracker and Cloud Hypervisor, downloaded, and
# the guest kernel, built in a container.
fetch_assets() {
  local node name kernel sha url
  node=$(node_archive)
  mkdir -p "$assets"
  has "$node.tar.gz" "$(node_pin TGZ_SHA256)" || {
    curl -fsSL -o "$assets/$node.part" "https://nodejs.org/dist/$NODE_VERSION/$node.tar.gz" || die "cannot download $node.tar.gz"
    check_digest "$assets/$node.part" "$(node_pin TGZ_SHA256)" "$node.tar.gz"
    mv "$assets/$node.part" "$assets/$node.tar.gz"
  }
  [ "$arch" = x86_64 ] && [ $skip_microvm = 0 ] || { echo "$assets has $node.tar.gz"; return; }
  name=firecracker-$FIRECRACKER_VERSION-x86_64.tgz
  has "$name" "$FIRECRACKER_X86_64_TGZ_SHA256" || {
    curl -fsSL -o "$assets/$name.part" "https://github.com/firecracker-microvm/firecracker/releases/download/$FIRECRACKER_VERSION/$name" \
      || die "cannot download $name"
    check_digest "$assets/$name.part" "$FIRECRACKER_X86_64_TGZ_SHA256" "$name"
    mv "$assets/$name.part" "$assets/$name"
  }
  while read -r name _ sha url; do
    name=windows/$name
    has "$name" "$sha" && continue
    mkdir -p "$(dirname "$assets/$name")"
    curl -fsSL -o "$assets/$name.part" "$url" || die "cannot download $url"
    [ "$name" != windows/cloud-hypervisor ] || without_flush_hint "$assets/$name.part"
    check_digest "$assets/$name.part" "$sha" "$name"
    mv "$assets/$name.part" "$assets/$name"
  done < <(windows_files; [ $accepted = 0 ] || windows_libraries | sed 's,^windows/\([^ ]*\),\1 0644,')
  kernel=vmlinux-$KERNEL_VERSION
  has "$kernel" "$KERNEL_SHA256" || "$root/bench/microvm/build-kernel.sh" "$(realpath "$assets")"
  check_digest "$assets/$kernel" "$KERNEL_SHA256" "the guest kernel"
  echo "$assets has $node.tar.gz, Firecracker, Cloud Hypervisor and $kernel"
  [ $accepted = 1 ] || echo "without Microsoft's libraries there is no agent for Windows jobs: read the terms (docs/releasing.md), then add --accept-microsoft-terms"
}

# without_flush_hint <file>: make the packaged Cloud Hypervisor of the released one (scripts/release/pins.env says why).
without_flush_hint() {
  check_digest "$1" "$CLOUD_HYPERVISOR_RELEASE_SHA256" "the released Cloud Hypervisor"
  printf '\x28' | dd of="$1" bs=1 seek="$CLOUD_HYPERVISOR_FLUSH_HINT_AT" conv=notrunc status=none
}

# has <file> <sha256>: whether $assets holds exactly that file.
has() { [ -f "$assets/$1" ] && printf '%s  %s\n' "$2" "$assets/$1" | sha256sum --check --status; }

# stage_microvm <top>: add microvm/ to the x86_64 worker package under <top>.
stage_microvm() {
  local top=$1 tgz kernel unpack fc f mode sha
  tgz=$assets/firecracker-$FIRECRACKER_VERSION-x86_64.tgz
  kernel=$assets/vmlinux-$KERNEL_VERSION
  for f in "$tgz" "$kernel" "$kernel.config" "$kernel.build"; do
    [ -f "$f" ] || die "$f is missing; run package.sh fetch-assets, or pass --skip-microvm"
  done
  check_digest "$tgz" "$FIRECRACKER_X86_64_TGZ_SHA256" "the Firecracker archive"
  check_digest "$kernel" "$KERNEL_SHA256" "the guest kernel"
  check_digest "$kernel.config" "$KERNEL_CONFIG_SHA256" "the guest kernel configuration"
  unpack=$stage/firecracker-unpacked
  mkdir -p "$unpack"
  tar -xzf "$tgz" -C "$unpack"
  fc=$unpack/release-$FIRECRACKER_VERSION-x86_64
  check_digest "$fc/firecracker-$FIRECRACKER_VERSION-x86_64" "$FIRECRACKER_X86_64_SHA256" "the Firecracker executable"
  mkdir -p "$top/microvm/licenses"
  install -m 0755 "$fc/firecracker-$FIRECRACKER_VERSION-x86_64" "$top/microvm/firecracker"
  install -m 0644 "$kernel" "$top/microvm/vmlinux"
  install -m 0644 "$kernel.config" "$top/microvm/vmlinux.config"
  install -m 0644 "$kernel.build" "$top/microvm/vmlinux.build"
  install -m 0755 bench/microvm/build-kernel.sh "$top/microvm/build-kernel.sh"
  install -m 0644 scripts/release/microvm-SOURCES.md "$top/microvm/SOURCES.md"
  for f in LICENSE NOTICE THIRD-PARTY; do
    install -m 0644 "$fc/$f" "$top/microvm/licenses/firecracker-$f"
  done
  while read -r f mode sha _; do
    [ -f "$assets/windows/$f" ] || die "$assets/windows/$f is missing; run package.sh fetch-assets, or pass --skip-microvm"
    check_digest "$assets/windows/$f" "$sha" "$f"
    install -m "$mode" "$assets/windows/$f" "$top/microvm/$f"
  done < <(windows_files)
  (cd "$top/microvm" && sha256sum firecracker vmlinux vmlinux.config cloud-hypervisor CLOUDHV.fd >SHA256SUMS && chmod 0644 SHA256SUMS)
  rm -rf "$unpack"
}

verify() {
  [ -f "$out/SHA256SUMS" ] || die "$out/SHA256SUMS does not exist; run build or assemble first"
  [ -f "$out/release-manifest.json" ] || die "$out/release-manifest.json does not exist; run build or assemble first"
  (cd "$out" && sha256sum --check --strict SHA256SUMS) || die "checksum verification failed"
  local scratch status=0 kind name entry top sha file manifest_commit info
  manifest_commit=$(sed -n 's/^  "commit": "\(.*\)",$/\1/p' "$out/release-manifest.json")
  # Every archive in SHA256SUMS has the same digest in the manifest, and the reverse.
  while read -r sha file; do
    file=${file#\*}
    grep -q "\"file\": \"$file\".*\"sha256\": \"$sha\"" "$out/release-manifest.json" \
      || { echo "error: $file: release-manifest.json disagrees with SHA256SUMS" >&2; status=1; }
  done <"$out/SHA256SUMS"
  [ "$(grep -c '"file":' "$out/release-manifest.json")" = "$(wc -l <"$out/SHA256SUMS" | tr -d ' ')" ] \
    || { echo "error: release-manifest.json and SHA256SUMS list different numbers of archives" >&2; status=1; }
  python3 -I "$root/scripts/release/verify-manifest.py" "$out/release-manifest.json" --dir "$out" --pins "$root/scripts/release/pins.env" \
    || status=1
  scratch=$(mktemp -d)
  trap 'rm -rf "$scratch"' RETURN
  for kind in server worker cli; do
    name=$(archive_name $kind)
    [ -f "$out/$name.tar.gz" ] || die "$name.tar.gz is not in $out"
    grep -q " \*\?$name.tar.gz\$" "$out/SHA256SUMS" || die "$name.tar.gz is not listed in SHA256SUMS"
    tar -xzf "$out/$name.tar.gz" -C "$scratch"
    top=$scratch/$name
    for entry in $(expected $kind); do
      [ -f "$top/$entry" ] || { echo "error: $name.tar.gz lacks $entry" >&2; status=1; }
    done
    grep -q "^commit: $manifest_commit\$" "$top/BUILD-INFO" \
      || { echo "error: $name.tar.gz was not built from the manifest's commit" >&2; status=1; }
    if [ $kind = worker ]; then
      # Not a pipe into grep -q: readelf would die of the closed pipe, and pipefail read that as "static".
      if [[ $(readelf -lW "$top/bin/sentinel-agent") == *INTERP* ]]; then
        echo "error: $name: bin/sentinel-agent is not statically linked" >&2; status=1
      fi
    fi
    "$top/bin/sentinel" --version >/dev/null || { echo "error: $name: bin/sentinel does not run" >&2; status=1; }
    if [ $kind = worker ] && [ $with_microvm = 1 ]; then
      (cd "$top/microvm" && sha256sum --check --strict --quiet SHA256SUMS) \
        || { echo "error: $name.tar.gz: microvm/SHA256SUMS does not match its files" >&2; status=1; }
    fi
    if [ $kind = server ]; then
      (cd "$top/workers" && sha256sum --check --strict --quiet SHA256SUMS) \
        || { echo "error: $name.tar.gz: workers/SHA256SUMS does not match its files" >&2; status=1; }
    fi
    echo "ok  $name.tar.gz"
  done
  # Archives of other machines cannot run here, but have to be of the same commit.
  for file in "$out"/sentinel-"$version"-*; do
    name=$(basename "$file"); name=${name%.tar.gz}; name=${name%.zip}
    info=$(member "$file" "$name/BUILD-INFO")
    grep -q "^commit: $manifest_commit" <<<"$info" \
      || { echo "error: $(basename "$file") was not built from the manifest's commit" >&2; status=1; }
  done
  # Windows CLI archives from package.ps1: checked by content only; they cannot run here.
  for file in "$out"/sentinel-"$version"-*-windows-cli.zip; do
    [ -f "$file" ] || continue
    name=$(basename "$file" .zip)
    for entry in bin/sentinel.exe BUILD-INFO LICENSE THIRD-PARTY-LICENSES.md; do
      listing "$file" | grep -qx "$name/$entry" || { echo "error: $name.zip lacks $entry" >&2; status=1; }
    done
    info=$(member "$file" "$name/BUILD-INFO" | tr -d '\r')
    printf '%s\n' "$info" | grep -q "^commit: $manifest_commit\$" \
      || { echo "error: $name.zip was not built from the manifest's commit" >&2; status=1; }
    echo "ok  $name.zip"
  done
  return $status
}

case "$mode" in
  verify) verify; exit ;;
  assemble) assemble; exit ;;
  fetch-assets) fetch_assets; exit ;;
  build) ;;
  *) die "usage: package.sh build|fetch-assets|assemble|verify [options; see the top of this file]" ;;
esac

cd "$root"
commit=$(git rev-parse HEAD)
if [ $allow_dirty = 0 ] && [ -n "$(git status --porcelain --untracked-files=no)" ]; then
  die "the working tree has uncommitted changes; commit them, or pass --allow-dirty for a development package"
fi
dirty=false
[ -n "$(git status --porcelain --untracked-files=no)" ] && dirty=true

rm -rf "$out"
mkdir -p "$out"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

# package <kind> <binary file> <extra file>...: stage and archive one package.
package() {
  local kind=$1 binary=$2 name top
  shift 2
  name=$(archive_name "$kind")
  top=$stage/$name
  mkdir -p "$top/bin"
  install -m 0755 "$binary" "$top/bin/"
  install -m 0644 LICENSE "$top/LICENSE"
  install -m 0644 THIRD-PARTY-LICENSES.md "$top/THIRD-PARTY-LICENSES.md"
  for file in "$@"; do
    mkdir -p "$top/examples"
    install -m 0644 "$file" "$top/examples/"
  done
  if [ "$kind" = worker ]; then install -m 0755 "$agent_binary" "$top/bin/"; fi
  if [ "$kind" = worker ] && [ $with_microvm = 1 ]; then stage_microvm "$top"; fi
  if [ "$kind" = server ] && [ $skip_web = 0 ]; then stage_web "$top"; fi
  {
    echo "package: $kind"
    echo "version: $version"
    echo "commit: $commit"
    echo "dirty: $dirty"
    echo "arch: $arch"
    echo "rustc: $(rustc --version)"
  } >"$top/BUILD-INFO"
  chmod 0644 "$top/BUILD-INFO"
  pack "$stage" "$name"
  echo "packaged $name.tar.gz"
}

# package_agent: the agent of Windows machines in an archive of its own, for embed_agent.
package_agent() {
  local name=sentinel-$version-x86_64-windows-agent triple=x86_64-pc-windows-msvc libraries=$stage/windows file sha archives=()
  while read -r file sha _; do
    [ -f "$assets/$file" ] || { echo "no agent for Windows jobs: $assets/$file is missing (docs/releasing.md)"; return 0; }
    check_digest "$assets/$file" "$sha" "$file"
    archives+=("$assets/$file")
  done < <(windows_libraries)
  # In small letters: a linker on Linux does not find kernel32.lib in kernel32.Lib.
  python3 -I - "$libraries" "${archives[@]}" <<'PY'
import pathlib, re, sys, zipfile
to = pathlib.Path(sys.argv[1])
to.mkdir()
for archive in sys.argv[2:]:
    with zipfile.ZipFile(archive) as files:
        for name in files.namelist():
            found = re.fullmatch(r"(?:c/um|c/ucrt|Contents/VC/Tools/MSVC/[^/]+/lib)/x64/([^/]+\.lib)", name, re.IGNORECASE)
            if found:
                (to / found[1].lower()).write_bytes(files.read(name))
PY
  # Neither the time nor a path of this build goes into the file.
  LIB=$libraries CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER=rust-lld cargo build --locked --release -p sentinel-agent --target "$triple" \
    --config 'target.x86_64-pc-windows-msvc.rustflags = ["-C", "link-arg=/Brepro", "-C", "link-arg=/DEBUG:NONE"]'
  {
    echo "package: agent"
    echo "version: $version"
    echo "commit: $commit"
    echo "dirty: $dirty"
    echo "arch: x86_64"
    echo "rustc: $(rustc --version)"
    echo "libraries: Visual C++ $WINDOWS_CRT_VERSION, Windows SDK $WINDOWS_SDK_VERSION"
  } >"$stage/agent-info"
  python3 -I - "$out/$name.zip" "$name" "$(git log -1 --format=%ct)" "$target_dir/$triple/release/sentinel-agent.exe" "$stage/agent-info" <<'PY'
import sys, time, zipfile
archive, name, seconds, program, info = sys.argv[1:]
files = {"BUILD-INFO": info, "LICENSE": "LICENSE", "THIRD-PARTY-LICENSES.md": "THIRD-PARTY-LICENSES.md", "bin/sentinel-agent.exe": program}
with zipfile.ZipFile(archive, "w") as made:
    for entry, path in files.items():
        with open(path, "rb") as file:
            made.writestr(zipfile.ZipInfo(f"{name}/{entry}", time.gmtime(int(seconds))[:6]), file.read())
PY
  rm -rf "$libraries"
  echo "packaged $name.zip"
}

triple=$arch-unknown-linux-musl
cargo build --locked --release -p sentinel-agent --target "$triple"
agent_binary=$target_dir/$triple/release/sentinel-agent
cargo build --locked --release -p sentinel --features server
package server "$target_dir/release/sentinel" examples/server.toml examples/sentinel-server.service examples/sentinel-web.service \
  examples/server-container.toml examples/Containerfile.server examples/Containerfile.web examples/compose.server.yaml examples/sentinel.nginx.conf examples/Caddyfile examples/sentinel.traefik.yaml examples/sentinel-bridge@.socket examples/sentinel-bridge@.service examples/sentinel-server.container examples/sentinel-web.container examples/sentinel.network examples/sentinel-data.volume
cargo build --locked --release -p sentinel --features worker
package worker "$target_dir/release/sentinel" examples/worker.toml examples/sentinel-worker.service \
  examples/Containerfile.worker examples/compose.worker.yaml
cargo build --locked --release -p sentinel
package cli "$target_dir/release/sentinel"
if [ $with_microvm = 1 ]; then package_agent; fi

assemble
verify
echo "release packages and SHA256SUMS are in $out"
