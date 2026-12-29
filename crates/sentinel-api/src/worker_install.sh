#!/bin/sh
# Makes this machine a Sentinel worker, upgrades one, or removes one.
#
# Served by a Sentinel controller, the same to everyone; it holds no secret. It downloads the controller's own
# worker release, checks it against the digest below, and hands over to the installer inside it. Run it as root:
#
#   sh install.sh install [--name NAME] [--job-network none|egress] [--with-packages] [--disk GIB] < file-with-the-enrollment-secret
#   sh install.sh upgrade
#   sh install.sh uninstall [--keep-data]
#
# Exit status: 0 done, 1 failed and undone, 2 refused with nothing changed, 4 installed but not ready for jobs.
set -eu
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH

# --- settings begin ---
CONTROLLER_URL=''
VERSION=''
ARCHIVE_URL_X86_64=''
ARCHIVE_SHA256_X86_64=''
ARCHIVE_URL_AARCH64=''
ARCHIVE_SHA256_AARCH64=''
# --- settings end ---

MAX_BYTES=536870912

refuse() {
    printf 'refused: %s\nNothing was changed on this machine.\n' "$*" >&2
    exit 2
}

download() {
    # Plain http only when the controller itself is reached that way, which it allows on its own machine alone.
    case $CONTROLLER_URL in http://*) protocols='=http,https' ;; *) protocols='=https' ;; esac
    if command -v curl >/dev/null 2>&1; then
        curl --fail --silent --show-error --location --proto "$protocols" --max-redirs 3 --retry 5 \
            --connect-timeout 20 --max-time 1800 --max-filesize "$MAX_BYTES" --output "$2" "$1"
    elif command -v wget >/dev/null 2>&1; then
        wget --quiet --max-redirect=3 --timeout=30 --tries=5 --output-document="$2" "$1"
    else
        refuse "this machine has neither curl nor wget"
    fi
}

main() {
    case ${1:-} in
        install | upgrade | uninstall) ;;
        *)
            echo "usage: sh $0 install [--name NAME] [--job-network none|egress] [--with-packages] [--disk GIB] | upgrade | uninstall [--keep-data]" >&2
            exit 2
            ;;
    esac
    [ "$(uname -s)" = Linux ] || refuse "a worker runs on Linux, and this is $(uname -s)"
    case $(uname -m) in
        x86_64 | amd64) url=$ARCHIVE_URL_X86_64 sha256=$ARCHIVE_SHA256_X86_64 ;;
        aarch64 | arm64) url=$ARCHIVE_URL_AARCH64 sha256=$ARCHIVE_SHA256_AARCH64 ;;
        *) url='' sha256='' ;;
    esac
    [ -n "$url" ] || refuse "the controller has no worker for this machine's architecture, $(uname -m)"
    [ "$(id -u)" -eq 0 ] || refuse "run it as root, for example with sudo"
    for tool in tar gzip sha256sum; do
        command -v "$tool" >/dev/null 2>&1 || refuse "this machine lacks $tool"
    done

    stage=$(mktemp -d /var/tmp/sentinel-worker.XXXXXX)
    trap 'rm -rf -- "$stage"' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM HUP
    download "$url" "$stage/worker.tar.gz" || refuse "cannot download the worker from $url"
    echo "$sha256  $stage/worker.tar.gz" | sha256sum -c --quiet - >/dev/null 2>&1 ||
        refuse "the downloaded worker does not match the published digest"
    mkdir "$stage/worker"
    tar -xzf "$stage/worker.tar.gz" -C "$stage/worker" --strip-components=1 --no-same-owner ||
        refuse "the downloaded worker cannot be unpacked in /var/tmp"
    sentinel=$stage/worker/bin/sentinel
    "$sentinel" --version >/dev/null || refuse "the worker does not run on this machine (see above)"
    printf '%-10s%s\n' download "sentinel worker $VERSION, digest verified"

    command=$1
    shift
    case $command in
        install) set -- "$@" --controller-url "$CONTROLLER_URL" --source "$stage/worker" ;;
        upgrade) set -- "$@" --source "$stage/worker" ;;
    esac
    "$sentinel" worker "$command" "$@"
}

# Called on the last line, so a copy cut short does nothing.
main "$@"
