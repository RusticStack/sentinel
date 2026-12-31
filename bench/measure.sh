#!/usr/bin/env bash
# The final measurements of a commit, one command each, on the verification hosts (scripts/verify/on-host.sh).
#
#   bench/measure.sh g1 [microvm]                the engine's overhead on the three lanes, in containers or microVMs: about 45 minutes
#   bench/measure.sh g2 LANE=OWNER/REPO...       the same lanes on GitHub's own runner on that host; then the gate
#   bench/measure.sh rest                        memory, wake-ups and CPU at rest and per running job: about 6 minutes
#   bench/measure.sh check LANE                  what g2 does on the host and in the clone, short of GitHub
#
# Everything that decides the numbers is committed first. Each measurement has the machine to itself and waits for that.
# New records are appended to bench/records; commit them with the text of docs/performance.md.
#
# g2 needs `gh` signed in to an account that administers the forks. In each fork it pushes the branch sentinel-bench,
# turns Actions on, and asks for approval of every outsider's run before a runner of yours is there. It registers the
# runners for the time of the series and deletes them after it. Take g1 on the same day.
set -euo pipefail

die() { echo "error: $*" >&2; exit 1; }
cd "$(git rev-parse --show-toplevel)"
mode=${1:-}
[ -n "$mode" ] && shift || { sed -n '2,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//' >&2; exit 2; }
[ -z "$(git status --porcelain -- . ':!bench/records')" ] || die "commit first: a record names the commit it measured"
name=bench
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

on_host() { SENTINEL_VERIFY_MAX=14400 scripts/verify/on-host.sh -H kvm "$@"; }
# keep <file>: appends the records among what a measurement printed.
keep() { grep '^{"schema"' "$work/out" >>"bench/records/$1" || die "nothing was measured"; }
# A build that failed must not leave an older binary to be measured.
build='set -eo pipefail
cargo build --release --locked --all-features -p sentinel 2>&1 | tail -1
cargo build --release --locked -p sentinel-agent --target "$(uname -m)-unknown-linux-musl" 2>&1 | tail -1
export SENTINEL_AGENT=$PWD/target/$(uname -m)-unknown-linux-musl/release/sentinel-agent
'

case $mode in
  g1)
    isolation=${1:-container}
    [[ $isolation = container || $isolation = microvm ]] || die "g1 runs in container or microvm, not $isolation"
    # Built before it waits for the machine.
    on_host $name "$build"
    code=0
    on_host -x $name "$build"'
export SENTINEL_BENCH_HOST_LABEL=kvm-host
out=$TMPDIR/pilots.jsonl
assets=${SENTINEL_ASSETS:-/var/tmp/sv/assets} kernels=("${SENTINEL_ASSETS:-/var/tmp/sv/assets}"/vmlinux-*[0-9])
export SENTINEL_FIRECRACKER=$assets/firecracker SENTINEL_GUEST_KERNEL=${kernels[-1]}
for lane in cli ripgrep gson; do
  upstream=$(python3 -c "import json, sys; print(json.load(open(\"bench/pilots.json\"))[\"lanes\"][sys.argv[1]][\"upstream\"])" $lane)
  python3 bench/pilot.py $lane --isolation '"$isolation"' --clone "https://github.com/$upstream.git" --binary target/release/sentinel --quiet 10 --out "$out"
done
[ '"$isolation"' = microvm ] || python3 bench/gates.py g1 "$out"' | tee "$work/out" || code=$?
    keep pilots.jsonl
    exit $code
    ;;
  rest)
    web='pnpm install --frozen-lockfile 2>&1 | tail -1
pnpm -C web build 2>&1 | tail -1
'
    on_host $name "$build$web"
    on_host -x $name "$build$web"'
export SENTINEL_BENCH_HOST_LABEL=kvm-host
python3 bench/rest.py --binary target/release/sentinel --web web/.next/standalone/server.mjs' | tee "$work/out"
    keep rest.jsonl
    ;;
  g2 | check) ;;
  *) die "unknown measurement $mode" ;;
esac
[ "$mode" = g2 ] || [ "$mode" = check ] || exit 0

for python in python3 python; do ! "$python" -c '' 2>/dev/null || break; done
[ $# -gt 0 ] || die "name the lanes: cli=OWNER/REPO ripgrep=OWNER/REPO gson=OWNER/REPO"

if [ "$mode" = check ]; then
  "$python" bench/github.py branch "$1" - "$work/clone"
  git -C "$work/clone" show --stat --format=%P sentinel-bench
  on_host $name "python3 bench/github.py prepare $1 && ../github/bench-$1-1/runner/config.sh --version"
  exit
fi

ids() { gh api "repos/$repo/actions/runners?per_page=100" --jq ".runners[] | select(.name | startswith(\"bench-$lane-\")) | select($1) | .id"; }
retire() {
  [ -z "${serving:-}" ] || { on_host -k $name || true; wait "$serving" || true; serving=; }
  for id in $(ids true); do gh api -X DELETE "repos/$repo/actions/runners/$id" || true; done
}
for pair in "$@"; do
  lane=${pair%%=*} repo=${pair#*=}
  [ "$lane" != "$pair" ] || die "$pair is not LANE=OWNER/REPO"
  gh api -X PUT "repos/$repo/actions/permissions" -F enabled=true -f allowed_actions=all
  gh api -X PUT "repos/$repo/actions/permissions/fork-pr-contributor-approval" -f approval_policy=all_external_contributors
  "$python" bench/github.py branch "$lane" "$repo" "$work/$lane"
  on_host $name "python3 bench/github.py prepare $lane; echo; SENTINEL_BENCH_HOST_LABEL=kvm-host python3 -c 'import sys; sys.path.insert(0, \"bench\"); import json, record; print(\"host\", json.dumps(record.host()))'" >"$work/site"
  sed -n '/BEGIN PUBLIC/,/END PUBLIC/p' "$work/site" >"$work/key"
  host=$(sed -n 's/^host //p' "$work/site")
  # The command of a run is an argument on the host, and those are public there: only that host can read the token.
  token=$(gh api -X POST "repos/$repo/actions/runners/registration-token" --jq .token | tr -d '\r\n' \
    | openssl pkeyutl -encrypt -pubin -inkey "$work/key" -pkeyopt rsa_padding_mode:oaep | openssl base64 -A)
  trap 'retire; rm -rf "$work"' EXIT
  on_host $name "python3 bench/github.py register $lane $repo $token"
  on_host -x $name "exec python3 bench/github.py serve $lane" >"$work/serve" 2>&1 &
  serving=$!
  wanted=$(ids true | wc -l)
  until [ "$(ids '.status == "online"' | wc -l)" -ge "$wanted" ]; do
    kill -0 $serving 2>/dev/null || die "the runner ended: $(tail -5 "$work/serve")"
    sleep 10
  done
  since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  "$python" bench/github.py sample "$lane" "$repo" "$work/$lane"
  retire
  trap 'rm -rf "$work"' EXIT
  "$python" bench/github.py collect "$lane" "$repo" --since "$since" --runner-prefix "bench-$lane-" --host "$host" >"$work/out"
  keep github.jsonl
done
on_host $name 'python3 bench/gates.py g2'
