#!/usr/bin/env bash
# Measures G08's committed generic-Git fixtures through a real controller and worker.
#
#   scripts/git-fixtures/controller-run.sh <server-package-dir> <worker-package-dir> <work-dir> [fixture ...]
#
# The default fixture set is the whole matrix. Set SENTINEL_FIXTURE_REUSE=1 to use
# fixtures that are already up; otherwise each selected fixture is recreated first.
# The controller and worker stay on host loopback. Hook posts cross the rootless
# Podman network boundary through netns-forward.py, a test-only TCP<->Unix bridge.
set -euo pipefail
. "$(dirname -- "$0")/lib.sh"
fx_shipped_hook

SP_DIR=${1:?server package dir}
WP_DIR=${2:?worker package dir}
WORK=${3:?work dir}
shift 3
if [ "$#" -gt 0 ]; then NAMES="$*"; else NAMES=$FX_NAMES; fi
mkdir -p "$WORK"
[ -z "$(ls -A "$WORK")" ] || fx_die "$WORK is not empty"
WORK=$(cd "$WORK" && pwd)
S=$SP_DIR/bin/sentinel
W=$WP_DIR/bin/sentinel
[ -x "$S" ] && [ -x "$W" ] || fx_die "release package binaries are missing"
DATA=$WORK/controller
WDATA=$WORK/worker
API=47080
LINK=47443
PIDS=
SERVER_PID=
WORKER_PID=
INNER_WRAP=

cleanup() {
    for p in $WORKER_PID $SERVER_PID $PIDS; do
        [ -n "$p" ] && kill "$p" 2>/dev/null || true
    done
    for f in "$WORK/inside-forward.pid" "$WORK/host-forward.pid"; do
        [ -s "$f" ] && kill "$(cat "$f")" 2>/dev/null || true
    done
    [ -n "$INNER_WRAP" ] && kill "$INNER_WRAP" 2>/dev/null || true
    if [ -n "${BARE_CONTAINER:-}" ]; then
        fx_rt exec "$BARE_CONTAINER" sh -c \
            'if [ -f /srv/git/app.git/hooks/post-receive.off ]; then mv /srv/git/app.git/hooks/post-receive.off /srv/git/app.git/hooks/post-receive; fi' \
            2>/dev/null || true
    fi
}
trap cleanup EXIT

step() { echo; echo "=== $*"; }
adm() { local p=$1; shift; local parts=($p); printf 'correct horse battery staple' | "$S" admin "${parts[@]}" --data-dir "$DATA" "$@"; }
srcadm() { "$S" admin source --actor "$ACTOR" --data-dir "$DATA" "$@"; }
json_field() { python3 -c 'import json,sys; print(json.load(sys.stdin)[sys.argv[1]])' "$1"; }

step "fixtures"
fx_preflight controller-run
[ "$FX_RUNTIME" = podman ] || fx_die "controller-run needs rootless Podman (the hook bridge uses its network namespace)"
fx_add_host
for name in $NAMES; do
    case " $FX_NAMES " in *" $name "*) ;; *) fx_die "unknown fixture $name" ;; esac
    if [ "${SENTINEL_FIXTURE_REUSE:-0}" != 1 ]; then
        "$(dirname -- "$0")/$name.sh" up >/dev/null
    fi
    [ -s "$(fx_state "$name")/bindings.sh" ] || fx_die "$name has no fixture binding"
    echo "$name ready"
done

step "source destinations"
mkdir -p "$DATA" "$WDATA"
: >"$WORK/remotes"
for name in $NAMES; do
    # shellcheck disable=SC1090
    . "$(fx_state "$name")/bindings.sh"
    printf '%s\n' "$FIXTURE_REMOTE" >>"$WORK/remotes"
done
python3 - "$WORK/remotes" "$DATA/source-destinations.json" <<'PY'
import json, sys
from urllib.parse import urlsplit
src, out = sys.argv[1:3]
authorities = []
for line in open(src, encoding="utf8"):
    u = urlsplit(line.strip())
    host = u.hostname or ""
    if u.scheme not in ("https", "ssh") or not host:
        raise SystemExit(f"unsupported remote {line.strip()}")
    authority = f"{u.scheme}://"
    if u.username:
        authority += u.username + "@"
    authority += host
    if u.port is not None:
        authority += f":{u.port}"
    if authority not in authorities:
        authorities.append(authority)
with open(out, "w", encoding="utf8") as f:
    json.dump(authorities, f)
    f.write("\n")
PY
chmod 600 "$DATA/source-destinations.json"
cat "$DATA/source-destinations.json"

step "admin setup"
adm bootstrap --username root >/dev/null
adm "key create" >/dev/null
TENANT=$(adm "tenant create" --slug acme | tr -d '\n')
ACTOR=$(adm status | sed -n 's/.*subject=\([^ ]*\).*/\1/p' | head -1)
[ -n "$TENANT" ] && [ -n "$ACTOR" ] || fx_die "admin setup did not produce a tenant and actor"
adm "pool create" --name local --tenant acme >/dev/null
adm "worker enroll" --pool local >"$WDATA/enrollment" 2>"$WDATA/enrollment.log"
chmod 600 "$WDATA/enrollment" "$WDATA/enrollment.log"
printf 'tenant=%s actor=%s\n' "$TENANT" "$ACTOR"

write_hook_env() { # NAME REPO SECRET
    local name=$1 repo=$2 secret=$3 state container url disk_path hooks
    state=$(fx_state "$name")
    container=$(fx_container "$name")
    url="http://host.containers.internal:$API/api/v1/intake/$repo"
    fx_hook_env "$state/hook.env" "$secret" "$url"
    case "$name" in
        bare-sshd)
            fx_rt exec -i -u git "$container" sh -c \
                "cat > /srv/git/app.git/hooks/sentinel-hook.env && chmod 600 /srv/git/app.git/hooks/sentinel-hook.env" \
                <"$state/hook.env"
            ;;
        gitea-*|forgejo-*)
            fx_rt exec -i -u git "$container" sh -c \
                "cat > /data/git/repositories/ci/app.git/hooks/post-receive.d/sentinel-hook.env && chmod 600 /data/git/repositories/ci/app.git/hooks/post-receive.d/sentinel-hook.env" \
                <"$state/hook.env"
            ;;
        gitlab-ssh)
            disk_path=$(fx_rt exec "$container" gitlab-rails runner "puts Project.find_by_full_path('root/gitlab-app').repository.disk_path" 2>/dev/null | tr -d '\r\n')
            case "$disk_path" in *.git) ;; *) disk_path=$disk_path.git ;; esac
            hooks="/var/opt/gitlab/git-data/repositories/$disk_path/custom_hooks"
            fx_rt exec -i "$container" sh -c \
                "cat > '$hooks/sentinel-hook.env' && chmod 600 '$hooks/sentinel-hook.env' && chown git:git '$hooks/sentinel-hook.env'" \
                <"$state/hook.env"
            ;;
    esac
}

step "bind repositories and aim hooks at this controller"
: >"$WORK/sources.tsv"
for name in $NAMES; do
    # shellcheck disable=SC1090
    . "$(fx_state "$name")/bindings.sh"
    created=$(srcadm create --tenant "$TENANT" --name "$name")
    repo=$(printf '%s' "$created" | json_field repo)
    srcadm bind --repo "$repo" --expected 0 <"$FIXTURE_BINDING" >/dev/null
    hook=$(srcadm hook-token --repo "$repo" | tr -d '\n')
    write_hook_env "$name" "$repo" "$hook"
    printf '%s\t%s\n' "$name" "$repo" >>"$WORK/sources.tsv"
    echo "$name repo=$repo"
done

step "start controller"
cat >"$WORK/server.toml" <<EOF_CONFIG
data_dir = "$DATA"
log_format = "json"
listen = "127.0.0.1:$LINK"
api_listen = "127.0.0.1:$API"
EOF_CONFIG
"$S" server --config "$WORK/server.toml" >"$WORK/server.log" 2>&1 &
SERVER_PID=$!
for n in $(seq 1 150); do
    grep -q link_listening "$WORK/server.log" && grep -q api_listening "$WORK/server.log" && break
    kill -0 "$SERVER_PID" 2>/dev/null || { cat "$WORK/server.log"; fx_die "controller exited"; }
    sleep 0.2
done
FP=$(sed -n 's/.*"event":"link_listening".*"fingerprint":"\([0-9a-f]*\)".*/\1/p' "$WORK/server.log" | head -1)
[ -n "$FP" ] || { cat "$WORK/server.log"; fx_die "controller did not listen"; }
curl -fsS -m 5 "http://127.0.0.1:$API/api/v1/health" >"$WORK/controller-health.json"
cat "$WORK/controller-health.json"; echo

step "start hook forwarding across the rootless network boundary"
GATEWAY=$(fx_rt network inspect podman --format '{{(index .Subnets 0).Gateway}}')
NETNS=${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/containers/networks/rootless-netns/rootless-netns
[ -e "$NETNS" ] || fx_die "rootless podman network namespace is missing"
python3 "$(dirname -- "$0")/netns-forward.py" host --unix "$WORK/forward.sock" \
    --connect-host 127.0.0.1 --connect-port "$API" --ready "$WORK/host-forward.ready" \
    --pid-file "$WORK/host-forward.pid" >"$WORK/host-forward.log" 2>&1 &
PIDS="$PIDS $!"
podman unshare nsenter --net="$NETNS" python3 "$(dirname -- "$0")/netns-forward.py" inside-netns \
    --listen-host "$GATEWAY" --listen-port "$API" --unix "$WORK/forward.sock" \
    --ready "$WORK/inside-forward.ready" --pid-file "$WORK/inside-forward.pid" \
    >"$WORK/inside-forward.log" 2>&1 &
INNER_WRAP=$!
for n in $(seq 1 80); do
    [ -s "$WORK/host-forward.ready" ] && [ -s "$WORK/inside-forward.ready" ] && break
    sleep 0.1
done
[ -s "$WORK/host-forward.ready" ] && [ -s "$WORK/inside-forward.ready" ] || {
    cat "$WORK/host-forward.log" "$WORK/inside-forward.log" 2>/dev/null || true
    fx_die "hook forwarder did not start"
}
echo "hook forwarder $GATEWAY:$API -> 127.0.0.1:$API"

step "start worker"
cat >"$WORK/worker.toml" <<EOF_CONFIG
data_dir = "$WDATA"
log_format = "json"
controller = "127.0.0.1:$LINK"
controller_fingerprint = "$FP"
worker_name = "fixture-1"
enrollment_file = "$WDATA/enrollment"
EOF_CONFIG
"$W" worker --config "$WORK/worker.toml" >"$WORK/worker.log" 2>&1 &
WORKER_PID=$!
for n in $(seq 1 240); do
    grep -q executor_ready "$WORK/worker.log" && break
    kill -0 "$WORKER_PID" 2>/dev/null || { cat "$WORK/worker.log"; fx_die "worker exited"; }
    sleep 0.25
done
grep -q executor_ready "$WORK/worker.log" || { cat "$WORK/worker.log"; fx_die "worker never became ready"; }
echo "worker ready"

cat >"$WORK/record_delivery.py" <<'PY'
import json, sqlite3, sys, time

db_path, new_sha, push_start, push_end, fixture, kind, out_path = sys.argv[1:8]
push_start = int(push_start)
push_end = int(push_end)
deadline = time.monotonic() + 180
last = None
while time.monotonic() < deadline:
    conn = sqlite3.connect(db_path)
    row = conn.execute(
        "SELECT received_ms, settled_ms, state, reason, run_id FROM webhook_deliveries "
        "WHERE new_sha = ? ORDER BY received_ms DESC LIMIT 1",
        (new_sha,),
    ).fetchone()
    if row and row[4] is not None:
        job = conn.execute(
            "SELECT queued_ms, leased_ms, preparing_ms, running_ms, finalizing_ms, terminal_ms, state_code "
            "FROM jobs WHERE run_id = ? ORDER BY created_seq LIMIT 1",
            (row[4],),
        ).fetchone()
        if job and job[5] is not None:
            observed = conn.execute(
                "SELECT observed_ms FROM poll_observations WHERE oid = ? ORDER BY observed_ms DESC LIMIT 1",
                (new_sha,),
            ).fetchone()
            conn.close()
            received, settled, state, reason, _run = row
            queued, leased, preparing, running, finalizing, terminal, state_code = job
            record = {
                "fixture": fixture,
                "kind": kind,
                "new_sha": new_sha,
                "push_ms": push_end - push_start,
                "hook_detect_ms": received - push_end,
                "admission_ms": settled - received if settled is not None else None,
                "dispatch_ms": leased - queued if leased is not None and queued is not None else None,
                "execution_ms": terminal - leased if terminal is not None and leased is not None else None,
                "prepare_ms": running - preparing if running is not None and preparing is not None else None,
                "run_ms": finalizing - running if finalizing is not None and running is not None else None,
                "finalize_ms": terminal - finalizing if terminal is not None and finalizing is not None else None,
                "end_to_end_ms": terminal - received if terminal is not None else None,
                "received_ms": received,
                "settled_ms": settled,
                "state": state,
                "reason": reason,
                "state_code": state_code,
            }
            if observed:
                record["poll_detect_ms"] = observed[0] - push_end
                record["observed_ms"] = observed[0]
            with open(out_path, "a", encoding="utf8") as out:
                out.write(json.dumps(record, sort_keys=True) + "\n")
            print(json.dumps(record, sort_keys=True))
            if state_code != 16:
                raise SystemExit(f"{fixture} finished with terminal state code {state_code}, not Passed")
            raise SystemExit(0)
    conn.close()
    time.sleep(0.2)
raise SystemExit(f"no terminal delivery/job for {fixture} {new_sha}; last={last!r}")
PY

measure_push() { # NAME KIND MARKER
    local name=$1 kind=$2 marker=$3 start end new
    start=$(date +%s%3N)
    new=$(push_once "$name" "$marker")
    end=$(date +%s%3N)
    python3 "$WORK/record_delivery.py" "$DATA/metadata.sqlite" "$new" "$start" "$end" "$name" "$kind" \
        "$WORK/controller-timings.jsonl"
}

step "hook-triggered fixture timings"
: >"$WORK/controller-timings.jsonl"
for name in $NAMES; do
    measure_push "$name" hook controller-hook
done

repo_of() { awk -v n="$1" '$1==n {print $2}' "$WORK/sources.tsv"; }

step "stop controller and worker"
kill -TERM "$WORKER_PID" 2>/dev/null || true
wait "$WORKER_PID" 2>/dev/null || true
WORKER_PID=
kill -TERM "$SERVER_PID" 2>/dev/null || true
wait "$SERVER_PID" 2>/dev/null || true
SERVER_PID=

printf '\nPASS controller fixture timings; records in %s\n' "$WORK/controller-timings.jsonl"
cat "$WORK/controller-timings.jsonl"
