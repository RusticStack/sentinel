#!/usr/bin/env python3
"""The other side of gate G2: the same lane on a self-hosted GitHub Actions runner on the same host.

    python3 bench/github.py sample LANE OWNER/REPO CLONE [--samples 20]
    SENTINEL_BENCH_HOST_LABEL=kvm-host python3 bench/github.py collect LANE OWNER/REPO --since 2026-12-26T00:00:00Z \\
        --runner-prefix bench-cli- --cpus 6-11,18-23 [--test-cache] [--out FILE]

`sample` pushes empty commits to the branch `sentinel-bench` of the fork, one run at a time. `collect` reads the runs back
through `gh` and prints one record; run it on the runner's host, whose label it stamps. The first run fills the runner's
tool and dependency caches and is left out. What the operator prepares is in docs/performance.md.

GitHub's stamps have a resolution of one second, and its clock here runs from the run being created to its last job ending.
"""
import argparse
import json
import os
import subprocess
import sys
import time
from datetime import datetime

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from record import emit, host, rank, record, say  # noqa: E402

LANES = json.load(open(os.path.join(HERE, "pilots.json")))["lanes"]
BRANCH = "sentinel-bench"


def sh(*argv):
    r = subprocess.run(argv, capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit(f"{' '.join(argv[:3])} failed: {r.stderr.strip()[-400:]}")
    return r.stdout.strip()


def api(path):
    return json.loads(sh("gh", "api", path))


def runs(lane, repo, query):
    return api(f"repos/{repo}/actions/workflows/{LANES[lane]['workflow']}/runs?branch={BRANCH}&{query}")["workflow_runs"]


def seconds(stamp):
    return datetime.fromisoformat(stamp.replace("Z", "+00:00")).timestamp()


def reduce(run, jobs, prefix):
    """One run as a sample, or None when it is not one: unfinished, not passed, or run on some other machine."""
    ran = [j for j in jobs if j.get("conclusion") != "skipped"]
    if run["status"] != "completed" or run["conclusion"] != "success" or not ran:
        return None
    if any(not (j.get("runner_name") or "").startswith(prefix) for j in ran):
        return None
    created = seconds(run["created_at"])
    return {"created": run["created_at"], "wall_s": max(seconds(j["completed_at"]) for j in ran) - created,
            "jobs": [{"name": j["name"], "started_s": seconds(j["started_at"]) - created, "completed_s": seconds(j["completed_at"]) - created,
                      "steps_s": {s["name"]: seconds(s["completed_at"]) - seconds(s["started_at"])
                                  for s in j.get("steps", []) if s.get("started_at") and s.get("completed_at")}} for j in ran]}


def sample(a):
    sh("git", "-C", a.clone, "rev-parse", "--verify", f"refs/heads/{BRANCH}")
    for n in range(a.samples + 1):
        # A commit of its own tree object, so whatever the clone has checked out is left alone.
        tip = sh("git", "-C", a.clone, "rev-parse", f"refs/heads/{BRANCH}")
        new = sh("git", "-C", a.clone, "commit-tree", f"{tip}^{{tree}}", "-p", tip, "-m", "bench")
        sh("git", "-C", a.clone, "update-ref", f"refs/heads/{BRANCH}", new, tip)
        sh("git", "-C", a.clone, "push", "-q", f"https://github.com/{a.repo}.git", f"{BRANCH}:{BRANCH}")
        deadline = time.monotonic() + 3600
        while not (found := runs(a.lane, a.repo, f"head_sha={new}")) or found[0]["status"] != "completed":
            if time.monotonic() > deadline:
                raise SystemExit(f"{new} had no finished run after an hour; is the runner online?")
            time.sleep(10)
        say(f"{a.lane} {n or 'warm-up'}: {found[0]['conclusion']}")


def collect(a):
    found, page = [], 1
    while batch := runs(a.lane, a.repo, f"per_page=100&page={page}&created=%3E%3D{a.since}"):
        found, page = found + batch, page + 1
    samples = [s for r in sorted(found, key=lambda r: r["created_at"])
               if (s := reduce(r, api(f"repos/{a.repo}/actions/runs/{r['id']}/jobs?per_page=100")["jobs"], a.runner_prefix))][1:]
    if not samples:
        raise SystemExit("no run after the warm-up passed on those runners")
    walls = [s["wall_s"] for s in samples]
    emit(record("github", {"host": host()}, params={"lane": a.lane, "commit": LANES[a.lane]["commit"], "condition": "warm",
                                                    "fresh_tests": not a.test_cache, "cpus": a.cpus},
                result={"wall_p50_s": rank(walls, 0.5), "wall_p95_s": rank(walls, 0.95)}, samples=samples), a.out)


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="mode", required=True)
    s, c = sub.add_parser("sample"), sub.add_parser("collect")
    for q in (s, c):
        q.add_argument("lane", choices=LANES)
        q.add_argument("repo", help="your fork, as owner/name")
    s.add_argument("clone", help="a clone of it with the branch sentinel-bench")
    s.add_argument("--samples", type=int, default=20)
    c.add_argument("--since", required=True, help="leave out runs created before this time")
    c.add_argument("--runner-prefix", required=True, help="what the names of this lane's runners start with")
    c.add_argument("--cpus", required=True, help="the CPUs the runners are held to")
    c.add_argument("--test-cache", action="store_true", help="the workflow kept the language's test cache on")
    c.add_argument("--out")
    a = p.parse_args()
    sample(a) if a.mode == "sample" else collect(a)


if __name__ == "__main__":
    main()
