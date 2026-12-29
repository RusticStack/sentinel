#!/usr/bin/env python3
"""The other side of gate G2: the same lane on a self-hosted GitHub Actions runner on the same host.

    bench/measure.sh g2 LANE=OWNER/REPO...        all of it, with the runner on a verification host

    python3 bench/github.py prepare LANE          on the runner's host: fetches the runner and prints a public key
    python3 bench/github.py register LANE OWNER/REPO TOKEN    with a registration token encrypted for that key
    python3 bench/github.py serve LANE [--cpus 6-11,18-23]    runs until it is ended
    python3 bench/github.py branch LANE OWNER/REPO CLONE      makes the clone, with the branch the samples go to
    python3 bench/github.py sample LANE OWNER/REPO CLONE [--samples 20]
    SENTINEL_BENCH_HOST_LABEL=kvm-host python3 bench/github.py collect LANE OWNER/REPO --since 2026-12-26T00:00:00Z \\
        --runner-prefix bench-cli- --cpus 6-11,18-23 [--test-cache] [--out FILE]

The runner has a home, tools and a path of its own, so nothing of the account's enters a job and nothing of a job stays with
the account. It gets what a job of the lane gets on the other side: ten processors of its CPUs, and 26 GiB.

`sample` pushes empty commits to the branch `sentinel-bench` of the fork, one run at a time. `collect` reads the runs back
through `gh` and prints one record, stamped with the label of the runner's host. The first run fills the runner's
tool and dependency caches and is left out. What the operator prepares is in docs/performance.md.

GitHub's stamps have a resolution of one second, and its clock here runs from the run being created to its last job ending.
"""
import argparse
import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request
from datetime import datetime

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from deploy import delegated_group, divide  # noqa: E402
from record import emit, host, rank, record, say  # noqa: E402

CONTRACT = json.load(open(os.path.join(HERE, "pilots.json")))
LANES = CONTRACT["lanes"]
RUNNER = ("https://github.com/actions/runner/releases/download/v2.339.1/actions-runner-linux-x64-2.339.1.tar.gz",
          "sha256", "54f810059f43463d2caf9d57fec2fc04fab8f57fd207c6d77be57ff7f07ba11f")
# GitHub's own images have Maven, and the lane's workflow counts on it.
MAVEN = ("https://archive.apache.org/dist/maven/maven-3/3.9.16/binaries/apache-maven-3.9.16-bin.tar.gz",
         "sha512", "831a8591fe20c8243b1dbe7d71e3244f31d1665b0804b2e825e38cbbe5ce0cafb8338851f90780735568773e0a6cd07bbec107cda0b896b008b861075358b6f6")
# Outside the checkout, which every command on a verification host cleans.
SITE = os.path.abspath(os.path.join(HERE, "..", "..", "github"))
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


def fetch(url, kind, digest, into):
    if os.path.isdir(into):
        return
    part = into + ".part"
    shutil.rmtree(part, ignore_errors=True)
    os.makedirs(part)
    archive = part + ".tar.gz"
    urllib.request.urlretrieve(url, archive)
    with open(archive, "rb") as f:
        if hashlib.file_digest(f, kind).hexdigest() != digest:
            raise SystemExit(f"{url} is not what was pinned")
    sh("tar", "-xzf", archive, "-C", part)
    os.remove(archive)
    os.rename(part, into)


def names(lane):
    return [f"bench-{lane}-{n + 1}" for n in range(3 if lane == "gson" else 1)]


def environment(name):
    maven = os.path.join(SITE, "maven", os.path.basename(MAVEN[0]).removesuffix("-bin.tar.gz"), "bin")
    return {"HOME": os.path.join(SITE, name, "home"), "PATH": f"{maven}:/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8",
            "TMPDIR": os.path.join(SITE, name, "tmp"), "DOTNET_SYSTEM_GLOBALIZATION_INVARIANT": "1"}


def prepare(a):
    os.makedirs(SITE, mode=0o700, exist_ok=True)
    fetch(*MAVEN, os.path.join(SITE, "maven"))
    for name in names(a.lane):
        shutil.rmtree(os.path.join(SITE, name), ignore_errors=True)
        os.makedirs(os.path.join(SITE, name, "home"))
        os.makedirs(os.path.join(SITE, name, "tmp"))
        fetch(*RUNNER, os.path.join(SITE, name, "runner"))
    private = os.path.join(SITE, "key")
    if not os.path.exists(private):
        with open(os.open(private, os.O_WRONLY | os.O_CREAT, 0o600), "w") as f:
            f.write(sh("openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072"))
    print(sh("openssl", "pkey", "-in", private, "-pubout"))


def register(a):
    r = subprocess.run(["openssl", "pkeyutl", "-decrypt", "-inkey", os.path.join(SITE, "key"), "-pkeyopt", "rsa_padding_mode:oaep"],
                       input=base64.b64decode(a.token), capture_output=True)
    if r.returncode != 0:
        raise SystemExit("the token was not encrypted for this host's key")
    token = r.stdout.decode().strip()
    os.remove(os.path.join(SITE, "key"))
    for name in names(a.lane):
        # In the environment, where the runner looks for it too: arguments are public on this host.
        r = subprocess.run(["./config.sh", "--unattended", "--replace", "--disableupdate", "--url", f"https://github.com/{a.repo}",
                            "--name", name, "--labels", f"bench-{a.lane}"], cwd=os.path.join(SITE, name, "runner"),
                           env={**environment(name), "ACTIONS_RUNNER_INPUT_TOKEN": token}, capture_output=True, text=True)
        if r.returncode != 0:
            raise SystemExit(f"{name} was not registered: {(r.stdout + r.stderr).replace(token, '***').strip()[-400:]}")


def serve(a):
    unit = delegated_group()
    if not unit:
        raise SystemExit("the runner's limits need a delegated cgroup, as scripts/verify/on-host.sh gives one")
    divide(unit)
    group = os.path.join(unit, "runner")
    os.makedirs(group, exist_ok=True)
    allowed = CONTRACT["allocation"]
    for name, value in (("cpu.max", f"{allowed['cpus'] * 100_000} 100000"), ("memory.max", str(int(allowed["memory"].removesuffix("GiB")) << 30)),
                        ("memory.swap.max", "0")):
        with open(os.path.join(group, name), "w") as f:
            f.write(value)
    running = [subprocess.Popen(["sh", "-c", f"echo $$ > {group}/cgroup.procs && exec taskset -c {a.cpus} ./run.sh"],
                                cwd=os.path.join(SITE, name, "runner"), env=environment(name)) for name in names(a.lane)]
    print("serving", flush=True)
    raise SystemExit(max(p.wait() for p in running))


def branch(a):
    """The lane's commit with this harness's workflow as its only one, on a branch of its own."""
    lane = LANES[a.lane]
    if not os.path.isdir(a.clone):
        sh("git", "clone", "-q", "--no-checkout", f"https://github.com/{lane['upstream']}.git", a.clone)
    git = ["git", "-C", a.clone]
    sh(*git, "read-tree", lane["commit"])
    sh(*git, "rm", "-rq", "--cached", ".github/workflows")
    blob = sh(*git, "hash-object", "-w", os.path.join(HERE, "github", f"{a.lane}.yml"))
    sh(*git, "update-index", "--add", "--cacheinfo", f"100644,{blob},.github/workflows/{lane['workflow']}")
    new = sh(*git, "commit-tree", sh(*git, "write-tree"), "-p", lane["commit"], "-m", "bench")
    sh(*git, "update-ref", f"refs/heads/{BRANCH}", new)


def sample(a):
    sh("git", "-C", a.clone, "rev-parse", "--verify", f"refs/heads/{BRANCH}")
    for n in range(a.samples + 1):
        # A commit of its own tree object, so whatever the clone has checked out is left alone.
        tip = sh("git", "-C", a.clone, "rev-parse", f"refs/heads/{BRANCH}")
        new = sh("git", "-C", a.clone, "commit-tree", f"{tip}^{{tree}}", "-p", tip, "-m", "bench")
        sh("git", "-C", a.clone, "update-ref", f"refs/heads/{BRANCH}", new, tip)
        sh("git", "-C", a.clone, "push", "-qf", f"https://github.com/{a.repo}.git", f"{BRANCH}:{BRANCH}")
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
    stamped = {"host": json.loads(a.host) if a.host else host()}
    emit(record("github", stamped, params={"lane": a.lane, "commit": LANES[a.lane]["commit"], "condition": "warm",
                                           "fresh_tests": not a.test_cache, "cpus": a.cpus},
                result={"wall_p50_s": rank(walls, 0.5), "wall_p95_s": rank(walls, 0.95)}, samples=samples), a.out)


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="mode", required=True)
    modes = {f.__name__: (f, sub.add_parser(f.__name__)) for f in (prepare, register, serve, branch, sample, collect)}
    for name, (_, q) in modes.items():
        q.add_argument("lane", choices=LANES)
        if name not in ("prepare", "serve"):
            q.add_argument("repo", help="your fork, as owner/name")
        if name in ("branch", "sample"):
            q.add_argument("clone", help="a clone for it, with the branch sentinel-bench")
        if name in ("serve", "collect"):
            q.add_argument("--cpus", default=CONTRACT["allocation"]["github_cpus"], help="the CPUs the runners are held to")
    modes["register"][1].add_argument("token")
    modes["sample"][1].add_argument("--samples", type=int, default=20)
    c = modes["collect"][1]
    c.add_argument("--since", required=True, help="leave out runs created before this time")
    c.add_argument("--runner-prefix", required=True, help="what the names of this lane's runners start with")
    c.add_argument("--host", help="what record.py says of the runner's host, as JSON; default this machine")
    c.add_argument("--test-cache", action="store_true", help="the workflow kept the language's test cache on")
    c.add_argument("--out")
    a = p.parse_args()
    modes[a.mode][0](a)


if __name__ == "__main__":
    main()
