#!/usr/bin/env python3
"""Runs a pilot lane through Sentinel: a real project's required check, on a worker with granted egress.

    SENTINEL_BENCH_HOST_LABEL=kvm-host python3 bench/pilot.py cli --clone FORK_URL --binary target/release/sentinel \\
        [--condition warm|small-edit|cold] [--isolation container|microvm] [--samples 20] [--test-cache] [--cpus 0-5,12-17] [--root DIR] [--out FILE]

FORK_URL is a fork you control that has the lane's commit (bench/pilots.json); nothing is pushed to it. Prints one record.

  warm        an unchanged tree, the caches of the run before
  small-edit  one line added to a source of the main package, the caches of the run before
  cold        the worker's caches removed first; the job downloads its dependencies as a fresh machine would

Jobs run in containers, or with --isolation microvm in microVMs: that needs /dev/kvm, SENTINEL_FIRECRACKER and
SENTINEL_GUEST_KERNEL. Every test runs in every sample. --test-cache leaves Go's own test cache on, as the project's workflow does; such a
series is a record of its own and never enters a gate. A sample with a job that did not pass ends the run.
"""
import argparse
import json
import os
import re
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from deploy import Deployment, Worker, run  # noqa: E402
from record import emit, rank, record, say, settle, stamp  # noqa: E402

LANES = json.load(open(os.path.join(HERE, "pilots.json")))


def phases(sample):
    """Where one sample's wall time went, in seconds, along the job that finished last."""
    last = max(sample["jobs"], key=lambda j: j["at"]["terminal_ms"])
    at, posted = last["at"], sample["posted_ms"]
    steps = sum(last["steps_s"].values())
    out = {"intake": at["queued_ms"] - posted, "placement": at["preparing_ms"] - at["queued_ms"],
           "prepare": at["running_ms"] - at["preparing_ms"], "between_steps": at["finalizing_ms"] - at["running_ms"] - steps * 1e3,
           "finalize": at["terminal_ms"] - at["finalizing_ms"], "report": posted + sample["wall_s"] * 1e3 - at["terminal_ms"]}
    return {"steps": steps, **{k: v / 1e3 for k, v in out.items()}}


def overhead(sample):
    """Wall time less the steps of the job that ran them longest: what the engine added to the work."""
    return sample["wall_s"] - max(sum(j["steps_s"].values()) for j in sample["jobs"])


def put_away(d, posted):
    """Waits until the worker has put away what the last job left, and says what a marked one sealed for it since `posted`."""
    time.sleep(1)
    began = time.monotonic()
    data = os.path.join(d.workers[0].root, "data")
    d.until(lambda: not os.path.isdir(f"{data}/open") or not os.listdir(f"{data}/open"), 600, "the worker did not close what it had opened")
    done = time.time()
    if not ARGS.exposed:
        time.sleep(4)
        return None
    files = [os.stat(os.path.join(at, name)) for at, _, names in os.walk(f"{data}/sealed") for name in names]
    return {"until_s": round(done, 3), "waited_s": round(time.monotonic() - began, 2), "bytes": sum(f.st_size for f in files),
            "written_bytes": sum(f.st_size for f in files if f.st_mtime * 1000 >= posted)}


def take(d, lane, branch, condition):
    edit = None
    if condition == "small-edit":
        edit = (lane["edit"][0], lane["edit"][1].replace("{n}", str(time.time_ns() // 1000)))
    if condition == "cold":
        for worker in d.workers:
            worker.signal("TERM")
            worker.shell(f"rm -rf '{worker.root}/data/cache'")
            before = worker.events("link_connected")
            worker.start(d.git_port)
            d.until(lambda: worker.events("link_connected") > before, 60, "the worker did not come back")
    old, new = d.push(branch, edit)
    pressure = settle(ARGS.quiet)
    posted, started = time.time_ns(), time.monotonic_ns()
    done = d.finished(d.run_of(d.deliver(branch, old, new)))
    wall = (time.monotonic_ns() - started) / 1e9
    jobs = []
    for job in done["jobs"]:
        if job["state"] != "passed":
            raise SystemExit(f"{job['name']} ended {job['state']}; a lane that does not pass has no time")
        detail, summary = (d.get(f"/attempts/{job['attempt']}/{part}") for part in ("steps", "summary"))
        jobs.append({"name": job["name"], "at": job["timestamps"], "worker_ns": detail.get("timings_ns"),
                     "steps_s": {s["id"]: round(s["duration_ns"] / 1e9, 3) for s in detail["steps"]},
                     "caches": [{k: c[k] for k in ("name", "outcome", "bytes", "files", "clone_ns", "reflink") if c.get(k) is not None}
                                for c in summary.get("caches") or []]})
    sample = {"posted_ms": posted // 1_000_000, "wall_s": round(wall, 3), "cpu_pressure": pressure, "jobs": jobs}
    if ARGS.apart and (sealed := put_away(d, posted / 1e6)):
        ended = max(job["at"]["terminal_ms"] for job in jobs) / 1e3
        sample["sealed"] = {**sealed, "after_verdict_s": round(sealed.pop("until_s") - ended, 2)}
    return sample


def main():
    global ARGS
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("lane", choices=LANES["lanes"])
    p.add_argument("--clone", required=True, help="URL or path of a fork that has the lane's commit")
    p.add_argument("--binary", required=True)
    p.add_argument("--source", default=os.path.join(HERE, ".."), help="the checkout it was built from")
    p.add_argument("--condition", choices=("warm", "small-edit", "cold"), default="warm")
    p.add_argument("--isolation", choices=("container", "microvm"), default="container")
    p.add_argument("--exposed", action="store_true", help="mark the worker as a machine where others have root; needs --apart")
    p.add_argument("--apart", action="store_true", help="push again only when the worker has put away what the last job left")
    p.add_argument("--samples", type=int, default=20)
    p.add_argument("--test-cache", action="store_true")
    p.add_argument("--cpus", default=LANES["allocation"]["sentinel_cpus"], help="what the worker and its jobs may run on; '' for all")
    p.add_argument("--quiet", type=float, default=2.0, help="the CPU pressure, in percent, a sample may start at")
    p.add_argument("--root")
    p.add_argument("--out")
    ARGS = a = p.parse_args()
    if a.exposed and not a.apart:
        p.error("a marked worker seals between jobs: --exposed needs --apart")
    lane = LANES["lanes"][a.lane]
    stamped = stamp(a.source, a.binary)
    with open(os.path.join(HERE, "..", lane["pipeline"])) as f:
        pipeline = f.read()
    if a.test_cache:
        off = lane.get("test_cache_off")
        if not off:
            raise SystemExit(f"{a.lane}'s tools keep no test results; --test-cache would change nothing")
        pipeline = re.sub(rf"\n *{re.escape(off)}(?=\n)", "", pipeline)
    # Stated, because a KVM host is free to choose.
    config = {"job_network": "egress", "isolation": a.isolation}
    if a.isolation == "microvm":
        config |= {"microvm.firecracker": os.environ["SENTINEL_FIRECRACKER"], "microvm.kernel": os.environ["SENTINEL_GUEST_KERNEL"]}
    worker = Worker("w1", config, cpus=a.cpus)
    root = a.root or os.path.join(tempfile.gettempdir(), f"bench-pilot-{a.lane}-{a.isolation}{'-test-cache' if a.test_cache else ''}{'-exposed' if a.exposed else ''}")
    d = Deployment(root, a.binary, [worker])
    if d.seed(a.clone, lane["commit"]):
        d.publish({lane["branch"]: pipeline})
    samples = []
    with d:
        if a.exposed:
            with open(f"{worker.root}/data/worker.id") as f:
                d.admin("worker", "others-have-root", "--id", re.search(r"wrk_[0-9a-f-]+", f.read()).group(), "yes")
            # It takes the mark with its next connection at the latest.
            before = worker.events("link_connected")
            worker.signal("TERM")
            worker.start(d.git_port)
            d.until(lambda: worker.events("link_connected") > before, 60, "the worker did not come back")
        for i in range(a.samples + 1):
            sample = take(d, lane, lane["branch"], a.condition)
            if a.exposed and not sample["sealed"]["bytes"]:
                raise SystemExit("the worker sealed nothing: it does not know that it is marked")
            say(f"{a.lane} {a.condition} {i or 'warm-up'}: {sample['wall_s']:.1f} s, overhead {overhead(sample):.2f} s {json.dumps(sample.get('sealed', ''))}")
            if i:
                samples.append(sample)
    where = [phases(s) for s in samples]
    emit(record("pilot", stamped, params={
        "lane": a.lane, "commit": lane["commit"], "condition": a.condition, "fresh_tests": not a.test_cache, "isolation": a.isolation, "exposed": a.exposed, "apart": a.apart, "cpus": a.cpus,
        "quiet_pressure": a.quiet, "nice": os.getpriority(os.PRIO_PROCESS, 0), "podman": run(["podman", "--version"]).split()[-1]},
        result={"wall_p50_s": rank([s["wall_s"] for s in samples], 0.5), "wall_p95_s": rank([s["wall_s"] for s in samples], 0.95),
                "overhead_p50_s": round(rank([overhead(s) for s in samples], 0.5), 2), "overhead_p95_s": round(rank([overhead(s) for s in samples], 0.95), 2),
                "phases_p50_s": {k: round(rank([w[k] for w in where], 0.5), 2) for k in where[0]}}, samples=samples), a.out)


if __name__ == "__main__":
    main()
