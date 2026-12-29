#!/usr/bin/env python3
"""The latency budgets, end to end: real pushes through a real controller and a real rootless-Podman worker.

    SENTINEL_BENCH_HOST_LABEL=kvm-host python3 bench/latency.py --binary target/release/sentinel \\
        [--first 200] [--logs 10] [--cancel 30] [--cache 30] [--failure 3] [--steps 10] [--root DIR] [--out FILE]

Prints one record. Controller, worker and this driver share one host, so their wall clocks compare to the
millisecond the store keeps. Every sample waits for a quiet host. What is timed:

  ack              POST /intake to its 202, by the client
  push_to_ready    the POST to the job being queued: event, fetch of the pipeline, compile
  ready_to_offer   the job queued to its offer to an idle worker
  offer_to_ack     the offer to the worker's acknowledgement
  push_to_first    the POST to the first line of the job's own process, by that process's clock
  verdict          the job's last step ending to the client holding the finished run
  log_visible      a line's print to a following client receiving it, 100 lines a run
  cancel           POST /cancel to the job terminal; the step ends on SIGTERM
  cache_restore    lookup, lock and copy of a 64 MiB cache of 1,000 files, as the worker times them
  twenty_steps     from the first to the last of 20 steps that do next to nothing, by their own clocks
  failure_query    GET /attempts/{id}/failure, 50 times a run, on a 100 MiB log that ends in a failed test
"""
import argparse
import json
import os
import sys
import tempfile
import time
import urllib.error

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from deploy import Deployment, Worker, key  # noqa: E402
from record import emit, record, say, settle, spread, stamp  # noqa: E402

IMAGE = "docker.io/library/golang:1.27.3-trixie@sha256:8aa2821993207ae840ce09e4223217efcd14e01f71525db734faf4232bd59999"
BUDGETS = {  # milliseconds at p95
    "ack": 250, "push_to_ready": 250, "ready_to_offer": 100, "offer_to_ack": 100, "push_to_first": 1000,
    "log_visible": 250, "cancel": 2000, "cache_restore": 500, "failure_query": 200,
}
FAILED_TEST = "\\n".join(json.dumps(e).replace("%", "%%") for e in (
    {"Action": "run", "Package": "bench", "Test": "TestBudget"},
    {"Action": "output", "Package": "bench", "Test": "TestBudget", "Output": "    b_test.go:7: the needle: want 1, got 2\n"},
    {"Action": "fail", "Package": "bench", "Test": "TestBudget", "Elapsed": 0.01}))


def pipeline(steps, extra=""):
    return (f"schema: 1\non: [push]\njobs:\n  probe:\n    image: {IMAGE}\n    runs_on: {{ isolation: container }}\n"
            f"    resources: {{ cpu: 1, memory: 512MiB }}\n    timeout: 20m\n{extra}    steps:\n      - id: probe\n        run: |\n"
            + "".join(f"          {line}\n" for line in steps.splitlines()))


BRANCHES = {
    "first": pipeline("date +%s%N"),
    "logs": pipeline('for i in $(seq 100); do echo "t=$(date +%s%N)"; sleep 0.1; done'),
    "cancel": pipeline("exec sleep 600"),
    "cache": pipeline(
        "cd /cache/fixture\n[ -f 999 ] || for i in $(seq 0 999); do head -c 65536 /dev/urandom > $i; done\n[ $(ls | wc -l) = 1000 ]",
        "    cache:\n      - { name: fixture, class: dependencies, key: v1, paths: [/cache/fixture] }\n"),
    "steps": pipeline("date +%s%N") + "".join(
        f"      - {{ id: s{i}, run: '{'date +%s%N' if i == 19 else 'true'}' }}\n" for i in range(1, 20)),
    "failure": pipeline(f"yes 'a line of build output that nobody will read' | head -c 104857600\nprintf '{FAILED_TEST}\\n'\nexit 1"),
}


class Bench:
    def __init__(self, d, quiet):
        self.d, self.quiet, self.ms = d, quiet, {name: [] for name in [*BUDGETS, "verdict", "twenty_steps"]}

    def push(self, branch):
        old, new = self.d.push(branch)
        settle(self.quiet)
        posted, started = time.time_ns(), time.monotonic_ns()
        delivery = self.d.deliver(branch, old, new)
        self.ms["ack"].append((time.monotonic_ns() - started) / 1e6)
        return self.d.run_of(delivery), posted / 1e6

    def offer(self, run):
        """When the store says the run's one job was queued, offered and acknowledged."""
        return self.d.query("SELECT j.queued_ms, a.offered_ms, a.acked_ms FROM jobs j JOIN attempts a ON a.job_id = j.id "
                            "WHERE j.run_id = ? ORDER BY a.fence DESC LIMIT 1", key(run))[0]

    def first(self):
        run, posted = self.push("first")
        job = self.d.finished(run)["jobs"][0]
        seen = time.time_ns() / 1e6
        queued, offered, acked = self.offer(run)
        printed = int(self.d.log_text(job["attempt"]).split()[0]) / 1e6
        for name, value in (("push_to_ready", queued - posted), ("ready_to_offer", offered - queued), ("offer_to_ack", acked - offered),
                            ("push_to_first", printed - posted), ("verdict", seen - printed)):
            self.ms[name].append(value)

    def logs(self):
        run, _ = self.push("logs")
        job = self.d.wait(run, lambda b: b["run"]["jobs"][0].get("attempt"), 300)["jobs"][0]
        after, complete = "", False
        while not complete:
            try:
                body = self.d.get(f"/attempts/{job['attempt']}/logs?wait=1&limit=500{after}", timeout=40)
            except urllib.error.HTTPError as e:
                if e.code != 404:  # no frame has landed yet
                    raise
                time.sleep(0.01)
                continue
            now = time.time_ns()
            lines = [l for f in body["frames"] for l in f["text"].splitlines() if l.startswith("t=")]
            self.ms["log_visible"] += [(now - int(l[2:])) / 1e6 for l in lines]
            complete = body.get("complete", False)
            if body["frames"]:
                after = f"&after={body['frames'][-1]['seq']}"
        self.d.finished(run)

    def cancel(self):
        run, _ = self.push("cancel")
        self.d.wait(run, lambda b: b["run"]["jobs"][0]["state"] == "running", 300)
        time.sleep(1)
        started = time.monotonic_ns()
        self.d.call("POST", f"/runs/{run}/cancel", {})
        self.d.finished(run)
        self.ms["cancel"].append((time.monotonic_ns() - started) / 1e6)

    def cache(self):
        run, _ = self.push("cache")
        cache = self.d.get(f"/attempts/{self.d.finished(run)['jobs'][0]['attempt']}/summary")["caches"][0]
        if cache["outcome"] == "hit":
            self.ms["cache_restore"].append(sum(cache.get(k) or 0 for k in ("lookup_ns", "lock_wait_ns", "clone_ns")) / 1e6)

    def steps(self):
        run, _ = self.push("steps")
        first, last = map(int, self.d.log_text(self.d.finished(run)["jobs"][0]["attempt"]).split())
        self.ms["twenty_steps"].append((last - first) / 1e6)

    def failure(self):
        run, _ = self.push("failure")
        attempt = self.d.finished(run)["jobs"][0]["attempt"]
        for _ in range(50):
            started = time.monotonic_ns()
            raw = self.d.call("GET", f"/attempts/{attempt}/failure")
            self.ms["failure_query"].append((time.monotonic_ns() - started) / 1e6)
            if len(raw) > 8192 or b"the needle" not in raw:
                raise SystemExit(f"the failure view is wrong: {len(raw)} bytes, needle found: {b'the needle' in raw}")


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--binary", required=True)
    p.add_argument("--source", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."), help="the checkout it was built from")
    p.add_argument("--root", default=os.path.join(tempfile.gettempdir(), "bench-latency"))
    p.add_argument("--quiet", type=float, default=2.0, help="the CPU pressure, in percent, a sample may start at")
    p.add_argument("--out")
    counts = {"first": 200, "logs": 10, "cancel": 30, "cache": 30, "failure": 3, "steps": 10}
    for name, default in counts.items():
        p.add_argument(f"--{name}", type=int, default=default)
    a = p.parse_args()
    stamped = stamp(a.source, a.binary)
    d = Deployment(a.root, a.binary, [Worker("w1")])
    if d.seed():
        d.publish(BRANCHES)
    with d:
        bench = Bench(d, a.quiet)
        # One of each first, unrecorded: the image is pulled and the cache filled.
        for name in counts:
            if getattr(a, name):
                getattr(bench, name)()
        bench.ms = {name: [] for name in bench.ms}
        for name in counts:
            for i in range(getattr(a, name)):
                getattr(bench, name)()
            say(f"{name}: {getattr(a, name)} samples")
    result = {}
    for name, values in bench.ms.items():
        if values:
            result[name] = {**spread(values, 2), **({"budget_p95": BUDGETS[name]} if name in BUDGETS else {})}
            say(f"{name:15} {result[name]}")
    emit(record("latency", stamped, params={"image": IMAGE, "quiet_pressure": a.quiet, "nice": os.getpriority(os.PRIO_PROCESS, 0)},
                unit="ms", result=result), a.out)


if __name__ == "__main__":
    main()
