#!/usr/bin/env python3
"""The release gates as commands. Each prints what it found, one record, and PASS, FAIL or NO RESULT.

    python3 bench/gates.py g1 [bench/records/pilots.jsonl]            engine overhead per pilot lane
    python3 bench/gates.py g2 [bench/records/pilots.jsonl bench/records/github.jsonl]   against GitHub's own runner
    SENTINEL_BENCH_HOST_LABEL=kvm-host python3 bench/gates.py g3 --binary target/release/sentinel [--fleet FILE]

G1 and G2 judge records bench/pilot.py and bench/github.py made. G3 runs the jobs itself: every verdict is known in
advance, and while they run it kills workers and the controller and cuts links. Without --fleet its workers are
processes on this host, which is a rehearsal and says so. Exit status: 0 pass, 1 fail, 2 no result.
"""
import argparse
import json
import os
import random
import re
import sys
import tempfile
import threading
import time
import urllib.error
from collections import Counter
from datetime import datetime

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from deploy import Deployment, Worker, key  # noqa: E402
from pilot import LANES, overhead  # noqa: E402
from record import emit, rank, read, record, say, stamp  # noqa: E402

GATES = LANES["gates"]


def report(name, reasons_missing, reasons_failed):
    verdict = "NO RESULT" if reasons_missing else "FAIL" if reasons_failed else "PASS"
    for reason in reasons_missing + reasons_failed:
        say(f"  {reason}")
    say(f"{name}: {verdict}")
    return {"NO RESULT": 2, "FAIL": 1, "PASS": 0}[verdict]


def latest(records, lane, fresh=True):
    """The newest warm series of a lane."""
    found = [r for r in records if r["params"]["lane"] == lane and r["params"]["condition"] == "warm" and r["params"]["fresh_tests"] == fresh]
    return max(found, key=lambda r: r["at"], default=None)


def g1(records):
    missing, failed = [], []
    limit, least = GATES["g1"]["overhead_p95_s"], GATES["g1"]["samples"]
    for lane in LANES["lanes"]:
        r = latest(records, lane)
        if not r:
            missing.append(f"{lane}: no record")
            continue
        values = [overhead(s) for s in r["samples"]]
        p95 = rank(values, 0.95)
        say(f"{lane}: overhead p50 {rank(values, 0.5):.2f} s, p95 {p95:.2f} s, n {len(values)}, at {r['build']['commit'][:9]}")
        if len(values) < least:
            missing.append(f"{lane}: {len(values)} samples, {least} needed")
        if p95 > limit:
            failed.append(f"{lane}: p95 {p95:.2f} s is over {limit} s")
    return report("G1 engine overhead", missing, failed)


def ratio_bound(ours, theirs, rounds=10_000, seed=1):
    """The ratio of the medians, and the 95 % upper bound of it from resampling both series."""
    pick = random.Random(seed)
    median = lambda v: rank(v, 0.5)  # noqa: E731
    ratios = [median(pick.choices(ours, k=len(ours))) / median(pick.choices(theirs, k=len(theirs))) for _ in range(rounds)]
    return median(ours) / median(theirs), rank(ratios, 0.95)


def unfit(ours, theirs):
    """Why two series may not be compared as the gate means it."""
    out = []
    gate = GATES["g2"]
    if ours["host"]["label"] != theirs["host"]["label"]:
        out.append(f"measured on {ours['host']['label']} and {theirs['host']['label']}")
    if ours["params"]["commit"] != theirs["params"]["commit"]:
        out.append("measured at different source commits")
    apart = abs((datetime.fromisoformat(ours["at"]) - datetime.fromisoformat(theirs["at"])).days)
    if apart > gate["max_age_days"]:
        out.append(f"measured {apart} days apart, {gate['max_age_days']} allowed")
    out += [f"{side} has {len(r['samples'])} samples, {gate['samples']} needed"
            for side, r in (("Sentinel", ours), ("GitHub", theirs)) if len(r["samples"]) < gate["samples"]]
    return out


def g2(pilots, github):
    missing, failed = [], []
    walls = lambda r: [s["wall_s"] for s in r["samples"]]  # noqa: E731
    for lane in LANES["lanes"]:
        ours, theirs = latest(pilots, lane), latest(github, lane)
        if not ours or not theirs:
            missing.append(f"{lane}: no {'Sentinel' if not ours else 'GitHub'} record")
            continue
        ratio, bound = ratio_bound(walls(ours), walls(theirs))
        say(f"{lane}: {rank(walls(ours), 0.5):.1f} s against {rank(walls(theirs), 0.5):.0f} s, ratio {ratio:.2f}, 95 % upper bound {bound:.2f}")
        missing += [f"{lane}: {why}" for why in unfit(ours, theirs)]
        if bound > GATES["g2"]["ratio"]:
            failed.append(f"{lane}: {bound:.2f} is over {GATES['g2']['ratio']}")
        cached, own = latest(github, lane, fresh=False), latest(pilots, lane, fresh=False)
        if cached:  # published beside the gate, never part of it
            say(f"  with its test cache allowed GitHub takes {rank(walls(cached), 0.5):.0f} s: Sentinel's fresh tests are "
                f"{rank(walls(ours), 0.5) / rank(walls(cached), 0.5):.2f} of that"
                + (f", its own cached tests {rank(walls(own), 0.5) / rank(walls(cached), 0.5):.2f}" if own else ""))
    return report("G2 against a GitHub runner", missing, failed)


# G3. Each run is these ten jobs. The right verdict of every one is fixed, whatever happens to the machines under it.
# The digit pins a job to a worker, so that each of them always holds work when a fault strikes.

IMAGE = "docker.io/library/busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662"
LINES = 3000
JOBS = {  # name: (right verdict, worker or None, extra job keys, steps)
    "pass-short": ("passed", 0, "", ["sleep 2"]),
    "pass-long": ("passed", 1, "", ["sleep 25"]),
    "pass-steps": ("passed", 2, "", ["sleep 3", "sleep 3", "sleep 3"]),
    "pass-chatty": ("passed", 1, "", [f"for i in $(seq {LINES}); do echo line $i; done; sleep 5"]),
    "pass-after": ("passed", None, "    needs: [pass-short]\n", ["sleep 5"]),
    "fail-short": ("failed", 2, "", ["sleep 2; exit 3"]),
    "fail-long": ("failed", 0, "", ["sleep 20; exit 1"]),
    "fail-second": ("failed", 1, "", ["sleep 4", "exit 1", "echo must not run"]),
    "time-out": ("timed_out", None, "    timeout: 10s\n", ["sleep 600"]),
    "skip-after": ("skipped", None, "    needs: [fail-short]\n", ["echo must not run"]),
}


def g3_pipeline(archs):
    text = "schema: 1\non: [push]\njobs:\n"
    for name, (_, pin, extra, steps) in JOBS.items():
        where = "" if pin is None else f", labels: [bench-{pin % len(archs)}], arch: {archs[pin % len(archs)]}"
        text += (f"  {name}:\n    image: {IMAGE}\n    runs_on: {{ isolation: container{where} }}\n"
                 f"    resources: {{ cpu: \"0.5\", memory: 128MiB, disk: 1GiB }}\n{extra}    steps:\n")
        for i, step in enumerate(steps):
            text += f"      - id: s{i}\n        run: {json.dumps(f'echo begin {name} {i}; {step}; echo end {name} {i}' if 'exit' not in step else f'echo begin {name} {i}; {step}')}\n"
    return text


def judge(job, worker, log, faults):
    """(kind, why) of one finished job: right, infra (Sentinel said it could not run it, and a fault on the controller or
    on that job's worker explains it) or wrong."""
    name = job["name"]
    right, _, _, steps = JOBS[name]
    state = job["state"]
    if state == "infra_failed":
        at = job.get("timestamps") or {}
        begin, end = at.get("leased_ms") or at.get("queued_ms") or 0, at.get("terminal_ms") or 0
        hit = any(f.get("worker", worker) == worker and f["from_ms"] <= end and f["to_ms"] >= begin for f in faults)
        return ("infra", "a fault overlapped it") if hit else ("wrong", f"it ended infra_failed ({job.get('failure_class')}) with no fault to explain it")
    if state != right:
        return "wrong", f"it ended {state}, not {right}"
    if state == "skipped":
        return "right", ""
    seen = re.findall(r"^(begin|end) (\S+) (\d+)$", log, re.M)
    ends = len(steps) if right == "passed" else 1 if name == "fail-second" else 0
    begins = 2 if name == "fail-second" else len(steps)
    if [s for s in seen if s[0] == "begin"] != [("begin", name, str(i)) for i in range(begins)]:
        return "wrong", "its log does not show each step starting once"
    if [s for s in seen if s[0] == "end"] != [("end", name, str(i)) for i in range(ends)]:
        return "wrong", "its log does not show the steps that ended"
    if name == "pass-chatty" and re.findall(r"^line (\d+)$", log, re.M) != [str(i + 1) for i in range(LINES)]:
        return "wrong", "log lines are missing, repeated or out of order"
    return "right", ""


class Faults(threading.Thread):
    """One fault at a time, in a shuffled order that a seed repeats, until told to stop."""

    def __init__(self, d, every_s, seed):
        super().__init__(daemon=True)
        self.d, self.every, self.pick, self.log, self.ending = d, every_s, random.Random(seed), [], threading.Event()
        self.error = None

    def run(self):
        kinds = []
        try:
            while not self.ending.wait(self.every):
                kinds = kinds or self.pick.sample(["kill worker", "kill controller", "silent link", "refused link", "long silent link"], 5)
                self.one(kinds.pop())
        except BaseException as e:  # the harness must hear of it, or a run without faults would pass
            self.error = f"{type(e).__name__}: {e}"

    def one(self, kind):
        worker = self.pick.choice(self.d.workers)
        fault = {"kind": kind, "from_ms": time.time_ns() // 1_000_000, **({} if kind == "kill controller" else {"worker": worker.name})}
        if kind == "kill worker":
            seen = worker.events("link_connected")
            worker.signal("KILL")
            time.sleep(3)
            worker.start(self.d.git_port)
            self.d.until(lambda: worker.events("link_connected") > seen, 120, f"{worker.name} did not reconnect after a kill")
        elif kind == "kill controller":
            self.d.server.kill()
            self.d.server.wait()
            time.sleep(3)
            self.d.start_server()
        else:
            worker.link.cut(silent="silent" in kind)
            time.sleep(45 if "long" in kind else 8)  # a lease lasts 30 s: one cut outlives it, the others do not
            worker.link.heal()
        fault["to_ms"] = time.time_ns() // 1_000_000
        self.log.append(fault)
        say(f"  fault: {kind} {fault.get('worker', '')}")


def patiently(call, limit_s=180):
    """A client of a controller that comes and goes: refused connections and cut replies are tried again."""
    deadline = time.monotonic() + limit_s
    while True:
        try:
            return call()
        except urllib.error.HTTPError as e:
            if e.code < 500 and e.code != 429 or time.monotonic() > deadline:
                raise
        except (OSError, json.JSONDecodeError):
            if time.monotonic() > deadline:
                raise
        time.sleep(0.5)


def g3(a):
    stamped = stamp(a.source, a.binary)
    # Every run starts from nothing, so a verdict can only come from this run.
    fresh = f"g3-{int(time.time())}"
    # Two dozen half-CPU jobs at once. Workers on one host share what it has, whatever each of them states.
    size = {"cpu_millis": 12_000, "memory_bytes": 16 << 30}
    if a.fleet:
        fleet = json.load(open(a.fleet))
        workers = [Worker(w["name"], {**size, **w.get("config", {})}, ssh=w["ssh"], binary=w["binary"], root=f"{w['root']}/{fresh}") for w in fleet]
        archs = [w.get("arch", "amd64") for w in fleet]
    else:
        workers = [Worker(f"w{i + 1}", {**size, "disk_bytes": 64 << 30}) for i in range(a.workers)]
        archs = ["amd64"] * a.workers
    for i, worker in enumerate(workers):
        worker.config["labels"] = [f"bench-{i}"]
    d = Deployment(os.path.join(a.root, fresh), a.binary, workers)
    d.seed()
    d.publish({"main": g3_pipeline(archs)})
    runs, want = {}, -(-a.jobs // len(JOBS))
    with d:
        faults = Faults(d, a.fault_every, a.seed)
        faults.start()
        started = time.monotonic()
        try:
            for n in range(want):
                while n - sum(1 for r in runs.values() if r.get("finished")) >= a.at_once:
                    poll(d, runs)
                    time.sleep(0.5)
                old, new = d.push("main")
                # The same delivery id every time, as a forge resends one that got no answer: it must make one run.
                delivery = patiently(lambda: d.deliver("main", old, new, delivery=f"g3-{a.seed}-{n}-{new}"))
                # Asked of the API, not the log: a controller that died between the two may never log the run it made.
                find = lambda: patiently(lambda: d.get(f"/tenants/bench/repos/bench/runs?sha={new}"))["runs"]  # noqa: E731, B023
                runs[d.until(find, 180, f"the push {delivery} was accepted and made no run")[0]["id"]] = {}
            deadline = time.monotonic() + a.patience
            while not all(r.get("finished") for r in runs.values()) and time.monotonic() < deadline:
                poll(d, runs)
                time.sleep(0.5)
        finally:
            faults.ending.set()
            faults.join(180)
        took = time.monotonic() - started
        counts, wrong = {"right": 0, "infra": 0, "wrong": 0}, []
        held = {row[0]: row[1] for row in d.query("SELECT a.id, w.name FROM attempts a JOIN workers w ON w.id = a.worker_id")}
        by_worker = dict(Counter(held.values()))
        for run_id, entry in runs.items():
            if not entry.get("finished"):
                wrong.append({"run": run_id, "job": "*", "why": "it never finished"})
            infra = {j["name"] for j in entry.get("jobs", []) if j["state"] == "infra_failed"}
            for job in entry.get("jobs", []):
                # A job whose dependency could not run is rightly skipped too.
                if job["state"] == "skipped" and job["name"] == "pass-after" and "pass-short" in infra:
                    kind, why = "infra", "its dependency was hit"
                else:
                    log = patiently(lambda: d.log_text(job["attempt"])) if job.get("attempt") and job["state"] not in ("infra_failed", "skipped") else ""
                    kind, why = judge(job, held.get(key(job["attempt"])) if job.get("attempt") else None, log, faults.log)
                counts[kind] += 1
                if kind == "wrong":
                    wrong.append({"run": run_id, "job": job["name"], "state": job["state"], "why": why})
        listed = patiently(lambda: d.get("/tenants/bench/repos/bench/runs?limit=500"))
        if (extra := len(listed["runs"]) - len(runs)) > 0:
            wrong.append({"run": "*", "job": "*", "why": f"{extra} more runs than pushes"})
    judged = sum(counts.values())
    by_kind = dict(Counter(f["kind"] for f in faults.log))
    say(f"{judged} jobs in {took:.0f} s on {by_worker} under {len(faults.log)} faults {by_kind}: {counts}")
    for w in wrong[:20]:
        say(f"  {w}")
    emit(record("g3", stamped, params={"jobs": a.jobs, "workers": len(workers), "machines": len(workers) if a.fleet else 1, "seed": a.seed,
                                       "fault_every_s": a.fault_every, "runs_at_once": a.at_once},
                result={"seconds": round(took), "attempts_by_worker": by_worker, "faults": by_kind, **counts, "problems": wrong}), a.out)
    gate = GATES["g3"]
    missing = [] if a.fleet else ["the workers were processes on one host; the gate needs real machines (--fleet)"]
    if judged < gate["jobs"]:
        missing.append(f"{judged} jobs judged, {gate['jobs']} needed")
    if len(workers) < gate["workers"]:
        missing.append(f"{len(workers)} workers, {gate['workers']} needed")
    if faults.error:
        missing.append(f"the fault injector stopped: {faults.error}")
    failed = [f"{len(wrong)} wrong verdicts"] if wrong else []
    code = report("G3 right verdicts under faults", missing, failed)
    # Nothing excuses a wrong verdict, not even a rehearsal.
    return 1 if wrong else code


def poll(d, runs):
    for run_id, entry in runs.items():
        if not entry.get("finished"):
            body = patiently(lambda: d.get(f"/runs/{run_id}"))
            run = body.get("run", body)
            entry["jobs"] = run["jobs"]
            entry["finished"] = all(j["state"] in ("passed", "failed", "skipped", "canceled", "timed_out", "infra_failed") for j in run["jobs"])


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="gate", required=True)
    records = os.path.join(HERE, "records")
    one, two, three = sub.add_parser("g1"), sub.add_parser("g2"), sub.add_parser("g3")
    for q in (one, two):
        q.add_argument("pilots", nargs="?", default=os.path.join(records, "pilots.jsonl"))
    two.add_argument("github", nargs="?", default=os.path.join(records, "github.jsonl"))
    three.add_argument("--binary", required=True)
    three.add_argument("--source", default=os.path.join(HERE, ".."), help="the checkout it was built from")
    three.add_argument("--fleet", help="JSON: [{name, ssh: [argv that runs a command there], binary, root, arch}]")
    three.add_argument("--workers", type=int, default=GATES["g3"]["workers"], help="local worker processes, without --fleet")
    three.add_argument("--jobs", type=int, default=GATES["g3"]["jobs"])
    three.add_argument("--at-once", type=int, default=6, help="runs in flight")
    three.add_argument("--fault-every", type=float, default=15, help="seconds between one fault's end and the next")
    three.add_argument("--patience", type=float, default=900, help="seconds to wait for the last runs")
    three.add_argument("--seed", type=int, default=1)
    three.add_argument("--root", default=tempfile.gettempdir(), help="where to keep the run's own directory")
    three.add_argument("--out")
    a = p.parse_args()
    if a.gate == "g1":
        return g1(read([a.pilots], "pilot"))
    if a.gate == "g2":
        return g2(read([a.pilots], "pilot"), read([a.github], "github"))
    return g3(a)


if __name__ == "__main__":
    sys.exit(main())
