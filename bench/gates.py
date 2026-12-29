#!/usr/bin/env python3
"""The release gates as commands. Each prints what it found, one record, and PASS, FAIL or NO RESULT.

    python3 bench/gates.py g1 [bench/records/pilots.jsonl]            engine overhead per pilot lane
    python3 bench/gates.py g2 [bench/records/pilots.jsonl bench/records/github.jsonl]   against GitHub's own runner
    SENTINEL_BENCH_HOST_LABEL=kvm-host python3 bench/gates.py g3 --binary target/release/sentinel [--fleet FILE]

G1 and G2 judge records bench/pilot.py and bench/github.py made. G3 runs the jobs itself (bench/verdicts.py): every trace
of them is known in advance, and while they run it kills workers and the controller and cuts links. Without --fleet its
workers run on this host. Exit status: 0 pass, 1 fail, 2 no result.
"""
import argparse
import json
import os
import random
import shutil
import sys
import tempfile
import time
from collections import Counter
from datetime import datetime

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import verdicts  # noqa: E402
from deploy import Deployment, Worker, delegated_group, divide  # noqa: E402
from pilot import LANES, overhead  # noqa: E402
from record import emit, rank, read, record, say, stamp  # noqa: E402

GATES = LANES["gates"]


def report(name, reasons_missing, reasons_failed):
    verdict = "NO RESULT" if reasons_missing else "FAIL" if reasons_failed else "PASS"
    for reason in reasons_missing + reasons_failed:
        say(f"  {reason}")
    say(f"{name}: {verdict}")
    return {"NO RESULT": 2, "FAIL": 1, "PASS": 0}[verdict]


def latest(records, lane, fresh=True, isolation="container"):
    """The newest warm series of a lane. One that names no isolation ran in containers."""
    found = [r for r in records if r["params"]["lane"] == lane and r["params"]["condition"] == "warm" and r["params"]["fresh_tests"] == fresh
             and r["params"].get("isolation", "container") == isolation]
    return max(found, key=lambda r: r["at"], default=None)


def engine_overhead(name, r):
    values = [overhead(s) for s in r["samples"]]
    p95 = rank(values, 0.95)
    say(f"{name}: overhead p50 {rank(values, 0.5):.2f} s, p95 {p95:.2f} s, n {len(values)}, at {r['build']['commit'][:9]}")
    return len(values), p95


def g1(records):
    missing, failed = [], []
    limit, least = GATES["g1"]["overhead_p95_s"], GATES["g1"]["samples"]
    for lane in LANES["lanes"]:
        r = latest(records, lane)
        if not r:
            missing.append(f"{lane}: no record")
            continue
        count, p95 = engine_overhead(lane, r)
        if count < least:
            missing.append(f"{lane}: {count} samples, {least} needed")
        if p95 > limit:
            failed.append(f"{lane}: p95 {p95:.2f} s is over {limit} s")
        if guests := latest(records, lane, isolation="microvm"):  # published beside the gate, never part of it
            engine_overhead(f"  {lane} in microVMs", guests)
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


def g3(a):
    stamped = stamp(a.source, a.binary)
    runs, inputs = verdicts.deal(a.seed, a.jobs, verdicts.CACHES if a.caches else verdicts.GUESTS if a.isolation == "microvm" else verdicts.MIX_OF)
    runs = [verdicts.Run(pieces, n, a.seed, text) for n, (pieces, text) in enumerate(zip(runs, inputs))]
    say(f"seed {a.seed}: {sum(len(r.want) for r in runs)} jobs in {len(runs)} runs")
    # Every run starts from nothing, so a verdict can only come from this run.
    fresh = f"g3-{int(time.time())}"
    # Eight half-CPU jobs each, so that no worker can take them all.
    size = {"cpu_millis": 4_000, "memory_bytes": 8 << 30}
    if a.fleet:
        fleet = json.load(open(a.fleet))
        workers = [Worker(w["name"], {**size, **w.get("config", {})}, ssh=w["ssh"], binary=w["binary"], root=f"{w['root']}/{fresh}") for w in fleet]
    else:
        # A worker is killed with everything it started, which needs a cgroup of its own around both.
        unit = delegated_group()
        if not unit:
            raise SystemExit("G3 needs a delegated cgroup: systemd-run --user --pipe --wait -p Delegate=yes -p DelegateSubgroup=command ...")
        divide(unit)
        workers = [Worker(f"w{i + 1}", {**size, "disk_bytes": 64 << 30}, group=f"{unit}/w{i + 1}") for i in range(a.workers)]
        for worker in workers:
            divide(worker.group)
    for i, worker in enumerate(workers):
        worker.config["labels"] = [f"bench-{i}"]
        if a.isolation == "microvm":
            worker.config |= {"microvm.firecracker": os.environ["SENTINEL_FIRECRACKER"], "microvm.kernel": os.environ["SENTINEL_GUEST_KERNEL"]}
    # A copy: it is started again and again, and a build beside this may replace or clean up the original.
    os.makedirs(os.path.join(a.root, fresh), mode=0o700)
    binary = shutil.copy2(a.binary, os.path.join(a.root, fresh, "sentinel"))
    agent = os.environ.get("SENTINEL_AGENT") or os.path.join(os.path.dirname(a.binary), "sentinel-agent")
    os.environ["SENTINEL_AGENT"] = shutil.copy2(agent, os.path.join(a.root, fresh, "sentinel-agent"))
    d = Deployment(os.path.join(a.root, fresh), binary, workers)
    d.faults = []
    d.seed()
    d.publish({"main": verdicts.pipeline(runs[0].pieces, a.arch, len(workers), a.isolation)})
    with d:
        for worker in workers:
            worker.guests = f"sentinel-vm-{verdicts.blake3(f'{worker.root}/data'.encode())[:8]}-*.scope"
        faults = verdicts.Faults(d, a.fault_every, a.seed)
        if a.fault_every:
            faults.start()
        started = time.monotonic()
        try:
            problems = verdicts.drive(d, runs, a.at_once, a.patience, a.arch, faults, a.isolation)
        finally:
            faults.ending.set()
            if a.fault_every:
                faults.join(180)
        took = time.monotonic() - started
        problems += verdicts.across(d, runs)
        # Lost attempts have a worker too.
        held = [row[0] for row in d.query("SELECT w.name FROM attempts a JOIN workers w ON w.id = a.worker_id")]
    by_worker, by_kind = dict(Counter(held)), dict(Counter(f["kind"] for f in d.faults))
    rows, total = verdicts.table(runs)
    judged = sum(total.values())
    traits = Counter(v[4] for r in runs for v in r.verdicts if v[4])
    wrong = [{"run": r.n, "job": name, "why": why, **({"when": when} if when else {})}
             for r in runs for _, name, verdict, why, _, when in r.verdicts if verdict == "wrong"]
    wrong += [{"run": "*", "job": "*", "why": p} for p in problems]
    say(f"{judged} verdicts in {took:.0f} s, attempts {by_worker}, seed {a.seed}")
    say(f"faults: {by_kind}")
    say(f"met: {dict(traits)}")
    for w in wrong[:40]:
        say(f"  {w}")
    emit(record("g3", stamped, params={"jobs": a.jobs, "workers": len(workers), "machines": len(workers) if a.fleet else 1, "seed": a.seed,
                                       "fault_every_s": a.fault_every, "runs_at_once": a.at_once, "caches": a.caches, "isolation": a.isolation},
                result={"seconds": round(took), "attempts_by_worker": by_worker, "faults": by_kind, "met": dict(traits),
                        "kinds": {k: dict(c) for k, c in rows.items()}, **{k: total[k] for k in ("right", "infra", "wrong")},
                        "problems": wrong}), a.out)
    gate = GATES["g3"]
    missing = []
    if judged < gate["jobs"]:
        missing.append(f"{judged} jobs judged, {gate['jobs']} needed")
    if len(workers) < gate["workers"]:
        missing.append(f"{len(workers)} workers, {gate['workers']} needed")
    if faults.error:
        missing.append(f"the fault injector stopped: {faults.error}")
    missing += [f"no fault of the kind '{k}' struck" for k in faults.KINDS if k not in by_kind]
    missing += [f"no job met: {t}" for t in verdicts.needed(a.isolation, a.caches) if t not in traits]
    failed = [f"{len(wrong)} wrong verdicts"] if wrong else []
    code = report("G3 right verdicts under faults", missing, failed)
    # Nothing excuses a wrong verdict, not even a run too short to pass.
    return 1 if wrong else code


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
    three.add_argument("--fault-every", type=float, default=15, help="seconds between one fault's end and the next, 0 for none")
    three.add_argument("--caches", action="store_true", help="only jobs whose input changes under the same caches")
    three.add_argument("--isolation", default="container", choices=["container", "microvm"],
                       help="of the jobs; a microVM needs /dev/kvm, SENTINEL_FIRECRACKER and SENTINEL_GUEST_KERNEL")
    three.add_argument("--arch", default="amd64", choices=["amd64", "arm64"], help="of the jobs")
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
