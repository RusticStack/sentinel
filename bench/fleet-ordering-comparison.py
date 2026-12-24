#!/usr/bin/env python3
"""Shuffled two-tree fleet measurement for the placement-ordering regression check.

Builds nothing into the records until every measurement has passed. One output line per tree per iteration,
schema `sentinel-bench/fleet-ordering-comparison/1`; each line carries the build/host stamp of the checkout that
was measured. The pre-ordering tree has no `PlacementOrder` implementation, so its ranking field is an explicit
absence rather than a fabricated zero.
"""
import argparse
import fcntl
import json
import os
import random
import re
import secrets
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import benchstamp  # noqa: E402

SCHEMA = "sentinel-bench/fleet-ordering-comparison/1"
RANKING_RE = re.compile(r"ranking_cost workers=(\d+) order=(\w+) per_round_ns=(\d+)")

TESTS = {
    "ranking_cost": {
        "package": "sentinel-link",
        "kind": "--lib",
        "filter": "ranking_cost",
        "ignored": True,
    },
    "fleet_sessions": {
        "package": "sentinel-link",
        "kind": "--test",
        "target": "fleet_sessions",
        "filter": "one_hundred_sessions_connect_and_take_their_share_of_the_burst",
        "ignored": False,
    },
    "fleet_load": {
        "package": "sentinel-store",
        "kind": "--test",
        "target": "fleet_load",
        "filter": "one_hundred_workers_drain_ten_thousand_jobs_with_bounded_runtime",
        "ignored": True,
    },
}


def cargo_command(test):
    cmd = ["cargo", "test", "--release", "--locked", "-p", test["package"], test["kind"]]
    if "target" in test:
        cmd.append(test["target"])
    return cmd


def build(tree, name, test):
    cmd = cargo_command(test) + ["--no-run"]
    done = subprocess.run(cmd, cwd=tree, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if done.returncode:
        raise RuntimeError(f"build failed for {name} in {tree}:\n{done.stdout[-4000:]}")


def run_test(tree, name, test):
    cmd = cargo_command(test) + [test["filter"], "--"]
    if test["ignored"]:
        cmd.append("--ignored")
    cmd.append("--nocapture")
    start = time.monotonic_ns()
    done = subprocess.run(cmd, cwd=tree, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    wall_ns = time.monotonic_ns() - start
    return {
        "outcome": "ok" if done.returncode == 0 else "failed",
        "exit": done.returncode,
        "wall_ns": wall_ns,
        "stdout": done.stdout,
    }


def ranking_report(stdout):
    out = {}
    for workers, order, ns in RANKING_RE.findall(stdout):
        out.setdefault(workers, {})[order] = {"per_round_ns": int(ns)}
    return out or None


def fleet_load_report(stdout):
    reports = []
    for line in stdout.splitlines():
        if not line.startswith("{"):
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if "placement_us" in value:
            reports.append(value)
    return reports[-1] if reports else None


def pressure():
    try:
        text = Path("/proc/pressure/cpu").read_text()
    except OSError:
        return {}
    def take(name):
        match = re.search(rf"{name}=([0-9.]+)", text)
        return float(match.group(1)) if match else None
    out = {}
    for name in ("avg10", "avg60"):
        value = take(name)
        if value is not None:
            out[f"cpu_pressure_{name}"] = value
    try:
        out["loadavg1"] = float(Path("/proc/loadavg").read_text().split()[0])
    except (OSError, ValueError, IndexError):
        pass
    return out


def take_lock(path):
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
    started = time.monotonic_ns()
    fcntl.flock(fd, fcntl.LOCK_EX)
    return fd, time.monotonic_ns() - started


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-tree", required=True)
    parser.add_argument("--current-tree", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--iterations", type=int, default=3)
    parser.add_argument("--seed", default=None)
    parser.add_argument("--lock", default=os.environ.get("SENTINEL_VERIFY_LOCK", "/var/tmp/sentinel-verify-shared/lock"))
    args = parser.parse_args()
    if args.iterations <= 0:
        parser.error("--iterations must be positive")
    seed = args.seed or secrets.token_hex(8)
    trees = {"base": Path(args.base_tree), "current": Path(args.current_tree)}
    for label, tree in trees.items():
        if not (tree / "Cargo.toml").exists():
            parser.error(f"{label} tree {tree} is not a Sentinel checkout")
    start_conditions = pressure()
    if start_conditions.get("cpu_pressure_avg60", 0) >= 5.0:
        raise SystemExit(f"the host is not quiet: {start_conditions}")
    lock_fd, lock_waited_ns = take_lock(args.lock)
    try:
        stamps = {label: benchstamp.stamp(str(tree)) for label, tree in trees.items()}
        for label, tree in trees.items():
            for name, test in TESTS.items():
                if label == "base" and name == "ranking_cost":
                    continue
                build(tree, name, test)
        rng = random.Random(seed)
        records = []
        for iteration in range(1, args.iterations + 1):
            order = ["base", "current"]
            rng.shuffle(order)
            for label in order:
                tree = trees[label]
                measurements = {}
                for name, test in TESTS.items():
                    if label == "base" and name == "ranking_cost":
                        measurements[name] = {
                            "absent": "the base tree predates PlacementOrder; there is no ranking implementation to measure"
                        }
                        continue
                    result = run_test(tree, name, test)
                    if result["exit"]:
                        raise RuntimeError(f"{name} failed in {label} iteration {iteration}:\n{result['stdout'][-5000:]}")
                    item = {"outcome": "ok", "wall_ns": result["wall_ns"]}
                    if name == "ranking_cost":
                        item["measurements"] = ranking_report(result["stdout"])
                        if not item["measurements"]:
                            raise RuntimeError(f"ranking_cost printed no measurements in {label}")
                    elif name == "fleet_load":
                        item["report"] = fleet_load_report(result["stdout"])
                        if not item["report"]:
                            raise RuntimeError(f"fleet_load printed no report in {label}")
                    measurements[name] = item
                records.append({
                    "schema": SCHEMA,
                    "iteration": iteration,
                    "tree": label,
                    "tree_order": order,
                    "measurements": measurements,
                    **stamps[label],
                })
    finally:
        os.close(lock_fd)
    end_conditions = pressure()
    ordering = {"scheme": "shuffle", "seed": seed, "unit": "tree pair per iteration"}
    conditions = {"start": start_conditions, "end": end_conditions}
    lock = {"path": args.lock, "waited_ns": lock_waited_ns}
    with open(args.out, "a", encoding="utf-8") as out:
        for record in records:
            record["ordering"] = ordering
            record["conditions"] = conditions
            record["lock"] = lock
            out.write(json.dumps(record, separators=(",", ":")) + "\n")
    print(f"fleet-ordering-comparison: {len(records)} record(s) appended to {args.out}; seed {seed}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except RuntimeError as error:
        print(f"fleet-ordering-comparison: {error}", file=sys.stderr)
        sys.exit(1)
