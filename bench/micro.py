#!/usr/bin/env python3
"""Runs the micro benches (crates/sentinel-bench) and prints one record each.

    SENTINEL_BENCH_HOST_LABEL=kvm-host python3 bench/micro.py --binary target/release/sentinel-bench \\
        [--dir DIR] [--out FILE] [store logs cache fleet shares overdue]

DIR picks the file system under test. Its type is part of the record: a cache restore on a file system that clones
does other work than one that copies.
"""
import argparse
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from record import emit, record, say, settle, stamp  # noqa: E402

BENCHES = ("store", "logs", "cache", "fleet", "shares", "overdue")


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--binary", required=True)
    p.add_argument("--source", default=os.path.join(HERE, ".."), help="the checkout it was built from")
    p.add_argument("--dir", default=tempfile.gettempdir())
    p.add_argument("--quiet", type=float, default=2.0, help="the CPU pressure, in percent, a bench may start at")
    p.add_argument("--out")
    p.add_argument("bench", nargs="*", default=BENCHES)
    a = p.parse_args()
    if unknown := set(a.bench) - set(BENCHES):
        p.error(f"unknown bench {', '.join(sorted(unknown))}")
    stamped = stamp(a.source, a.binary)
    fs = subprocess.run(["stat", "-f", "-c", "%T", a.dir], capture_output=True, text=True, check=True).stdout.strip()
    for bench in a.bench:
        quiet = settle(a.quiet)
        done = subprocess.run([a.binary, bench, "--dir", a.dir], capture_output=True, text=True)
        if done.returncode != 0:
            raise SystemExit(f"{bench}: {done.stderr.strip()}")
        say(f"{bench}: done")
        emit(record(bench, stamped, params={"fs": fs, "cpu_pressure": quiet, "nice": os.getpriority(os.PRIO_PROCESS, 0)},
                    result=json.loads(done.stdout)), a.out)


if __name__ == "__main__":
    main()
