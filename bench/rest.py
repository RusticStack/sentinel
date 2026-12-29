#!/usr/bin/env python3
"""What the controller and a worker take while nothing happens, and what a running job adds.

    SENTINEL_BENCH_HOST_LABEL=kvm-host python3 bench/rest.py --binary target/release/sentinel \
        [--web web/.next/standalone/server.mjs] [--jobs 1 4] [--seconds 60] [--root DIR] [--out FILE]

Prints one record. The jobs only sleep, so all that is seen is Sentinel's. Memory is what the kernel says of the process:
resident, and the part of it that is its own rather than pages of its executable and libraries. A wake-up is a
voluntary context switch of one of its threads. The helpers are the worker's child processes, with shared pages divided
among those that share them; a container's own processes and its monitor are not among them. The agents are the first
processes of the containers, counted the same way. The web interface has rendered its sign-in page before it is watched.
"""
import argparse
import os
import subprocess
import sys
import tempfile
import time
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from deploy import Deployment, Worker, free_port  # noqa: E402
from latency import pipeline  # noqa: E402
from record import emit, record, say, settle, stamp  # noqa: E402

TICK_MS = 1000 // os.sysconf("SC_CLK_TCK")


def read(path):
    try:
        with open(path) as f:
            return f.read()
    except OSError:  # it ended meanwhile
        return ""


def fields(path):
    return dict(line.split(":", 1) for line in read(path).splitlines() if ":" in line)


def kib(values, name):
    return int(values[name].split()[0]) if name in values else None


def wakes(pid):
    """The voluntary switches of each thread so far, with its name."""
    out = {}
    for tid in os.listdir(f"/proc/{pid}/task"):
        if status := fields(f"/proc/{pid}/task/{tid}/status"):
            out[tid] = (status["Name"].strip(), int(status["voluntary_ctxt_switches"]))
    return out


def cpu_ms(pid):
    return sum(map(int, read(f"/proc/{pid}/stat").rsplit(")", 1)[1].split()[11:13])) * TICK_MS


def helpers(pid):
    """How many processes descend from it, and their memory."""
    parents = {}
    for name in filter(str.isdigit, os.listdir("/proc")):
        if stat := read(f"/proc/{name}/stat"):
            parents.setdefault(stat.rsplit(")", 1)[1].split()[1], []).append(name)
    found, todo = [], [str(pid)]
    while todo:
        children = parents.get(todo.pop(), [])
        found += children
        todo += children
    return {"processes": len(found), "pss_kib": sum(kib(fields(f"/proc/{p}/smaps_rollup"), "Pss") or 0 for p in found)}


def agents():
    found = [p for p in filter(str.isdigit, os.listdir("/proc")) if read(f"/proc/{p}/comm").strip() == "sentinel-agent"]
    rollups = [r for r in (fields(f"/proc/{p}/smaps_rollup") for p in found) if r]
    return {"processes": len(rollups), "pss_kib": sum(kib(r, "Pss") for r in rollups), "own_kib": sum(kib(r, "Private_Dirty") for r in rollups)}


def serve(server, api):
    """The web interface beside the controller, once it has answered."""
    port = free_port()
    process = subprocess.Popen(["node", server], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                               env={**os.environ, "SENTINEL_API": api, "HOST": "127.0.0.1", "PORT": str(port)})

    def answered():
        try:
            return urllib.request.urlopen(f"http://127.0.0.1:{port}/login", timeout=10).status == 200
        except OSError:
            return False
    try:
        Deployment.until(answered, 60, "the web interface did not answer")
    except BaseException:
        process.kill()
        raise
    return process


def watch(pids, seconds):
    before = {name: (wakes(pid), cpu_ms(pid)) for name, pid in pids.items()}
    time.sleep(seconds)
    out = {}
    for name, pid in pids.items():
        threads, cpu = before[name]
        now, status, by = wakes(pid), fields(f"/proc/{pid}/status"), {}
        for tid, (thread, count) in now.items():
            by[thread] = by.get(thread, 0) + count - threads.get(tid, (thread, 0))[1]
        out[name] = {
            "rss_kib": kib(status, "VmRSS"), "anon_kib": kib(status, "RssAnon"), "threads": len(now),
            "wakes_per_s": round(sum(by.values()) / seconds, 2), "cpu_ms": cpu_ms(pid) - cpu,
            "by_thread": {t: round(n / seconds, 2) for t, n in sorted(by.items(), key=lambda x: -x[1]) if n},
        }
    return out


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--binary", required=True)
    p.add_argument("--source", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."), help="the checkout it was built from")
    p.add_argument("--root", default=os.path.join(tempfile.gettempdir(), "bench-rest"))
    p.add_argument("--web", help="the built web interface's server.mjs, to watch it too")
    p.add_argument("--jobs", type=int, nargs="*", default=[1, 4], help="how many jobs run at once, one sample each")
    p.add_argument("--seconds", type=int, default=60, help="how long each sample watches")
    p.add_argument("--quiet", type=float, default=2.0, help="the CPU pressure, in percent, it may start at")
    p.add_argument("--out")
    a = p.parse_args()
    stamped, counts, samples = stamp(a.source, a.binary), sorted(a.jobs), []
    most = max(counts, default=0)
    d = Deployment(a.root, a.binary, [Worker("w1", {"cpu_millis": 1000 * max(most, 1), "memory_bytes": max(most, 1) << 30, "disk_bytes": 64 << 30})])
    if d.seed():
        d.publish({"hold": pipeline("exec sleep 3600")})
    settle(a.quiet)
    with d:
        pids = {"controller": d.server.pid, "worker": int(d.file("w1/pid"))}
        web = serve(a.web, d.api.removesuffix("/api/v1")) if a.web else None
        if web:
            pids["web"] = web.pid
        runs = []
        for count in [0, *counts]:
            while len(runs) < count:
                runs.append(d.run_of(d.deliver("hold", *d.push("hold"))))
                d.wait(runs[-1], lambda b: b["run"]["jobs"][0]["state"] == "running", 600)
            time.sleep(15)
            samples.append({"jobs": count, **watch(pids, a.seconds), "helpers": helpers(pids["worker"]), "agents": agents()})
            say(f"{count} jobs: done")
        if web:
            web.terminate()
            web.wait(30)
        for run in runs:
            d.call("POST", f"/runs/{run}/cancel", {})
        for run in runs:
            d.finished(run)
    emit(record("rest", stamped, params={"seconds": a.seconds}, result={"samples": samples}), a.out)


if __name__ == "__main__":
    main()
