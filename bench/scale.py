#!/usr/bin/env python3
"""A controller of some size: a long history, many connected workers and a burst of work.

    SENTINEL_BENCH_HOST_LABEL=reference-host python3 bench/scale.py --binary target/release/sentinel \
        --tool target/release/sentinel-bench [--jobs 1000000] [--rounds 3] [--root DIR] [--out FILE]

Prints one record. The first run fills the database of a stopped controller with finished jobs of 100 repositories in 5
organizations, which takes minutes; with the same --root a later run finds it. The 50 workers are stand-ins in one
process: they speak the real link, but run nothing, so what is seen is the controller's. What is taken:

  start      from starting the process to its API listening, with the database in the page cache and without
  rest       memory, wake-ups and CPU time with no worker and with all of them, nobody asking for anything
  pages      what the web interface reads for a page, seven requests at once as it does, one viewer for each page
  burst      ten pushes at once, 500 jobs: a job queued to its offer to a worker, while the viewers go on
  backup     the same burst while `sentinel admin backup create` runs beside the controller

The writer is the one thread that changes the database. Its busy share is how often a look at it found it running or
waiting for the disk.
"""
import argparse
import collections
import http.client
import json
import multiprocessing
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from deploy import Deployment, key  # noqa: E402
from latency import IMAGE  # noqa: E402
from record import emit, record, say, settle, spread, stamp  # noqa: E402
from rest import cpu_ms, fields, kib, read, watch  # noqa: E402

PUSHES, JOBS_PER_PUSH = 10, 50
HOLD_MS = 5000
READS_AT_ONCE = 7  # what the web interface allows one session
PAUSE_S = 0.2
PIPELINE = "schema: 1\non: [push]\njobs:\n" + "".join(
    f"  job-{i:02}:\n    image: {IMAGE}\n    resources: {{ cpu: \"0.25\", memory: 256MiB, disk: 1GiB }}\n"
    f"    steps:\n      - {{ id: run, run: 'true' }}\n" for i in range(JOBS_PER_PUSH))


class Scale(Deployment):
    def __init__(self, root, binary, tool, jobs):
        super().__init__(root, binary)
        self.workers, self.tool, self.jobs, self.fleet = [], os.path.abspath(tool), jobs, None

    def _bind(self):
        super()._bind()
        self.world = json.loads(self.file("world.json", lambda: subprocess.run(
            [self.tool, "history", "--dir", self.data, "--jobs", str(self.jobs)], stdout=subprocess.PIPE, text=True, check=True).stdout))
        if self.world["jobs"] < self.jobs:
            raise SystemExit(f"{self.root} holds {self.world['jobs']} jobs: choose another --root")
        self.hooks, own = {}, (self.repo, self.hook)
        for each in self.world["repos"][:PUSHES]:
            self.repo = each["repo"]
            super()._bind()
            self.hooks[self.repo] = self.hook
        self.repo, self.hook = own

    def connect(self):
        self.fleet = subprocess.Popen(
            [self.tool, "workers", "--dir", self.data, "--controller", f"127.0.0.1:{self.link_port}", "--fingerprint", self.fingerprint,
             "--hold-ms", str(HOLD_MS)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, start_new_session=True)
        said = self.fleet.stdout.readline().split()
        if said[:1] != ["connected"]:
            raise SystemExit("the workers did not connect")
        return int(said[1]), int(said[3])

    def disconnect(self):
        if self.fleet:
            self.fleet.stdin.close()
            self.fleet.wait(30)
            self.fleet = None

    def stop(self):
        try:
            self.disconnect()
        finally:
            super().stop()

    def restart(self, cold):
        self.server.terminate()
        self.server.wait(60)
        if cold:
            os.sync()
            for name in os.listdir(self.data):
                if name.startswith("metadata.sqlite"):
                    with open(os.path.join(self.data, name), "rb") as f:
                        os.posix_fadvise(f.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)
        started = time.monotonic()
        self.start_server()
        return (time.monotonic() - started) * 1000

    def push_all(self, old, new):
        """One push to each of the repositories at once; returns the time of the first and the runs."""
        def one(item):
            repo, hook = item
            body = {"delivery_id": f"bench-{repo}-{time.time_ns()}", "ref": "refs/heads/burst", "old_sha": old, "new_sha": new}
            return json.loads(self.call("POST", f"/intake/{repo}", body, token=hook))["delivery"]
        posted = time.time() * 1000
        with ThreadPoolExecutor(PUSHES) as pool:
            deliveries = list(pool.map(one, self.hooks.items()))
        return posted, [self.run_of(d) for d in deliveries]


# The pages: a list of reads that go out together, one such list after the other when one needs the answer of another.

def overview(ask, tenants, _):
    runs = "/runs?include=jobs"
    ask([f"{runs}&state=active&limit=100", f"{runs}&state=pending&limit=100",
         *(f"{runs},failure&state={s}&limit=20" for s in ("failed", "timed_out", "infra_failed")),
         f"{runs},failure&mine=1&limit=20", "/approvals", "/runs/histogram?buckets=96", "/repositories/summary?order=standing&limit=12",
         "/repositories/summary?brief=true&limit=8", "/admin/workers",
         *(f"{path}{t}" for t in tenants for path in ("/queue?limit=100&tenant=", "/workers?tenant=")),
         *(f"/tenants/{t}/{path}" for t in tenants for path in ("storage?days=1", "sync?limit=100"))])


def runs(ask, tenants, _):
    ask(["/runs?limit=50&include=jobs,failure"])
    ask([f"/queue?limit=100&tenant={t}" for t in tenants])


def run(ask, _, chosen):
    of = f"/runs/{chosen}"
    shown = ask([of, f"{of}/pipeline", f"{of}/wait"])[0]
    repository = f"/tenants/{shown['repository']['tenant']}/repos/{shown['repository']['name']}"
    ended = [j for j in shown["jobs"] if j["terminal"] and j.get("attempt")]
    failed = [j["attempt"] for j in ended if j["state"] == "failed"][:8]
    ask([f"{of}/artifacts", f"{of}/summaries?format=html&budget=131072", f"{repository}/runs?include=jobs&limit=20&ref={shown['ref']}",
         f"/runs?repository={shown['repository']['tenant']}/{shown['repository']['name']}&branch={shown['ref'].removeprefix('refs/heads/')}&state=passed&limit=20",
         *(f"/attempts/{a}/{part}" for a in failed for part in ("steps", "logs/outline?points=512")),
         *(f"/attempts/{j['attempt']}/summary" for j in ended[:24])])


def queue(ask, tenants, _):
    ask(["/runs?state=active&include=jobs&limit=100", "/runs?state=pending&include=jobs&limit=100",
         *(f"/queue?limit=100&tenant={t}" for t in tenants)])


# What differs from one opening of a page to the next.
NAMES = re.compile(r"(?<=/)[a-z]+_[0-9a-f-]{36}|(?<=tenants/)[^/]+|(?<=repos/)[^/]+|(?<=tenant=|branch=)[^&]+|(?<=ref=)[^&]+|(?<=repository=)[^&]+")
PAGES = {"overview": overview, "runs": runs, "run": run, "queue": queue}


def view(page, port, token, tenants, chosen, stop, answers):
    """Opens one page again and again; says how long each took, the slowest read of each and what was refused."""
    local, took, slowest, refused = threading.local(), [], collections.defaultdict(list), collections.Counter()

    def fetch(path):
        if not hasattr(local, "connection"):
            local.connection = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
        began = time.monotonic()
        local.connection.request("GET", "/api/v1" + path, headers={"authorization": f"Bearer {token}", "accept": "application/json"})
        reply = local.connection.getresponse()
        body = reply.read()
        if reply.status != 200:
            refused[f"{reply.status} {path.split('?')[0].rsplit('/', 1)[-1]}"] += 1
        return path, (time.monotonic() - began) * 1000, json.loads(body) if reply.status == 200 else None

    with ThreadPoolExecutor(READS_AT_ONCE) as pool:
        def ask(paths):
            out = list(pool.map(fetch, paths))
            for path, ms, _ in out:
                slowest[NAMES.sub("*", path)].append(ms)
            return [body for _, _, body in out]
        n = 0
        while not stop.is_set():
            began = time.monotonic()
            PAGES[page](ask, tenants, chosen[n % len(chosen)])
            took.append((time.monotonic() - began) * 1000)
            n += 1
            time.sleep(PAUSE_S)
    worst = sorted(((spread(ms), name) for name, ms in slowest.items()), key=lambda x: -x[0]["p95"])[:3]
    answers.put((page, took, {name: ms for ms, name in worst}, dict(refused)))


def look(pid, data, stop, answers):
    """The writer's state every two milliseconds, and the controller's memory and its write-ahead log ten times a second."""
    writers = [t for t in os.listdir(f"/proc/{pid}/task") if read(f"/proc/{pid}/task/{t}/comm").strip() == "sentinel-store-"]
    if len(writers) != 1:
        raise SystemExit(f"{len(writers)} threads look like the writer")
    task, states, peak = f"/proc/{pid}/task/{writers[0]}", collections.Counter(), collections.Counter()

    def ran():
        return int(read(f"{task}/schedstat").split()[0]) / 1e6
    before, began, looks = ran(), time.monotonic(), 0
    while not stop.is_set():
        states[read(f"{task}/stat").rsplit(")", 1)[1].split()[0]] += 1
        if looks % 50 == 0:
            status = fields(f"/proc/{pid}/status")
            for name, value in (("rss_kib", kib(status, "VmRSS")), ("anon_kib", kib(status, "RssAnon")),
                                ("wal_bytes", os.stat(f"{data}/metadata.sqlite-wal").st_size)):
                peak[name] = max(peak[name], value)
        looks += 1
        time.sleep(0.002)
    seconds = time.monotonic() - began
    total = sum(states.values())
    answers.put({"seconds": round(seconds, 1), "cpu_percent": round((ran() - before) / seconds / 10, 1),
                 "busy_percent": round(100 * (total - states["S"]) / total, 1), "disk_percent": round(100 * states["D"] / total, 1), "peak": dict(peak)})


def stalled():
    """Microseconds in which something on the host waited for a processor or the disk, since it started."""
    return {k: int(next(l for l in open(f"/proc/pressure/{k}") if l.startswith("some")).rsplit("total=", 1)[1]) for k in ("cpu", "io")}


class Watched:
    """The viewers and the look at the controller around whatever happens inside."""

    def __init__(self, d, chosen):
        self.d, self.chosen = d, chosen

    def __enter__(self):
        self.stop, self.views, self.looks = multiprocessing.Event(), multiprocessing.Queue(), multiprocessing.Queue()
        d = self.d
        self.all = [multiprocessing.Process(target=view, args=(page, d.api_port, d.token, d.world["tenants"], self.chosen, self.stop, self.views))
                    for page in PAGES]
        self.all.append(multiprocessing.Process(target=look, args=(d.server.pid, d.data, self.stop, self.looks)))
        self.before, self.began, self.cpu = stalled(), time.monotonic(), cpu_ms(d.server.pid)
        for process in self.all:
            process.start()
        time.sleep(1)
        return self

    def __exit__(self, kind, *_):
        after, seconds = stalled(), time.monotonic() - self.began
        self.stop.set()
        if kind:
            for process in self.all:
                process.kill()
            return
        self.pages, self.refused = {}, {}
        for _ in PAGES:
            page, took, slowest, refused = self.views.get(timeout=120)
            self.pages[page] = (took, slowest)
            self.refused.update(refused)
        self.result = {"writer": self.looks.get(timeout=30), "controller_cpu_percent": round((cpu_ms(self.d.server.pid) - self.cpu) / seconds / 10, 1),
                       "pressure_percent": {k: round((after[k] - v) / seconds / 10000, 1) for k, v in self.before.items()}}


def pages_of(rounds):
    out = {page: {"ms": spread([t for r in rounds for t in r.pages[page][0]]), "slowest": rounds[-1].pages[page][1]} for page in PAGES}
    if refused := {k: v for r in rounds for k, v in r.refused.items()}:
        out["refused"] = refused
    return out


def burst(d):
    old, new = d.push("burst")
    posted, ids = d.push_all(old, new)
    marks = ",".join("?" * len(ids))

    def rows(columns, more=""):
        return d.query(f"SELECT {columns} FROM jobs j LEFT JOIN attempts a ON a.job_id = j.id WHERE j.run_id IN ({marks}) {more}", *map(key, ids))
    d.until(lambda: rows("COUNT(*)", "AND j.terminal_ms IS NOT NULL")[0][0] >= PUSHES * JOBS_PER_PUSH, 180, "the burst did not end")
    got = rows("j.queued_ms, a.offered_ms, a.acked_ms, j.terminal_ms, a.failure_class")
    if len(got) != PUSHES * JOBS_PER_PUSH or any(r[4] is not None for r in got):
        raise SystemExit("a job of the burst was tried twice or failed")
    return posted, got


def bursts_of(rounds):
    got = [row for _, rows in rounds for row in rows]
    return {"push_to_queued_ms": spread([r[0] - posted for posted, rows in rounds for r in rows], 0),
            "queued_to_offered_ms": spread([r[1] - r[0] for r in got], 0), "offered_to_acked_ms": spread([r[2] - r[1] for r in got], 0),
            "first_queued_to_last_offered_ms": [max(r[1] for r in rows) - min(r[0] for r in rows) for _, rows in rounds]}


def at_rest(d, seconds):
    time.sleep(5)
    return {**watch({"controller": d.server.pid}, seconds)["controller"], "seconds": seconds}


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--binary", required=True)
    p.add_argument("--tool", required=True, help="sentinel-bench of the same build")
    p.add_argument("--source", default=os.path.join(HERE, ".."), help="the checkout they were built from")
    p.add_argument("--root", required=True, help="a directory with some 10 GiB of room, for the deployment and a backup of it")
    p.add_argument("--jobs", type=int, default=1_000_000)
    p.add_argument("--rounds", type=int, default=3)
    p.add_argument("--seconds", type=int, default=30, help="how long each quiet state is watched")
    p.add_argument("--quiet", type=float, default=10.0, help="the CPU pressure, in percent, a part may start at")
    p.add_argument("--out")
    a = p.parse_args()
    stamped, result = stamp(a.source, a.binary), {}
    d = Scale(a.root, a.binary, a.tool, a.jobs)
    if d.seed():
        d.publish({"burst": PIPELINE})
    with d:
        result["history"] = {k: d.world[k] for k in ("runs", "jobs", "attempts", "seconds")}
        quiet = [settle(a.quiet)]
        result["start_ms"] = {name: sorted(round(d.restart(name == "cold")) for _ in range(3)) for name in ("warm", "cold")}
        result["database_bytes"] = os.stat(f"{d.data}/metadata.sqlite").st_size
        say(f"start: {result['start_ms']}, database {result['database_bytes'] >> 20} MiB")
        result["rest"] = {"no_workers": at_rest(d, a.seconds)}
        workers, result["connect_ms"] = d.connect()
        result["rest"]["all_workers"] = at_rest(d, a.seconds)
        say(f"rest: {json.dumps(result['rest'])}")
        chosen = [r["id"] for r in d.get("/runs?state=failed&limit=50")["runs"]]
        with Watched(d, chosen) as idle:
            time.sleep(a.seconds)
        result["pages_without_work"] = {**idle.result, "pages": pages_of([idle])}
        say(f"pages: {json.dumps(result['pages_without_work'])}")

        def rounds(count, beside=None):
            seen, bursts, extra = [], [], []
            for _ in range(count):
                quiet.append(settle(a.quiet))
                with Watched(d, chosen) as watched:
                    process = beside() if beside else None
                    bursts.append(burst(d))
                    if process:
                        out, err = process.communicate(timeout=900)
                        if process.returncode:
                            raise SystemExit(f"backup: {err.strip()[-400:]}")
                        extra.append(json.loads(out))
                seen.append(watched)
            return {**bursts_of(bursts), "pages": pages_of(seen), "rounds": [w.result for w in seen]}, extra
        result["burst"], _ = rounds(a.rounds)
        say(f"burst: {json.dumps(result['burst'])}")

        copy = d.path("backup")

        def backup():
            shutil.rmtree(copy, ignore_errors=True)
            return subprocess.Popen([d.binary, "admin", "backup", "create", "--to", copy, "--data-dir", d.data], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            result["burst_beside_backup"], took = rounds(1, backup)
        finally:
            shutil.rmtree(copy, ignore_errors=True)
        result["backup"] = {k: took[0][k] for k in ("took_ms", "metadata_bytes")}
        say(f"backup: {json.dumps([result['backup'], result['burst_beside_backup']])}")
        result["rest"]["after"] = at_rest(d, a.seconds)
    emit(record("scale", stamped, params={
        "jobs": a.jobs, "organizations": len(d.world["tenants"]), "repositories": len(d.world["repos"]), "workers": workers, "pushes": PUSHES,
        "jobs_per_push": JOBS_PER_PUSH, "hold_ms": HOLD_MS, "rounds": a.rounds, "viewers": len(PAGES), "pause_ms": PAUSE_S * 1000,
        "cpu_pressure": quiet, "nice": os.getpriority(os.PRIO_PROCESS, 0)}, result=result), a.out)


if __name__ == "__main__":
    main()
