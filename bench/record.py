"""One record format for every measurement, and the rules a record must meet to exist.

A record is one JSON line:
  {"schema": "sentinel-bench/1", "kind": ..., "at": UTC time, "build": {...}, "host": {...}, "params": {...}, ...}

The build half names the commit the measured binary was built from; the host half names the machine by an
anonymised label (SENTINEL_BENCH_HOST_LABEL), because records are public. A run that cannot say either is refused
before the first sample. A value that was not measured is absent, never zero.
"""
import datetime
import hashlib
import json
import math
import os
import re
import subprocess
import sys
import time

SCHEMA = "sentinel-bench/1"
LABEL = re.compile(r"[a-z][a-z0-9-]*")


def label_problem(label):
    if not label:
        return "set SENTINEL_BENCH_HOST_LABEL to an anonymised name for this host, for example kvm-host"
    if not LABEL.fullmatch(label):
        return "SENTINEL_BENCH_HOST_LABEL may hold lower-case letters, digits and hyphens only"
    return None


def _git(source, *args):
    r = subprocess.run(["git", "-C", source, *args], capture_output=True, text=True)
    return r.stdout.strip() if r.returncode == 0 else None


def build(source, binary=None):
    """The commit `source` was built at. scripts/verify/on-host.sh checks out a commit of its own that holds HEAD plus
    whatever was uncommitted; that one stands for its parent, and is dirty when the two trees differ. New records beside
    the ones that are committed change nothing that is measured."""
    measured = ["--", ":/", ":(top,exclude)bench/records"]
    commit, status = _git(source, "rev-parse", "HEAD"), _git(source, "status", "--porcelain", "--untracked-files=no", *measured)
    if not commit or status is None:
        raise SystemExit(f"cannot read the commit of {source}; no record is written without it")
    dirty = bool(status)
    if (_git(source, "log", "-1", "--format=%s") or "").startswith("snapshot on "):
        parent = _git(source, "rev-parse", "HEAD^")
        dirty = dirty or _git(source, "diff", "--quiet", "HEAD^", "HEAD", *measured) is None
        commit = parent or commit
    out = {"commit": commit, "dirty": dirty}
    if binary:
        with open(binary, "rb") as f:
            out["binary_sha256"] = hashlib.file_digest(f, "sha256").hexdigest()
    return out


def _field(path, key):
    try:
        with open(path) as f:
            return next((v.strip() for k, _, v in (line.partition(":") for line in f) if k.strip() == key), None)
    except OSError:
        return None


def _first(path):
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError:
        return None


def host():
    label = os.environ.get("SENTINEL_BENCH_HOST_LABEL", "")
    if problem := label_problem(label):
        raise SystemExit(problem)
    mem = _field("/proc/meminfo", "MemTotal")
    out = {"label": label, "kernel": _first("/proc/sys/kernel/osrelease"), "cpu": _field("/proc/cpuinfo", "model name"),
           "cpus": os.cpu_count(), "mem_kib": int(mem.split()[0]) if mem else None}
    return {k: v for k, v in out.items() if v is not None}


def stamp(source, binary=None):
    return {"build": build(source, binary), "host": host()}


def record(kind, stamped, **fields):
    at = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {"schema": SCHEMA, "kind": kind, "at": at, **stamped, **fields}


def problems(rec):
    """Why a line may not be committed as a record; empty when it may."""
    out = []
    if rec.get("schema") != SCHEMA or not rec.get("kind") or not rec.get("at"):
        out.append("schema, kind or at is missing")
    if problem := label_problem((rec.get("host") or {}).get("label")):
        out.append(problem)
    if re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", json.dumps({k: v for k, v in rec.items() if k != "result"})):
        out.append("it holds an address")
    built = rec.get("build") or {}
    # A GitHub runner's series measures nothing Sentinel built, and says so by having no build at all.
    if rec.get("kind") != "github" and (not re.fullmatch(r"[0-9a-f]{40}", built.get("commit") or "") or built.get("dirty") is not False):
        out.append("build does not name a clean commit")
    return out


def read(paths, kind=None):
    out = []
    for path in paths:
        with open(path, encoding="utf-8") as f:
            out += [json.loads(line) for line in f if line.strip()]
    return [r for r in out if kind is None or r.get("kind") == kind]


def emit(rec, out=None):
    """One line on standard output, and appended to `out` when given."""
    line = json.dumps(rec, separators=(",", ":"))
    print(line, flush=True)
    if out:
        with open(out, "a", encoding="utf-8") as f:
            f.write(line + "\n")


def say(text):
    print(text, file=sys.stderr, flush=True)


def pressure():
    line = next(l for l in open("/proc/pressure/cpu") if l.startswith("some"))
    return {k: float(v) for k, v in (part.split("=") for part in line.split()[1:4])}


def settle(below, limit_s=900):
    """Waits until the host's CPU pressure is under `below` percent and returns it; a busy host is no place to measure."""
    deadline = time.monotonic() + limit_s
    while (now := pressure()["avg10"]) >= below:
        if time.monotonic() > deadline:
            say(f"pending: the host stayed busy (CPU pressure {now} %)")
            raise SystemExit(75)
        time.sleep(3)
    return now


def rank(values, p):
    """The nearest-rank percentile: always a value that was measured."""
    ordered = sorted(values)
    return ordered[max(1, math.ceil(p * len(ordered))) - 1]


def spread(values, digits=1):
    return {"n": len(values), **{name: round(rank(values, p), digits) for name, p in
                                 (("p50", 0.5), ("p95", 0.95), ("p99", 0.99), ("max", 1.0))}}
