"""What G3 runs and how it judges: jobs whose every trace is known before they start, and the faults they run under.

A piece is a few jobs of one behaviour and what each of them must leave: its state and failure class, the outcome and
exit code of every step, the whole log, and the bytes and digests of its artifacts. A seed picks the pieces, their
numbers and the faults, so a run can be made again. Where two traces are right (a cache that was there, or was not), a job
has both and must match one of them completely.
"""
import hashlib
import json
import os
import random
import re
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import uuid
from collections import Counter
from dataclasses import dataclass, field

from deploy import key

IMAGE = "docker.io/library/busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662"
RESOURCES = {"cpu": "0.5", "memory": "128MiB", "disk": "1GiB"}
TERMINAL = ("passed", "skipped", "allowed_failure", "canceled", "timed_out", "failed", "infra_failed")  # the worst one is the run's
LEASE_S = 30
SIGNALS = {"HUP": 1, "ABRT": 6, "KILL": 9, "SEGV": 11, "TERM": 15}
INPUTS = [f"input {i}\n" for i in range(4)]  # few, so that caches meet the same one again, and an older one after a newer


# BLAKE3, which names every stored file. The controller's word for a digest is what is under test.

IV = (0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)
ORDER = [list(range(16))]
for _ in range(6):
    ORDER.append([ORDER[-1][i] for i in (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)])
MIX = ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15), (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14))


def compress(cv, block, counter, flags):
    m = struct.unpack("<16I", block.ljust(64, b"\0"))
    v = [*cv, *IV[:4], counter & 0xFFFFFFFF, counter >> 32, len(block), flags]
    for order in ORDER:
        for i, (a, b, c, d) in enumerate(MIX):
            for word, r, s in ((m[order[2 * i]], 16, 12), (m[order[2 * i + 1]], 8, 7)):
                v[a] = (v[a] + v[b] + word) & 0xFFFFFFFF
                x = v[d] ^ v[a]
                v[d] = (x >> r | x << 32 - r) & 0xFFFFFFFF
                v[c] = (v[c] + v[d]) & 0xFFFFFFFF
                x = v[b] ^ v[c]
                v[b] = (x >> s | x << 32 - s) & 0xFFFFFFFF
    return [v[i] ^ v[i + 8] for i in range(8)]


def blake3(data):
    START, END, PARENT, ROOT = 1, 2, 4, 8

    def node(data, counter, root):
        if len(data) <= 1024:
            cv, blocks = IV, [data[i:i + 64] for i in range(0, len(data), 64)] or [b""]
            for i, block in enumerate(blocks):
                last = i == len(blocks) - 1
                cv = compress(cv, block, counter, (START if i == 0 else 0) | ((END | root) if last else 0))
            return cv
        left = 1024
        while left * 2 < len(data):
            left *= 2
        pair = node(data[:left], counter, 0) + node(data[left:], counter + left // 1024, 0)
        return compress(IV, struct.pack("<16I", *pair), 0, PARENT | root)
    return struct.pack("<8I", *node(data, 0, ROOT)).hex()


# What a job must leave.

class Line(str):
    """A pattern for a line of the error output. That comes through a pipe of its own, so it can be anywhere among the others."""


class Maybe(Line):
    """One that may be missing."""


@dataclass
class Want:
    state: str = "passed"
    failure: str = None
    steps: list = None  # (outcome, exit code or signal) of each; None: not known beforehand
    log: list = None
    whole: bool = True  # else the log may stop anywhere before its last line
    artifacts: dict = field(default_factory=dict)  # name: {path: bytes}, or None for one that is not there
    outputs: dict = field(default_factory=dict)
    caches: dict = field(default_factory=dict)  # name: the outcomes that may be reported
    served: bool = False
    trait: str = ""  # counted, so that a run that never met it does not pass
    least: int = 0  # the attempts it takes to leave this


@dataclass
class Job:
    kind: str
    spec: dict
    wants: list
    needs: tuple = ()
    when: str = "success"  # or failure, always, never: when it runs
    lock: str = ""
    repeatable: bool = False  # it may run again by itself when its worker was lost in the middle
    worker: int = None  # the only one that may run it, so that each of them always holds work


@dataclass
class Piece:
    jobs: dict
    act: object = None  # a generator function of (deployment, run): what is done to the run while it goes on
    alone: bool = False
    pipeline: dict = field(default_factory=dict)
    after: str = ""  # pushed once this job of the run before it is running
    follows: str = ""  # queue, or replace: what the concurrency group makes of the run before it


def begins(name, i):
    return f"begin {name} {i} {{attempt}} {{nonce}}"


def steps_of(name, bodies):
    """Steps that say when they begin and end, under which attempt and at which commit."""
    out = []
    for i, body in enumerate(bodies):
        body, extra = body if isinstance(body, tuple) else (body, {})
        out.append({"id": f"s{i}", "run": f'echo "begin {name} {i} $SENTINEL_ATTEMPT $(cat nonce)"\n{body}\necho "end {name} {i}"', **extra})
    return out


def job(kind, name, bodies, printed=None, end=None, needs=(), when="success", want=None, **spec):
    """A job of the given step bodies. printed: what each prints; end: (step, outcome, code, state, failure) of the one that stops it."""
    printed = printed or [[] for _ in bodies]
    log, steps = [], []
    for i in range(len(bodies)):
        if end and i > end[0]:
            steps.append(("not_run", None))
            continue
        log += [begins(name, i), *printed[i]]
        if end and i == end[0]:
            steps.append((end[1], end[2]))
        else:
            log.append(f"end {name} {i}")
            steps.append(("passed", None))
    state, failure = (end[3], end[4]) if end else ("passed", None)
    condition = {"failure": "failure()", "always": "always()", "never": "event.name == 'tag'"}.get(when)
    body = {"image": IMAGE, "resources": RESOURCES, "steps": steps_of(name, bodies), **spec}
    if needs:
        body["needs"] = list(needs)
    if condition:
        body["if"] = condition
    return Job(kind, body, [Want(state, failure, steps, log, **(want or {}))], tuple(needs), when)


def failing(step, code):
    return (step, "failed", code, "failed", "command_failed")


def seconds(rng, most):
    return f"sleep {rng.randint(0, most)}"


# The pieces. Each takes a random source and a name no other piece of its run has.

def passes(rng, p):
    n = rng.randint(1, 4)
    return Piece({p: job("pass", p, [seconds(rng, 6) for _ in range(n)])})


def long_pass(rng, p):
    return Piece({p: job("pass", p, [f"sleep {rng.randint(15, 30)}"])})


def exit_code(rng, p):
    n = rng.randint(1, 4)
    at, code = rng.randrange(n), rng.choice([1, 2, 3, 124, 125, 126, 127, 128, 137, 143, 192, 193, 200, 254, 255, rng.randint(1, 255)])
    bodies = [seconds(rng, 3) for _ in range(n)]
    said = []
    if rng.random() < 0.3:  # what a container runtime says when it could not run a command
        said, bodies[at] = [Line("Error: it broke")], "echo 'Error: it broke' >&2"
    bodies[at] += f"\nexit {code}"
    return Piece({p: job("exit code", p, bodies, [said if i == at else [] for i in range(n)], failing(at, code))})


def signal_death(rng, p):
    name, number = rng.choice(list(SIGNALS.items()))
    noise = [Maybe(r"(Hangup|Aborted|Killed|Segmentation fault|Terminated)( \(core dumped\))?")]
    # The step itself, or a command in it: then its shell ends, with 128 and the number of the signal.
    # Or everything in the step's process group: the shell, and what it left running.
    died = (1, "signaled", number, "failed", "command_signaled")
    how, end = rng.choice([(f"kill -{name} $$", died), (f"sleep 600 & kill -{name} 0", died), (f"sh -c 'kill -{name} $$'", failing(1, 128 + number))])
    return Piece({p: job("signal", p, [seconds(rng, 3), how, "sleep 1"], [[], noise, []], end)})


def out_of_memory(rng, p):
    if rng.random() < 0.3:  # the step lives on without its child, and says so
        return Piece({p: job("out of memory", p, ["tail /dev/zero || echo survived", "sleep 1"], [[Maybe("Killed"), "survived"], []])})
    at = rng.randrange(2)
    bodies = ["sleep 1", "sleep 1", "sleep 1"]
    bodies[at] = "tail /dev/zero"
    return Piece({p: job("out of memory", p, bodies, [[Maybe("Killed")] if i == at else [] for i in range(3)],
                         (at, "out_of_memory", None, "failed", "out_of_memory"))})


def background(rng, p):
    """A step ends with its shell, though a process it started still holds its output open."""
    code = rng.choice([0, 0, 4])
    bodies = [(f"sleep 900 &\n{f'exit {code}' if code else 'echo started'}", {"timeout": "60s"}), "sleep 1"]
    return Piece({p: job("background", p, bodies, [[] if code else ["started"], []], end=failing(0, code) if code else None)})


def time_out(rng, p):
    end = (1, "timed_out", None, "timed_out", "execution_timeout")
    if rng.random() < 0.5:
        return Piece({p: job("timeout", p, ["sleep 1", "sleep 600", "sleep 1"], end=end, timeout=f"{rng.randint(16, 24)}s")})
    return Piece({p: job("timeout", p, ["sleep 1", ("sleep 600", {"timeout": f"{rng.randint(12, 18)}s"}), "sleep 1"], end=end)})


def dependencies(rng, p):
    n = {k: f"{p}-{k}" for k in ("root", "after", "skipped", "failure", "always", "never", "past", "deep")}
    bad = rng.random() < 0.7
    root = job("dependency", n["root"], [seconds(rng, 4), "exit 7" if bad else "true"], end=failing(1, 7) if bad else None)

    def one(k, needs, when="success"):
        return job("dependency", n[k], [seconds(rng, 2)], needs=[n[x] for x in needs], when=when)
    jobs = {n["root"]: root, n["after"]: one("after", ["root"]), n["deep"]: one("deep", ["after"]),
            n["failure"]: one("failure", ["root"], "failure"), n["always"]: one("always", ["root"], "always"),
            n["never"]: one("never", [], "never"), n["past"]: one("past", ["never"])}
    return Piece(jobs)


def allowed(rng, p):
    """A failure that may be: of a step, after which its job goes on, or of a job. Neither ever shows as passed."""
    code = rng.choice([1, 137, 255])
    step, whole = f"{p}-step", f"{p}-job"
    one = job("allowed", step, [seconds(rng, 3), (f"exit {code}", {"may_fail": True}), "true"])
    one.wants[0] = Want("allowed_failure", None, [("passed", None), ("allowed_failure", code), ("passed", None)],
                        [line for line in one.wants[0].log if line != f"end {step} 1"])
    other = job("allowed", whole, ["true", f"exit {code}", "true"], end=failing(1, code), may_fail=True)
    other.wants[0].state = "allowed_failure"
    needs = [step, whole]
    return Piece({step: one, whole: other, f"{p}-behind": job("allowed", f"{p}-behind", ["true"], needs=needs),
                  f"{p}-failure": job("allowed", f"{p}-failure", ["true"], needs=needs, when="failure")})


def step_flow(rng, p):
    """Steps that run because one before them failed. The job keeps the first failure, whatever they do."""
    code, last = rng.randint(1, 120), rng.choice([0, 9])
    bodies = ["true", f"exit {code}", "true", ("true", {"if": "failure()"}), ("true", {"if": "success()"}),
              (f"exit {last}" if last else "true", {"if": "always()"})]
    one = job("step flow", p, bodies)
    said = [begins(p, 0), f"end {p} 0", begins(p, 1), begins(p, 3), f"end {p} 3", begins(p, 5)] + ([] if last else [f"end {p} 5"])
    one.wants[0] = Want("failed", "command_failed", [("passed", None), ("failed", code), ("not_run", None), ("passed", None), ("skipped", None),
                                                     ("failed", last) if last else ("passed", None)], said)
    good = job("step flow", f"{p}-good", ["true", ("true", {"if": "failure()"}), ("true", {"if": "always()"})])
    good.wants[0].steps[1] = ("skipped", None)
    good.wants[0].log = [line for line in good.wants[0].log if f" {p}-good 1" not in line]
    return Piece({p: one, f"{p}-good": good})


def matrix(rng, p):
    letters, digits = ["a", "b"], ["1", "2", "3"][:rng.randint(2, 3)]
    bad = rng.choice([None, (rng.choice(letters), rng.choice(digits))])
    code = rng.randint(2, 100)
    test = "true" if bad is None else 'if [ "${{ matrix.letter }}${{ matrix.digit }}" = %s ]; then exit %d; fi' % ("".join(bad), code)
    name = p + "-${{ matrix.letter }}${{ matrix.digit }}"
    template = job("matrix", name, ["sleep 1", test]).spec | {"matrix": {"letter": letters, "digit": digits}}
    jobs = {}
    for a in letters:
        for b in digits:
            jobs[f"{p} ({a}, {b})"] = job("matrix", f"{p}-{a}{b}", ["sleep 1", "true"], end=failing(1, code) if (a, b) == bad else None)
    first = next(iter(jobs.values()))
    for one in jobs.values():
        one.spec = None  # one declaration makes them all
    first.spec = {p: template}
    jobs[f"{p}-all"] = job("matrix", f"{p}-all", ["true"])
    jobs[f"{p}-all"].spec["needs"], jobs[f"{p}-all"].needs = [p], tuple(k for k in jobs if k != f"{p}-all")
    return Piece(jobs)


def service(rng, p):
    word, dies = f"hello-{rng.randrange(10 ** 6)}", rng.random() < 0.3
    start = f"mkdir www; echo {word} > www/index.html; httpd -p 127.0.0.1:8080 -h www"
    ask = "wget -q -O - http://127.0.0.1:8080/index.html"
    if dies:
        return Piece({p: job("service", p, [start, "killall httpd; sleep 1", ask], [[], [], [Line("wget: .*refused")]], failing(2, 1))})
    return Piece({p: job("service", p, [start, seconds(rng, 5), ask], [[], [], [word]])})


def services(rng, p):
    """A server in a container of its own. What it said stands at the end of the job's log when the job fails or the server has ended."""
    word, end = f"hello-{rng.randrange(10 ** 6)}", rng.choice(["serves", "serves", "step fails", "never ready", "ends"])
    serve = f"mkdir /www; echo {word} > /www/index.html; exec httpd -f -p 8080 -h /www"
    ready, ask = "wget -q -O /dev/null http://127.0.0.1:8080/index.html", "wget -q -O - http://web:8080/index.html"
    bodies, printed, stops, tail = [ask, seconds(rng, 4), ask], [[word], [], [word]], None, []
    if end == "step fails":
        code = rng.randint(1, 100)
        bodies[1], stops, tail = f"exit {code}", failing(1, code), ["--- service web: running"]
    elif end == "never ready":
        serve, tail = "echo no luck today; exit 3", ["--- service web: ended with 3", "no luck today"]
    elif end == "ends":
        serve, ready = "echo up; nc -l -p 9000 > /dev/null; echo asked to end; exit 4", "true"
        bodies, printed = ["until echo now | nc web 9000 2> /dev/null; do sleep 0.2; done; sleep 2", "true"], [[], []]
        tail = ["--- service web: ended with 4", "up", "asked to end"]
    one = job("services", p, bodies, printed, stops, services={"web": {"image": IMAGE, "command": ["sh", "-c", serve], "ready": ready}})
    if end == "never ready":
        one.wants = [Want("failed", "command_failed", [("not_run", None)] * 3, [])]
    one.wants[0].log += tail
    one.wants[0].trait = f"service {end}"
    return Piece({p: one})


def docker(rng, p):
    """An engine of its own: an image from the job's files, a container that reads the workspace, one that says how it ends, and one
    that is left running."""
    word, code = f"hello-{rng.randrange(10 ** 6)}", rng.choice([0, 0, rng.randint(1, 100)])
    bodies = ["tar -c -C / bin lib lib64 | docker import - local > /dev/null",
              f'echo {word} > word; docker run --rm -v "$PWD:/w" local /bin/cat /w/word',
              f"docker run -d local /bin/sleep 900 > /dev/null; docker run --rm local /bin/sh -c 'exit {code}'", "docker ps -q | wc -l"]
    return Piece({p: job("docker", p, bodies, [[], [word], [], ["1"]], failing(2, code) if code else None, docker=True,
                         resources={"cpu": "1", "memory": "1GiB", "disk": "2GiB"})})


def large_log(rng, p):
    lines, code = rng.randint(20_000, 60_000), rng.choice([0, 0, rng.randint(1, 100)])
    return Piece({p: job("large log", p, [f"seq 1 {lines}" + (f"; exit {code}" if code else ""), "true"],
                         [[str(i + 1) for i in range(lines)], []], failing(0, code) if code else None)})


def artifacts(rng, p):
    first, last, code = rng.randint(1, 1000), rng.randint(1001, 30_000), rng.choice([0, 0, 3])
    a = "".join(f"{i}\n" for i in range(first, last + 1)).encode()
    make = f"mkdir -p dist/sub; seq {first} {last} > dist/a.txt; echo {p} > dist/sub/b.txt; : > dist/empty"
    files = {"dist/a.txt": a, "dist/sub/b.txt": f"{p}\n".encode(), "dist/empty": b""}
    declared = [{"name": f"{p}-{when}", "paths": ["dist/**"], "when": when} for when in ("success", "failure", "always")]
    got = {f"{p}-success": None if code else files, f"{p}-failure": files if code else None, f"{p}-always": files}
    maker = job("artifact", p, [make, f"exit {code}" if code else "true"], end=failing(1, code) if code else None, want={"artifacts": got},
                artifacts=declared)
    reader = job("artifact", f"{p}-reader", ["sha256sum < in/dist/a.txt"], [[hashlib.sha256(a).hexdigest() + "  -"]], needs=[p],
                 handoff=[{"from": p, "artifact": f"{p}-success", "into": "in"}])
    lost = job("artifact", f"{p}-lost", ["true"], artifacts=[{"name": f"{p}-lost", "paths": ["nowhere/*"], "required": True}])
    lost.wants[0].state, lost.wants[0].failure = "failed", "artifact_missing"
    lost.wants[0].artifacts = {f"{p}-lost": None}
    return Piece({p: maker, f"{p}-reader": reader, f"{p}-lost": lost})


def outputs(rng, p):
    value = f"v{rng.randrange(10 ** 9)}"
    maker = job("output", p, [(f'echo "word={value}" >> "$SENTINEL_OUTPUT"', {"outputs": ["word"]}), 'echo "$SENTINEL_OUTPUT_WORD"'],
                [[], [value]], outputs=["word"], want={"outputs": {"word": value}})
    name = p.upper().replace("-", "_")
    reader = job("output", f"{p}-reader", [f'echo "$SENTINEL_OUTPUT_{name}_WORD"'], [[value]], needs=[p])
    return Piece({p: maker, f"{p}-reader": reader})


def finalizer(rng, p):
    code, last = rng.choice([0, 5]), rng.choice(["true", "exit 9"])
    one = job("finalizer", p, [f"exit {code}" if code else "true"], end=failing(0, code) if code else None,
              finalize={"run": f"echo never in the log\n{last}", "timeout": "20s"})
    return Piece({p: one})


def locked(rng, p):
    """Two jobs that must not run at the same time, nor beside any other job that has the lock."""
    jobs = {}
    for k in ("a", "b"):
        jobs[f"{p}-{k}"] = one = job("lock", f"{p}-{k}", [f"sleep {rng.randint(1, 4)}"], locks=[{"name": "g3/one", "wait": "2h"}])
        one.lock = "g3/one"
    return Piece(jobs)


# Caches. The names and the steps are the same in every run, or nothing would ever be found. `input` is a file of the
# commit, and the result of each job is its hash: a stale result cannot look right.

def digest_of(run_input):
    return hashlib.sha256(run_input.encode()).hexdigest() + "  -"


def cached_exact(rng, p):
    """A class that is found under the whole key only. The second job leaves a wrong result there and fails or is killed for time:
    nobody may ever be given that."""
    declared = {"name": "exact", "class": "dependencies", "key": "exact-${{ hash_files('input') }}", "paths": ["/cache/exact"]}
    body = "if [ -e /cache/exact/out ]; then echo hit; else sleep 1; sha256sum < input > /cache/exact/out; echo miss; fi\ncat /cache/exact/out"
    good = job("cache", "exact", [body], [["{state}", "{digest}"]], cache=[declared])
    poison = job("cache", "exact-poison", ["echo poison > /cache/exact/out\n" + ("sleep 600" if rng.random() < 0.3 else "exit 1")],
                 end=failing(0, 1), cache=[declared])
    if "sleep 600" in poison.spec["steps"][0]["run"]:
        poison.spec["steps"][0]["timeout"] = "12s"  # a busy machine takes seconds to start a step, and that counts
        poison.wants[0].state, poison.wants[0].failure, poison.wants[0].steps = "timed_out", "execution_timeout", [("timed_out", None)]
    good.wants = [variant(good.wants[0], "{state}", word, trait) for word, trait in (("hit", "cache hit"), ("miss", "cache miss"))]
    return Piece({"exact": good, "exact-poison": poison})


def cached_make(rng, p):
    """Caches that are found with old content, and a tool that rebuilds what is older than its source, as make does. It
    writes late, so that a run beside it has checked out by then."""
    jobs = {}
    for name, kind, key in (("made", "compiler", "made-${{ hash_files('input') }}"), ("kept", "dependencies", "kept-1")):
        out = f"/cache/{name}/out"
        body = (f"if [ -e {out} ] && ! [ input -nt {out} ]; then echo fresh; else sleep 2; sha256sum < input > {out}; echo built; fi\n"
                f"cat {out}")
        one = job("cache", name, [body], [["{state}", "{digest}"]], cache=[{"name": name, "class": kind, "key": key, "paths": [f"/cache/{name}"]}])
        one.wants = [variant(one.wants[0], "{state}", word, trait) for word, trait in (("fresh", "kept build"), ("built", "rebuild"))]
        jobs[name] = one
    return Piece(jobs)


def reused(rng, p):
    """A job whose whole result may be served, one behind it that reads the result, and one that fails and must fail every time."""
    good = job("reuse", "reused", ["sleep 2; mkdir -p out; sha256sum < input > out/sum", "cat out/sum"], [[], ["{digest}"]],
               reuse={"inputs": ["input"], "paths": ["out"]}, artifacts=[{"name": "reused", "paths": ["out/sum"], "required": True}],
               want={"artifacts": {"reused": {"out/sum": "{digest}\n"}}, "trait": "run"})
    served = Want("passed", None, [], [], artifacts=good.wants[0].artifacts, served=True, trait="served result")
    good.wants.append(served)
    reader = job("reuse", "reused-reader", ["cat in/out/sum"], [["{digest}"]], needs=["reused"],
                 handoff=[{"from": "reused", "artifact": "reused", "into": "in"}])
    bad = job("reuse", "reused-fails", ["mkdir -p out; echo wrong > out/sum; exit 4"], end=failing(0, 4), reuse={"inputs": ["input"], "paths": ["out"]})
    return Piece({"reused": good, "reused-reader": reader, "reused-fails": bad})


def variant(want, mark, word, trait):
    return Want(want.state, want.failure, want.steps, [word if line == mark else line for line in want.log], want.whole, want.artifacts,
                want.outputs, want.caches, want.served, trait)


# What is done to a run from outside.

def until(run, done):
    while not done():
        if run.over():
            return False
        yield
    return True


def post(d, path, body=None):
    """The answer, or None where the server says the state does not allow it."""
    def call():
        try:
            return json.loads(d.call("POST", path, body if body is not None else {}))
        except urllib.error.HTTPError as e:
            if e.code == 409:
                return None
            raise
    return patiently(call)


def canceled(name, i=None, printed=()):
    """What a job that was canceled may leave: its log ends anywhere, but never says that the interrupted step ended."""
    return Want("canceled", "canceled", None, [begins(name, 0), *printed, f"end {name} 0"], whole=False, trait="canceled")


def vanishes(rng, p):
    how = rng.choice(["agent killed", "container removed"])
    name = "sentinel-$ATTEMPT"
    return taken(p, how, "podman --transient-store rm -f -t 0 " + name if how == "container removed" else
                 "kill -KILL $(podman --transient-store inspect --format '{{.State.Pid}}' %s)" % name)


def guest_vanishes(rng, p):
    # systemctl reports an error although the machine is dead, so what counts is that its scope ends.
    return taken(p, "guest killed", "systemctl --user is-active -q $GUEST || exit 1; systemctl --user kill --signal=KILL $GUEST; "
                 "for i in $(seq 100); do systemctl --user is-active -q $GUEST || exit 0; sleep 0.1; done; exit 1")


def taken(p, how, end):
    """Its sandbox ends under a step, from outside: no fault of the job, and never green."""
    one = job("vanishes", p, ["true", "sleep 120", ("true", {"if": "always()"})])
    gone = Want("infra_failed", "runtime", [("passed", None), ("runtime", None), ("not_run", None)],
                [begins(p, 0), f"end {p} 0", begins(p, 1)], trait=how)

    def act(d, run):
        def begun():
            attempt = run.job(p).get("attempt")
            return attempt and f"begin {p} 1" in log_of(d, attempt)
        if not (yield from until(run, begun)):
            return
        attempt, worker = run.job(p)["attempt"], run.job(p)["worker"]["name"]
        guest = next(w for w in d.workers if w.name == worker).guests.replace("*", attempt)
        ended = subprocess.run(["sh", "-c", end], capture_output=True, text=True, timeout=120, env={**os.environ, "ATTEMPT": attempt, "GUEST": guest})
        if ended.returncode == 0:
            one.wants.append(gone)  # beside the first: a lost worker may have had it run again
        else:  # a fault may have taken the container first; without one the missing trait fails the whole run
            say(f"  {p} kept its sandbox: {ended.stderr.strip()[-200:]}")
    return Piece({p: one}, act)


def cancel_before(rng, p):
    """Canceled while it waits for another job, so it never starts, and what is behind it does not either."""
    gate, late, behind = f"{p}-gate", f"{p}-late", f"{p}-behind"
    jobs = {gate: job("cancel", gate, ["sleep 8"]), late: job("cancel", late, ["true"], needs=[gate]),
            behind: job("cancel", behind, ["true"], needs=[late])}
    never = Want("canceled", "canceled", None, [], trait="canceled before")

    def act(d, run):
        yield
        answer = post(d, f"/jobs/{run.job(late)['id']}/cancel")
        run.said[late] = answer
        jobs[late].wants = [never]
        run.read(d)
        # Canceled it stays, however the job before it ends. A controller that died with its answer unsent says "terminal" to the
        # second request, for what the first one did.
        if answer and answer.get("outcome") != "terminal" or run.job(late)["state"] == "canceled":
            jobs[late].when = "any"
    return Piece(jobs, act)


def cancel_during(rng, p):
    one = job("cancel", p, [f"sleep {rng.randint(60, 90)}", "true"])
    behind = job("cancel", f"{p}-behind", ["true"], needs=[p])
    wait = rng.random() * 4

    def act(d, run):
        if not (yield from until(run, lambda: run.job(p)["state"] == "running")):
            return
        due = time.monotonic() + wait
        yield from until(run, lambda: time.monotonic() > due)
        run.said[p] = post(d, f"/jobs/{run.job(p)['id']}/cancel")
        one.wants = [canceled(p)]
    return Piece({p: one, f"{p}-behind": behind}, act)


def cancel_late(rng, p):
    """Canceled after its last step's last line, mostly while its finalizer runs: passed and canceled are both right, and so
    is canceled in the instant before the step had ended. Half of either is not."""
    one = job("cancel", p, ["sleep 1", "true"], finalize={"run": "sleep 6", "timeout": "30s"})
    full = one.wants[0]

    def act(d, run):
        def ended():
            attempt = run.job(p).get("attempt")
            return attempt and f"end {p} 1" in log_of(d, attempt)
        if not (yield from until(run, ended)):
            return
        due = time.monotonic() + 2  # the line is there before the step has ended
        yield from until(run, lambda: time.monotonic() > due)
        run.said[p] = post(d, f"/jobs/{run.job(p)['id']}/cancel")
        one.wants = [full, *(Want("canceled", "canceled", steps, full.log, trait="canceled late")
                             for steps in (full.steps, [*full.steps[:-1], ("signaled", 0)]))]
    return Piece({p: one}, act)


def cancel_after(rng, p):
    """A cancel that comes when the job has ended changes nothing."""
    code = rng.choice([0, 6])
    one = job("cancel", p, [f"exit {code}" if code else "true"], end=failing(0, code) if code else None)

    def act(d, run):
        yield from until(run, lambda: run.job(p)["state"] in TERMINAL)
        run.said[p] = post(d, f"/jobs/{run.job(p)['id']}/cancel")
    return Piece({p: one}, act)


def cancel_run(rng, p):
    """The whole run: what runs is stopped, what waits never starts, what had ended stays."""
    done, going, waiting, always = (f"{p}-{k}" for k in ("done", "going", "waiting", "always"))
    jobs = {done: job("cancel", done, ["true"]), going: job("cancel", going, ["sleep 90"]),
            waiting: job("cancel", waiting, ["true"], needs=[going]), always: job("cancel", always, ["true"], needs=[going], when="always")}

    def act(d, run):
        ready = lambda: run.job(done)["state"] in TERMINAL and run.job(going)["state"] == "running"  # noqa: E731
        if not (yield from until(run, ready)):
            return
        post(d, f"/runs/{run.id}/cancel")
        jobs[going].wants = [canceled(going)]
        for name in (waiting, always):
            jobs[name].wants, jobs[name].when = [Want("canceled", "canceled", None, [], trait="canceled before")], "any"
    return Piece(jobs, act, alone=True)


def rerun(rng, p):
    """Fails the first time and passes when it finds what its first attempt left, so that a job behind it is skipped, then decided
    again. The cache it finds that in may be lost, and then the job says so and fails again."""
    flaky, behind, bad = f"{p}-flaky", f"{p}-behind", f"{p}-bad"
    declared = {"name": p, "class": "downloads", "key": f"{p}-{rng.randrange(10 ** 9)}-x", "paths": ["/cache/flaky"]}
    body = "if [ -e /cache/flaky/seen ]; then echo again; else touch /cache/flaky/seen; echo first; exit 8; fi"
    one = job("rerun", flaky, [body], [["first"]], failing(0, 8), cache=[declared])
    # Possible before the rerun too: its worker was lost after the first attempt had failed and before it could say so.
    one.wants.append(job("rerun", flaky, [body], [["again"]], want={"trait": "passed on a rerun", "least": 2}).wants[0])
    jobs = {flaky: one, behind: job("rerun", behind, ["true"], needs=[flaky]), bad: job("rerun", bad, ["exit 2"], end=failing(0, 2))}
    whole = rng.random() < 0.5

    def act(d, run):
        yield from until(run, lambda: run.finished)
        run.judge(d, "before a rerun")
        ids = [run.job(flaky)["id"], run.job(bad)["id"]]
        if whole and run.job(flaky)["state"] != "passed":
            post(d, f"/runs/{run.id}/rerun", {"jobs": "failed"})
        else:
            for one_id in ids:
                post(d, f"/jobs/{one_id}/rerun")
        old = {j["id"]: j.get("attempt") for j in run.jobs}
        run.asked |= set(ids)
        run.finished = False
        yield
        yield from until(run, lambda: run.finished and all(run.by_id(i).get("attempt") != old[i] for i in ids))
    return Piece(jobs, act, alone=True)


def group(rng, p):
    """Two runs of one concurrency group, pushed one after the other: the second waits for the first, or ends it."""
    replace = rng.random() < 0.5
    concurrency = {"concurrency": {"group": p, "cancel_in_progress": replace}}
    first = {p: job("concurrency", p, ["sleep 60" if replace else "sleep 12"]), f"{p}-behind": job("concurrency", f"{p}-behind", ["true"], needs=[p])}
    second = {p: job("concurrency", p, ["sleep 2"])}
    if replace:
        first[p].wants.append(canceled(p))
        first[f"{p}-behind"].wants.append(Want("canceled", "canceled", None, []))
        first[f"{p}-behind"].when = "any"
    return [Piece(first, alone=True, pipeline=concurrency),
            Piece(second, alone=True, pipeline=concurrency, after=p, follows="replace" if replace else "queue")]


MIX_OF = [  # (piece, how often in a hundred)
    (passes, 7), (long_pass, 5), (exit_code, 14), (signal_death, 6), (out_of_memory, 5), (time_out, 5), (background, 3), (vanishes, 4), (dependencies, 4), (allowed, 4), (step_flow, 4), (matrix, 4), (service, 5), (services, 6),
    (large_log, 4), (artifacts, 4), (outputs, 3), (finalizer, 3), (locked, 3), (cached_exact, 5), (cached_make, 6), (reused, 6),
    (cancel_before, 3), (cancel_during, 4), (cancel_late, 3), (cancel_after, 2), (cancel_run, 2), (rerun, 3), (group, 4)]
GUESTS = [(guest_vanishes, share) if make is vanishes else (make, share) for make, share in MIX_OF] + [(docker, 5)]
CACHES = [(cached_exact, 3), (cached_make, 3)]  # runs beside each other that change the input of the same caches
ONCE_A_RUN = {cached_exact, cached_make, reused}  # their names are fixed


def deal(seed, jobs, mix=MIX_OF):
    """The pieces of each run, at least `jobs` jobs in all."""
    rng = random.Random(seed)
    runs, open_, count = [], [], 0
    while count < jobs:
        # Every piece in every round, so a short run has all of them too.
        round_ = [make for make, share in mix for _ in range(max(1, share // 3))]
        rng.shuffle(round_)
        for make in round_:
            made = make(rng, f"p{len(runs)}-{len(open_)}")
            for piece in made if isinstance(made, list) else [made]:
                count += len(piece.jobs)
                if piece.alone:
                    # A pair must stay next to each other.
                    if piece.after or not open_:
                        runs.append([piece])
                    else:
                        runs += [[x for x, _ in open_], [piece]]
                        open_ = []
                else:
                    if any(m is make for _, m in open_) and make in ONCE_A_RUN or len(open_) == 5:
                        runs.append([x for x, _ in open_])
                        open_ = []
                    open_.append((piece, make))
            if count >= jobs:
                break
    if open_:
        runs.append([x for x, _ in open_])
    for one in (one for pieces in runs for piece in pieces for one in piece.jobs.values()):
        one.repeatable = rng.random() < 0.5
        if one.spec is None:  # declared by the first job of its matrix
            one.repeatable = declared.repeatable
        else:
            declared = one
        if mix is CACHES or one.kind not in ("cache", "reuse", "matrix", "rerun"):  # those look for what an earlier job left, wherever it ran
            one.worker = rng.choice([None, 0, 1, 2])
    return runs, [rng.choice(INPUTS) for _ in runs]


def pipeline(pieces, arch, workers, isolation="container"):
    jobs = {}
    for piece in pieces:
        for name, one in piece.jobs.items():
            if one.spec is None:
                continue
            for key, spec in (one.spec.items() if len(one.spec) == 1 else [(name, one.spec)]):
                where = {} if one.worker is None else {"labels": [f"bench-{one.worker % workers}"]}
                inside = "container" if "services" in spec else isolation  # services run beside a container only
                jobs[key] = {**spec, "repeatable": one.repeatable, "runs_on": {"isolation": inside, "arch": arch, **where}}
    return json.dumps({"schema": 1, "on": ["push"], "jobs": jobs, **pieces[0].pipeline}, indent=1)


# Judging.

def fits(lines, want, facts):
    """None if the log is the wanted one, else where they part."""
    at, lines = 0, list(lines)
    for pattern in (p for p in want.log if isinstance(p, Line)):
        found = next((i for i, line in enumerate(lines) if re.fullmatch(pattern, line)), None)
        if found is not None:
            del lines[found]
        elif not isinstance(pattern, Maybe):
            return f"no line is {pattern!r}"
    for text in (p for p in want.log if not isinstance(p, Line)):
        if "{" in text:
            for name, value in facts.items():
                text = text.replace("{" + name + "}", value)
        line = lines[at] if at < len(lines) else None
        if line != text:
            if line is None and not want.whole:
                return None
            return f"line {at + 1} is {line!r:.120}, not {text!r:.120}"
        at += 1
    if not want.whole:
        return "it goes on to the end of a step that was interrupted"
    return None if at == len(lines) else f"{len(lines) - at} more lines than expected, the first {lines[at]!r:.120}"


def step_pairs(steps):
    return [("allowed_failure" if s.get("allowed") else s["outcome"], s.get("exit_code", s.get("signal"))) for s in steps]


def differs(want, seen, facts):
    """Why this trace is not the wanted one, or None."""
    if seen["state"] != want.state:
        return f"it ended {seen['state']}, not {want.state}"
    if seen["failure"] != want.failure:
        return f"its failure class is {seen['failure']}, not {want.failure}"
    if bool(seen["served"]) != want.served:
        return "its result was served" if seen["served"] else "its result was not served"
    if seen["attempts"] < want.least:
        return f"it left the traces of attempt {want.least} in its first"
    if want.steps is not None and step_pairs(seen["steps"]) != want.steps:
        return f"its steps are {step_pairs(seen['steps'])}, not {want.steps}"
    if want.log is not None and (why := fits(seen["log"], want, facts)):
        return f"its log: {why}"
    if seen["attempt"] and seen["log_state"] != "complete":
        return f"its log is {seen['log_state']}"
    for name, value in want.outputs.items():
        if seen["outputs"].get(name) != value:
            return f"its output {name} is {seen['outputs'].get(name)!r}, not {value!r}"
    for name, files in want.artifacts.items():
        got = seen["artifacts"].get(name)
        if files is None:
            if got:
                return f"it published {name}"
            continue
        files = {path: body if isinstance(body, bytes) else body.replace("{digest}", facts["digest"]).encode() for path, body in files.items()}
        need = {path: (blake3_of(body), len(body)) for path, body in files.items()}
        if got != need:
            return f"its artifact {name} is {got}, not {need}"
    return None


DIGESTS = {}


def blake3_of(body):
    if body not in DIGESTS:
        DIGESTS[body] = blake3(body)
    return DIGESTS[body]


def runs_behind(one, jobs, states):
    """Whether a job starts, from how the jobs before it really ended."""
    if one.when == "never":
        return False
    if one.when == "any" or not one.needs:
        return True
    ends = [states[n] for n in one.needs]
    if one.when == "failure":
        return any(e in ("failed", "timed_out", "infra_failed") for e in ends)
    if one.when == "always":
        return "canceled" not in ends
    return all(e in ("passed", "allowed_failure") or e == "skipped" and jobs[n].when == "never" for n, e in zip(one.needs, ends))


def judge(one, jobs, states, seen, facts, faults, worker):
    """(right, infra or wrong, why, trait) of one job that ended."""
    if not runs_behind(one, jobs, states):
        ok = seen["state"] == "skipped" and not seen["attempt"]
        return ("right", "", "") if ok else ("wrong", f"it ended {seen['state']}, not skipped", "")
    allowed = one.spec and one.spec.get("may_fail") and seen["state"] == "allowed_failure" and seen["failure"] in LOST
    if (seen["state"] == "infra_failed" or allowed) and not any(differs(w, seen, facts) is None for w in one.wants):
        if fault := lost_to(faults, worker, seen["begin_ms"], seen["end_ms"]):
            return "infra", fault, ""
        return "wrong", f"it ended {seen['state']} ({seen['failure']}: {seen['detail']}) with no fault on its worker to explain it", ""
    whys = []
    for want in one.wants:
        why = differs(want, seen, facts)
        if why is None:
            return "right", "", want.trait
        whys.append(why)
    return "wrong", "; or ".join(dict.fromkeys(whys)), ""


class Run:
    def __init__(self, pieces, n, seed, run_input):
        self.pieces, self.n, self.input = pieces, n, run_input
        self.nonce = f"g3-{seed}-{n}"
        self.want = {name: one for piece in pieces for name, one in piece.jobs.items()}
        self.id, self.jobs, self.body, self.finished, self.done = None, [], {}, False, False
        self.said, self.verdicts, self.acts, self.asked = {}, [], [], set()

    def begin(self, d, run_id):
        self.id = run_id
        self.read(d)
        self.acts = [piece.act(d, self) for piece in self.pieces if piece.act]

    def job(self, name):
        return next(j for j in self.jobs if j["name"] == name)

    def by_id(self, job_id):
        return next(j for j in self.jobs if j["id"] == job_id)

    def over(self):
        return self.finished

    def read(self, d):
        body = patiently(lambda: d.get(f"/runs/{self.id}"))
        self.body = body.get("run", body)
        self.jobs = self.body["jobs"]
        self.finished = all(j["state"] in TERMINAL for j in self.jobs)

    def tick(self, d):
        if self.done:
            return
        self.read(d)
        for act in list(self.acts):
            try:
                next(act)
            except StopIteration:
                self.acts.remove(act)
        if self.finished and not self.acts:
            self.read(d)  # an act may have set it going again
            self.done = self.finished

    def see(self, d, j, published):
        """Everything Sentinel recorded about one job."""
        attempt, at = j.get("attempt"), j.get("timestamps") or {}
        steps = patiently(lambda: d.get(f"/attempts/{attempt}/steps")) if attempt else {}
        text = log_of(d, attempt) if attempt else ""
        return {"state": j["state"], "failure": j.get("failure_class"), "attempt": attempt, "log_state": j.get("log_state"),
                "attempts": d.query("SELECT count(*) FROM attempts WHERE job_id = ? AND acked_ms IS NOT NULL", key(j["id"]))[0][0],
                "steps": steps.get("steps") or [], "served": steps.get("reuse"), "detail": steps.get("detail"),
                "outputs": j.get("outputs") or {}, "log": text.split("\n")[:-1] if text.endswith("\n") else text.split("\n") if text else [],
                "artifacts": {a["name"]: a["files"] for a in published if a["job"] == j["id"] and a["attempt"] == attempt and a["files"]},
                "begin_ms": at.get("leased_ms") or at.get("queued_ms") or 0, "end_ms": at.get("terminal_ms") or 0}

    def published(self, d):
        out = []
        if not any(w.artifacts for one in self.want.values() for w in one.wants):
            return out
        for a in patiently(lambda: d.get(f"/runs/{self.id}/artifacts"))["artifacts"]:
            files = None
            if a["state"] == "captured":
                whole = patiently(lambda: d.get(f"/runs/{self.id}/artifacts/{a['id']}"))  # noqa: B023
                files = {f["path"]: (f["digest"].removeprefix("blake3:"), f["len"]) for f in whole["manifest"]["entries"]}
            out.append({"name": a["name"], "job": a["job"], "attempt": a["attempt"], "files": files})
        return out

    def judge(self, d, when=""):
        """Adds a verdict for every job as it stands now."""
        states = {j["name"]: j["state"] for j in self.jobs}
        if set(states) != set(self.want):
            self.verdicts.append(("run", "*", "wrong", f"its jobs are {sorted(states)}, not {sorted(self.want)}", "", when))
            return
        published = self.published(d)
        for j in self.jobs:
            one = self.want[j["name"]]
            seen = self.see(d, j, published)
            facts = {"attempt": j.get("attempt") or "", "nonce": self.nonce, "digest": digest_of(self.input)}
            kind, why, trait = judge(one, self.want, states, seen, facts, d.faults, (j.get("worker") or {}).get("name"))
            if kind == "right" and self.said.get(j["name"]) and self.said[j["name"]].get("outcome") == "terminal" and j.get("attempt"):
                kind, why = "wrong", "it started after a cancel that said it had ended"
            self.verdicts.append((one.kind, j["name"], kind, why, trait, when))
        worst = max(states.values(), key=TERMINAL.index)
        if self.body["state"] != worst:
            self.verdicts.append(("run", "*", "wrong", f"the run is {self.body['state']}, its worst job {worst}", "", when))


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


def log_of(d, attempt):
    """The whole log, or nothing where the attempt never sent one."""
    def read():
        try:
            return d.log_text(attempt)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return ""
            raise
    return patiently(read)


# The faults.

class Faults(threading.Thread):
    """One fault at a time, in an order the seed repeats, until told to stop."""

    # kind: whether jobs of the worker may be lost to it
    KINDS = {"worker killed": True, "worker and its Podman processes killed": True, "worker and its containers killed": True,
             "link silent past the lease": True, "link refused past the lease": True, "link silent": False, "link refused": False,
             "controller killed": False, "controller restarted": False}

    def __init__(self, d, every_s, seed):
        super().__init__(daemon=True)
        self.d, self.every, self.pick, self.ending = d, every_s, random.Random(seed), threading.Event()
        self.error = None

    def run(self):
        kinds = []
        try:
            while not self.ending.wait(self.every):
                kinds = kinds or self.pick.sample(list(self.KINDS), len(self.KINDS))
                self.one(kinds.pop())
        except BaseException as e:  # the harness must hear of it, or a run without faults would pass
            self.error = f"{type(e).__name__}: {e}"
            say(f"  the fault injector stopped: {self.error}")

    def one(self, kind):
        d, worker = self.d, self.pick.choice(self.d.workers)
        fault = {"kind": kind, "loses": self.KINDS[kind], "from_ms": time.time_ns() // 1_000_000, "to_ms": 1 << 62,
                 "worker": None if kind.startswith("controller") else worker.name}
        # Known from its first moment: a job may end while it still lasts.
        d.faults.append(fault)
        say(f"  fault: {kind} {fault['worker'] or ''}")
        if kind.startswith("worker"):
            seen = worker.events("link_connected")
            worker.signal("KILL") if kind == "worker killed" else worker.kill_group(containers="containers" in kind)
            time.sleep(self.pick.choice([1, 3, LEASE_S + 10]))
            worker.start(d.git_port)
            d.until(lambda: worker.events("link_connected") > seen, 120, f"{worker.name} did not reconnect after a kill")
        elif kind.startswith("controller"):
            d.server.kill() if "killed" in kind else d.server.terminate()
            d.server.wait(60)
            time.sleep(3)
            d.start_server()
        else:
            worker.link.cut(silent="silent" in kind)
            time.sleep(LEASE_S + 15 if fault["loses"] else 8)
            worker.link.heal()
        fault["to_ms"] = time.time_ns() // 1_000_000


def say(text):
    print(text, file=sys.stderr, flush=True)


# The run as a whole.

def drive(d, runs, at_once, patience, arch, faults, isolation="container"):
    """Pushes every run and does to it what its pieces ask for. Returns what went wrong outside any job."""
    problems, waiting, live = [], list(runs), []
    deadline = None
    while waiting or live:
        if faults.error:
            problems.append(f"the faults ended with {faults.error}")
            break
        while waiting and len(live) < at_once:
            run, before = waiting[0], runs[waiting[0].n - 1] if waiting[0].n else None
            after = run.pieces[0].after
            if after and not (before.finished or before.job(after)["state"] == "running"):
                break
            waiting.pop(0)
            files = {".sentinel.yml": pipeline(run.pieces, arch, len(d.workers), isolation), "nonce": run.nonce + "\n", "input": run.input}
            old, new = d.push("main", files=files)
            # The same delivery id every time, as a forge resends one that got no answer: it must make one run.
            delivery = patiently(lambda: d.deliver("main", old, new, delivery=f"{run.nonce}-{new}"))  # noqa: B023
            # Asked of the API, not the log: a controller that died between the two may never log the run it made.
            find = lambda: patiently(lambda: d.get(f"/tenants/bench/repos/bench/runs?sha={new}"))["runs"]  # noqa: E731, B023
            run.begin(d, d.until(find, 180, f"the push {delivery} was accepted and made no run")[0]["id"])
            live.append(run)
        for run in live:
            run.tick(d)
            if run.done:
                run.judge(d)
        live = [r for r in live if not r.done]
        if not waiting:
            deadline = deadline or time.monotonic() + patience
            if time.monotonic() > deadline:
                for r in live:
                    problems.append(f"run {r.n} never finished: " + ", ".join(f"{j['name']} {j['state']}" for j in r.jobs if j["state"] not in TERMINAL))
                break
        time.sleep(0.3)
    return problems


def across(d, runs):
    """What only shows between runs: groups, locks, doubled runs and doubled attempts."""
    problems = []
    for run in runs:
        if run.pieces[0].follows and run.done and runs[run.n - 1].done:
            before = max(j["timestamps"]["terminal_ms"] for j in runs[run.n - 1].jobs)
            began = min((j["timestamps"].get("leased_ms") or 1 << 62 for j in run.jobs))
            if began < before:
                problems.append(f"run {run.n} started {before - began} ms before the older run of its group had ended")
    held = sorted((j["timestamps"]["leased_ms"], j["timestamps"]["terminal_ms"], r.n, j["name"]) for r in runs if r.done for j in r.jobs
                  if r.want.get(j["name"]) and r.want[j["name"]].lock and j["timestamps"].get("leased_ms"))
    for (_, end, n, name), (begin, _, m, other) in zip(held, held[1:]):
        if begin < end:
            problems.append(f"{other} of run {m} had the lock {end - begin} ms before {name} of run {n} gave it back")
    problems += again(d, runs)
    listed, after = 0, ""
    while after is not None:
        page = patiently(lambda: d.get(f"/tenants/bench/repos/bench/runs?limit=200{after and '&after=' + after}"))  # noqa: B023
        listed, after = listed + len(page["runs"]), page.get("next")
    if listed != sum(1 for r in runs if r.id):
        problems.append(f"{listed} runs came of {sum(1 for r in runs if r.id)} pushes")
    return problems


def again(d, runs):
    """Every attempt that was not the last of its job: a rerun somebody asked for, or one lost to a fault on its worker. Only a job
    that may be repeated runs again once its steps could have started."""
    problems = []
    rows = d.query("SELECT a.job_id, a.id, w.name, a.acked_ms, a.released_ms, a.failure_class FROM attempts a JOIN workers w ON w.id = a.worker_id "
                   "JOIN jobs j ON j.id = a.job_id WHERE a.fence < j.fence AND a.acked_ms IS NOT NULL")
    jobs = {key(j["id"]): (r, j) for r in runs for j in r.jobs}
    for job_id, attempt, worker, begin, end, failure in rows:
        run, j = jobs[job_id]
        where = f"{j['name']} of run {run.n}"
        if CLASSES[failure] in LOST:
            if not lost_to(d.faults, worker, begin, end):
                problems.append(f"{where} lost an attempt on {worker} ({CLASSES[failure]}) with no fault there to explain it")
            text = log_of(d, f"att_{uuid.UUID(bytes=attempt)}")
            if not run.want[j["name"]].repeatable and "begin " in text:
                problems.append(f"{where} may not be repeated and ran again after its steps had begun")
        elif j["id"] not in run.asked:
            problems.append(f"{where} ran again after an attempt that ended {CLASSES[failure]}")
    return problems


CLASSES = dict(enumerate(("command_failed", "command_signaled", "out_of_memory", "execution_timeout", "queue_timeout", "canceled", "preparation",
                          "lease_expired", "worker_lost", "reconciled", "publication", "runtime", "resource_lock", "artifact_missing"))) | {None: "passed"}


LOST = ("preparation", "lease_expired", "worker_lost", "reconciled")


def lost_to(faults, worker, begin, end):
    """The fault that explains why a worker lost an attempt. A restart of the controller and a cut shorter than the lease lose nothing."""
    return next((f["kind"] for f in faults if f["loses"] and f["worker"] == worker and f["from_ms"] <= end and f["to_ms"] >= begin), None)


def table(runs):
    """One row per kind of job."""
    rows = {}
    for run in runs:
        for kind, _, verdict, _, _, _ in run.verdicts:
            rows.setdefault(kind, Counter())[verdict] += 1
    total = sum(rows.values(), Counter())
    say(f"{'kind':<16}{'verdicts':>10}{'right':>8}{'infra':>8}{'wrong':>8}")
    for kind, c in [*sorted(rows.items()), ("all", total)]:
        say(f"{kind:<16}{sum(c.values()):>10}{c['right']:>8}{c['infra']:>8}{c['wrong']:>8}")
    return rows, total


# Without these a run proves less than it says.
CACHE_TRAITS = ("cache hit", "cache miss", "kept build", "rebuild")
TRAITS = (*CACHE_TRAITS, "served result", "canceled", "canceled before", "passed on a rerun", "service serves", "service step fails",
          "service never ready", "service ends")
TAKEN = {"container": ("agent killed", "container removed"), "microvm": ("guest killed",)}


def needed(isolation, caches):
    """What the jobs of a run must have met. In a microVM the sources always count as new (docs/cache.md), so no build is kept there."""
    traits = CACHE_TRAITS if caches else TRAITS + TAKEN[isolation]
    return [t for t in traits if isolation != "microvm" or t != "kept build"]
