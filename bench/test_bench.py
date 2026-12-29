"""Checks of the harness itself: the rules a committed record meets, and that a gate says no when it should.

    python3 -m unittest discover -s bench -p 'test_*.py'
"""
import contextlib
import copy
import glob
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gates  # noqa: E402
import github  # noqa: E402
import record  # noqa: E402
import verdicts  # noqa: E402
from deploy import Link  # noqa: E402
from pilot import LANES, overhead, phases  # noqa: E402


def pilot(lane, wall, steps, n=20, at="2026-12-26T00:00:00Z"):
    ms = 1_800_000_000_000
    stamps = {"queued_ms": ms + 100, "preparing_ms": ms + 200, "running_ms": ms + 1000,
              "finalizing_ms": ms + 1000 + steps * 1000, "terminal_ms": ms + wall * 1000}
    one = {"posted_ms": ms, "wall_s": wall, "jobs": [{"name": "a", "at": stamps, "steps_s": {"x": steps - 1, "y": 1}},
                                                     {"name": "b", "at": {**stamps, "terminal_ms": ms + 2000}, "steps_s": {"x": 1}}]}
    return {"kind": "pilot", "at": at, "build": {"commit": "a" * 40}, "host": {"label": "kvm-host"}, "samples": [copy.deepcopy(one) for _ in range(n)],
            "params": {"lane": lane, "commit": LANES["lanes"][lane]["commit"], "condition": "warm", "fresh_tests": True}}


def theirs(lane, wall, **kw):
    return {**pilot(lane, wall, 1, **kw), "kind": "github"}


def quietly(call, *args):
    out = io.StringIO()
    with contextlib.redirect_stderr(out):
        return call(*args), out.getvalue()


class Records(unittest.TestCase):
    def test_every_committed_record_may_be_published(self):
        paths = glob.glob(os.path.join(HERE, "records", "*.jsonl"))
        self.assertTrue(paths)
        for path in paths:
            for n, rec in enumerate(record.read([path]), 1):
                self.assertEqual(record.problems(rec), [], f"{os.path.basename(path)}:{n}")

    def test_a_record_without_provenance_is_refused(self):
        good = {"schema": record.SCHEMA, "kind": "pilot", "at": "2026-12-26T00:00:00Z",
                "build": {"commit": "a" * 40, "dirty": False}, "host": {"label": "kvm-host"}}
        self.assertEqual(record.problems(good), [])
        for change in ({"build": None}, {"build": {"commit": "a" * 40, "dirty": True}}, {"host": {"label": "Build-01.example"}},
                       {"params": {"url": "https://10.1.2.3/x"}}, {"schema": "other"}):
            self.assertTrue(record.problems({**good, **change}), change)

    def test_a_snapshot_commit_stands_for_the_commit_it_was_made_on(self):
        with tempfile.TemporaryDirectory() as repo:
            def git(*args):
                return subprocess.run(["git", "-C", repo, "-c", "user.name=t", "-c", "user.email=t@t.invalid", *args],
                                      check=True, capture_output=True, text=True).stdout.strip()
            git("init", "-q")
            git("commit", "-q", "--allow-empty", "-m", "real")
            real = git("rev-parse", "HEAD")
            git("commit", "-q", "--allow-empty", "-m", "snapshot on abc")
            self.assertEqual(record.build(repo), {"commit": real, "dirty": False})
            with open(os.path.join(repo, "new"), "w") as f:
                f.write("uncommitted when it was shipped")
            git("add", "new")
            git("commit", "-q", "--amend", "-m", "snapshot on abc")
            self.assertEqual(record.build(repo), {"commit": real, "dirty": True})
            git("rm", "-qf", "new")
            os.makedirs(os.path.join(repo, "bench", "records"))
            with open(os.path.join(repo, "bench", "records", "rest.jsonl"), "w") as f:
                f.write("{}")
            git("add", "bench")
            git("commit", "-q", "--amend", "-m", "snapshot on abc")
            self.assertEqual(record.build(repo), {"commit": real, "dirty": False})

    def test_percentiles_are_measured_values(self):
        self.assertEqual([record.rank([4, 1, 3, 2], p) for p in (0.5, 0.95, 1)], [2, 4, 4])


class EngineOverhead(unittest.TestCase):
    def test_it_is_the_wall_time_less_the_longest_jobs_steps(self):
        sample = pilot("cli", 60, 57)["samples"][0]
        self.assertAlmostEqual(overhead(sample), 3)
        self.assertAlmostEqual(sum(phases(sample).values()), 60)

    def test_the_gate(self):
        lanes = list(LANES["lanes"])
        self.assertEqual(quietly(gates.g1, [pilot(l, 60, 57) for l in lanes])[0], 0)
        slow = [pilot(l, 60, 57 if l != "cli" else 55) for l in lanes]
        self.assertEqual(quietly(gates.g1, slow)[0], 1)
        self.assertEqual(quietly(gates.g1, [pilot(l, 60, 57, n=5) for l in lanes])[0], 2)
        self.assertEqual(quietly(gates.g1, [pilot("cli", 60, 57)])[0], 2)

    def test_microvms_are_told_beside_the_gate_and_never_judged(self):
        guests = [pilot(l, 60, 50, at="2026-12-27T00:00:00Z") for l in LANES["lanes"]]
        for r in guests:
            r["params"]["isolation"] = "microvm"
        code, told = quietly(gates.g1, [*(pilot(l, 60, 57) for l in LANES["lanes"]), *guests])
        self.assertEqual(code, 0)
        self.assertIn("cli in microVMs: overhead p50 10.00 s", told)
        self.assertEqual(quietly(gates.g1, guests)[0], 2)


class AgainstGitHub(unittest.TestCase):
    def test_the_gate(self):
        lanes = list(LANES["lanes"])
        ours = [pilot(l, 60, 57) for l in lanes]
        self.assertEqual(quietly(gates.g2, ours, [theirs(l, 100) for l in lanes])[0], 0)
        self.assertEqual(quietly(gates.g2, ours, [theirs(l, 100 if l != "cli" else 70) for l in lanes])[0], 1)
        old = [theirs(l, 100, at="2026-10-24T00:00:00Z") for l in lanes]
        code, said = quietly(gates.g2, ours, old)
        self.assertEqual(code, 2)
        self.assertIn("days apart", said)

    def test_a_series_with_cached_tests_never_enters_it(self):
        ours = [pilot(l, 60, 57) for l in LANES["lanes"]]
        cached = theirs("cli", 100)
        cached["params"]["fresh_tests"] = False
        code, said = quietly(gates.g2, ours, [theirs(l, 100) for l in LANES["lanes"] if l != "cli"] + [cached])
        self.assertEqual(code, 2)
        self.assertIn("cli: no GitHub record", said)

    def test_the_spread_of_both_sides_counts(self):
        steady, _ = gates.ratio_bound([70] * 20, [100] * 20)
        ratio, bound = gates.ratio_bound([70] * 20, [80] * 9 + [100] * 11)
        self.assertEqual((steady, ratio), (0.7, 0.7))
        self.assertGreater(bound, 0.75)

    def test_a_run_on_another_machine_is_no_sample(self):
        run = {"status": "completed", "conclusion": "success", "created_at": "2026-10-24T10:00:00Z"}
        job = {"name": "build", "conclusion": "success", "runner_name": "bench-cli-1", "started_at": "2026-10-24T10:00:02Z",
               "completed_at": "2026-10-24T10:01:40Z", "steps": []}
        self.assertEqual(github.reduce(run, [job], "bench-cli-")["wall_s"], 100)
        self.assertIsNone(github.reduce(run, [job, {**job, "runner_name": "GitHub Actions 3"}], "bench-cli-"))
        self.assertIsNone(github.reduce({**run, "conclusion": "failure"}, [job], "bench-cli-"))

    def test_the_lanes_name_what_exists(self):
        for name, lane in LANES["lanes"].items():
            with open(os.path.join(HERE, "..", lane["pipeline"])) as f:
                pipeline = f.read()
            images = [line for line in pipeline.splitlines() if line.strip().startswith("image:")]
            self.assertTrue(images and all("@sha256:" in i for i in images), name)
            self.assertIn(lane.get("test_cache_off", ""), pipeline)


class Verdicts(unittest.TestCase):
    FACTS = {"attempt": "att_1", "nonce": "g3-1-0", "digest": verdicts.digest_of("input 0\n")}

    def judge(self, one, faults=(), **seen):
        """The verdict on a job that left what it should, but for what `seen` changes."""
        want = one.wants[0]
        log = []
        for line in want.log:
            if not isinstance(line, verdicts.Line):
                for name, value in self.FACTS.items():
                    line = line.replace("{" + name + "}", value)
                log.append(line)
        right = {"state": want.state, "failure": want.failure, "attempt": "att_1", "attempts": 1, "log_state": "complete", "served": None,
                 "steps": [{"outcome": o, "exit_code": c} for o, c in want.steps], "detail": None, "outputs": want.outputs, "log": log,
                 "artifacts": {}, "begin_ms": 1000, "end_ms": 2000}
        return verdicts.judge(one, {"a": one}, {}, {**right, **seen}, self.FACTS, list(faults), "w1")[0]

    def test_a_right_verdict_needs_everything_that_proves_it(self):
        one = verdicts.job("pass", "a", ["sleep 1", "seq 1 3"], [[], ["1", "2", "3"]])
        begin, end = "begin a {} att_1 g3-1-0".format, "end a {}".format
        whole = [begin(0), end(0), begin(1), "1", "2", "3", end(1)]
        self.assertEqual(self.judge(one), "right")
        self.assertEqual(self.judge(one, log=whole), "right")
        for wrong in ([], whole[:-1], whole[:4] + whole[5:], whole + whole, [line.replace("att_1", "att_0") for line in whole]):
            self.assertEqual(self.judge(one, log=wrong), "wrong", wrong)
        for change in ({"state": "failed"}, {"state": "canceled"}, {"steps": [{"outcome": "passed"}]}, {"log_state": "gapped"}, {"served": {"key": "x"}}):
            self.assertEqual(self.judge(one, **change), "wrong", change)

    def test_a_failure_is_told_with_its_step_and_code(self):
        one = verdicts.job("exit code", "a", ["true", "exit 255", "true"], end=verdicts.failing(1, 255))
        self.assertEqual(one.wants[0].steps, [("passed", None), ("failed", 255), ("not_run", None)])
        self.assertEqual(self.judge(one), "right")
        self.assertEqual(self.judge(one, state="passed", failure=None), "wrong")
        self.assertEqual(self.judge(one, steps=[{"outcome": "passed"}, {"outcome": "failed", "exit_code": 127}, {"outcome": "not_run"}]), "wrong")

    def test_an_infrastructure_failure_needs_a_fault_that_can_lose_the_job(self):
        one = verdicts.job("pass", "a", ["true"])
        hit = {"kind": "worker killed", "loses": True, "worker": "w1", "from_ms": 1500, "to_ms": 1800}
        lost = {"state": "infra_failed", "failure": "worker_lost"}
        self.assertEqual(self.judge(one, [hit], **lost), "infra")
        for change in ({"worker": "w2"}, {"from_ms": 2500, "to_ms": 2600}, {"loses": False}):
            self.assertEqual(self.judge(one, [{**hit, **change}], **lost), "wrong", change)

    def test_an_artifact_is_compared_by_digest(self):
        one = verdicts.job("artifact", "a", ["true"], want={"artifacts": {"x": {"f": b"abc"}, "y": None}})
        good = {"f": (verdicts.blake3(b"abc"), 3)}
        self.assertEqual(self.judge(one, artifacts={"x": good}), "right")
        for wrong in ({}, {"x": {"f": (verdicts.blake3(b"abd"), 3)}}, {"x": good, "y": good}):
            self.assertEqual(self.judge(one, artifacts=wrong), "wrong", wrong)

    def test_the_digest_is_blake3(self):
        # From the official test vectors: the input repeats the bytes 0 to 250.
        self.assertEqual(verdicts.blake3(b""), "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262")
        self.assertEqual(verdicts.blake3(bytes(i % 251 for i in range(1025))), "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444")

    def test_a_job_runs_by_how_those_before_it_ended(self):
        jobs = {"a": verdicts.job("x", "a", ["true"]), "never": verdicts.job("x", "never", ["true"], when="never")}

        def runs(when, need, state):
            return verdicts.runs_behind(verdicts.job("x", "b", ["true"], needs=[need], when=when), jobs, {need: state})
        self.assertTrue(runs("success", "a", "passed") and runs("success", "never", "skipped") and runs("failure", "a", "infra_failed"))
        self.assertFalse(runs("success", "a", "skipped") or runs("success", "a", "failed") or runs("always", "a", "canceled") or runs("failure", "a", "passed"))

    def test_a_seed_makes_the_same_jobs_again(self):
        text = lambda seed: [verdicts.pipeline(pieces, "amd64", 3) for pieces in verdicts.deal(seed, 500)[0]]  # noqa: E731
        self.assertEqual(text(7), text(7))
        self.assertNotEqual(text(7), text(8))
        kinds = lambda mix: {one.kind for pieces in verdicts.deal(7, 500, mix)[0] for piece in pieces for one in piece.jobs.values()}  # noqa: E731
        self.assertEqual(kinds(verdicts.GUESTS), kinds(verdicts.MIX_OF) | {"docker"})
        self.assertGreaterEqual(kinds(verdicts.MIX_OF), {"services", "pass", "exit code", "allowed", "step flow", "signal", "out of memory", "timeout", "background", "vanishes", "cancel", "dependency", "matrix", "rerun", "service",
                                      "large log", "cache", "reuse", "concurrency", "artifact", "output", "lock", "finalizer"})


    def test_only_a_job_with_services_stays_in_a_container_among_microvms(self):
        jobs = [spec for pieces in verdicts.deal(7, 500, verdicts.GUESTS)[0]
                for spec in json.loads(verdicts.pipeline(pieces, "amd64", 3, "microvm"))["jobs"].values()]
        for spec in jobs:
            self.assertEqual(spec["runs_on"]["isolation"], "container" if "services" in spec else "microvm")
        self.assertTrue(any("docker" in spec for spec in jobs))

    def test_a_run_in_microvms_needs_no_kept_build_and_everything_else(self):
        self.assertIn("kept build", verdicts.needed("container", False))
        self.assertEqual(set(verdicts.needed("container", False)) - set(verdicts.needed("microvm", False)), {"kept build", *verdicts.TAKEN["container"]})
        self.assertIn("guest killed", verdicts.needed("microvm", False))
        self.assertEqual(verdicts.needed("microvm", True), ["cache hit", "cache miss", "rebuild"])


class Cuts(unittest.TestCase):
    def test_a_link_goes_silent_refuses_and_comes_back(self):
        echo = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(echo.close)

        def serve():
            with contextlib.suppress(OSError):
                while True:
                    conn, _ = echo.accept()
                    threading.Thread(target=lambda c=conn: [c.sendall(d) for d in iter(lambda: c.recv(100), b"")], daemon=True).start()
        threading.Thread(target=serve, daemon=True).start()
        link = Link(echo.getsockname()[1])
        self.addCleanup(link.close)
        client = socket.create_connection(("127.0.0.1", link.port), timeout=5)
        self.addCleanup(client.close)
        client.sendall(b"1")
        self.assertEqual(client.recv(9), b"1")
        link.cut(silent=True)
        client.sendall(b"2")
        client.settimeout(0.2)
        with self.assertRaises(TimeoutError):
            client.recv(9)
        link.heal()
        client.settimeout(5)
        self.assertEqual(client.recv(9), b"2")
        link.cut(silent=False)
        with contextlib.suppress(ConnectionError):
            self.assertEqual(client.recv(9), b"")
        with socket.create_connection(("127.0.0.1", link.port), timeout=5) as refused, contextlib.suppress(ConnectionError):
            self.assertEqual(refused.recv(9), b"")


if __name__ == "__main__":
    unittest.main()
