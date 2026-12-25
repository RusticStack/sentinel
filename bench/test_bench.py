"""Checks of the harness itself: the rules a committed record meets, and that a gate says no when it should.

    python3 -m unittest discover -s bench -p 'test_*.py'
"""
import contextlib
import copy
import glob
import io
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
    AT = {"leased_ms": 1000, "terminal_ms": 2000}

    def judge(self, name, state, log="", faults=()):
        return gates.judge({"name": name, "state": state, "timestamps": self.AT}, "w1", log, list(faults))[0]

    def test_a_right_verdict_needs_the_log_that_proves_it(self):
        steps = "".join(f"begin pass-steps {i}\nend pass-steps {i}\n" for i in range(3))
        self.assertEqual(self.judge("pass-steps", "passed", steps), "right")
        self.assertEqual(self.judge("pass-steps", "passed", steps[:-1].rsplit("\n", 1)[0]), "wrong")
        self.assertEqual(self.judge("pass-steps", "passed", steps + steps), "wrong")
        self.assertEqual(self.judge("fail-second", "failed", "begin fail-second 0\nend fail-second 0\nbegin fail-second 1\n"), "right")
        self.assertEqual(self.judge("fail-short", "passed", "begin fail-short 0\n"), "wrong")
        self.assertEqual(self.judge("time-out", "failed", "begin time-out 0\n"), "wrong")
        self.assertEqual(self.judge("skip-after", "skipped"), "right")

    def test_a_chatty_log_must_be_whole(self):
        lines = [f"line {i + 1}" for i in range(gates.LINES)]
        log = lambda l: "\n".join(["begin pass-chatty 0", *l, "end pass-chatty 0", ""])  # noqa: E731
        self.assertEqual(self.judge("pass-chatty", "passed", log(lines)), "right")
        self.assertEqual(self.judge("pass-chatty", "passed", log(lines[:100] + lines[101:])), "wrong")

    def test_an_infrastructure_failure_needs_a_fault_that_reached_the_job(self):
        hit = {"kind": "kill worker", "worker": "w1", "from_ms": 1500, "to_ms": 1800}
        self.assertEqual(self.judge("pass-short", "infra_failed", faults=[hit]), "infra")
        self.assertEqual(self.judge("pass-short", "infra_failed", faults=[{**hit, "worker": "w2"}]), "wrong")
        self.assertEqual(self.judge("pass-short", "infra_failed", faults=[{**hit, "from_ms": 2500, "to_ms": 2600}]), "wrong")
        controller = {"kind": "kill controller", "from_ms": 1500, "to_ms": 1800}
        self.assertEqual(self.judge("pass-short", "infra_failed", faults=[controller]), "infra")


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
