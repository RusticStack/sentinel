"""A throwaway Sentinel deployment: one controller, its workers and one HTTPS Git repository, no forge.

The harnesses share it. Everything lives under one root directory, which may be reused: a worker keeps its caches
between runs, and a later run finds the tenant, the repository and the enrolled workers it left. The processes
belong to the harness and end with it.

A worker can be on another machine: give it `ssh`, the argument list that opens a shell there. Its connections come back
through that ssh session, so neither machine opens a port. Each worker's link to the controller passes through a
forwarder here, which can cut it.
"""
import base64
import json
import os
import re
import shlex
import shutil
import signal
import socket
import sqlite3
import subprocess
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field

HERE = os.path.dirname(os.path.abspath(__file__))
PASSWORD = "correct horse battery staple"
GIT = ["git", "-c", "user.name=sentinel-bench", "-c", "user.email=bench@sentinel.invalid"]


def run(argv, **kw):
    r = subprocess.run(argv, capture_output=True, text=True, **kw)
    if r.returncode != 0:
        raise SystemExit(f"{' '.join(map(str, argv[:4]))} failed: {(r.stderr or r.stdout).strip()[-600:]}")
    return r.stdout.strip()


def key(text):
    """The 16 bytes the store keys `run_<uuid>` and its like by."""
    return bytes.fromhex(text.split("_", 1)[1].replace("-", ""))


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Link:
    """Forwards one worker's connections to the controller until told to cut them. A cut either goes silent, as a
    dropped route does, or refuses, as a restarted router does."""

    def __init__(self, target):
        self.target, self.mode, self.pairs, self.lock = target, "up", set(), threading.Lock()
        self.flowing = threading.Event()
        self.flowing.set()
        self.server = socket.create_server(("127.0.0.1", 0))
        self.port = self.server.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                inner, _ = self.server.accept()
            except OSError:
                return
            if self.mode == "refuse":
                inner.close()
                continue
            try:
                outer = socket.create_connection(("127.0.0.1", self.target), timeout=5)
            except OSError:
                inner.close()
                continue
            outer.settimeout(None)
            pair = (inner, outer)
            with self.lock:
                self.pairs.add(pair)
            for a, b in (pair, pair[::-1]):
                a.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                threading.Thread(target=self._pump, args=(a, b, pair), daemon=True).start()

    def _pump(self, a, b, pair):
        try:
            while data := a.recv(1 << 16):
                self.flowing.wait()
                b.sendall(data)
        except OSError:
            pass
        self._drop(pair)

    def _drop(self, pair):
        with self.lock:
            self.pairs.discard(pair)
        for s in pair:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            s.close()

    def cut(self, silent):
        self.mode = "silent" if silent else "refuse"
        if silent:
            self.flowing.clear()
        else:
            for pair in list(self.pairs):
                self._drop(pair)

    def heal(self):
        self.mode = "up"
        self.flowing.set()

    def close(self):
        self.server.close()
        self.heal()
        for pair in list(self.pairs):
            self._drop(pair)


def delegated_group():
    """The cgroup this process may divide: its unit's, when systemd delegated it and put this process below it
    (Delegate=yes, DelegateSubgroup=...), as scripts/verify/on-host.sh does. None otherwise."""
    with open("/proc/self/cgroup") as f:
        path = os.path.dirname("/sys/fs/cgroup" + f.read().strip().removeprefix("0::"))
    if not os.access(os.path.join(path, "cgroup.subtree_control"), os.W_OK):
        return None
    with open(os.path.join(path, "cgroup.procs")) as f:
        return None if f.read() else path


def divide(path):
    """Lets the groups below this one have limits of their own."""
    os.makedirs(path, exist_ok=True)
    for controller in ("cpu", "memory", "pids"):
        with open(os.path.join(path, "cgroup.subtree_control"), "w") as f:
            f.write(f"+{controller}")


@dataclass
class Worker:
    name: str
    config: dict = field(default_factory=dict)  # further worker.toml keys, and what the controller may use of the machine
    cpus: str = ""  # a CPU list as taskset takes it; the worker's containers inherit it
    ssh: list = field(default_factory=list)
    binary: str = ""  # on that machine; default the deployment's
    root: str = ""
    group: str = ""  # a cgroup of its own, for a worker on this machine: the worker in one below it, its containers beside that
    guests: str = ""  # the systemd scopes of its microVMs, with * for the attempt; they are outside its cgroup
    life: int = 0
    enrolled: bool = False
    link: Link = None
    process: subprocess.Popen = None

    def limits(self):
        """The controller holds these, so they are stated when the machine is enrolled."""
        keys = ("cpu_millis", "memory_bytes", "disk_bytes")
        return [a for k in keys if k in self.config for a in ("--" + k.replace("_", "-"), str(self.config[k]))]

    def shell(self, script, text=None, check=True, back=()):
        argv = self._remote(script, back) if self.ssh else ["sh", "-c", script]
        r = subprocess.run(argv, input=text, capture_output=True, text=True, timeout=120)
        if check and r.returncode != 0:
            raise SystemExit(f"worker {self.name}: {r.stderr.strip()[-400:]}")
        return r.stdout

    def _remote(self, script, back):
        """The ssh command for `script`, with ports of this machine that it may connect to."""
        forwards = [a for port in back for a in ("-R", f"127.0.0.1:{port}:127.0.0.1:{port}")]
        return [self.ssh[0], *(["-o", "ExitOnForwardFailure=yes"] if back else []), *forwards, *self.ssh[1:], script]

    def put(self, name, text):
        self.shell(f"umask 077; mkdir -p {shlex.quote(self.root)} && cat > {shlex.quote(self.root + '/' + name)}", text)

    def start(self, git_port):
        root = shlex.quote(self.root)
        pin = f"taskset -c {shlex.quote(self.cpus)} " if self.cpus else ""
        join = f"mkdir -p {self.home()} && echo $$ > {self.home()}/cgroup.procs && " if self.group else ""
        script = (f"{join}cd {root} && echo $$ > pid && exec {pin}{shlex.quote(self.binary)} worker --config worker.toml "
                  f"--data-dir {root}/data --log-format json >> log 2>&1 < /dev/null")
        argv = self._remote(script, (self.link.port, git_port)) if self.ssh else ["sh", "-c", script]
        self.process = subprocess.Popen(argv, start_new_session=True)

    def signal(self, name):
        """Signals the worker process alone, not its containers: what a crash or an out-of-memory kill does."""
        self.shell(f"kill -{name} $(cat {shlex.quote(self.root)}/pid)", check=False)
        try:
            self.process.wait(60)
        except subprocess.TimeoutExpired:
            raise SystemExit(f"worker {self.name} outlived SIG{name}")

    def home(self):
        return f"{self.group}/worker{self.life}"

    def kill_group(self, containers):
        """Kills the worker with every Podman process it started, and with containers what runs in those too.

        The next worker gets a new group, as from a service manager. Linux (seen on 6.8) kills what a process of a group
        that was killed once starts in another group, which is how runc 1.5 enters a container."""
        with open(os.path.join(self.group if containers else self.home(), "cgroup.kill"), "w") as f:
            f.write("1")
        self.process.wait(60)
        self.life += 1
        if containers:
            self.kill_guests()
            self.group = f"{self.group}-{self.life}"
            divide(self.group)

    def kill_guests(self):
        if "microvm.firecracker" in self.config:
            self.shell(f"systemctl --user kill --signal=KILL {shlex.quote(self.guests)}", check=False)

    def events(self, name):
        return int(self.shell(f"grep -c '\"event\":\"{name}\"' {shlex.quote(self.root)}/log || true").strip() or 0)


class Deployment:
    def __init__(self, root, binary, workers=None, server_config=""):
        self.root, self.binary = os.path.abspath(root), os.path.abspath(binary)
        self.workers = workers or [Worker("w1")]
        self.server_config = server_config
        self.server = self.git_server = None
        self.data, self.bare, self.work = (os.path.join(self.root, d) for d in ("controller", "git/bench", "work"))
        os.makedirs(self.root, mode=0o700, exist_ok=True)

    def path(self, name):
        return os.path.join(self.root, name)

    def file(self, name, make=None):
        if make and not os.path.exists(self.path(name)):
            text = make()
            with open(os.open(self.path(name), os.O_WRONLY | os.O_CREAT, 0o600), "w") as f:
                f.write(text)
        with open(self.path(name)) as f:
            return f.read().strip()

    def admin(self, *args, text=None):
        return run([self.binary, "admin", *args, "--data-dir", self.data], input=text)

    def source_admin(self, *args, text=None):
        return run([self.binary, "admin", "source", "--data-dir", self.data, "--actor", self.file("actor"), *args], input=text)

    # The source repository.

    def seed(self, clone=None, commit=None):
        """The work tree the harness commits in and pushes from: a clone at `commit`, or an empty repository."""
        if os.path.isdir(self.bare):
            return False
        shutil.rmtree(self.work, ignore_errors=True)
        if clone:
            run(["git", "clone", "-q", clone, self.work])
            run(["git", "-C", self.work, "checkout", "-q", "-B", "bench", commit])
        else:
            run(["git", "init", "-q", "-b", "bench", self.work])
            run([*GIT, "-C", self.work, "commit", "-q", "--allow-empty", "-m", "base"])
        return True

    def publish(self, branches):
        """Commits a pipeline per branch and makes the bare repository the controller and workers read."""
        for branch, pipeline in branches.items():
            run(["git", "-C", self.work, "checkout", "-q", "-B", branch, "bench"])
            with open(os.path.join(self.work, ".sentinel.yml"), "w") as f:
                f.write(pipeline)
            run(["git", "-C", self.work, "add", "-f", ".sentinel.yml"])
            run([*GIT, "-C", self.work, "commit", "-q", "-m", "bench: pipeline"])
        run(["git", "init", "-q", "--bare", self.bare + ".new"])
        # As GitHub answers: any commit by its hash, and without the files when the client wants none.
        for key in ("allowAnySHA1InWant", "allowFilter"):
            run(["git", "-C", self.bare + ".new", "config", "uploadpack." + key, "true"])
        run(["git", "-C", self.work, "push", "-q", self.bare + ".new", *branches])
        os.rename(self.bare + ".new", self.bare)

    def push(self, branch, edit=None, files=None):
        """A commit on `branch` (empty, or with `edit` = (file, text) appended and `files` = {file: text} written); returns (old, new)."""
        run(["git", "-C", self.work, "checkout", "-q", branch])
        old = run(["git", "-C", self.work, "rev-parse", "HEAD"])
        if edit:
            with open(os.path.join(self.work, edit[0]), "a") as f:
                f.write(edit[1])
        for name, text in (files or {}).items():
            with open(os.path.join(self.work, name), "w") as f:
                f.write(text)
        if files:
            run(["git", "-C", self.work, "add", "-f", *files])
        run([*GIT, "-C", self.work, "commit", "-q", "-a", "--allow-empty", "-m", "bench"])
        run(["git", "-C", self.work, "push", "-q", self.bare, branch])
        return old, run(["git", "-C", self.work, "rev-parse", "HEAD"])

    # Life cycle.

    def __enter__(self):
        try:
            self.start()
        except BaseException:
            self.stop()
            raise
        return self

    def __exit__(self, *_):
        self.stop()

    def start(self):
        if not os.path.exists(self.path("tls.key")):
            run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30", "-subj", "/CN=localhost",
                 "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", self.path("tls.key"), "-out", self.path("ca.pem")])
        self.file("password", lambda: base64.b64encode(os.urandom(24)).decode())
        fresh = not os.path.isdir(self.data)
        if fresh:
            os.makedirs(self.data)
            self.admin("bootstrap", "--username", "root", text=PASSWORD)
            tenant = self.admin("tenant", "create", "--slug", "bench")
            self.file("actor", lambda: re.search(r"subject=(\S+)", self.admin("status")).group(1))
            self.file("repo", lambda: json.loads(self.source_admin("create", "--tenant", tenant, "--name", "bench"))["repo"])
            self.admin("pool", "create", "--name", "bench", "--tenant", "bench")
            self.file("token", lambda: self.admin("token", "issue", "--user", "root", "--name", "bench", "--scope",
                                                  "read,run,tenant-admin,platform-admin", "--expires-in", "30d"))
        self.repo, self.token = self.file("repo"), self.file("token")
        self.git_server = subprocess.Popen(
            ["python3", os.path.join(HERE, "..", "fixtures", "git_https.py"), self.path("git"), self.path("ca.pem"), self.path("tls.key")],
            env={**os.environ, "FIXTURE_PASSWORD": self.path("password")}, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True, start_new_session=True)
        self.git_port = int(self.git_server.stdout.readline())
        self._bind()
        self.link_port, self.api_port = free_port(), free_port()
        self.api = f"http://127.0.0.1:{self.api_port}/api/v1"
        with open(self.path("server.toml"), "w") as f:
            f.write(f'listen = "127.0.0.1:{self.link_port}"\napi_listen = "127.0.0.1:{self.api_port}"\n{self.server_config}')
        open(self.path("server.log"), "w").close()
        for worker in self.workers:
            worker.root = worker.root or self.path(worker.name)
            worker.binary = worker.binary or self.binary
            worker.enrolled = worker.shell(f"test -e {shlex.quote(worker.root)}/data/worker.id && echo y || true").strip() == "y"
            if not worker.enrolled:
                worker.put("enrollment", self.admin("worker", "enroll", "--pool", "bench", "--expires-in", "1d", *worker.limits()))
        self.start_server()
        if fresh:
            self._join_tenant()
        for worker in self.workers:
            self._configure(worker)
            worker.start(self.git_port)
        for worker in self.workers:
            self.until(lambda: worker.events("link_connected"), 60, f"worker {worker.name} did not connect")

    def _bind(self):
        self.admin("settings", "set", "source_destinations", json.dumps([f"https://127.0.0.1:{self.git_port}"]))
        shown = subprocess.run([self.binary, "admin", "source", "--data-dir", self.data, "--actor", self.file("actor"),
                                "show", "--repo", self.repo], capture_output=True, text=True)
        version = (json.loads(shown.stdout).get("version") or 0) if shown.returncode == 0 else 0
        self.source_admin("bind", "--repo", self.repo, "--expected", str(version), text=json.dumps({
            "binding": {"remote": f"https://127.0.0.1:{self.git_port}/bench", "allowed_refs": ["refs/heads/*"],
                        "pipeline_path": ".sentinel.yml", "trust": open(self.path("ca.pem")).read()},
            "credential": {"Https": {"username": "deploy", "secret": self.file("password")}}, "forge": None}))
        self.hook = self.source_admin("hook-token", "--repo", self.repo)

    def start_server(self):
        seen = self.server_events("api_listening")
        with open(self.path("server.log"), "a") as log:
            self.server = subprocess.Popen([self.binary, "server", "--config", self.path("server.toml"), "--data-dir", self.data,
                                            "--log-format", "json"], stdout=log, stderr=log, stdin=subprocess.DEVNULL, start_new_session=True)
        self.until(lambda: len(self.server_events("api_listening")) > len(seen), 60, "the controller did not start")
        self.fingerprint = json.loads(self.server_events("link_listening")[-1])["fields"]["fingerprint"]

    def server_events(self, name):
        with open(self.path("server.log"), errors="replace") as f:
            return [line for line in f if f'"event":"{name}"' in line]

    def _configure(self, worker):
        if not worker.enrolled:
            root = shlex.quote(worker.root)
            worker.shell(f"{shlex.quote(worker.binary)} worker enroll --controller-url http://127.0.0.1:{self.api_port} --name {worker.name} "
                         f"--config {root}/enrolled.toml --data-dir {root}/data < {root}/enrollment", back=(self.api_port, self.link_port))
        worker.link = Link(self.link_port)
        config = {"controller": f"127.0.0.1:{worker.link.port}", "controller_fingerprint": self.fingerprint, **worker.config}
        worker.put("worker.toml", "".join(
            f"{k} = {json.dumps(v)}\n" for k, v in config.items() if k not in ("cpu_millis", "memory_bytes", "disk_bytes")))
        worker.shell(f": > {shlex.quote(worker.root)}/log")

    def _join_tenant(self):
        """A platform administrator is in no tenant until it joins one, with a reason and a fresh password check."""
        def send(method, path, body, headers):
            data = json.dumps(body).encode()
            request = urllib.request.Request(self.api + path, data=data, method=method, headers={"content-type": "application/json", **headers})
            with urllib.request.urlopen(request, timeout=30) as reply:
                return reply.headers, json.loads(reply.read() or b"null")
        headers, session = send("POST", "/login", {"username": "root", "password": PASSWORD}, {})
        auth = {"cookie": headers["set-cookie"].split(";")[0], "x-sentinel-csrf": session["csrf"]}
        send("POST", "/step-up", {"method": "password", "code": PASSWORD}, auth)
        send("PUT", f"/tenants/bench/members/{session['user']}", {"role": "admin", "reason": "benchmark"}, auth)

    def stop(self):
        for worker in self.workers:
            if worker.process and worker.process.poll() is None:
                worker.signal("TERM")
            worker.kill_guests()
            if worker.link:
                worker.link.close()
        for process in (self.server, self.git_server):
            if process and process.poll() is None:
                process.send_signal(signal.SIGTERM)
                process.wait(60)

    @staticmethod
    def until(done, limit_s, what):
        deadline = time.monotonic() + limit_s
        while not (value := done()):
            if time.monotonic() > deadline:
                raise SystemExit(what)
            time.sleep(0.02)
        return value

    # The API.

    def call(self, method, path, body=None, token=None, timeout=60):
        data = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(self.api + path, data=data, method=method)
        request.add_header("authorization", f"Bearer {token or self.token}")
        if data is not None:
            request.add_header("content-type", "application/json")
        with urllib.request.urlopen(request, timeout=timeout) as reply:
            return reply.read()

    def get(self, path, timeout=60):
        return json.loads(self.call("GET", path, timeout=timeout))

    def deliver(self, branch, old, new, delivery=None):
        """The push event a forge would send; returns the intake's own id for it."""
        body = {"delivery_id": delivery or f"bench-{time.time_ns()}", "ref": f"refs/heads/{branch}", "old_sha": old, "new_sha": new}
        return json.loads(self.call("POST", f"/intake/{self.repo}", body, token=self.hook))["delivery"]

    def run_of(self, delivery, limit_s=60):
        def find():
            with open(self.path("server.log"), errors="replace") as f:
                for line in f:
                    if delivery in line and (m := re.search(r'"outcome":"(dispatched:(run_[0-9a-f-]+)|failed:.*?)"[,}]', line)):
                        if not m.group(2):
                            raise SystemExit(f"the push was refused: {line[line.index('failed:'):].strip()[:300]}")
                        return m.group(2)
        return self.until(find, limit_s, f"no run came of {delivery}")

    def wait(self, run_id, done, limit_s):
        """Long-polls the run until `done(body)`; each reply comes on a visible change."""
        since, deadline = "", time.monotonic() + limit_s
        while time.monotonic() < deadline:
            body = self.get(f"/runs/{run_id}/wait?timeout_ms=25000{since}", timeout=40)
            if done(body):
                return body["run"]
            since = f"&since={body['version']}"
        raise SystemExit(f"{run_id} did not get there in {limit_s} s")

    def finished(self, run_id, limit_s=3600):
        return self.wait(run_id, lambda body: body["finished"], limit_s)

    def query(self, sql, *values):
        """Rows of the controller's database, read beside it: what the API does not say, such as an offer's time."""
        con = sqlite3.connect(f"file:{self.data}/metadata.sqlite?mode=ro", uri=True, timeout=10)
        try:
            return con.execute(sql, values).fetchall()
        finally:
            con.close()

    def log_text(self, attempt):
        text, after = [], ""
        while True:
            body = self.get(f"/attempts/{attempt}/logs?limit=500{after}")
            text += [f["text"] for f in body["frames"]]
            if body.get("next_after") is None:
                return "".join(text)
            after = f"&after={body['next_after']}"
