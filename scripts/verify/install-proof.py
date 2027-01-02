#!/usr/bin/env python3
"""Proves the installers on real machines: disposable virtual machines with the distributions' own cloud images.

    scripts/verify/install-proof.py packages DIR [--tcg]
    scripts/verify/install-proof.py run DIR [--distro NAME]... [--proxy NAME] [--images REGISTRY] [--only STEP,..] [--tcg]

"packages" builds the packages the proof installs, from the commit that is checked out: DIR/one is this release, DIR/next
the same under a later version, DIR/broken one of a version after that whose migration fails, DIR/two
the next build of the same version, with a migration more, and DIR/half one whose second migration fails after the first was applied. --tcg
leaves microVMs out. The step "update" serves DIR/next and DIR/broken as GitHub would, signed with a key it makes. Where DIR/before holds the packages of an earlier build, "run" installs those and first updates them to DIR/one while
jobs run.

"run" starts a controller's machine and a worker's machine per distribution and takes them through installation, a first
run, a reboot, upgrades and removal, the way docs/onboarding.md tells an owner to. It needs rootless Podman and
/dev/kvm. QEMU and the other tools are in a container, so the host gets no package, no bridge and no root process. The
machines reach the internet through QEMU, and nothing reaches the worker's: it has outgoing connections only. With --proxy
nginx, the controller's machine serves another site on ports 80 and 443 already, and Sentinel is added to that server.
With coolify-traefik or coolify-caddy that server is Coolify's proxy in Docker, set up as Coolify does it, behind ufw,
and docs/coolify.md is followed. --tcg emulates the processor where there is no
/dev/kvm, which is many times slower.

Images are checked against the checksums their distribution publishes and kept in DIR/images, 6 GiB at most. What every
command answered is in DIR/record.

Caddy signs with an authority of its own here, because a public one gives no certificate to a machine without a public
name.
"""

import argparse
import contextlib
import hashlib
import http.client
import http.server
import json
import os
import platform
import re
import shlex
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import traceback
import urllib.request
import uuid
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ARCH = platform.machine()
DEB = {"x86_64": "amd64", "aarch64": "arm64"}[ARCH]
# name: directory, image, file with the checksums. {} is the architecture as the distribution writes it.
IMAGES = {
    "debian-13": ("https://cloud.debian.org/images/cloud/trixie/latest/", f"debian-13-genericcloud-{DEB}.qcow2", "SHA512SUMS"),
    "ubuntu-24.04": ("https://cloud-images.ubuntu.com/releases/noble/release/", f"ubuntu-24.04-server-cloudimg-{DEB}.img", "SHA256SUMS"),
    "ubuntu-26.04": ("https://cloud-images.ubuntu.com/releases/resolute/release/", f"ubuntu-26.04-server-cloudimg-{DEB}.img", "SHA256SUMS"),
    "fedora": (f"https://dl.fedoraproject.org/pub/fedora/linux/releases/45/Cloud/{ARCH}/images/", rf"Fedora-Cloud-Base-Generic-45-[0-9.]+\.{ARCH}\.qcow2", rf"Fedora-Cloud-45-[0-9.]+-{ARCH}-CHECKSUM"),
    "rocky-10": (f"https://dl.rockylinux.org/pub/rocky/10/images/{ARCH}/", f"Rocky-10-GenericCloud-Base.latest.{ARCH}.qcow2", f"Rocky-10-GenericCloud-Base.latest.{ARCH}.qcow2.CHECKSUM"),
}
IMAGE_CACHE_BYTES = 6 << 30
TOOLS = """
FROM docker.io/library/debian:13
RUN apt-get update && apt-get install --yes --no-install-recommends \\
      qemu-system-x86 qemu-system-arm qemu-efi-aarch64 qemu-utils xorriso openssh-client openssh-server git curl \\
      ca-certificates python3 \\
    && rm -rf /var/lib/apt/lists/* && useradd --create-home --shell /bin/sh git && usermod -p '*' git && mkdir -p /run/sshd
"""
NAME = "ci.example.com"
KVM = 3
PASSWORD = "correct horse battery staple"
# Later than any version of the checkout.
NEXT, BROKEN = "99.0.0", "99.1.0"
RELEASES = 8088


def sh(*command, **options):
    return subprocess.run([str(c) for c in command], check=True, text=True, **options)


# --- the packages -----------------------------------------------------------------------------------------------------


def packages(out: Path, microvm: bool):
    out.mkdir(parents=True, exist_ok=True)
    assets = ["--assets", out / "assets"]
    if not microvm:
        assets.append("--skip-microvm")
    sh("scripts/release/package.sh", "fetch-assets", *assets, cwd=ROOT)
    build = ["scripts/release/package.sh", "build", *assets]
    sh(*build, "--out", out / "one", cwd=ROOT)
    source = out / "source"
    shutil.rmtree(source, ignore_errors=True)
    sh("git", "clone", "--quiet", ROOT, source)
    fails = "CREATE TABLE proof_too(id INTEGER) STRICT; INSERT INTO missing VALUES (1);"
    begin = subprocess.run(["git", "rev-parse", "HEAD"], cwd=source, check=True, text=True, capture_output=True).stdout.strip()
    version(source, NEXT)
    sh(*build, "--out", out / "next", cwd=source)
    version(source, BROKEN)
    change(source, "broken", fails)
    other_program(source, out / "next", out / "broken", f"sentinel-{BROKEN}-{ARCH}-linux-server")
    sh("git", "reset", "--quiet", "--hard", begin, cwd=source)
    change(source, "1", "CREATE TABLE proof(id INTEGER PRIMARY KEY) STRICT;")
    sh(*build, "--out", out / "two", cwd=source)
    change(source, "2", fails)
    other_program(source, out / "two", out / "half")
    print("packages are in", out)


def other_program(source: Path, like: Path, to: Path, name=None):
    """The server package in `like` with the controller that `source` has now."""
    sh("cargo", "build", "--locked", "--release", "-p", "sentinel", "--features", "server", cwd=source)
    shutil.rmtree(to, ignore_errors=True)
    to.mkdir()
    was = next(like.glob("*-linux-server.tar.gz")).name.removesuffix(".tar.gz")
    sh("tar", "-xzf", like / f"{was}.tar.gz", "-C", to)
    target = Path(os.environ.get("CARGO_TARGET_DIR", source / "target"))
    shutil.copy(target / "release/sentinel", to / was / "bin/sentinel")
    sh("tar", "-czf", to / f"{name or was}.tar.gz", "-C", to, was)
    shutil.rmtree(to / was)


def version(source: Path, number: str):
    sh("scripts/release/set-version.sh", number, cwd=source)
    sh("git", "-c", "user.name=proof", "-c", "user.email=proof@example.invalid", "commit", "--quiet", "--all", "-m", f"proof {number}", cwd=source)


def change(source: Path, patch: str, sql: str):
    """Commits one more migration. The version stays, as it does between two builds of one's own."""
    schema = source / "crates/sentinel-store/src/schema.rs"
    text = schema.read_text()
    changed = re.sub(r"(MIGRATIONS: &\[&str\] = &\[.*?),?\s*\];", lambda m: f"{m[1]}, {json.dumps(sql)}];", text, count=1, flags=re.S)
    assert changed != text
    schema.write_text(changed)
    sh("git", "-c", "user.name=proof", "-c", "user.email=proof@example.invalid", "commit", "--quiet", "--all", "-m", f"proof {patch}", cwd=source)


# --- the host ---------------------------------------------------------------------------------------------------------


def launch(args):
    """Runs this file again in a container that has the tools."""
    data = args.dir.resolve()
    for name in ("images", "record"):
        (data / name).mkdir(exist_ok=True)
    if not args.tcg and not os.access("/dev/kvm", os.R_OK | os.W_OK):
        sys.exit("/dev/kvm cannot be used by this account; --tcg goes without it")
    sh("podman", "--transient-store", "build", "--quiet", "--tag", "localhost/install-proof", "-", input=TOOLS)
    # Handed over open: the account may use it through a group, which runc does not take into a container.
    if not args.tcg:
        os.dup2(os.open("/dev/kvm", os.O_RDWR), KVM)
    kvm = [] if args.tcg else [f"--preserve-fds={KVM - 2}"]
    inside = [a for a in sys.argv[1:] if a != str(args.dir)]
    ran = subprocess.run(
        ["podman", "--transient-store", "run", "--rm", *kvm, f"--volume={ROOT}:/repo:ro", f"--volume={data}:/data",
         "--security-opt=label=disable", "--pids-limit=-1", "--shm-size=256m", "--env=INSIDE=1", "localhost/install-proof",
         "python3", "-I", "/repo/scripts/verify/install-proof.py", inside[0], "/data", *inside[1:]],
        pass_fds=[] if args.tcg else [KVM],
    )
    sys.exit(ran.returncode)


# --- images -----------------------------------------------------------------------------------------------------------


def fetch(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=60) as answer:
        return answer.read()


def image(distro: str) -> Path:
    base, pattern, sums = IMAGES[distro]
    if "[" in pattern:
        index = fetch(base).decode()
        pattern, sums = re.search(pattern, index)[0], re.search(sums, index)[0]
    text = fetch(base + sums).decode()
    # "digest  file", "digest *file" or "SHA256 (file) = digest".
    name = re.escape(pattern)
    found = re.search(rf"^([0-9a-f]{{64,128}}) [ *]{name}$|^SHA256 \({name}\) = ([0-9a-f]{{64}})$", text, re.M)
    if not found:
        raise RuntimeError(f"{base}{sums} has no checksum for {pattern}")
    digest = found[1] or found[2]
    cache = Path("/data/images")
    path = cache / f"{distro}-{digest[:16]}.qcow2"
    if not path.exists():
        part = path.with_suffix(".part")
        sh("curl", "--fail", "--silent", "--show-error", "--location", "--retry", "3", "--output", part, base + pattern)
        with part.open("rb") as f:
            actual = hashlib.file_digest(f, "sha512" if len(digest) == 128 else "sha256").hexdigest()
        if actual != digest:
            part.unlink()
            raise RuntimeError(f"{pattern} is not what {sums} says")
        part.rename(path)
    os.utime(path)
    kept = sorted(cache.glob("*.qcow2"), key=lambda p: p.stat().st_mtime, reverse=True)
    while sum(p.stat().st_size for p in kept) > IMAGE_CACHE_BYTES and len(kept) > 1:
        kept.pop().unlink()
    say(f"{distro}: {pattern}, {digest[:16]}… as published")
    return path


# --- machines ---------------------------------------------------------------------------------------------------------


class Failed(Exception):
    pass


def say(text: str):
    print(f"[{time.strftime('%H:%M:%S')}] {text}", flush=True)


class Machine:
    """One virtual machine, with an owner who may use sudo, as cloud images come."""

    def __init__(self, work: Path, record: Path, image: Path, name: str, port: int, tcg: bool, forwards=(), cpus=2, memory=4096, size="30G"):
        self.name, self.port, self.record, self.tcg = name, port, record, tcg
        self.dir = work / name
        self.dir.mkdir()
        self.key = work / "owner"
        if not self.key.exists():
            sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", self.key)
        disk, seed = self.dir / "disk.qcow2", self.dir / "seed.iso"
        sh("qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", image, disk, size)
        mac = "52:54:00:77:01:10"
        (self.dir / "meta-data").write_text(f"instance-id: {name}\nlocal-hostname: {name}\n")
        (self.dir / "user-data").write_text("#cloud-config\n" + json.dumps({
            "users": [{"name": "owner", "shell": "/bin/bash", "sudo": "ALL=(ALL) NOPASSWD:ALL",
                       "ssh_authorized_keys": [self.key.with_suffix(".pub").read_text().strip()]}],
            "ssh_pwauth": False,
            # Stands in for the DNS records an owner makes: 10.0.2.2 is this container, which has the Git server and passes
            # the controller's ports on.
            "bootcmd": [f"grep -q {NAME} /etc/hosts || echo '10.0.2.2 {NAME} git.example.com' >>/etc/hosts"],
        }))
        (self.dir / "network-config").write_text(json.dumps({"version": 2, "ethernets": {
            "out": {"match": {"macaddress": mac}, "set-name": "out", "dhcp4": True},
        }}))
        sh("xorriso", "-as", "mkisofs", "-quiet", "-volid", "cidata", "-joliet", "-rock", "-output", seed,
           *(self.dir / f for f in ("meta-data", "user-data", "network-config")), stderr=subprocess.DEVNULL)
        forward = "".join(f",hostfwd=tcp:127.0.0.1:{a}-:{b}" for a, b in [(port, 22), *forwards])
        if ARCH == "x86_64":
            command = ["qemu-system-x86_64", "-machine", "q35"]
        else:
            command = ["qemu-system-aarch64", "-machine", "virt", "-bios", "/usr/share/qemu-efi-aarch64/QEMU_EFI.fd"]
        command += ["-accel", "tcg,thread=multi", "-cpu", "max"] if tcg else ["-add-fd", f"fd={KVM},set=1", "-accel", "kvm,device=/dev/fdset/1", "-cpu", "host"]
        # The host has other work: both machines together move less than 100 MB/s, past its page cache, because throttled
        # data in there holds up everybody's fsync, and their own flushes stay here. A reset loses what the machine had
        # not written, with or without those. Zeros, which `full` writes by the ten GiB, take no room. In memory a disk has no direct I/O and holds nobody up.
        in_memory = subprocess.run(["stat", "-f", "-c", "%T", self.dir], capture_output=True, text=True, check=True).stdout.strip() == "tmpfs"
        pace = "cache=unsafe" if in_memory else "cache.direct=on,cache.no-flush=on,throttling.bps-total=48000000,throttling.iops-total=2000"
        command += [
            "-smp", str(cpus), "-m", str(memory), "-display", "none", "-serial", f"file:{record / (name + '.console')}",
            "-drive", f"file={disk},if=virtio,discard=unmap,detect-zeroes=unmap,{pace}", "-drive", f"file={seed},if=virtio,format=raw,readonly=on",
            "-netdev", f"user,id=out{forward}", "-device", f"virtio-net-pci,netdev=out,mac={mac}",
            "-device", "virtio-rng-pci", "-qmp", f"unix:{self.dir / 'qmp'},server=on,wait=off",
        ]
        self.started = time.monotonic()
        self.process = subprocess.Popen(command, stdin=subprocess.DEVNULL, pass_fds=[] if tcg else [KVM])

    def ssh(self, *command):
        return ["ssh", "-q", "-i", str(self.key), "-p", str(self.port), "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=6", "owner@127.0.0.1", *command]

    def run(self, command: str, stdin: str | bytes = "", timeout=1800, quiet=False):
        """Runs what an owner types. Returns the status and everything that was printed."""
        data = stdin.encode() if isinstance(stdin, str) else stdin
        began = time.monotonic()
        try:
            ran = subprocess.run(self.ssh(command), input=data, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
            code, text = ran.returncode, ran.stdout.decode(errors="replace")
        except subprocess.TimeoutExpired as late:
            code, text = 124, (late.stdout or b"").decode(errors="replace")
        if not quiet:
            with (self.record / "transcript").open("a") as f:
                f.write(f"\n{self.name}$ {command}\n{text}[{code}, {time.monotonic() - began:.1f} s]\n")
        return code, text

    def ok(self, command: str, stdin: str | bytes = "", timeout=1800) -> str:
        code, text = self.run(command, stdin, timeout)
        if code != 0:
            raise Failed(f"{self.name}$ {command}\n{text[-3000:]}[{code}]")
        return text

    def boot_id(self):
        code, text = self.run("cat /proc/sys/kernel/random/boot_id", timeout=30, quiet=True)
        return text.strip() if code == 0 else None

    def up(self, after=None, limit=300):
        """Waits until the machine lets its owner in, after another boot than the one named."""
        deadline = time.monotonic() + limit * (10 if self.tcg else 1)
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise Failed(f"QEMU of {self.name} ended with {self.process.returncode}")
            now = self.boot_id()
            if now and now != after:
                return now
            time.sleep(1)
        raise Failed(f"{self.name} did not come up; see its console in the record")

    def put(self, source: Path, name: str):
        with source.open("rb") as f:
            subprocess.run(self.ssh(f"cat >{shlex.quote(name)}"), stdin=f, check=True, timeout=900)

    def power(self, command: str):
        """system_reset is the reset button, system_powerdown the power button."""
        with socket.socket(socket.AF_UNIX) as s:
            s.connect(str(self.dir / "qmp"))
            f = s.makefile("rw")
            f.readline()
            for execute in ("qmp_capabilities", command):
                f.write(json.dumps({"execute": execute}) + "\n")
                f.flush()
                f.readline()

    def files(self) -> set[str]:
        """What an administrator may care about: every file outside the places that change by themselves, the accounts and
        the units that start by themselves."""
        text = self.run(
            # /var has a file system of its own on Fedora.
            "sudo find / /var -xdev \\( -path /proc -o -path /sys -o -path /dev -o -path /tmp -o -path /run -o -path /var/tmp -o -path /var/log "
            "-o -path /var/cache -o -path /var/lib/apt -o -path /var/lib/dpkg -o -path /var/lib/dnf -o -path /usr/lib/sysimage "
            "-o -path /var/lib/systemd -o -path /home -o -path /root -o -path /var/lib/cloud -o -path /var/lib/docker -o -path /var/lib/containerd \\) -prune -o -print; "
            "for f in passwd group subuid subgid; do sudo sed \"s|^|$f: |\" /etc/$f; done; "
            "systemctl list-unit-files --state=enabled --no-legend | sed 's/^/enabled: /'; ls -d /home/* /run/user/* /var/lib/systemd/linger/* 2>/dev/null",
            quiet=True)[1]
        return {line.rstrip() for line in text.splitlines()}

    def stop(self):
        self.process.terminate()
        with contextlib.suppress(subprocess.TimeoutExpired):
            self.process.wait(20)
        self.process.kill()


# --- the controller, as the pages use it --------------------------------------------------------------------------------


class Api:
    def __init__(self, ca: str):
        self.tls = ssl.create_default_context(cadata=ca)
        self.cookie = self.csrf = None

    def call(self, method: str, path: str, body=None, want=(200, 201, 202), more=None):
        connection = http.client.HTTPSConnection(NAME, 443, context=self.tls, timeout=60)
        headers = dict(more or {})
        if self.cookie:
            headers["cookie"] = self.cookie
        if body is not None or method != "GET":
            headers |= {"content-type": "application/json", "origin": f"https://{NAME}"}
            if self.csrf:
                headers["x-sentinel-csrf"] = self.csrf
        connection.request(method, path, json.dumps(body) if body is not None else ("{}" if method == "POST" else None), headers)
        answer = connection.getresponse()
        text = answer.read().decode(errors="replace")
        for value in answer.headers.get_all("set-cookie") or []:
            self.cookie = value.split(";")[0]
        if want and answer.status not in want:
            raise Failed(f"{method} {path}: {answer.status} {text[:1500]}")
        if not (answer.headers.get("content-type") or "").startswith("application/json"):
            return text
        value = json.loads(text)
        if isinstance(value, dict) and "csrf" in value:
            self.csrf = value["csrf"]
        return value


class Releases:
    """Answers about releases as api.github.com does (docs.github.com/en/rest/releases/releases), and has their files."""

    def __init__(self, work: Path):
        self.key, self.work = work / "release.pem", work
        tool = "/repo/scripts/release/signing-key.sh"
        sh("bash", tool, "new", self.key, stdout=subprocess.DEVNULL)
        self.public = subprocess.run(["bash", tool, "public", self.key], check=True, text=True, capture_output=True).stdout.strip()
        self.release, self.files, self.asked = None, {}, []
        outer = self

        class Answer(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                outer.asked.append(f"{self.path} {dict(self.headers)}")
                release, base = outer.release, "/repos/proof/sentinel/releases"
                name = self.path.rsplit("/", 1)[-1]
                if release and self.path in (f"{base}/latest", f"{base}/tags/{release['tag_name']}"):
                    self.answer(json.dumps(release).encode())
                # A candidate, which a build of a checkout is, asks for all of them.
                elif self.path.startswith(f"{base}?"):
                    self.answer(json.dumps([release] if release else []).encode())
                elif self.path.startswith("/files/") and name in outer.files:
                    self.answer(outer.files[name])
                else:
                    self.send_error(404)

            def answer(self, body):
                size = body.stat().st_size if isinstance(body, Path) else len(body)
                self.send_response(200)
                self.send_header("content-length", str(size))
                self.end_headers()
                if isinstance(body, Path):
                    with body.open("rb") as f:
                        shutil.copyfileobj(f, self.wfile)
                else:
                    self.wfile.write(body)

            def log_message(self, *_):
                pass

        self.server = http.server.ThreadingHTTPServer(("0.0.0.0", RELEASES), Answer)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def publish(self, number: str, packages: list[Path]):
        """A release as release.yml drafts it, two days old."""
        artifacts = []
        for package in packages:
            with package.open("rb") as f:
                digest = hashlib.file_digest(f, "sha256").hexdigest()
            kind = package.name.removesuffix(".tar.gz").rsplit("-", 1)[-1]
            artifacts.append({"file": package.name, "kind": kind, "os": "linux", "arch": ARCH, "sha256": digest, "bytes": package.stat().st_size})
        manifest, signature = self.work / "release-manifest.json", self.work / "release-manifest.sig"
        manifest.write_text(json.dumps({"schema": "sentinel.release/1", "version": number, "date": time.strftime("%Y-%m-%d", time.gmtime()), "commit": "0" * 40, "artifacts": artifacts, "helpers": []}))
        sh("openssl", "pkeyutl", "-sign", "-rawin", "-inkey", self.key, "-in", manifest, "-out", signature)
        encoded = subprocess.run(["base64", "-w0", signature], check=True, capture_output=True).stdout + b"\n"
        self.files = {package.name: package for package in packages} | {manifest.name: manifest.read_bytes(), manifest.name + ".sig": encoded}
        at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 2 * 86_400))
        self.release = {
            "tag_name": f"v{number}", "draft": False, "prerelease": False, "body": "What is new", "published_at": at,
            "html_url": f"https://github.com/proof/sentinel/releases/tag/v{number}",
            "assets": [{"name": name, "browser_download_url": f"http://10.0.2.2:{RELEASES}/files/{name}"} for name in self.files],
        }


# --- the proof --------------------------------------------------------------------------------------------------------


# What the first pipeline tests.
PROJECT = ("https://github.com/sharkdp/hexyl", "v0.16.0")


class Proof:
    def __init__(self, distro: str, args):
        self.distro, self.args = distro, args
        self.record = Path("/data/record") / f"{distro}-{ARCH}"
        shutil.rmtree(self.record, ignore_errors=True)
        self.record.mkdir(parents=True)
        self.shown: list[tuple[str, bool, str]] = []
        self.minutes: dict[str, float] = {}
        self.slow = 10 if args.tcg else 1
        self.apart = self.slice = ""

    def show(self, what: str, good: bool, seen: str):
        seen = " ".join(str(seen).split())
        self.shown.append((what, good, seen))
        say(f"{'ok  ' if good else 'FAIL'} {self.distro}: {what}: {seen[:700]}")

    def step(self, name, function):
        if self.args.only and name not in self.args.only and name not in ("start", "server", "worker"):
            return True
        say(f"---- {self.distro}: {name}")
        began = time.monotonic()
        try:
            function()
            return True
        except Exception as error:  # noqa: BLE001 - whatever went wrong belongs in the table
            self.show(name, False, f"{type(error).__name__}: {error}"[-1800:])
            with (self.record / "transcript").open("a") as f:
                f.write(f"\n!!!! {name}\n{traceback.format_exc()}")
            self.journals()
            return False
        finally:
            say(f"---- {self.distro}: {name} took {time.monotonic() - began:.0f} s{self.disk()}")

    def disk(self) -> str:
        """What the worker's machine has left, and what holds the rest: a worker that runs full takes no jobs."""
        with contextlib.suppress(Exception):
            text = self.worker.run("df --output=avail -BM / | tail -n 1; sudo du -xBM --max-depth=5 /var/lib/sentinel-worker 2>/dev/null | sort -rn | head -n 12", timeout=60)[1]
            return "; build-1 has free " + ", ".join(" ".join(line.split()) for line in text.splitlines())
        return ""

    def journals(self):
        for machine, units in ((self.server, "-u sentinel-server -u sentinel-web -u caddy"), (self.worker, "-u sentinel-worker")):
            text = machine.run(f"sudo journalctl --no-pager -n 60 -o short-monotonic {units}; sudo dmesg | grep -iE 'denied|audit' | tail -20; sudo journalctl --no-pager _TRANSPORT=audit | grep 'avc: *denied' | tail -20", timeout=60)[1]
            print(textwrap.indent(text[-6000:], f"  {machine.name}| "), flush=True)

    def all(self) -> bool:
        base = image(self.distro)
        with tempfile.TemporaryDirectory(dir="/data") as work:
            self.work = Path(work)
            os.chmod(work, 0o755)
            self.git_server()
            both = (self.work, self.record, base)
            self.server = Machine(*both, "controller", 2210, self.args.tcg, forwards=[(443, 443), (7443, 7443), (7080, 7080), (7081, 7081)], memory=1536 if self.args.tcg else 2560)
            # A job that names no resources takes 4 GiB, and that of `full` 8.
            full = not self.args.tcg and (not self.args.only or "full" in self.args.only)
            self.worker = Machine(*both, "build-1", 2211, self.args.tcg, cpus=2 if self.args.tcg else 4, **({"memory": 11264, "size": "200G"} if full else {"memory": 6144}))
            try:
                if self.step("start", self.start) and self.step("server", self.install_server) and self.step("worker", self.install_worker):
                    for name in ("job", "selinux", "beside", "stress", "near", "inside", "marked", "together", "journal", "kept", "coolify", "network", "microvm", "full", "restart", "reboot", "weekly", "power", "upgrade", "update", "remove"):
                        self.step(name, getattr(self, name))
            finally:
                self.server.stop()
                self.worker.stop()
                self.sshd.terminate()
        (self.record / "shown.json").write_text(json.dumps({"distro": self.distro, "arch": ARCH, "shown": self.shown, "minutes": self.minutes}, indent=1))
        return all(good for _, good, _ in self.shown)

    # The Git server of the owner: this container, over SSH.
    def git_server(self):
        home = Path("/home/git")
        shutil.rmtree(home / "app.git", ignore_errors=True)
        (home / ".ssh").mkdir(exist_ok=True)
        for name in ("host", "deploy"):
            sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", self.work / name)
        shutil.copy(self.work / "deploy.pub", home / ".ssh/authorized_keys")
        sh("git", "init", "--quiet", "--bare", "--initial-branch=main", home / "app.git")
        # A small project of the kind people have: a program with a lock file, dependencies and tests.
        tree = self.work / "tree"
        sh("git", "clone", "--quiet", "--depth=1", f"--branch={PROJECT[1]}", PROJECT[0], tree, stderr=subprocess.DEVNULL)
        shutil.rmtree(tree / ".git")
        sh("git", "init", "--quiet", "--initial-branch=main", tree)
        self.commit("the project")
        sh("git", "push", "--quiet", home / "app.git", "main", cwd=tree)
        sh("chown", "-R", "git:git", home)
        self.sshd = subprocess.Popen(["/usr/sbin/sshd", "-D", "-e", "-p", "2222", "-h", str(self.work / "host"), "-o", "PasswordAuthentication=no", "-o", "PidFile=none"],
                                     stderr=(self.record / "sshd.log").open("w"))
        with open("/etc/hosts", "a") as f:
            f.write(f"127.0.0.1 {NAME}\n")

    def start(self):
        for machine in (self.server, self.worker):
            machine.up()
            # What the distribution does on its first boot ends by itself.
            machine.run("cloud-init status --wait >/dev/null 2>&1", timeout=600 * self.slow)
            say(f"{machine.name} answers {time.monotonic() - machine.started:.0f} s after its start")
            # The upgrades that a distribution installs by itself, once a day, restart what uses a library they replace.
            machine.run("sudo systemctl disable --now apt-daily.timer apt-daily-upgrade.timer dnf-automatic.timer dnf-makecache.timer; sudo systemctl stop unattended-upgrades")
            machine.ok(f"""sudo tee /usr/local/sbin/disk-wait >/dev/null <<'E'
{self.DISK_WAIT}E
sudo tee /etc/systemd/system/disk-wait.service >/dev/null <<'E'
[Service]
ExecStart=/usr/bin/python3 -I /usr/local/sbin/disk-wait
[Install]
WantedBy=multi-user.target
E
sudo systemctl enable --quiet --now disk-wait""")
        self.system = self.server.ok("uname -r; systemctl --version | head -1; ldd --version 2>&1 | head -1; getenforce 2>/dev/null || true; systemd-detect-virt")
        self.show("a fresh machine, systemd as PID 1", self.server.ok("cat /proc/1/comm").strip() == "systemd", self.system)
        self.behind = self.args.proxy.removeprefix("coolify-") if self.args.proxy.startswith("coolify-") else None
        if self.args.proxy == "nginx":
            self.other_site()
        elif self.behind:
            self.coolify_site()
        self.clean = {m.name: m.files() for m in (self.server, self.worker)}
        self.before = (Path("/data") / "before").is_dir() and (not self.args.only or "weekly" in self.args.only)
        archive = next((Path("/data") / ("before" if self.before else "one")).glob("*-linux-server.tar.gz"))
        self.archive = archive.name
        self.server.put(archive, archive.name)
        self.clock = time.monotonic()

    def authority(self):
        """An authority of the owner's that signed for both names."""
        self.server.ok(f"""set -e; cd "$(mktemp -d)"
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj '/CN=The owner' -keyout ca.key -out ca.pem -addext keyUsage=critical,keyCertSign 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj /CN=old.example.com -keyout privkey.pem -out site.csr 2>/dev/null
printf 'subjectAltName=DNS:old.example.com,DNS:{NAME}\\nsubjectKeyIdentifier=hash\\nauthorityKeyIdentifier=keyid' >names
openssl x509 -req -in site.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 30 -extfile names -out site.pem 2>/dev/null
sudo mkdir -p /etc/ssl/sentinel; cat site.pem ca.pem | sudo tee /etc/ssl/sentinel/fullchain.pem >/dev/null; sudo cp privkey.pem ca.pem /etc/ssl/sentinel/""")

    def other_site(self):
        """nginx with a site of its own."""
        self.server.ok("(command -v apt-get >/dev/null && sudo apt-get update -qq && sudo DEBIAN_FRONTEND=noninteractive apt-get install -qq -y nginx openssl || sudo dnf install -qy nginx openssl) >/dev/null 2>&1")
        self.authority()
        self.server.ok("""set -e
sudo tee /etc/nginx/conf.d/old.conf >/dev/null <<'E'
server { listen 80; listen 443 ssl; server_name old.example.com; ssl_certificate /etc/ssl/sentinel/fullchain.pem; ssl_certificate_key /etc/ssl/sentinel/privkey.pem; location / { return 200 "the old site"; } }
E
sudo systemctl enable --quiet nginx; sudo systemctl restart nginx""")
        self.show("another site has ports 80 and 443", self.old_site(), self.server.ok("sudo ss -Hltnp 'sport = :80 or sport = :443'"))

    def old_site(self) -> bool:
        ask = "curl -s --cacert /etc/ssl/sentinel/ca.pem --resolve old.example.com:443:127.0.0.1 https://old.example.com/"
        return "the old site" in self.server.run(f"sudo {ask}")[1]

    # What generateDefaultProxyConfiguration() in bootstrap/helpers/proxy.php of Coolify's repository writes, without the
    # health check and the dashboard's port, and the address pool its scripts/install.sh gives Docker.
    COOLIFY = {
        "traefik": """name: coolify-proxy
networks:
  coolify:
    external: true
services:
  traefik:
    container_name: coolify-proxy
    image: 'traefik:v3.8'
    restart: unless-stopped
    extra_hosts:
      - 'host.docker.internal:host-gateway'
    networks:
      - coolify
    ports:
      - '80:80'
      - '443:443'
      - '443:443/udp'
    volumes:
      - '/var/run/docker.sock:/var/run/docker.sock:ro'
      - '/data/coolify/proxy:/traefik'
    command:
      - '--ping=true'
      - '--ping.entrypoint=http'
      - '--api.dashboard=true'
      - '--entrypoints.http.address=:80'
      - '--entrypoints.https.address=:443'
      - '--entrypoints.http.http.encodequerysemicolons=true'
      - '--entryPoints.http.http2.maxConcurrentStreams=250'
      - '--entrypoints.https.http.encodequerysemicolons=true'
      - '--entryPoints.https.http2.maxConcurrentStreams=250'
      - '--entrypoints.https.http3'
      - '--providers.file.directory=/traefik/dynamic/'
      - '--providers.file.watch=true'
      - '--certificatesresolvers.letsencrypt.acme.httpchallenge=true'
      - '--certificatesresolvers.letsencrypt.acme.httpchallenge.entrypoint=http'
      - '--certificatesresolvers.letsencrypt.acme.storage=/traefik/acme.json'
      - '--api.insecure=false'
      - '--providers.docker=true'
      - '--providers.docker.exposedbydefault=false'
    labels:
      - traefik.enable=false
      - coolify.managed=true
      - coolify.proxy=true
""",
        "caddy": """networks:
  coolify:
    external: true
services:
  caddy:
    container_name: coolify-proxy
    image: 'lucaslorentz/caddy-docker-proxy:2.13-alpine'
    restart: unless-stopped
    extra_hosts:
      - 'host.docker.internal:host-gateway'
    environment:
      - CADDY_DOCKER_POLLING_INTERVAL=5s
      - CADDY_DOCKER_CADDYFILE_PATH=/dynamic/Caddyfile
    networks:
      - coolify
    ports:
      - '80:80'
      - '443:443'
      - '443:443/udp'
    labels:
      - coolify.managed=true
      - coolify.proxy=true
      - 'caddy.local_certs='
    volumes:
      - '/var/run/docker.sock:/var/run/docker.sock:ro'
      - '/data/coolify/proxy/caddy/dynamic:/dynamic'
      - '/data/coolify/proxy/caddy/config:/config'
      - '/data/coolify/proxy/caddy/data:/data'
""",
    }

    def proxy_dir(self) -> str:
        return "/data/coolify/proxy" + ("/caddy" if self.behind == "caddy" else "")

    def restart_proxy(self):
        compose = f"sudo docker compose -f {self.proxy_dir()}/docker-compose.yml"
        self.server.ok(f"set -e; {compose} pull -q; sudo docker rm -f coolify-proxy >/dev/null 2>&1 || true; {compose} up -d --wait --remove-orphans 2>&1", timeout=900)

    def coolify_site(self):
        s, at = self.server, self.proxy_dir()
        s.ok("sudo apt-get update -qq && sudo DEBIAN_FRONTEND=noninteractive apt-get install -qq -y ufw openssl curl >/dev/null 2>&1; "
             "sudo ufw allow 22/tcp && sudo ufw --force enable")
        mirror = [f"https://{self.args.images.split('/')[0]}"] if not self.args.images.startswith("docker.io") else []
        s.ok("sudo mkdir -p /etc/docker && sudo tee /etc/docker/daemon.json >/dev/null", json.dumps({
            "log-driver": "json-file", "log-opts": {"max-size": "10m", "max-file": "3"},
            "default-address-pools": [{"base": "10.0.0.0/8", "size": 24}], "registry-mirrors": mirror}))
        s.ok("curl -fsSL https://get.docker.com | sudo sh >/dev/null 2>&1; sudo docker version --format '{{.Server.Version}}'")
        s.ok(f"sudo mkdir -p {at}/dynamic {at}/certs && sudo docker network create --attachable coolify && sudo tee {at}/docker-compose.yml >/dev/null", self.COOLIFY[self.behind])
        if self.behind == "traefik":
            # Traefik asks no public authority for a name it already has a certificate for.
            self.authority()
            s.ok(f"sudo cp /etc/ssl/sentinel/fullchain.pem /etc/ssl/sentinel/privkey.pem {at}/certs/ && sudo tee {at}/dynamic/certs.yaml >/dev/null",
                 "tls:\n  certificates:\n    - certFile: /traefik/certs/fullchain.pem\n      keyFile: /traefik/certs/privkey.pem\n")
            labels = ["traefik.enable=true", "traefik.http.routers.old.rule=Host(`old.example.com`)", "traefik.http.routers.old.entryPoints=https", "traefik.http.routers.old.tls=true"]
        else:
            s.ok(f"sudo tee {at}/dynamic/Caddyfile >/dev/null", "import /dynamic/*.caddy")
            labels = ["caddy=old.example.com", "caddy.reverse_proxy={{upstreams 80}}"]
        self.restart_proxy()
        # What such a machine often has already: a person or a program called like us, and something on the usual port.
        s.ok("sudo useradd --create-home sentinel; sudo docker run -d --name other --restart unless-stopped -p 3000:80 nginx:alpine 2>&1", timeout=900)
        # An application of the owner's, on the network Coolify gives it.
        s.ok("sudo docker run -d --name app --restart unless-stopped --network coolify " + " ".join(f"--label {shlex.quote(label)}" for label in labels)
             + " nginx:alpine sh -c 'echo the old site >/usr/share/nginx/html/index.html; exec nginx -g \"daemon off;\"' 2>&1", timeout=900)
        if self.behind == "caddy":
            self.retry(lambda: s.ok(f"sudo mkdir -p /etc/ssl/sentinel && sudo cp {at}/data/caddy/pki/authorities/local/root.crt /etc/ssl/sentinel/ca.pem"))

        def serves():
            if not self.old_site():
                raise Failed("no answer yet")
            return s.ok("sudo ss -Hltnp 'sport = :80 or sport = :443'")

        self.show("Coolify's proxy serves an application on ports 80 and 443", True, self.retry(serves))

    def page(self, name: str) -> list[str]:
        """The commands of a page, block by block."""
        text = (Path("/repo/docs") / name).read_text()
        return [textwrap.dedent(block) for block in re.findall(r"^ *```sh\n(.*?)^ *```$", text, re.S | re.M)]

    def behind_coolify(self, text: str):
        s, at = self.server, self.proxy_dir()
        self.show("the installer says what the proxy needs", "/etc/sentinel/proxy" in text and "Coolify" in text, text)
        _, network, connect, load, firewall, _ = self.page("coolify.md")
        # Somebody uses the application all the while.
        s.ok("sudo cat /etc/ssl/sentinel/ca.pem >/tmp/ca.pem; nohup sh -c 'touch /tmp/visit; while [ -e /tmp/visit ]; do curl -s -m 2 -o /dev/null -w \"%{http_code}\\n\" --cacert /tmp/ca.pem "
             "--resolve old.example.com:443:127.0.0.1 https://old.example.com/; sleep 0.05; done' >/tmp/visits 2>&1 </dev/null &")
        born = "sudo docker inspect -f '{{.Id}} {{.State.StartedAt}}' coolify-proxy app"
        before = s.ok(born)
        self.show("the network and the way to it", True, s.ok("set -e\n" + network))
        s.ok("set -e\n" + connect)
        compose = self.COOLIFY[self.behind]
        compose = compose.replace("    networks:\n      - coolify\n", "    networks:\n      - coolify\n      - sentinel\n")
        compose = compose.replace("networks:\n  coolify:\n    external: true\n", "networks:\n  coolify:\n    external: true\n  sentinel:\n    external: true\n", 1)
        s.ok(f"sudo tee {at}/docker-compose.yml >/dev/null", compose)
        name = "sentinel.yaml" if self.behind == "traefik" else "sentinel.caddy"
        s.ok(f"sudo cp /etc/sentinel/proxy/coolify/{name} {at}/dynamic/{name}")
        if self.behind == "caddy":
            s.ok("set -e\n" + load)
        s.ok("set -e\n" + firewall)
        time.sleep(5)
        visits = s.ok("rm /tmp/visit; sleep 3; sort /tmp/visits | uniq -c").split()
        same = before == s.ok(born)
        self.show("no container is restarted, and nobody at the application notices", same and visits[1::2] == ["200"] and int(visits[0]) > 50, f"the same containers: {same}; answers {visits}")
        self.ca = s.ok("sudo cat /etc/ssl/sentinel/ca.pem")
        self.show("the application is still there", self.retry(lambda: self.old_site() or 1 / 0), "https://old.example.com/ answers as before")

    def outside(self, port: int) -> str:
        """What a machine on the internet gets from a port."""
        try:
            with socket.create_connection(("127.0.0.1", port), 5) as c:
                c.settimeout(5)
                c.sendall(b"GET /api/v1/ready HTTP/1.0\r\n\r\n")
                return repr(c.recv(100)) if c.recv(1, socket.MSG_PEEK) else "nothing"
        except OSError as error:
            return type(error).__name__

    def coolify(self):
        if not self.behind:
            return
        a, s = self.api, self.server
        ask = "timeout 4 wget -T 3 -q -O /dev/null http://{}:{}{}"
        paths = {7080: "/api/v1/ready", 7081: "/setup"}
        for port, path in paths.items():
            code, text = s.run(f"sudo docker exec coolify-proxy {ask.format('172.30.71.1', port, path)}")
            self.show(f"the proxy reaches port {port}", code == 0, text or "answered")
        # A neighbour on the machine's network, who sends packets for the bridge's address to the machine.
        s.ok("sudo ip netns add lan && sudo ip link add lan0 type veth peer name lan1 netns lan && sudo ip addr add 192.168.77.1/24 dev lan0 && sudo ip link set lan0 up && "
             "sudo ip -n lan addr add 192.168.77.2/24 dev lan1 && sudo ip -n lan link set lan1 up && sudo ip -n lan route add default via 192.168.77.1")
        addresses = "172.30.71.1 192.168.77.1 " + s.ok("ip -4 -o addr show scope global | awk '{sub(\"/.*\",\"\",$4); print $4}' | tr '\\n' ' '")
        for shield in ("with ufw", "without ufw"):
            if shield == "without ufw":
                s.ok("sudo ufw --force disable")
            reached = []
            for address in dict.fromkeys(addresses.split()):
                for port, path in paths.items():
                    for who, enter in (("an application's container", "sudo docker exec app"), ("a neighbour", "sudo ip netns exec lan")):
                        if s.run(f"{enter} {ask.format(address, port, path)}", quiet=True)[0] == 0:
                            reached.append(f"{who} {address}:{port}")
            strangers = {port: self.outside(port) for port in paths}
            self.show(f"nobody but the proxy reaches the controller, {shield}", not reached and not any("HTTP" in seen for seen in strangers.values()),
                      f"reached: {reached or 'nothing'} at {addresses}; from outside {strangers}")
        s.ok("sudo ufw --force enable; sudo ip netns del lan")
        self.show("what listens beyond loopback", True, s.ok("sudo ss -Hltnp | grep -vE ' (127\\.[0-9.]+(%lo)?|\\[::1\\]):'"))
        code, text = s.run(f"curl -sI -H 'Host: {NAME}' http://127.0.0.1/setup")
        self.show("HTTP leads to HTTPS", bool(re.search(rf"^HTTP/1.1 30[18].*location: https://{NAME}/setup", text, re.S | re.I)), text)
        self.stream()
        self.upload()
        self.forge()
        self.restart_proxy()
        self.retry(lambda: a.call("GET", "/api/v1/ready"))
        self.show("Coolify starts its proxy anew, and the controller is behind it", True, "ready")
        s.ok("sudo systemctl restart docker")
        self.retry(lambda: a.call("GET", "/api/v1/ready"))
        self.show("Docker starts anew, and the controller is behind it", True, s.ok("systemctl is-active sentinel-bridge@7080.socket sentinel-bridge@7081.socket"))

    def stream(self):
        """An event stream over the proxy: longer than its timeouts, and each event at once."""
        connection = http.client.HTTPSConnection(NAME, 443, context=self.api.tls, timeout=30)
        connection.request("GET", "/api/v1/events?tenant=acme", headers={"cookie": self.api.cookie})
        answer = connection.getresponse()
        began, seen, last, gap = time.monotonic(), [], time.monotonic(), 0.0
        changed = late = None
        while time.monotonic() - began < 100:
            line = answer.readline()
            now = time.monotonic()
            if not line:
                break
            gap, last = max(gap, now - last), now
            if line.startswith(b"event:"):
                seen.append(line.split(b":", 1)[1].strip().decode())
                if changed and late is None and seen[-1] == "changed":
                    late = now - changed
            if now - began > 75 and changed is None:
                changed = time.monotonic()
                self.push(self.pipeline("container", "", "echo told"), "an event")
        lasted = time.monotonic() - began
        connection.close()
        self.show("an event stream stays open and tells a change at once", answer.status == 200 and lasted >= 100 and gap < 20 and late is not None and late < 20,
                  f"open {lasted:.0f} s, longest silence {gap:.1f} s, a push told after {late} s, events {seen[:20]}")

    def upload(self):
        size, chunk = 40 << 20, 8 << 20
        content = os.urandom(size)
        begun = self.api.call("POST", "/api/v1/tenants/acme/uploads", {"len": size})
        connection = http.client.HTTPSConnection(NAME, 443, context=self.api.tls, timeout=120)
        headers = {"cookie": self.api.cookie, "origin": f"https://{NAME}", "x-sentinel-csrf": self.api.csrf, "content-type": "application/octet-stream"}
        began, statuses = time.monotonic(), []
        for offset in range(0, size, chunk):
            connection.request("PUT", f"/api/v1/uploads/{begun['upload']}?offset={offset}", content[offset:offset + chunk], headers)
            answer = connection.getresponse()
            answer.read()
            statuses.append(answer.status)
        took = time.monotonic() - began
        digest = self.api.call("POST", f"/api/v1/uploads/{begun['upload']}/commit", {})["digest"]
        connection.request("GET", f"/api/v1/tenants/acme/objects/{digest}", headers={"cookie": self.api.cookie})
        same = connection.getresponse().read() == content
        self.show("40 MiB go up in chunks of 8 MiB and come back the same", set(statuses) == {200} and same, f"{statuses}, {took:.1f} s")

    def forge(self):
        """Wrong passwords from one address that claims another one each time, until it is stopped."""
        def attempt(n):
            connection = http.client.HTTPSConnection(NAME, 443, context=self.api.tls, timeout=30)
            connection.request("POST", "/api/v1/login", json.dumps({"username": f"nobody{n}", "password": "wrong wrong wrong"}),
                               {"content-type": "application/json", "origin": f"https://{NAME}", "x-forwarded-for": f"198.51.100.{n}", "x-real-ip": f"198.51.100.{n}"})
            return connection.getresponse().status
        statuses = [attempt(n) for n in range(1, 25)]
        elsewhere = self.server.ok(f"curl -s -o /dev/null -w '%{{http_code}}' --cacert /etc/ssl/sentinel/ca.pem --resolve {NAME}:443:$(hostname -I | cut -d' ' -f1) -H 'content-type: application/json' "
                                   f"-H 'origin: https://{NAME}' -d '{{\"username\":\"nobody\",\"password\":\"wrong wrong wrong\"}}' https://{NAME}/api/v1/login".replace("curl", "sudo curl", 1))
        self.show("a client cannot claim another address, and another client is not held up by it", 429 in statuses and statuses[0] != 429 and elsewhere != "429",
                  f"from one address {statuses}; from another one {elsewhere}")

    def behind_caddy(self):
        s = self.server
        # A public authority gives no certificate here, so Caddy signs with its own; the machines trust it as they would a public one.
        s.ok("sudo sed -i '1i {\\n\\tlocal_certs\\n}' /etc/caddy/Caddyfile && sudo systemctl restart caddy")
        find = "sudo sh -c 'cat $(find / /var -xdev -path \"*pki/authorities/local/root.crt\" 2>/dev/null | head -1)'"
        for _ in range(60 * self.slow):
            self.ca = s.run(find, quiet=True)[1]
            if "BEGIN CERTIFICATE" in self.ca:
                break
            time.sleep(1)
        else:
            raise Failed("Caddy made no authority")

    def behind_nginx(self, text: str):
        s = self.server
        self.show("the installer says what the proxy needs", "/etc/sentinel/proxy" in text, text)
        s.ok("[ ! -e /sys/fs/selinux/enforce ] || sudo setsebool -P httpd_can_network_connect on")
        self.show("nginx takes the file of the installer", *(lambda ran: (ran[0] == 0, ran[1]))(
            s.run("sudo cp /etc/sentinel/proxy/nginx.conf /etc/nginx/conf.d/sentinel.conf && sudo nginx -t && sudo systemctl reload nginx")))
        self.show("the old site is still there", self.old_site(), "https://old.example.com/ answers as before")
        self.ca = s.ok("sudo cat /etc/ssl/sentinel/ca.pem")

    def lap(self, what: str):
        self.minutes[what] = round((time.monotonic() - self.clock) / 60, 2)
        say(f"clock: {what} after {self.minutes[what]} min")

    def refused(self, command: str) -> tuple[bool, str]:
        code, text = self.server.run(command)
        left = [line for line in self.left(self.server) if "sentinel" in line]
        return code == 2 and "Install it and run the same command again" in text and not left, f"exit {code}: {text}"

    def install_server(self):
        s = self.server
        page = Path("/repo/docs/onboarding.md").read_text()
        unpack, install = re.search(r"```sh\n(tar .*)\n(sudo .*)\n```", page).groups()
        s.ok(re.sub(r"tar -xzf \S+", f"tar -xzf {self.archive}", unpack))
        if self.args.proxy == "nginx":
            code, text = s.run(install)
            self.show("--caddy is refused where another server has its ports", code == 2 and "0.0.0.0:80 cannot be used" in text, text)
            install = install.replace(" --caddy", "")
        elif self.behind:
            install = self.page("coolify.md")[0]
            s.ok("sudo DEBIAN_FRONTEND=noninteractive apt-get install -qq -y git libatomic1 >/dev/null 2>&1")
        else:
            self.show("a refusal names what is missing and changes nothing", *self.refused(install.replace(" --with-packages", "")))
        text = s.ok(install)
        self.show("server install", "setup " in text, text)
        self.lap("controller installed")
        if self.behind:
            self.behind_coolify(text)
        else:
            self.behind_nginx(text) if self.args.proxy == "nginx" else self.behind_caddy()
        self.api = Api(self.ca)
        for machine in (self.server, self.worker):
            machine.ok("if [ -d /usr/local/share/ca-certificates ]; then sudo tee /usr/local/share/ca-certificates/proof.crt >/dev/null && sudo update-ca-certificates; "
                       "else sudo tee /etc/pki/ca-trust/source/anchors/proof.crt >/dev/null && sudo update-ca-trust; fi", self.ca)
        self.clean["build-1"] = self.worker.files()
        page = self.retry(lambda: self.api.call("GET", "/setup"))
        title = re.search(r"<h1[^>]*>(.*?)</h1>", page, re.S)
        self.show("/setup answers over HTTPS", bool(title), re.sub(r"<[^>]+>", "", title[1]) if title else page[:300])
        self.services()
        token = re.search(r"^token +(\S+)", text, re.M)[1]
        # What the page sends.
        self.api.call("POST", "/api/v1/setup", {"token": token, "email": "owner@example.com", "password": PASSWORD, "registration": "invite-only",
                                                "instance_name": "Example", "organization": "acme"})
        self.set_up = int(self.server.ok("date +%s")) + 1
        self.show("setup from the page's own request", self.api.call("GET", "/api/v1/setup")["open"] is False, s.ok("sudo sentinel admin status"))
        self.lap("administrator and organization")

    def retry(self, call, limit=60):
        deadline = time.monotonic() + limit * self.slow
        while True:
            try:
                return call()
            except Exception:  # noqa: BLE001 - the last one is raised
                if time.monotonic() > deadline:
                    raise
                time.sleep(1)

    def services(self):
        s = self.server
        for unit in ("sentinel-server", "sentinel-web", *(["sentinel-bridge@7080.socket", "sentinel-bridge@7081.socket"] if self.behind else [self.args.proxy])):
            state = s.ok(f"systemctl show {unit} -p ActiveState,SubState,Type,StatusText,User,NRestarts,ProtectSystem,NoNewPrivileges,UnitFileState")
            facts = dict(line.split("=", 1) for line in state.splitlines())
            wanted = {"ActiveState": "active", "UnitFileState": "enabled"}
            product = unit in ("sentinel-server", "sentinel-web")
            if product:
                wanted |= {"NRestarts": "0", "ProtectSystem": "strict", "NoNewPrivileges": "yes"}
            if unit == "sentinel-server":
                wanted |= {"Type": "notify", "User": "sentinel-server"}
            self.show(f"{unit} is active under its sandbox" if product else f"{unit} is active", all(facts.get(k) == v for k, v in wanted.items()), state)
        exposure = s.run("systemd-analyze security --no-pager sentinel-server sentinel-web")[1]
        self.show("systemd's own rating of the sandboxes", True, "; ".join(line for line in exposure.splitlines() if "exposure level" in line))
        socket_path = "/var/lib/sentinel/admin.sock"
        facts = s.ok(f"sudo stat -c '%A %U:%G' /var/lib/sentinel {socket_path}")
        code = {}
        for account in ("root", "sentinel-server", "sentinel-web", "nobody", "owner"):
            code[account] = s.run(f"sudo runuser -u {account} -- sentinel admin status")[0]
        self.show("admin.sock is for root and the service account", [a for a, c in code.items() if c == 0] == ["root", "sentinel-server"], f"{facts}; exit status by account: {code}")
        denied = s.run("sudo journalctl -k --no-pager | grep -iE 'avc: +denied|type=1326|apparmor=\"DENIED\"' | grep -E 'sentinel|caddy|nginx|node' | tail -5")[1]
        self.show("the kernel refused the services nothing", not denied.strip(), denied or "no denial in the kernel's log")

    def install_worker(self):
        a, s, w = self.api, self.server, self.worker
        remote = "ssh://git@git.example.com:2222"
        s.ok(f"sudo sentinel admin settings set source_destinations '[\"{remote}\"]'")
        a.call("POST", "/api/v1/step-up", {"method": "password", "code": PASSWORD})
        host_key = " ".join((self.work / "host.pub").read_text().split()[:2])
        a.call("POST", "/api/v1/tenants/acme/repos", {"name": "app", "source": {
            "remote": f"{remote}/home/git/app.git", "trust": f"[git.example.com]:2222 {host_key}\n",
            "credential": {"kind": "ssh", "private_key": (self.work / "deploy").read_text()}}})
        hook = a.call("POST", "/api/v1/tenants/acme/repos/app/source/hook-token")
        hooks = Path("/home/git/app.git/hooks")
        shutil.copy("/repo/examples/hooks/post-receive", hooks / "post-receive")
        (hooks / "sentinel-hook.env").write_text(f"SENTINEL_INTAKE_URL={hook['url']}\nSENTINEL_HOOK_SECRET={hook['token']}\n")
        ca = Path("/usr/local/share/ca-certificates/proof.crt")
        ca.write_text(self.ca)
        sh("update-ca-certificates", stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        sh("chmod", "755", hooks / "post-receive")
        sh("chmod", "600", hooks / "sentinel-hook.env")
        sh("chown", "-R", "git:git", "/home/git")
        self.lap("repository connected")

        pools = a.call("GET", "/api/v1/admin/pools")
        pools = pools["pools"] if isinstance(pools, dict) else pools
        if not pools:
            a.call("POST", "/api/v1/admin/pools", {"name": "default", "kind": "dedicated", "tenant": "acme"})
            pools = a.call("GET", "/api/v1/admin/pools")
            pools = pools["pools"] if isinstance(pools, dict) else pools
        issued = a.call("POST", "/api/v1/admin/worker-enrollments", {"pool": pools[0]["id"], "name": "build-1", "job_network": "egress"})
        code, text = w.run(issued["command"].replace(" --with-packages", ""))
        self.show("the worker names what is missing and changes nothing", code == 2 and w.files() == self.clean["build-1"], f"exit {code}: {text}")
        code, text = w.run(issued["command"].replace("--with-packages", "--with-packages --disk 20"))
        self.show("worker from the one pasted command", code == 0 and "is ready for jobs" in text and "20 GiB for jobs" in text, text)
        if code != 0:
            raise Failed("the worker is not ready")
        self.lap("worker ready")
        size, blocks = map(int, w.ok("sudo stat -c '%s %b' /var/lib/sentinel-worker.img").split())
        self.show("the worker's disk is reserved", size == 20 << 30 and blocks * 512 >= size, f"{blocks * 512} of {size} bytes")
        state = w.ok("systemctl show sentinel-worker -p ActiveState,Type,StatusText,User,UnitFileState,NRestarts")
        self.show("sentinel-worker is active", "ActiveState=active" in state and "Type=notify" in state, state)
        self.show("the page sees the machine", True, json.dumps(a.call("GET", "/api/v1/workers?tenant=acme"))[:600])

    def commit(self, message: str):
        tree = self.work / "tree"
        sh("git", "add", "--all", cwd=tree)
        sh("git", "-c", "user.name=proof", "-c", "user.email=proof@example.invalid", "commit", "--quiet", "--allow-empty", "-m", message, cwd=tree)

    def push(self, pipeline: str, message: str) -> str:
        """Commits a pipeline and pushes it, and returns the run that follows."""
        before = {run["id"] for run in self.runs()}
        tree = self.work / "tree"
        env = os.environ | {"GIT_SSH_COMMAND": f"ssh -q -i {self.work / 'deploy'} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"}
        (tree / ".sentinel.yml").write_text(pipeline)
        self.commit(message)
        pushed = sh("git", "push", "ssh://git@127.0.0.1:2222/home/git/app.git", "main", cwd=tree, env=env, capture_output=True)
        with (self.record / "transcript").open("a") as f:
            f.write(f"\ngit push: {pushed.stdout}{pushed.stderr}\n")

        def new():
            for run in self.runs():
                if run["id"] not in before:
                    return run["id"]
            raise Failed(f"the push started no run: {json.dumps(self.api.call('GET', '/api/v1/tenants/acme/repos/app/deliveries'))[:1500]}")

        return self.retry(new, 40)

    def runs(self):
        return self.api.call("GET", "/api/v1/runs?repository=acme/app")["runs"]

    def wait(self, run: str, states=None, limit=900):
        ends = ("passed", "failed", "infra_failed", "timed_out", "canceled", "skipped")
        deadline = time.monotonic() + limit * self.slow
        while time.monotonic() < deadline:
            with contextlib.suppress(OSError, http.client.HTTPException, Failed):
                seen = self.api.call("GET", f"/api/v1/runs/{run}")
                state = seen["state"] if states is None else seen["jobs"][0]["state"]
                if state in (states or ends):
                    return seen
                if seen["state"] in ends:
                    break
            time.sleep(1)
        raise Failed(f"{run} did not get there: {json.dumps(self.api.call('GET', f'/api/v1/runs/{run}'))[:1500]}; queue {json.dumps(self.api.call('GET', '/api/v1/queue?tenant=acme'))[:600]}")

    def ended(self, run) -> str:
        """How a run ended, with its reason, and the end of its log."""
        failure = run["jobs"][0].get("failure") or {}
        return f"{run['state']} {run['jobs'][0].get('failure_class') or ''} {failure.get('message') or ''}; log: {self.log(run)[-400:]}"

    def log(self, run) -> str:
        page = self.api.call("GET", f"/api/v1/attempts/{run['jobs'][0]['attempt']}/logs")
        return "".join(str(frame.get("text", "")) for frame in page["frames"])

    def job(self):
        page = (Path("/repo/docs/onboarding.md")).read_text()
        pipeline = re.search(r"```yaml\n(schema: 1.*?)```", page, re.S)[1]
        self.server.put(self.write("page.yml", pipeline), "page.yml")
        code, text = self.server.run("sentinel pipeline validate page.yml")
        self.show("the pipeline of the page is valid", code == 0, text)
        offered = self.api.call("GET", "/api/v1/tenants/acme/repos/app/pipeline")
        starter = offered["starters"][0]
        self.show("the repository's page offers a pipeline and knows of the network", starter["id"] == "rust" and offered["network"] is True,
                  f"network {offered['network']}; {starter['because']}; {starter['text']}")
        text = starter["text"].replace("image: ", f"image: {self.args.images}/", 1)
        run = self.wait(self.push(text, "the pipeline the page offers"), limit=1800)
        self.lap("first green run" if run["state"] == "passed" else f"first run {run['state']}")
        self.show(f"the offered pipeline tests {PROJECT[0]} {PROJECT[1]}", run["state"] == "passed", self.ended(run))

    def write(self, name: str, text: str) -> Path:
        path = self.work / name
        path.write_text(text)
        return path

    PIPELINE = "schema: 1\non: [push]\njobs:\n  test:\n    image: docker.io/library/busybox:1\n    runs_on: {{isolation: {}{}}}\n    steps:\n      - id: say\n        run: {}\n"

    EGRESS = ", labels: [egress]"

    def pipeline(self, isolation: str, labels: str, command: str) -> str:
        return self.PIPELINE.format(isolation, labels, command).replace("docker.io/library", self.args.images)

    def quick(self, isolation="container", command="uname -r && echo it ran", labels=""):
        return self.wait(self.push(self.pipeline(isolation, labels, command).replace("    steps:", self.SMALL + "    steps:"), command))

    def beside_job(self, labels: str, first: str):
        services = f"    services:\n      web: {{image: {self.args.images}/busybox:1, command: httpd -f -p 8080, ready: nc -z localhost 8080}}\n    steps:"
        run = self.wait(self.push(self.pipeline("container", labels, f"{first}nc -z web 8080 && echo reached the service").replace("    steps:", services), "a service"))
        self.show(f"a job with a service, {'with' if labels else 'without'} the network", run["state"] == "passed", self.ended(run))

    def network(self):
        w = self.worker
        reach = "wget -q -O /dev/null https://index.crates.io/config.json"
        kinds = ["container"] + (["microvm"] if w.run("test -c /dev/kvm")[0] == 0 else [])
        for kind in kinds:
            run = self.quick(kind, f"{reach} && echo reached", self.EGRESS)
            self.show(f"a job with the network, in a {kind}", run["state"] == "passed", self.ended(run))
        if not self.before:
            # Distributions only recommend it, so many machines with Podman lack it.
            w.ok("if command -v dpkg >/dev/null; then sudo apt-get remove --yes catatonit; else sudo rpm --erase --nodeps catatonit; fi")
        self.beside_job(self.EGRESS, f"{reach} && ")
        text = w.ok("sudo sentinel-worker job-network none")
        self.show("the owner takes the network away", "from \"egress\" to \"none\"" in text and "have no network" in text, text)
        for kind in kinds:
            run = self.quick(kind, f"if {reach}; then exit 1; fi; echo cut off")
            self.show(f"a job without the network, in a {kind}", run["state"] == "passed", self.ended(run))
        self.beside_job("", "")
        waits = self.push(self.pipeline("container", self.EGRESS, f"{reach} && echo reached"), "waits")
        time.sleep(5)
        queue = json.dumps(self.api.call("GET", "/api/v1/queue?tenant=acme"))
        self.show("a job that wants the network waits, and the queue says why", waits in queue and "label_missing" in queue, queue)
        text = w.ok("sudo sentinel-worker job-network egress --with-packages")
        run = self.wait(waits)
        self.show("the owner allows it, and the job runs", run["state"] == "passed", f"{text}; {self.ended(run)}")

    def microvm(self):
        code, text = self.worker.run("ls -l /dev/kvm; sudo /opt/sentinel-worker/current/sentinel worker --check --config /etc/sentinel-worker/worker.toml")
        if self.worker.run("test -c /dev/kvm")[0] != 0:
            self.show("no microVM here: the machine has no /dev/kvm (nested virtualization)", True, text)
            return
        run = self.quick("microvm")
        inside, outside = self.log(run), self.worker.ok("uname -r")
        self.show("a job in a microVM", run["state"] == "passed" and outside.strip() not in inside, f"{run['state']}; kernel and output in the job: {inside}; kernel of the machine: {outside}")
        for again in (False, True):
            job = self.pipeline("microvm", "", "echo began; sleep 20; echo ended").replace("    steps:", self.SMALL + ("    repeatable: true\n" if again else "") + "    steps:")
            run = self.push(job, "its machine is killed")
            self.wait(run, ("running",))
            time.sleep(3)
            self.worker.ok("sudo pkill -KILL -x vmm")
            ended = self.wait(run)
            told = self.ended(ended)
            self.show(f"a microVM that is killed{', of a job that may run twice' if again else ''}", ended["state"] == "passed" if again else ended["state"] == "infra_failed" and "killed from outside" in told, told)

    def selinux(self):
        """What one job can use of another's where SELinux is on, and what it could reach out of its container."""
        w = self.worker
        if w.run("[ -e /sys/fs/selinux/enforce ]")[0] != 0:
            return
        cache = "    cache:\n      - {name: labels, class: downloads, key: labels, paths: [/cache/labels]}\n    steps:"
        command = "cat /proc/self/attr/current && echo && for label in $(ls /cache/labels); do cat /cache/labels/$label || exit 1; done && date +%s >/cache/labels/$(date +%s) && echo of the job >mine && sleep SECONDS"
        run = lambda seconds: self.push(self.pipeline("container", "", command.replace("SECONDS", str(seconds))).replace("    steps:", cache), "labels")
        first, second = (self.wait(run(1)) for _ in range(2))
        level = re.findall(r"container_t:(s0:c[\dc.,]+)", self.log(first) + self.log(second))
        self.show("jobs of one organization have the same categories and read each other's cache",
                  first["state"] == second["state"] == "passed" and len(level) == 2 and level[0] == level[1] and re.search(r"\b\d{10}\b", self.log(second)) is not None, f"{self.ended(first)}; {self.ended(second)}")
        running = run(60)
        self.wait(running, ("running",))
        data = "/var/lib/sentinel-worker"
        mine = self.retry(lambda: w.ok(f"sudo find {data} -path '*/workspaces/*' -name mine | grep .").strip(), 30).removeprefix(data)

        def reads(categories: str, path: str) -> bool:
            """Whether a container with everything of the worker's account in it, and only SELinux in its way, reads the file."""
            return w.run(f"""cd / && as="sudo -H -u sentinel-worker XDG_RUNTIME_DIR=/run/user/$(id -u sentinel-worker) podman --transient-store"
$as run --rm --pull never --network none --security-opt label=level:{categories} --volume {data}:/d:ro $($as images --quiet | head -n 1) cat /d{path}""")[0] == 0

        stored = w.ok(f"sudo find {data} -path '*/cache/*/payload/*' -type f | grep .").splitlines()[0].removeprefix(data)
        labels = w.ok(f"sudo ls -dZ {data}/workspaces {data}{Path(mine).parent} {data}{mine} {data}{stored}; rpm -q container-selinux selinux-policy; findmnt -no OPTIONS {data}")
        other = "s0:c1,c2" if level[0] != "s0:c1,c2" else "s0:c1,c3"
        # They lie outside the data directory, and only root gets as far as to list them.
        steps = w.ok("sudo sh -c 'ls -dZ /run/user/*/sentinel-*/step-delivery/*'")
        self.show("the files of the job's steps have the categories of its organization", all(f":container_file_t:{level[0]} " in line for line in steps.strip().splitlines()), steps)
        self.show("a container of the same organization reads the job's files and its cache, one of another does not",
                  all(reads(level[0], path) and not reads(other, path) for path in (mine, stored)), labels)
        self.show("no container reads the worker's own files", not any(reads(level[0], path) for path in ("/worker.key", "/registry-auth/anonymous.json")),
                  w.ok(f"sudo ls -lZ {data} {data}/registry-auth"))
        self.wait(running)

    def restart(self):
        """The controller stops and starts in order while a job runs, as an upgrade of a library makes it."""
        count = json.dumps("for n in $(seq 60); do echo line $n of 60; sleep 1; done")
        for kind in self.kinds():
            run = self.push(self.pipeline(kind, "", count).replace("    steps:", self.SMALL + "    steps:"), f"a restart beside it, {kind}")
            self.wait(run, ("running",))
            before = self.retry(lambda: self.beginning(run), 60)
            began = time.monotonic()
            self.server.ok("sudo systemctl restart sentinel-server")
            took = time.monotonic() - began
            ended = self.wait(run, limit=180)
            job, lines = ended["jobs"][0], re.findall(r"line (\d+) of 60", self.log(ended))
            self.show(f"a job goes on while the controller restarts, and no line of it is lost, {kind}",
                      ended["state"] == "passed" and lines == [str(n) for n in range(1, 61)] and job["attempt"] == before["attempt"],
                      f"restarted in {took:.0f} s; {ended['state']}; {len(lines)} lines, {len(set(lines))} different; the same attempt: {job['attempt'] == before['attempt']}")

    def beginning(self, run: str):
        """The job of a run that has written its first lines and has more to write."""
        seen = self.api.call("GET", f"/api/v1/runs/{run}")
        if seen["jobs"][0]["state"] != "running" or "line 3 of" not in self.log(seen):
            raise Failed(f"{run} is {seen['state']} and has not written yet")
        return seen["jobs"][0]

    def reboot(self):
        s, w = self.server, self.worker
        finished = self.quick()
        self.show("a job in a container", finished["state"] == "passed", self.ended(finished))
        long = self.push(self.pipeline("container", "", "sleep 45 && echo slept"), "long")
        self.wait(long, ("running",))
        before = {m.name: m.boot_id() for m in (s, w)}
        for m in (s, w):
            m.run("sudo systemctl reboot", timeout=30)
        for m in (s, w):
            m.up(before[m.name])
        began = time.monotonic()
        self.retry(lambda: self.api.call("GET", "/api/v1/ready"), 120)
        self.show("the controller comes back by itself", True, f"ready {time.monotonic() - began:.0f} s after both let their owner in")

        def ready():
            text = w.ok("systemctl show sentinel-worker -p ActiveState,StatusText")
            if "ActiveState=active" not in text or "connected to" not in text:
                raise Failed(text)
            return text

        self.show("the worker comes back by itself", True, self.retry(ready, 120))
        kept = self.api.call("GET", f"/api/v1/runs/{finished['id']}")
        self.show("a finished run is as it was", kept["state"] == "passed" and kept["finished_ms"] == finished["finished_ms"], f"{kept['state']}, finished_ms unchanged; log: {self.log(kept)}")
        cut = self.wait(long)
        attempts = cut["jobs"][0]
        truthful = (cut["state"] == "passed" and "slept" in self.log(cut)) or cut["state"] == "infra_failed"
        self.show("the job the reboot cut off is not green unless it ran", truthful, f"{cut['state']}, fence {attempts['fence']}, class {attempts.get('failure_class')}; log: {self.log(cut)}")
        again = self.quick()
        self.show("a job after the reboot", again["state"] == "passed", self.ended(again))

    TEN = 10
    # Nobody asks a registry what this is.
    PINNED = "busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662"

    def ten(self, message: str) -> str:
        """Ten jobs at once that do not end by themselves, each with files in its workspace and a service with some in its container."""
        # What is left of a job is found by its sleep.
        job = ("{image: IMAGE, runs_on: {isolation: container}, resources: {cpu: '0.25', memory: 128MiB, disk: 1GiB}, "
               "services: {web: {image: IMAGE, command: [sh, -c, 'dd if=/dev/urandom of=/filled bs=1M count=40; exec sleep 98765'], ready: test -s /filled}}, "
               "steps: [{id: say, run: 'dd if=/dev/urandom of=here bs=1M count=10; echo filled; exec sleep 98765'}]}").replace("IMAGE", f"{self.args.images}/{self.PINNED}")
        run = self.push("schema: 1\non: [push]\njobs:\n" + "".join(f"  job{n}: {job}\n" for n in range(self.TEN)), message)

        def all_run():
            jobs = self.api.call("GET", f"/api/v1/runs/{run}")["jobs"]
            states = {job["state"] for job in jobs}
            if not states <= {"blocked", "queued", "leased", "preparing", "running"}:
                return f"{states}; {self.log({'jobs': jobs})}"
            if states != {"running"} or self.asleep() != 2 * self.TEN:
                raise Failed(f"{states}, {self.asleep()} asleep")

        if ended := self.retry(all_run, 90):
            raise Failed(ended)
        return run

    def asleep(self) -> int:
        return int(self.worker.run("pgrep -cxf 'sleep 98765'", quiet=True)[1].strip() or 0)

    # Podman as the worker calls it, and with an option after it as it was called before.
    PODMAN = ("sudo setpriv --reuid=sentinel-worker --regid=sentinel-worker --init-groups env -C / HOME=/var/lib/sentinel-worker "
              "XDG_RUNTIME_DIR=/run/user/$(id -u sentinel-worker) podman --transient-store")

    def stored(self) -> dict:
        """What Podman has on the disk and in memory, in numbers, and which layers belong to images."""
        w = self.worker
        graph, run = w.ok(f"{self.PODMAN} info --format '{{{{.Store.GraphRoot}}}} {{{{.Store.RunRoot}}}}'").split()
        text = w.ok(f"sudo sh -c 'ls {graph}/overlay | grep -cE \"^[0-9a-f]{{64}}$\"; ls {graph}/overlay/l | wc -l; ls {graph}/overlay-containers | grep -cE \"^[0-9a-f]{{64}}$\"; "
                    f"du -sxm {graph} | cut -f1; du -sk {run} | cut -f1; ls {graph}/db.sql 2>/dev/null | wc -l; stat -f -c %T {run}; "
                    f"grep -oE \"\\\"id\\\":\\\"[0-9a-f]{{64}}\" {graph}/overlay-layers/layers.json | sort | sha256sum | cut -c1-12'")
        names = ("layers", "links", "containers", "disk_mib", "memory_kib", "database_on_disk", "memory_is", "image_layers")
        return dict(zip(names, (int(v) if v.isdigit() else v for v in text.split()), strict=True))

    def connected(self):
        text = self.worker.ok("systemctl show sentinel-worker -p ActiveState,StatusText")
        if "ActiveState=active" not in text or "connected to" not in text:
            raise Failed(text)

    def cut_off(self, run: str) -> tuple[bool, str]:
        """Whether every job of a run ended without a verdict of its own, after one attempt, and nothing of it still runs."""
        jobs = self.wait(run)["jobs"]
        ends = {(job["state"], job["fence"]) for job in jobs}
        left = self.asleep()
        return ends == {("infra_failed", 1)} and not left, f"{ends}, {left} processes left"

    def killed(self):
        """A worker that is killed with ten jobs running, and the next build in its place."""
        w = self.worker
        w.ok("sudo mkdir -p /run/systemd/system/sentinel-worker.service.d && printf '[Service]\\nRestart=no\\n' | sudo tee /run/systemd/system/sentinel-worker.service.d/no.conf && sudo systemctl daemon-reload")
        run = self.ten("a killed worker's update")
        seen = lambda option: w.ok(f"{self.PODMAN} {option} ps -aq").split()
        before = {"on disk": len(seen("--transient-store=false")), "in memory": len(seen(""))}
        w.ok("sudo systemctl kill -s KILL sentinel-worker; sleep 2")
        alive = self.asleep()
        w.ok("sudo rm -r /run/systemd/system/sentinel-worker.service.d && sudo systemctl daemon-reload")
        text = w.ok("sudo sentinel-worker upgrade", timeout=900)
        self.retry(self.connected, 120)
        good, facts = self.cut_off(run)
        state = self.stored()
        # The first of these makes a new database on the disk.
        after = {"on disk": len(seen("--transient-store=false")), "in memory": len(seen(""))}
        self.show("the next build ends and removes what a killed worker left running", good and alive >= self.TEN and not any(after.values()) and state["containers"] == 0 and not state["database_on_disk"],
                  f"containers before {before}, {alive} processes outlived the worker; after {after}; {facts}; {state}; {text}")
        ran = self.quick()
        self.show("a job after that", ran["state"] == "passed", self.ended(ran))
        w.ok("sudo sentinel-worker rollback")
        self.retry(self.connected, 120)

    def power(self):
        """The reset button with ten jobs running, some times over, and a runtime directory without room."""
        w = self.worker
        pinned = lambda command: self.pipeline("container", "", command).replace("busybox:1", self.PINNED)
        # On a disk this small the snapshots of earlier microVMs fill the images' budget, and then a start removes images.
        w.ok("sudo find /var/lib/sentinel-worker/microvm/snapshots -mindepth 1 -delete || true")
        # Podman 4 makes an image of its own for the first pod.
        self.beside_job("", "")
        self.wait(self.push(pinned("echo here"), "brings the image"))
        first = self.stored()
        self.show("containers are kept in memory, images on the disk", first["memory_is"] == "tmpfs" and first["containers"] == 0, f"{first}; {w.ok('podman --version; df -m --output=size,itotal /run/user/$(id -u sentinel-worker) | tail -n 1')}")
        for n in range(1, 4):
            run = self.ten(f"power goes, {n}")
            busy = self.stored()
            if n == 1:
                names = w.ok("sudo sentinel-worker podman ps --format '{{.Names}}'").split()
                self.show("an administrator sees the containers of the jobs", len(names) >= 2 * self.TEN, f"{len(names)}: {names[:3]}")
            boot = w.boot_id()
            w.power("system_reset")
            w.up(boot)
            self.retry(self.connected, 180)
            good, facts = self.cut_off(run)
            state = self.stored()
            same = all(state[key] == first[key] for key in ("layers", "links", "containers", "image_layers"))
            # An image that was just pulled goes with all its layers, and the next jobs run only if they get a whole one.
            # One that the disk had before that stays. Podman makes the short link of a layer again when it is missing.
            older = not state["containers"] and state["links"] <= state["layers"] < first["layers"]
            self.show(f"round {n}: power lost under ten jobs leaves nothing of them on the disk", good and (same or older), f"{facts}; with the jobs {busy}; after the start {state}")
            if not same:
                told = w.run("sudo journalctl -b --no-pager -o cat -u sentinel-worker | grep unwritten_images_removed")[1]
                self.show(f"round {n}: the worker names the images it removed", "/busybox@sha256:" in told, told)
        ran = self.wait(self.push(pinned("echo it ran"), "after the last round"))
        self.show("a job after that", ran["state"] == "passed", self.ended(ran))

        def without_registry(after: str):
            w.ok("sudo cp /etc/hosts /etc/hosts.kept && echo '0.0.0.0 registry-1.docker.io auth.docker.io' | sudo tee -a /etc/hosts")
            began = time.monotonic()
            ran = self.wait(self.push(pinned("echo it ran"), f"without the registry after {after}"))
            took = time.monotonic() - began
            w.ok("sudo mv /etc/hosts.kept /etc/hosts")
            self.show(f"after {after} the image is still there without its registry, and the job waits for nothing", ran["state"] == "passed" and took < 60 * self.slow, f"{took:.0f} s; {self.ended(ran)}")

        w.ok("sudo systemctl restart sentinel-worker")
        self.retry(self.connected, 180)
        without_registry("a restart of the worker")
        # What the time does: the kernel writes the image, and the worker forgets that it was new.
        w.ok(f"sudo find $({self.PODMAN} info --format '{{{{.Store.GraphRoot}}}}')/sentinel-unwritten -type f -delete; sync")
        boot = w.boot_id()
        w.power("system_reset")
        w.up(boot)
        self.retry(self.connected, 180)
        without_registry("a power cut that came long after the pull")
        by_hand, mine = "sudo sentinel-worker podman", "localhost/by-hand:1"
        w.ok(f"set -e; {by_hand} tag $({by_hand} images --quiet {self.args.images}/busybox | head -n 1) {mine}; {by_hand} save {mine} >by-hand.tar; {by_hand} rmi --all --force; sync; {by_hand} load <by-hand.tar")
        boot = w.boot_id()
        w.power("system_reset")
        w.up(boot)
        self.retry(self.connected, 180)
        code, text = w.run(f"{by_hand} run --rm --network=none {mine} echo whole")
        self.show("an image loaded by hand survives a power cut that comes at once", code == 0 and "whole" in text, text)

        runtime = "/run/user/$(id -u sentinel-worker)"
        w.run(f"sudo dd if=/dev/zero of={runtime}/fill bs=64k; df -k {runtime} | tail -n 1")
        full = self.push(self.pipeline("container", "", "echo it ran"), "no room in memory")
        time.sleep(30)
        states = [job["state"] for job in self.api.call("GET", f"/api/v1/runs/{full}")["jobs"]]
        w.ok(f"sudo rm {runtime}/fill")
        full = self.wait(full)
        ran = self.quick()
        self.show("a runtime directory without room fails no later job, and is not green unless the job ran",
                  ran["state"] == "passed" and (full["state"] == "infra_failed" or "it ran" in self.log(full)), f"meanwhile {states}; {self.ended(full)}; then {self.ended(ran)}; {self.stored()}")

    def unpack(self, name: str):
        archive = next((Path("/data") / name).glob("*-linux-server.tar.gz"))
        self.server.put(archive, archive.name)
        self.server.ok(f"rm -rf {name} && mkdir {name} && tar -xzf {archive.name} -C {name} --strip-components=1 && sync")

    def release(self) -> str:
        return self.server.ok("readlink /opt/sentinel/current").strip().rsplit("/", 1)[-1]

    def schema(self) -> str:
        text = self.server.run("sudo runuser -u sentinel-server -- /opt/sentinel/current/bin/sentinel admin upgrade check --data-dir /var/lib/sentinel")[1]
        return re.search(r'"schema":(\{[^}]*\})', text)[1]

    def intact(self, run: str) -> bool:
        def look():
            return self.api.call("GET", f"/api/v1/runs/{run}")["state"] == "passed"

        return self.retry(look, 120)

    # Every process of the worker's account and its subordinate ids, by name and control group, while something runs.
    WATCH = """import os, sys, time
uid, first = int(sys.argv[1]), int(sys.argv[2])
seen = set()
open("/tmp/watch", "w").close()
while os.path.exists("/tmp/watch"):
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            owner, name = os.stat("/proc/" + pid).st_uid, open("/proc/" + pid + "/comm").read().strip()
            if owner == uid or first <= owner < first + 65536 or name in ("newuidmap", "newgidmap", "firecracker"):
                seen.add((name, open("/proc/" + pid + "/cgroup").read().strip().removeprefix("0::")))
        except OSError:
            pass
    time.sleep(0.02)
for name, group in sorted(seen):
    print(name, group, sep="\\t")
"""

    BURN = "for i in 1 2 3 4; do timeout 20 yes >/dev/null & done; wait; echo burned"
    SMALL = "    resources: {cpu: 1, memory: 1GiB, disk: 3GiB}\n"

    def watched(self, work):
        """Runs jobs and shows where the processes of the worker's account were meanwhile."""
        w, runs = self.worker, []
        w.ok("cat >watch.py", self.WATCH)
        first = w.ok("sed -n 's/^sentinel-worker:\\([0-9]*\\):.*/\\1/p' /etc/subuid").strip()
        for what, kind, labels, more, command in work:
            w.ok(f"nohup sudo python3 watch.py $(id -u sentinel-worker) {first} >watched 2>&1 </dev/null & until [ -e /tmp/watch ]; do sleep 0.1; done")
            run = self.wait(self.push(self.pipeline(kind, labels, command).replace("    steps:", more + "    steps:"), what))
            time.sleep(3)
            seen = [line.split("\t") for line in w.ok("sudo rm /tmp/watch; sleep 1; cat watched").splitlines()]
            with (self.record / "slice").open("a") as f:
                f.writelines(f"{what}\t{name}\t{group}\n" for name, group in seen)
            outside = sorted({f"{name} in {group}" for name, group in seen if self.slice and not group.startswith(self.slice + "/")})
            self.show(f"everything of {what} is in the worker's slice" if self.slice else f"a job with {what}", run["state"] == "passed" and not outside and len(seen) > 3,
                      f"outside: {outside or 'nothing'}; inside: {', '.join(sorted({name for name, _ in seen}))}; {self.ended(run)}")
            runs.append(run)
        return runs

    STATES = """p=$(systemctl show -p MainPID --value sentinel-worker); u=$(id -u sentinel-worker)
for t in /proc/$p/task/*; do echo "$(cat $t/comm) $(cut -d')' -f2 $t/stat | cut -c2-3) $(sudo cat $t/wchan) $(sudo head -n 1 $t/syscall)"; done | sort | uniq -c
for t in /proc/[0-9]*/task/*; do s=$(cut -d')' -f2 $t/stat 2>/dev/null | cut -c2); [ "$s" != D ] || { echo "== D: $t $(cat $t/comm)"; sudo cat $t/stack; }; done
for t in /proc/$p/task/*; do case $(cat $t/comm) in sentinel-att*|sentinel-wipe*|att*) echo "== $(cat $t/comm)"; sudo cat $t/stack;; esac; done
sudo dmesg | grep -iE 'hung|blocked for|oom|loop' | tail -n 20
cd /sys/fs/cgroup/user.slice/user-$u.slice && echo "max $(cat memory.max) now $(cat memory.current)" && cat memory.events memory.pressure io.pressure && grep -E '^(anon|file|shmem|file_dirty|file_writeback|slab|unevictable) ' memory.stat
sudo losetup -l; df -h / /var/lib/sentinel-worker; sudo ls -la /var/lib/sentinel-worker/open /var/lib/sentinel-worker/sealed; sudo ls -l /proc/$p/fd | grep -v socket | tail -n 40
ps -eo pid,ppid,user,etimes,stat,wchan:24,args --forest | grep -v ' \\[' | cut -c1-200 | tail -n 60
sudo journalctl -u sentinel-worker -n 40 --no-pager"""

    # Where the worker's jobs are and what each control group used in ten seconds, in processors.
    TREE = r"""import os, sys, time
uid, first = int(sys.argv[1]), int(sys.argv[2])
top = f"/sys/fs/cgroup/user.slice/user-{uid}.slice"
def usage():
    found = {}
    for path, _, _ in os.walk(top):
        try:
            found[path[len(top):] or "/"] = int(open(path + "/cpu.stat").readline().split()[1])
        except OSError:
            pass
    return found
before, began = usage(), time.monotonic()
time.sleep(10)
after, took = usage(), time.monotonic() - began
print("all", round((after["/"] - before["/"]) / took / 1e6, 2))
groups = {}
for pid in filter(str.isdigit, os.listdir("/proc")):
    try:
        owner = os.stat("/proc/" + pid).st_uid
        if owner == uid or first <= owner < first + 65536:
            group = open("/proc/" + pid + "/cgroup").read().strip().removeprefix("0::")
            groups.setdefault(group, []).append(open("/proc/" + pid + "/comm").read().strip())
    except OSError:
        pass
for path in sorted(after):
    names = groups.pop("/user.slice/user-%d.slice%s" % (uid, path.rstrip("/")), [])
    limits = ""
    if "libpod" in path:
        limits = " ".join(name + "=" + open(top + path + "/" + name).read().strip().replace(" ", "/") for name in ("cpu.max", "memory.max", "pids.max") if os.path.exists(top + path + "/" + name))
    if names or limits:
        print("group", path, round((after[path] - before.get(path, after[path])) / took / 1e6, 2), limits, ",".join(sorted(names)))
for path, names in groups.items():
    print("elsewhere", path, ",".join(names))
"""

    def left_of_jobs(self) -> str:
        """What of containers is there when no job runs."""
        return self.worker.ok("""u=$(id -u sentinel-worker)
ps -eo user:20,comm | grep -E 'conmon|crun|pasta|podman' | grep -v podman-pause || true
sudo find /sys/fs/cgroup/user.slice/user-$u.slice -type d -name '*libpod*'
sudo ls /var/lib/sentinel-worker/workspaces""")

    def together(self):
        """A job with two services on the systemd manager: what holds them, and what is left of them."""
        w, image = self.worker, self.args.images
        first = w.ok("sed -n 's/^sentinel-worker:\\([0-9]*\\):.*/\\1/p' /etc/subuid").strip()
        w.ok("cat >tree.py", self.TREE)

        def job(command: str, second: str, resources="{cpu: 1, memory: 512MiB, disk: 1GiB}"):
            more = f"    resources: {resources}\n    services:\n      web: {{image: {image}/busybox:1, command: httpd -f -p 8080, ready: nc -z localhost 8080}}\n      other:\n        image: {image}/busybox:1\n        command: [sh, -c, {json.dumps(second)}]\n    steps:"
            return self.pipeline("container", "", json.dumps(command)).replace("    steps:", more)

        def gone(what: str):
            began = time.monotonic()
            while (left := self.left_of_jobs()).strip() and time.monotonic() - began < 60:
                time.sleep(1)
            self.show(f"{what}: nothing of the job is left", not left.strip(), left or f"nothing after {time.monotonic() - began:.0f} s")

        flood = "while :; do echo a line of a service that says far too much; done"
        busy = "for i in 1 2 3; do timeout 40 yes >/dev/null & done; nc -z web 8080 && echo reached; wait; echo burned"
        run = self.push(job(busy, flood), "two services, one floods its log")
        self.wait(run, ("running",))
        self.retry(lambda: w.ok("pgrep -x yes"), 120)
        tree = w.ok(f"sudo python3 tree.py $(id -u sentinel-worker) {first}", timeout=60)
        (self.record / "together").write_text(tree)
        lines = [line.split(" ") for line in tree.splitlines()]
        used = float(lines[0][1])
        monitors = [line[1] for line in lines if "conmon" in line[-1]]
        self.show("a job, its two services and what passes their logs on share one processor", 0.8 < used < 1.15, tree)
        self.show("every monitor of a container is below the job's limits", len(monitors) > 0 and all("libpod_pod" in group for group in monitors), str(monitors))
        ended = self.wait(run)
        self.show("a job beside a service that floods its log", ended["state"] == "passed" and "reached" in self.log(ended), self.ended(ended)[-600:])
        gone("after a passed job")

        ended = self.wait(self.push(job("sleep 25; echo still here", "sleep 5; tail /dev/zero"), "a service runs out of memory"))
        text = self.log(ended)
        self.show("a service out of memory is named, and the job is not lost", ended["state"] in ("passed", "failed") and "service other" in text, f"{self.ended(ended)[-900:]}; {ended['jobs'][0].get('failure_class')}")
        gone("after a service out of memory")

        # Memory enough that the kernel does not end the service first.
        ended = self.wait(self.push(job("sleep 60; echo not stopped", "dd if=/dev/zero of=/var/a bs=1M count=700; dd if=/dev/zero of=/var/b bs=1M count=700; sleep 90", "{cpu: 1, memory: 2GiB, disk: 1GiB}"), "a service fills the disk"))
        self.show("what a service writes counts against the job's disk", ended["state"] == "failed" and "not stopped" not in self.log(ended), f"{self.log(ended)[-700:]}; {ended['jobs'][0].get('failure_class')}")
        gone("after a full disk")

        run = self.push(job(busy, flood), "canceled")
        self.retry(lambda: w.ok("pgrep -x yes"), 120)
        self.api.call("POST", f"/api/v1/runs/{run}/cancel")
        began = time.monotonic()
        ended = self.wait(run)
        self.show("a job with services is canceled", ended["state"] == "canceled", f"after {time.monotonic() - began:.1f} s; {self.ended(ended)[-300:]}")
        gone("after a canceled job")

        run = self.push(job(busy, flood), "cut off")
        self.retry(lambda: w.ok("pgrep -x yes"), 120)
        w.ok("sudo systemctl restart sentinel-worker")
        ended = self.wait(run)
        self.show("a job with services that a restart of the worker cuts off is not green", ended["state"] == "infra_failed", self.ended(ended)[-300:])
        gone("after a restart of the worker")
        self.beside_job("", "")
        self.show("the worker did not complain", True, w.run("sudo journalctl -u sentinel-worker --no-pager | grep -E 'WARN|ERROR' | tail -n 20")[1])

    def states(self, name: str) -> str:
        """What holds a worker up that does not go on."""
        text = self.worker.run(self.STATES, timeout=120)[1]
        (self.record / name).write_text(text)
        return text

    def stress(self):
        """Jobs that each write more than the worker's share of the memory."""
        w = self.worker
        more = "    resources: {cpu: 1, memory: 1GiB, disk: 8GiB}\n    cache:\n      - {name: much, class: downloads, key: much, paths: [/cache/much]}\n"
        write = "dd if=/dev/zero of=big bs=1M count=6144 conv=fsync 2>&1 | tail -n 1; rm big; rm -rf /cache/much/*; dd if=/dev/urandom of=/cache/much/$(date +%s) bs=1M count=512 2>&1 | tail -n 1"
        for kind in self.kinds():
            took = []
            for n in range(5):
                began = time.monotonic()
                run = self.push(self.pipeline(kind, "", "'" + write + "'").replace("    steps:", more + "    steps:"), f"writes much {n}")
                try:
                    ended = self.wait(run, limit=400)
                    took.append(f"{time.monotonic() - began:.0f} s {ended['state']} {' '.join(self.log(ended).split())}")
                    good = ended["state"] == "passed"
                except Failed:
                    good = False
                if not good:
                    took.append(self.states(f"stuck-{kind}")[:3000])
                    break
            self.show(f"five jobs in a row write 6 GiB each with 5 GiB of memory for the worker, {kind}", good, "; ".join(took))
        self.show("the kernel had no trouble with it", not w.run("sudo dmesg | grep -iE 'hung|blocked for more'")[1].strip(), w.ok("cat /sys/fs/cgroup/user.slice/user-$(id -u sentinel-worker).slice/memory.events; sudo losetup -l"))

    def near(self):
        """Jobs that hold most of their memory and write more than the rest beside it, and one that needs too much."""
        image = self.args.images

        def job(kind: str, mib: int, command: str, more=""):
            size = f"    resources: {{cpu: 2, memory: {mib}MiB, disk: 4GiB}}\n{more}    steps:"
            return self.pipeline(kind, "", json.dumps(command)).replace("    steps:", size)

        writes = "for n in $(seq 16); do dd if=/dev/zero of=/{} bs=1M count=64 2>/dev/null || exit 1; done"
        # What `dd` read stays in its memory until somebody takes it from the pipe. One call reads at most 2 GiB.
        # It grows while the files are written, and only its size says that nobody ended it.
        hold = "[ $({{ dd if=/dev/zero bs={0}M count=1 2>/dev/null & dd if=/dev/zero bs={0}M count=1 2>/dev/null; wait; }} | {{ " + writes.format("workspace/w$((n%4))") + "; wc -c; }}) = $(({0}<<21)) ]"
        service = f"    services:\n      web: {{image: {image}/busybox:1, command: httpd -f -p 8080, ready: nc -z localhost 8080}}\n      other:\n        image: {image}/busybox:1\n        command: [sh, -c, {json.dumps(writes.format('var/w$((n%4))') + '; sleep 60')}]\n"
        work = [("container", 512, "", 87), ("container", 2048, "", 87), ("container", 2048, "", 97), ("container", 4096, "", 87), ("container", 1024, service, 87)]
        if "microvm" in self.kinds():
            # A guest has a kernel of its own in its memory.
            work += [("microvm", 1024, "", 70)]
        for kind, mib, more, share in work:
            held, ends, began = mib * share // 100, [], time.monotonic()
            for _ in range(5):
                run = self.wait(self.push(job(kind, mib, hold.format(held // 2), more), "near its limit"))
                ends.append(run["state"])
                if ends[-1] != "passed":
                    ends.append(self.ended(run)[-600:])
                    break
            self.show(f"jobs of {mib} MiB that hold {held} and write 1 GiB, {kind}{' with services' if more else ''}", set(ends) == {"passed"}, f"{time.monotonic() - began:.0f} s: {'; '.join(ends)}")
        for kind, mib, more, _ in work:
            began = time.monotonic()
            run = self.wait(self.push(job(kind, mib, "for n in 1 2 3 4 5 6 7 8; do tail /dev/zero & done; wait; exit 1", more), "needs too much"))
            took, why = time.monotonic() - began, self.ended(run)
            # Memory is short only once the disk has what the service wrote: at most 1 GiB, at 25 MB/s.
            soon = 60 if more else 30
            self.show(f"a job that needs more than {mib} MiB fails for that soon, {kind}{' with services' if more else ''}", run["state"] == "failed" and "out_of_memory" in why and took < soon, f"after {took:.0f} s: {why[-300:]}")

    # Follows the control groups of the VMs and says of each, once it is gone, the most it held.
    FULL = r"""import glob, os, time
seen = {}
def read(path):
    try:
        return open(path).read()
    except OSError:
        return ""
while True:
    there = glob.glob("/sys/fs/cgroup/user.slice/user-*.slice/**/sentinel-vm*.scope", recursive=True)
    for group in there:
        stat = dict(line.split() for line in read(group + "/memory.stat").splitlines())
        if not stat:
            continue
        if group not in seen:
            seen[group] = {}
            seen[group]["bounds"] = read(group + "/memory.high").strip() + "/" + read(group + "/memory.max").strip()
        now = {name: int(stat[name]) >> 20 for name in ("anon", "file", "file_dirty", "file_writeback", "kernel", "pagetables")}
        now["current"] = int(read(group + "/memory.current") or 0) >> 20
        for name, value in now.items():
            seen[group][name] = max(value, seen[group].get(name, 0))
        seen[group]["events"] = " ".join(read(group + "/memory.events").split())
        seen[group]["stalled"] = read(group + "/memory.pressure").split("total=")[-1].strip()
    if os.path.exists("/tmp/full.stop") and not there:
        break
    time.sleep(0.2)
for group, most in seen.items():
    print("MiB at most in", group.rsplit("/", 1)[-1][:24], most)
"""

    # In GiB. One cache may take a twentieth of the worker's disk, and the file system itself needs some of that.
    FULL_CACHE = 7

    def full(self):
        """A guest whose memory is all in use while a step writes many times as much, on a slow disk."""
        w = self.worker
        if "microvm" not in self.kinds():
            return
        w.ok("cat >full.py", self.FULL)
        # A cache may take a twentieth of the worker's disk, and the installation made a small one.
        w.ok("""set -e
sudo systemctl stop sentinel-worker user@$(id -u sentinel-worker)
sudo umount /var/lib/sentinel-worker
sudo fallocate --length 160G /var/lib/sentinel-worker.img
sudo e2fsck -fp /var/lib/sentinel-worker.img || [ $? = 1 ]
sudo resize2fs /var/lib/sentinel-worker.img
sudo systemctl restart sentinel-worker-disk""")
        *_, limits, self.apart = re.findall(r"^```sh\n(.*?)^```$", Path("/repo/docs/workers.md").read_text().split("## Beside other services")[1].split("\n## ")[0], re.S | re.M)
        # Then the limit on writes holds for the worker itself too.
        w.ok("set -e\n" + limits.replace("sudo mkdir", "sudo mkdir -p"))
        limit = 'd=$(findmnt -nro SOURCE /var/lib/sentinel-worker) && sudo systemctl set-property user-$(id -u sentinel-worker).slice IOWriteBandwidthMax= "IOWriteBandwidthMax=$d {}M" && sudo sentinel-worker bound-writes'
        w.ok(limit.format(100))
        w.ok("losetup --list --output NAME,DIO,BACK-FILE; cat /sys/fs/cgroup/user.slice/user-$(id -u sentinel-worker).slice/io.max; df -h /var/lib/sentinel-worker")
        self.retry(lambda: w.ok("systemctl show sentinel-worker -p StatusText | grep 'connected to'"), 120)
        size = "    resources: {cpu: 3, memory: 8GiB, disk: 5GiB}\n    steps:"
        # Four that hold 1.9 GiB each. Beside them one writes, one computes, and one says how long the guest stood still.
        whole = f"""grep MemTotal /proc/meminfo; free -m; mkdir -p /var/tmp
hold() {{ for i in 1 2 3 4; do dd if=/dev/zero bs=1900M count=1 2>/dev/null & done; wait; }}
work() {{
sleep 15; end=$(($(date +%s)+SECONDS))
(last=$(date +%s); most=0; while sleep 1; do now=$(date +%s); [ $((now-last)) -le $most ] || {{ most=$((now-last)); echo $most >/tmp/most; }}; last=$now; done) & a=$!
(n=0; while :; do dd if=/dev/zero bs=1M count=64 2>/dev/null | sha256sum >/dev/null; n=$((n+1)); echo $n >/tmp/sums; done) & b=$!
n=0; while [ $(date +%s) -lt $end ]; do dd if=/dev/zero of=/var/tmp/w$((n%3)) bs=1M count=1024 conv=notrunc 2>/dev/null || exit 1; n=$((n+1)); done
kill $a $b; echo "wrote $n GiB; $(cat /tmp/sums) sums of 64 MiB; longest second $(cat /tmp/most) s" >&2; }}
[ "$(hold | {{ work; wc -c; }})" = $((4*1900<<20)) ] && echo held || {{ dmesg | grep -oE 'constraint=[A-Z_]*'; exit 1; }}"""
        for rate, seconds in ((50, 90), (50, 90), (50, 90), (100, 600)):
            command = whole.replace("+SECONDS", f"+{seconds}")
            w.ok(limit.format(rate))
            w.ok("sudo rm -f /tmp/full.stop")
            w.ok("sudo sh -c 'python3 full.py >/tmp/full.out 2>&1 </dev/null &'")
            began = time.monotonic()
            run = self.wait(self.push(self.pipeline("microvm", "", json.dumps(command)).replace("    steps:", size), "a guest that is full"), limit=seconds + 600)
            most = w.ok("sudo touch /tmp/full.stop; for i in $(seq 20); do pgrep -f [f]ull.py >/dev/null || break; sleep 1; done; cat /tmp/full.out; sudo dmesg | grep -E 'oom-kill|Killed process' | tail -n 3")
            self.show(f"a job of 8 GiB in a microVM whose memory is in use writes for {seconds} s at {rate} MB/s", run["state"] == "passed", f"{time.monotonic() - began:.0f} s: {self.ended(run)}; {most}")
        # A job sees its cache at once, and what it reads of it fills the guest's memory with files.
        w.ok(limit.format(1000))
        brings = """    resources: {cpu: 3, memory: 4GiB, disk: 12GiB}
    cache:
      - {name: much, class: downloads, key: much, paths: [/cache/much]}
    steps:"""
        cached = "ls /cache/much | wc -l; cat /cache/much/* 2>/dev/null | wc -c; for n in 1 2 3 4 5 6 7; do [ -e /cache/much/$n ] || dd if=/dev/zero of=/cache/much/$n bs=1M count=1024 2>/dev/null || exit 1; done"
        pipeline = self.pipeline("microvm", "", json.dumps(cached)).replace("    steps:", brings)
        run = self.wait(self.push(pipeline, "fills a cache"), limit=900)
        self.show("a job fills a cache of 7 GiB", run["state"] == "passed", self.ended(run))
        # It is checked and put in its place only after the machine has ended.
        self.retry(lambda: w.ok("! pgrep -x vmm && sudo sh -c 'ls /var/lib/sentinel-worker/cache/*/*/current'"), 1200)
        w.ok(limit.format(50))
        w.ok("sudo rm -f /tmp/full.stop; sudo sh -c 'python3 full.py >/tmp/full.out 2>&1 </dev/null &'")
        began = time.monotonic()
        run = self.wait(self.push(pipeline, "reads the cache"), limit=900)
        took = time.monotonic() - began
        most = w.ok("sudo touch /tmp/full.stop; for i in $(seq 600); do pgrep -f [f]ull.py >/dev/null || break; sleep 1; done; cat /tmp/full.out; sudo dmesg | grep -E 'oom-kill|Killed process' | tail -n 3")
        ended = self.ended(run)
        self.show("a job in a microVM of 4 GiB reads the cache of 7 GiB that another one left", run["state"] == "passed" and f"log: 7 {7 << 30}" in " ".join(ended.split()), f"{took:.0f} s: {ended}; {most}")
        w.ok(limit.format(1000))
        run = self.wait(self.push(self.pipeline("microvm", "", json.dumps("for n in 1 2 3 4 5 6 7 8; do tail /dev/zero & done; wait; exit 1")).replace("    steps:", size), "needs too much"))
        why = self.ended(run)
        self.show("a job of 8 GiB in a microVM that needs more ends in the guest", run["state"] == "failed" and "out_of_memory" in why, why)

    def cached(self):
        more = self.SMALL + "    cache:\n      - {name: kept, class: downloads, key: kept, paths: [/cache/kept]}\n"
        fill = "dd if=/dev/urandom of=/cache/kept/$(date +%s) bs=1M count=64 2>/dev/null; echo filled"
        return [(f"a cache, {kind}", kind, "", more, fill) for kind in self.kinds()]

    def kinds(self):
        return ["container"] + (["microvm"] if self.worker.run("test -c /dev/kvm")[0] == 0 else [])

    def inside(self):
        """Every kind of work, and in which control group it is."""
        service = self.SMALL + f"    services:\n      web: {{image: {self.args.images}/busybox:1, command: httpd -f -p 8080, ready: nc -z localhost 8080}}\n"
        reach = "wget -q -O /dev/null https://index.crates.io/config.json && echo reached"
        work = [("a container", "container", "", self.SMALL, self.BURN), ("a container with the network", "container", self.EGRESS, self.SMALL, reach),
                ("services", "container", self.EGRESS, service, "nc -z web 8080 && echo reached the service")]
        if "microvm" in self.kinds():
            work += [("a microVM, with its guest image", "microvm", self.EGRESS, self.SMALL, self.BURN),
                     ("docker: true", "microvm", self.EGRESS, self.SMALL + "    docker: true\n", "docker info >/dev/null && echo docker answers")]
        self.watched(work + self.cached())

    def marked(self):
        """A machine on which others have root, and then no longer."""
        w = self.worker
        worker = self.api.call("GET", "/api/v1/workers?tenant=acme")["pools"][0]["workers"][0]["id"]
        for exposed in (True, False):
            self.api.call("POST", "/api/v1/step-up", {"method": "password", "code": PASSWORD})
            self.api.call("PUT", f"/api/v1/admin/workers/{worker}/exposed", {"exposed": exposed}, want=(200, 201, 202, 204))
            if exposed:
                kept = []
                for run in self.watched([(f"{what}, where others have root", *rest) for _ in range(2) for what, *rest in self.cached()]):
                    caches = self.api.call("GET", f"/api/v1/attempts/{run['jobs'][0]['attempt']}/summary").get("caches") or []
                    kept.append(caches[0].get("outcome") if caches else None)
                self.retry(lambda: w.ok("! sudo find /var/lib/sentinel-worker/tenants -name workspaces -o -name cache | grep ."), 60)
                names = w.ok("sudo find /var/lib/sentinel-worker/tenants -mindepth 1 | head -n 12; sudo find /var/lib/sentinel-worker/tenants -type f | wc -l")
                files = int(names.split()[-1])
                # Of all of them, and without the paths, which are longer than what is shown.
                read = int(w.ok("sudo find /var/lib/sentinel-worker/tenants -type f -exec cat {} + 2>/dev/null | wc -c"))
                refused = int(w.ok("sudo find /var/lib/sentinel-worker/tenants -type f -exec cat {} + 2>&1 >/dev/null | grep -c 'Required key not available' || true"))
                self.show("where others have root nothing can be read between jobs, and the caches come back", files > 0 and read == 0 and refused == files and all(o in ("hit", "exact", "restored") for o in kept[len(kept) // 2:]), f"outcomes: {kept}; root reads {read} bytes of {files} files, {refused} without a key; what root sees: {names}")
        try:
            ran = self.wait(self.push(self.pipeline("container", "", "echo it ran"), "after the mark"), limit=90)
            self.show("a machine that is no longer marked takes jobs", ran["state"] == "passed", self.ended(ran))
        except Failed as failed:
            self.show("a machine that is no longer marked takes jobs", False, failed)
            self.states("stuck")

    def beside(self):
        """The limits of a worker that shares its machine, on a smaller machine than the page's."""
        w = self.worker
        section = (Path("/repo/docs/workers.md")).read_text().split("## Beside other services")[1].split("\n## ")[0]
        encrypt = (Path("/repo/docs/workers.md")).read_text().split("### A machine where others have root")[1].split("```sh\n")[1].split("```")[0]
        writes, commits, limits, self.apart = re.findall(r"^```sh\n(.*?)^```$", section, re.S | re.M)

        def limited(when: str):
            seen = w.ok("d=$(findmnt -nro SOURCE /var/lib/sentinel-worker); echo $(lsblk -dnro MAJ:MIN $d) $(losetup -nO DIO $d); "
                        "cat /sys/fs/cgroup/user.slice/user-$(id -u sentinel-worker).slice/io.max").splitlines()
            self.show(f"the limit on writes is on the loop device alone {when}", len(seen) == 2 and seen[0].endswith(" 1")
                      and seen[1].split()[0] == seen[0].split()[0] and " wbps=50000000 " in seen[1], str(seen))

        w.ok("set -e\n" + writes)
        self.retry(self.connected, 120)
        limited("when it is set")
        slowest = w.ok(commits.replace("seq 100", "seq 10")).split()
        self.show("the slowest commits are shown in seconds", len(slowest) == 6 and all(0 < float(n) < 60 for n in slowest[::2]), str(slowest))
        # Some of it stays for what runs beside the jobs, and the rest has to do for a job that names no resources.
        w.ok("set -e\n" + limits.replace("1200%", "350%").replace("48G", "5G"))
        w.ok("set -e\n" + encrypt.replace("sudo mount /var/lib/sentinel-worker", "sudo mount -o loop /var/lib/sentinel-worker.img /var/lib/sentinel-worker"))
        # The installer's own way again.
        w.ok("sudo systemctl stop sentinel-worker user@$(id -u sentinel-worker).service; sudo umount /var/lib/sentinel-worker; sudo systemctl restart sentinel-worker-disk && sudo systemctl start sentinel-worker")

        def connected():
            if "connected to" not in w.ok("systemctl show sentinel-worker -p StatusText"):
                raise Failed("not connected")

        self.retry(connected, 120)
        uid = int(w.ok("id -u sentinel-worker"))
        slice_ = f"/user.slice/user-{uid}.slice"
        self.show("the worker's slice and its file system are set", True, w.ok(f"cat /sys/fs/cgroup{slice_}/cpu.max /sys/fs/cgroup{slice_}/memory.max; df -h --output=source,size,target /var/lib/sentinel-worker | tail -n 1"))
        self.slice = slice_
        capacity = self.api.call("GET", "/api/v1/workers?tenant=acme")["pools"][0]["workers"][0]["capacity"]["cpu_millis"]
        self.show("the worker offers the processors it may use", capacity == 3000, f"{capacity / 1000:.0f} of 3.5")
        usage = f"awk '$1 == \"usage_usec\" {{print $2}}' /sys/fs/cgroup{slice_}/cpu.stat"
        # More than any job gets, so that the kernel is what stops it.
        w.ok(f"for i in 1 2 3 4 5 6; do sudo systemd-run --quiet --collect --slice={slice_.rpartition('/')[2]} --uid=sentinel-worker timeout 25 sh -c 'while :; do :; done'; done")
        run = self.push(self.pipeline("container", "", "echo it ran beside them").replace("    steps:", self.SMALL + "    steps:"), "burns")
        time.sleep(5)
        one, began, two, end = (float(n) for n in w.ok(f"{usage}; cut -d' ' -f1 /proc/uptime; sleep 10; {usage}; cut -d' ' -f1 /proc/uptime").split())
        cores = (two - one) / 1e6 / (end - began)
        ended = self.wait(run)
        self.show("whatever runs in the worker's share, it takes no more", 3.2 < cores < 3.6 and ended["state"] == "passed", f"{cores:.2f} processors of 3.5; {self.ended(ended)}")

        host = "df --output=avail -BM / | tail -n 1 | tr -dc 0-9"
        before = int(w.ok(host))
        w.run("sudo fallocate -l $(df --output=avail -B1 /var/lib/sentinel-worker | tail -n 1) /var/lib/sentinel-worker/fill; sync")
        lost = before - int(w.ok(host))
        full = w.ok("df --output=avail -BM /var/lib/sentinel-worker | tail -n 1; sudo rm /var/lib/sentinel-worker/fill").strip()
        ran = self.quick()
        self.show("a worker whose disk is full takes nothing from the machine", lost < 100 and ran["state"] == "passed", f"the worker had {full} left, the machine lost {lost} MiB; {self.ended(ran)}")

        # The file system is broken, and the machine starts.
        image = "/var/lib/sentinel-worker.img"
        w.ok(f"sudo systemctl stop sentinel-worker user@{uid}.service; sudo umount /var/lib/sentinel-worker; sudo dd if={image} of=/var/tmp/head bs=1M count=16 2>&1; "
             f"sudo dd if=/dev/zero of={image} bs=1M count=16 conv=notrunc 2>&1; sync")
        below = "sudo find /var/lib/sentinel-worker | sort | sha256sum; sudo du -sm /var/lib/sentinel-worker"
        bare, boot = w.ok(below), w.boot_id()
        w.run("sudo systemctl reboot", timeout=30)
        w.up(boot)
        w.run("systemctl is-system-running --wait", timeout=300)
        time.sleep(20)
        state = w.run("systemctl show sentinel-worker -p ActiveState --value; systemctl --failed --no-legend --plain | awk '{print $1}'; systemctl status --no-pager sentinel-worker | tail -n 4; mountpoint /var/lib/sentinel-worker")[1]
        self.show("without its file system the worker stays down, and the machine starts", state.startswith(("inactive", "failed")) and "is not a mountpoint" in state and w.ok(below) == bare,
                  f"{state}; the directory below is as it was; other services: {w.run('systemctl is-active ssh cron')[1]}")
        w.ok(f"sudo dd if=/var/tmp/head of={image} bs=1M conv=notrunc 2>&1; sudo rm /var/tmp/head; sync")
        boot = w.boot_id()
        w.run("sudo systemctl reboot", timeout=30)
        w.up(boot)
        self.retry(connected, 120)
        ran = self.quick()
        limited("after a restart of the machine")
        inside = w.ok("cat /proc/$(systemctl show -p MainPID --value sentinel-worker)/cgroup").strip()
        self.show("with it the worker comes back, with its limits", ran["state"] == "passed" and slice_ in inside and "350000 100000" in w.ok(f"cat /sys/fs/cgroup{slice_}/cpu.max"), f"{inside}; {self.ended(ran)}")

    # Since the start of the machine: when each second's write of 4 KiB was on its disk, and how long that took.
    DISK_WAIT = """import os, time
disk = os.open("/var/tmp/disk-wait", os.O_WRONLY | os.O_CREAT)
with open("/run/disk-wait", "w", buffering=1) as told:
    while True:
        began = time.monotonic()
        os.pwrite(disk, os.urandom(4096), 0)
        os.fsync(disk)
        told.write(f"{time.time():.0f} {time.monotonic() - began:.1f}\\n")
        time.sleep(1)
"""

    def held_up(self, line: str) -> str | None:
        """How long the disks of these machines, which have a limit, held a write when the line was written, if that is what it is about."""
        late = {"write outcome unknown": 10, "write_ambiguous": 10, "peer stopped answering": 15}
        wait, at = next((s for text, s in late.items() if text in line), None), re.search(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d", line)
        if not wait or not at:
            return None
        at = datetime.fromisoformat(at[0] + "+00:00").timestamp()
        for m in (self.server, self.worker):
            for told in m.run("cat /run/disk-wait", quiet=True)[1].splitlines():
                end, took = (float(n) for n in told.split())
                # The write began before the one that gave up did, or while it waited.
                if took >= wait / 2 and end - took < at < end + wait:
                    return f"the disk of {m.name} held a write for {took} s then"
        return None

    def kept(self):
        """The space of the worker's file system stays reserved, and what was lost comes back below a file system in use."""
        w, data = self.worker, "/var/lib/sentinel-worker"
        device = w.ok(f"findmnt -nro SOURCE {data}").strip().removeprefix("/dev/")
        queue = f"/sys/block/{device}/queue"

        def lacks() -> int:
            w.ok("sync")
            size, blocks = map(int, w.ok(f"sudo stat -c '%s %b' {data}.img").split())
            return size - blocks * 512

        # The unit's command that turns discards off begins with "-", because a worker has to start also where the kernel
        # does not take the setting. So systemd reports the service as started when the command failed, too: only the
        # setting of the device and the space of the file tell.
        before = lacks()
        said = w.run(f"cat {queue}/discard_max_bytes; sudo fstrim --verbose {data}; sudo fstrim --all --verbose; sudo systemctl start fstrim.service; systemctl show fstrim.service -p Result")[1]
        self.show("an fstrim leaves the worker's disk what it has", said.startswith("0") and before == lacks() < 20 << 20, f"{before} bytes are missing before and {lacks()} after; {said}")

        # What the device says it can do is no multiple of its block, which the kernel refuses to be told.
        w.ok(f"echo {1 << 31} | sudo tee {queue}/discard_max_bytes && sudo fstrim {data}")
        lost = lacks()
        # It writes while the holes are filled, past the page cache, and knows what has to be there.
        w.ok(f"sudo mkdir {data}/kept && sudo sh -c 'cd {data}/kept && head -c 200M /dev/urandom >old && sha256sum old >sums' && sync")
        writes = f"""cd {data}/kept
while [ ! -e end ]; do
  n=$(( (n + 1) % 40 ))
  head -c 8M /dev/urandom >/run/block
  dd if=/run/block of=new$n bs=1M oflag=direct status=none && sha256sum </run/block | sed "s/-/new$n/" >sum$n
done"""
        w.ok(f"echo {shlex.quote(writes)} | sudo tee /run/writes && sudo systemd-run --quiet --unit=writes sh /run/writes")
        w.ok("sudo systemctl restart sentinel-worker")
        self.retry(lambda: w.ok("systemctl show sentinel-worker -p StatusText | grep 'connected to'"), 120)
        told = w.run("sudo journalctl -b --no-pager -o cat -u sentinel-worker | grep disk_not_reserved | tail -n 1")[1]
        self.show("the worker says that its disk is not reserved", lost > 10 << 30 and "missing_bytes" in told, f"{lost} bytes are missing; {told}")
        text = w.ok("sudo sentinel-worker upgrade", timeout=900)
        left = lacks()
        w.ok(f"sleep 3; sudo touch {data}/kept/end; while systemctl is-active --quiet writes; do sleep 1; done; sync; echo 3 | sudo tee /proc/sys/vm/drop_caches")
        code, sums = w.run(f"sudo sh -c 'cd {data}/kept && cat sums sum[0-9]* | sha256sum --check --quiet && ls new* | wc -l'")
        self.show("an update reserves it again while it is written to, and it holds the same", "reserved the" in text and left < 20 << 20 and code == 0, f"{left} bytes are missing; {text}; files written meanwhile: {sums}")
        ran = self.quick()
        w.ok(f"sudo rm -r {data}/kept; sudo systemctl stop sentinel-worker user@$(id -u sentinel-worker).service; sudo umount {data}")
        code, checked = w.run(f"sudo e2fsck -fn {data}.img 2>&1")
        w.ok("sudo systemctl restart sentinel-worker-disk && sudo systemctl start user@$(id -u sentinel-worker).service sentinel-worker")
        self.retry(lambda: w.ok("systemctl show sentinel-worker -p StatusText | grep 'connected to'"), 120)
        self.show("the file system is whole", ran["state"] == "passed" and code == 0, f"{self.ended(ran)}; {checked}")

    def journal(self):
        """What both machines write by themselves, for a reader to judge."""
        time.sleep(self.args.idle * 60)
        for m in (self.server, self.worker):
            text = m.ok("sudo journalctl -b --no-pager -o short-iso")
            (self.record / f"{m.name}.journal").write_text(text)
            loud = m.run("sudo journalctl -b --no-pager -o cat -u 'sentinel*' | grep -E 'WARN|ERROR|\"level\":\"(warn|error)\"' | grep -vE 'setup_required|cache_costly_hit' | tail -30; "
                         # The caches of these jobs save no work, and the worker is right to say so.
                         "sudo journalctl -b --no-pager -o short-iso -p warning -u 'sentinel*' | tail -30; "
                         # Intended until somebody has set the controller up, and not after that.
                         f"sudo journalctl -b --no-pager -o short-iso --since @{self.set_up} -u 'sentinel*' | grep setup_required")[1]
            lines = [line for line in loud.splitlines() if line.strip() and line != "-- No entries --"]
            told = [f"{line} ({self.held_up(line) or 'nothing explains it'})" for line in lines]
            self.show(f"the journal of {m.name} after {self.args.idle} minutes without work has no warning but of a disk that stood still", not any("nothing explains it" in line for line in told), "; ".join(told) or "none")

    # "keep" copies the database, "compare" counts what the copy has and the database does not: nothing of these may go.
    DATABASE = """import contextlib, json, os, sqlite3, sys
kept = "/root/before.sqlite"
source = sqlite3.connect("file:/var/lib/sentinel/metadata.sqlite?mode=ro", uri=True)
if sys.argv[1] == "keep":
    with contextlib.closing(sqlite3.connect(kept)) as copy:
        source.backup(copy)
    sys.exit()
source.execute("ATTACH ? AS old", (kept,))
seen = {}
for table, columns in {"auth_audit": None, "source_audit": None, "operation_audit": None, "secret_audit": None, "runs": "id", "jobs": "id", "attempts": "id"}.items():
    columns = columns or ", ".join(row[1] for row in source.execute(f"PRAGMA old.table_info({table})"))
    count = lambda sql: source.execute(f"SELECT count(*) FROM ({sql})").fetchone()[0]
    seen[table] = [count(f"SELECT 1 FROM old.{table}"), count(f"SELECT {columns} FROM old.{table} EXCEPT SELECT {columns} FROM main.{table}")]
seen["damage"] = [row[0] for row in source.execute("PRAGMA main.integrity_check")] + list(source.execute("PRAGMA main.foreign_key_check"))
source.close()
os.unlink(kept)
print(json.dumps(seen))
"""

    TWO = "schema: 1\non: [push]\njobs:\n  first: {JOB, steps: [{id: say, run: echo first}]}\n  second:\n    JOB\n    needs: [first]\n    secrets: [PROOF_TOKEN]\n    steps: [{id: say, secrets: [PROOF_TOKEN], run: 'echo has ${#PROOF_TOKEN} characters'}]\n"

    def two(self, more="") -> str:
        """A job, and one that waits for it and needs a secret."""
        first, second = self.TWO.split("  second:")
        image = f"image: {self.args.images}/busybox:1"
        return first.replace("JOB", image) + "  second:" + second.replace("JOB", image + more)

    def leave_work(self, worker: str):
        """What an update finds: a secret, a canceled run, and a run nobody can take yet with a job that waits for another."""
        self.api.call("POST", "/api/v1/step-up", {"method": "password", "code": PASSWORD})
        self.api.call("PUT", "/api/v1/tenants/acme/secrets/PROOF_TOKEN", "from before", more={"if-match": "0", "idempotency-key": uuid.uuid4().hex})
        self.api.call("PUT", "/api/v1/tenants/acme/secrets/PROOF_TOKEN/reach", {"repositories": "all"})
        self.api.call("POST", f"/api/v1/workers/{worker}/drain")
        canceled = self.push(self.two(), "is canceled")
        self.api.call("POST", f"/api/v1/runs/{canceled}/cancel")
        self.wait(canceled, ("canceled",))
        return canceled, self.push(self.two(), "waits across the update")

    def find_work(self, worker: str, canceled: str, waiting: str):
        seen = json.loads(self.server.ok("sudo python3 -I - compare", self.DATABASE))
        damage = seen.pop("damage")
        self.show("the database has every run, job and audit row of before", damage == ["ok"] and all(had and not lost for had, lost in seen.values()),
                  f"rows before and how many of them are gone: {seen}; integrity {damage}")
        states = lambda run: [job["state"] for job in self.api.call("GET", f"/api/v1/runs/{run}")["jobs"]]
        self.show("what waited still waits, and what was canceled still is", (states(waiting), states(canceled)) == (["queued", "blocked"], ["canceled"] * 2), f"{states(waiting)}, {states(canceled)}")
        self.api.call("POST", "/api/v1/step-up", {"method": "password", "code": PASSWORD})
        self.api.call("POST", f"/api/v1/workers/{worker}/undrain")
        # The job with the secret prints a length that only the right value has.
        def second(run):
            return self.log({"jobs": run["jobs"][1:]})
        ran = self.wait(waiting)
        self.show("the old worker runs what waited, with the secret of before", ran["state"] == "passed" and "has 13 characters" in second(ran), f"{ran['state']}; {second(ran)}")
        self.api.call("PUT", "/api/v1/tenants/acme/secrets/PROOF_TOKEN/approval", {"approval": "admins"})
        ran = self.wait(self.push(self.two(), "has no approval"))

        def explained():
            seen = self.api.call("GET", f"/api/v1/runs/{ran['id']}")
            if any(job["failure_pending"] for job in seen["jobs"]):
                raise Failed("the reason is still to come")
            return seen

        ran = self.retry(explained)
        said = json.dumps(ran["jobs"][1].get("failure"))
        self.show("a job without an approval does not get a guarded secret", ran["state"] != "passed" and "given only to" in said, f"{ran['state']}; {said}")
        run = self.push(self.two("\n    approval: {ask: 'Go on?'}"), "asks")

        def asked():
            return next(one for one in self.api.call("GET", f"/api/v1/approvals?run={run}")["approvals"])

        question = self.retry(asked, 120)
        self.api.call("POST", f"/api/v1/jobs/{question['job']['id']}/approve", {"asked_ms": question["asked_ms"]})
        ran = self.wait(run)
        self.show("the old worker runs a job that was approved", ran["state"] == "passed" and "has 13 characters" in second(ran), f"{ran['state']}; {second(ran)}")

    def weekly(self):
        """The update an owner makes every week: from the build before to this one, with jobs running."""
        if not self.before:
            return
        s, w = self.server, self.worker
        # An emulated machine needs minutes for an update, and one that it emulates itself would take hours.
        pause = 4 if self.args.tcg else 1
        kinds = ["container"] + (["microvm"] if not self.args.tcg and w.run("test -c /dev/kvm")[0] == 0 else [])
        # The first microVM of an image takes longer than the jobs below run.
        kept = [self.quick(kind)["id"] for kind in kinds][0]

        def begin(what):
            # One job writes all the time, so that a line lost on the way shows.
            command = f"'i=0; while [ $i -lt 90 ]; do i=$((i+1)); echo tick $i; sleep {pause}; done; echo slept'"
            # Small enough to run beside each other.
            small = "    resources: {cpu: 1, memory: 1GiB, disk: 2GiB}\n    steps:"
            started = [self.push(self.pipeline(kind, "", command).replace("    steps:", small), f"{what} {kind}") for kind in kinds]
            for run in started:
                self.wait(run, ("running",))
            time.sleep(5)
            return started

        def whole(started):
            """Whether every job ended well in its first attempt, with its whole log."""
            seen = [self.wait(run) for run in started]
            for run in seen:
                run["ticks"] = re.findall(r"tick (\d+)", self.log(run))
            facts = "; ".join(f"{run['state']}, fence {run['jobs'][0]['fence']}, {len(run['ticks'])} ticks" for run in seen)
            return all(run["state"] == "passed" and run["jobs"][0]["fence"] == 1 and run["ticks"] == [str(n + 1) for n in range(90)] for run in seen), facts

        old = self.release()
        archive = next((Path("/data") / "one").glob("*-linux-server.tar.gz"))
        s.put(archive, archive.name)
        s.ok(f"rm -rf sentinel-*/ && tar -xzf {archive.name}")
        worker = self.api.call("GET", "/api/v1/workers?tenant=acme")["pools"][0]["workers"][0]["id"]
        started = begin("a controller's update")
        waiting = self.leave_work(worker)
        self.server.ok("sudo python3 -I - keep", self.DATABASE)
        began = time.monotonic()
        code, text = s.run("sudo sentinel-*/bin/sentinel server upgrade")
        took = time.monotonic() - began
        running = [self.api.call("GET", f"/api/v1/runs/{run}")["jobs"][0]["state"] for run in started]
        self.show("this week's build goes over last week's while jobs run", code in (0, 2) and self.release() != old and running == ["running"] * len(started),
                  f"exit {code} after {took:.1f} s: {text}; {old} -> {self.release()}; jobs {running}")
        good, facts = whole(started)
        self.show("the jobs that ran meanwhile ended well, with every line", good and self.intact(kept), facts)
        self.find_work(worker, *waiting)
        self.killed()
        started = begin("a drained worker's update")
        self.api.call("POST", "/api/v1/step-up", {"method": "password", "code": PASSWORD})
        self.api.call("POST", f"/api/v1/workers/{worker}/drain")
        waits = self.push(self.pipeline("container", "", "echo waited"), "waits for the update")
        good, facts = whole(started)
        text = w.ok("sudo sentinel-worker upgrade", timeout=900)
        self.api.call("POST", f"/api/v1/workers/{worker}/undrain")
        ran = self.wait(waits)
        self.show("a drained worker finishes its jobs, is updated, and takes the ones that waited", good and ran["state"] == "passed", f"{text}; {facts}; {self.ended(ran)}")
        started = begin("a busy worker's restart")
        w.ok("sudo systemctl restart sentinel-worker")
        cut = [self.wait(run) for run in started]
        self.show("a worker that is restarted without that cuts its jobs off, and none of them is green", all(run["state"] == "infra_failed" for run in cut), "; ".join(self.ended(run) for run in cut))
        ran = self.quick()
        self.show("a job after the restart", ran["state"] == "passed", self.ended(ran))

        # The way back to last week's build, and forward again. A changed schema makes it say first what would be lost.
        new = self.release()
        code, text = s.run("sudo sentinel server rollback")
        self.show("the way back to last week's build says what it would lose", (code, self.release()) in ((2, new), (0, old)), f"exit {code}: {text}")
        if code == 2:
            text = s.ok("sudo sentinel server rollback --discard-changes")
        self.show("last week's build is back with the data of before", self.release() == old and self.intact(kept), f"{text}; {new} -> {self.release()}, schema {self.schema()}")
        self.retry(self.connected, 120)
        # The copy was taken while the worker was drained, and that is what came back.
        self.api.call("POST", f"/api/v1/workers/{worker}/undrain")
        ran = self.quick()
        self.show("this week's worker runs a job for last week's controller", ran["state"] == "passed", self.ended(ran))
        text = w.ok("sudo sentinel-worker rollback")
        ran = self.quick()
        self.show("a job after the way back of both", ran["state"] == "passed", f"{text}; {self.ended(ran)}")
        code, text = s.run("sudo sentinel-*/bin/sentinel server upgrade")
        text += w.ok("sudo sentinel-worker upgrade", timeout=900)
        ran = self.quick()
        self.show("forward again after the way back", code in (0, 2) and self.release() == new and ran["state"] == "passed", f"exit {code}: {text}; {self.ended(ran)}")

    def upgrade(self):
        s = self.server
        one, kept = self.release(), self.quick()["id"]
        self.unpack("half")
        code, text = s.run("sudo half/bin/sentinel server upgrade")
        self.show("an upgrade that fails halfway through its migrations is taken back", code == 1 and self.release() == one and self.intact(kept),
                  f"exit {code}: {text[-900:]}; now {self.release()}, schema {self.schema()}")
        ran = self.quick()
        self.show("a job after the failed upgrade", ran["state"] == "passed", self.ended(ran))

        self.unpack("two")
        # The reset button, once the new release is the current one.
        boot = s.boot_id()
        s.run(f"sudo setsid sh -c 'two/bin/sentinel server upgrade >/tmp/upgrade.log 2>&1' </dev/null >/dev/null 2>&1 & "
              f"for i in $(seq 3000); do readlink /opt/sentinel/current | grep -q {one} || break; sleep 0.02; done", timeout=600)
        s.power("system_reset")
        s.up(boot)
        self.show("power lost in the middle of an upgrade: nothing is lost", self.intact(kept), f"now {self.release()}, schema {self.schema()}")
        code, text = s.run("sudo two/bin/sentinel server upgrade")
        two = self.release()
        self.show("upgrade to a release with a migration", code in (0, 2) and two != one and self.intact(kept), f"exit {code}: {text}; {one} -> {two}, schema {self.schema()}")
        ran = self.quick()
        self.show("the old worker runs a job for the new controller", ran["state"] == "passed", self.ended(ran))
        text = self.worker.ok("sudo sentinel-worker upgrade")
        ran = self.quick()
        self.show("worker upgrade to another build of the same version", ran["state"] == "passed" and "rollback" in text, text)
        code, text = s.run("sudo sentinel server rollback")
        self.show("rollback says what it would lose", code == 2 and self.release() == two, f"exit {code}: {text}")
        text = s.ok("sudo sentinel server rollback --discard-changes")
        self.show("rollback --discard-changes", self.release() == one and self.intact(kept), f"{text}; now {self.release()}, schema {self.schema()}")
        text = self.worker.ok("sudo sentinel-worker rollback")
        ran = self.quick()
        self.show("a job after the rollback of both", ran["state"] == "passed", f"{text}; {self.ended(ran)}")

    def updates(self) -> dict:
        return self.api.call("GET", "/api/v1/admin/updates")

    def until(self, what: str, good, limit: int) -> dict:
        """What the page of updates says once `good` is so. The controller starts again in between."""
        seen = None

        def look():
            nonlocal seen
            seen = self.updates()
            if not good(seen):
                raise Failed(what)
            return seen

        try:
            return self.retry(look, limit)
        except Exception as error:
            raise Failed(f"{what}: {error}; {json.dumps(seen)[:2500]}; {self.server.run('sudo journalctl --no-pager -n 40 -u sentinel-update')[1][-2500:]}; "
                         f"{self.worker.run('sudo journalctl --no-pager -n 40 -u sentinel-worker-update')[1][-1500:]}") from error

    def update(self):
        a, s, w = self.api, self.server, self.worker
        for machine, unit in ((s, "sentinel-update.path"), (w, "sentinel-worker-update.path")):
            state = machine.ok(f"systemctl show {unit} -p ActiveState,UnitFileState")
            self.show(f"{unit} waits for a request", "ActiveState=active" in state and "UnitFileState=enabled" in state, state)
        releases = Releases(self.work)
        origin = f"repository = 'proof/sentinel'\napi = 'http://10.0.2.2:{RELEASES}'\nkey = '{releases.public}'\n"
        s.ok("sudo tee /etc/sentinel/update.toml >/dev/null && sudo chmod 0644 /etc/sentinel/update.toml", origin)
        w.ok("sudo tee /etc/sentinel-worker/update.toml >/dev/null", origin)
        kept, one = self.quick()["id"], self.release()
        w.ok("sudo mkdir -p /var/lib/sentinel-worker/microvm/windows && sudo touch /var/lib/sentinel-worker/microvm/windows/proof")
        image = w.ok("sudo stat -c '%i %Y %Z' /var/lib/sentinel-worker/microvm/windows/proof")

        def confirmed(number):
            return {"proof": {"confirm": number, "password": PASSWORD}}

        def found(number):
            # A look is refused for a minute after the one before.
            def look():
                a.call("POST", "/api/v1/admin/updates/check", {})
                if (self.updates()["newest"] or {}).get("version") != number:
                    raise Failed(f"{number} was not found")
            return self.retry(look, 120)

        a.call("POST", "/api/v1/step-up", {"method": "password", "code": PASSWORD})
        a.call("PATCH", "/api/v1/admin/settings", {"updates": {"mode": "off"}})
        answer = a.call("POST", "/api/v1/admin/updates/check", {}, want=None)
        asked = len(releases.asked)
        time.sleep(20)
        self.show("switched off, nothing asks for releases", len(releases.asked) == asked and "off" in json.dumps(answer), f"{answer}; asked {releases.asked}")
        a.call("PATCH", "/api/v1/admin/settings", {"updates": {"mode": "tell"}})

        server, worker = (next((Path("/data") / "next").glob(f"*-linux-{kind}.tar.gz")) for kind in ("server", "worker"))
        releases.publish(NEXT, [server, worker])
        bad = self.work / server.name
        shutil.copy(server, bad)
        with bad.open("r+b") as f:
            f.seek(-100, os.SEEK_END)
            byte = f.read(1)
            f.seek(-100, os.SEEK_END)
            f.write(bytes([byte[0] ^ 1]))
        releases.files[server.name] = bad
        found(NEXT)
        a.call("POST", "/api/v1/admin/updates/now", confirmed("sentinel"), want=range(400, 500))
        a.call("POST", "/api/v1/admin/updates/now", confirmed(NEXT))
        last = self.until("the refusal", lambda u: u["last"] and u["last"]["version"] == NEXT and not u["running"], 300)["last"]
        self.show("a package that was tampered with is refused", last["phase"] == "refused" and "digest" in last["message"] and self.release() == one, f"{last}; now {self.release()}")

        # A file that names more than a version, as a controller that somebody took over could leave it.
        s.ok("sudo runuser -u sentinel-server -- sh -c 'ln -s /etc/shadow /var/lib/sentinel/update-request'")
        self.retry(lambda: s.ok("! sudo test -L /var/lib/sentinel/update-request"), 60)
        text = s.ok("sudo journalctl --no-pager -n 20 -u sentinel-update")
        self.show("a link in place of a request is taken away unread", self.release() == one and "root:" not in text, text)
        s.ok("sudo systemctl reset-failed sentinel-update.service || true")

        releases.files[server.name] = server
        job = self.push(self.pipeline("container", "", "echo begun; sleep 120; echo went on").replace("    steps:", self.SMALL + "    steps:"), "a job beside the update")
        self.wait(job, states=("running",), limit=120)
        attempt = a.call("GET", f"/api/v1/runs/{job}")["jobs"][0]["attempt"]
        a.call("POST", "/api/v1/admin/updates/now", confirmed(NEXT))
        now = self.until("the new controller", lambda u: u["installed"] == NEXT and u["last"] and u["last"]["phase"] == "done", 900)
        state = a.call("GET", f"/api/v1/runs/{job}")["state"]
        self.show("the controller updates itself from the page's request", self.release().startswith(NEXT) and self.intact(kept) and now["workers_follow"], f"{one} -> {self.release()}; the job was {state}")
        ran = self.wait(job)
        self.show("a job that ran meanwhile goes on", ran["state"] == "passed" and ran["jobs"][0]["attempt"] == attempt, self.ended(ran))
        self.services()
        now = self.until("the worker", lambda u: all(each["state"] == "current" and each["connected"] for each in u["workers"]), 1500)
        linked = w.ok("readlink /opt/sentinel-worker/current").strip().rsplit("/", 1)[-1]
        self.show("the worker follows by itself", linked.startswith(NEXT), f"now {linked}; {now['workers']}")
        ran = self.quick()
        self.show("and takes jobs again", ran["state"] == "passed", self.ended(ran))
        after = w.ok("sudo stat -c '%i %Y %Z' /var/lib/sentinel-worker/microvm/windows/proof; sudo rm /var/lib/sentinel-worker/microvm/windows/proof")
        self.show("the directory of Windows images is as it was", after == image, f"{image} {after}")

        two = self.release()
        releases.publish(BROKEN, [next((Path("/data") / "broken").glob("*-linux-server.tar.gz")), worker])
        found(BROKEN)
        a.call("POST", "/api/v1/admin/updates/now", confirmed(BROKEN))
        last = self.until("the way back", lambda u: u["last"] and u["last"]["version"] == BROKEN and not u["running"], 900)["last"]
        self.show("a release that does not come up is taken back", last["phase"] == "failed" and self.release() == two and self.intact(kept), f"{last}; now {self.release()}, schema {self.schema()}")
        a.call("POST", "/api/v1/step-up", {"method": "password", "code": PASSWORD})
        a.call("PATCH", "/api/v1/admin/settings", {"updates": {"mode": "auto", "from_hour": 0, "to_hour": 0}})
        found(BROKEN)
        time.sleep(90)
        now = self.updates()
        self.show("and is not tried again by itself", now["last"] == last and not now["running"] and now["newest"]["avoided"], f"{now['last']}; {now['newest']}")
        code, text = s.run("sudo sentinel server update --check")
        self.show("the command says what there is", code == 0 and BROKEN in text, text)
        code, text = s.run("sudo sentinel server update --version 0.0.1")
        self.show("nothing older is installed, whoever asks", code == 2 and "older" in text and self.release() == two, text)
        ran = self.quick()
        self.show("a job after all that", ran["state"] == "passed", self.ended(ran))
        told = [asked for asked in releases.asked if any(word in asked.lower() for word in ("authorization", "cookie", NAME))]
        self.show("what GitHub was asked says nothing about who asks", not told, told or releases.asked[0])
        s.ok("sudo rm /etc/sentinel/update.toml")
        w.ok("sudo rm /etc/sentinel-worker/update.toml")
        releases.server.shutdown()
        denied = s.run("sudo journalctl -k --no-pager | grep -iE 'avc: +denied|type=1326|apparmor=\"DENIED\"' | grep -E 'sentinel' | tail -5")[1] + w.run("sudo journalctl -k --no-pager | grep -iE 'avc: +denied|type=1326' | grep -E 'sentinel' | tail -5")[1]
        self.show("the kernel refused the updaters nothing", not denied.strip(), denied or "no denial in the kernel's log")

    def left(self, machine: Machine) -> list[str]:
        """What is there now and was not before, and the reverse."""
        now, before = machine.files(), self.clean[machine.name]
        return sorted([f"+ {line}" for line in now - before] + [f"- {line}" for line in before - now])

    def remove(self):
        s, w = self.server, self.worker
        kept = self.quick()["id"]
        if self.apart:
            w.ok("set -e\n" + self.apart)
        text = w.ok("sudo sentinel-worker uninstall")
        left = [line for line in self.left(w) if "sentinel" in line]
        (self.record / "worker.left").write_text("\n".join(self.left(w)))
        self.show("worker uninstall leaves nothing of Sentinel", not left, f"{text}; left: {left or 'nothing'}")
        text = s.ok("sudo sentinel server uninstall --keep-data")
        left = [line for line in self.left(s) if "sentinel" in line and "/var/lib/sentinel" not in line and not re.search("/etc/nginx|/data/coolify|sentinel-bridge@|sentinel0", line)]
        owner = s.ok("sudo stat -c '%A %U:%G %n' /var/lib/sentinel /var/lib/sentinel/master.key")
        self.show("uninstall --keep-data keeps the data alone, for root", not left and "root:root" in owner, f"{text}; {owner}; left: {left or 'nothing'}")
        caddy = self.args.proxy == "caddy"
        s.ok(f"rm -rf two half && sudo sentinel-*/bin/sentinel server install --public-url https://{NAME}{' --caddy' if caddy else ''}")
        self.show("a new installation takes the data over", self.intact(kept), "the run from before is there")
        text = s.ok("sudo sentinel server uninstall --delete-data")
        if self.behind:
            s.ok(f"sudo tee {self.proxy_dir()}/docker-compose.yml >/dev/null; sudo rm {self.proxy_dir()}/dynamic/sentinel.*", self.COOLIFY[self.behind])
            s.ok("set -e\n" + self.page("coolify.md")[5])
            self.show("the application outlives Sentinel", self.retry(lambda: self.old_site() or 1 / 0), "https://old.example.com/ answers as before")
        elif not caddy:
            s.ok("sudo rm /etc/nginx/conf.d/sentinel.conf && sudo systemctl reload nginx")
            self.show("the old site outlives Sentinel", self.old_site(), "https://old.example.com/ answers as before")
        (self.record / "controller.left").write_text("\n".join(self.left(s)))
        left = [line for line in self.left(s) if "sentinel" in line]
        self.show("uninstall --delete-data leaves nothing of Sentinel", not left, f"{text}; left: {left or 'nothing'}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("mode", choices=("packages", "run"))
    parser.add_argument("dir", type=Path)
    parser.add_argument("--distro", action="append", choices=list(IMAGES))
    parser.add_argument("--proxy", choices=("caddy", "nginx", "coolify-traefik", "coolify-caddy"), default="caddy")
    parser.add_argument("--images", default="docker.io/library", help="where the jobs' images are; Docker Hub counts pulls per address")
    parser.add_argument("--idle", type=int, default=2, help="minutes the installation is left alone before its journal is read")
    parser.add_argument("--only", type=lambda text: text.split(","), default=[])
    parser.add_argument("--tcg", action="store_true")
    args = parser.parse_args()
    if args.mode == "packages":
        return packages(args.dir.resolve(), microvm=ARCH == "x86_64" and not args.tcg)
    if "INSIDE" not in os.environ:
        return launch(args)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    proofs = [Proof(distro, args) for distro in args.distro or ("debian-13", "ubuntu-24.04", "fedora")]
    good = [proof.all() for proof in proofs]
    for proof in proofs:
        print(f"\n{proof.distro} on {ARCH}: minutes {proof.minutes}")
        for what, fine, _ in proof.shown:
            print(f"  {'ok  ' if fine else 'FAIL'} {what}")
    sys.exit(0 if all(good) else 1)


if __name__ == "__main__":
    main()
