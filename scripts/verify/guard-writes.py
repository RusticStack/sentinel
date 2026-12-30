"""Lifts the limit on writes while somebody waits behind it for too long, as the worker's guard does it (worker_host/guard.rs).

guard-writes.py DIRECTORY WHILE SLICE...: DIRECTORY is on the limited disk, SLICE a unit that systemd was told an
IOWriteBandwidthMax for. It ends when the control group WHILE is gone, or never if that is -.
"""
import os, signal, subprocess, sys, time

data, alive, *slices = sys.argv[1:]
LIFTED, OFTEN = 60, 3
# As long as the wait that the limit was lifted for goes on: a queue that takes longer to drain would be held back again.
LONGEST = 180


def say(level, text):
    # The number is the priority the journal gives the line.
    print("<%d>%s" % (level, text), flush=True)


def read(path):
    try:
        with open(path, errors="replace") as file:
            return file.read()
    except OSError:
        return ""


patience = int(read("/proc/sys/kernel/hung_task_timeout_secs") or 0) or 120
LONG = min(40, patience / 3)
LOOK = max(0.5, min(5, LONG / 8))


def device():
    """The number of the disk now, None when it is not mounted."""
    try:
        if not os.path.ismount(data):
            return None
        dev = os.stat(data).st_dev
        return "%d:%d" % (os.major(dev), os.minor(dev))
    except OSError:
        return None


def number(path):
    if path.startswith("/dev/"):
        return read("/sys/class/block/%s/dev" % path[5:]).strip()
    try:
        dev = os.stat(path).st_dev
    except FileNotFoundError:
        return ""
    return "%d:%d" % (os.major(dev), os.minor(dev))


def told(slice_):
    """What systemd was told, whatever io.max says just now."""
    out = subprocess.run(["systemctl", "show", "--property=IOWriteBandwidthMax", slice_], check=True, capture_output=True, text=True, timeout=30).stdout
    lines = [line.partition("=")[2].rpartition(" ") for line in out.splitlines()]
    return min((int(rate) for path, _, rate in lines if path and rate.isdigit() and number(path) == device()), default="max")


def put(rates):
    disk = device()
    for slice_, rate in zip(slices, rates):
        # user-1000.slice is in user.slice.
        parts = slice_.removesuffix(".slice").split("-")
        path = "/".join("-".join(parts[: n + 1]) + ".slice" for n in range(len(parts)))
        try:
            if disk:
                with open("/sys/fs/cgroup/%s/io.max" % path, "w") as file:
                    file.write("%s wbps=%s" % (disk, rate))
        except FileNotFoundError:
            pass
        except OSError as error:
            say(3, "cannot write the limit of %s: %s" % (slice_, error))


def lift():
    put(["max"] * len(slices))


def put_back():
    try:
        put([told(slice_) for slice_ in slices])
        return False
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        say(3, "the limit on writes is not set: %s" % error)
        return True


def waits():
    """Every thread in an uninterruptible wait, and nothing that changes while it lasts."""
    found = set()
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            threads = os.listdir("/proc/%s/task" % pid)
        except OSError:
            continue
        for thread in threads:
            path = "/proc/%s/task/%s/" % (pid, thread)
            head, _, rest = read(path + "stat").rpartition(") ")
            # Whoever waits for its child of a vfork can be ended, and the kernel does not count it.
            if rest.startswith("D") and read(path + "wchan").strip() != "kernel_clone":
                switches = [line for line in read(path + "status").splitlines() if "ctxt_switches" in line]
                found.add((thread, rest.split()[19], head.partition("(")[2], *switches))
    return found


pressure, one = None, LOOK * 1e6 / max(2, read("/proc/stat").count("\ncpu")) / 4


def rose():
    """Whether anything may have waited for a disk since the last look. One wait counts for as much as one processor."""
    global pressure
    text = read("/proc/pressure/io")
    if not text:
        return True
    last, pressure = pressure, int(text.split("\n")[0].split("total=")[1])
    return last is None or pressure - last > one


signal.pthread_sigmask(signal.SIG_BLOCK, [signal.SIGTERM, signal.SIGINT])
others, lifted, lifts = set(), None, []
# One that was killed may have left the limit lifted.
owed = put_back()
began = time.monotonic()
# Nobody knows since when those wait who do already, so they get two looks and no more.
since = dict.fromkeys(waits(), began - LONG + 2 * LOOK)
while True:
    now = time.monotonic()
    if rose() or since or owed or lifted is not None:
        since = {wait: since.get(wait, now) for wait in waits()}
        others &= since.keys()
        behind = [(at, wait) for wait, at in since.items() if wait not in others]
        if lifted is not None and now - lifted < (LONGEST if any(at <= lifted for at, _ in behind) else LIFTED):
            # systemd sets the limit again whenever it is told anything about the slice.
            lift()
        elif lifted is not None:
            # They wait for something else.
            others |= {wait for at, wait in behind if at <= lifted}
            lifted, owed = None, put_back()
            say(4, "the limit on writes is back")
            if len(lifts) > OFTEN:
                say(3, "the limit on writes had to be lifted %d times within an hour" % len(lifts))
        else:
            if owed:
                owed = put_back()
            if behind and now - min(behind)[0] >= LONG:
                lift()
                at, wait = min(behind)
                say(3, "THE LIMIT ON WRITES IS OFF for %d s or as long as this lasts: %r (%s) waits for too long without a break, and nothing else ends that" % (LIFTED, wait[2], wait[0]))
                lifted, lifts = now, [at for at in lifts if now - at < 3600] + [now]
    # The run it guards starts a moment later. What a run leaves in the queue is waited for as well.
    if alive != "-" and now - began > 60 and lifted is None and not since and not os.path.isdir("/sys/fs/cgroup/" + alive):
        break
    if signal.sigtimedwait([signal.SIGTERM, signal.SIGINT], LOOK):
        break
ending = time.monotonic()
while (now := time.monotonic()) - ending < LIFTED and device():
    since = {wait: since.get(wait, now) for wait in waits() - others}
    # On a busy machine somebody always waits for a moment.
    if since and now - min(since.values()) >= 2:
        lift()
    elif not since or now - ending > 2:
        break
    time.sleep(1)
put_back()
