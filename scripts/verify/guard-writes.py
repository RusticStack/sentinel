"""Lifts the limit on writes while somebody waits behind it for too long, and puts it back.

guard-writes.py DIRECTORY STATE WHILE GROUP...: it ends when the control group WHILE does. DIRECTORY is on the limited disk, STATE a file that a restart of the machine
removes, GROUP a control group with an io.max for that disk.

What a job writes with direct I/O queues at the limit without a bound. An fsync behind it cannot be ended, and a kernel with
kernel.hung_task_panic=1 restarts the machine after kernel.hung_task_timeout_secs. Without the limit the queue is on the disk in
seconds.
"""
import json, os, signal, sys, time

LOOK, LONG, CALM = 5, 40, 30
# Who waits this long after the limit is gone waits for something else.
OTHERS = 60
data, state, alive, *groups = sys.argv[1:3] + ["/sys/fs/cgroup/" + group for group in sys.argv[3:]]

def say(level, text):
    # The number is the priority the journal gives the line.
    print("<%d>%s" % (level, text), flush=True)


def read(path):
    try:
        with open(path) as file:
            return file.read()
    except OSError:
        return ""


def limits():
    """What each group may write to the disk, for those that have a limit."""
    dev = os.stat(data).st_dev
    device, found = "%d:%d" % (os.major(dev), os.minor(dev)), {}
    for group in groups:
        for line in read(group + "/io.max").splitlines():
            of, *words = line.split()
            wbps = next((word for word in words if word.startswith("wbps=")), "wbps=max")
            if of == device and wbps != "wbps=max":
                found[group + "/io.max"] = "%s %s" % (device, wbps)
    return found


def put(path, text):
    try:
        with open(path, "w") as file:
            file.write(text)
    except OSError as error:
        say(3, "cannot write %s: %s" % (path, error))


def lift(old):
    with open(state + ".new", "w") as file:
        json.dump(old, file)
    os.rename(state + ".new", state)
    for path, line in old.items():
        put(path, line.split()[0] + " wbps=max")


def put_back():
    try:
        with open(state) as file:
            old = json.load(file)
    except FileNotFoundError:
        return
    now = limits()
    for path, line in old.items():
        # Somebody may have set another one meanwhile.
        if path not in now:
            put(path, line)
    os.unlink(state)


def waiting():
    """Every thread in an uninterruptible wait, with how often it has been switched, as the kernel's own check looks at it."""
    found = {}
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            threads = os.listdir("/proc/%s/task" % pid)
        except OSError:
            continue
        for thread in threads:
            path = "/proc/%s/task/%s/" % (pid, thread)
            head, _, rest = read(path + "stat").rpartition(") ")
            if rest.startswith("D"):
                switches = [line for line in read(path + "status").splitlines() if "ctxt_switches" in line]
                found[(thread, head.partition("(")[2], *switches)] = None
    return found


pressure, cpus = None, os.cpu_count()


def stalled():
    """Whether anything may have waited for a disk since the last look. One wait counts for as much as one processor."""
    global pressure
    text = read("/proc/pressure/io")
    if not text:
        return True
    last, pressure = pressure, int(text.split("total=")[1].split()[0])
    return last is None or pressure - last > LOOK * 1e6 / cpus / 4


signal.pthread_sigmask(signal.SIG_BLOCK, [signal.SIGTERM, signal.SIGINT])
put_back()
since, others, lifted, calm, ending = {}, set(), None, 0, False
began = time.monotonic()
while True:
    # The run it guards starts a moment later.
    ending = ending or (not os.path.isdir(alive) and time.monotonic() - began > 60)
    now = time.monotonic()
    if stalled() or since or lifted is not None:
        since = {key: since.get(key, now) for key in waiting()}
        others &= since.keys()
        behind = {key: now - at for key, at in since.items() if key not in others and at < now}
        longest = max(behind.items(), key=lambda item: item[1], default=None)
        if longest and (longest[1] >= LONG or ending):
            old = limits()
            if old:
                lift(old)
                lifted = now
                say(3, "THE LIMIT ON WRITES IS OFF: %s (%s) has waited %.0f s without a switch, and nothing else ends that wait: %s" % (
                    longest[0][1], longest[0][0], longest[1], ", ".join(old.values())))
        if lifted is not None:
            if now - lifted >= OTHERS:
                others |= {key for key in behind if since[key] < lifted}
            if behind.keys() - others:
                calm = now
            calm = max(calm, lifted)
            if now - calm >= (LOOK if ending else CALM) or (ending and now - lifted > OTHERS):
                put_back()
                say(4, "the limit on writes is back after %.0f s" % (now - lifted))
                lifted = None
    if ending and lifted is None:
        break
    if ending:
        time.sleep(LOOK)
    elif signal.sigtimedwait([signal.SIGTERM, signal.SIGINT], LOOK):
        ending = True
