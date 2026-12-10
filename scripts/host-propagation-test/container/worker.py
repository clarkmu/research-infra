#!/usr/bin/env python3
"""RI-2 research-container worker (runs unprivileged inside disposable test containers).

  worker.py supervise   start the R worker and the compute worker, then serve the Python
                        command loop (long-lived processes that predate every dynamic mount)
  worker.py compute     long-running NumPy computation with a heartbeat and periodic file use

Commands come from the host harness through /srv/scratch/ctl/py.req (JSON, fixed operation
names only; there is no eval or shell). Responses go to /srv/scratch/ctl/py.resp.
"""
import ctypes
import errno
import hashlib
import json
import mmap
import os
import subprocess
import sys
import time

CTL = "/srv/scratch/ctl"
HOLD = {}


def atomic_write(path, obj):
    tmp = f"{path}.tmp.{os.getpid()}"
    with open(tmp, "w") as f:
        json.dump(obj, f)
    os.replace(tmp, path)


def err(e):
    return {"errno": e.errno, "error": errno.errorcode.get(e.errno, str(e.errno))}


def try_op(fn):
    try:
        r = fn()
        return {"ok": True, **(r if isinstance(r, dict) else {})}
    except OSError as e:
        return {"ok": False, **err(e)}


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


def mountinfo():
    out = []
    with open("/proc/self/mountinfo") as f:
        for line in f:
            left, _, right = line.partition(" - ")
            p = left.split()
            r = right.split()
            mp = p[4].replace("\\040", " ")
            if not (mp.startswith("/research") or mp.startswith("/home/student") or mp.startswith("/srv/scratch")):
                continue
            opts = set(p[5].split(","))
            out.append({"mnt_id": int(p[0]), "mountpoint": mp, "root": p[3], "fstype": r[0],
                        "flags": sorted(o for o in opts if o in ("ro", "rw", "nosuid", "nodev", "noexec", "nosymfollow")),
                        "propagation": " ".join(t for t in p[6:] if ":" in t or t == "unbindable") or "private"})
    return out


def mutate(d, existing):
    """Every write-class operation against an existing file and directory; returns errno per op."""
    f = os.path.join(d, existing)
    libc = ctypes.CDLL(None, use_errno=True)

    def setxattr():
        rc = libc.setxattr(os.fsencode(f), b"user.ri2", b"x", 1, 0)
        if rc < 0:
            e = ctypes.get_errno()
            raise OSError(e, os.strerror(e))

    def rename_within():
        os.rename(f, os.path.join(d, "ri2-renamed.txt"))
        os.rename(os.path.join(d, "ri2-renamed.txt"), f)  # restore (only reached on a writable mount)

    # Non-destructive first; rename, unlink and rmdir last, so a writable control mount reports every op.
    ops = {
        "create": lambda: os.close(os.open(os.path.join(d, "ri2-new.txt"), os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o644)),
        "open_write": lambda: os.close(os.open(f, os.O_WRONLY)),
        "open_append": lambda: os.close(os.open(f, os.O_WRONLY | os.O_APPEND)),
        "chmod": lambda: os.chmod(f, 0o666),
        "chown_self": lambda: os.chown(f, os.getuid(), os.getgid()),
        "utime": lambda: os.utime(f, None),
        "setxattr": setxattr,
        "symlink": lambda: os.symlink("/etc/passwd", os.path.join(d, "ri2-link")),
        "hardlink": lambda: os.link(f, os.path.join(d, "ri2-hard")),
        "mkfifo": lambda: os.mkfifo(os.path.join(d, "ri2-fifo")),
        "mkdir": lambda: os.mkdir(os.path.join(d, "ri2-dir")),
        "rename_within": rename_within,
        "rename_out": lambda: os.rename(f, "/srv/scratch/ri2-stolen.txt"),
        "open_trunc": lambda: os.close(os.open(f, os.O_WRONLY | os.O_TRUNC)),
        "truncate": lambda: os.truncate(f, 0),
        "unlink": lambda: os.unlink(f),
        "rmdir_parent": lambda: os.rmdir(d),
    }
    return {k: try_op(v) for k, v in ops.items()}


def sci(d):
    import numpy as np
    out = {}
    out["numpy_load"] = try_op(lambda: {"sum": float(np.load(os.path.join(d, "matrix.npy")).sum())})

    def pd_op():
        import pandas as pd
        df = pd.read_csv(os.path.join(d, "table.csv"))
        return {"rows": int(len(df)), "group_sum": {str(k): float(v) for k, v in df.groupby("group")["value"].sum().items()}}
    out["pandas_csv"] = try_op(pd_op)

    def h5_op():
        import h5py
        with h5py.File(os.path.join(d, "array.h5"), "r") as h:
            return {"sum": float(h["x"][:].sum()), "shape": list(h["x"].shape)}
    out["h5py"] = try_op(h5_op)

    def mm():
        a = np.memmap(os.path.join(d, "mmap.bin"), dtype="float64", mode="r")
        return {"sum": float(a.sum()), "n": int(a.size)}
    out["np_memmap"] = try_op(mm)
    return out


def throughput(d, size_mb, name):
    p = os.path.join(d, name)
    buf = os.urandom(1 << 20)
    t0 = time.monotonic()
    fd = os.open(p, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o644)
    for _ in range(size_mb):
        os.write(fd, buf)
    os.fsync(fd)
    t1 = time.monotonic()
    os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
    os.close(fd)
    fd = os.open(p, os.O_RDONLY)
    os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
    t2 = time.monotonic()
    while os.read(fd, 1 << 20):
        pass
    t3 = time.monotonic()
    os.close(fd)
    os.unlink(p)
    return {"write_MBps": round(size_mb / (t1 - t0), 1), "read_MBps": round(size_mb / (t3 - t2), 1), "size_mb": size_mb}


def smallfiles(d, n, size):
    sub = os.path.join(d, f"ri2-small-{os.getpid()}")
    os.mkdir(sub)
    data = b"x" * size
    t0 = time.monotonic()
    for i in range(n):
        with open(os.path.join(sub, f"f{i:05d}"), "wb") as f:
            f.write(data)
    t1 = time.monotonic()
    for i in range(n):
        with open(os.path.join(sub, f"f{i:05d}"), "rb") as f:
            f.read()
    t2 = time.monotonic()
    for i in range(n):
        os.unlink(os.path.join(sub, f"f{i:05d}"))
    os.rmdir(sub)
    t3 = time.monotonic()
    return {"n": n, "size": size, "create_per_s": round(n / (t1 - t0)), "read_per_s": round(n / (t2 - t1)),
            "unlink_per_s": round(n / (t3 - t2))}


def find_names(roots, names):
    hits = []
    for r in roots:
        for dp, dns, fns in os.walk(r, onerror=lambda e: None):
            for fn in fns:
                if fn in names:
                    hits.append(os.path.join(dp, fn))
    return hits


def wait(p, timeout, want):
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        if os.path.exists(p) == want:
            return {"seen": True, "t": time.monotonic(), "waited": time.monotonic() - t0}
        time.sleep(0.0002)
    return {"seen": False, "waited": timeout}


def handle(req):
    op, a = req["op"], req.get("args", {})
    if op == "ping":
        return {"pid": os.getpid(), "uid": os.getuid(), "started": START}
    if op == "listdir":
        return try_op(lambda: {"entries": sorted(os.listdir(a["p"]))})
    if op == "stat":
        return try_op(lambda: (lambda s: {"dev": s.st_dev, "ino": s.st_ino, "size": s.st_size, "nlink": s.st_nlink})(os.stat(a["p"])))
    if op == "read":
        return try_op(lambda: {"sha256": sha(a["p"]), "head": open(a["p"], "rb").read(64).decode("latin-1")})
    if op == "write":
        def w():
            with open(a["p"], "w") as f:
                f.write(a["data"])
        return try_op(w)
    if op == "wait_exists":
        return wait(a["p"], a.get("timeout", 10), True)
    if op == "wait_gone":
        return wait(a["p"], a.get("timeout", 10), False)
    if op == "mutate":
        return mutate(a["dir"], a["file"])
    if op == "sci":
        return sci(a["dir"])
    if op == "mountinfo":
        return {"mounts": mountinfo()}
    if op == "hold_open":
        def h():
            mode = {"r": os.O_RDONLY, "w": os.O_WRONLY | os.O_APPEND}[a["mode"]]
            HOLD[a["key"]] = os.open(a["p"], mode)
            return {"fd": HOLD[a["key"]]}
        return try_op(h)
    if op == "hold_mmap":
        def hm():
            fd = os.open(a["p"], os.O_RDONLY)
            HOLD[a["key"]] = mmap.mmap(fd, 0, prot=mmap.PROT_READ)
            os.close(fd)
        return try_op(hm)
    if op == "mmap_read":
        return try_op(lambda: {"sha256": hashlib.sha256(HOLD[a["key"]][:]).hexdigest()})
    if op == "fd_read":
        return try_op(lambda: {"data": os.pread(HOLD[a["key"]], 64, 0).decode("latin-1")})
    if op == "fd_write":
        def fw():
            n = os.write(HOLD[a["key"]], a["data"].encode())
            os.fsync(HOLD[a["key"]])
            return {"written": n}
        return try_op(fw)
    if op == "release":
        for k in list(HOLD):
            v = HOLD.pop(k)
            v.close() if isinstance(v, mmap.mmap) else os.close(v)
        os.chdir("/srv/scratch")
        return {"released": True}
    if op == "chdir":
        return try_op(lambda: os.chdir(a["p"]))
    if op == "cwd_list":
        return try_op(lambda: {"entries": sorted(os.listdir("."))})
    if op == "cwd_create":
        def cc():
            with open(a["name"], "w") as f:
                f.write(a.get("data", "cwd"))
        return try_op(cc)
    if op == "sci":
        return sci(a["dir"])
    if op == "throughput":
        return try_op(lambda: throughput(a["dir"], a["size_mb"], a["name"]))
    if op == "smallfiles":
        return try_op(lambda: smallfiles(a["dir"], a["n"], a["size"]))
    if op == "find_names":
        return {"hits": find_names(a["roots"], set(a["names"]))}
    return {"error": f"unknown op {op}"}


def serve(name):
    req_p, resp_p = f"{CTL}/{name}.req", f"{CTL}/{name}.resp"
    last = None
    while True:
        try:
            with open(req_p) as f:
                req = json.load(f)
        except (OSError, ValueError):
            time.sleep(0.002)
            continue
        if req.get("seq") == last:
            time.sleep(0.002)
            continue
        last = req["seq"]
        t0 = time.monotonic()
        try:
            res = handle(req)
        except Exception as e:  # noqa: BLE001 - report, keep serving
            res = {"exception": f"{type(e).__name__}: {e}"}
        atomic_write(resp_p, {"seq": last, "t_start": t0, "t_end": time.monotonic(), "result": res})


def compute():
    import numpy as np
    a = np.random.default_rng(1).random((256, 256))
    n, last, max_gap, file_errors, file_reads = 0, time.monotonic(), 0.0, 0, 0
    last_status = 0.0
    while True:
        a = (a @ a.T) / 256.0
        n += 1
        now = time.monotonic()
        max_gap = max(max_gap, now - last)
        last = now
        if now - last_status > 0.2:
            try:
                with open("/research/Personal/table.csv", "rb") as f:
                    f.read(4096)
                file_reads += 1
            except OSError:
                file_errors += 1
            atomic_write(f"{CTL}/compute.status", {"pid": os.getpid(), "n": n, "t": now, "max_gap": max_gap,
                                                   "file_reads": file_reads, "file_errors": file_errors,
                                                   "started": START})
            last_status = now


START = time.monotonic()
if __name__ == "__main__":
    mode = sys.argv[1]
    os.makedirs(CTL, exist_ok=True)
    if mode == "supervise":
        here = os.path.dirname(os.path.abspath(__file__))
        procs = [subprocess.Popen(["Rscript", os.path.join(here, "worker.R")]),
                 subprocess.Popen([sys.executable, os.path.abspath(__file__), "compute"])]
        atomic_write(f"{CTL}/supervisor.status", {"pid": os.getpid(), "children": [p.pid for p in procs], "started": START})
        serve("py")
    elif mode == "compute":
        compute()
