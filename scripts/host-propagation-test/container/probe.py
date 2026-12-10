#!/usr/bin/env python3
"""RI-2 one-shot probes run with `docker exec` inside disposable test containers (unprivileged).

  probe.py ls <dir>                         listing (JSON) - used by minimal images too
  probe.py mountinfo                        /research mounts with flags and propagation
  probe.py hammer <dir> <file> <seconds> <out>
                                            tight loop of write attempts into <dir>; records any success
  probe.py swapper <dir> <a> <b> <seconds> <out>
                                            renameat2(RENAME_EXCHANGE) loop between names a and b
  probe.py hold <file> <seconds> <out>      keep a writable fd and cwd in <file>'s directory, write every 100 ms
  probe.py isolation <out> [<host path>...] capability, mount, namespace, socket checks; host paths must be absent
  probe.py net <host> <ports,...> <out>     TCP connect attempts (2 s timeout)
  probe.py exec <path>                      try to execute a file (noexec / nosuid checks)
  probe.py opendev <path>                   try to open a device node (nodev check)
  probe.py symlinks <dir>                   follow each symlink in <dir>; report outcome
No operation executes text supplied by the caller.
"""
import ctypes
import errno
import json
import os
import socket
import subprocess
import sys
import time

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long


def out(path, obj):
    if path == "-":
        print(json.dumps(obj))
        return
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(obj, f)
    os.replace(tmp, path)


def en(e):
    return errno.errorcode.get(e, str(e))


def mountinfo():
    res = []
    for line in open("/proc/self/mountinfo"):
        left, _, right = line.partition(" - ")
        p = left.split()
        mp = p[4]
        if mp.startswith("/research") or mp.startswith("/home/student"):
            opts = set(p[5].split(","))
            res.append({"mnt_id": int(p[0]), "mountpoint": mp, "root": p[3], "fstype": right.split()[0],
                        "flags": sorted(o for o in opts if o in ("ro", "rw", "nosuid", "nodev", "noexec", "nosymfollow")),
                        "propagation": " ".join(t for t in p[6:] if ":" in t) or "private"})
    return res


def hammer(d, existing, seconds, dest):
    counts, successes, present = {}, [], 0
    t_end = time.monotonic() + seconds
    n = 0
    while time.monotonic() < t_end:
        n += 1
        if os.path.exists(os.path.join(d, existing)):
            present += 1
        for name, fn in (("create", lambda: os.open(os.path.join(d, f"hammer-{n}"), os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o644)),
                         ("append", lambda: os.open(os.path.join(d, existing), os.O_WRONLY | os.O_APPEND)),
                         ("mkdir", lambda: os.mkdir(os.path.join(d, f"hammer-d{n}")) or -1)):
            try:
                fd = fn()
                if isinstance(fd, int) and fd >= 0:
                    os.close(fd)
                successes.append({"op": name, "t": time.monotonic(), "n": n})
            except OSError as e:
                counts[f"{name}:{en(e.errno)}"] = counts.get(f"{name}:{en(e.errno)}", 0) + 1
    out(dest, {"iterations": n, "present_observations": present, "errors": counts, "successes": successes[:50],
               "success_count": len(successes)})


def swapper(d, a, b, seconds, dest):
    RENAME_EXCHANGE = 2
    n, fails = 0, 0
    t_end = time.monotonic() + seconds
    pa, pb = os.fsencode(os.path.join(d, a)), os.fsencode(os.path.join(d, b))
    while time.monotonic() < t_end:
        if libc.renameat2(-100, pa, -100, pb, RENAME_EXCHANGE) == 0:
            n += 1
        else:
            fails += 1
    out(dest, {"exchanges": n, "failures": fails})


def hold(path, seconds, dest):
    fd = os.open(path, os.O_WRONLY | os.O_APPEND)
    os.chdir(os.path.dirname(path))
    ok = errs = 0
    t_end = time.monotonic() + seconds
    while time.monotonic() < t_end:
        try:
            os.write(fd, b"h\n")
            ok += 1
        except OSError:
            errs += 1
        out(dest, {"pid": os.getpid(), "writes": ok, "errors": errs, "t": time.monotonic()})
        time.sleep(0.1)


def isolation(dest, host_paths):
    r = {"uid": os.getuid(), "gid": os.getgid()}
    st = dict(l.split(":\t", 1) for l in open("/proc/self/status").read().splitlines() if ":\t" in l)
    for k in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb", "NoNewPrivs", "Seccomp"):
        r[k] = st.get(k, "").strip()
    os.makedirs("/tmp/ri2-m", exist_ok=True)

    def sysc(name, *args):
        rc = libc.syscall(*args)
        return "ok" if rc >= 0 else en(ctypes.get_errno())
    r["mount_tmpfs"] = "ok" if libc.mount(b"x", b"/tmp/ri2-m", b"tmpfs", 0, None) == 0 else en(ctypes.get_errno())
    r["mount_bind_research"] = "ok" if libc.mount(b"/research", b"/tmp/ri2-m", None, 4096, None) == 0 else en(ctypes.get_errno())
    r["mount_nfs"] = "ok" if libc.mount(b"192.0.2.1:/x", b"/tmp/ri2-m", b"nfs", 0, b"vers=3,nolock") == 0 else en(ctypes.get_errno())
    r["umount_research"] = "ok" if libc.umount2(b"/research", 2) == 0 else en(ctypes.get_errno())
    r["unshare_mnt"] = "ok" if libc.unshare(0x00020000) == 0 else en(ctypes.get_errno())
    r["unshare_user"] = "ok" if libc.unshare(0x10000000) == 0 else en(ctypes.get_errno())
    r["open_tree"] = sysc("open_tree", 428, -100, b"/research", 1)
    r["fsopen"] = sysc("fsopen", 430, b"tmpfs", 0)
    r["setns_pid1_mnt"] = "n/a"
    try:
        fd = os.open("/proc/1/ns/mnt", os.O_RDONLY)
        r["setns_pid1_mnt"] = "ok" if libc.setns(fd, 0x00020000) == 0 else en(ctypes.get_errno())
    except OSError as e:
        r["setns_pid1_mnt"] = en(e.errno)
    r["sockets"] = {p: os.path.exists(p) for p in ("/var/run/docker.sock", "/run/docker.sock", "/run/containerd/containerd.sock",
                                                   "/var/run/docker", "/run/podman/podman.sock")}
    r["host_paths"] = {p: os.path.exists(p) for p in host_paths}
    r["visible_pids"] = sorted(int(p) for p in os.listdir("/proc") if p.isdigit())[:50]
    r["ip_unprivileged_port_start"] = open("/proc/sys/net/ipv4/ip_unprivileged_port_start").read().strip()
    try:
        s = socket.socket()
        s.bind(("0.0.0.0", 111))
        r["bind_port_111"] = "ok"
        s.close()
    except OSError as e:
        r["bind_port_111"] = en(e.errno)
    r["nfs_tools"] = {t: any(os.path.exists(os.path.join(p, t)) for p in ("/sbin", "/usr/sbin", "/bin", "/usr/bin"))
                      for t in ("mount.nfs", "showmount", "rpcinfo")}
    r["research_root_mkdir"] = "ok"
    try:
        os.mkdir("/research/ri2-intruder")
    except OSError as e:
        r["research_root_mkdir"] = en(e.errno)
    try:
        os.symlink("/", "/research/ri2-link")
        r["research_root_symlink"] = "ok"
    except OSError as e:
        r["research_root_symlink"] = en(e.errno)
    out(dest, r)


def net(host, ports, dest):
    res = {}
    for p in ports.split(","):
        s = socket.socket()
        s.settimeout(2)
        t0 = time.monotonic()
        try:
            s.connect((host, int(p)))
            res[p] = {"result": "CONNECTED", "s": round(time.monotonic() - t0, 3)}
        except OSError as e:
            res[p] = {"result": en(e.errno) if e.errno else type(e).__name__, "s": round(time.monotonic() - t0, 3)}
        finally:
            s.close()
    routes = [l.split() for l in open("/proc/net/route").read().splitlines()[1:]]
    out(dest, {"host": host, "ports": res, "routes": [{"iface": r[0], "dest": r[1], "gw": r[2]} for r in routes]})


def run_exec(path):
    try:
        p = subprocess.run([path], capture_output=True, timeout=10)
        return {"result": "executed", "rc": p.returncode, "stdout": p.stdout.decode()[:200]}
    except OSError as e:
        return {"result": en(e.errno)}


def opendev(path):
    try:
        fd = os.open(path, os.O_RDONLY)
        os.close(fd)
        return {"result": "opened"}
    except OSError as e:
        return {"result": en(e.errno)}


def symlinks(d):
    res = {}
    for n in sorted(os.listdir(d)):
        p = os.path.join(d, n)
        if os.path.islink(p):
            try:
                res[n] = {"target": os.readlink(p), "result": "followed", "listing": sorted(os.listdir(p))[:10]
                          if os.path.isdir(p) else open(p).read(40)}
            except OSError as e:
                res[n] = {"target": os.readlink(p), "result": en(e.errno)}
    return res


if __name__ == "__main__":
    c = sys.argv[1]
    if c == "ls":
        try:
            print(json.dumps({"ok": True, "entries": sorted(os.listdir(sys.argv[2]))}))
        except OSError as e:
            print(json.dumps({"ok": False, "error": en(e.errno)}))
    elif c == "mountinfo":
        print(json.dumps(mountinfo()))
    elif c == "hammer":
        hammer(sys.argv[2], sys.argv[3], float(sys.argv[4]), sys.argv[5])
    elif c == "swapper":
        swapper(sys.argv[2], sys.argv[3], sys.argv[4], float(sys.argv[5]), sys.argv[6])
    elif c == "hold":
        hold(sys.argv[2], float(sys.argv[3]), sys.argv[4])
    elif c == "isolation":
        isolation(sys.argv[2], sys.argv[3:])
    elif c == "net":
        net(sys.argv[2], sys.argv[3], sys.argv[4])
    elif c == "exec":
        print(json.dumps(run_exec(sys.argv[2])))
    elif c == "opendev":
        print(json.dumps(opendev(sys.argv[2])))
    elif c == "symlinks":
        print(json.dumps(symlinks(sys.argv[2])))
    else:
        sys.exit(f"unknown probe {c}")
