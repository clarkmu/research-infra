#!/usr/bin/env python3
"""Emulated research container for the RI-4/5 disposable acceptance (never host evidence).

Runs as root inside the disposable privileged ``ri-acc-ri5-*`` container, whose mount namespace
stands in for the host's. An emulated research container is a process tree with its own mount
namespace and cgroup, set up the way Docker sets up a research container: the view bound at
/research with rslave propagation, the home at /home/student (rslave), the scratch directory at
/srv/scratch (private); every fixture path (persistent root, state, views root, repository)
detached, so the container sees only what is bound; then uid/gid = the data uid, no
supplementary groups, no capabilities, no_new_privs.

    emu_container.py start <view_path> <home_path|-> <scratch_path> <uid> <gid> <hide>...   -> {"pid","id","cgroup_id"}
    emu_container.py exec <pid> <uid> <gid> -- CMD...     (run CMD inside, as uid/gid)
    emu_container.py stop <pid> <id>
"""
import ctypes
import json
import os
import secrets
import signal
import sys
import time

libc = ctypes.CDLL(None, use_errno=True)
MS_REC, MS_BIND, MS_PRIVATE, MS_SLAVE, MNT_DETACH = 16384, 4096, 1 << 18, 1 << 19, 2
PR_SET_NO_NEW_PRIVS = 38
CGROUP = "/sys/fs/cgroup/ri-emu"


def mount(src, dst, flags):
    if libc.mount(src and src.encode(), dst.encode(), None, ctypes.c_ulong(flags), None) != 0:
        e = ctypes.get_errno()
        raise OSError(e, f"mount {src} {dst}: {os.strerror(e)}")


def drop(uid, gid):
    os.setgroups([])
    os.setgid(gid)
    os.setuid(uid)
    libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)


def start(view, home, scratch, uid, gid, hide):
    cid = secrets.token_hex(32)
    os.makedirs(CGROUP, exist_ok=True)
    cg = os.path.join(CGROUP, cid)
    os.mkdir(cg)
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r)
        try:
            with open(os.path.join(cg, "cgroup.procs"), "w") as f:
                f.write(str(os.getpid()))
            os.unshare(os.CLONE_NEWNS)
            mount(None, "/", MS_REC | MS_SLAVE)
            for path, src, prop in (("/research", view, MS_SLAVE), ("/home/student", home, MS_SLAVE),
                                    ("/srv/scratch", scratch, MS_PRIVATE)):
                if src in (None, "-"):
                    continue
                os.makedirs(path, exist_ok=True)
                mount(src, path, MS_BIND | MS_REC)
                mount(None, path, MS_REC | prop)
            for path in hide:           # what a real container would never have
                if libc.umount2(path.encode(), MNT_DETACH) != 0:
                    raise OSError(ctypes.get_errno(), f"umount {path}")
            os.chdir("/")
            drop(uid, gid)
            os.write(w, b"ok")
            os.close(w)
            os.setsid()
            devnull = os.open("/dev/null", os.O_RDWR)
            for fd in (0, 1, 2):
                os.dup2(devnull, fd)
            os.execv("/bin/sleep", ["sleep", "infinity"])
        except BaseException as exc:  # noqa: BLE001
            os.write(w, f"error {exc}".encode())
            os._exit(1)
    os.close(w)
    msg = os.read(r, 4096).decode()
    if msg != "ok":
        raise SystemExit(msg)
    print(json.dumps({"pid": pid, "id": cid, "cgroup_id": os.stat(cg).st_ino}))


def run(pid, uid, gid, cmd):
    fd = os.open(f"/proc/{pid}/ns/mnt", os.O_RDONLY)
    os.setns(fd, os.CLONE_NEWNS)
    os.close(fd)
    cg = [line.split("::", 1)[1].strip() for line in open(f"/proc/{pid}/cgroup") if line.startswith("0::")]
    if cg:
        with open(f"/sys/fs/cgroup{cg[0]}/cgroup.procs", "w") as f:
            f.write(str(os.getpid()))
    os.chdir("/")
    drop(uid, gid)
    os.environ.update({"HOME": "/home/student", "PATH": "/usr/local/bin:/usr/bin:/bin"})
    os.execvp(cmd[0], cmd)


def stop(pid, cid):
    cg = os.path.join(CGROUP, cid)
    try:
        with open(os.path.join(cg, "cgroup.procs")) as f:
            pids = [int(p) for p in f.read().split()]
    except OSError:
        pids = [pid]
    for p in pids:
        try:
            os.kill(p, signal.SIGKILL)
        except ProcessLookupError:
            pass
    for _ in range(100):
        try:
            os.rmdir(cg)
            break
        except OSError:
            time.sleep(0.05)
    try:
        os.waitpid(pid, os.WNOHANG)
    except ChildProcessError:
        pass
    print(json.dumps({"stopped": cid}))


if __name__ == "__main__":
    a = sys.argv[1:]
    if a[0] == "start":
        start(a[1], a[2], a[3], int(a[4]), int(a[5]), a[6:])
    elif a[0] == "exec":
        run(int(a[1]), int(a[2]), int(a[3]), a[a.index("--") + 1:])
    elif a[0] == "stop":
        stop(int(a[1]), a[2])
