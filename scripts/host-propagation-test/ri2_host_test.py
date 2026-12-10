#!/usr/bin/env python3
"""RI-2 privileged host mount propagation test (operator-run, disposable resources only).

PURPOSE
  Establish, with real host mount operations, whether a root process in the HOST mount
  namespace can expose and withdraw directories in already-running, unprivileged research
  containers through shared view mounts bound rslave, with flags fixed before exposure.
  It is test tooling for milestone RI-2, not the RI-5 host mount service.

WHAT IT CREATES (all names carry the run id; nothing else is created, changed or removed)
  /run/ri-acc-ri2/<run>/                 tmpfs (private), holding per-container view tmpfs mounts
                                         (shared), home attach points and nested/required-mount fixtures
  /var/tmp/ri-acc-ri2/<run>/             local disk fixture: persistent root, scratch, probe code copy
  <RI2_NAS_MOUNT>/ri-acc-ri2/<run>/      NAS fixture: small persistent root (a few MB, plus a
                                         temporary 128 MiB throughput file that is deleted)
  Docker: containers ri-acc-ri2-<id>-*, networks ri-acc-ri2-<id>-*, all labelled
          org.research-infra.env=acceptance and org.research-infra.ri2-run=<run>
  Evidence: <evidence>/<run>/ (sanitized JSON; chowned to the invoking operator)

COMMANDS
  check   --config F                     no root needed: validate config, print the plan and file hashes
  run     --config F --evidence DIR      root (via sudo): set up, run every test, clean up, verify cleanup
  cleanup --config F --run-id ID         root: idempotent removal of one run's containers, networks,
                                         mounts and directories (only beneath the three run bases)
  status  --config F --run-id ID         read-only: what of that run still exists

SAFETY
  * Every path it creates, mounts, unmounts or deletes passes disposable(): canonical (no symlinks),
    strictly beneath one of the three run bases above. Anything else is refused.
  * It refuses to start if a run base already holds mounts, if the NAS mount is not the configured
    NFS mount, or if containers or networks with the run label already exist.
  * It never runs commands supplied by the caller. Docker is invoked with fixed argument lists.
  * It never changes propagation of the host root, /run, the NAS mount or any existing mount: the
    only propagation changes are on mounts it created beneath /run/ri-acc-ri2/<run>.
  * Containers that are removed carry the run label; networks too.
"""
import argparse
import datetime
import hashlib
import json
import os
import random
import re
import secrets
import shutil
import signal
import subprocess
import sys
import threading
import time
import traceback
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
# run 1 left a root-owned __pycache__ in the repository: never write bytecode when run as root
sys.dont_write_bytecode = True
sys.path.insert(0, HERE)
import mountlib as m  # noqa: E402


def remove_own_bytecode_cache():
    """Remove scripts/host-propagation-test/__pycache__ left by an earlier root run: only that exact directory,
    only if it is a real directory (not a symlink) holding nothing but mountlib/ri2 *.pyc regular files."""
    d = os.path.join(HERE, "__pycache__")
    if not os.path.lexists(d) or os.path.islink(d) or not os.path.isdir(d):
        return None
    names = os.listdir(d)
    if not all(re.fullmatch(r"(mountlib|ri2_host_test)\.cpython-\d+\.pyc", n) and os.path.isfile(os.path.join(d, n))
               and not os.path.islink(os.path.join(d, n)) for n in names):
        return f"left in place (unexpected contents): {sorted(names)}"
    for n in names:
        os.unlink(os.path.join(d, n))
    os.rmdir(d)
    return f"removed {len(names)} file(s)"

VIEWS_BASE = "/run/ri-acc-ri2"
LOCAL_BASE = "/var/tmp/ri-acc-ri2"
NAS_SUBDIR = "ri-acc-ri2"
LABEL_ENV = "org.research-infra.env=acceptance"
LABEL_RUN = "org.research-infra.ri2-run"
RUN_RE = re.compile(r"^ri2-\d{8}T\d{6}Z-[0-9a-f]{6}$")
CONFIG_KEYS = {
    "RI2_NAS_MOUNT": re.compile(r"^/[A-Za-z0-9._/-]+$"),
    "RI2_NAS_SOURCE": re.compile(r"^[A-Za-z0-9._-]+:/[A-Za-z0-9._/-]+$"),
    "RI2_NAS_ADDR": re.compile(r"^\d{1,3}(\.\d{1,3}){3}$"),
    "RI2_NAS_PORTS": re.compile(r"^\d{1,5}(,\d{1,5})*$"),
    "RI2_IMAGE": re.compile(r"^[a-z0-9][a-z0-9._/-]*:[A-Za-z0-9._-]+$"),
    "RI2_SMALL_IMAGE": re.compile(r"^[a-z0-9][a-z0-9._/-]*:[A-Za-z0-9._-]+$"),
    "RI2_DATA_UID": re.compile(r"^[1-9]\d{3,5}$"),
    "RI2_DATA_GID": re.compile(r"^[1-9]\d{3,5}$"),
}
FILES = ["ri2_host_test.py", "mountlib.py", "container/worker.py", "container/worker.R", "container/probe.py",
         "container/mkfixture.py"]


# ---------------------------------------------------------------- configuration

def load_config(path):
    cfg = {}
    with open(path) as f:
        for n, line in enumerate(f, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            k, sep, v = line.partition("=")
            if not sep or k not in CONFIG_KEYS:
                sys.exit(f"config line {n}: unknown or malformed key {k!r}")
            if not CONFIG_KEYS[k].match(v):
                sys.exit(f"config {k}: refused value {v!r}")
            cfg[k] = v
    missing = set(CONFIG_KEYS) - set(cfg)
    if missing:
        sys.exit(f"config missing {sorted(missing)}")
    if int(cfg["RI2_DATA_UID"]) in (0, 1000) or int(cfg["RI2_DATA_GID"]) in (0, 1000):
        sys.exit("data uid/gid must not be root or the operator login")
    cfg["RI2_NAS_MOUNT"] = cfg["RI2_NAS_MOUNT"].rstrip("/")
    return cfg


class Run:
    def __init__(self, cfg, run_id, evidence=None):
        if not RUN_RE.match(run_id):
            sys.exit(f"refused run id {run_id!r}")
        self.cfg = cfg
        self.id = run_id
        self.short = run_id[-6:]
        self.vb = f"{VIEWS_BASE}/{run_id}"
        self.lb = f"{LOCAL_BASE}/{run_id}"
        self.nb = f"{cfg['RI2_NAS_MOUNT']}/{NAS_SUBDIR}/{run_id}"
        self.bases = (self.vb, self.lb, self.nb)
        self.uid, self.gid = int(cfg["RI2_DATA_UID"]), int(cfg["RI2_DATA_GID"])
        self.ev = os.path.join(evidence, run_id) if evidence else None
        self.results = []
        self.mlog_n = 0
        self.bulk = False  # during loops: time operations, do not log full before/after state
        self.lock = threading.Lock()

    # -- guard ---------------------------------------------------------------
    def disposable(self, path):
        """Return path if canonical and strictly beneath a run base; else raise Refused."""
        if not isinstance(path, str) or not path.startswith("/") or "\x00" in path:
            raise m.Refused("outside_disposable", repr(path))
        norm = os.path.normpath(path)
        if norm != path.rstrip("/") or "/../" in path or path.endswith("/.."):
            raise m.Refused("outside_disposable", f"non-canonical {path}")
        for b in self.bases:
            if norm == b or norm.startswith(b + "/"):
                # every existing component must be a real directory (no symlink anywhere)
                probe = norm
                while not os.path.lexists(probe):
                    probe = os.path.dirname(probe)
                if os.path.realpath(probe) != probe:
                    raise m.Refused("outside_disposable", f"symlink in {path}")
                return norm
        raise m.Refused("outside_disposable", path)

    def name(self, suffix):
        return f"ri-acc-ri2-{self.short}-{suffix}"

    # -- evidence ------------------------------------------------------------
    def sanitize(self, obj):
        s = json.dumps(obj, default=str)
        for k, ph in (("RI2_NAS_SOURCE", "<NAS_SOURCE>"), ("RI2_NAS_MOUNT", "<NAS_MOUNT>"), ("RI2_NAS_ADDR", "<NAS_ADDR>")):
            s = s.replace(self.cfg[k], ph)
        home = operator_home()
        if home:
            s = s.replace(home, "<HOME>")
        return json.loads(s)

    def write_ev(self, name, obj):
        if not self.ev:
            return
        p = os.path.join(self.ev, name)
        with open(p, "a" if name.endswith(".jsonl") else "w") as f:
            if name.endswith(".jsonl"):
                f.write(json.dumps(self.sanitize(obj)) + "\n")
            else:
                json.dump(self.sanitize(obj), f, indent=1)

    def rec(self, tid, status, title, data=None):
        r = {"id": tid, "status": status, "title": title, "t": time.time(), "data": data}
        with self.lock:
            self.results.append(r)
            self.write_ev("results.jsonl", r)
        print(f"[{status}] {tid} {title}", flush=True)
        return status

    def view_mounts(self):
        return [{"mp": e["mountpoint"], "flags": m.flags_of(e), "prop": m.propagation_of(e), "fstype": e["fstype"],
                 "root": e["root"]} for e in m.below(m.mountinfo(), self.vb)]

    def mlog(self, op, target, fn, *a, **kw):
        """Run one mount operation with before/after mount state of the affected path recorded."""
        def state():
            return [x for x in self.view_mounts() if x["mp"] == target or x["mp"].startswith(target + "/")]
        if self.bulk:
            t0 = time.monotonic()
            res = fn(*a, **kw)
            t1 = time.monotonic()
            with self.lock:
                self.mlog_n += 1
            return res, t0, t1
        before = state()
        t0 = time.monotonic()
        err = None
        try:
            res = fn(*a, **kw)
        except Exception as e:  # noqa: BLE001
            err = e
            res = None
        t1 = time.monotonic()
        self.mlog_n += 1
        self.write_ev("mount-ops.jsonl", {"n": self.mlog_n, "op": op, "target": target, "ms": round((t1 - t0) * 1000, 3),
                                          "before": before, "after": state(),
                                          "error": f"{type(err).__name__}: {err}" if err else None})
        if err:
            raise err
        return res, t0, t1


# ---------------------------------------------------------------- helpers

def operator_home():
    import pwd
    u = os.environ.get("SUDO_USER")
    try:
        return pwd.getpwnam(u).pw_dir if u else None
    except KeyError:
        return None


def sh(args, check=True, timeout=120):
    p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"{args[:3]}... rc={p.returncode}: {p.stderr.strip()[:500]}")
    return p


def docker(*a, check=True, timeout=180):
    return sh(["docker", *a], check=check, timeout=timeout)


def mkdir_owned(run, path, mode=0o755, uid=0, gid=0):
    run.disposable(path)
    os.makedirs(path, mode=mode, exist_ok=False)
    os.chmod(path, mode)
    os.chown(path, uid, gid)


class Worker:
    """Client of the in-container long-lived workers (fixed operations, file-based channel)."""

    def __init__(self, run, view):
        self.ctl = f"{run.lb}/scratch/{view}/ctl"
        self.seq = {"py": 0, "r": 0}
        self.lock = threading.Lock()

    def send(self, w, op, **args):
        with self.lock:
            self.seq[w] += 1
            seq = self.seq[w]
        tmp = f"{self.ctl}/{w}.req.tmp"
        with open(tmp, "w") as f:
            json.dump({"seq": seq, "op": op, "args": args}, f)
        os.chmod(tmp, 0o644)
        os.replace(tmp, f"{self.ctl}/{w}.req")
        return seq

    def wait(self, w, seq, timeout=60):
        t0 = time.monotonic()
        while time.monotonic() - t0 < timeout:
            try:
                with open(f"{self.ctl}/{w}.resp") as f:
                    r = json.load(f)
                if r.get("seq") == seq:
                    return r
            except (OSError, ValueError):
                pass
            time.sleep(0.002)
        return {"seq": seq, "result": {"timeout": True}}

    def ask(self, w, op, timeout=60, **args):
        return self.wait(w, self.send(w, op, **args), timeout)["result"]

    def status(self, name):
        try:
            with open(f"{self.ctl}/{name}.status") as f:
                return json.load(f)
        except (OSError, ValueError):
            return None


def exec_probe(cname, *args, user=None, detach=False, timeout=120):
    a = ["exec"] + (["-d"] if detach else []) + (["-u", user] if user else []) + [cname, "python3", "/opt/ri2/probe.py", *args]
    p = docker(*a, check=False, timeout=timeout)
    if detach:
        return p.returncode
    try:
        return json.loads(p.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return {"raw_stdout": p.stdout[-500:], "raw_stderr": p.stderr[-500:], "rc": p.returncode}


def read_json(path, default=None):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def container_pid(cname):
    return int(docker("inspect", "-f", "{{.State.Pid}}", cname).stdout.strip())


def container_state(cname):
    out = docker("inspect", "-f", "{{.State.StartedAt}} {{.RestartCount}} {{.State.Status}}", cname).stdout.split()
    return {"started_at": out[0], "restart_count": int(out[1]), "status": out[2]}


def cmounts(pid):
    """A container's /research and /home/student mounts as seen from the host (/proc/<pid>/mountinfo)."""
    return [{"mp": e["mountpoint"], "flags": m.flags_of(e), "prop": m.propagation_of(e), "fstype": e["fstype"],
             "root": e["root"], "mnt_id": e["mnt_id"]}
            for e in m.mountinfo(pid) if e["mountpoint"].startswith(("/research", "/home/student"))]


def foreign_ns_mounts(prefix):
    """Mount namespaces OTHER than the harness's whose mount table contains a mount at or below `prefix`
    (host path), with the processes in them. A container never sees host view paths (it sees /research), so
    any hit means the view tree propagated into some other namespace (e.g. a systemd-sandboxed service)."""
    own = os.readlink("/proc/self/ns/mnt")
    hits = {}
    for p in os.listdir("/proc"):
        if not p.isdigit():
            continue
        try:
            ns = os.readlink(f"/proc/{p}/ns/mnt")
            if ns == own:
                continue
            if ns not in hits:
                mps = [e for e in m.mountinfo(int(p)) if e["mountpoint"] == prefix or e["mountpoint"].startswith(prefix + "/")]
                hits[ns] = {"mounts": len(mps), "props": sorted({m.propagation_of(e) for e in mps}), "comms": []}
            if hits[ns]["mounts"]:
                hits[ns]["comms"].append(open(f"/proc/{p}/comm").read().strip())
        except (OSError, ValueError):
            continue
    return {ns: {**v, "comms": sorted(set(v["comms"]))} for ns, v in hits.items() if v["mounts"]}


def cflags(pid, mp):
    for e in cmounts(pid):
        if e["mp"] == mp:
            return e["flags"]
    return None


def stats(xs):
    xs = sorted(xs)
    if not xs:
        return {}
    return {"n": len(xs), "min": round(xs[0], 3), "median": round(xs[len(xs) // 2], 3),
            "p95": round(xs[min(len(xs) - 1, int(len(xs) * 0.95))], 3), "max": round(xs[-1], 3)}


def want_flags(cls):
    f = set(m.CLASS_FLAGS[cls])
    if "ro" not in f:
        f.add("rw")
    return sorted(f)


# ---------------------------------------------------------------- the experiment

class Experiment:
    def __init__(self, run):
        self.r = run
        c = run.cfg
        self.img, self.small = c["RI2_IMAGE"], c["RI2_SMALL_IMAGE"]
        self.A, self.B = secrets.token_hex(16), secrets.token_hex(16)
        self.P1, self.P2, self.P3 = secrets.token_hex(16), secrets.token_hex(16), secrets.token_hex(16)
        self.lsid, self.nsid = str(uuid.uuid4()), str(uuid.uuid4())
        self.lroot = f"{run.lb}/persistent"
        self.nroot = f"{run.nb}/persistent"
        self.fxroot = f"{run.vb}/fx"
        self.views = {}
        self.workers = {}
        self.pids = {}
        self.net_internal = run.name("internal")
        self.root_fd = {}

    # -- setup ---------------------------------------------------------------
    def setup_bases(self):
        r = self.r
        for b in (VIEWS_BASE, LOCAL_BASE, f"{r.cfg['RI2_NAS_MOUNT']}/{NAS_SUBDIR}"):
            if not os.path.isdir(b):
                os.mkdir(b, 0o755)
            if os.path.islink(b) or os.path.realpath(b) != b:
                raise m.Refused("base_symlink", b)
        mkdir_owned(r, r.vb, 0o755)
        # the view base: a tmpfs created detached, attached, then made private (run 1 showed that attaching under
        # the shared /run discards the detached mount's private propagation and copies it into every namespace
        # that is a peer/slave of /run; making it private after the attach stops anything mounted BELOW it from
        # propagating there). First record what the bare attach does, with an empty tmpfs.
        self.r.mlog("tmpfs_attach_probe", r.vb, m.tmpfs_at, r.vb, "0755", "64m", ("nosuid", "nodev", "noexec"), None)
        self.base_attach = {"prop_after_plain_attach": [x["prop"] for x in r.view_mounts() if x["mp"] == r.vb],
                            "copies_in_other_namespaces": foreign_ns_mounts(r.vb)}
        self.r.mlog("make_private", r.vb, m.make_propagation, r.disposable(r.vb), m.MS_PRIVATE)
        mkdir_owned(r, r.lb, 0o755)
        mkdir_owned(r, r.nb, 0o755)
        for d in ("views", "homes", "fx"):
            mkdir_owned(r, f"{r.vb}/{d}", 0o755)
        e = [x for x in r.view_mounts() if x["mp"] == r.vb]
        return r.rec("SETUP-1", "PASS" if e and e[0]["prop"] == "private" else "FAIL",
                     "View base is a dedicated tmpfs made private after attach (host root and /run propagation untouched)",
                     {"view_base": e, "run_propagation": [m.propagation_of(x) for x in m.mountinfo() if x["mountpoint"] == "/run"],
                      "plain_attach_under_shared_run": self.base_attach})

    def fixtures(self):
        r, A, B = self.r, self.A, self.B
        uid, gid = r.uid, r.gid
        L, N = self.lroot, self.nroot
        dirs_l = [L, f"{L}/users", f"{L}/users/{A}", f"{L}/users/{B}", f"{L}/users/{A}/personal",
                  f"{L}/users/{B}/personal", f"{L}/users/{A}/home", f"{L}/users/{B}/home",
                  f"{L}/users/{A}/personal/shareme", f"{L}/users/{A}/personal/legacy-src",
                  f"{L}/users/{A}/personal/links", f"{L}/users/{A}/personal/race-area",
                  f"{L}/users/{A}/personal/race-area/src", f"{L}/users/{A}/personal/replace-src",
                  f"{L}/users/{A}/personal/control",
                  f"{L}/projects", f"{L}/projects/{self.P1}", f"{L}/projects/{self.P1}/files",
                  f"{L}/projects/{self.P3}", f"{L}/projects/{self.P3}/files",
                  f"{L}/generated", f"{L}/generated/{A}", f"{L}/generated/{A}/run-001",
                  f"{L}/generated/{B}", f"{L}/generated/{B}/run-001",
                  f"{r.lb}/outside", f"{r.lb}/scratch", f"{r.lb}/probe", f"{r.lb}/probe/container"]
        dirs_n = [N, f"{N}/users", f"{N}/users/{A}", f"{N}/users/{A}/personal", f"{N}/users/{A}/personal/nas-share",
                  f"{N}/projects", f"{N}/projects/{self.P2}", f"{N}/projects/{self.P2}/files"]
        for d in dirs_l + dirs_n:
            mkdir_owned(r, d, 0o755, uid, gid)
        for d in (f"{r.lb}/probe", f"{r.lb}/probe/container", f"{r.lb}/scratch"):
            os.chown(d, 0, 0)
        for f in FILES[2:]:
            shutil.copy(os.path.join(HERE, f), f"{r.lb}/probe/container/{os.path.basename(f)}")
            os.chmod(f"{r.lb}/probe/container/{os.path.basename(f)}", 0o644)
        for root, sid in ((L, self.lsid), (N, self.nsid)):
            with open(f"{root}/{m.MARKER}", "w") as f:
                json.dump({"storage_id": sid, "created_by": "ri2-host-test", "run": r.id}, f)
            os.chown(f"{root}/{m.MARKER}", uid, gid)
        fx = [("alice", f"{L}/users/{A}/personal"), ("bob", f"{L}/users/{B}/personal"),
              ("alice-share", f"{L}/users/{A}/personal/shareme"), ("project1", f"{L}/projects/{self.P1}/files"),
              ("project3", f"{L}/projects/{self.P3}/files"), ("gen-alice", f"{L}/generated/{A}/run-001"),
              ("gen-bob", f"{L}/generated/{B}/run-001"), ("outside", f"{r.lb}/outside"),
              ("alice-nas", f"{N}/users/{A}/personal"), ("alice-nas-share", f"{N}/users/{A}/personal/nas-share"),
              ("project2", f"{N}/projects/{self.P2}/files"), ("legacy", f"{L}/users/{A}/personal/legacy-src")]
        args = ["run", "--rm", "--network", "none", "--user", f"{uid}:{gid}", "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges", "--label", LABEL_ENV, "--label", f"{LABEL_RUN}={r.id}",
                "--name", r.name("fixture"), "-v", f"{r.lb}/probe/container:/opt/ri2:ro"]
        margs = []
        for i, (label, d) in enumerate(fx):
            args += ["-v", f"{d}:/fx/{i}"]
            margs += [label, f"/fx/{i}"]
        docker(*args, "--entrypoint", "python3", self.img, "/opt/ri2/mkfixture.py", *margs, timeout=300)
        # extra synthetic objects (root creates, then hands to the data uid)
        sh_ = f"{L}/users/{A}/personal/shareme"
        with open(f"{sh_}/tool.sh", "w") as f:
            f.write("#!/bin/sh\necho RI2-EXECUTED\n")
        os.chmod(f"{sh_}/tool.sh", 0o755)
        g = f"{L}/generated/{A}/run-001"
        shutil.copy(f"{sh_}/tool.sh", f"{g}/tool.sh")
        with open(f"{g}/script.py", "w") as f:
            f.write("print('RI2-INTERPRETED')\n")
        os.mknod(f"{sh_}/devnull", 0o666 | 0o020000, os.makedev(1, 3))
        # symlinks for native-behaviour and preparation tests
        os.symlink("/research/Personal", f"{sh_}/to-personal")
        os.symlink("../../../..", f"{sh_}/to-up")
        os.symlink(r.cfg["RI2_NAS_MOUNT"], f"{sh_}/to-nas")
        lk = f"{L}/users/{A}/personal/links"
        os.symlink(f"../../../{B}/personal", f"{lk}/rel-to-B")
        os.symlink(f"{L}/users/{B}/personal", f"{lk}/abs-to-B")
        os.symlink(r.cfg["RI2_NAS_MOUNT"], f"{lk}/abs-raw-nas")
        os.symlink("../../../../../outside", f"{lk}/rel-outside")
        os.symlink(f"../../../{B}", f"{lk}/dir-to-B")
        with open(f"{L}/users/{A}/personal/race-area/src/RACE-A.txt", "w") as f:
            f.write("A\n")
        os.symlink(f"../../../{B}/personal", f"{L}/users/{A}/personal/race-area/alt")
        with open(f"{L}/users/{A}/personal/replace-src/REPL-A.txt", "w") as f:
            f.write("original\n")
        with open(f"{L}/users/{A}/personal/control/control.txt", "w") as f:
            f.write("control\n")
        with open(f"{L}/projects/{self.P3}/files/hold.txt", "w") as f:
            f.write("p3\n")
        with open(f"{N}/projects/{self.P2}/files/hold.txt", "w") as f:
            f.write("p2\n")
        for dp, dns, fns in os.walk(r.lb):
            if dp.startswith(f"{r.lb}/probe"):
                continue
            for n in dns + fns:
                os.lchown(os.path.join(dp, n), uid, gid)
        for dp, dns, fns in os.walk(r.nb):
            for n in dns + fns:
                os.lchown(os.path.join(dp, n), uid, gid)
        os.chown(f"{r.lb}/probe", 0, 0)
        os.chown(f"{r.lb}/scratch", 0, 0)
        for n in os.listdir(g):
            os.chmod(f"{g}/{n}", 0o555 if n == "tool.sh" else 0o444)
        # nested fixture and required-mount fixture inside the private view base
        mkdir_owned(r, f"{self.fxroot}/nested", 0o755, uid, gid)
        mkdir_owned(r, f"{self.fxroot}/nested/src", 0o755, uid, gid)
        with open(f"{self.fxroot}/nested/src/outer.txt", "w") as f:
            f.write("outer\n")
        mkdir_owned(r, f"{self.fxroot}/nested/src/inner", 0o755, uid, gid)
        r.mlog("tmpfs_nested_inner", f"{self.fxroot}/nested/src/inner", m.tmpfs_at,
               f"{self.fxroot}/nested/src/inner", "0777", "4m", ("nosuid", "nodev"))
        with open(f"{self.fxroot}/nested/src/inner/inner.txt", "w") as f:
            f.write("inner\n")
        with open(f"{self.fxroot}/{m.MARKER}", "w") as f:
            json.dump({"storage_id": self.lsid}, f)
        nas_owner = os.stat(f"{N}/users/{A}/personal/table.csv")
        return r.rec("SETUP-2", "PASS" if nas_owner.st_uid == uid else "FAIL",
                     "Synthetic fixtures created on local disk and NAS, owned by the data uid",
                     {"local_root": self.lroot, "nas_root": self.nroot, "principals": {"alice": A, "bob": B},
                      "projects": {"p1_local": self.P1, "p2_nas": self.P2, "p3_local": self.P3},
                      "nas_file_owner": nas_owner.st_uid})

    def validate_roots(self):
        r = self.r
        c = r.cfg
        data = {}
        ok = True
        try:
            self.root_fd["local"] = m.validate_root(self.lroot, self.lsid, "local")
            data["local"] = "accepted"
        except m.Refused as e:
            ok = False
            data["local"] = e.code
        try:
            self.root_fd["nas"] = m.validate_root(self.nroot, self.nsid, "external", c["RI2_NAS_MOUNT"], "nfs",
                                                  c["RI2_NAS_SOURCE"])
            data["nas"] = "accepted"
        except m.Refused as e:
            ok = False
            data["nas"] = e.code
        self.root_fd["fx"] = os.open(self.fxroot, os.O_PATH | os.O_DIRECTORY)
        r.rec("MODE-1", "PASS" if ok else "FAIL", "Persistent roots validate: local (marker) and NAS (marker, mnt_id, nfs, source)", data)
        neg = {}
        cases = [("wrong_storage_id", lambda: m.validate_root(self.lroot, str(uuid.uuid4()), "local"), "storage_id_mismatch"),
                 ("nas_wrong_source", lambda: m.validate_root(self.nroot, self.nsid, "external", c["RI2_NAS_MOUNT"], "nfs",
                                                              "198.51.100.7:/wrong"), "source_mismatch"),
                 ("nas_wrong_fstype", lambda: m.validate_root(self.nroot, self.nsid, "external", c["RI2_NAS_MOUNT"], "ext4"),
                  "fstype_mismatch"),
                 ("local_dir_claimed_external", lambda: m.validate_root(self.lroot, self.lsid, "external", r.lb, "ext4"),
                  "required_mount_missing"),
                 ("missing_marker", lambda: m.validate_root(f"{self.lroot}/users", self.lsid, "local"), "marker_missing")]
        allok = True
        for name, fn, code in cases:
            try:
                fd = fn()
                os.close(fd)
                neg[name] = "ACCEPTED"
                allok = False
            except m.Refused as e:
                neg[name] = e.code
                allok &= e.code == code
        r.rec("NEG-identity", "PASS" if allok else "FAIL", "Incorrect storage identity / source / fstype / missing marker refused", neg)
        # required mount that disappears: isolated tmpfs fixture, never the production NAS
        ext = f"{self.fxroot}/ext"
        mkdir_owned(r, ext, 0o755)
        r.mlog("tmpfs_required_mount", ext, m.tmpfs_at, ext, "0755", "1m", ("nosuid", "nodev", "noexec"))
        os.makedirs(f"{ext}/root")
        with open(f"{ext}/root/{m.MARKER}", "w") as f:
            json.dump({"storage_id": self.nsid}, f)
        res = {}
        try:
            os.close(m.validate_root(f"{ext}/root", self.nsid, "external", ext, "tmpfs"))
            res["mounted"] = "accepted"
        except m.Refused as e:
            res["mounted"] = e.code
        r.mlog("umount_required_mount", ext, m.umount2, ext)
        try:
            os.close(m.validate_root(f"{ext}/root", self.nsid, "external", ext, "tmpfs"))
            res["unmounted"] = "ACCEPTED"
        except m.Refused as e:
            res["unmounted"] = e.code
        try:
            os.mkdir(f"{ext}/root")  # the underlying directory: a validator must never create this
            os.rmdir(f"{ext}/root")
            res["underlying_root_absent"] = True
        except FileExistsError:
            res["underlying_root_absent"] = False
        res["underlying_dir_entries"] = os.listdir(ext)
        r.rec("NEG-missing-mount", "PASS" if res["mounted"] == "accepted" and res["unmounted"] == "root_unavailable"
              and res["underlying_dir_entries"] == [] else "FAIL",
              "Required mount absent: validation fails closed and nothing appears on the underlying directory", res)

    # -- views and containers -------------------------------------------------
    def make_view(self, view, shared=True):
        r = self.r
        p = f"{r.vb}/views/{view}"
        mkdir_owned(r, p, 0o755)
        r.mlog("tmpfs_view", p, m.tmpfs_at, p, "0755", "1m", ("nosuid", "nodev", "noexec"),
               m.MS_SHARED if shared else m.MS_PRIVATE)
        self.views[view] = os.open(p, os.O_PATH | os.O_DIRECTORY)
        for d in ("Projects", "Shared"):
            os.mkdir(d, 0o755, dir_fd=self.views[view])
        return p

    def grant(self, view, root, src, dest, cls, **kw):
        r = self.r
        target = f"{r.vb}/views/{view}/{dest}"
        rec, t0, t1 = r.mlog(f"grant:{cls}", target, m.grant, self.root_fd[root], src, self.views[view], dest,
                             m.CLASS_FLAGS[cls], **kw)
        rec["host_ms"] = round((t1 - t0) * 1000, 3)
        rec["t_done"] = t1
        return rec

    def revoke(self, view, dest, lazy=False):
        r = self.r
        target = f"{r.vb}/views/{view}/{dest}"
        _, t0, t1 = r.mlog("umount_lazy" if lazy else "umount", target, m.umount2, r.disposable(target),
                           m.MNT_DETACH if lazy else 0)
        return {"host_ms": round((t1 - t0) * 1000, 3), "t_done": t1}

    def revoke_retry(self, view, dest, budget_s=2.0):
        """Ordinary unmount, retried while EBUSY. Run 1 showed that a mount under active access (a process
        repeatedly stat()ing/opening paths in it, even failing EROFS opens) can be transiently busy: the
        ordinary unmount fails EBUSY without any long-lived holder. Falls back to a lazy detach (recorded)."""
        r = self.r
        target = r.disposable(f"{r.vb}/views/{view}/{dest}")
        t0 = time.monotonic()
        busy = 0
        while True:
            try:
                r.mlog("umount", target, m.umount2, target, 0)
                return {"busy_retries": busy, "lazy": False, "ms": round((time.monotonic() - t0) * 1000, 3)}
            except OSError as e:
                if e.errno != m.errno.EBUSY:
                    raise
                busy += 1
                if time.monotonic() - t0 > budget_s:
                    r.mlog("umount_lazy", target, m.umount2, target, m.MNT_DETACH)
                    return {"busy_retries": busy, "lazy": True, "ms": round((time.monotonic() - t0) * 1000, 3)}
                time.sleep(0.0005)

    def home(self, view, who):
        r = self.r
        p = f"{r.vb}/homes/{view}"
        mkdir_owned(r, p, 0o755)
        hfd = os.open(f"{r.vb}/homes", os.O_PATH | os.O_DIRECTORY)
        try:
            r.mlog("grant:home", p, m.grant, self.root_fd["local"], f"users/{who}/home", hfd, view, m.CLASS_FLAGS["home"])
        finally:
            os.close(hfd)
        return p

    def start_research(self, view, who):
        r = self.r
        cname = r.name(view)
        scr = f"{r.lb}/scratch/{view}"
        mkdir_owned(r, scr, 0o700, r.uid, r.gid)
        home = self.home(view, who)
        docker("run", "-d", "--name", cname, "--label", LABEL_ENV, "--label", f"{LABEL_RUN}={r.id}",
               "--init", "--user", f"{r.uid}:{r.gid}", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
               "--pids-limit", "512", "--memory", "4g", "--network", self.net_internal,
               "--mount", f"type=bind,source={r.vb}/views/{view},target=/research,bind-propagation=rslave",
               "--mount", f"type=bind,source={home},target=/home/student",
               "--mount", f"type=bind,source={scr},target=/srv/scratch",
               "--mount", f"type=bind,source={r.lb}/probe/container,target=/opt/ri2,readonly",
               "-e", "HOME=/home/student", "-e", "OMP_NUM_THREADS=2", "-e", "OPENBLAS_NUM_THREADS=2",
               "--entrypoint", "python3", self.img, "/opt/ri2/worker.py", "supervise")
        w = Worker(r, view)
        self.workers[view] = w
        t0 = time.monotonic()
        while time.monotonic() - t0 < 90 and not w.status("compute"):
            time.sleep(0.2)
        py = w.ask("py", "ping", timeout=60)
        rr = w.ask("r", "ping", timeout=90)
        self.pids[view] = container_pid(cname)
        return cname, {"py": py, "r": rr, "compute": w.status("compute"), "startup_s": round(time.monotonic() - t0, 2)}

    # -- tests ----------------------------------------------------------------
    def t_environment(self):
        r = self.r
        u = os.uname()
        info = {"uname": {"sysname": u.sysname, "release": u.release, "version": u.version, "machine": u.machine}, "docker": docker("version", "-f", "{{.Server.Version}}").stdout.strip(),
                "runc": docker("info", "-f", "{{.DefaultRuntime}} {{.CgroupVersion}}").stdout.strip(),
                "security": docker("info", "-f", "{{json .SecurityOptions}}").stdout.strip()}
        mi = m.mountinfo()
        info["propagation"] = {e["mountpoint"]: m.propagation_of(e) for e in mi
                               if e["mountpoint"] in ("/", "/run", "/var/tmp", r.cfg["RI2_NAS_MOUNT"])}
        info["nas"] = [{"fstype": e["fstype"], "source": e["source"], "opts": e["super_options"]} for e in mi
                       if e["mountpoint"] == r.cfg["RI2_NAS_MOUNT"]]
        try:
            dpid = sh(["pidof", "dockerd"]).stdout.split()[0]
            cpid = sh(["pidof", "containerd"]).stdout.split()[0]
            info["mnt_ns"] = {"init": os.readlink("/proc/1/ns/mnt"), "dockerd": os.readlink(f"/proc/{dpid}/ns/mnt"),
                              "containerd": os.readlink(f"/proc/{cpid}/ns/mnt"), "harness": os.readlink("/proc/self/ns/mnt")}
        except Exception as e:  # noqa: BLE001
            info["mnt_ns"] = f"unavailable: {e}"
        info["host_mount_count"] = len(mi)
        ns = info.get("mnt_ns", {})
        same = isinstance(ns, dict) and len(set(ns.values())) == 1
        r.rec("ENV-1", "PASS" if same else "FAIL", "Harness, init, dockerd and containerd share the host mount namespace", info)
        # API support probes
        api = {}
        fd = os.open(r.vb, os.O_PATH | os.O_DIRECTORY)
        try:
            t = m.open_tree(fd, "", m.OPEN_TREE_CLONE | m.OPEN_TREE_CLOEXEC | m.AT_EMPTY_PATH)
            api["open_tree_clone"] = "ok"
            m.mount_setattr(t, "", m.AT_EMPTY_PATH, attr_set=m.MOUNT_ATTR_RDONLY | m.MOUNT_ATTR_NOSYMFOLLOW
                            | m.MOUNT_ATTR_NOEXEC, propagation=m.MS_PRIVATE)
            api["mount_setattr_ro_nosymfollow_noexec_private"] = "ok"
            api["detached_flags"] = m.detached_flags(t)
            os.close(t)
        except OSError as e:
            api["error"] = str(e)
        try:
            os.close(m.openat2(fd, "views", os.O_PATH, m.RESOLVE_SAFE))
            api["openat2_resolve_beneath_no_symlinks"] = "ok"
        except OSError as e:
            api["openat2"] = str(e)
        os.close(fd)
        api["fsopen_fsmount"] = "ok (view base created with it)"
        ok = "error" not in api and "openat2" not in api and "ro" in api.get("detached_flags", [])
        r.rec("ENV-2", "PASS" if ok else "FAIL", "Kernel supports open_tree, mount_setattr (incl. nosymfollow), move_mount, fsmount, openat2", api)

    def t_propagation_modes(self):
        """Compare Docker bind propagation modes against a shared host view (and a private one)."""
        r = self.r
        res = {}
        modes = ["private", "rprivate", "slave", "rslave", "shared", "rshared"]
        for mode in modes + ["rslave-on-private-view"]:
            view = f"pm-{mode}"
            shared = mode != "rslave-on-private-view"
            bp = "rslave" if not shared else mode
            self.make_view(view, shared=shared)
            vfd = self.views[view]
            os.mkdir("pre", 0o755, dir_fd=vfd)
            r.mlog("tmpfs_pre", f"{r.vb}/views/{view}/pre", m.tmpfs_at, f"{r.vb}/views/{view}/pre", "0755", "1m",
                   ("nosuid", "nodev", "noexec"))
            cname = r.name(view)
            p = docker("run", "-d", "--name", cname, "--label", LABEL_ENV, "--label", f"{LABEL_RUN}={r.id}",
                       "--init", "--user", f"{r.uid}:{r.gid}", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                       "--network", "none",
                       "--mount", f"type=bind,source={r.vb}/views/{view},target=/research,bind-propagation={bp}",
                       "--mount", f"type=bind,source={r.lb}/probe/container,target=/opt/ri2,readonly",
                       "--entrypoint", "sleep", self.small, "600", check=False)
            if p.returncode != 0:
                res[mode] = {"docker_start": "REFUSED", "error": p.stderr.strip()[-300:]}
                continue
            self.grant(view, "local", f"projects/{self.P1}/files", "top", "project_ro")
            pfd = os.open(f"{r.vb}/views/{view}/pre", os.O_PATH | os.O_DIRECTORY)
            os.mkdir("sub", 0o755, dir_fd=pfd)
            os.close(pfd)
            self.grant(view, "local", f"projects/{self.P1}/files", "pre/sub", "project_ro")
            time.sleep(0.2)
            top = exec_probe(cname, "ls", "/research/top")
            sub = exec_probe(cname, "ls", "/research/pre/sub")
            pid = container_pid(cname)
            res[mode] = {"docker_start": "ok",
                         "new_top_level_mount_visible": "RI2-MARKER-project1.txt" in top.get("entries", []),
                         "new_mount_under_existing_submount_visible": "RI2-MARKER-project1.txt" in sub.get("entries", []),
                         "container_propagation": {x["mp"]: x["prop"] for x in cmounts(pid)}}
            docker("rm", "-f", cname, check=False)
        r.write_ev("propagation-modes.json", res)
        ok = (res.get("rslave", {}).get("new_top_level_mount_visible") and res["rslave"]["new_mount_under_existing_submount_visible"]
              and not res.get("private", {}).get("new_top_level_mount_visible")
              and not res.get("rprivate", {}).get("new_top_level_mount_visible"))
        r.rec("PROP-1", "PASS" if ok else "FAIL",
              "Propagation modes: host->container only with slave/shared binds of a shared host view; rslave covers nested mounts", res)
        # reverse direction needs a mount INSIDE the container: a privileged probe container (not a research container)
        rev = {}
        for mode in ("rslave", "rshared", "rprivate"):
            view = f"rev-{mode}"
            self.make_view(view)
            os.mkdir("rev", 0o755, dir_fd=self.views[view])
            cname = r.name(view)
            docker("run", "-d", "--name", cname, "--label", LABEL_ENV, "--label", f"{LABEL_RUN}={r.id}",
                   "--network", "none", "--cap-drop", "ALL", "--cap-add", "SYS_ADMIN",
                   "--security-opt", "apparmor=unconfined", "--security-opt", "seccomp=unconfined",
                   "--mount", f"type=bind,source={r.vb}/views/{view},target=/research,bind-propagation={mode}",
                   "--entrypoint", "sleep", self.small, "600")
            p = docker("exec", cname, "python3", "-c",
                       "import ctypes;l=ctypes.CDLL(None,use_errno=True);"
                       "print(l.mount(b'ri2rev',b'/research/rev',b'tmpfs',0,b'size=1m'),ctypes.get_errno())", check=False)
            time.sleep(0.2)
            host_sees = any(x["mp"] == f"{r.vb}/views/{view}/rev" for x in r.view_mounts())
            rev[mode] = {"container_mount": p.stdout.strip(), "host_view_received_container_mount": host_sees}
            docker("rm", "-f", cname, check=False)
            if host_sees:
                r.mlog("umount_reverse_leak", f"{r.vb}/views/{view}/rev", m.umount2, f"{r.vb}/views/{view}/rev")
        r.write_ev("reverse-propagation.json", rev)
        ok = (rev["rslave"]["host_view_received_container_mount"] is False
              and rev["rprivate"]["host_view_received_container_mount"] is False)
        r.rec("PROP-2", "PASS" if ok else "FAIL",
              "Reverse direction: a mount made inside an rslave (or rprivate) container never reaches the host view; "
              "rshared would (so it is forbidden)", rev)

    def t_research_setup(self):
        r = self.r
        A, B = self.A, self.B
        docker("network", "create", "--internal", "--label", LABEL_ENV, "--label", f"{LABEL_RUN}={r.id}", self.net_internal)
        for view, who in (("alice1", A), ("bob1", B)):
            self.make_view(view)
            self.grant(view, "local", f"users/{who}/personal", "Personal", "personal")
            self.grant(view, "local", f"generated/{who}", "Generated", "generated")
        info = {}
        for view, who in (("alice1", A), ("bob1", B)):
            cname, st = self.start_research(view, who)
            info[view] = st
        ok = all(info[v]["py"].get("uid") == r.uid and info[v]["r"].get("pid") and info[v]["compute"] for v in info)
        r.rec("SETUP-3", "PASS" if ok else "FAIL", "Two research containers started (unprivileged, cap-drop ALL, no-new-privileges, "
              "internal network); Python, R and compute workers running", info)
        flags = {}
        good = True
        for view in ("alice1", "bob1"):
            cm = {x["mp"]: x for x in cmounts(self.pids[view])}
            flags[view] = {k: {"flags": v["flags"], "prop": v["prop"]} for k, v in cm.items()}
            for mp, cls in (("/research/Personal", "personal"), ("/research/Generated", "generated"),
                            ("/home/student", "home")):
                good &= cm.get(mp, {}).get("flags") == want_flags(cls)
            good &= cm.get("/research", {}).get("prop", "").startswith("master:")
        r.rec("FLAGS-1", "PASS" if good else "FAIL",
              "Initial view flags verified in container mountinfo (Personal, Generated, and the home attached by the host "
              "then bound by Docker keeps nosuid,nodev: D-22)", flags)

    def t_personal_isolation(self):
        r = self.r
        res = {}
        roots = ["/research", "/home", "/srv", "/tmp", "/opt", "/mnt", "/media", "/var", "/run"]
        res["alice_finds_bob"] = self.workers["alice1"].ask("py", "find_names", roots=roots,
                                                            names=["RI2-MARKER-bob.txt", "RI2-MARKER-gen-bob.txt"])
        res["bob_finds_alice"] = self.workers["bob1"].ask("py", "find_names", roots=roots,
                                                          names=["RI2-MARKER-alice.txt", "RI2-MARKER-alice-share.txt",
                                                                 "RI2-MARKER-gen-alice.txt", "RI2-MARKER-outside.txt"])
        res["alice_own"] = self.workers["alice1"].ask("py", "listdir", p="/research/Personal")
        res["bob_own"] = self.workers["bob1"].ask("py", "listdir", p="/research/Personal")
        res["bob_mount_roots"] = [x["root"] for x in cmounts(self.pids["bob1"])]
        ok = (not res["alice_finds_bob"]["hits"] and not res["bob_finds_alice"]["hits"]
              and "RI2-MARKER-alice.txt" in res["alice_own"].get("entries", [])
              and "RI2-MARKER-bob.txt" in res["bob_own"].get("entries", [])
              and not any(self.A in x for x in res["bob_mount_roots"]))
        r.rec("SHARE-1", "PASS" if ok else "FAIL", "Personal isolation: each user sees only their own Personal; "
              "no path in either container reaches the other's files", res)

    def visibility(self, view, path, action, r_too=True, gone=False):
        """Ask the existing Python (and R) worker to wait for path, then run action; return timings."""
        w = self.workers[view]
        s_py = w.send("py", "wait_gone" if gone else "wait_exists", p=path, timeout=15)
        s_r = w.send("r", "wait_exists", p=path, timeout=15) if r_too and not gone else None
        time.sleep(0.15)
        t_wall = time.time()
        res = action()
        py = w.wait("py", s_py, 30)["result"]
        out = {"host_op_ms": res["host_ms"],
               "py_visible_ms_after_op": round((py.get("t", 0) - res["t_done"]) * 1000, 3) if py.get("seen") else None,
               "py_seen": py.get("seen")}
        if s_r:
            rr = w.wait("r", s_r, 30)["result"]
            out["r_seen"] = rr.get("seen")
            out["r_visible_ms_after_op_wallclock"] = round((rr.get("t", 0) - t_wall) * 1000 - res["host_ms"], 1) if rr.get("seen") else None
        return out

    def t_share_grant(self):
        r, A = self.r, self.A
        wb, wa = self.workers["bob1"], self.workers["alice1"]
        before = {v: container_state(r.name(v)) for v in ("alice1", "bob1")}
        cb0 = wb.status("compute")
        dest = "Shared/alice/shareme"
        timing = self.visibility("bob1", f"/research/{dest}/RI2-MARKER-alice-share.txt",
                                 lambda: self.grant("bob1", "local", f"users/{A}/personal/shareme", dest, "share"))
        res = {"timing": timing}
        res["flags_in_bob"] = cflags(self.pids["bob1"], f"/research/{dest}")
        res["bob_python_existing_process"] = wb.ask("py", "sci", dir=f"/research/{dest}")
        res["bob_r_existing_process"] = wb.ask("r", "read_csv", p=f"/research/{dest}/table.csv")
        res["bob_write_attempts"] = wb.ask("py", "mutate", dir=f"/research/{dest}", file="notes.txt")
        res["alice_writes_own"] = wa.ask("py", "write", p="/research/Personal/shareme/from-alice-after-grant.txt", data="alice v1")
        res["bob_reads_new_alice_file"] = wb.ask("py", "read", p=f"/research/{dest}/from-alice-after-grant.txt")
        res["alice_mutate_own_control"] = wa.ask("py", "mutate", dir="/research/Personal/control", file="control.txt")
        gm = [x for x in m.mountinfo() if x["mountpoint"] == f"{r.vb}/views/bob1/{dest}"]
        res["host_propagation"] = {"grant": m.propagation_of(gm[0]) if gm else None,
                                   "source_mount(/)": [m.propagation_of(x) for x in m.mountinfo() if x["mountpoint"] == "/"]}
        after = {v: container_state(r.name(v)) for v in ("alice1", "bob1")}
        cb1 = wb.status("compute")
        res["no_restart"] = before == after
        res["compute_continued"] = {"n_before": cb0["n"], "n_after": cb1["n"], "max_gap_s": cb1["max_gap"]}
        allowed = {"rename_out": ("EXDEV", "EROFS"), "rmdir_parent": ("EROFS", "EACCES", "EBUSY")}
        writes_refused = all(not v["ok"] and v["error"] in allowed.get(k, ("EROFS",))
                             for k, v in res["bob_write_attempts"].items())
        alice_rw = all(v["ok"] for k, v in res["alice_mutate_own_control"].items() if k not in ("rename_out", "rmdir_parent"))
        sci_ok = all(v.get("ok") for v in res["bob_python_existing_process"].values())
        ok = (timing["py_seen"] and timing.get("r_seen") and res["flags_in_bob"] == want_flags("share") and sci_ok
              and res["bob_r_existing_process"].get("ok") and writes_refused and alice_rw
              and res["bob_reads_new_alice_file"].get("ok") and res["no_restart"] and cb1["n"] > cb0["n"]
              and res["host_propagation"]["grant"] not in res["host_propagation"]["source_mount(/)"])
        r.rec("SHARE-2", "PASS" if ok else "FAIL", "Dynamic read-only folder share into running bob container: visible to existing "
              "Python and R processes, every write class refused (EROFS), alice keeps rw, no restart, computation uninterrupted", res)

    def t_projects(self):
        r = self.r
        wa, wb = self.workers["alice1"], self.workers["bob1"]
        res = {}
        res["p1_alice"] = self.grant("alice1", "local", f"projects/{self.P1}/files", "Projects/p1", "project_rw")["host_ms"]
        res["p1_bob"] = self.grant("bob1", "local", f"projects/{self.P1}/files", "Projects/p1", "project_ro")["host_ms"]
        res["p2_alice"] = self.grant("alice1", "nas", f"projects/{self.P2}/files", "Projects/p2", "project_rw")["host_ms"]
        res["p2_bob"] = self.grant("bob1", "nas", f"projects/{self.P2}/files", "Projects/p2", "project_rw")["host_ms"]
        res["flags"] = {v: {mp: cflags(self.pids[v], mp) for mp in ("/research/Projects/p1", "/research/Projects/p2")}
                        for v in ("alice1", "bob1")}
        res["alice_p1_write"] = wa.ask("py", "write", p="/research/Projects/p1/result-alice.txt", data="result v1")
        res["bob_p1_read"] = wb.ask("py", "read", p="/research/Projects/p1/result-alice.txt")
        res["bob_p1_write"] = wb.ask("py", "write", p="/research/Projects/p1/bob.txt", data="x")
        res["bob_p2_write"] = wb.ask("py", "write", p="/research/Projects/p2/from-bob.txt", data="bob nas")
        res["alice_p2_read"] = wa.ask("py", "read", p="/research/Projects/p2/from-bob.txt")
        res["bob_p2_sci_nas"] = wb.ask("py", "sci", dir="/research/Projects/p2")
        res["alice_r_p2_nas"] = wa.ask("r", "read_csv", p="/research/Projects/p2/table.csv")
        ok = (res["flags"]["alice1"]["/research/Projects/p1"] == want_flags("project_rw")
              and res["flags"]["bob1"]["/research/Projects/p1"] == want_flags("project_ro")
              and res["flags"]["bob1"]["/research/Projects/p2"] == want_flags("project_rw")
              and res["alice_p1_write"].get("ok") and res["bob_p1_read"].get("ok")
              and res["bob_p1_write"].get("error") == "EROFS" and res["bob_p2_write"].get("ok")
              and res["alice_p2_read"].get("ok") and all(v.get("ok") for v in res["bob_p2_sci_nas"].values())
              and res["alice_r_p2_nas"].get("ok"))
        r.rec("SHARE-3", "PASS" if ok else "FAIL", "Projects: local P1 rw for alice / ro for bob; NAS P2 rw for both; "
              "native Python (NumPy, pandas, h5py, memmap) and R on NAS through the view", res)

    def t_containment(self):
        """With views populated (Personal, Generated, shares, local and NAS projects), no other mount namespace on the
        host (systemd-sandboxed services, other containers) holds any view, home or grant mount."""
        r = self.r
        res = {"view_mounts_on_host": len([x for x in r.view_mounts() if x["mp"] != r.vb])}
        res["foreign_namespaces_with_views"] = foreign_ns_mounts(f"{r.vb}/views")
        res["foreign_namespaces_with_homes"] = foreign_ns_mounts(f"{r.vb}/homes")
        res["foreign_namespaces_with_base_copy"] = {ns: {"mounts": v["mounts"], "n_comms": len(v["comms"])}
                                                    for ns, v in foreign_ns_mounts(r.vb).items()}
        ok = res["view_mounts_on_host"] > 5 and not res["foreign_namespaces_with_views"] and not res["foreign_namespaces_with_homes"]
        r.rec("PROP-3", "PASS" if ok else "FAIL", "Containment: with a private view base, no other host mount namespace "
              "(sandboxed services, other containers) receives any view, home or grant mount", res)

    def t_generated_identity(self):
        r, A = self.r, self.A
        wa, wb = self.workers["alice1"], self.workers["bob1"]
        res = {}
        p_host = f"{self.lroot}/projects/{self.P1}/files/result-alice.txt"
        st = os.stat(p_host)
        fd = os.open(p_host, os.O_RDONLY)
        res["host"] = {"ino": st.st_ino, "dev": st.st_dev, "nlink": st.st_nlink, "handle": m.file_handle(fd)[1]}
        os.close(fd)
        res["alice_view"] = wa.ask("py", "stat", p="/research/Projects/p1/result-alice.txt")
        res["bob_view"] = wb.ask("py", "stat", p="/research/Projects/p1/result-alice.txt")
        self.grant("bob1", "local", f"generated/{A}/run-001", "Shared/alice/generated-run-001", "generated")
        g_host = os.stat(f"{self.lroot}/generated/{A}/run-001/array.h5")
        res["generated_host"] = {"ino": g_host.st_ino, "nlink": g_host.st_nlink}
        res["generated_alice"] = wa.ask("py", "stat", p="/research/Generated/run-001/array.h5")
        res["generated_bob"] = wb.ask("py", "stat", p="/research/Shared/alice/generated-run-001/array.h5")
        res["generated_bob_flags"] = cflags(self.pids["bob1"], "/research/Shared/alice/generated-run-001")
        res["files_named_array_h5_under_generated"] = sum(
            1 for dp, _, fns in os.walk(f"{self.lroot}/generated/{A}") for n in fns if n == "array.h5")
        same = (res["alice_view"].get("ino") == res["bob_view"].get("ino") == st.st_ino
                and res["generated_alice"].get("ino") == res["generated_bob"].get("ino") == g_host.st_ino
                and g_host.st_nlink == 1 and res["files_named_array_h5_under_generated"] == 1)
        r.rec("GEN-1", "PASS" if same and res["generated_bob_flags"] == want_flags("generated") else "FAIL",
              "Generated Results: a result written through one view and a service-written output are the same physical "
              "file (inode, handle) in both views; no copy exists", res)

    def t_revoke_graceful(self):
        r = self.r
        wb = self.workers["bob1"]
        c0 = wb.status("compute")
        dest = "Shared/alice/shareme"
        timing = self.visibility("bob1", f"/research/{dest}/RI2-MARKER-alice-share.txt",
                                 lambda: self.revoke("bob1", dest), r_too=False, gone=True)
        m.remove_mountpoint(self.views["bob1"], dest)
        res = {"timing": timing}
        res["new_open"] = wb.ask("py", "read", p=f"/research/{dest}/table.csv")
        res["listing_shared"] = wb.ask("py", "listdir", p="/research/Shared")
        res["mount_present"] = cflags(self.pids["bob1"], f"/research/{dest}")
        res["others_still"] = {mp: cflags(self.pids["bob1"], mp) for mp in
                               ("/research/Personal", "/research/Projects/p1", "/research/Projects/p2", "/research/Generated")}
        res["other_access"] = wb.ask("py", "read", p="/research/Projects/p2/table.csv")
        # run 2: the compute worker refreshes its status every 0.2 s and this test can finish faster, so the second
        # sample was the same snapshot (n unchanged) although the loop kept running. Wait for a fresh status.
        t_wait = time.monotonic()
        c1 = wb.status("compute")
        while c1["n"] == c0["n"] and time.monotonic() - t_wait < 3:
            time.sleep(0.05)
            c1 = wb.status("compute")
        res["compute"] = {"n_before": c0["n"], "n_after": c1["n"], "max_gap_s": c1["max_gap"], "file_errors": c1["file_errors"]}
        ok = (timing["py_seen"] and res["new_open"].get("error") == "ENOENT" and res["mount_present"] is None
              and all(res["others_still"].values()) and res["other_access"].get("ok") and c1["n"] > c0["n"])
        r.rec("REVOKE-1", "PASS" if ok else "FAIL", "Graceful withdrawal (no holders): ordinary unmount propagates; new opens "
              "ENOENT; other mounts and computation unaffected", res)

    def t_third_and_restart(self):
        r, A = self.r, self.A
        self.make_view("alice2")
        self.grant("alice2", "local", f"users/{A}/personal", "Personal", "personal")
        self.grant("alice2", "local", f"generated/{A}", "Generated", "generated")
        self.grant("alice2", "local", f"projects/{self.P1}/files", "Projects/p1", "project_rw")
        self.grant("alice2", "nas", f"projects/{self.P2}/files", "Projects/p2", "project_rw")
        cname, st = self.start_research("alice2", A)
        w2, w1 = self.workers["alice2"], self.workers["alice1"]
        res = {"start": st, "flags": {x["mp"]: x["flags"] for x in cmounts(self.pids["alice2"])}}
        res["alice1_writes"] = w1.ask("py", "write", p="/research/Personal/from-session-1.txt", data="s1")
        res["alice2_reads"] = w2.ask("py", "read", p="/research/Personal/from-session-1.txt")
        ok = (res["flags"].get("/research/Projects/p2") == want_flags("project_rw")
              and res["flags"].get("/research/Generated") == want_flags("generated") and res["alice2_reads"].get("ok"))
        r.rec("LIFE-1", "PASS" if ok else "FAIL", "New session for an existing user starts with the existing authorized mounts "
              "(view populated before start) and shares the same physical files with the first session", res)
        # restart of bob1: the view lives on the host, so its current mounts are re-bound at start
        before = {x["mp"]: x["flags"] for x in cmounts(self.pids["bob1"])}
        for w in ("py", "r"):
            try:
                os.unlink(f"{self.workers['bob1'].ctl}/{w}.req")
            except FileNotFoundError:
                pass
        docker("restart", "-t", "5", r.name("bob1"))
        self.pids["bob1"] = container_pid(r.name("bob1"))
        wb = self.workers["bob1"]
        py = wb.ask("py", "ping", timeout=60)
        after = {x["mp"]: x["flags"] for x in cmounts(self.pids["bob1"])}
        res2 = {"before": before, "after": after, "worker_after": py, "read_p2": wb.ask("py", "read", p="/research/Projects/p2/table.csv")}
        r.rec("LIFE-2", "PASS" if before == after and res2["read_p2"].get("ok") else "FAIL",
              "Container restart keeps exactly the authorized mounts with the same flags", res2)

    def t_termination_cleanup(self):
        r = self.r
        cname = r.name("alice2")
        docker("rm", "-f", cname)
        view = f"{r.vb}/views/alice2"
        still = [x["mp"] for x in r.view_mounts() if x["mp"].startswith(view)]
        # run 1: the view root stayed EBUSY because the harness (standing in for the mount service) still held its
        # O_PATH descriptor of the view. Show that explicitly, then close it and tear down.
        first = self.teardown_view("alice2", keep_fd=True)
        held = {"teardown_with_service_fd_open": first}
        if "alice2" in self.views:
            os.close(self.views.pop("alice2"))
        removed = self.teardown_view("alice2")
        left = [x["mp"] for x in r.view_mounts() if x["mp"].startswith(view) or x["mp"].startswith(f"{r.vb}/homes/alice2")]
        r.rec("LIFE-3", "PASS" if still and not left else "FAIL", "After container removal the host still owns the view; "
              "teardown (service closes its view descriptor first) unmounts it completely, nothing left",
              {"view_mounts_after_rm": still, "umount_view_root_while_service_fd_held": held,
               "teardown": removed, "left": left})

    def teardown_view(self, view, keep_fd=False):
        r = self.r
        out = []
        if view in self.views and not keep_fd:
            os.close(self.views.pop(view))
        for prefix in (f"{r.vb}/views/{view}", f"{r.vb}/homes/{view}"):
            for e in sorted([x for x in r.view_mounts() if x["mp"] == prefix or x["mp"].startswith(prefix + "/")],
                            key=lambda x: -x["mp"].count("/")):
                try:
                    r.mlog("umount", e["mp"], m.umount2, r.disposable(e["mp"]))
                    out.append({"mp": e["mp"], "umount": "ok"})
                except OSError as ex:
                    out.append({"mp": e["mp"], "umount": ex.strerror})
        return out

    def t_atomic(self):
        r, A = self.r, self.A
        cb = r.name("bob1")
        wb = self.workers["bob1"]
        dest = "Shared/alice/race-ro"
        os.close(m.ensure_mountpoint(self.views["bob1"], dest))
        out = "/srv/scratch/hammer-atomic.json"
        exec_probe(cb, "hammer", f"/research/{dest}", "notes.txt", "25", out, detach=True)
        time.sleep(0.5)
        n, lat, rv = 0, [], []
        t_end = time.monotonic() + 20
        r.bulk = True
        try:
            while time.monotonic() < t_end:
                g = self.grant("bob1", "local", f"users/{A}/personal/shareme", dest, "share")
                lat.append(g["host_ms"])
                time.sleep(random.random() * 0.003)
                rv.append(self.revoke_retry("bob1", dest))
                n += 1
        finally:
            r.bulk = False
        revoke_stats = {"cycles_with_ebusy": sum(1 for x in rv if x["busy_retries"]),
                        "max_busy_retries": max([x["busy_retries"] for x in rv], default=0),
                        "lazy_fallbacks": sum(1 for x in rv if x["lazy"]), "revoke_ms": stats([x["ms"] for x in rv])}
        time.sleep(6)
        h = read_json(f"{r.lb}/scratch/bob1/hammer-atomic.json", {})
        src_new = [x for x in os.listdir(f"{self.lroot}/users/{A}/personal/shareme") if x.startswith("hammer")]
        ok = h.get("success_count") == 0 and h.get("present_observations", 0) > 0 and not src_new and n > 50
        r.rec("ATOMIC-1", "PASS" if ok else "FAIL", "No transient writable exposure: concurrent write hammer in bob during "
              f"{n} atomic ro grant/withdraw cycles never succeeded", {"cycles": n, "grant_ms": stats(lat), "revoke": revoke_stats, "hammer": h,
                                                                       "files_created_in_source": src_new})
        # negative control: the legacy bind then remount path (spike P3)
        dest2 = "Shared/alice/legacy"
        tgt = f"{r.vb}/views/bob1/{dest2}"
        os.close(m.ensure_mountpoint(self.views["bob1"], dest2))
        out2 = "/srv/scratch/hammer-legacy.json"
        exec_probe(cb, "hammer", f"/research/{dest2}", "notes.txt", "4", out2, detach=True)
        time.sleep(0.5)
        r.mlog("legacy_bind_remount_UNSAFE", tgt, m.legacy_bind_then_remount_UNSAFE,
               f"{self.lroot}/users/{A}/personal/legacy-src", r.disposable(tgt), ["ro", "nosuid", "nodev"])
        host_flags = [x["flags"] for x in r.view_mounts() if x["mp"] == tgt]
        legacy_prop = [x["prop"] for x in r.view_mounts() if x["mp"] == tgt]
        cont_flags = cflags(self.pids["bob1"], f"/research/{dest2}")
        time.sleep(5)
        h2 = read_json(f"{r.lb}/scratch/bob1/hammer-legacy.json", {})
        bob_write = wb.ask("py", "write", p=f"/research/{dest2}/written-by-bob.txt", data="should not be possible")
        self.revoke_retry("bob1", dest2)
        leg = f"{self.lroot}/users/{A}/personal/legacy-src"
        created = [x for x in os.listdir(leg) if x.startswith(("hammer", "written-by-bob"))]
        for x in created:
            p = r.disposable(f"{leg}/{x}")
            shutil.rmtree(p) if os.path.isdir(p) and not os.path.islink(p) else os.unlink(p)
        unsafe = cont_flags and "rw" in cont_flags and (h2.get("success_count", 0) > 0 or bob_write.get("ok"))
        r.rec("ATOMIC-2", "PASS" if unsafe else "FAIL", "Negative control reproduces spike P3 on the host: legacy bind + remount,ro "
              "leaves the propagated copy WRITABLE (the procedure never uses it)",
              {"host_flags": host_flags, "container_flags": cont_flags, "hammer": h2, "bob_write": bob_write,
               "legacy_mount_host_propagation": legacy_prop,
               "root_mount_propagation": [m.propagation_of(x) for x in m.mountinfo() if x["mountpoint"] == "/"],
               "synthetic_files_removed": len(created)})

    def t_nested(self):
        r = self.r
        wb = self.workers["bob1"]
        res = {}
        for name, kw in (("nonrec", {}), ("rec", {"recursive": True}), ("unsafe", {"recursive": True, "recursive_attrs": False})):
            dest = f"Shared/nested/{name}"
            g = self.grant("bob1", "fx", "nested/src", dest, "share", **kw)
            res[name] = {"detached_flags_top": g["detached_flags"],
                         "inner_listing": wb.ask("py", "listdir", p=f"/research/{dest}/inner"),
                         "inner_write": wb.ask("py", "write", p=f"/research/{dest}/inner/bob-wrote.txt", data="x"),
                         "outer_write": wb.ask("py", "write", p=f"/research/{dest}/bob-wrote.txt", data="x"),
                         "inner_flags": cflags(self.pids["bob1"], f"/research/{dest}/inner")}
        ok = (res["nonrec"]["inner_listing"].get("entries") == [] and res["nonrec"]["inner_flags"] is None
              and res["rec"]["inner_write"].get("error") == "EROFS" and "ro" in (res["rec"]["inner_flags"] or [])
              and res["unsafe"]["inner_write"].get("ok") and all(res[k]["outer_write"].get("error") == "EROFS" for k in res))
        r.rec("NESTED-1", "PASS" if ok else "FAIL", "Nested mounts: non-recursive clone hides them; recursive clone needs "
              "recursive attributes (without them the nested mount is WRITABLE: refused by the procedure)", res)
        for name in ("unsafe", "rec", "nonrec"):
            for sub in (f"Shared/nested/{name}/inner", f"Shared/nested/{name}"):
                if any(x["mp"] == f"{r.vb}/views/bob1/{sub}" for x in r.view_mounts()):
                    self.revoke("bob1", sub)
        try:
            os.unlink(r.disposable(f"{self.fxroot}/nested/src/inner/bob-wrote.txt"))
        except FileNotFoundError:
            pass

    def t_exec_policy(self):
        r, A = self.r, self.A
        cb = r.name("bob1")
        dest = "Shared/alice/shareme"
        self.grant("bob1", "local", f"users/{A}/personal/shareme", dest, "share")
        res = {
            "exec_in_share(no noexec)": exec_probe(cb, "exec", f"/research/{dest}/tool.sh"),
            "exec_in_generated(noexec)": exec_probe(cb, "exec", "/research/Shared/alice/generated-run-001/tool.sh"),
            "python_reads_script_on_noexec": docker("exec", cb, "python3", "/research/Shared/alice/generated-run-001/script.py",
                                                    check=False).stdout.strip(),
            "open_device_node_on_nodev": exec_probe(cb, "opendev", f"/research/{dest}/devnull"),
            "symlinks_on_nosymfollow_share": exec_probe(cb, "symlinks", f"/research/{dest}"),
            "symlinks_in_alice_personal(no nosymfollow)": exec_probe(r.name("alice1"), "symlinks", "/research/Personal/shareme"),
        }
        ns = res["symlinks_on_nosymfollow_share"]
        ok = (res["exec_in_share(no noexec)"].get("result") == "executed"
              and res["exec_in_generated(noexec)"].get("result") == "EACCES"
              and res["open_device_node_on_nodev"].get("result") == "EACCES"
              and all(v.get("result") == "ELOOP" for v in ns.values()) and len(ns) == 3)
        r.rec("FLAGS-2", "PASS" if ok else "FAIL", "noexec, nodev and nosymfollow behave as documented per mount class "
              "(noexec does not stop interpreters)", res)

    def holder_scan(self, view, revoked=None):
        """Processes in a container that hold fds, cwd or memory maps on /research mounts, attached or
        revoked-but-detached. `revoked` maps the container-side mount ids of mounts being withdrawn (recorded
        before the detach) to their old mount points. Run 1 classified any mount id missing from mountinfo as
        detached, which wrongly included kernel-internal mounts (pipefs, /dev/null from docker exec)."""
        cpid = self.pids[view]
        ns = os.readlink(f"/proc/{cpid}/ns/mnt")
        allm = {e["mnt_id"]: e["mountpoint"] for e in m.mountinfo(cpid)}
        research = {k: v for k, v in allm.items() if v.startswith("/research")}
        revoked = revoked or {}

        def classify(mid):
            if mid in research:
                return research[mid]
            if mid in revoked and mid not in allm:
                return f"detached:{revoked[mid]}"
            return None
        out = []
        for p in os.listdir("/proc"):
            if not p.isdigit():
                continue
            try:
                if os.readlink(f"/proc/{p}/ns/mnt") != ns:
                    continue
                nspid = [l.split()[-1] for l in open(f"/proc/{p}/status") if l.startswith("NSpid:")]
                hold = {"host_pid": int(p), "container_pid": int(nspid[0]) if nspid else None,
                        "comm": open(f"/proc/{p}/comm").read().strip(), "fds": [], "cwd": None, "maps": []}
                for fd in os.listdir(f"/proc/{p}/fd"):
                    try:
                        c = classify(m.fd_mnt_id(int(fd), p))
                        if c:
                            hold["fds"].append({"fd": int(fd), "path": os.readlink(f"/proc/{p}/fd/{fd}"), "mount": c})
                    except OSError:
                        continue
                for kind, link in (("cwd", f"/proc/{p}/cwd"),):
                    lfd = os.open(link, os.O_PATH)
                    try:
                        c = classify(m.fd_mnt_id(lfd))
                        if c:
                            hold["cwd"] = {"path": os.readlink(link), "mount": c}
                    finally:
                        os.close(lfd)
                seen = set()
                for ent in os.listdir(f"/proc/{p}/map_files"):
                    try:
                        lfd = os.open(f"/proc/{p}/map_files/{ent}", os.O_PATH)
                    except OSError:
                        continue
                    try:
                        c = classify(m.fd_mnt_id(lfd))
                        tgt = os.readlink(f"/proc/{p}/map_files/{ent}")
                        if c and (c, tgt) not in seen:
                            seen.add((c, tgt))
                            hold["maps"].append({"path": tgt, "mount": c})
                    finally:
                        os.close(lfd)
                if hold["fds"] or hold["cwd"] or hold["maps"]:
                    out.append(hold)
            except (OSError, ValueError):
                continue
        return out

    def t_revoke_busy(self):
        r = self.r
        wb = self.workers["bob1"]
        cb = r.name("bob1")
        self.grant("bob1", "local", f"projects/{self.P3}/files", "Projects/p3", "project_rw")
        res = {"setup": {
            "chdir": wb.ask("py", "chdir", p="/research/Projects/p3"),
            "hold_w": wb.ask("py", "hold_open", p="/research/Projects/p3/hold.txt", mode="w", key="w1"),
            "hold_r": wb.ask("py", "hold_open", p="/research/Shared/alice/shareme/table.csv", mode="r", key="r1"),
            "hold_mmap": wb.ask("py", "hold_mmap", p="/research/Shared/alice/shareme/mmap.bin", key="m1")}}
        exec_probe(cb, "hold", "/research/Projects/p2/hold.txt", "300", "/srv/scratch/hold-nas.json", detach=True)
        time.sleep(1)
        withdrawn = ("/research/Projects/p3", "/research/Shared/alice/shareme", "/research/Projects/p2")
        revoked_ids = {x["mnt_id"]: x["mp"] for x in cmounts(self.pids["bob1"]) if x["mp"] in withdrawn}
        res["withdrawn_container_mount_ids"] = revoked_ids
        res["holders_before"] = self.holder_scan("bob1", revoked_ids)
        busy = {}
        for dest in ("Projects/p3", "Shared/alice/shareme", "Projects/p2"):
            t0 = time.monotonic()
            try:
                m.umount2(r.disposable(f"{r.vb}/views/bob1/{dest}"))
                busy[dest] = {"result": "UNMOUNTED", "ms": round((time.monotonic() - t0) * 1000, 3)}
            except OSError as e:
                busy[dest] = {"result": m.errno.errorcode.get(e.errno), "ms": round((time.monotonic() - t0) * 1000, 3)}
        res["ordinary_umount_while_busy"] = busy
        lazy = {}
        for dest in ("Projects/p3", "Shared/alice/shareme", "Projects/p2"):
            if busy[dest]["result"] != "UNMOUNTED":
                lazy[dest] = self.revoke("bob1", dest, lazy=True)["host_ms"]
            m.remove_mountpoint(self.views["bob1"], dest)
        t_detach = time.monotonic()
        res["lazy_detach_ms"] = lazy
        res["mounts_in_bob_after"] = [x["mp"] for x in cmounts(self.pids["bob1"])]
        res["new_path_open"] = {"p3": wb.ask("py", "read", p="/research/Projects/p3/hold.txt"),
                                "share": wb.ask("py", "read", p="/research/Shared/alice/shareme/table.csv")}
        h0 = read_json(f"{r.lb}/scratch/bob1/hold-nas.json", {})
        res["existing_handles"] = {
            "read_fd": wb.ask("py", "fd_read", key="r1"),
            "write_fd": wb.ask("py", "fd_write", key="w1", data="written-after-revocation\n"),
            "mmap": wb.ask("py", "mmap_read", key="m1"),
            "cwd_list": wb.ask("py", "cwd_list"),
            "cwd_create": wb.ask("py", "cwd_create", name="created-via-cwd-after-revocation.txt"),
        }
        time.sleep(1.0)
        h1 = read_json(f"{r.lb}/scratch/bob1/hold-nas.json", {})
        res["nas_holder_process_writes"] = {"before": h0.get("writes"), "after": h1.get("writes"), "errors": h1.get("errors")}
        p3 = f"{self.lroot}/projects/{self.P3}/files"
        res["persisted_on_storage"] = {"write_fd_landed": "written-after-revocation" in open(f"{p3}/hold.txt").read(),
                                       "cwd_file_created": os.path.exists(f"{p3}/created-via-cwd-after-revocation.txt")}
        res["holders_after_detach"] = self.holder_scan("bob1", revoked_ids)
        # emergency: terminate only the NAS holder process (host pid found via NSpid), not the container or other work
        hp = h1.get("pid")
        killed = None
        for hold in res["holders_after_detach"]:
            if hp is not None and hold["container_pid"] == hp:
                os.kill(hold["host_pid"], signal.SIGKILL)
                killed = hold["host_pid"]
        time.sleep(1.0)
        h2 = read_json(f"{r.lb}/scratch/bob1/hold-nas.json", {})
        time.sleep(0.5)
        h3 = read_json(f"{r.lb}/scratch/bob1/hold-nas.json", {})
        res["emergency_kill"] = {"container_pid": hp, "host_pid_killed": killed, "writes_stopped": h2.get("writes") == h3.get("writes")}
        res["release"] = wb.ask("py", "release")
        res["stale_window_s"] = round(time.monotonic() - t_detach, 2)
        res["holders_after_release"] = self.holder_scan("bob1", revoked_ids)
        c = wb.status("compute")
        res["compute_still_running"] = {"n": c["n"], "max_gap_s": c["max_gap"]}
        res["worker_alive"] = wb.ask("py", "ping")
        ok = (all(v["result"] == "EBUSY" for v in busy.values()) and res["new_path_open"]["p3"].get("error") == "ENOENT"
              and res["existing_handles"]["write_fd"].get("ok") and res["persisted_on_storage"]["write_fd_landed"]
              and not any(x["mount"].startswith("detached") for h in res["holders_after_release"]
                          for x in h["fds"] + h["maps"] + ([h["cwd"]] if h["cwd"] else []))
              and len(revoked_ids) == 3
              and {x["mount"] for h in res["holders_after_detach"] for x in h["fds"] + h["maps"] + ([h["cwd"]] if h["cwd"] else [])
                   if x["mount"].startswith("detached")} == {f"detached:{v}" for v in withdrawn}
              and killed is not None and res["emergency_kill"]["writes_stopped"])
        r.rec("REVOKE-2", "PASS" if ok else "FAIL", "Busy revocation: ordinary unmount EBUSY; lazy detach hides paths (new opens "
              "ENOENT) but existing read/write fds, cwd and mmaps keep working and writes reach storage until the holder "
              "releases or is terminated; holders are found by a host-side scan", res)

    def t_remount_live(self):
        """R5: changing a live mount to ro from the host (mount_setattr on the host copy) with a writer open."""
        r = self.r
        wa = self.workers["alice1"]
        res = {"hold": wa.ask("py", "hold_open", p="/research/Projects/p1/result-alice.txt", mode="w", key="wa")}
        tgt = r.disposable(f"{r.vb}/views/alice1/Projects/p1")
        try:
            fd = os.open(tgt, os.O_PATH | os.O_DIRECTORY)
            m.mount_setattr(fd, "", m.AT_EMPTY_PATH, attr_set=m.MOUNT_ATTR_RDONLY)
            os.close(fd)
            res["host_setattr_ro"] = "ok"
        except OSError as e:
            res["host_setattr_ro"] = m.errno.errorcode.get(e.errno)
        res["host_flags"] = [x["flags"] for x in r.view_mounts() if x["mp"] == tgt]
        res["container_flags"] = cflags(self.pids["alice1"], "/research/Projects/p1")
        res["fd_write_after"] = wa.ask("py", "fd_write", key="wa", data="after-setattr\n")
        res["new_write_after"] = wa.ask("py", "write", p="/research/Projects/p1/after-setattr.txt", data="x")
        wa.ask("py", "release")
        try:
            fd = os.open(tgt, os.O_PATH | os.O_DIRECTORY)
            m.mount_setattr(fd, "", m.AT_EMPTY_PATH, attr_clr=m.MOUNT_ATTR_RDONLY)
            os.close(fd)
        except OSError:
            pass
        r.rec("REVOKE-3", "INFO", "Changing a live mount rw->ro from the host does not reach the container's propagated copy "
              "(or is refused while writers exist): permission downgrades must replace the mount, not modify it", res)

    def t_symlinks(self):
        r, A, B = self.r, self.A, self.B
        res = {}
        before = len(r.view_mounts())
        cases = {"relative symlink to another user": f"users/{A}/personal/links/rel-to-B",
                 "absolute symlink to another user": f"users/{A}/personal/links/abs-to-B",
                 "absolute symlink to raw NAS": f"users/{A}/personal/links/abs-raw-nas",
                 "relative symlink outside the root": f"users/{A}/personal/links/rel-outside",
                 "symlink as intermediate component": f"users/{A}/personal/links/dir-to-B/personal",
                 "dot-dot traversal": f"users/{A}/personal/../../{B}/personal",
                 "missing source": f"users/{A}/personal/does-not-exist"}
        allok = True
        for k, src in cases.items():
            try:
                self.grant("bob1", "local", src, "Shared/alice/evil", "share")
                res[k] = "GRANTED"
                allok = False
                self.revoke("bob1", "Shared/alice/evil")
            except m.Refused as e:
                res[k] = e.code
        res["mountpoint_created_for_refused"] = os.path.lexists(f"{r.vb}/views/bob1/Shared/alice/evil")
        res["view_mount_count_unchanged"] = len(r.view_mounts()) == before
        allok &= not res["mountpoint_created_for_refused"] and res["view_mount_count_unchanged"]
        # destination: a planted symlink in the view
        os.symlink("/etc", f"{r.vb}/views/bob1/Shared/planted")
        try:
            self.grant("bob1", "local", f"users/{A}/personal/shareme", "Shared/planted/x", "share")
            res["destination symlink"] = "GRANTED"
            allok = False
        except m.Refused as e:
            res["destination symlink"] = e.code
        os.unlink(f"{r.vb}/views/bob1/Shared/planted")
        r.rec("PATH-1", "PASS" if allok else "FAIL", "Host preparation refuses symlinked sources (any component), traversal, "
              "missing sources and symlinked destinations; nothing is created in the view", res)
        # naive path-based preparation for comparison (detached only, never attached)
        bid = os.stat(f"{self.lroot}/users/{B}/personal")
        t = m.open_tree(m.AT_FDCWD, f"{self.lroot}/users/{A}/personal/links/rel-to-B", m.OPEN_TREE_CLONE | m.OPEN_TREE_CLOEXEC)
        naive_is_b = os.fstat(t).st_ino == bid.st_ino
        os.close(t)
        r.rec("PATH-2", "PASS" if naive_is_b else "FAIL", "Negative control: naive path-based open_tree follows the symlink and "
              "would expose bob's Personal (detached copy inspected, never attached)", {"naive_clone_is_other_users_dir": naive_is_b})

    def t_race(self):
        r, A, B = self.r, self.A, self.B
        ca = r.name("alice1")
        base = f"users/{A}/personal/race-area"
        exp = m.identity(m.resolve_beneath(self.root_fd["local"], f"{base}/src"))
        bdir = os.stat(f"{self.lroot}/users/{B}/personal")
        exec_probe(ca, "swapper", "/research/Personal/race-area", "src", "alt", "20", "/srv/scratch/swapper.json", detach=True)
        time.sleep(0.5)
        safe = {"granted_correct": 0, "granted_wrong": 0, "refused": {}}
        naive = {"got_A": 0, "got_B": 0, "error": 0}
        t_end = time.monotonic() + 8
        r.bulk = True
        while time.monotonic() < t_end:
            try:
                g = self.grant("bob1", "local", f"{base}/src", "Shared/alice/race", "share", expected_identity=exp)
                if g["identity"]["ino"] == exp["ino"]:
                    safe["granted_correct"] += 1
                else:
                    safe["granted_wrong"] += 1
                self.revoke("bob1", "Shared/alice/race")
            except m.Refused as e:
                safe["refused"][e.code] = safe["refused"].get(e.code, 0) + 1
        r.bulk = False
        t_end = time.monotonic() + 8
        while time.monotonic() < t_end:
            try:
                t = m.open_tree(m.AT_FDCWD, f"{self.lroot}/{base}/src", m.OPEN_TREE_CLONE | m.OPEN_TREE_CLOEXEC)
                ino = os.fstat(t).st_ino
                os.close(t)
                if ino == bdir.st_ino:
                    naive["got_B"] += 1
                else:
                    naive["got_A"] += 1
            except OSError:
                naive["error"] += 1
        time.sleep(5)
        sw = read_json(f"{r.lb}/scratch/alice1/swapper.json", {})
        ok = safe["granted_wrong"] == 0 and safe["granted_correct"] > 0 and sum(safe["refused"].values()) > 0 and sw.get("exchanges", 0) > 0
        r.rec("PATH-3", "PASS" if ok else "FAIL", "Race: alice swaps her shared directory with a symlink to bob's Personal "
              "while the host grants it to bob; descriptor-based preparation never mounts the wrong object",
              {"safe_procedure": safe, "naive_path_resolution": naive, "attacker": sw})
        # directory replacement after resolution
        rs = f"users/{A}/personal/replace-src"
        exp2 = m.identity(m.resolve_beneath(self.root_fd["local"], rs))
        fd = m.resolve_beneath(self.root_fd["local"], rs)
        os.rename(f"{self.lroot}/{rs}", f"{self.lroot}/{rs}-old")
        os.mkdir(f"{self.lroot}/{rs}")
        os.chown(f"{self.lroot}/{rs}", r.uid, r.gid)
        t = m.open_tree(fd, "", m.OPEN_TREE_CLONE | m.OPEN_TREE_CLOEXEC | m.AT_EMPTY_PATH)
        held_is_original = os.fstat(t).st_ino == exp2["ino"]
        os.close(t)
        os.close(fd)
        try:
            self.grant("bob1", "local", rs, "Shared/alice/replaced", "share", expected_identity=exp2)
            fresh = "GRANTED"
            self.revoke("bob1", "Shared/alice/replaced")
        except m.Refused as e:
            fresh = e.code
        r.rec("PATH-4", "PASS" if held_is_original and fresh == "identity_mismatch" else "FAIL",
              "Directory replaced during preparation: a held descriptor binds the object that was checked; a fresh "
              "resolution of the replaced path is refused by the identity check", {"held_fd_binds_original": held_is_original,
                                                                                 "fresh_grant": fresh})

    def t_isolation(self):
        r = self.r
        res = {}
        ca = r.name("alice1")
        host_paths = [r.cfg["RI2_NAS_MOUNT"], os.path.dirname(r.cfg["RI2_NAS_MOUNT"]), r.vb, r.lb, r.nb, "/var/lib/docker",
                      "/var/lib/jupyterhub-dev", operator_home() or "/home/nonexistent-operator"]
        res["alice_isolation"] = exec_probe(ca, "isolation", "-", *host_paths)
        nas = r.cfg["RI2_NAS_ADDR"]
        ports = r.cfg["RI2_NAS_PORTS"]
        res["alice_internal_net_to_nas"] = exec_probe(ca, "net", nas, ports, "-")
        ok_net_internal = all(v["result"] != "CONNECTED" for v in res["alice_internal_net_to_nas"]["ports"].values())
        # comparison: the same image on an ordinary (non-internal) bridge, and on Docker's default bridge
        openn = r.name("open")
        docker("network", "create", "--label", LABEL_ENV, "--label", f"{LABEL_RUN}={r.id}", openn)
        for net in (openn, "bridge"):
            cn = r.name(f"net-{'open' if net == openn else 'default'}")
            docker("run", "-d", "--name", cn, "--label", LABEL_ENV, "--label", f"{LABEL_RUN}={r.id}", "--network", net,
                   "--user", f"{r.uid}:{r.gid}", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                   "--mount", f"type=bind,source={r.lb}/probe/container,target=/opt/ri2,readonly",
                   "--entrypoint", "sleep", self.small, "120")
            res[f"{net if net == 'bridge' else 'ordinary_bridge'}_to_nas"] = exec_probe(cn, "net", nas, ports, "-")
            docker("rm", "-f", cn, check=False)
        reach = {k: [p for p, v in res[k]["ports"].items() if v["result"] == "CONNECTED"]
                 for k in ("ordinary_bridge_to_nas", "bridge_to_nas")}
        iso = res["alice_isolation"]
        # Which NAS directory is each container NFS mount? Run 1 relied on the mountinfo "root" field, which the
        # NFS client reports as "/" for a clone of an export subdirectory, so identity is checked by (st_dev, st_ino)
        # from inside the container against the synthetic NAS tree on the host.
        host_ids = {}
        for dp, dns, _ in os.walk(self.nroot):
            st = os.stat(dp)
            host_ids[(st.st_dev, st.st_ino)] = os.path.relpath(dp, self.nroot)
        space_re = re.compile(r"^(users/[0-9a-f]{32}/(personal|home)(/.*)?|projects/[0-9a-f]{32}/files(/.*)?|generated/[0-9a-f]{32}(/.*)?)$")
        nfs = []
        for v in ("alice1", "bob1"):
            for x in cmounts(self.pids[v]):
                if x["fstype"].startswith("nfs"):
                    st = self.workers[v].ask("py", "stat", p=x["mp"])
                    rel = host_ids.get((st.get("dev"), st.get("ino")))
                    nfs.append({**x, "view": v, "mountinfo_root_field": x["root"],
                                "identified_as_nas_run_path": rel,
                                "is_space_subdirectory": bool(rel and space_re.match(rel))})
        res["container_nfs_mounts"] = nfs
        raw = [x for x in nfs if not x["is_space_subdirectory"]]
        res["pid_visibility"] = {"alice_sees_pids": iso.get("visible_pids"), "bob_host_pids": self.pids["bob1"]}
        ok = (iso.get("CapEff") == "0000000000000000" and iso.get("NoNewPrivs") == "1"
              and all(iso.get(k) == "EPERM" for k in ("mount_tmpfs", "mount_bind_research", "mount_nfs", "umount_research",
                                                       "unshare_mnt", "open_tree", "fsopen", "setns_pid1_mnt"))
              and not any(iso.get("sockets", {}).values()) and not any(iso.get("host_paths", {}).values())
              and iso.get("research_root_mkdir") in ("EACCES", "EROFS") and ok_net_internal and nfs and not raw)
        r.rec("NAS-1", "PASS" if ok else "FAIL", "Research container: no capabilities, cannot mount/unshare/setns, no container "
              "management socket, no host or raw NAS paths, only space-subdirectory NFS mounts, NAS unreachable on the internal network", res)
        # read-only: which existing host firewall rules (if any) explain the ordinary-bridge result (run 1: ECONNREFUSED,
        # i.e. something actively rejects, rather than the internal network's ENETUNREACH). Nothing is changed.
        fw = {}
        for cmd in (["nft", "list", "ruleset"], ["iptables-save"]):
            try:
                out = sh(cmd, check=False).stdout.splitlines()
            except (OSError, subprocess.SubprocessError) as e:
                fw[cmd[0]] = f"unavailable: {e}"
                continue
            chain, keep = None, []
            for line in out:
                ls = line.strip()
                if ls.startswith("chain "):
                    chain = ls.split()[1]
                if nas in ls or "DOCKER-USER" in ls or chain == "DOCKER-USER" or "reject" in ls.lower():
                    keep.append(ls)
            fw[cmd[0]] = {"lines_total": len(out), "relevant": keep[:200]}
        st = "WARN" if any(reach.values()) else "PASS"
        r.rec("NAS-2", st, "Network control: an ordinary bridge network (and Docker's default bridge) "
              + ("CAN reach the NAS: research networks must be internal or filtered (blocker for production unless enforced)"
                 if any(reach.values()) else "could not reach the NAS from this host"),
              {"reachable_ports": reach, "host_firewall_readonly": fw,
               "results": {k: res[k]["ports"] for k in ("alice_internal_net_to_nas", "ordinary_bridge_to_nas", "bridge_to_nas")}})

    def t_performance(self):
        r, A = self.r, self.A
        wb, wa = self.workers["bob1"], self.workers["alice1"]
        lat = {"host_grant_ms": [], "py_visible_ms": [], "host_umount_ms": [], "py_gone_ms": []}
        rlat = []
        for i in range(20):
            dest = "Shared/alice/perf"
            t = self.visibility("bob1", f"/research/{dest}/notes.txt",
                                lambda: self.grant("bob1", "local", f"users/{A}/personal/shareme", dest, "share"), r_too=(i < 5))
            lat["host_grant_ms"].append(t["host_op_ms"])
            if t["py_visible_ms_after_op"] is not None:
                lat["py_visible_ms"].append(t["py_visible_ms_after_op"])
            if t.get("r_visible_ms_after_op_wallclock") is not None:
                rlat.append(t["r_visible_ms_after_op_wallclock"])
            t2 = self.visibility("bob1", f"/research/{dest}/notes.txt", lambda: self.revoke("bob1", dest), r_too=False, gone=True)
            lat["host_umount_ms"].append(t2["host_op_ms"])
            if t2["py_visible_ms_after_op"] is not None:
                lat["py_gone_ms"].append(t2["py_visible_ms_after_op"])
        lat_s = {k: stats(v) for k, v in lat.items()}
        lat_s["r_visible_ms_wallclock"] = stats(rlat)
        r.write_ev("latency.json", {"raw": lat, "r_raw": rlat})
        r.rec("PERF-1", "INFO", "Grant/withdraw latency into a running container (20 cycles; Python poll 0.2 ms, R poll 1 ms)", lat_s)
        # concurrency: three views, parallel grants then withdrawals
        views = ["alice1", "bob1", "pm-rslave"] if "pm-rslave" in self.views else ["alice1", "bob1"]
        errors, times = [], []
        mounts0 = len(r.view_mounts())

        def worker(v):
            for i in range(25):
                try:
                    g = self.grant(v, "local", f"projects/{self.P1}/files", f"Shared/conc/{i}", "project_ro")
                    times.append(g["host_ms"])
                except Exception as e:  # noqa: BLE001
                    errors.append(f"{v} grant {i}: {e}")
            for i in range(25):
                try:
                    self.revoke(v, f"Shared/conc/{i}")
                except Exception as e:  # noqa: BLE001
                    errors.append(f"{v} revoke {i}: {e}")
        r.bulk = True
        th = [threading.Thread(target=worker, args=(v,)) for v in views]
        t0 = time.monotonic()
        peak = []
        for t in th:
            t.start()
        while any(t.is_alive() for t in th):
            peak.append(len(r.view_mounts()))
            time.sleep(0.01)
        el = time.monotonic() - t0
        r.bulk = False
        mounts1 = len(r.view_mounts())
        r.rec("PERF-2", "PASS" if not errors and mounts0 == mounts1 else "FAIL", "Concurrent grants and withdrawals across views",
              {"views": views, "ops": len(views) * 50, "elapsed_s": round(el, 3), "grant_ms": stats(times), "errors": errors[:10],
               "mounts_before_after": [mounts0, mounts1], "peak_view_mounts": max(peak or [0])})
        # resources
        ds = docker("stats", "--no-stream", "--format", "{{.Name}} {{.MemUsage}} {{.CPUPerc}} {{.PIDs}}", check=False).stdout
        import resource
        r.rec("PERF-3", "INFO", "Resource use", {
            "harness_maxrss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            "containers": [l for l in ds.splitlines() if f"ri-acc-ri2-{r.short}" in l],
            "view_mounts_total": len(r.view_mounts()),
            "mounts_per_view": {v: len([x for x in r.view_mounts() if x["mp"].startswith(f"{r.vb}/views/{v}")]) for v in self.views},
            "host_mount_count": len(m.mountinfo()),
            "compute_alice": wa.status("compute"), "compute_bob": wb.status("compute")})
        # throughput: view vs direct host path, local and NAS
        tp = {}
        tp["container_scratch_local_direct_bind"] = wa.ask("py", "throughput", dir="/srv/scratch", size_mb=512, name="tp.bin", timeout=300)
        tp["container_view_local_personal"] = wa.ask("py", "throughput", dir="/research/Personal", size_mb=512, name="tp.bin", timeout=300)
        tp["host_local_direct"] = host_throughput(r.disposable(f"{self.lroot}/users/{A}/personal"), 512)
        tp["container_view_nas_p2"] = wa.ask("py", "throughput", dir="/research/Projects/p2", size_mb=128, name="tp.bin", timeout=600)
        tp["host_nas_direct"] = host_throughput(r.disposable(f"{self.nroot}/projects/{self.P2}/files"), 128)
        tp["container_view_local_small"] = wa.ask("py", "smallfiles", dir="/research/Personal", n=1000, size=4096, timeout=300)
        tp["container_view_nas_small"] = wa.ask("py", "smallfiles", dir="/research/Projects/p2", n=300, size=4096, timeout=600)
        r.rec("PERF-4", "INFO", "Throughput: local and NAS, through the runtime view vs direct host path (single run, page cache "
              "dropped per file with fadvise)", tp)

    def t_guard(self):
        r = self.r
        cfg = r.cfg
        home = operator_home() or "/home"
        os.symlink("/etc", f"{r.lb}/evil-link")
        cases = ["/", "/run", VIEWS_BASE, LOCAL_BASE, cfg["RI2_NAS_MOUNT"], f"{cfg['RI2_NAS_MOUNT']}/spark-chat-v2",
                 f"{cfg['RI2_NAS_MOUNT']}/jupyterhub", "/var/lib/jupyterhub-dev", "/var/lib/docker", home,
                 f"{r.vb}/../x", f"{r.vb}/views/../../other", f"{r.lb}/evil-link/passwd", f"{VIEWS_BASE}/ri2-other"]
        res = {}
        for c in cases:
            try:
                r.disposable(c)
                res[c] = "ALLOWED"
            except m.Refused as e:
                res[c] = e.code
        os.unlink(f"{r.lb}/evil-link")
        res["run_id_traversal"] = "refused" if not RUN_RE.match("../../etc") else "ALLOWED"
        try:
            rmtree_disposable(r, f"{r.vb}/views")
            res["rmtree_over_mounts"] = "ALLOWED"
        except m.Refused as e:
            res["rmtree_over_mounts"] = e.code
        ok = all(v != "ALLOWED" for v in res.values())
        r.rec("NEG-guard", "PASS" if ok else "FAIL", "The harness refuses to operate outside the disposable run subtree "
              "(production paths, bases, traversal, symlinks, deleting over mounts)", res)


def host_throughput(d, size_mb):
    p = os.path.join(d, "ri2-host-tp.bin")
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


# ---------------------------------------------------------------- cleanup

def rmtree_disposable(run, path):
    path = run.disposable(path)
    if any(e["mountpoint"] == path or e["mountpoint"].startswith(path + "/") for e in m.mountinfo()):
        raise m.Refused("mounts_below", path)
    if os.path.lexists(path):
        shutil.rmtree(path)


def cleanup(run):
    out = {"containers": [], "networks": [], "umount": [], "removed": [], "errors": []}
    p = docker("ps", "-aq", "--filter", f"label={LABEL_RUN}={run.id}", check=False)
    for cid in p.stdout.split():
        docker("rm", "-f", cid, check=False)
        out["containers"].append(cid)
    p = docker("network", "ls", "-q", "--filter", f"label={LABEL_RUN}={run.id}", check=False)
    for nid in p.stdout.split():
        docker("network", "rm", nid, check=False)
        out["networks"].append(nid)
    for base in run.bases:
        for attempt in range(3):
            ents = sorted([e["mountpoint"] for e in m.mountinfo() if e["mountpoint"] == base or e["mountpoint"].startswith(base + "/")],
                          key=lambda x: -x.count("/"))
            if not ents:
                break
            for mp in ents:
                try:
                    m.umount2(run.disposable(mp), 0 if attempt < 2 else m.MNT_DETACH)
                    out["umount"].append({"mp": mp, "how": "lazy" if attempt == 2 else "normal"})
                except OSError as e:
                    if attempt == 2:
                        out["errors"].append(f"umount {mp}: {e}")
                except m.Refused as e:
                    out["errors"].append(str(e))
    for base in run.bases:
        try:
            rmtree_disposable(run, base)
            out["removed"].append(base)
        except Exception as e:  # noqa: BLE001
            out["errors"].append(f"remove {base}: {e}")
    for b in (VIEWS_BASE, LOCAL_BASE, f"{run.cfg['RI2_NAS_MOUNT']}/{NAS_SUBDIR}"):
        try:
            os.rmdir(b)  # only if empty
        except OSError:
            pass
    return out


def verify_clean(run):
    leftovers = {"mountinfo_mentions": [], "containers": [], "networks": [], "paths": []}
    for p in os.listdir("/proc"):
        if p.isdigit():
            try:
                with open(f"/proc/{p}/mountinfo") as f:
                    if run.id in f.read():
                        leftovers["mountinfo_mentions"].append(int(p))
            except OSError:
                pass
    leftovers["containers"] = docker("ps", "-aq", "--filter", f"label={LABEL_RUN}={run.id}", check=False).stdout.split()
    leftovers["networks"] = docker("network", "ls", "-q", "--filter", f"label={LABEL_RUN}={run.id}", check=False).stdout.split()
    leftovers["paths"] = [b for b in run.bases if os.path.lexists(b)]
    return leftovers


def status(run):
    return {"mounts": [e["mountpoint"] for e in m.mountinfo() if any(e["mountpoint"].startswith(b) for b in run.bases)],
            **verify_clean(run)}


# ---------------------------------------------------------------- entry points

def preflight(cfg, run):
    problems = []
    mi = m.mountinfo()
    nas = [e for e in mi if e["mountpoint"] == cfg["RI2_NAS_MOUNT"]]
    if not nas or not nas[-1]["fstype"].startswith("nfs") or nas[-1]["source"] != cfg["RI2_NAS_SOURCE"]:
        problems.append("NAS mount is not the configured NFS mount")
    for b in (VIEWS_BASE, LOCAL_BASE, f"{cfg['RI2_NAS_MOUNT']}/{NAS_SUBDIR}"):
        if any(e["mountpoint"] == b or e["mountpoint"].startswith(b + "/") for e in mi):
            problems.append(f"unexpected mounts already beneath {b}")
        if os.path.islink(b):
            problems.append(f"{b} is a symlink")
    for b in run.bases:
        if os.path.lexists(b):
            problems.append(f"{b} already exists")
    for img in (cfg["RI2_IMAGE"], cfg["RI2_SMALL_IMAGE"]):
        if docker("image", "inspect", img, check=False).returncode != 0:
            problems.append(f"image {img} not present locally (the harness never pulls)")
    if docker("ps", "-aq", "--filter", "name=ri-acc-ri2-", check=False).stdout.split():
        problems.append("containers named ri-acc-ri2-* already exist")
    return problems


def file_hashes():
    return {f: hashlib.sha256(open(os.path.join(HERE, f), "rb").read()).hexdigest() for f in FILES}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["check", "run", "cleanup", "status"])
    ap.add_argument("--config", required=True)
    ap.add_argument("--evidence")
    ap.add_argument("--run-id")
    a = ap.parse_args()
    if os.geteuid() == 0 and a.command in ("run", "cleanup"):
        print(f"bytecode cache: {remove_own_bytecode_cache()}", flush=True)
    cfg = load_config(a.config)
    if a.command == "check":
        run = Run(cfg, a.run_id or "ri2-20000101T000000Z-000000")
        print(json.dumps({"bases": run.bases, "problems": preflight(cfg, run), "sha256": file_hashes(),
                          "euid": os.geteuid()}, indent=1))
        return
    if os.geteuid() != 0 or not os.environ.get("SUDO_UID"):
        sys.exit("run, cleanup and status require root through sudo (SUDO_UID is used to return evidence ownership)")
    sudo_uid, sudo_gid = int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"])
    if a.command in ("cleanup", "status"):
        if not a.run_id:
            sys.exit("--run-id required")
        run = Run(cfg, a.run_id)
        print(json.dumps(cleanup(run) if a.command == "cleanup" else status(run), indent=1))
        if a.command == "cleanup":
            print(json.dumps({"leftovers": verify_clean(run)}, indent=1))
        return
    if not a.evidence or not os.path.isdir(a.evidence) or os.stat(a.evidence).st_uid != sudo_uid:
        sys.exit("--evidence must be an existing directory owned by the invoking operator")
    run_id = "ri2-" + datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(3)
    run = Run(cfg, run_id, os.path.realpath(a.evidence))
    problems = preflight(cfg, run)
    if problems:
        sys.exit("refused: " + "; ".join(problems))
    os.makedirs(run.ev, mode=0o700)
    host_mounts_before = len(m.mountinfo())
    others_before = docker("ps", "--format", "{{.Names}} {{.ID}} {{.Status}}").stdout
    run.write_ev("run.json", {"run_id": run_id, "bases": run.bases, "sha256": file_hashes(), "start": time.time(),
                              "host_mounts_before": host_mounts_before})
    print(f"run id: {run_id}\nevidence: {run.ev}", flush=True)
    exp = Experiment(run)
    steps = [exp.setup_bases, exp.fixtures, exp.validate_roots, exp.t_environment, exp.t_propagation_modes,
             exp.t_research_setup, exp.t_personal_isolation, exp.t_share_grant, exp.t_projects, exp.t_containment, exp.t_generated_identity,
             exp.t_revoke_graceful, exp.t_third_and_restart, exp.t_termination_cleanup, exp.t_atomic, exp.t_nested,
             exp.t_exec_policy, exp.t_symlinks, exp.t_race, exp.t_revoke_busy, exp.t_remount_live, exp.t_isolation,
             exp.t_performance, exp.t_guard]
    fatal = {exp.setup_bases, exp.fixtures, exp.validate_roots, exp.t_research_setup}
    try:
        for st in steps:
            try:
                st()
            except Exception as e:  # noqa: BLE001
                run.rec(f"ERROR-{st.__name__}", "ERROR", f"{type(e).__name__}: {e}", {"traceback": traceback.format_exc()})
                if st in fatal:
                    break
    except KeyboardInterrupt:
        run.rec("ABORT", "ERROR", "interrupted by operator")
    finally:
        for fd in list(exp.views.values()) + list(exp.root_fd.values()):
            try:
                os.close(fd)
            except OSError:
                pass
        cl = cleanup(run)
        left = verify_clean(run)
        host_mounts_after = len(m.mountinfo())
        others_after = docker("ps", "--format", "{{.Names}} {{.ID}} {{.Status}}").stdout
        clean = not any(left.values())
        run.rec("CLEANUP", "PASS" if clean else "FAIL", "All run containers, networks, mounts and directories removed; no "
                "process mount namespace references the run (host mount count before/after recorded)",
                {"cleanup": cl, "leftovers": left, "host_mounts": [host_mounts_before, host_mounts_after]})
        run.write_ev("other-containers.json", {"before": others_before.splitlines(), "after": others_after.splitlines()})
        summ = {}
        for x in run.results:
            summ[x["status"]] = summ.get(x["status"], 0) + 1
        run.write_ev("summary.json", {"run_id": run_id, "counts": summ,
                                      "results": [{k: x[k] for k in ("id", "status", "title")} for x in run.results]})
        for dp, dns, fns in os.walk(run.ev):
            for n in dns + fns + [""]:
                os.chown(os.path.join(dp, n), sudo_uid, sudo_gid)
        print(json.dumps({"run_id": run_id, "counts": summ, "evidence": run.ev}, indent=1))


if __name__ == "__main__":
    main()
