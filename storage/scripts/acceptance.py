#!/usr/bin/env python3
"""RI-3a live acceptance: the storage engine against a disposable LOCAL root and a disposable
directory on the real NAS (external mode), with performance baselines.

    python3 -I storage/scripts/acceptance.py \
        --conf ~/.config/research-infra/ri3a-storage-acceptance.conf \
        --out ~/code/agent-reports/research-infra/RI-3a-evidence

Infrastructure test: run explicitly, never from scripts/test.sh. It creates only
<RI3A_LOCAL_BASE>/<run>/, <RI3A_NAS_MOUNT>/ri-acc-ri3a/<run>/ and labelled ri-acc-ri3a-*
containers, and removes them all. It never unmounts, remounts or changes the NAS mount: an
"unavailable NAS" is simulated with an isolated fixture directory (external mode pointing
at an ordinary local directory that even holds a valid root and marker).
"""
from __future__ import annotations

import argparse
import io
import json
import os
import resource
import statistics
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
sys.dont_write_bytecode = True

from tests.storage_fixtures import PID, PID2, PROJECT, Deployment, remove_tree, tree_listing  # noqa: E402

from research_storage import config as cfg  # noqa: E402
from research_storage import initroot, mounts  # noqa: E402
from research_storage import rootcheck as rc  # noqa: E402
from research_storage import safefs as fs  # noqa: E402
from research_storage.engine import StorageEngine  # noqa: E402
from research_storage.errors import StorageError  # noqa: E402
from research_storage.service import ServiceSettings  # noqa: E402

RESULTS: list[dict] = []
P, H, J = f"personal:{PID}", f"home:{PID}", f"project:{PROJECT}"


def record(test_id: str, mode: str, ok: bool, **detail) -> bool:
    RESULTS.append({"id": test_id, "mode": mode, "result": "PASS" if ok else "FAIL", **detail})
    print(f"{'PASS' if ok else 'FAIL'} {mode:5} {test_id} {json.dumps(detail, default=str)[:220]}", flush=True)
    return ok


def info(test_id: str, mode: str, **detail) -> None:
    RESULTS.append({"id": test_id, "mode": mode, "result": "INFO", **detail})
    print(f"INFO {mode:5} {test_id} {json.dumps(detail, default=str)[:220]}", flush=True)


def code_of(fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except StorageError as exc:
        return exc.code
    return "no_error"


def error_of(fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except StorageError as exc:
        return exc
    return None


def ms(samples):
    samples = sorted(samples)
    return {"n": len(samples), "median_ms": round(statistics.median(samples) * 1000, 3),
            "p95_ms": round(samples[int(len(samples) * 0.95) - 1] * 1000, 3), "max_ms": round(samples[-1] * 1000, 3)}


class Mode:
    def __init__(self, name: str, work: Path, persistent_parent: Path, external: dict | None):
        self.name, self.work, self.parent, self.external = name, work, persistent_parent, external or {}
        work.mkdir(parents=True, mode=0o700)
        persistent_parent.mkdir(parents=True, mode=0o700, exist_ok=True)

    def deployment(self, **overrides) -> Deployment:
        return Deployment(str(self.work), persistent_parent=str(self.parent), **{**self.external, **overrides})


# -------------------------------------------------------------- validation --

def validation(mode: Mode, conf: dict) -> Deployment:
    t0 = time.perf_counter()
    d = mode.deployment()
    init_seconds = time.perf_counter() - t0
    record("INIT-NEW-ROOT", mode.name, d.init_result["outcome"] == "created"
           and d.init_result["validation"]["root_handle_bound"], seconds=round(init_seconds, 3),
           result=d.init_result)
    record("INIT-IDEMPOTENT", mode.name,
           initroot.initialize_persistent_root(d.config)["outcome"] == "already_initialized")
    report = rc.validate_deployment(d.config)
    record("VAL-OK", mode.name, report["health"]["status"] == "ok", roots=report["roots"])
    root = rc.validate_persistent_root(d.config)
    os.close(root.fd)
    if mode.name == "nas":
        entries = mounts.parse(mounts.read_mountinfo())
        nas = mounts.top_mount(entries, conf["RI3A_NAS_MOUNT"])
        record("VAL-NAS-MOUNT-IDENTITY", mode.name, root.mount_id == nas.mount_id and root.fstype == nas.fstype,
               root_mount_id=root.mount_id, nas_mount_id=nas.mount_id, fstype=root.fstype,
               mountinfo_root_field=nas.root, fsid=root.fsid,
               note="identity by descriptor mnt_id + st_dev + statfs fsid + root handle; mountinfo root field not used")
    samples = []
    for _ in range(50):
        t = time.perf_counter()
        r = rc.validate_persistent_root(d.config)
        samples.append(time.perf_counter() - t)
        os.close(r.fd)
    info("PERF-VALIDATION", mode.name, **ms(samples))

    def reason(config):
        try:
            r = rc.validate_persistent_root(config)
        except rc.RootValidationError as exc:
            return exc.reason, exc.category
        os.close(r.fd)
        return "ok", None

    record("VAL-WRONG-ID", mode.name, reason(cfg.load(dict(d.env, RI_STORAGE_ID=str(uuid.uuid4()))))
           == ("storage_id_mismatch", "configuration"))
    record("VAL-MISSING-ROOT", mode.name,
           reason(cfg.load(dict(d.env, RI_STORAGE_ROOT=str(mode.parent / "absent"))))
           == ("root_missing", "configuration"))
    marker = Path(d.root, ".research-storage-root.json")
    hidden = Path(d.root, "marker-aside")
    os.rename(marker, hidden)
    try:
        record("VAL-MISSING-MARKER", mode.name, reason(d.config) == ("marker_missing", "configuration"))
    finally:
        os.rename(hidden, marker)
    record("VAL-RESTORED", mode.name, reason(d.config) == ("ok", None))
    os.symlink(d.root, mode.parent / "root-link")
    record("VAL-SYMLINK-ROOT", mode.name, reason(cfg.load(dict(d.env, RI_STORAGE_ROOT=str(mode.parent / "root-link"))))
           == ("root_path_symlink", "configuration"))
    os.unlink(mode.parent / "root-link")
    overlap = []
    for var, value in (("RI_SCRATCH_ROOT", d.root + "/scratch"), ("RI_STATE_ROOT", str(mode.parent))):
        try:
            cfg.load(dict(d.env, **{var: value}))
            overlap.append("accepted")
        except cfg.ConfigError:
            overlap.append("refused")
    record("VAL-OVERLAP", mode.name, overlap == ["refused", "refused"], outcomes=overlap)
    occupied = mode.parent / "occupied"
    occupied.mkdir(mode=0o700)
    (occupied / "unrelated.dat").write_bytes(b"unrelated\n")
    try:
        initroot.initialize_persistent_root(cfg.load(dict(d.env, RI_STORAGE_ROOT=str(occupied),
                                                          RI_STORAGE_ID=str(uuid.uuid4()))))
        refused = None
    except initroot.InitError as exc:
        refused = exc.reason
    record("INIT-REFUSES-INCOMPATIBLE", mode.name, refused == "existing_directory_not_empty"
           and os.listdir(occupied) == ["unrelated.dat"], reason=refused)
    if mode.name == "nas":
        record("VAL-NAS-WRONG-SOURCE", mode.name, reason(cfg.load(dict(d.env, RI_STORAGE_MOUNT_SOURCE="192.0.2.1:/elsewhere")))
               == ("required_mount_wrong_source", "configuration"))
        record("VAL-NAS-WRONG-FSTYPE", mode.name, reason(cfg.load(dict(d.env, RI_STORAGE_MOUNT_FSTYPE="nfs4")))
               == ("required_mount_wrong_fstype", "configuration"))
    return d


def no_local_fallback(mode: Mode) -> None:
    """External mode whose required mount is an ordinary local directory that even holds a
    valid, initialized root with the right marker: validation, initialization and every
    operation must refuse, and nothing may be created there."""
    fake = mode.work / "fake-nas"
    fake.mkdir(mode=0o700)
    (mode.work / "fake-aux").mkdir(mode=0o700)
    staged = Deployment(str(mode.work / "fake-aux"), persistent_parent=str(fake))  # a valid LOCAL root
    staged.close()
    before = tree_listing(str(fake))
    external = cfg.load(dict(staged.env, RI_STORAGE_MODE="external", RI_STORAGE_REQUIRED_MOUNT=str(fake),
                             RI_STORAGE_MOUNT_FSTYPE="nfs", RI_STORAGE_MOUNT_SOURCE="192.0.2.1:/research"))
    try:
        rc.validate_persistent_root(external)
        outcome = ("ok", None)
    except rc.RootValidationError as exc:
        outcome = (exc.reason, exc.category)
    try:
        initroot.initialize_persistent_root(external)
        init = "created"
    except (initroot.InitError, rc.RootValidationError) as exc:
        init = exc.reason
    engine = StorageEngine(external, ServiceSettings(probe_interval=0.5, probe_timeout=2))
    status = engine.start()
    errs = [error_of(engine.make_directory, P, "x"), error_of(engine.list_directory, P, ""),
            error_of(engine.create_file, P, "", "f", [b"x"]), error_of(engine.provision_principal, PID2)]
    engine.stop()
    after = tree_listing(str(fake))
    record("VAL-EXTERNAL-LOCAL-DIR-NO-FALLBACK", mode.name,
           outcome == ("required_mount_absent", "unavailable") and init == "required_mount_absent"
           and not status["available"] and all(e is not None and e.code == "storage_unavailable" and e.retryable
                                               for e in errs) and before == after,
           validation=outcome, init=init, status_reason=status["reason"],
           errors=[e.to_contract()["error"] if e else None for e in errs], files_before=len(before),
           files_after=len(after), unchanged=before == after)
    missing = mode.work / "fixture-mount"
    missing.mkdir(mode=0o700)
    config = cfg.load(dict(staged.env, RI_STORAGE_MODE="external", RI_STORAGE_REQUIRED_MOUNT=str(missing),
                           RI_STORAGE_ROOT=str(missing / "persistent"), RI_STORAGE_MOUNT_FSTYPE="nfs"))
    try:
        initroot.initialize_persistent_root(config)
        init = "created"
    except (initroot.InitError, rc.RootValidationError) as exc:
        init = exc.reason
    record("VAL-MISSING-REQUIRED-MOUNT-FIXTURE", mode.name, init == "required_mount_absent"
           and tree_listing(str(missing)) == [], init=init, files_created=len(tree_listing(str(missing))))


# -------------------------------------------------------------- operations --

def operations(mode: Mode, d: Deployment) -> None:
    e = d.start()
    prov = e.provision_principal(PID)
    e.provision_principal(PID2)
    e.provision_project(PROJECT)
    record("LAYOUT-PROVISION", mode.name, len(prov["created"]) == 6
           and all(oct(os.stat(d.path(r)).st_mode & 0o777) == "0o700" for r in
                   (f"users/{PID}/personal", f"users/{PID}/home", f"users/{PID}/trash", f"users/{PID}/uploads",
                    f"generated/{PID}", f"projects/{PROJECT}/files", f"projects/{PROJECT}/trash")),
           created=prov["created"])
    base = Path(d.personal())
    e.make_directory(P, "exp/run1/raw", parents=True)
    record("OPS-NESTED-MKDIR", mode.name, base.joinpath("exp/run1/raw").is_dir())
    payload = os.urandom(1 << 20)
    e.create_file(P, "exp/run1/raw", "data.bin", io.BytesIO(payload))
    record("OPS-CREATE-READ", mode.name, e.read_bytes(P, "exp/run1/raw/data.bin") == payload)
    meta = e.stat(P, "exp/run1/raw/data.bin")
    record("OPS-METADATA", mode.name, meta["size"] == len(payload) and meta["kind"] == "file" and meta["mode"] == 0o600)
    entries = e.list_directory(P, "exp/run1/raw")["entries"]
    record("OPS-LIST", mode.name, [x["name"] for x in entries] == [b"data.bin"])
    renamed = e.rename(P, "exp/run1/raw/data.bin", "data2.bin")
    record("OPS-RENAME-FILE", mode.name, base.joinpath("exp/run1/raw/data2.bin").exists(), method=renamed["method"])
    renamed_dir = e.rename(P, "exp/run1", "run2")
    record("OPS-RENAME-DIR", mode.name, base.joinpath("exp/run2/raw/data2.bin").exists(), method=renamed_dir["method"])
    copied = e.copy(P, "exp", J, "", "exp-copy")
    record("OPS-COPY-DIR", mode.name, Path(d.path("projects", PROJECT, "files", "exp-copy/run2/raw/data2.bin"))
           .read_bytes() == payload, copy=copied["copy_method"], publish=copied["publish_method"])
    copied_file = e.copy(P, "exp/run2/raw/data2.bin", P, "", "single.bin")
    record("OPS-COPY-FILE", mode.name, base.joinpath("single.bin").read_bytes() == payload,
           copy=copied_file["copy_method"], publish=copied_file["publish_method"])
    ino = os.stat(base / "single.bin").st_ino
    moved = e.move(P, "single.bin", H, "")
    record("OPS-MOVE-FILE-ACROSS-SPACES", mode.name, os.stat(d.path("users", PID, "home", "single.bin")).st_ino == ino,
           method=moved["method"])
    moved_dir = e.move(J, "exp-copy", J, "", "exp-moved")
    record("OPS-MOVE-DIR", mode.name, Path(d.path("projects", PROJECT, "files", "exp-moved")).is_dir(),
           method=moved_dir["method"])
    # Conflicts never overwrite.
    (base / "keep.txt").write_text("original\n")
    (base / "other.txt").write_text("other\n")
    codes = [code_of(e.create_file, P, "", "keep.txt", [b"x"]), code_of(e.rename, P, "other.txt", "keep.txt"),
             code_of(e.copy, P, "other.txt", P, "", "keep.txt"), code_of(e.move, P, "other.txt", P, "", "keep.txt"),
             code_of(e.rename, P, "exp", "keep.txt"), code_of(e.make_directory, P, "exp")]
    record("OPS-CONFLICT-NO-OVERWRITE", mode.name, codes == ["already_exists"] * 6
           and (base / "keep.txt").read_text() == "original\n", codes=codes)
    with mock.patch.object(fs, "noreplace_syscall", lambda *a: False):
        forced = [e.rename(P, "other.txt", "other2.txt")["method"], e.rename(P, "exp", "exp2")["method"],
                  code_of(e.rename, P, "other2.txt", "keep.txt")]
    record("OPS-NOREPLACE-FALLBACKS", mode.name, forced == ["link", "reserve", "already_exists"]
           and (base / "keep.txt").read_text() == "original\n", outcomes=forced)
    record("OPS-MISSING", mode.name, code_of(e.read_bytes, P, "nope.txt") == "not_found"
           and error_of(e.read_bytes, P, "nope.txt").message == "File not available. Access may have been revoked.")
    (base / "locked.txt").write_text("s\n")
    os.chmod(base / "locked.txt", 0)
    os.mkdir(base / "locked-dir", 0o500)
    perm = [code_of(e.read_bytes, P, "locked.txt"), code_of(e.create_file, P, "locked-dir", "x", [b"x"])]
    os.chmod(base / "locked.txt", 0o600)
    os.chmod(base / "locked-dir", 0o700)
    record("OPS-PERMISSION", mode.name, perm == ["access_denied", "access_denied"], codes=perm)
    name = b"r\xe9sum\xe9-\xff.txt"
    e.create_file(P, b"", name, [b"non-utf8"])
    record("OPS-NON-UTF8-NAME", mode.name, e.read_bytes(P, name) == b"non-utf8"
           and name in [x["name"] for x in e.list_directory(P, b"")["entries"]])
    # Interrupted operations leave nothing.
    from research_storage import operations as opsmod

    def boom(src, dst, size):
        os.write(dst, b"partial")
        raise RuntimeError("interrupted")
    with mock.patch.object(opsmod, "_copy_fd", boom):
        interrupted = code_of(e.copy, P, "exp2", P, "", "half")

    def dying():
        yield b"x" * 4096
        raise RuntimeError("client gone")
    interrupted2 = code_of(e.create_file, P, "", "upload.bin", dying())
    staging_left = sorted(tree_listing(d.path("staging")))
    record("OPS-INTERRUPTED", mode.name, interrupted == "operation_failed" and interrupted2 == "operation_failed"
           and not (base / "half").exists() and not (base / "upload.bin").exists() and staging_left == [],
           copy=interrupted, create=interrupted2, half=(base / "half").exists(),
           upload=(base / "upload.bin").exists(), staging_left=staging_left)
    # Torn read.
    (base / "log.txt").write_bytes(b"a" * (8 << 20))
    with e.open_reader(P, "log.txt") as reader:
        chunks = reader.chunks()
        next(chunks)
        with open(base / "log.txt", "ab") as f:
            f.write(b"appended")
        torn = None
        try:
            list(chunks)
        except StorageError as exc:
            torn = exc.code
    record("OPS-TORN-READ", mode.name, torn == "concurrent_change")
    # Concurrency: exactly one of N creators and N directory movers wins.
    results, barrier = [], threading.Barrier(6)

    def create(i):
        barrier.wait()
        try:
            e.create_file(P, "", "race.txt", [f"{i}".encode()])
            results.append("ok")
        except StorageError as exc:
            results.append(exc.code)
    threads = [threading.Thread(target=create, args=(i,)) for i in range(6)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    for i in range(6):
        os.mkdir(base / f"mv{i}", 0o700)
    moves, barrier2 = [], threading.Barrier(6)

    def mover(i):
        barrier2.wait()
        try:
            e.rename(P, f"mv{i}", "mv-target")
            moves.append("ok")
        except StorageError as exc:
            moves.append(exc.code)
    threads = [threading.Thread(target=mover, args=(i,)) for i in range(6)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    record("OPS-CONCURRENT", mode.name, sorted(results) == ["already_exists"] * 5 + ["ok"]
           and sorted(moves) == ["already_exists"] * 5 + ["ok"], creators=sorted(results), movers=sorted(moves))
    # Listing with unsupported entries, per item.
    os.symlink("/etc/hostname", base / "a-link")
    os.mkfifo(base / "a-fifo")
    entries = {x["name"]: x for x in e.list_directory(P, b"")["entries"]}
    record("OPS-UNSUPPORTED-LISTED", mode.name, entries[b"a-link"]["unsupported_reason"] == "symlink"
           and entries[b"a-fifo"]["unsupported_reason"] == "special_file" and entries[b"keep.txt"]["supported"])
    record("OPS-GENERATED-READ-ONLY", mode.name, code_of(e.create_file, f"generated:{PID}", "", "x", [b"x"])
           == "read_only_space")
    # Directory listing and metadata latency (1000 entries).
    e.make_directory(P, "many")
    for i in range(1000):
        with open(base / "many" / f"f{i:04d}.csv", "wb") as f:
            f.write(b"x" * 100)
    lists = []
    for _ in range(10):
        t = time.perf_counter()
        n = len(e.list_directory(P, "many")["entries"])
        lists.append(time.perf_counter() - t)
    stats_ = []
    for i in range(200):
        t = time.perf_counter()
        e.stat(P, f"many/f{i:04d}.csv")
        stats_.append(time.perf_counter() - t)
    info("PERF-LIST-1000", mode.name, entries=n, **ms(lists))
    info("PERF-STAT", mode.name, **ms(stats_))


def security(mode: Mode, d: Deployment) -> None:
    e = d.engine
    base = Path(d.personal())
    outside = mode.work / "outside"
    outside.mkdir(mode=0o700)
    (outside / "secret.txt").write_text("OUTSIDE\n")
    Path(d.personal(PID2), "victim.txt").write_text("VICTIM\n")
    paths = ["/etc/passwd", "..", "../..", f"../../{PID2}/personal/victim.txt", "a/../../b",
             "../../../.research-storage-root.json", "../trash", "../../../staging"]
    codes = {p: code_of(e.read_bytes, P, p) for p in paths}
    record("SEC-TRAVERSAL-ABSOLUTE", mode.name, set(codes.values()) == {"invalid_path"}, codes=codes)
    os.symlink(str(outside), base / "abs-link")
    os.symlink("../../../../outside", base / "rel-link")
    os.symlink(f"../../{PID2}/personal/victim.txt", base / "victim-link")
    os.mkdir(base / "real", 0o700)
    (base / "real" / "f.txt").write_text("inside\n")
    os.symlink("real", base / "mid-link")
    esc = {"abs": code_of(e.read_bytes, P, "abs-link/secret.txt"), "rel": code_of(e.read_bytes, P, "rel-link/secret.txt"),
           "victim": code_of(e.read_bytes, P, "victim-link"), "intermediate": code_of(e.read_bytes, P, "mid-link/f.txt"),
           "write_through": code_of(e.create_file, P, "abs-link", "planted", [b"x"]),
           "copy_link": code_of(e.copy, P, "victim-link", P, "", "stolen")}
    record("SEC-SYMLINK-ESCAPE", mode.name, set(esc.values()) == {"unsupported_item"}
           and os.listdir(outside) == ["secret.txt"], codes=esc)
    # Concurrent replacement of a directory by a symlink to outside while reading through it.
    work = base / "work"
    work.mkdir(mode=0o700)
    (work / "secret.txt").write_text("INSIDE\n")
    os.symlink(str(outside), base / "work-link")
    stop, swaps = threading.Event(), [0]

    def swapper():
        while not stop.is_set():
            try:
                os.rename(work, base / "work-real")
                os.rename(base / "work-link", work)
                os.rename(work, base / "work-link")
                os.rename(base / "work-real", work)
                swaps[0] += 1
            except OSError:
                pass
    thread = threading.Thread(target=swapper)
    thread.start()
    outcomes: dict[str, int] = {}
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        try:
            key = e.read_bytes(P, "work/secret.txt").decode().strip()
        except StorageError as exc:
            key = exc.code
        outcomes[key] = outcomes.get(key, 0) + 1
    stop.set()
    thread.join()
    record("SEC-CONCURRENT-REPLACEMENT", mode.name, "OUTSIDE" not in outcomes and outcomes.get("INSIDE", 0) > 0,
           swaps=swaps[0], outcomes=outcomes)
    marker = Path(d.root, ".research-storage-root.json")
    before = os.stat(marker)
    attempts = {"create_marker_name": code_of(e.create_file, P, "", ".research-storage-root.json", [b"{}"]),
                "marker_via_path": code_of(e.read_bytes, P, "../../../.research-storage-root.json"),
                "trash_space": code_of(e.list_directory, f"trash:{PID}", ""),
                "staging_space": code_of(e.list_directory, f"staging:{PID}", ""),
                "username_space": code_of(e.list_directory, "personal:alice", "")}
    after = os.stat(marker)
    record("SEC-RESERVED-AND-MARKER", mode.name, attempts["create_marker_name"] == "reserved_name"
           and all(v == "invalid_path" for k, v in attempts.items() if k != "create_marker_name")
           and (before.st_ino, before.st_mtime_ns) == (after.st_ino, after.st_mtime_ns), attempts=attempts)


def read_only(mode: Mode, d: Deployment, conf: dict) -> None:
    """EROFS: the root bind-mounted read-only into a disposable unprivileged container."""
    Path(d.personal(), "readme.txt").write_text("read me\n")
    env = dict(d.env, RI_STORAGE_MODE="local", RI_SCRATCH_ROOT="/tmp/ri/scratch", RI_STATE_ROOT="/tmp/ri/state",
               RI_VIEWS_ROOT="/tmp/ri/views")
    for key in ("RI_STORAGE_REQUIRED_MOUNT", "RI_STORAGE_MOUNT_FSTYPE", "RI_STORAGE_MOUNT_SOURCE"):
        env.pop(key, None)
    name = f"ri-acc-ri3a-ro-{uuid.uuid4().hex[:8]}"
    cmd = ["docker", "run", "--rm", "--name", name, "--label", "org.research-infra.env=acceptance",
           "--network", "none", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
           "--user", f"{os.getuid()}:{os.getgid()}", "-e", "PYTHONDONTWRITEBYTECODE=1",
           "-e", f"RI3A_ENV={json.dumps(env)}", "-e", f"RI3A_PID={PID}",
           "-v", f"{REPO}:/repo:ro", "-v", f"{d.root}:{d.root}:ro", conf["RI3A_IMAGE"],
           "python3", "-I", "/repo/storage/scripts/ro_probe.py"]
    r = subprocess.run(cmd, text=True, capture_output=True, timeout=300)
    try:
        out = json.loads(r.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        out = {"error": r.stderr[-800:]}
    writes = [out.get(k) for k in ("mkdir", "create", "rename", "provision")]
    record("OPS-READ-ONLY-FILESYSTEM", mode.name, out.get("validation") == "ok" and out.get("list") == "ok"
           and out.get("read") == "ok" and all(isinstance(w, dict) and w["code"] == "read_only_filesystem"
                                               and w["category"] == "read_only" for w in writes), probe=out)


def large_file(mode: Mode, d: Deployment, mib: int) -> None:
    """Throughput and peak memory of a large create, copy and streamed read, in a child process."""
    script = f"""
import io, json, os, resource, sys, time
sys.path.insert(0, {str(REPO)!r}); sys.path.insert(0, {str(REPO / 'storage')!r})
from research_storage import config as cfg
from research_storage.engine import StorageEngine
from research_storage.service import ServiceSettings
config = cfg.load(json.loads(os.environ["RI3A_ENV"]))
e = StorageEngine(config, ServiceSettings(long_timeout=3600)); e.start()
P = "personal:{PID}"
rss0 = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
size = {mib} << 20
class Source:
    def __init__(self): self.left = size; self.block = os.urandom(4 << 20)
    def read(self, n):
        if self.left <= 0: return b""
        k = min(n, self.left, len(self.block)); self.left -= k; return self.block[:k]
t = time.perf_counter(); e.create_file(P, "", "large.bin", Source()); create_s = time.perf_counter() - t
rss1 = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
t = time.perf_counter(); c = e.copy(P, "large.bin", P, "", "large-copy.bin"); copy_s = time.perf_counter() - t
rss2 = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
os.posix_fadvise(os.open(os.path.join(config["persistent"]["root"], "users/{PID}/personal/large-copy.bin"), os.O_RDONLY), 0, 0, os.POSIX_FADV_DONTNEED)
t = time.perf_counter(); n = 0
with e.open_reader(P, "large-copy.bin") as r:
    for chunk in r.chunks(): n += len(chunk)
read_s = time.perf_counter() - t
rss3 = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
e.stop()
print(json.dumps({{"mib": {mib}, "create_mb_s": round(size / create_s / 1e6, 1), "copy_mb_s": round(size / copy_s / 1e6, 1),
  "read_mb_s": round(size / read_s / 1e6, 1), "copy_method": c["copy_method"], "read_bytes": n,
  "rss_kib": {{"start": rss0, "after_create": rss1, "after_copy": rss2, "after_read": rss3}},
  "peak_growth_mib": round((max(rss1, rss2, rss3) - rss0) / 1024, 1)}}))
"""
    r = subprocess.run([sys.executable, "-I", "-c", script], env={**os.environ, "RI3A_ENV": json.dumps(d.env)},
                       text=True, capture_output=True, timeout=3600)
    try:
        out = json.loads(r.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        out = {"error": r.stderr[-800:]}
    record("PERF-LARGE-FILE-BOUNDED-MEMORY", mode.name, out.get("read_bytes") == mib << 20
           and out.get("peak_growth_mib", 1e9) < 64, **out)
    for name in ("large.bin", "large-copy.bin"):
        os.unlink(Path(d.personal(), name))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--conf", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--modes", default="local,nas")
    args = ap.parse_args()
    conf = cfg.read_env_file(args.conf)
    run_id = time.strftime("ri3a-%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + uuid.uuid4().hex[:6]
    out = Path(args.out) / run_id
    out.mkdir(parents=True, mode=0o700)
    local_base = Path(conf["RI3A_LOCAL_BASE"]) / run_id
    nas_base = Path(conf["RI3A_NAS_MOUNT"]) / "ri-acc-ri3a" / run_id
    nas_top_before = sorted(os.listdir(conf["RI3A_NAS_MOUNT"]))
    print(f"run {run_id}", flush=True)
    started = time.time()
    try:
        for name in args.modes.split(","):
            if name == "local":
                mode = Mode("local", local_base / "local", local_base / "local-root", None)
                mib = int(conf.get("RI3A_LARGE_LOCAL_MIB", "1024"))
            else:
                mode = Mode("nas", local_base / "nas-aux", nas_base, {
                    "RI_STORAGE_MODE": "external", "RI_STORAGE_REQUIRED_MOUNT": conf["RI3A_NAS_MOUNT"],
                    "RI_STORAGE_MOUNT_FSTYPE": conf["RI3A_NAS_FSTYPE"], "RI_STORAGE_MOUNT_SOURCE": conf["RI3A_NAS_SOURCE"]})
                mib = int(conf.get("RI3A_LARGE_NAS_MIB", "512"))
            d = validation(mode, conf)
            try:
                if name == "local":
                    no_local_fallback(mode)
                operations(mode, d)
                security(mode, d)
                read_only(mode, d, conf)
                large_file(mode, d, mib)
            finally:
                d.close()
    finally:
        remove_tree(str(local_base))
        if local_base.parent.exists() and not os.listdir(local_base.parent):
            os.rmdir(local_base.parent)
        if nas_base.exists():
            remove_tree(str(nas_base))
        parent = nas_base.parent
        if parent.exists() and not os.listdir(parent):
            os.rmdir(parent)
        left = subprocess.run(["docker", "ps", "-a", "--filter", "name=ri-acc-ri3a-ro-", "-q"], text=True,
                              capture_output=True).stdout.split()
        nas_top_after = sorted(os.listdir(conf["RI3A_NAS_MOUNT"]))
        record("CLEANUP", "all", not local_base.exists() and not nas_base.exists() and not left
               and nas_top_before == nas_top_after, nas_top_level_unchanged=nas_top_before == nas_top_after,
               containers_left=len(left))
    summary = {"run_id": run_id, "seconds": round(time.time() - started, 1),
               "pass": sum(r["result"] == "PASS" for r in RESULTS), "fail": [r["id"] + "/" + r["mode"]
                                                                          for r in RESULTS if r["result"] == "FAIL"],
               "info": sum(r["result"] == "INFO" for r in RESULTS)}
    (out / "results.jsonl").write_text("".join(json.dumps(r, default=str) + "\n" for r in RESULTS))
    (out / "summary.json").write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary))
    return 1 if summary["fail"] else 0


if __name__ == "__main__":
    sys.exit(main())
