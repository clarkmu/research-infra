#!/usr/bin/env python3
"""RI-3c operator test: are NFS file handles stable across an independent NAS mount and a
remount? (Q-11; ARCHITECTURE §13.)

Needs root for mount(2), so an operator runs it after reading it:

    python3 scripts/nas-remount-test/ri3c_remount_test.py prepare --run <RUN>   # unprivileged
    python3 scripts/nas-remount-test/ri3c_remount_test.py plan    --run <RUN>   # unprivileged dry run
    sudo python3 scripts/nas-remount-test/ri3c_remount_test.py test --run <RUN> --out <evidence.json>
    python3 scripts/nas-remount-test/ri3c_remount_test.py cleanup --run <RUN>   # unprivileged

What ``test`` does, and nothing else:

1. validates: euid 0; RUN matches ``^[a-z0-9-]{4,40}$``; the fixture
   /mnt/nas/research/ri-acc-ri3c/remount-RUN exists on the production NFS mount and holds
   ``handles.json`` written by ``prepare``; the mount source is EXACTLY
   ``10.10.50.2:/volume1/research/ri-acc-ri3c/remount-RUN`` (the server and export of the
   existing mount, plus that disposable subdirectory); the mountpoint
   /run/ri-acc-ri3c-remount-RUN does not exist yet (created here, 0700, removed at the end);
   refuses anything under /mnt, /home, /srv, /var/lib, /data;
2. records the host's /proc/self/mountinfo;
3. re-executes itself under ``unshare --mount --propagation private`` (a private mount
   namespace: nothing it mounts is visible to, or propagates to, the host or any container);
   inside, twice: ``mount -t nfs -o ro,vers=3,nosharecache,nolock,proto=tcp,hard,timeo=600,
   retrans=2`` of that subdirectory (read-only, its own superblock), computes the handles of
   the fixture objects through the new mount, opens the handles recorded through the
   production mount with open_by_handle_at (root), reads the synthetic bytes, checks that a
   deleted object's handle is ESTALE, unmounts;
4. records mountinfo again and requires it to be identical to step 2 (the host's mount
   table never changed); removes the mountpoint; writes the evidence (owned by SUDO_UID).

The process exiting tears down the private namespace and any mount still in it. Nothing is
written to the NAS (the mount is read-only); the production mount at /mnt/nas/research is
never touched, unmounted or remounted.
"""
from __future__ import annotations

import argparse
import ctypes
import errno
import json
import os
import re
import shutil
import subprocess
import sys
import time

SERVER_EXPORT = "10.10.50.2:/volume1/research"
PRODUCTION_MOUNT = "/mnt/nas/research"
AREA = "ri-acc-ri3c"
OPTIONS = "ro,vers=3,nosharecache,nolock,proto=tcp,hard,timeo=600,retrans=2"
RUN_RE = re.compile(r"^[a-z0-9-]{4,40}$")
REFUSED_PREFIXES = ("/mnt", "/home", "/srv", "/var/lib", "/data", "/nfs", "/opt")
AT_EMPTY_PATH = 0x1000

libc = ctypes.CDLL(None, use_errno=True)


def fixture(run: str) -> str:
    if not RUN_RE.fullmatch(run):
        raise SystemExit("refused: RUN must match ^[a-z0-9-]{4,40}$")
    return os.path.join(PRODUCTION_MOUNT, AREA, f"remount-{run}")


def source(run: str) -> str:
    return f"{SERVER_EXPORT}/{AREA}/remount-{run}"


def mountpoint(run: str) -> str:
    path = f"/run/ri-acc-ri3c-remount-{run}"
    if path.startswith(REFUSED_PREFIXES) or os.path.dirname(path) != "/run":
        raise SystemExit("refused: mountpoint")
    return path


# Mirror of research_storage.safefs.identity_key (standalone copy; keep in step).
_KNFSD_FSID_LEN = {0: 8, 1: 4, 2: 12, 3: 4, 4: 8, 5: 8, 6: 16, 7: 24}
_OBJECT_FILEID_LEN = {0x01: 8, 0x02: 8, 0x4d: 20, 0x4e: 20, 0x4f: 20, 0x81: 12, 0x82: 12}


def object_key(h: dict) -> str:
    """The handle's object part (parent fields of standard layouts dropped), hex."""
    kind, raw = h["type"], bytes.fromhex(h["handle"])
    whole = (kind.to_bytes(4, "little", signed=True) + raw).hex()
    if kind == 2 and len(raw) in (12, 16):
        return ((1).to_bytes(4, "little") + raw[:8]).hex()
    if kind != 19 or len(raw) < 18:
        return whole
    size = int.from_bytes(raw[12:14], "little")
    data = raw[14:14 + size]
    if len(data) != size or size < 4 or data[0] != 1:
        return whole
    fsid_len, keep = _KNFSD_FSID_LEN.get(data[2]), _OBJECT_FILEID_LEN.get(data[3])
    if fsid_len is None or keep is None or len(data) < 4 + fsid_len + keep:
        return whole
    return (b"nfs1" + raw[:12] + data[:4 + fsid_len + keep]).hex()


def same_object(a: dict, b: dict) -> bool:
    return "error" not in a and "error" not in b and object_key(a) == object_key(b)


def handle(path: str) -> dict:
    buf = ctypes.create_string_buffer(136)
    ctypes.c_uint.from_buffer(buf, 0).value = 128
    mid = ctypes.c_int()
    fd = os.open(path, os.O_PATH | os.O_NOFOLLOW)
    try:
        if libc.name_to_handle_at(fd, b"", buf, ctypes.byref(mid), AT_EMPTY_PATH) != 0:
            return {"error": errno.errorcode.get(ctypes.get_errno(), "?")}
        st = os.fstat(fd)
    finally:
        os.close(fd)
    size = ctypes.c_uint.from_buffer(buf, 0).value
    return {"type": ctypes.c_int.from_buffer(buf, 4).value, "handle": buf.raw[8:8 + size].hex(),
            "inode": st.st_ino, "dev": st.st_dev}


def open_by_handle(mount_dir: str, h: dict) -> dict:
    raw = bytes.fromhex(h["handle"])
    buf = ctypes.create_string_buffer(8 + len(raw))
    ctypes.c_uint.from_buffer(buf, 0).value = len(raw)
    ctypes.c_int.from_buffer(buf, 4).value = h["type"]
    buf[8:8 + len(raw)] = raw
    mfd = os.open(mount_dir, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fd = libc.open_by_handle_at(mfd, buf, os.O_RDONLY)
        if fd < 0:
            return {"result": errno.errorcode.get(ctypes.get_errno(), "?")}
        try:
            return {"result": "opened", "synthetic": os.read(fd, 32).startswith(b"SYNTHETIC")}
        finally:
            os.close(fd)
    finally:
        os.close(mfd)


def mountinfo() -> list[str]:
    with open("/proc/self/mountinfo") as f:
        return f.read().splitlines()


def production_mount_ok() -> bool:
    for line in mountinfo():
        fields = line.split()
        if fields[4] == PRODUCTION_MOUNT:
            sep = fields.index("-")
            return fields[sep + 1].startswith("nfs") and fields[sep + 2] == SERVER_EXPORT
    return False


# ------------------------------------------------------------------- prepare ---
def prepare(run: str) -> dict:
    """Unprivileged: synthetic fixture on the NAS and its handles through the production mount."""
    if not production_mount_ok():
        raise SystemExit("refused: the production NFS mount is not as expected")
    base = fixture(run)
    if os.path.exists(base):
        raise SystemExit(f"refused: {base} exists")
    os.makedirs(os.path.join(base, "dir", "inner"))
    objects = {"file": "file.txt", "dir": "dir", "nested": "dir/inner/nested.txt", "renamed": "renamed-after.txt",
               "moved": "dir/inner/moved-here.txt", "deleted": "deleted.txt"}
    for rel in ("file.txt", "dir/inner/nested.txt", "renamed-before.txt", "moved-from-top.txt", "deleted.txt"):
        with open(os.path.join(base, rel), "wb") as f:
            f.write(b"SYNTHETIC RI-3c remount fixture " + rel.encode() + b"\n")
    renamed = handle(os.path.join(base, "renamed-before.txt"))
    os.rename(os.path.join(base, "renamed-before.txt"), os.path.join(base, "renamed-after.txt"))
    moved = handle(os.path.join(base, "moved-from-top.txt"))      # moved to another directory
    os.rename(os.path.join(base, "moved-from-top.txt"), os.path.join(base, "dir", "inner", "moved-here.txt"))
    deleted = handle(os.path.join(base, "deleted.txt"))
    os.unlink(os.path.join(base, "deleted.txt"))
    handles = {k: handle(os.path.join(base, v)) for k, v in objects.items()
               if k not in ("renamed", "moved", "deleted")}
    handles["renamed"], handles["moved"], handles["deleted"] = renamed, moved, deleted
    handles["renamed_after_rename"] = handle(os.path.join(base, "renamed-after.txt"))
    doc = {"run": run, "objects": objects, "production_handles": handles, "prepared_at": time.time()}
    with open(os.path.join(base, "handles.json"), "w") as f:
        json.dump(doc, f, indent=2)
    return doc


def plan(run: str) -> dict:
    return {"fixture": fixture(run), "fixture_exists": os.path.isfile(os.path.join(fixture(run), "handles.json")),
            "source": source(run), "mountpoint": mountpoint(run), "options": OPTIONS,
            "namespace": "unshare --mount --propagation private", "cycles": 2,
            "production_mount_ok": production_mount_ok(), "writes_to_nas": False}


# ---------------------------------------------------------------------- test ---
def inner(run: str) -> dict:
    """Runs in the private mount namespace (root)."""
    with open(os.path.join(fixture(run), "handles.json")) as f:
        prep = json.load(f)
    prod = prep["production_handles"]
    mp = mountpoint(run)
    cycles = []
    for cycle in (1, 2):
        r = subprocess.run(["mount", "-t", "nfs", "-o", OPTIONS, source(run), mp], capture_output=True, text=True)
        if r.returncode != 0:
            cycles.append({"cycle": cycle, "mount": "failed", "stderr": r.stderr[-300:]})
            break
        try:
            here = {k: handle(os.path.join(mp, rel)) for k, rel in prep["objects"].items() if k != "deleted"}
            cycles.append({
                "cycle": cycle, "mount": "ok",
                "dev_differs_from_production": here["file"]["dev"] != prod["file"]["dev"],
                "handles_equal_production": {k: (here[k]["type"], here[k]["handle"]) == (prod[k]["type"], prod[k]["handle"])
                                             for k in ("file", "dir", "nested")},
                "renamed_equal_pre_rename_handle": (here["renamed"]["type"], here["renamed"]["handle"])
                == (prod["renamed"]["type"], prod["renamed"]["handle"]),
                "object_keys_equal_production": {k: same_object(here[k], prod[k])
                                                 for k in ("file", "dir", "nested", "renamed", "moved")},
                "moved_raw_handle_equal_pre_move": (here["moved"]["type"], here["moved"]["handle"])
                == (prod["moved"]["type"], prod["moved"]["handle"]),
                "inodes_equal": {k: here[k]["inode"] == prod[k]["inode"] for k in ("file", "dir", "nested")},
                "open_production_handles": {k: open_by_handle(mp, prod[k]) for k in ("file", "nested", "renamed")},
                "open_pre_move_handle": open_by_handle(mp, prod["moved"]),
                "open_deleted_handle": open_by_handle(mp, prod["deleted"]),
                "handles": {k: v["handle"] for k, v in here.items()}})
        finally:
            u = subprocess.run(["umount", mp], capture_output=True, text=True)
            cycles[-1]["umount"] = "ok" if u.returncode == 0 else u.stderr[-200:]
    if len(cycles) == 2 and all(c["mount"] == "ok" for c in cycles):
        cycles.append({"handles_equal_between_cycles": cycles[0]["handles"] == cycles[1]["handles"]})
    return {"cycles": cycles}


def test(run: str, out: str) -> int:
    if os.geteuid() != 0:
        raise SystemExit("refused: needs root (run with sudo after reading this script)")
    if not os.path.isfile(os.path.join(fixture(run), "handles.json")):
        raise SystemExit("refused: run prepare first")
    if not production_mount_ok():
        raise SystemExit("refused: the production NFS mount is not as expected")
    mp = mountpoint(run)
    if os.path.lexists(mp):
        raise SystemExit(f"refused: {mp} exists (run cleanup)")
    out = os.path.realpath(out)
    if not out.startswith(os.path.realpath(os.path.expanduser(f"~{os.environ.get('SUDO_USER', 'root')}"))):
        raise SystemExit("refused: --out must be under the invoking user's home")
    before = mountinfo()
    os.mkdir(mp, 0o700)
    started = time.time()
    try:
        r = subprocess.run(["unshare", "--mount", "--propagation", "private", "--", sys.executable, "-I",
                            os.path.abspath(__file__), "inner", "--run", run], capture_output=True, text=True,
                           timeout=600)
        try:
            result = json.loads(r.stdout)
        except json.JSONDecodeError:
            result = {"error": (r.stderr or r.stdout)[-1000:]}
    finally:
        after = mountinfo()
        try:
            os.rmdir(mp)
        except OSError as exc:
            print(f"warning: could not remove {mp}: {exc}", file=sys.stderr)
    cycles = result.get("cycles", [])
    good = [c for c in cycles if c.get("mount") == "ok"]
    result.update({
        "run": run, "source": source(run), "options": OPTIONS, "seconds": round(time.time() - started, 2),
        "kernel": os.uname().release, "host_mountinfo_unchanged": before == after,
        "host_mountinfo_lines": len(before), "mountpoint_removed": not os.path.lexists(mp),
        "verdict": {
            "two_cycles": len(good) == 2,
            "handles_stable_across_independent_mount": bool(good) and all(
                all(c["handles_equal_production"].values()) for c in good),
            "handles_stable_across_remount": bool(cycles) and cycles[-1].get("handles_equal_between_cycles", False),
            "rename_preserves_handle": bool(good) and all(c["renamed_equal_pre_rename_handle"] for c in good),
            "object_keys_stable_across_mounts_and_moves": bool(good) and all(
                all(c["object_keys_equal_production"].values()) for c in good),
            "cross_directory_move_changes_raw_handle": bool(good) and all(
                not c["moved_raw_handle_equal_pre_move"] for c in good),
            "production_handles_open_on_new_mount": bool(good) and all(
                v["result"] == "opened" for c in good for v in c["open_production_handles"].values()),
            "deleted_handle_stale": bool(good) and all(c["open_deleted_handle"]["result"] == "ESTALE" for c in good),
            "st_dev_not_stable": bool(good) and all(c["dev_differs_from_production"] for c in good)}})
    text = json.dumps(result, indent=2, sort_keys=True)
    with open(out, "w") as f:
        f.write(text + "\n")
    uid, gid = int(os.environ.get("SUDO_UID", "0")), int(os.environ.get("SUDO_GID", "0"))
    os.chown(out, uid, gid)
    print(json.dumps(result["verdict"], indent=2), "\nhost mountinfo unchanged:", result["host_mountinfo_unchanged"])
    v = result["verdict"]
    return 0 if result["host_mountinfo_unchanged"] and all(
        v[k] for k in v if k not in ("st_dev_not_stable", "cross_directory_move_changes_raw_handle")) else 1


def cleanup(run: str) -> dict:
    """Unprivileged: remove the NAS fixture (synthetic) and report a leftover mountpoint."""
    base = fixture(run)
    removed = False
    if os.path.isdir(base) and os.path.isfile(os.path.join(base, "handles.json")):
        shutil.rmtree(base)
        removed = True
    return {"fixture_removed": removed, "mountpoint_left": os.path.lexists(mountpoint(run)),
            "hint": "if mountpoint_left: sudo rmdir " + mountpoint(run) + " (it is never a mount on the host)"}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("action", choices=["prepare", "plan", "test", "inner", "cleanup"])
    ap.add_argument("--run", required=True)
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    if a.action == "inner":
        print(json.dumps(inner(a.run)))
        return 0
    if a.action == "test":
        if not a.out:
            raise SystemExit("--out required")
        return test(a.run, a.out)
    result = {"prepare": prepare, "plan": plan, "cleanup": cleanup}[a.action](a.run)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
