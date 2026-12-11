#!/usr/bin/env python3
"""RI-3c kernel handle probe: stability of name_to_handle_at handles and the privilege
open_by_handle_at needs, on local and NAS fixtures (synthetic data only).

Standalone (standard library only) so the same file runs on the host and inside disposable
containers. Never touches anything but the fixture directories it is given; refuses any
fixture outside /var/tmp/ri-acc-ri3c-* or <--nas-mount>/ri-acc-ri3c/* (the NAS mount comes from
the acceptance configuration, RI3A_NAS_MOUNT; nothing site-specific is built in).

  handle_probe.py host  --fixture DIR --label local|nas --out JSON
      Unprivileged, on the host: handle stability under rename, move, in-place write,
      truncate, append, editor save (write + rename over), delete + recreate, hard-link
      count change, chmod, utime, a second process; d_ino == st_ino; open_by_handle_at
      unprivileged (expected EPERM).

  handle_probe.py containers --fixture DIR --label local|nas --out JSON
      Disposable containers (ri-acc-ri3c-*, label org.research-infra.env=acceptance,
      --network none, image python:3.12-slim) with ONLY DIR/inside bind-mounted:
        A  --user 1000 --cap-add DAC_READ_SEARCH     (non-root: capability not effective)
        B  root, --cap-drop ALL + DAC_READ_SEARCH,SETUID,SETGID, no-new-privileges, then
           setpriv to uid 1000 keeping only dac_read_search (inheritable + ambient): the
           minimal configuration under which a non-root process can open_by_handle_at
        C  --user 1000 --cap-drop ALL                (a research container: EPERM)
        D  B again after `docker restart` of the same container (handle stability across a
           container restart; this says nothing about a NAS remount)
      In B the probe also opens a handle of DIR/outside/secret.txt, a synthetic file that
      is NOT mounted into the container: success demonstrates that the capability reaches
      any inode on the same filesystem (the "shocker" exposure), which is why the service
      does not use open_by_handle_at (D-72).

  handle_probe.py inner ...  (runs inside a container)
"""
from __future__ import annotations

import argparse
import ctypes
import errno
import json
import os
import subprocess
import sys
import time

AT_EMPTY_PATH = 0x1000
MAX_HANDLE = 128
IMAGE = "python:3.12-slim"
LABEL = "org.research-infra.env=acceptance"
LOCAL_AREA = "/var/tmp/ri-acc-ri3c-"
NAS_AREA = "ri-acc-ri3c"

libc = ctypes.CDLL(None, use_errno=True)
libc.name_to_handle_at.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int),
                                   ctypes.c_int]
libc.open_by_handle_at.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_int]


def handle(path: str) -> dict:
    buf = ctypes.create_string_buffer(8 + MAX_HANDLE)
    ctypes.c_uint.from_buffer(buf, 0).value = MAX_HANDLE
    mount_id = ctypes.c_int()
    fd = os.open(path, os.O_PATH | os.O_NOFOLLOW)
    try:
        if libc.name_to_handle_at(fd, b"", buf, ctypes.byref(mount_id), AT_EMPTY_PATH) != 0:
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
            data = os.read(fd, 64)
            return {"result": "opened", "bytes": len(data), "synthetic_marker": data.startswith(b"SYNTHETIC")}
        finally:
            os.close(fd)
    finally:
        os.close(mfd)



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


def same(a: dict, b: dict) -> bool:
    """Same object: equal object keys (what the service compares, D-73)."""
    return "error" not in a and "error" not in b and object_key(a) == object_key(b)


def raw_same(a: dict, b: dict) -> bool:
    return (a.get("type"), a.get("handle")) == (b.get("type"), b.get("handle"))


def caps() -> dict:
    out = {}
    with open("/proc/self/status") as f:
        for line in f:
            key = line.split(":")[0]
            if key in ("Uid", "CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb", "NoNewPrivs", "Seccomp"):
                out[key] = line.split(":", 1)[1].strip()
    return out


NAS_MOUNT = None


def check_fixture(path: str) -> str:
    real = os.path.realpath(path)
    allowed = [LOCAL_AREA]
    if NAS_MOUNT:
        allowed.append(os.path.join(os.path.realpath(NAS_MOUNT), NAS_AREA) + "/")
    if not any(real.startswith(a) and len(real) > len(a) for a in allowed):
        raise SystemExit(f"refused: fixture {real} is outside the disposable RI-3c areas")
    return real


# -------------------------------------------------------------------------- host ---
def host(args) -> dict:
    root = check_fixture(args.fixture)
    d = os.path.join(root, "host")
    os.makedirs(os.path.join(d, "sub"), exist_ok=True)
    p = lambda *x: os.path.join(d, *x)  # noqa: E731
    results = {}

    def case(name, before, after, expect_same):
        results[name] = {"same_object_key": same(before, after), "same_raw_handle": raw_same(before, after),
                         "same_inode": before.get("inode") == after.get("inode"),
                         "expected_same": expect_same, "ok": same(before, after) == expect_same}

    with open(p("f.txt"), "wb") as f:
        f.write(b"SYNTHETIC v1\n")
    h0 = handle(p("f.txt"))
    results["handle_type"], results["handle_bytes"] = h0.get("type"), len(h0.get("handle", "")) // 2
    os.rename(p("f.txt"), p("g.txt"))
    case("rename", h0, handle(p("g.txt")), True)
    os.rename(p("g.txt"), p("sub", "g.txt"))
    case("move_to_subdirectory", h0, handle(p("sub", "g.txt")), True)
    list(os.scandir(p("sub")))       # NFS: READDIRPLUS hands the client the server's current handle
    case("move_to_subdirectory_after_server_lookup", h0, handle(p("sub", "g.txt")), True)
    sub2 = subprocess.run([sys.executable, __file__, "handle", p("sub", "g.txt")], capture_output=True, text=True)
    case("move_to_subdirectory_other_process", h0, json.loads(sub2.stdout), True)
    with open(p("sub", "g.txt"), "r+b") as f:
        f.write(b"SYNTHETIC v2 in place\n")
    case("in_place_write", h0, handle(p("sub", "g.txt")), True)
    os.truncate(p("sub", "g.txt"), 0)
    case("truncate", h0, handle(p("sub", "g.txt")), True)
    with open(p("sub", "g.txt"), "ab") as f:
        f.write(b"SYNTHETIC appended\n")
    case("append", h0, handle(p("sub", "g.txt")), True)
    os.chmod(p("sub", "g.txt"), 0o600)
    os.utime(p("sub", "g.txt"), (1, 1))
    case("chmod_utime", h0, handle(p("sub", "g.txt")), True)
    os.link(p("sub", "g.txt"), p("hard.txt"))
    case("hard_link_added", h0, handle(p("sub", "g.txt")), True)
    os.unlink(p("hard.txt"))
    sub = subprocess.run([sys.executable, __file__, "handle", p("sub", "g.txt")], capture_output=True, text=True)
    case("second_process", h0, json.loads(sub.stdout), True)
    with open(p("sub", "g.txt.tmp"), "wb") as f:
        f.write(b"SYNTHETIC editor save\n")
    os.replace(p("sub", "g.txt.tmp"), p("sub", "g.txt"))
    case("editor_save_rename_over", h0, handle(p("sub", "g.txt")), False)
    h1 = handle(p("sub", "g.txt"))
    os.unlink(p("sub", "g.txt"))
    with open(p("sub", "g.txt"), "wb") as f:
        f.write(b"SYNTHETIC recreated\n")
    h2 = handle(p("sub", "g.txt"))
    case("delete_recreate_same_name", h1, h2, False)
    results["delete_recreate_inode_reused"] = h1.get("inode") == h2.get("inode")
    # directory
    os.makedirs(p("dir1", "x"), exist_ok=True)
    hd = handle(p("dir1"))
    os.rename(p("dir1"), p("sub", "dir2"))
    case("directory_move", hd, handle(p("sub", "dir2")), True)
    # d_ino == st_ino, d_type available
    with os.scandir(p("sub")) as it:
        entries = [(e.name, e.inode(), e.is_dir(follow_symlinks=False)) for e in it]
    results["d_ino_matches_st_ino"] = all(ino == os.lstat(p("sub", n)).st_ino for n, ino, _ in entries)
    results["unprivileged_open_by_handle_at"] = open_by_handle(d, h2)
    results["caps"] = caps()
    results["ok"] = all(v["ok"] for v in results.values() if isinstance(v, dict) and "ok" in v)
    return results


# -------------------------------------------------------------------- containers ---
def docker(*args, check=True) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], capture_output=True, text=True, check=check)


def containers(args) -> dict:
    root = check_fixture(args.fixture)
    inside, outside = os.path.join(root, "inside"), os.path.join(root, "outside")
    os.makedirs(inside, exist_ok=True)
    os.makedirs(outside, exist_ok=True)
    with open(os.path.join(inside, "visible.txt"), "wb") as f:
        f.write(b"SYNTHETIC inside\n")
    with open(os.path.join(outside, "secret.txt"), "wb") as f:
        f.write(b"SYNTHETIC outside, never mounted into the container\n")
    os.chmod(outside, 0o700)
    target = {"inside": handle(os.path.join(inside, "visible.txt")),
              "outside": handle(os.path.join(outside, "secret.txt"))}
    with open(os.path.join(inside, "handles.json"), "w") as f:
        json.dump(target, f)
    script = os.path.abspath(__file__)
    common = ["--network", "none", "--label", LABEL, "--security-opt", "no-new-privileges:true",
              "-v", f"{inside}:/data:ro", "-v", f"{script}:/probe.py:ro", "--read-only", "--tmpfs", "/tmp"]
    out = {"image": IMAGE, "fixture_label": args.label, "inside_handle_type": target["inside"].get("type")}
    run = f"ri-acc-ri3c-{args.label}-{os.getpid()}"

    def inner(name, extra, wrapper=()):
        r = docker("run", "--rm", "--name", f"{run}-{name}", *common, *extra, IMAGE, *wrapper,
                   "python", "/probe.py", "inner", check=False)
        try:
            return json.loads(r.stdout)
        except json.JSONDecodeError:
            return {"error": (r.stderr or r.stdout)[-400:]}

    setpriv = ("setpriv", "--reuid=1000", "--regid=1000", "--clear-groups",
               "--inh-caps=-all,+dac_read_search", "--ambient-caps=-all,+dac_read_search")
    minimal = ["--user", "0", "--cap-drop", "ALL", "--cap-add", "DAC_READ_SEARCH", "--cap-add", "SETUID",
               "--cap-add", "SETGID"]
    out["A_nonroot_cap_add"] = inner("a", ["--user", "1000", "--cap-add", "DAC_READ_SEARCH"])
    out["B_minimal_setpriv"] = inner("b", minimal, setpriv)
    out["C_research_container"] = inner("c", ["--user", "1000", "--cap-drop", "ALL"])
    # D: the same container restarted
    name = f"{run}-d"
    docker("create", "--name", name, *common, *minimal, IMAGE, *setpriv, "python", "/probe.py", "inner")
    try:
        docker("start", "-a", name)
        first = json.loads(docker("logs", name).stdout.strip().splitlines()[-1])
        docker("restart", name)
        docker("wait", name)
        second = json.loads(docker("logs", name).stdout.strip().splitlines()[-1])
        out["D_container_restart"] = {
            "same_handle_after_restart": first["handle_in_container"] == second["handle_in_container"],
            "opened_after_restart": second["open_inside"].get("result"),
            "note": "container restart only; NAS remount stability is the operator remount test"}
    finally:
        docker("rm", "-f", name, check=False)
    a, b_, c = out["A_nonroot_cap_add"], out["B_minimal_setpriv"], out["C_research_container"]
    out["summary"] = {
        "nonroot_cap_add_effective": a.get("caps", {}).get("CapEff"),
        "nonroot_cap_add_open": a.get("open_inside", {}).get("result"),
        "minimal_uid": b_.get("caps", {}).get("Uid"), "minimal_capeff": b_.get("caps", {}).get("CapEff"),
        "minimal_open_inside": b_.get("open_inside", {}).get("result"),
        "minimal_open_outside_unmounted": b_.get("open_outside", {}).get("result"),
        "escape_demonstrated": b_.get("open_outside", {}).get("result") == "opened",
        "research_container_open": c.get("open_inside", {}).get("result"),
        "handle_equal_host_vs_container": b_.get("handle_in_container") == target["inside"].get("handle")}
    return out


def inner_main() -> None:
    with open("/data/handles.json") as f:
        target = json.load(f)
    here = handle("/data/visible.txt")
    print(json.dumps({"caps": caps(), "handle_in_container": here.get("handle"),
                      "open_inside": open_by_handle("/data", target["inside"]),
                      "open_outside": open_by_handle("/data", target["outside"])}))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["host", "containers", "inner", "handle"])
    ap.add_argument("path", nargs="?")
    ap.add_argument("--fixture")
    ap.add_argument("--label", choices=["local", "nas"])
    ap.add_argument("--out")
    ap.add_argument("--nas-mount", help="the NAS mount (RI3A_NAS_MOUNT) for --label nas")
    args = ap.parse_args(argv)
    global NAS_MOUNT
    NAS_MOUNT = args.nas_mount
    if args.mode == "inner":
        inner_main()
        return 0
    if args.mode == "handle":
        print(json.dumps(handle(args.path)))
        return 0
    started = time.time()
    result = host(args) if args.mode == "host" else containers(args)
    result.update({"mode": args.mode, "label": args.label, "seconds": round(time.time() - started, 2),
                   "kernel": os.uname().release})
    text = json.dumps(result, indent=2, sort_keys=True)
    if args.out:
        with open(args.out, "w") as f:
            f.write(text + "\n")
    print(text)
    return 0 if result.get("ok", True) else 1


if __name__ == "__main__":
    sys.exit(main())
