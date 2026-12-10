#!/usr/bin/env python3
"""Debug self-test of mountlib.py in an EMULATED topology (not host evidence).

Runs inside a disposable container with CAP_SYS_ADMIN and its own mount namespace
(see README.md). "Host" = this container's namespace; "research container" = a
child process in a new mount namespace with the view bound rslave. It checks the
library's mechanics before the operator runs the real host test. Its results are
never reported as host-level evidence.
"""
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mountlib as m  # noqa: E402

B = "/emu"
results = []


def rec(tid, ok, data=None):
    results.append({"id": tid, "status": "PASS" if ok else "FAIL", "data": data})
    print(f"[{'PASS' if ok else 'FAIL'}] {tid} {json.dumps(data, default=str)[:300]}", flush=True)


def child_ns(view, cmd_r, res_w):
    """Emulated research container: own mount ns, view bound rslave at /research, uid 61990."""
    os.unshare(os.CLONE_NEWNS)
    m.mount(None, "/", None, m.MS_REC | m.MS_SLAVE)
    os.makedirs("/research", exist_ok=True)
    m.mount(view, "/research", None, m.MS_BIND | m.MS_REC)
    m.mount(None, "/research", None, m.MS_REC | m.MS_SLAVE)
    os.setgroups([])
    os.setgid(61990)
    os.setuid(61990)
    r = os.fdopen(cmd_r)
    w = os.fdopen(res_w, "w")
    for line in r:
        op = json.loads(line)
        out = {}
        try:
            if op["op"] == "ls":
                out = {"ls": sorted(os.listdir(op["p"]))}
            elif op["op"] == "write":
                with open(op["p"], "w") as f:
                    f.write("x")
                out = {"write": "ok"}
            elif op["op"] == "flags":
                out = {"flags": {e["mountpoint"]: m.flags_of(e) for e in m.below(m.mountinfo(), "/research")},
                       "prop": {e["mountpoint"]: m.propagation_of(e) for e in m.below(m.mountinfo(), "/research")}}
            elif op["op"] == "read":
                out = {"read": open(op["p"]).read()}
            elif op["op"] == "exit":
                w.write("{}\n")
                w.flush()
                os._exit(0)
        except OSError as e:
            out = {"errno": e.errno, "err": os.strerror(e.errno)}
        w.write(json.dumps(out) + "\n")
        w.flush()


def main():
    os.makedirs(B, exist_ok=True)
    m.mount("emu", B, "tmpfs", 0, "mode=0755")
    m.make_propagation(B, m.MS_PRIVATE)
    root = f"{B}/root"
    for d in ("users/A/personal/share", "users/B/personal", "nested/src/inner", "outside"):
        os.makedirs(f"{root}/{d}", exist_ok=True)
    open(f"{root}/users/A/personal/share/a.txt", "w").write("A")
    open(f"{root}/users/B/personal/secret.txt", "w").write("B-SECRET")
    with open(f"{root}/{m.MARKER}", "w") as f:
        json.dump({"storage_id": "11111111-1111-4111-8111-111111111111"}, f)
    os.chown(f"{root}/users/A/personal/share", 61990, 61990)
    os.symlink("../../B/personal", f"{root}/users/A/personal/link-rel")
    os.symlink(f"{root}/users/B/personal", f"{root}/users/A/personal/link-abs")
    m.mount("inner", f"{root}/nested/src/inner", "tmpfs", 0, "mode=0777")
    open(f"{root}/nested/src/inner/i.txt", "w").write("i")
    view = f"{B}/view"
    os.makedirs(view)
    m.tmpfs_at(view, propagation=m.MS_SHARED)
    rec("E0 view tmpfs created shared", "shared:" in m.propagation_of(m.below(m.mountinfo(), view)[0]),
        m.propagation_of(m.below(m.mountinfo(), view)[0]))

    cr, cw = os.pipe()
    rr, rw = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(cw)
        os.close(rr)
        child_ns(view, cr, rw)
    os.close(cr)
    os.close(rw)
    cmd = os.fdopen(cw, "w")
    res = os.fdopen(rr)

    def ask(**op):
        cmd.write(json.dumps(op) + "\n")
        cmd.flush()
        return json.loads(res.readline())

    time.sleep(0.2)
    rootfd = m.validate_root(root, "11111111-1111-4111-8111-111111111111", "local")
    vfd = os.open(view, os.O_PATH | os.O_DIRECTORY)
    g = m.grant(rootfd, "users/A/personal/share", vfd, "Shared/A/share", m.CLASS_FLAGS["share"])
    rec("E1 grant attached with flags on detached tree", g["detached_flags"] == ["nodev", "nosuid", "nosymfollow", "ro"], g)
    fl = ask(op="flags")
    rec("E2 propagated into emulated container with flags",
        fl["flags"].get("/research/Shared/A/share") == ["nodev", "nosuid", "nosymfollow", "ro"], fl)
    w = ask(op="write", p="/research/Shared/A/share/new.txt")
    rec("E3 write refused EROFS", w.get("errno") == 30, w)
    host_e = [e for e in m.mountinfo() if e["mountpoint"] == f"{view}/Shared/A/share"][0]
    src_e = [e for e in m.mountinfo() if e["mnt_id"] == m.fd_mnt_id(rootfd)][0]
    rec("E4 granted mount is not a peer of the source mount", m.propagation_of(host_e) != m.propagation_of(src_e)
        or m.propagation_of(src_e) == "private", {"grant": m.propagation_of(host_e), "source": m.propagation_of(src_e)})
    for rel, code in (("users/A/personal/link-rel", "symlink_in_path"), ("users/A/personal/link-abs", "symlink_in_path"),
                      ("users/../users/B/personal", "bad_relpath"), ("users/A/personal/nope", "missing_source")):
        try:
            m.grant(rootfd, rel, vfd, "Shared/x", m.CLASS_FLAGS["share"])
            rec(f"E5 refuse {rel}", False, "granted")
        except m.Refused as e:
            rec(f"E5 refuse {rel}", e.code == code, e.code)
    exp = m.identity(m.resolve_beneath(rootfd, "users/B/personal"))
    try:
        m.grant(rootfd, "users/A/personal/share", vfd, "Shared/y", m.CLASS_FLAGS["share"], expected_identity=exp)
        rec("E6 identity mismatch refused", False, "granted")
    except m.Refused as e:
        rec("E6 identity mismatch refused", e.code == "identity_mismatch", e.code)
    # nested
    m.grant(rootfd, "nested/src", vfd, "N/nonrec", m.CLASS_FLAGS["share"])
    m.grant(rootfd, "nested/src", vfd, "N/rec", m.CLASS_FLAGS["share"], recursive=True)
    m.grant(rootfd, "nested/src", vfd, "N/unsafe", m.CLASS_FLAGS["share"], recursive=True, recursive_attrs=False)
    r1 = ask(op="ls", p="/research/N/nonrec/inner")
    r2 = ask(op="write", p="/research/N/rec/inner/w.txt")
    r3 = ask(op="write", p="/research/N/unsafe/inner/w.txt")
    rec("E7 nested: non-recursive hides inner, recursive+recursive attrs ro, recursive w/o attrs WRITABLE",
        r1.get("ls") == [] and r2.get("errno") == 30 and r3.get("write") == "ok", {"nonrec": r1, "rec": r2, "unsafe": r3})
    # legacy P3
    os.makedirs(f"{view}/L", exist_ok=True)
    m.legacy_bind_then_remount_UNSAFE(f"{root}/users/A/personal/share", f"{view}/L", ["ro", "nosuid", "nodev"])
    fl = ask(op="flags")
    lw = ask(op="write", p="/research/L/legacy.txt")
    rec("E8 legacy bind+remount leaves container copy rw (P3 reproduced)",
        "rw" in fl["flags"].get("/research/L", []) and lw.get("write") == "ok", {"flags": fl["flags"].get("/research/L"), "w": lw})
    # revoke
    m.umount2(f"{view}/Shared/A/share")
    ls = ask(op="ls", p="/research/Shared/A/share")
    rec("E9 revoke propagates", ls.get("ls") == [], ls)
    ask(op="exit")
    os.waitpid(pid, 0)
    # validate_root refusals
    for args, code in ((("11111111-1111-4111-8111-999999999999", "local"), "storage_id_mismatch"),
                       (("11111111-1111-4111-8111-111111111111", "external", root, "tmpfs"), "required_mount_missing")):
        try:
            m.validate_root(root, *args)
            rec(f"E10 validate_root {code}", False, "accepted")
        except m.Refused as e:
            rec(f"E10 validate_root {code}", e.code == code, e.code)
    print(json.dumps({"emulation": True, "pass": sum(r["status"] == "PASS" for r in results), "total": len(results)}))


if __name__ == "__main__":
    main()
