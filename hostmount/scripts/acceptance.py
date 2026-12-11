#!/usr/bin/env python3
"""RI-4/5 disposable acceptance: the virtualized filesystem end to end, without host privileges.

    python3 -I hostmount/scripts/acceptance.py --out ~/code/agent-reports/research-infra/RI-5-evidence/acceptance

What runs where (everything disposable, labelled org.research-infra.env=acceptance):
* a storage deployment (MongoDB + the real storage API image, synthetic principals) on a
  disposable LOCAL root under /var/tmp/ri-acc-ri5/<run>/ (the RI-3 acceptance fixture);
* the REAL host mount service (hostmount/bin/ri-hostmount serve, as root) inside one disposable
  privileged container ``ri-acc-ri5-<run>-host`` (network none) whose mount namespace stands in
  for the host's: the views root is the default /run/research-infra/views;
* emulated research containers inside it (hostmount/scripts/emu_container.py): own mount
  namespace and cgroup, view bound rslave at /research, home and scratch bound, fixture paths
  detached, data uid, no capabilities, no_new_privs; Python and R from the unmodified local
  image ``jupyterhub-student:dev``.

The kernel mechanism is the one RI-2 validated on the real host; this run validates the SERVICE
(planning, authorization source, reconciliation, recovery, failure handling) and is emulation,
not host evidence. The harness talks to the host mount service over its Unix socket as the
spawner would (peer uid + token). It never touches the host mount table.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
import uuid
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "storage" / "scripts"))
sys.path.insert(0, str(REPO / "clients"))
sys.dont_write_bytecode = True

import api_acceptance as base  # noqa: E402
from api_acceptance import ALICE, BOB, CAROL, DAVE, Results, code_of  # noqa: E402
from storage_client import StorageClient, fs_path, read_token_file  # noqa: E402

IMAGE = "jupyterhub-student:dev"
APP = base.APP
UID = os.geteuid()
GID = os.getegid()
EMU = str(REPO / "hostmount/scripts/emu_container.py")
HM = str(REPO / "hostmount/bin/ri-hostmount")


class Fixture(base.Fixture):
    def __init__(self, run, results):
        self.rundir = Path(f"/var/tmp/ri-acc-ri5/{run}")
        super().__init__("local", run, self.rundir / "local", results)
        self.project = f"ri-acc-ri5-{run}-st"
        self.state = self.rundir / "local-state"
        self.env_file = self.rundir / "local.env"


class Env:
    def __init__(self, run, out: Path):
        self.run, self.out = run, out
        self.r = Results()
        self.f = Fixture(run, self.r)
        self.host = f"ri-acc-ri5-{run}-host"
        self.containers = {}
        self.metrics = {}

    # ---------------------------------------------------------------- plumbing ---
    def sh(self, *cmd, check=True, timeout=120, inp=None):
        r = subprocess.run(list(cmd), text=True, capture_output=True, timeout=timeout, input=inp)
        if check and r.returncode:
            raise RuntimeError(f"{cmd[:4]} failed: {r.returncode} {r.stderr[-600:]} {r.stdout[-300:]}")
        return r

    def dx(self, *cmd, check=True, timeout=120):
        return self.sh("docker", "exec", self.host, *cmd, check=check, timeout=timeout)

    def check(self, name, ok, **detail):
        return self.r.check("ri5", name, ok, **detail)

    def wait(self, cond, timeout=20.0, step=0.2):
        t0 = time.monotonic()
        while time.monotonic() - t0 < timeout:
            try:
                if cond():
                    return round(time.monotonic() - t0, 2)
            except Exception:  # noqa: BLE001
                pass
            time.sleep(step)
        return None

    def hm(self, method, path, body=None):
        return self.spawner.call(method, path, json_body=body)

    # ------------------------------------------------------------------- setup ---
    def setup(self):
        self.rundir = self.f.rundir
        self.rundir.mkdir(mode=0o700, parents=True)
        self.f.setup()
        self.f.cli("api", "client", "add", "ri-acc-hostmount", "--capability", "read_mount_plans",
                   "--capability", "read_events", "--peer-uid", "0")
        ok, wall, out = self.f.up(RI_STORAGE_API_MOUNT_PLAN_TTL=10)
        if not ok:
            raise RuntimeError(f"storage API not healthy: {out}")
        for d in ("hm-scratch", "hm-run"):
            (self.rundir / d).mkdir(mode=0o700)
        os.chmod(self.rundir / "hm-run", 0o750)
        env = self.f.env_text().replace(f"RI_VIEWS_ROOT=/run/user/{UID}/{self.f.project}/views", "RI_VIEWS_ROOT=/run/research-infra/views")
        env = "\n".join(l for l in env.splitlines() if not l.startswith(("RI_SCRATCH_ROOT", "RI_MONGODB_", "RI_STORAGE_API_")))
        env += (f"\nRI_SCRATCH_ROOT={self.rundir}/hm-scratch\nRI_SCRATCH_CLEANUP_AFTER_STOP_SECONDS=0\n"
                f"RI_HOSTMOUNT_STORAGE_SOCKET={self.f.socket}\n"
                f"RI_HOSTMOUNT_STORAGE_TOKEN_FILE={self.f.state}/storage/secrets/api-clients/ri-acc-hostmount.token\n"
                f"RI_HOSTMOUNT_SOCKET_GID={GID}\nRI_HOSTMOUNT_EVENT_POLL_SECONDS=1\nRI_HOSTMOUNT_RECONCILE_SECONDS=4\n"
                f"RI_HOSTMOUNT_IDLE_SECONDS=12\nRI_HOSTMOUNT_BUSY_RETRY_SECONDS=2\n")
        self.hm_env = self.rundir / "hostmount.env"
        self.hm_env.write_text(env)
        os.chmod(self.hm_env, 0o600)
        self.sh("docker", "run", "-d", "--name", self.host, "--label", "org.research-infra.env=acceptance",
                "--privileged", "--cgroupns", "private", "--network", "none", "--init", "--user", "0:0",
                "-v", f"{REPO}:{REPO}:ro", "-v", f"{self.rundir}:{self.rundir}",
                "-v", f"{self.rundir}/hm-run:/run/research-infra/hostmount",
                "--entrypoint", "/bin/sleep", IMAGE, "infinity")
        self.dx("python3", "-I", HM, "client-add", "--env", str(self.hm_env), "ri-acc-spawner", "--peer-uid", str(UID),
                "--capability", "views", "--token-file", f"{self.rundir}/spawner.token", "--owner-uid", str(UID))
        self.start_hostmount()
        self.spawner = StorageClient(f"{self.rundir}/hm-run/api.sock", read_token_file(f"{self.rundir}/spawner.token"))

    def start_hostmount(self):
        self.sh("docker", "exec", "-d", self.host, "sh", "-c",
                f"exec python3 -I {HM} serve --env {self.hm_env} >>{self.rundir}/hostmount.log 2>&1")
        sock = Path(f"{self.rundir}/hm-run/api.sock")
        if self.wait(lambda: sock.exists() and self.spawner_health(), 20) is None:
            raise RuntimeError("host mount service did not start: " + self.hm_log()[-1500:])

    def spawner_health(self):
        c = StorageClient(f"{self.rundir}/hm-run/api.sock", None, timeout=3)
        return c.call("GET", "/v1/health").status == 200

    def stop_hostmount(self, sig="TERM"):
        self.dx("pkill", f"-{sig}", "-f", "ri-hostmount serve", check=False)
        self.wait(lambda: self.dx("pgrep", "-f", "ri-hostmount serve", check=False).returncode != 0, 10)

    def hm_log(self):
        try:
            return (self.rundir / "hostmount.log").read_text()
        except OSError:
            return ""

    # ------------------------------------------------------- emulated containers ---
    def start_container(self, name, view):
        binds = {b["role"]: b["host_path"] for b in view["binds"]}
        hide = [str(self.rundir), str(REPO), "/run/research-infra/views", "/run/research-infra/hostmount"]
        out = self.dx("python3", "-I", EMU, "start", binds["research_view"], binds.get("home", "-"), binds["scratch"],
                      str(UID), str(GID), *hide).stdout
        c = json.loads(out)
        self.containers[name] = c
        r = self.hm("PUT", f"/v1/views/{view['view_id']}/container",
                    {"runtime": "docker", "id": c["id"], "cgroup_id": c["cgroup_id"], "application": APP})
        assert r.status == 200, r.body
        return c

    def stop_container(self, name):
        c = self.containers.pop(name)
        self.dx("python3", "-I", EMU, "stop", str(c["pid"]), c["id"], check=False)

    def inside(self, name, code, lang="py", timeout=60):
        c = self.containers[name]
        cmd = ["python3", "-I", "-c", code] if lang == "py" else ["Rscript", "--vanilla", "-e", code]
        r = self.dx("python3", "-I", EMU, "exec", str(c["pid"]), str(UID), str(GID), "--", *cmd, check=False,
                    timeout=timeout)
        return r.returncode, (r.stdout + r.stderr).strip()

    def background(self, name, code):
        c = self.containers[name]
        self.sh("docker", "exec", "-d", self.host, "python3", "-I", EMU, "exec", str(c["pid"]), str(UID), str(GID),
                "--", "python3", "-I", "-c", code)

    def ls(self, name, path):
        rc, out = self.inside(name, "import os,json\ntry:\n    print(json.dumps(sorted(os.listdir(%r))))\n"
                                    "except FileNotFoundError:\n    print('[]')" % path)
        return json.loads(out) if rc == 0 else out

    def errno_of(self, name, code):
        rc, out = self.inside(name, "import errno\ntry:\n" + "\n".join("    " + l for l in code.splitlines())
                              + "\n    print('OK')\nexcept OSError as e:\n    print(errno.errorcode[e.errno])")
        return out.splitlines()[-1] if out else out

    # ---------------------------------------------------------------- storage ---
    def counter(self, name):
        rc, out = self.inside(name, "print(open('/srv/scratch/counter').read())")
        return int(out) if rc == 0 and out.isdigit() else -1

    def invalidate(self, pid):
        return self.f.ops.call("POST", f"/v1/principals/{pid}/status/invalidate")

    # ------------------------------------------------------------------ scenario ---
    def scenario(self):
        f, root = self.f, Path(self.f.root)
        for pid in (ALICE, BOB, CAROL):
            assert f.call(pid, "POST", "/v1/spaces/provision").status == 200
        f.put(ALICE, f"personal:{ALICE}", "alice.txt", b"alice private")
        f.put(BOB, f"personal:{BOB}", "bob.txt", b"bob private")
        f.op(BOB, f"personal:{BOB}", {"op": "mkdir", "path": fs_path("shared-data"), "parents": True})
        f.put(BOB, f"personal:{BOB}", "shared-data/table.csv", b"x,y\n1,2\n3,4\n")
        os.symlink("/etc/hostname", root / "users" / BOB / "personal/shared-data/link")      # planted symlink
        share = f.share(BOB, "shared-data", ALICE).json()
        project = f.call(ALICE, "POST", "/v1/projects", json_body={"name": "Lab Study"}).json()
        pid_ = project["project_id"]
        f.members(ALICE, pid_, (CAROL, "member"))
        gen = root / "generated" / ALICE / "run1"
        gen.mkdir(mode=0o700)
        (gen / "result.csv").write_bytes(b"metric,value\nauc,0.91\n")
        os.chmod(gen / "result.csv", 0o444)

        # -- views for two principals; refusals --------------------------------------------------
        t0 = time.monotonic()
        r = self.hm("POST", "/v1/views", {"principal_id": ALICE, "application": APP})
        self.metrics["create_view_ms"] = round((time.monotonic() - t0) * 1000, 1)
        self.check("view_created", r.status == 201, status=r.status, body=r.body[:300].decode("utf-8", "replace"))
        va = r.json()
        vb = self.hm("POST", "/v1/views", {"principal_id": BOB, "application": APP}).json()
        self.check("view_refused_disabled_principal",
                   code_of(self.hm("POST", "/v1/views", {"principal_id": DAVE, "application": APP})) == "principal_not_permitted")
        self.check("view_refused_bad_request",
                   self.hm("POST", "/v1/views", {"principal_id": ALICE, "application": APP, "home_container_path": "/etc"}).status == 400)
        noauth = StorageClient(f"{self.rundir}/hm-run/api.sock", "rih_wrong").call("GET", "/v1/views")
        self.check("hostmount_refuses_unknown_token", noauth.status == 401)
        self.check("view_binds_contract", sorted(b["role"] for b in va["binds"]) == ["home", "research_view", "scratch"]
                   and all(b["host_path"].startswith(("/run/research-infra/views/", f"{self.rundir}/hm-scratch/"))
                           for b in va["binds"]), binds=va["binds"])
        self.start_container("A", va)
        self.start_container("B", vb)

        # -- isolation, raw storage and infrastructure -------------------------------------------
        top = self.ls("A", "/research")
        self.check("research_top_level", top == ["Generated", "Personal", "Projects", "Shared"], top=top)
        pa, pb = self.ls("A", "/research/Personal"), self.ls("B", "/research/Personal")
        self.check("own_personal_visible", pa == ["alice.txt"] and "bob.txt" in pb and "alice.txt" not in pb, a=pa, b=pb)
        rc, out = self.inside("A", "print(open('/research/Personal/alice.txt').read())")
        self.check("own_personal_read", out == "alice private")
        self.check("other_private_not_visible", "bob.txt" not in json.dumps(self.ls("A", "/research"))
                   and self.ls("B", "/research") == ["Generated", "Personal"])
        raw = (self.errno_of("A", f"import os\nos.listdir({str(root)!r})"),
               self.errno_of("A", f"open({str(root / 'users' / BOB / 'personal/bob.txt')!r})"),
               self.ls("A", "/run/research-infra/views"), self.ls("A", str(self.rundir)))
        self.check("raw_root_inaccessible", raw == ("ENOENT", "ENOENT", [], []), observed=raw)
        self.check("parent_of_mount_is_view", self.ls("A", "/research/Personal/..") == top)
        rc, mi = self.inside("A", "print(open('/proc/self/mountinfo').read())")
        self.check("no_trash_uploads_staging_mounted", not any(f"/{w}" in line for line in mi.splitlines()
                                                            for w in ("trash", "uploads", "staging")))
        self.check("view_tmpfs_not_writable", self.errno_of("A", "open('/research/x','w')") in ("EACCES", "EROFS"))

        # -- shares, projects, generated, Python and R ---------------------------------------------
        sh = f"/research/Shared/{BOB}/shared-data"
        self.check("shared_folder_visible", sorted(self.ls("A", sh)) == ["link", "table.csv"])
        self.check("shared_read_only", self.errno_of("A", f"open('{sh}/new.txt','w')") == "EROFS"
                   and self.errno_of("A", f"open('{sh}/table.csv','a')") == "EROFS")
        self.check("shared_nosymfollow", self.errno_of("A", f"open('{sh}/link').read()") == "ELOOP")
        pj = "/research/Projects/Lab Study"
        rc, _ = self.inside("A", f"open('{pj}/from-python.txt','w').write('py')")
        self.check("project_member_writable", rc == 0 and f.get(CAROL, f"project:{pid_}", "from-python.txt").body == b"py")
        rcode = ("d <- read.csv('" + sh + "/table.csv'); d$z <- d$x * d$y; "
                 "write.csv(d, '" + pj + "/from-r.csv', row.names=FALSE); cat(sum(d$z))")
        rc, out = self.inside("A", rcode, lang="r")
        self.check("r_reads_shared_writes_project", rc == 0 and out.endswith("14"), out=out[-300:])
        rc, out = self.inside("A", f"import csv;print(sum(int(r['z']) for r in csv.DictReader(open('{pj}/from-r.csv'))))")
        rc2, native = self.inside("A", f"import hashlib;print(hashlib.sha256(open('{pj}/from-r.csv','rb').read()).hexdigest())")
        api_bytes = f.get(CAROL, f"project:{pid_}", "from-r.csv").body
        self.check("python_reads_r_output_same_bytes_via_api", out == "14" and native == hashlib.sha256(api_bytes).hexdigest(),
                   out=out)
        rc, out = self.inside("A", "import os;s=os.stat('/research/Generated/run1/result.csv');print(s.st_ino, s.st_dev)")
        host = os.stat(gen / "result.csv")
        self.check("generated_visible_same_inode", rc == 0 and int(out.split()[0]) == host.st_ino, inside=out,
                   host_ino=host.st_ino)
        self.check("generated_read_only_noexec", self.errno_of("A", "open('/research/Generated/run1/x','w')") == "EROFS"
                   and self.errno_of("A", "import os\nos.execv('/research/Generated/run1/result.csv',['x'])") in ("EACCES", "EROFS"))
        rc, _ = self.inside("A", "open('/home/student/notebook.ipynb','w').write('{}')")
        self.check("home_persistent_and_separate", rc == 0 and (root / "users" / ALICE / "home/notebook.ipynb").exists()
                   and "notebook.ipynb" not in json.dumps(self.ls("A", "/research")))
        rc, _ = self.inside("A", "open('/srv/scratch/tmp.bin','wb').write(b'0'*1024)")
        self.check("scratch_private_local", rc == 0 and not list(root.rglob("tmp.bin")))
        reps = self.hm("GET", f"/v1/views/{va['view_id']}/reconciliations").json()["reports"]
        last = reps[-1]
        self.check("flags_verified_in_container", last["outcome"] == "converged"
                   and all(o["verified_in_container"] for o in last["observed"]) and len(last["observed"]) == 4,
                   outcome=last["outcome"])

        # -- unrelated computation keeps running through every change ------------------------------
        self.background("A", "import time\nn=0\nwhile True:\n    n+=1\n    open('/srv/scratch/counter','w').write(str(n))\n"
                             "    open('/research/Personal/alice.txt').read()\n    time.sleep(0.1)")
        time.sleep(1.5)
        c0 = self.counter("A")

        # -- dynamic grant without restart -----------------------------------------------------------
        f.op(BOB, f"personal:{BOB}", {"op": "mkdir", "path": fs_path("late"), "parents": True})
        f.put(BOB, f"personal:{BOB}", "late/new.txt", b"granted later")
        t0 = time.monotonic()
        late = f.share(BOB, "late", ALICE).json()
        lat = self.wait(lambda: "late" in self.ls("A", f"/research/Shared/{BOB}"), 20)
        self.metrics["grant_visible_s"] = lat
        self.check("new_share_appears_in_running_container", lat is not None, seconds=lat)

        # -- revocation with a busy holder (cwd inside the share) ------------------------------------
        self.background("A", f"import os,time\nos.chdir('/research/Shared/{BOB}/late')\n"
                             "open('/srv/scratch/holder.pid','w').write(str(os.getpid()))\ntime.sleep(3600)")
        time.sleep(1)
        f.call(BOB, "DELETE", f"/v1/shares/{late['share_id']}")
        lat = self.wait(lambda: "late" not in self.ls("A", f"/research/Shared/{BOB}"), 25)
        self.metrics["revoke_hidden_s"] = lat
        self.check("revoked_share_disappears", lat is not None, seconds=lat)
        self.check("revoked_path_access_denied",
                   self.errno_of("A", f"open('/research/Shared/{BOB}/late/new.txt').read()") == "ENOENT")
        rc, hpid = self.inside("A", "print(open('/srv/scratch/holder.pid').read())")
        alive = rc == 0 and hpid.isdigit() and self.dx("test", "-d", f"/proc/{hpid}", check=False).returncode == 0
        held = self.dx("ls", f"/proc/{hpid}/cwd/", check=False).stdout.split() if alive else []
        self.check("holder_not_terminated_open_handle_survives", alive and "new.txt" in held, held=held)
        self.check("lazy_detach_logged", "lazy_detach" in self.hm_log())
        # archive: rw -> ro is a replacement (D-50)
        f.call(ALICE, "POST", f"/v1/projects/{pid_}/archive")
        lat = self.wait(lambda: self.errno_of("A", f"open('{pj}/after-archive.txt','w')") == "EROFS", 20)
        self.check("archived_project_becomes_read_only", lat is not None, seconds=lat)
        f.call(ALICE, "POST", f"/v1/projects/{pid_}/unarchive")
        lat = self.wait(lambda: self.errno_of("A", f"open('{pj}/after-unarchive.txt','w')") == "OK", 20)
        self.check("unarchived_project_writable_again", lat is not None, seconds=lat)
        c1 = self.counter("A")
        self.check("unrelated_computation_continues", c1 > c0 > 0, before=c0, after=c1)

        # -- host mount service restart (clean and crash) ---------------------------------------------
        self.stop_hostmount("TERM")
        self.check("view_survives_service_stop", "alice.txt" in self.ls("A", "/research/Personal"))
        self.start_hostmount()
        r2 = f.share(BOB, "late", ALICE).json()
        lat = self.wait(lambda: "late" in self.ls("A", f"/research/Shared/{BOB}"), 20)
        self.check("grant_after_service_restart", lat is not None and self.hm("GET", f"/v1/views/{va['view_id']}").status == 200)
        self.stop_hostmount("KILL")
        f.call(BOB, "DELETE", f"/v1/shares/{r2['share_id']}")          # revoked while the service is down
        self.start_hostmount()
        lat = self.wait(lambda: "late" not in self.ls("A", f"/research/Shared/{BOB}"), 20)
        self.check("revocation_applied_after_crash_restart", lat is not None, seconds=lat)

        # -- research container restart ----------------------------------------------------------------
        self.stop_container("A")
        self.start_container("A", va)
        self.check("view_recovers_after_container_restart",
                   self.ls("A", "/research") == top and "table.csv" in self.ls("A", sh)
                   and self.errno_of("A", f"open('{pj}/after-restart.txt','w')") == "OK")

        # -- storage unavailability fails safely -------------------------------------------------------
        self.sh("docker", "stop", f"{f.project}-api")
        lat = self.wait(lambda: self.ls("A", "/research/Projects") == [] and self.ls("A", "/research/Shared") == [], 40)
        self.check("plan_expiry_withdraws_delegated", lat is not None, seconds=lat)
        self.check("own_personal_kept_while_storage_down", "alice.txt" in self.ls("A", "/research/Personal"))
        self.check("new_view_refused_while_storage_down",
                   self.hm("POST", "/v1/views", {"principal_id": CAROL, "application": APP}).status == 503)
        self.sh("docker", "start", f"{f.project}-api")
        lat = self.wait(lambda: "Lab Study" in self.ls("A", "/research/Projects")
                        and "shared-data" in self.ls("A", f"/research/Shared/{BOB}"), 60)
        self.check("access_restored_after_storage_returns", lat is not None, seconds=lat)
        os.chmod(root, 0o750)                                     # the persistent root fails validation
        try:
            r = self.hm("POST", "/v1/views", {"principal_id": CAROL, "application": APP})
            self.check("view_refused_when_root_invalid", r.status == 503 and code_of(r) == "storage_unavailable")
            lat = self.wait(lambda: self.ls("A", "/research/Projects") == [], 20)
            self.check("delegated_withdrawn_when_root_invalid", lat is not None)
        finally:
            os.chmod(root, 0o700)
        lat = self.wait(lambda: "Lab Study" in self.ls("A", "/research/Projects"), 20)
        self.check("recovered_after_root_valid", lat is not None)

        # -- principal disabled: everything withdrawn ---------------------------------------------------
        f.cli("principal", "set", BOB, "--status", "disabled", "--app", APP)
        self.invalidate(BOB)
        lat = self.wait(lambda: self.ls("B", "/research") == [], 20)
        self.check("disabled_principal_view_emptied", lat is not None, seconds=lat)
        self.check("disabled_owner_shares_withdrawn", self.wait(lambda: self.ls("A", "/research/Shared") == [], 20) is not None)

        # -- cleanup of unused views -------------------------------------------------------------------
        self.stop_container("B")
        vb_scratch = next(b["host_path"] for b in vb["binds"] if b["role"] == "scratch")
        lat = self.wait(lambda: self.hm("GET", f"/v1/views/{vb['view_id']}").json()["state"] == "removed", 40)
        gone = self.dx("test", "-e", vb_scratch, check=False).returncode != 0
        self.check("idle_view_removed", lat is not None and gone, seconds=lat, scratch_removed=gone)
        self.stop_container("A")
        r = self.hm("DELETE", f"/v1/views/{va['view_id']}")
        rc = self.dx("python3", "-c", "import sys;sys.path.insert(0,'" + str(REPO / "hostmount") + "')\n"
                     "from research_hostmount import kernel as k\nprint(len(k.below(k.mountinfo(),'/run/research-infra/views')))")
        self.check("removed_view_detached", r.status == 200 and r.json()["state"] == "removed" and rc.stdout.strip() == "1",
                   mounts_left=rc.stdout.strip())

    def teardown(self):
        for name in list(self.containers):
            self.stop_container(name)
        self.sh("docker", "exec", self.host, "python3", "-I", HM, "teardown", "--env", str(self.hm_env), check=False)
        self.sh("docker", "exec", self.host, "rm", "-rf", f"{self.rundir}/hm-scratch", f"{self.rundir}/hm-run", check=False)
        self.sh("docker", "rm", "-f", self.host, check=False)
        self.f.teardown()
        if (self.rundir / "hostmount.log").exists():
            shutil.copy(self.rundir / "hostmount.log", self.out / "hostmount.log")
        shutil.rmtree(self.rundir, ignore_errors=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    run = time.strftime("%m%d%H%M") + uuid.uuid4().hex[:4]
    out = Path(args.out) / run
    out.mkdir(parents=True)
    env = Env(run, out)
    started = time.time()
    try:
        env.setup()
        env.scenario()
    except Exception as exc:  # noqa: BLE001
        env.check("harness_completed", False, error=f"{type(exc).__name__}: {exc}"[:800])
    finally:
        env.teardown()
    leftovers = subprocess.run(["docker", "ps", "-aq", "--filter", f"name=ri-acc-ri5-{run}"], text=True,
                               capture_output=True).stdout.split()
    env.check("cleanup_complete", not leftovers and not env.f.rundir.exists(), leftovers=leftovers)
    failed = [c for c in env.r.checks if not c["ok"]]
    summary = {"run": run, "seconds": round(time.time() - started, 1), "checks": len(env.r.checks),
               "failed": len(failed), "metrics": env.metrics, "emulated": True}
    (out / "summary.json").write_text(json.dumps({"summary": summary, "checks": env.r.checks}, indent=1))
    print(json.dumps(summary))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
