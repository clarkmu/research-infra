#!/usr/bin/env python3
"""DEP-1 NAS-backed storage acceptance: the RI-5 virtualized filesystem scenario on a NAS root.

    python3 -I deploy/acceptance/dep1_nas.py --out ~/code/agent-reports/research-infra/DEP-1-evidence/nas

The RI-5 disposable acceptance (hostmount/scripts/acceptance.py) with its persistent root moved onto
the real research NAS, in a new directory of its own:

  /mnt/nas/research/ri-acc-dep1/<run>/persistent     (external mode, own storage_id, marker)

and everything else on local NVMe as in the final layout: storage state and MongoDB, scratch and
host mount state under /var/tmp/ri-acc-dep1/<run>/. Isolated configuration: own env file, own
disposable MongoDB and storage API (real image), own host mount service (real code, as root, inside
one privileged container ``ri-acc-dep1-<run>-host`` with network none, which sees only the run
directory of the NAS, bound at the same path). Synthetic principals and files only.

Added to the RI-5 scenario for DEP-1:
  * a resumable chunked upload by the Spark Chat application client (the path Spark Chat's file
    API takes), read natively inside the research container (same bytes);
  * a file written natively in the research container, read back through the application API;
  * Generated Results published through the publish_generated client (INT-1) and visible read-only;
  * placement: persistent root, homes and shares on NFS; scratch and state on local disk;
  * safe failure when the root becomes unavailable: the NAS directory is unmounted INSIDE the
    disposable container's private mount namespace only (the host's /mnt/nas/research is never
    touched, verified before and after); the host mount service then refuses views and writes
    nothing into the empty mountpoint.
Afterwards the run directory is removed (root-owned files included, through a disposable root
container that sees only that directory); the NAS parent directory is removed when empty.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import subprocess
import sys
import time
import uuid
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "hostmount" / "scripts"))
sys.path.insert(0, str(REPO / "storage" / "scripts"))
sys.path.insert(0, str(REPO / "clients"))
sys.dont_write_bytecode = True

import importlib.util  # noqa: E402

_spec = importlib.util.spec_from_file_location("ri5_acceptance", REPO / "hostmount/scripts/acceptance.py")
ri5 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ri5)
import api_acceptance as base  # noqa: E402
from api_acceptance import ALICE, APP, BOB, code_of  # noqa: E402
from storage_client import StorageClient, read_token_file  # noqa: E402

NAS = {"mount": "/mnt/nas/research", "fstype": "nfs", "source": "10.10.50.2:/volume1/research"}
NAS_PARENT = Path(NAS["mount"]) / "ri-acc-dep1"
API_IMAGE = "ri-storage-api:0.5.2-int2"


def findmnt(path):
    r = subprocess.run(["findmnt", "-no", "SOURCE,FSTYPE,TARGET", "--mountpoint", path], text=True, capture_output=True)
    return r.stdout.split()


def fstype_of(path):
    return subprocess.run(["stat", "-f", "-c", "%T", str(path)], text=True, capture_output=True).stdout.strip()


class NasFixture(base.Fixture):
    def __init__(self, run, results):
        self.rundir = Path(f"/var/tmp/ri-acc-dep1/{run}")
        super().__init__("nas", run, NAS_PARENT / run, results, nas=NAS)
        self.project = f"ri-acc-dep1-{run}-st"
        self.state = self.rundir / "nas-state"
        self.env_file = self.rundir / "nas.env"

    def env_text(self, **kw):
        # The storage API image of the accepted integration (as the dev deployment pins it).
        return super().env_text(**kw) + f"RI_STORAGE_API_IMAGE={API_IMAGE}\n"


class NasEnv(ri5.Env):
    def __init__(self, run, out: Path):
        self.run, self.out = run, out
        self.r = ri5.Results()
        self.f = NasFixture(run, self.r)
        self.host = f"ri-acc-dep1-{run}-host"
        self.containers = {}
        self.metrics = {}

    def check(self, name, ok, **detail):
        return self.r.check("dep1-nas", name, ok, **detail)

    def sh(self, *cmd, check=True, timeout=120, inp=None):
        # The disposable "host" container additionally sees exactly this run's NAS directory, bound at
        # the same path (an NFS mount with source server:/export/ri-acc-dep1/<run> inside it).
        if cmd[:2] == ("docker", "run") and self.host in cmd:
            i = cmd.index("--entrypoint")
            cmd = (*cmd[:i], "-v", f"{self.f.base}:{self.f.base}", *cmd[i:])
        return super().sh(*cmd, check=check, timeout=timeout, inp=inp)

    def start_hostmount(self):
        # The service requires a root-owned socket directory (as the systemd unit provides).
        self.dx("chown", "0:0", "/run/research-infra/hostmount")
        super().start_hostmount()

    def start_container(self, name, view):
        # As RI-5, and the NAS run directory is detached inside the research container too.
        binds = {b["role"]: b["host_path"] for b in view["binds"]}
        hide = [str(self.rundir), str(REPO), str(self.f.base), "/run/research-infra/views", "/run/research-infra/hostmount"]
        out = self.dx("python3", "-I", ri5.EMU, "start", binds["research_view"], binds.get("home", "-"), binds["scratch"],
                      str(ri5.UID), str(ri5.GID), *hide).stdout
        c = json.loads(out)
        self.containers[name] = c
        r = self.hm("PUT", f"/v1/views/{view['view_id']}/container",
                    {"runtime": "docker", "id": c["id"], "cgroup_id": c["cgroup_id"], "application": APP})
        assert r.status == 200, r.body
        return c

    # ---------------------------------------------------------------------- DEP-1 additions ---
    def dep1_scenario(self):
        f, root = self.f, Path(self.f.root)
        self.f.cli("api", "client", "add", "ri-acc-publisher", "--application", APP, "--capability",
                   "act_for_principals", "--capability", "publish_generated")
        publisher = StorageClient(f.socket, read_token_file(str(f.state / "storage/secrets/api-clients/ri-acc-publisher.token")))

        # placement
        self.check("root_on_nas_external_mode", fstype_of(root).startswith("nfs") and
                   "RI_STORAGE_MODE=external" in f.env_text(host_side=True), root=str(root), fstype=fstype_of(root))
        marker_file = root / ".research-storage-root.json"
        marker = json.loads(marker_file.read_text()) if marker_file.exists() else {}
        self.check("root_marker_matches_storage_id", marker.get("storage_id") == f.storage_id, marker_keys=sorted(marker))
        local = {"state": fstype_of(f.state), "scratch": fstype_of(self.rundir / "hm-scratch")}
        self.check("state_and_scratch_on_local_disk", not any(v.startswith("nfs") for v in local.values()), **local)

        # Spark Chat -> JupyterLab: resumable upload by the application client, read natively
        size, chunk = 96 << 20, 32 << 20
        data = b"".join(hashlib.sha256(i.to_bytes(4, "big")).digest() * 4096 for i in range(size // (32 * 4096)))
        up = f.app.create_upload(ALICE, f"personal:{ALICE}", "", "from-chat.bin", size).json()
        uid_ = up["upload_id"]
        f.app.append_upload(ALICE, uid_, 0, data[:chunk])
        bad = f.app.append_upload(ALICE, uid_, 2 * chunk, data[2 * chunk:3 * chunk])     # wrong offset: refused
        status = f.app.upload_status(ALICE, uid_).json()
        t0 = time.monotonic()
        r = f.app.upload_file(ALICE, f"personal:{ALICE}", "", "from-chat.bin", io.BytesIO(data), size,
                              chunk=chunk, upload_id=uid_)
        self.metrics["nas_upload_mib_s"] = round((size - chunk) / (1 << 20) / (time.monotonic() - t0), 1)
        rc, native = self.inside("A", "import hashlib;print(hashlib.sha256(open('/research/Personal/from-chat.bin','rb').read()).hexdigest())")
        self.check("chat_upload_resumed_visible_natively_same_bytes",
                   r.status == 200 and bad.status in (409, 412) and status["offset"] == chunk
                   and native == hashlib.sha256(data).hexdigest(),
                   resumed_from=status["offset"], wrong_offset_status=bad.status, mib_s=self.metrics["nas_upload_mib_s"])

        # JupyterLab -> Spark Chat: native write (Python and R), read through the application API
        rc1, _ = self.inside("A", "import csv\nw=csv.writer(open('/research/Personal/from-lab.csv','w',newline=''))\n"
                                  "w.writerows([['k','v'],['a','1'],['b','2']])")
        rc2, out = self.inside("A", "d <- read.csv('/research/Personal/from-lab.csv'); "
                                    "writeLines(as.character(sum(d$v)), '/research/Personal/from-r.txt'); cat(sum(d$v))", lang="r")
        api = (f.get(ALICE, f"personal:{ALICE}", "from-lab.csv").body, f.get(ALICE, f"personal:{ALICE}", "from-r.txt").body)
        self.check("lab_python_and_r_files_visible_through_application_api",
                   rc1 == 0 and rc2 == 0 and out.endswith("3") and api[0].startswith(b"k,v") and api[1].strip() == b"3",
                   r_out=out[-80:])
        # same file, same inode on the NAS: the native file is the storage file, not a copy
        ino_in = self.inside("A", "import os;print(os.stat('/research/Personal/from-lab.csv').st_ino)")[1]
        self.check("native_file_is_the_nas_file", ino_in == str(os.stat(root / "users" / ALICE / "personal/from-lab.csv").st_ino))

        # shared folder authorization on the NAS root (owner bob, recipient alice; read-only; others not)
        self.check("shared_folder_authorized_and_read_only",
                   "table.csv" in self.ls("A", f"/research/Shared/{BOB}/shared-data")
                   and self.errno_of("A", f"open('/research/Shared/{BOB}/shared-data/x','w')") == "EROFS"
                   and f.get(ri5.CAROL, f"personal:{BOB}", "shared-data/table.csv").status in (403, 404))

        # Generated Results published by the application (publish_generated), visible read-only
        pub = f.put(ALICE, f"generated:{ALICE}", "dep1-summary.csv", b"metric,value\nf1,0.88\n", client=publisher)
        plain = f.put(ALICE, f"generated:{ALICE}", "dep1-denied.csv", b"x")
        lat = self.wait(lambda: "dep1-summary.csv" in self.ls("A", "/research/Generated"), 20)
        self.check("generated_results_published_and_read_only",
                   pub.status in (200, 201) and code_of(plain) == "read_only_space" and lat is not None
                   and self.errno_of("A", "open('/research/Generated/dep1-summary.csv','a')") == "EROFS",
                   publish=pub.status, without_capability=code_of(plain), seconds=lat)

        # persistent home on the NAS
        rc, _ = self.inside("A", "open('/home/student/dep1-home.txt','w').write('persist')")
        home_file = root / "users" / ALICE / "home/dep1-home.txt"
        self.check("home_persistent_on_nas", rc == 0 and home_file.exists() and fstype_of(home_file).startswith("nfs"))

    def root_unavailable(self, view):
        """Unmount the run's NAS directory inside the disposable container only."""
        host_before = findmnt(NAS["mount"])
        r = self.dx("umount", "-l", str(self.f.base), check=False)
        inside = self.dx("sh", "-c", f"ls -A {self.f.base} | wc -l").stdout.strip()
        self.check("nas_unmounted_in_disposable_namespace_only", r.returncode == 0 and inside == "0"
                   and findmnt(NAS["mount"]) == host_before and os.path.ismount(NAS["mount"]),
                   host_mount=host_before, entries_inside=inside)
        refused = self.hm("POST", "/v1/views", {"principal_id": ri5.CAROL, "application": APP})
        self.check("view_refused_when_root_unavailable", refused.status == 503 and code_of(refused) == "storage_unavailable",
                   status=refused.status, code=code_of(refused))
        time.sleep(6)            # a reconciliation pass with the root gone
        written = self.dx("sh", "-c", f"ls -A {self.f.base} | wc -l").stdout.strip()
        self.check("nothing_written_into_unmounted_mountpoint", written == "0", entries=written)
        self.check("running_computation_unaffected", self.counter("A") > 0)

    def teardown(self):
        try:
            (self.out / "storage-api.log").write_text("\n".join(self.f.logs().splitlines()[-400:]) + "\n")
        except Exception:  # noqa: BLE001
            pass
        if not hasattr(self, "hm_env"):          # setup stopped before the host mount service existed
            self.sh("docker", "rm", "-f", self.host, check=False)
            self.f.teardown()
        else:
            super().teardown()
        # root-owned files (the host mount service runs as root; the export does not squash root):
        # remove what is left of this run's directory as root, seeing only that directory.
        if self.f.base.exists():
            self.sh("docker", "run", "--rm", "--user", "0:0", "--network", "none", "--label",
                    "org.research-infra.env=acceptance", "--name", f"ri-acc-dep1-{self.run}-clean",
                    "-v", f"{NAS_PARENT}:{NAS_PARENT}", "--entrypoint", "rm", ri5.IMAGE, "-rf", "--one-file-system",
                    str(self.f.base), check=False)
        try:
            NAS_PARENT.rmdir()
        except OSError:
            pass
        for d in (self.rundir, self.rundir.parent):
            try:
                d.rmdir()
            except OSError:
                pass


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    if not os.path.ismount(NAS["mount"]) or findmnt(NAS["mount"])[:2] != [NAS["source"], NAS["fstype"]]:
        print(json.dumps({"error": "the research NAS is not mounted as expected; nothing done"}))
        return 2
    NAS_PARENT.mkdir(mode=0o700, exist_ok=True)
    run = time.strftime("%m%d%H%M") + uuid.uuid4().hex[:4]
    out = Path(args.out) / run
    out.mkdir(parents=True)
    env = NasEnv(run, out)
    host_before = findmnt(NAS["mount"])
    started = time.time()
    try:
        env.setup()
        # The whole RI-5 scenario on the NAS root, then the DEP-1 additions on a fresh view, then the
        # unavailable-root test last (it leaves the disposable container without the root).
        env.scenario()
        va = env.hm("POST", "/v1/views", {"principal_id": ALICE, "application": APP}).json()
        env.f.cli("principal", "set", BOB, "--status", "active", "--app", APP)
        env.invalidate(BOB)
        share = env.f.share(BOB, "shared-data", ALICE)
        env.start_container("A", va)
        env.background("A", "import time\nn=0\nwhile True:\n    n+=1\n    open('/srv/scratch/counter','w').write(str(n))\n"
                            "    time.sleep(0.2)")
        env.wait(lambda: "shared-data" in env.ls("A", f"/research/Shared/{BOB}"), 30)
        env.dep1_scenario()
        env.root_unavailable(va)
        env.metrics["share_status"] = share.status
    except Exception as exc:  # noqa: BLE001
        env.check("harness_completed", False, error=f"{type(exc).__name__}: {exc}"[:800])
    finally:
        env.teardown()
    leftovers = subprocess.run(["docker", "ps", "-aq", "--filter", f"name=ri-acc-dep1-{run}"], text=True,
                               capture_output=True).stdout.split()
    env.check("cleanup_complete", not leftovers and not env.f.base.exists() and not env.f.rundir.exists(),
              leftovers=leftovers, nas_dir_left=env.f.base.exists())
    env.check("host_nas_mount_unchanged", findmnt(NAS["mount"]) == host_before, before=host_before,
              after=findmnt(NAS["mount"]))
    failed = [c for c in env.r.checks if not c["ok"]]
    summary = {"run": run, "seconds": round(time.time() - started, 1), "checks": len(env.r.checks),
               "failed": len(failed), "metrics": env.metrics, "emulated_host_namespace": True,
               "nas_root": str(env.f.base / "persistent")}
    (out / "summary.json").write_text(json.dumps({"summary": summary, "checks": env.r.checks}, indent=1, default=str))
    print(json.dumps(summary))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
