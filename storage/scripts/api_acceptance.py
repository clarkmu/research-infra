#!/usr/bin/env python3
"""RI-3b live acceptance (share scenarios updated to RI-3c ref-bound grants): the storage API (container, Unix socket, dedicated MongoDB) against
a disposable LOCAL root and a disposable directory on the real NAS, with security, failure,
concurrency and performance checks.

    python3 -I storage/scripts/api_acceptance.py \
        --conf ~/.config/research-infra/ri3a-storage-acceptance.conf \
        --out ~/code/agent-reports/research-infra/RI-3b-evidence/acceptance

Infrastructure test: run explicitly, never from scripts/test.sh. Per fixture it creates only
<RI3A_LOCAL_BASE minus ri3a>/ri-acc-ri3b/<run>/ (local) or <RI3A_NAS_MOUNT>/ri-acc-ri3b/<run>/
(NAS), one Compose project ri-acc-ri3b-<run>-<fixture> (MongoDB + API, label
org.research-infra.env=acceptance) and short-lived labelled probe containers; it removes them
all. It never touches the dev deployment, the shared MongoDB, the NAS mount itself or any
application. Results are sanitized: no tokens, passwords or host paths beyond the fixture.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import statistics
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "clients"))
sys.dont_write_bytecode = True

from storage_client import StorageClient, encode_path, fs_path, read_token_file  # noqa: E402

CLI = str(REPO / "storage/bin/ri-storage")
PROBE_IMAGE = "python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"
APP = "spark-chat-acceptance"
ALICE, BOB, CAROL, DAVE, EVE, FRANK = ("a1" * 16, "b2" * 16, "c3" * 16, "d4" * 16, "e5" * 16, "f6" * 16)
MEMBERS = [f"{i:02x}" * 16 for i in range(0x10, 0x20)]
OTHER_UID = 61990     # registered as the peer uid of client ri-acc-otherpeer
STRANGER_UID = 61991  # in no registry
MSG = "File not available. Access may have been revoked."


def read_conf(path):
    out = {}
    for line in Path(path).read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def pct(values, p):
    values = sorted(values)
    if not values:
        return None
    return round(values[min(len(values) - 1, int(round(p / 100 * (len(values) - 1))))], 3)


def summary(values):
    return {"n": len(values), "p50_ms": pct(values, 50), "p95_ms": pct(values, 95), "max_ms": pct(values, 100)}


def timing(resp, name):
    for part in resp.headers.get("server-timing", "").split(","):
        bits = part.strip().split(";dur=")
        if len(bits) == 2 and bits[0] == name:
            return float(bits[1])
    return None


class Results:
    def __init__(self):
        self.checks, self.metrics, self.lock = [], {}, threading.Lock()

    def check(self, fixture, name, ok, **detail):
        with self.lock:
            self.checks.append({"fixture": fixture, "check": name, "ok": bool(ok), **detail})
        print(f"[{'PASS' if ok else 'FAIL'}] {fixture}: {name}" + (f"  {detail}" if not ok and detail else ""),
              flush=True)
        return ok


class Fixture:
    """One disposable deployment: root, state, MongoDB, API, clients and synthetic principals."""

    def __init__(self, name, run, base, results, *, nas=None):
        self.name, self.run, self.base, self.r, self.nas = name, run, Path(base), results, nas
        self.project = f"ri-acc-ri3b-{run}-{name}"
        self.state = Path(f"/var/tmp/ri-acc-ri3b/{run}/{name}-state")
        self.root = self.base / "persistent"
        self.env_file = self.state.parent / f"{name}.env"
        self.overrides = {}

    # -- environment -------------------------------------------------------------------------
    def env_text(self, *, host_side=False):
        lines = {"RI_ENVIRONMENT": "acceptance", "RI_DATA_UID": str(os.geteuid()), "RI_DATA_GID": str(os.getegid()),
                 "RI_STORAGE_ROOT": str(self.root), "RI_STORAGE_ID": self.storage_id,
                 "RI_SCRATCH_ROOT": str(self.state.parent / f"{self.name}-scratch"), "RI_STATE_ROOT": str(self.state),
                 "RI_VIEWS_ROOT": f"/run/user/{os.geteuid()}/{self.project}/views", "RI_MONGODB_PROJECT": self.project,
                 "RI_STORAGE_API_BIND": str(self.base)}
        if self.nas:
            # Host side: the real NAS mount. API container: the fixture directory is itself an NFS
            # bind mount (same fstype and source), so the container proves it the same way.
            # Inside the container the bind's NFS source carries the subdirectory
            # (server:/export/<sub>), which proves exactly which directory is bound.
            sub = os.path.relpath(self.base, self.nas["mount"])
            lines.update({"RI_STORAGE_MODE": "external", "RI_STORAGE_MOUNT_FSTYPE": self.nas["fstype"],
                          "RI_STORAGE_MOUNT_SOURCE": self.nas["source"] if host_side else f"{self.nas['source']}/{sub}",
                          "RI_STORAGE_REQUIRED_MOUNT": self.nas["mount"] if host_side else str(self.base)})
        else:
            lines["RI_STORAGE_MODE"] = "local"
        lines.update(self.overrides)
        return "".join(f"{k}={v}\n" for k, v in lines.items())

    def write_env(self, path, **kw):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(self.env_text(**kw))

    def cli(self, *args, check=True, host_side=False):
        env_file = self.env_file
        if host_side:
            env_file = self.env_file.with_suffix(".host.env")
            self.write_env(env_file, host_side=True)
        else:
            self.write_env(env_file)
        r = subprocess.run([CLI, "--env", str(env_file), *args], text=True, capture_output=True)
        if check and r.returncode:
            raise RuntimeError(f"ri-storage {' '.join(args[:2])} failed: {r.returncode} {r.stderr[-400:]} {r.stdout[-400:]}")
        try:
            return json.loads(r.stdout) if r.stdout.strip().startswith("{") else r.stdout
        except ValueError:
            return r.stdout

    def setup(self):
        for d in (self.state.parent, self.state, self.state.parent / f"{self.name}-scratch"):
            d.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.chmod(d, 0o700)
        self.base.mkdir(mode=0o700, parents=True)
        self.storage_id = subprocess.run([CLI, "new-storage-id"], text=True, capture_output=True,
                                         check=True).stdout.strip()
        self.cli("init-root", "--confirm-storage-id", self.storage_id, host_side=True)
        self.cli("api", "init")
        tokens = self.state / "storage/secrets/api-clients"
        self.cli("api", "client", "add", "ri-acc-app", "--application", APP, "--capability", "act_for_principals")
        self.cli("api", "client", "add", "ri-acc-ops", "--capability", "admin")
        self.cli("api", "client", "add", "ri-acc-events", "--capability", "read_events")
        self.cli("api", "client", "add", "ri-acc-expired", "--application", APP, "--capability",
                 "act_for_principals", "--expires-in", "1")
        self.cli("api", "client", "add", "ri-acc-otherpeer", "--application", APP, "--capability",
                 "act_for_principals", "--peer-uid", str(OTHER_UID))
        self.cli("api", "client", "add", "ri-acc-otherapp", "--application", "jupyterhub-acceptance",
                 "--capability", "act_for_principals")
        for pid in (ALICE, BOB, CAROL, *MEMBERS):
            self.cli("principal", "set", pid, "--status", "active", "--app", APP)
        self.cli("principal", "set", DAVE, "--status", "disabled", "--app", APP)
        self.cli("principal", "set", FRANK, "--status", "active", "--app", "jupyterhub-acceptance")
        self.socket = str(self.state / "storage/api/run/api.sock")
        self.tokens = {n: read_token_file(str(tokens / f"ri-acc-{n}.token"))
                       for n in ("app", "ops", "events", "expired", "otherpeer", "otherapp")}
        self.app = StorageClient(self.socket, self.tokens["app"], timeout=120)
        self.ops = StorageClient(self.socket, self.tokens["ops"])
        self.events = StorageClient(self.socket, self.tokens["events"])

    def up(self, **overrides):
        self.overrides = {k: str(v) for k, v in overrides.items()}
        t0 = time.monotonic()
        out = self.cli("api", "up", check=False)
        wall = time.monotonic() - t0
        ok = isinstance(out, dict) and out.get("api_health") == "healthy"
        return ok, wall, out

    def down(self):
        self.cli("api", "down", check=False)

    def logs(self):
        return subprocess.run(["docker", "logs", f"{self.project}-api"], text=True, capture_output=True).stdout + \
            subprocess.run(["docker", "logs", f"{self.project}-api"], text=True, capture_output=True).stderr

    def teardown(self):
        # Containers first (so Docker cannot recreate bind sources), through the CLI.
        self.overrides = {}
        if self.env_file.exists() or self.state.exists():
            self.cli("db", "destroy", "--yes", check=False)
        for c in subprocess.run(["docker", "ps", "-aq", "--filter", f"name={self.project}-", "--filter",
                                 "label=org.research-infra.env=acceptance"], text=True, capture_output=True).stdout.split():
            subprocess.run(["docker", "rm", "-f", c], capture_output=True)
        subprocess.run(["docker", "network", "rm", f"{self.project}-db"], capture_output=True)
        for path in (self.base, self.state, self.state.parent / f"{self.name}-scratch"):
            if path.exists():
                shutil.rmtree(path, ignore_errors=True)
        for f in (self.env_file, self.env_file.with_suffix(".host.env")):
            f.unlink(missing_ok=True)

    # -- helpers -----------------------------------------------------------------------------
    def check(self, name, ok, **detail):
        return self.r.check(self.name, name, ok, **detail)

    def call(self, pid, method, path, client=None, **kw):
        return (client or self.app).call(method, path, principal=pid, **kw)

    def put(self, pid, space, path, data=b"x", client=None):
        return self.call(pid, "PUT", f"/v1/spaces/{space}/content", client, query={"path": encode_path(path)}, body=data)

    def get(self, pid, space, path, client=None):
        return self.call(pid, "GET", f"/v1/spaces/{space}/content", client, query={"path": encode_path(path)})

    def meta(self, pid, space, path, client=None):
        return self.call(pid, "GET", f"/v1/spaces/{space}/metadata", client, query={"path": encode_path(path)})

    def ls(self, pid, space, path=""):
        q = {"path": encode_path(path)} if path else None
        return self.call(pid, "GET", f"/v1/spaces/{space}/entries", query=q)

    def op(self, pid, space, body):
        return self.call(pid, "POST", f"/v1/spaces/{space}/operations", json_body=body)

    def members(self, actor, project, *changes, expected=None):
        body = {"changes": [{"principal_id": p, "role": r} for p, r in changes]}
        if expected is not None:
            body["expected_grants_version"] = expected
        return self.call(actor, "PUT", f"/v1/projects/{project}/members", json_body=body)

    def share(self, owner, path, recipient):
        return self.call(owner, "POST", "/v1/shares", json_body={"space_id": f"personal:{owner}", "path": fs_path(path),
                                                                 "recipient_principal_id": recipient})

    def probe(self, label, code, *, user, mounts=(), network="none", stdin=None):
        cmd = ["docker", "run", "--rm", "-i", "--label", "org.research-infra.env=acceptance", "--name",
               f"{self.project}-probe-{label}", "--user", user, "--network", network, "--cap-drop", "ALL",
               "--security-opt", "no-new-privileges:true"]
        for m in mounts:
            cmd += ["-v", m]
        r = subprocess.run(cmd + [PROBE_IMAGE, "python", "-I", "-c", code], text=True, capture_output=True,
                           timeout=60, input=stdin or "")
        return (r.stdout + r.stderr).strip()


def code_of(resp):
    err = resp.error
    return err["code"] if err else resp.status


# --------------------------------------------------------------------------- scenarios ---

def scenario_functional(f: Fixture):
    for pid in (ALICE, BOB, CAROL):
        r = f.call(pid, "POST", "/v1/spaces/provision")
    f.check("personal_provisioning", r.status == 200 and [s["space_id"].split(":")[0] for s in r.json()["spaces"]]
            == ["personal", "home", "generated"])
    again = f.call(CAROL, "POST", "/v1/spaces/provision")
    f.check("provisioning_idempotent", again.json() == r.json())
    A = f"personal:{ALICE}"
    f.op(ALICE, A, {"op": "mkdir", "path": fs_path("shared/inner"), "parents": True})
    f.put(ALICE, A, "shared/inner/data.txt", b"shared bytes")
    f.put(ALICE, A, "private.txt", b"private")
    r = f.get(ALICE, A, "private.txt")
    f.check("owner_read_write", r.status == 200 and r.body == b"private")
    for op, src, dst in (("rename", "private.txt", "p2.txt"), ("copy", "p2.txt", "p3.txt"), ("move", "p3.txt", "shared/p4.txt"),
                         ("rename", "p2.txt", "private.txt")):
        r = f.op(ALICE, A, {"op": op, "path": fs_path(src), "target_path": fs_path(dst)})
        f.check(f"owner_{op}", r.status == 200, status=r.status, body=r.json())
    f.op(ALICE, A, {"op": "move", "path": fs_path("shared/p4.txt"), "target_path": fs_path("p4.txt")})

    # Other principals: indistinguishable not_found, existing or not.
    bodies = []
    for path in ("private.txt", "absent.txt"):
        r = f.meta(BOB, A, path)
        bodies.append((r.status, r.error))
    f.check("no_existence_disclosure", bodies[0] == bodies[1] and bodies[0][0] == 404 and bodies[0][1]["message"] == MSG,
            bodies=bodies)
    r = f.ls(BOB, A)
    f.check("others_personal_listing_denied", code_of(r) == "not_found")
    r = f.put(BOB, A, "planted.txt")
    f.check("others_personal_write_denied", code_of(r) == "not_found")
    r = f.get(BOB, f"home:{ALICE}", ".profile")
    f.check("others_home_denied", code_of(r) == "not_found")
    r = f.ls(BOB, f"personal:{EVE}")
    f.check("unprovisioned_space_not_found", code_of(r) == "not_found")
    f.put(ALICE, f"home:{ALICE}", ".profile", b"p")
    r = f.share(ALICE, "../home", BOB)
    f.check("share_traversal_refused", code_of(r) == "invalid_path", code=code_of(r))
    r = f.call(ALICE, "POST", "/v1/shares", json_body={"space_id": f"home:{ALICE}", "path": fs_path(".profile"),
                                                       "recipient_principal_id": BOB})
    f.check("home_not_shareable", code_of(r) == "access_denied")

    # Generated Results: infrastructure-owned, private, read-only for the owner.
    gen = f.root / "generated" / ALICE / "run-1"
    gen.mkdir(mode=0o700)
    (gen / "out.csv").write_bytes(b"1,2,3")
    os.chmod(gen / "out.csv", 0o600)
    G = f"generated:{ALICE}"
    f.check("generated_owner_read", f.get(ALICE, G, "run-1/out.csv").body == b"1,2,3")
    f.check("generated_read_only", code_of(f.put(ALICE, G, "run-1/x.csv")) == "read_only_space")
    r = f.op(ALICE, G, {"op": "move", "path": fs_path("run-1/out.csv"), "target_path": fs_path("out.csv"),
                        "target_space_id": A})
    f.check("generated_move_out_refused", code_of(r) == "read_only_space")
    r = f.op(ALICE, G, {"op": "copy", "path": fs_path("run-1/out.csv"), "target_path": fs_path("out.csv"),
                        "target_space_id": A})
    f.check("generated_copy_out_allowed", r.status == 200)
    f.check("generated_private", code_of(f.get(BOB, G, "run-1/out.csv")) == "not_found")

    # Projects
    r = f.call(ALICE, "POST", "/v1/projects", json_body={"name": "Lab Data"}, headers={"Idempotency-Key": "acc-proj-0001"})
    r2 = f.call(ALICE, "POST", "/v1/projects", json_body={"name": "Lab Data"}, headers={"Idempotency-Key": "acc-proj-0001"})
    f.check("project_create_idempotent", r.status == 201 and r2.status == 200 and r.json()["project_id"] == r2.json()["project_id"])
    proj = r.json()["project_id"]
    P = f"project:{proj}"
    f.check("project_hidden_from_nonmember",
            code_of(f.call(CAROL, "GET", f"/v1/projects/{proj}")) == "not_found" and code_of(f.ls(CAROL, P)) == "not_found"
            and f.call(CAROL, "GET", "/v1/projects").json()["projects"] == [])
    f.check("nonmember_admin_denied", code_of(f.members(CAROL, proj, (CAROL, "owner"))) == "not_found")
    r = f.members(ALICE, proj, (BOB, "member"))
    f.check("member_added", r.status == 200)
    f.check("member_read_write", f.put(BOB, P, "bob.txt", b"b").status == 201 and f.get(ALICE, P, "bob.txt").body == b"b")
    f.check("member_cannot_administer", code_of(f.members(BOB, proj, (CAROL, "member"))) == "access_denied")
    f.check("disabled_not_eligible", code_of(f.members(ALICE, proj, (DAVE, "member"))) == "recipient_not_eligible")
    r = f.members(ALICE, proj, (BOB, "removed"))
    f.check("membership_removal_next_request", r.status == 200 and code_of(f.get(BOB, P, "bob.txt")) == "not_found")
    f.members(ALICE, proj, (BOB, "owner"))
    f.check("role_change_owner_admin", f.members(BOB, proj, (CAROL, "member")).status == 200)
    f.check("last_owner_protected", f.members(ALICE, proj, (BOB, "member")).status == 200 and
            code_of(f.members(ALICE, proj, (ALICE, "member"))) == "last_owner")
    gv = f.call(ALICE, "GET", f"/v1/projects/{proj}").json()["grants_version"]
    f.check("stale_expected_version", code_of(f.members(ALICE, proj, (CAROL, "owner"), expected=gv - 1)) == "concurrent_change")
    f.call(ALICE, "POST", f"/v1/projects/{proj}/archive")
    f.check("archived_read_only", code_of(f.put(CAROL, P, "c.txt")) == "read_only_space" and f.get(CAROL, P, "bob.txt").status == 200)
    f.call(ALICE, "POST", f"/v1/projects/{proj}/unarchive")

    # Copy/move with independent source and destination authorization
    r = f.op(BOB, P, {"op": "copy", "path": fs_path("bob.txt"), "target_path": fs_path("x.txt"), "target_space_id": f"personal:{CAROL}"})
    f.check("copy_unauthorized_destination", code_of(r) == "not_found")
    r = f.op(BOB, A, {"op": "copy", "path": fs_path("private.txt"), "target_path": fs_path("x.txt"), "target_space_id": f"personal:{BOB}"})
    f.check("copy_unauthorized_source", code_of(r) == "not_found")
    r = f.op(CAROL, P, {"op": "move", "path": fs_path("bob.txt"), "target_path": fs_path("bob.txt"), "target_space_id": f"personal:{CAROL}"})
    f.check("member_move_project_to_personal", r.status == 200 and code_of(f.get(ALICE, P, "bob.txt")) == "not_found")

    # Sharing
    r = f.share(ALICE, "shared", BOB)
    share = r.json()
    f.check("share_created", r.status == 201 and share["identity_binding"] == "ref" and share["kind"] == "folder"
            and share["ref_id"].startswith("f_"))
    f.check("share_duplicate_idempotent", f.share(ALICE, "shared", BOB).json()["share_id"] == share["share_id"])
    f.check("recipient_reads", f.get(BOB, A, "shared/inner/data.txt").body == b"shared bytes")
    f.check("recipient_lists_shared", [e["name"]["text"] for e in f.ls(BOB, A, "shared").json()["entries"]] == ["inner"])
    f.check("recipient_outside_share_not_found", code_of(f.meta(BOB, A, "private.txt")) == "not_found"
            and code_of(f.ls(BOB, A)) == "not_found")
    f.check("recipient_read_only", code_of(f.put(BOB, A, "shared/new.txt")) == "read_only_space" and
            code_of(f.op(BOB, A, {"op": "rename", "path": fs_path("shared/inner"), "target_path": fs_path("shared/x")})) == "read_only_space")
    f.check("recipient_cannot_reshare", code_of(f.share(BOB, "shared", CAROL)) in ("not_found", "access_denied")
            and code_of(f.call(BOB, "POST", "/v1/shares", json_body={"space_id": A, "path": fs_path("shared"),
                                                                       "recipient_principal_id": CAROL})) == "access_denied")
    f.check("third_party_cannot_read", code_of(f.get(CAROL, A, "shared/inner/data.txt")) == "not_found")
    r = f.op(BOB, A, {"op": "copy", "path": fs_path("shared"), "target_path": fs_path("copied"), "target_space_id": f"personal:{BOB}"})
    f.check("copy_shared_to_own_personal", r.status == 200)
    f.check("copy_does_not_transfer_sharing", code_of(f.get(ALICE, f"personal:{BOB}", "copied/inner/data.txt")) == "not_found"
            and f.call(BOB, "GET", "/v1/shares", query={"role": "owner"}).json()["shares"] == [])
    r = f.op(BOB, A, {"op": "move", "path": fs_path("shared/inner/data.txt"), "target_path": fs_path("m.txt"), "target_space_id": f"personal:{BOB}"})
    f.check("move_from_read_only_refused", code_of(r) == "read_only_space")
    f.check("recipient_cannot_revoke", code_of(f.call(BOB, "DELETE", f"/v1/shares/{share['share_id']}")) == "access_denied")
    f.check("third_party_revoke_not_found", code_of(f.call(CAROL, "DELETE", f"/v1/shares/{share['share_id']}")) == "not_found")

    # Rename of the shared folder (RI-3c): the grant follows the object; the old path is empty.
    f.op(ALICE, A, {"op": "rename", "path": fs_path("shared"), "target_path": fs_path("renamed")})
    f.check("renamed_target_followed", code_of(f.get(BOB, A, "shared/inner/data.txt")) == "not_found"
            and f.get(BOB, A, "renamed/inner/data.txt").body == b"shared bytes")
    f.op(ALICE, A, {"op": "rename", "path": fs_path("renamed"), "target_path": fs_path("shared")})
    f.check("renamed_back_same_object", f.get(BOB, A, "shared/inner/data.txt").status == 200)

    # Revocation during a streamed read, and next-request denial.
    f.put(ALICE, A, "shared/big.bin", os.urandom(8 << 20))
    gen_ = f.app.stream(f"/v1/spaces/{A}/content", principal=BOB, query={"path": encode_path("shared/big.bin")}, chunk=1 << 20)
    status, headers = next(gen_)
    first = next(gen_)
    rv = f.call(ALICE, "DELETE", f"/v1/shares/{share['share_id']}")
    rest = sum(len(c) for c in gen_)
    f.check("stream_open_before_revocation_completes", status == 200 and len(first) + rest == 8 << 20 and rv.status == 200,
            note="an authorized open stream is not interrupted (RI-5 owns native handle invalidation)")
    f.check("revocation_next_request_denied", code_of(f.get(BOB, A, "shared/big.bin")) == "not_found"
            and code_of(f.call(BOB, "GET", f"/v1/shares/{share['share_id']}")) == "not_found")
    f.check("revoke_idempotent", f.call(ALICE, "DELETE", f"/v1/shares/{share['share_id']}").json()["revoked_at"] == rv.json()["revoked_at"])

    # Revocation during a long copy by the recipient.
    share = f.share(ALICE, "shared", BOB).json()
    f.put(ALICE, A, "shared/long.bin", b"")  # placeholder replaced below
    with open(f.root / "users" / ALICE / "personal" / "shared" / "long.bin", "wb") as fh:
        fh.write(os.urandom(256 << 20))
    out = {}

    def long_copy():
        out["r"] = f.op(BOB, A, {"op": "copy", "path": fs_path("shared/long.bin"), "target_path": fs_path("long.bin"),
                                 "target_space_id": f"personal:{BOB}"})
    t = threading.Thread(target=long_copy)
    t.start()
    time.sleep(0.05)
    f.call(ALICE, "DELETE", f"/v1/shares/{share['share_id']}")
    t.join()
    f.check("revocation_during_long_copy_observed", True, copy_status=out["r"].status,
            note="the copy authorized before revocation is not interrupted; no claim of immediate interruption")
    f.check("revocation_after_copy_next_request_denied", code_of(f.get(BOB, A, "shared/long.bin")) == "not_found")

    # Native rename away + a new folder at the old path: the replacement is never exposed and
    # the grant follows the original; once the original is gone the grant is suspended.
    share = f.share(ALICE, "shared", BOB).json()
    base = f.root / "users" / ALICE / "personal"
    os.rename(base / "shared", base / "shared-old")
    (base / "shared" / "inner").mkdir(mode=0o700, parents=True)
    (base / "shared" / "inner" / "data.txt").write_bytes(b"replacement")
    f.check("replaced_target_not_exposed", code_of(f.get(BOB, A, "shared/inner/data.txt")) == "not_found")
    f.check("original_followed_natively", f.get(BOB, A, "shared-old/inner/data.txt").status == 200)
    shutil.rmtree(base / "shared-old")
    f.check("deleted_target_not_found", code_of(f.get(BOB, A, "shared-old/inner/data.txt")) == "not_found")
    sh = f.call(ALICE, "GET", f"/v1/shares/{share['share_id']}").json()
    f.check("deleted_target_suspends_share", sh["state"] == "suspended" and sh["suspended_reason"] == "target_missing",
            state=sh["state"])

    # File share pinned to an inode; an editor-style replace suspends it.
    fs_ = f.share(ALICE, "private.txt", CAROL).json()
    f.check("file_share_reads", f.get(CAROL, A, "private.txt").body == b"private")
    tmp = base / ".private.swp"
    tmp.write_bytes(b"new")
    os.chmod(tmp, 0o600)
    os.rename(tmp, base / "private.txt")
    f.check("file_share_replaced_fail_closed", code_of(f.get(CAROL, A, "private.txt")) == "not_found"
            and f.call(ALICE, "GET", f"/v1/shares/{fs_['share_id']}").json()["state"] == "suspended")

    # Paths, symlinks, reserved locations, invalid input
    for bad, expected in (("/etc/passwd", "invalid_path"), ("../../etc", "invalid_path"), ("a/../..", "invalid_path")):
        r = f.meta(ALICE, A, bad)
        f.check(f"path_refused:{bad}", code_of(r) == expected, code=code_of(r))
    os.symlink("/etc", base / "etc-link")
    f.check("symlink_not_followed", code_of(f.get(ALICE, A, "etc-link/passwd")) == "unsupported_item")
    f.check("reserved_name", code_of(f.put(ALICE, A, ".nfs0000abcd")) == "reserved_name")
    for sp in (f"trash:{ALICE}", f"staging:{ALICE}", f"uploads:{ALICE}", "views:x"):
        f.check(f"reserved_space:{sp.split(':')[0]}", code_of(f.ls(ALICE, sp)) == "invalid_request")
    r = f.call(ALICE, "GET", f"/v1/spaces/{A}/metadata", query={"path": "YQ=="})
    f.check("non_canonical_encoding", code_of(r) == "invalid_request")
    r = f.call(ALICE, "POST", "/v1/projects", json_body={"name": "x", "owner_principal_id": BOB})
    f.check("unexpected_field_refused", code_of(r) == "invalid_request")
    r = f.call(ALICE, "POST", "/v1/projects", json_body={"name": 5})
    f.check("wrong_type_refused", code_of(r) == "invalid_request")
    r = f.call(ALICE, "GET", "/v1/spaces", query={"principal": BOB})
    f.check("unexpected_query_refused", code_of(r) == "invalid_request")
    r = f.call(ALICE, "GET", "/v1/spaces", headers={"X-Research-Role": "owner"})
    f.check("forged_role_header_refused", code_of(r) == "invalid_request")
    r = f.call(ALICE, "GET", "/v1/spaces", headers={"X-Research-Owner": BOB})
    f.check("forged_owner_header_refused", code_of(r) == "invalid_request")
    r = f.app.call("POST", "/v1/shares", principal=ALICE, body=b"{not json", headers={"Content-Type": "application/json"})
    f.check("malformed_json_refused", code_of(r) == "invalid_request")
    f.check("request_id_and_no_store", bool(r.headers.get("x-request-id")) and r.headers.get("cache-control") == "no-store")
    bodies = [f.meta(BOB, A, p).body.decode() for p in ("private.txt", "x")] + [f.get(ALICE, A, "etc-link/passwd").body.decode()]
    f.check("errors_carry_no_host_paths", not any(str(f.base) in b or "/var/tmp" in b or "/mnt" in b for b in bodies))
    try:
        big = code_of(f.put(ALICE, A, "too-big.bin", b"\0" * ((64 << 20) + 1)))
    except OSError as exc:  # the server may stop reading the body and close
        big = f"connection closed ({type(exc).__name__})"
    f.check("payload_limit", big == "payload_too_large" and code_of(f.meta(ALICE, A, "too-big.bin")) == "not_found",
            outcome=big)


def scenario_authentication(f: Fixture):
    A = f"personal:{ALICE}"
    anon = StorageClient(f.socket, None)
    f.check("missing_credentials", code_of(anon.call("GET", "/v1/spaces", principal=ALICE)) == "unauthenticated")
    bad = StorageClient(f.socket, "ri_" + "A" * 43)
    f.check("invalid_credentials", code_of(bad.call("GET", "/v1/spaces", principal=ALICE)) == "unauthenticated")
    time.sleep(1.2)
    exp = StorageClient(f.socket, f.tokens["expired"])
    f.check("expired_credentials", code_of(exp.call("GET", "/v1/spaces", principal=ALICE)) == "credentials_expired")
    wrong_peer = StorageClient(f.socket, f.tokens["otherpeer"])
    f.check("token_from_wrong_peer_uid", code_of(wrong_peer.call("GET", "/v1/spaces", principal=ALICE)) == "unauthenticated")
    f.check("admin_cannot_delegate", code_of(f.ops.call("GET", "/v1/spaces", principal=ALICE)) == "client_not_permitted")
    f.check("delegate_cannot_admin", code_of(f.app.call("POST", f"/v1/principals/{BOB}/status/invalidate")) == "client_not_permitted")
    f.check("delegate_cannot_read_events", code_of(f.app.call("GET", "/v1/events")) == "client_not_permitted")
    f.check("principal_header_on_admin_route", code_of(f.ops.call("POST", f"/v1/principals/{BOB}/status/invalidate",
                                                                  principal=ALICE)) == "invalid_request")
    f.check("missing_principal", code_of(f.app.call("GET", "/v1/spaces")) == "invalid_request")
    f.check("malformed_principal", code_of(f.app.call("GET", "/v1/spaces", principal="ALICE")) == "invalid_request")
    f.check("unknown_principal", code_of(f.call(EVE, "GET", "/v1/spaces")) == "principal_not_active")
    f.check("disabled_principal", code_of(f.call(DAVE, "GET", "/v1/spaces")) == "principal_not_active")
    other = StorageClient(f.socket, f.tokens["otherapp"])
    f.check("principal_without_role_for_application", code_of(other.call("GET", "/v1/spaces", principal=ALICE)) == "application_not_permitted"
            and other.call("GET", "/v1/spaces", principal=FRANK).status == 200
            and code_of(f.call(FRANK, "GET", "/v1/spaces")) == "application_not_permitted")
    # Disable takes effect at refresh or explicit invalidation.
    f.cli("principal", "set", CAROL, "--status", "disabled", "--app", APP)
    f.check("invalidate_by_admin", f.ops.call("POST", f"/v1/principals/{CAROL}/status/invalidate").status == 200)
    f.check("disabled_after_invalidation", code_of(f.call(CAROL, "GET", "/v1/spaces")) == "principal_not_active"
)
    f.cli("principal", "set", CAROL, "--status", "active", "--app", APP)
    f.ops.call("POST", f"/v1/principals/{CAROL}/status/invalidate")
    # Rotation: the old token stops at once, the new one works without restart.
    old = f.tokens["app"]
    f.cli("api", "client", "rotate", "ri-acc-app")
    f.tokens["app"] = read_token_file(str(f.state / "storage/secrets/api-clients/ri-acc-app.token"))
    f.app = StorageClient(f.socket, f.tokens["app"], timeout=120)
    f.check("rotation", code_of(StorageClient(f.socket, old).call("GET", "/v1/spaces", principal=ALICE)) == "unauthenticated"
            and f.call(ALICE, "GET", "/v1/spaces").status == 200)
    # Health is unauthenticated (no data); every data route requires credentials.
    f.check("health_unauthenticated", anon.call("GET", "/v1/health").status == 200 and anon.call("GET", "/v1/ready").status == 200)


def scenario_peers(f: Fixture, socket_mode: str):
    sock = f.socket
    connect = ("import socket,sys\ns=socket.socket(socket.AF_UNIX)\ntry:\n s.connect('/s/api.sock')\nexcept OSError as e:\n"
               " print('connect_errno',e.errno);sys.exit()\ns.sendall(b'GET /v1/health HTTP/1.1\\r\\nHost: s\\r\\nConnection: close\\r\\n\\r\\n')\n"
               "d=b''\ntry:\n while True:\n  c=s.recv(4096)\n  if not c: break\n  d+=c\nexcept ConnectionResetError:\n print('reset');sys.exit()\nprint('received',len(d),d[:12])")
    out = f.probe("peer-other", connect, user=f"{STRANGER_UID}:{STRANGER_UID}", mounts=[f"{sock}:/s/api.sock"])
    if socket_mode == "0600":
        f.check("other_uid_socket_permission_denied", "connect_errno 13" in out, out=out)
    else:
        f.check("other_uid_closed_by_so_peercred", "received 0" in out or out == "reset", out=out,
                note="socket deliberately 0666 (acceptance only): the kernel lets it connect; SO_PEERCRED refuses it")
        f.check("so_peercred_refusal_logged", '"peer_uid": %d' % STRANGER_UID in f.logs())
        f.r.metrics.setdefault(f.name, {})["connections_refused_logged"] = f.logs().count("connection_refused")
        # A client registered at another uid: its own token works from that uid; a token
        # bound to a different uid does not, even with a valid value (token read from stdin).
        call = ("import socket,sys\ntok=sys.stdin.read().strip()\ns=socket.socket(socket.AF_UNIX);s.connect('/s/api.sock')\n"
                "s.sendall(('GET /v1/spaces HTTP/1.1\\r\\nHost: s\\r\\nAuthorization: Bearer '+tok+'\\r\\n"
                "X-Research-Principal: " + ALICE + "\\r\\nConnection: close\\r\\n\\r\\n').encode())\nprint(s.recv(64)[:12])")
        out = f.probe("peer-bound", call, user=f"{OTHER_UID}:{OTHER_UID}", mounts=[f"{sock}:/s/api.sock"],
                      stdin=f.tokens["otherpeer"])
        f.check("token_valid_from_its_bound_uid", "200" in out, out=out)
        out = f.probe("peer-stolen", call, user=f"{OTHER_UID}:{OTHER_UID}", mounts=[f"{sock}:/s/api.sock"],
                      stdin=f.tokens["app"])
        f.check("stolen_token_from_other_uid_refused", "401" in out, out=out)
    out = f.probe("runtime-dir", connect.replace("/s/api.sock", "/d/api.sock"), user=f"{STRANGER_UID}:{STRANGER_UID}",
                  mounts=[f"{Path(sock).parent}:/d"])
    f.check("other_uid_cannot_traverse_runtime_dir", "connect_errno 13" in out, out=out)
    # A research process at the data uid (D-57 dev: 1000) with the socket mounted: it connects,
    # but has no token, so every data route is refused. Production uses a distinct client uid.
    tok = ("import socket\ns=socket.socket(socket.AF_UNIX);s.connect('/s/api.sock')\n"
           "s.sendall(b'GET /v1/spaces HTTP/1.1\\r\\nHost: s\\r\\nX-Research-Principal: " + ALICE +
           "\\r\\nConnection: close\\r\\n\\r\\n')\nprint(s.recv(64)[:12])")
    out = f.probe("peer-datauid", tok, user=f"{os.geteuid()}:{os.getegid()}", mounts=[f"{sock}:/s/api.sock"])
    f.check("data_uid_without_token_refused", "401" in out, out=out)
    # An ordinary research container (no socket mount, default network) cannot reach the API or DB.
    reach = ("import socket\nfor host in ('%s-mongodb','%s-api','host.docker.internal','172.17.0.1','127.0.0.1'):\n"
             " try:\n  socket.create_connection((host,27017),2).close();print(host,'OPEN')\n"
             " except OSError as e:\n  print(host,'refused',type(e).__name__)\n"
             "import os;print('socket_visible',os.path.exists('/run/ri-storage/api.sock'))") % (f.project, f.project)
    out = f.probe("research", reach, user=f"{os.geteuid()}:{os.getegid()}", network="bridge")
    f.check("research_container_cannot_reach_db", "OPEN" not in out and "socket_visible False" in out, out=out)
    ip = subprocess.run(["docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
                         f"{f.project}-mongodb"], text=True, capture_output=True).stdout.strip()
    out = f.probe("research-ip", f"import socket\ntry:\n socket.create_connection(('{ip}',27017),3).close();print('OPEN')\n"
                  f"except OSError as e:\n print('refused',type(e).__name__)", user=f"{os.geteuid()}:{os.getegid()}", network="bridge")
    f.check("research_container_cannot_reach_db_ip", "OPEN" not in out, out=out)
    # The API's own credential cannot read anything but research_storage, and the API cannot
    # reach the host's shared MongoDB.
    code = ("from pymongo import MongoClient\nfrom pymongo.errors import PyMongoError\n"
            "pw=open('/run/secrets/mongodb-storage.password').read().strip()\n"
            "c=MongoClient(host='%s-mongodb',username='ri_storage',password=pw,authSource='research_storage',"
            "serverSelectionTimeoutMS=2000,directConnection=True)\n"
            "for name in ('spark_chat_v2','admin','jupyterhub'):\n"
            " try:\n  c[name].list_collection_names();print(name,'READABLE')\n except PyMongoError as e:\n  print(name,'denied',type(e).__name__)\n"
            "for host in ('host.docker.internal','172.17.0.1'):\n"
            " try:\n  MongoClient(host=host,port=27017,serverSelectionTimeoutMS=1500).admin.command('ping');print(host,'REACHED')\n"
            " except PyMongoError as e:\n  print(host,'unreachable',type(e).__name__)") % f.project
    r = subprocess.run(["docker", "exec", f"{f.project}-api", "python", "-c", code], text=True, capture_output=True)
    out = r.stdout + r.stderr
    f.check("storage_credential_confined", "READABLE" not in out and "REACHED" not in out and out.count("denied") == 3, out=out)


def scenario_concurrency(f: Fixture):
    A = f"personal:{ALICE}"
    proj = f.call(ALICE, "POST", "/v1/projects", json_body={"name": "Concurrency"}).json()["project_id"]
    results = []

    def add(p):
        results.append(f.members(ALICE, proj, (p, "member")).status)
    threads = [threading.Thread(target=add, args=(p,)) for p in MEMBERS]
    [t.start() for t in threads]
    [t.join() for t in threads]
    doc = f.call(ALICE, "GET", f"/v1/projects/{proj}").json()
    ok = sum(1 for s in results if s == 200)
    f.check("concurrent_membership_consistent", len(doc["members"]) - 1 == ok and doc["grants_version"] == 1 + ok
            and set(results) <= {200, 409}, statuses=sorted(set(results)), added=ok)
    # Concurrent identical share creation: exactly one grant, one event.
    f.op(ALICE, A, {"op": "mkdir", "path": fs_path("conc"), "parents": True})
    ids = []
    threads = [threading.Thread(target=lambda: ids.append(f.share(ALICE, "conc", CAROL).json().get("share_id")))
               for _ in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    f.check("concurrent_share_single_grant", len(set(ids)) == 1 and None not in ids, ids=len(set(ids)))
    # Concurrent revoke and read: after the revoke returns, no read succeeds.
    sid = ids[0]
    f.put(ALICE, A, "conc/f.txt", b"c")
    stop, after, straddling = threading.Event(), [], []
    revoked_at = []

    def reader():
        # Classify by when the request STARTED: one authorized before the revocation may
        # legitimately complete after it (D-66); none started after it may succeed.
        while not stop.is_set():
            started = time.monotonic()
            r = f.get(CAROL, A, "conc/f.txt")
            if revoked_at and started > revoked_at[0]:
                after.append(r.status)
            elif revoked_at:
                straddling.append(r.status)
    ts = [threading.Thread(target=reader) for _ in range(4)]
    [t.start() for t in ts]
    time.sleep(0.3)
    f.call(ALICE, "DELETE", f"/v1/shares/{sid}")
    revoked_at.append(time.monotonic())
    time.sleep(0.5)
    stop.set()
    [t.join() for t in ts]
    f.check("no_read_after_revocation_returned", after and set(after) == {404}, reads_after=len(after),
            statuses_after=sorted(set(after)), straddling_statuses={str(k): straddling.count(k) for k in set(straddling)})
    # Authorization-to-filesystem race: replace the shared folder while the recipient reads.
    f.op(ALICE, A, {"op": "mkdir", "path": fs_path("race"), "parents": True})
    f.put(ALICE, A, "race/f.txt", b"original")
    f.share(ALICE, "race", BOB)
    base = f.root / "users" / ALICE / "personal"
    seen, stop = [], threading.Event()

    def swapper():
        i = 0
        while not stop.is_set():
            os.rename(base / "race", base / f"race-{i}")
            (base / "race").mkdir(mode=0o700)
            (base / "race" / "f.txt").write_bytes(b"ATTACKER")
            os.rename(base / "race", base / f"evil-{i}")
            os.rename(base / f"race-{i}", base / "race")
            i += 1

    def racer():
        for _ in range(150):
            r = f.get(BOB, A, "race/f.txt")
            seen.append(r.body if r.status == 200 else r.status)
    st = threading.Thread(target=swapper)
    st.start()
    rs = [threading.Thread(target=racer) for _ in range(4)]
    [t.start() for t in rs]
    [t.join() for t in rs]
    stop.set()
    st.join()
    f.check("toctou_replacement_never_served", b"ATTACKER" not in seen and set(seen) <= {b"original", 404},
            outcomes={str(k): seen.count(k) for k in set(seen)})
    for p in base.glob("evil-*"):
        shutil.rmtree(p)


def scenario_failures(f: Fixture):
    A = f"personal:{ALICE}"
    # Metadata database unavailable: fail closed quickly, recover without restarting the API.
    subprocess.run(["docker", "stop", f"{f.project}-mongodb"], capture_output=True)
    t0 = time.monotonic()
    r = f.get(ALICE, A, "p4.txt")
    dt = time.monotonic() - t0
    ready = StorageClient(f.socket).call("GET", "/v1/ready")
    f.check("db_down_fails_closed", code_of(r) in ("metadata_unavailable", "principal_status_unavailable")
            and r.status == 503 and ready.status == 503, code=code_of(r), seconds=round(dt, 2))
    f.check("db_down_bounded_latency", dt < 10, seconds=round(dt, 2))
    subprocess.run(["docker", "start", f"{f.project}-mongodb"], capture_output=True)
    deadline, rec = time.monotonic() + 90, None
    while time.monotonic() < deadline:
        rec = f.get(ALICE, A, "p4.txt")
        if rec.status == 200:
            break
        time.sleep(1)
    f.check("db_recovery_without_restart", rec.status == 200)
    # Storage root unavailable (renamed away): fail closed; recovers when it returns.
    # The engine keeps its validated root handle until the periodic probe (10 s) retires it
    # (RI-3a storage service); detection latency is measured, not assumed to be zero.
    os.rename(f.root, f.base / "persistent.away")
    t0, r = time.monotonic(), None
    while time.monotonic() - t0 < 30:
        r = f.get(ALICE, A, "p4.txt")
        if r.status != 200:
            break
        time.sleep(0.25)
    detected = round(time.monotonic() - t0, 1)
    f.check("storage_down_fails_closed", r.status == 503 and code_of(r) in ("storage_unavailable", "invalid_configuration"),
            code=code_of(r), detected_after_s=detected)
    f.r.metrics.setdefault(f.name, {})["root_loss_detected_after_s"] = detected
    f.check("storage_down_ready_503", StorageClient(f.socket).call("GET", "/v1/ready").status == 503)
    os.rename(f.base / "persistent.away", f.root)
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        rec = f.get(ALICE, A, "p4.txt")
        if rec.status == 200:
            break
        time.sleep(1)
    f.check("storage_recovery", rec.status == 200, code=code_of(rec))
    # Crash and restart: everything persisted, no grants appear.
    shares_before = f.call(ALICE, "GET", "/v1/shares", query={"role": "owner"}).json()
    subprocess.run(["docker", "kill", f"{f.project}-api"], capture_output=True)
    ok, wall, _ = f.up()
    shares_after = f.call(ALICE, "GET", "/v1/shares", query={"role": "owner"}).json()
    f.check("restart_persistence", ok and shares_before == shares_after and f.get(ALICE, A, "p4.txt").status == 200,
            seconds=round(wall, 1))
    # Interrupted relay: the change is durable and enforced; events appear after reconciliation.
    ok, _, _ = f.up(RI_STORAGE_API_TEST_FAULTS="relay_disabled")
    proj = f.call(ALICE, "POST", "/v1/projects", json_body={"name": "Relay"}).json()["project_id"]
    f.members(ALICE, proj, (BOB, "member"))
    f.check("change_enforced_before_relay", f.put(BOB, f"project:{proj}", "b.txt").status == 201)
    cursor = f.events.call("GET", "/v1/events", query={"limit": "500"}).json()
    ids = {e["event_id"] for e in cursor["events"]}
    f.check("pending_events_not_published", not any(e.get("subject", {}).get("project_id") == proj for e in cursor["events"]))
    rec = f.cli("authz", "reconcile", check=False)
    rec_ok = isinstance(rec, dict) and rec.get("relayed", 0) >= 2 and rec["pending_after"]["count"] == 0
    f.check("reconcile_relays_pending", rec_ok, report={k: rec.get(k) for k in ("relayed", "pending_after", "problems")}
            if isinstance(rec, dict) else rec)
    again = f.cli("authz", "reconcile", check=False)
    f.check("reconcile_idempotent", isinstance(again, dict) and again.get("relayed") == 0)
    evs = f.events.call("GET", "/v1/events", query={"after": cursor["cursor"], "limit": "500"}).json()["events"]
    f.check("events_once_after_recovery", [e["type"] for e in evs].count("project.member_added") == 2
            and len({e["event_id"] for e in evs}) == len(evs) and not ids & {e["event_id"] for e in evs})
    # Principal-status source unavailable + stale mirror: fail closed.
    ok, _, _ = f.up(RI_STORAGE_API_STATUS_MAX_AGE="2")
    principals = f.state / "storage/api/config/principals.json"
    os.chmod(principals, 0o000)
    time.sleep(3)
    r = f.call(ALICE, "GET", "/v1/spaces")
    f.check("stale_status_source_unavailable_fails_closed", code_of(r) == "principal_status_unavailable", code=code_of(r))
    os.chmod(principals, 0o600)
    f.check("status_source_recovery", f.call(ALICE, "GET", "/v1/spaces").status == 200)
    ok, _, _ = f.up()
    f.check("restart_default_settings", ok)


def scenario_performance(f: Fixture):
    A = f"personal:{ALICE}"
    m = {}
    f.op(ALICE, A, {"op": "mkdir", "path": fs_path("perf/many"), "parents": True})
    f.put(ALICE, A, "perf/small.txt", b"s" * 4096)
    for i in range(1000):
        (f.root / "users" / ALICE / "personal" / "perf" / "many" / f"f{i:04d}").write_bytes(b"")
    for name, fn in (("metadata", lambda: f.meta(ALICE, A, "perf/small.txt")),
                     ("read_4k", lambda: f.get(ALICE, A, "perf/small.txt")),
                     ("list_1000", lambda: f.ls(ALICE, A, "perf/many")),
                     ("write_4k", lambda: f.put(ALICE, A, f"perf/w-{uuid.uuid4().hex[:8]}", b"w" * 4096))):
        walls, totals, authz = [], [], []
        for _ in range(100 if name != "list_1000" else 30):
            t0 = time.perf_counter()
            r = fn()
            walls.append((time.perf_counter() - t0) * 1000)
            totals.append(timing(r, "total"))
            authz.append(timing(r, "authz"))
        m[name] = {"client_wall": summary(walls), "server_total": summary([t for t in totals if t is not None]),
                   "authz": summary([a for a in authz if a is not None])}
    # Cached vs uncached principal status.
    uncached = []
    for _ in range(30):
        f.ops.call("POST", f"/v1/principals/{ALICE}/status/invalidate")
        r = f.meta(ALICE, A, "perf/small.txt")
        uncached.append(timing(r, "status"))
    m["principal_status_uncached"] = summary([u for u in uncached if u is not None])
    cached = [timing(f.meta(ALICE, A, "perf/small.txt"), "status") for _ in range(30)]
    m["principal_status_cached"] = summary([c for c in cached if c is not None])
    # Share-based access (owner check, share lookup, pin check)
    f.op(ALICE, A, {"op": "mkdir", "path": fs_path("perf/sh"), "parents": True})
    f.put(ALICE, A, "perf/sh/x.txt", b"x")
    f.share(ALICE, "perf/sh", BOB)
    sw = []
    for _ in range(100):
        r = f.meta(BOB, A, "perf/sh/x.txt")
        sw.append(timing(r, "total"))
    m["shared_metadata_server_total"] = summary(sw)
    # Concurrency: 16 clients x 50 metadata requests.
    errors, lat = [], []

    def worker():
        c = StorageClient(f.socket, f.tokens["app"])
        for _ in range(50):
            t0 = time.perf_counter()
            r = c.call("GET", f"/v1/spaces/{A}/metadata", principal=ALICE, query={"path": encode_path("perf/small.txt")})
            lat.append((time.perf_counter() - t0) * 1000)
            if r.status != 200:
                errors.append(r.status)
    t0 = time.perf_counter()
    ts = [threading.Thread(target=worker) for _ in range(16)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    el = time.perf_counter() - t0
    m["concurrent_16x50_metadata"] = {**summary(lat), "requests_per_s": round(800 / el, 1), "errors": len(errors)}
    f.check("concurrency_no_errors", not errors, errors=len(errors))
    # Large-file streaming overhead vs a direct read of the same file.
    size = f.large_mib << 20
    path = f.root / "users" / ALICE / "personal" / "perf" / "large.bin"
    with open(path, "wb") as fh:
        chunk = os.urandom(1 << 20)
        for _ in range(f.large_mib):
            fh.write(chunk)
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(path, 0o600)

    def drop_cache():
        fd = os.open(path, os.O_RDONLY)
        try:
            os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
        finally:
            os.close(fd)
    drop_cache()
    t0 = time.perf_counter()
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while data := fh.read(1 << 20):
            h.update(data)
    direct = time.perf_counter() - t0
    drop_cache()
    t0 = time.perf_counter()
    g = f.app.stream(f"/v1/spaces/{A}/content", principal=ALICE, query={"path": encode_path("perf/large.bin")})
    status, _ = next(g)
    h2, n = hashlib.sha256(), 0
    for c in g:
        h2.update(c)
        n += len(c)
    api = time.perf_counter() - t0
    f.check("large_stream_integrity", status == 200 and n == size and h.digest() == h2.digest())
    m["large_stream"] = {"mib": f.large_mib, "direct_read_mib_s": round(f.large_mib / direct, 1),
                         "api_stream_mib_s": round(f.large_mib / api, 1),
                         "note": "host page cache for the file dropped (POSIX_FADV_DONTNEED) before each read; NAS server cache not controlled"}
    # Resources
    stats = {}
    for name in (f"{f.project}-api", f"{f.project}-mongodb"):
        s = subprocess.run(["docker", "stats", "--no-stream", "--format", "{{json .}}", name], text=True,
                           capture_output=True).stdout
        if s.strip():
            d = json.loads(s)
            stats[name.rsplit("-", 1)[1]] = {"mem": d["MemUsage"], "cpu": d["CPUPerc"], "pids": d["PIDs"]}
    m["resources_after_load"] = stats
    f.r.metrics[f.name] = {**f.r.metrics.get(f.name, {}), **m}


def run_fixture(f: Fixture, results, args):
    try:
        f.setup()
        ok, wall, out = f.up()
        f.check("api_up_healthy", ok, out=out if not ok else None)
        if not ok:
            print(f.logs()[-3000:])
            return
        startup = [json.loads(l).get("startup_ms") for l in f.logs().splitlines() if '"event": "started"' in l]
        time.sleep(5)
        idle = {}
        for name in (f"{f.project}-api", f"{f.project}-mongodb"):
            s = json.loads(subprocess.run(["docker", "stats", "--no-stream", "--format", "{{json .}}", name],
                                          text=True, capture_output=True).stdout)
            idle[name.rsplit("-", 1)[1]] = {"mem": s["MemUsage"], "cpu": s["CPUPerc"], "pids": s["PIDs"]}
        results.metrics[f.name] = {"api_up_wall_s": round(wall, 2), "api_healthy_after_s": out.get("api_healthy_after_seconds"),
                                   "service_startup_ms": startup[-1] if startup else None, "idle": idle}
        h = StorageClient(f.socket).call("GET", "/v1/health").json()
        f.check("health_all_ok", h["status"] == "ok", health=h)
        sock = Path(f.socket)
        f.check("socket_private", oct(sock.stat().st_mode & 0o777) == "0o600" and oct(sock.parent.stat().st_mode & 0o777) == "0o700")
        insp = json.loads(subprocess.run(["docker", "inspect", f"{f.project}-api"], text=True, capture_output=True).stdout)[0]
        hc = insp["HostConfig"]
        f.check("container_confined", insp["Config"]["User"] == f"{os.geteuid()}:{os.getegid()}" and hc["ReadonlyRootfs"]
                and hc["CapDrop"] == ["ALL"] and not hc["PortBindings"] and list(insp["NetworkSettings"]["Networks"]) ==
                [f"{f.project}-db"] and not insp["NetworkSettings"]["Ports"],
                user=insp["Config"]["User"], networks=list(insp["NetworkSettings"]["Networks"]))
        scenario_authentication(f)
        scenario_functional(f)
        scenario_peers(f, "0600")
        scenario_concurrency(f)
        scenario_performance(f)
        scenario_failures(f)
        if f.name == "local":
            ok, _, _ = f.up(RI_STORAGE_API_SOCKET_MODE="0666")
            scenario_peers(f, "0666")
            f.up()
        r = f.cli("authz", "reconcile", check=False)
        f.check("final_reconcile_clean", isinstance(r, dict) and not r.get("problems") and r["pending_after"]["count"] == 0,
                report=r if not isinstance(r, dict) else {k: r[k] for k in ("problems", "pending_after", "counts")})
        results.metrics[f.name]["final_counts"] = r.get("counts") if isinstance(r, dict) else None
        Path(args.out, f"{f.name}-api-log-tail.jsonl").write_text("\n".join(f.logs().splitlines()[-400:]) + "\n")
    finally:
        if not args.keep:
            f.teardown()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--conf", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--fixtures", default="local,nas")
    ap.add_argument("--keep", action="store_true")
    args = ap.parse_args()
    conf = read_conf(args.conf)
    os.makedirs(args.out, exist_ok=True)
    run = time.strftime("%m%d%H%M")
    results = Results()
    started = time.time()
    for name in args.fixtures.split(","):
        if name == "local":
            f = Fixture("local", run, f"/var/tmp/ri-acc-ri3b/{run}/local", results)
            f.large_mib = int(conf.get("RI3A_LARGE_LOCAL_MIB", "1024"))
        else:
            mount = conf["RI3A_NAS_MOUNT"]
            if not os.path.ismount(mount):
                results.check("nas", "nas_mounted", False)
                continue
            nas = {"mount": mount, "fstype": conf["RI3A_NAS_FSTYPE"], "source": conf["RI3A_NAS_SOURCE"]}
            parent = Path(mount) / "ri-acc-ri3b"
            parent.mkdir(mode=0o700, exist_ok=True)
            f = Fixture("nas", run, parent / run, results, nas=nas)
            f.large_mib = int(conf.get("RI3A_LARGE_NAS_MIB", "512"))
        run_fixture(f, results, args)
        if name != "local" and not args.keep:
            try:
                (Path(conf["RI3A_NAS_MOUNT"]) / "ri-acc-ri3b").rmdir()
            except OSError:
                pass
    for leftover in (Path(f"/var/tmp/ri-acc-ri3b/{run}"), Path("/var/tmp/ri-acc-ri3b")):
        try:
            leftover.rmdir()  # only if empty
        except OSError:
            pass
    failed = [c for c in results.checks if not c["ok"]]
    doc = {"run": run, "seconds": round(time.time() - started), "checks": len(results.checks), "failed": len(failed),
           "results": results.checks, "metrics": results.metrics}
    Path(args.out, "api-acceptance.json").write_text(json.dumps(doc, indent=2, default=str) + "\n")
    print(json.dumps({"checks": len(results.checks), "failed": [c["check"] for c in failed], "seconds": doc["seconds"]}))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
