#!/usr/bin/env python3
"""RI-3d live acceptance: recoverable trash and resumable uploads through the real storage
API (container, Unix socket, dedicated MongoDB) on a disposable LOCAL root and a disposable
directory on the real NAS.

    python3 -I storage/scripts/ri3d_acceptance.py \
        --conf ~/.config/research-infra/ri3a-storage-acceptance.conf \
        --out ~/code/agent-reports/research-infra/RI-3d-evidence/acceptance

Infrastructure test: run explicitly, never from scripts/test.sh. Per fixture it creates only
/var/tmp/ri-acc-ri3d/<run>/ (local root and state) or <RI3A_NAS_MOUNT>/ri-acc-ri3d/<run>/
(NAS root), one Compose project ri-acc-ri3d-<run>-<fixture> (label
org.research-infra.env=acceptance), and removes them. It reuses the RI-3b/RI-3c harness.
Synthetic principals and data only; results carry no tokens.

Covers the essential workflows and refusals only: trash, list, restore (original folder,
conflict, keep both), purge; trashed items unreachable by path, reference and share, and
reachable again after restore; trash authorization (other principals, recipients, project
members); a large upload (above the 64 MiB single-request limit) in checksummed chunks with
the destination listing checked during the upload; an upload interrupted mid-chunk and
resumed (also across an API restart); checksum and offset refusals; upload authorization;
publication conflicts; cancellation; reconciliation clean at the end.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.dont_write_bytecode = True

import api_acceptance as base  # noqa: E402
import ref_acceptance as refs  # noqa: E402
from api_acceptance import ALICE, BOB, CAROL, MEMBERS, Results, code_of  # noqa: E402
from storage_client import encode_path, fs_path  # noqa: E402

A = f"personal:{ALICE}"
MiB = 1 << 20


class Fixture(refs.Fixture):
    def __init__(self, name, run, root_base, results, *, nas=None):
        super().__init__(name, run, root_base, results, nas=nas)
        self.project = f"ri-acc-ri3d-{run}-{name}"
        self.state = Path(f"/var/tmp/ri-acc-ri3d/{run}/{name}-state")
        self.env_file = self.state.parent / f"{name}.env"

    def names(self, pid, space, path=""):
        r = self.ls(pid, space, path)
        return sorted(e["name"].get("text", "") for e in r.json()["entries"]) if r.status == 200 else code_of(r)


def text(p):
    return p.get("text") if p else None


def scenario_trash(f: Fixture):
    c = f.app
    f.op(ALICE, A, {"op": "mkdir", "path": fs_path("docs/sub"), "parents": True})
    f.put(ALICE, A, "docs/report.txt", b"v1")
    f.put(ALICE, A, "docs/sub/deep.txt", b"deep")
    share = f.share(ALICE, "docs", BOB).json()
    fshare = f.share(ALICE, "docs/report.txt", CAROL).json()
    deep = f.mkref(ALICE, "docs/sub/deep.txt").json()
    f.check("setup_reads", f.get(BOB, A, "docs/report.txt").body == b"v1"
            and f.rcontent(CAROL, fshare["ref_id"]).body == b"v1" and f.rcontent(ALICE, deep["ref_id"]).body == b"deep")

    r = c.trash(ALICE, A, "docs")
    entry = r.json()
    f.check("trash_201_valid", r.status == 201 and refs.valid("trash-entry.schema.json", entry)
            and entry["state"] == "trashed" and len(entry["affected_refs"]) == 3, status=r.status)
    f.check("trashed_not_listed", f.names(ALICE, A) == [])
    slot = f.root / "users" / ALICE / "trash" / entry["trash_id"] / "docs"
    f.check("trashed_outside_space_on_disk", (slot / "report.txt").read_bytes() == b"v1"
            and not (f.home / "docs").exists())
    listed = c.list_trash(ALICE, A).json()["entries"]
    f.check("trash_listed", [e["trash_id"] for e in listed] == [entry["trash_id"]])
    f.check("recipient_path_unreachable", code_of(f.get(BOB, A, "docs/report.txt")) == "not_found")
    f.check("recipient_folder_ref_unreachable", code_of(f.rcontent(BOB, share["ref_id"], "report.txt")) == "not_found")
    f.check("recipient_file_ref_unreachable", code_of(f.rcontent(CAROL, fshare["ref_id"])) == "not_found")
    f.check("recipient_share_list_empty", f.call(BOB, "GET", "/v1/shares").json()["shares"] == [])
    f.check("owner_ref_reports_missing", code_of(f.rcontent(ALICE, deep["ref_id"])) == "reference_missing")
    shares = f.call(ALICE, "GET", "/v1/shares", query={"role": "owner"}).json()["shares"]
    f.check("shares_suspended_target_trashed", sorted(s["suspended_reason"] for s in shares if s["state"] == "suspended")
            == ["target_trashed", "target_trashed"])

    # authorization refusals
    for pid in (BOB, CAROL):
        f.check(f"other_cannot_list:{pid[:4]}", code_of(c.list_trash(pid, A)) == "not_found")
        f.check(f"other_cannot_restore:{pid[:4]}", code_of(c.restore(pid, entry["trash_id"])) == "not_found")
        f.check(f"other_cannot_purge:{pid[:4]}", code_of(c.purge(pid, entry["trash_id"])) == "not_found")
    f.put(ALICE, A, "top.txt", b"t")
    f.share(ALICE, "top.txt", BOB)
    f.check("stranger_cannot_trash", code_of(c.trash(CAROL, A, "top.txt")) == "not_found")
    f.check("recipient_cannot_trash", code_of(c.trash(BOB, A, "top.txt")) == "read_only_space")
    f.check("generated_not_trashable", code_of(c.trash(ALICE, f"generated:{ALICE}", "x")) in ("read_only_space",
                                                                                               "not_found"))

    # restore: conflict never overwrites, keep both, references and shares come back
    f.op(ALICE, A, {"op": "mkdir", "path": fs_path("docs")})
    f.put(ALICE, A, "docs/report.txt", b"impostor")
    r = c.restore(ALICE, entry["trash_id"])
    f.check("restore_conflict_409", code_of(r) == "trash_conflict" and f.get(ALICE, A, "docs/report.txt").body == b"impostor"
            and (slot / "report.txt").exists())
    f.check("impostor_not_shared", code_of(f.get(BOB, A, "docs/report.txt")) == "not_found")
    r = c.restore(ALICE, entry["trash_id"], on_conflict="keep_both")
    out = r.json()
    f.check("restore_keep_both", r.status == 200 and text(out["entry"]["restored_path"]) == "docs 2"
            and refs.valid("trash-entry.schema.json", out["entry"]) and len(out["resumed_shares"]) == 2, body=out)
    f.check("restored_reachable_owner_ref", f.rcontent(ALICE, deep["ref_id"]).body == b"deep")
    f.check("restored_reachable_recipients", f.get(BOB, A, "docs 2/report.txt").body == b"v1"
            and f.rcontent(CAROL, fshare["ref_id"]).body == b"v1"
            and f.rcontent(BOB, share["ref_id"], "sub/deep.txt").body == b"deep")
    f.check("trash_empty_after_restore", c.list_trash(ALICE, A).json()["entries"] == [] and not slot.parent.exists())

    # restore into its original folder after the folder itself was removed
    e1 = c.trash(ALICE, A, "docs 2/sub/deep.txt").json()
    e2 = c.trash(ALICE, A, "docs 2").json()
    r = c.restore(ALICE, e1["trash_id"])
    f.check("restore_recreates_folder", r.status == 200 and f.get(ALICE, A, "docs 2/sub/deep.txt").body == b"deep")
    f.check("restore_folder_conflict", code_of(c.restore(ALICE, e2["trash_id"])) == "trash_conflict")

    # purge
    f.check("purge_200", c.purge(ALICE, e2["trash_id"]).json()["state"] == "purged"
            and not (f.root / "users" / ALICE / "trash" / e2["trash_id"]).exists())
    f.check("purged_not_restorable", code_of(c.restore(ALICE, e2["trash_id"])) == "not_found")
    ref = f.rget(ALICE, share["ref_id"])
    f.check("purged_refs_missing", code_of(ref) == "reference_missing"
            and code_of(f.rcontent(BOB, share["ref_id"], "report.txt")) == "not_found")

    # project roles
    p = f.call(ALICE, "POST", "/v1/projects", json_body={"name": "ri3d"}).json()
    f.members(ALICE, p["project_id"], (BOB, "member"))
    f.put(BOB, p["space_id"], "data.csv", b"1,2")
    e = c.trash(BOB, p["space_id"], "data.csv").json()
    f.check("project_member_trash_and_list", [x["trash_id"] for x in c.list_trash(ALICE, p["space_id"]).json()["entries"]]
            == [e["trash_id"]] and code_of(c.list_trash(CAROL, p["space_id"])) == "not_found")
    f.check("project_member_cannot_purge", code_of(c.purge(BOB, e["trash_id"])) == "access_denied")
    f.check("project_member_restores", c.restore(BOB, e["trash_id"]).status == 200
            and f.get(ALICE, p["space_id"], "data.csv").body == b"1,2")
    types = f.event_types()
    f.check("trash_events", all(t in types for t in ("item.trashed", "item.restored", "item.purged", "share.resumed")))


def raw_patch_interrupted(f: Fixture, upload_id: str, offset: int, declared: int, sent: bytes):
    """PATCH that declares ``declared`` bytes, sends ``sent`` and closes the connection."""
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.connect(f.socket)
    head = (f"PATCH /v1/uploads/{upload_id} HTTP/1.1\r\nHost: storage\r\nAuthorization: Bearer {f.tokens['app']}\r\n"
            f"X-Research-Principal: {ALICE}\r\nContent-Type: application/offset+octet-stream\r\n"
            f"Upload-Offset: {offset}\r\nContent-Length: {declared}\r\n\r\n").encode()
    sock.sendall(head + sent)
    time.sleep(0.5)
    sock.close()


def scenario_uploads(f: Fixture):
    c = f.app
    f.op(ALICE, A, {"op": "mkdir", "path": fs_path("in"), "parents": True})
    size = (160 if f.name == "local" else 96) * MiB + 12345      # above the 64 MiB single-request limit
    payload = os.urandom(4 * MiB) * (size // (4 * MiB)) + os.urandom(size % (4 * MiB))
    digest = hashlib.sha256(payload).hexdigest()
    mem = []

    def api_mem():
        r = subprocess.run(["docker", "stats", "--no-stream", "--format", "{{.MemUsage}}", f"{f.project}-api"],
                           text=True, capture_output=True)
        mem.append(r.stdout.split("/")[0].strip())

    api_mem()
    r = c.create_upload(ALICE, A, "in", "big.bin", size, sha256=digest)
    doc = r.json()
    f.check("upload_create_201_valid", r.status == 201 and refs.valid("upload.schema.json", doc)
            and r.headers.get("upload-offset") == "0", status=r.status)
    uid = doc["upload_id"]
    staged = f.root / "users" / ALICE / "uploads" / uid
    t0 = time.monotonic()
    stream = io.BytesIO(payload)
    first = c.append_upload(ALICE, uid, 0, payload[:16 * MiB])
    f.check("upload_first_chunk", first.status == 200 and first.json()["offset"] == 16 * MiB)
    f.check("incomplete_upload_not_listed", f.names(ALICE, A, "in") == [] and staged.stat().st_size == 16 * MiB)
    f.check("incomplete_upload_not_readable", code_of(f.get(ALICE, A, "in/big.bin")) == "not_found")
    f.check("upload_status_other_principal_404", code_of(c.upload_status(BOB, uid)) == "not_found"
            and code_of(c.append_upload(BOB, uid, 16 * MiB, b"x")) == "not_found")
    f.check("upload_offset_mismatch_409", code_of(c.append_upload(ALICE, uid, 0, b"x")) == "offset_mismatch")
    bad = c.call("PATCH", f"/v1/uploads/{uid}", principal=ALICE, body=payload[16 * MiB:17 * MiB],
                 headers={"Content-Type": "application/offset+octet-stream", "Upload-Offset": str(16 * MiB),
                          "Upload-Checksum": "sha256 " + "A" * 43 + "="})
    f.check("upload_checksum_mismatch_keeps_nothing", code_of(bad) == "checksum_mismatch"
            and c.upload_status(ALICE, uid).json()["offset"] == 16 * MiB and staged.stat().st_size == 16 * MiB)
    # interrupted mid-chunk (client disconnect): the bytes received are kept, then resume
    raw_patch_interrupted(f, uid, 16 * MiB, 32 * MiB, payload[16 * MiB:16 * MiB + 5 * MiB])
    time.sleep(1.0)
    after = c.upload_status(ALICE, uid).json()["offset"]
    f.check("interrupted_patch_keeps_received_bytes", 16 * MiB < after <= 21 * MiB, offset=after)
    api_mem()
    # restart the API mid-upload; the upload resumes from the recorded offset
    f.down()
    ok, _, _ = f.up()
    f.check("api_restart_mid_upload", ok and c.upload_status(ALICE, uid).json()["offset"] == after)
    r = c.upload_file(ALICE, A, "in", "big.bin", stream, size, chunk=16 * MiB, upload_id=uid)
    elapsed = time.monotonic() - t0
    api_mem()
    out = r.json()
    f.check("upload_published", r.status == 200 and out["state"] == "published"
            and text(out["published_path"]) == "in/big.bin" and refs.valid("upload.schema.json", out), body=out)
    got = hashlib.sha256()
    for item in c.stream(f"/v1/spaces/{A}/content", principal=ALICE, query={"path": encode_path("in/big.bin")}):
        if isinstance(item, bytes):
            got.update(item)
    f.check("upload_content_matches", got.hexdigest() == digest and not staged.exists())
    f.check("upload_not_in_open_list", c.call("GET", "/v1/uploads", principal=ALICE).json()["uploads"] == [])
    f.r.metrics[f.name] = {**f.r.metrics.get(f.name, {}), "upload_bytes": size, "upload_seconds": round(elapsed, 1),
                           "api_mem_samples": mem}

    # publication conflicts never overwrite
    small = io.BytesIO(b"second")
    r = c.upload_file(ALICE, A, "in", "big.bin", small, 6)
    f.check("publish_conflict_409", code_of(r) == "already_exists")
    pending = c.call("GET", "/v1/uploads", principal=ALICE).json()["uploads"]
    f.check("conflicted_upload_stays_complete", len(pending) == 1 and pending[0]["state"] == "complete")
    r = c.complete_upload(ALICE, pending[0]["upload_id"], on_conflict="keep_both")
    f.check("publish_keep_both", text(r.json().get("published_path")) == "in/big 2.bin"
            and f.get(ALICE, A, "in/big 2.bin").body == b"second")

    # authorization of destinations
    f.share(ALICE, "in", BOB)
    f.check("upload_into_shared_folder_refused", code_of(c.create_upload(BOB, A, "in", "x", 1)) == "read_only_space")
    f.check("upload_into_other_personal_refused", code_of(c.create_upload(CAROL, A, "in", "x", 1)) == "not_found")
    f.check("upload_into_generated_refused",
            code_of(c.create_upload(ALICE, f"generated:{ALICE}", "", "x", 1)) == "read_only_space")
    f.check("upload_name_must_be_one_component", code_of(c.create_upload(ALICE, A, "in", "a/b", 1)) == "invalid_request")

    # cancellation removes the staged bytes
    doc = c.create_upload(ALICE, A, "in", "c.bin", 10).json()
    c.append_upload(ALICE, doc["upload_id"], 0, b"12345")
    gone = f.root / "users" / ALICE / "uploads" / doc["upload_id"]
    r = c.cancel_upload(ALICE, doc["upload_id"])
    f.check("cancel_removes_staging", r.json()["state"] == "cancelled" and not gone.exists())
    f.check("cancelled_upload_410", c.append_upload(ALICE, doc["upload_id"], 5, b"67890").status == 410)
    f.check("upload_staging_area_empty", list((f.root / "users" / ALICE / "uploads").iterdir()) == [])


def run_fixture(f: Fixture, results, args):
    try:
        f.setup()
        ok, wall, out = f.up()
        f.check("api_up_healthy", ok, out=out if not ok else None)
        if not ok:
            print(f.logs()[-3000:])
            return
        for pid in (ALICE, BOB, CAROL, *MEMBERS[:1]):
            f.call(pid, "POST", "/v1/spaces/provision")
        for name, fn in (("trash", scenario_trash), ("uploads", scenario_uploads)):
            try:
                fn(f)
            except Exception as exc:  # noqa: BLE001 - recorded as a failed check, the run continues
                f.check(f"scenario_{name}_completed", False, error=f"{type(exc).__name__}: {exc}"[:500])
        r = f.cli("authz", "reconcile", check=False)
        f.check("final_reconcile_clean", isinstance(r, dict) and not r.get("problems") and r["pending_after"]["count"] == 0
                and not r.get("trash_in_progress"), report={k: r.get(k) for k in ("problems", "pending_after", "counts",
                                                                                   "trash_in_progress")}
                if isinstance(r, dict) else r)
        Path(args.out, f"{f.name}-ri3d-api-log-tail.jsonl").write_text("\n".join(f.logs().splitlines()[-300:]) + "\n")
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
    conf = base.read_conf(args.conf)
    os.makedirs(args.out, exist_ok=True)
    run = time.strftime("%m%d%H%M")
    results = Results()
    started = time.time()
    for name in args.fixtures.split(","):
        if name == "local":
            f = Fixture("local", run, f"/var/tmp/ri-acc-ri3d/{run}/local", results)
        else:
            mount = conf["RI3A_NAS_MOUNT"]
            if not os.path.ismount(mount):
                results.check("nas", "nas_mounted", False)
                continue
            nas = {"mount": mount, "fstype": conf["RI3A_NAS_FSTYPE"], "source": conf["RI3A_NAS_SOURCE"]}
            parent = Path(mount) / "ri-acc-ri3d"
            parent.mkdir(mode=0o700, exist_ok=True)
            f = Fixture("nas", run, parent / f"api-{run}", results, nas=nas)
        run_fixture(f, results, args)
        if name != "local" and not args.keep:
            try:
                (Path(conf["RI3A_NAS_MOUNT"]) / "ri-acc-ri3d").rmdir()
            except OSError:
                pass
    for leftover in (Path(f"/var/tmp/ri-acc-ri3d/{run}"), Path("/var/tmp/ri-acc-ri3d")):
        try:
            leftover.rmdir()
        except OSError:
            pass
    failed = [c for c in results.checks if not c["ok"]]
    doc = {"run": run, "seconds": round(time.time() - started), "checks": len(results.checks), "failed": len(failed),
           "results": results.checks, "metrics": results.metrics}
    Path(args.out, "ri3d-acceptance.json").write_text(json.dumps(doc, indent=2, default=str) + "\n")
    print(json.dumps({"checks": len(results.checks), "failed": [c["check"] for c in failed], "seconds": doc["seconds"]}))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
