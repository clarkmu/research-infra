#!/usr/bin/env python3
"""RI-3c live acceptance: stable references through the real storage API (container, Unix
socket, dedicated MongoDB) on a disposable LOCAL root and a disposable directory on the
real NAS.

    python3 -I storage/scripts/ref_acceptance.py \
        --conf ~/.config/research-infra/ri3a-storage-acceptance.conf \
        --out ~/code/agent-reports/research-infra/RI-3c-evidence/ref-acceptance

Infrastructure test: run explicitly, never from scripts/test.sh. Per fixture it creates only
/var/tmp/ri-acc-ri3c/<run>/ (local root and state) or <RI3A_NAS_MOUNT>/ri-acc-ri3c/<run>/
(NAS root), one Compose project ri-acc-ri3c-<run>-<fixture> (label
org.research-infra.env=acceptance), and removes them. It reuses the RI-3b harness
(api_acceptance.Fixture). Synthetic principals and data only; results carry no tokens.

Covers: positive and negative reference lifecycles over HTTP; ref-bound sharing; owner
re-confirmation; the spike F1-F8 scenarios re-run against the service; concurrent
replacement and rename stress (no byte of another object is ever served); concurrent
creation and resolution (one reference, one recorded relocation); API restart persistence;
reconciliation with --verify-refs; the scoped pinned-share discard procedure; the outbox
in-flight sequence fix against the real MongoDB; latency of resolution paths.
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.dont_write_bytecode = True

import api_acceptance as base  # noqa: E402
from api_acceptance import ALICE, BOB, CAROL, MSG, Results, code_of, pct, summary  # noqa: E402,F401
from storage_client import encode_path, fs_path  # noqa: E402

sys.path.insert(0, str(base.REPO / "scripts"))
import validate_contracts as vc  # noqa: E402

A = f"personal:{ALICE}"
SCHEMAS = vc.load_schemas()


class Fixture(base.Fixture):
    def __init__(self, name, run, root_base, results, *, nas=None):
        super().__init__(name, run, root_base, results, nas=nas)
        self.project = f"ri-acc-ri3c-{run}-{name}"
        self.state = Path(f"/var/tmp/ri-acc-ri3c/{run}/{name}-state")
        self.env_file = self.state.parent / f"{name}.env"

    # -- reference helpers ----------------------------------------------------------------------
    def mkref(self, pid, path, space=None):
        return self.call(pid, "POST", "/v1/refs", json_body={"space_id": space or A, "path": fs_path(path)})

    def rget(self, pid, ref_id):
        return self.call(pid, "GET", f"/v1/refs/{ref_id}")

    def rcontent(self, pid, ref_id, sub=None):
        return self.call(pid, "GET", f"/v1/refs/{ref_id}/content", query={"path": encode_path(sub)} if sub else None)

    def rentries(self, pid, ref_id, sub=None):
        return self.call(pid, "GET", f"/v1/refs/{ref_id}/entries", query={"path": encode_path(sub)} if sub else None)

    def rmeta(self, pid, ref_id, sub=None):
        return self.call(pid, "GET", f"/v1/refs/{ref_id}/metadata", query={"path": encode_path(sub)} if sub else None)

    def reconfirm(self, pid, ref_id, identity, resume=False):
        return self.call(pid, "POST", f"/v1/refs/{ref_id}/reconfirm",
                         json_body={"expected_identity": identity, "resume_shares": resume})

    def share_ref(self, owner, ref_id, recipient):
        return self.call(owner, "POST", "/v1/shares", json_body={"ref_id": ref_id, "recipient_principal_id": recipient})

    def identity(self, pid, space, path):
        return self.meta(pid, space, path).json()["physical_identity"]

    @property
    def home(self) -> Path:
        return self.root / "users" / ALICE / "personal"

    def event_types(self, after=0):
        out = []
        while True:
            r = self.events.call("GET", "/v1/events", query={"after": str(after), "limit": "500"}).json()
            out += [e["type"] for e in r["events"]]
            if not r["events"]:
                return out
            after = int(r["cursor"])


def valid(schema, doc) -> bool:
    return vc.validator_for(schema, SCHEMAS).is_valid(doc)


def editor_save(path: Path, data: bytes):
    tmp = path.with_name(path.name + ".swp")
    tmp.write_bytes(data)
    os.chmod(tmp, 0o600)
    os.rename(tmp, path)


# --------------------------------------------------------------------------- scenarios ---
def scenario_lifecycle(f: Fixture):
    f.op(ALICE, A, {"op": "mkdir", "path": fs_path("lab/sub"), "parents": True})
    f.put(ALICE, A, "lab/report.csv", b"ORIGINAL report v1\n")
    f.put(ALICE, A, "lab/sub/deep.txt", b"deep")
    r = f.mkref(ALICE, "lab/report.csv")
    ref = r.json()
    f.check("ref_created", r.status == 201 and ref["ref_id"].startswith("f_") and ref["state"] == "active")
    f.check("ref_contract_valid", valid("file-ref.schema.json", ref))
    again = f.mkref(ALICE, "lab/report.csv")
    f.check("ref_create_idempotent", again.status == 200 and again.json()["ref_id"] == ref["ref_id"])
    g = f.rget(ALICE, ref["ref_id"]).json()
    f.check("ref_resolves_verified", g["ref"]["last_path"]["text"] == "lab/report.csv" and g["access"] == "write"
            and g["item"]["physical_identity"] == ref["identity"])
    f.check("ref_content", f.rcontent(ALICE, ref["ref_id"]).body == b"ORIGINAL report v1\n")
    # API rename of a parent: recorded immediately (via api)
    f.op(ALICE, A, {"op": "rename", "path": fs_path("lab"), "target_path": fs_path("lab2")})
    g = f.rget(ALICE, ref["ref_id"]).json()["ref"]
    f.check("api_rename_updates_ref", g["last_path"]["text"] == "lab2/report.csv"
            and g["transitions"][-1]["via"] == "api")
    # native rename and move: followed by handle (spike F4/F7)
    os.rename(f.home / "lab2", f.home / "lab")
    os.makedirs(f.home / "lab" / "x" / "y")
    os.rename(f.home / "lab" / "report.csv", f.home / "lab" / "x" / "y" / "moved.csv")
    g = f.rget(ALICE, ref["ref_id"]).json()["ref"]
    f.check("native_move_followed", g["last_path"]["text"] == "lab/x/y/moved.csv"
            and g["transitions"][-1]["kind"] == "relocated" and g["transitions"][-1]["via"] == "resolution")
    f.check("ref_relocated_event", "ref.relocated" in f.event_types())
    # in-place edit keeps the reference (F6)
    with open(f.home / "lab" / "x" / "y" / "moved.csv", "r+b") as fh:
        fh.truncate(0)
        fh.write(b"edited in place\n")
    f.check("in_place_edit_kept", f.rcontent(ALICE, ref["ref_id"]).body == b"edited in place\n")
    # directory reference: entries, metadata and content beneath it
    d = f.mkref(ALICE, "lab/sub").json()
    f.check("dir_ref_entries", [e["name"]["text"] for e in f.rentries(ALICE, d["ref_id"]).json()["entries"]] == ["deep.txt"])
    f.check("dir_ref_content_beneath", f.rcontent(ALICE, d["ref_id"], "deep.txt").body == b"deep")
    f.check("dir_ref_meta_beneath", f.rmeta(ALICE, d["ref_id"], "deep.txt").json()["path"]["text"] == "lab/sub/deep.txt")
    for bad in ("../x/y/moved.csv", "/etc/passwd", "a/../../b"):
        c = code_of(f.rcontent(ALICE, d["ref_id"], bad))
        f.check(f"dir_ref_escape_refused:{bad}", c in ("invalid_path", "invalid_request"), code=c)
    # replacement: suspended, sticky, the new object never served
    editor_save(f.home / "lab" / "x" / "y" / "moved.csv", b"REPLACEMENT different data\n")
    r = f.rcontent(ALICE, ref["ref_id"])
    f.check("replacement_suspends_owner_409", r.status == 409 and code_of(r) == "reference_suspended"
            and b"REPLACEMENT" not in r.body)
    st = f.rget(ALICE, ref["ref_id"])
    f.check("suspended_sticky", code_of(st) == "reference_suspended")
    new = f.identity(ALICE, A, "lab/x/y/moved.csv")
    wrong = f.reconfirm(ALICE, ref["ref_id"], ref["identity"])
    f.check("reconfirm_wrong_identity_409", code_of(wrong) == "identity_mismatch")
    ok = f.reconfirm(ALICE, ref["ref_id"], new)
    f.check("reconfirm_binds_new_object", ok.status == 200 and ok.json()["ref"]["state"] == "active"
            and f.rcontent(ALICE, ref["ref_id"]).body == b"REPLACEMENT different data\n")
    # deletion: missing (owner sees the reason, with the standard family message)
    os.unlink(f.home / "lab" / "x" / "y" / "moved.csv")
    r = f.rget(ALICE, ref["ref_id"])
    f.check("deleted_is_reference_missing_404", r.status == 404 and code_of(r) == "reference_missing")
    (f.home / "lab" / "x" / "y" / "moved.csv").write_bytes(b"later")
    f.check("missing_sticky", code_of(f.rget(ALICE, ref["ref_id"])) == "reference_missing")
    # move to another space through the API: moved_out
    p = f.call(ALICE, "POST", "/v1/projects", json_body={"name": "ri3c-moveout"}).json()
    dref = f.mkref(ALICE, "lab/sub").json()
    f.op(ALICE, A, {"op": "move", "path": fs_path("lab/sub"), "target_path": fs_path("sub"),
                    "target_space_id": f"project:{p['project_id']}"})
    r = f.rget(ALICE, dref["ref_id"])
    f.check("move_to_project_moved_out", code_of(r) == "reference_missing")
    # malformed and unknown ids
    f.check("malformed_ref_id_400", code_of(f.rget(ALICE, "f_XYZ")) == "invalid_request")
    f.check("unknown_ref_404", code_of(f.rget(ALICE, "f_" + "0" * 20)) == "not_found")
    f.check("space_root_not_referenced", code_of(f.call(ALICE, "POST", "/v1/refs", json_body={
        "space_id": A, "path": {"raw": ""}})) in ("invalid_request", "invalid_path"))
    os.symlink("/etc", f.home / "etc-link")
    f.check("symlink_not_referenced", code_of(f.mkref(ALICE, "etc-link")) in ("unsupported_item", "invalid_path"))


def scenario_sharing(f: Fixture):
    f.op(ALICE, A, {"op": "mkdir", "path": fs_path("shared/inner"), "parents": True})
    f.put(ALICE, A, "shared/inner/data.txt", b"shared bytes")
    f.put(ALICE, A, "shared/inside.csv", b"INSIDE v1\n")
    f.put(ALICE, A, "single.csv", b"ORIGINAL single\n")
    folder = f.share(ALICE, "shared", BOB).json()
    single = f.share(ALICE, "single.csv", CAROL).json()
    f.check("share_ref_binding", folder["identity_binding"] == "ref" and valid("share-grant.schema.json", folder))
    by_ref = f.share_ref(ALICE, single["ref_id"], BOB)
    f.check("share_by_ref_id", by_ref.status == 201 and by_ref.json()["ref_id"] == single["ref_id"])
    f.check("share_by_ref_idempotent", f.share_ref(ALICE, single["ref_id"], BOB).status == 200)
    # recipients
    f.check("recipient_reads_via_ref", f.rcontent(BOB, folder["ref_id"], "inner/data.txt").body == b"shared bytes")
    g = f.rget(BOB, folder["ref_id"]).json()
    f.check("recipient_view_reduced", g["access"] == "read" and "transitions" not in g["ref"]
            and "created_by" not in g["ref"])
    f.check("recipient_list_with_refs", folder["ref_id"] in f.call(BOB, "GET", "/v1/shares").json()["refs"])
    # F1
    f.check("F1_ref_and_single_share_resolve_original", f.rcontent(CAROL, single["ref_id"]).body == b"ORIGINAL single\n"
            and f.get(CAROL, A, "single.csv").body == b"ORIGINAL single\n")
    # F2 + F4: owner's reference after an external rename and a new file at the old path
    oref = f.mkref(ALICE, "shared/inside.csv").json()
    os.rename(f.home / "single.csv", f.home / "single-renamed.csv")
    (f.home / "single.csv").write_bytes(b"REPLACEMENT different data\n")
    f.check("F2_owner_ref_never_resolves_replacement",
            f.rcontent(ALICE, single["ref_id"]).body == b"ORIGINAL single\n")
    f.check("F4_renamed_found_by_handle",
            f.rget(ALICE, single["ref_id"]).json()["ref"]["last_path"]["text"] == "single-renamed.csv")
    # F3: the single-file share never transfers to the replacement
    f.check("F3_single_share_not_transferred", f.get(CAROL, A, "single.csv").status == 404
            and f.rcontent(CAROL, single["ref_id"]).body == b"ORIGINAL single\n"
            and f.get(CAROL, A, "single-renamed.csv").body == b"ORIGINAL single\n")
    # F7: an item moved within the shared folder, through the recipient's own item reference
    item = f.mkref(BOB, "shared/inside.csv", space=A).json()
    f.check("recipient_item_ref_created", item.get("ref_id") == oref["ref_id"] and "transitions" not in item)
    os.rename(f.home / "shared" / "inside.csv", f.home / "shared" / "inner" / "inside.csv")
    f.check("F7_move_within_shared_folder_followed", f.rcontent(BOB, item["ref_id"]).body == b"INSIDE v1\n")
    # F8: moved out of the folder and a new file at the old path
    os.rename(f.home / "shared" / "inner" / "inside.csv", f.home / "outside.csv")
    (f.home / "shared" / "inner" / "inside.csv").write_bytes(b"NEW unrelated file\n")
    r = f.rcontent(BOB, item["ref_id"])
    f.check("F8_moved_out_never_opens_new_file", r.status == 404 and b"NEW" not in r.body
            and r.error["message"] == MSG, code=code_of(r))
    f.check("F8_owner_ref_followed", f.rcontent(ALICE, item["ref_id"]).body == b"INSIDE v1\n")
    # F6 + reconfirmation with resumption
    editor_save(f.home / "single-renamed.csv", b"edited by vim\n")
    r = f.rcontent(CAROL, single["ref_id"])
    f.check("F6_editor_save_suspends_recipient_409", code_of(r) == "reference_suspended" and b"vim" not in r.body)
    f.check("F6_path_form_404", code_of(f.get(CAROL, A, "single-renamed.csv")) == "not_found")
    sh = f.call(ALICE, "GET", f"/v1/shares/{single['share_id']}").json()
    f.check("share_suspended_identity_mismatch", sh["state"] == "suspended"
            and sh["suspended_reason"] == "target_identity_mismatch")
    f.call(ALICE, "DELETE", f"/v1/shares/{by_ref.json()['share_id']}")
    f.check("revoked_recipient_403_access_revoked", code_of(f.rcontent(BOB, single["ref_id"])) == "access_revoked")
    c = code_of(f.reconfirm(CAROL, single["ref_id"], f.identity(ALICE, A, "single-renamed.csv")))
    f.check("recipient_cannot_reconfirm", c in ("access_denied", "reference_suspended"), code=c)
    rc = f.reconfirm(ALICE, single["ref_id"], f.identity(ALICE, A, "single-renamed.csv"), resume=True).json()
    f.check("reconfirm_resumes_suspended_only", rc["resumed_shares"] == [single["share_id"]]
            and f.rcontent(CAROL, single["ref_id"]).body == b"edited by vim\n"
            and code_of(f.rcontent(BOB, single["ref_id"])) == "access_revoked")
    # F5: deletion: recipients learn nothing beyond "not available"
    os.unlink(f.home / "single-renamed.csv")
    r = f.rcontent(CAROL, single["ref_id"])
    f.check("F5_deleted_recipient_404_standard_message", r.status == 404 and code_of(r) == "not_found"
            and r.error["message"] == MSG)
    f.check("F5_owner_reference_missing", code_of(f.rget(ALICE, single["ref_id"])) == "reference_missing")
    f.check("deleted_share_suspended_target_missing",
            f.call(ALICE, "GET", f"/v1/shares/{single['share_id']}").json()["suspended_reason"] == "target_missing")
    # unrelated principal: nothing on any route
    codes = {code_of(f.rget(CAROL, folder["ref_id"])), code_of(f.rcontent(CAROL, folder["ref_id"], "inner/data.txt")),
             code_of(f.rentries(CAROL, folder["ref_id"])), code_of(f.rmeta(CAROL, folder["ref_id"]))}
    f.check("unrelated_principal_not_found_everywhere", codes == {"not_found"}, codes=sorted(map(str, codes)))
    f.check("recipient_cannot_reshare_ref", code_of(f.share_ref(BOB, folder["ref_id"], CAROL))
            in ("not_found", "access_denied"))
    # copy through a reference carries no grant
    r = f.call(BOB, "POST", f"/v1/refs/{folder['ref_id']}/operations", json_body={
        "op": "copy", "path": fs_path("inner/data.txt"), "target_space_id": f"personal:{BOB}",
        "target_path": fs_path("copied.txt")})
    f.check("copy_via_ref_independent", r.status == 200 and f.get(BOB, f"personal:{BOB}", "copied.txt").body ==
            b"shared bytes" and f.call(BOB, "GET", "/v1/shares", query={"role": "owner"}).json()["shares"] == [])
    # native rename of the shared folder: path-addressed recipient requests follow too
    os.rename(f.home / "shared", f.home / "shared-renamed")
    f.check("recipient_path_after_native_rename", f.get(BOB, A, "shared-renamed/inner/data.txt").body == b"shared bytes"
            and code_of(f.get(BOB, A, "shared/inner/data.txt")) == "not_found")
    f.check("events_ref_types", {"ref.created", "ref.relocated", "ref.suspended", "ref.missing", "ref.reconfirmed",
                                 "share.resumed", "share.suspended"} <= set(f.event_types()))


def scenario_stress(f: Fixture):
    """Concurrent replacement and rename while recipients read through references and paths:
    no byte of any other object is ever served."""
    f.op(ALICE, A, {"op": "mkdir", "path": fs_path("race"), "parents": True})
    f.put(ALICE, A, "race/f.txt", b"original")
    share = f.share(ALICE, "race", BOB).json()
    fref = f.mkref(ALICE, "race/f.txt").json()
    fshare = f.share_ref(ALICE, fref["ref_id"], CAROL).json()
    seen, stop, swaps, lat = [], threading.Event(), [0], []

    def swapper():
        # bounded and self-cleaning: the space never accumulates planted directories
        i = 0
        while not stop.is_set() and i < 20000:
            os.rename(f.home / "race", f.home / f"race-{i}")
            (f.home / "race").mkdir(mode=0o700)
            (f.home / "race" / "f.txt").write_bytes(b"ATTACKER")
            os.rename(f.home / "race", f.home / f"evil-{i}")
            os.rename(f.home / f"race-{i}", f.home / "race")
            shutil.rmtree(f.home / f"evil-{i}", ignore_errors=True)   # NFS: .nfs* of open readers
            i += 1
        swaps[0] = i

    def reader(kind):
        for _ in range(120):
            t = time.perf_counter()
            try:
                if kind == "folder_ref":
                    r = f.rcontent(BOB, share["ref_id"], "f.txt")
                elif kind == "file_ref":
                    r = f.rcontent(CAROL, fref["ref_id"])
                else:
                    r = f.get(BOB, A, "race/f.txt")
                outcome = r.body if r.status == 200 else r.status
            except http.client.IncompleteRead as exc:
                # the service aborted the stream (Content-Length announced, body cut short):
                # what was sent must still never be another object's bytes
                outcome = "aborted" if b"ATTACKER" not in exc.partial else b"ATTACKER"
            lat.append((time.perf_counter() - t) * 1000)
            seen.append((kind, outcome))
    st = threading.Thread(target=swapper, daemon=True)
    st.start()
    rs = [threading.Thread(target=reader, args=(k,)) for k in ("folder_ref", "file_ref", "path", "folder_ref", "path")]
    [t.start() for t in rs]
    [t.join() for t in rs]
    stop.set()
    st.join()
    bodies = {b for _, b in seen}
    # Allowed: the original, 404 (not at that path / not available), 409 (reference taken out of
    # use: readdir is not a snapshot under concurrent renames, so an adversarial swap loop can
    # make both search passes miss the original: fail closed, availability only) and 503
    # (reference_unverifiable: search incomplete, retryable). Never another object's bytes.
    f.check("stress_rename_swap_never_serves_other_object", b"ATTACKER" not in bodies
            and bodies <= {b"original", 404, 409, 503, "aborted"} and len(seen) == 600, swaps=swaps[0],
            outcomes={str(k): sum(1 for _, b in seen if b == k) for k in bodies})
    f.check("stress_requests_bounded", max(lat) < 30000, latency_ms=summary(lat))
    states = (f.call(ALICE, "GET", f"/v1/shares/{share['share_id']}").json()["state"],
              f.call(ALICE, "GET", f"/v1/shares/{fshare['share_id']}").json()["state"])
    f.check("stress_share_states_fail_closed", set(states) <= {"active", "suspended"}, states=states)
    for p in f.home.glob("evil-*"):
        shutil.rmtree(p, ignore_errors=True)
    # editor-style replacement storm: the recipient sees only the original, then a refusal
    f.put(ALICE, A, "storm.txt", b"original")
    sref = f.mkref(ALICE, "storm.txt").json()
    f.share_ref(ALICE, sref["ref_id"], CAROL)
    out, stop = [], threading.Event()

    def storm():
        i = 0
        while not stop.is_set() and i < 200:
            editor_save(f.home / "storm.txt", b"VERSION-%d" % i)
            i += 1

    def sread():
        for _ in range(100):
            r = f.rcontent(CAROL, sref["ref_id"])
            out.append(r.body if r.status == 200 else r.status)
    out.append(f.rcontent(CAROL, sref["ref_id"]).body)          # the original, before the storm
    t1 = threading.Thread(target=storm, daemon=True)
    readers = [threading.Thread(target=sread) for _ in range(4)]
    for t in [*readers, t1]:
        t.start()
    for t in readers:
        t.join()
    stop.set()
    t1.join()
    refusals = [x for x in out if not isinstance(x, bytes)]
    f.check("stress_editor_replacement_only_original_served", {x for x in out if isinstance(x, bytes)} == {b"original"}
            and set(refusals) <= {409, 503} and 409 in refusals, served=sum(isinstance(x, bytes) for x in out),
            refusals={str(k): refusals.count(k) for k in set(refusals)})
    f.check("stress_editor_replacement_suspends_reference",
            code_of(f.rget(ALICE, sref["ref_id"])) == "reference_suspended")
    # concurrent creation: one reference; concurrent resolution after a move: one relocation
    f.put(ALICE, A, "conc.txt", b"c")
    ids = []
    ts = [threading.Thread(target=lambda: ids.append(f.mkref(ALICE, "conc.txt").json().get("ref_id"))) for _ in range(12)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    f.check("concurrent_create_single_ref", len(set(ids)) == 1 and None not in ids, distinct=len(set(ids)))
    os.makedirs(f.home / "conc-dir")
    os.rename(f.home / "conc.txt", f.home / "conc-dir" / "conc.txt")
    res = []
    ts = [threading.Thread(target=lambda: res.append(f.rget(ALICE, ids[0]).status)) for _ in range(12)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    tr = f.rget(ALICE, ids[0]).json()["ref"]["transitions"]
    f.check("concurrent_resolution_one_relocation", set(res) == {200} and [t["kind"] for t in tr].count("relocated") == 1)


def scenario_restart_and_reconcile(f: Fixture):
    f.put(ALICE, A, "persist.txt", b"persist")
    pref = f.mkref(ALICE, "persist.txt").json()
    os.rename(f.home / "persist.txt", f.home / "persist-renamed.txt")
    before = f.rget(ALICE, pref["ref_id"]).json()["ref"]
    f.down()
    ok, _, _ = f.up()
    after = f.rget(ALICE, pref["ref_id"]).json()["ref"] if ok else None
    f.check("restart_persistence", ok and after == before and f.rcontent(ALICE, pref["ref_id"]).body == b"persist")
    os.rename(f.home / "persist-renamed.txt", f.home / "persist-again.txt")
    r = f.cli("authz", "reconcile", "--verify-refs", check=False)
    f.check("reconcile_verify_refs", isinstance(r, dict) and r["refs_verified"]["relocated"] >= 1
            and not r["problems"] and r["pending_after"]["count"] == 0,
            refs_verified=r.get("refs_verified") if isinstance(r, dict) else r)
    f.check("reconcile_recorded_relocation",
            f.rget(ALICE, pref["ref_id"]).json()["ref"]["last_path"]["text"] == "persist-again.txt")
    wrong = f.cli("authz", "discard-pinned-shares", "--confirm-environment", "dev", check=False)
    f.check("discard_requires_environment_confirmation", not isinstance(wrong, dict) or "discarded_pinned_shares" not in wrong)
    d = f.cli("authz", "discard-pinned-shares", "--confirm-environment", "acceptance", check=False)
    f.check("discard_pinned_shares_scoped", isinstance(d, dict) and d["discarded_pinned_shares"] == []
            and d["legacy_pinned_shares"] == [])
    if f.name == "local":
        ok, _, out = f.up(RI_STORAGE_API_SHARING="identity-pinned")
        f.check("identity_pinned_setting_refused", not ok)
        ok, _, _ = f.up()
        f.check("api_back_up", ok)


OUTBOX_PROBE = r'''
import json, os
from research_storage import config as cfg, mongorepo
from research_storage.server import settings_from_env
from research_storage.outbox import new_event
from pymongo.errors import NetworkTimeout
env = dict(os.environ)
s = settings_from_env(env, cfg.load({k: v for k, v in env.items() if k.startswith("RI_")})["environment"])
repo = mongorepo.connect(s["mongo_host"], s["port"], s["mongo_database"], s["mongo_user"], s["mongo_password_file"])
real = repo.outbox
class Late:
    """Commit the insert, then report a timeout: the outcome is unknown to the writer."""
    armed = True
    def __getattr__(self, name):
        return getattr(real, name)
    def insert_one(self, doc, *a, **k):
        if Late.armed:
            Late.armed = False
            real.insert_one(doc, *a, **k)
            raise NetworkTimeout("synthetic timeout after commit")
        return real.insert_one(doc, *a, **k)
last = (real.find_one({}, sort=[("seq", -1)]) or {"seq": 0})["seq"]
actor = {"kind": "service", "name": "ri3c-outbox-probe"}
ev = [new_event("share.created", actor=actor, principals=["a1" * 16], subject={"share_id": "s_" + "%032x" % i})
      for i in range(3)]
repo.append_event(ev[0])
repo.outbox = Late()
try:
    repo.append_event(ev[1])
    timed_out = False
except Exception as exc:
    timed_out = getattr(exc, "code", type(exc).__name__)
repo.outbox = real
repo.append_event(ev[2])
dup = repo.append_event(ev[1])
rows = list(real.find({"seq": {"$gt": last}}, {"_id": 1, "seq": 1}).sort("seq", 1))
print(json.dumps({"timed_out": timed_out, "seqs": [r["seq"] - last for r in rows],
                  "order": [[e["event_id"] for e in ev].index(r["_id"]) for r in rows], "relay_retry_duplicate": dup is False}))
'''


def scenario_outbox(f: Fixture):
    r = subprocess.run(["docker", "exec", "-i", f"{f.project}-api", "python", "-"], input=OUTBOX_PROBE, text=True,
                       capture_output=True)
    try:
        out = json.loads(r.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        out = {"error": r.stderr[-600:]}
    f.check("outbox_late_commit_in_order", out.get("seqs") == [1, 2, 3] and out.get("order") == [0, 1, 2]
            and out.get("relay_retry_duplicate") is True and out.get("timed_out"), result=out)


def scenario_performance(f: Fixture):
    m = {}
    f.op(ALICE, A, {"op": "mkdir", "path": fs_path("perf"), "parents": True})
    f.put(ALICE, A, "perf/target.txt", b"p" * 4096)
    pref = f.mkref(ALICE, "perf/target.txt").json()
    share = f.share_ref(ALICE, pref["ref_id"], BOB).json()  # noqa: F841

    def timed(fn, n):
        out = []
        for _ in range(n):
            t = time.perf_counter()
            r = fn()
            out.append((time.perf_counter() - t) * 1000)
            assert r.status == 200, r.error
        return summary(out)
    m["owner_path_metadata_ms"] = timed(lambda: f.meta(ALICE, A, "perf/target.txt"), 200)
    m["owner_ref_get_verified_ms"] = timed(lambda: f.rget(ALICE, pref["ref_id"]), 200)
    m["recipient_ref_content_4k_ms"] = timed(lambda: f.rcontent(BOB, pref["ref_id"]), 200)
    m["recipient_path_content_4k_ms"] = timed(lambda: f.get(BOB, A, "perf/target.txt"), 200)
    # relocation search cost: the object moved to the far end of a tree
    for dirs in (100, 1000):
        tree = f.home / f"tree{dirs}"
        for i in range(dirs):
            d = tree / f"d{i // 50:03}" / f"e{i:04}"
            d.mkdir(parents=True, exist_ok=True)
            (d / "a.txt").write_bytes(b"x")
        f.put(ALICE, A, f"tree{dirs}/t.txt", b"t")
        tref = f.mkref(ALICE, f"tree{dirs}/t.txt").json()
        last = sorted(tree.glob("d*/e*"))[-1]
        os.rename(tree / "t.txt", last / "t.txt")
        t = time.perf_counter()
        r = f.rget(ALICE, tref["ref_id"])
        m[f"relocation_search_{dirs}_dirs_ms"] = round((time.perf_counter() - t) * 1000, 1)
        f.check(f"relocation_found_in_{dirs}_dirs", r.status == 200 and r.json()["ref"]["last_path"]["text"].endswith("t.txt"))
        os.unlink(last / "t.txt")
        t = time.perf_counter()
        r = f.rget(ALICE, tref["ref_id"])
        m[f"missing_confirmation_{dirs}_dirs_ms"] = round((time.perf_counter() - t) * 1000, 1)
        f.check(f"missing_confirmed_in_{dirs}_dirs", code_of(r) == "reference_missing")
    f.r.metrics[f.name] = {**f.r.metrics.get(f.name, {}), **m}


def run_fixture(f: Fixture, results, args):
    try:
        f.setup()
        ok, wall, out = f.up()
        f.check("api_up_healthy", ok, out=out if not ok else None)
        if not ok:
            print(f.logs()[-3000:])
            return
        results.metrics[f.name] = {"api_up_wall_s": round(wall, 2)}
        for pid in (ALICE, BOB, CAROL):
            f.check(f"provisioned:{pid[:4]}", f.call(pid, "POST", "/v1/spaces/provision").status in (200, 201))
        insp = json.loads(subprocess.run(["docker", "inspect", f"{f.project}-api"], text=True,
                                         capture_output=True).stdout)[0]
        hc = insp["HostConfig"]
        f.check("service_has_no_added_capabilities", hc["CapDrop"] == ["ALL"] and not hc.get("CapAdd")
                and insp["Config"]["User"] == f"{os.geteuid()}:{os.getegid()}", cap_add=hc.get("CapAdd"))
        for name, fn in (("lifecycle", scenario_lifecycle), ("sharing", scenario_sharing), ("stress", scenario_stress),
                         ("outbox", scenario_outbox), ("performance", scenario_performance),
                         ("restart_reconcile", scenario_restart_and_reconcile)):
            try:
                fn(f)
            except Exception as exc:  # noqa: BLE001 - recorded as a failed check, the run continues
                f.check(f"scenario_{name}_completed", False, error=f"{type(exc).__name__}: {exc}"[:500])
        r = f.cli("authz", "reconcile", check=False)
        f.check("final_reconcile_clean", isinstance(r, dict) and not r.get("problems") and r["pending_after"]["count"] == 0
                and not r.get("legacy_pinned_shares"), report={k: r.get(k) for k in ("problems", "pending_after", "counts")}
                if isinstance(r, dict) else r)
        Path(args.out, f"{f.name}-ref-api-log-tail.jsonl").write_text("\n".join(f.logs().splitlines()[-300:]) + "\n")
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
            f = Fixture("local", run, f"/var/tmp/ri-acc-ri3c/{run}/local", results)
        else:
            mount = conf["RI3A_NAS_MOUNT"]
            if not os.path.ismount(mount):
                results.check("nas", "nas_mounted", False)
                continue
            nas = {"mount": mount, "fstype": conf["RI3A_NAS_FSTYPE"], "source": conf["RI3A_NAS_SOURCE"]}
            parent = Path(mount) / "ri-acc-ri3c"
            parent.mkdir(mode=0o700, exist_ok=True)
            f = Fixture("nas", run, parent / f"api-{run}", results, nas=nas)
        run_fixture(f, results, args)
    for leftover in (Path(f"/var/tmp/ri-acc-ri3c/{run}"), Path("/var/tmp/ri-acc-ri3c")):
        try:
            leftover.rmdir()
        except OSError:
            pass
    failed = [c for c in results.checks if not c["ok"]]
    doc = {"run": run, "seconds": round(time.time() - started), "checks": len(results.checks), "failed": len(failed),
           "results": results.checks, "metrics": results.metrics}
    Path(args.out, "ref-acceptance.json").write_text(json.dumps(doc, indent=2, default=str) + "\n")
    print(json.dumps({"checks": len(results.checks), "failed": [c["check"] for c in failed], "seconds": doc["seconds"]}))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
