"""RI-3c offline tests: stable references, the bounded in-space resolver, ref-bound sharing,
re-confirmation, error distinctions and the outbox in-flight sequence fix.

Real storage engine on disposable local roots (tests/storage_fixtures.py); in-memory metadata
repository (tests/fake_repository.py). Live MongoDB, HTTP and NAS behaviour are covered by
storage/scripts/ref_acceptance.py."""
from __future__ import annotations

import os
import shutil
import sys
import threading
import types
import unittest
from pathlib import Path

from tests.test_storage_authz import ALICE, BOB, CAROL, Harness, b, code, fsp, vc  # noqa: E402

from research_storage import layout, metadata, refs as refmod  # noqa: E402
from research_storage import safefs as fs  # noqa: E402
from research_storage.errors import StorageError  # noqa: E402

SP = f"personal:{ALICE}"


def editor_save(path: str, data: bytes) -> None:
    """Write a new file and rename it over the old one (atomic-save editors, spike F1)."""
    tmp = path + ".tmp~"
    Path(tmp).write_bytes(data)
    os.replace(tmp, path)


class Base(unittest.TestCase):
    def setUp(self):
        self.h = Harness()
        self.h.provision(ALICE, BOB, CAROL)
        self.api = self.h.api
        self.base = self.h.dep.personal(ALICE)
        self.h.mkdir(ALICE, SP, "docs/sub")
        self.h.put(ALICE, SP, "docs/report.txt", b"v1")
        self.h.put(ALICE, SP, "docs/sub/deep.txt", b"deep")

    def tearDown(self):
        self.h.close()

    def ref(self, path, pid=ALICE, space=SP):
        doc, _ = self.api.create_ref(self.h.actor(pid), space, fsp(path), None)
        return doc

    def stored(self, ref_id):
        return self.h.repo.get_ref(ref_id)

    def events(self):
        return [r["event"]["type"] for r in self.h.repo.events_after(0, 1000)]

    def read_ref(self, pid, ref_id, path=None):
        with self.api.open_ref_content(self.h.actor(pid), ref_id, b(path) if path else None) as reader:
            return b"".join(reader.chunks())


class Resolver(Base):
    """safefs.locate and Ops.resolve_ref through the engine (capability-free search)."""

    def resolve(self, ref, **kw):
        space = self.api.refs.bound_space(ref["space_id"])
        return self.h.engine.resolve_ref(space, metadata.unb64(ref["last_path"]["raw"]), refmod.pin_of(ref),
                                         ref["identity"]["inode"], ref["kind"], **kw)

    def test_outcomes(self):
        r = self.ref("docs/report.txt")
        self.assertEqual(self.resolve(r)["status"], "verified")
        os.makedirs(os.path.join(self.base, "x/y"))
        os.rename(os.path.join(self.base, "docs/report.txt"), os.path.join(self.base, "x/y/moved.txt"))
        out = self.resolve(r)
        self.assertEqual((out["status"], out["path"]), ("relocated", b"x/y/moved.txt"))
        Path(self.base, "docs/report.txt").write_bytes(b"impostor")
        self.assertEqual(self.resolve(r)["status"], "relocated")      # the original still exists elsewhere
        os.unlink(os.path.join(self.base, "x/y/moved.txt"))
        self.assertEqual(self.resolve(r)["status"], "replaced")       # gone, same-kind object at the location
        os.unlink(os.path.join(self.base, "docs/report.txt"))
        self.assertEqual(self.resolve(r)["status"], "missing")

    def test_directory_and_kind_mismatch(self):
        r = self.ref("docs/sub")
        os.rename(os.path.join(self.base, "docs/sub"), os.path.join(self.base, "sub2"))
        out = self.resolve(r)
        self.assertEqual((out["status"], out["path"]), ("relocated", b"sub2"))
        Path(self.base, "docs/sub").write_bytes(b"a file now")         # different kind at the location
        shutil.rmtree(os.path.join(self.base, "sub2"))
        self.assertEqual(self.resolve(r)["status"], "missing")

    def test_bounded_search_is_unverifiable_not_missing(self):
        r = self.ref("docs/sub/deep.txt")
        for i in range(30):
            os.makedirs(os.path.join(self.base, f"d{i:02}"))
        os.rename(os.path.join(self.base, "docs/sub/deep.txt"), os.path.join(self.base, "d29/deep.txt"))
        self.assertEqual(self.resolve(r, max_directories=5)["status"], "unverifiable")
        self.assertEqual(self.resolve(r)["status"], "relocated")

    def test_budget_enforced_inside_one_huge_directory(self):
        r = self.ref("docs/sub/deep.txt")
        for i in range(3000):
            os.mkdir(os.path.join(self.base, f"n{i:05}"))
        os.rename(os.path.join(self.base, "docs/sub/deep.txt"), os.path.join(self.base, "n02999/deep.txt"))
        out = self.resolve(r, max_entries=2048)
        self.assertEqual(out["status"], "unverifiable")
        self.assertLess(out.get("entries", 0), 3000)

    def test_never_leaves_the_space(self):
        r = self.ref("docs/report.txt")
        other = self.h.dep.personal(BOB)
        os.rename(os.path.join(self.base, "docs/report.txt"), os.path.join(other, "stolen.txt"))
        self.assertEqual(self.resolve(r)["status"], "missing")

    def test_same_inode_number_is_not_identity(self):
        r = self.ref("docs/report.txt")
        fake = dict(r, identity=dict(r["identity"], handle=metadata.b64(b"\x00" * 8)))
        # the inode matches the real file but the handle does not: never "found"
        self.assertIn(self.resolve(fake)["status"], ("replaced", "missing"))

    def test_reserved_names_are_not_searched(self):
        r = self.ref("docs/report.txt")
        os.rename(os.path.join(self.base, "docs/report.txt"), os.path.join(self.base, ".ri-trash-probe"))
        status = self.resolve(r)["status"]
        reserved = layout.reserved(b".ri-trash-probe") if hasattr(layout, "reserved") else False
        self.assertEqual(status, "missing" if reserved else "relocated")


class Lifecycle(Base):
    def test_create_is_idempotent_and_valid(self):
        v = vc.validator_for("file-ref.schema.json", vc.load_schemas())
        doc, created = self.api.create_ref(self.h.actor(ALICE), SP, fsp("docs/report.txt"), None)
        self.assertTrue(created)
        self.assertTrue(v.is_valid(doc), list(v.iter_errors(doc)))
        again, created = self.api.create_ref(self.h.actor(ALICE), SP, fsp("docs/report.txt"), None)
        self.assertFalse(created)
        self.assertEqual(again["ref_id"], doc["ref_id"])
        self.assertEqual(self.events().count("ref.created"), 1)

    def test_create_refusals(self):
        h = self.h
        self.assertEqual(code(self.api.create_ref, h.actor(ALICE), SP, {"raw": ""}, None), "invalid_request")
        self.assertEqual(code(self.api.create_ref, h.actor(BOB), SP, fsp("docs/report.txt"), None), "not_found")
        os.link(os.path.join(self.base, "docs/report.txt"), os.path.join(self.base, "hard.txt"))
        self.assertIn(code(self.api.create_ref, h.actor(ALICE), SP, fsp("hard.txt"), None),
                      ("unsupported_item", "not_a_file"))
        os.symlink("docs", os.path.join(self.base, "link"))
        self.assertNotEqual(code(self.api.create_ref, h.actor(ALICE), SP, fsp("link"), None), "ok")
        meta = self.api.metadata(h.actor(ALICE), SP, b("docs/sub/deep.txt"))
        self.assertEqual(code(self.api.create_ref, h.actor(ALICE), SP, fsp("docs/report.txt"),
                              meta["physical_identity"]), "identity_mismatch")

    def test_native_rename_and_move_are_followed_and_recorded(self):
        r = self.ref("docs/report.txt")
        os.rename(os.path.join(self.base, "docs/report.txt"), os.path.join(self.base, "docs/sub/renamed.txt"))
        out = self.api.get_ref(self.h.actor(ALICE), r["ref_id"])
        self.assertEqual(out["ref"]["last_path"]["text"], "docs/sub/renamed.txt")
        self.assertEqual(out["item"]["path"]["text"], "docs/sub/renamed.txt")
        self.assertEqual(self.read_ref(ALICE, r["ref_id"]), b"v1")
        kinds = [t["kind"] for t in self.stored(r["ref_id"])["transitions"]]
        self.assertEqual(kinds, ["created", "relocated"])
        self.assertIn("ref.relocated", self.events())

    def test_api_rename_updates_refs_beneath(self):
        file_ref, dir_ref = self.ref("docs/sub/deep.txt"), self.ref("docs/sub")
        self.h.op(ALICE, SP, "rename", "docs", "papers")
        self.assertEqual(self.stored(file_ref["ref_id"])["last_path"]["raw"], b("papers/sub/deep.txt"))
        self.assertEqual(self.stored(dir_ref["ref_id"])["last_path"]["raw"], b("papers/sub"))
        self.assertEqual(self.stored(file_ref["ref_id"])["transitions"][-1]["via"], "api")
        self.assertEqual(self.read_ref(ALICE, file_ref["ref_id"]), b"deep")

    def test_prefix_neighbours_are_not_rewritten(self):
        near = self.ref("docs/report.txt")
        self.h.mkdir(ALICE, SP, "do")
        self.h.op(ALICE, SP, "rename", "do", "dx")
        self.assertEqual(self.stored(near["ref_id"])["last_path"]["raw"], b("docs/report.txt"))

    def test_in_place_edit_keeps_the_reference(self):
        r = self.ref("docs/report.txt")
        with open(os.path.join(self.base, "docs/report.txt"), "r+b") as f:
            f.truncate(0)
            f.write(b"v2 edited in place")
        self.assertEqual(self.read_ref(ALICE, r["ref_id"]), b"v2 edited in place")
        self.assertEqual(self.stored(r["ref_id"])["state"], "active")

    def test_replacement_suspends_and_is_sticky(self):
        r = self.ref("docs/report.txt")
        editor_save(os.path.join(self.base, "docs/report.txt"), b"v2 by editor")
        self.assertEqual(code(self.api.get_ref, self.h.actor(ALICE), r["ref_id"]), "reference_suspended")
        doc = self.stored(r["ref_id"])
        self.assertEqual((doc["state"], doc["state_reason"]), ("suspended", "identity_mismatch"))
        self.assertEqual(code(self.read_ref, ALICE, r["ref_id"]), "reference_suspended")
        self.assertIn("ref.suspended", self.events())
        # a fresh reference for the new object is independent
        self.assertNotEqual(self.ref("docs/report.txt")["ref_id"], r["ref_id"])

    def test_delete_is_missing(self):
        r = self.ref("docs/report.txt")
        os.unlink(os.path.join(self.base, "docs/report.txt"))
        self.assertEqual(code(self.api.get_ref, self.h.actor(ALICE), r["ref_id"]), "reference_missing")
        self.assertEqual(self.stored(r["ref_id"])["state_reason"], "not_found")
        Path(self.base, "docs/report.txt").write_bytes(b"later")      # sticky: no automatic reactivation
        self.assertEqual(code(self.api.get_ref, self.h.actor(ALICE), r["ref_id"]), "reference_missing")

    def test_api_move_to_another_space_is_moved_out(self):
        h = self.h
        project, _ = self.api.create_project(h.actor(ALICE), "p", None, None)
        pspace = f"project:{project['project_id']}"
        r = self.ref("docs/sub")
        h.op(ALICE, SP, "move", "docs/sub", "sub", pspace)
        doc = self.stored(r["ref_id"])
        self.assertEqual((doc["state"], doc["state_reason"]), ("missing", "moved_out"))
        self.assertEqual(code(self.api.get_ref, h.actor(ALICE), r["ref_id"]), "reference_missing")

    def test_unverifiable_records_nothing(self):
        r = self.ref("docs/sub/deep.txt")
        os.rename(os.path.join(self.base, "docs/sub/deep.txt"), os.path.join(self.base, "deep.txt"))
        self.api.refs.max_directories = 1
        before = self.stored(r["ref_id"])["version"]
        self.assertEqual(code(self.api.get_ref, self.h.actor(ALICE), r["ref_id"]), "reference_unverifiable")
        self.assertEqual(self.stored(r["ref_id"])["version"], before)
        self.assertEqual(self.stored(r["ref_id"])["state"], "active")

    def test_ref_paths_cannot_escape(self):
        r = self.ref("docs/sub")
        h = self.h
        for bad in ("../report.txt", "/etc/passwd", "a/../../x"):
            self.assertIn(code(self.api.ref_metadata, h.actor(ALICE), r["ref_id"], b(bad)),
                          ("invalid_path", "invalid_request", "not_found"))
        fr = self.ref("docs/report.txt")
        self.assertIn(code(self.api.ref_metadata, h.actor(ALICE), fr["ref_id"], b("x")),
                      ("not_found", "not_a_directory", "invalid_path"))

    def test_other_deployment_and_malformed_ids(self):
        r = self.ref("docs/report.txt")
        self.h.repo.refs[r["ref_id"]]["storage_id"] = "00000000-0000-4000-8000-000000000000"
        self.assertEqual(code(self.api.get_ref, self.h.actor(ALICE), r["ref_id"]), "not_found")
        self.assertEqual(code(self.api.get_ref, self.h.actor(ALICE), "f_zz"), "invalid_request")
        self.assertEqual(code(self.api.get_ref, self.h.actor(ALICE), "f_" + "0" * 20), "not_found")

    def test_concurrent_resolutions_record_one_relocation(self):
        r = self.stored(self.ref("docs/report.txt")["ref_id"])
        os.rename(os.path.join(self.base, "docs/report.txt"), os.path.join(self.base, "moved.txt"))
        results, barrier = [], threading.Barrier(6)

        def run():
            barrier.wait()
            try:
                results.append(self.api.refs.resolve(dict(r))[0]["last_path"]["raw"])
            except StorageError as exc:
                results.append(exc.code)
        threads = [threading.Thread(target=run) for _ in range(6)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        self.assertEqual(set(results), {b("moved.txt")})
        self.assertEqual([t["kind"] for t in self.stored(r["ref_id"])["transitions"]].count("relocated"), 1)


class RefSharing(Base):
    def setUp(self):
        super().setUp()
        self.share, _ = self.api.create_share(self.h.actor(ALICE), SP, fsp("docs"), BOB, None)
        self.ref_id = self.share["ref_id"]

    def test_ref_form_and_idempotence(self):
        h = self.h
        file_ref = self.ref("docs/report.txt")
        s1, created = self.api.create_share(h.actor(ALICE), None, None, CAROL, None, ref_id=file_ref["ref_id"])
        self.assertTrue(created)
        s2, created = self.api.create_share(h.actor(ALICE), SP, fsp("docs/report.txt"), CAROL, None)
        self.assertFalse(created)
        self.assertEqual(s1["share_id"], s2["share_id"])
        self.assertEqual(code(self.api.create_share, h.actor(ALICE), SP, fsp("docs"), BOB, None, ref_id=self.ref_id),
                         "invalid_request")
        self.assertEqual(self.read_ref(CAROL, file_ref["ref_id"]), b"v1")

    def test_recipient_cannot_reshare_or_reach_outside(self):
        h = self.h
        h.put(ALICE, SP, "private.txt", b"private")
        self.assertEqual(code(self.api.create_ref, h.actor(BOB), SP, fsp("private.txt"), None), "not_found")
        own, created = self.api.create_ref(h.actor(BOB), SP, fsp("docs"), None)    # the share's own reference
        self.assertEqual((own["ref_id"], created), (self.ref_id, False))
        item, _ = self.api.create_ref(h.actor(BOB), SP, fsp("docs/report.txt"), None)
        self.assertNotIn("transitions", item)
        for rid in (self.ref_id, item["ref_id"]):
            self.assertNotEqual(code(self.api.create_share, h.actor(BOB), None, None, CAROL, None, ref_id=rid), "ok")
        self.assertEqual(code(self.api.get_ref, h.actor(CAROL), item["ref_id"]), "not_found")
        self.assertEqual(code(self.api.reconfirm_ref, h.actor(BOB), self.ref_id, self.stored(self.ref_id)["identity"],
                              False), "access_denied")

    def test_unrelated_principal_learns_nothing_and_touches_no_storage(self):
        calls = []
        original = self.h.engine.resolve_ref
        self.h.engine.resolve_ref = lambda *a, **k: calls.append(1) or original(*a, **k)
        for fn in (self.api.get_ref, self.api.ref_entries, self.api.ref_metadata):
            args = (self.h.actor(CAROL), self.ref_id) + (() if fn == self.api.get_ref else (None,))
            self.assertEqual(code(fn, *args), "not_found")
        self.assertEqual(calls, [])

    def test_recipient_through_ref_and_path_after_native_rename(self):
        h = self.h
        os.rename(os.path.join(self.base, "docs"), os.path.join(self.base, "papers"))
        self.assertEqual(self.read_ref(BOB, self.ref_id, "sub/deep.txt"), b"deep")
        entries = self.api.ref_entries(h.actor(BOB), self.ref_id, None)
        self.assertEqual(sorted(e["name"]["text"] for e in entries["entries"]), ["report.txt", "sub"])
        self.assertEqual(entries["path"]["text"], "papers")
        self.assertEqual(h.read(BOB, SP, "papers/report.txt"), b"v1")
        listed = self.api.list_shares(h.actor(BOB), "recipient")
        self.assertEqual(listed["refs"][self.ref_id]["last_path"]["text"], "papers")
        self.assertNotIn("transitions", listed["refs"][self.ref_id])

    def test_spike_f7_f8_recipient_item_reference(self):
        """F7: an item moved within the shared folder stays reachable through the recipient's
        reference. F8: moved out of the folder and replaced by a new file at the old path:
        the recipient's reference never opens the new file."""
        h = self.h
        item, _ = self.api.create_ref(h.actor(BOB), SP, fsp("docs/report.txt"), None)
        os.rename(os.path.join(self.base, "docs/report.txt"), os.path.join(self.base, "docs/sub/report.txt"))
        self.assertEqual(self.read_ref(BOB, item["ref_id"]), b"v1")                      # F7
        os.rename(os.path.join(self.base, "docs/sub/report.txt"), os.path.join(self.base, "outside.txt"))
        Path(self.base, "docs/sub/report.txt").write_bytes(b"NEW unrelated file")
        self.assertEqual(code(self.read_ref, BOB, item["ref_id"]), "not_found")          # F8
        self.assertEqual(self.stored(item["ref_id"])["state"], "active")                  # followed, not shared
        self.assertEqual(self.read_ref(ALICE, item["ref_id"]), b"v1")                    # the owner still has it
        self.assertEqual(h.read(BOB, SP, "docs/sub/report.txt"), b"NEW unrelated file")  # path: folder semantics

    def test_path_refresh_after_native_rename_without_prior_resolution(self):
        os.rename(os.path.join(self.base, "docs"), os.path.join(self.base, "renamed"))
        self.assertEqual(self.h.read(BOB, SP, "renamed/sub/deep.txt"), b"deep")
        self.assertEqual(code(self.h.read, BOB, SP, "docs/sub/deep.txt"), "not_found")

    def test_refresh_failure_never_decides_a_path_request(self):
        os.rename(os.path.join(self.base, "docs"), os.path.join(self.base, "renamed"))
        original = self.api.refs.resolve

        def failing(ref, **kw):
            raise StorageError("concurrent_change", "reference changed concurrently")
        self.api.refs.resolve = failing
        try:
            self.assertEqual(code(self.h.read, BOB, SP, "renamed/report.txt"), "not_found")
            self.assertEqual(self.api.list_shares(self.h.actor(BOB), "recipient")["shares"][0]["share_id"],
                             self.share["share_id"])
        finally:
            self.api.refs.resolve = original
        self.assertEqual(self.h.read(BOB, SP, "renamed/report.txt"), b"v1")

    def test_private_sibling_never_reachable(self):
        h = self.h
        h.put(ALICE, SP, "secret.txt", b"secret")
        for path in ("secret.txt", "docs/../secret.txt"):
            self.assertIn(code(h.read, BOB, SP, path), ("not_found", "invalid_path"))
        self.assertIn(code(self.read_ref, BOB, self.ref_id, "../secret.txt"), ("not_found", "invalid_path"))

    def test_replacement_suspends_share_and_reconfirm_resumes(self):
        h = self.h
        file_share, _ = self.api.create_share(h.actor(ALICE), SP, fsp("docs/report.txt"), CAROL, None)
        fref = file_share["ref_id"]
        editor_save(os.path.join(self.base, "docs/report.txt"), b"v2")
        self.assertEqual(code(self.read_ref, CAROL, fref), "reference_suspended")
        self.assertEqual(self.api.get_share(h.actor(ALICE), file_share["share_id"])["suspended_reason"],
                         "target_identity_mismatch")
        self.assertEqual(code(h.read, CAROL, SP, "docs/report.txt"), "not_found")    # path form: nothing
        self.assertEqual(self.read_ref(BOB, self.ref_id, "report.txt"), b"v2")          # folder share unaffected
        new = self.api.metadata(h.actor(ALICE), SP, b("docs/report.txt"))["physical_identity"]
        stale = self.stored(fref)["identity"]
        self.assertEqual(code(self.api.reconfirm_ref, h.actor(ALICE), fref, stale, True), "identity_mismatch")
        out = self.api.reconfirm_ref(h.actor(ALICE), fref, new, True)
        self.assertEqual(out["resumed_shares"], [file_share["share_id"]])
        self.assertEqual(out["ref"]["state"], "active")
        self.assertEqual(self.read_ref(CAROL, fref), b"v2")
        self.assertIn("share.resumed", self.events())
        self.assertIn("ref.reconfirmed", self.events())
        v = vc.validator_for("share-grant.schema.json", vc.load_schemas())
        resumed = self.api.get_share(h.actor(ALICE), file_share["share_id"])
        self.assertTrue(v.is_valid(resumed), list(v.iter_errors(resumed)))
        again = self.api.reconfirm_ref(h.actor(ALICE), fref, new, True)         # idempotent retry
        self.assertEqual((again["ref"]["version"], again["resumed_shares"]), (out["ref"]["version"], []))

    def test_reconfirm_without_resume_and_revoked_never_resumes(self):
        h = self.h
        fshare, _ = self.api.create_share(h.actor(ALICE), SP, fsp("docs/report.txt"), CAROL, None)
        bshare, _ = self.api.create_share(h.actor(ALICE), None, None, BOB, None, ref_id=fshare["ref_id"])
        self.api.revoke_share(h.actor(ALICE), bshare["share_id"])
        editor_save(os.path.join(self.base, "docs/report.txt"), b"v2")
        self.assertEqual(code(self.read_ref, CAROL, fshare["ref_id"]), "reference_suspended")
        self.assertEqual(code(self.read_ref, BOB, fshare["ref_id"]), "access_revoked")
        new = self.api.metadata(h.actor(ALICE), SP, b("docs/report.txt"))["physical_identity"]
        out = self.api.reconfirm_ref(h.actor(ALICE), fshare["ref_id"], new, False)
        self.assertEqual(out["resumed_shares"], [])
        self.assertEqual(self.api.get_share(h.actor(ALICE), fshare["share_id"])["state"], "suspended")
        out = self.api.reconfirm_ref(h.actor(ALICE), fshare["ref_id"], new, True)   # resume later
        self.assertEqual(out["resumed_shares"], [fshare["share_id"]])
        self.assertEqual(self.api.get_share(h.actor(ALICE), bshare["share_id"])["state"], "revoked")
        self.assertEqual(code(self.read_ref, BOB, fshare["ref_id"]), "access_revoked")

    def test_delete_and_move_out_hide_existence_from_recipient(self):
        h = self.h
        shutil.rmtree(os.path.join(self.base, "docs"))
        self.assertEqual(code(self.read_ref, BOB, self.ref_id, "report.txt"), "not_found")
        self.assertEqual(code(self.api.get_ref, h.actor(BOB), self.ref_id), "not_found")
        self.assertEqual(code(self.api.get_ref, h.actor(ALICE), self.ref_id), "reference_missing")
        self.assertEqual(self.api.get_share(h.actor(ALICE), self.share["share_id"])["suspended_reason"],
                         "target_missing")
        self.assertEqual(self.api.list_shares(h.actor(BOB), "recipient")["shares"], [])

    def test_revocation_and_disabled_owner(self):
        h = self.h
        self.api.revoke_share(h.actor(ALICE), self.share["share_id"])
        self.assertEqual(code(self.read_ref, BOB, self.ref_id, "report.txt"), "access_revoked")
        self.assertEqual(code(h.read, BOB, SP, "docs/report.txt"), "not_found")

    def test_legacy_pinned_grant_grants_nothing(self):
        h = self.h
        self.api.revoke_share(h.actor(ALICE), self.share["share_id"])
        meta = self.api.metadata(h.actor(ALICE), SP, b("docs"))
        doc = {"_id": "s_" + "9" * 32, "share_id": "s_" + "9" * 32, "kind": "folder", "owner_principal_id": ALICE,
               "recipient_principal_id": BOB, "access": "read", "identity_binding": "pinned_path",
               "target": {"space_id": SP, "path": fsp("docs"), "identity": meta["physical_identity"]},
               "state": "active", "created_at": metadata.iso(), "pending_events": []}
        h.repo.shares[doc["_id"]] = doc
        self.assertEqual(code(h.read, BOB, SP, "docs/report.txt"), "not_found")
        self.assertEqual([s["share_id"] for s in h.repo.legacy_pinned_shares()], [doc["_id"]])

    def test_copy_through_reference_carries_nothing(self):
        h = self.h
        out = self.api.ref_operation(h.actor(BOB), self.ref_id, {"op": "copy", "path": fsp("report.txt"),
                                                                 "target_space_id": f"personal:{BOB}",
                                                                 "target_path": fsp("mine.txt")})
        self.assertEqual(out["files"], 1)
        self.assertEqual(h.read(BOB, f"personal:{BOB}", "mine.txt"), b"v1")
        self.assertEqual(code(h.read, CAROL, f"personal:{BOB}", "mine.txt"), "not_found")
        self.assertEqual(code(self.api.ref_operation, h.actor(BOB), self.ref_id,
                              {"op": "rename", "path": fsp("report.txt"), "target_space_id": SP,
                               "target_path": fsp("x")}), "invalid_request")

    def test_reconcile_completion_suspends_dangling_active_shares(self):
        ref = self.stored(self.ref_id)
        self.h.repo.refs[self.ref_id].update(state="missing", state_reason="not_found")   # crash after the CAS
        self.assertEqual(self.h.repo.shares[self.share["share_id"]]["state"], "active")
        self.assertEqual(code(self.h.read, BOB, SP, "docs/report.txt"), "not_found")     # grants nothing already
        self.assertEqual(self.api.refs.suspend_shares(self.stored(ref["ref_id"])), 1)
        self.assertEqual(self.h.repo.shares[self.share["share_id"]]["suspended_reason"], "target_missing")


def nfs_handle(objectid, gen, parent, parent_gen=7, fileid_type=0x4e, fsid_type=7, size=None):
    """A synthetic NFS-client handle with the production NAS's layout (btrfs, connectable)."""
    import struct
    fid = struct.pack("<QQI", objectid, 257, gen)
    if fileid_type != 0x4d:
        fid += struct.pack("<QI", parent, parent_gen)
    data = bytes([1, 0, fsid_type, fileid_type]) + b"\x11" * 24 + fid
    head = struct.pack("<III", 0, objectid, 0o100000) + struct.pack("<H", size if size is not None else len(data))
    return head + data + b"\x00\x00"


class IdentityKey(unittest.TestCase):
    """D-73: a file moved to another directory keeps its identity although the NAS's handle
    carries the parent directory; a different object never compares equal."""

    def pin(self, raw, kind=fs.NFS_CLIENT_HANDLE):
        return fs.Pin(kind, raw)

    def test_parent_fields_ignored_for_known_layouts(self):
        a, b = nfs_handle(74930, 1437, 74927), nfs_handle(74930, 1437, 74929)
        self.assertNotEqual(a, b)
        self.assertEqual(self.pin(a), self.pin(b))
        self.assertEqual(hash(self.pin(a)), hash(self.pin(b)))
        # a different layout for the same object is not assumed equal (fail closed)
        self.assertNotEqual(self.pin(nfs_handle(74930, 1437, 74927, fileid_type=0x4d)), self.pin(a))

    def test_other_objects_never_equal(self):
        a = nfs_handle(74930, 1437, 74927)
        self.assertNotEqual(self.pin(a), self.pin(nfs_handle(74931, 1437, 74927)))     # another object
        self.assertNotEqual(self.pin(a), self.pin(nfs_handle(74930, 1438, 74927)))     # inode reused
        self.assertNotEqual(self.pin(a), fs.Pin(1, a))                                 # another handle type

    def test_unknown_or_malformed_layouts_compare_whole(self):
        for kw in ({"fileid_type": 0x99}, {"fsid_type": 9}):
            a, b = nfs_handle(1, 1, 2, **kw), nfs_handle(1, 1, 3, **kw)
            self.assertNotEqual(self.pin(a), self.pin(b))
        a, b = nfs_handle(1, 1, 2, size=200), nfs_handle(1, 1, 3, size=200)
        self.assertNotEqual(self.pin(a), self.pin(b))

    def test_local_handles_unchanged(self):
        self.assertEqual(fs.Pin(1, b"12345678"), fs.Pin(1, b"12345678"))
        self.assertNotEqual(fs.Pin(1, b"12345678"), fs.Pin(1, b"12345679"))
        self.assertEqual(fs.Pin(2, b"12345678" + b"AAAA"), fs.Pin(2, b"12345678" + b"BBBB"))
        self.assertEqual(refmod.object_key({"fsid": "0:1", "handle_type": 1, "handle": metadata.b64(b"12345678"),
                                            "inode": 1}), fs.identity_key(1, b"12345678").hex())


class Settings(unittest.TestCase):
    def test_sharing_disabled(self):
        h = Harness(sharing="disabled")
        try:
            h.provision(ALICE, BOB)
            h.put(ALICE, SP, "f.txt")
            self.assertEqual(code(h.api.create_share, h.actor(ALICE), SP, fsp("f.txt"), BOB, None), "access_denied")
            self.assertEqual(code(h.api.create_ref, h.actor(ALICE), SP, fsp("f.txt"), None), "ok")
        finally:
            h.close()


def _stub_pymongo():
    """A minimal pymongo stand-in (only the names mongorepo imports) when pymongo is absent."""
    try:
        import pymongo  # noqa: F401
        return
    except ImportError:
        pass
    mod, errors, wc = types.ModuleType("pymongo"), types.ModuleType("pymongo.errors"), types.ModuleType(
        "pymongo.write_concern")

    class PyMongoError(Exception):
        pass
    for name in ("AutoReconnect", "ConnectionFailure", "DuplicateKeyError", "NetworkTimeout", "OperationFailure",
                 "ServerSelectionTimeoutError"):
        setattr(errors, name, type(name, (PyMongoError,), {}))
    errors.PyMongoError = PyMongoError
    errors.NetworkTimeout.__bases__ = (errors.AutoReconnect,)
    wc.WriteConcern = lambda **kw: kw
    mod.ReturnDocument = types.SimpleNamespace(AFTER=True, BEFORE=False)
    mod.ASCENDING, mod.DESCENDING = 1, -1
    mod.errors, mod.write_concern = errors, wc
    sys.modules.update({"pymongo": mod, "pymongo.errors": errors, "pymongo.write_concern": wc})


class OutboxSequence(unittest.TestCase):
    """The RI-3b relay could assign seq N+1 while the insert of N had an unknown outcome; a
    late commit of N then appeared behind a consumer's cursor. RI-3c: N is settled first."""

    def setUp(self):
        _stub_pymongo()
        from research_storage import mongorepo
        self.mongorepo = mongorepo
        from pymongo.errors import DuplicateKeyError, NetworkTimeout
        self.DuplicateKeyError, self.NetworkTimeout = DuplicateKeyError, NetworkTimeout
        test = self

        class Outbox:
            def __init__(self):
                self.rows, self.late = {}, None
                self.timeout_next = False

            def insert_one(self, row):
                if any(r["seq"] == row["seq"] for r in self.rows.values()) or row["_id"] in self.rows:
                    raise test.DuplicateKeyError("dup")
                if self.timeout_next:
                    self.timeout_next = False
                    self.late = row                     # committed later, after the client gave up
                    raise test.NetworkTimeout("timeout")
                self.rows[row["_id"]] = row

            def commit_late(self):
                if self.late:
                    self.rows[self.late["_id"]] = self.late
                    self.late = None

            def find_one(self, flt, proj=None, sort=None):
                if sort:
                    rows = sorted(self.rows.values(), key=lambda r: r["seq"], reverse=True)
                    return rows[0] if rows else None
                return self.rows.get(flt["_id"])

        class Db:
            def __init__(self):
                self.outbox = Outbox()

            def get_collection(self, name, write_concern=None):
                return self.outbox if name == "outbox" else object()
        self.db = Db()
        self.repo = mongorepo.MongoRepository(self.db)

    def event(self, n):
        return {"event_id": f"{n:032x}", "type": "share.created"}

    def visible(self):
        return sorted((r["seq"], r["_id"]) for r in self.db.outbox.rows.values())

    def test_late_commit_never_lands_behind_a_cursor(self):
        repo, box = self.repo, self.db.outbox
        self.assertTrue(repo.append_event(self.event(1)))
        box.timeout_next = True
        with self.assertRaises(StorageError):
            repo.append_event(self.event(2))           # unknown outcome for seq 2
        box.commit_late()                              # ... it did commit
        self.assertTrue(repo.append_event(self.event(3)))
        self.assertEqual(self.visible(), [(1, f"{1:032x}"), (2, f"{2:032x}"), (3, f"{3:032x}")])

    def test_unknown_outcome_that_never_committed_is_recorded_once(self):
        repo, box = self.repo, self.db.outbox
        box.timeout_next = True
        with self.assertRaises(StorageError):
            repo.append_event(self.event(1))
        box.late = None                                # the insert was lost
        self.assertTrue(repo.append_event(self.event(2)))
        self.assertEqual(self.visible(), [(1, f"{1:032x}"), (2, f"{2:032x}")])   # retried with its own number
        self.assertFalse(repo.append_event(self.event(1)))                       # relay retry: duplicate

    def test_consumer_cursor_sees_every_event(self):
        repo, box = self.repo, self.db.outbox
        seen, cursor = [], 0
        for n in range(1, 30):
            box.timeout_next = n % 4 == 0
            try:
                repo.append_event(self.event(n))
            except StorageError:
                pass
            if n % 3 == 0:
                box.commit_late()
            for seq, eid in self.visible():
                if seq > cursor:
                    seen.append(eid)
                    cursor = seq
        box.commit_late()
        repo.append_event(self.event(99))
        for seq, eid in self.visible():
            if seq > cursor:
                seen.append(eid)
                cursor = seq
        self.assertEqual(sorted(seen), sorted(eid for _, eid in self.visible()))


if __name__ == "__main__":
    unittest.main()
