"""RI-3d offline tests: recoverable trash and resumable uploads.

Real storage engine on disposable local roots; in-memory metadata repository. Live MongoDB,
HTTP and NAS behaviour are covered by storage/scripts/ri3d_acceptance.py."""
from __future__ import annotations

import base64
import hashlib
import os
import unittest
from datetime import timedelta
from pathlib import Path

from tests.test_storage_authz import ALICE, BOB, CAROL, Harness, b, code, fsp, vc  # noqa: E402

from research_storage import metadata  # noqa: E402
from research_storage.errors import StorageError  # noqa: E402
from research_storage.operations import PREFIX_DOMAIN, SEGMENT_BYTES  # noqa: E402

SP = f"personal:{ALICE}"
SCHEMAS = vc.load_schemas()


def valid(schema: str, doc: dict) -> bool:
    v = vc.validator_for(schema, SCHEMAS)
    errors = list(v.iter_errors(doc))
    if errors:
        print(schema, [e.message for e in errors][:3])
    return not errors


def text(p: dict) -> str:
    return metadata.unb64(p["raw"]).decode()


class Base(unittest.TestCase):
    def setUp(self):
        self.h = Harness()
        self.h.provision(ALICE, BOB, CAROL)
        self.api = self.h.api
        self.personal = Path(self.h.dep.personal(ALICE))
        self.h.mkdir(ALICE, SP, "docs/sub")
        self.h.put(ALICE, SP, "docs/report.txt", b"v1")
        self.h.put(ALICE, SP, "docs/sub/deep.txt", b"deep")

    def tearDown(self):
        self.h.close()

    def a(self, pid=ALICE):
        return self.h.actor(pid)

    def names(self, pid=ALICE, space=SP, path=""):
        return sorted(text(e["name"]) for e in self.api.list_entries(self.a(pid), space, b(path) if path else None)["entries"])

    def events(self):
        return [r["event"]["type"] for r in self.h.repo.events_after(0, 1000)]

    def trash(self, path, pid=ALICE, space=SP):
        return self.api.trash_item(self.a(pid), space, fsp(path), None)


class Trash(Base):
    def test_trash_list_restore(self):
        entry = self.trash("docs/report.txt")
        self.assertTrue(valid("trash-entry.schema.json", entry))
        self.assertEqual((entry["state"], entry["kind"], entry["size_bytes"]), ("trashed", "file", 2))
        self.assertNotIn("report.txt", self.names(path="docs"))
        slot = self.personal.parent / "trash" / entry["trash_id"] / "report.txt"
        self.assertEqual(slot.read_bytes(), b"v1")                           # outside the space tree
        listed = self.api.list_trash(self.a(), SP)["entries"]
        self.assertEqual([e["trash_id"] for e in listed], [entry["trash_id"]])
        self.assertEqual(code(self.h.read, ALICE, SP, "docs/report.txt"), "not_found")
        out = self.api.restore_trash(self.a(), entry["trash_id"])
        self.assertTrue(valid("trash-entry.schema.json", out["entry"]))
        self.assertEqual((out["entry"]["state"], text(out["entry"]["restored_path"])), ("restored", "docs/report.txt"))
        self.assertEqual(self.h.read(ALICE, SP, "docs/report.txt"), b"v1")
        self.assertFalse(slot.parent.exists())
        self.assertEqual(self.api.list_trash(self.a(), SP)["entries"], [])
        self.assertEqual(self.api.restore_trash(self.a(), entry["trash_id"])["entry"]["state"], "restored")  # idempotent
        self.assertIn("item.trashed", self.events())
        self.assertIn("item.restored", self.events())

    def test_restore_conflict_never_overwrites(self):
        entry = self.trash("docs/report.txt")
        self.h.put(ALICE, SP, "docs/report.txt", b"new")
        self.assertEqual(code(self.api.restore_trash, self.a(), entry["trash_id"]), "trash_conflict")
        self.assertEqual(self.h.read(ALICE, SP, "docs/report.txt"), b"new")
        self.assertEqual(self.h.repo.get_trash(entry["trash_id"])["state"], "trashed")
        out = self.api.restore_trash(self.a(), entry["trash_id"], on_conflict="keep_both")
        self.assertEqual(text(out["entry"]["restored_path"]), "docs/report 2.txt")
        self.assertEqual(self.h.read(ALICE, SP, "docs/report 2.txt"), b"v1")
        self.assertEqual(self.h.read(ALICE, SP, "docs/report.txt"), b"new")

    def test_restore_recreates_folder_or_uses_target(self):
        e1 = self.trash("docs/sub/deep.txt")
        e2 = self.trash("docs")
        self.assertEqual(self.names(), [])
        out = self.api.restore_trash(self.a(), e1["trash_id"])          # its folder is gone: recreated
        self.assertEqual(text(out["entry"]["restored_path"]), "docs/sub/deep.txt")
        self.assertEqual(code(self.api.restore_trash, self.a(), e2["trash_id"]), "trash_conflict")
        self.h.mkdir(ALICE, SP, "elsewhere")
        out = self.api.restore_trash(self.a(), e2["trash_id"], fsp("elsewhere"))
        self.assertEqual(text(out["entry"]["restored_path"]), "elsewhere/docs")
        self.assertEqual(self.h.read(ALICE, SP, "elsewhere/docs/report.txt"), b"v1")

    def test_purge(self):
        entry = self.trash("docs")
        slot = self.personal.parent / "trash" / entry["trash_id"]
        self.assertTrue(slot.is_dir())
        out = self.api.purge_trash(self.a(), entry["trash_id"])
        self.assertTrue(valid("trash-entry.schema.json", out))
        self.assertEqual(out["state"], "purged")
        self.assertFalse(slot.exists())
        self.assertEqual(code(self.api.restore_trash, self.a(), entry["trash_id"]), "not_found")
        self.assertEqual(self.api.purge_trash(self.a(), entry["trash_id"])["state"], "purged")   # idempotent
        self.assertIn("item.purged", self.events())

    def test_expected_identity_and_failure_leave_nothing(self):
        meta = self.api.metadata(self.a(), SP, b("docs/report.txt"))
        Path(self.personal, "docs/report.txt").unlink()
        Path(self.personal, "docs/report.txt").write_bytes(b"replaced")
        self.assertEqual(code(self.api.trash_item, self.a(), SP, fsp("docs/report.txt"), meta["physical_identity"]),
                         "identity_mismatch")
        self.assertEqual(self.h.repo.trash, {})
        self.assertEqual(code(self.trash, "nope.txt"), "not_found")
        self.assertEqual(code(self.trash, ""), "invalid_request")
        self.assertEqual(self.h.read(ALICE, SP, "docs/report.txt"), b"replaced")

    def test_home_space_and_generated(self):
        home = f"home:{ALICE}"
        self.h.put(ALICE, home, "notes.txt", b"n")
        entry = self.trash("notes.txt", space=home)
        self.assertEqual(self.api.list_trash(self.a(), home)["entries"][0]["trash_id"], entry["trash_id"])
        self.assertEqual(self.api.list_trash(self.a(), SP)["entries"], [])   # per space, one physical area
        self.api.restore_trash(self.a(), entry["trash_id"])
        self.assertEqual(self.h.read(ALICE, home, "notes.txt"), b"n")
        gen = Path(self.h.dep.path("generated", ALICE, "out.txt"))
        gen.write_bytes(b"g")
        self.assertEqual(code(self.trash, "out.txt", space=f"generated:{ALICE}"), "read_only_space")


class TrashAuthorization(Base):
    def test_other_principals_and_recipients(self):
        entry = self.trash("docs/sub/deep.txt")
        for pid in (BOB, CAROL):
            self.assertEqual(code(self.api.list_trash, self.a(pid), SP), "not_found")
            self.assertEqual(code(self.api.restore_trash, self.a(pid), entry["trash_id"]), "not_found")
            self.assertEqual(code(self.api.purge_trash, self.a(pid), entry["trash_id"]), "not_found")
            self.assertEqual(code(self.trash, "docs/report.txt", pid), "not_found")
        self.api.create_share(self.a(), SP, fsp("docs"), BOB, None)
        self.assertEqual(code(self.trash, "docs/report.txt", BOB), "read_only_space")   # a recipient reads only
        self.assertEqual(code(self.trash, "docs", BOB), "read_only_space")
        self.assertEqual(code(self.api.list_trash, self.a(BOB), SP), "not_found")
        self.assertEqual(code(self.api.restore_trash, self.a(), "t_" + "0" * 32), "not_found")
        self.assertEqual(code(self.api.restore_trash, self.a(), "../x"), "invalid_request")

    def test_project_roles_and_archive(self):
        project, _ = self.api.create_project(self.a(), "P", None, None)
        space = project["space_id"]
        self.api.set_members(self.a(), project["project_id"], [{"principal_id": BOB, "role": "member"}], None)
        self.h.put(BOB, space, "data.csv", b"1,2")
        entry = self.trash("data.csv", BOB, space)
        self.assertEqual(self.api.list_trash(self.a(), space)["entries"][0]["trash_id"], entry["trash_id"])
        self.assertEqual(code(self.api.list_trash, self.a(CAROL), space), "not_found")
        self.assertEqual(code(self.api.purge_trash, self.a(BOB), entry["trash_id"]), "access_denied")
        self.api.restore_trash(self.a(BOB), entry["trash_id"])
        entry = self.trash("data.csv", BOB, space)
        self.api.set_archived(self.a(), project["project_id"], True)
        self.assertEqual(code(self.api.restore_trash, self.a(BOB), entry["trash_id"]), "read_only_space")
        self.assertEqual(len(self.api.list_trash(self.a(BOB), space)["entries"]), 1)  # read access still lists
        self.api.set_archived(self.a(), project["project_id"], False)
        self.assertEqual(self.api.purge_trash(self.a(), entry["trash_id"])["state"], "purged")
        self.api.set_members(self.a(), project["project_id"], [{"principal_id": BOB, "role": "removed"}], None)
        self.assertEqual(code(self.api.list_trash, self.a(BOB), space), "not_found")


class TrashReferences(Base):
    def setUp(self):
        super().setUp()
        self.share, _ = self.api.create_share(self.a(), SP, fsp("docs"), BOB, None)
        self.file_share, _ = self.api.create_share(self.a(), SP, fsp("docs/report.txt"), CAROL, None)
        self.deep, _ = self.api.create_ref(self.a(), SP, fsp("docs/sub/deep.txt"), None)

    def read_ref(self, pid, ref_id):
        with self.api.open_ref_content(self.a(pid), ref_id, None) as reader:
            return b"".join(reader.chunks())

    def test_trashed_items_unreachable_until_restored(self):
        entry = self.trash("docs")
        self.assertEqual(sorted(entry["affected_refs"]), sorted([self.share["ref_id"], self.file_share["ref_id"],
                                                                 self.deep["ref_id"]]))
        for ref_id in entry["affected_refs"]:
            ref = self.h.repo.get_ref(ref_id)
            self.assertEqual((ref["state"], ref["trash_id"]), ("trashed", entry["trash_id"]))
            self.assertTrue(valid("file-ref.schema.json", self.api.refs.public(ref, full=True)))
        self.assertEqual(self.api.get_share(self.a(), self.share["share_id"])["suspended_reason"], "target_trashed")
        # recipients: nothing by path, reference or listing
        self.assertEqual(code(self.h.read, BOB, SP, "docs/report.txt"), "not_found")
        self.assertEqual(code(self.read_ref, BOB, self.share["ref_id"]), "not_found")
        self.assertEqual(code(self.read_ref, CAROL, self.file_share["ref_id"]), "not_found")
        self.assertEqual(self.api.list_shares(self.a(BOB), "recipient")["shares"], [])
        # owner: the reference says the item is gone, re-confirmation is refused
        self.assertEqual(code(self.read_ref, ALICE, self.deep["ref_id"]), "reference_missing")
        self.h.mkdir(ALICE, SP, "docs/sub")
        self.h.put(ALICE, SP, "docs/sub/deep.txt", b"impostor")
        ident = self.api.metadata(self.a(), SP, b("docs/sub/deep.txt"))["physical_identity"]
        self.assertEqual(code(self.api.reconfirm_ref, self.a(), self.deep["ref_id"], ident, True), "invalid_request")
        self.assertEqual(code(self.h.read, BOB, SP, "docs/sub/deep.txt"), "not_found")   # the impostor is not shared
        # restore (the path is taken by the new folder: keep both), shares resume
        out = self.api.restore_trash(self.a(), entry["trash_id"], on_conflict="keep_both")
        self.assertEqual(text(out["entry"]["restored_path"]), "docs 2")
        self.assertEqual(sorted(out["resumed_shares"]), sorted([self.share["share_id"], self.file_share["share_id"]]))
        self.assertEqual(text(self.h.repo.get_ref(self.deep["ref_id"])["last_path"]), "docs 2/sub/deep.txt")
        self.assertEqual(self.read_ref(ALICE, self.deep["ref_id"]), b"deep")
        self.assertEqual(self.h.read(BOB, SP, "docs 2/report.txt"), b"v1")
        self.assertEqual(self.read_ref(CAROL, self.file_share["ref_id"]), b"v1")
        self.assertEqual(self.api.get_share(self.a(), self.share["share_id"])["state"], "active")

    def test_revoked_share_stays_revoked_and_purge_is_final(self):
        entry = self.trash("docs/report.txt")
        self.api.revoke_share(self.a(), self.file_share["share_id"])
        out = self.api.restore_trash(self.a(), entry["trash_id"])
        self.assertEqual(out["resumed_shares"], [])
        self.assertEqual(code(self.read_ref, CAROL, self.file_share["ref_id"]), "access_revoked")
        entry = self.trash("docs")
        self.api.purge_trash(self.a(), entry["trash_id"])
        for ref_id in (self.share["ref_id"], self.deep["ref_id"]):
            ref = self.h.repo.get_ref(ref_id)
            self.assertEqual((ref["state"], ref["state_reason"]), ("missing", "purged"))
            self.assertNotIn("trash_id", ref)
            self.assertTrue(valid("file-ref.schema.json", self.api.refs.public(ref, full=True)))
        self.assertEqual(self.api.get_share(self.a(), self.share["share_id"])["state"], "suspended")
        self.assertEqual(code(self.h.read, BOB, SP, "docs/report.txt"), "not_found")


class TrashRecovery(Base):
    def test_failures_and_interrupted_operations(self):
        api, repo, engine = self.api, self.h.repo, self.h.engine
        ref, _ = api.create_ref(self.a(), SP, fsp("docs/report.txt"), None)
        real = engine.trash

        def fail_after(*a, **k):
            real(*a, **k)
            raise StorageError("operation_failed", "fsync after rename")

        def fail_before(*a, **k):
            raise StorageError("operation_failed", "before rename")
        engine.trash = fail_before                       # nothing moved: everything undone
        self.assertEqual(code(self.trash, "docs/report.txt"), "operation_failed")
        self.assertEqual((repo.trash, repo.get_ref(ref["ref_id"])["state"]), ({}, "active"))
        engine.trash = fail_after                        # moved: the trash is completed
        entry = self.trash("docs/report.txt")
        engine.trash = real
        self.assertEqual((entry["state"], repo.get_ref(ref["ref_id"])["state"]), ("trashed", "trashed"))
        self.api.restore_trash(self.a(), entry["trash_id"])
        # a hard crash leaves pending / restoring records: recover finishes or undoes them
        now0 = {"pending": 0, "restoring": 0, "purging": 0}
        entry = self.trash("docs/sub/deep.txt")
        repo.trash[entry["trash_id"]]["state"] = "pending"
        self.assertEqual(api.trash.recover(min_age=now0)["finished"], 1)
        self.assertEqual(repo.get_trash(entry["trash_id"])["state"], "trashed")
        ghost = dict(repo.get_trash(entry["trash_id"]), _id="t_" + "1" * 32, trash_id="t_" + "1" * 32,
                     state="pending", original_path=fsp("docs/sub"), pending_events=[])
        repo.trash[ghost["_id"]] = ghost                 # the rename never happened
        self.assertEqual(api.trash.recover(min_age=now0)["undone"], 1)
        self.assertNotIn(ghost["_id"], repo.trash)
        repo.trash[entry["trash_id"]]["state"] = "restoring"
        os.rename(self.personal.parent / "trash" / entry["trash_id"] / "deep.txt", self.personal / "docs/sub/deep.txt")
        self.assertEqual(api.trash.recover(min_age=now0)["finished"], 1)
        self.assertEqual(text(repo.get_trash(entry["trash_id"])["restored_path"]), "docs/sub/deep.txt")
        self.assertEqual(self.h.read(ALICE, SP, "docs/sub/deep.txt"), b"deep")
        self.assertEqual(repo.get_ref(ref["ref_id"])["state"], "active")


class Uploads(Base):
    def create(self, name="big.bin", length=10, pid=ALICE, space=SP, directory="docs", **kw):
        return self.api.uploads.create(self.a(pid), space, fsp(directory), fsp(name), length, kw.get("on_conflict", "fail"),
                                       kw.get("sha256"))

    def append(self, doc, data, offset=None, pid=ALICE, checksum=True):
        value = ("sha256 " + base64.b64encode(hashlib.sha256(data).digest()).decode()) if checksum else None
        return self.api.uploads.append(self.a(pid), doc["upload_id"], doc["offset"] if offset is None else offset,
                                       [data], value)

    def staged(self, doc, pid=ALICE) -> Path:
        return Path(self.h.dep.path("users", pid, "uploads", doc["upload_id"]))

    def test_large_upload_in_chunks_is_invisible_until_published(self):
        chunk = os.urandom(1 << 20)
        length = 20 * len(chunk) + 7                                       # above max_put_bytes (16 MiB here)
        doc = self.create(length=length)
        self.assertTrue(valid("upload.schema.json", doc))
        self.assertEqual(self.names(path="docs"), ["report.txt", "sub"])
        offset = 0
        for i in range(20):
            doc = self.append(doc, chunk)
            offset += len(chunk)
            self.assertEqual((doc["offset"], doc["state"]), (offset, "uploading"))
        self.assertEqual(self.api.uploads.get(self.a(), doc["upload_id"])["offset"], offset)
        self.assertEqual(self.names(path="docs"), ["report.txt", "sub"])   # still invisible
        doc = self.append(doc, b"1234567")
        self.assertEqual(doc["state"], "complete")
        out = self.api.uploads.complete(self.a(), doc["upload_id"], None, None)
        self.assertTrue(valid("upload.schema.json", out))
        self.assertEqual((out["state"], text(out["published_path"])), ("published", "docs/big.bin"))
        data = self.h.read(ALICE, SP, "docs/big.bin")
        self.assertEqual((len(data), data[:len(chunk)], data[-7:]), (length, chunk, b"1234567"))
        self.assertFalse(self.staged(doc).exists())
        self.assertEqual(self.api.uploads.complete(self.a(), doc["upload_id"], None, None)["state"], "published")
        self.assertEqual(self.api.uploads.list(self.a())["uploads"], [])

    def test_offsets_checksums_and_interruption(self):
        doc = self.create(length=10)
        self.assertEqual(code(self.append, doc, b"abc", offset=3), "offset_mismatch")
        self.assertEqual(code(self.api.uploads.append, self.a(), doc["upload_id"], 0, [b"abc"],
                              "sha256 " + base64.b64encode(b"\0" * 32).decode()), "checksum_mismatch")
        self.assertEqual((self.api.uploads.get(self.a(), doc["upload_id"])["offset"], self.staged(doc).stat().st_size),
                         (0, 0))                                            # nothing of the bad chunk kept
        doc = self.append(doc, b"abc")

        def cut():
            yield b"defg"
            raise StorageError("operation_failed", "upload_interrupted:ClientDisconnect")
        self.assertEqual(code(self.api.uploads.append, self.a(), doc["upload_id"], 3, cut(), None), "operation_failed")
        doc = self.api.uploads.get(self.a(), doc["upload_id"])
        self.assertEqual(doc["offset"], 7)                                  # received bytes kept (tus)
        def cut2():
            yield b"hi"
            raise StorageError("operation_failed", "upload_interrupted:ClientDisconnect")
        self.assertEqual(code(self.api.uploads.append, self.a(), doc["upload_id"], 7, cut2(),
                              "sha256 " + base64.b64encode(hashlib.sha256(b"hi").digest()).decode()),
                         "operation_failed")
        self.assertEqual(self.api.uploads.get(self.a(), doc["upload_id"])["offset"], 7)   # checksummed: all or nothing
        self.assertEqual(code(self.append, doc, b"hijk"), "payload_too_large")
        self.assertEqual(code(self.api.uploads.complete, self.a(), doc["upload_id"], None, None), "upload_incomplete")
        # a stale tail written before a crash (never acknowledged) is dropped by the next append
        with open(self.staged(doc), "ab") as f:
            f.write(b"garbage")
        doc = self.append(doc, b"hij")
        self.assertEqual(doc["state"], "complete")
        self.api.uploads.complete(self.a(), doc["upload_id"], None, None)
        self.assertEqual(self.h.read(ALICE, SP, "docs/big.bin"), b"abcdefghij")

    def test_prefix_proof_matches_spark_chat(self):
        doc = self.create(length=10)
        doc = self.append(doc, b"0123456")
        proof = self.api.uploads.prefix(self.a(), doc["upload_id"])
        chain = hashlib.sha256(PREFIX_DOMAIN).digest()   # no complete 32 MiB segment
        self.assertEqual(SEGMENT_BYTES, 32 << 20)
        self.assertEqual((proof["offset"], proof["prefix_chain"], proof["tail_sha256"]),
                         (7, chain.hex(), hashlib.sha256(b"0123456").hexdigest()))

    def test_conflicts_never_overwrite(self):
        doc = self.create(name="report.txt", length=3)
        self.append(doc, b"new")
        self.assertEqual(code(self.api.uploads.complete, self.a(), doc["upload_id"], None, None), "already_exists")
        self.assertEqual(self.api.uploads.get(self.a(), doc["upload_id"])["state"], "complete")
        self.assertEqual(self.h.read(ALICE, SP, "docs/report.txt"), b"v1")
        out = self.api.uploads.complete(self.a(), doc["upload_id"], None, "keep_both")
        self.assertEqual(text(out["published_path"]), "docs/report 2.txt")
        self.assertEqual(self.h.read(ALICE, SP, "docs/report.txt"), b"v1")
        doc = self.create(name="x.txt", length=1, on_conflict="keep_both")
        self.append(doc, b"x")
        out = self.api.uploads.complete(self.a(), doc["upload_id"], fsp("renamed.txt"), None)
        self.assertEqual(text(out["published_path"]), "docs/renamed.txt")
        doc = self.create(name="y.txt", length=1, sha256="0" * 64)
        self.append(doc, b"y")
        self.assertEqual(code(self.api.uploads.complete, self.a(), doc["upload_id"], None, None), "checksum_mismatch")
        self.assertNotIn("y.txt", self.names(path="docs"))

    def test_zero_length_and_cancel_and_expiry(self):
        doc = self.create(name="empty", length=0)
        self.assertEqual(doc["state"], "complete")
        self.assertEqual(self.api.uploads.complete(self.a(), doc["upload_id"], None, None)["state"], "published")
        self.assertEqual(self.h.read(ALICE, SP, "docs/empty"), b"")
        doc = self.create(length=5)
        self.append(doc, b"ab")
        self.assertEqual(self.api.uploads.cancel(self.a(), doc["upload_id"])["state"], "cancelled")
        self.assertFalse(self.staged(doc).exists())
        self.assertEqual(code(self.append, doc, b"cd", offset=2), "upload_gone")
        doc = self.create(length=5)
        self.append(doc, b"ab")
        old = metadata.iso(metadata.now() - timedelta(days=8))
        self.h.repo.uploads[doc["upload_id"]]["updated_at"] = old
        self.assertEqual(self.api.uploads.expire(), {"expired": 1, "failed": 0})
        self.assertFalse(self.staged(doc).exists())
        self.assertEqual(self.api.uploads.get(self.a(), doc["upload_id"])["state"], "expired")

    def test_authorization(self):
        doc = self.create(length=2)
        for fn in (lambda pid: self.api.uploads.get(self.a(pid), doc["upload_id"]),
                   lambda pid: self.append(doc, b"x", pid=pid),
                   lambda pid: self.api.uploads.complete(self.a(pid), doc["upload_id"], None, None),
                   lambda pid: self.api.uploads.cancel(self.a(pid), doc["upload_id"]),
                   lambda pid: self.api.uploads.prefix(self.a(pid), doc["upload_id"])):
            self.assertEqual(code(fn, BOB), "not_found")
        self.assertEqual(code(self.create, pid=BOB), "not_found")                       # another's Personal
        self.api.create_share(self.a(), SP, fsp("docs"), BOB, None)
        self.assertEqual(code(self.create, pid=BOB), "read_only_space")                 # a shared folder
        self.assertEqual(code(self.create, directory="docs/report.txt"), "not_a_directory")
        self.assertEqual(code(self.create, name="a/b"), "invalid_request")
        self.assertEqual(code(self.create, space=f"generated:{ALICE}", directory=""), "read_only_space")
        # the destination is authorized again at completion
        project, _ = self.api.create_project(self.a(), "P", None, None)
        self.api.set_members(self.a(), project["project_id"], [{"principal_id": BOB, "role": "member"}], None)
        doc = self.create(pid=BOB, space=project["space_id"], directory="", length=1)
        self.append(doc, b"z", pid=BOB)
        self.api.set_members(self.a(), project["project_id"], [{"principal_id": BOB, "role": "removed"}], None)
        self.assertEqual(code(self.api.uploads.complete, self.a(BOB), doc["upload_id"], None, None), "not_found")
        self.assertEqual(self.names(space=project["space_id"]), [])


if __name__ == "__main__":
    unittest.main()
