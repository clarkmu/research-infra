"""RI-3b offline tests: the access decision point, delegation, principal status, sharing with
identity pins, projects, outbox, service authentication and configuration refusals.

The real storage engine runs on disposable local roots; the metadata repository is the
in-memory fake (tests/fake_repository.py) with MongoDB's semantics. The HTTP framework and
pymongo are exercised by the live acceptance harness (storage/scripts/api_acceptance.py)."""
from __future__ import annotations

import json
import os
import socket
import stat
import tempfile
import threading
import time
import unittest
from datetime import timedelta
from pathlib import Path

from tests.storage_fixtures import Deployment, remove_tree  # noqa: E402  (adds storage/ to sys.path)
from tests.fake_repository import FakeRepository  # noqa: E402

from research_storage import authz, layout, metadata, outbox, principals, server, serviceauth  # noqa: E402
from research_storage import safefs as fs  # noqa: E402
from research_storage.api import ApiSettings, StorageApi  # noqa: E402
from research_storage.errors import StorageError  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
import sys  # noqa: E402
sys.path.insert(0, str(ROOT / "scripts"))
import validate_contracts as vc  # noqa: E402

ALICE, BOB, CAROL, DAVE, EVE, FRANK = ("a1" * 16, "b2" * 16, "c3" * 16, "d4" * 16, "e5" * 16, "f6" * 16)
APP = "spark-chat-test"


def b(path: str) -> str:
    return metadata.b64(path.encode())


def fsp(path: str) -> dict:
    return {"raw": b(path)}


def code(fn, *args, **kwargs) -> str:
    try:
        fn(*args, **kwargs)
    except StorageError as exc:
        return exc.code
    return "ok"


class Harness:
    """A disposable deployment with the full RI-3b stack minus HTTP and pymongo."""

    def __init__(self, *, sharing="ref", max_age=60):
        self.dep = Deployment()
        self.engine = self.dep.start()
        self.storage_id = self.dep.config["persistent"]["storage_id"]
        self.repo = FakeRepository(self.storage_id)
        self.registry = os.path.join(self.dep.base, "state", "principals.json")
        self.write_registry({ALICE: "active", BOB: "active", CAROL: "active", DAVE: "disabled", FRANK: "active"},
                            no_app={FRANK})
        self.source = principals.SyntheticSource(self.registry)
        self.statuses = principals.StatusVerifier(self.repo, self.source, max_age)
        self.relay = outbox.Relay(self.repo)
        self.policy = authz.Policy(self.repo, self.statuses, self.storage_id)
        self.api = StorageApi(self.engine, self.repo, self.policy, self.statuses, self.relay,
                              ApiSettings(storage_id=self.storage_id, environment="dev", sharing=sharing,
                                          max_put_bytes=16 << 20), source=self.source)
        self.caller = authz.Caller("ri-test-app", APP, frozenset({"act_for_principals"}), os.geteuid())

    def write_registry(self, statuses: dict, no_app=()):
        doc = {"version": 1, "principals": {pid: {"status": st, "applications": {} if pid in no_app else {APP: ["user"]}}
                                            for pid, st in statuses.items()}}
        tmp = self.registry + ".tmp"
        with open(tmp, "w") as f:
            json.dump(doc, f)
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.registry)

    def actor(self, pid):
        return self.api.actor(self.caller, pid)

    def provision(self, *pids):
        for pid in pids:
            self.api.provision(self.actor(pid))

    def put(self, pid, space_id, path, data: bytes = b"x"):
        return self.api.create_file(self.actor(pid), space_id, b(path), [data])

    def read(self, pid, space_id, path) -> bytes:
        with self.api.open_content(self.actor(pid), space_id, b(path)) as reader:
            return b"".join(reader.chunks())

    def mkdir(self, pid, space_id, path):
        return self.api.operation(self.actor(pid), space_id, {"op": "mkdir", "path": fsp(path), "parents": True})

    def op(self, pid, space_id, op, path, target_path, target_space=None, **extra):
        body = {"op": op, "path": fsp(path), "target_path": fsp(target_path), **extra}
        if target_space:
            body["target_space_id"] = target_space
        return self.api.operation(self.actor(pid), space_id, body)

    def close(self):
        self.dep.close()


class Base(unittest.TestCase):
    def setUp(self):
        self.h = Harness()
        self.h.provision(ALICE, BOB, CAROL)
        self.api = self.h.api

    def tearDown(self):
        self.h.close()


class PrincipalStatus(Base):
    def test_active_unknown_disabled_and_application(self):
        self.assertEqual(self.h.actor(ALICE).principal_id, ALICE)
        self.assertEqual(code(self.h.actor, EVE), "principal_not_active")       # unknown
        self.assertEqual(code(self.h.actor, DAVE), "principal_not_active")      # disabled
        self.assertEqual(code(self.h.actor, FRANK), "application_not_permitted")
        self.assertEqual(code(self.h.actor, "A1" * 16), "invalid_request")       # forged / malformed id
        self.assertEqual(code(self.h.actor, None), "invalid_request")

    def test_capability_required_for_delegation(self):
        caller = authz.Caller("ri-ops", None, frozenset({"admin"}), os.geteuid())
        self.assertEqual(code(self.api.actor, caller, ALICE), "client_not_permitted")

    def test_stale_mirror_fails_closed_and_fresh_mirror_survives_source_outage(self):
        h = self.h
        h.actor(ALICE)                      # mirror fresh
        os.chmod(h.registry, 0o000) if os.geteuid() != 0 else None
        os.rename(h.registry, h.registry + ".away")
        self.assertEqual(h.actor(ALICE).principal_id, ALICE)      # within max_age: mirror used
        h.statuses.clock = lambda: metadata.now() + timedelta(seconds=61)
        self.assertEqual(code(h.actor, ALICE), "principal_status_unavailable")   # stale + no source
        os.rename(h.registry + ".away", h.registry)
        os.chmod(h.registry, 0o600)
        self.assertEqual(h.actor(ALICE).principal_id, ALICE)      # refreshed
        doc = h.repo.get_status(ALICE)
        self.assertEqual(doc["source"], "synthetic")
        self.assertTrue(vc.validator_for("principal-status.schema.json", vc.load_schemas()).is_valid(
            {k: v for k, v in doc.items() if k != "_id"}))

    def test_disable_takes_effect_at_refresh_or_invalidation(self):
        h = self.h
        h.actor(BOB)
        h.write_registry({ALICE: "active", BOB: "disabled", CAROL: "active"})
        self.assertEqual(h.actor(BOB).principal_id, BOB)          # mirror still fresh (bounded staleness)
        admin = authz.Caller("ri-ops", None, frozenset({"admin"}), os.geteuid())
        self.assertEqual(code(self.api.invalidate_status, h.caller, BOB), "client_not_permitted")
        self.assertTrue(self.api.invalidate_status(admin, BOB)["invalidated"])
        self.assertEqual(code(h.actor, BOB), "principal_not_active")  # next request

    def test_unknown_after_removal_from_source(self):
        h = self.h
        h.actor(CAROL)
        h.write_registry({ALICE: "active", BOB: "active"})
        h.statuses.clock = lambda: metadata.now() + timedelta(seconds=120)
        self.assertEqual(code(h.actor, CAROL), "principal_not_active")
        self.assertIsNone(h.repo.get_status(CAROL))

    def test_database_unavailable_fails_closed(self):
        self.h.repo.down = True
        self.assertEqual(code(self.h.actor, ALICE), "metadata_unavailable")


class PersonalHomeGenerated(Base):
    def test_owner_full_access_and_others_see_nothing(self):
        h = self.h
        sp = f"personal:{ALICE}"
        h.mkdir(ALICE, sp, "data/sub")
        h.put(ALICE, sp, "data/a.txt", b"alpha")
        self.assertEqual(h.read(ALICE, sp, "data/a.txt"), b"alpha")
        names = [e["name"]["text"] for e in self.api.list_entries(h.actor(ALICE), sp, b("data"))["entries"]]
        self.assertEqual(names, ["sub", "a.txt"])
        meta = self.api.metadata(h.actor(ALICE), sp, b("data/a.txt"))
        self.assertIn("physical_identity", meta)
        h.op(ALICE, sp, "rename", "data/a.txt", "data/b.txt")
        h.op(ALICE, sp, "copy", "data/b.txt", "data/sub/c.txt")
        h.op(ALICE, sp, "move", "data/sub/c.txt", "d.txt")
        # Bob and Carol: every action is not_found, whether or not the item exists.
        for pid in (BOB, CAROL):
            a = h.actor(pid)
            for path in ("data/b.txt", "nope.txt", ""):
                self.assertEqual(code(self.api.metadata, a, sp, b(path)), "not_found")
                self.assertEqual(code(self.api.list_entries, a, sp, b(path)), "not_found")
            self.assertEqual(code(self.api.open_content, a, sp, b("data/b.txt")), "not_found")
            self.assertEqual(code(h.put, pid, sp, "x.txt"), "not_found")
            self.assertEqual(code(h.op, pid, sp, "rename", "d.txt", "e.txt"), "not_found")
            self.assertEqual(code(h.op, pid, sp, "copy", "d.txt", "d.txt", f"personal:{pid}"), "not_found")
            self.assertEqual(code(h.op, pid, f"personal:{pid}", "copy", "x", "x", sp), "not_found")

    def test_absent_and_unauthorized_errors_are_identical(self):
        h = self.h
        h.put(ALICE, f"personal:{ALICE}", "secret.txt")
        errors = []
        for path in ("secret.txt", "absent.txt"):
            try:
                self.api.metadata(h.actor(BOB), f"personal:{ALICE}", b(path))
            except StorageError as exc:
                errors.append(exc.to_contract())
        self.assertEqual(errors[0], errors[1])
        self.assertEqual(errors[0]["error"]["message"], "File not available. Access may have been revoked.")
        # an unprovisioned principal's space looks the same
        self.assertEqual(code(self.api.metadata, h.actor(BOB), f"personal:{EVE}", ""), "not_found")

    def test_home_is_private_and_not_shareable(self):
        h = self.h
        h.put(ALICE, f"home:{ALICE}", ".bashrc", b"x")
        self.assertEqual(h.read(ALICE, f"home:{ALICE}", ".bashrc"), b"x")
        self.assertEqual(code(h.read, BOB, f"home:{ALICE}", ".bashrc"), "not_found")
        self.assertEqual(code(self.api.create_share, h.actor(ALICE), f"home:{ALICE}", fsp(".bashrc"), BOB, None),
                         "access_denied")
        h.op(ALICE, f"home:{ALICE}", "copy", ".bashrc", "bashrc-copy", f"personal:{ALICE}")

    def test_generated_results_private_and_read_only(self):
        h = self.h
        gen = h.dep.path("generated", ALICE, "run1")
        os.mkdir(gen, 0o700)
        Path(gen, "out.csv").write_bytes(b"1,2")
        os.chmod(os.path.join(gen, "out.csv"), 0o600)
        sp = f"generated:{ALICE}"
        self.assertEqual(h.read(ALICE, sp, "run1/out.csv"), b"1,2")
        self.assertEqual(self.api.metadata(h.actor(ALICE), sp, b("run1"))["access"], "read")
        self.assertEqual(code(h.put, ALICE, sp, "run1/new.csv"), "read_only_space")
        self.assertEqual(code(h.op, ALICE, sp, "rename", "run1/out.csv", "run1/o.csv"), "read_only_space")
        self.assertEqual(code(h.op, ALICE, sp, "move", "run1/out.csv", "out.csv", f"personal:{ALICE}"),
                         "read_only_space")
        h.op(ALICE, sp, "copy", "run1/out.csv", "out.csv", f"personal:{ALICE}")      # copy out is allowed
        self.assertEqual(code(h.read, BOB, sp, "run1/out.csv"), "not_found")
        self.assertEqual(code(self.api.create_share, h.actor(ALICE), sp, fsp("run1"), BOB, None), "access_denied")
        kinds = [s["space_id"].split(":")[0] for s in self.api.list_spaces(h.actor(ALICE))["spaces"]]
        self.assertEqual(kinds, ["personal", "home", "generated"])
        self.assertNotIn(sp, [s["space_id"] for s in self.api.list_spaces(h.actor(BOB))["spaces"]])

    def test_generated_results_published_only_by_publish_generated_client_into_own_space(self):
        # INT-1: the application client with publish_generated writes the acting principal's own
        # Generated space; never another principal's, and never without the capability.
        h = self.h
        publisher = authz.Caller("ri-test-app", APP, frozenset({"act_for_principals", "publish_generated"}),
                                 os.geteuid())
        alice, bob = self.api.actor(publisher, ALICE), self.api.actor(publisher, BOB)
        sp = f"generated:{ALICE}"
        self.api.operation(alice, sp, {"op": "mkdir", "path": fsp("conv/turn"), "parents": True})
        self.api.create_file(alice, sp, b("conv/turn/result.csv"), [b"a,b\n1,2\n"])
        self.assertEqual(h.read(ALICE, sp, "conv/turn/result.csv"), b"a,b\n1,2\n")
        self.assertEqual(self.api.metadata(alice, sp, b("conv"))["access"], "write")
        self.assertEqual(self.api.metadata(h.actor(ALICE), sp, b("conv"))["access"], "read")
        self.assertEqual(code(h.put, ALICE, sp, "conv/turn/other.csv"), "read_only_space")
        self.assertEqual(code(self.api.create_file, bob, sp, b("conv/x.csv"), [b"x"]), "not_found")
        self.assertEqual(code(self.api.open_content, bob, sp, b("conv/turn/result.csv")), "not_found")
        self.assertEqual(code(self.api.create_share, alice, sp, fsp("conv"), BOB, None), "access_denied")

    def test_provisioning_is_idempotent_and_bound(self):
        h = self.h
        first = self.api.provision(h.actor(ALICE))
        second = self.api.provision(h.actor(ALICE))
        self.assertEqual(first, second)
        v = vc.validator_for("space.schema.json", vc.load_schemas())
        for s in first["spaces"]:
            self.assertTrue(v.is_valid(s), s)
        # a replaced space directory is refused, not silently re-bound
        personal = h.dep.personal(CAROL)
        os.rename(personal, personal + ".old")
        os.mkdir(personal, 0o700)
        self.assertEqual(code(h.put, CAROL, f"personal:{CAROL}", "a.txt"), "invalid_configuration")
        self.assertEqual(code(self.api.provision, h.actor(CAROL)), "invalid_configuration")


class Projects(Base):
    def setUp(self):
        super().setUp()
        project, created = self.api.create_project(self.h.actor(ALICE), "Lab Data", "desc", None)
        self.assertTrue(created)
        self.pid = project["project_id"]
        self.sp = f"project:{self.pid}"

    def members(self, *changes, actor=ALICE, expected=None):
        return self.api.set_members(self.h.actor(actor), self.pid,
                                    [{"principal_id": p, "role": r} for p, r in changes], expected)

    def test_project_contract_and_owner_member_permissions(self):
        h = self.h
        doc = self.api.get_project(h.actor(ALICE), self.pid)
        self.assertTrue(vc.validator_for("project.schema.json", vc.load_schemas()).is_valid(doc), doc)
        self.members((BOB, "member"))
        h.put(BOB, self.sp, "bob.txt", b"b")
        h.mkdir(BOB, self.sp, "dir")
        h.op(BOB, self.sp, "rename", "bob.txt", "bob2.txt")
        self.assertEqual(h.read(ALICE, self.sp, "bob2.txt"), b"b")
        self.assertEqual(code(self.members, (CAROL, "member"), actor=BOB), "access_denied")
        self.assertEqual(code(self.api.set_archived, h.actor(BOB), self.pid, True), "access_denied")
        # Carol: no listing, metadata, project record or administration
        for fn, args in ((self.api.list_entries, (self.sp, "")), (self.api.metadata, (self.sp, b("bob2.txt"))),
                         (self.api.get_project, (self.pid,))):
            self.assertEqual(code(fn, h.actor(CAROL), *args), "not_found")
        self.assertEqual(code(self.members, (CAROL, "owner"), actor=CAROL), "not_found")
        self.assertNotIn(self.sp, [s["space_id"] for s in self.api.list_spaces(h.actor(CAROL))["spaces"]])
        self.assertEqual(self.api.list_projects(h.actor(CAROL))["projects"], [])

    def test_membership_changes_take_effect_on_the_next_request(self):
        h = self.h
        self.members((BOB, "member"))
        h.put(BOB, self.sp, "f.txt")
        self.members((BOB, "removed"))
        self.assertEqual(code(h.read, BOB, self.sp, "f.txt"), "not_found")
        self.members((BOB, "owner"))
        self.members((CAROL, "member"), actor=BOB)
        self.members((ALICE, "member"), actor=BOB)       # role change
        self.assertEqual(code(self.members, (CAROL, "owner"), actor=ALICE), "access_denied")
        self.assertEqual(code(self.members, (BOB, "removed"), actor=BOB), "last_owner")
        self.assertEqual(code(self.members, (DAVE, "member"), actor=BOB), "recipient_not_eligible")
        self.assertEqual(code(self.members, (EVE, "member"), actor=BOB), "recipient_not_eligible")
        before = self.api.get_project(h.actor(BOB), self.pid)["grants_version"]
        self.members((CAROL, "member"), actor=BOB)         # no change: idempotent
        self.assertEqual(self.api.get_project(h.actor(BOB), self.pid)["grants_version"], before)
        self.assertEqual(code(self.members, (CAROL, "owner"), actor=BOB, expected=before - 1), "concurrent_change")

    def test_archive_makes_the_project_read_only(self):
        h = self.h
        self.members((BOB, "member"))
        h.put(BOB, self.sp, "f.txt")
        self.api.set_archived(h.actor(ALICE), self.pid, True)
        self.assertEqual(h.read(BOB, self.sp, "f.txt"), b"x")
        self.assertEqual(code(h.put, BOB, self.sp, "g.txt"), "read_only_space")
        self.assertEqual(code(h.put, ALICE, self.sp, "g.txt"), "read_only_space")
        spaces = {s["space_id"]: s for s in self.api.list_spaces(h.actor(BOB))["spaces"]}
        self.assertEqual(spaces[self.sp]["state"], "archived")
        self.api.set_archived(h.actor(ALICE), self.pid, False)
        h.put(BOB, self.sp, "g.txt")

    def test_events_for_every_membership_change(self):
        h = self.h
        self.members((BOB, "member"))
        self.members((BOB, "owner"))
        self.members((BOB, "removed"))
        self.api.set_archived(h.actor(ALICE), self.pid, True)
        events = h.repo.events_after(0, 100)
        types = [r["event"]["type"] for r in events]
        self.assertEqual(types, ["project.member_added", "project.member_added", "project.role_changed",
                                 "project.member_removed", "project.archived"])
        v = vc.validator_for("event.schema.json", vc.load_schemas())
        for r in events:
            self.assertTrue(v.is_valid(r["event"]), r["event"])
        self.assertEqual(h.repo.pending_summary()["count"], 0)

    def test_concurrent_membership_changes_stay_consistent(self):
        h = self.h
        people = [f"{i:02x}" * 16 for i in range(0x10, 0x20)]
        h.write_registry({**{p: "active" for p in people}, ALICE: "active", BOB: "active", CAROL: "active"})
        errors = []

        def add(p):
            try:
                self.members((p, "member"))
            except StorageError as exc:
                errors.append(exc.code)

        threads = [threading.Thread(target=add, args=(p,)) for p in people]
        [t.start() for t in threads]
        [t.join() for t in threads]
        doc = self.api.get_project(h.actor(ALICE), self.pid)
        added = len(doc["members"]) - 1
        self.assertEqual(added + len(errors), len(people))
        self.assertTrue(set(errors) <= {"concurrent_change"})
        self.assertEqual(doc["grants_version"], 1 + added)
        added_events = [r for r in h.repo.events_after(0, 1000) if r["event"]["type"] == "project.member_added"]
        self.assertEqual(len(added_events), 1 + added)

    def test_idempotent_creation(self):
        h = self.h
        a, created_a = self.api.create_project(h.actor(BOB), "P", None, "req-0001-abcdef")
        b_, created_b = self.api.create_project(h.actor(BOB), "P", None, "req-0001-abcdef")
        self.assertTrue(created_a)
        self.assertFalse(created_b)
        self.assertEqual(a, b_)
        c, _ = self.api.create_project(h.actor(CAROL), "P", None, "req-0001-abcdef")
        self.assertNotEqual(c["project_id"], a["project_id"])
        self.assertEqual(code(self.api.create_project, h.actor(BOB), " ", None, None), "invalid_request")
        self.assertEqual(code(self.api.create_project, h.actor(BOB), "x\x07", None, None), "invalid_request")


class Shares(Base):
    def setUp(self):
        super().setUp()
        h = self.h
        self.sp = f"personal:{ALICE}"
        h.mkdir(ALICE, self.sp, "shared/inner")
        h.put(ALICE, self.sp, "shared/inner/data.txt", b"shared bytes")
        h.put(ALICE, self.sp, "private.txt", b"private")
        self.share, created = self.api.create_share(h.actor(ALICE), self.sp, fsp("shared"), BOB, None)
        self.assertTrue(created)

    def test_contract_and_recipient_read_only_access(self):
        h = self.h
        v = vc.validator_for("share-grant.schema.json", vc.load_schemas())
        self.assertTrue(v.is_valid(self.share), list(v.iter_errors(self.share)))
        self.assertEqual(self.share["kind"], "folder")
        self.assertEqual(self.share["identity_binding"], "ref")
        self.assertRegex(self.share["ref_id"], r"^f_[0-9a-f]{20}$")
        self.assertEqual(h.read(BOB, self.sp, "shared/inner/data.txt"), b"shared bytes")
        names = [e["name"]["text"] for e in self.api.list_entries(h.actor(BOB), self.sp, b("shared"))["entries"]]
        self.assertEqual(names, ["inner"])
        self.assertEqual(self.api.metadata(h.actor(BOB), self.sp, b("shared"))["access"], "read")
        # mutations are read-only; re-sharing is refused
        self.assertEqual(code(h.put, BOB, self.sp, "shared/new.txt"), "read_only_space")
        self.assertEqual(code(h.mkdir, BOB, self.sp, "shared/d"), "read_only_space")
        self.assertEqual(code(h.op, BOB, self.sp, "rename", "shared/inner", "shared/x"), "read_only_space")
        self.assertEqual(code(h.op, BOB, self.sp, "move", "shared/inner/data.txt", "data.txt", f"personal:{BOB}"),
                         "read_only_space")
        self.assertEqual(code(self.api.create_share, h.actor(BOB), self.sp, fsp("shared"), CAROL, None),
                         "access_denied")
        # outside the shared folder: nothing exists
        for path in ("", "private.txt", "shared2", "absent"):
            self.assertEqual(code(self.api.metadata, h.actor(BOB), self.sp, b(path)), "not_found")
        self.assertEqual(code(h.read, CAROL, self.sp, "shared/inner/data.txt"), "not_found")
        listed = self.api.list_shares(h.actor(BOB), "recipient")["shares"]
        self.assertEqual([s["share_id"] for s in listed], [self.share["share_id"]])

    def test_copy_into_own_space_does_not_carry_the_share(self):
        h = self.h
        h.op(BOB, self.sp, "copy", "shared/inner/data.txt", "copied.txt", f"personal:{BOB}")
        h.op(BOB, self.sp, "copy", "shared", "shared-copy", f"personal:{BOB}")
        self.assertEqual(h.read(BOB, f"personal:{BOB}", "shared-copy/inner/data.txt"), b"shared bytes")
        self.assertEqual(code(h.read, CAROL, f"personal:{BOB}", "copied.txt"), "not_found")
        self.assertEqual(code(h.read, ALICE, f"personal:{BOB}", "copied.txt"), "not_found")
        self.assertEqual(self.api.list_shares(h.actor(BOB), "owner")["shares"], [])
        # destination authorization is independent of the source
        self.assertEqual(code(h.op, BOB, self.sp, "copy", "shared/inner/data.txt", "x.txt", f"personal:{CAROL}"),
                         "not_found")

    def test_revocation_is_effective_for_the_next_request(self):
        h = self.h
        self.assertEqual(code(self.api.revoke_share, h.actor(BOB), self.share["share_id"]), "access_denied")
        self.assertEqual(code(self.api.revoke_share, h.actor(CAROL), self.share["share_id"]), "not_found")
        revoked = self.api.revoke_share(h.actor(ALICE), self.share["share_id"])
        self.assertEqual(revoked["state"], "revoked")
        self.assertEqual(code(h.read, BOB, self.sp, "shared/inner/data.txt"), "not_found")
        self.assertEqual(code(self.api.get_share, h.actor(BOB), self.share["share_id"]), "not_found")
        again = self.api.revoke_share(h.actor(ALICE), self.share["share_id"])   # idempotent
        self.assertEqual(again["revoked_at"], revoked["revoked_at"])
        types = [r["event"]["type"] for r in h.repo.events_after(0, 100)]
        self.assertEqual(types.count("share.revoked"), 1)

    def test_open_stream_survives_revocation_and_next_request_is_denied(self):
        h = self.h
        h.put(ALICE, self.sp, "shared/big.bin", b"z" * (3 << 20))
        reader = self.api.open_content(h.actor(BOB), self.sp, b("shared/big.bin"))
        with reader:
            chunks = reader.chunks(1 << 20)
            first = next(chunks)
            self.api.revoke_share(h.actor(ALICE), self.share["share_id"])
            rest = b"".join(chunks)
        self.assertEqual(len(first) + len(rest), 3 << 20)
        self.assertEqual(code(h.read, BOB, self.sp, "shared/big.bin"), "not_found")

    def test_duplicate_share_is_idempotent_and_ineligible_recipients_refused(self):
        h = self.h
        again, created = self.api.create_share(h.actor(ALICE), self.sp, fsp("shared"), BOB, None)
        self.assertFalse(created)
        self.assertEqual(again["share_id"], self.share["share_id"])
        for recipient, expected in ((DAVE, "recipient_not_eligible"), (EVE, "recipient_not_eligible"),
                                    (ALICE, "invalid_request")):
            self.assertEqual(code(self.api.create_share, h.actor(ALICE), self.sp, fsp("shared"), recipient, None),
                             expected)
        self.assertEqual(code(self.api.create_share, h.actor(ALICE), self.sp, fsp(""), BOB, None), "invalid_request")
        self.assertEqual(code(self.api.create_share, h.actor(BOB), self.sp, fsp("private.txt"), CAROL, None),
                         "not_found")

    def test_replaced_folder_suspends_and_never_exposes_the_replacement(self):
        h = self.h
        base = h.dep.personal(ALICE)
        # spike F2/F8: rename away + a new folder at the old path: the share follows the
        # original object, never the newcomer
        os.rename(os.path.join(base, "shared"), os.path.join(base, "old"))
        os.mkdir(os.path.join(base, "shared"), 0o700)
        Path(base, "shared", "planted.txt").write_bytes(b"not shared")
        self.assertEqual(code(h.read, BOB, self.sp, "shared/planted.txt"), "not_found")
        self.assertEqual(code(self.api.list_entries, h.actor(BOB), self.sp, b("shared")), "not_found")
        self.assertEqual(h.read(BOB, self.sp, "old/inner/data.txt"), b"shared bytes")
        # true replacement: the original is gone from the space
        import shutil
        shutil.rmtree(os.path.join(base, "old"))
        self.assertEqual(code(h.read, BOB, self.sp, "shared/planted.txt"), "not_found")
        self.assertEqual(code(h.read, BOB, self.sp, "old/inner/data.txt"), "not_found")
        self.assertEqual(self.api.get_share(h.actor(ALICE), self.share["share_id"])["state"], "suspended")
        types = [r["event"]["type"] for r in h.repo.events_after(0, 100)]
        self.assertIn("share.suspended", types)
        self.assertIn("ref.missing", types)   # followed to "old", then deleted there
        # sharing the new folder is an explicit new grant
        new, created = self.api.create_share(h.actor(ALICE), self.sp, fsp("shared"), BOB, None)
        self.assertTrue(created)
        self.assertNotEqual(new["share_id"], self.share["share_id"])
        self.assertEqual(h.read(BOB, self.sp, "shared/planted.txt"), b"not shared")

    def test_renamed_target_is_followed_and_move_out_suspends(self):
        h = self.h
        h.op(ALICE, self.sp, "rename", "shared", "renamed")
        self.assertEqual(code(h.read, BOB, self.sp, "shared/inner/data.txt"), "not_found")
        self.assertEqual(h.read(BOB, self.sp, "renamed/inner/data.txt"), b"shared bytes")   # RI-3c: followed
        h.op(ALICE, self.sp, "rename", "renamed", "shared")
        self.assertEqual(h.read(BOB, self.sp, "shared/inner/data.txt"), b"shared bytes")
        project, _ = self.api.create_project(h.actor(ALICE), "P", None, None)
        h.op(ALICE, self.sp, "move", "shared", "moved", f"project:{project['project_id']}")
        self.assertEqual(code(h.read, BOB, self.sp, "shared/inner/data.txt"), "not_found")
        self.assertEqual(code(h.read, BOB, f"project:{project['project_id']}", "moved/inner/data.txt"), "not_found")
        self.assertEqual(self.api.get_share(h.actor(ALICE), self.share["share_id"])["state"], "suspended")

    def test_file_share_pinned_to_its_inode(self):
        h = self.h
        share, _ = self.api.create_share(h.actor(ALICE), self.sp, fsp("private.txt"), CAROL, None)
        self.assertEqual(share["kind"], "file")
        self.assertEqual(share["bound_identity"], share["target"]["identity"])
        self.assertEqual(share["identity_binding"], "ref")
        self.assertEqual(h.read(CAROL, self.sp, "private.txt"), b"private")
        self.assertEqual(code(self.api.list_entries, h.actor(CAROL), self.sp, b("private.txt")), "not_a_directory")
        # an editor-style save (new inode renamed over the name) is a different object
        base = h.dep.personal(ALICE)
        tmp = os.path.join(base, ".private.txt.swp")
        Path(tmp).write_bytes(b"replaced")
        os.chmod(tmp, 0o600)
        os.rename(tmp, os.path.join(base, "private.txt"))
        self.assertEqual(code(h.read, CAROL, self.sp, "private.txt"), "not_found")
        self.assertEqual(self.api.get_share(h.actor(ALICE), share["share_id"])["state"], "suspended")

    def test_replacement_between_decision_and_operation_is_caught_on_the_descriptor(self):
        h = self.h
        engine = h.engine
        original = engine.open_reader
        base = h.dep.personal(ALICE)

        def racing_open(space, path, expect=None):
            # the decision has been made; now swap the shared folder before the engine opens it
            os.rename(os.path.join(base, "shared"), os.path.join(base, "gone"))
            os.makedirs(os.path.join(base, "shared", "inner"), 0o700)
            Path(base, "shared", "inner", "data.txt").write_bytes(b"attacker")
            os.chmod(os.path.join(base, "shared", "inner", "data.txt"), 0o600)
            return original(space, path, expect)

        engine.open_reader = racing_open
        try:
            self.assertEqual(code(h.read, BOB, self.sp, "shared/inner/data.txt"), "not_found")
        finally:
            engine.open_reader = original
        # the attacker's bytes were never served; the share follows the original object
        self.assertEqual(h.read(BOB, self.sp, "gone/inner/data.txt"), b"shared bytes")
        self.assertEqual(code(h.read, BOB, self.sp, "shared/inner/data.txt"), "not_found")
        self.assertEqual(self.api.get_share(h.actor(ALICE), self.share["share_id"])["state"], "active")

    def test_disabled_owner_suspends_access(self):
        h = self.h
        h.write_registry({ALICE: "disabled", BOB: "active", CAROL: "active"})
        h.statuses.invalidate(ALICE)
        self.assertEqual(code(h.read, BOB, self.sp, "shared/inner/data.txt"), "not_found")
        self.assertEqual(self.api.list_shares(h.actor(BOB), "recipient")["shares"], [])

    def test_sharing_can_be_disabled(self):
        h = Harness(sharing="disabled")
        try:
            h.provision(ALICE)
            h.mkdir(ALICE, f"personal:{ALICE}", "x")
            self.assertEqual(code(h.api.create_share, h.actor(ALICE), f"personal:{ALICE}", fsp("x"), BOB, None),
                             "access_denied")
        finally:
            h.close()


class PathsAndReservedLocations(Base):
    def test_absolute_traversal_encoding_and_reserved(self):
        h = self.h
        sp = f"personal:{ALICE}"
        a = h.actor(ALICE)
        self.assertEqual(code(self.api.metadata, a, sp, b("/etc/passwd")), "invalid_path")
        self.assertEqual(code(self.api.metadata, a, sp, b("../trash")), "invalid_path")
        self.assertEqual(code(self.api.metadata, a, sp, b("a/../../x")), "invalid_path")
        self.assertEqual(code(self.api.metadata, a, sp, "YQ=="), "invalid_request")      # padded / non-canonical
        self.assertEqual(code(self.api.metadata, a, sp, "a+b"), "invalid_request")
        self.assertEqual(code(h.put, ALICE, sp, ".nfs000123"), "reserved_name")
        self.assertEqual(code(h.put, ALICE, sp, ".research-storage-root.json"), "reserved_name")
        for bad in ("trash:" + ALICE, "staging:" + ALICE, "uploads:" + ALICE, "personal:" + ALICE.upper(), "x"):
            self.assertEqual(code(self.api.list_entries, a, bad, ""), "invalid_request")

    def test_symlink_escape_is_unsupported(self):
        h = self.h
        base = h.dep.personal(ALICE)
        os.symlink("/etc", os.path.join(base, "etc"))
        os.symlink("../home", os.path.join(base, "up"))
        for path in ("etc/passwd", "up/x"):
            self.assertEqual(code(h.read, ALICE, f"personal:{ALICE}", path), "unsupported_item")
        entries = {e["name"]["text"]: e for e in self.api.list_entries(h.actor(ALICE), f"personal:{ALICE}", "")["entries"]}
        self.assertEqual(entries["etc"]["unsupported_reason"], "symlink")


class Outbox(Base):
    def test_relay_is_idempotent_and_recovers_after_interruption(self):
        h = self.h
        h.relay.enabled = False                         # the change is durable; the relay "crashed"
        project, _ = self.api.create_project(h.actor(ALICE), "P", None, None)
        self.assertEqual(h.repo.events_after(0, 10), [])
        self.assertEqual(h.repo.pending_summary()["count"], 1)
        pending = h.repo.pending_events("projects", project["project_id"])
        h.repo.append_event(pending[0])                  # crash after copying, before removing
        h.relay.enabled = True
        self.assertEqual(h.relay.sweep(), 0)            # copied before: not recorded twice
        self.assertEqual(len(h.repo.events_after(0, 10)), 1)
        self.assertEqual(h.repo.pending_summary()["count"], 0)

    def test_poll_cursor_and_capability(self):
        h = self.h
        for i in range(3):
            self.api.create_project(h.actor(ALICE), f"P{i}", None, None)
        reader = authz.Caller("ri-events", None, frozenset({"read_events"}), os.geteuid())
        first = self.api.events(reader, None, 2)
        second = self.api.events(reader, first["cursor"], 10)
        self.assertEqual(len(first["events"]) + len(second["events"]), 3)
        self.assertEqual(self.api.events(reader, second["cursor"], 10)["events"], [])
        replay = self.api.events(reader, "0", 10)
        self.assertEqual([e["event_id"] for e in replay["events"]],
                         [e["event_id"] for e in first["events"] + second["events"]])
        self.assertEqual(code(self.api.events, h.caller, None, 10), "client_not_permitted")
        self.assertEqual(code(self.api.events, reader, "-1", 10), "invalid_request")


class HealthAndBinding(Base):
    def test_health_contract_and_binding(self):
        h = self.h
        v = vc.validator_for("health.schema.json", vc.load_schemas())
        body = self.api.health()
        self.assertTrue(v.is_valid(body), body)
        self.assertEqual(body["status"], "ok")
        h.repo.deployment_doc["storage_id"] = "11111111-1111-4111-8111-111111111111"
        body = self.api.health()
        self.assertEqual(body["status"], "unavailable")
        self.assertEqual(code(h.actor, ALICE), "invalid_configuration")
        h.repo.down = True
        self.assertEqual(self.api.health()["status"], "unavailable")

    def test_errors_carry_no_paths(self):
        h = self.h
        try:
            self.api.metadata(h.actor(BOB), f"personal:{ALICE}", b("x"))
        except StorageError as exc:
            body = json.dumps(exc.to_contract())
        self.assertNotIn(h.dep.base, body)
        self.assertTrue(vc.validator_for("common.schema.json", vc.load_schemas()).evolve(
            schema={"$ref": "common.schema.json#/$defs/error"}).is_valid(json.loads(body)))


class ServiceAuthentication(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="ri-acc-ri3b-auth-")
        self.path = os.path.join(self.dir, "clients.json")
        self.token = serviceauth.new_token()
        self.other = serviceauth.new_token()
        self.write([{"client_id": "ri-test-app", "application": APP, "token_sha256": serviceauth.token_digest(self.token),
                     "peer_uids": [1000], "capabilities": ["act_for_principals"]},
                    {"client_id": "ri-old", "application": APP, "token_sha256": serviceauth.token_digest(self.other),
                     "peer_uids": [1000], "capabilities": ["act_for_principals"], "expires_at": "2020-01-01T00:00:00Z"}])
        self.reg = serviceauth.ClientRegistry(self.path, environment="dev", data_uid=1000)

    def tearDown(self):
        remove_tree(self.dir)

    def write(self, clients, mode=0o600):
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"version": 1, "clients": clients}, f)
        os.chmod(tmp, mode)
        os.replace(tmp, self.path)

    def test_token_and_peer_are_both_required(self):
        ok = self.reg.authenticate(f"Bearer {self.token}", 1000)
        self.assertEqual((ok.client_id, ok.application), ("ri-test-app", APP))
        for header, uid, expected in ((None, 1000, "unauthenticated"), ("Bearer ", 1000, "unauthenticated"),
                                      (f"Basic {self.token}", 1000, "unauthenticated"),
                                      ("Bearer ri_" + "A" * 43, 1000, "unauthenticated"),
                                      (f"Bearer {self.token}", 1001, "unauthenticated"),
                                      (f"Bearer {self.token}", None, "unauthenticated"),
                                      (f"Bearer {self.other}", 1000, "credentials_expired")):
            self.assertEqual(code(self.reg.authenticate, header, uid), expected, (header, uid))
        self.assertEqual(self.reg.peer_uids(), frozenset({1000}))

    def test_registry_rules(self):
        digest = serviceauth.token_digest(serviceauth.new_token())
        base = {"client_id": "ri-x", "token_sha256": digest, "peer_uids": [1000], "capabilities": []}
        bad = [{**base, "capabilities": ["act_for_principals"]},              # no application
               {**base, "capabilities": ["root"]}, {**base, "peer_uids": []}, {**base, "client_id": "X"},
               {**base, "role": "owner"}]
        for entry in bad:
            with self.assertRaises(ValueError, msg=entry):
                serviceauth.parse_registry({"version": 1, "clients": [entry]}, environment="dev", data_uid=61990)
        with self.assertRaises(ValueError):
            serviceauth.parse_registry({"version": 1, "clients": [base, {**base, "client_id": "ri-y"}]},
                                       environment="dev", data_uid=61990)
        with self.assertRaises(ValueError):   # research containers run as the data uid
            serviceauth.parse_registry({"version": 1, "clients": [base]}, environment="production", data_uid=1000)

    def test_rotation_disable_and_unsafe_file(self):
        new = serviceauth.new_token()
        time.sleep(0.01)
        self.write([{"client_id": "ri-test-app", "application": APP, "token_sha256": serviceauth.token_digest(new),
                     "peer_uids": [1000], "capabilities": ["act_for_principals"]}])
        self.assertEqual(code(self.reg.authenticate, f"Bearer {self.token}", 1000), "unauthenticated")
        self.assertEqual(self.reg.authenticate(f"Bearer {new}", 1000).client_id, "ri-test-app")
        self.write([{"client_id": "ri-test-app", "application": APP, "token_sha256": serviceauth.token_digest(new),
                     "peer_uids": [1000], "capabilities": ["act_for_principals"], "status": "disabled"}])
        self.assertEqual(code(self.reg.authenticate, f"Bearer {new}", 1000), "unauthenticated")
        self.write([{"client_id": "ri-test-app", "application": APP, "token_sha256": serviceauth.token_digest(new),
                     "peer_uids": [1000], "capabilities": ["act_for_principals"]}], mode=0o644)
        self.assertEqual(code(self.reg.authenticate, f"Bearer {new}", 1000), "unauthenticated")  # fail closed
        with self.assertRaises(ValueError):
            serviceauth.ClientRegistry(self.path, environment="dev", data_uid=1000)


class ServerConfiguration(unittest.TestCase):
    def test_database_target_refusals(self):
        for host, db, user in (("ri-dev-storage-mongodb", "spark_chat_v2", "ri_storage"),
                               ("ri-dev-storage-mongodb", "spark_chat", "ri_storage"),
                               ("ri-dev-storage-mongodb", "admin", "ri_storage"),
                               ("ri-dev-storage-mongodb", "research_storage", "root"),
                               ("127.0.0.1", "research_storage", "ri_storage"),
                               ("localhost", "research_storage", "ri_storage"),
                               ("host.docker.internal", "research_storage", "ri_storage"),
                               ("::1", "research_storage", "ri_storage")):
            with self.assertRaises(metadata.ConfigurationRefused, msg=(host, db, user)):
                metadata.check_target(host, 27017, db, user)
        metadata.check_target("ri-dev-storage-mongodb", 27017, "research_storage", "ri_storage")

    def test_settings_refusals(self):
        self.assertEqual(server.settings_from_env({}, "dev")["mode"], 0o600)
        with self.assertRaises(Exception):
            server.settings_from_env({"RI_STORAGE_API_SOCKET_MODE": "0666"}, "dev")
        self.assertEqual(server.settings_from_env({"RI_STORAGE_API_SOCKET_MODE": "0666"}, "acceptance")["mode"], 0o666)
        self.assertEqual(server.settings_from_env({}, "production")["sharing"], "ref")   # RI-3c: durable refs
        for environment in ("dev", "acceptance", "production"):
            with self.assertRaises(Exception):                       # D-70: retired everywhere
                server.settings_from_env({"RI_STORAGE_API_SHARING": "identity-pinned"}, environment)
        self.assertEqual(server.settings_from_env({"RI_STORAGE_API_SHARING": "disabled"}, "production")["sharing"],
                         "disabled")
        with self.assertRaises(Exception):
            server.settings_from_env({"RI_STORAGE_API_TEST_FAULTS": "relay_disabled"}, "dev")

    def test_socket_is_private_and_peer_credentials_come_from_the_kernel(self):
        base = tempfile.mkdtemp(prefix="ri-acc-ri3b-sock-")
        try:
            os.chmod(base, 0o700)
            path = os.path.join(base, "api.sock")
            sock = server.bind_socket(path, 0o600)
            try:
                self.assertEqual(stat.S_IMODE(os.lstat(path).st_mode), 0o600)
                self.assertTrue(stat.S_ISSOCK(os.lstat(path).st_mode))
            finally:
                sock.close()
            sock = server.bind_socket(path, 0o600)            # a stale own socket is replaced
            sock.close()
            os.chmod(base, 0o755)
            with self.assertRaises(SystemExit):
                server.bind_socket(path, 0o600)
            a, b_ = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
            with a, b_:
                pid, uid, gid = server.peer_credentials(a)
            self.assertEqual((pid, uid, gid), (os.getpid(), os.geteuid(), os.getegid()))
        finally:
            remove_tree(base)


class StaticDeployment(unittest.TestCase):
    def test_collections_match_the_code_and_contracts(self):
        spec = json.loads((ROOT / "storage/mongodb/collections.json").read_text())
        self.assertEqual(spec["schema_version"], metadata.SCHEMA_VERSION)
        self.assertEqual(set(spec["collections"]),
                         {"spaces", "projects", "shares", "file_refs", "principal_status", "outbox", "trash", "uploads"})
        types = spec["collections"]["outbox"]["validator"]["$jsonSchema"]["properties"]["event"]["properties"]["type"]
        self.assertEqual(set(types["enum"]), outbox.TYPES)
        contract = json.loads((ROOT / "contracts/schemas/event.schema.json").read_text())
        self.assertTrue(outbox.TYPES <= set(contract["properties"]["type"]["enum"]))
        idx = {i["name"]: i for i in spec["collections"]["shares"]["indexes"]}
        self.assertTrue(idx["one_active_per_ref_recipient"]["unique"])
        self.assertIn("one_active_per_target_recipient", spec["collections"]["shares"]["drop_indexes"])
        ridx = {i["name"]: i for i in spec["collections"]["file_refs"]["indexes"]}
        self.assertTrue(ridx["one_active_per_object"]["unique"])

    def test_image_and_compose_are_pinned_and_confined(self):
        dockerfile = (ROOT / "storage/api.Dockerfile").read_text()
        self.assertRegex(dockerfile, r"FROM docker\.io/library/python:3\.12-slim@sha256:[0-9a-f]{64}")
        self.assertIn("--require-hashes", dockerfile)
        lock = (ROOT / "storage/requirements-api.lock").read_text()
        packages = [l for l in lock.splitlines() if l and not l.startswith((" ", "#"))]
        self.assertTrue(packages)
        for line in packages:
            self.assertRegex(line, r"^[A-Za-z0-9_.-]+==[0-9][^ ]* \\$")
        self.assertEqual(lock.count("--hash=sha256:"), len(packages))
        import yaml
        compose = yaml.safe_load((ROOT / "storage/compose.yaml").read_text())
        api = compose["services"]["api"]
        self.assertNotIn("ports", api)
        self.assertEqual(api["networks"], ["db"])
        self.assertTrue(compose["networks"]["db"]["internal"])
        self.assertTrue(api["read_only"])
        self.assertEqual(api["cap_drop"], ["ALL"])
        self.assertIn("no-new-privileges:true", api["security_opt"])
        self.assertTrue(api["user"].startswith("${RI_DATA_UID"))
        self.assertNotIn("ports", compose["services"]["mongodb"])


if __name__ == "__main__":
    unittest.main()
