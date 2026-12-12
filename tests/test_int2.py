"""INT-2 offline tests: the people directory, project renaming and description editing,
owner usernames in mount-plan folder names (with deterministic collisions), and resumable
publication into Generated Results only through a publish_generated client."""
from __future__ import annotations

import io
import json
import os
import unittest

from tests.test_mounts import PLANS, FakeResponse
from tests.test_storage_authz import ALICE, APP, BOB, CAROL, DAVE, Harness, code, fsp

from research_storage import authz, principals

NAMES = {ALICE: "alice", BOB: "bob.lab", CAROL: "carol"}


def write_named_registry(h, statuses: dict, names: dict, apps=None):
    doc = {"version": 1, "principals": {}}
    for pid, status in statuses.items():
        record = {"status": status, "applications": (apps or {}).get(pid, {APP: ["user"]})}
        if pid in names:
            record["username"] = names[pid]
        doc["principals"][pid] = record
    tmp = h.registry + ".tmp"
    with open(tmp, "w") as f:
        json.dump(doc, f)
    os.chmod(tmp, 0o600)
    os.replace(tmp, h.registry)


class People(unittest.TestCase):
    def setUp(self):
        self.h = Harness()
        # DAVE: active but no application role at all (not discoverable); "jhub-only" holds only
        # another application's role and must be discoverable from Spark Chat.
        write_named_registry(self.h, {ALICE: "active", BOB: "active", CAROL: "disabled", DAVE: "active"},
                             {**NAMES, DAVE: "dave"}, apps={DAVE: {}, BOB: {"jupyterhub-test": ["user"]}})
        self.api = self.h.api

    def tearDown(self):
        self.h.close()

    def test_directory_lists_only_eligible_people_and_minimal_fields(self):
        people = self.api.people(self.h.actor(ALICE), None, None, None, 50)["people"]
        self.assertEqual([p["username"] for p in people], ["alice", "bob.lab"])
        self.assertEqual(set(people[0]), {"principal_id", "username", "display_name"})
        self.assertEqual(self.api.people(self.h.actor(ALICE), "lab", None, None, 50)["people"][0]["principal_id"], BOB)
        self.assertEqual(self.api.people(self.h.actor(ALICE), None, "bob.lab", None, 50)["people"][0]["principal_id"], BOB)
        self.assertEqual(self.api.people(self.h.actor(ALICE), None, None, [CAROL, DAVE], 50)["people"], [])
        self.assertEqual(self.api.people(self.h.actor(ALICE), None, "bob", None, 50)["people"], [])   # exact

    def test_directory_input_validation(self):
        actor = self.h.actor(ALICE)
        self.assertEqual(code(self.api.people, actor, "Bad Query", None, None, 10), "invalid_request")
        self.assertEqual(code(self.api.people, actor, "a", "alice", None, 10), "invalid_request")
        self.assertEqual(code(self.api.people, actor, None, None, None, 0), "invalid_request")
        self.assertEqual(code(self.api.people, actor, None, None, ["xyz"], 10), "invalid_request")

    def test_jupyterhub_only_recipient_can_receive_a_folder_share(self):
        self.h.provision(ALICE)
        jhub = authz.Caller("jhub", "jupyterhub-test", frozenset({"act_for_principals"}), 1000)
        self.api.provision(self.api.actor(jhub, BOB))     # Bob has never used Spark Chat
        self.h.mkdir(ALICE, f"personal:{ALICE}", "results")
        share, created = self.api.create_share(self.h.actor(ALICE), f"personal:{ALICE}", fsp("results"), BOB, None)
        self.assertTrue(created)
        plan = self.api.mount_plan(PLANS, BOB, "jupyterhub-test")
        self.assertIn("Shared/alice/results", [e["container_path"] for e in plan["entries"]])


class ProjectUpdate(unittest.TestCase):
    def setUp(self):
        self.h = Harness()
        self.h.provision(ALICE, BOB)
        self.api = self.h.api
        self.project, _ = self.api.create_project(self.h.actor(ALICE), "Original", "first", None)
        self.pid = self.project["project_id"]
        self.api.set_members(self.h.actor(ALICE), self.pid, [{"principal_id": BOB, "role": "member"}], None)

    def tearDown(self):
        self.h.close()

    def test_owner_renames_and_edits_description_identity_unchanged(self):
        before = self.api.get_project(self.h.actor(ALICE), self.pid)
        after = self.api.update_project(self.h.actor(ALICE), self.pid, "Renamed / v2", "second", None)
        self.assertEqual((after["project_id"], after["space_id"]), (before["project_id"], before["space_id"]))
        self.assertEqual((after["name"], after["description"]), ("Renamed / v2", "second"))
        self.assertEqual(after["grants_version"], before["grants_version"] + 1)
        self.assertEqual([m["principal_id"] for m in after["members"]], [m["principal_id"] for m in before["members"]])
        cleared = self.api.update_project(self.h.actor(ALICE), self.pid, None, "", None)
        self.assertNotIn("description", cleared)
        same = self.api.update_project(self.h.actor(ALICE), self.pid, "Renamed / v2", None, None)
        self.assertEqual(same["grants_version"], cleared["grants_version"])   # no-op
        paths = [e["container_path"] for e in self.api.mount_plan(PLANS, BOB, APP)["entries"]]
        self.assertIn("Projects/Renamed _ v2", paths)
        types = [e["type"] for e in self.api.events(authz.Caller("hm", None, frozenset({"read_events"}), 0),
                                                       None, 500)["events"]]
        self.assertIn("project.updated", types)

    def test_member_and_outsider_refused_and_validation(self):
        self.assertEqual(code(self.api.update_project, self.h.actor(BOB), self.pid, "x", None, None), "access_denied")
        self.assertEqual(code(self.api.update_project, self.h.actor(CAROL), self.pid, "x", None, None), "not_found")
        self.assertEqual(code(self.api.update_project, self.h.actor(ALICE), self.pid, None, None, None),
                         "invalid_request")
        self.assertEqual(code(self.api.update_project, self.h.actor(ALICE), self.pid, "  ", None, None),
                         "invalid_request")
        self.assertEqual(code(self.api.update_project, self.h.actor(ALICE), self.pid, "x", None, 999),
                         "concurrent_change")


class SharedFolderNames(unittest.TestCase):
    def setUp(self):
        self.h = Harness()
        self.h.provision(ALICE, BOB, CAROL)
        self.api = self.h.api

    def tearDown(self):
        self.h.close()

    def shared(self, pid=ALICE):
        return sorted(e["container_path"] for e in self.api.mount_plan(PLANS, pid, APP)["entries"]
                      if e["container_path"].startswith("Shared/"))

    def test_owner_username_and_folder_collisions_are_deterministic(self):
        write_named_registry(self.h, {ALICE: "active", BOB: "active", CAROL: "active"}, NAMES)
        h = self.h
        h.mkdir(BOB, f"personal:{BOB}", "a/data")
        h.mkdir(BOB, f"personal:{BOB}", "b/data")
        self.api.create_share(h.actor(BOB), f"personal:{BOB}", fsp("a/data"), ALICE, None)
        self.api.create_share(h.actor(BOB), f"personal:{BOB}", fsp("b/data"), ALICE, None)
        first = self.shared()
        self.assertEqual(first, ["Shared/bob.lab/data", "Shared/bob.lab/data (2)"])
        self.api.directory = principals.Directory(self.h.source)        # a fresh cache gives the same plan
        self.assertEqual(self.shared(), first)

    def test_owner_name_collision_and_fallback(self):
        # Carol has Bob's username in a stale directory: the two owners still get distinct folders.
        write_named_registry(self.h, {ALICE: "active", BOB: "active", CAROL: "active"},
                             {ALICE: "alice", BOB: "same", CAROL: "same"})
        h = self.h
        for owner in (BOB, CAROL):
            h.mkdir(owner, f"personal:{owner}", "x")
            self.api.create_share(h.actor(owner), f"personal:{owner}", fsp("x"), ALICE, None)
        self.assertEqual(self.shared(), ["Shared/same (2)/x", "Shared/same/x"])
        by_owner = {e["source"]["space_id"]: e["container_path"]
                    for e in self.api.mount_plan(PLANS, ALICE, APP)["entries"] if e["container_path"].startswith("Shared/")}
        self.assertEqual(by_owner[f"personal:{BOB}"], "Shared/same/x")       # (name, principal id) order
        # an owner without a directory entry falls back to the principal id
        write_named_registry(self.h, {ALICE: "active", BOB: "active", CAROL: "active"}, {ALICE: "alice"})
        self.api.directory = principals.Directory(self.h.source)
        self.assertEqual(self.shared(), [f"Shared/{BOB}/x", f"Shared/{CAROL}/x"])

    def test_cached_name_survives_a_directory_outage(self):
        clock = [0.0]
        directory = principals.Directory(self.h.source, ttl=10, clock=lambda: clock[0])
        write_named_registry(self.h, {ALICE: "active", BOB: "active"}, NAMES)
        self.assertEqual(directory.usernames([BOB]), {BOB: "bob.lab"})
        os.chmod(self.h.registry, 0o666)          # unsafe registry: SourceUnavailable
        clock[0] = 100.0
        self.assertEqual(directory.usernames([BOB]), {BOB: "bob.lab"})


class GeneratedUploads(unittest.TestCase):
    """Large Generated Results use resumable uploads; only a publish_generated client may target
    the acting principal's own Generated space."""

    def setUp(self):
        self.h = Harness()
        self.h.provision(ALICE, BOB)
        self.api = self.h.api

    def tearDown(self):
        self.h.close()

    def actor(self, pid, publish):
        caps = {"act_for_principals"} | ({"publish_generated"} if publish else set())
        return self.api.actor(authz.Caller("app", APP, frozenset(caps), 1000), pid)

    def test_publication_client_only_and_own_space_only(self):
        data = os.urandom(300_000)
        publisher = self.actor(ALICE, True)
        self.api.operation(publisher, f"generated:{ALICE}", {"op": "mkdir", "path": fsp("run1")})
        upload = self.api.uploads.create(publisher, f"generated:{ALICE}", fsp("run1"), fsp("big.bin"), len(data),
                                         "fail", None)
        self.api.uploads.append(publisher, upload["upload_id"], 0, io.BytesIO(data), None)
        done = self.api.uploads.complete(publisher, upload["upload_id"], None, None)
        self.assertEqual(done["state"], "published")
        with open(self.h.dep.path("generated", ALICE, "run1", "big.bin"), "rb") as f:
            self.assertEqual(f.read(), data)
        plain = self.actor(ALICE, False)
        self.assertEqual(code(self.api.uploads.create, plain, f"generated:{ALICE}", fsp("run1"), fsp("x"), 1,
                              "fail", None), "read_only_space")
        self.assertEqual(code(self.api.uploads.create, self.actor(BOB, True), f"generated:{ALICE}", fsp("run1"),
                              fsp("x"), 1, "fail", None), "not_found")


class KeycloakDirectory(unittest.TestCase):
    """KeycloakSource.people: username-only search, minimal fields, eligibility by role."""

    def test_people_fields_and_eligibility(self):
        from tests.test_mounts import KeycloakStatus
        kc = KeycloakStatus()
        users = [{"id": "0f8fad5b-d9cb-469f-a165-70867728950e", "enabled": True, "username": "jhub-only",
                  "email": "secret@example.org", "firstName": "Jo", "lastName": "Hub",
                  "attributes": {"principal_id": ["ab" * 16], "account_type": ["research"]}},
                 {"id": "1f8fad5b-d9cb-469f-a165-70867728950e", "enabled": True, "username": "norole",
                  "attributes": {"principal_id": ["cd" * 16]}}]
        open_, calls = kc.opener(users, {"jupyterhub-test": {"mappings": [{"name": "user"}]}})
        src = kc.source(open_)
        people = src.people(query="hub", limit=10)
        self.assertEqual(people[0], {"principal_id": "ab" * 16, "username": "jhub-only", "display_name": "Jo Hub"})
        self.assertIn("username=hub", [u for _, u in calls if "/users?" in u][0])
        open_, _ = kc.opener(users, {})                    # no application role: not discoverable
        self.assertEqual(kc.source(open_).people(limit=10), [])


if __name__ == "__main__":
    unittest.main()
