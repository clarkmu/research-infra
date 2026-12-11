"""RI-4/5 offline tests: mount plans (storage), the Keycloak principal-status source, and the
host mount service's decision-free logic (desired state, plan expiry, client authentication,
request validation). Kernel mount operations are exercised only by the disposable acceptance
run (hostmount/scripts/acceptance.py), never here."""
from __future__ import annotations

import hashlib
import io
import json
import os
import sys
import tempfile
import time
import unittest
import urllib.error
from pathlib import Path

from tests.test_storage_authz import ALICE, APP, BOB, CAROL, DAVE, FRANK, Harness, code, fsp  # noqa: E402

from research_storage import authz, principals  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
for extra in (ROOT / "hostmount", ROOT / "clients", ROOT / "scripts"):
    sys.path.insert(0, str(extra))
import validate_contracts as vc  # noqa: E402
from research_hostmount import server as hm_server  # noqa: E402
from research_hostmount.service import HOME_KEY, HostMount, HostMountError, PlanUnavailable, iso  # noqa: E402

PLANS = authz.Caller("ri-hostmount", None, frozenset({"read_mount_plans"}), 0)


class MountPlans(unittest.TestCase):
    def setUp(self):
        self.h = Harness()
        self.h.provision(ALICE, BOB, CAROL)
        self.api = self.h.api
        self.validator = vc.validator_for("mount-plan.schema.json", vc.load_schemas())

    def tearDown(self):
        self.h.close()

    def plan(self, pid=ALICE, app=APP):
        doc = self.api.mount_plan(PLANS, pid, app)
        errors = [e.message for e in self.validator.iter_errors(doc)]
        self.assertEqual(errors, [])
        return doc

    def by_path(self, plan):
        return {e["container_path"]: e for e in plan["entries"]}

    def test_capability_and_input(self):
        app_caller = authz.Caller("app", APP, frozenset({"act_for_principals"}), 1000)
        self.assertEqual(code(self.api.mount_plan, app_caller, ALICE, APP), "client_not_permitted")
        self.assertEqual(code(self.api.mount_plan, PLANS, "A1" * 16, APP), "invalid_request")
        self.assertEqual(code(self.api.mount_plan, PLANS, ALICE, "Bad App"), "invalid_request")

    def test_own_spaces_projects_and_folder_shares(self):
        h = self.h
        project, _ = self.api.create_project(h.actor(ALICE), "Lab/Data", None, None)
        archived, _ = self.api.create_project(h.actor(ALICE), "Old", None, None)
        self.api.set_archived(h.actor(ALICE), archived["project_id"], True)
        h.mkdir(BOB, f"personal:{BOB}", "papers/drafts")
        h.put(BOB, f"personal:{BOB}", "note.txt")
        share, _ = self.api.create_share(h.actor(BOB), f"personal:{BOB}", fsp("papers"), ALICE, None)
        self.api.create_share(h.actor(BOB), f"personal:{BOB}", fsp("note.txt"), ALICE, None)   # file: not mounted
        plan = self.plan()
        entries = self.by_path(plan)
        self.assertEqual(sorted(entries), sorted(["Personal", "Generated", "Projects/Lab_Data", "Projects/Old",
                                                  f"Shared/{BOB}/papers"]))
        self.assertEqual(entries["Personal"]["access"], "rw")
        self.assertEqual(entries["Generated"]["required_flags"], ["ro", "nosuid", "nodev", "nosymfollow", "noexec"])
        self.assertEqual(entries["Projects/Lab_Data"]["access"], "rw")
        self.assertEqual(entries["Projects/Old"]["basis"]["kind"], "project_archived")
        self.assertEqual(entries["Projects/Old"]["access"], "ro")
        shared = entries[f"Shared/{BOB}/papers"]
        self.assertEqual((shared["access"], shared["basis"]["share_id"]), ("ro", share["share_id"]))
        self.assertEqual(shared["source"]["space_id"], f"personal:{BOB}")
        self.assertIn("home", plan)
        # stable entry ids; a change of access (unarchive) is a new entry (replacement, D-50)
        self.assertEqual(self.by_path(self.plan())["Personal"]["entry_id"], entries["Personal"]["entry_id"])
        self.api.set_archived(h.actor(ALICE), archived["project_id"], False)
        again = self.plan()
        self.assertNotEqual(self.by_path(again)["Projects/Old"]["entry_id"], entries["Projects/Old"]["entry_id"])
        self.assertGreater(again["grants_version"], plan["grants_version"])
        # Bob sees none of Alice's
        self.assertEqual(sorted(self.by_path(self.plan(BOB))), ["Generated", "Personal"])

    def test_revocation_rename_and_owner_disable(self):
        h = self.h
        h.mkdir(BOB, f"personal:{BOB}", "data")
        share, _ = self.api.create_share(h.actor(BOB), f"personal:{BOB}", fsp("data"), ALICE, None)
        os.rename(h.dep.personal(BOB, "data"), h.dep.personal(BOB, "renamed"))      # native rename is followed
        self.assertIn(f"Shared/{BOB}/renamed", self.by_path(self.plan()))
        self.api.revoke_share(h.actor(BOB), share["share_id"])
        self.assertNotIn(f"Shared/{BOB}/renamed", self.by_path(self.plan()))
        share, _ = self.api.create_share(h.actor(BOB), f"personal:{BOB}", fsp("renamed"), ALICE, None)
        h.write_registry({ALICE: "active", BOB: "disabled", CAROL: "active"})
        self.h.repo.delete_status(BOB)
        self.assertEqual([p for p in self.by_path(self.plan()) if p.startswith("Shared/")], [])

    def test_inactive_or_unpermitted_principal_gets_an_empty_plan(self):
        for pid, app in ((DAVE, APP), ("e5" * 16, APP), (ALICE, "jupyterhub-test")):
            plan = self.plan(pid, app)
            self.assertEqual((plan["entries"], "home" in plan), ([], False), pid)
        self.h.write_registry({ALICE: "active", FRANK: "active"}, no_app={FRANK})
        self.assertEqual(self.plan(FRANK)["entries"], [])

    def test_names_are_one_component(self):
        from research_storage.api import mount_name
        for raw, want in (("a/b", "a_b"), ("..", "_"), ("", "_"), ("x\ny", "x_y"), (" ok ", "ok")):
            self.assertEqual(mount_name(raw), want)
        a, _ = self.api.create_project(self.h.actor(ALICE), "Same", None, None)
        b_, _ = self.api.create_project(self.h.actor(ALICE), "Same", None, None)
        self.assertEqual(sorted(p for p in self.by_path(self.plan()) if p.startswith("Projects/")),
                         ["Projects/Same", "Projects/Same (2)"])


class FakeResponse(io.BytesIO):
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


class KeycloakStatus(unittest.TestCase):
    PID = "ab" * 16

    def opener(self, users, roles=None, fail=None):
        calls = []

        def open_(req, timeout):
            calls.append((req.get_method(), req.full_url))
            if fail:
                raise fail
            if req.full_url.endswith("/token"):
                return FakeResponse(json.dumps({"access_token": "t", "expires_in": 300}).encode())
            if "/users?" in req.full_url:
                return FakeResponse(json.dumps(users).encode())
            return FakeResponse(json.dumps({"clientMappings": roles or {}}).encode())
        return open_, calls

    def source(self, opener):
        return principals.KeycloakSource("http://kc:8080", "research", "research-storage-status", "s", opener=opener)

    def user(self, enabled=True, pid=None):
        return {"id": "0f8fad5b-d9cb-469f-a165-70867728950e", "enabled": enabled,
                "attributes": {"principal_id": [pid or self.PID]}}

    def test_active_with_roles_and_token_cache(self):
        open_, calls = self.opener([self.user()], {"spark-chat": {"mappings": [{"name": "user"}, {"name": "admin"}]},
                                                   "realm-management": {"mappings": [{"name": "x"}]}})
        src = self.source(open_)
        self.assertEqual(src.fetch(self.PID), {"status": "active", "applications": {
            "realm-management": ["x"], "spark-chat": ["admin", "user"]}})
        src.fetch(self.PID)
        self.assertEqual(sum(1 for _, u in calls if u.endswith("/token")), 1)
        self.assertIn("q=principal_id%3A" + self.PID, calls[1][1])

    def test_disabled_unknown_duplicate_and_errors(self):
        self.assertEqual(self.source(self.opener([self.user(False)])[0]).fetch(self.PID)["status"], "disabled")
        self.assertIsNone(self.source(self.opener([])[0]).fetch(self.PID))
        self.assertIsNone(self.source(self.opener([self.user(pid="cd" * 16)])[0]).fetch(self.PID))   # prefix match only
        with self.assertRaises(principals.SourceUnavailable):
            self.source(self.opener([self.user(), self.user()])[0]).fetch(self.PID)
        err = urllib.error.HTTPError("http://kc", 403, "forbidden", {}, None)
        with self.assertRaises(principals.SourceUnavailable):
            self.source(self.opener([], fail=err)[0]).fetch(self.PID)
        with self.assertRaises(principals.SourceUnavailable):
            self.source(self.opener([], fail=ConnectionRefusedError())[0]).fetch(self.PID)

    def test_configuration_refusals(self):
        for url in ("kc:8080", "http://kc/", "http://kc 1"):
            with self.assertRaises(ValueError):
                principals.KeycloakSource(url, "research", "c", "s")
        with self.assertRaises(ValueError):
            principals.KeycloakSource("http://kc", "research", "c", "")

    def test_secret_file(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "s")
            with open(p, "w") as f:
                f.write("# comment\nRI_STATUS_CLIENT_SECRET=abc\n")
            os.chmod(p, 0o600)
            self.assertEqual(principals.read_secret_file(p), "abc")
            os.chmod(p, 0o644)
            with self.assertRaises(ValueError):
                principals.read_secret_file(p)

    def test_production_requires_keycloak(self):
        from research_storage import server, config as cfg
        with self.assertRaises(cfg.ConfigError):
            server.settings_from_env({"RI_STORAGE_API_STATUS_SOURCE": "synthetic"}, "production")
        self.assertEqual(server.settings_from_env({}, "dev")["status_source"], "synthetic")


def plan_doc(entries, valid_for=60.0, home=False):
    now = time.time()
    doc = {"principal_id": ALICE, "grants_version": 3, "generated_at": iso(now), "valid_until": iso(now + valid_for),
           "storage_id": "s", "entries": entries}
    if home:
        doc["home"] = {"space_id": f"home:{ALICE}", "identity": {}, "required_flags": ["nosuid", "nodev"]}
    return doc


def entry(path, kind, flags=("nosuid", "nodev")):
    return {"entry_id": "m_" + hashlib.sha256(path.encode()).hexdigest()[:32], "container_path": path,
            "source": {"space_id": f"personal:{ALICE}", "path": {"raw": ""}, "identity": {}}, "access": "rw",
            "required_flags": list(flags), "basis": {"kind": kind}}


class HostMountLogic(unittest.TestCase):
    def core(self):
        cfg = {"views": {"root": "/run/x"}, "persistent": {"storage_id": "s"}, "scratch": {}}
        return HostMount(cfg, state_dir="/nonexistent", plans=None)

    def test_desired_fresh_cached_expired(self):
        hm = self.core()
        rec = {}
        entries = [entry("Personal", "own_personal"), entry("Projects/P", "project_member"),
                   entry("Shared/x/y", "folder_share")]
        desired, status, closed = hm._desired(rec, plan_doc(entries, home=True))
        self.assertEqual((sorted(desired), status, closed),
                         (sorted(["Personal", "Projects/P", "Shared/x/y", HOME_KEY]), "fresh", False))
        desired, status, closed = hm._desired(rec, PlanUnavailable("down"))
        self.assertEqual((status, closed, len(desired)), ("cached_valid", False, 4))
        rec["plan"]["valid_until"] = iso(time.time() - 1)
        desired, status, closed = hm._desired(rec, PlanUnavailable("down"))
        self.assertEqual((sorted(desired), status, closed), (sorted(["Personal", HOME_KEY]), "expired", True))
        desired, status, closed = hm._desired({}, PlanUnavailable("down"))
        self.assertEqual((desired, status, closed), ({}, "unavailable", True))
        # an authoritative empty plan (disabled principal) withdraws everything, Personal included
        desired, status, closed = hm._desired(rec, plan_doc([]))
        self.assertEqual((desired, status, closed), ({}, "fresh", False))

    def test_view_document_matches_contract(self):
        hm = self.core()
        rec = {"view_id": "v_" + "1" * 32, "principal_id": ALICE, "host_path": "/run/x/views/v_" + "1" * 32,
               "home_path": "/run/x/homes/v", "home_container_path": "/home/student", "state": "bound",
               "created_at": iso(), "created_by": {"kind": "service", "name": "jupyterhub"},
               "container": {"runtime": "docker", "id": "a" * 64, "cgroup_id": 7, "application": APP},
               "applied": {HOME_KEY: {}}, "scratch_path": "/srv/s/app/v", "applied_grants_version": 3}
        validator = vc.validator_for("mount-view.schema.json", vc.load_schemas())
        self.assertEqual([e.message for e in validator.iter_errors(hm.view_doc(rec))], [])
        self.assertEqual(sorted(b["role"] for b in hm.view_doc(rec)["binds"]), ["home", "research_view", "scratch"])

    def test_plan_checks(self):
        hm = self.core()
        hm.plans = type("P", (), {"plan": lambda self, pid, app: dict(plan_doc([]), storage_id="other")})()
        with self.assertRaises(PlanUnavailable):
            hm._fetch_plan(ALICE, APP)
        hm.validate_plan = lambda plan: "bad"
        hm.plans = type("P", (), {"plan": lambda self, pid, app: plan_doc([])})()
        with self.assertRaises(PlanUnavailable):
            hm._fetch_plan(ALICE, APP)

    def test_clients_and_settings(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "state", "clients.json")
            hm_server.add_client(path, "jupyterhub", [0], ["views"], os.path.join(d, "t"), None)
            token = Path(d, "t").read_text().strip()
            c = hm_server.Clients(path)
            self.assertEqual(c.authenticate(f"Bearer {token}", 0)["client_id"], "jupyterhub")
            for header, uid in ((f"Bearer {token}", 1000), ("Bearer nope", 0), (None, 0)):
                with self.assertRaises(HostMountError):
                    c.authenticate(header, uid)
            os.chmod(path, 0o644)
            os.utime(path, ns=(1, 1))
            with self.assertRaises(HostMountError):
                hm_server.Clients(path).authenticate(f"Bearer {token}", 0)
        base = {"RI_HOSTMOUNT_STORAGE_SOCKET": "/s", "RI_HOSTMOUNT_STORAGE_TOKEN_FILE": "/t"}
        self.assertEqual(hm_server.settings_from_env(base)["busy_retry"], 2.0)
        for bad in ({"RI_HOSTMOUNT_STORAGE_SOCKET": "rel"}, {"RI_HOSTMOUNT_BUSY_RETRY_SECONDS": "0"}, {}):
            with self.assertRaises(Exception):
                hm_server.settings_from_env(dict(base, **bad) if bad else {})

    def test_socket_dir_must_be_root_owned(self):
        # INT-1: the socket directory gets root:<gid> 0750 (UMask=0077 left it 0700); a directory
        # that root does not own is refused rather than re-permissioned.
        if os.geteuid() == 0:
            self.skipTest("runs as an unprivileged user")
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(Exception):
                hm_server.prepare_socket_dir(d, 1000)
            self.assertEqual(os.stat(d).st_mode & 0o777, 0o700)

    def test_mountpoint_directories_are_traversable_under_umask_0077(self):
        # INT-1: Shared/<owner> was created 0700 under the unit's UMask, so the container's data uid
        # could not reach folder shares. Created directories are 0755; existing ones are untouched.
        with tempfile.TemporaryDirectory() as d:
            os.mkdir(os.path.join(d, "Projects"), 0o700)
            old = os.umask(0o077)
            try:
                os.close(HostMount._mountpoint(None, d, "Shared/owner/folder"))
                os.close(HostMount._mountpoint(None, d, "Projects/p"))
            finally:
                os.umask(old)
            for rel, mode in (("Shared", 0o755), ("Shared/owner", 0o755), ("Shared/owner/folder", 0o755),
                              ("Projects", 0o700), ("Projects/p", 0o755)):
                self.assertEqual(os.stat(os.path.join(d, rel)).st_mode & 0o777, mode, rel)

    def test_request_validation(self):
        class Core:
            def create_view(self, *a):
                return {"ok": a}
        client = {"client_id": "j", "capabilities": ["views"]}
        reconcile_only = {"client_id": "s", "capabilities": ["reconcile"]}
        for body in ({"principal_id": ALICE}, {"principal_id": ALICE, "application": APP, "x": 1},
                     {"principal_id": ALICE, "application": APP, "home_container_path": "/etc"}):
            with self.assertRaises(HostMountError):
                hm_server.route(Core(), client, "POST", "/v1/views", "/v1/views", lambda b=body: b)
        status, _ = hm_server.route(Core(), client, "POST", "/v1/views", "/v1/views",
                                    lambda: {"principal_id": ALICE, "application": APP})
        self.assertEqual(status, 201)
        with self.assertRaises(HostMountError) as ctx:
            hm_server.route(Core(), reconcile_only, "POST", "/v1/views", "/v1/views", dict)
        self.assertEqual(ctx.exception.code, "client_not_permitted")
        with self.assertRaises(HostMountError) as ctx:
            hm_server.route(Core(), client, "GET", "/v1/views/../x", "/v1/views/../x", dict)
        self.assertEqual(ctx.exception.code, "not_found")


if __name__ == "__main__":
    unittest.main()
