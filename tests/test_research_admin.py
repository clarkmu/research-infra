"""Offline tests of research-admin (RI-1b): operations, journal, exit codes and contract output.

Runs against tests/fake_keycloak.py (no network: the isolation guard is active). The live
behaviour against Keycloak is tested by identity/scripts/acceptance.py.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import re
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "identity" / "scripts"))
sys.path.insert(0, str(ROOT / "scripts"))

import journal as jn  # noqa: E402
import research_admin as ra  # noqa: E402
import validate_contracts as vc  # noqa: E402
from tests.fake_keycloak import FakeKeycloak  # noqa: E402

SCHEMAS = vc.load_schemas()
V = {n: vc.validator_for(f"{n}.schema.json", SCHEMAS)
     for n in ("principal", "application-access", "identity-link", "event", "admin-audit-record")}
PW = "Correct-horse-battery-1"


def errors(kind, doc):
    return sorted(e.message for e in V[kind].iter_errors(doc))


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state = Path(self.tmp.name) / "identity"
        self.state.mkdir(mode=0o700)
        self.kc = FakeKeycloak()
        self.journal = jn.Journal(self.state)
        self.admin = ra.Admin(admin=self.kc, journal=self.journal, operator="test-operator")

    def cli(self, *argv, stdin=None):
        out, err = io.StringIO(), io.StringIO()
        old = sys.stdin
        sys.stdin = io.StringIO(stdin or "")
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = ra.main(list(argv), admin_factory=lambda args: ra.Admin(admin=self.kc, journal=self.journal,
                                                                            operator=args.operator or "test-operator"))
        finally:
            sys.stdin = old
        return rc, out.getvalue(), err.getvalue()

    def make(self, username="alice", kind="research", **kw):
        kw.setdefault("password", PW)
        return self.admin.create(username, kind, **kw)

    def journal_text(self):
        return self.journal.path.read_text() if self.journal.path.exists() else ""

    def assert_journal_valid(self):
        self.assertEqual(self.journal.check_chain(), [])
        for rec in self.journal.records():
            self.assertEqual(errors("admin-audit-record", rec), [], rec)


class Create(Base):
    def test_generated_principal_id_and_journal(self):
        res = self.make(grants=["spark-chat-test"])
        self.assertRegex(res["principal_id"], r"^[0-9a-f]{32}$")
        self.assertNotIn(res["principal_id"], ("alice".encode().hex(),))
        user = self.kc.by_name("alice")
        self.assertEqual(user["attributes"]["principal_id"], [res["principal_id"]])
        self.assertEqual(user["requiredActions"], ["UPDATE_PASSWORD"], "human accounts get temporary passwords")
        ops = [(r["operation"], r["phase"], r.get("outcome")) for r in self.journal.records()]
        self.assertEqual(ops, [("principal.create", "intent", None), ("principal.create", "result", "succeeded"),
                               ("application_access.grant", "intent", None),
                               ("application_access.grant", "result", "succeeded")])
        self.assertNotIn(PW, self.journal_text())
        self.assert_journal_valid()
        shown = self.admin.show("alice")
        self.assertEqual(errors("principal", shown["principal"]), [])
        self.assertEqual([errors("application-access", a) for a in shown["application_access"]], [[]])
        self.assertEqual([errors("identity-link", l) for l in shown["identity_links"]], [[]])
        self.assertEqual(shown["warnings"], [])
        self.assertEqual(shown["created_as"], "research")

    def test_many_ids_unique_and_not_derived(self):
        ids = {self.make(f"user{i:02d}")["principal_id"] for i in range(40)}
        self.assertEqual(len(ids), 40)

    def test_supplied_id_and_duplicate_refused(self):
        pid = "ab" * 16
        self.make("mig1", principal_id=pid)
        rc, out, err = self.cli("--json", "create", "mig2", "--type", "research", "--principal-id", pid,
                                "--password-stdin", stdin=PW + "\n")
        self.assertEqual(rc, ra.EXIT_CONFLICT, err)
        self.assertIn("never reused", err)
        self.assertEqual(json.loads(out)["error"]["code"], "conflict")
        self.assertIsNone(self.kc.by_name("mig2"))
        last = self.journal.records()[-1]
        self.assertEqual((last["operation"], last["outcome"]), ("principal.create", "refused"))
        self.assert_journal_valid()

    def test_bad_inputs_are_usage_errors(self):
        for argv in (["create", "Bad Name", "--type", "research", "--no-password"],
                     ["create", "ok1", "--type", "research", "--principal-id", "ABC", "--no-password"],
                     ["create", "ok1", "--type", "guest", "--no-password"],
                     ["create", "ok1", "--type", "research", "--no-password", "--generate-password"]):
            rc, _, err = self.cli(*argv)
            self.assertEqual(rc, ra.EXIT_USAGE, (argv, err))
        self.assertEqual(self.kc.users, {})

    def test_duplicate_username(self):
        self.make()
        rc, _, err = self.cli("create", "alice", "--type", "demo", "--no-password")
        self.assertEqual(rc, ra.EXIT_CONFLICT)
        self.assertIn("already used", err)

    def test_password_policy_rejection_creates_nothing(self):
        rc, _, err = self.cli("create", "shorty", "--type", "research", "--password-stdin", stdin="short\n")
        self.assertEqual(rc, ra.EXIT_CONFLICT, err)
        self.assertIn("minimum length 12", err)
        self.assertIsNone(self.kc.by_name("shorty"))

    def test_permanent_password_rule(self):
        rc, _, err = self.cli("create", "res1", "--type", "research", "--password-stdin", "--permanent-password",
                              stdin=PW + "\n")
        self.assertEqual(rc, ra.EXIT_USAGE)
        self.assertIn("--justification", err)
        rc, _, _ = self.cli("create", "demo1", "--type", "demo", "--password-stdin", "--permanent-password",
                            stdin=PW + "\n")
        self.assertEqual(rc, 0)
        self.assertEqual(self.kc.by_name("demo1")["requiredActions"], [])
        rc, _, _ = self.cli("create", "kiosk1", "--type", "research", "--password-stdin", "--permanent-password",
                            "--justification", "shared kiosk account", stdin=PW + "\n")
        self.assertEqual(rc, 0)
        self.assertIn("shared kiosk account", self.journal_text())

    def test_generated_password_shown_once_never_stored(self):
        rc, out, _ = self.cli("--json", "create", "gen1", "--type", "external-collaborator", "--generate-password")
        self.assertEqual(rc, 0)
        res = json.loads(out)
        pw = res["generated_password"]
        self.assertGreaterEqual(len(pw), 12)
        self.assertNotIn(pw, self.journal_text())
        self.assertEqual(res["account_type"], "research")
        self.assertEqual(res["created_as"], "external-collaborator")
        rc, out, _ = self.cli("--json", "list")
        self.assertNotIn(pw, out)
        self.assertNotRegex(out, re.compile("password\"\\s*:", re.I))

    def test_no_terminal_requires_explicit_password_mode(self):
        rc, _, err = self.cli("create", "nopw", "--type", "research")
        self.assertEqual(rc, ra.EXIT_USAGE)
        self.assertIn("--password-stdin", err)

    def test_concurrent_duplicate_id_rolls_back(self):
        """Another path assigns the same principal_id between the check and the creation."""
        def race(fake, created):
            fake.add_user("intruder", created["attributes"]["principal_id"][0])
        self.kc.on_create.append(race)
        with self.assertRaises(ra.Conflict) as cm:
            self.make("racer")
        self.assertIn("removed again", cm.exception.message)
        self.assertIsNone(self.kc.by_name("racer"))
        last = self.journal.records()[-1]
        self.assertEqual(last["outcome"], "refused")
        self.assertIn("rolled_back", last["detail"])

    def test_partial_grant_reported(self):
        self.kc.fail[("POST", r"users/[^/]+/role-mappings/clients/c-jhub")] = 500
        rc, out, err = self.cli("--json", "create", "half", "--type", "research", "--no-password",
                                "--grant", "spark-chat-test", "--grant", "jupyterhub-test")
        self.assertEqual(rc, ra.EXIT_PARTIAL, err)
        body = json.loads(out)
        self.assertEqual(body["error"]["code"], "partial")
        self.assertEqual(body["partial_result"]["grants"], {"spark-chat-test": ["user"]})
        self.assertIsNotNone(self.kc.by_name("half"))

    def test_unknown_application(self):
        rc, _, err = self.cli("create", "x1", "--type", "research", "--no-password", "--grant", "nope")
        self.assertEqual(rc, ra.EXIT_NOT_FOUND)
        self.assertIn("known applications", err)
        self.assertIsNone(self.kc.by_name("x1"))


class Lifecycle(Base):
    def test_rename_keeps_principal_id(self):
        pid = self.make()["principal_id"]
        res = self.admin.set_username("alice", "alice.b")
        self.assertEqual(res["outcome"], "succeeded")
        self.assertEqual(self.kc.by_name("alice.b")["attributes"]["principal_id"], [pid])
        self.assertEqual(self.admin.show(f"pid:{pid}")["principal"]["username"], "alice.b")
        self.make("carol")
        rc, _, err = self.cli("set-username", "carol", "alice.b")
        self.assertEqual(rc, ra.EXIT_CONFLICT)
        rc, _, _ = self.cli("set-username", "nobody", "zed")
        self.assertEqual(rc, ra.EXIT_NOT_FOUND)

    def test_disable_and_enable(self):
        pid = self.make(grants=["spark-chat-test"])["principal_id"]
        user = self.kc.by_name("alice")
        user["_sessions"] = 3
        res = self.admin.disable("alice", "left the lab")
        self.assertEqual((res["outcome"], res["sessions_before"]), ("succeeded", 3))
        self.assertFalse(user["enabled"])
        self.assertEqual(user["_sessions"], 0)
        self.assertEqual(user["attributes"]["principal_id"], [pid])
        doc = self.admin.show("alice")["principal"]
        self.assertEqual(errors("principal", doc), [])
        first = doc["disabled_at"]
        self.assertEqual(doc["disabled_by"], {"kind": "operator", "name": "test-operator"})
        again = self.admin.disable("alice", "again")
        self.assertEqual(again["outcome"], "no_change")
        self.assertEqual(self.admin.show("alice")["principal"]["disabled_at"], first, "re-running keeps the time")
        events = self.journal.events()
        self.assertEqual([e["type"] for e in events][-2:], ["principal.disabled", "principal.disabled"])
        for e in events:
            self.assertEqual(errors("event", e), [])
        res = self.admin.enable("alice")
        self.assertTrue(user["enabled"])
        self.assertEqual(self.journal.events()[-1]["type"], "principal.enabled")
        self.assertNotIn("disabled_at", self.admin.show("alice")["principal"])
        self.assertEqual(self.admin.verify()["problems"], [])

    def test_disable_partial_then_completed(self):
        self.make()
        self.kc.by_name("alice")["_sessions"] = 1
        self.kc.fail[("POST", r"users/[^/]+/logout")] = 500
        rc, _, err = self.cli("disable", "alice", "--reason", "compromised")
        self.assertEqual(rc, ra.EXIT_PARTIAL, err)
        self.assertIn("re-run", err)
        self.assertFalse(self.kc.by_name("alice")["enabled"], "disabled although sessions were not ended")
        codes = [p["code"] for p in self.admin.verify()["problems"]]
        self.assertIn("partial_operation", codes)
        del self.kc.fail[("POST", r"users/[^/]+/logout")]
        rc, _, _ = self.cli("disable", "alice", "--reason", "compromised")
        self.assertEqual(rc, 0)
        self.assertEqual(self.kc.by_name("alice")["_sessions"], 0)
        self.assertEqual(self.admin.verify()["problems"], [])

    def test_reset_password_and_unlock(self):
        self.make("demo2", "demo", temporary=False)
        rc, _, _ = self.cli("reset-password", "demo2", "--password-stdin", stdin="Another-password-22\n")
        self.assertEqual(rc, 0)
        self.assertEqual(self.kc.by_name("demo2")["requiredActions"], ["UPDATE_PASSWORD"])
        rc, _, err = self.cli("reset-password", "demo2", "--password-stdin", stdin="short\n")
        self.assertEqual(rc, ra.EXIT_CONFLICT)
        self.assertIn("policy", err)
        self.assertNotIn("Another-password-22", self.journal_text())
        self.kc.by_name("demo2")["_bf"] = 5
        self.assertEqual(self.admin.unlock("demo2")["outcome"], "succeeded")
        self.assertEqual(self.admin.unlock("demo2")["outcome"], "no_change")


class Access(Base):
    def test_grant_revoke(self):
        pid = self.make()["principal_id"]
        rc, _, err = self.cli("grant", "alice", "spark-chat-test", "--admin")
        self.assertEqual(rc, ra.EXIT_CONFLICT)
        self.assertIn("grant it first", err)
        self.admin.grant("alice", "spark-chat-test")
        self.admin.grant("alice", "spark-chat-test", admin=True)
        self.assertEqual(self.admin.grant("alice", "spark-chat-test")["outcome"], "no_change")
        acc = self.admin.show("alice")["application_access"]
        self.assertEqual([a["roles"] for a in acc], [["admin", "user"]])
        self.assertEqual(errors("application-access", acc[0]), [])
        self.admin.revoke("alice", "spark-chat-test", admin_only=True)
        self.assertEqual(self.admin.roles_of(self.kc.by_name("alice")["id"]), {"spark-chat-test": ["user"]})
        self.admin.revoke("alice", "spark-chat-test")
        self.assertEqual(self.admin.roles_of(self.kc.by_name("alice")["id"]), {})
        self.assertEqual(self.admin.revoke("alice", "spark-chat-test")["outcome"], "no_change")
        types = {e["type"] for e in self.journal.events()}
        self.assertEqual(types, {"application_access.changed"})
        self.assertTrue(all(pid in e["principals"] for e in self.journal.events()))
        rc, _, _ = self.cli("grant", "alice", "unknown-app")
        self.assertEqual(rc, ra.EXIT_NOT_FOUND)
        self.assert_journal_valid()


class Links(Base):
    def test_link_rules(self):
        a = self.make()["principal_id"]
        self.make("bob")
        res = self.admin.link("alice", "t-upstream", "sub-123", "sub")
        self.assertEqual(res["outcome"], "succeeded")
        self.assertEqual(res["issuer"], "https://idp.example.invalid/realms/upstream")
        rc, _, err = self.cli("link", "bob", "--provider", "t-upstream", "--subject", "sub-123",
                              "--subject-attribute", "sub")
        self.assertEqual(rc, ra.EXIT_CONFLICT)
        self.assertIn("at most one principal", err)
        self.assertEqual(self.kc.by_name("bob")["_links"], [])
        rc, _, err = self.cli("link", "alice", "--provider", "t-upstream", "--subject", "other",
                              "--subject-attribute", "sub")
        self.assertEqual(rc, ra.EXIT_CONFLICT)
        self.assertIn("unlink it first", err)
        rc, _, err = self.cli("link", "alice", "--provider", "unc", "--subject", "x", "--subject-attribute", "sub")
        self.assertEqual(rc, ra.EXIT_NOT_FOUND)
        links = self.admin.show("alice")["identity_links"]
        self.assertEqual(sorted(l["kind"] for l in links), ["external", "local"])
        for l in links:
            self.assertEqual(errors("identity-link", l), [], l)
        self.admin.unlink("alice", "t-upstream")
        links = self.admin.show("alice")["identity_links"]
        revoked = [l for l in links if l.get("state") == "revoked"]
        self.assertEqual(len(revoked), 1)
        self.assertEqual(errors("identity-link", revoked[0]), [])
        self.assertEqual(self.kc.by_name("alice")["attributes"]["principal_id"], [a])
        self.admin.link("bob", "t-upstream", "sub-123", "sub")  # free again after unlink
        self.assertEqual(self.admin.verify()["problems"], [])

    def test_local_only_account_without_external_identity(self):
        self.make("solo", "external-collaborator")
        links = self.admin.show("solo")["identity_links"]
        self.assertEqual([l["kind"] for l in links], ["local"])


class Verify(Base):
    def codes(self):
        return sorted({p["code"] for p in self.admin.verify()["problems"]})

    def test_clean(self):
        self.make(grants=["jupyterhub-test"])
        self.assertEqual(self.codes(), [])
        rc, _, _ = self.cli("verify")
        self.assertEqual(rc, 0)

    def test_detects_changes_outside_the_cli(self):
        self.make()
        bob = self.make("bob")["principal_id"]
        self.kc.by_name("alice")["attributes"]["principal_id"] = [bob]        # console edit -> duplicate
        self.kc.add_user("console", "cd" * 16, roles={"c-spark": {"user"}})   # created outside
        self.kc.by_name("bob")["enabled"] = False                             # disabled outside
        codes = self.codes()
        for c in ("duplicate_principal_id", "principal_id_changed", "unrecorded_account", "unrecorded_change"):
            self.assertIn(c, codes)
        rc, out, _ = self.cli("--json", "verify")
        self.assertEqual(rc, ra.EXIT_INCONSISTENT)
        self.assertFalse(json.loads(out)["consistent"])
        rc, _, err = self.cli("show", f"pid:{bob}")
        self.assertEqual(rc, ra.EXIT_CONFLICT)

    def test_adopt_reconciles(self):
        self.kc.add_user("legacy", "ef" * 16, roles={"c-spark": {"user"}}, enabled=False)
        self.assertIn("unrecorded_account", self.codes())
        self.admin.adopt("legacy", "created before RI-1b")
        self.admin.grant("legacy", "spark-chat-test")
        self.admin.disable("legacy", "was already disabled")
        self.assertEqual(self.codes(), [])
        self.assertEqual(self.admin.adopt("legacy", "again")["outcome"], "no_change")
        self.kc.add_user("noid", "", roles={})
        self.kc.by_name("noid")["attributes"]["principal_id"] = []
        rc, _, err = self.cli("adopt", "noid", "--reason", "x")
        self.assertEqual(rc, ra.EXIT_CONFLICT)

    def test_detects_interrupted_and_tampered_journal(self):
        self.make()
        with self.journal.locked():
            self.journal.intent(op_id=jn.new_id("op"), operation="principal.disable", actor=self.admin.actor,
                                via=self.admin.via, target={"username": "alice"})
        self.assertIn("interrupted_operation", self.codes())
        lines = self.journal.path.read_text().splitlines()
        lines[1] = lines[1].replace("succeeded", "failed")
        self.journal.path.write_text("\n".join(lines) + "\n")
        self.assertIn("journal_integrity", self.codes())
        del lines[0]
        self.journal.path.write_text("\n".join(lines) + "\n")
        self.assertTrue(any("seq" in p for p in self.journal.check_chain()))

    def test_deleted_account_detected(self):
        self.make()
        self.kc.users.clear()
        self.assertIn("account_missing", self.codes())


class JournalMechanics(Base):
    def test_refuses_secrets(self):
        with self.journal.locked():
            for detail in ({"password": "x"}, {"nested": {"client_secret": "x"}}, {"list": [{"token": "x"}]}):
                with self.assertRaises(jn.JournalError):
                    self.journal.intent(op_id=jn.new_id("op"), operation="principal.create", actor=self.admin.actor,
                                        via=self.admin.via, target={}, detail=detail)
        self.assertEqual(self.journal.records(), [])

    def test_writes_need_lock_and_lock_is_exclusive(self):
        with self.assertRaises(jn.JournalError):
            self.journal.intent(op_id=jn.new_id("op"), operation="principal.create", actor=self.admin.actor,
                                via=self.admin.via, target={})
        other = jn.Journal(self.state)
        with self.journal.locked():
            with self.assertRaises(jn.Busy):
                with other.locked(timeout=0.2):
                    pass
        with other.locked(timeout=0.2):
            pass

    def test_lock_busy_is_environment_exit(self):
        other = jn.Journal(self.state)
        with other.locked():
            old = jn.Journal.locked
            jn.Journal.locked = lambda self, timeout=30.0: old(self, timeout=0.2)
            try:
                rc, _, err = self.cli("create", "busy1", "--type", "research", "--no-password")
            finally:
                jn.Journal.locked = old
        self.assertEqual(rc, ra.EXIT_ENV)
        self.assertIn("another research-admin operation", err)

    def test_modes(self):
        self.make()
        self.assertEqual(self.journal.path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.journal.dir.stat().st_mode & 0o777, 0o700)
        self.assertEqual(self.journal.outbox.stat().st_mode & 0o777, 0o600) if self.journal.outbox.exists() else None


class CliOutput(Base):
    def test_list_json_contract(self):
        self.make(grants=["spark-chat-test"])
        self.make("demo3", "demo", temporary=False)
        rc, out, _ = self.cli("--json", "list")
        self.assertEqual(rc, 0)
        items = json.loads(out)["principals"]
        self.assertEqual([i["principal"]["username"] for i in items], ["alice", "demo3"])
        for i in items:
            self.assertEqual(errors("principal", i["principal"]), [])
        self.assertEqual(items[0]["applications"], {"spark-chat-test": ["user"]})
        rc, out, _ = self.cli("--json", "list", "--type", "demo")
        self.assertEqual(len(json.loads(out)["principals"]), 1)
        rc, out, _ = self.cli("--json", "list", "--app", "spark-chat-test")
        self.assertEqual(len(json.loads(out)["principals"]), 1)

    def test_error_body_shape(self):
        rc, out, err = self.cli("--json", "show", "nobody")
        self.assertEqual(rc, ra.EXIT_NOT_FOUND)
        self.assertEqual(set(json.loads(out)["error"]), {"code", "message", "retryable"})
        self.assertTrue(err.startswith("research-admin: not_found:"))

    def test_environment_errors(self):
        class Down(FakeKeycloak):
            def call(self, *a, **k):
                raise urllib.error.URLError("connection refused")
        self.kc = Down()
        rc, _, err = self.cli("list")
        self.assertEqual(rc, ra.EXIT_ENV)
        self.assertIn("unreachable", err)
        self.kc = FakeKeycloak()
        self.kc.fail[("GET", r"users")] = 403
        rc, _, err = self.cli("list")
        self.assertEqual(rc, ra.EXIT_ENV)
        self.assertIn("least-privilege", err)

    def test_help_and_usage(self):
        rc, out, _ = self.cli("--help")
        self.assertEqual(rc, 0)
        for word in ("create", "disable", "verify", "Exit status", "pid:<principal_id>"):
            self.assertIn(word, out)
        self.assertEqual(self.cli("frobnicate")[0], ra.EXIT_USAGE)
        self.assertEqual(self.cli("disable", "alice")[0], ra.EXIT_USAGE, "--reason is required")

    def test_no_command_changes_a_principal_id(self):
        parser = ra.build_parser()
        sub = next(a for a in parser._actions if a.dest == "command")
        for name, p in sub.choices.items():
            opts = {o for a in p._actions for o in a.option_strings}
            if name != "create":
                self.assertNotIn("--principal-id", opts, name)

    def test_audit_output(self):
        self.make()
        self.admin.disable("alice", "test")
        rc, out, _ = self.cli("--json", "audit", "alice")
        self.assertEqual(rc, 0)
        self.assertEqual([r["operation"] for r in json.loads(out)["records"]], ["principal.create", "principal.disable"])


class Passwords(unittest.TestCase):
    def test_generated(self):
        seen = {ra.generate_password() for _ in range(200)}
        self.assertEqual(len(seen), 200)
        self.assertTrue(all(12 <= len(p) <= 128 for p in seen))


if __name__ == "__main__":
    unittest.main()
