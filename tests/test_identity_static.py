"""Offline checks of the identity deployment files and relying-party check (no Docker, no network).

The live behaviour is tested by identity/scripts/acceptance.py against the running service;
these tests pin the security-relevant configuration so a careless edit fails scripts/test.sh.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import random
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
IDENTITY = ROOT / "identity"
sys.path.insert(0, str(IDENTITY / "scripts"))
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "clients"))

import configure  # noqa: E402
import kc  # noqa: E402
import oidc_rp  # noqa: E402
import validate_contracts as vc  # noqa: E402

APPS = ("spark-chat-test", "jupyterhub-test")


def realm() -> dict:
    return json.loads((IDENTITY / "realm" / "research-realm.json").read_text())


def user_profile(r: dict) -> dict:
    comp = r["components"]["org.keycloak.userprofile.UserProfileProvider"][0]
    return json.loads(comp["config"]["kc.user.profile.config"][0])


class ComposeFile(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = (IDENTITY / "compose.yaml").read_text()
        cls.doc = yaml.safe_load(cls.text)

    def test_images_pinned_by_digest(self):
        for name, svc in self.doc["services"].items():
            self.assertRegex(svc["image"], r"^[a-z0-9./-]+:[\w.-]+@sha256:[0-9a-f]{64}$", name)

    def test_only_keycloak_published_and_on_loopback(self):
        self.assertNotIn("ports", self.doc["services"]["postgres"])
        ports = self.doc["services"]["keycloak"]["ports"]
        self.assertEqual(ports, ["127.0.0.1:${RI_IDENTITY_HTTP_PORT}:8080"])

    def test_database_network_internal(self):
        self.assertTrue(self.doc["networks"]["db"]["internal"])
        self.assertEqual(self.doc["services"]["postgres"]["networks"], ["db"])

    def test_labels_names_and_state(self):
        for name, svc in self.doc["services"].items():
            self.assertEqual(svc["labels"]["org.research-infra.env"], "${RI_ENVIRONMENT:?RI_ENVIRONMENT is required}")
            self.assertTrue(svc["container_name"].startswith("${RI_IDENTITY_PROJECT}"), name)
            for f in svc["env_file"]:
                self.assertTrue(f.startswith("${RI_STATE_ROOT"), f)
            self.assertIn("healthcheck", svc)
            self.assertEqual(svc["cap_drop"], ["ALL"])
        self.assertEqual(self.doc["services"]["postgres"]["volumes"],
                         ["${RI_STATE_ROOT}/identity/postgres:/var/lib/postgresql/data"])

    def test_no_secrets_committed(self):
        for svc in self.doc["services"].values():
            for key in svc.get("environment", {}):
                self.assertNotRegex(key, "PASSWORD|SECRET", "secrets come from env_file under RI_STATE_ROOT")

    def test_import_never_overwrites(self):
        kcsvc = self.doc["services"]["keycloak"]
        self.assertEqual(kcsvc["command"], ["start", "--import-realm"])  # IGNORE_EXISTING strategy
        self.assertIn("./realm:/opt/keycloak/data/import:ro", kcsvc["volumes"])


class RealmAsCode(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = realm()
        cls.profile = user_profile(cls.r)
        cls.common = json.loads((ROOT / "contracts" / "schemas" / "common.schema.json").read_text())["$defs"]

    def test_gate_removed_and_brokering_refuses_unknown_identities(self):
        flows = {f["alias"]: f for f in self.r["authenticationFlows"]}
        self.assertEqual(set(flows), {"first broker login refuse"})
        self.assertNotIn("authenticatorConfig", self.r)
        refuse = flows["first broker login refuse"]
        self.assertEqual([(e["authenticator"], e["requirement"]) for e in refuse["authenticationExecutions"]],
                         [("deny-access-authenticator", "REQUIRED")])
        self.assertEqual(self.r["firstBrokerLoginFlow"], "first broker login refuse")
        self.assertNotIn("identityProviders", self.r, "no federation configured (INT-6)")
        self.assertEqual(self.r["attributes"]["ri.realm.version"], configure.REALM_VERSION)
        for f in self.r["authenticationFlows"]:
            self.assertLessEqual(len(f["description"]), 255)

    def test_password_policy_values_q18(self):
        self.assertEqual(self.r["passwordPolicy"],
                         "length(12) and maxLength(128) and notUsername(undefined) and notEmail(undefined) "
                         "and passwordHistory(3)")
        for k, v in {"failureFactor": 5, "waitIncrementSeconds": 300, "maxFailureWaitSeconds": 900,
                     "permanentLockout": False, "quickLoginCheckMilliSeconds": 1000,
                     "minimumQuickLoginWaitSeconds": 60}.items():
            self.assertEqual(self.r[k], v, k)

    def test_no_users_or_secrets(self):
        self.assertNotIn("users", self.r)
        text = json.dumps(self.r)
        self.assertNotIn('"secret"', text)
        self.assertNotIn("password\":", text.lower().replace("passwordpolicy", ""))

    def test_login_policy(self):
        r = self.r
        self.assertFalse(r["registrationAllowed"])
        self.assertFalse(r["loginWithEmailAllowed"])
        self.assertFalse(r["resetPasswordAllowed"])
        self.assertTrue(r["bruteForceProtected"])
        self.assertEqual(r["failureFactor"], 5)
        self.assertFalse(r["permanentLockout"])
        self.assertIn("length(12)", r["passwordPolicy"])
        self.assertTrue(r["eventsEnabled"] and r["adminEventsEnabled"])

    def test_clients_code_pkce_only(self):
        clients = {c["clientId"]: c for c in self.r["clients"]}
        self.assertEqual(set(clients), set(APPS))
        flows = {f["alias"]: f for f in self.r["authenticationFlows"]}
        by_id = {f.get("id"): f for f in self.r["authenticationFlows"] if f.get("id")}
        for app, c in clients.items():
            self.assertFalse(c["publicClient"])
            self.assertTrue(c["standardFlowEnabled"])
            self.assertFalse(c["directAccessGrantsEnabled"], "no password grant")
            self.assertFalse(c["implicitFlowEnabled"])
            self.assertFalse(c["serviceAccountsEnabled"])
            self.assertFalse(c["fullScopeAllowed"])
            self.assertEqual(c["attributes"]["pkce.code.challenge.method"], "S256")
            self.assertTrue(all(u.startswith("http://127.0.0.1:") for u in c["redirectUris"]))
            self.assertNotIn("*", "".join(c["redirectUris"]))
            self.assertIn("SYNTHETIC", c["description"])
            self.assertLessEqual(len(c["description"]), 255, "Keycloak column limit")
            # RI-1b (D-34): no per-application gate flow; the relying party authorizes.
            self.assertNotIn("authenticationFlowBindingOverrides", c)
            mappers = {m["protocolMapper"]: m["config"] for m in c["protocolMappers"]}
            pid = mappers["oidc-usermodel-attribute-mapper"]
            self.assertEqual((pid["user.attribute"], pid["claim.name"], pid["id.token.claim"]),
                             ("principal_id", "principal_id", "true"))
            roles = mappers["oidc-usermodel-client-role-mapper"]
            self.assertEqual(roles["usermodel.clientRoleMapping.clientId"], app)
            self.assertEqual(roles["claim.name"], "resource_access.${client_id}.roles")
            self.assertEqual(mappers["oidc-audience-mapper"]["included.client.audience"], app)
            self.assertEqual(sorted(x["name"] for x in self.r["roles"]["client"][app]), ["admin", "user"])

    def test_principal_id_admin_only_and_contract_pattern(self):
        attrs = {a["name"]: a for a in self.profile["attributes"]}
        for name in ("principal_id", "account_type"):
            self.assertEqual(attrs[name]["permissions"], {"view": ["admin"], "edit": ["admin"]}, name)
            self.assertEqual(attrs[name]["required"], {"roles": ["admin"]}, name)
            self.assertFalse(attrs[name]["multivalued"])
        self.assertEqual(attrs["principal_id"]["validations"]["pattern"]["pattern"], self.common["hex32"]["pattern"])
        self.assertEqual(attrs["username"]["validations"]["pattern"]["pattern"], self.common["username"]["pattern"])
        self.assertEqual(attrs["username"]["permissions"]["edit"], ["admin"])
        self.assertEqual(attrs["email"]["permissions"]["edit"], ["admin"])
        self.assertNotIn("unmanagedAttributePolicy", self.profile)

    def test_client_ids_match_application_id_contract(self):
        import re
        for app in APPS:
            self.assertRegex(app, self.common["application_id"]["pattern"])
            self.assertTrue(re.match(self.common["application_id"]["pattern"], app))


class AdminClient(unittest.TestCase):
    """The research-admin client's privileges are exactly the documented least-privilege set."""

    def test_roles_and_scopes(self):
        self.assertEqual(sorted(configure.ADMIN_ROLES), sorted(["query-users", "view-users", "manage-users",
                                                                "query-clients", "view-clients", "view-events",
                                                                "view-identity-providers"]))
        for forbidden in ("realm-admin", "manage-realm", "manage-clients", "manage-identity-providers",
                          "manage-authorization", "impersonation", "manage-events", "create-client", "view-realm"):
            self.assertNotIn(forbidden, configure.ADMIN_ROLES)
        self.assertEqual(sorted(configure.ADMIN_SCOPES), ["basic", "kc-admin-api", "roles", "service_account"])
        c = configure.ADMIN_CLIENT
        self.assertTrue(c["serviceAccountsEnabled"])
        for flag in ("standardFlowEnabled", "implicitFlowEnabled", "directAccessGrantsEnabled", "publicClient",
                     "fullScopeAllowed"):
            self.assertFalse(c[flag], flag)
        self.assertEqual(configure.ADMIN_ATTRIBUTES["access.token.lifespan"], "120")
        self.assertLessEqual(len(c["description"]), 255)

    def test_cli_uses_service_client_only(self):
        for name in ("research_admin.py", "seed_synthetic.py", "journal.py"):
            text = (IDENTITY / "scripts" / name).read_text()
            for needle in ("Admin.bootstrap", "Admin()", "keycloak.env", "KC_BOOTSTRAP"):
                self.assertNotIn(needle, text, f"{name} must not use maintenance credentials ({needle})")
        self.assertIn("kc.Admin.service()", (IDENTITY / "scripts" / "research_admin.py").read_text())


class OperatorScript(unittest.TestCase):
    """ri-identity must refuse bad env files before touching Docker."""

    def run_with(self, body):
        with tempfile.NamedTemporaryFile("w", suffix=".env", delete=False) as f:
            f.write(body)
        try:
            return subprocess.run([str(IDENTITY / "bin" / "ri-identity"), "--env", f.name, "status"],
                                  capture_output=True, text=True, env={"PATH": "/usr/bin:/bin", "HOME": "/nonexistent"})
        finally:
            os.unlink(f.name)

    def test_refusals(self):
        good = {"RI_ENVIRONMENT": "dev", "RI_STATE_ROOT": "/tmp/ri-x/state", "RI_IDENTITY_PROJECT": "ri-dev-identity",
                "RI_IDENTITY_HTTP_PORT": "8480"}
        cases = {
            "production": dict(good, RI_ENVIRONMENT="production"),
            "wrong prefix": dict(good, RI_IDENTITY_PROJECT="identity"),
            "acc prefix in dev": dict(good, RI_IDENTITY_PROJECT="ri-acc-identity"),
            "relative state": dict(good, RI_STATE_ROOT="state"),
            "dotdot state": dict(good, RI_STATE_ROOT="/tmp/../etc"),
            "low port": dict(good, RI_IDENTITY_HTTP_PORT="80"),
        }
        for label, env in cases.items():
            res = self.run_with("".join(f"{k}={v}\n" for k, v in env.items()))
            self.assertNotEqual(res.returncode, 0, label)
            self.assertIn("ri-identity:", res.stderr, label)

    def test_upgrade_overrides_pinned_by_digest(self):
        files = sorted((IDENTITY / "upgrade").glob("*.yaml"))
        self.assertTrue(files)
        for f in files:
            images = re.findall(r"image:\s*(\S+)", f.read_text())
            self.assertTrue(images, f.name)
            for img in images:
                self.assertRegex(img, r"^quay\.io/keycloak/keycloak:[0-9.]+@sha256:[0-9a-f]{64}$", f.name)

    def test_compose_override_refused_outside_acceptance(self):
        good = {"RI_ENVIRONMENT": "dev", "RI_STATE_ROOT": "/tmp/ri-x", "RI_IDENTITY_PROJECT": "ri-dev-identity",
                "RI_IDENTITY_HTTP_PORT": "8480", "RI_IDENTITY_COMPOSE_OVERRIDE": "upgrade/keycloak-26.7.5.yaml"}
        res = self.run_with("".join(f"{k}={v}\n" for k, v in good.items()))
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("allowed only in the acceptance environment", res.stderr)
        acc = dict(good, RI_ENVIRONMENT="acceptance", RI_IDENTITY_PROJECT="ri-acc-identity",
                   RI_IDENTITY_COMPOSE_OVERRIDE="../compose.yaml")
        res = self.run_with("".join(f"{k}={v}\n" for k, v in acc.items()))
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("RI_IDENTITY_COMPOSE_OVERRIDE", res.stderr)

    def test_research_admin_wrapper_refuses_bad_env(self):
        with tempfile.NamedTemporaryFile("w", suffix=".env", delete=False) as f:
            f.write("RI_ENVIRONMENT=production\nRI_STATE_ROOT=/tmp/x\nRI_IDENTITY_PROJECT=ri-dev-identity\n"
                    "RI_IDENTITY_HTTP_PORT=8480\n")
        try:
            res = subprocess.run([str(IDENTITY / "bin" / "research-admin"), "--env", f.name, "list"],
                                 capture_output=True, text=True, env={"PATH": "/usr/bin:/bin", "HOME": "/nonexistent"})
        finally:
            os.unlink(f.name)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("production is not supported", res.stderr)


def _probable_prime(bits, rng):
    while True:
        n = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
        if all(n % p for p in (3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)) and all(
                pow(a, n - 1, n) == 1 for a in (2, 3, 5, 7, 11, 13, 17)):
            d, s = n - 1, 0
            while d % 2 == 0:
                d, s = d // 2, s + 1
            ok = True
            for a in (2, 3, 5, 7, 11, 13, 17, 19, 23):
                x = pow(a, d, n)
                if x in (1, n - 1):
                    continue
                for _ in range(s - 1):
                    x = pow(x, 2, n)
                    if x == n - 1:
                        break
                else:
                    ok = False
                    break
            if ok:
                return n


class JwtVerifier(unittest.TestCase):
    """kc.verify_jwt against a locally generated RSA key (independent of Keycloak)."""

    @classmethod
    def setUpClass(cls):
        rng = random.Random(1234)
        e = 65537
        while True:
            p, q = _probable_prime(512, rng), _probable_prime(512, rng)
            phi = (p - 1) * (q - 1)
            if p != q and phi % e:
                break
        cls.n, cls.d = p * q, pow(e, -1, phi)
        b = lambda i: kc.b64url(i.to_bytes((i.bit_length() + 7) // 8, "big"))  # noqa: E731
        cls.keys = [{"kid": "k1", "kty": "RSA", "use": "sig", "alg": "RS256", "n": b(cls.n), "e": b(e)}]

    def sign(self, payload, header=None):
        header = header or {"alg": "RS256", "kid": "k1", "typ": "JWT"}
        h = kc.b64url(json.dumps(header).encode())
        p = kc.b64url(json.dumps(payload).encode())
        k = (self.n.bit_length() + 7) // 8
        digest = hashlib.sha256(f"{h}.{p}".encode()).digest()
        em = b"\x00\x01" + b"\xff" * (k - 3 - 19 - 32) + b"\x00" + oidc_rp._SHA256_PREFIX + digest
        sig = pow(int.from_bytes(em, "big"), self.d, self.n).to_bytes(k, "big")
        return f"{h}.{p}.{kc.b64url(sig)}"

    def claims(self, **kw):
        c = {"iss": "http://127.0.0.1:8480/realms/research", "aud": "spark-chat-test", "azp": "spark-chat-test",
             "sub": "s", "iat": 1_000_000, "exp": 1_000_300, "nonce": "n1", "principal_id": "a" * 32,
             "preferred_username": "alice", "resource_access": {"spark-chat-test": {"roles": ["user"]}}}
        c.update(kw)
        return c

    def verify(self, token, **kw):
        args = dict(keys=self.keys, issuer="http://127.0.0.1:8480/realms/research", audience="spark-chat-test",
                    nonce="n1", now=1_000_100)
        args.update(kw)
        return kc.verify_jwt(token, **args)

    def test_valid_and_contract(self):
        payload = self.verify(self.sign(self.claims()))
        validator = vc.validator_for("token-claims.schema.json", vc.load_schemas())
        self.assertEqual(list(validator.iter_errors(payload)), [])
        self.assertTrue(kc.app_authorized(payload, "spark-chat-test"))
        self.assertFalse(kc.app_authorized(payload, "jupyterhub-test"))

    def test_rejections(self):
        good = self.sign(self.claims())
        h, p, s = good.split(".")
        tampered = f"{h}.{kc.b64url(json.dumps(self.claims(principal_id='b' * 32)).encode())}.{s}"
        cases = {
            "tampered": (tampered, {}),
            "alg none": (f"{kc.b64url(json.dumps({'alg': 'none'}).encode())}.{p}.", {}),
            "wrong aud": (good, {"audience": "jupyterhub-test"}),
            "wrong iss": (good, {"issuer": "http://localhost:8480/realms/research"}),
            "expired": (good, {"now": 1_000_400}),
            "future iat": (good, {"now": 999_000}),
            "nonce": (good, {"nonce": "other"}),
            "unknown kid": (good, {"keys": [dict(self.keys[0], kid="k2")]}),
            "multi aud without azp": (self.sign(self.claims(aud=["x", "spark-chat-test"], azp="x")), {}),
            "malformed": ("abc", {}),
        }
        for label, (token, kw) in cases.items():
            with self.assertRaises(kc.TokenInvalid, msg=label):
                self.verify(token, **kw)


if __name__ == "__main__":
    unittest.main()


class RelyingPartyDecisions(JwtVerifier):
    """clients/oidc_rp.py: authentication succeeds, then the application's own role decides."""
    ISS = "http://127.0.0.1:8480/realms/research"

    def rp(self):
        return oidc_rp.RelyingParty(issuer=self.ISS, client_id="spark-chat-test")

    def id_token(self, **kw):
        return self.sign(self.claims(typ="ID", **kw))

    def access_token(self, **kw):
        c = self.claims(typ="Bearer", **kw)
        c.pop("nonce")
        return self.sign(c)

    def login(self, idt, **kw):
        args = dict(nonce="n1", keys=self.keys, now=1_000_100)
        args.update(kw)
        return self.rp().authorize_login(idt, **args)

    def test_authorized(self):
        g = self.login(self.id_token(), access_token=self.access_token())
        self.assertEqual((g.application, g.principal_id, g.roles, g.is_admin), ("spark-chat-test", "a" * 32, ("user",), False))

    def test_authenticated_but_not_authorized(self):
        for ra_ in ({}, {"jupyterhub-test": {"roles": ["user"]}}, {"spark-chat-test": {"roles": ["admin"]}},
                    {"spark-chat-test": {"roles": []}}, {"spark-chat-test": {"roles": "user"}}):
            with self.assertRaises(oidc_rp.AccessDenied, msg=ra_) as cm:
                self.login(self.id_token(resource_access=ra_))
            self.assertEqual(cm.exception.principal_id, "a" * 32)

    def test_admin_is_separate(self):
        with self.assertRaises(oidc_rp.AccessDenied):
            self.login(self.id_token(), require_admin=True)
        g = self.login(self.id_token(resource_access={"spark-chat-test": {"roles": ["user", "admin"]}}),
                       require_admin=True)
        self.assertTrue(g.is_admin)
        self.assertFalse(oidc_rp.app_admin({"resource_access": {"spark-chat-test": {"roles": ["admin"]}}},
                                           "spark-chat-test"))

    def test_token_rejections(self):
        cases = {
            "access token used as ID token": (self.access_token(), {}),
            "no nonce": (self.id_token(), {"nonce": ""}),
            "other client's token": (self.id_token(aud="jupyterhub-test", azp="jupyterhub-test"), {}),
            "azp of another client": (self.id_token(azp="jupyterhub-test"), {}),
            "missing principal_id": (self.id_token(principal_id=None), {}),
            "malformed principal_id": (self.id_token(principal_id="alice"), {}),
            "missing username": (self.id_token(preferred_username=None), {}),
            "not yet valid": (self.id_token(nbf=1_000_200), {}),
            "expired": (self.id_token(), {"now": 1_000_400}),
            "access token of another principal": (self.id_token(), {"access_token": self.access_token(sub="other")}),
            "ID token as access token": (self.id_token(), {"access_token": self.id_token()}),
        }
        for label, (tok, kw) in cases.items():
            with self.assertRaises(oidc_rp.TokenInvalid, msg=label):
                self.login(tok, **kw)

    def test_bearer(self):
        g = self.rp().authorize_bearer(self.access_token(), keys=self.keys, now=1_000_100)
        self.assertEqual(g.principal_id, "a" * 32)
        with self.assertRaises(oidc_rp.AccessDenied):
            self.rp().authorize_bearer(self.access_token(resource_access={}), keys=self.keys, now=1_000_100)
        with self.assertRaises(oidc_rp.TokenInvalid):
            self.rp().authorize_bearer(self.id_token(), keys=self.keys, now=1_000_100)


class BackChannelLogout(RelyingPartyDecisions):
    """DEP-1: clients/oidc_rp.verify_logout_token (OIDC Back-Channel Logout 1.0, section 2.6)."""
    EVENT = {"http://schemas.openid.net/event/backchannel-logout": {}}

    def logout_token(self, **kw):
        c = {"iss": self.ISS, "aud": "spark-chat-test", "sub": "s", "sid": "sid-1", "iat": 1_000_000,
             "jti": "j1", "typ": "Logout", "events": self.EVENT}
        c.update(kw)
        return self.sign({k: v for k, v in c.items() if v is not None})

    def test_grant_records_sid(self):
        self.assertEqual(self.login(self.id_token(sid="sid-1")).sid, "sid-1")
        self.assertEqual(self.login(self.id_token()).sid, "")

    def test_valid_logout_token(self):
        req = self.rp().logout_request(self.logout_token(), keys=self.keys, now=1_000_100)
        self.assertEqual((req.sub, req.sid, req.jti), ("s", "sid-1", "j1"))
        only_sub = self.rp().logout_request(self.logout_token(sid=None), keys=self.keys, now=1_000_100)
        self.assertEqual(only_sub.sid, "")
        with_exp = self.rp().logout_request(self.logout_token(exp=1_000_300), keys=self.keys, now=1_000_100)
        self.assertEqual(with_exp.sub, "s")

    def test_logout_token_rejections(self):
        cases = {
            "ID token": self.id_token(),
            "access token": self.access_token(),
            "no events": self.logout_token(events=None),
            "other event": self.logout_token(events={"urn:other": {}}),
            "nonce present": self.logout_token(nonce="n1"),
            "neither sid nor sub": self.logout_token(sid=None, sub=None),
            "no jti": self.logout_token(jti=None),
            "other audience": self.logout_token(aud="jupyterhub-test"),
            "other issuer": self.logout_token(iss="http://evil/realms/research"),
            "too old": self.logout_token(iat=999_000),
            "future": self.logout_token(iat=1_000_500),
            "expired": self.logout_token(exp=1_000_050),
            "wrong typ": self.logout_token(typ="Bearer"),
        }
        for label, tok in cases.items():
            with self.assertRaises(oidc_rp.TokenInvalid, msg=label):
                self.rp().logout_request(tok, keys=self.keys, now=1_000_100)
