"""Offline checks of the RI-1a identity deployment files (no Docker, no network).

The live behaviour is tested by identity/scripts/acceptance.py against the running service;
these tests pin the security-relevant configuration so a careless edit fails scripts/test.sh.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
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

import kc  # noqa: E402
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
            gate = by_id[c["authenticationFlowBindingOverrides"]["browser"]]
            self.assertEqual(gate["alias"], f"browser {app}")
            access = flows[f"browser {app} access"]["authenticationExecutions"]
            self.assertEqual([e["authenticator"] for e in access], ["conditional-user-role", "deny-access-authenticator"])
            cfg = {x["alias"]: x["config"] for x in self.r["authenticatorConfig"]}[access[0]["authenticatorConfig"]]
            self.assertEqual(cfg, {"condUserRole": f"{app}.user", "negate": "true"})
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
        em = b"\x00\x01" + b"\xff" * (k - 3 - 19 - 32) + b"\x00" + kc._SHA256_PREFIX + digest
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
