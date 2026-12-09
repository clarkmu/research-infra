"""In-memory stand-in for the parts of the Keycloak admin REST API that research-admin uses.

Offline only (no sockets): it implements ``call(method, path, body, expect)`` like ``kc.Admin``.
Behaviour mirrors what RI-1b observed live on Keycloak 26.8: user creation with credentials is
atomic (a policy violation creates nothing); usernames are unique (409); principal_id
uniqueness and external-identity uniqueness are NOT enforced (the CLI must do it). Fault
injection: ``fail[(METHOD, path-regex)] = status`` and ``on_create`` hooks.
"""
from __future__ import annotations

import itertools
import re
import time
import urllib.parse
import uuid

APPS = {"c-spark": "spark-chat-test", "c-jhub": "jupyterhub-test"}


class FakeKeycloak:
    client_id = "research-admin"

    def __init__(self):
        self.users: dict[str, dict] = {}
        self.clients = dict(APPS, **{"c-rm": "realm-management", "c-acct": "account"})
        self.idps = {"t-upstream": {"alias": "t-upstream", "providerId": "oidc",
                                    "config": {"issuer": "https://idp.example.invalid/realms/upstream"}}}
        self.fail: dict[tuple, int] = {}
        self.on_create = []
        self.calls = []
        self._clock = itertools.count(int(time.time() * 1000))

    # ------------------------------------------------------------------ helpers
    def add_user(self, username, pid, account_type="research", enabled=True, roles=None, password=True):
        uid = str(uuid.uuid4())
        self.users[uid] = {"id": uid, "username": username, "enabled": enabled, "createdTimestamp": next(self._clock),
                           "attributes": {"principal_id": [pid], "account_type": [account_type]},
                           "requiredActions": [], "_creds": ["password"] if password else [],
                           "_roles": {c: set(r) for c, r in (roles or {}).items()}, "_links": [],
                           "_sessions": 0, "_bf": 0}
        return uid

    def public(self, u):
        return {k: (dict(v) if isinstance(v, dict) else v) for k, v in u.items() if not k.startswith("_")}

    def by_name(self, username):
        return next((u for u in self.users.values() if u["username"] == username), None)

    # ------------------------------------------------------------------ dispatcher
    def call(self, method, path, body=None, expect=None):
        assert path.startswith("research/"), path
        path = path[len("research/"):]
        self.calls.append((method, path))
        for (m, pat), status in list(self.fail.items()):
            if m == method and re.fullmatch(pat, path.split("?")[0]):
                return status, {}, {"error": "injected"}
        route, _, query = path.partition("?")
        qs = {k: v[0] for k, v in urllib.parse.parse_qs(query).items()}
        parts = route.split("/")
        try:
            return self._route(method, parts, qs, body)
        except KeyError:
            return 404, {}, {"error": "not found"}

    def _route(self, method, p, qs, body):
        U = self.users
        if p[0] == "clients":
            if len(p) == 1:
                return 200, {}, [{"id": cid, "clientId": name} for cid, name in self.clients.items()]
            cid = p[1]
            self.clients[cid]
            if p[2] == "roles" and len(p) == 3:
                return 200, {}, ([{"name": "user"}, {"name": "admin"}] if cid in APPS else [{"name": "x"}])
            if p[2] == "roles" and len(p) == 4:
                return 200, {}, {"name": p[3], "id": f"{cid}-{p[3]}"}
            if p[2] == "roles" and p[4] == "users":
                return 200, {}, [self.public(u) for u in U.values() if p[3] in u["_roles"].get(cid, set())]
        if p[0] == "users" and len(p) == 1:
            if method == "POST":
                return self._create(body)
            users = list(U.values())
            if "username" in qs:
                users = [u for u in users if u["username"] == qs["username"]]
            if "q" in qs:
                key, val = qs["q"].split(":", 1)
                users = [u for u in users if u["attributes"].get(key) == [val]]
            if "idpAlias" in qs:
                users = [u for u in users if any(l["identityProvider"] == qs["idpAlias"]
                                                 and l["userId"] == qs.get("idpUserId", l["userId"]) for l in u["_links"])]
            first, mx = int(qs.get("first", 0)), int(qs.get("max", 100))
            return 200, {}, [self.public(u) for u in sorted(users, key=lambda u: u["username"])][first:first + mx]
        if p[0] == "users":
            u = U[p[1]]
            if len(p) == 2:
                if method == "GET":
                    return 200, {}, self.public(u)
                if method == "DELETE":
                    del U[p[1]]
                    return 204, {}, ""
                if method == "PUT":
                    if "username" in body and body["username"] != u["username"] and self.by_name(body["username"]):
                        return 409, {}, {"errorMessage": "User exists with same username"}
                    for k in ("username", "enabled", "email", "firstName", "lastName"):
                        if k in body:
                            u[k] = body[k]
                    if "attributes" in body:
                        u["attributes"].update(body["attributes"])
                    return 204, {}, ""
            sub = p[2]
            if sub == "reset-password":
                if len(body["value"]) < 12:
                    return 400, {}, {"error": "invalidPasswordMinLengthMessage",
                                     "error_description": "Invalid password: minimum length 12."}
                u["_creds"] = ["password"]
                u["requiredActions"] = ["UPDATE_PASSWORD"] if body.get("temporary") else []
                return 204, {}, ""
            if sub == "logout":
                u["_sessions"] = 0
                return 204, {}, ""
            if sub == "sessions":
                return 200, {}, [{"id": f"s{i}", "clients": {"c-spark": "spark-chat-test"}} for i in range(u["_sessions"])]
            if sub == "credentials":
                return 200, {}, [{"type": t, "id": "cred"} for t in u["_creds"]]
            if sub == "role-mappings":
                cid = p[4]
                have = u["_roles"].setdefault(cid, set())
                if method == "GET":
                    return 200, {}, [{"name": r, "id": f"{cid}-{r}"} for r in sorted(have)]
                for r in body:
                    (have.add if method == "POST" else have.discard)(r["name"])
                return 204, {}, ""
            if sub == "federated-identity":
                if method == "GET":
                    return 200, {}, [dict(l) for l in u["_links"]]
                alias = p[3]
                if method == "POST":
                    if alias not in self.idps:
                        return 404, {}, {"error": "idp"}
                    if any(l["identityProvider"] == alias for l in u["_links"]):
                        return 409, {}, {"errorMessage": "User is already linked with provider"}
                    u["_links"].append({"identityProvider": alias, "userId": body["userId"], "userName": body["userName"]})
                    return 204, {}, ""
                u["_links"] = [l for l in u["_links"] if l["identityProvider"] != alias]
                return 204, {}, ""
        if p[0] == "identity-provider":
            return 200, {}, dict(self.idps[urllib.parse.unquote(p[2])])
        if p[0] == "attack-detection":
            u = U[p[3]]
            if method == "DELETE":
                u["_bf"] = 0
                return 204, {}, ""
            return 200, {}, {"numFailures": u["_bf"], "disabled": u["_bf"] >= 5}
        if p[0] == "admin-events":
            return 200, {}, []
        raise KeyError(p)

    def _create(self, rep):
        if self.by_name(rep["username"]):
            return 409, {}, {"errorMessage": "User exists with same username"}
        creds = rep.get("credentials", [])
        if creds and len(creds[0]["value"]) < 12:
            return 400, {}, {"error": "invalidPasswordMinLengthMessage",
                             "error_description": "Invalid password: minimum length 12."}
        uid = self.add_user(rep["username"], rep["attributes"]["principal_id"][0],
                            rep["attributes"]["account_type"][0], rep.get("enabled", True), password=bool(creds))
        u = self.users[uid]
        for k in ("email", "firstName", "lastName"):
            if rep.get(k):
                u[k] = rep[k]
        if creds and creds[0].get("temporary"):
            u["requiredActions"] = ["UPDATE_PASSWORD"]
        for hook in self.on_create:
            hook(self, u)
        return 201, {"Location": f"http://kc/admin/realms/research/users/{uid}"}, ""
