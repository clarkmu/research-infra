#!/usr/bin/env python3
"""Live acceptance tests for the RI-1a identity service (Keycloak + PostgreSQL).

    identity/bin/ri-identity test                 # all checks against the running service
    identity/bin/ri-identity test --only brute     # checks whose name contains 'brute'
    identity/bin/ri-identity test --fingerprint F  # write the normalized realm configuration to F
                                                   # and print its SHA-256 (repeatability check)

Infrastructure test: it talks to the running development deployment over loopback HTTP and
inspects its containers with the docker CLI. It is never part of scripts/test.sh.

Every check exercises real service behaviour (login pages, token endpoint, account API,
admin API, JWKS), including negative cases. Temporary accounts (prefix t-) are created for
destructive checks (lockout, rename, profile edits) and deleted afterwards. The synthetic
accounts from 'ri-identity seed' must exist.

The results are written to $RI_STATE_ROOT/reports/identity/acceptance-<UTC time>.json.
"""
from __future__ import annotations

import argparse
import copy
import datetime as dt
import hashlib
import json
import socket
import subprocess
import sys
import time
import traceback
import urllib.parse
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / "scripts"))

import kc  # noqa: E402
import seed_synthetic  # noqa: E402
import validate_contracts as vc  # noqa: E402

SPARK, JHUB = "spark-chat-test", "jupyterhub-test"
RESULTS: list[dict] = []
CHECKS = []


def check(fn):
    CHECKS.append(fn)
    return fn


class Fail(AssertionError):
    pass


def expect(cond, message):
    if not cond:
        raise Fail(message)


class Ctx:
    def __init__(self):
        self.base = kc.base_url()
        self.issuer = f"{self.base}/realms/{kc.REALM}"
        self.admin = kc.Admin()
        self.accounts = json.loads((kc.state_dir() / "secrets" / "synthetic-accounts.json").read_text())
        self.secrets = {app: self.admin.client_secret_of(app) for app in kc.APPS}
        self.keys = kc.jwks()
        schemas = vc.load_schemas()
        self.claims_validator = vc.validator_for("token-claims.schema.json", schemas)
        self.principal_validator = vc.validator_for("principal.schema.json", schemas)
        self.temp_users: list[str] = []
        self.project = None
        env = kc.read_env(Path(__import__("os").environ["RI_ENV_FILE"]))
        self.project = env["RI_IDENTITY_PROJECT"]
        self.port = int(env["RI_IDENTITY_HTTP_PORT"])

    def pw(self, username):
        return self.accounts[username]["password"]

    def login_tokens(self, app, username, password, browser=None):
        """Real code + PKCE login, code exchange, and independent ID token validation."""
        browser = browser or kc.Browser()
        result, verifier, _state, nonce = browser.login(app, username, password)
        expect(result.outcome == "code", f"{username}@{app}: expected an authorization code, got {result}")
        status, tokens = kc.exchange_code(app, self.secrets[app], result.code, verifier)
        expect(status == 200, f"token exchange failed: {status} {tokens}")
        claims = kc.verify_jwt(tokens["id_token"], keys=self.keys, issuer=self.issuer, audience=app, nonce=nonce)
        return tokens, claims

    def temp_user(self, tag, *, roles=None, account_type="research", enabled=True):
        username = f"t-{tag}-{kc.secrets.token_hex(3)}"
        pw = seed_synthetic.password()
        rec = seed_synthetic.create_account(self.admin, username, account_type, enabled,
                                            roles if roles is not None else {SPARK: ["user"]}, None,
                                            "temporary acceptance-test account", pw)
        self.temp_users.append(rec["keycloak_id"])
        return rec

    def user(self, user_id):
        return self.admin.get(f"{kc.REALM}/users/{user_id}")

    def clear_lockout(self, username_or_id):
        uid = self.accounts[username_or_id]["keycloak_id"] if username_or_id in self.accounts else username_or_id
        self.admin.call("DELETE", f"{kc.REALM}/attack-detection/brute-force/users/{uid}")


def docker(*args) -> str:
    return subprocess.run(["docker", *args], check=True, capture_output=True, text=True).stdout


def claims_of(token):
    return json.loads(kc.b64url_decode(token.split(".")[1]))


# ============================================================================ deployment

@check
def deployment_containers_healthy(c: Ctx):
    out = {}
    for svc in ("keycloak", "postgres"):
        name = f"{c.project}-{svc}"
        info = json.loads(docker("inspect", name))[0]
        out[name] = {"health": info["State"]["Health"]["Status"],
                     "env_label": info["Config"]["Labels"].get("org.research-infra.env"),
                     "image": info["Config"]["Image"], "restarts": info["RestartCount"]}
        expect(out[name]["health"] == "healthy", f"{name} not healthy")
        expect(out[name]["env_label"] in ("dev", "acceptance"), f"{name} lacks the env label")
        expect("@sha256:" in out[name]["image"], f"{name} image not pinned by digest")
    status, _, body = kc.request("GET", f"{c.issuer}/.well-known/openid-configuration")
    expect(status == 200, "discovery document unavailable")
    disc = json.loads(body)
    expect(disc["issuer"] == c.issuer, f"issuer {disc['issuer']} != {c.issuer}")
    out["code_challenge_methods_supported"] = disc.get("code_challenge_methods_supported")
    return out


@check
def deployment_loopback_only(c: Ctx):
    kcinfo = json.loads(docker("inspect", f"{c.project}-keycloak"))[0]
    pginfo = json.loads(docker("inspect", f"{c.project}-postgres"))[0]
    kports = kcinfo["NetworkSettings"]["Ports"]
    bound = {p: [(b["HostIp"], b["HostPort"]) for b in (v or [])] for p, v in kports.items()}
    expect(bound.get("8080/tcp") == [("127.0.0.1", str(c.port))], f"8080 published as {bound.get('8080/tcp')}")
    expect(not bound.get("9000/tcp"), "management port 9000 must not be published")
    pg_bound = {p: v for p, v in (pginfo["NetworkSettings"]["Ports"] or {}).items() if v}
    expect(not pg_bound, f"postgres must publish nothing: {pg_bound}")
    nets = pginfo["NetworkSettings"]["Networks"]
    expect(list(nets) == [f"{c.project}-db"], f"postgres networks {list(nets)}")
    internal = json.loads(docker("network", "inspect", f"{c.project}-db"))[0]["Internal"]
    expect(internal is True, "database network must be internal")
    listeners = subprocess.run(["ss", "-Hltn", f"sport = :{c.port}"], capture_output=True, text=True).stdout.split()
    local = [x for x in listeners if x.endswith(f":{c.port}")]
    expect(local and all(x == f"127.0.0.1:{c.port}" for x in local), f"listeners on {c.port}: {local}")
    # Connect from the host to every non-loopback address: must not reach Keycloak.
    addrs = subprocess.run(["hostname", "-I"], capture_output=True, text=True).stdout.split()
    reached = []
    for addr in addrs:
        fam = socket.AF_INET6 if ":" in addr else socket.AF_INET
        s = socket.socket(fam, socket.SOCK_STREAM)
        s.settimeout(2)
        try:
            s.connect((addr, c.port))
            reached.append(addr)
        except OSError:
            pass
        finally:
            s.close()
    expect(not reached, f"Keycloak reachable on non-loopback addresses {reached}")
    return {"published": bound, "listeners": local, "non_loopback_addresses_refused": addrs}


@check
def deployment_postgres_dedicated_and_persistent(c: Ctx):
    pginfo = json.loads(docker("inspect", f"{c.project}-postgres"))[0]
    mounts = [(m["Type"], m["Source"], m["Destination"]) for m in pginfo["Mounts"]]
    state = str(kc.state_dir() / "postgres")
    expect(mounts == [("bind", state, "/var/lib/postgresql/data")], f"postgres mounts {mounts}")
    users_db = docker("exec", f"{c.project}-postgres", "psql", "-U", "keycloak", "-d", "keycloak", "-Atc",
                      "select count(*) from user_entity u join realm r on r.id=u.realm_id where r.name='research'")
    n_api = len(c.admin.get(f"{kc.REALM}/users?max=1000"))
    expect(int(users_db.strip()) == n_api, f"database has {users_db.strip()} users, admin API {n_api}")
    dbs = docker("exec", f"{c.project}-postgres", "psql", "-U", "keycloak", "-d", "keycloak", "-Atc",
                 "select datname from pg_database where not datistemplate order by 1").split()
    return {"bind_mount": state, "research_users_in_db": int(users_db), "databases": dbs}


# ============================================================================ realm

@check
def realm_initialized_as_code(c: Ctx):
    realm_file = json.loads((REPO / "identity" / "realm" / "research-realm.json").read_text())
    live = c.admin.get(kc.REALM)
    for key in ("bruteForceProtected", "failureFactor", "permanentLockout", "passwordPolicy", "registrationAllowed",
                "editUsernameAllowed", "loginWithEmailAllowed", "resetPasswordAllowed", "sslRequired",
                "accessTokenLifespan", "eventsEnabled", "adminEventsEnabled"):
        expect(live.get(key) == realm_file[key], f"realm {key}: live {live.get(key)!r} != file {realm_file[key]!r}")
    for app in kc.APPS:
        cl = c.admin.get(f"{kc.REALM}/clients?clientId={app}")[0]
        expect(cl["publicClient"] is False and cl["standardFlowEnabled"] is True, f"{app} flow settings")
        expect(cl["directAccessGrantsEnabled"] is False, f"{app} must not allow the password grant")
        expect(cl["implicitFlowEnabled"] is False and cl["serviceAccountsEnabled"] is False, f"{app} other grants")
        expect(cl["attributes"].get("pkce.code.challenge.method") == "S256", f"{app} PKCE S256 not enforced")
        expect(cl["fullScopeAllowed"] is False, f"{app} full scope")
        roles = sorted(r["name"] for r in c.admin.get(f"{kc.REALM}/clients/{cl['id']}/roles"))
        expect(roles == ["admin", "user"], f"{app} roles {roles}")
    profile = c.admin.get(f"{kc.REALM}/users/profile")
    attrs = {a["name"]: a for a in profile["attributes"]}
    pid = attrs["principal_id"]
    expect(pid["permissions"] == {"view": ["admin"], "edit": ["admin"]}, f"principal_id permissions {pid['permissions']}")
    expect(profile.get("unmanagedAttributePolicy") in (None, "DISABLED"), "unmanaged attributes must be disabled")
    return {"clients": list(kc.APPS), "principal_id_permissions": pid["permissions"],
            "unmanaged_attribute_policy": profile.get("unmanagedAttributePolicy")}


# ============================================================================ authentication

@check
def login_code_pkce_success_and_claims_contract(c: Ctx):
    out = {}
    for app in kc.APPS:
        tokens, claims = c.login_tokens(app, "synth-both", c.pw("synth-both"))
        errors = sorted(e.message for e in c.claims_validator.iter_errors(claims))
        expect(not errors, f"ID token claims violate token-claims.schema.json: {errors}")
        rec = c.accounts["synth-both"]
        expect(claims["principal_id"] == rec["principal_id"], "principal_id claim != assigned principal_id")
        expect(claims["sub"] != claims["principal_id"], "sub must not be the principal_id")
        expect(claims["sub"] == rec["keycloak_id"], "sub is Keycloak's user id")
        expect(claims["preferred_username"] == "synth-both", "preferred_username")
        expect(claims["azp"] == app and claims["aud"] == app, f"aud/azp {claims['aud']}/{claims['azp']}")
        expect(set(claims["resource_access"]) == {app}, f"only this application's roles: {claims['resource_access']}")
        expect(kc.app_authorized(claims, app), "user role missing")
        expect(claims["exp"] - claims["iat"] == 300, "ID token lifetime 300 s")
        expect(tokens["token_type"].lower() == "bearer" and "refresh_token" in tokens, "token response")
        access = claims_of(tokens["access_token"])
        expect(access.get("principal_id") == rec["principal_id"], "principal_id in the access token")
        expect(set(access.get("resource_access", {})) == {app}, f"access token roles {access.get('resource_access')}")
        out[app] = {k: claims[k] for k in ("iss", "aud", "azp", "principal_id", "preferred_username",
                                           "resource_access")}
    return out


@check
def login_invalid_credentials_rejected(c: Ctx):
    out = {}
    for label, user, pw in (("wrong password", "synth-chat", "Wrong-password-0000"),
                            ("unknown user", "no-such-user", "Wrong-password-0000"),
                            ("empty password", "synth-chat", "")):
        r, *_ = kc.Browser().login(SPARK, user, pw)
        expect(r.outcome == "login_page" and r.code is None, f"{label}: {r}")
        out[label] = r.page_text.split("Sign in to your account", 1)[-1].strip()[:80]
    expect(out["wrong password"] == out["unknown user"], "wrong password and unknown user must look identical")
    # Clear the failures this produced so later checks start from zero.
    uid = c.accounts["synth-chat"]["keycloak_id"]
    c.admin.call("DELETE", f"{kc.REALM}/attack-detection/brute-force/users/{uid}")
    return out


@check
def login_disabled_account_rejected(c: Ctx):
    rec = c.accounts["synth-disabled"]
    expect(c.user(rec["keycloak_id"])["enabled"] is False, "synth-disabled must be disabled")
    expect(c.admin.user_client_roles(rec["keycloak_id"], SPARK) == ["user"], "it still holds the user role")
    r, *_ = kc.Browser().login(SPARK, "synth-disabled", c.pw("synth-disabled"))
    expect(r.outcome == "login_page" and r.code is None, f"disabled account got {r}")
    r2, *_ = kc.Browser().login(SPARK, "synth-disabled", "Wrong-password-0000")
    expect("disabled" not in r2.page_text.lower(), "status must not be revealed without the right password")
    # Disabling an active account takes effect at the next login.
    t = c.temp_user("disable", roles={SPARK: ["user"]})
    c.login_tokens(SPARK, t["username"], t["password"])
    rep = c.user(t["keycloak_id"])
    rep["enabled"] = False
    c.admin.call("PUT", f"{kc.REALM}/users/{t['keycloak_id']}", rep)
    r3, *_ = kc.Browser().login(SPARK, t["username"], t["password"])
    expect(r3.outcome == "login_page" and r3.code is None, f"newly disabled account got {r3}")
    expect(c.user(t["keycloak_id"])["attributes"]["principal_id"] == [t["principal_id"]], "principal_id kept")
    return {"disabled_seed_account": r.page_text.split("Sign in to your account", 1)[-1].strip()[:80],
            "disabled_wrong_password": r2.page_text.split("Sign in to your account", 1)[-1].strip()[:80],
            "disabled_after_use": "rejected"}


@check
def pkce_and_flow_restrictions(c: Ctx):
    out = {}
    r, *_ = kc.Browser().authorize(SPARK, pkce=False)
    expect(r.outcome == "redirect_error" and r.error == "invalid_request", f"no PKCE: {r}")
    out["authorize without code_challenge"] = r.page_text
    r, *_ = kc.Browser().authorize(SPARK, method="plain")
    expect(r.outcome == "redirect_error", f"plain PKCE: {r}")
    out["authorize with plain method"] = r.page_text
    for rt in ("token", "id_token", "code id_token"):
        r, *_ = kc.Browser().authorize(SPARK, response_type=rt)
        expect(r.outcome == "redirect_error", f"response_type={rt}: {r}")
        out[f"response_type={rt}"] = r.error
    r, *_ = kc.Browser().authorize(SPARK, extra={"redirect_uri": "http://127.0.0.1:18101/evil"})
    expect(not isinstance(r, kc.LoginResult) and r[0] == 400, "unregistered redirect_uri must be refused")
    out["unregistered redirect_uri"] = r[0]

    def fresh_code():
        b = kc.Browser()
        res, verifier, *_ = b.login(SPARK, "synth-chat", c.pw("synth-chat"))
        expect(res.outcome == "code", f"login failed: {res}")
        return res.code, verifier

    code, verifier = fresh_code()
    status, body = kc.exchange_code(SPARK, c.secrets[SPARK], code, verifier, include_verifier=False)
    expect(status == 400 and body.get("error") == "invalid_grant", f"missing verifier: {status} {body}")
    out["token without code_verifier"] = body
    code, verifier = fresh_code()
    status, body = kc.exchange_code(SPARK, c.secrets[SPARK], code, kc.b64url(b"x" * 32))
    expect(status == 400 and body.get("error") == "invalid_grant", f"wrong verifier: {status} {body}")
    out["token with wrong code_verifier"] = body
    code, verifier = fresh_code()
    status, body = kc.exchange_code(SPARK, "not-the-secret", code, verifier)
    expect(status in (400, 401) and body.get("error") in ("unauthorized_client", "invalid_client"),
           f"bad client secret: {status} {body}")
    out["token with wrong client secret"] = body
    status, body = kc.exchange_code(JHUB, c.secrets[JHUB], code, verifier)
    expect(status == 400, f"code from another client accepted: {status} {body}")
    out["code redeemed by the other client"] = body
    code, verifier = fresh_code()
    status, _ = kc.exchange_code(SPARK, c.secrets[SPARK], code, verifier)
    expect(status == 200, "first redemption")
    status, body = kc.exchange_code(SPARK, c.secrets[SPARK], code, verifier)
    expect(status == 400 and body.get("error") == "invalid_grant", f"code replay: {status} {body}")
    out["authorization code replay"] = body
    # The resource-owner password grant is disabled for both clients.
    for app in kc.APPS:
        basic = kc.base64.b64encode(f"{app}:{c.secrets[app]}".encode()).decode()
        status, _, body = kc.request("POST", f"{c.issuer}/protocol/openid-connect/token",
                                     data={"grant_type": "password", "username": "synth-both",
                                           "password": c.pw("synth-both"), "scope": "openid"},
                                     headers={"Authorization": f"Basic {basic}"})
        err = json.loads(body)
        expect(status in (400, 401) and err.get("error") == "unauthorized_client", f"password grant {app}: {body}")
        out[f"password grant {app}"] = err
        status, _, body = kc.request("POST", f"{c.issuer}/protocol/openid-connect/token",
                                     data={"grant_type": "client_credentials"},
                                     headers={"Authorization": f"Basic {basic}"})
        expect(status in (400, 401), f"client_credentials {app}: {body}")
        out[f"client_credentials {app}"] = json.loads(body).get("error")
    return out


@check
def brute_force_protection(c: Ctx):
    below = c.temp_user("bf-below")
    for _ in range(4):
        r, *_ = kc.Browser().login(SPARK, below["username"], "Wrong-password-0000")
        expect(r.code is None, "wrong password accepted")
        time.sleep(1.2)  # slower than quickLoginCheckMilliSeconds, so only the failure count matters
    c.login_tokens(SPARK, below["username"], below["password"])

    locked = c.temp_user("bf-lock")
    for _ in range(5):
        kc.Browser().login(SPARK, locked["username"], "Wrong-password-0000")
        time.sleep(1.2)
    status = c.admin.get(f"{kc.REALM}/attack-detection/brute-force/users/{locked['keycloak_id']}")
    expect(status.get("disabled") is True and status.get("numFailures") == 5, f"after 5 failures: {status}")
    r, *_ = kc.Browser().login(SPARK, locked["username"], locked["password"])
    expect(r.outcome == "login_page" and r.code is None, f"locked account accepted the correct password: {r}")
    locked_text = r.page_text.split("Sign in to your account", 1)[-1].strip()[:80]
    c.admin.call("DELETE", f"{kc.REALM}/attack-detection/brute-force/users/{locked['keycloak_id']}")
    c.login_tokens(SPARK, locked["username"], locked["password"])

    quick = c.temp_user("bf-quick")
    for _ in range(2):
        kc.Browser().login(SPARK, quick["username"], "Wrong-password-0000")
    r, *_ = kc.Browser().login(SPARK, quick["username"], quick["password"])
    expect(r.code is None, "two failures within 1 s must trigger the quick-login lockout")
    return {"4 failures then correct": "accepted", "5 failures then correct": "rejected",
            "attack_detection_after_5": status, "message_when_locked": locked_text,
            "admin unlock then correct": "accepted", "2 failures within 1 s then correct": "rejected (60 s)"}


# ============================================================================ authorization

@check
def application_authorization_per_client(c: Ctx):
    matrix = {}
    expected = {"synth-both": {SPARK: True, JHUB: True}, "synth-chat": {SPARK: True, JHUB: False},
                "synth-jhub": {SPARK: False, JHUB: True}, "synth-demo": {SPARK: True, JHUB: True},
                "synth-external": {SPARK: True, JHUB: False}, "synth-noaccess": {SPARK: False, JHUB: False},
                "synth-admin": {SPARK: True, JHUB: True}}
    for user, apps in expected.items():
        matrix[user] = {}
        for app, allowed in apps.items():
            r, verifier, _, nonce = kc.Browser().login(app, user, c.pw(user))
            if allowed:
                expect(r.outcome == "code", f"{user}@{app} should be allowed: {r}")
                _, tokens = kc.exchange_code(app, c.secrets[app], r.code, verifier)
                claims = kc.verify_jwt(tokens["id_token"], keys=c.keys, issuer=c.issuer, audience=app, nonce=nonce)
                roles = claims["resource_access"][app]["roles"]
                expect(sorted(roles) == sorted(c.accounts[user]["roles"][app]), f"{user}@{app} roles {roles}")
                expect(kc.app_authorized(claims, app), f"{user}@{app} not authorized by RP rule")
                matrix[user][app] = sorted(roles)
            else:
                expect(r.outcome == "page" and r.status == 401 and r.page_id == "login-error"
                       and "not authorized to use this application" in r.page_text,
                       f"{user}@{app} should be refused after authentication: {r}")
                matrix[user][app] = "denied: authenticated, not authorized"
                c.clear_lockout(user)  # a denial counts as a login failure (see gate_denials_count_*)
    # The denial is an authorization decision, distinct from a credential failure.
    bad, *_ = kc.Browser().login(JHUB, "synth-chat", "Wrong-password-0000")
    expect(bad.outcome == "login_page", "wrong password shows the login form, not the access-denied page")
    uid = c.accounts["synth-chat"]["keycloak_id"]
    c.admin.call("DELETE", f"{kc.REALM}/attack-detection/brute-force/users/{uid}")
    # An existing SSO session does not carry access to another application.
    b = kc.Browser()
    c.login_tokens(SPARK, "synth-chat", c.pw("synth-chat"), browser=b)
    r, *_ = b.authorize(JHUB)
    r = r if isinstance(r, kc.LoginResult) else kc.page_result(r)
    expect(r.code is None and r.page_id == "login-error", f"SSO session leaked access to {JHUB}: {r}")
    c.clear_lockout("synth-chat")
    b2 = kc.Browser()
    c.login_tokens(SPARK, "synth-both", c.pw("synth-both"), browser=b2)
    r, *_ = b2.authorize(JHUB)
    expect(isinstance(r, kc.LoginResult) and r.outcome == "code", f"SSO for an authorized app: {r}")
    # Relying-party rule: a token for one application never authorizes another.
    tokens, claims = c.login_tokens(SPARK, "synth-both", c.pw("synth-both"))
    expect(not kc.app_authorized(claims, JHUB), "a spark-chat-test token must not carry jupyterhub-test access")
    try:
        kc.verify_jwt(tokens["id_token"], keys=c.keys, issuer=c.issuer, audience=JHUB)
        raise Fail("a spark-chat-test ID token was accepted for jupyterhub-test")
    except kc.TokenInvalid:
        pass
    # Account types are recorded (admin-only) and do not themselves grant access.
    types = {u: c.user(c.accounts[u]["keycloak_id"])["attributes"]["account_type"][0] for u in expected}
    expect(types["synth-demo"] == "demo" and types["synth-admin"] == "administrative", f"types {types}")
    return {"matrix": matrix, "account_types": types,
            "sso_session_to_unauthorized_app": "denied", "sso_session_to_authorized_app": "code issued"}


@check
def role_changes_take_effect_at_next_login(c: Ctx):
    t = c.temp_user("roles", roles={SPARK: ["user"]})
    r, *_ = kc.Browser().login(JHUB, t["username"], t["password"])
    expect(r.page_id == "login-error", "no jupyterhub role yet")
    c.admin.grant(t["keycloak_id"], JHUB, ["user"])
    _, claims = c.login_tokens(JHUB, t["username"], t["password"])
    expect(claims["resource_access"][JHUB]["roles"] == ["user"], "granted role in token")
    cid = c.admin.client_uuid(SPARK)
    role = c.admin.get(f"{kc.REALM}/clients/{cid}/roles/user")
    c.admin.call("DELETE", f"{kc.REALM}/users/{t['keycloak_id']}/role-mappings/clients/{cid}", [role])
    c.clear_lockout(t["keycloak_id"])
    r, *_ = kc.Browser().login(SPARK, t["username"], t["password"])
    expect(r.page_id == "login-error", f"revoked role still allows login: {r}")
    return {"grant": "effective at next login", "revoke": "effective at next login"}


@check
def gate_denials_count_as_login_failures(c: Ctx):
    """Documents a side effect (known limitation L-03): Keycloak's brute-force detector counts each
    access-denied result of the per-application gate as a failed login."""
    t = c.temp_user("gate", roles={SPARK: ["user"]})
    for _ in range(5):
        r, *_ = kc.Browser().login(JHUB, t["username"], t["password"])
        expect(r.page_id == "login-error", f"expected a denial: {r}")
        time.sleep(1.2)
    status = c.admin.get(f"{kc.REALM}/attack-detection/brute-force/users/{t['keycloak_id']}")
    r, *_ = kc.Browser().login(SPARK, t["username"], t["password"])
    expect(status.get("disabled") is True and r.code is None,
           f"expected the documented lockout after 5 denials: {status} {r}")
    c.clear_lockout(t["keycloak_id"])
    c.login_tokens(SPARK, t["username"], t["password"])
    return {"after 5 denials at jupyterhub-test": status,
            "login to the authorized spark-chat-test": "rejected while locked (temporary, 300 s)",
            "after admin unlock": "accepted"}


# ============================================================================ tokens

@check
def token_validation(c: Ctx):
    tokens, claims = c.login_tokens(SPARK, "synth-both", c.pw("synth-both"))
    idt = tokens["id_token"]
    h, p, s = idt.split(".")
    out = {"valid": "accepted"}

    def rejected(label, token=idt, **kw):
        args = dict(keys=c.keys, issuer=c.issuer, audience=SPARK)
        args.update(kw)
        try:
            kc.verify_jwt(token, **args)
        except kc.TokenInvalid as exc:
            out[label] = f"rejected: {exc}"
            return
        raise Fail(f"{label}: accepted")

    forged = dict(claims, principal_id="0" * 32)
    rejected("tampered payload (principal_id)", f"{h}.{kc.b64url(json.dumps(forged).encode())}.{s}")
    none_header = kc.b64url(json.dumps({"alg": "none", "typ": "JWT"}).encode())
    rejected("alg=none", f"{none_header}.{p}.")
    hs_header = kc.b64url(json.dumps({"alg": "HS256", "kid": json.loads(kc.b64url_decode(h))["kid"]}).encode())
    rejected("alg=HS256 (key confusion)", f"{hs_header}.{p}.{s}")
    rejected("signature from another token", f"{h}.{p}.{tokens['access_token'].split('.')[2]}")
    rejected("wrong audience", audience=JHUB)
    rejected("wrong issuer (localhost)", issuer=c.issuer.replace("127.0.0.1", "localhost"))
    rejected("expired", now=claims["exp"] + 31)
    rejected("issued in the future", now=claims["iat"] - 3600)
    rejected("nonce mismatch", nonce="other-nonce")
    rejected("unknown kid", keys=[dict(k, kid="other") for k in c.keys])
    # The server agrees: tampered or foreign access tokens are refused.
    at = tokens["access_token"]
    ah, ap, asig = at.split(".")
    forged_at = f"{ah}.{kc.b64url(json.dumps(dict(claims_of(at), principal_id='0' * 32)).encode())}.{asig}"
    status, _, _ = kc.request("GET", f"{c.issuer}/protocol/openid-connect/userinfo",
                              headers={"Authorization": f"Bearer {forged_at}"})
    expect(status == 401, f"userinfo accepted a tampered access token: {status}")
    out["server userinfo, tampered access token"] = status
    status, _, body = kc.request("GET", f"{c.issuer}/protocol/openid-connect/userinfo",
                                 headers={"Authorization": f"Bearer {at}"})
    expect(status == 200 and json.loads(body)["principal_id"] == claims["principal_id"], "userinfo")
    out["server userinfo, valid access token"] = status
    basic = kc.base64.b64encode(f"{SPARK}:{c.secrets[SPARK]}".encode()).decode()
    for label, tok in (("valid", at), ("tampered", forged_at)):
        status, _, body = kc.request("POST", f"{c.issuer}/protocol/openid-connect/token/introspect",
                                     data={"token": tok}, headers={"Authorization": f"Basic {basic}"})
        active = json.loads(body).get("active")
        expect(active is (label == "valid"), f"introspection {label}: {body[:200]}")
        out[f"server introspection, {label}"] = {"active": active}
    # Refresh keeps principal_id; logout ends the refresh token.
    status, _, body = kc.request("POST", f"{c.issuer}/protocol/openid-connect/token",
                                 data={"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"]},
                                 headers={"Authorization": f"Basic {basic}"})
    expect(status == 200, f"refresh {status} {body[:200]}")
    refreshed = json.loads(body)
    rc = kc.verify_jwt(refreshed["id_token"], keys=c.keys, issuer=c.issuer, audience=SPARK)
    expect(rc["principal_id"] == claims["principal_id"], "principal_id after refresh")
    status, _, _ = kc.request("POST", f"{c.issuer}/protocol/openid-connect/logout",
                              data={"refresh_token": refreshed["refresh_token"]},
                              headers={"Authorization": f"Basic {basic}"})
    expect(status == 204, f"logout {status}")
    status, _, body = kc.request("POST", f"{c.issuer}/protocol/openid-connect/token",
                                 data={"grant_type": "refresh_token", "refresh_token": refreshed["refresh_token"]},
                                 headers={"Authorization": f"Basic {basic}"})
    expect(status == 400, f"refresh after logout: {status}")
    out["refresh"] = "principal_id unchanged"
    out["refresh after logout"] = json.loads(body).get("error")
    out["jwks"] = [{"kid": k["kid"], "alg": k.get("alg"), "use": k.get("use")} for k in c.keys]
    return out


# ============================================================================ principal identity

@check
def principal_assignment_is_admin_only_and_validated(c: Ctx):
    out = {}
    base = {"username": f"t-pid-{kc.secrets.token_hex(3)}", "enabled": True}
    for label, attrs, want in (
            ("no principal_id", {"account_type": ["research"]}, 400),
            ("uppercase principal_id", {"principal_id": ["A" * 32], "account_type": ["research"]}, 400),
            ("short principal_id", {"principal_id": ["abc"], "account_type": ["research"]}, 400),
            ("two principal_ids", {"principal_id": [kc.new_principal_id(), kc.new_principal_id()],
                                   "account_type": ["research"]}, 400),
            ("unknown account_type", {"principal_id": [kc.new_principal_id()], "account_type": ["guest"]}, 400)):
        status, headers, body = c.admin.call("POST", f"{kc.REALM}/users", dict(base, attributes=attrs), expect=None)
        if status == 201:
            c.temp_users.append(headers["Location"].rsplit("/", 1)[1])
        expect(status == want, f"{label}: HTTP {status} {body}")
        out[label] = f"HTTP {status}"
    # Unmanaged attributes are not stored.
    rec = c.temp_user("unmanaged")
    rep = c.user(rec["keycloak_id"])
    rep["attributes"]["foo"] = ["bar"]
    c.admin.call("PUT", f"{kc.REALM}/users/{rec['keycloak_id']}", rep, expect=None)
    expect("foo" not in c.user(rec["keycloak_id"]).get("attributes", {}), "unmanaged attribute stored")
    out["unmanaged attribute"] = "not stored"
    # Partial admin updates (enabled, names) leave principal_id intact.
    c.admin.call("PUT", f"{kc.REALM}/users/{rec['keycloak_id']}", {"firstName": "Partial"}, expect=None)
    after = c.user(rec["keycloak_id"])
    expect(after["attributes"].get("principal_id") == [rec["principal_id"]], f"partial update lost it: {after}")
    out["partial admin update"] = "principal_id kept"
    # Uniqueness is NOT enforced by Keycloak: the assigning tool must check (RI-1b).
    q = c.admin.users_by_principal(rec["principal_id"])
    expect(len(q) == 1, "lookup by principal_id")
    out["lookup by principal_id"] = "exact match via ?q=principal_id:<id>"
    return out


def principal_record(rep: dict) -> dict:
    """Keycloak user -> contract 'principal' (the mapping RI-1b's CLI will own)."""
    attrs = rep.get("attributes", {})
    ts = dt.datetime.fromtimestamp(rep["createdTimestamp"] / 1000, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    doc = {"principal_id": attrs["principal_id"][0], "username": rep["username"], "kind": "person",
           "account_type": attrs["account_type"][0], "status": "active" if rep["enabled"] else "disabled",
           "created_at": ts, "updated_at": ts}
    name = " ".join(x for x in (rep.get("firstName"), rep.get("lastName")) if x)
    if name:
        doc["display_name"] = name
    if rep.get("email"):
        doc["email"] = rep["email"]
    return doc


@check
def principal_records_match_contract(c: Ctx):
    out = {}
    for username, rec in c.accounts.items():
        doc = principal_record(c.user(rec["keycloak_id"]))
        errors = sorted(e.message for e in c.principal_validator.iter_errors(doc))
        if doc["status"] == "active":
            expect(not errors, f"{username}: {errors}")
            out[username] = f"valid ({doc['account_type']})"
        else:
            # Keycloak keeps no disable time; the contract requires disabled_at (gap for RI-1b).
            expect(errors and all("disabled_at" in e for e in errors), f"{username}: {errors}")
            out[username] = "disabled: needs disabled_at, which Keycloak does not record (RI-1b)"
    return out


@check
def principal_stable_across_username_change(c: Ctx):
    t = c.temp_user("rename", roles={SPARK: ["user"]})
    _, before = c.login_tokens(SPARK, t["username"], t["password"])
    new_name = t["username"].replace("t-rename", "t-renamed")
    rep = c.user(t["keycloak_id"])
    rep["username"] = new_name
    status, _, body = c.admin.call("PUT", f"{kc.REALM}/users/{t['keycloak_id']}", rep, expect=None)
    expect(status == 204, f"admin rename refused: {status} {body}")
    _, after = c.login_tokens(SPARK, new_name, t["password"])
    expect(after["principal_id"] == before["principal_id"] == t["principal_id"], "principal_id changed with username")
    expect(after["sub"] == before["sub"], "sub changed")
    expect(after["preferred_username"] == new_name, "preferred_username not updated")
    r, *_ = kc.Browser().login(SPARK, t["username"], t["password"])
    expect(r.code is None, "old username still logs in")
    return {"before": {k: before[k] for k in ("preferred_username", "principal_id", "sub")},
            "after": {k: after[k] for k in ("preferred_username", "principal_id", "sub")},
            "old username": "rejected"}


def _account_console_token(c, username, password):
    """The ordinary user's own self-service token (public account-console client, code + PKCE)."""
    redirect = f"{c.base}/realms/{kc.REALM}/account/"
    kc.REDIRECTS["account-console"] = redirect
    b = kc.Browser()
    r, verifier, *_ = b.login("account-console", username, password)
    expect(r.outcome == "code", f"account console login: {r}")
    status, _, body = kc.request("POST", f"{c.issuer}/protocol/openid-connect/token",
                                 data={"grant_type": "authorization_code", "code": r.code, "client_id": "account-console",
                                       "redirect_uri": redirect, "code_verifier": verifier})
    expect(status == 200, f"account console token: {status} {body[:200]}")
    return json.loads(body)["access_token"]


@check
def user_cannot_read_or_modify_principal_id(c: Ctx):
    t = c.temp_user("selfsvc", roles={SPARK: ["user"]})
    token = _account_console_token(c, t["username"], t["password"])
    auth = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    acct = f"{c.issuer}/account/"
    status, _, body = kc.request("GET", acct, headers=auth)
    expect(status == 200, f"account GET {status}")
    me = json.loads(body)
    visible = set(me.get("attributes", {})) | {a["name"] for a in me.get("userProfileMetadata", {}).get("attributes", [])}
    expect("principal_id" not in visible and "account_type" not in visible, f"user can see {visible}")
    expect(t["principal_id"] not in body, "principal_id value leaked through the account API")
    out = {"account API attributes visible to the user": sorted(visible)}
    attempts = {
        "set principal_id": {"attributes": {"principal_id": ["f" * 32]}},
        "set account_type": {"attributes": {"account_type": ["administrative"]}},
        "set username": {"username": t["username"] + "x"},
        "set email": {"email": "changed@example.invalid"},
    }
    for label, change in attempts.items():
        update = copy.deepcopy(me)
        update.pop("userProfileMetadata", None)
        for k, v in change.items():
            if k == "attributes":
                update.setdefault("attributes", {}).update(v)
            else:
                update[k] = v
        status, _, body = kc.request("POST", acct, json_body=update, headers=auth)
        out[label] = f"HTTP {status} {body[:120]}".strip()
    # A permitted self-service change still works (proves the API was really exercised).
    update = copy.deepcopy(me)
    update.pop("userProfileMetadata", None)
    update["firstName"] = "Selfedited"
    status, _, body = kc.request("POST", acct, json_body=update, headers=auth)
    expect(status == 204, f"permitted change refused: {status} {body}")
    after = c.user(t["keycloak_id"])
    expect(after["firstName"] == "Selfedited", "permitted change not applied")
    expect(after["attributes"]["principal_id"] == [t["principal_id"]], "principal_id changed through the account API")
    expect(after["attributes"]["account_type"] == ["research"], "account_type changed through the account API")
    expect(after["username"] == t["username"], "username changed through the account API")
    expect(after.get("email") in (None, ""), "email changed through the account API")
    out["permitted change (firstName)"] = "applied"
    # The user's token gives no access to the admin API.
    for method, path, body_ in (("GET", f"{kc.REALM}/users/{t['keycloak_id']}", None),
                                ("PUT", f"{kc.REALM}/users/{t['keycloak_id']}",
                                 {"attributes": {"principal_id": ["f" * 32], "account_type": ["research"]}})):
        status, _, _ = kc.request(method, f"{c.base}/admin/realms/{path}", json_body=body_,
                                  headers={"Authorization": f"Bearer {token}"})
        expect(status in (401, 403), f"admin API {method} with a user token: {status}")
        out[f"admin API {method} with user token"] = status
    # The update-profile form (login required action) ignores injected fields.
    rep = c.user(t["keycloak_id"])
    rep["requiredActions"] = ["UPDATE_PROFILE"]
    c.admin.call("PUT", f"{kc.REALM}/users/{t['keycloak_id']}", rep)
    b = kc.Browser()
    r, verifier, *_ = b.login(SPARK, t["username"], t["password"])
    expect(r.outcome == "page" and r.body, f"expected the update-profile page: {r}")
    parser = kc._Forms()
    parser.feed(r.body)
    offered = sorted(parser.forms[0]["fields"]) if parser.forms else []
    expect("principal_id" not in offered and "account_type" not in offered, f"form offers {offered}")
    out["update-profile form fields offered"] = offered
    page = r.body
    for inj in ({"principal_id": "e" * 32}, {"account_type": "administrative"}, {"username": "t-hijack"}):
        r2 = b.submit_form(page, dict({"firstName": "Formedited", "lastName": "Rename"}, **inj), kc.REDIRECTS[SPARK])
        r2 = r2 if isinstance(r2, kc.LoginResult) else kc.page_result(r2)
        now = c.user(t["keycloak_id"])
        expect(now["attributes"]["principal_id"] == [t["principal_id"]], f"{inj}: principal_id changed via the form")
        expect(now["attributes"]["account_type"] == ["research"], f"{inj}: account_type changed via the form")
        expect(now["username"] == t["username"], f"{inj}: username changed via the form")
        out[f"update-profile form injecting {list(inj)[0]}"] = (
            "submission accepted, injected field ignored" if r2.outcome == "code"
            else f"submission refused ({r2.page_id}), unchanged")
        if r2.outcome == "code":
            break
        page = r2.body
    if r2.outcome != "code":
        r2 = b.submit_form(page, {"firstName": "Formedited", "lastName": "Rename"}, kc.REDIRECTS[SPARK])
        r2 = r2 if isinstance(r2, kc.LoginResult) else kc.page_result(r2)
    expect(r2.outcome == "code", f"a clean profile form never completed: {r2}")
    expect(c.user(t["keycloak_id"])["firstName"] == "Formedited", "permitted form change not applied")
    return out


# ============================================================================ runner

def fingerprint(path: Path) -> str:
    """Normalized realm configuration (no generated ids, secrets or keys) and its SHA-256."""
    admin = kc.Admin()
    _, _, export = admin.call("POST", f"{kc.REALM}/partial-export?exportClients=true&exportGroupsAndRoles=true")
    export["components"].pop("org.keycloak.keys.KeyProvider", None)
    profile = admin.get(f"{kc.REALM}/users/profile")

    def norm(v):
        if isinstance(v, dict):
            return {k: norm(x) for k, x in sorted(v.items())
                    if k not in ("id", "containerId", "secret", "flowId", "parentFlow",
                                 "client.secret.creation.time")}
        if isinstance(v, list):
            items = [norm(x) for x in v]
            return sorted(items, key=lambda x: json.dumps(x, sort_keys=True))
        return v

    doc = {"realm": norm(export), "user_profile": norm(profile)}
    text = json.dumps(doc, indent=1, sort_keys=True)
    path.write_text(text + "\n")
    return hashlib.sha256(text.encode()).hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only")
    ap.add_argument("--fingerprint", type=Path)
    args = ap.parse_args()
    if args.fingerprint:
        print(fingerprint(args.fingerprint))
        return 0
    c = Ctx()
    for username in c.accounts:
        c.clear_lockout(username)
    started = time.time()
    try:
        for fn in CHECKS:
            if args.only and args.only not in fn.__name__:
                continue
            t0 = time.time()
            try:
                detail = fn(c)
                RESULTS.append({"check": fn.__name__, "result": "PASS", "seconds": round(time.time() - t0, 1),
                                "detail": detail})
                print(f"PASS  {fn.__name__} ({time.time() - t0:.1f} s)")
            except Exception as exc:  # noqa: BLE001
                RESULTS.append({"check": fn.__name__, "result": "FAIL", "seconds": round(time.time() - t0, 1),
                                "error": f"{type(exc).__name__}: {exc}", "trace": traceback.format_exc()})
                print(f"FAIL  {fn.__name__}: {type(exc).__name__}: {exc}")
    finally:
        for uid in c.temp_users:
            c.admin.delete_user(uid)
    failed = [r for r in RESULTS if r["result"] != "PASS"]
    reports = kc.state_dir().parent / "reports" / "identity"  # survives 'ri-identity destroy'
    reports.mkdir(mode=0o700, parents=True, exist_ok=True)
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = reports / f"acceptance-{stamp}.json"
    path.write_text(json.dumps({"started": stamp, "seconds": round(time.time() - started, 1),
                                "passed": len(RESULTS) - len(failed), "failed": len(failed),
                                "results": RESULTS}, indent=2, default=str) + "\n")
    print(f"\n{len(RESULTS) - len(failed)} passed, {len(failed)} failed in {time.time() - started:.0f} s; report {path}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
