#!/usr/bin/env python3
"""Live acceptance tests for the identity service (RI-1a deployment, RI-1b administration).

    identity/bin/ri-identity test                 # all checks against the running service
    identity/bin/ri-identity test --only brute     # checks whose name contains 'brute'
    identity/bin/ri-identity test --fingerprint F  # write the normalized realm configuration to F
                                                   # and print its SHA-256 (repeatability check)

Infrastructure test: it talks to the running deployment over loopback HTTP, runs the real
research-admin CLI, and inspects containers with the docker CLI. It is never part of scripts/test.sh.

Every check exercises real service behaviour (login pages, token endpoint, account API, admin API,
JWKS, the research-admin CLI and its journal), including negative cases. Accounts are created
through research-admin like any administrator's (journaled); temporary accounts (prefix t-) are
deleted afterwards with a journaled test-cleanup record. The synthetic accounts from
'ri-identity seed' must exist. Credentials: routine operations use the least-privilege
research-admin client; the bootstrap client is used only for what research-admin may not do
(client secrets of the synthetic applications, realm settings, the fingerprint, and the
isolated upstream test provider).

Not destructive to other accounts, but it does leave journal records: run it in a development
or acceptance environment, never against a realm with real accounts.

The results are written to $RI_STATE_ROOT/reports/identity/acceptance-<UTC time>.json.
"""
from __future__ import annotations

import argparse
import copy
import datetime as dt
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import traceback
import urllib.parse
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / "scripts"))

import kc  # noqa: E402
import oidc_rp  # noqa: E402
import research_admin as ra  # noqa: E402
import seed_synthetic  # noqa: E402
import validate_contracts as vc  # noqa: E402

SPARK, JHUB = "spark-chat-test", "jupyterhub-test"
RESULTS: list[dict] = []
CHECKS = []
CLI = REPO / "identity" / "bin" / "research-admin"
UPSTREAM_REALM, UPSTREAM_IDP = "ri-test-upstream", "t-upstream"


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
        self.boot = kc.Admin.bootstrap()        # maintenance only (see module docstring)
        self.admin = kc.Admin.service()         # least-privilege research-admin client, raw API
        self.ra = ra.Admin(operator="acceptance-test")
        self.accounts = json.loads((kc.state_dir() / "secrets" / "synthetic-accounts.json").read_text())
        self.secrets = {app: self.boot.client_secret_of(app) for app in kc.APPS}
        self.keys = kc.jwks()
        self.rp = {app: oidc_rp.RelyingParty(issuer=self.issuer, client_id=app) for app in kc.APPS}
        schemas = vc.load_schemas()
        self.v = {n: vc.validator_for(f"{n}.schema.json", schemas)
                  for n in ("token-claims", "principal", "application-access", "identity-link", "event",
                            "admin-audit-record")}
        self.claims_validator = self.v["token-claims"]
        self.temp_users: list[str] = []   # usernames created through research-admin (journaled cleanup)
        self.raw_users: list[str] = []    # Keycloak ids created by raw API probes (no journal)
        self.passwords: set[str] = set()  # every password used, to prove none reaches the journal
        self.journal_start = len(self.ra.journal.records())
        env = kc.read_env(Path(os.environ["RI_ENV_FILE"]))
        self.project = env["RI_IDENTITY_PROJECT"]
        self.port = int(env["RI_IDENTITY_HTTP_PORT"])

    def pw(self, username):
        return self.accounts[username]["password"]

    def errors(self, kind, doc):
        return sorted(e.message for e in self.v[kind].iter_errors(doc))

    def login_tokens(self, app, username, password, browser=None):
        """Real code + PKCE login, code exchange, and independent ID token validation."""
        browser = browser or kc.Browser()
        result, verifier, _state, nonce = browser.login(app, username, password)
        expect(result.outcome == "code", f"{username}@{app}: expected an authorization code, got {result}")
        status, tokens = kc.exchange_code(app, self.secrets[app], result.code, verifier)
        expect(status == 200, f"token exchange failed: {status} {tokens}")
        claims = kc.verify_jwt(tokens["id_token"], keys=self.keys, issuer=self.issuer, audience=app, nonce=nonce)
        tokens["_nonce"] = nonce
        return tokens, claims

    def app_login(self, app, username, password, browser=None):
        """What a relying party does: authenticate, then authorize with clients/oidc_rp.py.
        Returns ('granted', grant, tokens) or ('denied', reason, tokens)."""
        tokens, _ = self.login_tokens(app, username, password, browser)
        try:
            grant = self.rp[app].authorize_login(tokens["id_token"], nonce=tokens["_nonce"], keys=self.keys,
                                                 access_token=tokens["access_token"])
            return "granted", grant, tokens
        except oidc_rp.AccessDenied as exc:
            return "denied", str(exc), tokens

    def temp_user(self, tag, *, roles=None, kind="research", enabled=True, temporary=False):
        username = f"t-{tag}-{kc.secrets.token_hex(3)}"
        pw = seed_synthetic.password()
        self.passwords.add(pw)
        rec = seed_synthetic.create_account(self.ra, username, kind, enabled,
                                            roles if roles is not None else {SPARK: ["user"]}, None,
                                            "temporary acceptance-test account", pw, temporary=temporary)
        self.temp_users.append(username)
        return rec

    def user(self, user_id):
        return self.admin.get(f"{kc.REALM}/users/{user_id}")

    def bf(self, user_id):
        return self.admin.get(f"{kc.REALM}/attack-detection/brute-force/users/{user_id}")

    def clear_lockout(self, username_or_id):
        uid = self.accounts[username_or_id]["keycloak_id"] if username_or_id in self.accounts else username_or_id
        self.admin.call("DELETE", f"{kc.REALM}/attack-detection/brute-force/users/{uid}")


def cli(*args, stdin=None, env_file=None, extra_env=None):
    """Run the real research-admin CLI. Returns (exit code, parsed JSON or None, stderr)."""
    env = dict(os.environ, RI_ADMIN_OPERATOR="acceptance-test", **(extra_env or {}))
    cmd = [str(CLI), "--env", env_file or os.environ["RI_ENV_FILE"], "--json", *args]
    p = subprocess.run(cmd, input=stdin, capture_output=True, text=True, env=env, timeout=120)
    try:
        out = json.loads(p.stdout) if p.stdout.strip() else None
    except ValueError:
        out = {"_raw": p.stdout}
    return p.returncode, out, p.stderr.strip()


def docker(*args) -> str:
    return subprocess.run(["docker", *args], check=True, capture_output=True, text=True).stdout


def claims_of(token):
    return json.loads(kc.b64url_decode(token.split(".")[1]))


def refresh(c, app, refresh_token):
    basic = kc.base64.b64encode(f"{app}:{c.secrets[app]}".encode()).decode()
    status, _, body = kc.request("POST", f"{c.issuer}/protocol/openid-connect/token",
                                 data={"grant_type": "refresh_token", "refresh_token": refresh_token},
                                 headers={"Authorization": f"Basic {basic}"})
    return status, json.loads(body)


def introspect(c, app, token):
    basic = kc.base64.b64encode(f"{app}:{c.secrets[app]}".encode()).decode()
    _, _, body = kc.request("POST", f"{c.issuer}/protocol/openid-connect/token/introspect", data={"token": token},
                            headers={"Authorization": f"Basic {basic}"})
    return json.loads(body)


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
                      "select count(*) from user_entity u join realm r on r.id=u.realm_id where r.name='research' "
                      "and u.service_account_client_link is null")
    n_api = len(c.admin.get(f"{kc.REALM}/users?max=1000"))
    expect(int(users_db.strip()) == n_api, f"database has {users_db.strip()} users, admin API {n_api}")
    dbs = docker("exec", f"{c.project}-postgres", "psql", "-U", "keycloak", "-d", "keycloak", "-Atc",
                 "select datname from pg_database where not datistemplate order by 1").split()
    return {"bind_mount": state, "research_users_in_db": int(users_db), "databases": dbs}


# ============================================================================ realm

@check
def realm_initialized_as_code(c: Ctx):
    realm_file = json.loads((REPO / "identity" / "realm" / "research-realm.json").read_text())
    live = c.boot.get(kc.REALM)  # full realm representation needs view-realm (maintenance)
    for key in ("bruteForceProtected", "failureFactor", "permanentLockout", "passwordPolicy", "registrationAllowed",
                "editUsernameAllowed", "loginWithEmailAllowed", "resetPasswordAllowed", "sslRequired",
                "accessTokenLifespan", "eventsEnabled", "adminEventsEnabled", "waitIncrementSeconds",
                "maxFailureWaitSeconds", "firstBrokerLoginFlow"):
        expect(live.get(key) == realm_file[key], f"realm {key}: live {live.get(key)!r} != file {realm_file[key]!r}")
    expect(live["attributes"].get("ri.realm.version") == realm_file["attributes"]["ri.realm.version"],
           "realm version (run ri-identity configure)")
    flows = {f["alias"] for f in c.boot.get(f"{kc.REALM}/authentication/flows")}
    expect(not any(f.startswith("browser ") and f != "browser" for f in flows), f"RI-1a gate flows remain: {flows}")
    for app in kc.APPS:
        cl = c.boot.get(f"{kc.REALM}/clients?clientId={app}")[0]
        expect(cl["publicClient"] is False and cl["standardFlowEnabled"] is True, f"{app} flow settings")
        expect(cl["directAccessGrantsEnabled"] is False, f"{app} must not allow the password grant")
        expect(cl["implicitFlowEnabled"] is False and cl["serviceAccountsEnabled"] is False, f"{app} other grants")
        expect(cl["attributes"].get("pkce.code.challenge.method") == "S256", f"{app} PKCE S256 not enforced")
        expect(cl["fullScopeAllowed"] is False, f"{app} full scope")
        expect(not cl.get("authenticationFlowBindingOverrides", {}).get("browser"), f"{app} still bound to a gate flow")
        roles = sorted(r["name"] for r in c.boot.get(f"{kc.REALM}/clients/{cl['id']}/roles"))
        expect(roles == ["admin", "user"], f"{app} roles {roles}")
    profile = c.boot.get(f"{kc.REALM}/users/profile")
    attrs = {a["name"]: a for a in profile["attributes"]}
    pid = attrs["principal_id"]
    expect(pid["permissions"] == {"view": ["admin"], "edit": ["admin"]}, f"principal_id permissions {pid['permissions']}")
    expect(profile.get("unmanagedAttributePolicy") in (None, "DISABLED"), "unmanaged attributes must be disabled")
    expect(c.boot.get(f"{kc.REALM}/identity-provider/instances") == [], "no identity provider is configured")
    return {"clients": list(kc.APPS), "gate_flows": "absent", "first_broker_login_flow": live["firstBrokerLoginFlow"],
            "realm_version": live["attributes"]["ri.realm.version"], "principal_id_permissions": pid["permissions"],
            "password_policy": live["passwordPolicy"]}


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


# ============================================================================ authentication: disabled accounts

@check
def login_disabled_account_rejected(c: Ctx):
    rec = c.accounts["synth-disabled"]
    expect(c.user(rec["keycloak_id"])["enabled"] is False, "synth-disabled must be disabled")
    expect(c.admin.user_client_roles(rec["keycloak_id"], SPARK) == ["user"], "it still holds the user role")
    r, *_ = kc.Browser().login(SPARK, "synth-disabled", c.pw("synth-disabled"))
    expect(r.outcome == "login_page" and r.code is None, f"disabled account got {r}")
    r2, *_ = kc.Browser().login(SPARK, "synth-disabled", "Wrong-password-0000")
    expect("disabled" not in r2.page_text.lower(), "status must not be revealed without the right password")
    c.clear_lockout("synth-disabled")
    return {"disabled_seed_account": r.page_text.split("Sign in to your account", 1)[-1].strip()[:80],
            "disabled_wrong_password": r2.page_text.split("Sign in to your account", 1)[-1].strip()[:80]}


# ============================================================================ authorization (RP check, D-34)

@check
def application_authorization_by_relying_party(c: Ctx):
    """No Keycloak gate: authentication succeeds for every valid account; the relying-party check
    (clients/oidc_rp.py) grants or denies, and a denial never creates an application session."""
    matrix = {}
    expected = {"synth-both": {SPARK: True, JHUB: True}, "synth-chat": {SPARK: True, JHUB: False},
                "synth-jhub": {SPARK: False, JHUB: True}, "synth-demo": {SPARK: True, JHUB: True},
                "synth-external": {SPARK: True, JHUB: False}, "synth-noaccess": {SPARK: False, JHUB: False},
                "synth-admin": {SPARK: True, JHUB: True}}
    for user, apps in expected.items():
        matrix[user] = {}
        for app, allowed in apps.items():
            outcome, grant, tokens = c.app_login(app, user, c.pw(user))
            if allowed:
                expect(outcome == "granted", f"{user}@{app} should be granted: {grant}")
                expect(sorted(grant.roles) == sorted(c.accounts[user]["roles"][app]), f"{user}@{app} roles {grant.roles}")
                expect(grant.is_admin == ("admin" in c.accounts[user]["roles"][app]), f"{user}@{app} admin flag")
                matrix[user][app] = list(grant.roles)
            else:
                expect(outcome == "denied", f"{user}@{app} should be denied by the relying party")
                aud = claims_of(tokens["access_token"])["aud"]
                expect(aud == app or app in aud, f"token audience {aud} is application-specific")
                matrix[user][app] = "authenticated; denied by relying party (no session)"
            expect(c.bf(c.accounts[user]["keycloak_id"]).get("numFailures", 0) == 0,
                   f"{user}: an authorization decision must not count as a login failure")
    # An SSO session for one application gives a token for another, which that RP still refuses.
    b = kc.Browser()
    c.login_tokens(SPARK, "synth-chat", c.pw("synth-chat"), browser=b)
    r, verifier, _, nonce = b.authorize(JHUB)
    expect(isinstance(r, kc.LoginResult) and r.outcome == "code", f"SSO code for {JHUB}: {r}")
    _, tokens = kc.exchange_code(JHUB, c.secrets[JHUB], r.code, verifier)
    try:
        c.rp[JHUB].authorize_login(tokens["id_token"], nonce=nonce, keys=c.keys)
        raise Fail("SSO session leaked access to jupyterhub-test")
    except oidc_rp.AccessDenied:
        pass
    # A token for one application is never accepted by another relying party.
    tokens, _ = c.login_tokens(SPARK, "synth-both", c.pw("synth-both"))
    try:
        c.rp[JHUB].authorize_login(tokens["id_token"], nonce=tokens["_nonce"], keys=c.keys)
        raise Fail("a spark-chat-test ID token was accepted by the jupyterhub-test relying party")
    except oidc_rp.TokenInvalid as exc:
        cross = f"rejected: {exc}"
    try:
        c.rp[JHUB].authorize_bearer(tokens["access_token"], keys=c.keys)
        raise Fail("a spark-chat-test access token was accepted by the jupyterhub-test relying party")
    except oidc_rp.TokenInvalid:
        pass
    # Administrative privilege is separate from ordinary access.
    _, g, _ = c.app_login(SPARK, "synth-both", c.pw("synth-both"))
    try:
        c.rp[SPARK].authorize_login(tokens["id_token"], nonce=tokens["_nonce"], keys=c.keys, require_admin=True)
        raise Fail("ordinary user passed the admin requirement")
    except oidc_rp.AccessDenied:
        pass
    return {"matrix": matrix, "sso_session_to_unauthorized_app": "token issued, relying party denied",
            "cross_application_token": cross, "user_without_admin_role_require_admin": "denied"}


@check
def unauthorized_access_never_locks_out(c: Ctx):
    """L-03 corrected: repeated authorization denials do not touch the brute-force counter, while
    real wrong passwords still lock the account."""
    t = c.temp_user("noauth", roles={SPARK: ["user"]})
    outcomes = []
    for i in range(8):
        outcome, _, _ = c.app_login(JHUB, t["username"], t["password"])
        outcomes.append(outcome)
        if i < 4:
            time.sleep(1.2)  # slow attempts: failure counting
    # four more in quick succession: quick-login detection must not trigger either
    status = c.bf(t["keycloak_id"])
    expect(outcomes == ["denied"] * 8, f"expected 8 relying-party denials, got {outcomes}")
    expect(status.get("numFailures", 0) == 0 and not status.get("disabled"), f"lockout state after denials: {status}")
    outcome, _, _ = c.app_login(SPARK, t["username"], t["password"])
    expect(outcome == "granted", "the authorized application must still work after 8 denials elsewhere")
    for _ in range(5):
        r, *_ = kc.Browser().login(SPARK, t["username"], "Wrong-password-0000")
        expect(r.code is None, "wrong password accepted")
        time.sleep(1.2)
    locked = c.bf(t["keycloak_id"])
    r, *_ = kc.Browser().login(SPARK, t["username"], t["password"])
    expect(locked.get("disabled") is True and r.code is None, f"5 wrong passwords must lock: {locked} {r}")
    rc, out, err = cli("unlock", t["username"])
    expect(rc == 0 and out["outcome"] == "succeeded", f"research-admin unlock: {rc} {err}")
    outcome, _, _ = c.app_login(SPARK, t["username"], t["password"])
    expect(outcome == "granted", "login after unlock")
    return {"8 authorized-elsewhere denials": status, "authorized app afterwards": "granted",
            "5 wrong passwords": {"numFailures": locked.get("numFailures"), "disabled": locked.get("disabled")},
            "research-admin unlock": "login accepted"}


# ============================================================================ research-admin: least privilege

@check
def admin_client_least_privilege(c: Ctx):
    path = kc.state_dir() / "secrets" / kc.ADMIN_SECRET_FILE
    expect((path.stat().st_mode & 0o777) == 0o600, f"{path} mode")
    tok = claims_of(c.admin.token())
    expect(tok["iss"] == c.issuer and tok["azp"] == kc.ADMIN_CLIENT_ID, f"token issuer/azp {tok['iss']} {tok['azp']}")
    roles = sorted(tok["resource_access"]["realm-management"]["roles"])
    expect(set(tok["resource_access"]) == {"realm-management"}, f"token roles {tok['resource_access']}")
    expect(not tok.get("realm_access", {}).get("roles"), f"realm roles in token {tok.get('realm_access')}")
    sa = c.boot.get(f"{kc.REALM}/clients/{c.boot.client_uuid(kc.ADMIN_CLIENT_ID)}/service-account-user")
    effective = c.boot.get(f"{kc.REALM}/users/{sa['id']}/role-mappings")
    expect(not effective.get("realmMappings"), f"service account realm roles {effective.get('realmMappings')}")
    H = {"Authorization": f"Bearer {c.admin.token()}"}
    base = f"{c.base}/admin/realms"
    rm = c.boot.client_uuid("realm-management")
    spark = c.boot.client_uuid(SPARK)
    victim = c.temp_user("lp", roles={})
    attempts = {
        "list research users": ("GET", f"{base}/research/users?max=1", None, 200),
        "master realm users": ("GET", f"{base}/master/users", None, 403),
        "master realm settings": ("GET", f"{base}/master", None, 403),
        "create realm": ("POST", base, {"realm": "t-evil"}, 403),
        "change research realm settings": ("PUT", f"{base}/research", {"bruteForceProtected": False}, 403),
        "read an application client secret": ("GET", f"{base}/research/clients/{spark}/client-secret", None, 403),
        "change an application client": ("PUT", f"{base}/research/clients/{spark}", {"publicClient": True}, 403),
        "create a client": ("POST", f"{base}/research/clients", {"clientId": "t-evil"}, 403),
        "create an identity provider": ("POST", f"{base}/research/identity-provider/instances",
                                        {"alias": "t-evil", "providerId": "oidc"}, 403),
        "create an authentication flow": ("POST", f"{base}/research/authentication/flows",
                                          {"alias": "t-evil", "providerId": "basic-flow", "topLevel": True}, 403),
        "impersonate a user": ("POST", f"{base}/research/users/{victim['keycloak_id']}/impersonation", None, 403),
        "grant realm-admin to a user": ("POST", f"{base}/research/users/{victim['keycloak_id']}/role-mappings/clients/{rm}",
                                        [c.boot.get(f"research/clients/{rm}/roles/realm-admin")], 403),
        "grant manage-clients to a user": ("POST", f"{base}/research/users/{victim['keycloak_id']}/role-mappings/clients/{rm}",
                                           [c.boot.get(f"research/clients/{rm}/roles/manage-clients")], 403),
        "grant itself manage-realm": ("POST", f"{base}/research/users/{sa['id']}/role-mappings/clients/{rm}",
                                      [c.boot.get(f"research/clients/{rm}/roles/manage-realm")], 403),
        "delete realm events config": ("PUT", f"{base}/research/events/config", {"eventsEnabled": False}, 403),
    }
    out = {}
    for label, (method, url, body, want) in attempts.items():
        status, _, _ = kc.request(method, url, json_body=body, headers=H)
        expect(status == want, f"{label}: HTTP {status}, expected {want}")
        out[label] = status
    # The admin client cannot use the password or authorization-code grants.
    secret = kc.read_secret_env(path)["RI_ADMIN_CLIENT_SECRET"]
    status, _, body = kc.request("POST", f"{c.issuer}/protocol/openid-connect/token",
                                 data={"grant_type": "password", "client_id": kc.ADMIN_CLIENT_ID, "client_secret": secret,
                                       "username": "synth-both", "password": c.pw("synth-both")})
    expect(status in (400, 401), f"password grant with the admin client: {status}")
    out["password grant"] = json.loads(body).get("error")
    # Documented limitation: manage-users lets it delegate the user-management roles it holds itself.
    mu = c.boot.get(f"research/clients/{rm}/roles/manage-users")
    status, _, _ = kc.request("POST", f"{base}/research/users/{victim['keycloak_id']}/role-mappings/clients/{rm}",
                              json_body=[mu], headers=H)
    out["delegate manage-users to a user (limitation L-12)"] = status
    if status == 204:
        kc.request("DELETE", f"{base}/research/users/{victim['keycloak_id']}/role-mappings/clients/{rm}",
                   json_body=[mu], headers=H)
    return {"token_roles": roles, "secret_file_mode": "0600", "attempts": out}


@check
def bootstrap_retained_for_recovery(c: Ctx):
    tok = claims_of(c.boot.token())
    expect(tok["iss"].endswith("/realms/master"), "bootstrap client is in the master realm")
    status, _, _ = c.boot.call("GET", "master", expect=None)
    expect(status == 200, "bootstrap credentials still work for recovery and maintenance")
    journal = c.ra.journal.records()
    expect(all(r["via"]["client_id"] == kc.ADMIN_CLIENT_ID for r in journal),
           "every journaled change was made with the research-admin client")
    return {"bootstrap": "master realm, maintenance only", "journal_records_via_research_admin": len(journal)}


# ============================================================================ research-admin: accounts

@check
def cli_creates_all_account_types(c: Ctx):
    out, pids = {}, set()
    for kind, flags in (("research", []), ("external-collaborator", []),
                        ("demo", ["--permanent-password"]), ("administrative", [])):
        username = f"t-cli-{kind[:5]}-{kc.secrets.token_hex(2)}"
        rc, res, err = cli("create", username, "--type", kind, "--generate-password", "--grant", SPARK,
                           "--email", f"{username}@example.invalid", *flags)
        expect(rc == 0, f"create {kind}: {rc} {err}")
        c.temp_users.append(username)
        c.passwords.add(res["generated_password"])
        pid = res["principal_id"]
        expect(len(pid) == 32 and all(ch in "0123456789abcdef" for ch in pid), f"principal_id {pid}")
        expect(pid not in pids, "duplicate principal_id")
        expect(hashlib.md5(username.encode()).hexdigest() != pid and username.encode().hex()[:32] != pid,
               "principal_id derived from the username")
        pids.add(pid)
        rc, shown, err = cli("show", username)
        expect(rc == 0, f"show {username}: {err}")
        expect(not c.errors("principal", shown["principal"]), f"principal contract: {c.errors('principal', shown['principal'])}")
        for doc in shown["application_access"]:
            expect(not c.errors("application-access", doc), f"application-access: {c.errors('application-access', doc)}")
        for doc in shown["identity_links"]:
            expect(not c.errors("identity-link", doc), f"identity-link: {c.errors('identity-link', doc)}")
        expect([l["kind"] for l in shown["identity_links"]] == ["local"], "local identity only")
        expect(shown["principal"]["account_type"] == ra.KINDS[kind] and shown["created_as"] == kind, "account type")
        temporary = kind != "demo"
        expect(("UPDATE_PASSWORD" in shown["keycloak"]["required_actions"]) == temporary,
               f"{kind}: temporary password expected {temporary}")
        expect(res["generated_password"] not in json.dumps(shown), "password in show output")
        out[kind] = {"principal_id": pid, "account_type": shown["principal"]["account_type"],
                     "initial_credential": res["initial_credential"]}
    rc, listing, _ = cli("list")
    expect(rc == 0, "list")
    for item in listing["principals"]:
        expect(not c.errors("principal", item["principal"]) or item["warnings"],
               f"list item {item['principal']['username']}: {c.errors('principal', item['principal'])}")
    text = json.dumps(listing)
    expect(not any(p in text for p in c.passwords), "a password appears in the listing")
    expect("secret" not in text.lower() and "token" not in text.lower(), "secret-like field in the listing")
    out["list"] = f"{len(listing['principals'])} accounts, contract-valid, no credentials"
    return out


@check
def cli_principal_id_rules(c: Ctx):
    out = {}
    pid = kc.secrets.token_hex(16)
    u1, u2, u3 = (f"t-mig{i}-{kc.secrets.token_hex(2)}" for i in range(3))
    rc, res, err = cli("create", u1, "--type", "research", "--principal-id", pid, "--no-password")
    expect(rc == 0 and res["principal_id"] == pid, f"supplied id: {rc} {err}")
    c.temp_users.append(u1)
    out["supplied principal_id"] = "accepted"
    rc, res, err = cli("create", u2, "--type", "research", "--principal-id", pid, "--no-password")
    expect(rc == ra.EXIT_CONFLICT and res["error"]["code"] == "conflict", f"duplicate id: {rc} {err}")
    expect(c.ra.find_username(u2) is None, "duplicate-id account was created")
    out["duplicate principal_id"] = f"exit {rc}: {err[:110]}"
    rc, _, err = cli("create", u1, "--type", "demo", "--no-password")
    expect(rc == ra.EXIT_CONFLICT, f"duplicate username: {rc}")
    out["duplicate username"] = f"exit {rc}"
    for label, args in (("malformed id", ["--principal-id", "A" * 32]), ("bad username", None)):
        argv = ["create", "Bad User" if args is None else u3, "--type", "research", "--no-password"] + (args or [])
        rc, _, err = cli(*argv)
        expect(rc == ra.EXIT_USAGE, f"{label}: exit {rc}")
        out[label] = f"exit {rc}"
    # Concurrency: two administrators create different accounts with the same supplied id at once.
    pid2 = kc.secrets.token_hex(16)
    names = [f"t-race{i}-{kc.secrets.token_hex(2)}" for i in range(2)]
    env = dict(os.environ, RI_ADMIN_OPERATOR="acceptance-test")
    procs = [subprocess.Popen([str(CLI), "--env", os.environ["RI_ENV_FILE"], "--json", "create", n, "--type", "research",
                               "--principal-id", pid2, "--no-password"], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              text=True, env=env) for n in names]
    codes = sorted(p.wait(timeout=120) for p in procs)
    c.temp_users += [n for n in names if c.ra.find_username(n)]
    expect(codes == [0, ra.EXIT_CONFLICT], f"concurrent creation with one id: exit codes {codes}")
    expect(len(c.ra.users_with_pid(pid2)) == 1, "exactly one account holds the id")
    out["concurrent creation, same id"] = f"exit codes {codes}; one account holds it"
    # No ordinary command changes an existing id; username changes keep it.
    rc, res, err = cli("set-username", u1, u3)
    expect(rc == 0, f"rename: {err}")
    c.temp_users[c.temp_users.index(u1)] = u3
    rc, shown, _ = cli("show", f"pid:{pid}")
    expect(shown["principal"]["username"] == u3 and shown["principal"]["principal_id"] == pid, "rename kept the id")
    out["rename"] = "principal_id unchanged; lookup by pid works"
    rc, res, err = cli("set-username", u3, "synth-both")
    expect(rc == ra.EXIT_CONFLICT, "rename onto an existing username")
    # verify detects an id changed outside research-admin (raw admin API = console path), then restore.
    victim = c.ra.find_username(u3)
    c.admin.call("PUT", f"{kc.REALM}/users/{victim['id']}",
                 {"username": u3, "attributes": {"principal_id": [c.accounts["synth-both"]["principal_id"]],
                                                 "account_type": ["research"]}})
    rc, rep, _ = cli("verify")
    codes_found = {p["code"] for p in rep["problems"]}
    c.admin.call("PUT", f"{kc.REALM}/users/{victim['id']}",
                 {"username": u3, "attributes": {"principal_id": [pid], "account_type": ["research"]}})
    expect(c.ra.users_with_pid(pid)[0]["id"] == victim["id"], "test restored the original id")
    expect(rc == ra.EXIT_INCONSISTENT and {"duplicate_principal_id", "principal_id_changed"} <= codes_found,
           f"verify after an outside id change: {rc} {codes_found}")
    out["id changed outside research-admin"] = f"verify exit {rc}: {sorted(codes_found & {'duplicate_principal_id', 'principal_id_changed'})}"
    return out


@check
def cli_password_behaviour(c: Ctx):
    out = {}
    t = c.temp_user("pwtemp", roles={SPARK: ["user"]}, temporary=True)
    b = kc.Browser()
    r, verifier, _, nonce = b.login(SPARK, t["username"], t["password"])
    expect(r.outcome == "page" and r.code is None and "kc-passwd-update-form" in r.body,
           f"temporary password must force a change first: {r}")
    new = seed_synthetic.password()
    c.passwords.add(new)
    r2 = b.submit_form(r.body, {"password-new": new, "password-confirm": new}, kc.REDIRECTS[SPARK])
    expect(isinstance(r2, kc.LoginResult) and r2.outcome == "code", f"after the change: {r2}")
    out["temporary password"] = "update-password form first, code after the change"
    t2 = c.temp_user("pwperm", kind="demo", roles={SPARK: ["user"]})
    outcome, _, _ = c.app_login(SPARK, t2["username"], t2["password"])
    expect(outcome == "granted", "permanent demo password logs in directly")
    out["permanent demo password"] = "direct login"
    rc, _, err = cli("reset-password", t2["username"], "--password-stdin", stdin="short\n")
    expect(rc == ra.EXIT_CONFLICT and "minimum length 12" in err, f"policy: {rc} {err}")
    out["reset to a 5-character password"] = f"exit {rc}: {err.split(': ', 2)[-1][:60]}"
    rc, _, err = cli("reset-password", t2["username"], "--password-stdin", "--permanent-password", stdin=t2["password"] + "\n")
    expect(rc == ra.EXIT_CONFLICT, f"history(3) must refuse the current password: {rc} {err}")
    out["reset to the current password (history 3)"] = f"exit {rc}: {err.split(': ', 2)[-1][:70]}"
    rc, _, err = cli("reset-password", t["username"], "--password-stdin", "--permanent-password", stdin=new + "x\n")
    expect(rc == ra.EXIT_USAGE and "--justification" in err, f"permanent research password needs a justification: {rc}")
    out["permanent password for a research account without justification"] = f"exit {rc}"
    rc, res, err = cli("reset-password", t2["username"], "--generate-password", "--logout")
    expect(rc == 0 and res["credential_type"] == "temporary", f"generated reset: {rc} {err}")
    c.passwords.add(res["generated_password"])
    r, *_ = kc.Browser().login(SPARK, t2["username"], res["generated_password"])
    expect(r.code is None and "kc-passwd-update-form" in r.body, "reset password is temporary by default")
    r, *_ = kc.Browser().login(SPARK, t2["username"], t2["password"])
    expect(r.code is None, "old password still works after reset")
    c.clear_lockout(c.ra.find_username(t2["username"])["id"])
    out["reset (generated, default temporary)"] = "update-password form; old password rejected"
    return out


@check
def cli_disable_terminates_sessions_and_refresh(c: Ctx):
    t = c.temp_user("disable", roles={SPARK: ["user"], JHUB: ["user"]})
    b1 = kc.Browser()
    _, _, tok_spark = c.app_login(SPARK, t["username"], t["password"], browser=b1)
    _, _, tok_jhub = c.app_login(JHUB, t["username"], t["password"])  # second, independent session
    status, refreshed = refresh(c, SPARK, tok_spark["refresh_token"])
    expect(status == 200, "refresh works before disabling")
    rc, shown, _ = cli("show", t["username"])
    before = shown["keycloak"]["sessions"]
    expect(before >= 2, f"expected 2 sessions before disabling, got {before}")
    rc, res, err = cli("disable", t["username"], "--reason", "acceptance: disable test")
    expect(rc == 0 and res["outcome"] == "succeeded" and res["sessions_before"] == before, f"disable: {rc} {res} {err}")
    rc, shown, _ = cli("show", t["username"])
    expect(shown["keycloak"]["sessions"] == 0, "sessions remain after disable")
    expect(shown["principal"]["status"] == "disabled" and shown["principal"]["principal_id"] == t["principal_id"],
           "status and principal_id")
    expect(not c.errors("principal", shown["principal"]), f"disabled principal contract: {c.errors('principal', shown['principal'])}")
    expect(shown["principal"]["disabled_by"] == {"kind": "operator", "name": "acceptance-test"}, "disabled_by")
    results = {}
    for app, tok in ((SPARK, refreshed), (JHUB, tok_jhub)):
        status, body = refresh(c, app, tok["refresh_token"])
        expect(status == 400 and body.get("error") == "invalid_grant", f"refresh after disable ({app}): {status} {body}")
        results[f"refresh {app}"] = body.get("error")
        active = introspect(c, app, tok["access_token"]).get("active")
        expect(active is False, f"introspection of a pre-disable access token ({app}): {active}")
        results[f"introspect {app}"] = "inactive"
    status, _, _ = kc.request("GET", f"{c.issuer}/protocol/openid-connect/userinfo",
                              headers={"Authorization": f"Bearer {refreshed['access_token']}"})
    expect(status == 401, f"userinfo after disable: {status}")
    # Local (offline) validation of an already issued access token still succeeds until it expires:
    # this is the documented bound for relying parties that do not introspect.
    local = c.rp[SPARK].authorize_bearer(refreshed["access_token"], keys=c.keys)
    remaining = local.expires_at - int(time.time())
    r, *_ = kc.Browser().login(SPARK, t["username"], t["password"])
    expect(r.code is None, "disabled account can log in")
    r, *_ = b1.authorize(SPARK)
    expect(not (isinstance(r, kc.LoginResult) and r.outcome == "code"), "old SSO cookie still yields a code")
    ev = [e for e in c.ra.journal.events() if e["type"] == "principal.disabled" and t["principal_id"] in e["principals"]]
    expect(ev and not c.errors("event", ev[-1]), "outbox event principal.disabled")
    rc, res, _ = cli("enable", t["username"])
    expect(rc == 0 and res["outcome"] == "succeeded", "enable")
    outcome, _, _ = c.app_login(SPARK, t["username"], t["password"])
    expect(outcome == "granted", "login after enable")
    return dict(results, sessions_before=before, sessions_after=0, userinfo="401", login="refused",
                existing_sso_cookie="no code",
                locally_validated_access_token=f"still verifies for {remaining} s more (bounded by 300 s lifetime)",
                outbox_event=ev[-1]["type"], enable="login works again")


@check
def cli_application_roles(c: Ctx):
    t = c.temp_user("roles", roles={SPARK: ["user"]})
    out = {}
    outcome, _, _ = c.app_login(JHUB, t["username"], t["password"])
    expect(outcome == "denied", "no jupyterhub role yet")
    rc, _, err = cli("grant", t["username"], JHUB, "--admin")
    expect(rc == ra.EXIT_CONFLICT, f"admin before user: {rc}")
    out["admin without user"] = f"exit {rc}"
    rc, res, _ = cli("grant", t["username"], JHUB)
    expect(rc == 0 and res["roles_after"] == ["user"], "grant user")
    outcome, g, _ = c.app_login(JHUB, t["username"], t["password"])
    expect(outcome == "granted" and not g.is_admin, "granted at next login, not admin")
    rc, res, _ = cli("grant", t["username"], JHUB, "--admin")
    outcome, g, _ = c.app_login(JHUB, t["username"], t["password"])
    expect(outcome == "granted" and g.is_admin, "admin at next login")
    rc, res, _ = cli("revoke", t["username"], JHUB, "--admin")
    expect(rc == 0 and res["roles_after"] == ["user"], "revoke admin only")
    rc, res, _ = cli("revoke", t["username"], SPARK)
    expect(rc == 0 and res["roles_after"] == [], "revoke spark access")
    outcome, _, _ = c.app_login(SPARK, t["username"], t["password"])
    expect(outcome == "denied", "revoked access denied at next login")
    outcome, g, _ = c.app_login(JHUB, t["username"], t["password"])
    expect(outcome == "granted" and not g.is_admin, "other application unaffected")
    rc, shown, _ = cli("show", t["username"])
    expect([a["application"] for a in shown["application_access"]] == [JHUB], "access listing")
    for doc in shown["application_access"]:
        expect(not c.errors("application-access", doc), f"contract {c.errors('application-access', doc)}")
    evs = [e for e in c.ra.journal.events() if t["principal_id"] in e["principals"]]
    expect(len([e for e in evs if e["type"] == "application_access.changed"]) >= 4, "access-change events")
    rc, _, _ = cli("grant", t["username"], "no-such-app")
    expect(rc == ra.EXIT_NOT_FOUND, "unknown application")
    return dict(out, grant_and_revoke="effective at the next login", independent_applications="yes",
                events=len(evs), unknown_application="exit 3")


# ============================================================================ identity linking (isolated test provider)

def _upstream_fixture(c: Ctx):
    """A disposable upstream OIDC provider: realm ri-test-upstream in the same Keycloak, brokered by a
    temporary identity provider t-upstream of realm research. Built with the bootstrap client (the
    research-admin client may not create realms or identity providers). Not a UNC configuration."""
    secret = kc.secrets.token_urlsafe(24)
    up_pw = seed_synthetic.password()
    c.passwords.update({secret, up_pw})
    if c.boot.call("GET", UPSTREAM_REALM, expect=None)[0] == 200:
        c.boot.call("DELETE", UPSTREAM_REALM)
    c.boot.call("POST", "", {
        "realm": UPSTREAM_REALM, "enabled": True, "sslRequired": "external", "displayName": "Synthetic upstream IdP",
        "clients": [{"clientId": "research-broker", "publicClient": False, "secret": secret, "standardFlowEnabled": True,
                     "directAccessGrantsEnabled": False,
                     "redirectUris": [f"{c.base}/realms/{kc.REALM}/broker/{UPSTREAM_IDP}/endpoint"]}],
        # Same username and e-mail as a research account: must NOT be linked automatically.
        "users": [{"username": "synth-chat", "email": "synth-chat@example.invalid", "emailVerified": True,
                   "enabled": True, "firstName": "Upstream", "lastName": "Twin",
                   "credentials": [{"type": "password", "value": up_pw, "temporary": False}]}]})
    internal = f"http://127.0.0.1:8080/realms/{UPSTREAM_REALM}/protocol/openid-connect"  # Keycloak's own port
    c.boot.call("DELETE", f"{kc.REALM}/identity-provider/instances/{UPSTREAM_IDP}", expect=None)
    c.boot.call("POST", f"{kc.REALM}/identity-provider/instances", {
        "alias": UPSTREAM_IDP, "providerId": "oidc", "enabled": True, "trustEmail": False, "storeToken": False,
        "linkOnly": False, "hideOnLogin": True,  # first-broker-login: the realm default (refuse)
        "config": {"issuer": f"{c.base}/realms/{UPSTREAM_REALM}",
                   "authorizationUrl": f"{c.base}/realms/{UPSTREAM_REALM}/protocol/openid-connect/auth",
                   "tokenUrl": f"{internal}/token", "jwksUrl": f"{internal}/certs", "useJwksUrl": "true",
                   "validateSignature": "true", "clientId": "research-broker", "clientSecret": secret,
                   "clientAuthMethod": "client_secret_post", "pkceEnabled": "true", "pkceMethod": "S256",
                   "defaultScope": "openid", "syncMode": "IMPORT"}})
    sub = c.boot.get(f"{UPSTREAM_REALM}/users?username=synth-chat&exact=true")[0]["id"]
    return sub, up_pw


def _teardown_upstream(c: Ctx):
    c.boot.call("DELETE", f"{kc.REALM}/identity-provider/instances/{UPSTREAM_IDP}", expect=None)
    c.boot.call("DELETE", UPSTREAM_REALM, expect=None)


def _broker_login(app, password):
    b = kc.Browser()
    res, verifier, _, nonce = b.authorize(app, extra={"kc_idp_hint": UPSTREAM_IDP})
    if isinstance(res, kc.LoginResult):
        return res, verifier, nonce
    page = kc.page_result(res)
    expect(page.outcome == "login_page" and "Synthetic upstream IdP" in page.page_text,
           f"expected the upstream provider's login page: {page}")
    out = b.submit_form(res[2], {"username": "synth-chat", "password": password}, kc.REDIRECTS[app], form_id="kc-form-login")
    return (out if isinstance(out, kc.LoginResult) else kc.page_result(out)), verifier, nonce


@check
def identity_linking_with_test_provider(c: Ctx):
    out = {}
    t = c.temp_user("linked", roles={SPARK: ["user"]})
    other = c.temp_user("other", roles={SPARK: ["user"]})
    n_before = len(c.ra.all_users())
    chat = c.accounts["synth-chat"]
    sub, up_pw = _upstream_fixture(c)
    try:
        r, *_ = _broker_login(SPARK, up_pw)
        expect(r.code is None and r.page_id == "login-error", f"unlinked external identity must be refused: {r}")
        expect(len(c.ra.all_users()) == n_before, "an account was created from the external identity")
        expect(c.admin.get(f"{kc.REALM}/users/{chat['keycloak_id']}/federated-identity") == [],
               "linked automatically by username or e-mail")
        out["unlinked identity with a matching username and e-mail"] = "refused; no account created; no link"
        rc, res, err = cli("link", t["username"], "--provider", UPSTREAM_IDP, "--subject", sub, "--subject-attribute", "sub")
        expect(rc == 0 and res["issuer"] == f"{c.base}/realms/{UPSTREAM_REALM}", f"link: {rc} {err}")
        r, verifier, nonce = _broker_login(SPARK, up_pw)
        expect(r.outcome == "code", f"linked external identity must log in: {r}")
        _, tokens = kc.exchange_code(SPARK, c.secrets[SPARK], r.code, verifier)
        grant = c.rp[SPARK].authorize_login(tokens["id_token"], nonce=nonce, keys=c.keys)
        expect(grant.principal_id == t["principal_id"] and grant.username == t["username"],
               f"brokered login yields principal {grant.principal_id}, expected {t['principal_id']}")
        out["after research-admin link"] = "brokered login yields the linked principal_id"
        rc, _, err = cli("link", other["username"], "--provider", UPSTREAM_IDP, "--subject", sub, "--subject-attribute", "sub")
        expect(rc == ra.EXIT_CONFLICT, f"second principal for one external identity: {rc}")
        out["same (issuer, subject) to a second principal"] = f"exit {rc}"
        rc, shown, _ = cli("links", t["username"])
        kinds = sorted((l["kind"], l["state"]) for l in shown["identity_links"])
        expect(kinds == [("external", "active"), ("local", "active")], f"links {kinds}")
        for doc in shown["identity_links"]:
            expect(not c.errors("identity-link", doc), f"identity-link contract {c.errors('identity-link', doc)}")
        rc, res, _ = cli("unlink", t["username"], "--provider", UPSTREAM_IDP)
        expect(rc == 0, "unlink")
        r, *_ = _broker_login(SPARK, up_pw)
        expect(r.code is None, "unlinked identity still logs in")
        rc, shown, _ = cli("links", t["username"])
        expect(shown["principal"]["principal_id"] == t["principal_id"], "principal_id after unlink")
        expect(any(l["state"] == "revoked" for l in shown["identity_links"]), "revoked link recorded")
        for doc in shown["identity_links"]:
            expect(not c.errors("identity-link", doc), f"identity-link contract {c.errors('identity-link', doc)}")
        out["after unlink"] = "refused again; principal_id unchanged; link shown as revoked"
        outcome, _, _ = c.app_login(SPARK, t["username"], t["password"])
        expect(outcome == "granted", "local credentials keep working (local accounts are first-class)")
        rc, _, _ = cli("link", t["username"], "--provider", "unc", "--subject", "x", "--subject-attribute", "sub")
        expect(rc == ra.EXIT_NOT_FOUND, "no UNC provider is configured")
        out["link to provider 'unc'"] = f"exit {rc} (not configured; INT-6)"
    finally:
        _teardown_upstream(c)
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
            c.raw_users.append(headers["Location"].rsplit("/", 1)[1])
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
    # Uniqueness is NOT enforced by Keycloak: research-admin checks it (cli_principal_id_rules).
    q = c.admin.users_by_principal(rec["principal_id"])
    expect(len(q) == 1, "lookup by principal_id")
    out["lookup by principal_id"] = "exact match via ?q=principal_id:<id>"
    return out


@check
def principal_records_match_contract(c: Ctx):
    out = {}
    for username, rec in c.accounts.items():
        shown = c.ra.show(f"pid:{rec['principal_id']}")
        errors = c.errors("principal", shown["principal"])
        expect(not errors, f"{username}: {errors} {shown['warnings']}")
        expect(not shown["warnings"], f"{username}: {shown['warnings']}")
        for doc in shown["application_access"]:
            expect(not c.errors("application-access", doc), f"{username}: {c.errors('application-access', doc)}")
        out[username] = f"valid ({shown['principal']['account_type']}, {shown['principal']['status']})"
    return out


@check
def principal_stable_across_username_change(c: Ctx):
    t = c.temp_user("rename", roles={SPARK: ["user"]})
    _, before = c.login_tokens(SPARK, t["username"], t["password"])
    new_name = t["username"].replace("t-rename", "t-renamed")
    rc, res, err = cli("set-username", t["username"], new_name)
    expect(rc == 0, f"research-admin set-username: {rc} {err}")
    c.temp_users[c.temp_users.index(t["username"])] = new_name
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


# ============================================================================ failure paths and journal

@check
def cli_failure_paths(c: Ctx):
    out = {}
    rc, body, err = cli("show", "t-no-such-user")
    expect(rc == ra.EXIT_NOT_FOUND and body["error"]["code"] == "not_found", f"not found: {rc}")
    out["unknown account"] = f"exit {rc}"
    rc, _, err = cli("disable", "synth-both")
    expect(rc == ra.EXIT_USAGE, "disable without --reason")
    out["disable without --reason"] = f"exit {rc}"
    # A copy of the environment whose state holds a wrong secret, and one pointing to a closed port.
    tmp = Path(tempfile.mkdtemp(prefix="ri-acc-cli-"))
    try:
        env = kc.read_env(Path(os.environ["RI_ENV_FILE"]))
        state = tmp / "state"
        (state / "identity" / "secrets").mkdir(parents=True, mode=0o700)
        (state / "identity" / "secrets" / kc.ADMIN_SECRET_FILE).write_text(
            f"RI_ADMIN_CLIENT_ID={kc.ADMIN_CLIENT_ID}\nRI_ADMIN_CLIENT_SECRET=wrong\n")
        os.chmod(state / "identity" / "secrets" / kc.ADMIN_SECRET_FILE, 0o600)
        bad = tmp / "bad.env"
        bad.write_text("".join(f"{k}={v}\n" for k, v in dict(env, RI_STATE_ROOT=str(state)).items()))
        rc, _, err = cli("list", env_file=str(bad))
        expect(rc == ra.EXIT_ENV and "credentials were rejected" in err, f"wrong secret: {rc} {err}")
        out["wrong client secret"] = f"exit {rc}: {err[16:100]}"
        os.chmod(state / "identity" / "secrets" / kc.ADMIN_SECRET_FILE, 0o644)
        rc, _, err = cli("list", env_file=str(bad))
        expect(rc == ra.EXIT_ENV and "0600" in err, f"loose secret file mode: {rc} {err}")
        out["secret file mode 0644"] = f"exit {rc}"
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            free = s.getsockname()[1]
        down = tmp / "down.env"
        down.write_text("".join(f"{k}={v}\n" for k, v in dict(env, RI_IDENTITY_HTTP_PORT=str(free)).items()))
        rc, _, err = cli("list", env_file=str(down))
        expect(rc == ra.EXIT_ENV and "unreachable" in err, f"service down: {rc} {err}")
        out["service unreachable"] = f"exit {rc}"
    finally:
        shutil.rmtree(tmp)
    return out


@check
def audit_journal_complete(c: Ctx):
    """Runs last among the checks: the journal of this run is complete, valid and secret-free."""
    j = c.ra.journal
    records = j.records()[c.journal_start:]
    expect(records, "no journal records written by this run")
    expect(not j.check_chain(), f"journal chain: {j.check_chain()}")
    for rec in records:
        errs = c.errors("admin-audit-record", rec)
        expect(not errs, f"record {rec['seq']}: {errs}")
    ops = {}
    for rec in records:
        ops.setdefault(rec["op_id"], []).append(rec["phase"])
    incomplete = [op for op, phases in ops.items() if phases != ["intent", "result"]]
    expect(not incomplete, f"operations without exactly intent+result: {incomplete[:3]}")
    text = j.path.read_text() + (j.outbox.read_text() if j.outbox.exists() else "")
    leaked = [p for p in c.passwords if p and p in text]
    expect(not leaked, f"{len(leaked)} password(s) found in the journal or outbox")
    for e in j.events():
        expect(not c.errors("event", e), f"outbox event {e['event_id']}: {c.errors('event', e)}")
    seen = {(r["operation"], r.get("outcome")) for r in records if r["phase"] == "result"}
    needed = {("principal.create", "succeeded"), ("principal.create", "refused"), ("principal.rename", "succeeded"),
              ("principal.disable", "succeeded"), ("principal.enable", "succeeded"),
              ("principal.password_reset", "succeeded"), ("principal.password_reset", "refused"),
              ("application_access.grant", "succeeded"), ("application_access.grant", "refused"),
              ("application_access.revoke", "succeeded"), ("identity_link.link", "succeeded"),
              ("identity_link.link", "refused"), ("identity_link.unlink", "succeeded"), ("principal.unlock", "succeeded")}
    expect(needed <= seen, f"operations not journaled: {sorted(needed - seen)}")
    st = j.path.stat()
    expect(st.st_mode & 0o777 == 0o600 and j.dir.stat().st_mode & 0o777 == 0o700, "journal permissions")
    return {"records_this_run": len(records), "operations": len(ops), "chain": "intact",
            "schema": "all records valid", "passwords_in_journal_or_outbox": 0,
            "outbox_events_total": len(j.events()), "journal": str(j.path)}


def verify_consistent(c: Ctx):
    """After cleanup: Keycloak and the journal agree (research-admin verify)."""
    rc, rep, err = cli("verify")
    expect(rc == 0 and rep["consistent"], f"research-admin verify: exit {rc}: {rep and rep.get('problems')}")
    return {"accounts": rep["accounts"], "journal_records": rep["journal_records"], "problems": 0}


# ============================================================================ runner

def fingerprint(path: Path) -> str:
    """Normalized realm configuration (no generated ids, secrets or keys) and its SHA-256."""
    admin = kc.Admin.bootstrap()
    _, _, export = admin.call("POST", f"{kc.REALM}/partial-export?exportClients=true&exportGroupsAndRoles=true")
    export["components"].pop("org.keycloak.keys.KeyProvider", None)
    profile = admin.get(f"{kc.REALM}/users/profile")
    client = admin.get(f"{kc.REALM}/clients?clientId={kc.ADMIN_CLIENT_ID}")
    sa_roles = {}
    if client:
        sa = admin.get(f"{kc.REALM}/clients/{client[0]['id']}/service-account-user")
        maps = admin.get(f"{kc.REALM}/users/{sa['id']}/role-mappings")
        sa_roles = {"realm": sorted(r["name"] for r in maps.get("realmMappings", [])),
                    "clients": {k: sorted(r["name"] for r in v["mappings"]) for k, v in maps.get("clientMappings", {}).items()}}

    def norm(v):
        if isinstance(v, dict):
            return {k: norm(x) for k, x in sorted(v.items())
                    if k not in ("id", "containerId", "secret", "flowId", "parentFlow",
                                 "client.secret.creation.time", "createdTimestamp")}
        if isinstance(v, list):
            items = [norm(x) for x in v]
            return sorted(items, key=lambda x: json.dumps(x, sort_keys=True))
        return v

    doc = {"realm": norm(export), "user_profile": norm(profile), "admin_service_account_roles": sa_roles}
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

    def run(fn):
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

    try:
        for fn in CHECKS:
            if not args.only or args.only in fn.__name__:
                run(fn)
    finally:
        for username in c.temp_users:
            try:
                c.ra.delete_test_account(username)
            except ra.NotFound:
                pass
        for uid in c.raw_users:
            c.admin.call("DELETE", f"{kc.REALM}/users/{uid}", expect=(204, 404))
    if not args.only:
        run(verify_consistent)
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
