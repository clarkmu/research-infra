"""Shared helpers for the RI-1c recovery and upgrade drills (acceptance environments only).

The drills drive several disposable environments (env files ~/.config/research-infra/acc-ri1c-*.env,
Compose projects ri-acc-ri1c-*) through the real operator commands (ri-identity, research-admin)
and check the results with real logins (scripted browser, code + PKCE, clients/oidc_rp.py).
Nothing here touches the dev environment except explicitly read-only refusal checks.
"""
from __future__ import annotations

import contextlib
import datetime as dt
import hashlib
import json
import os
import re
import subprocess
import sys
import threading
import time
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / "clients"))
import kc  # noqa: E402
import oidc_rp  # noqa: E402

RI = REPO / "identity" / "bin" / "ri-identity"
RA = REPO / "identity" / "bin" / "research-admin"
CONF = Path.home() / ".config" / "research-infra"
SPARK, JHUB = "spark-chat-test", "jupyterhub-test"


def envfile(name: str) -> Path:
    return CONF / f"acc-ri1c-{name}.env"


class Env:
    def __init__(self, name: str, file: Path | None = None):
        self.name = name
        self.file = file or envfile(name)
        self.vars = kc.read_env(self.file)
        self.project = self.vars["RI_IDENTITY_PROJECT"]
        self.port = int(self.vars["RI_IDENTITY_HTTP_PORT"])
        self.state_root = Path(self.vars["RI_STATE_ROOT"])
        self.state = self.state_root / "identity"
        self.base = f"http://127.0.0.1:{self.port}"
        self.issuer = f"{self.base}/realms/{kc.REALM}"
        if self.vars["RI_ENVIRONMENT"] != "acceptance" and name != "dev":
            raise SystemExit(f"{self.file}: drills run only in acceptance environments")

    def use(self):
        """Point the in-process helpers (kc, journal, research_admin) at this environment."""
        os.environ.update(RI_ENV_FILE=str(self.file), RI_IDENTITY_URL=self.base, RI_IDENTITY_STATE=str(self.state))
        return self

    def boot(self):
        self.use()
        return kc.Admin.bootstrap()

    def service(self):
        self.use()
        return kc.Admin.service()


def run(cmd, *, env_extra=None, timeout=1800, input=None):
    t0 = time.monotonic()
    p = subprocess.run([str(c) for c in cmd], capture_output=True, text=True, timeout=timeout, input=input,
                       env=dict(os.environ, **(env_extra or {})))
    p.seconds = round(time.monotonic() - t0, 2)
    return p


def ri(env: Env, *args, **kw):
    return run([RI, "--env", env.file, *args], **kw)


def ra(env: Env, *args, **kw):
    return run([RA, "--env", env.file, "--json", "--operator", "ri1c-drill", *args], **kw)


def jout(p):
    try:
        return json.loads(p.stdout)
    except ValueError:
        return None


class Background:
    """A command in the background whose stderr is collected; wait_for(text) blocks until it appears."""

    def __init__(self, cmd, env_extra=None):
        self.p = subprocess.Popen([str(c) for c in cmd], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                  env=dict(os.environ, **(env_extra or {})))
        self.err, self.out = [], []
        self._t = [threading.Thread(target=self._pump, args=(self.p.stderr, self.err), daemon=True),
                   threading.Thread(target=self._pump, args=(self.p.stdout, self.out), daemon=True)]
        for t in self._t:
            t.start()

    @staticmethod
    def _pump(stream, sink):
        for line in stream:
            sink.append(line)

    def wait_for(self, text, timeout=120):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if any(text in line for line in self.err):
                return True
            if self.p.poll() is not None:
                return False
            time.sleep(0.2)
        return False

    def finish(self, timeout=600):
        rc = self.p.wait(timeout=timeout)
        for t in self._t:
            t.join(5)
        return rc, "".join(self.out), "".join(self.err)


# --------------------------------------------------------------------------- normalized identity state

def snapshot(env: Env) -> dict:
    """Normalized identity and authorization state of realm research (bootstrap, read-only)."""
    b = env.boot()
    R = kc.REALM
    users = {}
    for u in b.get(f"{R}/users?max=10000&briefRepresentation=false"):
        maps = b.get(f"{R}/users/{u['id']}/role-mappings")
        users[u["username"]] = {
            "keycloak_id": u["id"], "enabled": u["enabled"], "email": u.get("email"),
            "emailVerified": u.get("emailVerified"), "firstName": u.get("firstName"), "lastName": u.get("lastName"),
            "principal_id": u.get("attributes", {}).get("principal_id"),
            "account_type": u.get("attributes", {}).get("account_type"),
            "required_actions": sorted(u.get("requiredActions", [])),
            "created": u.get("createdTimestamp"),
            "realm_roles": sorted(r["name"] for r in maps.get("realmMappings", [])),
            "client_roles": {c: sorted(r["name"] for r in m["mappings"])
                             for c, m in sorted(maps.get("clientMappings", {}).items())},
            "federated": sorted((f["identityProvider"], f["userId"], f.get("userName")) for f in
                                b.get(f"{R}/users/{u['id']}/federated-identity")),
            "credentials": sorted((c["type"], c["id"], c.get("createdDate")) for c in
                                  b.get(f"{R}/users/{u['id']}/credentials")),
            "groups": sorted(g["path"] for g in b.get(f"{R}/users/{u['id']}/groups")),
        }
    idps = sorted(({"alias": i["alias"], "providerId": i["providerId"], "enabled": i["enabled"],
                    "firstBrokerLoginFlowAlias": i.get("firstBrokerLoginFlowAlias"), "trustEmail": i.get("trustEmail"),
                    "linkOnly": i.get("linkOnly"), "issuer": i.get("config", {}).get("issuer"),
                    "syncMode": i.get("config", {}).get("syncMode")}
                   for i in b.get(f"{R}/identity-provider/instances")), key=lambda x: x["alias"])
    realm = b.get(R)
    policy = {k: realm.get(k) for k in ("passwordPolicy", "bruteForceProtected", "failureFactor",
                                         "waitIncrementSeconds", "maxFailureWaitSeconds", "permanentLockout",
                                         "accessTokenLifespan", "ssoSessionIdleTimeout", "ssoSessionMaxLifespan",
                                         "revokeRefreshToken", "registrationAllowed", "loginWithEmailAllowed",
                                         "firstBrokerLoginFlow", "browserFlow", "enabled", "sslRequired",
                                         "adminEventsEnabled", "eventsEnabled")}
    policy["ri.realm.version"] = realm.get("attributes", {}).get("ri.realm.version")
    _, fp = kc.realm_fingerprint(b)
    return {"users": users, "identity_providers": idps, "realm_policy": policy, "realm_fingerprint": fp,
            "signing_kids": sorted(k["kid"] for k in kc.jwks() if k.get("use") == "sig")}


def diff(a, b, path="") -> list[str]:
    out = []
    if isinstance(a, dict) and isinstance(b, dict):
        for k in sorted(set(a) | set(b)):
            if k not in a:
                out.append(f"{path}/{k}: added {json.dumps(b[k], default=str)[:160]}")
            elif k not in b:
                out.append(f"{path}/{k}: removed {json.dumps(a[k], default=str)[:160]}")
            else:
                out += diff(a[k], b[k], f"{path}/{k}")
    elif isinstance(a, list) and isinstance(b, list) and a != b and _keyed(a) and _keyed(b):
        ka, kb = {_key(x): x for x in a}, {_key(x): x for x in b}
        for k in sorted(set(ka) | set(kb)):
            if k not in ka:
                out.append(f"{path}[{k}]: added")
            elif k not in kb:
                out.append(f"{path}[{k}]: removed")
            else:
                out += diff(ka[k], kb[k], f"{path}[{k}]")
    elif a != b:
        out.append(f"{path}: {json.dumps(a, default=str)[:160]} -> {json.dumps(b, default=str)[:160]}")
    return out


_KEYS = ("clientId", "alias", "name", "username")


def _key(x):
    k = next(str(x[k]) for k in _KEYS if k in x)
    return f"{k}|{x['subType']}" if "subType" in x else k


def _keyed(items):
    """Lists of objects with a unique natural key are compared item by item (named in the path)."""
    if not all(isinstance(x, dict) and any(k in x for k in _KEYS) for x in items):
        return False
    keys = [_key(x) for x in items]
    return len(keys) == len(set(keys))


# --------------------------------------------------------------------------- real authentication

def client_secret(env: Env, app: str) -> str:
    return env.boot().client_secret_of(app)


def app_login(env: Env, app: str, username: str, password: str, browser=None, new_password=None) -> dict:
    """A real login as a relying party performs it: browser code + PKCE, code exchange, then the
    application decision with clients/oidc_rp.py. Returns a sanitized outcome (no token values)."""
    env.use()
    b = browser or kc.Browser()
    res, verifier, _state, nonce = b.login(app, username, password)
    out = {"user": username, "app": app}
    if res.outcome == "page" and new_password and "password-new" in (res.body or ""):
        out["required_action"] = res.page_id or "update-password"
        res = b.submit_form(res.body, {"password-new": new_password, "password-confirm": new_password},
                            kc.REDIRECTS[app])
        if not isinstance(res, kc.LoginResult):
            res = kc.page_result(res)
    if res.outcome != "code":
        txt = res.page_text or ""
        out.update(outcome="no_code", page=res.page_id, reason=("disabled" if "disabled" in txt.lower() else
                                                                 "invalid_credentials" if "Invalid" in txt else
                                                                 "update_password_required" if "password-new" in (res.body or "")
                                                                 else txt[:80]))
        return out
    status, tokens = kc.exchange_code(app, client_secret(env, app), res.code, verifier)
    if status != 200:
        return dict(out, outcome="token_error", status=status)
    rp = oidc_rp.RelyingParty(issuer=env.issuer, client_id=app)
    try:
        g = rp.authorize_login(tokens["id_token"], nonce=nonce, keys=kc.jwks(), access_token=tokens["access_token"])
        out.update(outcome="granted", principal_id=g.principal_id, roles=sorted(g.roles), admin=g.is_admin)
    except oidc_rp.AccessDenied as exc:
        out.update(outcome="denied", reason=str(exc)[:120])
    out["_tokens"] = tokens  # stripped before reporting
    return out


def refresh(env: Env, app: str, refresh_token: str) -> tuple[int, dict]:
    basic = kc.base64.b64encode(f"{app}:{client_secret(env, app)}".encode()).decode()
    status, _, body = kc.request("POST", f"{env.issuer}/protocol/openid-connect/token",
                                 data={"grant_type": "refresh_token", "refresh_token": refresh_token},
                                 headers={"Authorization": f"Basic {basic}"})
    return status, json.loads(body)


def introspect(env: Env, app: str, token: str) -> dict:
    basic = kc.base64.b64encode(f"{app}:{client_secret(env, app)}".encode()).decode()
    _, _, body = kc.request("POST", f"{env.issuer}/protocol/openid-connect/token/introspect", data={"token": token},
                            headers={"Authorization": f"Basic {basic}"})
    return json.loads(body)


def broker_login(env: Env, app: str, idp_alias: str, upstream_user: str, upstream_password: str, upstream_name: str):
    env.use()
    b = kc.Browser()
    try:
        res, verifier, _, nonce = b.authorize(app, extra={"kc_idp_hint": idp_alias})
    except RuntimeError as exc:  # the scripted browser refuses to leave this environment's endpoint
        return {"outcome": "redirected_elsewhere", "detail": str(exc).split("?")[0][-120:]}
    if isinstance(res, kc.LoginResult):
        return {"outcome": res.outcome}
    page = kc.page_result(res)
    if not (page.outcome == "login_page" and upstream_name in page.page_text):
        return {"outcome": "no_upstream_page", "page": page.page_id}
    out = b.submit_form(res[2], {"username": upstream_user, "password": upstream_password}, kc.REDIRECTS[app],
                        form_id="kc-form-login")
    if not isinstance(out, kc.LoginResult):
        out = kc.page_result(out)
    if out.outcome != "code":
        return {"outcome": "refused", "page": out.page_id}
    _, tokens = kc.exchange_code(app, client_secret(env, app), out.code, verifier)
    rp = oidc_rp.RelyingParty(issuer=env.issuer, client_id=app)
    try:
        g = rp.authorize_login(tokens["id_token"], nonce=nonce, keys=kc.jwks())
        return {"outcome": "granted", "principal_id": g.principal_id, "username": g.username}
    except oidc_rp.AccessDenied as exc:
        return {"outcome": "denied", "reason": str(exc)[:120]}


# --------------------------------------------------------------------------- results and redaction

class Report:
    def __init__(self, title: str, out_dir: Path):
        self.title, self.out_dir = title, out_dir
        self.results: list[dict] = []
        self.measurements: dict = {}
        self.started = time.time()
        self.secrets: set[str] = set()

    @contextlib.contextmanager
    def check(self, cid: str, name: str, category: str = "live"):
        d: dict = {}
        t0 = time.monotonic()
        try:
            yield d
            res = "PASS"
            err = None
        except Exception as exc:  # noqa: BLE001
            res, err = "FAIL", f"{type(exc).__name__}: {exc}"
            d.setdefault("trace", traceback.format_exc()[-1500:])
        self.results.append({"id": cid, "name": name, "category": category, "result": res,
                             "seconds": round(time.monotonic() - t0, 1), "detail": d, **({"error": err} if err else {})})
        print(f"{res:4}  {cid:5} {name}" + (f": {err}" if err else ""), flush=True)

    def blocked(self, cid, name, why, category="live"):
        self.results.append({"id": cid, "name": name, "category": category, "result": "NOT RUN", "detail": {"why": why}})
        print(f"SKIP  {cid:5} {name}: {why}", flush=True)

    def add_secrets_from(self, env: Env):
        sec = env.state / "secrets"
        for f in ("keycloak.env", "postgres.env", "research-admin.env"):
            p = sec / f
            if p.exists():
                for k, v in kc.read_env(p).items():
                    if re.search(r"PASSWORD|SECRET", k) and len(v) >= 12:
                        self.secrets.add(v)
        p = sec / "synthetic-accounts.json"
        if p.exists():
            for r in json.loads(p.read_text()).values():
                self.secrets.add(r["password"])
        try:
            b = env.boot()
            for app in (SPARK, JHUB):
                self.secrets.add(b.client_secret_of(app))
        except Exception:  # noqa: BLE001  (environment down)
            pass

    def write(self, name: str, extra: dict | None = None) -> Path:
        def strip(o):
            if isinstance(o, dict):
                return {k: strip(v) for k, v in o.items() if not k.startswith("_")}
            if isinstance(o, list):
                return [strip(x) for x in o]
            return o
        doc = strip({"title": self.title, "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                     "seconds": round(time.time() - self.started), "summary": self.summary(),
                     "measurements": self.measurements, "results": self.results, **(extra or {})})
        text = json.dumps(doc, indent=2, default=str)
        leaked = [s for s in self.secrets if s and s in text]
        for s in leaked:
            text = text.replace(s, "<REDACTED>")
        if leaked:
            print(f"WARNING: {len(leaked)} secret value(s) were found in the report and redacted", flush=True)
        self.out_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        path = self.out_dir / name
        path.write_text(text + "\n")
        os.chmod(path, 0o600)
        return path

    def summary(self) -> dict:
        s: dict = {}
        for r in self.results:
            s[r["result"]] = s.get(r["result"], 0) + 1
        return s


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def expect(cond, msg):
    if not cond:
        raise AssertionError(msg)


def docker_mem(names) -> dict:
    p = run(["docker", "stats", "--no-stream", "--format", "{{.Name}} {{.MemUsage}} {{.CPUPerc}}", *names])
    return {l.split()[0]: " ".join(l.split()[1:]) for l in p.stdout.splitlines() if l.strip()}


class MemSampler:
    """Peak memory of containers while a block runs (docker stats, ~1 s resolution)."""

    def __init__(self, names):
        self.names, self.peak, self._stop = names, {}, threading.Event()

    def __enter__(self):
        self._t = threading.Thread(target=self._loop, daemon=True)
        self._t.start()
        return self

    def _loop(self):
        units = {"B": 1, "KiB": 2**10, "MiB": 2**20, "GiB": 2**30, "kB": 1e3, "MB": 1e6, "GB": 1e9}
        while not self._stop.is_set():
            p = subprocess.run(["docker", "stats", "--no-stream", "--format", "{{.Name}} {{.MemUsage}} {{.CPUPerc}}",
                                *self.names], capture_output=True, text=True)
            for line in p.stdout.splitlines():
                m = re.match(r"(\S+) ([\d.]+)(\w+) / \S+ ([\d.]+)%", line)
                if m:
                    mib = float(m[2]) * units.get(m[3], 1) / 2**20
                    cur = self.peak.setdefault(m[1], {"mem_mib": 0.0, "cpu_percent": 0.0})
                    cur["mem_mib"] = round(max(cur["mem_mib"], mib), 1)
                    cur["cpu_percent"] = round(max(cur["cpu_percent"], float(m[4])), 1)
            self._stop.wait(0.5)

    def __exit__(self, *exc):
        self._stop.set()
        self._t.join(10)
        return False


# --------------------------------------------------------------------------- synthetic fixture

UPSTREAM_REALM, UPSTREAM_IDP, UPSTREAM_NAME = "ri-fixture-upstream", "fixture-upstream", "RI-1c fixture upstream IdP"


def build_fixture(env: Env) -> dict:
    """Seed (8 accounts) plus: a temporary-password account, an account to lock out, a disposable
    upstream OIDC provider (a second realm in the same Keycloak) brokered by realm research, one
    explicit external link, and extra journaled grant/revoke churn for the outbox. Passwords of the
    fixture go only to 0600 files in the environment's secrets directory."""
    import research_admin as rad
    import seed_synthetic
    p = ri(env, "seed")
    expect(p.returncode == 0, f"seed: {p.stderr[-300:]}")
    env.use()
    acc_path = env.state / "secrets" / "synthetic-accounts.json"
    accounts = json.loads(acc_path.read_text())
    adm = rad.Admin(operator="ri1c-fixture")
    for username, temporary, purpose in (("synth-temp", True, "temporary password (must change at first login)"),
                                         ("synth-locked", False, "brute-force lockout probe")):
        if username not in accounts:
            pw = seed_synthetic.password()
            accounts[username] = seed_synthetic.create_account(adm, username, "research", True, {SPARK: ["user"]},
                                                               None, purpose, pw, temporary=temporary)
    old = os.umask(0o077)
    try:
        acc_path.write_text(json.dumps(accounts, indent=2) + "\n")
    finally:
        os.umask(old)
    b = env.boot()
    secret, up_pw, twin_pw = kc.secrets.token_urlsafe(24), seed_synthetic.password(), seed_synthetic.password()
    if b.call("GET", UPSTREAM_REALM, expect=None)[0] == 200:
        b.call("DELETE", UPSTREAM_REALM)
    b.call("POST", "", {
        "realm": UPSTREAM_REALM, "enabled": True, "sslRequired": "external", "displayName": UPSTREAM_NAME,
        "clients": [{"clientId": "research-broker", "publicClient": False, "secret": secret, "standardFlowEnabled": True,
                     "directAccessGrantsEnabled": False,
                     "redirectUris": [f"http://127.0.0.1:{port}/realms/research/broker/{UPSTREAM_IDP}/endpoint"
                                      for port in range(8482, 8486)]}],
        "users": [{"username": "fixture-ext", "email": "fixture-ext@upstream.example.invalid", "emailVerified": True,
                   "enabled": True, "firstName": "Fixture", "lastName": "External",
                   "credentials": [{"type": "password", "value": up_pw, "temporary": False}]},
                  # same username and e-mail as a research account: must never be linked automatically
                  {"username": "synth-chat", "email": "synth-chat@example.invalid", "emailVerified": True,
                   "enabled": True, "firstName": "Upstream", "lastName": "Twin",
                   "credentials": [{"type": "password", "value": twin_pw, "temporary": False}]}]})
    set_upstream_idp(env, secret)
    sub = b.get(f"{UPSTREAM_REALM}/users?username=fixture-ext&exact=true")[0]["id"]
    p = ra(env, "link", "synth-external", "--provider", UPSTREAM_IDP, "--subject", sub, "--subject-attribute", "sub")
    expect(p.returncode == 0, f"link: {p.stderr}")
    for args in (("grant", "synth-noaccess", JHUB), ("revoke", "synth-noaccess", JHUB),
                 ("grant", "synth-admin", SPARK, "--admin")):
        p = ra(env, *args)
        expect(p.returncode == 0, f"{args}: {p.stderr}")
    fx = {"upstream_password": up_pw, "twin_password": twin_pw, "upstream_subject": sub, "broker_secret": secret}
    path = env.state / "secrets" / "ri1c-fixture.json"
    old = os.umask(0o077)
    try:
        path.write_text(json.dumps(fx) + "\n")
    finally:
        os.umask(old)
    return fx


def set_upstream_idp(env: Env, broker_secret: str | None = None):
    """Create, or re-point to this environment's own URL, the fixture identity provider. The provider's
    issuer is a hostname-dependent setting: a restore to another loopback port must reconcile it."""
    b = env.boot()
    internal = f"http://127.0.0.1:8080/realms/{UPSTREAM_REALM}/protocol/openid-connect"
    cfg = {"issuer": f"{env.base}/realms/{UPSTREAM_REALM}",
           "authorizationUrl": f"{env.base}/realms/{UPSTREAM_REALM}/protocol/openid-connect/auth",
           "tokenUrl": f"{internal}/token", "jwksUrl": f"{internal}/certs", "useJwksUrl": "true",
           "validateSignature": "true", "clientId": "research-broker", "clientAuthMethod": "client_secret_post",
           "pkceEnabled": "true", "pkceMethod": "S256", "defaultScope": "openid", "syncMode": "IMPORT"}
    existing = b.call("GET", f"{kc.REALM}/identity-provider/instances/{UPSTREAM_IDP}", expect=None)
    if existing[0] == 200:
        rep = existing[2]
        rep["config"].update({k: cfg[k] for k in ("issuer", "authorizationUrl")})
        b.call("PUT", f"{kc.REALM}/identity-provider/instances/{UPSTREAM_IDP}", rep)
        return "re-pointed"
    cfg["clientSecret"] = broker_secret
    b.call("POST", f"{kc.REALM}/identity-provider/instances", {
        "alias": UPSTREAM_IDP, "providerId": "oidc", "enabled": True, "trustEmail": False, "storeToken": False,
        "linkOnly": False, "hideOnLogin": True, "config": cfg})
    return "created"


EXPECTED_ACCESS = {  # username -> (spark-chat-test, jupyterhub-test) expected relying-party outcome
    "synth-both": ("granted", "granted"), "synth-chat": ("granted", "denied"), "synth-jhub": ("denied", "granted"),
    "synth-demo": ("granted", "granted"), "synth-external": ("granted", "denied"),
    "synth-noaccess": ("denied", "denied"), "synth-disabled": ("no_code", "no_code"),
    "synth-admin": ("granted", "granted"),
}


def auth_matrix(env: Env, expected=EXPECTED_ACCESS) -> dict:
    """Real logins of every fixture account to both synthetic applications, compared with expected."""
    env.use()
    accounts = json.loads((env.state / "secrets" / "synthetic-accounts.json").read_text())
    b = env.boot()
    for u in expected:  # a lockout left by an earlier probe must not mask the authorization result
        b.call("DELETE", f"{kc.REALM}/attack-detection/brute-force/users/{accounts[u]['keycloak_id']}", expect=None)
    rows, wrong = {}, []
    for u, want in expected.items():
        got = []
        for app in (SPARK, JHUB):
            r = app_login(env, app, u, accounts[u]["password"])
            r.pop("_tokens", None)
            got.append(r["outcome"])
            if r["outcome"] == "granted" and r["principal_id"] != accounts[u]["principal_id"]:
                wrong.append(f"{u}@{app}: principal_id {r['principal_id']}")
            if u == "synth-admin" and r["outcome"] == "granted" and not r.get("admin"):
                wrong.append(f"{u}@{app}: admin role missing")
            if u == "synth-disabled" and r.get("reason") != "disabled":
                wrong.append(f"{u}@{app}: refused for {r.get('reason')}, expected disabled")
        rows[u] = {"spark-chat-test": got[0], "jupyterhub-test": got[1]}
        if tuple(got) != tuple(want):
            wrong.append(f"{u}: {got} != expected {list(want)}")
    bad = app_login(env, SPARK, "synth-both", "Wrong-" + accounts["synth-both"]["password"])
    rows["synth-both (wrong password)"] = {"spark-chat-test": bad["outcome"], "reason": bad.get("reason")}
    if bad["outcome"] != "no_code":
        wrong.append("wrong password accepted")
    b.call("DELETE", f"{kc.REALM}/attack-detection/brute-force/users/{accounts['synth-both']['keycloak_id']}",
           expect=None)
    return {"matrix": rows, "mismatches": wrong}
