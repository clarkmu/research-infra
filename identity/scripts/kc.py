"""Minimal Keycloak helpers for the RI-1a development deployment (standard library only).

* ``Admin``: admin REST client authenticated as the bootstrap service client of the master
  realm (client-credentials grant; no password grant anywhere).
* ``Browser``: a scripted browser (cookie jar + HTML form parsing) that performs the real
  OIDC authorization-code flow with PKCE against the login pages, exactly as a user agent
  would. It never follows the final redirect to the (synthetic) client's redirect URI.
* ``verify_jwt``: an independent RS256 verifier (signature against the realm JWKS, issuer,
  audience, expiry, issued-at, nonce, authorized party), so token validation does not trust
  Keycloak's own introspection.

Configuration comes from the environment set by identity/bin/ri-identity:
RI_IDENTITY_URL and RI_IDENTITY_STATE.
"""
from __future__ import annotations

import base64
import hashlib
import html
import http.cookiejar
import json
import os
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from pathlib import Path

REALM = "research"
APPS = ("spark-chat-test", "jupyterhub-test")
REDIRECTS = {
    "spark-chat-test": "http://127.0.0.1:18101/callback",
    "jupyterhub-test": "http://127.0.0.1:18102/hub/oauth_callback",
}


def base_url() -> str:
    url = os.environ.get("RI_IDENTITY_URL")
    if not url:
        raise SystemExit("RI_IDENTITY_URL is not set: run through identity/bin/ri-identity")
    if not url.startswith("http://127.0.0.1:"):
        raise SystemExit(f"refusing non-loopback identity URL {url!r}")
    return url


def state_dir() -> Path:
    path = os.environ.get("RI_IDENTITY_STATE")
    if not path:
        raise SystemExit("RI_IDENTITY_STATE is not set: run through identity/bin/ri-identity")
    return Path(path)


def read_env(path: Path) -> dict[str, str]:
    env = {}
    for line in path.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            env[key] = value
    return env


def b64url_decode(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class HTTPError(Exception):
    def __init__(self, status, body, url):
        super().__init__(f"HTTP {status} for {url}: {body[:300]!r}")
        self.status, self.body, self.url = status, body, url


def request(method, url, *, data=None, json_body=None, headers=None, opener=None, timeout=30):
    headers = dict(headers or {})
    body = None
    if json_body is not None:
        body = json.dumps(json_body).encode()
        headers["Content-Type"] = "application/json"
    elif data is not None:
        body = urllib.parse.urlencode(data).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with (opener or urllib.request.build_opener()).open(req, timeout=timeout) as resp:
            return resp.status, resp.headers, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers, exc.read().decode("utf-8", "replace")


# --------------------------------------------------------------------------- admin API

class Admin:
    """Admin REST client using the bootstrap service client (client_credentials)."""

    def __init__(self):
        self.base = base_url()
        env = read_env(state_dir() / "secrets" / "keycloak.env")
        self.client_id = env["KC_BOOTSTRAP_ADMIN_CLIENT_ID"]
        self.client_secret = env["KC_BOOTSTRAP_ADMIN_CLIENT_SECRET"]
        self._token, self._expires = None, 0.0

    def token(self) -> str:
        if not self._token or time.time() > self._expires - 20:
            status, _, body = request("POST", f"{self.base}/realms/master/protocol/openid-connect/token",
                                      data={"grant_type": "client_credentials", "client_id": self.client_id,
                                            "client_secret": self.client_secret})
            if status != 200:
                raise HTTPError(status, body, "admin token")
            tok = json.loads(body)
            self._token, self._expires = tok["access_token"], time.time() + tok["expires_in"]
        return self._token

    def call(self, method, path, json_body=None, expect=(200, 201, 204)):
        url = f"{self.base}/admin/realms/{path.lstrip('/')}"
        status, headers, body = request(method, url, json_body=json_body,
                                        headers={"Authorization": f"Bearer {self.token()}"})
        if expect and status not in expect:
            raise HTTPError(status, body, f"{method} {url}")
        return status, headers, (json.loads(body) if body and body.lstrip()[:1] in "[{" else body)

    def get(self, path):
        return self.call("GET", path)[2]

    # users ---------------------------------------------------------------------------
    def find_user(self, username):
        users = self.get(f"{REALM}/users?username={urllib.parse.quote(username)}&exact=true")
        return users[0] if users else None

    def users_by_principal(self, principal_id):
        q = urllib.parse.quote(f"principal_id:{principal_id}")
        return self.get(f"{REALM}/users?q={q}&exact=true")

    def create_user(self, rep) -> str:
        status, headers, body = self.call("POST", f"{REALM}/users", rep, expect=None)
        if status != 201:
            raise HTTPError(status, body, "create user")
        return headers["Location"].rsplit("/", 1)[1]

    def set_password(self, user_id, password, temporary=False):
        self.call("PUT", f"{REALM}/users/{user_id}/reset-password",
                  {"type": "password", "value": password, "temporary": temporary})

    def client_uuid(self, client_id):
        return self.get(f"{REALM}/clients?clientId={client_id}")[0]["id"]

    def client_secret_of(self, client_id):
        return self.get(f"{REALM}/clients/{self.client_uuid(client_id)}/client-secret")["value"]

    def grant(self, user_id, client_id, roles):
        cid = self.client_uuid(client_id)
        reps = [self.get(f"{REALM}/clients/{cid}/roles/{r}") for r in roles]
        self.call("POST", f"{REALM}/users/{user_id}/role-mappings/clients/{cid}", reps)

    def user_client_roles(self, user_id, client_id):
        cid = self.client_uuid(client_id)
        return sorted(r["name"] for r in self.get(f"{REALM}/users/{user_id}/role-mappings/clients/{cid}"))

    def delete_user(self, user_id):
        self.call("DELETE", f"{REALM}/users/{user_id}", expect=(204, 404))


def new_principal_id() -> str:
    """32 lowercase hex from a CSPRNG (contract common.schema.json#/$defs/principal_id)."""
    return secrets.token_hex(16)


# --------------------------------------------------------------------------- browser

class _Forms(HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms, self._cur = [], None
        self.text, self.page_id, self._skip = [], None, 0

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in ("script", "style"):
            self._skip += 1
        elif tag == "body":
            self.page_id = a.get("data-page-id")
        elif tag == "form":
            self._cur = {"id": a.get("id"), "action": html.unescape(a.get("action") or ""), "fields": {}}
            self.forms.append(self._cur)
        elif tag == "input" and self._cur is not None and a.get("name") and "disabled" not in a:
            # Like a browser: disabled inputs are not submitted.
            self._cur["fields"][a["name"]] = a.get("value") or ""

    def handle_endtag(self, tag):
        if tag in ("script", "style"):
            self._skip = max(0, self._skip - 1)
        elif tag == "form":
            self._cur = None

    def handle_data(self, data):
        if data.strip() and not self._skip:
            self.text.append(" ".join(data.split()))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class LoginResult:
    """outcome: 'code' (redirected to the client with a code), 'redirect_error' (redirected to the
    client with an OAuth error), 'login_page' (the login form again), or 'page' (another page,
    e.g. an error or a required action; see page_id and the body for forms)."""

    def __init__(self, outcome, *, code=None, state=None, error=None, page_text="", location=None,
                 page_id=None, status=None, body=""):
        self.outcome, self.code, self.state = outcome, code, state
        self.error, self.page_text, self.location = error, page_text, location
        self.page_id, self.status, self.body = page_id, status, body

    def __repr__(self):
        return (f"LoginResult({self.outcome!r}, status={self.status}, page_id={self.page_id!r}, "
                f"error={self.error!r}, text={self.page_text[:160]!r})")


class _LoopbackSecurePolicy(http.cookiejar.DefaultCookiePolicy):
    """Browsers treat http://127.0.0.1 as a secure context and send Secure cookies to it
    (Keycloak marks its session cookies Secure). Python's jar does not; emulate browsers for
    loopback only."""

    def return_ok_secure(self, cookie, request):
        host = urllib.parse.urlparse(request.get_full_url()).hostname
        return host == "127.0.0.1" or super().return_ok_secure(cookie, request)


class Browser:
    """One user agent: its own cookie jar (Keycloak SSO session)."""

    def __init__(self):
        self.base = base_url()
        self.jar = http.cookiejar.CookieJar(policy=_LoopbackSecurePolicy())
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar), _NoRedirect)

    def _get(self, url):
        return request("GET", url, opener=self.opener)

    def _follow(self, status, headers, body, redirect_uri, limit=10):
        """Follow redirects inside Keycloak; stop at the client's redirect URI."""
        for _ in range(limit):
            if status in (301, 302, 303, 307, 308):
                loc = urllib.parse.urljoin(self.base, headers["Location"])
                if redirect_uri and loc.startswith(redirect_uri):
                    parts = urllib.parse.urlparse(loc)
                    q = urllib.parse.parse_qs(parts.query) or urllib.parse.parse_qs(parts.fragment)
                    if "code" in q:
                        return LoginResult("code", code=q["code"][0], state=q.get("state", [None])[0], location=loc)
                    return LoginResult("redirect_error", error=q.get("error", ["?"])[0],
                                       page_text=q.get("error_description", [""])[0], location=loc)
                if not loc.startswith(self.base + "/"):
                    raise RuntimeError(f"refusing to follow redirect off the identity service: {loc}")
                status, headers, body = self._get(loc)
                continue
            return status, headers, body
        raise RuntimeError("too many redirects")

    def authorize(self, client_id, *, pkce=True, method="S256", response_type="code", scope="openid",
                  extra=None):
        """Start an authorization request. Returns (LoginResult | page tuple, verifier, state, nonce)."""
        verifier = b64url(secrets.token_bytes(32))
        state, nonce = b64url(secrets.token_bytes(12)), b64url(secrets.token_bytes(12))
        params = {"client_id": client_id, "response_type": response_type, "scope": scope,
                  "redirect_uri": REDIRECTS[client_id], "state": state, "nonce": nonce}
        if pkce:
            params["code_challenge_method"] = method
            params["code_challenge"] = (b64url(hashlib.sha256(verifier.encode()).digest())
                                        if method == "S256" else verifier)
        params.update(extra or {})
        url = f"{self.base}/realms/{REALM}/protocol/openid-connect/auth?" + urllib.parse.urlencode(params)
        result = self._follow(*self._get(url), REDIRECTS[client_id])
        return result, verifier, state, nonce

    def submit_form(self, page_body, values, redirect_uri, form_id=None):
        parser = _Forms()
        parser.feed(page_body)
        forms = [f for f in parser.forms if form_id is None or f["id"] == form_id]
        if not forms:
            raise RuntimeError(f"no form {form_id!r} on page: {' '.join(parser.text)[:300]}")
        form = forms[0]
        fields = dict(form["fields"])
        fields.update(values)
        status, headers, body = request("POST", urllib.parse.urljoin(self.base, form["action"]), data=fields,
                                        opener=self.opener)
        return self._follow(status, headers, body, redirect_uri)

    def login(self, client_id, username, password, **kw):
        """Full login. Returns (LoginResult, verifier, state, nonce)."""
        result, verifier, state, nonce = self.authorize(client_id, **kw)
        if isinstance(result, LoginResult):  # SSO session or immediate error
            return result, verifier, state, nonce
        status, _, body = result
        if status != 200:
            return page_result(result), verifier, state, nonce
        out = self.submit_form(body, {"username": username, "password": password}, REDIRECTS[client_id],
                               form_id="kc-form-login")
        if isinstance(out, LoginResult):
            return out, verifier, state, nonce
        return page_result(out), verifier, state, nonce


def page_result(page) -> LoginResult:
    status, _, body = page
    parser = _Forms()
    parser.feed(body)
    text = " ".join(parser.text)
    form_ids = [f["id"] for f in parser.forms]
    outcome = "login_page" if "kc-form-login" in form_ids else "page"
    return LoginResult(outcome, page_text=text, page_id=parser.page_id, status=status, body=body)


def exchange_code(client_id, client_secret, code, verifier, *, include_verifier=True):
    data = {"grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECTS[client_id]}
    if include_verifier:
        data["code_verifier"] = verifier
    basic = base64.b64encode(f"{client_id}:{client_secret}".encode()).decode()
    status, _, body = request("POST", f"{base_url()}/realms/{REALM}/protocol/openid-connect/token", data=data,
                              headers={"Authorization": f"Basic {basic}"})
    return status, json.loads(body)


# --------------------------------------------------------------------------- JWT (RS256)

_SHA256_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")


class TokenInvalid(Exception):
    pass


def jwks():
    status, _, body = request("GET", f"{base_url()}/realms/{REALM}/protocol/openid-connect/certs")
    if status != 200:
        raise HTTPError(status, body, "jwks")
    return json.loads(body)["keys"]


def _rsa_verify(n: int, e: int, message: bytes, signature: bytes) -> bool:
    k = (n.bit_length() + 7) // 8
    if len(signature) != k:
        return False
    em = pow(int.from_bytes(signature, "big"), e, n).to_bytes(k, "big")
    digest = hashlib.sha256(message).digest()
    expected = b"\x00\x01" + b"\xff" * (k - 3 - len(_SHA256_PREFIX) - len(digest)) + b"\x00" + _SHA256_PREFIX + digest
    return secrets.compare_digest(em, expected)


def verify_jwt(token: str, *, keys, issuer: str, audience: str, nonce: str | None = None,
               now: float | None = None, leeway: int = 30) -> dict:
    """Validate like a relying party must. Raises TokenInvalid with the reason."""
    try:
        h64, p64, s64 = token.split(".")
        header, payload = json.loads(b64url_decode(h64)), json.loads(b64url_decode(p64))
        signature = b64url_decode(s64)
    except Exception as exc:  # noqa: BLE001
        raise TokenInvalid(f"malformed: {exc}") from None
    if header.get("alg") != "RS256":
        raise TokenInvalid(f"unexpected alg {header.get('alg')!r}")
    key = next((k for k in keys if k.get("kid") == header.get("kid") and k.get("kty") == "RSA"
                and k.get("use", "sig") == "sig"), None)
    if key is None:
        raise TokenInvalid("unknown kid")
    n = int.from_bytes(b64url_decode(key["n"]), "big")
    e = int.from_bytes(b64url_decode(key["e"]), "big")
    if not _rsa_verify(n, e, f"{h64}.{p64}".encode(), signature):
        raise TokenInvalid("bad signature")
    now = time.time() if now is None else now
    if payload.get("iss") != issuer:
        raise TokenInvalid(f"issuer {payload.get('iss')!r} != {issuer!r}")
    aud = payload.get("aud")
    auds = aud if isinstance(aud, list) else [aud]
    if audience not in auds:
        raise TokenInvalid(f"audience {aud!r} does not include {audience!r}")
    if isinstance(aud, list) and len(aud) > 1 and payload.get("azp") != audience:
        raise TokenInvalid("multiple audiences and azp is not this client")
    if not isinstance(payload.get("exp"), int) or now > payload["exp"] + leeway:
        raise TokenInvalid("expired")
    if not isinstance(payload.get("iat"), int) or payload["iat"] > now + leeway:
        raise TokenInvalid("issued in the future")
    if nonce is not None and payload.get("nonce") != nonce:
        raise TokenInvalid("nonce mismatch")
    return payload


def app_authorized(claims: dict, application: str) -> bool:
    """Relying-party authorization rule (contract application-access): require '<app>' role 'user'."""
    return "user" in claims.get("resource_access", {}).get(application, {}).get("roles", [])
