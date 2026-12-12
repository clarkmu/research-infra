"""Relying-party authentication and authorization for research applications (single file, stdlib only).

Developed and tested in research-infra (RI-1b) against the synthetic clients; vendored into an
application only in an approved integration phase (INT-1, INT-2). Nothing here talks to the network:
the caller supplies the realm's signing keys (JWKS ``keys``), fetched and cached however it likes.

Authentication is not authorization. The identity service issues tokens to every authenticated
user for every client (decision D-34); the application decides whether that user may use it:

    rp = RelyingParty(issuer="https://id.example/realms/research", client_id="spark-chat")
    grant = rp.authorize_login(id_token, nonce=expected_nonce, keys=jwks_keys,
                               access_token=access_token)      # raises AccessDenied / TokenInvalid
    session.establish(principal_id=grant.principal_id, roles=grant.roles)

Only an ``ApplicationGrant`` returned by ``authorize_login`` or ``authorize_bearer`` may establish
an application session or serve an API request. A valid token without the application's ``user``
role raises ``AccessDenied``: that is an authorization decision, made by the application, and it
never reaches the identity service's brute-force counter.

Checks (contract ``token-claims`` and ``application-access``):
  * RS256 signature against a key of the realm with matching ``kid`` (no ``none``, no HMAC);
  * ``iss`` equal to the configured issuer; ``aud`` contains this client, and with several
    audiences ``azp`` must be this client; ``typ`` is ``ID`` (ID token) or ``Bearer`` (access token);
  * ``exp``, ``iat`` and ``nbf`` with bounded clock skew; ``nonce`` for ID tokens;
  * ``sub``, ``principal_id`` (32 lowercase hex) and ``preferred_username`` present;
  * role ``user`` in ``resource_access.<client_id>.roles``; ``admin`` is reported separately and
    is only meaningful together with ``user``;
  * with both tokens: the access token belongs to the same ``sub`` and ``principal_id``.

Single logout (DEP-1): ``verify_logout_token`` checks an OIDC Back-Channel Logout token that the
identity service POSTs to the application when a single sign-on session ends (logout in any
application, administrator logout, account disabled with session termination). The application
then ends its own sessions for that ``sid`` (or, without ``sid``, for that ``sub``). The grant
records ``sid`` so sessions can be found.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import time
from dataclasses import dataclass, field

__all__ = ["RelyingParty", "ApplicationGrant", "TokenInvalid", "AccessDenied", "verify_jwt",
           "verify_logout_token", "LogoutRequest", "app_authorized", "app_admin"]

BACKCHANNEL_LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout"

PRINCIPAL_ID = re.compile(r"^[0-9a-f]{32}$")
_SHA256_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")


class TokenInvalid(Exception):
    """The token is not acceptable (authentication failure). Do not establish a session."""


class AccessDenied(Exception):
    """The token is valid but the principal may not use this application (authorization)."""

    def __init__(self, message, *, principal_id=None, username=None):
        super().__init__(message)
        self.principal_id, self.username = principal_id, username


@dataclass(frozen=True)
class ApplicationGrant:
    """The only object from which an application may create a session or serve a request."""
    application: str
    principal_id: str
    sub: str
    username: str
    roles: tuple = field(default_factory=tuple)
    expires_at: int = 0
    sid: str = ""          # the identity service's single sign-on session id ('' when absent)

    @property
    def is_admin(self) -> bool:
        return "admin" in self.roles and "user" in self.roles


def _b64url_decode(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def _rsa_verify(n: int, e: int, message: bytes, signature: bytes) -> bool:
    k = (n.bit_length() + 7) // 8
    if len(signature) != k:
        return False
    em = pow(int.from_bytes(signature, "big"), e, n).to_bytes(k, "big")
    digest = hashlib.sha256(message).digest()
    expected = b"\x00\x01" + b"\xff" * (k - 3 - len(_SHA256_PREFIX) - len(digest)) + b"\x00" + _SHA256_PREFIX + digest
    return hmac.compare_digest(em, expected)


def _verify_signed(token: str, *, keys, issuer: str, audience: str) -> dict:
    """RS256 signature, issuer, audience and azp. Returns the payload or raises TokenInvalid."""
    try:
        h64, p64, s64 = token.split(".")
        header, payload = json.loads(_b64url_decode(h64)), json.loads(_b64url_decode(p64))
        signature = _b64url_decode(s64)
    except Exception as exc:  # noqa: BLE001
        raise TokenInvalid(f"malformed: {exc}") from None
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise TokenInvalid("malformed: header and payload must be objects")
    if header.get("alg") != "RS256":
        raise TokenInvalid(f"unexpected alg {header.get('alg')!r}")
    key = next((k for k in keys if k.get("kid") == header.get("kid") and k.get("kty") == "RSA"
                and k.get("use", "sig") == "sig"), None)
    if key is None:
        raise TokenInvalid("unknown kid")
    n = int.from_bytes(_b64url_decode(key["n"]), "big")
    e = int.from_bytes(_b64url_decode(key["e"]), "big")
    if not _rsa_verify(n, e, f"{h64}.{p64}".encode(), signature):
        raise TokenInvalid("bad signature")
    if payload.get("iss") != issuer:
        raise TokenInvalid(f"issuer {payload.get('iss')!r} != {issuer!r}")
    aud = payload.get("aud")
    auds = aud if isinstance(aud, list) else [aud]
    if audience not in auds:
        raise TokenInvalid(f"audience {aud!r} does not include {audience!r}")
    if isinstance(aud, list) and len(aud) > 1 and payload.get("azp") != audience:
        raise TokenInvalid("multiple audiences and azp is not this client")
    if "azp" in payload and payload["azp"] != audience:
        raise TokenInvalid(f"token was issued to {payload['azp']!r}, not this client")
    return payload


def verify_jwt(token: str, *, keys, issuer: str, audience: str, nonce: str | None = None,
               now: float | None = None, leeway: int = 30, typ: str | None = None) -> dict:
    """Verify signature and standard claims. Returns the payload or raises TokenInvalid."""
    payload = _verify_signed(token, keys=keys, issuer=issuer, audience=audience)
    now = time.time() if now is None else now
    if typ is not None and payload.get("typ") != typ:
        raise TokenInvalid(f"token type {payload.get('typ')!r}, expected {typ!r}")
    if not isinstance(payload.get("exp"), int) or now > payload["exp"] + leeway:
        raise TokenInvalid("expired")
    if not isinstance(payload.get("iat"), int) or payload["iat"] > now + leeway:
        raise TokenInvalid("issued in the future")
    if "nbf" in payload and (not isinstance(payload["nbf"], int) or payload["nbf"] > now + leeway):
        raise TokenInvalid("not yet valid")
    if nonce is not None and payload.get("nonce") != nonce:
        raise TokenInvalid("nonce mismatch")
    return payload


@dataclass(frozen=True)
class LogoutRequest:
    """A verified back-channel logout: end this application's sessions for ``sid`` (or ``sub``)."""
    sub: str
    sid: str
    jti: str
    issued_at: int


def verify_logout_token(token: str, *, keys, issuer: str, audience: str, now: float | None = None,
                        leeway: int = 30, max_age: int = 300) -> LogoutRequest:
    """OpenID Connect Back-Channel Logout 1.0, section 2.6: signature, ``iss``, ``aud``, ``iat`` not
    older than ``max_age`` (nor in the future), ``exp`` if present, the back-channel logout event,
    no ``nonce``, and ``sid`` or ``sub``. Raises TokenInvalid."""
    payload = _verify_signed(token, keys=keys, issuer=issuer, audience=audience)
    now = time.time() if now is None else now
    iat = payload.get("iat")
    if not isinstance(iat, int) or iat > now + leeway or iat < now - max_age - leeway:
        raise TokenInvalid("logout token iat missing, in the future or too old")
    if "exp" in payload and (not isinstance(payload["exp"], int) or now > payload["exp"] + leeway):
        raise TokenInvalid("logout token expired")
    events = payload.get("events")
    if not isinstance(events, dict) or not isinstance(events.get(BACKCHANNEL_LOGOUT_EVENT), dict):
        raise TokenInvalid("not a back-channel logout token")
    if "nonce" in payload:
        raise TokenInvalid("a logout token must not carry a nonce")
    if payload.get("typ") not in (None, "Logout", "logout+jwt"):
        raise TokenInvalid(f"token type {payload.get('typ')!r} is not a logout token")
    sub, sid = payload.get("sub") or "", payload.get("sid") or ""
    if not isinstance(sub, str) or not isinstance(sid, str) or not (sub or sid):
        raise TokenInvalid("logout token names neither sid nor sub")
    jti = payload.get("jti")
    if not isinstance(jti, str) or not jti:
        raise TokenInvalid("logout token without jti")
    return LogoutRequest(sub=sub, sid=sid, jti=jti, issued_at=iat)


def _roles(claims: dict, application: str) -> list:
    roles = claims.get("resource_access", {}).get(application, {}).get("roles", [])
    return [r for r in roles if isinstance(r, str)] if isinstance(roles, list) else []


def app_authorized(claims: dict, application: str) -> bool:
    """Contract application-access: the application requires its own 'user' role."""
    return "user" in _roles(claims, application)


def app_admin(claims: dict, application: str) -> bool:
    """Application administrator: 'admin' together with 'user' (admin alone grants nothing)."""
    roles = _roles(claims, application)
    return "user" in roles and "admin" in roles


class RelyingParty:
    def __init__(self, *, issuer: str, client_id: str, leeway: int = 30):
        if not issuer or not client_id:
            raise ValueError("issuer and client_id are required")
        self.issuer, self.client_id, self.leeway = issuer, client_id, leeway

    def _identity(self, claims: dict) -> tuple[str, str, str]:
        sub, pid, username = claims.get("sub"), claims.get("principal_id"), claims.get("preferred_username")
        if not isinstance(sub, str) or not sub:
            raise TokenInvalid("missing sub")
        if not isinstance(pid, str) or not PRINCIPAL_ID.match(pid):
            raise TokenInvalid("missing or malformed principal_id")
        if not isinstance(username, str) or not username:
            raise TokenInvalid("missing preferred_username")
        return sub, pid, username

    def _grant(self, claims: dict, require_admin: bool) -> ApplicationGrant:
        sub, pid, username = self._identity(claims)
        roles = _roles(claims, self.client_id)
        if "user" not in roles:
            raise AccessDenied(f"principal is not authorized to use {self.client_id}", principal_id=pid,
                               username=username)
        if require_admin and "admin" not in roles:
            raise AccessDenied(f"principal is not an administrator of {self.client_id}", principal_id=pid,
                               username=username)
        sid = claims.get("sid") if isinstance(claims.get("sid"), str) else ""
        return ApplicationGrant(self.client_id, pid, sub, username, tuple(sorted(set(roles))), claims["exp"], sid)

    def authorize_login(self, id_token: str, *, nonce: str, keys, access_token: str | None = None,
                        require_admin: bool = False, now: float | None = None) -> ApplicationGrant:
        """After the code exchange: validate the ID token (and the access token, if given), then
        require this application's 'user' role. Raises TokenInvalid or AccessDenied."""
        if not nonce:
            raise TokenInvalid("a nonce is required for login")
        claims = verify_jwt(id_token, keys=keys, issuer=self.issuer, audience=self.client_id, nonce=nonce,
                            now=now, leeway=self.leeway, typ="ID")
        if access_token is not None:
            access = verify_jwt(access_token, keys=keys, issuer=self.issuer, audience=self.client_id, now=now,
                                leeway=self.leeway, typ="Bearer")
            if (access.get("sub"), access.get("principal_id")) != (claims.get("sub"), claims.get("principal_id")):
                raise TokenInvalid("access token belongs to another principal")
        return self._grant(claims, require_admin)

    def authorize_bearer(self, access_token: str, *, keys, require_admin: bool = False,
                         now: float | None = None) -> ApplicationGrant:
        """For an API request carrying this application's access token."""
        claims = verify_jwt(access_token, keys=keys, issuer=self.issuer, audience=self.client_id, now=now,
                            leeway=self.leeway, typ="Bearer")
        return self._grant(claims, require_admin)

    def logout_request(self, logout_token: str, *, keys, now: float | None = None) -> LogoutRequest:
        """Back-channel logout token addressed to this client (``verify_logout_token``)."""
        return verify_logout_token(logout_token, keys=keys, issuer=self.issuer, audience=self.client_id, now=now,
                                   leeway=self.leeway)
