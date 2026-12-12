"""Principal-status verification for delegated access (RI-3b, contract principal-status).

The identity service is the authority for whether a principal exists, is active and may use
an application. The storage service keeps a **mirror** (collection ``principal_status``) with
a bounded age and verifies every delegated request against it:

* a fresh mirror entry (``now - fetched_at <= max_age``) is used as is;
* otherwise the entry is refreshed from the source first;
* **unknown** principals (the source has no record) are refused: ``principal_not_active``;
* **disabled** principals are refused: ``principal_not_active``;
* a principal whose status **cannot be refreshed** in time (source unavailable or
  unreadable) is refused: ``principal_status_unavailable`` (fail closed; retryable);
* when the calling service is bound to an application, the principal must hold that
  application's ``user`` role in the mirror: ``application_not_permitted`` otherwise.

Service authentication never bypasses this: a valid service token proves only who the
calling service is.

**Sources.** ``SyntheticSource`` (RI-3b, development and acceptance only) reads a registry
file of synthetic principals that the operator edits with ``ri-storage principal``; mirror
entries record ``source: synthetic``. ``KeycloakSource`` (RI-4/5, for real application users)
reads the identity service through a dedicated read-only service account
(``research-storage-status``: realm-management ``query-users`` and ``view-users`` only): the
account carrying the immutable ``principal_id`` attribute, ``enabled`` as the status, and the
directly assigned client roles as application access (an application id is the Keycloak
``clientId``). Mirror entries record ``source: identity-service``. Two accounts with one
``principal_id``, or any unexpected answer, fail closed (``SourceUnavailable``).

**People directory (INT-2).** Both sources also answer ``people(...)``: the eligible principals
(active, with some application's ``user`` role) as ``{principal_id, username, display_name}``,
so applications can find sharing recipients and project members who never signed in to them,
and mount plans can name shared folders by their owner's username. Nothing else is exposed
(no e-mail, roles, account type or Keycloak ids). ``Directory`` caches names for mount plans.
"""
from __future__ import annotations

import json
import os
import re
import stat
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from typing import Callable

from .errors import StorageError
from .metadata import HEX32, iso, now, parse_iso

APP_RE = re.compile(r"^[a-z][a-z0-9-]{1,31}$")
ROLE_RE = re.compile(r"^[a-z][a-z0-9_-]*$")
DEFAULT_MAX_AGE = 60
USERNAME_RE = re.compile(r"^[a-z][a-z0-9._-]{1,31}$")
NAME_MAX = 100
DIRECTORY_MAX = 50


def _person(pid: str, username, first=None, last=None) -> dict | None:
    """A directory entry, or None when the identity is not presentable."""
    if not HEX32.fullmatch(pid or "") or not isinstance(username, str) or not USERNAME_RE.fullmatch(username):
        return None
    name = " ".join(p.strip() for p in (first, last) if isinstance(p, str) and p.strip())[:NAME_MAX]
    return {"principal_id": pid, "username": username, "display_name": name or username}


def _eligible(record: dict | None) -> bool:
    return bool(record and record.get("status") == "active"
                and any("user" in roles for roles in (record.get("applications") or {}).values()))


class SourceUnavailable(Exception):
    pass


def validate_registry(document) -> dict:
    """{"version": 1, "principals": {pid: {"status", "applications"}}}; ValueError otherwise."""
    if not isinstance(document, dict) or document.get("version") != 1 or set(document) != {"version", "principals"}:
        raise ValueError("registry must be {version: 1, principals: {...}}")
    principals = document["principals"]
    if not isinstance(principals, dict):
        raise ValueError("principals must be an object")
    for pid, record in principals.items():
        if not HEX32.fullmatch(pid):
            raise ValueError("principal ids are 32 lowercase hex")
        if not isinstance(record, dict) or not set(record) <= {"status", "applications", "note", "username", "name"}:
            raise ValueError(f"{pid}: unexpected fields")
        if record.get("status") not in ("active", "disabled"):
            raise ValueError(f"{pid}: status must be active or disabled")
        apps = record.get("applications", {})
        if not isinstance(apps, dict) or not all(
                APP_RE.fullmatch(a) and isinstance(r, list) and all(isinstance(x, str) and ROLE_RE.fullmatch(x) for x in r)
                for a, r in apps.items()):
            raise ValueError(f"{pid}: invalid applications")
        if "username" in record and not (isinstance(record["username"], str) and USERNAME_RE.fullmatch(record["username"])):
            raise ValueError(f"{pid}: invalid username")
    return principals


class SyntheticSource:
    """Development and acceptance only: a JSON registry of synthetic principals. Read on
    every refresh; any read, permission or format problem is ``SourceUnavailable``."""

    kind = "synthetic"

    def __init__(self, path: str):
        self.path = path

    def _read(self) -> dict:
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o022 or st.st_size > (4 << 20):
                    raise SourceUnavailable("registry_unsafe")
                with os.fdopen(fd, "rb", closefd=False) as stream:
                    principals = validate_registry(json.loads(stream.read()))
            finally:
                os.close(fd)
        except SourceUnavailable:
            raise
        except (OSError, ValueError) as exc:
            raise SourceUnavailable(type(exc).__name__) from None
        return principals

    def fetch(self, principal_id: str) -> dict | None:
        record = self._read().get(principal_id)
        if record is None:
            return None
        return {"status": record["status"], "applications": record.get("applications", {})}

    def people(self, *, query: str | None = None, username: str | None = None,
               principal_ids=None, limit: int = DIRECTORY_MAX) -> list[dict]:
        out = []
        for pid, record in sorted(self._read().items(), key=lambda kv: kv[1].get("username") or kv[0]):
            if not _eligible(record) or "username" not in record:
                continue
            if principal_ids is not None and pid not in principal_ids:
                continue
            if username is not None and record["username"] != username:
                continue
            if query and query not in record["username"]:
                continue
            person = _person(pid, record["username"], record.get("name"))
            if person:
                out.append(person)
            if len(out) >= limit:
                break
        return out

    def check(self) -> str | None:
        """Health: None when readable, else a content-free reason."""
        try:
            self.fetch("0" * 32)
            return None
        except SourceUnavailable as exc:
            return str(exc) or "unavailable"


class KeycloakSource:
    """Principal status from the identity service (Keycloak admin REST, read only).

    ``url`` is the Keycloak base URL reachable from the service (no trailing slash), ``secret``
    the service account's client secret. One token is cached until shortly before it expires.
    ``opener`` is injectable for offline tests."""

    kind = "identity-service"

    def __init__(self, url: str, realm: str, client_id: str, secret: str, *, timeout: float = 5.0, opener=None):
        if not re.fullmatch(r"https?://[A-Za-z0-9.:\[\]_-]+(/[A-Za-z0-9._~/-]*)?", url or "") or url.endswith("/"):
            raise ValueError("keycloak url")
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", realm or "") or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", client_id or ""):
            raise ValueError("keycloak realm or client id")
        if not secret:
            raise ValueError("keycloak client secret")
        self.url, self.realm, self.client_id, self._secret = url, realm, client_id, secret
        self.timeout = timeout
        self._open = opener or urllib.request.urlopen
        self._token, self._token_until = None, 0.0
        self._lock = threading.Lock()

    def _request(self, method: str, url: str, *, data: dict | None = None, token: str | None = None):
        body = urllib.parse.urlencode(data).encode() if data is not None else None
        req = urllib.request.Request(url, data=body, method=method)
        if body is not None:
            req.add_header("Content-Type", "application/x-www-form-urlencoded")
        if token:
            req.add_header("Authorization", f"Bearer {token}")
        req.add_header("Accept", "application/json")
        try:
            with self._open(req, timeout=self.timeout) as resp:
                if resp.status != 200:
                    raise SourceUnavailable(f"http_{resp.status}")
                return json.loads(resp.read(4 << 20))
        except urllib.error.HTTPError as exc:
            raise SourceUnavailable(f"http_{exc.code}") from None
        except (OSError, ValueError) as exc:
            raise SourceUnavailable(type(exc).__name__) from None

    def _bearer(self) -> str:
        with self._lock:
            if self._token and time.monotonic() < self._token_until:
                return self._token
            doc = self._request("POST", f"{self.url}/realms/{self.realm}/protocol/openid-connect/token",
                                data={"grant_type": "client_credentials", "client_id": self.client_id,
                                      "client_secret": self._secret})
            if not isinstance(doc, dict) or not isinstance(doc.get("access_token"), str):
                raise SourceUnavailable("token_response")
            self._token = doc["access_token"]
            self._token_until = time.monotonic() + max(5, int(doc.get("expires_in", 60)) - 30)
            return self._token

    def fetch(self, principal_id: str) -> dict | None:
        if not HEX32.fullmatch(principal_id or ""):
            return None
        admin = f"{self.url}/admin/realms/{self.realm}"
        token = self._bearer()
        query = urllib.parse.urlencode({"q": f"principal_id:{principal_id}", "exact": "true",
                                        "briefRepresentation": "false", "max": "3"})
        users = self._request("GET", f"{admin}/users?{query}", token=token)
        if not isinstance(users, list):
            raise SourceUnavailable("users_response")
        users = [u for u in users if isinstance(u, dict)
                 and (u.get("attributes") or {}).get("principal_id") == [principal_id]]
        if not users:
            return None
        if len(users) > 1:
            raise SourceUnavailable("duplicate_principal_id")
        user = users[0]
        if not isinstance(user.get("id"), str) or not re.fullmatch(r"[0-9a-f-]{36}", user["id"]):
            raise SourceUnavailable("user_id")
        applications = self._applications(admin, token, user["id"])
        return {"status": "active" if user.get("enabled") is True else "disabled", "applications": applications}

    def _applications(self, admin: str, token: str, user_id: str) -> dict:
        mappings = self._request("GET", f"{admin}/users/{user_id}/role-mappings", token=token)
        applications = {}
        for client, mapping in ((mappings or {}).get("clientMappings") or {}).items():
            if not APP_RE.fullmatch(client):
                continue
            roles = sorted({r.get("name") for r in mapping.get("mappings", []) if isinstance(r, dict)
                            and isinstance(r.get("name"), str) and ROLE_RE.fullmatch(r["name"])})
            if roles:
                applications[client] = roles
        return applications

    def people(self, *, query: str | None = None, username: str | None = None,
               principal_ids=None, limit: int = DIRECTORY_MAX) -> list[dict]:
        """Eligible principals (enabled, holding some application's ``user`` role). ``query``
        matches a substring of the username only (never e-mail or names); ``username`` is exact;
        ``principal_ids`` looks up known principals. At most ``limit`` entries."""
        admin = f"{self.url}/admin/realms/{self.realm}"
        token = self._bearer()
        if principal_ids is not None:
            users = []
            for pid in sorted(set(principal_ids))[:DIRECTORY_MAX]:
                if HEX32.fullmatch(pid or ""):
                    users += self._request("GET", f"{admin}/users?" + urllib.parse.urlencode(
                        {"q": f"principal_id:{pid}", "exact": "true", "briefRepresentation": "false", "max": "3"}),
                        token=token) or []
        elif username is not None:
            users = self._request("GET", f"{admin}/users?" + urllib.parse.urlencode(
                {"username": username, "exact": "true", "briefRepresentation": "false", "max": "2"}), token=token)
        else:
            params = {"briefRepresentation": "false", "enabled": "true", "max": str(min(200, limit * 4))}
            if query:
                params["username"] = query
            users = self._request("GET", f"{admin}/users?" + urllib.parse.urlencode(params), token=token)
        if not isinstance(users, list):
            raise SourceUnavailable("users_response")
        out, seen = [], set()
        for user in sorted((u for u in users if isinstance(u, dict)), key=lambda u: str(u.get("username"))):
            pids = (user.get("attributes") or {}).get("principal_id")
            if not (isinstance(pids, list) and len(pids) == 1) or user.get("enabled") is not True:
                continue
            pid = pids[0]
            if pid in seen or not isinstance(user.get("id"), str) or not re.fullmatch(r"[0-9a-f-]{36}", user["id"]):
                continue
            if username is not None and user.get("username") != username:
                continue
            if principal_ids is not None and pid not in principal_ids:
                continue
            record = {"status": "active", "applications": self._applications(admin, token, user["id"])}
            person = _person(pid, user.get("username"), user.get("firstName"), user.get("lastName"))
            if person and _eligible(record):
                seen.add(pid)
                out.append(person)
            if len(out) >= limit:
                break
        return out

    def check(self) -> str | None:
        try:
            self._bearer()
            return None
        except SourceUnavailable as exc:
            return str(exc) or "unavailable"


def read_secret_file(path: str) -> str:
    """A 0600 file holding one secret (or KEY=value lines; the first value is used)."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o077 or st.st_size > 4096:
            raise ValueError("secret file must be a regular file, mode 0600 or stricter")
        text = os.read(fd, 4096).decode()
    finally:
        os.close(fd)
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            return line.split("=", 1)[1].strip() if "=" in line else line
    raise ValueError("secret file is empty")


class StatusVerifier:
    def __init__(self, repo, source, max_age: int = DEFAULT_MAX_AGE, clock: Callable[[], datetime] = now):
        if not 1 <= max_age <= 3600:
            raise ValueError("max_age must be 1..3600 seconds")
        self.repo, self.source, self.max_age, self.clock = repo, source, max_age, clock

    def _fresh(self, doc: dict) -> bool:
        age = (self.clock() - parse_iso(doc["fetched_at"])).total_seconds()
        return -5 <= age <= min(self.max_age, doc.get("max_age_seconds", self.max_age))

    def current(self, principal_id: str) -> dict:
        """The verified mirror entry of an **active** principal, refreshed if stale."""
        if not isinstance(principal_id, str) or not HEX32.fullmatch(principal_id):
            raise StorageError("invalid_request", "principal_id")
        doc = self.repo.get_status(principal_id)
        if doc is None or not self._fresh(doc):
            try:
                record = self.source.fetch(principal_id)
            except SourceUnavailable as exc:
                raise StorageError("principal_status_unavailable", f"source:{exc}") from None
            if record is None:
                if doc is not None:
                    self.repo.delete_status(principal_id)
                raise StorageError("principal_not_active", "unknown")
            doc = {"principal_id": principal_id, "status": record["status"],
                   "applications": record.get("applications", {}), "fetched_at": iso(self.clock()),
                   "max_age_seconds": self.max_age, "source": self.source.kind}
            self.repo.put_status(doc)
        if doc["status"] != "active":
            raise StorageError("principal_not_active", doc["status"])
        return doc

    def verify_actor(self, principal_id: str, caller):
        from .authz import Actor
        doc = self.current(principal_id)
        if caller.application is not None and "user" not in doc.get("applications", {}).get(caller.application, []):
            raise StorageError("application_not_permitted", caller.application)
        return Actor(principal_id, caller, doc)

    def is_active(self, principal_id: str) -> bool:
        """For share owners: fails closed (False) for unknown, disabled or unverifiable.
        Metadata unavailability still propagates (the whole request fails)."""
        try:
            self.current(principal_id)
            return True
        except StorageError as exc:
            if exc.code == "metadata_unavailable":
                raise
            return False

    def require_eligible(self, principal_id: str) -> dict:
        """New access (a share recipient, a new project member) only for active principals."""
        try:
            return self.current(principal_id)
        except StorageError as exc:
            if exc.code in ("principal_not_active",):
                raise StorageError("recipient_not_eligible", exc.reason) from None
            raise

    def invalidate(self, principal_id: str) -> bool:
        if not HEX32.fullmatch(principal_id or ""):
            raise StorageError("invalid_request", "principal_id")
        return self.repo.delete_status(principal_id)


class Directory:
    """Usernames for presentation (mount-plan folder names), cached per principal for ``ttl``
    seconds. The last known name is kept while the source is unavailable, so a short identity
    outage does not rename (and so remount) shared folders; an unknown name is None."""

    def __init__(self, source, ttl: float = 300.0, clock: Callable[[], float] = time.monotonic):
        self.source, self.ttl, self.clock = source, ttl, clock
        self._names: dict[str, tuple[float, str | None]] = {}
        self._lock = threading.Lock()

    def usernames(self, principal_ids) -> dict:
        now_ = self.clock()
        with self._lock:
            due = sorted({p for p in principal_ids if p not in self._names or now_ - self._names[p][0] > self.ttl})
        if due and self.source is not None and hasattr(self.source, "people"):
            try:
                found = {}
                for i in range(0, len(due), DIRECTORY_MAX):
                    found.update({p["principal_id"]: p["username"] for p in self.source.people(
                        principal_ids=set(due[i:i + DIRECTORY_MAX]), limit=DIRECTORY_MAX)})
                with self._lock:
                    for pid in due:
                        self._names[pid] = (now_, found.get(pid))
            except SourceUnavailable:
                pass
        with self._lock:
            return {p: (self._names.get(p) or (0, None))[1] for p in principal_ids}
