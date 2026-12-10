"""Service authentication for the storage API (RI-3b, D-05, D-62).

A calling service is identified by **two independent facts**, both required on every
request:

1. a bearer token issued to that client (random 256-bit, ``ri_`` prefix), of which the
   service stores only the SHA-256 digest and compares in constant time;
2. the uid of the Unix-socket peer, read by the server from the kernel with ``SO_PEERCRED``
   when the connection is accepted (``server.PeerCredProtocol``), never from a header. The
   uid must be one the client entry allows.

A connection from a uid that no client is registered for is closed before any byte is
read (the service's own uid may only reach ``/v1/health`` and ``/v1/ready``).

The client registry (``clients.json``, operator-managed by ``ri-storage api client``) maps a
client to its application, its capabilities and its peer uids:

* ``act_for_principals``: may assert ``X-Research-Principal`` (trusted subsystem); requires an
  ``application``, and the principal must hold that application's ``user`` role;
* ``admin``: principal-status invalidation (the disable hook);
* ``read_events``: outbox polling;
* ``read_mount_plans``, ``publish_generated``: reserved for RI-4 and RI-6 (no route yet).

Capabilities are permissions of the *service*; they never stand in for a principal's own
authorization, which ``authz.access`` decides for every delegated operation.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import threading
from dataclasses import dataclass

from .authz import Caller
from .errors import StorageError
from .metadata import now, parse_iso

CAPABILITIES = frozenset({"act_for_principals", "admin", "read_events", "read_mount_plans", "publish_generated"})
CLIENT_ID = re.compile(r"^[a-z][a-z0-9-]{2,40}$")
APPLICATION = re.compile(r"^[a-z][a-z0-9-]{1,31}$")
TOKEN = re.compile(r"^ri_[A-Za-z0-9_-]{43}$")
DIGEST = re.compile(r"^[0-9a-f]{64}$")


def new_token() -> str:
    return "ri_" + secrets.token_urlsafe(32)


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


@dataclass(frozen=True)
class Client:
    client_id: str
    application: str | None
    token_sha256: str
    peer_uids: frozenset
    capabilities: frozenset
    status: str
    expires_at: str | None


def parse_registry(document, *, environment: str, data_uid: int) -> list[Client]:
    if not isinstance(document, dict) or document.get("version") != 1 or set(document) != {"version", "clients"}:
        raise ValueError("registry must be {version: 1, clients: [...]}")
    clients, ids, digests = [], set(), set()
    for entry in document["clients"]:
        allowed = {"client_id", "application", "token_sha256", "peer_uids", "capabilities", "status", "expires_at",
                   "created_at", "note"}
        if not isinstance(entry, dict) or not set(entry) <= allowed:
            raise ValueError("client entry has unexpected fields")
        cid = entry.get("client_id")
        if not isinstance(cid, str) or not CLIENT_ID.fullmatch(cid) or cid in ids:
            raise ValueError("client_id invalid or duplicated")
        app = entry.get("application")
        if app is not None and (not isinstance(app, str) or not APPLICATION.fullmatch(app)):
            raise ValueError(f"{cid}: application invalid")
        digest = entry.get("token_sha256")
        if not isinstance(digest, str) or not DIGEST.fullmatch(digest) or digest in digests:
            raise ValueError(f"{cid}: token_sha256 invalid or duplicated")
        uids = entry.get("peer_uids")
        if not isinstance(uids, list) or not uids or not all(type(u) is int and u >= 0 for u in uids):
            raise ValueError(f"{cid}: peer_uids must be a non-empty list of uids")
        caps = entry.get("capabilities")
        if not isinstance(caps, list) or not set(caps) <= CAPABILITIES:
            raise ValueError(f"{cid}: unknown capability")
        if "act_for_principals" in caps and app is None:
            raise ValueError(f"{cid}: act_for_principals requires an application")
        if environment == "production" and data_uid in uids:
            # Research containers run as the data uid: it can never identify a client.
            raise ValueError(f"{cid}: the data uid cannot be a client peer uid in production")
        status = entry.get("status", "active")
        if status not in ("active", "disabled"):
            raise ValueError(f"{cid}: status must be active or disabled")
        expires = entry.get("expires_at")
        if expires is not None:
            parse_iso(expires)
        ids.add(cid)
        digests.add(digest)
        clients.append(Client(cid, app, digest, frozenset(uids), frozenset(caps), status, expires))
    return clients


class ClientRegistry:
    """Loaded from a file the service may read but not write; reloaded when it changes
    (rotation and disabling take effect without a restart)."""

    def __init__(self, path: str, *, environment: str, data_uid: int):
        self.path, self.environment, self.data_uid = path, environment, data_uid
        self._lock = threading.Lock()
        self._signature = None
        self._clients: list[Client] = []
        self.reload()

    def _read(self):
        fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o077 or st.st_uid not in (os.geteuid(), 0):
                raise ValueError("client registry must be a regular file, mode 0600 or 0400, owned by the service")
            with os.fdopen(fd, "rb", closefd=False) as stream:
                data = stream.read(1 << 20)
            return (st.st_ino, st.st_mtime_ns, st.st_size), json.loads(data)
        finally:
            os.close(fd)

    def reload(self) -> None:
        signature, document = self._read()
        clients = parse_registry(document, environment=self.environment, data_uid=self.data_uid)
        with self._lock:
            self._signature, self._clients = signature, clients

    def refresh(self) -> None:
        """Cheap per-request check; a registry that became unreadable or invalid keeps
        nobody authenticated (fail closed)."""
        try:
            st = os.stat(self.path, follow_symlinks=False)
            if (st.st_ino, st.st_mtime_ns, st.st_size) != self._signature:
                self.reload()
        except (OSError, ValueError):
            with self._lock:
                self._clients, self._signature = [], None

    def peer_uids(self) -> frozenset:
        with self._lock:
            return frozenset().union(*(c.peer_uids for c in self._clients if c.status == "active")) \
                if self._clients else frozenset()

    def authenticate(self, authorization: str | None, peer_uid: int | None) -> Caller:
        self.refresh()
        if not authorization or not authorization.startswith("Bearer ") or peer_uid is None:
            raise StorageError("unauthenticated", "missing")
        token = authorization[len("Bearer "):].strip()
        if not TOKEN.fullmatch(token):
            raise StorageError("unauthenticated", "malformed")
        digest = token_digest(token)
        match = None
        with self._lock:
            for client in self._clients:  # every entry compared: no early exit on a match
                if hmac.compare_digest(client.token_sha256, digest):
                    match = client
        if match is None or match.status != "active":
            raise StorageError("unauthenticated", "unknown_or_disabled")
        if peer_uid not in match.peer_uids:
            raise StorageError("unauthenticated", "peer_uid_mismatch")
        if match.expires_at is not None and now() >= parse_iso(match.expires_at):
            raise StorageError("credentials_expired", match.client_id)
        return Caller(match.client_id, match.application, match.capabilities, peer_uid)
