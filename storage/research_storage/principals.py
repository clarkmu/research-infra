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

**Source in RI-3b: synthetic.** ``SyntheticSource`` reads a registry file of synthetic
principals that the operator edits with ``ri-storage principal``; mirror entries record
``source: synthetic``. The Keycloak-backed source (a read-only ``view-users`` service
account, the disable hook from research-admin) needs a change to the identity deployment
and is part of the combined identity/storage acceptance in RI-8.
"""
from __future__ import annotations

import json
import os
import re
import stat
from datetime import datetime
from typing import Callable

from .errors import StorageError
from .metadata import HEX32, iso, now, parse_iso

APP_RE = re.compile(r"^[a-z][a-z0-9-]{1,31}$")
ROLE_RE = re.compile(r"^[a-z][a-z0-9_-]*$")
DEFAULT_MAX_AGE = 60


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
        if not isinstance(record, dict) or not set(record) <= {"status", "applications", "note"}:
            raise ValueError(f"{pid}: unexpected fields")
        if record.get("status") not in ("active", "disabled"):
            raise ValueError(f"{pid}: status must be active or disabled")
        apps = record.get("applications", {})
        if not isinstance(apps, dict) or not all(
                APP_RE.fullmatch(a) and isinstance(r, list) and all(isinstance(x, str) and ROLE_RE.fullmatch(x) for x in r)
                for a, r in apps.items()):
            raise ValueError(f"{pid}: invalid applications")
    return principals


class SyntheticSource:
    """Development and acceptance only: a JSON registry of synthetic principals. Read on
    every refresh; any read, permission or format problem is ``SourceUnavailable``."""

    kind = "synthetic"

    def __init__(self, path: str):
        self.path = path

    def fetch(self, principal_id: str) -> dict | None:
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
        record = principals.get(principal_id)
        if record is None:
            return None
        return {"status": record["status"], "applications": record.get("applications", {})}

    def check(self) -> str | None:
        """Health: None when readable, else a content-free reason."""
        try:
            self.fetch("0" * 32)
            return None
        except SourceUnavailable as exc:
            return str(exc) or "unavailable"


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
