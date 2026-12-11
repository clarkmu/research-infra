"""Authorization metadata: the repository interface and its consistency model (RI-3b).

MongoDB ``research_storage`` is authoritative for authorization facts only (D-03): spaces
(immutable binding of a space id to its physical directory), projects with their embedded
memberships, share grants, the principal-status mirror (derived, bounded age) and the event
outbox. The filesystem stays authoritative for names, hierarchy and contents: nothing here
records a file inventory.

**Consistency without multi-document transactions.** The dev and acceptance MongoDB is a
standalone ``mongod`` (D-54), which has no multi-document transactions. The model is built
so that it does not need them (D-61):

* every authorization change is **one atomic single-document write** on its aggregate (a
  project with its members, or one share). Project membership is embedded in the project
  document, so "at least one owner", role changes and ``grants_version`` move together;
* membership changes use **compare-and-set** on ``grants_version`` (optimistic
  concurrency; bounded retries, then ``concurrent_change``);
* the events describing a change are written **in the same document write**, into its
  ``pending_events`` array (a transactional outbox embedded in the aggregate). A relay
  copies them into ``outbox`` (``_id`` = ``event_id``, so a repeated copy is a no-op) and
  then removes them from the aggregate. A crash between those steps re-copies, never
  loses and never duplicates an event;
* records spanning two documents are ordered so that the **later write is the commit
  point** and a partial result never grants anything: a project's space record is written
  before its project document (an orphan space record grants nothing; ``reconcile``
  reports it);
* writes use ``w=1, j=true`` (acknowledged only once journaled).

**References (RI-3c, D-71).** ``file_refs`` holds one document per *referenced* object
(created lazily when something needs a durable handle: a share, an attachment), never an
inventory of the filesystem. A reference binds a logical id to a physical identity (kernel
handle) inside one space, with the last location where that identity was verified. The
filesystem stays authoritative: the location is re-verified at every use and the record is
corrected (``cas_ref``, compare-and-set on ``version``) when the object was renamed or
moved; a reference whose object left its space or was replaced stops granting anything
before any share that depends on it is updated (the reference is the commit point).

Implementations: ``mongorepo.MongoRepository`` (pymongo, used by the service) and the
in-memory fake in ``tests/fake_repository.py`` (offline tests). Both raise
``StorageError("metadata_unavailable")`` when the database cannot be reached, so a decision
is never made without current metadata (fail closed).
"""
from __future__ import annotations

import base64
import ipaddress
import os
import re
import secrets
import stat
from datetime import datetime, timezone
from typing import Iterable, Protocol

SCHEMA_VERSION = 4  # deployment.schema_version once storage/mongodb/collections.json is applied
DATABASE = "research_storage"
USER = "ri_storage"
# Existing applications' databases and MongoDB's own: never used, whatever the configuration says.
REFUSED_DATABASES = frozenset({"spark_chat", "spark_chat_v2", "sparkchat", "sparkchat2", "sparkchat_v2", "spark-chat",
                               "jupyterhub", "lacv", "admin", "local", "config", "test"})
HOST_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{0,62}$")

HEX32 = re.compile(r"^[0-9a-f]{32}$")
SHARE_ID = re.compile(r"^s_[0-9a-f]{32}$")
REF_ID = re.compile(r"^f_[0-9a-f]{20}$")
EVENT_ID = re.compile(r"^e_[0-9a-f]{32}$")
B64URL = re.compile(r"^[A-Za-z0-9_-]*$")


class ConfigurationRefused(ValueError):
    pass


def check_target(host: str, port: int, database: str, user: str) -> None:
    """Refuse, before connecting, anything but this deployment's own database."""
    if database in REFUSED_DATABASES or database != DATABASE:
        raise ConfigurationRefused(f"database {database!r} refused: only {DATABASE} (never an application database)")
    if user != USER:
        raise ConfigurationRefused(f"user {user!r} refused: only {USER}")
    if not isinstance(host, str) or not HOST_RE.fullmatch(host) or host in ("localhost", "host.docker.internal",
                                                                             "gateway.docker.internal"):
        raise ConfigurationRefused("host refused: the deployment's MongoDB container on its internal network")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None and (address.is_loopback or address.is_unspecified):
        raise ConfigurationRefused("loopback MongoDB refused (the shared 127.0.0.1:27017 is never used)")
    if not 1 <= int(port) <= 65535:
        raise ConfigurationRefused("port")


def read_password(path: str) -> str:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o077:
            raise ConfigurationRefused("password file must be a regular file, mode 0600 or 0400")
        with os.fdopen(fd, "r", closefd=False) as stream:
            value = stream.read(4096).strip()
    finally:
        os.close(fd)
    if not value:
        raise ConfigurationRefused("empty password file")
    return value



def now() -> datetime:
    return datetime.now(timezone.utc)


def iso(value: datetime | None = None) -> str:
    """Contract timestamp (UTC, milliseconds, 'Z')."""
    value = value or now()
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{value.microsecond // 1000:03d}Z"


def parse_iso(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def new_hex32() -> str:
    return secrets.token_hex(16)


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def unb64(text: str) -> bytes:
    """Strict, canonical base64url (unpadded). ValueError otherwise."""
    if not isinstance(text, str) or not B64URL.fullmatch(text) or len(text) % 4 == 1:
        raise ValueError("invalid base64url")
    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if b64(raw) != text:
        raise ValueError("non-canonical base64url")
    return raw


def location_key(raw: bytes) -> str:
    """Prefix-preserving key of a location (hex of the raw bytes; '/' is ``2f``)."""
    return raw.hex()


def fs_path(raw: bytes) -> dict:
    out = {"raw": b64(raw)}
    try:
        out["text"] = raw.decode("utf-8")
    except UnicodeDecodeError:
        pass
    return out


class Repository(Protocol):
    """Every method either completes or raises StorageError (metadata_unavailable,
    operation_failed); none caches. Documents are contract-shaped dicts (``_id`` added)."""

    # deployment ----------------------------------------------------------------
    def deployment(self) -> dict | None: ...

    # spaces (immutable binding) -------------------------------------------------
    def get_space(self, space_id: str) -> dict | None: ...
    def insert_space(self, doc: dict) -> dict:
        """Insert; if a record exists, return it unchanged (never overwritten)."""

    # projects (memberships embedded) ---------------------------------------------
    def get_project(self, project_id: str) -> dict | None: ...
    def insert_project(self, doc: dict) -> tuple[dict, bool]:
        """Insert; on a duplicate id return (existing, False)."""
    def projects_for_member(self, principal_id: str) -> list[dict]: ...
    def cas_project(self, project_id: str, expected_version: int, set_fields: dict, unset: Iterable[str],
                    events: list[dict]) -> bool:
        """Atomically: if grants_version == expected_version, apply set/unset, increment
        grants_version, append events to pending_events. False if it did not match."""

    # shares -----------------------------------------------------------------------
    def get_share(self, share_id: str) -> dict | None: ...
    def insert_share(self, doc: dict) -> tuple[dict, bool]:
        """Insert an active share. If an active share for the same target path and
        recipient exists, return (existing, False)."""
    def active_shares_to(self, recipient: str, space_id: str) -> list[dict]: ...
    def shares_by_owner(self, owner: str) -> list[dict]: ...
    def shares_to(self, recipient: str) -> list[dict]: ...
    def transition_share(self, share_id: str, from_states: tuple[str, ...], set_fields: dict,
                         events: list[dict]) -> dict | None:
        """Atomically move a share out of one of ``from_states``; returns the new document,
        or None if the share was not in such a state."""
    def shares_for_ref(self, ref_id: str, states=("active", "suspended")) -> list[dict]: ...
    def legacy_pinned_shares(self) -> list[dict]: ...

    # references (RI-3c) ---------------------------------------------------------------
    def get_ref(self, ref_id: str) -> dict | None: ...
    def get_refs(self, ref_ids) -> dict[str, dict]: ...
    def insert_ref(self, doc: dict) -> tuple[dict | None, bool]:
        """Insert an active reference; (existing, False) when the object already has an
        active reference in that space; (None, False) on a ref id collision."""
    def cas_ref(self, ref_id: str, expected_version: int, set_fields: dict, events: list[dict],
                transition: dict | None = None, unset=()) -> dict | None:
        """Compare-and-set on ``version``; the new document or None."""
    def refs_at_or_below(self, space_id: str, location_key: str) -> list[dict]: ...
    def refs_page(self, after_id: str | None, limit: int, states=("active",)) -> list[dict]: ...

    # principal-status mirror ---------------------------------------------------------
    def get_status(self, principal_id: str) -> dict | None: ...
    def put_status(self, doc: dict) -> None: ...
    def delete_status(self, principal_id: str) -> bool: ...

    # outbox ------------------------------------------------------------------------
    def docs_with_pending(self, limit: int) -> list[tuple[str, str]]: ...
    def pending_events(self, collection: str, doc_id: str) -> list[dict]: ...
    def append_event(self, event: dict) -> bool:
        """Record an event in the outbox with the next sequence number. False if an event
        with that event_id is already recorded (idempotent)."""
    def pull_events(self, collection: str, doc_id: str, event_ids: list[str]) -> None: ...
    def events_after(self, seq: int, limit: int) -> list[dict]: ...
    def pending_summary(self) -> dict: ...
