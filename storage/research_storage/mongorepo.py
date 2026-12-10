"""MongoDB repository for authorization metadata (RI-3b; see ``metadata`` for the model).

Connection rules (``connect``), enforced before any connection is attempted:

* database ``research_storage`` only; the existing applications' database names
  (``spark_chat``, ``spark_chat_v2``, ``sparkchat``, ...) and MongoDB's system databases are
  refused, as is any other name;
* user ``ri_storage`` only (the least-privilege user ``configure.js`` creates), password
  from a 0600/0400 file, never from the environment or a URI;
* host: the deployment's own MongoDB container on the internal Compose network; loopback
  and host-gateway addresses (where the shared, unauthenticated ``127.0.0.1:27017`` lives)
  are refused;
* short, bounded timeouts: an unreachable database fails a request in about two seconds
  with ``metadata_unavailable`` (retryable), never hangs and never retries in a loop;
* ``w=1, j=true``: a change is acknowledged only once it is in the journal.

``verify_schema`` checks, read-only, that ``configure.js`` applied this release's
collections, validators and indexes (the service never alters them: ``readWrite`` cannot).
"""
from __future__ import annotations

import json
import threading
from pathlib import Path

import pymongo
from pymongo import ReturnDocument
from pymongo.errors import (AutoReconnect, ConnectionFailure, DuplicateKeyError, NetworkTimeout, OperationFailure,
                            PyMongoError, ServerSelectionTimeoutError)
from pymongo.write_concern import WriteConcern

from .errors import StorageError
from .metadata import (DATABASE, REFUSED_DATABASES, SCHEMA_VERSION, USER, ConfigurationRefused,  # noqa: F401
                       check_target, iso, now, parse_iso, read_password)

COLLECTIONS_FILE = Path(__file__).resolve().parents[1] / "mongodb" / "collections.json"
PENDING_COLLECTIONS = ("projects", "shares")


def _unavailable(exc: BaseException) -> StorageError:
    return StorageError("metadata_unavailable", f"database:{type(exc).__name__}")


def _guard(fn):
    def wrapper(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except StorageError:
            raise
        except (ServerSelectionTimeoutError, AutoReconnect, NetworkTimeout, ConnectionFailure) as exc:
            raise _unavailable(exc) from None
        except OperationFailure as exc:
            raise StorageError("operation_failed", f"database_operation:{exc.code}") from None
        except PyMongoError as exc:
            raise StorageError("operation_failed", f"database:{type(exc).__name__}") from None
    wrapper.__name__ = fn.__name__
    wrapper.__doc__ = fn.__doc__
    return wrapper


def connect(host: str, port: int, database: str, user: str, password_file: str, *,
            timeout_ms: int = 2000) -> "MongoRepository":
    check_target(host, port, database, user)
    client = pymongo.MongoClient(host=host, port=int(port), username=user, password=read_password(password_file),
                                 authSource=database, authMechanism="SCRAM-SHA-256", directConnection=True,
                                 serverSelectionTimeoutMS=timeout_ms, connectTimeoutMS=timeout_ms,
                                 socketTimeoutMS=max(5000, 2 * timeout_ms), retryWrites=False, retryReads=False,
                                 appname="research-storage-api", maxPoolSize=32, tz_aware=True)
    return MongoRepository(client[database])


class MongoRepository:
    def __init__(self, db):
        self.db = db
        wc = WriteConcern(w=1, j=True)
        self.spaces = db.get_collection("spaces", write_concern=wc)
        self.projects = db.get_collection("projects", write_concern=wc)
        self.shares = db.get_collection("shares", write_concern=wc)
        self.status = db.get_collection("principal_status", write_concern=wc)
        self.outbox = db.get_collection("outbox", write_concern=wc)
        self._seq_lock = threading.Lock()
        self._seq = None

    def collection(self, name: str):
        if name not in PENDING_COLLECTIONS:
            raise ValueError(name)
        return getattr(self, name)

    # -- deployment and schema ------------------------------------------------------------------
    @_guard
    def ping(self) -> bool:
        return self.db.command("ping").get("ok") == 1

    @_guard
    def deployment(self) -> dict | None:
        return self.db.deployment.find_one({"_id": "deployment"})

    @_guard
    def verify_schema(self) -> list[str]:
        """Problems that make this database unusable for this release (empty = fine)."""
        spec = json.loads(COLLECTIONS_FILE.read_text())
        problems = []
        if spec["schema_version"] != SCHEMA_VERSION:
            problems.append("collections.json schema_version differs from the code")
        info = {c["name"]: c for c in self.db.list_collections()}
        for name, definition in spec["collections"].items():
            if name not in info:
                problems.append(f"{name}: missing")
                continue
            options = info[name].get("options", {})
            if options.get("validator") != definition["validator"] or options.get("validationLevel") != "strict" \
                    or options.get("validationAction") != "error":
                problems.append(f"{name}: validator differs")
            names = {i["name"] for i in self.db[name].list_indexes()}
            for index in definition["indexes"]:
                if index["name"] not in names:
                    problems.append(f"{name}: index {index['name']} missing")
        return problems

    # -- spaces --------------------------------------------------------------------------------
    @_guard
    def get_space(self, space_id):
        return self.spaces.find_one({"_id": space_id})

    @_guard
    def insert_space(self, doc):
        try:
            self.spaces.insert_one(doc)
            return doc
        except DuplicateKeyError:
            return self.spaces.find_one({"_id": doc["_id"]})

    # -- projects ------------------------------------------------------------------------------
    @_guard
    def get_project(self, project_id):
        return self.projects.find_one({"_id": project_id})

    @_guard
    def insert_project(self, doc):
        try:
            self.projects.insert_one(doc)
            return doc, True
        except DuplicateKeyError:
            return self.projects.find_one({"_id": doc["_id"]}), False

    @_guard
    def projects_for_member(self, principal_id):
        return list(self.projects.find({"members.principal_id": principal_id}).sort("created_at", 1))

    @_guard
    def cas_project(self, project_id, expected_version, set_fields, unset, events):
        update = {"$inc": {"grants_version": 1}, "$push": {"pending_events": {"$each": list(events)}}}
        if set_fields:
            update["$set"] = dict(set_fields)
        if unset:
            update["$unset"] = {k: "" for k in unset}
        result = self.projects.update_one({"_id": project_id, "grants_version": expected_version}, update)
        return result.modified_count == 1

    # -- shares --------------------------------------------------------------------------------
    @_guard
    def get_share(self, share_id):
        return self.shares.find_one({"_id": share_id})

    @_guard
    def insert_share(self, doc):
        try:
            self.shares.insert_one(doc)
            return doc, True
        except DuplicateKeyError:
            existing = self.shares.find_one({"target.space_id": doc["target"]["space_id"],
                                             "target.path.raw": doc["target"]["path"]["raw"],
                                             "recipient_principal_id": doc["recipient_principal_id"],
                                             "state": "active"})
            if existing is None:
                raise StorageError("concurrent_change", "share changed concurrently") from None
            return existing, False

    @_guard
    def active_shares_to(self, recipient, space_id):
        return list(self.shares.find({"recipient_principal_id": recipient, "target.space_id": space_id,
                                      "state": "active"}))

    @_guard
    def shares_by_owner(self, owner):
        return list(self.shares.find({"owner_principal_id": owner}).sort("created_at", 1))

    @_guard
    def shares_to(self, recipient):
        return list(self.shares.find({"recipient_principal_id": recipient}).sort("created_at", 1))

    @_guard
    def transition_share(self, share_id, from_states, set_fields, events):
        return self.shares.find_one_and_update(
            {"_id": share_id, "state": {"$in": list(from_states)}},
            {"$set": dict(set_fields), "$push": {"pending_events": {"$each": list(events)}}},
            return_document=ReturnDocument.AFTER)

    # -- principal status ----------------------------------------------------------------------
    @_guard
    def get_status(self, principal_id):
        return self.status.find_one({"_id": principal_id})

    @_guard
    def put_status(self, doc):
        self.status.replace_one({"_id": doc["principal_id"]}, {"_id": doc["principal_id"], **doc}, upsert=True)

    @_guard
    def delete_status(self, principal_id):
        return self.status.delete_one({"_id": principal_id}).deleted_count == 1

    # -- outbox ----------------------------------------------------------------------------------
    @_guard
    def docs_with_pending(self, limit):
        out = []
        for name in PENDING_COLLECTIONS:
            for doc in self.collection(name).find({"pending_events.event_id": {"$exists": True}}, {"_id": 1}).limit(limit):
                out.append((name, doc["_id"]))
        return out

    @_guard
    def pending_events(self, collection, doc_id):
        doc = self.collection(collection).find_one({"_id": doc_id}, {"pending_events": 1})
        return list(doc.get("pending_events", [])) if doc else []

    def _next_seq(self) -> int:
        if self._seq is None:
            last = self.outbox.find_one({}, {"seq": 1}, sort=[("seq", -1)])
            self._seq = last["seq"] if last else 0
        self._seq += 1
        return self._seq

    @_guard
    def append_event(self, event):
        with self._seq_lock:
            if self.outbox.find_one({"_id": event["event_id"]}, {"_id": 1}) is not None:
                return False
            for _ in range(5):
                seq = self._next_seq()
                try:
                    self.outbox.insert_one({"_id": event["event_id"], "seq": seq, "event": event, "recorded_at": iso()})
                    return True
                except DuplicateKeyError as exc:
                    if "seq" in str(exc.details or {}).lower() and self.outbox.find_one({"_id": event["event_id"]}) is None:
                        self._seq = None  # another writer took this number: resynchronize
                        continue
                    return False
            raise StorageError("operation_failed", "outbox_sequence")

    @_guard
    def pull_events(self, collection, doc_id, event_ids):
        self.collection(collection).update_one({"_id": doc_id},
                                               {"$pull": {"pending_events": {"event_id": {"$in": list(event_ids)}}}})

    @_guard
    def events_after(self, seq, limit):
        return list(self.outbox.find({"seq": {"$gt": seq}}, {"_id": 0}).sort("seq", 1).limit(limit))

    @_guard
    def pending_summary(self):
        count, oldest = 0, None
        for name in PENDING_COLLECTIONS:
            for doc in self.collection(name).find({"pending_events.event_id": {"$exists": True}}, {"pending_events": 1}):
                for event in doc.get("pending_events", []):
                    count += 1
                    at = parse_iso(event["occurred_at"])
                    oldest = at if oldest is None or at < oldest else oldest
        return {"count": count, "oldest_age_seconds": None if oldest is None else (now() - oldest).total_seconds()}
