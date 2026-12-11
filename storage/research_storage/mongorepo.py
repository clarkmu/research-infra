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
PENDING_COLLECTIONS = ("projects", "shares", "file_refs", "trash")
TRANSITIONS_KEPT = 20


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
        self.file_refs = db.get_collection("file_refs", write_concern=wc)
        self.status = db.get_collection("principal_status", write_concern=wc)
        self.outbox = db.get_collection("outbox", write_concern=wc)
        self.trash = db.get_collection("trash", write_concern=wc)
        self.uploads = db.get_collection("uploads", write_concern=wc)
        self._seq_lock = threading.Lock()
        self._seq = None
        # (event document, seq) whose insert had an unknown outcome (RI-3c outbox fix): no
        # higher sequence number is assigned until that exact insert is known to have
        # committed or failed, so a late commit can never land behind a consumer's cursor.
        self._inflight = None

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
            for retired in definition.get("drop_indexes", []):
                if retired in names:
                    problems.append(f"{name}: retired index {retired} still present")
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
        """RI-3c: one active ``ref`` grant per (reference, recipient) (unique partial index)."""
        try:
            self.shares.insert_one(doc)
            return doc, True
        except DuplicateKeyError:
            existing = self.shares.find_one({"ref_id": doc.get("ref_id"), "identity_binding": "ref",
                                             "recipient_principal_id": doc["recipient_principal_id"],
                                             "state": "active"})
            if existing is None:
                raise StorageError("concurrent_change", "share changed concurrently") from None
            return existing, False

    @_guard
    def shares_for_ref(self, ref_id, states=("active", "suspended")):
        return list(self.shares.find({"ref_id": ref_id, "state": {"$in": list(states)}}).sort("created_at", 1))

    @_guard
    def legacy_pinned_shares(self):
        return list(self.shares.find({"identity_binding": "pinned_path", "state": {"$in": ["active", "suspended"]}}))

    # -- references (RI-3c) -----------------------------------------------------------------------
    @_guard
    def get_ref(self, ref_id):
        return self.file_refs.find_one({"_id": ref_id})

    @_guard
    def get_refs(self, ref_ids):
        ids = sorted(set(ref_ids))
        return {d["_id"]: d for d in self.file_refs.find({"_id": {"$in": ids}})} if ids else {}

    @_guard
    def insert_ref(self, doc):
        """Insert a new active reference. If the object already has an active reference in
        this space (unique partial index), return (existing, False); an id collision is
        (None, False) and the caller draws a new id."""
        try:
            self.file_refs.insert_one(doc)
            return doc, True
        except DuplicateKeyError as exc:
            existing = self.file_refs.find_one({"space_id": doc["space_id"], "state": "active",
                                                "object_key": doc["object_key"]})
            if existing is not None:
                return existing, False
            if "_id" in str(exc.details or {}):
                return None, False
            raise StorageError("concurrent_change", "reference changed concurrently") from None

    @_guard
    def cas_ref(self, ref_id, expected_version, set_fields, events, transition=None, unset=()):
        """Atomically, if ``version`` still equals ``expected_version``: apply the change,
        increment ``version``, append events and the transition (the last 20 are kept).
        Returns the new document, or None when the reference changed meanwhile."""
        update = {"$inc": {"version": 1}, "$push": {"pending_events": {"$each": list(events)}}}
        if set_fields:
            update["$set"] = dict(set_fields)
        if unset:
            update["$unset"] = {k: "" for k in unset}
        if transition is not None:
            update["$push"]["transitions"] = {"$each": [transition], "$slice": -TRANSITIONS_KEPT}
        try:
            return self.file_refs.find_one_and_update({"_id": ref_id, "version": expected_version}, update,
                                                      return_document=ReturnDocument.AFTER)
        except DuplicateKeyError:
            raise StorageError("already_exists", "the object already has an active reference") from None

    @_guard
    def refs_at_or_below(self, space_id, location_key):
        """References whose recorded location is ``location_key`` or beneath it (hex keys are
        prefix-preserving; ``2f`` is '/')."""
        return list(self.file_refs.find({"space_id": space_id, "location_key": {
            "$regex": "^" + location_key + "($|2f)"}}))

    @_guard
    def refs_page(self, after_id, limit, states=("active",)):
        query = {"state": {"$in": list(states)}}
        if after_id:
            query["_id"] = {"$gt": after_id}
        return list(self.file_refs.find(query).sort("_id", 1).limit(limit))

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

    @_guard
    def refs_in_trash(self, trash_id):
        return list(self.file_refs.find({"trash_id": trash_id}))

    # -- trash (RI-3d) ---------------------------------------------------------------------------
    @_guard
    def insert_trash(self, doc):
        self.trash.insert_one(doc)
        return doc

    @_guard
    def get_trash(self, trash_id):
        return self.trash.find_one({"_id": trash_id})

    @_guard
    def delete_trash(self, trash_id, state):
        return self.trash.delete_one({"_id": trash_id, "state": state}).deleted_count == 1

    @_guard
    def cas_trash(self, trash_id, from_states, set_fields, events=(), unset=()):
        """Atomically move a trash record from one of ``from_states`` (None when it is in none)."""
        update = {"$set": dict(set_fields), "$push": {"pending_events": {"$each": list(events)}}}
        if unset:
            update["$unset"] = {k: "" for k in unset}
        return self.trash.find_one_and_update({"_id": trash_id, "state": {"$in": list(from_states)}}, update,
                                              return_document=ReturnDocument.AFTER)

    @_guard
    def trash_for_space(self, space_id, states, limit=1000):
        return list(self.trash.find({"space_id": space_id, "state": {"$in": list(states)}})
                    .sort("trashed_at", -1).limit(limit))

    @_guard
    def trash_in_states(self, states, limit=1000):
        return list(self.trash.find({"state": {"$in": list(states)}}).limit(limit))

    # -- uploads (RI-3d) -------------------------------------------------------------------------
    @_guard
    def insert_upload(self, doc):
        self.uploads.insert_one(doc)
        return doc

    @_guard
    def get_upload(self, upload_id):
        return self.uploads.find_one({"_id": upload_id})

    @_guard
    def cas_upload(self, upload_id, expected, set_fields):
        """Update if every field in ``expected`` still has that value (state, offset)."""
        return self.uploads.find_one_and_update({"_id": upload_id, **expected}, {"$set": dict(set_fields)},
                                                return_document=ReturnDocument.AFTER)

    @_guard
    def uploads_for(self, principal_id, states):
        return list(self.uploads.find({"principal_id": principal_id, "state": {"$in": list(states)}})
                    .sort("created_at", 1))

    @_guard
    def stale_uploads(self, states, before, limit=500):
        return list(self.uploads.find({"state": {"$in": list(states)}, "updated_at": {"$lt": before}}).limit(limit))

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

    def _insert_numbered(self, event, seq) -> str:
        """Insert one outbox row. ``recorded``; ``duplicate_event`` (that event id is already
        recorded, under this or another number); ``seq_taken`` (another event holds the
        number). Any other failure leaves the outcome unknown: the row is remembered as in
        flight and the error propagates."""
        try:
            self.outbox.insert_one({"_id": event["event_id"], "seq": seq, "event": event, "recorded_at": iso()})
            return "recorded"
        except DuplicateKeyError:
            row = self.outbox.find_one({"_id": event["event_id"]}, {"seq": 1})
            return "duplicate_event" if row is not None else "seq_taken"
        except BaseException:
            self._inflight = (event, seq)
            raise

    def _settle_inflight(self) -> None:
        """Before any new number: retry the in-flight insert with the SAME number until its
        outcome is known. If the earlier attempt committed (even late), the retry sees
        that event id; if another writer took the number, the earlier attempt can no
        longer commit (unique index) and the number is simply skipped."""
        if self._inflight is None:
            return
        event, seq = self._inflight
        result = self._insert_numbered(event, seq)
        self._inflight = None
        if result != "recorded":
            self._seq = None  # resynchronize from the collection
        else:
            self._seq = max(self._seq or 0, seq)

    @_guard
    def append_event(self, event):
        """Record ``event`` with the next sequence number. Sequence numbers are assigned
        under one lock per process and become visible in order: a number is only ever
        assigned once every lower number this process assigned is known to be committed
        or abandoned (``_settle_inflight``), and two processes cannot hold the same number
        (unique index). So a consumer that has seen ``seq`` = N can never later miss a row
        with a number below N (RI-3c review of the RI-3b relay)."""
        with self._seq_lock:
            self._settle_inflight()
            if self.outbox.find_one({"_id": event["event_id"]}, {"_id": 1}) is not None:
                return False
            for _ in range(5):
                seq = self._next_seq()
                result = self._insert_numbered(event, seq)
                if result == "recorded":
                    return True
                if result == "duplicate_event":
                    return False
                self._seq = None  # another writer took this number: resynchronize
            raise StorageError("operation_failed", "outbox_sequence")

    @_guard
    def pull_events(self, collection, doc_id, event_ids):
        self.collection(collection).update_one({"_id": doc_id},
                                               {"$pull": {"pending_events": {"event_id": {"$in": list(event_ids)}}}})

    @_guard
    def last_event_seq(self) -> int:
        row = self.outbox.find_one({}, {"seq": 1}, sort=[("seq", -1)])
        return int(row["seq"]) if row else 0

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
