"""In-memory authorization repository for offline tests (semantics of mongorepo.MongoRepository:
single-document atomicity, compare-and-set on grants_version and on reference versions, one
active ref grant per (reference, recipient), one active reference per (space, handle),
idempotent outbox by event_id). ``down`` simulates an unreachable database."""
from __future__ import annotations

import copy
import threading

from research_storage.errors import StorageError
from research_storage.metadata import SCHEMA_VERSION, iso, now, parse_iso


class FakeRepository:
    def __init__(self, storage_id: str):
        self.lock = threading.RLock()
        self.down = False
        self.deployment_doc = {"_id": "deployment", "storage_id": storage_id, "schema_version": SCHEMA_VERSION}
        self.spaces, self.projects, self.shares, self.status, self.outbox = {}, {}, {}, {}, {}
        self.refs = {}
        self.trash, self.uploads = {}, {}
        self.seq = 0
        self.fail_after_cas = False  # simulate a crash after the change, before the relay

    def _check(self):
        if self.down:
            raise StorageError("metadata_unavailable", "database:fake_down")

    @staticmethod
    def _c(value):
        return copy.deepcopy(value)

    def deployment(self):
        self._check()
        return self._c(self.deployment_doc)

    def get_space(self, space_id):
        self._check()
        with self.lock:
            return self._c(self.spaces.get(space_id))

    def insert_space(self, doc):
        self._check()
        with self.lock:
            return self._c(self.spaces.setdefault(doc["_id"], self._c(doc)))

    def get_project(self, project_id):
        self._check()
        with self.lock:
            return self._c(self.projects.get(project_id))

    def insert_project(self, doc):
        self._check()
        with self.lock:
            if doc["_id"] in self.projects:
                return self._c(self.projects[doc["_id"]]), False
            self.projects[doc["_id"]] = self._c(doc)
            return self._c(doc), True

    def projects_for_member(self, principal_id):
        self._check()
        with self.lock:
            return [self._c(p) for p in sorted(self.projects.values(), key=lambda p: p["created_at"])
                    if any(m["principal_id"] == principal_id for m in p["members"])]

    def cas_project(self, project_id, expected_version, set_fields, unset, events):
        self._check()
        with self.lock:
            doc = self.projects.get(project_id)
            if doc is None or doc["grants_version"] != expected_version:
                return False
            doc.update(self._c(set_fields))
            for key in unset:
                doc.pop(key, None)
            doc["grants_version"] += 1
            doc["pending_events"].extend(self._c(events))
            return True

    def get_share(self, share_id):
        self._check()
        with self.lock:
            return self._c(self.shares.get(share_id))

    def insert_share(self, doc):
        self._check()
        with self.lock:
            for s in self.shares.values():
                if (s["state"] == "active" and s.get("identity_binding") == "ref" and doc.get("identity_binding") == "ref"
                        and s.get("ref_id") == doc.get("ref_id")
                        and s["recipient_principal_id"] == doc["recipient_principal_id"]):
                    return self._c(s), False
            self.shares[doc["_id"]] = self._c(doc)
            return self._c(doc), True

    def shares_for_ref(self, ref_id, states=("active", "suspended")):
        self._check()
        with self.lock:
            return [self._c(s) for s in sorted(self.shares.values(), key=lambda s: s["created_at"])
                    if s.get("ref_id") == ref_id and s["state"] in states]

    def legacy_pinned_shares(self):
        self._check()
        with self.lock:
            return [self._c(s) for s in self.shares.values()
                    if s.get("identity_binding") == "pinned_path" and s["state"] in ("active", "suspended")]

    # references
    def get_ref(self, ref_id):
        self._check()
        with self.lock:
            return self._c(self.refs.get(ref_id))

    def get_refs(self, ref_ids):
        self._check()
        with self.lock:
            return {i: self._c(self.refs[i]) for i in set(ref_ids) if i in self.refs}

    def _active_for(self, doc):
        for r in self.refs.values():
            if (r["state"] == "active" and r["space_id"] == doc["space_id"] and r["_id"] != doc["_id"]
                    and r["object_key"] == doc["object_key"]):
                return r
        return None

    def insert_ref(self, doc):
        self._check()
        with self.lock:
            existing = self._active_for(doc) if doc["state"] == "active" else None
            if existing is not None:
                return self._c(existing), False
            if doc["_id"] in self.refs:
                return None, False
            self.refs[doc["_id"]] = self._c(doc)
            return self._c(doc), True

    def cas_ref(self, ref_id, expected_version, set_fields, events, transition=None, unset=()):
        self._check()
        with self.lock:
            doc = self.refs.get(ref_id)
            if doc is None or doc["version"] != expected_version:
                return None
            candidate = {**self._c(doc), **self._c(set_fields)}
            for key in unset:
                candidate.pop(key, None)
            if candidate["state"] == "active" and self._active_for(candidate) is not None:
                raise StorageError("already_exists", "the object already has an active reference")
            candidate["version"] += 1
            candidate["pending_events"] = doc["pending_events"] + self._c(events)
            if transition is not None:
                candidate["transitions"] = (doc["transitions"] + [self._c(transition)])[-20:]
            self.refs[ref_id] = candidate
            return self._c(candidate)

    def refs_at_or_below(self, space_id, location_key):
        self._check()
        with self.lock:
            return [self._c(r) for r in self.refs.values() if r["space_id"] == space_id and
                    (r["location_key"] == location_key or r["location_key"].startswith(location_key + "2f"))]

    def refs_page(self, after_id, limit, states=("active",)):
        self._check()
        with self.lock:
            rows = sorted((r for r in self.refs.values() if r["state"] in states and (not after_id or r["_id"] > after_id)),
                          key=lambda r: r["_id"])
            return [self._c(r) for r in rows[:limit]]

    def active_shares_to(self, recipient, space_id):
        self._check()
        with self.lock:
            return [self._c(s) for s in self.shares.values() if s["recipient_principal_id"] == recipient
                    and s["target"]["space_id"] == space_id and s["state"] == "active"]

    def shares_by_owner(self, owner):
        self._check()
        with self.lock:
            return [self._c(s) for s in self.shares.values() if s["owner_principal_id"] == owner]

    def shares_to(self, recipient):
        self._check()
        with self.lock:
            return [self._c(s) for s in self.shares.values() if s["recipient_principal_id"] == recipient]

    def transition_share(self, share_id, from_states, set_fields, events):
        self._check()
        with self.lock:
            doc = self.shares.get(share_id)
            if doc is None or doc["state"] not in from_states:
                return None
            doc.update(self._c(set_fields))
            doc["pending_events"].extend(self._c(events))
            return self._c(doc)

    def refs_in_trash(self, trash_id):
        self._check()
        with self.lock:
            return [self._c(r) for r in self.refs.values() if r.get("trash_id") == trash_id]

    # trash (RI-3d)
    def insert_trash(self, doc):
        self._check()
        with self.lock:
            if doc["_id"] in self.trash:
                raise StorageError("concurrent_change", "duplicate trash id")
            self.trash[doc["_id"]] = self._c(doc)
            return self._c(doc)

    def get_trash(self, trash_id):
        self._check()
        with self.lock:
            return self._c(self.trash.get(trash_id))

    def delete_trash(self, trash_id, state):
        self._check()
        with self.lock:
            if trash_id in self.trash and self.trash[trash_id]["state"] == state:
                del self.trash[trash_id]
                return True
            return False

    def cas_trash(self, trash_id, from_states, set_fields, events=(), unset=()):
        self._check()
        with self.lock:
            doc = self.trash.get(trash_id)
            if doc is None or doc["state"] not in from_states:
                return None
            doc.update(self._c(set_fields))
            for key in unset:
                doc.pop(key, None)
            doc["pending_events"].extend(self._c(list(events)))
            return self._c(doc)

    def trash_for_space(self, space_id, states, limit=1000):
        self._check()
        with self.lock:
            rows = [d for d in self.trash.values() if d["space_id"] == space_id and d["state"] in states]
            return [self._c(d) for d in sorted(rows, key=lambda d: d["trashed_at"], reverse=True)[:limit]]

    def trash_in_states(self, states, limit=1000):
        self._check()
        with self.lock:
            return [self._c(d) for d in self.trash.values() if d["state"] in states][:limit]

    # uploads (RI-3d)
    def insert_upload(self, doc):
        self._check()
        with self.lock:
            self.uploads[doc["_id"]] = self._c(doc)
            return self._c(doc)

    def get_upload(self, upload_id):
        self._check()
        with self.lock:
            return self._c(self.uploads.get(upload_id))

    def cas_upload(self, upload_id, expected, set_fields):
        self._check()
        with self.lock:
            doc = self.uploads.get(upload_id)
            if doc is None or any(doc.get(k) != v for k, v in expected.items()):
                return None
            doc.update(self._c(set_fields))
            return self._c(doc)

    def uploads_for(self, principal_id, states):
        self._check()
        with self.lock:
            rows = [d for d in self.uploads.values() if d["principal_id"] == principal_id and d["state"] in states]
            return [self._c(d) for d in sorted(rows, key=lambda d: d["created_at"])]

    def stale_uploads(self, states, before, limit=500):
        self._check()
        with self.lock:
            return [self._c(d) for d in self.uploads.values() if d["state"] in states and d["updated_at"] < before][:limit]

    def get_status(self, principal_id):
        self._check()
        with self.lock:
            return self._c(self.status.get(principal_id))

    def put_status(self, doc):
        self._check()
        with self.lock:
            self.status[doc["principal_id"]] = self._c(doc)

    def delete_status(self, principal_id):
        self._check()
        with self.lock:
            return self.status.pop(principal_id, None) is not None

    def _coll(self, name):
        return {"projects": self.projects, "shares": self.shares, "file_refs": self.refs, "trash": self.trash}[name]

    def docs_with_pending(self, limit):
        self._check()
        with self.lock:
            return [(n, k) for n in ("projects", "shares", "file_refs", "trash") for k, d in self._coll(n).items()
                    if d["pending_events"]][:limit]

    def pending_events(self, collection, doc_id):
        self._check()
        with self.lock:
            doc = self._coll(collection).get(doc_id)
            return self._c(doc["pending_events"]) if doc else []

    def append_event(self, event):
        self._check()
        with self.lock:
            if event["event_id"] in self.outbox:
                return False
            self.seq += 1
            self.outbox[event["event_id"]] = {"seq": self.seq, "event": self._c(event), "recorded_at": iso()}
            return True

    def pull_events(self, collection, doc_id, event_ids):
        self._check()
        with self.lock:
            doc = self._coll(collection).get(doc_id)
            if doc:
                doc["pending_events"] = [e for e in doc["pending_events"] if e["event_id"] not in set(event_ids)]

    def last_event_seq(self):
        self._check()
        with self.lock:
            return self.seq

    def events_after(self, seq, limit):
        self._check()
        with self.lock:
            rows = sorted((r for r in self.outbox.values() if r["seq"] > seq), key=lambda r: r["seq"])[:limit]
            return [{"seq": r["seq"], "event": self._c(r["event"]), "recorded_at": r["recorded_at"]} for r in rows]

    def pending_summary(self):
        self._check()
        with self.lock:
            events = [e for n in ("projects", "shares", "file_refs", "trash") for d in self._coll(n).values()
                      for e in d["pending_events"]]
        oldest = min((parse_iso(e["occurred_at"]) for e in events), default=None)
        return {"count": len(events), "oldest_age_seconds": None if oldest is None else (now() - oldest).total_seconds()}
