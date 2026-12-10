"""In-memory authorization repository for offline tests (semantics of mongorepo.MongoRepository:
single-document atomicity, compare-and-set on grants_version, one active share per target
path and recipient, idempotent outbox by event_id). ``down`` simulates an unreachable database."""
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
                if (s["state"] == "active" and s["target"]["space_id"] == doc["target"]["space_id"]
                        and s["target"]["path"]["raw"] == doc["target"]["path"]["raw"]
                        and s["recipient_principal_id"] == doc["recipient_principal_id"]):
                    return self._c(s), False
            self.shares[doc["_id"]] = self._c(doc)
            return self._c(doc), True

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
        return {"projects": self.projects, "shares": self.shares}[name]

    def docs_with_pending(self, limit):
        self._check()
        with self.lock:
            return [(n, k) for n in ("projects", "shares") for k, d in self._coll(n).items() if d["pending_events"]][:limit]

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

    def events_after(self, seq, limit):
        self._check()
        with self.lock:
            rows = sorted((r for r in self.outbox.values() if r["seq"] > seq), key=lambda r: r["seq"])[:limit]
            return [{"seq": r["seq"], "event": self._c(r["event"]), "recorded_at": r["recorded_at"]} for r in rows]

    def pending_summary(self):
        self._check()
        with self.lock:
            events = [e for n in ("projects", "shares") for d in self._coll(n).values() for e in d["pending_events"]]
        oldest = min((parse_iso(e["occurred_at"]) for e in events), default=None)
        return {"count": len(events), "oldest_age_seconds": None if oldest is None else (now() - oldest).total_seconds()}
