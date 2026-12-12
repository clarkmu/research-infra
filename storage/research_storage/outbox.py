"""Authorization-change events and their durable outbox (RI-3b, contract event, D-16, D-61).

**Recording.** An access-affecting change and its events are one single-document write:
the events go into the changed aggregate's ``pending_events`` (``metadata``). They exist
durably the moment the change is acknowledged, with their final ``event_id``.

**Relay.** ``Relay.flush`` copies an aggregate's pending events into the ``outbox``
collection, each with the next sequence number, then removes them from the aggregate. A
copy whose ``event_id`` is already recorded is skipped, so a crash or a concurrent relay
between the two steps re-copies nothing twice and loses nothing. The service flushes after
each change and sweeps every few seconds; ``ri-storage authz reconcile`` does the same
offline. A pending event older than the sweep interval is a *detectable* partial failure:
health reports the backlog (``outbox`` check).

**Delivery and replay.** ``GET /v1/events?after=<cursor>`` returns events in sequence order
(at least once; the cursor is the last ``seq`` seen). Sequence numbers become visible in
order: ``mongorepo.append_event`` never assigns a number while a lower number it assigned
has an unknown outcome (a timed-out insert that might still commit), so a consumer that has
seen N never misses a later-committed row below N (RI-3c fix). Relay order across
aggregates is not commit order: an event left pending in one aggregate and relayed late gets
a later number, and consumers still receive it after their cursor. Consumers are idempotent on
``event_id`` and treat an event only as a hint to re-read authority (a fresh decision or,
from RI-4, a fresh mount plan). Replaying from any earlier cursor is always safe. Events
are never the authority: a lost event delays nothing that a re-read would not correct.
There is no production consumer yet (no mount service until RI-5).
"""
from __future__ import annotations

import logging
import threading

from .metadata import iso, new_hex32

log = logging.getLogger("research_storage.outbox")

TYPES = frozenset({"project.member_added", "project.member_removed", "project.role_changed", "project.archived", "project.updated",
                   "project.unarchived", "share.created", "share.revoked", "share.suspended",
                   # RI-3c: references and the shares bound to them
                   "share.resumed", "ref.created", "ref.relocated", "ref.suspended", "ref.missing",
                   "ref.reconfirmed",
                   # RI-3d: the recoverable trash
                   "item.trashed", "item.restored", "item.purged"})


def new_event(event_type: str, *, actor: dict, principals, subject: dict, detail: dict | None = None) -> dict:
    if event_type not in TYPES:
        raise ValueError(event_type)
    event = {"event_id": "e_" + new_hex32(), "type": event_type, "occurred_at": iso(), "source": "storage",
             "actor": actor, "principals": sorted(set(principals)), "subject": subject}
    if detail:
        event["detail"] = detail
    return event


class Relay:
    def __init__(self, repo, *, enabled: bool = True):
        self.repo = repo
        self.enabled = enabled  # acceptance fault injection only (RI_STORAGE_API_TEST_FAULTS)
        self._lock = threading.Lock()

    def flush(self, collection: str, doc_id: str) -> int:
        """Relay one aggregate's pending events; returns how many were newly recorded."""
        if not self.enabled:
            return 0
        with self._lock:
            events = self.repo.pending_events(collection, doc_id)
            if not events:
                return 0
            recorded = sum(1 for event in events if self.repo.append_event(event))
            self.repo.pull_events(collection, doc_id, [e["event_id"] for e in events])
            return recorded

    def sweep(self, limit: int = 200) -> int:
        if not self.enabled:
            return 0
        total = 0
        for collection, doc_id in self.repo.docs_with_pending(limit):
            total += self.flush(collection, doc_id)
        return total

    def flush_quietly(self, collection: str, doc_id: str) -> None:
        """After a change: best effort (the change is already durable, the sweep retries)."""
        try:
            self.flush(collection, doc_id)
        except Exception as exc:  # noqa: BLE001 - logged; the sweep and reconcile recover
            log.warning("outbox flush deferred: %s", getattr(exc, "code", type(exc).__name__))
