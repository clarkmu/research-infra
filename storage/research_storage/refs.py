"""Stable file and directory references (RI-3c; contract ``file-ref``; D-71 to D-76).

A **reference** is a durable logical id (``f_`` + 20 hex) for one physical object inside one
space. It records, in ``research_storage.file_refs``:

* the **physical identity** it is bound to: the kernel handle (``name_to_handle_at``) of the
  object when the reference was made, plus fsid and inode as corroborating fields. The
  handle survives renames and moves on the same filesystem and is never reused for another
  object (it carries a generation), so neither a path, a name, an inode number nor a content
  hash is ever taken as identity;
* the **space** it belongs to (``personal:``, ``home:``, ``generated:`` or ``project:``),
  which is also its authorization boundary, and the **storage deployment** (``storage_id``);
* the **last verified location** (``last_path``), a cache of where the filesystem had the
  object, corrected whenever it is found elsewhere;
* its **state**: ``active``; ``suspended`` (the object is gone from the space and another
  object of the same kind sits at its location: an editor save, delete and recreate);
  ``missing`` (gone from the space: deleted, moved out of it, or purged from the trash);
  ``trashed`` (RI-3d: the object, or a folder above it, is in the trash; ``trash_id`` names
  the trash record, and a restore makes the reference active at the restored location).

The filesystem stays authoritative for contents, names and hierarchy; there is no
inventory. References are made lazily, only for objects something needs to refer to
durably (a share, later attachments and provenance).

**Resolution** (``resolve``): open the last location without following anything and compare
the handle on that descriptor; if it differs or nothing is there, search the space (never
beyond it) for the handle (``safefs.locate``). Outcomes: verified; relocated (recorded,
event ``ref.relocated``); replaced (``suspended``, ``ref.suspended``); gone (``missing``,
``ref.missing``); unverifiable (nothing recorded, the request fails closed and may be
retried). A reference never follows an object out of its space, and never moves to another
object because it has the same name: that takes the owner's explicit re-confirmation
(``reconfirm``), which may also resume the shares it suspended.

**Consistency without transactions.** The reference document is the commit point: every
transition is a compare-and-set on its ``version`` carrying its events. Shares bound to a
reference grant nothing while the reference is not ``active`` (``authz``), so updating their
own state afterwards (``share.suspended``) is a follow-up that a crash can delay but never
turn into access; ``reconcile`` completes it. Filesystem changes made through the API are
recorded right after they succeed (``after_rename``, ``after_move``); if that record is
lost, the next resolution finds the object by its handle.

Nothing here decides access: callers authorize every operation with ``Policy.access`` on
the reference's current location.
"""
from __future__ import annotations

import logging
import time

from . import layout
from . import safefs as fs
from .errors import StorageError
from .metadata import fs_path, iso, location_key, new_hex32, unb64
from .outbox import new_event

log = logging.getLogger("research_storage.refs")

SERVICE_ACTOR = {"kind": "service", "name": "research-storage"}
REF_INTERNAL = ("_id", "pending_events", "location_key", "object_key")
SHARE_REASON = {"suspended": "target_identity_mismatch", "missing": "target_missing", "trashed": "target_trashed"}
RESUMABLE_REASONS = ("target_identity_mismatch", "target_missing")


def new_ref_id() -> str:
    return "f_" + new_hex32()[:20]


def parts_of(ref: dict) -> tuple[bytes, ...]:
    return fs.split_path(unb64(ref["last_path"]["raw"]))


def pin_of(ref: dict) -> fs.Pin:
    return layout.pin_of(ref["identity"])


def same_identity(a: dict, b: dict) -> bool:
    """Same object (handle object part, safefs.identity_key), whatever its parent directory."""
    return layout.pin_of(a) == layout.pin_of(b)


def object_key(identity: dict) -> str:
    """Hex of the identity key: the uniqueness key of an object's active reference."""
    return layout.pin_of(identity).key.hex()


class References:
    def __init__(self, engine, repo, relay, storage_id: str, *, search_seconds: float = 5.0,
                 max_directories: int = 20000, max_entries: int = 500000):
        self.engine, self.repo, self.relay, self.storage_id = engine, repo, relay, storage_id
        self.search_seconds, self.max_directories, self.max_entries = search_seconds, max_directories, max_entries

    # -- helpers ------------------------------------------------------------------------------
    def bound_space(self, space_id: str) -> layout.Space:
        """The space with its recorded directory binding (a replaced space directory fails)."""
        record = self.repo.get_space(space_id)
        if record is None:
            raise StorageError("invalid_configuration", "reference_space_record_missing")
        if record["physical"]["storage_id"] != self.storage_id:
            raise StorageError("invalid_configuration", "space_storage_id_mismatch")
        space = layout.Space.parse(space_id)
        return layout.Space(space.kind, space.owner, binding=layout.pin_of(record["physical"]["identity"]))

    def principals_for(self, ref: dict, extra=()) -> list[str]:
        """Who may see a change of this reference: the space owner and its share recipients."""
        out = set(extra)
        space = layout.Space.parse(ref["space_id"])
        if space.kind != "project":
            out.add(space.owner)
        for share in self.repo.shares_for_ref(ref["ref_id"], ("active", "suspended")):
            out.add(share["recipient_principal_id"])
        return sorted(out)

    def _event(self, kind: str, ref: dict, actor: dict, detail: dict | None = None, principals=None) -> dict:
        return new_event(kind, actor=actor, principals=principals if principals is not None else self.principals_for(ref),
                         subject={"ref_id": ref["ref_id"], "space_id": ref["space_id"]}, detail=detail)

    def _flush(self, ref_id: str) -> None:
        self.relay.flush_quietly("file_refs", ref_id)

    def check_deployment(self, ref: dict) -> None:
        if ref.get("storage_id") != self.storage_id:
            log.error("reference %s belongs to another storage deployment", ref.get("ref_id"))
            raise StorageError("not_found", "reference_other_deployment")

    # -- creation -----------------------------------------------------------------------------
    def create(self, space_id: str, parts: tuple[bytes, ...], meta: dict, actor: dict) -> tuple[dict, bool]:
        """Record a reference for the object ``meta`` describes (``engine.stat(...,
        physical=True)`` of ``parts``, taken by the caller after authorization). Idempotent:
        an object that already has an active reference in this space gets that reference."""
        if not parts:
            raise StorageError("invalid_request", "a space itself is not referenced")
        if not meta.get("supported") or meta.get("kind") not in ("file", "directory") or "physical_identity" not in meta:
            raise StorageError("unsupported_item", "cannot reference this item")
        identity = meta["physical_identity"]
        raw = fs.join(parts)
        at = iso()
        for _ in range(4):
            ref_id = new_ref_id()
            doc = {"_id": ref_id, "ref_id": ref_id, "storage_id": self.storage_id, "space_id": space_id,
                   "kind": meta["kind"], "last_path": fs_path(raw), "location_key": location_key(raw),
                   "identity": identity, "object_key": object_key(identity), "state": "active", "version": 1, "created_at": at, "created_by": actor,
                   "verified_at": at, "transitions": [{"at": at, "kind": "created", "via": "api"}],
                   "pending_events": []}
            space = layout.Space.parse(space_id)
            doc["pending_events"].append(new_event(
                "ref.created", actor=actor, principals=[] if space.kind == "project" else [space.owner],
                subject={"ref_id": ref_id, "space_id": space_id}, detail={"kind": meta["kind"]}))
            stored, created = self.repo.insert_ref(doc)
            if stored is None:
                continue  # id collision: draw another
            if created:
                self._flush(ref_id)
            return stored, created
        raise StorageError("operation_failed", "reference_id")

    # -- resolution ---------------------------------------------------------------------------
    def resolve(self, ref: dict, *, via: str = "resolution") -> tuple[dict, str]:
        """Bring an active reference's record in line with the filesystem. Returns
        (reference, outcome) with outcome ``verified`` or ``relocated``; raises for an
        unusable reference (``reference_suspended``, ``reference_missing``: the record was
        updated first) or an unprovable one (``reference_unverifiable``, nothing updated)."""
        self.check_deployment(ref)
        for _ in range(4):
            if ref["state"] != "active":
                raise StorageError(state_error(ref), f"reference_{ref['state']}")
            space = self.bound_space(ref["space_id"])
            result = self._search(space, ref)
            if result["status"] in ("replaced", "missing"):
                # Taking a reference out of use is sticky, so a negative result is confirmed by a
                # second, independent pass: a rename that raced the first pass (the object moved
                # into a directory already searched) is then found, not recorded as gone.
                result = self._search(space, ref)
            status = result["status"]
            if status == "verified":
                return ref, "verified"
            if status == "unverifiable":
                raise StorageError("reference_unverifiable", "search_incomplete")
            if status == "unsupported":
                raise StorageError("unsupported_item", "reference_target_unsupported")
            if status == "relocated":
                updated = self.relocate(ref, result["path"], via=via)
            else:
                updated = self.mark(ref, "suspended" if status == "replaced" else "missing",
                                    "identity_mismatch" if status == "replaced" else "not_found", via=via)
            if updated is not None:
                if updated["state"] != "active":
                    raise StorageError(state_error(updated), f"reference_{updated['state']}")
                return updated, "relocated"
            ref = self.repo.get_ref(ref["ref_id"])  # changed concurrently: start again from the record
            if ref is None:
                raise StorageError("not_found", "reference_vanished")
        raise StorageError("concurrent_change", "reference changed concurrently")

    def _search(self, space, ref: dict) -> dict:
        return self.engine.resolve_ref(space, fs.join(parts_of(ref)), pin_of(ref), ref["identity"]["inode"],
                                       ref["kind"], seconds=self.search_seconds,
                                       max_directories=self.max_directories, max_entries=self.max_entries)

    def relocate(self, ref: dict, raw: bytes, *, via: str, actor: dict = SERVICE_ACTOR) -> dict | None:
        """Record that the object is now at ``raw`` in the same space (CAS)."""
        at = iso()
        old = ref["last_path"]
        if old["raw"] == fs_path(raw)["raw"]:
            return ref
        event = self._event("ref.relocated", ref, actor, {"via": via})
        updated = self.repo.cas_ref(ref["ref_id"], ref["version"],
                                    {"last_path": fs_path(raw), "location_key": location_key(raw), "verified_at": at,
                                     "changed_at": at}, [event],
                                    transition={"at": at, "kind": "relocated", "via": via, "from_path": old,
                                                "to_path": fs_path(raw)})
        if updated is not None:
            self._flush(ref["ref_id"])
        return updated

    def mark(self, ref: dict, state: str, reason: str, *, via: str, actor: dict = SERVICE_ACTOR) -> dict | None:
        """Take an active reference out of use (CAS), then suspend the shares bound to it."""
        at = iso()
        event = self._event("ref." + state, ref, actor, {"reason": reason, "via": via})
        updated = self.repo.cas_ref(ref["ref_id"], ref["version"],
                                    {"state": state, "state_reason": reason, "changed_at": at}, [event],
                                    transition={"at": at, "kind": state, "via": via})
        if updated is not None:
            self._flush(ref["ref_id"])
            self.suspend_shares(updated)
        return updated

    def suspend_shares(self, ref: dict) -> int:
        """Follow-up of a reference leaving ``active``: its active shares become
        ``suspended`` (they already grant nothing; this records it and tells recipients)."""
        reason = SHARE_REASON.get(ref["state"], "target_missing")
        count = 0
        for share in self.repo.shares_for_ref(ref["ref_id"], ("active",)):
            event = new_event("share.suspended", actor=SERVICE_ACTOR, principals=[share["recipient_principal_id"]],
                              subject={"share_id": share["share_id"], "space_id": share["target"]["space_id"],
                                       "ref_id": ref["ref_id"]}, detail={"reason": reason})
            if self.repo.transition_share(share["share_id"], ("active",),
                                          {"state": "suspended", "suspended_reason": reason}, [event]) is not None:
                self.relay.flush_quietly("shares", share["share_id"])
                count += 1
        return count

    # -- changes made through the API -----------------------------------------------------------
    def after_rename(self, space_id: str, old: tuple[bytes, ...], new: tuple[bytes, ...], actor: dict) -> int:
        """The API renamed or moved ``old`` to ``new`` inside one space: every reference at or
        beneath ``old`` follows (same objects, same space). Best effort: a reference this
        misses is found by its handle at its next resolution."""
        count = 0
        for ref in self.repo.refs_at_or_below(space_id, location_key(fs.join(old))):
            if ref["state"] != "active":
                continue
            rel = parts_of(ref)[len(old):]
            for _ in range(3):
                if self.relocate(ref, fs.join(new + rel), via="api", actor=actor) is not None:
                    count += 1
                    break
                ref = self.repo.get_ref(ref["ref_id"])
                if ref is None or ref["state"] != "active":
                    break
        return count

    def after_move(self, space_id: str, old: tuple[bytes, ...], target_space_id: str, new: tuple[bytes, ...],
                   actor: dict) -> int:
        """A move to another space leaves the references' authorization boundary: they become
        ``missing`` (``moved_out``) and their shares are suspended. Nothing follows an object
        into a space with other owners or members."""
        if space_id == target_space_id:
            return self.after_rename(space_id, old, new, actor)
        count = 0
        for ref in self.repo.refs_at_or_below(space_id, location_key(fs.join(old))):
            for _ in range(3):
                if ref is None or ref["state"] != "active":
                    break
                if self.mark(ref, "missing", "moved_out", via="api", actor=actor) is not None:
                    count += 1
                    break
                ref = self.repo.get_ref(ref["ref_id"])
        return count

    # -- explicit re-confirmation by the owner ----------------------------------------------------
    def reconfirm(self, ref: dict, meta: dict, actor: dict, *, resume_shares: bool, eligible) -> tuple[dict, list]:
        """Bind a suspended or missing reference to the object now at its location (``meta``:
        that object's metadata with physical identity, from a descriptor the caller pinned
        to the identity the owner confirmed). Optionally resume the shares the reference's
        loss suspended; a revoked share is never resumed. Returns (reference, resumed)."""
        self.check_deployment(ref)
        if not meta.get("supported") or meta.get("kind") != ref["kind"] or "physical_identity" not in meta:
            raise StorageError("unsupported_item", "the item at the reference's location cannot be confirmed")
        identity = meta["physical_identity"]
        current = ref
        if current["state"] == "trashed":
            raise StorageError("invalid_request", "the item is in the trash; restore it instead")
        if not (current["state"] == "active" and same_identity(current["identity"], identity)):
            if current["state"] == "active":
                raise StorageError("invalid_request", "the reference is active; nothing to confirm")
            at = iso()
            event = self._event("ref.reconfirmed", current, actor, {"previous_state": current["state"]})
            current = self.repo.cas_ref(current["ref_id"], current["version"],
                                        {"state": "active", "identity": identity, "object_key": object_key(identity),
                                         "verified_at": at, "changed_at": at},
                                        [event], unset=("state_reason",),
                                        transition={"at": at, "kind": "reconfirmed", "via": "owner",
                                                    "from_identity": ref["identity"], "to_identity": identity})
            if current is None:
                raise StorageError("concurrent_change", "reference changed concurrently")
            self._flush(current["ref_id"])
        resumed = []
        if resume_shares:
            for share in self.repo.shares_for_ref(current["ref_id"], ("suspended",)):
                if share.get("suspended_reason") not in RESUMABLE_REASONS:
                    continue
                if not eligible(share["recipient_principal_id"]):
                    continue  # never give access to an account that may not have it now
                event = new_event("share.resumed", actor=actor, principals=[share["recipient_principal_id"]],
                                  subject={"share_id": share["share_id"], "space_id": share["target"]["space_id"],
                                           "ref_id": current["ref_id"]})
                try:
                    done = self.repo.transition_share(share["share_id"], ("suspended",),
                                                      {"state": "active", "resumed_at": iso()}, [event])
                except StorageError as exc:
                    if exc.code in ("already_exists", "concurrent_change", "operation_failed"):
                        continue  # another active grant to that recipient exists already
                    raise
                if done is not None:
                    self.relay.flush_quietly("shares", share["share_id"])
                    resumed.append(share["share_id"])
        return current, resumed

    # -- public form ----------------------------------------------------------------------------
    @staticmethod
    def public(ref: dict, *, full: bool) -> dict:
        """The contract form. ``full`` (owner or project member) includes history and
        creator; a share recipient sees the reference without them."""
        out = {k: v for k, v in ref.items() if k not in REF_INTERNAL}
        if not full:
            out.pop("transitions", None)
            out.pop("created_by", None)
        return out


def state_error(ref: dict) -> str:
    return {"suspended": "reference_suspended", "missing": "reference_missing",
            "trashed": "reference_missing"}.get(ref["state"], "not_found")


def timed(fn):
    """Call ``fn`` and return (result, milliseconds)."""
    started = time.perf_counter()
    result = fn()
    return result, (time.perf_counter() - started) * 1000
