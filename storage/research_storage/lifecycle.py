"""Recoverable trash and resumable uploads (RI-3d; contracts ``trash-entry`` and ``upload``).

Both follow Spark Chat V2 (``files_api.py``, ``storage/files.py`` at c07675bf), moved behind
the single authorization point: every route is decided by ``Policy.access`` at the moment
of use, and the filesystem work runs in the engine (descriptor-relative, never replacing).

**Trash.** ``POST /v1/trash`` moves one file or folder into its space's trash area
(``users/<pid>/trash/<trash_id>/<name>`` for Personal and home, ``projects/<id>/trash/...``
for a project): one no-replace rename, the same object, outside every space (never listed,
never mounted). The ``trash`` record is the journal (Spark Chat's pending -> trashed ->
restored | purged), in this order:

1. the record is written ``pending`` with the item's physical identity;
2. the active references at or beneath the item become ``trashed`` (with ``trash_id``) and
   the shares bound to them are suspended (``target_trashed``): from here nothing reaches
   the item through a reference or a share;
3. the rename (pinned to the recorded identity). If it fails, steps 2 and 1 are undone;
4. the record becomes ``trashed`` (event ``item.trashed``).

``restore`` renames the item back to its original folder (recreated if it was removed) or
to a folder the caller names, never over an existing name: ``trash_conflict`` unless the
caller asks for ``keep_both`` (Spark Chat's "name 2.ext"). Its references become active at
the new location and the shares that trashing suspended resume (recipients still eligible;
revoked grants never). ``purge`` deletes the slot for good (only inside the trash area); its
references become ``missing`` (``purged``). A crash between steps leaves a record in
``pending``, ``restoring`` or ``purging``; ``recover`` (the service's background task)
finishes or undoes it from what the filesystem shows. Nothing is purged automatically.

Who: trash and restore need write access to the space (owner; project member while the
project is not archived); list needs read access; purge needs the space owner or a project
owner. Share recipients never see or change a trash.

**Uploads.** Spark Chat's tus 1.0.0 model: ``POST /v1/uploads`` authorizes ``create`` in the
destination folder and stages an empty file at ``users/<pid>/uploads/<upload_id>`` (outside
every space, so an incomplete upload is never listed); ``PATCH`` appends at the recorded
offset, streamed (bounded memory), optionally with a SHA-256 ``Upload-Checksum`` per chunk,
and records the new offset only after fsync; ``GET`` reports offset and state; ``/prefix``
gives Spark Chat's prefix proof for a client resuming after a reload; ``/complete``
re-authorizes the destination and publishes the staged inode with ``linkat`` (never
replaces; ``already_exists`` or ``keep_both``); ``DELETE`` cancels. Uploads untouched for
``upload_expiry_seconds`` (7 days) expire and their bytes are removed. There is no total
size limit beyond free space (checked at creation).
"""
from __future__ import annotations

import base64
import binascii
import logging
import re
import threading
from datetime import timedelta

from . import authz, layout
from . import refs as refmod
from . import safefs as fs
from .errors import StorageError
from .metadata import fs_path, iso, location_key, new_hex32, now, parse_iso, unb64
from .outbox import new_event

log = logging.getLogger("research_storage.lifecycle")

TRASH_ID = re.compile(r"^t_[0-9a-f]{32}$")
UPLOAD_ID = re.compile(r"^u_[0-9a-f]{32}$")
TRASH_INTERNAL = ("_id", "pending_events", "updated_at")
UPLOAD_OPEN = ("uploading", "complete")
RECOVER_AFTER = {"pending": 120.0, "restoring": 120.0, "purging": 3600.0}


def _parts(path: dict) -> tuple[bytes, ...]:
    return fs.split_path(unb64(path["raw"]))


class _Busy:
    """One request at a time per upload in this process (Spark Chat's per-upload lock)."""

    def __init__(self):
        self._lock, self._held = threading.Lock(), set()

    def __call__(self, key: str):
        outer = self

        class Held:
            def __enter__(self):
                with outer._lock:
                    if key in outer._held:
                        raise StorageError("concurrent_change", "upload busy")
                    outer._held.add(key)

            def __exit__(self, *exc):
                with outer._lock:
                    outer._held.discard(key)
        return Held()


class TrashService:
    def __init__(self, api):
        self.api = api
        self.repo, self.engine, self.refs, self.relay = api.repo, api.engine, api.refs, api.relay

    # -- helpers ------------------------------------------------------------------------------
    def _space_grant(self, actor, space_id: str, action: str) -> authz.Grant:
        """A grant on the whole space that is not a share (owner or project member)."""
        grant = self.api.decide(actor, space_id, (), action).require()
        if grant.basis == "share":
            raise StorageError("not_found", "trash_not_shared")
        return grant

    def _record(self, actor, trash_id: str, action: str) -> tuple[dict, authz.Grant]:
        if not isinstance(trash_id, str) or not TRASH_ID.fullmatch(trash_id):
            raise StorageError("invalid_request", "trash_id")
        record = self.repo.get_trash(trash_id)
        if record is None:
            raise StorageError("not_found", "no_trash_record")
        return record, self._space_grant(actor, record["space_id"], action)

    def _principals(self, space_id: str, ref_ids) -> list[str]:
        space = layout.Space.parse(space_id)
        out = set()
        if space.kind == "project":
            project = self.repo.get_project(space.owner) or {"members": []}
            out.update(m["principal_id"] for m in project["members"])
        else:
            out.add(space.owner)
        for ref_id in ref_ids:
            out.update(s["recipient_principal_id"] for s in self.repo.shares_for_ref(ref_id, ("active", "suspended")))
        return sorted(out)

    def _event(self, kind: str, record: dict, actor: dict, detail: dict | None = None) -> dict:
        return new_event(kind, actor=actor, principals=self._principals(record["space_id"], record["affected_refs"]),
                         subject={"space_id": record["space_id"], "trash_id": record["trash_id"]}, detail=detail)

    @staticmethod
    def public(record: dict) -> dict:
        return {k: v for k, v in record.items() if k not in TRASH_INTERNAL}

    def _eligible(self, pid: str) -> bool:
        try:
            self.api.statuses.require_eligible(pid)
            return True
        except StorageError:
            return False

    def _mark_trashed(self, refs: list[dict], trash_id: str, actor: dict) -> list[str]:
        marked = []
        for ref in refs:
            for _ in range(3):
                if ref is None or ref["state"] != "active":
                    break
                at = iso()
                updated = self.repo.cas_ref(ref["ref_id"], ref["version"],
                                            {"state": "trashed", "trash_id": trash_id, "changed_at": at}, [],
                                            transition={"at": at, "kind": "trashed", "via": "trash"})
                if updated is not None:
                    self.refs.suspend_shares(updated)
                    marked.append(ref["ref_id"])
                    break
                ref = self.repo.get_ref(ref["ref_id"])
        return marked

    def _reactivate(self, trash_id: str, original: tuple, new: tuple | None, actor: dict) -> tuple[int, list]:
        """References trashed with ``trash_id`` become active at ``new`` + their relative
        path (restore, or an undone trash); their ``target_trashed`` shares resume."""
        count, resumed = 0, []
        for ref in self.repo.refs_in_trash(trash_id):
            if ref["state"] != "trashed":
                continue
            rel = refmod.parts_of(ref)[len(original):]
            raw = fs.join(tuple(new if new is not None else original) + rel)
            at = iso()
            try:
                updated = self.repo.cas_ref(ref["ref_id"], ref["version"],
                                            {"state": "active", "last_path": fs_path(raw), "location_key": location_key(raw),
                                             "verified_at": at, "changed_at": at}, [], unset=("trash_id",),
                                            transition={"at": at, "kind": "restored", "via": "trash",
                                                        "to_path": fs_path(raw)})
            except StorageError as exc:
                log.warning("reference not reactivated after restore: %s", exc.code)
                continue
            if updated is None:
                continue
            count += 1
            for share in self.repo.shares_for_ref(ref["ref_id"], ("suspended",)):
                if share.get("suspended_reason") != "target_trashed" or not self._eligible(share["recipient_principal_id"]):
                    continue
                event = new_event("share.resumed", actor=actor, principals=[share["recipient_principal_id"]],
                                  subject={"share_id": share["share_id"], "space_id": share["target"]["space_id"],
                                           "ref_id": ref["ref_id"]}, detail={"reason": "restored_from_trash"})
                try:
                    done = self.repo.transition_share(share["share_id"], ("suspended",),
                                                      {"state": "active", "resumed_at": iso()}, [event])
                except StorageError:
                    continue  # another active grant to that recipient exists
                if done is not None:
                    self.relay.flush_quietly("shares", share["share_id"])
                    resumed.append(share["share_id"])
            self.relay.flush_quietly("file_refs", ref["ref_id"])
        return count, resumed

    # -- operations -----------------------------------------------------------------------------
    def trash(self, actor, space_id: str, path: dict, expected: dict | None) -> dict:
        from .api import parse_fs_path, parse_identity
        parts = parse_fs_path(path)
        if not parts:
            raise StorageError("invalid_request", "trash a file or folder, not the whole space")
        grant = self.api.access(actor, space_id, parts, "remove")
        if grant.basis == "share":
            raise StorageError("read_only_space")
        space, rel, pin = self.api._target(grant, parts, "remove", parse_identity(expected))
        meta = self.engine.stat(space, rel, pin, physical=True)
        if not meta.get("supported") or meta["kind"] not in ("file", "directory"):
            raise StorageError("unsupported_item", "cannot trash this item")
        identity = meta["physical_identity"]
        trash_id = "t_" + new_hex32()
        who = actor.event_actor()
        at = iso()
        record = {"_id": trash_id, "trash_id": trash_id, "space_id": space_id, "original_path": fs_path(fs.join(parts)),
                  "kind": meta["kind"], "identity": identity, "state": "pending", "trashed_at": at, "trashed_by": who,
                  "updated_at": at, "affected_refs": [], "pending_events": []}
        if meta["kind"] == "file" and meta.get("size") is not None:
            record["size_bytes"] = meta["size"]
        self.repo.insert_trash(record)
        affected = [r for r in self.repo.refs_at_or_below(space_id, location_key(fs.join(parts))) if r["state"] == "active"]
        marked = self._mark_trashed(affected, trash_id, who)
        try:
            self.engine.trash(space, rel, trash_id, layout.pin_of(identity))
        except BaseException as exc:
            if self._moved(exc, space, trash_id, parts[-1]) is not True:
                raise
            # the rename happened and something failed after it: the item is in the trash
        record["affected_refs"] = marked
        event = self._event("item.trashed", record, who, {"kind": meta["kind"]})
        done = self.repo.cas_trash(trash_id, ("pending",), {"state": "trashed", "affected_refs": marked,
                                                             "updated_at": iso()}, [event])
        self.relay.flush_quietly("trash", trash_id)
        for ref_id in marked:
            self.relay.flush_quietly("file_refs", ref_id)
        return self.public(done or self.repo.get_trash(trash_id))

    def _moved(self, exc, space, trash_id: str, name: bytes) -> bool | None:
        """After a failed trash: did the rename happen? False: undone here (references
        reactivated, record dropped). None: unknown (storage timeout or unavailable): the
        record stays ``pending`` and ``recover`` decides from the filesystem later."""
        if isinstance(exc, StorageError) and exc.code in ("storage_timeout", "storage_unavailable", "capacity_exhausted"):
            return None
        try:
            moved = self.engine.trash_probe(space, trash_id, name) is not None
        except Exception:  # noqa: BLE001 - unknown: left for recover
            return None
        if not moved:
            record = self.repo.get_trash(trash_id)
            self._reactivate(trash_id, _parts(record["original_path"]), None, refmod.SERVICE_ACTOR)
            self.repo.delete_trash(trash_id, "pending")
        return moved

    def list(self, actor, space_id: str) -> dict:
        self._space_grant(actor, space_id, "list")
        return {"entries": [self.public(r) for r in self.repo.trash_for_space(space_id, ("trashed",))]}

    def restore(self, actor, trash_id: str, target_path: dict | None, on_conflict: str) -> dict:
        from .api import parse_fs_path
        record, grant = self._record(actor, trash_id, "create")
        if record["state"] == "restored":
            return {"entry": self.public(record), "resumed_shares": []}
        if record["state"] != "trashed":
            raise StorageError("not_found", f"trash_{record['state']}")
        original = _parts(record["original_path"])
        target = parse_fs_path(target_path) if target_path is not None else original[:-1]
        self.api.access(actor, record["space_id"], target, "create")
        claimed = self.repo.cas_trash(trash_id, ("trashed",), {"state": "restoring", "updated_at": iso()})
        if claimed is None:
            raise StorageError("concurrent_change", "trash record changed")
        space = self.refs.bound_space(record["space_id"])
        try:
            result = self.engine.restore(space, trash_id, original[-1], target, layout.pin_of(record["identity"]),
                                         keep_both=on_conflict == "keep_both")
        except BaseException as exc:
            if isinstance(exc, StorageError) and exc.code in ("storage_timeout", "storage_unavailable"):
                raise   # outcome unknown: the record stays restoring and recover decides later
            try:
                still = self.engine.trash_probe(space, trash_id, original[-1]) is not None
            except Exception:  # noqa: BLE001
                raise exc from None
            if still:
                self.repo.cas_trash(trash_id, ("restoring",), {"state": "trashed", "updated_at": iso()})
            if isinstance(exc, StorageError) and exc.code == "already_exists":
                raise StorageError("trash_conflict") from None
            raise
        return self._finish_restore(claimed, original, fs.split_path(result["path"]), actor.event_actor())

    def _finish_restore(self, record, original, new_parts, who) -> dict:
        count, resumed = self._reactivate(record["trash_id"], original, new_parts, who)
        at = iso()
        event = self._event("item.restored", record, who, {"references": count, "resumed_shares": len(resumed)})
        done = self.repo.cas_trash(record["trash_id"], ("restoring",),
                                   {"state": "restored", "restored_at": at, "restored_path": fs_path(fs.join(new_parts)),
                                    "updated_at": at}, [event])
        self.relay.flush_quietly("trash", record["trash_id"])
        return {"entry": self.public(done or self.repo.get_trash(record["trash_id"])), "resumed_shares": resumed}

    def purge(self, actor, trash_id: str) -> dict:
        record, grant = self._record(actor, trash_id, "remove")
        if grant.basis == "project_member":
            raise StorageError("access_denied", "only project owners delete permanently")
        if record["state"] == "purged":
            return self.public(record)
        if record["state"] not in ("trashed", "purging"):
            raise StorageError("not_found", f"trash_{record['state']}")
        claimed = self.repo.cas_trash(trash_id, ("trashed", "purging"), {"state": "purging", "updated_at": iso()})
        if claimed is None:
            raise StorageError("concurrent_change", "trash record changed")
        return self._finish_purge(claimed, actor.event_actor())

    def _finish_purge(self, record, who) -> dict:
        trash_id = record["trash_id"]
        self.engine.purge(self.refs.bound_space(record["space_id"]), trash_id)
        for ref in self.repo.refs_in_trash(trash_id):
            at = iso()
            if self.repo.cas_ref(ref["ref_id"], ref["version"],
                                 {"state": "missing", "state_reason": "purged", "changed_at": at}, [],
                                 unset=("trash_id",), transition={"at": at, "kind": "missing", "via": "trash"}):
                self.relay.flush_quietly("file_refs", ref["ref_id"])
        at = iso()
        event = self._event("item.purged", record, who)
        done = self.repo.cas_trash(trash_id, ("purging",), {"state": "purged", "purged_at": at, "updated_at": at},
                                   [event])
        self.relay.flush_quietly("trash", trash_id)
        return self.public(done or self.repo.get_trash(trash_id))

    # -- recovery (background task and reconcile) -----------------------------------------------
    def recover(self, *, min_age: dict | None = None) -> dict:
        """Finish or undo operations a crash interrupted, from what the filesystem shows."""
        ages = RECOVER_AFTER if min_age is None else min_age
        who = refmod.SERVICE_ACTOR
        report = {"finished": 0, "undone": 0, "unresolved": []}
        for record in self.repo.trash_in_states(("pending", "restoring", "purging")):
            if (now() - parse_iso(record.get("updated_at") or record["trashed_at"])).total_seconds() < ages[record["state"]]:
                continue
            trash_id, state = record["trash_id"], record["state"]
            original = _parts(record["original_path"])
            try:
                space = self.refs.bound_space(record["space_id"])
                if state == "purging":
                    self._finish_purge(record, who)
                    report["finished"] += 1
                    continue
                in_slot = self.engine.trash_probe(space, trash_id, original[-1]) is not None
                if state == "pending":
                    if in_slot:
                        marked = [r["ref_id"] for r in self.repo.refs_in_trash(trash_id)]
                        record["affected_refs"] = marked
                        self.repo.cas_trash(trash_id, ("pending",), {"state": "trashed", "affected_refs": marked,
                                                                     "updated_at": iso()},
                                            [self._event("item.trashed", record, who, {"recovered": True})])
                        self.relay.flush_quietly("trash", trash_id)
                        report["finished"] += 1
                    else:
                        self._reactivate(trash_id, original, None, who)
                        self.repo.delete_trash(trash_id, "pending")
                        report["undone"] += 1
                    continue
                if in_slot:  # restoring, rename not done
                    self.repo.cas_trash(trash_id, ("restoring",), {"state": "trashed", "updated_at": iso()})
                    report["undone"] += 1
                    continue
                found = self.engine.resolve_ref(space, fs.join(original), layout.pin_of(record["identity"]),
                                                record["identity"]["inode"], record["kind"])
                if found["status"] in ("verified", "relocated"):
                    self._finish_restore(record, original, fs.split_path(found["path"]), who)
                    report["finished"] += 1
                else:
                    report["unresolved"].append({"trash_id": trash_id, "state": state})
            except StorageError as exc:
                report["unresolved"].append({"trash_id": trash_id, "state": state, "error": exc.code})
        return report


class UploadService:
    def __init__(self, api):
        self.api = api
        self.repo, self.engine = api.repo, api.engine
        self.busy = _Busy()

    def public(self, doc: dict) -> dict:
        out = {k: v for k, v in doc.items() if k not in ("_id", "staging")}
        if doc["state"] in UPLOAD_OPEN:
            out["expires_at"] = iso(parse_iso(doc["updated_at"]) + timedelta(seconds=self.api.settings.upload_expiry_seconds))
        return out

    def _owned(self, actor, upload_id: str, *, open_only: bool = True) -> dict:
        if not isinstance(upload_id, str) or not UPLOAD_ID.fullmatch(upload_id):
            raise StorageError("invalid_request", "upload_id")
        doc = self.repo.get_upload(upload_id)
        if doc is None or doc["principal_id"] != actor.principal_id:
            raise StorageError("not_found", "no_upload")
        if doc["state"] in UPLOAD_OPEN and self._stale(doc):
            self._expire(doc)
            doc = self.repo.get_upload(upload_id)
        if open_only and doc["state"] not in UPLOAD_OPEN:
            raise StorageError("upload_gone", doc["state"])
        return doc

    def _stale(self, doc) -> bool:
        return (now() - parse_iso(doc["updated_at"])).total_seconds() > self.api.settings.upload_expiry_seconds

    def _expire(self, doc) -> bool:
        self.engine.upload_remove(doc["principal_id"], doc["upload_id"], doc.get("staging"))
        return self.repo.cas_upload(doc["upload_id"], {"state": doc["state"], "updated_at": doc["updated_at"]},
                                    {"state": "expired", "finished_at": iso()}) is not None

    def create(self, actor, space_id: str, path: dict, name: dict, length: int, on_conflict: str,
               sha256: str | None) -> dict:
        from .api import parse_fs_path
        from .operations import check_new_name
        directory = parse_fs_path(path)
        names = parse_fs_path(name)
        if len(names) != 1:
            raise StorageError("invalid_request", "name is one path component")
        check_new_name(names[0])
        if not isinstance(length, int) or length < 0:
            raise StorageError("invalid_request", "length")
        if on_conflict not in ("fail", "keep_both"):
            raise StorageError("invalid_request", "on_conflict")
        if sha256 is not None and not re.fullmatch(r"[0-9a-f]{64}", sha256):
            raise StorageError("invalid_request", "sha256")
        grant = self.api.access(actor, space_id, directory, "create")
        space, rel, _ = self.api._target(grant, directory, "create")
        meta = self.engine.stat(space, rel)
        if meta["kind"] != "directory":
            raise StorageError("not_a_directory")
        if len(self.repo.uploads_for(actor.principal_id, UPLOAD_OPEN)) >= self.api.settings.max_open_uploads:
            raise StorageError("invalid_request", "too many unfinished uploads; finish or cancel some first")
        upload_id = "u_" + new_hex32()
        at = iso()
        doc = {"_id": upload_id, "upload_id": upload_id, "principal_id": actor.principal_id, "space_id": space_id,
               "directory": fs_path(fs.join(directory)), "name": fs_path(names[0]), "length": length, "offset": 0,
               "state": "uploading" if length else "complete", "on_conflict": on_conflict, "created_at": at,
               "updated_at": at, "created_by": actor.event_actor()}
        if sha256:
            doc["sha256"] = sha256
        self.repo.insert_upload(doc)   # the record first: a staged file always has one
        try:
            ident = self.engine.upload_create(actor.principal_id, upload_id, length)
        except BaseException:
            self.repo.cas_upload(upload_id, {"state": doc["state"]}, {"state": "cancelled", "finished_at": iso()})
            raise
        return self.public(self.repo.cas_upload(upload_id, {"state": doc["state"]}, {"staging": ident}) or doc)

    def get(self, actor, upload_id: str) -> dict:
        return self.public(self._owned(actor, upload_id, open_only=False))

    def list(self, actor) -> dict:
        out = []
        for doc in self.repo.uploads_for(actor.principal_id, UPLOAD_OPEN):
            if self._stale(doc):
                self._expire(doc)
                continue
            out.append(self.public(doc))
        return {"uploads": out}

    def append(self, actor, upload_id: str, offset: int, source, checksum: str | None) -> dict:
        digest = None
        if checksum is not None:
            algorithm, _, value = checksum.partition(" ")
            if algorithm != "sha256":
                raise StorageError("invalid_request", "Upload-Checksum: sha256 only")
            try:
                digest = base64.b64decode(value, validate=True)
            except (binascii.Error, ValueError):
                raise StorageError("invalid_request", "Upload-Checksum") from None
            if len(digest) != 32:
                raise StorageError("invalid_request", "Upload-Checksum")
        with self.busy(upload_id):
            doc = self._owned(actor, upload_id)
            if doc["state"] != "uploading" or "staging" not in doc:
                raise StorageError("offset_mismatch", "upload complete")
            if offset != doc["offset"]:
                raise StorageError("offset_mismatch")
            result = self.engine.upload_write(actor.principal_id, upload_id, doc["staging"], offset, source,
                                              doc["length"] - offset, digest)
            new = result["offset"]
            state = "complete" if new == doc["length"] else "uploading"
            updated = self.repo.cas_upload(upload_id, {"state": "uploading", "offset": offset},
                                           {"offset": new, "state": state, "updated_at": iso()})
            if updated is None:
                raise StorageError("concurrent_change", "upload record changed")
            if result["interrupted"] is not None:
                raise StorageError("operation_failed", "upload_interrupted")
            return self.public(updated)

    def prefix(self, actor, upload_id: str) -> dict:
        with self.busy(upload_id):
            doc = self._owned(actor, upload_id)
            proof = self.engine.upload_prefix(actor.principal_id, upload_id, doc["staging"], doc["offset"])
            return {"upload_id": upload_id, "offset": doc["offset"], **proof}

    def complete(self, actor, upload_id: str, name: dict | None, on_conflict: str | None) -> dict:
        from .api import parse_fs_path
        from .operations import check_new_name
        with self.busy(upload_id):
            doc = self._owned(actor, upload_id, open_only=False)
            if doc["state"] == "published":
                return self.public(doc)
            if doc["state"] not in UPLOAD_OPEN:
                raise StorageError("upload_gone", doc["state"])
            if doc["state"] != "complete" or "staging" not in doc:
                raise StorageError("upload_incomplete")
            final = _parts(doc["name"])[0]
            if name is not None:
                names = parse_fs_path(name)
                if len(names) != 1:
                    raise StorageError("invalid_request", "name is one path component")
                final = check_new_name(names[0])
            policy = on_conflict or doc["on_conflict"]
            if policy not in ("fail", "keep_both"):
                raise StorageError("invalid_request", "on_conflict")
            directory = _parts(doc["directory"])
            grant = self.api.access(actor, doc["space_id"], directory, "create")   # still authorized now
            space, rel, _ = self.api._target(grant, directory, "create")
            result = self.engine.upload_publish(actor.principal_id, upload_id, doc["staging"], doc["length"], space,
                                                rel, final, keep_both=policy == "keep_both", sha256=doc.get("sha256"))
            published = fs.join(directory + (result["name"],))
            at = iso()
            updated = self.repo.cas_upload(upload_id, {"state": "complete"},
                                           {"state": "published", "published_path": fs_path(published),
                                            "finished_at": at, "updated_at": at})
            return self.public(updated or self.repo.get_upload(upload_id))

    def cancel(self, actor, upload_id: str) -> dict:
        with self.busy(upload_id):
            doc = self._owned(actor, upload_id, open_only=False)
            if doc["state"] in UPLOAD_OPEN:
                self.engine.upload_remove(actor.principal_id, upload_id, doc.get("staging"))
                doc = self.repo.cas_upload(upload_id, {"state": doc["state"]},
                                           {"state": "cancelled", "finished_at": iso(), "updated_at": iso()}) or \
                    self.repo.get_upload(upload_id)
            return self.public(doc)

    def expire(self) -> dict:
        """Remove the bytes of uploads untouched for ``upload_expiry_seconds`` (background)."""
        before = iso(now() - timedelta(seconds=self.api.settings.upload_expiry_seconds))
        expired, failed = 0, 0
        for doc in self.repo.stale_uploads(UPLOAD_OPEN, before):
            try:
                expired += 1 if self._expire(doc) else 0
            except StorageError:
                failed += 1
        return {"expired": expired, "failed": failed}


def maintenance(api) -> dict:
    """The service's periodic task: trash recovery and upload expiry."""
    return {"trash": api.trash.recover(), "uploads": api.uploads.expire()}
