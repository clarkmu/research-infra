"""Storage API operations, independent of the HTTP framework (RI-3b).

``httpapi.py`` (FastAPI) parses and validates requests, authenticates the calling service and
calls one method here per route; everything that decides or changes anything is here, so
the offline tests exercise the same code the service runs.

Every delegated method receives an ``Actor`` (a principal the status mirror proved active,
acting through an authenticated caller with ``act_for_principals``) and calls
``Policy.access`` for **each** location it touches. For operations involving two locations
(copy, move) the source and the destination are authorized independently: a copy needs
``read`` on the source and ``create`` on the destination; a move needs ``remove`` (a
mutation) on the source, so read-only access can never move an item out. The engine call
is then narrowed to what the grant covers (``authz.engine_target``).

Copies and moves never carry authorization with them: a share is bound to its target's
path *and* physical identity in the owner's Personal, so a copy (a new object) is never
shared, and a moved object is no longer where the share points.
"""
from __future__ import annotations

import contextvars
import hashlib
import logging
import re
import time
import unicodedata
from dataclasses import dataclass

from . import authz, layout
from . import safefs as fs
from .errors import StorageError
from .metadata import B64URL, HEX32, SCHEMA_VERSION, fs_path, iso, new_hex32, parse_iso, unb64
from .outbox import new_event

log = logging.getLogger("research_storage.api")

SERVICE_VERSION = "0.2.0"
MAX_MEMBERS = 500
MAX_CHANGES = 100
PROJECT_INTERNAL = ("_id", "pending_events", "creation_key")
SHARE_INTERNAL = ("_id", "pending_events", "created_by")
UNSUPPORTED_REASONS = {"symlink", "special_file", "multiply_linked", "unreadable", "mount_crossing", "reserved_name"}
IDEMPOTENCY_KEY = re.compile(r"^[A-Za-z0-9._:-]{8,128}$")


@dataclass(frozen=True)
class ApiSettings:
    storage_id: str
    environment: str
    sharing: str = "identity-pinned"     # identity-pinned (dev/acceptance) | disabled
    max_put_bytes: int = 64 << 20
    outbox_stale_seconds: float = 30.0


# Per-request timing of authorization work (Server-Timing). The HTTP layer puts a fresh
# dict here for each request; context variables follow the request into worker threads.
TIMING: contextvars.ContextVar[dict | None] = contextvars.ContextVar("ri_timing", default=None)


def _timed(key: str, started: float) -> None:
    timing = TIMING.get()
    if timing is not None:
        timing[key] = timing.get(key, 0.0) + (time.perf_counter() - started)


# ------------------------------------------------------------------ inputs ---

def parse_path(raw: str | None) -> tuple[bytes, ...]:
    """A query or body path: canonical unpadded base64url of the raw bytes."""
    if raw is None or raw == "":
        return ()
    try:
        decoded = unb64(raw)
    except ValueError:
        raise StorageError("invalid_request", "path encoding") from None
    try:
        return fs.split_path(decoded)
    except fs.InvalidPath as exc:
        raise StorageError("invalid_path", str(exc)) from None


def parse_fs_path(value: dict | None) -> tuple[bytes, ...]:
    if value is None:
        return ()
    parts = parse_path(value.get("raw", ""))
    text = value.get("text")
    if text is not None and fs.join(parts).decode("utf-8", "surrogateescape") != text:
        raise StorageError("invalid_request", "fs_path text does not match raw")
    return parts


def parse_identity(value: dict | None) -> fs.Pin | None:
    if value is None:
        return None
    try:
        return layout.pin_of(value)
    except (layout.LayoutError, ValueError, KeyError, TypeError):
        raise StorageError("invalid_request", "expected_identity") from None


def clean_text(value: str, field: str, maximum: int, *, required: bool) -> str | None:
    if value is None:
        if required:
            raise StorageError("invalid_request", field)
        return None
    value = unicodedata.normalize("NFC", value).strip()
    if (required and not value) or len(value) > maximum or any(unicodedata.category(c) == "Cc" for c in value):
        raise StorageError("invalid_request", field)
    return value


def require_pid(value: str, field: str = "principal_id") -> str:
    if not isinstance(value, str) or not HEX32.fullmatch(value):
        raise StorageError("invalid_request", field)
    return value


def strip(doc: dict, internal) -> dict:
    return {k: v for k, v in doc.items() if k not in internal}


# --------------------------------------------------------------- the service ---

class StorageApi:
    def __init__(self, engine, repo, policy: authz.Policy, statuses, relay, settings: ApiSettings, *,
                 source=None):
        self.engine, self.repo, self.policy, self.statuses, self.relay = engine, repo, policy, statuses, relay
        self.settings, self.source = settings, source
        self._binding = {"checked": False, "ok": False, "reason": "not_checked"}

    # -- context --------------------------------------------------------------------------
    def actor(self, caller: authz.Caller, principal_id: str | None) -> authz.Actor:
        caller.require("act_for_principals")
        if principal_id is None:
            raise StorageError("invalid_request", "X-Research-Principal required")
        require_pid(principal_id, "X-Research-Principal")
        self.require_bound()
        started = time.perf_counter()
        try:
            return self.statuses.verify_actor(principal_id, caller)
        finally:
            _timed("status", started)

    def access(self, actor, space_id, parts, action) -> authz.Grant:
        started = time.perf_counter()
        try:
            return self.policy.access(actor, space_id, parts, action).require()
        finally:
            _timed("authz", started)

    def decide(self, actor, space_id, parts, action) -> authz.Decision:
        started = time.perf_counter()
        try:
            return self.policy.access(actor, space_id, parts, action)
        finally:
            _timed("authz", started)

    # -- deployment binding -------------------------------------------------------------------
    def check_binding(self) -> dict:
        doc = self.repo.deployment()
        if doc is None:
            result = {"ok": False, "reason": "binding_missing"}
        elif doc.get("storage_id") != self.settings.storage_id:
            result = {"ok": False, "reason": "storage_id_mismatch"}
        elif doc.get("schema_version") != SCHEMA_VERSION:
            result = {"ok": False, "reason": "schema_version_mismatch"}
        else:
            result = {"ok": True, "reason": None}
        self._binding = {"checked": True, **result}
        return result

    def require_bound(self) -> None:
        if not self._binding["checked"]:
            self.check_binding()
        if not self._binding["ok"]:
            raise StorageError("invalid_configuration", self._binding["reason"])

    # -- grants to engine calls -------------------------------------------------------------------
    def _target(self, grant, parts, action, client_pin=None):
        space, rel, pin = authz.engine_target(grant, parts, action=action)
        if pin is not None and client_pin is not None and client_pin != pin:
            raise StorageError("identity_mismatch", "expected_identity differs from the shared object")
        return space, rel, pin or client_pin

    def _guard(self, grant: authz.Grant, fn):
        """Run an engine call for a grant. For a share, a replaced target suspends the
        share and is reported like any unavailable item (nothing about the replacement)."""
        try:
            return fn()
        except StorageError as exc:
            if exc.code == "identity_mismatch" and grant.basis == "share":
                self._suspend(grant.share, "target_identity_mismatch")
                raise StorageError("not_found", "share_target_replaced") from None
            raise

    # -- spaces ----------------------------------------------------------------------------------
    def _space_doc(self, record: dict, project: dict | None = None) -> dict:
        doc = {k: v for k, v in record.items() if k != "_id"}
        doc["state"] = "active"
        if project is not None and project.get("archived_at"):
            doc["state"], doc["archived_at"] = "archived", project["archived_at"]
        return doc

    def _bind_space(self, space_id: str, extra: dict) -> dict:
        identity = self.engine.space_identity(space_id)
        space = layout.Space.parse(space_id)
        record = {"_id": space_id, "space_id": space_id, "kind": space.kind, **extra,
                  "physical": {"storage_id": self.settings.storage_id, "relative_root": space.relative_root,
                               "identity": identity},
                  "created_at": iso()}
        stored = self.repo.insert_space(record)
        recorded = stored["physical"]["identity"]
        if (recorded["handle_type"], recorded["handle"]) != (identity["handle_type"], identity["handle"]):
            log.error("space %s directory does not match its record", space_id)
            raise StorageError("invalid_configuration", "space_identity_changed")
        return stored

    def provision(self, actor: authz.Actor) -> dict:
        """Create (idempotently) the acting principal's Personal, home and Generated spaces:
        directories first, then the immutable space records (each insert is the commit
        point for that space; a retry completes an interrupted provisioning)."""
        pid = actor.principal_id
        self.engine.provision_principal(pid)
        for kind in ("personal", "home", "generated"):
            self._bind_space(f"{kind}:{pid}", {"owner_principal_id": pid})
        return self.list_spaces(actor)

    def list_spaces(self, actor: authz.Actor) -> dict:
        pid = actor.principal_id
        spaces = []
        for kind in ("personal", "home", "generated"):
            record = self.repo.get_space(f"{kind}:{pid}")
            if record is not None:
                spaces.append(self._space_doc(record))
        for project in self.repo.projects_for_member(pid):
            record = self.repo.get_space(project["space_id"])
            if record is not None:
                spaces.append(self._space_doc(record, project))
        return {"spaces": spaces}

    # -- reading ------------------------------------------------------------------------------------
    def list_entries(self, actor, space_id: str, raw: str | None) -> dict:
        parts = parse_path(raw)
        grant = self.access(actor, space_id, parts, "list")
        space, rel, _ = self._target(grant, parts, "list")
        result = self._guard(grant, lambda: self.engine.list_directory(space, rel))
        observed = iso()
        entries = []
        for e in result["entries"]:
            entry = {"name": fs_path(e["name"]), "kind": e["kind"], "supported": e["supported"]}
            if not e["supported"]:
                reason = e.get("unsupported_reason")
                entry["unsupported_reason"] = reason if reason in UNSUPPORTED_REASONS else "unreadable"
            if e.get("mtime_ns") is not None:
                entry["snapshot"] = {"size": e.get("size") or 0, "mtime_ns": e["mtime_ns"], "ctime_ns": e["ctime_ns"],
                                     "observed_at": observed}
            entries.append(entry)
        return {"space_id": space_id, "path": fs_path(fs.join(parts)), "entries": entries}

    def metadata(self, actor, space_id: str, raw: str | None) -> dict:
        parts = parse_path(raw)
        grant = self.access(actor, space_id, parts, "metadata")
        space, rel, pin = self._target(grant, parts, "metadata")
        meta = self._guard(grant, lambda: self.engine.stat(space, rel, pin, physical=True))
        out = {"space_id": space_id, "path": fs_path(fs.join(parts)), "name": fs_path(parts[-1] if parts else b""),
               "kind": meta["kind"], "supported": meta["supported"], "access": grant.level,
               "snapshot": {"size": meta.get("size") or 0, "mtime_ns": meta["mtime_ns"], "ctime_ns": meta["ctime_ns"],
                            "observed_at": iso()}}
        if meta.get("size") is not None:
            out["size"] = meta["size"]
        if not meta["supported"]:
            out["unsupported_reason"] = meta.get("unsupported_reason") if meta.get(
                "unsupported_reason") in UNSUPPORTED_REASONS else "unreadable"
        if meta.get("physical_identity"):
            out["physical_identity"] = meta["physical_identity"]
        return out

    def open_content(self, actor, space_id: str, raw: str | None):
        """A FileReader for a streamed read. Authorization is decided once, here, at the
        start: a stream already started is not interrupted by a later revocation (the next
        request is denied). The end of the stream verifies the file did not change."""
        parts = parse_path(raw)
        grant = self.access(actor, space_id, parts, "read")
        space, rel, pin = self._target(grant, parts, "read")
        return self._guard(grant, lambda: self.engine.open_reader(space, rel, pin))

    # -- writing ------------------------------------------------------------------------------------
    def create_file(self, actor, space_id: str, raw: str | None, source) -> dict:
        parts = parse_path(raw)
        if not parts:
            raise StorageError("invalid_path", "a file name is required")
        grant = self.access(actor, space_id, parts, "create")
        space, _, _ = self._target(grant, parts, "create")
        try:
            result = self.engine.create_file(space, fs.join(parts[:-1]), parts[-1], source,
                                             max_bytes=self.settings.max_put_bytes)
        except StorageError as exc:
            if exc.reason == "max_bytes exceeded":
                raise StorageError("payload_too_large") from None
            raise
        return {"op": "create", "space_id": space_id, "path": fs_path(fs.join(parts)),
                "bytes_written": result["bytes_written"]}

    def operation(self, actor, space_id: str, body: dict) -> dict:
        op = body["op"]
        parts = parse_fs_path(body.get("path"))
        client_pin = parse_identity(body.get("expected_identity"))
        if op == "mkdir":
            if body.get("target_space_id") or body.get("target_path"):
                raise StorageError("invalid_request", "mkdir takes only path")
            grant = self.access(actor, space_id, parts, "create")
            space, rel, _ = self._target(grant, parts, "create")
            self.engine.make_directory(space, rel, parents=bool(body.get("parents")))
            return {"op": op, "space_id": space_id, "path": fs_path(fs.join(parts))}
        if not parts:
            raise StorageError("invalid_path", "the space root cannot be renamed, moved or copied")
        target_space_id = body.get("target_space_id") or space_id
        target = parse_fs_path(body.get("target_path"))
        if not target:
            raise StorageError("invalid_request", "target_path required")
        if op == "rename":
            if target_space_id != space_id or target[:-1] != parts[:-1]:
                raise StorageError("invalid_request", "rename keeps the folder; use move")
            grant = self.access(actor, space_id, parts, "rename")
            space, rel, pin = self._target(grant, parts, "rename", client_pin)
            self.engine.rename(space, rel, target[-1], pin)
            return {"op": op, "space_id": space_id, "path": fs_path(fs.join(target))}
        if op == "move":
            source = self.access(actor, space_id, parts, "remove")        # mutation of the source
            dest = self.access(actor, target_space_id, target[:-1], "create")  # independently
            sspace, srel, pin = self._target(source, parts, "remove", client_pin)
            tspace, trel, _ = self._target(dest, target[:-1], "create")
            self.engine.move(sspace, srel, tspace, trel, target[-1], pin)
            return {"op": op, "space_id": target_space_id, "path": fs_path(fs.join(target))}
        if op == "copy":
            source = self.access(actor, space_id, parts, "read")
            dest = self.access(actor, target_space_id, target[:-1], "create")
            sspace, srel, pin = self._target(source, parts, "read", client_pin)
            tspace, trel, _ = self._target(dest, target[:-1], "create")
            result = self._guard(source, lambda: self.engine.copy(sspace, srel, tspace, trel, target[-1], pin))
            return {"op": op, "space_id": target_space_id, "path": fs_path(fs.join(target)),
                    "files": result["files"], "directories": result["directories"], "bytes": result["bytes"],
                    "skipped": [{"path": fs_path(s["path"]), "reason": s["reason"]} for s in result["skipped"]]}
        raise StorageError("invalid_request", "op")

    # -- projects -----------------------------------------------------------------------------------
    def project_doc(self, doc: dict) -> dict:
        return strip(doc, PROJECT_INTERNAL)

    def create_project(self, actor, name: str, description: str | None, idempotency_key: str | None) -> tuple[dict, bool]:
        name = clean_text(name, "name", 120, required=True)
        description = clean_text(description, "description", 2000, required=False)
        pid = actor.principal_id
        creation_key = None
        if idempotency_key is not None:
            if not IDEMPOTENCY_KEY.fullmatch(idempotency_key):
                raise StorageError("invalid_request", "Idempotency-Key")
            creation_key = hashlib.sha256(f"project\0{pid}\0{idempotency_key}".encode()).hexdigest()
            project_id = creation_key[:32]  # a retry of the same request addresses the same project
            existing = self.repo.get_project(project_id)
            if existing is not None:
                if existing.get("creation_key") != creation_key:
                    raise StorageError("concurrent_change", "project id in use")
                return self.project_doc(existing), False
        else:
            project_id = new_hex32()
        space_id = f"project:{project_id}"
        self.engine.provision_project(project_id)
        self._bind_space(space_id, {"project_id": project_id})
        actor_doc = actor.event_actor()
        at = iso()
        event = new_event("project.member_added", actor=actor_doc, principals=[pid],
                          subject={"project_id": project_id, "space_id": space_id},
                          detail={"role": "owner", "grants_version": 1, "created": True})
        doc = {"_id": project_id, "project_id": project_id, "space_id": space_id, "name": name,
               "members": [{"principal_id": pid, "role": "owner", "added_at": at, "added_by": actor_doc}],
               "created_at": at, "created_by": actor_doc, "grants_version": 1, "pending_events": [event]}
        if description:
            doc["description"] = description
        if creation_key:
            doc["creation_key"] = creation_key
        stored, created = self.repo.insert_project(doc)   # the commit point
        if created:
            self.relay.flush_quietly("projects", project_id)
        return self.project_doc(stored), created

    def list_projects(self, actor) -> dict:
        return {"projects": [self.project_doc(p) for p in self.repo.projects_for_member(actor.principal_id)]}

    def get_project(self, actor, project_id: str) -> dict:
        require_pid(project_id, "project_id")
        grant = self.access(actor, f"project:{project_id}", (), "metadata")
        return self.project_doc(grant.project)

    def set_members(self, actor, project_id: str, changes: list[dict], expected_version: int | None) -> dict:
        require_pid(project_id, "project_id")
        if not changes or len(changes) > MAX_CHANGES:
            raise StorageError("invalid_request", "changes")
        seen = set()
        for change in changes:
            require_pid(change["principal_id"])
            if change["principal_id"] in seen:
                raise StorageError("invalid_request", "a principal appears twice")
            seen.add(change["principal_id"])
        eligible = set()
        for attempt in range(6):
            project = self.access(actor, f"project:{project_id}", (), "manage_members").project
            version = project["grants_version"]
            if expected_version is not None and expected_version != version:
                raise StorageError("concurrent_change", "grants_version")
            members = {m["principal_id"]: m for m in project["members"]}
            events, actor_doc, at = [], actor.event_actor(), iso()
            subject = {"project_id": project_id, "space_id": project["space_id"]}
            for change in changes:
                target, role = change["principal_id"], change["role"]
                current = members.get(target)
                if role == "removed":
                    if current is not None:
                        del members[target]
                        events.append(("project.member_removed", target, {"previous_role": current["role"]}))
                elif current is None:
                    if target not in eligible:
                        self.statuses.require_eligible(target)   # no new access for inactive principals
                        eligible.add(target)
                    members[target] = {"principal_id": target, "role": role, "added_at": at, "added_by": actor_doc}
                    events.append(("project.member_added", target, {"role": role}))
                elif current["role"] != role:
                    members[target] = {**current, "role": role}
                    events.append(("project.role_changed", target, {"previous_role": current["role"], "role": role}))
            if not events:
                return self.project_doc(project)   # idempotent: nothing changed, no event
            if not any(m["role"] == "owner" for m in members.values()):
                raise StorageError("last_owner")
            if len(members) > MAX_MEMBERS:
                raise StorageError("invalid_request", "too many members")
            new_version = version + 1
            built = [new_event(kind, actor=actor_doc, principals=[target], subject=subject,
                               detail={**detail, "grants_version": new_version}) for kind, target, detail in events]
            ordered = sorted(members.values(), key=lambda m: (m["role"] != "owner", m["added_at"], m["principal_id"]))
            if self.repo.cas_project(project_id, version, {"members": ordered}, (), built):
                self.relay.flush_quietly("projects", project_id)
                return self.project_doc(self.repo.get_project(project_id))
            time.sleep(0.005 * (attempt + 1))
        raise StorageError("concurrent_change", "membership changed concurrently")

    def set_archived(self, actor, project_id: str, archived: bool) -> dict:
        require_pid(project_id, "project_id")
        for attempt in range(6):
            project = self.access(actor, f"project:{project_id}", (), "archive").project
            if bool(project.get("archived_at")) == archived:
                return self.project_doc(project)
            version = project["grants_version"]
            kind = "project.archived" if archived else "project.unarchived"
            event = new_event(kind, actor=actor.event_actor(), principals=[m["principal_id"] for m in project["members"]],
                              subject={"project_id": project_id, "space_id": project["space_id"]},
                              detail={"grants_version": version + 1})
            ok = (self.repo.cas_project(project_id, version, {"archived_at": iso()}, (), [event]) if archived else
                  self.repo.cas_project(project_id, version, {}, ("archived_at",), [event]))
            if ok:
                self.relay.flush_quietly("projects", project_id)
                return self.project_doc(self.repo.get_project(project_id))
            time.sleep(0.005 * (attempt + 1))
        raise StorageError("concurrent_change", "project changed concurrently")

    # -- shares --------------------------------------------------------------------------------------
    def share_doc(self, doc: dict) -> dict:
        return strip(doc, SHARE_INTERNAL)

    def create_share(self, actor, space_id: str, path: dict, recipient: str, expected: dict | None) -> tuple[dict, bool]:
        if self.settings.sharing != "identity-pinned":
            raise StorageError("access_denied", "sharing_disabled")
        parts = parse_fs_path(path)
        if not parts:
            raise StorageError("invalid_request", "share a file or folder, not the whole space")
        require_pid(recipient, "recipient_principal_id")
        if recipient == actor.principal_id:
            raise StorageError("invalid_request", "owner and recipient must differ")
        grant = self.access(actor, space_id, parts, "share")
        self.statuses.require_eligible(recipient)
        space, rel, pin = self._target(grant, parts, "metadata", parse_identity(expected))
        meta = self.engine.stat(space, rel, pin, physical=True)
        if not meta["supported"] or meta["kind"] not in ("file", "directory") or "physical_identity" not in meta:
            raise StorageError("unsupported_item", "cannot share this item")
        identity = meta["physical_identity"]
        kind = "file" if meta["kind"] == "file" else "folder"
        for attempt in range(3):
            share_id = "s_" + new_hex32()
            event = new_event("share.created", actor=actor.event_actor(), principals=[recipient],
                              subject={"share_id": share_id, "space_id": space_id}, detail={"kind": kind})
            doc = {"_id": share_id, "share_id": share_id, "kind": kind, "owner_principal_id": actor.principal_id,
                   "recipient_principal_id": recipient, "access": "read", "identity_binding": "pinned_path",
                   "target": {"space_id": space_id, "path": fs_path(fs.join(parts)), "identity": identity},
                   "state": "active", "created_at": iso(), "created_by": actor.event_actor(),
                   "pending_events": [event]}
            if kind == "file":
                doc["bound_identity"] = identity
            stored, created = self.repo.insert_share(doc)
            if created:
                self.relay.flush_quietly("shares", share_id)
                return self.share_doc(stored), True
            same = (stored["target"]["identity"]["handle_type"], stored["target"]["identity"]["handle"]) == \
                   (identity["handle_type"], identity["handle"])
            if same:
                return self.share_doc(stored), False   # idempotent repeat
            # The active share points at a previous object at this path: it never applied to
            # the new one. Suspend it and grant the new object explicitly.
            self._suspend(stored, "target_identity_mismatch")
        raise StorageError("concurrent_change", "share changed concurrently")

    def list_shares(self, actor, role: str) -> dict:
        if role == "owner":
            shares = [s for s in self.repo.shares_by_owner(actor.principal_id) if s["state"] != "revoked"]
        elif role == "recipient":
            shares = [s for s in self.repo.shares_to(actor.principal_id) if s["state"] == "active"
                      and self.statuses.is_active(s["owner_principal_id"])]
        else:
            raise StorageError("invalid_request", "role")
        return {"shares": [self.share_doc(s) for s in shares]}

    def _visible_share(self, actor, share_id: str) -> dict:
        if not isinstance(share_id, str) or not re.fullmatch(r"s_[0-9a-f]{32}", share_id):
            raise StorageError("invalid_request", "share_id")
        share = self.repo.get_share(share_id)
        if share is None:
            raise StorageError("not_found")
        if share["owner_principal_id"] == actor.principal_id:
            return share
        if share["recipient_principal_id"] == actor.principal_id and share["state"] == "active":
            return share
        raise StorageError("not_found")

    def get_share(self, actor, share_id: str) -> dict:
        return self.share_doc(self._visible_share(actor, share_id))

    def revoke_share(self, actor, share_id: str) -> dict:
        share = self._visible_share(actor, share_id)
        if share["owner_principal_id"] != actor.principal_id:
            raise StorageError("access_denied", "only the owner revokes")
        event = new_event("share.revoked", actor=actor.event_actor(), principals=[share["recipient_principal_id"]],
                          subject={"share_id": share_id, "space_id": share["target"]["space_id"]})
        updated = self.repo.transition_share(share_id, ("active", "suspended"),
                                             {"state": "revoked", "revoked_at": iso(), "revoked_by": actor.event_actor()},
                                             [event])
        if updated is None:
            return self.share_doc(self.repo.get_share(share_id))   # already revoked: idempotent
        self.relay.flush_quietly("shares", share_id)
        return self.share_doc(updated)

    def _suspend(self, share: dict, reason: str) -> None:
        event = new_event("share.suspended", actor={"kind": "service", "name": "research-storage"},
                          principals=[share["recipient_principal_id"]],
                          subject={"share_id": share["share_id"], "space_id": share["target"]["space_id"]},
                          detail={"reason": reason})
        if self.repo.transition_share(share["share_id"], ("active",), {"state": "suspended", "suspended_reason": reason},
                                      [event]) is not None:
            self.relay.flush_quietly("shares", share["share_id"])

    # -- administration ------------------------------------------------------------------------------
    def invalidate_status(self, caller, principal_id: str) -> dict:
        caller.require("admin")
        return {"principal_id": principal_id, "invalidated": self.statuses.invalidate(principal_id)}

    def events(self, caller, after: str | None, limit: int) -> dict:
        caller.require("read_events")
        if after in (None, ""):
            seq = 0
        elif re.fullmatch(r"[0-9]{1,18}", after):
            seq = int(after)
        else:
            raise StorageError("invalid_request", "after")
        if not 1 <= limit <= 500:
            raise StorageError("invalid_request", "limit")
        rows = self.repo.events_after(seq, limit)
        return {"events": [r["event"] for r in rows], "cursor": str(rows[-1]["seq"] if rows else seq)}

    # -- health -----------------------------------------------------------------------------------------
    def health(self) -> dict:
        checks, observed = [], iso()

        def add(name, status, detail=None):
            entry = {"name": name, "status": status, "observed_at": observed}
            if detail:
                entry["detail"] = detail[:500]
            checks.append(entry)

        root = self.engine.health_check()
        add("storage_root", root["status"], root.get("detail"))
        try:
            binding = self.check_binding()
            add("database", "ok")
            add("deployment_binding", "ok" if binding["ok"] else "unavailable", binding["reason"])
            pending = self.repo.pending_summary()
            stale = pending["oldest_age_seconds"] is not None and \
                pending["oldest_age_seconds"] > self.settings.outbox_stale_seconds
            add("outbox", "degraded" if stale else "ok", f"pending={pending['count']}")
        except StorageError as exc:
            add("database", "unavailable", exc.reason)
        if self.source is not None:
            problem = self.source.check()
            add("principal_status_source", "degraded" if problem else "ok",
                f"{self.source.kind}: {problem}" if problem else self.source.kind)
        statuses = {c["status"] for c in checks}
        status = "unavailable" if "unavailable" in statuses else "degraded" if "degraded" in statuses else "ok"
        return {"service": "storage", "version": SERVICE_VERSION, "environment": self.settings.environment,
                "status": status, "checked_at": observed, "checks": checks}
