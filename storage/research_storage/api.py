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

Copies and moves never carry authorization with them: a share is bound to a stable
reference to one physical object in the owner's Personal (RI-3c), so a copy (a new object)
is never shared; a move within the Personal space keeps the share on the same object, and a
move to another space takes the object out of the reference's boundary (the reference becomes
``missing`` and its shares are suspended).

**References (RI-3c).** Routes under ``/v1/refs`` address an object by its reference id. Each
request first establishes, from metadata only, whether the principal has any basis for that
reference (owner or project member of its space, or an active share bound to it); without one
the answer is ``not_found`` before the filesystem is touched. Then the reference is resolved
(``refs.References.resolve``), and the operation is decided by ``Policy.access`` on the
reference's current location and performed on a descriptor pinned to its identity.
"""
from __future__ import annotations

import contextvars
import hashlib
import logging
import re
import time
import unicodedata
from dataclasses import dataclass
from datetime import datetime, timezone

from . import authz, layout, lifecycle, refs as refmod
from . import safefs as fs
from .errors import StorageError
from .metadata import B64URL, HEX32, REF_ID, SCHEMA_VERSION, b64, fs_path, iso, new_hex32, parse_iso, unb64
from .outbox import new_event

log = logging.getLogger("research_storage.api")

SERVICE_VERSION = "0.5.2"
MAX_PLAN_SHARES = 200   # folder shares planned per principal (RI-4)
MAX_REFRESH = 50          # references re-verified for a recipient's path-addressed miss or listing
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
    sharing: str = "ref"                 # ref (RI-3c durable references) | disabled
    max_put_bytes: int = 64 << 20
    outbox_stale_seconds: float = 30.0
    ref_search_seconds: float = 5.0      # bounded search for a moved object inside its space
    upload_expiry_seconds: float = 7 * 86400.0   # RI-3d: unfinished uploads untouched this long expire
    max_open_uploads: int = 64                   # unfinished uploads per principal
    mount_plan_ttl_seconds: int = 60             # RI-4: a mount plan's validity (host withdraws after it)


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


def raw_name(raw: bytes) -> str:
    return raw.rsplit(b"/", 1)[-1].decode("utf-8", "replace")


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


def mount_name(name: str) -> str:
    """A display name as one mount-point component (RI-4): no '/', NUL or control
    characters, never '.' or '..', at most 120 characters. Display only: never a source."""
    name = "".join("_" if c == "/" or unicodedata.category(c) == "Cc" else c
                   for c in unicodedata.normalize("NFC", name or "")).strip()[:120]
    return "_" if name in ("", ".", "..") else name


def strip(doc: dict, internal) -> dict:
    return {k: v for k, v in doc.items() if k not in internal}


# --------------------------------------------------------------- the service ---

class StorageApi:
    def __init__(self, engine, repo, policy: authz.Policy, statuses, relay, settings: ApiSettings, *,
                 source=None):
        self.engine, self.repo, self.policy, self.statuses, self.relay = engine, repo, policy, statuses, relay
        self.settings, self.source = settings, source
        self._binding = {"checked": False, "ok": False, "reason": "not_checked"}
        self.refs = refmod.References(engine, repo, relay, settings.storage_id,
                                      search_seconds=settings.ref_search_seconds)
        from .principals import Directory
        self.directory = Directory(source)              # INT-2: owner names in mount plans
        self.trash = lifecycle.TrashService(self)       # RI-3d
        self.uploads = lifecycle.UploadService(self)    # RI-3d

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
        decision = self.decide(actor, space_id, parts, action)
        if not decision.allowed and decision.code == "not_found" and self._refresh_shares(actor, space_id):
            decision = self.decide(actor, space_id, parts, action)   # a shared object was renamed natively
        return decision.require()

    def _refresh_shares(self, actor, space_id: str) -> bool:
        """A path-addressed request into another principal's Personal matched no grant. If
        the principal holds shares there, the shared objects may have been renamed or moved
        outside the API since their location was recorded: re-verify those references
        (bounded) so the next decision sees their current locations. True if one changed.
        Nothing is learned that the principal could not see through its shares."""
        if not space_id.startswith("personal:") or space_id == f"personal:{actor.principal_id}":
            return False
        shares = [s for s in self.repo.active_shares_to(actor.principal_id, space_id) if s.get("ref_id")]
        if not shares:
            return False
        changed = False
        for ref in list(self.repo.get_refs([s["ref_id"] for s in shares]).values())[:MAX_REFRESH]:
            if ref["state"] != "active":
                continue
            try:
                _, outcome = self.refs.resolve(ref)
                changed = changed or outcome == "relocated"
            except StorageError as exc:
                # best effort: the refresh never decides the request; the decision that
                # follows does (and fails closed on its own if storage is unavailable)
                changed = changed or exc.code in ("reference_suspended", "reference_missing")
                if exc.code not in ("reference_suspended", "reference_missing", "reference_unverifiable",
                                    "unsupported_item", "not_found"):
                    log.info("share refresh skipped: %s", exc.code)
        return changed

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
        """Run an engine call for a grant. For a share whose object is no longer at its
        recorded location (renamed, moved or replaced since), the reference is re-resolved
        (recording a relocation, or suspending the reference and its shares) and the
        path-addressed request is reported like any unavailable item: it never reaches
        another object and says nothing about what happened."""
        try:
            return fn()
        except StorageError as exc:
            if exc.code in ("identity_mismatch", "not_found") and grant.basis == "share" and grant.ref is not None:
                current = self.repo.get_ref(grant.ref["ref_id"])
                if current is not None and current["state"] == "active":
                    try:
                        self.refs.resolve(current)
                    except StorageError:
                        pass
                raise StorageError("not_found", "share_target_changed") from None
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
        if layout.pin_of(recorded) != layout.pin_of(identity):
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
            result = self.engine.rename(space, rel, target[-1], pin)
            if result.get("method") != "unchanged":
                self._after_change(lambda: self.refs.after_rename(space_id, parts, target, actor.event_actor()))
            return {"op": op, "space_id": space_id, "path": fs_path(fs.join(target))}
        if op == "move":
            source = self.access(actor, space_id, parts, "remove")        # mutation of the source
            dest = self.access(actor, target_space_id, target[:-1], "create")  # independently
            sspace, srel, pin = self._target(source, parts, "remove", client_pin)
            tspace, trel, _ = self._target(dest, target[:-1], "create")
            result = self.engine.move(sspace, srel, tspace, trel, target[-1], pin)
            if result.get("method") != "unchanged":
                self._after_change(lambda: self.refs.after_move(space_id, parts, target_space_id, target,
                                                                actor.event_actor()))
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

    @staticmethod
    def _after_change(fn) -> None:
        """Record a filesystem change in the references it moved (after the change itself).
        Best effort: if this fails, the next resolution finds each object by its handle."""
        try:
            fn()
        except Exception as exc:  # noqa: BLE001 - logged; resolution repairs
            log.warning("reference update deferred to resolution: %s", getattr(exc, "code", type(exc).__name__))

    # -- references (RI-3c) ---------------------------------------------------------------------
    def _ref_context(self, actor, ref_id: str) -> tuple[dict, str]:
        """(reference, basis) from metadata only: ``space`` (owner or project member of the
        reference's space); ``share`` (an active share bound to this reference, whose owner
        is active); ``within`` (the principal holds an active folder share in that space and
        either made this reference or its recorded location lies beneath the shared folder's:
        a recipient's reference to one item of a shared folder, spike F7/F8). A basis only
        allows the reference to be resolved: access is still decided on its current location.
        Otherwise: ``reference_suspended`` for a recipient whose share was suspended because
        the object was replaced, ``access_revoked`` for a recipient whose grant was revoked,
        else ``not_found``. None of these depends on whether the object exists, and nothing
        has touched the filesystem yet."""
        if not isinstance(ref_id, str) or not REF_ID.fullmatch(ref_id):
            raise StorageError("invalid_request", "ref_id")
        ref = self.repo.get_ref(ref_id)
        if ref is None:
            raise StorageError("not_found", "no_reference")
        self.refs.check_deployment(ref)
        space_decision = self.decide(actor, ref["space_id"], (), "metadata")
        if space_decision.allowed and space_decision.grant.basis != "share":
            return ref, "space"
        mine = [s for s in self.repo.shares_for_ref(ref_id, ("active", "suspended", "revoked"))
                if s["recipient_principal_id"] == actor.principal_id]
        owner_active = bool(mine) and self.statuses.is_active(mine[0]["owner_principal_id"])
        if owner_active and any(s["state"] == "active" for s in mine):
            return ref, "share"
        if owner_active and any(s["state"] == "suspended" and s.get("suspended_reason") == "target_identity_mismatch"
                                for s in mine):
            raise StorageError("reference_suspended", "share_suspended")
        if any(s["state"] == "revoked" for s in mine) and not any(s["state"] != "revoked" for s in mine):
            raise StorageError("access_revoked", "share_revoked")
        if not mine and self._within_share(actor, ref):
            return ref, "within"
        raise StorageError("not_found", "no_basis_for_reference")

    def _within_share(self, actor, ref: dict) -> bool:
        if not ref["space_id"].startswith("personal:") or ref["space_id"] == f"personal:{actor.principal_id}":
            return False
        shares = [s for s in self.repo.active_shares_to(actor.principal_id, ref["space_id"])
                  if s.get("ref_id") and s["kind"] == "folder"]
        if not shares or not self.statuses.is_active(shares[0]["owner_principal_id"]):
            return False
        creator = ref.get("created_by") or {}
        if creator.get("principal_id") == actor.principal_id:
            return True
        where = refmod.parts_of(ref)
        for folder in self.repo.get_refs([s["ref_id"] for s in shares]).values():
            scope = refmod.parts_of(folder)
            if folder["state"] == "active" and scope and where[:len(scope)] == scope and where != scope:
                return True
        return False

    def _ref_op(self, actor, ref_id: str, sub: tuple[bytes, ...], action: str, fn):
        """Resolve, decide on the current location, run ``fn(space, rel, pin)`` pinned to the
        referenced object. Returns (reference, basis, grant, result)."""
        ref, basis = self._ref_context(actor, ref_id)
        if ref["state"] != "active":
            if basis == "space":
                raise StorageError(refmod.state_error(ref), f"reference_{ref['state']}")
            raise StorageError("reference_suspended" if ref["state"] == "suspended" else "not_found", "reference")
        for attempt in range(2):
            try:
                ref, _ = self.refs.resolve(ref)
            except StorageError as exc:
                if basis == "share" and exc.code == "reference_missing":
                    raise StorageError("not_found", exc.reason) from None
                if basis == "within" and exc.code in ("reference_missing", "reference_suspended"):
                    raise StorageError("not_found", exc.reason) from None
                raise
            location = refmod.parts_of(ref)
            parts = location + sub
            grant = self.access(actor, ref["space_id"], parts, action)
            space, rel, pin = authz.engine_target(grant, parts, action=action,
                                                  anchor=(location, refmod.pin_of(ref)))
            try:
                return ref, basis, grant, fn(space, rel, pin)
            except StorageError as exc:
                if exc.code not in ("identity_mismatch", "not_found"):
                    raise
                fresh = self.repo.get_ref(ref_id)
                if attempt or fresh is None:
                    raise StorageError("not_found" if exc.code == "not_found" else "concurrent_change",
                                       "reference_changed_during_operation") from None
                ref = fresh   # moved between resolution and operation: resolve once more
        raise StorageError("concurrent_change", "reference")

    def create_ref(self, actor, space_id: str, path: dict, expected: dict | None) -> tuple[dict, bool]:
        """Create (or return) the reference of the object at ``path``: for the owner or a
        project member anywhere in the space; for a share recipient only beneath a shared
        folder (an item of a file share already has the share's reference). A reference
        grants nothing by itself, so this opens no path to re-sharing: sharing needs
        ownership, and every use of the reference is decided at its current location."""
        parts = parse_fs_path(path)
        if not parts:
            raise StorageError("invalid_request", "reference a file or folder, not the whole space")
        grant = self.access(actor, space_id, parts, "metadata")
        if grant.basis == "share":
            if grant.scope_kind == "file" or parts == grant.scope:
                return self.refs.public(grant.ref, full=False), False
        space, rel, pin = self._target(grant, parts, "metadata", parse_identity(expected))
        meta = self.engine.stat(space, rel, pin, physical=True)
        ref, created = self.refs.create(space_id, parts, meta, actor.event_actor())
        if not created and ref["last_path"]["raw"] != fs_path(fs.join(parts))["raw"]:
            ref = self.refs.relocate(ref, fs.join(parts), via="api", actor=actor.event_actor()) or \
                self.repo.get_ref(ref["ref_id"])
        return self.refs.public(ref, full=grant.basis != "share"), created

    def _ref_view(self, ref: dict, basis: str, grant) -> dict:
        return {"ref": self.refs.public(ref, full=basis == "space"), "access": grant.level}

    def get_ref(self, actor, ref_id: str) -> dict:
        ref, basis, grant, meta = self._ref_op(actor, ref_id, (), "metadata",
                                               lambda sp, rel, pin: self.engine.stat(sp, rel, pin, physical=True))
        out = self._ref_view(ref, basis, grant)
        out["item"] = self._meta_doc(ref["space_id"], refmod.parts_of(ref), meta, grant)
        return out

    def ref_metadata(self, actor, ref_id: str, raw: str | None) -> dict:
        sub = parse_path(raw)
        ref, basis, grant, meta = self._ref_op(actor, ref_id, sub, "metadata",
                                               lambda sp, rel, pin: self.engine.stat(sp, rel, pin, physical=True))
        out = self._meta_doc(ref["space_id"], refmod.parts_of(ref) + sub, meta, grant)
        out["ref_id"] = ref_id
        return out

    def ref_entries(self, actor, ref_id: str, raw: str | None) -> dict:
        sub = parse_path(raw)
        ref, basis, grant, result = self._ref_op(actor, ref_id, sub, "list",
                                                 lambda sp, rel, pin: self.engine.list_directory(sp, rel))
        out = self._entries_doc(ref["space_id"], refmod.parts_of(ref) + sub, result)
        out["ref_id"] = ref_id
        return out

    def open_ref_content(self, actor, ref_id: str, raw: str | None):
        sub = parse_path(raw)
        _, _, _, reader = self._ref_op(actor, ref_id, sub, "read",
                                       lambda sp, rel, pin: self.engine.open_reader(sp, rel, pin))
        return reader

    def ref_operation(self, actor, ref_id: str, body: dict) -> dict:
        """``copy`` from a reference (the only operation through a reference in RI-3c): the
        destination is authorized independently and gets an independent object that carries
        no share and no reference."""
        if body.get("op") != "copy":
            raise StorageError("invalid_request", "op")
        sub = parse_fs_path(body.get("path"))
        target_space_id = body.get("target_space_id")
        target = parse_fs_path(body.get("target_path"))
        if not target_space_id or not target:
            raise StorageError("invalid_request", "target_space_id and target_path required")
        dest = self.access(actor, target_space_id, target[:-1], "create")
        tspace, trel, _ = self._target(dest, target[:-1], "create")
        _, _, _, result = self._ref_op(actor, ref_id, sub, "read",
                                       lambda sp, rel, pin: self.engine.copy(sp, rel, tspace, trel, target[-1], pin))
        return {"op": "copy", "space_id": target_space_id, "path": fs_path(fs.join(target)), "files": result["files"],
                "directories": result["directories"], "bytes": result["bytes"],
                "skipped": [{"path": fs_path(s["path"]), "reason": s["reason"]} for s in result["skipped"]]}

    def reconfirm_ref(self, actor, ref_id: str, expected: dict | None, resume_shares: bool) -> dict:
        """The owner (or a member with write access to a project) confirms that the object now
        at the reference's location is the referenced item: the reference is bound to it
        (``ref.reconfirmed``) and, if asked, the shares its loss suspended are resumed. The
        caller must name the identity it confirms (``expected_identity``, from metadata it
        read), so a replacement in the meantime cannot be confirmed by accident."""
        pin = parse_identity(expected)
        if pin is None:
            raise StorageError("invalid_request", "expected_identity required")
        ref, basis = self._ref_context(actor, ref_id)
        if basis != "space":
            raise StorageError("access_denied", "only the owner confirms a reference")
        parts = refmod.parts_of(ref)
        grant = self.access(actor, ref["space_id"], parts, "rename")
        space, rel, _ = self._target(grant, parts, "metadata")
        meta = self.engine.stat(space, rel, pin, physical=True)

        def eligible(pid: str) -> bool:
            try:
                self.statuses.require_eligible(pid)
                return True
            except StorageError:
                return False
        updated, resumed = self.refs.reconfirm(ref, meta, actor.event_actor(), resume_shares=bool(resume_shares),
                                               eligible=eligible)
        return {"ref": self.refs.public(updated, full=True), "resumed_shares": resumed}

    def _meta_doc(self, space_id, parts, meta, grant) -> dict:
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

    @staticmethod
    def _entries_doc(space_id, parts, result) -> dict:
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

    # -- trash and uploads (RI-3d; lifecycle.py) ---------------------------------------------------
    def trash_item(self, actor, space_id: str, path: dict, expected: dict | None) -> dict:
        return self.trash.trash(actor, space_id, path, expected)

    def list_trash(self, actor, space_id: str) -> dict:
        return self.trash.list(actor, space_id)

    def restore_trash(self, actor, trash_id: str, target_path: dict | None = None, on_conflict: str = "fail") -> dict:
        return self.trash.restore(actor, trash_id, target_path, on_conflict)

    def purge_trash(self, actor, trash_id: str) -> dict:
        return self.trash.purge(actor, trash_id)

    def maintenance(self) -> dict:
        return lifecycle.maintenance(self)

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

    def update_project(self, actor, project_id: str, name: str | None, description: str | None,
                       expected_version: int | None = None) -> dict:
        """INT-2: rename a project or edit its description (project owners). The project id, its
        space and every grant are unchanged; a rename changes only the name shown in mount plans
        (``Projects/<name>``), so members' views follow it within one reconciliation."""
        require_pid(project_id, "project_id")
        if name is None and description is None:
            raise StorageError("invalid_request", "give name or description")
        new_name = clean_text(name, "name", 120, required=True) if name is not None else None
        new_description = clean_text(description, "description", 2000, required=False) if description is not None \
            else None
        for attempt in range(6):
            project = self.access(actor, f"project:{project_id}", (), "edit").project
            version = project["grants_version"]
            if expected_version is not None and expected_version != version:
                raise StorageError("concurrent_change", "grants_version")
            changes, unset, detail = {}, (), {}
            if new_name is not None and new_name != project["name"]:
                changes["name"] = new_name
                detail["previous_name"] = project["name"]
            if description is not None and (new_description or "") != project.get("description", ""):
                if new_description:
                    changes["description"] = new_description
                else:
                    unset = ("description",)
                detail["description_changed"] = True
            if not changes and not unset:
                return self.project_doc(project)   # idempotent
            event = new_event("project.updated", actor=actor.event_actor(),
                              principals=[m["principal_id"] for m in project["members"]],
                              subject={"project_id": project_id, "space_id": project["space_id"]},
                              detail={**detail, "grants_version": version + 1})
            if self.repo.cas_project(project_id, version, changes, unset, [event]):
                self.relay.flush_quietly("projects", project_id)
                return self.project_doc(self.repo.get_project(project_id))
            time.sleep(0.005 * (attempt + 1))
        raise StorageError("concurrent_change", "project changed concurrently")

    # -- people directory (INT-2) -------------------------------------------------------------------
    def people(self, actor, query: str | None, username: str | None, principal_ids: list[str] | None,
               limit: int) -> dict:
        """Eligible principals (active, with some research application's ``user`` role) for an
        active acting principal: principal id, username and display name only."""
        if not 1 <= limit <= 50:
            raise StorageError("invalid_request", "limit")
        if sum(x is not None for x in (query, username, principal_ids)) > 1:
            raise StorageError("invalid_request", "give one of q, username, principal_id")
        if query is not None and not re.fullmatch(r"[a-z0-9._-]{1,32}", query):
            raise StorageError("invalid_request", "q")
        if username is not None and not re.fullmatch(r"[a-z][a-z0-9._-]{1,31}", username):
            raise StorageError("invalid_request", "username")
        if principal_ids is not None:
            if not 1 <= len(principal_ids) <= 50:
                raise StorageError("invalid_request", "principal_id")
            for pid in principal_ids:
                require_pid(pid)
        if self.source is None or not hasattr(self.source, "people"):
            raise StorageError("principal_status_unavailable", "no_directory")
        from .principals import SourceUnavailable
        try:
            people = self.source.people(query=query, username=username,
                                        principal_ids=set(principal_ids) if principal_ids else None, limit=limit)
        except SourceUnavailable as exc:
            raise StorageError("principal_status_unavailable", f"source:{exc}") from None
        return {"people": people}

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

    def create_share(self, actor, space_id: str | None, path: dict | None, recipient: str, expected: dict | None,
                     ref_id: str | None = None) -> tuple[dict, bool]:
        """A read-only grant of one file or folder of the acting principal's Personal space to
        one recipient, bound to the object's stable reference (``identity_binding: ref``).
        Either ``ref_id`` (an existing reference) or ``space_id`` + ``path`` (the reference is
        created or reused). Idempotent per (reference, recipient)."""
        if self.settings.sharing != "ref":
            raise StorageError("access_denied", "sharing_disabled")
        require_pid(recipient, "recipient_principal_id")
        if recipient == actor.principal_id:
            raise StorageError("invalid_request", "owner and recipient must differ")
        if ref_id is not None:
            if space_id is not None or path is not None:
                raise StorageError("invalid_request", "give ref_id or space_id and path, not both")
            pin = parse_identity(expected)
            ref, _, _, meta = self._ref_op(actor, ref_id, (), "share",
                                           lambda sp, rel, p: self.engine.stat(sp, rel, p, physical=True))
            if pin is not None and not refmod.same_identity(ref["identity"], expected):
                raise StorageError("identity_mismatch", "expected_identity differs from the reference")
            self.statuses.require_eligible(recipient)
        else:
            if space_id is None or path is None:
                raise StorageError("invalid_request", "ref_id or space_id and path required")
            parts = parse_fs_path(path)
            if not parts:
                raise StorageError("invalid_request", "share a file or folder, not the whole space")
            grant = self.access(actor, space_id, parts, "share")
            self.statuses.require_eligible(recipient)
            space, rel, pin = self._target(grant, parts, "metadata", parse_identity(expected))
            meta = self.engine.stat(space, rel, pin, physical=True)
            ref, created_ref = self.refs.create(space_id, parts, meta, actor.event_actor())
            if not created_ref and ref["last_path"]["raw"] != fs_path(fs.join(parts))["raw"]:
                ref = self.refs.relocate(ref, fs.join(parts), via="api", actor=actor.event_actor()) or \
                    self.repo.get_ref(ref["ref_id"])
        if ref["state"] != "active" or not ref["space_id"].startswith("personal:"):
            raise StorageError("not_found", "reference_not_shareable")
        kind = "file" if ref["kind"] == "file" else "folder"
        for attempt in range(3):
            share_id = "s_" + new_hex32()
            event = new_event("share.created", actor=actor.event_actor(), principals=[recipient],
                              subject={"share_id": share_id, "space_id": ref["space_id"], "ref_id": ref["ref_id"]},
                              detail={"kind": kind})
            doc = {"_id": share_id, "share_id": share_id, "kind": kind, "owner_principal_id": actor.principal_id,
                   "recipient_principal_id": recipient, "access": "read", "identity_binding": "ref",
                   "ref_id": ref["ref_id"],
                   "target": {"space_id": ref["space_id"], "path": ref["last_path"], "identity": ref["identity"]},
                   "state": "active", "created_at": iso(), "created_by": actor.event_actor(),
                   "pending_events": [event]}
            if kind == "file":
                doc["bound_identity"] = ref["identity"]
            stored, created = self.repo.insert_share(doc)
            if created:
                self.relay.flush_quietly("shares", share_id)
            return self.share_doc(stored), created
        raise StorageError("concurrent_change", "share changed concurrently")

    def list_shares(self, actor, role: str) -> dict:
        """Grants made (owner) or received (recipient), with the current state and location of
        each grant's reference (``refs``). For a recipient the references are re-verified
        first (bounded), so a renamed shared object is listed where it is now; grants whose
        reference became unusable are no longer listed (the frontend refreshes its list)."""
        if role == "owner":
            shares = [s for s in self.repo.shares_by_owner(actor.principal_id) if s["state"] != "revoked"]
        elif role == "recipient":
            shares = [s for s in self.repo.shares_to(actor.principal_id) if s["state"] == "active"
                      and self.statuses.is_active(s["owner_principal_id"])]
        else:
            raise StorageError("invalid_request", "role")
        ids = [s["ref_id"] for s in shares if s.get("ref_id")]
        refs = self.repo.get_refs(ids)
        if role == "recipient":
            for ref in list(refs.values())[:MAX_REFRESH]:
                if ref["state"] == "active":
                    try:
                        refs[ref["ref_id"]], _ = self.refs.resolve(ref)
                    except StorageError as exc:
                        if exc.code in ("storage_unavailable", "storage_timeout", "metadata_unavailable"):
                            raise
                        refs[ref["ref_id"]] = self.repo.get_ref(ref["ref_id"]) or ref   # listed as recorded
            shares = [s for s in shares if refs.get(s.get("ref_id"), {}).get("state") == "active"]
            refs = {s["ref_id"]: refs[s["ref_id"]] for s in shares}
        return {"shares": [self.share_doc(s) for s in shares],
                "refs": {i: self.refs.public(r, full=role == "owner") for i, r in refs.items()}}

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
        subject = {"share_id": share_id, "space_id": share["target"]["space_id"]}
        if share.get("ref_id"):
            subject["ref_id"] = share["ref_id"]
        event = new_event("share.revoked", actor=actor.event_actor(), principals=[share["recipient_principal_id"]],
                          subject=subject)
        updated = self.repo.transition_share(share_id, ("active", "suspended"),
                                             {"state": "revoked", "revoked_at": iso(), "revoked_by": actor.event_actor()},
                                             [event])
        if updated is None:
            return self.share_doc(self.repo.get_share(share_id))   # already revoked: idempotent
        self.relay.flush_quietly("shares", share_id)
        return self.share_doc(updated)

    # -- administration ------------------------------------------------------------------------------
    def invalidate_status(self, caller, principal_id: str) -> dict:
        caller.require("admin")
        return {"principal_id": principal_id, "invalidated": self.statuses.invalidate(principal_id)}

    # -- mount plans (RI-4) -------------------------------------------------------------------------
    def mount_plan(self, caller, principal_id: str, application: str | None) -> dict:
        """The principal's desired native filesystem view (contract mount-plan): derived on
        request from the same records ``Policy.access`` decides from, never stored. Only the
        host mount service reads it (``read_mount_plans``); it applies the plan and never
        decides. An inactive or unknown principal, or one without the application's ``user``
        role, gets an authoritative **empty** plan (every mount is withdrawn); a status that
        cannot be verified is ``principal_status_unavailable`` (the host keeps its last plan
        until ``valid_until``, then withdraws delegated entries)."""
        caller.require("read_mount_plans")
        require_pid(principal_id)
        if application is not None and not re.fullmatch(r"[a-z][a-z0-9-]{1,31}", application):
            raise StorageError("invalid_request", "application")
        self.require_bound()
        at = time.time()
        plan = {"principal_id": principal_id, "grants_version": max(1, self.repo.last_event_seq()),
                "generated_at": iso(), "storage_id": self.settings.storage_id, "entries": []}
        plan["valid_until"] = iso(datetime.fromtimestamp(at + self.settings.mount_plan_ttl_seconds, timezone.utc))
        try:
            status = self.statuses.current(principal_id)
        except StorageError as exc:
            if exc.code == "principal_not_active":
                return plan
            raise
        if application is not None and "user" not in status.get("applications", {}).get(application, []):
            return plan
        entries, used = plan["entries"], set()

        def entry(container_path, space_id, raw, identity, access, flags, basis):
            key = f"{space_id}\0{b64(raw)}\0{access}\0{container_path}".encode("utf-8", "surrogateescape")
            entries.append({"entry_id": "m_" + hashlib.sha256(key).hexdigest()[:32], "container_path": container_path,
                            "source": {"space_id": space_id, "path": fs_path(raw), "identity": identity},
                            "access": access, "required_flags": flags, "basis": basis})

        def unique(prefix, name):
            name = mount_name(name)
            candidate, n = name, 1
            while f"{prefix}/{candidate}" in used:
                n += 1
                candidate = f"{name} ({n})"
            used.add(f"{prefix}/{candidate}")
            return f"{prefix}/{candidate}"

        own = {kind: self.repo.get_space(f"{kind}:{principal_id}") for kind in ("personal", "home", "generated")}
        for kind, record in own.items():
            if record is not None and record["physical"].get("storage_id") != self.settings.storage_id:
                raise StorageError("invalid_configuration", "space_storage_id_mismatch")
        if own["personal"]:
            entry("Personal", own["personal"]["space_id"], b"", own["personal"]["physical"]["identity"], "rw",
                  ["nosuid", "nodev"], {"kind": "own_personal"})
        if own["generated"]:
            entry("Generated", own["generated"]["space_id"], b"", own["generated"]["physical"]["identity"], "ro",
                  ["ro", "nosuid", "nodev", "nosymfollow", "noexec"], {"kind": "own_generated"})
        if own["home"]:
            plan["home"] = {"space_id": own["home"]["space_id"], "identity": own["home"]["physical"]["identity"],
                            "required_flags": ["nosuid", "nodev"]}
        for project in sorted(self.repo.projects_for_member(principal_id), key=lambda p: (p["name"], p["project_id"])):
            record = self.repo.get_space(project["space_id"])
            if record is None or record["physical"].get("storage_id") != self.settings.storage_id:
                continue
            archived = bool(project.get("archived_at"))
            entry(unique("Projects", project["name"]), project["space_id"], b"", record["physical"]["identity"],
                  "ro" if archived else "rw",
                  ["ro", "nosuid", "nodev", "nosymfollow"] if archived else ["nosuid", "nodev", "nosymfollow"],
                  {"kind": "project_archived" if archived else "project_member", "project_id": project["project_id"]})
        if self.settings.sharing == "ref":
            shares = [s for s in self.repo.shares_to(principal_id) if s["state"] == "active" and s.get("ref_id")
                      and s.get("kind") == "folder" and s.get("identity_binding") == "ref"]
            refs = self.repo.get_refs([s["ref_id"] for s in shares])
            usable = []
            for share in sorted(shares, key=lambda s: s["share_id"])[:MAX_PLAN_SHARES]:
                ref = refs.get(share["ref_id"])
                owner = share["owner_principal_id"]
                if (ref is None or ref["state"] != "active" or ref["kind"] != "directory"
                        or ref["space_id"] != f"personal:{owner}" or ref.get("storage_id") != self.settings.storage_id
                        or not self.statuses.is_active(owner)):
                    continue
                try:
                    ref, _ = self.refs.resolve(ref)      # follow a native rename before planning
                except StorageError as exc:
                    if exc.code in ("storage_unavailable", "storage_timeout", "metadata_unavailable"):
                        raise
                    continue                             # unusable or unprovable: not mounted
                raw = unb64(ref["last_path"]["raw"])
                if raw:
                    usable.append((share, ref, raw))
            # INT-2: Shared/<owner username>/<folder>. Names are presentation only (the entry's
            # source and identity are what is mounted); collisions get " (2)", " (3)", … in a
            # deterministic order: owners by (name, principal id), folders by (name, share id).
            owners = sorted({s["owner_principal_id"] for s, _, _ in usable})
            names = self.directory.usernames(owners)
            labels, taken = {}, set()
            for owner in sorted(owners, key=lambda o: (names.get(o) or o, o)):
                base = mount_name(names.get(owner) or owner)[:56]
                label, n = base, 1
                while label in taken:
                    n += 1
                    label = f"{base} ({n})"
                taken.add(label)
                labels[owner] = label
            for share, ref, raw in sorted(usable, key=lambda u: (labels[u[0]["owner_principal_id"]],
                                                                 raw_name(u[2]), u[0]["share_id"])):
                entry(unique(f"Shared/{labels[share['owner_principal_id']]}", raw_name(raw)), ref["space_id"],
                      raw, ref["identity"], "ro", ["ro", "nosuid", "nodev", "nosymfollow"],
                      {"kind": "folder_share", "share_id": share["share_id"]})
        return plan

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
