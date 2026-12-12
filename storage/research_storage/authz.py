"""The single storage access decision point (RI-3b, D-05, D-60).

    access(actor, space_id, path, action) -> Decision

Every externally reachable storage operation is authorized here, at the moment of use,
from current metadata (nothing is cached except the bounded principal-status mirror, which
``principals`` verifies before an ``Actor`` exists). Deny is the default: an operation runs
only with the ``Grant`` an allowing decision returns, and the grant narrows what the engine
may touch (``engine_target``).

What never grants access: the caller's view of the frontend; ownership or role fields in a
request; a username; knowing a space id or a path; an earlier successful decision; a role
claim from the calling service. Inputs are the immutable ``principal_id`` (verified active),
the authenticated calling service (``Caller``) and the records in ``research_storage``.

**Grant sources** (``_candidates``; ordered, extensible). A future administrator-defined
custom directory assigned to principals or groups, read-only or read-write, optionally
visible only to some applications, is one more source here and one more space kind; the
``Caller.application`` is already an input for that visibility rule (ARCHITECTURE §11).

* *owner*: ``personal:<pid>``, ``home:<pid>`` (read-write) and ``generated:<pid>``
  (read-only to file operations) of the acting principal;
* *project*: the acting principal's membership in ``project:<id>`` (owner or member; both
  read-write; read-only while archived; owners administer membership and archive);
* *share*: an active share of an object in another principal's Personal, read-only,
  limited to the shared object (a file) or the subtree beneath it (a folder). Since RI-3c a
  share is bound to a **stable reference** (``identity_binding: ref``): its scope is the
  reference's last *verified* location and its pin the reference's physical identity
  (``engine_target`` checks it on the operation's descriptor). A share grants nothing while
  its reference is not ``active`` (object replaced, missing or moved out of the space), when
  the reference belongs to another storage deployment, or when the share's owner is not
  active. RI-3b ``pinned_path`` grants grant nothing any more (D-70): they were a
  development mechanism and are discarded by an explicit operator procedure.

References never add a decision point: the reference layer (``refs``) only keeps the
recorded location of an object correct (or marks the reference unusable); every operation
through a reference is decided here, on the reference's current location.

**Disclosure.** Without any grant on the space and path the answer is ``not_found``, the
same as for an absent item. With a read grant, a mutation is ``read_only_space`` and an
administrative action ``access_denied``: the principal already sees the item.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from . import layout
from . import safefs as fs
from .errors import StorageError
from .metadata import unb64

READ_ACTIONS = frozenset({"list", "metadata", "read"})
WRITE_ACTIONS = frozenset({"create", "rename", "remove"})
SHARE_ACTIONS = frozenset({"share"})
PROJECT_ADMIN_ACTIONS = frozenset({"manage_members", "archive", "edit"})
ACTIONS = READ_ACTIONS | WRITE_ACTIONS | SHARE_ACTIONS | PROJECT_ADMIN_ACTIONS

_RANK = {"owner": 4, "project_owner": 4, "project_member": 3, "share": 1}


@dataclass(frozen=True)
class Caller:
    """The authenticated calling service (token + SO_PEERCRED), never a person."""
    client_id: str
    application: str | None
    capabilities: frozenset
    peer_uid: int

    def require(self, capability: str) -> None:
        if capability not in self.capabilities:
            raise StorageError("client_not_permitted", f"missing capability {capability}")


@dataclass(frozen=True)
class Actor:
    """A research principal on whose behalf a verified caller acts; exists only after the
    principal-status mirror proved the principal active (and allowed the application)."""
    principal_id: str
    caller: Caller
    status: dict = field(compare=False, repr=False)

    def event_actor(self) -> dict:
        actor = {"kind": "principal", "principal_id": self.principal_id}
        actor["application"] = self.caller.application or "unknown"
        return actor


@dataclass(frozen=True)
class Grant:
    basis: str                      # owner | project_owner | project_member | share
    level: str                      # read | write
    space: layout.Space             # parsed space (no binding)
    record: dict                    # spaces record (immutable physical binding)
    scope: tuple[bytes, ...] = ()   # what the grant covers inside the space (() = all)
    scope_kind: str = "space"       # space | folder | file
    share: dict | None = None
    project: dict | None = None
    ref: dict | None = None         # share grants: the reference the share is bound to

    @property
    def pin(self) -> fs.Pin | None:
        if self.share is None or self.ref is None:
            return None
        return layout.pin_of(self.ref["identity"])


@dataclass(frozen=True)
class Decision:
    allowed: bool
    action: str
    code: str | None = None
    grant: Grant | None = None

    def require(self) -> Grant:
        if not self.allowed:
            raise StorageError(self.code or "not_found", f"denied:{self.action}")
        return self.grant


def parse_space(space_id: str) -> layout.Space:
    try:
        return layout.Space.parse(space_id)
    except layout.LayoutError:
        raise StorageError("invalid_request", "space_id") from None


def ref_parts(ref: dict) -> tuple[bytes, ...]:
    return fs.split_path(unb64(ref["last_path"]["raw"]))


class Policy:
    """``access`` over a repository and a principal-status verifier."""

    def __init__(self, repo, statuses, storage_id: str):
        self.repo = repo
        self.statuses = statuses
        self.storage_id = storage_id

    # -- the decision ----------------------------------------------------------------------
    def access(self, actor: Actor, space_id: str, parts: tuple[bytes, ...], action: str) -> Decision:
        if action not in ACTIONS:
            raise ValueError(f"unknown action {action}")
        space = parse_space(space_id)
        candidates = list(self._candidates(actor, space, parts))
        if not candidates:
            return Decision(False, action, "not_found")
        grant = max(candidates, key=lambda g: (_RANK[g.basis], len(g.scope)))
        if action in READ_ACTIONS:
            return Decision(True, action, grant=grant)
        if action in WRITE_ACTIONS:
            if grant.level == "write":
                return Decision(True, action, grant=grant)
            return Decision(False, action, "read_only_space", grant)
        if action in SHARE_ACTIONS:
            if grant.basis == "owner" and space.kind == "personal":
                return Decision(True, action, grant=grant)
            return Decision(False, action, "access_denied", grant)
        # project administration
        if grant.basis == "project_owner":
            return Decision(True, action, grant=grant)
        return Decision(False, action, "access_denied", grant)

    # -- grant sources ----------------------------------------------------------------------
    def _record(self, space: layout.Space) -> dict | None:
        record = self.repo.get_space(space.space_id)
        if record is None:
            return None
        if record.get("physical", {}).get("storage_id") != self.storage_id:
            raise StorageError("invalid_configuration", "space_storage_id_mismatch")
        return record

    def _candidates(self, actor: Actor, space: layout.Space, parts: tuple[bytes, ...]):
        pid = actor.principal_id
        if space.kind in ("personal", "home", "generated") and space.owner == pid:
            record = self._record(space)
            if record is not None:
                # Generated Results (INT-1, the narrow RI-6 write path): the owner's own generated
                # space is writable only through a client holding publish_generated (the application
                # publishing that principal's computation outputs). Native mounts stay read-only.
                level = "write" if space.kind != "generated" or "publish_generated" in actor.caller.capabilities \
                    else "read"
                yield Grant("owner", level, space, record)
            return
        if space.kind == "project":
            project = self.repo.get_project(space.owner)
            if project is None:
                return
            member = next((m for m in project["members"] if m["principal_id"] == pid), None)
            if member is None:
                return
            record = self._record(space)
            if record is None:  # the project document is written after its space record
                raise StorageError("invalid_configuration", "project_space_record_missing")
            level = "read" if project.get("archived_at") else "write"
            yield Grant("project_" + member["role"], level, space, record, project=project)
            return
        if space.kind == "personal":
            shares = [s for s in self.repo.active_shares_to(pid, space.space_id)
                      if s.get("identity_binding") == "ref" and s.get("ref_id")]
            if not shares:
                return
            refs = self.repo.get_refs([s["ref_id"] for s in shares])
            matching = []
            for share in shares:
                ref = refs.get(share["ref_id"])
                if (ref is None or ref["state"] != "active" or ref["space_id"] != space.space_id
                        or ref.get("storage_id") != self.storage_id):
                    continue  # an unusable reference grants nothing, whatever the share says
                target = ref_parts(ref)
                if not target:
                    continue
                if ref["kind"] == "file" and share["kind"] == "file" and parts == target:
                    matching.append((share, ref, target, "file"))
                elif ref["kind"] == "directory" and share["kind"] == "folder" and parts[:len(target)] == target:
                    matching.append((share, ref, target, "folder"))
            if not matching or not self.statuses.is_active(space.owner):
                return  # a disabled share owner suspends what they shared
            record = self._record(space)
            if record is None:
                return
            for share, ref, target, kind in matching:
                yield Grant("share", "read", space, record, scope=target, scope_kind=kind, share=share, ref=ref)


def engine_target(grant: Grant, parts: tuple[bytes, ...], *, action: str,
                  anchor: tuple[tuple[bytes, ...], fs.Pin] | None = None) -> tuple[layout.Space, bytes, fs.Pin | None]:
    """The narrowed engine call for an allowed decision: (space, relative path, pin).

    Owner and project grants address the whole space, bound to the recorded space
    directory. Share grants never address more than the shared object:

    * *item mode* (the shared object itself, any action but ``list``; a file share
      always): the operation addresses the object by name in its parent and requires its
      handle to equal the share's pin;
    * *scope mode* (beneath a shared folder, or listing it): the operation's base is the
      shared folder, walked without following anything and pinned on the descriptor the
      operation continues from.

    A replaced object therefore fails (``identity_mismatch``) inside the operation; a
    renamed or moved one is simply absent at the recorded location (``not_found``); the
    reference layer then re-resolves it. Neither ever exposes another object.

    ``anchor`` (RI-3c, operations addressed through a reference by an owner or a project
    member): the referenced object's location and pin, applied the same way, so an
    operation through a reference never reaches anything but the referenced object (or
    what is beneath a referenced directory)."""
    binding = layout.pin_of(grant.record["physical"]["identity"])
    publish = grant.space.kind == "generated" and grant.basis == "owner" and grant.level == "write"
    base = layout.Space(grant.space.kind, grant.space.owner, binding=binding, publish=publish)
    if grant.basis == "share" and not (anchor is not None and grant.scope_kind == "folder"
                                       and anchor[0][:len(grant.scope)] == grant.scope and anchor[0] != grant.scope):
        scope, pin, scope_kind = grant.scope, grant.pin, grant.scope_kind
        if pin is None:
            raise StorageError("not_found", "share_without_reference")
    elif anchor is not None:
        # an owner's or member's reference, or a recipient's reference to an item beneath a
        # folder share (never wider than the share: the decision above matched parts in it)
        scope, pin = anchor
        scope_kind = "folder" if parts[:len(scope)] == scope and (len(parts) > len(scope) or action == "list") \
            else "file"
        if parts[:len(scope)] != scope or not scope:
            raise StorageError("not_found", "outside_reference")
    else:
        return base, fs.join(parts), None
    if scope_kind == "file" or (parts == scope and action != "list"):
        if parts != scope:
            raise StorageError("not_found", "outside_reference")
        parent = layout.Space(base.kind, base.owner, binding=binding, scope=scope[:-1], publish=publish)
        return parent, scope[-1], pin
    view = layout.Space(base.kind, base.owner, binding=binding, scope=scope, scope_pin=pin, publish=publish)
    return view, fs.join(parts[len(scope):]), None
