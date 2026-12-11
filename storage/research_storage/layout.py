"""Canonical persistent layout (docs/ARCHITECTURE.md §5) and directory provisioning.

    $RI_STORAGE_ROOT/
      .research-storage-root.json          marker (storage-root-marker), infrastructure only
      users/<principal_id>/personal/       space personal:<pid>   -> /research/Personal
      users/<principal_id>/home/           space home:<pid>       -> persistent Jupyter home
      users/<principal_id>/trash/          recoverable trash       (infrastructure; RI-3d)
      users/<principal_id>/uploads/        resumable upload staging (infrastructure; RI-3d)
      projects/<project_id>/files/         space project:<id>     -> /research/Projects/<name>
      projects/<project_id>/trash/         project trash           (infrastructure; RI-3d)
      generated/<principal_id>/            space generated:<pid>  -> /research/Generated (ro)
      staging/                             engine copy/create staging (infrastructure; D-53)

Physical paths come only from immutable 32-hex principal and project ids, never from a
username or a display name, so a rename never moves data and a username can never name a
directory. A shared file or folder is the owner's single physical object; nothing is
duplicated to share it. Scratch is a separate root and never appears here.

Only the four *space* trees (``personal``, ``home``, ``files``, ``generated``) are reachable
by ordinary file operations. The marker, ``trash``, ``uploads`` and ``staging`` are
infrastructure-owned and have no ``Space``, so no relative path can name them.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from . import safefs as fs

USERS, PROJECTS, GENERATED, STAGING = b"users", b"projects", b"generated", b"staging"
PERSONAL, HOME, TRASH, UPLOADS, FILES = b"personal", b"home", b"trash", b"uploads", b"files"
TOP_LEVEL = (USERS, PROJECTS, GENERATED, STAGING)
PRINCIPAL_AREAS = (PERSONAL, HOME, TRASH, UPLOADS)
PROJECT_AREAS = (FILES, TRASH)

ID_RE = re.compile(r"^[0-9a-f]{32}$")
SPACE_RE = re.compile(r"^(personal|home|project|generated):([0-9a-f]{32})$")
KINDS = ("personal", "home", "project", "generated")

# Names that ordinary operations never create (and that listings mark unsupported):
# NFS silly-rename files, and the root marker name (reserved everywhere to avoid confusion).
RESERVED_PREFIXES = (b".nfs",)
RESERVED_NAMES = (b".research-storage-root.json",)


class LayoutError(ValueError):
    pass


def check_id(value: str, what: str = "id") -> bytes:
    if not isinstance(value, str) or not ID_RE.fullmatch(value):
        raise LayoutError(f"{what} must be 32 lowercase hex (an immutable id, never a username)")
    return value.encode("ascii")


def reserved(name: bytes) -> bool:
    return name in RESERVED_NAMES or name.startswith(RESERVED_PREFIXES)


@dataclass(frozen=True)
class Space:
    """A space, optionally narrowed for one authorized operation (RI-3b).

    ``binding``: the space directory's recorded handle (``spaces`` record); when set, the
    operation fails closed (``space_identity_changed``) if the directory was replaced.
    ``scope``: components beneath the space directory that become the operation's base
    (a shared folder, or a shared file's parent); ``scope_pin``: the handle the scope
    directory must have. Paths given to an operation are relative to the scope. These
    fields are not part of equality: a narrowed space is still the same space."""
    kind: str
    owner: str  # principal_id, or project_id for kind 'project'
    binding: fs.Pin | None = field(default=None, compare=False)
    scope: tuple[bytes, ...] = field(default=(), compare=False)
    scope_pin: fs.Pin | None = field(default=None, compare=False)
    # INT-1: an operation the policy authorized as a publication into the owner's own Generated
    # space (publish_generated client). Never set from a request; only authz.engine_target sets it.
    publish: bool = field(default=False, compare=False)

    def __post_init__(self):
        if self.kind not in KINDS:
            raise LayoutError("unknown space kind")
        check_id(self.owner)
        object.__setattr__(self, "scope", tuple(fs.validate_component(p) for p in self.scope))
        if self.scope_pin is not None and not self.scope:
            raise LayoutError("scope_pin needs a scope")

    @classmethod
    def parse(cls, space_id: str) -> "Space":
        match = SPACE_RE.fullmatch(space_id or "")
        if not match:
            raise LayoutError("space_id must be <kind>:<32 hex>")
        return cls(match.group(1), match.group(2))

    @property
    def space_id(self) -> str:
        return f"{self.kind}:{self.owner}"

    @property
    def components(self) -> tuple[bytes, ...]:
        oid = self.owner.encode("ascii")
        if self.kind == "personal":
            return (USERS, oid, PERSONAL)
        if self.kind == "home":
            return (USERS, oid, HOME)
        if self.kind == "project":
            return (PROJECTS, oid, FILES)
        return (GENERATED, oid)

    @property
    def relative_root(self) -> str:
        """The space contract's physical.relative_root."""
        return fs.join(self.components).decode("ascii")

    @property
    def writable(self) -> bool:
        """Generated Results are written only by an authorized publication (``publish``)."""
        return self.kind != "generated" or self.publish


def provision_principal(anchor: fs.Anchor, principal_id: str, *, uid: int, gid: int) -> dict:
    """Idempotent: users/<pid>/{personal,home,trash,uploads} and generated/<pid>. Existing
    directories are validated (owner, 0700), never repaired or replaced."""
    pid = check_id(principal_id, "principal_id")
    created = []
    with fs.root_node(anchor) as top:
        with fs.walk(anchor, (USERS,)) as users:
            fs.validate_owned_directory(users.info, uid=uid, gid=gid)
            home, made = fs.ensure_directory(anchor, users, pid, uid=uid, gid=gid)
            with home:
                if made:
                    created.append(f"users/{principal_id}")
                for area in PRINCIPAL_AREAS:
                    node, made = fs.ensure_directory(anchor, home, area, uid=uid, gid=gid)
                    node.close()
                    if made:
                        created.append(f"users/{principal_id}/{area.decode()}")
                fs.fsync_directory(anchor, home)
        with fs.walk(anchor, (GENERATED,)) as generated:
            fs.validate_owned_directory(generated.info, uid=uid, gid=gid)
            node, made = fs.ensure_directory(anchor, generated, pid, uid=uid, gid=gid)
            node.close()
            if made:
                created.append(f"generated/{principal_id}")
        fs.fsync_directory(anchor, top)
    return {"principal_id": principal_id, "created": created}


def provision_project(anchor: fs.Anchor, project_id: str, *, uid: int, gid: int) -> dict:
    """Idempotent: projects/<id>/{files,trash}."""
    oid = check_id(project_id, "project_id")
    created = []
    with fs.walk(anchor, (PROJECTS,)) as projects:
        fs.validate_owned_directory(projects.info, uid=uid, gid=gid)
        home, made = fs.ensure_directory(anchor, projects, oid, uid=uid, gid=gid)
        with home:
            if made:
                created.append(f"projects/{project_id}")
            for area in PROJECT_AREAS:
                node, made = fs.ensure_directory(anchor, home, area, uid=uid, gid=gid)
                node.close()
                if made:
                    created.append(f"projects/{project_id}/{area.decode()}")
            fs.fsync_directory(anchor, home)
    return {"project_id": project_id, "created": created}


def space_base(anchor: fs.Anchor, space: Space, *, uid: int, gid: int) -> fs.Node:
    """The space's top directory, validated as provisioned (never created implicitly);
    with a ``binding``, proven to be the recorded directory; with a ``scope``, the scope
    directory beneath it (walked without following anything, and compared with
    ``scope_pin`` on the very descriptor the operation continues from)."""
    node = fs.walk(anchor, space.components)
    try:
        fs.validate_owned_directory(node.info, uid=uid, gid=gid)
        if space.binding is not None:
            fs.check_pin(node.fd, space.binding, "space_identity_changed")
        if not space.scope:
            return node
        scoped = fs.walk(anchor, space.scope, start=node)
    except BaseException:
        node.close()
        raise
    node.close()
    try:
        if scoped.kind != fs.DIRECTORY:
            raise fs.FsError("not_directory" if scoped.kind == fs.FILE else (scoped.info.detail or "unsupported_type"))
        if space.scope_pin is not None:
            fs.check_pin(scoped.fd, space.scope_pin)
    except BaseException:
        scoped.close()
        raise
    return scoped


def physical_identity(anchor: fs.Anchor, node: fs.Node) -> dict:
    """The contract's physical_identity of a verified object (handle authoritative)."""
    from . import mounts
    from .rootcheck import b64
    kind, raw = fs.object_handle(node.fd)
    return {"fsid": mounts.fsid(node.fd), "handle_type": kind, "handle": b64(raw), "inode": node.info.st.st_ino}


def pin_of(identity: dict) -> fs.Pin:
    """Pin from a contract physical_identity (base64url handle)."""
    import base64
    handle = identity["handle"]
    if not isinstance(handle, str) or not handle or not re.fullmatch(r"[A-Za-z0-9_-]+", handle):
        raise LayoutError("invalid handle")
    raw = base64.urlsafe_b64decode(handle + "=" * (-len(handle) % 4))
    if type(identity.get("handle_type")) is not int or not raw:
        raise LayoutError("invalid handle")
    return fs.Pin(identity["handle_type"], raw)


def trash_components(space: Space) -> tuple[bytes, ...]:
    """RI-3d: the trash area of a space (outside every space tree, never mounted). A
    principal's Personal and home share ``users/<pid>/trash``; a project has its own."""
    oid = space.owner.encode("ascii")
    if space.kind in ("personal", "home"):
        return (USERS, oid, TRASH)
    if space.kind == "project":
        return (PROJECTS, oid, TRASH)
    raise LayoutError("this space has no trash")


def uploads_components(principal_id: str) -> tuple[bytes, ...]:
    """RI-3d: the principal's resumable-upload staging area (never visible in a space)."""
    return (USERS, check_id(principal_id, "principal_id"), UPLOADS)


def area_dir(anchor: fs.Anchor, components: tuple[bytes, ...], *, uid: int, gid: int) -> fs.Node:
    """An infrastructure area (trash, uploads), validated as provisioned (never created)."""
    node = fs.walk(anchor, components)
    try:
        fs.validate_owned_directory(node.info, uid=uid, gid=gid)
    except BaseException:
        node.close()
        raise
    return node


def staging_dir(anchor: fs.Anchor, *, uid: int, gid: int) -> fs.Node:
    node = fs.walk(anchor, (STAGING,))
    try:
        fs.validate_owned_directory(node.info, uid=uid, gid=gid)
    except BaseException:
        node.close()
        raise
    return node
