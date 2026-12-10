"""Explicit, controlled initialization of storage roots (create-only).

``initialize_persistent_root`` is the only code that creates a persistent root. It:

* refuses the example placeholder ``storage_id`` and any process other than the data UID;
* in ``external`` mode (or with a required mount) first proves the required mount is
  mounted as configured, so it can never create a replacement root on the local directory
  under an unmounted NAS; the parent directory must then be on that same mount;
* never creates parents: the parent must already exist (no implicit tree);
* creates the root with ``mkdirat`` relative to the verified parent descriptor; if the name
  exists it is **never adopted or overwritten**:
    - a valid root with the same ``storage_id`` is reported ``already_initialized``
      (idempotent, nothing written);
    - an empty directory owned by the data UID with mode 0700 is accepted only with the
      explicit ``allow_existing_empty`` (for roots an administrator pre-created with sudo);
    - anything else (a file, a symlink, a non-empty directory, another marker) is refused;
* writes the marker (contract ``storage-root-marker``) under a temporary name and publishes
  it with ``linkat`` (never replaces), recording the root directory's kernel handle;
* creates the top-level layout (``users``, ``projects``, ``generated``, ``staging``);
* finally runs the full validation.

``rebind_root_identity`` is the explicit recovery path after a legitimate change of the
root's kernel handle (for example a restore from a NAS snapshot): every other check must
pass and the operator must confirm the ``storage_id``.
"""
from __future__ import annotations

import errno
import json
import os
import stat
import uuid

from . import config as cfg
from . import layout
from . import mounts
from . import rootcheck as rc
from . import safefs as fs


class InitError(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _open_parent(path: str, proof: rc.MountProof | None, mount_id_of=mounts.fd_mount_id) -> int:
    parent = os.path.dirname(path)
    fd = rc.open_nofollow(parent, missing="parent_missing", symlink="parent_path_symlink", root="persistent")
    if proof is not None:
        st = os.fstat(fd)
        if mount_id_of(fd) != proof.mount_id or st.st_dev != proof.dev:
            os.close(fd)
            raise InitError("parent_not_on_required_mount")
    return fd


def _write_marker(root_fd: int, storage_id: str, *, replace: bool = False) -> dict:
    try:
        handle = fs.object_handle(root_fd)
    except fs.FsError:
        handle = None  # filesystem without handles: documented limitation, no binding
    doc = rc.marker_document(storage_id, handle)
    body = json.dumps(doc, sort_keys=True).encode()
    temp = b".research-storage-root.json.tmp-" + uuid.uuid4().hex.encode()
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, rc.MARKER_MODE,
                 dir_fd=root_fd)
    try:
        os.write(fd, body)
        os.fchmod(fd, rc.MARKER_MODE)
        os.fsync(fd)
    finally:
        os.close(fd)
    try:
        if replace:
            os.rename(temp, rc.MARKER_NAME, src_dir_fd=root_fd, dst_dir_fd=root_fd)
        else:
            os.link(temp, rc.MARKER_NAME, src_dir_fd=root_fd, dst_dir_fd=root_fd, follow_symlinks=False)
    finally:
        try:
            os.unlink(temp, dir_fd=root_fd)
        except FileNotFoundError:
            pass
    os.fsync(root_fd)
    return doc


def _create_layout(root_fd: int, st: os.stat_result, mount_id: int, uid: int, gid: int) -> list[str]:
    anchor = fs.Anchor(root_fd, st.st_dev, mount_id)
    created = []
    with fs.root_node(anchor) as top:
        for name in layout.TOP_LEVEL:
            node, made = fs.ensure_directory(anchor, top, name, uid=uid, gid=gid)
            node.close()
            if made:
                created.append(name.decode())
        fs.fsync_directory(anchor, top)
    return created


def initialize_persistent_root(config: dict, *, allow_existing_empty: bool = False,
                               mountinfo=mounts.read_mountinfo, mount_id_of=mounts.fd_mount_id) -> dict:
    p = config["persistent"]
    uid, gid = config["data_uid"], config["data_gid"]
    if p["storage_id"] == cfg.PLACEHOLDER_STORAGE_ID:
        raise InitError("storage_id_placeholder")
    rc.check_process(config)
    proof = None
    if p.get("required_mount"):
        proof = rc.verify_required_mount(p["required_mount"], p.get("mount_fstype"), p.get("mount_source"),
                                         root="persistent", mountinfo=mountinfo, mount_id_of=mount_id_of)
    elif p["mode"] == "external":
        raise InitError("invalid_configuration")
    name = os.path.basename(p["root"]).encode()
    parent_fd = _open_parent(p["root"], proof, mount_id_of)
    outcome = "created"
    try:
        try:
            os.mkdir(name, rc.ROOT_MODE, dir_fd=parent_fd)
        except FileExistsError:
            outcome = "exists"
        except OSError as exc:
            if exc.errno == errno.EROFS:
                raise InitError("read_only") from None
            if exc.errno in (errno.EACCES, errno.EPERM):
                raise InitError("parent_not_writable") from None
            raise
        try:
            root_fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent_fd)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise InitError("existing_not_a_directory") from None
            raise
    finally:
        os.close(parent_fd)
    try:
        st = os.fstat(root_fd)
        root_mount = mount_id_of(root_fd)
        if proof is not None and (root_mount != proof.mount_id or st.st_dev != proof.dev):
            raise InitError("root_not_on_required_mount")
        if (st.st_uid, st.st_gid) != (uid, gid):
            raise InitError("existing_root_owner" if outcome == "exists" else "created_root_owner")
        names = os.listdir(root_fd)
        if outcome == "exists":
            if os.fsencode(rc.MARKER_NAME) in [os.fsencode(n) for n in names]:
                # A root is already here: accept only if it fully validates as THIS root.
                try:
                    validated = rc.validate_persistent_root(config, mountinfo=mountinfo, mount_id_of=mount_id_of)
                except rc.RootValidationError as exc:
                    raise InitError(f"existing_root_incompatible:{exc.reason}") from None
                os.close(validated.fd)
                return {"outcome": "already_initialized", "storage_id": p["storage_id"], "layout_created": []}
            if names:
                raise InitError("existing_directory_not_empty")
            if not allow_existing_empty:
                raise InitError("existing_empty_directory_needs_allow_existing_empty")
            outcome = "adopted_empty"
        elif names:
            raise InitError("created_directory_not_empty")  # someone raced us; touch nothing
        if stat.S_IMODE(st.st_mode) != rc.ROOT_MODE:
            if outcome == "created":
                os.fchmod(root_fd, rc.ROOT_MODE)  # umask narrowed it; this call created it
            else:
                raise InitError("existing_root_mode")
        _write_marker(root_fd, p["storage_id"])
        created = _create_layout(root_fd, st, root_mount, uid, gid)
    finally:
        os.close(root_fd)
    validated = rc.validate_persistent_root(config, mountinfo=mountinfo, mount_id_of=mount_id_of)
    summary = validated.summary()
    os.close(validated.fd)
    return {"outcome": outcome, "storage_id": p["storage_id"], "layout_created": created, "validation": summary}


def rebind_root_identity(config: dict, confirm_storage_id: str, *, mountinfo=mounts.read_mountinfo,
                         mount_id_of=mounts.fd_mount_id) -> dict:
    """Record the root's current kernel handle in the marker (explicit operator recovery)."""
    p = config["persistent"]
    if confirm_storage_id != p["storage_id"]:
        raise InitError("confirmation_mismatch")
    try:
        validated = rc.validate_persistent_root(config, mountinfo=mountinfo, mount_id_of=mount_id_of,
                                                check_handle=False)
    except rc.RootValidationError as exc:
        raise InitError(f"root_invalid:{exc.reason}") from None
    try:
        doc = _write_marker(validated.fd, p["storage_id"], replace=True)
    finally:
        os.close(validated.fd)
    again = rc.validate_persistent_root(config, mountinfo=mountinfo, mount_id_of=mount_id_of)
    os.close(again.fd)
    return {"outcome": "rebound", "root_handle_bound": "root_handle" in doc}


def initialize_aux_root(config: dict, name: str) -> str:
    """Create a missing scratch or state root (0700, data UID). The parent must exist; an
    existing root is validated, never changed."""
    if name not in ("scratch", "state"):
        raise InitError("unsupported_root")
    rc.check_process(config, name)
    path = config[name]["root"]
    parent_fd = rc.open_nofollow(os.path.dirname(path), missing="parent_missing", symlink="parent_path_symlink",
                                 root=name)
    try:
        try:
            os.mkdir(os.path.basename(path), 0o700, dir_fd=parent_fd)
            result = "created"
        except FileExistsError:
            result = "exists"
    finally:
        os.close(parent_fd)
    rc.validate_aux_root(config, name)
    return result
