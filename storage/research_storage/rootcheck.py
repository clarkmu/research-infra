"""Physical validation of the four storage roots (fail closed).

Adapted from Spark Chat V2 ``storage/root.py`` (``open_root_nofollow``, ``verify_mount``,
``validate_marker``, ``validate_storage_root``) and extended with the RI-2 findings.

Persistent root (``RI_STORAGE_ROOT``), in this order, so an unmounted NAS is reported as
*unavailable* and never as a missing or wrong root:

1. configuration: process identity is the data UID, ``storage_id`` is not the example
   placeholder;
2. required mount (``external`` mode, optional in ``local``): the mountpoint is opened
   ``O_NOFOLLOW`` component by component; the topmost mount stacked at that path in this
   namespace's ``mountinfo`` must exist, must not be ``autofs``, must have the configured
   fstype and source, and the opened mountpoint descriptor's own ``mnt_id`` must be that
   mount (a missing NAS leaves the underlying local directory, whose descriptor is on
   another mount: refused);
3. the root path is opened component by component with ``O_NOFOLLOW`` (any symlink fails
   closed) and the root **descriptor** must be on that same mount (``mnt_id`` and
   ``st_dev``) with the same ``statfs`` fsid: never a path re-resolution, and never the
   mountinfo ``root`` field, which is ``/`` for every NFS subdirectory (RI-2 H-4);
4. ownership (data UID/GID) and mode 0700;
5. the marker ``.research-storage-root.json`` (contract ``storage-root-marker``): regular,
   singly linked, owned by the data UID, 0400, small, schema-valid, ``storage_id`` equal to
   the configuration;
6. the root directory's kernel file handle (``name_to_handle_at``) equals the handle the
   marker recorded at initialization: a copied root or a restored replacement directory,
   even with a copied marker, is refused until an operator rebinds it explicitly.

Operations later work relative to the validated descriptor, so an unmount or overmount
after validation cannot redirect them onto the local mountpoint.

Scratch and state roots: exist, directory, no symlink in the path, owned by the data UID
(or root), not writable by group or others, and on their required mount when configured.
The views root may be absent (the host mount service creates it in RI-5); if present it
must satisfy the same rules. The four roots must be four different directories.

Each failure has a reason and a class: ``configuration`` (an operator must act; retrying
does not help) or ``unavailable`` (storage may come back by itself: an unmounted NAS, an
I/O error, a timeout).
"""
from __future__ import annotations

import base64
import errno
import json
import os
import re
import stat
import time
import uuid
from dataclasses import dataclass, field
from typing import Callable

from . import config as cfg
from . import mounts
from . import safefs as fs
from .errors import STORAGE_ERRNOS

MARKER_NAME = b".research-storage-root.json"
MARKER_FORMAT = 1
LAYOUT_VERSION = 1
MARKER_MAX_BYTES = 4096
ROOT_MODE = 0o700
MARKER_MODE = 0o400
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
CREATED_AT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")

CONFIGURATION = "configuration"
UNAVAILABLE = "unavailable"

REASONS = {
    # configuration: an operator must act
    "invalid_configuration": CONFIGURATION,
    "storage_id_placeholder": CONFIGURATION,
    "process_identity": CONFIGURATION,
    "root_missing": CONFIGURATION,
    "root_path_symlink": CONFIGURATION,
    "root_path_not_directory": CONFIGURATION,
    "root_owner": CONFIGURATION,
    "root_mode": CONFIGURATION,
    "root_inaccessible": CONFIGURATION,
    "root_not_on_required_mount": CONFIGURATION,
    "required_mount_path_symlink": CONFIGURATION,
    "required_mount_wrong_fstype": CONFIGURATION,
    "required_mount_wrong_source": CONFIGURATION,
    "marker_missing": CONFIGURATION,
    "marker_not_regular": CONFIGURATION,
    "marker_link_count": CONFIGURATION,
    "marker_owner": CONFIGURATION,
    "marker_mode": CONFIGURATION,
    "marker_too_large": CONFIGURATION,
    "marker_schema": CONFIGURATION,
    "marker_changed": CONFIGURATION,
    "storage_id_mismatch": CONFIGURATION,
    "root_identity_mismatch": CONFIGURATION,
    "root_identity_unavailable": CONFIGURATION,
    "roots_alias": CONFIGURATION,
    "root_writable_by_others": CONFIGURATION,
    # unavailable: may recover without operator action
    "required_mount_absent": UNAVAILABLE,
    "required_mount_not_mounted": UNAVAILABLE,
    "required_mount_missing": UNAVAILABLE,
    "required_mount_changed": UNAVAILABLE,
    "mount_stack_ambiguous": UNAVAILABLE,
    "mountinfo_unparseable": UNAVAILABLE,
    "mount_id_unavailable": UNAVAILABLE,
    "storage_error": UNAVAILABLE,
    "validation_timeout": UNAVAILABLE,
}


class RootValidationError(Exception):
    def __init__(self, reason: str, root: str = "persistent"):
        super().__init__(reason)
        self.reason = reason
        self.root = root
        self.category = REASONS.get(reason, CONFIGURATION)


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


# ------------------------------------------------------------ open no-follow --

def open_nofollow(path: str, *, missing: str, symlink: str, root: str) -> int:
    """Open an absolute canonical directory path walking every component with O_NOFOLLOW
    from '/'. Any symlink or non-directory component fails closed."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open("/", flags)
    try:
        for part in path.split("/")[1:]:
            try:
                child = os.open(part, flags, dir_fd=fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    # O_DIRECTORY|O_NOFOLLOW on a symlink fails with ENOTDIR on Linux: look
                    # at the component itself (never following) to tell the two apart.
                    try:
                        is_link = stat.S_ISLNK(os.stat(part, dir_fd=fd, follow_symlinks=False).st_mode)
                    except OSError:
                        is_link = False
                    raise RootValidationError(symlink if is_link or exc.errno == errno.ELOOP
                                              else "root_path_not_directory", root) from None
                if exc.errno == errno.ENOENT:
                    raise RootValidationError(missing, root) from None
                if exc.errno in (errno.EACCES, errno.EPERM):
                    raise RootValidationError("root_inaccessible", root) from None
                if exc.errno in STORAGE_ERRNOS:
                    raise RootValidationError("storage_error", root) from None
                raise
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


# ------------------------------------------------------------------ mounts --

@dataclass(frozen=True)
class MountProof:
    mount_id: int
    dev: int
    fstype: str
    source: str
    fsid: str


def verify_required_mount(required_mount: str, fstype: str | None, source: str | None, *, root: str,
                          mountinfo: Callable[[], str] = mounts.read_mountinfo,
                          mount_id_of: Callable[[int], int] = mounts.fd_mount_id) -> MountProof:
    """Prove that ``required_mount`` is currently mounted as configured."""
    # Open first (this triggers an automount if there is one), then read mountinfo.
    fd = open_nofollow(required_mount, missing="required_mount_missing", symlink="required_mount_path_symlink",
                       root=root)
    try:
        try:
            entries = mounts.parse(mountinfo())
            top = mounts.top_mount(entries, required_mount)
            descriptor_mount = mount_id_of(fd)
        except mounts.MountInfoError as exc:
            raise RootValidationError(exc.reason, root) from None
        except OSError:
            raise RootValidationError("mount_id_unavailable", root) from None
        if top is None:
            raise RootValidationError("required_mount_absent", root)
        if top.fstype == "autofs":
            raise RootValidationError("required_mount_not_mounted", root)
        if fstype is not None and top.fstype != fstype:
            raise RootValidationError("required_mount_wrong_fstype", root)
        if source is not None and top.source != source:
            raise RootValidationError("required_mount_wrong_source", root)
        if descriptor_mount != top.mount_id:
            # The path resolved to something other than the topmost mount there.
            raise RootValidationError("required_mount_changed", root)
        st = os.fstat(fd)
        return MountProof(top.mount_id, st.st_dev, top.fstype, top.source, mounts.fsid(fd))
    except OSError as exc:
        if exc.errno in STORAGE_ERRNOS:
            raise RootValidationError("storage_error", root) from None
        raise
    finally:
        os.close(fd)


# ------------------------------------------------------------------ marker --

def marker_document(storage_id: str, handle: tuple[int, bytes] | None) -> dict:
    doc = {"format": MARKER_FORMAT, "storage_id": storage_id, "created_at": _now_iso(),
           "layout_version": LAYOUT_VERSION}
    if handle is not None:
        doc["root_handle"] = {"type": handle[0], "handle": b64(handle[1])}
    return doc


def parse_marker(raw: bytes) -> dict:
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise RootValidationError("marker_schema") from None
    keys = {"format", "storage_id", "created_at", "layout_version"}
    if (not isinstance(value, dict) or not keys <= set(value) or not set(value) <= keys | {"root_handle"}
            or type(value["format"]) is not int or value["format"] != MARKER_FORMAT
            or type(value["layout_version"]) is not int or value["layout_version"] != LAYOUT_VERSION
            or not isinstance(value["storage_id"], str) or not UUID_RE.fullmatch(value["storage_id"])
            or str(uuid.UUID(value["storage_id"])) != value["storage_id"]
            or not isinstance(value["created_at"], str) or not CREATED_AT_RE.fullmatch(value["created_at"])):
        raise RootValidationError("marker_schema")
    if "root_handle" in value:
        handle = value["root_handle"]
        if (not isinstance(handle, dict) or set(handle) != {"type", "handle"} or type(handle["type"]) is not int
                or handle["type"] < 0 or not isinstance(handle["handle"], str)
                or not B64URL_RE.fullmatch(handle["handle"])):
            raise RootValidationError("marker_schema")
    return value


def read_marker(dir_fd: int, uid: int, gid: int) -> dict:
    try:
        st = os.stat(MARKER_NAME, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        raise RootValidationError("marker_missing") from None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise RootValidationError("marker_not_regular")
    if st.st_nlink != 1:
        raise RootValidationError("marker_link_count")
    if (st.st_uid, st.st_gid) != (uid, gid):
        raise RootValidationError("marker_owner")
    if stat.S_IMODE(st.st_mode) != MARKER_MODE:
        raise RootValidationError("marker_mode")
    if st.st_size > MARKER_MAX_BYTES:
        raise RootValidationError("marker_too_large")
    try:
        fd = os.open(MARKER_NAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENXIO):
            raise RootValidationError("marker_not_regular") from None
        raise
    try:
        opened = os.fstat(fd)
        if (opened.st_dev, opened.st_ino) != (st.st_dev, st.st_ino) or not stat.S_ISREG(opened.st_mode):
            raise RootValidationError("marker_changed")
        raw = os.read(fd, MARKER_MAX_BYTES + 1)
    finally:
        os.close(fd)
    return parse_marker(raw)


# ---------------------------------------------------------- persistent root --

@dataclass
class ValidatedRoot:
    """A validated persistent root descriptor, shared by in-flight operations."""
    fd: int
    dev: int
    ino: int
    mount_id: int
    fstype: str
    source: str
    fsid: str
    storage_id: str
    handle: str | None
    elapsed_ms: float = 0.0
    _refs: int = 0
    _retired: bool = False
    _closed: bool = False

    def __post_init__(self):
        import threading
        self._lock = threading.Lock()

    @property
    def identity(self) -> tuple:
        return (self.dev, self.ino, self.mount_id)

    def summary(self) -> dict:
        """Content-free facts for operators (no host path)."""
        return {"storage_id": self.storage_id, "fstype": self.fstype, "fsid": self.fsid,
                "mount_id": self.mount_id, "root_handle_bound": self.handle is not None,
                "elapsed_ms": round(self.elapsed_ms, 3)}

    def acquire(self) -> bool:
        with self._lock:
            if self._retired:
                return False
            self._refs += 1
            return True

    def release(self) -> None:
        with self._lock:
            self._refs -= 1
            close = self._retired and self._refs == 0 and not self._closed
            self._closed = self._closed or close
        if close:
            _close_quietly(self.fd)

    def retire(self) -> None:
        with self._lock:
            self._retired = True
            close = self._refs == 0 and not self._closed
            self._closed = self._closed or close
        if close:
            _close_quietly(self.fd)


def _close_quietly(fd: int) -> None:
    try:
        os.close(fd)
    except OSError:
        pass


def check_process(config: dict, root: str = "persistent") -> None:
    euid = os.geteuid()
    if euid == 0 or euid != config["data_uid"]:
        raise RootValidationError("process_identity", root)


def validate_persistent_root(config: dict, *, check_process_identity: bool = True,
                             mountinfo: Callable[[], str] = mounts.read_mountinfo,
                             mount_id_of: Callable[[int], int] = mounts.fd_mount_id,
                             check_handle: bool = True) -> ValidatedRoot:
    """Open, verify and bind the persistent root (see the module docstring)."""
    started = time.perf_counter()
    p = config["persistent"]
    uid, gid = config["data_uid"], config["data_gid"]
    if p["storage_id"] == cfg.PLACEHOLDER_STORAGE_ID:
        raise RootValidationError("storage_id_placeholder")
    if check_process_identity:
        check_process(config)
    required = p.get("required_mount")
    if p["mode"] == "external" and not required:
        raise RootValidationError("invalid_configuration")
    proof = None
    if required:
        proof = verify_required_mount(required, p.get("mount_fstype"), p.get("mount_source"), root="persistent",
                                      mountinfo=mountinfo, mount_id_of=mount_id_of)
    fd = open_nofollow(p["root"], missing="root_missing", symlink="root_path_symlink", root="persistent")
    try:
        st = os.fstat(fd)
        try:
            descriptor_mount = mount_id_of(fd)
        except (OSError, mounts.MountInfoError):
            raise RootValidationError("mount_id_unavailable") from None
        if proof is not None and (descriptor_mount != proof.mount_id or st.st_dev != proof.dev
                                  or mounts.fsid(fd) != proof.fsid):
            raise RootValidationError("root_not_on_required_mount")
        if (st.st_uid, st.st_gid) != (uid, gid):
            raise RootValidationError("root_owner")
        if stat.S_IMODE(st.st_mode) != ROOT_MODE:
            raise RootValidationError("root_mode")
        marker = read_marker(fd, uid, gid)
        if marker["storage_id"] != p["storage_id"]:
            raise RootValidationError("storage_id_mismatch")
        handle_text = None
        if check_handle and "root_handle" in marker:
            try:
                kind, raw = fs.object_handle(fd)
            except fs.FsError:
                raise RootValidationError("root_identity_unavailable") from None
            handle_text = b64(raw)
            if kind != marker["root_handle"]["type"] or handle_text != marker["root_handle"]["handle"]:
                raise RootValidationError("root_identity_mismatch")
        if proof is not None:
            fstype, source = proof.fstype, proof.source
        else:
            entry = mounts.by_id(mounts.parse(mountinfo()), descriptor_mount)
            fstype, source = (entry.fstype, entry.source) if entry else ("unknown", "unknown")
        return ValidatedRoot(fd, st.st_dev, st.st_ino, descriptor_mount, fstype, source, mounts.fsid(fd),
                             marker["storage_id"], handle_text, (time.perf_counter() - started) * 1000)
    except RootValidationError:
        os.close(fd)
        raise
    except OSError as exc:
        os.close(fd)
        if exc.errno in STORAGE_ERRNOS:
            raise RootValidationError("storage_error") from None
        raise
    except BaseException:
        os.close(fd)
        raise


# ---------------------------------------------------------------- aux roots --

def validate_aux_root(config: dict, name: str, *, may_be_absent: bool = False,
                      mountinfo: Callable[[], str] = mounts.read_mountinfo,
                      mount_id_of: Callable[[int], int] = mounts.fd_mount_id) -> dict:
    """Scratch, state or views root. Returns facts; raises RootValidationError."""
    section = config[name]
    uid = config["data_uid"]
    proof = None
    if section.get("required_mount"):
        proof = verify_required_mount(section["required_mount"], None, None, root=name, mountinfo=mountinfo,
                                      mount_id_of=mount_id_of)
    try:
        fd = open_nofollow(section["root"], missing="root_missing", symlink="root_path_symlink", root=name)
    except RootValidationError as exc:
        if may_be_absent and exc.reason == "root_missing":
            return {"present": False}
        raise
    try:
        st = os.fstat(fd)
        if proof is not None and (mount_id_of(fd) != proof.mount_id or st.st_dev != proof.dev):
            raise RootValidationError("root_not_on_required_mount", name)
        if st.st_uid not in (0, uid):
            raise RootValidationError("root_owner", name)
        if st.st_mode & 0o022:
            raise RootValidationError("root_writable_by_others", name)
        return {"present": True, "dev": st.st_dev, "ino": st.st_ino}
    finally:
        os.close(fd)


# -------------------------------------------------------- deployment report --

ROOT_CHECKS = (("persistent", "storage_root"), ("scratch", "scratch_root"), ("state", "state_root"),
               ("views", "views_root"))


def validate_deployment(config: dict, *, mountinfo: Callable[[], str] = mounts.read_mountinfo,
                        mount_id_of: Callable[[int], int] = mounts.fd_mount_id) -> dict:
    """Validate every root. Never raises for a validation outcome; returns a report with a
    ``health`` document (contracts/schemas/health.schema.json) and per-root details."""
    results: dict[str, dict] = {}
    identities: dict[str, tuple[int, int]] = {}
    started = time.perf_counter()
    for name, _check in ROOT_CHECKS:
        t0 = time.perf_counter()
        try:
            if name == "persistent":
                root = validate_persistent_root(config, mountinfo=mountinfo, mount_id_of=mount_id_of)
                try:
                    results[name] = {"status": "ok", **root.summary()}
                    identities[name] = (root.dev, root.ino)
                finally:
                    _close_quietly(root.fd)
            else:
                facts = validate_aux_root(config, name, may_be_absent=(name == "views"), mountinfo=mountinfo,
                                          mount_id_of=mount_id_of)
                if facts["present"]:
                    identities[name] = (facts["dev"], facts["ino"])
                    results[name] = {"status": "ok"}
                else:
                    results[name] = {"status": "ok", "present": False}
        except RootValidationError as exc:
            results[name] = {"status": "unavailable" if exc.category == UNAVAILABLE else "invalid",
                             "reason": exc.reason, "category": exc.category}
        results[name]["elapsed_ms"] = round((time.perf_counter() - t0) * 1000, 3)
    seen: dict[tuple[int, int], str] = {}
    for name, ident in identities.items():
        if ident in seen:
            for which in (name, seen[ident]):
                results[which] = {"status": "invalid", "reason": "roots_alias", "category": CONFIGURATION}
        seen[ident] = name
    checks = []
    for name, check in ROOT_CHECKS:
        r = results[name]
        status = "ok" if r["status"] == "ok" else "unavailable"
        entry = {"name": check, "status": status, "observed_at": _now_iso()}
        if r["status"] != "ok":
            entry["detail"] = f"{r['category']}: {r['reason']}"
        elif r.get("present") is False:
            entry["detail"] = "absent (created by the host mount service, RI-5)"
        checks.append(entry)
    overall = "ok" if all(c["status"] == "ok" for c in checks) else "unavailable"
    health = {"service": "storage", "version": "0.3.0-ri3a", "environment": config["environment"],
              "status": overall, "checked_at": _now_iso(), "checks": checks}
    return {"health": health, "roots": results, "elapsed_ms": round((time.perf_counter() - started) * 1000, 3)}
