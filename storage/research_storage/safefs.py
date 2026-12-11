"""Descriptor-relative safe filesystem primitives beneath a validated root.

Adapted from Spark Chat V2 ``server/sparkchat/storage/safefs.py`` at c07675bf (itself
vendored from v1 ``workspace_fs.py``). Changes in RI-3a:

* **Names are raw bytes** (``fs_path``, D-15, spike S8). Spark Chat required UTF-8 text,
  so a terminal-made non-UTF-8 name broke listings; here every name is ``bytes`` from the
  directory to the caller.
* **No-replace moves without ``RENAME_NOREPLACE``** (NFSv3, spike C1/C2): files move by
  ``link`` + verified ``unlink`` (``link`` never replaces, on any filesystem); directories
  by *reserve then replace*: ``mkdir`` of the target name (atomic, fails if anything is
  there), then ``rename`` onto that empty reservation, which is the only object ``rename``
  can then replace. Spark Chat's "checked" fallback (test then rename) is removed.
* ``remove_tree`` (used only for infrastructure staging) and per-item tolerant listing.

Resolution contract (unchanged from Spark Chat):

* each component is opened with exactly one ``openat(dir_fd, name, O_PATH|O_NOFOLLOW)``
  relative to its already verified parent, so ``..`` cannot redirect and a symlink is
  opened as itself;
* classification uses ``fstat`` of the opened descriptor (no check-then-open window);
* mount crossings are refused for every object: its ``mnt_id`` and ``st_dev`` must equal
  the validated root's (bind mounts of the same filesystem are caught by ``mnt_id``);
* regular files with more than one link are unsupported (one inode under two names would
  sit in two authorization domains; Q-09);
* descriptors are owned and closed; the root descriptor is borrowed.

A concurrent rename or replacement of a component either happens before it is opened
(the new object is classified and refused if unsafe) or after (the held descriptor keeps
addressing the verified object). Neither can redirect an operation outside the root.
Descriptor identity is not authorized ancestry: authorization over a sub-tree is RI-3b.

Storage faults (``EIO``, ``ESTALE`` ...) propagate as ``OSError``; ordinary outcomes
become ``FsError`` with a content-free reason.
"""
from __future__ import annotations

import errno
import os
import stat
from dataclasses import dataclass
from typing import Callable

from . import mounts
from .errors import STORAGE_ERRNOS

NAME_MAX_BYTES = 255
PATH_MAX_BYTES = 4096

FILE = "file"
DIRECTORY = "directory"
UNSUPPORTED = "unsupported"

# Unsupported detail (the OpenAPI listDirectory unsupported_reason values).
SYMLINK = "symlink"
MOUNT = "mount_crossing"
SPECIAL = "special_file"
HARDLINK = "multiply_linked"

DIRECTORY_MODE = 0o700
FILE_MODE = 0o600

_PATH_FLAGS = os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC
_READ_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
_READ_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC
_CREATE_FILE_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_NOCTTY | os.O_CLOEXEC

_INACCESSIBLE = frozenset({errno.EACCES, errno.EPERM})
_WRITE_REFUSED = frozenset(e for e in (errno.EROFS, errno.ENOSPC, getattr(errno, "EDQUOT", None), errno.EMLINK)
                           if e is not None)


class InvalidPath(ValueError):
    """Syntactically unacceptable path (no system call made)."""


class FsError(Exception):
    """Content-free resolution or mutation outcome.

    Reasons: not_found, not_directory, symlink, mount_crossing, unsupported_type,
    multiply_linked, inaccessible, changed, exists, not_empty, into_itself, read_only,
    no_space, ownership_mismatch, permission_mismatch, identity_unavailable,
    identity_changed (an object no longer has its pinned handle, RI-3b),
    space_identity_changed (a space directory no longer has its recorded handle, RI-3b)."""

    def __init__(self, reason: str, depth: int | None = None):
        super().__init__(reason)
        self.reason = reason
        self.depth = depth


# ------------------------------------------------------------------- paths ---

def to_bytes(value: object) -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        try:
            return value.encode("utf-8")
        except UnicodeEncodeError as exc:  # lone surrogates
            raise InvalidPath("path text must be valid UTF-8 (use bytes for other names)") from exc
    raise InvalidPath("path must be bytes or text")


def validate_component(part: object) -> bytes:
    part = to_bytes(part)
    if part in (b"", b".", b".."):
        raise InvalidPath("empty, . or .. component")
    if b"/" in part or b"\0" in part:
        raise InvalidPath("component contains / or NUL")
    if len(part) > NAME_MAX_BYTES:
        raise InvalidPath("component too long")
    return part


def split_path(value: object) -> tuple[bytes, ...]:
    """A relative path; b"" is the starting directory. Absolute paths, empty, '.' and '..'
    components and NUL are refused before any system call."""
    raw = to_bytes(value)
    if raw == b"":
        return ()
    if len(raw) > PATH_MAX_BYTES:
        raise InvalidPath("path too long")
    if raw.startswith(b"/"):
        raise InvalidPath("path must be relative")
    return tuple(validate_component(p) for p in raw.split(b"/"))


def join(parts) -> bytes:
    return b"/".join(parts)


# ------------------------------------------------------------- traversal ---

@dataclass(frozen=True)
class Anchor:
    """The validated starting point: a borrowed root descriptor and its mount."""
    fd: int
    dev: int
    mount_id: int
    mount_id_of: Callable[[int], int] = mounts.fd_mount_id


@dataclass(frozen=True)
class Info:
    kind: str
    detail: str | None
    st: os.stat_result

    @property
    def identity(self) -> tuple[int, int]:
        return (self.st.st_dev, self.st.st_ino)


class Node:
    """An owned O_PATH descriptor for a verified object (the anchor is not owned)."""
    __slots__ = ("fd", "info", "owned", "_closed")

    def __init__(self, fd: int, info: Info, owned: bool = True):
        self.fd, self.info, self.owned, self._closed = fd, info, owned, False

    @property
    def kind(self) -> str:
        return self.info.kind

    def close(self) -> None:
        if self.owned and not self._closed:
            self._closed = True
            os.close(self.fd)

    def __enter__(self) -> "Node":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


class MountIdentityUnavailable(OSError):
    """The mount id of a descriptor could not be read: containment is unprovable."""

    def __init__(self):
        super().__init__(errno.EIO, "mount identity unavailable")


def mount_id(anchor: Anchor, fd: int) -> int:
    try:
        value = anchor.mount_id_of(fd)
    except (OSError, ValueError, mounts.MountInfoError):
        raise MountIdentityUnavailable() from None
    if type(value) is not int:
        raise MountIdentityUnavailable()
    return value


def classify(anchor: Anchor, fd: int, st: os.stat_result) -> Info:
    mode = st.st_mode
    if stat.S_ISLNK(mode):
        return Info(UNSUPPORTED, SYMLINK, st)
    if st.st_dev != anchor.dev or mount_id(anchor, fd) != anchor.mount_id:
        return Info(UNSUPPORTED, MOUNT, st)
    if stat.S_ISDIR(mode):
        return Info(DIRECTORY, None, st)
    if stat.S_ISREG(mode):
        if st.st_nlink != 1:
            return Info(UNSUPPORTED, HARDLINK, st)
        return Info(FILE, None, st)
    return Info(UNSUPPORTED, SPECIAL, st)


def _refusal(info: Info) -> str:
    if info.kind == UNSUPPORTED:
        return info.detail or "unsupported_type"
    if info.kind == FILE:
        return "not_directory"
    return "unsupported_type"


def _open_child(anchor: Anchor, dir_fd: int, name: bytes, depth: int | None) -> Node:
    try:
        fd = os.open(name, _PATH_FLAGS, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ENAMETOOLONG):
            raise FsError("not_found", depth) from None
        if exc.errno in _INACCESSIBLE:
            raise FsError("inaccessible", depth) from None
        if exc.errno == errno.ENOTDIR:
            raise FsError("not_directory", depth) from None
        raise
    try:
        info = classify(anchor, fd, os.fstat(fd))
    except BaseException:
        os.close(fd)
        raise
    return Node(fd, info)


def root_node(anchor: Anchor) -> Node:
    info = classify(anchor, anchor.fd, os.fstat(anchor.fd))
    if info.kind != DIRECTORY:
        raise FsError("changed")
    return Node(anchor.fd, info, owned=False)


def walk(anchor: Anchor, components: tuple[bytes, ...], *, start: Node | None = None) -> Node:
    """Open ``components`` beneath ``start`` (default: the anchor root). Every intermediate
    component must be a supported directory; the final object is returned whatever its
    kind. The caller owns the returned node."""
    components = tuple(validate_component(p) for p in components)
    if start is None:
        current = root_node(anchor)
    else:
        if start.kind != DIRECTORY:
            raise FsError(_refusal(start.info))
        current = Node(start.fd, start.info, owned=False)
    try:
        for index, part in enumerate(components):
            if current.kind != DIRECTORY:
                raise FsError(_refusal(current.info), index - 1)
            child = _open_child(anchor, current.fd, part, index)
            current.close()
            current = child
        return current
    except BaseException:
        current.close()
        raise


def open_directory(anchor: Anchor, node: Node) -> int:
    """A readable descriptor for a verified directory, opened through "." relative to the
    held descriptor and proven to be the same object (caller closes it)."""
    if node.kind != DIRECTORY:
        raise FsError(_refusal(node.info))
    try:
        fd = os.open(".", _READ_DIR_FLAGS, dir_fd=node.fd)
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            raise FsError("not_found") from None
        if exc.errno in _INACCESSIBLE:
            raise FsError("inaccessible") from None
        raise
    try:
        st = os.fstat(fd)
        if ((st.st_dev, st.st_ino) != node.info.identity or not stat.S_ISDIR(st.st_mode)
                or mount_id(anchor, fd) != anchor.mount_id):
            raise FsError("changed")
    except BaseException:
        os.close(fd)
        raise
    return fd


def list_names(anchor: Anchor, node: Node) -> list[bytes]:
    fd = open_directory(anchor, node)
    try:
        with os.scandir(fd) as entries:
            # scandir(fd) yields str names (surrogateescape); return the exact bytes.
            return [os.fsencode(entry.name) for entry in entries]
    finally:
        os.close(fd)


def inspect(anchor: Anchor, directory: Node, name: bytes) -> Info | None:
    """Classify one entry of a verified directory; None if it vanished."""
    try:
        node = _open_child(anchor, directory.fd, name, 0)
    except FsError as exc:
        if exc.reason == "not_found":
            return None
        raise
    with node:
        return node.info


def raw_identity(anchor: Anchor, parent: Node, name: bytes) -> os.stat_result | None:
    """fstat of whatever is at ``name`` (never following), on the root's mount; None if
    absent. Closed before returning (an open descriptor on NFS turns unlink into a silly
    rename)."""
    validate_component(name)
    try:
        fd = os.open(name, _PATH_FLAGS, dir_fd=parent.fd)
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            return None
        if exc.errno in _INACCESSIBLE:
            raise FsError("inaccessible") from None
        raise
    try:
        st = os.fstat(fd)
        if st.st_dev != anchor.dev or mount_id(anchor, fd) != anchor.mount_id:
            raise FsError("mount_crossing")
        return st
    finally:
        os.close(fd)


# ------------------------------------------------------------------ reads ---

def open_regular_file(anchor: Anchor, parent: Node, name: bytes, expected: Info) -> tuple[int, Info]:
    """Open ``name`` for reading relative to the held parent, never following, never
    blocking on a FIFO; it must be the same supported regular inode as ``expected``."""
    validate_component(name)
    if parent.kind != DIRECTORY:
        raise FsError(_refusal(parent.info))
    try:
        fd = os.open(name, _READ_FILE_FLAGS, dir_fd=parent.fd)
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ELOOP, errno.ENOTDIR, errno.ENXIO):
            raise FsError("changed") from None
        if exc.errno in _INACCESSIBLE:
            raise FsError("inaccessible") from None
        raise
    try:
        info = classify(anchor, fd, os.fstat(fd))
        if info.kind != FILE or info.identity != expected.identity:
            raise FsError("changed")
        os.set_blocking(fd, True)
    except BaseException:
        os.close(fd)
        raise
    return fd, info


# --------------------------------------------------------------- mutations ---

def _mutation_error(exc: OSError, depth: int | None = None) -> Exception:
    if exc.errno in STORAGE_ERRNOS:
        return exc
    if exc.errno == errno.EEXIST:
        return FsError("exists", depth)
    if exc.errno in (errno.ENOENT, errno.ENOTDIR):
        return FsError("changed", depth)
    if exc.errno in _INACCESSIBLE:
        return FsError("inaccessible", depth)
    if exc.errno == errno.EROFS:
        return FsError("read_only", depth)
    if exc.errno in _WRITE_REFUSED:
        return FsError("no_space", depth)
    return exc


def validate_owned_directory(info: Info, *, uid: int, gid: int, mode: int = DIRECTORY_MODE) -> None:
    """A provisioned (infrastructure-owned) directory: on the root mount, owned by the data
    identity, exactly ``mode``. Mismatches fail closed and are never repaired."""
    if info.kind != DIRECTORY:
        raise FsError(_refusal(info))
    if (info.st.st_uid, info.st.st_gid) != (uid, gid):
        raise FsError("ownership_mismatch")
    if stat.S_IMODE(info.st.st_mode) != mode:
        raise FsError("permission_mismatch")


def _set_created_mode(anchor: Anchor, node: Node, mode: int) -> None:
    """chmod the exact inode held by an O_PATH descriptor (via /proc/self/fd), only for a
    directory this call created and the data identity owns (the umask may have narrowed
    it). Refusals leave it; validation then fails closed."""
    try:
        os.chmod(f"/proc/self/fd/{node.fd}", mode)
    except OSError as exc:
        if exc.errno in STORAGE_ERRNOS:
            raise
        return
    node.info = classify(anchor, node.fd, os.fstat(node.fd))


def ensure_directory(anchor: Anchor, parent: Node, name: bytes, *, uid: int, gid: int,
                     mode: int = DIRECTORY_MODE) -> tuple[Node, bool]:
    """Create-or-validate an infrastructure directory (provisioning). An existing object is
    validated, never replaced, repaired, chmod-ed or chown-ed."""
    name = validate_component(name)
    if parent.kind != DIRECTORY:
        raise FsError(_refusal(parent.info))
    created = False
    try:
        os.mkdir(name, mode, dir_fd=parent.fd)
        created = True
    except FileExistsError:
        pass
    except OSError as exc:
        raise _mutation_error(exc) from None
    node = _open_child(anchor, parent.fd, name, 0)
    try:
        if (created and node.kind == DIRECTORY and (node.info.st.st_uid, node.info.st.st_gid) == (uid, gid)
                and stat.S_IMODE(node.info.st.st_mode) != mode):
            _set_created_mode(anchor, node, mode)
        validate_owned_directory(node.info, uid=uid, gid=gid, mode=mode)
    except BaseException:
        node.close()
        raise
    return node, created


def create_directory(anchor: Anchor, parent: Node, name: bytes, *, uid: int, gid: int,
                     mode: int = DIRECTORY_MODE) -> Node:
    """Create a *new* directory (``mkdirat``); an existing object is ``exists``."""
    name = validate_component(name)
    if parent.kind != DIRECTORY:
        raise FsError(_refusal(parent.info))
    try:
        os.mkdir(name, mode, dir_fd=parent.fd)
    except OSError as exc:
        raise _mutation_error(exc) from None
    node = _open_child(anchor, parent.fd, name, 0)
    try:
        if (node.kind == DIRECTORY and (node.info.st.st_uid, node.info.st.st_gid) == (uid, gid)
                and stat.S_IMODE(node.info.st.st_mode) != mode):
            _set_created_mode(anchor, node, mode)
        if node.kind != DIRECTORY:
            raise FsError("changed")
    except BaseException:
        node.close()
        raise
    return node


def create_file_for_write(anchor: Anchor, parent: Node, name: bytes, mode: int = FILE_MODE) -> tuple[int, Info]:
    """Exclusively create a new regular file; returns a blocking write descriptor."""
    name = validate_component(name)
    if parent.kind != DIRECTORY:
        raise FsError(_refusal(parent.info))
    try:
        fd = os.open(name, _CREATE_FILE_FLAGS, mode, dir_fd=parent.fd)
    except OSError as exc:
        raise _mutation_error(exc) from None
    try:
        info = classify(anchor, fd, os.fstat(fd))
        if info.kind != FILE:
            raise FsError("changed")
    except BaseException:
        os.close(fd)
        raise
    return fd, info


def link_noreplace(source_parent: Node, source_name: bytes, target_parent: Node, target_name: bytes) -> None:
    """Give the inode at ``source_name`` the additional name ``target_name``. ``linkat``
    never replaces an existing name, also on NFSv3."""
    try:
        os.link(validate_component(source_name), validate_component(target_name), src_dir_fd=source_parent.fd,
                dst_dir_fd=target_parent.fd, follow_symlinks=False)
    except OSError as exc:
        raise _mutation_error(exc) from None


def remove_entry(anchor: Anchor, parent: Node, name: bytes, identity: tuple[int, int]) -> bool:
    """Unlink one non-directory name only while it still refers to ``identity``; never
    follows it. False when already absent; ``changed`` when another object is there."""
    st = raw_identity(anchor, parent, name)
    if st is None:
        return False
    if (st.st_dev, st.st_ino) != tuple(identity) or stat.S_ISDIR(st.st_mode):
        raise FsError("changed")
    try:
        os.unlink(name, dir_fd=parent.fd)
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise _mutation_error(exc) from None
    return True


def remove_empty_directory(anchor: Anchor, parent: Node, name: bytes, identity: tuple[int, int]) -> bool:
    st = raw_identity(anchor, parent, name)
    if st is None:
        return False
    if (st.st_dev, st.st_ino) != tuple(identity) or not stat.S_ISDIR(st.st_mode):
        raise FsError("changed")
    try:
        os.rmdir(name, dir_fd=parent.fd)
    except FileNotFoundError:
        return False
    except OSError as exc:
        if exc.errno in (errno.ENOTEMPTY, errno.EEXIST):
            raise FsError("not_empty") from None
        raise _mutation_error(exc) from None
    return True


def remove_tree(anchor: Anchor, parent: Node, name: bytes) -> None:
    """Delete ``name`` and everything beneath it, never following links and never leaving
    the root's mount. Used ONLY on infrastructure-owned staging (never on research trees)."""
    info = inspect(anchor, parent, name)
    if info is None:
        return
    if info.kind == DIRECTORY:
        with walk(anchor, (name,), start=parent) as node:
            for child in list_names(anchor, node):
                remove_tree(anchor, node, child)
        remove_empty_directory(anchor, parent, name, info.identity)
    elif info.detail == MOUNT:
        raise FsError("mount_crossing")  # never descend into or unlink across a mount
    else:
        remove_entry(anchor, parent, name, info.identity)


def fsync_directory(anchor: Anchor, node: Node) -> None:
    """Make a namespace change durable (NFS: a COMMIT)."""
    fd = open_directory(anchor, node)
    try:
        try:
            os.fsync(fd)
        except OSError as exc:
            if exc.errno not in (errno.EINVAL, errno.EROFS):
                raise
    finally:
        os.close(fd)


# ------------------------------------------------------ no-replace rename ---

RENAME_NOREPLACE = 1  # <linux/fs.h>
_renameat2 = None


def _libc_renameat2():
    global _renameat2
    if _renameat2 is None:
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        function = getattr(libc, "renameat2", None)
        if function is None:
            _renameat2 = False
        else:
            function.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
            function.restype = ctypes.c_int
            _renameat2 = (function, ctypes)
    return _renameat2


def _renameat2_noreplace(source_parent: Node, source_name: bytes, target_parent: Node, target_name: bytes) -> bool:
    """True when done; False when the filesystem does not support the flag (NFS: EINVAL)."""
    binding = _libc_renameat2()
    if not binding:
        return False
    function, ctypes = binding
    if function(source_parent.fd, source_name, target_parent.fd, target_name, RENAME_NOREPLACE) == 0:
        return True
    code = ctypes.get_errno()
    if code in (errno.EINVAL, errno.ENOSYS, errno.ENOTSUP):
        return False
    raise OSError(code, os.strerror(code))


# Replaceable by tests to exercise the NFSv3 fallbacks on a local filesystem.
noreplace_syscall = _renameat2_noreplace


def _rename_error(exc: OSError) -> Exception:
    if exc.errno in (errno.EEXIST, errno.ENOTEMPTY):
        return FsError("exists")
    if exc.errno == errno.EINVAL:
        return FsError("into_itself")
    if exc.errno in (errno.EXDEV, errno.EBUSY, errno.EISDIR, errno.ENOTDIR):
        return FsError("changed")
    return _mutation_error(exc)


def rename_noreplace(anchor: Anchor, source_parent: Node, source_name: bytes, identity: tuple[int, int],
                     target_parent: Node, target_name: bytes, *, uid: int, gid: int) -> str:
    """Give the object ``identity`` at ``source_name`` the name ``target_name`` beneath
    ``target_parent``, never replacing anything. Returns the method used:

    * ``noreplace``: ``renameat2(RENAME_NOREPLACE)`` (local filesystems);
    * ``link``: files where the flag is unsupported: ``linkat`` (never replaces) then a
      verified ``unlink`` of the old name. For an instant the inode has two names;
    * ``reserve``: directories where the flag is unsupported: ``mkdirat`` of the target
      (atomic; refuses any existing object) then ``renameat`` onto that empty
      reservation. Residual: a concurrent actor that removes the reservation and puts its
      own *empty* directory there in the window loses that empty directory; a non-empty
      directory or a file there makes the rename fail (``exists``/``changed``)."""
    source_name, target_name = validate_component(source_name), validate_component(target_name)
    if source_parent.kind != DIRECTORY or target_parent.kind != DIRECTORY:
        raise FsError("changed")
    current = raw_identity(anchor, source_parent, source_name)
    if current is None or (current.st_dev, current.st_ino) != tuple(identity):
        raise FsError("changed")
    try:
        if noreplace_syscall(source_parent, source_name, target_parent, target_name):
            return "noreplace"
    except OSError as exc:
        raise _rename_error(exc) from None
    if stat.S_ISDIR(current.st_mode):
        return _reserve_and_rename(anchor, source_parent, source_name, target_parent, target_name, uid=uid, gid=gid)
    if not stat.S_ISREG(current.st_mode):
        raise FsError("unsupported_type")
    link_noreplace(source_parent, source_name, target_parent, target_name)
    try:
        if not remove_entry(anchor, source_parent, source_name, tuple(identity)):
            raise FsError("changed")
    except BaseException:
        # Undo: drop the new name if it is still ours; the original name stays.
        try:
            remove_entry(anchor, target_parent, target_name, tuple(identity))
        except Exception:  # noqa: BLE001 - best effort; the original is intact
            pass
        raise
    return "link"


def _reserve_and_rename(anchor: Anchor, source_parent: Node, source_name: bytes, target_parent: Node,
                        target_name: bytes, *, uid: int, gid: int) -> str:
    try:
        os.mkdir(target_name, DIRECTORY_MODE, dir_fd=target_parent.fd)
    except OSError as exc:
        raise _mutation_error(exc) from None
    reservation = raw_identity(anchor, target_parent, target_name)
    if reservation is None or not stat.S_ISDIR(reservation.st_mode):
        raise FsError("changed")
    try:
        os.rename(source_name, target_name, src_dir_fd=source_parent.fd, dst_dir_fd=target_parent.fd)
    except OSError as exc:
        failure = _rename_error(exc)
        try:  # remove the reservation only if it is still our empty directory
            remove_empty_directory(anchor, target_parent, target_name, (reservation.st_dev, reservation.st_ino))
        except Exception:  # noqa: BLE001 - someone else's content stays untouched
            pass
        raise failure from None
    return "reserve"


# --------------------------------------------------------- object handle ---
# name_to_handle_at: the kernel's persistent handle (what an NFS server hands clients).
# Not reused after delete+recreate; its object part is stable across renames and moves
# (see identity_key). Obtaining one needs no privilege; opening by handle needs
# CAP_DAC_READ_SEARCH and is never done here (D-72).

AT_EMPTY_PATH = 0x1000
MAX_HANDLE_BYTES = 128
_name_to_handle_at = None


def _libc_name_to_handle_at():
    global _name_to_handle_at
    if _name_to_handle_at is None:
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        function = getattr(libc, "name_to_handle_at", None)
        if function is None:
            _name_to_handle_at = False
        else:
            function.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int),
                                 ctypes.c_int]
            function.restype = ctypes.c_int
            _name_to_handle_at = (function, ctypes)
    return _name_to_handle_at


def object_handle(fd: int) -> tuple[int, bytes]:
    """(handle_type, handle bytes) of the object held by ``fd``. FsError
    ``identity_unavailable`` when the filesystem cannot provide one."""
    binding = _libc_name_to_handle_at()
    if not binding:
        raise FsError("identity_unavailable")
    function, ctypes = binding
    buffer = ctypes.create_string_buffer(8 + MAX_HANDLE_BYTES)
    ctypes.c_uint.from_buffer(buffer, 0).value = MAX_HANDLE_BYTES
    mount = ctypes.c_int()
    if function(fd, b"", buffer, ctypes.byref(mount), AT_EMPTY_PATH) != 0:
        code = ctypes.get_errno()
        if code in STORAGE_ERRNOS:
            raise OSError(code, os.strerror(code))
        raise FsError("identity_unavailable")
    size = ctypes.c_uint.from_buffer(buffer, 0).value
    kind = ctypes.c_int.from_buffer(buffer, 4).value
    if not 1 <= size <= MAX_HANDLE_BYTES:
        raise FsError("identity_unavailable")
    return kind, buffer.raw[8:8 + size]


# ------------------------------------------------------------ identity pins ---
# RI-3b: authorization that is bound to one physical object (a share target, a space
# directory) is checked by comparing the kernel handle of the *descriptor the operation
# then uses*, never by re-resolving a path. A rename keeps the handle's object part; a
# replacement (delete + create, editor save by rename, inode reuse) changes it. RI-3c's
# durable references (refs.py) find a renamed or moved object by this identity.

# RI-3c (D-73): a handle may carry the object's *parent directory* as well as the object.
# Linux knfsd exports with connectable handles (subtree_check; seen on the production NAS:
# btrfs, fileid type 0x4e) encode the parent's object id in every file handle, so a file
# moved to another directory gets a different handle from the server (the client shows it
# after its next lookup or READDIRPLUS), while the object is the same. Identity is
# therefore compared on the handle's *object part*: the parent fields of the standard
# layouts below are dropped; every other layout is compared whole (fail closed: a moved
# object may then look absent, never another object look present). The stored handle is
# always the full kernel handle.

NFS_CLIENT_HANDLE = 19           # fs/nfs/export.c: fileid hi/lo, i_mode type, struct nfs_fh
_KNFSD_FSID_LEN = {0: 8, 1: 4, 2: 12, 3: 4, 4: 8, 5: 8, 6: 16, 7: 24}   # fs/nfsd/nfsfh.h key_len()
_OBJECT_FILEID_LEN = {           # include/linux/exportfs.h: bytes that identify the object itself
    0x01: 8,   # FILEID_INO32_GEN
    0x02: 8,   # FILEID_INO32_GEN_PARENT: ino32, gen32 | parent
    0x4d: 20,  # FILEID_BTRFS_WITHOUT_PARENT: objectid64, root64, gen32
    0x4e: 20,  # FILEID_BTRFS_WITH_PARENT: ... | parent objectid64, parent gen32
    0x4f: 20,  # FILEID_BTRFS_WITH_PARENT_ROOT: ... | parent objectid64, gen32, root64
    0x81: 12,  # FILEID_INO64_GEN
    0x82: 12,  # FILEID_INO64_GEN_PARENT: ino64, gen32 | parent
}


def identity_key(handle_type: int, raw: bytes) -> bytes:
    """The parent-independent part of a handle (see above); the whole handle otherwise."""
    whole = handle_type.to_bytes(4, "little", signed=True) + raw
    if handle_type == 2 and len(raw) in (12, 16):            # local FILEID_INO32_GEN_PARENT
        return (1).to_bytes(4, "little") + raw[:8]
    if handle_type != NFS_CLIENT_HANDLE or len(raw) < 18:
        return whole
    size = int.from_bytes(raw[12:14], "little")
    data = raw[14:14 + size]
    if len(data) != size or size < 4 or data[0] != 1:
        return whole
    fsid_len = _KNFSD_FSID_LEN.get(data[2])
    keep = _OBJECT_FILEID_LEN.get(data[3])
    if fsid_len is None or keep is None or len(data) < 4 + fsid_len + keep:
        return whole
    return b"nfs1" + raw[:12] + data[:4 + fsid_len + keep]


@dataclass(frozen=True, eq=False)
class Pin:
    """An expected physical identity: the (handle_type, handle) name_to_handle_at gives.
    Equality compares ``identity_key`` (the object, not its parent directory)."""
    handle_type: int
    handle: bytes

    @classmethod
    def of(cls, fd: int) -> "Pin":
        kind, raw = object_handle(fd)
        return cls(kind, raw)

    @property
    def key(self) -> bytes:
        return identity_key(self.handle_type, self.handle)

    def __eq__(self, other) -> bool:
        return isinstance(other, Pin) and self.key == other.key

    def __hash__(self) -> int:
        return hash(self.key)


def check_pin(fd: int, pin: Pin, reason: str = "identity_changed") -> None:
    """FsError(reason) unless the object held by ``fd`` has exactly ``pin``'s handle.
    A filesystem that cannot produce a handle fails closed the same way."""
    try:
        current = Pin.of(fd)
    except FsError:
        raise FsError(reason) from None
    if current != pin:
        raise FsError(reason)


def inspect_pinned(anchor: Anchor, directory: Node, name: bytes, pin: Pin) -> Info | None:
    """``inspect`` plus a handle comparison on the same descriptor; None if absent."""
    try:
        node = _open_child(anchor, directory.fd, name, 0)
    except FsError as exc:
        if exc.reason == "not_found":
            return None
        raise
    with node:
        check_pin(node.fd, pin)
        return node.info


# ------------------------------------------------------- locate by handle ---
# RI-3c: find an object by its kernel handle *inside one directory tree* (a space),
# without CAP_DAC_READ_SEARCH. open_by_handle_at would find it anywhere on the
# filesystem and needs a capability that also opens every other object on that filesystem
# (docs/ARCHITECTURE.md §13.4); this search can only ever return a path it walked from the
# space's verified base, so containment holds by construction.

@dataclass(frozen=True)
class Located:
    """``found``: ``parts`` (relative to the base) name an object whose handle equals the
    pin, opened without following anything; ``absent``: the whole tree was searched and
    no such object is in it; ``incomplete``: the budget ran out or a directory could not
    be read, so absence is not proven (callers fail closed without recording anything)."""
    status: str
    parts: tuple[bytes, ...] | None = None
    info: Info | None = None
    directories: int = 0
    entries: int = 0


def locate(anchor: Anchor, base: Node, pin: Pin, inode: int, hint: tuple[bytes, ...] = (), *,
           max_directories: int = 20000, max_entries: int = 500000, deadline: float | None = None) -> Located:
    """Search the tree below ``base`` for the object with handle ``pin``.

    Candidates are entries whose ``d_ino`` equals ``inode`` (no stat per entry); each is
    opened ``O_PATH|O_NOFOLLOW`` from its verified parent and accepted only if its handle,
    taken from that descriptor, equals ``pin`` (an inode number alone is never identity).
    The directories along ``hint`` (the last known path) are searched first, deepest
    first, because renames within a folder and moves to a nearby folder are the common
    cases; then the whole tree, breadth first. Symlinks are never followed, mount
    crossings never entered, reserved names skipped."""
    import time as _time
    from . import layout as _layout  # reserved names (layout imports this module)

    if base.kind != DIRECTORY:
        raise FsError(_refusal(base.info))
    seen: set[tuple[int, int]] = set()
    directories = entries = 0
    complete = True
    order: list[tuple[bytes, ...]] = [hint[:i] for i in range(len(hint) - 1, -1, -1)] if hint else [()]
    queue: list[tuple[bytes, ...]] = []
    phase_priority = True

    def budget_left() -> bool:
        return (directories < max_directories and entries < max_entries
                and (deadline is None or _time.monotonic() < deadline))

    while True:
        if phase_priority and not order:
            phase_priority = False
            queue = [()]
        source = order if phase_priority else queue
        if not source:
            break
        if not budget_left():
            return Located("incomplete", directories=directories, entries=entries)
        parts = source.pop(0)
        try:
            node = walk(anchor, parts, start=base) if parts else Node(base.fd, base.info, owned=False)
        except FsError as exc:
            if not phase_priority or exc.reason not in ("not_found", "not_directory"):
                complete = False  # a directory vanished or is unreadable while searching
            continue
        with node:
            if node.kind != DIRECTORY:
                if not phase_priority and node.info.detail != MOUNT:
                    complete = False
                continue
            key = node.info.identity
            check = key not in seen          # searched in the priority phase: only descend now
            if check:
                seen.add(key)
                directories += 1
            elif phase_priority:
                continue
            try:
                fd = open_directory(anchor, node)
            except FsError:
                complete = False
                continue
            try:
                with os.scandir(fd) as listing:
                    found_dirs = []
                    for entry in listing:
                        entries += 1
                        if not entries & 1023 and not budget_left():
                            # one huge directory must not outlast the bound (RI-3c acceptance)
                            return Located("incomplete", directories=directories, entries=entries)
                        name = os.fsencode(entry.name)
                        if _layout.reserved(name):
                            continue
                        try:
                            candidate = entry.inode() == inode
                            is_dir = entry.is_dir(follow_symlinks=False)
                        except OSError:
                            complete = False
                            continue
                        if candidate and check:
                            try:
                                child = _open_child(anchor, node.fd, name, None)
                            except FsError as exc:
                                if exc.reason != "not_found":
                                    complete = False
                                continue
                            with child:
                                if child.info.detail != MOUNT:
                                    try:
                                        match = Pin.of(child.fd) == pin
                                    except FsError:
                                        match = False
                                    if match:
                                        return Located("found", parts + (name,), child.info, directories, entries)
                        if is_dir:
                            found_dirs.append(parts + (name,))
                    if not phase_priority:
                        queue.extend(found_dirs)
            finally:
                os.close(fd)
    return Located("absent" if complete else "incomplete", directories=directories, entries=entries)
