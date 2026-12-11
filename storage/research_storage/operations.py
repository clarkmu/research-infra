"""Foundational file operations on a validated root (synchronous, descriptor-relative).

Adapted from Spark Chat V2 ``server/sparkchat/storage/files.py`` at c07675bf, without its
application dependencies (sessions, seeds, blobs, uploads, per-user asyncio locks, user
display messages). Every function takes the validated ``Anchor`` and runs on one storage
thread (``service.StorageService``).

Guarantees:

* **The filesystem is authoritative**: listings and metadata are read from it each time;
  nothing is cached or recorded elsewhere.
* **No overwrite, ever.** Creation is ``O_EXCL``/``mkdirat``; new files and copies are
  built in the infrastructure ``staging/`` directory (never in a research tree) and
  published with ``linkat`` (files) or a no-replace rename (directories), so a partial
  object is never visible under its final name and an existing name is never replaced.
* **No traversal or symlink escape**: paths are validated syntactically, then opened one
  component at a time with ``O_NOFOLLOW`` from the space's validated base (``safefs``).
* **Torn reads detected**: a copy or a streamed read is valid only if the source's size,
  mtime and ctime are unchanged at the end (spike C4); otherwise ``concurrent_change``.
* **Bounded memory**: copies use ``copy_file_range`` (in-kernel) with a fixed-size
  read/write fallback; reads are streamed in chunks.
* **Destructive cleanup only in staging**: a failed or interrupted copy or create removes
  its own ``staging/op-*`` directory; nothing in a research tree is ever deleted.

Not here (later milestones): authorization (RI-3b), stable file identity (RI-3c; the
``expect`` parameter compares ``(st_dev, st_ino)`` only and is *not* a stable identity),
trash and uploads (RI-3d).
"""
from __future__ import annotations

import errno
import logging
import os
import stat
import time
import uuid
from dataclasses import dataclass
from typing import Iterable

from . import layout
from . import safefs as fs

log = logging.getLogger("research_storage")
# NFS turns an unlink of a still-referenced file into a transient .nfs* entry (silly
# rename) that the client removes moments later; rmdir of the operation directory can see it.
DISCARD_RETRY_DELAYS = (0.02, 0.05, 0.1, 0.2, 0.4, 0.8)
from .errors import StorageError

CHUNK = 4 << 20
COPY_RANGE = 64 << 20
STAGING_PREFIX = b"op-"


@dataclass(frozen=True)
class Ids:
    uid: int
    gid: int


def _kind_of(info: fs.Info) -> str:
    if info.kind in (fs.FILE, fs.DIRECTORY):
        return info.kind
    mode = info.st.st_mode
    if stat.S_ISLNK(mode):
        return "symlink"
    if stat.S_ISREG(mode):
        return "file"
    if stat.S_ISDIR(mode):
        return "directory"
    return "special"


def snapshot(st: os.stat_result) -> tuple[int, int, int]:
    return (st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def metadata(name: bytes, info: fs.Info) -> dict:
    st = info.st
    entry = {"name": name, "kind": _kind_of(info), "supported": info.kind != fs.UNSUPPORTED,
             "size": st.st_size if stat.S_ISREG(st.st_mode) else None,
             "mtime_ns": st.st_mtime_ns, "ctime_ns": st.st_ctime_ns, "mode": stat.S_IMODE(st.st_mode),
             "identity": (st.st_dev, st.st_ino)}
    if info.kind == fs.UNSUPPORTED:
        entry["unsupported_reason"] = info.detail or "special_file"
    elif layout.reserved(name):
        entry["supported"] = False
        entry["unsupported_reason"] = "reserved_name"
    return entry


def check_new_name(name: object) -> bytes:
    try:
        raw = fs.validate_component(name)
    except fs.InvalidPath as exc:
        raise StorageError("invalid_path", str(exc)) from None
    if layout.reserved(raw):
        raise StorageError("reserved_name", "reserved")
    return raw


def split(path: object) -> tuple[bytes, ...]:
    try:
        return fs.split_path(path)
    except fs.InvalidPath as exc:
        raise StorageError("invalid_path", str(exc)) from None


class Ops:
    def __init__(self, ids: Ids):
        self.ids = ids

    # -------------------------------------------------------------- helpers --
    def _base(self, a: fs.Anchor, space: layout.Space) -> fs.Node:
        return layout.space_base(a, space, uid=self.ids.uid, gid=self.ids.gid)

    @staticmethod
    def _dir(a: fs.Anchor, base: fs.Node, parts: tuple[bytes, ...]) -> fs.Node:
        node = fs.walk(a, parts, start=base)
        if node.kind != fs.DIRECTORY:
            node.close()
            raise StorageError("not_a_directory" if node.kind == fs.FILE else "unsupported_item")
        return node

    @staticmethod
    def _inspect(a: fs.Anchor, parent: fs.Node, name: bytes, expect=None) -> fs.Info | None:
        """``expect`` is either ``(st_dev, st_ino)`` (RI-3a tamper check within one
        operation) or an ``fs.Pin`` (RI-3b: the object's kernel handle, compared on the
        descriptor that was inspected)."""
        if isinstance(expect, fs.Pin):
            return fs.inspect_pinned(a, parent, name, expect)
        info = fs.inspect(a, parent, name)
        if info is not None and expect is not None and tuple(expect) != info.identity:
            raise StorageError("identity_mismatch")
        return info

    @classmethod
    def _item(cls, a: fs.Anchor, parent: fs.Node, name: bytes, expect=None) -> fs.Info:
        info = cls._inspect(a, parent, name, expect)
        if info is None:
            raise StorageError("not_found")
        if info.kind == fs.UNSUPPORTED:
            raise StorageError("unsupported_item", info.detail)
        return info

    @staticmethod
    def _writable(space: layout.Space) -> None:
        if not space.writable:
            raise StorageError("read_only_space", space.kind)

    def _staging(self, a: fs.Anchor) -> tuple[fs.Node, fs.Node, bytes]:
        """A fresh private operation directory staging/op-<hex> (caller removes it)."""
        staging = layout.staging_dir(a, uid=self.ids.uid, gid=self.ids.gid)
        name = STAGING_PREFIX + uuid.uuid4().hex.encode()
        try:
            op = fs.create_directory(a, staging, name, uid=self.ids.uid, gid=self.ids.gid)
        except BaseException:
            staging.close()
            raise
        return staging, op, name

    def _discard(self, a: fs.Anchor, staging: fs.Node, op: fs.Node, name: bytes) -> bool:
        """Remove this operation's staging directory. Never raises: it runs in ``finally``
        and must not replace the operation's own result or error. A transient NFS
        ``.nfs*`` entry is waited out briefly; anything still left is logged and removed
        later by ``sweep_staging`` (it is never visible in a research tree)."""
        op.close()
        try:
            for delay in DISCARD_RETRY_DELAYS + (None,):
                try:
                    fs.remove_tree(a, staging, name)
                    return True
                except fs.FsError as exc:
                    if exc.reason != "not_empty" or delay is None:
                        raise
                    time.sleep(delay)
        except Exception as exc:  # noqa: BLE001 - logged; left for sweep_staging
            log.warning("staging cleanup deferred to sweep: %s", getattr(exc, "reason", type(exc).__name__))
            return False
        finally:
            staging.close()
        return False

    # ------------------------------------------------------------- provision --
    def provision_principal(self, a: fs.Anchor, principal_id: str) -> dict:
        return layout.provision_principal(a, principal_id, uid=self.ids.uid, gid=self.ids.gid)

    def provision_project(self, a: fs.Anchor, project_id: str) -> dict:
        return layout.provision_project(a, project_id, uid=self.ids.uid, gid=self.ids.gid)

    # --------------------------------------------------------------- reading --
    def list_directory(self, a: fs.Anchor, space: layout.Space, path: object) -> dict:
        """Every entry, each with its own support status (spike S4-S7): one unreadable or
        unsupported item never fails the listing."""
        parts = split(path)
        entries = []
        with self._base(a, space) as base, self._dir(a, base, parts) as directory:
            for name in fs.list_names(a, directory):
                try:
                    info = fs.inspect(a, directory, name)
                except fs.FsError as exc:
                    entries.append({"name": name, "kind": "unknown", "supported": False,
                                    "unsupported_reason": "unreadable" if exc.reason == "inaccessible" else exc.reason})
                    continue
                if info is None:
                    continue  # vanished between readdir and open
                entries.append(metadata(name, info))
        entries.sort(key=lambda e: (e["kind"] != "directory", e["name"]))
        return {"space_id": space.space_id, "path": fs.join(parts), "entries": entries}

    def stat(self, a: fs.Anchor, space: layout.Space, path: object, expect=None, *,
             physical: bool = False) -> dict:
        """Metadata of one item; with ``physical`` also its contract physical_identity,
        taken from the same descriptor whose ``fstat`` is reported."""
        parts = split(path)
        with self._base(a, space) as base:
            if not parts:
                result = {**metadata(b"", base.info), "path": b""}
                if physical:
                    result["physical_identity"] = layout.physical_identity(a, base)
                return result
            with self._dir(a, base, parts[:-1]) as parent:
                if not physical:
                    info = self._inspect(a, parent, parts[-1], expect)
                    if info is None:
                        raise StorageError("not_found")
                    return {**metadata(parts[-1], info), "path": fs.join(parts)}
                try:
                    node = fs.walk(a, (parts[-1],), start=parent)
                except fs.FsError as exc:
                    if exc.reason == "not_found":
                        raise StorageError("not_found") from None
                    raise
                with node:
                    if isinstance(expect, fs.Pin):
                        fs.check_pin(node.fd, expect)
                    elif expect is not None and tuple(expect) != node.info.identity:
                        raise StorageError("identity_mismatch")
                    result = {**metadata(parts[-1], node.info), "path": fs.join(parts)}
                    if node.kind != fs.UNSUPPORTED:
                        result["physical_identity"] = layout.physical_identity(a, node)
                    return result

    def space_identity(self, a: fs.Anchor, space: layout.Space) -> dict:
        """physical_identity of a provisioned space directory (recorded by RI-3b)."""
        with self._base(a, space) as base:
            return layout.physical_identity(a, base)

    def open_read(self, a: fs.Anchor, space: layout.Space, path: object, expect=None) -> tuple[int, dict]:
        """A read descriptor for a supported regular file (the caller closes it)."""
        parts = split(path)
        if not parts:
            raise StorageError("not_a_file")
        with self._base(a, space) as base, self._dir(a, base, parts[:-1]) as parent:
            info = self._item(a, parent, parts[-1], expect)
            if info.kind != fs.FILE:
                raise StorageError("not_a_file")
            fd, opened = fs.open_regular_file(a, parent, parts[-1], info)
            try:
                if isinstance(expect, fs.Pin):
                    fs.check_pin(fd, expect)  # the descriptor that will be read
            except BaseException:
                os.close(fd)
                raise
            return fd, {**metadata(parts[-1], opened), "path": fs.join(parts), "snapshot": snapshot(opened.st)}

    # ------------------------------------------------------------- creating --
    def make_directory(self, a: fs.Anchor, space: layout.Space, path: object, *, parents: bool = False) -> dict:
        """Create ``path``. With ``parents`` every missing component is created; existing
        intermediate directories are used (never replaced). The final component must not
        exist (``already_exists``)."""
        self._writable(space)
        parts = split(path)
        if not parts:
            raise StorageError("already_exists")
        for part in parts:
            check_new_name(part)
        created = []
        with self._base(a, space) as base:
            current = fs.Node(base.fd, base.info, owned=False)
            try:
                for index, part in enumerate(parts):
                    last = index == len(parts) - 1
                    if not last and parents:
                        existing = fs.inspect(a, current, part)
                        if existing is not None:
                            child = fs.walk(a, (part,), start=current)
                            if child.kind != fs.DIRECTORY:
                                child.close()
                                raise StorageError("not_a_directory")
                        else:
                            try:
                                child = fs.create_directory(a, current, part, uid=self.ids.uid, gid=self.ids.gid)
                                created.append(fs.join(parts[:index + 1]))
                            except fs.FsError as exc:
                                if exc.reason != "exists":
                                    raise
                                child = fs.walk(a, (part,), start=current)  # a concurrent creator won
                                if child.kind != fs.DIRECTORY:
                                    child.close()
                                    raise StorageError("not_a_directory") from None
                    elif not last:
                        child = self._dir(a, current, (part,))
                    else:
                        child = fs.create_directory(a, current, part, uid=self.ids.uid, gid=self.ids.gid)
                        created.append(fs.join(parts))
                        fs.fsync_directory(a, current)
                    current.close()
                    current = child
            finally:
                current.close()
        return {"space_id": space.space_id, "path": fs.join(parts), "created": created}

    def create_file(self, a: fs.Anchor, space: layout.Space, directory: object, name: object,
                    source, *, max_bytes: int | None = None) -> dict:
        """Write a new file from ``source`` (a binary file object or an iterable of bytes)
        without ever replacing an existing name. The bytes are staged in ``staging/`` and
        published with ``linkat``; on any failure the staged bytes are removed."""
        self._writable(space)
        parts, final = split(directory), check_new_name(name)
        with self._base(a, space) as base, self._dir(a, base, parts) as target:
            if fs.raw_identity(a, target, final) is not None:
                raise StorageError("already_exists")
            staging, op, op_name = self._staging(a)
            try:
                fd, info = fs.create_file_for_write(a, op, final)
                try:
                    written = _write_from(source, fd, max_bytes)
                    os.fsync(fd)
                finally:
                    os.close(fd)
                fs.link_noreplace(op, final, target, final)
                fs.fsync_directory(a, target)
            finally:
                self._discard(a, staging, op, op_name)
            info = fs.inspect(a, target, final)
            result = metadata(final, info) if info else {"name": final}
            return {**result, "path": fs.join(parts + (final,)), "bytes_written": written}

    # --------------------------------------------------------- rename, move --
    def rename(self, a: fs.Anchor, space: layout.Space, path: object, new_name: object, expect=None) -> dict:
        self._writable(space)
        parts, name = split(path), check_new_name(new_name)
        if not parts:
            raise StorageError("invalid_path", "space root")
        with self._base(a, space) as base, self._dir(a, base, parts[:-1]) as parent:
            info = self._item(a, parent, parts[-1], expect)
            if name == parts[-1]:
                return {"path": fs.join(parts), "method": "unchanged"}
            method = fs.rename_noreplace(a, parent, parts[-1], info.identity, parent, name,
                                         uid=self.ids.uid, gid=self.ids.gid)
            fs.fsync_directory(a, parent)
        return {"path": fs.join(parts[:-1] + (name,)), "method": method}

    def move(self, a: fs.Anchor, space: layout.Space, path: object, target_space: layout.Space,
             target_directory: object, name: object = None, expect=None) -> dict:
        """Move within or between spaces of the same root (one rename: the same inode, no
        copy). Never replaces; a directory cannot move into itself."""
        self._writable(space)
        self._writable(target_space)
        parts, dest = split(path), split(target_directory)
        if not parts:
            raise StorageError("invalid_path", "space root")
        final = check_new_name(name if name is not None else parts[-1])
        if space == target_space and dest[:len(parts)] == parts:
            raise StorageError("into_itself")
        with self._base(a, space) as base, self._dir(a, base, parts[:-1]) as parent, \
                self._base(a, target_space) as tbase, self._dir(a, tbase, dest) as target:
            info = self._item(a, parent, parts[-1], expect)
            if parent.info.identity == target.info.identity and final == parts[-1]:
                return {"path": fs.join(parts), "method": "unchanged"}
            method = fs.rename_noreplace(a, parent, parts[-1], info.identity, target, final,
                                         uid=self.ids.uid, gid=self.ids.gid)
            fs.fsync_directory(a, target)
            if parent.info.identity != target.info.identity:
                fs.fsync_directory(a, parent)
        return {"space_id": target_space.space_id, "path": fs.join(dest + (final,)), "method": method}

    # ------------------------------------------------------------------ copy --
    def copy(self, a: fs.Anchor, space: layout.Space, path: object, target_space: layout.Space,
             target_directory: object, name: object = None, expect=None) -> dict:
        """Copy a file or a directory tree into a new name (independent bytes). The copy is
        built in staging and published without replacement; unsupported items inside a
        tree (links, special or multiply-linked files, mounts, unreadable entries) are
        skipped and reported, never followed. A failed copy leaves nothing behind."""
        self._writable(target_space)
        parts, dest = split(path), split(target_directory)
        if not parts:
            raise StorageError("invalid_path", "space root")
        final = check_new_name(name if name is not None else parts[-1])
        if space == target_space and dest[:len(parts)] == parts:
            raise StorageError("into_itself")
        stats = {"files": 0, "directories": 0, "bytes": 0, "skipped": [], "method": set()}
        with self._base(a, space) as base, self._dir(a, base, parts[:-1]) as parent, \
                self._base(a, target_space) as tbase, self._dir(a, tbase, dest) as target:
            info = self._item(a, parent, parts[-1], expect)
            if fs.raw_identity(a, target, final) is not None:
                raise StorageError("already_exists")
            staging, op, op_name = self._staging(a)
            try:
                self._copy_into(a, parent, parts[-1], info, op, final, stats, b"")
                if info.kind == fs.DIRECTORY:
                    staged = fs.raw_identity(a, op, final)
                    publish = fs.rename_noreplace(a, op, final, (staged.st_dev, staged.st_ino), target, final,
                                                  uid=self.ids.uid, gid=self.ids.gid)
                else:
                    fs.link_noreplace(op, final, target, final)
                    publish = "link"
                fs.fsync_directory(a, target)
            finally:
                self._discard(a, staging, op, op_name)
        return {"space_id": target_space.space_id, "path": fs.join(dest + (final,)), "files": stats["files"],
                "directories": stats["directories"], "bytes": stats["bytes"], "skipped": stats["skipped"],
                "copy_method": sorted(stats["method"]), "publish_method": publish}

    def _copy_into(self, a, src_parent: fs.Node, src_name: bytes, info: fs.Info, dst_parent: fs.Node,
                   dst_name: bytes, stats: dict, rel: bytes) -> None:
        if info.kind == fs.DIRECTORY:
            with fs.walk(a, (src_name,), start=src_parent) as source:
                if source.info.identity != info.identity:
                    raise StorageError("concurrent_change")
                names = sorted(fs.list_names(a, source))  # before creating: an unreadable dir is skipped whole
                with fs.create_directory(a, dst_parent, dst_name, uid=self.ids.uid, gid=self.ids.gid) as made:
                    stats["directories"] += 1
                    for child in names:
                        child_rel = rel + b"/" + child if rel else child
                        try:
                            child_info = fs.inspect(a, source, child)
                        except fs.FsError as exc:
                            stats["skipped"].append({"path": child_rel, "reason": "unreadable"
                                                     if exc.reason == "inaccessible" else exc.reason})
                            continue
                        if child_info is None:
                            continue
                        if child_info.kind == fs.UNSUPPORTED or layout.reserved(child):
                            stats["skipped"].append({"path": child_rel,
                                                     "reason": child_info.detail or "reserved_name"})
                            continue
                        try:
                            self._copy_into(a, source, child, child_info, made, child, stats, child_rel)
                        except fs.FsError as exc:
                            if exc.reason != "inaccessible":
                                raise
                            stats["skipped"].append({"path": child_rel, "reason": "unreadable"})
            return
        src, opened = fs.open_regular_file(a, src_parent, src_name, info)
        try:
            before = os.fstat(src)
            dst, _ = fs.create_file_for_write(a, dst_parent, dst_name)
            try:
                method = _copy_fd(src, dst, before.st_size)
                os.fsync(dst)
            finally:
                os.close(dst)
            if snapshot(os.fstat(src)) != snapshot(before):
                raise StorageError("concurrent_change", "source changed during copy")
        finally:
            os.close(src)
        stats["files"] += 1
        stats["bytes"] += before.st_size
        stats["method"].add(method)

    # ------------------------------------------------------------ references --
    def resolve_ref(self, a: fs.Anchor, space: layout.Space, path: object, pin: fs.Pin, inode: int, kind: str, *,
                    max_directories: int = 20000, max_entries: int = 500000, seconds: float = 5.0) -> dict:
        """Where is the object ``pin`` (a reference's bound identity) inside ``space`` now?

        Returns ``{"status": ..., "path": bytes | None, "occupant": dict | None, ...}``:

        * ``verified``: the object is still at ``path`` (handle compared on the descriptor);
        * ``relocated``: it is elsewhere in the space (renamed or moved, natively or by an
          earlier interrupted operation); ``path`` is where it is now;
        * ``replaced``: it is nowhere in the space and a different object of the same kind
          now occupies ``path`` (an editor save, delete and recreate);
        * ``missing``: it is nowhere in the space (deleted, or moved out of it);
        * ``unsupported``: it was found but is no longer a supported object of its kind
          (for example it gained a second hard link): never served;
        * ``unverifiable``: the search did not complete (budget, unreadable directory, a
          concurrent change). Nothing may be concluded; callers fail closed.

        Pure observation: nothing is changed. ``occupant`` describes what is at ``path`` when
        it is not the object (kind and physical identity, for the owner's re-confirmation)."""
        import time as _time
        parts = split(path)
        with self._base(a, space) as base:
            occupant = None
            try:
                node = fs.walk(a, parts, start=base) if parts else None
            except fs.FsError as exc:
                if exc.reason in ("inaccessible",):
                    node = None
                elif exc.reason in ("not_found", "not_directory", "symlink", "mount_crossing", "special_file",
                                    "multiply_linked", "unsupported_type"):
                    node = None
                else:
                    raise
            if node is not None:
                with node:
                    try:
                        here = fs.Pin.of(node.fd)
                    except fs.FsError:
                        here = None
                    if here == pin:
                        if node.kind != kind:
                            return {"status": "unsupported", "path": fs.join(parts), "detail": node.info.detail}
                        return {"status": "verified", "path": fs.join(parts), "info": metadata(parts[-1], node.info)}
                    if node.kind in (fs.FILE, fs.DIRECTORY):
                        occupant = {"kind": node.kind, "physical_identity": layout.physical_identity(a, node)}
            located = fs.locate(a, base, pin, inode, parts, max_directories=max_directories, max_entries=max_entries,
                                deadline=_time.monotonic() + seconds)
            stats = {"directories": located.directories, "entries": located.entries}
            if located.status == "found":
                if located.info.kind != kind:
                    return {"status": "unsupported", "path": fs.join(located.parts), **stats}
                return {"status": "relocated", "path": fs.join(located.parts),
                        "info": metadata(located.parts[-1], located.info), **stats}
            if located.status == "incomplete":
                return {"status": "unverifiable", "path": None, **stats}
            if occupant is not None and occupant["kind"] == kind:
                return {"status": "replaced", "path": fs.join(parts), "occupant": occupant, **stats}
            return {"status": "missing", "path": None, "occupant": occupant, **stats}

    # ------------------------------------------------------------- staging --
    def sweep_staging(self, a: fs.Anchor, older_than_seconds: float) -> dict:
        """Remove operation directories left by an interrupted process (staging only)."""
        removed, kept = 0, 0
        cutoff = time.time() - older_than_seconds
        with layout.staging_dir(a, uid=self.ids.uid, gid=self.ids.gid) as staging:
            for name in fs.list_names(a, staging):
                info = fs.inspect(a, staging, name)
                if info is None:
                    continue
                if not name.startswith(STAGING_PREFIX) or info.kind != fs.DIRECTORY:
                    kept += 1  # not ours: reported, never deleted
                    continue
                if info.st.st_mtime >= cutoff:
                    kept += 1
                    continue
                fs.remove_tree(a, staging, name)
                removed += 1
        return {"removed": removed, "kept": kept}

    def capacity(self, a: fs.Anchor) -> dict:
        value = os.fstatvfs(a.fd)
        return {"total_bytes": value.f_blocks * value.f_frsize, "available_bytes": value.f_bavail * value.f_frsize}


# ------------------------------------------------------------- byte moving --

def _write_all(fd: int, data) -> None:
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]


def _write_from(source, fd: int, max_bytes: int | None) -> int:
    total = 0
    if hasattr(source, "read"):
        chunks: Iterable = iter(lambda: source.read(CHUNK), b"")
    else:
        chunks = source
    for chunk in chunks:
        if not chunk:
            continue
        total += len(chunk)
        if max_bytes is not None and total > max_bytes:
            raise StorageError("insufficient_storage", "max_bytes exceeded")
        _write_all(fd, chunk)
    return total


def _copy_fd(src: int, dst: int, size: int) -> str:
    """Copy exactly ``size`` bytes; a source that shrinks or grows is ``concurrent_change``.
    In-kernel ``copy_file_range`` first (no user-space buffer), else a bounded loop."""
    copied, method = 0, "copy_file_range"
    try:
        while copied < size:
            n = os.copy_file_range(src, dst, min(COPY_RANGE, size - copied), copied, copied)
            if n == 0:
                raise StorageError("concurrent_change", "source shrank during copy")
            copied += n
    except OSError as exc:
        if exc.errno not in (errno.EXDEV, errno.ENOSYS, errno.EOPNOTSUPP, errno.EINVAL, errno.ENOTSUP):
            raise
        method = "read_write"
        while copied < size:
            data = os.pread(src, min(CHUNK, size - copied), copied)
            if not data:
                raise StorageError("concurrent_change", "source shrank during copy") from None
            view = memoryview(data)
            offset = copied
            while view:
                n = os.pwrite(dst, view, offset)
                view, offset = view[n:], offset + n
            copied += len(data)
    if os.pread(src, 1, size):
        raise StorageError("concurrent_change", "source grew during copy")
    return method
