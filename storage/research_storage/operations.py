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

Not here: authorization (RI-3b, ``authz``) and references (RI-3c, ``refs``); the
``expect`` parameter is either ``(st_dev, st_ino)`` (within one operation) or an ``fs.Pin``.
RI-3d adds the trash areas and upload staging (infrastructure directories outside every
space): ``trash``/``restore``/``purge`` move one object by rename and delete only inside a
trash area; uploads are staged per principal and published with ``linkat``.
"""
from __future__ import annotations

import errno
import hashlib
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
# Spark Chat V2 storage/files.py (c07675bf): the upload prefix proof its web client computes.
PREFIX_DOMAIN = b"spark-chat-upload-prefix-v1"
SEGMENT_BYTES = 32 * 1024 * 1024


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

    # ------------------------------------------------------------ trash (RI-3d) --
    def _area(self, a: fs.Anchor, components: tuple[bytes, ...]) -> fs.Node:
        return layout.area_dir(a, components, uid=self.ids.uid, gid=self.ids.gid)

    def trash(self, a: fs.Anchor, space: layout.Space, path: object, trash_id: str, expect=None) -> dict:
        """Move an item into ``<trash area>/<trash_id>/<name>`` (one no-replace rename on the
        same filesystem: same object, no copy). Returns its metadata and physical identity."""
        self._writable(space)
        parts = split(path)
        if not parts:
            raise StorageError("invalid_path", "space root")
        slot_name = fs.validate_component(trash_id)
        with self._base(a, space) as base, self._dir(a, base, parts[:-1]) as parent, \
                self._area(a, layout.trash_components(space)) as area:
            try:
                node = fs.walk(a, (parts[-1],), start=parent)
            except fs.FsError as exc:
                if exc.reason == "not_found":
                    raise StorageError("not_found") from None
                raise
            with node:
                if node.kind not in (fs.FILE, fs.DIRECTORY):
                    raise StorageError("unsupported_item", node.info.detail)
                if isinstance(expect, fs.Pin):
                    fs.check_pin(node.fd, expect)
                identity = layout.physical_identity(a, node)
                meta = metadata(parts[-1], node.info)
            slot = fs.create_directory(a, area, slot_name, uid=self.ids.uid, gid=self.ids.gid)
            with slot:
                try:
                    fs.rename_noreplace(a, parent, parts[-1], meta["identity"], slot, parts[-1],
                                        uid=self.ids.uid, gid=self.ids.gid)
                except BaseException:
                    try:
                        fs.remove_empty_directory(a, area, slot_name, slot.info.identity)
                    except Exception:  # noqa: BLE001 - an empty slot is harmless; purge removes it
                        pass
                    raise
                fs.fsync_directory(a, slot)
            fs.fsync_directory(a, parent)
            fs.fsync_directory(a, area)
        return {**meta, "physical_identity": identity}

    def trash_probe(self, a: fs.Anchor, space: layout.Space, trash_id: str, name: bytes) -> dict | None:
        """Metadata of the trashed item (None when its slot no longer holds it)."""
        slot_name = fs.validate_component(trash_id)
        with self._area(a, layout.trash_components(space)) as area:
            if fs.inspect(a, area, slot_name) is None:
                return None
            with self._dir(a, area, (slot_name,)) as slot:
                info = fs.inspect(a, slot, fs.validate_component(name))
                return None if info is None else metadata(name, info)

    def restore(self, a: fs.Anchor, space: layout.Space, trash_id: str, name: bytes, target_parts: tuple,
                pin: fs.Pin, *, keep_both: bool) -> dict:
        """Rename the trashed item back to ``target_parts`` (missing folders are recreated) under
        its name, or under a free "name N" with ``keep_both``. Never replaces anything."""
        self._writable(space)
        slot_name = fs.validate_component(trash_id)
        name = fs.validate_component(name)
        for part in target_parts:
            check_new_name(part)
        with self._area(a, layout.trash_components(space)) as area, self._dir(a, area, (slot_name,)) as slot:
            info = fs.inspect_pinned(a, slot, name, pin)
            if info is None:
                raise StorageError("not_found", "trashed_item_absent")
            with self._base(a, space) as base:
                target = self._ensure_dirs(a, base, target_parts)
                with target:
                    for _ in range(100):
                        final = free_name(a, target, name, keep_both)
                        try:
                            fs.rename_noreplace(a, slot, name, info.identity, target, final,
                                                uid=self.ids.uid, gid=self.ids.gid)
                            break
                        except fs.FsError as exc:
                            if exc.reason != "exists" or not keep_both:
                                raise
                    else:
                        raise StorageError("already_exists")
                    fs.fsync_directory(a, target)
            try:
                fs.remove_empty_directory(a, area, slot_name, slot.info.identity)
            except fs.FsError:
                pass  # an empty or NFS-busy slot is left for purge; it holds nothing restorable
        return {"path": fs.join(tuple(target_parts) + (final,)), "name": final}

    def _ensure_dirs(self, a: fs.Anchor, base: fs.Node, parts: tuple) -> fs.Node:
        current = fs.Node(base.fd, base.info, owned=False)
        try:
            for part in parts:
                try:
                    child = fs.create_directory(a, current, part, uid=self.ids.uid, gid=self.ids.gid)
                except fs.FsError as exc:
                    if exc.reason != "exists":
                        raise
                    child = self._dir(a, current, (part,))
                current.close()
                current = child
        except BaseException:
            current.close()
            raise
        return current

    def purge(self, a: fs.Anchor, space: layout.Space, trash_id: str) -> dict:
        """Permanently delete a trash slot (only ever inside a trash area)."""
        slot_name = fs.validate_component(trash_id)
        with self._area(a, layout.trash_components(space)) as area:
            for delay in DISCARD_RETRY_DELAYS + (None,):
                try:
                    fs.remove_tree(a, area, slot_name)
                    break
                except fs.FsError as exc:
                    if exc.reason != "not_empty" or delay is None:
                        raise
                    time.sleep(delay)
            fs.fsync_directory(a, area)
        return {"purged": True}

    # ---------------------------------------------------------- uploads (RI-3d) --
    def _open_upload(self, a: fs.Anchor, area: fs.Node, name: bytes, ident) -> int:
        try:
            fd = os.open(name, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NOCTTY, dir_fd=area.fd)
        except FileNotFoundError:
            raise StorageError("not_found", "staged_upload_absent") from None
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise StorageError("concurrent_change", "staging_changed") from None
            raise
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or [st.st_dev, st.st_ino] != list(ident):
            os.close(fd)
            raise StorageError("concurrent_change", "staging_changed")
        return fd

    def upload_create(self, a: fs.Anchor, principal_id: str, upload_id: str, length: int) -> list[int]:
        """An empty staging file ``users/<pid>/uploads/<upload_id>``; refuses when the
        filesystem cannot hold ``length`` more bytes. Returns its (st_dev, st_ino)."""
        with self._area(a, layout.uploads_components(principal_id)) as area:
            value = os.fstatvfs(a.fd)
            if value.f_bavail * value.f_frsize < length:
                raise StorageError("insufficient_storage")
            fd, info = fs.create_file_for_write(a, area, fs.validate_component(upload_id))
            os.close(fd)
            fs.fsync_directory(a, area)
            return [info.st.st_dev, info.st.st_ino]

    def upload_write(self, a: fs.Anchor, principal_id: str, upload_id: str, ident, offset: int, source,
                     limit: int, checksum: bytes | None) -> dict:
        """Append a chunk at the acknowledged ``offset`` (bytes past it, never acknowledged,
        are dropped first). Bounded memory: the source is written as it arrives. With a
        ``checksum`` (SHA-256 of the chunk) the chunk is all or nothing; without one, a chunk
        interrupted by the client keeps what arrived (tus) and reports ``interrupted``.
        The new offset is durable (fsync) before it is returned."""
        name = fs.validate_component(upload_id)
        with self._area(a, layout.uploads_components(principal_id)) as area:
            fd = self._open_upload(a, area, name, ident)
            try:
                size = os.fstat(fd).st_size
                if size < offset:
                    raise StorageError("concurrent_change", "staged upload shorter than recorded")
                if size > offset:
                    os.ftruncate(fd, offset)
                hasher = hashlib.sha256() if checksum is not None else None
                position, interrupted = offset, None
                chunks = iter(lambda: source.read(CHUNK), b"") if hasattr(source, "read") else iter(source)
                try:
                    while True:
                        try:
                            chunk = next(chunks)
                        except StopIteration:
                            break
                        except StorageError as exc:
                            if exc.code == "payload_too_large":
                                raise
                            interrupted = exc
                            break
                        except Exception as exc:  # noqa: BLE001 - the client went away mid-chunk
                            interrupted = exc
                            break
                        if not chunk:
                            continue
                        if position - offset + len(chunk) > limit:
                            raise StorageError("payload_too_large", "beyond the upload length")
                        if hasher is not None:
                            hasher.update(chunk)
                        view = memoryview(chunk)
                        while view:
                            written = os.pwrite(fd, view, position)
                            view, position = view[written:], position + written
                    if interrupted is None and hasher is not None and hasher.digest() != checksum:
                        raise StorageError("checksum_mismatch")
                    if interrupted is not None and hasher is not None:
                        raise interrupted
                except BaseException:
                    os.ftruncate(fd, offset)  # nothing of this chunk is kept
                    os.fsync(fd)
                    raise
                os.fsync(fd)
                return {"offset": position, "interrupted": interrupted}
            finally:
                os.close(fd)

    def upload_prefix(self, a: fs.Anchor, principal_id: str, upload_id: str, ident, offset: int,
                      segment: int = SEGMENT_BYTES) -> dict:
        """Spark Chat's prefix proof over the staged bytes [0, offset): a SHA-256 chain over
        32 MiB segments plus the SHA-256 of the incomplete tail. A client re-selecting a file
        after a reload proves it is the same file before sending more bytes."""
        with self._area(a, layout.uploads_components(principal_id)) as area:
            fd = self._open_upload(a, area, fs.validate_component(upload_id), ident)
            try:
                if os.fstat(fd).st_size < offset:
                    raise StorageError("concurrent_change", "staged upload shorter than recorded")
                chain = hashlib.sha256(PREFIX_DOMAIN).digest()
                complete = offset // segment
                for index in range(complete):
                    chain = hashlib.sha256(chain + _digest(fd, index * segment, (index + 1) * segment)).digest()
                return {"prefix_chain": chain.hex(), "tail_sha256": _digest(fd, complete * segment, offset).hex()}
            finally:
                os.close(fd)

    def upload_publish(self, a: fs.Anchor, principal_id: str, upload_id: str, ident, length: int,
                       space: layout.Space, directory: object, name: object, *, keep_both: bool,
                       sha256: str | None = None) -> dict:
        """Give the complete staged file its name in ``directory`` (``linkat``: never
        replaces), then drop the staging name. Idempotent: after a crash the staged inode is
        recognized in the destination by its identity and only the cleanup is finished."""
        self._writable(space)
        parts, wanted = split(directory), check_new_name(name)
        staged_name = fs.validate_component(upload_id)
        with self._area(a, layout.uploads_components(principal_id)) as area, self._base(a, space) as base, \
                self._dir(a, base, parts) as target:
            st = fs.raw_identity(a, area, staged_name)
            placed = _find_identity(a, target, ident) if st is None or st.st_nlink > 1 else None
            if st is None:
                if placed is None:
                    raise StorageError("not_found", "staged_upload_absent")
                return {"path": fs.join(parts + (placed,)), "name": placed}
            if [st.st_dev, st.st_ino] != list(ident) or not stat.S_ISREG(st.st_mode):
                raise StorageError("concurrent_change", "staging_changed")
            if st.st_size != length:
                raise StorageError("upload_incomplete")
            if placed is None:
                if sha256 is not None:
                    fd = self._open_upload(a, area, staged_name, ident)
                    try:
                        if _digest(fd, 0, length).hex() != sha256:
                            raise StorageError("checksum_mismatch", "whole-file sha256")
                    finally:
                        os.close(fd)
                for _ in range(100):
                    final = free_name(a, target, wanted, keep_both)
                    try:
                        fs.link_noreplace(area, staged_name, target, final)
                        placed = final
                        break
                    except fs.FsError as exc:
                        if exc.reason != "exists" or not keep_both:
                            raise
                else:
                    raise StorageError("already_exists")
                fs.fsync_directory(a, target)
            fs.remove_entry(a, area, staged_name, tuple(ident))
            fs.fsync_directory(a, area)
        return {"path": fs.join(parts + (placed,)), "name": placed}

    def upload_remove(self, a: fs.Anchor, principal_id: str, upload_id: str, ident=None) -> bool:
        """Delete a staged upload (cancel, expiry). Only a regular file of that name, and only
        while it is the recorded inode when one is recorded."""
        name = fs.validate_component(upload_id)
        with self._area(a, layout.uploads_components(principal_id)) as area:
            st = fs.raw_identity(a, area, name)
            if st is None or not stat.S_ISREG(st.st_mode):
                return False
            if ident is not None and [st.st_dev, st.st_ino] != list(ident):
                raise StorageError("concurrent_change", "staging_changed")
            removed = fs.remove_entry(a, area, name, (st.st_dev, st.st_ino))
            fs.fsync_directory(a, area)
            return removed

    def upload_names(self, a: fs.Anchor, principal_id: str) -> list[bytes]:
        with self._area(a, layout.uploads_components(principal_id)) as area:
            return fs.list_names(a, area)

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

def numbered(name: bytes, n: int) -> bytes:
    """Spark Chat's Finder-style keep-both name: "name 2.ext"."""
    stem, dot, suffix = name.rpartition(b".")
    if not dot or not stem:
        return name + b" %d" % n
    return stem + b" %d." % n + suffix


def free_name(a: fs.Anchor, directory: fs.Node, name: bytes, keep_both: bool) -> bytes:
    if fs.raw_identity(a, directory, name) is None:
        return name
    if not keep_both:
        raise StorageError("already_exists")
    for n in range(2, 10_000):
        candidate = numbered(name, n)
        if len(candidate) <= 255 and fs.raw_identity(a, directory, candidate) is None:
            return candidate
    raise StorageError("already_exists")


def _find_identity(a: fs.Anchor, directory: fs.Node, ident) -> bytes | None:
    """The name in ``directory`` (one listing, not recursive) that holds inode ``ident``."""
    for name in fs.list_names(a, directory):
        st = fs.raw_identity(a, directory, name)
        if st is not None and [st.st_dev, st.st_ino] == list(ident):
            return name
    return None


def _digest(fd: int, start: int, end: int) -> bytes:
    hasher, position = hashlib.sha256(), start
    while position < end:
        data = os.pread(fd, min(CHUNK, end - position), position)
        if not data:
            raise StorageError("concurrent_change", "staged upload shorter than expected")
        hasher.update(data)
        position += len(data)
    return hasher.digest()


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
