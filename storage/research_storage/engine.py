"""The storage engine: configuration -> validation -> path resolution -> operations.

    config.load(env)                         configuration layer (contracts: storage-config)
    rootcheck.validate_persistent_root(...)  physical validation layer (fail closed)
    layout.Space / safefs.walk               path resolution layer (descriptor-relative)
    operations.Ops                           filesystem operation layer
    service.StorageService                   containment: threads, timeouts, probes
    StorageEngine (this module)              one entry point; every failure -> StorageError

The engine makes **no authorization decision**: RI-3b's single ``access`` decision point
(``authz``) is in front of it, and narrows each authorized call with a ``Space`` carrying the
space directory's recorded handle and, for shares, a pinned scope or an ``fs.Pin``
expectation, all checked on the descriptors the operation uses. It provides **no durable
file identity** (RI-3c, ``refs``).
"""
from __future__ import annotations

import os
from typing import Any, Callable

from . import layout
from . import operations as ops
from . import rootcheck as rc
from . import safefs as fs
from .errors import STORAGE_ERRNOS, StorageError, from_oserror
from .service import ServiceSettings, StorageService, Unavailable

_FS_CODES = {
    "not_found": "not_found", "not_directory": "not_a_directory", "symlink": "unsupported_item",
    "mount_crossing": "unsupported_item", "special_file": "unsupported_item", "multiply_linked": "unsupported_item",
    "unsupported_type": "unsupported_item", "inaccessible": "access_denied", "changed": "concurrent_change",
    "exists": "already_exists", "not_empty": "not_empty", "into_itself": "into_itself",
    "read_only": "read_only_filesystem", "no_space": "insufficient_storage",
    "ownership_mismatch": "invalid_configuration", "permission_mismatch": "invalid_configuration",
    "identity_unavailable": "operation_failed",
    "identity_changed": "identity_mismatch", "space_identity_changed": "invalid_configuration",
}


def translate(exc: BaseException) -> StorageError:
    if isinstance(exc, StorageError):
        return exc
    if isinstance(exc, fs.FsError):
        return StorageError(_FS_CODES.get(exc.reason, "operation_failed"), exc.reason)
    if isinstance(exc, (fs.InvalidPath, layout.LayoutError)):
        return StorageError("invalid_path", str(exc))
    if isinstance(exc, Unavailable):
        if exc.category == rc.CONFIGURATION:
            return StorageError("invalid_configuration", exc.reason)
        if exc.reason == "operation_timeout":
            return StorageError("storage_timeout", exc.reason)
        if exc.reason == "capacity_exhausted":
            return StorageError("capacity_exhausted", exc.reason)
        return StorageError("storage_unavailable", exc.reason)
    if isinstance(exc, rc.RootValidationError):
        return StorageError("invalid_configuration" if exc.category == rc.CONFIGURATION else "storage_unavailable",
                            exc.reason)
    if isinstance(exc, OSError):
        return from_oserror(exc, "operation")
    return StorageError("operation_failed", type(exc).__name__)


class FileReader:
    """A streamed read: each chunk is its own bounded storage call; the end of the stream
    verifies the file did not change while it was read (torn-read detection)."""

    def __init__(self, engine: "StorageEngine", fd: int, meta: dict):
        self.engine, self.fd, self.meta = engine, fd, meta
        self._closed = False

    def chunks(self, size: int = ops.CHUNK):
        offset = 0
        while True:
            data = self.engine._call(lambda _h, o=offset: os.pread(self.fd, size, o))
            if not data:
                break
            offset += len(data)
            yield data
        after = self.engine._call(lambda _h: os.fstat(self.fd))
        if ops.snapshot(after) != self.meta["snapshot"] or offset != self.meta["size"]:
            raise StorageError("concurrent_change", "file changed while it was read")

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            os.close(self.fd)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class StorageEngine:
    def __init__(self, config: dict, settings: ServiceSettings = ServiceSettings(), *,
                 validator: Callable[[dict], rc.ValidatedRoot] | None = None):
        self.config = config
        self.ops = ops.Ops(ops.Ids(config["data_uid"], config["data_gid"]))
        self.service = StorageService(config, settings, validator=validator)

    # -- lifecycle and availability ----------------------------------------
    def start(self, wait: float = 10.0) -> dict:
        self.service.start()
        return self.service.wait_ready(wait)

    def stop(self) -> None:
        self.service.stop()

    def status(self) -> dict:
        return self.service.status()

    def health_check(self) -> dict:
        """A health-contract check entry for the persistent root."""
        s = self.status()
        entry = {"name": "storage_root", "status": "ok" if s["available"] else "unavailable"}
        if not s["available"]:
            entry["detail"] = f"{s['category']}: {s['reason']}"
        return entry

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *exc):
        self.stop()

    # -- plumbing ----------------------------------------------------------
    def _call(self, fn: Callable[[rc.ValidatedRoot], Any], timeout: float | None = None) -> Any:
        try:
            return self.service.run(fn, timeout)
        except BaseException as exc:  # noqa: BLE001 - always translated
            if isinstance(exc, (KeyboardInterrupt, SystemExit)):
                raise
            if isinstance(exc, OSError) and exc.errno in STORAGE_ERRNOS:
                self.service.request_probe()
            raise translate(exc) from None

    def _op(self, method, *args, timeout: float | None = None, **kwargs):
        def run(handle: rc.ValidatedRoot):
            anchor = fs.Anchor(handle.fd, handle.dev, handle.mount_id)
            return method(anchor, *args, **kwargs)
        return self._call(run, timeout)

    @staticmethod
    def space(space_id: str) -> layout.Space:
        try:
            return layout.Space.parse(space_id)
        except layout.LayoutError as exc:
            raise StorageError("invalid_path", str(exc)) from None

    def _space(self, value) -> layout.Space:
        return value if isinstance(value, layout.Space) else self.space(value)

    # -- operations --------------------------------------------------------
    def provision_principal(self, principal_id: str) -> dict:
        return self._op(self.ops.provision_principal, principal_id)

    def provision_project(self, project_id: str) -> dict:
        return self._op(self.ops.provision_project, project_id)

    def list_directory(self, space, path=b"") -> dict:
        return self._op(self.ops.list_directory, self._space(space), path)

    def stat(self, space, path=b"", expect=None, *, physical: bool = False) -> dict:
        return self._op(self.ops.stat, self._space(space), path, expect, physical=physical)

    def space_identity(self, space) -> dict:
        return self._op(self.ops.space_identity, self._space(space))

    def open_reader(self, space, path, expect=None) -> FileReader:
        fd, meta = self._op(self.ops.open_read, self._space(space), path, expect)
        return FileReader(self, fd, meta)

    def read_bytes(self, space, path, max_bytes: int = 16 << 20, expect=None) -> bytes:
        """Small files only (refuses more than ``max_bytes``); use ``open_reader`` otherwise."""
        with self.open_reader(space, path, expect) as reader:
            if reader.meta["size"] > max_bytes:
                raise StorageError("operation_failed", "file larger than max_bytes; stream it")
            return b"".join(reader.chunks())

    def make_directory(self, space, path, parents: bool = False) -> dict:
        return self._op(self.ops.make_directory, self._space(space), path, parents=parents)

    def create_file(self, space, directory, name, source, max_bytes: int | None = None) -> dict:
        return self._op(self.ops.create_file, self._space(space), directory, name, source, max_bytes=max_bytes,
                        timeout=self.service.settings.long_timeout)

    def rename(self, space, path, new_name, expect=None) -> dict:
        return self._op(self.ops.rename, self._space(space), path, new_name, expect)

    def move(self, space, path, target_space, target_directory, name=None, expect=None) -> dict:
        return self._op(self.ops.move, self._space(space), path, self._space(target_space), target_directory,
                        name, expect)

    def copy(self, space, path, target_space, target_directory, name=None, expect=None) -> dict:
        return self._op(self.ops.copy, self._space(space), path, self._space(target_space), target_directory,
                        name, expect, timeout=self.service.settings.long_timeout)

    def resolve_ref(self, space, path, pin: fs.Pin, inode: int, kind: str, *, seconds: float = 5.0,
                    max_directories: int = 20000, max_entries: int = 500000) -> dict:
        """Observe where a reference's object is now (RI-3c; ``Ops.resolve_ref``)."""
        return self._op(self.ops.resolve_ref, self._space(space), path, pin, inode, kind, seconds=seconds,
                        max_directories=max_directories, max_entries=max_entries,
                        timeout=max(self.service.settings.operation_timeout, seconds + 10.0))

    # -- trash and uploads (RI-3d) --------------------------------------------
    def trash(self, space, path, trash_id: str, expect=None) -> dict:
        return self._op(self.ops.trash, self._space(space), path, trash_id, expect)

    def trash_probe(self, space, trash_id: str, name: bytes) -> dict | None:
        return self._op(self.ops.trash_probe, self._space(space), trash_id, name)

    def restore(self, space, trash_id: str, name: bytes, target_parts, pin, *, keep_both: bool) -> dict:
        return self._op(self.ops.restore, self._space(space), trash_id, name, tuple(target_parts), pin,
                        keep_both=keep_both)

    def purge(self, space, trash_id: str) -> dict:
        return self._op(self.ops.purge, self._space(space), trash_id, timeout=self.service.settings.long_timeout)

    def upload_create(self, principal_id: str, upload_id: str, length: int) -> list[int]:
        return self._op(self.ops.upload_create, principal_id, upload_id, length)

    def upload_write(self, principal_id, upload_id, ident, offset, source, limit, checksum=None) -> dict:
        return self._op(self.ops.upload_write, principal_id, upload_id, ident, offset, source, limit, checksum,
                        timeout=self.service.settings.long_timeout)

    def upload_prefix(self, principal_id, upload_id, ident, offset) -> dict:
        return self._op(self.ops.upload_prefix, principal_id, upload_id, ident, offset,
                        timeout=self.service.settings.long_timeout)

    def upload_publish(self, principal_id, upload_id, ident, length, space, directory, name, *, keep_both: bool,
                       sha256: str | None = None) -> dict:
        return self._op(self.ops.upload_publish, principal_id, upload_id, ident, length, self._space(space),
                        directory, name, keep_both=keep_both, sha256=sha256,
                        timeout=self.service.settings.long_timeout)

    def upload_remove(self, principal_id, upload_id, ident=None) -> bool:
        return self._op(self.ops.upload_remove, principal_id, upload_id, ident)

    def upload_names(self, principal_id) -> list[bytes]:
        return self._op(self.ops.upload_names, principal_id)

    def sweep_staging(self, older_than_seconds: float = 86400.0) -> dict:
        return self._op(self.ops.sweep_staging, older_than_seconds, timeout=self.service.settings.long_timeout)

    def capacity(self) -> dict:
        return self._op(self.ops.capacity)


def fs_path(raw: bytes) -> dict:
    """The contract's fs_path: base64url raw bytes, plus text when the bytes are UTF-8."""
    out = {"raw": rc.b64(raw) if raw else ""}
    try:
        out["text"] = raw.decode("utf-8")
    except UnicodeDecodeError:
        pass
    return out


def public(value):
    """JSON-ready form of an engine result: bytes become fs_path objects."""
    if isinstance(value, bytes):
        return fs_path(value)
    if isinstance(value, dict):
        return {k: public(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [public(v) for v in value]
    return value
