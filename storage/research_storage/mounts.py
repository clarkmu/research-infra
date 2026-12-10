"""Mount identity: mountinfo parsing and descriptor mount ids.

Adapted from Spark Chat V2 ``server/sparkchat/storage/root.py`` at c07675bf (itself from
v1 ``persistent_storage.py``), unchanged in behaviour. A mount is identified by the
``mnt_id`` the kernel reports for an *open descriptor* (``/proc/self/fdinfo``), joined to
``/proc/self/mountinfo``; never by a path lookup and never by the mountinfo ``root``
field, which is ``/`` for every NFS subdirectory mount (RI-2 H-4).
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass


class MountInfoError(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


_ESCAPE_RE = re.compile(r"\\([0-7]{3})")


def unescape(value: str) -> str:
    """Decode the kernel's octal escapes (space, tab, newline, backslash)."""
    return _ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 8)), value)


@dataclass(frozen=True)
class MountEntry:
    mount_id: int
    parent_id: int
    major_minor: str
    root: str
    mount_point: str
    fstype: str
    source: str


def parse(text: str) -> list[MountEntry]:
    entries = []
    for line in text.splitlines():
        if not line.strip():
            continue
        fields = line.split(" ")
        try:
            separator = fields.index("-", 6)
            entries.append(MountEntry(
                int(fields[0]), int(fields[1]), fields[2], unescape(fields[3]), unescape(fields[4]),
                unescape(fields[separator + 1]), unescape(fields[separator + 2])))
        except (ValueError, IndexError) as exc:
            raise MountInfoError("mountinfo_unparseable") from exc
    return entries


def top_mount(entries: list[MountEntry], mount_point: str) -> MountEntry | None:
    """The visible (topmost) mount stacked at ``mount_point``, or None."""
    stack = [e for e in entries if e.mount_point == mount_point]
    if not stack:
        return None
    ids = {e.mount_id for e in stack}
    tops = [e for e in stack if not any(o.parent_id == e.mount_id and o.mount_id in ids for o in stack)]
    if len(tops) != 1:
        raise MountInfoError("mount_stack_ambiguous")
    return tops[0]


def by_id(entries: list[MountEntry], mount_id: int) -> MountEntry | None:
    for entry in entries:
        if entry.mount_id == mount_id:
            return entry
    return None


def fd_mount_id(fd: int) -> int:
    with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as stream:
        for line in stream:
            if line.startswith("mnt_id:"):
                return int(line.split()[1])
    raise MountInfoError("mount_id_unavailable")


def read_mountinfo() -> str:
    with open("/proc/self/mountinfo", encoding="utf-8", errors="surrogateescape") as stream:
        return stream.read()


def fsid(fd: int) -> str:
    """statfs f_fsid as hex 'hi:lo' (the physical_identity fsid format)."""
    value = os.fstatvfs(fd).f_fsid
    return f"{(value >> 32) & 0xffffffff:x}:{value & 0xffffffff:x}"
