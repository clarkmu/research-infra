"""Kernel mount primitives for the host mount service (RI-5).

Taken from the RI-2 validated procedure (``scripts/host-propagation-test/mountlib.py``), reduced
to what the service uses. Linux >= 5.12, stdlib + ctypes:

  attach = openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_XDEV) beneath the validated root
           -> identity check on that descriptor
           -> open_tree(OPEN_TREE_CLONE)                      (detached copy, not recursive)
           -> mount_setattr(flags, propagation=MS_PRIVATE)    (before exposure; leaves the source's group)
           -> verify the detached mount's flags (statvfs)
           -> move_mount beneath the view                     (new peer group under the shared view)
  detach = umount2(path, UMOUNT_NOFOLLOW), retried on EBUSY, then MNT_DETACH (logged)

Never ``mount --bind`` followed by a remount (spike P3, H-6).
"""
from __future__ import annotations

import ctypes
import ctypes.util
import errno
import os

libc = ctypes.CDLL(ctypes.util.find_library("c") or None, use_errno=True)
libc.syscall.restype = ctypes.c_long

SYS_OPEN_TREE, SYS_MOVE_MOUNT, SYS_FSOPEN, SYS_FSCONFIG, SYS_FSMOUNT = 428, 429, 430, 431, 432
SYS_OPENAT2, SYS_MOUNT_SETATTR = 437, 442

AT_FDCWD = -100
AT_EMPTY_PATH = 0x1000
AT_RECURSIVE = 0x8000
OPEN_TREE_CLONE = 1
MOVE_MOUNT_F_EMPTY_PATH = 0x04
MOVE_MOUNT_T_EMPTY_PATH = 0x40
FSOPEN_CLOEXEC = FSMOUNT_CLOEXEC = 1
FSCONFIG_SET_STRING, FSCONFIG_CMD_CREATE = 1, 6

ATTR = {"ro": 0x1, "nosuid": 0x2, "nodev": 0x4, "noexec": 0x8, "nosymfollow": 0x200000}
MS_PRIVATE, MS_SHARED = 1 << 18, 1 << 20
MNT_DETACH, UMOUNT_NOFOLLOW = 2, 8
RESOLVE_NO_XDEV, RESOLVE_NO_MAGICLINKS, RESOLVE_NO_SYMLINKS, RESOLVE_BENEATH = 0x01, 0x02, 0x04, 0x08
RESOLVE_SAFE = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV
ST_NOSYMFOLLOW = 0x2000
FLAG_NAMES = ("ro", "nosuid", "nodev", "noexec", "nosymfollow")


class MountAttr(ctypes.Structure):
    _fields_ = [("attr_set", ctypes.c_uint64), ("attr_clr", ctypes.c_uint64),
                ("propagation", ctypes.c_uint64), ("userns_fd", ctypes.c_uint64)]


class OpenHow(ctypes.Structure):
    _fields_ = [("flags", ctypes.c_uint64), ("mode", ctypes.c_uint64), ("resolve", ctypes.c_uint64)]


def _chk(rc, what):
    if rc < 0:
        e = ctypes.get_errno()
        raise OSError(e, f"{what}: {os.strerror(e)}")
    return rc


def _b(p):
    return os.fsencode(p) if p is not None else None


def attrs(names) -> int:
    value = 0
    for n in names:
        value |= ATTR[n]
    return value


def open_tree(dfd, path, flags):
    return _chk(libc.syscall(SYS_OPEN_TREE, ctypes.c_int(dfd), ctypes.c_char_p(_b(path)), ctypes.c_uint(flags)),
                "open_tree")


def move_mount(from_dfd, from_path, to_dfd, to_path, flags):
    return _chk(libc.syscall(SYS_MOVE_MOUNT, ctypes.c_int(from_dfd), ctypes.c_char_p(_b(from_path)),
                             ctypes.c_int(to_dfd), ctypes.c_char_p(_b(to_path)), ctypes.c_uint(flags)), "move_mount")


def mount_setattr(dfd, path, flags, attr_set=0, attr_clr=0, propagation=0):
    a = MountAttr(attr_set, attr_clr, propagation, 0)
    return _chk(libc.syscall(SYS_MOUNT_SETATTR, ctypes.c_int(dfd), ctypes.c_char_p(_b(path)), ctypes.c_uint(flags),
                             ctypes.byref(a), ctypes.c_size_t(ctypes.sizeof(a))), "mount_setattr")


def openat2(dfd, path, flags, resolve, mode=0):
    how = OpenHow(flags, mode, resolve)
    return _chk(libc.syscall(SYS_OPENAT2, ctypes.c_int(dfd), ctypes.c_char_p(_b(path)), ctypes.byref(how),
                             ctypes.c_size_t(ctypes.sizeof(how))), "openat2")


def umount2(target, flags=0):
    return _chk(libc.umount2(_b(target), ctypes.c_int(flags | UMOUNT_NOFOLLOW)), "umount2")


def tmpfs(target: str, *, mode="0755", size="4m", flags=("nosuid", "nodev", "noexec"), propagation=MS_PRIVATE):
    """Attach a new tmpfs at ``target`` with flags fixed before attach; propagation is applied
    again after the attach (RI-2 H-1: attaching under a shared parent makes it shared)."""
    fs = _chk(libc.syscall(SYS_FSOPEN, ctypes.c_char_p(b"tmpfs"), ctypes.c_uint(FSOPEN_CLOEXEC)), "fsopen")
    try:
        for key, value in (("mode", mode), ("size", size)):
            _chk(libc.syscall(SYS_FSCONFIG, ctypes.c_int(fs), ctypes.c_uint(FSCONFIG_SET_STRING), ctypes.c_char_p(_b(key)),
                              ctypes.c_char_p(_b(value)), ctypes.c_int(0)), "fsconfig")
        _chk(libc.syscall(SYS_FSCONFIG, ctypes.c_int(fs), ctypes.c_uint(FSCONFIG_CMD_CREATE), None, None, ctypes.c_int(0)),
             "fsconfig(create)")
        mfd = _chk(libc.syscall(SYS_FSMOUNT, ctypes.c_int(fs), ctypes.c_uint(FSMOUNT_CLOEXEC), ctypes.c_uint(attrs(flags))),
                   "fsmount")
    finally:
        os.close(fs)
    try:
        mount_setattr(mfd, "", AT_EMPTY_PATH, propagation=propagation)
        move_mount(mfd, "", AT_FDCWD, target, MOVE_MOUNT_F_EMPTY_PATH)
        mount_setattr(mfd, "", AT_EMPTY_PATH, propagation=propagation)
    finally:
        os.close(mfd)


def set_propagation(path: str, propagation: int) -> None:
    fd = os.open(path, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        mount_setattr(fd, "", AT_EMPTY_PATH, propagation=propagation)
    finally:
        os.close(fd)


def detached_flags(fd: int) -> set[str]:
    st = os.statvfs(f"/proc/self/fd/{fd}")
    names = {"ro"} if st.f_flag & os.ST_RDONLY else set()
    for name, bit in (("nosuid", os.ST_NOSUID), ("nodev", os.ST_NODEV), ("noexec", os.ST_NOEXEC),
                      ("nosymfollow", ST_NOSYMFOLLOW)):
        if st.f_flag & bit:
            names.add(name)
    return names


def clone_with_flags(source_fd: int, flags: list[str]) -> int:
    """A detached, private, non-recursive clone of ``source_fd`` with exactly ``flags`` set
    (``ro`` cleared unless asked). Returns the tree fd; raises OSError or ValueError."""
    tree = open_tree(source_fd, "", OPEN_TREE_CLONE | os.O_CLOEXEC | AT_EMPTY_PATH)
    try:
        mount_setattr(tree, "", AT_EMPTY_PATH, attr_set=attrs(flags), attr_clr=0 if "ro" in flags else ATTR["ro"],
                      propagation=MS_PRIVATE)
        effective = detached_flags(tree)
        if not set(flags) <= effective or ("ro" in effective) != ("ro" in flags):
            raise ValueError(f"flags_not_applied: want {sorted(flags)} have {sorted(effective)}")
        return tree
    except BaseException:
        os.close(tree)
        raise


# ------------------------------------------------------------------ mountinfo ---

def _unescape(s: str) -> str:
    return s.replace("\\040", " ").replace("\\011", "\t").replace("\\012", "\n").replace("\\134", "\\")


def parse_mountinfo(text: str) -> list[dict]:
    out = []
    for line in text.splitlines():
        left, _, right = line.partition(" - ")
        f, r = left.split(" "), right.split(" ")
        if len(f) < 6 or len(r) < 2:
            continue
        out.append({"mnt_id": int(f[0]), "parent_id": int(f[1]), "root": _unescape(f[3]),
                    "mountpoint": _unescape(f[4]), "options": f[5].split(","), "optional": f[6:],
                    "fstype": r[0], "source": _unescape(r[1])})
    return out


def mountinfo(pid="self") -> list[dict]:
    with open(f"/proc/{pid}/mountinfo") as f:
        return parse_mountinfo(f.read())


def flags_of(entry: dict) -> set[str]:
    return {o for o in entry["options"] if o in FLAG_NAMES}


def propagation_of(entry: dict) -> str:
    tags = [t for t in entry["optional"] if t.startswith(("shared:", "master:")) or t == "unbindable"]
    return " ".join(tags) or "private"


def below(entries: list[dict], prefix: str) -> list[dict]:
    prefix = prefix.rstrip("/")
    return [e for e in entries if e["mountpoint"] == prefix or e["mountpoint"].startswith(prefix + "/")]


def is_busy(exc: OSError) -> bool:
    return exc.errno == errno.EBUSY
