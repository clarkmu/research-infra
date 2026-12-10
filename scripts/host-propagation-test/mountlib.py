"""RI-2 experimental mount primitives (Python stdlib + ctypes, Linux >= 5.12).

This is test tooling for milestone RI-2, not the RI-5 host mount service. It
holds the candidate procedure that RI-5 will implement:

  grant  = resolve the source with openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)
           relative to a validated storage-root descriptor
         -> compare the resolved object's identity with the expected identity
         -> open_tree(fd, "", OPEN_TREE_CLONE [| AT_RECURSIVE])   (detached copy)
         -> mount_setattr(detached, flags, propagation=MS_PRIVATE)  (before exposure)
         -> verify the detached mount's flags from /proc/self/fdinfo + mountinfo
         -> move_mount(detached -> mountpoint descriptor beneath the view)
  revoke = umount2(mountpoint, 0), or MNT_DETACH (lazy) when requested

Nothing here accepts a path outside the roots it is given. The callers in
ri2_host_test.py enforce the disposable-subtree policy.
"""
import ctypes
import ctypes.util
import errno
import hashlib
import json
import os
import stat

libc = ctypes.CDLL(ctypes.util.find_library("c") or None, use_errno=True)
libc.syscall.restype = ctypes.c_long

# Syscall numbers are unified across architectures for these calls (>= 403).
SYS_OPEN_TREE, SYS_MOVE_MOUNT, SYS_FSOPEN, SYS_FSCONFIG, SYS_FSMOUNT = 428, 429, 430, 431, 432
SYS_OPENAT2, SYS_MOUNT_SETATTR = 437, 442

AT_FDCWD = -100
AT_SYMLINK_NOFOLLOW = 0x100
AT_EMPTY_PATH = 0x1000
AT_RECURSIVE = 0x8000
OPEN_TREE_CLONE = 1
OPEN_TREE_CLOEXEC = os.O_CLOEXEC
MOVE_MOUNT_F_EMPTY_PATH = 0x04
MOVE_MOUNT_T_EMPTY_PATH = 0x40
FSOPEN_CLOEXEC = 1
FSMOUNT_CLOEXEC = 1
FSCONFIG_SET_STRING = 1
FSCONFIG_CMD_CREATE = 6

MOUNT_ATTR_RDONLY = 0x1
MOUNT_ATTR_NOSUID = 0x2
MOUNT_ATTR_NODEV = 0x4
MOUNT_ATTR_NOEXEC = 0x8
MOUNT_ATTR_NOSYMFOLLOW = 0x200000

MS_RDONLY, MS_NOSUID, MS_NODEV, MS_NOEXEC = 1, 2, 4, 8
MS_REMOUNT, MS_BIND, MS_REC = 32, 4096, 16384
MS_UNBINDABLE, MS_PRIVATE, MS_SLAVE, MS_SHARED = 1 << 17, 1 << 18, 1 << 19, 1 << 20
MNT_DETACH, UMOUNT_NOFOLLOW = 2, 8

RESOLVE_NO_XDEV, RESOLVE_NO_MAGICLINKS, RESOLVE_NO_SYMLINKS, RESOLVE_BENEATH = 0x01, 0x02, 0x04, 0x08

ATTR_NAMES = {MOUNT_ATTR_RDONLY: "ro", MOUNT_ATTR_NOSUID: "nosuid", MOUNT_ATTR_NODEV: "nodev",
              MOUNT_ATTR_NOEXEC: "noexec", MOUNT_ATTR_NOSYMFOLLOW: "nosymfollow"}
NAME_ATTRS = {v: k for k, v in ATTR_NAMES.items()}

# Mount classes (docs/ARCHITECTURE.md section 6, revised by RI-2 evidence).
CLASS_FLAGS = {
    "personal": ("nosuid", "nodev"),
    "home": ("nosuid", "nodev"),
    "project_rw": ("nosuid", "nodev", "nosymfollow"),
    "project_ro": ("ro", "nosuid", "nodev", "nosymfollow"),
    "share": ("ro", "nosuid", "nodev", "nosymfollow"),
    "generated": ("ro", "nosuid", "nodev", "nosymfollow", "noexec"),
}


class MountAttr(ctypes.Structure):
    _fields_ = [("attr_set", ctypes.c_uint64), ("attr_clr", ctypes.c_uint64),
                ("propagation", ctypes.c_uint64), ("userns_fd", ctypes.c_uint64)]


class OpenHow(ctypes.Structure):
    _fields_ = [("flags", ctypes.c_uint64), ("mode", ctypes.c_uint64), ("resolve", ctypes.c_uint64)]


class Refused(Exception):
    """A procedure refused to act (fail closed). `code` is a stable reason."""

    def __init__(self, code, detail=""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


def _chk(rc, what):
    if rc < 0:
        e = ctypes.get_errno()
        raise OSError(e, f"{what}: {os.strerror(e)}")
    return rc


def _b(p):
    return os.fsencode(p) if p is not None else None


def attrs_from_names(names):
    v = 0
    for n in names:
        v |= NAME_ATTRS[n]
    return v


# ---- raw syscalls -----------------------------------------------------------

def open_tree(dfd, path, flags):
    return _chk(libc.syscall(SYS_OPEN_TREE, ctypes.c_int(dfd), ctypes.c_char_p(_b(path)),
                             ctypes.c_uint(flags)), "open_tree")


def move_mount(from_dfd, from_path, to_dfd, to_path, flags):
    return _chk(libc.syscall(SYS_MOVE_MOUNT, ctypes.c_int(from_dfd), ctypes.c_char_p(_b(from_path)),
                             ctypes.c_int(to_dfd), ctypes.c_char_p(_b(to_path)), ctypes.c_uint(flags)),
                "move_mount")


def mount_setattr(dfd, path, flags, attr_set=0, attr_clr=0, propagation=0):
    a = MountAttr(attr_set, attr_clr, propagation, 0)
    return _chk(libc.syscall(SYS_MOUNT_SETATTR, ctypes.c_int(dfd), ctypes.c_char_p(_b(path)),
                             ctypes.c_uint(flags), ctypes.byref(a), ctypes.c_size_t(ctypes.sizeof(a))),
                "mount_setattr")


def openat2(dfd, path, flags, resolve, mode=0):
    how = OpenHow(flags, mode, resolve)
    return _chk(libc.syscall(SYS_OPENAT2, ctypes.c_int(dfd), ctypes.c_char_p(_b(path)),
                             ctypes.byref(how), ctypes.c_size_t(ctypes.sizeof(how))), "openat2")


def fsopen(fstype):
    return _chk(libc.syscall(SYS_FSOPEN, ctypes.c_char_p(_b(fstype)), ctypes.c_uint(FSOPEN_CLOEXEC)), "fsopen")


def fsconfig_string(fd, key, value):
    return _chk(libc.syscall(SYS_FSCONFIG, ctypes.c_int(fd), ctypes.c_uint(FSCONFIG_SET_STRING),
                             ctypes.c_char_p(_b(key)), ctypes.c_char_p(_b(value)), ctypes.c_int(0)), "fsconfig")


def fsconfig_create(fd):
    return _chk(libc.syscall(SYS_FSCONFIG, ctypes.c_int(fd), ctypes.c_uint(FSCONFIG_CMD_CREATE),
                             None, None, ctypes.c_int(0)), "fsconfig(create)")


def fsmount(fd, attr_flags):
    return _chk(libc.syscall(SYS_FSMOUNT, ctypes.c_int(fd), ctypes.c_uint(FSMOUNT_CLOEXEC),
                             ctypes.c_uint(attr_flags)), "fsmount")


def mount(source, target, fstype, flags, data=None):
    return _chk(libc.mount(_b(source), _b(target), _b(fstype), ctypes.c_ulong(flags), _b(data)),
                f"mount({target})")


def umount2(target, flags=0):
    return _chk(libc.umount2(_b(target), ctypes.c_int(flags | UMOUNT_NOFOLLOW)), f"umount2({target})")


def renameat2(olddfd, old, newdfd, new, flags):
    return _chk(libc.renameat2(ctypes.c_int(olddfd), _b(old), ctypes.c_int(newdfd), _b(new),
                               ctypes.c_uint(flags)), "renameat2")


class FileHandle(ctypes.Structure):
    _fields_ = [("handle_bytes", ctypes.c_uint), ("handle_type", ctypes.c_int),
                ("f_handle", ctypes.c_ubyte * 128)]


def file_handle(fd):
    """name_to_handle_at(fd, "", AT_EMPTY_PATH): (mount_id, hex handle) or (None, reason)."""
    fh = FileHandle()
    fh.handle_bytes = 128
    mnt = ctypes.c_int()
    rc = libc.name_to_handle_at(ctypes.c_int(fd), b"", ctypes.byref(fh), ctypes.byref(mnt),
                                ctypes.c_int(AT_EMPTY_PATH))
    if rc < 0:
        return None, os.strerror(ctypes.get_errno())
    return mnt.value, f"{fh.handle_type}:" + bytes(fh.f_handle[:fh.handle_bytes]).hex()


# ---- kernel mount table -------------------------------------------------------

def _unescape(s):
    return s.replace("\\040", " ").replace("\\011", "\t").replace("\\012", "\n").replace("\\134", "\\")


def parse_mountinfo(text):
    out = []
    for line in text.splitlines():
        left, _, right = line.partition(" - ")
        f = left.split()
        r = right.split()
        if len(f) < 6 or len(r) < 2:
            continue
        opt = f[6:]
        out.append({
            "mnt_id": int(f[0]), "parent_id": int(f[1]), "dev": f[2], "root": _unescape(f[3]),
            "mountpoint": _unescape(f[4]), "options": f[5], "optional": " ".join(opt),
            "fstype": r[0], "source": _unescape(r[1]), "super_options": r[2] if len(r) > 2 else "",
        })
    return out


def mountinfo(pid="self"):
    with open(f"/proc/{pid}/mountinfo") as f:
        return parse_mountinfo(f.read())


def fd_mnt_id(fd, pid="self"):
    with open(f"/proc/{pid}/fdinfo/{fd}") as f:
        for line in f:
            if line.startswith("mnt_id:"):
                return int(line.split()[1])
    raise OSError(errno.ENOENT, "mnt_id not in fdinfo")


def flags_of(entry):
    opts = set(entry["options"].split(","))
    return sorted(o for o in opts if o in ("ro", "rw", "nosuid", "nodev", "noexec", "nosymfollow"))


def propagation_of(entry):
    o = entry["optional"]
    kinds = []
    for tok in o.split():
        if tok.startswith("shared:"):
            kinds.append(tok)
        elif tok.startswith("master:"):
            kinds.append(tok)
        elif tok == "unbindable":
            kinds.append(tok)
    return " ".join(kinds) or "private"


def below(entries, prefix):
    prefix = prefix.rstrip("/")
    return [e for e in entries if e["mountpoint"] == prefix or e["mountpoint"].startswith(prefix + "/")]


# ---- descriptor-relative resolution ------------------------------------------

RESOLVE_SAFE = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS


def check_relpath(rel):
    """Syntactic check: relative, no empty/./.. components, no NUL."""
    if isinstance(rel, bytes):
        rel = os.fsdecode(rel)
    if not rel or rel.startswith("/") or "\x00" in rel:
        raise Refused("bad_relpath", repr(rel))
    parts = rel.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise Refused("bad_relpath", repr(rel))
    return rel


def resolve_beneath(root_fd, rel, directory=True):
    """O_PATH descriptor for root/rel; no symlink in any component, never above root."""
    check_relpath(rel)
    flags = os.O_PATH | os.O_CLOEXEC | (os.O_DIRECTORY if directory else 0)  # RESOLVE_NO_SYMLINKS covers the last component
    try:
        return openat2(root_fd, rel, flags, RESOLVE_SAFE)
    except OSError as e:
        code = {errno.ELOOP: "symlink_in_path", errno.EXDEV: "escapes_root", errno.ENOENT: "missing_source",
                errno.ENOTDIR: "not_a_directory"}.get(e.errno, "resolve_failed")
        raise Refused(code, f"{rel}: {os.strerror(e.errno)}") from None


def identity(fd):
    st = os.fstat(fd)
    mnt_id, handle = file_handle(fd)
    return {"dev": st.st_dev, "ino": st.st_ino, "mode": stat.filemode(st.st_mode), "uid": st.st_uid,
            "gid": st.st_gid, "handle": handle}


def same_object(a, b):
    if a.get("handle") and b.get("handle") and ":" in str(a["handle"]) and ":" in str(b["handle"]):
        return a["handle"] == b["handle"] and a["dev"] == b["dev"]
    return a["dev"] == b["dev"] and a["ino"] == b["ino"]


def ensure_mountpoint(view_fd, rel):
    """Create (root, 0755) and open the destination directory beneath the view, no symlinks."""
    check_relpath(rel)
    cur = os.dup(view_fd)
    try:
        for part in rel.split("/"):
            try:
                os.mkdir(part, 0o755, dir_fd=cur)
            except FileExistsError:
                pass
            nxt = openat2(cur, part, os.O_PATH | os.O_CLOEXEC | os.O_DIRECTORY, RESOLVE_SAFE)
            os.close(cur)
            cur = nxt
        return cur
    except OSError as e:
        os.close(cur)
        raise Refused("bad_mountpoint", f"{rel}: {os.strerror(e.errno)}") from None


def remove_mountpoint(view_fd, rel):
    """rmdir the leaf and any now-empty parents beneath the view (never the view root)."""
    parts = check_relpath(rel).split("/")
    for i in range(len(parts), 0, -1):
        parent = "/".join(parts[:i - 1])
        pfd = view_fd if not parent else resolve_beneath(view_fd, parent)
        try:
            os.rmdir(parts[i - 1], dir_fd=pfd)
        except OSError:
            break
        finally:
            if pfd != view_fd:
                os.close(pfd)


# ---- procedures ---------------------------------------------------------------

def detached_flags(tree_fd):
    """Effective flags of a detached mount, read from the kernel (fdinfo mnt_id + mountinfo)."""
    mid = fd_mnt_id(tree_fd)
    for e in mountinfo():
        if e["mnt_id"] == mid:
            return flags_of(e)
    # detached mounts are not in any namespace's mountinfo; statfs flags are authoritative then
    st = os.statvfs(f"/proc/self/fd/{tree_fd}")
    names = ["ro" if st.f_flag & os.ST_RDONLY else "rw"]
    if st.f_flag & os.ST_NOSUID:
        names.append("nosuid")
    if st.f_flag & getattr(os, "ST_NODEV", 4):
        names.append("nodev")
    if st.f_flag & getattr(os, "ST_NOEXEC", 8):
        names.append("noexec")
    if st.f_flag & 0x2000:  # ST_NOSYMFOLLOW
        names.append("nosymfollow")
    return sorted(names)


def grant(root_fd, source_rel, view_fd, dest_rel, flag_names, expected_identity=None, recursive=False,
          recursive_attrs=None, log=None):
    """The candidate RI-5 attach procedure. Returns a record; raises Refused on any check failure.

    recursive_attrs defaults to `recursive`. recursive=True with recursive_attrs=False is the
    UNSAFE nested-mount variant and is only used by the negative test that demonstrates it.
    """
    if recursive_attrs is None:
        recursive_attrs = recursive
    want = attrs_from_names([n for n in flag_names if n != "rw"])
    src = resolve_beneath(root_fd, source_rel)
    tree = None
    dst = None
    try:
        ident = identity(src)
        if expected_identity is not None and not same_object(ident, expected_identity):
            raise Refused("identity_mismatch", f"{source_rel}: expected {expected_identity} got {ident}")
        tree = open_tree(src, "", OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | AT_EMPTY_PATH
                         | (AT_RECURSIVE if recursive else 0))
        clr = 0 if "ro" in flag_names else MOUNT_ATTR_RDONLY
        mount_setattr(tree, "", AT_EMPTY_PATH | (AT_RECURSIVE if recursive_attrs else 0),
                      attr_set=want, attr_clr=clr, propagation=MS_PRIVATE)
        eff = detached_flags(tree)
        missing = [n for n in flag_names if n != "rw" and n not in eff]
        if "ro" not in flag_names and "ro" in eff:
            missing.append("rw")
        if missing:
            raise Refused("flags_not_applied", f"missing {missing}, effective {eff}")
        dst = ensure_mountpoint(view_fd, dest_rel)
        move_mount(tree, "", dst, "", MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH)
        rec = {"source": source_rel, "dest": dest_rel, "flags": sorted(flag_names), "identity": ident,
               "detached_flags": eff, "recursive": recursive, "recursive_attrs": recursive_attrs}
        if log:
            log(rec)
        return rec
    finally:
        for fd in (src, tree, dst):
            if fd is not None:
                os.close(fd)


def legacy_bind_then_remount_UNSAFE(source_path, target_path, flag_names):
    """Spike P3 path, kept ONLY for the negative test: bind (visible, rw) then remount."""
    mount(source_path, target_path, None, MS_BIND)
    fl = MS_REMOUNT | MS_BIND
    for n in flag_names:
        fl |= {"ro": MS_RDONLY, "nosuid": MS_NOSUID, "nodev": MS_NODEV, "noexec": MS_NOEXEC}.get(n, 0)
    mount(None, target_path, None, fl)


def tmpfs_at(target_path, mode="0755", size="4m", attr_names=("nosuid", "nodev", "noexec"), propagation=None):
    """Create a tmpfs with flags on the detached mount, set propagation, then attach.

    RI-2 host finding: attaching under a SHARED parent (e.g. /run) makes the new mount shared in a
    fresh peer group whatever propagation the detached mount had, and creates a copy of it in every
    peer/slave namespace of the parent. Propagation is therefore applied again AFTER the attach,
    through the same descriptor (which now refers to the attached mount)."""
    fs = fsopen("tmpfs")
    try:
        fsconfig_string(fs, "mode", mode)
        fsconfig_string(fs, "size", size)
        fsconfig_create(fs)
        mfd = fsmount(fs, attrs_from_names(attr_names))
    finally:
        os.close(fs)
    try:
        if propagation is not None:
            mount_setattr(mfd, "", AT_EMPTY_PATH, propagation=propagation)
        move_mount(mfd, "", AT_FDCWD, target_path, MOVE_MOUNT_F_EMPTY_PATH)
        if propagation is not None:
            mount_setattr(mfd, "", AT_EMPTY_PATH, propagation=propagation)
    finally:
        os.close(mfd)


def make_propagation(path, kind):
    mount(None, path, None, kind)


# ---- storage root validation (STORAGE-CONFIGURATION.md principle 5) ---------

MARKER = ".research-storage-root.json"


def validate_root(root_path, storage_id, mode, required_mount=None, fstype=None, source=None):
    """Return an O_PATH root descriptor, or raise Refused. Fail closed; never creates anything."""
    if not os.path.isabs(root_path):
        raise Refused("root_not_absolute", root_path)
    try:
        fd = os.open(root_path, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as e:
        raise Refused("root_unavailable", f"{root_path}: {os.strerror(e.errno)}") from None
    try:
        if os.path.realpath(root_path) != os.path.normpath(root_path):
            raise Refused("root_not_canonical", root_path)
        if mode == "external" or required_mount:
            if not required_mount:
                raise Refused("required_mount_unset")
            mid = fd_mnt_id(fd)
            ent = next((e for e in mountinfo() if e["mnt_id"] == mid), None)
            if ent is None or ent["mountpoint"] != required_mount.rstrip("/"):
                raise Refused("required_mount_missing",
                              f"root is on {ent['mountpoint'] if ent else '?'}, expected {required_mount}")
            if fstype and ent["fstype"] != fstype:
                raise Refused("fstype_mismatch", f"{ent['fstype']} != {fstype}")
            if ent["fstype"] == "autofs":
                raise Refused("autofs_refused")
            if source and ent["source"] != source:
                raise Refused("source_mismatch", f"{ent['source']} != {source}")
        try:
            mfd = openat2(fd, MARKER, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW, RESOLVE_SAFE)
        except OSError as e:
            raise Refused("marker_missing", os.strerror(e.errno)) from None
        with os.fdopen(mfd, "rb") as f:
            raw = f.read(65536)
        try:
            marker = json.loads(raw)
        except ValueError:
            raise Refused("marker_invalid") from None
        if marker.get("storage_id") != storage_id:
            raise Refused("storage_id_mismatch", f"{marker.get('storage_id')} != {storage_id}")
        return fd
    except Refused:
        os.close(fd)
        raise


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()
