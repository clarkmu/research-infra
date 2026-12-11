"""The host mount service core (RI-5): views, attach/detach, reconciliation, recovery.

It applies the storage service's mount plan (contract ``mount-plan``) and never decides
anything itself (AGENTS.md principle 2). Every host path comes from the deployment storage
configuration (``research_storage.config``); the persistent root is validated with the
storage engine's own ``rootcheck`` before every attach, and sources are resolved beneath that
validated descriptor only. Only the four space trees can be named (``layout.Space``): never
the root itself, trash, upload staging, engine staging, another principal's directories or
infrastructure state.

Kernel layout (docs/ARCHITECTURE.md §6.1)::

    $RI_VIEWS_ROOT              tmpfs 0700, PRIVATE (verified before any view is created)
      views/<view_id>           tmpfs 0755 nosuid,nodev,noexec, SHARED (own peer group): /research
        Personal, Generated, Projects/<name>, Shared/<owner>/<folder>   grants (fresh peer groups)
      homes/<view_id>           the home grant, made SHARED: the application's home path
    $RI_SCRATCH_ROOT/<application>/<view_id>     private scratch (data uid, 0700): /srv/scratch

Desired state is the plan; actual state is read from the kernel (``/proc/self/mountinfo``);
the registry (``<state>/views/<view_id>.json``) holds only view existence, binding and the
entry id applied at each path. Revocation detaches the path: an unmount retried on ``EBUSY``
for a bounded period, then a lazy detach (logged). Holders are never killed: open file
handles may outlive revocation (permission at time of access); path access ends at once.
"""
from __future__ import annotations

import collections
import errno
import json
import logging
import os
import secrets
import shutil
import stat
import threading
import time
from datetime import datetime, timezone

from research_storage import layout, rootcheck
from research_storage import safefs as fs

from . import kernel as k

log = logging.getLogger("research_hostmount")

VERSION = "0.1.0"
HOME_KEY = "@home"
OWN_KINDS = ("own_personal",)       # kept when a plan expires (contract mount-plan)
DEFAULT_HOME = "/home/student"


class HostMountError(Exception):
    STATUS = {"not_found": 404, "invalid_request": 400, "storage_unavailable": 503, "plan_unavailable": 503,
              "principal_not_permitted": 403, "scratch_capacity": 507, "attach_failed": 503, "conflict": 409,
              "unauthenticated": 401, "client_not_permitted": 403}

    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code, self.detail = code, detail

    @property
    def status(self) -> int:
        return self.STATUS.get(self.code, 500)

    def body(self) -> dict:
        category = {"storage_unavailable": "storage_unavailable", "plan_unavailable": "storage_unavailable",
                    "attach_failed": "storage_unavailable", "not_found": "file_unavailable",
                    "principal_not_permitted": "access_denied", "client_not_permitted": "access_denied",
                    "unauthenticated": "access_denied"}.get(self.code, "operation_failed")
        return {"error": {"code": self.code, "message": self.code.replace("_", " "), "category": category,
                          "retryable": self.status == 503}}


class PlanUnavailable(Exception):
    pass


def iso(ts: float | None = None) -> str:
    d = datetime.fromtimestamp(time.time() if ts is None else ts, timezone.utc)
    return d.strftime("%Y-%m-%dT%H:%M:%S.") + f"{d.microsecond // 1000:03d}Z"


def parse_ts(text: str) -> float:
    return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()


class HostMount:
    def __init__(self, config: dict, *, state_dir: str, plans, busy_retry_seconds: float = 2.0,
                 idle_seconds: float = 600.0, validate_plan=None, cgroup_root: str = "/sys/fs/cgroup"):
        self.config, self.plans = config, plans
        self.views_root = config["views"]["root"].rstrip("/")
        self.state_dir = state_dir
        self.busy_retry, self.idle_seconds = busy_retry_seconds, idle_seconds
        self.validate_plan = validate_plan or (lambda plan: None)
        self.cgroup_root = cgroup_root
        self.lock = threading.RLock()
        self.views: dict[str, dict] = {}
        self.reports: dict[str, collections.deque] = {}

    # ------------------------------------------------------------------ setup ---
    def _mount_at(self, path: str) -> dict | None:
        stack = [e for e in k.mountinfo() if e["mountpoint"] == path]
        return stack[-1] if stack else None

    def start(self) -> None:
        """Create or verify the private views root (D-48), load the registry, recover."""
        with self.lock:
            os.makedirs(os.path.join(self.state_dir, "views"), mode=0o700, exist_ok=True)
            for d in (self.state_dir, os.path.join(self.state_dir, "views")):
                st = os.lstat(d)
                if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
                    raise RuntimeError(f"state directory {d} must be a 0700 directory owned by the service")
            root = self._mount_at(self.views_root)
            if root is None:
                os.makedirs(self.views_root, mode=0o755, exist_ok=True)
                k.tmpfs(self.views_root, mode="0700", size="16m")
                root = self._mount_at(self.views_root)
            if root is None or root["fstype"] != "tmpfs":
                raise RuntimeError("views root is not a tmpfs mount")
            if k.propagation_of(root) != "private":
                k.set_propagation(self.views_root, k.MS_PRIVATE)
                root = self._mount_at(self.views_root)
                if k.propagation_of(root) != "private":
                    raise RuntimeError("views root could not be made private")
            for sub in ("views", "homes"):
                os.makedirs(os.path.join(self.views_root, sub), mode=0o700, exist_ok=True)
            for name in sorted(os.listdir(os.path.join(self.state_dir, "views"))):
                if name.endswith(".json"):
                    with open(os.path.join(self.state_dir, "views", name)) as f:
                        rec = json.load(f)
                    self.views[rec["view_id"]] = rec
                    self.reports[rec["view_id"]] = collections.deque(maxlen=20)
            for rec in list(self.views.values()):
                if rec["state"] != "removed" and self._mount_at(rec["host_path"]) is None:
                    log.warning(json.dumps({"event": "view_lost", "view_id": rec["view_id"]}))
                    self._remove(rec, reason="lost")
            self._remove_orphans()
        self.reconcile_all("operator")

    def _remove_orphans(self) -> None:
        live = {r["view_id"] for r in self.views.values() if r["state"] != "removed"}
        for sub in ("views", "homes"):
            base = os.path.join(self.views_root, sub)
            for name in os.listdir(base):
                if name not in live:
                    path = os.path.join(base, name)
                    for e in sorted(k.below(k.mountinfo(), path), key=lambda e: -len(e["mountpoint"])):
                        self._detach(e["mountpoint"], "orphan")
                    try:
                        os.rmdir(path)
                    except OSError:
                        pass
                    log.warning(json.dumps({"event": "orphan_removed", "path_kind": sub, "view_id": name}))

    # --------------------------------------------------------------- registry ---
    def _save(self, rec: dict) -> None:
        path = os.path.join(self.state_dir, "views", rec["view_id"] + ".json")
        tmp = path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(rec, f, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)

    def view_doc(self, rec: dict) -> dict:
        doc = {key: rec[key] for key in ("view_id", "principal_id", "host_path", "state", "created_at", "created_by")}
        for key in ("container", "applied_grants_version", "removed_at"):
            if rec.get(key) is not None:
                doc[key] = rec[key]
        if rec["state"] != "removed":
            binds = [{"role": "research_view", "host_path": rec["host_path"], "container_path": "/research",
                      "read_only": False, "propagation": "rslave"}]
            if HOME_KEY in rec["applied"]:
                binds.append({"role": "home", "host_path": rec["home_path"], "container_path": rec["home_container_path"],
                              "read_only": False, "propagation": "rslave"})
            if rec.get("scratch_path"):
                binds.append({"role": "scratch", "host_path": rec["scratch_path"], "container_path": "/srv/scratch",
                              "read_only": False, "propagation": "rprivate"})
            doc["binds"] = binds
        return doc

    def get(self, view_id: str) -> dict:
        rec = self.views.get(view_id)
        if rec is None:
            raise HostMountError("not_found")
        return rec

    def list_views(self, principal_id: str | None = None) -> list[dict]:
        return [self.view_doc(r) for r in self.views.values()
                if r["state"] != "removed" and principal_id in (None, r["principal_id"])]

    # ------------------------------------------------------------ root, plan ---
    def _validate_root(self):
        try:
            return rootcheck.validate_persistent_root(self.config, check_process_identity=False)
        except rootcheck.RootValidationError as exc:
            log.warning(json.dumps({"event": "storage_root_invalid", "reason": exc.reason}))
            return None
        except OSError as exc:
            log.warning(json.dumps({"event": "storage_root_invalid", "reason": type(exc).__name__}))
            return None

    def _fetch_plan(self, principal_id: str, application: str) -> dict:
        plan = self.plans.plan(principal_id, application)
        problem = self.validate_plan(plan)
        if problem or plan.get("principal_id") != principal_id \
                or plan.get("storage_id") != self.config["persistent"]["storage_id"]:
            raise PlanUnavailable(f"invalid_plan: {problem or 'principal or storage mismatch'}")
        return plan

    # ------------------------------------------------------------ primitives ---
    def _resolve(self, root, space_id: str, raw_path: str) -> int:
        """O_PATH descriptor of a space directory (or a directory in it) beneath the validated
        root: no symlink, no '..', no mount crossing, never outside a space tree."""
        space = layout.Space.parse(space_id)
        import base64
        raw = base64.urlsafe_b64decode(raw_path + "=" * (-len(raw_path) % 4)) if raw_path else b""
        parts = space.components + (fs.split_path(raw) if raw else ())
        return k.openat2(root.fd, b"/".join(parts), os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC, k.RESOLVE_SAFE)

    def _mountpoint(self, base: str, rel: str) -> int:
        """Create (root, 0755) and open rel beneath base, never through a symlink or a mount."""
        cur = os.open(base, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            for part in [p for p in rel.split("/") if p]:
                if part in (".", ".."):
                    raise ValueError("bad mountpoint")
                try:
                    os.mkdir(part, 0o755, dir_fd=cur)
                    created = True
                except FileExistsError:
                    created = False
                if created:
                    # The unit's UMask=0077 would leave it 0700 root, untraversable by the data uid in the
                    # container (INT-1). Only a directory created here: an existing one may be a mounted
                    # grant, whose source's permissions must never change.
                    fd = k.openat2(cur, part, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC, k.RESOLVE_SAFE)
                    try:
                        os.fchmod(fd, 0o755)
                    finally:
                        os.close(fd)
                nxt = k.openat2(cur, part, os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC, k.RESOLVE_SAFE)
                os.close(cur)
                cur = nxt
            return cur
        except BaseException:
            os.close(cur)
            raise

    def _attach(self, root, target_base: str, rel: str, source: dict, flags: list[str]) -> None:
        src = self._resolve(root, source["space_id"], source.get("path", {}).get("raw", ""))
        tree = dst = None
        try:
            if fs.Pin.of(src) != layout.pin_of(source["identity"]):
                raise HostMountError("attach_failed", "identity_mismatch")
            tree = k.clone_with_flags(src, flags)
            dst = self._mountpoint(target_base, rel)
            k.move_mount(tree, "", dst, "", k.MOVE_MOUNT_F_EMPTY_PATH | k.MOVE_MOUNT_T_EMPTY_PATH)
        finally:
            for fd in (src, tree, dst):
                if fd is not None:
                    os.close(fd)
        path = os.path.join(target_base, rel) if rel else target_base
        entry = self._mount_at(path)
        if entry is None or not set(flags) <= k.flags_of(entry) or ("ro" in k.flags_of(entry)) != ("ro" in flags):
            self._detach(path, "verify_failed")
            raise HostMountError("attach_failed", "flags_not_effective")

    def _detach(self, path: str, why: str) -> str:
        """Unmount ``path`` (the topmost mount there); EBUSY retried for the bounded period,
        then a lazy detach, which hides the path at once and is logged. Holders are never
        signalled. Returns 'unmounted', 'lazy' or 'absent'."""
        deadline = time.monotonic() + self.busy_retry
        result = "unmounted"
        while True:
            try:
                k.umount2(path)
                break
            except OSError as exc:
                if exc.errno in (errno.EINVAL, errno.ENOENT):
                    result = "absent"
                    break
                if exc.errno != errno.EBUSY:
                    raise
                if time.monotonic() >= deadline:
                    k.umount2(path, k.MNT_DETACH)
                    result = "lazy"
                    log.warning(json.dumps({"event": "lazy_detach", "reason": why, "busy_seconds": self.busy_retry,
                                            "mountpoint": path}))
                    break
                time.sleep(0.05)
        return result

    def _prune_dirs(self, base: str, rel: str) -> None:
        parts = [p for p in rel.split("/") if p]
        for i in range(len(parts), 0, -1):
            try:
                os.rmdir(os.path.join(base, *parts[:i]))
            except OSError:
                break

    # ---------------------------------------------------------- reconciliation ---
    def _desired(self, rec: dict, plan_result) -> tuple[dict, str, bool]:
        """(desired {key: (entry_id, container rel path, source, flags, kind)}, plan status, fail_closed)."""
        now = time.time()
        if isinstance(plan_result, dict):
            rec["plan"], status = plan_result, "fresh"
        elif rec.get("plan") and now < parse_ts(rec["plan"]["valid_until"]):
            status = "cached_valid"
        else:
            status = "expired" if rec.get("plan") else "unavailable"
        plan = rec.get("plan") or {"entries": []}
        fail_closed = status in ("expired", "unavailable")
        desired = {}
        for e in plan["entries"]:
            if fail_closed and e["basis"]["kind"] not in OWN_KINDS:
                continue
            desired[e["container_path"]] = (e["entry_id"], e["container_path"], e["source"], e["required_flags"],
                                            e["basis"]["kind"])
        if plan.get("home"):
            h = plan["home"]
            desired[HOME_KEY] = ("h_" + h["space_id"], "", {"space_id": h["space_id"], "identity": h["identity"]},
                                 h["required_flags"], "home")
        return desired, status, fail_closed

    def _observed(self, rec: dict) -> dict:
        out = {}
        entries = k.mountinfo()
        for e in k.below(entries, rec["host_path"]):
            if e["mountpoint"] != rec["host_path"]:
                out[e["mountpoint"][len(rec["host_path"]) + 1:]] = e
        home = [e for e in entries if e["mountpoint"] == rec["home_path"]]
        if home:
            out[HOME_KEY] = home[-1]
        return out

    def reconcile_view(self, rec: dict, trigger: str, root=None, plan_result=None) -> dict:
        started = iso()
        actions = []
        if plan_result is None:
            try:
                plan_result = self._fetch_plan(rec["principal_id"], rec["application"])
            except PlanUnavailable as exc:
                plan_result = exc
                log.warning(json.dumps({"event": "plan_unavailable", "view_id": rec["view_id"], "detail": str(exc)[:200]}))
        desired, status, fail_closed = self._desired(rec, plan_result)
        if root is None:
            fail_closed = True
            desired = {key: d for key, d in desired.items() if d[4] in OWN_KINDS or key == HOME_KEY}
        observed = self._observed(rec)
        applied = rec.setdefault("applied", {})

        def path_of(key):
            return rec["home_path"] if key == HOME_KEY else os.path.join(rec["host_path"], key)

        # 1. withdraw what is not desired, changed (downgrade = replacement, D-50) or wrong
        for key in sorted(observed, key=lambda p: -len(p)):
            want = desired.get(key)
            have = applied.get(key, {})
            flags = k.flags_of(observed[key])
            ok = (want is not None and have.get("entry_id") == want[0] and set(want[3]) <= flags
                  and ("ro" in flags) == ("ro" in want[3]))
            if ok:
                continue
            if want is not None and root is None:
                continue          # storage invalid: keep own entries as they are, attach nothing
            try:
                how = self._detach(path_of(key), "withdrawn" if want is None else "replaced")
                applied.pop(key, None)
                if key != HOME_KEY:
                    self._prune_dirs(rec["host_path"], key)
                actions.append({"action": "detach", "container_path": key, "result": "ok",
                                **({"detail": "lazy detach after EBUSY retry"} if how == "lazy" else {})})
            except OSError as exc:
                actions.append({"action": "detach", "container_path": key, "result": "failed",
                                "detail": os.strerror(exc.errno)})
        for key in list(applied):
            if key not in observed:
                applied.pop(key)
        # 2. attach what is missing
        observed = self._observed(rec)
        if root is not None:
            for key, (entry_id, cpath, source, flags, kind) in desired.items():
                if key in observed:
                    continue
                try:
                    if key == HOME_KEY:
                        os.makedirs(rec["home_path"], mode=0o700, exist_ok=True)
                        self._attach(root, rec["home_path"], "", source, flags)
                        k.set_propagation(rec["home_path"], k.MS_SHARED)
                    else:
                        self._attach(root, rec["host_path"], cpath, source, flags)
                    applied[key] = {"entry_id": entry_id, "flags": sorted(flags), "kind": kind}
                    actions.append({"action": "attach", "container_path": key, "result": "ok"})
                except (HostMountError, OSError, ValueError, fs.FsError, layout.LayoutError) as exc:
                    detail = exc.detail if isinstance(exc, HostMountError) else \
                        (os.strerror(exc.errno) if isinstance(exc, OSError) and exc.errno else str(exc))
                    actions.append({"action": "attach", "container_path": key, "result": "failed",
                                    "detail": str(detail)[:200]})
                    if key != HOME_KEY:
                        self._prune_dirs(rec["host_path"], cpath)
        # 3. verify inside the container (effective flags as the container sees them)
        report_observed = []
        container_ok = self._verify_container(rec, desired, report_observed)
        if isinstance(plan_result, dict):
            rec["applied_grants_version"] = plan_result["grants_version"]
        failed = any(a["result"] == "failed" for a in actions) or container_ok is False
        outcome = "fail_closed" if fail_closed else ("diverged" if failed else "converged")
        report = {"view_id": rec["view_id"], "principal_id": rec["principal_id"], "trigger": trigger,
                  "started_at": started, "finished_at": iso(), "plan": {"status": status}, "observed": report_observed,
                  "actions": actions, "outcome": outcome}
        if rec.get("plan"):
            report["plan"].update({"grants_version": rec["plan"]["grants_version"],
                                   "valid_until": rec["plan"]["valid_until"]})
        self.reports.setdefault(rec["view_id"], collections.deque(maxlen=20)).append(report)
        self._save(rec)
        if actions or outcome != "converged":
            log.info(json.dumps({"event": "reconciled", "view_id": rec["view_id"], "trigger": trigger,
                                 "outcome": outcome, "plan": status,
                                 "actions": [(a["action"], a["result"]) for a in actions]}))
        return report

    def _verify_container(self, rec: dict, desired: dict, observed_out: list) -> bool | None:
        pid = self._container_pid(rec)
        try:
            entries = k.mountinfo(pid) if pid else None
        except OSError:
            entries = None
        if pid:
            rec.pop("idle_since", None)
        by_path = {}
        if entries is not None:
            for e in k.below(entries, "/research"):
                by_path[e["mountpoint"]] = e
        ok = True
        for key, (entry_id, cpath, _, flags, _) in desired.items():
            if key == HOME_KEY:
                continue
            e = by_path.get("/research/" + cpath)
            verified = bool(e) and set(flags) <= k.flags_of(e) and ("ro" in k.flags_of(e)) == ("ro" in flags)
            if entries is not None and not verified and key in rec["applied"]:
                ok = False
            if e:
                observed_out.append({"container_path": cpath, "entry_id": entry_id, "mount_id": e["mnt_id"],
                                     "root": e["root"], "flags": sorted(k.flags_of(e)),
                                     "propagation": k.propagation_of(e), "verified_in_container": verified})
        if entries is not None:
            for path in by_path:
                rel = path[len("/research/"):] if path != "/research" else None
                if rel is not None and rel not in desired and not any(rel.startswith(d + "/") for d in desired):
                    ok = False      # something mounted in the container that the plan does not hold
        return ok if entries is not None else None

    # --------------------------------------------------------- containers ---
    def _cgroup_path(self, rec: dict) -> str | None:
        c = rec.get("container")
        if not c:
            return None
        cached = rec.get("cgroup_path")
        if cached:
            try:
                if os.stat(cached).st_ino == c["cgroup_id"]:
                    return cached
            except OSError:
                pass
        names = {f"docker-{c['id']}.scope", c["id"]}
        for dirpath, dirnames, _ in os.walk(self.cgroup_root):
            if dirpath.count("/") - self.cgroup_root.count("/") > 4:
                dirnames[:] = []
                continue
            hit = [d for d in dirnames if d in names]
            if hit:
                path = os.path.join(dirpath, hit[0])
                rec["cgroup_path"], c["cgroup_id"] = path, os.stat(path).st_ino   # restarted container
                return path
        return None

    def _container_pid(self, rec: dict) -> int | None:
        path = self._cgroup_path(rec)
        if not path:
            return None
        try:
            with open(os.path.join(path, "cgroup.procs")) as f:
                pids = [int(x) for x in f.read().split()]
        except OSError:
            return None
        return pids[0] if pids else None

    # ----------------------------------------------------------------- API ---
    def create_view(self, principal_id: str, application: str, home_container_path: str | None, actor: dict) -> dict:
        with self.lock:
            root = self._validate_root()
            if root is None:
                raise HostMountError("storage_unavailable", "persistent root failed validation")
            try:
                try:
                    plan = self._fetch_plan(principal_id, application)
                except PlanUnavailable as exc:
                    raise HostMountError("plan_unavailable", str(exc)[:200]) from None
                if not any(e["basis"]["kind"] == "own_personal" for e in plan["entries"]):
                    raise HostMountError("principal_not_permitted")
                scratch = self._make_scratch(application)
                view_id = "v_" + secrets.token_hex(16)
                rec = {"view_id": view_id, "principal_id": principal_id, "application": application,
                       "host_path": os.path.join(self.views_root, "views", view_id),
                       "home_path": os.path.join(self.views_root, "homes", view_id),
                       "home_container_path": home_container_path or DEFAULT_HOME, "state": "created",
                       "created_at": iso(), "created_by": actor, "applied": {}, "scratch_path": None}
                os.mkdir(rec["host_path"], 0o755)
                k.tmpfs(rec["host_path"], mode="0755", size="1m", propagation=k.MS_SHARED)
                rec["scratch_path"] = scratch(view_id)
                self.views[view_id] = rec
                self._save(rec)
                report = self.reconcile_view(rec, "spawn", root=root, plan_result=plan)
                if any(a["result"] == "failed" and a["container_path"] in ("Personal", HOME_KEY)
                       for a in report["actions"]):
                    self._remove(rec, reason="create_failed")
                    raise HostMountError("attach_failed", "Personal or home could not be attached")
                return self.view_doc(rec)
            finally:
                root.retire()

    def _make_scratch(self, application: str):
        try:
            rootcheck.validate_aux_root(self.config, "scratch")
        except rootcheck.RootValidationError as exc:
            raise HostMountError("storage_unavailable", f"scratch root: {exc.reason}") from None
        sc = self.config["scratch"]
        st = os.statvfs(sc["root"])
        used = 100.0 * (1 - st.f_bavail / st.f_blocks) if st.f_blocks else 100.0
        if used >= sc["critical_percent"]:
            raise HostMountError("scratch_capacity", f"{used:.0f}% used")

        def make(view_id: str) -> str:
            app_dir = os.path.join(sc["root"], application)
            try:
                os.mkdir(app_dir, 0o700)
            except FileExistsError:
                pass
            st = os.lstat(app_dir)
            if not stat.S_ISDIR(st.st_mode) or st.st_uid not in (0, self.config["data_uid"]):
                raise HostMountError("storage_unavailable", "scratch application directory")
            path = os.path.join(app_dir, view_id)
            os.mkdir(path, 0o700)
            os.chown(path, self.config["data_uid"], self.config["data_gid"], follow_symlinks=False)
            return path
        return make

    def bind_container(self, view_id: str, container: dict) -> dict:
        with self.lock:
            rec = self.get(view_id)
            if rec["state"] == "removed":
                raise HostMountError("conflict", "view removed")
            rec["container"] = dict(container)
            rec.pop("cgroup_path", None)
            rec["state"] = "bound"
            self.reconcile_all("spawn", only=[rec])
            return self.view_doc(rec)

    def remove_view(self, view_id: str) -> dict:
        with self.lock:
            rec = self.get(view_id)
            if rec["state"] != "removed":
                self._remove(rec, reason="requested")
            return self.view_doc(rec)

    def _remove(self, rec: dict, reason: str) -> None:
        rec["state"] = "draining"
        for e in sorted(k.below(k.mountinfo(), rec["host_path"]), key=lambda e: -len(e["mountpoint"])):
            self._detach(e["mountpoint"], f"view_{reason}")
        for path in (rec["host_path"], rec["home_path"]):
            while self._mount_at(path):
                self._detach(path, f"view_{reason}")
            try:
                os.rmdir(path)
            except OSError:
                pass
        rec["applied"], rec["state"], rec["removed_at"] = {}, "removed", iso()
        if rec.get("scratch_path") and self.config["scratch"]["cleanup_after_stop_seconds"] == 0:
            self._remove_scratch(rec)
        self._save(rec)
        log.info(json.dumps({"event": "view_removed", "view_id": rec["view_id"], "reason": reason}))

    def _remove_scratch(self, rec: dict) -> None:
        path = rec.get("scratch_path")
        if path and os.path.isdir(path) and not os.path.islink(path):
            if any(e["mountpoint"].startswith(path) for e in k.mountinfo()):
                return
            shutil.rmtree(path, ignore_errors=True)
        rec["scratch_path"] = None

    def poke(self, principal_id: str) -> int:
        recs = [r for r in self.views.values() if r["state"] != "removed" and r["principal_id"] == principal_id]
        self.reconcile_all("event", only=recs)
        return len(recs)

    def reconcile_all(self, trigger: str, only=None) -> list[dict]:
        with self.lock:
            recs = only if only is not None else [r for r in self.views.values() if r["state"] != "removed"]
            if not recs:
                return []
            root = self._validate_root()
            try:
                return [self.reconcile_view(rec, trigger, root=root) for rec in recs if rec["state"] != "removed"]
            finally:
                if root is not None:
                    root.retire()

    def housekeeping(self) -> None:
        """Remove views whose container is gone for longer than the idle period (or that were
        never bound), and scratch of removed views after the configured delay."""
        with self.lock:
            now = time.time()
            for rec in list(self.views.values()):
                if rec["state"] == "removed":
                    keep = self.config["scratch"]["cleanup_after_stop_seconds"]
                    if rec.get("scratch_path") and now - parse_ts(rec["removed_at"]) >= keep:
                        self._remove_scratch(rec)
                        self._save(rec)
                    if not rec.get("scratch_path") and now - parse_ts(rec["removed_at"]) > 7 * 86400:
                        os.unlink(os.path.join(self.state_dir, "views", rec["view_id"] + ".json"))
                        self.views.pop(rec["view_id"])
                        self.reports.pop(rec["view_id"], None)
                    continue
                running = self._container_pid(rec) is not None
                if running:
                    rec.pop("idle_since", None)
                    continue
                since = rec.setdefault("idle_since", now if rec["state"] == "bound" else parse_ts(rec["created_at"]))
                if now - since >= self.idle_seconds:
                    self._remove(rec, reason="idle")
