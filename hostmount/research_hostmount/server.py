"""Host mount service process (RI-5): Unix-socket API, storage plan client, reconcile loops.

    ri-hostmount serve --env /etc/research-infra/hostmount.env

Runs as root in the HOST mount namespace (the systemd unit must not create a mount namespace).
No network: HTTP/1.1 on a Unix socket only. A caller is authenticated by a bearer token (only
its SHA-256 is stored) AND its kernel peer uid (SO_PEERCRED), which must be registered for that
token; anything else is refused. Capabilities: ``views`` (create, bind, read, remove views; poke)
and ``reconcile`` (poke only, e.g. the storage service or an operator).

Settings (env file, besides the deployment's RI_* storage configuration):
  RI_HOSTMOUNT_SOCKET              /run/research-infra/hostmount/api.sock
  RI_HOSTMOUNT_SOCKET_GID          (optional) group allowed to connect; socket 0660 then, else 0600
  RI_HOSTMOUNT_STATE_DIR           /var/lib/research-infra/hostmount   (registry, clients.json; root 0700)
  RI_HOSTMOUNT_STORAGE_SOCKET      storage API socket (required)
  RI_HOSTMOUNT_STORAGE_TOKEN_FILE  token of the storage client with read_mount_plans + read_events (required)
  RI_HOSTMOUNT_RECONCILE_SECONDS   30   full reconciliation period
  RI_HOSTMOUNT_EVENT_POLL_SECONDS  2    authorization-event poll (any new event reconciles every view)
  RI_HOSTMOUNT_IDLE_SECONDS        600  a view whose container is gone this long is removed
  RI_HOSTMOUNT_BUSY_RETRY_SECONDS  2    EBUSY retry budget before a lazy detach (D-51)
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import signal
import socket
import socketserver
import struct
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
for extra in (REPO / "storage", REPO / "clients", REPO / "scripts"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

from research_storage import config as cfg  # noqa: E402
from storage_client import StorageClient, read_token_file  # noqa: E402

from .service import VERSION, HostMount, HostMountError, PlanUnavailable, iso  # noqa: E402

log = logging.getLogger("research_hostmount")
HEX32 = re.compile(r"^[0-9a-f]{32}$")
APP = re.compile(r"^[a-z][a-z0-9-]{1,31}$")
VIEW = re.compile(r"^v_[0-9a-f]{32}$")
HOME_PATH = re.compile(r"^/home/[a-z][a-z0-9_-]{0,31}$")
CAPS = ("views", "reconcile")


def settings_from_env(env: dict) -> dict:
    def get(name, default=None):
        value = env.get(name) or default
        if value is None:
            raise cfg.ConfigError(f"{name} is required")
        return value
    state = get("RI_HOSTMOUNT_STATE_DIR", "/var/lib/research-infra/hostmount")
    try:
        out = {"socket": get("RI_HOSTMOUNT_SOCKET", "/run/research-infra/hostmount/api.sock"),
               "socket_gid": int(env["RI_HOSTMOUNT_SOCKET_GID"]) if env.get("RI_HOSTMOUNT_SOCKET_GID") else None,
               "state_dir": state, "clients": os.path.join(state, "clients.json"),
               "storage_socket": get("RI_HOSTMOUNT_STORAGE_SOCKET"), "storage_token_file": get("RI_HOSTMOUNT_STORAGE_TOKEN_FILE"),
               "reconcile": float(get("RI_HOSTMOUNT_RECONCILE_SECONDS", "30")),
               "event_poll": float(get("RI_HOSTMOUNT_EVENT_POLL_SECONDS", "2")),
               "idle": float(get("RI_HOSTMOUNT_IDLE_SECONDS", "600")),
               "busy_retry": float(get("RI_HOSTMOUNT_BUSY_RETRY_SECONDS", "2"))}
    except ValueError:
        raise cfg.ConfigError("numeric RI_HOSTMOUNT_* expected") from None
    for key in ("socket", "state_dir", "storage_socket", "storage_token_file"):
        if not os.path.isabs(out[key]):
            raise cfg.ConfigError(f"{key} must be absolute")
    if not (1 <= out["reconcile"] <= 600 and 0.5 <= out["event_poll"] <= 60 and 10 <= out["idle"] <= 86400
            and 0.1 <= out["busy_retry"] <= 30):
        raise cfg.ConfigError("RI_HOSTMOUNT_* out of range")
    return out


# --------------------------------------------------------------------- clients ---

def load_clients(path: str) -> list[dict]:
    """{"version": 1, "clients": [{client_id, token_sha256, peer_uids, capabilities}]} (root, 0600)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return []
    with os.fdopen(fd) as f:
        st = os.fstat(f.fileno())
        if st.st_uid != os.geteuid() or st.st_mode & 0o077:
            raise ValueError("clients file must be owned by the service and mode 0600")
        doc = json.load(f)
    if doc.get("version") != 1 or not isinstance(doc.get("clients"), list):
        raise ValueError("clients file format")
    for c in doc["clients"]:
        if not re.fullmatch(r"[a-z][a-z0-9-]{1,63}", c.get("client_id", "")) or not re.fullmatch(r"[0-9a-f]{64}", c.get("token_sha256", "")) \
                or not c.get("peer_uids") or not all(isinstance(u, int) and u >= 0 for u in c["peer_uids"]) \
                or not set(c.get("capabilities", [])) <= set(CAPS):
            raise ValueError(f"invalid client entry {c.get('client_id')!r}")
    return doc["clients"]


def add_client(path: str, client_id: str, peer_uids: list[int], capabilities: list[str], token_out: str,
               owner: int | None) -> dict:
    clients = [c for c in load_clients(path) if c["client_id"] != client_id]
    token = "rih_" + secrets.token_urlsafe(32)
    clients.append({"client_id": client_id, "token_sha256": hashlib.sha256(token.encode()).hexdigest(),
                    "peer_uids": sorted(set(peer_uids)), "capabilities": sorted(set(capabilities))})
    _write_private(path, json.dumps({"version": 1, "clients": clients}, indent=1, sort_keys=True))
    _write_private(token_out, token + "\n", owner=owner)
    return {"client_id": client_id, "token_file": token_out, "peer_uids": sorted(set(peer_uids))}


def _write_private(path: str, text: str, owner: int | None = None) -> None:
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    tmp = f"{path}.{os.getpid()}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    if owner is not None:
        os.chown(tmp, owner, -1)
    os.replace(tmp, path)


class Clients:
    def __init__(self, path: str):
        self.path, self._mtime, self._clients = path, None, []

    def authenticate(self, header: str | None, uid: int) -> dict:
        try:
            st = os.stat(self.path)
            if st.st_mtime_ns != self._mtime:
                self._clients, self._mtime = load_clients(self.path), st.st_mtime_ns
        except FileNotFoundError:
            self._clients = []
        except (OSError, ValueError):
            raise HostMountError("unauthenticated", "client registry unreadable") from None
        if not header or not header.startswith("Bearer "):
            raise HostMountError("unauthenticated")
        digest = hashlib.sha256(header[7:].strip().encode()).hexdigest()
        match = None
        for c in self._clients:
            if hmac.compare_digest(c["token_sha256"], digest):
                match = c
        if match is None or uid not in match["peer_uids"]:
            raise HostMountError("unauthenticated")
        return match


# ------------------------------------------------------------------ storage ---

class StoragePlans:
    """The storage API as the host mount service uses it: mount plans and events (pull)."""

    def __init__(self, socket_path: str, token_file: str):
        self.client = StorageClient(socket_path, read_token_file(token_file), timeout=10)

    def _get(self, path: str, query: dict) -> dict:
        try:
            r = self.client.call("GET", path, query=query)
        except OSError as exc:
            raise PlanUnavailable(f"storage_unreachable: {type(exc).__name__}") from None
        if r.status != 200:
            err = r.error or {}
            raise PlanUnavailable(f"storage_{err.get('code', r.status)}")
        return r.json()

    def plan(self, principal_id: str, application: str) -> dict:
        return self._get(f"/v1/principals/{principal_id}/mount-plan", {"application": application})

    def events_after(self, cursor: str) -> tuple[list, str]:
        doc = self._get("/v1/events", {"after": cursor, "limit": "500"})
        return doc["events"], doc["cursor"]


def plan_validator():
    try:
        import validate_contracts as vc
        validator = vc.validator_for("mount-plan.schema.json", vc.load_schemas())
    except Exception as exc:  # noqa: BLE001 -- no validator means no plan is accepted (fail closed)
        raise SystemExit(f"cannot load the mount-plan contract: {exc}") from None

    def check(plan):
        errors = sorted(validator.iter_errors(plan), key=lambda e: list(e.path))
        return f"{errors[0].json_path}: {errors[0].message}"[:300] if errors else None
    return check


# --------------------------------------------------------------------- HTTP ---

class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = False


def make_handler(core: HostMount, clients: Clients, environment: str):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "ri-hostmount"
        sys_version = ""

        def log_message(self, fmt, *args):
            pass

        def _peer(self) -> int:
            creds = self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            return struct.unpack("3i", creds)[1]

        def _send(self, status: int, body: dict) -> None:
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def _body(self) -> dict:
            length = int(self.headers.get("Content-Length") or 0)
            if length > 65536:
                raise HostMountError("invalid_request", "body too large")
            try:
                doc = json.loads(self.rfile.read(length) or b"{}")
            except ValueError:
                raise HostMountError("invalid_request", "json") from None
            if not isinstance(doc, dict):
                raise HostMountError("invalid_request", "object expected")
            return doc

        def _handle(self, method: str) -> None:
            started, uid, client, status = time.monotonic(), None, None, 500
            try:
                uid = self._peer()
                path = self.path.split("?", 1)[0]
                if method == "GET" and path == "/v1/health":
                    status = 200
                    return self._send(200, health(core, environment))
                client = clients.authenticate(self.headers.get("Authorization"), uid)
                status, body = route(core, client, method, path, self.path, self._body if method in ("POST", "PUT") else dict)
                self._send(status, body)
            except HostMountError as exc:
                status = exc.status
                self._send(exc.status, exc.body())
            except Exception:  # noqa: BLE001
                log.exception("unexpected")
                self._send(500, HostMountError("operation_failed").body())
            finally:
                log.info(json.dumps({"event": "request", "method": method, "route": re.sub(r"[0-9a-f]{32}", ":id", self.path.split("?")[0]),
                                     "status": status, "client": client["client_id"] if client else None, "peer_uid": uid,
                                     "ms": round((time.monotonic() - started) * 1000, 1)}))

        def do_GET(self):
            self._handle("GET")

        def do_POST(self):
            self._handle("POST")

        def do_PUT(self):
            self._handle("PUT")

        def do_DELETE(self):
            self._handle("DELETE")

    return Handler


def health(core: HostMount, environment: str) -> dict:
    root = core._validate_root()
    if root is not None:
        root.retire()
    checks = [{"name": "storage_root", "status": "ok" if root else "unavailable"},
              {"name": "views_root", "status": "ok" if core._mount_at(core.views_root) else "unavailable"}]
    status = "ok" if all(c["status"] == "ok" for c in checks) else "degraded"
    return {"service": "hostmount", "version": VERSION, "environment": environment, "status": status,
            "checked_at": iso(), "checks": checks}


def route(core: HostMount, client: dict, method: str, path: str, full: str, body) -> tuple[int, dict]:
    caps = set(client["capabilities"])
    actor = {"kind": "service", "name": client["client_id"]}
    parts = path.strip("/").split("/")

    def need(cap):
        if cap not in caps:
            raise HostMountError("client_not_permitted")

    if parts[:2] == ["v1", "principals"] and len(parts) == 4 and parts[3] == "reconcile" and method == "POST":
        if not caps & {"views", "reconcile"}:
            raise HostMountError("client_not_permitted")
        if not HEX32.fullmatch(parts[2]):
            raise HostMountError("invalid_request", "principal_id")
        body()
        return 202, {"principal_id": parts[2], "views": core.poke(parts[2])}
    need("views")
    if parts == ["v1", "views"] and method == "POST":
        doc = body()
        if set(doc) - {"principal_id", "application", "home_container_path"} or not HEX32.fullmatch(str(doc.get("principal_id"))) \
                or not APP.fullmatch(str(doc.get("application"))) \
                or ("home_container_path" in doc and not HOME_PATH.fullmatch(str(doc["home_container_path"]))):
            raise HostMountError("invalid_request", "body")
        return 201, core.create_view(doc["principal_id"], doc["application"], doc.get("home_container_path"), actor)
    if parts == ["v1", "views"] and method == "GET":
        query = dict(p.split("=", 1) for p in full.split("?", 1)[1].split("&")) if "?" in full else {}
        pid = query.get("principal_id")
        if set(query) - {"principal_id"} or (pid is not None and not HEX32.fullmatch(pid)):
            raise HostMountError("invalid_request", "query")
        return 200, {"views": core.list_views(pid)}
    if len(parts) >= 3 and parts[:2] == ["v1", "views"]:
        if not VIEW.fullmatch(parts[2]):
            raise HostMountError("not_found")
        view_id = parts[2]
        if len(parts) == 3 and method == "GET":
            return 200, core.view_doc(core.get(view_id))
        if len(parts) == 3 and method == "DELETE":
            return 200, core.remove_view(view_id)
        if len(parts) == 4 and parts[3] == "container" and method == "PUT":
            doc = body()
            if set(doc) - {"runtime", "id", "cgroup_id", "application"} or doc.get("runtime") != "docker" \
                    or not re.fullmatch(r"[0-9a-f]{64}", str(doc.get("id"))) \
                    or not isinstance(doc.get("cgroup_id"), int) or doc["cgroup_id"] < 1:
                raise HostMountError("invalid_request", "container")
            return 200, core.bind_container(view_id, doc)
        if len(parts) == 4 and parts[3] == "reconciliations" and method == "GET":
            core.get(view_id)
            return 200, {"reports": list(core.reports.get(view_id, []))}
    raise HostMountError("not_found")


# --------------------------------------------------------------------- main ---

def serve(env_file: str) -> int:
    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stderr)
    if os.geteuid() != 0:
        print("ri-hostmount serve must run as root in the host mount namespace", file=sys.stderr)
        return 2
    env = cfg.read_env_file(env_file)
    config = cfg.load(env)
    settings = settings_from_env(env)
    plans = StoragePlans(settings["storage_socket"], settings["storage_token_file"])
    core = HostMount(config, state_dir=settings["state_dir"], plans=plans, busy_retry_seconds=settings["busy_retry"],
                     idle_seconds=settings["idle"], validate_plan=plan_validator())
    core.start()
    clients = Clients(settings["clients"])
    sock_dir = os.path.dirname(settings["socket"])
    os.makedirs(sock_dir, mode=0o755, exist_ok=True)
    prepare_socket_dir(sock_dir, settings["socket_gid"])
    try:
        os.unlink(settings["socket"])
    except FileNotFoundError:
        pass
    old = os.umask(0o177)
    try:
        server = Server(settings["socket"], make_handler(core, clients, config["environment"]))
    finally:
        os.umask(old)
    if settings["socket_gid"] is not None:
        os.chown(settings["socket"], 0, settings["socket_gid"])
        os.chmod(settings["socket"], 0o660)
    stop = threading.Event()

    def loops():
        cursor, last_full = None, time.monotonic()
        while not stop.wait(settings["event_poll"]):
            try:
                if cursor is None:
                    cursor = "0"
                    while True:          # skip history: start from the current head
                        events, nxt = plans.events_after(cursor)
                        if not events:
                            break
                        cursor = nxt
                    continue
                events, cursor_next = plans.events_after(cursor)
                if events:
                    cursor = cursor_next
                    core.reconcile_all("event")
            except PlanUnavailable as exc:
                log.warning(json.dumps({"event": "events_unavailable", "detail": str(exc)[:200]}))
            except Exception:  # noqa: BLE001
                log.exception("event loop")
            if time.monotonic() - last_full >= settings["reconcile"]:
                last_full = time.monotonic()
                try:
                    core.reconcile_all("periodic")
                    core.housekeeping()
                except Exception:  # noqa: BLE001
                    log.exception("periodic reconcile")

    worker = threading.Thread(target=loops, name="reconcile", daemon=True)
    worker.start()

    def on_signal(signum, frame):
        stop.set()
        threading.Thread(target=server.shutdown, daemon=True).start()
    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)
    log.info(json.dumps({"event": "started", "version": VERSION, "environment": config["environment"],
                         "views": len(core.list_views())}))
    server.serve_forever(poll_interval=0.5)
    stop.set()
    server.server_close()
    log.info(json.dumps({"event": "stopped", "note": "views stay mounted; a restart recovers them"}))
    return 0


def prepare_socket_dir(sock_dir: str, gid: int | None) -> None:
    """The socket's own directory: root 0700, or root:<gid> 0750 when a group may connect (the
    unit's UMask=0077 would otherwise leave it 0700 and RI_HOSTMOUNT_SOCKET_GID without effect).
    Parent directories are not changed; a client container binds this directory itself."""
    st = os.lstat(sock_dir)
    if not os.path.isdir(sock_dir) or os.path.islink(sock_dir) or st.st_uid != 0:
        raise cfg.ConfigError(f"{sock_dir} must be a root-owned directory")
    os.chown(sock_dir, 0, 0 if gid is None else gid, follow_symlinks=False)
    os.chmod(sock_dir, 0o700 if gid is None else 0o750)


def teardown(env_file: str) -> int:
    """Operator rollback: detach every view, home and the views root. Running containers lose
    /research (their own copies are unmounted by propagation)."""
    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stderr)
    from . import kernel as k
    env = cfg.read_env_file(env_file)
    config = cfg.load(env)
    settings = settings_from_env(env)
    root = config["views"]["root"].rstrip("/")
    core = HostMount(config, state_dir=settings["state_dir"], plans=None, busy_retry_seconds=settings["busy_retry"])
    for e in sorted(k.below(k.mountinfo(), root), key=lambda e: -len(e["mountpoint"])):
        core._detach(e["mountpoint"], "teardown")
    views_dir = os.path.join(settings["state_dir"], "views")
    if os.path.isdir(views_dir):
        for name in os.listdir(views_dir):
            p = os.path.join(views_dir, name)
            with open(p) as f:
                rec = json.load(f)
            if rec["state"] != "removed":
                rec.update(state="removed", removed_at=iso(), applied={})
                with open(p, "w") as f:
                    json.dump(rec, f, sort_keys=True)
    left = k.below(k.mountinfo(), root)
    print(json.dumps({"teardown": "ok" if not left else "incomplete", "mounts_left": len(left)}))
    return 0 if not left else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="ri-hostmount", description="research-infra host mount service (RI-5)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve")
    s.add_argument("--env", required=True)
    t = sub.add_parser("teardown")
    t.add_argument("--env", required=True)
    c = sub.add_parser("client-add")
    c.add_argument("--env", required=True)
    c.add_argument("client_id")
    c.add_argument("--peer-uid", type=int, action="append", required=True)
    c.add_argument("--capability", action="append", choices=CAPS, required=True)
    c.add_argument("--token-file", required=True)
    c.add_argument("--owner-uid", type=int)
    args = ap.parse_args(argv)
    if args.cmd == "serve":
        return serve(args.env)
    if args.cmd == "teardown":
        return teardown(args.env)
    settings = settings_from_env(cfg.read_env_file(args.env))
    print(json.dumps(add_client(settings["clients"], args.client_id, args.peer_uid, args.capability, args.token_file,
                                args.owner_uid)))
    return 0
