"""Storage API server process (RI-3b): ``python -m research_storage.server``.

Start-up, in order (any refusal exits non-zero before the socket exists):

1. configuration: the storage configuration (``RI_*``, ``config.load``) and the API settings
   below; the retired identity-pinned sharing mode is refused everywhere, test faults
   outside acceptance;
2. process identity: the data uid, never root (``rootcheck.check_process``);
3. database target refusal (application database names, other users, loopback hosts),
   then the deployment binding (``deployment.storage_id`` must equal ``RI_STORAGE_ID``) and
   this release's schema (``mongorepo.verify_schema``). An unreachable database is waited
   for (readiness stays 503); a wrong binding or schema exits (3);
4. the persistent root: validated by the engine and re-probed while running; requests fail
   ``storage_unavailable`` / ``invalid_configuration`` while it is not valid;
5. the Unix socket: created by this process under a 0700 directory it owns, mode 0600
   (``RI_STORAGE_API_SOCKET_MODE``), never by uvicorn (which would make it 0666), and handed
   to uvicorn as a file descriptor. There is no TCP listener.

Every accepted connection is checked with ``SO_PEERCRED`` before a byte is read
(``PeerCredProtocol``): a uid that no client is registered for (other than this process's
own uid, which can reach only health and readiness) is disconnected.

Settings (environment; defaults are the container's paths):
  RI_STORAGE_API_SOCKET           /run/ri-storage/api.sock
  RI_STORAGE_API_SOCKET_MODE      0600 (0660; 0666 only in acceptance, for the peer test)
  RI_STORAGE_API_CLIENTS          /etc/ri-storage/clients.json
  RI_STORAGE_API_PRINCIPALS       /etc/ri-storage/principals.json   (synthetic source, RI-3b)
  RI_STORAGE_API_STATUS_SOURCE    synthetic (default outside production) | keycloak (required in production)
  RI_STORAGE_API_KEYCLOAK_URL     Keycloak base URL reachable from the container (keycloak source)
  RI_STORAGE_API_KEYCLOAK_REALM   research
  RI_STORAGE_API_KEYCLOAK_CLIENT_ID research-storage-status
  RI_STORAGE_API_KEYCLOAK_SECRET_FILE /run/secrets/keycloak-status.secret (0600)
  RI_STORAGE_API_MOUNT_PLAN_TTL   60 (seconds a mount plan stays valid, 10..600; RI-4)
  RI_STORAGE_API_STATUS_MAX_AGE   60 (seconds, 1..3600)
  RI_STORAGE_API_SHARING          ref | disabled (RI-3c; identity-pinned was retired, D-70)
  RI_STORAGE_API_REF_SEARCH_SECONDS 5 (bounded search for a moved object, 1..60)
  RI_STORAGE_API_MAX_PUT_BYTES    67108864 (single-request PUT; larger files use resumable uploads)
  RI_STORAGE_API_UPLOAD_EXPIRY_SECONDS 604800 (RI-3d: unfinished uploads untouched this long expire)
  RI_STORAGE_API_WORKERS          8 (concurrent storage operations)
  RI_STORAGE_API_TEST_FAULTS      acceptance only: relay_disabled
  RI_MONGODB_HOST / _PORT / _DATABASE / _USER / _PASSWORD_FILE
"""
from __future__ import annotations

import json
import logging
import os
import socket
import stat
import struct
import sys
import threading
import time

from . import config as cfg
from . import rootcheck as rc
from .api import SERVICE_VERSION, ApiSettings, StorageApi
from .authz import Policy
from .engine import StorageEngine
from .outbox import Relay
from .principals import KeycloakSource, StatusVerifier, SyntheticSource, read_secret_file
from .service import ServiceSettings
from .serviceauth import ClientRegistry

log = logging.getLogger("research_storage.server")
EXIT_CONFIG, EXIT_REFUSED = 2, 3
_PEERCRED = struct.Struct("3i")


class JsonFormatter(logging.Formatter):
    def format(self, record):
        message = record.getMessage()
        if message.startswith("{"):
            return message
        out = {"ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S"), "level": record.levelname, "logger": record.name,
               "message": message}
        if record.exc_info:
            out["exception"] = self.formatException(record.exc_info).splitlines()[-1]
        return json.dumps(out, sort_keys=True)


def setup_logging() -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(logging.INFO)
    for noisy in ("uvicorn.access", "pymongo"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


def peer_credentials(sock) -> tuple[int, int, int]:
    """(pid, uid, gid) of the connected peer, from the kernel (SO_PEERCRED)."""
    return _PEERCRED.unpack(sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _PEERCRED.size))


def make_protocol(allowed_uids, own_uid: int):
    """A uvicorn h11 protocol that binds the kernel-reported peer credentials to the
    connection (each connection is one protocol instance) and refuses unknown uids."""
    from uvicorn.protocols.http.h11_impl import H11Protocol

    class PeerCredProtocol(H11Protocol):
        def connection_made(self, transport):
            super().connection_made(transport)
            sock = transport.get_extra_info("socket")
            try:
                pid, uid, gid = peer_credentials(sock)
            except (OSError, AttributeError):
                log.warning(json.dumps({"event": "connection_refused", "reason": "no_peer_credentials"}))
                transport.close()
                return
            if uid != own_uid and uid not in allowed_uids():
                log.warning(json.dumps({"event": "connection_refused", "reason": "peer_uid", "peer_uid": uid}))
                transport.close()
                return
            app = self.app
            peer = {"uid": uid, "gid": gid, "pid": pid}

            async def with_peer(scope, receive, send):
                scope = dict(scope)
                scope["extensions"] = {**(scope.get("extensions") or {}), "ri.peer": peer}
                return await app(scope, receive, send)

            self.app = with_peer

    return PeerCredProtocol


def bind_socket(path: str, mode: int) -> socket.socket:
    directory = os.path.dirname(path)
    st = os.stat(directory, follow_symlinks=False)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        raise SystemExit(_refuse("socket_directory_unsafe", "the socket directory must be 0700 and owned by the service"))
    try:
        existing = os.lstat(path)
    except FileNotFoundError:
        existing = None
    if existing is not None:
        if not stat.S_ISSOCK(existing.st_mode) or existing.st_uid != os.geteuid():
            raise SystemExit(_refuse("socket_path_occupied", "the socket path holds something else"))
        os.unlink(path)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    previous = os.umask(0o177)
    try:
        sock.bind(path)
    finally:
        os.umask(previous)
    os.chmod(path, mode)
    sock.listen(256)
    return sock


def _refuse(error: str, detail: str) -> int:
    log.error(json.dumps({"event": "startup_refused", "error": error, "detail": detail}))
    return EXIT_REFUSED


def settings_from_env(env: dict, environment: str) -> dict:
    def get(name, default):
        return env.get(name) or default
    mode_text = get("RI_STORAGE_API_SOCKET_MODE", "0600")
    modes = {"0600": 0o600, "0660": 0o660}
    if environment == "acceptance":
        modes["0666"] = 0o666
    if mode_text not in modes:
        raise cfg.ConfigError(f"RI_STORAGE_API_SOCKET_MODE must be one of {sorted(modes)} in {environment}")
    sharing = get("RI_STORAGE_API_SHARING", "ref")
    if sharing == "identity-pinned":
        raise cfg.ConfigError("RI_STORAGE_API_SHARING=identity-pinned was retired in RI-3c (D-70): use ref")
    if sharing not in ("ref", "disabled"):
        raise cfg.ConfigError("RI_STORAGE_API_SHARING must be ref or disabled")
    status_source = get("RI_STORAGE_API_STATUS_SOURCE", "keycloak" if environment == "production" else "synthetic")
    if status_source not in ("synthetic", "keycloak") or (environment == "production" and status_source != "keycloak"):
        raise cfg.ConfigError("RI_STORAGE_API_STATUS_SOURCE must be keycloak in production (synthetic or keycloak elsewhere)")
    faults = {f for f in get("RI_STORAGE_API_TEST_FAULTS", "").split(",") if f}
    if faults and (environment != "acceptance" or not faults <= {"relay_disabled"}):
        raise cfg.ConfigError("RI_STORAGE_API_TEST_FAULTS is for acceptance only (relay_disabled)")
    try:
        values = {"max_age": int(get("RI_STORAGE_API_STATUS_MAX_AGE", "60")),
                  "max_put": int(get("RI_STORAGE_API_MAX_PUT_BYTES", str(64 << 20))),
                  "workers": int(get("RI_STORAGE_API_WORKERS", "8")),
                  "port": int(get("RI_MONGODB_PORT", "27017")),
                  "ref_search": float(get("RI_STORAGE_API_REF_SEARCH_SECONDS", "5")),
                  "upload_expiry": float(get("RI_STORAGE_API_UPLOAD_EXPIRY_SECONDS", str(7 * 86400))),
                  "plan_ttl": int(get("RI_STORAGE_API_MOUNT_PLAN_TTL", "60"))}
    except ValueError:
        raise cfg.ConfigError("numeric RI_STORAGE_API_* / RI_MONGODB_PORT expected") from None
    if not 1 <= values["max_age"] <= 3600 or not 1 <= values["workers"] <= 64 or values["max_put"] < 1 \
            or not 1 <= values["ref_search"] <= 60 or not 60 <= values["upload_expiry"] <= 90 * 86400 \
            or not 10 <= values["plan_ttl"] <= 600:
        raise cfg.ConfigError("RI_STORAGE_API_* out of range")
    return {"socket": get("RI_STORAGE_API_SOCKET", "/run/ri-storage/api.sock"), "mode": modes[mode_text],
            "clients": get("RI_STORAGE_API_CLIENTS", "/etc/ri-storage/clients.json"),
            "principals": get("RI_STORAGE_API_PRINCIPALS", "/etc/ri-storage/principals.json"),
            "sharing": sharing, "faults": faults, **values, "status_source": status_source,
            "keycloak": {"url": get("RI_STORAGE_API_KEYCLOAK_URL", ""), "realm": get("RI_STORAGE_API_KEYCLOAK_REALM", "research"),
                         "client_id": get("RI_STORAGE_API_KEYCLOAK_CLIENT_ID", "research-storage-status"),
                         "secret_file": get("RI_STORAGE_API_KEYCLOAK_SECRET_FILE", "/run/secrets/keycloak-status.secret")},
            "mongo_host": env.get("RI_MONGODB_HOST", ""), "mongo_database": get("RI_MONGODB_DATABASE", "research_storage"),
            "mongo_user": get("RI_MONGODB_USER", "ri_storage"),
            "mongo_password_file": get("RI_MONGODB_PASSWORD_FILE", "/run/secrets/mongodb-storage.password")}


def wait_for_database(repo, storage_id: str, stop: threading.Event) -> None:
    """Block until the database answers; then refuse (exit) a wrong binding or schema."""
    from .metadata import SCHEMA_VERSION
    from .errors import StorageError
    delay = 0.5
    while not stop.is_set():
        try:
            repo.ping()
            break
        except StorageError:
            log.warning(json.dumps({"event": "database_unavailable_at_start", "retry_in_s": delay}))
            stop.wait(delay)
            delay = min(delay * 2, 10.0)
    deployment = repo.deployment()
    if deployment is None or deployment.get("storage_id") != storage_id:
        raise SystemExit(_refuse("deployment_binding", "the database is not bound to this storage_id"))
    if deployment.get("schema_version") != SCHEMA_VERSION:
        raise SystemExit(_refuse("schema_version", "run ri-storage db configure for this release"))
    problems = repo.verify_schema()
    if problems:
        raise SystemExit(_refuse("schema", "; ".join(problems)[:400]))


def main() -> int:
    setup_logging()
    env = dict(os.environ)
    try:
        config = cfg.load({k: v for k, v in env.items() if k.startswith("RI_")})
        settings = settings_from_env(env, config["environment"])
    except cfg.ConfigError as exc:
        log.error(json.dumps({"event": "startup_refused", "error": "invalid_configuration", "detail": str(exc)[:400]}))
        return EXIT_CONFIG
    try:
        rc.check_process(config)
    except rc.RootValidationError:
        return _refuse("process_identity", "the service runs as the data uid, never root")
    from . import mongorepo
    try:
        repo = mongorepo.connect(settings["mongo_host"], settings["port"], settings["mongo_database"],
                                 settings["mongo_user"], settings["mongo_password_file"])
    except (mongorepo.ConfigurationRefused, OSError) as exc:
        return _refuse("database_target", str(exc)[:300])
    stop = threading.Event()
    storage_id = config["persistent"]["storage_id"]
    wait_for_database(repo, storage_id, stop)
    try:
        clients = ClientRegistry(settings["clients"], environment=config["environment"], data_uid=config["data_uid"])
    except (OSError, ValueError) as exc:
        return _refuse("client_registry", type(exc).__name__ + ": " + str(exc)[:200])

    started = time.monotonic()
    engine = StorageEngine(config, ServiceSettings(workers=settings["workers"], admission_wait=2.0))
    root = engine.start(wait=10.0)
    if settings["status_source"] == "keycloak":
        kc = settings["keycloak"]
        try:
            source = KeycloakSource(kc["url"], kc["realm"], kc["client_id"], read_secret_file(kc["secret_file"]))
        except (OSError, ValueError) as exc:
            return _refuse("status_source", type(exc).__name__ + ": " + str(exc)[:200])
    else:
        source = SyntheticSource(settings["principals"])
    statuses = StatusVerifier(repo, source, settings["max_age"])
    relay = Relay(repo, enabled="relay_disabled" not in settings["faults"])
    service = StorageApi(engine, repo, Policy(repo, statuses, storage_id), statuses, relay,
                         ApiSettings(storage_id=storage_id, environment=config["environment"],
                                     sharing=settings["sharing"], max_put_bytes=settings["max_put"],
                                     ref_search_seconds=settings["ref_search"],
                                     upload_expiry_seconds=settings["upload_expiry"],
                                     mount_plan_ttl_seconds=settings["plan_ttl"]),
                         source=source)
    service.check_binding()

    def background():
        last_binding = last_maintenance = time.monotonic()
        while not stop.wait(2.0):
            try:
                relay.sweep()
                if time.monotonic() - last_binding > 30:
                    service.check_binding()
                    last_binding = time.monotonic()
                if time.monotonic() - last_maintenance > 300:   # RI-3d: trash recovery, upload expiry
                    last_maintenance = time.monotonic()
                    report = service.maintenance()
                    if report["trash"]["finished"] or report["trash"]["undone"] or report["trash"]["unresolved"] \
                            or report["uploads"]["expired"] or report["uploads"]["failed"]:
                        log.info(json.dumps({"event": "maintenance", **report}, default=str))
            except Exception as exc:  # noqa: BLE001 - logged; next tick retries
                log.warning(json.dumps({"event": "background_deferred", "error": getattr(exc, "code", type(exc).__name__)}))

    threading.Thread(target=background, name="ri-storage-relay", daemon=True).start()

    import uvicorn
    from .httpapi import create_app
    app = create_app(service, clients)
    sock = bind_socket(settings["socket"], settings["mode"])
    uv = uvicorn.Config(app, fd=sock.fileno(), http=make_protocol(clients.peer_uids, os.geteuid()), lifespan="off",
                        access_log=False, log_config=None, timeout_graceful_shutdown=5, limit_concurrency=512,
                        timeout_keep_alive=30, server_header=False, date_header=False)
    log.info(json.dumps({"event": "started", "version": SERVICE_VERSION, "environment": config["environment"],
                         "storage_root": "available" if root.get("available") else root.get("reason"),
                         "sharing": settings["sharing"], "status_max_age_s": settings["max_age"],
                         "faults": sorted(settings["faults"]), "socket_mode": oct(settings["mode"]),
                         "startup_ms": round((time.monotonic() - started) * 1000, 1)}))
    server = uvicorn.Server(uv)
    try:
        server.run()
    finally:
        stop.set()
        engine.stop()
        try:
            os.unlink(settings["socket"])
        except OSError:
            pass
        log.info(json.dumps({"event": "stopped"}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
