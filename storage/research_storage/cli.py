"""ri-storage: operator CLI for the storage engine and its metadata database (RI-3a).

    storage/bin/ri-storage [--env FILE] COMMAND ...

Root and layout (JSON output):
  config                    parse and validate the configuration (no filesystem access)
  validate                  physically validate every root; prints a health document
                            exit 0 ok, 2 invalid configuration, 3 storage unavailable
  new-storage-id            print a fresh version-4 UUID for RI_STORAGE_ID
  init-root --confirm-storage-id ID [--allow-existing-empty]
                            create the persistent root (create-only; never adopts data)
  rebind-root --confirm-storage-id ID
                            record the root's current kernel handle (explicit recovery)
  init-aux                  create missing scratch and state roots (0700)
  provision principal ID | project ID
                            create the canonical directories (idempotent, validated)
  ls SPACE_ID [PATH] | stat SPACE_ID [PATH]
                            read-only inspection through the engine
  sweep-staging [--older-than SECONDS]
                            remove interrupted operations' staging (infrastructure only)

Metadata database (Compose project RI_MONGODB_PROJECT; dev and acceptance only):
  db init | up | down | status | configure | health | measure | logs | destroy [--yes]

Storage API (RI-3b; same Compose project, container <project>-api, Unix socket only):
  api init                  state directories, empty client registry and principal registry
  api build                 build the image (storage/api.Dockerfile; pinned base and wheels)
  api up | down | status | logs | health | measure | socket
  api client add ID --application APP --capability CAP [...] [--peer-uid UID ...] [--expires-in S]
  api client rotate ID | disable ID | enable ID | list
                            tokens are written to $RI_STATE_ROOT/storage/secrets/api-clients/ID.token
                            (0600) and never printed; the service stores only their SHA-256
  principal set PID --status active|disabled [--app APP ...] | remove PID | list
                            the SYNTHETIC principal-status source (dev and acceptance only)
  authz reconcile           relay pending events and report inconsistent metadata

The env file defaults to $RI_ENV_FILE, then ~/.config/research-infra/dev.env.
Production is refused (no production deployment before its milestone).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import time
import uuid
from pathlib import Path

from . import config as cfg
from . import initroot
from . import rootcheck as rc
from . import serviceauth
from .principals import validate_registry
from .engine import StorageEngine, public
from .errors import StorageError

STORAGE_DIR = Path(__file__).resolve().parents[1]
REPO_DIR = STORAGE_DIR.parent
COMPOSE = STORAGE_DIR / "compose.yaml"
API_IMAGE = "ri-storage-api:0.5.2-int2"
COMPOSE_KEYCLOAK = STORAGE_DIR / "compose.keycloak.yaml"
EXIT_OK, EXIT_ERROR, EXIT_CONFIG, EXIT_UNAVAILABLE, EXIT_REFUSED = 0, 1, 2, 3, 4


def out(value) -> None:
    print(json.dumps(public(value), indent=2, sort_keys=True))


def fail(code: int, **fields) -> int:
    print(json.dumps(fields, indent=2, sort_keys=True), file=sys.stderr)
    return code


def default_env() -> str:
    return os.environ.get("RI_ENV_FILE") or str(Path.home() / ".config/research-infra/dev.env")


# ------------------------------------------------------------------ roots ---

def cmd_config(args, config, env) -> int:
    out(config)
    return EXIT_OK


def cmd_validate(args, config, env) -> int:
    report = rc.validate_deployment(config)
    out(report)
    statuses = {r["status"] for r in report["roots"].values()}
    if "invalid" in statuses:
        return EXIT_CONFIG
    return EXIT_UNAVAILABLE if "unavailable" in statuses else EXIT_OK


def _refuse_production(config) -> None:
    if config["environment"] == "production":
        raise SystemExit(fail(EXIT_REFUSED, error="production_refused",
                              detail="RI-3a initializes dev and acceptance roots only"))


def cmd_init_root(args, config, env) -> int:
    _refuse_production(config)
    if args.confirm_storage_id != config["persistent"]["storage_id"]:
        return fail(EXIT_REFUSED, error="confirmation_mismatch")
    try:
        out(initroot.initialize_persistent_root(config, allow_existing_empty=args.allow_existing_empty))
    except initroot.InitError as exc:
        return fail(EXIT_REFUSED, error="init_refused", reason=exc.reason)
    except rc.RootValidationError as exc:
        return fail(EXIT_UNAVAILABLE if exc.category == rc.UNAVAILABLE else EXIT_CONFIG, error="init_refused",
                    reason=exc.reason, category=exc.category)
    return EXIT_OK


def cmd_rebind_root(args, config, env) -> int:
    _refuse_production(config)
    try:
        out(initroot.rebind_root_identity(config, args.confirm_storage_id))
    except initroot.InitError as exc:
        return fail(EXIT_REFUSED, error="rebind_refused", reason=exc.reason)
    return EXIT_OK


def cmd_init_aux(args, config, env) -> int:
    _refuse_production(config)
    try:
        out({name: initroot.initialize_aux_root(config, name) for name in ("scratch", "state")})
    except (initroot.InitError, rc.RootValidationError) as exc:
        return fail(EXIT_REFUSED, error="init_refused", reason=exc.reason)
    return EXIT_OK


def _engine_call(config, fn) -> int:
    engine = StorageEngine(config)
    status = engine.start()
    try:
        if not status["available"]:
            return fail(EXIT_CONFIG if status["category"] == rc.CONFIGURATION else EXIT_UNAVAILABLE,
                        error="storage_unavailable", reason=status["reason"], category=status["category"])
        out(fn(engine))
        return EXIT_OK
    except StorageError as exc:
        return fail(EXIT_ERROR, **exc.to_contract(), reason=exc.reason)
    finally:
        engine.stop()


def cmd_provision(args, config, env) -> int:
    if args.kind == "principal":
        return _engine_call(config, lambda e: e.provision_principal(args.id))
    return _engine_call(config, lambda e: e.provision_project(args.id))


def cmd_ls(args, config, env) -> int:
    return _engine_call(config, lambda e: e.list_directory(args.space, args.path))


def cmd_stat(args, config, env) -> int:
    return _engine_call(config, lambda e: e.stat(args.space, args.path))


def cmd_sweep(args, config, env) -> int:
    return _engine_call(config, lambda e: e.sweep_staging(args.older_than))


# --------------------------------------------------------------- database ---

class Db:
    def __init__(self, config: dict, env: dict):
        self.config = config
        environment = config["environment"]
        prefixes = {"dev": "ri-dev-", "acceptance": "ri-acc-"}
        if environment not in prefixes:
            raise SystemExit(fail(EXIT_REFUSED, error="production_refused"))
        mongo = cfg.env_extra(env, "RI_MONGODB_")
        allowed = {"RI_MONGODB_PROJECT", "RI_MONGODB_MEM_LIMIT", "RI_MONGODB_CPUS", "RI_MONGODB_CACHE_GB"}
        unknown = sorted(set(mongo) - allowed)
        api = cfg.env_extra(env, "RI_STORAGE_API_")
        api_allowed = {"RI_STORAGE_API_IMAGE", "RI_STORAGE_API_MEM_LIMIT", "RI_STORAGE_API_CPUS",
                       "RI_STORAGE_API_STATUS_MAX_AGE", "RI_STORAGE_API_SHARING", "RI_STORAGE_API_BIND",
                       "RI_STORAGE_API_REF_SEARCH_SECONDS", "RI_STORAGE_API_MOUNT_PLAN_TTL",
                       "RI_STORAGE_API_STATUS_SOURCE", "RI_STORAGE_API_KEYCLOAK_URL", "RI_STORAGE_API_KEYCLOAK_REALM",
                       "RI_STORAGE_API_KEYCLOAK_CLIENT_ID", "RI_STORAGE_API_KEYCLOAK_SECRET_HOST_FILE",
                       "RI_STORAGE_API_KEYCLOAK_NETWORK"}
        if environment == "acceptance":  # test-only knobs (the server refuses them elsewhere too)
            api_allowed |= {"RI_STORAGE_API_SOCKET_MODE", "RI_STORAGE_API_TEST_FAULTS", "RI_STORAGE_API_DATABASE"}
        unknown += sorted(set(api) - api_allowed)
        if unknown:
            raise SystemExit(fail(EXIT_CONFIG, error="unknown_variables", variables=unknown))
        self.project = mongo.get("RI_MONGODB_PROJECT", "")
        if not self.project.startswith(prefixes[environment]) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{2,40}",
                                                                                   self.project):
            raise SystemExit(fail(EXIT_CONFIG, error="RI_MONGODB_PROJECT must start with " + prefixes[environment]))
        self.state = Path(config["state"]["root"]) / "storage"
        self.secrets = self.state / "secrets"
        self.data = self.state / "mongodb"
        self.container = f"{self.project}-mongodb"
        st = os.stat(config["state"]["root"])
        self.compose_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": os.environ.get("HOME", "/tmp"),
            "RI_ENVIRONMENT": environment, "RI_STATE_ROOT": config["state"]["root"],
            "RI_MONGODB_PROJECT": self.project, "RI_MONGODB_UID": str(st.st_uid), "RI_MONGODB_GID": str(st.st_gid),
            "RI_MONGODB_MEM_LIMIT": mongo.get("RI_MONGODB_MEM_LIMIT", "1g"),
            "RI_MONGODB_CPUS": mongo.get("RI_MONGODB_CPUS", "1.0"),
            "RI_MONGODB_CACHE_GB": mongo.get("RI_MONGODB_CACHE_GB", "0.25"),
        }
        p = config["persistent"]
        self.bind = api.get("RI_STORAGE_API_BIND") or (p["root"] if p["mode"] == "local" else p["required_mount"])
        self._check_bind(config)
        self.api_dir = self.state / "api"
        self.api_run, self.api_config = self.api_dir / "run", self.api_dir / "config"
        self.token_dir = self.secrets / "api-clients"
        self.api_container = f"{self.project}-api"
        self.compose_env.update({
            "RI_DATA_UID": str(config["data_uid"]), "RI_DATA_GID": str(config["data_gid"]),
            "RI_STORAGE_MODE": p["mode"], "RI_STORAGE_ROOT": p["root"], "RI_STORAGE_ID": p["storage_id"],
            "RI_STORAGE_REQUIRED_MOUNT": p.get("required_mount", ""), "RI_STORAGE_MOUNT_FSTYPE": p.get("mount_fstype", ""),
            "RI_STORAGE_MOUNT_SOURCE": p.get("mount_source", ""), "RI_SCRATCH_ROOT": config["scratch"]["root"],
            "RI_VIEWS_ROOT": config["views"]["root"], "RI_STORAGE_API_BIND": self.bind,
            "RI_STORAGE_API_IMAGE": api.get("RI_STORAGE_API_IMAGE", API_IMAGE)})
        for key in api:
            self.compose_env.setdefault(key, api[key])
        for var in ("DOCKER_HOST", "DOCKER_CONFIG"):
            if var in os.environ:
                self.compose_env[var] = os.environ[var]

    def _check_bind(self, config) -> None:
        """The API container sees only the persistent root (or the directory holding it):
        never the state, scratch or views roots, never /."""
        bind, root = self.bind, config["persistent"]["root"]
        if not bind.startswith("/") or bind == "/" or not cfg.within(root, bind):
            raise SystemExit(fail(EXIT_CONFIG, error="RI_STORAGE_API_BIND must be the persistent root or a directory above it"))
        for name in ("scratch", "state", "views"):
            if cfg.within(config[name]["root"], bind) or cfg.within(bind, config[name]["root"]):
                raise SystemExit(fail(EXIT_CONFIG, error=f"RI_STORAGE_API_BIND overlaps the {name} root"))

    def compose(self, *args, capture=False, check=True):
        files = ["-f", str(COMPOSE)]
        if self.compose_env.get("RI_STORAGE_API_STATUS_SOURCE") == "keycloak":
            # RI-4/5: the identity-service principal-status source (network + client secret)
            files += ["-f", str(COMPOSE_KEYCLOAK)]
        cmd = ["docker", "compose", *files, "--project-directory", str(STORAGE_DIR), *args]
        return subprocess.run(cmd, env=self.compose_env, check=check, text=True,
                              stdout=subprocess.PIPE if capture else None, stderr=subprocess.PIPE if capture else None)

    def init(self) -> dict:
        made = []
        for path in (self.state, self.secrets, self.data, self.data / "db", self.data / "configdb"):
            if not path.exists():
                path.mkdir(mode=0o700)
                made.append(str(path.relative_to(self.config["state"]["root"])))
            st = path.lstat()
            if not path.is_dir() or path.is_symlink() or st.st_uid != os.geteuid() or st.st_mode & 0o077:
                raise SystemExit(fail(EXIT_CONFIG, error="state_directory_unsafe",
                                      path=str(path.relative_to(self.config["state"]["root"]))))
        for name in ("mongodb-root.password", "mongodb-storage.password"):
            path = self.secrets / name
            if not path.exists():
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                with os.fdopen(fd, "w") as f:
                    f.write(secrets.token_urlsafe(32) + "\n")
                made.append(f"storage/secrets/{name}")
            st = path.lstat()
            if path.is_symlink() or st.st_mode & 0o077 or st.st_uid != os.geteuid():
                raise SystemExit(fail(EXIT_CONFIG, error="secret_file_unsafe", file=name))
        return {"created": made}

    def wait_healthy(self, timeout: float = 120.0) -> float:
        started = time.monotonic()
        while time.monotonic() - started < timeout:
            r = subprocess.run(["docker", "inspect", "--format", "{{.State.Health.Status}}", self.container],
                               text=True, capture_output=True)
            if r.stdout.strip() == "healthy":
                return time.monotonic() - started
            time.sleep(0.5)
        raise SystemExit(fail(EXIT_UNAVAILABLE, error="mongodb_not_healthy", waited_seconds=timeout))

    def exec_js(self, script: str, *, check=False):
        return subprocess.run(["docker", "exec", "-e", f"RI_STORAGE_ID={self.config['persistent']['storage_id']}",
                               "-e", f"RI_ENVIRONMENT={self.config['environment']}", self.container,
                               "mongosh", "--quiet", "--norc", "--nodb", "--file", f"/opt/ri-storage/{script}"],
                              text=True, capture_output=True, check=check)

    def configure(self) -> dict:
        r = self.exec_js("configure.js")
        try:
            result = json.loads(r.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError):
            result = {"ok": False, "error": "configure_output_unparseable", "returncode": r.returncode}
        result["returncode"] = r.returncode
        return result

    def health(self) -> dict:
        r = self.exec_js("health.js")
        try:
            result = json.loads(r.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError):
            result = {"ok": False, "error": "health_output_unparseable"}
        inspect = subprocess.run(["docker", "inspect", "--format",
                                  "{{.State.Health.Status}} {{json .NetworkSettings.Ports}} {{.HostConfig.NetworkMode}}",
                                  self.container], text=True, capture_output=True)
        parts = inspect.stdout.strip().split(" ", 2)
        result["container_health"] = parts[0] if parts and parts[0] else "absent"
        result["published_ports"] = parts[1] if len(parts) > 1 else None
        return result

    def measure(self) -> dict:
        stats = subprocess.run(["docker", "stats", "--no-stream", "--format", "{{json .}}", self.container],
                               text=True, capture_output=True)
        du = subprocess.run(["du", "-sb", str(self.data)], text=True, capture_output=True)
        image = subprocess.run(["docker", "image", "inspect", "--format", "{{.Size}}",
                                "mongo@sha256:9441accde1ef1963cd2c03f8b375d0e68fd0eec1ee087fb5735a4a688023e4f4"],
                               text=True, capture_output=True)
        result = {"data_bytes": int(du.stdout.split()[0]) if du.returncode == 0 else None,
                  "image_bytes": int(image.stdout.strip()) if image.returncode == 0 else None}
        if stats.returncode == 0 and stats.stdout.strip():
            s = json.loads(stats.stdout)
            result.update({"mem_usage": s.get("MemUsage"), "cpu": s.get("CPUPerc"), "pids": s.get("PIDs")})
        return result


def cmd_db(args, config, env) -> int:
    db = Db(config, env)
    action = args.action
    if action == "init":
        out(db.init())
    elif action == "up":
        created = db.init()
        t0 = time.monotonic()
        db.compose("up", "-d", "--wait", "--wait-timeout", "120", "mongodb")
        healthy_after = round(time.monotonic() - t0, 2)
        result = db.configure()
        out({"init": created, "healthy_after_seconds": healthy_after, "configure": result})
        return EXIT_OK if result.get("ok") else EXIT_ERROR
    elif action == "down":
        db.compose("down")
        out({"down": db.project})
    elif action == "status":
        db.compose("ps", "-a")
    elif action == "configure":
        result = db.configure()
        out(result)
        return EXIT_OK if result.get("ok") else EXIT_ERROR
    elif action == "health":
        result = db.health()
        out(result)
        return EXIT_OK if result.get("ok") else EXIT_UNAVAILABLE
    elif action == "measure":
        out(db.measure())
    elif action == "logs":
        db.compose("logs", "--tail", "200")
    elif action == "destroy":
        if not args.yes:
            answer = input(f"Delete project {db.project} and {db.data} and {db.secrets}? Type the project name: ")
            if answer.strip() != db.project:
                return fail(EXIT_REFUSED, error="not_confirmed")
        db.compose("down", "--volumes", "--remove-orphans")
        for path in (db.data, db.secrets):
            if path.exists():
                shutil.rmtree(path)
        out({"destroyed": db.project})
    return EXIT_OK


# -------------------------------------------------------------------- api ---

def _private_dir(path: Path) -> None:
    if not path.exists():
        path.mkdir(mode=0o700)
    st = path.lstat()
    if not path.is_dir() or path.is_symlink() or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        raise SystemExit(fail(EXIT_CONFIG, error="state_directory_unsafe", path=path.name))


def _write_private_json(path: Path, document) -> None:
    tmp = path.with_name("." + path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(document, f, indent=2, sort_keys=True)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def _read_json(path: Path):
    st = path.lstat()
    if path.is_symlink() or st.st_mode & 0o077 or st.st_uid != os.geteuid():
        raise SystemExit(fail(EXIT_CONFIG, error="file_unsafe", file=path.name))
    return json.loads(path.read_text())


def api_init(db: Db) -> dict:
    created = db.init()["created"]
    for path in (db.api_dir, db.api_run, db.api_config, db.token_dir):
        existed = path.exists()
        _private_dir(path)
        if not existed:
            created.append(str(path.relative_to(db.config["state"]["root"])))
    clients, principals = db.api_config / "clients.json", db.api_config / "principals.json"
    if not clients.exists():
        _write_private_json(clients, {"version": 1, "clients": []})
        created.append("storage/api/config/clients.json")
    if not principals.exists():
        _write_private_json(principals, {"version": 1, "principals": {}})
        created.append("storage/api/config/principals.json")
    return {"created": created}


def _registry(db: Db):
    path = db.api_config / "clients.json"
    document = _read_json(path)
    serviceauth.parse_registry(document, environment=db.config["environment"], data_uid=db.config["data_uid"])
    return path, document


def cmd_api(args, config, env) -> int:
    db = Db(config, env)
    action = args.action
    if action == "init":
        out(api_init(db))
    elif action == "build":
        r = subprocess.run(["docker", "build", "-f", str(STORAGE_DIR / "api.Dockerfile"), "-t",
                            db.compose_env["RI_STORAGE_API_IMAGE"], "--label", "org.research-infra.component=storage-api",
                            str(REPO_DIR)], env=db.compose_env)
        if r.returncode:
            return fail(EXIT_ERROR, error="build_failed")
        inspect = subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}} {{.Architecture}} {{.Size}}",
                                  db.compose_env["RI_STORAGE_API_IMAGE"]], text=True, capture_output=True)
        image_id, arch, size = inspect.stdout.split()
        out({"image": db.compose_env["RI_STORAGE_API_IMAGE"], "id": image_id, "architecture": arch, "bytes": int(size)})
    elif action == "up":
        api_init(db)
        _registry(db)
        t0 = time.monotonic()
        db.compose("up", "-d", "--wait", "--wait-timeout", "120", "mongodb")
        configured = db.configure()
        if not configured.get("ok"):
            out({"configure": configured})
            return EXIT_ERROR
        t1 = time.monotonic()
        r = db.compose("up", "-d", "--wait", "--wait-timeout", "120", "api", check=False)
        status = subprocess.run(["docker", "inspect", "--format", "{{.State.Health.Status}}", db.api_container],
                                text=True, capture_output=True).stdout.strip()
        out({"configure": configured, "api_healthy_after_seconds": round(time.monotonic() - t1, 2),
             "total_seconds": round(time.monotonic() - t0, 2), "api_health": status or "absent",
             "socket": str(db.api_run / "api.sock")})
        return EXIT_OK if r.returncode == 0 and status == "healthy" else EXIT_UNAVAILABLE
    elif action == "down":
        db.compose("stop", "api")
        db.compose("rm", "-f", "api")
        out({"down": db.api_container})
    elif action == "status":
        db.compose("ps", "-a")
    elif action == "logs":
        db.compose("logs", "--tail", "200", "api")
    elif action == "health":
        r = subprocess.run(["docker", "exec", db.api_container, "python", "-m", "research_storage.healthcheck",
                            "--print"], text=True, capture_output=True)
        try:
            body = json.loads(r.stdout)
        except ValueError:
            return fail(EXIT_UNAVAILABLE, error="api_unreachable")
        out(body)
        return EXIT_OK if body.get("status") != "unavailable" else EXIT_UNAVAILABLE
    elif action == "measure":
        result = {}
        for name in (db.api_container, db.container):
            r = subprocess.run(["docker", "stats", "--no-stream", "--format", "{{json .}}", name], text=True,
                               capture_output=True)
            if r.returncode == 0 and r.stdout.strip():
                s = json.loads(r.stdout)
                result[name] = {"mem_usage": s.get("MemUsage"), "cpu": s.get("CPUPerc"), "pids": s.get("PIDs")}
        out(result)
    elif action == "socket":
        print(db.api_run / "api.sock")
    return EXIT_OK


def cmd_api_client(args, config, env) -> int:
    db = Db(config, env)
    path, document = _registry(db)
    clients = document["clients"]
    entry = next((c for c in clients if c["client_id"] == args.id), None) if args.id else None

    def issue(target) -> str:
        token = serviceauth.new_token()
        target["token_sha256"] = serviceauth.token_digest(token)
        token_path = db.token_dir / f"{target['client_id']}.token"
        fd = os.open(token_path.with_suffix(".tmp"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(token + "\n")
        os.replace(token_path.with_suffix(".tmp"), token_path)
        return str(token_path)

    if args.client_action == "list":
        out({"clients": [{k: v for k, v in c.items() if k != "token_sha256"} for c in clients]})
        return EXIT_OK
    if args.client_action == "add":
        if entry is not None:
            return fail(EXIT_REFUSED, error="client_exists")
        entry = {"client_id": args.id, "capabilities": sorted(set(args.capability)),
                 "peer_uids": sorted(set(args.peer_uid or [os.geteuid()])), "status": "active",
                 "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        if args.application:
            entry["application"] = args.application
        if args.expires_in is not None:
            entry["expires_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + args.expires_in))
        _private_dir(db.token_dir)
        token_path = issue(entry)
        clients.append(entry)
    elif entry is None:
        return fail(EXIT_REFUSED, error="no_such_client")
    elif args.client_action == "rotate":
        token_path = issue(entry)
    else:
        entry["status"] = "disabled" if args.client_action == "disable" else "active"
        token_path = None
    try:
        serviceauth.parse_registry(document, environment=db.config["environment"], data_uid=db.config["data_uid"])
    except ValueError as exc:
        return fail(EXIT_REFUSED, error="invalid_client", detail=str(exc))
    _write_private_json(path, document)
    result = {"client_id": entry["client_id"], "status": entry["status"]}
    if token_path:
        result["token_file"] = token_path
    out(result)
    return EXIT_OK


def cmd_principal(args, config, env) -> int:
    db = Db(config, env)
    path = db.api_config / "principals.json"
    document = _read_json(path)
    principals = validate_registry(document)
    if args.principal_action == "list":
        out(document)
        return EXIT_OK
    if not re.fullmatch(r"[0-9a-f]{32}", args.pid or ""):
        return fail(EXIT_REFUSED, error="principal_id must be 32 lowercase hex")
    if args.principal_action == "remove":
        principals.pop(args.pid, None)
    else:
        record = principals.get(args.pid, {"status": "active", "applications": {}})
        record["status"] = args.status
        if args.app is not None:
            record["applications"] = {app: ["user"] for app in args.app}
        principals[args.pid] = record
    validate_registry(document)
    _write_private_json(path, document)
    out({"principal_id": args.pid, "record": principals.get(args.pid), "source": "synthetic"})
    return EXIT_OK


def cmd_authz(args, config, env) -> int:
    db = Db(config, env)
    extra = []
    if args.action == "discard-pinned-shares":
        if args.confirm_environment != config["environment"]:
            return fail(EXIT_REFUSED, error="confirm_environment", detail="name this environment explicitly")
        extra = ["--discard-pinned-shares", "--confirm-environment", args.confirm_environment]
    if args.verify_refs:
        extra += ["--verify-refs", "--limit", str(args.limit)]
    r = subprocess.run(["docker", "exec", db.api_container, "python", "-m", "research_storage.reconcile", *extra],
                       text=True, capture_output=True)
    if r.returncode not in (0, 1):
        sys.stderr.write(r.stderr[-2000:])
    sys.stdout.write(r.stdout)
    return r.returncode


# -------------------------------------------------------------------- main ---

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="ri-storage", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--env", default=None)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("config").set_defaults(fn=cmd_config)
    sub.add_parser("validate").set_defaults(fn=cmd_validate)
    sub.add_parser("new-storage-id").set_defaults(fn=None)
    p = sub.add_parser("init-root")
    p.add_argument("--confirm-storage-id", required=True)
    p.add_argument("--allow-existing-empty", action="store_true")
    p.set_defaults(fn=cmd_init_root)
    p = sub.add_parser("rebind-root")
    p.add_argument("--confirm-storage-id", required=True)
    p.set_defaults(fn=cmd_rebind_root)
    sub.add_parser("init-aux").set_defaults(fn=cmd_init_aux)
    p = sub.add_parser("provision")
    p.add_argument("kind", choices=["principal", "project"])
    p.add_argument("id")
    p.set_defaults(fn=cmd_provision)
    for name, fn in (("ls", cmd_ls), ("stat", cmd_stat)):
        p = sub.add_parser(name)
        p.add_argument("space")
        p.add_argument("path", nargs="?", default="")
        p.set_defaults(fn=fn)
    p = sub.add_parser("sweep-staging")
    p.add_argument("--older-than", type=float, default=86400.0)
    p.set_defaults(fn=cmd_sweep)
    p = sub.add_parser("db")
    p.add_argument("action", choices=["init", "up", "down", "status", "configure", "health", "measure", "logs",
                                      "destroy"])
    p.add_argument("--yes", action="store_true")
    p.set_defaults(fn=cmd_db)
    p = sub.add_parser("api")
    api_sub = p.add_subparsers(dest="action", required=True)
    for name in ("init", "build", "up", "down", "status", "logs", "health", "measure", "socket"):
        api_sub.add_parser(name).set_defaults(fn=cmd_api)
    c = api_sub.add_parser("client")
    client_sub = c.add_subparsers(dest="client_action", required=True)
    add = client_sub.add_parser("add")
    add.add_argument("id")
    add.add_argument("--application")
    add.add_argument("--capability", action="append", default=[],
                     choices=sorted(serviceauth.CAPABILITIES))
    add.add_argument("--peer-uid", type=int, action="append")
    add.add_argument("--expires-in", type=int)
    add.set_defaults(fn=cmd_api_client)
    for name in ("rotate", "disable", "enable"):
        q = client_sub.add_parser(name)
        q.add_argument("id")
        q.set_defaults(fn=cmd_api_client)
    client_sub.add_parser("list").set_defaults(fn=cmd_api_client, id=None)
    p = sub.add_parser("principal")
    principal_sub = p.add_subparsers(dest="principal_action", required=True)
    q = principal_sub.add_parser("set")
    q.add_argument("pid")
    q.add_argument("--status", choices=["active", "disabled"], required=True)
    q.add_argument("--app", action="append")
    q.set_defaults(fn=cmd_principal)
    q = principal_sub.add_parser("remove")
    q.add_argument("pid")
    q.set_defaults(fn=cmd_principal)
    principal_sub.add_parser("list").set_defaults(fn=cmd_principal, pid=None)
    p = sub.add_parser("authz")
    p.add_argument("action", choices=["reconcile", "discard-pinned-shares"])
    p.add_argument("--verify-refs", action="store_true", help="reconcile: resolve every active reference")
    p.add_argument("--limit", type=int, default=10000)
    p.add_argument("--confirm-environment", help="discard-pinned-shares: the environment name (dev or acceptance)")
    p.set_defaults(fn=cmd_authz)
    args = parser.parse_args(argv)
    if args.command == "new-storage-id":
        print(uuid.uuid4())
        return EXIT_OK
    env_path = args.env or default_env()
    try:
        env = cfg.read_env_file(env_path)
        config = cfg.load(env)
    except FileNotFoundError:
        return fail(EXIT_CONFIG, error="env_file_not_found")
    except cfg.ConfigError as exc:
        return fail(EXIT_CONFIG, error="invalid_configuration", detail=str(exc))
    return args.fn(args, config, env)
