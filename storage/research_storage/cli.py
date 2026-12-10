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

The env file defaults to $RI_ENV_FILE, then ~/.config/research-infra/dev.env.
Production is refused (RI-3a has no production deployment).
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
from .engine import StorageEngine, public
from .errors import StorageError

STORAGE_DIR = Path(__file__).resolve().parents[1]
COMPOSE = STORAGE_DIR / "compose.yaml"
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
        for var in ("DOCKER_HOST", "DOCKER_CONFIG"):
            if var in os.environ:
                self.compose_env[var] = os.environ[var]

    def compose(self, *args, capture=False, check=True):
        cmd = ["docker", "compose", "-f", str(COMPOSE), "--project-directory", str(STORAGE_DIR), *args]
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
        db.compose("up", "-d", "--wait", "--wait-timeout", "120")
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
