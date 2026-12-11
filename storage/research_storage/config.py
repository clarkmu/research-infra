"""Deployment storage configuration (RI_* variables).

Moved here from ``scripts/storage_config.py`` (RI-0) in RI-3a; that script is now a thin
wrapper around this module, so the storage engine, the operator CLI and (in RI-5) the
host mount service derive every persistent path from ONE configuration.

It turns an environment (or an env file) into a ``storage-config`` document
(``contracts/schemas/storage-config.schema.json``), validates it against that schema, and
applies the cross-field rules JSON Schema cannot express. It never touches the
filesystem: the physical checks are in ``rootcheck``.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

VARS = {
    "RI_ENVIRONMENT", "RI_DATA_UID", "RI_DATA_GID",
    "RI_STORAGE_MODE", "RI_STORAGE_ROOT", "RI_STORAGE_ID", "RI_STORAGE_REQUIRED_MOUNT",
    "RI_STORAGE_MOUNT_FSTYPE", "RI_STORAGE_MOUNT_SOURCE",
    "RI_SCRATCH_ROOT", "RI_SCRATCH_REQUIRED_MOUNT", "RI_SCRATCH_PER_PRINCIPAL_LIMIT_BYTES",
    "RI_SCRATCH_ENFORCEMENT", "RI_SCRATCH_WARN_PERCENT", "RI_SCRATCH_CRITICAL_PERCENT",
    "RI_SCRATCH_CLEANUP_AFTER_STOP_SECONDS",
    "RI_STATE_ROOT", "RI_STATE_REQUIRED_MOUNT", "RI_VIEWS_ROOT",
}
# Variables owned by other parts of the deployment (identity, MongoDB, ports, tokens). They
# are allowed in the same env file but are not part of the storage configuration.
OTHER_PREFIXES = ("RI_IDENTITY_", "RI_MONGODB_", "RI_PORT_", "RI_COMPOSE_", "RI_TOKEN_FILE_", "RI_IMAGE_",
                  "RI_STORAGE_API_", "RI_HOSTMOUNT_")

# The all-zero version-4 UUID used by the env examples. It is schema-valid on purpose (the
# examples must validate) but is refused wherever a real root is validated or initialized.
PLACEHOLDER_STORAGE_ID = "00000000-0000-4000-8000-000000000000"

REPO = Path(__file__).resolve().parents[2]
CONTRACTS = Path(os.environ.get("RI_CONTRACTS_DIR") or REPO / "contracts")


class ConfigError(ValueError):
    """The configuration is invalid. Never retried; an operator must fix it."""


def read_env_file(path: str | Path) -> dict[str, str]:
    """KEY=VALUE lines; '#' comments; no shell expansion or quoting rules."""
    env = {}
    for number, line in enumerate(Path(path).read_text().splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise ConfigError(f"{path}:{number}: expected KEY=VALUE")
        key, value = line.split("=", 1)
        env[key.strip()] = value.strip()
    return env


def _int(env, name, default=None):
    value = env.get(name, "")
    if value == "":
        if default is None:
            raise ConfigError(f"{name} is required")
        return default
    try:
        return int(value)
    except ValueError:
        raise ConfigError(f"{name} must be an integer") from None


def from_env(env: dict[str, str]) -> dict:
    unknown = sorted(k for k in env if k.startswith("RI_") and k not in VARS and not k.startswith(OTHER_PREFIXES))
    if unknown:
        raise ConfigError(f"unknown variable(s): {', '.join(unknown)}")

    def req(name):
        if not env.get(name):
            raise ConfigError(f"{name} is required (no default)")
        return env[name]

    def opt(name):
        return env.get(name) or None

    persistent = {"mode": req("RI_STORAGE_MODE"), "root": req("RI_STORAGE_ROOT"), "storage_id": req("RI_STORAGE_ID")}
    for key, name in (("required_mount", "RI_STORAGE_REQUIRED_MOUNT"), ("mount_fstype", "RI_STORAGE_MOUNT_FSTYPE"),
                      ("mount_source", "RI_STORAGE_MOUNT_SOURCE")):
        if opt(name):
            persistent[key] = env[name]
    scratch = {
        "root": req("RI_SCRATCH_ROOT"),
        "per_principal_limit_bytes": _int(env, "RI_SCRATCH_PER_PRINCIPAL_LIMIT_BYTES", 0),
        "enforcement": env.get("RI_SCRATCH_ENFORCEMENT") or "monitor_only",
        "warn_percent": _int(env, "RI_SCRATCH_WARN_PERCENT", 80),
        "critical_percent": _int(env, "RI_SCRATCH_CRITICAL_PERCENT", 95),
        "cleanup_after_stop_seconds": _int(env, "RI_SCRATCH_CLEANUP_AFTER_STOP_SECONDS", 86400),
    }
    if opt("RI_SCRATCH_REQUIRED_MOUNT"):
        scratch["required_mount"] = env["RI_SCRATCH_REQUIRED_MOUNT"]
    state = {"root": req("RI_STATE_ROOT")}
    if opt("RI_STATE_REQUIRED_MOUNT"):
        state["required_mount"] = env["RI_STATE_REQUIRED_MOUNT"]
    return {
        "environment": req("RI_ENVIRONMENT"),
        "data_uid": _int(env, "RI_DATA_UID"),
        "data_gid": _int(env, "RI_DATA_GID"),
        "persistent": persistent,
        "scratch": scratch,
        "state": state,
        "views": {"root": req("RI_VIEWS_ROOT")},
    }


def within(path: str, parent: str) -> bool:
    return path == parent or parent == "/" or path.startswith(parent.rstrip("/") + "/")


def cross_field_errors(config: dict) -> list[str]:
    """Rules JSON Schema cannot express. Run after schema validation."""
    errors = []
    p = config["persistent"]
    if p.get("required_mount") and not within(p["root"], p["required_mount"]):
        errors.append("persistent.root must lie beneath persistent.required_mount")
    if p.get("required_mount") and p["root"] == p["required_mount"]:
        # The marker would sit in the mount's own root directory, shared with every other
        # tree on the export; RI-3a requires a dedicated subdirectory.
        errors.append("persistent.root must be a subdirectory of persistent.required_mount, not the mountpoint")
    for section in ("scratch", "state"):
        rm = config[section].get("required_mount")
        if rm and not within(config[section]["root"], rm):
            errors.append(f"{section}.root must lie beneath {section}.required_mount")
    roots = {"persistent": p["root"], "scratch": config["scratch"]["root"],
             "state": config["state"]["root"], "views": config["views"]["root"]}
    names = list(roots)
    for i, a in enumerate(names):
        if roots[a] == "/":
            errors.append(f"{a}.root must not be /")
        for b in names[i + 1:]:
            if within(roots[a], roots[b]) or within(roots[b], roots[a]):
                errors.append(f"{a}.root and {b}.root overlap ({roots[a]}, {roots[b]})")
    # RI-3a: scratch, infrastructure state and views never live on the persistent (NAS)
    # filesystem: databases are never on the NAS, and scratch is local by design.
    if p.get("required_mount"):
        for name in ("scratch", "state", "views"):
            if within(roots[name], p["required_mount"]):
                errors.append(f"{name}.root must not lie beneath persistent.required_mount ({p['required_mount']})")
    if config["scratch"]["warn_percent"] > config["scratch"]["critical_percent"]:
        errors.append("scratch.warn_percent must not exceed scratch.critical_percent")
    if config["scratch"]["enforcement"] != "monitor_only" and config["scratch"]["per_principal_limit_bytes"] == 0:
        errors.append("scratch enforcement needs per_principal_limit_bytes > 0")
    if config["environment"] == "production" and p["mode"] == "external" and not p.get("mount_source"):
        errors.append("production external storage must pin persistent.mount_source")
    return errors


def schema_errors(config: dict) -> list[str]:
    """Validate against contracts/schemas/storage-config.schema.json (offline)."""
    scripts = str(REPO / "scripts")
    if scripts not in sys.path:
        sys.path.insert(0, scripts)
    import validate_contracts as vc  # needs jsonschema; absence fails closed (ImportError)
    validator = vc.validator_for("storage-config.schema.json", vc.load_schemas())
    return [f"{e.json_path}: {e.message}" for e in validator.iter_errors(config)]


def load(source: str | Path | dict[str, str]) -> dict:
    """Parse and fully validate a configuration; raises ConfigError listing every problem."""
    env = source if isinstance(source, dict) else read_env_file(source)
    config = from_env(env)
    errors = schema_errors(config)
    errors += [] if errors else cross_field_errors(config)
    if errors:
        raise ConfigError("; ".join(errors))
    return config


def env_extra(source: str | Path | dict[str, str], prefix: str) -> dict[str, str]:
    """The variables of another component (e.g. RI_MONGODB_) from the same env file."""
    env = source if isinstance(source, dict) else read_env_file(source)
    return {k: v for k, v in env.items() if k.startswith(prefix)}
