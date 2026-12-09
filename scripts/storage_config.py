#!/usr/bin/env python3
"""Reference parser for the deployment storage configuration (RI_* variables).

Turns an environment (or an env file) into a storage-config document
(contracts/schemas/storage-config.schema.json) and applies the cross-field rules
that JSON Schema cannot express. The storage service and the host mount service
will use this same logic (moved into their package in RI-3a / RI-5), so both
derive every persistent path from ONE configuration.

It only parses. It never touches the filesystem: mount, marker and ownership
checks happen at service start-up, where failure is fail-closed.

    scripts/storage_config.py deploy/env/workstation-local.env.example
"""
from __future__ import annotations

import json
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
# Variables owned by other parts of the deployment (identity, ports, tokens). They are
# allowed in the same env file but are not part of the storage configuration.
OTHER_PREFIXES = ("RI_IDENTITY_", "RI_MONGODB_", "RI_PORT_", "RI_COMPOSE_", "RI_TOKEN_FILE_", "RI_IMAGE_")


class ConfigError(ValueError):
    pass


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


def _within(path: str, parent: str) -> bool:
    return path == parent or parent == "/" or path.startswith(parent.rstrip("/") + "/")


def cross_field_errors(config: dict) -> list[str]:
    """Rules JSON Schema cannot express. Run after schema validation."""
    errors = []
    p = config["persistent"]
    if p.get("required_mount") and not _within(p["root"], p["required_mount"]):
        errors.append("persistent.root must lie beneath persistent.required_mount")
    for section in ("scratch", "state"):
        rm = config[section].get("required_mount")
        if rm and not _within(config[section]["root"], rm):
            errors.append(f"{section}.root must lie beneath {section}.required_mount")
    roots = {"persistent": p["root"], "scratch": config["scratch"]["root"],
             "state": config["state"]["root"], "views": config["views"]["root"]}
    names = list(roots)
    for i, a in enumerate(names):
        if roots[a] == "/":
            errors.append(f"{a}.root must not be /")
        for b in names[i + 1:]:
            if _within(roots[a], roots[b]) or _within(roots[b], roots[a]):
                errors.append(f"{a}.root and {b}.root overlap ({roots[a]}, {roots[b]})")
    if config["scratch"]["warn_percent"] > config["scratch"]["critical_percent"]:
        errors.append("scratch.warn_percent must not exceed scratch.critical_percent")
    if config["scratch"]["enforcement"] != "monitor_only" and config["scratch"]["per_principal_limit_bytes"] == 0:
        errors.append("scratch enforcement needs per_principal_limit_bytes > 0")
    if config["environment"] == "production" and p["mode"] == "external" and not p.get("mount_source"):
        errors.append("production external storage must pin persistent.mount_source")
    return errors


def main(argv) -> int:
    if len(argv) != 2:
        print(__doc__)
        return 2
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import validate_contracts as vc
    try:
        config = from_env(read_env_file(argv[1]))
    except ConfigError as exc:
        print("FAIL", exc)
        return 1
    schemas = vc.load_schemas()
    errors = [f"{e.json_path}: {e.message}" for e in vc.validator_for("storage-config.schema.json", schemas).iter_errors(config)]
    errors += [] if errors else cross_field_errors(config)
    print(json.dumps(config, indent=2))
    for e in errors:
        print("FAIL", e)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
