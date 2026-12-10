"""Disposable storage roots for the RI-3a tests (offline unit tests and the live harness)."""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "storage"))

from research_storage import config as cfg  # noqa: E402
from research_storage import initroot  # noqa: E402
from research_storage.engine import StorageEngine  # noqa: E402
from research_storage.service import ServiceSettings  # noqa: E402

FAST = ServiceSettings(workers=8, operation_timeout=10.0, long_timeout=600.0, probe_interval=0.2, probe_timeout=2.0)
PID = "a1" * 16
PID2 = "b2" * 16
PROJECT = "c3" * 16


def make_env(base: str, *, persistent: str | None = None, **overrides) -> dict:
    env = {"RI_ENVIRONMENT": "dev", "RI_DATA_UID": str(os.geteuid()), "RI_DATA_GID": str(os.getegid()),
           "RI_STORAGE_MODE": "local", "RI_STORAGE_ROOT": persistent or f"{base}/persistent",
           "RI_STORAGE_ID": str(uuid.uuid4()), "RI_SCRATCH_ROOT": f"{base}/scratch", "RI_STATE_ROOT": f"{base}/state",
           "RI_VIEWS_ROOT": f"{base}/views"}
    env.update(overrides)
    return env


class Deployment:
    """A disposable deployment: aux roots, an initialized persistent root, an engine."""

    def __init__(self, base: str | None = None, *, persistent_parent: str | None = None, init: bool = True,
                 settings: ServiceSettings = FAST, **overrides):
        self.owned = base is None
        self.base = base or tempfile.mkdtemp(prefix="ri-acc-ri3a-")
        os.chmod(self.base, 0o700)
        for name in ("scratch", "state"):
            os.makedirs(f"{self.base}/{name}", mode=0o700, exist_ok=True)
        persistent = f"{persistent_parent}/persistent" if persistent_parent else None
        self.env = make_env(self.base, persistent=persistent, **overrides)
        self.config = cfg.load(self.env)
        self.root = self.config["persistent"]["root"]
        self.init_result = initroot.initialize_persistent_root(self.config) if init else None
        self.settings = settings
        self.engine: StorageEngine | None = None

    def start(self) -> StorageEngine:
        self.engine = StorageEngine(self.config, self.settings)
        self.engine.start()
        return self.engine

    def path(self, *parts: str) -> str:
        return os.path.join(self.root, *parts)

    def personal(self, pid: str = PID, *parts: str) -> str:
        return self.path("users", pid, "personal", *parts)

    def close(self) -> None:
        if self.engine is not None:
            self.engine.stop()
        if self.owned:
            remove_tree(self.base)


def remove_tree(path: str) -> None:
    """Remove a disposable tree, restoring permissions a test removed."""
    for dirpath, dirnames, _ in os.walk(path):
        for d in dirnames:
            full = os.path.join(dirpath, d)
            if not os.path.islink(full):
                try:
                    os.chmod(full, 0o700)
                except OSError:
                    pass
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    shutil.rmtree(path, ignore_errors=True)


def tree_listing(path: str) -> list[str]:
    """Every path beneath ``path`` (for zero-files-created checks)."""
    out = []
    for dirpath, dirnames, filenames in os.walk(path):
        for name in dirnames + filenames:
            out.append(os.path.relpath(os.path.join(dirpath, name), path))
    return sorted(out)
