"""Read-only filesystem probe for storage/scripts/acceptance.py (RI-3a).

Runs inside a disposable, unprivileged container (no network) where the persistent root is
bind-mounted read-only at its host path. The image has no jsonschema, so the configuration
is parsed and cross-checked without the schema step. Prints one JSON line.
"""
import json
import os
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, "/repo/storage")

from research_storage import config as cfg  # noqa: E402
from research_storage import rootcheck as rc  # noqa: E402
from research_storage.engine import StorageEngine  # noqa: E402
from research_storage.errors import StorageError  # noqa: E402
from research_storage.service import ServiceSettings  # noqa: E402

env = json.loads(os.environ["RI3A_ENV"])
for name in ("RI_SCRATCH_ROOT", "RI_STATE_ROOT"):
    os.makedirs(env[name], mode=0o700, exist_ok=True)
config = cfg.from_env(env)
assert not cfg.cross_field_errors(config), cfg.cross_field_errors(config)
pid = os.environ["RI3A_PID"]
space = f"personal:{pid}"
out = {"euid": os.geteuid()}
try:
    root = rc.validate_persistent_root(config)
    out["validation"] = "ok"
    out["root_fstype"] = root.fstype
    os.close(root.fd)
except rc.RootValidationError as exc:
    out["validation"] = exc.reason
engine = StorageEngine(config, ServiceSettings(probe_interval=5, probe_timeout=5))
out["available"] = engine.start()["available"]


def attempt(name, fn):
    try:
        fn()
        out[name] = "ok"
    except StorageError as exc:
        out[name] = {"code": exc.code, "category": exc.category, "retryable": exc.retryable}


attempt("list", lambda: engine.list_directory(space, ""))
attempt("read", lambda: engine.read_bytes(space, "readme.txt"))
attempt("mkdir", lambda: engine.make_directory(space, "new-dir"))
attempt("create", lambda: engine.create_file(space, "", "new.txt", [b"x"]))
attempt("rename", lambda: engine.rename(space, "readme.txt", "renamed.txt"))
attempt("provision", lambda: engine.provision_principal("e" * 32))
engine.stop()
print(json.dumps(out))
