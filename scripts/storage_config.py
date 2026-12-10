#!/usr/bin/env python3
"""Reference parser for the deployment storage configuration (RI_* variables).

Since RI-3a the implementation lives in ``storage/research_storage/config.py`` (used by
the storage engine and ``storage/bin/ri-storage``); this script re-exports it and keeps
its command-line behaviour. It only parses: it never touches the filesystem (physical
validation is ``storage/bin/ri-storage validate``).

    scripts/storage_config.py deploy/env/workstation-local.env.example
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "storage"))

from research_storage.config import (  # noqa: E402,F401  (re-exported)
    OTHER_PREFIXES, PLACEHOLDER_STORAGE_ID, VARS, ConfigError, cross_field_errors, from_env,
    read_env_file, schema_errors,
)
from research_storage.config import within as _within  # noqa: E402,F401


def main(argv) -> int:
    if len(argv) != 2:
        print(__doc__)
        return 2
    try:
        config = from_env(read_env_file(argv[1]))
    except ConfigError as exc:
        print("FAIL", exc)
        return 1
    errors = schema_errors(config)
    errors += [] if errors else cross_field_errors(config)
    print(json.dumps(config, indent=2))
    for e in errors:
        print("FAIL", e)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
