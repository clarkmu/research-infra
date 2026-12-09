"""Run the test suite with the isolation guard installed first."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tests import isolation  # noqa: E402

isolation.install()
suite = unittest.defaultTestLoader.discover(str(ROOT / "tests"), top_level_dir=str(ROOT))
result = unittest.TextTestRunner(verbosity=1).run(suite)
if isolation.violations:
    print("ISOLATION VIOLATIONS:", *isolation.violations, sep="\n  ")
sys.exit(0 if result.wasSuccessful() and not isolation.violations else 1)
