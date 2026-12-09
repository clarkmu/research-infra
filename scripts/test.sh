#!/usr/bin/env bash
# Isolated checks only: contract validation and unit tests. No network, Docker, MongoDB,
# NAS or host mounts are touched (tests/isolation.py enforces this).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PY="${RI_PYTHON:-python3}"
"$PY" -I "$ROOT/scripts/validate_contracts.py"
"$PY" -I "$ROOT/tests/run.py"
