"""Test-process isolation (pattern from Spark Chat V2 tests/isolation.py, reduced).

Installed before any test runs: refuses, via sys.addaudithook, every network connect
and name resolution, the Docker socket, and subprocesses of container engines.
Contract tests are pure; anything reaching infrastructure is a bug. A refusal is
recorded and fails the run even if a library swallowed the exception.
"""
from __future__ import annotations

import os
import socket
import sys

DENIED_PROGRAMS = frozenset({"docker", "podman", "mount", "umount", "nsenter", "mongosh", "kcadm.sh"})
violations: list[str] = []
_installed = False


class IsolationViolation(PermissionError):
    pass


def _refuse(message: str):
    violations.append(message)
    raise IsolationViolation(f"test isolation: {message}")


def _hook(event, args):
    if event == "subprocess.Popen":
        argv = args[1] if isinstance(args[1], (list, tuple)) else [args[1]]
        program = os.path.basename(os.fsdecode(args[0] or argv[0]))
        if program in DENIED_PROGRAMS:
            _refuse(f"subprocess {program}")
    elif event == "socket.getaddrinfo":
        _refuse(f"name resolution {args[0]!r}")
    elif event == "socket.connect":
        sock, address = args
        if sock.family == socket.AF_UNIX:
            _refuse(f"unix socket {address!r}")
        _refuse(f"connect {address!r}")


def install() -> None:
    global _installed
    if not _installed:
        sys.addaudithook(_hook)
        _installed = True
