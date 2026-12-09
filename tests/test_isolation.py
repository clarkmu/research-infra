from __future__ import annotations

import socket
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tests import isolation  # noqa: E402


@unittest.skipUnless(isolation._installed, "run through tests/run.py")
class IsolationGuard(unittest.TestCase):
    def tearDown(self):
        isolation.violations.clear()

    def test_tcp_connect_refused(self):
        with socket.socket() as s, self.assertRaises(isolation.IsolationViolation):
            s.connect(("127.0.0.1", 27017))

    def test_docker_socket_refused(self):
        with socket.socket(socket.AF_UNIX) as s, self.assertRaises(isolation.IsolationViolation):
            s.connect("/var/run/docker.sock")

    def test_container_engine_refused(self):
        import subprocess
        with self.assertRaises(isolation.IsolationViolation):
            subprocess.run(["docker", "ps"], check=False)
