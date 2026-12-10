"""Offline checks of the RI-2 host propagation test tooling (no root, no Docker, no mounts).

They cover the parts that must hold before an operator runs the harness as root:
the disposable-path guard, the config parser's refusals, relative-path syntax,
mountinfo parsing, the mount-class flag table and the absence of site values in code.
"""
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "scripts" / "host-propagation-test"
sys.path.insert(0, str(TOOL))

import mountlib as m  # noqa: E402
import ri2_host_test as h  # noqa: E402

CFG = {"RI2_NAS_MOUNT": "/srv/example-nas", "RI2_NAS_SOURCE": "nas.example:/export", "RI2_NAS_ADDR": "192.0.2.10",
       "RI2_NAS_PORTS": "2049,111", "RI2_IMAGE": "example/student:dev", "RI2_SMALL_IMAGE": "python:3.12-slim",
       "RI2_DATA_UID": "61990", "RI2_DATA_GID": "61990"}
RUN_ID = "ri2-20261209T000000Z-abcdef"


class GuardTests(unittest.TestCase):
    def setUp(self):
        self.run_ = h.Run(CFG, RUN_ID)

    def test_bases(self):
        self.assertEqual(self.run_.bases, (f"/run/ri-acc-ri2/{RUN_ID}", f"/var/tmp/ri-acc-ri2/{RUN_ID}",
                                           f"/srv/example-nas/ri-acc-ri2/{RUN_ID}"))

    def test_refuses_outside(self):
        for p in ("/", "/run", "/run/ri-acc-ri2", "/var/tmp/ri-acc-ri2", "/srv/example-nas",
                  "/srv/example-nas/spark-chat-v2", "/home", "/var/lib/docker", f"/run/ri-acc-ri2/{RUN_ID}/../x",
                  f"/run/ri-acc-ri2/{RUN_ID}x", "/run/ri-acc-ri2/ri2-20261209T000000Z-000000/views", "relative/path",
                  f"/run/ri-acc-ri2/{RUN_ID}/a//b", f"/run/ri-acc-ri2/{RUN_ID}/a/./b"):
            with self.subTest(p=p), self.assertRaises(m.Refused):
                self.run_.disposable(p)

    def test_accepts_inside(self):
        for p in (f"/run/ri-acc-ri2/{RUN_ID}", f"/run/ri-acc-ri2/{RUN_ID}/views/alice1/Shared/x",
                  f"/srv/example-nas/ri-acc-ri2/{RUN_ID}/persistent"):
            self.assertEqual(self.run_.disposable(p), p)

    def test_refuses_symlink_component(self):
        with tempfile.TemporaryDirectory() as d:
            base = os.path.join(d, "base")
            os.mkdir(base)
            os.symlink("/etc", os.path.join(base, "evil"))
            r = h.Run(dict(CFG, RI2_NAS_MOUNT=d), RUN_ID)
            r.bases = (base,)
            self.assertEqual(r.disposable(os.path.join(base, "ok")), os.path.join(base, "ok"))
            with self.assertRaises(m.Refused):
                r.disposable(os.path.join(base, "evil", "passwd"))

    def test_run_id_pattern(self):
        for bad in ("../../etc", "ri2-x", f"{RUN_ID}/..", "ri2-20261209T000000Z-ABCDEF"):
            with self.subTest(bad=bad), self.assertRaises(SystemExit):
                h.Run(CFG, bad)


class ConfigTests(unittest.TestCase):
    def load(self, text):
        with tempfile.NamedTemporaryFile("w", suffix=".env", delete=False) as f:
            f.write(text)
        try:
            return h.load_config(f.name)
        finally:
            os.unlink(f.name)

    def test_example_parses(self):
        cfg = h.load_config(str(ROOT / "deploy" / "env" / "ri2-host-test.conf.example"))
        self.assertEqual(cfg["RI2_DATA_UID"], "61990")

    def test_refusals(self):
        good = "\n".join(f"{k}={v}" for k, v in CFG.items())
        for bad in (good + "\nRI2_EXTRA=1", good.replace("RI2_IMAGE=example/student:dev", "RI2_IMAGE=x;rm -rf /"),
                    good.replace("RI2_DATA_UID=61990", "RI2_DATA_UID=0"), good.replace("RI2_DATA_UID=61990", "RI2_DATA_UID=1000"),
                    good.replace("RI2_NAS_MOUNT=/srv/example-nas", "RI2_NAS_MOUNT=/srv/$(id)"),
                    good.replace("RI2_NAS_PORTS=2049,111", "RI2_NAS_PORTS=2049;111"),
                    "\n".join(l for l in good.splitlines() if not l.startswith("RI2_NAS_ADDR"))):
            with self.subTest(bad=bad[-40:]), self.assertRaises(SystemExit):
                self.load(bad)


class MountlibTests(unittest.TestCase):
    def test_relpath(self):
        for ok in ("users/a/personal", "projects/x/files", "a"):
            self.assertEqual(m.check_relpath(ok), ok)
        for bad in ("", "/abs", "a/../b", "a//b", "./a", "a/.", "a\x00b", "..", "a/"):
            with self.subTest(bad=bad), self.assertRaises(m.Refused):
                m.check_relpath(bad)

    def test_parse_mountinfo(self):
        line = ("612 590 0:52 /users/x/personal /research/Personal rw,nosuid,nodev,nosymfollow,relatime master:301 - "
                "nfs host:/export\\040x rw,vers=3\n")
        e = m.parse_mountinfo(line)[0]
        self.assertEqual(e["mountpoint"], "/research/Personal")
        self.assertEqual(m.flags_of(e), ["nodev", "nosuid", "nosymfollow", "rw"])
        self.assertEqual(m.propagation_of(e), "master:301")
        self.assertEqual(e["source"], "host:/export x")

    def test_class_flags(self):
        for cls, flags in m.CLASS_FLAGS.items():
            self.assertIn("nosuid", flags, cls)
            self.assertIn("nodev", flags, cls)
        for cls in ("share", "generated", "project_ro"):
            self.assertIn("ro", m.CLASS_FLAGS[cls])
            self.assertIn("nosymfollow", m.CLASS_FLAGS[cls])
        self.assertIn("noexec", m.CLASS_FLAGS["generated"])
        self.assertNotIn("noexec", m.CLASS_FLAGS["project_rw"])

    def test_no_site_values_in_tooling(self):
        site = ("10.10.50.2", "/volume1/research", "/mnt/nas")
        for p in list(TOOL.rglob("*.py")) + list(TOOL.rglob("*.R")):
            text = p.read_text()
            for v in site:
                self.assertNotIn(v, text, f"{p.relative_to(ROOT)} contains {v}")


if __name__ == "__main__":
    unittest.main()
