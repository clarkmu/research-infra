"""Storage-configuration rules: one configured root, explicit local mode, no overlap."""
from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import storage_config as sc  # noqa: E402
import validate_contracts as vc  # noqa: E402

ENV_DIR = ROOT / "deploy" / "env"


class StorageConfig(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.validator = vc.validator_for("storage-config.schema.json", vc.load_schemas())
        cls.envs = {p.name: sc.read_env_file(p) for p in sorted(ENV_DIR.glob("*.env.example"))}

    def check(self, env):
        config = sc.from_env(env)
        errors = [e.message for e in self.validator.iter_errors(config)]
        return config, errors or sc.cross_field_errors(config)

    def test_the_examples_are_valid(self):
        self.assertEqual(set(self.envs), {"dgx-spark-nas.env.example", "workstation-local.env.example",
                                          "dev-isolated.env.example", "dep1-demo-nas.env.example"})
        for name, env in self.envs.items():
            self.assertEqual(self.check(env)[1], [], name)

    def test_examples_match_contract_examples(self):
        import json
        for name, env in self.envs.items():
            stem = name.removesuffix(".env.example")
            expected = json.loads((vc.EXAMPLES / "valid" / "storage-config" / f"{stem}.json").read_text())
            self.assertEqual(sc.from_env(env), expected, name)

    def test_modes(self):
        dgx = self.envs["dgx-spark-nas.env.example"]
        local = self.envs["workstation-local.env.example"]
        self.assertEqual(sc.from_env(dgx)["persistent"]["mode"], "external")
        self.assertEqual(sc.from_env(local)["persistent"]["mode"], "local")
        self.assertNotIn("required_mount", sc.from_env(local)["persistent"])

    def test_no_default_mode(self):
        env = dict(self.envs["workstation-local.env.example"])
        del env["RI_STORAGE_MODE"]
        with self.assertRaises(sc.ConfigError):
            sc.from_env(env)

    def test_external_requires_mount_validation(self):
        env = dict(self.envs["dgx-spark-nas.env.example"])
        for name in ("RI_STORAGE_REQUIRED_MOUNT", "RI_STORAGE_MOUNT_FSTYPE"):
            broken = dict(env)
            del broken[name]
            self.assertNotEqual(self.check(broken)[1], [], name)

    def test_root_beneath_required_mount(self):
        env = dict(self.envs["dgx-spark-nas.env.example"], RI_STORAGE_ROOT="/srv/elsewhere")
        self.assertIn("persistent.root must lie beneath persistent.required_mount", self.check(env)[1])

    def test_roots_do_not_overlap(self):
        base = self.envs["dev-isolated.env.example"]
        for var, value in (("RI_SCRATCH_ROOT", "/srv/ri-dev/persistent/scratch"),
                           ("RI_STATE_ROOT", "/srv/ri-dev/persistent/db"),
                           ("RI_VIEWS_ROOT", "/srv/ri-dev/persistent"),
                           ("RI_STORAGE_ROOT", "/srv/ri-dev")):
            errors = self.check(dict(base, **{var: value}))[1]
            self.assertTrue(any("overlap" in e for e in errors), (var, errors))

    def test_sibling_prefix_is_not_overlap(self):
        env = dict(self.envs["dev-isolated.env.example"], RI_SCRATCH_ROOT="/srv/ri-dev/persistent2")
        self.assertEqual(self.check(env)[1], [])

    def test_unknown_variable_refused(self):
        env = dict(self.envs["dev-isolated.env.example"], RI_STORAGE_ROOOT="/typo")
        with self.assertRaises(sc.ConfigError):
            sc.from_env(env)

    def test_production_external_pins_source(self):
        env = dict(self.envs["dgx-spark-nas.env.example"])
        del env["RI_STORAGE_MOUNT_SOURCE"]
        self.assertIn("production external storage must pin persistent.mount_source", self.check(env)[1])

    def test_scratch_thresholds(self):
        env = dict(self.envs["dev-isolated.env.example"], RI_SCRATCH_WARN_PERCENT="95", RI_SCRATCH_CRITICAL_PERCENT="90")
        self.assertTrue(self.check(env)[1])

    def test_no_application_code_hardcodes_site_storage(self):
        """Site-specific storage values may appear only in env examples and documentation."""
        site = ("10.10.50.2", "/volume1/research", "/mnt/nas")
        for path in list(ROOT.glob("scripts/*.py")) + list(ROOT.glob("contracts/schemas/*.json")) + \
                list(ROOT.glob("contracts/openapi/*.yaml")) + list(ROOT.glob("storage/**/*.py")) + \
                list(ROOT.glob("storage/**/*.js")) + list(ROOT.glob("storage/*.yaml")) + [ROOT / "storage/bin/ri-storage"]:
            text = path.read_text()
            for value in site:
                self.assertNotIn(value, text, f"{path.relative_to(ROOT)} contains {value}")


if __name__ == "__main__":
    unittest.main()
