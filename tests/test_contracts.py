"""Contract validation tests (stdlib unittest; run with scripts/test.sh)."""
from __future__ import annotations

import copy
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import validate_contracts as vc  # noqa: E402

A = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"


def example(stem: str, name: str) -> dict:
    return json.loads((vc.EXAMPLES / "valid" / stem / f"{name}.json").read_text())


class ContractSuite(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.schemas = vc.load_schemas()

    def validator(self, stem):
        return vc.validator_for(stem + ".schema.json", self.schemas)

    def test_schemas_are_valid_2020_12(self):
        self.assertEqual(vc.check_schemas(self.schemas), [])

    def test_examples(self):
        errors, count = vc.check_examples(self.schemas)
        self.assertEqual(errors, [])
        self.assertGreater(count, 2 * (len(self.schemas) - 1) - 1)

    def test_openapi(self):
        errors, operations = vc.check_openapi(self.schemas)
        self.assertEqual(errors, [])
        self.assertGreater(operations, 20)

    def test_remote_refs_are_refused(self):
        schemas = dict(self.schemas)
        schemas["x.schema.json"] = {"$schema": "https://json-schema.org/draft/2020-12/schema",
                                    "$id": vc.BASE + "x.schema.json",
                                    "$ref": "https://example.invalid/remote.json"}
        with self.assertRaises(Exception):
            vc.validator_for("x.schema.json", schemas).is_valid({})

    # --- semantic guards the contracts must keep -------------------------------------
    def test_mount_plan_delegated_entries_require_nosymfollow(self):
        plan = example("mount-plan", "alice")
        v = self.validator("mount-plan")
        for entry in plan["entries"]:
            if entry["basis"]["kind"] == "own_personal":
                continue
            broken = copy.deepcopy(plan)
            target = next(e for e in broken["entries"] if e["entry_id"] == entry["entry_id"])
            target["required_flags"] = [f for f in target["required_flags"] if f != "nosymfollow"]
            self.assertFalse(v.is_valid(broken), entry["container_path"])

    def test_mount_plan_every_entry_requires_nosuid_nodev(self):
        plan = example("mount-plan", "alice")
        v = self.validator("mount-plan")
        for flag in ("nosuid", "nodev"):
            broken = copy.deepcopy(plan)
            broken["entries"][0]["required_flags"].remove(flag)
            self.assertFalse(v.is_valid(broken), flag)

    def test_mount_plan_container_paths_cannot_escape(self):
        plan = example("mount-plan", "alice")
        v = self.validator("mount-plan")
        for bad in ("Projects/..", "Projects/a/b", "../Personal", "/Personal", "Projects/x\u0000y", "Shared/bob/.", "Other"):
            broken = copy.deepcopy(plan)
            broken["entries"][1]["container_path"] = bad
            self.assertFalse(v.is_valid(broken), bad)

    def test_archived_projects_mount_read_only(self):
        plan = example("mount-plan", "alice")
        broken = copy.deepcopy(plan)
        broken["entries"][1]["basis"]["kind"] = "project_archived"
        self.assertFalse(self.validator("mount-plan").is_valid(broken))
        broken["entries"][1]["access"] = "ro"
        broken["entries"][1]["required_flags"].append("ro")
        self.assertTrue(self.validator("mount-plan").is_valid(broken))

    def test_identifiers_are_never_usernames(self):
        v = self.validator("project")
        project = example("project", "shared-project")
        project["members"][1]["principal_id"] = "bob"
        self.assertFalse(v.is_valid(project))

    def test_file_shares_are_identity_bound_folder_shares_are_not(self):
        v = self.validator("share-grant")
        folder = example("share-grant", "folder")
        self.assertTrue(v.is_valid(folder))
        folder["kind"] = "file"
        self.assertFalse(v.is_valid(folder))

    def test_non_utf8_path_round_trip(self):
        self.assertIsNone(vc.check_fs_path({"raw": "ZGF0YS_ocG90LmNzdg"}))
        self.assertIsNotNone(vc.check_fs_path({"raw": "ZGF0YS_ocG90LmNzdg", "text": "data/?pot.csv"}))
        self.assertIsNotNone(vc.check_fs_path({"raw": "YS5jc3Y"}))  # "a.csv" without text
        self.assertIsNone(vc.check_fs_path({"raw": "YS5jc3Y", "text": "a.csv"}))

    def test_token_claims_allow_extra_claims_but_require_principal(self):
        v = self.validator("token-claims")
        token = example("token-claims", "spark-chat-id-token")
        self.assertTrue(v.is_valid(token))
        del token["principal_id"]
        self.assertFalse(v.is_valid(token))

    def test_external_links_cannot_be_created_by_matching(self):
        v = self.validator("identity-link")
        link = example("identity-link", "unc-preregistered")
        for method in ("username_match", "email_match", "local_account"):
            link["method"] = method
            self.assertFalse(v.is_valid(link), method)


if __name__ == "__main__":
    unittest.main()
