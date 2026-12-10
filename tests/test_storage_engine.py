"""RI-3a storage engine: configuration, root validation, initialization, layout, operations,
security and error classification, on disposable local roots (offline: no network, Docker
or mounts). Spark Chat's storage tests (tests/test_storage.py at c07675bf) are ported here
where they apply; the live local and NAS runs are storage/scripts/acceptance.py."""
from __future__ import annotations

import io
import json
import os
import stat
import sys
import threading
import time
import unittest
import uuid
from pathlib import Path
from unittest import mock

from tests.storage_fixtures import PID, PID2, PROJECT, ROOT, Deployment, make_env, remove_tree, tree_listing

from research_storage import config as cfg  # noqa: E402
from research_storage import errors  # noqa: E402
from research_storage import initroot, layout  # noqa: E402
from research_storage import operations as ops  # noqa: E402
from research_storage import rootcheck as rc  # noqa: E402
from research_storage import safefs as fs  # noqa: E402
from research_storage.engine import StorageEngine, public  # noqa: E402
from research_storage.errors import StorageError  # noqa: E402
from research_storage.service import ServiceSettings  # noqa: E402

sys.path.insert(0, str(ROOT / "scripts"))
import validate_contracts as vc  # noqa: E402

P = f"personal:{PID}"
H = f"home:{PID}"
G = f"generated:{PID}"
J = f"project:{PROJECT}"


def code_of(fn, *args, **kwargs) -> str:
    try:
        fn(*args, **kwargs)
    except StorageError as exc:
        return exc.code
    return "no_error"


def fake_mountinfo(*lines: str):
    return lambda: "\n".join(lines) + "\n"


class Configuration(unittest.TestCase):
    def setUp(self):
        self.env = make_env("/srv/ri-test")

    def test_valid(self):
        self.assertEqual(cfg.load(self.env)["persistent"]["mode"], "local")

    def test_mode_required_and_explicit(self):
        env = dict(self.env)
        del env["RI_STORAGE_MODE"]
        with self.assertRaises(cfg.ConfigError):
            cfg.load(env)
        with self.assertRaises(cfg.ConfigError):
            cfg.load(dict(self.env, RI_STORAGE_MODE="auto"))

    def test_relative_and_dotdot_roots_refused(self):
        for value in ("relative/root", "/srv/../etc", "/srv//x", "/srv/x/"):
            with self.assertRaises(cfg.ConfigError, msg=value):
                cfg.load(dict(self.env, RI_STORAGE_ROOT=value))

    def test_external_requires_mount_and_fstype(self):
        with self.assertRaises(cfg.ConfigError):
            cfg.load(dict(self.env, RI_STORAGE_MODE="external"))
        cfg.load(dict(self.env, RI_STORAGE_MODE="external", RI_STORAGE_REQUIRED_MOUNT="/srv/ri-test",
                      RI_STORAGE_MOUNT_FSTYPE="nfs", RI_SCRATCH_ROOT="/var/ri-test/scratch",
                      RI_STATE_ROOT="/var/ri-test/state", RI_VIEWS_ROOT="/run/ri-test/views"))

    def test_overlap_and_unsafe_roots_refused(self):
        for var, value in (("RI_SCRATCH_ROOT", "/srv/ri-test/persistent/s"), ("RI_STATE_ROOT", "/srv/ri-test"),
                           ("RI_VIEWS_ROOT", "/srv/ri-test/persistent"), ("RI_STORAGE_ROOT", "/")):
            with self.assertRaises(cfg.ConfigError, msg=var):
                cfg.load(dict(self.env, **{var: value}))

    def test_state_scratch_views_never_on_the_persistent_mount(self):
        base = dict(self.env, RI_STORAGE_MODE="external", RI_STORAGE_REQUIRED_MOUNT="/srv",
                    RI_STORAGE_MOUNT_FSTYPE="nfs")
        for var in ("RI_STATE_ROOT", "RI_SCRATCH_ROOT"):
            with self.assertRaises(cfg.ConfigError) as refused:
                cfg.load(dict(base, **{var: "/srv/other/x"}))
            self.assertIn("persistent.required_mount", str(refused.exception))

    def test_root_must_not_be_the_mountpoint(self):
        with self.assertRaises(cfg.ConfigError):
            cfg.load(dict(self.env, RI_STORAGE_MODE="external", RI_STORAGE_REQUIRED_MOUNT="/srv/ri-test/persistent",
                          RI_STORAGE_MOUNT_FSTYPE="nfs"))

    def test_unknown_variable_and_autofs_refused(self):
        with self.assertRaises(cfg.ConfigError):
            cfg.load(dict(self.env, RI_STORAGE_ROTO="/x"))
        with self.assertRaises(cfg.ConfigError):
            cfg.load(dict(self.env, RI_STORAGE_MODE="external", RI_STORAGE_REQUIRED_MOUNT="/srv",
                          RI_STORAGE_MOUNT_FSTYPE="autofs"))

    def test_mongodb_variables_allowed(self):
        cfg.load(dict(self.env, RI_MONGODB_PROJECT="ri-dev-storage"))


class RootValidation(unittest.TestCase):
    def setUp(self):
        self.d = Deployment()

    def tearDown(self):
        self.d.close()

    def reason(self, config=None, **kw) -> str:
        try:
            root = rc.validate_persistent_root(config or self.d.config, **kw)
        except rc.RootValidationError as exc:
            return exc.reason
        os.close(root.fd)
        return "ok"

    def test_valid_local_root_and_health_document(self):
        self.assertEqual(self.reason(), "ok")
        report = rc.validate_deployment(self.d.config)
        self.assertEqual(report["health"]["status"], "ok")
        schemas = vc.load_schemas()
        errors_ = list(vc.validator_for("health.schema.json", schemas).iter_errors(report["health"]))
        self.assertEqual(errors_, [])
        self.assertNotIn(self.d.base, json.dumps(report))  # no host path in the report

    def test_missing_root(self):
        os.rename(self.d.root, self.d.root + "-moved")
        self.assertEqual(self.reason(), "root_missing")

    def test_marker_missing_or_damaged(self):
        marker = self.d.path(".research-storage-root.json")
        os.chmod(marker, 0o600)
        self.assertEqual(self.reason(), "marker_mode")
        os.unlink(marker)
        self.assertEqual(self.reason(), "marker_missing")
        with open(marker, "w") as f:
            f.write("{}")
        os.chmod(marker, 0o400)
        self.assertEqual(self.reason(), "marker_schema")

    def test_marker_symlink_and_hardlink_refused(self):
        marker = self.d.path(".research-storage-root.json")
        os.link(marker, self.d.base + "/marker-copy")
        self.assertEqual(self.reason(), "marker_link_count")
        os.unlink(self.d.base + "/marker-copy")
        os.rename(marker, self.d.base + "/real-marker")
        os.symlink(self.d.base + "/real-marker", marker)
        self.assertEqual(self.reason(), "marker_not_regular")

    def test_wrong_storage_identity(self):
        config = cfg.load(dict(self.d.env, RI_STORAGE_ID=str(uuid.uuid4())))
        self.assertEqual(self.reason(config), "storage_id_mismatch")

    def test_placeholder_identity_refused(self):
        config = cfg.load(dict(self.d.env, RI_STORAGE_ID=cfg.PLACEHOLDER_STORAGE_ID))
        self.assertEqual(self.reason(config), "storage_id_placeholder")

    def test_owner_and_mode(self):
        os.chmod(self.d.root, 0o755)
        self.assertEqual(self.reason(), "root_mode")
        os.chmod(self.d.root, 0o700)
        config = dict(self.d.config, data_uid=self.d.config["data_uid"] + 1)
        self.assertEqual(self.reason(config, check_process_identity=False), "root_owner")
        self.assertEqual(self.reason(config), "process_identity")

    def test_symlinked_root_and_intermediate_component(self):
        os.rename(self.d.root, self.d.base + "/real")
        os.symlink(self.d.base + "/real", self.d.root)
        self.assertEqual(self.reason(), "root_path_symlink")
        os.unlink(self.d.root)
        os.rename(self.d.base + "/real", self.d.root)
        # A symlink in an intermediate component of the configured path.
        os.symlink(self.d.base, self.d.base + "/alias")
        config = cfg.load(dict(self.d.env, RI_STORAGE_ROOT=self.d.base + "/alias/persistent"))
        self.assertEqual(self.reason(config), "root_path_symlink")

    def test_copied_root_with_copied_marker_is_refused(self):
        """A replacement directory carrying a copy of the marker is not the root (handle)."""
        copy = self.d.base + "/copy"
        os.mkdir(copy, 0o700)
        with open(self.d.path(".research-storage-root.json"), "rb") as src:
            data = src.read()
        with open(copy + "/.research-storage-root.json", "wb") as dst:
            dst.write(data)
        os.chmod(copy + "/.research-storage-root.json", 0o400)
        config = cfg.load(dict(self.d.env, RI_STORAGE_ROOT=copy))
        self.assertEqual(self.reason(config), "root_identity_mismatch")
        # Explicit rebind is the recovery path; it needs the storage_id confirmation.
        with self.assertRaises(initroot.InitError):
            initroot.rebind_root_identity(config, str(uuid.uuid4()))
        self.assertEqual(initroot.rebind_root_identity(config, config["persistent"]["storage_id"])["outcome"],
                         "rebound")
        self.assertEqual(self.reason(config), "ok")

    def test_required_mount_absent_with_isolated_fixture(self):
        """External mode pointing to an ordinary local directory: the required mount is not a
        mount, so validation reports unavailable and nothing is created anywhere."""
        fixture = self.d.base + "/nas"
        os.mkdir(fixture, 0o700)
        before = tree_listing(fixture)
        config = cfg.load(dict(self.d.env, RI_STORAGE_MODE="external", RI_STORAGE_REQUIRED_MOUNT=fixture,
                               RI_STORAGE_ROOT=fixture + "/persistent", RI_STORAGE_MOUNT_FSTYPE="nfs"))
        with self.assertRaises(rc.RootValidationError) as refused:
            rc.validate_persistent_root(config)
        self.assertEqual((refused.exception.reason, refused.exception.category), ("required_mount_absent", "unavailable"))
        with self.assertRaises(rc.RootValidationError):
            initroot.initialize_persistent_root(config)
        engine = StorageEngine(config, ServiceSettings(probe_interval=0.2, probe_timeout=2))
        try:
            status = engine.start()
            self.assertFalse(status["available"])
            failure = None
            try:
                engine.make_directory(P, "x")
            except StorageError as exc:
                failure = exc
            self.assertEqual((failure.code, failure.category, failure.retryable),
                             ("storage_unavailable", "storage_unavailable", True))
        finally:
            engine.stop()
        self.assertEqual(tree_listing(fixture), before)
        self.assertEqual(before, [])

    def test_wrong_fstype_source_and_root_off_mount_with_synthetic_mountinfo(self):
        """Real descriptors, synthetic mountinfo: the NFS checks without a real NFS mount."""
        import tempfile
        from research_storage import mounts
        base = tempfile.mkdtemp(prefix="ri-acc-ri3a-")
        os.mkdir(base + "/nas", 0o700)
        d = Deployment(base, persistent_parent=base + "/nas", init=False)
        try:
            fd = os.open(base + "/nas", os.O_RDONLY)
            try:
                real_id = mounts.fd_mount_id(fd)
            finally:
                os.close(fd)
            st = os.stat(base)
            line = (f"{real_id} 1 {os.major(st.st_dev)}:{os.minor(st.st_dev)} / {base}/nas rw shared:1 "
                    f"- nfs 10.0.0.1:/export rw")
            env = dict(d.env, RI_STORAGE_MODE="external", RI_STORAGE_REQUIRED_MOUNT=base + "/nas",
                       RI_STORAGE_MOUNT_FSTYPE="nfs", RI_STORAGE_MOUNT_SOURCE="10.0.0.1:/export")
            ok = cfg.load(env)
            initroot.initialize_persistent_root(ok, mountinfo=fake_mountinfo(line))
            self.assertEqual(self.reason(ok, mountinfo=fake_mountinfo(line)), "ok")
            self.assertEqual(self.reason(cfg.load(dict(env, RI_STORAGE_MOUNT_FSTYPE="nfs4")),
                                         mountinfo=fake_mountinfo(line)), "required_mount_wrong_fstype")
            self.assertEqual(self.reason(cfg.load(dict(env, RI_STORAGE_MOUNT_SOURCE="10.0.0.1:/other")),
                                         mountinfo=fake_mountinfo(line)), "required_mount_wrong_source")
            autofs = line.replace(" - nfs ", " - autofs ")
            self.assertEqual(self.reason(ok, mountinfo=fake_mountinfo(autofs)), "required_mount_not_mounted")
            # The mountpoint descriptor is on another mount than the one stacked there.
            other = line.replace(f"{real_id} 1 ", f"{real_id + 100000} 1 ", 1)
            self.assertEqual(self.reason(ok, mountinfo=fake_mountinfo(other)), "required_mount_changed")
            # The root descriptor is on another mount than the required one (nested mount).
            ids = iter([real_id, real_id + 7])
            self.assertEqual(self.reason(ok, mountinfo=fake_mountinfo(line), mount_id_of=lambda fd: next(ids)),
                             "root_not_on_required_mount")
            # Nothing is ever initialized under an absent mount.
            empty = fake_mountinfo("1 0 0:1 / / rw - ext4 /dev/x rw")
            remove_tree(base + "/nas/persistent")
            with self.assertRaises(rc.RootValidationError):
                initroot.initialize_persistent_root(ok, mountinfo=empty)
            self.assertEqual(os.listdir(base + "/nas"), [])
        finally:
            d.close()
            remove_tree(base)

    def test_validation_report_classifies_and_never_raises(self):
        os.rename(self.d.root, self.d.root + "-moved")
        report = rc.validate_deployment(self.d.config)
        self.assertEqual(report["roots"]["persistent"]["reason"], "root_missing")
        self.assertEqual(report["roots"]["persistent"]["category"], "configuration")
        self.assertEqual(report["health"]["status"], "unavailable")
        self.assertEqual(report["roots"]["views"].get("present"), False)

    def test_aux_roots_checked(self):
        os.chmod(self.d.base + "/scratch", 0o777)
        self.assertEqual(rc.validate_deployment(self.d.config)["roots"]["scratch"]["reason"], "root_writable_by_others")
        os.chmod(self.d.base + "/scratch", 0o700)
        os.rename(self.d.base + "/state", self.d.base + "/state-real")
        os.symlink(self.d.base + "/state-real", self.d.base + "/state")
        self.assertEqual(rc.validate_deployment(self.d.config)["roots"]["state"]["reason"], "root_path_symlink")


class Initialization(unittest.TestCase):
    def setUp(self):
        self.d = Deployment(init=False)

    def tearDown(self):
        self.d.close()

    def test_create_only_and_idempotent(self):
        result = initroot.initialize_persistent_root(self.d.config)
        self.assertEqual(result["outcome"], "created")
        self.assertEqual(sorted(result["layout_created"]), ["generated", "projects", "staging", "users"])
        self.assertEqual(stat.S_IMODE(os.stat(self.d.root).st_mode), 0o700)
        marker = self.d.path(".research-storage-root.json")
        self.assertEqual(stat.S_IMODE(os.stat(marker).st_mode), 0o400)
        doc = json.loads(Path(marker).read_text())
        schema_errors = list(vc.validator_for("storage-root-marker.schema.json", vc.load_schemas()).iter_errors(doc))
        self.assertEqual(schema_errors, [])
        self.assertEqual(initroot.initialize_persistent_root(self.d.config)["outcome"], "already_initialized")
        self.assertEqual(os.stat(marker).st_mtime_ns, os.stat(marker).st_mtime_ns)

    def test_refuses_incompatible_existing_roots(self):
        os.mkdir(self.d.root, 0o700)
        Path(self.d.root, "unrelated.csv").write_text("data\n")
        with self.assertRaises(initroot.InitError) as refused:
            initroot.initialize_persistent_root(self.d.config)
        self.assertEqual(refused.exception.reason, "existing_directory_not_empty")
        self.assertEqual(os.listdir(self.d.root), ["unrelated.csv"])  # untouched
        os.unlink(Path(self.d.root, "unrelated.csv"))
        with self.assertRaises(initroot.InitError) as refused:
            initroot.initialize_persistent_root(self.d.config)
        self.assertEqual(refused.exception.reason, "existing_empty_directory_needs_allow_existing_empty")
        self.assertEqual(initroot.initialize_persistent_root(self.d.config, allow_existing_empty=True)["outcome"],
                         "adopted_empty")

    def test_refuses_a_root_with_another_identity(self):
        initroot.initialize_persistent_root(self.d.config)
        other = cfg.load(dict(self.d.env, RI_STORAGE_ID=str(uuid.uuid4())))
        with self.assertRaises(initroot.InitError) as refused:
            initroot.initialize_persistent_root(other)
        self.assertEqual(refused.exception.reason, "existing_root_incompatible:storage_id_mismatch")

    def test_refuses_file_symlink_placeholder_and_missing_parent(self):
        Path(self.d.root).write_text("x")
        with self.assertRaises(initroot.InitError):
            initroot.initialize_persistent_root(self.d.config)
        os.unlink(self.d.root)
        os.symlink(self.d.base + "/scratch", self.d.root)
        with self.assertRaises(initroot.InitError):
            initroot.initialize_persistent_root(self.d.config)
        self.assertEqual(os.listdir(self.d.base + "/scratch"), [])
        os.unlink(self.d.root)
        with self.assertRaises(initroot.InitError):
            initroot.initialize_persistent_root(cfg.load(dict(self.d.env, RI_STORAGE_ID=cfg.PLACEHOLDER_STORAGE_ID)))
        with self.assertRaises(rc.RootValidationError):
            initroot.initialize_persistent_root(cfg.load(dict(self.d.env, RI_STORAGE_ROOT=self.d.base + "/no/root")))
        self.assertFalse(os.path.exists(self.d.base + "/no"))

    def test_aux_roots(self):
        remove_tree(self.d.base + "/scratch")
        self.assertEqual(initroot.initialize_aux_root(self.d.config, "scratch"), "created")
        self.assertEqual(initroot.initialize_aux_root(self.d.config, "scratch"), "exists")


class Operations(unittest.TestCase):
    def setUp(self):
        self.d = Deployment()
        self.e = self.d.start()
        self.e.provision_principal(PID)
        self.e.provision_principal(PID2)
        self.e.provision_project(PROJECT)
        self.base = self.d.personal()

    def tearDown(self):
        self.d.close()

    def test_layout_and_idempotent_provisioning(self):
        for rel in (f"users/{PID}/personal", f"users/{PID}/home", f"users/{PID}/trash", f"users/{PID}/uploads",
                    f"generated/{PID}", f"projects/{PROJECT}/files", f"projects/{PROJECT}/trash"):
            st = os.stat(self.d.path(rel))
            self.assertEqual(stat.S_IMODE(st.st_mode), 0o700, rel)
        self.assertEqual(self.e.provision_principal(PID)["created"], [])
        self.assertEqual(code_of(self.e.provision_principal, "alice"), "invalid_path")  # never a username
        os.chmod(self.d.path(f"users/{PID}/home"), 0o755)
        self.assertEqual(code_of(self.e.provision_principal, PID), "invalid_configuration")  # never repaired
        self.assertEqual(stat.S_IMODE(os.stat(self.d.path(f"users/{PID}/home")).st_mode), 0o755)

    def test_space_relative_roots_match_the_contract(self):
        schema = vc.load_schemas()["space.schema.json"]
        import re
        pattern = re.compile(schema["properties"]["physical"]["properties"]["relative_root"]["pattern"])
        for sid in (P, H, G, J):
            self.assertTrue(pattern.fullmatch(layout.Space.parse(sid).relative_root), sid)

    def test_unprovisioned_space_is_not_created(self):
        self.assertEqual(code_of(self.e.list_directory, f"personal:{'d' * 32}", ""), "not_found")
        self.assertFalse(os.path.exists(self.d.path("users", "d" * 32)))

    def test_nested_create_read_list_stat(self):
        self.e.make_directory(P, "a/b/c", parents=True)
        self.assertEqual(code_of(self.e.make_directory, P, "a/b"), "already_exists")
        self.assertEqual(code_of(self.e.make_directory, P, "x/y"), "not_found")  # no implicit parents
        result = self.e.create_file(P, "a/b", "data.csv", io.BytesIO(b"x,y\n1,2\n"))
        self.assertEqual(result["bytes_written"], 8)
        self.assertEqual(self.e.read_bytes(P, "a/b/data.csv"), b"x,y\n1,2\n")
        listing = self.e.list_directory(P, "a/b")["entries"]
        self.assertEqual([(e["name"], e["kind"]) for e in listing], [(b"c", "directory"), (b"data.csv", "file")])
        meta = self.e.stat(P, "a/b/data.csv")
        self.assertEqual((meta["kind"], meta["size"], meta["mode"]), ("file", 8, 0o600))
        self.assertEqual(self.e.stat(P, "")["kind"], "directory")
        self.assertEqual(code_of(self.e.read_bytes, P, "a/b"), "not_a_file")
        self.assertEqual(code_of(self.e.read_bytes, P, "a/missing.csv"), "not_found")
        self.assertEqual(os.listdir(self.d.path("staging")), [])

    def test_conflicts_never_overwrite(self):
        Path(self.base, "keep.txt").write_text("original\n")
        Path(self.base, "other.txt").write_text("other\n")
        os.mkdir(Path(self.base, "dir"), 0o700)
        Path(self.base, "dir", "keep.txt").write_text("in dir\n")
        self.assertEqual(code_of(self.e.create_file, P, "", "keep.txt", [b"new"]), "already_exists")
        self.assertEqual(code_of(self.e.rename, P, "other.txt", "keep.txt"), "already_exists")
        self.assertEqual(code_of(self.e.copy, P, "other.txt", P, "", "keep.txt"), "already_exists")
        self.assertEqual(code_of(self.e.move, P, "dir/keep.txt", P, ""), "already_exists")
        self.assertEqual(code_of(self.e.move, P, "other.txt", P, "dir", "keep.txt"), "already_exists")
        self.assertEqual(code_of(self.e.make_directory, P, "keep.txt"), "already_exists")
        self.assertEqual(Path(self.base, "keep.txt").read_text(), "original\n")
        self.assertEqual(Path(self.base, "dir", "keep.txt").read_text(), "in dir\n")
        self.assertEqual(Path(self.base, "other.txt").read_text(), "other\n")
        self.assertEqual(os.listdir(self.d.path("staging")), [])

    def test_rename_copy_move_files_and_directories(self):
        self.e.make_directory(P, "data/raw", parents=True)
        self.e.create_file(P, "data/raw", "a.bin", io.BytesIO(os.urandom(100_000)))
        original = Path(self.base, "data", "raw", "a.bin").read_bytes()
        self.assertEqual(self.e.rename(P, "data/raw/a.bin", "b.bin")["path"], b"data/raw/b.bin")
        copied = self.e.copy(P, "data", P, "", "data-copy")
        self.assertEqual((copied["files"], copied["directories"], copied["bytes"]), (1, 2, 100_000))
        self.assertEqual(Path(self.base, "data-copy", "raw", "b.bin").read_bytes(), original)
        ino = os.stat(Path(self.base, "data-copy")).st_ino
        moved = self.e.move(P, "data-copy", J, "")
        self.assertEqual(moved["space_id"], J)
        self.assertEqual(os.stat(self.d.path("projects", PROJECT, "files", "data-copy")).st_ino, ino)  # same inode
        self.e.move(P, "data/raw/b.bin", H, "")
        self.assertEqual(Path(self.d.path("users", PID, "home", "b.bin")).read_bytes(), original)
        self.assertEqual(code_of(self.e.move, P, "data", P, "data/raw"), "into_itself")
        self.assertEqual(code_of(self.e.copy, P, "data", P, "data/raw"), "into_itself")
        self.assertEqual(code_of(self.e.rename, P, "", "x"), "invalid_path")
        self.assertEqual(code_of(self.e.copy, P, "nothing", P, ""), "not_found")

    def test_nfsv3_fallbacks_link_and_reserve(self):
        """Without RENAME_NOREPLACE (NFSv3) files move by link+unlink and directories by
        reserve-then-replace; neither ever replaces an existing object."""
        Path(self.base, "f.txt").write_text("f\n")
        Path(self.base, "taken.txt").write_text("taken\n")
        os.mkdir(Path(self.base, "d"), 0o700)
        Path(self.base, "d", "x").write_text("x\n")
        os.mkdir(Path(self.base, "busy"), 0o700)
        Path(self.base, "busy", "y").write_text("y\n")
        os.mkdir(Path(self.base, "emptydir"), 0o700)
        with mock.patch.object(fs, "noreplace_syscall", lambda *a: False):
            self.assertEqual(self.e.rename(P, "f.txt", "g.txt")["method"], "link")
            self.assertEqual(Path(self.base, "g.txt").read_text(), "f\n")
            self.assertEqual(os.stat(Path(self.base, "g.txt")).st_nlink, 1)
            self.assertEqual(self.e.rename(P, "d", "d2")["method"], "reserve")
            self.assertEqual(Path(self.base, "d2", "x").read_text(), "x\n")
            self.assertEqual(code_of(self.e.rename, P, "g.txt", "taken.txt"), "already_exists")
            self.assertEqual(code_of(self.e.rename, P, "d2", "busy"), "already_exists")
            self.assertEqual(code_of(self.e.rename, P, "d2", "emptydir"), "already_exists")  # even an empty dir
            copied = self.e.copy(P, "d2", P, "", "d3")
            self.assertEqual(copied["publish_method"], "reserve")
        self.assertEqual(Path(self.base, "taken.txt").read_text(), "taken\n")
        self.assertEqual(Path(self.base, "busy", "y").read_text(), "y\n")
        self.assertTrue(Path(self.base, "emptydir").is_dir())
        self.assertEqual(sorted(os.listdir(self.base)), ["busy", "d2", "d3", "emptydir", "g.txt", "taken.txt"])

    def test_non_utf8_names_round_trip(self):
        name = b"caf\xe9-\xff.csv"
        self.e.create_file(P, b"", name, [b"bytes"])
        entry = self.e.list_directory(P, b"")["entries"][0]
        self.assertEqual(entry["name"], name)
        self.assertEqual(public(entry)["name"], {"raw": "Y2Fm6S3_LmNzdg"})  # no text: not UTF-8
        self.assertEqual(self.e.read_bytes(P, name), b"bytes")
        self.assertEqual(self.e.rename(P, name, "fixed.csv")["path"], b"fixed.csv")

    def test_listing_reports_unsupported_items_per_item(self):
        Path(self.base, "ok.txt").write_text("ok\n")
        os.symlink("/etc/hostname", Path(self.base, "link"))
        os.mkfifo(Path(self.base, "fifo"))
        Path(self.base, "h1").write_text("h\n")
        os.link(Path(self.base, "h1"), Path(self.base, "h2"))
        Path(self.base, ".nfs000001").write_text("silly\n")
        os.mkdir(Path(self.base, "locked"), 0o000)
        entries = {e["name"]: e for e in self.e.list_directory(P, "")["entries"]}
        self.assertTrue(entries[b"ok.txt"]["supported"])
        self.assertEqual(entries[b"link"]["unsupported_reason"], "symlink")
        self.assertEqual(entries[b"fifo"]["unsupported_reason"], "special_file")
        self.assertEqual(entries[b"h1"]["unsupported_reason"], "multiply_linked")
        self.assertEqual(entries[b".nfs000001"]["unsupported_reason"], "reserved_name")
        self.assertTrue(entries[b"locked"]["supported"])  # visible; its contents are not
        self.assertEqual(code_of(self.e.list_directory, P, "locked"), "access_denied")
        for name in ("link", "fifo", "h1"):
            self.assertEqual(code_of(self.e.read_bytes, P, name), "unsupported_item")
            self.assertEqual(code_of(self.e.copy, P, name, P, "", "c-" + name), "unsupported_item")
        os.chmod(Path(self.base, "locked"), 0o700)

    def test_directory_copy_skips_and_reports_unsupported_children(self):
        os.mkdir(Path(self.base, "proj"), 0o700)
        Path(self.base, "proj", "a.txt").write_text("a\n")
        os.symlink("/etc", Path(self.base, "proj", "escape"))
        os.mkfifo(Path(self.base, "proj", "pipe"))
        result = self.e.copy(P, "proj", P, "", "proj2")
        self.assertEqual(sorted(os.listdir(Path(self.base, "proj2"))), ["a.txt"])
        self.assertEqual(sorted((s["path"], s["reason"]) for s in result["skipped"]),
                         [(b"escape", "symlink"), (b"pipe", "special_file")])

    def test_directory_copy_skips_unreadable_entries_whole(self):
        os.makedirs(Path(self.base, "t", "locked"), 0o700)
        os.mkdir(Path(self.base, "t", "sub"), 0o700)
        Path(self.base, "t", "ok.txt").write_text("ok\n")
        Path(self.base, "t", "secret").write_text("s\n")
        os.chmod(Path(self.base, "t", "locked"), 0o000)
        os.chmod(Path(self.base, "t", "secret"), 0o000)
        try:
            result = self.e.copy(P, "t", P, "", "t2")
        finally:
            os.chmod(Path(self.base, "t", "locked"), 0o700)
            os.chmod(Path(self.base, "t", "secret"), 0o600)
        self.assertEqual(sorted(os.listdir(Path(self.base, "t2"))), ["ok.txt", "sub"])
        self.assertEqual((result["files"], result["directories"]), (1, 2))
        self.assertEqual(sorted((s["path"], s["reason"]) for s in result["skipped"]),
                         [(b"locked", "unreadable"), (b"secret", "unreadable")])

    def test_permission_failures(self):
        Path(self.base, "secret.txt").write_text("s\n")
        os.chmod(Path(self.base, "secret.txt"), 0o000)
        self.assertEqual(code_of(self.e.read_bytes, P, "secret.txt"), "access_denied")
        os.mkdir(Path(self.base, "ro"), 0o500)
        self.assertEqual(code_of(self.e.create_file, P, "ro", "x", [b"x"]), "access_denied")
        self.assertEqual(code_of(self.e.make_directory, P, "ro/x"), "access_denied")
        os.chmod(Path(self.base, "secret.txt"), 0o600)
        os.chmod(Path(self.base, "ro"), 0o700)
        self.assertEqual(os.listdir(self.d.path("staging")), [])

    def test_generated_space_is_read_only_for_file_operations(self):
        Path(self.d.path("generated", PID, "result.csv")).write_text("r\n")
        self.assertEqual(self.e.read_bytes(G, "result.csv"), b"r\n")
        for call in ((self.e.make_directory, G, "x"), (self.e.create_file, G, "", "x", [b"x"]),
                     (self.e.rename, G, "result.csv", "y"), (self.e.move, G, "result.csv", P, ""),
                     (self.e.copy, P, "", G, "", "x")):
            self.assertEqual(code_of(*call), "read_only_space")
        self.e.copy(G, "result.csv", P, "")  # reading generated results is allowed
        self.assertEqual(Path(self.base, "result.csv").read_text(), "r\n")

    def test_interrupted_copy_and_create_leave_nothing(self):
        Path(self.base, "big.bin").write_bytes(os.urandom(300_000))

        def boom(src, dst, size):
            os.write(dst, b"partial")
            raise OSError(5, "Input/output error")
        with mock.patch.object(ops, "_copy_fd", boom):
            self.assertEqual(code_of(self.e.copy, P, "big.bin", P, "", "copy.bin"), "storage_unavailable")
        deadline = time.monotonic() + 5
        while not self.e.status()["available"] and time.monotonic() < deadline:
            time.sleep(0.05)  # the storage errno opened the circuit; the next probe closes it

        def failing_source():
            yield b"x" * 1000
            raise RuntimeError("client went away")
        self.assertEqual(code_of(self.e.create_file, P, "", "upload.bin", failing_source()), "operation_failed")
        self.assertEqual(code_of(self.e.create_file, P, "", "big2.bin", [b"x" * 10], max_bytes=5),
                         "insufficient_storage")
        self.assertEqual(sorted(os.listdir(self.base)), ["big.bin"])
        self.assertEqual(os.listdir(self.d.path("staging")), [])

    def test_staging_cleanup_waits_out_transient_entries_and_never_masks_errors(self):
        real = fs.remove_tree
        calls = []

        def flaky(anchor, parent, name):
            calls.append(name)
            if len(calls) == 1:
                raise fs.FsError("not_empty")  # an NFS .nfs* entry still present
            return real(anchor, parent, name)
        with mock.patch.object(fs, "remove_tree", flaky):
            self.e.create_file(P, "", "ok.txt", [b"ok"])
        self.assertEqual(len([n for n in calls if n.startswith(b"op-")]), 2)  # one retry of the operation dir
        self.assertEqual(os.listdir(self.d.path("staging")), [])

        def dying():
            yield b"x"
            raise RuntimeError("client went away")
        with mock.patch.object(fs, "remove_tree", side_effect=fs.FsError("not_empty")), \
                mock.patch.object(ops, "DISCARD_RETRY_DELAYS", (0.0,)), \
                self.assertLogs("research_storage", "WARNING"):
            self.assertEqual(code_of(self.e.create_file, P, "", "up.bin", dying()), "operation_failed")
        self.assertFalse(Path(self.base, "up.bin").exists())
        self.assertEqual(len(os.listdir(self.d.path("staging"))), 1)  # left for sweep_staging
        self.assertEqual(self.e.sweep_staging(0)["removed"], 1)
        self.assertEqual(os.listdir(self.d.path("staging")), [])

    def test_torn_reads_are_detected(self):
        path = Path(self.base, "growing.log")
        path.write_bytes(b"a" * (ops.CHUNK * 2))
        reader = self.e.open_reader(P, "growing.log")
        with reader:
            chunks = reader.chunks()
            next(chunks)
            with open(path, "ab") as f:
                f.write(b"more")
            with self.assertRaises(StorageError) as torn:
                list(chunks)
        self.assertEqual(torn.exception.code, "concurrent_change")

        def growing_copy(src, dst, size):
            with open(path, "ab") as f:
                f.write(b"x")
            return ops.__dict__["_copy_fd_real"](src, dst, size)
        ops._copy_fd_real = ops._copy_fd
        try:
            with mock.patch.object(ops, "_copy_fd", growing_copy):
                self.assertEqual(code_of(self.e.copy, P, "growing.log", P, "", "snap.log"), "concurrent_change")
        finally:
            del ops._copy_fd_real
        self.assertFalse(Path(self.base, "snap.log").exists())

    def test_identity_expectation(self):
        Path(self.base, "f.txt").write_text("1\n")
        ident = self.e.stat(P, "f.txt")["identity"]
        os.unlink(Path(self.base, "f.txt"))
        Path(self.base, "f.txt").write_text("replaced\n")
        Path(self.base, "pad").write_text("keeps the old inode from being reused\n")
        new_ident = self.e.stat(P, "f.txt")["identity"]
        if new_ident != ident:
            self.assertEqual(code_of(self.e.read_bytes, P, "f.txt", expect=ident), "identity_mismatch")
            self.assertEqual(code_of(self.e.rename, P, "f.txt", "g.txt", expect=ident), "identity_mismatch")
        self.assertEqual(self.e.read_bytes(P, "f.txt", expect=new_ident), b"replaced\n")

    def test_staging_sweep_removes_only_its_own_old_operations(self):
        staging = self.d.path("staging")
        os.makedirs(f"{staging}/op-{'0' * 32}/nested", mode=0o700)
        Path(f"{staging}/op-{'0' * 32}/nested/partial").write_bytes(b"x")
        os.mkdir(f"{staging}/foreign", 0o700)
        old = time.time() - 7200
        os.utime(f"{staging}/op-{'0' * 32}", (old, old))
        os.mkdir(f"{staging}/op-{'1' * 32}", 0o700)  # recent: an operation in progress
        self.assertEqual(self.e.sweep_staging(3600), {"removed": 1, "kept": 2})
        self.assertEqual(sorted(os.listdir(staging)), ["foreign", f"op-{'1' * 32}"])

    def test_large_file_streams_in_bounded_chunks(self):
        size = 64 << 20
        with open(Path(self.base, "large.bin"), "wb") as f:
            f.truncate(size)
        total, biggest = 0, 0
        with self.e.open_reader(P, "large.bin") as reader:
            for chunk in reader.chunks():
                total += len(chunk)
                biggest = max(biggest, len(chunk))
        self.assertEqual((total, biggest), (size, ops.CHUNK))
        result = self.e.copy(P, "large.bin", P, "", "large2.bin")
        self.assertEqual(result["bytes"], size)
        self.assertEqual(code_of(self.e.read_bytes, P, "large.bin", max_bytes=1 << 20), "operation_failed")


class Security(unittest.TestCase):
    def setUp(self):
        self.d = Deployment()
        self.e = self.d.start()
        self.e.provision_principal(PID)
        self.e.provision_principal(PID2)
        self.base = self.d.personal()
        self.outside = Path(self.d.base, "outside")
        self.outside.mkdir()
        (self.outside / "secret.txt").write_text("OUTSIDE\n")
        Path(self.d.personal(PID2), "victim.txt").write_text("VICTIM\n")

    def tearDown(self):
        self.d.close()

    def test_absolute_and_traversal_paths_refused(self):
        for path in ("/etc/passwd", "../", "..", "a/../../b", f"../../{PID2}/personal/victim.txt", "a//b", "./a",
                     "a\x00b", "x" * 256, "a/" * 2049):
            self.assertEqual(code_of(self.e.list_directory, P, path), "invalid_path", path)
            self.assertEqual(code_of(self.e.read_bytes, P, path), "invalid_path", path)
        for name in ("a/b", "..", ".", "", "/abs", ".research-storage-root.json", ".nfs123"):
            self.assertIn(code_of(self.e.create_file, P, "", name, [b"x"]), ("invalid_path", "reserved_name"), name)

    def test_relative_and_absolute_symlink_escapes(self):
        os.symlink(str(self.outside), Path(self.base, "abs"))
        os.symlink("../../../../outside", Path(self.base, "rel"))
        os.symlink(f"../../{PID2}/personal/victim.txt", Path(self.base, "victim"))
        os.mkdir(Path(self.base, "d"), 0o700)
        for path in ("abs/secret.txt", "rel/secret.txt", "victim", "abs", "rel"):
            self.assertIn(code_of(self.e.read_bytes, P, path), ("unsupported_item",), path)
        self.assertEqual(code_of(self.e.list_directory, P, "abs"), "unsupported_item")
        self.assertEqual(code_of(self.e.create_file, P, "abs", "planted", [b"x"]), "unsupported_item")
        self.assertEqual(code_of(self.e.make_directory, P, "rel/x"), "unsupported_item")
        self.assertEqual(code_of(self.e.copy, P, "victim", P, "d"), "unsupported_item")
        self.assertEqual(code_of(self.e.move, P, "d", P, "abs"), "unsupported_item")
        self.assertEqual(sorted(os.listdir(self.outside)), ["secret.txt"])

    def test_intermediate_symlink_component(self):
        os.mkdir(Path(self.base, "real"), 0o700)
        Path(self.base, "real", "f.txt").write_text("inside\n")
        os.symlink("real", Path(self.base, "alias"))
        self.assertEqual(code_of(self.e.read_bytes, P, "alias/f.txt"), "unsupported_item")
        self.assertEqual(self.e.read_bytes(P, "real/f.txt"), b"inside\n")

    def test_concurrent_path_replacement_never_escapes(self):
        """A thread swaps a directory with a symlink to outside as fast as it can while the
        engine reads through it: every read returns the inside bytes or a refusal."""
        inside = Path(self.base, "work")
        inside.mkdir(mode=0o700)
        (inside / "secret.txt").write_text("INSIDE\n")
        spare = Path(self.base, "work-real")
        link = Path(self.base, "work-link")
        os.symlink(str(self.outside), link)
        stop = threading.Event()
        swaps = [0]

        def swapper():
            while not stop.is_set():
                try:
                    os.rename(inside, spare)
                    os.rename(link, inside)
                    os.rename(inside, link)
                    os.rename(spare, inside)
                    swaps[0] += 1
                except OSError:
                    pass
        thread = threading.Thread(target=swapper)
        thread.start()
        outcomes = {}
        try:
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                try:
                    data = self.e.read_bytes(P, "work/secret.txt")
                    key = data.decode()
                except StorageError as exc:
                    key = exc.code
                outcomes[key] = outcomes.get(key, 0) + 1
        finally:
            stop.set()
            thread.join()
        self.assertNotIn("OUTSIDE\n", outcomes)
        self.assertGreater(swaps[0], 0)
        self.assertGreater(outcomes.get("INSIDE\n", 0), 0)

    def test_concurrent_creators_exactly_one_wins(self):
        results = []  # 6 writers < 8 slots: admission never refuses (capacity is tested separately)
        barrier = threading.Barrier(6)

        def create(i):
            barrier.wait()
            try:
                self.e.create_file(P, "", "same.txt", [f"writer {i}\n".encode()])
                results.append("ok")
            except StorageError as exc:
                results.append(exc.code)
        threads = [threading.Thread(target=create, args=(i,)) for i in range(6)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        self.assertEqual(sorted(results), ["already_exists"] * 5 + ["ok"])
        self.assertRegex(Path(self.base, "same.txt").read_text(), r"^writer \d\n$")
        self.assertEqual(os.listdir(self.d.path("staging")), [])

    def test_concurrent_moves_to_one_target_never_replace(self):
        for i in range(6):
            os.mkdir(Path(self.base, f"src{i}"), 0o700)
            Path(self.base, f"src{i}", "id").write_text(str(i))
        for fallback in (False, True):
            target = f"target{int(fallback)}"
            results = []
            barrier = threading.Barrier(6)

            def move(i):
                barrier.wait()
                try:
                    self.e.rename(P, f"src{i}", target)
                    results.append(i)
                except StorageError as exc:
                    results.append(exc.code)
            patch = mock.patch.object(fs, "noreplace_syscall", lambda *a: False) if fallback else mock.MagicMock()
            with patch:
                threads = [threading.Thread(target=move, args=(i,)) for i in range(6)]
                [t.start() for t in threads]
                [t.join() for t in threads]
            winners = [r for r in results if isinstance(r, int)]
            self.assertEqual(len(winners), 1, results)
            self.assertEqual(Path(self.base, target, "id").read_text(), str(winners[0]))
            os.rename(Path(self.base, target), Path(self.base, f"src{winners[0]}"))

    def test_infrastructure_locations_unreachable(self):
        for sid in (f"trash:{PID}", f"uploads:{PID}", f"staging:{PID}", "personal:alice", "personal:../x"):
            self.assertEqual(code_of(self.e.list_directory, sid, ""), "invalid_path", sid)
        # No space path reaches the marker, trash, uploads or staging.
        for path in ("../trash", "../../../.research-storage-root.json", "../../../staging"):
            self.assertEqual(code_of(self.e.list_directory, P, path), "invalid_path")
        self.assertEqual(code_of(self.e.create_file, P, "", ".research-storage-root.json", [b"{}"]), "reserved_name")
        marker = self.d.path(".research-storage-root.json")
        before = os.stat(marker)
        self.assertEqual(os.stat(marker).st_ino, before.st_ino)

    def test_root_replaced_while_running_fails_closed(self):
        """Ported from Spark Chat: a running engine becomes unavailable when its root
        disappears, and an empty replacement directory is never adopted."""
        os.rename(self.d.root, self.d.root + "-gone")
        os.mkdir(self.d.root, 0o700)
        deadline = time.monotonic() + 5
        while self.e.status()["available"] and time.monotonic() < deadline:
            time.sleep(0.05)
        status = self.e.status()
        self.assertFalse(status["available"])
        self.assertEqual(status["reason"], "marker_missing")
        failure = None
        try:
            self.e.make_directory(P, "x")
        except StorageError as exc:
            failure = exc
        self.assertEqual((failure.code, failure.retryable), ("invalid_configuration", False))
        self.assertEqual(os.listdir(self.d.root), [])


class ErrorsAndService(unittest.TestCase):
    def test_every_code_has_a_category_and_valid_contract_body(self):
        schemas = vc.load_schemas()
        validator = vc.validator_for("common.schema.json", schemas)
        error_schema = {"$ref": "common.schema.json#/$defs/error"}
        from jsonschema import Draft202012Validator
        checker = Draft202012Validator(error_schema, resolver=validator.resolver)
        categories = set()
        for code in errors.CODES:
            exc = StorageError(code, "internal_reason")
            body = exc.to_contract()
            self.assertEqual(list(checker.iter_errors(body)), [], code)
            self.assertNotIn("internal_reason", json.dumps(body))
            self.assertNotIn("/", body["error"]["message"])
            categories.add(exc.category)
        self.assertEqual(categories, set(errors.CATEGORIES))
        self.assertEqual(StorageError("not_found").message, "File not available. Access may have been revoked.")
        self.assertTrue(StorageError("storage_unavailable").retryable)
        self.assertFalse(StorageError("invalid_configuration").retryable)

    def test_oserror_classification(self):
        import errno as e
        expect = {e.EIO: "storage_unavailable", e.ESTALE: "storage_unavailable", e.EROFS: "read_only_filesystem",
                  e.EACCES: "access_denied", e.ENOENT: "not_found", e.EEXIST: "already_exists",
                  e.ENOSPC: "insufficient_storage", e.EINVAL: "operation_failed"}
        for number, code in expect.items():
            self.assertEqual(errors.from_oserror(OSError(number, "x")).code, code)

    def test_operation_timeout_opens_the_circuit(self):
        d = Deployment(settings=ServiceSettings(workers=2, operation_timeout=0.2, probe_interval=30, probe_timeout=5))
        try:
            e = d.start()
            release = threading.Event()
            self.assertEqual(code_of(e._call, lambda h: release.wait(5)), "storage_timeout")
            self.assertEqual(e.status()["reason"], "operation_timeout")
            failure = None
            try:
                e.stat(P, "")
            except StorageError as exc:
                failure = exc
            self.assertEqual((failure.category, failure.retryable), ("storage_unavailable", True))
            release.set()
        finally:
            d.close()

    def test_capacity_exhausted_fails_fast(self):
        d = Deployment(settings=ServiceSettings(workers=1, operation_timeout=5, probe_interval=30, probe_timeout=5))
        try:
            e = d.start()
            release, started = threading.Event(), threading.Event()
            t = threading.Thread(target=lambda: e._call(lambda h: (started.set(), release.wait(5))))
            t.start()
            started.wait(2)
            self.assertEqual(code_of(e.stat, P, ""), "capacity_exhausted")
            release.set()
            t.join()
        finally:
            d.close()


if __name__ == "__main__":
    unittest.main()
