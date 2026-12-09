"""Offline tests of identity backup verification and the journal checkpoint/lock helpers (RI-1c).

No Docker, no network (isolation guard): verify() runs with deep=False; the live behaviour (pg_dump,
pg_restore, restore, concurrency, refusals) is exercised by identity/scripts/recovery_drill.py.
"""
from __future__ import annotations

import copy
import fcntl
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "identity" / "scripts"))
sys.path.insert(0, str(ROOT / "scripts"))

import backup as bk  # noqa: E402
import journal as jn  # noqa: E402

EXAMPLE = json.loads((ROOT / "contracts/examples/valid/identity-backup-manifest/dev-online.json").read_text())
ACTOR = {"kind": "operator", "name": "test"}
VIA = {"tool": "research-admin", "client_id": "research-admin"}


def make_backup(base: Path, *, interrupted=False) -> Path:
    """A structurally real backup directory (journal and outbox written by the journal module)."""
    bdir = base / EXAMPLE["backup_id"]
    old = os.umask(0o077)
    try:
        return _make(bdir, interrupted)
    finally:
        os.umask(old)


def _make(bdir: Path, interrupted: bool) -> Path:
    for sub in ("postgres", "realm", "audit", "outbox"):
        (bdir / sub).mkdir(mode=0o700, parents=True)
    j = jn.Journal(bdir)
    accepted = []
    with j.locked():
        for i in range(3):
            op = jn.new_id("op")
            ev = {"event_id": jn.new_id("e"), "type": "principal.disabled", "occurred_at": jn.now(),
                  "source": "identity", "principals": ["a" * 32]}
            j.intent(op_id=op, operation="principal.disable", actor=ACTOR, via=VIA, target={}, detail={})
            j.emit(ev)
            j.result(op_id=op, operation="principal.disable", actor=ACTOR, via=VIA, target={}, outcome="succeeded",
                     detail={"events": [ev["event_id"]]})
        if interrupted:
            op = jn.new_id("op")
            j.intent(op_id=op, operation="principal.enable", actor=ACTOR, via=VIA, target={}, detail={})
            accepted.append(op)
    j.lock_path.unlink()
    (bdir / bk.DUMP).write_bytes(b"PGDMP" + os.urandom(2048))
    (bdir / bk.EXPORT).write_text(json.dumps({"realm": "research"}))
    for p in bdir.rglob("*"):
        os.chmod(p, 0o700 if p.is_dir() else 0o600)
    os.chmod(bdir, 0o700)
    m = copy.deepcopy(EXAMPLE)
    cp = j.checkpoint()
    m["journal"].update(cp, interrupted_operations=accepted, accepted_interrupted_operations=accepted)
    evs = j.events()
    m["outbox"].update(events=len(evs), last_event_id=evs[-1]["event_id"])
    rewrite(bdir, m)
    return bdir


def rewrite(bdir: Path, m: dict | None = None, mutate=None):
    m = m or json.loads((bdir / "manifest.json").read_text())
    m["components"] = [{"path": rel, "role": bk.ROLES[rel], "bytes": (bdir / rel).stat().st_size,
                        "sha256": bk.sha256_file(bdir / rel)} for rel in bk.REQUIRED if (bdir / rel).exists()]
    if mutate:
        mutate(m)
    (bdir / "manifest.json").write_text(json.dumps(m, indent=2))
    os.chmod(bdir / "manifest.json", 0o600)


def attacker_rewrite(bdir: Path):
    """Someone with write access removes the last operation from the journal, its outbox events,
    and rewrites the manifest consistently: every internal check passes."""
    f = bdir / bk.JOURNAL
    lines = f.read_bytes().splitlines(keepends=True)
    dropped = [json.loads(x) for x in lines[-2:]]
    ids = {e for r in dropped for e in r.get("detail", {}).get("events", [])}
    f.write_bytes(b"".join(lines[:-2]))
    o = bdir / bk.OUTBOX
    keep = [x for x in o.read_bytes().splitlines(keepends=True) if json.loads(x)["event_id"] not in ids]
    o.write_bytes(b"".join(keep))
    cp = jn.Journal(bdir).checkpoint()
    rewrite(bdir, mutate=lambda m: (m["journal"].update(cp), m["outbox"].update(
        events=len(keep), last_event_id=json.loads(keep[-1])["event_id"] if keep else None)))


class VerifyBackup(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.bdir = make_backup(self.tmp)

    def codes(self, **kw):
        rep = bk.verify(self.bdir, deep=False, **kw)
        return rep["ok"], {p["code"] for p in rep["problems"]}

    def test_valid_backup(self):
        ok, codes = self.codes()
        self.assertTrue(ok, codes)

    def test_missing_component(self):
        (self.bdir / bk.OUTBOX).unlink()
        self.assertIn("component_missing", self.codes()[1])

    def test_corrupted_dump(self):
        data = bytearray((self.bdir / bk.DUMP).read_bytes())
        data[100] ^= 1
        (self.bdir / bk.DUMP).write_bytes(bytes(data))
        self.assertIn("checksum_mismatch", self.codes()[1])

    def test_truncated_journal(self):
        f = self.bdir / bk.JOURNAL
        f.write_bytes(b"".join(f.read_bytes().splitlines(keepends=True)[:-1]))
        codes = self.codes()[1]
        self.assertIn("component_truncated", codes)
        self.assertIn("journal_checkpoint_mismatch", codes)

    def test_altered_journal_record_with_rewritten_manifest(self):
        f = self.bdir / bk.JOURNAL
        f.write_bytes(f.read_bytes().replace(b'"outcome":"succeeded"', b'"outcome":"refused"', 1))
        rewrite(self.bdir)
        self.assertIn("journal_integrity", self.codes()[1])

    def test_inconsistent_journal_checkpoint(self):
        rewrite(self.bdir, mutate=lambda m: m["journal"].update(last_seq=m["journal"]["last_seq"] + 1))
        self.assertIn("journal_checkpoint_mismatch", self.codes()[1])

    def test_inconsistent_outbox_checkpoint(self):
        rewrite(self.bdir, mutate=lambda m: m["outbox"].update(events=99))
        self.assertIn("outbox_checkpoint_mismatch", self.codes()[1])

    def test_outbox_event_missing_but_referenced(self):
        f = self.bdir / bk.OUTBOX
        lines = f.read_bytes().splitlines(keepends=True)
        f.write_bytes(b"".join(lines[:-1]))
        last = json.loads(lines[-2])["event_id"]
        rewrite(self.bdir, mutate=lambda m: m["outbox"].update(events=len(lines) - 1, last_event_id=last))
        self.assertIn("outbox_journal_mismatch", self.codes()[1])

    def test_incomplete_and_unsupported(self):
        rewrite(self.bdir, mutate=lambda m: m.update(status="in_progress"))
        self.assertIn("incomplete_backup", self.codes()[1])
        rewrite(self.bdir, mutate=lambda m: m.update(status="complete", format_version=2))
        self.assertIn("unsupported_format", self.codes()[1])
        (self.bdir / "manifest.json").unlink()
        self.assertIn("manifest_missing", self.codes()[1])

    def test_staging_directory_is_never_a_checkpoint(self):
        staging = self.tmp / ".staging-x"
        self.bdir.rename(staging)
        self.bdir = staging
        self.assertIn("incomplete_backup", self.codes()[1])

    def test_manifest_with_secret_field_is_invalid(self):
        rewrite(self.bdir, mutate=lambda m: m["secrets"].update(client_secret="x"))
        self.assertIn("manifest_invalid", self.codes()[1])

    def test_unexpected_file_and_permissions(self):
        (self.bdir / "audit" / "x.txt").write_text("x")
        os.chmod(self.bdir / bk.JOURNAL, 0o644)
        codes = self.codes()[1]
        self.assertIn("unexpected_file", codes)
        self.assertIn("permissions", codes)

    def test_independent_checkpoint_detects_consistent_rewrite(self):
        cp = bk.external_checkpoint(self.bdir)
        attacker_rewrite(self.bdir)
        ok, codes = self.codes()
        self.assertTrue(ok, f"a consistent rewrite passes the internal checks: {codes}")
        ok, codes = self.codes(checkpoint=cp)
        self.assertIn("checkpoint_mismatch", codes)

    def test_interrupted_operation_must_be_accepted(self):
        bdir = make_backup(self.tmp / "b", interrupted=True)
        self.assertTrue(bk.verify(bdir, deep=False)["ok"])
        rewrite(bdir, mutate=lambda m: m["journal"].update(accepted_interrupted_operations=[]))
        codes = {p["code"] for p in bk.verify(bdir, deep=False)["problems"]}
        self.assertIn("journal_unreconciled", codes)


class JournalState(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.j = jn.Journal(self.tmp)

    def write(self, n=2, *, interrupted=False):
        with self.j.locked():
            for _ in range(n):
                op = jn.new_id("op")
                self.j.intent(op_id=op, operation="principal.enable", actor=ACTOR, via=VIA, target={}, detail={})
                if not interrupted:
                    self.j.result(op_id=op, operation="principal.enable", actor=ACTOR, via=VIA, target={},
                                  outcome="no_change", detail={})

    def test_checkpoint_and_prefix_check(self):
        self.assertEqual(self.j.checkpoint()["terminal_sha256"], jn.GENESIS)
        self.write()
        cp = self.j.checkpoint()
        self.assertEqual((cp["records"], cp["last_seq"]), (4, 4))
        self.write()
        self.assertEqual(self.j.check_checkpoint(cp), [])
        lines = self.j.path.read_bytes().splitlines(keepends=True)
        self.j.path.write_bytes(b"".join(lines[:3]))
        self.assertTrue(self.j.check_checkpoint(cp))

    def test_torn_final_line_detected(self):
        self.write()
        with open(self.j.path, "ab") as f:
            f.write(b'{"seq":5')
        with self.assertRaises(jn.JournalError):
            self.j.checkpoint()
        problems, _ = bk.journal_state_problems(self.j, [])
        self.assertTrue(any("incomplete final line" in p for p in problems))

    def test_unaccepted_interrupted_operation_refused(self):
        self.write(1, interrupted=True)
        op = self.j.interrupted()[0]["op_id"]
        problems, interrupted = bk.journal_state_problems(self.j, [])
        self.assertEqual(interrupted, [op])
        self.assertTrue(any("interrupted" in p for p in problems))
        self.assertEqual(bk.journal_state_problems(self.j, [op])[0], [])
        self.assertTrue(bk.journal_state_problems(self.j, [op, "op_" + "0" * 32])[0])

    def test_outbox_partial_line(self):
        self.j.outbox_dir.mkdir(mode=0o700)
        self.j.outbox.write_bytes(b'{"event_id":"e_1"}\n{"event_id":')
        self.assertTrue(any("incomplete final line" in p for p in self.j.outbox_problems()))

    def test_busy_lock_names_the_maintenance_operation(self):
        with self.j.locked():
            self.j.set_maintenance("backup")
            fd = os.open(self.j.lock_path, os.O_RDWR)
            with self.assertRaises(BlockingIOError):
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            os.close(fd)
            other = jn.Journal(self.tmp)
            with self.assertRaises(jn.Busy) as cm:
                with other.locked(timeout=0.2):
                    pass
            self.assertIn("maintenance operation (backup", str(cm.exception))
            self.j.clear_maintenance()
        self.assertIsNone(self.j.maintenance())

    def test_marker_requires_lock(self):
        with self.assertRaises(jn.JournalError):
            self.j.set_maintenance("backup")


class BackupRoot(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.state = self.tmp / "state"
        (self.state / "identity").mkdir(parents=True)

    def test_refusals(self):
        for bad in (Path("relative/x"), self.tmp / "a/../b", bk.REPO / "var" / "backups",
                    self.state / "identity" / "backups", self.tmp):
            with self.assertRaises(bk.Refused, msg=str(bad)):
                bk.checked_backup_root(bad, self.state, create=False)

    def test_created_private(self):
        root = bk.checked_backup_root(self.tmp / "backups", self.state)
        self.assertEqual(root.stat().st_mode & 0o777, 0o700)
        os.chmod(root, 0o755)
        with self.assertRaises(bk.Refused):
            bk.checked_backup_root(root, self.state)

    def test_symlink_refused(self):
        (self.tmp / "real").mkdir(mode=0o700)
        (self.tmp / "link").symlink_to(self.tmp / "real")
        with self.assertRaises(bk.Refused):
            bk.checked_backup_root(self.tmp / "link", self.state)


class Contract(unittest.TestCase):
    def test_example_manifest_valid_and_required_roles(self):
        self.assertEqual(bk.schema_errors(EXAMPLE), [])
        bad = copy.deepcopy(EXAMPLE)
        bad["components"] = [c for c in bad["components"] if c["role"] != "postgres_dump"]
        self.assertTrue(bk.schema_errors(bad))


if __name__ == "__main__":
    unittest.main()
