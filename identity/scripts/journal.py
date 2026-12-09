"""Administrative audit journal and event outbox of the identity service (RI-1b). Stdlib only.

Files (under the configured state root, beside the Keycloak state they describe):

    $RI_STATE_ROOT/identity/audit/journal.jsonl     append-only JSON Lines, mode 0600
    $RI_STATE_ROOT/identity/audit/journal.lock      flock: serializes every mutating command
    $RI_STATE_ROOT/identity/outbox/events.jsonl     contract 'event' records for future consumers

Every mutating research-admin operation writes an ``intent`` record before it changes Keycloak
and a ``result`` record (succeeded, partial, failed, refused or no_change) afterwards, both under
an exclusive lock held for the whole operation. An intent without a result is an interrupted
operation; ``research-admin verify`` reports it. Records follow contract
``admin-audit-record`` and never contain passwords, secrets or tokens (refused on write).

Integrity: each record carries ``prev_sha256``, the SHA-256 of the previous line, and a
contiguous ``seq``. Editing, inserting or deleting a line in the middle breaks the chain; this
is tamper-evident against accidents and casual edits, NOT against someone with write access who
rewrites the file from the edited point onwards or truncates its tail. There is no automatic rotation
(small volumes, A-06); RI-1c adds backups, external checkpoints (checkpoint()) and a retention policy
(identity/README.md "Backup and recovery").
"""
from __future__ import annotations

import contextlib
import datetime as dt
import errno
import fcntl
import hashlib
import json
import os
import re
import secrets
import time
from pathlib import Path

GENESIS = "0" * 64
FORBIDDEN_KEYS = re.compile(r"^(password|passwords|new_password|secret|client_secret|token|access_token|"
                            r"refresh_token|id_token|credential|credentials|value|generated_password)$", re.I)
OUTCOMES = ("succeeded", "partial", "failed", "refused", "no_change")


class JournalError(Exception):
    pass


class Busy(JournalError):
    pass


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def new_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(16)}"


def _check_no_secrets(obj, path="record"):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if FORBIDDEN_KEYS.match(str(k)):
                raise JournalError(f"refusing to journal a secret-looking field {path}.{k}")
            _check_no_secrets(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            _check_no_secrets(v, f"{path}[{i}]")


def _fsync_dir(path: Path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _ensure_dir(path: Path):
    if not path.exists():
        path.mkdir(mode=0o700, parents=True)
        _fsync_dir(path.parent)
    if path.stat().st_uid != os.getuid() or path.stat().st_mode & 0o077:
        raise JournalError(f"{path} must be owned by the current user with mode 0700")


def _append_line(path: Path, line: str):
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        data = (line + "\n").encode()
        if os.write(fd, data) != len(data):
            raise JournalError(f"short write to {path}")
        os.fsync(fd)
    finally:
        os.close(fd)


def _last_line(path: Path) -> bytes | None:
    if not path.exists() or path.stat().st_size == 0:
        return None
    with open(path, "rb") as f:
        f.seek(0, os.SEEK_END)
        size = f.tell()
        block, data = 4096, b""
        while size > 0 and data.count(b"\n") < 2:
            step = min(block, size)
            size -= step
            f.seek(size)
            data = f.read(step) + data
        lines = data.rstrip(b"\n").split(b"\n")
        return lines[-1]


class Journal:
    def __init__(self, state_dir: Path):
        self.dir = Path(state_dir) / "audit"
        self.path = self.dir / "journal.jsonl"
        self.lock_path = self.dir / "journal.lock"
        self.outbox_dir = Path(state_dir) / "outbox"
        self.outbox = self.outbox_dir / "events.jsonl"
        self._lock_fd = None

    # ----------------------------------------------------------------------- locking
    @contextlib.contextmanager
    def locked(self, timeout: float = 30.0):
        """Exclusive lock for one whole administrative operation (re-entrant within a process)."""
        if self._lock_fd is not None:
            yield self
            return
        _ensure_dir(self.dir)
        fd = os.open(self.lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        deadline = time.monotonic() + timeout
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError as exc:
                if exc.errno not in (errno.EAGAIN, errno.EACCES) or time.monotonic() > deadline:
                    os.close(fd)
                    holder = self.maintenance()
                    what = (f"a maintenance operation ({holder.get('operation', '?')}, pid {holder.get('pid', '?')}, "
                            f"since {holder.get('started_at', '?')}) holds" if holder
                            else "another research-admin operation holds")
                    raise Busy(f"{what} the journal lock ({self.lock_path}); retry when it has finished") from None
                time.sleep(0.1)
        self._lock_fd = fd
        try:
            yield self
        finally:
            self._lock_fd = None
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    # ----------------------------------------------------------------------- maintenance marker
    # Informational only (RI-1c): the lock itself is the flock above, which the kernel releases when
    # its holder dies. The marker tells a blocked administrator WHY the lock is busy; a marker whose
    # pid is gone is stale (an interrupted backup) and is reported, never trusted.
    @property
    def marker_path(self) -> Path:
        return self.dir / "maintenance.json"

    def maintenance(self) -> dict | None:
        try:
            return json.loads(self.marker_path.read_text())
        except (OSError, ValueError):
            return None

    def set_maintenance(self, operation: str) -> dict | None:
        """Write the marker (under the lock). Returns a previous, stale marker if one was left behind."""
        if self._lock_fd is None:
            raise JournalError("the maintenance marker requires the journal lock")
        stale = self.maintenance()
        tmp = self.marker_path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"operation": operation, "pid": os.getpid(), "started_at": now()}, f)
        os.replace(tmp, self.marker_path)
        return stale

    def clear_maintenance(self):
        with contextlib.suppress(FileNotFoundError):
            self.marker_path.unlink()

    # ----------------------------------------------------------------------- writing
    def _append(self, record: dict) -> dict:
        if self._lock_fd is None:
            raise JournalError("journal writes require the journal lock")
        _check_no_secrets(record)
        last = _last_line(self.path)
        if last is None:
            seq, prev = 1, GENESIS
        else:
            try:
                seq = json.loads(last)["seq"] + 1
            except (ValueError, KeyError, TypeError):
                raise JournalError(f"last journal line is unreadable; run research-admin verify ({self.path})") from None
            prev = hashlib.sha256(last).hexdigest()
        record = {"seq": seq, "record_id": new_id("ar"), **record, "prev_sha256": prev}
        _append_line(self.path, json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False))
        return record

    def intent(self, *, op_id, operation, actor, via, target, detail=None, parent_op=None) -> dict:
        rec = {"phase": "intent", "op_id": op_id, "recorded_at": now(), "operation": operation, "actor": actor,
               "via": via, "target": target, "detail": detail or {}}
        if parent_op:
            rec["parent_op"] = parent_op
        return self._append(rec)

    def result(self, *, op_id, operation, actor, via, target, outcome, detail=None, error=None,
               parent_op=None) -> dict:
        if outcome not in OUTCOMES:
            raise JournalError(f"unknown outcome {outcome!r}")
        rec = {"phase": "result", "op_id": op_id, "recorded_at": now(), "operation": operation, "actor": actor,
               "via": via, "target": target, "outcome": outcome, "detail": detail or {}}
        if error:
            rec["error"] = error
        if parent_op:
            rec["parent_op"] = parent_op
        return self._append(rec)

    def emit(self, event: dict):
        """Append a contract 'event' to the outbox (under the same lock)."""
        if self._lock_fd is None:
            raise JournalError("outbox writes require the journal lock")
        _ensure_dir(self.outbox_dir)
        _check_no_secrets(event)
        _append_line(self.outbox, json.dumps(event, sort_keys=True, separators=(",", ":")))

    # ----------------------------------------------------------------------- reading
    def records(self) -> list[dict]:
        if not self.path.exists():
            return []
        out = []
        with open(self.path, "rb") as f:
            for n, line in enumerate(f, 1):
                line = line.rstrip(b"\n")
                try:
                    out.append(json.loads(line))
                except ValueError:
                    raise JournalError(f"{self.path}:{n}: unreadable line") from None
        return out

    def events(self) -> list[dict]:
        if not self.outbox.exists():
            return []
        return [json.loads(x) for x in self.outbox.read_text().splitlines() if x.strip()]

    def check_chain(self) -> list[str]:
        """Integrity problems (empty list = chain intact)."""
        problems = []
        if not self.path.exists():
            return problems
        st = self.path.stat()
        if st.st_mode & 0o077 or st.st_uid != os.getuid():
            problems.append(f"{self.path}: must be mode 0600 and owned by the operator")
        prev, expected_seq = GENESIS, 1
        with open(self.path, "rb") as f:
            for n, raw in enumerate(f, 1):
                line = raw.rstrip(b"\n")
                if not raw.endswith(b"\n"):
                    problems.append(f"line {n}: incomplete final line (interrupted write)")
                try:
                    rec = json.loads(line)
                except ValueError:
                    problems.append(f"line {n}: not JSON")
                    prev = hashlib.sha256(line).hexdigest()
                    expected_seq += 1
                    continue
                if rec.get("seq") != expected_seq:
                    problems.append(f"line {n}: seq {rec.get('seq')} != {expected_seq} (line inserted or removed)")
                if rec.get("prev_sha256") != prev:
                    problems.append(f"line {n}: prev_sha256 mismatch (previous line altered, inserted or removed)")
                prev = hashlib.sha256(line).hexdigest()
                expected_seq = (rec.get("seq") or expected_seq) + 1
        return problems

    def operations(self) -> dict[str, dict]:
        """op_id -> {'intent': rec, 'result': rec|None}, in journal order."""
        ops: dict[str, dict] = {}
        for rec in self.records():
            entry = ops.setdefault(rec["op_id"], {"intent": None, "result": None})
            entry[rec["phase"]] = rec
        return ops

    def checkpoint(self) -> dict:
        """Position and integrity checkpoint of the journal: record count, last seq and the SHA-256
        of the last line (the prev_sha256 the next record will carry). Retained outside the
        journal's trust boundary, it lets a later check detect truncation or a rewrite of
        everything up to that point, which the hash chain alone cannot (L-13)."""
        if not self.path.exists() or self.path.stat().st_size == 0:
            return {"records": 0, "last_seq": 0, "terminal_sha256": GENESIS}
        records, last = 0, None
        with open(self.path, "rb") as f:
            for raw in f:
                records += 1
                last = raw
        if not last.endswith(b"\n"):
            raise JournalError(f"{self.path}: incomplete final line (interrupted write)")
        line = last.rstrip(b"\n")
        return {"records": records, "last_seq": json.loads(line)["seq"],
                "terminal_sha256": hashlib.sha256(line).hexdigest()}

    def check_checkpoint(self, cp: dict) -> list[str]:
        """Problems if the journal no longer contains the checkpointed prefix unchanged."""
        if cp["last_seq"] == 0:
            return []
        with open(self.path, "rb") as f:
            for raw in f:
                line = raw.rstrip(b"\n")
                try:
                    seq = json.loads(line).get("seq")
                except ValueError:
                    continue
                if seq == cp["last_seq"]:
                    if hashlib.sha256(line).hexdigest() != cp["terminal_sha256"]:
                        return [f"record seq {seq} differs from the checkpoint (journal rewritten)"]
                    return []
        return [f"record seq {cp['last_seq']} of the checkpoint is missing (journal truncated or replaced)"]

    def outbox_problems(self) -> list[str]:
        problems = []
        if not self.outbox.exists():
            return problems
        data = self.outbox.read_bytes()
        if data and not data.endswith(b"\n"):
            problems.append(f"{self.outbox}: incomplete final line (interrupted write)")
        ids = []
        for n, line in enumerate(data.split(b"\n"), 1):
            if not line.strip():
                continue
            try:
                ids.append(json.loads(line)["event_id"])
            except (ValueError, KeyError, TypeError):
                problems.append(f"{self.outbox}:{n}: unreadable event")
        if len(ids) != len(set(ids)):
            problems.append(f"{self.outbox}: duplicate event_id")
        return problems

    def interrupted(self) -> list[dict]:
        return [o["intent"] for o in self.operations().values() if o["intent"] and not o["result"]]
