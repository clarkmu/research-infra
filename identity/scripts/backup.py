#!/usr/bin/env python3
"""Identity backup, verification and restoration (RI-1c). Run through identity/bin/ri-identity:

    ri-identity backup create [--label T] [--quiesce none|stop-keycloak] [--secrets-recipient FPR]
                              [--accept-interrupted OP_ID]... [--checkpoint-out FILE] [--lock-timeout S]
    ri-identity backup verify DIR [--no-deep] [--checkpoint FILE]
    ri-identity backup list
    ri-identity backup checkpoint DIR [--out FILE]
    ri-identity --env DEST restore DIR --confirm-destination PROJECT [--checkpoint FILE] [--keep-sessions]
    ri-identity journal-checkpoint [--out FILE]

Authoritative recovery source: the PostgreSQL database (pg_dump custom format). Supplementary: the
admin partial export of realm 'research' (configuration only: NO users, credentials or keys; secrets
masked), kept for diagnosis and comparison. Also captured: the administrative journal and the
identity event outbox, byte for byte, with their checkpoints; versions and image digests; database
compatibility information. Optionally the external operational secrets, encrypted with gpg to an
operator public key (the private key is never stored with the backup).

Consistency (identity/README.md "Backup and recovery"):
  * administrative: the backup holds the administrative journal lock (flock) for the whole checkpoint,
    so no research-admin, configure or rotate mutation runs; it refuses unless the journal chain is
    intact, every operation has a result (or is explicitly accepted), journal and outbox agree, and
    no Keycloak admin event (console, raw API, any client) occurs in the window, and the normalized
    realm configuration is identical before and after;
  * PostgreSQL: pg_dump reads one MVCC snapshot;
  * runtime state (logins, sessions, self-service password changes, brute-force counters) is not
    quiesced in the 'online-locked' method: it is captured as of the dump snapshot. The
    'keycloak-stopped' method stops Keycloak (an interruption) for a fully quiescent checkpoint.

Backups are staged in BACKUP_ROOT/.staging-<id>/ and published by an atomic rename only after the
manifest (status complete) is written and fsynced; a failed run removes its staging directory, an
interrupted one leaves it, and verify refuses it.

Exit status: 0 ok, 1 unexpected error, 2 usage, 4 refused (consistency, destination, compatibility),
5 environment (service down, lock busy), 7 verification failed.
"""
from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import hashlib
import json
import os
import re
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / "scripts"))
import configure  # noqa: E402
import journal as jn  # noqa: E402
import kc  # noqa: E402

FORMAT, FORMAT_VERSION = "research-infra.identity-backup", 1
DUMP, EXPORT = "postgres/keycloak.dump", "realm/research-partial-export.json"
JOURNAL, OUTBOX, SECRETS_BUNDLE = "audit/journal.jsonl", "outbox/events.jsonl", "secrets/secrets.tar.gpg"
ROLES = {DUMP: "postgres_dump", EXPORT: "realm_export", JOURNAL: "journal", OUTBOX: "outbox",
         SECRETS_BUNDLE: "secrets_bundle"}
REQUIRED = (DUMP, EXPORT, JOURNAL, OUTBOX)
SECRET_FILES = ("keycloak.env", "postgres.env", "research-admin.env", "synthetic-accounts.json", "ri1c-fixture.json")
EXIT_OK, EXIT_ERROR, EXIT_USAGE, EXIT_REFUSED, EXIT_ENV, EXIT_VERIFY = 0, 1, 2, 4, 5, 7
DELIVERY_NOTE = "no delivery mechanism or consumer exists yet (RI-3b); nothing is acknowledged"


class Refused(Exception):
    exit_code = EXIT_REFUSED


class EnvProblem(Exception):
    exit_code = EXIT_ENV


def log(msg):
    print(f"[ri-identity {dt.datetime.now(dt.timezone.utc).strftime('%H:%M:%S')}] {msg}", file=sys.stderr, flush=True)


# --------------------------------------------------------------------------- environment

class Env:
    """The environment selected by ri-identity (--env FILE)."""

    def __init__(self):
        self.file = Path(os.environ["RI_ENV_FILE"])
        self.vars = kc.read_env(self.file)
        self.environment = self.vars["RI_ENVIRONMENT"]
        self.project = self.vars["RI_IDENTITY_PROJECT"]
        self.port = int(self.vars["RI_IDENTITY_HTTP_PORT"])
        self.state_root = Path(self.vars["RI_STATE_ROOT"])
        self.state = kc.state_dir()
        self.base = kc.base_url()
        self.issuer = f"{self.base}/realms/{kc.REALM}"
        self.pg, self.kc = f"{self.project}-postgres", f"{self.project}-keycloak"
        self.prefix = {"dev": "ri-dev-", "acceptance": "ri-acc-"}.get(self.environment, "ri-")

    def backup_root(self, override: str | None = None) -> Path:
        value = override or self.vars.get("RI_IDENTITY_BACKUP_ROOT")
        if not value:
            raise Refused("RI_IDENTITY_BACKUP_ROOT is not set in the env file: backups go only to an explicitly "
                          "configured location (no default, never a fallback)")
        return checked_backup_root(Path(value), self.state_root)


def checked_backup_root(root: Path, state_root: Path, create: bool = True) -> Path:
    """Validate a backup root: absolute and canonical, outside the repository (never committed) and
    outside the identity state directory (which 'destroy' deletes), owned by the operator, 0700."""
    s = str(root)
    if not root.is_absolute() or os.path.normpath(s) != s or "//" in s:
        raise Refused(f"backup root {root} must be an absolute canonical path")
    for parent in (REPO, state_root / "identity"):
        if root == parent or parent in root.parents:
            raise Refused(f"backup root {root} must not be inside {parent}")
    if state_root == root or root in state_root.parents:
        raise Refused(f"backup root {root} must not contain the state root {state_root}")
    if create and not root.exists():
        old = os.umask(0o077)
        try:
            root.mkdir(mode=0o700, parents=True)
        finally:
            os.umask(old)
    if root.exists():
        if Path(os.path.realpath(root)) != root:
            raise Refused(f"backup root {root} must not be (or traverse) a symbolic link")
        st = root.stat()
        if st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) & 0o077:
            raise Refused(f"backup root {root} must be owned by the operator with mode 0700")
    return root


def instance(state: Path, *, restored_from=None, source_instance=None) -> dict:
    """Persistent identity of one deployment's state ($RI_STATE_ROOT/identity/instance.json)."""
    path = state / "instance.json"
    if path.exists() and restored_from is None:
        return json.loads(path.read_text())
    doc = {"instance_id": "ii_" + secrets.token_hex(16), "created_at": jn.now(), "restored_from": restored_from,
           "source_instance_id": source_instance}
    write_private(path, json.dumps(doc, indent=2) + "\n")
    return doc


# --------------------------------------------------------------------------- small helpers

def write_private(path: Path, text: str | bytes):
    data = text.encode() if isinstance(text, str) else text
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    fsync_dir(path.parent)


def fsync_dir(path: Path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def private_dir(path: Path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(path, 0o700)


def run(cmd, *, input=None, env=None, timeout=600, check=True, stdout=subprocess.PIPE):
    p = subprocess.run(cmd, input=input, stdout=stdout, stderr=subprocess.PIPE, env=env, timeout=timeout)
    if check and p.returncode != 0:
        err = (p.stderr or b"").decode(errors="replace").strip()[-800:]
        raise RuntimeError(f"{' '.join(map(str, cmd[:4]))} ... exited {p.returncode}: {err}")
    return p


def docker_out(*args) -> str:
    return run(["docker", *args]).stdout.decode().strip()


def container_state(name) -> str | None:
    p = run(["docker", "inspect", "-f", "{{.State.Status}}/{{if .State.Health}}{{.State.Health.Status}}{{end}}",
             name], check=False)
    return p.stdout.decode().strip() if p.returncode == 0 else None


def wait_healthy(name, timeout=300):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if container_state(name) == "running/healthy":
            return
        time.sleep(2)
    raise EnvProblem(f"{name} did not become healthy within {timeout} s")


def psql(container, sql) -> str:
    return run(["docker", "exec", container, "psql", "-U", "keycloak", "-d", "keycloak", "-v", "ON_ERROR_STOP=1",
                "-Atc", sql]).stdout.decode().strip()


def ri_identity(env: Env, *args, extra_env=None, timeout=900):
    cmd = [str(REPO / "identity" / "bin" / "ri-identity"), "--env", str(env.file), *args]
    return run(cmd, env=dict(os.environ, **(extra_env or {})), timeout=timeout)


def git_info() -> dict:
    head = run(["git", "-C", str(REPO), "rev-parse", "HEAD"], check=False).stdout.decode().strip() or "unknown"
    dirty = bool(run(["git", "-C", str(REPO), "status", "--porcelain", "--untracked-files=no"],
                     check=False).stdout.strip())
    return {"git_commit": head, "git_dirty": dirty}


def test_pause(env: Env, stage: str):
    """Fault-injection hook for the RI-1c drill: RI_BACKUP_TEST_PAUSE=<stage>:<seconds>.
    Honoured only in the acceptance environment."""
    spec = os.environ.get("RI_BACKUP_TEST_PAUSE", "")
    if not spec or env.environment != "acceptance":
        return
    name, _, seconds = spec.partition(":")
    if name == stage:
        log(f"TEST PAUSE {stage} {seconds} s (pid {os.getpid()})")
        time.sleep(float(seconds))


def event_key(e) -> str:
    return e.get("id") or json.dumps([e.get("time"), e.get("operationType") or e.get("type"),
                                      e.get("resourcePath"), e.get("userId")], sort_keys=True)


def recent_events(admin, realm, kind, n=500) -> list:
    path = f"{realm}/{'admin-events' if kind == 'admin' else 'events'}?first=0&max={n}"
    return admin.get(path) or []


# --------------------------------------------------------------------------- journal/outbox checks

def cross_check(journal: jn.Journal) -> list[str]:
    """Journal results name the event ids they emitted; the outbox must hold exactly those."""
    referenced = []
    for rec in journal.records():
        if rec["phase"] == "result":
            referenced += rec.get("detail", {}).get("events", []) or []
    emitted = [e["event_id"] for e in journal.events()]
    problems = []
    missing = sorted(set(referenced) - set(emitted))
    unreferenced = sorted(set(emitted) - set(referenced))
    if missing:
        problems.append(f"journal references {len(missing)} event(s) missing from the outbox: {missing[:3]}")
    if unreferenced:
        problems.append(f"outbox holds {len(unreferenced)} event(s) no journal result references "
                        f"(interrupted operation?): {unreferenced[:3]}")
    return problems


def journal_state_problems(journal: jn.Journal, accepted: list[str]) -> tuple[list[str], list[str]]:
    problems = list(journal.check_chain()) + journal.outbox_problems()
    try:
        journal.checkpoint()
    except jn.JournalError as exc:
        problems.append(str(exc))
    interrupted = [i["op_id"] for i in journal.interrupted()] if not problems else []
    unaccepted = sorted(set(interrupted) - set(accepted))
    bogus = sorted(set(accepted) - set(interrupted))
    if unaccepted:
        problems.append(f"interrupted administrative operation(s) without a result: {unaccepted}. Check the "
                        "accounts (research-admin verify), re-run the commands, and accept them explicitly with "
                        "--accept-interrupted OP_ID if the checkpoint should include them")
    if bogus:
        problems.append(f"--accept-interrupted names operations that are not interrupted: {bogus}")
    if not problems:
        problems += cross_check(journal)
    return problems, interrupted


# --------------------------------------------------------------------------- create

def create(args) -> dict:
    env = Env()
    root = env.backup_root(args.backup_root)
    if args.checkpoint_out:
        out = Path(args.checkpoint_out).resolve()
        if root in out.parents:
            raise Refused("--checkpoint-out must be outside the backup root (it is the independent copy)")
    for name in (env.pg, env.kc):
        if container_state(name) != "running/healthy":
            raise EnvProblem(f"{name} is not running and healthy ({container_state(name)}); "
                             "a backup is taken from a running deployment")
    boot = kc.Admin.bootstrap()
    journal = jn.Journal(env.state)
    inst = instance(env.state)
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    bid = f"idb-{stamp}-{env.environment}-{secrets.token_hex(3)}"
    staging = root / f".staging-{bid}"
    old = os.umask(0o077)
    staging.mkdir(mode=0o700)
    for sub in ("postgres", "realm", "audit", "outbox", "secrets"):
        (staging / sub).mkdir(mode=0o700)
    t = {"start": time.monotonic()}
    created_at = jn.now()
    log(f"backup {bid}: staging in {staging}")
    try:
        with journal.locked(timeout=args.lock_timeout):
            t["lock"] = time.monotonic()
            stale = journal.set_maintenance("backup")
            if stale:
                log(f"note: stale maintenance marker from an interrupted operation: {stale}")
            try:
                result = checkpoint_under_lock(args, env, boot, journal, staging, t)
                if args.secrets_recipient:  # under the lock: no rotation can interleave
                    secrets_bundle(env, staging, args.secrets_recipient)
            finally:
                journal.clear_maintenance()
        t["unlock"] = time.monotonic()
        result["consistency"]["stale_maintenance_marker"] = stale
        manifest = build_manifest(env, inst, bid, created_at, args, staging, result)
        errors = schema_errors(manifest)
        if errors:
            raise RuntimeError(f"manifest does not match its contract: {errors[:3]}")
        write_private(staging / "manifest.json", json.dumps(manifest, indent=2) + "\n")
        for sub in ("postgres", "realm", "audit", "outbox", "secrets"):
            fsync_dir(staging / sub)
        final = root / bid
        os.rename(staging, final)
        fsync_dir(root)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        log(f"backup {bid} failed; staging removed, lock released")
        raise
    finally:
        os.umask(old)
    t["end"] = time.monotonic()
    cp = external_checkpoint(final)
    if args.checkpoint_out:
        write_private(Path(args.checkpoint_out).resolve(), json.dumps(cp, indent=2) + "\n")
    sizes = {c["role"]: c["bytes"] for c in manifest["components"]}
    return {"backup_id": bid, "path": str(final), "status": "complete", "method": manifest["consistency"]["method"],
            "sizes_bytes": dict(sizes, total=sum(sizes.values()) + (final / "manifest.json").stat().st_size),
            "journal": manifest["journal"], "outbox": {k: manifest["outbox"][k] for k in ("events", "last_event_id")},
            "seconds": {"total": round(t["end"] - t["start"], 2), "lock_wait": round(t["lock"] - t["start"], 2),
                        "lock_held": round(t["unlock"] - t["lock"], 2), "dump": round(t["dump"], 2)},
            "checkpoint": cp}


def checkpoint_under_lock(args, env: Env, boot, journal: jn.Journal, staging: Path, t: dict) -> dict:
    test_pause(env, "after_lock")
    problems, interrupted = journal_state_problems(journal, args.accept_interrupted)
    if problems:
        raise Refused("administrative state is not consistent; no backup taken:\n  " + "\n  ".join(problems))
    realm = boot.get(kc.REALM)
    if not realm.get("adminEventsEnabled"):
        raise Refused("admin events are disabled in realm research: concurrent console/API changes could not be "
                      "detected, so no consistent checkpoint can be established")
    version = realm.get("attributes", {}).get("ri.realm.version", "1")
    export = kc.partial_export(boot)
    _, fp_before = kc.realm_fingerprint(boot)
    # Admin events are stored in the realm whose resource changed, so research-realm changes by master
    # administrators appear in 'research'. 'master' is also read, but its admin events are disabled by
    # default (unchanged here): master-realm-only changes are not detected (identity/README.md).
    seen = {r: {event_key(e) for e in recent_events(boot, r, "admin")} for r in (kc.REALM, "master")}
    window_start, ws_ms = jn.now(), int(time.time() * 1000) - 1000
    test_pause(env, "in_window")
    # journal and outbox: byte copies under the lock, checked against the live files afterwards
    jcp = journal.checkpoint()
    for src, rel in ((journal.path, JOURNAL), (journal.outbox, OUTBOX)):
        data = src.read_bytes() if src.exists() else b""
        write_private(staging / rel, data)
    events = journal.events()
    stopped = args.quiesce == "stop-keycloak"
    t0 = time.monotonic()
    try:
        if stopped:
            log(f"stopping {env.kc} (maintenance window)")
            run(["docker", "stop", "-t", "60", env.kc], timeout=120)
        test_pause(env, "before_dump")
        fd = os.open(staging / DUMP, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            run(["docker", "exec", env.pg, "pg_dump", "-U", "keycloak", "-d", "keycloak", "-Fc", "-Z", "6"],
                stdout=f, timeout=1800)
            f.flush()
            os.fsync(f.fileno())
        t["dump"] = time.monotonic() - t0
        db = {"name": "keycloak", "dump_format": "pg_dump-custom",
              "server_version_num": int(psql(env.pg, "SHOW server_version_num")),
              "changelog_entries": int(psql(env.pg, "SELECT count(*) FROM databasechangelog")),
              "changelog_last_id": psql(env.pg, "SELECT id FROM databasechangelog ORDER BY orderexecuted DESC LIMIT 1"),
              "migration_model": psql(env.pg, "SELECT version FROM migration_model ORDER BY update_time DESC LIMIT 1"),
              "realm_users": int(psql(env.pg, "SELECT count(*) FROM user_entity u JOIN realm r ON u.realm_id = r.id "
                                              "WHERE r.name = 'research' AND u.service_account_client_link IS NULL"))}
        pg_version = psql(env.pg, "SHOW server_version").split()[0]
    finally:
        if stopped:
            log(f"starting {env.kc}")
            run(["docker", "start", env.kc], timeout=120)
            wait_healthy(env.kc)
    window_end = jn.now()
    test_pause(env, "after_dump")
    # post-conditions: nothing changed administratively during the window
    changes = []
    for r in (kc.REALM, "master"):
        for e in recent_events(boot, r, "admin"):
            if e.get("time", 0) >= ws_ms and event_key(e) not in seen[r]:
                changes.append({"realm": r, "operation": e.get("operationType"), "resource": e.get("resourcePath"),
                                "client": e.get("authDetails", {}).get("clientId")})
    if changes:
        raise Refused(f"{len(changes)} Keycloak admin change(s) during the backup window (outside the "
                      f"administrative lock): {changes[:5]}; no backup taken; retry")
    _, fp_after = kc.realm_fingerprint(boot)
    if fp_after != fp_before:
        raise Refused("realm configuration changed during the backup window; no backup taken; retry")
    if journal.checkpoint() != jcp or (journal.outbox.read_bytes() if journal.outbox.exists() else b"") != \
            (staging / OUTBOX).read_bytes():
        raise Refused("journal or outbox changed during the backup window although the lock was held "
                      "(a writer bypassed the lock); no backup taken")
    user_events = [e for e in recent_events(boot, kc.REALM, "user") if e.get("time", 0) >= ws_ms]
    write_private(staging / EXPORT, json.dumps(export, indent=1, sort_keys=True) + "\n")
    kc_image = docker_out("inspect", "-f", "{{.Config.Image}}", env.kc)
    kc_version = docker_out("inspect", "-f", '{{index .Config.Labels "org.opencontainers.image.version"}}', env.kc)
    pg_image = docker_out("inspect", "-f", "{{.Config.Image}}", env.pg)
    runtime = ("Keycloak stopped during the dump: no logins, sessions or self-service changes in the window"
               if stopped else
               "not quiesced: logins, sessions, self-service password changes and brute-force counters are "
               "captured as of the dump snapshot")
    return {
        "realm": {"name": kc.REALM, "config_version": version, "fingerprint_sha256": fp_before},
        "software": {"keycloak": {"version": kc_version, "image": kc_image},
                     "postgres": {"version": pg_version, "image": pg_image}},
        "database": db,
        "journal": {**jcp, "interrupted_operations": interrupted,
                    "accepted_interrupted_operations": sorted(args.accept_interrupted)},
        "outbox": {"events": len(events), "last_event_id": events[-1]["event_id"] if events else None,
                   "delivery": {"consumers": [], "note": DELIVERY_NOTE}},
        "consistency": {
            "method": "keycloak-stopped" if stopped else "online-locked",
            "administrative": "journal lock held for the whole checkpoint; journal chain intact; journal and outbox "
                              "agree; no Keycloak admin event (realms research and master) in the window; realm "
                              "configuration fingerprint identical before and after",
            "postgres_snapshot": "pg_dump: one MVCC snapshot of database keycloak",
            "runtime_state": runtime,
            "window_start": window_start, "window_end": window_end, "admin_events_in_window": 0,
            "user_events_in_window": len(user_events), "realm_fingerprint_stable": True},
    }


def secrets_bundle(env: Env, staging: Path, recipient: str):
    if not re.fullmatch(r"[0-9A-F]{40}", recipient):
        raise Refused("--secrets-recipient must be a full 40-character upper-case OpenPGP fingerprint")
    if run(["gpg", "--batch", "--list-keys", recipient], check=False).returncode != 0:
        raise Refused(f"no public key {recipient} in the gpg keyring ({os.environ.get('GNUPGHOME', '~/.gnupg')})")
    if run(["gpg", "--batch", "--list-secret-keys", recipient], check=False).returncode == 0:
        log("warning: the private key for the secrets bundle is on this host; keep the recovery key offline "
            "or off-host, otherwise the bundle protects nothing against a compromise of this host")
    names = [n for n in SECRET_FILES if (env.state / "secrets" / n).exists()]
    tar = subprocess.Popen(["tar", "-C", str(env.state / "secrets"), "-cf", "-", *names], stdout=subprocess.PIPE)
    gpg = subprocess.run(["gpg", "--batch", "--yes", "--trust-model", "always", "--encrypt", "--recipient",
                          recipient, "--output", str(staging / SECRETS_BUNDLE)], stdin=tar.stdout,
                         capture_output=True)
    tar.stdout.close()
    if tar.wait() != 0 or gpg.returncode != 0:
        raise RuntimeError(f"secrets bundle failed: {gpg.stderr.decode(errors='replace')[-300:]}")
    os.chmod(staging / SECRETS_BUNDLE, 0o600)
    staging.joinpath(".secrets-meta").write_text(json.dumps({"recipient": recipient, "files": names}))


def build_manifest(env: Env, inst, bid, created_at, args, staging: Path, r: dict) -> dict:
    comps = []
    for rel in (DUMP, EXPORT, JOURNAL, OUTBOX, SECRETS_BUNDLE):
        p = staging / rel
        if p.exists():
            comps.append({"path": rel, "role": ROLES[rel], "bytes": p.stat().st_size, "sha256": sha256_file(p)})
    meta = staging / ".secrets-meta"
    if meta.exists():
        m = json.loads(meta.read_text())
        meta.unlink()
        sec = {"included": True, "method": "gpg-public-key", "recipient_fingerprint": m["recipient"],
               "files": m["files"]}
    else:
        sec = {"included": False}
    manifest = {"format": FORMAT, "format_version": FORMAT_VERSION, "backup_id": bid, "status": "complete",
                "created_at": created_at, "completed_at": jn.now(),
                "source": {"environment": env.environment, "project": env.project, "instance_id": inst["instance_id"],
                           "issuer": env.issuer, "state_root": str(env.state_root), "host": socket.gethostname(),
                           "restored_from": inst.get("restored_from")},
                "realm": r["realm"], "software": dict(r["software"], tool=git_info()), "database": r["database"],
                "journal": r["journal"], "outbox": r["outbox"], "consistency": r["consistency"], "secrets": sec,
                "components": comps}
    if args.label:
        manifest["label"] = args.label[:200]
    return manifest


def schema_errors(manifest) -> list[str]:
    try:
        import validate_contracts as vc
    except ImportError:  # jsonschema missing: structural checks below still run
        return []
    v = vc.validator_for("identity-backup-manifest.schema.json", vc.load_schemas())
    return sorted(f"{'/'.join(map(str, e.path))}: {e.message}" for e in v.iter_errors(manifest))


# --------------------------------------------------------------------------- verify

def external_checkpoint(bdir: Path) -> dict:
    m = json.loads((bdir / "manifest.json").read_text())
    return {"kind": "research-infra.identity-backup-checkpoint", "backup_id": m["backup_id"],
            "manifest_sha256": sha256_file(bdir / "manifest.json"), "created_at": m["created_at"],
            "source_instance_id": m["source"]["instance_id"],
            "journal": {k: m["journal"][k] for k in ("records", "last_seq", "terminal_sha256")},
            "outbox": {k: m["outbox"][k] for k in ("events", "last_event_id")}}


def verify(bdir: Path, *, deep=True, checkpoint: dict | None = None, env_name="acceptance") -> dict:
    """Integrity and internal consistency of one backup, before any restoration. Returns a report;
    report['ok'] is False with coded problems for anything missing, truncated, corrupted or inconsistent."""
    problems = []

    def problem(code, msg):
        problems.append({"code": code, "message": msg})

    report = {"path": str(bdir), "problems": problems}
    if bdir.name.startswith(".staging-"):
        problem("incomplete_backup", "a staging directory (interrupted or failed backup) is never a checkpoint")
    mpath = bdir / "manifest.json"
    try:
        manifest = json.loads(mpath.read_text())
    except FileNotFoundError:
        problem("manifest_missing", "manifest.json is missing (incomplete backup)")
        return dict(report, ok=False)
    except ValueError:
        problem("manifest_invalid", "manifest.json is not JSON (truncated or corrupted)")
        return dict(report, ok=False)
    if manifest.get("format") != FORMAT or manifest.get("format_version") != FORMAT_VERSION:
        problem("unsupported_format", f"format {manifest.get('format')} v{manifest.get('format_version')} is not "
                                      f"{FORMAT} v{FORMAT_VERSION}")
        return dict(report, ok=False)
    for e in schema_errors(manifest):
        problem("manifest_invalid", e)
    if manifest.get("status") != "complete":
        problem("incomplete_backup", f"status is {manifest.get('status')!r}")
    report.update(backup_id=manifest.get("backup_id"), manifest=manifest)
    for p in [bdir, *bdir.rglob("*")]:
        st = p.lstat()
        want = 0o700 if stat.S_ISDIR(st.st_mode) else 0o600
        if st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) & 0o077 or stat.S_ISLNK(st.st_mode):
            problem("permissions", f"{p.relative_to(bdir.parent)} must be owned by the operator, mode {want:04o}")
    listed = {c["path"]: c for c in manifest.get("components", [])}
    for rel in REQUIRED:
        if rel not in listed:
            problem("component_missing", f"required component {rel} not listed in the manifest")
    for rel, c in listed.items():
        p = bdir / rel
        if not p.is_file():
            problem("component_missing", f"{rel} is missing")
            continue
        size = p.stat().st_size
        if size != c["bytes"]:
            problem("component_truncated" if size < c["bytes"] else "component_size_mismatch",
                    f"{rel}: {size} bytes, manifest says {c['bytes']}")
        if sha256_file(p) != c["sha256"]:
            problem("checksum_mismatch", f"{rel}: SHA-256 differs from the manifest (corrupted or altered)")
    present = {str(p.relative_to(bdir)) for p in bdir.rglob("*") if p.is_file()} - {"manifest.json"}
    for extra in sorted(present - set(listed)):
        problem("unexpected_file", f"{extra} is not listed in the manifest")
    # journal copy: chain, checkpoint, interrupted operations
    j = jn.Journal(bdir)
    if (bdir / JOURNAL).is_file():
        for p in j.check_chain():
            problem("journal_integrity", p)
        try:
            cp = j.checkpoint()
            mj = manifest.get("journal", {})
            for k in ("records", "last_seq", "terminal_sha256"):
                if cp[k] != mj.get(k):
                    problem("journal_checkpoint_mismatch", f"journal {k} is {cp[k]}, manifest says {mj.get(k)}")
            interrupted = sorted(i["op_id"] for i in j.interrupted())
            if interrupted != sorted(mj.get("interrupted_operations", [])):
                problem("journal_checkpoint_mismatch", "interrupted operations differ from the manifest")
            if not set(interrupted) <= set(mj.get("accepted_interrupted_operations", [])):
                problem("journal_unreconciled", "interrupted operations were not accepted at backup time")
        except (jn.JournalError, ValueError, KeyError) as exc:
            problem("journal_integrity", str(exc))
    if (bdir / OUTBOX).is_file():
        for p in j.outbox_problems():
            problem("outbox_integrity", p)
        try:
            evs = j.events()
            mo = manifest.get("outbox", {})
            last = evs[-1]["event_id"] if evs else None
            if len(evs) != mo.get("events") or last != mo.get("last_event_id"):
                problem("outbox_checkpoint_mismatch", f"outbox has {len(evs)} events ending {last}, manifest says "
                                                      f"{mo.get('events')} ending {mo.get('last_event_id')}")
            if (bdir / JOURNAL).is_file() and not any(p["code"].startswith("journal") for p in problems):
                for p in cross_check(j):
                    problem("outbox_journal_mismatch", p)
        except (ValueError, KeyError) as exc:
            problem("outbox_integrity", f"unreadable outbox: {exc}")
    if (bdir / EXPORT).is_file():
        try:
            if json.loads((bdir / EXPORT).read_text()).get("realm") != kc.REALM:
                problem("realm_export_invalid", "realm export is not realm research")
        except ValueError:
            problem("realm_export_invalid", "realm export is not JSON")
    if checkpoint:
        report["checkpoint_checked"] = True
        if checkpoint.get("backup_id") != manifest.get("backup_id"):
            problem("checkpoint_mismatch", "independent checkpoint names another backup")
        elif checkpoint.get("manifest_sha256") != sha256_file(mpath):
            problem("checkpoint_mismatch", "manifest.json differs from the independently retained checkpoint "
                                           "(manifest rewritten)")
        elif checkpoint.get("journal") != {k: manifest["journal"][k] for k in ("records", "last_seq", "terminal_sha256")}:
            problem("checkpoint_mismatch", "journal checkpoint differs from the independently retained one")
    if deep and not any(p["code"] in ("component_missing", "checksum_mismatch", "component_truncated")
                        for p in problems):
        report["deep"] = deep_check(bdir, manifest, env_name, problem)
    report["ok"] = not problems
    return report


def deep_check(bdir: Path, manifest, env_name, problem) -> dict:
    """pg_restore --list in a throw-away container of the backup's pinned PostgreSQL image (no network)."""
    image = manifest["software"]["postgres"]["image"]
    prefix = {"dev": "ri-dev-", "acceptance": "ri-acc-"}.get(env_name, "ri-")
    name = f"{prefix}backup-verify-{secrets.token_hex(4)}"
    p = run(["docker", "run", "--rm", "--name", name, "--network", "none", "--read-only", "--cap-drop", "ALL",
             "--security-opt", "no-new-privileges:true", "--user", f"{os.getuid()}:{os.getgid()}",
             "--label", f"org.research-infra.env={env_name}", "--label", "org.research-infra.component=identity-backup",
             "-v", f"{bdir / DUMP}:/backup/keycloak.dump:ro", image, "pg_restore", "--list", "/backup/keycloak.dump"],
            check=False, timeout=300)
    listing = p.stdout.decode(errors="replace")
    if p.returncode != 0:
        problem("dump_unreadable", f"pg_restore --list failed: {p.stderr.decode(errors='replace').strip()[-300:]}")
        return {"pg_restore_list": "failed"}
    entries = [l for l in listing.splitlines() if l and not l.startswith(";")]
    # Read the whole archive (every data block decompressed), not only its table of contents.
    full = run(["docker", "run", "--rm", "--name", name + "-full", "--network", "none", "--read-only", "--cap-drop",
                "ALL", "--security-opt", "no-new-privileges:true", "--user", f"{os.getuid()}:{os.getgid()}",
                "--label", f"org.research-infra.env={env_name}", "--label", "org.research-infra.component=identity-backup",
                "-v", f"{bdir / DUMP}:/backup/keycloak.dump:ro", image, "pg_restore", "--exit-on-error", "-f", "/dev/null",
                "/backup/keycloak.dump"], check=False, timeout=600)
    if full.returncode != 0:
        problem("dump_unreadable", f"pg_restore could not read the whole archive: "
                                   f"{full.stderr.decode(errors='replace').strip()[-300:]}")
    for table in ("user_entity", "credential", "realm", "client", "databasechangelog", "fed_user_attribute"):
        if f"TABLE DATA public {table} " not in listing:
            problem("dump_incomplete", f"dump has no data for table {table}")
    return {"pg_restore_list": "ok", "full_read": "ok" if full.returncode == 0 else "failed",
            "toc_entries": len(entries)}


# --------------------------------------------------------------------------- restore

def destination_problems(env: Env, manifest: dict, confirm: str | None) -> list[str]:
    out = []
    if confirm != env.project:
        out.append(f"--confirm-destination must name the destination project exactly ({env.project})")
    if env.environment not in ("dev", "acceptance"):
        out.append(f"restoring into environment {env.environment!r} is not supported")
    containers = docker_out("ps", "-a", "--filter", f"label=com.docker.compose.project={env.project}",
                            "--format", "{{.Names}} {{.Status}}")
    if containers:
        out.append(f"destination project {env.project} has containers ({containers.splitlines()}): the default "
                   "restore never overwrites or stops an existing deployment")
    populated = [str(p) for p in (env.state / "postgres" / "pgdata", env.state / "audit" / "journal.jsonl",
                                  env.state / "outbox" / "events.jsonl", env.state / "instance.json")
                 if p.exists() and (p.is_file() or any(p.iterdir()))]
    if populated:
        out.append(f"destination state {env.state} is populated ({populated}): restore only into an empty "
                   "environment (remove a disposable one with 'ri-identity --env FILE destroy')")
    src = manifest["source"]
    if src["state_root"] == str(env.state_root) and src["project"] == env.project and populated:
        out.append("destination is the backup's source environment")
    with socket.socket() as s:
        if s.connect_ex(("127.0.0.1", env.port)) == 0:
            out.append(f"port 127.0.0.1:{env.port} is in use (another identity deployment is running there)")
    images = configured_images(env)
    kc_img, pg_img = images.get("keycloak"), images.get("postgres")
    want_kc = manifest["software"]["keycloak"]["image"]
    if kc_img != want_kc:
        out.append(f"incompatible restore target: destination Keycloak {kc_img} != backup {want_kc}; restore into "
                   "the backup's version, then upgrade (identity/README.md 'Upgrade')")
    pg_major = lambda v: v.split(".")[0]  # noqa: E731
    want_pg = manifest["software"]["postgres"]
    if not pg_img or (pg_img != want_pg["image"] and f":{pg_major(want_pg['version'])}." not in pg_img):
        out.append(f"incompatible restore target: destination PostgreSQL {pg_img} is not major "
                   f"{pg_major(want_pg['version'])}")
    return out


def configured_images(env: Env) -> dict:
    """The images this environment would run: compose.yaml plus its acceptance-only override."""
    import yaml
    files = [REPO / "identity" / "compose.yaml"]
    if env.vars.get("RI_IDENTITY_COMPOSE_OVERRIDE"):
        files.append(REPO / "identity" / env.vars["RI_IDENTITY_COMPOSE_OVERRIDE"])
    images = {}
    for f in files:
        for name, svc in (yaml.safe_load(f.read_text()).get("services") or {}).items():
            if "image" in svc:
                images[name] = svc["image"]
    return images


def restore(args) -> dict:
    env = Env()
    bdir = Path(args.backup).resolve()
    cp = json.loads(Path(args.checkpoint).read_text()) if args.checkpoint else None
    t = {"start": time.monotonic()}
    rep = verify(bdir, deep=True, checkpoint=cp, env_name=env.environment)
    if not rep["ok"]:
        raise Refused("backup verification failed; nothing restored:\n  " +
                      "\n  ".join(f"{p['code']}: {p['message']}" for p in rep["problems"]))
    manifest = rep["manifest"]
    t["verified"] = time.monotonic()
    problems = destination_problems(env, manifest, args.confirm_destination)
    if problems:
        raise Refused("destination refused; nothing restored:\n  " + "\n  ".join(problems))
    log(f"restore {manifest['backup_id']} into {env.project} ({env.state})")
    ri_identity(env, "init")
    ri_identity(env, "compose", "up", "-d", "--wait", "--wait-timeout", "120", "postgres")
    if psql(env.pg, "SELECT count(*) FROM pg_tables WHERE schemaname = 'public'") != "0":
        raise Refused("destination database is not empty; nothing restored")
    with open(bdir / DUMP, "rb") as f:
        p = subprocess.run(["docker", "exec", "-i", env.pg, "pg_restore", "-U", "keycloak", "-d", "keycloak",
                            "--exit-on-error", "--single-transaction", "--no-owner", "--role=keycloak"],
                           stdin=f, capture_output=True, timeout=1800)
    if p.returncode != 0:
        raise RuntimeError(f"pg_restore failed (single transaction: nothing applied): "
                           f"{p.stderr.decode(errors='replace')[-500:]}")
    t["db_restored"] = time.monotonic()
    for rel in (JOURNAL, OUTBOX):
        private_dir((env.state / rel).parent)
        shutil.copyfile(bdir / rel, env.state / rel)
        os.chmod(env.state / rel, 0o600)
    journal = jn.Journal(env.state)
    if journal.check_checkpoint(manifest["journal"]) or sha256_file(env.state / OUTBOX) != \
            next(c["sha256"] for c in manifest["components"] if c["path"] == OUTBOX):
        raise RuntimeError("restored journal or outbox differs from the backup")
    inst = instance(env.state, restored_from=manifest["backup_id"], source_instance=manifest["source"]["instance_id"])
    detail = {"backup_id": manifest["backup_id"], "manifest_sha256": sha256_file(bdir / "manifest.json"),
              "source_instance_id": manifest["source"]["instance_id"], "destination_instance_id": inst["instance_id"],
              "journal_checkpoint_seq": manifest["journal"]["last_seq"],
              "outbox_checkpoint_event": manifest["outbox"]["last_event_id"]}
    with journal.locked():
        journal.set_maintenance("restore")
        op = dict(op_id=jn.new_id("op"), operation="maintenance.restore", actor=configure.operator(),
                  via={"tool": "ri-identity", "client_id": "bootstrap-admin-recovery",
                       "os_user": configure.operator()["name"], "host": socket.gethostname()}, target={})
        journal.intent(detail=detail, **op)
        try:
            out = recover_credentials_and_sessions(env, args, journal, t)
        except BaseException as exc:
            journal.result(outcome="failed", detail=detail,
                           error={"code": "internal", "message": f"{type(exc).__name__}: {exc}"[:500]}, **op)
            journal.clear_maintenance()
            log(f"restore failed after the database was restored; the destination is left as it is for diagnosis. "
                f"Discard it with: identity/bin/ri-identity --env {env.file} destroy")
            raise
        detail.update(out)
        journal.result(outcome="succeeded", detail=detail, **op)
        journal.clear_maintenance()
    t["end"] = time.monotonic()
    import research_admin as ra
    v = ra.Admin(admin=kc.Admin.service(), journal=jn.Journal(env.state), operator="restore-check").verify()
    return {"restored": manifest["backup_id"], "destination": env.project, "issuer": env.issuer,
            "destination_instance_id": inst["instance_id"], "journal_checkpoint": manifest["journal"],
            "outbox_checkpoint": {k: manifest["outbox"][k] for k in ("events", "last_event_id")},
            "post_restore_verify": {"consistent": v["consistent"], "problems": v["problems"]},
            **{k: detail[k] for k in ("sessions_invalidated", "admin_client_rotated", "bootstrap_credentials_reset")},
            "seconds": {"verify": round(t["verified"] - t["start"], 1),
                        "database": round(t["db_restored"] - t["verified"], 1),
                        "until_healthy": round(t["healthy"] - t["start"], 1),
                        "until_admin_auth": round(t["admin_auth"] - t["start"], 1),
                        "total": round(t["end"] - t["start"], 1)}}


def invalidate_sessions(boot) -> dict:
    """Post-restore session invalidation (realms research and master): remove every user session
    (logout-all) and set the realm not-before to now, so refresh tokens and SSO cookies issued before
    the restore are refused. Access tokens already issued still validate LOCALLY (signature, expiry)
    until they expire (300 s): the signing keys are restored with the database."""
    now_s = int(time.time())
    for realm in (kc.REALM, "master"):
        boot.call("POST", f"{realm}/logout-all")
        if boot.get(realm).get("notBefore", 0) < now_s:
            boot.call("PUT", realm, {"notBefore": now_s})
    # The master not-before also invalidates the administrator's own token (issued before it): wait
    # past the not-before second, then obtain a new one.
    time.sleep(max(0.0, now_s + 1.1 - time.time()))
    boot._token, boot._expires = None, 0.0
    boot.token()
    return {"sessions_invalidated": True, "not_before": now_s}


def recover_credentials_and_sessions(env: Env, args, journal: jn.Journal, t: dict) -> dict:
    """The restored master realm still holds the SOURCE's bootstrap administrator and client; this
    environment's generated keycloak.env does not match them. Keycloak's own recovery command
    (bootstrap-admin service) creates a temporary admin client in the restored database while Keycloak
    is stopped; with it the bootstrap client secret and bootstrap user password are reset to this
    environment's values, the temporary client is deleted, sessions are invalidated, the realm is
    reconciled (configure) and the research-admin secret is rotated. No source secret is needed."""
    rid = f"ri-recovery-{secrets.token_hex(4)}"
    rsecret = secrets.token_urlsafe(32)
    ri_identity(env, "compose", "run", "--rm", "--no-deps", "-e", "RI_RECOVERY_CLIENT_ID",
                "-e", "RI_RECOVERY_CLIENT_SECRET", "keycloak", "bootstrap-admin", "service",
                "--client-id:env", "RI_RECOVERY_CLIENT_ID", "--client-secret:env", "RI_RECOVERY_CLIENT_SECRET",
                extra_env={"RI_RECOVERY_CLIENT_ID": rid, "RI_RECOVERY_CLIENT_SECRET": rsecret}, timeout=600)
    ri_identity(env, "compose", "up", "-d", "--wait", "--wait-timeout", "300")
    t["healthy"] = time.monotonic()
    rec = kc.Admin(token_realm="master", client_id=rid, client_secret=rsecret, kind="recovery")
    want = kc.read_secret_env(env.state / "secrets" / "keycloak.env")
    out = {"bootstrap_credentials_reset": []}
    found = rec.get(f"master/clients?clientId={want['KC_BOOTSTRAP_ADMIN_CLIENT_ID']}")
    if not found:
        raise RuntimeError(f"bootstrap client {want['KC_BOOTSTRAP_ADMIN_CLIENT_ID']} not found in the restored master realm")
    rep = rec.get(f"master/clients/{found[0]['id']}")
    rep["secret"] = want["KC_BOOTSTRAP_ADMIN_CLIENT_SECRET"]
    rec.call("PUT", f"master/clients/{found[0]['id']}", rep)
    out["bootstrap_credentials_reset"].append("bootstrap service client secret")
    users = rec.get(f"master/users?username={want['KC_BOOTSTRAP_ADMIN_USERNAME']}&exact=true")
    if users:
        rec.call("PUT", f"master/users/{users[0]['id']}/reset-password",
                 {"type": "password", "value": want["KC_BOOTSTRAP_ADMIN_PASSWORD"], "temporary": False})
        out["bootstrap_credentials_reset"].append("bootstrap administrator password")
    boot = kc.Admin.bootstrap()
    boot.token()
    rc = boot.get(f"master/clients?clientId={rid}")
    for c in rc:
        boot.call("DELETE", f"master/clients/{c['id']}")
    out["recovery_client_removed"] = bool(rc) and not boot.get(f"master/clients?clientId={rid}")
    if args.keep_sessions:
        out["sessions_invalidated"] = False
        log("--keep-sessions: restored sessions, refresh tokens and the not-before policy were left as they were "
            "(diagnostic use only)")
    else:
        out.update(invalidate_sessions(boot))
    with contextlib.redirect_stdout(sys.stderr):  # progress to stderr; stdout carries the JSON result
        configure.apply(boot)
        configure.rotate(boot, journal, reason=f"post-restore controlled rotation ({Path(args.backup).name})")
    kc.Admin.service().token()
    t["admin_auth"] = time.monotonic()
    out["admin_client_rotated"] = True
    return out


# --------------------------------------------------------------------------- CLI

def cmd_list(args) -> dict:
    env = Env()
    root = env.backup_root(args.backup_root)
    out = []
    for d in sorted(root.iterdir()):
        if not d.is_dir():
            continue
        if d.name.startswith(".staging-"):
            out.append({"path": str(d), "status": "INCOMPLETE (staging: interrupted or running backup)"})
            continue
        try:
            m = json.loads((d / "manifest.json").read_text())
            out.append({"path": str(d), "backup_id": m["backup_id"], "status": m["status"], "created_at": m["created_at"],
                        "method": m["consistency"]["method"], "keycloak": m["software"]["keycloak"]["version"],
                        "journal_seq": m["journal"]["last_seq"], "outbox_events": m["outbox"]["events"],
                        "bytes": sum(c["bytes"] for c in m["components"])})
        except (OSError, ValueError, KeyError):
            out.append({"path": str(d), "status": "UNREADABLE manifest"})
    return {"backup_root": str(root), "backups": out}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="ri-identity", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("backup")
    bs = b.add_subparsers(dest="action", required=True)
    c = bs.add_parser("create")
    c.add_argument("--label")
    c.add_argument("--quiesce", choices=("none", "stop-keycloak"), default="none",
                   help="stop-keycloak: maintenance window (Keycloak unavailable during the dump)")
    c.add_argument("--secrets-recipient", metavar="FPR", help="also bundle the external secrets, gpg-encrypted to FPR")
    c.add_argument("--accept-interrupted", action="append", default=[], metavar="OP_ID")
    c.add_argument("--checkpoint-out", metavar="FILE", help="write the independent checkpoint here (outside the root)")
    c.add_argument("--lock-timeout", type=float, default=60.0)
    c.add_argument("--backup-root", help=argparse.SUPPRESS)
    v = bs.add_parser("verify")
    v.add_argument("dir")
    v.add_argument("--no-deep", action="store_true", help="skip pg_restore --list")
    v.add_argument("--checkpoint", metavar="FILE")
    li = bs.add_parser("list")
    li.add_argument("--backup-root", help=argparse.SUPPRESS)
    k = bs.add_parser("checkpoint")
    k.add_argument("dir")
    k.add_argument("--out")
    r = sub.add_parser("restore")
    r.add_argument("backup")
    r.add_argument("--confirm-destination", metavar="PROJECT")
    r.add_argument("--checkpoint", metavar="FILE")
    r.add_argument("--keep-sessions", action="store_true", help="diagnostic: do not invalidate restored sessions")
    jc = sub.add_parser("journal-checkpoint")
    jc.add_argument("--out")
    try:
        args = ap.parse_args(argv)
    except SystemExit as exc:
        return EXIT_USAGE if exc.code else EXIT_OK
    try:
        if args.cmd == "backup" and args.action == "create":
            res = create(args)
        elif args.cmd == "backup" and args.action == "verify":
            cp = json.loads(Path(args.checkpoint).read_text()) if args.checkpoint else None
            env_name = os.environ.get("RI_ENV_FILE") and kc.read_env(Path(os.environ["RI_ENV_FILE"])).get("RI_ENVIRONMENT")
            res = verify(Path(args.dir).resolve(), deep=not args.no_deep, checkpoint=cp, env_name=env_name or "acceptance")
            res.pop("manifest", None)
            print(json.dumps(res, indent=2))
            return EXIT_OK if res["ok"] else EXIT_VERIFY
        elif args.cmd == "backup" and args.action == "list":
            res = cmd_list(args)
        elif args.cmd == "backup" and args.action == "checkpoint":
            res = external_checkpoint(Path(args.dir).resolve())
            if args.out:
                write_private(Path(args.out).resolve(), json.dumps(res, indent=2) + "\n")
        elif args.cmd == "restore":
            res = restore(args)
        else:
            env = Env()
            res = dict(jn.Journal(env.state).checkpoint(), kind="research-infra.identity-journal-checkpoint",
                       instance_id=instance(env.state)["instance_id"], recorded_at=jn.now())
            if args.out:
                out = Path(args.out).resolve()
                if env.state in out.parents:
                    raise Refused("--out must be outside the identity state (the point is an independent copy)")
                write_private(out, json.dumps(res, indent=2) + "\n")
    except (Refused, EnvProblem) as exc:
        print(f"ri-identity: refused: {exc}" if isinstance(exc, Refused) else f"ri-identity: {exc}", file=sys.stderr)
        return exc.exit_code
    except jn.Busy as exc:
        print(f"ri-identity: {exc}", file=sys.stderr)
        return EXIT_ENV
    except (kc.ConfigError, kc.HTTPError, OSError) as exc:
        print(f"ri-identity: {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_ENV
    except (RuntimeError, ValueError, KeyError, subprocess.TimeoutExpired) as exc:
        print(f"ri-identity: failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_ERROR
    print(json.dumps(res, indent=2))
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
