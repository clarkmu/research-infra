#!/usr/bin/env python3
"""RI-1c identity recovery drill (acceptance only; DESTRUCTIVE to the ri-acc-ri1c-* environments).

    python3 -I identity/scripts/recovery_drill.py --yes [--keep]

Environments (env files ~/.config/research-infra/acc-ri1c-{src,dst,dr}.env, Compose projects
ri-acc-ri1c-*): 'src' is built from empty state with the synthetic fixture; 'dst' (another port) receives
the main restore; 'dr' reuses src's loopback endpoint after src is stopped, to study what a same-issuer
disaster-recovery restore does to sessions, tokens and lockouts. The upgrade environments are used
only for one read-only compatibility refusal. The dev environment is used only for read-only refusal
checks (restore targeting it must be refused); it is never stopped or changed.

Phases: A fixture; B consistency under concurrency and failure; C main backup; D verification
failure injection; E destination refusals; F restore, identity comparison, real authentication,
administrative recovery; G sessions and brute force after restore; H interrupted operations and
writes; I secret exposure; J cleanup. A sanitized JSON report goes to --report-dir.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import drill_lib as dl  # noqa: E402
from drill_lib import JHUB, SPARK, expect  # noqa: E402
import journal as jn  # noqa: E402
import kc  # noqa: E402

STATE_BASE = Path.home() / ".local" / "state" / "research-infra"
BACKUPS = STATE_BASE / "acc-ri1c-backups"
WORK = STATE_BASE / "acc-ri1c-work"
KEYS = STATE_BASE / "acc-ri1c-keys"   # disposable gpg home: never inside the backup root


def destroy(env: dl.Env):
    if env.vars["RI_ENVIRONMENT"] != "acceptance" or not env.project.startswith("ri-acc-ri1c-"):
        raise SystemExit(f"refusing to destroy {env.project}")
    dl.ri(env, "destroy", "--yes")


def fresh_dir(path: Path):
    if path.exists():
        expect(str(path).startswith(str(STATE_BASE / "acc-ri1c-")), f"refusing to remove {path}")
        shutil.rmtree(path)
    path.mkdir(mode=0o700, parents=True)


def backups() -> list[Path]:
    return sorted(p for p in BACKUPS.iterdir() if p.is_dir() and p.name.startswith("idb-")) if BACKUPS.exists() else []


def newest_backup() -> Path:
    return backups()[-1]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--yes", action="store_true")
    ap.add_argument("--keep", action="store_true", help="leave the environments running (for inspection)")
    ap.add_argument("--report-dir", type=Path,
                    default=Path.home() / "code" / "agent-reports" / "research-infra" / "RI-1c-evidence")
    args = ap.parse_args()
    if not args.yes:
        print("recovery drill destroys and rebuilds the ri-acc-ri1c-* environments; pass --yes", file=sys.stderr)
        return 2
    src, dst, dr, upg = dl.Env("src"), dl.Env("dst"), dl.Env("dr"), dl.Env("upg")
    dev = dl.Env("dev", Path.home() / ".config" / "research-infra" / "dev.env")
    rep = dl.Report("RI-1c identity recovery drill", args.report_dir)
    M = rep.measurements
    fx = {}
    try:
        run_phases(rep, M, src, dst, dr, upg, dev, fx)
    finally:
        for e in (src, dst, dr):
            rep.add_secrets_from(e)
        path = rep.write("recovery-drill-report.json", {"environments": {e.name: e.project for e in (src, dst, dr)}})
        print(f"\nreport: {path}\nsummary: {rep.summary()}")
        if not args.keep:
            for e in (src, dst, dr):
                destroy(e)
            shutil.rmtree(WORK, ignore_errors=True)
            shutil.rmtree(KEYS, ignore_errors=True)
            print("cleanup: ri-acc-ri1c-src, -dst, -dr destroyed; work and key directories removed")
    return 0 if not any(r["result"] == "FAIL" for r in rep.results) else 1


def run_phases(rep, M, src, dst, dr, upg, dev, fx):
    # ------------------------------------------------------------------ A. fixture
    for e in (src, dst, dr):
        destroy(e)
    fresh_dir(BACKUPS)
    fresh_dir(WORK)
    fresh_dir(KEYS)
    dev_before = {"journal": dl.sha256(dev.state / "audit" / "journal.jsonl"),
                  "containers": dl.run(["docker", "inspect", "-f", "{{.Name}} {{.State.StartedAt}}",
                                        "ri-dev-identity-keycloak", "ri-dev-identity-postgres"]).stdout}
    with rep.check("A1", "source environment from empty state (26.8.2)") as d:
        p = dl.ri(src, "up")
        expect(p.returncode == 0, p.stderr[-500:])
        d["seconds_to_configured"] = p.seconds
    with rep.check("A2", "synthetic identity fixture through research-admin") as d:
        fx.update(dl.build_fixture(src))
        snap = dl.snapshot(src)
        d["accounts"] = sorted(snap["users"])
        d["identity_providers"] = [i["alias"] for i in snap["identity_providers"]]
        linked = snap["users"]["synth-external"]["federated"]
        expect(linked and linked[0][0] == dl.UPSTREAM_IDP, "external link missing")
        expect("UPDATE_PASSWORD" in snap["users"]["synth-temp"]["required_actions"], "temporary password")
        d["external_link"] = "synth-external <- fixture-upstream (explicit, research-admin link)"
    with rep.check("A3", "fixture authorization matrix on the source (real logins)") as d:
        m = dl.auth_matrix(src)
        d.update(m)
        expect(not m["mismatches"], m["mismatches"])
    gpg_fpr = make_gpg_key()

    # ------------------------------------------------------------------ B. consistency
    with rep.check("B1", "research-admin mutation during a backup waits for the checkpoint (lock shared)") as d:
        bg = dl.Background([dl.RI, "--env", src.file, "backup", "create", "--label", "b1-concurrent"],
                           env_extra={"RI_BACKUP_TEST_PAUSE": "in_window:6"})
        expect(bg.wait_for("TEST PAUSE"), "backup did not reach its window")
        t0 = time.monotonic()
        p = dl.ra(src, "grant", "synth-noaccess", JHUB)
        waited = time.monotonic() - t0
        rc, out, err = bg.finish()
        expect(rc == 0, f"backup failed: {err[-400:]}")
        expect(p.returncode == 0, f"grant after waiting: {p.stderr}")
        b = json.loads(out)
        grant_seq = [r for r in jn.Journal(src.use().state).records() if r["op_id"] == dl.jout(p)["op_id"]][0]["seq"]
        expect(waited >= 4, f"grant did not wait ({waited:.1f} s)")
        expect(b["journal"]["last_seq"] < grant_seq, "grant inside the checkpoint")
        d.update(grant_waited_seconds=round(waited, 1), backup_last_seq=b["journal"]["last_seq"],
                 grant_intent_seq=grant_seq - 1, backup=b["backup_id"])
        dl.ra(src, "revoke", "synth-noaccess", JHUB)
    with rep.check("B2", "research-admin blocked beyond its 30 s bound fails closed (exit 5, names the backup)") as d:
        bg = dl.Background([dl.RI, "--env", src.file, "backup", "create", "--label", "b2-long"],
                           env_extra={"RI_BACKUP_TEST_PAUSE": "in_window:36"})
        expect(bg.wait_for("TEST PAUSE"), "backup did not reach its window")
        p = dl.ra(src, "grant", "synth-noaccess", JHUB)
        rc, _, err = bg.finish()
        expect(rc == 0, err[-300:])
        expect(p.returncode == 5 and "maintenance operation (backup" in p.stderr, f"{p.returncode} {p.stderr}")
        d.update(research_admin_exit=p.returncode, message=p.stderr.strip()[:200], seconds=p.seconds)
    with rep.check("B3", "direct Keycloak admin API change during the window: backup refused, lock released") as d:
        before = backups()
        bg = dl.Background([dl.RI, "--env", src.file, "backup", "create", "--label", "b3-raw"],
                           env_extra={"RI_BACKUP_TEST_PAUSE": "in_window:5"})
        expect(bg.wait_for("TEST PAUSE"), "backup did not reach its window")
        svc = src.service()  # the research-admin client, used raw: bypasses the CLI and its lock
        uid = svc.find_user("synth-noaccess")["id"]
        cid = svc.client_uuid(SPARK)
        role = svc.get(f"{kc.REALM}/clients/{cid}/roles/user")
        svc.call("POST", f"{kc.REALM}/users/{uid}/role-mappings/clients/{cid}", [role])
        rc, _, err = bg.finish()
        svc.call("DELETE", f"{kc.REALM}/users/{uid}/role-mappings/clients/{cid}", [role])
        expect(rc == 4 and "admin change" in err, f"backup exit {rc}: {err[-400:]}")
        expect(backups() == before, "a backup was published")
        expect(not list(BACKUPS.glob(".staging-*")), "staging left behind")
        t0 = time.monotonic()
        with jn.Journal(src.use().state).locked(timeout=2):
            pass
        d.update(backup_exit=rc, refusal=[l for l in err.splitlines() if "refused" in l][0][:300],
                 lock_acquired_after_failure_seconds=round(time.monotonic() - t0, 2), published=False)
    with rep.check("B4", "interrupted backup (SIGKILL): staging never valid, lock released, next backup notes it") as d:
        bg = dl.Background([dl.RI, "--env", src.file, "backup", "create", "--label", "b4-killed"],
                           env_extra={"RI_BACKUP_TEST_PAUSE": "before_dump:60"})
        expect(bg.wait_for("TEST PAUSE"), "backup did not reach the dump")
        pid = int([l for l in bg.err if "TEST PAUSE" in l][0].split("pid ")[1].rstrip(")\n"))
        os.kill(pid, signal.SIGKILL)
        bg.finish()
        staging = list(BACKUPS.glob(".staging-*"))
        expect(len(staging) == 1, f"staging dirs {staging}")
        v = dl.ri(src, "backup", "verify", staging[0], "--no-deep")
        lst = dl.jout(dl.ri(src, "backup", "list"))
        p = dl.ra(src, "list")
        expect(v.returncode == 7 and "incomplete_backup" in v.stdout, v.stdout[-300:])
        expect(p.returncode == 0 and p.seconds < 10, "lock not released after kill")
        nb = dl.ri(src, "backup", "create", "--label", "b4-after-kill")
        expect(nb.returncode == 0, nb.stderr[-300:])
        m = json.loads((Path(dl.jout(nb)["path"]) / "manifest.json").read_text())
        expect(m["consistency"]["stale_maintenance_marker"], "stale marker not reported")
        d.update(staging_verify_exit=v.returncode, listed_as=[x["status"] for x in lst["backups"] if "staging" in x["path"]],
                 research_admin_after_kill_seconds=p.seconds, stale_marker=m["consistency"]["stale_maintenance_marker"])
        shutil.rmtree(staging[0])
    with rep.check("B5", "maintenance-window method (--quiesce stop-keycloak) on the disposable source") as d:
        p = dl.ri(src, "backup", "create", "--quiesce", "stop-keycloak", "--label", "b5-stopped")
        expect(p.returncode == 0, p.stderr[-400:])
        r = dl.jout(p)
        expect(r["method"] == "keycloak-stopped", r["method"])
        expect(dl.run(["docker", "inspect", "-f", "{{.State.Health.Status}}", f"{src.project}-keycloak"]).stdout.strip()
               == "healthy", "keycloak not healthy after the window")
        d.update(method=r["method"], seconds=r["seconds"], keycloak_unavailable_seconds_approx=r["seconds"]["lock_held"])

    # ------------------------------------------------------------------ C. main backup
    accounts = json.loads((src.state / "secrets" / "synthetic-accounts.json").read_text())
    sess = {}
    with rep.check("C1", "pre-backup runtime state: session, tokens, lockout (for the G phase)") as d:
        b1 = kc.Browser()
        r = dl.app_login(src.use(), SPARK, "synth-both", accounts["synth-both"]["password"], browser=b1)
        expect(r["outcome"] == "granted", r)
        sess["t1"], sess["browser"] = r["_tokens"], b1
        sess["src_keys"] = kc.jwks()
        for _ in range(5):
            dl.app_login(src, SPARK, "synth-locked", "Wrong-password-" + kc.secrets.token_hex(4))
            time.sleep(1.2)  # avoid quick-login-check timing; plain failure counting
        bf = src.boot().get(f"{kc.REALM}/attack-detection/brute-force/users/{accounts['synth-locked']['keycloak_id']}")
        expect(bf.get("disabled"), f"not locked: {bf}")
        lf = dl.run(["docker", "exec", f"{src.project}-postgres", "psql", "-U", "keycloak", "-d", "keycloak", "-Atc",
                     "SELECT count(*) FROM information_schema.tables WHERE table_name ILIKE '%login_failure%'"]).stdout
        rows = dl.run(["docker", "exec", f"{src.project}-postgres", "psql", "-U", "keycloak", "-d", "keycloak", "-Atc",
                       "SELECT count(*) FROM login_failure"]).stdout.strip() if lf.strip() != "0" else "no table"
        ses = dl.run(["docker", "exec", f"{src.project}-postgres", "psql", "-U", "keycloak", "-d", "keycloak", "-Atc",
                      "SELECT count(*) FROM offline_user_session WHERE offline_flag = '0'"]).stdout.strip()
        d.update(synth_both_session="1 browser SSO session, access + refresh token held by the drill",
                 synth_locked=bf, login_failure_rows_in_db=rows, persistent_online_sessions_in_db=ses)
    state_before = dl.snapshot(src)
    j_before = jn.Journal(src.use().state)
    with rep.check("C2", "backup create with encrypted secrets bundle and independent checkpoint") as d:
        cp_file = WORK / "independent-checkpoint.json"
        p = dl.ri(src, "backup", "create", "--label", "main", "--secrets-recipient", gpg_fpr,
                  "--checkpoint-out", cp_file, env_extra={"GNUPGHOME": str(KEYS)})
        expect(p.returncode == 0, p.stderr[-500:])
        main = dl.jout(p)
        d.update({k: main[k] for k in ("backup_id", "method", "sizes_bytes", "seconds", "journal", "outbox")})
        d["warning_printed"] = [l.strip() for l in p.stderr.splitlines() if "warning" in l][:1]
        M["backup"] = {"sizes_bytes": main["sizes_bytes"], "seconds": main["seconds"], "wall_seconds": p.seconds}
        mf = json.loads((Path(main["path"]) / "manifest.json").read_text())
        expect(mf["journal"]["last_seq"] == j_before.checkpoint()["last_seq"], "journal checkpoint")
        expect(mf["secrets"]["included"] and "keycloak.env" in mf["secrets"]["files"], "secrets bundle")
        expect(not any(s in (Path(main["path"]) / "manifest.json").read_text()
                       for s in kc.read_env(src.state / "secrets" / "keycloak.env").values() if len(s) > 12),
               "secret value in manifest")
        shutil.copy(Path(main["path"]) / "manifest.json", WORK / "main-manifest.json")
    bdir = Path(main["path"])
    with rep.check("C3", "backup verify (deep: pg_restore list and full read) and independent checkpoint") as d:
        p = dl.ri(src, "backup", "verify", bdir, "--checkpoint", cp_file)
        v = dl.jout(p)
        expect(p.returncode == 0 and v["ok"] and v.get("checkpoint_checked"), p.stdout[-500:])
        d.update(deep=v["deep"], seconds=p.seconds)
        M["verify_seconds"] = p.seconds
    with rep.check("C4", "post-checkpoint changes on the source (revocations a restore will undo)") as d:
        for args in (("disable", "synth-chat", "--reason", "RI-1c: revoked after the checkpoint"),
                     ("revoke", "synth-both", JHUB)):
            p = dl.ra(src, *args)
            expect(p.returncode == 0, p.stderr)
        r = dl.app_login(src.use(), SPARK, "synth-both", accounts["synth-both"]["password"])
        sess["t2"] = r["_tokens"]  # a session created AFTER the checkpoint
        post = [e["event_id"] for e in jn.Journal(src.state).events()][mf["outbox"]["events"]:]
        d.update(post_checkpoint_events=post, source_state="synth-chat disabled; synth-both lost jupyterhub-test")
        sess["post_events"] = post

    # ------------------------------------------------------------------ D. verification failure injection
    def tampered(tag, fn, *, keep_manifest=False):
        copy = WORK / f"bad-{tag}" / bdir.name
        if copy.parent.exists():
            shutil.rmtree(copy.parent)
        copy.parent.mkdir(mode=0o700)
        shutil.copytree(bdir, copy)
        fn(copy)
        return copy

    def rewrite_manifest(copy, mutate=None):
        m = json.loads((copy / "manifest.json").read_text())
        for c in m["components"]:
            f = copy / c["path"]
            c["bytes"], c["sha256"] = f.stat().st_size, dl.sha256(f)
        if mutate:
            mutate(m)
        (copy / "manifest.json").write_text(json.dumps(m, indent=2) + "\n")

    def flip(f: Path, offset_frac=0.6):
        data = bytearray(f.read_bytes())
        i = int(len(data) * offset_frac)
        data[i] ^= 0xFF
        f.write_bytes(bytes(data))

    def truncate_journal_tail(copy, n=2):
        f = copy / "audit/journal.jsonl"
        lines = f.read_bytes().splitlines(keepends=True)
        f.write_bytes(b"".join(lines[:-n]))

    def attacker_rewrite(copy):
        """Drop the last operation from the journal AND its outbox events, rewrite the manifest consistently."""
        f = copy / "audit/journal.jsonl"
        lines = f.read_bytes().splitlines(keepends=True)
        ids = {e for x in lines[-2:] for e in json.loads(x).get("detail", {}).get("events", [])}
        f.write_bytes(b"".join(lines[:-2]))
        o = copy / "outbox/events.jsonl"
        keep = [x for x in o.read_bytes().splitlines(keepends=True) if json.loads(x)["event_id"] not in ids]
        o.write_bytes(b"".join(keep))
        cp = jn.Journal(copy).checkpoint()
        rewrite_manifest(copy, lambda m: (m["journal"].update(records=cp["records"], last_seq=cp["last_seq"],
                                                               terminal_sha256=cp["terminal_sha256"]),
                                          m["outbox"].update(events=len(keep),
                                                             last_event_id=json.loads(keep[-1])["event_id"])))

    def drop_event(copy):
        f = copy / "outbox/events.jsonl"
        lines = f.read_bytes().splitlines(keepends=True)
        f.write_bytes(b"".join(lines[:-1]))
        last = json.loads(lines[-2])["event_id"]
        rewrite_manifest(copy, lambda m: m["outbox"].update(events=len(lines) - 1, last_event_id=last))

    cases = [
        ("D1", "missing component (outbox removed)", lambda c: (c / "outbox/events.jsonl").unlink(), {"component_missing"}, False),
        ("D2", "corrupted database dump (one byte)", lambda c: flip(c / "postgres/keycloak.dump"), {"checksum_mismatch"}, False),
        ("D3", "truncated dump with a consistently rewritten manifest (deep check)",
         lambda c: ((c / "postgres/keycloak.dump").write_bytes((c / "postgres/keycloak.dump").read_bytes()[:len((c / "postgres/keycloak.dump").read_bytes()) * 2 // 3]),
                    rewrite_manifest(c)), {"dump_unreadable", "dump_incomplete"}, True),
        ("D4", "truncated journal (last records removed)", lambda c: truncate_journal_tail(c), {"checksum_mismatch", "journal_checkpoint_mismatch"}, False),
        ("D5", "journal record altered, manifest checksums rewritten",
         lambda c: ((c / "audit/journal.jsonl").write_bytes((c / "audit/journal.jsonl").read_bytes().replace(b'"outcome":"succeeded"', b'"outcome":"refused"', 1)),
                    rewrite_manifest(c)), {"journal_integrity"}, False),
        ("D6", "manifest checksum mismatch (realm export entry edited)",
         lambda c: rewrite_manifest(c, lambda m: [x.update(sha256="0" * 64) for x in m["components"] if x["role"] == "realm_export"]),
         {"checksum_mismatch"}, False),
        ("D7", "inconsistent journal checkpoint in the manifest",
         lambda c: rewrite_manifest(c, lambda m: m["journal"].update(last_seq=m["journal"]["last_seq"] - 1)),
         {"journal_checkpoint_mismatch"}, False),
        ("D8", "inconsistent outbox checkpoint in the manifest",
         lambda c: rewrite_manifest(c, lambda m: m["outbox"].update(events=m["outbox"]["events"] + 1)),
         {"outbox_checkpoint_mismatch"}, False),
        ("D9", "outbox event removed consistently (journal still references it)", drop_event, {"outbox_journal_mismatch"}, False),
        ("D10", "incomplete backup (status not complete)", lambda c: rewrite_manifest(c, lambda m: m.update(status="in_progress")),
         {"incomplete_backup", "manifest_invalid"}, False),
        ("D11", "incomplete backup (manifest missing)", lambda c: (c / "manifest.json").unlink(), {"manifest_missing"}, False),
        ("D12", "unsupported backup format version", lambda c: rewrite_manifest(c, lambda m: m.update(format_version=2)),
         {"unsupported_format"}, False),
        ("D13", "unexpected file and loose permissions",
         lambda c: ((c / "audit/extra.txt").write_text("x"), os.chmod(c / "audit/journal.jsonl", 0o644)),
         {"unexpected_file", "permissions"}, False),
    ]
    for cid, name, fn, codes, deep in cases:
        with rep.check(cid, f"verify detects: {name}") as d:
            c = tampered(cid, fn)
            args_ = ["backup", "verify", c] + ([] if deep else ["--no-deep"])
            p = dl.ri(src, *args_)
            v = dl.jout(p) or {}
            got = {x["code"] for x in v.get("problems", [])}
            expect(p.returncode == 7 and (codes & got), f"exit {p.returncode}, codes {got}")
            d.update(exit=p.returncode, codes=sorted(got))
    with rep.check("D14", "attacker rewrites journal tail AND manifest: internal checks pass, independent checkpoint detects") as d:
        c = tampered("D14", attacker_rewrite)
        p1 = dl.ri(src, "backup", "verify", c, "--no-deep")
        p2 = dl.ri(src, "backup", "verify", c, "--no-deep", "--checkpoint", cp_file)
        expect(p1.returncode == 0, f"internal verify should not detect a consistent rewrite: {p1.stdout[-300:]}")
        expect(p2.returncode == 7 and "checkpoint_mismatch" in p2.stdout, p2.stdout[-300:])
        d.update(without_checkpoint=f"exit {p1.returncode} (integrity is not authenticity)",
                 with_checkpoint=f"exit {p2.returncode} checkpoint_mismatch")
    with rep.check("D15", "restore of a corrupted backup is refused before anything is created") as d:
        c = WORK / "bad-D2" / bdir.name
        p = dl.ri(dst, "restore", c, "--confirm-destination", dst.project)
        expect(p.returncode == 4 and "verification failed" in p.stderr, p.stderr[-300:])
        expect(not (dst.state / "postgres" / "pgdata").exists() and
               not dl.run(["docker", "ps", "-aq", "--filter", f"label=com.docker.compose.project={dst.project}"]).stdout.strip(),
               "destination touched")
        d.update(exit=p.returncode, destination="untouched")

    # ------------------------------------------------------------------ E. destination refusals
    refusals = [
        ("E1", "restore into a populated environment (the running source)", src, src.project, "populated"),
        ("E2", "restore targeting the running dev environment", dev, "ri-dev-identity", "has containers"),
        ("E3", "restore without the exact destination confirmation", dst, "ri-acc-ri1c-WRONG", "--confirm-destination"),
        ("E4", "incompatible restore target (Keycloak 26.7.5 environment)", upg, upg.project, "incompatible restore target"),
    ]
    for cid, name, env, confirm, needle in refusals:
        with rep.check(cid, name) as d:
            p = dl.ri(env, "restore", bdir, "--confirm-destination", confirm)
            expect(p.returncode == 4 and needle in p.stderr, f"exit {p.returncode}: {p.stderr[-400:]}")
            d.update(exit=p.returncode, reasons=[l.strip() for l in p.stderr.splitlines()[1:]][:4])
    with rep.check("E5", "dev environment unchanged by the refusal checks") as d:
        after = {"journal": dl.sha256(dev.state / "audit" / "journal.jsonl"),
                 "containers": dl.run(["docker", "inspect", "-f", "{{.Name}} {{.State.StartedAt}}",
                                       "ri-dev-identity-keycloak", "ri-dev-identity-postgres"]).stdout}
        expect(after == dev_before, "dev changed")
        d["dev"] = "journal hash and container start times unchanged"
    with rep.check("E6", "backup root inside the repository or the identity state is refused", "integration") as d:
        for bad in (dl.REPO / "var" / "backups", src.state / "backups"):
            p = dl.ri(src, "backup", "create", "--backup-root", bad)
            expect(p.returncode == 4 and "must not be inside" in p.stderr, p.stderr[-200:])
        expect(not (dl.REPO / "var").exists(), "directory created in the repository")
        d["refused"] = ["<repo>/var/backups", "$RI_STATE_ROOT/identity/backups"]

    # ------------------------------------------------------------------ F. restore into dst
    with rep.check("F1", "restore into the empty dst environment (verified, timed)") as d:
        with dl.MemSampler([f"{dst.project}-keycloak", f"{dst.project}-postgres"]) as ms:
            p = dl.ri(dst, "restore", bdir, "--confirm-destination", dst.project, "--checkpoint", cp_file)
        expect(p.returncode == 0, p.stderr[-800:])
        r = dl.jout(p)
        expect(r["post_restore_verify"]["consistent"], r["post_restore_verify"])
        d.update({k: r[k] for k in ("seconds", "sessions_invalidated", "admin_client_rotated",
                                    "bootstrap_credentials_reset", "destination_instance_id")})
        M["restore"] = {"seconds": r["seconds"], "wall_seconds": p.seconds, "peak": ms.peak}
    with rep.check("F2", "secrets recovery: decrypt the gpg bundle with the off-backup key; fixture passwords restored") as d:
        out = WORK / "secrets-extract"
        out.mkdir(mode=0o700)
        dec = subprocess.run(["gpg", "--batch", "--homedir", str(KEYS), "--pinentry-mode", "loopback", "--passphrase", "",
                              "--decrypt", str(bdir / "secrets/secrets.tar.gpg")], capture_output=True)
        expect(dec.returncode == 0, dec.stderr[-200:])
        subprocess.run(["tar", "-C", str(out), "-xf", "-"], input=dec.stdout, check=True)
        names = sorted(x.name for x in out.iterdir())
        for n in ("synthetic-accounts.json", "ri1c-fixture.json"):
            shutil.copy(out / n, dst.state / "secrets" / n)
            os.chmod(dst.state / "secrets" / n, 0o600)
        nokey = subprocess.run(["gpg", "--batch", "--homedir", str(WORK / "empty-gnupg"), "--decrypt",
                                str(bdir / "secrets/secrets.tar.gpg")], capture_output=True)
        d.update(bundle_files=names, used=["synthetic-accounts.json", "ri1c-fixture.json"],
                 not_used=["keycloak.env, postgres.env, research-admin.env: the restore generated and rotated new ones"],
                 decrypt_without_key=f"exit {nokey.returncode}")
        expect(nokey.returncode != 0, "decrypted without the key")
        shutil.rmtree(out)
    with rep.check("F3", "identity and authorization state identical to the pre-backup source") as d:
        after = dl.snapshot(dst)
        dd = dl.diff({k: v for k, v in state_before.items()}, after)
        expected = [x for x in dd if x.startswith("/identity_providers")]  # none expected
        unexpected = [x for x in dd if x not in expected]
        expect(not unexpected, unexpected[:10])
        d.update(accounts=len(after["users"]), compared=["keycloak ids", "principal_ids", "usernames", "enabled",
                 "account_type", "required actions", "application roles", "realm roles", "external links",
                 "credential ids and creation dates", "groups", "identity providers", "realm policy",
                 "realm configuration fingerprint", "signing key ids"], differences=dd)
    with rep.check("F4", "journal and outbox: checkpoint preserved, chain continued by maintenance records") as d:
        j = jn.Journal(dst.use().state)
        expect(not j.check_chain(), j.check_chain())
        expect(not j.check_checkpoint(mf["journal"]), "checkpoint prefix")
        ids = [e["event_id"] for e in j.events()]
        b_ids = [json.loads(x)["event_id"] for x in (bdir / "outbox/events.jsonl").read_text().splitlines()]
        expect(ids == b_ids, "outbox differs")
        expect(not set(sess["post_events"]) & set(ids), "post-checkpoint events present")
        tail = [(r["seq"], r["operation"], r["phase"], r.get("outcome")) for r in j.records()[mf["journal"]["records"]:]]
        d.update(checkpoint_seq=mf["journal"]["last_seq"], appended=tail, outbox_events=len(ids),
                 events_lost_by_restore=sess["post_events"])
    with rep.check("F5", "actual authentication on the restored environment (matrix, wrong password, disabled)") as d:
        exp = dict(dl.EXPECTED_ACCESS)  # pre-checkpoint expectations: synth-chat is enabled again
        m = dl.auth_matrix(dst, exp)
        d.update(m)
        expect(not m["mismatches"], m["mismatches"])
        d["older_checkpoint_effect"] = ("synth-chat (disabled on the source after the checkpoint) logs in again; "
                                        "synth-both has jupyterhub-test again: revocations after a checkpoint are undone")
    with rep.check("F6", "temporary-password account: required action enforced after restore") as d:
        acc = json.loads((dst.state / "secrets" / "synthetic-accounts.json").read_text())
        r = dl.app_login(dst.use(), SPARK, "synth-temp", acc["synth-temp"]["password"])
        expect(r["outcome"] == "no_code" and r["reason"] == "update_password_required", r)
        new = "Changed-" + kc.secrets.token_urlsafe(12)
        rep.secrets.add(new)
        r2 = dl.app_login(dst, SPARK, "synth-temp", acc["synth-temp"]["password"], new_password=new)
        r2.pop("_tokens", None)
        expect(r2["outcome"] == "granted", r2)
        d.update(first_login="update password required", after_change=r2["outcome"])
    with rep.check("F7", "external identity: explicit link works after restore; no automatic linking") as d:
        fxd = json.loads((dst.state / "secrets" / "ri1c-fixture.json").read_text())
        before_cfg = dl.broker_login(dst, SPARK, dl.UPSTREAM_IDP, "fixture-ext", fxd["upstream_password"], dl.UPSTREAM_NAME)
        how = dl.set_upstream_idp(dst)
        r = dl.broker_login(dst, SPARK, dl.UPSTREAM_IDP, "fixture-ext", fxd["upstream_password"], dl.UPSTREAM_NAME)
        expect(r["outcome"] == "granted" and r["principal_id"] == acc["synth-external"]["principal_id"], r)
        n = len(dst.boot().get(f"{kc.REALM}/users?max=1000"))
        t = dl.broker_login(dst, SPARK, dl.UPSTREAM_IDP, "synth-chat", fxd["twin_password"], dl.UPSTREAM_NAME)
        expect(t["outcome"] != "granted", t)
        expect(len(dst.boot().get(f"{kc.REALM}/users?max=1000")) == n, "account created by brokering")
        expect(dst.boot().get(f"{kc.REALM}/users/{acc['synth-chat']['keycloak_id']}/federated-identity") == [],
               "auto-linked")
        d.update(before_reconciliation=before_cfg, reconciliation=f"identity provider issuer {how} to {dst.base}",
                 linked_login=r, unlinked_same_username_and_email=t, accounts_created=0)
    with rep.check("F8", "administrative client recovery: research-admin works; source credential rejected") as d:
        p = dl.ra(dst, "verify")
        expect(p.returncode == 0, p.stdout[-300:])
        old = kc.read_secret_env(src.state / "secrets" / "research-admin.env")["RI_ADMIN_CLIENT_SECRET"]
        st, _, _ = kc.request("POST", f"{dst.issuer}/protocol/openid-connect/token",
                              data={"grant_type": "client_credentials", "client_id": "research-admin", "client_secret": old})
        boot_old = kc.read_secret_env(src.state / "secrets" / "keycloak.env")
        st2, _, _ = kc.request("POST", f"{dst.base}/realms/master/protocol/openid-connect/token",
                               data={"grant_type": "client_credentials", "client_id": boot_old["KC_BOOTSTRAP_ADMIN_CLIENT_ID"],
                                     "client_secret": boot_old["KC_BOOTSTRAP_ADMIN_CLIENT_SECRET"]})
        expect(st in (400, 401) and st2 in (400, 401), f"old credentials: research-admin {st}, bootstrap {st2}")
        g = dl.ra(dst, "grant", "synth-noaccess", SPARK)
        expect(g.returncode == 0, g.stderr)
        j = jn.Journal(dst.use().state)
        last = j.records()[-1]
        expect(last["operation"] == "application_access.grant" and last["outcome"] == "succeeded", last)
        ev = j.events()[-1]
        expect(ev["event_id"] in last["detail"]["events"], "outbox event")
        r = dl.app_login(dst, SPARK, "synth-noaccess", acc["synth-noaccess"]["password"])
        r.pop("_tokens", None)
        expect(r["outcome"] == "granted", r)
        expect(dl.ra(dst, "revoke", "synth-noaccess", SPARK).returncode == 0, "revoke back")
        p = dl.ra(dst, "verify")
        expect(p.returncode == 0, p.stdout[-300:])
        d.update(verify="consistent", source_research_admin_secret=f"HTTP {st}", source_bootstrap_secret=f"HTTP {st2}",
                 operation=f"grant synth-noaccess {SPARK}: journal seq {last['seq']}, event {ev['event_id']}",
                 login_after_grant=r["outcome"])
    with rep.check("F9", "credential rotation on the restored environment: previous credential rejected, permissions kept") as d:
        before_status = dl.ri(dst, "admin-client", "status").stdout
        old = kc.read_secret_env(dst.state / "secrets" / "research-admin.env")["RI_ADMIN_CLIENT_SECRET"]
        p = dl.ri(dst, "admin-client", "rotate")
        expect(p.returncode == 0 and "previous secret works=False" in p.stdout, p.stdout + p.stderr)
        st, _, _ = kc.request("POST", f"{dst.issuer}/protocol/openid-connect/token",
                              data={"grant_type": "client_credentials", "client_id": "research-admin", "client_secret": old})
        after_status = dl.ri(dst, "admin-client", "status").stdout
        roles = lambda s: [l for l in s.splitlines() if l.startswith(("roles", "default scopes"))]  # noqa: E731
        src_status = dl.ri(src, "admin-client", "status").stdout
        expect(roles(before_status) == roles(after_status) == roles(src_status), "service-client permissions changed")
        last = jn.Journal(dst.use().state).records()[-1]
        expect(last["operation"] == "maintenance.admin_client_rotate" and last["outcome"] == "succeeded", last)
        d.update(previous_secret=f"HTTP {st}", permissions=roles(after_status), journaled=last["operation"])
    with rep.check("F10", "full RI-1a/RI-1b live suite against the restored environment") as d:
        p = dl.ri(dst, "test", timeout=1800)
        tail = p.stdout.strip().splitlines()[-1]
        d["result"] = tail
        expect(p.returncode == 0, "\n".join(l for l in p.stdout.splitlines() if l.startswith("FAIL")))

    # ------------------------------------------------------------------ G. sessions after a same-issuer restore
    with rep.check("G1", "same-issuer DR restore (src stopped; dr on src's endpoint, --keep-sessions diagnostic)") as d:
        p = dl.ri(src, "down")
        expect(p.returncode == 0, p.stderr)
        p = dl.ri(dr, "restore", bdir, "--confirm-destination", dr.project, "--keep-sessions")
        expect(p.returncode == 0, p.stderr[-500:])
        for n in ("synthetic-accounts.json",):
            shutil.copy(dst.state / "secrets" / n, dr.state / "secrets" / n)
        d["restore_seconds"] = dl.jout(p)["seconds"]
    g = {}
    with rep.check("G2", "after restore WITHOUT invalidation: tokens, refresh, SSO, lockout, keys") as d:
        t1, t2 = sess["t1"], sess["t2"]
        dr.use()
        keys = kc.jwks()
        try:
            kc.verify_jwt(t1["access_token"], keys=keys, issuer=dr.issuer, audience=SPARK)
            g["old_access_local"] = "validates (signature + expiry)"
        except Exception as exc:  # noqa: BLE001
            g["old_access_local"] = f"rejected: {exc}"
        g["old_access_introspection"] = dl.introspect(dr, SPARK, t1["access_token"]).get("active")
        s1, b1 = dl.refresh(dr, SPARK, t1["refresh_token"])
        g["pre_checkpoint_refresh"] = f"HTTP {s1}" + ("" if s1 == 200 else f" {b1.get('error')}")
        s2, b2 = dl.refresh(dr, SPARK, t2["refresh_token"])
        g["post_checkpoint_refresh"] = f"HTTP {s2}" + ("" if s2 == 200 else f" {b2.get('error')}")
        res, *_ = sess["browser"].authorize(SPARK)
        g["sso_cookie"] = "code issued without credentials" if isinstance(res, kc.LoginResult) and res.code else "login required"
        accd = json.loads((dr.state / "secrets" / "synthetic-accounts.json").read_text())
        bf = dr.boot().get(f"{kc.REALM}/attack-detection/brute-force/users/{accd['synth-locked']['keycloak_id']}")
        g["lockout_synth_locked"] = {k: bf.get(k) for k in ("disabled", "numFailures")}
        r = dl.app_login(dr, SPARK, "synth-locked", accd["synth-locked"]["password"])
        g["locked_account_login"] = r["outcome"]
        g["signing_kids_equal"] = sorted(k["kid"] for k in keys) == sorted(k["kid"] for k in sess.get("src_keys", keys))
        sc = dl.run(["docker", "exec", f"{dr.project}-postgres", "psql", "-U", "keycloak", "-d", "keycloak", "-Atc",
                     "SELECT count(*) FROM offline_user_session WHERE offline_flag = '0'"]).stdout.strip()
        g["persistent_sessions_restored_rows"] = sc
        d.update(g)
    with rep.check("G3", "post-restore invalidation (logout-all + not-before) ends restored sessions") as d:
        import backup as bk
        res = bk.invalidate_sessions(dr.boot())
        t1 = sess["t1"]
        s1, b1 = dl.refresh(dr, SPARK, t1["refresh_token"])
        res2, *_ = sess["browser"].authorize(SPARK)
        sso = "code issued" if isinstance(res2, kc.LoginResult) and res2.code else "login required"
        intro = dl.introspect(dr, SPARK, t1["access_token"]).get("active")
        try:
            kc.verify_jwt(t1["access_token"], keys=kc.jwks(), issuer=dr.issuer, audience=SPARK)
            local = "still validates locally until exp (<= 300 s)"
        except Exception as exc:  # noqa: BLE001
            local = f"rejected locally: {str(exc)[:80]}"
        expect(s1 != 200 and sso == "login required" and intro is False, f"refresh {s1}, sso {sso}, introspect {intro}")
        d.update(refresh=f"HTTP {s1} {b1.get('error')}", sso_cookie=sso, introspection_active=intro,
                 access_token_local_validation=local, not_before=res["not_before"])
    with rep.check("G4", "offline tokens are not offered to the application clients") as d:
        b = kc.Browser()
        dr.use()
        res, *_ = b.authorize(SPARK, scope="openid offline_access")
        out = res.error if isinstance(res, kc.LoginResult) else ("login page" if kc.page_result(res).outcome == "login_page" else "page")
        d["offline_access_request"] = out
        cl = dr.boot().get(f"{kc.REALM}/clients?clientId={SPARK}")[0]
        opt = [s["name"] for s in dr.boot().get(f"{kc.REALM}/clients/{cl['id']}/optional-client-scopes")]
        d["optional_scopes"] = opt
        expect("offline_access" not in opt, "offline_access offered")
    destroy(dr)
    dl.ri(src, "up")

    # ------------------------------------------------------------------ H. interrupted operations and writes (dst)
    with rep.check("H1", "interrupted administrative operation: backup refuses; explicit acceptance recorded; not repaired") as d:
        j = jn.Journal(dst.use().state)
        accd = json.loads((dst.state / "secrets" / "synthetic-accounts.json").read_text())
        with j.locked():
            rec = j.intent(op_id=jn.new_id("op"), operation="application_access.grant",
                           actor={"kind": "operator", "name": "ri1c-fault-injection"},
                           via={"tool": "research-admin", "client_id": "research-admin"},
                           target={"principal_id": accd["synth-jhub"]["principal_id"], "username": "synth-jhub",
                                   "keycloak_id": accd["synth-jhub"]["keycloak_id"]},
                           detail={"application": SPARK, "role": "user",
                                   "fault_injection": "process killed after the intent (RI-1c drill)"})
        p1 = dl.ri(dst, "backup", "create", "--label", "h1-refused")
        expect(p1.returncode == 4 and rec["op_id"] in p1.stderr, p1.stderr[-400:])
        p2 = dl.ri(dst, "backup", "create", "--label", "h1-accepted", "--accept-interrupted", rec["op_id"])
        expect(p2.returncode == 0, p2.stderr[-400:])
        man = json.loads((Path(dl.jout(p2)["path"]) / "manifest.json").read_text())
        v = dl.ri(dst, "backup", "verify", dl.jout(p2)["path"], "--no-deep")
        ver = dl.ra(dst, "verify")
        expect(man["journal"]["accepted_interrupted_operations"] == [rec["op_id"]] and v.returncode == 0, "manifest")
        expect(ver.returncode == 7 and "interrupted_operation" in ver.stdout, "verify must keep reporting it")
        d.update(refused_exit=p1.returncode, accepted=man["journal"]["accepted_interrupted_operations"],
                 research_admin_verify="exit 7 interrupted_operation (evidence kept, not repaired)")
    with rep.check("H2", "interrupted outbox write (partial final line): backup refuses") as d:
        with open(dst.state / "outbox" / "events.jsonl", "ab") as f:
            f.write(b'{"event_id":"e_partial')
        p = dl.ri(dst, "backup", "create", "--label", "h2", "--accept-interrupted",
                  [r for r in jn.Journal(dst.use().state).interrupted()][0]["op_id"])
        expect(p.returncode == 4 and "incomplete final line" in p.stderr, p.stderr[-300:])
        d.update(exit=p.returncode, reason="outbox: incomplete final line (interrupted write)")
    with rep.check("H3", "interrupted journal write (partial final line): backup and research-admin refuse") as d:
        with open(dst.state / "audit" / "journal.jsonl", "ab") as f:
            f.write(b'{"seq":9999,"phase":"int')
        p = dl.ri(dst, "backup", "create", "--label", "h3")
        g2 = dl.ra(dst, "grant", "synth-noaccess", JHUB)
        expect(p.returncode == 4 and "incomplete final line" in p.stderr, p.stderr[-300:])
        expect(g2.returncode != 0, "research-admin wrote after a torn journal line")
        d.update(backup_exit=p.returncode, research_admin_exit=g2.returncode, research_admin_message=g2.stderr.strip()[:160])

    # ------------------------------------------------------------------ I. exposure
    with rep.check("I1", "nothing sensitive reachable by Git; backup material outside the repository", "integration") as d:
        st = dl.run(["git", "-C", dl.REPO, "status", "--porcelain", "--ignored"]).stdout
        # committed templates (*.env.example, allowed by .gitignore) hold no values; I2 scans contents
        bad = [l for l in st.splitlines() if any(x in l for x in (".dump", "journal.jsonl", "events.jsonl", ".env", "secrets", "idb-"))
               and not l.rstrip().endswith(".env.example")]
        expect(not bad, bad)
        perms = {str(p.relative_to(BACKUPS)): oct(p.stat().st_mode & 0o777) for p in [BACKUPS, *bdir.rglob("*")]}
        expect(all(v in ("0o700", "0o600") for v in perms.values()), perms)
        d.update(git_status_ignored_sensitive=[], backup_permissions="directories 0700, files 0600",
                 backup_root=str(BACKUPS))
    with rep.check("I2", "no secret value in backup manifests, realm export, drill output, Keycloak logs or repository changes", "integration") as d:
        for e in (src, dst):
            rep.add_secrets_from(e)
        texts = {"manifests": "".join((p / "manifest.json").read_text() for p in backups()),
                 "realm export": (bdir / "realm/research-partial-export.json").read_text(),
                 "keycloak logs dst": dl.run(["docker", "logs", f"{dst.project}-keycloak"]).stderr +
                                      dl.run(["docker", "logs", f"{dst.project}-keycloak"]).stdout,
                 "report so far": json.dumps(rep.results, default=str),
                 "repository changes": dl.run(["git", "-C", dl.REPO, "diff", "HEAD"]).stdout + "".join(
                     (dl.REPO / f).read_text(errors="replace") for f in dl.run(
                         ["git", "-C", dl.REPO, "ls-files", "--others", "--exclude-standard"]).stdout.split()
                     if (dl.REPO / f).is_file())}
        found = {k: sum(1 for s in rep.secrets if s and s in t) for k, t in texts.items()}
        masked = (bdir / "realm/research-partial-export.json").read_text().count('"**********"')
        expect(not any(found.values()), found)
        d.update(secret_values_checked=len(rep.secrets), occurrences=found, masked_values_in_realm_export=masked)
    M["dataset"] = {"research_accounts": len(state_before["users"]), "journal_records": mf["journal"]["records"],
                    "outbox_events": mf["outbox"]["events"], "database_rows_note": "synthetic fixture only",
                    "realm_users_in_db": mf["database"]["realm_users"],
                    "changelog_entries": mf["database"]["changelog_entries"]}


def make_gpg_key() -> str:
    """A disposable recovery key in a gpg home OUTSIDE the backup root (the drill's 'off-host' stand-in)."""
    os.chmod(KEYS, 0o700)
    subprocess.run(["gpg", "--batch", "--homedir", str(KEYS), "--pinentry-mode", "loopback", "--passphrase", "",
                    "--quick-gen-key", "RI-1c drill recovery key (disposable) <ri1c-drill@example.invalid>",
                    "default", "default", "1d"], check=True, capture_output=True)
    out = subprocess.run(["gpg", "--batch", "--homedir", str(KEYS), "--with-colons", "--list-keys"],
                         capture_output=True, text=True, check=True).stdout
    return [l.split(":")[9] for l in out.splitlines() if l.startswith("fpr:")][0]


if __name__ == "__main__":
    sys.exit(main())
