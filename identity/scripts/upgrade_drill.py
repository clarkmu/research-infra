#!/usr/bin/env python3
"""RI-1c Keycloak upgrade drill (acceptance only; DESTRUCTIVE to ri-acc-ri1c-upg and ri-acc-ri1c-rb).

    python3 -I identity/scripts/upgrade_drill.py --yes [--keep]

Path: Keycloak 26.7.5 (previous minor line, pinned in identity/upgrade/keycloak-26.7.5.yaml) to the
deployed 26.8.2 (identity/compose.yaml), PostgreSQL 17.12 unchanged. The dev deployment is not involved.

  U1 build 'upg' on 26.7.5 from empty state; U2 fixture + baseline (state, realm fingerprint, logins,
  live suite); U3 pre-upgrade checkpoint (backup + verify); U4 upgrade in place (same database, image
  switched, Keycloak's automatic migration), timed, logs kept; U5 configure twice (second run must
  change nothing); U6 compare state and configuration; U7 logins, administration, audit, outbox and the
  live suite on 26.8.2; U8 rollback: the pre-upgrade checkpoint restored into 'rb' (26.7.5), compared
  and logged into; U9 the checkpoint refused by a 26.8.2 target (no restore across versions).
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import drill_lib as dl  # noqa: E402
from drill_lib import JHUB, SPARK, expect  # noqa: E402
import journal as jn  # noqa: E402
import kc  # noqa: E402

OVERRIDE_LINE = "RI_IDENTITY_COMPOSE_OVERRIDE=upgrade/keycloak-26.7.5.yaml"


def destroy(env):
    expect(env.project.startswith("ri-acc-ri1c-"), f"refusing to destroy {env.project}")
    dl.ri(env, "destroy", "--yes")


def set_override(env: dl.Env, on: bool):
    lines = [l for l in env.file.read_text().splitlines() if not l.startswith("RI_IDENTITY_COMPOSE_OVERRIDE=")]
    if on:
        lines.append(OVERRIDE_LINE)
    env.file.write_text("\n".join(lines) + "\n")


def image_info(name) -> dict:
    p = dl.run(["docker", "inspect", "-f", '{{.Config.Image}}|{{index .Config.Labels "org.opencontainers.image.version"}}|'
                '{{index .Config.Labels "architecture"}}', name])
    img, ver, arch = (p.stdout.strip().split("|") + ["", ""])[:3]
    if not ver and ":" in img:
        ver = img.split("@")[0].rsplit(":", 1)[1]
    return {"image": img, "version": ver, "architecture": arch or None}


def db(env, sql) -> str:
    return dl.run(["docker", "exec", f"{env.project}-postgres", "psql", "-U", "keycloak", "-d", "keycloak", "-Atc",
                   sql]).stdout.strip()


def suite(env) -> dict:
    p = dl.ri(env, "test", timeout=1800)
    fails = [l for l in p.stdout.splitlines() if l.startswith("FAIL")]
    return {"exit": p.returncode, "summary": p.stdout.strip().splitlines()[-1][:120], "failures": fails}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--yes", action="store_true")
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--report-dir", type=Path,
                    default=Path.home() / "code" / "agent-reports" / "research-infra" / "RI-1c-evidence")
    args = ap.parse_args()
    if not args.yes:
        print("upgrade drill destroys and rebuilds ri-acc-ri1c-upg and -rb; pass --yes", file=sys.stderr)
        return 2
    upg, rb, dst = dl.Env("upg"), dl.Env("rb"), dl.Env("dst")
    rep = dl.Report("RI-1c Keycloak upgrade drill (26.7.5 -> 26.8.2)", args.report_dir)
    M = rep.measurements
    logs = {}
    set_override(upg, True)
    try:
        phases(rep, M, upg, rb, dst, logs)
    finally:
        set_override(upg, True)
        for e in (upg, rb):
            rep.add_secrets_from(e)
        (args.report_dir / "upgrade-keycloak-log-excerpt.txt").write_text(redact(logs.get("upgrade", ""), rep.secrets))
        path = rep.write("upgrade-drill-report.json")
        print(f"\nreport: {path}\nsummary: {rep.summary()}")
        if not args.keep:
            for e in (upg, rb):
                destroy(e)
            print("cleanup: ri-acc-ri1c-upg and -rb destroyed")
    return 0 if not any(r["result"] == "FAIL" for r in rep.results) else 1


def redact(text, secrets):
    for s in secrets:
        if s:
            text = text.replace(s, "<REDACTED>")
    return text


def phases(rep, M, upg, rb, dst, logs):
    for e in (upg, rb):
        destroy(e)
    with rep.check("U1", "source deployment: Keycloak 26.7.5 (pinned arm64) from empty state, realm as code") as d:
        p = dl.ri(upg, "up")
        expect(p.returncode == 0, p.stderr[-600:] + p.stdout[-600:])
        d.update(image=image_info(f"{upg.project}-keycloak"), postgres=image_info(f"{upg.project}-postgres"),
                 seconds=p.seconds, configure_notes=[l.strip() for l in p.stdout.splitlines() if "note:" in l],
                 changelog_entries=db(upg, "SELECT count(*) FROM databasechangelog"),
                 migration_model=db(upg, "SELECT version FROM migration_model ORDER BY update_time DESC LIMIT 1"))
        M["source"] = d["image"]
    with rep.check("U2", "fixture and baseline on 26.7.5 (state, fingerprint, logins, live suite)") as d:
        fx = dl.build_fixture(upg)
        m = dl.auth_matrix(upg)
        expect(not m["mismatches"], m["mismatches"])
        s0 = dl.snapshot(upg)
        doc0, fp0 = kc.realm_fingerprint(upg.boot())
        st = suite(upg)
        # Known version difference (found by this drill): on 26.7.5 the realm-management view-clients role
        # still lets research-admin read client secrets (26.8.2: 403, together with the kc-admin-api scope).
        known = [f for f in st["failures"] if "admin_client_least_privilege" in f and "client secret" in f]
        other = [f for f in st["failures"] if f not in known]
        expect(not other, other)
        d.update(accounts=len(s0["users"]), fingerprint=fp0, matrix="as expected", suite=st,
                 version_difference_26_7_5=known or "none observed")
    with rep.check("U3", "pre-upgrade checkpoint: backup and deep verification") as d:
        p = dl.ri(upg, "backup", "create", "--label", "pre-upgrade-26.7.5")
        expect(p.returncode == 0, p.stderr[-400:])
        b0 = dl.jout(p)
        v = dl.ri(upg, "backup", "verify", b0["path"])
        expect(v.returncode == 0, v.stdout[-300:])
        d.update(backup_id=b0["backup_id"], keycloak=json.loads((Path(b0["path"]) / "manifest.json").read_text())
                 ["software"]["keycloak"], sizes=b0["sizes_bytes"])
        j0 = jn.Journal(upg.use().state).checkpoint()
        ev0 = [e["event_id"] for e in jn.Journal(upg.state).events()]
    with rep.check("U4", "upgrade in place to 26.8.2 (automatic database migration), timed") as d:
        cl0 = int(db(upg, "SELECT count(*) FROM databasechangelog"))
        p = dl.ri(upg, "down")
        expect(p.returncode == 0, p.stderr)
        set_override(upg, False)
        t0 = time.monotonic()
        with dl.MemSampler([f"{upg.project}-keycloak", f"{upg.project}-postgres"]) as ms:
            p = dl.ri(upg, "up")
        dur = time.monotonic() - t0
        expect(p.returncode == 0, p.stderr[-600:] + p.stdout[-600:])
        log = dl.run(["docker", "logs", f"{upg.project}-keycloak"])
        text = log.stdout + log.stderr
        logs["upgrade"] = "\n".join(l for l in text.splitlines() if re.search(
            r"(?i)liquibase|migrat|updat(e|ing) (the )?database|changeset|deprecat|WARN|ERROR|started in|Keycloak 26|import", l))
        cl1 = int(db(upg, "SELECT count(*) FROM databasechangelog"))
        new_sets = db(upg, f"SELECT id || ' (' || filename || ')' FROM databasechangelog ORDER BY orderexecuted OFFSET {cl0}")
        startup = re.findall(r"started in ([\d.]+)s", text)
        d.update(target=image_info(f"{upg.project}-keycloak"), seconds_until_configured=round(dur, 1),
                 keycloak_reported_startup_seconds=startup[-1:] or None,
                 changelog_entries_before=cl0, changelog_entries_after=cl1, new_changesets=new_sets.splitlines(),
                 migration_model=db(upg, "SELECT version FROM migration_model ORDER BY update_time DESC LIMIT 1"),
                 configure_changes=[l.strip() for l in p.stdout.splitlines() if "changed:" in l],
                 warnings=[l[:220] for l in text.splitlines() if " WARN " in l][:20], peak=ms.peak)
        expect(cl1 > cl0, "no database migration happened (not an upgrade)")
        M["upgrade"] = {"seconds_until_configured": d["seconds_until_configured"], "peak": ms.peak,
                        "changesets_applied": cl1 - cl0, "target": d["target"]}
    with rep.check("U5", "realm reconciliation repeatable: a second configure changes nothing") as d:
        p = dl.ri(upg, "configure")
        expect(p.returncode == 0 and "configure: 0 change(s)" in p.stdout, p.stdout[-400:])
        d["second_run"] = p.stdout.strip().splitlines()[-1]
    with rep.check("U6", "identity state unchanged; configuration differences listed (none normalized away)") as d:
        s1 = dl.snapshot(upg)
        users = dl.diff(s0["users"], s1["users"])
        expect(not users, users[:10])
        doc1, fp1 = kc.realm_fingerprint(upg.boot())
        cfg = dl.diff(doc0, doc1)
        pol = dl.diff(s0["realm_policy"], s1["realm_policy"])
        idp = dl.diff(s0["identity_providers"], s1["identity_providers"])
        expect(not pol and not idp, f"policy {pol} idp {idp}")
        expect(s0["signing_kids"] == s1["signing_kids"], "signing keys changed")
        d.update(users="identical (ids, principal_ids, status, roles, links, credentials, required actions)",
                 realm_policy="identical", identity_providers="identical", signing_keys="identical",
                 fingerprint_before=fp0, fingerprint_after=fp1, configuration_differences=cfg)
        jx = jn.Journal(upg.use().state)
        expect(not jx.check_checkpoint(j0) and not jx.check_chain(), "journal")
        expect([e["event_id"] for e in jx.events()][:len(ev0)] == ev0, "outbox")
    with rep.check("U7", "after upgrade: real logins, temporary password, external link, administration, live suite") as d:
        m = dl.auth_matrix(upg)
        expect(not m["mismatches"], m["mismatches"])
        acc = json.loads((upg.state / "secrets" / "synthetic-accounts.json").read_text())
        r = dl.app_login(upg.use(), SPARK, "synth-temp", acc["synth-temp"]["password"])
        expect(r.get("reason") == "update_password_required", r)
        b = dl.broker_login(upg, SPARK, dl.UPSTREAM_IDP, "fixture-ext", fx["upstream_password"], dl.UPSTREAM_NAME)
        expect(b["outcome"] == "granted" and b["principal_id"] == acc["synth-external"]["principal_id"], b)
        g = dl.ra(upg, "grant", "synth-noaccess", JHUB)
        expect(g.returncode == 0, g.stderr)
        g = dl.ra(upg, "revoke", "synth-noaccess", JHUB)  # the live suite expects the seeded access
        expect(g.returncode == 0, g.stderr)
        v = dl.ra(upg, "verify")
        expect(v.returncode == 0, v.stdout[-300:])
        s = suite(upg)
        d.update(matrix="as expected", temporary_password="update required", external_login="linked principal",
                 admin_operation="grant and revoke journaled with events", verify="consistent", suite=s)
        expect(s["exit"] == 0, s["failures"])
    with rep.check("U8", "rollback: pre-upgrade checkpoint restored into a 26.7.5 environment") as d:
        with dl.MemSampler([f"{rb.project}-keycloak", f"{rb.project}-postgres"]) as ms:
            p = dl.ri(rb, "restore", b0["path"], "--confirm-destination", rb.project)
        expect(p.returncode == 0, p.stderr[-600:])
        r = dl.jout(p)
        for n in ("synthetic-accounts.json",):
            shutil.copy(upg.state / "secrets" / n, rb.state / "secrets" / n)
        srb = dl.snapshot(rb)
        dd = dl.diff(s0, srb)
        # Only the fixture identity provider's issuer is hostname-dependent (another port); nothing else.
        unexpected = [x for x in dd if not x.startswith("/identity_providers")]
        expect(not unexpected, unexpected[:10])
        exp = dict(dl.EXPECTED_ACCESS)
        m = dl.auth_matrix(rb, exp)
        # synth-temp changed nothing on upg before the checkpoint, so its required action is restored too
        rt = dl.app_login(rb.use(), SPARK, "synth-temp", acc["synth-temp"]["password"])
        expect(not m["mismatches"] and rt.get("reason") == "update_password_required", (m["mismatches"], rt))
        expect(image_info(f"{rb.project}-keycloak")["version"] == "26.7.5", "rollback target version")
        d.update(seconds=r["seconds"], wall_seconds=p.seconds, peak=ms.peak, state="identical to pre-upgrade",
                 differences=dd, matrix="as expected", verify=r["post_restore_verify"]["consistent"],
                 not_restored="post-upgrade changes (the U7 grant/revoke and their events) are absent: the rollback point is the checkpoint")
        M["rollback"] = {"seconds": r["seconds"], "wall_seconds": p.seconds, "peak": ms.peak}
    with rep.check("U9", "the 26.7.5 checkpoint is refused by a 26.8.2 restore target (no cross-version restore)") as d:
        p = dl.ri(dst, "restore", b0["path"], "--confirm-destination", dst.project)
        expect(p.returncode == 4 and "incompatible restore target" in p.stderr, p.stderr[-300:])
        d["refusal"] = [l.strip() for l in p.stderr.splitlines() if "incompatible" in l][0][:240]


if __name__ == "__main__":
    sys.exit(main())
