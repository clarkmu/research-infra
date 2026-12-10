#!/usr/bin/env python3
"""Live tests of the storage metadata database (RI-3a). Infrastructure test: run explicitly.

    python3 -I storage/scripts/db_test.py --env ~/.config/research-infra/acc-ri3a-db.env \
        --out ~/code/agent-reports/research-infra/RI-3a-evidence/db --destroy

Only against an *acceptance* environment (it restarts and, with --destroy, deletes it).
Checks: startup and health; authenticated access as ri_storage from a client container on
the internal network; refusal without credentials, with a wrong password, and outside the
application's database (least privilege); persistence across restart; isolation (no
published port, internal network, own state directory, database list); clean shutdown
(exit code 0); idle memory and state size; disposable cleanup.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
STORAGE = HERE.parent
sys.path.insert(0, str(STORAGE))
from research_storage import config as cfg  # noqa: E402
from research_storage.cli import Db  # noqa: E402

IMAGE = "mongo@sha256:9441accde1ef1963cd2c03f8b375d0e68fd0eec1ee087fb5735a4a688023e4f4"
results: list[dict] = []


def record(test_id, ok, **detail):
    results.append({"id": test_id, "result": "PASS" if ok else "FAIL", **detail})
    print(f"{'PASS' if ok else 'FAIL'} {test_id} {json.dumps(detail, default=str)[:300]}")


def cli(env_file, *args, check=True):
    r = subprocess.run([sys.executable, "-I", str(STORAGE / "bin" / "ri-storage"), "--env", env_file, *args],
                       text=True, capture_output=True)
    if check and r.returncode != 0:
        raise SystemExit(f"ri-storage {' '.join(args)} failed: {r.stderr[-2000:]}")
    return r


def probe(db: Db, mode: str, **extra) -> dict:
    name = f"ri-acc-ri3a-client-{uuid.uuid4().hex[:8]}"
    cmd = ["docker", "run", "--rm", "--name", name, "--label", "org.research-infra.env=acceptance",
           "--network", f"{db.project}-db", "--user", f"{os.getuid()}:{os.getgid()}", "--cap-drop", "ALL",
           "--security-opt", "no-new-privileges:true", "-e", "HOME=/tmp", "-e", f"PROBE_MODE={mode}",
           "-v", f"{HERE / 'client_probe.js'}:/probe.js:ro"]
    if mode != "anonymous":
        cmd += ["-v", f"{db.secrets / 'mongodb-storage.password'}:/secret:ro", "-e", "PROBE_SECRET_FILE=/secret"]
    for key, value in extra.items():
        cmd += ["-e", f"{key}={value}"]
    cmd += [IMAGE, "mongosh", "--quiet", "--norc", "--nodb", "--file", "/probe.js"]
    r = subprocess.run(cmd, text=True, capture_output=True, timeout=120)
    try:
        return json.loads(r.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return {"ok": False, "error": "unparseable", "stderr": r.stderr[-500:]}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--env", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--destroy", action="store_true", help="destroy the acceptance environment at the end")
    args = ap.parse_args()
    env = cfg.read_env_file(args.env)
    config = cfg.load(env)
    if config["environment"] != "acceptance":
        raise SystemExit("db_test.py runs only against an acceptance environment")
    db = Db(config, env)
    outdir = Path(args.out)
    outdir.mkdir(parents=True, exist_ok=True, mode=0o700)

    t0 = time.monotonic()
    up = json.loads(cli(args.env, "db", "up").stdout)
    record("DB-START", up["configure"]["ok"], seconds_to_healthy=up["healthy_after_seconds"],
           total_seconds=round(time.monotonic() - t0, 2), configure=up["configure"])
    health = json.loads(cli(args.env, "db", "health").stdout)
    record("DB-HEALTH", health["ok"] and health["container_health"] == "healthy", health=health)

    auth = probe(db, "authorized")
    record("DB-AUTH", auth.get("auth", {}).get("ok") and auth["insert"]["ok"] and auth["find"]["ok"]
           and auth["binding"].get("value") == config["persistent"]["storage_id"], probe=auth)
    record("DB-LEAST-PRIVILEGE", not auth["other_db_write"]["ok"] and not auth["create_user"]["ok"]
           and not auth["server_status"]["ok"] and auth["admin_list_databases"].get("value") == ["research_storage"],
           other_db=auth["other_db_write"], visible_databases=auth["admin_list_databases"],
           server_status=auth["server_status"], create_user=auth["create_user"])
    anon = probe(db, "anonymous")
    record("DB-UNAUTH-ANONYMOUS", anon.get("ok") and not anon["list_databases"]["ok"]
           and not anon["read_binding"]["ok"] and not anon["insert"]["ok"], probe=anon)
    wrong = probe(db, "wrong_password")
    record("DB-UNAUTH-WRONG-PASSWORD", wrong.get("ok") and not wrong["auth"]["ok"], probe=wrong)

    token = uuid.uuid4().hex
    wrote = probe(db, "persist_write", PROBE_TOKEN=token)
    db.compose("stop", capture=True)
    exit_code = subprocess.run(["docker", "inspect", "--format", "{{.State.ExitCode}}", db.container],
                               text=True, capture_output=True).stdout.strip()
    logs = subprocess.run(["docker", "logs", "--tail", "60", db.container], text=True, capture_output=True)
    shutdown_clean = exit_code == "0" and '"Shutting down"' in (logs.stdout + logs.stderr) \
        and '"exitCode":0' in (logs.stdout + logs.stderr)
    record("DB-CLEAN-SHUTDOWN", shutdown_clean, exit_code=exit_code)
    cli(args.env, "db", "down")
    restarted = json.loads(cli(args.env, "db", "up").stdout)
    read = probe(db, "persist_read")
    record("DB-PERSISTENCE", wrote.get("insert", {}).get("ok") and read.get("read", {}).get("value") == token
           and restarted["configure"]["binding"] == "unchanged", restart=restarted["healthy_after_seconds"])

    inspect = json.loads(subprocess.run(["docker", "inspect", db.container], text=True,
                                        capture_output=True).stdout)[0]
    network = json.loads(subprocess.run(["docker", "network", "inspect", f"{db.project}-db"], text=True,
                                        capture_output=True).stdout)[0]
    root_dbs = subprocess.run(["docker", "exec", db.container, "mongosh", "--quiet", "--norc", "--nodb", "--eval",
                               "const fs=require('fs');const a=connect('mongodb://127.0.0.1:27017/admin');"
                               "a.auth('ri_root',fs.readFileSync('/run/secrets/mongodb-root.password','utf8').trim());"
                               "print(JSON.stringify(a.adminCommand({listDatabases:1}).databases.map(d=>d.name).sort()))"],
                              text=True, capture_output=True)
    databases = json.loads(root_dbs.stdout.strip().splitlines()[-1])
    bindings = inspect["HostConfig"].get("PortBindings") or {}
    record("DB-ISOLATION", not any(bindings.values()) and network["Internal"] is True
           and set(databases) == {"admin", "config", "local", "research_storage"}
           and all(m["Type"] == "bind" for m in inspect["Mounts"]),
           port_bindings=bindings, internal=network["Internal"], databases=databases,
           mounts=[m["Destination"] for m in inspect["Mounts"]],
           note="shared host mongod listens on host loopback 127.0.0.1:27017 only; unreachable from container networks; never contacted")

    time.sleep(20)  # idle
    measure = json.loads(cli(args.env, "db", "measure").stdout)
    record("DB-RESOURCES", True, **measure)

    if args.destroy:
        cli(args.env, "db", "destroy", "--yes")
        left = subprocess.run(["docker", "ps", "-a", "--filter", f"label=com.docker.compose.project={db.project}",
                               "-q"], text=True, capture_output=True).stdout.split()
        nets = subprocess.run(["docker", "network", "ls", "--filter", f"name={db.project}", "-q"], text=True,
                              capture_output=True).stdout.split()
        record("DB-CLEANUP", not left and not nets and not db.data.exists() and not db.secrets.exists(),
               containers=len(left), networks=len(nets))
    (outdir / "db-results.jsonl").write_text("".join(json.dumps(r, default=str) + "\n" for r in results))
    failed = [r["id"] for r in results if r["result"] != "PASS"]
    print(json.dumps({"passed": len(results) - len(failed), "failed": failed}))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
