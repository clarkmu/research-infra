#!/usr/bin/env python3
"""RI-4/5 live check: the storage API's identity-service principal-status source.

    python3 -I storage/scripts/keycloak_status_check.py \
        --identity-env ~/.config/research-infra/dev.env --out <evidence dir>

Starts a DISPOSABLE storage deployment (local root, MongoDB, API; Compose project
ri-acc-ri5kc-<run>, label org.research-infra.env=acceptance) whose status source is the running
identity service (read-only service account research-storage-status, written by
`ri-identity configure`), joined to the identity deployment's internal status network. It reads
the synthetic accounts of that realm and changes nothing in it. Removes everything it created.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
import uuid
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "storage" / "scripts"))
sys.path.insert(0, str(REPO / "clients"))
sys.dont_write_bytecode = True

import api_acceptance as base  # noqa: E402
from api_acceptance import Results, code_of  # noqa: E402
from storage_client import StorageClient, read_token_file  # noqa: E402

APP = "spark-chat-test"


def research_admin_list() -> dict:
    out = subprocess.run([str(REPO / "identity/bin/research-admin"), "--json", "list"], text=True, capture_output=True,
                         check=True).stdout
    return {a["principal"]["username"]: a["principal"] for a in json.loads(out)["principals"]}


class Fixture(base.Fixture):
    def __init__(self, run, results):
        rundir = Path(f"/var/tmp/ri-acc-ri5kc/{run}")
        super().__init__("kc", run, rundir / "local", results)
        self.rundir = rundir
        self.project = f"ri-acc-ri5kc-{run}"
        self.state = rundir / "state"
        self.env_file = rundir / "kc.env"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--identity-env", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    env = dict(l.split("=", 1) for l in Path(args.identity_env).read_text().splitlines() if "=" in l and not l.startswith("#"))
    project = env["RI_IDENTITY_PROJECT"]
    secret = Path(env["RI_STATE_ROOT"]) / "identity/secrets/research-storage-status.secret"
    run = time.strftime("%m%d%H%M") + uuid.uuid4().hex[:4]
    r = Results()
    f = Fixture(run, r)
    accounts = research_admin_list()

    def check(name, ok, **d):
        return r.check("keycloak", name, ok, **d)
    try:
        f.rundir.mkdir(parents=True, mode=0o700)
        f.setup()
        f.cli("api", "client", "add", "ri-acc-kcapp", "--application", APP, "--capability", "act_for_principals")
        f.cli("api", "client", "add", "ri-acc-kcjh", "--application", "jupyterhub-test", "--capability", "act_for_principals")
        f.cli("api", "client", "add", "ri-acc-plans", "--capability", "read_mount_plans")
        ok, _, out = f.up(RI_STORAGE_API_STATUS_SOURCE="keycloak", RI_STORAGE_API_KEYCLOAK_URL=f"http://{project}-keycloak:8080",
                          RI_STORAGE_API_KEYCLOAK_SECRET_HOST_FILE=str(secret), RI_STORAGE_API_KEYCLOAK_NETWORK=f"{project}-status",
                          RI_STORAGE_API_STATUS_MAX_AGE=1)
        check("api_healthy_with_keycloak_source", ok, out=str(out)[:300])
        tokens = f.state / "storage/secrets/api-clients"
        app = StorageClient(f.socket, read_token_file(str(tokens / "ri-acc-kcapp.token")))
        jh = StorageClient(f.socket, read_token_file(str(tokens / "ri-acc-kcjh.token")))
        plans = StorageClient(f.socket, read_token_file(str(tokens / "ri-acc-plans.token")))
        pid = {u: a["principal_id"] for u, a in accounts.items()}

        def provision(client, user):
            return client.call("POST", "/v1/spaces/provision", principal=pid[user])

        def plan(user, application):
            resp = plans.call("GET", f"/v1/principals/{pid[user]}/mount-plan", query={"application": application})
            return [e["container_path"] for e in resp.json()["entries"]] if resp.status == 200 else code_of(resp)
        resp = provision(app, "synth-both")
        check("active_account_provisions", resp.status == 200, code=code_of(resp))
        got = (plan("synth-both", APP), plan("synth-both", "jupyterhub-test"))
        check("active_account_plan", got == (["Personal", "Generated"], ["Personal", "Generated"]), got=got)
        check("role_required_per_application", code_of(provision(jh, "synth-chat")) == "application_not_permitted"
              and plan("synth-chat", "jupyterhub-test") == [])
        check("no_access_account_refused", code_of(provision(app, "synth-noaccess")) == "application_not_permitted")
        check("disabled_account_refused", code_of(provision(app, "synth-disabled")) == "principal_not_active"
              and plan("synth-disabled", APP) == [])
        check("unknown_principal_refused", code_of(app.call("POST", "/v1/spaces/provision", principal="a1" * 16))
              == "principal_not_active")
        api = f"{f.project}-api"
        subprocess.run(["docker", "network", "disconnect", f"{project}-status", api], check=True, capture_output=True)
        time.sleep(1.5)
        try:
            resp = provision(app, "synth-both")
            check("identity_unreachable_fails_closed", code_of(resp) == "principal_status_unavailable" and resp.status == 503)
            check("plan_unavailable_when_identity_unreachable",
                  plan("synth-both", APP) == "principal_status_unavailable")
        finally:
            subprocess.run(["docker", "network", "connect", f"{project}-status", api], capture_output=True)
        time.sleep(1.5)
        resp = provision(app, "synth-both")
        check("recovers_when_identity_returns", resp.status == 200, code=code_of(resp))
    except Exception as exc:  # noqa: BLE001
        check("harness_completed", False, error=f"{type(exc).__name__}: {exc}"[:600])
    finally:
        f.teardown()
        import shutil
        shutil.rmtree(f.rundir, ignore_errors=True)
    left = subprocess.run(["docker", "ps", "-aq", "--filter", f"name={f.project}"], text=True, capture_output=True).stdout.split()
    check("cleanup_complete", not left and not f.rundir.exists())
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    failed = [c for c in r.checks if not c["ok"]]
    (out / f"keycloak-status-{run}.json").write_text(json.dumps({"run": run, "checks": r.checks}, indent=1))
    print(json.dumps({"run": run, "checks": len(r.checks), "failed": len(failed)}))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
