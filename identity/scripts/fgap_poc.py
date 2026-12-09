#!/usr/bin/env python3
"""RI-1c proof of concept: Keycloak fine-grained admin permissions (FGAP v2) for the administrative
service client, to remove the manage-users delegation limitation (L-12). DISPOSABLE environment only.

    python3 -I identity/scripts/fgap_poc.py --env ~/.config/research-infra/acc-ri1c-dst.env --yes

1. Reproduces L-12 with the current client (research-admin, realm-management manage-users): it can give
   a research user realm-management roles (user administration) and is not stopped by Keycloak.
2. Enables admin permissions in the realm and creates a candidate client 'research-admin-fgap' WITHOUT
   manage-users/view-users: realm-management query-users, query-clients, view-clients, view-events,
   view-identity-providers only, plus FGAP permissions bound to its service account by a user policy:
   Users (all): view, manage, map-roles, reset-password; Roles (the four application roles only): map-role.
3. Runs the real research-admin CLI with that client (its secrets file swapped in this disposable
   environment) through every operation, and probes the privilege-escalation paths directly.
The running dev realm is never touched (the script refuses non-acceptance environments).
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import drill_lib as dl  # noqa: E402
from drill_lib import JHUB, SPARK  # noqa: E402
import kc  # noqa: E402

R = kc.REALM
CANDIDATE = "research-admin-fgap"
ROLES = ("query-users", "query-clients", "view-clients", "view-events", "view-identity-providers")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--env", required=True, type=Path)
    ap.add_argument("--yes", action="store_true")
    ap.add_argument("--report-dir", type=Path,
                    default=Path.home() / "code" / "agent-reports" / "research-infra" / "RI-1c-evidence")
    a = ap.parse_args()
    env = dl.Env("poc", a.env)
    if not (a.yes and env.vars["RI_ENVIRONMENT"] == "acceptance" and env.project.startswith("ri-acc-")):
        print("disposable acceptance environment and --yes required", file=sys.stderr)
        return 2
    rep = dl.Report("RI-1c FGAP v2 proof of concept", a.report_dir)
    boot = env.boot()
    acc = json.loads((env.state / "secrets" / "synthetic-accounts.json").read_text())
    rm = boot.get(f"{R}/clients?clientId=realm-management")[0]["id"]
    mu = boot.get(f"{R}/clients/{rm}/roles/manage-users")
    target = acc["synth-noaccess"]["keycloak_id"]

    def cli_all(prefix):
        results = {}
        steps = [
            ("list", ["list"]), ("show", ["show", "synth-both"]),
            ("create", ["create", f"{prefix}-probe", "--type", "research", "--generate-password", "--grant", SPARK]),
            ("grant user", ["grant", f"{prefix}-probe", JHUB]), ("grant admin", ["grant", f"{prefix}-probe", JHUB, "--admin"]),
            ("revoke", ["revoke", f"{prefix}-probe", JHUB]),
            ("reset-password", ["reset-password", f"{prefix}-probe", "--generate-password", "--logout"]),
            ("set-username", ["set-username", f"{prefix}-probe", f"{prefix}-probe2"]),
            ("disable", ["disable", f"{prefix}-probe2", "--reason", "poc"]), ("enable", ["enable", f"{prefix}-probe2"]),
            ("unlock", ["unlock", f"{prefix}-probe2"]),
            ("link", ["link", f"{prefix}-probe2", "--provider", dl.UPSTREAM_IDP, "--subject", f"{prefix}-subject",
                      "--subject-attribute", "sub"]),
            ("unlink", ["unlink", f"{prefix}-probe2", "--provider", dl.UPSTREAM_IDP]),
            ("audit --keycloak-events", ["audit", f"{prefix}-probe2", "--keycloak-events"]),
            ("applications", ["applications"]), ("verify", ["verify"]),
        ]
        for name, args in steps:  # verify is informational: it reports probe accounts deleted outside the CLI
            p = dl.ra(env, *args)
            err = (dl.jout(p) or {}).get("error", {}).get("message", "") if p.returncode else ""
            results[name] = f"exit {p.returncode}" + (f": {err[:140]}" if err else "")
        return results

    def escalation(admin_client, sa_id):
        out = {}
        out["grant realm-management manage-users to a research user"] = admin_client.call(
            "POST", f"{R}/users/{target}/role-mappings/clients/{rm}", [mu], expect=None)[0]
        out["grant manage-users to its own service account"] = admin_client.call(
            "POST", f"{R}/users/{sa_id}/role-mappings/clients/{rm}", [mu], expect=None)[0]
        for st_key in list(out):
            boot.call("DELETE", f"{R}/users/{target}/role-mappings/clients/{rm}", [mu], expect=None)
        return out

    for u in ("ri1c-probe2", "ri1c-probe", "fgap-probe2", "fgap-probe"):  # re-runnable
        x = boot.find_user(u)
        if x:
            boot.delete_user(x["id"])
    boot.call("PUT", R, {"adminPermissionsEnabled": False})

    with rep.check("P1", "L-12 reproduced (admin permissions OFF): current client delegates manage-users") as d:
        d["realm_adminPermissionsEnabled"] = boot.get(R).get("adminPermissionsEnabled")
        svc = env.service()
        st = svc.call("POST", f"{R}/users/{target}/role-mappings/clients/{rm}", [mu], expect=None)[0]
        d["status"] = st
        boot.call("DELETE", f"{R}/users/{target}/role-mappings/clients/{rm}", [mu], expect=None)
        dl.expect(st == 204, f"expected the limitation to reproduce, got {st}")

    with rep.check("P1b", "admin permissions ON, current client UNCHANGED (manage-users): delegation and CLI") as d:
        boot.call("PUT", R, {"adminPermissionsEnabled": True})
        d["realm_adminPermissionsEnabled"] = boot.get(R).get("adminPermissionsEnabled")
        ra_sa = boot.get(f"{R}/clients/{boot.client_uuid('research-admin')}/service-account-user")["id"]
        d["escalation_http_status"] = escalation(env.service(), ra_sa)
        d["cli"] = cli_all("ri1c")
        d["failed_operations"] = [k for k, v in d["cli"].items() if not v.startswith("exit 0") and k != "verify"]
        x = boot.find_user("ri1c-probe2")
        if x:
            boot.delete_user(x["id"])
        dl.expect(not d["failed_operations"], d["failed_operations"])

    with rep.check("P2", "candidate client with FGAP v2 permissions (no manage-users, no view-users)") as d:
        boot.call("PUT", R, {"adminPermissionsEnabled": True})
        d["realm_adminPermissionsEnabled"] = boot.get(R).get("adminPermissionsEnabled")
        old = boot.get(f"{R}/clients?clientId={CANDIDATE}")
        for c in old:
            boot.call("DELETE", f"{R}/clients/{c['id']}")
        boot.call("POST", f"{R}/clients", {"clientId": CANDIDATE, "enabled": True, "publicClient": False,
                                           "serviceAccountsEnabled": True, "standardFlowEnabled": False,
                                           "directAccessGrantsEnabled": False, "fullScopeAllowed": False,
                                           "attributes": {"access.token.lifespan": "120"}})
        cid = boot.get(f"{R}/clients?clientId={CANDIDATE}")[0]["id"]
        scopes = {s["name"]: s["id"] for s in boot.get(f"{R}/client-scopes")}
        for s in boot.get(f"{R}/clients/{cid}/default-client-scopes"):
            if s["name"] not in ("basic", "roles", "service_account"):
                boot.call("DELETE", f"{R}/clients/{cid}/default-client-scopes/{s['id']}")
        boot.call("PUT", f"{R}/clients/{cid}/default-client-scopes/{scopes['kc-admin-api']}")
        reps = [boot.get(f"{R}/clients/{rm}/roles/{r}") for r in ROLES]
        boot.call("POST", f"{R}/clients/{cid}/scope-mappings/clients/{rm}", reps)
        sa = boot.get(f"{R}/clients/{cid}/service-account-user")
        maps = boot.get(f"{R}/users/{sa['id']}/role-mappings")
        if maps.get("realmMappings"):
            boot.call("DELETE", f"{R}/users/{sa['id']}/role-mappings/realm", maps["realmMappings"])
        boot.call("POST", f"{R}/users/{sa['id']}/role-mappings/clients/{rm}", reps)
        ap_client = boot.get(f"{R}/clients?clientId=admin-permissions")
        d["admin_permissions_client_listed"] = bool(ap_client)
        apid = ap_client[0]["id"] if ap_client else None
        dl.expect(apid, "admin-permissions client not found through the admin API")
        base = f"{R}/clients/{apid}/authz/resource-server"
        pol = f"ri1c-fgap-{CANDIDATE}"
        for p in boot.get(f"{base}/policy?name={pol}") or []:
            boot.call("DELETE", f"{base}/policy/{p['id']}")
        boot.call("POST", f"{base}/policy/user", {"name": pol, "users": [sa["id"]], "logic": "POSITIVE"})
        app_roles = []
        for app in (SPARK, JHUB):
            acid = boot.client_uuid(app)
            app_roles += [boot.get(f"{R}/clients/{acid}/roles/{r}")["id"] for r in ("user", "admin")]
        perms = [{"name": "ri1c users", "resourceType": "Users",
                  "scopes": ["view", "manage", "map-roles", "reset-password"], "policies": [pol]},
                 {"name": "ri1c application roles", "resourceType": "Roles", "scopes": ["map-role"],
                  "resources": app_roles, "policies": [pol]}]
        for p in perms:  # re-runnable
            for old_p in boot.get(f"{base}/permission/scope?name={p['name'].replace(' ', '%20')}") or []:
                boot.call("DELETE", f"{base}/permission/scope/{old_p['id']}", expect=None)
        env.ap_base = base
        out = []
        for p in perms:
            st, _, body = boot.call("POST", f"{base}/permission/scope", dict(p, decisionStrategy="UNANIMOUS"),
                                    expect=None)
            out.append((p["name"], st, body if st >= 300 else "created"))
            dl.expect(st in (200, 201), f"permission {p['name']}: {st} {body}")
        d["permissions"] = out
        secret = boot.get(f"{R}/clients/{cid}/client-secret")["value"]
        rep.secrets.add(secret)
        d["client_realm_management_roles"] = list(ROLES)
        env.cand_secret = secret

    cand = kc.Admin(token_realm=R, client_id=CANDIDATE, client_secret=env.cand_secret, kind="fgap")
    with rep.check("P3", "escalation probes with the candidate client (expected: refused)") as d:
        probes = {}
        probes["grant realm-management manage-users to a research user"] = cand.call(
            "POST", f"{R}/users/{target}/role-mappings/clients/{rm}", [mu], expect=None)[0]
        sa = boot.get(f"{R}/clients/{boot.get(f'{R}/clients?clientId={CANDIDATE}')[0]['id']}/service-account-user")
        probes["grant manage-users to its own service account"] = cand.call(
            "POST", f"{R}/users/{sa['id']}/role-mappings/clients/{rm}", [mu], expect=None)[0]
        ra_view = boot.get(f"{R}/clients/{rm}/roles/view-users")
        probes["grant realm-management view-users to a research user"] = cand.call(
            "POST", f"{R}/users/{target}/role-mappings/clients/{rm}", [ra_view], expect=None)[0]
        qu = boot.get(f"{R}/clients/{rm}/roles/query-users")
        probes["grant realm-management query-users (a role it holds) to a research user"] = cand.call(
            "POST", f"{R}/users/{target}/role-mappings/clients/{rm}", [qu], expect=None)[0]
        probes["impersonate a user"] = cand.call("POST", f"{R}/users/{target}/impersonation", expect=None)[0]
        probes["change realm settings"] = cand.call("PUT", R, {"displayName": "x"}, expect=None)[0]
        probes["read an application client secret"] = cand.call(
            "GET", f"{R}/clients/{boot.client_uuid(SPARK)}/client-secret", expect=None)[0]
        probes["add itself an admin permission (Clients manage)"] = cand.call(
            "POST", f"{env.ap_base}/permission/scope",
            {"name": "escalate", "resourceType": "Clients", "scopes": ["manage"], "policies": [f"ri1c-fgap-{CANDIDATE}"]},
            expect=None)[0]
        probes["create a client"] = cand.call("POST", f"{R}/clients", {"clientId": "t-escalate"}, expect=None)[0]
        d["probes_http_status"] = probes
        for k in list(probes):
            if probes[k] in (200, 201, 204) and "query-users" in k:
                boot.call("DELETE", f"{R}/users/{target}/role-mappings/clients/{rm}", [qu], expect=None)
        bad = {k: v for k, v in probes.items() if v in (200, 201, 204) and "query-users" not in k}
        dl.expect(not bad, f"escalation allowed: {bad}")

    with rep.check("P4", "the real research-admin CLI works with the candidate client (secrets file swapped)") as d:
        path = env.state / "secrets" / "research-admin.env"
        backup = path.with_suffix(".env.ri1c-poc")
        shutil.copy2(path, backup)
        try:
            path.write_text(f"RI_ADMIN_CLIENT_ID={CANDIDATE}\nRI_ADMIN_CLIENT_SECRET={env.cand_secret}\n")
            os.chmod(path, 0o600)
            results = cli_all("fgap")
            d["cli"] = results
            ok_needed = [k for k in results if not results[k].startswith("exit 0") and k != "verify"]
            d["failed_operations"] = ok_needed
            dl.expect(not ok_needed, f"operations failing with the candidate client: {ok_needed}")
        finally:
            shutil.move(backup, path)
            u = boot.find_user("fgap-probe2") or boot.find_user("fgap-probe")
            d["probe_account_left"] = u["username"] if u else None

    with rep.check("P5", "residual powers of the candidate client (documented, not refused)") as d:
        u = boot.find_user("fgap-probe2") or boot.find_user("fgap-probe")
        res = {}
        if u:
            res["edit principal_id attribute"] = cand.call(
                "PUT", f"{R}/users/{u['id']}", dict(boot.get(f"{R}/users/{u['id']}"),
                                                    attributes={"principal_id": ["f" * 32], "account_type": ["research"]}),
                expect=None)[0]
            res["delete a user"] = cand.call("DELETE", f"{R}/users/{u['id']}", expect=None)[0]
        d["http_status"] = res
    path = rep.write("fgap-poc-report.json")
    print(f"report: {path}; summary {rep.summary()}")
    return 0 if not any(r["result"] == "FAIL" for r in rep.results) else 1


if __name__ == "__main__":
    sys.exit(main())
