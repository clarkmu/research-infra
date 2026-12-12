#!/usr/bin/env python3
"""Maintenance configuration of realm 'research' (RI-1b). Uses the BOOTSTRAP admin client.

    identity/bin/ri-identity configure                # migrate + admin client + provision secret
    identity/bin/ri-identity admin-client status      # client, scopes, roles, credentials file
    identity/bin/ri-identity admin-client rotate      # new secret; the old one stops working at once

Idempotent. Every step compares the live realm with the desired state and changes only what
differs, printing each change. 'ri-identity up' runs it after the service is healthy.

1. Realm migration v1 -> v2 (the realm file is imported only into an empty database, so an
   existing realm is changed here; a fresh import of identity/realm/research-realm.json and a
   migrated realm must end up identical, which the lifecycle test checks by fingerprint):
   * remove the per-application browser flows (the RI-1a gate, D-26) and their client bindings;
     authorization moves to the relying party (clients/oidc_rp.py, D-34);
   * client display names (DEP-2) and client and role descriptions as in the realm file;
   * add the 'first broker login refuse' flow and make it the realm's first-broker-login flow;
   * realm attribute ri.realm.version = 2.
2. The least-privilege admin client 'research-admin' (service account, client credentials):
   exactly the realm-management roles in ADMIN_ROLES, as both scope mappings and service-account
   role mappings; default client scopes exactly ADMIN_SCOPES; no realm roles; 120 s tokens.
4. (RI-4/5) The read-only client 'research-storage-status' (query-users, view-users) for the
   storage service's principal-status mirror; secret in
   $RI_STATE_ROOT/identity/secrets/research-storage-status.secret (0600), verified by a token request.
3. Its secret in $RI_STATE_ROOT/identity/secrets/research-admin.env (0600), verified by a token
   request. 'rotate' regenerates it (bootstrap only: the admin client cannot manage clients) and,
   since RI-1c, journals maintenance.admin_client_rotate.

Since RI-1c every mutating action holds the administrative journal lock (shared with research-admin
and the backup checkpoint).
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys
import urllib.parse
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import kc  # noqa: E402
import journal as jn  # noqa: E402

REALM_FILE = HERE.parent / "realm" / "research-realm.json"
REALM_VERSION = "2"
ADMIN_CLIENT = {
    "clientId": kc.ADMIN_CLIENT_ID,
    "name": "research-admin (operator CLI)",
    "description": "research-admin CLI (RI-1b): user administration of realm research only; no master realm, realm settings, clients, flows or identity providers.",
    "enabled": True,
    "protocol": "openid-connect",
    "publicClient": False,
    "clientAuthenticatorType": "client-secret",
    "bearerOnly": False,
    "consentRequired": False,
    "standardFlowEnabled": False,
    "implicitFlowEnabled": False,
    "directAccessGrantsEnabled": False,
    "serviceAccountsEnabled": True,
    "frontchannelLogout": False,
    "fullScopeAllowed": False,
    "redirectUris": [],
    "webOrigins": [],
}
ADMIN_ATTRIBUTES = {
    "access.token.lifespan": "120",
    "client_credentials.use_refresh_token": "false",
    "oauth2.device.authorization.grant.enabled": "false",
    "oidc.ciba.grant.enabled": "false",
    "standard.token.exchange.enabled": "false",
}
# Exactly what the CLI needs (identity/README.md "Administrative service client").
ADMIN_ROLES = ("query-users", "view-users", "manage-users", "query-clients", "view-clients", "view-events",
               "view-identity-providers")
# kc-admin-api adds the admin API audience Keycloak 26.8 requires; roles carries resource_access.
ADMIN_SCOPES = ("basic", "roles", "service_account", "kc-admin-api")

changes: list[str] = []


def change(msg):
    changes.append(msg)
    print(f"  changed: {msg}")


def q(s):
    return urllib.parse.quote(s, safe="")


# --------------------------------------------------------------------------- 1. realm migration

URL_KEYS = ("redirectUris", "post.logout.redirect.uris", "backchannel.logout.url")


def load_deployment_urls() -> dict:
    """DEP-1: optional JSON file named by RI_IDENTITY_CLIENT_URLS in the env file, for the URLs that
    depend on where a deployment is published (they are never committed):

        {"spark-chat-test": {"redirectUris": ["https://chat.example.edu/api/auth/oidc/callback"],
                             "post.logout.redirect.uris": ["https://chat.example.edu/"],
                             "backchannel.logout.url": "http://10.240.9.1:18490/spark-chat/backchannel-logout"}}

    redirectUris and post-logout URIs are added to the realm file's; a back-channel logout URL
    replaces the realm file's. Only https redirect URIs are accepted here (loopback ones belong in
    the realm file), and only known clients."""
    env_file = os.environ.get("RI_ENV_FILE")
    path = kc.read_env(Path(env_file)).get("RI_IDENTITY_CLIENT_URLS") if env_file else None
    if not path:
        return {}
    doc = json.loads(Path(path).read_text())
    known = {c["clientId"] for c in json.loads(REALM_FILE.read_text())["clients"]}
    for client_id, urls in doc.items():
        if client_id not in known or not isinstance(urls, dict) or set(urls) - set(URL_KEYS):
            raise SystemExit(f"RI_IDENTITY_CLIENT_URLS: unknown client or key in {client_id!r}")
        for u in urls.get("redirectUris", []) + urls.get("post.logout.redirect.uris", []):
            if not isinstance(u, str) or not u.startswith("https://") or "*" in u:
                raise SystemExit(f"RI_IDENTITY_CLIENT_URLS: {client_id}: only exact https URLs ({u!r})")
        bc = urls.get("backchannel.logout.url")
        if bc is not None and (not isinstance(bc, str) or not bc.startswith(("http://", "https://"))):
            raise SystemExit(f"RI_IDENTITY_CLIENT_URLS: {client_id}: bad back-channel logout URL")
    return doc


def client_urls(c: dict, deployment: dict) -> dict:
    """The redirect URIs and URL attributes a client must have: realm file plus deployment file."""
    extra = deployment.get(c["clientId"], {})
    attrs = c.get("attributes", {})
    redirects = list(dict.fromkeys(list(c["redirectUris"]) + list(extra.get("redirectUris", []))))
    out = {}
    logout = [u for u in (attrs.get("post.logout.redirect.uris") or "").split("##") if u]
    logout = list(dict.fromkeys(logout + list(extra.get("post.logout.redirect.uris", []))))
    if logout:
        out["post.logout.redirect.uris"] = "##".join(logout)
    bc = extra.get("backchannel.logout.url", attrs.get("backchannel.logout.url"))
    if bc:
        out["backchannel.logout.url"] = bc
        out["backchannel.logout.session.required"] = "true"
        out["backchannel.logout.revoke.offline.tokens"] = "false"
    return {"redirectUris": redirects, "attributes": out}


def migrate(a: kc.Admin):
    R = kc.REALM
    desired = json.loads(REALM_FILE.read_text())
    deployment_urls = load_deployment_urls()
    assert desired["attributes"]["ri.realm.version"] == REALM_VERSION
    flows = {f["alias"]: f for f in a.get(f"{R}/authentication/flows")}
    for c in desired["clients"]:
        rep = a.get(f"{R}/clients?clientId={q(c['clientId'])}")[0]
        if rep.get("authenticationFlowBindingOverrides", {}).get("browser"):
            rep["authenticationFlowBindingOverrides"] = {"browser": ""}  # '' removes the binding
            a.call("PUT", f"{R}/clients/{rep['id']}", rep)
            change(f"client {c['clientId']}: browser flow override removed (RI-1a gate)")
        rep = a.get(f"{R}/clients/{rep['id']}")
        if rep.get("description") != c["description"]:
            rep["description"] = c["description"]
            a.call("PUT", f"{R}/clients/{rep['id']}", rep)
            change(f"client {c['clientId']}: description")
        # DEP-2: the display name users see in Keycloak (spark-chat-test is shown as "Surtr").
        if rep.get("name") != c["name"]:
            rep["name"] = c["name"]
            a.call("PUT", f"{R}/clients/{rep['id']}", rep)
            change(f"client {c['clientId']}: display name {c['name']!r}")
        # INT-1: application redirect and post-logout URIs follow the realm file exactly, plus the
        # deployment's own URLs (DEP-1, RI_IDENTITY_CLIENT_URLS: public HTTPS hostnames).
        # DEP-1: back-channel logout (single logout) URL and session requirement, same sources.
        want = client_urls(c, deployment_urls)
        live_attrs = rep.get("attributes", {})
        if sorted(rep.get("redirectUris", [])) != sorted(want["redirectUris"]) or any(
                live_attrs.get(k) != v for k, v in want["attributes"].items()) or \
                rep.get("frontchannelLogout") is not False:
            rep["redirectUris"] = list(want["redirectUris"])
            rep["frontchannelLogout"] = False
            rep.setdefault("attributes", {}).update(want["attributes"])
            a.call("PUT", f"{R}/clients/{rep['id']}", rep)
            change(f"client {c['clientId']}: redirect URIs {want['redirectUris']}, "
                   f"back-channel logout {want['attributes'].get('backchannel.logout.url') or '(none)'}")
        for role in desired["roles"]["client"][c["clientId"]]:
            live = a.get(f"{R}/clients/{rep['id']}/roles/{q(role['name'])}")
            if live.get("description") != role["description"]:
                live["description"] = role["description"]
                a.call("PUT", f"{R}/clients/{rep['id']}/roles/{q(role['name'])}", live)
                change(f"role {c['clientId']}.{role['name']}: description")
        gate = f"browser {c['clientId']}"
        if gate in flows:
            a.call("DELETE", f"{R}/authentication/flows/{flows[gate]['id']}")
            change(f"flow '{gate}' and its sub-flows deleted")
    flows = {f["alias"]: f for f in a.get(f"{R}/authentication/flows")}
    leftovers = sorted(x for x in flows if x.startswith("browser ") and x != "browser")
    if leftovers:
        raise SystemExit(f"gate sub-flows survived deletion: {leftovers}")
    # The gate's authenticator configs go with their executions; the lifecycle fingerprint verifies it.
    for f in desired["authenticationFlows"]:
        if f["alias"] not in flows:
            a.call("POST", f"{R}/authentication/flows",
                   {k: f[k] for k in ("alias", "providerId", "topLevel", "builtIn", "description")})
            for ex in f["authenticationExecutions"]:
                a.call("POST", f"{R}/authentication/flows/{q(f['alias'])}/executions/execution",
                       {"provider": ex["authenticator"]})
            live = a.get(f"{R}/authentication/flows/{q(f['alias'])}/executions")
            for want, got in zip(f["authenticationExecutions"], live):
                if got["requirement"] != want["requirement"] or got.get("priority") != want["priority"]:
                    got["requirement"], got["priority"] = want["requirement"], want["priority"]
                    a.call("PUT", f"{R}/authentication/flows/{q(f['alias'])}/executions", got)
            change(f"flow '{f['alias']}' created")
        else:
            live = a.get(f"{R}/authentication/flows/{q(f['alias'])}/executions")
            for want, got in zip(f["authenticationExecutions"], live):
                if got["requirement"] != want["requirement"] or got.get("priority") != want["priority"]:
                    got["requirement"], got["priority"] = want["requirement"], want["priority"]
                    a.call("PUT", f"{R}/authentication/flows/{q(f['alias'])}/executions", got)
                    change(f"flow '{f['alias']}': execution {got.get('providerId')} requirement/priority")
    realm = a.get(R)
    if realm.get("firstBrokerLoginFlow") != desired["firstBrokerLoginFlow"]:
        a.call("PUT", R, {"firstBrokerLoginFlow": desired["firstBrokerLoginFlow"]})
        change(f"realm first-broker-login flow = '{desired['firstBrokerLoginFlow']}'")
    if realm.get("attributes", {}).get("ri.realm.version") != REALM_VERSION:
        a.call("PUT", R, {"attributes": dict(realm.get("attributes", {}), **desired["attributes"])})
        change(f"realm attribute ri.realm.version = {REALM_VERSION}")


# --------------------------------------------------------------------------- 2. admin client

def admin_client(a: kc.Admin) -> dict:
    return service_client(a, ADMIN_CLIENT, ADMIN_ATTRIBUTES, ADMIN_ROLES, ADMIN_SCOPES)


def service_client(a: kc.Admin, CLIENT: dict, ATTRS: dict, ROLES: tuple, SCOPES: tuple) -> dict:
    """A confidential service-account client with exactly ROLES of realm-management (scope and
    service-account mappings), default scopes exactly SCOPES, no realm roles."""
    R = kc.REALM
    client_id = CLIENT["clientId"]
    found = a.get(f"{R}/clients?clientId={q(client_id)}")
    if not found:
        a.call("POST", f"{R}/clients", dict(CLIENT, attributes=dict(ATTRS)))
        change(f"client {client_id} created")
        found = a.get(f"{R}/clients?clientId={q(client_id)}")
    rep = found[0]
    want = dict(rep, **CLIENT)
    want["attributes"] = dict(rep.get("attributes", {}), **ATTRS)
    if any(rep.get(k) != v for k, v in CLIENT.items()) or \
            any(rep.get("attributes", {}).get(k) != v for k, v in ATTRS.items()):
        a.call("PUT", f"{R}/clients/{rep['id']}", want)
        change(f"client {client_id} settings")
    cid = rep["id"]
    scopes = {s["name"]: s["id"] for s in a.get(f"{R}/client-scopes")}
    live = {s["name"] for s in a.get(f"{R}/clients/{cid}/default-client-scopes")}
    for name in sorted(live - set(SCOPES)):
        a.call("DELETE", f"{R}/clients/{cid}/default-client-scopes/{scopes[name]}")
        change(f"default scope {name} removed")
    for name in sorted(set(SCOPES) - live):
        if name not in scopes:
            # kc-admin-api exists from Keycloak 26.8.2 (admin API audience); older versions (the RI-1c
            # upgrade drill's source) neither have nor need it. Reported, never invented.
            print(f"  note: client scope {name} does not exist in this Keycloak version; not assigned")
            continue
        a.call("PUT", f"{R}/clients/{cid}/default-client-scopes/{scopes[name]}")
        change(f"default scope {name} added")
    for s in a.get(f"{R}/clients/{cid}/optional-client-scopes"):
        a.call("DELETE", f"{R}/clients/{cid}/optional-client-scopes/{s['id']}")
        change(f"optional scope {s['name']} removed")
    rm = a.get(f"{R}/clients?clientId=realm-management")[0]["id"]
    role_reps = {r: a.get(f"{R}/clients/{rm}/roles/{r}") for r in ROLES}
    # scope mappings: exactly ROLES of realm-management, nothing else
    sm = a.get(f"{R}/clients/{cid}/scope-mappings")
    for r in sm.get("realmMappings", []):
        a.call("DELETE", f"{R}/clients/{cid}/scope-mappings/realm", [r])
        change(f"realm scope mapping {r['name']} removed")
    for client, m in sm.get("clientMappings", {}).items():
        extra = [r for r in m["mappings"] if client != "realm-management" or r["name"] not in ROLES]
        if extra:
            a.call("DELETE", f"{R}/clients/{cid}/scope-mappings/clients/{m['id']}", extra)
            change(f"scope mappings {client}: {[r['name'] for r in extra]} removed")
    have = {r["name"] for r in sm.get("clientMappings", {}).get("realm-management", {}).get("mappings", [])}
    missing = [role_reps[r] for r in ROLES if r not in have]
    if missing:
        a.call("POST", f"{R}/clients/{cid}/scope-mappings/clients/{rm}", missing)
        change(f"scope mappings realm-management: {[r['name'] for r in missing]} added")
    # service-account role mappings: the same roles, no realm roles (not even the default roles)
    sa = a.get(f"{R}/clients/{cid}/service-account-user")
    maps = a.get(f"{R}/users/{sa['id']}/role-mappings")
    if maps.get("realmMappings"):
        a.call("DELETE", f"{R}/users/{sa['id']}/role-mappings/realm", maps["realmMappings"])
        change(f"service account realm roles {[r['name'] for r in maps['realmMappings']]} removed")
    for client, m in maps.get("clientMappings", {}).items():
        extra = [r for r in m["mappings"] if client != "realm-management" or r["name"] not in ROLES]
        if extra:
            a.call("DELETE", f"{R}/users/{sa['id']}/role-mappings/clients/{m['id']}", extra)
            change(f"service account roles {client}: {[r['name'] for r in extra]} removed")
    have = {r["name"] for r in maps.get("clientMappings", {}).get("realm-management", {}).get("mappings", [])}
    missing = [role_reps[r] for r in ROLES if r not in have]
    if missing:
        a.call("POST", f"{R}/users/{sa['id']}/role-mappings/clients/{rm}", missing)
        change(f"service account roles realm-management: {[r['name'] for r in missing]} added")
    return a.get(f"{R}/clients/{cid}")


# RI-4/5: the storage service's read-only principal-status source (storage/research_storage/
# principals.py KeycloakSource). Reads accounts and their role mappings; changes nothing.
STATUS_CLIENT = dict(ADMIN_CLIENT, clientId="research-storage-status", name="research-storage-status (storage service)",
                     description="Storage service principal-status mirror (RI-4/5): read-only lookup of an account by principal_id, its enabled flag and client roles.")
STATUS_ROLES = ("query-users", "view-users", "view-clients")   # view-clients: Keycloak hides client-role mappings without it
STATUS_SECRET_FILE = "research-storage-status.secret"


def status_client(a: kc.Admin) -> None:
    client = service_client(a, STATUS_CLIENT, ADMIN_ATTRIBUTES, STATUS_ROLES, ADMIN_SCOPES)
    value = a.get(f"{kc.REALM}/clients/{client['id']}/client-secret")["value"]
    path = kc.state_dir() / "secrets" / STATUS_SECRET_FILE
    current = None
    if path.exists():
        current = next((l.split("=", 1)[1].strip() for l in path.read_text().splitlines() if l.startswith("RI_STATUS_CLIENT_SECRET=")), None)
    if current != value:
        tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write("# research-storage-status client secret (read-only principal status). Mode 0600. Never commit.\n"
                    f"RI_STATUS_CLIENT_SECRET={value}\n")
        os.replace(tmp, path)
        change(f"status client credentials written to {path} (0600)")
    status, _, _ = kc.request("POST", f"{kc.base_url()}/realms/{kc.REALM}/protocol/openid-connect/token",
                              data={"grant_type": "client_credentials", "client_id": STATUS_CLIENT["clientId"],
                                    "client_secret": value})
    if status != 200:
        raise SystemExit("research-storage-status client cannot obtain a token")


# --------------------------------------------------------------------------- 3. credentials

def secret_path() -> Path:
    return kc.state_dir() / "secrets" / kc.ADMIN_SECRET_FILE


def write_secret(value: str, note: str):
    path = secret_path()
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write("# research-admin service client of realm 'research' (least privilege). Mode 0600. Never commit.\n"
                "# Provisioned by 'ri-identity configure'; rotate with 'ri-identity admin-client rotate'.\n"
                f"# {note} {dt.datetime.now(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}\n"
                f"RI_ADMIN_CLIENT_ID={kc.ADMIN_CLIENT_ID}\nRI_ADMIN_CLIENT_SECRET={value}\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    dfd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def token_works(secret: str) -> bool:
    status, _, _ = kc.request("POST", f"{kc.base_url()}/realms/{kc.REALM}/protocol/openid-connect/token",
                              data={"grant_type": "client_credentials", "client_id": kc.ADMIN_CLIENT_ID,
                                    "client_secret": secret})
    return status == 200


def provision(a: kc.Admin, client: dict):
    value = a.get(f"{kc.REALM}/clients/{client['id']}/client-secret")["value"]
    path = secret_path()
    current = kc.read_secret_env(path).get("RI_ADMIN_CLIENT_SECRET") if path.exists() else None
    if current != value:
        write_secret(value, "provisioned" if current is None else "re-provisioned (file was stale)")
        change(f"credentials written to {path} (0600)")
    if not token_works(value):
        raise SystemExit("research-admin client cannot obtain a token with the provisioned secret")


def maintenance_via(a: kc.Admin) -> dict:
    import pwd
    import socket
    return {"tool": "ri-identity", "client_id": a.client_id, "os_user": pwd.getpwuid(os.getuid()).pw_name,
            "host": socket.gethostname()}


def operator() -> dict:
    import pwd
    name = os.environ.get("RI_ADMIN_OPERATOR") or os.environ.get("SUDO_USER") or pwd.getpwuid(os.getuid()).pw_name
    return {"kind": "operator", "name": name[:128]}


def rotate(a: kc.Admin, journal: jn.Journal | None = None, reason: str = "operator request") -> dict:
    """Regenerate the research-admin secret. Journaled (maintenance.admin_client_rotate) when a journal
    is given; the caller holds its lock. Never prints or journals a secret."""
    client = a.get(f"{kc.REALM}/clients?clientId={q(kc.ADMIN_CLIENT_ID)}")
    if not client:
        raise SystemExit("research-admin client does not exist; run: identity/bin/ri-identity configure")
    op = dict(op_id=jn.new_id("op"), operation="maintenance.admin_client_rotate", actor=operator(),
              via=maintenance_via(a), target={})
    if journal:
        journal.intent(detail={"reason": reason[:500]}, **op)
    old = kc.read_secret_env(secret_path()).get("RI_ADMIN_CLIENT_SECRET") if secret_path().exists() else None
    try:
        value = a.call("POST", f"{kc.REALM}/clients/{client[0]['id']}/client-secret")[2]["value"]
        write_secret(value, "rotated")
        ok_new = token_works(value)
        ok_old = token_works(old) if old else False
    except BaseException as exc:
        if journal:
            journal.result(outcome="failed", error={"code": "internal", "message": f"{type(exc).__name__}"[:500]},
                           **op)
        raise
    result = {"new_secret_works": ok_new, "previous_secret_rejected": not ok_old, "reason": reason[:500]}
    if journal:
        journal.result(outcome="succeeded" if ok_new and not ok_old else "failed", detail=result, **op)
    print(f"rotated: new secret works={ok_new}; previous secret works={ok_old}; "
          f"tokens already issued stay valid until they expire ({ADMIN_ATTRIBUTES['access.token.lifespan']} s)")
    if not ok_new or ok_old:
        raise SystemExit("rotation not effective")
    return result


def status(a: kc.Admin):
    R = kc.REALM
    client = a.get(f"{R}/clients?clientId={q(kc.ADMIN_CLIENT_ID)}")
    if not client:
        print("research-admin client: missing (run: identity/bin/ri-identity configure)")
        return 1
    cid = client[0]["id"]
    sa = a.get(f"{R}/clients/{cid}/service-account-user")
    maps = a.get(f"{R}/users/{sa['id']}/role-mappings")
    print(f"client:          {kc.ADMIN_CLIENT_ID} (realm {R}), service account {sa['username']}")
    print("default scopes: ", sorted(s["name"] for s in a.get(f"{R}/clients/{cid}/default-client-scopes")))
    print("roles:          ", {c: sorted(r["name"] for r in m["mappings"])
                               for c, m in maps.get("clientMappings", {}).items()},
          "realm roles:", sorted(r["name"] for r in maps.get("realmMappings", [])))
    path = secret_path()
    if path.exists():
        st = path.stat()
        print(f"credentials:     {path} mode {st.st_mode & 0o777:04o}; token request "
              f"{'OK' if token_works(kc.read_secret_env(path)['RI_ADMIN_CLIENT_SECRET']) else 'FAILS'}")
    else:
        print(f"credentials:     {path} missing (run: identity/bin/ri-identity configure)")
    print(f"realm version:   {a.get(R).get('attributes', {}).get('ri.realm.version', '1 (unmigrated)')}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("action", nargs="?", default="apply", choices=("apply", "status", "rotate"))
    args = ap.parse_args()
    a = kc.Admin.bootstrap()
    if args.action == "status":
        return status(a)
    # Mutations hold the administrative journal lock (RI-1c): a backup checkpoint never interleaves
    # with a migration or a secret rotation, and vice versa.
    journal = jn.Journal(kc.state_dir())
    try:
        with journal.locked():
            if args.action == "rotate":
                rotate(a, journal)
                return 0
            apply(a)
    except jn.Busy as exc:
        raise SystemExit(f"configure: {exc}") from None
    return 0


def apply(a: kc.Admin):
    """migrate + admin client + provision (the caller holds the journal lock)."""
    print("configure realm 'research' (bootstrap maintenance credentials)")
    migrate(a)
    client = admin_client(a)
    provision(a, client)
    status_client(a)
    print(f"configure: {len(changes)} change(s); realm version {REALM_VERSION}; research-admin and "
          "research-storage-status clients ready")


if __name__ == "__main__":
    sys.exit(main())
