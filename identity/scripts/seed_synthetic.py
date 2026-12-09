#!/usr/bin/env python3
"""Create the disposable synthetic accounts of the development realm.

    identity/bin/ri-identity seed

Idempotent and non-destructive: an existing username is reported and left unchanged.
Since RI-1b the accounts are created through the research-admin operations (the least-privilege
service client, never the bootstrap administrator), so every account, grant and disable is in
the audit journal like any administrator's change: principal_id from a CSPRNG, checked unique,
assigned at creation; permanent passwords with a recorded justification (synthetic test data).

Passwords are random and written only to $RI_STATE_ROOT/identity/secrets/
synthetic-accounts.json (mode 0600). Nothing here is a real person or a real account.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import kc  # noqa: E402
import research_admin as ra  # noqa: E402

SPARK, JHUB = "spark-chat-test", "jupyterhub-test"
JUSTIFICATION = "synthetic test account (ri-identity seed); password stored only in the 0600 secrets file"

# username, kind, enabled, {client: roles}, email, purpose
ACCOUNTS = [
    ("synth-both", "research", True, {SPARK: ["user"], JHUB: ["user"]}, "synth-both@example.invalid",
     "research user authorized for both applications"),
    ("synth-chat", "research", True, {SPARK: ["user"]}, "synth-chat@example.invalid",
     "Spark Chat only"),
    ("synth-jhub", "research", True, {JHUB: ["user"]}, "synth-jhub@example.invalid",
     "JupyterHub only"),
    ("synth-demo", "demo", True, {SPARK: ["user"], JHUB: ["user"]}, None,
     "locally managed demo account"),
    ("synth-external", "external-collaborator", True, {SPARK: ["user"]}, "collaborator@partner.example.invalid",
     "external collaborator: local credentials only, no institutional identity"),
    ("synth-noaccess", "research", True, {}, None,
     "valid credentials, no application access (authentication without authorization)"),
    ("synth-disabled", "research", False, {SPARK: ["user"], JHUB: ["user"]}, None,
     "disabled account (holds roles, must still be refused)"),
    ("synth-admin", "administrative", True, {SPARK: ["user", "admin"], JHUB: ["user", "admin"]}, None,
     "administrative account (application admin roles; not a Keycloak administrator)"),
]


def password() -> str:
    return "Synth-" + ra.generate_password()


def create_account(admin: ra.Admin, username, kind, enabled, roles, email, purpose, pw, *, temporary=False) -> dict:
    """Create one principal through research-admin. Returns the record written to the secrets file."""
    res = admin.create(username, kind, email=email, first_name="Synthetic",
                       last_name=username.split("-", 1)[1].capitalize(), password=pw, temporary=temporary,
                       justification=None if temporary else JUSTIFICATION,
                       grants=[app for app, names in roles.items() if "user" in names])
    for app, names in roles.items():
        if "admin" in names:
            admin.grant(f"pid:{res['principal_id']}", app, admin=True)
    if not enabled:
        admin.disable(f"pid:{res['principal_id']}", "synthetic disabled account (seed)")
    return {"username": username, "password": pw, "principal_id": res["principal_id"],
            "keycloak_id": res["keycloak_id"], "account_type": res["account_type"], "created_as": kind,
            "enabled": enabled, "roles": roles, "purpose": purpose}


def main() -> int:
    admin = ra.Admin(operator="ri-identity seed")
    path = kc.state_dir() / "secrets" / "synthetic-accounts.json"
    records = json.loads(path.read_text()) if path.exists() else {}
    for username, kind, enabled, roles, email, purpose in ACCOUNTS:
        existing = admin.find_username(username)
        if existing:
            note = "" if username in records else " (WARNING: no password on record)"
            print(f"exists   {username}{note}")
            continue
        records[username] = create_account(admin, username, kind, enabled, roles, email, purpose, password())
        print(f"created  {username:16} principal_id={records[username]['principal_id']}  {purpose}")
    old = os.umask(0o077)
    try:
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(records, indent=2) + "\n")
        os.chmod(tmp, 0o600)
        tmp.replace(path)
    finally:
        os.umask(old)
    print(f"credentials: {path} (0600)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
