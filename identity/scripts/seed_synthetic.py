#!/usr/bin/env python3
"""Create the disposable synthetic accounts of the RI-1a development realm.

    identity/bin/ri-identity seed

Idempotent and non-destructive: an existing username is reported and left unchanged.
Each new account gets a principal_id from a CSPRNG (32 lowercase hex), checked unique
across the realm, assigned at creation through the admin API (the trusted mechanism:
the realm's user profile makes principal_id admin-only and required in the admin context).

Passwords are random and written only to $RI_STATE_ROOT/identity/secrets/
synthetic-accounts.json (mode 0600). Nothing here is a real person or a real account.
"""
from __future__ import annotations

import json
import os
import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import kc  # noqa: E402

SPARK, JHUB = "spark-chat-test", "jupyterhub-test"

# username, account_type, enabled, {client: roles}, email, purpose
ACCOUNTS = [
    ("synth-both", "research", True, {SPARK: ["user"], JHUB: ["user"]}, "synth-both@example.invalid",
     "research user authorized for both applications"),
    ("synth-chat", "research", True, {SPARK: ["user"]}, "synth-chat@example.invalid",
     "Spark Chat only"),
    ("synth-jhub", "research", True, {JHUB: ["user"]}, "synth-jhub@example.invalid",
     "JupyterHub only"),
    ("synth-demo", "demo", True, {SPARK: ["user"], JHUB: ["user"]}, None,
     "locally managed demo account"),
    ("synth-external", "research", True, {SPARK: ["user"]}, "collaborator@partner.example.invalid",
     "external collaborator: local credentials only, no institutional identity"),
    ("synth-noaccess", "research", True, {}, None,
     "valid credentials, no application access (authentication without authorization)"),
    ("synth-disabled", "research", False, {SPARK: ["user"], JHUB: ["user"]}, None,
     "disabled account (holds roles, must still be refused)"),
    ("synth-admin", "administrative", True, {SPARK: ["user", "admin"], JHUB: ["user", "admin"]}, None,
     "administrative account (application admin roles; not a Keycloak administrator)"),
]


def password() -> str:
    return "Synth-" + secrets.token_urlsafe(18)


def create_account(admin: kc.Admin, username, account_type, enabled, roles, email, purpose, pw) -> dict:
    """Create one principal. Returns the record written to the secrets file."""
    for _ in range(5):
        pid = kc.new_principal_id()
        if not admin.users_by_principal(pid):
            break
    else:
        raise RuntimeError("could not draw an unused principal_id")
    rep = {
        "username": username, "enabled": enabled, "emailVerified": False,
        "firstName": "Synthetic", "lastName": username.split("-", 1)[1].capitalize(),
        "attributes": {"principal_id": [pid], "account_type": [account_type]},
    }
    if email:
        rep["email"] = email
    user_id = admin.create_user(rep)
    admin.set_password(user_id, pw)
    for client, names in roles.items():
        admin.grant(user_id, client, names)
    return {"username": username, "password": pw, "principal_id": pid, "keycloak_id": user_id,
            "account_type": account_type, "enabled": enabled, "roles": roles, "purpose": purpose}


def main() -> int:
    admin = kc.Admin()
    path = kc.state_dir() / "secrets" / "synthetic-accounts.json"
    records = json.loads(path.read_text()) if path.exists() else {}
    for username, account_type, enabled, roles, email, purpose in ACCOUNTS:
        existing = admin.find_user(username)
        if existing:
            note = "" if username in records else " (WARNING: no password on record)"
            print(f"exists   {username}{note}")
            continue
        records[username] = create_account(admin, username, account_type, enabled, roles, email, purpose, password())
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
