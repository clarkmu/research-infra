#!/usr/bin/env python3
"""research-admin: account administration for the research identity service (RI-1b).

Run it through identity/bin/research-admin (which selects the environment). It authenticates
with the least-privilege 'research-admin' service client of realm 'research', never with the
bootstrap administrator, and journals every change under $RI_STATE_ROOT/identity/audit/.

Exit status:
  0 success          1 unexpected error      2 usage or invalid input
  3 not found        4 conflict or refused by policy
  5 environment (service unreachable, credentials missing or rejected, lock busy)
  6 partially completed: the journal records what was done; re-run the command or reconcile
  7 verify found inconsistencies
"""
from __future__ import annotations

import argparse
import datetime as dt
import getpass
import json
import os
import pwd
import re
import secrets
import socket
import sys
import urllib.error
import urllib.parse
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import kc  # noqa: E402
import journal as jn  # noqa: E402

EXIT_OK, EXIT_ERROR, EXIT_USAGE, EXIT_NOT_FOUND, EXIT_CONFLICT, EXIT_ENV, EXIT_PARTIAL, EXIT_INCONSISTENT = range(8)
USERNAME = re.compile(r"^[a-z][a-z0-9._-]{1,31}$")          # D-07, contract common.username
PRINCIPAL_ID = re.compile(r"^[0-9a-f]{32}$")               # contract common.principal_id
PROVIDER_ALIAS = re.compile(r"^[a-z][a-z0-9-]{1,63}$")     # contract identity-link.provider_alias
# CLI account kinds -> contract account_type (D-27: an external collaborator is a research
# account whose only identity is local; the kind is recorded in the journal as created_as).
KINDS = {"research": "research", "external-collaborator": "research", "demo": "demo",
         "administrative": "administrative"}
R = kc.REALM


class AdminError(Exception):
    exit_code, code = EXIT_ERROR, "internal"

    def __init__(self, message, *, detail=None):
        super().__init__(message)
        self.message, self.detail = message, detail or {}


class UsageError(AdminError):
    exit_code, code = EXIT_USAGE, "usage"


class NotFound(AdminError):
    exit_code, code = EXIT_NOT_FOUND, "not_found"


class Conflict(AdminError):
    exit_code, code = EXIT_CONFLICT, "conflict"


class EnvError(AdminError):
    exit_code, code = EXIT_ENV, "environment"


class Partial(AdminError):
    exit_code, code = EXIT_PARTIAL, "partial"


def pid_of_attrs(attrs: dict):
    """The single principal_id value of a user's attributes, or None."""
    values = attrs.get("principal_id") or [None]
    return values[0] if len(values) == 1 else None


def q(s: str) -> str:
    return urllib.parse.quote(s, safe="")


def iso_ms(ms: int) -> str:
    return dt.datetime.fromtimestamp(ms / 1000, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def generate_password() -> str:
    """24 URL-safe characters from a CSPRNG (~143 bits); meets length(12)..maxLength(128)."""
    return secrets.token_urlsafe(18)


def new_principal_id() -> str:
    return secrets.token_hex(16)


def default_operator() -> str:
    for var in ("RI_ADMIN_OPERATOR", "SUDO_USER"):
        if os.environ.get(var):
            return os.environ[var][:128]
    return pwd.getpwuid(os.getuid()).pw_name


def check_password_rule(account_type: str, temporary: bool, justification: str | None):
    """Q-18: human accounts get temporary passwords; permanent ones need demo or a justification."""
    if not temporary and account_type != "demo" and not (justification or "").strip():
        raise UsageError("a permanent (non-temporary) password is allowed for demo accounts, or with "
                         "--justification TEXT explaining why this account needs one")


class Admin:
    """Operations on realm 'research'. Every mutation runs under the journal lock and is journaled."""

    def __init__(self, admin=None, journal=None, operator=None):
        self.admin = admin if admin is not None else kc.Admin.service()
        self.journal = journal if journal is not None else jn.Journal(kc.state_dir())
        self.actor = {"kind": "operator", "name": operator or default_operator()}
        self.via = {"tool": "research-admin", "client_id": getattr(self.admin, "client_id", "?"),
                    "os_user": pwd.getpwuid(os.getuid()).pw_name, "host": socket.gethostname()}
        self._apps = None
        self._idps = {}

    # ------------------------------------------------------------------ Keycloak access
    def call(self, method, path, body=None, expect=(200, 201, 204)):
        try:
            status, headers, data = self.admin.call(method, f"{R}/{path}", body, expect=None)
        except kc.HTTPError as exc:  # token request failed
            if exc.status in (400, 401):
                raise EnvError("the research-admin credentials were rejected; run 'identity/bin/ri-identity "
                               "configure' (or 'admin-client rotate' after a suspected leak)") from None
            raise EnvError(f"cannot obtain an admin token: {exc}") from None
        except (urllib.error.URLError, ConnectionError, TimeoutError, socket.timeout) as exc:
            raise EnvError(f"identity service unreachable ({exc}); check 'identity/bin/ri-identity status'") from None
        except kc.ConfigError as exc:
            raise EnvError(str(exc)) from None
        if status == 403:
            raise EnvError(f"{method} {path}: forbidden for the least-privilege research-admin client")
        if status == 401:
            raise EnvError("admin token rejected (401); run 'identity/bin/ri-identity configure'")
        if expect and status not in expect:
            raise KeycloakError(status, data, f"{method} {path}")
        return status, headers, data

    def get(self, path):
        return self.call("GET", path)[2]

    def applications(self) -> dict[str, str]:
        """Applications are the clients that define both client roles 'user' and 'admin'."""
        if self._apps is None:
            self._apps = {}
            for c in self.get("clients?max=1000"):
                names = {r["name"] for r in self.get(f"clients/{c['id']}/roles")}
                if {"user", "admin"} <= names:
                    self._apps[c["clientId"]] = c["id"]
        return self._apps

    def app_id(self, app: str) -> str:
        apps = self.applications()
        if app not in apps:
            raise NotFound(f"unknown application '{app}'; known applications: {', '.join(sorted(apps)) or 'none'}")
        return apps[app]

    def user(self, user_id: str) -> dict:
        return self.get(f"users/{user_id}")

    def find_username(self, username: str):
        users = [u for u in self.get(f"users?username={q(username)}&exact=true&briefRepresentation=false")
                 if u["username"] == username]
        return users[0] if users else None

    def users_with_pid(self, pid: str) -> list:
        found = self.get(f"users?q={q('principal_id:' + pid)}&exact=true&briefRepresentation=false&max=100")
        return [u for u in found if u.get("attributes", {}).get("principal_id") == [pid]]

    def users_with_link(self, alias: str, subject: str) -> list:
        found = self.get(f"users?idpAlias={q(alias)}&idpUserId={q(subject)}&briefRepresentation=false&max=100")
        out = []
        for u in found:  # confirm exactly: the search is not documented as exact
            if any(l["identityProvider"] == alias and l["userId"] == subject
                   for l in self.get(f"users/{u['id']}/federated-identity")):
                out.append(u)
        return out

    def all_users(self) -> list:
        out, first = [], 0
        while True:
            page = self.get(f"users?first={first}&max=200&briefRepresentation=false")
            out.extend(page)
            if len(page) < 200:
                return out
            first += 200

    def roles_of(self, user_id: str) -> dict[str, list]:
        out = {}
        for app, cid in sorted(self.applications().items()):
            names = sorted(r["name"] for r in self.get(f"users/{user_id}/role-mappings/clients/{cid}"))
            if names:
                out[app] = names
        return out

    def idp(self, alias: str) -> dict:
        if alias not in self._idps:
            status, _, data = self.call("GET", f"identity-provider/instances/{q(alias)}", expect=None)
            if status == 404:
                raise NotFound(f"identity provider '{alias}' is not configured in realm '{R}' "
                               "(identity providers are configured by maintenance, not by research-admin)")
            if status != 200:
                raise KeycloakError(status, data, f"identity provider {alias}")
            self._idps[alias] = data
        return self._idps[alias]

    def resolve(self, ref: str) -> dict:
        """'pid:<32 hex>' or a username -> full Keycloak user."""
        if ref.startswith("pid:"):
            pid = ref[4:]
            if not PRINCIPAL_ID.match(pid):
                raise UsageError(f"'{ref}': a principal id is 32 lowercase hexadecimal characters")
            users = self.users_with_pid(pid)
            if len(users) > 1:
                raise Conflict(f"principal_id {pid} is assigned to {len(users)} users "
                               f"({', '.join(u['username'] for u in users)}); run research-admin verify")
            if not users:
                raise NotFound(f"no account with principal_id {pid}")
            return users[0]
        if not USERNAME.match(ref):
            raise UsageError(f"'{ref}' is neither a valid username (D-07) nor pid:<principal_id>")
        user = self.find_username(ref)
        if not user:
            raise NotFound(f"no account with username '{ref}'")
        return user

    # ------------------------------------------------------------------ journaled operation
    @staticmethod
    def target_of(user: dict | None, ref: str | None = None) -> dict:
        if not user:
            return {"ref": ref} if ref else {}
        t = {"keycloak_id": user["id"], "username": user["username"]}
        pid = pid_of_attrs(user.get("attributes", {}))
        if pid:
            t["principal_id"] = pid
        return t

    def run(self, operation, target, detail, fn, parent_op=None):
        """intent -> fn(op_id) -> result. fn returns (outcome, result_detail, events)."""
        op_id = jn.new_id("op")
        common = dict(op_id=op_id, operation=operation, actor=self.actor, via=self.via, parent_op=parent_op)
        self.journal.intent(target=target, detail=detail, **common)
        try:
            outcome, rdetail, events = fn(op_id)
        except AdminError as exc:
            outcome = "partial" if isinstance(exc, Partial) else (
                "refused" if isinstance(exc, (Conflict, NotFound, UsageError)) else "failed")
            self.journal.result(target=target, outcome=outcome, detail=exc.detail,
                                error={"code": exc.code, "message": exc.message[:500]}, **common)
            raise
        except Exception as exc:  # noqa: BLE001
            self.journal.result(target=target, outcome="failed",
                                error={"code": "internal", "message": f"{type(exc).__name__}: {exc}"[:500]}, **common)
            raise
        for ev in events:
            try:
                self.journal.emit(ev)
            except Exception as exc:  # noqa: BLE001
                self.journal.result(target=target, outcome="partial", detail=dict(rdetail, outbox="failed"),
                                    error={"code": "outbox", "message": str(exc)[:500]}, **common)
                raise Partial(f"{operation} done in Keycloak, but the outbox event could not be written: {exc}; "
                              "re-run the command") from None
        rdetail = dict(rdetail, events=[e["event_id"] for e in events]) if events else rdetail
        self.journal.result(target=target, outcome=outcome, detail=rdetail, **common)
        return {"op_id": op_id, "outcome": outcome, **rdetail}

    def refuse(self, operation, target, exc: AdminError):
        """Journal a refusal detected before any change (intent + refused result)."""
        def fail(_):
            raise exc
        self.run(operation, target, {}, fail)

    def event(self, etype, pid, detail):
        return {"event_id": jn.new_id("e"), "type": etype, "occurred_at": jn.now(), "source": "identity",
                "actor": self.actor, "principals": [pid], "detail": detail}

    def locked_target(self, operation, ref):
        """Resolve under the lock; a failed resolution is journaled as refused."""
        try:
            return self.resolve(ref)
        except (NotFound, Conflict) as exc:
            self.refuse(operation, {"ref": ref}, exc)
            raise

    def check_pid_unchanged(self, user_id, pid):
        now_pid = self.user(user_id).get("attributes", {}).get("principal_id")
        if now_pid != [pid]:
            raise Partial(f"principal_id of {user_id} is now {now_pid}, expected [{pid}]: changed outside "
                          "research-admin; run research-admin verify")

    # ------------------------------------------------------------------ create
    def create(self, username, kind, *, principal_id=None, email=None, first_name=None, last_name=None,
               password=None, temporary=True, justification=None, grants=(), enabled=True):
        if not USERNAME.match(username or ""):
            raise UsageError(f"username '{username}' must match ^[a-z][a-z0-9._-]{{1,31}}$ (D-07)")
        if kind not in KINDS:
            raise UsageError(f"account type must be one of {', '.join(KINDS)}")
        account_type = KINDS[kind]
        if principal_id is not None and not PRINCIPAL_ID.match(principal_id):
            raise UsageError("--principal-id must be 32 lowercase hexadecimal characters")
        if password is not None:
            check_password_rule(account_type, temporary, justification)
        with self.journal.locked():
            for app in grants:
                try:
                    self.app_id(app)
                except NotFound as exc:
                    self.refuse("principal.create", {"username": username}, exc)
                    raise
            existing = self.find_username(username)
            if existing:
                exc = Conflict(f"username '{username}' is already used by principal "
                               f"{self.target_of(existing).get('principal_id', '?')}; choose another username")
                self.refuse("principal.create", {"username": username}, exc)
                raise exc
            if principal_id is not None:
                holders = self.users_with_pid(principal_id)
                if holders:
                    exc = Conflict(f"principal_id {principal_id} is already assigned to '{holders[0]['username']}'; "
                                   "principal identifiers are never reused")
                    self.refuse("principal.create", {"username": username, "principal_id": principal_id}, exc)
                    raise exc
                pid, source = principal_id, "supplied"
            else:
                for _ in range(5):
                    pid = new_principal_id()
                    if not self.users_with_pid(pid):
                        break
                else:
                    raise AdminError("could not draw an unused principal_id (CSPRNG failure?)")
                source = "generated"
            credential = "none" if password is None else ("temporary" if temporary else "permanent")
            detail = {"account_type": account_type, "created_as": kind, "principal_id_source": source,
                      "initial_credential": credential, "enabled": enabled, "email_set": bool(email),
                      "grants": list(grants)}
            if justification:
                detail["justification"] = justification[:500]
            target = {"username": username, "principal_id": pid}

            def do(op_id):
                rep = {"username": username, "enabled": enabled, "emailVerified": False,
                       "attributes": {"principal_id": [pid], "account_type": [account_type]}}
                for key, val in (("email", email), ("firstName", first_name), ("lastName", last_name)):
                    if val:
                        rep[key] = val
                if password is not None:
                    rep["credentials"] = [{"type": "password", "value": password, "temporary": temporary}]
                status, headers, data = self.call("POST", "users", rep, expect=None)
                if status == 409:
                    raise Conflict(f"Keycloak refused '{username}': {kc_message(data)} (created concurrently?)")
                if status == 400:
                    raise Conflict(f"Keycloak refused the account: {kc_message(data)}")
                if status != 201:
                    raise KeycloakError(status, data, "create user")
                user_id = headers["Location"].rsplit("/", 1)[1]
                # Concurrency guard: another path may have assigned the same id meanwhile.
                holders = self.users_with_pid(pid)
                if [u["id"] for u in holders] != [user_id]:
                    self.call("DELETE", f"users/{user_id}", expect=(204, 404))
                    raise Conflict(f"principal_id {pid} appeared on another account during creation "
                                   f"({[u['username'] for u in holders if u['id'] != user_id]}); the new account "
                                   "was removed again (never used)", detail={"rolled_back": user_id})
                return "succeeded", {"keycloak_id": user_id, "created_as": kind, "account_type": account_type}, []

            res = self.run("principal.create", target, detail, do)
            user = self.user(res["keycloak_id"])
            res.update(principal_id=pid, username=username, account_type=account_type, created_as=kind,
                       initial_credential=credential, grants={})
            failed = []
            for app in grants:
                try:
                    res["grants"][app] = self.grant(user, app, parent_op=res["op_id"])["roles_after"]
                except AdminError as exc:
                    failed.append(f"{app}: {exc.message}")
            if failed:
                raise Partial(f"account '{username}' (principal_id {pid}) was created, but granting failed: "
                              f"{'; '.join(failed)}. Re-run: research-admin grant {username} APP",
                              detail=res)
            return res

    # ------------------------------------------------------------------ username
    def set_username(self, ref, new):
        if not USERNAME.match(new or ""):
            raise UsageError(f"new username '{new}' must match ^[a-z][a-z0-9._-]{{1,31}}$ (D-07)")
        with self.journal.locked():
            user = self.locked_target("principal.rename", ref)
            target = self.target_of(user)
            if user["username"] == new:
                return self.run("principal.rename", target, {"old_username": new, "new_username": new},
                                lambda _: ("no_change", {}, []))
            other = self.find_username(new)
            if other:
                exc = Conflict(f"username '{new}' is already used by principal "
                               f"{self.target_of(other).get('principal_id', '?')}")
                self.refuse("principal.rename", target, exc)
                raise exc

            def do(_):
                status, _, data = self.call("PUT", f"users/{user['id']}", {"username": new}, expect=None)
                if status in (400, 409):
                    raise Conflict(f"Keycloak refused the username: {kc_message(data)}")
                if status != 204:
                    raise KeycloakError(status, data, "rename")
                after = self.user(user["id"])
                if after["username"] != new:
                    raise Partial(f"rename not applied (username is '{after['username']}')")
                self.check_pid_unchanged(user["id"], target["principal_id"])
                return "succeeded", {"old_username": user["username"], "new_username": new}, []

            return self.run("principal.rename", target, {"old_username": user["username"], "new_username": new}, do)

    # ------------------------------------------------------------------ password
    def reset_password(self, ref, password, *, temporary=True, justification=None, logout=False):
        with self.journal.locked():
            user = self.locked_target("principal.password_reset", ref)
            account_type = user.get("attributes", {}).get("account_type", ["research"])[0]
            check_password_rule(account_type, temporary, justification)
            detail = {"credential_type": "temporary" if temporary else "permanent", "logout": logout}
            if justification:
                detail["justification"] = justification[:500]

            def do(_):
                status, _, data = self.call("PUT", f"users/{user['id']}/reset-password",
                                            {"type": "password", "value": password, "temporary": temporary},
                                            expect=None)
                if status == 400:
                    raise Conflict(f"password rejected by the realm policy: {kc_message(data)}")
                if status != 204:
                    raise KeycloakError(status, data, "reset password")
                out = {"credential_type": detail["credential_type"]}
                if logout:
                    try:
                        self.call("POST", f"users/{user['id']}/logout")
                    except AdminError as exc:
                        raise Partial(f"password reset, but sessions were not terminated: {exc.message}",
                                      detail=out) from None
                    out["sessions_terminated"] = True
                return "succeeded", out, []

            return self.run("principal.password_reset", self.target_of(user), detail, do)

    def unlock(self, ref):
        with self.journal.locked():
            user = self.locked_target("principal.unlock", ref)

            def do(_):
                before = self.get(f"attack-detection/brute-force/users/{user['id']}")
                self.call("DELETE", f"attack-detection/brute-force/users/{user['id']}")
                return ("succeeded" if before.get("numFailures") or before.get("disabled") else "no_change",
                        {"failures_cleared": before.get("numFailures", 0), "was_locked": bool(before.get("disabled"))},
                        [])

            return self.run("principal.unlock", self.target_of(user), {}, do)

    # ------------------------------------------------------------------ status
    def disable(self, ref, reason):
        if not (reason or "").strip():
            raise UsageError("--reason is required to disable an account")
        with self.journal.locked():
            user = self.locked_target("principal.disable", ref)
            target = self.target_of(user)

            def do(_):
                sessions = self.get(f"users/{user['id']}/sessions")
                done = {"reason": reason[:500], "was_enabled": user["enabled"], "sessions_before": len(sessions)}
                if user["enabled"]:
                    self.call("PUT", f"users/{user['id']}", {"enabled": False})
                    done["disabled"] = True
                try:
                    self.call("POST", f"users/{user['id']}/logout")
                    left = self.get(f"users/{user['id']}/sessions")
                    if left:
                        raise Partial(f"{len(left)} session(s) remain after logout")
                    if self.user(user["id"])["enabled"]:
                        raise Partial("account still enabled after disable")
                    self.check_pid_unchanged(user["id"], target["principal_id"])
                except AdminError as exc:
                    raise Partial(f"account disable incomplete: {exc.message}; re-run research-admin disable",
                                  detail=done) from None
                done["sessions_terminated"] = len(sessions)
                ev = self.event("principal.disabled", target["principal_id"],
                                {"username": user["username"], "reason": reason[:500]})
                return ("succeeded" if user["enabled"] else "no_change"), done, [ev]

            return self.run("principal.disable", target, {"reason": reason[:500]}, do)

    def enable(self, ref, reason=None):
        with self.journal.locked():
            user = self.locked_target("principal.enable", ref)
            target = self.target_of(user)
            detail = {"reason": reason[:500]} if reason else {}

            def do(_):
                if user["enabled"]:
                    return "no_change", {"was_enabled": True}, []
                self.call("PUT", f"users/{user['id']}", {"enabled": True})
                if not self.user(user["id"])["enabled"]:
                    raise Partial("account still disabled after enable")
                self.check_pid_unchanged(user["id"], target["principal_id"])
                ev = self.event("principal.enabled", target["principal_id"], {"username": user["username"]})
                return "succeeded", {"was_enabled": False}, [ev]

            return self.run("principal.enable", target, detail, do)

    # ------------------------------------------------------------------ application access
    def grant(self, ref_or_user, app, *, admin=False, parent_op=None):
        role = "admin" if admin else "user"
        with self.journal.locked():
            user = ref_or_user if isinstance(ref_or_user, dict) else self.locked_target(
                "application_access.grant", ref_or_user)
            target = self.target_of(user)
            try:
                cid = self.app_id(app)
            except NotFound as exc:
                self.refuse("application_access.grant", target, exc)
                raise
            before = sorted(r["name"] for r in self.get(f"users/{user['id']}/role-mappings/clients/{cid}"))
            detail = {"application": app, "role": role}
            if admin and "user" not in before:
                exc = Conflict(f"'{user['username']}' does not have '{app}' access; grant it first "
                               f"(research-admin grant {user['username']} {app}); the admin role is only "
                               "meaningful together with the user role")
                self.refuse("application_access.grant", target, exc)

            def do(_):
                if role in before:
                    return "no_change", {"application": app, "roles_before": before, "roles_after": before}, []
                rep = self.get(f"clients/{cid}/roles/{role}")
                self.call("POST", f"users/{user['id']}/role-mappings/clients/{cid}", [rep])
                after = sorted(r["name"] for r in self.get(f"users/{user['id']}/role-mappings/clients/{cid}"))
                if role not in after:
                    raise Partial(f"role {app}.{role} not present after granting")
                ev = self.event("application_access.changed", target["principal_id"],
                                {"application": app, "roles": after, "change": f"granted {role}"})
                return "succeeded", {"application": app, "roles_before": before, "roles_after": after}, [ev]

            return self.run("application_access.grant", target, detail, do, parent_op=parent_op)

    def revoke(self, ref, app, *, admin_only=False):
        with self.journal.locked():
            user = self.locked_target("application_access.revoke", ref)
            target = self.target_of(user)
            try:
                cid = self.app_id(app)
            except NotFound as exc:
                self.refuse("application_access.revoke", target, exc)
                raise
            detail = {"application": app, "role": "admin" if admin_only else "all"}

            def do(_):
                before = self.get(f"users/{user['id']}/role-mappings/clients/{cid}")
                names = sorted(r["name"] for r in before)
                drop = [r for r in before if r["name"] == "admin" or (not admin_only and r["name"] == "user")]
                if not drop:
                    return "no_change", {"application": app, "roles_before": names, "roles_after": names}, []
                self.call("DELETE", f"users/{user['id']}/role-mappings/clients/{cid}", drop)
                after = sorted(r["name"] for r in self.get(f"users/{user['id']}/role-mappings/clients/{cid}"))
                if any(r["name"] in after for r in drop):
                    raise Partial(f"roles {[r['name'] for r in drop]} still present after revoking")
                ev = self.event("application_access.changed", target["principal_id"],
                                {"application": app, "roles": after,
                                 "change": f"revoked {', '.join(r['name'] for r in drop)}"})
                return "succeeded", {"application": app, "roles_before": names, "roles_after": after}, [ev]

            return self.run("application_access.revoke", target, detail, do)

    # ------------------------------------------------------------------ external identities
    def link(self, ref, provider, subject, subject_attribute):
        if not PROVIDER_ALIAS.match(provider or ""):
            raise UsageError("--provider must match ^[a-z][a-z0-9-]{1,63}$")
        if not subject or len(subject) > 512 or subject != subject.strip():
            raise UsageError("--subject must be 1-512 characters without surrounding whitespace")
        if not subject_attribute or len(subject_attribute) > 128:
            raise UsageError("--subject-attribute is required (e.g. 'sub', or the SAML subject-id attribute)")
        with self.journal.locked():
            user = self.locked_target("identity_link.link", ref)
            target = self.target_of(user)
            detail = {"provider_alias": provider, "subject": subject, "subject_attribute": subject_attribute,
                      "method": "admin_preregistered"}
            try:
                idp = self.idp(provider)
            except NotFound as exc:
                self.refuse("identity_link.link", target, exc)
                raise
            detail["issuer"] = idp.get("config", {}).get("issuer", "")
            holders = self.users_with_link(provider, subject)
            mine = self.get(f"users/{user['id']}/federated-identity")
            if any(h["id"] == user["id"] for h in holders):
                return self.run("identity_link.link", target, detail, lambda _: ("no_change", detail, []))
            if holders:
                exc = Conflict(f"external identity ({provider}, {subject}) is already linked to principal "
                               f"{self.target_of(holders[0]).get('principal_id', '?')} ('{holders[0]['username']}'); "
                               "one external identity links to at most one principal")
                self.refuse("identity_link.link", target, exc)
                raise exc
            if any(l["identityProvider"] == provider for l in mine):
                exc = Conflict(f"'{user['username']}' already has a different {provider} identity; "
                               f"unlink it first (research-admin unlink {user['username']} --provider {provider})")
                self.refuse("identity_link.link", target, exc)
                raise exc

            def do(_):
                status, _, data = self.call("POST", f"users/{user['id']}/federated-identity/{q(provider)}",
                                            {"identityProvider": provider, "userId": subject, "userName": subject},
                                            expect=None)
                if status == 409:
                    raise Conflict(f"Keycloak refused the link: {kc_message(data)}")
                if status not in (200, 201, 204):
                    raise KeycloakError(status, data, "link")
                now_holders = [h["id"] for h in self.users_with_link(provider, subject)]
                if now_holders != [user["id"]]:
                    self.call("DELETE", f"users/{user['id']}/federated-identity/{q(provider)}", expect=(204, 404))
                    raise Conflict("the external identity was linked to another principal concurrently; "
                                   "this link was removed again", detail={"rolled_back": True})
                self.check_pid_unchanged(user["id"], target["principal_id"])
                return "succeeded", detail, []

            return self.run("identity_link.link", target, detail, do)

    def unlink(self, ref, provider):
        with self.journal.locked():
            user = self.locked_target("identity_link.unlink", ref)
            target = self.target_of(user)
            links = [l for l in self.get(f"users/{user['id']}/federated-identity") if l["identityProvider"] == provider]
            detail = {"provider_alias": provider}
            if not links:
                return self.run("identity_link.unlink", target, detail, lambda _: ("no_change", detail, []))
            detail["subject"] = links[0]["userId"]

            def do(_):
                self.call("DELETE", f"users/{user['id']}/federated-identity/{q(provider)}")
                if any(l["identityProvider"] == provider for l in self.get(f"users/{user['id']}/federated-identity")):
                    raise Partial("link still present after unlinking")
                self.check_pid_unchanged(user["id"], target["principal_id"])
                return "succeeded", detail, []

            return self.run("identity_link.unlink", target, detail, do)

    def adopt(self, ref, reason):
        """Reconciliation: record an account created outside research-admin (e.g. before RI-1b, or in
        the console during an emergency) after checking its principal_id. The recorded id becomes the
        baseline against which verify detects later changes. Nothing in Keycloak is modified."""
        if not (reason or "").strip():
            raise UsageError("--reason is required")
        with self.journal.locked():
            user = self.locked_target("principal.adopt", ref)
            target = self.target_of(user)
            attrs = user.get("attributes", {})
            pids = attrs.get("principal_id", [])
            if len(pids) != 1 or not PRINCIPAL_ID.match(pids[0] or ""):
                exc = Conflict(f"'{user['username']}' has no valid principal_id ({pids}); it cannot be adopted. "
                               "Assigning one to an existing account is a maintenance decision, not a CLI operation")
                self.refuse("principal.adopt", target, exc)
            holders = self.users_with_pid(pids[0])
            if len(holders) != 1:
                exc = Conflict(f"principal_id {pids[0]} is held by {[u['username'] for u in holders]}")
                self.refuse("principal.adopt", target, exc)
            known = [r for r in self.history().get(pids[0], [])
                     if r["operation"] in ("principal.create", "principal.adopt") and r["outcome"] == "succeeded"]
            if known:
                return self.run("principal.adopt", target, {"reason": reason[:500]},
                                lambda _: ("no_change", {"keycloak_id": user["id"], "already": known[0]["operation"]}, []))
            detail = {"reason": reason[:500], "keycloak_id": user["id"],
                      "account_type": attrs.get("account_type", [None])[0],
                      "keycloak_created_at": iso_ms(user["createdTimestamp"])}
            return self.run("principal.adopt", target, {"reason": reason[:500]}, lambda _: ("succeeded", detail, []))

    def delete_test_account(self, ref):
        """Acceptance-test cleanup only (not a CLI command): principals are never deleted."""
        with self.journal.locked():
            user = self.resolve(ref)
            if not user["username"].startswith("t-"):
                raise UsageError("only temporary acceptance-test accounts (t-*) may be deleted")

            def do(_):
                self.call("DELETE", f"users/{user['id']}", expect=(204, 404))
                return "succeeded", {"reason": "acceptance-test cleanup"}, []

            return self.run("principal.test_cleanup_delete", self.target_of(user), {}, do)

    # ------------------------------------------------------------------ read model
    def history(self) -> dict[str, list]:
        """principal_id -> journal result records, in order."""
        out: dict[str, list] = {}
        for rec in self.journal.records():
            pid = rec.get("target", {}).get("principal_id")
            if rec["phase"] == "result" and pid:
                out.setdefault(pid, []).append(rec)
        return out

    @staticmethod
    def _latest(hist, operations, outcomes=("succeeded", "no_change", "partial"), pred=lambda r: True):
        for rec in reversed(hist):
            if rec["operation"] in operations and rec["outcome"] in outcomes and pred(rec):
                return rec
        return None

    @staticmethod
    def _since(hist, operations, reset, pred=lambda r: True):
        """The first record of `operations` after the last `reset` record (e.g. the first disable
        after the last enable), so that re-running a command never moves the original time."""
        start = 0
        for i, rec in enumerate(hist):
            if reset(rec):
                start = i + 1
        for rec in hist[start:]:
            if rec["operation"] in operations and rec["outcome"] in ("succeeded", "no_change", "partial") and pred(rec):
                return rec
        return None

    def principal_doc(self, user, hist, warnings) -> dict:
        attrs = user.get("attributes", {})
        pid = pid_of_attrs(attrs)
        created = iso_ms(user["createdTimestamp"])
        doc = {"principal_id": pid, "username": user["username"], "kind": "person",
               "status": "active" if user["enabled"] else "disabled", "created_at": created, "updated_at": created}
        if attrs.get("account_type"):
            doc["account_type"] = attrs["account_type"][0]
        name = " ".join(x for x in (user.get("firstName"), user.get("lastName")) if x)
        if name:
            doc["display_name"] = name
        if user.get("email"):
            doc["email"] = user["email"]
        changed = [r["recorded_at"] for r in hist if r["outcome"] in ("succeeded", "partial")]
        if changed and max(changed) > created:
            doc["updated_at"] = max(changed)
        last = self._latest(hist, ("principal.disable", "principal.enable"))
        if not pid:
            warnings.append("account has no principal_id (created outside research-admin?)")
        if not user["enabled"]:
            first = self._since(hist, ("principal.disable",),
                                lambda r: r["operation"] == "principal.enable" and r["outcome"] == "succeeded")
            if last and last["operation"] == "principal.disable" and first:
                doc["disabled_at"], doc["disabled_by"] = first["recorded_at"], first["actor"]
            else:
                warnings.append("disabled outside research-admin: no disable record (disabled_at unknown); "
                                f"record it with: research-admin disable {user['username']} --reason TEXT")
        elif last and last["operation"] == "principal.disable":
            warnings.append("journal says disabled but the account is enabled (changed outside research-admin)")
        return doc

    def access_docs(self, user, pid, roles, hist, warnings) -> list:
        out = []
        for app, names in sorted(roles.items()):
            if "user" not in names:
                warnings.append(f"{app}: holds {names} without 'user' (grants nothing; revoke or grant user)")
                continue
            doc = {"principal_id": pid, "application": app, "roles": names}
            rec = self._since(hist, ("application_access.grant",),
                              lambda r, app=app: (r["operation"] == "application_access.revoke"
                                                  and r["outcome"] == "succeeded"
                                                  and r["detail"].get("application") == app
                                                  and "user" not in r["detail"].get("roles_after", ["user"])),
                              pred=lambda r, app=app: r["detail"].get("application") == app)
            if rec:
                doc["granted_at"], doc["granted_by"] = rec["recorded_at"], rec["actor"]
            else:
                warnings.append(f"{app}: access granted outside research-admin (granted_at unknown); "
                                f"record it with: research-admin grant {user['username']} {app}")
            out.append(doc)
        return out

    def link_docs(self, user, pid, hist, created_rec, warnings) -> list:
        out = []
        creds = self.get(f"users/{user['id']}/credentials")
        created_by = created_rec["actor"] if created_rec else {"kind": "operator", "name": "unrecorded"}
        if any(c.get("type") == "password" for c in creds):
            out.append({"principal_id": pid, "kind": "local", "username": user["username"],
                        "method": "local_account", "state": "active",
                        "created_at": iso_ms(user["createdTimestamp"]), "created_by": created_by})
        for link in self.get(f"users/{user['id']}/federated-identity"):
            alias = link["identityProvider"]
            rec = self._latest(hist, ("identity_link.link",), outcomes=("succeeded", "no_change"),
                               pred=lambda r: r["detail"].get("provider_alias") == alias
                               and r["detail"].get("subject") == link["userId"])
            try:
                issuer = self.idp(alias).get("config", {}).get("issuer") or "unknown"
            except NotFound:
                issuer = "unknown (provider removed)"
            doc = {"principal_id": pid, "kind": "external", "provider_alias": alias, "issuer": issuer,
                   "subject": link["userId"], "state": "active",
                   "subject_attribute": rec["detail"]["subject_attribute"] if rec else "unrecorded",
                   "method": rec["detail"].get("method", "admin_preregistered") if rec else "admin_preregistered"}
            if rec:
                doc["created_at"], doc["created_by"] = rec["recorded_at"], rec["actor"]
            else:
                warnings.append(f"external identity {alias} linked outside research-admin (no link record)")
            out.append(doc)
        for rec in hist:
            if rec["operation"] == "identity_link.unlink" and rec["outcome"] == "succeeded":
                linked = self._latest([r for r in hist if r["seq"] < rec["seq"]], ("identity_link.link",),
                                      outcomes=("succeeded",),
                                      pred=lambda r: r["detail"].get("subject") == rec["detail"].get("subject"))
                if linked:
                    out.append({"principal_id": pid, "kind": "external", "provider_alias": linked["detail"]["provider_alias"],
                                "issuer": linked["detail"].get("issuer") or "unknown", "subject": linked["detail"]["subject"],
                                "subject_attribute": linked["detail"]["subject_attribute"],
                                "method": linked["detail"].get("method", "admin_preregistered"), "state": "revoked",
                                "created_at": linked["recorded_at"], "created_by": linked["actor"],
                                "revoked_at": rec["recorded_at"]})
        return out

    def show(self, ref) -> dict:
        user = self.resolve(ref)
        pid = pid_of_attrs(user.get("attributes", {}))
        hist = self.history().get(pid, []) if pid else []
        warnings = []
        created_rec = self._latest(hist, ("principal.create", "principal.adopt"), outcomes=("succeeded",))
        principal = self.principal_doc(user, hist, warnings)
        roles = self.roles_of(user["id"])
        sessions = self.get(f"users/{user['id']}/sessions")
        bf = self.get(f"attack-detection/brute-force/users/{user['id']}")
        return {"principal": principal,
                "application_access": self.access_docs(user, pid, roles, hist, warnings),
                "identity_links": self.link_docs(user, pid, hist, created_rec, warnings),
                "keycloak": {"id": user["id"], "enabled": user["enabled"],
                             "required_actions": user.get("requiredActions", []), "sessions": len(sessions),
                             "session_clients": sorted({c for s in sessions for c in s.get("clients", {}).values()}),
                             "locked_out": bool(bf.get("disabled")), "failed_logins": bf.get("numFailures", 0)},
                "created_as": created_rec["detail"].get("created_as") if created_rec else None,
                "warnings": warnings}

    def list(self, *, account_type=None, status=None, app=None) -> list:
        hist = self.history()
        members = {}
        for a, cid in self.applications().items():
            for role in ("user", "admin"):
                for u in self.get(f"clients/{cid}/roles/{role}/users?max=10000"):
                    members.setdefault(u["id"], {}).setdefault(a, []).append(role)
        out = []
        for user in sorted(self.all_users(), key=lambda u: u["username"]):
            pid = pid_of_attrs(user.get("attributes", {}))
            warnings = []
            doc = self.principal_doc(user, hist.get(pid, []), warnings)
            apps = {a: sorted(r) for a, r in sorted(members.get(user["id"], {}).items())}
            if account_type and doc.get("account_type") != account_type:
                continue
            if status and doc["status"] != status:
                continue
            if app and "user" not in apps.get(app, []):
                continue
            out.append({"principal": doc, "applications": apps, "warnings": warnings})
        return out

    # ------------------------------------------------------------------ verify
    def verify(self) -> dict:
        problems = []

        def problem(code, message, **kw):
            problems.append(dict({"code": code, "message": message}, **kw))

        for p in self.journal.check_chain():
            problem("journal_integrity", p)
        ops = self.journal.operations()
        for op_id, o in ops.items():
            if o["intent"] and not o["result"]:
                i = o["intent"]
                problem("interrupted_operation", f"{i['operation']} started {i['recorded_at']} by {i['actor']['name']} "
                        "has no result: check the account and re-run the command", op_id=op_id, target=i["target"])
            if o["result"] and o["result"]["outcome"] == "partial":
                later = [x for x in ops.values() if x["result"] and x["result"]["seq"] > o["result"]["seq"]
                         and x["result"]["operation"] == o["result"]["operation"]
                         and x["result"]["target"].get("principal_id") == o["result"]["target"].get("principal_id")
                         and x["result"]["outcome"] in ("succeeded", "no_change")]
                if not later:
                    problem("partial_operation", f"{o['result']['operation']} was only partly completed "
                            f"({o['result'].get('error', {}).get('message', '')}); re-run it", op_id=op_id,
                            target=o["result"]["target"])
        hist = self.history()
        users = self.all_users()
        by_pid: dict[str, list] = {}
        by_id = {u["id"]: u for u in users}
        for u in users:
            attrs = u.get("attributes", {})
            pids = attrs.get("principal_id", [])
            if len(pids) != 1 or not PRINCIPAL_ID.match(pids[0] or ""):
                problem("invalid_principal_id", f"'{u['username']}' has principal_id {pids}", username=u["username"])
                continue
            by_pid.setdefault(pids[0], []).append(u)
            if attrs.get("account_type", [None])[0] not in ("research", "demo", "administrative"):
                problem("invalid_account_type", f"'{u['username']}' has account_type {attrs.get('account_type')}",
                        username=u["username"])
        for pid, us in by_pid.items():
            if len(us) > 1:
                problem("duplicate_principal_id", f"principal_id {pid} is held by {[u['username'] for u in us]}",
                        principal_id=pid)
        created_ids = {}
        for rec in self.journal.records():
            if rec["phase"] != "result" or rec["outcome"] not in ("succeeded", "partial"):
                continue
            t = rec.get("target", {})
            if rec["operation"] in ("principal.create", "principal.adopt") and rec["detail"].get("keycloak_id"):
                created_ids[rec["detail"]["keycloak_id"]] = t.get("principal_id")
            if rec["operation"] == "principal.test_cleanup_delete":
                created_ids.pop(t.get("keycloak_id"), None)
        for kid, pid in created_ids.items():
            u = by_id.get(kid)
            if u is None:
                problem("account_missing", f"account {kid} (principal_id {pid}) created by research-admin no longer "
                        "exists (deleted outside research-admin; principals are never deleted)", principal_id=pid)
            elif u.get("attributes", {}).get("principal_id") != [pid]:
                problem("principal_id_changed", f"'{u['username']}' was created with principal_id {pid} but now has "
                        f"{u.get('attributes', {}).get('principal_id')}: changed outside research-admin",
                        principal_id=pid, username=u["username"])
        for u in users:
            if u["id"] not in created_ids:
                problem("unrecorded_account", f"'{u['username']}' was not created by research-admin (no journal "
                        f"record); after checking it: research-admin adopt {u['username']} --reason TEXT",
                        username=u["username"])
        for pid, us in by_pid.items():
            if len(us) != 1:
                continue
            u = us[0]
            h = hist.get(pid, [])
            warnings = []
            self.principal_doc(u, h, warnings)
            self.access_docs(u, pid, self.roles_of(u["id"]), h, warnings)
            for link in self.get(f"users/{u['id']}/federated-identity"):
                if not self._latest(h, ("identity_link.link",), outcomes=("succeeded", "no_change"),
                                    pred=lambda r, link=link: r["detail"].get("subject") == link["userId"]):
                    warnings.append(f"external identity {link['identityProvider']} linked outside research-admin")
                holders = self.users_with_link(link["identityProvider"], link["userId"])
                if len(holders) > 1:
                    problem("duplicate_external_identity", f"({link['identityProvider']}, {link['userId']}) is linked "
                            f"to {sorted(x['username'] for x in holders)}", principal_id=pid)
            for w in warnings:
                problem("unrecorded_change", f"'{u['username']}': {w}", principal_id=pid, username=u["username"])
        seen = set()
        problems = [p for p in problems if not (json.dumps(p, sort_keys=True) in seen
                                                 or seen.add(json.dumps(p, sort_keys=True)))]
        return {"consistent": not problems, "accounts": len(users), "journal_records": len(self.journal.records()),
                "problems": problems}


class KeycloakError(AdminError):
    exit_code, code = EXIT_ERROR, "keycloak"

    def __init__(self, status, data, what):
        super().__init__(f"{what}: Keycloak answered HTTP {status}: {kc_message(data)}")
        self.status = status


def kc_message(data) -> str:
    if isinstance(data, dict):
        return data.get("error_description") or data.get("errorMessage") or data.get("error") or json.dumps(data)[:200]
    return str(data)[:200]


# ============================================================================ CLI

def read_password(args, username) -> tuple[str | None, bool]:
    """Returns (password, generated). Never echoes or logs the password."""
    chosen = [x for x in ("password_stdin", "generate_password", "no_password", "password_prompt")
              if getattr(args, x, False)]
    if len(chosen) > 1:
        raise UsageError("choose one of --password-prompt, --password-stdin, --generate-password, --no-password")
    mode = chosen[0] if chosen else ("password_prompt" if sys.stdin.isatty() else None)
    if mode is None:
        raise UsageError("no terminal for a password prompt: use --password-stdin, --generate-password or --no-password")
    if mode == "no_password":
        return None, False
    if mode == "generate_password":
        pw = generate_password()
        while username in pw:
            pw = generate_password()
        return pw, True
    if mode == "password_stdin":
        pw = sys.stdin.readline().rstrip("\n")
        if not pw:
            raise UsageError("--password-stdin: empty password")
        return pw, False
    pw = getpass.getpass(f"Password for {username}: ")
    if pw != getpass.getpass("Repeat password: "):
        raise UsageError("the passwords do not match")
    if not pw:
        raise UsageError("empty password")
    return pw, False


def add_password_options(p, *, allow_none):
    g = p.add_argument_group("password (default: interactive prompt, temporary)")
    g.add_argument("--password-prompt", action="store_true", help="read the password from the terminal (twice)")
    g.add_argument("--password-stdin", action="store_true", help="read one line from standard input")
    g.add_argument("--generate-password", action="store_true",
                   help="generate a random password and print it ONCE (never stored or journaled)")
    if allow_none:
        g.add_argument("--no-password", action="store_true", help="create without a credential (cannot log in yet)")
    g.add_argument("--permanent-password", action="store_true",
                   help="do not require a change at first login (demo accounts, or with --justification)")
    g.add_argument("--justification", help="why a non-demo account gets a permanent password (journaled)")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="research-admin", formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Account administration for the research identity service (realm 'research').",
        epilog="ACCOUNT is a username or pid:<principal_id>.\n\n" + __doc__.split("Exit status:", 1)[1].join(
            ["Exit status:", ""]) + "\nRunbook: identity/README.md")
    ap.add_argument("--json", action="store_true", help="machine-readable output (contract documents)")
    ap.add_argument("--operator", help="name of the responsible administrator (default: $RI_ADMIN_OPERATOR, "
                                       "$SUDO_USER or the login name); journaled as the actor")
    sub = ap.add_subparsers(dest="command", required=True, metavar="COMMAND")

    p = sub.add_parser("create", help="create an account (research, external-collaborator, demo, administrative)")
    p.add_argument("username")
    p.add_argument("--type", required=True, choices=sorted(KINDS), dest="kind",
                   help="external-collaborator = research account with local credentials only")
    p.add_argument("--principal-id", help="use this id (migrations only; refused if already assigned)")
    p.add_argument("--email")
    p.add_argument("--first-name")
    p.add_argument("--last-name")
    p.add_argument("--grant", action="append", default=[], metavar="APP",
                   help="grant APP's user role after creation (repeatable)")
    p.add_argument("--disabled", action="store_true", help="create the account disabled")
    add_password_options(p, allow_none=True)

    p = sub.add_parser("list", help="list accounts (no credentials are ever shown)")
    p.add_argument("--type", dest="account_type", choices=("research", "demo", "administrative"))
    p.add_argument("--status", choices=("active", "disabled"))
    p.add_argument("--app", help="only accounts with this application's user role")

    p = sub.add_parser("show", help="one account: principal, application access, identity links, sessions")
    p.add_argument("account")

    p = sub.add_parser("set-username", help="change the login name; principal_id is unchanged")
    p.add_argument("account")
    p.add_argument("new_username")

    p = sub.add_parser("reset-password", help="set a new password (temporary by default)")
    p.add_argument("account")
    add_password_options(p, allow_none=False)
    p.add_argument("--logout", action="store_true", help="also terminate the account's sessions")

    p = sub.add_parser("unlock", help="clear a temporary brute-force lockout")
    p.add_argument("account")

    p = sub.add_parser("disable", help="disable the account and terminate its Keycloak sessions")
    p.add_argument("account")
    p.add_argument("--reason", required=True)

    p = sub.add_parser("enable", help="re-enable a disabled account")
    p.add_argument("account")
    p.add_argument("--reason")

    for name, helptext in (("grant", "grant application access (role user), or --admin"),
                           ("revoke", "revoke application access (user and admin), or --admin only")):
        p = sub.add_parser(name, help=helptext)
        p.add_argument("account")
        p.add_argument("application")
        p.add_argument("--admin", action="store_true",
                       help="the application's admin role only" + (" (requires user)" if name == "grant" else ""))

    p = sub.add_parser("links", help="identity links of an account (local and external)")
    p.add_argument("account")

    p = sub.add_parser("link", help="link an external identity (issuer, subject) to an account (pre-registration)")
    p.add_argument("account")
    p.add_argument("--provider", required=True, help="identity provider alias configured in the realm")
    p.add_argument("--subject", required=True, help="the provider's persistent, non-reassignable subject")
    p.add_argument("--subject-attribute", required=True, help="where the subject comes from (e.g. sub, subject-id)")

    p = sub.add_parser("unlink", help="remove an account's link to an identity provider")
    p.add_argument("account")
    p.add_argument("--provider", required=True)

    p = sub.add_parser("adopt", help="record an account created outside research-admin (reconciliation)")
    p.add_argument("account")
    p.add_argument("--reason", required=True)

    p = sub.add_parser("audit", help="administrative audit records (journal), optionally Keycloak admin events")
    p.add_argument("account", nargs="?")
    p.add_argument("--limit", type=int, default=50)
    p.add_argument("--keycloak-events", action="store_true", help="also Keycloak's admin events for the account")

    sub.add_parser("verify", help="check Keycloak against the journal: ids, duplicates, unrecorded changes")
    sub.add_parser("outbox", help="events written for future consumers (storage, applications)")
    sub.add_parser("applications", help="applications (clients with roles user and admin)")
    return ap


def human(command, result) -> str:
    if command == "list":
        rows = [("USERNAME", "PRINCIPAL_ID", "TYPE", "STATUS", "APPLICATIONS")]
        for item in result["principals"]:
            p = item["principal"]
            apps = " ".join(f"{a}:{'+'.join(r)}" for a, r in item["applications"].items()) or "-"
            rows.append((p["username"], p["principal_id"] or "?", p.get("account_type", "?"), p["status"], apps))
        w = [max(len(r[i]) for r in rows) for i in range(4)]
        lines = ["  ".join(r[i].ljust(w[i]) for i in range(4)) + "  " + r[4] for r in rows]
        lines.append(f"{len(result['principals'])} account(s)")
        if any(i["warnings"] for i in result["principals"]):
            lines.append("warnings present: run research-admin verify")
        return "\n".join(lines)
    if command in ("show", "links"):
        p = result["principal"]
        lines = [f"{p['username']}  principal_id={p['principal_id']}  type={p.get('account_type')}  "
                 f"status={p['status']}" + (f" (since {p['disabled_at']} by {p['disabled_by']['name']})"
                                            if p.get("disabled_at") else "")]
        if command == "show":
            k = result["keycloak"]
            lines += [f"  display name: {p.get('display_name', '-')}   email: {p.get('email', '-')}   "
                      f"created: {p['created_at']}" + (f" as {result['created_as']}" if result["created_as"] else ""),
                      f"  keycloak id: {k['id']}  sessions: {k['sessions']} {k['session_clients'] or ''}  "
                      f"locked out: {k['locked_out']} (failures {k['failed_logins']})  "
                      f"required actions: {', '.join(k['required_actions']) or '-'}"]
            for a in result["application_access"]:
                lines.append(f"  access {a['application']}: {', '.join(a['roles'])}"
                             + (f" (granted {a['granted_at']} by {a['granted_by']['name']})" if "granted_at" in a else ""))
            if not result["application_access"]:
                lines.append("  access: none")
        for link in result["identity_links"]:
            if link["kind"] == "local":
                lines.append(f"  identity local: username {link['username']} (password credential)")
            else:
                lines.append(f"  identity external [{link['state']}]: {link['provider_alias']} issuer={link['issuer']} "
                             f"subject={link['subject']} ({link['subject_attribute']})")
        if not result["identity_links"]:
            lines.append("  identities: none (no password, no external link: cannot log in)")
        lines += [f"  WARNING: {w}" for w in result["warnings"]]
        return "\n".join(lines)
    if command == "audit":
        lines = []
        for r in result["records"]:
            tgt = r.get("target", {})
            who = tgt.get("username") or tgt.get("ref") or "-"
            outcome = r.get("outcome", "(interrupted)" if r.get("interrupted") else "")
            extra = r.get("error", {}).get("message", "") if r.get("error") else ""
            lines.append(f"{r['recorded_at']}  {r['operation']:28} {who:20} {outcome:10} {r['actor']['name']}"
                         + (f"  {extra}" if extra else ""))
        for e in result.get("keycloak_events", []):
            lines.append(f"{e['time']}  keycloak:{e['operationType']:19} {e['resourcePath']}  by {e['auth']}")
        return "\n".join(lines) or "no records"
    if command == "verify":
        lines = [f"{result['accounts']} account(s), {result['journal_records']} journal record(s): "
                 + ("consistent" if result["consistent"] else f"{len(result['problems'])} problem(s)")]
        lines += [f"  {p['code']}: {p['message']}" for p in result["problems"]]
        return "\n".join(lines)
    if command == "outbox":
        return "\n".join(f"{e['occurred_at']}  {e['type']:28} {e['principals'][0]}  {json.dumps(e.get('detail', {}))}"
                         for e in result["events"]) or "no events"
    if command == "applications":
        return "\n".join(result["applications"])
    lines = [f"{command}: {result.get('outcome', 'ok')}"]
    for key in ("username", "principal_id", "account_type", "created_as", "initial_credential", "credential_type",
                "old_username", "new_username", "application", "roles_after", "sessions_terminated",
                "provider_alias", "issuer", "subject", "failures_cleared"):
        if key in result:
            lines.append(f"  {key}: {result[key]}")
    if result.get("grants"):
        lines.append(f"  grants: {result['grants']}")
    if result.get("generated_password"):
        lines.append(f"  generated password (shown once, not stored anywhere): {result['generated_password']}")
    return "\n".join(lines)


def dispatch(args, admin: Admin) -> dict:
    c = args.command
    if c == "create":
        if getattr(args, "no_password", False) and (args.permanent_password or args.justification):
            raise UsageError("--permanent-password/--justification make no sense with --no-password")
        if args.permanent_password:  # check the rule before prompting
            check_password_rule(KINDS.get(args.kind, "research"), False, args.justification)
        pw, generated = read_password(args, args.username)
        res = admin.create(args.username, args.kind, principal_id=args.principal_id, email=args.email,
                           first_name=args.first_name, last_name=args.last_name, password=pw,
                           temporary=not args.permanent_password, justification=args.justification,
                           grants=args.grant, enabled=not args.disabled)
        if generated:
            res["generated_password"] = pw
        return res
    if c == "list":
        return {"principals": admin.list(account_type=args.account_type, status=args.status, app=args.app)}
    if c in ("show", "links"):
        return admin.show(args.account)
    if c == "set-username":
        return admin.set_username(args.account, args.new_username)
    if c == "reset-password":
        user = admin.resolve(args.account)
        if args.permanent_password:
            check_password_rule(user.get("attributes", {}).get("account_type", ["research"])[0], False,
                                args.justification)
        pw, generated = read_password(args, user["username"])
        res = admin.reset_password(args.account, pw, temporary=not args.permanent_password,
                                   justification=args.justification, logout=args.logout)
        if generated:
            res["generated_password"] = pw
        return res
    if c == "unlock":
        return admin.unlock(args.account)
    if c == "adopt":
        return admin.adopt(args.account, args.reason)
    if c == "disable":
        return admin.disable(args.account, args.reason)
    if c == "enable":
        return admin.enable(args.account, args.reason)
    if c == "grant":
        return admin.grant(args.account, args.application, admin=args.admin)
    if c == "revoke":
        return admin.revoke(args.account, args.application, admin_only=args.admin)
    if c == "link":
        return admin.link(args.account, args.provider, args.subject, args.subject_attribute)
    if c == "unlink":
        return admin.unlink(args.account, args.provider)
    if c == "audit":
        recs = []
        pid = None
        if args.account:
            pid = admin.target_of(admin.resolve(args.account)).get("principal_id")
        ops = admin.journal.operations()
        for o in ops.values():
            rec = o["result"] or dict(o["intent"], interrupted=True)
            if pid and rec.get("target", {}).get("principal_id") != pid:
                continue
            recs.append(rec)
        out = {"records": recs[-args.limit:] if args.limit > 0 else recs}
        if args.keycloak_events:
            if not args.account:
                raise UsageError("--keycloak-events needs an ACCOUNT")
            user = admin.resolve(args.account)
            evs = admin.get(f"admin-events?resourcePath={q('users/' + user['id'] + '*')}&max={max(args.limit, 1)}")
            seen, out["keycloak_events"] = set(), []
            for e in sorted(evs, key=lambda e: e["time"]):
                key = (e["time"], e["operationType"], e["resourcePath"])
                if key in seen:
                    continue
                seen.add(key)
                auth = e.get("authDetails", {})
                out["keycloak_events"].append({"time": iso_ms(e["time"]), "operationType": e["operationType"],
                                               "resourcePath": e["resourcePath"],
                                               "auth": f"{auth.get('realmId', '?')}/{auth.get('clientId', '?')}"})
        return out
    if c == "verify":
        return admin.verify()
    if c == "outbox":
        return {"events": admin.journal.events()}
    if c == "applications":
        return {"applications": sorted(admin.applications())}
    raise UsageError(f"unknown command {c}")


def main(argv=None, admin_factory=None) -> int:
    ap = build_parser()
    try:
        args = ap.parse_args(argv)
    except SystemExit as exc:
        return EXIT_USAGE if exc.code not in (0, None) else EXIT_OK
    try:
        admin = admin_factory(args) if admin_factory else Admin(operator=args.operator)
        result = dispatch(args, admin)
    except jn.Busy as exc:
        return fail(args, EnvError(str(exc)))
    except jn.JournalError as exc:
        return fail(args, EnvError(f"audit journal: {exc}"))
    except kc.ConfigError as exc:
        return fail(args, EnvError(f"{exc}; run 'identity/bin/ri-identity configure'"))
    except AdminError as exc:
        return fail(args, exc)
    except KeyboardInterrupt:
        return fail(args, AdminError("interrupted; run research-admin verify to check for an interrupted operation"))
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=False))
    else:
        print(human(args.command, result))
    if args.command == "verify" and not result["consistent"]:
        return EXIT_INCONSISTENT
    return EXIT_OK


def fail(args, exc: AdminError) -> int:
    print(f"research-admin: {exc.code}: {exc.message}", file=sys.stderr)
    if getattr(args, "json", False):
        body = {"error": {"code": exc.code, "message": exc.message, "retryable": exc.exit_code in (EXIT_ENV,
                                                                                                  EXIT_PARTIAL)}}
        if isinstance(exc, Partial) and exc.detail:
            body["partial_result"] = exc.detail
        print(json.dumps(body, indent=2))
    return exc.exit_code


if __name__ == "__main__":
    sys.exit(main())
