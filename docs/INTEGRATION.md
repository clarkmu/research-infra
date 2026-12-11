# Integration guide: Spark Chat and JupyterHub (prepared in RI-4/5, not implemented)

Neither application is changed yet. This is what each integration does, using only interfaces that exist and are tested. Phases and approvals: `docs/ROADMAP.md` (INT-1 … INT-5).

## 1. Authenticate against Keycloak (both)

- OIDC authorization code + PKCE S256 against realm `research` (`/realms/research`), one confidential client per application (dev: `spark-chat-test`, `jupyterhub-test`; production clients are created the same way, one per application id).
- Validate the ID token as `clients/oidc_rp.py` does: issuer, audience, signature (realm JWKS), expiry, nonce; then require the client role `user` (`resource_access.<client>.roles`). Keycloak issues tokens to any authenticated user, so this relying-party check is the access control (D-34).
- Spark Chat keeps a server-side session; JupyterHub uses `GenericOAuthenticator` and stores the claims in `auth_state`.

## 2. Identify the research principal

- The principal is the `principal_id` claim (32 lowercase hex, admin-assigned, immutable). Never `sub`, the username or the e-mail. Usernames are mutable display/login names.
- JupyterHub: keep its user name for its own records, put `principal_id` in `auth_state` and pass it to the spawner.
- The storage service re-checks the principal on every request against Keycloak (`KeycloakSource`, mirror ≤ 60 s): disabled accounts and accounts without the application's `user` role are refused, whatever the application believes.

## 3. Use the centralized storage API

- HTTP/1.1 over the storage Unix socket (`$RI_STATE_ROOT/storage/api/run/api.sock`); vendor `clients/storage_client.py` (stdlib).
- Register one client per application: `ri-storage api client add <app>-storage --application <keycloak clientId> --capability act_for_principals --peer-uid <app uid>`; the token file (0600) goes to the application. Requests carry `Authorization: Bearer <token>` and `X-Research-Principal: <principal_id>`.
- First login: `POST /v1/spaces/provision` (creates Personal, home, Generated). Then spaces, projects, shares, references, trash and resumable uploads exactly as in `contracts/openapi/storage-v1.openapi.yaml`; error handling by `error.category` (`docs/ARCHITECTURE.md` §10).
- Spark Chat's file browser, uploads, sharing, projects and trash use only this API; its own storage-root setting is retired at INT-3.

## 4. Request and attach filesystem views (JupyterHub spawner; any container that runs research code)

1. Before creating the container: provision (step 3), then `POST /v1/views {"principal_id", "application"}` on `/run/research-infra/hostmount/api.sock` with a hostmount token (`install.sh client-add jupyterhub --peer-uid <hub uid>`). 403 `principal_not_permitted`: do not start. 503: retry later; never fall back to a local directory.
2. Create the container with the returned `binds`: `research_view` → `/research` (`bind-propagation=rslave`), `home` → `/home/student` (rslave), `scratch` → `/srv/scratch`. Run as the data uid, `--cap-drop ALL`, `no-new-privileges`, on an `--internal` network only (the NAS must be unreachable from research containers).
3. After start: `PUT /v1/views/{view_id}/container {"runtime": "docker", "id": <64-hex id>, "cgroup_id": <inode of /sys/fs/cgroup/system.slice/docker-<id>.scope>}`.
4. On stop: `DELETE /v1/views/{view_id}` (otherwise the view is removed 10 min after the container is gone). On hub restart: `GET /v1/views?principal_id=` finds existing views.

Grants, revocations, archive and principal disable then appear in the running container within seconds, without a restart. Revocation hides the path; processes are not killed.

## 5. Generated Results

- They live once in the principal's `generated:<pid>` space. JupyterLab sees them read-only at `/research/Generated`; Spark Chat reads them through the API (`/v1/spaces/generated:<pid>/...`). Same inode, no copy (verified).
- Writing them (service-written outputs with provenance, publication to a project) is RI-6 and not implemented: today nothing but infrastructure can write there.

## 6. Remaining blockers (genuine)

| Blocker | Affects | Needs |
|---|---|---|
| Host mount service not installed; host acceptance of the installed unit not run | JupyterHub | Operator approval, `sudo hostmount/deploy/install.sh install … --start` (hostmount/README.md) |
| Keycloak is HTTP on 127.0.0.1:8480: browsers on other machines cannot reach it | Both | Hostname + TLS reverse proxy (RI-9), then redirect URIs for the real clients |
| Production storage deployment: data uid (D-20), persistent root (D-21: new or adopt Spark Chat's), production env with `RI_STORAGE_API_STATUS_SOURCE=keycloak`, application client uids distinct from the data uid (D-62/D-67) | Both | Operator decisions, then `init-root`/`db configure`/`api up` |
| Real accounts in Keycloak with `principal_id`, and data re-keyed from usernames to principal ids (INT-5) | Both | Migration plan with verified backups |
| Generated Results writing/publication (RI-6) | Spark Chat outputs | RI-6 |
| Jupyter server extension (RI-7: delete to service trash, symlink guard, EROFS messages) | JupyterHub (parity, not basic use) | RI-7 |
| Research networks are `--internal` (no internet, D-52) | JupyterHub users installing packages | Operator decision |
