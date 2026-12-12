# Integration guide: Spark Chat and JupyterHub

Status: INT-1 (Spark Chat, isolated deployment `spark-chat-int1`) and INT-2 (JupyterHub, isolated deployment `jupyterhub-int2`, repository `~/code/jupyterhub` `int2/`) are implemented on the development services; no production cutover. This is what each integration does, using only interfaces that exist and are tested. Phases and approvals: `docs/ROADMAP.md` (INT-1 … INT-5).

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

Shared folders appear as `Shared/<owner username>/<folder name>` (D-88). File shares are never mounted (D-09): use the storage API (Spark Chat) or share the containing folder.

INT-2 network: notebooks need the internet (pip, CRAN, git, datasets), so they run on their own bridge with icc disabled and bridge-scoped iptables/ip6tables rules (JupyterHub `host/firewall.sh`, chain prefix `JHUBINT2`) instead of an `--internal` network: NAS, host services, other Docker networks, link-local and IPv6 are dropped; only DNS and the hub API reach the host.

## 4a. People directory (INT-2)

`GET /v1/people?q=|username=|principal_id=…` (any authenticated principal, `act_for_principals`): principals that are active and hold some application's `user` role, as `{principal_id, username, display_name}` only. Spark Chat uses it to find share recipients and project members who never signed in to Spark Chat. Matching is by username only; no linking by username or e-mail happens anywhere.

`PATCH /v1/projects/{id}` (owner): rename and description; event `project.updated`.

## 5. Generated Results

- They live once in the principal's `generated:<pid>` space. JupyterLab sees them read-only at `/research/Generated`; Spark Chat reads them through the API (`/v1/spaces/generated:<pid>/...`). Same inode, no copy (verified).
- Spark Chat publishes sandbox outputs into the owner's Generated space with the `publish_generated` capability: one write up to 64 MiB, resumable uploads above (INT-2; no size limit beyond the sandbox's `/outputs`).

## 6. Remaining blockers (genuine)

| Blocker | Affects | Needs |
|---|---|---|
| Publication beyond the Spark (DEP-1 prepared: restricted ingress, OpenShift proxy, public identity mode; rehearsed on loopback) | Both | Operator approval, OpenShift namespace, egress CIDR and firewall path (`docs/DEPLOYMENT-DEP1.md`) |
| Production storage deployment: data uid (D-20), persistent root (D-21: new or adopt Spark Chat's), production env with `RI_STORAGE_API_STATUS_SOURCE=keycloak`, application client uids distinct from the data uid (D-62/D-67) | Both | Operator decisions, then `init-root`/`db configure`/`api up` |
| Real accounts in Keycloak with `principal_id`, and data re-keyed from usernames to principal ids (INT-5) | Both | Migration plan with verified backups |
| Native deletes in JupyterLab are permanent (no storage-service trash); INT-2 has a realpath guard in the contents manager but no delete-to-trash extension | JupyterHub (parity) | RI-7 |
