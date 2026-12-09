# identity/

**Status: RI-1a implemented (development deployment, realm as code, synthetic accounts, live acceptance tests).**
RI-1b (`research-admin` CLI) and RI-1c (backup, restore, upgrade drill) are not started.
Neither Spark Chat nor JupyterHub uses this service. The two OIDC clients are **synthetic stand-ins** (`spark-chat-test`, `jupyterhub-test`), not integrations.

**Owns:** authentication (realm `research`), platform principals and the immutable `principal_id`, identity links (explicit only), application access as client roles, sessions and logout, brute-force protection.
**Does not own:** storage authorization, application data, per-application configuration.
**Contracts:** `principal`, `identity-link`, `application-access`, `token-claims`, `principal-status`.

## Contents

| Path | What |
|---|---|
| `compose.yaml` | Keycloak 26.8.2 + PostgreSQL 17.12, pinned by digest, loopback-only port, internal DB network |
| `realm/research-realm.json` | The realm as code, imported once on first start (never overwrites) |
| `bin/ri-identity` | Operator script: `init up down restart status logs admin seed test lifecycle-test measure destroy compose` |
| `scripts/kc.py` | Stdlib helpers: admin REST client, scripted browser (code + PKCE), independent RS256 JWT verifier |
| `scripts/seed_synthetic.py` | Creates the synthetic accounts (idempotent) |
| `scripts/acceptance.py` | Live acceptance suite (17 checks, including negative tests) |
| `scripts/lifecycle-test.sh` | Destructive lifecycle test: restart persistence, two deployments from empty state, memory |

Offline checks of these files run in `scripts/test.sh` (`tests/test_identity_static.py`).

## Architecture (development)

```text
 operator / scripted browser ──HTTP──► 127.0.0.1:8480 ─┐            (loopback only; no TLS until RI-9)
                                                       │ network ri-dev-identity-edge (bridge)
                                      ┌────────────────▼───────────────┐
                                      │ ri-dev-identity-keycloak        │  uid 1000 (image default), cap_drop ALL
                                      │ Keycloak 26.8.2 'start'         │  mgmt :9000 (health) NOT published
                                      │ realm import: IGNORE_EXISTING   │  mem 1536m, 2 CPUs
                                      └────────────────┬───────────────┘
                                                       │ network ri-dev-identity-db (internal: no egress, no host port)
                                      ┌────────────────▼───────────────┐
                                      │ ri-dev-identity-postgres        │  runs as the state dir owner, cap_drop ALL
                                      │ PostgreSQL 17.12 (db keycloak)  │  mem 512m, 1 CPU
                                      └────────────────┬───────────────┘
                                                       ▼
            $RI_STATE_ROOT/identity/postgres (0700)   $RI_STATE_ROOT/identity/secrets/*.env (0600)
            $RI_STATE_ROOT/reports/identity/ (test reports; survive destroy)
```

Both containers carry `org.research-infra.env=<env>` and `org.research-infra.component=identity`. The Compose project, container and network names start with `ri-dev-` (dev) or `ri-acc-` (acceptance); `ri-identity` refuses any other prefix and refuses `RI_ENVIRONMENT=production`.

## Versions

| Image | Pin | Why |
|---|---|---|
| `quay.io/keycloak/keycloak:26.8.2` | `sha256:b12c63c2…3ec43` (multi-arch index, 2026-12-07) | Latest Keycloak release on 2026-12-09; native linux/arm64 manifest; Keycloak 26 is the line with the declarative user profile (admin-only attributes), `KC_BOOTSTRAP_ADMIN_*` (user and service client) and the `deny-access` / `conditional-user-role` authenticators used here. |
| `docker.io/library/postgres:17.12-alpine3.25` | `sha256:6317944d…db5e5` (multi-arch index, 2026-12-08) | PostgreSQL 17 is a Keycloak-supported database, current minor 17.12, supported upstream until 2029-11. Alpine is ~118 MB compressed (the Debian variant ~170 MB); it runs as an arbitrary UID with a pre-owned data directory (verified). The host's other `postgres:17` image (lacv) is a different digest and is not shared. |

To upgrade: pull the new tag, record its index digest (`docker buildx imagetools inspect` or the registry API), check the arm64 manifest, change `compose.yaml`, and run `ri-identity lifecycle-test --yes` on a dev state. The supported upgrade drill between two pinned versions is RI-1c.

## Configuration

One env file per environment, never committed: `~/.config/research-infra/dev.env` (mode 0600) on this host, copied from `deploy/env/dev-isolated.env.example`. Select another with `--env FILE` or `RI_ENV_FILE`.

| Variable | Dev value | Notes |
|---|---|---|
| `RI_ENVIRONMENT` | `dev` | `dev` or `acceptance` only |
| `RI_STATE_ROOT` | `/home/zhoulab/.local/state/research-infra/dev/state` | `/srv/ri-dev` needs sudo to create, so this host's dev env uses the operator's state directory (D-29) |
| `RI_IDENTITY_PROJECT` | `ri-dev-identity` | Compose project, prefix of container and network names |
| `RI_IDENTITY_HTTP_PORT` | `8480` | Published on `127.0.0.1` only (fixed in `compose.yaml`); free on 2026-12-09 |
| `RI_IDENTITY_KC_MEM_LIMIT` / `_KC_CPUS` | `1536m` / `2.0` | Keycloak limits |
| `RI_IDENTITY_DB_MEM_LIMIT` / `_DB_CPUS` | `512m` / `1.0` | PostgreSQL limits |

The issuer is `http://127.0.0.1:<port>/realms/research` (`KC_HOSTNAME`, strict). Use `127.0.0.1`, not `localhost`: tokens name the issuer exactly.

## Operation

```sh
cd ~/code/research-infra
identity/bin/ri-identity up          # init (dirs, secrets) + start + wait healthy (~32 s from empty, ~24 s otherwise)
identity/bin/ri-identity status      # containers, health, ports, realm discovery
identity/bin/ri-identity logs keycloak          # or: postgres;  TAIL=1000 identity/bin/ri-identity logs
identity/bin/ri-identity down        # stop and remove containers + networks; state kept
identity/bin/ri-identity restart     # down + up; state kept
identity/bin/ri-identity admin       # bootstrap admin credentials + console URL
identity/bin/ri-identity seed        # synthetic accounts
identity/bin/ri-identity test        # live acceptance suite
identity/bin/ri-identity measure     # image sizes, DB size, memory
identity/bin/ri-identity destroy     # DESTRUCTIVE: down + delete $RI_STATE_ROOT/identity (asks)
```

**Health.** Docker health checks: `pg_isready` for PostgreSQL; `GET /health/ready` on Keycloak's management port 9000 inside the container (not published). `status` also fetches the realm's discovery document. `docker inspect --format '{{.State.Health.Status}}' ri-dev-identity-keycloak`.

**Restart policy** is `unless-stopped`: after a host or Docker restart the containers come back unless they were stopped with `down`. Nothing is installed on the host (no systemd unit).

**Admin access.** Console: `http://127.0.0.1:8480/admin/` (master realm), on the DGX itself or through `ssh -L 8480:127.0.0.1:8480 <dgx>` and then `http://127.0.0.1:8480/admin/` in the local browser. The bootstrap administrator (`ri-bootstrap-admin`) and a bootstrap service client (`ri-bootstrap-admin-client`, used by the scripts with the client-credentials grant) are created on the first start from `$RI_STATE_ROOT/identity/secrets/keycloak.env`. Keycloak labels both *temporary*; RI-1b replaces script access with a least-privilege admin client in realm `research`.

**Logs.** `json-file`, 10 MB × 3 per container. Keycloak logs login events (`type="LOGIN_ERROR"`, …) through `jboss-logging`; the realm also stores user events for 7 days and admin events (with representations) for auditing, visible in the console under *Events*.

## Realm `research` (as code)

`realm/research-realm.json` is imported by `start --import-realm` **only when the realm does not exist** (strategy `IGNORE_EXISTING`; the log says `Realm 'research' already exists. Import skipped`). A restart therefore never overwrites accounts or configuration, and editing the file does not change a running realm. To apply a changed file in dev: `destroy`, `up`, `seed`. Changing an existing realm in place (a migration) is out of scope for RI-1a; RI-1c covers the export/restore path.

| Setting | Value |
|---|---|
| Login | Local username + password only; no self-registration, no login by e-mail, no password reset by e-mail (no SMTP), remember-me off |
| Password policy | `length(12) and maxLength(128) and notUsername and notEmail and passwordHistory(3)` (length over composition rules, per NIST SP 800-63B) |
| Brute force | 5 failures → temporary lockout 300 s (max 900 s), counter reset after 12 h; two failures within 1 s → 60 s; never permanent. The locked page says only "Invalid username or password." |
| Account status | `enabled` is the platform status (`active` / `disabled`). A disabled account is refused even with roles; "Account is disabled" is shown only after the correct password. |
| User profile | Declarative; unmanaged attributes disabled. `principal_id` (pattern `^[0-9a-f]{32}$`) and `account_type` (`research`, `demo`, `administrative`): **view and edit by admin only, required when an admin creates or edits a user**. `username` (pattern D-07) and `email`: edit by admin only. `firstName`, `lastName`: user-editable. |
| Tokens | RS256; access 300 s; SSO idle 30 min, max 10 h; refresh-token rotation; no offline tokens offered to the clients |
| Events | User events (7 days) and admin events with details |

**Clients** `spark-chat-test` and `jupyterhub-test` (synthetic): confidential, authorization code only, **PKCE S256 required**, no password grant, no implicit, no service account, `fullScopeAllowed=false`, exact loopback redirect URIs where nothing listens. Each has client roles `user` and `admin`, and mappers emitting `principal_id` (ID, access, userinfo), `resource_access.<client>.roles` in the ID token (own roles only), and `aud=<client>` in the access token. The client secret is generated by Keycloak at import; read it with the admin API (`kc.Admin().client_secret_of(...)`).

**Per-application gate.** Each client's browser flow is `browser <client>`: authenticate (SSO cookie or username/password), then, if the user lacks `<client>.user`, **deny** ("You are not authorized to use this application.", HTTP 401). Authentication and authorization are therefore distinct: a correct password for an application the user may not use produces the denial page and no code, and an SSO session for one application gives no token for another. Relying parties must still check `resource_access.<client>.roles` contains `user` (contract `application-access`). Side effect: Keycloak counts each denial as a failed login (L-03).

## Principal identifiers

- `principal_id` is a 32-hex value from a CSPRNG (`secrets.token_hex(16)`), assigned **at creation through the admin API**, never derived from username, e-mail or any institutional identifier, and never Keycloak's `sub`. The realm refuses to create a user without a valid one (HTTP 400), so the admin console also cannot create a user without it.
- Users cannot see it or change it: the account API omits it and refuses updates to it (`error-user-attribute-read-only`); the update-profile form does not offer it and refuses injected values; a user token is rejected by the admin API (401). Renaming a user (admin) keeps `principal_id` and `sub`. All verified live.
- **Not enforced by Keycloak** (RI-1b must): uniqueness across users (the CLI checks `?q=principal_id:<id>` before creating; `seed_synthetic.py` does), and *once-set* immutability against administrators (an admin can still edit the attribute in the console or API; admin events record it).

**Future accounts** (investigated; RI-1b implements):
1. Local research, demo, administrative and external-collaborator accounts: `research-admin principal create` draws the id, checks uniqueness, and creates the user with `principal_id` and `account_type` in one admin call; it is the only supported creation path.
2. Migrated Spark Chat users (INT-5): the existing `users._id` is supplied as `principal_id` (D-02), with the same uniqueness check.
3. Future UNC accounts: no automatic creation. The first-broker-login flow will be configured to refuse unknown external identities; an administrator pre-registers the principal (with its `principal_id`) and links the external `(issuer, subject)` explicitly (`link-external`), or the user re-authenticates with existing local credentials (contract `identity-link`). Never by username or e-mail.
4. Not every principal will have an institutional identity: a local credential link is a permanent, first-class way to authenticate.
5. Stronger once-only immutability would need a Keycloak extension (an event listener or user-profile validator SPI); not proposed now (D-28).

## Synthetic accounts

`ri-identity seed` creates (never modifies existing users), with random passwords stored only in `$RI_STATE_ROOT/identity/secrets/synthetic-accounts.json` (0600):

| Username | account_type | Enabled | spark-chat-test | jupyterhub-test | Purpose |
|---|---|---|---|---|---|
| `synth-both` | research | yes | user | user | both applications |
| `synth-chat` | research | yes | user | — | Spark Chat only |
| `synth-jhub` | research | yes | — | user | JupyterHub only |
| `synth-demo` | demo | yes | user | user | locally managed demo account |
| `synth-external` | research | yes | user | — | external collaborator, local credentials only |
| `synth-noaccess` | research | yes | — | — | authenticates, authorized nowhere |
| `synth-disabled` | research | **no** | user | user | disabled account |
| `synth-admin` | administrative | yes | user, admin | user, admin | administrative account (application admin; not a Keycloak admin) |

The acceptance suite creates further temporary `t-*` accounts and deletes them.

## Tests

- `scripts/test.sh` (offline, part of the RI-0 suite): Compose pins and loopback port, realm security settings, user-profile permissions and contract patterns, script refusals, JWT verifier against a local RSA key.
- `ri-identity test`: 17 live checks against the running service; report in `$RI_STATE_ROOT/reports/identity/`.
- `ri-identity lifecycle-test --yes`: destructive; restart persistence and no re-import, two deployments from empty state with identical realm fingerprints, acceptance with memory sampling. Leaves a fresh, seeded deployment.

The scripted browser performs the real HTML login flow with a cookie jar (it treats loopback HTTP as a secure context, as browsers do). Not covered without a real browser: the JavaScript admin console and account console UIs (their REST APIs are tested), and the login pages' client-side scripts.

## Secrets

- Generated by `ri-identity init` with `secrets.token_urlsafe(32)` into `$RI_STATE_ROOT/identity/secrets/` (directory 0700, files 0600), never overwritten: `postgres.env`, `keycloak.env` (DB password, bootstrap admin user and client), `synthetic-accounts.json`.
- Nothing secret is in the repository, the realm file or the Compose file; reports contain no passwords.
- Values passed as environment variables are visible to anyone who can run `docker inspect` (which is root-equivalent on this host anyway).

## Known limitations

| ID | Limitation |
|---|---|
| L-01 | HTTP on loopback only; no TLS or public hostname (RI-9) |
| L-02 | `principal_id` uniqueness and once-only immutability against administrators are not enforced by Keycloak (RI-1b CLI checks; admin events audit) |
| L-03 | Each gate denial counts as a failed login: 5 attempts on an unauthorized application lock the user out of all applications for 300 s; two within 1 s for 60 s (D-26) |
| L-04 | Bootstrap admin user and client are Keycloak "temporary" admins with full master-realm rights; scripts use the client (RI-1b replaces it with a least-privilege client in `research`) |
| L-05 | Keycloak runs `start` without a pre-built optimized image, so it re-augments on every container creation (~11 s, 175 MB container layer) |
| L-06 | Realm file changes do not reach an existing realm (by design); no in-place migration tooling yet |
| L-07 | No SMTP: no e-mail verification or self-service password reset; administrators set passwords |
| L-08 | Keycloak records neither when a user was disabled nor when a role was granted; the `principal` (`disabled_at`) and `application-access` (`granted_at`, `granted_by`) contracts need them from RI-1b's audit log |
| L-09 | The JS admin and account consoles were not exercised in a real browser |

## Cleanup

```sh
identity/bin/ri-identity destroy        # containers, networks, $RI_STATE_ROOT/identity (secrets + database)
rm -rf ~/.local/state/research-infra/dev/state/reports/identity     # test reports, if unwanted
docker image rm quay.io/keycloak/keycloak@sha256:b12c63c23040beff917078db3d32acfefae21383dc96362cd4b47dd7a9e3ec43 \
                postgres@sha256:6317944d81b1119052f9ebacec92ed738d545f44a543ab7898d083f9591db5e5
```

Only containers and networks labelled `org.research-infra.env` belong to this service. Rollback of RI-1a is the above; nothing else depends on it.
