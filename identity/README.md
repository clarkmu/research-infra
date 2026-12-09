# identity/

**Status: RI-1a (development deployment) and RI-1b (account administration) implemented.**
RI-1c (backup, restore, upgrade drill) is not started.
Neither Spark Chat nor JupyterHub uses this service. The two OIDC clients are **synthetic stand-ins** (`spark-chat-test`, `jupyterhub-test`), not integrations.

**Owns:** authentication (realm `research`), platform principals and the immutable `principal_id`, identity links (explicit only), application access as client roles, sessions and logout, brute-force protection, the administrative audit journal.
**Does not own:** application authorization decisions at login (the relying party makes them, with `clients/oidc_rp.py`), storage authorization, application data, per-application configuration.
**Contracts:** `principal`, `identity-link`, `application-access`, `token-claims`, `principal-status`, `event`, `admin-audit-record`.

## Contents

| Path | What |
|---|---|
| `compose.yaml` | Keycloak 26.8.2 + PostgreSQL 17.12, pinned by digest, loopback-only port, internal DB network |
| `realm/research-realm.json` | The realm as code (version 2), imported once on first start (never overwrites) |
| `bin/ri-identity` | Operator script: `init up down restart status logs configure admin-client admin research-admin seed test lifecycle-test measure destroy compose` |
| `bin/research-admin` | **Account administration CLI** (RI-1b) |
| `scripts/research_admin.py` | The CLI and its operations (least-privilege `research-admin` client, journaled) |
| `scripts/journal.py` | Audit journal and event outbox (JSON Lines, lock, hash chain) |
| `scripts/configure.py` | Maintenance (bootstrap credentials): realm migration, admin client, secret provisioning and rotation |
| `scripts/kc.py` | Stdlib helpers: admin REST client (service or bootstrap credentials), scripted browser (code + PKCE) |
| `scripts/seed_synthetic.py` | Creates the synthetic accounts through research-admin (idempotent) |
| `scripts/acceptance.py` | Live acceptance suite (27 checks, including negative and failure-path tests) |
| `scripts/lifecycle-test.sh` | Destructive lifecycle test (disposable environments only) |
| `../clients/oidc_rp.py` | Reusable relying-party check: token validation + application role (RI-1b) |

Offline checks run in `scripts/test.sh` (`tests/test_identity_static.py`, `tests/test_research_admin.py` against an in-memory fake of the admin API).

## Architecture (development)

```text
 operator ── research-admin ──(client credentials, realm research)──┐
 operator ── ri-identity configure|admin-client ──(bootstrap, master)┤  maintenance only
 scripted browser / relying party (clients/oidc_rp.py) ──HTTP────────┤
                                                       127.0.0.1:8480 ┘   (loopback only; no TLS until RI-9)
                                      ┌────────────────────────────────┐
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
   $RI_STATE_ROOT/identity/postgres (0700)    $RI_STATE_ROOT/identity/secrets/*.env (0600)
   $RI_STATE_ROOT/identity/audit/journal.jsonl (0600)    $RI_STATE_ROOT/identity/outbox/events.jsonl (0600)
   $RI_STATE_ROOT/reports/identity/ (test reports; survive destroy)
```

Both containers carry `org.research-infra.env=<env>` and `org.research-infra.component=identity`. The Compose project, container and network names start with `ri-dev-` (dev) or `ri-acc-` (acceptance); `ri-identity` refuses any other prefix and refuses `RI_ENVIRONMENT=production`.

## Versions

| Image | Pin | Why |
|---|---|---|
| `quay.io/keycloak/keycloak:26.8.2` | `sha256:b12c63c2…3ec43` (multi-arch index, 2026-12-07) | Latest Keycloak release on 2026-12-09; native linux/arm64 manifest; Keycloak 26 is the line with the declarative user profile (admin-only attributes), `KC_BOOTSTRAP_ADMIN_*` (user and service client), the `deny-access` authenticator and the `kc-admin-api` client scope used here. |
| `docker.io/library/postgres:17.12-alpine3.25` | `sha256:6317944d…db5e5` (multi-arch index, 2026-12-08) | PostgreSQL 17 is a Keycloak-supported database, current minor 17.12, supported upstream until 2029-11. Alpine is ~118 MB compressed (the Debian variant ~170 MB); it runs as an arbitrary UID with a pre-owned data directory (verified). The host's other `postgres:17` image (lacv) is a different digest and is not shared. |

To upgrade: pull the new tag, record its index digest (`docker buildx imagetools inspect` or the registry API), check the arm64 manifest, change `compose.yaml`, and run `ri-identity lifecycle-test --yes` in a disposable acceptance environment. The supported upgrade drill between two pinned versions is RI-1c.

## Configuration and environments

One env file per environment, never committed. Select it with `--env FILE` or `RI_ENV_FILE`; the default is `~/.config/research-infra/dev.env`.

| Environment | Env file (this host) | Project / port | State root | Use |
|---|---|---|---|---|
| dev | `~/.config/research-infra/dev.env` | `ri-dev-identity`, 8480 | `~/.local/state/research-infra/dev/state` (D-29) | long-running development service; may hold operator-created accounts |
| acceptance | `~/.config/research-infra/acc-identity.env` | `ri-acc-identity`, 8481 | `~/.local/state/research-infra/acc/state` | **disposable**; destructive tests (lifecycle, migration rehearsal) |

| Variable | Dev value | Notes |
|---|---|---|
| `RI_ENVIRONMENT` | `dev` | `dev` or `acceptance` only |
| `RI_STATE_ROOT` | `/home/zhoulab/.local/state/research-infra/dev/state` | `/srv/ri-dev` needs sudo to create, so this host's dev env uses the operator's state directory (D-29) |
| `RI_IDENTITY_PROJECT` | `ri-dev-identity` | Compose project, prefix of container and network names |
| `RI_IDENTITY_HTTP_PORT` | `8480` | Published on `127.0.0.1` only (fixed in `compose.yaml`) |
| `RI_IDENTITY_KC_MEM_LIMIT` / `_KC_CPUS` | `1536m` / `2.0` | Keycloak limits |
| `RI_IDENTITY_DB_MEM_LIMIT` / `_DB_CPUS` | `512m` / `1.0` | PostgreSQL limits |
| `RI_ADMIN_OPERATOR` | (unset) | Optional: the responsible administrator's name for the journal (default: `$SUDO_USER` or the login name; `--operator` overrides) |

The issuer is `http://127.0.0.1:<port>/realms/research` (`KC_HOSTNAME`, strict). Use `127.0.0.1`, not `localhost`: tokens name the issuer exactly.

## Operation

```sh
cd ~/code/research-infra
identity/bin/ri-identity up          # init (dirs, secrets) + start + wait healthy + configure
identity/bin/ri-identity status      # containers, health, ports, realm discovery
identity/bin/ri-identity configure   # (bootstrap) migrate the realm, reconcile research-admin client, provision its secret
identity/bin/ri-identity admin-client status|rotate
identity/bin/ri-identity logs keycloak          # or: postgres;  TAIL=1000 identity/bin/ri-identity logs
identity/bin/ri-identity down        # stop and remove containers + networks; state kept
identity/bin/ri-identity restart     # down + up; state kept
identity/bin/ri-identity admin       # bootstrap admin credentials + console URL (recovery only)
identity/bin/ri-identity seed        # synthetic accounts (through research-admin)
identity/bin/ri-identity test        # live acceptance suite
identity/bin/ri-identity measure     # image sizes, DB size, memory
identity/bin/ri-identity destroy     # DESTRUCTIVE: down + delete $RI_STATE_ROOT/identity (asks)
identity/bin/research-admin --help   # account administration
```

**Health.** Docker health checks: `pg_isready` for PostgreSQL; `GET /health/ready` on Keycloak's management port 9000 inside the container (not published). `status` also fetches the realm's discovery document.

**Restart policy** is `unless-stopped`: after a host or Docker restart the containers come back unless they were stopped with `down`. Nothing is installed on the host (no systemd unit).

**Logs.** `json-file`, 10 MB × 3 per container. Keycloak logs login events through `jboss-logging`; the realm also stores user events for 7 days and admin events (with representations, no expiry) for auditing.

## Realm `research` (as code), and migrations

`realm/research-realm.json` is imported by `start --import-realm` **only when the realm does not exist** (strategy `IGNORE_EXISTING`). A restart therefore never overwrites accounts or configuration. Since RI-1b, an existing realm is brought to the current version by **`ri-identity configure`** (D-37): an idempotent script, run with the bootstrap credentials, that compares the live realm with the realm file and changes only what differs (it prints each change; a second run reports `0 change(s)`). The realm carries `ri.realm.version` (now `2`). `up` runs `configure` after the service is healthy.

Migration 1 → 2 (RI-1b): remove the per-application browser flows and their client bindings (the RI-1a gate, D-26); update client and role descriptions; add the `first broker login refuse` flow and make it the realm's first-broker-login flow; set `ri.realm.version=2`. Verified: a realm created by RI-1a and migrated has the **same normalized fingerprint** as a fresh RI-1b deployment (`06a6d366…`, acceptance environment and dev).

| Setting | Value |
|---|---|
| Login | Local username + password; no self-registration, no login by e-mail, no password reset by e-mail (no SMTP), remember-me off |
| Password policy (Q-18, kept) | `length(12) and maxLength(128) and notUsername and notEmail and passwordHistory(3)`; no composition rules (NIST SP 800-63B) |
| Brute force (kept) | 5 failures → temporary lockout 300 s (max 900 s), counter reset after 12 h; two failures within 1 s → 60 s; never permanent. The locked page says only "Invalid username or password." |
| Account status | `enabled` is the platform status (`active` / `disabled`). A disabled account is refused even with roles; "Account is disabled" is shown only after the correct password. |
| User profile | Declarative; unmanaged attributes disabled. `principal_id` (pattern `^[0-9a-f]{32}$`) and `account_type` (`research`, `demo`, `administrative`): **view and edit by admin only, required when an admin creates or edits a user**. `username` (pattern D-07) and `email`: edit by admin only. `firstName`, `lastName`: user-editable. |
| Tokens | RS256; access 300 s; SSO idle 30 min, max 10 h; refresh-token rotation; no offline tokens offered to the clients |
| Identity brokering | No identity provider is configured. First-broker-login flow: `first broker login refuse` (deny): an unlinked external identity is never turned into an account or linked automatically |
| Events | User events (7 days) and admin events with details |

**Clients** `spark-chat-test` and `jupyterhub-test` (synthetic): confidential, authorization code only, **PKCE S256 required**, no password grant, no implicit, no service account, `fullScopeAllowed=false`, exact loopback redirect URIs where nothing listens. Each has client roles `user` and `admin`, and mappers emitting `principal_id` (ID, access, userinfo), `resource_access.<client>.roles` in the ID token (own roles only), and `aud=<client>` in the access token. They use the realm's default browser flow.

## Authentication and application authorization (RI-1b, D-34)

RI-1a denied unauthorized users inside Keycloak (a per-client flow with `deny-access`). Keycloak counted every such denial as a failed login, so five attempts on an application a user may not use locked that user out of **all** applications (L-03). RI-1b removes the gate:

- **Keycloak authenticates.** Any enabled account with valid credentials receives a code and tokens for any client. The token carries only that client's roles and audience.
- **The relying party authorizes**, with `clients/oidc_rp.py` (stdlib, single file, vendored into an application only at INT-1/INT-2). `RelyingParty.authorize_login(id_token, nonce=…, keys=…, access_token=…)`:
  - validates the RS256 signature against the realm keys, `iss`, `aud` (this client), `azp`, `typ`, `exp`, `iat`, `nbf` and `nonce`;
  - requires `sub`, `principal_id` (32 hex) and `preferred_username`, and that the access token belongs to the same principal;
  - then requires this application's `user` role.

  It returns an `ApplicationGrant`. That grant is the only object from which an application may create a session; a valid token without the role raises `AccessDenied`. `require_admin=True` additionally requires `admin`; `admin` without `user` grants nothing. `authorize_bearer` applies the same rules to an access token for API calls.
- **Verified live:**
  - an authenticated account without the role gets a token, and the relying party denies it;
  - 8 such denials (4 slow, 4 in quick succession) leave `numFailures=0`, and the same account still logs in to its authorized application;
  - 5 wrong passwords still lock it;
  - an SSO session for one application yields a token for the other, which that relying party denies;
  - a token for one application is rejected by the other relying party (audience).

## Administrative service client (RI-1b, D-35)

`research-admin` is a confidential client of realm `research` with only a service account (client-credentials grant; no browser, password or token-exchange grants). Its token lives 120 s. Default client scopes are exactly `basic`, `roles`, `service_account` and `kc-admin-api`; Keycloak 26.8 requires the last one, which adds the admin-API audience. It has no realm roles (not even the default roles). Its realm-management roles, as both scope mappings and service-account role mappings, are:

`query-users`, `view-users`, `manage-users`, `query-clients`, `view-clients`, `view-events`, `view-identity-providers`

**Verified forbidden (HTTP 403):**
- the master realm (users, settings);
- creating a realm;
- changing research realm settings or event configuration;
- reading any client secret;
- changing or creating clients;
- creating identity providers or authentication flows;
- impersonation;
- granting `realm-admin` or `manage-clients` to a user;
- granting itself `manage-realm`.

The password grant is refused (`unauthorized_client`). See L-12 for what `manage-users` still allows.

**Provisioning.** `ri-identity configure` creates or reconciles the client (scopes, roles, settings), reads its secret with the bootstrap client, and writes `$RI_STATE_ROOT/identity/secrets/research-admin.env` (0600, written atomically and fsynced). It then checks that the secret obtains a token. The CLI refuses a secrets file that is not 0600 or not owned by the operator.

**Rotation.** `ri-identity admin-client rotate` regenerates the secret (bootstrap only: the admin client cannot manage clients) and rewrites the file. It checks that the new secret works and the old one no longer does; tokens already issued stay valid for at most 120 s. Rotate after any suspected exposure and when an operator with access to the state directory leaves.

**Bootstrap credentials** (`keycloak.env`: master-realm user `ri-bootstrap-admin` and service client `ri-bootstrap-admin-client`) are kept for **recovery and maintenance only**:
- `configure`, `admin-client`, the acceptance-test fixtures and the lifecycle test;
- the admin console (`ri-identity admin`).

No routine command uses them: `research-admin` and `seed` use only the service client, and every journaled change records `via.client_id = research-admin`.

## Account administration: `research-admin` (RI-1b)

```text
identity/bin/research-admin [--env FILE] [--json] [--operator NAME] COMMAND ...
ACCOUNT = a username, or pid:<principal_id>
```

| Command | Effect |
|---|---|
| `create USER --type research\|external-collaborator\|demo\|administrative [--principal-id ID] [--email E] [--first-name F] [--last-name L] [--grant APP]... [--disabled]` + password options | New principal. `principal_id` is drawn from a CSPRNG unless supplied (migrations); creation is atomic with the password |
| `list [--type T] [--status active\|disabled] [--app APP]` | Accounts with their applications; never credentials |
| `show ACCOUNT` / `links ACCOUNT` | `principal`, `application-access` and `identity-link` documents, sessions, lockout, warnings |
| `set-username ACCOUNT NEW` | Login name only; `principal_id` and `sub` unchanged |
| `reset-password ACCOUNT` + password options `[--logout]` | Temporary by default |
| `unlock ACCOUNT` | Clear a brute-force lockout |
| `disable ACCOUNT --reason TEXT` / `enable ACCOUNT [--reason TEXT]` | See "Account status and sessions" |
| `grant ACCOUNT APP [--admin]` / `revoke ACCOUNT APP [--admin]` | Application access (`user`), or the `admin` role only. `--admin` requires `user`; `revoke` without `--admin` removes both |
| `link ACCOUNT --provider ALIAS --subject S --subject-attribute A` / `unlink ACCOUNT --provider ALIAS` | External identity pre-registration |
| `adopt ACCOUNT --reason TEXT` | Reconciliation: record an account created outside research-admin (checks its `principal_id`) |
| `audit [ACCOUNT] [--limit N] [--keycloak-events]` | Journal records (and Keycloak admin events for the account) |
| `verify` | Keycloak versus journal (below) |
| `outbox` / `applications` | Events written for future consumers / clients that are applications (roles `user` and `admin`) |

**Password options:**
- `--password-prompt` (the default on a terminal; asked twice, no echo), `--password-stdin` (one line) or `--generate-password` (24 characters from a CSPRNG, printed **once** and stored nowhere); `create` also accepts `--no-password`;
- passwords are **temporary** by default (forced change at first login) for every account type;
- `--permanent-password` is accepted for demo accounts, or for another account with `--justification TEXT`, which is journaled;
- the realm policy is enforced by Keycloak, and refusals are reported (exit 4), for example "Invalid password: minimum length 12." or the history(3) message.

**Exit status:**

| Code | Meaning |
|---|---|
| 0 | success |
| 1 | unexpected error |
| 2 | usage or invalid input |
| 3 | not found |
| 4 | conflict or refused by policy |
| 5 | environment: service unreachable, credentials missing, rejected or not 0600, journal lock busy |
| 6 | partially completed: re-run the command, which is idempotent |
| 7 | `verify` found inconsistencies |

With `--json`, output is JSON on stdout. Errors also print `{"error": {"code", "message", "retryable"}}` (plus `partial_result` for exit 6), and a one-line message goes to stderr.

```sh
RA=identity/bin/research-admin
$RA create jdoe --type research --email jdoe@example.invalid --grant spark-chat-test     # prompts twice; temporary
$RA create collab.x --type external-collaborator --generate-password --grant jupyterhub-test
$RA create demo.ws1 --type demo --generate-password --permanent-password --grant spark-chat-test
$RA create ops.admin --type administrative --generate-password
$RA create migrated1 --type research --principal-id 0123456789abcdef0123456789abcdef --no-password
$RA grant jdoe jupyterhub-test ; $RA grant jdoe jupyterhub-test --admin ; $RA revoke jdoe jupyterhub-test --admin
$RA set-username jdoe jane.doe
printf '%s\n' "$NEWPW" | $RA reset-password jane.doe --password-stdin --logout
$RA disable jane.doe --reason "left the lab 2026-12"      ;  $RA enable jane.doe --reason "returned"
$RA --json show pid:0123456789abcdef0123456789abcdef
$RA audit jane.doe --keycloak-events ; $RA verify
```

## Principal identifiers

- `principal_id` is 32 lowercase hex from a CSPRNG (`secrets.token_hex(16)`). It is assigned **at creation, in the same admin call that creates the user**, never derived from username, e-mail or any institutional identifier, and never Keycloak's `sub`. The realm refuses to create a user without a valid one (HTTP 400).
- **Uniqueness** is enforced by `research-admin`, not by Keycloak. Every mutating command holds an exclusive host lock (`flock` on `audit/journal.lock`). Creation checks `?q=principal_id:<id>` before creating, and checks again after creating:
  - if another account acquired the same id meanwhile (another path, e.g. the console), the new, never-used account is deleted again and the command exits 4;
  - a duplicate supplied id is refused (exit 4);
  - live: two concurrent `create` commands with the same supplied id gave exit codes 0 and 4, and one account.
- **Supplied ids** (`--principal-id`) exist for migrations (INT-5: Spark Chat `users._id`, D-02).
- **Immutability.** No command changes an existing `principal_id`: there is no option for it, and every update re-reads the account and fails (exit 6) if the id changed. Users cannot see or change it (verified in RI-1a). `verify` detects changes made outside the CLI, because the journal records the id each account was created or adopted with, and it detects duplicates and malformed or missing ids.
- **Limits of Keycloak's native permissions** (L-02, L-12):
  - any holder of `manage-users` (the research-admin client, a console administrator of realm `research`) can still edit the attribute, or delete a user, through the raw admin API or console;
  - the user profile can express "admin-editable" but not "settable once";
  - enforcing that inside Keycloak needs an SPI extension (event listener or user-profile validator; D-28, not built);
  - the CLI never does either, Keycloak admin events record such edits, and `verify` reports them.

## Account status and sessions

`research-admin disable ACCOUNT --reason TEXT`:
1. sets `enabled=false` (the account can no longer authenticate);
2. calls the admin `logout` for the user, which removes every Keycloak session (including offline sessions) and sets the user's not-before;
3. re-reads the account and requires zero sessions, still disabled, and the same `principal_id`;
4. appends a `principal.disabled` event to the outbox;
5. journals the result. `disabled_at`/`disabled_by` come from the first disable after the last enable, so re-running never moves the time.

If a step fails after the account is disabled, it exits 6 and journals `partial`; re-running completes it.

**Verified live:**
- 2 sessions → 0;
- refresh tokens of both applications → `invalid_grant`;
- introspection of pre-disable access tokens → `active: false`, and userinfo → 401;
- new logins and the old SSO cookie get no code;
- `enable` restores login with the same `principal_id`.

**Bound for relying parties.** An access token that was already issued still **validates locally** (signature and expiry) until it expires, at most 300 s after issue (the test measured 299 s remaining). Applications must either introspect, or accept that bound and re-check at refresh, which fails at once.

**Not implemented:**
- Disabling does **not** terminate Spark Chat or JupyterHub sessions or running servers. Those integrations do not exist yet (INT-1, INT-2), and nothing consumes the outbox yet.

**Future responsibilities of applications:**
- consume `principal.disabled` / `application_access.changed` (idempotent on `event_id`, re-reading the identity service);
- end their own sessions;
- refuse refresh;
- re-check roles at refresh or login.

The storage and host mount services will mirror status through `principal-status` (bounded age, fail closed).

**Outbox** (D-40): `$RI_STATE_ROOT/identity/outbox/events.jsonl`, append-only. One contract `event` per line, written under the journal lock after the Keycloak change and before the result record. Types: `principal.disabled`, `principal.enabled`, `application_access.changed`. There is no delivery mechanism yet (RI-3b adds the poll/push pattern). Consumers must keep their own offset and treat events only as hints to re-read authority.

## External identities (prepared; no federation configured)

**Implemented now:**
- **Local accounts are first-class.** No principal needs an institutional identity; a local password is a permanent way to authenticate.
- **Linking is explicit.** `link` pre-registers an `(issuer, subject)` of an identity provider configured in the realm for an existing principal (`method=admin_preregistered`). `principal_id` is unchanged by `link` and `unlink`.
- **No automatic linking.** The realm's first-broker-login flow refuses any external identity that is not linked: no account is created, and nothing is linked by username or e-mail.
- **One external identity, one principal.** Keycloak's admin API **does** let one `(provider, subject)` be linked to several users (verified), so `link` checks before and after linking and refuses (exit 4). `verify` reports duplicates made through the console.
- **Records.**
  - Keycloak holds the active link `(provider alias, subject)`. The issuer is read from the provider's configuration.
  - The journal holds `subject_attribute`, `method`, `created_at`/`created_by` and `revoked_at`; `show`/`links` emit `identity-link` documents, including revoked ones.

**Validated** with an isolated test provider: the acceptance suite creates a disposable upstream realm `ri-test-upstream` and a temporary OIDC identity provider `t-upstream` (bootstrap fixture, removed afterwards). Its upstream user has the **same username and e-mail** as `synth-chat`. Results:
- unlinked → access denied, no account, no link;
- after `research-admin link` → brokered login yields the linked account's `principal_id`;
- linking the same subject to another account → exit 4;
- after `unlink` → denied again; local login still works;
- `link --provider unc` → exit 3 (not configured).

**Future (INT-6, not done):**
- UNC protocol (SAML or OIDC), its persistent subject attribute, issuer, registration process and identity provider configuration (Q-02);
- re-authentication with existing local credentials as a second linking method (`reauthenticated_existing_local` in the contract);
- the user-facing linking flow.

## Audit journal (RI-1b, D-36; answers Q-19)

`$RI_STATE_ROOT/identity/audit/journal.jsonl` (directory 0700, file 0600), contract `admin-audit-record`.

**What is recorded:**
- account creation and adoption, username changes, enable and disable (with reason), password resets (type only, never the password), unlocks, role grants and revocations, external link changes, and the test-cleanup deletions of `t-*` accounts;
- refusals (duplicate id or username, policy, unknown application or provider);
- failures and partial completions.

**Record fields:** `seq`, `record_id`, `op_id` (and `parent_op`), `phase` (`intent`, `result`), `recorded_at` (UTC, ms), `actor` (contract `actor`: `{kind: operator, name}`), `via` (tool, `client_id`, OS user, host), `target` (`principal_id`, Keycloak id, username), `outcome` (`succeeded`, `partial`, `failed`, `refused`, `no_change`), `detail` (non-secret), `error`, `prev_sha256`.

**Write protocol:**
1. take an exclusive `flock` for the whole command (concurrent administrators serialize; a busy lock exits 5 after 30 s);
2. append the `intent` and fsync it;
3. change Keycloak;
4. append outbox events;
5. append the `result` and fsync it.

An intent without a result is an **interrupted operation**; a `partial` result means the operation must be completed. Both are reported by `verify` until a later successful run of the same operation. The writer refuses secret-looking keys (`password`, `secret`, `token`, `credential`, …) at any depth. The acceptance suite found none of the run's passwords in the journal or outbox.

**`verify`** checks:
- the hash chain and `seq`, file modes and schema;
- interrupted and partial operations;
- for every account: exactly one valid `principal_id` and `account_type`;
- duplicate ids, and ids changed since creation or adoption;
- accounts deleted or created outside the CLI;
- `disabled_at` and `granted_at` evidence for the current status and roles;
- external identities without a link record, and duplicate external identities.

Exit 7 lists each problem with the command that records or repairs it.

**Reconciliation:**
- accounts created before RI-1b or outside the CLI: `adopt` after checking them; then re-run `grant` and `disable` for their current roles and status, which journal `no_change` results as evidence;
- interrupted or partial operations: re-run the command.

All commands are idempotent.

**Integrity and retention limits (L-13):**
- the hash chain detects editing, inserting or deleting lines in the middle;
- it does not detect truncation of the tail, or a rewrite of the whole file by someone with write access;
- there is no off-host copy, rotation or retention policy (about 0.7 KB per record; 204 records after the dev acceptance run = 140 KB);
- the journal shares the lifecycle of the Keycloak database (`destroy` removes both), and RI-1c must back them up together.

`actor.name` is self-asserted (L-11): all operators share the research-admin client.

## Synthetic accounts

`ri-identity seed` creates them **through research-admin** (journaled, permanent passwords with a recorded justification). Existing users are never modified. Random passwords are stored only in `$RI_STATE_ROOT/identity/secrets/synthetic-accounts.json` (0600).

| Username | Type (created as) | Enabled | spark-chat-test | jupyterhub-test | Purpose |
|---|---|---|---|---|---|
| `synth-both` | research | yes | user | user | both applications |
| `synth-chat` | research | yes | user | — | Spark Chat only |
| `synth-jhub` | research | yes | — | user | JupyterHub only |
| `synth-demo` | demo | yes | user | user | locally managed demo account |
| `synth-external` | research (external-collaborator) | yes | user | — | external collaborator, local credentials only |
| `synth-noaccess` | research | yes | — | — | authenticates, authorized nowhere |
| `synth-disabled` | research | **no** | user | user | disabled account |
| `synth-admin` | administrative | yes | user, admin | user, admin | application administrator (not a Keycloak administrator) |

The dev realm's synthetic accounts were created by the RI-1a seed. They were reconciled after the migration (`adopt`, then `grant` and `disable` re-runs, operator `ri1b-reconciliation`), keeping their Keycloak ids and `principal_id`s. The acceptance suite creates further temporary `t-*` accounts through research-admin and deletes them with a journaled test-cleanup record.

## Tests

- `scripts/test.sh` (offline):
  - Compose pins and loopback port; realm security settings; the gate's absence and the refuse flow; the password and lockout values;
  - user-profile permissions; the admin client's exact privileges;
  - script refusals; the relying-party check against a local RSA key;
  - the research-admin operations, exit codes, journal and `verify` against an in-memory fake admin API.
- `ri-identity test`: 27 live checks against the running service, including the real CLI. Report in `$RI_STATE_ROOT/reports/identity/`. It leaves journal records, so run it only in dev or acceptance.
- `ri-identity lifecycle-test --yes`: **destructive; use the acceptance environment.** It refuses a realm with non-synthetic accounts. It checks restart persistence (users, ids, status, journal unchanged, `verify` consistent, admin secret valid), two deployments from empty state with identical fingerprints, and the full suite with memory sampling.

```sh
ACC=~/.config/research-infra/acc-identity.env
identity/bin/ri-identity --env $ACC up && identity/bin/ri-identity --env $ACC seed
identity/bin/ri-identity --env $ACC test && identity/bin/ri-identity --env $ACC lifecycle-test --yes
identity/bin/ri-identity --env $ACC destroy --yes      # when done
```

The scripted browser performs the real HTML login flow with a cookie jar. Not covered without a real browser: the JavaScript admin and account consoles (their REST APIs are tested), and the login pages' client-side scripts.

## Secrets

- `ri-identity init` generates `postgres.env` and `keycloak.env` with `secrets.token_urlsafe(32)` into `$RI_STATE_ROOT/identity/secrets/` (directory 0700, files 0600). They are never overwritten.
- `configure` writes `research-admin.env` (0600); `rotate` replaces it.
- `synthetic-accounts.json` holds the synthetic test passwords.
- Nothing secret is in the repository, the realm file, the Compose file, the journal, the outbox or test reports. Generated passwords are printed once on request and stored nowhere.
- Values passed as environment variables are visible to anyone who can run `docker inspect`, which is root-equivalent on this host anyway.

## Known limitations

| ID | Limitation |
|---|---|
| L-01 | HTTP on loopback only; no TLS or public hostname (RI-9) |
| L-02 | `principal_id` uniqueness and immutability are enforced by research-admin (lock, pre- and post-checks, re-read after every update) and detected by `verify`, not by Keycloak. Other `manage-users` holders can still change or duplicate the attribute through the console or API |
| L-03 | **Resolved in RI-1b:** the gate was removed; authorization denials no longer count as failed logins |
| L-04 | **Resolved in RI-1b:** routine administration uses the least-privilege `research-admin` client. The bootstrap admin and client remain, with full master-realm rights, for maintenance and recovery |
| L-05 | Keycloak runs `start` without a pre-built optimized image, so it re-augments on every container creation (~11 s, 175 MB container layer) |
| L-06 | Realm changes reach an existing realm only through `configure` migrations, which must be written for each realm version |
| L-07 | No SMTP: no e-mail verification or self-service password reset; administrators set passwords |
| L-08 | **Resolved in RI-1b:** `disabled_at`/`disabled_by`, `granted_at`/`granted_by` and link times come from the journal. They are unknown for changes made outside the CLI until reconciled |
| L-09 | The JS admin and account consoles were not exercised in a real browser |
| L-10 | Access tokens issued before a disable or revoke still validate locally until they expire (at most 300 s); only introspection and refresh reflect the change at once |
| L-11 | Journal `actor` is self-asserted (`--operator`, `RI_ADMIN_OPERATOR`, login name): all operators share one service client; per-administrator authentication is not implemented |
| L-12 | `manage-users` (required) also allows deleting users, editing any attribute, and delegating the roles the client holds (`manage-users`, `view-users`, `query-*`) to a research user, which would make that user a user-administrator of realm `research` (verified: HTTP 204). It cannot grant `realm-admin`, `manage-clients`, `manage-realm` or `impersonation`, or reach the master realm. The CLI does none of this; admin events record it |
| L-13 | Journal integrity: tamper-evident in the middle, not at the tail; no off-host copy, rotation or retention policy (RI-1c, RI-9) |
| L-14 | Keycloak does not prevent one external identity from being linked to several users; research-admin refuses it and `verify` detects console-made duplicates |
| L-15 | Disabling ends Keycloak sessions only; application sessions are the applications' responsibility (outbox boundary, no consumer yet) |
| L-16 | The `external-collaborator` kind is stored as `account_type=research`. Only the journal (`created_as`) distinguishes it (D-27, Q-21) |
| L-17 | Keycloak changes and journal records are not transactional. A crash between them leaves an interrupted operation that `verify` reports; re-running the idempotent command completes it |

## Cleanup

```sh
identity/bin/ri-identity destroy        # containers, networks, $RI_STATE_ROOT/identity (secrets, database, journal, outbox)
rm -rf ~/.local/state/research-infra/dev/state/reports/identity     # test reports, if unwanted
docker image rm quay.io/keycloak/keycloak@sha256:b12c63c23040beff917078db3d32acfefae21383dc96362cd4b47dd7a9e3ec43 \
                postgres@sha256:6317944d81b1119052f9ebacec92ed738d545f44a543ab7898d083f9591db5e5
```

Only containers and networks labelled `org.research-infra.env` belong to this service. To roll back RI-1b on a running realm:
- remove `research-admin` and `research_admin.py`;
- delete the `research-admin` client with the bootstrap admin;
- remove the `audit/` and `outbox/` directories.

The RI-1a gate is not restored automatically: re-deploying the RI-1a realm file into an empty state restores it. Nothing else depends on this service.
