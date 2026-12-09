# Decisions, assumptions and open questions

**Status values:**

| Status | Meaning |
|---|---|
| **approved** | By the operator (Phase 2 assignment, or earlier direction) |
| **adopted** | Made in RI-0 within the approved direction; reversible while contracts are 0.x |
| **proposed** | Needs operator approval |
| **open** | Undecided |

## Decisions

| ID | Decision | Status | Rationale and alternatives |
|---|---|---|---|
| D-01 | Keycloak is the identity service: realm `research`, confidential OIDC clients with code + PKCE, later the UNC broker | approved | Audit §7. Alternative: Authentik |
| D-02 | `principal_id`: 32 lowercase hex, administrator-only Keycloak attribute emitted as a claim, immutable and never reused; existing Spark Chat `users._id` reused for migrated accounts; **not** Keycloak `sub` | approved (immutable ids) / adopted (format) | Keeps NAS paths and database keys independent of the provider; matches existing Spark Chat directories |
| D-03 | MongoDB is authoritative for authorization data only; the persistent filesystem is authoritative for contents and hierarchy; no database tree | approved | Audit §8A; no competing source of truth |
| D-04 | One repository, modular components, no shared runtime package; single-file clients vendored into applications at integration | adopted | Audit §10. Alternative: per-component repositories (not justified for one operator) |
| D-05 | Service authentication: Unix sockets only, per-client bearer token plus `SO_PEERCRED` uid; applications act for a principal they authenticated through `X-Research-Principal` (trusted subsystem), only with the `act_for_principals` capability | adopted | Matches today's trust domain (one host); works for non-interactive callers (reconciler, spawner). Alternative: OAuth token exchange with per-request user tokens, which is stronger against a compromised application but adds Keycloak to every storage request. Revisit if applications ever run on other hosts. |
| D-06 | Contracts in JSON Schema 2020-12 and OpenAPI 3.1, validated offline with examples (valid and invalid) | adopted | Testable without services |
| D-07 | Platform username grammar `^[a-z][a-z0-9._-]{1,31}$` (Spark Chat's); JupyterHub handles keep their own grammar in `jupyterhub_username` | adopted | Usernames are display and login only |
| D-08 | Space kinds `personal`, `project`, `generated`, `home`; "Shared" is a view over grants, not a space; physical roots come from immutable ids and are relative to the configured root | adopted | Rename-proof; deployment-independent |
| D-09 | The authorization unit is the mountable directory; file shares are never mounted | approved (audit 9a) | |
| D-10 | Host-managed propagation is the preferred mount model; injection is the fallback; the host mount service makes no authorization decision and **pulls** plans from the storage service (pokes only accelerate) | approved (preference) / adopted (pull) | Pull keeps a single decision path and survives lost events |
| D-11 | Revocation is bounded staleness: detach, holder scan, notify, targeted restart, **holder termination after a hard deadline**, hub `max_age` backstop | proposed (termination step) | Without termination the bound is the server lifetime (spike §11). Proposed values: reconcile 30 s, plan TTL 60 s, grace 60 s, hard deadline 30 s |
| D-12 | Generated Results stored once in `generated:<pid>` (read-only) as the canonical bytes with a provenance manifest; publication to projects is an explicit copy | proposed | Removes the blob-plus-published-copy duplication (spike G6, G7). Alternative: keep Spark Chat's BlobStore and materialize lazily with a size cap |
| D-13 | Centralized trash journal and API; physical trash outside mounted directories; terminal deletions are recovered only from NAS snapshots | adopted (journal) / proposed (snapshot policy) | Spike C5, C9 |
| D-14 | NFS file handle is the primary identity key, with deny-on-mismatch; `CAP_DAC_READ_SEARCH` only in the storage service | adopted | Spike F4, I4 |
| D-15 | Paths are raw bytes (`fs_path`), with no Unicode normalization | adopted | Spike S8 |
| D-16 | Durable outbox with at-least-once delivery; consumers re-read authority; reconciliation is the guarantee; no broker | approved (audit §9) | |
| D-17 | research-infra runs its own `mongod` (authenticated) under `RI_STATE_ROOT`, never the shared 27017, in dev and acceptance | adopted | The shared instance is unauthenticated and hosts v1 |
| D-18 | Compose per component; the host mount service is a host systemd service | proposed | Requires a host installation at RI-5 |
| D-19 | RI-0 tooling: stdlib `unittest`, jsonschema ≥ 4.10, PyYAML (system packages, nothing installed); service implementation in Python 3.12, following Spark Chat's style (FastAPI likely for the storage API) | adopted (tooling) / proposed (service stack) | Avoids new frameworks |
| D-20 | Research data UID/GID: placeholder 61990 (spike value) in examples | open | Must not be 0 or 1000 (the operator's login) |
| D-21 | Production persistent root: a new root, or adoption of `/mnt/nas/research/spark-chat-v2` (it has a marker and Spark Chat's `users/<id>` layout) | open | Adoption avoids copying; a new root keeps Spark Chat untouched until INT-3 |
| D-22 | The persistent home is attached by the host mount service with flags at a host path, and the spawner binds that path (a bind clone keeps per-mount flags) | proposed | Docker bind options cannot set `nosuid` or `nodev`; to be verified in RI-2 |
| D-23 | **Storage configuration:** one environment-configured persistent root (`RI_STORAGE_ROOT`) read only by storage and hostmount; explicit `RI_STORAGE_MODE` (`external` or `local`, no default); marker and `storage_id` always required; external requires mount, fstype and source checks (Spark Chat semantics); separate scratch, state and views roots that may not overlap; fixed container paths; no site values in code | approved (operator requirement 2026-12-09) / adopted (details) | See `docs/STORAGE-CONFIGURATION.md` |
| D-24 | **Identity deployment (RI-1a):** Keycloak 26.8.2 and PostgreSQL 17.12-alpine3.25, pinned by multi-arch index digest; Compose project `ri-<env>-identity`; Keycloak `start` (production mode) on its own PostgreSQL over an internal network; port `127.0.0.1:8480` only (fixed in Compose); management/health port unpublished; secrets generated into `$RI_STATE_ROOT/identity/secrets` (0600); `restart: unless-stopped`; no host service | adopted | Latest releases with native arm64 on 2026-12-09 (`identity/README.md` "Versions"). Alternatives: Debian PostgreSQL image (larger), an optimized custom Keycloak image (faster start, but a locally built image instead of a pinned upstream digest; L-05) |
| D-25 | **`principal_id` assignment:** drawn from a CSPRNG and written at creation through the admin API only; the realm's declarative user profile makes `principal_id` admin-only (view and edit) and **required in the admin context**, with the contract pattern, and disables unmanaged attributes. Uniqueness and once-set immutability against administrators are enforced by the RI-1b CLI and audited by admin events, not by Keycloak | adopted | Verified live: creation without or with a malformed id is refused (400); users can neither read nor change it (account API, update-profile form, admin API); username changes keep it. Future UNC accounts are pre-registered by an administrator, never created automatically (`identity/README.md` "Principal identifiers") |
| D-26 | **Per-application gate in Keycloak:** each application client has its own browser flow that denies login when the user lacks `<client>.user` (conditional user role + deny access), in addition to the relying party's role check | **superseded by D-34 (RI-1b)** | Defence in depth: an unauthorized user never receives a token, so a misconfigured application cannot admit them, and an SSO session never carries access to another application. **Side effect (L-03):** Keycloak counts each denial as a failed login, so five attempts on an unauthorized application lock the user out of all applications for 300 s. Alternative: no gate, relying-party check only (tokens are then issued to every realm user) |
| D-27 | `account_type` (`research`, `demo`, `administrative`): admin-only Keycloak attribute, optional field of the `principal` contract; records intent, grants nothing. External collaborators are `research` accounts with only a local identity link | adopted | Needed to represent demo and administrative accounts explicitly; contracts are 0.x |
| D-28 | No Keycloak extensions (SPIs) in RI-1. Once-only immutability of `principal_id` against administrators stays a CLI rule plus admin-event audit | adopted (RI-1b: CLI rule, journal baseline and `verify`; L-02, L-12) | A custom validator or event-listener SPI could enforce it inside Keycloak, at the cost of building and maintaining a provider jar and a custom image |
| D-29 | Development state on this DGX lives under the operator's home (`~/.local/state/research-infra/dev/state`, env file `~/.config/research-infra/dev.env`, both 0600/0700), because `/srv/ri-dev` needs sudo; PostgreSQL runs as the owner of the state directory so state stays removable without sudo | adopted (dev only) | `deploy/env/dev-isolated.env.example` keeps `/srv/ri-dev` as the generic example. Production state location is D-21/RI-9 |
| D-30 | Username and e-mail are editable by administrators only (realm `editUsernameAllowed=true` with user-profile `edit: [admin]`; Keycloak 26 otherwise makes the username read-only for administrators too); first and last names are user-editable; login by e-mail disabled; no self-registration | adopted | Usernames are mutable but never identity (D-07); e-mail is not verified (no SMTP) and is never used for linking |
| D-31 | Access tokens carry `aud=<client>` (audience mapper); ID tokens carry only the client's own roles (`fullScopeAllowed=false`) | adopted | Keycloak 26.8 introspection refuses tokens whose audience lacks the caller (found in testing); least disclosure between applications |
| D-32 | Development scripts authenticate to the admin API with Keycloak's bootstrap **service client** (client-credentials grant), never a password grant; the bootstrap user is for the console | adopted (dev); **narrowed by D-35**: bootstrap only for maintenance and recovery | RI-1b replaces it with a least-privilege client in realm `research` |
| D-33 | Password policy: minimum 12, maximum 128, not the username or e-mail, history 3, no composition rules; brute force: 5 failures → 300 s (max 900 s), quick-failure 60 s, never permanent | **approved** (RI-1b assignment: keep current values; Q-18) | NIST SP 800-63B favours length over composition; temporary lockouts avoid permanent denial of service. Operator may prefer different values |
| D-34 | **Application authorization by the relying party (replaces the D-26 gate).** Keycloak authenticates any enabled account for any client; each application decides with `clients/oidc_rp.py`: validate signature, `iss`, `aud`/`azp`, `typ`, `exp`/`iat`/`nbf`, `nonce`, required claims, same principal in ID and access token, then require `<client>.user` (`admin` separately via `require_admin`), and create a session only from the returned `ApplicationGrant` | **approved** (RI-1b assignment; Q-17) | The gate's denials counted as failed logins (L-03). Verified live: 8 denials leave `numFailures=0`; 5 wrong passwords still lock. Tokens stay audience-scoped per client (D-31). Cost: an unauthorized user now receives a token, so an application that skips the check would admit them; the client is shared code so each application uses the same check |
| D-35 | **Least-privilege administrative client** `research-admin` in realm `research`: service account only, token 120 s, default scopes `basic roles service_account kc-admin-api`, no realm roles, realm-management `query-users view-users manage-users query-clients view-clients view-events view-identity-providers`. Secret in `$RI_STATE_ROOT/identity/secrets/research-admin.env` (0600, owner-checked), provisioned and rotated by `ri-identity configure` / `admin-client rotate` with the bootstrap client | adopted | Resolves L-04. 403 verified for master realm, realm settings, clients and secrets, IdPs, flows, impersonation, `realm-admin`/`manage-clients`/`manage-realm` grants. Residual: `manage-users` can delegate its own roles to a user (L-12). Alternative: Keycloak fine-grained admin permissions v2 (more configuration, same `manage-users` core) |
| D-36 | **Administrative audit journal** (answers Q-19): `$RI_STATE_ROOT/identity/audit/journal.jsonl`, contract `admin-audit-record`; intent and result per operation under one host `flock`, fsync, `prev_sha256` hash chain, refusal of secret-looking keys; `research-admin verify` reconciles Keycloak against it; `adopt` records accounts created elsewhere | adopted | Supplies `disabled_at`/`by`, `granted_at`/`by` and link metadata (L-08). Simple file over a database: one host, one operator group; integrity and retention limits documented (L-13). Shares the Keycloak database lifecycle; backed up with it in RI-1c |
| D-37 | **Realm migrations by `ri-identity configure`** (bootstrap credentials): idempotent comparison of the live realm with the realm file, `ri.realm.version` attribute (now 2), run by `up`. Proof: an RI-1a realm migrated in place has the same normalized fingerprint as a fresh deployment | adopted | Keeps `IGNORE_EXISTING` import (never overwrite accounts) while letting configuration evolve. Alternative: partial import (`OVERWRITE` would replace users and clients) |
| D-38 | **Explicit-only external linking:** realm first-broker-login flow `first broker login refuse` (deny access); links only by `research-admin link` with `(provider, subject)` and a recorded subject attribute; one external identity per principal enforced by the CLI (Keycloak does not, L-14); local accounts first-class | adopted | Verified with a disposable upstream realm: an unlinked identity with the same username and e-mail as an existing account is refused without creating or linking anything. UNC specifics remain Q-02/INT-6 |
| D-39 | **Initial passwords temporary by default** for every account type (`--permanent-password` only for demo accounts, or with a journaled `--justification`); generated passwords (CSPRNG, 24 characters) printed once and stored nowhere; no SMTP or e-mail recovery | adopted (Q-18) | The synthetic seed uses permanent passwords with a recorded justification, because tests log in non-interactively |
| D-40 | **Event outbox boundary:** `$RI_STATE_ROOT/identity/outbox/events.jsonl`, contract `event` (`principal.disabled`, `principal.enabled`, `application_access.changed`), written under the journal lock; no consumer and no delivery yet | adopted | Applications terminating their own sessions is future work (INT-1, INT-2; L-15); delivery pattern RI-3b (D-16) |
| D-41 | **Disposable acceptance environment for destructive tests:** env file `~/.config/research-infra/acc-identity.env`, project `ri-acc-identity`, port 8481, state `~/.local/state/research-infra/acc/state`. `lifecycle-test` refuses a realm with non-synthetic accounts | adopted | The dev service may hold operator-created accounts; it is migrated in place and never destroyed by tests |

## Assumptions (not verified)

| ID | Assumption |
|---|---|
| A-01 | NFS file handles from this Synology export stay stable across client remounts and NAS reboots (Q-11 tests it) |
| A-02 | Kernel 6.17 supports `open_tree`, `mount_setattr`, `move_mount` and `nosymfollow` in the host namespace as in the emulation (RI-2 tests it) |
| A-03 | ~~Keycloak runs on aarch64 within roughly 0.5–1 GiB~~ **Verified in RI-1a:** 664 MiB idle, 655 MiB peak during the acceptance suite (limit 1536 MiB); PostgreSQL 52–54 MiB |
| A-04 | A bind of a flagged mount retains `nosuid` and `nodev` inside a Docker container (D-22, RI-2) |
| A-05 | The NVMe scratch filesystem type allows a chosen quota mechanism (Q-15) |
| A-06 | User counts stay small (single host, a few dozen principals); the design does not target multi-host scale |

## Open questions

| ID | Question | Needed by |
|---|---|---|
| Q-01 | Hostnames and TLS for Keycloak and the applications | RI-9, INT-1 |
| Q-02 | UNC federation protocol, persistent identifier attribute, registration process (audit §7 list) | INT-6 |
| Q-03 | Revocation grace period and whether holder termination (D-11) is acceptable; hub `max_age` value | RI-5 |
| Q-04 | Data UID (D-20) and the treatment of existing JupyterHub homes (chown or legacy read-only) | INT-5 |
| Q-05 | Persistent root location (D-21) | RI-8 (acceptance root), INT-3 |
| Q-06 | Accept mountinfo disclosure of export paths and sharer ids (spike I5), or add opaque intermediate directories | RI-5 |
| Q-07 | Jupyter delete: route to the storage trash (proposed) or disable trash on `/research` | RI-7 |
| Q-08 | Generated Results single-copy model (D-12) and size cap | RI-6 |
| Q-09 | Hard-linked files: keep hidden (Spark Chat today) or show read-only | RI-3a |
| Q-10 | Root cause of spike I11 (NAS or host rule); `ip_unprivileged_port_start` in research containers | RI-8 |
| Q-11 | Handle stability across NAS reboot, client remount and firmware update | RI-3c |
| Q-12 | Image additions (AnnData, rsync) for regression tests | RI-8 |
| Q-13 | Course materials (`/srv/shared`): keep application-curated, or become a project mounted read-only | INT-4 |
| Q-14 | Is Spark Chat v1 in scope for identity consolidation (assumed not) | — |
| Q-15 | Scratch limit enforcement: monitor only, XFS project quotas, or loop images | RI-5 |
| Q-16 | Quotas on the persistent root (NAS shared-folder quota or service accounting) | RI-9 |
| Q-17 | ~~Keep the Keycloak per-application gate (D-26), or rely on the relying-party role check~~ **Resolved (RI-1b): relying-party check, D-34** | — |
| Q-18 | ~~Password and lockout values; temporary initial passwords~~ **Resolved (RI-1b): values kept (D-33), temporary by default (D-39)** | — |
| Q-19 | ~~Where the audit log lives~~ **Resolved (RI-1b): `$RI_STATE_ROOT/identity/audit/journal.jsonl`, D-36** | — |
| Q-20 | How remote operators reach the loopback-only admin console and run `research-admin` before RI-9 (SSH to the host assumed; still open) | RI-9 |
| Q-21 | Should `external-collaborator` become its own `account_type` value (today `research`, distinguished only by the journal's `created_as`, L-16) | INT-6 |
| Q-22 | Per-administrator authentication for `research-admin` (today one shared service client; `actor` is self-asserted, L-11), and journal retention / off-host copy (L-13) | RI-9 |

## Deviations from the approved direction (to review)

1. **Pull-based mount desired state (D-10).** The audit described the storage service calling the hub to stop servers. Here the host mount service pulls plans and the storage service only pokes it. Stopping servers becomes the last step of the escalation rather than the primary mechanism. This is consistent with the approved preference for host-managed propagation.
2. **Holder termination (D-11).** This is a new enforcement step, proposed and not approved.
3. **Generated Results single copy (D-12).** It changes the spike's copy-publication prototype.
4. **Persistent homes moved under the research root as space kind `home` (D-08, D-23).** This follows the 2026-12-09 storage requirement. Today's JupyterHub homes live under the hub's own NAS root, and moving them belongs to INT-5.
5. **Local mode is explicit (D-23).** This tightens Spark Chat's behaviour, where an unset required mount implies local storage.
6. **No deployment files (Compose, systemd) were created in RI-0.** Only plans and env examples exist, to avoid shipping untested configuration. Each component's deployment files arrive with its milestone. RI-1a added the first: `identity/compose.yaml`.
7. **No code was extracted from Spark Chat yet.** The audit's layout suggested extracted modules under `storage/`. That copy happens in RI-3a at a recorded commit.
8. **RI-1a: Keycloak-side application gate (D-26).** The roadmap asked only for client roles; the gate is an addition with a documented side effect, proposed for approval.
9. **RI-1a: `account_type` contract field (D-27)** and editable usernames for administrators (D-30).
10. **RI-1b: the gate of item 8 was removed** in favour of the relying-party check (D-34), as directed by the RI-1b assignment.
11. **RI-1b: new contract `admin-audit-record`** (D-36) and a realm migration mechanism (D-37), neither in the original roadmap.
