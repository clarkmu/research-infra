# research-infra

Independent research infrastructure for the DGX Spark research applications (Spark Chat V2 and JupyterHub/JupyterLab). It will provide:

- **Centralized authentication.** Keycloak, with local accounts now and UNC ONYEN federation later. Every principal has an immutable platform `principal_id`. Access is granted per application.
- **Research storage authorization.** A MongoDB-backed storage service: Personal, Projects, Shared, Generated Results, recoverable Trash, and stable file references verified against physical identity. One decision point serves every application.
- **Native filesystem access.** A host mount service gives running computational containers native mounts of exactly what they are authorized for, granted and revoked dynamically with a documented staleness bound. Python, R, notebooks and terminals use ordinary paths. Each container has private scratch.

No FUSE, no per-user POSIX ACLs, no orchestration system.

## Current status

**RI-0 (foundation and contracts), RI-1a (development identity service), RI-1b (account administration), RI-1c (identity backup, recovery and upgrade validation), RI-2 (host mount propagation, accepted), RI-3a (storage engine and root validation) and RI-3b (centralized storage authorization and API) are complete. RI-3c (stable file identity and durable references) is implemented (NAS remount stability verified by the operator) and awaits operator review.** A development Keycloak runs on `127.0.0.1:8480` with synthetic accounts and synthetic clients only, administered with `identity/bin/research-admin`. A dev storage root is initialized; a dedicated dev MongoDB and the storage API (`ri-dev-storage`, Unix socket only, no published port) run with synthetic clients and principals. Neither application has been integrated or changed.

| Area | State |
|---|---|
| Architecture, boundaries, authority | `docs/ARCHITECTURE.md` (proposed) |
| Contracts | 21 JSON Schemas, 2 OpenAPI documents (storage API 0.3.0), 100 examples; validated offline (`scripts/test.sh`) |
| Identity (RI-1a, RI-1b, RI-1c) | Keycloak + PostgreSQL dev deployment, realm as code; `research-admin` CLI with a least-privilege admin client and an audit journal; relying-party authorization client `clients/oidc_rp.py`; backup, verification, restore and upgrade procedure with recovery and upgrade drills; live acceptance tests (`identity/README.md`) |
| Storage configuration | Explicit storage modes, fail-closed rules, 3 environment examples (`docs/STORAGE-CONFIGURATION.md`, `deploy/env/`) |
| Storage engine (RI-3a) | Physical root validation (local and NAS), controlled initialization, canonical layout, descriptor-relative no-overwrite file operations, structured errors, dedicated MongoDB; offline and live acceptance tests (`storage/README.md`) |
| Storage authorization and API (RI-3b) | One decision point (owner, project, share), delegated principals with status verification, identity-pinned read-only sharing, projects, event outbox, MongoDB collections with validators; FastAPI service on a Unix socket with token + `SO_PEERCRED` authentication, in a confined container; offline and live acceptance (`docs/ARCHITECTURE.md` §11, `storage/README.md`) |
| Stable identity (RI-3c) | Durable references (`file_refs`) bound to the kernel handle's object part, found after renames and moves by a capability-free in-space search; ref-bound sharing that follows renames and suspends on replacement or deletion; owner re-confirmation; `/v1/refs` routes; no `CAP_DAC_READ_SEARCH` (`docs/ARCHITECTURE.md` §13) |
| Spike findings | Tracked requirements SF-01 to SF-17 (`docs/SPIKE-FINDINGS.md`); RI-3a and RI-3c results recorded there |
| Roadmap | `docs/ROADMAP.md`. **Next: RI-3d, centralized trash and uploads** (after operator review of RI-3c). |
| Deployment and rollback | `docs/DEPLOYMENT-AND-ROLLBACK.md` (plan) |
| Decisions and open questions | `docs/DECISIONS.md` |

## Architecture at a glance

```text
 Browser ──► Spark Chat ──OIDC──┐                ┌──► Keycloak + PostgreSQL   (identity/)
         ──► JupyterHub ──OIDC──┤                │
                                │ unix socket    │
 Spark Chat ───────────────────►│ storage service (storage/) ──► MongoDB research_storage
                                │   spaces · projects · shares · refs · trash · generated
                                │   mount plans (derived) · outbox
 JupyterHub spawner ──views────►│ hostmount (hostmount/, root, host ns) ──pull plan──► storage
                                         │ open_tree+mount_setattr+move_mount
                                         ▼
   research container: /research (rslave view: Personal, Projects/*, Shared/*/*, Generated)
                       /home/student (persistent home)   /srv/scratch (private scratch)
                                         │ native I/O
                                         ▼
   $RI_STORAGE_ROOT (NAS or local, validated, fail closed)   $RI_SCRATCH_ROOT   $RI_STATE_ROOT
```

Mermaid diagrams (components, spawn and grant, revocation, login) are in `docs/ARCHITECTURE.md`.

## Repository layout

```text
contracts/    schemas/ (JSON Schema 2020-12), openapi/ (3.1), examples/{valid,invalid}/
identity/     Keycloak deployment (compose.yaml), realm as code (realm/), operator script
              (bin/ri-identity), research-admin CLI (bin/research-admin), live tests  (RI-1)
storage/      research storage engine (RI-3a), later the service                (RI-3, RI-4, RI-6)
hostmount/    host mount service                                               (RI-5, gated by RI-2)
clients/      vendored storage/hostmount clients, Jupyter Server extension     (RI-3b, RI-5, RI-7)
deploy/       env/ examples (DGX NAS, local workstation, isolated dev); Compose/systemd per milestone
scripts/      test.sh, validate_contracts.py, storage_config.py, production-snapshot.sh
tests/        isolated unit tests (stdlib unittest, isolation guard)
docs/         ARCHITECTURE, STORAGE-CONFIGURATION, SPIKE-FINDINGS, ROADMAP,
              DEPLOYMENT-AND-ROLLBACK, DECISIONS, CURRENT-WORK
```

## Development approach

- **Contracts first.** Every interface is a schema or OpenAPI document with valid and invalid examples. Services are built to the contracts milestone by milestone.
- **Independent of the applications.** Isolated `dev` and `acceptance` environments use synthetic data and disposable roots (`ri-dev-*` / `ri-acc-*` names and labels). Integration is a separate, approved, reversible phase.
- **Spark Chat patterns reused:** one authorization point; 404 for anything not visible; fail-closed root validation by marker and mount identity; env-file configuration; isolated tests that cannot reach infrastructure.
- **Small:** Python 3.12 and the standard library where possible; no new frameworks for the foundation.

```sh
scripts/test.sh                                      # contracts + unit tests (offline)
scripts/storage_config.py deploy/env/dev-isolated.env.example
scripts/production-snapshot.sh > before.txt           # read-only; diff after each assignment
identity/bin/ri-identity up | status | test | down    # dev identity service (infrastructure tests)
identity/bin/ri-identity backup create | verify | list # identity backups (RI-1c); restore into a new environment
identity/bin/research-admin list | show | create ...  # account administration
```

Requirements: Python ≥ 3.12, jsonschema ≥ 4.10, PyYAML (the system packages on the DGX suffice).

## Sources

- Architecture audit: `~/code/agent-reports/research-infra/architecture-audit-2026-12-08T212607.md`
- Filesystem compatibility spike: `~/code/spark-chat-v2/claude-response.md`, with scripts and logs in `~/code/agent-reports/research-infra/fs-spike-20261209/`
