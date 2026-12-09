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

## Assumptions (not verified)

| ID | Assumption |
|---|---|
| A-01 | NFS file handles from this Synology export stay stable across client remounts and NAS reboots (Q-11 tests it) |
| A-02 | Kernel 6.17 supports `open_tree`, `mount_setattr`, `move_mount` and `nosymfollow` in the host namespace as in the emulation (RI-2 tests it) |
| A-03 | Keycloak runs on aarch64 within roughly 0.5–1 GiB (RI-1a measures it) |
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

## Deviations from the approved direction (to review)

1. **Pull-based mount desired state (D-10).** The audit described the storage service calling the hub to stop servers. Here the host mount service pulls plans and the storage service only pokes it. Stopping servers becomes the last step of the escalation rather than the primary mechanism. This is consistent with the approved preference for host-managed propagation.
2. **Holder termination (D-11).** This is a new enforcement step, proposed and not approved.
3. **Generated Results single copy (D-12).** It changes the spike's copy-publication prototype.
4. **Persistent homes moved under the research root as space kind `home` (D-08, D-23).** This follows the 2026-12-09 storage requirement. Today's JupyterHub homes live under the hub's own NAS root, and moving them belongs to INT-5.
5. **Local mode is explicit (D-23).** This tightens Spark Chat's behaviour, where an unset required mount implies local storage.
6. **No deployment files (Compose, systemd) were created in RI-0.** Only plans and env examples exist, to avoid shipping untested configuration. Each component's deployment files arrive with its milestone.
7. **No code was extracted from Spark Chat yet.** The audit's layout suggested extracted modules under `storage/`. That copy happens in RI-3a at a recorded commit.
