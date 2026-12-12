# Roadmap

Each milestone is one assignment that can be completed and validated on its own.

**Accelerated plan (operator directive, 2026-12-11; D-83).** Simplify, conserve effort and reach a working integrated deployment. Remaining work, in order:

1. **Finish essential storage functionality:** RI-3d, trash and resumable uploads. **Done (2026-12-11).**
2. **Virtualized filesystem and host mount service** with the mechanism RI-2 validated: mount plans (RI-4) and the host mount service (RI-5), as one assignment.
3. **Integrate Spark Chat** (INT-1, INT-3).
4. **Integrate JupyterHub and verify interoperability** (RI-7, INT-2, INT-4; the RI-8 end-to-end checks as needed).

Application integration (steps 3 and 4) starts only with explicit operator approval of each phase. RI-6 (Generated Results), RI-8 and RI-9 are folded into those steps where they are needed, not run as separate comprehensive milestones. Earlier ordering text below is kept for the record.

**Gate.** RI-2 passed (operator runs, 2026-12-10); the host mount service builds on its mechanism.

## Status checkpoint (2026-12-12)

| Area | State |
| --- | --- |
| Independent research infrastructure (identity, storage, host mount service) | **Complete** |
| Surtr (Spark Chat) integration, INT-1 | **Complete** |
| JupyterHub integration, INT-2 | **Complete** |
| NAS deployment (D-95) | **Complete**: `/mnt/nas/research/research-infra/persistent`; both apps and the host mount service switched |
| Universal logout | **Implemented and accepted** (browser single logout 36/36) |
| Surtr branding (D-96) | **Complete**, including the sidebar banner (spark-chat-v2 `189127d`) |
| OpenShift deployment (D-97, D-98) | **Prepared, blocked by institutional networking**: the restricted ingress and nftables allowlist are live; no permanent OpenShift resources; tag `openshift-deployment-prepared-20261212` |
| Direct HTTPS (D-99) | Feasibility done: subpaths rejected; separate hostnames viable; OpenShift recommended |
| External deployment | **Pending** operator approval and network access (`docs/DEPLOYMENT-DEP1.md` §6) |
| Demo preparation | **Remaining**: demo accounts and script, a walk-through rehearsal at the final URLs |

**Post-demo TODO:**
- a dedicated EgressIP for dept-tcs (then a single /32 allowlist);
- the storage API refreshing the client registry before the peer-uid check;
- recording the `int1-disabled` journal gap;
- still open: D-20 (production data UID) and NAS export hardening (root squash).

## Rules for every milestone

- **Data.** Synthetic data only, in `dev` or `acceptance` environments:
  - disposable roots;
  - container and Compose names prefixed `ri-dev-` or `ri-acc-`;
  - label `org.research-infra.env`;
  - only containers that carry the label are ever removed.
- **Production stays untouched.**
  - Never change Spark Chat or JupyterHub source, their services, databases, NAS trees, firewall rules or host packages, unless a milestone explicitly says otherwise *and* the operator approves.
  - Run `scripts/production-snapshot.sh` before and after; the diff must be empty.
- **Isolated tests:** `scripts/test.sh` passes, with no network, Docker or database access. Infrastructure tests are separate and invoked explicitly, as in Spark Chat.
- **Spike regressions:** a spike regression test (`docs/SPIKE-FINDINGS.md`) closes a requirement only when it runs against the real implementation.
- **Storage configuration:** every storage-touching milestone passes the hooks in `docs/STORAGE-CONFIGURATION.md`:
  - it runs in both `external` and `local` modes with only the env file changed;
  - it fails closed with no local-disk writes when a required mount or marker is wrong;
  - overlapping roots are refused;
  - container paths are identical across modes.
- **Records:** update `docs/CURRENT-WORK.md` and `docs/DECISIONS.md`.

---

## RI-0: Repository foundation and contracts. **Done**

| | |
|---|---|
| Scope | Repository structure; architecture and boundaries; contracts (JSON Schema, OpenAPI) with examples; spike findings register; storage configuration model and three env examples; roadmap; rollback requirements |
| Dependencies | Audit, spike |
| Deliverables | This repository at its first commit |
| Acceptance | `scripts/test.sh` passes (contracts validate; valid and invalid examples behave; config rules hold); production snapshot unchanged |
| Security | No secrets; no services |
| Rollback | Delete the repository; nothing depends on it |
| Exclusions | Any service implementation, deployment or integration |

## RI-1: Identity service (in progress)

Split into three small assignments.

### RI-1a: Keycloak development deployment, realm as code. **Done (2026-12-09)**

**Result.** `identity/` (runbook in `identity/README.md`): Keycloak 26.8.2 + PostgreSQL 17.12 on `127.0.0.1:8480`, realm `research` as code, synthetic accounts, 17 live acceptance checks and a lifecycle test, all passing; offline checks in `scripts/test.sh`. Additions beyond the plan, for approval: a Keycloak-side per-application gate (D-26, with lockout side effect L-03; removed in RI-1b, D-34), the `account_type` attribute (D-27), administrator-only username edits (D-30), access-token audience (D-31). Measured: Keycloak 664 MiB idle, PostgreSQL 54 MiB, 53 MB database, ~32 s to healthy from empty state.

| | |
|---|---|
| Scope | `identity/compose.yaml` (Keycloak + dedicated PostgreSQL, images pinned by digest, aarch64), `ri-dev` project; loopback-only port (proposed `127.0.0.1:8480`); realm `research` from a versioned import file (password policy, brute-force detection, admin-only `principal_id` user attribute, protocol mapper emitting `principal_id`, client roles); two test clients (`spark-chat-test`, `jupyterhub-test`) with code + PKCE; `RI_STATE_ROOT`-based data volume |
| Dependencies | RI-0 |
| Deliverables | Compose file, realm import, env template (`RI_IDENTITY_*`), `identity/README.md` runbook |
| Acceptance | Start from empty state twice with identical realm; a scripted OIDC code + PKCE login of a synthetic user yields an ID token that validates against `contracts/schemas/token-claims.schema.json`; a user cannot read or write `principal_id` through the account console or API; 5 wrong passwords lock the account; Keycloak memory measured on the DGX |
| Security | Admin console on loopback only; generated admin credential in a 0600 file under `RI_STATE_ROOT`; no production users; HTTP only on loopback in dev (TLS is RI-9) |
| Rollback | `docker compose down -v` on the `ri-dev` project; no other effect |
| Exclusions | Production deployment, TLS hostnames, UNC federation, any application change |

### RI-1b: `research-admin` CLI. **Done (2026-12-09)**

**Result.** `identity/bin/research-admin` (runbook `identity/README.md`): all account types, CSPRNG or supplied `principal_id` with duplicate refusal, rename, temporary/permanent/generated passwords, unlock, disable (sessions ended, refresh rejected) and enable, application `user`/`admin` grants, explicit external links, `adopt`, `audit`, `verify`, JSON output and fixed exit codes. Least-privilege service client `research-admin` (D-35); the RI-1a gate replaced by the relying-party check `clients/oidc_rp.py` (D-34); explicit-only brokering (D-38); audit journal with hash chain and event outbox (D-36, D-40, contract `admin-audit-record`); realm migration `ri-identity configure` (D-37, realm version 2). Evidence: 27/27 live checks on dev and on the disposable acceptance environment, lifecycle test (migrated realm fingerprint = fresh deployment), 89 offline tests. The dev realm was migrated in place and its RI-1a accounts reconciled without changing any id.


| | |
|---|---|
| Scope | Host CLI over the Keycloak admin API: `principal create`, `show`, `list`, `disable` (disable + logout all sessions + outbox hook stub), `enable`, `set-username`, `grant`/`revoke` app roles, `link-external` (pre-registration only), `unlink`; `principal_id` generation (32-hex) and immutability checks; JSON output validated against `principal`, `identity-link` and `application-access`. **From RI-1a:** the only creation path (draw id, check uniqueness with `?q=principal_id:`, create with `principal_id` and `account_type` in one call); refuse any change to an existing `principal_id`; an append-only audit log that supplies `disabled_at`, `granted_at` and `granted_by`, which Keycloak does not record (L-08, Q-19); a dedicated least-privilege admin client in realm `research` replacing the bootstrap client (L-04); decide the gate (Q-17) and password values (Q-18); reuse `identity/scripts/kc.py` |
| Dependencies | RI-1a |
| Acceptance | Each command against `ri-dev` Keycloak; disable ends an active session (refresh fails) within the documented bound; `principal_id` unchanged by username rename; no auto-linking path exists (first-broker-login flow configured to refuse) |
| Security | The CLI authenticates with a dedicated admin client (least-privilege realm-management roles), with its secret in 0600; audit log of every change |
| Rollback | Remove the CLI; Keycloak state is disposable |
| Exclusions | Importing real Spark Chat or JupyterHub accounts; password hash import |

### RI-1c: Identity backup, restore and upgrade drill. **Done (2026-12-09)**, see result notes

**Result.** `ri-identity backup create|verify|list|checkpoint`, `restore`, `journal-checkpoint` (`identity/scripts/backup.py`, runbook `identity/README.md`): `pg_dump` authoritative backup with journal, outbox and supplementary partial export, versioned manifest (contract `identity-backup-manifest`), staging and atomic publish, independent checkpoint; online consistency model under the shared administrative lock with admin-change detection (D-43); restore into empty isolated environments only, with credential recovery, session invalidation and journaled rotation (D-44); upgrade procedure and rollback by restore (D-46); retention policy (D-45); FGAP v2 investigated (D-47, proposed). Evidence and measurements: `docs/CURRENT-WORK.md`.

**Additions from RI-1b:** back up and restore the audit journal and outbox together with the database (consistency check: `research-admin verify` after restore); rotate the `research-admin` secret as part of the drill; carry `ri.realm.version` through export and restore; decide journal retention and an off-host copy (L-13, Q-22).

| | |
|---|---|
| Scope | `pg_dump` plus realm export script; restore into an empty `ri-acc` instance; documented upgrade procedure between two pinned Keycloak versions |
| Acceptance | Restored realm issues tokens for the same principals with the same `principal_id`; the drill timed and recorded |
| Rollback | Disposable |
| Exclusions | Production backups |

## RI-2: Host-level mount propagation validation (operator-run, gate for RI-5). **Done (2026-12-09), accepted by the operator (2026-12-10)**

**Result notes.** Two operator runs. Run 1 (`ri2-20261210T010219Z-9e437f`): 25 PASS, 4 FAIL, 2 ERROR, 4 INFO; it exposed finding H-1 and five harness defects. Run 2 (`ri2-20261210T012150Z-14554b`, corrected harness): **33 PASS, 1 FAIL (REVOKE-1 sampling defect, semantics passed), 4 INFO**. Cleanup was verified after both runs and the production snapshot is identical. Details: `docs/SPIKE-FINDINGS.md` §RI-2.
- **Demonstrated on the host:**
  - propagation into running unprivileged containers (`rslave`), synchronous with the mount syscall;
  - atomic read-only grants: 7 779 grant/withdraw cycles under a concurrent write hammer, 0 writes;
  - P3 reproduced as unsafe (legacy bind + remount leaves the container copy writable);
  - kernel APIs (`open_tree`, `mount_setattr` incl. `nosymfollow`, `move_mount`, `fsmount`, `openat2`);
  - containment with a private views root (no view mount in any other namespace);
  - exact class flags, D-22, Python, R and NumPy continuing with no restart;
  - personal isolation, projects on local disk and NAS, Generated Results as one physical file;
  - symlink and race safety of preparation; busy withdrawal with holder detection and targeted termination;
  - container isolation and the NAS network controls (internal network: no route; bridges: host rule);
  - failing closed on a missing mount or a wrong identity.
- **Findings carried to RI-5:** D-48 to D-52, H-1 to H-6. AnnData unverified (in no local image).

| | |
|---|---|
| Scope | Re-run spike P1–P5 and D, R tests on the **real host mount namespace**, with sudo, against a disposable root and scratch: shared view tmpfs under a disposable `RI_VIEWS_ROOT`, container bound `rslave`, grants by a host root process using `open_tree` + `mount_setattr` + `move_mount`; verify flags in the container's mountinfo; the P3 legacy path must be shown unsafe and refused; home attach-then-bind flag retention (D-22) |
| Dependencies | RI-0; operator with sudo; a maintenance window is not required (disposable resources only) |
| Deliverables | `scripts/host-propagation-test/` (prepared by an agent, run by the operator), log, report |
| Acceptance (met) | P1, P2, P4 PASS on the host; P3 reproduced and refused by the procedure; flags (`ro,nosuid,nodev,nosymfollow`) verified inside an unprivileged JupyterLab container; revocation holders detected; cleanup leaves no mounts (`findmnt` diff) |
| Security | Disposable paths only; never under an existing application root; cleanup script with `umount -R` of the disposable view root only |
| Rollback | Cleanup script; a reboot also clears tmpfs views |
| Exclusions | Installing the host mount service; touching `jupyterhub-dev` containers |
| If it fails | Adopt the demonstrated injection fallback (D-10) and re-plan RI-5 |

## RI-3: Storage service core

Developed in research-infra by **copying** the relevant Spark Chat modules (root validation, `safefs`, file space, access) at a recorded commit. Spark Chat itself is not modified. RI-3a copied and adapted them at Spark Chat V2 `c07675bf` (`storage/README.md` "Reuse"); `access` is left for RI-3b.

### RI-3a: Storage engine and root validation. **Done (2026-12-10)**, see result notes

**Result notes.**
- `storage/research_storage/` (config, rootcheck, mounts, initroot, layout, safefs, operations, service, engine, errors, cli), `storage/bin/ri-storage`, contract `storage-root-marker`, `error.category`.
- Offline: 58 engine tests (`tests/test_storage_engine.py`), full suite 184 tests OK.
- Live `storage/scripts/acceptance.py` final run `ri3a-20261210T210540Z-c6957d`: **78 PASS, 0 FAIL, 6 INFO** on a local ext4 root and a disposable NAS (NFSv3) directory. It covers:
  - every validation case, including external mode pointed at a local directory that holds a valid root (zero files changed) and a missing required mount (zero files created);
  - wrong source and wrong fstype;
  - all operations with no-replace on both filesystems: `RENAME_NOREPLACE` on ext4, link/reserve on NFSv3;
  - EROFS in a read-only container bind;
  - symlink, traversal and concurrent-replacement attacks;
  - 1 GiB (local) and 512 MiB (NAS) streamed with 0 MiB RSS growth.
- An intermediate run (`…210018Z-804a73`) had 1 FAIL: an intermittent NFS `.nfs*` entry made staging cleanup fail and its error replaced the real one. Fixed (cleanup retries briefly, never raises, leftovers go to `sweep-staging`) and re-verified: 4 further NAS runs and the final run passed.
- MongoDB `db_test.py`: 11/11 PASS on a disposable `ri-acc-ri3a-db` environment (first run 10/11: a wrong expectation about `listDatabases`, corrected).
- Spike S4–S9, C1, C2 and C4 are covered by these regressions. **Deviation:** MongoDB was deployed here (assignment), not in RI-3b (DECISIONS deviation 14).

| | |
|---|---|
| Scope | Package `storage/research_storage/`: configuration via `scripts/storage_config.py` logic; root validation for both modes (marker, `storage_id`, required mount by `mnt_id`, fstype, source; descriptor-relative operations); provisioning of the layout; listing with per-item support reasons; no-replace rename via `link`+`unlink` and directory lock protocol; `fs_path` bytes end to end; torn-read detection; failed-copy cleanup |
| Dependencies | RI-0 |
| Acceptance | Spark Chat's storage tests ported and passing; spike S4–S9, C1, C2, C4 as regressions on a disposable NFS root **and** a local root; with the required mount absent or the marker missing: zero files created anywhere (checked by a before/after tree listing of the underlying directory) |
| Security | Runs as the data UID; no network; fail closed |
| Rollback | Disposable roots |
| Exclusions | API server, authorization, stable identity, trash lifecycle, uploads, publication, mount authorization (MongoDB was moved in by the RI-3a assignment) |

### RI-3b: Authorization model and API. **Done (2026-12-10)**, pending operator review; see result notes

**Result notes.**
- `storage/research_storage/{authz,principals,serviceauth,metadata,mongorepo,outbox,api,httpapi,server,healthcheck,reconcile}.py`; collections and validators `storage/mongodb/collections.json` (schema 2); image `storage/api.Dockerfile` + `storage/requirements-api.lock`; Compose service `api`; CLI `api`, `api client`, `principal`, `authz reconcile`; client `clients/storage_client.py`; OpenAPI 0.2.0; `share-grant` and `principal-status` contracts extended (DECISIONS deviations 16–19; D-60 to D-69).
- Offline: 42 tests in `tests/test_storage_authz.py`; full suite 226 tests OK.
- Live `storage/scripts/api_acceptance.py` final run `12101735`: **261 checks, 0 failed** (local 135, NAS 126), each fixture with its own MongoDB and API (`~/code/agent-reports/research-infra/RI-3b-evidence/`). Earlier runs exposed real problems, fixed: the image set an unknown `RI_*` variable (refused at start); 16 concurrent clients hit `capacity_exhausted` (D-68); the container's NFS mount source must name the bound subdirectory (D-67). They also exposed harness errors, corrected: a probe uid that was in fact registered; a server reset counted as not refused; an event limit above the maximum; a root-loss check that ignored the engine's 10 s probe; and a revocation check that classified reads by completion instead of start time. A dedicated 30-cycle NAS stress then showed that no read started after a revoke returned succeeded (4 672 reads).
- RI-3a regressions re-run: acceptance 78 PASS, 0 FAIL (NFS staging cleanup included); `db_test.py` 11/11.
- Capacity: with 8 engine workers and fail-fast admission, 16 concurrent clients got 313 of 800 `capacity_exhausted`; a bounded 2 s admission wait (D-68) gave 0.
- NFS bind subtlety: inside a container an NFS bind of a subdirectory reports source `server:/export/<subdir>` (D-67).
- Dev: `ri-dev-storage-api` running beside `ri-dev-storage-mongodb`.
- Not done, by scope: stable references (RI-3c), trash, deletion and uploads (RI-3d), mount plans (RI-4), any application connection, Keycloak status source (RI-8).

| | |
|---|---|
| Scope | Collections in MongoDB `research_storage` (the instance exists since RI-3a, D-54; never the shared 27017); spaces, projects, membership, shares; the single `access` decision point (principal-keyed); Unix-socket API per `storage-v1.openapi.yaml`; service tokens plus `SO_PEERCRED`; principal-status mirror (stub source until RI-8); outbox |
| Dependencies | RI-3a |
| Acceptance | Response bodies validate against the contracts; another principal's resources return 404; revocation effective at the next request; stale status mirror means delegated access denied; token without `act_for_principals` refused; refuses to start against a database named `spark_chat` or `spark_chat_v2` |
| Rollback | Disposable |
| Exclusions | Mount plans, references, trash |

### RI-3c: Stable file identity. **Done, accepted by the operator (2026-12-11)**

| | |
|---|---|
| Status | **Implemented (2026-12-10)**, accepted with its documented limitations (2026-12-11); NAS client remount verified by the operator run (Q-11: reboot and firmware remain). Resolver without `CAP_DAC_READ_SEARCH` (D-72); identity compared on the handle's object part (D-73); `pinned_path` retired (D-70). ARCHITECTURE §13 |
| Scope (as assigned) | Handle-bound references and file shares; resolver with `CAP_DAC_READ_SEARCH` (service container only); transitions; `ref.identity_mismatch` events. From RI-3b: `identity_binding: ref` share grants beside `pinned_path` (D-64), created from `ref_id`; decide migration or removal of development `pinned_path` grants (Q-27); rename-following for shared folders and files, through the same `Policy` share source and `engine_target`, never a second decision point; share suspension and re-confirmation through ref transitions; enable sharing in production only with `ref` grants |
| Acceptance | Spike F1–F8 regressions: F2, F3, F8 now **deny**; F7 repaired; handles verified stable across a NAS client remount (Q-11); RI-3b's rename, replacement and concurrent-modification share tests re-run with `ref` grants (rename followed, replacement denied) |
| Security | The capability is confined to the storage container; containers lack it (I4 re-run) |
| Exclusions | Periodic scanner beyond marking |

### RI-3d: Centralized trash and uploads. **Done (2026-12-11)**, pending operator review

**Result notes.**
- `storage/research_storage/lifecycle.py` (trash journal, restore, purge, crash recovery; resumable uploads), trash and upload operations in `operations.py`; OpenAPI 0.4.0 (8 new operations), contract `upload`; `research_storage` schema 4 (`trash`, `uploads`); image `ri-storage-api:0.4.0`; client helpers; dev upgraded (D-80 to D-82).
- Spark Chat reuse: its trash journal and restore semantics and its tus upload staging, prefix proof and link publication.
- Offline: 17 new tests (`tests/test_storage_trash_uploads.py`); suite 286 tests OK.
- Live `storage/scripts/ri3d_acceptance.py`: local 59/59 and NAS 59/59 checks pass (trash workflows and refusals; references and shares across trash, restore and purge; 160 MiB local / 96 MiB NAS uploads in checksummed chunks; an upload interrupted mid-chunk and resumed across an API restart; conflicts; cancellation; reconcile clean).

| | |
|---|---|
| Scope | Trash journal and physical trash outside mounted directories; restore never overwrites; purge; tus uploads staged under the persistent root |
| Acceptance | Trash and restore in both modes; references and shares follow trash and restore; resumable uploads with interruption, conflicts and isolation of incomplete uploads |
| Exclusions | Jupyter integration (RI-7); automatic purge and quotas (Q-34) |

## RI-4: Mount planning and events (combined with RI-5 under the accelerated plan). **Done (2026-12-11)**, pending operator review: `GET /v1/principals/{pid}/mount-plan` (D-84), events polled by the host (no push)

| | |
|---|---|
| Scope | `GET /v1/principals/{pid}/mount-plan` (Personal, home, projects rw/ro, folder shares ro, Generated) with `grants_version`, `valid_until` and stable `entry_id`; event delivery (poll plus push with retry) |
| Dependencies | RI-3b, RI-3c |
| Acceptance | Every plan validates against `mount-plan.schema.json` and its cross-field rules; flag rules hold for all bases; membership, share and archive changes increment `grants_version` and emit events; plan for a disabled principal is empty |
| Exclusions | Applying plans |

## RI-5: Host mount service. **Implemented (2026-12-11)**, pending operator review and approval to install: `hostmount/` (D-85, D-86); disposable emulated acceptance 48/48; unit and install/uninstall prepared, not installed; Keycloak principal-status source (D-87). Holder termination and the escalation ladder were dropped by operator directive

| | |
|---|---|
| Scope | `hostmount/`: root host service (systemd unit, installation only with approval) on a Unix socket; views under `RI_VIEWS_ROOT`; derives home and scratch host paths from storage-config; attach with atomic flags; source handle check; container pinning by cgroup id and pidfd; mountinfo verification; reconciler (periodic plus poke); holder scan; escalation ladder (D-11); scratch creation, capacity checks, cleanup; reconciliation reports |
| Dependencies | RI-4; **RI-2 PASS required for acceptance** |
| Acceptance | Spike D1–D5, P1–P5, R1–R7, S1/S2, I1–I9, W2 and the RI-2 host tests (PROP-1..3, SHARE, REVOKE-1..3, ATOMIC, PATH, NAS-1) against the real service in `ri-dev`; views root private and verified (D-48); downgrade by replacement (D-50); EBUSY retry then escalation (D-51); revocation within the documented bound with events disabled and with the service restarted mid-revocation; fail closed at `valid_until` when storage is stopped; a view is never created when the persistent root fails validation; scratch refused above the critical level |
| Security | Small codebase; no network; no Docker socket; validates every source with `O_NOFOLLOW`; refuses requests from unknown peers |
| Rollback | Stop the unit; `umount -R` views; nothing else depends on it until integration |
| Exclusions | JupyterHub spawner changes |

## RI-6: Generated Results

| | |
|---|---|
| Scope | Store outputs once in `generated:<pid>` (0444, service-written) with `.provenance.json`; publication as an explicit copy to a project; withdrawal |
| Dependencies | RI-3b; D-12 approval |
| Acceptance | G1–G5 regressions; bytes stored once until published (byte count); manifest validates against `artifact-provenance` |
| Exclusions | Spark Chat changes |

## RI-7: Jupyter Server extension (integration client, tested in isolation)

| | |
|---|---|
| Scope | `clients/jupyter/`: symlink-refusing guard for save, rename, copy, new and checkpoints under `/research`; delete to the storage trash API; checkpoint relocation; EROFS mapped to 403 |
| Dependencies | RI-3d |
| Acceptance | S3 refused, S3b, C5, C7, N6 regressions in a disposable container from the current student image (not modified); tests pinned to jupyter_server 2.21.x |
| Exclusions | Changes to the student image or hub |

## RI-8: Combined isolated acceptance environment

| | |
|---|---|
| Scope | All services together in `ri-acc`, Keycloak principals, disposable JupyterLab containers spawned by a test spawner (not JupyterHub), both storage modes; NAS network probe from every research network; browser check (B1) |
| Acceptance | End-to-end: login, then mount plan, then native Python/R/terminal access, then share and revoke within the bound, then trash and restore, then identity mismatch denied; SF-01 to SF-17 statuses updated with evidence |
| Exclusions | Production applications |

## RI-9: Operational readiness

| | |
|---|---|
| Scope | Backups and restore drills (PostgreSQL, realm, MongoDB, NAS snapshot verification); health monitoring; scratch capacity monitoring and cleanup schedule; MongoDB authentication plan; TLS hostnames and reverse proxy plan; runbooks |
| Acceptance | A restore drill from backups into `ri-acc` reproduces identical contracts-level state |
| Exclusions | Production deployment itself (requires approval) |

---

## Future: administrator-defined custom directories (recorded 2026-12-10, not scheduled)

Directories such as "Course 101 - Homework Assignments" or "Laboratory Reference Data", assigned by administrators to principals or groups, with a configurable display name, read-only or read-write access, and optional per-application visibility, served through the same authorization and mount architecture (ARCHITECTURE §12, D-69). RI-3b keeps the model open (new space kind, new grant source, `Caller.application` available). Not yet planned: the group source (Q-29), administration tooling and UI, mount presentation (after RI-4/RI-5), JupyterLab presentation (after RI-7). Spark Chat's organization (Personal, Shared, Projects, Generated Results) is the basis, and JupyterLab will expose the same spaces natively. JupyterHub's own directory layout need not be preserved, but its data, environments, configuration, tiers and functionality must be.

## Future integration phases (out of scope until explicitly approved)

Each phase needs:
- the rollback prerequisites in `docs/DEPLOYMENT-AND-ROLLBACK.md`;
- a maintenance window;
- operator approval of every irreversible step.

| Phase | Summary | Depends on |
|---|---|---|
| INT-1 | Spark Chat OIDC login and server-side sessions behind a configuration switch | RI-1, RI-9 (TLS) |
| INT-2 | JupyterHub GenericOAuthenticator (`jupyterhub_username` claim) | RI-1, RI-9 |
| INT-3 | Spark Chat files through the storage service; its storage-root setting retired (single root, D-21) | RI-3, RI-6, INT-1 |
| INT-4 | JupyterHub spawner obtains views and binds from hostmount; its NAS root setting retired; extension installed | RI-5, RI-7, INT-2 |
| INT-5 | Data and ownership migration (re-key usernames to principal ids, chown to data UID, homes) | INT-3, INT-4, verified backups |
| INT-6 | UNC federation | UNC approval, RI-1 |
