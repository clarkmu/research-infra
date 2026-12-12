# Current work

## State (2026-12-12, checkpoint): integrated and NAS deployments complete; external access waits on UNC networking

- **Complete:** research infrastructure, INT-1 (Surtr) and INT-2 (JupyterHub) integration, the NAS deployment, universal logout, and Surtr branding. The sidebar banner is spark-chat-v2 `189127d`; INT-1 web image `spark-chat-v2-web:banner-20261212` (= `:int1`).
- **External access:**
  - The OpenShift option is prepared (tag `openshift-deployment-prepared-20261212` on `dd7ba13`); no permanent OpenShift resources exist.
  - It is blocked because the campus network passes only tcp/22 to the Spark, from the cluster and from the VPN alike.
  - Options and resume steps: `docs/DEPLOYMENT-DEP1.md` §6; decision D-99 (C recommended, B fallback, A rejected).
- **Access today:** SSH tunnels only (Surtr 15180, hub 18000, Keycloak 8480); the active issuer is loopback.
- **Remaining:** the networking response, the operator's choice of option, steps C to E, and demo preparation. The roadmap status table is in `docs/ROADMAP.md`.

## State (2026-12-12): DEP-2 NAS deployment live, Surtr branding; external ingress awaiting approval

- **NAS storage in use** (D-95): `ri-dev-nas-storage` (`demo-nas.env`), root `/mnt/nas/research/research-infra/persistent`. The host mount service is rebound (release `9746a74be768`). Spark Chat INT-1 (displayed as **Surtr**) and JupyterHub INT-2 are switched to it; INT-1 database `spark_chat_int1_nas`. Preserved state is in `~/.local/state/research-infra/dep2-preserve-20261212/`.
- **Surtr branding** (D-96): spark-chat-v2 `d25da49`; images `:dep2-20261212`; Keycloak client display name.
- **Acceptance** (`~/code/agent-reports/research-infra/DEP-2-evidence/`): live cross-application acceptance `deploy/acceptance/dep2_live.py` 30/30; browser single logout 36/36; production snapshot diff limited to the INT and NAS containers.
- **OpenShift** (D-97): `openshift.env` for dept-tcs rendered to `~/ocp-ri`; server-side dry-run OK; egress probe Job prepared; **nothing applied**. Cutover copies `ingress.env.cutover` and `identity-client-urls.cutover.json` are prepared and inactive.
- **Next (operator approval):** egress probe → ingress listener, allowlist and host firewall rule → connectivity Job → manifests → public identity mode → acceptance at the real URLs (`docs/DEPLOYMENT-DEP1.md` §2, §5).

### Step B (2026-12-12): restricted ingress active on 152.19.43.9:8443; OpenShift path blocked upstream of the socket

- Host firewall: nftables table `inet ri_ingress` (unit `ri-ingress-firewall.service`, operator-installed): tcp 152.19.43.9:8443 only from the 51 production compute nodes (D-98); nothing else changed (ufw is installed but inactive and was left so).
- `ri-dev-ingress` listens on 152.19.43.9:8443 (mutual TLS mandatory) and on the relay 10.240.9.1:18490; the loopback test listener 127.0.0.1:18443 is gone.
- Verified: the Spark itself (even with a valid client certificate) and containers are dropped; SSH, the loopback applications and the back-channel relay work.
- **Open, blocked upstream of the Spark:** from OpenShift, port 22 connects but 8443, 18443 and a closed port all time out.
  - The allowlist accept counter stayed at 0 after about 66 SYNs from the allowlisted nodes.
  - The drop counter (22) is too small to include them, so they never arrived.
  - The host INPUT chain (policy ACCEPT) has only bridge-scoped rules.
  - Needed: the campus/department network team opens tcp from 152.2.82.144–.212 (the D-98 addresses) to 152.19.43.9:8443. Then rerun the OpenShift reachability Job (TCP, server certificate, 400 without a client certificate).

### Post-demo TODO

- Obtain a dedicated OpenShift **EgressIP** for dept-tcs from the cloudapps administrators. Then replace the 51-node allowlist (D-98) with that /32 in `ingress.env` and run `ri-ingress render && up` and `sudo ri-ingress-firewall install`.
- Storage API: refresh the client registry before the connection-level peer-uid check (D-95 finding).
- Record the pre-existing `int1-disabled` journal gap (`research-admin disable … --reason`).

## State (2026-12-12): DEP-1 final deployment preparation (superseded by DEP-2 above)

Runbooks: `docs/DEPLOYMENT-DEP1.md` (ingress, OpenShift, public URLs, NAS, cutover and rollback) and `docs/OPERATIONS.md`.
Accepted integration tagged `research-infra-integration-accepted-20261212` in all three repositories, with images `:accepted-20261212`.

- **Single logout** (D-89, D-90):
  - OIDC back-channel logout to both applications, through a relay on the identity network.
  - Spark Chat ends sessions by `sid`, and its tabs re-check every 15 s.
  - The hub ends the researcher's browser sessions on every device, and a session hook closes JupyterLab sockets with 4401.
  - The server's own token keeps reporting activity, and the guarded idle culler runs.
  - Per-user serialization of token refresh.
  - Live: 36/36 browser checks.
- **Restricted Spark ingress** (D-91): `ri-dev-ingress`, with mutual TLS, an allowlist and a Keycloak sign-in path allowlist; listening on loopback only.
- **OpenShift proxy** (D-92): rendered manifests; run locally in the same image (chain 21/21); **not applied**.
- **Public identity mode** (D-93): `identity/public.yaml`; rehearsed end to end on loopback with `.test` names (36/36), then reverted.
- **NAS demo storage** (D-94): new deployment `deploy/env/dep1-demo-nas.env.example`, **not created**. Disposable NAS acceptance 62/62.

## State (2026-12-11)

**RI-4/5 is implemented (virtualized filesystem and host mount service), pending operator review and approval to install the root unit.** RI-3d was accepted with its limitations.

- **Mount plans** (D-84): `GET /v1/principals/{pid}/mount-plan?application=` (`read_mount_plans`), API 0.5.0, OpenAPI 49 operations; Personal rw, Generated ro, home, projects rw/ro (archived), active folder shares ro under `Shared/<owner>/<folder>`; empty for inactive or role-less principals; TTL 60 s.
- **Host mount service** (`hostmount/`, D-85, D-86): stdlib root service on `/run/research-infra/hostmount/api.sock`; RI-2 attach procedure; private views root `/run/research-infra/views`; home and scratch; reconciliation on events (poll 2 s), every 30 s and on pokes; 2 s `EBUSY` budget then lazy detach, no process killed; fail closed on plan expiry and invalid root; recovery after service and container restarts; idle cleanup. Unit `hostmount/deploy/ri-hostmount.service` and `hostmount/deploy/install.sh` prepared, **not installed**.
- **Identity readiness** (D-87): `KeycloakSource`; read-only client `research-storage-status` created in the dev realm by `ri-identity configure`; dev Keycloak joined the new internal network `ri-dev-identity-status` (container recreated).
- **Dev:** `ri-dev-storage-api` on `ri-storage-api:0.5.0` (0.4.0 kept); client `ri-dev-hostmount` (peer uid 0); `dev.env` `RI_VIEWS_ROOT=/run/research-infra/views` (previous copy `dev.env.pre-ri5`); `~/.config/research-infra/hostmount-dev.env` ready for install.
- **Evidence** (`~/code/agent-reports/research-infra/RI-5-evidence/`): `scripts/test.sh` 301 tests OK (15 new); disposable emulated acceptance 48/48; Keycloak status live check 11/11; regressions RI-3d local 59/59, RI-3c local 79/79.
- **Integration:** `docs/INTEGRATION.md` (instructions and blockers).

**RI-3d (complete, accepted 2026-12-11): recoverable trash and resumable uploads.** The accelerated plan (D-83): storage functionality (done) → virtualized filesystem and host mount service (implemented) → Spark Chat integration → JupyterHub integration.

- **Trash** (`research_storage/lifecycle.py`, ARCHITECTURE §14, D-80): `POST /v1/trash`, `GET /v1/trash?space_id=`, `POST /v1/trash/{id}/restore`, `DELETE /v1/trash/{id}`. One no-replace rename into the space's trash area outside every space; journal `trash`; references become `trashed` and their shares `suspended`/`target_trashed` before the rename, so a trashed item is unreachable by path, reference and share. Restore never overwrites (`trash_conflict` or `keep_both`), recreates a missing folder, reactivates references, resumes `target_trashed` shares. Purge: space owner or project owner; references `missing`/`purged`. Crash recovery by the API's background task. No automatic purge (Q-34).
- **Uploads** (D-81): `POST /v1/uploads`, `PATCH` (tus offsets, optional per-chunk SHA-256), `GET`, `/prefix` (Spark Chat's proof), `/complete` (re-authorized, `linkat`, never replaces), `DELETE`. Bytes staged in `users/<pid>/uploads/`, invisible until published; no size limit beyond free space; bounded memory; 7-day expiry.
- **Schema 4 / API 0.4.0** (D-82): collections `trash`, `uploads`; contract `upload`; OpenAPI 48 operations; client helpers (`trash`, `restore`, `purge`, `upload_file` with resume).
- **Dev:** schema 4 applied, `ri-dev-storage-api` on `ri-storage-api:0.4.0` (healthy; reconcile clean; 0.3.0 image kept).
- **Evidence** (`~/code/agent-reports/research-infra/RI-3d-evidence/`): `scripts/test.sh` 286 tests OK (17 new); contracts 22 schemas, 105 examples, 48 operations; live `ri3d_acceptance.py` local 59/59 and NAS 59/59; production snapshot diff = the dev API container's new image only.

**RI-3c (complete, accepted): stable file identity and durable references.**

- **References:** `file_refs` (schema 3): a durable `ref_id` bound to one object's kernel handle in one space of one deployment, with last verified location, state (`active`, `suspended`, `missing`, `trashed` reserved), compare-and-set `version`, transitions and `ref.*` events (D-71). Created lazily; no inventory. `research_storage/refs.py`; routes `POST /v1/refs`, `GET /v1/refs/{id}`, `/entries`, `/metadata`, `/content`, `/operations` (copy), `/reconfirm` (OpenAPI 0.3.0).
- **Resolution without privileges:** no `open_by_handle_at` and no `CAP_DAC_READ_SEARCH` (D-72; the capability reached files outside bind mounts on local ext4 and the NAS). A moved object is found by a bounded in-space search; negatives are confirmed twice; incomplete searches fail closed (`reference_unverifiable`).
- **Identity on the NAS:** the NAS's file handles encode the parent directory (btrfs connectable handles); identity is compared on the handle's object part (D-73). Client remount stability **verified** by the operator run (Q-11: reboot and firmware remain open).
- **Sharing:** every grant is `identity_binding: ref` (D-74): follows renames and moves inside the owner's Personal; replaced → suspended (`target_identity_mismatch`), deleted or moved out → suspended (`target_missing`); owner re-confirmation may resume grants. `pinned_path` retired; dev held 0 such grants (D-70). Errors `reference_missing`, `reference_suspended`, `reference_unverifiable`, `access_revoked` on reference routes (D-75).
- **Outbox fix:** a timed-out insert that committed late can no longer appear behind a consumer's cursor (D-77).
- **Dev:** `research_storage` schema 3 applied (retired index dropped, `file_refs` created); `ri-dev-storage-api` on `ri-storage-api:0.3.0`, no capabilities; `authz discard-pinned-shares --confirm-environment dev` revoked 0 grants; reconcile clean.
- **Evidence** (`~/code/agent-reports/research-infra/RI-3c-evidence/`): `scripts/test.sh` 269 tests OK (43 new); contracts 21 schemas, 100 examples, 40 OpenAPI operations; reference acceptance `12102229` **156 checks, 0 failed** (local 79, NAS 77: lifecycle, sharing, spike F1–F8, stress, outbox against MongoDB, restart, reconcile, performance); handle probes on local and NAS (host and disposable containers); operator NAS remount run (all verdicts true, host mountinfo unchanged); regressions: RI-3b API acceptance `12102209` 265 checks 0 failed, RI-3a acceptance `ri3a-20261211T032859Z-0b2c2b` 78 PASS 0 FAIL, `db_test.py` 11/11, NAS revocation stress 30 cycles (4 401 reads after revoke, all 404); production snapshot diff = the dev API container's new image only.
- **Measurements** (acceptance, median): verified reference 4.2 ms local / 7.0 ms NAS (path metadata 2.5 / 4.7 ms); recipient 4 KiB read by reference 7.9 / 12.2 ms (by path 4.7 / 6.7 ms); relocation found in a 1 000-directory space 50 ms / 0.72 s; deletion confirmed there 0.19 s / 1.1 s; under the rename-swap stress p95 52 / 61 ms.

**RI-3b (complete): centralized storage authorization and API.**

- **Authorization:** one decision point `authz.Policy.access(actor, space, path, action)` with owner, project and share grant sources; deny by default; `not_found` for anything not granted; permission matrix in `docs/ARCHITECTURE.md` §11.2.
- **Delegation and status:** clients authenticate with a token (stored as SHA-256) **and** the kernel's `SO_PEERCRED` uid; `act_for_principals` clients name the principal in `X-Research-Principal`; the principal must be active with the application's `user` role in a bounded status mirror (synthetic source in dev; Keycloak at RI-8).
- **Sharing (RI-3b form, superseded by RI-3c):** read-only, one recipient, identity-pinned (D-64).
- **Metadata:** `research_storage` schema 2 (`spaces`, `projects`, `shares`, `principal_status`, `outbox`, validators and indexes); single-document commits with embedded events and a relay (D-61); `ri-storage authz reconcile`.
- **Service:** FastAPI on a Unix socket, container `ri-dev-storage-api` (data uid, no capabilities, read-only rootfs, internal network only, no port), image `ri-storage-api:0.2.0` from a pinned base and hash-locked wheels. Dev clients `ri-dev-tools` and `ri-dev-ops`; two synthetic principals.
- **Evidence** (`~/code/agent-reports/research-infra/RI-3b-evidence/`): `scripts/test.sh` 226 tests OK (42 new); contracts 21 schemas, 89 examples, 36 OpenAPI operations; live API acceptance run `12101735`: **261 checks, 0 failed** (local 135, NAS 126; `acceptance/api-acceptance.json`); NAS revocation stress, 30 cycles: no read started after a revoke returned succeeded (4 672 reads); RI-3a regressions: acceptance `ri3a-20261210T224715Z-85e9bb` 78 PASS, 0 FAIL, `db_test.py` 11/11; production snapshot diff = the new `ri-dev-storage-api` container only.
- **Measurements** (acceptance): authorization decision p50 ≤ 0.5 ms; principal status cached 0.6 ms, uncached 2.4–2.6 ms; metadata 1.5 ms local, 3.2 ms NAS; 16 concurrent clients 470–485 requests/s; NAS streaming equal to direct reads; API idle 47 MiB, starts in about 165 ms, healthy in 2.3 s.

**RI-3a (complete): storage engine and root validation.** RI-2 was accepted by the operator.

- `storage/research_storage/`: configuration and cross-field checks; physical validation of the four roots (marker, `storage_id`, required mount by descriptor `mnt_id`, `st_dev` and fsid, fstype, source, owner, mode, no symlinks, root handle binding); failure classes `configuration` and `unavailable`; explicit, refusing initialization; canonical layout by immutable ids; descriptor-relative operations (list, metadata, streamed read, create, mkdir, rename, move, copy) that never overwrite; a fail-closed execution boundary; nine error categories. CLI `storage/bin/ri-storage`. Runbook: `storage/README.md`.
- **Spark Chat reuse:** `safefs`, `verify_mount`, root validation, `StorageService` and file operations were copied and adapted from Spark Chat V2 `c07675bf`, with no runtime dependency (`storage/README.md` "Reuse").
- **MongoDB:** `ri-dev-storage-mongodb` runs (8.0.38 by digest, authenticated, internal network, **no published port**, `restart: unless-stopped`). It holds only the deployment binding document (D-54).
- **Dev storage root:** initialized at `~/.local/state/research-infra/dev/persistent` (local mode, empty layout, no principals). `dev.env` was changed (data UID/GID 1000, D-57; a real storage id; `RI_MONGODB_*`). The previous version is in `dev.env.pre-ri3a`.
- **Evidence** (`~/code/agent-reports/research-infra/RI-3a-evidence/`):
  - `scripts/test.sh`: 21 schemas, 82 examples; 184 unit tests OK, 58 of them engine tests;
  - live acceptance on a local root and a disposable NAS directory: final run `ri3a-20261210T210540Z-c6957d` 78 PASS, 0 FAIL (an earlier run's intermittent NAS staging-cleanup failure was fixed; `acceptance/<run>/summary.json`);
  - `db_test.py` 11/11 PASS (the first run was 10/11 because of a wrong test expectation);
  - production snapshot unchanged except the new `ri-dev-storage-mongodb` container.
- **Measurements:**
  - validation: 0.28 ms local, 1.5–4.0 ms NAS (median, varies by run);
  - listing 1 000 entries: about 15 ms on both;
  - stat: about 0.15 ms;
  - streaming create/copy/read: local about 4.5/4.5/1.1 GB/s, NAS about 116/59/118 MB/s, with 0 MiB RSS growth for 1 GiB and 512 MiB;
  - MongoDB idle: 105 MiB, 201 MiB on disk.

**Earlier (RI-0 to RI-2), complete:** the independent development identity service runs with account administration, and it can be backed up, verified, restored into a new environment and upgraded with a rehearsed rollback. Nothing uses it yet.

- `identity/`: Keycloak 26.8.2 + PostgreSQL 17.12 (pinned digests, arm64), Compose project `ri-dev-identity`, `127.0.0.1:8480` only, state under the dev `RI_STATE_ROOT` (`~/.local/state/research-infra/dev/state`, D-29), realm `research` as code, two **synthetic** clients (`spark-chat-test`, `jupyterhub-test`, code + PKCE S256), admin-only immutable `principal_id`, eight synthetic accounts. Runbook: `identity/README.md`.
- **RI-1b:** `identity/bin/research-admin` (account administration, JSON output, journaled), least-privilege client `research-admin` (D-35), relying-party authorization `clients/oidc_rp.py` replacing the Keycloak gate (D-34), explicit-only external linking (D-38), audit journal and event outbox under `$RI_STATE_ROOT/identity/` (D-36, D-40), realm migrations with `ri-identity configure` (D-37). The dev realm was migrated in place to realm version 2 and its eight RI-1a accounts reconciled (`adopt`), with unchanged Keycloak ids and `principal_id`s.
- **Disposable acceptance environment** `ri-acc-identity` (port 8481, `~/.config/research-infra/acc-identity.env`) for destructive tests (D-41).
- **Running now:** `ri-dev-identity-keycloak` and `ri-dev-identity-postgres` (healthy, `restart: unless-stopped`). Stop with `identity/bin/ri-identity down`; remove everything with `identity/bin/ri-identity destroy`.
- Spark Chat V2 (`c07675bf`) and JupyterHub (`ae1db25f`) were not modified; their containers, units and configuration hashes are unchanged (production snapshot diff shows only the two new `ri-dev-identity-*` containers).

- **RI-1c:** `ri-identity backup create|verify|list|checkpoint`, `restore`, `journal-checkpoint` (`identity/scripts/backup.py`, contract `identity-backup-manifest`, D-42 to D-46); online consistency under the shared administrative lock with admin-change detection; restore into empty environments only, with credential recovery, session invalidation and journaled rotation; upgrade procedure with rollback by restore; retention policy (written, not automated). FGAP v2 investigated in a disposable realm (D-47, **proposed, not applied**). Dev backup: see "Development backup" below.

**Evidence (RI-1c)** (reports in `~/code/agent-reports/research-infra/RI-1c-evidence/`):
- `scripts/test.sh`: unit tests now include 24 offline backup/journal tests (verification failure modes, checkpoints, lock marker, backup-root policy) and override pinning/refusal checks.
- `recovery_drill.py`: **52/52 PASS** live on disposable `ri-acc-ri1c-*` environments: lock shared with research-admin (waits; exit 5 after 30 s naming the backup); direct admin API change in the window → backup refused, lock released; SIGKILL → staging never valid, lock released, stale marker reported; `--quiesce stop-keycloak`; 15 tamper cases detected (including a consistent attacker rewrite caught only by the independent checkpoint); 6 restore refusals (populated, dev, confirmation, incompatible image, corrupted, backup root); restore with identical state (ids, `principal_id`s, roles, links, credentials, required actions, policy, fingerprint, signing keys), real logins for every account type, temporary password, explicit external link after re-pointing, admin recovery (source credentials rejected), rotation, and the full 27-check live suite on the restored environment; runtime-state diagnosis; interrupted operations and torn journal/outbox lines refused and never repaired; nothing sensitive in Git, manifests, exports, logs or reports.
- **Runtime state after restore (measured):** sessions are persisted in the database and the signing keys are restored, so without invalidation a pre-backup refresh token and SSO cookie still work and old access tokens validate; refresh tokens from after the checkpoint fail; lockouts are restored. The default invalidation (logout-all + not-before) ends them; access tokens still validate locally until expiry (≤ 300 s, L-10). Offline tokens are not offered.
- `upgrade_drill.py`: **9/9 PASS**: Keycloak 26.7.5 → 26.8.2 (pinned arm64 digests) in a disposable environment with real database migration (27 Liquibase changesets, 23.6 s to configured), `configure` repeatable (0 changes on the second run), identity state identical, logins, administration and the 27-check suite pass after the upgrade; rollback by restoring the pre-upgrade backup into a 26.7.5 environment (39 s, identical state); cross-version restore refused. Finding: on 26.7.5 the admin client can read client secrets (403 on 26.8.2), so a rollback weakens least privilege.
- **Development backup** (online, no interruption, lock held 0.94 s): `idb-20261209T202552Z-dev-242800` in `~/.local/state/research-infra/dev/backups/` (538 KB; journal 204 records, outbox 25 events), deep-verified and checked against its independent checkpoint `~/.local/state/research-infra/dev/backup-checkpoints/ri1c-dev-initial.checkpoint.json` (same host: **not** externally protected). Restored into a disposable environment: state identical to live dev, 27/27 live checks. No secrets bundle (no operator gpg key yet): a restore regenerates the external secrets.
- `fgap_poc.py`: **6/6** (L-12 reproduced; with admin permissions enabled the current client can no longer delegate `manage-users` and every CLI operation works; a candidate client without `manage-users` runs every operation and is refused 9 escalation probes; residual: delete users, edit attributes).
- Measurements (synthetic dataset, 10 accounts, 64 journal records, 20 events, 237 Liquibase changesets): backup 1.1 s with the lock held 1.0 s (dump 0.16 s), 439 KB (dump 294 KB, export 87 KB, journal 46 KB); `--quiesce` 9.1 s with Keycloak unavailable; deep verify 0.5 s; restore 40 s end to end (database 6 s, Keycloak healthy at 37 s), Keycloak peak 596 MiB, PostgreSQL 42 MiB; upgrade 23.6 s (Keycloak peak 559 MiB); rollback restore 39 s. Small synthetic fixture only: no production-scale extrapolation.

**Evidence (RI-1b):**
- `scripts/test.sh`: 19 schemas, 71 examples, 25 OpenAPI operations OK; 89 unit tests OK (including 35 research-admin tests against an in-memory admin API fake).
- `identity/bin/ri-identity test`: 27/27 live checks pass on dev and on the acceptance environment (all account types, id rules and concurrency, passwords, disable with session and refresh termination, roles, no lockout from authorization denials while wrong passwords still lock, linking with a test provider, least privilege, failure paths, journal completeness).
- `lifecycle-test --yes` on the acceptance environment: restart persistence including journal and `verify`; an RI-1a realm migrated by `configure` and two fresh deployments share fingerprint `06a6d366…`; Keycloak peak 664 MiB.

**Evidence (RI-1a):**
- `scripts/test.sh`: 18 schemas, 64 examples, 25 OpenAPI operations OK; 42 unit tests OK (28 RI-0 + 14 identity offline checks).
- `identity/bin/ri-identity test`: 17/17 live checks pass (login, PKCE, negative grants, disabled, brute force, per-application authorization, token validation, principal immutability, contract validation).
- `identity/bin/ri-identity lifecycle-test --yes`: restart persistence without re-import, two deployments from empty state with identical realm fingerprint `96fbfbec…`, acceptance with memory sampling. Reports in `~/.local/state/research-infra/dev/state/reports/identity/`.
- Keycloak 664 MiB idle / 655 MiB peak during tests; PostgreSQL 54 MiB; database 53 MB; images 475 MB + 303 MB (264 + 118 MB compressed); ~32 s to healthy from empty, ~24 s on restart.

**RI-2 (done): host-level mount propagation.** Two operator `sudo` runs of `scripts/host-propagation-test/ri2_host_test.py`. Evidence: `~/code/agent-reports/research-infra/RI-2-evidence/`.
- **Run 1** `ri2-20261210T010219Z-9e437f`: 25 PASS, 4 FAIL, 2 ERROR, 4 INFO. It exposed H-1 and five harness defects.
- **Run 2** `ri2-20261210T012150Z-14554b`: **33 PASS, 1 FAIL, 4 INFO.** The FAIL (REVOKE-1) is a sampling defect: all its semantic checks passed. Cleanup was verified after both runs, and the production snapshot before, after run 1 and after run 2 is identical.
- **Demonstrated on the host:**
  - propagation into running unprivileged containers;
  - atomic read-only grants: 7 779 cycles under a write hammer, 0 writes;
  - P3 reproduced as unsafe;
  - the kernel mount API;
  - containment with a private views root;
  - busy withdrawal with holder detection;
  - container and NAS isolation;
  - Python, R and NumPy workloads on local disk and the NAS with no restart.
- **Findings and decisions:** H-1 to H-6, D-48 to D-52. Spike I11 is explained: an existing host `DOCKER-USER` rule rejects container traffic to the NAS interface. AnnData is unverified (in no local image).

## Next

**Operator review of RI-4/5 and approval to install the host mount unit** (`hostmount/README.md`), then a short host acceptance of the installed service; then Spark Chat integration and JupyterHub integration, each only with explicit operator approval (`docs/INTEGRATION.md`).

## Decisions waiting for the operator

From RI-4/5:
- D-18: approval to install and start `ri-hostmount` (root systemd unit);
- D-84 to D-87 (mount plans, service design, no holder termination, Keycloak status client with `view-clients`); deviations 25–26.

From RI-3d:
- D-80: trash model; restore resumes `target_trashed` shares automatically; purge by space or project owners only;
- D-81: upload model (interrupted unchecksummed chunks keep received bytes; 7-day expiry; 64 open uploads per principal);
- Q-34: trash retention (automatic purge, quotas).

From RI-3c (accepted 2026-12-11; recorded for reference):
- D-70: `pinned_path` retired, `identity-pinned` refused; the scoped discard procedure (dev: 0 grants);
- D-71 / deviation 21: the reference model and states (no automatic `content_replaced`; owner re-confirmation instead);
- D-72 / deviation 20: no `CAP_DAC_READ_SEARCH`; bounded in-space search (5 s / 20 000 directories / 500 000 entries);
- D-73 / Q-32: identity on the handle's object part because the NAS export hands out parent-encoding handles; or ask for different export handles (not changed);
- D-74 / deviation 23: recipients may create references beneath a folder share;
- D-75 / deviation 24: `access_revoked` produced on reference routes (amends D-66);
- D-78: controlled replacement through the API (design only);
- Q-31: adversarial concurrent renames can take a reference out of use (fail closed); Q-33: spaces beyond the search bound;
- Q-11: NAS reboot and firmware-update handle stability still untested.

From RI-3b:
- D-64: identity-pinned sharing as the development mechanism until RI-3c (refused in production); Q-27 migrate or drop those grants at RI-3c;
- D-61 / Q-25: standalone MongoDB with single-document commits and an outbox relay, or a replica set (transactions, change streams) before RI-4;
- D-62, D-67 / Q-26: production API layout (socket path and group, a client uid distinct from the data uid, token distribution, `CAP_DAC_READ_SEARCH` for RI-3c);
- D-63 / Q-28: principal-status `max_age` 60 s and the RI-8 disable hook;
- D-66: revocation applies to the next request; open streams and copies complete (RI-5 owns handle invalidation);
- D-68: bounded 2 s admission wait with 8 engine workers;
- deviations 16–19 (contract extensions, OpenAPI 0.2.0, no `CAP_DAC_READ_SEARCH`, RI-3a module changes);
- D-69 / Q-29: custom directories recorded as a future extension (group source and administration unplanned);

From RI-3a:
- D-57: dev data UID = operator UID 1000 (dev only; production D-20 still open);
- D-54: MongoDB with no published port (RI-3b joins the internal network); confirm, or approve a loopback port;
- D-56: root handle binding with explicit `rebind-root` (depends on Q-11 handle stability);
- deviation 14: MongoDB deployed in RI-3a rather than RI-3b;
- Q-09: hard-linked files are listed as unsupported; keep that or show them read-only.

Carried forward, not resolved by RI-3a:
- revocation grace and holder termination (D-11 / Q-03): closed by RI-4/5, no termination (D-86);
- installation of the host mount service as a root systemd unit (D-18, RI-5);
- views root location (D-48 / Q-24, RI-5);
- container internet and NAS access for research networks (D-52, `ip_unprivileged_port_start`, RI-8);
- AnnData/Scanpy workload testing (Q-12; no local image has AnnData, RI-8).

From RI-1c:
- D-47 / Q-23: enable admin permissions v2 in the dev realm (closes L-12 delegation), optionally with the narrower candidate client;
- D-43: accept the online consistency model (runtime state not quiesced; master-realm-only changes not detected), or require `--quiesce stop-keycloak` windows;
- D-45 / Q-22: retention policy and an off-host location for backups and independent checkpoints (today same host, same disk);
- whether to keep the dev backup root `~/.local/state/research-infra/dev/backups` (added to `dev.env`).

From RI-1b (adopted, for review):
- D-35 and L-12: the admin client's `manage-users` can delegate user-administration roles to a research user;
- D-36 / L-13: journal integrity (independent checkpoint added in RI-1c), off-host copy (Q-22); L-11 shared admin client, self-asserted actor;
- Q-20: remote administration before TLS; Q-21: a distinct `external-collaborator` account type.

Resolved by RI-1b: Q-17 (relying-party check, D-34), Q-18 (values kept, temporary passwords, D-33/D-39), Q-19 (journal location, D-36).

Earlier, still open (they block later milestones):
- D-11 / Q-03: closed by RI-4/5 (no holder termination, D-86);
- D-12 / Q-08: Generated Results single copy;
- D-20: the data UID;
- D-21: the persistent root location;
- D-22: home flag retention (mechanism verified on the host in RI-2; still proposed).

From RI-2, each for the milestone that needs it:
- RI-5: D-48 views root: implemented at `/run/research-infra/views` (configurable); Q-24, the empty copy of it inside sandboxed host services, remains;
- RI-5: D-51 `EBUSY` retry budget: 2 s, implemented;
- RI-5: D-11 / Q-03 holder termination: not done by operator directive (D-86);
- RI-5: Q-06 mountinfo disclosure of host paths and principal ids for local roots;
- RI-5 / D-18: approval to install the host mount service as a root systemd unit;
- RI-8: D-52 `--internal` research networks, and `ip_unprivileged_port_start` in research containers (0 today);
- RI-8: Q-12 image with AnnData for the workload regression;
- RI-9: Q-10 follow-up: the existing `DOCKER-USER` NAS-interface reject rule is an operator rule outside research-infra; keep it as a second layer and record it in the host baseline;
- Q-15: scratch limit enforcement.
