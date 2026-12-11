# Deployment and rollback

**Status:** plan, except the development identity service (RI-1a, RI-1b), deployed in `dev`, its backup, restore and upgrade procedure (RI-1c), exercised in disposable environments (`identity/README.md`), and the storage engine with its dev root and dev MongoDB (RI-3a, `storage/README.md`).

## Independent operation

The infrastructure must run, and be accepted, **before either application is integrated**. That rules out three things:
- production dependencies of Spark Chat or JupyterHub on research-infra until INT phases;
- shared databases with applications: research-infra uses its own PostgreSQL and its own `mongod` in `dev` and `acceptance`;
- touching application roots.

| Environment | Purpose | Names and labels | Storage | Data |
|---|---|---|---|---|
| `dev` | Development, per-assignment experiments | Compose project / containers `ri-dev-*`, label `org.research-infra.env=dev` | `deploy/env/dev-isolated.env.example` (local disposable), or a disposable NAS directory when NFS behaviour is under test | Synthetic |
| `acceptance` | Milestone acceptance, restore drills | `ri-acc-*`, `org.research-infra.env=acceptance` | A copy of the DGX example with a disposable acceptance root | Synthetic |
| `production` | Only after approval | `ri-*`, `org.research-infra.env=production` | `deploy/env/dgx-spark-nas.env.example` once completed | Real |

**Ports:** loopback only. Keycloak uses `8480` (dev, in use since RI-1a); the disposable acceptance environment `ri-acc-identity` uses `8481` (RI-1b, D-41; the earlier proposal `18480` was not used), and the RI-1c drill environments `ri-acc-ri1c-*` use `8482`–`8485`, removed after each drill. The storage and host mount services listen only on Unix sockets. Nothing is published beyond `127.0.0.1` before TLS (RI-9).

| Component | How it runs | Why |
|---|---|---|
| Identity | Docker Compose (Keycloak + PostgreSQL), `restart: unless-stopped`; `identity/compose.yaml` via `identity/bin/ri-identity` (RI-1a) | Ordinary containers |
| Storage service | Docker Compose. One container as the data UID with **no** capabilities (`cap_drop: ALL`; RI-3c decided against `CAP_DAC_READ_SEARCH`, D-72), binding the persistent root with `rslave`, the state root, and the socket directory | Same pattern as Spark Chat's API container, without the Docker socket |
| MongoDB (`research_storage`) | Docker Compose, dedicated `mongod` 8.0.38 (pinned digest) with authentication, data under `RI_STATE_ROOT`, internal network only, no published port; `storage/compose.yaml` via `storage/bin/ri-storage db` (RI-3a, project `ri-dev-storage`) | Avoids the shared, unauthenticated 27017 (audit §13) |
| Host mount service | **Host systemd service** (root, host mount namespace) | It must create mounts in the host namespace for propagation. A container would need `--privileged` plus host mount namespace, which is no smaller. Installing it is a host-level change that needs approval (RI-5). |

**Configuration:**
- one env file per environment;
- in production, `/etc/research-infra/research-infra.env`, mode 0600;
- secrets (tokens, client secrets) in separate 0600 files referenced by `RI_TOKEN_FILE_*`.

## Identity service: backup, restore, upgrade and rollback (RI-1c)

Runbook: `identity/README.md` "Backup and recovery", "Upgrades", "Retention".

```sh
# backup (no interruption; holds the administrative lock about 1 s)
identity/bin/ri-identity backup create --label <why> --checkpoint-out <file outside the backup root>
identity/bin/ri-identity backup verify <dir> --checkpoint <file>
# restore into a NEW, empty environment (own env file, project, port, state root)
identity/bin/ri-identity --env <dest.env> restore <dir> --confirm-destination <dest project> --checkpoint <file>
# upgrade rehearsal (disposable): python3 -I identity/scripts/upgrade_drill.py --yes
```

- A restore never overwrites: an occupied destination is refused, and replacing an environment means destroying it explicitly first (approval required for dev).
- Rollback of a Keycloak upgrade is a restore of the pre-upgrade backup into an environment running the previous image digest. The database is never downgraded in place.
- Backups and checkpoints stay on this host until an off-host location is decided (Q-22); the dev backup root is on the same disk as the service.

## Storage engine and MongoDB (RI-3a)

Runbook: `storage/README.md`.

```sh
storage/bin/ri-storage new-storage-id                 # once, into RI_STORAGE_ID
storage/bin/ri-storage init-aux
storage/bin/ri-storage init-root --confirm-storage-id <id>
storage/bin/ri-storage validate
storage/bin/ri-storage db init && storage/bin/ri-storage db up && storage/bin/ri-storage db configure
storage/bin/ri-storage db health
```

- **Dev deployment (2026-12-10):** local root `~/.local/state/research-infra/dev/persistent` (storage id in `dev.env`), scratch and state under the same dev tree; MongoDB `ri-dev-storage-mongodb` running, `restart: unless-stopped`, state `$RI_STATE_ROOT/storage/`. `dev.env` was backed up to `dev.env.pre-ri3a` before the change (data UID/GID 1000, a real storage id, `RI_MONGODB_*`).
- **Stop:** `storage/bin/ri-storage db down` (data kept). **Remove the database:** `storage/bin/ri-storage db destroy --yes` (deletes `$RI_STATE_ROOT/storage/mongodb` and secrets; dev holds only the binding document).
- **Rollback of RI-3a in dev:** `db destroy --yes`; delete the dev persistent root (synthetic, contains only the marker and empty layout) and `$RI_STATE_ROOT/storage`, `RI_SCRATCH_ROOT`; restore `dev.env` from `dev.env.pre-ri3a`. Identity is untouched by RI-3a.
- **Upgrades of MongoDB** are a digest change in `storage/compose.yaml`, rehearsed in an `ri-acc-*` environment with `db_test.py` first; no data beyond the binding exists before RI-3b.
- **Acceptance (`storage/scripts/acceptance.py`)** creates only `<RI3A_LOCAL_BASE>/<run>/`, `<NAS mount>/ri-acc-ri3a/<run>/` and `ri-acc-ri3a-ro-*` containers (`--network none`, `cap_drop ALL`), and removes them all; it never unmounts, remounts or changes the NAS.

## Storage API (RI-3b)

Runbook: `storage/README.md` ("Storage API").

```sh
storage/bin/ri-storage api build                       # image from pinned base + hash-locked wheels
storage/bin/ri-storage api up                          # init dirs/registries, MongoDB up, db configure (schema 2), API up, wait healthy
storage/bin/ri-storage api client add <id> --application <app> --capability act_for_principals [--peer-uid <uid>]
storage/bin/ri-storage principal set <principal_id> --status active --app <app>      # synthetic source, dev only
storage/bin/ri-storage api health | api measure | api logs | authz reconcile
storage/bin/ri-storage api down                        # stops and removes only the API container
```

- **Dev deployment (2026-12-10):** `ri-dev-storage-api` (image `ri-storage-api:0.2.0`, arm64), Compose project `ri-dev-storage` beside `ri-dev-storage-mongodb`, internal network `ri-dev-storage-db`, no published port, socket `$RI_STATE_ROOT/storage/api/run/api.sock`, `restart: unless-stopped`. MongoDB took schema version 2 (collections and validators; the deployment binding was unchanged). Dev clients `ri-dev-tools` (`act_for_principals`, application `ri-dev-tools`) and `ri-dev-ops` (`admin`, `read_events`); two synthetic principals `0d0d…01`, `0d0d…02`.
- **Restart and recovery:** `api up` is idempotent. The service waits for the database at startup and refuses (exit 3) a database bound to another `storage_id` or with another schema. Database or root outages give 503 and readiness 503 until they recover, with no restart needed. Pending events are relayed every 2 s, or by `authz reconcile`.
- **Rollback of RI-3b in dev:** `api down`; `docker image rm ri-storage-api:0.2.0`; delete `$RI_STATE_ROOT/storage/api` and `secrets/api-clients`. To drop the metadata as well, run `db destroy --yes` and `db up && db configure` (dev holds only synthetic records). The RI-3a engine and root are unaffected.
- **Acceptance (`storage/scripts/api_acceptance.py`)** creates only `/var/tmp/ri-acc-ri3b/<run>/`, `<NAS mount>/ri-acc-ri3b/<run>/`, Compose projects `ri-acc-ri3b-<run>-{local,nas}` and short-lived labelled probe containers (`--cap-drop ALL`), and removes them all.

## Host propagation test (RI-2)

Runbook: `scripts/host-propagation-test/README.md`. It is operator-run, with one `sudo` invocation of one fixed, hash-checked script and no sudoers change.
- **Creates:** only run-scoped objects:
  - `/run/ri-acc-ri2/<run>` (tmpfs views);
  - `/var/tmp/ri-acc-ri2/<run>`;
  - `<NAS mount>/ri-acc-ri2/<run>` (a few MB);
  - labelled `ri-acc-ri2-*` containers;
  - two labelled networks.
- **Removes:** everything it created. It then verifies that no process's mountinfo mentions the run.
- **Rollback:** `ri2_host_test.py cleanup --run-id <id>`. A reboot also clears the `/run` mounts.
- **Runs 1 and 2 (2026-12-09):** the production snapshot before, after run 1 and after run 2 was identical; the 12 other containers kept their ids and uptimes; the host mount count was 85 before and after each run.
- **Host baseline note:** NAS reachability from ordinary Docker bridges is currently blocked by an operator rule in `DOCKER-USER` (reject out of the NAS-facing interface). research-infra relies on `--internal` networks instead (D-52), and must not remove or depend solely on that rule.

Deployment consequence for RI-5 (D-48): the production views root, for example `/run/research-infra/views`, is a tmpfs made private after it is attached, and hostmount verifies that before serving. An empty copy of it appears in the namespaces of sandboxed systemd services (Q-24). Rollback of RI-5 stays "stop the unit, unmount the views root recursively".

## Rollback requirements for future integration (INT phases)

Each item below must be in place, and verified, **before** the corresponding cutover. Verified means restored or exercised, not merely taken.

| # | Requirement | How it will be met | Verified by |
|---|---|---|---|
| RB-1 | **Application source checkpoints** | A tagged commit in each application repository before any integration branch (`pre-int-N`); integration lands behind a configuration switch for at least one release | `git rev-parse` of the tag recorded in the cutover log |
| RB-2 | **Known-working Docker images preserved** | Re-tag the running images (`spark-chat-v2-api`, `spark-chat-v2-web`, `jupyterhub-student:dev`, hub dependencies) as `:pre-int-N` and record their image IDs; never prune them during the phase | `docker image inspect` IDs match the running containers before cutover |
| RB-3 | **Configuration backups** | Copies of `~/.config/spark-chat-v2/dev.env`, `/opt/jupyterhub-dev/etc/*`, systemd units, `/var/lib/jupyterhub-dev` (registry, SQLite, NSS), and research-infra env files, with SHA-256 manifests; secrets stay 0600 | Manifest re-check; `scripts/production-snapshot.sh` baseline |
| RB-4 | **Database backups and restoration** | `mongodump` of `spark_chat_v2` and `research_storage`; hub SQLite copy; identity: `ri-identity backup create` (RI-1c: `pg_dump` + journal + outbox + supplementary realm export, manifest, independent checkpoint) | Restore into an isolated instance and compare counts and contracts-level state. Identity: `ri-identity restore` into an empty environment, then `research-admin verify` and the live suite (implemented and exercised in RI-1c) |
| RB-5 | **NAS snapshots or equivalent verified backups** | A Synology snapshot of the export (operator), or a verified copy of the affected trees, taken immediately before any ownership change or migration | Browse or restore a sample from the snapshot; record snapshot ID |
| RB-6 | **Preserve existing authentication and storage configuration during cutover** | NativeAuthenticator data, Spark Chat `users`, password hashes, the JupyterHub registry, `SPARKCHAT2_STORAGE_*` and the hub `nas_root` stay intact and read-only for at least two backup cycles after each cutover | Read-only checks; no deletion steps in cutover scripts |
| RB-7 | **Reversible application integration** | Every INT change is switchable: OIDC versus local login; storage service versus in-process storage; hostmount views versus legacy binds. Ownership changes are recorded per path with the previous uid and gid for exact reversal | A rehearsed switch-back in `acceptance` |
| RB-8 | **Explicit approval before irreversible operations** | Re-keying usernames to principal ids, chown to the data UID, deleting legacy data, enabling MongoDB authentication on the shared server, and NAS export changes each require an explicit operator approval recorded in `docs/DECISIONS.md` before execution; scripts have a dry-run mode and refuse to run without an approval token argument | Review of the cutover log |

**Cutover order** (proposed; each step is reversible until RB-8 steps):
1. RB-1 to RB-5 completed and verified.
2. Enable the integration behind its switch in acceptance, then in production during a window.
3. Observe for an agreed period.
4. Only then perform approved irreversible steps.

**Not done in RI-0:** no backup, snapshot, migration, ownership change, deployment or service restart was performed.
