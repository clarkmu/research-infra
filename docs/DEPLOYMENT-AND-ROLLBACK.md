# Deployment and rollback

**Status:** plan, except the development identity service (RI-1a), which is deployed in `dev` (`identity/README.md`).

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

**Ports:** loopback only. Keycloak uses `8480` (dev, in use since RI-1a) and `18480` (acceptance, proposed); both were free on 2026-12-09. The storage and host mount services listen only on Unix sockets. Nothing is published beyond `127.0.0.1` before TLS (RI-9).

| Component | How it runs | Why |
|---|---|---|
| Identity | Docker Compose (Keycloak + PostgreSQL), `restart: unless-stopped`; `identity/compose.yaml` via `identity/bin/ri-identity` (RI-1a) | Ordinary containers |
| Storage service | Docker Compose. One container as the data UID with `CAP_DAC_READ_SEARCH` only, binding the persistent root with `rslave`, the state root, and the socket directory | Same pattern as Spark Chat's API container, without the Docker socket |
| MongoDB (`research_storage`) | Docker Compose, dedicated `mongod` with authentication, data under `RI_STATE_ROOT` | Avoids the shared, unauthenticated 27017 (audit §13) |
| Host mount service | **Host systemd service** (root, host mount namespace) | It must create mounts in the host namespace for propagation. A container would need `--privileged` plus host mount namespace, which is no smaller. Installing it is a host-level change that needs approval (RI-5). |

**Configuration:**
- one env file per environment;
- in production, `/etc/research-infra/research-infra.env`, mode 0600;
- secrets (tokens, client secrets) in separate 0600 files referenced by `RI_TOKEN_FILE_*`.

## Rollback requirements for future integration (INT phases)

Each item below must be in place, and verified, **before** the corresponding cutover. Verified means restored or exercised, not merely taken.

| # | Requirement | How it will be met | Verified by |
|---|---|---|---|
| RB-1 | **Application source checkpoints** | A tagged commit in each application repository before any integration branch (`pre-int-N`); integration lands behind a configuration switch for at least one release | `git rev-parse` of the tag recorded in the cutover log |
| RB-2 | **Known-working Docker images preserved** | Re-tag the running images (`spark-chat-v2-api`, `spark-chat-v2-web`, `jupyterhub-student:dev`, hub dependencies) as `:pre-int-N` and record their image IDs; never prune them during the phase | `docker image inspect` IDs match the running containers before cutover |
| RB-3 | **Configuration backups** | Copies of `~/.config/spark-chat-v2/dev.env`, `/opt/jupyterhub-dev/etc/*`, systemd units, `/var/lib/jupyterhub-dev` (registry, SQLite, NSS), and research-infra env files, with SHA-256 manifests; secrets stay 0600 | Manifest re-check; `scripts/production-snapshot.sh` baseline |
| RB-4 | **Database backups and restoration** | `mongodump` of `spark_chat_v2` and `research_storage`; hub SQLite copy; `pg_dump` plus realm export | Restore into an isolated instance and compare counts and contracts-level state |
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
