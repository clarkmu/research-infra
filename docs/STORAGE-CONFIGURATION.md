# Storage configuration

**Status:** contract and reference parser exist (RI-0). Nothing is provisioned or deployed.

## Principles

research-infra preserves and extends Spark Chat V2's configurable storage-root design (`server/sparkchat/config.py`, `storage/root.py`). It must deploy on machines with or without network-attached storage, with no source change.

1. **One authoritative persistent root per deployment.**
   - It is set by `RI_STORAGE_ROOT` in one environment file.
   - The storage service and the host mount service both read the same file. They derive every persistent path as the root joined with the immutable `relative_root` of a space record. Records never contain absolute host paths; the schema rejects them.
2. **Applications hold no persistent research storage-root setting.**
   - At integration time, JupyterHub's own `nas_root` / `users` paths and Spark Chat's `SPARKCHAT2_STORAGE_ROOT` stop being authorities for research data.
   - Applications receive host paths only from the host mount service (`mount-view.binds`) and bytes only from the storage service API.
3. **No site assumptions in code.**
   - NAS paths, the NFS server address, export paths and DGX-specific locations appear only in environment files and documentation.
   - A unit test refuses them in scripts, schemas and API documents (`tests/test_storage_config.py`).
4. **Two explicit modes, with no default.**
   - `external`: a mounted filesystem (NAS over NFS today), validated.
   - `local`: intentionally local storage, optionally pinned to a dedicated local disk.

   If `RI_STORAGE_MODE` is unset, start-up fails.
5. **Fail closed. Never fall back to the local disk.**
   - In every mode, the root must carry the storage marker whose `storage_id` equals `RI_STORAGE_ID`, so an empty mountpoint, a wrong directory or a fresh disk is refused.
   - In external mode (and in local mode when a required mount is set), validation also proves that the root descriptor's mount is the required mount:
     - by `mnt_id` from `/proc/self/fdinfo`, joined to `mountinfo`;
     - with the configured fstype (never `autofs`);
     - with the configured source.
   - This is Spark Chat's `verify_mount` behaviour.
   - Operations work relative to the validated descriptor, so an unmount after validation cannot redirect writes onto the underlying directory.
   - Failure means 503 `storage_unavailable` for files, no new views, and fail-closed reconciliation. Nothing is ever written elsewhere.
6. **Everything persistent lives on the persistent root:**
   - Personal;
   - projects;
   - Generated Results;
   - persistent computational homes (space kind `home`);
   - recoverable trash;
   - upload staging.
7. **Shared directories are references, not copies.**
   - A folder share mounts the owner's existing directory read-only.
   - Projects are mounted directly.
   - Nothing is duplicated to share it.
   - Publication of a generated result into a project is an explicit, recorded copy (D-12).
8. **Separate, separately configured roots** for:
   - computational scratch (`RI_SCRATCH_ROOT`);
   - infrastructure state (`RI_STATE_ROOT`: PostgreSQL, MongoDB, the host mount registry);
   - runtime view mounts (`RI_VIEWS_ROOT`).

   The parser refuses any overlap among the four roots. Databases never live on the NAS.
9. **Container-facing paths are constants**, identical on every deployment:

   | Purpose | Path |
   |---|---|
   | Research view | `/research` (`Personal`, `Projects/<name>`, `Shared/<owner>/<folder>`, `Generated`) |
   | Scratch | `/srv/scratch` |
   | Persistent home | The application's declared home (JupyterHub: `/home/student`, unchanged) |

## Variables

| Variable | Required | Meaning | Spark Chat equivalent |
|---|---|---|---|
| `RI_ENVIRONMENT` | yes | `dev`, `acceptance` or `production` | — |
| `RI_DATA_UID`, `RI_DATA_GID` | yes | Research data owner (≥ 1000; not root; not an operator login) | API `user:` in Compose |
| `RI_STORAGE_MODE` | yes, no default | `external` or `local` | implicit (unset required mount = local) |
| `RI_STORAGE_ROOT` | yes | Absolute canonical persistent root | `SPARKCHAT2_STORAGE_ROOT` |
| `RI_STORAGE_ID` | yes | v4 UUID in the root marker | `SPARKCHAT2_STORAGE_ID` |
| `RI_STORAGE_REQUIRED_MOUNT` | external: yes; local: optional | Mountpoint that must be mounted; the root lies beneath it | `SPARKCHAT2_STORAGE_REQUIRED_MOUNT` |
| `RI_STORAGE_MOUNT_FSTYPE` | external: yes | Expected fstype, never `autofs` | `SPARKCHAT2_STORAGE_MOUNT_FSTYPE` |
| `RI_STORAGE_MOUNT_SOURCE` | production external: yes | Expected mount source | `SPARKCHAT2_STORAGE_MOUNT_SOURCE` |
| `RI_SCRATCH_ROOT` | yes | Scratch root (NVMe preferred) | `SPARKCHAT2_SCRATCH_ROOT` |
| `RI_SCRATCH_REQUIRED_MOUNT` | optional | Pin scratch to its disk | — |
| `RI_SCRATCH_PER_PRINCIPAL_LIMIT_BYTES` | default 0 (monitor only) | Per-principal scratch limit | — |
| `RI_SCRATCH_ENFORCEMENT` | default `monitor_only` | `monitor_only`, `xfs_project_quota` or `loop_image` (Q-15) | — |
| `RI_SCRATCH_WARN_PERCENT` / `RI_SCRATCH_CRITICAL_PERCENT` | defaults 80 / 95 | Filesystem fill thresholds; above critical, new spawns needing scratch are refused | — |
| `RI_SCRATCH_CLEANUP_AFTER_STOP_SECONDS` | default 86400 | Delete a stopped container's scratch after this delay (0 immediately; −1 never) | — |
| `RI_STATE_ROOT` | yes | Infrastructure state | `SPARKCHAT2_STATE_DIR` |
| `RI_STATE_REQUIRED_MOUNT` | optional | Pin state to its disk | — |
| `RI_VIEWS_ROOT` | yes | Host directory for per-container view tmpfs mounts | — |

- Unknown `RI_*` variables are refused, to catch typos.
- Identity, MongoDB, port and image variables use the reserved prefixes `RI_IDENTITY_`, `RI_MONGODB_`, `RI_PORT_`, `RI_COMPOSE_`, `RI_TOKEN_FILE_` and `RI_IMAGE_`. They are defined in their milestones.

The reference parser is `scripts/storage_config.py <env file>`. It parses and checks, and never touches the filesystem.

**Change from Spark Chat.** Spark Chat treats an unset required mount as "local, no mount check". research-infra makes local storage an explicit `RI_STORAGE_MODE=local`, so a deployment can never become local by omission.

## Example environments

| File | Machine | Mode | Notes |
|---|---|---|---|
| `deploy/env/dgx-spark-nas.env.example` | This DGX Spark | `external`, NFS `/mnt/nas/research` | The root location is open (D-21); the `storage_id` placeholder is replaced at provisioning |
| `deploy/env/workstation-local.env.example` | Standalone workstation | `local` | Optional pin to a dedicated local disk |
| `deploy/env/dev-isolated.env.example` | Development and testing | `local`, disposable `/srv/ri-dev/*` roots | Synthetic data only; `ri-dev` prefix and labels |

Acceptance on this DGX will use a copy of the NAS example with a disposable acceptance root (for example `/mnt/nas/research/research-infra-acceptance`), created only when that milestone is approved.

## Scratch capacity plan (RI-5, RI-9)

- **Layout:** `RI_SCRATCH_ROOT/<application>/<view_id>/`. Each directory is private to one container, created by the host mount service with the view, owned by the data UID, mode 0700, and bound at `/srv/scratch`.
- **Monitoring:**
  - filesystem fill (`statvfs`) and per-principal usage (periodic `du` on the view directories) are exposed as `health` checks `scratch_capacity` and `scratch_usage`;
  - `degraded` above the warn level, `unavailable` above the critical level.
- **Admission:** above the critical level, `createView` refuses new views with 503 `scratch_full`. It never uses another disk.
- **Limits:**
  - `monitor_only` first;
  - enforcement options (Q-15) are XFS project quotas (if the NVMe filesystem is XFS) or a fixed-size loop image per view.
  - `TMPDIR` and caches already point at scratch in the current JupyterHub spawn plan.
- **Cleanup:**
  - a stopped view's scratch is deleted after `RI_SCRATCH_CLEANUP_AFTER_STOP_SECONDS` by a no-follow recursive delete confined to `RI_SCRATCH_ROOT`;
  - orphans (no registry entry) are reported, not deleted, until an operator confirms.
- **Never** back up scratch. Never put persistent research files there.

## Acceptance hooks (see ROADMAP)

Every storage-touching milestone must show all of the following:
- the same code runs against `external` (NAS) and `local` roots with only the env file changed;
- with the required mount absent, or the marker missing or mismatched, every operation fails closed and **no file appears on the local disk under the mountpoint**;
- overlapping roots are refused at start-up;
- container paths are identical in both modes.
