# Storage configuration

**Status:** implemented in RI-3a (`storage/research_storage/`, runbook `storage/README.md`). The dev deployment has an initialized local root; nothing production is provisioned.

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

The parser is `storage/research_storage/config.py` (`scripts/storage_config.py <env file>` and `storage/bin/ri-storage config` wrap it). It parses and checks, and never touches the filesystem. RI-3a added two cross-field rules:
- the persistent root must lie strictly beneath `RI_STORAGE_REQUIRED_MOUNT`, never be the mountpoint itself (the marker would otherwise sit in the mountpoint, where an unmounted NAS exposes the local directory);
- scratch, state and views must not lie beneath the persistent required mount (databases and runtime state never on the NAS).

`RI_MONGODB_PROJECT`, `RI_MONGODB_MEM_LIMIT`, `RI_MONGODB_CPUS` and `RI_MONGODB_CACHE_GB` are defined by RI-3a (`storage/README.md`); `RI_MONGODB_UID/GID` are set by the CLI, not the env file.

### Storage API variables (RI-3b)

Set in the env file and passed to the API container by `ri-storage api up`. The container's socket, registry and password paths are fixed by `storage/compose.yaml`.

| Variable | Default | Meaning |
|---|---|---|
| `RI_STORAGE_API_IMAGE` | `ri-storage-api:0.3.0` | Locally built image (`ri-storage api build`) |
| `RI_STORAGE_API_BIND` | local: the persistent root; external: the required mount | The one host directory bound into the API container (same absolute path). It must contain the persistent root and must not overlap scratch, state or views. For an NFS root, bind a subdirectory rather than the whole export, and set the container's `RI_STORAGE_REQUIRED_MOUNT` to it and `RI_STORAGE_MOUNT_SOURCE` to `server:/export/<subdir>` (what the kernel reports for that bind, D-67) |
| `RI_STORAGE_API_STATUS_MAX_AGE` | 60 | Seconds a principal-status mirror is trusted (1–3600) |
| `RI_STORAGE_API_SHARING` | `ref` | `ref` (grants bound to stable references, RI-3c) or `disabled`. The RI-3b value `identity-pinned` is refused everywhere (D-70) |
| `RI_STORAGE_API_REF_SEARCH_SECONDS` | `5` | Bound (1–60 s) on the search for a moved object inside its space; beyond it the answer is `reference_unverifiable` (D-72, D-79) |
| `RI_STORAGE_API_MEM_LIMIT`, `RI_STORAGE_API_CPUS` | `512m`, `2.0` | Container limits |
| `RI_STORAGE_API_SOCKET_MODE` | `0600` | acceptance only: `0666` to prove the `SO_PEERCRED` refusal; the server accepts `0600` or `0660` elsewhere |
| `RI_STORAGE_API_TEST_FAULTS` | — | acceptance only: `relay_disabled` (interrupted outbox relay) |
| `RI_STORAGE_API_DATABASE` | `research_storage` | acceptance only. The service refuses any other name, any user but `ri_storage`, and loopback or host-gateway database hosts |

Server-side only (inside the container): `RI_STORAGE_API_MAX_PUT_BYTES` (64 MiB) and `RI_STORAGE_API_WORKERS` (8 engine workers). Files under `$RI_STATE_ROOT/storage/` (all 0700 directories and 0600 files, created by `ri-storage api init`): `api/run/api.sock`; `api/config/clients.json` (token digests); `api/config/principals.json` (synthetic status source); `secrets/api-clients/<client>.token` (issued tokens, handed to the client process only).

**Change from Spark Chat.** Spark Chat treats an unset required mount as "local, no mount check". research-infra makes local storage an explicit `RI_STORAGE_MODE=local`, so a deployment can never become local by omission.

## Example environments

| File | Machine | Mode | Notes |
|---|---|---|---|
| `deploy/env/dgx-spark-nas.env.example` | This DGX Spark | `external`, NFS `/mnt/nas/research` | The root location is open (D-21); the `storage_id` placeholder is replaced at provisioning |
| `deploy/env/workstation-local.env.example` | Standalone workstation | `local` | Optional pin to a dedicated local disk |
| `deploy/env/dev-isolated.env.example` | Development and testing | `local`, disposable `/srv/ri-dev/*` roots | Synthetic data only; `ri-dev` prefix and labels |

RI-3a acceptance used a disposable run directory `<NAS mount>/ri-acc-ri3a/<run>/` (removed afterwards) and `deploy/env/ri3a-storage-acceptance.conf.example`. A long-lived acceptance root on the NAS still needs approval (D-21, RI-8).

## Physical validation (RI-3a)

`rootcheck.validate_persistent_root`, in this order, so an absent NAS is reported as *unavailable* and never as a wrong or missing root:

| Step | Refusal reasons | Class |
|---|---|---|
| Process identity: euid = `RI_DATA_UID`, not 0; `storage_id` not the example placeholder | `process_identity`, `storage_id_placeholder` | configuration |
| Required mount (external; optional in local): mountpoint opened `O_NOFOLLOW` per component; the topmost mount stacked at the path must exist, not be `autofs`, have the configured fstype and source; the mountpoint **descriptor's** `mnt_id` must be that mount | `required_mount_absent`, `required_mount_not_mounted`, `required_mount_changed` | unavailable |
| | `required_mount_wrong_fstype`, `required_mount_wrong_source`, `required_mount_path_symlink` | configuration |
| Root path opened `O_NOFOLLOW` per component; root descriptor on the same mount (`mnt_id`, `st_dev`, statfs fsid); mountinfo `root` field never used (RI-2 H-4) | `root_missing`, `root_path_symlink`, `root_path_not_directory`, `root_not_on_required_mount` | configuration |
| Owner = data UID/GID, mode 0700 | `root_owner`, `root_mode` | configuration |
| Marker `.research-storage-root.json`: regular, single link, data UID, 0400, ≤ 4 KiB, schema `storage-root-marker`, same `storage_id` | `marker_missing`, `marker_not_regular`, `marker_link_count`, `marker_owner`, `marker_mode`, `marker_schema`, `storage_id_mismatch` | configuration |
| Root directory kernel handle = the marker's `root_handle` | `root_identity_mismatch` | configuration |
| Transient I/O (`EIO`, `ESTALE`, `ETIMEDOUT`, `ENOTCONN`, …) at any step | `storage_io` | unavailable |

- **configuration** failures need an operator: retrying does not help (`invalid_configuration`, not retryable, 500).
- **unavailable** failures are expected to clear (NAS down, mount not yet present): `storage_unavailable`, retryable, 503. The running service re-probes and recovers by itself.
- Scratch, state and views roots (`validate_aux_root`): absolute, no symlink component, directory, owner root or the data UID, not group- or other-writable, on the pinned mount when one is set. The views root may be absent before RI-5.
- `validate_deployment` returns a `health` contract document and a per-root report, never raises, contains no host path, and refuses two roots that are the same directory under different names.
- Latency (RI-3a measurement, 50 runs): local median 0.28 ms; NAS median 1.5–4.0 ms across runs, p95 ≤ 5.2 ms.

**No silent fallback, demonstrated.** In acceptance, external mode was pointed at an ordinary local directory that even held a valid, initialized root with the right marker: validation, initialization and every operation refused with `required_mount_absent` / `storage_unavailable`, and the directory's tree listing was unchanged. With a missing required mount, `init-root` created zero files.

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
