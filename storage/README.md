# storage/

**Status:** RI-3a implemented (2026-12-10): the storage engine, root validation, controlled initialization, the canonical layout and a dedicated MongoDB deployment. There is no API server, authorization, stable identity, trash or upload yet (RI-3b to RI-3d). No application uses it.

**Owns, now (RI-3a):**
- configuration loading and cross-field checks (`research_storage/config.py`, wrapped by `scripts/storage_config.py`);
- physical validation of the four roots, which fails closed in `external` and `local` modes (`rootcheck.py`, `mounts.py`);
- explicit, refusing initialization of the persistent, scratch and state roots (`initroot.py`);
- provisioning of the canonical layout by immutable ids (`layout.py`);
- descriptor-relative file operations (`safefs.py`, `operations.py`) behind a bounded, fail-closed execution boundary (`service.py`, `engine.py`);
- the structured error model (`errors.py`, `docs/ARCHITECTURE.md` §10);
- the MongoDB instance `research_storage` (`compose.yaml`, `mongodb/`), holding only the deployment binding.

**Owns later:** spaces, projects, membership and sharing grants with the single authorization point (RI-3b); stable references bound to physical identity (RI-3c); centralized trash and uploads (RI-3d); Generated Results provenance (RI-6); mount plans (RI-4); the event outbox; the principal-status mirror.

**Does not own:** the directory hierarchy or file contents (the filesystem does); mounting; container lifecycle; authentication.

**Contracts:** `storage-config`, `storage-root-marker` (new in RI-3a), `common` (`error.category`, new in RI-3a), `health`, `space`; later `contracts/openapi/storage-v1.openapi.yaml` and `project`, `share-grant`, `file-ref`, `trash-entry`, `artifact-provenance`, `mount-plan`, `event`.

## Layout on the persistent root

```text
$RI_STORAGE_ROOT/                         0700, data UID; validated by marker, mount and handle
  .research-storage-root.json             marker, 0400, single link (contract storage-root-marker)
  users/<principal_id>/personal/          space personal:<pid>
  users/<principal_id>/home/              space home:<pid> (persistent Jupyter home)
  users/<principal_id>/trash/             reserved for RI-3d (not reachable through any space)
  users/<principal_id>/uploads/           reserved for RI-3d (not reachable through any space)
  projects/<project_id>/files/            space project:<id>
  projects/<project_id>/trash/            reserved for RI-3d
  generated/<principal_id>/               space generated:<pid> (read-only to file operations)
  staging/op-<hex>/                       infrastructure staging for create and copy (D-53)
```

- Directories are named only by immutable 32-hex ids (`principal_id`, project id), never by usernames or display names. Provisioning creates missing directories 0700 and **never repairs** an existing one with the wrong type, owner or mode: it reports `invalid_configuration`.
- A shared item has one physical location: a move between spaces is a rename on the same root (same inode), never a copy. Copy is only an explicit user operation.
- Scratch is a separate root (`RI_SCRATCH_ROOT`) and never holds persistent data.

## Command-line tool

`storage/bin/ri-storage [--env FILE] <command>`. The env file defaults to `$RI_ENV_FILE`, then `~/.config/research-infra/dev.env`. Output is JSON. Exit codes: 0 ok, 1 error, 2 configuration, 3 unavailable, 4 refused. The `production` environment is refused.

```sh
storage/bin/ri-storage config                      # parse and cross-check (no filesystem access)
storage/bin/ri-storage validate                    # physical validation of all four roots + health document
storage/bin/ri-storage new-storage-id              # a fresh v4 UUID for RI_STORAGE_ID
storage/bin/ri-storage init-aux                    # create scratch and state roots (0700) if absent
storage/bin/ri-storage init-root --confirm-storage-id <id> [--allow-existing-empty]
storage/bin/ri-storage rebind-root --confirm-storage-id <id>   # after an approved restore or copy (see below)
storage/bin/ri-storage provision principal|project <32-hex id>
storage/bin/ri-storage ls|stat <space_id> [path]
storage/bin/ri-storage sweep-staging [--older-than SECONDS]
storage/bin/ri-storage db init|up|down|status|configure|health|measure|logs|destroy [--yes]
```

**Initialization is explicit and refusing.** `init-root` requires the configured `storage_id` to be typed again, refuses the placeholder id, verifies the required mount first (an absent NAS creates nothing), and refuses:
- a path that is a file or a symlink;
- a non-empty directory (any content, including another application's root);
- an empty existing directory unless `--allow-existing-empty`;
- a root that already carries a marker with another `storage_id`.

Running it again on its own root reports `already_initialized` and changes nothing. It must never be pointed at Spark Chat's or JupyterHub's roots; their non-empty directories and Spark Chat's marker format are refused (example `contracts/examples/invalid/storage-root-marker/spark-chat-marker.json`).

**Root handle binding.** The marker records the root directory's kernel file handle. A copy of the root, or an empty replacement with a copied marker, is refused (`root_identity_mismatch`) until an operator runs `rebind-root`, which is the deliberate recovery step after an approved restore. Handles on this NAS are assumed stable across remounts (A-01, Q-11; RI-3c tests it). If they are not, validation fails closed and `rebind-root` is the recovery.

## MongoDB (`research_storage`)

- Image `mongo:8.0.38` pinned by digest `sha256:9441accde1ef1963cd2c03f8b375d0e68fd0eec1ee087fb5735a4a688023e4f4` (multi-arch index; arm64 verified), the latest 8.0 patch with native arm64 on 2026-12-10, and the image already present on this host. No build.
- Compose project `ri-dev-storage` (dev), `ri-acc-*` for acceptance; label `org.research-infra.env`.
- Runs as the owner of the state directory (`RI_MONGODB_UID/GID`, from the CLI), with `cap_drop: ALL`, `no-new-privileges`, memory 1 GiB, 1 CPU, 512 pids, WiredTiger cache 0.25 GB.
- Authentication on. The root user `ri_root` is for `configure` only; the service user `ri_storage` has `readWrite` on `research_storage` only (SCRAM-SHA-256). Passwords are generated into `$RI_STATE_ROOT/storage/secrets/` (0600, owner-checked) and passed as Compose secrets; nothing is committed and nothing appears in the environment.
- **No published port.** The database listens only on its internal Compose network (`<project>-db`, `internal: true`). RI-3b's service joins that network. A loopback port would need an explicit decision.
- State under `$RI_STATE_ROOT/storage/mongodb/{db,configdb}`, never on the NAS.
- `configure` is idempotent and creates exactly one collection, `deployment`, with one document binding the database to the deployment's `storage_id` and environment (D-54). It refuses (exit 3) a database bound to another `storage_id`. No other collection is created before RI-3b defines it.

Measured (dev, idle): healthy 5.8 s after `up` from empty and 5.8 s on restart; memory 103–105 MiB of 1 GiB; 49–50 pids; CPU < 0.5 %; state 201 MiB on disk (mostly WiredTiger journal preallocation; data 139 bytes); image 950 MB.

Advisories at start-up that are not changed (host settings, out of scope): `vm.swappiness`, transparent huge pages and `vm.max_map_count`. The entrypoint's temporary initialization `mongod` runs briefly without access control, reachable only inside the container, before the authenticated server starts.

## Reuse from Spark Chat V2 (`~/code/spark-chat-v2` at `c07675bf`, read only)

Code was copied and adapted. There is no runtime dependency on Spark Chat, and nothing in its repository was changed.

| Spark Chat source | Here | Kind |
|---|---|---|
| `server/sparkchat/storage/safefs.py` (descriptor walk, `O_PATH\|O_NOFOLLOW`, fstat classification, mount-crossing refusal, multiply-linked refusal) | `safefs.py` | adapted: names are bytes (D-15); no-replace moves via link+verified unlink and reserve-then-replace replace the test-then-rename fallback; `remove_tree` for staging only |
| `storage/root.py` `parse_mountinfo`, `mount_id_for_fd`, `verify_mount` | `mounts.py`, `rootcheck.verify_required_mount` | adapted: topmost mount at the path, descriptor `mnt_id` plus `st_dev` plus statfs fsid; the mountinfo `root` field is never used (RI-2 H-4) |
| `storage/root.py` `open_root_nofollow`, `validate_marker`, `validate_storage_root` | `rootcheck.py` | adapted: two failure classes, owner and mode checks, marker contract, root handle binding, aux-root checks |
| `storage/root.py` `StorageService`, `ProcessAccounting` (thread per call, process-wide slots, probe, freshness, timeouts) | `service.py` | ported, behaviour unchanged |
| `storage/files.py` listing, metadata, mkdir, rename, copy with `copy_file_range`, torn-read snapshot | `operations.py` | adapted: staging under the root, link publication, per-item unsupported reasons, no application concepts |
| `tests/test_storage.py` (root validation, traversal, symlinks, conflicts, timeouts) | `tests/test_storage_engine.py` | ported where applicable, extended |

**Excluded:** sessions, seeds and blob store, uploads, per-user asyncio locks, user-facing message catalogue, Spark Chat's `SPARKCHAT2_*` configuration, and its marker format (deliberately incompatible).

## Tests

- Offline: `scripts/test.sh` (58 engine tests in `tests/test_storage_engine.py`, on temporary local roots under the isolation guard).
- Live, explicit (never from `scripts/test.sh`):
  - `python3 -I storage/scripts/acceptance.py --conf ~/.config/research-infra/ri3a-storage-acceptance.conf --out <evidence dir>`: a disposable local root and a disposable directory `<NAS mount>/ri-acc-ri3a/<run>/` on the real NAS, a read-only bind in a disposable `ri-acc-ri3a-ro-*` container, performance and memory. It never unmounts anything and removes all it creates. Site values come only from the conf file (example `deploy/env/ri3a-storage-acceptance.conf.example`).
  - `python3 -I storage/scripts/db_test.py --env <acceptance env> --out <dir> [--destroy]`: start, health, authentication, refusal, least privilege, restart persistence, isolation, clean shutdown, cleanup. Acceptance environments only (`ri-acc-*`); it refuses dev.

## Limits (RI-3a)

- `expect=` compares `(st_dev, st_ino)`: a tamper check within one operation, **not** a stable file identity (RI-3c).
- No authorization: any caller of the engine may address any provisioned space. The engine is a library with no server and no socket.
- The NFSv3 directory fallback (reserve then replace) leaves an empty directory under the target name if the process dies between `mkdir` and `rename`. It never loses or overwrites data.
- `sweep-staging` removes only `staging/op-*` directories older than the threshold. Interrupted operations clean up immediately; on NFS a transient `.nfs*` entry is waited out for up to about 1.6 s, and anything still left is logged and left for the sweep. A cleanup failure never replaces the operation's own error.
