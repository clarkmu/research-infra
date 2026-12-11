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

**Owns (RI-3b, RI-3c):** spaces, projects, membership and sharing grants with the single authorization point; stable references bound to physical identity (`research_storage/refs.py`, ARCHITECTURE §13). **Owns later:** centralized trash and uploads (RI-3d); Generated Results provenance (RI-6); mount plans (RI-4); the event outbox; the principal-status mirror.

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
storage/bin/ri-storage api init|build|up|down|status|logs|health|measure|socket
storage/bin/ri-storage api client add <id> [--application APP] --capability CAP [...] [--peer-uid UID ...] [--expires-in S]
storage/bin/ri-storage api client rotate|disable|enable <id> | api client list
storage/bin/ri-storage principal set <pid> --status active|disabled [--app APP ...] | principal remove <pid> | principal list
storage/bin/ri-storage authz reconcile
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
- `configure` is idempotent. It creates the `deployment` collection with one document binding the database to the deployment's `storage_id` and environment (D-54), and refuses (exit 3) a database bound to another `storage_id`. Since RI-3b it also applies `storage/mongodb/collections.json` (schema version 2: `spaces`, `projects`, `shares`, `principal_status`, `outbox`, with `$jsonSchema` validators at `validationLevel: strict`, `validationAction: error`, and their indexes). It refuses to downgrade a newer schema (exit 4). The API verifies the validators and indexes at startup.

Measured (dev, idle): healthy 5.8 s after `up` from empty and 5.8 s on restart; memory 103–105 MiB of 1 GiB; 49–50 pids; CPU < 0.5 %; state 201 MiB on disk (mostly WiredTiger journal preallocation; data 139 bytes); image 950 MB.

Advisories at start-up that are not changed (host settings, out of scope): `vm.swappiness`, transparent huge pages and `vm.max_map_count`. The entrypoint's temporary initialization `mongod` runs briefly without access control, reachable only inside the container, before the authenticated server starts.

## Storage API (RI-3b)

The authorization service: `research_storage/{authz,principals,serviceauth,metadata,mongorepo,outbox,api,httpapi,server,healthcheck,reconcile}.py`. Design: `docs/ARCHITECTURE.md` §11. Contract: `contracts/openapi/storage-v1.openapi.yaml` 0.3.0.

| Module | Role |
|---|---|
| `authz.py` | the decision point `Policy.access` and `engine_target` (grant narrowing, share pins) |
| `principals.py` | the principal-status source interface, the synthetic source, and `StatusVerifier` (bounded mirror) |
| `serviceauth.py` | the client registry (token digests, capabilities, peer uids, expiry) and authentication |
| `metadata.py` | the consistency model, the repository interface, and database-target refusal |
| `mongorepo.py` | the PyMongo repository (`w=1, j=true`, schema verification) |
| `outbox.py` | event construction and the relay |
| `api.py` | the operations (framework-free; unit-tested with `tests/fake_repository.py`) |
| `httpapi.py` | FastAPI routes, strict request models, error mapping, request ids, timing, logs |
| `server.py` | configuration, socket creation, `SO_PEERCRED` protocol, startup checks, background relay |

**Image.** `storage/api.Dockerfile`: `python:3.12-slim` by digest, `pip install --require-hashes --only-binary=:all: --no-deps -r storage/requirements-api.lock` (arm64 wheels), `pip check`, application files read-only. No configuration or secret is in the image (`.dockerignore` sends only the needed files). 178 MB.

**Runbook (dev).**

```sh
storage/bin/ri-storage api build
storage/bin/ri-storage api up                   # also applies db configure; waits for healthy
storage/bin/ri-storage api client add ri-dev-tools --application ri-dev-tools --capability act_for_principals
storage/bin/ri-storage principal set 0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d01 --status active --app ri-dev-tools
python3 -I -c 'import sys; sys.path.insert(0, "clients"); from storage_client import *; \
  c = StorageClient(sys.argv[1], read_token_file(sys.argv[2])); print(c.call("GET", "/v1/spaces", principal=sys.argv[3]).json())' \
  "$(storage/bin/ri-storage api socket)" ~/.local/state/research-infra/dev/state/storage/secrets/api-clients/ri-dev-tools.token \
  0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d01
```

`clients/storage_client.py` is a dependency-free Unix-socket client (vendored by applications at integration).

**Measured (acceptance run `12101735`, 2026-12-10; full numbers in the RI-3b evidence):** service start 161–169 ms, healthy 2.3 s after `up`; idle API 46–47 MiB, 7 pids; MongoDB 106–107 MiB. Authorization decision (Server-Timing `authz`) p50 0.19–0.49 ms, p95 ≤ 0.81 ms. Principal status cached p50 0.6 ms, uncached (source read and mirror write) p50 2.4–2.6 ms. Server time, local / NAS (p50): metadata 1.5 / 3.2 ms; 4 KiB read 1.6 / 3.2 ms; 4 KiB create 9.4 / 5.9 ms; 1000-entry listing 20 / 23 ms; metadata through a share 3.5 / 5.5 ms. 16 concurrent clients: 470–485 requests/s, 0 errors. Streaming 1 GiB local at 950 MiB/s (direct read 737); 512 MiB from the NAS at 112 MiB/s, equal to a direct read. Root loss detected in 9–10 s (engine probe).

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

- Offline: `scripts/test.sh` (58 engine tests in `tests/test_storage_engine.py`; 42 authorization, delegation, sharing, outbox, service-authentication and deployment tests in `tests/test_storage_authz.py`; on temporary local roots under the isolation guard).
- Live, explicit (never from `scripts/test.sh`):
  - `python3 -I storage/scripts/acceptance.py --conf ~/.config/research-infra/ri3a-storage-acceptance.conf --out <evidence dir>`: a disposable local root and a disposable directory `<NAS mount>/ri-acc-ri3a/<run>/` on the real NAS, a read-only bind in a disposable `ri-acc-ri3a-ro-*` container, performance and memory. It never unmounts anything and removes all it creates. Site values come only from the conf file (example `deploy/env/ri3a-storage-acceptance.conf.example`).
  - `python3 -I storage/scripts/api_acceptance.py --conf ~/.config/research-infra/ri3a-storage-acceptance.conf --out <evidence dir> [--fixtures local,nas]`: the API end to end on a disposable local root and a disposable NAS directory, each with its own MongoDB and API (`ri-acc-ri3b-<run>-<fixture>`). It covers delegation, the permission matrix, sharing pins, revocation, peer credentials from other uids (labelled probe containers), database reachability from research containers, outages, crash, interrupted relay, concurrency and performance, and removes everything it creates.
  - `python3 -I storage/scripts/ref_acceptance.py --conf ~/.config/research-infra/ri3a-storage-acceptance.conf --out <evidence dir> [--fixtures local,nas]` (RI-3c): references end to end on a disposable local root and a disposable NAS directory (`ri-acc-ri3c-<run>-<fixture>`): lifecycle, ref-bound sharing, re-confirmation, spike F1–F8, concurrent replacement and rename stress, restart, `reconcile --verify-refs`, the pinned-share discard procedure, the outbox late-commit fix against MongoDB, latency.
  - `python3 storage/scripts/handle_probe.py host|containers --fixture <dir> --label local|nas [--nas-mount <mount>]` (RI-3c): kernel handle stability (host, unprivileged) and the capability `open_by_handle_at` needs (disposable `ri-acc-ri3c-*` containers, synthetic `inside/` and `outside/` fixtures). Fixtures only under `/var/tmp/ri-acc-ri3c-*` or `<nas mount>/ri-acc-ri3c/`.
  - `scripts/nas-remount-test/ri3c_remount_test.py` (operator, `sudo`): handle stability across an independent NFS mount and a remount, in a private mount namespace; see its docstring.
  - `python3 -I storage/scripts/db_test.py --env <acceptance env> --out <dir> [--destroy]`: start, health, authentication, refusal, least privilege, restart persistence, isolation, clean shutdown, cleanup. Acceptance environments only (`ri-acc-*`); it refuses dev.

## Limits (RI-3a)

- `expect=` compares `(st_dev, st_ino)`: a tamper check within one operation, **not** a stable file identity (RI-3c).
- No authorization: any caller of the engine may address any provisioned space. The engine is a library with no server and no socket.
- The NFSv3 directory fallback (reserve then replace) leaves an empty directory under the target name if the process dies between `mkdir` and `rename`. It never loses or overwrites data.
- `sweep-staging` removes only `staging/op-*` directories older than the threshold. Interrupted operations clean up immediately; on NFS a transient `.nfs*` entry is waited out for up to about 1.6 s, and anything still left is logged and left for the sweep. A cleanup failure never replaces the operation's own error.

## Limits (RI-3c)

- A moved object is found by a bounded search of its space (5 s, 20 000 directories, 500 000 entries). Beyond the bound the answer is `reference_unverifiable` (retryable), never a guess. A space far larger than the bound needs an index-assisted search (Q-33).
- Concurrent renames of the referenced object itself while both search passes run can take a reference out of use although the object exists (fail closed; the owner resolves it, Q-31).
- Identity is compared on the handle's object part for the standard layouts (D-73); an unknown handle layout is compared whole, so a file moved across directories on such a filesystem would look absent.
- Controlled replacement through the API ("save a new version and keep the shares") is designed, not implemented (D-78); the owner re-confirms after an external save.
- Handle stability across a NAS client remount was verified by the operator script; across a NAS reboot or firmware update it is not (Q-11).

## Limits (RI-3b)

- ~~Sharing is identity-pinned (D-64)~~: since RI-3c sharing is bound to stable references (D-70, D-74).
- Principal status comes from a synthetic registry (development); Keycloak is RI-8. Disabling takes effect within `max_age` (60 s) or at once after `POST /v1/principals/{id}/status/invalidate`.
- Revocation applies to the next request; streams and copies already authorized complete (D-66). Mount withdrawal is RI-5.
- In dev the client uid equals the data uid (D-57), so the token, not the peer uid, separates clients from research processes there.
- Uploads are single requests up to 64 MiB (RI-3d adds resumable uploads); there is no delete or trash route (RI-3d).
- Root loss is detected by the engine's periodic probe (≤ about 10 s); until then operations continue on the validated root handle (RI-3a).
