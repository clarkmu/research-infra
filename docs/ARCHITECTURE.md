# Architecture

**Status:** proposed design (milestone RI-0), implemented progressively. Implemented: the identity service (RI-1); the storage engine with root validation and its MongoDB instance (RI-3a, §5, §10); the storage service's authorization model, metadata and Unix-socket API, development deployment only (RI-3b, §4, §11). No application is connected, and no mount service, stable reference, trash or upload lifecycle exists yet.

**Sources:**
- the architecture audit, `~/code/agent-reports/research-infra/architecture-audit-2026-12-08T212607.md` (cited here as "audit §n");
- the filesystem compatibility spike, `~/code/spark-chat-v2/claude-response.md` (cited as "spike §n" or by test ID).

The scripts and logs from both are in `~/code/agent-reports/research-infra/fs-spike-20261209/`.

## 1. Purpose and scope

research-infra provides three shared capabilities for the research applications (Spark Chat V2 and JupyterHub/JupyterLab) on the DGX Spark:

1. **One identity.** Central authentication through Keycloak. Every principal has an immutable platform identifier. Local accounts are available now and UNC ONYEN federation later. Application access is granted per application.
2. **One storage authorization model.** Spaces (Personal, Projects, Generated), project membership, sharing grants, stable file references and a recoverable trash. All of it is decided in one place and backed by MongoDB.
3. **Native filesystem access.** Running computational containers get native NAS bind mounts, granted and revoked dynamically, so Python, R, notebooks and terminals work on ordinary paths with unmodified packages.

Each container also keeps its private NVMe scratch.

**Out of scope:**
- the applications' own data: conversations, notebooks, kernels and resource profiles;
- FUSE or any virtual filesystem in the I/O path;
- per-user POSIX ACLs or groups;
- Kubernetes, service meshes and message brokers.

## 2. Components

```mermaid
flowchart LR
  subgraph Apps["Applications (unchanged until integration milestones)"]
    SC["Spark Chat V2 API"]
    JH["JupyterHub + spawner"]
  end
  subgraph RI["research-infra"]
    KC["identity<br/>Keycloak + PostgreSQL<br/>research-admin CLI"]
    ST["storage service<br/>spaces · projects · shares · refs<br/>trash · generated · mount plans · outbox"]
    MDB[("MongoDB<br/>research_storage")]
    HM["hostmount service<br/>(root, host mount ns)<br/>views · attach/detach · verify · reconcile"]
    CL["clients/<br/>vendored storage client<br/>Jupyter server extension"]
  end
  NAS[("persistent root $RI_STORAGE_ROOT (NAS or local)<br/>users/&lt;pid&gt;/personal · projects/&lt;id&gt;/files<br/>generated/&lt;pid&gt; · trash")]
  NV[("scratch $RI_SCRATCH_ROOT")]
  JC["research container<br/>/research (rslave view)<br/>/srv/scratch"]
  SC -- OIDC --> KC
  JH -- OIDC --> KC
  SC -- "unix socket + token" --> ST
  JH -- "unix socket + token: views" --> HM
  ST --> MDB
  ST -- "status mirror (admin API, read-only)" --> KC
  ST -- "poke: reconcile principal" --> HM
  HM -- "pull: mount plan" --> ST
  ST -- "fd-based ops, handles" --> NAS
  HM -- "open_tree + mount_setattr + move_mount" --> NAS
  HM -. "propagation into view" .-> JC
  JC -- "native NFS I/O" --> NAS
  JC --> NV
```

| Component | Directory | Runs as | Responsibilities | Explicitly not responsible for |
|---|---|---|---|---|
| **Identity service** | `identity/` | Keycloak and PostgreSQL containers (Compose); `research-admin` CLI on the host | Authentication (local, later UNC broker); principals and `principal_id`; identity links; application access (client roles); sessions, logout, brute-force protection; disable with revocation hooks | Storage authorization; application data; per-application configuration |
| **Storage service** | `storage/` | One container as the research data UID holding the configured persistent root (NAS or local) and a Unix socket. RI-3b runs it with **no** capabilities (`cap_drop: ALL`); `CAP_DAC_READ_SEARCH` is added only if RI-3c needs `open_by_handle_at` | Root validation (fail closed); provisioning of space directories; file operations through the API; stable references bound to physical identity; projects, membership, shares; the single authorization decision point; centralized trash; Generated Results storage and provenance; mount plans (derived); event outbox; principal-status mirror | The hierarchy or contents of files (the NAS owns these); mounting; stopping containers; authentication |
| **Host mount service** | `hostmount/` | Root systemd service in the host mount namespace (no network, Unix socket only) | Per-container view directories; attaching and detaching native mounts with flags applied atomically; source identity checks; verification of effective flags in container `mountinfo`; reconciliation of desired against observed state; holder scans; the bounded-staleness escalation | Any authorization decision; Docker lifecycle; container creation |
| **Shared contracts** | `contracts/` | — | JSON Schemas, OpenAPI, examples; validated offline | Runtime code |
| **Integration clients** | `clients/` | Vendored into applications at integration time | Single-file storage and hostmount clients; a Jupyter Server extension (symlink-safe ContentsManager guard, delete to the service trash, checkpoint relocation, friendly EROFS) | Becoming a shared runtime package |
| **Deployment** | `deploy/` | — | Compose projects per component and environment; systemd unit for the host mount service; environment templates | Production deployment before its milestone |
| **Operator scripts** | `scripts/` | Operator | Validation, read-only production snapshots, and later backup, restore and the host propagation test | Unattended changes to production |

## 3. Authoritative versus derived state

Each fact has exactly one authority. Everything else is a cache, a mirror or an observation. A consumer of derived state re-reads the authority when it matters, and **fails closed when it cannot**.

| Fact | Authority | Derived or cached copies (and their bound) |
|---|---|---|
| File **contents**, **names**, **directory hierarchy**, existence | **NAS filesystem** | References' `last_path`, `snapshot` and `sha256` (verified at use). There is no database tree, ever (audit §8A). |
| Physical identity of an object | NAS (`name_to_handle_at`) | `identity` recorded in references, shares, trash entries and spaces, compared at every use; a mismatch means deny |
| Principal existence, username, status | Identity service (Keycloak user plus the `principal_id` attribute) | `principal-status` mirror in storage and hostmount (`max_age_seconds` ≤ 60 proposed; disable hook invalidates); applications' local user mirrors |
| Authentication identities and links | Identity service | none |
| Application access and roles | Identity service (client roles) | Token claims, valid until token expiry |
| Spaces, projects, membership, roles, archive | Storage service (`research_storage`) | `grants_version` in mount plans and views |
| Sharing grants | Storage service | none |
| Reference to physical-identity binding | Storage service (`file_refs`) | none; it is never authoritative for existence |
| Trash journal | Storage service | none. The physical trashed bytes are on the NAS. |
| Generated artifact provenance | Producing application for run records; storage service for stored outputs and publications | `.provenance.json` manifest beside the outputs (read-only) |
| **Desired** mount state | **None stored.** The mount plan is computed on request from the rows above and bounded by `valid_until`. | Last plan held by hostmount until `valid_until` |
| **Actual** mount state | **Kernel** (`/proc/self/mountinfo` and `/proc/<pid>/mountinfo`) | View registry (`mount-view`, existence and binding only); reconciliation reports (audit log) |
| Container lifecycle | Docker, through the application that owns the container | `mount-view.container` pin |
| Application data (conversations, notebooks, profiles) | The application | — |

No component holds a second copy of the hierarchy. No component treats a cached grant as authority.

## 4. API boundaries and service authentication

| Caller → callee | Transport | Caller authentication | Authorization model |
|---|---|---|---|
| Browser → application | HTTPS (future hostnames) | Application session after OIDC authorization code + PKCE | Application |
| Application → Keycloak | OIDC (front channel and token endpoint) | Confidential client secret | Keycloak client roles; the application requires `<app>:user` |
| Application → storage | HTTP over the Unix socket (dev: `$RI_STATE_ROOT/storage/api/run/api.sock`, directory 0700, socket 0600; production path decided at RI-9) | Per-client bearer token (issued into a 0600 file; the service keeps only its SHA-256 and compares in constant time) **and** the kernel's `SO_PEERCRED` uid, which must be one of the client's registered uids (implemented RI-3b, §11.3) | The client token's capabilities (`act_for_principals`, `read_mount_plans`, `publish_generated`, `admin`). For user operations the **acting principal** is passed in `X-Research-Principal` (trusted subsystem, D-05), and the storage service authorizes that principal now. |
| Storage → Keycloak | HTTPS or loopback admin REST | Service-account client with the `view-users` role only | Read-only principal status |
| Keycloak / `research-admin` → storage | Unix socket | Token with `admin` capability | Disable hook: invalidates the mirror, emits `principal.disabled` |
| Storage → hostmount | Unix socket `/run/research-infra/hostmount/api.sock` | Token plus peer uid | May only *poke* reconciliation, never send mounts |
| Hostmount → storage | Unix socket | Token with `read_mount_plans` | Pulls the plan; this is the only path by which mount authorization reaches the kernel |
| Spawner (JupyterHub) → hostmount | Unix socket | Token plus peer uid (root hub) | Create, bind and remove views for the principal it authenticated |
| Consumers → storage events | `GET /v1/events?after=` (poll) or push with retry | Token | At-least-once delivery; consumers are idempotent and re-read authority |

The contracts are in `contracts/openapi/storage-v1.openapi.yaml` and `contracts/openapi/hostmount-v1.openapi.yaml`.

Conventions carried from Spark Chat:
- one authorization point (`access.py` becomes the storage service's `access`);
- 404 for anything the acting principal may not see;
- authorization at the moment of use;
- fail-closed root validation (marker, `storage_id`, owner, mode, `mnt_id`, fstype, source);
- environment-file configuration with a refusal list of production database names;
- isolated tests that cannot reach infrastructure.

## 5. Storage roots and layout (implemented in RI-3a)

There are four separately configured host roots (`docs/STORAGE-CONFIGURATION.md`, `contracts/schemas/storage-config.schema.json`):

| Root | Variable | Holds | Validation |
|---|---|---|---|
| **Persistent research root** | `RI_STORAGE_ROOT` (+ `RI_STORAGE_MODE`, `RI_STORAGE_ID`, mount checks) | Personal, projects, Generated Results, persistent homes, trash, upload staging | Marker and `storage_id` always. In `external` mode, the required mount by `mnt_id`, fstype and source. Fail closed; never a local fallback. |
| Computational scratch | `RI_SCRATCH_ROOT` | Private per-container temporary space | Optional required mount; capacity thresholds |
| Infrastructure state | `RI_STATE_ROOT` | PostgreSQL, MongoDB, host mount registry | Optional required mount |
| Runtime views | `RI_VIEWS_ROOT` | Per-container view tmpfs mounts | — |

- The storage service and the host mount service are the **only** readers of the persistent root setting. Applications have none.
- The four roots may not overlap.
- **Container paths are constants:** `/research`, `/srv/scratch`, and the application home path. They are the same whether the persistent root is a NAS export or a local disk.

```text
$RI_STORAGE_ROOT/                        validated root (marker .research-storage-root.json, storage_id)
  users/<principal_id>/personal/         space personal:<pid>      → /research/Personal
  users/<principal_id>/trash/<t_id>/     trashed items (never mounted)
  users/<principal_id>/uploads/          resumable upload staging (never mounted)
  users/<principal_id>/home/             space home:<pid>          → application home (e.g. /home/student), rw
  projects/<project_id>/files/           space project:<id>        → /research/Projects/<name>
  projects/<project_id>/trash/<t_id>/
  generated/<principal_id>/<run>/        space generated:<pid>     → /research/Generated (ro)
  staging/op-<hex>/                      infrastructure staging for create and copy (D-53; never mounted)
```

**RI-3a engine** (`storage/research_storage/`, `storage/README.md`):
- **Layers:** `config` (parse, cross-check) → `rootcheck` (physical validation, failure class) → `service` (thread per call, process-wide slots, probe, circuit) → `engine` (public operations, error translation) → `operations` / `safefs` (descriptor-relative work beneath the validated root descriptor).
- **Operations:** list (per-item `supported` and reason), metadata, streamed read, create file (staged, published by `linkat`), make directory, rename, move, copy (`copy_file_range`, staged, published without replace), capacity, availability, staging sweep, provisioning.
- **No-replace everywhere:** `renameat2(RENAME_NOREPLACE)` where the filesystem supports it (local ext4); on the NAS (NFSv3, no `RENAME_NOREPLACE`) files move by `link` + verified `unlink` and directories by reserve-then-replace (D-55). Conflicts return `already_exists`; nothing is ever overwritten.
- **Safety:** paths are bytes, validated syntactically (no absolute path, `.`, `..`, empty component, NUL, reserved names), then opened one component at a time with `O_PATH|O_NOFOLLOW`; symlinks, special files, multiply linked files and mount crossings are unsupported items. Torn reads and copies are detected by a size/mtime/ctime snapshot.
- **Not yet:** authorization (RI-3b) and stable identity (RI-3c). The engine's space ids (`personal:<pid>`, …) and `expect=` parameter are the hooks those milestones attach to.

- This keeps Spark Chat's existing `users/<_id>` and `projects/<id>` naming, so adopting the existing root needs no renames (audit §14 decision 7).
- Trash and staging are siblings of the mounted directory. A trash move is a rename on the same export, which never copies and disappears from every container immediately.
- All research files are owned by one research data UID (audit §8.4). Isolation between principals comes from container mount namespaces, never from POSIX ownership.

## 6. Container view and dynamic mounts (preferred: host-managed propagation)

```text
/research                 view: tmpfs made shared on the host, bound rslave into the container
  Personal                rw  nosuid,nodev
  Projects/<name>         rw  nosuid,nodev,nosymfollow   (ro when archived)
  Shared/<owner>/<folder> ro  nosuid,nodev,nosymfollow   (folder shares only)
  Generated               ro  nosuid,nodev,nosymfollow,noexec
/home/student            persistent home: space home:<pid> on the persistent root, attached by hostmount (nosuid,nodev)
/srv/scratch              private scratch: $RI_SCRATCH_ROOT/<application>/<view_id>
```

```mermaid
sequenceDiagram
  participant H as JupyterHub spawner
  participant M as hostmount (root, host ns)
  participant S as storage service
  participant K as kernel
  participant C as research container
  H->>M: POST /v1/views {principal}
  M->>K: tmpfs view, make-shared (views root already private, §6.1)
  M->>S: GET mount-plan(principal)
  S-->>M: plan (grants_version, valid_until, entries)
  loop each entry
    M->>K: O_NOFOLLOW walk source, compare handle (deny on mismatch)
    M->>K: open_tree(CLONE) → mount_setattr(flags) → move_mount into view
  end
  M-->>H: view host_path
  H->>C: docker create/start, bind host_path:/research (rslave)
  H->>M: PUT /views/{id}/container {id, cgroup_id}
  M->>C: read /proc/<pid>/mountinfo, verify every flag
  Note over S,M: later: share revoked
  S->>S: outbox share.revoked (grants_version+1)
  S->>M: POST /principals/{pid}/reconcile
  M->>S: GET mount-plan
  M->>K: unmount entry (retry EBUSY briefly), else lazy detach (both propagate)
  M->>K: scan holders (fds, cwd) in container
  alt holders remain past grace
    M-->>H: event mount.revocation_overdue
    M->>K: terminate holder processes after hard deadline (D-11, proposed)
  end
```

- Mounts are always attached with flags set on the detached tree before attach. Legacy `bind` followed by `remount` is forbidden: in spike P3 it left a propagated copy writable.
- Docker local volumes are never used for delegated mounts: they ignore `nosymfollow` (spike S2).
- **Fallback, demonstrated in spike D1–D5:** direct injection into the container mount namespace (`setns` + `move_mount`). It satisfies the same contract, but the helper must enter container namespaces.
- **Host status: accepted (RI-2, 2026-12-09).** Propagation into running unprivileged containers is demonstrated on the real host, with the flags above, atomic read-only grants under a concurrent write hammer (0 writes in 7 779 cycles), Python and R visibility within milliseconds, and no restart. Evidence and analysis: `docs/SPIKE-FINDINGS.md` §RI-2.

### 6.1 Mount topology (as measured on the host in RI-2)

```text
HOST mount namespace (hostmount, dockerd, containerd, init)
/  (shared:1)
└── /run  (tmpfs, shared:5; ~20 processes of sandboxed systemd services, JupyterHub's included, have /run as master:5)
    └── $RI_VIEWS_ROOT              tmpfs, attached then made PRIVATE   ← stops anything below from reaching those services
                                    (an empty copy of this root still appears in 17 service namespaces: Q-24)
        ├── views/<view_id>         tmpfs nosuid,nodev,noexec, SHARED (own peer group N)
        │   ├── Personal            grant: clone of users/<pid>/personal, rw nosuid,nodev         shared:G1 (fresh group,
        │   ├── Generated           grant: ro nosuid,nodev,nosymfollow,noexec                    shared:G2  never the source's)
        │   ├── Projects/<name>     grant: rw|ro nosuid,nodev,nosymfollow                         ...
        │   └── Shared/<owner>/<f>  grant: ro nosuid,nodev,nosymfollow
        └── homes/<view_id>         grant: home, nosuid,nodev  (Docker binds it; flags kept, D-22)
                │                                   ▲ the source mount (/, or the NAS NFS mount) is NOT a peer:
                │                                   │ the clone is made MS_PRIVATE before attach, then attaching under
                │                                   │ the shared view gives it a new group G whose only other members
                ▼ docker bind, bind-propagation=rslave  are the container's slave copies
RESEARCH CONTAINER mount namespace (uid = data uid, CapEff 0, no-new-privileges, --internal network)
/research                 master:N   (slave of the view: receives grants and withdrawals, sends nothing back)
/research/Personal ...    master:G1 ...
/home/student             private bind of homes/<view_id>
```

Rules the host run added (RI-5 requirements, D-48 to D-52):
- **The views root must be private, set after attaching it**, and verified before any view is created. Attaching under a shared parent such as `/run` makes a mount shared whatever propagation it had while detached, and copies it into every slave namespace of the parent (H-1). An empty copy of the root itself still appears in those namespaces. That is unavoidable without changing host propagation, which is not allowed.
- Each grant is detached from the source's peer group (`MS_PRIVATE` before attach) and checked after attach: a new peer group, not the source's (H-2).
- **A permission downgrade (rw→ro) is a replacement, never a modification.** Withdraw, then grant again ro, with the busy procedure of §7. A host-side `mount_setattr` on the live mount does not reach the container's copy (REVOKE-3).
- An ordinary unmount is retried on `EBUSY` within a short budget, because path walks make a mount transiently busy. After that it falls back to the §7 procedure (lazy detach, holder scan).
- The service never keeps descriptors into a view it is tearing down (H-3).
- Mount identity is verified by handle or inode, never by the mountinfo `root` field, which is `/` for NFS (H-4).
- Never a classic `mount --bind` of a source: besides P3 it joins the source's peer group (`/`, H-6).
- Research containers join only `--internal` networks (`ENETUNREACH` to the NAS). Ordinary bridges were refused only because of an existing host `DOCKER-USER` rule, which research-infra does not own (Q-10).

## 7. Revocation as bounded staleness

A lazy detach hides a path, but **it is not revocation**. Held directory file descriptors and working directories keep read and write access (spike R4, R5, C8). RI-2 confirmed this on the host. After a lazy detach, held read and write fds, a cwd and an mmap kept working, and writes reached local and NAS storage until the holder released them or was killed. Killing one holder by its host pid, located through `NSpid`, left the container and its other processes running. Revocation therefore has an explicit bound:

```
T_revoke ≤ T_detect + T_grace + T_enforce
  T_detect  = event poke (seconds) or, if lost, reconcile_interval            (proposed 30 s)
  T_grace   = holder notification grace before targeted restart              (proposed 60 s, operator decision)
  T_enforce = targeted kernel/terminal restart by the application, else
              hostmount terminates the holder processes after a hard deadline (proposed 30 s)
Outage: if the plan cannot be refreshed, delegated entries are withdrawn at valid_until
        (plan TTL, proposed 60 s), followed by the same holder procedure.
Disable: principal-status mirror max age (proposed 60 s) bounds detection.
```

With the proposed values the worst case is about 2 minutes, and about 3 minutes during a storage outage. This bound applies only if holder termination (D-11) is approved. Without it the bound is the server lifetime, so a hub `max_age` backstop is required (spike §11).

**What revocation can never recall:**
- bytes already read;
- copies a user made while authorized.

This is documented to users, as it is in Spark Chat today.

## 8. Identity flow

```mermaid
sequenceDiagram
  participant U as Browser
  participant A as Application (Spark Chat / JupyterHub)
  participant K as Keycloak (realm research)
  participant S as storage service
  U->>A: GET /
  A->>U: 302 to K (state, nonce, PKCE)
  U->>K: local password (later: UNC broker)
  K->>U: 302 with code
  U->>A: callback
  A->>K: code → tokens
  A->>A: validate iss/aud/sig/exp/nonce; require role <app>:user; read principal_id
  A->>S: requests with X-Research-Principal: principal_id (service token)
  S->>S: principal-status mirror fresh? active? → authorize now
```

- `principal_id` is an administrator-only Keycloak user attribute emitted as a claim. It is not `sub`, so data keys survive a change of provider (audit §7).
- Usernames are mutable login handles. External identities are linked only explicitly.

## 9. Security boundaries (unchanged facts that shape the design)

- **The DGX host is one trust domain** (audit §6):
  - Docker group membership is root-equivalent;
  - the NAS does not squash root and trusts `sec=sys` UIDs.
- **Research containers must never reach the NAS over the network** (spike I10, I11). That is a required control, not defence in depth, and every research network must be checked for it.
- **The trusted computing base** grows by:
  - the host mount service (root, mount namespace operations);
  - the storage service's `CAP_DAC_READ_SEARCH` (`open_by_handle_at`).

  Both are kept small, on Unix sockets only, with no network.
- **Project collaborators are a trust relationship.** `nosymfollow` and the ContentsManager guard stop the symlink attacks. They do not stop a collaborator planting a malicious notebook. This is documented.

## 10. Error model and frontend requirement (RI-3a)

Every storage failure is one `StorageError` with a stable `code` and one of nine **categories** (`contracts/schemas/common.schema.json` `error.category`, `storage/research_storage/errors.py`):

| Category (assignment term) | HTTP | Retryable | Codes | Default message |
|---|---|---|---|---|
| `file_unavailable` (file unavailable) | 404 | no | `not_found` | File not available. Access may have been revoked. |
| `access_denied` (access denied or revoked) | 403 | no | `access_denied`, `access_revoked` | You do not have access to this item, or access was revoked. |
| `read_only` (read-only) | 403 | no | `read_only_filesystem`, `read_only_space` | This location is read-only. |
| `storage_unavailable` (storage unavailable) | 503 | **yes** | `storage_unavailable`, `storage_timeout`, `capacity_exhausted` | Research storage is temporarily unavailable. Try again shortly. |
| `invalid_configuration` (invalid configuration) | 503 | no | `invalid_configuration` | Research storage is not available. An administrator has been notified. |
| `identity_mismatch` (identity mismatch) | 409 | no | `identity_mismatch` | This item was replaced or changed since it was opened. Refresh and try again. |
| `conflict` (conflict) | 409 | no | `already_exists`, `concurrent_change`, `not_empty` | An item with that name already exists, or the item changed. Refresh and try again. |
| `invalid_path` (invalid or unsafe path) | 400 | no | `invalid_path`, `reserved_name`, `unsupported_item`, `not_a_directory`, `not_a_file`, `into_itself` | That name or location cannot be used. |
| `operation_failed` (unexpected failure) | 500 (507 for `insufficient_storage`) | no | `operation_failed`, `insufficient_storage` | The operation could not be completed. |

Most codes carry a more specific message (for example `already_exists`: "An item with that name already exists in this folder."); `not_found` always uses the category message.

- Messages never contain host paths, credentials, mount sources or metadata the caller may not see; the internal `reason` goes only to logs (`to_log()`). A unit test checks every code.
- `access_revoked` exists for RI-3b. In RI-3a nothing produces it, because nothing authorizes yet.

**Frontend requirement** (recorded now, implemented at integration; no frontend changes in RI-3a):
- When an item cannot be opened because it is missing or no longer shared, show **"File not available. Access may have been revoked."**
- Show a more specific message when the cause is known (read-only, conflict, storage temporarily unavailable, invalid name).
- After such an error, refresh the stale listing instead of leaving the vanished item visible.
- No indefinite spinners and no automatic retry loops: `retryable` errors may be retried by the user, or once automatically with a bound.
- Never display host paths, credentials or metadata the user is not authorized to see.

## 11. Authorization model (implemented in RI-3b)

```mermaid
flowchart LR
  subgraph Caller["calling process (host or container)"]
    C["application / tool<br/>token file 0600"]
  end
  subgraph API["ri-*-storage-api container (data uid, no capabilities, read-only rootfs)"]
    P["PeerCredProtocol<br/>SO_PEERCRED: registered uid?"]
    A["serviceauth<br/>token + peer uid + expiry → Caller"]
    D["principals.StatusVerifier<br/>active? app role? mirror ≤ max_age → Actor"]
    Z["authz.Policy.access(actor, space, path, action)<br/>owner · project · share sources → Grant or deny"]
    E["engine_target + StorageEngine<br/>fd-based ops; space binding and share pin<br/>checked on the operation's descriptor"]
    O["outbox relay"]
  end
  M[("research_storage<br/>spaces · projects · shares<br/>principal_status · outbox")]
  S[("principal-status source<br/>RI-3b: synthetic registry<br/>RI-8: Keycloak")]
  R[("persistent root")]
  C -- "Unix socket, Bearer, X-Research-Principal" --> P --> A --> D --> Z --> E --> R
  D <--> M
  D -.-> S
  Z --> M
  O --> M
```

### 11.1 One decision point

`research_storage.authz.Policy.access(actor, space_id, path, action)` decides every externally reachable operation, at the moment of use, from current records. Deny is the default; an operation runs only with the `Grant` an allowing decision returns, and the grant narrows what the engine may touch (`engine_target`). Inputs: the immutable `principal_id` (proved active first), the authenticated calling service, and `research_storage`. Never inputs: frontend visibility, ownership or role fields in a request, usernames, knowledge of an id or path, an earlier decision, or a role claim from the calling service (any `X-Research-*` header other than `X-Research-Principal` is refused).

Grant sources, in rank order: **owner** (the principal's own `personal:`, `home:` and `generated:` spaces), **project** (membership), **share** (an active grant of an object in another principal's Personal). The source list is the extension point for future grant kinds (§12).

### 11.2 Permission matrix

Actions: list, metadata, read (read actions); create, mkdir, rename, move/copy destination, move source (write actions); share and revoke; project membership administration and archive.

| Space | Who | list / metadata / read | create, rename, move source | copy source | as copy/move destination | share | revoke | members, archive |
|---|---|---|---|---|---|---|---|---|
| `personal:<pid>` | owner | yes | yes | yes | yes | yes (Personal objects only) | own grants | — |
| `personal:<pid>` | share recipient | the shared file, or inside the shared folder only | `read_only_space` | yes (into a writable space) | `read_only_space` | `access_denied` (no re-share) | `access_denied` | — |
| `personal:<pid>` | anyone else | `not_found` | `not_found` | `not_found` | `not_found` | `not_found` | `not_found` | — |
| `home:<pid>` | owner | yes | yes | yes | yes | `access_denied` (never shareable) | — | — |
| `home:<pid>` | anyone else | `not_found` | `not_found` | `not_found` | `not_found` | `not_found` | — | — |
| `generated:<pid>` | owner | yes | `read_only_space` (written by infrastructure, RI-6) | yes | `read_only_space` | `access_denied` (publication is RI-6) | — | — |
| `generated:<pid>` | anyone else | `not_found` | `not_found` | `not_found` | `not_found` | `not_found` | — | — |
| `project:<id>` | Owner | yes | yes | yes | yes | `access_denied` (membership is the sharing model) | — | yes |
| `project:<id>` | Member | yes | yes | yes | yes | `access_denied` | — | `access_denied` |
| `project:<id>` archived | Owner, Member | yes | `read_only_space` | yes | `read_only_space` | `access_denied` | — | Owner: unarchive and membership |
| `project:<id>` | non-member | `not_found` (also the project record and its listing) | `not_found` | `not_found` | `not_found` | — | — | `not_found` |
| reserved: trash, staging, uploads, views, marker | everyone | not addressable (`invalid_request`); `.nfs*` and the marker name are `reserved_name` | | | | | | |

- Source and destination of copy and move are authorized independently; move needs write on the source. Copy never carries a share or membership with the data (the destination's own grants apply).
- Projects need at least one Owner (`last_owner`); new members must be eligible (active, with the application's `user` role). `expected_grants_version` gives optimistic concurrency.
- No public links, anonymous, email- or affiliation-based sharing exist. Shares are read-only, to one principal, of one file or folder.

### 11.3 Service authentication and delegation

- **Transport:** HTTP/1.1 on a Unix socket only; no TCP port is published. The service creates its own socket (directory 0700, socket 0600; it refuses a directory it does not own or that others can enter).
- **Peer credentials:** `server.PeerCredProtocol` reads `SO_PEERCRED` when a connection is accepted and closes it unless the uid is registered for some client (or is the service's own uid, which may only reach health and readiness without a token). Proved live with a deliberately world-writable acceptance socket: an unregistered uid is disconnected before any byte is read.
- **Tokens:** `ri_` + 43 base64url characters, issued by `ri-storage api client add|rotate` into a 0600 file; `clients.json` (0600) stores only SHA-256, client id, application, capabilities (`act_for_principals`, `admin`, `read_events`, `read_mount_plans`, `publish_generated`), registered peer uids, status and expiry. Every entry is compared in constant time. A valid token presented from an unregistered uid is refused. The file is re-read when it changes (rotation and disabling need no restart); an unsafe or invalid file fails closed.
- **Delegation:** `X-Research-Principal` is accepted only from clients with `act_for_principals`, only on delegated routes. Administrative and event routes refuse it.
- **D-57 limit (development):** the dev data uid and the dev client uid are both 1000, so the peer check cannot tell a research process at that uid from a client; the token still can. Production refuses a client registered at the data uid.

### 11.4 Principal status

`principals.StatusVerifier` mirrors status into `principal_status` with `max_age` (default 60 s). A request needs a fresh mirror saying `active` with the `user` role for the calling application. Unknown, disabled or role-less principals are refused (`principal_not_active`, `application_not_permitted`). A stale mirror with the source unreadable fails closed (`principal_status_unavailable`). An `admin` client can invalidate one principal's mirror so the next request re-reads the source. A share owner who is no longer active grants nothing. Service authentication never substitutes for this check.

RI-3b's source is **synthetic** (`kind: synthetic`, a 0600 JSON registry managed by `ri-storage principal set|remove`) and is development-only. RI-8 replaces it with the Keycloak source (`identity-service`) and the disable hook.

### 11.5 Metadata and consistency (MongoDB 8.0 standalone, no transactions)

Collections (validators and indexes in `storage/mongodb/collections.json`, applied by `ri-storage db configure`, verified by the service at startup; schema version 2):

| Collection | Holds | Key indexes |
|---|---|---|
| `deployment` | the binding to `storage_id` and the schema version | — |
| `spaces` | one immutable record per space: kind, owner or project, the space directory's physical identity | `_id` = space id |
| `projects` | name, members and roles, `grants_version`, archive, pending events | `members.principal_id`; with an `Idempotency-Key` the `_id` is derived from (principal, key), so a retry cannot create a second project |
| `shares` | owner, recipient, target path **and** identity, state, pending events | (recipient, space, state); (owner, state); one active grant per (target path, recipient), unique partial on `state: active` |
| `principal_status` | the bounded status mirror | `_id` = principal id |
| `outbox` | published events (`_id` = event id, `seq` unique) | `seq` |

Each change is one single-document write (atomic in MongoDB): the new state **and** its events, embedded as `pending_events` in the same document. That write is the commit point; a relay then copies the events to `outbox` (idempotent, keyed by event id) and removes them from the document. A crash between the two leaves events pending, never lost or duplicated; the relay sweeps every 2 s and `ri-storage authz reconcile` runs it on demand and reports inconsistencies. Membership updates use compare-and-swap on `grants_version`. Project creation writes the space record before the project document (an orphan space record grants nothing and is reported). Writes use `w=1, j=true`. Duplicate requests are idempotent: provisioning, project creation with an `Idempotency-Key`, identical shares, repeated revocation. A replica set (for transactions or change streams) is not introduced; see the operator checkpoints.

### 11.6 Sharing within the RI-3b identity limits

RI-3c's stable references do not exist yet, so a path-based share could silently transfer to whatever later occupies the path. RI-3b therefore pins every grant (`identity_binding: pinned_path`) to the path **and** the object's kernel handle when shared, and checks the handle on the very descriptor the operation uses:

- **renamed or moved** object: absent at the path, so `not_found` for the recipient; renaming it back restores access, since it is the same object;
- **replaced** object (a new folder, or an editor saving through a new inode): `identity_mismatch` in the operation. The grant becomes `suspended` (`target_identity_mismatch`), the recipient gets `not_found`, and the owner must share again explicitly;
- the same check closes the window between decision and operation (acceptance: hundreds of reads under concurrent replacement never returned the replacement's bytes).

This is fail-closed, not durable sharing. It is enabled only with `RI_STORAGE_API_SHARING=identity-pinned`, which the service refuses in production. RI-3c adds `identity_binding: ref` grants (rename-following, by handle) alongside, and migrates explicitly. Spaces are bound the same way: a replaced space directory is `invalid_configuration`, never silently re-bound.

### 11.7 Revocation and listings

Every request is authorized anew, so revocation, membership removal, archive and principal disable take effect **for the next request**. They do not recall bytes already read, and they do not interrupt a stream or copy that was authorized and opened before the change; acceptance demonstrates both and claims no immediate interruption. Native file-handle invalidation and mount withdrawal are RI-5 (§7). Listings are never cached by the service. A listing a client took before an authorization change is stale: the next item request on it returns `not_found` with the standard message, and the frontend refreshes the listing (§10).

### 11.8 Errors added in RI-3b

All map onto the nine categories of §10: `unauthenticated` and `credentials_expired` (401); `client_not_permitted`, `principal_not_active`, `application_not_permitted`, `recipient_not_eligible` (403, `access_denied`); `principal_status_unavailable` and `metadata_unavailable` (503, retryable); `last_owner` (409); `invalid_request` (400); `payload_too_large` (413). A revoked or never-granted item is `not_found`, never `access_revoked`, so revocation discloses nothing (`access_revoked` stays reserved). Responses carry `X-Request-Id`, `Cache-Control: no-store` and `Server-Timing`; one JSON log line per request records the client, peer uid, principal, route, status and error code, never tokens or paths.

### 11.9 Authorization-change events

`project.member_added`, `project.member_removed`, `project.role_changed`, `project.archived`, `project.unarchived`, `share.created`, `share.revoked`, `share.suspended` (`contracts/schemas/event.schema.json`): stable `event_id`, `occurred_at`, actor, subject and `grants_version`. Polled through `GET /v1/events` (`read_events` capability) in commit order, at-least-once (consumers deduplicate by `event_id`), replayable from any cursor. No consumer exists in RI-3b. RI-4 uses them to trigger mount reconciliation, and the decision always comes from re-reading authority, never from the event.

## 12. Future: administrator-defined custom directories (not implemented)

Operator clarification (RI-3b). Spark Chat's filesystem organization (Personal, Shared, Projects, Generated Results) is the conceptual basis. JupyterLab will eventually expose the same spaces through native filesystem access. JupyterHub's own directory organization does not need to be preserved, but its data, environments, configuration, tiers and functionality do.

Later, administrators will define **custom directories** (for example "Course 101 - Homework Assignments" or "Laboratory Reference Data"). Each is assigned to principals or groups, has a configurable display name, read-only or read-write access, and optionally application-specific visibility. They will use the same centralized authorization and mount architecture. RI-3b keeps this open without building it:

- a custom directory is one more space kind (its own directory and an immutable space record bound to its physical identity) and one more grant source in `Policy._candidates`, ranked with the others;
- assignment to groups needs a group membership source (a future collection, or Keycloak groups mirrored like principal status). Grants stay keyed by immutable ids, never by names;
- display names are metadata on the space record, never part of the path or the identity;
- application-specific visibility uses `Caller.application`, which every decision already receives;
- read-only versus read-write is the grant `level` the matrix already uses, and the same rule makes mounts read-only (RI-4, RI-5).

Administration, group management, UI and JupyterLab presentation are deferred (ROADMAP).
