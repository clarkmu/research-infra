# Contracts

**Status:** draft `0.1`, proposed in RI-0. No service implements them yet.

These are the machine-readable interfaces between research-infra components and the applications.

- `schemas/`: JSON Schema, Draft 2020-12. One file per record or message. `common.schema.json` holds identifiers, paths and errors.
- `openapi/`: OpenAPI 3.1 documents for the storage service and the host mount service. They reference `schemas/`.
- `examples/valid/<schema>/`: synthetic instances that must validate.
- `examples/invalid/<schema>/`: `{"why", "instance"}` documents that must be rejected. Each one encodes a security or correctness rule.

Validate them with `scripts/validate_contracts.py`, which runs offline and needs only jsonschema ≥ 4.10 and PyYAML. `scripts/test.sh` runs the validator and the unit tests.

## Contract index

| Contract | Schema | Authority | Notes |
|---|---|---|---|
| Platform principal | `principal` | identity | `principal_id` is 32-hex, immutable, never reused or derived from a name |
| Principal status mirror | `principal-status` | **derived** from identity | bounded age; fail closed when stale; `source: synthetic` in development (RI-3b) |
| Local and external authentication identities | `identity-link` | identity | explicit linking only; `(issuer, subject)` with a persistent subject |
| Application access | `application-access` | identity (client roles) | the `user` role is always present; does not imply storage access |
| Token claims | `token-claims` | identity | what relying parties may use; extra claims allowed |
| Administrative audit record | `admin-audit-record` | identity (audit journal) | intent and result per operation; hash-chained; never secrets in `detail` |
| Research storage space | `space` | storage | personal, project, generated; physical root from immutable ids |
| Project and membership | `project` | storage | principal-keyed; `grants_version` |
| Sharing grant | `share-grant` | storage | read-only, one recipient; `identity_binding` `pinned_path` (RI-3b: path + kernel handle, fail closed, development only) or `ref` (RI-3c) |
| File and directory reference | `file-ref` | storage (binding only) | NAS authoritative for existence and position |
| Recoverable trash | `trash-entry` | storage | centralized journal; physical trash outside mounted directories |
| Resumable upload | `upload` | storage | record and offset; bytes staged outside every space until published (RI-3d) |
| Generated artifact provenance | `artifact-provenance` | split (see schema) | outputs stored once in the generated space |
| Desired mount state | `mount-plan` | **derived**, computed on request | bounded by `valid_until`; flag rules enforced in the schema |
| Mount view | `mount-view` | hostmount registry | the kernel is the truth for what is mounted |
| Mount reconciliation | `mount-reconciliation` | **derived** observation (audit log) | outcomes include `revocation_pending` |
| Events | `event` | outbox (notification only) | at-least-once; consumers re-read authority |
| Health | `health` | observational | `ok`, `degraded` or `unavailable` |
| Storage root marker | `storage-root-marker` | the persistent root itself | `.research-storage-root.json`: format, `storage_id`, layout version, optional root handle (RI-3a, D-56); Spark Chat's marker is invalid here |

## Conventions

- **Identifiers** are compatible with Spark Chat V2:
  - 32-hex principal and project ids;
  - `f_` + 20 hex for references;
  - `s_`, `t_` + 32 hex for shares and trash entries.

  New prefixes: `a_` (artifact), `e_` (event), `v_` (view), `m_` (mount entry).
- **Timestamps** are UTC RFC 3339 with `Z`.
- **Paths** are `fs_path` objects:
  - `raw` holds the base64url (unpadded) bytes and is the only form accepted for operations;
  - `text` holds the UTF-8 form, present only if the bytes decode.

  This is how non-UTF-8 names survive JSON (spike S8). Unicode normalization is not applied: the bytes are the name.
- **Errors** use `{"error": {"code", "message", "retryable?", "category?"}}`. `category` is one of the nine RI-3a classes (`docs/ARCHITECTURE.md` §10). Resources the acting principal may not see are always `404 not_found` ("File not available. Access may have been revoked.").
- **`additionalProperties: false`** applies to every platform record. Token claims are the exception, because they are open by nature.
- **Versioning.** Routes are under `/v1/`. While the contracts are a draft (`0.x`), breaking changes are allowed and must be recorded in `docs/DECISIONS.md`. From `1.0`, a breaking change needs a new major version and a migration note.
- **Cross-field rules** that JSON Schema cannot express are listed here and enforced by the services (tests arrive with their milestones):
  - a share's owner and recipient differ;
  - a project member appears once;
  - `valid_until` is later than `generated_at`;
  - a mount plan's `entry_id` and `container_path` are unique within the plan;
  - a reference's `space_id` matches its identity's `fsid` root.

## Reference resolution (identity semantics)

Implemented in RI-3c (`storage/research_storage/refs.py`, ARCHITECTURE §13). The spike §9 proposal relied on `open_by_handle_at`; RI-3c replaced it with a capability-free search (D-72).

1. A reference (`file-ref.schema.json`) stores `{ref_id, storage_id, space_id, kind, last_path, identity (fsid, handle_type, handle, inode), state, state_reason, version, transitions}`. Identity is compared on the handle's object part (D-73), never on a path, name, inode or hash alone.
2. **Resolve:**
   - open `last_path` with a no-follow walk and compare the handle on that descriptor; equal: verified;
   - otherwise never return the object at the path. Search the reference's space (and only it) for the identity: found: update `last_path` (`relocated`; this also repairs spike F7);
   - not found (confirmed by a second pass): if an object of the same kind is at `last_path`, state `suspended` (`identity_mismatch`), else `missing` (`not_found`); a move to another space through the API is `missing` (`moved_out`);
   - search incomplete: change nothing, deny with `reference_unverifiable` (retryable).
3. **Content-replacing saves** (temp file plus rename, `sed -i`, vim) produce a new identity at the same path: the reference is `suspended`, never silently re-bound. Only the owner's re-confirmation (`POST /v1/refs/{id}/reconfirm` with the new object's `expected_identity`) binds it to the new object, and may resume the grants the loss suspended. Never across a move-out (spike F8).
4. **Grants** (`share-grant.schema.json`, `identity_binding: ref`) are bound to a reference: scope = its last verified location, pin = its identity; a reference that is not `active` grants nothing, and its grants become `suspended` (`target_identity_mismatch` or `target_missing`). Folder grants cover what is beneath the folder.
5. **Torn reads.** A hash or copy is valid only if the stat snapshot before and after are equal. Otherwise retry, then report `concurrent_change` (spike C4).
6. Non-active states are sticky. `ri-storage authz reconcile --verify-refs` only *marks*; deny-on-mismatch at use time is the enforcement.
