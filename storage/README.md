# storage/

**Status:** not implemented. Milestones RI-3a to RI-3d, RI-4 and RI-6.

**Owns:**
- persistent root validation, which fails closed in both `external` and `local` modes (see `docs/STORAGE-CONFIGURATION.md`);
- provisioning of the space layout;
- file operations through the API;
- spaces, projects and membership, sharing grants;
- the single authorization decision point;
- stable references bound to physical identity;
- centralized trash and uploads;
- Generated Results storage and provenance;
- mount plans (derived);
- the event outbox;
- the principal-status mirror.

**Does not own:**
- the directory hierarchy or file contents (the filesystem does);
- mounting;
- container lifecycle;
- authentication.

**Contracts:**
- `contracts/openapi/storage-v1.openapi.yaml`
- `space`, `project`, `share-grant`, `file-ref`, `trash-entry`, `artifact-provenance`, `mount-plan`, `event`, `health`, `storage-config`

**Origin.** The root validation, `safefs`, file space and access code will be *copied* from Spark Chat V2 (`server/sparkchat/storage/*`, `access.py`) at a recorded commit in RI-3a. Spark Chat itself is not modified.
