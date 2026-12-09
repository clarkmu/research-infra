# hostmount/

**Status:** not implemented. Milestone RI-5. **Acceptance is gated on RI-2**, the real host-level propagation test, which needs an operator with sudo.

**Owns:**
- per-container view directories under `RI_VIEWS_ROOT`;
- attaching mounts with flags set on the detached tree (`open_tree` → `mount_setattr` → `move_mount`), never bind + remount;
- source identity checks;
- effective-flag verification in container mountinfo;
- reconciliation of desired (pulled mount plan) against observed (kernel) state;
- holder scans and the bounded-staleness escalation;
- private scratch directories under `RI_SCRATCH_ROOT`: creation, capacity admission and cleanup.

It derives every host path from the deployment storage configuration.

**Does not own:**
- authorization decisions (the storage service's mount plan is the decision);
- Docker;
- networking.

**Contracts:**
- `contracts/openapi/hostmount-v1.openapi.yaml`
- `mount-plan`, `mount-view`, `mount-reconciliation`, `event`, `health`

**Trust.** Root in the host mount namespace. It must stay small, listen on a Unix socket only, have no network, and refuse unknown peers.

**Spike prototypes, for reference only:** `~/code/agent-reports/research-infra/fs-spike-20261209/scripts/mh.py` (injection) and `prop_sim.py` (propagation emulation).
