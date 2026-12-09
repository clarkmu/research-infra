# Current work

## State (2026-12-09)

**RI-0 is complete.** The repository foundation, architecture, contracts, spike findings register, storage configuration model, roadmap, and rollback plan are in place.

- No service code exists, and nothing is deployed.
- Spark Chat V2 (`c07675bf`) and JupyterHub (`ae1db25f`) were not modified.
- The production snapshot before and after the assignment is identical.

**Evidence:** `scripts/test.sh` reports 18 schemas, 62 examples and 25 OpenAPI operations OK, and 28 unit tests OK.

## Next

**RI-1a: Keycloak development deployment, realm as code** (`docs/ROADMAP.md`).

In parallel, if the operator is available: **RI-2, the host-level propagation test**. It needs sudo, and it gates RI-5.

## Decisions waiting for the operator

These are the proposed and open items in `docs/DECISIONS.md` that block later milestones:
- D-11 / Q-03: revocation holder termination and grace;
- D-12 / Q-08: Generated Results single copy;
- D-20: the data UID;
- D-21: the persistent root location;
- D-22: home flag retention (RI-2 verifies it);
- Q-15: scratch limit enforcement.
