# Current work

## State (2026-12-09)

**RI-0 is complete. RI-1a is complete:** the independent development identity service runs, and nothing uses it yet.

- `identity/`: Keycloak 26.8.2 + PostgreSQL 17.12 (pinned digests, arm64), Compose project `ri-dev-identity`, `127.0.0.1:8480` only, state under the dev `RI_STATE_ROOT` (`~/.local/state/research-infra/dev/state`, D-29), realm `research` as code, two **synthetic** clients (`spark-chat-test`, `jupyterhub-test`, code + PKCE S256), admin-only immutable `principal_id`, eight synthetic accounts. Runbook: `identity/README.md`.
- **Running now:** `ri-dev-identity-keycloak` and `ri-dev-identity-postgres` (healthy, `restart: unless-stopped`). Stop with `identity/bin/ri-identity down`; remove everything with `identity/bin/ri-identity destroy`.
- Spark Chat V2 (`c07675bf`) and JupyterHub (`ae1db25f`) were not modified; their containers, units and configuration hashes are unchanged (production snapshot diff shows only the two new `ri-dev-identity-*` containers).

**Evidence:**
- `scripts/test.sh`: 18 schemas, 64 examples, 25 OpenAPI operations OK; 42 unit tests OK (28 RI-0 + 14 identity offline checks).
- `identity/bin/ri-identity test`: 17/17 live checks pass (login, PKCE, negative grants, disabled, brute force, per-application authorization, token validation, principal immutability, contract validation).
- `identity/bin/ri-identity lifecycle-test --yes`: restart persistence without re-import, two deployments from empty state with identical realm fingerprint `96fbfbec…`, acceptance with memory sampling. Reports in `~/.local/state/research-infra/dev/state/reports/identity/`.
- Keycloak 664 MiB idle / 655 MiB peak during tests; PostgreSQL 54 MiB; database 53 MB; images 475 MB + 303 MB (264 + 118 MB compressed); ~32 s to healthy from empty, ~24 s on restart.

## Next

**RI-1b: `research-admin` CLI** (`docs/ROADMAP.md`), after the operator decides Q-17 (gate) and Q-18 (password values).

In parallel, if the operator is available: **RI-2, the host-level propagation test**. It needs sudo, and it gates RI-5.

## Decisions waiting for the operator

From RI-1a:
- D-26 / Q-17: Keycloak per-application gate, with the lockout side effect L-03;
- D-28: no Keycloak extensions (immutability enforced by the CLI and audited);
- D-33 / Q-18: password and lockout values;
- Q-19: location of the identity audit log; Q-20: remote admin console access before TLS.

Earlier, still open (they block later milestones):
- D-11 / Q-03: revocation holder termination and grace;
- D-12 / Q-08: Generated Results single copy;
- D-20: the data UID;
- D-21: the persistent root location;
- D-22: home flag retention (RI-2 verifies it);
- Q-15: scratch limit enforcement.
