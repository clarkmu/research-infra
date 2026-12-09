# Current work

## State (2026-12-09)

**RI-0, RI-1a and RI-1b are complete:** the independent development identity service runs with account administration, and nothing uses it yet.

- `identity/`: Keycloak 26.8.2 + PostgreSQL 17.12 (pinned digests, arm64), Compose project `ri-dev-identity`, `127.0.0.1:8480` only, state under the dev `RI_STATE_ROOT` (`~/.local/state/research-infra/dev/state`, D-29), realm `research` as code, two **synthetic** clients (`spark-chat-test`, `jupyterhub-test`, code + PKCE S256), admin-only immutable `principal_id`, eight synthetic accounts. Runbook: `identity/README.md`.
- **RI-1b:** `identity/bin/research-admin` (account administration, JSON output, journaled), least-privilege client `research-admin` (D-35), relying-party authorization `clients/oidc_rp.py` replacing the Keycloak gate (D-34), explicit-only external linking (D-38), audit journal and event outbox under `$RI_STATE_ROOT/identity/` (D-36, D-40), realm migrations with `ri-identity configure` (D-37). The dev realm was migrated in place to realm version 2 and its eight RI-1a accounts reconciled (`adopt`), with unchanged Keycloak ids and `principal_id`s.
- **Disposable acceptance environment** `ri-acc-identity` (port 8481, `~/.config/research-infra/acc-identity.env`) for destructive tests (D-41).
- **Running now:** `ri-dev-identity-keycloak` and `ri-dev-identity-postgres` (healthy, `restart: unless-stopped`). Stop with `identity/bin/ri-identity down`; remove everything with `identity/bin/ri-identity destroy`.
- Spark Chat V2 (`c07675bf`) and JupyterHub (`ae1db25f`) were not modified; their containers, units and configuration hashes are unchanged (production snapshot diff shows only the two new `ri-dev-identity-*` containers).

**Evidence (RI-1b):**
- `scripts/test.sh`: 19 schemas, 71 examples, 25 OpenAPI operations OK; 89 unit tests OK (including 35 research-admin tests against an in-memory admin API fake).
- `identity/bin/ri-identity test`: 27/27 live checks pass on dev and on the acceptance environment (all account types, id rules and concurrency, passwords, disable with session and refresh termination, roles, no lockout from authorization denials while wrong passwords still lock, linking with a test provider, least privilege, failure paths, journal completeness).
- `lifecycle-test --yes` on the acceptance environment: restart persistence including journal and `verify`; an RI-1a realm migrated by `configure` and two fresh deployments share fingerprint `06a6d366…`; Keycloak peak 664 MiB.

**Evidence (RI-1a):**
- `scripts/test.sh`: 18 schemas, 64 examples, 25 OpenAPI operations OK; 42 unit tests OK (28 RI-0 + 14 identity offline checks).
- `identity/bin/ri-identity test`: 17/17 live checks pass (login, PKCE, negative grants, disabled, brute force, per-application authorization, token validation, principal immutability, contract validation).
- `identity/bin/ri-identity lifecycle-test --yes`: restart persistence without re-import, two deployments from empty state with identical realm fingerprint `96fbfbec…`, acceptance with memory sampling. Reports in `~/.local/state/research-infra/dev/state/reports/identity/`.
- Keycloak 664 MiB idle / 655 MiB peak during tests; PostgreSQL 54 MiB; database 53 MB; images 475 MB + 303 MB (264 + 118 MB compressed); ~32 s to healthy from empty, ~24 s on restart.

## Next

**RI-1c: identity backup, restore and upgrade drill** (`docs/ROADMAP.md`), including the audit journal and the `research-admin` secret.

In parallel, if the operator is available: **RI-2, the host-level propagation test**. It needs sudo, and it gates RI-5.

## Decisions waiting for the operator

From RI-1b (adopted, for review):
- D-35 and L-12: the admin client's `manage-users` can delegate user-administration roles to a research user;
- D-36 / L-13: journal integrity, retention and off-host copy (Q-22); L-11 shared admin client, self-asserted actor;
- Q-20: remote administration before TLS; Q-21: a distinct `external-collaborator` account type.

Resolved by RI-1b: Q-17 (relying-party check, D-34), Q-18 (values kept, temporary passwords, D-33/D-39), Q-19 (journal location, D-36).

Earlier, still open (they block later milestones):
- D-11 / Q-03: revocation holder termination and grace;
- D-12 / Q-08: Generated Results single copy;
- D-20: the data UID;
- D-21: the persistent root location;
- D-22: home flag retention (RI-2 verifies it);
- Q-15: scratch limit enforcement.
