# identity/

**Status:** not implemented. Milestones RI-1a, RI-1b and RI-1c.

**Owns:**
- authentication (Keycloak realm `research`);
- platform principals and the immutable `principal_id` attribute;
- local and external identity links (explicit only);
- application access as client roles;
- sessions and logout;
- brute-force protection;
- the `research-admin` CLI.

**Does not own:** storage authorization, application data, per-application configuration.

**Contracts:**
- `principal`
- `identity-link`
- `application-access`
- `token-claims`
- `principal-status` (the mirror consumed by others)

**Planned contents:**
- `compose.yaml` (Keycloak and a dedicated PostgreSQL, pinned by digest, loopback-only, data under `RI_STATE_ROOT`);
- `realm/research.json` (realm as code);
- `research_admin/` (CLI);
- `tests/`.

See `docs/ROADMAP.md`, RI-1.
