# deploy/

**Status:** environment examples. Each component's deployment files arrive with its milestone and live in the component directory (see `docs/DECISIONS.md`, deviation 6). The first is the identity service: `identity/compose.yaml`, operated with `identity/bin/ri-identity`.

`env/` holds the three storage configurations, all validated by `scripts/test.sh`:
- `dgx-spark-nas.env.example`
- `workstation-local.env.example`
- `dev-isolated.env.example` (also carries the identity variables `RI_IDENTITY_*`)

See `docs/STORAGE-CONFIGURATION.md` for the variables and `docs/DEPLOYMENT-AND-ROLLBACK.md` for the environment plan, names, labels, ports and rollback requirements.

Real env files are never committed (`.gitignore`).
