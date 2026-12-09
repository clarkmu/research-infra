# deploy/

**Status:** environment examples only. No Compose or systemd files yet: each component's deployment files arrive with its milestone (see `docs/DECISIONS.md`, deviation 6).

`env/` holds the three storage configurations, all validated by `scripts/test.sh`:
- `dgx-spark-nas.env.example`
- `workstation-local.env.example`
- `dev-isolated.env.example`

See `docs/STORAGE-CONFIGURATION.md` for the variables and `docs/DEPLOYMENT-AND-ROLLBACK.md` for the environment plan, names, labels, ports and rollback requirements.

Real env files are never committed (`.gitignore`).
