# research-infra: engineering instructions

For Claude Code, Codex and human contributors. Read `docs/CURRENT-WORK.md` first, then `docs/ARCHITECTURE.md` and `docs/ROADMAP.md`.

## Boundaries (every assignment unless the operator explicitly approves otherwise)

**Do not:**
- modify Spark Chat (`~/code/spark-chat-v2`, v1) or JupyterHub (`~/code/jupyterhub`) source, configuration, services, containers or databases;
- write into any existing NAS tree, or change ownership or permissions;
- change firewall rules, install host packages, or install host services;
- use the shared MongoDB at `127.0.0.1:27017`;
- touch vLLM or Ollama.

**Do:**
- use synthetic data and disposable roots only;
- prefix containers and Compose projects with `ri-dev-` or `ri-acc-` and label them `org.research-infra.env`;
- remove only containers that carry that label.

**Before and after** each assignment, run `scripts/production-snapshot.sh`. The diff must be empty.

## Principles

1. **One authority per fact** (`docs/ARCHITECTURE.md` §3). Never add a second source of truth for file contents or hierarchy. Derived state is bounded and fails closed.
2. **One authorization point:** the storage service's `access`. The host mount service applies decisions and never makes them.
3. **One persistent storage root**, configured by `RI_*` variables. No site paths or addresses in code. Never fall back to the local disk.
4. **Contracts first.** Change `contracts/` together with code, keep the examples (valid and invalid) current, and run `scripts/test.sh`.
5. **Spike requirements** (`docs/SPIKE-FINDINGS.md`) close only with regression evidence from the real implementation.
6. **Keep it small:** no frameworks, orchestration or speculative features.

## Tests

`scripts/test.sh` runs the isolated suite: contract validation plus unit tests, with an isolation guard that refuses network, Docker and container engines.

Infrastructure tests arrive with their milestones and are invoked explicitly:
- storage (RI-3a): `python3 -I storage/scripts/acceptance.py --conf ~/.config/research-infra/ri3a-storage-acceptance.conf --out <evidence dir>` (disposable local root and disposable `<NAS mount>/ri-acc-ri3a/<run>/`; never unmounts anything); `python3 -I storage/scripts/db_test.py --env <acceptance env> --out <dir> --destroy` (acceptance environments only).
- identity (RI-1a, RI-1b): `identity/bin/ri-identity test` against the running dev service (it leaves journaled `t-*` operations; never against operator-created state other than dev); `identity/bin/ri-identity --env ~/.config/research-infra/acc-identity.env lifecycle-test --yes` (destroys and recreates identity state: **only in the disposable acceptance environment**; it refuses realms with non-synthetic accounts).
- Routine account changes go through `identity/bin/research-admin` (least-privilege client); the bootstrap admin is for `configure`, rotation and recovery only.

## Workflow

- Commit on `main` locally. There is no remote.
- Never commit env files, secrets or agent response files.

## Reporting

- Write the complete response to each assignment in `~/code/research-infra/agent-response.md`. Every agent (Claude Code, Codex or other) uses this one name. It is ignored by Git (`/agent-response.md` in `.gitignore`) and is never committed.
- State the implementing agent and model at the top of the report.
- **Before replacing an existing report, archive it** to `~/code/agent-reports/research-infra/<milestone>-agent-response.md` (milestone of the report being archived) and verify the copy (`cmp`). Never delete or overwrite an archived report: historical reports are kept.
- Sanitized evidence goes to `~/code/agent-reports/research-infra/<milestone>-evidence/`: no secrets, tokens or passwords.
- The older names `claude-response.md` and `codex-response.md` are legacy. They stay ignored, and their contents are archived as `RI-1c-claude-response.md` and `RI-2-agent-response.md`.
