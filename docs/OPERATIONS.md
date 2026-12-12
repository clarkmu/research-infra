# Operating the integrated demo (DEP-1)

This page is for the operator of the researcher demo: Research Infrastructure identity and storage,
Surtr (the Spark Chat INT-1 deployment, displayed as Surtr since DEP-2) and JupyterHub (INT-2). The account tool is `identity/bin/research-admin` (`$RA`
below); its full runbook is in `identity/README.md`. No command here prints a password, except
`--generate-password`, which prints it once.

```bash
cd ~/code/research-infra; RA=identity/bin/research-admin      # --operator NAME is journaled as the actor
```

## Accounts and access

| Task | Command |
| --- | --- |
| Researcher account | `$RA create jdoe --type research --email jdoe@example.edu --first-name J --last-name Doe --grant spark-chat-test --grant jupyterhub-test` (temporary password, prompted; or `--generate-password`) |
| Demo account (shared workstation, password kept) | `$RA create demo.ws1 --type demo --generate-password --permanent-password --grant spark-chat-test --grant jupyterhub-test` |
| List / one account | `$RA list` · `$RA show jdoe` (principal, access, links, sessions) |
| Grant / revoke application access | `$RA grant jdoe jupyterhub-test` · `$RA revoke jdoe jupyterhub-test` |
| Application administrator | `$RA grant jdoe spark-chat-test --admin` · `$RA grant jdoe jupyterhub-test --admin` (JupyterHub admin page; revoke with `--admin`) |
| Password | `$RA reset-password jdoe --generate-password [--logout]` · lockout: `$RA unlock jdoe` |
| Disable / enable | `$RA disable jdoe --reason "left the lab"` · `$RA enable jdoe` |
| Audit and consistency | `$RA audit` · `$RA verify` |

`$RA applications` lists the applications: `spark-chat-test` and `jupyterhub-test`.

The JupyterHub server tier is assigned per principal id in `~/.local/state/jupyterhub-int2/profile-assignments.json`, e.g. `{"<principal_id>": "development"}`; `$RA show` prints the principal id. Researchers cannot choose resources.

**Effects:**

- **Disabling** an account ends its Keycloak sessions. Back-channel logout then signs it out of both applications at once; open JupyterLab WebSockets close within about 10 s. Storage withdraws its research views within seconds.
- **Revoking** access refuses new sign-ins and new servers. Running computations are not killed. A running notebook server keeps its kernels until it is stopped or culled.

## Sign-out (single logout)

Signing out of either application ends the research sign-on everywhere:

- Spark Chat tabs leave the signed-in view within about 15 s (they re-check on focus as well).
- The JupyterHub browser session ends at once; open kernel and terminal sockets close within about 10 s.
- The next sign-in asks for the password again.
- Running kernels continue, the server keeps reporting activity, and idle culling keeps working.

## Start, stop, status

| Component | Status | Start / update | Stop |
| --- | --- | --- | --- |
| Identity (Keycloak, PostgreSQL) | `identity/bin/ri-identity status` | `identity/bin/ri-identity up` | `identity/bin/ri-identity down` |
| Storage (MongoDB, API; NAS) | `storage/bin/ri-storage --env ~/.config/research-infra/demo-nas.env api status` · `api health` | `... db up && ... api up` | `... api down` |
| Host mount service (root) | `systemctl status ri-hostmount` | `sudo systemctl start ri-hostmount` | `sudo systemctl stop ri-hostmount` (views stay mounted) |
| Surtr (Spark Chat INT-1) | `docker ps --filter name=spark-chat-int1` · `curl -s 127.0.0.1:18780/api/health` | `cd ~/code/spark-chat-v2 && docker compose -f deploy/int1.compose.yaml --env-file ~/.config/spark-chat-int1/compose.env up -d` | `... down` |
| JupyterHub INT-2 | `curl -s 127.0.0.1:18000/hub/health` | `cd ~/code/jupyterhub && docker compose -f int2/compose.yaml --env-file ~/.config/jupyterhub-int2/compose.env up -d` | `... down` (notebook servers keep running); servers: admin page or `docker stop jupyterhub-int2-<user>` |
| Restricted ingress | `deploy/ingress/ri-ingress --env ~/.config/research-infra/ingress.env status` | `... up` | `... down` |

**Since DEP-2 the applications use the NAS deployment.** Storage commands for it take
`--env ~/.config/research-infra/demo-nas.env` (containers `ri-dev-nas-storage-*`). Without `--env`, they
address the unused development deployment.

Logs: `docker logs <container>`; `journalctl -u ri-hostmount`; `deploy/ingress/ri-ingress --env … logs`.

## After a reboot

1. **Docker restarts every service container** (`restart: unless-stopped`): identity, storage, Spark Chat, the hub and the ingress. The ingress relay binds the identity network's gateway address, so it retries until that network exists; check `ri-ingress status`.
2. **systemd starts** `research-dev-isolation`, `jupyterhub-int2-firewall` (notebook network rules; the hub starts no server until its marker exists) and `ri-hostmount`. That recreates the views root; views are re-created when servers start.
3. **Notebook servers do not restart by themselves** (restart policy `no`). Researchers start them again from the hub. Their homes and research files are persistent; scratch is temporary.
4. **Check:**
   - `ri-identity status`, `ri-storage api health`, `systemctl status ri-hostmount`, the hub and API health URLs, `ri-ingress status`;
   - with the NAS deployment, `findmnt /mnt/nas/research` and `ri-storage --env … validate`.

   If the NAS is not mounted, storage refuses with 503 and writes nothing; mount it, then run `validate`.

## Accepted limitations (not fixed in DEP-1)

- JupyterHub ends a researcher's hub session on every device when any of their sign-ons ends: the hub keeps one sign-in state per user. Spark Chat ends exactly the sessions of that sign-on.
- Spark Chat tabs notice a sign-out within about 15 s; an open turn stream stops within 2 s, while the turn itself completes.
- The demo uses data UID 1000 (decision D-20 open). Accounts are local research accounts; institutional federation (ONYEN) is not configured.
